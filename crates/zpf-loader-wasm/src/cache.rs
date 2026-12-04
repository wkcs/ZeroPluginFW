//! Wasm 组件预编译落盘缓存（`.cwasm`）。
//!
//! 缓存键绑定：完整 `.wasm` 字节内容哈希 + `Engine::precompile_compatibility_hash()`
//! （含 Wasmtime 版本、目标三元组、CPU 特性与 `Config` 标志）+ `fuel_enabled`。
//! 缓存写入使用受限目录（`0700`）+ 唯一临时文件（`0600`）+ `sync_all` + `rename` 原子替换；
//! 损坏或版本不兼容的缓存条目自动删除并回退到重新编译。

use std::fs::{self, OpenOptions};
use std::hash::{Hash, Hasher};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use wasmtime::component::Component;
use wasmtime::Engine;
use zpf_abi::status;

use crate::wire::OpenError;

static CACHE_HITS: AtomicU64 = AtomicU64::new(0);
static CACHE_MISSES: AtomicU64 = AtomicU64::new(0);
static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

/// 测试辅助：返回进程内累计的 `(cache_hits, cache_misses)`。
#[doc(hidden)]
pub fn wasm_cache_stats() -> (u64, u64) {
    (
        CACHE_HITS.load(Ordering::Relaxed),
        CACHE_MISSES.load(Ordering::Relaxed),
    )
}

struct Blake3StdHasher(blake3::Hasher);

impl Hasher for Blake3StdHasher {
    fn finish(&self) -> u64 {
        let bytes = self.0.finalize();
        u64::from_le_bytes(bytes.as_bytes()[..8].try_into().unwrap())
    }

    fn write(&mut self, bytes: &[u8]) {
        self.0.update(bytes);
    }
}

/// 根据组件路径与 `$PLUGIN_DATA` 解析或编译 `Component`。
pub(crate) fn load_or_compile_component(
    engine: &Engine,
    fuel_enabled: bool,
    wasm_path: &Path,
    plugin_data_dir: &Path,
) -> Result<Component, OpenError> {
    let wasm_bytes = fs::read(wasm_path).map_err(|err| {
        OpenError::new(
            status::INVALID_ARGUMENT,
            format!("读取组件 {} 失败: {err}", wasm_path.display()),
        )
    })?;

    let cache_dir = resolve_cache_dir(plugin_data_dir);
    let cache_file = cache_dir.as_ref().and_then(|dir| {
        ensure_restricted_dir(dir)
            .ok()
            .map(|()| dir.join(cache_filename(engine, fuel_enabled, &wasm_bytes)))
    });

    if let Some(path) = &cache_file {
        if path.is_file() {
            // SAFETY: 缓存文件位于受限权限（0700/0600）的宿主数据目录下，且文件名已通过 BLAKE3
            // 绑定 `.wasm` 原始字节与当前 `Engine::precompile_compatibility_hash()`。
            match unsafe { Component::deserialize_file(engine, path) } {
                Ok(component) => {
                    CACHE_HITS.fetch_add(1, Ordering::Relaxed);
                    return Ok(component);
                }
                Err(_) => {
                    let _ = fs::remove_file(path);
                }
            }
        }
    }

    CACHE_MISSES.fetch_add(1, Ordering::Relaxed);
    let component = Component::new(engine, &wasm_bytes).map_err(|err| {
        OpenError::new(
            status::INVALID_ARGUMENT,
            format!("编译组件 {} 失败: {err}", wasm_path.display()),
        )
    })?;

    if let Some(path) = &cache_file {
        if let Ok(serialized) = component.serialize() {
            let _ = write_cache_atomically(path, &serialized);
        }
    }

    Ok(component)
}

fn cache_filename(engine: &Engine, fuel_enabled: bool, wasm_bytes: &[u8]) -> String {
    let mut hasher = Blake3StdHasher(blake3::Hasher::new());
    hasher.write(b"zpf.cwasm.v1\0");
    hasher.write(std::env::consts::ARCH.as_bytes());
    hasher.write(b"\0");
    hasher.write(std::env::consts::OS.as_bytes());
    hasher.write(&[u8::from(fuel_enabled)]);
    engine.precompile_compatibility_hash().hash(&mut hasher);
    hasher.write(&(wasm_bytes.len() as u64).to_le_bytes());
    hasher.write(wasm_bytes);
    format!("{}.cwasm", hasher.0.finalize().to_hex())
}

fn resolve_cache_dir(plugin_data_dir: &Path) -> Option<PathBuf> {
    if let Ok(override_dir) = std::env::var("ZPF_WASM_CACHE_DIR") {
        let trimmed = override_dir.trim();
        if !trimmed.is_empty() {
            let p = PathBuf::from(trimmed);
            if p.is_absolute() {
                return Some(p);
            }
        }
    }
    // 标准内核布局 `$DATA/plugins/<plugin_name>` -> 共享 `$DATA/cache/wasm`
    if let Some(parent) = plugin_data_dir.parent() {
        if parent.file_name().and_then(|n| n.to_str()) == Some("plugins") {
            if let Some(data_root) = parent.parent() {
                return Some(data_root.join("cache").join("wasm"));
            }
        }
    }
    Some(plugin_data_dir.join(".cwasm-cache"))
}

fn ensure_restricted_dir(dir: &Path) -> std::io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        if !dir.exists() {
            let mut builder = fs::DirBuilder::new();
            builder.recursive(true).mode(0o700);
            builder.create(dir)?;
        } else {
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(0o700));
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        fs::create_dir_all(dir)
    }
}

fn write_cache_atomically(target: &Path, bytes: &[u8]) -> std::io::Result<()> {
    let Some(parent) = target.parent() else {
        return Ok(());
    };
    let pid = std::process::id();
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let file_name = target
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("component.cwasm");
    let tmp_path = parent.join(format!(".{file_name}.tmp.{pid}.{seq}"));

    let write_res = (|| -> std::io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp_path)?;
        file.write_all(bytes)?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp_path, target) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    Ok(())
}
