//! `$ZPF_HOME` 本地内容寻址存储（CAS）与未引用包垃圾回收 `gc`（06 章第 4 节）。
//!
//! 目录结构：
//! - `$ZPF_HOME/store/blake3/<64位hex>/`：解包后的只读目录，供加载器直接读取
//! - `$ZPF_HOME/store/blake3/<64位hex>.zpk`：原始 `.zpk` 归档，供审计与离线 `bundle` 转发
//! - `$ZPF_HOME/trust.toml`：用户分级信任库
//! - `$ZPF_HOME/catalogs/<hex>.toml`：目录清单缓存
//! - `$ZPF_HOME/roots/<root_id>.json`：已登记锁文件引用根，供 `zpf gc` 判断存活包

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::archive::UnpackLimits;
use crate::error::{PackError, Result};
use crate::trust::{RuntimeTrustContext, TrustLevel, TrustStore};
use crate::{verify_and_unpack_zpk, VerifiedPackage};

/// `zpf gc` 执行统计结果。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct GcReport {
    pub removed_hashes: Vec<String>,
    pub freed_bytes: u64,
    pub kept_hashes: usize,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct RootRecord {
    lockfile_path: PathBuf,
    hashes: Vec<String>,
}

/// `$ZPF_HOME` 本地内容寻址存储句柄。
#[derive(Debug, Clone)]
pub struct CasStore {
    home: PathBuf,
}

impl CasStore {
    pub fn open(home: impl Into<PathBuf>) -> Self {
        Self { home: home.into() }
    }

    /// 按 `$ZPF_HOME` 环境变量或默认 `$HOME/.zpf` 打开存储。
    pub fn open_default() -> Result<Self> {
        if let Some(custom) = std::env::var_os("ZPF_HOME") {
            if !custom.is_empty() {
                return Ok(Self::open(custom));
            }
        }
        let home_env = std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .ok_or_else(|| {
                PackError::Validation("无法定位用户主目录，请设置 `ZPF_HOME` 或 `HOME`".to_string())
            })?;
        Ok(Self::open(PathBuf::from(home_env).join(".zpf")))
    }

    pub fn home(&self) -> &Path {
        &self.home
    }

    pub fn blake3_dir(&self) -> PathBuf {
        self.home.join("store").join("blake3")
    }

    pub fn trust_path(&self) -> PathBuf {
        self.home.join("trust.toml")
    }

    pub fn keys_dir(&self) -> PathBuf {
        self.home.join("keys")
    }

    pub fn catalogs_dir(&self) -> PathBuf {
        self.home.join("catalogs")
    }

    pub fn roots_dir(&self) -> PathBuf {
        self.home.join("roots")
    }

    pub fn load_trust_store(&self) -> Result<TrustStore> {
        TrustStore::load(&self.trust_path())
    }

    pub fn save_trust_store(&self, store: &TrustStore) -> Result<()> {
        store.save(&self.trust_path())
    }

    /// 校验 `"blake3:<64位hex>"` 格式并提取 64 位小写十六进制摘要。
    pub fn parse_blake3_hex(pkg_hash: &str) -> Result<&str> {
        let hex = pkg_hash.strip_prefix("blake3:").ok_or_else(|| {
            PackError::Validation(format!("包哈希 `{pkg_hash}` 必须以 `blake3:` 开头"))
        })?;
        if hex.len() != 64 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(PackError::Validation(format!(
                "包哈希 `{pkg_hash}` 必须是 64 位十六进制"
            )));
        }
        Ok(hex)
    }

    pub fn unpacked_dir_for(&self, pkg_hash: &str) -> Result<PathBuf> {
        let hex = Self::parse_blake3_hex(pkg_hash)?;
        Ok(self.blake3_dir().join(hex))
    }

    pub fn raw_zpk_path_for(&self, pkg_hash: &str) -> Result<PathBuf> {
        let hex = Self::parse_blake3_hex(pkg_hash)?;
        Ok(self.blake3_dir().join(format!("{hex}.zpk")))
    }

    pub fn has_package(&self, pkg_hash: &str) -> bool {
        self.unpacked_dir_for(pkg_hash)
            .is_ok_and(|d| d.join("zpf.toml").is_file())
    }

    /// 执行完整 06 章第 2.3 节校验流水线并将 `.zpk` 原子入库（设置只读权限）。
    pub fn ingest_zpk(
        &self,
        zpk_bytes: &[u8],
        limits: &UnpackLimits,
        trust_check: Option<(&TrustStore, Option<TrustLevel>, bool, RuntimeTrustContext)>,
    ) -> Result<(PathBuf, VerifiedPackage)> {
        let store_base = self.blake3_dir();
        fs::create_dir_all(&store_base).map_err(|source| PackError::Io {
            path: store_base.clone(),
            source,
        })?;

        let staging_parent = self.home.join("store");
        let staging = tempfile::Builder::new()
            .prefix(".staging-")
            .tempdir_in(&staging_parent)
            .map_err(|source| PackError::Io {
                path: staging_parent,
                source,
            })?;
        let unpack_stage = staging.path().join("pkg");

        let verified = verify_and_unpack_zpk(zpk_bytes, &unpack_stage, limits, trust_check)?;
        let final_dir = self.unpacked_dir_for(&verified.pkg_hash)?;
        let final_zpk = self.raw_zpk_path_for(&verified.pkg_hash)?;

        if !final_zpk.exists() {
            let zpk_tmp = staging.path().join("archive.zpk");
            fs::write(&zpk_tmp, zpk_bytes).map_err(|source| PackError::Io {
                path: zpk_tmp.clone(),
                source,
            })?;
            set_readonly_file(&zpk_tmp);
            let _ = fs::rename(&zpk_tmp, &final_zpk);
        }

        if final_dir.exists() {
            // 内容寻址幂等：同哈希目录已存在，直接清理临时目录返回
            return Ok((final_dir, verified));
        }

        match fs::rename(&unpack_stage, &final_dir) {
            Ok(()) => {
                set_tree_readonly(&final_dir);
            }
            Err(_) if final_dir.exists() => {}
            Err(source) => {
                return Err(PackError::Io {
                    path: final_dir,
                    source,
                });
            }
        }

        Ok((final_dir, verified))
    }

    /// 登记某份锁文件引用的包哈希集合，供 `zpf gc` 作为存活根追踪。
    pub fn register_lock_root(&self, lockfile_path: &Path, hashes: &[String]) -> Result<()> {
        let roots = self.roots_dir();
        fs::create_dir_all(&roots).map_err(|source| PackError::Io {
            path: roots.clone(),
            source,
        })?;
        let canonical =
            fs::canonicalize(lockfile_path).unwrap_or_else(|_| lockfile_path.to_path_buf());
        let id_hex = blake3::hash(canonical.to_string_lossy().as_bytes())
            .to_hex()
            .to_string();
        let rec = RootRecord {
            lockfile_path: canonical,
            hashes: hashes.to_vec(),
        };
        let root_file = roots.join(format!("{id_hex}.json"));
        let json = serde_json::to_vec_pretty(&rec)
            .map_err(|e| PackError::Validation(format!("序列化锁文件根记录失败: {e}")))?;
        fs::write(&root_file, json).map_err(|source| PackError::Io {
            path: root_file,
            source,
        })
    }

    /// 扫描已登记的存活锁文件引用，删除 `$ZPF_HOME/store/blake3/` 中未被任何锁文件引用的包目录与 `.zpk`。
    pub fn gc(&self) -> Result<GcReport> {
        let live_hexes = self.collect_live_hexes()?;
        let store_dir = self.blake3_dir();
        if !store_dir.is_dir() {
            return Ok(GcReport::default());
        }

        let rd = fs::read_dir(&store_dir).map_err(|source| PackError::Io {
            path: store_dir.clone(),
            source,
        })?;

        let mut candidate_hexes = BTreeSet::new();
        for entry in rd.flatten() {
            let name = entry.file_name().to_string_lossy().into_owned();
            if let Some(hex) = name.strip_suffix(".zpk") {
                if hex.len() == 64 && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
                    candidate_hexes.insert(hex.to_string());
                }
            } else if name.len() == 64 && name.bytes().all(|b| b.is_ascii_hexdigit()) {
                candidate_hexes.insert(name);
            }
        }

        let mut removed_hashes = Vec::new();
        let mut freed_bytes = 0u64;
        let mut kept_hashes = 0usize;

        for hex in candidate_hexes {
            if live_hexes.contains(&hex) {
                kept_hashes += 1;
                continue;
            }
            let dir_path = store_dir.join(&hex);
            let zpk_path = store_dir.join(format!("{hex}.zpk"));

            if dir_path.exists() {
                freed_bytes = freed_bytes.saturating_add(dir_size_bytes(&dir_path));
                force_remove_dir_all(&dir_path)?;
            }
            if zpk_path.exists() {
                if let Ok(meta) = fs::metadata(&zpk_path) {
                    freed_bytes = freed_bytes.saturating_add(meta.len());
                }
                set_writable_file(&zpk_path);
                fs::remove_file(&zpk_path).map_err(|source| PackError::Io {
                    path: zpk_path,
                    source,
                })?;
            }
            removed_hashes.push(format!("blake3:{hex}"));
        }

        Ok(GcReport {
            removed_hashes,
            freed_bytes,
            kept_hashes,
        })
    }

    fn collect_live_hexes(&self) -> Result<BTreeSet<String>> {
        let mut live = BTreeSet::new();
        let roots = self.roots_dir();
        if !roots.is_dir() {
            return Ok(live);
        }
        let rd = fs::read_dir(&roots).map_err(|source| PackError::Io {
            path: roots.clone(),
            source,
        })?;

        for entry in rd.flatten() {
            let p = entry.path();
            if p.extension().and_then(|s| s.to_str()) != Some("json") {
                continue;
            }
            let Ok(bytes) = fs::read(&p) else {
                continue;
            };
            let Ok(rec) = serde_json::from_slice::<RootRecord>(&bytes) else {
                continue;
            };
            if !rec.lockfile_path.is_file() {
                // 对应的锁文件已被删除：顺手清理过期根引用
                let _ = fs::remove_file(&p);
                continue;
            }
            // 若锁文件仍在磁盘上，优先实时解析其中的 `hash = "blake3:..."`，保证锁文件升级后旧版本可被回收
            if let Ok(lock_text) = fs::read_to_string(&rec.lockfile_path) {
                if let Ok(lock_tbl) = toml::from_str::<toml::Table>(&lock_text) {
                    if let Some(pkgs) = lock_tbl.get("package").and_then(toml::Value::as_array) {
                        for pkg in pkgs {
                            if let Some(h) = pkg
                                .as_table()
                                .and_then(|t| t.get("hash"))
                                .and_then(toml::Value::as_str)
                            {
                                if let Ok(hex) = Self::parse_blake3_hex(h) {
                                    live.insert(hex.to_string());
                                }
                            }
                        }
                        continue;
                    }
                }
            }
            for h in &rec.hashes {
                if let Ok(hex) = Self::parse_blake3_hex(h) {
                    live.insert(hex.to_string());
                }
            }
        }
        Ok(live)
    }
}

fn dir_size_bytes(dir: &Path) -> u64 {
    let mut sum = 0u64;
    let Ok(rd) = fs::read_dir(dir) else {
        return 0;
    };
    for entry in rd.flatten() {
        let p = entry.path();
        if p.is_dir() {
            sum = sum.saturating_add(dir_size_bytes(&p));
        } else if let Ok(m) = fs::metadata(&p) {
            sum = sum.saturating_add(m.len());
        }
    }
    sum
}

fn set_readonly_file(path: &Path) {
    if let Ok(meta) = fs::metadata(path) {
        let mut perms = meta.permissions();
        perms.set_readonly(true);
        let _ = fs::set_permissions(path, perms);
    }
}

fn set_writable_file(path: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(path) {
            let mode = meta.permissions().mode() | 0o200;
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(mode));
        }
    }
    #[cfg(not(unix))]
    {
        if let Ok(meta) = fs::metadata(path) {
            let mut perms = meta.permissions();
            #[allow(clippy::permissions_set_readonly_false)]
            perms.set_readonly(false);
            let _ = fs::set_permissions(path, perms);
        }
    }
}

fn set_tree_readonly(dir: &Path) {
    if let Ok(rd) = fs::read_dir(dir) {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() {
                set_tree_readonly(&p);
            } else {
                set_readonly_file(&p);
            }
        }
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(dir) {
            let mode = meta.permissions().mode() & !0o222;
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(mode));
        }
    }
}

fn set_tree_writable(dir: &Path) {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = fs::metadata(dir) {
            let mode = meta.permissions().mode() | 0o700;
            let _ = fs::set_permissions(dir, fs::Permissions::from_mode(mode));
        }
    }
    if let Ok(rd) = fs::read_dir(dir) {
        for entry in rd.flatten() {
            let p = entry.path();
            if p.is_dir() {
                set_tree_writable(&p);
            } else {
                set_writable_file(&p);
            }
        }
    }
}

/// 递归恢复目录写权限后执行删除（兼容只读 CAS 目录）。
pub fn force_remove_dir_all(dir: &Path) -> Result<()> {
    set_tree_writable(dir);
    fs::remove_dir_all(dir).map_err(|source| PackError::Io {
        path: dir.to_path_buf(),
        source,
    })
}
