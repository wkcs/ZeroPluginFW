//! `zpf.blob` 内容寻址存储引擎：BLAKE3 + zstd 落盘、原子去重、持久化 pin 与抗竞态 GC。

use std::collections::{BTreeSet, HashMap, HashSet};
use std::fs::{self, File, TryLockError};
use std::io::{self, BufWriter, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::bindings::zpf_blob::store::{BlobError, BlobMeta, GcReport};
use crate::config::{BlobConfig, DEFAULT_MIME};

const META_SCHEMA_VERSION: u32 = 1;
const PINS_SCHEMA_VERSION: u32 = 1;
const INSTANCE_TMP_PREFIX: &str = "inst-";
const ALIVE_LOCK_FILE: &str = ".alive";
const OPEN_LOCK_FILE: &str = ".open.lock";

/// 进程内全局递增的实例临时子目录序号。
static NEXT_INSTANCE_SEQ: AtomicU64 = AtomicU64::new(1);

/// 进程内 `BlobStore::open` 串行短锁，配合 `tmp/.open.lock` OS 排他锁消除并发 `open` 的 TOCTOU 窗口。
fn open_process_lock() -> &'static Mutex<()> {
    static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
    LOCK.get_or_init(|| Mutex::new(()))
}

/// 进程内当前存活的 `BlobStore` 实例临时子目录集合（存储规范化路径，防止同进程多实例互删）。
fn live_instance_tmp_dirs() -> &'static Mutex<HashSet<PathBuf>> {
    static DIRS: OnceLock<Mutex<HashSet<PathBuf>>> = OnceLock::new();
    DIRS.get_or_init(|| Mutex::new(HashSet::new()))
}

fn canonical_or_self(path: &Path) -> PathBuf {
    fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf())
}

/// 单个 `BlobStore` 实例专属的临时目录租约。
///
/// 目录内 `.alive` 文件持有 OS 排他锁（进程崩溃或 SIGKILL 时自动释放），
/// 同时在进程内 `live_instance_tmp_dirs` 登记，杜绝同进程热升级或跨进程双实例相互误删在途文件。
struct InstanceTmpDir {
    path: PathBuf,
    key: PathBuf,
    alive_lock: Option<File>,
}

impl InstanceTmpDir {
    fn acquire(tmp_root: &Path) -> Result<Self, BlobError> {
        let base_key = canonical_or_self(tmp_root);
        let pid = std::process::id();
        loop {
            let seq = NEXT_INSTANCE_SEQ.fetch_add(1, Ordering::Relaxed);
            let name = format!("{INSTANCE_TMP_PREFIX}{pid}-{seq}");
            let path = tmp_root.join(&name);
            let key = base_key.join(&name);

            // 在进程内注册表锁内原子完成「登记 -> 创建目录 -> 创建并锁定 .alive」，消除同进程扫描竞态
            let mut live = lock_mutex(live_instance_tmp_dirs());
            if live.contains(&key) {
                continue;
            }
            match fs::create_dir(&path) {
                Ok(()) => {}
                Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
                Err(e) => {
                    return Err(BlobError::Io(format!(
                        "创建实例临时目录 {} 失败: {e}",
                        path.display()
                    )));
                }
            }
            live.insert(key.clone());

            let alive_path = path.join(ALIVE_LOCK_FILE);
            let open_res = File::options()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(&alive_path);
            let file = match open_res {
                Ok(f) => f,
                Err(e) => {
                    let _ = fs::remove_dir_all(&path);
                    live.remove(&key);
                    return Err(BlobError::Io(format!(
                        "创建实例存活锁文件 {} 失败: {e}",
                        alive_path.display()
                    )));
                }
            };
            if let Err(err) = file.try_lock() {
                drop(file);
                let _ = fs::remove_dir_all(&path);
                live.remove(&key);
                return Err(BlobError::Io(format!(
                    "锁定实例存活锁文件 {} 失败: {err:?}",
                    alive_path.display()
                )));
            }

            return Ok(Self {
                path,
                key,
                alive_lock: Some(file),
            });
        }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for InstanceTmpDir {
    fn drop(&mut self) {
        // 先释放 .alive 排他锁再删除实例目录，最后摘除进程内登记避免并发扫描误撞
        drop(self.alive_lock.take());
        let _ = fs::remove_dir_all(&self.path);
        lock_mutex(live_instance_tmp_dirs()).remove(&self.key);
    }
}

fn lock_mutex<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
        .unwrap_or(0)
}

/// 校验 64 位小写十六进制 BLAKE3 哈希格式，杜绝路径穿越。
pub fn validate_hash(hash: &str) -> Result<(), BlobError> {
    if hash.len() != 64
        || !hash
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(BlobError::InvalidHash(format!(
            "非法的 BLAKE3 哈希 `{hash}`（要求 64 位小写十六进制）"
        )));
    }
    Ok(())
}

fn normalize_mime(mime: &str) -> String {
    let trimmed = mime.trim();
    if trimmed.is_empty() {
        DEFAULT_MIME.to_string()
    } else {
        trimmed.to_string()
    }
}

fn sharded_file_path(root: &Path, hash: &str, suffix: &str) -> PathBuf {
    root.join(&hash[0..2])
        .join(&hash[2..4])
        .join(format!("{hash}{suffix}"))
}

fn rename_if_exists(src: &Path, dst: &Path, label: &str) -> Result<bool, BlobError> {
    match fs::rename(src, dst) {
        Ok(()) => Ok(true),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        Err(e) => Err(BlobError::Io(format!(
            "GC 移动{label}文件 {} 失败: {e}",
            src.display()
        ))),
    }
}

#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
struct PinKey {
    caller: String,
    owner: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DiskMeta {
    schema: u32,
    hash: String,
    size: u64,
    mime: String,
    compressed_size: u64,
    created_at_ms: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct DiskPins {
    schema: u32,
    pins: Vec<PinKey>,
}

#[derive(Debug, Clone)]
struct BlobEntry {
    size: u64,
    mime: String,
    compressed_size: u64,
    created_at_ms: u64,
    pins: BTreeSet<PinKey>,
    live_handles: usize,
}

impl BlobEntry {
    fn to_meta(&self, hash: &str) -> BlobMeta {
        BlobMeta {
            hash: hash.to_string(),
            size: self.size,
            mime: self.mime.clone(),
            compressed_size: self.compressed_size,
            created_at_ms: self.created_at_ms,
            pin_count: u32::try_from(self.pins.len()).unwrap_or(u32::MAX),
        }
    }
}

/// 活跃写入器配额 RAII 释放守卫，确保 `finish` 全过程持有配额并在任何返回路径仅归还一次。
struct ActiveWriterGuard<'a>(&'a AtomicUsize);

impl Drop for ActiveWriterGuard<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

struct WriteBackend {
    inner: WriteBackendInner,
}

enum WriteBackendInner {
    File(File),
    #[cfg(test)]
    Failing,
}

impl WriteBackend {
    fn from_file(file: File) -> Self {
        Self {
            inner: WriteBackendInner::File(file),
        }
    }

    fn into_file(self) -> Result<File, BlobError> {
        match self.inner {
            WriteBackendInner::File(file) => Ok(file),
            #[cfg(test)]
            WriteBackendInner::Failing => {
                Err(BlobError::Io("注入的写入后端无底层文件".to_string()))
            }
        }
    }
}

impl Write for WriteBackend {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match &mut self.inner {
            WriteBackendInner::File(file) => file.write(buf),
            #[cfg(test)]
            WriteBackendInner::Failing => Err(io::Error::other("模拟底层写入 I/O 失败")),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match &mut self.inner {
            WriteBackendInner::File(file) => file.flush(),
            #[cfg(test)]
            WriteBackendInner::Failing => Err(io::Error::other("模拟底层刷新 I/O 失败")),
        }
    }
}

#[derive(Default)]
struct StoreIndex {
    entries: HashMap<String, BlobEntry>,
    total_raw_bytes: u64,
}

/// 不可变内容寻址 Blob 持久化存储引擎。
pub struct BlobStore {
    cfg: BlobConfig,
    objects_dir: PathBuf,
    pins_dir: PathBuf,
    instance_tmp: InstanceTmpDir,
    next_seq: AtomicU64,
    active_writers: AtomicUsize,
    index: Mutex<StoreIndex>,
}

impl BlobStore {
    /// 打开或初始化指定存储目录，为本实例分配独立临时目录、安全清理崩溃残留并恢复索引。
    pub fn open(cfg: BlobConfig) -> Result<Arc<Self>, BlobError> {
        let objects_dir = cfg.storage_dir.join("objects");
        let pins_dir = cfg.storage_dir.join("pins");
        let tmp_dir = cfg.storage_dir.join("tmp");

        for dir in [&cfg.storage_dir, &objects_dir, &pins_dir, &tmp_dir] {
            fs::create_dir_all(dir)
                .map_err(|e| BlobError::Io(format!("创建存储目录 {} 失败: {e}", dir.display())))?;
        }

        // 进程内短锁 + OS 排他短锁包住租约分配、残留扫描与索引恢复，消除同/跨进程并发 open 的 TOCTOU 窗口
        let (instance_tmp, index) = {
            let _in_proc_guard = lock_mutex(open_process_lock());
            let open_lock_path = tmp_dir.join(OPEN_LOCK_FILE);
            let open_lock_file = File::options()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .open(&open_lock_path)
                .map_err(|e| {
                    BlobError::Io(format!(
                        "创建或打开并发打开协调锁 {} 失败: {e}",
                        open_lock_path.display()
                    ))
                })?;
            open_lock_file.lock().map_err(|e| {
                BlobError::Io(format!(
                    "获取并发打开协调锁 {} 失败: {e}",
                    open_lock_path.display()
                ))
            })?;

            // 先分配并锁定本实例专属临时子目录，再扫描存活实例与已失活残留
            let instance_tmp = InstanceTmpDir::acquire(&tmp_dir)?;
            let has_other_live_instance = cleanup_stale_tmp_dir(&tmp_dir, &instance_tmp.key)?;
            let allow_destructive_cleanup = !has_other_live_instance;

            let mut index = StoreIndex::default();
            recover_objects(&objects_dir, &mut index, allow_destructive_cleanup)?;
            recover_pins(&pins_dir, &mut index, allow_destructive_cleanup)?;
            (instance_tmp, index)
        };

        Ok(Arc::new(Self {
            cfg,
            objects_dir,
            pins_dir,
            instance_tmp,
            next_seq: AtomicU64::new(1),
            active_writers: AtomicUsize::new(0),
            index: Mutex::new(index),
        }))
    }

    pub fn storage_dir(&self) -> &Path {
        &self.cfg.storage_dir
    }

    pub fn config(&self) -> &BlobConfig {
        &self.cfg
    }

    fn object_zst_path(&self, hash: &str) -> PathBuf {
        sharded_file_path(&self.objects_dir, hash, ".zst")
    }

    fn object_meta_path(&self, hash: &str) -> PathBuf {
        sharded_file_path(&self.objects_dir, hash, ".meta.json")
    }

    fn pins_file_path(&self, hash: &str) -> PathBuf {
        sharded_file_path(&self.pins_dir, hash, ".pins.json")
    }

    fn next_tmp_path(&self, prefix: &str) -> PathBuf {
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        self.instance_tmp.path().join(format!("{prefix}-{seq}.tmp"))
    }

    /// 创建一个新的流式压缩写入会话。
    pub fn begin_write(self: &Arc<Self>) -> Result<WriteSession, BlobError> {
        // 原子预占活跃写入器配额
        loop {
            let cur = self.active_writers.load(Ordering::Acquire);
            if cur >= self.cfg.max_active_writers {
                return Err(BlobError::QuotaExceeded(format!(
                    "活跃写入器数量已达上限 {}",
                    self.cfg.max_active_writers
                )));
            }
            if self
                .active_writers
                .compare_exchange(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                break;
            }
        }

        let tmp_path = self.next_tmp_path("write");
        let file = match File::create(&tmp_path) {
            Ok(f) => f,
            Err(e) => {
                self.active_writers.fetch_sub(1, Ordering::AcqRel);
                return Err(BlobError::Io(format!(
                    "创建写入临时文件 {} 失败: {e}",
                    tmp_path.display()
                )));
            }
        };
        let encoder = match zstd::stream::write::Encoder::new(
            BufWriter::new(WriteBackend::from_file(file)),
            self.cfg.compression_level,
        ) {
            Ok(enc) => enc,
            Err(e) => {
                let _ = fs::remove_file(&tmp_path);
                self.active_writers.fetch_sub(1, Ordering::AcqRel);
                return Err(BlobError::Io(format!("初始化 zstd 编码器失败: {e}")));
            }
        };

        Ok(WriteSession {
            store: Arc::clone(self),
            tmp_path,
            encoder: Some(encoder),
            hasher: blake3::Hasher::new(),
            written_bytes: 0,
            closed: false,
        })
    }

    /// 打开已有 Blob 并递增内存活跃句柄计数（防止被并发 `gc` 回收）。
    pub fn open_handle(self: &Arc<Self>, hash: &str) -> Result<BlobHandle, BlobError> {
        validate_hash(hash)?;
        let mut idx = lock_mutex(&self.index);
        let Some(entry) = idx.entries.get_mut(hash) else {
            return Err(BlobError::NotFound(hash.to_string()));
        };
        let zst_path = self.object_zst_path(hash);
        if !zst_path.is_file() {
            return Err(BlobError::Corrupted(format!(
                "Blob `{hash}` 底层数据文件缺失: {}",
                zst_path.display()
            )));
        }
        entry.live_handles += 1;
        let meta = entry.to_meta(hash);
        Ok(BlobHandle {
            store: Arc::clone(self),
            hash: hash.to_string(),
            size: meta.size,
            mime: meta.mime,
            compressed_size: meta.compressed_size,
            created_at_ms: meta.created_at_ms,
            released: AtomicBool::new(false),
        })
    }

    /// 查询元信息快照，不增加活跃句柄计数。
    pub fn stat(&self, hash: &str) -> Result<BlobMeta, BlobError> {
        validate_hash(hash)?;
        let idx = lock_mutex(&self.index);
        let Some(entry) = idx.entries.get(hash) else {
            return Err(BlobError::NotFound(hash.to_string()));
        };
        Ok(entry.to_meta(hash))
    }

    /// 为指定 Blob 添加调用方命名空间下的持久 pin（同一 `(caller, owner)` 幂等）。
    pub fn pin(&self, hash: &str, caller: &str, owner: &str) -> Result<(), BlobError> {
        validate_hash(hash)?;
        if caller.trim().is_empty() {
            return Err(BlobError::InvalidArgument(
                "pin caller 不能为空".to_string(),
            ));
        }
        if owner.trim().is_empty() {
            return Err(BlobError::InvalidArgument("pin owner 不能为空".to_string()));
        }
        let key = PinKey {
            caller: caller.to_string(),
            owner: owner.to_string(),
        };
        let mut idx = lock_mutex(&self.index);
        let Some(entry) = idx.entries.get_mut(hash) else {
            return Err(BlobError::NotFound(hash.to_string()));
        };
        if !entry.pins.insert(key.clone()) {
            return Ok(());
        }
        if let Err(err) = self.persist_pins(hash, &entry.pins) {
            entry.pins.remove(&key);
            return Err(err);
        }
        Ok(())
    }

    /// 移除调用方命名空间下的指定 owner pin（Blob 不存在报错；该 owner 未 pin 时幂等成功）。
    pub fn unpin(&self, hash: &str, caller: &str, owner: &str) -> Result<(), BlobError> {
        validate_hash(hash)?;
        if caller.trim().is_empty() {
            return Err(BlobError::InvalidArgument(
                "unpin caller 不能为空".to_string(),
            ));
        }
        if owner.trim().is_empty() {
            return Err(BlobError::InvalidArgument(
                "unpin owner 不能为空".to_string(),
            ));
        }
        let key = PinKey {
            caller: caller.to_string(),
            owner: owner.to_string(),
        };
        let mut idx = lock_mutex(&self.index);
        let Some(entry) = idx.entries.get_mut(hash) else {
            return Err(BlobError::NotFound(hash.to_string()));
        };
        if !entry.pins.remove(&key) {
            return Ok(());
        }
        if let Err(err) = self.persist_pins(hash, &entry.pins) {
            entry.pins.insert(key);
            return Err(err);
        }
        Ok(())
    }

    /// 回收所有无持久 pin 且无活跃句柄的 Blob。
    ///
    /// 在索引锁内先将文件原子 `rename` 到 `tmp/` 并摘除条目，锁外再执行 `remove_file`，
    /// 彻底杜绝与同哈希并发重写的竞态。
    pub fn gc(&self, caller_name: &str, caller_key: &str) -> Result<GcReport, BlobError> {
        if !self.cfg.is_gc_allowed(caller_name, caller_key) {
            return Err(BlobError::PermissionDenied(format!(
                "调用方 `{caller_key}` 无权执行全局 Blob GC"
            )));
        }

        let mut staged_removals: Vec<PathBuf> = Vec::new();
        let mut removed_blobs = 0u64;
        let mut reclaimed_bytes = 0u64;
        let mut first_err: Option<BlobError> = None;

        {
            let mut idx = lock_mutex(&self.index);
            let candidates: Vec<String> = idx
                .entries
                .iter()
                .filter(|(_, e)| e.pins.is_empty() && e.live_handles == 0)
                .map(|(h, _)| h.clone())
                .collect();

            for hash in candidates {
                let zst = self.object_zst_path(&hash);
                let meta = self.object_meta_path(&hash);
                let pins = self.pins_file_path(&hash);
                let mut candidate_moves: Vec<(PathBuf, PathBuf)> = Vec::with_capacity(3);

                let targets = [
                    (zst, "gc-zst", "数据"),
                    (meta, "gc-meta", "元信息"),
                    (pins, "gc-pins", " pin "),
                ];
                for (orig, prefix, label) in targets {
                    let dst = self.next_tmp_path(prefix);
                    match rename_if_exists(&orig, &dst, label) {
                        Ok(true) => candidate_moves.push((orig, dst)),
                        Ok(false) => {}
                        Err(err) => {
                            // 回滚当前候选已移出的文件，避免索引与磁盘状态分裂
                            for (rollback_orig, rollback_dst) in candidate_moves.drain(..).rev() {
                                let _ = fs::rename(&rollback_dst, &rollback_orig);
                            }
                            first_err = Some(err);
                            break;
                        }
                    }
                }
                if first_err.is_some() {
                    break;
                }

                staged_removals.extend(candidate_moves.into_iter().map(|(_, dst)| dst));
                if let Some(removed) = idx.entries.remove(&hash) {
                    idx.total_raw_bytes = idx.total_raw_bytes.saturating_sub(removed.size);
                    removed_blobs = removed_blobs.saturating_add(1);
                    reclaimed_bytes = reclaimed_bytes.saturating_add(removed.compressed_size);
                }
            }
        }

        // 在锁外清理已移入 tmp/ 的文件
        for path in staged_removals {
            let _ = fs::remove_file(path);
        }

        if let Some(err) = first_err {
            return Err(err);
        }

        Ok(GcReport {
            removed_blobs,
            reclaimed_bytes,
        })
    }

    pub fn live_handle_count(&self, hash: &str) -> usize {
        lock_mutex(&self.index)
            .entries
            .get(hash)
            .map(|e| e.live_handles)
            .unwrap_or(0)
    }

    pub fn active_writer_count(&self) -> usize {
        self.active_writers.load(Ordering::Acquire)
    }

    fn decrement_live_handle(&self, hash: &str) {
        let mut idx = lock_mutex(&self.index);
        if let Some(entry) = idx.entries.get_mut(hash) {
            entry.live_handles = entry.live_handles.saturating_sub(1);
        }
    }

    fn commit_written(
        self: &Arc<Self>,
        tmp_path: PathBuf,
        hash: String,
        size: u64,
        compressed_size: u64,
        mime: String,
    ) -> Result<BlobHandle, BlobError> {
        let mut idx = lock_mutex(&self.index);
        let zst_path = self.object_zst_path(&hash);
        if idx.entries.contains_key(&hash) {
            // 内容寻址命中去重：若底层 .zst 意外缺失则原子补回并修正 compressed_size，否则丢弃重复临时文件
            let healed_compressed_size = if !zst_path.is_file() {
                if let Some(parent) = zst_path.parent() {
                    fs::create_dir_all(parent).map_err(|e| {
                        let _ = fs::remove_file(&tmp_path);
                        BlobError::Io(format!("创建分片目录 {} 失败: {e}", parent.display()))
                    })?;
                }
                fs::rename(&tmp_path, &zst_path).map_err(|e| {
                    let _ = fs::remove_file(&tmp_path);
                    BlobError::Io(format!(
                        "自愈补回 Blob 文件 {} 失败: {e}",
                        zst_path.display()
                    ))
                })?;
                Some(compressed_size)
            } else {
                let _ = fs::remove_file(&tmp_path);
                None
            };
            let existing = idx.entries.get_mut(&hash).expect("已确认索引条目存在");
            if let Some(new_compressed_size) = healed_compressed_size {
                existing.compressed_size = new_compressed_size;
                let disk_meta = DiskMeta {
                    schema: META_SCHEMA_VERSION,
                    hash: hash.clone(),
                    size: existing.size,
                    mime: existing.mime.clone(),
                    compressed_size: new_compressed_size,
                    created_at_ms: existing.created_at_ms,
                };
                // 尽量同步持久化修正后的 compressed_size，不阻断已完成的 .zst 自愈
                let _ = self.write_json_atomic(&self.object_meta_path(&hash), &disk_meta);
            }
            existing.live_handles += 1;
            let meta = existing.to_meta(&hash);
            return Ok(BlobHandle {
                store: Arc::clone(self),
                hash,
                size: meta.size,
                mime: meta.mime,
                compressed_size: meta.compressed_size,
                created_at_ms: meta.created_at_ms,
                released: AtomicBool::new(false),
            });
        }

        if let Some(limit) = self.cfg.max_total_bytes {
            let projected = idx.total_raw_bytes.checked_add(size).ok_or_else(|| {
                let _ = fs::remove_file(&tmp_path);
                BlobError::QuotaExceeded(format!("存储总大小累计溢出，超过配额上限 {limit} 字节"))
            })?;
            if projected > limit {
                let _ = fs::remove_file(&tmp_path);
                return Err(BlobError::QuotaExceeded(format!(
                    "存储总大小将达到 {projected} 字节，超过配额上限 {limit} 字节"
                )));
            }
        }

        let meta_path = self.object_meta_path(&hash);
        if let Some(parent) = zst_path.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                let _ = fs::remove_file(&tmp_path);
                BlobError::Io(format!("创建分片目录 {} 失败: {e}", parent.display()))
            })?;
        }

        fs::rename(&tmp_path, &zst_path).map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            BlobError::Io(format!(
                "原子落盘 Blob 文件 {} 失败: {e}",
                zst_path.display()
            ))
        })?;

        let created_at_ms = now_ms();
        let disk_meta = DiskMeta {
            schema: META_SCHEMA_VERSION,
            hash: hash.clone(),
            size,
            mime: mime.clone(),
            compressed_size,
            created_at_ms,
        };
        if let Err(err) = self.write_json_atomic(&meta_path, &disk_meta) {
            // 元信息落盘失败时立即回滚已移动的 .zst，避免污染 objects/
            let _ = fs::remove_file(&zst_path);
            return Err(err);
        }

        idx.total_raw_bytes = idx.total_raw_bytes.saturating_add(size);
        idx.entries.insert(
            hash.clone(),
            BlobEntry {
                size,
                mime: mime.clone(),
                compressed_size,
                created_at_ms,
                pins: BTreeSet::new(),
                live_handles: 1,
            },
        );

        Ok(BlobHandle {
            store: Arc::clone(self),
            hash,
            size,
            mime,
            compressed_size,
            created_at_ms,
            released: AtomicBool::new(false),
        })
    }

    fn persist_pins(&self, hash: &str, pins: &BTreeSet<PinKey>) -> Result<(), BlobError> {
        let path = self.pins_file_path(hash);
        if pins.is_empty() {
            match fs::remove_file(&path) {
                Ok(()) => return Ok(()),
                Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
                Err(e) => {
                    return Err(BlobError::Io(format!(
                        "删除空 pin 文件 {} 失败: {e}",
                        path.display()
                    )));
                }
            }
        }
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|e| {
                BlobError::Io(format!("创建 pin 分片目录 {} 失败: {e}", parent.display()))
            })?;
        }
        let disk = DiskPins {
            schema: PINS_SCHEMA_VERSION,
            pins: pins.iter().cloned().collect(),
        };
        self.write_json_atomic(&path, &disk)
    }

    fn write_json_atomic<T: Serialize>(&self, target: &Path, val: &T) -> Result<(), BlobError> {
        let encoded = serde_json::to_vec(val)
            .map_err(|e| BlobError::Io(format!("序列化 JSON 元数据失败: {e}")))?;
        let tmp = self.next_tmp_path("json");
        let mut file = File::create(&tmp).map_err(|e| {
            BlobError::Io(format!("创建临时元数据文件 {} 失败: {e}", tmp.display()))
        })?;
        file.write_all(&encoded)
            .and_then(|()| file.flush())
            .map_err(|e| {
                let _ = fs::remove_file(&tmp);
                BlobError::Io(format!("写入元数据文件 {} 失败: {e}", tmp.display()))
            })?;
        if self.cfg.fsync {
            file.sync_all().map_err(|e| {
                let _ = fs::remove_file(&tmp);
                BlobError::Io(format!("fsync 元数据文件 {} 失败: {e}", tmp.display()))
            })?;
        }
        drop(file);
        fs::rename(&tmp, target).map_err(|e| {
            let _ = fs::remove_file(&tmp);
            BlobError::Io(format!("原子替换元数据文件 {} 失败: {e}", target.display()))
        })
    }
}

/// 单个正在进行的流式分块写入会话；未提交即丢弃时自动删除临时文件并归还活跃写入器配额。
pub struct WriteSession {
    store: Arc<BlobStore>,
    tmp_path: PathBuf,
    encoder: Option<zstd::stream::write::Encoder<'static, BufWriter<WriteBackend>>>,
    hasher: blake3::Hasher,
    written_bytes: u64,
    closed: bool,
}

impl WriteSession {
    /// 追加写入一块原始字节。
    pub fn write_chunk(&mut self, chunk: &[u8]) -> Result<(), BlobError> {
        if self.closed {
            return Err(BlobError::WriterClosed);
        }
        let max_chunk = self.store.cfg.max_write_chunk_size;
        if chunk.len() > max_chunk {
            return Err(BlobError::ChunkTooLarge(max_chunk as u64));
        }
        let chunk_len = chunk.len() as u64;
        let next_total = self.written_bytes.checked_add(chunk_len).ok_or_else(|| {
            BlobError::QuotaExceeded(format!(
                "单 Blob 大小累计溢出，超过上限 {} 字节",
                self.store.cfg.max_blob_size
            ))
        })?;
        if next_total > self.store.cfg.max_blob_size {
            return Err(BlobError::QuotaExceeded(format!(
                "单 Blob 大小将达到 {next_total} 字节，超过上限 {} 字节",
                self.store.cfg.max_blob_size
            )));
        }
        if chunk.is_empty() {
            return Ok(());
        }
        let Some(enc) = self.encoder.as_mut() else {
            return Err(BlobError::WriterClosed);
        };
        if let Err(e) = enc.write_all(chunk) {
            // 底层写入一旦失败，临时文件与 zstd 流状态不再可信，立即中止并封锁会话
            self.abort();
            return Err(BlobError::Io(format!("写入压缩临时文件失败: {e}")));
        }
        self.hasher.update(chunk);
        self.written_bytes = next_total;
        Ok(())
    }

    pub fn written_bytes(&self) -> u64 {
        self.written_bytes
    }

    /// 刷盘、计算 BLAKE3 摘要并原子落盘去重，返回受 `live_handles` 保护的只读 `BlobHandle`。
    pub fn finish(mut self, mime: &str) -> Result<BlobHandle, BlobError> {
        if self.closed {
            return Err(BlobError::WriterClosed);
        }
        self.closed = true;
        // 在整个刷盘、同步与提交落盘完成前保持配额占用，避免高并发突破上限
        let _writer_guard = ActiveWriterGuard(&self.store.active_writers);

        let Some(enc) = self.encoder.take() else {
            let _ = fs::remove_file(&self.tmp_path);
            return Err(BlobError::WriterClosed);
        };
        let mut bw = enc.finish().map_err(|e| {
            let _ = fs::remove_file(&self.tmp_path);
            BlobError::Io(format!("结束 zstd 压缩帧失败: {e}"))
        })?;
        bw.flush().map_err(|e| {
            let _ = fs::remove_file(&self.tmp_path);
            BlobError::Io(format!("刷新写入缓冲失败: {e}"))
        })?;
        let backend = bw.into_inner().map_err(|e| {
            let _ = fs::remove_file(&self.tmp_path);
            BlobError::Io(format!("释放写入缓冲失败: {}", e.into_error()))
        })?;
        let file = match backend.into_file() {
            Ok(f) => f,
            Err(err) => {
                let _ = fs::remove_file(&self.tmp_path);
                return Err(err);
            }
        };
        if self.store.cfg.fsync {
            file.sync_all().map_err(|e| {
                let _ = fs::remove_file(&self.tmp_path);
                BlobError::Io(format!("fsync 临时文件失败: {e}"))
            })?;
        }
        let compressed_size = file.metadata().map(|m| m.len()).map_err(|e| {
            let _ = fs::remove_file(&self.tmp_path);
            BlobError::Io(format!("读取压缩文件长度失败: {e}"))
        })?;
        drop(file);

        let hash = self.hasher.finalize().to_hex().to_string();
        let mime = normalize_mime(mime);
        let tmp_path = std::mem::take(&mut self.tmp_path);
        self.store
            .commit_written(tmp_path, hash, self.written_bytes, compressed_size, mime)
    }

    /// 显式中止写入并立即清理临时文件（幂等）。
    pub fn abort(&mut self) {
        if self.closed {
            return;
        }
        self.closed = true;
        self.encoder.take();
        if !self.tmp_path.as_os_str().is_empty() {
            let _ = fs::remove_file(&self.tmp_path);
        }
        self.store.active_writers.fetch_sub(1, Ordering::AcqRel);
    }
}

impl Drop for WriteSession {
    fn drop(&mut self) {
        self.abort();
    }
}

/// 指向已落盘不可变 Blob 的活跃内存租约，释放时幂等递减 `live_handles`。
pub struct BlobHandle {
    store: Arc<BlobStore>,
    hash: String,
    size: u64,
    mime: String,
    compressed_size: u64,
    created_at_ms: u64,
    released: AtomicBool,
}

impl BlobHandle {
    pub fn meta(&self) -> BlobMeta {
        let pin_count = self
            .store
            .stat(&self.hash)
            .map(|m| m.pin_count)
            .unwrap_or(0);
        BlobMeta {
            hash: self.hash.clone(),
            size: self.size,
            mime: self.mime.clone(),
            compressed_size: self.compressed_size,
            created_at_ms: self.created_at_ms,
            pin_count,
        }
    }

    pub fn hash(&self) -> &str {
        &self.hash
    }

    pub fn size(&self) -> u64 {
        self.size
    }

    pub fn mime(&self) -> &str {
        &self.mime
    }

    pub fn object_path(&self) -> PathBuf {
        self.store.object_zst_path(&self.hash)
    }

    pub fn store(&self) -> &Arc<BlobStore> {
        &self.store
    }

    /// 校验读取区间 `[offset, offset + len)` 并返回实际需读取的字节数。
    pub fn validate_read_range(&self, offset: u64, len: Option<u64>) -> Result<u64, BlobError> {
        if offset > self.size {
            return Err(BlobError::InvalidArgument(format!(
                "读取偏移量 offset={offset} 超出 Blob 大小 {}",
                self.size
            )));
        }
        let avail = self.size - offset;
        let actual = match len {
            Some(requested) => requested.min(avail),
            None => avail,
        };
        debug_assert!(offset
            .checked_add(actual)
            .is_some_and(|end| end <= self.size));
        Ok(actual)
    }

    /// 显式释放句柄租约（`$release` 回调入口，幂等）。
    pub fn release(&self) {
        if !self.released.swap(true, Ordering::AcqRel) {
            self.store.decrement_live_handle(&self.hash);
        }
    }
}

impl Drop for BlobHandle {
    fn drop(&mut self) {
        self.release();
    }
}

fn cleanup_stale_tmp_dir(tmp_root: &Path, self_key: &Path) -> Result<bool, BlobError> {
    let base_key = canonical_or_self(tmp_root);
    let entries = fs::read_dir(tmp_root)
        .map_err(|e| BlobError::Io(format!("读取临时目录 {} 失败: {e}", tmp_root.display())))?;
    let mut has_other_live_instance = false;
    let mut stale_dirs = Vec::new();
    let mut top_level_leftovers = Vec::new();

    for entry in entries {
        let entry = entry.map_err(|e| BlobError::Io(format!("遍历临时目录失败: {e}")))?;
        let file_type = entry
            .file_type()
            .map_err(|e| BlobError::Io(format!("读取临时目录项类型失败: {e}")))?;
        let path = entry.path();
        let name = entry.file_name();
        let name_str = name.to_string_lossy();

        // 跳过协调锁文件本身（严禁 unlink 导致跨进程锁失效）
        if name_str == OPEN_LOCK_FILE {
            continue;
        }

        if file_type.is_dir() && name_str.starts_with(INSTANCE_TMP_PREFIX) {
            let key = base_key.join(&name);
            if key == self_key {
                continue;
            }
            // 持有进程内锁检查存活集合；同进程活跃实例直接跳过，并标记存在其他存活实例
            let is_live_in_process = lock_mutex(live_instance_tmp_dirs()).contains(&key);
            if is_live_in_process {
                has_other_live_instance = true;
                continue;
            }
            let alive_path = path.join(ALIVE_LOCK_FILE);
            let can_remove = match File::options().read(true).write(true).open(&alive_path) {
                Ok(file) => match file.try_lock() {
                    Ok(()) => {
                        // 成功抢到排他锁说明原进程已退出，释放锁后安全清理残留目录
                        drop(file);
                        true
                    }
                    Err(TryLockError::WouldBlock) => {
                        has_other_live_instance = true;
                        false
                    }
                    Err(TryLockError::Error(_)) => {
                        // 非明确失活时保守视为可能存活，禁止破坏性清理
                        has_other_live_instance = true;
                        false
                    }
                },
                Err(e) if e.kind() == io::ErrorKind::NotFound => true,
                // 权限等非 NotFound 错误采用保守策略跳过并禁止破坏性清理
                Err(_) => {
                    has_other_live_instance = true;
                    false
                }
            };
            if can_remove {
                stale_dirs.push(path);
            }
            continue;
        }

        // 先暂存顶层非 inst-* 项，待确认无其他存活实例后再统一清理
        top_level_leftovers.push((path, file_type.is_dir()));
    }

    for path in stale_dirs {
        let _ = fs::remove_dir_all(&path);
    }

    // 仅当不存在其他存活实例时才清理 tmp/ 顶层散落遗留文件，避免误伤并发写入
    if !has_other_live_instance {
        for (path, is_dir) in top_level_leftovers {
            if is_dir {
                let _ = fs::remove_dir_all(&path);
            } else {
                let _ = fs::remove_file(&path);
            }
        }
    }
    Ok(has_other_live_instance)
}

fn walk_files(root: &Path, out: &mut Vec<PathBuf>) -> Result<(), BlobError> {
    if !root.exists() {
        return Ok(());
    }
    let entries = fs::read_dir(root)
        .map_err(|e| BlobError::Io(format!("读取目录 {} 失败: {e}", root.display())))?;
    for entry in entries {
        let entry = entry.map_err(|e| BlobError::Io(format!("遍历目录失败: {e}")))?;
        let file_type = entry
            .file_type()
            .map_err(|e| BlobError::Io(format!("读取目录项类型失败: {e}")))?;
        // 跳过符号链接，防止目录符号链接环引发无限递归
        if file_type.is_symlink() {
            continue;
        }
        let path = entry.path();
        if file_type.is_dir() {
            walk_files(&path, out)?;
        } else if file_type.is_file() {
            out.push(path);
        }
    }
    Ok(())
}

fn recover_objects(
    objects_dir: &Path,
    index: &mut StoreIndex,
    allow_destructive_cleanup: bool,
) -> Result<(), BlobError> {
    let mut files = Vec::new();
    walk_files(objects_dir, &mut files)?;

    let mut zst_files: Vec<PathBuf> = Vec::new();
    for path in files {
        let Some(name) = path.file_name().and_then(|s| s.to_str()) else {
            continue;
        };
        if let Some(hash) = name.strip_suffix(".meta.json") {
            if validate_hash(hash).is_err()
                || path != sharded_file_path(objects_dir, hash, ".meta.json")
            {
                if allow_destructive_cleanup {
                    let _ = fs::remove_file(&path);
                }
                continue;
            }
            let zst = path.with_file_name(format!("{hash}.zst"));
            match fs::metadata(&zst) {
                Ok(m) if m.is_file() => {}
                Ok(_) => {
                    if allow_destructive_cleanup {
                        let _ = fs::remove_file(&path);
                    }
                    continue;
                }
                Err(e) if e.kind() == io::ErrorKind::NotFound => {
                    if allow_destructive_cleanup {
                        let _ = fs::remove_file(&path);
                    }
                    continue;
                }
                Err(e) => {
                    return Err(BlobError::Io(format!(
                        "读取对象数据文件元信息 {} 失败: {e}",
                        zst.display()
                    )));
                }
            }
            let raw = match fs::read(&path) {
                Ok(b) => b,
                Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
                Err(e) => {
                    // 底层读取错误 fail-closed，避免误删不可读 .meta.json 并级联删除 .zst
                    return Err(BlobError::Io(format!(
                        "读取对象元信息文件 {} 失败: {e}",
                        path.display()
                    )));
                }
            };
            let parsed: DiskMeta = match serde_json::from_slice::<DiskMeta>(&raw) {
                Ok(m) if m.schema == META_SCHEMA_VERSION && m.hash == hash => m,
                _ => {
                    if allow_destructive_cleanup {
                        let _ = fs::remove_file(&path);
                    }
                    continue;
                }
            };
            index.total_raw_bytes = index.total_raw_bytes.saturating_add(parsed.size);
            index.entries.insert(
                parsed.hash,
                BlobEntry {
                    size: parsed.size,
                    mime: parsed.mime,
                    compressed_size: parsed.compressed_size,
                    created_at_ms: parsed.created_at_ms,
                    pins: BTreeSet::new(),
                    live_handles: 0,
                },
            );
        } else if name.ends_with(".zst") {
            zst_files.push(path);
        } else if allow_destructive_cleanup {
            // 仅在无其他存活实例的冷启动阶段清理残留 .meta.json.tmp 或未知孤儿文件
            let _ = fs::remove_file(&path);
        }
    }

    // 仅在无其他存活实例时清理缺少配对 .meta.json 或分片位置非法的孤儿 .zst 文件
    if allow_destructive_cleanup {
        for zst in zst_files {
            let Some(hash) = zst
                .file_name()
                .and_then(|s| s.to_str())
                .and_then(|s| s.strip_suffix(".zst"))
            else {
                let _ = fs::remove_file(&zst);
                continue;
            };
            if validate_hash(hash).is_err()
                || zst != sharded_file_path(objects_dir, hash, ".zst")
                || !index.entries.contains_key(hash)
            {
                let _ = fs::remove_file(&zst);
            }
        }
    }
    Ok(())
}

fn recover_pins(
    pins_dir: &Path,
    index: &mut StoreIndex,
    allow_destructive_cleanup: bool,
) -> Result<(), BlobError> {
    let mut files = Vec::new();
    walk_files(pins_dir, &mut files)?;

    for path in files {
        let Some(hash) = path
            .file_name()
            .and_then(|s| s.to_str())
            .and_then(|s| s.strip_suffix(".pins.json"))
        else {
            if allow_destructive_cleanup {
                let _ = fs::remove_file(&path);
            }
            continue;
        };
        if validate_hash(hash).is_err() || path != sharded_file_path(pins_dir, hash, ".pins.json") {
            if allow_destructive_cleanup {
                let _ = fs::remove_file(&path);
            }
            continue;
        }
        let Some(entry) = index.entries.get_mut(hash) else {
            // 存在其他存活实例时可能是其刚提交并 pin 的对象，严禁误删
            if allow_destructive_cleanup {
                let _ = fs::remove_file(&path);
            }
            continue;
        };
        let raw = match fs::read(&path) {
            Ok(b) => b,
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => {
                // 底层读取错误 fail-closed，避免丢失内存 pin 导致后续 gc 误回收有效对象
                return Err(BlobError::Io(format!(
                    "读取 pin 文件 {} 失败: {e}",
                    path.display()
                )));
            }
        };
        match serde_json::from_slice::<DiskPins>(&raw) {
            Ok(parsed) if parsed.schema == PINS_SCHEMA_VERSION => {
                entry.pins.extend(parsed.pins);
            }
            _ => {
                // 仅在冷启动无其他存活实例时清理损坏或版本不匹配的 .pins.json
                if allow_destructive_cleanup {
                    let _ = fs::remove_file(&path);
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Read;

    fn test_config(dir: &Path) -> BlobConfig {
        BlobConfig::from_toml_bytes(
            format!("storage_dir = {:?}\n", dir).as_bytes(),
            |_| None,
            dir,
        )
        .unwrap()
    }

    #[test]
    fn write_dedup_pin_unpin_live_handle_protection_gc_and_restart_recovery() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("blobs");
        let store = BlobStore::open(test_config(&root)).unwrap();

        // 1) 分块流式写入并校验 BLAKE3 哈希与 zstd 压缩落盘
        let payload: Vec<u8> = (0..(512 * 1024)).map(|i| ((i * 31) % 251) as u8).collect();
        let expected_hash = blake3::hash(&payload).to_hex().to_string();

        let mut w1 = store.begin_write().unwrap();
        assert_eq!(store.active_writer_count(), 1);
        for chunk in payload.chunks(64 * 1024) {
            w1.write_chunk(chunk).unwrap();
        }
        assert_eq!(w1.written_bytes(), payload.len() as u64);
        let h1 = w1.finish("application/octet-stream").unwrap();
        assert_eq!(store.active_writer_count(), 0);
        assert_eq!(h1.hash(), expected_hash);
        assert_eq!(h1.size(), payload.len() as u64);
        assert_eq!(store.live_handle_count(&expected_hash), 1);

        // 解压读取文件校验内容逐字节一致
        let file = std::fs::File::open(h1.object_path()).unwrap();
        let mut decoder = zstd::stream::read::Decoder::new(file).unwrap();
        let mut decoded = Vec::new();
        decoder.read_to_end(&mut decoded).unwrap();
        assert_eq!(decoded, payload);

        // 2) 内容寻址去重：写入相同内容不覆盖元信息，只递增活跃句柄计数
        let mut w2 = store.begin_write().unwrap();
        w2.write_chunk(&payload).unwrap();
        let h2 = w2.finish("text/plain").unwrap();
        assert_eq!(h2.hash(), expected_hash);
        assert_eq!(h2.mime(), "application/octet-stream");
        assert_eq!(store.live_handle_count(&expected_hash), 2);

        // 3) 即使未 pin，只要仍有活跃 BlobHandle，gc 绝不能删除对象
        let report_busy = store.gc("host", "host").unwrap();
        assert_eq!(report_busy.removed_blobs, 0);

        // 4) pin 命名空间隔离：plugin.a 与 plugin.b 各自 pin，plugin.a 无法 unpin plugin.b
        store.pin(&expected_hash, "plugin.a", "s1").unwrap();
        store.pin(&expected_hash, "plugin.a", "s1").unwrap(); // 幂等
        store.pin(&expected_hash, "plugin.b", "s1").unwrap();
        assert_eq!(store.stat(&expected_hash).unwrap().pin_count, 2);

        store.unpin(&expected_hash, "plugin.a", "s1").unwrap();
        assert_eq!(store.stat(&expected_hash).unwrap().pin_count, 1);

        // 释放全部内存句柄并关闭旧实例以模拟重启存储引擎：对象与 plugin.b 的 pin 必须完整恢复
        drop(h1);
        drop(h2);
        assert_eq!(store.live_handle_count(&expected_hash), 0);
        drop(store);

        // 制造残留 tmp 文件，验证冷启动恢复自动清理
        std::fs::write(root.join("tmp/stale.tmp"), b"orphan").unwrap();
        let reopened = BlobStore::open(test_config(&root)).unwrap();
        assert!(!root.join("tmp/stale.tmp").exists());
        assert_eq!(reopened.stat(&expected_hash).unwrap().pin_count, 1);

        // 仍有 pin 时 gc 不回收；非管理员调 gc 被拒绝
        assert!(matches!(
            reopened.gc("plugin.a", "plugin.a#pub1"),
            Err(BlobError::PermissionDenied(_))
        ));
        assert_eq!(reopened.gc("host", "host").unwrap().removed_blobs, 0);

        // 解除最后一个 pin 后，gc 彻底回收并释放磁盘空间
        reopened.unpin(&expected_hash, "plugin.b", "s1").unwrap();
        let rep = reopened.gc("host", "host").unwrap();
        assert_eq!(rep.removed_blobs, 1);
        assert!(rep.reclaimed_bytes > 0);
        assert!(matches!(
            reopened.stat(&expected_hash),
            Err(BlobError::NotFound(_))
        ));
    }

    #[test]
    fn abandoned_writer_cleans_up_temp_file_and_enforces_chunk_and_quota_limits() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("blobs");
        let cfg = BlobConfig::from_toml_bytes(
            format!(
                "storage_dir = {:?}\nmax_write_chunk_size = 2048\nmax_blob_size = 4096\nmax_total_bytes = 5000\nmax_active_writers = 1\n",
                root
            )
            .as_bytes(),
            |_| None,
            tmp.path(),
        )
        .unwrap();
        let store = BlobStore::open(cfg).unwrap();

        let mut w1 = store.begin_write().unwrap();
        // 并发 writer 超限
        assert!(matches!(
            store.begin_write(),
            Err(BlobError::QuotaExceeded(_))
        ));
        // 单块超限
        assert!(matches!(
            w1.write_chunk(&vec![1u8; 2049]),
            Err(BlobError::ChunkTooLarge(2048))
        ));
        // 写入合法块后直接 drop（模拟调用方崩溃未调 finish）
        w1.write_chunk(&vec![7u8; 1024]).unwrap();
        drop(w1);

        assert_eq!(store.active_writer_count(), 0);
        let tmp_entries: Vec<_> = std::fs::read_dir(store.instance_tmp.path())
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
            .into_iter()
            .filter(|e| e.file_name() != ALIVE_LOCK_FILE)
            .collect();
        assert!(tmp_entries.is_empty(), "遗弃的 writer 临时文件必须立即清理");

        // 超过 max_blob_size
        let mut w2 = store.begin_write().unwrap();
        w2.write_chunk(&vec![1u8; 2048]).unwrap();
        w2.write_chunk(&vec![2u8; 2048]).unwrap();
        assert!(matches!(
            w2.write_chunk(&[3u8]),
            Err(BlobError::QuotaExceeded(_))
        ));
        let h_ok = w2.finish("application/octet-stream").unwrap();
        drop(h_ok);

        // 超过 max_total_bytes（已占 4096，再写 1000 超过 5000）
        let mut w3 = store.begin_write().unwrap();
        w3.write_chunk(&vec![9u8; 1000]).unwrap();
        assert!(matches!(
            w3.finish("application/octet-stream"),
            Err(BlobError::QuotaExceeded(_))
        ));
    }

    #[test]
    fn finish_rolls_back_orphan_zst_when_meta_write_fails() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("blobs");
        let store = BlobStore::open(test_config(&root)).unwrap();

        let payload = b"rollback-on-meta-failure".to_vec();
        let hash = blake3::hash(&payload).to_hex().to_string();
        let shard = root.join("objects").join(&hash[0..2]).join(&hash[2..4]);
        let meta_blocker = shard.join(format!("{hash}.meta.json"));
        let zst_path = shard.join(format!("{hash}.zst"));
        // 预先将 .meta.json 路径占为目录，确定性触发原子 rename 失败
        std::fs::create_dir_all(&meta_blocker).unwrap();

        let mut writer = store.begin_write().unwrap();
        writer.write_chunk(&payload).unwrap();
        assert!(matches!(
            writer.finish("application/octet-stream"),
            Err(BlobError::Io(_))
        ));
        assert!(!zst_path.exists(), "meta 写盘失败时必须回滚删除孤儿 .zst");
        assert!(matches!(store.stat(&hash), Err(BlobError::NotFound(_))));
        assert_eq!(store.active_writer_count(), 0);
    }

    #[test]
    fn recovery_cleans_corrupted_and_orphan_files_without_failing_open() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("blobs");
        let store = BlobStore::open(test_config(&root)).unwrap();

        // 先写入两个合法对象（第一个带有效 pin，第二个后续植入损坏 .pins.json）
        let valid_payload = b"valid-blob-survives-recovery".to_vec();
        let valid_hash = blake3::hash(&valid_payload).to_hex().to_string();
        let mut w = store.begin_write().unwrap();
        w.write_chunk(&valid_payload).unwrap();
        let h = w.finish("text/plain").unwrap();
        store.pin(&valid_hash, "plugin.a", "keep").unwrap();
        drop(h);

        let valid_payload_2 = b"valid-blob-with-corrupt-pins".to_vec();
        let valid_hash_2 = blake3::hash(&valid_payload_2).to_hex().to_string();
        let mut w2 = store.begin_write().unwrap();
        w2.write_chunk(&valid_payload_2).unwrap();
        let h2 = w2.finish("text/plain").unwrap();
        drop(h2);
        drop(store);

        // 制造孤儿 .zst、.meta.json.tmp、损坏 .meta.json、孤儿 .pins.json、损坏 .pins.json
        let orphan_hash = blake3::hash(b"orphan").to_hex().to_string();
        let orphan_obj_dir = sharded_file_path(&root.join("objects"), &orphan_hash, "")
            .parent()
            .unwrap()
            .to_path_buf();
        let orphan_pin_dir = sharded_file_path(&root.join("pins"), &orphan_hash, "")
            .parent()
            .unwrap()
            .to_path_buf();
        std::fs::create_dir_all(&orphan_obj_dir).unwrap();
        std::fs::create_dir_all(&orphan_pin_dir).unwrap();
        let orphan_zst = orphan_obj_dir.join(format!("{orphan_hash}.zst"));
        let meta_tmp = orphan_obj_dir.join(format!("{orphan_hash}.meta.json.tmp"));
        let orphan_pins = orphan_pin_dir.join(format!("{orphan_hash}.pins.json"));
        std::fs::write(&orphan_zst, b"orphan-zst").unwrap();
        std::fs::write(&meta_tmp, b"partial-meta").unwrap();
        std::fs::write(&orphan_pins, b"[]").unwrap();

        let bad_meta_hash = blake3::hash(b"bad-meta").to_hex().to_string();
        let bad_meta_dir = sharded_file_path(&root.join("objects"), &bad_meta_hash, "")
            .parent()
            .unwrap()
            .to_path_buf();
        std::fs::create_dir_all(&bad_meta_dir).unwrap();
        let bad_meta_zst = bad_meta_dir.join(format!("{bad_meta_hash}.zst"));
        let bad_meta_json = bad_meta_dir.join(format!("{bad_meta_hash}.meta.json"));
        std::fs::write(&bad_meta_zst, b"zst-with-bad-meta").unwrap();
        std::fs::write(&bad_meta_json, b"{not-json").unwrap();

        let corrupt_pin_file = sharded_file_path(&root.join("pins"), &valid_hash_2, ".pins.json");
        std::fs::create_dir_all(corrupt_pin_file.parent().unwrap()).unwrap();
        std::fs::write(&corrupt_pin_file, b"{corrupt").unwrap();

        let reopened = BlobStore::open(test_config(&root)).unwrap();
        assert!(!orphan_zst.exists());
        assert!(!meta_tmp.exists());
        assert!(!orphan_pins.exists());
        assert!(!bad_meta_zst.exists());
        assert!(!bad_meta_json.exists());
        assert!(!corrupt_pin_file.exists());
        assert_eq!(reopened.stat(&valid_hash).unwrap().pin_count, 1);
        assert_eq!(reopened.stat(&valid_hash_2).unwrap().pin_count, 0);
    }

    #[test]
    fn validate_read_range_and_hash_boundaries() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("blobs");
        let store = BlobStore::open(test_config(&root)).unwrap();

        assert!(matches!(
            validate_hash("../etc/passwd"),
            Err(BlobError::InvalidHash(_))
        ));
        assert!(matches!(
            validate_hash(&"A".repeat(64)),
            Err(BlobError::InvalidHash(_))
        ));
        assert!(matches!(
            validate_hash(&"a".repeat(63)),
            Err(BlobError::InvalidHash(_))
        ));

        let mut w = store.begin_write().unwrap();
        w.write_chunk(b"0123456789").unwrap();
        let h = w.finish("text/plain").unwrap();

        assert_eq!(h.validate_read_range(0, None).unwrap(), 10);
        assert_eq!(h.validate_read_range(4, None).unwrap(), 6);
        assert_eq!(h.validate_read_range(4, Some(3)).unwrap(), 3);
        assert_eq!(h.validate_read_range(4, Some(u64::MAX)).unwrap(), 6);
        assert_eq!(h.validate_read_range(10, None).unwrap(), 0);
        assert_eq!(h.validate_read_range(10, Some(5)).unwrap(), 0);
        assert!(matches!(
            h.validate_read_range(11, Some(1)),
            Err(BlobError::InvalidArgument(_))
        ));
    }

    #[test]
    fn write_chunk_io_error_aborts_and_seals_session() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("blobs");
        let store = BlobStore::open(test_config(&root)).unwrap();

        let mut writer = store.begin_write().unwrap();
        assert_eq!(store.active_writer_count(), 1);
        assert!(writer.tmp_path.exists());

        // 替换为注入失败的写入后端，触发底层 write_all 返回 Err
        writer.encoder = Some(
            zstd::stream::write::Encoder::new(
                BufWriter::new(WriteBackend {
                    inner: WriteBackendInner::Failing,
                }),
                store.cfg.compression_level,
            )
            .unwrap(),
        );
        // 构造高熵不可压缩数据并分块写入，确保 zstd 刷向底层 WriteBackend 并触发错误
        let mut state = 0x9e37_79b9_7f4a_7c15u64;
        let payload: Vec<u8> = (0..(1024 * 1024))
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                state as u8
            })
            .collect();
        let err = payload
            .chunks(256 * 1024)
            .find_map(|chunk| writer.write_chunk(chunk).err());
        assert!(matches!(err, Some(BlobError::Io(_))));

        assert_eq!(store.active_writer_count(), 0);
        let tmp_entries: Vec<_> = std::fs::read_dir(store.instance_tmp.path())
            .unwrap()
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
            .into_iter()
            .filter(|e| e.file_name() != ALIVE_LOCK_FILE)
            .collect();
        assert!(tmp_entries.is_empty(), "写入失败后临时文件必须立即删除");
        assert!(matches!(
            writer.write_chunk(b"after-error"),
            Err(BlobError::WriterClosed)
        ));
        assert!(matches!(
            writer.finish("application/octet-stream"),
            Err(BlobError::WriterClosed)
        ));
    }

    #[test]
    fn pin_unpin_reject_blank_caller() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("blobs");
        let store = BlobStore::open(test_config(&root)).unwrap();

        let mut w = store.begin_write().unwrap();
        w.write_chunk(b"pin-caller-check").unwrap();
        let h = w.finish("text/plain").unwrap();
        let hash = h.hash().to_string();
        drop(h);

        for caller in ["", "   "] {
            assert!(matches!(
                store.pin(&hash, caller, "owner"),
                Err(BlobError::InvalidArgument(_))
            ));
            assert!(matches!(
                store.unpin(&hash, caller, "owner"),
                Err(BlobError::InvalidArgument(_))
            ));
        }
    }

    #[test]
    fn recovery_cleans_schema_hash_mismatch_and_misplaced_shards() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("blobs");
        let store = BlobStore::open(test_config(&root)).unwrap();

        let valid_payload = b"valid-blob".to_vec();
        let valid_hash = blake3::hash(&valid_payload).to_hex().to_string();
        let mut w = store.begin_write().unwrap();
        w.write_chunk(&valid_payload).unwrap();
        drop(w.finish("text/plain").unwrap());
        drop(store);

        // 1) schema 不匹配的 .meta.json 及其 .zst
        let h_schema = blake3::hash(b"wrong-schema").to_hex().to_string();
        let meta_schema = sharded_file_path(&root.join("objects"), &h_schema, ".meta.json");
        let zst_schema = sharded_file_path(&root.join("objects"), &h_schema, ".zst");
        std::fs::create_dir_all(meta_schema.parent().unwrap()).unwrap();
        std::fs::write(&zst_schema, b"zst").unwrap();
        std::fs::write(
            &meta_schema,
            serde_json::to_vec(&DiskMeta {
                schema: 99,
                hash: h_schema.clone(),
                size: 3,
                mime: "text/plain".to_string(),
                compressed_size: 3,
                created_at_ms: 1,
            })
            .unwrap(),
        )
        .unwrap();

        // 2) 内容 hash 与文件名不匹配的 .meta.json 及其 .zst
        let h_mismatch = blake3::hash(b"hash-mismatch").to_hex().to_string();
        let meta_mismatch = sharded_file_path(&root.join("objects"), &h_mismatch, ".meta.json");
        let zst_mismatch = sharded_file_path(&root.join("objects"), &h_mismatch, ".zst");
        std::fs::create_dir_all(meta_mismatch.parent().unwrap()).unwrap();
        std::fs::write(&zst_mismatch, b"zst").unwrap();
        std::fs::write(
            &meta_mismatch,
            serde_json::to_vec(&DiskMeta {
                schema: META_SCHEMA_VERSION,
                hash: "0".repeat(64),
                size: 3,
                mime: "text/plain".to_string(),
                compressed_size: 3,
                created_at_ms: 1,
            })
            .unwrap(),
        )
        .unwrap();

        // 3) 错位分片目录的 .meta.json / .zst / .pins.json
        let h_misplaced = format!("ab{}", "c".repeat(62));
        let wrong_obj_dir = root.join("objects").join("ff").join("ee");
        let wrong_pin_dir = root.join("pins").join("ff").join("ee");
        std::fs::create_dir_all(&wrong_obj_dir).unwrap();
        std::fs::create_dir_all(&wrong_pin_dir).unwrap();
        let misplaced_meta = wrong_obj_dir.join(format!("{h_misplaced}.meta.json"));
        let misplaced_zst = wrong_obj_dir.join(format!("{h_misplaced}.zst"));
        let misplaced_pin = wrong_pin_dir.join(format!("{h_misplaced}.pins.json"));
        std::fs::write(&misplaced_zst, b"zst").unwrap();
        std::fs::write(
            &misplaced_meta,
            serde_json::to_vec(&DiskMeta {
                schema: META_SCHEMA_VERSION,
                hash: h_misplaced.clone(),
                size: 3,
                mime: "text/plain".to_string(),
                compressed_size: 3,
                created_at_ms: 1,
            })
            .unwrap(),
        )
        .unwrap();
        std::fs::write(&misplaced_pin, b"{}").unwrap();

        // 4) schema 不匹配的合法对象 .pins.json
        let bad_schema_pin = sharded_file_path(&root.join("pins"), &valid_hash, ".pins.json");
        std::fs::create_dir_all(bad_schema_pin.parent().unwrap()).unwrap();
        std::fs::write(
            &bad_schema_pin,
            serde_json::to_vec(&DiskPins {
                schema: 99,
                pins: vec![PinKey {
                    caller: "plugin.a".to_string(),
                    owner: "s1".to_string(),
                }],
            })
            .unwrap(),
        )
        .unwrap();

        let reopened = BlobStore::open(test_config(&root)).unwrap();
        assert!(!meta_schema.exists());
        assert!(!zst_schema.exists());
        assert!(!meta_mismatch.exists());
        assert!(!zst_mismatch.exists());
        assert!(!misplaced_meta.exists());
        assert!(!misplaced_zst.exists());
        assert!(!misplaced_pin.exists());
        assert!(!bad_schema_pin.exists());
        assert_eq!(reopened.stat(&valid_hash).unwrap().pin_count, 0);
    }

    #[cfg(unix)]
    #[test]
    fn recovery_fail_closed_on_unreadable_meta_and_pins_and_skips_symlink_loop() {
        use std::os::unix::fs::{symlink, PermissionsExt};

        struct RestoreMode(PathBuf);
        impl Drop for RestoreMode {
            fn drop(&mut self) {
                let _ = fs::set_permissions(&self.0, fs::Permissions::from_mode(0o644));
            }
        }

        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("blobs");
        let store = BlobStore::open(test_config(&root)).unwrap();

        let payload = b"fail-closed-recovery".to_vec();
        let hash = blake3::hash(&payload).to_hex().to_string();
        let mut w = store.begin_write().unwrap();
        w.write_chunk(&payload).unwrap();
        drop(w.finish("text/plain").unwrap());
        store.pin(&hash, "plugin.a", "owner").unwrap();
        drop(store);

        // 在 objects/ 内制造目录符号链接环，验证 walk_files 跳过符号链接不无限递归
        let loop_link = root.join("objects").join("loop");
        symlink(root.join("objects"), &loop_link).unwrap();
        let reopened_with_loop = BlobStore::open(test_config(&root)).unwrap();
        assert_eq!(reopened_with_loop.stat(&hash).unwrap().pin_count, 1);
        drop(reopened_with_loop);

        let meta_path = sharded_file_path(&root.join("objects"), &hash, ".meta.json");
        let zst_path = sharded_file_path(&root.join("objects"), &hash, ".zst");
        let pins_path = sharded_file_path(&root.join("pins"), &hash, ".pins.json");

        // 1) 不可读 .meta.json：open 必须 fail-closed 返回 Io，且不删除 .meta.json 与 .zst
        {
            let _restore = RestoreMode(meta_path.clone());
            fs::set_permissions(&meta_path, fs::Permissions::from_mode(0o000)).unwrap();
            if fs::read(&meta_path).is_ok() {
                // 若当前以 root 运行，chmod 0o000 不会触发权限错误，跳过断言避免误报
                return;
            }
            assert!(matches!(
                BlobStore::open(test_config(&root)),
                Err(BlobError::Io(_))
            ));
            assert!(meta_path.exists());
            assert!(zst_path.exists());
        }

        // 2) 不可读 .pins.json：open 必须 fail-closed 返回 Io，且不删除 .pins.json
        {
            let _restore = RestoreMode(pins_path.clone());
            fs::set_permissions(&pins_path, fs::Permissions::from_mode(0o000)).unwrap();
            assert!(matches!(
                BlobStore::open(test_config(&root)),
                Err(BlobError::Io(_))
            ));
            assert!(pins_path.exists());
            assert!(zst_path.exists());
        }

        // 权限恢复后存储可正常打开且 pin 完整保留
        let recovered = BlobStore::open(test_config(&root)).unwrap();
        assert_eq!(recovered.stat(&hash).unwrap().pin_count, 1);
    }

    #[test]
    fn instance_tmp_dir_isolates_live_instances_and_reclaims_stale_dirs() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("blobs");
        let tmp_root = root.join("tmp");

        // 1) 同目录双活跃实例：s1 在途写入不会被 s2.open() 清掉
        let s1 = BlobStore::open(test_config(&root)).unwrap();
        let mut w1 = s1.begin_write().unwrap();
        let payload = b"in-flight-during-blue-green-upgrade".to_vec();
        w1.write_chunk(&payload).unwrap();
        let s1_tmp = s1.instance_tmp.path().to_path_buf();
        assert!(w1.tmp_path.exists());

        // 制造一个已失活（无锁）残留 inst-* 目录、一个带未锁定 .alive 的残留目录，以及一个顶层散落文件
        let stale_empty_alive = tmp_root.join("inst-999999-1");
        let stale_unlocked = tmp_root.join("inst-999999-2");
        let stale_top = tmp_root.join("orphan-top.tmp");
        std::fs::create_dir_all(&stale_empty_alive).unwrap();
        std::fs::write(stale_empty_alive.join("dead.tmp"), b"dead").unwrap();
        std::fs::create_dir_all(&stale_unlocked).unwrap();
        std::fs::write(stale_unlocked.join(ALIVE_LOCK_FILE), b"").unwrap();
        std::fs::write(stale_unlocked.join("dead2.tmp"), b"dead2").unwrap();
        std::fs::write(&stale_top, b"orphan").unwrap();

        let s2 = BlobStore::open(test_config(&root)).unwrap();
        assert_ne!(s1.instance_tmp.path(), s2.instance_tmp.path());
        assert!(s1_tmp.exists(), "活跃实例 s1 的临时目录绝不能被 s2 误删");
        assert!(w1.tmp_path.exists(), "s1 在途写入临时文件必须完好保留");
        assert!(!stale_empty_alive.exists(), "无 .alive 的残留目录应被清理");
        assert!(
            !stale_unlocked.exists(),
            "持有未锁定 .alive 的残留目录应被清理"
        );
        assert!(
            stale_top.exists(),
            "存在其他存活实例 s1 时不得删除 tmp/ 顶层散落项"
        );

        // s1 的在途写入仍可正常 finish
        let h1 = w1.finish("text/plain").unwrap();
        let hash = h1.hash().to_string();

        // s3 重新打开可读到 s1 已提交对象，且冷启动无其他存活实例时会清理 tmp/ 顶层散落项
        let s2_tmp = s2.instance_tmp.path().to_path_buf();
        drop(h1);
        drop(s2);
        assert!(!s2_tmp.exists(), "s2 Drop 后必须清理自身临时目录");

        let s1_tmp_gone = s1.instance_tmp.path().to_path_buf();
        drop(s1);
        assert!(!s1_tmp_gone.exists(), "s1 Drop 后必须清理自身临时目录");

        let s3 = BlobStore::open(test_config(&root)).unwrap();
        assert!(
            !stale_top.exists(),
            "冷启动无其他存活实例时顶层散落残留文件应被清理"
        );
        assert_eq!(s3.stat(&hash).unwrap().size, payload.len() as u64);
    }

    #[test]
    fn open_with_live_peer_skips_destructive_cleanup_and_cold_start_reclaims_orphans() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("blobs");

        // 活跃实例 s1 存活期间，模拟热升级窗口下的在途未配对文件
        let s1 = BlobStore::open(test_config(&root)).unwrap();

        let h1 = blake3::hash(b"in-flight-zst-without-meta")
            .to_hex()
            .to_string();
        let h1_zst = sharded_file_path(&root.join("objects"), &h1, ".zst");
        std::fs::create_dir_all(h1_zst.parent().unwrap()).unwrap();
        std::fs::write(&h1_zst, b"partial-commit-zst").unwrap();

        let h2 = blake3::hash(b"in-flight-pin-without-index")
            .to_hex()
            .to_string();
        let h2_pins = sharded_file_path(&root.join("pins"), &h2, ".pins.json");
        std::fs::create_dir_all(h2_pins.parent().unwrap()).unwrap();
        std::fs::write(
            &h2_pins,
            serde_json::to_vec(&DiskPins {
                schema: PINS_SCHEMA_VERSION,
                pins: vec![PinKey {
                    caller: "plugin.a".to_string(),
                    owner: "job-1".to_string(),
                }],
            })
            .unwrap(),
        )
        .unwrap();

        // 打开同目录第二个实例 s2：检测到 s1 存活，严禁破坏性删除在途文件
        let s2 = BlobStore::open(test_config(&root)).unwrap();
        assert!(h1_zst.exists(), "活跃实例 s1 存活期间不得删除未配对 .zst");
        assert!(
            h2_pins.exists(),
            "活跃实例 s1 存活期间不得删除未见索引的 .pins.json"
        );
        assert!(matches!(s2.stat(&h1), Err(BlobError::NotFound(_))));
        assert!(matches!(s2.stat(&h2), Err(BlobError::NotFound(_))));

        // 释放全部活跃实例后冷启动 s3：孤儿文件应被正确清理
        drop(s2);
        drop(s1);
        let _s3 = BlobStore::open(test_config(&root)).unwrap();
        assert!(!h1_zst.exists(), "冷启动无其他存活实例时应清理孤儿 .zst");
        assert!(
            !h2_pins.exists(),
            "冷启动无其他存活实例时应清理孤儿 .pins.json"
        );
    }

    #[test]
    fn commit_written_heals_missing_zst_on_dedup_hit() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("blobs");
        let store = BlobStore::open(test_config(&root)).unwrap();

        let payload = b"dedup-heal-payload".to_vec();
        let mut w1 = store.begin_write().unwrap();
        w1.write_chunk(&payload).unwrap();
        let h1 = w1.finish("text/plain").unwrap();
        let hash = h1.hash().to_string();
        let zst_path = h1.object_path();
        drop(h1);

        // 模拟底层 .zst 意外缺失后再次写入相同内容
        std::fs::remove_file(&zst_path).unwrap();
        assert!(!zst_path.exists());

        let mut w2 = store.begin_write().unwrap();
        w2.write_chunk(&payload).unwrap();
        let h2 = w2.finish("application/octet-stream").unwrap();
        assert_eq!(h2.hash(), hash);
        assert!(zst_path.is_file(), "去重命中时若 .zst 缺失应原子补回");
        let disk_len = std::fs::metadata(&zst_path).unwrap().len();
        assert_eq!(h2.meta().compressed_size, disk_len);
        assert_eq!(store.stat(&hash).unwrap().compressed_size, disk_len);

        let file = std::fs::File::open(&zst_path).unwrap();
        let mut decoder = zstd::stream::read::Decoder::new(file).unwrap();
        let mut decoded = Vec::new();
        decoder.read_to_end(&mut decoded).unwrap();
        assert_eq!(decoded, payload);
    }
}
