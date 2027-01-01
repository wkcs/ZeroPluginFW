# ZPF-B 设计规格：官方 `zpf.blob` 内容寻址大载荷插件（落地 ADR-018 决策 2B）

- 日期：2027-01-01
- 状态：已实施
- 关联决策：[ADR-015](../../adr/ADR-015-开放变体.md)、[ADR-018](../../adr/ADR-018-大载荷与流句柄评估.md)
- 关联设计：[01-内核与能力模型](../../design/01-内核与能力模型.md)、[08-契约IDL与绑定生成](../../design/08-契约IDL与绑定生成.md)

---

## 1. 背景与目标

[ADR-018](../../adr/ADR-018-大载荷与流句柄评估.md) 已确定三项数据面决策（1C + 2B + 3B）：
1. 内核路由器对单次一元调用请求与应答载荷实施默认 `max_payload_size = 16 MiB` 上限，超限返回 `ResourceExhausted`；
2. 内核不引入共享内存原语，大二进制载荷通过标准契约层的**不可变内容寻址 Blob 能力对象**（`zpf.blob/store@1`）传递，中间跳仅转发 8 字节句柄实现零拷贝；
3. 流数据帧禁止携带句柄的不变式维持不变。

本规格定义官方插件 `zpf.blob`（Crate 名 `zpf-blob`，接口 `zpf.blob/store@1.0.0`）的正式 WIT 契约、落盘格式、并发与 GC 不变量、权限边界及跨运行时验证要求。

---

## 2. WIT 契约设计与草案修订说明

相比早期评估草案（`read(offset, len) -> stream<u8>`、裸 `string` 错误、`create() -> own<writer>`、`gc() -> u64`），本规格在冻结 `zpf:blob@1.0.0` 前做出以下 7 项必要修正：

| # | 草案写法 | 正式契约修正 | 修正理由 |
| --- | --- | --- | --- |
| 1 | `read(offset: u64, len: u64) -> stream<u8>` | `/// @timeout(none)`<br>`read(offset: u64, len: option<u64>) -> result<stream<list<u8>>, blob-error>` | ① 在 ZPF 流协议中每个 `T` 占一个独立 `Frame::Data` 与 1 点 credit，`stream<u8>` 每字节一帧（16 MiB 需 1600 万帧）完全不可用；改为 `stream<list<u8>>`（CBOR byte string，每帧按 `min(read_chunk_size, max_frame_size - 16)` 分块，默认 64 KiB）；② 外包 `result<..., blob-error>` 使越界、损坏或 I/O 错误可在首帧明确返回；③ `len: option<u64>` 消除 `0` 与“读至末尾”的语义歧义；④ `@timeout(none)` 防止大对象读取被默认 60s 超时误杀 |
| 2 | 错误类型全部使用裸 `string` | 新增 `/// @open variant blob-error`（9 个标准分支） | 符合 ADR-015，调用方可按结构化错误分支精确处理 `not-found`、`invalid-hash`、`invalid-argument`、`chunk-too-large`、`writer-closed`、`quota-exceeded`、`corrupted`、`permission-denied`、`io`，且后续 minor 版本可无破坏追加分支 |
| 3 | `blob` 仅暴露 `hash`/`size`/`mime` | 保留三方法并新增 `blob.meta() -> blob-meta` 与 `store.stat(hash) -> result<blob-meta, blob-error>` | 跨进程/跨运行时场景下一次 RPC 即可取得完整元信息（含 `compressed-size`、`created-at-ms`、`pin-count`），避免 3 次往返；`stat` 支持不创建句柄快速检查存在性与引用数 |
| 4 | `create() -> own<writer>` 且无中止方法 | `create() -> result<own<writer>, blob-error>`，并新增 `writer.abort()` 与 `writer.written-bytes()` | 允许返回活跃写入器数超限、配额已满或磁盘不可写错误；`abort()` 允许调用方确定性立即删除临时文件（同时 `$release` 兜底保证崩溃/遗忘丢弃也必清理） |
| 5 | 未限制单次 `writer.write` 块大小 | 服务端校验 `chunk.len() <= max_write_chunk_size`（默认 `8 MiB`，可配置区间 `1 KiB..=15 MiB`），超限返回 `chunk-too-large(max)`；客户端推荐 `4 MiB` 分块 | 内核默认 `max_payload_size = 16 MiB`（ZPP 默认帧上限亦为 `16 MiB`），CBOR 参数包装与 ZPP 信封均占用头部字节，单块严格小于 16 MiB 可在 `native`/`wasm`/`proc`/`js` 下保持一致行为 |
| 6 | `pin`/`unpin` 未定义调用方隔离，`gc() -> u64` 无权限与字节统计 | ① 按 `(caller, owner)` 命名空间去重存储 pin（`caller` 取自内核不可伪造 `Call.meta.caller`）；② GC 条件强约束为 `pins.is_empty() && live_handles == 0`；③ `gc() -> result<gc-report, blob-error>` 默认仅限宿主与授权管理插件 | ① 防止插件 A 伪造 `owner` 误删插件 B 的 pin；② 同一 `(caller, owner)` 重复 `pin`/`unpin` 幂等，重试安全；③ 持有活跃 `own<blob>` 句柄期间受 `live_handles` 保护，避免“刚 `finish` 尚未 `pin` 就被并发 `gc` 误删”的竞态；④ 返回删除数与回收磁盘字节数 |
| 7 | 未显式说明 `$DATA/blobs` 路径注入 | `[config]` 支持 `storage_dir` / `data_dir`，缺省按 `ZPF_DATA_DIR/blobs` → `<cwd>/blobs`（`proc` 下 `cwd == $PLUGIN_DATA`）回退，同时清单声明 `"$DATA/blobs"` 读写权限 | 当前 `ZHostApi` 未向 native 插件直接暴露 `data_dir`，通过配置优先 + 环境变量/工作目录安全回退保证 `native` 与 `proc`（含 OS 沙箱）开箱即用 |

### 2.1 正式 WIT 契约（`plugins/zpf.blob/contracts/blob.wit`）

```wit
/// zpf 官方不可变内容寻址 Blob 能力对象契约（ADR-018 决策 2B）。
package zpf:blob@1.0.0;

interface store {
  /// Blob 业务错误（开放变体，ADR-015；后续 minor 版本可追加错误分支）。
  /// @open
  variant blob-error {
    /// 找不到指定哈希对应的 Blob。
    not-found(string),
    /// 哈希格式不合法（要求 64 位小写十六进制 BLAKE3 摘要）。
    invalid-hash(string),
    /// 偏移量、长度或 owner 等参数不合法。
    invalid-argument(string),
    /// 单次写入分块超出服务端配置上限（附带允许的最大字节数）。
    chunk-too-large(u64),
    /// 写入器已经完成（finish）或中止（abort），不能再次写入或完成。
    writer-closed,
    /// 存储空间或单对象大小超出配额上限。
    quota-exceeded(string),
    /// 落盘内容损坏或解压后 BLAKE3 摘要与哈希不匹配。
    corrupted(string),
    /// 调用方无权执行该操作（例如未授权插件调用 gc）。
    permission-denied(string),
    /// 底层文件系统或压缩编解码 I/O 错误。
    io(string),
  }

  /// Blob 只读元信息。
  record blob-meta {
    /// 64 位小写十六进制 BLAKE3 摘要。
    hash: string,
    /// 原始未压缩字节长度。
    size: u64,
    /// MIME 媒体类型（空字符串规范化为 application/octet-stream）。
    mime: string,
    /// zstd 压缩落盘后的字节长度。
    compressed-size: u64,
    /// 首次创建时间戳（Unix 毫秒）。
    created-at-ms: u64,
    /// 当前持久化 pin 数量。
    pin-count: u32,
  }

  /// 垃圾回收统计报告。
  record gc-report {
    /// 本次回收移除的 Blob 对象数量。
    removed-blobs: u64,
    /// 本次回收释放的磁盘压缩字节数。
    reclaimed-bytes: u64,
  }

  /// 不可变内容寻址 Blob 只读能力对象。
  resource blob {
    /// @idempotent
    hash: func() -> string;
    /// @idempotent
    size: func() -> u64;
    /// @idempotent
    mime: func() -> string;
    /// @idempotent
    meta: func() -> blob-meta;
    /// 按区间流式分块读取原始字节（len 为 none 时读至末尾）。
    /// @timeout(none)
    read: func(offset: u64, len: option<u64>) -> result<stream<list<u8>>, blob-error>;
  }

  /// 流式分块写入器能力对象（丢弃未完成句柄时经 $release 自动清理临时文件）。
  resource writer {
    write: func(chunk: list<u8>) -> result<_, blob-error>;
    /// @idempotent
    written-bytes: func() -> u64;
    /// @timeout(none)
    finish: func(mime: string) -> result<own<blob>, blob-error>;
    /// @idempotent
    abort: func();
  }

  create: func() -> result<own<writer>, blob-error>;
  open: func(hash: string) -> result<own<blob>, blob-error>;
  /// @idempotent
  stat: func(hash: string) -> result<blob-meta, blob-error>;
  /// @idempotent
  pin: func(hash: string, owner: string) -> result<_, blob-error>;
  /// @idempotent
  unpin: func(hash: string, owner: string) -> result<_, blob-error>;
  /// @timeout(none)
  gc: func() -> result<gc-report, blob-error>;
}
```

---

## 3. 落盘格式与抗崩溃不变量（`$DATA/blobs`）

```text
<storage_dir>/                       # 默认为 $DATA/blobs
├── objects/
│   └── <h[0..2]>/
│       └── <h[2..4]>/
│           ├── <hash>.zst           # 原始字节经 zstd 压缩后的不可变单帧文件
│           └── <hash>.meta.json     # 原子写入的 JSON 元信息（schema = 1）
├── pins/
│   └── <h[0..2]>/
│       └── <h[2..4]>/
│           └── <hash>.pins.json     # 原子写入的持久化 pin 集合（无 pin 时删除）
└── tmp/
    └── inst-<pid>-<seq>/            # 每个 BlobStore 实例独占的临时子目录（防热升级/双实例互删）
        ├── .alive                   # OS 排他文件锁（崩溃或 SIGKILL 时由内核自动释放）
        ├── write-<seq>.tmp          # 活跃 writer 正在流式压缩写入的临时文件
        └── gc-<seq>-<name>          # GC 阶段先原子 rename 移出 objects/ 再锁外删除
```

### 3.1 核心不变量

1. **流式写常量内存**：`writer.write(chunk)` 直接将字节喂给 `blake3::Hasher` 与 `zstd::stream::write::Encoder<BufWriter<File>>`，全程不在内存累积完整原始字节；任意超过 `16 MiB` 的对象均可通过多块写入平稳落盘。
2. **内容寻址原子去重**：`writer.finish(mime)` 完成 zstd 帧刷盘并计算 BLAKE3 后，在索引互斥锁下判定 `hash` 是否已存在；若已存在则删除临时文件、保留既有不可变对象及其元信息，并立即递增 `live_handles` 返回只读 `own<blob>`；若不存在则先 `rename(tmp, <hash>.zst)`，再经 `.meta.json.tmp` → `rename` 原子落盘元信息。
3. **启动崩溃恢复、实例隔离与单目录单写前提**：每个 `BlobStore` 实例在 `BlobStore::open` 时独占创建 `tmp/inst-<pid>-<seq>/` 并持有 `.alive` OS 排他锁（同时在进程内注册表登记防止同进程热升级双实例互删）；启动恢复仅清理已失活实例目录与顶层历史残留，不触碰在途存活实例的临时文件；扫描 `objects/` 时剔除未配对的孤儿 `.zst` / `.meta.json.tmp` / 损坏 `.meta.json`，扫描 `pins/` 恢复全部持久化 pin 并清理孤儿 `.pins.json`。**部署前提**：同一 `<storage_dir>` 目录遵循**单目录单写**约定（常规运行仅允许单个活跃写实例挂载，有状态蓝绿升级切流期间允许新旧实例短暂并存过渡）。
4. **GC 零竞态**：
   - 仅当 `entry.pins.is_empty() && entry.live_handles == 0` 时候选回收；
   - 在持有索引锁期间，先将目标条目从内存索引摘除并把其 `.zst`、`.meta.json`、`.pins.json` 原子 `rename` 到当前实例 `tmp/inst-<pid>-<seq>/gc-*`，随后释放索引锁再执行磁盘 `remove_file`，彻底杜绝“刚摘除索引尚未 unlink 时并发重写同 hash 导致新文件被误删”的竞态。
5. **句柄释放幂等兜底**：`BlobResource::on_release` 与 `Drop` 共用 `AtomicBool` 守卫，保证每个 `own<blob>` 的 `live_handles` 恰好递减一次；`WriterResource::finish` / `abort` / `on_release` / `Drop` 共用 `Mutex<WriterState>`，保证未提交临时文件必然被清理且活跃写入器计数必归零。
6. **流式读取完整性、错误分级与背压**：`blob.read(offset, len)` 在独立阻塞线程中按 `chunk_size = min(cfg.read_chunk_size, out.max_frame_size().saturating_sub(16).max(1))` 解压并通过有界通道（容量 4）推送到异步 `out.send(&ByteBuf)` 循环；对端取消流时通道关闭立即终止解压线程。错误分级遵循协议帧边界：
   - **首帧发送前**：在发出任何数据帧前预先完成数据文件打开、zstd 解码器初始化、偏移跳过、首块解压（及单块全量读取的尾字节与 BLAKE3 校验）；若此阶段发现文件缺失、损坏或单块哈希不匹配，统一返回业务错误 `Ok(Err(BlobError::Corrupted))`（底层文件打开失败返回 `Ok(Err(BlobError::Io))`）；
   - **首帧发送后（流中途 / EOF）**：由于流结果首帧已确立为 `Ok`，后续流中途解压错误、提前 EOF、尾字节冗余或全量读取结束时的 BLAKE3 篡改校验失败统一走传输层 `Frame::Error`（`ErrorCode::Internal`）终止流。
7. **边界语义与并发打开保护**：`blob.read` 当 `offset == size` 返回空流、`offset > size` 返回 `invalid-argument`、`offset + len > size` 截断至末尾（无 `u64` 溢出）；`max_total_bytes` 在 `finish` 去重后校验（去重命中豁免增量）；`unpin` 在对象不存在时返回 `not-found`、对象存在但 pin 不存在时幂等返回 `Ok(())`。同目录存在存活实例时，`BlobStore::open` 通过 `tmp/.open.lock`（配合进程内短锁）协调并切换为非破坏只读装载（不删除 `objects/`、`pins/` 与 `tmp/` 顶层散落项，绝不误删热升级在途文件）。

---

## 4. 安全与访问控制

- **调用方身份**：所有入站请求与流均通过 `parse_caller_identity` 解析内核不可伪造的 `Call.meta.caller`（兼容 `name@version`、`name@version#tag`、`@scope/pkg@version#tag` 与 `host@1.0.0#`），完整保留发布者短指纹 `#tag` 作为隔离键 `caller_key`（无 `#tag` 时退化为 `name`）；缺失或非法的 `caller` 在敏感操作中显式返回 `BlobError::PermissionDenied`。
- **Pin 命名空间隔离**：`pin(hash, owner)` / `unpin(hash, owner)` 以 `(caller_key, owner)` 作为键存储；不同插件乃至不同发布者的同名插件彼此完全隔离，无法解除其他插件的 pin。
- **GC 权限**：默认仅 `"host"`、`"zpf.kernel"`（须无 `#tag` 后缀，防同名非内置插件冒用）及 `[config] managers` 中登记的插件允许调用 `gc()`（可通过 `[config] allow_any_gc = true` 显式放开）；未授权返回 `BlobError::PermissionDenied`。
- **路径与沙箱权限**：`zpf.blob/zpf.toml` 声明 `"fs.read" = ["$DATA/blobs", "$PLUGIN_DATA"]` 与 `"fs.write" = ["$DATA/blobs", "$PLUGIN_DATA"]`，支持以 `proc` 模式在 Linux Landlock / macOS SBPL / Windows AppContainer 沙箱内安全运行。**Linux Landlock 注意事项**：由于 Landlock 采用 `add_path_rule_if_exists` 语义（仅对已存在路径挂载目录规则），以 `proc` 形态启动 `zpf.blob` 前须确保 `$DATA/blobs`（或所配置的 `storage_dir`）已预先创建。

---

## 5. 配置项（`[plugins."zpf.blob".config]`）

| 键 | 类型 | 默认值 | 说明 |
| --- | --- | --- | --- |
| `storage_dir` | `string` | 无 | 直接指定 Blob 存储根目录（优先级最高） |
| `data_dir` | `string` | 无 | 指定 `$DATA` 目录，实际目录为 `<data_dir>/blobs` |
| `compression_level` | `i32` | `3` | zstd 压缩级别（`0..=22`） |
| `read_chunk_size` | `usize` | `65536`（64 KiB） | 读取流期望分块大小（运行时受 `max_frame_size - 16` 钳制） |
| `max_write_chunk_size` | `usize` | `8388608`（8 MiB） | 单次 `writer.write` 块大小上限（合法范围 `1 KiB..=15 MiB`） |
| `max_blob_size` | `u64` | `1073741824`（1 GiB） | 单个 Blob 允许的最大原始字节数 |
| `max_total_bytes` | `u64` | 无（不限） | 存储库总原始字节配额上限 |
| `max_active_writers` | `usize` | `256` | 同时允许的活跃未关闭 writer 数量上限 |
| `fsync` | `bool` | `false` | 是否在落盘时执行 `File::sync_all` |
| `managers` | `list<string>` | `[]` | 允许调用 `gc` 的管理插件列表，支持插件名 `name` 或带发布者短指纹的精确键 `name#tag`（推荐 `name#tag` 以防止同名不同发布者插件越权） |
| `allow_any_gc` | `bool` | `false` | 是否允许所有有访问权限的插件调用 `gc` |

---

## 6. 跨运行时一致性测试矩阵

通过中性测试插件 `test.blobclient` 在真实内核上覆盖三组拓扑：
1. `native` `zpf.blob` + `native` `test.blobclient`（基线）
2. `native` `zpf.blob` + `proc` `test.blobclient`（跨进程 ZPP 消费者）
3. `proc` `zpf.blob` + `native` `test.blobclient`（进程外 OS 沙箱内的 `zpf.blob` 提供者）

每组拓扑均验证：20 MiB 分块写入、超 16 MiB 单次写入（`native` 消费端被内核拦截为 `ResourceExhausted`，`proc` 消费端由 ZPP 发帧前拦截且不断连，当前映射为 `Unavailable` 或 `ResourceExhausted`）、内容寻址去重、流式区间读取与小 `max_frame_size` 自适应分帧、`own<blob>` / `borrow<blob>` 零拷贝多跳透传、遗弃 `writer` 触发 `$release` 清理临时文件、`live_handles` 与 `pin`/`unpin` 对 `gc` 的联合保护。
