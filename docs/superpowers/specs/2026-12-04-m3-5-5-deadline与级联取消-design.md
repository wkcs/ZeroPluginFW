# M3.5-5 Deadline 语义、资源限额与级联取消设计规格

- 日期：2026-12-04
- 关联里程碑：M3.5 框架补强第 ⑤ 项（[ADR-017](../../adr/ADR-017-路线图调整与示例定位.md)）
- 关联设计章节：[01-内核与能力模型](../../design/01-内核与能力模型.md) 第 6 节、[07-安全与权限](../../design/07-安全与权限.md) 第 5 节、[08-契约IDL与绑定生成](../../design/08-契约IDL与绑定生成.md)

## 1. 目标

解决长耗时交互任务（如多轮流式生成、人工审批等待、深层插件调用链）下的超时误杀与资源泄漏问题，完整落地四项能力：
1. **流改用空闲超时（Idle Timeout）**：流打开后按相邻两帧之间的最大空闲间隔计时，只要任一方向持续有帧活动即自动续期，不再因总时长限制误杀活跃长流。
2. **方法级超时注解（`@timeout`）**：WIT 函数注释支持 `/// @timeout(30s)` 或 `/// @timeout(none)`，与 `@idempotent` 沿同一机制进入 `zpf-contract` 规范化类型树并由 `zpf-bindgen` 生成客户端默认超时策略。
3. **默认 deadline 与实例并发限额落地**：落地 07 章第 5 节的 `default_deadline`、`max_inflight`（默认 1024）与 `max_open_streams`（默认 256）及应用配置 `[limits."<plugin>"]` 按插件覆盖。
4. **沿调用链级联取消（Cascading Cancellation）**：当父调用因消费者取消（丢弃 Future）、超时或排空而中断时，内核路由层直接沿调用链向该入站调用派生出的全部在途下游调用与流同步传播取消信号。

## 2. 详细设计

### 2.1 流空闲超时（`stream.rs` + `router.rs`）

- `Shared` 新增单调时钟基准 `created_at: Instant` 与无锁原子偏移 `last_activity_ns: AtomicU64`。
- `FrameSender::send` 每次在任一方向成功投递帧时调用 `shared.touch()` 更新 `last_activity_ns`（单次 `Ordering::Relaxed` 原子写，热路径零锁零唤醒开销）。
- `StreamControl::abort_on_idle(idle_timeout: Duration)` 启动轻量滑动窗口协程：每次睡眠至 `last_activity + idle_timeout`；醒来时若期间有过新帧活动，继续睡眠剩余窗口；仅当连续 `idle_timeout` 无任何帧通过时以 `ErrorCode::DeadlineExceeded` 中止整条流。
- `Router::open_stream`：等待提供者接受流（`instance.open_stream`）受打开阶段 deadline 约束；流建立后，将剩余预算作为 `idle_timeout` 交给 `control.abort_on_idle(...)`。

### 2.2 方法级 `@timeout` 注解（`zpf-contract` + `zpf-abi` + `zpf-sdk` + `zpf-bindgen`）

- **WIT 语法**：函数文档注释中以 `@timeout(...)` 开头的一行：
  - `@timeout(none)`：显式豁免内核默认 deadline（用于人工审批、长阻塞等待等方法）；
  - `@timeout(<humantime>)`（如 `@timeout(120s)`、`@timeout(500ms)`）：解析为正整数毫秒数 `MethodTimeout::DurationMs(u64)`。
  - 非法时长、零值、重复 `@timeout` 或标注在非函数位置时，`zpf-contract` 解析期直接报错。
- **规范化类型树与向后兼容**：
  - 未标注 `@timeout` 时**不输出 `"timeout"` 字段**，既有契约的 `CONTRACT_TREE` 与 BLAKE3 指纹完全不变；
  - 标注时在函数对象末尾输出 `"timeout":"none"` 或 `"timeout":<ms>`；
  - `zpf-contract::classify` 将函数 `@timeout` 的增删改判定为 `Minor` 兼容演进（线上 CBOR 载荷格式不变）。
- **ABI 与 SDK 传递**：
  - `zpf_abi::DEADLINE_NONE = u64::MAX` 表示显式无 deadline（`0` 仍表示未指定、允许内核填充 `default_deadline`）；
  - `InvokeOpts` 支持 `no_deadline: bool` 及 `with_default_timeout_ms` / `with_no_default_timeout`（调用方显式设置的 `deadline` 或 `no_deadline` 优先级高于契约默认注解）；
  - `zpf-bindgen` 仅在函数带有 `timeout` 注解时为 `opts` 附加默认超时辅助调用。

### 2.3 默认 Deadline 与 `[limits]` 资源限额（`profile.rs` + `slot.rs` + `router.rs`）

- `InstanceSlot` 维护 `(inflight, open_streams)` 与 `(max_inflight, max_open_streams)`：
  - 超出 `max_inflight`（默认 1024）或流超出 `max_open_streams`（默认 256）时，原子拒绝并返回可重试的 `ErrorCode::ResourceExhausted`。
- `AppProfile` 新增 `[kernel]` 级 `default_deadline`（默认 `60s`）、`max_inflight`（默认 `1024`）、`max_open_streams`（默认 `256`）以及 `[limits."<plugin>"]` 单插件覆盖表。
- `Router::prepare` 在一元调用未显式指定 `deadline` 且未标记 `no_deadline` 时，自动注入目标插件（或全局）配置的 `default_deadline`。

### 2.4 调用链级联取消（`router.rs`）

- `Router` 维护活跃入站调用作用域表 `active_scopes: Mutex<HashMap<(InstanceId, String), InboundCancelEntry>>`（以 `(被调用实例 ID, traceparent)` 为键）。
- 入站调用进入提供者前创建 `InboundScopeGuard`：若调用正常完成则 `disarm()`；若因上游丢弃 Future、超时或排空而被中断析构，`Drop` 立即触发关联 `CancellationToken::cancel()`。
- 当该实例在处理入站调用期间发起携带同一 `traceparent` 的出站 `invoke` 或 `open_stream` 时，自动订阅父 `CancellationToken`——一旦上游取消，内核无需等待中间层插件转发，立即级联取消全部关联在途下游调用与双向流。
