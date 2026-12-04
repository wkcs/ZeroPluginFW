# M3.5-7 `update-grants` 接口定稿与示例工作区隔离设计规格

- 日期：2026-12-04
- 关联里程碑：M3.5 框架补强第 ⑦ 项（[ADR-016](../../adr/ADR-016-运行期授权调整.md)、[ADR-017](../../adr/ADR-017-路线图调整与示例定位.md)）
- 关联设计章节：[01-内核与能力模型](../../design/01-内核与能力模型.md) 第 2 节、[07-安全与权限](../../design/07-安全与权限.md) 第 3.4 节、[10-工程结构与路线图](../../design/10-工程结构与路线图.md)

## 1. 目标

1. 按 [ADR-016](../../adr/ADR-016-运行期授权调整.md) 定稿内核元契约 `zpf:kernel@1.0.0`（特别是 `zpf.kernel/lifecycle@1` 中的 `update-grants` 操作）与 C ABI `ZInstanceVTable.update_grants` 的函数签名、状态码常量与向后兼容规则，为示例 E1 契约设计与 M5 完整实现锁定二进制/IDL 边界。
2. 按 [ADR-017](../../adr/ADR-017-路线图调整与示例定位.md) 第 1 节建立根工作区对 `examples/zero-agent` 的物理排除（`exclude`）及框架代码禁止反向引用的自动化回归检查。

## 2. 内核元契约 `zpf:kernel@1.0.0` 定稿

在 `crates/zpf-contract-kernel/contracts/kernel.wit` 中正式落地内置内核元契约包 `package zpf:kernel@1.0.0;`，包含 `types`、`registry`、`lifecycle`、`loader`、`source` 五个 interface：

- `enum grant-outcome { applied, restart-required }`（封闭枚举，对应在线已生效 vs 需重启实例生效）；
- `interface lifecycle` 定稿：
  - `status: func() -> list<plugin-status>`
  - `watch: func() -> stream<lifecycle-event>`（`@timeout(none)`）
  - `audit: func() -> stream<audit-event>`（`@timeout(none)`，`audit-event` 标注 `@open`）
  - `install: func(spec: string) -> result<_, kernel-error>`
  - `unload: func(plugin: string, policy: unload-policy) -> result<_, kernel-error>`
  - `upgrade: func(plugin: string, spec: string) -> result<_, kernel-error>`
  - `restart: func(plugin: string) -> result<_, kernel-error>`
  - `update-grants: func(plugin: string, grants: list<u8>) -> result<grant-outcome, kernel-error>`
- `DirContractRegistry` 提供 `with_builtin_kernel()`，可直接把内置 `zpf.kernel@1.0.0` 载入契约校验表。

## 3. C ABI `ZInstanceVTable.update_grants` 定稿（`ABI_MINOR = 3`）

- `zpf_abi::ABI_MINOR` 从 `2` 升级为 `3`（仅在结构体末尾追加字段，保持 `MIN_ABI_MINOR = 1` 二进制向后兼容）。
- 新增模块 `zpf_abi::grant_outcome`：
  - `APPLIED: u32 = 0`
  - `RESTART_REQUIRED: u32 = 1`
- `ZInstanceVTable` 末尾（偏移 `80`，总大小由 `80` 增至 `88` 字节）追加可选函数指针：
  ```rust
  pub update_grants: Option<unsafe extern "C" fn(this: *mut c_void, grants: ZBytes) -> u32>,
  ```
  - `grants` 按值转移所有权，接收方负责调用 `ZBytes::release`；
  - `None` 表示实例未提供在线调整入口（进程内 native 实例视为 `APPLIED`，外部加载器实例视为 `RESTART_REQUIRED`）。
- 新增 `#![no_std]` 安全读取辅助 `ZInstanceVTable::read_compat(ptr: *const Self) -> Result<Self, usize>`：
  - 对 `size < MIN_SIZE`（`< 80`）返回 `Err(size)` 拒绝装入；
  - 对 `80 <= size < 88`（由 ABI 1.1 / 1.2 构建的旧动态库）按字段指针读取前 9 个函数并自动补齐 `update_grants: None`，杜绝在不足 88 字节的旧静态表上构造 `&ZInstanceVTable` 导致越界引用 UB。

## 4. 示例工作区隔离守卫（ADR-017）

- 根 `Cargo.toml` 的 `[workspace]` 增加 `exclude = ["examples/zero-agent"]`。
- 新增集成测试 `crates/zpf-kernel/tests/workspace_isolation.rs`：
  - 校验根 `Cargo.toml` 包含 `exclude = ["examples/zero-agent"]` 且 `members` 不含 `examples/`；
  - 递归扫描 `crates/`、`plugins/`、`packages/` 下的全部源码、清单与契约文件，禁止出现 `examples/zero-agent` 路径引用、`zero-agent` 依赖项或 `.wit` 中的 `zero:` 领域包引用。
