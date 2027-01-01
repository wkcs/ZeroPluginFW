# ZPF-A：`zpf:kernel/ext` v2（跨运行时 HookBus）、层级 EffectScope 与事件总线统一 实施计划

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 用跨运行时、异步、可自发现的 `zpf:kernel/ext@2.0.0`（HookBus）与层级 `zpf:kernel/scope@2.0.0`（EffectScope）彻底替换现有同步进程内 `ext.rs`，并删除重复的 `plugins/zpf.event` 统一到 `observe` 模式，使 `native` / `wasm` / `proc` / `js` / `exec` 全运行时插件均可声明、订阅与触发 Hook 并按嵌套作用域自动回收资源。

**Architecture:** 在保持既有 `zpf:kernel@1.0.0` 元契约与 C ABI / ZPP 线协议零破坏的前提下，新增内置元契约 `zpf:kernel@2.0.0`（含 `scope`、`ext`、`hook-handler`）并在微内核中挂载 `ScopeSystemService` 与 `ExtSystemService`。`ScopeTree` 以不可转移（`owner-only`）的匿名能力对象句柄暴露嵌套作用域树；`ExtRegistry` 经由 `Router::invoke_slot` 按 `zpf-hook-handle` 方法回调任意运行时订阅者（同时为宿主与 Core 插件保留异步闭包快速路径），天然继承 deadline、级联取消、`origin` 防混淆、深度限额与懒激活。

**Tech Stack:** Rust 1.94+ (`edition = "2021"`), `tokio`, `ciborium`, `serde` / `serde_json`, `regex = "1"`, `wit-parser`, `zpf-abi` / `zpf-codec` / `zpf-contract` / `zpf-sdk` / `zpf-sdk-wasm`, `@zpf/plugin-sdk` (ESM JS/TS, Deno / Node 22+)。

## Global Constraints

- 所有文档、代码注释、错误信息与提交说明均使用中文。
- Rust 工具链最低版本 `1.94.0`（`rust-toolchain.toml`），全工作区须通过 `cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace` 与 `npm --prefix packages/plugin-sdk test`。
- 严守 ZPF ADR-017：框架代码与测试不得出现任何 `zero` 业务引用；新增测试插件一律使用中性名称（`test.*`、`demo.*`）。
- 严守 `crates/zpf-kernel/tests/dependency_closure.rs`：`zpf-kernel` 普通依赖闭包禁止引入 `wasmtime`、`zpf-loader-*`、`zpf-zpp`、`zpf-dynamic`、`zpf-pack`、`zpf-plan`、`zpf-plugin-host`、`zpf-source-*`、`zpf-log`、`zpf-config`。
- 不做旧 `ext.rs` 同步 API 的兼容过渡层：直接替换 `ext.rs`、更新 `embedded.rs` 与所有测试，并删除重复的 `plugins/zpf.event`。
- `zpf.kernel/hook-handler` 回调方法命名为 `zpf-hook-handle`（避免与业务插件 `object_id == 0` 上的 `handle` 方法冲突），由各运行时 SDK 自动拦截分发。
- 本计划新增 ADR 编号为 **ADR-022**（ADR-021 预留给 ZPF-C 一次性回环回调捕获）。

## File Structure

| 文件路径 | 变更类型 | 职责 |
| --- | --- | --- |
| `docs/adr/ADR-022-跨运行时HookBus与层级EffectScope.md` | Create | 记录修订 ADR-020 的架构决策（HookBus v2、层级 Scope、删除 `zpf.event`、`zpf-hook-handle`） |
| `docs/adr/README.md` | Modify | 索引新增 ADR-022 并标注 ADR-020 修订关系 |
| `crates/zpf-contract-kernel/contracts/kernel-v2.wit` | Create | 定义 `zpf:kernel@2.0.0` 元契约（`types` / `scope` / `ext` / `hook-handler`） |
| `crates/zpf-contract-kernel/src/lib.rs` | Modify | `with_builtin_kernel()` 同时预载 `zpf:kernel@1.0.0` 与 `zpf:kernel@2.0.0` |
| `Cargo.toml` | Modify | `[workspace.dependencies]` 增加 `regex = "1"`；从 `members` 移除 `plugins/zpf.event` |
| `crates/zpf-kernel/Cargo.toml` | Modify | 引入 `regex.workspace = true` |
| `crates/zpf-kernel/src/grants.rs` | Modify | `KernelPermissions` 扩展 `HookPermissions`（6 维模式表）与通配交集计算 |
| `crates/zpf-kernel/src/acl.rs` | Modify | 同步 `KernelPermissions` 非 `Copy`；新增 `check_hook_declare` / `check_hook_subscribe` / `check_hook_fire` 与 `hooks.*` 权限护栏 |
| `crates/zpf-kernel/src/manifest.rs` | Modify | 清单新增 `hook_points` / `hooks` / `extension_points` / 结构化 `contributes` 与静态校验 |
| `crates/zpf-kernel/src/manifest_loader.rs` | Modify | 三轨清单（`zpf.toml` / `package.json` / `Cargo.toml`）归一化新段 |
| `crates/zpf-kernel/src/router.rs` | Modify | `Binding` 支持 `owner-only` 不可转移句柄；提取 `invoke_slot` 供内核内置服务回调插件槽位 |
| `crates/zpf-kernel/src/scope.rs` | Create | 层级 `ScopeTree`（嵌套子作用域、绑定注册/Hook/清理回调、LIFO 递归销毁、panic 隔离） |
| `crates/zpf-kernel/src/scope_svc.rs` | Create | 内置系统服务 `zpf.kernel/scope@2.0.0` |
| `crates/zpf-kernel/src/cbor_wire.rs` | Modify | 新增 `scope@2.0.0`、`ext@2.0.0`、`hook-handler@2.0.0` 确定性 CBOR 编解码 |
| `crates/zpf-kernel/src/ext.rs` | Modify (Rewrite) | 跨运行时异步 `ExtRegistry` v2（4 模式调度与合并、RFC 6902 Patch、matcher/filter 下推、别名、dormant、watch、PayloadValidator） |
| `crates/zpf-kernel/src/ext_svc.rs` | Create | 内置系统服务 `zpf.kernel/ext@2.0.0` |
| `crates/zpf-kernel/src/kernel.rs` | Modify | 挂载 `ScopeTree` / `scope_svc` / `ext_svc`、Active 与 Lazy 静态发布、卸载统一走 `scopes.dispose_instance` |
| `crates/zpf-kernel/src/embedded.rs` | Modify | `declare_hook_point(HookPointSpec)`、`subscribe_native`、Core 插件自动授予自身声明的 `KernelPermissions` |
| `crates/zpf-kernel/src/lib.rs` | Modify | 导出新模块与公共类型 |
| `plugins/zpf.event/` | Delete | 统一到 `ext@2.0.0` `observe` 模式 |
| `crates/zpf-cli/Cargo.toml` & `crates/zpf-cli/src/lib.rs` | Modify | 移除 `zpf-event` 依赖与静态注册 |
| `crates/zpf-kernel/tests/dependency_closure.rs` | Modify | 更新依赖闭包测试说明 |
| `crates/zpf-sdk/src/ext.rs` & `entry.rs` / `host.rs` / `lib.rs` | Create / Modify | Rust native/proc SDK 接入 `ext@2.0.0` / `scope@2.0.0` 与 `zpf-hook-handle` 自动分发 |
| `crates/zpf-sdk-wasm/src/ext.rs` & `guest.rs` / `host.rs` / `lib.rs` | Create / Modify | Wasm Guest SDK 同构接入 |
| `packages/plugin-sdk/src/index.mjs` & `index.d.ts` & `test/*.test.mjs` | Modify | `@zpf/plugin-sdk` 桥接内核 `ext@2.0.0` / `scope@2.0.0` 与 `zpf-hook-handle` 自动分发 |
| `crates/zpf-kernel/tests/ext_v2_and_scope.rs` | Create | 内核级全功能与边界集成测试 |
| `crates/zpf-conformance/tests/ext_cross_runtime.rs` | Create | `native` / `proc` / `js` / `wasm` 跨运行时 HookBus 与 Scope 一致性测试 |

---

### Task 1: ADR-022 与 `zpf:kernel@2.0.0` 内置契约

**Files:**
- Create: `docs/adr/ADR-022-跨运行时HookBus与层级EffectScope.md`
- Modify: `docs/adr/README.md:45-60`
- Create: `crates/zpf-contract-kernel/contracts/kernel-v2.wit`
- Modify: `crates/zpf-contract-kernel/src/lib.rs:30-165`
- Test: `crates/zpf-contract-kernel/src/lib.rs` (inline `#[cfg(test)]`)

**Interfaces:**
- Consumes: `zpf_contract::parse_str`、`DirContractRegistry`
- Produces:
  - `zpf_contract_kernel::KERNEL_CONTRACT_V2_WIT: &str`
  - 内置契约包 `zpf:kernel@2.0.0`，包含接口 `types`、`scope`、`ext`、`hook-handler`

- [ ] **Step 1: 编写 ADR-022 并更新索引**

创建 `docs/adr/ADR-022-跨运行时HookBus与层级EffectScope.md`：

```markdown
# ADR-022 跨运行时 HookBus、层级 EffectScope 与事件总线统一

- 状态：已决定
- 日期：2027-01-01
- 决策方式：拍板
- 负责人：ZeroPluginFW 架构负责人
- 截止：v2 M3

## 背景

[ADR-020](ADR-020-双轨扩展模型与内核EffectScope.md) 在 `zpf-kernel` 中引入了轨道 B（`ext.rs`），但在真实构建全插件化复杂宿主应用时暴露出四类结构性缺陷：
1. `ext.rs` 的处理器是宿主进程内的同步 Rust 闭包 `Fn(Value) -> Value`，未通过 `kernel.wit` 暴露，`wasm` / `js` / `proc` / `exec` 插件无法声明或订阅 Hook；同时缺少异步、超时、失败策略、取消、matcher 下推、ACL 与自省。
2. `EffectScope` 仅绑定到插件实例粒度，无法按会话、子任务、临时能力激活等嵌套生命周期自动回收注册项。
3. 进程内事件同时存在 `ExtRegistry::emit_event` 与官方插件 `zpf.event` 两套重复设施（后者经审查为纯内存 `broadcast::channel`，不含持久化或重放）。
4. `DecisionOutcome` 语义过窄（`RequireApproval` 覆盖 `Rewrite`、不支持附加上下文与终止信号），无法承载统一闸门与转换管线。

## 选项

| 选项 | 说明 | 优点 | 缺点 |
| --- | --- | --- | --- |
| A：保留同步 `ext.rs`，由各宿主自建跨进程 Hook 桥 | 维持现状 | 内核改动小 | 每个宿主重复造轮子，违背“一切皆插件”的多运行时平权原则 |
| B：删除旧 `ext.rs` 与 `zpf.event`，在内核新增 `zpf:kernel@2.0.0`（`scope` / `ext` / `hook-handler`） | 全运行时统一走内置元服务；保留宿主异步闭包快速路径；不做旧 API 兼容层 | 零 C ABI / ZPP 破坏、全运行时平权、嵌套作用域原子回收、单一事件模型 | 需同步升级 `zpf-kernel`、`zpf-sdk`、`zpf-sdk-wasm` 与 `@zpf/plugin-sdk` |

## 判定标准

1. `native`、`wasm`、`proc`、`js`、`exec` 五类运行时对 Hook 声明、订阅、触发与嵌套作用域回收享有完全对等语义。
2. 零 C ABI 与 ZPP 线协议破坏，且保持 `zpf-kernel` 最小依赖闭包。
3. Hook 点支持插件自声明与运行期自发现，并由内核强制 ACL、超时、取消与失败策略。

## 决策

采用**选项 B**，正式修订 [ADR-020](ADR-020-双轨扩展模型与内核EffectScope.md)：
1. 新增内置元契约 `zpf:kernel@2.0.0`（与 `@1.0.0` 并存，确保所有既有加载器与 v1 契约零破坏），暴露 `scope`、`ext`、`hook-handler` 三个接口。
2. `hook-handler` 的回调方法固定命名为 `zpf-hook-handle`，避免与业务插件 `object_id == 0` 上的 `handle` 方法冲突，各运行时 SDK 在入口自动优先分发。
3. `scope` 资源句柄为内核强制 `owner-only`（不可通过 `own` 转移给其他插件，仅可 `borrow` 给 `zpf.kernel` 内置服务），防止越权撤销。
4. 删除旧 `ext.rs` 同步 API 与 `plugins/zpf.event`，进程内事件统一由 `ext@2.0.0` 的 `observe` 模式承载（支持 `.` 分段通配订阅与 `fire-context.attrs` 头部过滤）。

## 理由

- 复用内置系统服务机制（同 `zpf.kernel/registry@1.0.0`），天然穿过全部现有加载器与安全边界。
- 趁框架尚未稳定直接消除双总线与同步闭包的历史包袱，避免蹩脚兼容层。

## 影响

- 新增 `crates/zpf-contract-kernel/contracts/kernel-v2.wit`；
- 重写 `crates/zpf-kernel/src/ext.rs`，新增 `scope.rs`、`scope_svc.rs`、`ext_svc.rs`；
- 移除 `plugins/zpf.event`；
- 升级 `zpf-sdk`、`zpf-sdk-wasm`、`@zpf/plugin-sdk` 与三轨清单解析器。
```

并在 `docs/adr/README.md` 的索引表末尾追加一行：

```markdown
| [ADR-022](ADR-022-跨运行时HookBus与层级EffectScope.md) | 跨运行时 HookBus、层级 EffectScope 与事件总线统一（修订 ADR-020） | 已决定 | 拍板 | v2 M3 |
```

- [ ] **Step 2: 创建 `crates/zpf-contract-kernel/contracts/kernel-v2.wit`**

```wit
/// zpf 内核内置元契约 v2（ADR-022：跨运行时异步 HookBus 与层级 EffectScope）。
package zpf:kernel@2.0.0;

interface types {
  record kernel-error {
    code: u32,
    message: string,
    details: option<list<u8>>,
    retryable: bool,
  }

  record key-value {
    key: string,
    value: string,
  }
}

interface scope {
  use types.{kernel-error};

  /// 层级效应作用域（owner-only 不可转移句柄）。
  /// 丢弃句柄触发 `$release` 时，内核按 LIFO 递归撤销本作用域与全部子作用域关联的注册项。
  resource scope {
    /// 创建嵌套子作用域。
    child: func(label: string) -> own<scope>;
    /// 查询全局唯一作用域 ID。
    id: func() -> u64;
    /// 查询作用域标签。
    label: func() -> string;
    /// 将本实例已注册的能力 registration-id 绑定到当前作用域，作用域释放时自动 unregister。
    bind-registration: func(registration: u64) -> result<_, kernel-error>;
  }

  /// 在调用者实例根作用域下创建一个受管子作用域。
  root: func(label: option<string>) -> own<scope>;
}

interface ext {
  use types.{kernel-error, key-value};
  use scope.{scope};

  enum hook-mode {
    observe,
    transform,
    gate,
    collect,
  }

  enum fail-policy {
    open,
    closed,
  }

  record hook-point {
    id: string,
    mode: hook-mode,
    payload-type: string,
    matcher-field: option<string>,
    timeout-ms: option<u64>,
    fail: fail-policy,
    aliases: list<string>,
    doc: string,
  }

  record subscription {
    point: string,
    handler: string,
    matcher: option<string>,
    filter: list<key-value>,
    priority: s32,
    timeout-ms: option<u64>,
  }

  record subscription-info {
    id: u64,
    subscriber: string,
    sub: subscription,
    dormant: bool,
  }

  record contribution-info {
    id: u64,
    owner: string,
    point: string,
    descriptor: list<u8>,
  }

  record fire-context {
    attrs: list<key-value>,
    await-observers: bool,
  }

  enum decision {
    allow,
    ask,
    defer,
    deny,
  }

  record decision-outcome {
    kind: decision,
    reason: option<string>,
  }

  record hook-outcome {
    decision: option<decision-outcome>,
    replace: option<list<u8>>,
    patch: option<string>,
    updated-input: option<list<u8>>,
    context: list<list<u8>>,
    halt: option<string>,
    message: option<string>,
  }

  /// @open
  variant ext-event {
    point-declared(hook-point),
    point-removed(string),
    subscribed(tuple<u64, string>),
    unsubscribed(u64),
    contributed(tuple<u64, string>),
    withdrawn(u64),
  }

  declare-point: func(p: hook-point, s: option<borrow<scope>>) -> result<_, kernel-error>;
  subscribe: func(sub: subscription, s: option<borrow<scope>>) -> result<u64, kernel-error>;
  unsubscribe: func(id: u64) -> result<_, kernel-error>;

  /// 触发指定 Hook 点（按模式调度并合并结果）。
  /// @timeout(none)
  fire: func(point: string, payload: list<u8>, ctx: fire-context) -> result<hook-outcome, kernel-error>;

  declare-extension-point: func(
    id: string,
    schema: option<string>,
    doc: string,
    s: option<borrow<scope>>,
  ) -> result<_, kernel-error>;

  contribute: func(
    point: string,
    descriptor: list<u8>,
    s: option<borrow<scope>>,
  ) -> result<u64, kernel-error>;

  withdraw: func(id: u64) -> result<_, kernel-error>;

  list-points: func(prefix: option<string>) -> list<hook-point>;
  list-subscriptions: func(point: string) -> list<subscription-info>;
  list-contributions: func(point: string) -> list<contribution-info>;

  /// @timeout(none)
  watch: func(prefix: option<string>) -> stream<ext-event>;
}

/// Hook 订阅者实现的回调接口；方法名固定为 `zpf-hook-handle` 以避免与业务 `handle` 冲突。
interface hook-handler {
  use types.{kernel-error};
  use ext.{fire-context, hook-outcome};

  /// @timeout(none)
  zpf-hook-handle: func(
    point: string,
    handler: string,
    payload: list<u8>,
    ctx: fire-context,
  ) -> result<hook-outcome, kernel-error>;
}
```

- [ ] **Step 3: 在 `crates/zpf-contract-kernel/src/lib.rs` 编写失败测试**

在 `crates/zpf-contract-kernel/src/lib.rs` 的 `mod tests` 中新增测试：

```rust
#[test]
fn builtin_kernel_preloads_v1_and_v2_contracts() {
    let registry = DirContractRegistry::empty().with_builtin_kernel();
    let v2 = zpf_contract::parse_str("builtin:kernel-v2.wit", KERNEL_CONTRACT_V2_WIT)
        .expect("内置 kernel-v2.wit 必须合法");
    for iface in ["scope", "ext", "hook-handler"] {
        let expanded = v2.expand_interface("zpf:kernel", iface).unwrap();
        let prov = ProviderContract {
            fingerprint: expanded.fingerprint.clone(),
            tree_json: Some(expanded.tree_json.clone()),
        };
        assert_eq!(
            registry.check(&id(&format!("zpf.kernel/{iface}@2.0.0")), &prov),
            ContractVerdict::ExactMatch,
            "内置接口 zpf.kernel/{iface}@2.0.0 校验应一致"
        );
    }
    // 确认 v1 契约不受影响
    let v1 = zpf_contract::parse_str("builtin:kernel.wit", KERNEL_CONTRACT_WIT).unwrap();
    let reg_v1 = v1.expand_interface("zpf:kernel", "registry").unwrap();
    let prov_v1 = ProviderContract {
        fingerprint: reg_v1.fingerprint,
        tree_json: Some(reg_v1.tree_json),
    };
    assert_eq!(
        registry.check(&id("zpf.kernel/registry@1.0.0"), &prov_v1),
        ContractVerdict::ExactMatch
    );
}
```

- [ ] **Step 4: 运行测试验证失败**

Run: `cargo test -p zpf-contract-kernel builtin_kernel_preloads_v1_and_v2_contracts`
Expected: FAIL，编译错误提示 `KERNEL_CONTRACT_V2_WIT` 未定义。

- [ ] **Step 5: 实现 `KERNEL_CONTRACT_V2_WIT` 与 `with_builtin_kernel` 预载**

在 `crates/zpf-contract-kernel/src/lib.rs` 中：
1. 在 `KERNEL_CONTRACT_WIT` 下方增加：
```rust
/// 内置内核元契约 `zpf:kernel@2.0.0` 的 WIT 源文本（含 `scope`、`ext`、`hook-handler`，ADR-022）。
pub const KERNEL_CONTRACT_V2_WIT: &str = include_str!("../contracts/kernel-v2.wit");
```
2. 修改 `with_builtin_kernel`：
```rust
    /// 预载内置内核元契约 `zpf:kernel@1.0.0` 与 `zpf:kernel@2.0.0`（若目录中已提供同版本则保留目录文件）。
    pub fn with_builtin_kernel(mut self) -> Self {
        for (source, wit_text) in [
            ("<builtin:zpf:kernel@1.0.0>", KERNEL_CONTRACT_WIT),
            ("<builtin:zpf:kernel@2.0.0>", KERNEL_CONTRACT_V2_WIT),
        ] {
            let contract = zpf_contract::parse_str(source, wit_text)
                .unwrap_or_else(|e| panic!("内置 {source} 必须合法: {e}"));
            for package in &contract.packages {
                let key = kernel_package_name(&package.name);
                let versions = self.packages.entry(key).or_default();
                if versions.iter().all(|p| p.version != package.version) {
                    versions.push(PackageEntry {
                        wit_name: package.name.clone(),
                        version: package.version.clone(),
                        file: PathBuf::from(source),
                        contract: contract.clone(),
                    });
                }
            }
        }
        self
    }
```

- [ ] **Step 6: 运行测试验证通过并提交**

Run: `cargo test -p zpf-contract-kernel`
Expected: PASS（含 `builtin_kernel_preloads_v1_and_v2_contracts` 全部通过）。

```bash
git add docs/adr/ADR-022-跨运行时HookBus与层级EffectScope.md docs/adr/README.md crates/zpf-contract-kernel/contracts/kernel-v2.wit crates/zpf-contract-kernel/src/lib.rs
git commit -m "feat(contract-kernel): 新增 ADR-022 与内置 zpf:kernel@2.0.0 元契约"
```

---

### Task 2: `KernelPermissions` 扩展 `hooks.*` 权限计算与 ACL 校验

**Files:**
- Modify: `Cargo.toml` (`[workspace.dependencies]`)
- Modify: `crates/zpf-kernel/Cargo.toml`
- Modify: `crates/zpf-kernel/src/grants.rs:50-100`
- Modify: `crates/zpf-kernel/src/acl.rs:170-360`
- Modify: `crates/zpf-kernel/src/host.rs:75-120`
- Modify: `crates/zpf-kernel/src/router.rs` (`caller_acl` 存储与读取)
- Modify: `crates/zpf-kernel/src/kernel.rs` (`kernel_perms` 传值改引用或 `.clone()`)
- Test: `crates/zpf-kernel/src/grants.rs`, `crates/zpf-kernel/src/acl.rs`

**Interfaces:**
- Consumes: 现有 `grants::compute_kernel_permissions`、`acl`、`Manifest`
- Produces:
  - `grants::HookPermissions { declare, fire, gate, transform, collect, observe: Vec<String> }`
  - `grants::hook_pattern_matches(pattern: &str, point_id: &str) -> bool`
  - `grants::KernelPermissions::full_host() -> Self`、`from_declared(declared: &toml::Table) -> Self`
  - `acl::check_hook_declare(plugin_name: &str, perms: &KernelPermissions, is_kernel_internal: bool, point_id: &str) -> Result<()>`
  - `acl::check_hook_subscribe_kind(plugin_name: &str, perms: &KernelPermissions, is_kernel_internal: bool, mode_str: &str, point_id: &str) -> Result<()>`
  - `acl::check_hook_fire(plugin_name: &str, caller_instance: InstanceId, point_owner: InstanceId, perms: &KernelPermissions, is_kernel_internal: bool, point_id: &str) -> Result<()>`

- [ ] **Step 1: 在 `Cargo.toml` 与 `crates/zpf-kernel/Cargo.toml` 声明 `regex`**

在根 `Cargo.toml` 的 `[workspace.dependencies]` 按字母序加入：
```toml
regex = "1"
```
在 `crates/zpf-kernel/Cargo.toml` 的 `[dependencies]` 加入：
```toml
regex.workspace = true
```

- [ ] **Step 2: 编写 `grants.rs` 与 `acl.rs` 失败测试**

在 `crates/zpf-kernel/src/grants.rs` 测试模块追加：

```rust
#[test]
fn hook_pattern_matching_and_permission_intersection() {
    assert!(hook_pattern_matches("*", "demo.tool.pre"));
    assert!(hook_pattern_matches(">", "demo.tool.pre"));
    assert!(hook_pattern_matches("demo.*", "demo.tool"));
    assert!(!hook_pattern_matches("demo.*", "demo.tool.pre"));
    assert!(hook_pattern_matches("demo.>", "demo.tool.pre"));
    assert!(hook_pattern_matches("demo.>", "demo"));
    assert!(hook_pattern_matches("demo.tool.*", "demo.tool.pre"));
    assert!(!hook_pattern_matches("demo.tool.*", "other.tool.pre"));

    let declared = toml_table(
        r#"
        "hooks.gate" = ["demo.tool.>"]
        "hooks.observe" = ["*"]
        "hooks.declare" = ["shared.>"]
    "#,
    );
    let granted = toml_table(
        r#"
        "hooks.gate" = ["demo.tool.pre", "other.tool.pre"]
        "hooks.observe" = ["demo.>"]
    "#,
    );
    let perms = compute_kernel_permissions(&declared, &granted);
    assert_eq!(perms.hooks.gate, vec!["demo.tool.pre"]);
    assert_eq!(perms.hooks.observe, vec!["demo.>"]);
    assert!(perms.hooks.declare.is_empty());
}
```

在 `crates/zpf-kernel/src/acl.rs` 测试模块追加：

```rust
#[test]
fn hook_acl_enforces_namespace_mode_and_fire_ownership() {
    let empty = KernelPermissions::default();
    // 1) 插件默认只能声明以自身名称为前缀的 hook 点
    assert!(check_hook_declare("demo.alpha", &empty, false, "demo.alpha.ready").is_ok());
    assert!(check_hook_declare("demo.alpha", &empty, false, "demo.alpha").is_ok());
    assert!(check_hook_declare("demo.alpha", &empty, false, "other.ready").is_err());

    let mut with_declare = KernelPermissions::default();
    with_declare.hooks.declare = vec!["other.>".into()];
    assert!(check_hook_declare("demo.alpha", &with_declare, false, "other.ready").is_ok());

    // 2) 订阅不同模式校验对应 hooks.<mode> 权限
    let mut sub_perms = KernelPermissions::default();
    sub_perms.hooks.observe = vec!["demo.>".into()];
    sub_perms.hooks.gate = vec!["demo.tool.pre".into()];
    assert!(check_hook_subscribe_kind("demo.sub", &sub_perms, false, "observe", "demo.a.b").is_ok());
    assert!(check_hook_subscribe_kind("demo.sub", &sub_perms, false, "gate", "demo.tool.pre").is_ok());
    assert!(check_hook_subscribe_kind("demo.sub", &sub_perms, false, "gate", "demo.tool.post").is_err());
    assert!(check_hook_subscribe_kind("demo.sub", &sub_perms, false, "transform", "demo.a").is_err());

    // 3) fire 仅限点声明者、持有 hooks.fire 或内核/宿主上下文
    let owner = crate::slot::InstanceId::next();
    let other = crate::slot::InstanceId::next();
    assert!(check_hook_fire("demo.p", owner, owner, &empty, false, "demo.p.ev").is_ok());
    assert!(check_hook_fire("demo.other", other, owner, &empty, false, "demo.p.ev").is_err());
    let mut with_fire = KernelPermissions::default();
    with_fire.hooks.fire = vec!["demo.p.>".into()];
    assert!(check_hook_fire("demo.other", other, owner, &with_fire, false, "demo.p.ev").is_ok());
}
```

- [ ] **Step 3: 运行测试验证失败**

Run: `cargo test -p zpf-kernel hook_pattern_matching_and_permission_intersection`
Expected: FAIL，函数与结构体未定义。

- [ ] **Step 4: 实现 `HookPermissions`、`hook_pattern_matches` 与 `acl` 校验函数**

在 `crates/zpf-kernel/src/grants.rs` 中：

```rust
/// 核级 Hook 权限集合（6 个维度均采用点分通配模式列表）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HookPermissions {
    pub declare: Vec<String>,
    pub fire: Vec<String>,
    pub gate: Vec<String>,
    pub transform: Vec<String>,
    pub collect: Vec<String>,
    pub observe: Vec<String>,
}

impl HookPermissions {
    pub fn allow_all() -> Self {
        let all = vec!["*".to_string()];
        Self {
            declare: all.clone(),
            fire: all.clone(),
            gate: all.clone(),
            transform: all.clone(),
            collect: all.clone(),
            observe: all,
        }
    }

    pub fn matches_for(&self, kind: &str, point_id: &str) -> bool {
        let list = match kind {
            "declare" => &self.declare,
            "fire" => &self.fire,
            "gate" => &self.gate,
            "transform" => &self.transform,
            "collect" => &self.collect,
            "observe" => &self.observe,
            _ => return false,
        };
        list.iter().any(|pat| hook_pattern_matches(pat, point_id))
    }
}

/// 点分 Hook ID 通配匹配：
/// - `*`（单独）或 `>` / `#`（单独）匹配任意非空 ID；
/// - 中间段的 `*` 匹配单个非空段；
/// - 末尾段的 `>` 或 `#` 匹配零个或多个剩余段（如 `demo.>` 匹配 `demo`、`demo.a`、`demo.a.b`）。
pub fn hook_pattern_matches(pattern: &str, target: &str) -> bool {
    if target.is_empty() || pattern.is_empty() {
        return false;
    }
    if pattern == "*" || pattern == ">" || pattern == "#" {
        return true;
    }
    let pat_segs: Vec<&str> = pattern.split('.').collect();
    let tgt_segs: Vec<&str> = target.split('.').collect();
    for (idx, p) in pat_segs.iter().enumerate() {
        if *p == ">" || *p == "#" {
            return idx == pat_segs.len() - 1 && tgt_segs.len() >= idx;
        }
        let Some(t) = tgt_segs.get(idx) else {
            return false;
        };
        if *p != "*" && p != t {
            return false;
        }
    }
    pat_segs.len() == tgt_segs.len()
}

/// 判定模式 `narrow` 是否被模式 `broad` 覆盖（用于 `declared ∩ granted` 单向收紧）。
fn hook_pattern_covers(broad: &str, narrow: &str) -> bool {
    if broad == narrow || broad == "*" || broad == ">" || broad == "#" {
        return true;
    }
    if narrow == "*" || narrow == ">" || narrow == "#" {
        return false;
    }
    if !narrow.contains('*') && !narrow.contains('>') && !narrow.contains('#') {
        return hook_pattern_matches(broad, narrow);
    }
    // 两者均含通配符时：broad 必须以 `prefix.>` / `prefix.#` 结尾且 narrow 拥有相同段前缀
    if let Some(prefix) = broad
        .strip_suffix(".>")
        .or_else(|| broad.strip_suffix(".#"))
    {
        return narrow == prefix || narrow.starts_with(&format!("{prefix}."));
    }
    false
}

fn read_hook_perm_list(table: &toml::Table, sub_key: &str) -> Vec<String> {
    let dotted = format!("hooks.{sub_key}");
    let val = table
        .get(&dotted)
        .or_else(|| table.get("hooks").and_then(toml::Value::as_table).and_then(|t| t.get(sub_key)));
    match val {
        Some(toml::Value::Array(arr)) => arr
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect(),
        Some(toml::Value::String(s)) => vec![s.clone()],
        _ => Vec::new(),
    }
}

fn intersect_hook_patterns(declared: &[String], granted: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for g in granted {
        if declared.iter().any(|d| hook_pattern_covers(d, g)) && !out.contains(g) {
            out.push(g.clone());
        }
    }
    for d in declared {
        if granted.iter().any(|g| hook_pattern_covers(g, d)) && !out.contains(d) {
            out.push(d.clone());
        }
    }
    out
}
```

更新 `KernelPermissions`（移除 `Copy` 保留 `Clone`）：
```rust
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KernelPermissions {
    pub kernel_manage: bool,
    pub host_stdio: bool,
    pub host_tty: bool,
    pub hooks: HookPermissions,
}

impl KernelPermissions {
    /// 宿主与内核内部上下文使用的全权限集（注：与 ZPF-C 合并后，`loopback_capture` 须保持默认 `false`）。
    pub fn full_host() -> Self {
        Self {
            kernel_manage: true,
            host_stdio: false,
            host_tty: false,
            hooks: HookPermissions::allow_all(),
        }
    }

    /// 按清单自身声明授予全部内核级权限（供 Core 静态核心插件使用）。
    pub fn from_declared(declared: &toml::Table) -> Self {
        compute_kernel_permissions(declared, declared)
    }
}
```
在 `compute_kernel_permissions` 中计算 `hooks` 6 个维度的交集。

在 `crates/zpf-kernel/src/acl.rs` 中新增：
```rust
pub fn check_hook_declare(
    plugin_name: &str,
    perms: &KernelPermissions,
    is_kernel_internal: bool,
    point_id: &str,
) -> Result<()> {
    if is_kernel_internal {
        return Ok(());
    }
    let own_ns = point_id == plugin_name || point_id.starts_with(&format!("{plugin_name}."));
    if own_ns || perms.hooks.matches_for("declare", point_id) {
        Ok(())
    } else {
        Err(ZpfError::new(
            ErrorCode::PermissionDenied,
            format!(
                "插件 `{plugin_name}` 缺少 `hooks.declare` 权限，不能声明外部命名空间 Hook 点 `{point_id}`"
            ),
        ))
    }
}

pub fn check_hook_subscribe_kind(
    plugin_name: &str,
    perms: &KernelPermissions,
    is_kernel_internal: bool,
    mode_str: &str,
    point_id: &str,
) -> Result<()> {
    if is_kernel_internal || perms.hooks.matches_for(mode_str, point_id) {
        Ok(())
    } else {
        Err(ZpfError::new(
            ErrorCode::PermissionDenied,
            format!(
                "插件 `{plugin_name}` 缺少 `hooks.{mode_str}` 权限，不能订阅 `{point_id}`"
            ),
        ))
    }
}

pub fn check_hook_fire(
    plugin_name: &str,
    caller_instance: crate::slot::InstanceId,
    point_owner: crate::slot::InstanceId,
    perms: &KernelPermissions,
    is_kernel_internal: bool,
    point_id: &str,
) -> Result<()> {
    if is_kernel_internal
        || caller_instance == point_owner
        || perms.hooks.matches_for("fire", point_id)
    {
        Ok(())
    } else {
        Err(ZpfError::new(
            ErrorCode::PermissionDenied,
            format!(
                "插件 `{plugin_name}` 不是 Hook 点 `{point_id}` 的声明者，且缺少 `hooks.fire` 权限"
            ),
        ))
    }
}
```
同时更新 `acl.rs` / `host.rs` / `router.rs` / `kernel.rs` 中接收 `KernelPermissions` 的签名为 `&KernelPermissions` 或 `.clone()`：
- 将 `"hook-handler"` 加入 `acl::KERNEL_INTERNAL_ONLY_INTERFACES`（变为 `&["loader", "source", "hook-handler"]`），防止普通插件绕过 HookBus 直接查找并调用他人的 `zpf.kernel/hook-handler`；
- 在 `acl::check_update_grants_with_context` 中禁止运行期修改 `hooks.*`（同 `kernel.*` / `host.*`，列为内核安全边界不可热放宽）。

- [ ] **Step 5: 运行全内核测试与依赖闭包测试**

Run: `cargo test -p zpf-kernel`
Expected: PASS（含 `dependency_closure` 测试通过，确认 `regex` 不触发任何禁止项）。

```bash
git add Cargo.toml crates/zpf-kernel/Cargo.toml crates/zpf-kernel/src/grants.rs crates/zpf-kernel/src/acl.rs crates/zpf-kernel/src/host.rs crates/zpf-kernel/src/router.rs crates/zpf-kernel/src/kernel.rs
git commit -m "feat(kernel): 扩展 KernelPermissions 支持 hooks.* 通配权限与 ACL 校验"
```

---

### Task 3: 清单与三轨加载器扩展（`hook_points` / `hooks` / `extension_points` / `contributes`）

**Files:**
- Modify: `crates/zpf-kernel/src/manifest.rs:30-160, 420-520`
- Modify: `crates/zpf-kernel/src/manifest_loader.rs:420-690`
- Test: `crates/zpf-kernel/src/manifest.rs`, `crates/zpf-kernel/src/manifest_loader.rs`

**Interfaces:**
- Consumes: `regex::Regex`、`humantime_serde`
- Produces:
  - `manifest::HookModeDecl { Observe, Transform, Gate, Collect }`
  - `manifest::FailPolicyDecl { Open, Closed }`
  - `manifest::HookPointDecl`、`HookSubDecl`、`ExtensionPointDecl`、`ContributeDecl`
  - `Manifest` 新增字段：`hook_points: Vec<HookPointDecl>`、`hooks: Vec<HookSubDecl>`、`extension_points: Vec<ExtensionPointDecl>`、`contributes: Vec<ContributeDecl>`

- [ ] **Step 1: 在 `manifest.rs` 与 `manifest_loader.rs` 编写失败测试**

在 `crates/zpf-kernel/src/manifest.rs` 测试模块追加：

```rust
#[test]
fn parses_and_validates_hook_points_hooks_extension_points_and_contributes() {
    let raw = r#"
schema = 2

[plugin]
name = "demo.guard"
version = "1.0.0"
origin = "local:demo-guard"

[runtime]
loader = "native"

[[hook_points]]
id = "demo.guard.pre"
mode = "gate"
payload = "demo:hooks/types.pre-payload"
matcher_field = "tool"
timeout = "15s"
fail = "closed"
aliases = ["legacy:PreTool"]
doc = "前置拦截"

[[hooks]]
point = "demo.guard.pre"
handler = "check-shell"
matcher = "bash|sh"
priority = 50
timeout = "5s"
filter = { env = "prod" }

[[extension_points]]
id = "demo.guard.rule"
schema = "{\"type\":\"object\"}"
doc = "规则扩展点"

[[contributes]]
point = "demo.guard.rule"
descriptor = { name = "no-rm-rf" }
"#;
    let m = Manifest::parse(raw, "zpf.toml").expect("新段应合法解析");
    assert_eq!(m.hook_points.len(), 1);
    assert_eq!(m.hook_points[0].timeout, Some(Duration::from_secs(15)));
    assert_eq!(m.hooks.len(), 1);
    assert_eq!(m.hooks[0].priority, 50);
    assert_eq!(m.extension_points.len(), 1);
    assert_eq!(m.contributes.len(), 1);

    // 非法正则必须在静态校验期拒绝
    let bad_regex = raw.replace("bash|sh", "[unclosed");
    assert!(Manifest::parse(&bad_regex, "zpf.toml").is_err());
}
```

在 `crates/zpf-kernel/src/manifest_loader.rs` 测试模块追加：

```rust
#[test]
fn package_json_and_cargo_toml_normalize_hook_and_extension_sections() {
    let tmp = tempfile::tempdir().unwrap();
    let js_dir = tmp.path().join("js-plug");
    std::fs::create_dir_all(&js_dir).unwrap();
    std::fs::write(
        js_dir.join("package.json"),
        r#"{
          "name": "@demo/hook-js",
          "version": "1.0.0",
          "main": "index.mjs",
          "zpf": {
            "loader": "js",
            "hookPoints": [
              { "id": "demo.js.ev", "mode": "observe", "doc": "事件" }
            ],
            "hooks": [
              { "point": "demo.js.ev", "handler": "on-ev", "priority": 10 }
            ],
            "extensionPoints": [
              { "id": "demo.js.slot", "doc": "插槽" }
            ],
            "contributes": [
              { "point": "demo.js.slot", "descriptor": { "name": "item1" } }
            ]
          }
        }"#,
    )
    .unwrap();
    let loaded = load_manifest_from_dir(&js_dir, &ManifestLoadOptions::default()).unwrap();
    assert_eq!(loaded.manifest.hook_points.len(), 1);
    assert_eq!(loaded.manifest.hooks.len(), 1);
    assert_eq!(loaded.manifest.extension_points.len(), 1);
    assert_eq!(loaded.manifest.contributes.len(), 1);
}
```

- [ ] **Step 2: 运行测试验证失败**

Run: `cargo test -p zpf-kernel parses_and_validates_hook_points_hooks_extension_points_and_contributes`
Expected: FAIL，未知字段 `hook_points`。

- [ ] **Step 3: 实现清单数据结构、静态校验与三轨归一化**

在 `crates/zpf-kernel/src/manifest.rs` 定义：

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HookModeDecl {
    Observe,
    Transform,
    Gate,
    Collect,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum FailPolicyDecl {
    #[default]
    Open,
    Closed,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HookPointDecl {
    pub id: String,
    pub mode: HookModeDecl,
    #[serde(default)]
    pub payload: String,
    pub matcher_field: Option<String>,
    #[serde(default, with = "humantime_serde")]
    pub timeout: Option<Duration>,
    #[serde(default)]
    pub fail: FailPolicyDecl,
    #[serde(default)]
    pub aliases: Vec<String>,
    #[serde(default)]
    pub doc: String,
}

fn default_hook_priority() -> i32 {
    100
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HookSubDecl {
    pub point: String,
    pub handler: String,
    pub matcher: Option<String>,
    #[serde(default)]
    pub filter: BTreeMap<String, String>,
    #[serde(default = "default_hook_priority")]
    pub priority: i32,
    #[serde(default, with = "humantime_serde")]
    pub timeout: Option<Duration>,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExtensionPointDecl {
    pub id: String,
    pub schema: Option<String>,
    #[serde(default)]
    pub doc: String,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ContributeDecl {
    pub point: String,
    pub descriptor: toml::Value,
}
```

并在 `Manifest` 上替换 `contributes` 为支持两种语法的自定义反序列化 `deserialize_contributes`（兼容既有的 `[contributes] tools = [...]` 简写与标准 `[[contributes]]` 数组），同时新增：
```rust
    #[serde(default)]
    pub hook_points: Vec<HookPointDecl>,
    #[serde(default)]
    pub hooks: Vec<HookSubDecl>,
    #[serde(default)]
    pub extension_points: Vec<ExtensionPointDecl>,
    #[serde(default, deserialize_with = "deserialize_contributes")]
    pub contributes: Vec<ContributeDecl>,
```
在 `Manifest::validate` 中校验：
1. `ContractOnly`（`loader = "none"`）禁止声明 `hook_points` / `hooks` / `extension_points` / `contributes`；
2. 放宽 `ActivationMode::Lazy` 的校验（`manifest.rs:495-503`）：由 `self.provides.is_empty()` 改为 `self.provides.is_empty() && self.hooks.is_empty()`，允许纯 Hook 订阅插件启用懒激活；
3. `hook_points[i].id` 必须匹配 `[a-z0-9_.-]+`、不含空段与通配符；`aliases` 不可为空且不可与 `id` 重复；
4. `hooks[i].point` 与 `handler` 非空；若 `matcher` 存在，调用 `regex::Regex::new(m)` 验证正则合法；
5. `extension_points[i].id`、`contributes[i].point` 非空。

在 `crates/zpf-kernel/src/manifest_loader.rs` 中，为 `package.json`（同时接受 camelCase `hookPoints`/`extensionPoints` 与 snake_case `hook_points`/`extension_points`）和 `Cargo.toml`（`package.metadata.zpf.{hook_points,hooks,extension_points,contributes}`）完成归一化并调用 `manifest.validate(&file)`。

- [ ] **Step 4: 运行测试验证通过并提交**

Run: `cargo test -p zpf-kernel`
Expected: PASS。

```bash
git add crates/zpf-kernel/src/manifest.rs crates/zpf-kernel/src/manifest_loader.rs
git commit -m "feat(kernel): 三轨清单支持 hook_points/hooks/extension_points/contributes 声明与校验"
```

---

### Task 4: 路由器支持 `owner-only` 不可转移句柄与 `invoke_slot`

**Files:**
- Modify: `crates/zpf-kernel/src/router.rs:100-140, 470-520, 640-900`
- Test: `crates/zpf-kernel/src/router.rs` (inline `#[cfg(test)]`)

**Interfaces:**
- Consumes: `Router`、`InstanceSlot`、`Caller`、`InvokeOpts`、`HandleArg`
- Produces:
  - `Router::register_owner_only_anonymous(&self, provider_slot: &Arc<InstanceSlot>, owner: InstanceId, token: u64) -> Result<u64>`
  - `Router::resolve_borrowed_anonymous_token(&self, callee: InstanceId, handle: u64, expected_provider_slot: InstanceId) -> Result<u64>`
  - `Router::invoke_slot(&self, caller: &Caller, slot: &Arc<InstanceSlot>, method: &str, payload: Bytes, codec: Codec, opts: InvokeOpts) -> Result<Reply>`

- [ ] **Step 1: 在 `crates/zpf-kernel/src/router.rs` 编写失败测试**

在 `router.rs` 的 `#[cfg(test)] mod tests` 中追加：

```rust
#[tokio::test]
async fn owner_only_handle_blocks_own_and_non_kernel_borrow_but_allows_kernel_borrow() {
    let env = RouterTestEnv::new();
    let kernel_slot = env.add_slot("zpf.kernel", MockEcho::new());
    env.router.mark_kernel_builtin(kernel_slot.id());
    let slot_a = env.add_slot("test.a", MockEcho::new());
    let slot_b = env.add_slot("test.b", MockEcho::new());

    // 由内核内置服务创建归属 slot_a 的 owner-only 句柄
    let scope_h = env
        .router
        .register_owner_only_anonymous(&kernel_slot, slot_a.id(), 42)
        .unwrap();

    // 1) 经 Own 传给普通插件 B 必须被拒绝
    let err_own = env
        .router
        .invoke_with_handles(
            &env.caller(&slot_a),
            env.bind_slot(&slot_a, &slot_b),
            "echo",
            Bytes::new(),
            Codec::Raw,
            InvokeOpts::default(),
            &[HandleArg::Own(scope_h)],
        )
        .await
        .unwrap_err();
    assert_eq!(err_own.code, ErrorCode::PermissionDenied);

    // 2) 经 Borrow 传给普通插件 B 必须被拒绝
    let err_borrow_b = env
        .router
        .invoke_with_handles(
            &env.caller(&slot_a),
            env.bind_slot(&slot_a, &slot_b),
            "echo",
            Bytes::new(),
            Codec::Raw,
            InvokeOpts::default(),
            &[HandleArg::Borrow(scope_h)],
        )
        .await
        .unwrap_err();
    assert_eq!(err_borrow_b.code, ErrorCode::PermissionDenied);

    // 3) 经 Borrow 传给内核内置槽位放行，且内置槽位可还原 token == 42
    let (passed, _lease) = env
        .router
        .pass_handles(&env.caller(&slot_a), kernel_slot.id(), &[HandleArg::Borrow(scope_h)])
        .unwrap();
    let token = env
        .router
        .resolve_borrowed_anonymous_token(kernel_slot.id(), passed[0], kernel_slot.id())
        .unwrap();
    assert_eq!(token, 42);
}

#[tokio::test]
async fn invoke_slot_propagates_origin_depth_and_cancel() {
    let env = RouterTestEnv::new();
    let caller_slot = env.add_slot("zpf.kernel", MockEcho::new());
    let target_slot = env.add_slot("test.sub", MockEcho::new());

    // 超过 MAX_CALL_DEPTH（32）必须拒绝，防止 Hook 无限递归
    let mut deep_origin = Vec::new();
    for i in 0..crate::acl::MAX_CALL_DEPTH {
        deep_origin.push(PluginId {
            name: format!("test.p{i}"),
            version: semver::Version::new(1, 0, 0),
            publisher: String::new(),
        });
    }
    let opts = InvokeOpts {
        origin: deep_origin,
        ..Default::default()
    };
    let err = env
        .router
        .invoke_slot(
            &env.caller(&caller_slot),
            &target_slot,
            "zpf-hook-handle",
            Bytes::new(),
            Codec::Cbor,
            opts,
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::ResourceExhausted);
}
```

- [ ] **Step 2: 运行测试验证失败**

Run: `cargo test -p zpf-kernel owner_only_handle_blocks`
Expected: FAIL，方法未定义。

- [ ] **Step 3: 实现 `owner_only` 句柄约束与 `invoke_slot`**

1. 在 `Binding` 结构体中新增字段：
```rust
struct Binding {
    owner: InstanceId,
    target: Target,
    borrowed: bool,
    /// `true` 表示句柄只能归原所有者持有（如 `zpf:kernel/scope`）：
    /// 禁止 `Own` 转移与普通应答转出，仅允许 `Borrow` 给 `zpf.kernel` 内置服务。
    owner_only: bool,
}
```
现有 `insert` 默认设 `owner_only: false`；新增 `register_owner_only_anonymous` 创建 `owner_only: true` 的匿名句柄，同时记录内核内置服务 `kernel_builtin_instances: HashSet<InstanceId>`（由 `mark_kernel_builtin(instance: InstanceId)` 在 `Kernel::build` 注册内置服务槽位时登记）。

2. 在 `pass_handles` 校验循环中增加守卫：
```rust
if b.owner_only {
    match arg {
        HandleArg::Own(_) => {
            return Err(ZpfError::new(
                ErrorCode::PermissionDenied,
                format!("句柄 {id} 为 owner-only（如 EffectScope），禁止转移所有权"),
            ));
        }
        HandleArg::Borrow(_) if !bindings.kernel_builtin_instances.contains(&callee) => {
            return Err(ZpfError::new(
                ErrorCode::PermissionDenied,
                format!("句柄 {id} 为 owner-only，仅允许借给内核内置元服务"),
            ));
        }
        HandleArg::Borrow(_) => {}
    }
}
```
并在 `adopt_reply` 中阻止非内核内置服务把 `owner_only` 句柄通过应答转出（`zpf.kernel/scope` 创建的新句柄走 `register_owner_only_anonymous` 直接写入 `owner = caller.instance`，返回给 `adopt_reply` 前或改为经专门字段 `adopt_reply` 放行 `callee == kernel_builtin` 转移给 `caller` 并保持 `owner_only = true`！具体做法：`scope_svc` 用 `register_owner_only_anonymous(&scope_slot, scope_slot.id(), token)` 创建后放进 `Reply.handles`，在 `adopt_reply` 中当 `bindings.kernel_builtin_instances.contains(&callee_id)` 时允许移交 `owner_only` 句柄给 `caller.instance` 并保留 `owner_only = true`——这样 100% 符合 WIT `own<scope>` 返回值语义与 `zpf-bindgen` 编码规范！）。

3. 新增 `resolve_borrowed_anonymous_token`：
```rust
pub(crate) fn resolve_borrowed_anonymous_token(
    &self,
    callee: InstanceId,
    handle: u64,
    expected_provider_slot: InstanceId,
) -> Result<u64> {
    let bindings = self.lock_bindings();
    let Some(b) = bindings.map.get(&handle) else {
        return Err(invalid_handle(handle));
    };
    if b.owner != callee {
        return Err(invalid_handle(handle));
    }
    match &b.target {
        Target::Anonymous(guard) if guard.slot.id() == expected_provider_slot => Ok(guard.token),
        _ => Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            format!("句柄 {handle} 不是预期的内核作用域句柄"),
        )),
    }
}
```

4. 提取 `invoke_slot`：将 `Router::invoke` 中从解析 `slot` 之后的逻辑提取为共享方法 `invoke_prepared_slot`（含 `validate_headers`、构造 `origin` 链与 `MAX_CALL_DEPTH` 检查、`slot.try_acquire_inflight()`、`deadline` 计算、`parent_cancel` 订阅、`tokio::select!` 取消监听、`max_payload_size` 校验、`report_fault`），供 `invoke` 与 `invoke_slot` 共用。

- [ ] **Step 4: 运行测试验证通过并提交**

Run: `cargo test -p zpf-kernel router::tests`
Expected: PASS。

```bash
git add crates/zpf-kernel/src/router.rs
git commit -m "feat(router): 支持 owner-only 不可转移句柄与内核 invoke_slot 路由原语"
```

---

### Task 5: 层级 `EffectScope` 树（`scope.rs` + `scope_svc.rs`）与 v2 CBOR 编解码

**Files:**
- Create: `crates/zpf-kernel/src/scope.rs`
- Create: `crates/zpf-kernel/src/scope_svc.rs`
- Modify: `crates/zpf-kernel/src/cbor_wire.rs`
- Modify: `crates/zpf-kernel/src/lib.rs`
- Test: `crates/zpf-kernel/src/scope.rs`

**Interfaces:**
- Consumes: `InstanceId`、`RegistrationId`、`Registry`、`Router::register_owner_only_anonymous`
- Produces:
  - `scope::ScopeId(u64)`、`scope::ScopeTree`：
    - `root_of(&self, owner: InstanceId) -> ScopeId`
    - `create_child(&self, owner: InstanceId, parent: ScopeId, label: String) -> Result<ScopeId>`
    - `verify_owner(&self, scope: ScopeId, owner: InstanceId) -> Result<()>`
    - `bind_registration(&self, scope: ScopeId, owner: InstanceId, reg_id: RegistrationId) -> Result<()>`
    - `register_cleanup(&self, scope: ScopeId, owner: InstanceId, cleanup: CleanupFn) -> Result<()>`
    - `dispose_scope(&self, scope: ScopeId)`（递归 LIFO，隔离 panic，含 `registry.unregister` 回调）
    - `dispose_instance(&self, owner: InstanceId)`
  - `scope_svc::ScopeSystemService`（实现 `Instance`，承载 `zpf.kernel/scope@2.0.0`）
  - `cbor_wire` 中的 `scope@2.0.0` 与 `ext@2.0.0` 完整确定性 CBOR 编解码

- [ ] **Step 1: 创建 `crates/zpf-kernel/src/scope.rs` 并先写单元测试**

```rust
//! 层级 `EffectScope` 树（ADR-022 / F2）。
//!
//! 每个插件实例拥有唯一的隐式根作用域；可按需创建任意深度的子作用域（如会话、子任务、临时能力激活）。
//! 丢弃 `own<scope>` 或卸载实例时，在锁内摘除整棵子树与关联记录，释锁后按 LIFO 逆序执行清理回调并隔离 panic。

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use crate::error::{ErrorCode, Result, ZpfError};
use crate::registry::{RegistrationId, Registry};
use crate::slot::InstanceId;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ScopeId(pub u64);

pub type CleanupFn = Box<dyn FnOnce() + Send + 'static>;

struct ScopeNode {
    id: ScopeId,
    owner: InstanceId,
    parent: Option<ScopeId>,
    label: String,
    children: Vec<ScopeId>,
    registrations: Vec<RegistrationId>,
    cleanups: Vec<CleanupFn>,
}

#[derive(Default)]
struct ScopeState {
    roots: HashMap<InstanceId, ScopeId>,
    nodes: HashMap<ScopeId, ScopeNode>,
}

pub struct ScopeTree {
    next_id: AtomicU64,
    state: Mutex<ScopeState>,
    registry: Arc<Registry>,
}

impl ScopeTree {
    pub fn new(registry: Arc<Registry>) -> Self {
        Self {
            next_id: AtomicU64::new(1),
            state: Mutex::new(ScopeState::default()),
            registry,
        }
    }

    fn alloc(&self) -> ScopeId {
        ScopeId(self.next_id.fetch_add(1, Ordering::Relaxed))
    }

    /// 获取或惰性创建该实例的隐式根作用域。
    pub fn root_of(&self, owner: InstanceId) -> ScopeId {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(&id) = st.roots.get(&owner) {
            return id;
        }
        let id = self.alloc();
        st.roots.insert(owner, id);
        st.nodes.insert(
            id,
            ScopeNode {
                id,
                owner,
                parent: None,
                label: "instance-root".into(),
                children: Vec::new(),
                registrations: Vec::new(),
                cleanups: Vec::new(),
            },
        );
        id
    }

    /// 在 `parent` 下创建子作用域（要求 `parent` 存在且归属 `owner`）。
    pub fn create_child(
        &self,
        owner: InstanceId,
        parent: ScopeId,
        label: String,
    ) -> Result<ScopeId> {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(pnode) = st.nodes.get(&parent) else {
            return Err(ZpfError::new(
                ErrorCode::NotFound,
                format!("父作用域 #{} 不存在或已销毁", parent.0),
            ));
        };
        if pnode.owner != owner {
            return Err(ZpfError::new(
                ErrorCode::PermissionDenied,
                format!("作用域 #{} 不属于当前插件实例", parent.0),
            ));
        }
        let id = self.alloc();
        st.nodes.get_mut(&parent).unwrap().children.push(id);
        st.nodes.insert(
            id,
            ScopeNode {
                id,
                owner,
                parent: Some(parent),
                label,
                children: Vec::new(),
                registrations: Vec::new(),
                cleanups: Vec::new(),
            },
        );
        Ok(id)
    }

    pub fn verify_owner(&self, scope: ScopeId, owner: InstanceId) -> Result<()> {
        let st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(node) = st.nodes.get(&scope) else {
            return Err(ZpfError::new(
                ErrorCode::NotFound,
                format!("作用域 #{} 不存在或已销毁", scope.0),
            ));
        };
        if node.owner != owner {
            return Err(ZpfError::new(
                ErrorCode::PermissionDenied,
                format!("作用域 #{} 不属于当前插件实例", scope.0),
            ));
        }
        Ok(())
    }

    pub fn label_of(&self, scope: ScopeId, owner: InstanceId) -> Result<String> {
        let st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(node) = st.nodes.get(&scope) else {
            return Err(ZpfError::new(
                ErrorCode::NotFound,
                format!("作用域 #{} 不存在或已销毁", scope.0),
            ));
        };
        if node.owner != owner {
            return Err(ZpfError::new(
                ErrorCode::PermissionDenied,
                format!("作用域 #{} 不属于当前插件实例", scope.0),
            ));
        }
        Ok(node.label.clone())
    }

    /// 绑定能力注册号：先校验作用域归属，作用域释放时自动 `registry.unregister`。
    pub fn bind_registration(
        &self,
        scope: ScopeId,
        owner: InstanceId,
        reg_id: RegistrationId,
    ) -> Result<()> {
        if !self.registry.owns_registration(owner, reg_id) {
            return Err(ZpfError::new(
                ErrorCode::NotFound,
                format!("注册号 #{reg_id} 不存在或不属于当前实例"),
            ));
        }
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(node) = st.nodes.get_mut(&scope) else {
            return Err(ZpfError::new(
                ErrorCode::NotFound,
                format!("作用域 #{} 不存在或已销毁", scope.0),
            ));
        };
        if node.owner != owner {
            return Err(ZpfError::new(
                ErrorCode::PermissionDenied,
                format!("作用域 #{} 不属于当前插件实例", scope.0),
            ));
        }
        node.registrations.push(reg_id);
        Ok(())
    }

    /// 登记一条清理回调到指定作用域。
    pub fn register_cleanup(
        &self,
        scope: ScopeId,
        owner: InstanceId,
        cleanup: CleanupFn,
    ) -> Result<()> {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(node) = st.nodes.get_mut(&scope) else {
            return Err(ZpfError::new(
                ErrorCode::NotFound,
                format!("作用域 #{} 不存在或已销毁", scope.0),
            ));
        };
        if node.owner != owner {
            return Err(ZpfError::new(
                ErrorCode::PermissionDenied,
                format!("作用域 #{} 不属于当前插件实例", scope.0),
            ));
        }
        node.cleanups.push(cleanup);
        Ok(())
    }

    /// 递归按后序（先子后父、同层 LIFO）摘除并清理指定作用域子树（幂等）。
    pub fn dispose_scope(&self, scope: ScopeId) {
        let mut collected_regs: Vec<(InstanceId, RegistrationId)> = Vec::new();
        let mut collected_cleanups: Vec<(InstanceId, CleanupFn)> = Vec::new();
        {
            let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(parent) = st.nodes.get(&scope).and_then(|n| n.parent) {
                if let Some(pnode) = st.nodes.get_mut(&parent) {
                    pnode.children.retain(|&c| c != scope);
                }
            }
            Self::collect_subtree_lifo(
                &mut st,
                scope,
                &mut collected_regs,
                &mut collected_cleanups,
            );
        }
        // 释锁后执行注销与清理回调，避免重入死锁并隔离单回调 panic
        for (owner, reg_id) in collected_regs {
            let _ = self.registry.unregister(owner, reg_id);
        }
        for (owner, f) in collected_cleanups {
            if std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).is_err() {
                tracing::error!(owner = ?owner, "EffectScope 清理回调 panic，已隔离并继续清理");
            }
        }
    }

    /// 清理指定插件实例的整棵作用域树（实例卸载、升级退役或崩溃时调用）。
    pub fn dispose_instance(&self, owner: InstanceId) {
        let root = {
            let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            st.roots.remove(&owner)
        };
        if let Some(root_id) = root {
            self.dispose_scope(root_id);
        }
    }

    fn collect_subtree_lifo(
        st: &mut ScopeState,
        id: ScopeId,
        regs: &mut Vec<(InstanceId, RegistrationId)>,
        cleanups: &mut Vec<(InstanceId, CleanupFn)>,
    ) {
        let Some(node) = st.nodes.remove(&id) else {
            return;
        };
        // 先逆序销毁后创建的子作用域，再逆序销毁本作用域自身资源
        for child in node.children.into_iter().rev() {
            Self::collect_subtree_lifo(st, child, regs, cleanups);
        }
        for r in node.registrations.into_iter().rev() {
            regs.push((node.owner, r));
        }
        for f in node.cleanups.into_iter().rev() {
            cleanups.push((node.owner, f));
        }
    }
}
```
同时在 `crates/zpf-kernel/src/registry.rs` 补一个 5 行的只读方法 `pub(crate) fn owns_registration(&self, instance: InstanceId, id: RegistrationId) -> bool`。
在 `scope.rs` 末尾补充单元测试覆盖：嵌套 3 层子树 LIFO 顺序、中间回调 panic 隔离、跨实例归属拒绝、重复 `dispose_scope` 幂等性、`dispose_instance` 清空全部子节点。

- [ ] **Step 2: 创建 `crates/zpf-kernel/src/scope_svc.rs` 并补齐 `cbor_wire.rs` v2 编解码**

`crates/zpf-kernel/src/scope_svc.rs` 实现 `Instance`（严格遵循 `zpf-bindgen` / `zpf-dynamic` 对 WIT `resource` 的线上方法命名规范：`resource-name.method-name`）：
- `object_id == 0`：
  - `"root"`：解码 `option<string>` 标签 → `root = scopes.root_of(caller_inst)` → `child = scopes.create_child(caller_inst, root, label.unwrap_or_else(|| "root".into()))` → `router.register_owner_only_anonymous(&scope_slot, scope_slot.id(), child.0)` → 返回 `Reply { payload: cbor_wire::encode_handle_slot(0), handles: vec![handle] }`（CBOR Tag 40101 + 下标 `0`，即 `d9 9c a5 00`，由 `Router::adopt_reply` 移交给调用方并锁定 `owner_only`）。
- `object_id != 0`（`token = ScopeId(call.object_id)`）：
  - `RELEASE_METHOD`（`"$release"`）：`scopes.dispose_scope(token)`（幂等），返回空 `Reply`；
  - `"scope.child"`：解码 `label: String` → 校验 `token` 归属 `caller_inst` → `create_child` → 签发新 `owner_only` 句柄并返回 `Tag(40101, 0)` + `handles: vec![new_h]`；
  - `"scope.id"`：解码空参数 → 校验归属 → 返回 `u64`（`token.0`）；
  - `"scope.label"`：解码空参数 → 校验归属 → 返回 `string`；
  - `"scope.bind-registration"`：解码 `registration: u64` → `scopes.bind_registration(token, caller_inst, reg_id)` → 返回 `result<_, kernel-error>`。

在 `crates/zpf-kernel/src/cbor_wire.rs` 增加 `scope@2.0.0` 与 `ext@2.0.0` / `hook-handler@2.0.0` 的全部确定性 CBOR 编解码函数（含 CBOR Tag 40101 句柄槽位编解码辅助 `encode_handle_slot` / `decode_opt_handle_slot`，并在测试中与 `zpf-codec` 逐字节比对）。

- [ ] **Step 3: 运行测试验证通过并提交**

Run: `cargo test -p zpf-kernel scope::tests cbor_wire`
Expected: PASS。

```bash
git add crates/zpf-kernel/src/scope.rs crates/zpf-kernel/src/scope_svc.rs crates/zpf-kernel/src/registry.rs crates/zpf-kernel/src/cbor_wire.rs crates/zpf-kernel/src/lib.rs
git commit -m "feat(kernel): 实现层级 EffectScope 树与 zpf.kernel/scope@2.0.0 内置服务"
```

---

### Task 6: 重写 `ExtRegistry` v2（跨运行时异步 HookBus）与 `ExtSystemService`

**Files:**
- Modify (Rewrite): `crates/zpf-kernel/src/ext.rs`
- Create: `crates/zpf-kernel/src/ext_svc.rs`
- Test: `crates/zpf-kernel/src/ext.rs`

**Interfaces:**
- Consumes: `ScopeTree`、`Router::invoke_slot`、`acl::check_hook_*`、`grants::hook_pattern_matches`、`cbor_wire`、`regex::Regex`
- Produces:
  - `ext::HookMode { Observe, Transform, Gate, Collect }`
  - `ext::FailPolicy { Open, Closed }`
  - `ext::Decision { Allow, Ask, Defer, Deny }`、`DecisionOutcome`、`HookOutcome`
  - `ext::HookPointSpec`、`SubscriptionSpec`、`SubscriptionInfo`、`ContributionInfo`、`FireContext`、`ExtEvent`
  - `ext::PayloadValidator` trait（可插拔载荷校验，保持 `zpf-kernel` 不依赖 `zpf-dynamic`）
  - `ext::NativeHookHandler`（宿主/Core 异步闭包快速路径）
  - `ext::ExtRegistry`：
    - `declare_point(owner, scope, spec, is_kernel_internal, perms) -> Result<()>`
    - `subscribe_slot(owner, scope, slot, sub, is_kernel_internal, perms) -> Result<u64>`
    - `subscribe_native(owner, scope, sub, handler) -> Result<u64>`
    - `unsubscribe(owner, id) -> Result<()>`
    - `fire(caller, caller_perms, is_kernel_internal, point, payload, ctx, origin, traceparent, deadline) -> Result<HookOutcome>`
    - `declare_extension_point(...)`、`contribute(...)`、`withdraw(...)`
    - `list_points(prefix)`、`list_subscriptions(point)`、`list_contributions(point)`、`watch(prefix)`
  - `ext_svc::ExtSystemService`（实现 `Instance`，承载 `zpf.kernel/ext@2.0.0`）

- [ ] **Step 1: 定义 `ext.rs` 公共数据类型、RFC 6902 Patch 应用器与 CBOR 字段提取器**

在 `crates/zpf-kernel/src/ext.rs` 顶部定义所有公共类型（供 `ext_svc.rs`、`kernel.rs`、`embedded.rs` 与集成测试统一消费）：

```rust
//! 跨运行时异步 HookBus 与扩展点注册表（`zpf:kernel/ext@2.0.0`，ADR-022）。

use std::collections::{BTreeMap, HashMap};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError, Weak};
use std::time::Duration;

use bytes::Bytes;
use ciborium::value::Value as CValue;
use regex::Regex;
use tokio::sync::broadcast;
use tokio::time::Instant;

use crate::acl;
use crate::cbor_wire;
use crate::error::{ErrorCode, Result, ZpfError};
use crate::grants::{hook_pattern_matches, KernelPermissions};
use crate::ids::PluginId;
use crate::instance::Codec;
use crate::router::{Caller, InvokeOpts, Router};
use crate::scope::{ScopeId, ScopeTree};
use crate::slot::{InstanceId, InstanceSlot};

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HookMode {
    Observe,
    Transform,
    Gate,
    Collect,
}

impl HookMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Observe => "observe",
            Self::Transform => "transform",
            Self::Gate => "gate",
            Self::Collect => "collect",
        }
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum FailPolicy {
    #[default]
    Open,
    Closed,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Decision {
    Allow = 0,
    Defer = 1,
    Ask = 2,
    Deny = 3,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DecisionOutcome {
    pub kind: Decision,
    pub reason: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HookOutcome {
    pub decision: Option<DecisionOutcome>,
    pub replace: Option<Vec<u8>>,
    pub patch: Option<String>,
    pub updated_input: Option<Vec<u8>>,
    pub context: Vec<Vec<u8>>,
    pub halt: Option<String>,
    pub message: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HookPointSpec {
    pub id: String,
    pub mode: HookMode,
    pub payload_type: String,
    pub matcher_field: Option<String>,
    pub timeout_ms: Option<u64>,
    pub fail: FailPolicy,
    pub aliases: Vec<String>,
    pub doc: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubscriptionSpec {
    pub point: String,
    pub handler: String,
    pub matcher: Option<String>,
    pub filter: Vec<(String, String)>,
    pub priority: i32,
    pub timeout_ms: Option<u64>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SubscriptionInfo {
    pub id: u64,
    pub subscriber: String,
    pub sub: SubscriptionSpec,
    pub dormant: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ContributionInfo {
    pub id: u64,
    pub owner: String,
    pub point: String,
    pub descriptor: Vec<u8>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct FireContext {
    pub attrs: Vec<(String, String)>,
    pub await_observers: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ExtEvent {
    PointDeclared(HookPointSpec),
    PointRemoved(String),
    Subscribed(u64, String),
    Unsubscribed(u64),
    Contributed(u64, String),
    Withdrawn(u64),
}

/// 宿主/Core 原生异步回调输入。
#[derive(Debug, Clone)]
pub struct HookInvocation {
    pub point: String,
    pub handler: String,
    pub payload: Vec<u8>,
    pub ctx: FireContext,
}

/// 宿主/Core 异步闭包快速路径签名。
pub type NativeHookHandler =
    Arc<dyn Fn(HookInvocation) -> BoxFuture<'static, Result<HookOutcome>> + Send + Sync>;

/// 可插拔载荷校验器（由宿主或 `zpf-dynamic` 侧注入，保持微内核依赖闭包极简）。
pub trait PayloadValidator: Send + Sync {
    fn validate(&self, payload_type: &str, cbor_payload: &[u8]) -> Result<()>;
}
```

接着在同文件内置两个零额外依赖辅助函数并附单元测试：
1. `extract_cbor_string_field(cbor: &[u8], field: &str) -> Option<String>`：用 `ciborium::from_reader::<CValue, _>` 解析顶层 Map，按 `.` 分段路径逐层读取文本值（非 Map 或非文本返回 `None`）。
2. `apply_json_patch_to_cbor(cbor: &[u8], patch_json: &str) -> Result<Vec<u8>>`：
   - 将 CBOR 转为 `serde_json::Value`（使用 `ciborium::from_reader`）；
   - 解析 `patch_json` 为 RFC 6902 操作数组（`add` / `remove` / `replace` / `move` / `copy` / `test`，RFC 6901 JSON Pointer `~1`→`/`、`~0`→`~`）；
   - 在克隆副本上原子应用，任意一步失败返回 `InvalidArgument`；
   - 将结果编码回确定性 CBOR（经 `cbor_wire::encode_json_value_canonical`）。

- [ ] **Step 2: 编写 `ExtRegistry` v2 核心逻辑**

在 `crates/zpf-kernel/src/ext.rs` 实现：
1. **点与别名索引**：
   - `points: BTreeMap<String, RegisteredPoint>`（键为规范点 ID）；
   - `aliases: HashMap<String, String>`（别名 → 规范点 ID）；`declare_point` 校验规范 ID 与所有别名均未被占用，若冲突返回 `AlreadyExists`；通过 `scopes.register_cleanup(scope, owner, ...)` 绑定作用域撤销。
   - **Dormant 订阅**：`subscribe_*` 允许目标点尚未声明——若目标点已存在且不是通配符模式，立刻校验 `hooks.<mode>` 权限；若目标点暂未声明或是通配符模式（如 `agent.>`），登记为订阅（`dormant = !has_matching_point`），但仍须具备至少一种对应订阅权限（或按点声明后的模式在 `fire` 匹配前二次核验 ACL，拒绝越权调用并记审计！）。
2. **订阅者快照与下推过滤**：
   - `fire` 先将 `point` 经 `aliases` 归一化为规范 ID，查找 `RegisteredPoint`（不存在返回 `NotFound`），调用 `acl::check_hook_fire` 校验触发权；
   - 若配置了 `PayloadValidator`（`dev`/`strict` 全量校验，`permissive` 每 16 次抽样校验），对 `payload` 校验，失败返回 `InvalidArgument`；
   - 在锁内收集所有匹配该规范 ID 的订阅者（精确匹配规范 ID、或 `point.mode == HookMode::Observe` 时通配模式 `hook_pattern_matches(&sub.point, &canonical_id)` 命中），按 `(priority, id)` 升序排序；
   - **在锁外、跨进程调用之前**，逐一执行下推过滤：
     - `filter`：`ctx.attrs` 必须包含所有 `(k, v)` 等值对；
     - `matcher`：若点声明了 `matcher_field` 且订阅带编译好的 `Regex`，提取 CBOR 字段值并执行 `regex.is_match(&val)`，不匹配直接跳过（零跨进程调用）；
     - 二次 ACL 检查（处理 dormant 订阅后来点才声明的情形）：未授权则跳过并记审计事件 `AuditEvent::AclDenied`。
3. **单订阅调用 helper (`invoke_subscriber`)**：
   - 计算 `effective_timeout = min_opt(point.timeout_ms, sub.timeout_ms)`；
   - `SubscriberTarget::Native(handler)`：在 `tokio::time::timeout` 包裹下直接调用异步闭包；
   - `SubscriberTarget::PluginSlot(slot)`：构造 `zpf-hook-handle` 的 CBOR 参数，以 `Router::invoke_slot` 调用目标插件槽位，透传 `origin` 链、`traceparent` 与 `effective_timeout`（与入站 `deadline` 取较小值）。
4. **四种模式合并语义**：
   - **`Observe`**：若 `ctx.await_observers == true` 用 `futures_util::future::join_all` 并发等待全部完成；若为 `false` 用 `tokio::spawn` 后台并发触发并立即返回空 `HookOutcome::default()`，且后台派发**不继承**本次 `fire` 的 `traceparent` / `parent_cancel`（仅受 `min(point_timeout, sub_timeout)` 与目标 `slot.cancel_token()` 约束），防止 `fire` 返回后误取消后台观察者；单观察者失败或超时记录 `tracing::warn!` 与审计回调，永不阻断。
   - **`Transform`**：按优先级串行；维护 `current_payload = payload`、`merged_contexts`、`last_message`；每次调用失败/超时按 `point.fail` 处理（`Open` 跳过记审计、`Closed` 立即返回 `Err`）；成功时若有 `replace` 更新 `current_payload`，若有 `patch` 调用 `apply_json_patch_to_cbor` 更新 `current_payload`，收集 `context` 与 `message`；若返回 `halt` 立即终止并返回含 `halt` 与当前 `replace` 的结果。最终返回 `HookOutcome { replace: Some(current_payload), .. }`。
   - **`Gate`**：按优先级串行；维护 `current_payload = payload`、`final_decision = None`、`first_updated_input = None`、`merged_contexts`、`messages`；失败/超时时 `Open` 跳过记审计、`Closed` 视为 `Decision::Deny(reason)` 立即短路！成功时：
     - 合并决策格（优先级 `Deny(3) > Ask(2) > Defer(1) > Allow(0)`），遇 `Deny` 立即短路返回；
     - 若返回 `updated_input`：如果 `first_updated_input.is_none()` 则记录为最终 `updated_input`，同时更新 `current_payload` 交给后续低优先级 gate 复核（保证安全门禁检查的是改写后的输入）；
     - 拼接 `context` 与非空 `message`；遇 `halt` 立即短路返回。
   - **`Collect`**：`join_all` 并发调用全部匹配订阅者；失败/超时按 `point.fail` 处理（`Open` 跳过记审计、`Closed` 返回错误）；按原 `(priority, id)` 顺序收集所有 `context` 片段并透传首个 `halt` / `message`。
5. **扩展点与自省流**：
   - `declare_extension_point` / `contribute` / `withdraw` 同样挂在 `ScopeId` 上自动撤销；
   - `events_tx: tokio::sync::broadcast::Sender<ExtEvent>` 供 `watch(prefix)` 流订阅，按点 ID 前缀过滤推送。

- [ ] **Step 3: 创建 `crates/zpf-kernel/src/ext_svc.rs`**

实现 `ExtSystemService`（`zpf.kernel/ext@2.0.0`）：
- `invoke` 分发 10 个一元方法：`declare-point`、`subscribe`、`unsubscribe`、`fire`、`declare-extension-point`、`contribute`、`withdraw`、`list-points`、`list-subscriptions`、`list-contributions`；
- 解析可选 `borrow<scope>` 参数：若携带句柄，通过 `router.resolve_borrowed_anonymous_token(ext_slot.id(), borrowed_handle, scope_slot.id())` 还原 `ScopeId` 并调用 `scopes.verify_owner(scope_id, caller_inst)`；否则取 `scopes.root_of(caller_inst)`；
- `open_stream` 分发 `watch(prefix)`，推送 `ExtEvent` CBOR 帧，响应对端关闭。

- [ ] **Step 4: 运行单元测试验证通过并提交**

在 `ext.rs` 编写针对全部四种模式、RFC 6902 patch、决策格短路、`updated_input` 下传复核、别名、dormant、matcher/filter 下推、fail-open/closed 的单元测试。

Run: `cargo test -p zpf-kernel ext::tests`
Expected: PASS。

```bash
git add crates/zpf-kernel/src/ext.rs crates/zpf-kernel/src/ext_svc.rs crates/zpf-kernel/src/lib.rs
git commit -m "feat(kernel): 重写跨运行时异步 HookBus（ExtRegistry v2）与 zpf.kernel/ext@2.0.0 服务"
```

---

### Task 7: 内核集成（`kernel.rs`、`embedded.rs`、静态清单发布与懒激活）

**Files:**
- Modify: `crates/zpf-kernel/src/kernel.rs`
- Modify: `crates/zpf-kernel/src/embedded.rs`
- Modify: `crates/zpf-kernel/src/lib.rs`
- Test: `crates/zpf-kernel/src/embedded.rs`

**Interfaces:**
- Consumes: `ScopeTree`、`ScopeSystemService`、`ExtRegistry`、`ExtSystemService`、`Manifest.{hook_points,hooks,extension_points,contributes}`
- Produces:
  - 内核内置能力 `zpf.kernel/scope@2.0.0` 与 `zpf.kernel/ext@2.0.0`
  - `Kernel::scopes(&self) -> &Arc<ScopeTree>`、`Kernel::ext(&self) -> &Arc<ExtRegistry>`
  - `EmbeddedKernelBuilder::declare_hook_point(spec: HookPointSpec)`、`subscribe_native(sub: SubscriptionSpec, handler: NativeHookHandler)`、`payload_validator(v: Arc<dyn PayloadValidator>)`

- [ ] **Step 1: 在 `kernel.rs` 挂载 `ScopeTree`、`scope_svc`、`ext_svc` 并打通生命周期**

1. `Inner` 新增字段：`scopes: Arc<ScopeTree>`、`builtin_scope_slot: OnceLock<Arc<InstanceSlot>>`、`builtin_ext_slot: OnceLock<Arc<InstanceSlot>>`；`ExtRegistry` 构造时注入 `router`、`scopes` 与审计发送回调（将 Hook ACL 拒绝、超时、失败事件写入 `audit_tx`）。
2. 在 `KernelBuilder::build` 中，紧接 `tty_slot` 后注册：
   - `zpf.kernel/scope@2.0.0`（`ScopeSystemService`）并调用 `inner.router.mark_kernel_builtin(scope_slot.id())`；
   - `zpf.kernel/ext@2.0.0`（`ExtSystemService`）并调用 `inner.router.mark_kernel_builtin(ext_slot.id())`；
   - 同样对既有 `registry_slot` / `lifecycle_slot` / `tty_slot` 调用 `mark_kernel_builtin`。
3. 编写 `Inner::publish_manifest_ext(&self, node: usize, slot: &Arc<InstanceSlot>) -> Result<()>`：
   - 遍历 `manifest.hook_points` → 转为 `HookPointSpec` 调用 `ext.declare_point`（附带 `node.kernel_perms`）；
   - 遍历 `manifest.hooks` → 转为 `SubscriptionSpec` 调用 `ext.subscribe_slot`（指向 `slot`，对 Lazy 插件即 `LazyInstance` 包装槽位！）；
   - 遍历 `manifest.extension_points` 与 `manifest.contributes` → 编码为确定性 CBOR 后注册到实例根作用域。
   - 在 Eager 插件转入 `Active` 前调用（若权限不合法则令启动失败并回滚）；在 `prepare_lazy_node` 预发布阶段调用（若失败则 `self.fail(node, ...)`；且在 `activate_lazy_node` 激活成功后**不重复发布**）。
4. 将 `kernel.rs` 全部 6 处清理路径（`upgrade_stateful` L2073、`runtime_restart` L2200、`cleanup_failed` L2710、`stop_node` L2885、`unload_failed` L2898、`unload_resolved` L2915）中的 `self.ext.dispose_instance(inst_id)` 替换为 `self.scopes.dispose_instance(inst_id)`，并将其调整到 **`self.router.release_owner(inst_id)` 之前**执行：确保在卸载返回前同步、确定性地完成整棵作用域树 LIFO 撤销，而随后 `router.release_owner` 异步触发的 `$release` 成为幂等空操作；
5. 在 `run_shutdown`（`kernel.rs:1026-1030`）中一并关闭 `builtin_scope_slot`、`builtin_ext_slot`、`builtin_registry_slot`、`builtin_tty_slot`（`close()` + `cancel_with(...)` + `release_instance()`），避免长驻 `ext.watch` 流阻止干净停机。

- [ ] **Step 2: 升级 `EmbeddedKernelBuilder` 与 `EmbeddedKernel`**

修改 `crates/zpf-kernel/src/embedded.rs`：
1. `declare_hook_point(mut self, spec: HookPointSpec) -> Self` 替换旧 `(name, HookMode)` 签名；
2. 新增 `subscribe_native(mut self, sub: SubscriptionSpec, handler: NativeHookHandler) -> Self`、`payload_validator(mut self, validator: Arc<dyn PayloadValidator>) -> Self` 与 `static_core_plugin_with_config(mut self, plugin: &'static StaticPlugin, config: impl Into<Bytes>) -> Self`（供 `zpf.blob` 等带配置的 Core 插件使用）；
3. 在 `crates/zpf-kernel/src/loader.rs` 的 `LoaderTable` 新增 `pub fn registered_kinds(&self) -> Vec<String>`（按字母序返回全部已登记加载器类型，供 `zero doctor` 等宿主诊断使用）；
4. 在 `crates/zpf-plugin-host/src/wire.rs` 的 `conn_err_to_zresult` 中，将 `ConnectionError::Protocol(ProtocolError::FrameTooLarge { .. })` 映射为 `status::RESOURCE_EXHAUSTED`（与内核 `Router` `max_payload_size` 保持一致，满足 ADR-018 与 ZPF-B 跨运行时错误码对齐要求）；
5. 在 `static_core_plugin` / `static_core_plugin_with_config` 构造 `PluginSpec` 时自动调用：
```rust
let perms = crate::grants::KernelPermissions::from_declared(&spec.manifest.permissions);
let spec = spec.with_kernel_permissions(perms);
```
确保 Core 插件清单中声明的 `hooks.*`、`kernel.manage`、`host.tty` 权限自动生效；
4. 在 `build()` 中向 `kernel.ext()` 登记宿主声明的扩展点、Hook 点与原生异步订阅（以 `kernel.host_instance_id()` 与 `is_kernel_internal = true` 登记）；
5. 新增 `EmbeddedKernel::install_dir_with_kernel_grants(&self, plugin_dir, trust, effective_perms, kernel_grants: &toml::Table, config)`（原 `install_dir` 委托之并传空表），使动态安装插件可按 `declared ∩ kernel_grants` 获得生效的 `hooks.*` / `kernel.manage` / `host.tty` 权限；
6. 更新 `embedded.rs` 内的旧单元测试适配新 `HookPointSpec`。

- [ ] **Step 3: 运行全量 `zpf-kernel` 测试并提交**

Run: `cargo test -p zpf-kernel`
Expected: PASS。

```bash
git add crates/zpf-kernel/src/kernel.rs crates/zpf-kernel/src/embedded.rs crates/zpf-kernel/src/lib.rs
git commit -m "feat(kernel): 集成 zpf.kernel/scope 与 ext v2 内置服务、静态清单预发布与懒激活"
```

---

### Task 8: 统一事件总线——移除 `plugins/zpf.event`（F3）

**Files:**
- Delete: `plugins/zpf.event/`（全目录）
- Modify: `Cargo.toml`（从 `workspace.members` 移除 `"plugins/zpf.event"`）
- Modify: `crates/zpf-cli/Cargo.toml`（移除 `zpf-event` 依赖）
- Modify: `crates/zpf-cli/src/lib.rs:350-360`（移除 `.static_plugin(&zpf_event::PLUGIN)`）
- Modify: `crates/zpf-kernel/tests/dependency_closure.rs:60-72`（移除已删除的 `"zpf-event"` 项，并在注释中记录 F3 迁移至 `zpf.kernel/ext@2.0.0` `observe` 模式）

**Interfaces:**
- Consumes: Task 7 的 `zpf.kernel/ext@2.0.0` `observe` 模式（支持 `.` 分段通配与 `attrs` 过滤）
- Produces: 单一事件模型，工作区无重复事件总线插件

- [ ] **Step 1: 移除 `plugins/zpf.event` 及全部引用**

1. `git rm -r plugins/zpf.event`
2. 编辑根 `Cargo.toml` 删除 `"plugins/zpf.event",` 行；
3. 编辑 `crates/zpf-cli/Cargo.toml` 删除 `zpf-event = { path = "../../plugins/zpf.event" }`；
4. 编辑 `crates/zpf-cli/src/lib.rs` 删除 `.static_plugin(&zpf_event::PLUGIN)`；
5. 编辑 `crates/zpf-kernel/tests/dependency_closure.rs` 删除 `"zpf-event",`，并加入 `"zpf-sandbox",` 确保微内核依赖闭包不反向引入独立沙箱库（对齐 ZPF-D）。

- [ ] **Step 2: 核验工作区零残留并跑通编译与测试**

Run: `grep -rn "zpf\.event\|zpf-event\|zpf_event" crates/ plugins/ Cargo.toml | head -30`
Expected: 无任何代码引用（仅可能命中历史设计文档）。

Run: `cargo test -p zpf-kernel -p zpf-cli`
Expected: PASS。

```bash
git add -A Cargo.toml crates/zpf-cli crates/zpf-kernel/tests/dependency_closure.rs plugins/zpf.event
git commit -m "refactor(zpf): 删除重复的 zpf.event 插件，进程内事件统一至 ext@2.0.0 observe 模式"
```

---

### Task 9: 三端 SDK 接入（`zpf-sdk`、`zpf-sdk-wasm`、`@zpf/plugin-sdk`）

**Files:**
- Create: `crates/zpf-sdk/src/ext.rs`
- Modify: `crates/zpf-sdk/src/host.rs`、`crates/zpf-sdk/src/entry.rs:375-395`、`crates/zpf-sdk/src/lib.rs`
- Create: `crates/zpf-sdk-wasm/src/ext.rs`
- Modify: `crates/zpf-sdk-wasm/src/host.rs`、`crates/zpf-sdk-wasm/src/guest.rs`、`crates/zpf-sdk-wasm/src/lib.rs`
- Modify: `packages/plugin-sdk/src/index.mjs`、`packages/plugin-sdk/src/index.d.ts`、`packages/plugin-sdk/test/sdk.test.mjs`

**Interfaces:**
- Consumes: `zpf.kernel/scope@2.0.0`、`zpf.kernel/ext@2.0.0`、`zpf.kernel/hook-handler@2.0.0`（方法 `zpf-hook-handle`）
- Produces:
  - `zpf_sdk::ext::{ScopeHandle, ExtClient, HookPointSpec, SubscriptionSpec, FireContext, HookOutcome, HookRequest, HookMode, FailPolicy, Decision, DecisionOutcome, ExtEvent}`
  - `zpf_sdk::HostContext::{scope_root, ext, register_scoped, register_hook_handler}`
  - `zpf_sdk_wasm::ext::*` 与 `zpf_sdk_wasm::HostContext` 同构 API
  - `@zpf/plugin-sdk`：`ctx.createScope(label)`、`scope.child(label)`、`scope.bindRegistration(regId)`、`scope.dispose()`、`ctx.declareHookPoint(...)`、`ctx.hook(point, opts, fn)`、`ctx.fire(point, payload, opts)`、`ctx.declareExtensionPoint(...)`、`ctx.contribute(point, descriptor, opts)`、`ctx.listPoints(prefix)`、`ctx.watchExt(prefix)`

- [ ] **Step 1: 实现 `crates/zpf-sdk/src/ext.rs` 并在 `entry.rs` 接入自动分发**

1. 在 `crates/zpf-sdk/src/ext.rs` 实现：
   - `ScopeHandle`：包装 `Handle`（`Drop` 自动向内核发 `$release` 触发整棵子作用域 LIFO 撤销），提供 `child(&self, label: &str) -> Result<ScopeHandle>`、`id(&self) -> Result<u64>`、`label(&self) -> Result<String>`、`bind_registration(&self, reg_id: u64) -> Result<()>`、`as_service_ref(&self) -> ServiceRef`；
   - `HookDispatcher`（挂在 `HostInner` 上，`Mutex<HashMap<String, AsyncHookFn>>`）：登记命名处理器 `register_handler(name, f)` 与自动生成唯一名的 `subscribe_with_fn(sub, scope, f)`；
   - `ExtClient`：封装 `zpf.kernel/ext@^2` 的全部 10 个一元方法与 `watch` 流（零额外依赖最小确定性 CBOR 编解码，沿用 `zpf-sdk/src/live.rs` 的风格）；当调用 `subscribe` 传入 `Some(&scope)` 时以 `Arg::Borrow(scope.handle())` 传递借入句柄。
2. 在 `crates/zpf-sdk/src/entry.rs` 的 `invoke` 调度入口（紧接 `$import_state` 判断之后）：
```rust
} else if call.method == "zpf-hook-handle" && call.object_id == 0 {
    if let Some(reply) = host_ctx.try_dispatch_hook(&call).await? {
        Ok(reply)
    } else {
        plugin.invoke(call).await
    }
} else {
    plugin.invoke(call).await
}
```
确保既支持 SDK 声明式注册（零 `Plugin::invoke` 样板代码），也兼容手写或 `zpf-bindgen` 生成的 `HookHandlerServer`。
3. 新增 `HostContext::register_scoped(&self, scope: &ScopeHandle, interface: &str, attrs: &[(&str, &str)]) -> Result<u64>`：先 `register`，再 `scope.bind_registration(id).await`；若绑定失败立刻 `unregister(id)` 回滚。

- [ ] **Step 2: 实现 `crates/zpf-sdk-wasm/src/ext.rs` 并在 `guest.rs` 接入自动分发**

与 `zpf-sdk/src/ext.rs` 保持完全同构的类型与 API，调用 `zpf-sdk-wasm` 的 `HostContext::invoke` / `open_stream`；在 `crates/zpf-sdk-wasm/src/guest.rs` 的 `invoke` 路径优先调用 `ctx.try_dispatch_hook(&call)`，未命中再回落 `plugin.invoke(call)`。

- [ ] **Step 3: 升级 `packages/plugin-sdk` 真实桥接内核 `ext@2.0.0` 与 `scope@2.0.0`**

修改 `packages/plugin-sdk/src/index.mjs` 与 `index.d.ts`：
1. 新增 `KernelScope` 类（包装内核 `own<scope>` `Handle`，提供 `child(label)`、`id()`、`label()`、`bindRegistration(regId)`、`dispose()`）；
2. 在 `HostContext` 中删除旧的仅限 JS 进程本地 `#contributions` / `#hooks` / `#listeners` 假实现，替换为：
   - `#hookHandlers = new Map()`（存放 handlerName → async fn）；
   - `async createScope(label)` → 调 `zpf.kernel/scope@^2` 的 `root`；
   - `async declareHookPoint(spec, opts)` → 调 `zpf.kernel/ext@^2` 的 `declare-point`；
   - `async hook(point, opts, handler)` → 在 `#hookHandlers` 登记回调，调 `zpf.kernel/ext@^2` 的 `subscribe`（可传 `opts.scope`），并返回幂等异步取消函数（同时登记进插件根 `EffectScope` 以便 `stop` 时自动退订）；
   - `registerHookHandler(name, handler)` → 供清单 `[[hooks]]` 静态声明的处理器在 `init` 中绑定 JS 回调；
   - `async fire(point, payload, opts)` → 调 `zpf.kernel/ext@^2` 的 `fire`；
   - `async declareExtensionPoint(id, opts)` / `async contribute(point, descriptor, opts)` / `async listPoints(prefix)` / `async listSubscriptions(point)` / `async listContributions(point)` / `async *watchExt(prefix)`；
3. 在 `runPluginSession` 的 `ZppMethod.PLUGIN_INVOKE` 中，优先判断 `call.objectId === 0n && call.method === "zpf-hook-handle"` 并分发至 `ctx._dispatchHook(call)`，未注册时再回落 `userInstance.invoke`。
4. 更新 `packages/plugin-sdk/test/` 中的全部测试（包括用模拟 ZPP 宿主验证 `declareHookPoint` / `hook` / `fire` / `createScope` / `zpf-hook-handle` 回环与 `EffectScope` 自动退订）。

- [ ] **Step 4: 运行 Rust 与 JS SDK 测试并提交**

Run: `cargo test -p zpf-sdk -p zpf-sdk-wasm && npm --prefix packages/plugin-sdk test`
Expected: PASS。

```bash
git add crates/zpf-sdk crates/zpf-sdk-wasm packages/plugin-sdk
git commit -m "feat(sdk): Rust/Wasm/JS 三端 SDK 全面接入 ext@2.0.0 与层级 EffectScope"
```

---

### Task 10: 内核集成测试与跨运行时一致性测试（`native` / `proc` / `js` / `wasm`）

**Files:**
- Create: `crates/zpf-kernel/tests/ext_v2_and_scope.rs`
- Create: `crates/zpf-conformance/tests/ext_cross_runtime.rs`
- Test: 上述两套集成测试 + 全工作区回归

**Interfaces:**
- Consumes: Task 1–9 的全部内核与 SDK 能力、现有 `zpf-conformance` 测试辅助工具
- Produces: 覆盖 F1/F2/F3/F6 全部验收条件的自动化回归门禁

- [ ] **Step 1: 编写 `crates/zpf-kernel/tests/ext_v2_and_scope.rs`**

完整覆盖以下 12 个场景（所有测试插件均使用 `test.*` / `demo.*` 中性名）：
1. **四种模式完整语义**：
   - `observe`（含 `await_observers = true/false`、通配点名 `demo.ev.>` + `attrs` 过滤，证明等价覆盖原 `zpf.event`）；
   - `transform`（优先级瀑布 + `replace` + RFC 6902 `patch` + `halt` 中断）；
   - `gate`（决策格 `deny > ask > defer > allow`、遇 `deny` 短路不调后续处理器、`updated_input` 传给后续低优先级 gate 复核、附加上下文按序拼接）；
   - `collect`（并发收集并按优先级排序拼接 `context`）。
2. **别名与 Dormant 自动激活**：先订阅别名 `"legacy:PreTool"`（此时点未声明，`list_subscriptions` 显示 `dormant == true`），随后声明带 `aliases = ["legacy:PreTool"]` 的点，`dormant` 变为 `false` 且 `fire` 命中。
3. **Matcher 与 Filter 下推零调用证明**：订阅者带计数器和 `matcher = "bash|sh"`、`filter = { env = "prod" }`，触发不匹配的 `tool = "read"` 或 `env = "dev"` 时计数器严格为 0。
4. **超时与失败策略**：慢处理器触发 `min(point_timeout, sub_timeout)`，`fail = open` 放行并产出审计事件，`fail = closed` 在 `gate` 下转为 `Deny` 并产出审计事件。
5. **ACL 强约束**：无 `hooks.declare` 不可声明外部命名空间点；无 `hooks.gate` 不可订阅 gate 点；非声明者且无 `hooks.fire` 不可触发点；`Core` 静态核心插件自动获得其清单声明的 `hooks.*` 权限。
6. **层级 EffectScope 嵌套 LIFO 回收**：`root -> session -> turn` 三层作用域分别绑定能力注册、`ext.subscribe`、`ext.contribute`，丢弃 `turn` 仅撤销 `turn` 层资源，丢弃 `session` 按逆序撤销 `session` 层并保留 `root` 层；`watch` 流准确收到 `unsubscribed` / `withdrawn` 事件。
7. **`owner-only` 句柄防越权转移**：插件 A 尝试把 `own<scope>` 或 `borrow<scope>` 传给插件 B 被路由器以 `PermissionDenied` 拒绝；借给 `zpf.kernel/ext` 放行。
8. **并发 `fire` 期间撤销作用域的快照语义**：慢处理器执行中途销毁订阅者作用域，在途 `fire` 安全收尾，新 `fire` 立刻不再命中该订阅者。
9. **懒激活插件首次 `fire` 激活**：清单声明 `activation = "lazy"` 与 `[[hooks]]` 的插件在内核 `start()` 后保持 `Resolved`（未执行 `init`），首次 `fire` 命中其 matcher 时自动激活进入 `Active` 并返回正确结果；不命中 matcher 的 `fire` 不触发激活。
10. **`PayloadValidator` 校验**：注入测试校验器，验证 `strict` / `dev` 模式下非法载荷被拒绝并拦截在调用订阅者之前。
11. **递归深度防环**：Hook 处理器内部再次 `fire` 同一点，在达到 `MAX_CALL_DEPTH = 32` 时返回 `ResourceExhausted` 而非栈溢出。
12. **热卸载零残留**：卸载声明点与订阅点的插件后，`list_points` / `list_subscriptions` / `list_contributions` 全部清空，别名释放可供新插件重新声明。

- [ ] **Step 2: 编写 `crates/zpf-conformance/tests/ext_cross_runtime.rs` 及中性测试插件**

沿用 `crates/zpf-conformance/tests/common/dynamic.rs` 的独立 `--target-dir` + `--offline` 模式，在 `crates/zpf-conformance/plugins/` 下新增中性命名插件（严守 ADR-017 `workspace_isolation` 规则，不含任何领域名）：
- `plugins/hook-probe`（同时作为 `native` 动态库与 `proc` 子进程插件，通过 `zpf-sdk` 注册 `gate` 改写处理器与 `scope.child("tmp")` 嵌套作用域）；
- `plugins/js-hook-probe`（`zpf.toml` + `index.mjs` / `index.ts`，零构建，经 `@zpf/plugin-sdk` 注册 `gate` 拦截处理器与 `matcher = "blockme"` 下推验证）；
- `plugins/hook-probe-wasm`（独立 `[workspace]`，`wasm32-wasip2`，使用 `zpf-sdk-wasm` 注册 `collect` 处理器与 `scope.child` 嵌套撤销，编译至 `target/zpf-conformance-wasm`）。

在 `crates/zpf-conformance/tests/ext_cross_runtime.rs` 中用 `EmbeddedKernel` 驱动全部四种运行时（`native` / `proc` / `js` / `wasm`）接入同一套宿主 Hook 点（`test.cross.gate`、`test.cross.collect`、`test.cross.obs`），验证：
1. 混合链调度顺序按 `priority` 确定性执行；
2. `matcher` 不匹配时 `js` 与 `proc` 子进程零调用；
3. 各运行时创建的嵌套 `scope.child` 释放后立即撤销对应订阅，父作用域仍存活；
4. 插件热卸载或 `SIGKILL` 故障隔离后，内核自动清空其全部点/订阅/贡献。

- [ ] **Step 3: 运行全工作区门禁并提交**

Run:
```bash
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
npm --prefix packages/plugin-sdk test
```
Expected: 全部 PASS，零编译警告、零 clippy 警告。

```bash
git add crates/zpf-kernel/tests/ext_v2_and_scope.rs crates/zpf-conformance/tests/ext_cross_runtime.rs
git commit -m "test(zpf): 补齐 ext@2.0.0 与层级 EffectScope 内核及跨运行时一致性测试"
```
