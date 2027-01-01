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
- 升级 `zpf-sdk`、`zpf-sdk-wasm`、`@zpf/plugin-sdk` 与三轨清单解析器；
- 当前在清单声明静态 `[[hook_points]]` / `[[extension_points]]` 的插件暂不支持蓝绿热升级同名切换（因新实例 `activate` 先于旧实例 `dispose_instance`，同名点会冲突拒升/回滚；当前需先卸载再安装，同插件代际交接留待后续独立演进）；
- 静态 `[[contributes]]` 若依赖其他插件的 `[[extension_points]]`，应在清单 `[dependencies]` 中声明依赖以确保拓扑分层启动顺序。
