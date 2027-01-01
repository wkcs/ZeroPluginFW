# ZPF-C：ADR-021 一次性回环回调捕获与 `zpf.loopback` 插件 Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 起草并落地 ADR-021，在不引入通用 `net.listen` 权限的前提下，为 ZeroPluginFW 新增宿主侧一次性回环回调捕获能力（`zpf.loopback/redirect@1.0.0`）、默认拒绝的 `loopback.capture` 权限键、`permissive` 每次使用宿主审批回调 / `strict` 策略显式允许门禁、`loopback-capture` 全路径审计事件，以及完整安全测试矩阵。

**Architecture:** 安全控制与端口托管严格分离为两层：微内核（`zpf-kernel` + `zpf-contract-kernel`）负责 `loopback.capture` 权限交集计算（`grants.rs`）、路由层强制 ACL 与禁止运行期 `update-grants` 放开（`acl.rs`）、`SecurityPolicy::allow_loopback_capture` 单向 Policy Ceiling 门禁（`security.rs`）、宿主异步审批回调 `LoopbackApprover` 与裁决控制器 `LoopbackController`（`loopback.rs`）以及 `AuditEvent::LoopbackCapture` 审计广播（`kernel.wit` + `cbor_wire.rs`）；官方宿主侧插件（`plugins/zpf.loopback`）通过 WIT 契约 `zpf:loopback@1.0.0/redirect` 向任意运行时插件（native / wasm / js / proc / exec）提供一次性回环捕获能力，由宿主进程绑定 `127.0.0.1:0` 或 `[::1]:0` 随机临时端口，收到一次请求即关闭监听并支持超时与 `$release` 自动回收，调用方沙箱插件自身无需网络监听权限。

**Tech Stack:** Rust 2021（Toolchain `1.94.0`，`rust-version = "1.94"`）、`zpf-kernel`、`zpf-contract-kernel`、`zpf-sdk`、`zpf-codec`、`zpf-bindgen`、`tokio`（`net`、`io-util`、`rt`、`sync`、`time`）、`tokio-util`（`CancellationToken`）、`bytes`、`serde`、`toml`、`tracing`、`async-trait`、`ciborium`。

## Global Constraints

- Rust 工具链固定为 `rust-toolchain.toml` 中的 `1.94.0`（`workspace.package.rust-version = "1.94"`，Edition 2021）。
- 不新增任何第三方 Cargo 依赖，全部复用根 `Cargo.toml` 中已有 `[workspace.dependencies]`（`zpf-kernel` 保持微内核最小依赖闭包，不引入 `tokio/net`、HTTP 框架或插件实现）。
- 框架代码、契约、ADR、规格与测试不得引用上层产品 Zero；新增测试插件一律使用中性名称（`demo.*` / `test.*`，遵守 ADR-017）。
- 不引入通用 `net.listen` 权限（延续 ADR-010 核心红线）；端口监听只允许绑定 `127.0.0.1` 或 `::1` 的系统随机端口（`:0`），严禁暴露局域网/公网或指定固定端口。
- 权限键 `loopback.capture` 默认拒绝（必须同时满足清单 `[permissions]` 声明与 `[grants]` 授予），且禁止通过 `lifecycle.update-grants` 在运行期动态放开。
- `permissive` 模式下每次调用 `zpf.loopback/redirect.open` 必须经过宿主注册的 `LoopbackApprover` 异步审批回调（未注册时 fail-closed 拒绝，且不缓存免审）；`strict` 模式下要求策略 `allow_loopback_capture = true` 显式允许（且下层配置不可经 Policy Ceiling 放宽）。
- 审计日志只记录调用方、安全模式、绑定地址/端口、路径、超时、裁决结果与查询参数**键名**，严禁记录查询参数**值**（防 OAuth `code` / `state` / `token` 凭据泄露）。
- 全部文档、代码注释、错误消息与 commit message 使用中文；`git add` 明确列出文件，不执行 `git push`。
- 每个代码任务结束前必须在工作区根目录通过：`cargo fmt --all --check`、`cargo clippy --workspace --all-targets -- -D warnings`、`cargo test --workspace`。

## File Structure

| 路径 | 动作 | 单一职责 |
| --- | --- | --- |
| `docs/adr/ADR-021-一次性回环回调捕获.md` | Create | 正式记录 ADR-021 架构决策，界定对 ADR-010 的适用边界修订与安全约束 |
| `docs/superpowers/specs/2027-01-01-zpf-c-loopback-design.md` | Create | ZPF-C 详细技术规格：WIT 契约、权限与模式矩阵、HTTP 安全边界与审计格式 |
| `docs/adr/README.md` | Modify | 在 ADR 索引表中登记 ADR-021 |
| `docs/design/07-安全与权限.md` | Modify | 同步第 3.2/3.3/3.4/4/7 节中的 `loopback.capture` 权限、ADR-021 例外与审计事件 |
| `crates/zpf-contract-kernel/contracts/kernel.wit` | Modify | 在 `@open` 的 `variant audit-event` 中追加 `loopback-capture(string)` |
| `crates/zpf-contract-kernel/src/lib.rs` | Modify | 单测断言内置 `kernel.wit` 包含 `loopback-capture` 审计变体 |
| `crates/zpf-kernel/src/grants.rs` | Modify | `KernelPermissions` 增加 `loopback_capture: bool`（默认 `false`）并计算交集 |
| `crates/zpf-kernel/src/acl.rs` | Modify | 拦截未持 `loopback.capture` 调用 `zpf.loopback/redirect`；禁止 `update-grants` 调整 `loopback.*` |
| `crates/zpf-kernel/src/security.rs` | Modify | `SecurityPolicy` 增加 `allow_loopback_capture: bool` 与 Policy Ceiling 单向收紧 |
| `crates/zpf-kernel/src/profile.rs` | Modify | `KernelSection` 增加 `allow_production_loopback`；生产模式未审批出现 `loopback.capture` 校验失败 |
| `crates/zpf-kernel/src/cbor_wire.rs` | Modify | 编码 `AuditEvent::LoopbackCapture` 为确定性 CBOR `{"loopback-capture": "..."}` |
| `crates/zpf-kernel/src/loopback.rs` | Create | 宿主审批回调 trait `LoopbackApprover`、请求/裁决类型与内核裁决控制器 `LoopbackController` |
| `crates/zpf-kernel/src/lib.rs` | Modify | 导出 `pub mod loopback;` |
| `crates/zpf-kernel/src/kernel.rs` | Modify | `AuditEvent::LoopbackCapture`、`KernelBuilder` 注入策略/审批回调、`HostCtx` 挂载控制器 |
| `crates/zpf-kernel/src/host.rs` | Modify | 为 `zpf.loopback` / 内核上下文暴露受限的 `authorize_loopback_capture` 与 `emit_loopback_audit` |
| `crates/zpf-kernel/src/embedded.rs` | Modify | `EmbeddedKernelBuilder` 支持 `loopback_approver`、`plugin_spec` 并透传合并后 `SecurityPolicy` |
| `crates/zpf-kernel/src/boot/launch.rs` | Modify | `Boot` 透传安全策略，并对生产环境显式放行的 `loopback.capture` 打印醒目安全警示 |
| `crates/zpf-kernel/tests/{acl_and_security_matrix,m5_registry_liveset_invalidation,m5_update_grants_and_tty}.rs` | Modify | 为既有 `KernelPermissions` 结构体字面量补全 `..Default::default()` |
| `crates/zpf-kernel/tests/loopback_gate.rs` | Create | 内核门禁集成测试：三档模式、Policy Ceiling、审批回调与 `HostCtx` 身份防伪造 |
| `Cargo.toml` | Modify | 工作区 `members` 加入 `plugins/zpf.loopback`，`[workspace.dependencies]` 加入 `zpf-loopback` |
| `plugins/zpf.loopback/Cargo.toml` | Create | 官方插件包清单（复用 workspace 依赖，启用 `tokio` 的 `net` 与 `io-util`） |
| `plugins/zpf.loopback/zpf.toml` | Create | 官方插件清单 `zpf.loopback@1.0.0`，提供 `zpf.loopback/redirect@1.0.0` |
| `plugins/zpf.loopback/contracts/redirect.wit` | Create | 官方 WIT 契约 `package zpf:loopback@1.0.0; interface redirect` |
| `plugins/zpf.loopback/build.rs` | Create | 使用 `zpf-bindgen` 生成客户端/服务端强类型绑定 `bindings.rs` |
| `plugins/zpf.loopback/src/http.rs` | Create | 一次性回环 HTTP/1.1 监听器、地址/路径/Host/超时校验、query 解码与 RAII 关闭 |
| `plugins/zpf.loopback/src/service.rs` | Create | 宿主侧 `PluginFactory` / `Instance` 实现、匿名能力对象 `capture` 管理与全量审计 |
| `plugins/zpf.loopback/src/lib.rs` | Create | 导出 `bindings`、`REDIRECT_CONTRACT_WIT`、`LoopbackConfig` 与 `plugin_spec()` |
| `plugins/zpf.loopback/tests/security_matrix.rs` | Create | 端到端安全测试矩阵（无权限、非回环、DNS rebinding、二次请求、超时、释放、双模式审批、审计脱敏） |
| `docs/开发状态与待办清单.md` | Modify | 登记 ADR-021 与 `plugins/zpf.loopback` 完成状态 |

---

### Task 1：撰写 ADR-021、ZPF-C 技术规格并同步安全设计文档

**Files:**
- Create: `docs/adr/ADR-021-一次性回环回调捕获.md`
- Create: `docs/superpowers/specs/2027-01-01-zpf-c-loopback-design.md`
- Modify: `docs/adr/README.md:50-55`
- Modify: `docs/design/07-安全与权限.md:70-210`

**Interfaces:**
- Consumes: `docs/adr/ADR-010-网络监听权限.md`、`docs/adr/ADR-019-多源身份与严格宽松双安全模式.md`、`docs/adr/README.md`、`docs/design/07-安全与权限.md`
- Produces: 冻结 `zpf:loopback@1.0.0/redirect` WIT 契约形态、权限键 `loopback.capture`、策略字段 `allow_loopback_capture`、审批回调协议 `LoopbackApprover` 与审计变体 `audit-event.loopback-capture` 的文档基线

- [ ] **Step 1：创建 `docs/adr/ADR-021-一次性回环回调捕获.md`**

按照 `docs/adr/README.md` 第 4 节模板与 ADR-010 / ADR-019 / ADR-020 格式写入完整正文：

```markdown
# ADR-021 一次性回环回调捕获

- 状态：已决定
- 日期：2027-01-01
- 决策方式：拍板
- 负责人：ZeroPluginFW 架构与安全负责人
- 截止：v2 M2

## 背景

[ADR-010](ADR-010-网络监听权限.md) 确立了 ZeroPluginFW 的重要安全红线：权限模型中不引入 `net.listen`，内核和官方插件均不监听任何网络端口，对外服务只能走 stdio 或 Unix Domain Socket。同时 ADR-010 预留了明确条件：将来若出现无法用 stdio 或 UDS 满足的具体需求，必须另开 ADR 并通过安全评审，且限定为“仅回环、默认关闭、醒目警示与审计、生产环境默认校验失败除非单独审批”。

当前框架上层生态接入 OAuth 2.1 + PKCE 原生应用授权流程（遵循 RFC 8252 第 7.3 节，例如第三方账号订阅登录与 MCP 服务器 OAuth 授权）时，外部身份提供方（IdP）要求浏览器将授权码重定向至本机回环 HTTP 回调地址 `http://127.0.0.1:<随机端口><path>` 或 `http://[::1]:<随机端口><path>`。浏览器无法直接回调 stdio 或 UDS，因此 ADR-010 第 2 条判定标准已经成立。

若直接引入通用 `net.listen` 权限并向沙箱插件放开端口绑定能力，将导致以下风险：
1. 任意被授权插件可长期驻留监听端口、处理任意次 HTTP 请求甚至暴露本地代理服务，显著扩大攻击面；
2. wasm / js（Deno） / proc 沙箱不得不放开进程内监听能力，破坏运行时的零监听隔离假设；
3. 无法在统一边界对每次回调捕获强制执行用户交互审批与标准化审计。

## 选项

| 选项 | 说明 | 优点 | 缺点 |
| --- | --- | --- | --- |
| A：维持禁止一切监听 | 认证插件仅允许设备码或用户手动复制回调 URL | 攻击面最小，零实现成本 | 多数主流 OAuth 2.1 提供方不开放设备码或浏览器重定向体验极差，无法满足标准桌面登录流程 |
| B：引入通用 `net.listen` 权限 | 允许插件通过各自运行时自行绑定回环地址端口 | 灵活，可用于通用本地 HTTP 服务 | 攻击面过大；沙箱运行时须开放监听能力；难以强制“一次性、随机端口、超时关闭、每次审批” |
| C：不引入 `net.listen`，新增宿主侧官方插件 `zpf.loopback` 与受限权限 `loopback.capture` | 仅提供一次性回环重定向捕获接口 `zpf.loopback/redirect@1.0.0`；监听完全由宿主侧执行，受内核 ACL、双安全模式策略、每次使用审批回调与全量审计管控 | 守住“插件自身永不绑定端口”底线；精准满足 RFC 8252 OAuth 回调；天然适配所有运行时沙箱并强制一次性与超时关闭 | 仅支持单次 HTTP GET 回调捕获，不支持长驻本地 HTTP API |

## 判定标准

1. **最小攻击面**：不得演变为通用端口监听能力；任何非回环地址、固定端口或二次请求必须被硬性拒绝。
2. **沙箱零放宽**：调用方插件（含 wasm / js / proc / exec）自身无需获得 `net` 或监听权限即可完成回调捕获。
3. **合规可控**：默认关闭；`permissive` 下每次打开监听须经宿主审批回调确认，`strict` 下须由安全策略显式允许，且全生命周期写入内核审计事件。
4. **可降级**：认证插件仍须提供设备码或手动粘贴回调作为无监听备选路径，不得因回环捕获被拒而丧失登录能力。

## 决策

采用**选项 C**，作为对 [ADR-010](ADR-010-网络监听权限.md) 适用边界的定向修订（继续坚持不引入通用 `net.listen`）：

1. **新增官方宿主侧插件 `zpf.loopback`**，提供唯一 WIT 接口 `zpf.loopback/redirect@1.0.0`：
   - 仅支持打开一次性回环捕获会话 `open(req: capture-request) -> result<own<capture>, string>`；
   - `capture` 能力对象仅暴露 `redirect-uri() -> string` 与 `@timeout(none) wait() -> result<captured, string>`；
   - 监听完全在宿主进程内由 `zpf.loopback` 执行，调用方插件自身绝不绑定任何端口。
2. **硬性网络与生命周期不变量**：
   - **仅回环 + 随机端口**：绑定地址仅允许 `"127.0.0.1"`（默认）或 `"::1"`，端口固定传 `0` 由操作系统分配随机临时端口；拒绝 `0.0.0.0`、`::`、`localhost`、其他回环段/非回环 IP 及显式端口号；
   - **防 DNS Rebinding**：接受连接后校验 `peer_addr.ip().is_loopback()` 且校验 HTTP `Host` 头精确匹配已绑定回环地址与端口；
   - **严格一次性**：接受首个 TCP 连接后立即关闭监听套接字（后续二次连接直接返回 `ConnectionRefused`），单个 `capture` 句柄仅允许完成一次 `wait()`；
   - **超时与释放自动关闭**：`timeout-ms` 必须大于 `0` 且不超过上限（默认 600,000 ms）；超时、句柄被丢弃（触发内核 `$release`）或插件停止时立即释放端口。
3. **权限、安全模式与宿主审批门禁**：
   - 新增内核级权限键 `loopback.capture`，默认拒绝，生效规则为 `清单 [permissions] 声明 ∩ 应用配置 [grants] 授予`，由内核路由 ACL 与宿主门禁双重强制执行；
   - 与 `kernel.*` / `host.*` 一致，禁止通过 `zpf.kernel/lifecycle.update-grants` 在运行期动态放开 `loopback.*`；
   - `strict` 模式下 `SecurityPolicy.allow_loopback_capture` 默认 `false`，必须由上层策略显式设为 `true`（经 Policy Ceiling 单向收紧，下层不可放宽）；
   - `permissive` 模式下每次调用 `open` 必须经宿主注册的 `LoopbackApprover` 异步审批回调放行（未注册审批回调时 fail-closed 拒绝，且不缓存免审）；
   - 生产模式应用配置（`app.mode = "production"`）中若授予 `loopback.capture`，须经 `[kernel] allow_production_loopback = true` 显式审批，否则配置校验直接失败。
4. **全量审计与凭据脱敏**：
   - 在 `zpf:kernel@1.0.0` 的 `@open` 变体 `audit-event` 中新增 `loopback-capture(string)`；
   - 权限拒绝、策略拒绝、审批放行/拒绝、监听打开（伴随醒目 `tracing::warn!` 警示）、非法请求拒绝、捕获成功、超时关闭与释放关闭全部写入审计流；
   - 捕获成功事件仅记录查询参数键名列表（如 `query_keys=code,state`），严禁将查询参数值写入审计事件或日志。

## 理由

- 严格遵守 ADR-010 的全部前置约束，将端口监听收口到唯一受审的宿主侧官方插件内，避免通用监听权限扩散。
- 使用能力对象 `own<capture>` 承载单次监听生命周期，自然借助微内核的句柄不可伪造与 `$release` 自动回收机制消除端口泄漏。
- 在内核层强制执行 `loopback.capture` ACL、双模式策略和每次审批回调，即使第三方或恶意插件获取了契约声明也无法绕过。

## 影响

- 修订与补充文档：`docs/design/07-安全与权限.md` 第 3.2、3.3、3.4、4、7 节。
- 影响 crate：`crates/zpf-contract-kernel`、`crates/zpf-kernel`、新增 `plugins/zpf.loopback`。
- 配套技术规格：`docs/superpowers/specs/2027-01-01-zpf-c-loopback-design.md`。
- **可逆性**：`zpf:loopback@1.0.0` 为独立官方插件契约，`audit-event.loopback-capture` 为 `@open` 变体的向后兼容 minor 增量，不影响既有插件。
```

- [ ] **Step 2：创建 `docs/superpowers/specs/2027-01-01-zpf-c-loopback-design.md`**

写入完整技术规格正文：

```markdown
# ZPF-C：ADR-021 一次性回环回调捕获与 `zpf.loopback` 技术规格

- 状态：已定稿
- 日期：2027-01-01
- 依据：[ADR-010](../../adr/ADR-010-网络监听权限.md)、[ADR-019](../../adr/ADR-019-多源身份与严格宽松双安全模式.md)、[ADR-021](../../adr/ADR-021-一次性回环回调捕获.md)、[07 安全与权限](../../design/07-安全与权限.md)

## 1. 范围与职责分层

1. **微内核侧（`crates/zpf-contract-kernel`、`crates/zpf-kernel`）**：
   - `zpf:kernel@1.0.0` 的 `@open` 变体 `audit-event` 新增 `loopback-capture(string)`；
   - `KernelPermissions` 新增 `loopback_capture: bool`（默认 `false`），按 `declared ∩ granted` 计算，支持三种 TOML 写法：`loopback = ["capture"]`、`[permissions.loopback] capture = true`、`"loopback.capture" = true`；
   - 路由 ACL（`acl::check_target_invocation`）对目标 `zpf.loopback/redirect` 强制校验 `caller_perms.loopback_capture == true`，缺失即拒并写 `AuditEvent::AclDenied`；
   - 运行期授权调整（`acl::check_update_grants_with_context`）禁止调整 `loopback` 与 `loopback.*`；
   - `SecurityPolicy` 新增 `allow_loopback_capture: bool`（`strict` 默认 `false`、`permissive`/`dev` 默认 `true`，Policy Ceiling 单向 `&&` 收紧）；
   - `AppProfile::validate` 在 `app.mode = "production"` 下检测到 `[grants]` 含 `loopback.capture` 且 `[kernel] allow_production_loopback` 为 `false` 时直接校验失败；
   - `zpf_kernel::loopback` 提供异步审批 trait `LoopbackApprover`、请求/裁决结构与内核控制器 `LoopbackController`，经 `HostCtx` 向受信任的 `zpf.loopback` 服务暴露受限门禁与审计入口。
2. **宿主侧官方插件（`plugins/zpf.loopback`）**：
   - 提供唯一 WIT 接口 `zpf.loopback/redirect@1.0.0`；
   - 在宿主进程内创建并托管一次性回环 TCP 监听（调用方沙箱插件无需 `net` 权限）；
   - 通过匿名能力对象 `own<capture>` 承载单次监听生命周期。

## 2. WIT 契约（`zpf:loopback@1.0.0`）

```wit
package zpf:loopback@1.0.0;

interface redirect {
  record capture-request {
    path: string,
    timeout-ms: u64,
    success-html: option<string>,
    bind-host: option<string>,
  }

  record captured {
    query: list<tuple<string, string>>,
  }

  resource capture {
    redirect-uri: func() -> string;
    /// @timeout(none)
    wait: func() -> result<captured, string>;
  }

  open: func(req: capture-request) -> result<own<capture>, string>;
}
```

- `bind-host` 为可选字段（CBOR 解码 `default` 为 `None`，缺省等价 `"127.0.0.1"`），用于兼容 RFC 8252 第 7.3 节 IPv4/IPv6 双回环地址并支持从接口层校验非回环拒绝；
- 资源方法在线协议上的方法名遵循 `zpf-bindgen` 规则：`open`、`capture.redirect-uri`、`capture.wait` 与内核 `$release`。

## 3. 权限与双安全模式裁决真值表

| 安全模式 | `loopback.capture` 生效权限 | `policy.allow_loopback_capture` | `LoopbackApprover` | 裁决与返回码 | 审计事件 |
| --- | --- | --- | --- | --- | --- |
| 任意 | `false` | 任意 | 不调用 | 拒绝（`PermissionDenied`） | `AclDenied`（以及二次校验触发时追加 `LoopbackCapture(action=denied)`） |
| `strict` | `true` | `false`（默认） | 不调用 | 拒绝（`PermissionDenied`） | `LoopbackCapture(action=denied ... reason=strict_policy_disallowed)` |
| `strict` | `true` | `true`（显式） | 未注册则放行；已注册则同时须允许 | 允许 / 拒绝 | `LoopbackCapture(action=approved/denied ...)` |
| `permissive` | `true` | `false`（被收紧） | 不调用 | 拒绝（`PermissionDenied`） | `LoopbackCapture(action=denied ... reason=permissive_policy_disallowed)` |
| `permissive` | `true` | `true`（默认） | 未注册 | **fail-closed 拒绝**（`PermissionDenied`） | `LoopbackCapture(action=denied ... reason=no_approver_registered)` |
| `permissive` | `true` | `true`（默认） | 每次调用返回 `Allow`/`Deny` | 按裁决放行/拒绝（不缓存） | `LoopbackCapture(action=approved/denied ...)` |
| `dev` | `true` | `true`（默认） | 已注册则调用；未注册则放行 | 按裁决或默认放行 | `LoopbackCapture(action=approved/denied ...)` |

## 4. HTTP/1.1 安全边界

- **绑定白名单**：仅精确匹配 `"127.0.0.1"` 或 `"::1"`，端口固定为 `0`；绑定后再次断言 `local_addr.ip() == bind_ip && local_addr.ip().is_loopback() && local_addr.port() != 0`；
- **路径校验**：非空、以 `/` 开头、长度 ≤ 256、不含 `?` / `#` / `..` / `\` / 空白 / 控制字符；
- **超时与并发上限**：`0 < timeout-ms <= min(cfg.max_timeout_ms, 600_000)`；同时活跃监听数默认上限 `8`；
- **严格一次性**：`listener.accept()` 返回首个连接后立刻 `drop(listener)` 释放端口；同一 `capture` 句柄第二次 `wait()` 返回错误；
- **防 DNS Rebinding 与防 DoS**：核验 `peer_addr.ip().is_loopback()`、单 `Host` 头精确匹配 `127.0.0.1[:<port>]` 或 `[::1][:<port>]`、仅允许 `GET`、请求头上限 `16 KiB`、单连接读超时 `5 s`；
- **响应安全头**：固定下发 `Cache-Control: no-store`、`Pragma: no-cache`、`Referrer-Policy: no-referrer`、`X-Content-Type-Options: nosniff`、`Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'`、`Connection: close`。

## 5. 审计事件格式与脱敏不变量

全部事件经 `AuditEvent::LoopbackCapture(String)` 写入 `zpf.kernel/lifecycle.audit` 流：
- `action=approved caller=<plugin> mode=<mode> bind=<ip> path=<path> timeout_ms=<ms>`
- `action=denied caller=<plugin> mode=<mode> bind=<ip> path=<path> reason=<reason>`
- `action=opened caller=<plugin> bind=<ip> port=<port> path=<path> timeout_ms=<ms>`（同步在监听启动前发出，确保早于任何终态事件，同时打 `tracing::warn!`）
- `action=rejected caller=<plugin> bind=<ip> [port=<port>] path=<path> reason=<reason>`
- `action=captured caller=<plugin> bind=<ip> port=<port> path=<path> query_count=<n> query_keys=<k1,k2>`（严禁包含任何参数值）
- `action=timeout caller=<plugin> bind=<ip> port=<port> path=<path> [timeout_ms=<ms>|reason=...]`
- `action=closed caller=<plugin> bind=<ip> port=<port> path=<path> reason=released_or_stopped`

## 6. 安全测试验收矩阵

1. 无权限拒绝（4 象限 ACL + `update-grants` 拒绝）；
2. 非回环拒绝（请求 `bind_host` 非回环、`default_bind_host` 非回环配置、`Host` 头 DNS Rebinding）；
3. IPv4 与 IPv6 一次性捕获 + 二次 TCP 连接 `ConnectionRefused` + 重复 `wait()` 拒绝；
4. 超时关闭（等待中超时 + 未调用 `wait()` 后台自动超时关闭防泄漏）；
5. 句柄 Drop 触发 `$release` 提前关闭端口；
6. `permissive` 审批回调（未注册 fail-closed、拒绝、每次均触发不缓存）；
7. `strict` 策略显式允许、Policy Ceiling 不可降级与生产环境 `zpf.app.toml` 校验拒绝；
8. 全路径 `AuditEvent::LoopbackCapture` 产生且不含敏感查询参数值。
```

- [ ] **Step 3：更新 `docs/adr/README.md` 与 `docs/design/07-安全与权限.md`**

1. 在 `docs/adr/README.md` 第 3 节索引表（第 52 行 `ADR-020` 后）追加一行：
   ```markdown
   | [ADR-021](ADR-021-一次性回环回调捕获.md) | 一次性回环回调捕获与 `zpf.loopback` 插件（修订 ADR-010 适用边界） | 已决定 | 拍板 | v2 M2 |
   ```
2. 在 `docs/design/07-安全与权限.md` 中同步更新四处：
   - 第 3.2 节表格末尾追加一行：
     ```markdown
     | `loopback.capture` | **强制**（内核路由与宿主门禁） | **强制** | **强制** | **强制** | **强制** |
     ```
   - 第 3.3 节更新为：
     ```markdown
     ### 3.3 不存在通用“监听”权限（及 ADR-021 一次性回环例外）

     `net` 只表示**出站连接**。权限模型中**不存在**通用监听权限 `net.listen`，调用方插件自身绝不绑定任何网络端口。

     - 对外提供服务的插件通过 stdio 或 Unix Domain Socket 与本机客户端通信；
     - 针对 OAuth 2.1 + PKCE 等必须接收浏览器回环重定向的场景，[ADR-021](../adr/ADR-021-一次性回环回调捕获.md) 引入受限权限 `loopback.capture` 与宿主侧官方插件 `zpf.loopback`（唯一接口 `zpf.loopback/redirect@1.0.0`）：
       - 仅由宿主侧绑定 `127.0.0.1` 或 `::1` 随机临时端口，收到一次请求或超时即关闭监听；
       - 默认拒绝；`permissive` 模式下每次打开监听须经宿主审批回调确认（未注册回调时 fail-closed 拒绝）；`strict` 模式下须由策略 `allow_loopback_capture = true` 显式允许；
       - 生产模式应用配置出现该权限时校验直接失败，除非经单独审批设置 `[kernel] allow_production_loopback = true`；
       - 打开监听时打印醒目安全警示，并将全生命周期写入 `loopback-capture` 审计事件（脱敏查询参数值）。
     ```
   - 第 3.4 节第 2 条与第 4 节 ACL 表格补充：
     - `kernel.*`、`host.*` 与 `loopback.*` 只能来自应用配置与安全策略，禁止通过 `update-grants` 在运行期调整；
     - ACL 表格新增：`调用 zpf.loopback/redirect` | `生效权限中包含 loopback.capture，且通过当前安全模式策略与宿主审批门禁（ADR-021）`。
   - 第 7 节审计事件列表末尾追加：
     - `一次性回环回调捕获全生命周期事件（loopback-capture）：权限/策略/审批裁决、监听打开、非法请求拒绝、捕获成功（仅记查询参数键名，不记值）、超时关闭与释放关闭（ADR-021）。`

- [ ] **Step 4：检查文档合规并提交**

Run: `grep -rn "zero\." docs/adr/ADR-021-一次性回环回调捕获.md docs/superpowers/specs/2027-01-01-zpf-c-loopback-design.md || true`
Expected: 无任何输出（框架文档零引用 `zero.*`）。

```bash
git add docs/adr/ADR-021-一次性回环回调捕获.md docs/superpowers/specs/2027-01-01-zpf-c-loopback-design.md docs/adr/README.md docs/design/07-安全与权限.md
git commit -m "docs(adr): 新增 ADR-021 一次性回环回调捕获与 ZPF-C 设计规格"
```

---

### Task 2：内核元契约 `audit-event` 扩展与 `loopback.capture` 权限、ACL、策略门禁

**Files:**
- Modify: `crates/zpf-contract-kernel/contracts/kernel.wit:57-66`
- Modify: `crates/zpf-contract-kernel/src/lib.rs:675-710`
- Modify: `crates/zpf-kernel/src/grants.rs:53-91`（及模块内 `mod tests`）
- Modify: `crates/zpf-kernel/src/acl.rs:15-28,170-210,310-335`（及模块内 `mod tests`）
- Modify: `crates/zpf-kernel/src/security.rs:80-335`（及模块内 `mod tests`）
- Modify: `crates/zpf-kernel/src/profile.rs:180-210,480-540`（及模块内 `mod tests`）
- Modify: `crates/zpf-kernel/src/kernel.rs:90-100`
- Modify: `crates/zpf-kernel/src/cbor_wire.rs:135-146`
- Modify: `crates/zpf-kernel/src/host.rs:110-120`
- Modify: `crates/zpf-kernel/tests/acl_and_security_matrix.rs:128-134,357-363`
- Modify: `crates/zpf-kernel/tests/m5_registry_liveset_invalidation.rs:296-302`
- Modify: `crates/zpf-kernel/tests/m5_update_grants_and_tty.rs:571-577,827-833,884-890,984-990,1024-1030`
- Test: `crates/zpf-contract-kernel/src/lib.rs`、`crates/zpf-kernel/src/{grants,acl,security,profile}.rs`

**Interfaces:**
- Consumes: 现有 `zpf:kernel@1.0.0` `audit-event`、`KernelPermissions`、`acl::check_target_invocation`、`acl::check_update_grants_with_context`、`SecurityPolicy`、`AppProfile`
- Produces:
  - `zpf:kernel/types.audit-event`: 新增分支 `loopback-capture(string)`
  - `zpf_kernel::kernel::AuditEvent::LoopbackCapture(String)`
  - `zpf_kernel::grants::KernelPermissions { pub loopback_capture: bool, .. }`
  - `pub(crate) fn zpf_kernel::grants::has_named_perm(table: &toml::Table, group: &str, item: &str) -> bool`
  - `zpf_kernel::acl::{LOOPBACK_PACKAGE, LOOPBACK_INTERFACE}`
  - `zpf_kernel::security::SecurityPolicy { pub allow_loopback_capture: bool, .. }`
  - `zpf_kernel::profile::KernelSection { pub allow_production_loopback: bool, .. }`

- [ ] **Step 1：编写失败单元测试**

1. `crates/zpf-contract-kernel/src/lib.rs` 的 `builtin_kernel_contract_parses_and_defines_update_grants` 追加断言：
   ```rust
   assert!(
       lifecycle_json.contains("\"loopback-capture\""),
       "audit-event 必须包含 loopback-capture 审计变体: {lifecycle_json}"
   );
   ```
2. `crates/zpf-kernel/src/grants.rs` 的 `mod tests` 追加：
   ```rust
   #[test]
   fn compute_kernel_permissions_enforces_loopback_capture_default_deny_and_three_forms() {
       assert!(!KernelPermissions::default().loopback_capture);
       let empty = toml::Table::new();
       assert!(!compute_kernel_permissions(&empty, &empty).loopback_capture);

       let forms = [
           r#"loopback = ["capture"]"#,
           "[loopback]\ncapture = true",
           r#""loopback.capture" = true"#,
       ];
       for decl_src in forms {
           let decl = toml_table(decl_src);
           assert!(!compute_kernel_permissions(&decl, &empty).loopback_capture);
           assert!(!compute_kernel_permissions(&empty, &decl).loopback_capture);
           for grant_src in forms {
               let grant = toml_table(grant_src);
               assert!(compute_kernel_permissions(&decl, &grant).loopback_capture);
           }
       }
   }
   ```
3. `crates/zpf-kernel/src/acl.rs` 的 `mod tests` 追加：
   ```rust
   #[test]
   fn loopback_redirect_requires_loopback_capture_and_forbids_runtime_update_grants() {
       let no_perm = KernelPermissions::default();
       let with_loopback = KernelPermissions {
           loopback_capture: true,
           ..Default::default()
       };
       let with_manage = KernelPermissions {
           kernel_manage: true,
           ..Default::default()
       };
       let target = (
           LOOPBACK_PACKAGE.to_string(),
           LOOPBACK_INTERFACE.to_string(),
       );

       let denied = check_target_invocation("demo.auth", no_perm, false, Some(&target), "open")
           .unwrap_err();
       assert_eq!(denied.code, ErrorCode::PermissionDenied);
       assert!(denied.message.contains("loopback.capture"));

       assert!(check_target_invocation("demo.auth", with_loopback, false, Some(&target), "open").is_ok());
       assert!(check_target_invocation("zpf.kernel", no_perm, true, Some(&target), "open").is_ok());

       let target_m = manifest("[permissions]\nloopback = [\"capture\"]\n");
       for forbidden in [
           r#"loopback = ["capture"]"#,
           r#""loopback.capture" = true"#,
           "[loopback]\ncapture = true",
       ] {
           let tbl: toml::Table = toml::from_str(forbidden).unwrap();
           let err = check_update_grants("demo.admin", with_manage, &target_m, &tbl).unwrap_err();
           assert_eq!(err.code, ErrorCode::PermissionDenied, "{forbidden}");
       }
   }
   ```
4. `crates/zpf-kernel/src/security.rs` 的 `mod tests` 追加：
   ```rust
   #[test]
   fn loopback_capture_policy_defaults_explicit_strict_and_ceiling_tightening() {
       assert!(!SecurityPolicy::strict_default().allow_loopback_capture);
       assert!(SecurityPolicy::permissive_default().allow_loopback_capture);
       assert!(SecurityPolicy::dev_default().allow_loopback_capture);

       let strict_default = SecurityPolicy::parse_toml("mode = \"strict\"").unwrap();
       assert!(!strict_default.allow_loopback_capture);
       let strict_explicit =
           SecurityPolicy::parse_toml("mode = \"strict\"\nallow_loopback_capture = true").unwrap();
       assert!(strict_explicit.allow_loopback_capture);

       let perm_default = SecurityPolicy::parse_toml("mode = \"permissive\"").unwrap();
       assert!(perm_default.allow_loopback_capture);
       let perm_disabled =
           SecurityPolicy::parse_toml("mode = \"permissive\"\nallow_loopback_capture = false")
               .unwrap();
       assert!(!perm_disabled.allow_loopback_capture);

       let (merged, warnings) = strict_default.merge_ceiling(&strict_explicit);
       assert!(!merged.allow_loopback_capture);
       assert!(warnings.iter().any(|w| w.contains("allow_loopback_capture")));

       let (tightened, _) = perm_default.merge_ceiling(&perm_disabled);
       assert!(!tightened.allow_loopback_capture);
   }
   ```
5. `crates/zpf-kernel/src/profile.rs` 的 `mod tests` 追加：
   ```rust
   #[test]
   fn production_profile_rejects_loopback_grant_unless_explicitly_approved() {
       let base = format!(
           "schema = 1\n[app]\nname = \"demo\"\nmode = \"production\"\n\
            [publishers]\nzero = {{ key = \"{}\" }}\n\
            [grants.\"demo.auth\"]\nloopback = [\"capture\"]\n",
           crate::testutil::fp()
       );
       let err = AppProfile::parse(&base, "prod.toml").unwrap_err();
       assert!(err.to_string().contains("loopback.capture"), "{err}");

       let approved = format!("{base}\n[kernel]\nallow_production_loopback = true\n");
       let profile = AppProfile::parse(&approved, "prod.toml").expect("显式审批后应通过校验");
       assert!(profile.kernel.allow_production_loopback);
   }
   ```

- [ ] **Step 2：运行测试确认编译失败**

Run: `cargo test -p zpf-contract-kernel -p zpf-kernel --lib`
Expected: FAIL（`loopback_capture`、`LOOPBACK_PACKAGE`、`allow_loopback_capture`、`allow_production_loopback` 尚未定义）。

- [ ] **Step 3：实施完整代码变更**

1. 修改 `crates/zpf-contract-kernel/contracts/kernel.wit:57-66`：
   ```wit
   /// 安全与管理审计事件（07 章第 7 节），新增审计类别属于 minor 演进。
   /// @open
   variant audit-event {
     trust-decision(string),
     effective-permissions(string),
     acl-denied(string),
     management-op(string),
     grants-updated(string),
     handle-transferred(string),
     dangerous-option(string),
     loopback-capture(string),
   }
   ```
2. 修改 `crates/zpf-kernel/src/kernel.rs:90-100` 的 `AuditEvent`：
   ```rust
   #[derive(Debug, Clone, PartialEq, Eq)]
   pub enum AuditEvent {
       TrustDecision(String),
       EffectivePermissions(String),
       AclDenied(String),
       ManagementOp(String),
       GrantsUpdated(String),
       HandleTransferred(String),
       DangerousOption(String),
       LoopbackCapture(String),
   }
   ```
3. 修改 `crates/zpf-kernel/src/cbor_wire.rs:135-146`：
   ```rust
   pub(crate) fn encode_audit_event(ev: &AuditEvent) -> Bytes {
       let (case, msg) = match ev {
           AuditEvent::TrustDecision(s) => ("trust-decision", s.as_str()),
           AuditEvent::EffectivePermissions(s) => ("effective-permissions", s.as_str()),
           AuditEvent::AclDenied(s) => ("acl-denied", s.as_str()),
           AuditEvent::ManagementOp(s) => ("management-op", s.as_str()),
           AuditEvent::GrantsUpdated(s) => ("grants-updated", s.as_str()),
           AuditEvent::HandleTransferred(s) => ("handle-transferred", s.as_str()),
           AuditEvent::DangerousOption(s) => ("dangerous-option", s.as_str()),
           AuditEvent::LoopbackCapture(s) => ("loopback-capture", s.as_str()),
       };
       Bytes::from(sorted_map_bytes(vec![(text_bytes(case), text_bytes(msg))]))
   }
   ```
4. 修改 `crates/zpf-kernel/src/grants.rs:53-91`：
   ```rust
   /// 内核自身在路由与生命周期层强制执行的权限开关（07 章第 3.2 & 4 节、ADR-021：无论 native 还是沙箱运行时均强制生效）。
   #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
   pub struct KernelPermissions {
       /// `kernel.manage`：允许调用 `zpf.kernel/lifecycle` 的管理操作。
       pub kernel_manage: bool,
       /// `host.stdio`：允许独占宿主进程 stdio（全局最多一个活跃持有者）。
       pub host_stdio: bool,
       /// `host.tty`：允许访问宿主终端尺寸与信号转发。
       pub host_tty: bool,
       /// `loopback.capture`：允许向 `zpf.loopback/redirect@1` 申请一次性回环回调捕获（默认拒绝，ADR-021）。
       pub loopback_capture: bool,
   }

   pub(crate) fn has_named_perm(table: &toml::Table, group: &str, item: &str) -> bool {
       if let Some(arr) = table.get(group).and_then(toml::Value::as_array) {
           if arr.iter().any(|v| v.as_str() == Some(item)) {
               return true;
           }
       }
       if let Some(sub) = table.get(group).and_then(toml::Value::as_table) {
           if sub.get(item).and_then(toml::Value::as_bool) == Some(true) {
               return true;
           }
       }
       let dotted = format!("{group}.{item}");
       table.get(&dotted).and_then(toml::Value::as_bool) == Some(true)
   }

   /// 计算 `declared ∩ granted` 得到的内核级生效权限。
   pub fn compute_kernel_permissions(
       declared: &toml::Table,
       granted: &toml::Table,
   ) -> KernelPermissions {
       KernelPermissions {
           kernel_manage: has_named_perm(declared, "kernel", "manage")
               && has_named_perm(granted, "kernel", "manage"),
           host_stdio: has_named_perm(declared, "host", "stdio")
               && has_named_perm(granted, "host", "stdio"),
           host_tty: has_named_perm(declared, "host", "tty")
               && has_named_perm(granted, "host", "tty"),
           loopback_capture: has_named_perm(declared, "loopback", "capture")
               && has_named_perm(granted, "loopback", "capture"),
       }
   }
   ```
5. 修改 `crates/zpf-kernel/src/acl.rs`：
   - 新增常量：
     ```rust
     /// 官方一次性回环回调捕获插件包名（ADR-021）。
     pub const LOOPBACK_PACKAGE: &str = "zpf.loopback";
     /// 官方一次性回环回调捕获接口名（ADR-021）。
     pub const LOOPBACK_INTERFACE: &str = "redirect";
     ```
   - 在 `check_target_invocation` 中追加分支：
     ```rust
     if !is_kernel_internal
         && pkg == LOOPBACK_PACKAGE
         && iface == LOOPBACK_INTERFACE
         && !caller_perms.loopback_capture
     {
         return Err(ZpfError::new(
             ErrorCode::PermissionDenied,
             format!(
                 "插件 `{caller_plugin_name}` 缺少生效权限 `loopback.capture`，禁止调用 `zpf.loopback/redirect.{method}`"
             ),
         ));
     }
     ```
   - 在 `check_update_grants_with_context` 禁止键检查中追加 `loopback` 与 `loopback.`：
     ```rust
     if k == "kernel"
         || k == "host"
         || k == "loopback"
         || k.starts_with("kernel.")
         || k.starts_with("host.")
         || k.starts_with("loopback.")
     {
         return Err(ZpfError::new(
             ErrorCode::PermissionDenied,
             format!("`{k}` 属于内核/宿主级受控权限，只能来自应用配置与安全策略，禁止在运行期通过 `update-grants` 调整"),
         ));
     }
     ```
6. 修改 `crates/zpf-kernel/src/security.rs`：
   - 在 `SecurityPolicy` 追加：
     ```rust
     /// 是否允许受授权插件通过 `zpf.loopback/redirect@1` 发起一次性回环回调捕获（ADR-021）。
     /// `strict` 默认 `false`（须显式允许）；`permissive` / `dev` 默认 `true`（`permissive` 须经宿主审批回调）。
     #[serde(default)]
     pub allow_loopback_capture: bool,
     ```
   - `strict_default()` 设 `allow_loopback_capture: false`，`permissive_default()` 与 `dev_default()` 设 `allow_loopback_capture: true`；
   - `parse_toml` 中检查原始 TOML 表键是否存在 `"allow_loopback_capture"`：
     ```rust
     let raw_table: toml::Table =
         toml::from_str(raw).map_err(|e| format!("解析 SecurityPolicy TOML 失败: {e}"))?;
     let explicit_loopback = raw_table.contains_key("allow_loopback_capture");
     let mut policy: Self =
         toml::from_str(raw).map_err(|e| format!("解析 SecurityPolicy TOML 失败: {e}"))?;
     if !explicit_loopback {
         policy.allow_loopback_capture = policy.mode != SecurityMode::Strict;
     }
     ```
   - `merge_ceiling` 中加入 `allow_loopback_capture: self.allow_loopback_capture && lower.allow_loopback_capture`，并在 `tightened_flags` 中加入：
     ```rust
     (
         "allow_loopback_capture",
         !merged.allow_loopback_capture && lower.allow_loopback_capture,
         false,
     ),
     ```
7. 修改 `crates/zpf-kernel/src/profile.rs`：
   - `KernelSection` 追加 `#[serde(default)] pub allow_production_loopback: bool`（`Default` 为 `false`）；
   - `AppProfile::validate` 中增加生产模式校验：
     ```rust
     if self.app.mode == AppMode::Production && !self.kernel.allow_production_loopback {
         for (plugin_key, grant_table) in &self.grants {
             if crate::grants::has_named_perm(grant_table, "loopback", "capture") {
                 return Err(err(
                     &format!("grants.{plugin_key}"),
                     "生产环境（app.mode = \"production\"）禁止授予 `loopback.capture` 权限，除非经单独审批并在 `[kernel]` 显式设置 `allow_production_loopback = true`（ADR-010 / ADR-021）".into(),
                 ));
             }
         }
     }
     ```
8. 为 `crates/zpf-kernel/src/host.rs:113`、`crates/zpf-kernel/tests/acl_and_security_matrix.rs:129,358`、`crates/zpf-kernel/tests/m5_registry_liveset_invalidation.rs:297`、`crates/zpf-kernel/tests/m5_update_grants_and_tty.rs:572,828,885,985,1025` 的 `KernelPermissions { ... }` 字面量统一补上 `..Default::default()`。

- [ ] **Step 4：运行测试与工作区门禁**

Run: `cargo test -p zpf-contract-kernel -p zpf-kernel && cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings`
Expected: PASS（全部通过，0 警告）。

- [ ] **Step 5：提交**

```bash
git add crates/zpf-contract-kernel/contracts/kernel.wit crates/zpf-contract-kernel/src/lib.rs crates/zpf-kernel/src/grants.rs crates/zpf-kernel/src/acl.rs crates/zpf-kernel/src/security.rs crates/zpf-kernel/src/profile.rs crates/zpf-kernel/src/kernel.rs crates/zpf-kernel/src/cbor_wire.rs crates/zpf-kernel/src/host.rs crates/zpf-kernel/tests/acl_and_security_matrix.rs crates/zpf-kernel/tests/m5_registry_liveset_invalidation.rs crates/zpf-kernel/tests/m5_update_grants_and_tty.rs
git commit -m "feat(kernel): 新增 loopback.capture 权限键、ACL 拦截、策略开关与审计事件"
```

---

### Task 3：内核宿主审批回调、裁决控制器与 `Kernel` / `EmbeddedKernel` / `Boot` 接线

**Files:**
- Create: `crates/zpf-kernel/src/loopback.rs`
- Modify: `crates/zpf-kernel/src/lib.rs:1-42`
- Modify: `crates/zpf-kernel/src/kernel.rs:220-360,480-640,730-820,2115-2145,2250-2275,2990-3015`
- Modify: `crates/zpf-kernel/src/host.rs:45-140,340-390`
- Modify: `crates/zpf-kernel/src/embedded.rs:15-205`
- Modify: `crates/zpf-kernel/src/boot/launch.rs:95-295`
- Test: `crates/zpf-kernel/tests/loopback_gate.rs`

**Interfaces:**
- Consumes: Task 2 的 `AuditEvent::LoopbackCapture`、`KernelPermissions::loopback_capture`、`SecurityPolicy::allow_loopback_capture`、`KernelSection::allow_production_loopback`
- Produces:
  - `zpf_kernel::loopback::{LoopbackApprovalRequest, LoopbackApproval, LoopbackApprover, FnLoopbackApprover, LoopbackController}`
  - `KernelBuilder::with_security_policy(self, policy: SecurityPolicy) -> Self`
  - `KernelBuilder::with_loopback_approver(self, approver: Arc<dyn LoopbackApprover>) -> Self`
  - `Kernel::security_policy(&self) -> &SecurityPolicy`
  - `HostCtx::authorize_loopback_capture(&self, req: &LoopbackApprovalRequest) -> Result<()>`
  - `HostCtx::emit_loopback_audit(&self, detail: impl Into<String>) -> Result<()>`
  - `EmbeddedKernelBuilder::loopback_approver(self, approver: Arc<dyn LoopbackApprover>) -> Self`
  - `EmbeddedKernelBuilder::plugin_spec(self, spec: PluginSpec) -> Self`
  - `EmbeddedKernelBuilder::host_requires(self, requires: Vec<(String, InterfaceReq)>) -> Self`
  - `Boot::security_policy(self, policy: SecurityPolicy) -> Self`
  - `Boot::loopback_approver(self, approver: Arc<dyn LoopbackApprover>) -> Self`

- [ ] **Step 1：编写失败集成测试 `crates/zpf-kernel/tests/loopback_gate.rs`**

```rust
//! ADR-021 内核回环捕获门禁、三档安全模式、宿主审批回调与审计集成测试。

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use async_trait::async_trait;
use bytes::Bytes;
use zpf_kernel::embedded::EmbeddedKernel;
use zpf_kernel::error::{ErrorCode, Result, ZpfError};
use zpf_kernel::grants::KernelPermissions;
use zpf_kernel::host::{HostCtx, PluginFactory};
use zpf_kernel::instance::{Call, Instance, Reply};
use zpf_kernel::kernel::{AuditEvent, Kernel, PluginSpec};
use zpf_kernel::loopback::{
    FnLoopbackApprover, LoopbackApproval, LoopbackApprovalRequest, LoopbackApprover,
};
use zpf_kernel::manifest::Manifest;
use zpf_kernel::security::{SecurityMode, SecurityPolicy};
use zpf_kernel::stream::StreamEnd;

const PUB_OFFICIAL: &str = "ed25519:7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3k";

struct CaptureHostFactory {
    slot: Arc<Mutex<Option<HostCtx>>>,
}

struct DummyInst;

#[async_trait]
impl Instance for DummyInst {
    async fn init(&self, _config: Bytes) -> Result<()> {
        Ok(())
    }
    async fn start(&self) -> Result<()> {
        Ok(())
    }
    async fn stop(&self) -> Result<()> {
        Ok(())
    }
    async fn invoke(&self, _call: Call) -> Result<Reply> {
        Err(ZpfError::new(ErrorCode::InvalidArgument, "unused"))
    }
    async fn open_stream(&self, _call: Call, _end: StreamEnd) -> Result<()> {
        Err(ZpfError::new(ErrorCode::InvalidArgument, "unused"))
    }
}

#[async_trait]
impl PluginFactory for CaptureHostFactory {
    async fn create(&self, host: HostCtx) -> Result<Arc<dyn Instance>> {
        *self.slot.lock().unwrap() = Some(host);
        Ok(Arc::new(DummyInst))
    }
}

fn manifest_named(name: &str, extra: &str) -> Manifest {
    Manifest::parse(
        &format!(
            "schema = 1\n[plugin]\nname = \"{name}\"\nversion = \"1.0.0\"\npublisher = \"{PUB_OFFICIAL}\"\n[runtime]\nloader = \"native\"\n{extra}\n"
        ),
        "test.toml",
    )
    .unwrap()
}

fn make_req(caller: &Manifest, mode: SecurityMode) -> LoopbackApprovalRequest {
    LoopbackApprovalRequest {
        caller_plugin: caller.plugin.name.clone(),
        caller_id: caller.identity(),
        origin: vec![caller.identity()],
        bind_host: "127.0.0.1".to_string(),
        path: "/oauth/callback".to_string(),
        timeout_ms: 30_000,
        security_mode: mode,
    }
}

#[tokio::test]
async fn permissive_requires_approver_every_time_and_fails_closed_without_approver() {
    let loopback_host = Arc::new(Mutex::new(None));
    let other_host = Arc::new(Mutex::new(None));
    let caller_manifest = manifest_named("demo.auth", "[permissions]\nloopback = [\"capture\"]");

    // 1. permissive 未注册审批回调 -> fail-closed 拒绝并写审计
    let kernel = Kernel::builder()
        .with_security_policy(SecurityPolicy::permissive_default())
        .plugin(PluginSpec::new(
            manifest_named("zpf.loopback", ""),
            Arc::new(CaptureHostFactory {
                slot: loopback_host.clone(),
            }),
        ))
        .plugin(
            PluginSpec::new(
                caller_manifest.clone(),
                Arc::new(CaptureHostFactory {
                    slot: other_host.clone(),
                }),
            )
            .with_kernel_permissions(KernelPermissions {
                loopback_capture: true,
                ..Default::default()
            }),
        )
        .build()
        .unwrap();
    let mut audit_rx = kernel.subscribe_audit();
    kernel.start().await.unwrap();

    let lb_ctx = loopback_host.lock().unwrap().clone().unwrap();
    let auth_ctx = other_host.lock().unwrap().clone().unwrap();
    let req = make_req(&caller_manifest, SecurityMode::Permissive);

    // 普通插件无权冒充 zpf.loopback 调用门禁或写回环审计
    assert_eq!(
        auth_ctx
            .authorize_loopback_capture(&req)
            .await
            .unwrap_err()
            .code,
        ErrorCode::PermissionDenied
    );
    assert_eq!(
        auth_ctx
            .emit_loopback_audit("forged".to_string())
            .unwrap_err()
            .code,
        ErrorCode::PermissionDenied
    );

    // 未注册审批回调 -> PermissionDenied + 审计
    let err = lb_ctx
        .authorize_loopback_capture(&req)
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::PermissionDenied);
    let mut saw_denied = false;
    while let Ok(ev) = audit_rx.try_recv() {
        if let AuditEvent::LoopbackCapture(msg) = ev {
            if msg.contains("action=denied") && msg.contains("no_approver_registered") {
                saw_denied = true;
            }
        }
    }
    assert!(saw_denied, "未注册审批回调被拒必须写入 LoopbackCapture 审计");
    kernel.shutdown().await;

    // 2. permissive 注册审批回调：第 1 次放行、第 2 次拒绝，每次都触发回调
    let calls = Arc::new(AtomicUsize::new(0));
    let calls_cl = calls.clone();
    let approver: Arc<dyn LoopbackApprover> = Arc::new(FnLoopbackApprover::new(move |r| {
        let n = calls_cl.fetch_add(1, Ordering::SeqCst);
        let path = r.path.clone();
        async move {
            if n == 0 && path == "/oauth/callback" {
                LoopbackApproval::Allow
            } else {
                LoopbackApproval::Deny("用户取消授权".to_string())
            }
        }
    }));

    let lb_slot2 = Arc::new(Mutex::new(None));
    let kernel2 = Kernel::builder()
        .with_security_policy(SecurityPolicy::permissive_default())
        .with_loopback_approver(approver)
        .plugin(PluginSpec::new(
            manifest_named("zpf.loopback", ""),
            Arc::new(CaptureHostFactory {
                slot: lb_slot2.clone(),
            }),
        ))
        .plugin(
            PluginSpec::new(
                caller_manifest.clone(),
                Arc::new(CaptureHostFactory {
                    slot: Arc::new(Mutex::new(None)),
                }),
            )
            .with_kernel_permissions(KernelPermissions {
                loopback_capture: true,
                ..Default::default()
            }),
        )
        .build()
        .unwrap();
    kernel2.start().await.unwrap();
    let lb_ctx2 = lb_slot2.lock().unwrap().clone().unwrap();
    assert!(lb_ctx2.authorize_loopback_capture(&req).await.is_ok());
    assert_eq!(
        lb_ctx2
            .authorize_loopback_capture(&req)
            .await
            .unwrap_err()
            .code,
        ErrorCode::PermissionDenied
    );
    assert_eq!(calls.load(Ordering::SeqCst), 2, "每次使用都必须触发审批回调");
    kernel2.shutdown().await;
}

#[tokio::test]
async fn strict_policy_and_embedded_ceiling_enforce_explicit_opt_in() {
    let caller_manifest = manifest_named("demo.auth", "[permissions]\nloopback = [\"capture\"]");
    let lb_slot = Arc::new(Mutex::new(None));

    // EmbeddedKernel 上层 strict_default + 下层 permissive_default -> 仍保持 strict 且禁用 loopback
    let ek = EmbeddedKernel::builder()
        .security_policy(SecurityPolicy::strict_default())
        .security_policy(SecurityPolicy::permissive_default())
        .plugin_spec(PluginSpec::new(
            manifest_named("zpf.loopback", ""),
            Arc::new(CaptureHostFactory {
                slot: lb_slot.clone(),
            }),
        ))
        .plugin_spec(
            PluginSpec::new(
                caller_manifest.clone(),
                Arc::new(CaptureHostFactory {
                    slot: Arc::new(Mutex::new(None)),
                }),
            )
            .with_kernel_permissions(KernelPermissions {
                loopback_capture: true,
                ..Default::default()
            }),
        )
        .build()
        .await
        .unwrap();

    assert_eq!(ek.kernel().security_policy().mode, SecurityMode::Strict);
    assert!(!ek.kernel().security_policy().allow_loopback_capture);

    let lb_ctx = lb_slot.lock().unwrap().clone().unwrap();
    let req = make_req(&caller_manifest, SecurityMode::Strict);
    assert_eq!(
        lb_ctx
            .authorize_loopback_capture(&req)
            .await
            .unwrap_err()
            .code,
        ErrorCode::PermissionDenied
    );
    ek.shutdown().await.unwrap();

    // strict 显式 allow_loopback_capture = true -> 放行
    let mut strict_ok = SecurityPolicy::strict_default();
    strict_ok.allow_loopback_capture = true;
    let lb_slot2 = Arc::new(Mutex::new(None));
    let ek2 = EmbeddedKernel::builder()
        .security_policy(strict_ok)
        .plugin_spec(PluginSpec::new(
            manifest_named("zpf.loopback", ""),
            Arc::new(CaptureHostFactory {
                slot: lb_slot2.clone(),
            }),
        ))
        .plugin_spec(
            PluginSpec::new(
                caller_manifest.clone(),
                Arc::new(CaptureHostFactory {
                    slot: Arc::new(Mutex::new(None)),
                }),
            )
            .with_kernel_permissions(KernelPermissions {
                loopback_capture: true,
                ..Default::default()
            }),
        )
        .build()
        .await
        .unwrap();

    let lb_ctx2 = lb_slot2.lock().unwrap().clone().unwrap();
    assert!(lb_ctx2.authorize_loopback_capture(&req).await.is_ok());
    ek2.shutdown().await.unwrap();
}
```

- [ ] **Step 2：运行测试确认编译失败**

Run: `cargo test -p zpf-kernel --test loopback_gate`
Expected: FAIL（`zpf_kernel::loopback` 模块及新 Builder 方法不存在）。

- [ ] **Step 3：实现 `crates/zpf-kernel/src/loopback.rs` 并接线至 `lib.rs`、`kernel.rs`、`host.rs`、`embedded.rs`、`boot/launch.rs`**

1. 创建 `crates/zpf-kernel/src/loopback.rs`：

```rust
//! ADR-021 一次性回环回调捕获的宿主审批回调与内核门禁控制器。

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Weak};

use async_trait::async_trait;

use crate::error::{ErrorCode, Result, ZpfError};
use crate::ids::PluginId;
use crate::kernel::{AuditEvent, Inner};
use crate::security::{SecurityMode, SecurityPolicy};

/// 一次性回环回调捕获请求的审批上下文（由内核基于不可伪造元数据构建并传给宿主审批回调）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoopbackApprovalRequest {
    /// 发起请求的直接插件名（不可伪造）。
    pub caller_plugin: String,
    /// 发起请求的完整插件标识（名称、版本、发布者/origin）。
    pub caller_id: PluginId,
    /// 完整不可伪造调用来源链（防混淆代理）。
    pub origin: Vec<PluginId>,
    /// 请求绑定的回环地址（仅 `"127.0.0.1"` 或 `"::1"`）。
    pub bind_host: String,
    /// 请求监听的回调路径（以 `/` 开头）。
    pub path: String,
    /// 超时时长（毫秒）。
    pub timeout_ms: u64,
    /// 当前内核生效安全模式（由内核控制器覆盖，防止调用方伪报）。
    pub security_mode: SecurityMode,
}

/// 宿主对单次回环捕获请求的审批裁决。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoopbackApproval {
    /// 批准本次一次性回环监听。
    Allow,
    /// 拒绝本次回环监听并附带原因。
    Deny(String),
}

/// 宿主侧异步审批回调（ADR-021）。
///
/// `permissive` 模式下每次调用 `zpf.loopback/redirect.open` 必须调用本回调确认；
/// 宿主未注册审批回调时，`permissive` 模式默认 fail-closed 拒绝。
#[async_trait]
pub trait LoopbackApprover: Send + Sync {
    async fn approve(&self, req: &LoopbackApprovalRequest) -> LoopbackApproval;
}

type BoxApprovalFuture = Pin<Box<dyn Future<Output = LoopbackApproval> + Send>>;

/// 将异步闭包包装为 [`LoopbackApprover`] 的便捷适配器。
pub struct FnLoopbackApprover {
    func: Box<dyn Fn(&LoopbackApprovalRequest) -> BoxApprovalFuture + Send + Sync>,
}

impl FnLoopbackApprover {
    pub fn new<F, Fut>(f: F) -> Self
    where
        F: Fn(&LoopbackApprovalRequest) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = LoopbackApproval> + Send + 'static,
    {
        Self {
            func: Box::new(move |req| Box::pin(f(req))),
        }
    }
}

#[async_trait]
impl LoopbackApprover for FnLoopbackApprover {
    async fn approve(&self, req: &LoopbackApprovalRequest) -> LoopbackApproval {
        (self.func)(req).await
    }
}

/// 内核持有的回环捕获策略、审批回调与审计协调器。
///
/// 只持有 `Weak<Inner>`，不与 `Inner` 形成引用环。
pub(crate) struct LoopbackController {
    inner: Weak<Inner>,
    policy: SecurityPolicy,
    approver: Option<Arc<dyn LoopbackApprover>>,
}

impl LoopbackController {
    pub(crate) fn new(
        inner: Weak<Inner>,
        policy: SecurityPolicy,
        approver: Option<Arc<dyn LoopbackApprover>>,
    ) -> Self {
        Self {
            inner,
            policy,
            approver,
        }
    }

    pub(crate) fn emit_audit(&self, detail: String) {
        if let Some(inner) = self.inner.upgrade() {
            inner.emit_audit(AuditEvent::LoopbackCapture(detail));
        }
    }

    /// 执行 ADR-021 完整门禁裁决并全路径写入审计。
    pub(crate) async fn authorize(&self, req: &LoopbackApprovalRequest) -> Result<()> {
        let inner = self
            .inner
            .upgrade()
            .ok_or_else(|| ZpfError::new(ErrorCode::Unavailable, "内核已关闭"))?;

        let mode = self.policy.mode;
        let mode_str = mode.as_str();

        if !inner.has_loopback_capture_permission(&req.caller_id) {
            let msg = format!(
                "插件 `{}` 未持有生效权限 `loopback.capture`，拒绝回环回调捕获",
                req.caller_plugin
            );
            inner.emit_audit(AuditEvent::AclDenied(msg.clone()));
            inner.emit_audit(AuditEvent::LoopbackCapture(format!(
                "action=denied caller={} mode={mode_str} bind={} path={} reason=missing_permission",
                req.caller_plugin, req.bind_host, req.path
            )));
            return Err(ZpfError::new(ErrorCode::PermissionDenied, msg));
        }

        if !self.policy.allow_loopback_capture {
            let reason = match mode {
                SecurityMode::Strict => "strict_policy_disallowed",
                SecurityMode::Permissive => "permissive_policy_disallowed",
                SecurityMode::Dev => "dev_policy_disallowed",
            };
            inner.emit_audit(AuditEvent::LoopbackCapture(format!(
                "action=denied caller={} mode={mode_str} bind={} path={} reason={reason}",
                req.caller_plugin, req.bind_host, req.path
            )));
            return Err(ZpfError::new(
                ErrorCode::PermissionDenied,
                format!(
                    "{mode_str} 安全策略未显式允许 `loopback.capture`（需配置 allow_loopback_capture = true）"
                ),
            ));
        }

        let mut normalized = req.clone();
        normalized.security_mode = mode;

        match mode {
            SecurityMode::Permissive => {
                let Some(approver) = &self.approver else {
                    inner.emit_audit(AuditEvent::LoopbackCapture(format!(
                        "action=denied caller={} mode={mode_str} bind={} path={} reason=no_approver_registered",
                        normalized.caller_plugin, normalized.bind_host, normalized.path
                    )));
                    return Err(ZpfError::new(
                        ErrorCode::PermissionDenied,
                        "permissive 模式下每次使用 `loopback.capture` 都必须经宿主审批回调确认，但宿主未注册 LoopbackApprover",
                    ));
                };
                match approver.approve(&normalized).await {
                    LoopbackApproval::Allow => {
                        inner.emit_audit(AuditEvent::LoopbackCapture(format!(
                            "action=approved caller={} mode={mode_str} bind={} path={} timeout_ms={}",
                            normalized.caller_plugin,
                            normalized.bind_host,
                            normalized.path,
                            normalized.timeout_ms
                        )));
                        Ok(())
                    }
                    LoopbackApproval::Deny(reason) => {
                        inner.emit_audit(AuditEvent::LoopbackCapture(format!(
                            "action=denied caller={} mode={mode_str} bind={} path={} reason=approver_denied:{reason}",
                            normalized.caller_plugin, normalized.bind_host, normalized.path
                        )));
                        Err(ZpfError::new(
                            ErrorCode::PermissionDenied,
                            format!("宿主审批回调拒绝了回环回调捕获请求: {reason}"),
                        ))
                    }
                }
            }
            SecurityMode::Strict | SecurityMode::Dev => {
                if let Some(approver) = &self.approver {
                    if let LoopbackApproval::Deny(reason) = approver.approve(&normalized).await {
                        inner.emit_audit(AuditEvent::LoopbackCapture(format!(
                            "action=denied caller={} mode={mode_str} bind={} path={} reason=approver_denied:{reason}",
                            normalized.caller_plugin, normalized.bind_host, normalized.path
                        )));
                        return Err(ZpfError::new(
                            ErrorCode::PermissionDenied,
                            format!("宿主审批回调拒绝了回环回调捕获请求: {reason}"),
                        ));
                    }
                }
                inner.emit_audit(AuditEvent::LoopbackCapture(format!(
                    "action=approved caller={} mode={mode_str} bind={} path={} timeout_ms={}",
                    normalized.caller_plugin,
                    normalized.bind_host,
                    normalized.path,
                    normalized.timeout_ms
                )));
                Ok(())
            }
        }
    }
}
```

2. 修改 `crates/zpf-kernel/src/lib.rs`：在模块声明列表中追加 `pub mod loopback;`。

3. 修改 `crates/zpf-kernel/src/host.rs`：
   - 在 `HostCtx` 结构体增加 `loopback: Option<Arc<crate::loopback::LoopbackController>>`（在 `HostCtx::new` 中初始化为 `None`）；
   - 增加以下方法：
     ```rust
     pub(crate) fn with_loopback_controller(
         mut self,
         controller: Arc<crate::loopback::LoopbackController>,
     ) -> Self {
         self.loopback = Some(controller);
         self
     }

     fn ensure_loopback_provider(&self) -> Result<&Arc<crate::loopback::LoopbackController>> {
         if !self.is_kernel_internal && self.manifest.plugin.name != acl::LOOPBACK_PACKAGE {
             return Err(ZpfError::new(
                 ErrorCode::PermissionDenied,
                 format!(
                     "插件 `{}` 无权调用宿主侧回环门禁或写入回环审计（仅限 `{}`）",
                     self.manifest.plugin.name,
                     acl::LOOPBACK_PACKAGE
                 ),
             ));
         }
         self.loopback.as_ref().ok_or_else(|| {
             ZpfError::new(
                 ErrorCode::Unavailable,
                 "当前 HostCtx 未绑定内核 LoopbackController",
             )
         })
     }

     /// 仅供官方宿主侧 `zpf.loopback` 插件调用：执行 ADR-021 权限、双安全模式与宿主审批回调门禁。
     pub async fn authorize_loopback_capture(
         &self,
         req: &crate::loopback::LoopbackApprovalRequest,
     ) -> Result<()> {
         let ctrl = self.ensure_loopback_provider()?;
         ctrl.authorize(req).await
     }

     /// 仅供官方宿主侧 `zpf.loopback` 插件调用：向内核审计流写入 `AuditEvent::LoopbackCapture`。
     pub fn emit_loopback_audit(&self, detail: impl Into<String>) -> Result<()> {
         let ctrl = self.ensure_loopback_provider()?;
         ctrl.emit_audit(detail.into());
         Ok(())
     }
     ```

4. 修改 `crates/zpf-kernel/src/kernel.rs`：
   - 导入 `crate::loopback::{LoopbackApprover, LoopbackController}` 与 `crate::security::SecurityPolicy`；
   - `KernelBuilder` 新增字段与构造方法：
     ```rust
     security_policy: Option<SecurityPolicy>,
     loopback_approver: Option<Arc<dyn LoopbackApprover>>,
     ```
     ```rust
     /// 设置内核生效安全策略（未设置时默认 `SecurityPolicy::permissive_default()`）。
     pub fn with_security_policy(mut self, policy: SecurityPolicy) -> Self {
         self.security_policy = Some(policy);
         self
     }

     /// 注册宿主侧一次性回环捕获审批回调（`permissive` 模式下每次打开监听必经此回调确认，ADR-021）。
     pub fn with_loopback_approver(mut self, approver: Arc<dyn LoopbackApprover>) -> Self {
         self.loopback_approver = Some(approver);
         self
     }
     ```
   - `Inner` 新增 `security_policy: SecurityPolicy` 与 `loopback_controller: OnceLock<Arc<LoopbackController>>`，并在 `KernelBuilder::build()` 构造 `inner` 后立即初始化：
     ```rust
     let policy = self
         .security_policy
         .unwrap_or_else(SecurityPolicy::permissive_default);
     // 构造 inner 时存入 security_policy: policy.clone() 与 loopback_controller: OnceLock::new()
     let _ = inner.loopback_controller.set(Arc::new(LoopbackController::new(
         Arc::downgrade(&inner),
         policy,
         self.loopback_approver,
     )));
     ```
   - `Kernel` 新增：
     ```rust
     /// 获取当前内核生效的安全策略。
     pub fn security_policy(&self) -> &SecurityPolicy {
         &self.inner.security_policy
     }
     ```
   - `Inner` 新增辅助方法：
     ```rust
     pub(crate) fn loopback_controller(&self) -> Arc<LoopbackController> {
         self.loopback_controller
             .get()
             .expect("loopback_controller 已在 KernelBuilder::build 中初始化")
             .clone()
     }

     pub(crate) fn has_loopback_capture_permission(&self, caller: &PluginId) -> bool {
         if caller.name == "zpf.kernel" && caller.publisher.is_empty() {
             return true;
         }
         self.nodes_snapshot().into_iter().any(|node| {
             node.manifest.identity() == *caller
                 && !node.runtime.lock().unwrap().retired
                 && node.kernel_perms.loopback_capture
         })
     }
     ```
   - 在 `kernel.rs` 全部 5 处 `HostCtx::new`（`host_context` 598 行、`kernel_internal_context` 620 行、启动/热装加载 2119 行、重启加载 2253 行、懒激活加载 2991 行）追加 `.with_loopback_controller(self.loopback_controller())`（或 `self.inner.loopback_controller()`）。

5. 修改 `crates/zpf-kernel/src/embedded.rs`：
   - 导入 `crate::ids::InterfaceReq` 与 `crate::loopback::LoopbackApprover`；
   - `EmbeddedKernelBuilder` 新增字段 `loopback_approver: Option<Arc<dyn LoopbackApprover>>`、`extra_specs: Vec<PluginSpec>` 与 `host_requires: Vec<(String, InterfaceReq)>`，新增方法：
     ```rust
     /// 注册宿主侧一次性回环捕获审批回调（ADR-021）。
     pub fn loopback_approver(mut self, approver: Arc<dyn LoopbackApprover>) -> Self {
         self.loopback_approver = Some(approver);
         self
     }

     /// 注入自定义或宿主侧 `PluginSpec`（如官方 `zpf.loopback` 或带内核权限的内置插件）。
     pub fn plugin_spec(mut self, spec: PluginSpec) -> Self {
         self.extra_specs.push(spec);
         self
     }

     /// 配置嵌入式宿主 `kernel().host_context()` 允许查找的接口清单。
     pub fn host_requires(mut self, requires: Vec<(String, InterfaceReq)>) -> Self {
         self.host_requires = requires;
         self
     }
     ```
   - 在 `EmbeddedKernelBuilder::build()` 中：
     ```rust
     let policy = self
         .policy
         .unwrap_or_else(SecurityPolicy::permissive_default);
     let mut kb = Kernel::builder()
         .config(self.kernel_config)
         .with_host_requires(self.host_requires)
         .with_security_policy(policy.clone());
     if let Some(approver) = self.loopback_approver {
         kb = kb.with_loopback_approver(approver);
     }
     for spec in self.extra_specs {
         kb = kb.plugin(spec);
     }
     ```

6. 修改 `crates/zpf-kernel/src/boot/launch.rs`：
   - 导入 `crate::loopback::LoopbackApprover`、`crate::security::SecurityPolicy`；
   - `Boot` 新增 `security_policy: Option<SecurityPolicy>` 与 `loopback_approver: Option<Arc<dyn LoopbackApprover>>` 字段，及 `.security_policy(...)` / `.loopback_approver(...)` 方法；
   - 提取辅助函数 `attach_loopback_opts(mut builder: KernelBuilder, profile: &AppProfile, policy: Option<SecurityPolicy>, approver: Option<Arc<dyn LoopbackApprover>>) -> KernelBuilder`：
     ```rust
     fn attach_loopback_opts(
         mut builder: KernelBuilder,
         profile: &AppProfile,
         policy: Option<SecurityPolicy>,
         approver: Option<Arc<dyn LoopbackApprover>>,
     ) -> KernelBuilder {
         if profile.app.mode == crate::profile::AppMode::Production
             && profile
                 .grants
                 .values()
                 .any(|g| crate::grants::has_named_perm(g, "loopback", "capture"))
         {
             tracing::warn!(
                 app = %profile.app.name,
                 "安全警示：生产环境应用配置经显式审批授予了 loopback.capture 权限（仅允许回环一次性回调捕获，ADR-021）"
             );
         }
         if let Some(p) = policy {
             builder = builder.with_security_policy(p);
         }
         if let Some(a) = approver {
             builder = builder.with_loopback_approver(a);
         }
         builder
     }
     ```
   - 在 `Boot::into_builder()` 的 `PreResolvedPlan` 分支与常规分支均调用 `attach_loopback_opts(...)`。

- [ ] **Step 4：运行测试与工作区门禁**

Run: `cargo test -p zpf-kernel --test loopback_gate && cargo test -p zpf-kernel && cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings`
Expected: PASS（全部通过，0 警告）。

- [ ] **Step 5：提交**

```bash
git add crates/zpf-kernel/src/loopback.rs crates/zpf-kernel/src/lib.rs crates/zpf-kernel/src/kernel.rs crates/zpf-kernel/src/host.rs crates/zpf-kernel/src/embedded.rs crates/zpf-kernel/src/boot/launch.rs crates/zpf-kernel/tests/loopback_gate.rs
git commit -m "feat(kernel): 实现回环捕获宿主审批回调、裁决控制器与 EmbeddedKernel/Boot 接线"
```

---

### Task 4：`plugins/zpf.loopback` 脚手架、WIT 契约与一次性回环 HTTP 捕获核心

**Files:**
- Modify: `Cargo.toml:30-95`
- Create: `plugins/zpf.loopback/Cargo.toml`
- Create: `plugins/zpf.loopback/zpf.toml`
- Create: `plugins/zpf.loopback/contracts/redirect.wit`
- Create: `plugins/zpf.loopback/build.rs`
- Create: `plugins/zpf.loopback/src/http.rs`
- Create: `plugins/zpf.loopback/src/lib.rs`
- Test: `plugins/zpf.loopback/src/http.rs` 内单元测试

**Interfaces:**
- Consumes: `zpf-bindgen`、`zpf-sdk`、`zpf-codec`、`tokio`（`net` / `io-util` / `sync` / `time`）、`tokio-util::sync::CancellationToken`
- Produces:
  - WIT 契约 `zpf:loopback@1.0.0/redirect`（`CaptureRequest`、`Captured`、`Capture`、`RedirectClient`、`INTERFACE`、`REQUIREMENT`、`register_attributes()`）
  - `zpf_loopback::http::{MAX_TIMEOUT_MS, MAX_PATH_LEN, MAX_SUCCESS_HTML_LEN, validate_bind_host, validate_path, validate_timeout_ms, parse_query_pairs, ActiveSlotGuard, AuditCallback, CaptureOutcome, CaptureSession, open_capture}`

- [ ] **Step 1：建立工作区脚手架、`redirect.wit`、`build.rs` 与 `lib.rs` 初始模块**

1. 在根 `Cargo.toml` 的 `[workspace].members` 追加 `"plugins/zpf.loopback"`，在 `[workspace.dependencies]` 追加 `zpf-loopback = { path = "plugins/zpf.loopback" }`。
2. 创建 `plugins/zpf.loopback/Cargo.toml`：
   ```toml
   [package]
   name = "zpf-loopback"
   version.workspace = true
   edition.workspace = true
   license.workspace = true
   rust-version.workspace = true
   description = "官方宿主侧一次性回环回调捕获插件（zpf.loopback，实现 zpf.loopback/redirect@1.0.0，ADR-021）"

   [lib]
   crate-type = ["rlib"]

   [dependencies]
   async-trait.workspace = true
   bytes.workspace = true
   serde = { workspace = true, features = ["derive"] }
   tokio = { workspace = true, features = ["io-util", "net", "rt", "sync", "time"] }
   tokio-util.workspace = true
   toml.workspace = true
   tracing.workspace = true
   zpf-codec = { workspace = true, default-features = false }
   zpf-kernel = { path = "../../crates/zpf-kernel" }
   zpf-sdk.workspace = true

   [dev-dependencies]
   ciborium.workspace = true
   tempfile.workspace = true
   tokio = { workspace = true, features = ["rt-multi-thread", "macros", "net", "io-util", "time"] }
   zpf-contract-kernel = { path = "../../crates/zpf-contract-kernel" }

   [build-dependencies]
   zpf-bindgen = { path = "../../crates/zpf-bindgen" }
   ```
3. 创建 `plugins/zpf.loopback/zpf.toml`：
   ```toml
   schema = 1

   [plugin]
   name = "zpf.loopback"
   version = "1.0.0"
   publisher = "ed25519:7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3k"
   description = "zpf 官方宿主侧一次性回环回调捕获插件（ADR-021）"

   [runtime]
   loader = "native"

   [[provides]]
   interface = "zpf.loopback/redirect@1.0.0"
   ```
4. 创建 `plugins/zpf.loopback/contracts/redirect.wit`：
   ```wit
   /// zpf 官方宿主侧一次性回环回调捕获契约（ADR-021）。
   package zpf:loopback@1.0.0;

   interface redirect {
     /// 回环捕获请求参数。
     record capture-request {
       /// 回调路径，必须以 `/` 开头，不得包含 `?`、`#`、空白或 `..`。
       path: string,
       /// 等待超时时长（毫秒），必须大于 0 且不超过服务端上限（默认 600000）。
       timeout-ms: u64,
       /// 捕获成功后返回给浏览器的可选 HTML 正文；省略时返回内置完成页面。
       success-html: option<string>,
       /// 可选绑定回环地址，仅允许 `"127.0.0.1"`（默认）或 `"::1"`；任何非回环或带端口值一律拒绝。
       bind-host: option<string>,
     }

     /// 捕获到的回调查询参数列表（按原始顺序，已完成百分号解码）。
     record captured {
       query: list<tuple<string, string>>,
     }

     /// 一次性回环回调捕获能力对象；丢弃句柄或收到首次请求后立即关闭监听。
     resource capture {
       /// 返回本次随机分配的回环重定向 URI（如 `http://127.0.0.1:<随机端口><path>`）。
       redirect-uri: func() -> string;

       /// 等待一次回环回调请求并立即关闭监听；超期或被取消返回业务错误。
       /// @timeout(none)
       wait: func() -> result<captured, string>;
     }

     /// 申请打开一个一次性回环回调监听器（需调用方持有 `loopback.capture` 生效权限并通过宿主策略/审批门禁）。
     open: func(req: capture-request) -> result<own<capture>, string>;
   }
   ```
5. 创建 `plugins/zpf.loopback/build.rs`：
   ```rust
   use std::path::PathBuf;

   fn main() {
       let manifest_dir = PathBuf::from(std::env::var("CARGO_MANIFEST_DIR").unwrap());
       let contract = manifest_dir.join("contracts/redirect.wit");
       println!("cargo:rerun-if-changed={}", contract.display());
       let src = zpf_bindgen::generate(&zpf_bindgen::Options {
           contract,
           package: Some("zpf:loopback".to_string()),
           side: zpf_bindgen::Side::Both,
       })
       .expect("生成 zpf:loopback 绑定");
       let out = PathBuf::from(std::env::var("OUT_DIR").unwrap()).join("bindings.rs");
       std::fs::write(&out, src).expect("写入 bindings.rs");
   }
   ```
6. 创建 `plugins/zpf.loopback/src/lib.rs` 初始版本：
   ```rust
   //! `zpf.loopback`：官方宿主侧一次性回环回调捕获插件（ADR-021）。

   pub mod bindings {
       include!(concat!(env!("OUT_DIR"), "/bindings.rs"));
   }

   pub mod http;

   /// `zpf:loopback@1.0.0` 官方 WIT 契约原文。
   pub const REDIRECT_CONTRACT_WIT: &str = include_str!("../contracts/redirect.wit");
   ```

- [ ] **Step 2：先在 `plugins/zpf.loopback/src/http.rs` 中写入空桩与失败单元测试**

在 `plugins/zpf.loopback/src/http.rs` 先写函数签名桩（返回 `unimplemented!()`）和完整 `#[cfg(test)] mod tests`，验证失败：

```rust
#[cfg(test)]
mod tests {
    use std::io::ErrorKind;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::atomic::AtomicUsize;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    use super::*;

    async fn send_raw_http(addr: SocketAddr, req: &str) -> std::io::Result<String> {
        let mut s = TcpStream::connect(addr).await?;
        s.write_all(req.as_bytes()).await?;
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).await?;
        Ok(String::from_utf8_lossy(&buf).into_owned())
    }

    #[test]
    fn bind_host_path_timeout_and_query_validation() {
        assert_eq!(
            validate_bind_host(None).unwrap(),
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        );
        assert_eq!(
            validate_bind_host(Some("127.0.0.1")).unwrap(),
            IpAddr::V4(Ipv4Addr::LOCALHOST)
        );
        assert_eq!(
            validate_bind_host(Some("::1")).unwrap(),
            IpAddr::V6(Ipv6Addr::LOCALHOST)
        );
        for bad in [
            "0.0.0.0",
            "::",
            "localhost",
            "127.0.0.2",
            "192.168.1.1",
            "8.8.8.8",
            "127.0.0.1:8080",
            "[::1]:8080",
            "",
        ] {
            assert!(validate_bind_host(Some(bad)).is_err(), "应拒绝 `{bad}`");
        }

        assert_eq!(validate_path("/oauth/callback").unwrap(), "/oauth/callback");
        for bad_path in [
            "",
            "callback",
            "/a?b=1",
            "/a#frag",
            "/a/../b",
            "/a\r\nHost: evil",
            "/a b",
            "/a\\b",
        ] {
            assert!(validate_path(bad_path).is_err(), "应拒绝路径 `{bad_path}`");
        }

        assert!(validate_timeout_ms(0, MAX_TIMEOUT_MS).is_err());
        assert!(validate_timeout_ms(MAX_TIMEOUT_MS + 1, MAX_TIMEOUT_MS).is_err());
        assert_eq!(validate_timeout_ms(5_000, MAX_TIMEOUT_MS).unwrap(), 5_000);

        assert_eq!(
            parse_query_pairs("code=abc&state=hello+world%20%E4%B8%AD%E6%96%87&flag&dup=1&dup=2")
                .unwrap(),
            vec![
                ("code".to_string(), "abc".to_string()),
                ("state".to_string(), "hello world 中文".to_string()),
                ("flag".to_string(), String::new()),
                ("dup".to_string(), "1".to_string()),
                ("dup".to_string(), "2".to_string()),
            ]
        );
        assert!(parse_query_pairs("bad=%ZZ").is_err());
    }

    #[tokio::test]
    async fn single_shot_capture_rejects_second_request_and_redacts_values_in_audit() {
        let audits = Arc::new(Mutex::new(Vec::<String>::new()));
        let audits_cl = audits.clone();
        let active = Arc::new(AtomicUsize::new(0));
        let guard = ActiveSlotGuard::try_acquire(&active, 4).unwrap();

        let session = open_capture(
            "demo.oauth".to_string(),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            "/oauth/callback".to_string(),
            5_000,
            Some("<html>OK</html>".to_string()),
            guard,
            Arc::new(move |msg| audits_cl.lock().unwrap().push(msg)),
        )
        .await
        .unwrap();

        let addr = session.local_addr();
        assert_eq!(addr.ip(), IpAddr::V4(Ipv4Addr::LOCALHOST));
        assert_ne!(addr.port(), 0);
        assert_eq!(
            session.redirect_uri(),
            format!("http://127.0.0.1:{}/oauth/callback", addr.port())
        );

        let raw_req = format!(
            "GET /oauth/callback?code=SECRET_VAL_99&state=st%201 HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: keep-alive\r\n\r\n",
            addr.port()
        );
        let resp = send_raw_http(addr, &raw_req).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"), "{resp}");
        assert!(resp.contains("Cache-Control: no-store"), "{resp}");
        assert!(resp.contains("Connection: close"), "{resp}");
        assert!(resp.ends_with("<html>OK</html>"), "{resp}");

        let pairs = session.wait_once().await.unwrap();
        assert_eq!(
            pairs,
            vec![
                ("code".to_string(), "SECRET_VAL_99".to_string()),
                ("state".to_string(), "st 1".to_string()),
            ]
        );

        // 二次请求在 TCP 层必须被拒绝
        let second_err = TcpStream::connect(addr).await.unwrap_err();
        assert_eq!(second_err.kind(), ErrorKind::ConnectionRefused);

        // 重复 wait 必须被拒绝
        assert!(session.wait_once().await.is_err());

        // 审计记录必须含 opened、captured、query_keys，且绝不含 SECRET_VAL_99
        let logs = audits.lock().unwrap().clone();
        assert!(logs.iter().any(|m| m.contains("action=opened")), "{logs:?}");
        assert!(
            logs.iter()
                .any(|m| m.contains("action=captured") && m.contains("query_keys=code,state")),
            "{logs:?}"
        );
        assert!(
            logs.iter().all(|m| !m.contains("SECRET_VAL_99")),
            "审计事件不得泄露敏感查询参数值: {logs:?}"
        );
        assert_eq!(active.load(Ordering::Acquire), 0);
    }

    #[tokio::test]
    async fn dns_rebinding_host_header_and_timeout_and_cancel_close_listener() {
        // 1. 恶意 Host 头（DNS Rebinding）
        let audits = Arc::new(Mutex::new(Vec::<String>::new()));
        let audits_cl = audits.clone();
        let active = Arc::new(AtomicUsize::new(0));
        let session = open_capture(
            "demo.oauth".to_string(),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            "/cb".to_string(),
            5_000,
            None,
            ActiveSlotGuard::try_acquire(&active, 4).unwrap(),
            Arc::new(move |msg| audits_cl.lock().unwrap().push(msg)),
        )
        .await
        .unwrap();
        let addr = session.local_addr();
        let resp = send_raw_http(
            addr,
            &format!("GET /cb?code=1 HTTP/1.1\r\nHost: evil.example:{}\r\n\r\n", addr.port()),
        )
        .await
        .unwrap();
        assert!(resp.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{resp}");
        assert!(session.wait_once().await.unwrap_err().contains("Host"));
        assert_eq!(
            TcpStream::connect(addr).await.unwrap_err().kind(),
            ErrorKind::ConnectionRefused
        );
        assert!(audits
            .lock()
            .unwrap()
            .iter()
            .any(|m| m.contains("host_header_mismatch")));

        // 2. 超时自动关闭
        let session_to = open_capture(
            "demo.oauth".to_string(),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            "/cb".to_string(),
            100,
            None,
            ActiveSlotGuard::try_acquire(&active, 4).unwrap(),
            Arc::new(|_| {}),
        )
        .await
        .unwrap();
        let to_addr = session_to.local_addr();
        let err = session_to.wait_once().await.unwrap_err();
        assert!(err.contains("timeout"), "{err}");
        assert_eq!(
            TcpStream::connect(to_addr).await.unwrap_err().kind(),
            ErrorKind::ConnectionRefused
        );

        // 3. 主动 cancel 立即关闭
        let session_cancel = open_capture(
            "demo.oauth".to_string(),
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            "/cb".to_string(),
            60_000,
            None,
            ActiveSlotGuard::try_acquire(&active, 4).unwrap(),
            Arc::new(|_| {}),
        )
        .await
        .unwrap();
        let cancel_addr = session_cancel.local_addr();
        session_cancel.cancel();
        assert!(session_cancel.wait_once().await.unwrap_err().contains("closed"));
        tokio::time::sleep(Duration::from_millis(20)).await;
        assert_eq!(
            TcpStream::connect(cancel_addr).await.unwrap_err().kind(),
            ErrorKind::ConnectionRefused
        );
    }
}
```

Run: `cargo test -p zpf-loopback --lib`
Expected: FAIL（`not yet implemented`）。

- [ ] **Step 3：实现 `plugins/zpf.loopback/src/http.rs` 完整逻辑**

注意时序不变量：在 `TcpListener::bind` 校验成功后、**`tokio::spawn` 之前**同步发出 `action=opened` 审计事件并打印 `tracing::warn!`，确保 `opened` 永远严格先于 `captured` / `rejected` / `timeout` / `closed`：

```rust
//! 一次性回环 HTTP/1.1 回调监听器实现（ADR-021）。
//!
//! 安全不变量：
//! - 只绑定 `127.0.0.1:0` 或 `[::1]:0` 随机临时端口，绝不暴露非回环地址；
//! - 接受首个 TCP 连接后立即 `drop(listener)` 释放端口，杜绝二次请求；
//! - 校验 `peer_addr.ip().is_loopback()` 与 HTTP `Host` 头防 DNS Rebinding；
//! - 限制请求头 16 KiB 与单连接读超时 5 秒，防 Slowloris 与内存耗尽；
//! - 超时、`cancel()`（句柄 `$release`）或插件停止时立即释放端口并释放并发配额。

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio::time::Instant;
use tokio_util::sync::CancellationToken;

/// 默认最大等待超时：10 分钟。
pub const MAX_TIMEOUT_MS: u64 = 600_000;
/// 回调路径最大长度。
pub const MAX_PATH_LEN: usize = 256;
/// 自定义成功页 HTML 最大长度（64 KiB）。
pub const MAX_SUCCESS_HTML_LEN: usize = 64 * 1024;
/// 单次 HTTP 请求头最大读取字节数（16 KiB）。
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
/// 已建立 TCP 连接后读取 HTTP 请求头的上限时长。
const SINGLE_CONN_READ_TIMEOUT: Duration = Duration::from_secs(5);

const DEFAULT_SUCCESS_HTML: &str = "<!doctype html><html><head><meta charset=\"utf-8\"><title>授权完成</title></head><body><h1>授权完成</h1><p>回环回调已接收，可以关闭此页面并返回应用。</p></body></html>";

/// 校验并返回允许绑定的回环 IP：仅允许 `"127.0.0.1"`（默认）或 `"::1"`。
pub fn validate_bind_host(bind_host: Option<&str>) -> std::result::Result<IpAddr, String> {
    let raw = match bind_host {
        None => return Ok(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        Some(s) => s.trim(),
    };
    match raw {
        "127.0.0.1" => Ok(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        "::1" => Ok(IpAddr::V6(Ipv6Addr::LOCALHOST)),
        other => Err(format!(
            "拒绝非回环或不受支持的绑定地址 `{other}`：仅允许 `127.0.0.1` 或 `::1`（ADR-021）"
        )),
    }
}

/// 校验回调路径：必须以 `/` 开头、无空白/控制字符/查询串/片段/`..`。
pub fn validate_path(path: &str) -> std::result::Result<&str, String> {
    if path.is_empty() {
        return Err("回调路径不能为空".to_string());
    }
    if !path.starts_with('/') {
        return Err(format!("回调路径 `{path}` 必须以 `/` 开头"));
    }
    if path.len() > MAX_PATH_LEN {
        return Err(format!("回调路径长度超出上限 {MAX_PATH_LEN} 字节"));
    }
    if path.contains('?') || path.contains('#') {
        return Err("回调路径不得包含 `?` 或 `#`".to_string());
    }
    if path.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b'\\') {
        return Err("回调路径不得包含空白、控制字符或反斜杠".to_string());
    }
    if path.split('/').any(|seg| seg == "..") {
        return Err("回调路径不得包含 `..` 路径穿越段".to_string());
    }
    Ok(path)
}

/// 校验超时毫秒数。
pub fn validate_timeout_ms(timeout_ms: u64, max_timeout_ms: u64) -> std::result::Result<u64, String> {
    let cap = max_timeout_ms.min(MAX_TIMEOUT_MS).max(1);
    if timeout_ms == 0 {
        return Err("timeout-ms 必须大于 0".to_string());
    }
    if timeout_ms > cap {
        return Err(format!("timeout-ms ({timeout_ms}) 超出允许上限 {cap} ms"));
    }
    Ok(timeout_ms)
}

/// 解析 URL 查询字符串为 `(key, value)` 列表（保序，支持 `+` 与 `%XX` UTF-8 解码）。
pub fn parse_query_pairs(raw_query: &str) -> std::result::Result<Vec<(String, String)>, String> {
    if raw_query.is_empty() {
        return Ok(Vec::new());
    }
    let mut pairs = Vec::new();
    for segment in raw_query.split('&') {
        if segment.is_empty() {
            continue;
        }
        let (raw_k, raw_v) = match segment.split_once('=') {
            Some((k, v)) => (k, v),
            None => (segment, ""),
        };
        pairs.push((percent_decode_form(raw_k)?, percent_decode_form(raw_v)?));
    }
    Ok(pairs)
}

fn percent_decode_form(input: &str) -> std::result::Result<String, String> {
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        match bytes[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' => {
                if i + 2 >= bytes.len() {
                    return Err("查询参数包含不完整的百分号编码".to_string());
                }
                let hi = hex_val(bytes[i + 1])
                    .ok_or_else(|| "查询参数包含非法十六进制百分号编码".to_string())?;
                let lo = hex_val(bytes[i + 2])
                    .ok_or_else(|| "查询参数包含非法十六进制百分号编码".to_string())?;
                out.push((hi << 4) | lo);
                i += 3;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8(out).map_err(|_| "查询参数解码后不是合法 UTF-8".to_string())
}

fn hex_val(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

/// 捕获终态事件。
#[derive(Debug, Clone)]
pub enum CaptureOutcome {
    Captured(Vec<(String, String)>),
    Timeout,
    Rejected(String),
    Closed(String),
}

/// 活跃监听槽位 RAII 守卫：后台监听任务结束时自动归还并发计数。
pub struct ActiveSlotGuard {
    counter: Arc<AtomicUsize>,
}

impl ActiveSlotGuard {
    pub fn try_acquire(counter: &Arc<AtomicUsize>, limit: usize) -> Option<Self> {
        let mut cur = counter.load(Ordering::Acquire);
        loop {
            if cur >= limit {
                return None;
            }
            match counter.compare_exchange_weak(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire) {
                Ok(_) => {
                    return Some(Self {
                        counter: counter.clone(),
                    });
                }
                Err(actual) => cur = actual,
            }
        }
    }
}

impl Drop for ActiveSlotGuard {
    fn drop(&mut self) {
        self.counter.fetch_sub(1, Ordering::AcqRel);
    }
}

/// 审计事件回调函数类型。
pub type AuditCallback = Arc<dyn Fn(String) + Send + Sync>;

/// 单次活跃回环回调捕获会话句柄。
pub struct CaptureSession {
    local_addr: SocketAddr,
    redirect_uri: String,
    cancel: CancellationToken,
    waited: AtomicBool,
    rx: watch::Receiver<Option<CaptureOutcome>>,
}

impl CaptureSession {
    pub fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    pub fn redirect_uri(&self) -> &str {
        &self.redirect_uri
    }

    /// 主动取消并关闭尚未完成的监听（用于 `$release` 与插件 `stop`）。
    pub fn cancel(&self) {
        self.cancel.cancel();
    }

    /// 一次性消费捕获结果；同一句柄重复调用返回错误。
    pub async fn wait_once(&self) -> std::result::Result<Vec<(String, String)>, String> {
        if self.waited.swap(true, Ordering::AcqRel) {
            return Err("该一次性回环捕获会话已被等待或已完成，拒绝重复等待".to_string());
        }
        let mut rx = self.rx.clone();
        loop {
            if let Some(outcome) = rx.borrow().clone() {
                return match outcome {
                    CaptureOutcome::Captured(pairs) => Ok(pairs),
                    CaptureOutcome::Timeout => Err("timeout: 等待回环回调超时，监听已关闭".to_string()),
                    CaptureOutcome::Rejected(msg) => Err(format!("rejected: {msg}")),
                    CaptureOutcome::Closed(reason) => Err(format!("closed: {reason}")),
                };
            }
            if rx.changed().await.is_err() {
                return Err("closed: 回环捕获后台任务已结束".to_string());
            }
        }
    }
}

/// 打开一个一次性回环监听会话（在启动后台接收任务前同步发出 `action=opened` 审计与安全警示）。
#[allow(clippy::too_many_arguments)]
pub async fn open_capture(
    caller_plugin: String,
    bind_ip: IpAddr,
    path: String,
    timeout_ms: u64,
    success_html: Option<String>,
    slot_guard: ActiveSlotGuard,
    audit_cb: AuditCallback,
) -> std::result::Result<Arc<CaptureSession>, String> {
    if !bind_ip.is_loopback() {
        return Err(format!("安全断言失败：拒绝绑定非回环地址 {bind_ip}"));
    }
    let html = match success_html {
        Some(h) if h.len() > MAX_SUCCESS_HTML_LEN => {
            return Err(format!(
                "success-html 长度超出上限 {MAX_SUCCESS_HTML_LEN} 字节"
            ));
        }
        Some(h) => h,
        None => DEFAULT_SUCCESS_HTML.to_string(),
    };

    let listener = TcpListener::bind(SocketAddr::new(bind_ip, 0))
        .await
        .map_err(|e| format!("绑定回环随机端口失败: {e}"))?;
    let local_addr = listener
        .local_addr()
        .map_err(|e| format!("获取本地监听地址失败: {e}"))?;
    if local_addr.ip() != bind_ip || !local_addr.ip().is_loopback() || local_addr.port() == 0 {
        drop(listener);
        return Err(format!("回环地址或随机端口校验失败: {local_addr}"));
    }

    let redirect_uri = match local_addr.ip() {
        IpAddr::V4(v4) => format!("http://{v4}:{}{path}", local_addr.port()),
        IpAddr::V6(v6) => format!("http://[{v6}]:{}{path}", local_addr.port()),
    };

    // 同步发出 opened 审计与警示，确保严格先于后台任务可能产生的任何终态审计事件
    tracing::warn!(
        caller = %caller_plugin,
        bind = %local_addr.ip(),
        port = local_addr.port(),
        path = %path,
        timeout_ms,
        "安全警示：已打开一次性回环回调监听器（收到一次请求或超时后将立即关闭，ADR-021）"
    );
    audit_cb(format!(
        "action=opened caller={caller_plugin} bind={} port={} path={path} timeout_ms={timeout_ms}",
        local_addr.ip(),
        local_addr.port()
    ));

    let cancel = CancellationToken::new();
    let (tx, rx) = watch::channel(None);
    let task_cancel = cancel.clone();
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);

    tokio::spawn(async move {
        let _guard = slot_guard;
        let outcome = tokio::select! {
            biased;
            _ = task_cancel.cancelled() => {
                drop(listener);
                audit_cb(format!(
                    "action=closed caller={caller_plugin} bind={} port={} path={path} reason=released_or_stopped",
                    local_addr.ip(),
                    local_addr.port()
                ));
                CaptureOutcome::Closed("回环捕获会话已被释放或停止".to_string())
            }
            _ = tokio::time::sleep_until(deadline) => {
                drop(listener);
                audit_cb(format!(
                    "action=timeout caller={caller_plugin} bind={} port={} path={path} timeout_ms={timeout_ms}",
                    local_addr.ip(),
                    local_addr.port()
                ));
                CaptureOutcome::Timeout
            }
            accepted = listener.accept() => {
                // 收到首个连接后立即关闭监听套接字，彻底拒绝任何二次连接
                drop(listener);
                match accepted {
                    Ok((stream, peer_addr)) => {
                        handle_single_connection(
                            stream,
                            peer_addr,
                            local_addr,
                            &caller_plugin,
                            &path,
                            &html,
                            deadline,
                            &audit_cb,
                        )
                        .await
                    }
                    Err(e) => {
                        let reason = format!("接受回环连接失败: {e}");
                        audit_cb(format!(
                            "action=rejected caller={caller_plugin} bind={} port={} path={path} reason=accept_error",
                            local_addr.ip(),
                            local_addr.port()
                        ));
                        CaptureOutcome::Rejected(reason)
                    }
                }
            }
        };
        let _ = tx.send(Some(outcome));
    });

    Ok(Arc::new(CaptureSession {
        local_addr,
        redirect_uri,
        cancel,
        waited: AtomicBool::new(false),
        rx,
    }))
}

#[allow(clippy::too_many_arguments)]
async fn handle_single_connection(
    mut stream: TcpStream,
    peer_addr: SocketAddr,
    local_addr: SocketAddr,
    caller_plugin: &str,
    expected_path: &str,
    success_html: &str,
    deadline: Instant,
    audit_cb: &AuditCallback,
) -> CaptureOutcome {
    if !peer_addr.ip().is_loopback() {
        let _ = write_http_response(&mut stream, "403 Forbidden", "Non-loopback peer rejected").await;
        audit_cb(format!(
            "action=rejected caller={caller_plugin} bind={} port={} path={expected_path} reason=non_loopback_peer",
            local_addr.ip(),
            local_addr.port()
        ));
        return CaptureOutcome::Rejected(format!("拒绝来自非回环地址 {} 的连接", peer_addr.ip()));
    }

    let remaining = deadline.saturating_duration_since(Instant::now());
    let read_budget = remaining.min(SINGLE_CONN_READ_TIMEOUT);
    let raw = match tokio::time::timeout(read_budget, read_http_head(&mut stream)).await {
        Ok(Ok(bytes)) => bytes,
        Ok(Err((status, reason))) => {
            let _ = write_http_response(&mut stream, status, &reason).await;
            audit_cb(format!(
                "action=rejected caller={caller_plugin} bind={} port={} path={expected_path} reason=malformed_http",
                local_addr.ip(),
                local_addr.port()
            ));
            return CaptureOutcome::Rejected(reason);
        }
        Err(_) => {
            let _ = write_http_response(&mut stream, "408 Request Timeout", "Request timeout").await;
            audit_cb(format!(
                "action=timeout caller={caller_plugin} bind={} port={} path={expected_path} reason=header_read_timeout",
                local_addr.ip(),
                local_addr.port()
            ));
            return CaptureOutcome::Timeout;
        }
    };

    match parse_and_validate_request(&raw, local_addr, expected_path) {
        Ok(query_pairs) => {
            let _ = write_http_response(&mut stream, "200 OK", success_html).await;
            let keys = query_pairs
                .iter()
                .map(|(k, _)| k.as_str())
                .collect::<Vec<_>>()
                .join(",");
            audit_cb(format!(
                "action=captured caller={caller_plugin} bind={} port={} path={expected_path} query_count={} query_keys={keys}",
                local_addr.ip(),
                local_addr.port(),
                query_pairs.len()
            ));
            CaptureOutcome::Captured(query_pairs)
        }
        Err((status, audit_reason, msg)) => {
            let _ = write_http_response(&mut stream, status, &msg).await;
            audit_cb(format!(
                "action=rejected caller={caller_plugin} bind={} port={} path={expected_path} reason={audit_reason}",
                local_addr.ip(),
                local_addr.port()
            ));
            CaptureOutcome::Rejected(msg)
        }
    }
}

async fn read_http_head(stream: &mut TcpStream) -> std::result::Result<Vec<u8>, (&'static str, String)> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    loop {
        let n = stream
            .read(&mut chunk)
            .await
            .map_err(|e| ("400 Bad Request", format!("读取 HTTP 请求失败: {e}")))?;
        if n == 0 {
            return Err(("400 Bad Request", "客户端在发送完整 HTTP 请求头前关闭连接".to_string()));
        }
        if buf.len() + n > MAX_HTTP_HEADER_BYTES {
            return Err((
                "431 Request Header Fields Too Large",
                format!("HTTP 请求头超出上限 {MAX_HTTP_HEADER_BYTES} 字节"),
            ));
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            buf.truncate(pos + 4);
            return Ok(buf);
        }
    }
}

fn parse_and_validate_request(
    raw: &[u8],
    local_addr: SocketAddr,
    expected_path: &str,
) -> std::result::Result<Vec<(String, String)>, (&'static str, &'static str, String)> {
    let text = std::str::from_utf8(raw).map_err(|_| {
        ("400 Bad Request", "non_utf8_request", "HTTP 请求头不是有效 UTF-8".to_string())
    })?;
    let mut lines = text.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split(' ');
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("");
    if parts.next().is_some() || (version != "HTTP/1.1" && version != "HTTP/1.0") {
        return Err(("400 Bad Request", "invalid_request_line", "非法 HTTP 请求行".to_string()));
    }
    if method != "GET" {
        return Err((
            "405 Method Not Allowed",
            "method_not_allowed",
            format!("回环回调仅允许 GET 请求，收到 `{method}`"),
        ));
    }

    let mut host_header: Option<&str> = None;
    for line in lines {
        if line.is_empty() {
            break;
        }
        let Some((name, val)) = line.split_once(':') else {
            return Err(("400 Bad Request", "malformed_header", "非法 HTTP 请求头格式".to_string()));
        };
        if name.trim().eq_ignore_ascii_case("host") {
            if host_header.is_some() {
                return Err(("400 Bad Request", "duplicate_host", "存在重复的 Host 头".to_string()));
            }
            host_header = Some(val.trim());
        }
    }
    let Some(host_val) = host_header else {
        return Err(("400 Bad Request", "missing_host", "缺少必需的 Host 头".to_string()));
    };
    if !is_expected_loopback_host_header(host_val, local_addr) {
        return Err((
            "403 Forbidden",
            "host_header_mismatch",
            format!("拒绝非法的 Host 头 `{host_val}`（防 DNS Rebinding）"),
        ));
    }

    let (req_path, raw_query) = match target.split_once('?') {
        Some((p, q)) => (p, q),
        None => (target, ""),
    };
    if req_path != expected_path {
        return Err((
            "404 Not Found",
            "path_mismatch",
            format!("回调路径不匹配：期望 `{expected_path}`，收到 `{req_path}`"),
        ));
    }
    parse_query_pairs(raw_query)
        .map_err(|e| ("400 Bad Request", "invalid_query", format!("查询参数解析失败: {e}")))
}

fn is_expected_loopback_host_header(host_val: &str, local_addr: SocketAddr) -> bool {
    let port = local_addr.port();
    match local_addr.ip() {
        IpAddr::V4(v4) => host_val == format!("{v4}:{port}") || host_val == v4.to_string(),
        IpAddr::V6(v6) => host_val == format!("[{v6}]:{port}") || host_val == format!("[{v6}]"),
    }
}

async fn write_http_response(
    stream: &mut TcpStream,
    status: &str,
    body: &str,
) -> std::io::Result<()> {
    let resp = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: text/html; charset=utf-8\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         Pragma: no-cache\r\n\
         Referrer-Policy: no-referrer\r\n\
         X-Content-Type-Options: nosniff\r\n\
         Content-Security-Policy: default-src 'none'; style-src 'unsafe-inline'\r\n\
         Connection: close\r\n\
         \r\n\
         {body}",
        body.len()
    );
    stream.write_all(resp.as_bytes()).await?;
    stream.shutdown().await
}
```

- [ ] **Step 4：运行单元测试与门禁**

Run: `cargo test -p zpf-loopback --lib && cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings`
Expected: PASS（全部 HTTP 安全单测与 bindgen 编译通过，0 警告）。

- [ ] **Step 5：提交**

```bash
git add Cargo.toml Cargo.lock plugins/zpf.loopback
git commit -m "feat(loopback): 建立 zpf.loopback 契约与一次性回环 HTTP 捕获核心"
```

---

### Task 5：`zpf.loopback` 宿主侧插件服务实现与匿名能力对象生命周期

**Files:**
- Create: `plugins/zpf.loopback/src/service.rs`
- Modify: `plugins/zpf.loopback/src/lib.rs`
- Test: `plugins/zpf.loopback/src/service.rs` 内单元测试

**Interfaces:**
- Consumes: Task 3 的 `HostCtx::{authorize_loopback_capture, emit_loopback_audit, register, register_anonymous}` 与 `LoopbackApprovalRequest`；Task 4 的 `bindings::zpf_loopback::redirect`、`http::open_capture`、`http::CaptureSession`
- Produces:
  - `zpf_loopback::MANIFEST_TOML: &str`
  - `zpf_loopback::REDIRECT_CONTRACT_WIT: &str`
  - `zpf_loopback::LoopbackConfig { pub default_bind_host: String, pub max_timeout_ms: u64, pub max_active_captures: usize }`
  - `zpf_loopback::plugin_spec() -> zpf_kernel::error::Result<zpf_kernel::kernel::PluginSpec>`
  - `zpf_loopback::plugin_spec_with_config(cfg: LoopbackConfig) -> zpf_kernel::error::Result<zpf_kernel::kernel::PluginSpec>`

- [ ] **Step 1：在 `plugins/zpf.loopback/src/service.rs` 中先写失败单元测试**

在 `plugins/zpf.loopback/src/lib.rs` 声明 `pub mod service;`，在 `plugins/zpf.loopback/src/service.rs` 先写函数签名桩与完整 `#[cfg(test)] mod tests`：

```rust
#[cfg(test)]
mod tests {
    use std::path::Path;
    use std::sync::Arc;

    use zpf_contract_kernel::DirContractRegistry;
    use zpf_kernel::kernel::Kernel;
    use zpf_kernel::state::PluginState;

    use super::*;

    #[tokio::test]
    async fn plugin_spec_passes_contract_fingerprint_verification() {
        let contracts_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("contracts");
        let contracts = Arc::new(DirContractRegistry::open(&contracts_dir));
        assert!(contracts.invalid().is_empty(), "{:?}", contracts.invalid());

        let kernel = Kernel::builder()
            .contracts(contracts)
            .plugin(plugin_spec().unwrap())
            .build()
            .unwrap();
        kernel.start().await.unwrap();
        assert_eq!(kernel.state("zpf.loopback"), Some(PluginState::Active));
        kernel.shutdown().await;
    }

    #[tokio::test]
    async fn non_loopback_default_bind_host_fails_plugin_init() {
        let bad_spec = plugin_spec_with_config(LoopbackConfig {
            default_bind_host: "0.0.0.0".to_string(),
            ..Default::default()
        })
        .unwrap();
        let kernel = Kernel::builder().plugin(bad_spec).build().unwrap();
        kernel.start().await.unwrap();
        assert_eq!(kernel.state("zpf.loopback"), Some(PluginState::Failed));
        kernel.shutdown().await;
    }
}
```

- [ ] **Step 2：运行测试确认失败**

Run: `cargo test -p zpf-loopback --lib service`
Expected: FAIL（`service` 桩函数尚未实现）。

- [ ] **Step 3：实现 `plugins/zpf.loopback/src/service.rs` 与更新 `plugins/zpf.loopback/src/lib.rs`**

`plugins/zpf.loopback/src/service.rs`：

```rust
//! `zpf.loopback` 宿主侧插件工厂与服务实例实现（ADR-021）。

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use async_trait::async_trait;
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use zpf_codec::serde_support::{from_slice, to_vec};
use zpf_codec::{HandleIndex, WitResult};
use zpf_kernel::error::{ErrorCode, Result, ZpfError};
use zpf_kernel::host::{HostCtx, PluginFactory};
use zpf_kernel::instance::{Call, Codec, Instance, Reply};
use zpf_kernel::kernel::PluginSpec;
use zpf_kernel::loopback::LoopbackApprovalRequest;
use zpf_kernel::manifest::Manifest;
use zpf_kernel::router::RELEASE_METHOD;
use zpf_kernel::security::SecurityMode;
use zpf_kernel::stream::StreamEnd;

use crate::bindings::zpf_loopback::redirect::{self, CaptureRequest, Captured};
use crate::http::{
    open_capture, validate_bind_host, validate_path, validate_timeout_ms, ActiveSlotGuard,
    AuditCallback, CaptureSession, MAX_TIMEOUT_MS,
};

/// 默认同时允许的活跃回环监听上限。
pub const DEFAULT_MAX_ACTIVE_CAPTURES: usize = 8;

/// 官方 `zpf.loopback` 清单原文。
pub const MANIFEST_TOML: &str = include_str!("../zpf.toml");

/// `zpf.loopback` 插件配置。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoopbackConfig {
    /// 未指定 `bind_host` 时的默认回环地址（仅允许 `"127.0.0.1"` 或 `"::1"`）。
    #[serde(default = "default_bind_host")]
    pub default_bind_host: String,
    /// 服务端允许的单次捕获最大超时毫秒数（上限钳制为 `MAX_TIMEOUT_MS`）。
    #[serde(default = "default_max_timeout_ms")]
    pub max_timeout_ms: u64,
    /// 允许同时打开的最大活跃回环会话数。
    #[serde(default = "default_max_active_captures")]
    pub max_active_captures: usize,
}

fn default_bind_host() -> String {
    "127.0.0.1".to_string()
}

fn default_max_timeout_ms() -> u64 {
    MAX_TIMEOUT_MS
}

fn default_max_active_captures() -> usize {
    DEFAULT_MAX_ACTIVE_CAPTURES
}

impl Default for LoopbackConfig {
    fn default() -> Self {
        Self {
            default_bind_host: default_bind_host(),
            max_timeout_ms: default_max_timeout_ms(),
            max_active_captures: default_max_active_captures(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(crate = "::zpf_codec::serde")]
struct OpenArgs {
    #[serde(rename = "req")]
    req: CaptureRequest,
}

#[derive(Debug, Deserialize)]
#[serde(crate = "::zpf_codec::serde")]
struct EmptyArgs {}

/// 构造默认配置的官方 `zpf.loopback` 宿主侧 [`PluginSpec`]。
pub fn plugin_spec() -> Result<PluginSpec> {
    plugin_spec_with_config(LoopbackConfig::default())
}

/// 构造带自定义 [`LoopbackConfig`] 的官方 `zpf.loopback` 宿主侧 [`PluginSpec`]。
pub fn plugin_spec_with_config(cfg: LoopbackConfig) -> Result<PluginSpec> {
    let manifest = Manifest::parse(MANIFEST_TOML, "plugins/zpf.loopback/zpf.toml")
        .map_err(|e| ZpfError::new(ErrorCode::InvalidArgument, e.to_string()))?;
    let cfg_toml = toml::to_string(&cfg)
        .map_err(|e| ZpfError::new(ErrorCode::InvalidArgument, format!("序列化配置失败: {e}")))?;
    Ok(
        PluginSpec::new(manifest, Arc::new(LoopbackFactory))
            .with_config(Bytes::from(cfg_toml)),
    )
}

struct LoopbackFactory;

#[async_trait]
impl PluginFactory for LoopbackFactory {
    async fn create(&self, host: HostCtx) -> Result<Arc<dyn Instance>> {
        Ok(Arc::new(LoopbackInstance {
            host,
            runtime_cfg: Mutex::new(RuntimeConfig {
                default_bind_ip: IpAddr::V4(std::net::Ipv4Addr::LOCALHOST),
                max_timeout_ms: MAX_TIMEOUT_MS,
                max_active_captures: DEFAULT_MAX_ACTIVE_CAPTURES,
            }),
            next_token: AtomicU64::new(1),
            active_count: Arc::new(AtomicUsize::new(0)),
            sessions: Mutex::new(HashMap::new()),
        }))
    }
}

#[derive(Clone, Copy)]
struct RuntimeConfig {
    default_bind_ip: IpAddr,
    max_timeout_ms: u64,
    max_active_captures: usize,
}

struct LoopbackInstance {
    host: HostCtx,
    runtime_cfg: Mutex<RuntimeConfig>,
    next_token: AtomicU64,
    active_count: Arc<AtomicUsize>,
    sessions: Mutex<HashMap<u64, Arc<CaptureSession>>>,
}

impl LoopbackInstance {
    fn emit_audit(&self, detail: String) {
        if let Err(e) = self.host.emit_loopback_audit(detail) {
            tracing::warn!("写入回环审计事件失败: {e}");
        }
    }

    fn runtime_config(&self) -> RuntimeConfig {
        *self
            .runtime_cfg
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn encode_cbor<T: zpf_codec::serde::Serialize>(val: &T) -> Result<Bytes> {
        to_vec(val).map(Bytes::from).map_err(|e| {
            ZpfError::new(ErrorCode::Internal, format!("编码 CBOR 应答失败: {e}"))
        })
    }

    fn decode_empty(payload: &[u8]) -> Result<()> {
        if payload.is_empty() {
            return Ok(());
        }
        let _: EmptyArgs = from_slice(payload).map_err(|e| {
            ZpfError::new(ErrorCode::InvalidArgument, format!("参数解码失败: {e}"))
        })?;
        Ok(())
    }

    async fn handle_open(&self, call: Call) -> Result<Reply> {
        let caller_id = call.meta.caller.clone().ok_or_else(|| {
            ZpfError::new(
                ErrorCode::PermissionDenied,
                "调用 zpf.loopback/redirect.open 缺少不可伪造调用方身份",
            )
        })?;
        let caller_plugin = caller_id.name.clone();
        let args: OpenArgs = from_slice(&call.payload).map_err(|e| {
            ZpfError::new(
                ErrorCode::InvalidArgument,
                format!("解码 open 参数失败: {e}"),
            )
        })?;

        let cfg = self.runtime_config();
        let bind_ip = match args.req.bind_host.as_deref() {
            None => cfg.default_bind_ip,
            Some(raw) => match validate_bind_host(Some(raw)) {
                Ok(ip) => ip,
                Err(msg) => {
                    self.emit_audit(format!(
                        "action=rejected caller={caller_plugin} bind={raw} path={} reason=non_loopback_bind_host",
                        args.req.path
                    ));
                    return Ok(Reply {
                        payload: Self::encode_cbor(&WitResult::<HandleIndex, String>::Err(msg))?,
                        codec: Codec::Cbor,
                        handles: Vec::new(),
                    });
                }
            },
        };
        let path = match validate_path(&args.req.path) {
            Ok(p) => p.to_string(),
            Err(msg) => {
                self.emit_audit(format!(
                    "action=rejected caller={caller_plugin} bind={bind_ip} reason=invalid_path"
                ));
                return Ok(Reply {
                    payload: Self::encode_cbor(&WitResult::<HandleIndex, String>::Err(msg))?,
                    codec: Codec::Cbor,
                    handles: Vec::new(),
                });
            }
        };
        let timeout_ms = match validate_timeout_ms(args.req.timeout_ms, cfg.max_timeout_ms) {
            Ok(ms) => ms,
            Err(msg) => {
                self.emit_audit(format!(
                    "action=rejected caller={caller_plugin} bind={bind_ip} path={path} reason=invalid_timeout"
                ));
                return Ok(Reply {
                    payload: Self::encode_cbor(&WitResult::<HandleIndex, String>::Err(msg))?,
                    codec: Codec::Cbor,
                    handles: Vec::new(),
                });
            }
        };

        let approval_req = LoopbackApprovalRequest {
            caller_plugin: caller_plugin.clone(),
            caller_id,
            origin: call.meta.origin,
            bind_host: bind_ip.to_string(),
            path: path.clone(),
            timeout_ms,
            security_mode: SecurityMode::Permissive, // 由内核控制器覆写为真实模式
        };
        self.host.authorize_loopback_capture(&approval_req).await?;

        let Some(slot_guard) =
            ActiveSlotGuard::try_acquire(&self.active_count, cfg.max_active_captures)
        else {
            let msg = format!(
                "同时活跃的一次性回环捕获数量已达上限 {}",
                cfg.max_active_captures
            );
            self.emit_audit(format!(
                "action=rejected caller={caller_plugin} bind={bind_ip} path={path} reason=max_active_reached"
            ));
            return Ok(Reply {
                payload: Self::encode_cbor(&WitResult::<HandleIndex, String>::Err(msg))?,
                codec: Codec::Cbor,
                handles: Vec::new(),
            });
        };

        let host_for_audit = self.host.clone();
        let audit_cb: AuditCallback = Arc::new(move |detail| {
            let _ = host_for_audit.emit_loopback_audit(detail);
        });

        let session = match open_capture(
            caller_plugin.clone(),
            bind_ip,
            path.clone(),
            timeout_ms,
            args.req.success_html,
            slot_guard,
            audit_cb,
        )
        .await
        {
            Ok(s) => s,
            Err(msg) => {
                self.emit_audit(format!(
                    "action=rejected caller={caller_plugin} bind={bind_ip} path={path} reason=bind_failed"
                ));
                return Ok(Reply {
                    payload: Self::encode_cbor(&WitResult::<HandleIndex, String>::Err(msg))?,
                    codec: Codec::Cbor,
                    handles: Vec::new(),
                });
            }
        };

        let token = self.next_token.fetch_add(1, Ordering::Relaxed);
        let handle_ref = match self.host.register_anonymous(token) {
            Ok(h) => h,
            Err(e) => {
                session.cancel();
                return Err(e);
            }
        };

        self.sessions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(token, session);

        let payload = Self::encode_cbor(&WitResult::<HandleIndex, String>::Ok(HandleIndex(0)))?;
        Ok(Reply {
            payload,
            codec: Codec::Cbor,
            handles: vec![handle_ref.0],
        })
    }
}

#[async_trait]
impl Instance for LoopbackInstance {
    async fn init(&self, config: Bytes) -> Result<()> {
        let cfg: LoopbackConfig = if config.is_empty() {
            LoopbackConfig::default()
        } else {
            let text = std::str::from_utf8(&config).map_err(|e| {
                ZpfError::new(ErrorCode::InvalidArgument, format!("配置非 UTF-8: {e}"))
            })?;
            toml::from_str(text).map_err(|e| {
                ZpfError::new(
                    ErrorCode::InvalidArgument,
                    format!("zpf.loopback 配置解析失败: {e}"),
                )
            })?
        };
        let default_bind_ip = validate_bind_host(Some(&cfg.default_bind_host))
            .map_err(|m| ZpfError::new(ErrorCode::InvalidArgument, m))?;
        if cfg.max_timeout_ms == 0 || cfg.max_timeout_ms > MAX_TIMEOUT_MS {
            return Err(ZpfError::new(
                ErrorCode::InvalidArgument,
                format!("max_timeout_ms 必须在 1..={MAX_TIMEOUT_MS} 之间"),
            ));
        }
        if cfg.max_active_captures == 0 {
            return Err(ZpfError::new(
                ErrorCode::InvalidArgument,
                "max_active_captures 必须大于 0",
            ));
        }
        *self
            .runtime_cfg
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = RuntimeConfig {
            default_bind_ip,
            max_timeout_ms: cfg.max_timeout_ms,
            max_active_captures: cfg.max_active_captures,
        };

        self.host
            .register(redirect::INTERFACE, &redirect::register_attributes())?;
        Ok(())
    }

    async fn start(&self) -> Result<()> {
        Ok(())
    }

    async fn stop(&self) -> Result<()> {
        let active: Vec<Arc<CaptureSession>> = self
            .sessions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .drain()
            .map(|(_, s)| s)
            .collect();
        for session in active {
            session.cancel();
        }
        Ok(())
    }

    async fn invoke(&self, call: Call) -> Result<Reply> {
        if call.object_id == 0 {
            return match call.method.as_str() {
                "open" => self.handle_open(call).await,
                other => Err(ZpfError::new(
                    ErrorCode::InvalidArgument,
                    format!("zpf.loopback/redirect 不存在方法 `{other}`"),
                )),
            };
        }

        if call.method == RELEASE_METHOD {
            let removed = self
                .sessions
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&call.object_id);
            if let Some(session) = removed {
                session.cancel();
            }
            return Ok(Reply {
                payload: Self::encode_cbor(&())?,
                codec: Codec::Cbor,
                handles: Vec::new(),
            });
        }

        let session = self
            .sessions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&call.object_id)
            .cloned()
            .ok_or_else(|| {
                ZpfError::new(ErrorCode::InvalidArgument, "回环捕获对象不存在或已释放")
            })?;

        match call.method.as_str() {
            "capture.redirect-uri" => {
                Self::decode_empty(&call.payload)?;
                Ok(Reply {
                    payload: Self::encode_cbor(&session.redirect_uri())?,
                    codec: Codec::Cbor,
                    handles: Vec::new(),
                })
            }
            "capture.wait" => {
                Self::decode_empty(&call.payload)?;
                let res = match session.wait_once().await {
                    Ok(query) => WitResult::Ok(Captured { query }),
                    Err(msg) => WitResult::Err(msg),
                };
                Ok(Reply {
                    payload: Self::encode_cbor(&res)?,
                    codec: Codec::Cbor,
                    handles: Vec::new(),
                })
            }
            other => Err(ZpfError::new(
                ErrorCode::InvalidArgument,
                format!("capture 资源不存在方法 `{other}`"),
            )),
        }
    }

    async fn open_stream(&self, _call: Call, _end: StreamEnd) -> Result<()> {
        Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            "zpf.loopback/redirect 不提供流方法",
        ))
    }
}
```

更新 `plugins/zpf.loopback/src/lib.rs`：

```rust
//! `zpf.loopback`：官方宿主侧一次性回环回调捕获插件（ADR-021）。

pub mod bindings {
    include!(concat!(env!("OUT_DIR"), "/bindings.rs"));
}

pub mod http;
pub mod service;

/// `zpf:loopback@1.0.0` 官方 WIT 契约原文。
pub const REDIRECT_CONTRACT_WIT: &str = include_str!("../contracts/redirect.wit");

pub use service::{plugin_spec, plugin_spec_with_config, LoopbackConfig, MANIFEST_TOML};
```

- [ ] **Step 4：运行单元测试与门禁**

Run: `cargo test -p zpf-loopback --lib && cargo fmt --all --check && cargo clippy --workspace --all-targets -- -D warnings`
Expected: PASS（含指纹一致性与非回环配置拒绝测试全部通过）。

- [ ] **Step 5：提交**

```bash
git add plugins/zpf.loopback/src/service.rs plugins/zpf.loopback/src/lib.rs
git commit -m "feat(loopback): 实现宿主侧 zpf.loopback 服务与匿名能力对象生命周期"
```

---

### Task 6：端到端安全测试矩阵与状态文档收口

**Files:**
- Create: `plugins/zpf.loopback/tests/security_matrix.rs`
- Modify: `docs/开发状态与待办清单.md`
- Test: `plugins/zpf.loopback/tests/security_matrix.rs`

**Interfaces:**
- Consumes: `zpf_loopback::{plugin_spec, plugin_spec_with_config, LoopbackConfig, bindings::zpf_loopback::redirect::{Capture, CaptureRequest, Captured, RedirectClient}}`、`zpf_kernel::{Kernel, EmbeddedKernel, boot::{Boot, BootError}, grants::KernelPermissions, loopback::{FnLoopbackApprover, LoopbackApproval, LoopbackApprover}, security::SecurityPolicy}`
- Produces: 覆盖 ADR-021 全部安全红线与端到端行为的回归测试套件

- [ ] **Step 1：编写完整端到端安全测试套件 `plugins/zpf.loopback/tests/security_matrix.rs`**

使用中性名称 `demo.oauth`、`demo.unpriv`、`demo.mgr` 静态插件（通过真实 `zpf-sdk` `RedirectClient`、`Capture` 句柄与 C ABI 跨边界通信，无任何跨测试全局状态）：

```rust
//! ADR-021 / `zpf.loopback` 端到端安全测试矩阵。
//!
//! 覆盖：
//! 1. 无权限拒绝（ACL 拦截 + `lifecycle.update-grants` 禁止运行期放开 `loopback.capture`）；
//! 2. 非回环拒绝（请求 `bind_host` 非回环、配置 `default_bind_host` 非回环、DNS Rebinding `Host` 头）；
//! 3. IPv4 (`127.0.0.1`) 与 IPv6 (`::1`) 随机端口一次性捕获、二次 TCP 连接拒绝与重复 `wait` 拒绝；
//! 4. 超时自动关闭（等待中超时 + 未调用 `wait()` 后台自动超时防端口泄漏）；
//! 5. 句柄 Drop 触发 `$release` 提前关闭端口；
//! 6. `permissive` 每次使用触发宿主审批回调、拒绝、未注册回调 fail-closed；
//! 7. `strict` 策略显式允许、Policy Ceiling 不可降级、生产模式 `zpf.app.toml` 校验拒绝；
//! 8. 审计事件产生（含 `lifecycle.audit` 流）与敏感查询参数值脱敏。

use std::collections::HashMap;
use std::io::ErrorKind;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use zpf_codec::serde_support::{from_slice, to_vec};
use zpf_codec::WitResult;
use zpf_kernel::boot::{Boot, BootError};
use zpf_kernel::embedded::EmbeddedKernel;
use zpf_kernel::error::ErrorCode;
use zpf_kernel::grants::KernelPermissions;
use zpf_kernel::ids::InterfaceReq;
use zpf_kernel::instance::Codec;
use zpf_kernel::kernel::{AuditEvent, Kernel, PluginSpec};
use zpf_kernel::loopback::{FnLoopbackApprover, LoopbackApproval, LoopbackApprover};
use zpf_kernel::router::{BindMode, InvokeOpts};
use zpf_kernel::security::SecurityPolicy;
use zpf_kernel::state::PluginState;
use zpf_kernel::stream::Frame;
use zpf_loopback::bindings::zpf_loopback::redirect::{
    Capture, CaptureRequest, Captured, RedirectClient,
};
use zpf_loopback::{plugin_spec, plugin_spec_with_config, LoopbackConfig};

const PUB_OFFICIAL: &str = "ed25519:7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3k";

#[derive(Debug, Serialize, Deserialize)]
struct OpenCmd {
    path: String,
    timeout_ms: u64,
    success_html: Option<String>,
    bind_host: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
struct OpenReply {
    slot_id: u64,
    redirect_uri: String,
}

#[derive(Debug, Serialize, Deserialize)]
struct SlotCmd {
    slot_id: u64,
}

/// 通用 OAuth 测试消费插件（纯 `zpf-sdk`，自身无任何 `net` 或监听权限）。
mod demo_oauth_plugin {
    use super::*;
    use zpf_sdk::prelude::*;

    pub struct DemoOauth {
        ctx: HostContext,
        next_slot: AtomicU64,
        captures: Mutex<HashMap<u64, Arc<Capture>>>,
    }

    #[zpf_sdk::async_trait]
    impl Plugin for DemoOauth {
        async fn init(ctx: &HostContext) -> Result<Self> {
            let name = ctx.plugin_id().split('@').next().unwrap_or("demo.oauth");
            ctx.register(&format!("{name}/ctrl@1.0.0"), &[])?;
            Ok(Self {
                ctx: ctx.clone(),
                next_slot: AtomicU64::new(1),
                captures: Mutex::new(HashMap::new()),
            })
        }

        async fn invoke(&self, call: Call) -> Result<Reply> {
            match call.method.as_str() {
                "open" => {
                    let cmd: OpenCmd = from_slice(&call.payload)
                        .map_err(|e| Error::invalid_argument(e.to_string()))?;
                    let client = RedirectClient::lookup(&self.ctx, None)?;
                    let res = client
                        .open(
                            CaptureRequest {
                                path: cmd.path,
                                timeout_ms: cmd.timeout_ms,
                                success_html: cmd.success_html,
                                bind_host: cmd.bind_host,
                            },
                            InvokeOpts::default(),
                        )
                        .await?;
                    let out: WitResult<OpenReply, String> = match res {
                        WitResult::Ok(cap) => {
                            let uri = cap.redirect_uri(InvokeOpts::default()).await?;
                            let slot_id = self.next_slot.fetch_add(1, Ordering::Relaxed);
                            self.captures.lock().unwrap().insert(slot_id, Arc::new(cap));
                            WitResult::Ok(OpenReply {
                                slot_id,
                                redirect_uri: uri,
                            })
                        }
                        WitResult::Err(msg) => WitResult::Err(msg),
                    };
                    let bytes = to_vec(&out).map_err(|e| Error::internal(e.to_string()))?;
                    Ok(Reply::new(Bytes::from(bytes), Codec::Cbor))
                }
                "wait" => {
                    let cmd: SlotCmd = from_slice(&call.payload)
                        .map_err(|e| Error::invalid_argument(e.to_string()))?;
                    let cap = self
                        .captures
                        .lock()
                        .unwrap()
                        .get(&cmd.slot_id)
                        .cloned()
                        .ok_or_else(|| Error::not_found("capture slot 不存在"))?;
                    let res: WitResult<Captured, String> =
                        cap.wait(InvokeOpts::default()).await?;
                    let bytes = to_vec(&res).map_err(|e| Error::internal(e.to_string()))?;
                    Ok(Reply::new(Bytes::from(bytes), Codec::Cbor))
                }
                "drop-capture" => {
                    let cmd: SlotCmd = from_slice(&call.payload)
                        .map_err(|e| Error::invalid_argument(e.to_string()))?;
                    let removed = self.captures.lock().unwrap().remove(&cmd.slot_id);
                    drop(removed);
                    Ok(Reply::new(Bytes::new(), Codec::Raw))
                }
                "try-grant-loopback" => {
                    let lc = self.ctx.lookup_one(
                        "zpf.kernel/lifecycle@^1",
                        "",
                        BindMode::Rebindable,
                    )?;
                    #[derive(Serialize)]
                    struct UpdateGrantsArgs {
                        grants: zpf_codec::serde_support::serde_bytes::ByteBuf,
                        plugin: String,
                    }
                    let grants_toml = b"loopback = [\"capture\"]\n".to_vec();
                    let payload = to_vec(&UpdateGrantsArgs {
                        grants: zpf_codec::serde_support::serde_bytes::ByteBuf::from(grants_toml),
                        plugin: "demo.unpriv".to_string(),
                    })
                    .map_err(|e| Error::internal(e.to_string()))?;
                    let rep = self
                        .ctx
                        .invoke(
                            lc,
                            "update-grants",
                            Bytes::from(payload),
                            Codec::Cbor,
                            InvokeOpts::default(),
                        )
                        .await?;
                    let _ = self.ctx.release(lc);
                    Ok(rep)
                }
                other => Err(Error::invalid_argument(format!("未知方法 `{other}`"))),
            }
        }
    }

    pub static OAUTH_PLUGIN: StaticPlugin = static_plugin::<DemoOauth>(
        r#"
schema = 1

[plugin]
name = "demo.oauth"
version = "1.0.0"
publisher = "ed25519:7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3k"

[runtime]
loader = "native"

[contracts]
"zpf.loopback" = "^1.0"

[[requires]]
interface = "zpf.loopback/redirect@^1"

[[provides]]
interface = "demo.oauth/ctrl@1.0.0"

[permissions]
loopback = ["capture"]
"#,
    );

    pub static UNPRIV_PLUGIN: StaticPlugin = static_plugin::<DemoOauth>(
        r#"
schema = 1

[plugin]
name = "demo.unpriv"
version = "1.0.0"
publisher = "ed25519:7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3k"

[runtime]
loader = "native"

[contracts]
"zpf.loopback" = "^1.0"

[[requires]]
interface = "zpf.loopback/redirect@^1"

[[provides]]
interface = "demo.unpriv/ctrl@1.0.0"
"#,
    );

    pub static MGR_PLUGIN: StaticPlugin = static_plugin::<DemoOauth>(
        r#"
schema = 1

[plugin]
name = "demo.mgr"
version = "1.0.0"
publisher = "ed25519:7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3k"

[runtime]
loader = "native"

[[provides]]
interface = "demo.mgr/ctrl@1.0.0"

[permissions]
kernel = ["manage"]
"#,
    );
}

fn allow_all_approver() -> Arc<dyn LoopbackApprover> {
    Arc::new(FnLoopbackApprover::new(|_| async {
        LoopbackApproval::Allow
    }))
}

fn parse_addr_from_uri(uri: &str) -> SocketAddr {
    let rest = uri.strip_prefix("http://").expect("必须是 http:// URI");
    let authority = rest.split('/').next().unwrap();
    authority.parse::<SocketAddr>().expect("合法回环 SocketAddr")
}

async fn send_http(addr: SocketAddr, req: &str) -> std::io::Result<String> {
    let mut s = TcpStream::connect(addr).await?;
    s.write_all(req.as_bytes()).await?;
    let mut buf = Vec::new();
    s.read_to_end(&mut buf).await?;
    Ok(String::from_utf8_lossy(&buf).into_owned())
}

async fn call_open(
    kernel: &Kernel,
    ctrl_iface: &str,
    cmd: OpenCmd,
) -> zpf_kernel::error::Result<WitResult<OpenReply, String>> {
    let host = kernel.host_context();
    let r = host.lookup_one(ctrl_iface, None, BindMode::Rebindable)?;
    let rep = host
        .invoke(
            r,
            "open",
            Bytes::from(to_vec(&cmd).unwrap()),
            Codec::Cbor,
            InvokeOpts::default(),
        )
        .await;
    let _ = host.release(r);
    rep.map(|ok| from_slice(&ok.payload).unwrap())
}

async fn call_wait(
    kernel: &Kernel,
    ctrl_iface: &str,
    slot_id: u64,
) -> WitResult<Captured, String> {
    let host = kernel.host_context();
    let r = host.lookup_one(ctrl_iface, None, BindMode::Rebindable).unwrap();
    let rep = host
        .invoke(
            r,
            "wait",
            Bytes::from(to_vec(&SlotCmd { slot_id }).unwrap()),
            Codec::Cbor,
            InvokeOpts {
                no_deadline: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
    let _ = host.release(r);
    from_slice(&rep.payload).unwrap()
}

async fn call_drop(kernel: &Kernel, ctrl_iface: &str, slot_id: u64) {
    let host = kernel.host_context();
    let r = host.lookup_one(ctrl_iface, None, BindMode::Rebindable).unwrap();
    let _ = host
        .invoke(
            r,
            "drop-capture",
            Bytes::from(to_vec(&SlotCmd { slot_id }).unwrap()),
            Codec::Cbor,
            InvokeOpts::default(),
        )
        .await
        .unwrap();
    let _ = host.release(r);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn unprivileged_plugins_are_denied_and_update_grants_cannot_grant_loopback() {
    let kernel = Kernel::builder()
        .with_security_policy(SecurityPolicy::permissive_default())
        .with_loopback_approver(allow_all_approver())
        .with_host_requires(vec![
            (
                PUB_OFFICIAL.to_string(),
                InterfaceReq::parse("demo.unpriv/ctrl@^1").unwrap(),
            ),
            (
                PUB_OFFICIAL.to_string(),
                InterfaceReq::parse("demo.oauth/ctrl@^1").unwrap(),
            ),
            (
                PUB_OFFICIAL.to_string(),
                InterfaceReq::parse("demo.mgr/ctrl@^1").unwrap(),
            ),
        ])
        .plugin(plugin_spec().unwrap())
        // demo.unpriv：既未声明也未授予
        .plugin(PluginSpec::static_native(&demo_oauth_plugin::UNPRIV_PLUGIN).unwrap())
        // demo.oauth：仅声明未授予（默认 KernelPermissions::default() -> loopback_capture = false）
        .plugin(PluginSpec::static_native(&demo_oauth_plugin::OAUTH_PLUGIN).unwrap())
        .plugin(
            PluginSpec::static_native(&demo_oauth_plugin::MGR_PLUGIN)
                .unwrap()
                .with_kernel_permissions(KernelPermissions {
                    kernel_manage: true,
                    ..Default::default()
                }),
        )
        .build()
        .unwrap();

    let mut audit_rx = kernel.subscribe_audit();
    kernel.start().await.unwrap();

    for ctrl in ["demo.unpriv/ctrl@^1", "demo.oauth/ctrl@^1"] {
        let err = call_open(
            &kernel,
            ctrl,
            OpenCmd {
                path: "/cb".into(),
                timeout_ms: 5_000,
                success_html: None,
                bind_host: None,
            },
        )
        .await
        .expect_err("未获授 loopback.capture 的插件必须被内核 ACL 拒绝");
        assert_eq!(err.code, ErrorCode::PermissionDenied, "{ctrl}");
    }

    // lifecycle.update-grants 禁止在运行期动态授予 loopback.capture
    let host = kernel.host_context();
    let mgr = host
        .lookup_one("demo.mgr/ctrl@^1", None, BindMode::Rebindable)
        .unwrap();
    let rep = host
        .invoke(
            mgr,
            "try-grant-loopback",
            Bytes::new(),
            Codec::Cbor,
            InvokeOpts::default(),
        )
        .await
        .unwrap();
    let decoded: ciborium::Value = ciborium::de::from_reader(rep.payload.as_ref()).unwrap();
    let debug_str = format!("{decoded:?}");
    assert!(
        debug_str.contains("err") && debug_str.contains("loopback"),
        "update-grants 必须拒绝动态授予 loopback.capture: {debug_str}"
    );
    host.release(mgr).unwrap();

    let mut acl_denied_count = 0usize;
    while let Ok(ev) = audit_rx.try_recv() {
        if matches!(ev, AuditEvent::AclDenied(_)) {
            acl_denied_count += 1;
        }
    }
    assert!(acl_denied_count >= 2, "ACL 拒绝必须产生 AclDenied 审计事件");
    kernel.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn non_loopback_bind_hosts_and_dns_rebinding_are_rejected_and_audited() {
    let kernel = Kernel::builder()
        .with_security_policy(SecurityPolicy::permissive_default())
        .with_loopback_approver(allow_all_approver())
        .with_host_requires(vec![(
            PUB_OFFICIAL.to_string(),
            InterfaceReq::parse("demo.oauth/ctrl@^1").unwrap(),
        )])
        .plugin(plugin_spec().unwrap())
        .plugin(
            PluginSpec::static_native(&demo_oauth_plugin::OAUTH_PLUGIN)
                .unwrap()
                .with_kernel_permissions(KernelPermissions {
                    loopback_capture: true,
                    ..Default::default()
                }),
        )
        .build()
        .unwrap();

    let mut audit_rx = kernel.subscribe_audit();
    kernel.start().await.unwrap();

    for bad_host in [
        "0.0.0.0",
        "::",
        "192.168.1.10",
        "8.8.8.8",
        "localhost",
        "127.0.0.1:8080",
        "127.0.0.2",
    ] {
        let res = call_open(
            &kernel,
            "demo.oauth/ctrl@^1",
            OpenCmd {
                path: "/cb".into(),
                timeout_ms: 5_000,
                success_html: None,
                bind_host: Some(bad_host.into()),
            },
        )
        .await
        .unwrap();
        assert!(
            matches!(res, WitResult::Err(_)),
            "非回环/非法 bind_host `{bad_host}` 必须被拒绝"
        );
    }

    // DNS Rebinding Host 头拒绝
    let WitResult::Ok(opened) = call_open(
        &kernel,
        "demo.oauth/ctrl@^1",
        OpenCmd {
            path: "/cb".into(),
            timeout_ms: 5_000,
            success_html: None,
            bind_host: None,
        },
    )
    .await
    .unwrap() else {
        panic!("合法回环 open 应成功");
    };
    let addr = parse_addr_from_uri(&opened.redirect_uri);
    let resp = send_http(
        addr,
        &format!(
            "GET /cb?code=leak HTTP/1.1\r\nHost: evil.attacker.example:{}\r\n\r\n",
            addr.port()
        ),
    )
    .await
    .unwrap();
    assert!(resp.starts_with("HTTP/1.1 403 Forbidden\r\n"), "{resp}");
    let wait_res = call_wait(&kernel, "demo.oauth/ctrl@^1", opened.slot_id).await;
    assert!(matches!(wait_res, WitResult::Err(msg) if msg.contains("DNS Rebinding")));
    assert_eq!(
        TcpStream::connect(addr).await.unwrap_err().kind(),
        ErrorKind::ConnectionRefused
    );

    let mut non_loopback_audits = 0usize;
    let mut host_mismatch_audit = false;
    while let Ok(ev) = audit_rx.try_recv() {
        if let AuditEvent::LoopbackCapture(msg) = ev {
            if msg.contains("non_loopback_bind_host") {
                non_loopback_audits += 1;
            }
            if msg.contains("host_header_mismatch") {
                host_mismatch_audit = true;
            }
        }
    }
    assert_eq!(non_loopback_audits, 7);
    assert!(host_mismatch_audit);

    // 非回环默认配置直接令插件 init 失败
    let bad_kernel = Kernel::builder()
        .plugin(
            plugin_spec_with_config(LoopbackConfig {
                default_bind_host: "0.0.0.0".into(),
                ..Default::default()
            })
            .unwrap(),
        )
        .build()
        .unwrap();
    bad_kernel.start().await.unwrap();
    assert_eq!(bad_kernel.state("zpf.loopback"), Some(PluginState::Failed));
    bad_kernel.shutdown().await;
    kernel.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn single_shot_ipv4_and_ipv6_capture_rejects_second_request_and_redacts_audit() {
    let kernel = Kernel::builder()
        .with_security_policy(SecurityPolicy::permissive_default())
        .with_loopback_approver(allow_all_approver())
        .with_host_requires(vec![(
            PUB_OFFICIAL.to_string(),
            InterfaceReq::parse("demo.oauth/ctrl@^1").unwrap(),
        )])
        .plugin(plugin_spec().unwrap())
        .plugin(
            PluginSpec::static_native(&demo_oauth_plugin::OAUTH_PLUGIN)
                .unwrap()
                .with_kernel_permissions(KernelPermissions {
                    loopback_capture: true,
                    ..Default::default()
                }),
        )
        .build()
        .unwrap();

    let mut audit_rx = kernel.subscribe_audit();
    kernel.start().await.unwrap();

    // 同时订阅 zpf.kernel/lifecycle.audit 流验证线上 CBOR 编码
    let host = kernel.host_context();
    let lc = host
        .lookup_one("zpf.kernel/lifecycle@^1", None, BindMode::Rebindable)
        .unwrap();
    let mut audit_stream = host
        .open_stream(
            lc,
            "audit",
            Bytes::new(),
            Codec::Cbor,
            InvokeOpts {
                no_deadline: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();

    // 1. IPv4 (127.0.0.1) 一次性捕获
    let WitResult::Ok(opened) = call_open(
        &kernel,
        "demo.oauth/ctrl@^1",
        OpenCmd {
            path: "/oauth/callback".into(),
            timeout_ms: 10_000,
            success_html: Some("<h1>Done</h1>".into()),
            bind_host: None,
        },
    )
    .await
    .unwrap() else {
        panic!("open 应成功");
    };
    let addr = parse_addr_from_uri(&opened.redirect_uri);
    assert!(addr.ip().is_loopback() && addr.port() != 0);

    let resp = send_http(
        addr,
        &format!(
            "GET /oauth/callback?code=SUPER_SECRET_OAUTH_CODE&state=s%201+ok HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
            addr.port()
        ),
    )
    .await
    .unwrap();
    assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"));
    assert!(resp.contains("Cache-Control: no-store"));
    assert!(resp.contains("Referrer-Policy: no-referrer"));
    assert!(resp.ends_with("<h1>Done</h1>"));

    let WitResult::Ok(captured) = call_wait(&kernel, "demo.oauth/ctrl@^1", opened.slot_id).await
    else {
        panic!("wait 应返回 Captured");
    };
    assert_eq!(
        captured.query,
        vec![
            ("code".to_string(), "SUPER_SECRET_OAUTH_CODE".to_string()),
            ("state".to_string(), "s 1 ok".to_string()),
        ]
    );

    // 二次 TCP 连接与重复 wait 均被拒绝
    assert_eq!(
        TcpStream::connect(addr).await.unwrap_err().kind(),
        ErrorKind::ConnectionRefused
    );
    assert!(matches!(
        call_wait(&kernel, "demo.oauth/ctrl@^1", opened.slot_id).await,
        WitResult::Err(_)
    ));

    // 校验内核审计广播与 lifecycle.audit 流（含脱敏断言）
    let mut events = Vec::new();
    while let Ok(ev) = audit_rx.try_recv() {
        if let AuditEvent::LoopbackCapture(msg) = ev {
            events.push(msg);
        }
    }
    assert!(events.iter().any(|m| m.contains("action=approved")), "{events:?}");
    assert!(events.iter().any(|m| m.contains("action=opened")), "{events:?}");
    assert!(
        events
            .iter()
            .any(|m| m.contains("action=captured") && m.contains("query_keys=code,state")),
        "{events:?}"
    );
    assert!(
        events.iter().all(|m| !m.contains("SUPER_SECRET_OAUTH_CODE")),
        "审计事件严禁包含敏感参数值: {events:?}"
    );

    let mut saw_stream_loopback = false;
    while let Ok(Some(Frame::Data(bytes))) =
        tokio::time::timeout(Duration::from_millis(200), audit_stream.rx.recv()).await
    {
        let text = format!(
            "{:?}",
            ciborium::de::from_reader::<ciborium::Value, _>(bytes.as_ref()).unwrap()
        );
        if text.contains("loopback-capture") {
            assert!(!text.contains("SUPER_SECRET_OAUTH_CODE"));
            saw_stream_loopback = true;
        }
    }
    assert!(saw_stream_loopback, "lifecycle.audit 流必须输出 loopback-capture 事件");
    drop(audit_stream);
    host.release(lc).unwrap();

    // 2. IPv6 (::1) 一次性捕获（若当前环境支持 IPv6 回环）
    if TcpListener::bind("[::1]:0").await.is_ok() {
        let WitResult::Ok(v6) = call_open(
            &kernel,
            "demo.oauth/ctrl@^1",
            OpenCmd {
                path: "/v6".into(),
                timeout_ms: 10_000,
                success_html: None,
                bind_host: Some("::1".into()),
            },
        )
        .await
        .unwrap() else {
            panic!("IPv6 ::1 open 应成功");
        };
        assert!(v6.redirect_uri.starts_with("http://[::1]:"));
        let v6_addr = parse_addr_from_uri(&v6.redirect_uri);
        let resp = send_http(
            v6_addr,
            &format!(
                "GET /v6?code=v6ok HTTP/1.1\r\nHost: [::1]:{}\r\n\r\n",
                v6_addr.port()
            ),
        )
        .await
        .unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"));
        let WitResult::Ok(cap) = call_wait(&kernel, "demo.oauth/ctrl@^1", v6.slot_id).await else {
            panic!("IPv6 wait 应成功");
        };
        assert_eq!(cap.query, vec![("code".to_string(), "v6ok".to_string())]);
        assert_eq!(
            TcpStream::connect(v6_addr).await.unwrap_err().kind(),
            ErrorKind::ConnectionRefused
        );
    }

    kernel.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn timeout_and_handle_drop_close_listener_without_leaks() {
    let kernel = Kernel::builder()
        .with_security_policy(SecurityPolicy::permissive_default())
        .with_loopback_approver(allow_all_approver())
        .with_host_requires(vec![(
            PUB_OFFICIAL.to_string(),
            InterfaceReq::parse("demo.oauth/ctrl@^1").unwrap(),
        )])
        .plugin(plugin_spec().unwrap())
        .plugin(
            PluginSpec::static_native(&demo_oauth_plugin::OAUTH_PLUGIN)
                .unwrap()
                .with_kernel_permissions(KernelPermissions {
                    loopback_capture: true,
                    ..Default::default()
                }),
        )
        .build()
        .unwrap();

    let mut audit_rx = kernel.subscribe_audit();
    kernel.start().await.unwrap();

    // 1. 等待中超时关闭
    let WitResult::Ok(s1) = call_open(
        &kernel,
        "demo.oauth/ctrl@^1",
        OpenCmd {
            path: "/t1".into(),
            timeout_ms: 120,
            success_html: None,
            bind_host: None,
        },
    )
    .await
    .unwrap() else {
        panic!("open 应成功");
    };
    let a1 = parse_addr_from_uri(&s1.redirect_uri);
    let wait_res = call_wait(&kernel, "demo.oauth/ctrl@^1", s1.slot_id).await;
    assert!(matches!(wait_res, WitResult::Err(msg) if msg.contains("timeout")));
    assert_eq!(
        TcpStream::connect(a1).await.unwrap_err().kind(),
        ErrorKind::ConnectionRefused
    );

    // 2. open 后未调用 wait，超时仍自动关闭监听
    let WitResult::Ok(s2) = call_open(
        &kernel,
        "demo.oauth/ctrl@^1",
        OpenCmd {
            path: "/t2".into(),
            timeout_ms: 120,
            success_html: None,
            bind_host: None,
        },
    )
    .await
    .unwrap() else {
        panic!("open 应成功");
    };
    let a2 = parse_addr_from_uri(&s2.redirect_uri);
    tokio::time::sleep(Duration::from_millis(240)).await;
    assert_eq!(
        TcpStream::connect(a2).await.unwrap_err().kind(),
        ErrorKind::ConnectionRefused
    );

    // 3. Drop 句柄触发 $release 提前关闭监听
    let WitResult::Ok(s3) = call_open(
        &kernel,
        "demo.oauth/ctrl@^1",
        OpenCmd {
            path: "/t3".into(),
            timeout_ms: 60_000,
            success_html: None,
            bind_host: None,
        },
    )
    .await
    .unwrap() else {
        panic!("open 应成功");
    };
    let a3 = parse_addr_from_uri(&s3.redirect_uri);
    call_drop(&kernel, "demo.oauth/ctrl@^1", s3.slot_id).await;
    let mut closed = false;
    for _ in 0..30 {
        if matches!(
            TcpStream::connect(a3).await,
            Err(e) if e.kind() == ErrorKind::ConnectionRefused
        ) {
            closed = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(closed, "Drop capture 句柄后应经 $release 关闭监听端口");

    let mut timeout_audits = 0usize;
    let mut closed_audits = 0usize;
    while let Ok(ev) = audit_rx.try_recv() {
        if let AuditEvent::LoopbackCapture(msg) = ev {
            if msg.contains("action=timeout") {
                timeout_audits += 1;
            }
            if msg.contains("action=closed") {
                closed_audits += 1;
            }
        }
    }
    assert!(timeout_audits >= 2);
    assert!(closed_audits >= 1);
    kernel.shutdown().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn permissive_approver_and_strict_policy_and_production_profile_gate() {
    // 1. permissive 无审批回调 -> fail-closed 拒绝
    let k_no_approver = Kernel::builder()
        .with_security_policy(SecurityPolicy::permissive_default())
        .with_host_requires(vec![(
            PUB_OFFICIAL.to_string(),
            InterfaceReq::parse("demo.oauth/ctrl@^1").unwrap(),
        )])
        .plugin(plugin_spec().unwrap())
        .plugin(
            PluginSpec::static_native(&demo_oauth_plugin::OAUTH_PLUGIN)
                .unwrap()
                .with_kernel_permissions(KernelPermissions {
                    loopback_capture: true,
                    ..Default::default()
                }),
        )
        .build()
        .unwrap();
    k_no_approver.start().await.unwrap();
    assert_eq!(
        call_open(
            &k_no_approver,
            "demo.oauth/ctrl@^1",
            OpenCmd {
                path: "/cb".into(),
                timeout_ms: 5_000,
                success_html: None,
                bind_host: None,
            },
        )
        .await
        .unwrap_err()
        .code,
        ErrorCode::PermissionDenied
    );
    k_no_approver.shutdown().await;

    // 2. permissive 有审批回调：校验每次触发且元数据完整
    let count = Arc::new(AtomicUsize::new(0));
    let count_cl = count.clone();
    let approver = Arc::new(FnLoopbackApprover::new(move |req| {
        let idx = count_cl.fetch_add(1, Ordering::SeqCst);
        let ok_meta = req.caller_plugin == "demo.oauth"
            && !req.origin.is_empty()
            && req.bind_host == "127.0.0.1"
            && req.path == "/cb"
            && req.timeout_ms == 5_000;
        async move {
            if ok_meta && idx < 2 {
                LoopbackApproval::Allow
            } else {
                LoopbackApproval::Deny("用户拒绝第 3 次".into())
            }
        }
    }));

    let ek = EmbeddedKernel::builder()
        .security_policy(SecurityPolicy::permissive_default())
        .loopback_approver(approver)
        .host_contract_package("zpf.loopback")
        .host_requires(vec![(
            PUB_OFFICIAL.to_string(),
            InterfaceReq::parse("demo.oauth/ctrl@^1").unwrap(),
        )])
        .plugin_spec(plugin_spec().unwrap())
        .plugin_spec(
            PluginSpec::static_native(&demo_oauth_plugin::OAUTH_PLUGIN)
                .unwrap()
                .with_kernel_permissions(KernelPermissions {
                    loopback_capture: true,
                    ..Default::default()
                }),
        )
        .build()
        .await
        .unwrap();

    // 通过 EmbeddedKernel 验证连续调用 2 次放行、第 3 次拒绝
    let ek_host = ek.kernel().host_context();
    let host_r = ek_host
        .lookup_one("demo.oauth/ctrl@^1", None, BindMode::Rebindable)
        .unwrap();
    let cmd_bytes = Bytes::from(
        to_vec(&OpenCmd {
            path: "/cb".into(),
            timeout_ms: 5_000,
            success_html: None,
            bind_host: None,
        })
        .unwrap(),
    );
    for _ in 0..2 {
        let rep = ek_host
            .invoke(host_r, "open", cmd_bytes.clone(), Codec::Cbor, InvokeOpts::default())
            .await
            .unwrap();
        let WitResult::Ok(_) = from_slice::<WitResult<OpenReply, String>>(&rep.payload).unwrap()
        else {
            panic!("前两次审批应放行");
        };
    }
    let denied = ek_host
        .invoke(host_r, "open", cmd_bytes, Codec::Cbor, InvokeOpts::default())
        .await
        .unwrap_err();
    assert_eq!(denied.code, ErrorCode::PermissionDenied);
    assert_eq!(count.load(Ordering::SeqCst), 3, "每次 open 都必须触发审批回调");
    ek_host.release(host_r).unwrap();
    ek.shutdown().await.unwrap();

    // 3. strict 策略默认拒绝 vs 显式 allow_loopback_capture = true 放行
    let mut strict_allow = SecurityPolicy::strict_default();
    strict_allow.allow_loopback_capture = true;
    let k_strict_ok = Kernel::builder()
        .with_security_policy(strict_allow)
        .with_host_requires(vec![(
            PUB_OFFICIAL.to_string(),
            InterfaceReq::parse("demo.oauth/ctrl@^1").unwrap(),
        )])
        .plugin(plugin_spec().unwrap())
        .plugin(
            PluginSpec::static_native(&demo_oauth_plugin::OAUTH_PLUGIN)
                .unwrap()
                .with_kernel_permissions(KernelPermissions {
                    loopback_capture: true,
                    ..Default::default()
                }),
        )
        .build()
        .unwrap();
    k_strict_ok.start().await.unwrap();
    let WitResult::Ok(_) = call_open(
        &k_strict_ok,
        "demo.oauth/ctrl@^1",
        OpenCmd {
            path: "/strict".into(),
            timeout_ms: 5_000,
            success_html: None,
            bind_host: None,
        },
    )
    .await
    .unwrap() else {
        panic!("strict 显式允许后应放行");
    };
    k_strict_ok.shutdown().await;

    // 4. 生产模式 zpf.app.toml 校验
    let tmp = tempfile::tempdir().unwrap();
    let prod_profile = tmp.path().join("zpf.app.toml");
    let base_toml = format!(
        "schema = 1\n[app]\nname = \"prod\"\nmode = \"production\"\n\
         [publishers]\nofficial = {{ key = \"{PUB_OFFICIAL}\" }}\n\
         [grants.\"demo.oauth\"]\nloopback = [\"capture\"]\n"
    );
    std::fs::write(&prod_profile, &base_toml).unwrap();
    let err = Boot::new().profile(&prod_profile).build().err().unwrap();
    assert!(matches!(err, BootError::Profile(_)), "{err}");

    std::fs::write(
        &prod_profile,
        format!("{base_toml}\n[kernel]\nallow_production_loopback = true\n"),
    )
    .unwrap();
    let prod_kernel = Boot::new()
        .profile(&prod_profile)
        .security_policy(SecurityPolicy::strict_default())
        .build()
        .expect("显式设置 allow_production_loopback 后应通过配置校验");
    assert_eq!(
        prod_kernel.security_policy().mode,
        zpf_kernel::security::SecurityMode::Strict
    );
}
```

- [ ] **Step 2：运行全部端到端安全测试矩阵**

Run: `cargo test -p zpf-loopback --test security_matrix -- --nocapture`
Expected: 全部 5 个集成测试组（覆盖全部 8 项安全测试场景）PASS。

- [ ] **Step 3：更新 `docs/开发状态与待办清单.md` 并执行全工作区验证门禁**

1. 在 `docs/开发状态与待办清单.md` 中登记 ADR-021、`plugins/zpf.loopback`、`loopback.capture` 权限键、`LoopbackApprover` 宿主回调及安全测试完成状态。
2. 执行全工作区验证与微内核依赖闭包核查：

Run:
```bash
cargo tree -p zpf-kernel -e normal --offline
cargo fmt --all --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test -p zpf-loopback --test security_matrix
cargo test --workspace
```
Expected:
- `zpf-kernel` 依赖树不含 `zpf-loopback`、`zpf-zpp`、`wasmtime` 或任何 HTTP 框架；
- `cargo fmt --all --check` 退出码 0；
- `cargo clippy --workspace --all-targets -- -D warnings` 退出码 0，无任何警告；
- `cargo test --workspace` 全部 PASS，0 失败。

- [ ] **Step 4：提交**

```bash
git add plugins/zpf.loopback/tests/security_matrix.rs docs/开发状态与待办清单.md
git commit -m "test(loopback): 补全 ADR-021 端到端安全测试矩阵并同步待办清单"
```
