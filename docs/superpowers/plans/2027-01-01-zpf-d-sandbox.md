# ZPF-D：把三平台 OS 沙箱抽取为独立 crate `zpf-sandbox` Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** 将 `zpf-loader-proc` 中 Linux（Landlock + Seccomp-BPF）、macOS（`sandbox-exec` SBPL）、Windows（AppContainer + Job Object）三平台操作系统级沙箱抽取为独立、零业务耦合的基础 crate `zpf-sandbox`，提供通用 `SandboxProfile`、`supports()` 能力探测、`spawn()` 任意外部命令沙箱化执行与 `apply_to_current_process()` 自装双模式，并将 `zpf-loader-proc`、`zpf-plugin-host`、`zpf-loader-exec`、`zpf-loader-js` 与 `zpf-cli` 直接迁移到 `zpf-sandbox`（不做兼容层）。

**Architecture:** `crates/zpf-sandbox` 作为不依赖 `zpf-abi`、`zpf-kernel`、`zpf-sdk`、`zpf-zpp` 的底层基础 crate，划分为声明与校验层（`error`、`profile`、`command`、`capabilities`）、跨平台可单测策略生成层（`linux_bpf`、`macos`、`windows_plan`）与三平台执行和子进程树托管层（`child`、`linux`、`macos`、`windows`）。Linux 同时支持面向任意外部命令的零堆分配 `pre_exec` 模式（不拦截 `execve` 本身，靠 Seccomp 拦截 `fork`/`clone` + Landlock 限定 `EXECUTE` 白名单）与面向 `zpf-plugin-host` 预连 UDS 后锁死进程的 `apply_to_current_process` 自装模式；macOS 经 `MacOsSandboxDriver` 封装 `sandbox-exec` 并支持回环/UDS 代理/系统命令目录最小只读放行；Windows 经 AppContainer + 显式路径/命名管道 DACL + Job Object（含内存/CPU/活跃进程数限制）+ `NamedPipeServer` 异步 stdio 统一封装进 `SandboxedChild`。迁移阶段直接删除 `crates/zpf-loader-proc/src/sandbox.rs`，并解除 `zpf-plugin-host` 对 `zpf-loader-proc` 的依赖。

**Tech Stack:** Rust 2021（MSRV 1.94.0）、`tokio`（`io-util`、`macros`、`net`、`process`、`rt-multi-thread`、`sync`、`time`）、`serde`、`serde_json`、`thiserror`、`tracing`、`libc`（Unix）、Win32 FFI（`kernel32`、`userenv`、`advapi32`）、`tempfile`（测试）。不新增任何外部第三方依赖。

## Global Constraints

- **工具链与语言版本**：`rust-toolchain.toml` 固定 `1.94.0`；`edition = "2021"`；`rust-version = "1.94"`；继承根 `Cargo.toml` 的 `[workspace.package]` 与 `[workspace.dependencies]`，禁止引入 `Cargo.lock` 之外的新第三方依赖。
- **中文约定**：文档、代码注释、错误提示、commit message 全部使用中文。
- **框架边界（ADR-017）**：`crates/zpf-sandbox` 属于框架基础库，严禁在任何代码、注释、清单或测试中引用领域示例路径或包名；新增测试探针与用例使用中性名称（`test.*` / `demo.*` / `sandbox_test_probe`）。
- **微内核依赖闭包**：本计划不向 `zpf-kernel` 添加 `zpf-sandbox` 依赖，保持 `cargo test -p zpf-kernel --test dependency_closure --test workspace_isolation` 全绿。
- **安全红线（ADR-007 & ADR-010）**：
  - 默认保守：绝不出现“看似强制、实际放行”；平台不支持的策略维度必须在 `supports()` 中如实报告，在 `SandboxMode::Strict` 或 `SandboxFallbackPolicy::Deny` 下必须拒绝启动，在 `SandboxMode::Auto` + `SandboxFallbackPolicy::WarnAndFallback` 下必须产出结构化审计事件。
  - 严禁网络入站监听：任何网络策略（`None`、`LoopbackOnly`、`Proxy`、`AllowEndpoints`）均不得在 OS 沙箱中放行入站绑定（Linux Landlock ABI v4+ 始终拦截 `BIND_TCP`，macOS SBPL 严禁生成 `network-inbound`）。
  - 环境变量强制清零：所有通过 `zpf-sandbox::spawn` 启动的子进程一律先 `env_clear()`，仅按 `env_whitelist` 从宿主白名单复制再叠加显式注入变量。
- **不做兼容层**：彻底删除 `crates/zpf-loader-proc/src/sandbox.rs`，不在 `zpf-loader-proc` 中保留任何 `pub mod sandbox` 或类型重导出兼容垫片；全仓库所有调用方直接切换到 `zpf-sandbox`。
- **三平台可编译与质量门禁**：每个任务提交前在仓库根目录执行 `cargo fmt --all --check` 与 `cargo clippy --workspace --all-targets -- -D warnings` 且零告警；三平台跨平台单测（Linux cBPF、macOS SBPL、Windows Plan、策略评估）必须在任意平台编译运行通过。
- **文档先于代码**：Task 1 先补齐 ADR 与设计规格文档，再进入 crate 实现与迁移。

---

## File Structure

### 新建文件
- `docs/adr/ADR-023-独立操作系统沙箱库zpf-sandbox.md`：记录将三平台 OS 沙箱抽取为独立 crate、扩展通用命令沙箱化 API 与双模式实施的架构决策（扩展并同步 ADR-007）。
- `docs/superpowers/specs/2027-01-01-zpf-d-sandbox-design.md`：`zpf-sandbox` 详细设计规格（API 契约、三平台能力矩阵、网络策略与代理留接口语义、资源限制平台差异、迁移边界）。
- `crates/zpf-sandbox/Cargo.toml`：独立沙箱 crate 清单，零业务/ABI 依赖。
- `crates/zpf-sandbox/src/lib.rs`：公共入口，重导出全部公开类型并提供 `supports()`、`probe_uncached()`、`evaluate_plan()`、`spawn()`、`apply_to_current_process()`。
- `crates/zpf-sandbox/src/error.rs`：结构化错误类型 `SandboxError`。
- `crates/zpf-sandbox/src/profile.rs`：`SandboxProfile` 与 `SandboxProfileBuilder`、`NetworkPolicy`、`ProxyPolicy`、`ProxyEndpoint`、`NetEndpointRule`、`ProcessPolicy`、`ResourceLimits`、`SandboxMode`、`SandboxFallbackPolicy`、输入校验、可执行文件解析与 JSON 编解码。
- `crates/zpf-sandbox/src/capabilities.rs`：`SandboxCapabilities`、`ProfileSupportReport`、`SandboxDecision`、`FallbackAudit`、`FallbackAuditKind`、`supports()`、`probe_uncached()`、`evaluate_plan()`。
- `crates/zpf-sandbox/src/command.rs`：`SandboxCommand` 与流配置 `StdioMode`、`LinuxApplyTiming`、环境变量白名单与代理变量解析纯函数 `resolve_effective_env()`、目标程序路径解析 `resolve_program_paths()`。
- `crates/zpf-sandbox/src/child.rs`：跨平台子进程句柄 `SandboxedChild`、`ChildStdin`/`ChildStdout`/`ChildStderr`、`ExitStatus`、`SandboxedOutput`、进程树优雅/强杀与 `Drop` 兜底回收。
- `crates/zpf-sandbox/src/linux_bpf.rs`：跨平台可单测 Seccomp cBPF 构造器（支持独立开关 `block_execve`、`block_fork_clone`、`block_inet_socket`）与内存 cBPF 解释器单元测试。
- `crates/zpf-sandbox/src/linux.rs`：`#[cfg(target_os = "linux")]` Landlock + Seccomp + `setrlimit` 探针、零堆分配 `PreparedLinuxSandbox`（`PreExec` 模式）与 `apply_current_process()`（`CurrentProcess` 自装模式）。
- `crates/zpf-sandbox/src/macos.rs`：跨平台可单测 SBPL 策略生成器、`MacOsSandboxDriver` trait、`DefaultMacOsSandboxDriver` 及 `#[cfg(target_os = "macos")]` `spawn_macos()` 实现。
- `crates/zpf-sandbox/src/windows_plan.rs`：跨平台可单测 `WindowsSandboxPlan`、`WindowsDaclAccess`、`WindowsDaclRule`、`generate_windows_sandbox_plan()`（含 `ResourceLimits` 映射）及单元测试。
- `crates/zpf-sandbox/src/windows.rs`：`#[cfg(target_os = "windows")]` AppContainer + 路径/管道 DACL + Job Object + `CreateProcessW(STARTUPINFOEXW)` + `NamedPipeServer` 异步 stdio 实施模块。
- `crates/zpf-sandbox/examples/sandbox_test_probe.rs`：纯标准库跨平台沙箱探测辅助可执行程序（供集成测试验证文件/网络/UDS/子进程/环境/工作目录约束，不依赖宿主机外部工具）。
- `crates/zpf-sandbox/tests/sandbox_spawn.rs`：面向任意外部命令的端到端集成测试（涵盖纯探针二进制与 Unix `/bin/sh` 真实 shell 命令）。

### 修改文件
- `Cargo.toml`：加入 `crates/zpf-sandbox` 到 `workspace.members`，加入 `zpf-sandbox = { path = "crates/zpf-sandbox" }` 到 `[workspace.dependencies]`。
- `docs/adr/README.md`：索引新增 `ADR-023`。
- `docs/design/07-安全与权限.md`：第 3.2 节同步说明三平台 OS 沙箱由独立基础库 `zpf-sandbox` 实现（ADR-023）。
- `docs/design/10-工程结构与路线图.md`：仓库布局与依赖关系图纳入 `zpf-sandbox`，注明 `zpf-plugin-host` 与加载器均依赖 `zpf-sandbox`。
- `crates/zpf-plugin-host/Cargo.toml`、`src/args.rs`、`src/main.rs`：移除 `zpf-loader-proc` 依赖，改为依赖 `zpf-sandbox`，命令行参数升级为 `--sandbox-profile` 并调用 `zpf_sandbox::apply_to_current_process`。
- `crates/zpf-loader-proc/Cargo.toml`、`src/lib.rs`、`src/options.rs`、`src/adapter.rs`、`src/process.rs`、`examples/fake_zpp_child.rs`、`tests/os_sandbox.rs`：改为依赖 `zpf-sandbox`，移除全部重复的平台沙箱代码，经 `zpf_sandbox::spawn` 统一启动沙箱化子进程。
- `crates/zpf-loader-exec/Cargo.toml`、`src/lib.rs`、`src/options.rs`：改用 `zpf_sandbox::SandboxMode` 与 `sandbox_profile: None`。
- `crates/zpf-loader-js/Cargo.toml`、`src/lib.rs`、`src/options.rs`：改用 `zpf_sandbox::SandboxMode` 与 `sandbox_profile: None`。
- `crates/zpf-cli/Cargo.toml`、`src/pack_cmds.rs`：改用 `zpf_sandbox::supports().all_grants_enforced(...)`。

### 删除文件
- `crates/zpf-loader-proc/src/sandbox.rs`：全部逻辑迁移并重构至 `crates/zpf-sandbox`，不做兼容层。

---

### Task 1：编写 ADR-023、设计规格并同步框架架构文档

**Files:**
- Create: `docs/adr/ADR-023-独立操作系统沙箱库zpf-sandbox.md`
- Modify: `docs/adr/README.md:31-58`
- Create: `docs/superpowers/specs/2027-01-01-zpf-d-sandbox-design.md`
- Modify: `docs/design/07-安全与权限.md:100-125`
- Modify: `docs/design/10-工程结构与路线图.md:1-75`

**Interfaces:**
- Consumes: `docs/adr/ADR-007-proc加载器操作系统级沙箱.md`、`docs/adr/ADR-010-网络监听权限.md`、`docs/adr/ADR-017-路线图调整与示例定位.md`。
- Produces: 架构决策 ADR-023 与设计规格 `docs/superpowers/specs/2027-01-01-zpf-d-sandbox-design.md`，冻结 Task 2–5 的全部公共类型、三平台能力矩阵语义与无兼容层迁移契约。

- [ ] **Step 1：创建 `docs/adr/ADR-023-独立操作系统沙箱库zpf-sandbox.md`**

按照 `docs/adr/README.md` 的标准模板写入完整 ADR（注意：合并前如与并行任务出现编号冲突，按最终顺序统一调整编号）：

```markdown
# ADR-023 将三平台操作系统级沙箱抽取为独立基础库 `zpf-sandbox`

- 状态：已决定
- 日期：2027-01-01
- 决策方式：拍板
- 负责人：安全负责人
- 截止：v2 M0

## 背景

[ADR-007](ADR-007-proc加载器操作系统级沙箱.md) 在 `crates/zpf-loader-proc/src/sandbox.rs` 中落地了 Linux（Landlock + Seccomp-BPF）、macOS（`sandbox-exec` SBPL）、Windows（AppContainer + Job Object）三平台 OS 沙箱。但在框架演进过程中暴露出三个结构性问题：

1. **反向重依赖**：`zpf-plugin-host` 仅需反序列化沙箱策略并调用自装函数，却不得不依赖整个 `zpf-loader-proc` 加载器插件 crate（连带拉入 `zpf-sdk`、`toml`、`humantime-serde`）；`zpf-cli` 也为了一次平台能力探测而耦合 `zpf-loader-proc::sandbox`。
2. **无法复用给通用命令执行**：现有 `SandboxSpec` 与 `proc` 插件强绑定（硬编码 `artifact_path`、`host_bin`、`$PLUGIN_DATA` 及 `EnvPolicy`），且 Linux 沙箱只能由子进程合作调用 `apply_current_process_sandbox`，无法直接被上层应用（例如宿主外部命令工具、Shell 执行器、Hook 命令运行器）用于沙箱化任意第三方可执行程序。
3. **缺少面向通用执行器的网络代理与资源限额抽象**：现有网络模型仅支持 `host:port` 列表，缺少显式的 `None`（完全禁网）、`LoopbackOnly`（仅回环）与 `Proxy`（域名代理端点留接口）策略，也缺少统一的 `ResourceLimits`（CPU、内存、打开文件数、文件大小、子进程树回收）与异步子进程句柄。

## 选项

| 选项 | 说明 | 优点 | 缺点 |
| --- | --- | --- | --- |
| A：继续留在 `zpf-loader-proc` 中对外暴露 | 在 `zpf-loader-proc` 中扩张 `sandbox` 模块并允许上层依赖 | 短期改动少 | 上层应用被迫依赖加载器插件与 ZPP/ABI 栈；`zpf-plugin-host` 无法解耦；维护双套沙箱的风险极高 |
| B：抽取为独立底层 crate `zpf-sandbox`，不依赖任何 `zpf-*` 业务/ABI crate，直接迁移全部调用方且不做兼容层 | 将三平台探针、策略生成与执行器独立成基础库，同时支持任意命令 `pre_exec` 与宿主自装双模式 | 依赖图彻底干净；`zpf-loader-proc`、`zpf-plugin-host`、上层应用共用唯一沙箱实现；零兼容层包袱 | 需同步迁移 `zpf-loader-proc`、`zpf-plugin-host`、`zpf-loader-exec`、`zpf-loader-js`、`zpf-cli` |
| C：抽取 `zpf-sandbox` 但在 `zpf-loader-proc` 中保留旧 `sandbox` 兼容层 | 保留 `SandboxSpec` 与旧函数重导出 | 迁移期调用方改动略小 | 长期并存两套概念（`SandboxSpec` vs `SandboxProfile`），增加维护和审计复杂度 |

## 判定标准

1. **单一事实来源**：三平台 OS 沙箱探测、策略生成与逃逸防护只能存在一份实现，避免上层应用再造轮子。
2. **依赖洁净**：沙箱库不得依赖 `zpf-abi`、`zpf-kernel`、`zpf-sdk`、`zpf-zpp`，且 `zpf-plugin-host` 迁移后不再依赖 `zpf-loader-proc`。
3. **不降低既有安全强度**：ADR-007 与 ADR-010 的全部约束（默认保守、绝不静默放行、严禁监听、强制清零环境变量）100% 保留，且对各平台能力边界（如 Linux Landlock 仅按端口过滤、macOS 仅支持 `localhost`/`*`、Windows 网络粗粒度放行）在能力探测中如实汇报。

## 决策

采用**选项 B**，修订并扩展 [ADR-007](ADR-007-proc加载器操作系统级沙箱.md)：

1. 新增工作区 crate `crates/zpf-sandbox`，仅依赖 `serde`、`serde_json`、`thiserror`、`tokio`、`tracing` 与 Unix `libc`（Windows 直连系统 Win32 DLL），不依赖任何其他 `zpf-*` crate。
2. 提供统一公共 API：`SandboxProfile`（可读/可写/可执行路径、子进程策略、UDS 路径、网络策略 `None`/`LoopbackOnly`/`Proxy`/`AllowEndpoints`、环境变量白名单、工作目录、资源限制、模式与降级策略）、`SandboxCommand`、`supports()` 能力探测、`evaluate_plan()` 策略评估、`spawn()` 异步沙箱化启动（返回跨平台 `SandboxedChild` 句柄，支持进程树回收）与 `apply_to_current_process()` 自装入口。
3. Linux 区分两种实施时机：
   - `PreExec`（默认，面向任意外部命令）：在 `fork` 前预构建零堆分配规则，于 `pre_exec` 中施加 `setpgid`、`setrlimit`、`PR_SET_NO_NEW_PRIVS`、Landlock（含目标程序 RX 规则）与 Seccomp（不拦截本次 `execve`，`ProcessPolicy::Deny` 时拦截 `fork`/`vfork`/`clone3`/`clone(!CLONE_THREAD)` 并依靠 Landlock 限定 `EXECUTE` 范围；禁网/UDS 代理时拦截 `AF_INET`/`AF_INET6`）。
   - `ChildSelfApply`（面向 `zpf-plugin-host`）：允许子进程先完成 UDS 预连接，再于多线程初始化与 `dlopen` 前调用 `apply_to_current_process()`，完整拦截 `execve`/`execveat`。
4. 彻底删除 `crates/zpf-loader-proc/src/sandbox.rs`，全工作区直接迁移到 `zpf-sandbox`，不做兼容层；`zpf-kernel` 维持原有极简依赖闭包不变。

## 理由

- 将 OS 沙箱下沉为基础库后，框架进程外加载器与上层应用的命令沙箱化共用同一套经三平台回归验证的实现，消除重复开发与安全缺口。
- `zpf-sandbox` 零框架内部依赖，可以独立被外部 Rust 应用或插件直接以 crate 方式消费。
- 零兼容层避免 API 碎片化，框架当前尚未进入 1.0 稳定期，是收敛结构的最佳窗口。

## 影响

- 修订并扩展：[ADR-007](ADR-007-proc加载器操作系统级沙箱.md)。
- 同步更新设计文档：`docs/design/07-安全与权限.md` 第 3.2 节、`docs/design/10-工程结构与路线图.md` 第 1–2 节。
- 详细设计规格：`docs/superpowers/specs/2027-01-01-zpf-d-sandbox-design.md`。
- 影响 crate：新增 `zpf-sandbox`；修改 `zpf-loader-proc`、`zpf-plugin-host`、`zpf-loader-exec`、`zpf-loader-js`、`zpf-cli`。
```

- [ ] **Step 2：更新 `docs/adr/README.md` 索引表**

在 `docs/adr/README.md` 第 3 节索引表末尾追加一行：

```markdown
| [ADR-023](ADR-023-独立操作系统沙箱库zpf-sandbox.md) | 将三平台操作系统级沙箱抽取为独立基础库 `zpf-sandbox` | 已决定 | 拍板 | v2 M0 |
```

- [ ] **Step 3：创建设计规格 `docs/superpowers/specs/2027-01-01-zpf-d-sandbox-design.md`**

写入完整中文设计规格：

```markdown
# ZPF-D 设计规格：独立三平台 OS 沙箱库 `zpf-sandbox`

- 日期：2027-01-01
- 状态：已批准
- 关联文档：[ADR-007](../../adr/ADR-007-proc加载器操作系统级沙箱.md)、[ADR-010](../../adr/ADR-010-网络监听权限.md)、[ADR-017](../../adr/ADR-017-路线图调整与示例定位.md)、[ADR-023](../../adr/ADR-023-独立操作系统沙箱库zpf-sandbox.md)

---

## 1. 目标与职责边界

`zpf-sandbox` 是 ZeroPluginFW 提供的底层三平台操作系统级进程沙箱 crate，同时服务两类调用方：
1. **框架自身**：`zpf-loader-proc`、`zpf-plugin-host`、`zpf-loader-exec`、`zpf-loader-js`、`zpf-cli`。
2. **上层应用与扩展**：任意需要沙箱化执行外部命令（如 Shell 命令、脚本、Hook 命令、工具子进程）的 Rust 宿主或插件。

`zpf-sandbox` **只负责操作系统级进程隔离与子进程托管**，不负责：
- 内核 ACL、权限审批流或策略引擎；
- 内置 HTTP/SOCKS 代理服务器本身（仅提供 `NetworkPolicy::Proxy(ProxyPolicy)` 接口，由上层运行代理进程并传入代理端点与允许域名元数据，`zpf-sandbox` 负责将子进程网络锁死到该代理端点并可选注入代理环境变量）。

## 2. 公共 API 契约

### 2.1 `SandboxProfile`

```rust
pub struct SandboxProfile {
    pub read_paths: Vec<PathBuf>,            // 授权只读路径（文件或目录）
    pub write_paths: Vec<PathBuf>,           // 授权读写路径（文件或目录，含数据目录）
    pub exec_paths: Vec<PathBuf>,            // 额外授权可读可执行的二进制或动态库路径
    pub unix_socket_paths: Vec<PathBuf>,     // 授权连接的本地 Unix 域套接字路径（单文件）
    pub network: NetworkPolicy,              // 默认 NetworkPolicy::None
    pub process_policy: ProcessPolicy,       // 默认 ProcessPolicy::Deny
    pub env_whitelist: Vec<String>,          // 从宿主环境白名单复制的变量名
    pub env_vars: Vec<(String, String)>,     // 显式注入的固定环境变量（先 env_clear 再注入）
    pub working_dir: Option<PathBuf>,        // 子进程工作目录
    pub limits: ResourceLimits,              // 资源限制与进程树清理开关
    pub mode: SandboxMode,                   // Auto（默认）| Strict
    pub fallback: SandboxFallbackPolicy,     // WarnAndFallback（默认）| Deny
    pub sandbox_id: Option<String>,          // 确定性沙箱标识（用于 Windows AppContainer 名称派生）
}
```

### 2.2 网络策略与域名代理留接口

```rust
pub enum NetworkPolicy {
    /// 完全禁止网络（默认）。
    None,
    /// 仅允许出站连接本机回环地址；`ports` 为空表示回环任意出站端口，非空表示仅指定端口。绝不放行入站绑定。
    LoopbackOnly { ports: Vec<u16> },
    /// 经代理出网（域名白名单由上层代理进程执行，沙箱层仅放行到代理端点的连接并可选注入代理环境变量）。
    Proxy(ProxyPolicy),
    /// 显式 `host:port` 出站白名单（承接 ADR-007 `net` 权限模型）。
    AllowEndpoints(Vec<NetEndpointRule>),
}

#[non_exhaustive]
pub struct ProxyPolicy {
    pub endpoint: ProxyEndpoint,             // UnixSocket(PathBuf) | LoopbackTcp { host: String, port: u16 }
    pub allowed_domains: Vec<String>,        // 上层代理消费的域名白名单元数据
    pub inject_env: bool,                    // 默认 true：自动注入 HTTP_PROXY/HTTPS_PROXY/ALL_PROXY/NO_PROXY 或 ZPF_SANDBOX_PROXY_SOCK
    pub no_proxy: Vec<String>,               // 透传到 NO_PROXY
    pub extra_env: Vec<(String, String)>,    // 扩展代理环境变量（如自定义认证令牌）
}
```

### 2.3 能力探测 `supports()` 与三平台强制矩阵

| 能力维度 | Linux（Landlock + Seccomp） | macOS（`sandbox-exec` SBPL） | Windows（AppContainer + Job Object） |
| --- | --- | --- | --- |
| `fs_enforced` | `landlock_abi >= 1` | `/usr/bin/sandbox-exec` 存在 | AppContainer 探测成功 |
| `process_spawn_enforced` | `seccomp_available` | `/usr/bin/sandbox-exec` 存在 | Job Object 探测成功 |
| `net_none_enforced` | `seccomp_available \|\| landlock_abi >= 4` | `/usr/bin/sandbox-exec` 存在 | AppContainer 探测成功 |
| `net_loopback_enforced` | `false`（Landlock v4+ 仅过滤端口不过滤目标 IP） | `/usr/bin/sandbox-exec` 存在（精确匹配 `localhost`） | `false`（AppContainer 无按地址过滤能力） |
| `net_port_enforced` | `landlock_abi >= 4` | `/usr/bin/sandbox-exec` 存在（`localhost`/`*`） | `false`（非空网络只能整体放行并审计告警） |
| `proxy_uds_enforced` | `seccomp_available && landlock_abi >= 1`（禁 IP 放行 `AF_UNIX` + UDS 路径） | `/usr/bin/sandbox-exec` 存在（单文件 `literal` 放行） | `false`（AppContainer 不支持 Unix 域套接字直连） |
| `resource_limits_enforced` | `true`（`setrlimit`：CPU/NOFILE/FSIZE/AS） | `true`（`setrlimit`：CPU/NOFILE/FSIZE/DATA） | Job Object 探测成功（Job 内存/CPU/活跃进程数） |

> 平台差异透明化：
> - macOS 上 `RLIMIT_AS` 会与 dyld shared cache 虚拟地址映射冲突，因此 `max_memory_bytes` 映射至 `RLIMIT_DATA` 并在能力文档中注明。
> - Unix 上 `RLIMIT_NPROC` 按 UID 全局计数而非进程树计数，因此不对其设置单命令 `max_processes`，禁止子进程派生由 Seccomp / SBPL 强制执行；Windows Job Object 按 Job 精确限制 `ActiveProcessLimit`。
> - Windows 下使用非空网络时，`evaluate_plan()` 产出 `FallbackAuditKind::WindowsNetCoarseAllow`，在 `Strict` 模式直接拒绝，在 `Auto + WarnAndFallback` 模式继续启用 AppContainer 文件隔离与 Job Object，同时附带审计告警。

### 2.4 `spawn()` 与 `apply_to_current_process()`

- `pub async fn spawn(command: &SandboxCommand, profile: &SandboxProfile) -> Result<SandboxedChild, SandboxError>`：校验策略与能力、执行降级/拒绝判定、构造最小环境、按平台启动受限子进程并返回 `SandboxedChild`（支持 `pid()`、`take_stdin/stdout/stderr()`、`wait()`、`try_wait()`、`wait_with_output()`、`terminate()`、`start_kill()`、`kill()`、`audit_warning()`、`sandbox_applied()` 及 `Drop` 进程树清理）。
- `pub fn apply_to_current_process(profile: &SandboxProfile) -> Result<(), SandboxError>`：供合作子进程（如 `zpf-plugin-host`）在预连接 UDS 后、创建线程池与 `dlopen` 前安装当前进程 OS 沙箱（Linux 完整拦截 `execve`/`execveat`）。

## 3. 迁移策略（不做兼容层）

- 彻底删除 `crates/zpf-loader-proc/src/sandbox.rs`。
- `zpf-plugin-host` 移除 `zpf-loader-proc` 依赖，直接依赖 `zpf-sandbox`，命令行标志由 `--sandbox-spec` 升级为 `--sandbox-profile`。
- `zpf-loader-proc` 经私有转换函数将 `EnvPolicy` 映射为 `SandboxProfile`，在 `process.rs` 统一经 `zpf_sandbox::spawn` 启动三平台沙箱子进程（Linux 使用 `LinuxApplyTiming::ChildSelfApply` 保持预连 UDS 语义，Windows 通过 `windows_grant_kernel_handle` 授予命名管道 DACL）。
- `zpf-loader-exec`、`zpf-loader-js`、`zpf-cli` 直接引用 `zpf-sandbox` 类型与 `supports()`。
```

- [ ] **Step 4：同步更新 `docs/design/07-安全与权限.md` 与 `docs/design/10-工程结构与路线图.md`**

1. 在 `docs/design/07-安全与权限.md` 第 3.2 节 `proc` 沙箱表格下方（约第 120 行）补充一段：
   ```markdown
   三平台 OS 沙箱探测、策略生成与受限子进程启动统一由独立基础 crate `zpf-sandbox` 实现（见 [ADR-023](../adr/ADR-023-独立操作系统沙箱库zpf-sandbox.md)），除供 `zpf.loader.proc` 与 `zpf-plugin-host` 使用外，也可被上层应用直接用于沙箱化任意外部命令。
   ```
2. 在 `docs/design/10-工程结构与路线图.md` 第 1 节 `crates/` 布局中新增：
   ```text
       zpf-sandbox/                  # 三平台 OS 沙箱基础库（Landlock+seccomp / sandbox-exec / AppContainer+Job Object）
   ```
   并在第 2 节依赖关系图中增加 `sandbox[zpf-sandbox]` 节点与 `phost --> sandbox` 连线，且注明 `zpf-sandbox` 不依赖任何其他 `zpf-*` crate、`zpf-kernel` 不依赖 `zpf-sandbox`。

- [ ] **Step 5：校验文档并提交**

Run: `git status --short docs/`
Expected: 列出新增的 `ADR-023`、`2027-01-01-zpf-d-sandbox-design.md` 以及修改的 `docs/adr/README.md`、`docs/design/07-安全与权限.md`、`docs/design/10-工程结构与路线图.md`。

```bash
git add docs/adr/ADR-023-独立操作系统沙箱库zpf-sandbox.md docs/adr/README.md docs/superpowers/specs/2027-01-01-zpf-d-sandbox-design.md docs/design/07-安全与权限.md docs/design/10-工程结构与路线图.md
git commit -m "docs(sandbox): 新增 ADR-023 与 zpf-sandbox 独立沙箱库设计规格"
```

---

### Task 2：`zpf-sandbox` 脚手架与核心模型（`error`、`profile`、`capabilities`、`command`）

**Files:**
- Modify: `Cargo.toml:1-110`（在 `workspace.members` 中加入 `"crates/zpf-sandbox"`，在 `[workspace.dependencies]` 中加入 `zpf-sandbox = { path = "crates/zpf-sandbox" }`）
- Create: `crates/zpf-sandbox/Cargo.toml`
- Create: `crates/zpf-sandbox/src/lib.rs`
- Create: `crates/zpf-sandbox/src/error.rs`
- Create: `crates/zpf-sandbox/src/profile.rs`
- Create: `crates/zpf-sandbox/src/capabilities.rs`
- Create: `crates/zpf-sandbox/src/command.rs`
- Test: `crates/zpf-sandbox/src/{profile,capabilities,command}.rs` 内单元测试

**Interfaces:**
- Consumes: 根 `Cargo.toml` 既有 `[workspace.dependencies]`（`serde`、`serde_json`、`thiserror`、`tokio`、`tracing`、`libc`、`tempfile`）。
- Produces:
  - `SandboxError`
  - `SandboxProfile`（及 `SandboxProfile::builder()`、`validate()`、`to_json()`、`from_json()`）
  - `NetworkPolicy`、`ProxyPolicy`、`ProxyEndpoint`、`NetEndpointRule`、`parse_net_endpoint()`
  - `ProcessPolicy`、`resolve_spawn_executable()`、`ResourceLimits`、`SandboxMode`、`SandboxFallbackPolicy`
  - `SandboxCapabilities`、`ProfileSupportReport`、`SandboxDecision`、`FallbackAudit`、`FallbackAuditKind`、`supports()`、`probe_uncached()`、`evaluate_plan()`
  - `SandboxCommand`、`StdioMode`、`LinuxApplyTiming`、`resolve_effective_env()`、`resolve_program_paths()`

- [ ] **Step 1：在根 `Cargo.toml` 注册 `crates/zpf-sandbox` 并创建 `crates/zpf-sandbox/Cargo.toml` 与占位失败测试骨架**

修改根 `Cargo.toml`：
1. 在 `[workspace].members` 按字母序（`crates/zpf-plugin-host` 之后）添加 `"crates/zpf-sandbox",`；
2. 在 `[workspace.dependencies]` 按字母序（`zpf-plan` 之后）添加 `zpf-sandbox = { path = "crates/zpf-sandbox" }`。

创建 `crates/zpf-sandbox/Cargo.toml`：

```toml
[package]
name = "zpf-sandbox"
version.workspace = true
edition.workspace = true
license.workspace = true
rust-version.workspace = true
description = "zpf 三平台操作系统级进程沙箱库（Linux Landlock+seccomp / macOS sandbox-exec / Windows AppContainer+Job Object）"

[dependencies]
serde.workspace = true
serde_json.workspace = true
thiserror.workspace = true
tokio = { workspace = true, features = ["io-util", "macros", "net", "process", "rt-multi-thread", "sync", "time"] }
tracing.workspace = true

[target.'cfg(unix)'.dependencies]
libc.workspace = true

[dev-dependencies]
tempfile.workspace = true
```

先创建最小 `crates/zpf-sandbox/src/lib.rs` 仅含核心契约测试（尚未实现对应类型，用于验证 TDD 红灯）：

```rust
//! zpf 三平台操作系统级进程沙箱库。

#[cfg(test)]
mod smoke_tests {
    #[test]
    fn core_types_exist() {
        let _ = crate::SandboxProfile::builder().build();
    }
}
```

- [ ] **Step 2：运行测试确认编译失败（红灯）**

Run: `cargo test -p zpf-sandbox --lib`
Expected: FAIL，报错找不到 `crate::SandboxProfile`。

- [ ] **Step 3：实现 `crates/zpf-sandbox/src/error.rs`**

```rust
//! `zpf-sandbox` 结构化错误定义。

use std::path::PathBuf;

use thiserror::Error;

/// 沙箱配置校验、能力判定、策略生成与受限进程启动期间可能返回的错误。
#[derive(Debug, Error)]
pub enum SandboxError {
    /// 沙箱策略或命令行配置非法（如路径含控制字符、端口为 0、非 UTF-8 路径）。
    #[error("沙箱配置无效: {0}")]
    InvalidProfile(String),

    /// 严格模式或拒绝降级策略下，当前平台无法强制执行全部所需隔离项。
    #[error("平台 `{platform}` 的 OS 沙箱无法强制执行 [{missing_desc}] 权限: {detail}", missing_desc = missing.join(", "))]
    PolicyRejected {
        platform: &'static str,
        missing: Vec<String>,
        detail: String,
    },

    /// 当前平台沙箱后端无法精确表达目标网络规则（如 macOS SBPL 不支持具体域名或数字 IP）。
    #[error("当前平台沙箱不支持该网络目标: {0}")]
    UnsupportedNetworkTarget(String),

    /// 依赖的平台沙箱工具不可用（如 macOS `/usr/bin/sandbox-exec` 缺失）。
    #[error("平台沙箱后端不可用: {0}")]
    Unavailable(String),

    /// `SandboxProfile` JSON 序列化或反序列化失败。
    #[error("沙箱策略序列化/反序列化失败: {0}")]
    Serialization(String),

    /// 操作系统沙箱系统调用或 Win32 API 失败。
    #[error("OS 沙箱实施失败: {0}")]
    Platform(String),

    /// 拉起受限子进程失败。
    #[error("启动受限子进程 `{}` 失败: {source}", program.display())]
    SpawnFailed {
        program: PathBuf,
        #[source]
        source: std::io::Error,
    },
}
```

- [ ] **Step 4：实现 `crates/zpf-sandbox/src/profile.rs`（含完整单元测试）**

```rust
//! 沙箱策略模型（`SandboxProfile`）、网络策略、进程派生策略、资源限制与校验。

use std::collections::BTreeSet;
use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};

use crate::error::SandboxError;

/// 沙箱强制模式。
///
/// 不允许被隔离对象自身声明关闭沙箱，仅支持 `Auto` 与 `Strict`。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SandboxMode {
    /// 默认：当前平台支持时强制启用沙箱；能力不足时遵从 `SandboxFallbackPolicy`。
    #[default]
    Auto,
    /// 严格：要求操作系统完全强制执行本配置要求的全部隔离维度，否则拒绝启动。
    Strict,
}

/// 当前平台 OS 沙箱能力不足时的回退策略（ADR-007）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SandboxFallbackPolicy {
    /// 默认：尽可能启用当前平台支持的子集，对其余降级维度发出审计事件。
    #[default]
    WarnAndFallback,
    /// 拒绝在沙箱能力不完整的平台上启动受限进程。
    Deny,
}

/// 单条出站网络端点规则（`host:port` 或 `host:*`）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetEndpointRule {
    pub host: String,
    /// `None` 表示端口通配 `*`。
    pub port: Option<u16>,
}

/// 域名代理通道端点。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum ProxyEndpoint {
    /// 本地 Unix 域套接字代理端点（Unix 下可与完全禁 IP 的 Seccomp/Landlock 组合，最严格）。
    UnixSocket { path: PathBuf },
    /// 本地回环 TCP 代理端点（如 `127.0.0.1:8080`，配合 HTTP/SOCKS 代理做域名过滤）。
    LoopbackTcp { host: String, port: u16 },
}

/// 域名代理策略（供上层应用接入内置 HTTP/SOCKS 代理做域名白名单过滤）。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ProxyPolicy {
    /// 子进程唯一被允许连接的代理端点。
    pub endpoint: ProxyEndpoint,
    /// 上层代理服务执行的域名白名单元数据（沙箱层记录并校验格式，具体 TLS/HTTP 域名过滤由代理执行）。
    #[serde(default)]
    pub allowed_domains: Vec<String>,
    /// 是否自动向子进程注入标准代理环境变量（`HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`/`NO_PROXY` 或 `ZPF_SANDBOX_PROXY_SOCK`）。
    #[serde(default = "default_true")]
    pub inject_env: bool,
    /// 透传到 `NO_PROXY` / `no_proxy` 的主机或后缀列表。
    #[serde(default)]
    pub no_proxy: Vec<String>,
    /// 附加的代理相关环境变量（如代理认证凭据或自定义端点变量）。
    #[serde(default)]
    pub extra_env: Vec<(String, String)>,
}

fn default_true() -> bool {
    true
}

impl ProxyPolicy {
    /// 构造基于本地 Unix 域套接字的代理策略。
    pub fn unix_socket(path: impl Into<PathBuf>, allowed_domains: Vec<String>) -> Self {
        Self {
            endpoint: ProxyEndpoint::UnixSocket { path: path.into() },
            allowed_domains,
            inject_env: true,
            no_proxy: Vec::new(),
            extra_env: Vec::new(),
        }
    }

    /// 构造基于本地回环 TCP 端口的代理策略（默认宿主 `127.0.0.1`）。
    pub fn loopback_tcp(port: u16, allowed_domains: Vec<String>) -> Self {
        Self {
            endpoint: ProxyEndpoint::LoopbackTcp {
                host: "127.0.0.1".to_string(),
                port,
            },
            allowed_domains,
            inject_env: true,
            no_proxy: Vec::new(),
            extra_env: Vec::new(),
        }
    }
}

/// 沙箱网络访问策略（遵守 ADR-010：任何策略均不放行入站端口监听）。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "kebab-case")]
pub enum NetworkPolicy {
    /// 完全禁止网络（默认，最安全）。
    #[default]
    None,
    /// 仅允许出站连接本机回环地址；`ports` 为空表示允许回环任意出站端口，非空表示仅允许指定端口。
    LoopbackOnly {
        #[serde(default)]
        ports: Vec<u16>,
    },
    /// 仅允许通过受控代理端点访问网络（域名白名单由上层代理服务实施）。
    Proxy(ProxyPolicy),
    /// 显式出站 `host:port` 白名单（承接 ADR-007 `net` 权限规则）。
    AllowEndpoints(Vec<NetEndpointRule>),
}

impl NetworkPolicy {
    /// 判断策略是否需要放行任何 TCP/IP 出站网络（UDS 代理不走 IP 协议栈，返回 `false`）。
    pub fn allows_inet(&self) -> bool {
        match self {
            Self::None => false,
            Self::LoopbackOnly { .. } => true,
            Self::Proxy(p) => matches!(p.endpoint, ProxyEndpoint::LoopbackTcp { .. }),
            Self::AllowEndpoints(rules) => !rules.is_empty(),
        }
    }

    /// 若使用 Unix 域套接字代理端点，返回该套接字路径。
    pub fn proxy_unix_socket(&self) -> Option<&Path> {
        match self {
            Self::Proxy(p) => match &p.endpoint {
                ProxyEndpoint::UnixSocket { path } => Some(path.as_path()),
                ProxyEndpoint::LoopbackTcp { .. } => None,
            },
            _ => None,
        }
    }
}

/// 子进程派生策略。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "kebab-case")]
pub enum ProcessPolicy {
    /// 默认：禁止派生任何子进程。
    #[default]
    Deny,
    /// 仅允许派生白名单中的具体可执行文件绝对路径（含符号链接解析目标）。
    AllowList(Vec<PathBuf>),
    /// 允许派生任意子进程（仍受文件系统、网络与资源限制约束；适用于 Shell 工具）。
    AllowAll,
}

impl ProcessPolicy {
    /// 是否禁止派生子进程。
    pub fn is_deny(&self) -> bool {
        matches!(self, Self::Deny)
    }

    /// 是否允许派生任意子进程。
    pub fn is_allow_all(&self) -> bool {
        matches!(self, Self::AllowAll)
    }
}

/// 进程级资源限制。
///
/// 平台实施说明：
/// - `max_memory_bytes`：Linux 映射为 `RLIMIT_AS`，Windows 映射为 Job Object `job_memory_limit`，
///   macOS 因 dyld shared cache 虚拟地址映射特性映射为 `RLIMIT_DATA`。
/// - `max_cpu_time`：Unix 映射为 `RLIMIT_CPU`，Windows 映射为 Job Object `per_job_user_time_limit`。
/// - `max_processes`：Windows 映射为 Job Object `active_process_limit`；Unix 下 `RLIMIT_NPROC` 按 UID 全局计数，
///   不在此强设单命令值，禁止派生由 `ProcessPolicy::Deny` 通过 Seccomp/SBPL 强制。
/// - `max_open_files` / `max_file_size_bytes`：Unix 映射为 `RLIMIT_NOFILE` / `RLIMIT_FSIZE`。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceLimits {
    /// 内存上限（字节）。
    #[serde(default)]
    pub max_memory_bytes: Option<u64>,
    /// CPU 时间上限。
    #[serde(default)]
    pub max_cpu_time: Option<Duration>,
    /// 最大并发活跃进程数（Windows Job Object 生效；`ProcessPolicy::Deny` 时自动收紧为 1）。
    #[serde(default)]
    pub max_processes: Option<u32>,
    /// 最大打开文件描述符数（Unix `RLIMIT_NOFILE`）。
    #[serde(default)]
    pub max_open_files: Option<u64>,
    /// 单文件最大写入字节数（Unix `RLIMIT_FSIZE`）。
    #[serde(default)]
    pub max_file_size_bytes: Option<u64>,
    /// 句柄被丢弃时是否同步终止整棵子进程树（Unix 独立进程组 + Windows Job KillOnClose），默认 `true`。
    #[serde(default = "default_true")]
    pub kill_on_drop: bool,
}

impl Default for ResourceLimits {
    fn default() -> Self {
        Self {
            max_memory_bytes: None,
            max_cpu_time: None,
            max_processes: None,
            max_open_files: None,
            max_file_size_bytes: None,
            kill_on_drop: true,
        }
    }
}

/// 独立可序列化的沙箱策略配置。
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SandboxProfile {
    /// 授权只读路径列表（文件或目录）。
    #[serde(default)]
    pub read_paths: Vec<PathBuf>,
    /// 授权读写路径列表（文件或目录）。
    #[serde(default)]
    pub write_paths: Vec<PathBuf>,
    /// 额外授权可读可执行的路径（例如待 `dlopen` 的动态库或宿主自身可执行文件）。
    #[serde(default)]
    pub exec_paths: Vec<PathBuf>,
    /// 授权连接的本地 Unix 域套接字路径（单文件）。
    #[serde(default)]
    pub unix_socket_paths: Vec<PathBuf>,
    /// 网络访问策略。
    #[serde(default)]
    pub network: NetworkPolicy,
    /// 子进程派生策略。
    #[serde(default)]
    pub process_policy: ProcessPolicy,
    /// 从宿主环境变量白名单继承的变量名列表（默认空；所有子进程均先执行 `env_clear`）。
    #[serde(default)]
    pub env_whitelist: Vec<String>,
    /// 显式注入到子进程的固定环境变量键值对。
    #[serde(default)]
    pub env_vars: Vec<(String, String)>,
    /// 子进程工作目录。
    #[serde(default)]
    pub working_dir: Option<PathBuf>,
    /// 资源限制与进程树清理配置。
    #[serde(default)]
    pub limits: ResourceLimits,
    /// 沙箱强制模式（`Auto` / `Strict`）。
    #[serde(default)]
    pub mode: SandboxMode,
    /// 能力不足时的宿主回退策略（`WarnAndFallback` / `Deny`）。
    #[serde(default)]
    pub fallback: SandboxFallbackPolicy,
    /// 可选沙箱实例标识提示（用于 Windows AppContainer 名称确定性派生与审计标签）。
    #[serde(default)]
    pub sandbox_id: Option<String>,
}

impl SandboxProfile {
    /// 返回流式构建器，默认采用最小权限（无读写路径、禁网、禁止派生子进程、空环境变量、`kill_on_drop = true`）。
    pub fn builder() -> SandboxProfileBuilder {
        SandboxProfileBuilder::default()
    }

    /// 校验配置中所有路径、网络规则、代理端点与环境变量合法性，阻断控制字符注入与非法端口。
    pub fn validate(&self) -> Result<(), SandboxError> {
        for p in &self.read_paths {
            validate_path(p, "read_paths")?;
        }
        for p in &self.write_paths {
            validate_path(p, "write_paths")?;
        }
        for p in &self.exec_paths {
            validate_path(p, "exec_paths")?;
        }
        for p in &self.unix_socket_paths {
            validate_path(p, "unix_socket_paths")?;
        }
        if let Some(wd) = &self.working_dir {
            validate_path(wd, "working_dir")?;
        }
        if let ProcessPolicy::AllowList(bins) = &self.process_policy {
            for b in bins {
                validate_path(b, "process_policy")?;
            }
        }
        for key in &self.env_whitelist {
            validate_env_key(key, "env_whitelist")?;
        }
        for (key, val) in &self.env_vars {
            validate_env_key(key, "env_vars")?;
            if val.chars().any(|c| c == '\0') {
                return Err(SandboxError::InvalidProfile(format!(
                    "环境变量 `{key}` 的值不能包含 NUL 字符"
                )));
            }
        }
        match &self.network {
            NetworkPolicy::None => {}
            NetworkPolicy::LoopbackOnly { ports } => {
                for &port in ports {
                    if port == 0 {
                        return Err(SandboxError::InvalidProfile(
                            "LoopbackOnly 端口列表中不允许端口 0".to_string(),
                        ));
                    }
                }
            }
            NetworkPolicy::Proxy(proxy) => {
                match &proxy.endpoint {
                    ProxyEndpoint::UnixSocket { path } => {
                        validate_path(path, "network.proxy.endpoint")?;
                    }
                    ProxyEndpoint::LoopbackTcp { host, port } => {
                        validate_no_control_chars(host, "network.proxy.host")?;
                        if *port == 0 {
                            return Err(SandboxError::InvalidProfile(
                                "代理端点端口不允许为 0".to_string(),
                            ));
                        }
                        if !matches!(host.as_str(), "127.0.0.1" | "localhost" | "::1") {
                            return Err(SandboxError::InvalidProfile(format!(
                                "LoopbackTcp 代理主机仅允许回环地址（127.0.0.1/localhost/::1），收到 `{host}`"
                            )));
                        }
                    }
                }
                for domain in &proxy.allowed_domains {
                    validate_no_control_chars(domain, "network.proxy.allowed_domains")?;
                }
                for item in &proxy.no_proxy {
                    validate_no_control_chars(item, "network.proxy.no_proxy")?;
                }
                for (k, v) in &proxy.extra_env {
                    validate_env_key(k, "network.proxy.extra_env")?;
                    if v.chars().any(|c| c == '\0') {
                        return Err(SandboxError::InvalidProfile(format!(
                            "代理环境变量 `{k}` 的值不能包含 NUL 字符"
                        )));
                    }
                }
            }
            NetworkPolicy::AllowEndpoints(rules) => {
                for rule in rules {
                    validate_no_control_chars(&rule.host, "network.host")?;
                    if rule.port == Some(0) {
                        return Err(SandboxError::InvalidProfile(format!(
                            "网络规则 `{}:0` 不允许端口 0",
                            rule.host
                        )));
                    }
                }
            }
        }
        if self.limits.max_processes == Some(0) {
            return Err(SandboxError::InvalidProfile(
                "limits.max_processes 必须 >= 1".to_string(),
            ));
        }
        Ok(())
    }

    /// 序列化为 JSON 字符串（供跨进程参数如 `--sandbox-profile` 传递）。
    pub fn to_json(&self) -> Result<String, SandboxError> {
        self.validate()?;
        serde_json::to_string(self).map_err(|e| SandboxError::Serialization(e.to_string()))
    }

    /// 从 JSON 字符串反序列化并执行完整校验。
    pub fn from_json(raw: &str) -> Result<Self, SandboxError> {
        let profile: Self =
            serde_json::from_str(raw).map_err(|e| SandboxError::Serialization(e.to_string()))?;
        profile.validate()?;
        Ok(profile)
    }

    /// 收集全部需要连接的 Unix 域套接字路径（含 `unix_socket_paths` 与 UDS 代理端点，去重保序）。
    pub fn all_unix_sockets(&self) -> Vec<PathBuf> {
        let mut seen = BTreeSet::new();
        let mut out = Vec::new();
        for p in &self.unix_socket_paths {
            if seen.insert(p.clone()) {
                out.push(p.clone());
            }
        }
        if let Some(proxy_sock) = self.network.proxy_unix_socket() {
            if seen.insert(proxy_sock.to_path_buf()) {
                out.push(proxy_sock.to_path_buf());
            }
        }
        out
    }
}

/// [`SandboxProfile`] 的流式构建器。
#[derive(Debug, Default, Clone)]
pub struct SandboxProfileBuilder {
    profile: SandboxProfile,
}

impl SandboxProfileBuilder {
    pub fn read_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.profile.read_paths.push(path.into());
        self
    }

    pub fn read_paths<I, P>(mut self, paths: I) -> Self
    where
        I: IntoIterator<Item = P>,
        P: Into<PathBuf>,
    {
        self.profile
            .read_paths
            .extend(paths.into_iter().map(Into::into));
        self
    }

    pub fn write_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.profile.write_paths.push(path.into());
        self
    }

    pub fn write_paths<I, P>(mut self, paths: I) -> Self
    where
        I: IntoIterator<Item = P>,
        P: Into<PathBuf>,
    {
        self.profile
            .write_paths
            .extend(paths.into_iter().map(Into::into));
        self
    }

    pub fn exec_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.profile.exec_paths.push(path.into());
        self
    }

    pub fn unix_socket_path(mut self, path: impl Into<PathBuf>) -> Self {
        self.profile.unix_socket_paths.push(path.into());
        self
    }

    pub fn network(mut self, network: NetworkPolicy) -> Self {
        self.profile.network = network;
        self
    }

    pub fn process_policy(mut self, process_policy: ProcessPolicy) -> Self {
        self.profile.process_policy = process_policy;
        self
    }

    pub fn env_whitelist<I, S>(mut self, keys: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        self.profile
            .env_whitelist
            .extend(keys.into_iter().map(Into::into));
        self
    }

    pub fn env_var(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.profile.env_vars.push((key.into(), value.into()));
        self
    }

    pub fn working_dir(mut self, dir: impl Into<PathBuf>) -> Self {
        self.profile.working_dir = Some(dir.into());
        self
    }

    pub fn limits(mut self, limits: ResourceLimits) -> Self {
        self.profile.limits = limits;
        self
    }

    pub fn mode(mut self, mode: SandboxMode) -> Self {
        self.profile.mode = mode;
        self
    }

    pub fn fallback(mut self, fallback: SandboxFallbackPolicy) -> Self {
        self.profile.fallback = fallback;
        self
    }

    pub fn sandbox_id(mut self, id: impl Into<String>) -> Self {
        self.profile.sandbox_id = Some(id.into());
        self
    }

    pub fn build(self) -> SandboxProfile {
        self.profile
    }
}

/// 校验字符串非空且不含控制字符。
pub fn validate_no_control_chars(raw: &str, field: &str) -> Result<(), SandboxError> {
    if raw.is_empty() || raw.chars().any(|c| c.is_control()) {
        return Err(SandboxError::InvalidProfile(format!(
            "字段 `{field}` 包含空串或非法控制字符"
        )));
    }
    Ok(())
}

fn validate_path(path: &Path, field: &str) -> Result<(), SandboxError> {
    let s = path.to_str().ok_or_else(|| {
        SandboxError::InvalidProfile(format!(
            "字段 `{field}` 的路径不是合法 UTF-8: {}",
            path.display()
        ))
    })?;
    validate_no_control_chars(s, field)
}

fn validate_env_key(key: &str, field: &str) -> Result<(), SandboxError> {
    if key.is_empty() || key.contains('=') || key.chars().any(|c| c.is_control()) {
        return Err(SandboxError::InvalidProfile(format!(
            "字段 `{field}` 中的环境变量名 `{key}` 非法"
        )));
    }
    Ok(())
}

/// 解析 `host:port` 或 `host:*` 格式的出站网络规则。
pub fn parse_net_endpoint(raw: &str) -> Result<NetEndpointRule, SandboxError> {
    validate_no_control_chars(raw, "net")?;
    let (host, port_str) = raw.rsplit_once(':').ok_or_else(|| {
        SandboxError::InvalidProfile(format!("网络规则 `{raw}` 必须为 `host:port` 格式"))
    })?;
    if host.is_empty() {
        return Err(SandboxError::InvalidProfile(format!(
            "网络规则 `{raw}` 缺少主机名"
        )));
    }
    let clean_host = host
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
        .to_string();
    let port = if port_str == "*" {
        None
    } else {
        let p: u16 = port_str.parse().map_err(|_| {
            SandboxError::InvalidProfile(format!("网络规则 `{raw}` 的端口 `{port_str}` 非法"))
        })?;
        if p == 0 {
            return Err(SandboxError::InvalidProfile(format!(
                "网络规则 `{raw}` 不允许端口 0"
            )));
        }
        Some(p)
    };
    Ok(NetEndpointRule {
        host: clean_host,
        port,
    })
}

/// 将外部命令名或绝对路径解析为可执行文件绝对路径列表（同时包含符号链接 `canonicalize` 目标）。
pub fn resolve_spawn_executable(raw: &str, path_env: Option<&OsStr>) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let candidate = Path::new(raw);
    if candidate.is_absolute() {
        out.push(candidate.to_path_buf());
        if let Ok(canon) = std::fs::canonicalize(candidate) {
            if canon != candidate {
                out.push(canon);
            }
        }
        return out;
    }
    if let Some(paths) = path_env {
        for dir in std::env::split_paths(paths) {
            let full = dir.join(raw);
            if full.is_file() {
                out.push(full.clone());
                if let Ok(canon) = std::fs::canonicalize(&full) {
                    if canon != full {
                        out.push(canon);
                    }
                }
                break;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_builder_json_roundtrip_and_validation() {
        let profile = SandboxProfile::builder()
            .read_path("/workspace/ro")
            .write_path("/workspace/rw")
            .exec_path("/opt/bin/tool")
            .unix_socket_path("/tmp/ipc.sock")
            .network(NetworkPolicy::Proxy(ProxyPolicy::loopback_tcp(
                8080,
                vec!["api.example.com".into()],
            )))
            .process_policy(ProcessPolicy::AllowList(vec![PathBuf::from("/bin/echo")]))
            .env_whitelist(["PATH", "LANG"])
            .env_var("LC_ALL", "C")
            .working_dir("/workspace/rw")
            .limits(ResourceLimits {
                max_memory_bytes: Some(256 * 1024 * 1024),
                max_cpu_time: Some(Duration::from_secs(30)),
                max_processes: Some(4),
                max_open_files: Some(256),
                max_file_size_bytes: Some(10 * 1024 * 1024),
                kill_on_drop: true,
            })
            .mode(SandboxMode::Strict)
            .fallback(SandboxFallbackPolicy::Deny)
            .sandbox_id("demo.tool")
            .build();

        let json = profile.to_json().unwrap();
        let decoded = SandboxProfile::from_json(&json).unwrap();
        assert_eq!(decoded, profile);
    }

    #[test]
    fn rejects_invalid_paths_ports_and_proxy_hosts() {
        let bad_path = SandboxProfile::builder()
            .read_path("/tmp/evil\n(allow default)")
            .build();
        assert!(matches!(
            bad_path.validate(),
            Err(SandboxError::InvalidProfile(_))
        ));

        let bad_loopback_port = SandboxProfile::builder()
            .network(NetworkPolicy::LoopbackOnly { ports: vec![0] })
            .build();
        assert!(bad_loopback_port.validate().is_err());

        let bad_proxy_host = SandboxProfile::builder()
            .network(NetworkPolicy::Proxy(ProxyPolicy {
                endpoint: ProxyEndpoint::LoopbackTcp {
                    host: "example.com".into(),
                    port: 8080,
                },
                allowed_domains: vec![],
                inject_env: true,
                no_proxy: vec![],
                extra_env: vec![],
            }))
            .build();
        assert!(bad_proxy_host.validate().is_err());

        assert_eq!(
            parse_net_endpoint("[::1]:443").unwrap(),
            NetEndpointRule {
                host: "::1".into(),
                port: Some(443),
            }
        );
        assert_eq!(
            parse_net_endpoint("*:443").unwrap(),
            NetEndpointRule {
                host: "*".into(),
                port: Some(443),
            }
        );
        assert!(parse_net_endpoint("example.com:0").is_err());
        assert!(parse_net_endpoint("missing-port").is_err());
    }
}
```

- [ ] **Step 5：实现 `crates/zpf-sandbox/src/capabilities.rs`（含完整单元测试）**

```rust
//! 宿主平台 OS 沙箱能力探测（`supports()`）与降级/严格拒绝评估引擎（`evaluate_plan()`）。

use std::path::PathBuf;
use std::sync::OnceLock;

use crate::error::SandboxError;
use crate::profile::{
    NetworkPolicy, ProxyEndpoint, SandboxFallbackPolicy, SandboxMode, SandboxProfile,
};

/// 当前宿主平台的操作系统沙箱能力探测结果。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxCapabilities {
    /// 平台标识（`"linux"` / `"macos"` / `"windows"` / 其他 OS 名称）。
    pub platform: &'static str,
    /// 文件系统路径白名单隔离是否由 OS 强制执行。
    pub fs_enforced: bool,
    /// 禁止派生子进程是否由 OS 强制执行。
    pub process_spawn_enforced: bool,
    /// `NetworkPolicy::None`（完全禁网）是否由 OS 强制执行。
    pub net_none_enforced: bool,
    /// `NetworkPolicy::LoopbackOnly`（仅允许本机回环出站）是否由 OS 精确强制执行。
    pub net_loopback_enforced: bool,
    /// 非空端口白名单（`AllowEndpoints` 按端口或 `ProxyEndpoint::LoopbackTcp` 按端口）是否由 OS 强制执行。
    pub net_port_enforced: bool,
    /// `ProxyEndpoint::UnixSocket`（禁 IP + 仅放行 UDS 代理连接）是否由 OS 强制执行。
    pub proxy_uds_enforced: bool,
    /// 资源限制（Unix `rlimit` 或 Windows Job Object）是否可用。
    pub resource_limits_enforced: bool,
    /// Linux Landlock ABI 版本号（非 Linux 或不支持时为 0）。
    pub landlock_abi: u32,
    /// Linux Seccomp-BPF 是否可用。
    pub seccomp_available: bool,
    /// macOS `sandbox-exec` 路径（若可用）。
    pub macos_sandbox_exec: Option<PathBuf>,
    /// Windows Job Object 是否可用。
    pub windows_job_available: bool,
    /// Windows AppContainer 是否可用。
    pub windows_appcontainer_available: bool,
}

/// 针对特定 [`SandboxProfile`] 的能力满足度报告。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileSupportReport {
    /// 缺失或降级的强制项说明列表；为空表示 100% OS 强制。
    pub missing: Vec<String>,
    /// 当前平台是否能启用部分 OS 沙箱能力（即便未达到 100% 强制）。
    pub can_apply_partial: bool,
    /// 是否命中 Windows 非空网络粗粒度整体放行特例（ADR-007）。
    pub is_windows_net_coarse_allow: bool,
}

impl ProfileSupportReport {
    /// 是否满足全部隔离要求（零降级）。
    pub fn is_fully_enforced(&self) -> bool {
        self.missing.is_empty()
    }
}

impl SandboxCapabilities {
    /// 判断给定是否包含非空出站 `net` 授权时，当前平台是否已将全部基础权限升级为 OS 强制执行（ADR-007）。
    pub fn all_grants_enforced(&self, has_non_empty_net: bool) -> bool {
        let net_ok = if has_non_empty_net {
            self.net_port_enforced
        } else {
            self.net_none_enforced
        };
        self.fs_enforced && self.process_spawn_enforced && net_ok
    }

    /// 评估当前平台对具体 [`SandboxProfile`] 的强制覆盖情况。
    pub fn supports_profile(&self, profile: &SandboxProfile) -> ProfileSupportReport {
        let mut missing = Vec::new();
        if !self.fs_enforced {
            missing.push("fs.*".to_string());
        }
        if !self.process_spawn_enforced {
            missing.push("process.spawn".to_string());
        }

        let mut is_windows_net_coarse_allow = false;
        match &profile.network {
            NetworkPolicy::None => {
                if !self.net_none_enforced {
                    missing.push("net(禁网)".to_string());
                }
            }
            NetworkPolicy::LoopbackOnly { .. } => {
                if !self.net_loopback_enforced {
                    missing.push("net(仅回环)".to_string());
                    if self.platform == "windows" {
                        is_windows_net_coarse_allow = true;
                    }
                }
            }
            NetworkPolicy::Proxy(proxy) => match &proxy.endpoint {
                ProxyEndpoint::UnixSocket { .. } => {
                    if !self.proxy_uds_enforced {
                        missing.push("net(UDS代理)".to_string());
                    }
                }
                ProxyEndpoint::LoopbackTcp { .. } => {
                    if !self.net_loopback_enforced {
                        missing.push("net(回环代理)".to_string());
                        if self.platform == "windows" {
                            is_windows_net_coarse_allow = true;
                        }
                    }
                }
            },
            NetworkPolicy::AllowEndpoints(rules) => {
                if rules.is_empty() {
                    if !self.net_none_enforced {
                        missing.push("net(禁网)".to_string());
                    }
                } else if !self.net_port_enforced {
                    missing.push("net(按端口)".to_string());
                    if self.platform == "windows" {
                        is_windows_net_coarse_allow = true;
                    }
                }
            }
        }

        let wants_limits = profile.limits.max_memory_bytes.is_some()
            || profile.limits.max_cpu_time.is_some()
            || profile.limits.max_processes.is_some()
            || profile.limits.max_open_files.is_some()
            || profile.limits.max_file_size_bytes.is_some();
        if wants_limits && !self.resource_limits_enforced {
            missing.push("limits".to_string());
        }

        let can_apply_partial = self.fs_enforced
            || self.process_spawn_enforced
            || self.macos_sandbox_exec.is_some()
            || self.windows_appcontainer_available
            || self.windows_job_available;

        ProfileSupportReport {
            missing,
            can_apply_partial,
            is_windows_net_coarse_allow: is_windows_net_coarse_allow
                && self.fs_enforced
                && self.process_spawn_enforced,
        }
    }
}

/// 沙箱降级审计事件类型。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FallbackAuditKind {
    /// Windows 非空网络触发 AppContainer 客户端网络整体放行（ADR-007）。
    WindowsNetCoarseAllow,
    /// 平台缺少部分或全部 OS 沙箱能力，回退为部分强制或仅声明。
    CapabilityDegraded,
}

/// 沙箱能力不足发生降级时的结构化审计信息。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FallbackAudit {
    pub kind: FallbackAuditKind,
    pub platform: &'static str,
    pub degraded: Vec<String>,
    pub partial_enforced: bool,
}

impl FallbackAudit {
    /// 格式化为标准审计消息（不含 `[audit:dangerous-option] ` 前缀）。
    ///
    /// - `prefix`：调用方前缀（默认 `"sandbox"`；`zpf-loader-proc` 传入 `"proc"`）。
    /// - `subject`：被沙箱化的主体标识（如插件 ID 或程序名）。
    pub fn format_message(&self, prefix: &str, subject: &str) -> String {
        let missing_desc = self.degraded.join(", ");
        match self.kind {
            FallbackAuditKind::WindowsNetCoarseAllow => format!(
                "windows-{prefix}-net-coarse-allow plugin={subject} platform=windows degraded=[{missing_desc}] partial_enforced={}",
                self.partial_enforced
            ),
            FallbackAuditKind::CapabilityDegraded => format!(
                "{prefix}-sandbox-fallback plugin={subject} platform={} degraded=[{missing_desc}] partial_enforced={}",
                self.platform, self.partial_enforced
            ),
        }
    }
}

/// 沙箱策略评估结论。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxDecision {
    /// 是否应在子进程中安装/包裹当前平台 OS 沙箱。
    pub apply_os_sandbox: bool,
    /// 若存在降级，附带结构化审计信息。
    pub fallback_audit: Option<FallbackAudit>,
}

/// 探测并缓存当前宿主平台的 OS 沙箱能力（一次探测，全局复用）。
pub fn supports() -> &'static SandboxCapabilities {
    static CAPS: OnceLock<SandboxCapabilities> = OnceLock::new();
    CAPS.get_or_init(probe_uncached)
}

/// 无缓存地探测当前宿主平台的 OS 沙箱能力。
///
/// 注意：Task 4 会在此函数中接入真实平台探针（Linux Landlock/Seccomp、macOS `sandbox-exec`、Windows AppContainer/Job）。
pub fn probe_uncached() -> SandboxCapabilities {
    SandboxCapabilities {
        platform: std::env::consts::OS,
        fs_enforced: false,
        process_spawn_enforced: false,
        net_none_enforced: false,
        net_loopback_enforced: false,
        net_port_enforced: false,
        proxy_uds_enforced: false,
        resource_limits_enforced: cfg!(unix),
        landlock_abi: 0,
        seccomp_available: false,
        macos_sandbox_exec: None,
        windows_job_available: false,
        windows_appcontainer_available: false,
    }
}

/// 根据平台能力与策略模式/回退配置评估沙箱执行方案（纯函数，全平台可单测）。
pub fn evaluate_plan(
    caps: &SandboxCapabilities,
    profile: &SandboxProfile,
    subject: &str,
) -> Result<SandboxDecision, SandboxError> {
    profile.validate()?;
    let report = caps.supports_profile(profile);
    if report.is_fully_enforced() {
        return Ok(SandboxDecision {
            apply_os_sandbox: true,
            fallback_audit: None,
        });
    }

    if profile.mode == SandboxMode::Strict || profile.fallback == SandboxFallbackPolicy::Deny {
        return Err(SandboxError::PolicyRejected {
            platform: caps.platform,
            missing: report.missing,
            detail: format!(
                "主体 `{subject}` 在当前策略下要求严格强制（landlock_abi={}, seccomp={}），已拒绝启动",
                caps.landlock_abi, caps.seccomp_available
            ),
        });
    }

    let kind = if report.is_windows_net_coarse_allow {
        FallbackAuditKind::WindowsNetCoarseAllow
    } else {
        FallbackAuditKind::CapabilityDegraded
    };

    Ok(SandboxDecision {
        apply_os_sandbox: report.can_apply_partial,
        fallback_audit: Some(FallbackAudit {
            kind,
            platform: caps.platform,
            degraded: report.missing,
            partial_enforced: report.can_apply_partial,
        }),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{NetEndpointRule, ProxyPolicy};

    fn linux_abi3_caps() -> SandboxCapabilities {
        SandboxCapabilities {
            platform: "linux",
            fs_enforced: true,
            process_spawn_enforced: true,
            net_none_enforced: true,
            net_loopback_enforced: false,
            net_port_enforced: false,
            proxy_uds_enforced: true,
            resource_limits_enforced: true,
            landlock_abi: 3,
            seccomp_available: true,
            macos_sandbox_exec: None,
            windows_job_available: false,
            windows_appcontainer_available: false,
        }
    }

    fn windows_full_caps() -> SandboxCapabilities {
        SandboxCapabilities {
            platform: "windows",
            fs_enforced: true,
            process_spawn_enforced: true,
            net_none_enforced: true,
            net_loopback_enforced: false,
            net_port_enforced: false,
            proxy_uds_enforced: false,
            resource_limits_enforced: true,
            landlock_abi: 0,
            seccomp_available: false,
            macos_sandbox_exec: None,
            windows_job_available: true,
            windows_appcontainer_available: true,
        }
    }

    #[test]
    fn evaluate_plan_handles_full_degraded_and_strict_cases() {
        let caps = linux_abi3_caps();
        // 1. 禁网在 ABI 3 + Seccomp 下 100% 强制，Strict + Deny 也通过
        let strict_no_net = SandboxProfile::builder()
            .mode(SandboxMode::Strict)
            .fallback(SandboxFallbackPolicy::Deny)
            .build();
        let d1 = evaluate_plan(&caps, &strict_no_net, "demo.plug").unwrap();
        assert!(d1.apply_os_sandbox);
        assert!(d1.fallback_audit.is_none());

        // 2. UDS 代理在 ABI 3 + Seccomp 下同样 100% 强制
        let uds_proxy = SandboxProfile::builder()
            .network(NetworkPolicy::Proxy(ProxyPolicy::unix_socket(
                "/tmp/proxy.sock",
                vec!["api.example.com".into()],
            )))
            .mode(SandboxMode::Strict)
            .build();
        let d_uds = evaluate_plan(&caps, &uds_proxy, "demo.plug").unwrap();
        assert!(d_uds.apply_os_sandbox);
        assert!(d_uds.fallback_audit.is_none());

        // 3. 按端口网络在 ABI 3 下回退并产出审计消息
        let net_profile = SandboxProfile::builder()
            .network(NetworkPolicy::AllowEndpoints(vec![NetEndpointRule {
                host: "example.com".into(),
                port: Some(443),
            }]))
            .build();
        let d2 = evaluate_plan(&caps, &net_profile, "demo.plug").unwrap();
        assert!(d2.apply_os_sandbox);
        let audit = d2.fallback_audit.unwrap();
        assert_eq!(audit.kind, FallbackAuditKind::CapabilityDegraded);
        assert!(audit
            .format_message("proc", "demo.plug")
            .contains("proc-sandbox-fallback"));
        assert!(audit
            .format_message("proc", "demo.plug")
            .contains("net(按端口)"));

        // 4. Strict 模式下拒绝
        let mut strict_net = net_profile.clone();
        strict_net.mode = SandboxMode::Strict;
        assert!(matches!(
            evaluate_plan(&caps, &strict_net, "demo.plug"),
            Err(SandboxError::PolicyRejected { .. })
        ));
    }

    #[test]
    fn windows_coarse_net_produces_dedicated_audit_kind() {
        let caps = windows_full_caps();
        let net_profile = SandboxProfile::builder()
            .network(NetworkPolicy::AllowEndpoints(vec![NetEndpointRule {
                host: "api.example.com".into(),
                port: Some(443),
            }]))
            .build();
        let dec = evaluate_plan(&caps, &net_profile, "demo.win").unwrap();
        assert!(dec.apply_os_sandbox);
        let audit = dec.fallback_audit.unwrap();
        assert_eq!(audit.kind, FallbackAuditKind::WindowsNetCoarseAllow);
        assert!(audit
            .format_message("proc", "demo.win")
            .contains("windows-proc-net-coarse-allow"));

        let mut strict_net = net_profile;
        strict_net.mode = SandboxMode::Strict;
        assert!(evaluate_plan(&caps, &strict_net, "demo.win").is_err());
    }
}
```

- [ ] **Step 6：实现 `crates/zpf-sandbox/src/command.rs`（含环境变量过滤、代理 env 注入与程序路径解析单测）**

```rust
//! 待沙箱化执行的外部命令描述（`SandboxCommand`）与环境变量/程序路径解析。

use std::collections::BTreeMap;
use std::ffi::{OsStr, OsString};
use std::path::{Path, PathBuf};

use crate::error::SandboxError;
use crate::profile::{NetworkPolicy, ProxyEndpoint, SandboxProfile};

/// 子进程标准流配置。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StdioMode {
    /// 管道捕获（由 `SandboxedChild::take_std*` 接管）。
    #[default]
    Piped,
    /// 重定向到空设备（`/dev/null` 或 `NUL`）。
    Null,
    /// 继承当前进程标准流（注意：Windows AppContainer 下仅当需要非隔离标准流时使用；受限子进程优先 `Piped`/`Null`）。
    Inherit,
}

/// Linux OS 沙箱施加时机。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LinuxApplyTiming {
    /// 默认：在 `fork()` 后、`execve()` 前的 `pre_exec` 钩子中零堆分配安装 Landlock + Seccomp（适用于任意外部命令）。
    #[default]
    PreExec,
    /// 由合作子进程（如 `zpf-plugin-host`）在预连接 UDS 后自行调用 `apply_to_current_process()` 安装（可拦截 `execve`）。
    ChildSelfApply,
}

/// 待在沙箱中执行的命令描述。
#[derive(Debug, Clone)]
pub struct SandboxCommand {
    /// 可执行程序路径或命令名。
    pub program: PathBuf,
    /// 命令行参数列表。
    pub args: Vec<OsString>,
    /// 本次命令附加的环境变量覆盖（优先级高于 `SandboxProfile.env_vars` 与白名单）。
    pub extra_env: Vec<(String, OsString)>,
    /// 标准输入模式（默认 `Piped`）。
    pub stdin: StdioMode,
    /// 标准输出模式（默认 `Piped`）。
    pub stdout: StdioMode,
    /// 标准错误模式（默认 `Piped`）。
    pub stderr: StdioMode,
    /// Linux 沙箱施加时机（默认 `PreExec`）。
    pub linux_timing: LinuxApplyTiming,
    /// Windows 特有：在启动 AppContainer 子进程前授予当前容器 SID 读写权限的本地内核句柄（如命名管道服务端句柄）。
    #[cfg(windows)]
    pub windows_grant_handles: Vec<usize>,
}

impl SandboxCommand {
    /// 基于程序路径构造默认命令（`stdin`/`stdout`/`stderr` 均为 `Piped`）。
    pub fn new(program: impl Into<PathBuf>) -> Self {
        Self {
            program: program.into(),
            args: Vec::new(),
            extra_env: Vec::new(),
            stdin: StdioMode::Piped,
            stdout: StdioMode::Piped,
            stderr: StdioMode::Piped,
            linux_timing: LinuxApplyTiming::PreExec,
            #[cfg(windows)]
            windows_grant_handles: Vec::new(),
        }
    }

    pub fn arg(mut self, arg: impl Into<OsString>) -> Self {
        self.args.push(arg.into());
        self
    }

    pub fn args<I, S>(mut self, args: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<OsString>,
    {
        self.args.extend(args.into_iter().map(Into::into));
        self
    }

    pub fn env(mut self, key: impl Into<String>, value: impl Into<OsString>) -> Self {
        self.extra_env.push((key.into(), value.into()));
        self
    }

    pub fn envs<I, K, V>(mut self, vars: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: Into<String>,
        V: Into<OsString>,
    {
        self.extra_env
            .extend(vars.into_iter().map(|(k, v)| (k.into(), v.into())));
        self
    }

    pub fn stdin(mut self, mode: StdioMode) -> Self {
        self.stdin = mode;
        self
    }

    pub fn stdout(mut self, mode: StdioMode) -> Self {
        self.stdout = mode;
        self
    }

    pub fn stderr(mut self, mode: StdioMode) -> Self {
        self.stderr = mode;
        self
    }

    pub fn linux_timing(mut self, timing: LinuxApplyTiming) -> Self {
        self.linux_timing = timing;
        self
    }

    /// Windows 专用：注册一个内核句柄（如本地命名管道），在启动 AppContainer 子进程前授予容器 SID 读写权限。
    #[cfg(windows)]
    pub fn windows_grant_kernel_handle(mut self, handle: std::os::windows::io::RawHandle) -> Self {
        self.windows_grant_handles.push(handle as usize);
        self
    }
}

/// 解析最终应注入子进程的完整环境变量表（默认强制清空继承环境，绝不泄露未授权宿主变量）。
///
/// 合并优先级（由低到高，后者覆盖前者）：
/// 1. `profile.env_whitelist` 从 `host_lookup` 提取的宿主变量；
/// 2. `NetworkPolicy::Proxy` 在 `inject_env == true` 时生成的标准代理环境变量与 `extra_env`；
/// 3. `profile.env_vars` 显式注入变量；
/// 4. `command.extra_env` 单次命令覆盖变量。
pub fn resolve_effective_env(
    profile: &SandboxProfile,
    command: &SandboxCommand,
    mut host_lookup: impl FnMut(&str) -> Option<OsString>,
) -> Vec<(String, OsString)> {
    let mut map: BTreeMap<String, OsString> = BTreeMap::new();

    for key in &profile.env_whitelist {
        if let Some(val) = host_lookup(key) {
            map.insert(key.clone(), val);
        }
    }

    if let NetworkPolicy::Proxy(proxy) = &profile.network {
        if proxy.inject_env {
            match &proxy.endpoint {
                ProxyEndpoint::LoopbackTcp { host, port } => {
                    let url = if host.contains(':') {
                        format!("http://[{host}]:{port}")
                    } else {
                        format!("http://{host}:{port}")
                    };
                    for k in [
                        "HTTP_PROXY",
                        "HTTPS_PROXY",
                        "ALL_PROXY",
                        "http_proxy",
                        "https_proxy",
                        "all_proxy",
                    ] {
                        map.insert(k.to_string(), OsString::from(&url));
                    }
                    if !proxy.no_proxy.is_empty() {
                        let joined = proxy.no_proxy.join(",");
                        map.insert("NO_PROXY".to_string(), OsString::from(&joined));
                        map.insert("no_proxy".to_string(), OsString::from(&joined));
                    }
                }
                ProxyEndpoint::UnixSocket { path } => {
                    map.insert(
                        "ZPF_SANDBOX_PROXY_SOCK".to_string(),
                        path.as_os_str().to_owned(),
                    );
                }
            }
            for (k, v) in &proxy.extra_env {
                map.insert(k.clone(), OsString::from(v));
            }
        }
    }

    for (k, v) in &profile.env_vars {
        map.insert(k.clone(), OsString::from(v));
    }

    for (k, v) in &command.extra_env {
        map.insert(k.clone(), v.clone());
    }

    map.into_iter().collect()
}

/// 将待启动程序解析为绝对路径（含符号链接 `canonicalize` 目标），供 OS 沙箱放行其自身执行。
pub fn resolve_program_paths(
    program: &Path,
    path_env: Option<&OsStr>,
) -> Result<(PathBuf, Vec<PathBuf>), SandboxError> {
    if program.as_os_str().is_empty() {
        return Err(SandboxError::InvalidProfile(
            "待执行程序路径不能为空".to_string(),
        ));
    }

    let primary = if program.is_absolute() {
        program.to_path_buf()
    } else if program.components().count() > 1 {
        std::path::absolute(program).map_err(|e| {
            SandboxError::InvalidProfile(format!(
                "无法规范化程序路径 `{}`: {e}",
                program.display()
            ))
        })?
    } else {
        // 裸命令名：在 PATH 中查找
        let mut found = None;
        if let Some(paths) = path_env {
            for dir in std::env::split_paths(paths) {
                let cand = dir.join(program);
                if cand.is_file() {
                    found = Some(cand);
                    break;
                }
            }
        }
        match found {
            Some(p) => p,
            None => {
                return Err(SandboxError::InvalidProfile(format!(
                    "在 PATH 中找不到可执行程序 `{}`",
                    program.display()
                )));
            }
        }
    };

    let mut all = vec![primary.clone()];
    if let Ok(canon) = std::fs::canonicalize(&primary) {
        if canon != primary {
            all.push(canon);
        }
    }
    Ok((primary, all))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::ProxyPolicy;

    #[test]
    fn env_resolution_enforces_whitelist_proxy_and_override_precedence() {
        let mut proxy = ProxyPolicy::loopback_tcp(18080, vec!["example.com".into()]);
        proxy.no_proxy = vec!["localhost".into(), "127.0.0.1".into()];
        proxy
            .extra_env
            .push(("PROXY_TOKEN".into(), "tok-1".into()));

        let profile = SandboxProfile::builder()
            .env_whitelist(["SAFE_A", "OVERRIDE_ME"])
            .env_var("OVERRIDE_ME", "from-profile")
            .env_var("CMD_OVERRIDE", "from-profile")
            .network(NetworkPolicy::Proxy(proxy))
            .build();
        let cmd = SandboxCommand::new("/bin/echo").env("CMD_OVERRIDE", "from-cmd");

        let resolved: BTreeMap<String, OsString> = resolve_effective_env(&profile, &cmd, |k| {
            match k {
                "SAFE_A" => Some(OsString::from("v1")),
                "OVERRIDE_ME" => Some(OsString::from("from-host")),
                "SECRET_API_KEY" => Some(OsString::from("must-not-leak")),
                _ => None,
            }
        })
        .into_iter()
        .collect();

        assert_eq!(resolved.get("SAFE_A"), Some(&OsString::from("v1")));
        assert!(
            !resolved.contains_key("SECRET_API_KEY"),
            "非白名单宿主变量绝不能泄露"
        );
        assert_eq!(
            resolved.get("OVERRIDE_ME"),
            Some(&OsString::from("from-profile"))
        );
        assert_eq!(
            resolved.get("CMD_OVERRIDE"),
            Some(&OsString::from("from-cmd"))
        );
        assert_eq!(
            resolved.get("HTTP_PROXY"),
            Some(&OsString::from("http://127.0.0.1:18080"))
        );
        assert_eq!(
            resolved.get("HTTPS_PROXY"),
            Some(&OsString::from("http://127.0.0.1:18080"))
        );
        assert_eq!(
            resolved.get("NO_PROXY"),
            Some(&OsString::from("localhost,127.0.0.1"))
        );
        assert_eq!(resolved.get("PROXY_TOKEN"), Some(&OsString::from("tok-1")));
    }

    #[test]
    fn uds_proxy_injects_socket_env_var() {
        let profile = SandboxProfile::builder()
            .network(NetworkPolicy::Proxy(ProxyPolicy::unix_socket(
                "/tmp/zpf-proxy.sock",
                vec![],
            )))
            .build();
        let cmd = SandboxCommand::new("/bin/echo");
        let resolved: BTreeMap<String, OsString> =
            resolve_effective_env(&profile, &cmd, |_| None)
                .into_iter()
                .collect();
        assert_eq!(
            resolved.get("ZPF_SANDBOX_PROXY_SOCK"),
            Some(&OsString::from("/tmp/zpf-proxy.sock"))
        );
        assert!(!resolved.contains_key("HTTP_PROXY"));
    }
}
```

- [ ] **Step 7：更新 `crates/zpf-sandbox/src/lib.rs` 导出已实现模块**

```rust
//! zpf 三平台操作系统级进程沙箱库（Linux Landlock+Seccomp / macOS `sandbox-exec` / Windows AppContainer+Job Object）。
//!
//! 既供框架进程外加载器（`zpf-loader-proc` / `zpf-plugin-host`）使用，也可被上层应用直接用于沙箱化任意外部命令。

pub mod capabilities;
pub mod command;
pub mod error;
pub mod profile;

pub use capabilities::{
    evaluate_plan, probe_uncached, supports, FallbackAudit, FallbackAuditKind,
    ProfileSupportReport, SandboxCapabilities, SandboxDecision,
};
pub use command::{
    resolve_effective_env, resolve_program_paths, LinuxApplyTiming, SandboxCommand, StdioMode,
};
pub use error::SandboxError;
pub use profile::{
    parse_net_endpoint, resolve_spawn_executable, validate_no_control_chars, NetEndpointRule,
    NetworkPolicy, ProcessPolicy, ProxyEndpoint, ProxyPolicy, ResourceLimits,
    SandboxFallbackPolicy, SandboxMode, SandboxProfile, SandboxProfileBuilder,
};
```

- [ ] **Step 8：运行单元测试与门禁检查并提交**

Run: `cargo test -p zpf-sandbox --lib && cargo fmt --all --check && cargo clippy -p zpf-sandbox --all-targets -- -D warnings`
Expected: PASS（`profile::tests`、`capabilities::tests`、`command::tests` 全部绿灯，零 clippy 告警）。

```bash
git add Cargo.toml Cargo.lock crates/zpf-sandbox
git commit -m "feat(sandbox): 建立 zpf-sandbox 核心策略、能力探测、命令与环境过滤模型"
```

---

### Task 3：跨平台策略生成器（Linux cBPF、macOS SBPL + Driver、Windows AppContainer/Job Plan）

**Files:**
- Create: `crates/zpf-sandbox/src/linux_bpf.rs`
- Create: `crates/zpf-sandbox/src/macos.rs`
- Create: `crates/zpf-sandbox/src/windows_plan.rs`
- Modify: `crates/zpf-sandbox/src/lib.rs`
- Test: `crates/zpf-sandbox/src/{linux_bpf,macos,windows_plan}.rs` 内全平台单元测试

**Interfaces:**
- Consumes: Task 2 产出的 `SandboxError`、`SandboxProfile`、`NetworkPolicy`、`ProxyEndpoint`、`ProcessPolicy`、`NetEndpointRule`、`ResourceLimits`。
- Produces:
  - `linux_bpf`: `SockFilter`、`SECCOMP_RET_KILL_PROCESS`、`SECCOMP_RET_ERRNO`、`SECCOMP_RET_ALLOW`、`build_seccomp_bpf_program(...) -> Vec<SockFilter>`
  - `macos`: `MacOsSandboxDriver` trait、`DefaultMacOsSandboxDriver`、`generate_macos_sbpl_profile(profile: &SandboxProfile, program_paths: &[PathBuf]) -> Result<String, SandboxError>`
  - `windows_plan`: `WIN_CAP_INTERNET_CLIENT`、`WIN_CAP_PRIVATE_NETWORK`、`WIN_JOB_UI_RESTRICTIONS_ALL`、`WindowsDaclAccess`、`WindowsDaclRule`、`WindowsSandboxPlan`、`generate_windows_sandbox_plan(subject: &str, program_paths: &[PathBuf], profile: &SandboxProfile) -> Result<WindowsSandboxPlan, SandboxError>`

- [ ] **Step 1：先在 `crates/zpf-sandbox/src/lib.rs` 声明模块并写失败测试引用**

在 `crates/zpf-sandbox/src/lib.rs` 中先挂载 `pub mod linux_bpf; pub mod macos; pub mod windows_plan;`（尚未创建对应文件），然后运行 `cargo test -p zpf-sandbox --lib` 确认红灯。

Run: `cargo test -p zpf-sandbox --lib`
Expected: FAIL，报错找不到 `linux_bpf.rs`、`macos.rs`、`windows_plan.rs`。

- [ ] **Step 2：实现 `crates/zpf-sandbox/src/linux_bpf.rs`（含跨平台内存 cBPF 解释器单元测试）**

```rust
//! Linux Seccomp Classic BPF 字节码生成器（跨平台可编译与单测，Linux 下送入 `seccomp` 系统调用）。

/// Linux Classic BPF 单条指令（对应 `struct sock_filter`）。
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

const BPF_LD: u16 = 0x00;
const BPF_W: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_JMP: u16 = 0x05;
const BPF_JEQ: u16 = 0x10;
const BPF_JGE: u16 = 0x30;
const BPF_JSET: u16 = 0x40;
const BPF_K: u16 = 0x00;
const BPF_RET: u16 = 0x06;

pub const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
pub const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
pub const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;

/// 生成拦截 `execve`/`fork`/`clone`（放行 `CLONE_THREAD` 线程创建）与未授权 IPv4/IPv6 套接字的 cBPF 指令序列。
///
/// - `block_execve`：是否在过滤器中拦截 `execve`/`execveat`。
///   - `CurrentProcess` 自装模式（如 `zpf-plugin-host`）且禁止派生子进程时设为 `true`；
///   - `PreExec` 通用命令模式必须设为 `false`，避免拦住即将启动目标程序的那次 `execve`，
///     此时依靠 `block_fork_clone = true` 禁止派生子进程，并依靠 Landlock `EXECUTE` 白名单限定可执行程序。
/// - `block_fork_clone`：是否拦截 `fork`/`vfork`/`clone3`(返回 `ENOSYS` 让 pthread 回退)/无 `CLONE_THREAD` 的 `clone`。
/// - `block_inet_socket`：是否拦截 `socket(AF_INET|AF_INET6)`（放行 `AF_UNIX`）。
#[allow(clippy::too_many_arguments)]
pub fn build_seccomp_bpf_program(
    expected_arch: u32,
    check_x32_bit: bool,
    block_execve: bool,
    block_fork_clone: bool,
    block_inet_socket: bool,
    sys_execve: u32,
    sys_execveat: u32,
    sys_fork: Option<u32>,
    sys_vfork: Option<u32>,
    sys_clone: u32,
    sys_clone3: u32,
    clone_thread_flag: u32,
    sys_socket: u32,
    af_inet: u32,
    af_inet6: u32,
    errno_eacces: u16,
    errno_enosys: u16,
) -> Vec<SockFilter> {
    let ret_eacces = SECCOMP_RET_ERRNO | u32::from(errno_eacces);
    let ret_enosys = SECCOMP_RET_ERRNO | u32::from(errno_enosys);

    let mut prog = Vec::with_capacity(32);

    // 1. 校验 seccomp_data.arch（offset = 4），防止 32 位兼容系统调用绕过编号表
    prog.push(SockFilter {
        code: BPF_LD | BPF_W | BPF_ABS,
        jt: 0,
        jf: 0,
        k: 4,
    });
    prog.push(SockFilter {
        code: BPF_JMP | BPF_JEQ | BPF_K,
        jt: 1,
        jf: 0,
        k: expected_arch,
    });
    prog.push(SockFilter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_KILL_PROCESS,
    });

    // 2. 加载 seccomp_data.nr（offset = 0）
    prog.push(SockFilter {
        code: BPF_LD | BPF_W | BPF_ABS,
        jt: 0,
        jf: 0,
        k: 0,
    });

    // x86_64 额外拦截 __X32_SYSCALL_BIT (0x4000_0000)
    if check_x32_bit {
        prog.push(SockFilter {
            code: BPF_JMP | BPF_JGE | BPF_K,
            jt: 0,
            jf: 1,
            k: 0x4000_0000,
        });
        prog.push(SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: ret_eacces,
        });
    }

    let push_deny_syscall = |prog: &mut Vec<SockFilter>, nr: u32, ret: u32| {
        prog.push(SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 0,
            jf: 1,
            k: nr,
        });
        prog.push(SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: ret,
        });
    };

    if block_execve {
        push_deny_syscall(&mut prog, sys_execve, ret_eacces);
        push_deny_syscall(&mut prog, sys_execveat, ret_eacces);
    }

    if block_fork_clone {
        if let Some(nr_fork) = sys_fork {
            push_deny_syscall(&mut prog, nr_fork, ret_eacces);
        }
        if let Some(nr_vfork) = sys_vfork {
            push_deny_syscall(&mut prog, nr_vfork, ret_eacces);
        }
        // clone3 返回 ENOSYS，使 glibc pthread_create 平滑回退到可检查 flags 的 clone
        push_deny_syscall(&mut prog, sys_clone3, ret_enosys);

        // clone：仅放行携带 CLONE_THREAD 的线程创建，拦截进程级 fork/clone
        prog.push(SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 0,
            jf: 4,
            k: sys_clone,
        });
        prog.push(SockFilter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: 16, // args[0] 低 32 位（小端序下 flags）
        });
        prog.push(SockFilter {
            code: BPF_JMP | BPF_JSET | BPF_K,
            jt: 1,
            jf: 0,
            k: clone_thread_flag,
        });
        prog.push(SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: ret_eacces,
        });
        prog.push(SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        });
    }

    if block_inet_socket {
        // socket(domain, ...)：拦截 AF_INET / AF_INET6，放行 AF_UNIX 等本地通信
        prog.push(SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 0,
            jf: 5,
            k: sys_socket,
        });
        prog.push(SockFilter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: 16, // args[0] 低 32 位（domain）
        });
        prog.push(SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 2,
            jf: 0,
            k: af_inet,
        });
        prog.push(SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 1,
            jf: 0,
            k: af_inet6,
        });
        prog.push(SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        });
        prog.push(SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: ret_eacces,
        });
    }

    prog.push(SockFilter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ALLOW,
    });

    prog
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 内存级 cBPF 解释器，用于在全平台上确定性验证 seccomp 字节码跳转逻辑。
    fn eval_bpf(prog: &[SockFilter], nr: u32, arch: u32, arg0_lo: u32) -> u32 {
        let mut pc = 0usize;
        let mut acc = 0u32;
        while pc < prog.len() {
            let insn = prog[pc];
            match insn.code {
                c if c == (BPF_LD | BPF_W | BPF_ABS) => {
                    acc = match insn.k {
                        0 => nr,
                        4 => arch,
                        16 => arg0_lo,
                        other => panic!("未知 seccomp_data 偏移 {other}"),
                    };
                    pc += 1;
                }
                c if c == (BPF_JMP | BPF_JEQ | BPF_K) => {
                    let step = if acc == insn.k { insn.jt } else { insn.jf };
                    pc += 1 + usize::from(step);
                }
                c if c == (BPF_JMP | BPF_JGE | BPF_K) => {
                    let step = if acc >= insn.k { insn.jt } else { insn.jf };
                    pc += 1 + usize::from(step);
                }
                c if c == (BPF_JMP | BPF_JSET | BPF_K) => {
                    let step = if (acc & insn.k) != 0 {
                        insn.jt
                    } else {
                        insn.jf
                    };
                    pc += 1 + usize::from(step);
                }
                c if c == (BPF_RET | BPF_K) => return insn.k,
                other => panic!("未知 BPF 指令码 {other:#x}"),
            }
        }
        panic!("BPF 程序未以 RET 结束");
    }

    #[test]
    fn self_apply_bpf_blocks_execve_fork_clone_and_inet_while_allowing_threads_and_unix() {
        let arch = 0xc000_003e;
        let prog = build_seccomp_bpf_program(
            arch,
            true,
            true,
            true,
            true,
            59,  // execve
            322, // execveat
            Some(57),
            Some(58),
            56,          // clone
            435,         // clone3
            0x0001_0000, // CLONE_THREAD
            41,          // socket
            2,           // AF_INET
            10,          // AF_INET6
            13,          // EACCES
            38,          // ENOSYS
        );
        let eacces = SECCOMP_RET_ERRNO | 13;
        let enosys = SECCOMP_RET_ERRNO | 38;

        assert_eq!(
            eval_bpf(&prog, 59, 0x4000_0003, 0),
            SECCOMP_RET_KILL_PROCESS
        );
        assert_eq!(eval_bpf(&prog, 0x4000_0000 | 59, arch, 0), eacces);
        assert_eq!(eval_bpf(&prog, 59, arch, 0), eacces);
        assert_eq!(eval_bpf(&prog, 322, arch, 0), eacces);
        assert_eq!(eval_bpf(&prog, 57, arch, 0), eacces);
        assert_eq!(eval_bpf(&prog, 58, arch, 0), eacces);
        assert_eq!(eval_bpf(&prog, 435, arch, 0), enosys);
        assert_eq!(eval_bpf(&prog, 56, arch, 17), eacces);
        assert_eq!(eval_bpf(&prog, 56, arch, 0x0001_0900), SECCOMP_RET_ALLOW);
        assert_eq!(eval_bpf(&prog, 41, arch, 2), eacces);
        assert_eq!(eval_bpf(&prog, 41, arch, 10), eacces);
        assert_eq!(eval_bpf(&prog, 41, arch, 1), SECCOMP_RET_ALLOW);
        assert_eq!(eval_bpf(&prog, 0, arch, 0), SECCOMP_RET_ALLOW);
    }

    #[test]
    fn pre_exec_bpf_allows_initial_execve_while_still_blocking_fork_and_inet() {
        let arch = 0xc000_003e;
        let prog = build_seccomp_bpf_program(
            arch,
            true,
            false, // PreExec 模式不拦 execve
            true,
            true,
            59,
            322,
            Some(57),
            Some(58),
            56,
            435,
            0x0001_0000,
            41,
            2,
            10,
            13,
            38,
        );
        let eacces = SECCOMP_RET_ERRNO | 13;

        assert_eq!(eval_bpf(&prog, 59, arch, 0), SECCOMP_RET_ALLOW);
        assert_eq!(eval_bpf(&prog, 322, arch, 0), SECCOMP_RET_ALLOW);
        assert_eq!(eval_bpf(&prog, 57, arch, 0), eacces);
        assert_eq!(eval_bpf(&prog, 56, arch, 17), eacces);
        assert_eq!(eval_bpf(&prog, 41, arch, 2), eacces);
        assert_eq!(eval_bpf(&prog, 41, arch, 1), SECCOMP_RET_ALLOW);
    }
}
```

- [ ] **Step 3：实现 `crates/zpf-sandbox/src/macos.rs` 的跨平台 SBPL 生成器、`MacOsSandboxDriver` 与完整单元测试**

（注：`spawn_macos` 执行路径将在 Task 4 中追加到本文件末尾，此处先实现全部跨平台策略层并通过三平台单测。）

```rust
//! macOS `sandbox-exec` 后端抽象与跨平台 SBPL 策略生成器（ADR-007 & ADR-023）。

use std::collections::BTreeSet;
use std::ffi::OsString;
use std::path::{Path, PathBuf};

use crate::error::SandboxError;
use crate::profile::{NetworkPolicy, ProcessPolicy, ProxyEndpoint, SandboxProfile};

/// macOS 进程沙箱后端抽象：将 `sandbox-exec` 隔离在此接口后，便于未来 Apple 移除该工具时平滑切换或降级（ADR-007）。
pub trait MacOsSandboxDriver: Send + Sync {
    /// 返回底层沙箱可执行文件路径（不可用时返回 `None`）。
    fn binary_path(&self) -> Option<PathBuf>;

    /// 将目标程序与参数包裹为沙箱受限命令（返回 `(包装二进制路径, 包装后参数列表)`）。
    fn build_wrapped_args(
        &self,
        profile: &SandboxProfile,
        program: &Path,
        program_paths: &[PathBuf],
        args: &[OsString],
    ) -> Result<(PathBuf, Vec<OsString>), SandboxError>;
}

/// 默认基于 `/usr/bin/sandbox-exec` 的 macOS 沙箱驱动实现。
#[derive(Debug, Clone, Copy, Default)]
pub struct DefaultMacOsSandboxDriver;

impl MacOsSandboxDriver for DefaultMacOsSandboxDriver {
    fn binary_path(&self) -> Option<PathBuf> {
        let p = PathBuf::from("/usr/bin/sandbox-exec");
        p.is_file().then_some(p)
    }

    fn build_wrapped_args(
        &self,
        profile: &SandboxProfile,
        program: &Path,
        program_paths: &[PathBuf],
        args: &[OsString],
    ) -> Result<(PathBuf, Vec<OsString>), SandboxError> {
        let sandbox_bin = self.binary_path().ok_or_else(|| {
            SandboxError::Unavailable("macOS `/usr/bin/sandbox-exec` 不可用".to_string())
        })?;
        let sbpl = generate_macos_sbpl_profile(profile, program_paths)?;
        let mut wrapped = Vec::with_capacity(args.len() + 3);
        wrapped.push(OsString::from("-p"));
        wrapped.push(OsString::from(sbpl));
        wrapped.push(program.as_os_str().to_owned());
        wrapped.extend(args.iter().cloned());
        Ok((sandbox_bin, wrapped))
    }
}

fn sbpl_escape_str(raw: &str) -> Result<String, SandboxError> {
    if raw.chars().any(|c| c.is_control()) {
        return Err(SandboxError::InvalidProfile(
            "SBPL 策略路径或主机名不能包含控制字符".to_string(),
        ));
    }
    let mut out = String::with_capacity(raw.len() + 2);
    out.push('"');
    for ch in raw.chars() {
        if ch == '\\' || ch == '"' {
            out.push('\\');
        }
        out.push(ch);
    }
    out.push('"');
    Ok(out)
}

fn sbpl_escape_path(path: &Path) -> Result<String, SandboxError> {
    let s = path.to_str().ok_or_else(|| {
        SandboxError::InvalidProfile(format!("沙箱路径不是合法 UTF-8: {}", path.display()))
    })?;
    // SBPL 按真实路径匹配。仅展开 macOS 固定系统别名，避免跟随不可信软链。
    if path.starts_with("/var") || path.starts_with("/tmp") {
        return sbpl_escape_str(&format!("/private{s}"));
    }
    sbpl_escape_str(s)
}

/// 根据 [`SandboxProfile`] 与目标可执行文件路径列表生成 macOS `sandbox-exec` SBPL 策略文本（跨平台纯函数）。
pub fn generate_macos_sbpl_profile(
    profile: &SandboxProfile,
    program_paths: &[PathBuf],
) -> Result<String, SandboxError> {
    profile.validate()?;

    let mut lines = vec![
        "(version 1)".to_string(),
        "(deny default)".to_string(),
        "(allow process-info* (target self))".to_string(),
        "(allow sysctl-read)".to_string(),
        "(allow mach-lookup)".to_string(),
        // macOS dyld 在加载进程前打开根目录。精确匹配目录本身，绝不授权任何子路径。
        r#"(allow file-read-data (literal "/"))"#.into(),
        // 路径解析需要读取系统别名本身的元数据，子路径仍按下方白名单匹配。
        r#"(allow file-read-metadata (literal "/var"))"#.into(),
        r#"(allow file-read-metadata (literal "/tmp"))"#.into(),
        r#"(allow file-read-metadata (literal "/private"))"#.into(),
    ];

    if let Some(wd) = &profile.working_dir {
        lines.push(format!(
            "(allow file-read-metadata (literal {}))",
            sbpl_escape_path(wd)?
        ));
    }

    lines.push("(allow file-read*".to_string());
    for sys_sub in [
        "/usr/lib",
        "/System/Library",
        "/Library/Preferences",
        "/private/var/db/timezone",
    ] {
        lines.push(format!("  (subpath {})", sbpl_escape_str(sys_sub)?));
    }
    for dev_lit in ["/dev/null", "/dev/zero", "/dev/urandom", "/dev/random"] {
        lines.push(format!("  (literal {})", sbpl_escape_str(dev_lit)?));
    }

    // 合并目标程序路径与额外可执行/动态库路径（去重）
    let mut exec_literals = BTreeSet::new();
    for p in program_paths.iter().chain(profile.exec_paths.iter()) {
        exec_literals.insert(p.clone());
    }
    for p in &exec_literals {
        lines.push(format!("  (literal {})", sbpl_escape_path(p)?));
    }
    lines.push(")".to_string());
    lines.push("(allow file-write* (literal \"/dev/null\"))".to_string());

    // 放行目标程序与显式 exec_paths 自身执行权限（供 sandbox-exec 拉起目标进程本体）
    for p in &exec_literals {
        lines.push(format!(
            "(allow process-exec (literal {}))",
            sbpl_escape_path(p)?
        ));
    }

    // 授权只读路径
    for ro in &profile.read_paths {
        let esc = sbpl_escape_path(ro)?;
        lines.push(format!("(allow file-read* (subpath {esc}))"));
    }

    // 授权读写路径
    for rw in &profile.write_paths {
        let esc = sbpl_escape_path(rw)?;
        lines.push(format!("(allow file-read* file-write* (subpath {esc}))"));
    }

    // 本地 Unix 域套接字连接权限（含 ZPP UDS 与 UDS 代理端点；绝不放行 network-inbound）
    for uds in profile.all_unix_sockets() {
        let esc = sbpl_escape_path(&uds)?;
        lines.push(format!("(allow file-read* file-write* (literal {esc}))"));
        lines.push(format!("(allow network-outbound (literal {esc}))"));
    }

    // 子进程派生策略
    match &profile.process_policy {
        ProcessPolicy::Deny => {}
        ProcessPolicy::AllowList(bins) => {
            if !bins.is_empty() {
                lines.push("(allow process-fork)".to_string());
                for bin in bins {
                    let esc = sbpl_escape_path(bin)?;
                    lines.push(format!("(allow file-read* (literal {esc}))"));
                    lines.push(format!("(allow process-exec (literal {esc}))"));
                }
            }
        }
        ProcessPolicy::AllowAll => {
            lines.push("(allow process-fork)".to_string());
            lines.push("(allow process-exec*)".to_string());
            // 允许读取标准系统可执行目录，确保 /bin/sh 等子命令可以执行外部系统工具（不放行用户主目录或 /etc）
            for bin_dir in [
                "/bin",
                "/usr/bin",
                "/sbin",
                "/usr/sbin",
                "/usr/local/bin",
                "/opt/homebrew/bin",
            ] {
                lines.push(format!(
                    "(allow file-read* (subpath {}))",
                    sbpl_escape_str(bin_dir)?
                ));
            }
        }
    }

    // 出站网络控制（ADR-010：严禁生成任何 network-inbound / bind 规则）
    match &profile.network {
        NetworkPolicy::None => {}
        NetworkPolicy::LoopbackOnly { ports } => {
            if ports.is_empty() {
                lines.push(r#"(allow network-outbound (remote tcp "localhost:*"))"#.to_string());
            } else {
                for port in ports {
                    let ep = sbpl_escape_str(&format!("localhost:{port}"))?;
                    lines.push(format!("(allow network-outbound (remote tcp {ep}))"));
                }
            }
        }
        NetworkPolicy::Proxy(proxy) => match &proxy.endpoint {
            ProxyEndpoint::UnixSocket { .. } => {
                // UDS 代理端点已由上方 all_unix_sockets() 放行，绝不放行任何 TCP/UDP/DNS
            }
            ProxyEndpoint::LoopbackTcp { port, .. } => {
                let ep = sbpl_escape_str(&format!("localhost:{port}"))?;
                lines.push(format!("(allow network-outbound (remote tcp {ep}))"));
            }
        },
        NetworkPolicy::AllowEndpoints(rules) => {
            if !rules.is_empty() {
                // 仅通配主机需要远端名称解析，本机授权不开放外部 DNS。
                if rules.iter().any(|rule| rule.host == "*") {
                    lines.push(
                        "(allow network-outbound (literal \"/private/var/run/mDNSResponder\"))"
                            .to_string(),
                    );
                    lines.push("(allow network-outbound (remote udp \"*:53\"))".to_string());
                }
                for rule in rules {
                    let port_part = match rule.port {
                        Some(p) => p.to_string(),
                        None => "*".to_string(),
                    };
                    let host_part = match rule.host.as_str() {
                        host @ ("*" | "localhost") => host,
                        other => {
                            return Err(SandboxError::UnsupportedNetworkTarget(format!(
                                "macOS SBPL 无法精确表示主机 `{other}`，仅支持 localhost 或显式通配主机 `*`"
                            )));
                        }
                    };
                    let endpoint = sbpl_escape_str(&format!("{host_part}:{port_part}"))?;
                    lines.push(format!("(allow network-outbound (remote tcp {endpoint}))"));
                }
            }
        }
    }

    Ok(lines.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profile::{NetEndpointRule, ProxyPolicy};

    #[test]
    fn macos_sbpl_enforces_least_privilege_proxy_and_blocks_injection() {
        let profile = SandboxProfile::builder()
            .exec_path("/opt/plugins/libdemo.dylib")
            .read_path("/work/ro")
            .write_path("/var/zpf/plugins/demo")
            .unix_socket_path("/var/zpf/run/zpp-1.sock")
            .process_policy(ProcessPolicy::AllowList(vec![PathBuf::from("/bin/echo")]))
            .network(NetworkPolicy::AllowEndpoints(vec![
                NetEndpointRule {
                    host: "localhost".into(),
                    port: Some(443),
                },
                NetEndpointRule {
                    host: "*".into(),
                    port: None,
                },
            ]))
            .build();
        let prog = [PathBuf::from("/opt/bin/zpf-plugin-host")];
        let sbpl = generate_macos_sbpl_profile(&profile, &prog).unwrap();

        assert!(sbpl.contains("(deny default)"));
        assert!(!sbpl.contains("network-inbound"), "严禁放行入站监听");
        assert!(sbpl.contains("(allow file-read* (subpath \"/work/ro\"))"));
        assert!(sbpl.contains(
            "(allow file-read* file-write* (subpath \"/private/var/zpf/plugins/demo\"))"
        ));
        assert!(sbpl.contains("(allow process-fork)"));
        assert!(sbpl.contains("(allow process-exec (literal \"/bin/echo\"))"));
        assert!(!sbpl.contains("(allow process-exec*)"));
        assert!(sbpl.contains("(allow network-outbound (remote tcp \"localhost:443\"))"));
        assert!(sbpl.contains("(allow network-outbound (remote tcp \"*:*\"))"));
        assert!(sbpl
            .contains(r#"(allow network-outbound (literal "/private/var/zpf/run/zpp-1.sock"))"#));

        for (input, expected) in [
            ("/tmp", "\"/private/tmp\""),
            ("/var", "\"/private/var\""),
            ("/tmp-other", "\"/tmp-other\""),
            ("/variant", "\"/variant\""),
        ] {
            assert_eq!(sbpl_escape_path(Path::new(input)).unwrap(), expected);
        }

        // LoopbackOnly 不放行 DNS / mDNSResponder
        let lo_profile = SandboxProfile::builder()
            .network(NetworkPolicy::LoopbackOnly { ports: vec![8080] })
            .build();
        let lo_sbpl = generate_macos_sbpl_profile(&lo_profile, &prog).unwrap();
        assert!(lo_sbpl.contains(r#"(allow network-outbound (remote tcp "localhost:8080"))"#));
        assert!(!lo_sbpl.contains("remote udp"));
        assert!(!lo_sbpl.contains("mDNSResponder"));

        // UDS 代理不放行任何 TCP/UDP/DNS
        let uds_proxy = SandboxProfile::builder()
            .network(NetworkPolicy::Proxy(ProxyPolicy::unix_socket(
                "/tmp/proxy.sock",
                vec!["api.example.com".into()],
            )))
            .build();
        let uds_sbpl = generate_macos_sbpl_profile(&uds_proxy, &prog).unwrap();
        assert!(uds_sbpl.contains(r#"(allow network-outbound (literal "/private/tmp/proxy.sock"))"#));
        assert!(!uds_sbpl.contains("remote tcp"));
        assert!(!uds_sbpl.contains("remote udp"));

        // LoopbackTcp 代理仅放行指定回环端口
        let tcp_proxy = SandboxProfile::builder()
            .network(NetworkPolicy::Proxy(ProxyPolicy::loopback_tcp(
                18080,
                vec!["api.example.com".into()],
            )))
            .build();
        let tcp_sbpl = generate_macos_sbpl_profile(&tcp_proxy, &prog).unwrap();
        assert!(tcp_sbpl.contains(r#"(allow network-outbound (remote tcp "localhost:18080"))"#));
        assert!(!tcp_sbpl.contains("mDNSResponder"));

        // AllowAll 放行标准系统二进制目录的 file-read*，不放行根目录递归读取
        let shell_profile = SandboxProfile::builder()
            .process_policy(ProcessPolicy::AllowAll)
            .build();
        let shell_sbpl =
            generate_macos_sbpl_profile(&shell_profile, &[PathBuf::from("/bin/sh")]).unwrap();
        assert!(shell_sbpl.contains("(allow process-exec*)"));
        assert!(shell_sbpl.contains(r#"(allow file-read* (subpath "/bin"))"#));
        assert!(shell_sbpl.contains(r#"(allow file-read* (subpath "/usr/bin"))"#));
        assert!(!shell_sbpl.contains(r#"(subpath "/")"#));

        // 拒绝具体域名与纯数字 IP，避免静默扩大授权
        for host in ["api.example.com", "127.0.0.1", "::1"] {
            let unsupported = SandboxProfile::builder()
                .network(NetworkPolicy::AllowEndpoints(vec![NetEndpointRule {
                    host: host.into(),
                    port: Some(443),
                }]))
                .build();
            assert!(matches!(
                generate_macos_sbpl_profile(&unsupported, &prog),
                Err(SandboxError::UnsupportedNetworkTarget(_))
            ));
        }

        // 控制字符注入被拒绝
        let bad = SandboxProfile::builder()
            .read_path("/tmp/evil\"\n(allow default)")
            .build();
        assert!(generate_macos_sbpl_profile(&bad, &prog).is_err());
    }
}
```

- [ ] **Step 4：实现 `crates/zpf-sandbox/src/windows_plan.rs`（跨平台可单测 Windows AppContainer + Job Object 策略计划生成器）**

```rust
//! Windows AppContainer + Job Object 执行计划模型与确定性生成器（跨平台可单测，ADR-007 & ADR-023）。

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::error::SandboxError;
use crate::profile::{NetworkPolicy, ProcessPolicy, ProxyEndpoint, SandboxProfile};

/// Windows AppContainer 出站客户端网络 Well-Known Capability SID（`internetClient`）。
pub const WIN_CAP_INTERNET_CLIENT: &str = "S-1-15-3-1";
/// Windows AppContainer 局域网/内网访问 Well-Known Capability SID（`privateNetworkClientServer`）。
pub const WIN_CAP_PRIVATE_NETWORK: &str = "S-1-15-3-3";

/// Windows Job Object 默认 UI 隔离掩码（隔离剪贴板、桌面切换、全局原子表、显示与系统参数、关机权限）。
pub const WIN_JOB_UI_RESTRICTIONS_ALL: u32 = 0x0000_00FF;

/// Windows 文件/目录显式 DACL 授予级别。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum WindowsDaclAccess {
    /// 只读与可执行（`GENERIC_READ | GENERIC_EXECUTE`）。
    ReadExecute,
    /// 完全读写与修改（`GENERIC_ALL`）。
    ReadWriteModify,
}

/// 单条目标路径对 AppContainer SID 的显式 DACL 规则。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsDaclRule {
    pub path: PathBuf,
    pub access: WindowsDaclAccess,
}

/// 跨平台可检验的 Windows 沙箱执行计划（AppContainer + Job Object）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WindowsSandboxPlan {
    /// AppContainer 容器唯一名称（满足 Win32 `<= 64` 字符及合法字符集约束）。
    pub container_name: String,
    /// AppContainer 显示名称。
    pub display_name: String,
    /// 按最小权限去重合并后的路径 DACL 授予表（同路径读写优先于只读）。
    pub dacl_rules: Vec<WindowsDaclRule>,
    /// 附加的 AppContainer Capability SID 列表：禁网时为空，允许 IP 出站时附加客户端出站能力。
    pub capability_sids: Vec<&'static str>,
    /// 当非空网络触发粗粒度整体放行时，附带 ADR-007 规定的警告说明。
    pub net_coarse_allow_warning: Option<String>,
    /// Job Object 关闭时自动终止关联进程树（防孤儿进程）。
    pub job_kill_on_close: bool,
    /// Job Object 最大活跃进程数限制：`ProcessPolicy::Deny` 时强制设为 `Some(1)` 阻止 `CreateProcess`。
    pub job_active_process_limit: Option<u32>,
    /// Job Object 整棵进程树内存上限（字节）。
    pub job_memory_limit: Option<usize>,
    /// Job Object 整棵进程树 CPU 用户态时间上限（单位：100 纳秒）。
    pub job_cpu_time_limit_100ns: Option<i64>,
    /// Job Object 基础 UI 隔离标志位。
    pub job_ui_restrictions: u32,
}

fn fnv1a_64_pair(a: &str, b: &str) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for byte in a.as_bytes().iter().chain([&0xff]).chain(b.as_bytes()) {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(0x0100_0000_01b3);
    }
    hash
}

fn validate_windows_path(path: &Path, field: &str) -> Result<(), SandboxError> {
    let s = path.to_str().ok_or_else(|| {
        SandboxError::InvalidProfile(format!("Windows 沙箱路径 `{field}` 不是合法 UTF-8"))
    })?;
    if s.is_empty() || s.chars().any(|c| c.is_control()) {
        return Err(SandboxError::InvalidProfile(format!(
            "Windows 沙箱路径 `{field}` 不能为空或包含控制字符"
        )));
    }
    Ok(())
}

/// 根据 [`SandboxProfile`] 与目标程序路径生成确定性的 Windows AppContainer + Job Object 执行计划。
pub fn generate_windows_sandbox_plan(
    subject: &str,
    program_paths: &[PathBuf],
    profile: &SandboxProfile,
) -> Result<WindowsSandboxPlan, SandboxError> {
    profile.validate()?;
    let label = profile.sandbox_id.as_deref().unwrap_or(subject);
    let anchor = program_paths
        .first()
        .or_else(|| profile.exec_paths.first())
        .map(|p| p.to_string_lossy().into_owned())
        .unwrap_or_default();
    let digest = fnv1a_64_pair(label, &anchor);
    let short_prefix: String = label
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '.' || *c == '-')
        .take(24)
        .collect();
    let container_name = if short_prefix.is_empty() {
        format!("zpf.sbx.{digest:016x}")
    } else {
        format!(
            "zpf.sbx.{}.{digest:016x}",
            short_prefix.to_ascii_lowercase()
        )
    };

    let mut rule_map: BTreeMap<PathBuf, WindowsDaclAccess> = BTreeMap::new();
    let mut upsert_rule = |p: &Path, access: WindowsDaclAccess| {
        let entry = rule_map
            .entry(p.to_path_buf())
            .or_insert(WindowsDaclAccess::ReadExecute);
        if access > *entry {
            *entry = access;
        }
    };

    for p in program_paths {
        validate_windows_path(p, "program")?;
        upsert_rule(p, WindowsDaclAccess::ReadExecute);
    }
    for p in &profile.exec_paths {
        validate_windows_path(p, "exec_paths")?;
        upsert_rule(p, WindowsDaclAccess::ReadExecute);
    }
    for ro in &profile.read_paths {
        validate_windows_path(ro, "read_paths")?;
        upsert_rule(ro, WindowsDaclAccess::ReadExecute);
    }
    if let ProcessPolicy::AllowList(bins) = &profile.process_policy {
        for bin in bins {
            validate_windows_path(bin, "process_policy")?;
            upsert_rule(bin, WindowsDaclAccess::ReadExecute);
        }
    }
    if let Some(wd) = &profile.working_dir {
        validate_windows_path(wd, "working_dir")?;
        upsert_rule(wd, WindowsDaclAccess::ReadExecute);
    }
    for rw in &profile.write_paths {
        validate_windows_path(rw, "write_paths")?;
        upsert_rule(rw, WindowsDaclAccess::ReadWriteModify);
    }

    let dacl_rules = rule_map
        .into_iter()
        .map(|(path, access)| WindowsDaclRule { path, access })
        .collect();

    let (capability_sids, net_coarse_allow_warning) = match &profile.network {
        NetworkPolicy::None => (Vec::new(), None),
        NetworkPolicy::Proxy(p) if matches!(p.endpoint, ProxyEndpoint::UnixSocket { .. }) => {
            (Vec::new(), None)
        }
        NetworkPolicy::AllowEndpoints(rules) if rules.is_empty() => (Vec::new(), None),
        other => {
            let desc = match other {
                NetworkPolicy::LoopbackOnly { ports } => format!("loopback:{ports:?}"),
                NetworkPolicy::Proxy(p) => match &p.endpoint {
                    ProxyEndpoint::LoopbackTcp { host, port } => format!("proxy:{host}:{port}"),
                    ProxyEndpoint::UnixSocket { path } => format!("proxy:uds:{}", path.display()),
                },
                NetworkPolicy::AllowEndpoints(rules) => rules
                    .iter()
                    .map(|r| match r.port {
                        Some(p) => format!("{}:{p}", r.host),
                        None => format!("{}:*", r.host),
                    })
                    .collect::<Vec<_>>()
                    .join(","),
                NetworkPolicy::None => String::new(),
            };
            let warn = format!(
                "windows-sandbox-net-coarse-allow subject={label} requested=[{desc}] action=allow-all-outbound"
            );
            (
                vec![WIN_CAP_INTERNET_CLIENT, WIN_CAP_PRIVATE_NETWORK],
                Some(warn),
            )
        }
    };

    let job_active_process_limit = match &profile.process_policy {
        ProcessPolicy::Deny => Some(1),
        ProcessPolicy::AllowList(_) | ProcessPolicy::AllowAll => profile.limits.max_processes,
    };
    let job_memory_limit = profile
        .limits
        .max_memory_bytes
        .and_then(|b| usize::try_from(b).ok());
    let job_cpu_time_limit_100ns = profile
        .limits
        .max_cpu_time
        .map(|d| i64::try_from(d.as_nanos() / 100).unwrap_or(i64::MAX).max(1));

    Ok(WindowsSandboxPlan {
        display_name: format!("ZPF Sandbox ({container_name})"),
        container_name,
        dacl_rules,
        capability_sids,
        net_coarse_allow_warning,
        job_kill_on_close: profile.limits.kill_on_drop,
        job_active_process_limit,
        job_memory_limit,
        job_cpu_time_limit_100ns,
        job_ui_restrictions: WIN_JOB_UI_RESTRICTIONS_ALL,
    })
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::*;
    use crate::profile::{NetEndpointRule, ResourceLimits};

    #[test]
    fn windows_plan_dedups_dacl_maps_resource_limits_and_audits_coarse_net() {
        let strict_profile = SandboxProfile::builder()
            .exec_path(r"C:\zpf\plugins\echo_provider.dll")
            .read_paths([r"C:\zpf\workspace", r"C:\zpf\data"])
            .write_path(r"C:\zpf\data")
            .working_dir(r"C:\zpf\data")
            .limits(ResourceLimits {
                max_memory_bytes: Some(128 * 1024 * 1024),
                max_cpu_time: Some(Duration::from_secs(10)),
                max_processes: Some(8), // Deny 模式下必须被强制收紧为 1
                ..Default::default()
            })
            .sandbox_id("demo.win-plug@1.0.0#7q3kx2ab")
            .build();

        let prog = [PathBuf::from(r"C:\zpf\bin\zpf-plugin-host.exe")];
        let plan1 = generate_windows_sandbox_plan("demo.win", &prog, &strict_profile).unwrap();
        assert!(plan1.container_name.starts_with("zpf.sbx.demo.win-plug"));
        assert!(plan1.container_name.len() <= 64);
        assert!(plan1.capability_sids.is_empty());
        assert!(plan1.net_coarse_allow_warning.is_none());
        assert_eq!(plan1.job_active_process_limit, Some(1));
        assert_eq!(plan1.job_memory_limit, Some(128 * 1024 * 1024));
        assert_eq!(plan1.job_cpu_time_limit_100ns, Some(100_000_000));
        assert!(plan1.job_kill_on_close);
        let data_rule = plan1
            .dacl_rules
            .iter()
            .find(|r| r.path == Path::new(r"C:\zpf\data"))
            .unwrap();
        assert_eq!(data_rule.access, WindowsDaclAccess::ReadWriteModify);

        // 允许子进程且配置非空网络时：按 limits.max_processes 限流，并附带粗粒度告警
        let net_profile = SandboxProfile::builder()
            .write_path(r"C:\zpf\data")
            .process_policy(ProcessPolicy::AllowAll)
            .network(NetworkPolicy::AllowEndpoints(vec![NetEndpointRule {
                host: "api.example.com".into(),
                port: Some(443),
            }]))
            .limits(ResourceLimits {
                max_processes: Some(4),
                ..Default::default()
            })
            .build();
        let plan2 = generate_windows_sandbox_plan("demo.net", &prog, &net_profile).unwrap();
        assert_eq!(
            plan2.capability_sids,
            vec![WIN_CAP_INTERNET_CLIENT, WIN_CAP_PRIVATE_NETWORK]
        );
        assert!(plan2
            .net_coarse_allow_warning
            .as_deref()
            .unwrap()
            .contains("windows-sandbox-net-coarse-allow"));
        assert_eq!(plan2.job_active_process_limit, Some(4));

        // 含 NUL 控制字符的路径被拒绝
        let bad = SandboxProfile::builder()
            .exec_path("C:\\zpf\\bad\0path.dll")
            .build();
        assert!(generate_windows_sandbox_plan("demo.bad", &prog, &bad).is_err());
    }
}
```

- [ ] **Step 5：更新 `crates/zpf-sandbox/src/lib.rs` 重导出策略生成器公共符号**

在 `crates/zpf-sandbox/src/lib.rs` 中补充：

```rust
pub mod linux_bpf;
pub mod macos;
pub mod windows_plan;

pub use linux_bpf::{
    build_seccomp_bpf_program, SockFilter, SECCOMP_RET_ALLOW, SECCOMP_RET_ERRNO,
    SECCOMP_RET_KILL_PROCESS,
};
pub use macos::{generate_macos_sbpl_profile, DefaultMacOsSandboxDriver, MacOsSandboxDriver};
pub use windows_plan::{
    generate_windows_sandbox_plan, WindowsDaclAccess, WindowsDaclRule, WindowsSandboxPlan,
    WIN_CAP_INTERNET_CLIENT, WIN_CAP_PRIVATE_NETWORK, WIN_JOB_UI_RESTRICTIONS_ALL,
};
```

- [ ] **Step 6：运行测试、门禁并提交**

Run: `cargo test -p zpf-sandbox --lib && cargo fmt --all --check && cargo clippy -p zpf-sandbox --all-targets -- -D warnings`
Expected: PASS（`linux_bpf::tests`、`macos::tests`、`windows_plan::tests` 等全部绿灯）。

```bash
git add crates/zpf-sandbox
git commit -m "feat(sandbox): 实现三平台跨平台可单测沙箱策略生成器（cBPF/SBPL/Windows Plan）"
```

---

### Task 4：三平台执行引擎、统一子进程句柄（`SandboxedChild`）与外部命令沙箱集成测试

**Files:**
- Modify: `crates/zpf-sandbox/src/command.rs`（追加 `#[cfg(unix)] pub(crate) mod unix_rlimit` 资源限制预备器）
- Create: `crates/zpf-sandbox/src/child.rs`
- Create: `crates/zpf-sandbox/src/linux.rs`
- Modify: `crates/zpf-sandbox/src/macos.rs`（追加 `#[cfg(target_os = "macos")] pub(crate) async fn spawn_macos`）
- Create: `crates/zpf-sandbox/src/windows.rs`
- Modify: `crates/zpf-sandbox/src/capabilities.rs`（将 `probe_uncached()` 接通三平台真实探针）
- Modify: `crates/zpf-sandbox/src/lib.rs`（挂载并公开 `child`、`spawn()`、`apply_to_current_process()`）
- Create: `crates/zpf-sandbox/examples/sandbox_test_probe.rs`
- Test: `crates/zpf-sandbox/tests/sandbox_spawn.rs`

**Interfaces:**
- Consumes: Task 2–3 产出的全部策略模型、能力评估与三平台策略生成器。
- Produces:
  - `child`: `SandboxedChild`（`pid()`、`take_stdin()`、`take_stdout()`、`take_stderr()`、`wait()`、`try_wait()`、`wait_with_output()`、`terminate()`、`start_kill()`、`kill()`、`audit_warning()`、`sandbox_applied()`）、`ChildStdin`（`AsyncWrite + Unpin + Send`）、`ChildStdout`/`ChildStderr`（`AsyncRead + Unpin + Send`）、`ExitStatus`、`SandboxedOutput`
  - `pub async fn spawn(command: &SandboxCommand, profile: &SandboxProfile) -> Result<SandboxedChild, SandboxError>`
  - `pub fn apply_to_current_process(profile: &SandboxProfile) -> Result<(), SandboxError>`

- [ ] **Step 1：先创建失败集成测试 `crates/zpf-sandbox/tests/sandbox_spawn.rs` 与探针 `crates/zpf-sandbox/examples/sandbox_test_probe.rs`**

创建 `crates/zpf-sandbox/examples/sandbox_test_probe.rs`（纯标准库，零额外依赖，支持三平台端到端探测）：

```rust
//! `zpf-sandbox` 集成测试专用跨平台探针可执行程序（仅使用 Rust 标准库）。

use std::env;
use std::fs;
use std::io::{self, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::process::{Command, ExitCode};
use std::time::Duration;

fn is_permission_denied(err: &io::Error) -> bool {
    let win_denied = cfg!(windows) && matches!(err.raw_os_error(), Some(5 | 1816 | 10013));
    err.kind() == ErrorKind::PermissionDenied || win_denied
}

fn exit_io(op: &str, err: io::Error) -> ExitCode {
    eprintln!("{op}: {err}");
    if is_permission_denied(&err) {
        ExitCode::from(13) // 约定 13 表示被 OS 沙箱权限拒绝
    } else {
        ExitCode::from(1)
    }
}

fn main() -> ExitCode {
    let mut args = env::args().skip(1);
    let Some(cmd) = args.next() else {
        eprintln!("缺少子命令");
        return ExitCode::from(2);
    };

    match cmd.as_str() {
        "read" => {
            let path = args.next().expect("缺少路径");
            match fs::read(&path) {
                Ok(bytes) => {
                    let _ = io::stdout().write_all(&bytes);
                    ExitCode::SUCCESS
                }
                Err(e) => exit_io("read", e),
            }
        }
        "write" => {
            let path = args.next().expect("缺少路径");
            let data = args.next().unwrap_or_default();
            match fs::write(&path, data.as_bytes()) {
                Ok(()) => ExitCode::SUCCESS,
                Err(e) => exit_io("write", e),
            }
        }
        "env" => {
            let key = args.next().expect("缺少环境变量名");
            match env::var(&key) {
                Ok(val) => {
                    print!("{val}");
                    ExitCode::SUCCESS
                }
                Err(_) => ExitCode::from(3),
            }
        }
        "cwd" => match env::current_dir() {
            Ok(dir) => {
                print!("{}", dir.display());
                ExitCode::SUCCESS
            }
            Err(e) => exit_io("cwd", e),
        },
        "tcp-connect" => {
            let port: u16 = args.next().expect("缺少端口").parse().expect("端口非法");
            let addr = SocketAddr::from(([127, 0, 0, 1], port));
            match TcpStream::connect_timeout(&addr, Duration::from_secs(2)) {
                Ok(_) => {
                    print!("connected");
                    ExitCode::SUCCESS
                }
                Err(e) => exit_io("tcp-connect", e),
            }
        }
        "tcp-bind" => match TcpListener::bind("127.0.0.1:0") {
            Ok(_) => {
                print!("bound");
                ExitCode::SUCCESS
            }
            Err(e) => exit_io("tcp-bind", e),
        },
        "uds-connect" => {
            #[cfg(unix)]
            {
                let path = args.next().expect("缺少 UDS 路径");
                match std::os::unix::net::UnixStream::connect(&path) {
                    Ok(mut stream) => {
                        let _ = stream.write_all(b"ping");
                        let mut buf = [0u8; 4];
                        let _ = stream.read(&mut buf);
                        print!("uds-ok");
                        ExitCode::SUCCESS
                    }
                    Err(e) => exit_io("uds-connect", e),
                }
            }
            #[cfg(not(unix))]
            {
                ExitCode::from(4)
            }
        }
        "spawn" => {
            let prog = args.next().expect("缺少目标命令");
            let rest: Vec<String> = args.collect();
            match Command::new(&prog).args(&rest).output() {
                Ok(out) if out.status.success() => {
                    let _ = io::stdout().write_all(&out.stdout);
                    ExitCode::SUCCESS
                }
                Ok(out) => {
                    eprintln!(
                        "spawn 子命令退出 {:?}: {}",
                        out.status.code(),
                        String::from_utf8_lossy(&out.stderr)
                    );
                    ExitCode::from(13)
                }
                Err(e) => exit_io("spawn", e),
            }
        }
        "sleep" => {
            let ms: u64 = args.next().unwrap_or_else(|| "5000".into()).parse().unwrap_or(5000);
            std::thread::sleep(Duration::from_millis(ms));
            ExitCode::SUCCESS
        }
        other => {
            eprintln!("未知探针子命令: {other}");
            ExitCode::from(2)
        }
    }
}
```

创建 `crates/zpf-sandbox/tests/sandbox_spawn.rs`：

```rust
//! `zpf-sandbox` 面向任意外部命令的端到端集成测试（文件隔离、网络与 UDS 代理、子进程限制、环境变量白名单、工作目录、进程树回收）。

use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::OnceLock;
use std::time::Duration;

use zpf_sandbox::{
    spawn, supports, NetworkPolicy, ProcessPolicy, ProxyPolicy, ResourceLimits, SandboxCommand,
    SandboxError, SandboxMode, SandboxProfile, StdioMode,
};

fn workspace_root() -> PathBuf {
    let start = Path::new(env!("CARGO_MANIFEST_DIR"));
    start
        .ancestors()
        .find(|dir| {
            fs::read_to_string(dir.join("Cargo.toml"))
                .is_ok_and(|text| text.contains("[workspace]"))
        })
        .expect("找不到工作区根目录")
        .to_path_buf()
}

fn probe_bin() -> &'static Path {
    static BIN: OnceLock<PathBuf> = OnceLock::new();
    BIN.get_or_init(|| {
        let root = workspace_root();
        let target_dir = root.join("target").join("zpf-sandbox-tests");
        let out = Command::new(env!("CARGO"))
            .current_dir(&root)
            .env("CARGO_PROFILE_DEV_DEBUG", "0")
            .args([
                "build",
                "--manifest-path",
                root.join("Cargo.toml").to_str().unwrap(),
                "--target-dir",
                target_dir.to_str().unwrap(),
                "--offline",
                "-p",
                "zpf-sandbox",
                "--example",
                "sandbox_test_probe",
            ])
            .output()
            .expect("构建 sandbox_test_probe 失败");
        assert!(
            out.status.success(),
            "构建 sandbox_test_probe 失败:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        let p = target_dir
            .join("debug")
            .join("examples")
            .join(format!("sandbox_test_probe{}", std::env::consts::EXE_SUFFIX));
        assert!(p.is_file(), "缺少探针可执行文件 {}", p.display());
        p
    })
    .as_path()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn enforces_fs_env_cwd_spawn_and_net_isolation_for_arbitrary_binary() {
    let caps = supports();
    let probe = probe_bin();
    let tmp = tempfile::Builder::new().prefix("zsbx-bin").tempdir().unwrap();
    let ro_dir = tmp.path().join("ro");
    let rw_dir = tmp.path().join("rw");
    let secret_dir = tmp.path().join("secret");
    fs::create_dir_all(&ro_dir).unwrap();
    fs::create_dir_all(&rw_dir).unwrap();
    fs::create_dir_all(&secret_dir).unwrap();

    let ro_file = ro_dir.join("ok.txt");
    let secret_file = secret_dir.join("secret.txt");
    fs::write(&ro_file, b"hello-ro").unwrap();
    fs::write(&secret_file, b"top-secret").unwrap();

    let base_profile = SandboxProfile::builder()
        .read_path(&ro_dir)
        .write_path(&rw_dir)
        .working_dir(&rw_dir)
        .network(NetworkPolicy::None)
        .process_policy(ProcessPolicy::Deny)
        .env_whitelist(["CARGO_PKG_NAME"])
        .env_var("ZPF_TEST_FIXED", "fixed-val")
        .build();

    // 1. 环境变量白名单：CARGO_PKG_NAME 可见、CARGO_MANIFEST_DIR 被清零、显式注入可见
    let out_allow = spawn(
        &SandboxCommand::new(probe).args(["env", "CARGO_PKG_NAME"]),
        &base_profile,
    )
    .await
    .unwrap()
    .wait_with_output()
    .await
    .unwrap();
    assert!(out_allow.status.success());
    assert_eq!(String::from_utf8_lossy(&out_allow.stdout), "zpf-sandbox");

    let out_blocked = spawn(
        &SandboxCommand::new(probe).args(["env", "CARGO_MANIFEST_DIR"]),
        &base_profile,
    )
    .await
    .unwrap()
    .wait_with_output()
    .await
    .unwrap();
    assert_eq!(out_blocked.status.code(), Some(3), "未授权宿主变量不得泄露");

    let out_fixed = spawn(
        &SandboxCommand::new(probe).args(["env", "ZPF_TEST_FIXED"]),
        &base_profile,
    )
    .await
    .unwrap()
    .wait_with_output()
    .await
    .unwrap();
    assert!(out_fixed.status.success());
    assert_eq!(String::from_utf8_lossy(&out_fixed.stdout), "fixed-val");

    // 2. 工作目录生效
    let out_cwd = spawn(&SandboxCommand::new(probe).arg("cwd"), &base_profile)
        .await
        .unwrap()
        .wait_with_output()
        .await
        .unwrap();
    assert!(out_cwd.status.success());
    let actual_cwd = fs::canonicalize(String::from_utf8_lossy(&out_cwd.stdout).trim()).unwrap();
    let expected_cwd = fs::canonicalize(&rw_dir).unwrap();
    assert_eq!(actual_cwd, expected_cwd);

    // 3. 文件读写：授权路径放行，未授权路径与只读目录写入被拒
    let out_ro = spawn(
        &SandboxCommand::new(probe).args(["read", ro_file.to_str().unwrap()]),
        &base_profile,
    )
    .await
    .unwrap()
    .wait_with_output()
    .await
    .unwrap();
    assert!(out_ro.status.success());
    assert_eq!(out_ro.stdout, b"hello-ro");

    let rw_file = rw_dir.join("out.txt");
    let out_rw = spawn(
        &SandboxCommand::new(probe).args(["write", rw_file.to_str().unwrap(), "written-ok"]),
        &base_profile,
    )
    .await
    .unwrap()
    .wait_with_output()
    .await
    .unwrap();
    assert!(out_rw.status.success());
    assert_eq!(fs::read(&rw_file).unwrap(), b"written-ok");

    if caps.fs_enforced {
        let deny_read = spawn(
            &SandboxCommand::new(probe).args(["read", secret_file.to_str().unwrap()]),
            &base_profile,
        )
        .await
        .unwrap()
        .wait_with_output()
        .await
        .unwrap();
        assert_eq!(deny_read.status.code(), Some(13), "未授权文件读取应被拒绝");

        let deny_write_ro = spawn(
            &SandboxCommand::new(probe).args([
                "write",
                ro_dir.join("evil.txt").to_str().unwrap(),
                "pwn",
            ]),
            &base_profile,
        )
        .await
        .unwrap()
        .wait_with_output()
        .await
        .unwrap();
        assert_eq!(deny_write_ro.status.code(), Some(13), "向只读目录写入应被拒绝");
        assert!(!ro_dir.join("evil.txt").exists());
    }

    // 4. ProcessPolicy::Deny 阻止外部命令再派生子进程
    if caps.process_spawn_enforced {
        #[cfg(unix)]
        let spawn_args = ["spawn", "/bin/echo", "nope"];
        #[cfg(windows)]
        let spawn_args = ["spawn", "cmd.exe", "/C", "echo", "nope"];

        let deny_spawn = spawn(
            &SandboxCommand::new(probe).args(spawn_args),
            &base_profile,
        )
        .await
        .unwrap()
        .wait_with_output()
        .await
        .unwrap();
        assert_eq!(deny_spawn.status.code(), Some(13), "ProcessPolicy::Deny 必须阻止派生子进程");
    }

    // 5. NetworkPolicy::None 禁止连接与绑定端口
    if caps.net_none_enforced {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let deny_conn = spawn(
            &SandboxCommand::new(probe).args(["tcp-connect", &port.to_string()]),
            &base_profile,
        )
        .await
        .unwrap()
        .wait_with_output()
        .await
        .unwrap();
        assert_eq!(deny_conn.status.code(), Some(13), "禁网模式必须阻止 TCP 连接");

        let deny_bind = spawn(&SandboxCommand::new(probe).arg("tcp-bind"), &base_profile)
            .await
            .unwrap()
            .wait_with_output()
            .await
            .unwrap();
        assert_eq!(deny_bind.status.code(), Some(13), "ADR-010 禁止绑定 TCP 监听端口");
    }
}

#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unix_shell_command_uds_proxy_and_process_group_cleanup() {
    let caps = supports();
    let probe = probe_bin();
    let tmp = tempfile::Builder::new().prefix("zsbx-sh").tempdir().unwrap();
    let work = tmp.path().join("workspace");
    fs::create_dir_all(&work).unwrap();

    // 1. 模拟上层应用 Shell 工具：/bin/sh -c 在沙箱中写工作区、读系统命令、不可直连网络
    let sh_profile = SandboxProfile::builder()
        .write_path(&work)
        .working_dir(&work)
        .network(NetworkPolicy::None)
        .process_policy(ProcessPolicy::AllowAll)
        .env_var("PATH", "/usr/bin:/bin")
        .limits(ResourceLimits {
            max_cpu_time: Some(Duration::from_secs(10)),
            max_open_files: Some(256),
            kill_on_drop: true,
            ..Default::default()
        })
        .build();

    let sh_out = spawn(
        &SandboxCommand::new("/bin/sh")
            .args(["-c", "echo shell-ok > out.txt && cat out.txt"])
            .stdin(StdioMode::Null),
        &sh_profile,
    )
    .await
    .unwrap()
    .wait_with_output()
    .await
    .unwrap();
    assert!(
        sh_out.status.success(),
        "stderr: {}",
        String::from_utf8_lossy(&sh_out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&sh_out.stdout).trim(), "shell-ok");

    // 2. UDS 域名代理接口：仅放行指定 UDS 套接字，同时注入 ZPF_SANDBOX_PROXY_SOCK 并阻断直连 TCP
    if caps.proxy_uds_enforced {
        let sock_path = tmp.path().join("proxy.sock");
        let uds_listener = std::os::unix::net::UnixListener::bind(&sock_path).unwrap();
        let accept_thread = std::thread::spawn(move || {
            let _ = uds_listener.accept();
        });
        let tcp_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let tcp_port = tcp_listener.local_addr().unwrap().port();

        let proxy_profile = SandboxProfile::builder()
            .working_dir(&work)
            .network(NetworkPolicy::Proxy(ProxyPolicy::unix_socket(
                &sock_path,
                vec!["api.example.com".into()],
            )))
            .mode(SandboxMode::Strict)
            .build();

        let uds_ok = spawn(
            &SandboxCommand::new(probe).args(["uds-connect", sock_path.to_str().unwrap()]),
            &proxy_profile,
        )
        .await
        .unwrap()
        .wait_with_output()
        .await
        .unwrap();
        assert!(uds_ok.status.success());
        assert_eq!(String::from_utf8_lossy(&uds_ok.stdout), "uds-ok");
        let _ = accept_thread.join();

        let env_sock = spawn(
            &SandboxCommand::new(probe).args(["env", "ZPF_SANDBOX_PROXY_SOCK"]),
            &proxy_profile,
        )
        .await
        .unwrap()
        .wait_with_output()
        .await
        .unwrap();
        assert!(env_sock.status.success());
        assert_eq!(
            String::from_utf8_lossy(&env_sock.stdout),
            sock_path.to_string_lossy()
        );

        let tcp_blocked = spawn(
            &SandboxCommand::new(probe).args(["tcp-connect", &tcp_port.to_string()]),
            &proxy_profile,
        )
        .await
        .unwrap()
        .wait_with_output()
        .await
        .unwrap();
        assert_eq!(tcp_blocked.status.code(), Some(13), "UDS 代理模式下直连 TCP 必须被阻断");
    }

    // 3. 进程组强杀回收
    let mut sleeper = spawn(
        &SandboxCommand::new(probe).args(["sleep", "60000"]),
        &SandboxProfile::builder().working_dir(&work).build(),
    )
    .await
    .unwrap();
    sleeper.kill().await.unwrap();
    assert!(sleeper.try_wait().unwrap().is_some());
}

#[cfg(target_os = "macos")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn macos_loopback_only_allows_target_port_and_denies_other_ports() {
    let probe = probe_bin();
    let allowed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let denied = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let allow_port = allowed.local_addr().unwrap().port();
    let deny_port = denied.local_addr().unwrap().port();

    let profile = SandboxProfile::builder()
        .network(NetworkPolicy::LoopbackOnly {
            ports: vec![allow_port],
        })
        .mode(SandboxMode::Strict)
        .build();

    let ok_out = spawn(
        &SandboxCommand::new(probe).args(["tcp-connect", &allow_port.to_string()]),
        &profile,
    )
    .await
    .unwrap()
    .wait_with_output()
    .await
    .unwrap();
    assert!(ok_out.status.success());
    assert_eq!(String::from_utf8_lossy(&ok_out.stdout), "connected");

    let deny_out = spawn(
        &SandboxCommand::new(probe).args(["tcp-connect", &deny_port.to_string()]),
        &profile,
    )
    .await
    .unwrap()
    .wait_with_output()
    .await
    .unwrap();
    assert_eq!(deny_out.status.code(), Some(13));
}

#[tokio::test]
async fn strict_mode_rejects_unsupported_platform_capabilities() {
    let caps = supports();
    // 构造一条必然在当前平台上按能力校验的策略（若本机为非 macOS，LoopbackOnly 在 Strict 下必须拒绝）
    if !caps.net_loopback_enforced {
        let profile = SandboxProfile::builder()
            .network(NetworkPolicy::LoopbackOnly { ports: vec![8080] })
            .mode(SandboxMode::Strict)
            .build();
        let err = spawn(&SandboxCommand::new(probe_bin()), &profile)
            .await
            .expect_err("不支持精确回环隔离的平台在 Strict 模式下必须拒绝");
        assert!(matches!(err, SandboxError::PolicyRejected { .. }));
    }
}
```

- [ ] **Step 2：运行集成测试确认编译失败（红灯）**

Run: `cargo test -p zpf-sandbox --test sandbox_spawn`
Expected: FAIL，报错找不到 `zpf_sandbox::spawn`。

- [ ] **Step 3：在 `crates/zpf-sandbox/src/command.rs` 追加 Unix 跨 libc 资源限制模块 `unix_rlimit`**

在 `crates/zpf-sandbox/src/command.rs`（`#[cfg(test)]` 之前）追加：

```rust
#[cfg(unix)]
pub(crate) mod unix_rlimit {
    use crate::profile::ResourceLimits;

    #[cfg(target_env = "gnu")]
    type RlimitResource = libc::__rlimit_resource_t;
    #[cfg(not(target_env = "gnu"))]
    type RlimitResource = libc::c_int;

    /// 在 `fork()` 之前预先计算好的 `rlimit` 列表（`pre_exec` 中零堆分配应用）。
    #[derive(Debug, Default, Clone)]
    pub(crate) struct PreparedRlimits {
        entries: Vec<(RlimitResource, libc::rlimit)>,
    }

    fn clamp_rlimit(res: RlimitResource, requested: u64) -> Option<(RlimitResource, libc::rlimit)> {
        let mut cur = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        if unsafe { libc::getrlimit(res, &mut cur) } != 0 {
            return None;
        }
        let req = requested as libc::rlim_t;
        let clamped_max = cur.rlim_max.min(req);
        let clamped_cur = cur.rlim_cur.min(clamped_max);
        Some((
            res,
            libc::rlimit {
                rlim_cur: clamped_cur,
                rlim_max: clamped_max,
            },
        ))
    }

    impl PreparedRlimits {
        pub(crate) fn from_limits(limits: &ResourceLimits) -> Self {
            let mut entries = Vec::new();
            if let Some(cpu) = limits.max_cpu_time {
                let secs = cpu.as_secs().max(1);
                if let Some(e) = clamp_rlimit(libc::RLIMIT_CPU, secs) {
                    entries.push(e);
                }
            }
            if let Some(nofile) = limits.max_open_files {
                if let Some(e) = clamp_rlimit(libc::RLIMIT_NOFILE, nofile.max(16)) {
                    entries.push(e);
                }
            }
            if let Some(fsize) = limits.max_file_size_bytes {
                if let Some(e) = clamp_rlimit(libc::RLIMIT_FSIZE, fsize) {
                    entries.push(e);
                }
            }
            if let Some(mem) = limits.max_memory_bytes {
                // Linux 使用 RLIMIT_AS；macOS 因 dyld shared cache 虚拟地址映射使用 RLIMIT_DATA
                #[cfg(target_os = "macos")]
                let mem_res = libc::RLIMIT_DATA;
                #[cfg(not(target_os = "macos"))]
                let mem_res = libc::RLIMIT_AS;
                if let Some(e) = clamp_rlimit(mem_res, mem) {
                    entries.push(e);
                }
            }
            Self { entries }
        }

        /// 在 `pre_exec` 或当前进程中零堆分配施加所有预计算资源限制。
        pub(crate) fn apply_no_alloc(&self) -> Result<(), i32> {
            for &(res, lim) in &self.entries {
                if unsafe { libc::setrlimit(res, &lim) } != 0 {
                    return Err(std::io::Error::last_os_error()
                        .raw_os_error()
                        .unwrap_or(libc::EPERM));
                }
            }
            Ok(())
        }
    }
}
```

- [ ] **Step 4：实现 `crates/zpf-sandbox/src/child.rs`（跨平台统一异步子进程句柄与进程树回收）**

```rust
//! 跨平台受限子进程句柄（`SandboxedChild`）、统一异步 stdio 与进程树回收。

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, ReadBuf};

/// 跨平台子进程退出状态。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExitStatus {
    code: Option<i32>,
    signal: Option<i32>,
}

impl ExitStatus {
    #[cfg(any(target_os = "windows", test))]
    pub(crate) fn from_code(code: i32) -> Self {
        Self {
            code: Some(code),
            signal: None,
        }
    }

    /// 进程是否正常以退出码 `0` 结束。
    pub fn success(&self) -> bool {
        self.code == Some(0) && self.signal.is_none()
    }

    /// 返回退出码（被信号终止时返回 `None`）。
    pub fn code(&self) -> Option<i32> {
        self.code
    }

    /// 返回终止该进程的 Unix 信号编号（非信号退出或 Windows 上返回 `None`）。
    pub fn signal(&self) -> Option<i32> {
        self.signal
    }
}

impl From<std::process::ExitStatus> for ExitStatus {
    fn from(status: std::process::ExitStatus) -> Self {
        #[cfg(unix)]
        let signal = std::os::unix::process::ExitStatusExt::signal(&status);
        #[cfg(not(unix))]
        let signal = None;
        Self {
            code: status.code(),
            signal,
        }
    }
}

/// 一次性等待子进程结束并采集标准输出/错误的结果。
#[derive(Debug, Clone)]
pub struct SandboxedOutput {
    pub status: ExitStatus,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    /// 本次启动是否实际施加了 OS 沙箱约束。
    pub sandbox_applied: bool,
    /// 若发生能力降级，附带审计提示。
    pub audit_warning: Option<String>,
}

/// 跨平台受限子进程标准输入写端（统一封装 Tokio 管道与 Windows AppContainer 命名管道）。
pub struct ChildStdin {
    inner: ChildStdinInner,
}

enum ChildStdinInner {
    Tokio(tokio::process::ChildStdin),
    #[cfg(target_os = "windows")]
    WindowsPipe(tokio::net::windows::named_pipe::NamedPipeServer),
}

impl ChildStdin {
    pub(crate) fn from_tokio(s: tokio::process::ChildStdin) -> Self {
        Self {
            inner: ChildStdinInner::Tokio(s),
        }
    }

    #[cfg(target_os = "windows")]
    pub(crate) fn from_windows_pipe(p: tokio::net::windows::named_pipe::NamedPipeServer) -> Self {
        Self {
            inner: ChildStdinInner::WindowsPipe(p),
        }
    }
}

impl AsyncWrite for ChildStdin {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut self.inner {
            ChildStdinInner::Tokio(s) => Pin::new(s).poll_write(cx, buf),
            #[cfg(target_os = "windows")]
            ChildStdinInner::WindowsPipe(p) => Pin::new(p).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.inner {
            ChildStdinInner::Tokio(s) => Pin::new(s).poll_flush(cx),
            #[cfg(target_os = "windows")]
            ChildStdinInner::WindowsPipe(p) => Pin::new(p).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut self.inner {
            ChildStdinInner::Tokio(s) => Pin::new(s).poll_shutdown(cx),
            #[cfg(target_os = "windows")]
            ChildStdinInner::WindowsPipe(p) => Pin::new(p).poll_shutdown(cx),
        }
    }
}

/// 跨平台受限子进程标准输出读端。
pub struct ChildStdout {
    inner: ChildStdoutInner,
}

enum ChildStdoutInner {
    Tokio(tokio::process::ChildStdout),
    #[cfg(target_os = "windows")]
    WindowsPipe(tokio::net::windows::named_pipe::NamedPipeServer),
}

impl ChildStdout {
    pub(crate) fn from_tokio(s: tokio::process::ChildStdout) -> Self {
        Self {
            inner: ChildStdoutInner::Tokio(s),
        }
    }

    #[cfg(target_os = "windows")]
    pub(crate) fn from_windows_pipe(p: tokio::net::windows::named_pipe::NamedPipeServer) -> Self {
        Self {
            inner: ChildStdoutInner::WindowsPipe(p),
        }
    }
}

impl AsyncRead for ChildStdout {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut self.inner {
            ChildStdoutInner::Tokio(s) => Pin::new(s).poll_read(cx, buf),
            #[cfg(target_os = "windows")]
            ChildStdoutInner::WindowsPipe(p) => Pin::new(p).poll_read(cx, buf),
        }
    }
}

/// 跨平台受限子进程标准错误读端。
pub struct ChildStderr {
    inner: ChildStderrInner,
}

enum ChildStderrInner {
    Tokio(tokio::process::ChildStderr),
    #[cfg(target_os = "windows")]
    WindowsPipe(tokio::net::windows::named_pipe::NamedPipeServer),
}

impl ChildStderr {
    pub(crate) fn from_tokio(s: tokio::process::ChildStderr) -> Self {
        Self {
            inner: ChildStderrInner::Tokio(s),
        }
    }

    #[cfg(target_os = "windows")]
    pub(crate) fn from_windows_pipe(p: tokio::net::windows::named_pipe::NamedPipeServer) -> Self {
        Self {
            inner: ChildStderrInner::WindowsPipe(p),
        }
    }
}

impl AsyncRead for ChildStderr {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut self.inner {
            ChildStderrInner::Tokio(s) => Pin::new(s).poll_read(cx, buf),
            #[cfg(target_os = "windows")]
            ChildStderrInner::WindowsPipe(p) => Pin::new(p).poll_read(cx, buf),
        }
    }
}

pub(crate) enum ChildBackend {
    Tokio(Box<tokio::process::Child>),
    #[cfg(target_os = "windows")]
    WindowsAppContainer(crate::windows::WindowsSpawnedProcess),
}

/// 沙箱化子进程句柄（负责异步 I/O、退出状态回收、进程树优雅/强制终止与 `Drop` 兜底清理）。
pub struct SandboxedChild {
    pid: Option<u32>,
    backend: ChildBackend,
    stdin: Option<ChildStdin>,
    stdout: Option<ChildStdout>,
    stderr: Option<ChildStderr>,
    in_own_process_group: bool,
    kill_on_drop: bool,
    exited: bool,
    sandbox_applied: bool,
    audit_warning: Option<String>,
    #[cfg(target_os = "windows")]
    _win_job_guard: Option<crate::windows::WindowsJobGuard>,
}

impl SandboxedChild {
    pub(crate) fn from_tokio(
        mut child: tokio::process::Child,
        in_own_process_group: bool,
        kill_on_drop: bool,
        sandbox_applied: bool,
        audit_warning: Option<String>,
        #[cfg(target_os = "windows")] win_job_guard: Option<crate::windows::WindowsJobGuard>,
    ) -> Self {
        let pid = child.id();
        let stdin = child.stdin.take().map(ChildStdin::from_tokio);
        let stdout = child.stdout.take().map(ChildStdout::from_tokio);
        let stderr = child.stderr.take().map(ChildStderr::from_tokio);
        Self {
            pid,
            backend: ChildBackend::Tokio(Box::new(child)),
            stdin,
            stdout,
            stderr,
            in_own_process_group,
            kill_on_drop,
            exited: false,
            sandbox_applied,
            audit_warning,
            #[cfg(target_os = "windows")]
            _win_job_guard: win_job_guard,
        }
    }

    #[cfg(target_os = "windows")]
    pub(crate) fn from_windows_appcontainer(
        spawned: crate::windows::WindowsSpawnedIo,
        kill_on_drop: bool,
        sandbox_applied: bool,
        audit_warning: Option<String>,
    ) -> Self {
        let pid = Some(spawned.process.id());
        Self {
            pid,
            backend: ChildBackend::WindowsAppContainer(spawned.process),
            stdin: spawned.stdin.map(ChildStdin::from_windows_pipe),
            stdout: spawned.stdout.map(ChildStdout::from_windows_pipe),
            stderr: spawned.stderr.map(ChildStderr::from_windows_pipe),
            in_own_process_group: false,
            kill_on_drop,
            exited: false,
            sandbox_applied,
            audit_warning,
            _win_job_guard: spawned.job_guard,
        }
    }

    /// 返回子进程 PID（若已启动）。
    pub fn pid(&self) -> Option<u32> {
        self.pid
    }

    /// 本次启动是否实际施加了 OS 沙箱约束。
    pub fn sandbox_applied(&self) -> bool {
        self.sandbox_applied
    }

    /// 若发生能力降级，返回审计消息文本。
    pub fn audit_warning(&self) -> Option<&str> {
        self.audit_warning.as_deref()
    }

    /// 取出标准输入管道（仅可取出一次）。
    pub fn take_stdin(&mut self) -> Option<ChildStdin> {
        self.stdin.take()
    }

    /// 取出标准输出管道（仅可取出一次）。
    pub fn take_stdout(&mut self) -> Option<ChildStdout> {
        self.stdout.take()
    }

    /// 取出标准错误管道（仅可取出一次）。
    pub fn take_stderr(&mut self) -> Option<ChildStderr> {
        self.stderr.take()
    }

    /// 异步等待子进程退出并返回退出状态。
    pub async fn wait(&mut self) -> io::Result<ExitStatus> {
        let status = match &mut self.backend {
            ChildBackend::Tokio(c) => c.wait().await.map(ExitStatus::from)?,
            #[cfg(target_os = "windows")]
            ChildBackend::WindowsAppContainer(p) => {
                let code = p.wait().await?;
                ExitStatus::from_code(code as i32)
            }
        };
        self.exited = true;
        Ok(status)
    }

    /// 非阻塞轮询子进程是否已退出。
    pub fn try_wait(&mut self) -> io::Result<Option<ExitStatus>> {
        let res = match &mut self.backend {
            ChildBackend::Tokio(c) => c.try_wait()?.map(ExitStatus::from),
            #[cfg(target_os = "windows")]
            ChildBackend::WindowsAppContainer(p) => {
                p.try_wait()?.map(|c| ExitStatus::from_code(c as i32))
            }
        };
        if res.is_some() {
            self.exited = true;
        }
        Ok(res)
    }

    /// 关闭标准输入，并发读完 stdout/stderr 后等待子进程退出。
    pub async fn wait_with_output(mut self) -> io::Result<SandboxedOutput> {
        drop(self.stdin.take());
        let stdout_pipe = self.stdout.take();
        let stderr_pipe = self.stderr.take();

        let read_out = async move {
            let mut buf = Vec::new();
            if let Some(mut s) = stdout_pipe {
                s.read_to_end(&mut buf).await?;
            }
            Ok::<_, io::Error>(buf)
        };
        let read_err = async move {
            let mut buf = Vec::new();
            if let Some(mut s) = stderr_pipe {
                s.read_to_end(&mut buf).await?;
            }
            Ok::<_, io::Error>(buf)
        };

        let (stdout, stderr) = tokio::try_join!(read_out, read_err)?;
        let status = self.wait().await?;
        Ok(SandboxedOutput {
            status,
            stdout,
            stderr,
            sandbox_applied: self.sandbox_applied,
            audit_warning: self.audit_warning.clone(),
        })
    }

    /// 请求优雅终止（Unix 向进程组或子进程发送 `SIGTERM`；Windows 立即终止进程）。
    pub fn terminate(&mut self) -> io::Result<()> {
        if self.exited {
            return Ok(());
        }
        #[cfg(unix)]
        {
            if let Some(pid) = self.pid {
                let target = if self.in_own_process_group {
                    -(pid as i32)
                } else {
                    pid as i32
                };
                // SAFETY: `self.exited == false` 说明子进程尚未被 `wait` 回收，PID 仍属于本句柄。
                let rc = unsafe { libc::kill(target, libc::SIGTERM) };
                if rc != 0 {
                    let err = io::Error::last_os_error();
                    if err.raw_os_error() != Some(libc::ESRCH) {
                        return Err(err);
                    }
                }
            }
            Ok(())
        }
        #[cfg(not(unix))]
        {
            self.start_kill()
        }
    }

    /// 异步非阻塞发起强杀（Unix 向独立进程组发 `SIGKILL`，确保孙子进程一并终止）。
    pub fn start_kill(&mut self) -> io::Result<()> {
        if self.exited {
            return Ok(());
        }
        #[cfg(unix)]
        if self.in_own_process_group {
            if let Some(pid) = self.pid {
                // SAFETY: `self.exited == false`，先向独立进程组广播 SIGKILL 清理整棵进程树。
                unsafe {
                    libc::kill(-(pid as i32), libc::SIGKILL);
                }
            }
        }
        match &mut self.backend {
            ChildBackend::Tokio(c) => c.start_kill(),
            #[cfg(target_os = "windows")]
            ChildBackend::WindowsAppContainer(p) => p.start_kill(),
        }
    }

    /// 强杀整棵子进程树并 `wait` 回收僵尸进程。
    pub async fn kill(&mut self) -> io::Result<()> {
        if self.exited {
            return Ok(());
        }
        let _ = self.start_kill();
        let _ = self.wait().await;
        self.exited = true;
        Ok(())
    }
}

impl Drop for SandboxedChild {
    fn drop(&mut self) {
        if self.kill_on_drop && !self.exited {
            let _ = self.start_kill();
            let _ = self.try_wait();
        }
    }
}
```

- [ ] **Step 5：实现 `crates/zpf-sandbox/src/linux.rs`（Landlock + Seccomp 探针、零堆分配 `PreExec` 与 `CurrentProcess` 自装双模式）**

```rust
//! Linux 原生 Landlock + Seccomp-BPF + `setrlimit` 沙箱实施（ADR-007 & ADR-023）。
//!
//! 同时支持两种模式：
//! - `PreExec`：在 `fork` 前预构建所有 `CString` 路径、BPF 字节码与 `rlimit`，在 `CommandExt::pre_exec` 中零堆分配施加，
//!   不拦截首次 `execve`，依靠 `fork`/`clone` Seccomp 拦截 + Landlock `EXECUTE` 白名单防护任意外部命令；
//! - `CurrentProcess`：由合作子进程（如 `zpf-plugin-host`）在预连 UDS 后、创建线程池与 `dlopen` 前调用，完整拦截 `execve`/`execveat`。

#![cfg(target_os = "linux")]

use std::collections::BTreeSet;
use std::ffi::CString;
use std::mem::size_of;
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::process::Stdio;

use tokio::process::Command;

use crate::child::SandboxedChild;
use crate::command::unix_rlimit::PreparedRlimits;
use crate::command::{resolve_effective_env, LinuxApplyTiming, SandboxCommand, StdioMode};
use crate::error::SandboxError;
use crate::linux_bpf::{build_seccomp_bpf_program, SockFilter};
use crate::profile::{NetworkPolicy, ProcessPolicy, ProxyEndpoint, SandboxProfile};

const LANDLOCK_CREATE_RULESET_VERSION: u32 = 1 << 0;
const LANDLOCK_RULE_PATH_BENEATH: u32 = 1;
const LANDLOCK_RULE_NET_PORT: u32 = 2;

const ACCESS_FS_EXECUTE: u64 = 1 << 0;
const ACCESS_FS_WRITE_FILE: u64 = 1 << 1;
const ACCESS_FS_READ_FILE: u64 = 1 << 2;
const ACCESS_FS_READ_DIR: u64 = 1 << 3;
const ACCESS_FS_REMOVE_DIR: u64 = 1 << 4;
const ACCESS_FS_REMOVE_FILE: u64 = 1 << 5;
const ACCESS_FS_MAKE_CHAR: u64 = 1 << 6;
const ACCESS_FS_MAKE_DIR: u64 = 1 << 7;
const ACCESS_FS_MAKE_REG: u64 = 1 << 8;
const ACCESS_FS_MAKE_SOCK: u64 = 1 << 9;
const ACCESS_FS_MAKE_FIFO: u64 = 1 << 10;
const ACCESS_FS_MAKE_BLOCK: u64 = 1 << 11;
const ACCESS_FS_MAKE_SYM: u64 = 1 << 12;
const ACCESS_FS_TRUNCATE: u64 = 1 << 14;

const ACCESS_NET_BIND_TCP: u64 = 1 << 0;
const ACCESS_NET_CONNECT_TCP: u64 = 1 << 1;

const FILE_COMPAT_MASK: u64 =
    ACCESS_FS_EXECUTE | ACCESS_FS_WRITE_FILE | ACCESS_FS_READ_FILE | ACCESS_FS_TRUNCATE;

const ACCESS_RO_DIR: u64 = ACCESS_FS_READ_FILE | ACCESS_FS_READ_DIR;
const ACCESS_RX_DIR: u64 = ACCESS_FS_READ_FILE | ACCESS_FS_READ_DIR | ACCESS_FS_EXECUTE;
const ACCESS_SOCK_FILE: u64 = ACCESS_FS_READ_FILE | ACCESS_FS_WRITE_FILE;
const ACCESS_RW_DIR: u64 = ACCESS_FS_READ_FILE
    | ACCESS_FS_WRITE_FILE
    | ACCESS_FS_TRUNCATE
    | ACCESS_FS_READ_DIR
    | ACCESS_FS_REMOVE_DIR
    | ACCESS_FS_REMOVE_FILE
    | ACCESS_FS_MAKE_DIR
    | ACCESS_FS_MAKE_REG
    | ACCESS_FS_MAKE_SOCK
    | ACCESS_FS_MAKE_FIFO
    | ACCESS_FS_MAKE_SYM;

#[repr(C)]
struct LandlockRulesetAttr {
    handled_access_fs: u64,
    handled_access_net: u64,
}

#[repr(C, packed)]
struct LandlockPathBeneathAttr {
    allowed_access: u64,
    parent_fd: i32,
}

#[repr(C)]
struct LandlockNetPortAttr {
    allowed_access: u64,
    port: u64,
}

#[repr(C)]
struct SockFprog {
    len: u16,
    filter: *const SockFilter,
}

const SECCOMP_SET_MODE_FILTER: libc::c_ulong = 1;
const SECCOMP_FILTER_FLAG_TSYNC: libc::c_ulong = 1 << 0;

#[cfg(target_arch = "x86_64")]
const EXPECTED_AUDIT_ARCH: Option<u32> = Some(0xc000_003e);
#[cfg(target_arch = "aarch64")]
const EXPECTED_AUDIT_ARCH: Option<u32> = Some(0xc000_00b7);
#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
const EXPECTED_AUDIT_ARCH: Option<u32> = None;

pub(crate) fn probe_landlock_abi() -> u32 {
    let ret = unsafe {
        libc::syscall(
            libc::SYS_landlock_create_ruleset,
            std::ptr::null::<LandlockRulesetAttr>(),
            0usize,
            LANDLOCK_CREATE_RULESET_VERSION,
        )
    };
    if ret < 0 {
        0
    } else {
        u32::try_from(ret).unwrap_or(0)
    }
}

pub(crate) fn probe_seccomp_available() -> bool {
    if EXPECTED_AUDIT_ARCH.is_none() {
        return false;
    }
    let ret = unsafe { libc::prctl(libc::PR_GET_SECCOMP, 0, 0, 0, 0) };
    ret >= 0
}

struct PreparedLinuxSandbox {
    landlock_abi: u32,
    handled_fs: u64,
    handled_net: u64,
    path_rules: Vec<(CString, u64)>,
    allowed_tcp_ports: Vec<u16>,
    seccomp_prog: Vec<SockFilter>,
}

fn push_c_path(out: &mut Vec<(CString, u64)>, path: &Path, access: u64) -> Result<(), SandboxError> {
    let c_path = CString::new(path.as_os_str().as_bytes()).map_err(|_| {
        SandboxError::InvalidProfile(format!("路径包含内部 NUL 字节: {}", path.display()))
    })?;
    out.push((c_path, access));
    Ok(())
}

fn prepare_linux_sandbox(
    profile: &SandboxProfile,
    program_paths: &[PathBuf],
    block_execve_in_seccomp: bool,
) -> Result<PreparedLinuxSandbox, SandboxError> {
    let abi = probe_landlock_abi();
    let mut handled_fs: u64 = ACCESS_FS_EXECUTE
        | ACCESS_FS_WRITE_FILE
        | ACCESS_FS_READ_FILE
        | ACCESS_FS_READ_DIR
        | ACCESS_FS_REMOVE_DIR
        | ACCESS_FS_REMOVE_FILE
        | ACCESS_FS_MAKE_CHAR
        | ACCESS_FS_MAKE_DIR
        | ACCESS_FS_MAKE_REG
        | ACCESS_FS_MAKE_SOCK
        | ACCESS_FS_MAKE_FIFO
        | ACCESS_FS_MAKE_BLOCK
        | ACCESS_FS_MAKE_SYM;
    if abi >= 3 {
        handled_fs |= ACCESS_FS_TRUNCATE;
    }

    // 计算 Landlock ABI v4+ 网络规则与允许的 TCP 端口集合
    let mut allowed_ports_set = BTreeSet::new();
    let (handled_net, needs_net_etc) = match &profile.network {
        NetworkPolicy::None => (
            if abi >= 4 {
                ACCESS_NET_BIND_TCP | ACCESS_NET_CONNECT_TCP
            } else {
                0
            },
            false,
        ),
        NetworkPolicy::Proxy(p) => match &p.endpoint {
            ProxyEndpoint::UnixSocket { .. } => (
                if abi >= 4 {
                    ACCESS_NET_BIND_TCP | ACCESS_NET_CONNECT_TCP
                } else {
                    0
                },
                false,
            ),
            ProxyEndpoint::LoopbackTcp { port, .. } => {
                allowed_ports_set.insert(*port);
                (
                    if abi >= 4 {
                        ACCESS_NET_BIND_TCP | ACCESS_NET_CONNECT_TCP
                    } else {
                        0
                    },
                    true,
                )
            }
        },
        NetworkPolicy::LoopbackOnly { ports } => {
            if ports.is_empty() {
                (if abi >= 4 { ACCESS_NET_BIND_TCP } else { 0 }, true)
            } else {
                for &p in ports {
                    allowed_ports_set.insert(p);
                }
                (
                    if abi >= 4 {
                        ACCESS_NET_BIND_TCP | ACCESS_NET_CONNECT_TCP
                    } else {
                        0
                    },
                    true,
                )
            }
        }
        NetworkPolicy::AllowEndpoints(rules) => {
            if rules.is_empty() {
                (
                    if abi >= 4 {
                        ACCESS_NET_BIND_TCP | ACCESS_NET_CONNECT_TCP
                    } else {
                        0
                    },
                    false,
                )
            } else if rules.iter().any(|r| r.port.is_none()) {
                // 即使端口通配 `*`，仍拦截所有 TCP bind（ADR-010）
                (if abi >= 4 { ACCESS_NET_BIND_TCP } else { 0 }, true)
            } else {
                for r in rules {
                    if let Some(p) = r.port {
                        allowed_ports_set.insert(p);
                    }
                }
                (
                    if abi >= 4 {
                        ACCESS_NET_BIND_TCP | ACCESS_NET_CONNECT_TCP
                    } else {
                        0
                    },
                    true,
                )
            }
        }
    };

    let mut path_rules = Vec::new();
    if abi >= 1 {
        // 1. 目标程序、显式可执行/动态库路径与系统库目录（可读可执行，绝不可写）
        for p in program_paths.iter().chain(profile.exec_paths.iter()) {
            push_c_path(&mut path_rules, p, ACCESS_RX_DIR)?;
        }
        for sys_rx in [
            "/usr/lib",
            "/usr/lib64",
            "/usr/lib32",
            "/usr/libexec",
            "/lib",
            "/lib64",
            "/lib32",
            "/nix/store",
        ] {
            push_c_path(&mut path_rules, Path::new(sys_rx), ACCESS_RX_DIR)?;
        }

        // 2. 系统运行时必需只读元数据
        for sys_ro in [
            "/etc/ld.so.cache",
            "/etc/ld.so.conf",
            "/etc/ld.so.conf.d",
            "/etc/localtime",
            "/usr/share/zoneinfo",
            "/proc/self",
            "/sys/devices/system/cpu",
        ] {
            push_c_path(&mut path_rules, Path::new(sys_ro), ACCESS_RO_DIR)?;
        }
        if needs_net_etc {
            for net_ro in [
                "/etc/resolv.conf",
                "/etc/hosts",
                "/etc/nsswitch.conf",
                "/etc/ssl",
                "/etc/ca-certificates",
                "/usr/share/ca-certificates",
            ] {
                push_c_path(&mut path_rules, Path::new(net_ro), ACCESS_RO_DIR)?;
            }
        }

        // 3. 基础字符设备节点
        for dev_rw in ["/dev/null", "/dev/zero", "/dev/urandom", "/dev/random"] {
            push_c_path(&mut path_rules, Path::new(dev_rw), ACCESS_RW_DIR)?;
        }

        // 4. 子进程派生白名单路径
        match &profile.process_policy {
            ProcessPolicy::Deny => {}
            ProcessPolicy::AllowList(bins) => {
                for bin in bins {
                    push_c_path(&mut path_rules, bin, ACCESS_RX_DIR)?;
                }
            }
            ProcessPolicy::AllowAll => {
                for bin_dir in ["/bin", "/usr/bin", "/usr/local/bin", "/sbin", "/usr/sbin"] {
                    push_c_path(&mut path_rules, Path::new(bin_dir), ACCESS_RX_DIR)?;
                }
            }
        }

        // 5. 授权读写与只读路径、工作目录与本地 UDS 路径
        let allow_all = profile.process_policy.is_allow_all();
        let ro_access = if allow_all {
            ACCESS_RX_DIR
        } else {
            ACCESS_RO_DIR
        };
        let rw_access = if allow_all {
            ACCESS_RW_DIR | ACCESS_FS_EXECUTE
        } else {
            ACCESS_RW_DIR
        };
        for ro in &profile.read_paths {
            push_c_path(&mut path_rules, ro, ro_access)?;
        }
        for rw in &profile.write_paths {
            push_c_path(&mut path_rules, rw, rw_access)?;
        }
        if let Some(wd) = &profile.working_dir {
            push_c_path(&mut path_rules, wd, ACCESS_FS_READ_DIR)?;
        }
        for uds in profile.all_unix_sockets() {
            push_c_path(&mut path_rules, &uds, ACCESS_SOCK_FILE)?;
        }
    }

    // 6. 预构建 Seccomp cBPF 指令序列
    let seccomp_prog = if probe_seccomp_available() {
        let block_fork_clone = profile.process_policy.is_deny();
        let block_execve = block_execve_in_seccomp && block_fork_clone;
        let block_inet_socket = !profile.network.allows_inet();
        if let Some(audit_arch) = EXPECTED_AUDIT_ARCH
            .filter(|_| block_execve || block_fork_clone || block_inet_socket)
        {
            #[cfg(target_arch = "x86_64")]
            let (check_x32, sys_fork, sys_vfork) = (
                true,
                Some(libc::SYS_fork as u32),
                Some(libc::SYS_vfork as u32),
            );
            #[cfg(not(target_arch = "x86_64"))]
            let (check_x32, sys_fork, sys_vfork) = (false, None, None);

            build_seccomp_bpf_program(
                audit_arch,
                check_x32,
                block_execve,
                block_fork_clone,
                block_inet_socket,
                libc::SYS_execve as u32,
                libc::SYS_execveat as u32,
                sys_fork,
                sys_vfork,
                libc::SYS_clone as u32,
                libc::SYS_clone3 as u32,
                libc::CLONE_THREAD as u32,
                libc::SYS_socket as u32,
                libc::AF_INET as u32,
                libc::AF_INET6 as u32,
                libc::EACCES as u16,
                libc::ENOSYS as u16,
            )
        } else {
            Vec::new()
        }
    } else {
        Vec::new()
    };

    Ok(PreparedLinuxSandbox {
        landlock_abi: abi,
        handled_fs,
        handled_net,
        path_rules,
        allowed_tcp_ports: allowed_ports_set.into_iter().collect(),
        seccomp_prog,
    })
}

impl PreparedLinuxSandbox {
    /// 零堆分配、async-signal-safe 地向当前线程/进程施加 Landlock 与 Seccomp 约束。
    fn apply_no_alloc(&self) -> Result<(), i32> {
        let nnp = unsafe { libc::prctl(libc::PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) };
        if nnp != 0 {
            return Err(last_errno());
        }

        if self.landlock_abi >= 1 {
            self.apply_landlock_no_alloc()?;
        }
        if !self.seccomp_prog.is_empty() {
            self.apply_seccomp_no_alloc()?;
        }
        Ok(())
    }

    fn apply_landlock_no_alloc(&self) -> Result<(), i32> {
        let attr = LandlockRulesetAttr {
            handled_access_fs: self.handled_fs,
            handled_access_net: self.handled_net,
        };
        let attr_size = if self.landlock_abi >= 4 {
            size_of::<LandlockRulesetAttr>()
        } else {
            size_of::<u64>()
        };
        let ruleset_fd = unsafe {
            libc::syscall(
                libc::SYS_landlock_create_ruleset,
                std::ptr::from_ref(&attr),
                attr_size,
                0u32,
            )
        };
        if ruleset_fd < 0 {
            return Err(last_errno());
        }
        let ruleset_fd = ruleset_fd as i32;

        let res = (|| -> Result<(), i32> {
            for (c_path, desired) in &self.path_rules {
                let pfd = unsafe { libc::open(c_path.as_ptr(), libc::O_PATH | libc::O_CLOEXEC) };
                if pfd < 0 {
                    let err = last_errno();
                    if err == libc::ENOENT {
                        continue;
                    }
                    return Err(err);
                }
                let mut st: libc::stat = unsafe { std::mem::zeroed() };
                let fstat_rc = unsafe { libc::fstat(pfd, &mut st) };
                if fstat_rc != 0 {
                    let err = last_errno();
                    unsafe {
                        libc::close(pfd);
                    }
                    return Err(err);
                }
                let is_dir = (st.st_mode & libc::S_IFMT) == libc::S_IFDIR;
                let allowed = if is_dir {
                    *desired & self.handled_fs
                } else {
                    *desired & FILE_COMPAT_MASK & self.handled_fs
                };
                if allowed != 0 {
                    let path_attr = LandlockPathBeneathAttr {
                        allowed_access: allowed,
                        parent_fd: pfd,
                    };
                    let rc = unsafe {
                        libc::syscall(
                            libc::SYS_landlock_add_rule,
                            ruleset_fd,
                            LANDLOCK_RULE_PATH_BENEATH,
                            std::ptr::from_ref(&path_attr),
                            0u32,
                        )
                    };
                    if rc < 0 {
                        let err = last_errno();
                        unsafe {
                            libc::close(pfd);
                        }
                        return Err(err);
                    }
                }
                unsafe {
                    libc::close(pfd);
                }
            }

            if self.landlock_abi >= 4 && (self.handled_net & ACCESS_NET_CONNECT_TCP) != 0 {
                for &port in &self.allowed_tcp_ports {
                    let net_attr = LandlockNetPortAttr {
                        allowed_access: ACCESS_NET_CONNECT_TCP,
                        port: u64::from(port),
                    };
                    let rc = unsafe {
                        libc::syscall(
                            libc::SYS_landlock_add_rule,
                            ruleset_fd,
                            LANDLOCK_RULE_NET_PORT,
                            std::ptr::from_ref(&net_attr),
                            0u32,
                        )
                    };
                    if rc < 0 {
                        return Err(last_errno());
                    }
                }
            }

            let restrict_rc =
                unsafe { libc::syscall(libc::SYS_landlock_restrict_self, ruleset_fd, 0u32) };
            if restrict_rc < 0 {
                return Err(last_errno());
            }
            Ok(())
        })();

        unsafe {
            libc::close(ruleset_fd);
        }
        res
    }

    fn apply_seccomp_no_alloc(&self) -> Result<(), i32> {
        let Ok(len) = u16::try_from(self.seccomp_prog.len()) else {
            return Err(libc::EINVAL);
        };
        let prog = SockFprog {
            len,
            filter: self.seccomp_prog.as_ptr(),
        };
        let rc = unsafe {
            libc::syscall(
                libc::SYS_seccomp,
                SECCOMP_SET_MODE_FILTER,
                SECCOMP_FILTER_FLAG_TSYNC,
                std::ptr::from_ref(&prog),
            )
        };
        if rc < 0 {
            let fallback_rc = unsafe {
                libc::prctl(
                    libc::PR_SET_SECCOMP,
                    libc::SECCOMP_MODE_FILTER,
                    std::ptr::from_ref(&prog),
                    0,
                    0,
                )
            };
            if fallback_rc != 0 {
                return Err(last_errno());
            }
        }
        Ok(())
    }
}

fn last_errno() -> i32 {
    std::io::Error::last_os_error()
        .raw_os_error()
        .unwrap_or(libc::EPERM)
}

fn to_stdio(mode: StdioMode) -> Stdio {
    match mode {
        StdioMode::Piped => Stdio::piped(),
        StdioMode::Null => Stdio::null(),
        StdioMode::Inherit => Stdio::inherit(),
    }
}

/// 在当前进程内直接施加 Linux Landlock + Seccomp + `rlimit`（自装模式，完整拦截 `execve`/`execveat`）。
pub(crate) fn apply_current_process(profile: &SandboxProfile) -> Result<(), SandboxError> {
    profile.validate()?;
    let rlimits = PreparedRlimits::from_limits(&profile.limits);
    rlimits.apply_no_alloc().map_err(|errno| {
        SandboxError::Platform(format!(
            "应用进程资源限制失败: {}",
            std::io::Error::from_raw_os_error(errno)
        ))
    })?;
    let prepared = prepare_linux_sandbox(profile, &[], true)?;
    prepared.apply_no_alloc().map_err(|errno| {
        SandboxError::Platform(format!(
            "应用 Linux Landlock/Seccomp 沙箱失败: {}",
            std::io::Error::from_raw_os_error(errno)
        ))
    })
}

/// 在 Linux 上启动受限子进程（根据 `command.linux_timing` 选择 `PreExec` 或 `ChildSelfApply`）。
pub(crate) async fn spawn_linux(
    command: &SandboxCommand,
    primary_program: &Path,
    program_paths: &[PathBuf],
    profile: &SandboxProfile,
    apply_os_sandbox: bool,
    audit_warning: Option<String>,
) -> Result<SandboxedChild, SandboxError> {
    let envs = resolve_effective_env(profile, command, |k| std::env::var_os(k));
    let rlimits = PreparedRlimits::from_limits(&profile.limits);
    let prepared_sandbox = if apply_os_sandbox && command.linux_timing == LinuxApplyTiming::PreExec
    {
        Some(prepare_linux_sandbox(profile, program_paths, false)?)
    } else {
        None
    };
    let use_pgid = profile.limits.kill_on_drop;

    let mut cmd = Command::new(primary_program);
    cmd.args(&command.args)
        .env_clear()
        .envs(envs)
        .stdin(to_stdio(command.stdin))
        .stdout(to_stdio(command.stdout))
        .stderr(to_stdio(command.stderr));
    if let Some(wd) = &profile.working_dir {
        cmd.current_dir(wd);
    }

    // SAFETY: 闭包内部仅执行预计算的零堆分配 `setpgid`、`setrlimit` 与 `PreparedLinuxSandbox::apply_no_alloc`。
    unsafe {
        cmd.pre_exec(move || {
            if use_pgid && libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            rlimits
                .apply_no_alloc()
                .map_err(std::io::Error::from_raw_os_error)?;
            if let Some(sb) = &prepared_sandbox {
                sb.apply_no_alloc()
                    .map_err(std::io::Error::from_raw_os_error)?;
            }
            Ok(())
        });
    }

    let child = cmd.spawn().map_err(|source| SandboxError::SpawnFailed {
        program: primary_program.to_path_buf(),
        source,
    })?;
    Ok(SandboxedChild::from_tokio(
        child,
        use_pgid,
        profile.limits.kill_on_drop,
        apply_os_sandbox,
        audit_warning,
    ))
}
```

- [ ] **Step 6：在 `crates/zpf-sandbox/src/macos.rs` 追加 `#[cfg(target_os = "macos")] pub(crate) async fn spawn_macos`**

在 `crates/zpf-sandbox/src/macos.rs` 的 `#[cfg(test)]` 模块之前追加：

```rust
#[cfg(target_os = "macos")]
pub(crate) async fn spawn_macos(
    command: &crate::command::SandboxCommand,
    primary_program: &Path,
    program_paths: &[PathBuf],
    profile: &SandboxProfile,
    apply_os_sandbox: bool,
    audit_warning: Option<String>,
) -> Result<crate::child::SandboxedChild, SandboxError> {
    use std::process::Stdio;
    use tokio::process::Command;

    use crate::child::SandboxedChild;
    use crate::command::unix_rlimit::PreparedRlimits;
    use crate::command::{resolve_effective_env, StdioMode};

    let to_stdio = |mode: StdioMode| match mode {
        StdioMode::Piped => Stdio::piped(),
        StdioMode::Null => Stdio::null(),
        StdioMode::Inherit => Stdio::inherit(),
    };

    let (exec_program, exec_args) = if apply_os_sandbox {
        DefaultMacOsSandboxDriver.build_wrapped_args(
            profile,
            primary_program,
            program_paths,
            &command.args,
        )?
    } else {
        (primary_program.to_path_buf(), command.args.clone())
    };

    let envs = resolve_effective_env(profile, command, |k| std::env::var_os(k));
    let rlimits = PreparedRlimits::from_limits(&profile.limits);
    let use_pgid = profile.limits.kill_on_drop;

    let mut cmd = Command::new(&exec_program);
    cmd.args(&exec_args)
        .env_clear()
        .envs(envs)
        .stdin(to_stdio(command.stdin))
        .stdout(to_stdio(command.stdout))
        .stderr(to_stdio(command.stderr));
    if let Some(wd) = &profile.working_dir {
        cmd.current_dir(wd);
    }

    // SAFETY: 闭包内部仅调用预计算的零堆分配 `setpgid` 与 `setrlimit`。
    unsafe {
        cmd.pre_exec(move || {
            if use_pgid && libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            rlimits
                .apply_no_alloc()
                .map_err(std::io::Error::from_raw_os_error)?;
            Ok(())
        });
    }

    let child = cmd.spawn().map_err(|source| SandboxError::SpawnFailed {
        program: exec_program,
        source,
    })?;
    Ok(SandboxedChild::from_tokio(
        child,
        use_pgid,
        profile.limits.kill_on_drop,
        apply_os_sandbox,
        audit_warning,
    ))
}
```

- [ ] **Step 7：实现 `crates/zpf-sandbox/src/windows.rs`（AppContainer + DACL + Job Object + `NamedPipeServer` 异步 stdio）**

```rust
//! Windows 原生 AppContainer + DACL + Job Object 沙箱实施模块（ADR-007 & ADR-023）。

#![cfg(target_os = "windows")]
#![allow(non_camel_case_types)]

use std::ffi::{c_void, OsStr, OsString};
use std::mem::{size_of, size_of_val};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::RawHandle;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use tokio::process::Command;

use crate::capabilities::supports;
use crate::child::SandboxedChild;
use crate::command::{resolve_effective_env, SandboxCommand, StdioMode};
use crate::error::SandboxError;
use crate::profile::SandboxProfile;
use crate::windows_plan::{generate_windows_sandbox_plan, WindowsDaclAccess, WindowsSandboxPlan};

type HANDLE = *mut c_void;
type BOOL = i32;
type WORD = u16;
type DWORD = u32;
type HRESULT = i32;
type PSID = *mut c_void;
type PACL = *mut c_void;
type PSECURITY_DESCRIPTOR = *mut c_void;
type LPCWSTR = *const u16;
type LPWSTR = *mut u16;
type LPBYTE = *mut u8;
type LPPROC_THREAD_ATTRIBUTE_LIST = *mut c_void;

const ERROR_SUCCESS: DWORD = 0;
const ERROR_INSUFFICIENT_BUFFER: DWORD = 122;
const HRESULT_ALREADY_EXISTS: HRESULT = -2_147_024_713; // 0x800700B7
const INVALID_HANDLE_VALUE: HANDLE = -1isize as HANDLE;

const STD_INPUT_HANDLE: DWORD = (-10i32) as DWORD;
const STD_OUTPUT_HANDLE: DWORD = (-11i32) as DWORD;
const STD_ERROR_HANDLE: DWORD = (-12i32) as DWORD;

const JOB_OBJECT_BASIC_UI_RESTRICTIONS_CLASS: i32 = 4;
const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: i32 = 9;
const JOB_OBJECT_LIMIT_JOB_TIME: DWORD = 0x0000_0004;
const JOB_OBJECT_LIMIT_ACTIVE_PROCESS: DWORD = 0x0000_0008;
const JOB_OBJECT_LIMIT_JOB_MEMORY: DWORD = 0x0000_0200;
const JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION: DWORD = 0x0000_0400;
const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: DWORD = 0x0000_2000;

const SE_FILE_OBJECT: i32 = 1;
const SE_KERNEL_OBJECT: i32 = 6;
const DACL_SECURITY_INFORMATION: DWORD = 0x0000_0004;
const GRANT_ACCESS: i32 = 1;
const NO_INHERITANCE: DWORD = 0x0;
const OBJECT_AND_CONTAINER_INHERIT: DWORD = 0x3;
const TRUSTEE_IS_SID: i32 = 0;
const TRUSTEE_IS_UNKNOWN: i32 = 0;
const GENERIC_ALL_MASK: DWORD = 0x1000_0000;
const GENERIC_READ_MASK: DWORD = 0x8000_0000;
const GENERIC_WRITE_MASK: DWORD = 0x4000_0000;
const GENERIC_READ_EXECUTE_MASK: DWORD = 0xA000_0000;
const GENERIC_READ_WRITE_MASK: DWORD = 0xC000_0000;
const SE_GROUP_ENABLED: DWORD = 0x0000_0004;

const FILE_SHARE_READ_WRITE: DWORD = 0x0000_0001 | 0x0000_0002;
const OPEN_EXISTING: DWORD = 3;
const FILE_ATTRIBUTE_NORMAL: DWORD = 0x0000_0080;

const STARTF_USESTDHANDLES: DWORD = 0x0000_0100;
const CREATE_SUSPENDED: DWORD = 0x0000_0004;
const CREATE_UNICODE_ENVIRONMENT: DWORD = 0x0000_0400;
const EXTENDED_STARTUPINFO_PRESENT: DWORD = 0x0008_0000;
const CREATE_NO_WINDOW: DWORD = 0x0800_0000;

const WAIT_OBJECT_0: DWORD = 0;
const INFINITE: DWORD = 0xFFFF_FFFF;
const STILL_ACTIVE: DWORD = 259;

const PROC_THREAD_ATTRIBUTE_HANDLE_LIST: usize = 0x0002_0002;
const PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES: usize = 0x0002_0009;

static NEXT_STDIO_PIPE_SEQ: AtomicU64 = AtomicU64::new(1);
static CREATE_PROCESS_LOCK: Mutex<()> = Mutex::new(());

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct JOBOBJECT_BASIC_LIMIT_INFORMATION {
    per_process_user_time_limit: i64,
    per_job_user_time_limit: i64,
    limit_flags: DWORD,
    minimum_working_set_size: usize,
    maximum_working_set_size: usize,
    active_process_limit: DWORD,
    affinity: usize,
    priority_class: DWORD,
    scheduling_class: DWORD,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct IO_COUNTERS {
    read_operation_count: u64,
    write_operation_count: u64,
    other_operation_count: u64,
    read_transfer_count: u64,
    write_transfer_count: u64,
    other_transfer_count: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION {
    basic_limit_information: JOBOBJECT_BASIC_LIMIT_INFORMATION,
    io_counters: IO_COUNTERS,
    process_memory_limit: usize,
    job_memory_limit: usize,
    peak_process_memory_used: usize,
    peak_job_memory_used: usize,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct JOBOBJECT_BASIC_UI_RESTRICTIONS {
    ui_restrictions_class: DWORD,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SID_AND_ATTRIBUTES {
    sid: PSID,
    attributes: DWORD,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SECURITY_CAPABILITIES {
    app_container_sid: PSID,
    capabilities: *mut SID_AND_ATTRIBUTES,
    capability_count: DWORD,
    reserved: DWORD,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SECURITY_ATTRIBUTES {
    n_length: DWORD,
    lp_security_descriptor: *mut c_void,
    b_inherit_handle: BOOL,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct STARTUPINFOW {
    cb: DWORD,
    lp_reserved: LPWSTR,
    lp_desktop: LPWSTR,
    lp_title: LPWSTR,
    dw_x: DWORD,
    dw_y: DWORD,
    dw_x_size: DWORD,
    dw_y_size: DWORD,
    dw_x_count_chars: DWORD,
    dw_y_count_chars: DWORD,
    dw_fill_attribute: DWORD,
    dw_flags: DWORD,
    w_show_window: WORD,
    cb_reserved2: WORD,
    lp_reserved2: LPBYTE,
    h_std_input: HANDLE,
    h_std_output: HANDLE,
    h_std_error: HANDLE,
}

#[repr(C)]
struct STARTUPINFOEXW {
    startup_info: STARTUPINFOW,
    lp_attribute_list: LPPROC_THREAD_ATTRIBUTE_LIST,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct PROCESS_INFORMATION {
    h_process: HANDLE,
    h_thread: HANDLE,
    dw_process_id: DWORD,
    dw_thread_id: DWORD,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct TRUSTEE_W {
    p_multiple_trustee: *mut TRUSTEE_W,
    multiple_trustee_operation: i32,
    trustee_form: i32,
    trustee_type: i32,
    ptstr_name: LPWSTR,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct EXPLICIT_ACCESS_W {
    grf_access_permissions: DWORD,
    grf_access_mode: i32,
    grf_inheritance: DWORD,
    trustee: TRUSTEE_W,
}

#[link(name = "kernel32")]
extern "system" {
    fn CreateJobObjectW(lp_job_attributes: *mut c_void, lp_name: LPCWSTR) -> HANDLE;
    fn SetInformationJobObject(
        h_job: HANDLE,
        job_object_info_class: i32,
        lp_job_object_info: *const c_void,
        cb_job_object_info_length: DWORD,
    ) -> BOOL;
    fn AssignProcessToJobObject(h_job: HANDLE, h_process: HANDLE) -> BOOL;
    fn CloseHandle(h_object: HANDLE) -> BOOL;
    fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    fn GetLastError() -> DWORD;
    fn GetStdHandle(n_std_handle: DWORD) -> HANDLE;
    fn InitializeProcThreadAttributeList(
        lp_attribute_list: LPPROC_THREAD_ATTRIBUTE_LIST,
        dw_attribute_count: DWORD,
        dw_flags: DWORD,
        lp_size: *mut usize,
    ) -> BOOL;
    fn UpdateProcThreadAttribute(
        lp_attribute_list: LPPROC_THREAD_ATTRIBUTE_LIST,
        dw_flags: DWORD,
        attribute: usize,
        lp_value: *const c_void,
        cb_size: usize,
        lp_previous_value: *mut c_void,
        lp_return_size: *mut usize,
    ) -> BOOL;
    fn DeleteProcThreadAttributeList(lp_attribute_list: LPPROC_THREAD_ATTRIBUTE_LIST);
    fn CreateFileW(
        lp_file_name: LPCWSTR,
        dw_desired_access: DWORD,
        dw_share_mode: DWORD,
        lp_security_attributes: *const SECURITY_ATTRIBUTES,
        dw_creation_disposition: DWORD,
        dw_flags_and_attributes: DWORD,
        h_template_file: HANDLE,
    ) -> HANDLE;
    fn CreateProcessW(
        lp_application_name: LPCWSTR,
        lp_command_line: LPWSTR,
        lp_process_attributes: *const SECURITY_ATTRIBUTES,
        lp_thread_attributes: *const SECURITY_ATTRIBUTES,
        b_inherit_handles: BOOL,
        dw_creation_flags: DWORD,
        lp_environment: *const c_void,
        lp_current_directory: LPCWSTR,
        lp_startup_info: *const STARTUPINFOW,
        lp_process_information: *mut PROCESS_INFORMATION,
    ) -> BOOL;
    fn ResumeThread(h_thread: HANDLE) -> DWORD;
    fn TerminateProcess(h_process: HANDLE, u_exit_code: u32) -> BOOL;
    fn WaitForSingleObject(h_handle: HANDLE, dw_milliseconds: DWORD) -> DWORD;
    fn GetExitCodeProcess(h_process: HANDLE, lp_exit_code: *mut DWORD) -> BOOL;
}

#[link(name = "userenv")]
extern "system" {
    fn CreateAppContainerProfile(
        psz_app_container_name: LPCWSTR,
        psz_display_name: LPCWSTR,
        psz_description: LPCWSTR,
        p_capabilities: *mut SID_AND_ATTRIBUTES,
        dw_capability_count: DWORD,
        pp_sid_app_container_sid: *mut PSID,
    ) -> HRESULT;
    fn DeriveAppContainerSidFromAppContainerName(
        psz_app_container_name: LPCWSTR,
        ppsid_app_container_sid: *mut PSID,
    ) -> HRESULT;
    fn DeleteAppContainerProfile(psz_app_container_name: LPCWSTR) -> HRESULT;
}

#[link(name = "advapi32")]
extern "system" {
    fn FreeSid(p_sid: PSID) -> *mut c_void;
    fn ConvertStringSidToSidW(string_sid: LPCWSTR, sid: *mut PSID) -> BOOL;
    fn GetNamedSecurityInfoW(
        p_object_name: LPCWSTR,
        object_type: i32,
        security_info: DWORD,
        ppsid_owner: *mut PSID,
        ppsid_group: *mut PSID,
        pp_dacl: *mut PACL,
        pp_sacl: *mut PACL,
        pp_security_descriptor: *mut PSECURITY_DESCRIPTOR,
    ) -> DWORD;
    fn SetEntriesInAclW(
        c_count_of_explicit_entries: DWORD,
        p_list_of_explicit_entries: *const EXPLICIT_ACCESS_W,
        old_acl: PACL,
        new_acl: *mut PACL,
    ) -> DWORD;
    fn SetNamedSecurityInfoW(
        p_object_name: LPWSTR,
        object_type: i32,
        security_info: DWORD,
        psid_owner: PSID,
        psid_group: PSID,
        p_dacl: PACL,
        p_sacl: PACL,
    ) -> DWORD;
    fn GetSecurityInfo(
        handle: HANDLE,
        object_type: i32,
        security_info: DWORD,
        ppsid_owner: *mut PSID,
        ppsid_group: *mut PSID,
        pp_dacl: *mut PACL,
        pp_sacl: *mut PACL,
        pp_security_descriptor: *mut PSECURITY_DESCRIPTOR,
    ) -> DWORD;
    fn SetSecurityInfo(
        handle: HANDLE,
        object_type: i32,
        security_info: DWORD,
        psid_owner: PSID,
        psid_group: PSID,
        p_dacl: PACL,
        p_sacl: PACL,
    ) -> DWORD;
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn path_to_wide_nul(p: &Path) -> Vec<u16> {
    p.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// 探测当前 Windows 环境的 Job Object 与 AppContainer 可用性。
pub(crate) fn probe_windows_sandbox() -> (bool, bool) {
    let job_ok = unsafe {
        let h = CreateJobObjectW(null_mut(), null());
        if h.is_null() {
            false
        } else {
            let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            info.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let ok = SetInformationJobObject(
                h,
                JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                std::ptr::from_ref(&info).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as DWORD,
            ) != 0;
            CloseHandle(h);
            ok
        }
    };

    if std::env::var_os("ZPF_WINDOWS_APPCONTAINER")
        .is_some_and(|v| v == "0" || v.eq_ignore_ascii_case("false"))
    {
        return (job_ok, false);
    }

    let probe_name = format!("zpf.sbx.probe.{}", std::process::id());
    let w_name = to_wide_nul(&probe_name);
    let w_disp = to_wide_nul("ZPF Probe AppContainer");
    let appcontainer_ok = unsafe {
        let mut sid: PSID = null_mut();
        let hr = CreateAppContainerProfile(
            w_name.as_ptr(),
            w_disp.as_ptr(),
            w_disp.as_ptr(),
            null_mut(),
            0,
            &mut sid,
        );
        if hr == 0 {
            if !sid.is_null() {
                FreeSid(sid);
            }
            let _ = DeleteAppContainerProfile(w_name.as_ptr());
            true
        } else if hr == HRESULT_ALREADY_EXISTS {
            let hr2 = DeriveAppContainerSidFromAppContainerName(w_name.as_ptr(), &mut sid);
            if !sid.is_null() {
                FreeSid(sid);
            }
            hr2 == 0
        } else {
            false
        }
    };

    (job_ok, appcontainer_ok)
}

/// 受管 Win32 Job Object 句柄：随 `SandboxedChild` 存活，确保进程数、内存、CPU 上限与孤儿进程强杀生效。
#[derive(Debug)]
pub(crate) struct WindowsJobGuard {
    handle: HANDLE,
}
unsafe impl Send for WindowsJobGuard {}
unsafe impl Sync for WindowsJobGuard {}

impl Drop for WindowsJobGuard {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                CloseHandle(self.handle);
            }
        }
    }
}

fn attach_child_to_job_object(
    plan: &WindowsSandboxPlan,
    child_handle: RawHandle,
) -> Result<WindowsJobGuard, SandboxError> {
    if child_handle.is_null() {
        return Err(SandboxError::Platform(
            "子进程句柄为空，无法绑定 Windows Job Object".to_string(),
        ));
    }
    let job = unsafe { CreateJobObjectW(null_mut(), null()) };
    if job.is_null() {
        return Err(SandboxError::Platform(format!(
            "CreateJobObjectW 失败 (err={})",
            unsafe { GetLastError() }
        )));
    }
    let guard = WindowsJobGuard { handle: job };

    let mut ext = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    let mut flags = JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
    if plan.job_kill_on_close {
        flags |= JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    }
    if let Some(limit) = plan.job_active_process_limit {
        flags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        ext.basic_limit_information.active_process_limit = limit;
    }
    if let Some(mem_bytes) = plan.job_memory_limit {
        flags |= JOB_OBJECT_LIMIT_JOB_MEMORY;
        ext.job_memory_limit = mem_bytes;
    }
    if let Some(cpu_100ns) = plan.job_cpu_time_limit_100ns {
        flags |= JOB_OBJECT_LIMIT_JOB_TIME;
        ext.basic_limit_information.per_job_user_time_limit = cpu_100ns;
    }
    ext.basic_limit_information.limit_flags = flags;

    let ok_ext = unsafe {
        SetInformationJobObject(
            guard.handle,
            JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
            std::ptr::from_ref(&ext).cast(),
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as DWORD,
        )
    };
    if ok_ext == 0 {
        return Err(SandboxError::Platform(format!(
            "SetInformationJobObject(ExtendedLimit) 失败 (err={})",
            unsafe { GetLastError() }
        )));
    }

    if plan.job_ui_restrictions != 0 {
        let ui = JOBOBJECT_BASIC_UI_RESTRICTIONS {
            ui_restrictions_class: plan.job_ui_restrictions,
        };
        let _ = unsafe {
            SetInformationJobObject(
                guard.handle,
                JOB_OBJECT_BASIC_UI_RESTRICTIONS_CLASS,
                std::ptr::from_ref(&ui).cast(),
                size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as DWORD,
            )
        };
    }

    let assigned = unsafe { AssignProcessToJobObject(guard.handle, child_handle.cast()) };
    if assigned == 0 {
        return Err(SandboxError::Platform(format!(
            "AssignProcessToJobObject 失败 (err={})",
            unsafe { GetLastError() }
        )));
    }

    Ok(guard)
}

pub(crate) struct WindowsSpawnedProcess {
    pid: u32,
    handle: HANDLE,
}
unsafe impl Send for WindowsSpawnedProcess {}
unsafe impl Sync for WindowsSpawnedProcess {}

impl Drop for WindowsSpawnedProcess {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                CloseHandle(self.handle);
            }
            self.handle = null_mut();
        }
    }
}

impl WindowsSpawnedProcess {
    pub(crate) fn id(&self) -> u32 {
        self.pid
    }

    pub(crate) async fn wait(&mut self) -> std::io::Result<u32> {
        let raw = self.handle as usize;
        tokio::task::spawn_blocking(move || {
            let h = raw as HANDLE;
            let wait_rc = unsafe { WaitForSingleObject(h, INFINITE) };
            if wait_rc != WAIT_OBJECT_0 {
                return Err(std::io::Error::last_os_error());
            }
            let mut code: DWORD = 0;
            if unsafe { GetExitCodeProcess(h, &mut code) } == 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(code)
        })
        .await
        .map_err(std::io::Error::other)?
    }

    pub(crate) fn start_kill(&mut self) -> std::io::Result<()> {
        if self.handle.is_null() {
            return Ok(());
        }
        let ok = unsafe { TerminateProcess(self.handle, 1) };
        if ok == 0 {
            let mut code: DWORD = STILL_ACTIVE;
            if unsafe { GetExitCodeProcess(self.handle, &mut code) } != 0 && code != STILL_ACTIVE {
                return Ok(());
            }
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    pub(crate) fn try_wait(&mut self) -> std::io::Result<Option<u32>> {
        if self.handle.is_null() {
            return Ok(Some(0));
        }
        let mut code: DWORD = STILL_ACTIVE;
        if unsafe { GetExitCodeProcess(self.handle, &mut code) } == 0 {
            return Err(std::io::Error::last_os_error());
        }
        if code == STILL_ACTIVE {
            Ok(None)
        } else {
            Ok(Some(code))
        }
    }
}

pub(crate) struct WindowsSpawnedIo {
    pub process: WindowsSpawnedProcess,
    pub stdin: Option<NamedPipeServer>,
    pub stdout: Option<NamedPipeServer>,
    pub stderr: Option<NamedPipeServer>,
    pub job_guard: Option<WindowsJobGuard>,
}

struct OwnedWinHandle {
    handle: HANDLE,
    owned: bool,
}

impl OwnedWinHandle {
    fn owned(handle: HANDLE) -> Self {
        Self {
            handle,
            owned: true,
        }
    }

    fn borrowed(handle: HANDLE) -> Self {
        Self {
            handle,
            owned: false,
        }
    }

    fn raw(&self) -> HANDLE {
        self.handle
    }
}

impl Drop for OwnedWinHandle {
    fn drop(&mut self) {
        if self.owned && !self.handle.is_null() && self.handle != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.handle);
            }
            self.handle = null_mut();
        }
    }
}

struct ProcThreadAttrList {
    buf: Vec<u64>,
    initialized: bool,
}

impl ProcThreadAttrList {
    fn new(attr_count: DWORD) -> Result<Self, SandboxError> {
        let mut size: usize = 0;
        unsafe {
            InitializeProcThreadAttributeList(null_mut(), attr_count, 0, &mut size);
        }
        let err = unsafe { GetLastError() };
        if size == 0 || err != ERROR_INSUFFICIENT_BUFFER {
            return Err(SandboxError::Platform(format!(
                "InitializeProcThreadAttributeList 查询尺寸失败 (err={err})"
            )));
        }
        let words = size.div_ceil(size_of::<u64>());
        let mut buf = vec![0u64; words];
        let ok = unsafe {
            InitializeProcThreadAttributeList(buf.as_mut_ptr().cast(), attr_count, 0, &mut size)
        };
        if ok == 0 {
            return Err(SandboxError::Platform(format!(
                "InitializeProcThreadAttributeList 初始化失败 (err={})",
                unsafe { GetLastError() }
            )));
        }
        Ok(Self {
            buf,
            initialized: true,
        })
    }

    fn as_mut_ptr(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.buf.as_mut_ptr().cast()
    }

    unsafe fn update(
        &mut self,
        attribute: usize,
        value: *const c_void,
        size: usize,
    ) -> Result<(), SandboxError> {
        let ok = UpdateProcThreadAttribute(
            self.as_mut_ptr(),
            0,
            attribute,
            value,
            size,
            null_mut(),
            null_mut(),
        );
        if ok == 0 {
            return Err(SandboxError::Platform(format!(
                "UpdateProcThreadAttribute({attribute:#x}) 失败 (err={})",
                GetLastError()
            )));
        }
        Ok(())
    }
}

impl Drop for ProcThreadAttrList {
    fn drop(&mut self) {
        if self.initialized {
            unsafe {
                DeleteProcThreadAttributeList(self.as_mut_ptr());
            }
            self.initialized = false;
        }
    }
}

struct WindowsAppContainerContext {
    plan: WindowsSandboxPlan,
    app_sid: PSID,
    cap_sids: Vec<PSID>,
    cap_attrs: Vec<SID_AND_ATTRIBUTES>,
}
unsafe impl Send for WindowsAppContainerContext {}
unsafe impl Sync for WindowsAppContainerContext {}

impl Drop for WindowsAppContainerContext {
    fn drop(&mut self) {
        unsafe {
            if !self.app_sid.is_null() {
                FreeSid(self.app_sid);
            }
            for sid in self.cap_sids.drain(..) {
                if !sid.is_null() {
                    LocalFree(sid);
                }
            }
        }
    }
}

fn create_stdio_pipe(for_stdin: bool) -> Result<(NamedPipeServer, OwnedWinHandle), SandboxError> {
    let seq = NEXT_STDIO_PIPE_SEQ.fetch_add(1, Ordering::Relaxed);
    let pipe_name = format!(r"\\.\pipe\zpf-sbx-stdio-{}-{seq}", std::process::id());
    let mut opts = ServerOptions::new();
    opts.first_pipe_instance(true)
        .max_instances(1)
        .reject_remote_clients(true);
    if for_stdin {
        opts.access_inbound(false).access_outbound(true);
    } else {
        opts.access_inbound(true).access_outbound(false);
    }
    let server = opts
        .create(&pipe_name)
        .map_err(|e| SandboxError::Platform(format!("创建 stdio 命名管道失败: {e}")))?;

    let w_name = to_wide_nul(&pipe_name);
    let sa = SECURITY_ATTRIBUTES {
        n_length: size_of::<SECURITY_ATTRIBUTES>() as DWORD,
        lp_security_descriptor: null_mut(),
        b_inherit_handle: 1,
    };
    let access = if for_stdin {
        GENERIC_READ_MASK
    } else {
        GENERIC_WRITE_MASK
    };
    let client = unsafe {
        CreateFileW(
            w_name.as_ptr(),
            access,
            0,
            &sa,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        )
    };
    if client == INVALID_HANDLE_VALUE || client.is_null() {
        return Err(SandboxError::Platform(format!(
            "打开 stdio 管道客户端句柄失败 (err={})",
            unsafe { GetLastError() }
        )));
    }
    Ok((server, OwnedWinHandle::owned(client)))
}

fn open_nul_inheritable(access: DWORD) -> Result<OwnedWinHandle, SandboxError> {
    let w_nul = to_wide_nul("NUL");
    let sa = SECURITY_ATTRIBUTES {
        n_length: size_of::<SECURITY_ATTRIBUTES>() as DWORD,
        lp_security_descriptor: null_mut(),
        b_inherit_handle: 1,
    };
    let h = unsafe {
        CreateFileW(
            w_nul.as_ptr(),
            access,
            FILE_SHARE_READ_WRITE,
            &sa,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE || h.is_null() {
        return Err(SandboxError::Platform(format!(
            "打开 NUL 句柄失败 (err={})",
            unsafe { GetLastError() }
        )));
    }
    Ok(OwnedWinHandle::owned(h))
}

fn prepare_std_handle(
    mode: StdioMode,
    for_stdin: bool,
    std_id: DWORD,
) -> Result<(Option<NamedPipeServer>, OwnedWinHandle), SandboxError> {
    match mode {
        StdioMode::Piped => {
            let (srv, h) = create_stdio_pipe(for_stdin)?;
            Ok((Some(srv), h))
        }
        StdioMode::Null => {
            let access = if for_stdin {
                GENERIC_READ_MASK
            } else {
                GENERIC_WRITE_MASK
            };
            Ok((None, open_nul_inheritable(access)?))
        }
        StdioMode::Inherit => {
            let h = unsafe { GetStdHandle(std_id) };
            if h.is_null() || h == INVALID_HANDLE_VALUE {
                let access = if for_stdin {
                    GENERIC_READ_MASK
                } else {
                    GENERIC_WRITE_MASK
                };
                Ok((None, open_nul_inheritable(access)?))
            } else {
                Ok((None, OwnedWinHandle::borrowed(h)))
            }
        }
    }
}

fn append_windows_arg(cmdline: &mut Vec<u16>, arg: &OsStr) {
    let units: Vec<u16> = arg.encode_wide().collect();
    let needs_quote = units.is_empty()
        || units
            .iter()
            .any(|&u| u == b' ' as u16 || u == b'\t' as u16 || u == b'"' as u16);
    if !needs_quote {
        cmdline.extend_from_slice(&units);
        return;
    }
    cmdline.push(b'"' as u16);
    let mut backslashes: usize = 0;
    for &u in &units {
        if u == b'\\' as u16 {
            backslashes += 1;
        } else if u == b'"' as u16 {
            for _ in 0..(backslashes * 2 + 1) {
                cmdline.push(b'\\' as u16);
            }
            cmdline.push(b'"' as u16);
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                cmdline.push(b'\\' as u16);
            }
            backslashes = 0;
            cmdline.push(u);
        }
    }
    for _ in 0..(backslashes * 2) {
        cmdline.push(b'\\' as u16);
    }
    cmdline.push(b'"' as u16);
}

fn build_windows_cmdline(program: &Path, args: &[OsString]) -> Vec<u16> {
    let mut cmdline = Vec::new();
    append_windows_arg(&mut cmdline, program.as_os_str());
    for arg in args {
        cmdline.push(b' ' as u16);
        append_windows_arg(&mut cmdline, arg.as_os_str());
    }
    cmdline.push(0);
    cmdline
}

fn build_windows_env_block(envs: &[(String, OsString)]) -> Vec<u16> {
    let mut sorted: Vec<(&str, &OsStr)> = envs
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_os_str()))
        .collect();
    sorted.sort_by(|a, b| a.0.to_ascii_uppercase().cmp(&b.0.to_ascii_uppercase()));
    let mut block = Vec::new();
    for (k, v) in sorted {
        block.extend(k.encode_utf16());
        block.push(b'=' as u16);
        block.extend(v.encode_wide());
        block.push(0);
    }
    if block.is_empty() {
        block.push(0);
    }
    block.push(0);
    block
}

fn strip_verbatim_drive_prefix(path: &Path) -> Vec<u16> {
    let units: Vec<u16> = path.as_os_str().encode_wide().collect();
    let slice = if units.len() >= 6
        && units[0] == b'\\' as u16
        && units[1] == b'\\' as u16
        && units[2] == b'?' as u16
        && units[3] == b'\\' as u16
        && units[5] == b':' as u16
    {
        &units[4..]
    } else {
        &units[..]
    };
    let mut out = Vec::with_capacity(slice.len() + 1);
    out.extend_from_slice(slice);
    out.push(0);
    out
}

fn prepare_appcontainer_context(
    subject: &str,
    program_paths: &[PathBuf],
    profile: &SandboxProfile,
) -> Result<WindowsAppContainerContext, SandboxError> {
    let plan = generate_windows_sandbox_plan(subject, program_paths, profile)?;
    let w_name = to_wide_nul(&plan.container_name);
    let w_disp = to_wide_nul(&plan.display_name);

    let mut app_sid: PSID = null_mut();
    let hr = unsafe {
        CreateAppContainerProfile(
            w_name.as_ptr(),
            w_disp.as_ptr(),
            w_disp.as_ptr(),
            null_mut(),
            0,
            &mut app_sid,
        )
    };
    if hr != 0 {
        if hr == HRESULT_ALREADY_EXISTS {
            let hr2 = unsafe {
                DeriveAppContainerSidFromAppContainerName(w_name.as_ptr(), &mut app_sid)
            };
            if hr2 != 0 || app_sid.is_null() {
                return Err(SandboxError::Platform(format!(
                    "DeriveAppContainerSidFromAppContainerName 失败 (hr={hr2:#x})"
                )));
            }
        } else {
            return Err(SandboxError::Platform(format!(
                "CreateAppContainerProfile 失败 (hr={hr:#x})"
            )));
        }
    }

    let mut ctx = WindowsAppContainerContext {
        plan,
        app_sid,
        cap_sids: Vec::new(),
        cap_attrs: Vec::new(),
    };

    for sid_str in &ctx.plan.capability_sids {
        let w_sid = to_wide_nul(sid_str);
        let mut cap_psid: PSID = null_mut();
        let ok = unsafe { ConvertStringSidToSidW(w_sid.as_ptr(), &mut cap_psid) };
        if ok == 0 || cap_psid.is_null() {
            return Err(SandboxError::Platform(format!(
                "ConvertStringSidToSidW({sid_str}) 失败 (err={})",
                unsafe { GetLastError() }
            )));
        }
        ctx.cap_sids.push(cap_psid);
        ctx.cap_attrs.push(SID_AND_ATTRIBUTES {
            sid: cap_psid,
            attributes: SE_GROUP_ENABLED,
        });
    }

    for rule in &ctx.plan.dacl_rules {
        if !rule.path.exists() {
            continue;
        }
        let is_dir = rule.path.is_dir();
        let (mask, inherit) = match rule.access {
            WindowsDaclAccess::ReadExecute => (
                GENERIC_READ_EXECUTE_MASK,
                if is_dir {
                    OBJECT_AND_CONTAINER_INHERIT
                } else {
                    NO_INHERITANCE
                },
            ),
            WindowsDaclAccess::ReadWriteModify => (
                GENERIC_ALL_MASK,
                if is_dir {
                    OBJECT_AND_CONTAINER_INHERIT
                } else {
                    NO_INHERITANCE
                },
            ),
        };
        if let Err(e) = grant_sid_on_file_path(&rule.path, ctx.app_sid, mask, inherit) {
            if rule.access == WindowsDaclAccess::ReadWriteModify {
                return Err(e);
            }
        }
    }

    Ok(ctx)
}

fn grant_sid_on_file_path(
    path: &Path,
    sid: PSID,
    access_mask: DWORD,
    inheritance: DWORD,
) -> Result<(), SandboxError> {
    let mut w_path = path_to_wide_nul(path);
    let mut old_dacl: PACL = null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();

    let get_rc = unsafe {
        GetNamedSecurityInfoW(
            w_path.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            &mut old_dacl,
            null_mut(),
            &mut sd,
        )
    };
    if get_rc != ERROR_SUCCESS {
        return Err(SandboxError::Platform(format!(
            "GetNamedSecurityInfoW(`{}`) 失败: {get_rc}",
            path.display()
        )));
    }

    let ea = EXPLICIT_ACCESS_W {
        grf_access_permissions: access_mask,
        grf_access_mode: GRANT_ACCESS,
        grf_inheritance: inheritance,
        trustee: TRUSTEE_W {
            p_multiple_trustee: null_mut(),
            multiple_trustee_operation: 0,
            trustee_form: TRUSTEE_IS_SID,
            trustee_type: TRUSTEE_IS_UNKNOWN,
            ptstr_name: sid.cast(),
        },
    };

    let mut new_dacl: PACL = null_mut();
    let acl_rc = unsafe { SetEntriesInAclW(1, &ea, old_dacl, &mut new_dacl) };
    if acl_rc != ERROR_SUCCESS {
        unsafe {
            if !sd.is_null() {
                LocalFree(sd);
            }
        }
        return Err(SandboxError::Platform(format!(
            "SetEntriesInAclW(`{}`) 失败: {acl_rc}",
            path.display()
        )));
    }

    let set_rc = unsafe {
        SetNamedSecurityInfoW(
            w_path.as_mut_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            new_dacl,
            null_mut(),
        )
    };
    unsafe {
        if !new_dacl.is_null() {
            LocalFree(new_dacl);
        }
        if !sd.is_null() {
            LocalFree(sd);
        }
    }
    if set_rc != ERROR_SUCCESS {
        return Err(SandboxError::Platform(format!(
            "SetNamedSecurityInfoW(`{}`) 失败: {set_rc}",
            path.display()
        )));
    }
    Ok(())
}

fn grant_sid_on_kernel_handle(
    handle: HANDLE,
    sid: PSID,
    access_mask: DWORD,
) -> Result<(), SandboxError> {
    let mut old_dacl: PACL = null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    let get_rc = unsafe {
        GetSecurityInfo(
            handle,
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            &mut old_dacl,
            null_mut(),
            &mut sd,
        )
    };
    if get_rc != ERROR_SUCCESS {
        return Err(SandboxError::Platform(format!(
            "GetSecurityInfo(kernel_handle) 失败: {get_rc}"
        )));
    }
    let ea = EXPLICIT_ACCESS_W {
        grf_access_permissions: access_mask,
        grf_access_mode: GRANT_ACCESS,
        grf_inheritance: NO_INHERITANCE,
        trustee: TRUSTEE_W {
            p_multiple_trustee: null_mut(),
            multiple_trustee_operation: 0,
            trustee_form: TRUSTEE_IS_SID,
            trustee_type: TRUSTEE_IS_UNKNOWN,
            ptstr_name: sid.cast(),
        },
    };
    let mut new_dacl: PACL = null_mut();
    let acl_rc = unsafe { SetEntriesInAclW(1, &ea, old_dacl, &mut new_dacl) };
    if acl_rc != ERROR_SUCCESS {
        unsafe {
            if !sd.is_null() {
                LocalFree(sd);
            }
        }
        return Err(SandboxError::Platform(format!(
            "SetEntriesInAclW(kernel_handle) 失败: {acl_rc}"
        )));
    }
    let set_rc = unsafe {
        SetSecurityInfo(
            handle,
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            new_dacl,
            null_mut(),
        )
    };
    unsafe {
        if !new_dacl.is_null() {
            LocalFree(new_dacl);
        }
        if !sd.is_null() {
            LocalFree(sd);
        }
    }
    if set_rc != ERROR_SUCCESS {
        return Err(SandboxError::Platform(format!(
            "SetSecurityInfo(kernel_handle) 失败: {set_rc}"
        )));
    }
    Ok(())
}

struct WindowsSpawnParams<'a> {
    program: &'a Path,
    args: &'a [OsString],
    envs: &'a [(String, OsString)],
    current_dir: Option<&'a Path>,
    stdin_mode: StdioMode,
    stdout_mode: StdioMode,
    stderr_mode: StdioMode,
    attach_job: bool,
}

impl WindowsAppContainerContext {
    async fn spawn_process(
        &mut self,
        params: &WindowsSpawnParams<'_>,
    ) -> Result<WindowsSpawnedIo, SandboxError> {
        let (mut process, stdin_server, stdout_server, stderr_server, job_guard) = {
            let w_app = path_to_wide_nul(params.program);
            let mut w_cmdline = build_windows_cmdline(params.program, params.args);
            let w_env = build_windows_env_block(params.envs);
            let w_cwd_buf = params.current_dir.map(strip_verbatim_drive_prefix);
            let w_cwd_ptr = w_cwd_buf.as_ref().map_or(null(), |v| v.as_ptr());

            let sec_caps = SECURITY_CAPABILITIES {
                app_container_sid: self.app_sid,
                capabilities: if self.cap_attrs.is_empty() {
                    null_mut()
                } else {
                    self.cap_attrs.as_mut_ptr()
                },
                capability_count: self.cap_attrs.len() as DWORD,
                reserved: 0,
            };

            let (stdin_server, stdout_server, stderr_server, pi) = {
                let _lock = CREATE_PROCESS_LOCK
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());

                let (stdin_server, child_stdin) =
                    prepare_std_handle(params.stdin_mode, true, STD_INPUT_HANDLE)?;
                let (stdout_server, child_stdout) =
                    prepare_std_handle(params.stdout_mode, false, STD_OUTPUT_HANDLE)?;
                let (stderr_server, child_stderr) =
                    prepare_std_handle(params.stderr_mode, false, STD_ERROR_HANDLE)?;

                let inherit_handles: [HANDLE; 3] =
                    [child_stdin.raw(), child_stdout.raw(), child_stderr.raw()];

                let mut attr_list = ProcThreadAttrList::new(2)?;
                unsafe {
                    attr_list.update(
                        PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
                        std::ptr::from_ref(&sec_caps).cast(),
                        size_of::<SECURITY_CAPABILITIES>(),
                    )?;
                    attr_list.update(
                        PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                        inherit_handles.as_ptr().cast(),
                        size_of_val(&inherit_handles),
                    )?;
                }

                let si = STARTUPINFOW {
                    cb: size_of::<STARTUPINFOEXW>() as DWORD,
                    lp_reserved: null_mut(),
                    lp_desktop: null_mut(),
                    lp_title: null_mut(),
                    dw_x: 0,
                    dw_y: 0,
                    dw_x_size: 0,
                    dw_y_size: 0,
                    dw_x_count_chars: 0,
                    dw_y_count_chars: 0,
                    dw_fill_attribute: 0,
                    dw_flags: STARTF_USESTDHANDLES,
                    w_show_window: 0,
                    cb_reserved2: 0,
                    lp_reserved2: null_mut(),
                    h_std_input: child_stdin.raw(),
                    h_std_output: child_stdout.raw(),
                    h_std_error: child_stderr.raw(),
                };
                let si_ex = STARTUPINFOEXW {
                    startup_info: si,
                    lp_attribute_list: attr_list.as_mut_ptr(),
                };
                let mut pi = PROCESS_INFORMATION {
                    h_process: null_mut(),
                    h_thread: null_mut(),
                    dw_process_id: 0,
                    dw_thread_id: 0,
                };

                let flags = EXTENDED_STARTUPINFO_PRESENT
                    | CREATE_UNICODE_ENVIRONMENT
                    | CREATE_NO_WINDOW
                    | CREATE_SUSPENDED;
                let ok = unsafe {
                    CreateProcessW(
                        w_app.as_ptr(),
                        w_cmdline.as_mut_ptr(),
                        null(),
                        null(),
                        1,
                        flags,
                        w_env.as_ptr().cast(),
                        w_cwd_ptr,
                        std::ptr::from_ref(&si_ex).cast(),
                        &mut pi,
                    )
                };
                if ok == 0 {
                    return Err(SandboxError::Platform(format!(
                        "CreateProcessW(`{}` AppContainer) 失败 (err={})",
                        params.program.display(),
                        unsafe { GetLastError() }
                    )));
                }
                (stdin_server, stdout_server, stderr_server, pi)
            };

            let thread_guard = OwnedWinHandle::owned(pi.h_thread);
            let mut process = WindowsSpawnedProcess {
                pid: pi.dw_process_id,
                handle: pi.h_process,
            };

            let job_guard = if params.attach_job {
                match attach_child_to_job_object(&self.plan, pi.h_process.cast()) {
                    Ok(g) => Some(g),
                    Err(e) => {
                        let _ = process.start_kill();
                        return Err(e);
                    }
                }
            } else {
                None
            };

            let resumed = unsafe { ResumeThread(thread_guard.raw()) };
            drop(thread_guard);
            if resumed == u32::MAX {
                let err = unsafe { GetLastError() };
                let _ = process.start_kill();
                return Err(SandboxError::Platform(format!(
                    "ResumeThread 失败 (err={err})"
                )));
            }

            (process, stdin_server, stdout_server, stderr_server, job_guard)
        };

        if let Some(ref srv) = stdin_server {
            srv.connect().await.map_err(|e| {
                let _ = process.start_kill();
                SandboxError::Platform(format!("连接 stdin 命名管道失败: {e}"))
            })?;
        }
        if let Some(ref srv) = stdout_server {
            srv.connect().await.map_err(|e| {
                let _ = process.start_kill();
                SandboxError::Platform(format!("连接 stdout 命名管道失败: {e}"))
            })?;
        }
        if let Some(ref srv) = stderr_server {
            srv.connect().await.map_err(|e| {
                let _ = process.start_kill();
                SandboxError::Platform(format!("连接 stderr 命名管道失败: {e}"))
            })?;
        }

        Ok(WindowsSpawnedIo {
            process,
            stdin: stdin_server,
            stdout: stdout_server,
            stderr: stderr_server,
            job_guard,
        })
    }
}

fn to_stdio(mode: StdioMode) -> Stdio {
    match mode {
        StdioMode::Piped => Stdio::piped(),
        StdioMode::Null => Stdio::null(),
        StdioMode::Inherit => Stdio::inherit(),
    }
}

/// 在 Windows 上启动受限子进程（优先 AppContainer + Job Object；能力降级时回退 Job Object 或纯环境隔离）。
pub(crate) async fn spawn_windows(
    command: &SandboxCommand,
    primary_program: &Path,
    program_paths: &[PathBuf],
    profile: &SandboxProfile,
    subject: &str,
    apply_os_sandbox: bool,
    audit_warning: Option<String>,
) -> Result<SandboxedChild, SandboxError> {
    let caps = supports();
    let envs = resolve_effective_env(profile, command, |k| std::env::var_os(k));

    if apply_os_sandbox && caps.windows_appcontainer_available {
        let mut ctx = prepare_appcontainer_context(subject, program_paths, profile)?;
        for &raw_h in &command.windows_grant_handles {
            grant_sid_on_kernel_handle(raw_h as HANDLE, ctx.app_sid, GENERIC_READ_WRITE_MASK)?;
        }
        let spawn_params = WindowsSpawnParams {
            program: primary_program,
            args: &command.args,
            envs: &envs,
            current_dir: profile.working_dir.as_deref(),
            stdin_mode: command.stdin,
            stdout_mode: command.stdout,
            stderr_mode: command.stderr,
            attach_job: caps.windows_job_available,
        };
        let spawned = ctx.spawn_process(&spawn_params).await?;
        return Ok(SandboxedChild::from_windows_appcontainer(
            spawned,
            profile.limits.kill_on_drop,
            true,
            audit_warning,
        ));
    }

    let mut cmd = Command::new(primary_program);
    cmd.args(&command.args)
        .env_clear()
        .envs(envs)
        .stdin(to_stdio(command.stdin))
        .stdout(to_stdio(command.stdout))
        .stderr(to_stdio(command.stderr))
        .creation_flags(CREATE_NO_WINDOW);
    if let Some(wd) = &profile.working_dir {
        cmd.current_dir(wd);
    }

    let mut child = cmd.spawn().map_err(|source| SandboxError::SpawnFailed {
        program: primary_program.to_path_buf(),
        source,
    })?;

    let job_guard = if apply_os_sandbox && caps.windows_job_available {
        let plan = generate_windows_sandbox_plan(subject, program_paths, profile)?;
        if let Some(raw_h) = child.raw_handle() {
            match attach_child_to_job_object(&plan, raw_h) {
                Ok(g) => Some(g),
                Err(e) => {
                    let _ = child.start_kill();
                    return Err(e);
                }
            }
        } else {
            None
        }
    } else {
        None
    };

    Ok(SandboxedChild::from_tokio(
        child,
        false,
        profile.limits.kill_on_drop,
        apply_os_sandbox && job_guard.is_some(),
        audit_warning,
        job_guard,
    ))
}
```

- [ ] **Step 8：更新 `crates/zpf-sandbox/src/capabilities.rs` 接通真实三平台探针，并补充平台探针单元测试**

将 `crates/zpf-sandbox/src/capabilities.rs` 中的 `probe_uncached()` 替换为完整三平台探测实现：

```rust
/// 无缓存地探测当前宿主平台的 OS 沙箱能力。
pub fn probe_uncached() -> SandboxCapabilities {
    #[cfg(target_os = "linux")]
    {
        let landlock_abi = crate::linux::probe_landlock_abi();
        let seccomp_available = crate::linux::probe_seccomp_available();
        SandboxCapabilities {
            platform: "linux",
            fs_enforced: landlock_abi >= 1,
            process_spawn_enforced: seccomp_available,
            net_none_enforced: seccomp_available || landlock_abi >= 4,
            // Landlock ABI v4+ 仅按 TCP 端口过滤，不能按目标 IP 区分回环与公网
            net_loopback_enforced: false,
            net_port_enforced: landlock_abi >= 4,
            // UDS 代理模式：Seccomp 禁 AF_INET/AF_INET6 + 放行 AF_UNIX + Landlock 限定 UDS 路径
            proxy_uds_enforced: seccomp_available && landlock_abi >= 1,
            resource_limits_enforced: true,
            landlock_abi,
            seccomp_available,
            macos_sandbox_exec: None,
            windows_job_available: false,
            windows_appcontainer_available: false,
        }
    }
    #[cfg(target_os = "macos")]
    {
        use crate::macos::{DefaultMacOsSandboxDriver, MacOsSandboxDriver};
        let bin = DefaultMacOsSandboxDriver.binary_path();
        let ok = bin.is_some();
        SandboxCapabilities {
            platform: "macos",
            fs_enforced: ok,
            process_spawn_enforced: ok,
            net_none_enforced: ok,
            net_loopback_enforced: ok,
            net_port_enforced: ok,
            proxy_uds_enforced: ok,
            resource_limits_enforced: true,
            landlock_abi: 0,
            seccomp_available: false,
            macos_sandbox_exec: bin,
            windows_job_available: false,
            windows_appcontainer_available: false,
        }
    }
    #[cfg(target_os = "windows")]
    {
        let (job_ok, appcontainer_ok) = crate::windows::probe_windows_sandbox();
        SandboxCapabilities {
            platform: "windows",
            fs_enforced: appcontainer_ok,
            process_spawn_enforced: job_ok,
            net_none_enforced: appcontainer_ok,
            net_loopback_enforced: false,
            // ADR-007：Windows 网络只能整体允许或禁止，不能按主机/端口细粒度限制
            net_port_enforced: false,
            proxy_uds_enforced: false,
            resource_limits_enforced: job_ok,
            landlock_abi: 0,
            seccomp_available: false,
            macos_sandbox_exec: None,
            windows_job_available: job_ok,
            windows_appcontainer_available: appcontainer_ok,
        }
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        SandboxCapabilities {
            platform: std::env::consts::OS,
            fs_enforced: false,
            process_spawn_enforced: false,
            net_none_enforced: false,
            net_loopback_enforced: false,
            net_port_enforced: false,
            proxy_uds_enforced: false,
            resource_limits_enforced: cfg!(unix),
            landlock_abi: 0,
            seccomp_available: false,
            macos_sandbox_exec: None,
            windows_job_available: false,
            windows_appcontainer_available: false,
        }
    }
}
```

并在 `capabilities.rs` 的 `#[cfg(test)] mod tests` 末尾补充当前平台实时探针断言：

```rust
    #[cfg(target_os = "linux")]
    #[test]
    fn host_linux_sandbox_probe_is_consistent() {
        let caps = supports();
        assert_eq!(caps.platform, "linux");
        assert!(caps.seccomp_available, "Linux 内核应支持 seccomp");
        assert!(caps.process_spawn_enforced);
        assert!(caps.net_none_enforced);
        assert!(!caps.net_loopback_enforced);
        assert_eq!(caps.fs_enforced, caps.landlock_abi >= 1);
        assert_eq!(caps.net_port_enforced, caps.landlock_abi >= 4);
        assert_eq!(caps.proxy_uds_enforced, caps.seccomp_available && caps.landlock_abi >= 1);
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn host_macos_sandbox_probe_is_consistent() {
        let caps = supports();
        assert_eq!(caps.platform, "macos");
        let ok = caps.macos_sandbox_exec.is_some();
        assert_eq!(caps.fs_enforced, ok);
        assert_eq!(caps.process_spawn_enforced, ok);
        assert_eq!(caps.net_none_enforced, ok);
        assert_eq!(caps.net_loopback_enforced, ok);
        assert_eq!(caps.net_port_enforced, ok);
        assert_eq!(caps.proxy_uds_enforced, ok);
    }

    #[cfg(target_os = "windows")]
    #[test]
    fn host_windows_sandbox_probe_is_consistent() {
        let caps = supports();
        assert_eq!(caps.platform, "windows");
        assert!(caps.windows_job_available, "Windows 宿主应支持 Job Object");
        assert!(caps.process_spawn_enforced);
        assert!(!caps.net_port_enforced);
        assert!(!caps.net_loopback_enforced);
        assert_eq!(caps.fs_enforced, caps.windows_appcontainer_available);
        assert_eq!(caps.net_none_enforced, caps.windows_appcontainer_available);
    }
```

- [ ] **Step 9：更新 `crates/zpf-sandbox/src/lib.rs` 实现 `spawn()` 与 `apply_to_current_process()`**

将 `crates/zpf-sandbox/src/lib.rs` 完善为最终完整入口：

```rust
//! zpf 三平台操作系统级进程沙箱库（Linux Landlock+Seccomp / macOS `sandbox-exec` / Windows AppContainer+Job Object）。
//!
//! 既供框架进程外加载器（`zpf-loader-proc` / `zpf-plugin-host`）使用，也可被上层应用直接用于沙箱化任意外部命令。

pub mod capabilities;
pub mod child;
pub mod command;
pub mod error;
#[cfg(target_os = "linux")]
mod linux;
pub mod linux_bpf;
pub mod macos;
pub mod profile;
#[cfg(target_os = "windows")]
mod windows;
pub mod windows_plan;

pub use capabilities::{
    evaluate_plan, probe_uncached, supports, FallbackAudit, FallbackAuditKind,
    ProfileSupportReport, SandboxCapabilities, SandboxDecision,
};
pub use child::{ChildStderr, ChildStdin, ChildStdout, ExitStatus, SandboxedChild, SandboxedOutput};
pub use command::{
    resolve_effective_env, resolve_program_paths, LinuxApplyTiming, SandboxCommand, StdioMode,
};
pub use error::SandboxError;
pub use linux_bpf::{
    build_seccomp_bpf_program, SockFilter, SECCOMP_RET_ALLOW, SECCOMP_RET_ERRNO,
    SECCOMP_RET_KILL_PROCESS,
};
pub use macos::{generate_macos_sbpl_profile, DefaultMacOsSandboxDriver, MacOsSandboxDriver};
pub use profile::{
    parse_net_endpoint, resolve_spawn_executable, validate_no_control_chars, NetEndpointRule,
    NetworkPolicy, ProcessPolicy, ProxyEndpoint, ProxyPolicy, ResourceLimits,
    SandboxFallbackPolicy, SandboxMode, SandboxProfile, SandboxProfileBuilder,
};
pub use windows_plan::{
    generate_windows_sandbox_plan, WindowsDaclAccess, WindowsDaclRule, WindowsSandboxPlan,
    WIN_CAP_INTERNET_CLIENT, WIN_CAP_PRIVATE_NETWORK, WIN_JOB_UI_RESTRICTIONS_ALL,
};

/// 在当前进程内施加 OS 级沙箱（供合作子进程如 `zpf-plugin-host` 在预连 UDS 后、创建线程池前调用）。
///
/// - Linux：施加 `rlimit` + `PR_SET_NO_NEW_PRIVS` + Landlock + Seccomp（完整拦截 `execve`/`execveat`）。
/// - macOS / Windows：子进程已在 `spawn` 阶段由 `sandbox-exec` 或 AppContainer 隔离，此处仅校验策略并返回 `Ok(())`。
pub fn apply_to_current_process(profile: &SandboxProfile) -> Result<(), SandboxError> {
    profile.validate()?;
    #[cfg(target_os = "linux")]
    {
        linux::apply_current_process(profile)
    }
    #[cfg(not(target_os = "linux"))]
    {
        Ok(())
    }
}

/// 在当前平台的 OS 沙箱中异步启动任意外部命令，返回受管子进程句柄 [`SandboxedChild`]。
pub async fn spawn(
    command: &SandboxCommand,
    profile: &SandboxProfile,
) -> Result<SandboxedChild, SandboxError> {
    profile.validate()?;
    let path_env = std::env::var_os("PATH");
    let (primary_program, program_paths) =
        resolve_program_paths(&command.program, path_env.as_deref())?;

    let subject = profile
        .sandbox_id
        .as_deref()
        .or_else(|| primary_program.file_name().and_then(|s| s.to_str()))
        .unwrap_or("command");

    let decision = evaluate_plan(supports(), profile, subject)?;
    let audit_warning = decision
        .fallback_audit
        .as_ref()
        .map(|a| a.format_message("sandbox", subject));
    if let Some(msg) = &audit_warning {
        tracing::warn!(target: "zpf_sandbox", "[audit:dangerous-option] {msg}");
    }

    #[cfg(target_os = "linux")]
    {
        linux::spawn_linux(
            command,
            &primary_program,
            &program_paths,
            profile,
            decision.apply_os_sandbox,
            audit_warning,
        )
        .await
    }
    #[cfg(target_os = "macos")]
    {
        macos::spawn_macos(
            command,
            &primary_program,
            &program_paths,
            profile,
            decision.apply_os_sandbox,
            audit_warning,
        )
        .await
    }
    #[cfg(target_os = "windows")]
    {
        windows::spawn_windows(
            command,
            &primary_program,
            &program_paths,
            profile,
            subject,
            decision.apply_os_sandbox,
            audit_warning,
        )
        .await
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos", target_os = "windows")))]
    {
        use std::process::Stdio;
        let to_stdio = |m: StdioMode| match m {
            StdioMode::Piped => Stdio::piped(),
            StdioMode::Null => Stdio::null(),
            StdioMode::Inherit => Stdio::inherit(),
        };
        let envs = resolve_effective_env(profile, command, |k| std::env::var_os(k));
        let mut cmd = tokio::process::Command::new(&primary_program);
        cmd.args(&command.args)
            .env_clear()
            .envs(envs)
            .stdin(to_stdio(command.stdin))
            .stdout(to_stdio(command.stdout))
            .stderr(to_stdio(command.stderr));
        if let Some(wd) = &profile.working_dir {
            cmd.current_dir(wd);
        }
        let child = cmd.spawn().map_err(|source| SandboxError::SpawnFailed {
            program: primary_program,
            source,
        })?;
        Ok(SandboxedChild::from_tokio(
            child,
            false,
            profile.limits.kill_on_drop,
            false,
            audit_warning,
        ))
    }
}
```

- [ ] **Step 10：运行全部单测、集成测试与门禁并提交**

Run: `cargo test -p zpf-sandbox && cargo fmt --all --check && cargo clippy -p zpf-sandbox --all-targets -- -D warnings`
Expected: PASS（全部单元测试与 `sandbox_spawn` 端到端集成测试绿灯，零 clippy 告警）。

```bash
git add crates/zpf-sandbox
git commit -m "feat(sandbox): 实现三平台执行引擎、SandboxedChild 句柄与外部命令集成测试"
```

---

### Task 5：迁移 `zpf-plugin-host`、`zpf-loader-proc`、`zpf-loader-exec`、`zpf-loader-js` 与 `zpf-cli`（彻底删除旧沙箱代码，零兼容层）

**Files:**
- Delete: `crates/zpf-loader-proc/src/sandbox.rs`
- Modify: `crates/zpf-plugin-host/Cargo.toml:1-26`
- Modify: `crates/zpf-plugin-host/src/args.rs:45-160`
- Modify: `crates/zpf-plugin-host/src/main.rs:45-65`
- Modify: `crates/zpf-loader-proc/Cargo.toml:1-34`
- Modify: `crates/zpf-loader-proc/src/lib.rs:1-60`
- Modify: `crates/zpf-loader-proc/src/options.rs:1-65`
- Modify: `crates/zpf-loader-proc/src/adapter.rs:665-735`
- Modify: `crates/zpf-loader-proc/src/process.rs:1-649`
- Modify: `crates/zpf-loader-proc/examples/fake_zpp_child.rs:330-345`
- Modify: `crates/zpf-loader-proc/tests/os_sandbox.rs:150-510`
- Modify: `crates/zpf-loader-exec/Cargo.toml:1-26`
- Modify: `crates/zpf-loader-exec/src/lib.rs:100-120`
- Modify: `crates/zpf-loader-exec/src/options.rs:170-190`
- Modify: `crates/zpf-loader-js/Cargo.toml:1-33`
- Modify: `crates/zpf-loader-js/src/lib.rs:145-160`
- Modify: `crates/zpf-loader-js/src/options.rs:435-455`
- Modify: `crates/zpf-cli/Cargo.toml:1-54`
- Modify: `crates/zpf-cli/src/pack_cmds.rs:1160-1180`

**Interfaces:**
- Consumes: Task 2–4 产出的 `zpf-sandbox` 全部公共 API（`SandboxProfile`、`SandboxCommand`、`SandboxedChild`、`StdioMode`、`LinuxApplyTiming`、`NetworkPolicy`、`ProcessPolicy`、`SandboxMode`、`SandboxFallbackPolicy`、`SandboxError`、`supports()`、`evaluate_plan()`、`spawn()`、`apply_to_current_process()`、`parse_net_endpoint()`、`resolve_spawn_executable()`、`validate_no_control_chars()`）。
- Produces:
  - `zpf-plugin-host` 彻底解除对 `zpf-loader-proc` 的依赖，仅依赖 `zpf-sandbox`，命令行参数为 `--sandbox-profile <json>`；
  - `zpf-loader-proc` 删除 `pub mod sandbox`，不再存在 `SandboxSpec` / `probe_host_sandbox` 等旧符号，`CustomCommandSpec` 使用 `pub sandbox_profile: Option<Box<zpf_sandbox::SandboxProfile>>`，经 `zpf_sandbox::spawn` 统一启动三平台沙箱化子进程；
  - `zpf-loader-exec`、`zpf-loader-js`、`zpf-cli` 直接引用 `zpf_sandbox` 类型与 `supports()`。

- [ ] **Step 1：先为 `zpf-plugin-host/src/args.rs` 补充 `--sandbox-profile` 解析失败单测，并删除 `crates/zpf-loader-proc/src/sandbox.rs` 确认红灯**

在 `crates/zpf-plugin-host/src/args.rs` 的 `#[cfg(test)] mod tests` 末尾追加测试：

```rust
    #[test]
    fn parses_sandbox_profile_json_and_rejects_invalid_json() {
        let profile = zpf_sandbox::SandboxProfile::builder()
            .read_path("/workspace/ro")
            .write_path("/workspace/rw")
            .build();
        let json = profile.to_json().unwrap();
        let raw = RawArgs::try_parse_from([
            "zpf-plugin-host",
            "--library",
            "/tmp/liba.so",
            "--transport",
            "stdio",
            "--plugin-id",
            "test.a@1.0.0#7q3kx2ab",
            "--sandbox-profile",
            &json,
        ])
        .unwrap();
        let args = HostArgs::from_raw(raw).unwrap();
        assert_eq!(args.sandbox_profile, Some(profile));

        let bad_raw = RawArgs::try_parse_from([
            "zpf-plugin-host",
            "--library",
            "/tmp/liba.so",
            "--transport",
            "stdio",
            "--plugin-id",
            "test.a@1.0.0#7q3kx2ab",
            "--sandbox-profile",
            "{not-valid-json",
        ])
        .unwrap();
        assert!(HostArgs::from_raw(bad_raw).is_err());
    }
```

删除旧文件：

```bash
rm crates/zpf-loader-proc/src/sandbox.rs
```

Run: `cargo test -p zpf-plugin-host --lib`
Expected: FAIL，报错找不到 `zpf_sandbox` 与 `--sandbox-profile` 字段。

- [ ] **Step 2：迁移 `crates/zpf-plugin-host`（移除 `zpf-loader-proc` 依赖，切换为 `zpf-sandbox`）**

1. 修改 `crates/zpf-plugin-host/Cargo.toml`：
   将 `zpf-loader-proc.workspace = true` 替换为 `zpf-sandbox.workspace = true`。

2. 修改 `crates/zpf-plugin-host/src/args.rs`：
   - 将 `RawArgs` 中的 `sandbox_spec: Option<String>` 替换为：
     ```rust
     /// 可选的 OS 级沙箱策略 JSON（由 `zpf.loader.proc` 生成并传入）。
     #[arg(long)]
     sandbox_profile: Option<String>,
     ```
   - 将 `HostArgs` 中的 `pub sandbox_spec: Option<zpf_loader_proc::sandbox::SandboxSpec>` 替换为：
     ```rust
     pub sandbox_profile: Option<zpf_sandbox::SandboxProfile>,
     ```
   - 将 `HostArgs::from_raw` 中的解析分支替换为：
     ```rust
     let sandbox_profile = match raw.sandbox_profile {
         Some(s) => Some(
             zpf_sandbox::SandboxProfile::from_json(&s)
                 .map_err(|e| format!("解析 --sandbox-profile 失败: {e}"))?,
         ),
         None => None,
     };
     ```
     并在返回值 `Ok(Self { ... })` 中填充 `sandbox_profile`。

3. 修改 `crates/zpf-plugin-host/src/main.rs`（第 51–58 行）：
   ```rust
    // 在创建任何工作线程及 `dlopen` 加载插件动态库之前安装 OS 级沙箱，
    // 确保所有后续线程（宿主 IO 线程、插件工作线程）100% 继承 Landlock 与 Seccomp 约束。
    if let Some(sb_profile) = &args.sandbox_profile {
        if let Err(err) = zpf_sandbox::apply_to_current_process(sb_profile) {
            eprintln!("启用 zpf-plugin-host OS 级沙箱失败: {err}");
            return ExitCode::from(7);
        }
    }
   ```

- [ ] **Step 3：迁移 `crates/zpf-loader-proc`（`Cargo.toml`、`lib.rs`、`options.rs`、`adapter.rs`、`process.rs`、`fake_zpp_child.rs`、`os_sandbox.rs`）**

1. 修改 `crates/zpf-loader-proc/Cargo.toml`：
   在 `[dependencies]` 中 `zpf-abi.workspace = true` 之后加入 `zpf-sandbox.workspace = true`。

2. 修改 `crates/zpf-loader-proc/src/lib.rs`：
   - 删除 `pub mod sandbox;`；
   - 将 `use crate::sandbox::{probe_host_sandbox, SandboxFallbackPolicy};` 改为 `use zpf_sandbox::{supports, SandboxFallbackPolicy};`；
   - 将 `init` 中的 `let caps = probe_host_sandbox();` 改为 `let caps = supports();`。

3. 修改 `crates/zpf-loader-proc/src/options.rs`：
   - 将 `use crate::sandbox::{SandboxFallbackPolicy, SandboxMode};` 改为 `use zpf_sandbox::{SandboxError, SandboxFallbackPolicy, SandboxMode};`；
   - 在 `impl fmt::Display for ProcLoadError` 下方补充错误转换实现：
     ```rust
     impl From<SandboxError> for ProcLoadError {
         fn from(err: SandboxError) -> Self {
             let code = match &err {
                 SandboxError::InvalidProfile(_) => status::INVALID_ARGUMENT,
                 SandboxError::PolicyRejected { .. } | SandboxError::UnsupportedNetworkTarget(_) => {
                     status::PERMISSION_DENIED
                 }
                 SandboxError::Unavailable(_) => status::UNAVAILABLE,
                 SandboxError::Serialization(_)
                 | SandboxError::Platform(_)
                 | SandboxError::SpawnFailed { .. } => status::INTERNAL,
             };
             Self::new(code, err.to_string())
         }
     }
     ```

4. 修改 `crates/zpf-loader-proc/src/adapter.rs`：
   在 `ProcAdapter` 上方新增从 `EnvPolicy` 构造 `zpf_sandbox::SandboxProfile` 的纯辅助函数，并替换 `ProcAdapter::open` 第 690–718 行的调用：
   ```rust
   fn profile_from_env_policy(
       env_policy: &EnvPolicy,
       artifact_path: &Path,
       host_bin: &Path,
       plugin_id: &str,
       mode: zpf_sandbox::SandboxMode,
       fallback: zpf_sandbox::SandboxFallbackPolicy,
   ) -> Result<zpf_sandbox::SandboxProfile, ProcLoadError> {
       use std::collections::BTreeSet;
       use std::path::PathBuf;
       use zpf_sandbox::{
           parse_net_endpoint, resolve_spawn_executable, validate_no_control_chars, NetworkPolicy,
           ProcessPolicy, SandboxProfile,
       };

       let abs_artifact = std::path::absolute(artifact_path).map_err(|e| {
           ProcLoadError::new(
               status::INVALID_ARGUMENT,
               format!("无法规范化插件产物路径 `{}`: {e}", artifact_path.display()),
           )
       })?;
       let abs_host_bin = std::path::absolute(host_bin).map_err(|e| {
           ProcLoadError::new(
               status::INVALID_ARGUMENT,
               format!("无法规范化宿主程序路径 `{}`: {e}", host_bin.display()),
           )
       })?;

       let mut read_paths = Vec::with_capacity(env_policy.fs_read().len());
       for raw in env_policy.fs_read() {
           validate_no_control_chars(raw, "fs.read")?;
           read_paths.push(PathBuf::from(raw));
       }

       let mut write_paths = Vec::with_capacity(env_policy.fs_write().len() + 1);
       for raw in env_policy.fs_write() {
           validate_no_control_chars(raw, "fs.write")?;
           write_paths.push(PathBuf::from(raw));
       }
       if !write_paths.iter().any(|p| p == env_policy.plugin_data()) {
           write_paths.push(env_policy.plugin_data().to_path_buf());
       }

       let network = if env_policy.net().is_empty() {
           NetworkPolicy::None
       } else {
           let mut rules = Vec::with_capacity(env_policy.net().len());
           for raw in env_policy.net() {
               rules.push(parse_net_endpoint(raw)?);
           }
           NetworkPolicy::AllowEndpoints(rules)
       };

       let mut allow_any = false;
       let mut spawn_set = BTreeSet::new();
       let path_env = std::env::var_os("PATH");
       for raw in env_policy.process_spawn() {
           validate_no_control_chars(raw, "process.spawn")?;
           if raw == "*" {
               allow_any = true;
               continue;
           }
           for resolved in resolve_spawn_executable(raw, path_env.as_deref()) {
               spawn_set.insert(resolved);
           }
       }
       let process_policy = if allow_any {
           ProcessPolicy::AllowAll
       } else if spawn_set.is_empty() {
           ProcessPolicy::Deny
       } else {
           ProcessPolicy::AllowList(spawn_set.into_iter().collect())
       };

       let profile = SandboxProfile::builder()
           .exec_path(abs_artifact)
           .exec_path(abs_host_bin)
           .read_paths(read_paths)
           .write_paths(write_paths)
           .network(network)
           .process_policy(process_policy)
           .env_whitelist(env_policy.allowed_env_keys().iter().cloned())
           .working_dir(env_policy.plugin_data())
           .mode(mode)
           .fallback(fallback)
           .sandbox_id(plugin_id)
           .build();
       profile.validate()?;
       Ok(profile)
   }
   ```
   并在 `ProcAdapter::open` 中替换为：
   ```rust
        let sandbox_profile = profile_from_env_policy(
            &env_policy,
            library_path,
            &host_bin,
            &plugin_id,
            options.sandbox,
            loader_cfg.sandbox_fallback,
        )?;
        let decision =
            zpf_sandbox::evaluate_plan(zpf_sandbox::supports(), &sandbox_profile, &plugin_id)?;
        if let Some(audit) = &decision.fallback_audit {
            host.log(
                3,
                &format!(
                    "[audit:dangerous-option] {}",
                    audit.format_message("proc", &plugin_id)
                ),
            );
        }
        let spec = plugin_host_command_spec(
            &host_bin,
            library_path,
            &plugin_id,
            worker_threads,
            &options,
            wire_codec,
            decision.apply_os_sandbox.then_some(&sandbox_profile),
        )?;
   ```

5. 重构 `crates/zpf-loader-proc/src/process.rs`（移除全部重复的 macOS/Windows 沙箱代码与 `WindowsJobGuard`，统一经 `zpf_sandbox::spawn` 启动沙箱子进程）：

```rust
//! 子进程启动、环境清理、stderr 采集与优雅/强制终止回收（由 `proc`、`js`、`exec` 加载器共享）。

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncBufReadExt, AsyncRead, BufReader};
use tokio::process::{Child, Command};
use tokio::sync::Mutex as AsyncMutex;
use zpf_abi::status;
use zpf_sandbox::{LinuxApplyTiming, SandboxCommand, SandboxProfile, SandboxedChild, StdioMode};
use zpf_zpp::messages::{method, EmptyObject};
use zpf_zpp::{Connection, RpcHandler, ZppCodec, HANDSHAKE_MAX_FRAME_SIZE};

use crate::env_policy::EnvPolicy;
use crate::host_bridge::{lock, HostSlot};
use crate::options::{ProcLoadError, ProcOptions, ProcTransport};

/// 单行 stderr / stdout 日志最大保留字节数（16 KiB），防恶意无换行输出膨胀内存。
const MAX_LOG_LINE_BYTES: usize = 16 * 1024;

struct SharedSessionHooks {
    on_graceful: Mutex<Option<Box<dyn FnOnce() + Send>>>,
    on_force: Box<dyn Fn() + Send + Sync>,
}

/// 通用子进程命令行描述（供 `proc`、`js`、`exec` 加载器统一启动独立子进程）。
#[derive(Debug, Clone)]
pub struct CustomCommandSpec {
    pub program: PathBuf,
    pub args: Vec<OsString>,
    pub extra_env: Vec<(String, OsString)>,
    pub uds_flag: &'static str,
    pub log_prefix: &'static str,
    pub sandbox_profile: Option<Box<SandboxProfile>>,
}

enum ChildHandle {
    Tokio(Box<Child>),
    Sandboxed(Box<SandboxedChild>),
}

impl ChildHandle {
    async fn wait(&mut self) -> std::io::Result<()> {
        match self {
            Self::Tokio(c) => c.wait().await.map(|_| ()),
            Self::Sandboxed(c) => c.wait().await.map(|_| ()),
        }
    }

    async fn kill(&mut self) -> std::io::Result<()> {
        match self {
            Self::Tokio(c) => c.kill().await,
            Self::Sandboxed(c) => c.kill().await,
        }
    }

    fn start_kill(&mut self) -> std::io::Result<()> {
        match self {
            Self::Tokio(c) => c.start_kill(),
            Self::Sandboxed(c) => c.start_kill(),
        }
    }

    fn try_wait(&mut self) -> std::io::Result<()> {
        match self {
            Self::Tokio(c) => c.try_wait().map(|_| ()),
            Self::Sandboxed(c) => c.try_wait().map(|_| ()),
        }
    }

    fn terminate(&mut self, pid: Option<u32>) {
        match self {
            Self::Sandboxed(c) => {
                let _ = c.terminate();
            }
            Self::Tokio(_) => {
                #[cfg(unix)]
                if let Some(pid) = pid {
                    // SAFETY: 子进程尚未被 `wait` 回收，发送 SIGTERM 请求优雅退出。
                    unsafe {
                        libc::kill(pid as i32, libc::SIGTERM);
                    }
                }
                #[cfg(not(unix))]
                {
                    let _ = pid;
                }
            }
        }
    }
}

/// 托管的子进程句柄（或共享进程会话守卫）与 UDS/命名管道清理守卫。
pub struct ManagedChild {
    pid: Option<u32>,
    child: AsyncMutex<Option<ChildHandle>>,
    shared_hooks: Option<SharedSessionHooks>,
    #[cfg(any(unix, windows))]
    uds_guard: Mutex<Option<zpf_zpp::transport::UdsCleanupGuard>>,
}

impl ManagedChild {
    /// 为共享宿主进程（如 JS `host_group`）中的单个插件会话构造受管句柄。
    #[cfg(unix)]
    pub fn shared_session(
        pid: Option<u32>,
        uds_guard: zpf_zpp::transport::UdsCleanupGuard,
        on_graceful: impl FnOnce() + Send + 'static,
        on_force: impl Fn() + Send + Sync + 'static,
    ) -> Arc<Self> {
        Arc::new(Self {
            pid,
            child: AsyncMutex::new(None),
            shared_hooks: Some(SharedSessionHooks {
                on_graceful: Mutex::new(Some(Box::new(on_graceful))),
                on_force: Box::new(on_force),
            }),
            uds_guard: Mutex::new(Some(uds_guard)),
        })
    }

    pub fn pid(&self) -> Option<u32> {
        self.pid
    }

    pub(crate) fn is_shared_session(&self) -> bool {
        self.shared_hooks.is_some()
    }

    #[cfg(any(unix, windows))]
    fn cleanup_uds(&self) {
        if let Some(mut g) = lock(&self.uds_guard).take() {
            g.cleanup();
        }
    }

    #[cfg(not(any(unix, windows)))]
    fn cleanup_uds(&self) {}

    /// 正常销毁路径：`zpp/shutdown` -> 等待 `grace` -> `SIGTERM` -> 等待 `grace` -> `SIGKILL` + `wait` 回收。
    pub async fn graceful_shutdown(&self, conn: &Connection, grace: Duration) {
        if let Some(hooks) = &self.shared_hooks {
            let _ = tokio::time::timeout(
                grace.min(Duration::from_millis(500)),
                conn.request::<_, EmptyObject>(method::ZPP_SHUTDOWN, &EmptyObject {}),
            )
            .await;
            self.cleanup_uds();
            if let Some(cb) = lock(&hooks.on_graceful).take() {
                cb();
            }
            return;
        }

        let _ = conn.notify(method::ZPP_SHUTDOWN, &EmptyObject {}).await;

        let mut guard = self.child.lock().await;
        let Some(mut child) = guard.take() else {
            self.cleanup_uds();
            return;
        };

        if tokio::time::timeout(grace, child.wait()).await.is_ok() {
            self.cleanup_uds();
            return;
        }

        child.terminate(self.pid);
        if tokio::time::timeout(grace, child.wait()).await.is_ok() {
            self.cleanup_uds();
            return;
        }

        let _ = child.kill().await;
        let _ = child.wait().await;
        self.cleanup_uds();
    }

    /// 故障或握手失败路径：立即强杀并 `wait` 回收子进程，清理 UDS 套接字文件。
    pub async fn force_kill_and_reap(&self) {
        if let Some(hooks) = &self.shared_hooks {
            let _ = lock(&hooks.on_graceful).take();
            (hooks.on_force)();
            self.cleanup_uds();
            return;
        }
        let mut guard = self.child.lock().await;
        if let Some(mut child) = guard.take() {
            let _ = child.kill().await;
            let _ = child.wait().await;
        }
        self.cleanup_uds();
    }
}

/// 在检查期间占用独立子进程的锁，确保回收任务无法提前完成。
#[cfg(test)]
pub(crate) async fn with_reap_blocked(check: impl FnOnce(Arc<ManagedChild>)) {
    let managed = Arc::new(ManagedChild {
        pid: None,
        child: AsyncMutex::new(None),
        shared_hooks: None,
        #[cfg(any(unix, windows))]
        uds_guard: Mutex::new(None),
    });
    let _guard = managed.child.lock().await;
    check(Arc::clone(&managed));
}

impl Drop for ManagedChild {
    fn drop(&mut self) {
        if let Some(hooks) = &self.shared_hooks {
            if let Some(cb) = lock(&hooks.on_graceful).take() {
                cb();
            }
            self.cleanup_uds();
            return;
        }
        if let Ok(mut guard) = self.child.try_lock() {
            if let Some(mut child) = guard.take() {
                let _ = child.start_kill();
                let _ = child.try_wait();
            }
        }
        self.cleanup_uds();
    }
}

/// 构建 `zpf-plugin-host` 的命令行描述。
pub(crate) fn plugin_host_command_spec(
    host_bin: &Path,
    library_path: &Path,
    plugin_id: &str,
    worker_threads: u32,
    options: &ProcOptions,
    wire_codec: ZppCodec,
    sandbox_profile: Option<&SandboxProfile>,
) -> Result<CustomCommandSpec, ProcLoadError> {
    #[cfg_attr(not(target_os = "linux"), allow(unused_mut))]
    let mut args = vec![
        OsString::from("--library"),
        library_path.as_os_str().to_owned(),
        OsString::from("--transport"),
        OsString::from(options.transport.as_str()),
        OsString::from("--codec"),
        OsString::from(wire_codec.as_str()),
        OsString::from("--plugin-id"),
        OsString::from(plugin_id),
        OsString::from("--worker-threads"),
        OsString::from(worker_threads.to_string()),
        OsString::from("--max-frame-size"),
        OsString::from(
            options
                .max_frame_size
                .min(HANDSHAKE_MAX_FRAME_SIZE)
                .to_string(),
        ),
    ];
    #[cfg(target_os = "linux")]
    if let Some(sb) = sandbox_profile {
        args.push(OsString::from("--sandbox-profile"));
        args.push(OsString::from(sb.to_json()?));
    }
    Ok(CustomCommandSpec {
        program: host_bin.to_path_buf(),
        args,
        extra_env: Vec::new(),
        uds_flag: "--uds",
        log_prefix: "proc",
        sandbox_profile: sandbox_profile.cloned().map(Box::new),
    })
}

/// 按通用命令行描述启动独立子进程并建立底层 ZPP `Connection`（尚未完成 `zpp/hello` 协商）。
pub async fn spawn_custom_process<H: RpcHandler>(
    spec: &CustomCommandSpec,
    options: &ProcOptions,
    env_policy: &EnvPolicy,
    wire_codec: ZppCodec,
    host_slot: HostSlot,
    handler: Arc<H>,
) -> Result<(Connection, Arc<ManagedChild>), ProcLoadError> {
    let handshake_limit = options.max_frame_size.min(HANDSHAKE_MAX_FRAME_SIZE);

    match options.transport {
        ProcTransport::Stdio => {
            if let Some(sb_profile) = spec.sandbox_profile.as_deref() {
                let sb_cmd = SandboxCommand::new(&spec.program)
                    .args(spec.args.iter().cloned())
                    .envs(spec.extra_env.iter().cloned())
                    .stdin(StdioMode::Piped)
                    .stdout(StdioMode::Piped)
                    .stderr(StdioMode::Piped)
                    // Linux 下由 zpf-plugin-host 预连传输后自装（拦截 execve），macOS/Windows 在 spawn 期直接生效
                    .linux_timing(LinuxApplyTiming::ChildSelfApply);
                let mut child = zpf_sandbox::spawn(&sb_cmd, sb_profile).await?;
                let pid = child.pid();
                let stdin = child.take_stdin().expect("piped stdin");
                let stdout = child.take_stdout().expect("piped stdout");
                if let Some(stderr) = child.take_stderr() {
                    spawn_stream_logger(stderr, host_slot, spec.log_prefix, "stderr");
                }
                let conn = Connection::spawn(stdout, stdin, wire_codec, handshake_limit, handler);
                let managed = Arc::new(ManagedChild {
                    pid,
                    child: AsyncMutex::new(Some(ChildHandle::Sandboxed(Box::new(child)))),
                    shared_hooks: None,
                    #[cfg(any(unix, windows))]
                    uds_guard: Mutex::new(None),
                });
                return Ok((conn, managed));
            }

            let mut cmd = build_command_from_spec(spec, env_policy);
            cmd.stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped());
            let mut child = cmd.spawn().map_err(|e| {
                ProcLoadError::new(
                    status::INTERNAL,
                    format!("启动子进程 `{}` 失败: {e}", spec.program.display()),
                )
            })?;
            let pid = child.id();
            let stdin = child.stdin.take().expect("piped stdin");
            let stdout = child.stdout.take().expect("piped stdout");
            if let Some(stderr) = child.stderr.take() {
                spawn_stream_logger(stderr, host_slot, spec.log_prefix, "stderr");
            }
            let conn = Connection::spawn(stdout, stdin, wire_codec, handshake_limit, handler);
            let managed = Arc::new(ManagedChild {
                pid,
                child: AsyncMutex::new(Some(ChildHandle::Tokio(Box::new(child)))),
                shared_hooks: None,
                #[cfg(any(unix, windows))]
                uds_guard: Mutex::new(None),
            });
            Ok((conn, managed))
        }
        ProcTransport::Uds => {
            #[cfg(any(unix, windows))]
            {
                let run_dir = env_policy.uds_run_dir();
                let server = zpf_zpp::transport::UdsServer::bind(&run_dir, "zpp").map_err(|e| {
                    ProcLoadError::new(
                        status::INVALID_ARGUMENT,
                        format!("绑定 UDS/命名管道失败: {e}"),
                    )
                })?;
                let sock_path = server.path().to_path_buf();

                let mut effective = spec.clone();
                effective.args.push(OsString::from(effective.uds_flag));
                effective.args.push(sock_path.as_os_str().to_owned());

                let (mut child, pid) = if let Some(mut sb_profile) = effective.sandbox_profile.take()
                {
                    // macOS sandbox-exec 在子进程启动前生效，需精确放行本次单文件 UDS 连接；
                    // Linux zpf-plugin-host 在预连 UDS 后才自装沙箱，无需向插件暴露 `$DATA/run/`。
                    #[cfg(target_os = "macos")]
                    sb_profile.unix_socket_paths.push(sock_path.clone());

                    let sb_cmd = SandboxCommand::new(&effective.program)
                        .args(effective.args.iter().cloned())
                        .envs(effective.extra_env.iter().cloned())
                        .stdin(StdioMode::Null)
                        .stdout(StdioMode::Piped)
                        .stderr(StdioMode::Piped)
                        .linux_timing(LinuxApplyTiming::ChildSelfApply);
                    #[cfg(windows)]
                    let sb_cmd = sb_cmd.windows_grant_kernel_handle(server.raw_handle());

                    let mut sbx_child = zpf_sandbox::spawn(&sb_cmd, &sb_profile).await?;
                    let pid = sbx_child.pid();
                    if let Some(stdout) = sbx_child.take_stdout() {
                        spawn_stream_logger(stdout, host_slot.clone(), spec.log_prefix, "stdout");
                    }
                    if let Some(stderr) = sbx_child.take_stderr() {
                        spawn_stream_logger(stderr, host_slot, spec.log_prefix, "stderr");
                    }
                    (ChildHandle::Sandboxed(Box::new(sbx_child)), pid)
                } else {
                    let mut cmd = build_command_from_spec(&effective, env_policy);
                    cmd.stdin(Stdio::null())
                        .stdout(Stdio::piped())
                        .stderr(Stdio::piped());
                    let mut raw_child = cmd.spawn().map_err(|e| {
                        ProcLoadError::new(
                            status::INTERNAL,
                            format!(
                                "启动 UDS 子进程 `{}` 失败: {e}",
                                effective.program.display()
                            ),
                        )
                    })?;
                    let pid = raw_child.id();
                    if let Some(stdout) = raw_child.stdout.take() {
                        spawn_stream_logger(stdout, host_slot.clone(), spec.log_prefix, "stdout");
                    }
                    if let Some(stderr) = raw_child.stderr.take() {
                        spawn_stream_logger(stderr, host_slot, spec.log_prefix, "stderr");
                    }
                    (ChildHandle::Tokio(Box::new(raw_child)), pid)
                };

                let accept_res =
                    tokio::time::timeout(options.handshake_timeout, server.accept_once()).await;
                let (reader, writer, uds_guard) = match accept_res {
                    Ok(Ok(parts)) => parts,
                    Ok(Err(e)) => {
                        let _ = child.kill().await;
                        let _ = child.wait().await;
                        return Err(ProcLoadError::new(
                            status::PLUGIN_FAULT,
                            format!("等待子进程连接 UDS 失败: {e}"),
                        ));
                    }
                    Err(_) => {
                        let _ = child.kill().await;
                        let _ = child.wait().await;
                        return Err(ProcLoadError::new(
                            status::DEADLINE_EXCEEDED,
                            "等待子进程连接 UDS 超时",
                        ));
                    }
                };

                let conn = Connection::spawn(reader, writer, wire_codec, handshake_limit, handler);
                let managed = Arc::new(ManagedChild {
                    pid,
                    child: AsyncMutex::new(Some(child)),
                    shared_hooks: None,
                    uds_guard: Mutex::new(Some(uds_guard)),
                });
                Ok((conn, managed))
            }
            #[cfg(not(any(unix, windows)))]
            {
                let _ = (
                    spec,
                    env_policy,
                    wire_codec,
                    host_slot,
                    handler,
                    handshake_limit,
                );
                Err(ProcLoadError::new(
                    status::INVALID_ARGUMENT,
                    "当前平台不支持 UDS 传输通道",
                ))
            }
        }
    }
}

fn build_command_from_spec(spec: &CustomCommandSpec, env_policy: &EnvPolicy) -> Command {
    let mut cmd = Command::new(&spec.program);
    cmd.env_clear()
        .envs(env_policy.filtered_env())
        .envs(spec.extra_env.iter().cloned())
        .current_dir(env_policy.plugin_data())
        .args(&spec.args);
    #[cfg(windows)]
    {
        cmd.creation_flags(0x0800_0000);
    }
    cmd
}

/// 逐行采集子进程输出流并转发至 `ZHostApi.log`（超长行截断至 16 KiB）。
pub fn spawn_stream_logger<R: AsyncRead + Unpin + Send + 'static>(
    reader: R,
    host: HostSlot,
    prefix: &'static str,
    stream_name: &'static str,
) {
    tokio::spawn(async move {
        let mut buf_reader = BufReader::new(reader);
        let mut raw_line = Vec::new();
        loop {
            raw_line.clear();
            match buf_reader.read_until(b'\n', &mut raw_line).await {
                Ok(0) | Err(_) => break,
                Ok(_) => {
                    while matches!(raw_line.last(), Some(b'\n' | b'\r')) {
                        raw_line.pop();
                    }
                    let truncated = if raw_line.len() > MAX_LOG_LINE_BYTES {
                        &raw_line[..MAX_LOG_LINE_BYTES]
                    } else {
                        &raw_line[..]
                    };
                    let text = String::from_utf8_lossy(truncated);
                    host.log(3, &format!("[{prefix}:{stream_name}] {text}"));
                }
            }
        }
    });
}
```

6. 修改 `crates/zpf-loader-proc/examples/fake_zpp_child.rs` 第 336 行：
   将 `"--library" | "--worker-threads" | "--sandbox-spec" => {` 改为 `"--library" | "--worker-threads" | "--sandbox-profile" => {`。

7. 修改 `crates/zpf-loader-proc/tests/os_sandbox.rs`：
   将第 154、383、494 行的 `let caps = zpf_loader_proc::sandbox::probe_host_sandbox();` 全部替换为 `let caps = zpf_sandbox::supports();`。

- [ ] **Step 4：同步迁移 `zpf-loader-exec`、`zpf-loader-js` 与 `zpf-cli`**

1. `crates/zpf-loader-exec/Cargo.toml`：在 `[dependencies]` 中添加 `zpf-sandbox.workspace = true`；
   `crates/zpf-loader-exec/src/lib.rs:111`：`pre_exec_sandbox: None,` → `sandbox_profile: None,`；
   `crates/zpf-loader-exec/src/options.rs:179`：`sandbox: zpf_loader_proc::sandbox::SandboxMode::Auto,` → `sandbox: zpf_sandbox::SandboxMode::Auto,`。

2. `crates/zpf-loader-js/Cargo.toml`：在 `[dependencies]` 中添加 `zpf-sandbox.workspace = true`；
   `crates/zpf-loader-js/src/lib.rs:153`：`pre_exec_sandbox: None,` → `sandbox_profile: None,`；
   `crates/zpf-loader-js/src/options.rs:443`：`sandbox: zpf_loader_proc::sandbox::SandboxMode::Auto,` → `sandbox: zpf_sandbox::SandboxMode::Auto,`。

3. `crates/zpf-cli/Cargo.toml`：在 `[dependencies]` 中添加 `zpf-sandbox.workspace = true`；
   `crates/zpf-cli/src/pack_cmds.rs:1170`：
   ```rust
   let proc_all_grants_enforced =
       zpf_sandbox::supports().all_grants_enforced(has_non_empty_net);
   ```

- [ ] **Step 5：验证核心受影响 crate 的全部测试通过并提交**

Run:
```bash
cargo test -p zpf-sandbox && \
cargo test -p zpf-plugin-host && \
cargo test -p zpf-loader-proc && \
cargo test -p zpf-loader-exec && \
cargo test -p zpf-loader-js && \
cargo test -p zpf-cli --lib && \
cargo fmt --all --check && \
cargo clippy --workspace --all-targets -- -D warnings
```
Expected: 全部 PASS，零编译告警与零 clippy 告警；确认 `zpf-loader-proc` 下的 `lifecycle_and_faults` 与 `os_sandbox` 真实逃逸回归测试全部通过。

```bash
git add crates/zpf-plugin-host crates/zpf-loader-proc crates/zpf-loader-exec crates/zpf-loader-js crates/zpf-cli Cargo.lock
git commit -m "refactor(sandbox): 将 proc 加载器与插件宿主迁移至独立 crate zpf-sandbox 并移除旧沙箱实现"
```

---

### Task 6：全工作区回归测试清单与架构红线验收

**Files:**
- 无源代码修改（纯验证与门禁确认任务；若发现任何失败则就地定位修复并追加提交）。

**Interfaces:**
- Consumes: Task 1–5 完成的全部交付物。
- Produces: 三平台 CI 等价的本地全量测试通过记录与依赖树/隔离守卫验收证据。

- [ ] **Step 1：运行全部沙箱与进程外加载器回归测试套件**

Run:
```bash
cargo test -p zpf-sandbox --all-targets
cargo test -p zpf-plugin-host --all-targets
cargo test -p zpf-loader-proc --lib
cargo test -p zpf-loader-proc --test lifecycle_and_faults
cargo test -p zpf-loader-proc --test os_sandbox
cargo test -p zpf-conformance --test proc_native
cargo test -p zpf-loader-exec
cargo test -p zpf-loader-js
cargo test -p zpf-cli
```
Expected: 所有测试套件全部 PASS（零失败、零被意外跳过）。

- [ ] **Step 2：验证依赖树洁净与框架物理隔离红线（ADR-017 & ADR-023）**

Run:
```bash
cargo tree -p zpf-sandbox -e normal --offline
cargo tree -p zpf-plugin-host -e normal --offline
cargo test -p zpf-kernel --test dependency_closure --test workspace_isolation
```
Expected:
1. `cargo tree -p zpf-sandbox -e normal --offline` 中**不出现**任何 `zpf-abi`、`zpf-kernel`、`zpf-sdk`、`zpf-zpp`、`zpf-loader-*` crate；
2. `cargo tree -p zpf-plugin-host -e normal --offline` 中出现 `zpf-sandbox` 且**不再出现** `zpf-loader-proc`、`zpf-sdk`、`toml`、`humantime-serde`；
3. `dependency_closure` 与 `workspace_isolation` 均 PASS。

- [ ] **Step 3：确认仓库内已无残留旧沙箱引用（零兼容层检查）**

Run:
```bash
rg --max-columns 300 --max-columns-preview --max-filesize 2M -g '!target/' -g '!node_modules/' -n "zpf_loader_proc::sandbox|probe_host_sandbox|SandboxSpec|pre_exec_sandbox|--sandbox-spec" crates/ plugins/
```
Expected: 退出码 1（零匹配结果，确认彻底移除旧接口且无兼容层残留）。

- [ ] **Step 4：执行 CI 等价的全工作区格式、Clippy 与测试门禁**

Run:
```bash
cargo fmt --all --check && \
cargo clippy --workspace --all-targets -- -D warnings && \
cargo test --workspace
```
Expected: 全部 PASS，退出码 0。
