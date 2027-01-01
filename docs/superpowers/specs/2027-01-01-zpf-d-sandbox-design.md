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

### 2.1 策略与基础枚举：`SandboxProfile`、`ProcessPolicy`、`ResourceLimits`、`SandboxMode`、`SandboxFallbackPolicy`

```rust
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SandboxMode {
    #[default]
    Auto,   // 当前平台支持时强制启用；能力不足时遵从 SandboxFallbackPolicy
    Strict, // 要求 OS 完全强制执行配置要求的全部隔离维度，否则拒绝启动
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SandboxFallbackPolicy {
    #[default]
    WarnAndFallback, // 尽可能启用支持子集，对其余降级维度产出审计事件
    Deny,            // 拒绝在沙箱能力不完整的平台上启动
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "mode", content = "value", rename_all = "kebab-case")]
pub enum ProcessPolicy {
    #[default]
    Deny,                    // 默认：禁止派生任何子进程
    AllowList(Vec<PathBuf>), // 仅允许派生白名单中的可执行文件绝对路径（含符号链接目标）
    AllowAll,                // 允许派生任意子进程（仍受文件系统、网络与资源限制约束）
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResourceLimits {
    pub max_memory_bytes: Option<u64>,    // 默认 None；Linux=RLIMIT_AS，macOS=RLIMIT_DATA，Windows=Job job_memory_limit
    pub max_cpu_time: Option<Duration>,   // 默认 None；Unix=RLIMIT_CPU(最小 1s)，Windows=Job per_job_user_time_limit(100ns)
    pub max_processes: Option<u32>,       // 默认 None（校验不允许 Some(0)）；Windows Job active_process_limit（Deny 时强设为 1）
    pub max_open_files: Option<u64>,      // 默认 None；Unix=RLIMIT_NOFILE（最小钳位 16）
    pub max_file_size_bytes: Option<u64>, // 默认 None；Unix=RLIMIT_FSIZE
    pub kill_on_drop: bool,               // 默认 true：Unix 独立进程组 + Windows Job JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct SandboxProfile {
    pub read_paths: Vec<PathBuf>,            // 授权只读路径（文件或目录）
    pub write_paths: Vec<PathBuf>,           // 授权读写路径（文件或目录，含数据目录）
    pub exec_paths: Vec<PathBuf>,            // 额外授权可读可执行的二进制或动态库路径
    pub unix_socket_paths: Vec<PathBuf>,     // 授权连接的本地 Unix 域套接字路径（单文件）
    pub network: NetworkPolicy,              // 默认 NetworkPolicy::None
    pub process_policy: ProcessPolicy,       // 默认 ProcessPolicy::Deny
    pub env_whitelist: Vec<String>,          // 从宿主环境白名单复制的变量名
    pub env_vars: Vec<(String, String)>,     // 显式注入的固定环境变量
    pub working_dir: Option<PathBuf>,        // 子进程工作目录
    pub limits: ResourceLimits,              // 资源限制与进程树清理开关
    pub mode: SandboxMode,                   // Auto（默认）| Strict
    pub fallback: SandboxFallbackPolicy,     // WarnAndFallback（默认）| Deny
    pub sandbox_id: Option<String>,          // 确定性沙箱标识（用于 Windows AppContainer 名称派生）
}
```

`SandboxProfile` 提供 `builder() -> SandboxProfileBuilder`、`validate() -> Result<(), SandboxError>`、`to_json() -> Result<String, SandboxError>`、`from_json(&str) -> Result<Self, SandboxError>` 与 `all_unix_sockets() -> Vec<PathBuf>`。

**环境变量清理与覆盖优先级（`resolve_effective_env`）**：
- 所有受限子进程启动前强制执行 `env_clear()`，**不隐式透传 `PATH` 等任何宿主环境变量**。
- `validate()` 拒绝空键名、含 `=` 或任何控制字符的环境变量名，`env_vars` / `ProxyPolicy::extra_env` 中包含 NUL 字符（`\0`）的值，以及 `Some` 状态下为空串、全空白或含控制字符的 `sandbox_id`。
- `resolve_effective_env(profile, command, host_lookup) -> Result<Vec<(String, OsString)>, SandboxError>` 对全部来源（`env_whitelist`、`host_lookup` 返回值、代理自动注入变量、`ProxyPolicy::extra_env`、`SandboxProfile::env_vars`、`SandboxCommand::extra_env`）统一执行键名与 NUL 校验；Windows 下按 ASCII 大小写不敏感覆盖。按以下优先级由低到高合并（后者覆盖前者）：
  1. `SandboxProfile::env_whitelist`（从 `host_lookup` 查找并拷贝的宿主变量）；
  2. `NetworkPolicy::Proxy(p)` 且 `p.inject_env == true` 时自动注入的代理环境变量（`LoopbackTcp` 注入 `HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`/`http_proxy`/`https_proxy`/`all_proxy` 及非空 `NO_PROXY`/`no_proxy`；`UnixSocket` 注入 `ZPF_SANDBOX_PROXY_SOCK`）以及 `ProxyPolicy::extra_env`；
  3. `SandboxProfile::env_vars` 显式注入的固定环境变量；
  4. `SandboxCommand::extra_env` 单次命令覆盖变量。

### 2.2 网络策略、`SandboxCommand` 与命令执行契约

```rust
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetEndpointRule {
    pub host: String,
    pub port: Option<u16>, // None 表示通配 *；校验不允许 Some(0)
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "kebab-case")]
pub enum ProxyEndpoint {
    UnixSocket { path: PathBuf },
    LoopbackTcp { host: String, port: u16 }, // 校验仅允许 127.0.0.1 / localhost / ::1 且 port != 0
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[non_exhaustive]
pub struct ProxyPolicy {
    pub endpoint: ProxyEndpoint,
    pub allowed_domains: Vec<String>,     // 上层代理消费的域名白名单元数据
    pub inject_env: bool,                 // 默认 true
    pub no_proxy: Vec<String>,            // 透传到 NO_PROXY / no_proxy
    pub extra_env: Vec<(String, String)>, // 扩展代理环境变量（如自定义认证令牌）
}

#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(tag = "mode", content = "value", rename_all = "kebab-case")]
pub enum NetworkPolicy {
    #[default]
    None,                              // 完全禁止网络
    LoopbackOnly { ports: Vec<u16> },  // 仅允许出站连接本机回环；空列表表示回环任意端口，绝不放行入站绑定
    Proxy(ProxyPolicy),                // 仅允许连接受控代理端点
    AllowEndpoints(Vec<NetEndpointRule>), // 显式 host:port 出站白名单
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum StdioMode {
    #[default]
    Piped,   // 管道捕获（由 SandboxedChild::take_std* 接管）
    Null,    // 重定向到空设备（/dev/null 或 NUL）
    Inherit, // 继承当前进程标准流
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum LinuxApplyTiming {
    #[default]
    PreExec,        // 在 fork 后、execve 前的 pre_exec 中零堆分配施加 Landlock + Seccomp
    ChildSelfApply, // 由合作子进程在预连 UDS 后调用 apply_to_current_process() 安装
}

#[derive(Debug, Clone)]
pub struct SandboxCommand {
    pub program: PathBuf,
    pub args: Vec<OsString>,
    pub extra_env: Vec<(String, OsString)>,
    pub stdin: StdioMode,
    pub stdout: StdioMode,
    pub stderr: StdioMode,
    pub linux_timing: LinuxApplyTiming, // 默认 PreExec
    #[cfg(windows)]
    pub windows_grant_handles: Vec<usize>,
}
```

- `SandboxCommand` 提供链式构造方法：`new(program)`、`arg(...)`、`args(...)`、`env(k, v)`、`envs(...)`、`stdin(StdioMode)`、`stdout(StdioMode)`、`stderr(StdioMode)`、`linux_timing(LinuxApplyTiming)`，以及 Windows 专用辅助 `#[cfg(windows)] pub fn windows_grant_kernel_handle(self, handle: RawHandle) -> Self`（用于在启动 AppContainer 子进程前通过 `GetSecurityInfo` / `SetSecurityInfo` 为容器 SID 授予指定内核句柄如本地命名管道的 `GENERIC_READ | GENERIC_WRITE` DACL 权限）。

### 2.3 能力探测 `supports()`、`evaluate_plan()` 与三平台判定/降级矩阵

```rust
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxCapabilities {
    pub platform: &'static str,              // "linux" / "macos" / "windows" / 其他 OS
    pub fs_enforced: bool,
    pub process_spawn_enforced: bool,
    pub net_none_enforced: bool,
    pub net_loopback_enforced: bool,
    pub net_port_enforced: bool,
    pub proxy_uds_enforced: bool,
    pub resource_limits_enforced: bool,
    pub landlock_abi: u32,
    pub seccomp_available: bool,
    pub macos_sandbox_exec: Option<PathBuf>,
    pub windows_job_available: bool,
    pub windows_appcontainer_available: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileSupportReport {
    pub missing: Vec<String>,
    pub can_apply_partial: bool,
    pub is_windows_net_coarse_allow: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FallbackAuditKind {
    WindowsNetCoarseAllow, // Windows 非空网络触发 AppContainer 客户端网络整体放行
    CapabilityDegraded,    // 平台缺少部分或全部 OS 沙箱能力，回退为部分强制或仅声明
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FallbackAudit {
    pub kind: FallbackAuditKind,
    pub platform: &'static str,
    pub degraded: Vec<String>,
    pub partial_enforced: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SandboxDecision {
    pub apply_os_sandbox: bool,
    pub fallback_audit: Option<FallbackAudit>,
}

pub fn supports() -> &'static SandboxCapabilities;
pub fn probe_uncached() -> SandboxCapabilities;
pub fn evaluate_plan(
    caps: &SandboxCapabilities,
    profile: &SandboxProfile,
    subject: &str,
) -> Result<SandboxDecision, SandboxError>;
```

`SandboxCapabilities` 提供 `supports_profile(&self, profile: &SandboxProfile) -> ProfileSupportReport`（对应早期草稿所称 `check_profile`）与 `all_grants_enforced(&self, has_non_empty_net: bool) -> bool`。其中 `limits.max_processes` 独立对照 `windows_job_available` 判定（Unix 下 `RLIMIT_NPROC` 按 UID 全局计数，缺失时记入 `"limits.max_processes"`）；其余 4 项资源限额对照 `resource_limits_enforced` 判定。在 Windows 上，Job Object 仅能通过 `ActiveProcessLimit = 1` 强制 `ProcessPolicy::Deny`（与空 `AllowList`），无法按可执行文件白名单过滤，因此非空 `ProcessPolicy::AllowList` 会在 `missing` 中如实报告 `"process.spawn(白名单)"`（`Strict` 或 `Fallback::Deny` 下拒绝启动，`Auto + WarnAndFallback` 下产出 `CapabilityDegraded` 审计）。

#### 基础能力矩阵

| 能力维度 | Linux（Landlock + Seccomp） | macOS（`sandbox-exec` SBPL） | Windows（AppContainer + Job Object） |
| --- | --- | --- | --- |
| `fs_enforced` | `landlock_abi >= 1` | `/usr/bin/sandbox-exec` 存在 | AppContainer 探测成功 |
| `process_spawn_enforced` | `seccomp_available` | `/usr/bin/sandbox-exec` 存在 | Job Object 探测成功 |
| `net_none_enforced` | `seccomp_available \|\| landlock_abi >= 4` | `/usr/bin/sandbox-exec` 存在 | AppContainer 探测成功 |
| `net_loopback_enforced` | `false`（Landlock v4+ 仅过滤端口不过滤目标 IP） | `/usr/bin/sandbox-exec` 存在（精确匹配 `localhost`） | `false`（AppContainer 无按地址过滤能力） |
| `net_port_enforced` | `landlock_abi >= 4` | `/usr/bin/sandbox-exec` 存在（`localhost`/`*`） | `false`（非空网络只能整体放行并审计告警） |
| `proxy_uds_enforced` | `seccomp_available && landlock_abi >= 1`（禁 IP 放行 `AF_UNIX` + UDS 路径） | `/usr/bin/sandbox-exec` 存在（单文件 `literal` 放行） | `false`（AppContainer 不支持 Unix 域套接字直连） |
| `resource_limits_enforced` | `true`（`setrlimit`：CPU/NOFILE/FSIZE/AS） | `true`（`setrlimit`：CPU/NOFILE/FSIZE/DATA） | Job Object 探测成功（Job 内存/CPU/活跃进程数） |

#### `NetworkPolicy` 三平台 `evaluate_plan()` 判定与降级矩阵

| `NetworkPolicy` 分支 | 平台 | 强制行为 / 局限 | `Strict` 或 `Fallback::Deny` | `Auto + WarnAndFallback` |
| --- | --- | --- | --- | --- |
| `None` / `AllowEndpoints([])` | Linux | Seccomp 禁 `AF_INET`/`AF_INET6` 且（ABI ≥ 4）禁 TCP bind/connect | `net_none_enforced` 为 `true` 时通过；否则 `PolicyRejected` | `CapabilityDegraded`（缺项 `net(禁网)`） |
| `None` / `AllowEndpoints([])` | macOS | `(deny default)` 不生成任何 TCP/UDP 出站与入站规则 | 通过 | 通过（零降级） |
| `None` / `AllowEndpoints([])` | Windows | AppContainer `capability_sids` 为空，完全无出站网络 | 通过 | 通过（零降级） |
| `LoopbackOnly { ports }` | Linux | `net_loopback_enforced = false`（Landlock v4+ 仅按端口过滤、不按目标 IP 区分回环与公网） | **直接拒绝**（`PolicyRejected`，缺失 `net(仅回环)`） | 降级运行，产出 `CapabilityDegraded`（ABI ≥ 4 仍限定端口与禁 bind） |
| `LoopbackOnly { ports }` | macOS | `net_loopback_enforced = true`，生成 `(remote tcp "localhost:<port\|*>")`，不放行 DNS/`mDNSResponder` | 通过 | 通过（零降级） |
| `LoopbackOnly { ports }` | Windows | AppContainer 无法按回环地址过滤，只能整体附加 `WIN_CAP_INTERNET_CLIENT` + `WIN_CAP_PRIVATE_NETWORK` | **直接拒绝**（`PolicyRejected`，缺失 `net(仅回环)`） | 继续启用 AppContainer 文件与 Job Object，产出 `WindowsNetCoarseAllow` |
| `Proxy(UnixSocket { .. })` | Linux | `proxy_uds_enforced`：Seccomp 禁 IP 放行 `AF_UNIX`，Landlock 放行 UDS 路径 | `proxy_uds_enforced` 为 `true` 时通过；否则 `PolicyRejected` | `CapabilityDegraded`（缺失 `net(UDS代理)`） |
| `Proxy(UnixSocket { .. })` | macOS | SBPL 单文件 `literal` 放行读写与 `network-outbound`，不放行 TCP/UDP/DNS | 通过 | 通过（零降级） |
| `Proxy(UnixSocket { .. })` | Windows | `proxy_uds_enforced = false`（AppContainer 不支持 UDS 直连） | **直接拒绝**（`PolicyRejected`，缺失 `net(UDS代理)`） | 产出 `CapabilityDegraded`（`capability_sids` 保持为空，不触发 `WindowsNetCoarseAllow`） |
| `Proxy(LoopbackTcp { host, port })` | Linux | `net_loopback_enforced = false`（Landlock v4+ 仅按端口过滤、不校验目标 IP 是否为回环） | **直接拒绝**（`PolicyRejected`，缺失 `net(回环代理)`） | 产出 `CapabilityDegraded`（ABI ≥ 4 仍限定该端口） |
| `Proxy(LoopbackTcp { host, port })` | macOS | `net_loopback_enforced = true`，生成 `(remote tcp "localhost:{port}")` 且不放行 DNS | 通过 | 通过（零降级） |
| `Proxy(LoopbackTcp { host, port })` | Windows | 无按回环/端口过滤能力，只能附加客户端出站 SID 整体放行 | **直接拒绝**（`PolicyRejected`，缺失 `net(回环代理)`） | 继续启用 AppContainer 文件与 Job Object，产出 `WindowsNetCoarseAllow` |
| `AllowEndpoints(non_empty)` | Linux | ABI ≥ 4 时按端口过滤出站（`net_port_enforced = true`，不按 IP 过滤）并拦截 bind；ABI < 4 时无网络过滤 | ABI ≥ 4 通过；ABI < 4 **拒绝**（`PolicyRejected`） | ABI ≥ 4 零降级；ABI < 4 产出 `CapabilityDegraded`（缺失 `net(按端口)`） |
| `AllowEndpoints(non_empty)` | macOS | SBPL 仅支持 `localhost` 与 `*`（仅 `*` 时放行 `mDNSResponder` 与 UDP `*:53`）；具体域名或数字 IP 返回 `UnsupportedNetworkTarget` | 主机为 `localhost`/`*` 时通过；其他主机报 `UnsupportedNetworkTarget` | 主机为 `localhost`/`*` 时通过；其他主机报 `UnsupportedNetworkTarget`（绝不静默放宽） |
| `AllowEndpoints(non_empty)` | Windows | `net_port_enforced = false`，整体附加客户端出站 SID 放行 | **直接拒绝**（`PolicyRejected`，缺失 `net(按端口)`） | 继续启用 AppContainer 文件与 Job Object，产出 `WindowsNetCoarseAllow` |

> 平台差异与隔离边界说明：
> - macOS 上 `RLIMIT_AS` 会与 dyld shared cache 虚拟地址映射冲突，因此 `max_memory_bytes` 映射至 `RLIMIT_DATA`。
> - macOS SBPL 仅对固定系统别名 `/var` 与 `/tmp` 展开为 `/private/var`、`/private/tmp`，**未展开 `/etc`**；若需访问 `/etc` 下的文件，必须在策略中显式使用真实路径 `/private/etc`。
> - Unix 上 `RLIMIT_NPROC` 按 UID 全局计数而非进程树计数，因此不对其设置单命令 `max_processes`，禁止子进程派生由 Seccomp / SBPL 强制执行；Windows Job Object 按 Job 精确限制 `ActiveProcessLimit`（`ProcessPolicy::Deny` 时强设为 `1`）。
> - Linux `PreExec` 模式下 seccomp-bpf **完全不拦截 `execve`/`execveat`**（因 seccomp-bpf 无法仅放行首跳 `execve` 而拦截后续原地替换映像），受限进程由 `ProcessPolicy::Deny` 对应的 `fork`/`vfork`/`clone3`/`clone(!CLONE_THREAD)` 拦截以及 Landlock `EXECUTE` 路径白名单共同约束；而 `ChildSelfApply` 模式在子进程完成预连 UDS 后由其自装 seccomp，可完整拦截 `execve`/`execveat`。

### 2.4 `spawn()`、`apply_to_current_process()`、`SandboxedChild` 与 `SandboxError`

```rust
#[derive(Debug, Error)]
pub enum SandboxError {
    InvalidProfile(String),
    PolicyRejected { platform: &'static str, missing: Vec<String>, detail: String },
    UnsupportedNetworkTarget(String),
    Unavailable(String),
    Serialization(String),
    Platform(String),
    SpawnFailed { program: PathBuf, source: std::io::Error },
}

pub struct ExitStatus { /* success(), code(), signal() */ }
pub struct SandboxedOutput {
    pub status: ExitStatus,
    pub stdout: Vec<u8>,
    pub stderr: Vec<u8>,
    pub sandbox_applied: bool,
    pub audit_warning: Option<String>,
}
pub struct ChildStdin;  // impl AsyncWrite + Unpin + Send
pub struct ChildStdout; // impl AsyncRead + Unpin + Send
pub struct ChildStderr; // impl AsyncRead + Unpin + Send

pub struct SandboxedChild {
    // pid(), sandbox_applied(), audit_warning(),
    // take_stdin(), take_stdout(), take_stderr(),
    // wait(), try_wait(), wait_with_output(),
    // terminate(), start_kill(), kill(); Drop 时若 kill_on_drop=true 自动清理整棵进程树
}

pub async fn spawn(command: &SandboxCommand, profile: &SandboxProfile) -> Result<SandboxedChild, SandboxError>;
pub fn apply_to_current_process(profile: &SandboxProfile) -> Result<(), SandboxError>;
```

- `spawn()` 校验 `SandboxProfile` 并解析目标可执行文件绝对路径（含 `canonicalize` 目标），调用 `evaluate_plan(supports(), profile, subject)` 执行降级/拒绝裁决，构造最小清洁环境（`resolve_effective_env`），按平台拉起受限子进程并返回 `SandboxedChild`（Windows 下经 `NamedPipeServer` 提供统一的 `ChildStdin`/`ChildStdout`/`ChildStderr` 异步管道并绑定 Job Object）。
- `apply_to_current_process()` 供合作子进程（如 `zpf-plugin-host`）在预连 UDS 后、创建线程池与 `dlopen` 前安装当前进程 OS 沙箱（Linux 施加 `rlimit`、`PR_SET_NO_NEW_PRIVS`、Landlock 与完整拦截 `execve`/`execveat` 的 Seccomp；macOS/Windows 在 `spawn` 阶段已隔离，此处仅校验策略并返回 `Ok(())`）。

## 3. 迁移策略（不做兼容层）

- 彻底删除 `crates/zpf-loader-proc/src/sandbox.rs`。
- `zpf-plugin-host` 移除 `zpf-loader-proc` 依赖，直接依赖 `zpf-sandbox`，命令行标志由 `--sandbox-spec` 升级为 `--sandbox-profile`。
- `zpf-loader-proc` 经私有转换函数将 `EnvPolicy` 映射为 `SandboxProfile`，在 `process.rs` 统一经 `zpf_sandbox::spawn` 启动三平台沙箱子进程（Linux 设置 `LinuxApplyTiming::ChildSelfApply` 保持预连 UDS 语义，Windows 通过 `SandboxCommand::windows_grant_kernel_handle` 授予命名管道 DACL）。
- `zpf-loader-exec`、`zpf-loader-js`、`zpf-cli` 直接引用 `zpf-sandbox` 类型与 `supports()`。
