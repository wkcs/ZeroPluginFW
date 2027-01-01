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
