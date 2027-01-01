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
#[serde(tag = "mode", content = "value", rename_all = "kebab-case")]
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
#[serde(tag = "mode", content = "value", rename_all = "kebab-case")]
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
            validate_env_value(key, val, "env_vars")?;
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
                    validate_env_value(k, v, "network.proxy.extra_env")?;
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
        if let Some(id) = &self.sandbox_id {
            validate_no_control_chars(id, "sandbox_id")?;
            if id.trim().is_empty() {
                return Err(SandboxError::InvalidProfile(
                    "字段 `sandbox_id` 不能为空或全空白".to_string(),
                ));
            }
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

/// 校验环境变量名：非空、不含 `=`、不含任何控制字符（包括 `\0`）。
pub(crate) fn validate_env_key(key: &str, field: &str) -> Result<(), SandboxError> {
    if key.is_empty() || key.contains('=') || key.chars().any(|c| c.is_control()) {
        return Err(SandboxError::InvalidProfile(format!(
            "字段 `{field}` 中的环境变量名 `{key}` 非法"
        )));
    }
    Ok(())
}

/// 校验环境变量字符串值不包含 NUL 字符（`\0`）。
fn validate_env_value(key: &str, val: &str, field: &str) -> Result<(), SandboxError> {
    if val.contains('\0') {
        return Err(SandboxError::InvalidProfile(format!(
            "字段 `{field}` 中环境变量 `{key}` 的值不能包含 NUL 字符"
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
    let clean_host = if host.contains('[') || host.contains(']') {
        let inner = host
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
            .ok_or_else(|| {
                SandboxError::InvalidProfile(format!("网络规则 `{raw}` 的 IPv6 方括号未成对闭合"))
            })?;
        if inner.contains('[') || inner.contains(']') {
            return Err(SandboxError::InvalidProfile(format!(
                "网络规则 `{raw}` 包含非法嵌套方括号"
            )));
        }
        inner.to_string()
    } else {
        host.to_string()
    };
    if clean_host.is_empty() {
        return Err(SandboxError::InvalidProfile(format!(
            "网络规则 `{raw}` 缺少主机名"
        )));
    }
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

        // 覆盖 AllowEndpoints 变体（newtype 包裹 Vec）与 LoopbackOnly、None 的往返序列化
        for net in [
            NetworkPolicy::None,
            NetworkPolicy::LoopbackOnly {
                ports: vec![8080, 9090],
            },
            NetworkPolicy::AllowEndpoints(vec![NetEndpointRule {
                host: "api.example.com".into(),
                port: Some(443),
            }]),
        ] {
            let p = SandboxProfile::builder()
                .network(net)
                .process_policy(ProcessPolicy::AllowAll)
                .build();
            let raw = p.to_json().unwrap();
            assert_eq!(SandboxProfile::from_json(&raw).unwrap(), p);
        }

        // 断言 AllowEndpoints 与 AllowList 的 JSON 序列化形状（adjacently tagged）
        let shape_profile = SandboxProfile::builder()
            .network(NetworkPolicy::AllowEndpoints(vec![NetEndpointRule {
                host: "api.example.com".into(),
                port: Some(443),
            }]))
            .process_policy(ProcessPolicy::AllowList(vec![PathBuf::from("/bin/echo")]))
            .build();
        let value: serde_json::Value =
            serde_json::from_str(&shape_profile.to_json().unwrap()).unwrap();
        assert_eq!(
            value["network"],
            serde_json::json!({
                "mode": "allow-endpoints",
                "value": [{ "host": "api.example.com", "port": 443 }]
            })
        );
        assert_eq!(
            value["process_policy"],
            serde_json::json!({
                "mode": "allow-list",
                "value": ["/bin/echo"]
            })
        );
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

        let bad_max_procs = SandboxProfile::builder()
            .limits(ResourceLimits {
                max_processes: Some(0),
                ..ResourceLimits::default()
            })
            .build();
        assert!(bad_max_procs.validate().is_err());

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
        for bad_endpoint in ["[]:443", "[::1:443", "a]:443", "[[::1]]:443"] {
            assert!(
                matches!(
                    parse_net_endpoint(bad_endpoint),
                    Err(SandboxError::InvalidProfile(_))
                ),
                "非法端点 `{bad_endpoint}` 应被拒绝"
            );
        }

        for bad_id in ["", "   ", "bad\nid"] {
            let p = SandboxProfile::builder().sandbox_id(bad_id).build();
            assert!(
                matches!(p.validate(), Err(SandboxError::InvalidProfile(_))),
                "非法 sandbox_id `{bad_id:?}` 应被拒绝"
            );
        }
    }

    #[test]
    fn rejects_invalid_env_keys_and_nul_values() {
        for bad_key in ["", "A=B", "A\0B", "A\nB"] {
            let p = SandboxProfile::builder().env_var(bad_key, "ok").build();
            assert!(
                matches!(p.validate(), Err(SandboxError::InvalidProfile(_))),
                "非法键名 `{bad_key:?}` 应被拒绝"
            );
        }

        let bad_val = SandboxProfile::builder()
            .env_var("VALID", "abc\0def")
            .build();
        assert!(matches!(
            bad_val.validate(),
            Err(SandboxError::InvalidProfile(_))
        ));

        let mut proxy = ProxyPolicy::loopback_tcp(8080, vec![]);
        proxy.extra_env.push(("TOKEN".into(), "x\0y".into()));
        let bad_proxy_env = SandboxProfile::builder()
            .network(NetworkPolicy::Proxy(proxy))
            .build();
        assert!(matches!(
            bad_proxy_env.validate(),
            Err(SandboxError::InvalidProfile(_))
        ));
    }

    #[test]
    fn all_unix_sockets_dedupes_and_preserves_order() {
        let profile = SandboxProfile::builder()
            .unix_socket_path("/tmp/a.sock")
            .unix_socket_path("/tmp/b.sock")
            .unix_socket_path("/tmp/a.sock")
            .network(NetworkPolicy::Proxy(ProxyPolicy::unix_socket(
                "/tmp/b.sock",
                vec![],
            )))
            .build();
        assert_eq!(
            profile.all_unix_sockets(),
            vec![PathBuf::from("/tmp/a.sock"), PathBuf::from("/tmp/b.sock")]
        );
        assert!(!profile.network.allows_inet());

        let profile_with_proxy = SandboxProfile::builder()
            .unix_socket_path("/tmp/a.sock")
            .network(NetworkPolicy::Proxy(ProxyPolicy::unix_socket(
                "/tmp/proxy.sock",
                vec![],
            )))
            .build();
        assert_eq!(
            profile_with_proxy.all_unix_sockets(),
            vec![
                PathBuf::from("/tmp/a.sock"),
                PathBuf::from("/tmp/proxy.sock")
            ]
        );
    }

    #[test]
    fn resolve_spawn_executable_finds_in_path_and_absolute() {
        let dir = tempfile::tempdir().unwrap();
        let bin = dir.path().join("my-tool");
        std::fs::write(&bin, b"#!/bin/sh\n").unwrap();

        let from_path = resolve_spawn_executable("my-tool", Some(dir.path().as_os_str()));
        assert!(from_path.contains(&bin));

        let from_abs = resolve_spawn_executable(bin.to_str().unwrap(), None);
        assert!(from_abs.contains(&bin));

        assert!(resolve_spawn_executable("missing-tool", Some(dir.path().as_os_str())).is_empty());
    }
}
