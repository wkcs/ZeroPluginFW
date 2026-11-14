//! 按 `ZLoadRequest.permissions` 解析生效权限并装配受控的 WASI 0.2 上下文与链接器。
//!
//! 生效权限已在内核侧完成变量展开与交集计算，这里只消费四个顶层字符串数组键：
//! `net`、`fs.read`、`fs.write`、`env`。
//! - 文件系统：仅预打开名单中的绝对路径（及必有的 `$PLUGIN_DATA`），重叠路径合并为读写；
//!   除 `$PLUGIN_DATA` 外缺失目录直接报错 `INVALID_ARGUMENT`，不替插件创建目录。
//!   不对 `guest_path` 做 `canonicalize`，避免 macOS `/var` -> `/private/var` 破坏前缀匹配。
//! - 环境变量：不继承宿主环境，仅注入白名单中宿主当前存在的变量。
//! - 网络：始终禁用 UDP 与 DNS 解析；`net` 为空时 `wasi:sockets/tcp` 与
//!   `wasi:http/outgoing-handler` 整段替换为返回权限错误的桩；`net` 非空时连接前按精确
//!   `主机:端口` 字符串校验，且 `bind` / `listen` / `accept` 仍由权限桩拒绝。

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use wasmtime::component::{HasData, Linker, Resource, ResourceTable};
use wasmtime_wasi::cli::{WasiCli, WasiCliView as _};
use wasmtime_wasi::clocks::{WasiClocks, WasiClocksView as _};
use wasmtime_wasi::filesystem::{WasiFilesystem, WasiFilesystemView as _};
use wasmtime_wasi::p2::bindings::sockets::network::{
    ErrorCode as SocketErrorCode, IpAddressFamily, IpSocketAddress, Network,
};
use wasmtime_wasi::p2::bindings::sockets::tcp::{self, ShutdownType};
use wasmtime_wasi::p2::bindings::{cli, clocks, filesystem, io, random, sockets, LinkOptions};
use wasmtime_wasi::p2::{DynInputStream, DynOutputStream, DynPollable, SocketError, SocketResult};
use wasmtime_wasi::random::WasiRandom;
use wasmtime_wasi::sockets::{
    SocketAddrUse, TcpSocket, WasiSockets, WasiSocketsCtxView, WasiSocketsView as _,
};
use wasmtime_wasi::{DirPerms, FilePerms, WasiCtx, WasiView as _};
use wasmtime_wasi_http::p2::bindings::http::types::{ErrorCode as HttpErrorCode, Scheme};
use wasmtime_wasi_http::p2::bindings::{http, LinkOptions as HttpLinkOptions};
use wasmtime_wasi_http::p2::types::{HostFutureIncomingResponse, HostOutgoingRequest};
use wasmtime_wasi_http::p2::{WasiHttp, WasiHttpView as _};
use zpf_abi::status;

use crate::adapter::OpenError;
use crate::state::State;

const ALLOWED_KEYS: [&str; 4] = ["net", "fs.read", "fs.write", "env"];

#[derive(Debug, Clone)]
struct PreopenSpec {
    host_path: PathBuf,
    guest_path: String,
    writable: bool,
}

/// 解析并校验通过后的 WASI 生效权限策略。
#[derive(Debug, Clone)]
pub(crate) struct WasiPolicy {
    preopens: Vec<PreopenSpec>,
    allowed_env: Vec<String>,
    allowed_net: Arc<BTreeSet<String>>,
}

impl WasiPolicy {
    /// 解析 `ZLoadRequest.permissions` 的 TOML 字节，校验预打开目录并确保 `$PLUGIN_DATA` 存在。
    pub(crate) fn from_permissions(
        permissions: &[u8],
        component_path: &Path,
    ) -> Result<Self, OpenError> {
        let (net, fs_read, fs_write, env) = parse_permission_lists(permissions)?;

        for raw in fs_read.iter().chain(fs_write.iter()) {
            validate_absolute_path(raw)?;
        }

        // 计划 A 将 `$PLUGIN_DATA` 放在 `fs.write` 的最后一项；单测未提供 `fs.write` 时退回默认路径。
        let plugin_data_str = match fs_write.last() {
            Some(last) => last.clone(),
            None => fallback_plugin_data_dir(component_path)?,
        };

        // 先校验所有非 `$PLUGIN_DATA` 的预打开目录必须已存在，绝不自动创建它们。
        for raw in fs_read.iter().chain(fs_write.iter()) {
            if raw != &plugin_data_str && !Path::new(raw).is_dir() {
                return Err(OpenError::new(
                    status::INVALID_ARGUMENT,
                    format!("预打开目录 {raw} 不存在"),
                ));
            }
        }

        let plugin_data_path = PathBuf::from(&plugin_data_str);
        std::fs::create_dir_all(&plugin_data_path).map_err(|err| {
            OpenError::new(
                status::INVALID_ARGUMENT,
                format!(
                    "创建插件数据目录 {} 失败: {err}",
                    plugin_data_path.display()
                ),
            )
        })?;

        let writable_set: BTreeSet<&str> = fs_write
            .iter()
            .map(String::as_str)
            .chain(std::iter::once(plugin_data_str.as_str()))
            .collect();

        // 去重合并只读与读写目录，并将 `$PLUGIN_DATA` 固定放在最后一项。
        let mut preopens = Vec::new();
        let mut seen = BTreeSet::new();
        for raw in fs_read.iter().chain(fs_write.iter()) {
            if raw == &plugin_data_str || !seen.insert(raw.clone()) {
                continue;
            }
            preopens.push(PreopenSpec {
                host_path: PathBuf::from(raw),
                guest_path: raw.clone(),
                writable: writable_set.contains(raw.as_str()),
            });
        }
        preopens.push(PreopenSpec {
            host_path: plugin_data_path,
            guest_path: plugin_data_str,
            writable: true,
        });

        let mut env_seen = BTreeSet::new();
        let allowed_env = env
            .into_iter()
            .filter(|k| env_seen.insert(k.clone()))
            .collect();

        let allowed_net = Arc::new(net.into_iter().collect::<BTreeSet<String>>());

        Ok(Self {
            preopens,
            allowed_env,
            allowed_net,
        })
    }

    pub(crate) fn allowed_net(&self) -> Arc<BTreeSet<String>> {
        Arc::clone(&self.allowed_net)
    }

    pub(crate) fn has_net(&self) -> bool {
        !self.allowed_net.is_empty()
    }

    /// 构造受当前策略约束的 [`WasiCtx`]。
    pub(crate) fn build_wasi_ctx(&self) -> Result<WasiCtx, OpenError> {
        let mut builder = WasiCtx::builder();

        for spec in &self.preopens {
            let (dir_perms, file_perms) = if spec.writable {
                (DirPerms::all(), FilePerms::all())
            } else {
                (DirPerms::READ, FilePerms::READ)
            };
            builder
                .preopened_dir(&spec.host_path, &spec.guest_path, dir_perms, file_perms)
                .map_err(|err| {
                    OpenError::new(
                        status::INVALID_ARGUMENT,
                        format!("预打开目录 {} 失败: {err}", spec.host_path.display()),
                    )
                })?;
        }

        for key in &self.allowed_env {
            if let Ok(val) = std::env::var(key) {
                builder.env(key, val);
            }
        }

        builder.allow_udp(false);
        builder.allow_ip_name_lookup(false);

        if self.has_net() {
            builder.allow_tcp(true);
            let allowed = Arc::clone(&self.allowed_net);
            builder.socket_addr_check(move |addr, reason| {
                let ok = match reason {
                    SocketAddrUse::TcpConnect => allowed.contains(&addr.to_string()),
                    SocketAddrUse::TcpBind
                    | SocketAddrUse::UdpBind
                    | SocketAddrUse::UdpConnect
                    | SocketAddrUse::UdpOutgoingDatagram => false,
                };
                Box::pin(async move { ok })
            });
        } else {
            builder.allow_tcp(false);
        }

        Ok(builder.build())
    }

    /// 将 WASI 0.2 与 WASI HTTP 接口按生效权限链接到 `linker`。
    pub(crate) fn add_to_linker(&self, linker: &mut Linker<State>) -> wasmtime::Result<()> {
        let wasi_opts = LinkOptions::default();

        io::error::add_to_linker::<State, PolicyIo>(linker, |s| s.ctx().table)?;
        io::poll::add_to_linker::<State, PolicyIo>(linker, |s| s.ctx().table)?;
        io::streams::add_to_linker::<State, PolicyIo>(linker, |s| s.ctx().table)?;

        clocks::wall_clock::add_to_linker::<State, WasiClocks>(linker, State::clocks)?;
        clocks::monotonic_clock::add_to_linker::<State, WasiClocks>(linker, State::clocks)?;
        filesystem::preopens::add_to_linker::<State, WasiFilesystem>(linker, State::filesystem)?;
        filesystem::types::add_to_linker::<State, WasiFilesystem>(linker, State::filesystem)?;
        random::random::add_to_linker::<State, WasiRandom>(linker, |s| s.ctx().ctx.random())?;
        random::insecure::add_to_linker::<State, WasiRandom>(linker, |s| s.ctx().ctx.random())?;
        random::insecure_seed::add_to_linker::<State, WasiRandom>(linker, |s| {
            s.ctx().ctx.random()
        })?;
        cli::exit::add_to_linker::<State, WasiCli>(linker, State::cli)?;
        cli::environment::add_to_linker::<State, WasiCli>(linker, State::cli)?;
        cli::stdin::add_to_linker::<State, WasiCli>(linker, State::cli)?;
        cli::stdout::add_to_linker::<State, WasiCli>(linker, State::cli)?;
        cli::stderr::add_to_linker::<State, WasiCli>(linker, State::cli)?;
        cli::terminal_input::add_to_linker::<State, WasiCli>(linker, State::cli)?;
        cli::terminal_output::add_to_linker::<State, WasiCli>(linker, State::cli)?;
        cli::terminal_stdin::add_to_linker::<State, WasiCli>(linker, State::cli)?;
        cli::terminal_stdout::add_to_linker::<State, WasiCli>(linker, State::cli)?;
        cli::terminal_stderr::add_to_linker::<State, WasiCli>(linker, State::cli)?;

        sockets::tcp_create_socket::add_to_linker::<State, WasiSockets>(linker, State::sockets)?;
        sockets::udp_create_socket::add_to_linker::<State, WasiSockets>(linker, State::sockets)?;
        sockets::udp::add_to_linker::<State, WasiSockets>(linker, State::sockets)?;
        sockets::instance_network::add_to_linker::<State, WasiSockets>(linker, State::sockets)?;
        sockets::network::add_to_linker::<State, WasiSockets>(
            linker,
            &(&wasi_opts).into(),
            State::sockets,
        )?;
        // v1 不开放 guest DNS 解析，统一由权限桩返回 access-denied。
        sockets::ip_name_lookup::add_to_linker::<State, DeniedTcp>(linker, |s| DeniedTcpView {
            inner: s.sockets(),
        })?;

        let http_opts = HttpLinkOptions::default();
        http::types::add_to_linker::<State, WasiHttp>(linker, &(&http_opts).into(), State::http)?;

        if self.has_net() {
            sockets::tcp::add_to_linker::<State, FilteredTcp>(linker, |s| FilteredTcpView {
                inner: s.sockets(),
            })?;
            add_filtered_http_outgoing_handler(linker)?;
        } else {
            // net 为空时完全不链接真实的 TCP 与 HTTP outgoing-handler，整段替换为权限拒绝桩。
            sockets::tcp::add_to_linker::<State, DeniedTcp>(linker, |s| DeniedTcpView {
                inner: s.sockets(),
            })?;
            add_denied_http_outgoing_handler(linker)?;
        }

        Ok(())
    }
}

type PermissionLists = (Vec<String>, Vec<String>, Vec<String>, Vec<String>);

fn parse_permission_lists(permissions: &[u8]) -> Result<PermissionLists, OpenError> {
    if permissions.is_empty() {
        return Ok((Vec::new(), Vec::new(), Vec::new(), Vec::new()));
    }
    let text = std::str::from_utf8(permissions)
        .map_err(|_| OpenError::new(status::INVALID_ARGUMENT, "生效权限不是合法 UTF-8"))?;
    let table: toml::Table = toml::from_str(text).map_err(|err| {
        OpenError::new(
            status::INVALID_ARGUMENT,
            format!("解析生效权限 TOML 失败: {err}"),
        )
    })?;
    for key in table.keys() {
        if !ALLOWED_KEYS.contains(&key.as_str()) {
            return Err(OpenError::new(
                status::INVALID_ARGUMENT,
                format!("未知或非法的权限键 `{key}`"),
            ));
        }
    }
    let net = extract_string_array(&table, "net")?;
    let fs_read = extract_string_array(&table, "fs.read")?;
    let fs_write = extract_string_array(&table, "fs.write")?;
    let env = extract_string_array(&table, "env")?;
    Ok((net, fs_read, fs_write, env))
}

fn extract_string_array(table: &toml::Table, key: &str) -> Result<Vec<String>, OpenError> {
    let Some(val) = table.get(key) else {
        return Ok(Vec::new());
    };
    let Some(items) = val.as_array() else {
        return Err(OpenError::new(
            status::INVALID_ARGUMENT,
            format!("权限 `{key}` 必须是字符串数组"),
        ));
    };
    let mut out = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        let Some(s) = item.as_str() else {
            return Err(OpenError::new(
                status::INVALID_ARGUMENT,
                format!("权限 `{key}` 的第 {} 项必须是字符串", idx + 1),
            ));
        };
        out.push(s.to_string());
    }
    Ok(out)
}

fn validate_absolute_path(raw: &str) -> Result<(), OpenError> {
    if raw.is_empty() || !Path::new(raw).is_absolute() {
        return Err(OpenError::new(
            status::INVALID_ARGUMENT,
            format!("预打开目录必须是绝对路径: {raw}"),
        ));
    }
    Ok(())
}

fn fallback_plugin_data_dir(component: &Path) -> Result<String, OpenError> {
    let name = component
        .file_stem()
        .and_then(|stem| stem.to_str())
        .filter(|stem| !stem.is_empty())
        .unwrap_or("wasm-guest");
    let base = std::env::current_dir().map_err(|err| {
        OpenError::new(
            status::INVALID_ARGUMENT,
            format!("无法获取当前工作目录以构造插件数据路径: {err}"),
        )
    })?;
    let dir = base.join(".zpf").join("plugins").join(name);
    dir.to_str().map(str::to_string).ok_or_else(|| {
        OpenError::new(
            status::INVALID_ARGUMENT,
            format!("插件数据路径不是 UTF-8: {}", dir.display()),
        )
    })
}

struct PolicyIo;

impl HasData for PolicyIo {
    type Data<'a> = &'a mut ResourceTable;
}

/// `net` 为空时使用的 `wasi:sockets/tcp` 全拒绝桩。
struct DeniedTcp;

pub(crate) struct DeniedTcpView<'a> {
    inner: WasiSocketsCtxView<'a>,
}

impl HasData for DeniedTcp {
    type Data<'a> = DeniedTcpView<'a>;
}

impl sockets::network::Host for DeniedTcpView<'_> {
    fn convert_error_code(&mut self, error: SocketError) -> wasmtime::Result<SocketErrorCode> {
        sockets::network::Host::convert_error_code(&mut self.inner, error)
    }

    fn network_error_code(
        &mut self,
        err: Resource<wasmtime::Error>,
    ) -> wasmtime::Result<Option<SocketErrorCode>> {
        sockets::network::Host::network_error_code(&mut self.inner, err)
    }
}

impl sockets::network::HostNetwork for DeniedTcpView<'_> {
    fn drop(&mut self, this: Resource<Network>) -> wasmtime::Result<()> {
        sockets::network::HostNetwork::drop(&mut self.inner, this)
    }
}

impl sockets::ip_name_lookup::Host for DeniedTcpView<'_> {
    fn resolve_addresses(
        &mut self,
        _network: Resource<Network>,
        _name: String,
    ) -> SocketResult<Resource<sockets::ip_name_lookup::ResolveAddressStream>> {
        Err(SocketErrorCode::AccessDenied.into())
    }
}

impl sockets::ip_name_lookup::HostResolveAddressStream for DeniedTcpView<'_> {
    fn resolve_next_address(
        &mut self,
        _this: Resource<sockets::ip_name_lookup::ResolveAddressStream>,
    ) -> SocketResult<Option<sockets::network::IpAddress>> {
        Err(SocketErrorCode::AccessDenied.into())
    }

    fn subscribe(
        &mut self,
        this: Resource<sockets::ip_name_lookup::ResolveAddressStream>,
    ) -> wasmtime::Result<Resource<DynPollable>> {
        sockets::ip_name_lookup::HostResolveAddressStream::subscribe(&mut self.inner, this)
    }

    fn drop(
        &mut self,
        this: Resource<sockets::ip_name_lookup::ResolveAddressStream>,
    ) -> wasmtime::Result<()> {
        sockets::ip_name_lookup::HostResolveAddressStream::drop(&mut self.inner, this)
    }
}

impl tcp::Host for DeniedTcpView<'_> {}

impl tcp::HostTcpSocket for DeniedTcpView<'_> {
    async fn start_bind(
        &mut self,
        _this: Resource<TcpSocket>,
        _network: Resource<Network>,
        _local_address: IpSocketAddress,
    ) -> SocketResult<()> {
        Err(SocketErrorCode::AccessDenied.into())
    }

    fn finish_bind(&mut self, _this: Resource<TcpSocket>) -> SocketResult<()> {
        Err(SocketErrorCode::AccessDenied.into())
    }

    async fn start_connect(
        &mut self,
        _this: Resource<TcpSocket>,
        _network: Resource<Network>,
        _remote_address: IpSocketAddress,
    ) -> SocketResult<()> {
        Err(SocketErrorCode::AccessDenied.into())
    }

    fn finish_connect(
        &mut self,
        _this: Resource<TcpSocket>,
    ) -> SocketResult<(Resource<DynInputStream>, Resource<DynOutputStream>)> {
        Err(SocketErrorCode::AccessDenied.into())
    }

    fn start_listen(&mut self, _this: Resource<TcpSocket>) -> SocketResult<()> {
        Err(SocketErrorCode::AccessDenied.into())
    }

    fn finish_listen(&mut self, _this: Resource<TcpSocket>) -> SocketResult<()> {
        Err(SocketErrorCode::AccessDenied.into())
    }

    fn accept(
        &mut self,
        _this: Resource<TcpSocket>,
    ) -> SocketResult<(
        Resource<TcpSocket>,
        Resource<DynInputStream>,
        Resource<DynOutputStream>,
    )> {
        Err(SocketErrorCode::AccessDenied.into())
    }

    fn local_address(&mut self, _this: Resource<TcpSocket>) -> SocketResult<IpSocketAddress> {
        Err(SocketErrorCode::AccessDenied.into())
    }

    fn remote_address(&mut self, _this: Resource<TcpSocket>) -> SocketResult<IpSocketAddress> {
        Err(SocketErrorCode::AccessDenied.into())
    }

    fn is_listening(&mut self, _this: Resource<TcpSocket>) -> wasmtime::Result<bool> {
        Ok(false)
    }

    fn address_family(&mut self, this: Resource<TcpSocket>) -> wasmtime::Result<IpAddressFamily> {
        tcp::HostTcpSocket::address_family(&mut self.inner, this)
    }

    fn set_listen_backlog_size(
        &mut self,
        _this: Resource<TcpSocket>,
        _value: u64,
    ) -> SocketResult<()> {
        Err(SocketErrorCode::AccessDenied.into())
    }

    fn keep_alive_enabled(&mut self, _this: Resource<TcpSocket>) -> SocketResult<bool> {
        Err(SocketErrorCode::AccessDenied.into())
    }

    fn set_keep_alive_enabled(
        &mut self,
        _this: Resource<TcpSocket>,
        _value: bool,
    ) -> SocketResult<()> {
        Err(SocketErrorCode::AccessDenied.into())
    }

    fn keep_alive_idle_time(&mut self, _this: Resource<TcpSocket>) -> SocketResult<u64> {
        Err(SocketErrorCode::AccessDenied.into())
    }

    fn set_keep_alive_idle_time(
        &mut self,
        _this: Resource<TcpSocket>,
        _value: u64,
    ) -> SocketResult<()> {
        Err(SocketErrorCode::AccessDenied.into())
    }

    fn keep_alive_interval(&mut self, _this: Resource<TcpSocket>) -> SocketResult<u64> {
        Err(SocketErrorCode::AccessDenied.into())
    }

    fn set_keep_alive_interval(
        &mut self,
        _this: Resource<TcpSocket>,
        _value: u64,
    ) -> SocketResult<()> {
        Err(SocketErrorCode::AccessDenied.into())
    }

    fn keep_alive_count(&mut self, _this: Resource<TcpSocket>) -> SocketResult<u32> {
        Err(SocketErrorCode::AccessDenied.into())
    }

    fn set_keep_alive_count(
        &mut self,
        _this: Resource<TcpSocket>,
        _value: u32,
    ) -> SocketResult<()> {
        Err(SocketErrorCode::AccessDenied.into())
    }

    fn hop_limit(&mut self, _this: Resource<TcpSocket>) -> SocketResult<u8> {
        Err(SocketErrorCode::AccessDenied.into())
    }

    fn set_hop_limit(&mut self, _this: Resource<TcpSocket>, _value: u8) -> SocketResult<()> {
        Err(SocketErrorCode::AccessDenied.into())
    }

    fn receive_buffer_size(&mut self, _this: Resource<TcpSocket>) -> SocketResult<u64> {
        Err(SocketErrorCode::AccessDenied.into())
    }

    fn set_receive_buffer_size(
        &mut self,
        _this: Resource<TcpSocket>,
        _value: u64,
    ) -> SocketResult<()> {
        Err(SocketErrorCode::AccessDenied.into())
    }

    fn send_buffer_size(&mut self, _this: Resource<TcpSocket>) -> SocketResult<u64> {
        Err(SocketErrorCode::AccessDenied.into())
    }

    fn set_send_buffer_size(
        &mut self,
        _this: Resource<TcpSocket>,
        _value: u64,
    ) -> SocketResult<()> {
        Err(SocketErrorCode::AccessDenied.into())
    }

    fn subscribe(&mut self, this: Resource<TcpSocket>) -> wasmtime::Result<Resource<DynPollable>> {
        tcp::HostTcpSocket::subscribe(&mut self.inner, this)
    }

    fn shutdown(
        &mut self,
        _this: Resource<TcpSocket>,
        _shutdown_type: ShutdownType,
    ) -> SocketResult<()> {
        Err(SocketErrorCode::AccessDenied.into())
    }

    fn drop(&mut self, this: Resource<TcpSocket>) -> wasmtime::Result<()> {
        tcp::HostTcpSocket::drop(&mut self.inner, this)
    }
}

/// `net` 非空时使用的受控 `wasi:sockets/tcp`：出站连接由 `socket_addr_check` 按精确名单放行，
/// 而 `bind`、`listen`、`accept` 始终由权限桩拒绝（v1 没有 `net.listen`）。
struct FilteredTcp;

pub(crate) struct FilteredTcpView<'a> {
    inner: WasiSocketsCtxView<'a>,
}

impl HasData for FilteredTcp {
    type Data<'a> = FilteredTcpView<'a>;
}

impl sockets::network::Host for FilteredTcpView<'_> {
    fn convert_error_code(&mut self, error: SocketError) -> wasmtime::Result<SocketErrorCode> {
        sockets::network::Host::convert_error_code(&mut self.inner, error)
    }

    fn network_error_code(
        &mut self,
        err: Resource<wasmtime::Error>,
    ) -> wasmtime::Result<Option<SocketErrorCode>> {
        sockets::network::Host::network_error_code(&mut self.inner, err)
    }
}

impl sockets::network::HostNetwork for FilteredTcpView<'_> {
    fn drop(&mut self, this: Resource<Network>) -> wasmtime::Result<()> {
        sockets::network::HostNetwork::drop(&mut self.inner, this)
    }
}

impl tcp::Host for FilteredTcpView<'_> {}

impl tcp::HostTcpSocket for FilteredTcpView<'_> {
    async fn start_bind(
        &mut self,
        _this: Resource<TcpSocket>,
        _network: Resource<Network>,
        _local_address: IpSocketAddress,
    ) -> SocketResult<()> {
        Err(SocketErrorCode::AccessDenied.into())
    }

    fn finish_bind(&mut self, _this: Resource<TcpSocket>) -> SocketResult<()> {
        Err(SocketErrorCode::AccessDenied.into())
    }

    async fn start_connect(
        &mut self,
        this: Resource<TcpSocket>,
        network: Resource<Network>,
        remote_address: IpSocketAddress,
    ) -> SocketResult<()> {
        tcp::HostTcpSocket::start_connect(&mut self.inner, this, network, remote_address).await
    }

    fn finish_connect(
        &mut self,
        this: Resource<TcpSocket>,
    ) -> SocketResult<(Resource<DynInputStream>, Resource<DynOutputStream>)> {
        tcp::HostTcpSocket::finish_connect(&mut self.inner, this)
    }

    fn start_listen(&mut self, _this: Resource<TcpSocket>) -> SocketResult<()> {
        Err(SocketErrorCode::AccessDenied.into())
    }

    fn finish_listen(&mut self, _this: Resource<TcpSocket>) -> SocketResult<()> {
        Err(SocketErrorCode::AccessDenied.into())
    }

    fn accept(
        &mut self,
        _this: Resource<TcpSocket>,
    ) -> SocketResult<(
        Resource<TcpSocket>,
        Resource<DynInputStream>,
        Resource<DynOutputStream>,
    )> {
        Err(SocketErrorCode::AccessDenied.into())
    }

    fn local_address(&mut self, this: Resource<TcpSocket>) -> SocketResult<IpSocketAddress> {
        tcp::HostTcpSocket::local_address(&mut self.inner, this)
    }

    fn remote_address(&mut self, this: Resource<TcpSocket>) -> SocketResult<IpSocketAddress> {
        tcp::HostTcpSocket::remote_address(&mut self.inner, this)
    }

    fn is_listening(&mut self, this: Resource<TcpSocket>) -> wasmtime::Result<bool> {
        tcp::HostTcpSocket::is_listening(&mut self.inner, this)
    }

    fn address_family(&mut self, this: Resource<TcpSocket>) -> wasmtime::Result<IpAddressFamily> {
        tcp::HostTcpSocket::address_family(&mut self.inner, this)
    }

    fn set_listen_backlog_size(
        &mut self,
        _this: Resource<TcpSocket>,
        _value: u64,
    ) -> SocketResult<()> {
        Err(SocketErrorCode::AccessDenied.into())
    }

    fn keep_alive_enabled(&mut self, this: Resource<TcpSocket>) -> SocketResult<bool> {
        tcp::HostTcpSocket::keep_alive_enabled(&mut self.inner, this)
    }

    fn set_keep_alive_enabled(
        &mut self,
        this: Resource<TcpSocket>,
        value: bool,
    ) -> SocketResult<()> {
        tcp::HostTcpSocket::set_keep_alive_enabled(&mut self.inner, this, value)
    }

    fn keep_alive_idle_time(&mut self, this: Resource<TcpSocket>) -> SocketResult<u64> {
        tcp::HostTcpSocket::keep_alive_idle_time(&mut self.inner, this)
    }

    fn set_keep_alive_idle_time(
        &mut self,
        this: Resource<TcpSocket>,
        value: u64,
    ) -> SocketResult<()> {
        tcp::HostTcpSocket::set_keep_alive_idle_time(&mut self.inner, this, value)
    }

    fn keep_alive_interval(&mut self, this: Resource<TcpSocket>) -> SocketResult<u64> {
        tcp::HostTcpSocket::keep_alive_interval(&mut self.inner, this)
    }

    fn set_keep_alive_interval(
        &mut self,
        this: Resource<TcpSocket>,
        value: u64,
    ) -> SocketResult<()> {
        tcp::HostTcpSocket::set_keep_alive_interval(&mut self.inner, this, value)
    }

    fn keep_alive_count(&mut self, this: Resource<TcpSocket>) -> SocketResult<u32> {
        tcp::HostTcpSocket::keep_alive_count(&mut self.inner, this)
    }

    fn set_keep_alive_count(&mut self, this: Resource<TcpSocket>, value: u32) -> SocketResult<()> {
        tcp::HostTcpSocket::set_keep_alive_count(&mut self.inner, this, value)
    }

    fn hop_limit(&mut self, this: Resource<TcpSocket>) -> SocketResult<u8> {
        tcp::HostTcpSocket::hop_limit(&mut self.inner, this)
    }

    fn set_hop_limit(&mut self, this: Resource<TcpSocket>, value: u8) -> SocketResult<()> {
        tcp::HostTcpSocket::set_hop_limit(&mut self.inner, this, value)
    }

    fn receive_buffer_size(&mut self, this: Resource<TcpSocket>) -> SocketResult<u64> {
        tcp::HostTcpSocket::receive_buffer_size(&mut self.inner, this)
    }

    fn set_receive_buffer_size(
        &mut self,
        this: Resource<TcpSocket>,
        value: u64,
    ) -> SocketResult<()> {
        tcp::HostTcpSocket::set_receive_buffer_size(&mut self.inner, this, value)
    }

    fn send_buffer_size(&mut self, this: Resource<TcpSocket>) -> SocketResult<u64> {
        tcp::HostTcpSocket::send_buffer_size(&mut self.inner, this)
    }

    fn set_send_buffer_size(&mut self, this: Resource<TcpSocket>, value: u64) -> SocketResult<()> {
        tcp::HostTcpSocket::set_send_buffer_size(&mut self.inner, this, value)
    }

    fn subscribe(&mut self, this: Resource<TcpSocket>) -> wasmtime::Result<Resource<DynPollable>> {
        tcp::HostTcpSocket::subscribe(&mut self.inner, this)
    }

    fn shutdown(
        &mut self,
        this: Resource<TcpSocket>,
        shutdown_type: ShutdownType,
    ) -> SocketResult<()> {
        tcp::HostTcpSocket::shutdown(&mut self.inner, this, shutdown_type)
    }

    fn drop(&mut self, this: Resource<TcpSocket>) -> wasmtime::Result<()> {
        tcp::HostTcpSocket::drop(&mut self.inner, this)
    }
}

/// `net` 为空时使用的 `wasi:http/outgoing-handler` 全拒绝桩。
fn add_denied_http_outgoing_handler(linker: &mut Linker<State>) -> wasmtime::Result<()> {
    let mut inst = linker.instance("wasi:http/outgoing-handler@0.2.0")?;
    inst.func_wrap(
        "handle",
        |mut caller: wasmtime::StoreContextMut<'_, State>,
         (request_id, _options): (
             Resource<HostOutgoingRequest>,
             Option<Resource<http::types::RequestOptions>>,
         )|
         -> wasmtime::Result<(Result<Resource<HostFutureIncomingResponse>, HttpErrorCode>,)> {
            let _ = caller.data_mut().http().table.delete(request_id)?;
            Ok((Err(HttpErrorCode::HttpRequestDenied),))
        },
    )?;
    Ok(())
}

/// `net` 非空时使用的 `wasi:http/outgoing-handler` 精确 `主机:端口` 白名单包装。
fn add_filtered_http_outgoing_handler(linker: &mut Linker<State>) -> wasmtime::Result<()> {
    let mut inst = linker.instance("wasi:http/outgoing-handler@0.2.0")?;
    inst.func_wrap(
        "handle",
        |mut caller: wasmtime::StoreContextMut<'_, State>,
         (request_id, options): (
             Resource<HostOutgoingRequest>,
             Option<Resource<http::types::RequestOptions>>,
         )|
         -> wasmtime::Result<(Result<Resource<HostFutureIncomingResponse>, HttpErrorCode>,)> {
            let state = caller.data_mut();
            let target = {
                let view = state.http();
                let req = view.table.get(&request_id)?;
                http_request_target(req.scheme.as_ref(), req.authority.as_deref())
            };
            let allowed = target.is_some_and(|t| state.allowed_net().contains(&t));
            if !allowed {
                let _ = state.http().table.delete(request_id)?;
                return Ok((Err(HttpErrorCode::HttpRequestDenied),));
            }
            let mut view = state.http();
            match http::outgoing_handler::Host::handle(&mut view, request_id, options) {
                Ok(fut) => Ok((Ok(fut),)),
                Err(err) => Ok((Err(err.downcast()?),)),
            }
        },
    )?;
    Ok(())
}

/// 从 guest 请求的 `scheme` 与 `authority` 提取未解析 DNS 的精确 `主机:端口`。
fn http_request_target(scheme: Option<&Scheme>, authority: Option<&str>) -> Option<String> {
    let default_port: u16 = match scheme.unwrap_or(&Scheme::Https) {
        Scheme::Http => 80,
        Scheme::Https => 443,
        Scheme::Other(_) => return None,
    };
    let auth = authority?;
    if auth.is_empty()
        || auth.contains('@')
        || auth.contains('/')
        || auth.chars().any(char::is_whitespace)
    {
        return None;
    }

    if auth.starts_with('[') {
        let end = auth.find(']')?;
        let ipv6_host = &auth[..=end];
        if ipv6_host.len() <= 2 {
            return None;
        }
        let rest = &auth[end + 1..];
        if rest.is_empty() {
            return Some(format!("{ipv6_host}:{default_port}"));
        }
        let port_str = rest.strip_prefix(':')?;
        let port: u16 = port_str.parse().ok()?;
        Some(format!("{ipv6_host}:{port}"))
    } else {
        match auth.split_once(':') {
            None => Some(format!("{auth}:{default_port}")),
            Some((host, port_str)) => {
                if host.is_empty() || host.contains(':') {
                    return None;
                }
                let port: u16 = port_str.parse().ok()?;
                Some(format!("{host}:{port}"))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn 提取_http_请求目标主机与端口() {
        assert_eq!(
            http_request_target(Some(&Scheme::Http), Some("127.0.0.1:9")).as_deref(),
            Some("127.0.0.1:9")
        );
        assert_eq!(
            http_request_target(Some(&Scheme::Http), Some("api.example")).as_deref(),
            Some("api.example:80")
        );
        assert_eq!(
            http_request_target(Some(&Scheme::Https), Some("api.example")).as_deref(),
            Some("api.example:443")
        );
        assert_eq!(
            http_request_target(None, Some("api.example")).as_deref(),
            Some("api.example:443")
        );
        assert_eq!(
            http_request_target(Some(&Scheme::Http), Some("[::1]:9")).as_deref(),
            Some("[::1]:9")
        );
        assert_eq!(
            http_request_target(Some(&Scheme::Http), Some("[::1]")).as_deref(),
            Some("[::1]:80")
        );
        assert!(http_request_target(Some(&Scheme::Http), Some("user@127.0.0.1:9")).is_none());
        assert!(http_request_target(Some(&Scheme::Http), Some("")).is_none());
        assert!(http_request_target(Some(&Scheme::Other("ftp".into())), Some("a:21")).is_none());
    }

    #[test]
    fn 只读与读写重叠目录合并为读写且_plugin_data_固定排在末尾() {
        let dir_ro = std::env::temp_dir().join(format!("zpf-policy-ro-{}", std::process::id()));
        let dir_rw = std::env::temp_dir().join(format!("zpf-policy-rw-{}", std::process::id()));
        let dir_pd = std::env::temp_dir().join(format!("zpf-policy-pd-{}", std::process::id()));
        std::fs::create_dir_all(&dir_ro).unwrap();
        std::fs::create_dir_all(&dir_rw).unwrap();

        let toml = format!(
            "\"fs.read\" = [{ro:?}, {pd:?}, {rw:?}]\n\"fs.write\" = [{rw:?}, {pd:?}]\n",
            ro = dir_ro.display().to_string(),
            rw = dir_rw.display().to_string(),
            pd = dir_pd.display().to_string(),
        );
        let policy = WasiPolicy::from_permissions(toml.as_bytes(), Path::new("probe.wasm"))
            .expect("解析生效权限");

        assert_eq!(policy.preopens.len(), 3, "重叠目录只能预打开一次");
        assert_eq!(policy.preopens[0].guest_path, dir_ro.display().to_string());
        assert!(!policy.preopens[0].writable);
        assert_eq!(policy.preopens[1].guest_path, dir_rw.display().to_string());
        assert!(policy.preopens[1].writable);
        assert_eq!(policy.preopens[2].guest_path, dir_pd.display().to_string());
        assert!(policy.preopens[2].writable);

        let _ = std::fs::remove_dir_all(&dir_ro);
        let _ = std::fs::remove_dir_all(&dir_rw);
        let _ = std::fs::remove_dir_all(&dir_pd);
    }

    #[test]
    fn 仅提供_fs_read_未提供_fs_write_时不会把只读目录误当成_plugin_data() {
        let pid = std::process::id();
        let existing_ro = std::env::temp_dir().join(format!("zpf-only-ro-{pid}"));
        let missing_ro = std::env::temp_dir().join(format!("zpf-only-ro-missing-{pid}"));
        let _ = std::fs::remove_dir_all(&missing_ro);
        std::fs::create_dir_all(&existing_ro).unwrap();

        let fake_component_stem = format!("fallback_only_ro_probe_{pid}");
        let fake_component = PathBuf::from(format!("{fake_component_stem}.wasm"));
        let expected_fallback = std::env::current_dir()
            .unwrap()
            .join(".zpf/plugins")
            .join(&fake_component_stem);

        // 1. 缺失的 fs.read 即使在没有 fs.write 时也必须报错且不创建
        let bad_toml = format!("\"fs.read\" = [{:?}]\n", missing_ro.display().to_string());
        let err = WasiPolicy::from_permissions(bad_toml.as_bytes(), &fake_component)
            .expect_err("缺失的只读目录必须拒绝装入");
        assert_eq!(err.status, status::INVALID_ARGUMENT);
        assert!(err.message.contains(&missing_ro.display().to_string()));
        assert!(!missing_ro.exists());

        // 2. 已存在的 fs.read 保持只读，后备 $PLUGIN_DATA 单独可写且排在最后
        let ok_toml = format!("\"fs.read\" = [{:?}]\n", existing_ro.display().to_string());
        let policy = WasiPolicy::from_permissions(ok_toml.as_bytes(), &fake_component)
            .expect("解析仅含 fs.read 的权限");
        assert_eq!(policy.preopens.len(), 2);
        assert_eq!(
            policy.preopens[0].guest_path,
            existing_ro.display().to_string()
        );
        assert!(
            !policy.preopens[0].writable,
            "fs.read 目录不能被误判为可写的 $PLUGIN_DATA"
        );
        assert_eq!(
            policy.preopens[1].guest_path,
            expected_fallback.display().to_string()
        );
        assert!(policy.preopens[1].writable);

        let _ = std::fs::remove_dir_all(&existing_ro);
        let _ = std::fs::remove_dir_all(&expected_fallback);
        if let Some(plugins_dir) = expected_fallback.parent() {
            let _ = std::fs::remove_dir(plugins_dir);
            if let Some(zpf_dir) = plugins_dir.parent() {
                let _ = std::fs::remove_dir(zpf_dir);
            }
        }
    }
}
