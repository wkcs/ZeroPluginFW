//! 受权限策略约束的 `wasi:sockets/tcp` 与 `wasi:sockets/ip-name-lookup` 宿主绑定实现。

use wasmtime::component::{HasData, Resource};
use wasmtime_wasi::p2::bindings::sockets;
use wasmtime_wasi::p2::bindings::sockets::network::{
    ErrorCode as SocketErrorCode, IpAddressFamily, IpSocketAddress, Network,
};
use wasmtime_wasi::p2::bindings::sockets::tcp::{self, ShutdownType};
use wasmtime_wasi::p2::{DynInputStream, DynOutputStream, DynPollable, SocketError, SocketResult};
use wasmtime_wasi::sockets::{TcpSocket, WasiSocketsCtxView};

/// `net` 为空时使用的 `wasi:sockets/tcp`（及永久关闭的 `ip-name-lookup`）全拒绝桩。
pub(super) struct DeniedTcp;

pub(crate) struct DeniedTcpView<'a> {
    pub(super) inner: WasiSocketsCtxView<'a>,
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
pub(super) struct FilteredTcp;

pub(crate) struct FilteredTcpView<'a> {
    pub(super) inner: WasiSocketsCtxView<'a>,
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
