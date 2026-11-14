//! WASI 0.2 生效权限探针组件（实现 `zpf:guest@1`）。
//!
//! 本 crate 独立于根工作区，测试进程以 `--target wasm32-wasip2` 构建它。
//! 提供以下一元方法供 `wasi_policy` 单测与经内核的一致性测试调用：
//! - `read-env`：读取指定环境变量，不存在时返回空字节且状态码为 0；
//! - `read-file`：按绝对路径读取文件，失败返回状态码 3 并附带底层错误；
//! - `write-file`：按 `路径\n内容` 写入文件，失败返回状态码 3 并附带底层错误；
//! - `connect`：向 `主机:端口` 发起非外网 TCP 连接尝试，区分 `denied:` 与 `refused:`；
//! - `http-get`：向指定 URL 发起 HTTP GET，区分 `denied:` 与 `refused:`；
//! - `bind`：尝试绑定 `127.0.0.1:0` 并调用 `start-listen`，验证监听与绑定均被权限桩拒绝。

wit_bindgen::generate!({
    path: "../../../zpf-loader-wasm/wit",
    world: "zpf-plugin",
    generate_all,
});

mod socket_imports {
    wit_bindgen::generate!({
        inline: "
            package zpf:wasi-probe-imports;

            world socket-probe {
                import wasi:sockets/instance-network@0.2.0;
                import wasi:sockets/tcp-create-socket@0.2.0;
                import wasi:sockets/ip-name-lookup@0.2.0;
                import wasi:sockets/tcp@0.2.0;
                import wasi:io/poll@0.2.0;
            }
        ",
        path: "../../../zpf-loader-wasm/wit",
        generate_all,
    });
}

use std::net::SocketAddr;

use zpf::guest::types::{Call, Codec, Error, Reply};

struct WasiProbe;

fn default_retryable(code: u32) -> bool {
    matches!(code, 2 | 9)
}

fn guest_error(code: u32, message: impl Into<String>) -> Error {
    Error {
        code,
        message: message.into(),
        details: None,
        retryable: default_retryable(code),
    }
}

fn ok_reply(payload: Vec<u8>) -> Reply {
    Reply {
        payload,
        codec: Codec::Raw,
        handles: Vec::new(),
    }
}

fn parse_utf8<'a>(bytes: &'a [u8], what: &str) -> Result<&'a str, Error> {
    std::str::from_utf8(bytes)
        .map_err(|err| guest_error(4, format!("{what} 不是合法 UTF-8: {err}")))
}

fn handle_read_env(payload: &[u8]) -> Result<Reply, Error> {
    let key = parse_utf8(payload, "环境变量名")?;
    let val = wasi::cli0_2_0::environment::get_environment()
        .into_iter()
        .find_map(|(k, v)| (k == key).then_some(v))
        .unwrap_or_default();
    Ok(ok_reply(val.into_bytes()))
}

fn handle_read_file(payload: &[u8]) -> Result<Reply, Error> {
    let path = parse_utf8(payload, "文件路径")?;
    let bytes = std::fs::read(path)
        .map_err(|err| guest_error(3, format!("读取文件 {path} 失败: {err}")))?;
    Ok(ok_reply(bytes))
}

fn handle_write_file(payload: &[u8]) -> Result<Reply, Error> {
    let Some(pos) = payload.iter().position(|&b| b == b'\n') else {
        return Err(guest_error(4, "write-file 载荷缺少换行分隔符"));
    };
    let path = parse_utf8(&payload[..pos], "文件路径")?;
    let content = &payload[pos + 1..];
    std::fs::write(path, content)
        .map_err(|err| guest_error(3, format!("写入文件 {path} 失败: {err}")))?;
    Ok(ok_reply(Vec::new()))
}

fn to_wasi_socket_addr(
    addr: SocketAddr,
) -> (
    socket_imports::wasi::sockets0_2_0::network::IpAddressFamily,
    socket_imports::wasi::sockets0_2_0::network::IpSocketAddress,
) {
    use socket_imports::wasi::sockets0_2_0::network::{
        IpAddressFamily, IpSocketAddress, Ipv4SocketAddress, Ipv6SocketAddress,
    };
    match addr {
        SocketAddr::V4(v4) => {
            let [a, b, c, d] = v4.ip().octets();
            (
                IpAddressFamily::Ipv4,
                IpSocketAddress::Ipv4(Ipv4SocketAddress {
                    port: v4.port(),
                    address: (a, b, c, d),
                }),
            )
        }
        SocketAddr::V6(v6) => {
            let [s0, s1, s2, s3, s4, s5, s6, s7] = v6.ip().segments();
            (
                IpAddressFamily::Ipv6,
                IpSocketAddress::Ipv6(Ipv6SocketAddress {
                    port: v6.port(),
                    flow_info: v6.flowinfo(),
                    address: (s0, s1, s2, s3, s4, s5, s6, s7),
                    scope_id: v6.scope_id(),
                }),
            )
        }
    }
}

fn classify_socket_error(err: socket_imports::wasi::sockets0_2_0::network::ErrorCode) -> Error {
    use socket_imports::wasi::sockets0_2_0::network::ErrorCode;
    match err {
        ErrorCode::AccessDenied => guest_error(3, "denied:access-denied"),
        ErrorCode::ConnectionRefused => guest_error(2, "refused:connection-refused"),
        other => guest_error(2, format!("socket-error:{other:?}")),
    }
}

fn handle_connect(payload: &[u8]) -> Result<Reply, Error> {
    use socket_imports::wasi::io0_2_0::poll::poll;
    use socket_imports::wasi::sockets0_2_0::{
        instance_network::instance_network, ip_name_lookup::resolve_addresses, network::ErrorCode,
        tcp_create_socket::create_tcp_socket,
    };

    let target = parse_utf8(payload, "连接目标")?;
    let network = instance_network();
    let addr: SocketAddr = match target.parse() {
        Ok(addr) => addr,
        Err(_) => {
            // 非 IP 字面量（如域名:端口）：检查 DNS 解析是否同样被拒绝
            let host = target.rsplit_once(':').map(|(h, _)| h).unwrap_or(target);
            return match resolve_addresses(&network, host) {
                Err(err) => Err(classify_socket_error(err)),
                Ok(_) => Err(guest_error(10, "未授权 DNS 解析意外放行")),
            };
        }
    };

    let (family, remote) = to_wasi_socket_addr(addr);
    let socket = create_tcp_socket(family).map_err(classify_socket_error)?;
    socket
        .start_connect(&network, remote)
        .map_err(classify_socket_error)?;
    loop {
        match socket.finish_connect() {
            Ok((_rx, _tx)) => return Ok(ok_reply(b"connected".to_vec())),
            Err(ErrorCode::WouldBlock) => {
                let pollable = socket.subscribe();
                poll(&[&pollable]);
            }
            Err(err) => return Err(classify_socket_error(err)),
        }
    }
}

fn handle_bind() -> Result<Reply, Error> {
    use socket_imports::wasi::sockets0_2_0::{
        instance_network::instance_network,
        network::{ErrorCode, IpAddressFamily},
        tcp_create_socket::create_tcp_socket,
    };

    let network = instance_network();
    let sock_for_bind = match create_tcp_socket(IpAddressFamily::Ipv4) {
        Ok(sock) => sock,
        Err(ErrorCode::AccessDenied) => return Err(guest_error(3, "denied:create-access-denied")),
        Err(other) => return Err(classify_socket_error(other)),
    };
    let (_, bind_addr) = to_wasi_socket_addr("127.0.0.1:0".parse().expect("合法回环地址"));
    let bind_res = sock_for_bind.start_bind(&network, bind_addr);

    let sock_for_listen =
        create_tcp_socket(IpAddressFamily::Ipv4).map_err(classify_socket_error)?;
    let listen_res = sock_for_listen.start_listen();

    if matches!(bind_res, Err(ErrorCode::AccessDenied))
        && matches!(listen_res, Err(ErrorCode::AccessDenied))
    {
        Err(guest_error(3, "denied:bind-and-listen-access-denied"))
    } else {
        Ok(ok_reply(
            format!("unexpected:bind={bind_res:?},listen={listen_res:?}").into_bytes(),
        ))
    }
}

fn parse_http_url(url: &str) -> Result<(wasi::http0_2_0::types::Scheme, &str, &str), Error> {
    use wasi::http0_2_0::types::Scheme;
    let (scheme, rest) = if let Some(rest) = url.strip_prefix("http://") {
        (Scheme::Http, rest)
    } else if let Some(rest) = url.strip_prefix("https://") {
        (Scheme::Https, rest)
    } else {
        return Err(guest_error(4, format!("不支持的 URL scheme: {url}")));
    };
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty() {
        return Err(guest_error(4, format!("URL 缺少主机名: {url}")));
    }
    Ok((scheme, authority, path))
}

fn classify_http_error(err: wasi::http0_2_0::types::ErrorCode) -> Error {
    use wasi::http0_2_0::types::ErrorCode;
    match err {
        ErrorCode::HttpRequestDenied | ErrorCode::DestinationIpProhibited => {
            guest_error(3, format!("denied:{err:?}"))
        }
        ErrorCode::ConnectionRefused => guest_error(2, "refused:connection-refused"),
        other => guest_error(2, format!("http-error:{other:?}")),
    }
}

fn handle_http_get(payload: &[u8]) -> Result<Reply, Error> {
    use wasi::http0_2_0::{
        outgoing_handler,
        types::{Fields, Method, OutgoingRequest, RequestOptions},
    };

    let url = parse_utf8(payload, "URL")?;
    let (scheme, authority, path) = parse_http_url(url)?;
    let headers = Fields::new();
    let req = OutgoingRequest::new(headers);
    req.set_method(&Method::Get)
        .map_err(|()| guest_error(4, "设置 HTTP method 失败"))?;
    req.set_scheme(Some(&scheme))
        .map_err(|()| guest_error(4, "设置 HTTP scheme 失败"))?;
    req.set_authority(Some(authority))
        .map_err(|()| guest_error(4, "设置 HTTP authority 失败"))?;
    req.set_path_with_query(Some(path))
        .map_err(|()| guest_error(4, "设置 HTTP path 失败"))?;

    let opts = RequestOptions::new();
    opts.set_connect_timeout(Some(5_000_000_000))
        .map_err(|()| guest_error(4, "设置 HTTP connect_timeout 失败"))?;

    let fut = outgoing_handler::handle(req, Some(opts)).map_err(classify_http_error)?;
    loop {
        match fut.get() {
            Some(Ok(Ok(resp))) => {
                return Ok(ok_reply(format!("status={}", resp.status()).into_bytes()));
            }
            Some(Ok(Err(err))) => return Err(classify_http_error(err)),
            Some(Err(())) => return Err(guest_error(10, "重复读取 HTTP 响应")),
            None => {
                let pollable = fut.subscribe();
                wasi::io0_2_0::poll::poll(&[&pollable]);
            }
        }
    }
}

impl exports::zpf::guest::plugin::Guest for WasiProbe {
    fn init(_config: Vec<u8>) -> Result<(), Error> {
        match zpf::guest::host::register("test.echo/echo@1.0.0", &[]) {
            Ok(_) => Ok(()),
            // 无宿主单测场景允许忽略 register 错误
            Err(err) if err.code == 10 || err.message == "register 桩" => Ok(()),
            Err(err) => Err(err),
        }
    }

    fn start() -> Result<(), Error> {
        Ok(())
    }

    fn stop() -> Result<(), Error> {
        Ok(())
    }

    fn handle_invoke(call: Call) -> Result<Reply, Error> {
        match call.method.as_str() {
            "read-env" => handle_read_env(&call.payload),
            "read-file" => handle_read_file(&call.payload),
            "write-file" => handle_write_file(&call.payload),
            "connect" => handle_connect(&call.payload),
            "http-get" => handle_http_get(&call.payload),
            "bind" => handle_bind(),
            other => Err(guest_error(4, format!("未知探针方法: {other}"))),
        }
    }

    fn handle_stream(_call: Call, _sid: u64) -> Result<(), Error> {
        Err(guest_error(4, "探针不支持流方法"))
    }

    fn export_state() -> Result<Vec<u8>, Error> {
        Ok(Vec::new())
    }

    fn import_state(_state: Vec<u8>) -> Result<(), Error> {
        Ok(())
    }
}

export!(WasiProbe);
