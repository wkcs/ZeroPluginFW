//! WASI 0.2 生效权限探针组件（实现 `zpf:guest@1`）。
//!
//! 本 crate 独立于根工作区，测试进程以 `--target wasm32-wasip2` 构建它。
//! 提供以下一元方法供 `wasi_policy` 单测与经内核的一致性测试调用：
//! - `read-env`：读取指定环境变量，不存在时返回空字节且状态码为 0；
//! - `read-file`：按绝对路径读取文件，失败返回状态码 3 并附带底层错误；
//! - `write-file`：按 `路径\n内容` 写入文件，失败返回状态码 3 并附带底层错误；
//! - `connect`：向 `主机:端口` 发起非外网 TCP 连接尝试，区分 `denied:` 与 `refused:`；
//! - `http-get`：向指定 URL 发起 HTTP GET，区分 `denied:` 与 `refused:`；
//! - `bind`：尝试绑定 `127.0.0.1:0` 并调用 `start-listen`，验证监听与绑定均被权限桩拒绝；
//! - `spin`：纯计算无限循环（不调用任何宿主函数），用于验证 epoch 与 fuel 打断；
//! - `burn-steps` / `burn-ms`：有限步数或有限时长的纯计算循环，用于验证缺省/零值不限制及跨实例零串扰；
//! - `arm-rebuild-fault`：在预打开数据目录写入重建故障指令，使换实例时的 `init` 或 `start` 返回错误或 trap；
//! - `arm-state-fault`：配置 `export-state` 主动返回业务错误或触发 wasm trap；
//! - `echo` / `stateful-echo`：将 `import-state` 保存的实例状态字节作为前缀拼在载荷前返回；
//! - `reenter`：在 `handle-invoke` 内通过 `host.invoke` 发起自调用或下一跳重入调用，将内层结果摘要编码进应答。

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
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Mutex, OnceLock, PoisonError};

use zpf::guest::types::{Call, Codec, Error, Frame, Metadata, Reply};

/// 每个组件实例拥有独立的线性内存，用于观测池内不同槽位与生命周期回调。
static INSTANCE_CALLS: AtomicUsize = AtomicUsize::new(0);
static STARTED_FLAG: AtomicBool = AtomicBool::new(false);
static INIT_CONFIG: Mutex<Vec<u8>> = Mutex::new(Vec::new());
static LAST_INIT_REG: Mutex<Option<u64>> = Mutex::new(None);
static UNREGISTER_ON_STOP: Mutex<Option<u64>> = Mutex::new(None);
static NEXT_OUTBOUND_ID: AtomicUsize = AtomicUsize::new(1_000);
static SAVED_STATE: Mutex<Vec<u8>> = Mutex::new(Vec::new());
static EXPORT_FAULT_MODE: Mutex<Option<String>> = Mutex::new(None);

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

fn handle_slot_ping(payload: &[u8]) -> Result<Reply, Error> {
    let tag = parse_utf8(payload, "标签")?;
    let seq = INSTANCE_CALLS.fetch_add(1, Ordering::SeqCst) + 1;
    let started = STARTED_FLAG.load(Ordering::SeqCst);
    let cfg = {
        let guard = INIT_CONFIG.lock().unwrap_or_else(PoisonError::into_inner);
        String::from_utf8_lossy(&guard).into_owned()
    };
    Ok(ok_reply(
        format!("seq={seq};started={started};config={cfg};tag={tag}").into_bytes(),
    ))
}

fn handle_park_invoke(payload: &[u8]) -> Result<Reply, Error> {
    let tag = parse_utf8(payload, "标签")?;
    let seq = INSTANCE_CALLS.fetch_add(1, Ordering::SeqCst) + 1;
    let target = zpf::guest::host::lookup_one("test.driver/probe@^1", None)?;
    let call_id = NEXT_OUTBOUND_ID.fetch_add(1, Ordering::Relaxed) as u64;
    let out_payload = format!("{tag}:seq={seq}");
    let outcome = zpf::guest::host::invoke(
        target,
        call_id,
        "park",
        out_payload.as_bytes(),
        Codec::Raw,
        &[],
        None,
    );
    zpf::guest::host::release(target);
    let reply = outcome?;
    let host_msg = String::from_utf8_lossy(&reply.payload);
    Ok(ok_reply(format!("{tag}:seq={seq}:{host_msg}").into_bytes()))
}

/// 发起慢速出站调用后故意吞掉所有错误、不经循环头直返 `Ok("bypassed")`（并附带应答句柄 `77`），
/// 用于验证 `epoch_deadline` 既能唤醒异步宿主导入，又会在出口兜底拒绝超时绕过并回收应答句柄。
fn handle_swallow_host_wait() -> Result<Reply, Error> {
    let target = zpf::guest::host::lookup_one("test.driver/probe@^1", None)?;
    let call_id = NEXT_OUTBOUND_ID.fetch_add(1, Ordering::Relaxed) as u64;
    let _ = zpf::guest::host::invoke(target, call_id, "slow-wait", b"", Codec::Raw, &[], None);
    zpf::guest::host::release(target);
    Ok(Reply {
        payload: b"bypassed".to_vec(),
        codec: Codec::Raw,
        handles: vec![77],
    })
}

/// 发起带 `deadline_ms = Some(15)` 的短超时出站调用，捕获下游错误后继续执行 60ms 纯计算并返回 `Ok("recovered")`，
/// 用于验证下游自身的短超时/取消绝不会把长预算入站调用误缩短成 20~25ms 宽限。
fn handle_short_probe_then_burn(payload: &[u8]) -> Result<Reply, Error> {
    let method = parse_utf8(payload, "下游方法名")?.trim();
    let target = zpf::guest::host::lookup_one("test.driver/probe@^1", None)?;
    let call_id = NEXT_OUTBOUND_ID.fetch_add(1, Ordering::Relaxed) as u64;
    let meta = Metadata {
        caller: String::new(),
        origin: Vec::new(),
        traceparent: None,
        deadline_ms: Some(15),
        headers: Vec::new(),
    };
    let outcome = zpf::guest::host::invoke(
        target,
        call_id,
        method,
        b"probe",
        Codec::Raw,
        &[],
        Some(&meta),
    );
    zpf::guest::host::release(target);
    assert!(outcome.is_err(), "探针期望下游调用返回超时或取消错误");
    let _ = handle_burn_ms(b"60")?;
    Ok(ok_reply(b"recovered".to_vec()))
}

/// 先纯计算 `pre_ms` 进入 `[dl - 5ms, dl)` 临界区间，发起 `meta.deadline_ms = Some(1)` 的短超时出站失败，
/// 随后再计算 `post_ms` 跨过入站 `dl` 并试图返回 `Ok("late")`（携带应答句柄 `88`）。
fn handle_near_dl_probe_then_late_ok(payload: &[u8]) -> Result<Reply, Error> {
    let text = parse_utf8(payload, "pre:post 毫秒")?;
    let Some((pre_str, post_str)) = text.trim().split_once(':') else {
        return Err(guest_error(4, "期望 pre_ms:post_ms 格式"));
    };
    let pre_ms: u64 = pre_str
        .parse()
        .map_err(|e| guest_error(4, format!("pre_ms 无效: {e}")))?;
    if pre_ms > 0 {
        let _ = handle_burn_ms(pre_str.as_bytes())?;
    }
    let target = zpf::guest::host::lookup_one("test.driver/probe@^1", None)?;
    let call_id = NEXT_OUTBOUND_ID.fetch_add(1, Ordering::Relaxed) as u64;
    let meta = Metadata {
        caller: String::new(),
        origin: Vec::new(),
        traceparent: None,
        deadline_ms: Some(1),
        headers: Vec::new(),
    };
    let outcome = zpf::guest::host::invoke(
        target,
        call_id,
        "short-probe",
        b"near-dl",
        Codec::Raw,
        &[],
        Some(&meta),
    );
    zpf::guest::host::release(target);
    assert!(outcome.is_err());
    let _ = handle_burn_ms(post_str.as_bytes())?;
    zpf::guest::host::log(1, "post-burn-completed");
    Ok(Reply {
        payload: b"late".to_vec(),
        codec: Codec::Raw,
        handles: vec![88],
    })
}

fn handle_alloc_bytes(payload: &[u8], unchecked: bool) -> Result<Reply, Error> {
    let text = parse_utf8(payload, "分配字节数")?;
    let n: usize = text
        .trim()
        .parse()
        .map_err(|err| guest_error(4, format!("无效的分配字节数 `{text}`: {err}")))?;
    if unchecked {
        let mut buf = Vec::<u8>::with_capacity(n);
        buf.resize(n, 0xA5);
        let tail = std::hint::black_box(buf.last().copied().unwrap_or(0));
        return Ok(ok_reply(format!("allocated={n};tail={tail}").into_bytes()));
    }
    let mut buf = Vec::<u8>::new();
    buf.try_reserve_exact(n)
        .map_err(|err| guest_error(8, format!("memory.grow 被拒绝，无法分配 {n} 字节: {err}")))?;
    buf.resize(n, 0xA5);
    let tail = std::hint::black_box(buf.last().copied().unwrap_or(0));
    Ok(ok_reply(format!("allocated={n};tail={tail}").into_bytes()))
}

fn handle_register_iface(payload: &[u8]) -> Result<Reply, Error> {
    let iface = parse_utf8(payload, "接口标识")?;
    let id = zpf::guest::host::register(iface.trim(), &[])?;
    Ok(ok_reply(id.to_string().into_bytes()))
}

fn handle_unregister_id(payload: &[u8]) -> Result<Reply, Error> {
    let text = parse_utf8(payload, "注册号")?;
    let id: u64 = text
        .trim()
        .parse()
        .map_err(|err| guest_error(4, format!("无效的注册号 `{text}`: {err}")))?;
    zpf::guest::host::unregister(id)?;
    Ok(ok_reply(b"ok".to_vec()))
}

fn handle_cancel_outbound(payload: &[u8]) -> Result<Reply, Error> {
    let text = parse_utf8(payload, "出站调用号")?;
    let id: u64 = text
        .trim()
        .parse()
        .map_err(|err| guest_error(4, format!("无效的出站调用号 `{text}`: {err}")))?;
    zpf::guest::host::cancel(id);
    Ok(ok_reply(b"ok".to_vec()))
}

fn preopen_data_dir() -> Option<String> {
    static PREOPEN: OnceLock<Option<(wasi::filesystem0_2_0::types::Descriptor, String)>> =
        OnceLock::new();
    PREOPEN
        .get_or_init(|| {
            wasi::filesystem0_2_0::preopens::get_directories()
                .into_iter()
                .last()
        })
        .as_ref()
        .map(|(_, path)| path.clone())
}

fn trap_now() -> ! {
    #[cfg(target_arch = "wasm32")]
    {
        core::arch::wasm32::unreachable()
    }
    #[cfg(not(target_arch = "wasm32"))]
    {
        panic!("unreachable trap")
    }
}

/// 纯计算无限循环（不调用任何宿主函数），用 `black_box` 阻止优化消除。
fn spin_forever() -> ! {
    let mut acc = 0u64;
    loop {
        acc = std::hint::black_box(acc.wrapping_add(1));
    }
}

fn handle_burn_steps(payload: &[u8]) -> Result<Reply, Error> {
    let text = parse_utf8(payload, "循环步数")?;
    let steps: u64 = text
        .trim()
        .parse()
        .map_err(|err| guest_error(4, format!("无效的循环步数 `{text}`: {err}")))?;
    let mut acc = 0u64;
    for i in 0..steps {
        acc = std::hint::black_box(acc.wrapping_add(i ^ 0x9E37_79B9_7F4A_7C15));
    }
    let seq = INSTANCE_CALLS.fetch_add(1, Ordering::SeqCst) + 1;
    Ok(ok_reply(format!("seq={seq};acc={acc}").into_bytes()))
}

fn handle_burn_ms(payload: &[u8]) -> Result<Reply, Error> {
    let text = parse_utf8(payload, "持续毫秒")?;
    let ms: u64 = text
        .trim()
        .parse()
        .map_err(|err| guest_error(4, format!("无效的持续毫秒 `{text}`: {err}")))?;
    let target_ns = ms.saturating_mul(1_000_000);
    let start = wasi::clocks0_2_0::monotonic_clock::now();
    let mut acc = 0u64;
    loop {
        for _ in 0..4096 {
            acc = std::hint::black_box(acc.wrapping_add(1));
        }
        if wasi::clocks0_2_0::monotonic_clock::now().saturating_sub(start) >= target_ns {
            break;
        }
    }
    let seq = INSTANCE_CALLS.fetch_add(1, Ordering::SeqCst) + 1;
    Ok(ok_reply(format!("seq={seq};acc={acc}").into_bytes()))
}

fn handle_arm_rebuild_fault(payload: &[u8]) -> Result<Reply, Error> {
    let mode = parse_utf8(payload, "故障模式")?.trim();
    if !matches!(
        mode,
        "fail-init" | "trap-init" | "park-init" | "fail-start" | "trap-start" | "clear"
    ) {
        return Err(guest_error(4, format!("不支持的重建故障模式 `{mode}`")));
    }
    let Some(dir) = preopen_data_dir() else {
        return Err(guest_error(10, "缺少预打开数据目录"));
    };
    let path = format!("{dir}/.rebuild_fault");
    if mode == "clear" {
        let _ = std::fs::remove_file(&path);
    } else {
        std::fs::write(&path, mode.as_bytes())
            .map_err(|err| guest_error(3, format!("写入 {path} 失败: {err}")))?;
    }
    Ok(ok_reply(b"armed".to_vec()))
}

fn read_armed_rebuild_fault() -> Option<String> {
    let dir = preopen_data_dir()?;
    let bytes = std::fs::read(format!("{dir}/.rebuild_fault")).ok()?;
    Some(String::from_utf8_lossy(&bytes).trim().to_string())
}

fn handle_arm_state_fault(payload: &[u8]) -> Result<Reply, Error> {
    let mode = parse_utf8(payload, "状态故障模式")?.trim();
    let mut guard = EXPORT_FAULT_MODE
        .lock()
        .unwrap_or_else(PoisonError::into_inner);
    match mode {
        "clear" => *guard = None,
        "fail-export" | "trap-export" => *guard = Some(mode.to_string()),
        _ => return Err(guest_error(4, format!("不支持的状态故障模式 `{mode}`"))),
    }
    Ok(ok_reply(b"armed".to_vec()))
}

/// 发起一次自调用或经由指定接口的下一跳调用，将内层调用结果摘要写进应答载荷并正常返回 `Ok`。
///
/// 载荷格式：
/// - 空载荷：默认 `lookup-one("test.echo/echo@^1")` 并调用 `"echo"`（载荷 `b"inner"`）；
/// - `"<iface>|<method>|<next_payload>"`（按前两个 `|` 切分）：`<iface>` 为空时使用 `"test.echo/echo@^1"`，
///   `<next_payload>` 原样转发给下一跳（可继续包含 `|` 以表达多层嵌套重入）。
fn handle_reenter(call: &Call) -> Result<Reply, Error> {
    let seq = INSTANCE_CALLS.fetch_add(1, Ordering::SeqCst) + 1;
    let (iface, next_method, next_payload) = if call.payload.is_empty() {
        ("test.echo/echo@^1", "echo", &b"inner"[..])
    } else {
        let text = parse_utf8(&call.payload, "reenter 指令")?;
        let mut parts = text.splitn(3, '|');
        let raw_iface = parts.next().unwrap_or("");
        let iface = if raw_iface.is_empty() {
            "test.echo/echo@^1"
        } else {
            raw_iface
        };
        let method = parts
            .next()
            .filter(|m| !m.is_empty())
            .ok_or_else(|| guest_error(4, "reenter 指令缺少目标方法名"))?;
        let rest = parts.next().unwrap_or("").as_bytes();
        (iface, method, rest)
    };

    let target = zpf::guest::host::lookup_one(iface, None)?;
    let call_id = NEXT_OUTBOUND_ID.fetch_add(1, Ordering::Relaxed) as u64;
    let outcome = zpf::guest::host::invoke(
        target,
        call_id,
        next_method,
        next_payload,
        Codec::Raw,
        &call.handles,
        None,
    );
    zpf::guest::host::release(target);

    let summary = match outcome {
        Ok(reply) => format!(
            "seq={seq};inner=ok:{}",
            String::from_utf8_lossy(&reply.payload)
        ),
        Err(err) => format!(
            "seq={seq};inner=err:code={};retryable={};msg={}",
            err.code, err.retryable, err.message
        ),
    };
    Ok(ok_reply(summary.into_bytes()))
}

fn handle_reenter_stream(payload: &[u8]) -> Result<Reply, Error> {
    let seq = INSTANCE_CALLS.fetch_add(1, Ordering::SeqCst) + 1;
    let iface = if payload.is_empty() {
        "test.echo/echo@^1"
    } else {
        parse_utf8(payload, "reenter-stream 接口")?.trim()
    };
    let target = zpf::guest::host::lookup_one(iface, None)?;
    let call_id = NEXT_OUTBOUND_ID.fetch_add(1, Ordering::Relaxed) as u64;
    let outcome = zpf::guest::host::stream_open(
        target,
        call_id,
        "stream-noop",
        b"inner-stream",
        Codec::Raw,
        None,
    );
    zpf::guest::host::release(target);

    let summary = match outcome {
        Ok(sid) => {
            zpf::guest::host::stream_cancel(sid);
            format!("seq={seq};stream=ok:sid={sid}")
        }
        Err(err) => format!(
            "seq={seq};stream=err:code={};retryable={};msg={}",
            err.code, err.retryable, err.message
        ),
    };
    Ok(ok_reply(summary.into_bytes()))
}

impl exports::zpf::guest::plugin::Guest for WasiProbe {
    fn init(config: Vec<u8>) -> Result<(), Error> {
        if config == b"fail-init" {
            return Err(guest_error(4, "探针按配置拒绝 init"));
        }
        match read_armed_rebuild_fault().as_deref() {
            Some("fail-init") => return Err(guest_error(4, "探针模拟换实例时 init 失败")),
            Some("trap-init") => trap_now(),
            Some("park-init") => {
                let target = zpf::guest::host::lookup_one("test.driver/probe@^1", None)?;
                let call_id = NEXT_OUTBOUND_ID.fetch_add(1, Ordering::Relaxed) as u64;
                let outcome = zpf::guest::host::invoke(
                    target,
                    call_id,
                    "park",
                    b"rebuild-init:seq=0",
                    Codec::Raw,
                    &[],
                    None,
                );
                zpf::guest::host::release(target);
                let _ = outcome?;
            }
            _ => {}
        }
        let unregister_in_init = config == b"register-and-unregister-in-init";
        let unregister_on_stop = config == b"unregister-on-stop";
        *INIT_CONFIG.lock().unwrap_or_else(PoisonError::into_inner) = config;
        match zpf::guest::host::register("test.echo/echo@1.0.0", &[]) {
            Ok(reg_id) => {
                *LAST_INIT_REG.lock().unwrap_or_else(PoisonError::into_inner) = Some(reg_id);
                if unregister_in_init {
                    zpf::guest::host::unregister(reg_id)?;
                } else if unregister_on_stop {
                    *UNREGISTER_ON_STOP
                        .lock()
                        .unwrap_or_else(PoisonError::into_inner) = Some(reg_id);
                }
                Ok(())
            }
            // 无宿主单测场景允许忽略 register 错误
            Err(err) if err.code == 10 || err.message == "register 桩" => Ok(()),
            Err(err) => Err(err),
        }
    }

    fn start() -> Result<(), Error> {
        let cfg_bytes = INIT_CONFIG
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        if cfg_bytes.as_slice() == b"fail-start" {
            return Err(guest_error(4, "探针按配置拒绝 start"));
        }
        match read_armed_rebuild_fault().as_deref() {
            Some("fail-start") => return Err(guest_error(4, "探针模拟换实例时 start 失败")),
            Some("trap-start") => trap_now(),
            _ => {}
        }
        STARTED_FLAG.store(true, Ordering::SeqCst);
        zpf::guest::host::log(1, "probe-slot-start");
        Ok(())
    }

    fn stop() -> Result<(), Error> {
        STARTED_FLAG.store(false, Ordering::SeqCst);
        if let Some(reg_id) = UNREGISTER_ON_STOP
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take()
        {
            zpf::guest::host::unregister(reg_id)?;
        }
        zpf::guest::host::log(1, "probe-slot-stop");
        Ok(())
    }

    fn handle_invoke(call: Call) -> Result<Reply, Error> {
        match call.method.as_str() {
            "noop" => Ok(ok_reply(Vec::new())),
            "echo" | "stateful-echo" => {
                let mut payload = SAVED_STATE
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .clone();
                payload.extend_from_slice(&call.payload);
                Ok(Reply {
                    payload,
                    codec: call.codec,
                    handles: Vec::new(),
                })
            }
            "set-state" => {
                *SAVED_STATE.lock().unwrap_or_else(PoisonError::into_inner) = call.payload;
                Ok(ok_reply(b"ok".to_vec()))
            }
            "trap" => trap_now(),
            "mixed-bad-handles" => Ok(Reply {
                payload: Vec::new(),
                codec: call.codec,
                handles: vec![41, 42 | (1u64 << 63), 43],
            }),
            "transfer-first-own-then-trap" => {
                // 约定：call.handles[0] 作为 own 通过 host.invoke 转出（payload 指定下游方法名，如 forward-own 或 forward-own-err）；
                // call.handles[1] 留在旧 Store 不操作；若存在 call.handles[2]（未置借用位）则主动调用 host.release 一次；随后触发 trap。
                let downstream_method = std::str::from_utf8(&call.payload).unwrap_or("forward-own");
                let target = zpf::guest::host::lookup_one("test.driver/probe@^1", None)?;
                let call_id = NEXT_OUTBOUND_ID.fetch_add(1, Ordering::Relaxed) as u64;
                if let Some(&first_own) = call.handles.first() {
                    let _ = zpf::guest::host::invoke(
                        target,
                        call_id,
                        downstream_method,
                        b"",
                        Codec::Raw,
                        &[first_own],
                        None,
                    );
                }
                zpf::guest::host::release(target);
                if let Some(&explicit_rel) = call.handles.get(2) {
                    if explicit_rel & (1u64 << 63) == 0 {
                        zpf::guest::host::release(explicit_rel);
                    }
                }
                if downstream_method == "forward-own-then-spin" {
                    spin_forever()
                }
                trap_now()
            }
            "read-env" => handle_read_env(&call.payload),
            "read-file" => handle_read_file(&call.payload),
            "write-file" => handle_write_file(&call.payload),
            "connect" => handle_connect(&call.payload),
            "http-get" => handle_http_get(&call.payload),
            "bind" => handle_bind(),
            "slot-ping" => handle_slot_ping(&call.payload),
            "park-invoke" => handle_park_invoke(&call.payload),
            "alloc-bytes" => handle_alloc_bytes(&call.payload, false),
            "alloc-unchecked" => handle_alloc_bytes(&call.payload, true),
            "register-iface" => handle_register_iface(&call.payload),
            "unregister-id" => handle_unregister_id(&call.payload),
            "init-reg-id" => {
                let id = LAST_INIT_REG
                    .lock()
                    .unwrap_or_else(PoisonError::into_inner)
                    .unwrap_or(0);
                Ok(ok_reply(id.to_string().into_bytes()))
            }
            "cancel-outbound" => handle_cancel_outbound(&call.payload),
            "spin" => spin_forever(),
            "burn-steps" => handle_burn_steps(&call.payload),
            "burn-ms" => handle_burn_ms(&call.payload),
            "arm-rebuild-fault" => handle_arm_rebuild_fault(&call.payload),
            "arm-state-fault" => handle_arm_state_fault(&call.payload),
            "reenter" => handle_reenter(&call),
            "reenter-stream" => handle_reenter_stream(&call.payload),
            "swallow-host-wait" => handle_swallow_host_wait(),
            "short-probe-then-burn" => handle_short_probe_then_burn(&call.payload),
            "near-dl-probe-then-late-ok" => handle_near_dl_probe_then_late_ok(&call.payload),
            other => Err(guest_error(4, format!("未知探针方法: {other}"))),
        }
    }

    fn handle_stream(call: Call, sid: u64) -> Result<(), Error> {
        match call.method.as_str() {
            "stream-trap-open" => trap_now(),
            "stream-trap-after-accept" => {
                zpf::guest::host::stream_write(sid, &Frame::Data(b"accepted".to_vec()))?;
                if call.payload == b"wait-read" {
                    let _ = zpf::guest::host::stream_read(sid);
                }
                trap_now()
            }
            "stream-noop" => Ok(()),
            "stream-spin-open" => spin_forever(),
            "stream-spin-after-accept" => {
                zpf::guest::host::stream_write(sid, &Frame::Data(b"ready".to_vec()))?;
                spin_forever()
            }
            "stream-swallow-wait" => {
                let _ = zpf::guest::host::stream_read(sid);
                Ok(())
            }
            "stream-echo" => {
                let seq = INSTANCE_CALLS.fetch_add(1, Ordering::SeqCst) + 1;
                let started = STARTED_FLAG.load(Ordering::SeqCst);
                loop {
                    match zpf::guest::host::stream_read(sid)? {
                        Frame::Data(mut data) => {
                            let prefix = format!("seq={seq};started={started}:");
                            let mut out = prefix.into_bytes();
                            out.append(&mut data);
                            zpf::guest::host::stream_write(sid, &Frame::Data(out))?;
                        }
                        Frame::End => return Ok(()),
                        Frame::Failed(err) => return Err(err),
                    }
                }
            }
            other => Err(guest_error(4, format!("探针不支持流方法: {other}"))),
        }
    }

    fn export_state() -> Result<Vec<u8>, Error> {
        zpf::guest::host::log(1, "probe-export-state-called");
        let mode = EXPORT_FAULT_MODE
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        match mode.as_deref() {
            Some("fail-export") => return Err(guest_error(2, "探针拒绝导出状态")),
            Some("trap-export") => trap_now(),
            _ => {}
        }
        Ok(SAVED_STATE
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone())
    }

    fn import_state(state: Vec<u8>) -> Result<(), Error> {
        zpf::guest::host::log(1, "probe-import-state-called");
        if state == b"__fail_import__" {
            return Err(guest_error(4, "探针拒绝导入该状态"));
        }
        if state == b"__trap_import__" {
            trap_now();
        }
        *SAVED_STATE.lock().unwrap_or_else(PoisonError::into_inner) = state;
        Ok(())
    }
}

export!(WasiProbe);
