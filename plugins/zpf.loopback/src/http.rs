//! 一次性回环 HTTP/1.1 回调监听器实现（ADR-021）。
//!
//! 安全不变量：
//! - 只绑定 `127.0.0.1:0` 或 `[::1]:0` 随机临时端口，绝不暴露非回环地址；
//! - 接受首个 TCP 连接后立即 `drop(listener)` 释放端口，杜绝二次请求；
//! - 校验 `peer_addr.ip().is_loopback()` 与精确 `Host: <ip>:<port>` 头防 DNS Rebinding；
//! - 限制请求头 16 KiB、查询参数条数 64 条与单连接读超时 5 秒，防 Slowloris 与内存耗尽；
//! - 全生命周期审计事件携带 `mode=<mode>`，且脱敏净化 `query_keys`、严禁回显未校验路径/查询值；
//! - 4xx 错误响应统一使用 `text/plain; charset=utf-8` 与固定文案，避免反射 XSS；
//! - 超时、`cancel()`（句柄 `$release`）或插件停止时立即释放端口并归还并发配额。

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
/// 单次回调允许解析的查询参数条数上限。
pub const MAX_QUERY_PAIRS: usize = 64;
/// 审计字段 `query_keys` 中单个键名保留的最大字符数。
const MAX_AUDIT_QUERY_KEY_LEN: usize = 64;
/// 审计字段 `query_keys` 输出的最大键数上限。
const MAX_AUDIT_QUERY_KEYS: usize = MAX_QUERY_PAIRS;
/// 单次 HTTP 请求头最大读取字节数（16 KiB）。
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
/// 已建立 TCP 连接后读取 HTTP 请求头的上限时长。
const SINGLE_CONN_READ_TIMEOUT: Duration = Duration::from_secs(5);

const DEFAULT_SUCCESS_HTML: &str = "<!doctype html><html><head><meta charset=\"utf-8\"><title>授权完成</title></head><body><h1>授权完成</h1><p>回环回调已接收，可以关闭此页面并返回应用。</p></body></html>";

/// 校验并返回允许绑定的回环 IP：仅精确匹配 `"127.0.0.1"`（默认）或 `"::1"`。
pub fn validate_bind_host(bind_host: Option<&str>) -> std::result::Result<IpAddr, String> {
    let raw = match bind_host {
        None => return Ok(IpAddr::V4(Ipv4Addr::LOCALHOST)),
        Some(s) => s,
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
    if path
        .bytes()
        .any(|b| !b.is_ascii() || b <= 0x20 || b == 0x7f || b == b'\\')
    {
        return Err("回调路径不得包含非 ASCII、空白、控制字符或反斜杠".to_string());
    }
    if path.split('/').any(|seg| seg == "..") {
        return Err("回调路径不得包含 `..` 路径穿越段".to_string());
    }
    Ok(path)
}

/// 校验超时毫秒数。
pub fn validate_timeout_ms(
    timeout_ms: u64,
    max_timeout_ms: u64,
) -> std::result::Result<u64, String> {
    let cap = max_timeout_ms.clamp(1, MAX_TIMEOUT_MS);
    if timeout_ms == 0 {
        return Err("timeout-ms 必须大于 0".to_string());
    }
    if timeout_ms > cap {
        return Err(format!("timeout-ms ({timeout_ms}) 超出允许上限 {cap} ms"));
    }
    Ok(timeout_ms)
}

/// 解析 URL 查询字符串为 `(key, value)` 列表（保序，支持 `+` 与 `%XX` UTF-8 解码，限制最大条数）。
pub fn parse_query_pairs(raw_query: &str) -> std::result::Result<Vec<(String, String)>, String> {
    if raw_query.is_empty() {
        return Ok(Vec::new());
    }
    let mut pairs = Vec::new();
    for segment in raw_query.split('&') {
        if segment.is_empty() {
            continue;
        }
        if pairs.len() >= MAX_QUERY_PAIRS {
            return Err(format!("查询参数数量超出上限 {MAX_QUERY_PAIRS} 条"));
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

/// 净化写入审计日志的安全字符（仅保留 `[A-Za-z0-9._-]`，其余替换为 `_`），防审计注入。
fn sanitize_audit_chars(s: &str, max_len: usize) -> String {
    s.chars()
        .take(max_len)
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

/// 净化写入审计日志的标识符令牌。
fn sanitize_audit_token(s: &str) -> String {
    sanitize_audit_chars(s, usize::MAX)
}

/// 净化并截断单个查询参数键名，防止空格、`=`、`,`、CRLF 等审计注入。
fn sanitize_audit_query_key(key: &str) -> String {
    sanitize_audit_chars(key, MAX_AUDIT_QUERY_KEY_LEN)
}

/// 将已解析查询参数的键名列表序列化为脱敏审计字符串（严禁包含任何参数值）。
fn format_audit_query_keys(pairs: &[(String, String)]) -> String {
    pairs
        .iter()
        .take(MAX_AUDIT_QUERY_KEYS)
        .map(|(k, _)| sanitize_audit_query_key(k))
        .collect::<Vec<_>>()
        .join(",")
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
                    CaptureOutcome::Timeout => {
                        Err("timeout: 等待回环回调超时，监听已关闭".to_string())
                    }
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

impl Drop for CaptureSession {
    fn drop(&mut self) {
        self.cancel.cancel();
    }
}

/// 打开一个一次性回环监听会话（在启动后台接收任务前同步发出 `action=opened` 审计与安全警示）。
#[allow(clippy::too_many_arguments)]
pub async fn open_capture(
    caller_plugin: String,
    mode_label: &str,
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
    validate_path(&path)?;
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

    let safe_caller = sanitize_audit_token(&caller_plugin);
    let safe_mode = sanitize_audit_token(mode_label);

    // 同步发出 opened 审计与警示，确保严格先于后台任务可能产生的任何终态审计事件
    tracing::warn!(
        caller = %safe_caller,
        mode = %safe_mode,
        bind = %local_addr.ip(),
        port = local_addr.port(),
        path = %path,
        timeout_ms,
        "安全警示：已打开一次性回环回调监听器（收到一次请求或超时后将立即关闭，ADR-021）"
    );
    audit_cb(format!(
        "action=opened caller={safe_caller} mode={safe_mode} bind={} port={} path={path} timeout_ms={timeout_ms}",
        local_addr.ip(),
        local_addr.port()
    ));

    let cancel = CancellationToken::new();
    let (tx, rx) = watch::channel(None);
    let task_cancel = cancel.clone();
    let deadline = Instant::now() + Duration::from_millis(timeout_ms);

    tokio::spawn(async move {
        // 将槽位守卫收紧到 select 内层块，确保 listener、stream 与 slot_guard 均在 tx.send 之前确定性析构释放
        let outcome = {
            let _guard = slot_guard;
            tokio::select! {
                biased;
                _ = task_cancel.cancelled() => {
                    drop(listener);
                    audit_cb(format!(
                        "action=closed caller={safe_caller} mode={safe_mode} bind={} port={} path={path} reason=released_or_stopped",
                        local_addr.ip(),
                        local_addr.port()
                    ));
                    CaptureOutcome::Closed("回环捕获会话已被释放或停止".to_string())
                }
                _ = tokio::time::sleep_until(deadline) => {
                    drop(listener);
                    audit_cb(format!(
                        "action=timeout caller={safe_caller} mode={safe_mode} bind={} port={} path={path} timeout_ms={timeout_ms}",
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
                                &safe_caller,
                                &safe_mode,
                                &path,
                                &html,
                                deadline,
                                &task_cancel,
                                &audit_cb,
                            )
                            .await
                        }
                        Err(e) => {
                            let reason = format!("接受回环连接失败: {e}");
                            audit_cb(format!(
                                "action=rejected caller={safe_caller} mode={safe_mode} bind={} port={} path={path} reason=accept_error",
                                local_addr.ip(),
                                local_addr.port()
                            ));
                            CaptureOutcome::Rejected(reason)
                        }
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
    safe_caller: &str,
    safe_mode: &str,
    expected_path: &str,
    success_html: &str,
    deadline: Instant,
    cancel: &CancellationToken,
    audit_cb: &AuditCallback,
) -> CaptureOutcome {
    if !peer_addr.ip().is_loopback() {
        let _ = write_http_error_response(
            &mut stream,
            "403 Forbidden",
            "Non-loopback peer rejected",
            cancel,
            remaining_write_budget(deadline),
        )
        .await;
        audit_cb(format!(
            "action=rejected caller={safe_caller} mode={safe_mode} bind={} port={} path={expected_path} reason=non_loopback_peer",
            local_addr.ip(),
            local_addr.port()
        ));
        return CaptureOutcome::Rejected(format!("拒绝来自非回环地址 {} 的连接", peer_addr.ip()));
    }

    let remaining = deadline.saturating_duration_since(Instant::now());
    let read_budget = remaining.min(SINGLE_CONN_READ_TIMEOUT);
    let raw = tokio::select! {
        biased;
        _ = cancel.cancelled() => {
            audit_cb(format!(
                "action=closed caller={safe_caller} mode={safe_mode} bind={} port={} path={expected_path} reason=released_or_stopped",
                local_addr.ip(),
                local_addr.port()
            ));
            return CaptureOutcome::Closed("回环捕获会话已被释放或停止".to_string());
        }
        res = tokio::time::timeout(read_budget, read_http_head(&mut stream)) => match res {
            Ok(Ok(bytes)) => bytes,
            Ok(Err((status, audit_reason, http_body, internal_msg))) => {
                let _ = write_http_error_response(
                    &mut stream,
                    status,
                    http_body,
                    cancel,
                    remaining_write_budget(deadline),
                )
                .await;
                audit_cb(format!(
                    "action=rejected caller={safe_caller} mode={safe_mode} bind={} port={} path={expected_path} reason={audit_reason}",
                    local_addr.ip(),
                    local_addr.port()
                ));
                return CaptureOutcome::Rejected(internal_msg);
            }
            Err(_) => {
                let _ = write_http_error_response(
                    &mut stream,
                    "408 Request Timeout",
                    "Request timeout",
                    cancel,
                    remaining_write_budget(deadline),
                )
                .await;
                audit_cb(format!(
                    "action=timeout caller={safe_caller} mode={safe_mode} bind={} port={} path={expected_path} reason=header_read_timeout",
                    local_addr.ip(),
                    local_addr.port()
                ));
                return CaptureOutcome::Timeout;
            }
        }
    };

    match parse_and_validate_request(&raw, local_addr, expected_path) {
        Ok(query_pairs) => {
            let _ = write_http_response(
                &mut stream,
                "200 OK",
                "text/html; charset=utf-8",
                success_html,
                cancel,
                remaining_write_budget(deadline),
            )
            .await;
            let keys = format_audit_query_keys(&query_pairs);
            audit_cb(format!(
                "action=captured caller={safe_caller} mode={safe_mode} bind={} port={} path={expected_path} query_count={} query_keys={keys}",
                local_addr.ip(),
                local_addr.port(),
                query_pairs.len()
            ));
            CaptureOutcome::Captured(query_pairs)
        }
        Err((status, audit_reason, http_body, internal_msg)) => {
            let _ = write_http_error_response(
                &mut stream,
                status,
                http_body,
                cancel,
                remaining_write_budget(deadline),
            )
            .await;
            audit_cb(format!(
                "action=rejected caller={safe_caller} mode={safe_mode} bind={} port={} path={expected_path} reason={audit_reason}",
                local_addr.ip(),
                local_addr.port()
            ));
            CaptureOutcome::Rejected(internal_msg)
        }
    }
}

/// HTTP 请求校验或读取失败的内部描述（错误响应正文与审计原因均为固定字面量，防止反射与注入）。
type HttpReject = (&'static str, &'static str, &'static str, String);

async fn read_http_head(stream: &mut TcpStream) -> std::result::Result<Vec<u8>, HttpReject> {
    let mut buf = Vec::with_capacity(1024);
    let mut chunk = [0u8; 1024];
    loop {
        let n = stream.read(&mut chunk).await.map_err(|e| {
            (
                "400 Bad Request",
                "malformed_http",
                "Bad request",
                format!("读取 HTTP 请求失败: {e}"),
            )
        })?;
        if n == 0 {
            return Err((
                "400 Bad Request",
                "malformed_http",
                "Bad request",
                "客户端在发送完整 HTTP 请求头前关闭连接".to_string(),
            ));
        }
        if buf.len() + n > MAX_HTTP_HEADER_BYTES {
            return Err((
                "431 Request Header Fields Too Large",
                "header_too_large",
                "Request header fields too large",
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
) -> std::result::Result<Vec<(String, String)>, HttpReject> {
    let text = std::str::from_utf8(raw).map_err(|_| {
        (
            "400 Bad Request",
            "non_utf8_request",
            "Bad request",
            "HTTP 请求头不是有效 UTF-8".to_string(),
        )
    })?;
    let mut lines = text.split("\r\n");
    let request_line = lines.next().unwrap_or("");
    if request_line.bytes().any(|b| b == b'\r' || b == b'\n') {
        return Err((
            "400 Bad Request",
            "invalid_request_line",
            "Bad request",
            "HTTP 请求行包含非法 CR/LF 控制字符".to_string(),
        ));
    }
    let mut parts = request_line.split(' ');
    let method = parts.next().unwrap_or("");
    let target = parts.next().unwrap_or("");
    let version = parts.next().unwrap_or("");
    if parts.next().is_some() || (version != "HTTP/1.1" && version != "HTTP/1.0") {
        return Err((
            "400 Bad Request",
            "invalid_request_line",
            "Bad request",
            "非法 HTTP 请求行".to_string(),
        ));
    }
    if method != "GET" {
        return Err((
            "405 Method Not Allowed",
            "method_not_allowed",
            "Method not allowed",
            "回环回调仅允许 GET 请求".to_string(),
        ));
    }

    let mut host_header: Option<&str> = None;
    for line in lines {
        if line.is_empty() {
            break;
        }
        if line.bytes().any(|b| b == b'\r' || b == b'\n') {
            return Err((
                "400 Bad Request",
                "malformed_header",
                "Bad request",
                "HTTP 请求头包含非法 CR/LF 控制字符".to_string(),
            ));
        }
        let Some((name, val)) = line.split_once(':') else {
            return Err((
                "400 Bad Request",
                "malformed_header",
                "Bad request",
                "非法 HTTP 请求头格式".to_string(),
            ));
        };
        if name.eq_ignore_ascii_case("host") {
            if host_header.is_some() {
                return Err((
                    "400 Bad Request",
                    "duplicate_host",
                    "Duplicate Host header",
                    "存在重复的 Host 头".to_string(),
                ));
            }
            host_header = Some(val.trim_matches([' ', '\t']));
        }
    }
    let Some(host_val) = host_header else {
        return Err((
            "400 Bad Request",
            "missing_host",
            "Missing Host header",
            "缺少必需的 Host 头".to_string(),
        ));
    };
    if !is_expected_loopback_host_header(host_val, local_addr) {
        return Err((
            "403 Forbidden",
            "host_header_mismatch",
            "Host header rejected",
            "拒绝非法的 Host 头（防 DNS Rebinding）".to_string(),
        ));
    }

    if target.contains('#') {
        return Err((
            "400 Bad Request",
            "invalid_target",
            "Bad request",
            "请求目标不得包含 `#` 片段符".to_string(),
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
            "Callback path mismatch",
            "回调路径不匹配".to_string(),
        ));
    }
    parse_query_pairs(raw_query).map_err(|e| {
        (
            "400 Bad Request",
            "invalid_query",
            "Invalid query parameters",
            format!("查询参数解析失败: {e}"),
        )
    })
}

/// 校验 HTTP `Host` 头是否精确匹配已绑定回环地址与端口（禁止省略端口及跨地址族）。
fn is_expected_loopback_host_header(host_val: &str, local_addr: SocketAddr) -> bool {
    let port = local_addr.port();
    match local_addr.ip() {
        IpAddr::V4(v4) => host_val == format!("{v4}:{port}"),
        IpAddr::V6(v6) => host_val == format!("[{v6}]:{port}"),
    }
}

/// 计算当前剩余的 HTTP 响应写出预算，严禁超出单连接读超时上限与会话截止时间。
fn remaining_write_budget(deadline: Instant) -> Duration {
    deadline
        .saturating_duration_since(Instant::now())
        .min(SINGLE_CONN_READ_TIMEOUT)
}

async fn write_http_error_response(
    stream: &mut TcpStream,
    status: &str,
    body: &str,
    cancel: &CancellationToken,
    write_budget: Duration,
) -> std::io::Result<()> {
    write_http_response(
        stream,
        status,
        "text/plain; charset=utf-8",
        body,
        cancel,
        write_budget,
    )
    .await
}

async fn write_http_response(
    stream: &mut TcpStream,
    status: &str,
    content_type: &str,
    body: &str,
    cancel: &CancellationToken,
    write_budget: Duration,
) -> std::io::Result<()> {
    let resp = format!(
        "HTTP/1.1 {status}\r\n\
         Content-Type: {content_type}\r\n\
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
    // 会话已取消或预算已耗尽时直接短路，避免向已过期连接继续发起写出系统调用
    if cancel.is_cancelled() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::Interrupted,
            "回环 HTTP 响应写出被取消",
        ));
    }
    if write_budget.is_zero() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "回环 HTTP 响应写出超时",
        ));
    }
    // 对响应写回与 shutdown 施加取消与超时保护，防止慢读/零窗口客户端挂死槽位
    tokio::select! {
        biased;
        _ = cancel.cancelled() => Err(std::io::Error::new(
            std::io::ErrorKind::Interrupted,
            "回环 HTTP 响应写出被取消",
        )),
        res = tokio::time::timeout(write_budget, async {
            stream.write_all(resp.as_bytes()).await?;
            stream.shutdown().await
        }) => match res {
            Ok(io_res) => io_res,
            Err(_) => Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "回环 HTTP 响应写出超时",
            )),
        },
    }
}

#[cfg(test)]
mod tests {
    use std::io::ErrorKind;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::sync::atomic::{AtomicUsize, Ordering};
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

    /// 轮询等待目标回环地址关闭并返回 `ConnectionRefused`，避免固定时长 `sleep`。
    async fn wait_until_port_closed(addr: SocketAddr, timeout: Duration) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            if matches!(
                TcpStream::connect(addr).await,
                Err(e) if e.kind() == ErrorKind::ConnectionRefused
            ) {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// 轮询等待给定条件成立，用于替换单测中不稳定的固定 `sleep`。
    async fn wait_until(timeout: Duration, mut cond: impl FnMut() -> bool) -> bool {
        let deadline = Instant::now() + timeout;
        loop {
            if cond() {
                return true;
            }
            if Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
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
            " 127.0.0.1 ",
            "127.0.0.1 ",
            " ::1",
            "192.168.1.1",
            "8.8.8.8",
            "127.0.0.1:8080",
            "[::1]:8080",
            "",
        ] {
            assert!(validate_bind_host(Some(bad)).is_err(), "应拒绝 `{bad}`");
        }

        assert_eq!(validate_path("/oauth/callback").unwrap(), "/oauth/callback");
        let too_long_path = format!("/{}", "a".repeat(MAX_PATH_LEN));
        for bad_path in [
            "",
            "callback",
            "/a?b=1",
            "/a#frag",
            "/a/../b",
            "/a\r\nHost: evil",
            "/a b",
            "/a\\b",
            "/a\u{0085}b",
            "/a\u{2028}b",
            "/a\u{2029}b",
            "/a\u{00A0}b",
            "/a\u{3000}b",
            too_long_path.as_str(),
        ] {
            assert!(validate_path(bad_path).is_err(), "应拒绝路径 `{bad_path}`");
        }

        assert!(validate_timeout_ms(0, MAX_TIMEOUT_MS).is_err());
        assert!(validate_timeout_ms(MAX_TIMEOUT_MS + 1, MAX_TIMEOUT_MS).is_err());
        assert_eq!(validate_timeout_ms(5_000, MAX_TIMEOUT_MS).unwrap(), 5_000);
        assert!(validate_timeout_ms(1_001, 1_000).is_err());

        assert_eq!(parse_query_pairs("").unwrap(), vec![]);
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
        assert!(parse_query_pairs("incomplete=%A").is_err());

        let exact_limit = (0..MAX_QUERY_PAIRS)
            .map(|i| format!("k{i}=v{i}"))
            .collect::<Vec<_>>()
            .join("&");
        assert_eq!(
            parse_query_pairs(&exact_limit).unwrap().len(),
            MAX_QUERY_PAIRS
        );
        let over_limit = format!("{exact_limit}&extra=1");
        assert!(
            parse_query_pairs(&over_limit).is_err(),
            "超过查询参数条数上限应返回 Err"
        );
    }

    #[test]
    fn host_header_requires_exact_bound_ip_and_port() {
        let v4 = SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 41234);
        assert!(is_expected_loopback_host_header("127.0.0.1:41234", v4));
        assert!(!is_expected_loopback_host_header("127.0.0.1", v4));
        assert!(!is_expected_loopback_host_header("127.0.0.1:41235", v4));
        assert!(!is_expected_loopback_host_header("[::1]:41234", v4));
        assert!(!is_expected_loopback_host_header("localhost:41234", v4));
        assert!(!is_expected_loopback_host_header("evil.example:41234", v4));

        let v6 = SocketAddr::new(IpAddr::V6(Ipv6Addr::LOCALHOST), 41234);
        assert!(is_expected_loopback_host_header("[::1]:41234", v6));
        assert!(!is_expected_loopback_host_header("[::1]", v6));
        assert!(!is_expected_loopback_host_header("[::1]:41235", v6));
        assert!(!is_expected_loopback_host_header("127.0.0.1:41234", v6));
        assert!(!is_expected_loopback_host_header("::1:41234", v6));
    }

    #[tokio::test]
    async fn single_shot_capture_rejects_second_request_and_sanitizes_audit() {
        let audits = Arc::new(Mutex::new(Vec::<String>::new()));
        let audits_cl = audits.clone();
        let active = Arc::new(AtomicUsize::new(0));
        let guard = ActiveSlotGuard::try_acquire(&active, 4).unwrap();

        let session = open_capture(
            "demo.oauth".to_string(),
            "strict",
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

        let long_key = "k".repeat(80);
        let raw_req = format!(
            "GET /oauth/callback?code=SECRET_VAL_99&state=st%201&a%20b%3Dc%2Cd%0D%0Aevil=INJ_VAL&{long_key}=LONG_VAL HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nConnection: keep-alive\r\n\r\n",
            addr.port()
        );
        let resp = send_raw_http(addr, &raw_req).await.unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"), "{resp}");
        assert!(
            resp.contains("Content-Type: text/html; charset=utf-8"),
            "{resp}"
        );
        assert!(resp.contains("Cache-Control: no-store"), "{resp}");
        assert!(resp.contains("Connection: close"), "{resp}");
        assert!(resp.ends_with("<html>OK</html>"), "{resp}");

        let pairs = session.wait_once().await.unwrap();
        assert_eq!(
            pairs,
            vec![
                ("code".to_string(), "SECRET_VAL_99".to_string()),
                ("state".to_string(), "st 1".to_string()),
                ("a b=c,d\r\nevil".to_string(), "INJ_VAL".to_string()),
                (long_key.clone(), "LONG_VAL".to_string()),
            ]
        );

        // 二次请求在 TCP 层必须被拒绝
        let second_err = TcpStream::connect(addr).await.unwrap_err();
        assert_eq!(second_err.kind(), ErrorKind::ConnectionRefused);

        // 重复 wait 必须被拒绝
        assert!(session.wait_once().await.is_err());

        // 审计记录必须按序含 opened -> captured，均携带 mode=strict，键名已净化且不含任何敏感值
        let logs = audits.lock().unwrap().clone();
        let opened_idx = logs
            .iter()
            .position(|m| m.contains("action=opened") && m.contains("mode=strict"))
            .expect("必须存在带 mode=strict 的 opened 审计");
        let captured_idx = logs
            .iter()
            .position(|m| m.contains("action=captured") && m.contains("mode=strict"))
            .expect("必须存在带 mode=strict 的 captured 审计");
        assert!(opened_idx < captured_idx, "{logs:?}");

        let expected_truncated = "k".repeat(64);
        let captured_log = &logs[captured_idx];
        assert!(
            captured_log.contains(&format!(
                "query_keys=code,state,a_b_c_d__evil,{expected_truncated}"
            )),
            "query_keys 必须净化特殊字符并截断到 64 字符: {captured_log}"
        );
        assert!(
            !captured_log.contains(&long_key),
            "超长键名未截断: {captured_log}"
        );
        assert!(
            logs.iter().all(|m| !m.contains("SECRET_VAL_99")
                && !m.contains("INJ_VAL")
                && !m.contains("LONG_VAL")
                && !m.contains('\r')
                && !m.contains('\n')),
            "审计事件不得泄露敏感查询参数值或包含 CRLF: {logs:?}"
        );
        assert_eq!(active.load(Ordering::Acquire), 0);
    }

    #[tokio::test]
    async fn host_header_without_port_and_cross_family_and_dns_rebinding_are_rejected() {
        let active = Arc::new(AtomicUsize::new(0));
        for bad_host_template in [
            "evil.example:{port}".to_string(),
            "127.0.0.1".to_string(),
            "[::1]:{port}".to_string(),
        ] {
            let audits = Arc::new(Mutex::new(Vec::<String>::new()));
            let audits_cl = audits.clone();
            let session = open_capture(
                "demo.oauth".to_string(),
                "permissive",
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
            let bad_host = bad_host_template.replace("{port}", &addr.port().to_string());
            let resp = send_raw_http(
                addr,
                &format!("GET /cb?code=1 HTTP/1.1\r\nHost: {bad_host}\r\n\r\n"),
            )
            .await
            .unwrap();
            assert!(
                resp.starts_with("HTTP/1.1 403 Forbidden\r\n"),
                "Host={bad_host} 应返回 403: {resp}"
            );
            assert!(
                resp.contains("Content-Type: text/plain; charset=utf-8"),
                "4xx 错误响应应为 text/plain: {resp}"
            );
            assert!(
                !resp.contains("evil.example"),
                "错误响应不得反射未受信任的 Host 头: {resp}"
            );
            assert!(session.wait_once().await.unwrap_err().contains("Host"));
            assert_eq!(
                TcpStream::connect(addr).await.unwrap_err().kind(),
                ErrorKind::ConnectionRefused
            );
            let logs = audits.lock().unwrap().clone();
            assert!(
                logs.iter()
                    .any(|m| m.contains("action=opened") && m.contains("mode=permissive")),
                "{logs:?}"
            );
            assert!(
                logs.iter().any(|m| m.contains("action=rejected")
                    && m.contains("mode=permissive")
                    && m.contains("path=/cb")
                    && m.contains("reason=host_header_mismatch")),
                "{logs:?}"
            );
            assert!(
                logs.iter().all(|m| !m.contains("evil.example")),
                "host_header_mismatch 审计不得回显未受信任的 Host 头: {logs:?}"
            );
        }
        assert_eq!(active.load(Ordering::Acquire), 0);
    }

    #[tokio::test]
    async fn rejected_path_mismatch_does_not_echo_raw_path_or_query() {
        let audits = Arc::new(Mutex::new(Vec::<String>::new()));
        let audits_cl = audits.clone();
        let active = Arc::new(AtomicUsize::new(0));
        let session = open_capture(
            "demo.oauth".to_string(),
            "dev",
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
            &format!(
                "GET /evil/secret?token=LEAK_ME&x=<script>alert(1)</script> HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
                addr.port()
            ),
        )
        .await
        .unwrap();
        assert!(resp.starts_with("HTTP/1.1 404 Not Found\r\n"), "{resp}");
        assert!(
            resp.contains("Content-Type: text/plain; charset=utf-8"),
            "{resp}"
        );
        assert!(
            !resp.contains("/evil/secret")
                && !resp.contains("LEAK_ME")
                && !resp.contains("<script>"),
            "404 响应不得反射未受信任路径或查询参数: {resp}"
        );
        assert!(session.wait_once().await.is_err());
        let logs = audits.lock().unwrap().clone();
        assert!(
            logs.iter().any(|m| m.contains("action=rejected")
                && m.contains("mode=dev")
                && m.contains("path=/cb")
                && m.contains("reason=path_mismatch")),
            "{logs:?}"
        );
        assert!(
            logs.iter().all(|m| !m.contains("/evil/secret")
                && !m.contains("LEAK_ME")
                && !m.contains("<script>")),
            "rejected 审计不得回显原始请求路径或查询串: {logs:?}"
        );
        assert_eq!(active.load(Ordering::Acquire), 0);
    }

    #[tokio::test]
    async fn timeout_and_cancel_close_listener_and_include_mode_in_audit() {
        let active = Arc::new(AtomicUsize::new(0));

        // 1. 超时自动关闭
        let to_audits = Arc::new(Mutex::new(Vec::<String>::new()));
        let to_audits_cl = to_audits.clone();
        let session_to = open_capture(
            "demo.oauth".to_string(),
            "permissive",
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            "/cb".to_string(),
            100,
            None,
            ActiveSlotGuard::try_acquire(&active, 4).unwrap(),
            Arc::new(move |msg| to_audits_cl.lock().unwrap().push(msg)),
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
        let to_logs = to_audits.lock().unwrap().clone();
        assert!(
            to_logs
                .iter()
                .any(|m| m.contains("action=opened") && m.contains("mode=permissive")),
            "{to_logs:?}"
        );
        assert!(
            to_logs
                .iter()
                .any(|m| m.contains("action=timeout") && m.contains("mode=permissive")),
            "{to_logs:?}"
        );

        // 2. 主动 cancel 立即关闭
        let cancel_audits = Arc::new(Mutex::new(Vec::<String>::new()));
        let cancel_audits_cl = cancel_audits.clone();
        let session_cancel = open_capture(
            "demo.oauth".to_string(),
            "strict",
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            "/cb".to_string(),
            60_000,
            None,
            ActiveSlotGuard::try_acquire(&active, 4).unwrap(),
            Arc::new(move |msg| cancel_audits_cl.lock().unwrap().push(msg)),
        )
        .await
        .unwrap();
        let cancel_addr = session_cancel.local_addr();
        session_cancel.cancel();
        assert!(session_cancel
            .wait_once()
            .await
            .unwrap_err()
            .contains("closed"));
        assert!(
            wait_until_port_closed(cancel_addr, Duration::from_secs(2)).await,
            "主动取消后监听端口必须关闭"
        );
        let cancel_logs = cancel_audits.lock().unwrap().clone();
        assert!(
            cancel_logs
                .iter()
                .any(|m| m.contains("action=opened") && m.contains("mode=strict")),
            "{cancel_logs:?}"
        );
        assert!(
            cancel_logs
                .iter()
                .any(|m| m.contains("action=closed") && m.contains("mode=strict")),
            "{cancel_logs:?}"
        );
        assert_eq!(active.load(Ordering::Acquire), 0);
    }

    #[tokio::test]
    async fn slot_guard_released_before_wait_once_returns_and_allows_immediate_reopen() {
        let active = Arc::new(AtomicUsize::new(0));
        let guard1 = ActiveSlotGuard::try_acquire(&active, 1).unwrap();
        assert!(
            ActiveSlotGuard::try_acquire(&active, 1).is_none(),
            "limit=1 时并发槽位耗尽必须拒绝再次获取"
        );

        let session1 = open_capture(
            "demo.oauth".to_string(),
            "strict",
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            "/cb".to_string(),
            5_000,
            None,
            guard1,
            Arc::new(|_| {}),
        )
        .await
        .unwrap();
        let addr1 = session1.local_addr();
        let resp = send_raw_http(
            addr1,
            &format!(
                "GET /cb?code=ok1 HTTP/1.1\r\nHost: 127.0.0.1:{}\r\n\r\n",
                addr1.port()
            ),
        )
        .await
        .unwrap();
        assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"), "{resp}");
        assert_eq!(
            session1.wait_once().await.unwrap(),
            vec![("code".to_string(), "ok1".to_string())]
        );

        // wait_once() 返回时槽位必须已经确定性归还，无需 sleep 即可立即重开
        assert_eq!(active.load(Ordering::Acquire), 0);
        let guard2 =
            ActiveSlotGuard::try_acquire(&active, 1).expect("wait_once 返回后应立即允许重开");
        let session2 = open_capture(
            "demo.oauth".to_string(),
            "strict",
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            "/cb".to_string(),
            5_000,
            None,
            guard2,
            Arc::new(|_| {}),
        )
        .await
        .unwrap();
        session2.cancel();
        assert!(session2.wait_once().await.unwrap_err().contains("closed"));
        assert_eq!(active.load(Ordering::Acquire), 0);
    }

    #[tokio::test]
    async fn dropping_session_cancels_listener_and_records_closed_audit() {
        let active = Arc::new(AtomicUsize::new(0));
        let audits = Arc::new(Mutex::new(Vec::<String>::new()));
        let audits_cl = audits.clone();
        let session = open_capture(
            "demo.oauth".to_string(),
            "permissive",
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            "/cb".to_string(),
            60_000,
            None,
            ActiveSlotGuard::try_acquire(&active, 1).unwrap(),
            Arc::new(move |msg| audits_cl.lock().unwrap().push(msg)),
        )
        .await
        .unwrap();
        let addr = session.local_addr();
        assert_eq!(active.load(Ordering::Acquire), 1);

        // 不显式调用 cancel()，直接丢弃会话句柄应自动触发取消并释放端口与槽位
        drop(session);
        assert!(
            wait_until_port_closed(addr, Duration::from_secs(2)).await,
            "丢弃会话后监听端口必须关闭"
        );
        assert!(
            wait_until(Duration::from_secs(2), || {
                active.load(Ordering::Acquire) == 0
                    && audits
                        .lock()
                        .unwrap()
                        .iter()
                        .any(|m| m.contains("action=closed"))
            })
            .await,
            "丢弃会话后必须归还槽位并写入 action=closed 审计"
        );
        assert_eq!(active.load(Ordering::Acquire), 0);
        let logs = audits.lock().unwrap().clone();
        assert!(
            logs.iter()
                .any(|m| m.contains("action=opened") && m.contains("mode=permissive")),
            "{logs:?}"
        );
        assert!(
            logs.iter().any(|m| m.contains("action=closed")
                && m.contains("mode=permissive")
                && m.contains("reason=released_or_stopped")),
            "{logs:?}"
        );
    }

    #[tokio::test]
    async fn http_protocol_rejection_edge_cases() {
        let active = Arc::new(AtomicUsize::new(0));
        let oversized_pad = "x".repeat(MAX_HTTP_HEADER_BYTES + 128);
        let cases: Vec<(&str, &str, String)> = vec![
            (
                "HTTP/1.1 405 Method Not Allowed\r\n",
                "method_not_allowed",
                "POST /cb HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n".to_string(),
            ),
            (
                "HTTP/1.1 431 Request Header Fields Too Large\r\n",
                "header_too_large",
                format!(
                    "GET /cb HTTP/1.1\r\nHost: 127.0.0.1:{{port}}\r\nX-Pad: {oversized_pad}\r\n\r\n"
                ),
            ),
            (
                "HTTP/1.1 400 Bad Request\r\n",
                "missing_host",
                "GET /cb HTTP/1.1\r\n\r\n".to_string(),
            ),
            (
                "HTTP/1.1 400 Bad Request\r\n",
                "duplicate_host",
                "GET /cb HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nHost: 127.0.0.1:{port}\r\n\r\n"
                    .to_string(),
            ),
            (
                "HTTP/1.1 400 Bad Request\r\n",
                "missing_host",
                "GET /cb HTTP/1.1\r\nHost : 127.0.0.1:{port}\r\n\r\n".to_string(),
            ),
            (
                "HTTP/1.1 400 Bad Request\r\n",
                "missing_host",
                "GET /cb HTTP/1.1\r\n Host: 127.0.0.1:{port}\r\n\r\n".to_string(),
            ),
            (
                "HTTP/1.1 400 Bad Request\r\n",
                "invalid_target",
                "GET /cb?code=1#frag HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n\r\n".to_string(),
            ),
            (
                "HTTP/1.1 400 Bad Request\r\n",
                "malformed_header",
                "GET /cb HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nX-Bad: a\nb\r\n\r\n".to_string(),
            ),
            (
                "HTTP/1.1 400 Bad Request\r\n",
                "invalid_request_line",
                "GET /cb HTTP/1.1\nX: 1\r\nHost: 127.0.0.1:{port}\r\n\r\n".to_string(),
            ),
        ];

        for (expected_status, expected_reason, req_template) in cases {
            let audits = Arc::new(Mutex::new(Vec::<String>::new()));
            let audits_cl = audits.clone();
            let session = open_capture(
                "demo.oauth".to_string(),
                "strict",
                IpAddr::V4(Ipv4Addr::LOCALHOST),
                "/cb".to_string(),
                5_000,
                None,
                ActiveSlotGuard::try_acquire(&active, 1).unwrap(),
                Arc::new(move |msg| audits_cl.lock().unwrap().push(msg)),
            )
            .await
            .unwrap();
            let addr = session.local_addr();
            let req = req_template.replace("{port}", &addr.port().to_string());
            let resp = send_raw_http(addr, &req).await.unwrap();
            assert!(
                resp.starts_with(expected_status),
                "预期状态 {expected_status:?} (reason={expected_reason})，实际响应: {resp}"
            );
            assert!(
                resp.contains("Content-Type: text/plain; charset=utf-8"),
                "{resp}"
            );
            assert!(session.wait_once().await.is_err());
            assert_eq!(active.load(Ordering::Acquire), 0);
            assert_eq!(
                TcpStream::connect(addr).await.unwrap_err().kind(),
                ErrorKind::ConnectionRefused
            );
            let logs = audits.lock().unwrap().clone();
            assert!(
                logs.iter().any(|m| m.contains("action=rejected")
                    && m.contains("mode=strict")
                    && m.contains("path=/cb")
                    && m.contains(&format!("reason={expected_reason}"))),
                "未找到预期审计 reason={expected_reason}: {logs:?}"
            );
        }
    }

    #[tokio::test]
    async fn write_http_response_respects_cancel_and_timeout_budget() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (client, accepted) =
            tokio::try_join!(TcpStream::connect(addr), listener.accept()).unwrap();
        let (mut server, _) = accepted;

        // 1. 已取消令牌下，write_http_response 与 write_http_error_response 必须立即返回 Interrupted
        let cancelled = CancellationToken::new();
        cancelled.cancel();
        let err = tokio::time::timeout(
            Duration::from_millis(500),
            write_http_response(
                &mut server,
                "200 OK",
                "text/html; charset=utf-8",
                "<html>OK</html>",
                &cancelled,
                Duration::from_secs(30),
            ),
        )
        .await
        .expect("已取消时 write_http_response 不得阻塞")
        .unwrap_err();
        assert_eq!(err.kind(), ErrorKind::Interrupted);

        let err_resp = tokio::time::timeout(
            Duration::from_millis(500),
            write_http_error_response(
                &mut server,
                "408 Request Timeout",
                "Request timeout",
                &cancelled,
                Duration::from_secs(30),
            ),
        )
        .await
        .expect("已取消时 write_http_error_response 不得阻塞")
        .unwrap_err();
        assert_eq!(err_resp.kind(), ErrorKind::Interrupted);

        // 2. 零超时预算下，必须立即返回 TimedOut
        let active_cancel = CancellationToken::new();
        let timeout_err = tokio::time::timeout(
            Duration::from_millis(500),
            write_http_response(
                &mut server,
                "200 OK",
                "text/plain; charset=utf-8",
                "timeout-check",
                &active_cancel,
                Duration::ZERO,
            ),
        )
        .await
        .expect("零写出预算下不得阻塞")
        .unwrap_err();
        assert_eq!(timeout_err.kind(), ErrorKind::TimedOut);

        // 保持 client 存活防止提前收到 EPIPE
        let _ = client.peer_addr();
        drop(server);
        drop(client);
    }
}
