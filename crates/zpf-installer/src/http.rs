//! 轻量出站 HTTP(S) 客户端抽象（零常驻监听端口，严守 ADR-010）。

use std::net::Ipv6Addr;
use std::process::Stdio;
use std::time::Duration;

use async_trait::async_trait;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::error::{InstallError, Result};

const MAX_REDIRECTS: usize = 5;
const HTTP_TIMEOUT: Duration = Duration::from_secs(30);
/// curl 外层总超时（略大于 `--max-time`），防止管道/子进程异常挂起。
const CURL_TIMEOUT: Duration = Duration::from_secs(35);
/// 响应体与原始 HTTP 响应的硬上限（128 MiB），防止无限响应导致 OOM。
const MAX_RESPONSE_BYTES: usize = 128 * 1024 * 1024;
/// curl stderr 缓冲上限（64 KiB），防止异常子进程输出无限增长。
const MAX_STDERR_BYTES: usize = 64 * 1024;

/// 解析并校验后的 HTTP(S) URL 信息（供各来源模块与重定向安全判定统一复用）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ParsedHttpUrl {
    pub(crate) raw: String,
    pub(crate) scheme: &'static str,
    pub(crate) host_lower: String,
    pub(crate) port: u16,
    pub(crate) path_and_query: String,
}

impl ParsedHttpUrl {
    pub(crate) fn same_origin(&self, other: &Self) -> bool {
        self.scheme == other.scheme
            && self.host_lower == other.host_lower
            && self.port == other.port
    }

    pub(crate) fn connect_addr(&self) -> String {
        format!("{}:{}", self.host_lower, self.port)
    }

    pub(crate) fn host_header(&self) -> String {
        let default_port = if self.scheme == "https" { 443 } else { 80 };
        if self.port == default_port {
            self.host_lower.clone()
        } else {
            format!("{}:{}", self.host_lower, self.port)
        }
    }
}

fn validate_optional_port(raw: &str, port_str: &str) -> Result<u16> {
    if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(InstallError::InvalidSpec(format!(
            "URL 包含无效端口号: `{raw}`"
        )));
    }
    port_str
        .parse::<u16>()
        .ok()
        .filter(|&p| p > 0)
        .ok_or_else(|| InstallError::InvalidSpec(format!("URL 端口号必须在 1..=65535 之间: `{raw}`")))
}

/// 严格校验 `http://` / `https://` URL 并返回归一化结构信息。
///
/// 禁止空白与 Unicode 控制字符、`userinfo@`、authority 内 `\`、畸形 IPv6 及非法/0 端口；
/// `allow_query_fragment == false` 时额外禁止 `?` 与 `#`。
pub(crate) fn parse_and_validate_http_url(
    url: &str,
    allow_query_fragment: bool,
) -> Result<ParsedHttpUrl> {
    if url.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(InstallError::InvalidSpec(format!(
            "URL 不能包含空白或 Unicode 控制字符: `{url:?}`"
        )));
    }
    let (scheme, default_port, after_scheme) = if let Some(rest) = url.strip_prefix("https://") {
        ("https", 443u16, rest)
    } else if let Some(rest) = url.strip_prefix("http://") {
        ("http", 80u16, rest)
    } else {
        return Err(InstallError::InvalidSpec(format!(
            "仅支持 http:// 或 https:// URL: `{url}`"
        )));
    };
    if !allow_query_fragment && (url.contains('?') || url.contains('#')) {
        return Err(InstallError::InvalidSpec(format!(
            "URL 不能包含 `?` 或 `#`: `{url}`"
        )));
    }
    let auth_end = after_scheme
        .find(['/', '?', '#'])
        .unwrap_or(after_scheme.len());
    let authority = &after_scheme[..auth_end];
    let rest = &after_scheme[auth_end..];
    if authority.contains('@') {
        return Err(InstallError::InvalidSpec(format!(
            "URL 不允许包含 userinfo (`@`): `{url}`"
        )));
    }
    if authority.contains('\\') {
        return Err(InstallError::InvalidSpec(format!(
            "URL authority 不允许包含反斜杠: `{url}`"
        )));
    }

    let (host_lower, port) = if authority.starts_with('[') {
        let Some(close_idx) = authority.find(']') else {
            return Err(InstallError::InvalidSpec(format!(
                "URL IPv6 主机名缺少闭合 `]`: `{url}`"
            )));
        };
        let ip_str = &authority[1..close_idx];
        let ipv6 = ip_str
            .parse::<Ipv6Addr>()
            .map_err(|_| InstallError::InvalidSpec(format!("URL 包含无效 IPv6 主机名: `{url}`")))?;
        let port_part = &authority[close_idx + 1..];
        let port = if port_part.is_empty() {
            default_port
        } else {
            let Some(port_str) = port_part.strip_prefix(':') else {
                return Err(InstallError::InvalidSpec(format!(
                    "URL IPv6 主机名后存在非法字符: `{url}`"
                )));
            };
            validate_optional_port(url, port_str)?
        };
        (format!("[{ipv6}]"), port)
    } else {
        if authority.contains('[') || authority.contains(']') {
            return Err(InstallError::InvalidSpec(format!(
                "URL 包含畸形方括号主机名: `{url}`"
            )));
        }
        let (host, opt_port) = match authority.split_once(':') {
            Some((h, p)) => (h, Some(p)),
            None => (authority, None),
        };
        if host.is_empty() {
            return Err(InstallError::InvalidSpec(format!(
                "URL 缺少有效主机名: `{url}`"
            )));
        }
        let port = match opt_port {
            Some(port_str) => validate_optional_port(url, port_str)?,
            None => default_port,
        };
        (host.to_ascii_lowercase(), port)
    };

    let without_fragment = rest.split('#').next().unwrap_or("");
    let path_and_query = if without_fragment.is_empty() {
        "/".to_string()
    } else if without_fragment.starts_with('?') {
        format!("/{without_fragment}")
    } else {
        without_fragment.to_string()
    };

    Ok(ParsedHttpUrl {
        raw: url.to_string(),
        scheme,
        host_lower,
        port,
        path_and_query,
    })
}

/// 在跨域或 HTTPS→HTTP 降级重定向时剥离敏感凭据头（`Authorization`、`Cookie`）。
fn filter_redirect_headers<'a>(
    headers: &[(&'a str, &'a str)],
    from: &ParsedHttpUrl,
    to: &ParsedHttpUrl,
) -> Vec<(&'a str, &'a str)> {
    let strip_sensitive =
        !from.same_origin(to) || (from.scheme == "https" && to.scheme == "http");
    if !strip_sensitive {
        return headers.to_vec();
    }
    headers
        .iter()
        .copied()
        .filter(|(k, _)| {
            !k.eq_ignore_ascii_case("authorization") && !k.eq_ignore_ascii_case("cookie")
        })
        .collect()
}

/// 可注入的出站 HTTP 客户端抽象（便于离线 Mock 测试）。
#[async_trait]
pub trait HttpClient: Send + Sync {
    async fn get_bytes(&self, url: &str, headers: &[(&str, &str)]) -> Result<Vec<u8>>;
}

/// 默认出站 HTTP 客户端：`http://` 使用内置异步 HTTP/1.1，`https://` 调用系统 `curl`。
#[derive(Debug, Default, Clone)]
pub struct DefaultHttpClient;

enum HttpOutcome {
    Body(Vec<u8>),
    Redirect(String),
}

/// RFC 7230 `tchar` 字符判定（严格拦截 `@`、`:`、空白及所有控制字符）。
fn is_http_token_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

/// 校验请求头键值：名称须为 RFC 7230 token，值禁止任何 ASCII 控制字符，防止 CRLF/头注入。
fn validate_headers(headers: &[(&str, &str)]) -> Result<()> {
    for (k, v) in headers {
        if k.is_empty() || !k.bytes().all(is_http_token_byte) {
            return Err(InstallError::Network(format!(
                "非法 HTTP 请求头名称（可能存在 CRLF 注入）: `{k:?}`"
            )));
        }
        if v.bytes().any(|b| b < 0x20 || b == 0x7f) {
            return Err(InstallError::Network(format!(
                "非法 HTTP 请求头值（可能存在 CRLF 注入）: `{k}`"
            )));
        }
    }
    Ok(())
}

fn resolve_relative_url(base_url: &str, loc: &str) -> String {
    if loc.starts_with("http://") || loc.starts_with("https://") {
        return loc.to_string();
    }
    if loc.starts_with('/') {
        if let Some(scheme_end) = base_url.find("://") {
            let after_scheme = &base_url[scheme_end + 3..];
            let authority_end = after_scheme
                .find(['/', '?', '#'])
                .unwrap_or(after_scheme.len());
            return format!("{}{loc}", &base_url[..scheme_end + 3 + authority_end]);
        }
    }
    if let Some((prefix, _)) = base_url.rsplit_once('/') {
        format!("{prefix}/{loc}")
    } else {
        loc.to_string()
    }
}

fn decode_chunked_with_limit(body: &[u8], max_bytes: usize) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut cursor = 0usize;
    while cursor < body.len() {
        let Some(rel_crlf) = body[cursor..].windows(2).position(|w| w == b"\r\n") else {
            return Err(InstallError::Network("chunked 响应缺少长度行结束符".into()));
        };
        let size_line = String::from_utf8_lossy(&body[cursor..cursor + rel_crlf]);
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        let size = usize::from_str_radix(hex_part, 16)
            .map_err(|_| InstallError::Network(format!("无效 chunk 长度 `{hex_part}`")))?;
        cursor = cursor
            .checked_add(rel_crlf)
            .and_then(|c| c.checked_add(2))
            .ok_or_else(|| InstallError::Network("chunked 响应偏移溢出".into()))?;
        if size == 0 {
            break;
        }
        let Some(end) = cursor.checked_add(size).filter(|&end| end <= body.len()) else {
            return Err(InstallError::Network("chunked 响应数据被截断".into()));
        };
        if out
            .len()
            .checked_add(size)
            .is_none_or(|total| total > max_bytes)
        {
            return Err(InstallError::Network(format!(
                "HTTP 响应超过大小上限 {max_bytes} 字节"
            )));
        }
        out.extend_from_slice(&body[cursor..end]);
        cursor = end;
        if body[cursor..].starts_with(b"\r\n") {
            cursor += 2;
        }
    }
    Ok(out)
}

async fn http11_get_with_limit(
    url: &str,
    headers: &[(&str, &str)],
    max_bytes: usize,
) -> Result<HttpOutcome> {
    validate_headers(headers)?;
    let parsed = parse_and_validate_http_url(url, true)
        .map_err(|_| InstallError::Network(format!("无效 http URL: {url}")))?;
    if parsed.scheme != "http" {
        return Err(InstallError::Network(format!("无效 http URL: {url}")));
    }
    let connect_addr = parsed.connect_addr();
    let host_header = parsed.host_header();
    let path = &parsed.path_and_query;
    let mut stream = tokio::time::timeout(HTTP_TIMEOUT, TcpStream::connect(&connect_addr))
        .await
        .map_err(|_| InstallError::Network(format!("连接 {connect_addr} 超时")))?
        .map_err(|e| InstallError::Network(format!("连接 {connect_addr} 失败: {e}")))?;

    let mut req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_header}\r\nConnection: close\r\nUser-Agent: zpf-installer/2.0\r\n"
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    tokio::time::timeout(HTTP_TIMEOUT, stream.write_all(req.as_bytes()))
        .await
        .map_err(|_| InstallError::Network(format!("发送请求超时: {url}")))?
        .map_err(|e| InstallError::Network(format!("发送请求失败: {e}")))?;

    let mut raw = Vec::new();
    let limit = (max_bytes as u64).saturating_add(1);
    tokio::time::timeout(HTTP_TIMEOUT, stream.take(limit).read_to_end(&mut raw))
        .await
        .map_err(|_| InstallError::Network(format!("读取响应超时: {url}")))?
        .map_err(|e| InstallError::Network(format!("读取响应失败: {e}")))?;
    if raw.len() > max_bytes {
        return Err(InstallError::Network(format!(
            "HTTP 响应超过大小上限 {max_bytes} 字节: {url}"
        )));
    }

    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| InstallError::Network("HTTP 响应头不完整".into()))?;
    let header_text = String::from_utf8_lossy(&raw[..header_end]);
    let body_raw = &raw[header_end + 4..];

    let mut lines = header_text.lines();
    let status_line = lines.next().unwrap_or_default();
    let code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| InstallError::Network(format!("无法解析状态行: `{status_line}`")))?;

    let mut location = None;
    let mut is_chunked = false;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let kl = k.trim().to_ascii_lowercase();
            let vt = v.trim();
            if kl == "location" {
                location = Some(vt.to_string());
            } else if kl == "transfer-encoding" && vt.to_ascii_lowercase().contains("chunked") {
                is_chunked = true;
            }
        }
    }
    if matches!(code, 301 | 302 | 303 | 307 | 308) {
        if let Some(loc) = location {
            return Ok(HttpOutcome::Redirect(loc));
        }
    }
    if code == 404 {
        return Err(InstallError::NotFound(url.to_string()));
    }
    if !(200..300).contains(&code) {
        return Err(InstallError::Network(format!("HTTP {code}: {url}")));
    }
    let body = if is_chunked {
        decode_chunked_with_limit(body_raw, max_bytes)?
    } else {
        body_raw.to_vec()
    };
    Ok(HttpOutcome::Body(body))
}

/// 从 `curl -w "\n%{http_code}"` 的 stdout 末尾分离响应体与 HTTP 状态码。
fn parse_curl_status_marker(stdout: &[u8]) -> (Vec<u8>, Option<u16>) {
    let Some(pos) = stdout.iter().rposition(|&b| b == b'\n') else {
        return (stdout.to_vec(), None);
    };
    let tail = &stdout[pos + 1..];
    if tail.len() != 3 || !tail.iter().all(|b| b.is_ascii_digit()) {
        return (stdout.to_vec(), None);
    }
    let code = std::str::from_utf8(tail).ok().and_then(|s| s.parse().ok());
    (stdout[..pos].to_vec(), code)
}

async fn curl_get_with_limit(
    url: &str,
    headers: &[(&str, &str)],
    max_bytes: usize,
) -> Result<Vec<u8>> {
    validate_headers(headers)?;
    let mut cmd = tokio::process::Command::new("curl");
    cmd.arg("-fsSL")
        .args(["--proto", "=https", "--proto-redir", "=https"])
        .arg("--max-redirs")
        .arg(MAX_REDIRECTS.to_string())
        .arg("--max-time")
        .arg(HTTP_TIMEOUT.as_secs().to_string())
        .arg("-w")
        .arg("\n%{http_code}")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true);
    for (k, v) in headers {
        cmd.arg("-H").arg(format!("{k}: {v}"));
    }
    cmd.arg("--").arg(url);
    #[cfg(windows)]
    {
        // Release 版桌面端无控制台，禁止子进程弹出黑色命令行窗口
        cmd.creation_flags(0x0800_0000);
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| InstallError::Network(format!("调用 curl 请求 `{url}` 失败: {e}")))?;
    let mut stdout = child
        .stdout
        .take()
        .ok_or_else(|| InstallError::Network("无法获取 curl stdout".into()))?;
    let mut stderr = child
        .stderr
        .take()
        .ok_or_else(|| InstallError::Network("无法获取 curl stderr".into()))?;

    // 异步排空 stderr（最多保留 MAX_STDERR_BYTES），避免管道缓冲写满死锁。
    let stderr_task = tokio::spawn(async move {
        let mut kept = Vec::new();
        let mut buf = [0u8; 4096];
        while let Ok(n) = stderr.read(&mut buf).await {
            if n == 0 {
                break;
            }
            if kept.len() < MAX_STDERR_BYTES {
                let remain = MAX_STDERR_BYTES - kept.len();
                kept.extend_from_slice(&buf[..n.min(remain)]);
            }
        }
        kept
    });

    // `-w "\n%{http_code}"` 最多追加 4 字节状态尾标，先按 max_bytes + 5 流式硬截断。
    let marker_overhead = 4usize;
    let max_with_marker = max_bytes.saturating_add(marker_overhead);
    let stream_limit = (max_with_marker as u64).saturating_add(1);
    let stderr_abort = stderr_task.abort_handle();
    let result = tokio::time::timeout(CURL_TIMEOUT, async {
        let mut raw_stdout = Vec::new();
        (&mut stdout)
            .take(stream_limit)
            .read_to_end(&mut raw_stdout)
            .await
            .map_err(|e| InstallError::Network(format!("读取 curl 响应失败: {e}")))?;
        if raw_stdout.len() > max_with_marker {
            return Err(InstallError::Network(format!(
                "HTTP 响应超过大小上限 {max_bytes} 字节: {url}"
            )));
        }
        let status = child
            .wait()
            .await
            .map_err(|e| InstallError::Network(format!("等待 curl 退出失败: {e}")))?;
        let stderr_bytes = stderr_task.await.unwrap_or_default();
        Ok((raw_stdout, status, stderr_bytes))
    })
    .await;

    let (raw_stdout, status, stderr_bytes) = match result {
        Ok(Ok(tuple)) => tuple,
        Ok(Err(err)) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            stderr_abort.abort();
            return Err(err);
        }
        Err(_) => {
            let _ = child.kill().await;
            let _ = child.wait().await;
            stderr_abort.abort();
            return Err(InstallError::Network(format!(
                "curl 请求 `{url}` 超时（>{}s）",
                CURL_TIMEOUT.as_secs()
            )));
        }
    };

    let (body, status_code) = parse_curl_status_marker(&raw_stdout);
    if !status.success() {
        if status_code == Some(404) {
            return Err(InstallError::NotFound(url.to_string()));
        }
        let stderr_text = String::from_utf8_lossy(&stderr_bytes);
        if let Some(code) = status_code.filter(|&c| c > 0) {
            return Err(InstallError::Network(format!(
                "curl 下载 `{url}` 失败 (HTTP {code}): {}",
                stderr_text.trim()
            )));
        }
        return Err(InstallError::Network(format!(
            "curl 下载 `{url}` 失败: {}",
            stderr_text.trim()
        )));
    }
    if body.len() > max_bytes {
        return Err(InstallError::Network(format!(
            "HTTP 响应超过大小上限 {max_bytes} 字节: {url}"
        )));
    }
    Ok(body)
}

impl DefaultHttpClient {
    async fn get_bytes_with_limit(
        &self,
        url: &str,
        headers: &[(&str, &str)],
        max_bytes: usize,
    ) -> Result<Vec<u8>> {
        validate_headers(headers)?;
        let mut current = url.to_string();
        let mut active_headers: Vec<(&str, &str)> = headers.to_vec();
        for _ in 0..=MAX_REDIRECTS {
            if current.starts_with("http://") {
                match http11_get_with_limit(&current, &active_headers, max_bytes).await? {
                    HttpOutcome::Body(body) => return Ok(body),
                    HttpOutcome::Redirect(loc) => {
                        let next_url = resolve_relative_url(&current, &loc);
                        let cur_parsed = parse_and_validate_http_url(&current, true)
                            .map_err(|_| InstallError::Network(format!("无效 http URL: `{current}`")))?;
                        let next_parsed = parse_and_validate_http_url(&next_url, true)
                            .map_err(|_| InstallError::Network(format!("无效重定向目标 URL: `{next_url}`")))?;
                        active_headers = filter_redirect_headers(&active_headers, &cur_parsed, &next_parsed);
                        current = next_url;
                    }
                }
            } else if current.starts_with("https://") {
                return curl_get_with_limit(&current, &active_headers, max_bytes).await;
            } else {
                return Err(InstallError::Network(format!(
                    "不支持的 URL 协议: `{current}`"
                )));
            }
        }
        Err(InstallError::Network(format!(
            "重定向次数超过上限: `{url}`"
        )))
    }
}

#[async_trait]
impl HttpClient for DefaultHttpClient {
    async fn get_bytes(&self, url: &str, headers: &[(&str, &str)]) -> Result<Vec<u8>> {
        self.get_bytes_with_limit(url, headers, MAX_RESPONSE_BYTES)
            .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn fetches_200_chunked_and_follows_redirect() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            for _ in 0..3 {
                let (mut sock, _) = listener.accept().await.unwrap();
                let mut buf = [0u8; 1024];
                let n = sock.read(&mut buf).await.unwrap();
                let req = String::from_utf8_lossy(&buf[..n]);
                if req.starts_with("GET /redir ") {
                    let resp = "HTTP/1.1 302 Found\r\nLocation: /final\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    sock.write_all(resp.as_bytes()).await.unwrap();
                } else if req.starts_with("GET /final ") {
                    let resp = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n";
                    sock.write_all(resp.as_bytes()).await.unwrap();
                } else {
                    let resp = "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                    sock.write_all(resp.as_bytes()).await.unwrap();
                }
            }
        });

        let client = DefaultHttpClient;
        let body = client
            .get_bytes(&format!("http://{addr}/redir"), &[])
            .await
            .unwrap();
        assert_eq!(body, b"hello world");

        let err = client
            .get_bytes(&format!("http://{addr}/missing"), &[])
            .await
            .unwrap_err();
        assert!(matches!(err, InstallError::NotFound(_)));
        srv.abort();
    }

    #[tokio::test]
    async fn rejects_crlf_injection_in_headers() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let _ = listener.accept().await;
        });

        let client = DefaultHttpClient;
        let url = format!("http://{addr}/ok");
        for bad in [
            ("X-Test", "ok\r\nX-Evil: 1"),
            ("X-Test\r\nX-Evil", "1"),
            ("@Evil", "1"),
            ("X-Test", "bad\nvalue"),
            ("X-Test", "bad\0value"),
            ("X-Test", "bad\x07value"),
            ("X-Test", "bad\x7fvalue"),
            ("", "value"),
        ] {
            let err = client.get_bytes(&url, &[bad]).await.unwrap_err();
            assert!(
                matches!(err, InstallError::Network(ref msg) if msg.contains("非法")),
                "应拒绝非法 header {bad:?}，实际得到: {err:?}"
            );
        }
        srv.abort();
    }

    #[test]
    fn decode_chunked_rejects_integer_overflow_without_panic() {
        let err =
            decode_chunked_with_limit(b"ffffffffffffffff\r\nabc\r\n0\r\n\r\n", 1024).unwrap_err();
        assert!(matches!(err, InstallError::Network(_)));

        let max_hex = format!("{:x}\r\n0\r\n\r\n", usize::MAX);
        let err = decode_chunked_with_limit(max_hex.as_bytes(), 1024).unwrap_err();
        assert!(matches!(err, InstallError::Network(_)));
    }

    #[tokio::test]
    async fn rejects_oversized_http_response() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut buf = [0u8; 512];
            let _ = sock.read(&mut buf).await;
            let header = b"HTTP/1.1 200 OK\r\nConnection: close\r\n\r\n";
            let _ = sock.write_all(header).await;
            let chunk = vec![b'a'; 16 * 1024];
            loop {
                if sock.write_all(&chunk).await.is_err() {
                    break;
                }
            }
        });

        let client = DefaultHttpClient;
        let err = client
            .get_bytes_with_limit(&format!("http://{addr}/huge"), &[], 64 * 1024)
            .await
            .unwrap_err();
        assert!(
            matches!(err, InstallError::Network(ref msg) if msg.contains("上限")),
            "应拒绝超过大小上限的响应，实际得到: {err:?}"
        );
        srv.abort();
    }

    #[test]
    fn parses_curl_status_marker_accurately() {
        let (body, code) = parse_curl_status_marker(b"hello\nworld\n200");
        assert_eq!(body, b"hello\nworld");
        assert_eq!(code, Some(200));

        let (body, code) = parse_curl_status_marker(b"\n404");
        assert!(body.is_empty());
        assert_eq!(code, Some(404));

        let (body, code) = parse_curl_status_marker(b"https://x/404\n500");
        assert_eq!(body, b"https://x/404");
        assert_eq!(code, Some(500));

        let (body, code) = parse_curl_status_marker(b"raw-without-marker");
        assert_eq!(body, b"raw-without-marker");
        assert_eq!(code, None);
    }

    #[test]
    fn parse_and_validate_http_url_handles_ipv6_query_without_slash_and_rejects_bad_urls() {
        for bad in [
            "ftp://example.com/a",
            "https://user@example.com/a",
            "https://example.com\\evil/a",
            "https://[]/a",
            "https://[::1/a",
            "https://[not-ipv6]/a",
            "https://example.com:0/a",
            "https://example.com:99999/a",
            "https://example.com:abc/a",
            "https://example.com/a\n",
            "https://example.com/a b",
        ] {
            let err = parse_and_validate_http_url(bad, true).unwrap_err();
            assert!(
                matches!(err, InstallError::InvalidSpec(_)),
                "应拒绝非法 URL `{bad}`，实际得到: {err:?}"
            );
        }

        let no_slash_q = parse_and_validate_http_url("http://127.0.0.1:8080?a=1#frag", true).unwrap();
        assert_eq!(no_slash_q.connect_addr(), "127.0.0.1:8080");
        assert_eq!(no_slash_q.path_and_query, "/?a=1");

        let ipv6_no_port = parse_and_validate_http_url("http://[::1]/x", true).unwrap();
        assert_eq!(ipv6_no_port.connect_addr(), "[::1]:80");
        assert_eq!(ipv6_no_port.host_header(), "[::1]");

        let ipv6_expanded = parse_and_validate_http_url("http://[0:0:0:0:0:0:0:1]:80/y", true).unwrap();
        assert!(ipv6_no_port.same_origin(&ipv6_expanded));

        // 跨域或 HTTPS→HTTP 降级重定向应剥离 Authorization 与 Cookie
        let hdrs = [
            ("Authorization", "Bearer secret"),
            ("Cookie", "sid=abc"),
            ("Accept", "application/json"),
        ];
        let https_a = parse_and_validate_http_url("https://a.example.test/r", true).unwrap();
        let https_a_same = parse_and_validate_http_url("https://A.EXAMPLE.TEST:443/next", true).unwrap();
        let http_a_downgrade = parse_and_validate_http_url("http://a.example.test/next", true).unwrap();
        let https_b_cross = parse_and_validate_http_url("https://b.example.test/next", true).unwrap();

        assert_eq!(filter_redirect_headers(&hdrs, &https_a, &https_a_same).len(), 3);
        assert_eq!(
            filter_redirect_headers(&hdrs, &https_a, &http_a_downgrade),
            vec![("Accept", "application/json")]
        );
        assert_eq!(
            filter_redirect_headers(&hdrs, &https_a, &https_b_cross),
            vec![("Accept", "application/json")]
        );
    }

    #[tokio::test]
    async fn cross_origin_redirect_strips_authorization_and_cookie() {
        let target_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let target_addr = target_listener.local_addr().unwrap();
        let origin_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let origin_addr = origin_listener.local_addr().unwrap();

        let origin_srv = tokio::spawn(async move {
            let (mut sock, _) = origin_listener.accept().await.unwrap();
            let mut buf = [0u8; 1024];
            let _ = sock.read(&mut buf).await;
            let resp = format!(
                "HTTP/1.1 302 Found\r\nLocation: http://{target_addr}/final\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            );
            sock.write_all(resp.as_bytes()).await.unwrap();
        });

        let target_srv = tokio::spawn(async move {
            let (mut sock, _) = target_listener.accept().await.unwrap();
            let mut buf = [0u8; 2048];
            let n = sock.read(&mut buf).await.unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).to_string();
            let resp = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
            sock.write_all(resp.as_bytes()).await.unwrap();
            req
        });

        let client = DefaultHttpClient;
        let body = client
            .get_bytes(
                &format!("http://{origin_addr}/start"),
                &[
                    ("Authorization", "Bearer topsecret"),
                    ("Cookie", "session=xyz"),
                    ("X-Custom", "keep"),
                ],
            )
            .await
            .unwrap();
        assert_eq!(body, b"ok");
        let received_req = target_srv.await.unwrap();
        let req_lower = received_req.to_ascii_lowercase();
        assert!(!req_lower.contains("authorization:"), "跨域重定向不应携带 Authorization: {received_req}");
        assert!(!req_lower.contains("cookie:"), "跨域重定向不应携带 Cookie: {received_req}");
        assert!(req_lower.contains("x-custom: keep"), "非敏感头应保留: {received_req}");
        origin_srv.abort();
    }
}
