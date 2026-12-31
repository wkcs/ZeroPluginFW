//! 轻量出站 HTTP(S) 客户端抽象（零常驻监听端口，严守 ADR-010）。

use std::time::Duration;

use async_trait::async_trait;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

use crate::error::{InstallError, Result};

const MAX_REDIRECTS: usize = 5;
const HTTP_TIMEOUT: Duration = Duration::from_secs(30);
/// 响应体与原始 HTTP 响应的硬上限（128 MiB），防止无限响应导致 OOM。
const MAX_RESPONSE_BYTES: usize = 128 * 1024 * 1024;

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

/// 校验请求头键值，拒绝空键以及包含 `\r`/`\n`/`\0` 的输入以防 CRLF 注入。
fn validate_headers(headers: &[(&str, &str)]) -> Result<()> {
    for (k, v) in headers {
        if k.is_empty()
            || k.bytes()
                .any(|b| matches!(b, b'\r' | b'\n' | b'\0' | b':' | b' ' | b'\t'))
        {
            return Err(InstallError::Network(format!(
                "非法 HTTP 请求头名称（可能存在 CRLF 注入）: `{k:?}`"
            )));
        }
        if v.bytes().any(|b| matches!(b, b'\r' | b'\n' | b'\0')) {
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
            let authority_end = after_scheme.find('/').unwrap_or(after_scheme.len());
            return format!("{}{loc}", &base_url[..scheme_end + 3 + authority_end]);
        }
    }
    if let Some((prefix, _)) = base_url.rsplit_once('/') {
        format!("{prefix}/{loc}")
    } else {
        loc.to_string()
    }
}

fn decode_chunked(body: &[u8]) -> Result<Vec<u8>> {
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
        cursor += rel_crlf + 2;
        if size == 0 {
            break;
        }
        if cursor + size > body.len() {
            return Err(InstallError::Network("chunked 响应数据被截断".into()));
        }
        if out.len().saturating_add(size) > MAX_RESPONSE_BYTES {
            return Err(InstallError::Network(format!(
                "HTTP 响应超过大小上限 {MAX_RESPONSE_BYTES} 字节"
            )));
        }
        out.extend_from_slice(&body[cursor..cursor + size]);
        cursor += size;
        if body[cursor..].starts_with(b"\r\n") {
            cursor += 2;
        }
    }
    Ok(out)
}

async fn http11_get(url: &str, headers: &[(&str, &str)]) -> Result<HttpOutcome> {
    validate_headers(headers)?;
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| InstallError::Network(format!("无效 http URL: {url}")))?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.is_empty()
        || authority
            .bytes()
            .any(|b| matches!(b, b'\r' | b'\n' | b'\0' | b' '))
        || path
            .bytes()
            .any(|b| matches!(b, b'\r' | b'\n' | b'\0' | b' '))
    {
        return Err(InstallError::Network(format!("无效 http URL: {url}")));
    }
    let connect_addr = if authority.contains(':') {
        authority.to_string()
    } else {
        format!("{authority}:80")
    };
    let mut stream = tokio::time::timeout(HTTP_TIMEOUT, TcpStream::connect(&connect_addr))
        .await
        .map_err(|_| InstallError::Network(format!("连接 {connect_addr} 超时")))?
        .map_err(|e| InstallError::Network(format!("连接 {connect_addr} 失败: {e}")))?;

    let mut req = format!(
        "GET {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\nUser-Agent: zpf-installer/2.0\r\n"
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| InstallError::Network(format!("发送请求失败: {e}")))?;

    let mut raw = Vec::new();
    let limit = (MAX_RESPONSE_BYTES as u64).saturating_add(1);
    tokio::time::timeout(HTTP_TIMEOUT, stream.take(limit).read_to_end(&mut raw))
        .await
        .map_err(|_| InstallError::Network(format!("读取响应超时: {url}")))?
        .map_err(|e| InstallError::Network(format!("读取响应失败: {e}")))?;
    if raw.len() > MAX_RESPONSE_BYTES {
        return Err(InstallError::Network(format!(
            "HTTP 响应超过大小上限 {MAX_RESPONSE_BYTES} 字节: {url}"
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
        decode_chunked(body_raw)?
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

async fn curl_get(url: &str, headers: &[(&str, &str)]) -> Result<Vec<u8>> {
    validate_headers(headers)?;
    let mut cmd = tokio::process::Command::new("curl");
    cmd.arg("-fsSL")
        .arg("--max-redirs")
        .arg(MAX_REDIRECTS.to_string())
        .arg("--max-time")
        .arg(HTTP_TIMEOUT.as_secs().to_string())
        .arg("-w")
        .arg("\n%{http_code}");
    for (k, v) in headers {
        cmd.arg("-H").arg(format!("{k}: {v}"));
    }
    cmd.arg("--").arg(url);
    #[cfg(windows)]
    {
        // Release 版桌面端无控制台，禁止子进程弹出黑色命令行窗口
        cmd.creation_flags(0x0800_0000);
    }
    let out = cmd
        .output()
        .await
        .map_err(|e| InstallError::Network(format!("调用 curl 请求 `{url}` 失败: {e}")))?;
    let (body, status_code) = parse_curl_status_marker(&out.stdout);
    if !out.status.success() {
        if status_code == Some(404) {
            return Err(InstallError::NotFound(url.to_string()));
        }
        let stderr = String::from_utf8_lossy(&out.stderr);
        if let Some(code) = status_code.filter(|&c| c > 0) {
            return Err(InstallError::Network(format!(
                "curl 下载 `{url}` 失败 (HTTP {code}): {}",
                stderr.trim()
            )));
        }
        return Err(InstallError::Network(format!(
            "curl 下载 `{url}` 失败: {}",
            stderr.trim()
        )));
    }
    if body.len() > MAX_RESPONSE_BYTES {
        return Err(InstallError::Network(format!(
            "HTTP 响应超过大小上限 {MAX_RESPONSE_BYTES} 字节: {url}"
        )));
    }
    Ok(body)
}

#[async_trait]
impl HttpClient for DefaultHttpClient {
    async fn get_bytes(&self, url: &str, headers: &[(&str, &str)]) -> Result<Vec<u8>> {
        validate_headers(headers)?;
        let mut current = url.to_string();
        for _ in 0..=MAX_REDIRECTS {
            if current.starts_with("http://") {
                match http11_get(&current, headers).await? {
                    HttpOutcome::Body(body) => return Ok(body),
                    HttpOutcome::Redirect(loc) => current = resolve_relative_url(&current, &loc),
                }
            } else if current.starts_with("https://") {
                return curl_get(&current, headers).await;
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
            ("X-Test", "bad\nvalue"),
            ("X-Test", "bad\0value"),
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
            let chunk = vec![b'a'; 64 * 1024];
            loop {
                if sock.write_all(&chunk).await.is_err() {
                    break;
                }
            }
        });

        let client = DefaultHttpClient;
        let err = client
            .get_bytes(&format!("http://{addr}/huge"), &[])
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
}
