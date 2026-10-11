//! ADR-004 预研插件（生态兼容性）：用 `reqwest` 发 HTTP GET 的插件，用真实的 `#[zpf_plugin]` 与 SDK 实现，
//! 对 SDK 与 reqwest **没有任何改造**。
//!
//! # 安全约束
//!
//! `fetch` 只允许访问 `127.0.0.1`，其他一切主机在**发出任何网络请求之前**就被拒绝（见 [`check_url`]）：
//!
//! - 只接受 `http`（没有 TLS）、主机必须是 IPv4 字面量 `127.0.0.1`，拒绝域名（包括 `localhost`）、`::1`、其他回环地址；
//! - 拒绝带用户名、密码的 URL（`http://127.0.0.1@evil.example/` 的真实主机是 `evil.example`，由 URL 解析器给出的主机判断）；
//! - 客户端**不跟随重定向**（否则回环服务器可以把请求重定向到外部主机）；
//! - 客户端**不使用代理**（`no_proxy`，否则环境变量里的 `HTTP_PROXY` 会让请求绕道到非回环地址）。
//!
//! # 方法
//!
//! | 方法 | 载荷 | 行为 |
//! |------|------|------|
//! | `fetch` | URL（UTF-8） | 校验后用 reqwest GET，成功（2xx）返回响应体（`Raw`），否则返回错误 |
//! | `echo` | 任意 | 原样返回，用于内存测量 |
//! | `static_addr` | 忽略 | 返回本动态库内一个静态变量的地址（十进制），用来证明多份拷贝是独立的映像（与 `spike-echo` 一致） |
//! | `probe` | 忽略 | 返回 `thread=<线程名>;tokio_context=<处理函数里 Handle::try_current 是否成功>` |
//!
//! 启用 `zpf_export` 时额外导出 C 函数 `spike_fetch_has_tokio_context`，
//! 供测试从**宿主线程**探测动态库里那份 tokio 有没有运行时上下文。

use std::time::Duration;

use reqwest::redirect::Policy;
use reqwest::{Client, Url};
use zpf_sdk::prelude::*;

/// 用来取地址的静态变量：每个被装入的动态库映像各有一份（见 `static_addr` 方法）。
static MARKER: u8 = 0;

/// 唯一允许访问的主机。
pub const ALLOWED_HOST: &str = "127.0.0.1";

/// 校验 URL：只允许 `http://127.0.0.1[:端口]/...`。返回解析后的 URL，或者拒绝原因。
///
/// 这是 `fetch` 发出请求之前的唯一入口，纯函数，不做任何网络访问。
pub fn check_url(raw: &str) -> std::result::Result<Url, String> {
    let url = Url::parse(raw).map_err(|e| format!("URL 无法解析: {e}"))?;
    if url.scheme() != "http" {
        return Err(format!("只允许 http，实际是 {}", url.scheme()));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err("不允许在 URL 中携带用户名或密码".to_string());
    }
    // 用 URL 解析器规范化之后的主机判断：必须是 IPv4 字面量 127.0.0.1（域名、IPv6、其他地址一律拒绝）
    let host = url.host_str().unwrap_or_default();
    match host.parse::<std::net::Ipv4Addr>() {
        Ok(addr) if addr == std::net::Ipv4Addr::LOCALHOST => Ok(url),
        _ => Err(format!("只允许访问 {ALLOWED_HOST}，实际主机是 `{host}`")),
    }
}

/// 使用 reqwest 的插件。
pub struct SpikeFetch {
    client: Client,
}

#[zpf_plugin]
#[async_trait::async_trait]
impl Plugin for SpikeFetch {
    async fn init(ctx: &HostContext) -> Result<Self> {
        ctx.register("spike.echo/echo@1.0.0", &[])?;
        let client = Client::builder()
            // 不跟随重定向、不使用代理：见模块文档
            .redirect(Policy::none())
            .no_proxy()
            .timeout(Duration::from_secs(5))
            .build()
            .map_err(|e| Error::internal(format!("创建 HTTP 客户端失败: {e}")))?;
        Ok(SpikeFetch { client })
    }

    async fn invoke(&self, call: Call) -> Result<Reply> {
        match call.method.as_str() {
            "fetch" => {
                let raw = std::str::from_utf8(&call.payload)
                    .map_err(|_| Error::invalid_argument("fetch 的载荷必须是 UTF-8 的 URL"))?;
                let url = check_url(raw).map_err(|why| {
                    Error::new(ErrorCode::PermissionDenied, format!("拒绝访问: {why}"))
                })?;
                let response = self
                    .client
                    .get(url)
                    .send()
                    .await
                    .map_err(|e| Error::unavailable(format!("请求失败: {e}")))?;
                let status = response.status();
                if !status.is_success() {
                    return Err(Error::unavailable(format!("响应状态 {status}")));
                }
                let body = response
                    .bytes()
                    .await
                    .map_err(|e| Error::unavailable(format!("读取响应体失败: {e}")))?;
                Ok(Reply::new(body, Codec::Raw))
            }
            "echo" => Ok(Reply::new(call.payload, call.codec)),
            "static_addr" => {
                let addr = std::ptr::addr_of!(MARKER) as usize;
                Ok(Reply::new(addr.to_string(), Codec::Raw))
            }
            "probe" => {
                let thread = std::thread::current().name().unwrap_or("").to_string();
                let in_context = tokio::runtime::Handle::try_current().is_ok();
                Ok(Reply::new(
                    format!("thread={thread};tokio_context={in_context}"),
                    Codec::Raw,
                ))
            }
            other => Err(Error::invalid_argument(format!("方法不存在: {other}"))),
        }
    }
}

/// 调用线程上，**本动态库里那份 tokio** 是否有运行时上下文（`1` 有，`0` 没有）。
///
/// 测试在宿主的 tokio 运行时线程里调用它：宿主那份 tokio 有上下文，这里应当得到 `0`，
/// 这就是“宿主的 tokio 与插件的 tokio 是两份”的直接证据。
#[cfg(feature = "zpf_export")]
#[no_mangle]
pub extern "C" fn spike_fetch_has_tokio_context() -> u32 {
    u32::from(tokio::runtime::Handle::try_current().is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn 回环地址被接受() {
        for ok in [
            "http://127.0.0.1/",
            "http://127.0.0.1:8080/a/b?c=d",
            "http://127.0.0.1:1/",
        ] {
            assert!(check_url(ok).is_ok(), "{ok}");
        }
    }

    #[test]
    fn 非_127_0_0_1_的主机全部被拒绝() {
        for bad in [
            "http://example.com/",
            "http://localhost/",
            "http://localhost:8080/",
            "http://127.0.0.2/",
            "http://127.0.0.1.example.com/",
            "http://[::1]/",
            "http://0.0.0.0/",
            "http://192.0.2.1/",
            "http://10.0.0.1/",
            "http://169.254.169.254/",
            // 用户信息欺骗：真实主机是 evil.example
            "http://127.0.0.1@evil.example/",
            "http://127.0.0.1:80@evil.example/",
            // 带凭据
            "http://user:pw@127.0.0.1/",
            "http://user@127.0.0.1/",
            // 非 http
            "https://127.0.0.1/",
            "ftp://127.0.0.1/",
            "file:///etc/passwd",
            // 无法解析
            "",
            "127.0.0.1",
            "//127.0.0.1/",
            "http:///",
        ] {
            assert!(check_url(bad).is_err(), "应当拒绝: {bad:?}");
        }
    }

    #[test]
    fn 十六进制与十进制写法按解析后的主机判断() {
        // URL 解析器会把 `0x7f.1` 规范化成 127.0.0.1：它确实是 127.0.0.1，允许；
        // 规范化成其他地址的写法必须被拒绝
        assert!(check_url("http://0x7f.0.0.1/").is_ok());
        assert!(check_url("http://2130706433/").is_ok());
        assert!(check_url("http://0x7f000002/").is_err());
        assert!(check_url("http://3232235777/").is_err());
    }
}
