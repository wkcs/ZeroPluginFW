//! `zpf.source.http`：官方 HTTP(S) 目录清单与 `.zpk` 包搬运来源插件（06 章第 5 节）。
//!
//! 职责边界（06 章第 5.1 节）：
//! - 只负责按 `http://` 或 `https://` 拉取 `catalog.toml`、`.sig` 与 `.zpk` 字节，绝不承担任何信任判定职责；
//! - 插件自身**绝不监听任何网络端口**（严守 ADR-010）；
//! - `http://` 使用内置异步 HTTP/1.1 客户端（零外部重依赖，支持重定向与分块传输解码），`https://` 调用系统 `curl` 执行 TLS 传输。

pub mod bindings {
    include!(concat!(env!("OUT_DIR"), "/bindings.rs"));
}

use std::path::{Path, PathBuf};
use std::time::Duration;

use bindings::zpf_kernel::source::{self, Candidate, Fetched, KernelError, Source, SourceServer};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use zpf_pack::Catalog;
use zpf_sdk::prelude::*;

const MAX_REDIRECTS: usize = 5;
const HTTP_TIMEOUT: Duration = Duration::from_secs(30);

/// `zpf.source.http` 插件实例。
pub struct HttpSourcePlugin {
    server: SourceServer<HttpSourceHandler>,
}

struct HttpSourceHandler {
    cache_dir: PathBuf,
}

#[zpf_plugin(manifest = "zpf.toml")]
#[zpf_sdk::async_trait]
impl Plugin for HttpSourcePlugin {
    async fn init(ctx: &HostContext) -> Result<Self> {
        let mut attrs = source::register_attributes().to_vec();
        attrs.push(("schemes", "http,https"));
        ctx.register(source::INTERFACE, &attrs)?;
        let cache_dir =
            std::env::temp_dir().join(format!("zpf-http-source-{}", std::process::id()));
        let _ = std::fs::create_dir_all(&cache_dir);
        let server = source::serve_source(ctx, HttpSourceHandler { cache_dir });
        Ok(Self { server })
    }

    async fn invoke(&self, call: Call) -> Result<Reply> {
        self.server.dispatch(call).await
    }
}

#[zpf_sdk::async_trait]
impl Source for HttpSourceHandler {
    async fn schemes(&self) -> Result<Vec<String>> {
        Ok(vec!["http".to_string(), "https".to_string()])
    }

    async fn resolve(
        &self,
        spec: String,
    ) -> Result<zpf_codec::WitResult<Vec<Candidate>, KernelError>> {
        match resolve_http_catalog(&spec).await {
            Ok((cat, base_url)) => {
                let candidates = cat
                    .entries
                    .into_iter()
                    .filter(|e| !e.yanked)
                    .map(|e| Candidate {
                        name: e.name,
                        version: e.version.to_string(),
                        publisher: e.publisher,
                        locator: resolve_relative_url(&base_url, &e.locator),
                    })
                    .collect();
                Ok(zpf_codec::WitResult::Ok(candidates))
            }
            Err(msg) => Ok(zpf_codec::WitResult::Err(KernelError {
                code: 5,
                message: msg,
                details: None,
                retryable: true,
            })),
        }
    }

    async fn fetch(&self, c: Candidate) -> Result<zpf_codec::WitResult<Fetched, KernelError>> {
        match fetch_http_to_dir(&c.locator, &self.cache_dir).await {
            Ok((path, hash)) => Ok(zpf_codec::WitResult::Ok(Fetched {
                path: path.display().to_string(),
                hash,
            })),
            Err(msg) => Ok(zpf_codec::WitResult::Err(KernelError {
                code: 5,
                message: msg,
                details: None,
                retryable: true,
            })),
        }
    }
}

/// 从 `http(s)://.../catalog.toml` 拉取并解析目录清单（同时支持读取伴随的 `.sig`）。
pub async fn resolve_http_catalog(url: &str) -> std::result::Result<(Catalog, String), String> {
    let bytes = fetch_http_bytes(url).await?;
    let text = String::from_utf8(bytes).map_err(|e| format!("目录清单不是有效 UTF-8: {e}"))?;
    let cat = Catalog::parse(&text).map_err(|e| e.to_string())?;
    Ok((cat, url.to_string()))
}

/// 拉取远端字节，同时尝试拉取 `<url>.sig`（用于签名目录清单校验）。
pub async fn fetch_http_catalog_with_sig(
    url: &str,
) -> std::result::Result<(Vec<u8>, Option<String>), String> {
    let cat_bytes = fetch_http_bytes(url).await?;
    let sig_url = format!("{url}.sig");
    let sig = match fetch_http_bytes(&sig_url).await {
        Ok(b) => String::from_utf8(b).ok(),
        Err(_) => None,
    };
    Ok((cat_bytes, sig))
}

/// 将 `url` 下载到 `dest_dir` 下的临时文件并返回 `(文件路径, "blake3:<hex>")`。
pub async fn fetch_http_to_dir(
    url: &str,
    dest_dir: &Path,
) -> std::result::Result<(PathBuf, String), String> {
    std::fs::create_dir_all(dest_dir)
        .map_err(|e| format!("无法创建下载目录 {}: {e}", dest_dir.display()))?;
    let data = fetch_http_bytes(url).await?;
    let pkg_hash = zpf_pack::peek_zpk_pkg_hash(&data, &zpf_pack::UnpackLimits::default())
        .unwrap_or_else(|_| format!("blake3:{}", blake3::hash(&data).to_hex()));
    let file_stem = pkg_hash.strip_prefix("blake3:").unwrap_or("pkg");
    let dest = dest_dir.join(format!("{file_stem}.zpk"));
    std::fs::write(&dest, &data).map_err(|e| format!("写入下载文件失败: {e}"))?;
    Ok((dest, pkg_hash))
}

/// 获取 `http://` 或 `https://` 资源的完整字节体。
pub async fn fetch_http_bytes(url: &str) -> std::result::Result<Vec<u8>, String> {
    let mut current = url.to_string();
    for _ in 0..=MAX_REDIRECTS {
        if current.starts_with("http://") {
            match http11_get(&current).await? {
                HttpOutcome::Body(body) => return Ok(body),
                HttpOutcome::Redirect(loc) => {
                    current = resolve_relative_url(&current, &loc);
                }
            }
        } else if current.starts_with("https://") {
            return curl_get(&current).await;
        } else {
            return Err(format!("不支持的 HTTP 来源协议 `{current}`"));
        }
    }
    Err(format!(
        "HTTP 重定向次数超过上限 ({MAX_REDIRECTS}): `{url}`"
    ))
}

pub fn resolve_relative_url(base_url: &str, locator: &str) -> String {
    if locator.contains("://") || locator.starts_with("git+") || locator.starts_with("oci://") {
        return locator.to_string();
    }
    if let Some((prefix, _)) = base_url.rsplit_once('/') {
        format!("{prefix}/{}", locator.trim_start_matches('/'))
    } else {
        locator.to_string()
    }
}

enum HttpOutcome {
    Body(Vec<u8>),
    Redirect(String),
}

async fn http11_get(url: &str) -> std::result::Result<HttpOutcome, String> {
    let rest = url
        .strip_prefix("http://")
        .ok_or_else(|| format!("无效的 http URL: {url}"))?;
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    let connect_addr = if authority.contains(':') {
        authority.to_string()
    } else {
        format!("{authority}:80")
    };

    let mut stream = tokio::time::timeout(HTTP_TIMEOUT, TcpStream::connect(&connect_addr))
        .await
        .map_err(|_| format!("连接 {connect_addr} 超时"))?
        .map_err(|e| format!("连接 {connect_addr} 失败: {e}"))?;

    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {authority}\r\nConnection: close\r\nUser-Agent: zpf-source-http/1.0\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| format!("发送请求到 {url} 失败: {e}"))?;

    let mut raw = Vec::new();
    tokio::time::timeout(HTTP_TIMEOUT, stream.read_to_end(&mut raw))
        .await
        .map_err(|_| format!("读取 {url} 响应超时"))?
        .map_err(|e| format!("读取 {url} 响应失败: {e}"))?;

    let header_end = raw
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .ok_or_else(|| format!("{url} 返回了不完整的 HTTP 响应头"))?;
    let header_text = String::from_utf8_lossy(&raw[..header_end]);
    let body_raw = &raw[header_end + 4..];

    let mut lines = header_text.lines();
    let status_line = lines.next().unwrap_or_default();
    let status_code: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("无法解析 HTTP 状态行: `{status_line}`"))?;

    let mut location = None;
    let mut is_chunked = false;
    let mut content_length: Option<usize> = None;

    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let k_lower = k.trim().to_ascii_lowercase();
            let v_trim = v.trim();
            if k_lower == "location" {
                location = Some(v_trim.to_string());
            } else if k_lower == "transfer-encoding"
                && v_trim.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            } else if k_lower == "content-length" {
                content_length = v_trim.parse().ok();
            }
        }
    }

    if matches!(status_code, 301 | 302 | 303 | 307 | 308) {
        if let Some(loc) = location {
            return Ok(HttpOutcome::Redirect(loc));
        }
    }
    if !(200..300).contains(&status_code) {
        return Err(format!("HTTP 请求 `{url}` 返回状态码 {status_code}"));
    }

    let body = if is_chunked {
        decode_chunked(body_raw)?
    } else if let Some(len) = content_length {
        if body_raw.len() < len {
            return Err(format!(
                "HTTP 响应体截断：期望 {len} 字节，实际 {} 字节",
                body_raw.len()
            ));
        }
        body_raw[..len].to_vec()
    } else {
        body_raw.to_vec()
    };

    Ok(HttpOutcome::Body(body))
}

fn decode_chunked(mut input: &[u8]) -> std::result::Result<Vec<u8>, String> {
    let mut out = Vec::new();
    loop {
        let crlf = input
            .windows(2)
            .position(|w| w == b"\r\n")
            .ok_or_else(|| "无效的 chunked 响应长度行".to_string())?;
        let size_str = std::str::from_utf8(&input[..crlf])
            .map_err(|_| "chunk 长度行不是 ASCII".to_string())?
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let chunk_len = usize::from_str_radix(size_str, 16)
            .map_err(|_| format!("无效的十六进制 chunk 长度 `{size_str}`"))?;
        input = &input[crlf + 2..];
        if chunk_len == 0 {
            break;
        }
        if input.len() < chunk_len + 2 {
            return Err("chunked 数据体未完整结束".to_string());
        }
        out.extend_from_slice(&input[..chunk_len]);
        input = &input[chunk_len + 2..];
    }
    Ok(out)
}

async fn curl_get(url: &str) -> std::result::Result<Vec<u8>, String> {
    let output = tokio::process::Command::new("curl")
        .args(["-fsSL", "--max-time", "30", url])
        .output()
        .await
        .map_err(|e| format!("启动 `curl` 拉取 `{url}` 失败: {e}"))?;
    if !output.status.success() {
        return Err(format!(
            "`curl` 拉取 `{url}` 失败 ({}): {}",
            output.status,
            String::from_utf8_lossy(&output.stderr).trim()
        ));
    }
    Ok(output.stdout)
}

#[cfg(test)]
mod tests {
    use std::fs;
    use tokio::net::TcpListener;
    use zpf_pack::{
        pack_dir_to_zpk, sign_catalog_bytes, sign_zpk_in_place, verify_catalog_bytes, Catalog,
        LocalKeySigner, ROLE_PUBLISHER,
    };

    use super::*;

    #[tokio::test]
    async fn fetches_signed_catalog_and_zpk_over_local_http_server() {
        let tmp = tempfile::tempdir().unwrap();
        let pub_signer = LocalKeySigner::ephemeral();
        let maint_signer = LocalKeySigner::ephemeral();

        // 构造真实签名 .zpk 与签名 catalog.toml
        let pkg_src = tmp.path().join("pkg_src");
        fs::create_dir_all(pkg_src.join("artifacts")).unwrap();
        fs::write(pkg_src.join("artifacts/p.wasm"), b"\0asm\x01\0\0\0").unwrap();
        fs::write(
            pkg_src.join("zpf.toml"),
            format!(
                "schema = 1\n[plugin]\nname = \"demo.http\"\nversion = \"1.2.0\"\npublisher = {:?}\n\
                 [runtime]\nloader = \"wasm\"\nentry = \"artifacts/p.wasm\"\n",
                pub_signer.public_key()
            ),
        )
        .unwrap();

        let mirror_dir = tmp.path().join("mirror");
        fs::create_dir_all(&mirror_dir).unwrap();
        let zpk_file = mirror_dir.join("demo.http-1.2.0.zpk");
        let expected_hash = pack_dir_to_zpk(&pkg_src, &zpk_file, 3, None).unwrap();
        sign_zpk_in_place(
            &zpk_file,
            &pub_signer,
            ROLE_PUBLISHER,
            "2026-12-04T00:00:00Z",
            3,
        )
        .unwrap();

        let cat = Catalog::build_from_zpk_dir(
            &mirror_dir,
            maint_signer.public_key(),
            "2026-12-04T00:00:00Z",
            None,
        )
        .unwrap();
        let cat_toml = cat.to_toml_string();
        let sig_toml =
            sign_catalog_bytes(cat_toml.as_bytes(), &maint_signer, "2026-12-04T00:00:00Z").unwrap();
        fs::write(mirror_dir.join("catalog.toml"), &cat_toml).unwrap();
        fs::write(mirror_dir.join("catalog.toml.sig"), &sig_toml).unwrap();

        // 仅在 #[cfg(test)] 中启动一次性本地回环 HTTP 静态文件模拟源
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let serve_root = mirror_dir.clone();
        let srv = tokio::spawn(async move {
            loop {
                let Ok((mut sock, _)) = listener.accept().await else {
                    break;
                };
                let root = serve_root.clone();
                tokio::spawn(async move {
                    let mut buf = [0u8; 2048];
                    let n = sock.read(&mut buf).await.unwrap_or(0);
                    let req = String::from_utf8_lossy(&buf[..n]);
                    let path = req
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("/")
                        .trim_start_matches('/');
                    let file_path = root.join(path);
                    if let Ok(body) = fs::read(&file_path) {
                        let hdr = format!(
                            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                            body.len()
                        );
                        let _ = sock.write_all(hdr.as_bytes()).await;
                        let _ = sock.write_all(&body).await;
                    } else {
                        let _ = sock
                            .write_all(b"HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
                            .await;
                    }
                });
            }
        });

        let cat_url = format!("http://{addr}/catalog.toml");
        let (cat_bytes, sig_opt) = fetch_http_catalog_with_sig(&cat_url).await.unwrap();
        let (verified_cat, _) =
            verify_catalog_bytes(&cat_bytes, sig_opt.as_deref().unwrap(), None).unwrap();
        assert_eq!(verified_cat.entries.len(), 1);
        assert_eq!(verified_cat.entries[0].hash, expected_hash);

        let handler = HttpSourceHandler {
            cache_dir: tmp.path().join("dl"),
        };
        let zpf_codec::WitResult::Ok(cands) = handler.resolve(cat_url).await.unwrap() else {
            panic!("resolve failed");
        };
        assert_eq!(cands.len(), 1);
        let zpf_codec::WitResult::Ok(fetched) = handler.fetch(cands[0].clone()).await.unwrap()
        else {
            panic!("fetch failed");
        };
        assert!(Path::new(&fetched.path).is_file());
        // 验证下载下来的 .zpk 通过完整验签解包
        let dl_bytes = fs::read(&fetched.path).unwrap();
        let verified_pkg = zpf_pack::verify_and_unpack_zpk(
            &dl_bytes,
            &tmp.path().join("unpacked"),
            &zpf_pack::UnpackLimits::default(),
            None,
        )
        .unwrap();
        assert_eq!(verified_pkg.pkg_hash, expected_hash);

        srv.abort();
    }
}
