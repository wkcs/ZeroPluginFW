//! `zpf.loopback` 宿主侧插件工厂与服务实例实现（ADR-021）。

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use async_trait::async_trait;
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use zpf_codec::serde_support::{from_slice, to_vec};
use zpf_codec::{HandleIndex, WitResult};
use zpf_kernel::error::{ErrorCode, Result, ZpfError};
use zpf_kernel::host::{HostCtx, PluginFactory};
use zpf_kernel::instance::{Call, Codec, Instance, Reply};
use zpf_kernel::kernel::PluginSpec;
use zpf_kernel::loopback::LoopbackApprovalRequest;
use zpf_kernel::manifest::Manifest;
use zpf_kernel::router::RELEASE_METHOD;
use zpf_kernel::security::SecurityMode;
use zpf_kernel::stream::StreamEnd;

use crate::bindings::zpf_loopback::redirect::{self, CaptureRequest, Captured};
use crate::http::{
    open_capture, validate_bind_host, validate_path, validate_timeout_ms, ActiveSlotGuard,
    AuditCallback, CaptureSession, MAX_SUCCESS_HTML_LEN, MAX_TIMEOUT_MS,
};

/// 默认同时允许的活跃回环监听上限。
pub const DEFAULT_MAX_ACTIVE_CAPTURES: usize = 8;

/// 官方 `zpf.loopback` 清单原文。
pub const MANIFEST_TOML: &str = include_str!("../zpf.toml");

/// `zpf.loopback` 插件配置。
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LoopbackConfig {
    /// 未指定 `bind_host` 时的默认回环地址（仅允许 `"127.0.0.1"` 或 `"::1"`）。
    #[serde(default = "default_bind_host")]
    pub default_bind_host: String,
    /// 服务端允许的单次捕获最大超时毫秒数（须在 `1..=MAX_TIMEOUT_MS` 之间）。
    #[serde(default = "default_max_timeout_ms")]
    pub max_timeout_ms: u64,
    /// 允许同时打开的最大活跃回环会话数。
    #[serde(default = "default_max_active_captures")]
    pub max_active_captures: usize,
}

fn default_bind_host() -> String {
    "127.0.0.1".to_string()
}

fn default_max_timeout_ms() -> u64 {
    MAX_TIMEOUT_MS
}

fn default_max_active_captures() -> usize {
    DEFAULT_MAX_ACTIVE_CAPTURES
}

impl Default for LoopbackConfig {
    fn default() -> Self {
        Self {
            default_bind_host: default_bind_host(),
            max_timeout_ms: default_max_timeout_ms(),
            max_active_captures: default_max_active_captures(),
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(crate = "::zpf_codec::serde")]
struct OpenArgs {
    #[serde(rename = "req")]
    req: CaptureRequest,
}

#[derive(Debug, Deserialize)]
#[serde(crate = "::zpf_codec::serde")]
struct EmptyArgs {}

/// 构造默认配置的官方 `zpf.loopback` 宿主侧 [`PluginSpec`]。
pub fn plugin_spec() -> Result<PluginSpec> {
    plugin_spec_with_config(LoopbackConfig::default())
}

/// 构造带自定义 [`LoopbackConfig`] 的官方 `zpf.loopback` 宿主侧 [`PluginSpec`]。
///
/// 必须通过 `.with_loopback_provider()` 显式授予宿主侧提供者能力位，
/// 否则内核会拒绝该插件调用回环门禁、读取安全模式或写入回环审计。
pub fn plugin_spec_with_config(cfg: LoopbackConfig) -> Result<PluginSpec> {
    let manifest = Manifest::parse(MANIFEST_TOML, "plugins/zpf.loopback/zpf.toml")
        .map_err(|e| ZpfError::new(ErrorCode::InvalidArgument, e.to_string()))?;
    let cfg_toml = toml::to_string(&cfg)
        .map_err(|e| ZpfError::new(ErrorCode::InvalidArgument, format!("序列化配置失败: {e}")))?;
    Ok(PluginSpec::new(manifest, Arc::new(LoopbackFactory))
        .with_config(Bytes::from(cfg_toml))
        .with_loopback_provider())
}

/// 净化写入审计日志的标识符令牌（仅保留 `[A-Za-z0-9._-]`，其余替换为 `_`），防审计注入。
fn sanitize_audit_token(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-') {
                c
            } else {
                '_'
            }
        })
        .collect()
}

struct LoopbackFactory;

#[async_trait]
impl PluginFactory for LoopbackFactory {
    async fn create(&self, host: HostCtx) -> Result<Arc<dyn Instance>> {
        Ok(Arc::new(LoopbackInstance {
            host,
            runtime_cfg: Mutex::new(RuntimeConfig {
                default_bind_ip: IpAddr::V4(Ipv4Addr::LOCALHOST),
                max_timeout_ms: MAX_TIMEOUT_MS,
                max_active_captures: DEFAULT_MAX_ACTIVE_CAPTURES,
            }),
            next_token: AtomicU64::new(1),
            active_count: Arc::new(AtomicUsize::new(0)),
            sessions: Mutex::new(HashMap::new()),
        }))
    }
}

#[derive(Clone, Copy)]
struct RuntimeConfig {
    default_bind_ip: IpAddr,
    max_timeout_ms: u64,
    max_active_captures: usize,
}

struct LoopbackInstance {
    host: HostCtx,
    runtime_cfg: Mutex<RuntimeConfig>,
    next_token: AtomicU64,
    active_count: Arc<AtomicUsize>,
    sessions: Mutex<HashMap<u64, Arc<CaptureSession>>>,
}

impl LoopbackInstance {
    fn emit_audit(&self, detail: String) {
        if let Err(e) = self.host.emit_loopback_audit(detail) {
            tracing::warn!("写入回环审计事件失败: {e}");
        }
    }

    fn runtime_config(&self) -> RuntimeConfig {
        *self
            .runtime_cfg
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
    }

    fn encode_cbor<T: zpf_codec::serde::Serialize>(val: &T) -> Result<Bytes> {
        to_vec(val)
            .map(Bytes::from)
            .map_err(|e| ZpfError::new(ErrorCode::Internal, format!("编码 CBOR 应答失败: {e}")))
    }

    fn decode_empty(payload: &[u8]) -> Result<()> {
        if payload.is_empty() {
            return Ok(());
        }
        let _: EmptyArgs = from_slice(payload)
            .map_err(|e| ZpfError::new(ErrorCode::InvalidArgument, format!("参数解码失败: {e}")))?;
        Ok(())
    }

    async fn handle_open(&self, call: Call) -> Result<Reply> {
        let caller_id = call.meta.caller.clone().ok_or_else(|| {
            ZpfError::new(
                ErrorCode::PermissionDenied,
                "调用 zpf.loopback/redirect.open 缺少不可伪造调用方身份",
            )
        })?;
        // 在任何参数校验与审计前读取内核生效安全模式，同时确认宿主侧提供者能力位有效
        let mode_label = self.host.loopback_security_mode()?;
        let caller_plugin = caller_id.name.clone();
        let safe_caller = sanitize_audit_token(&caller_plugin);
        let args: OpenArgs = from_slice(&call.payload).map_err(|e| {
            ZpfError::new(
                ErrorCode::InvalidArgument,
                format!("解码 open 参数失败: {e}"),
            )
        })?;

        let cfg = self.runtime_config();
        let bind_ip = match args.req.bind_host.as_deref() {
            None => cfg.default_bind_ip,
            Some(raw) => match validate_bind_host(Some(raw)) {
                Ok(ip) => ip,
                Err(msg) => {
                    // 未通过校验的 bind 与尚未校验的 path 一律以 <invalid> 占位，严禁回显原始输入
                    self.emit_audit(format!(
                        "action=rejected caller={safe_caller} mode={mode_label} bind=<invalid> path=<invalid> reason=non_loopback_bind_host"
                    ));
                    return Ok(Reply {
                        payload: Self::encode_cbor(&WitResult::<HandleIndex, String>::Err(msg))?,
                        codec: Codec::Cbor,
                        handles: Vec::new(),
                    });
                }
            },
        };
        let path = match validate_path(&args.req.path) {
            Ok(p) => p.to_string(),
            Err(msg) => {
                // 未通过校验的 path 可能携带查询参数或控制字符，必须使用 <invalid> 占位脱敏
                self.emit_audit(format!(
                    "action=rejected caller={safe_caller} mode={mode_label} bind={bind_ip} path=<invalid> reason=invalid_path"
                ));
                return Ok(Reply {
                    payload: Self::encode_cbor(&WitResult::<HandleIndex, String>::Err(msg))?,
                    codec: Codec::Cbor,
                    handles: Vec::new(),
                });
            }
        };
        let timeout_ms = match validate_timeout_ms(args.req.timeout_ms, cfg.max_timeout_ms) {
            Ok(ms) => ms,
            Err(msg) => {
                self.emit_audit(format!(
                    "action=rejected caller={safe_caller} mode={mode_label} bind={bind_ip} path={path} reason=invalid_timeout"
                ));
                return Ok(Reply {
                    payload: Self::encode_cbor(&WitResult::<HandleIndex, String>::Err(msg))?,
                    codec: Codec::Cbor,
                    handles: Vec::new(),
                });
            }
        };
        if args
            .req
            .success_html
            .as_deref()
            .is_some_and(|h| h.len() > MAX_SUCCESS_HTML_LEN)
        {
            let msg = format!("success-html 长度超出上限 {MAX_SUCCESS_HTML_LEN} 字节");
            self.emit_audit(format!(
                "action=rejected caller={safe_caller} mode={mode_label} bind={bind_ip} path={path} reason=success_html_too_large"
            ));
            return Ok(Reply {
                payload: Self::encode_cbor(&WitResult::<HandleIndex, String>::Err(msg))?,
                codec: Codec::Cbor,
                handles: Vec::new(),
            });
        }

        let approval_req = LoopbackApprovalRequest {
            caller_plugin: caller_plugin.clone(),
            caller_id,
            origin: call.meta.origin.clone(),
            bind_host: bind_ip.to_string(),
            path: path.clone(),
            timeout_ms,
            // 内核控制器仍会强制覆写为真实模式，此处仅按 mode_label 填入一致初值；未知标签 fail-closed
            security_mode: match mode_label {
                "strict" => SecurityMode::Strict,
                "permissive" => SecurityMode::Permissive,
                "dev" => SecurityMode::Dev,
                _ => {
                    return Err(ZpfError::new(
                        ErrorCode::Internal,
                        format!("未知的安全模式标签 `{mode_label}`"),
                    ));
                }
            },
        };
        self.host.authorize_loopback_capture(&approval_req).await?;

        // 有意先完成安全门禁鉴权再占用并发槽位，防止未批准调用方探测活跃会话并发配额。
        let Some(slot_guard) =
            ActiveSlotGuard::try_acquire(&self.active_count, cfg.max_active_captures)
        else {
            let msg = format!(
                "同时活跃的一次性回环捕获数量已达上限 {}",
                cfg.max_active_captures
            );
            self.emit_audit(format!(
                "action=rejected caller={safe_caller} mode={mode_label} bind={bind_ip} path={path} reason=concurrency_limit"
            ));
            return Ok(Reply {
                payload: Self::encode_cbor(&WitResult::<HandleIndex, String>::Err(msg))?,
                codec: Codec::Cbor,
                handles: Vec::new(),
            });
        };

        let host_for_audit = self.host.clone();
        let audit_cb: AuditCallback = Arc::new(move |detail| {
            if let Err(e) = host_for_audit.emit_loopback_audit(detail) {
                tracing::warn!("写入回环审计事件失败: {e}");
            }
        });

        let session = match open_capture(
            caller_plugin,
            mode_label,
            bind_ip,
            path.clone(),
            timeout_ms,
            args.req.success_html,
            slot_guard,
            audit_cb,
        )
        .await
        {
            Ok(s) => s,
            Err(msg) => {
                self.emit_audit(format!(
                    "action=rejected caller={safe_caller} mode={mode_label} bind={bind_ip} path={path} reason=bind_failed"
                ));
                return Ok(Reply {
                    payload: Self::encode_cbor(&WitResult::<HandleIndex, String>::Err(msg))?,
                    codec: Codec::Cbor,
                    handles: Vec::new(),
                });
            }
        };

        let token = self.next_token.fetch_add(1, Ordering::Relaxed);
        let handle_ref = match self.host.register_anonymous(token) {
            Ok(h) => h,
            Err(e) => {
                // 登记匿名句柄失败时立即取消并丢弃会话，确保零端口与槽位泄漏
                session.cancel();
                drop(session);
                return Err(e);
            }
        };

        self.sessions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert(token, session);

        let payload = Self::encode_cbor(&WitResult::<HandleIndex, String>::Ok(HandleIndex(0)))?;
        Ok(Reply {
            payload,
            codec: Codec::Cbor,
            handles: vec![handle_ref.0],
        })
    }
}

#[async_trait]
impl Instance for LoopbackInstance {
    async fn init(&self, config: Bytes) -> Result<()> {
        let cfg: LoopbackConfig = if config.is_empty() {
            LoopbackConfig::default()
        } else {
            let text = std::str::from_utf8(&config).map_err(|e| {
                ZpfError::new(ErrorCode::InvalidArgument, format!("配置非 UTF-8: {e}"))
            })?;
            toml::from_str(text).map_err(|e| {
                ZpfError::new(
                    ErrorCode::InvalidArgument,
                    format!("zpf.loopback 配置解析失败: {e}"),
                )
            })?
        };
        let default_bind_ip = validate_bind_host(Some(&cfg.default_bind_host))
            .map_err(|m| ZpfError::new(ErrorCode::InvalidArgument, m))?;
        if cfg.max_timeout_ms == 0 || cfg.max_timeout_ms > MAX_TIMEOUT_MS {
            return Err(ZpfError::new(
                ErrorCode::InvalidArgument,
                format!("max_timeout_ms 必须在 1..={MAX_TIMEOUT_MS} 之间"),
            ));
        }
        if cfg.max_active_captures == 0 {
            return Err(ZpfError::new(
                ErrorCode::InvalidArgument,
                "max_active_captures 必须大于 0",
            ));
        }
        *self
            .runtime_cfg
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = RuntimeConfig {
            default_bind_ip,
            max_timeout_ms: cfg.max_timeout_ms,
            max_active_captures: cfg.max_active_captures,
        };

        self.host
            .register(redirect::INTERFACE, &redirect::register_attributes())?;
        Ok(())
    }

    async fn start(&self) -> Result<()> {
        Ok(())
    }

    async fn stop(&self) -> Result<()> {
        let active: Vec<Arc<CaptureSession>> = self
            .sessions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .drain()
            .map(|(_, s)| s)
            .collect();
        for session in active {
            session.cancel();
        }
        Ok(())
    }

    async fn invoke(&self, call: Call) -> Result<Reply> {
        if call.object_id == 0 {
            return match call.method.as_str() {
                "open" => self.handle_open(call).await,
                other => Err(ZpfError::new(
                    ErrorCode::InvalidArgument,
                    format!("zpf.loopback/redirect 不存在方法 `{other}`"),
                )),
            };
        }

        if call.method == RELEASE_METHOD {
            let removed = self
                .sessions
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .remove(&call.object_id);
            if let Some(session) = removed {
                session.cancel();
            }
            return Ok(Reply {
                payload: Self::encode_cbor(&())?,
                codec: Codec::Cbor,
                handles: Vec::new(),
            });
        }

        let session = self
            .sessions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .get(&call.object_id)
            .cloned()
            .ok_or_else(|| {
                ZpfError::new(ErrorCode::InvalidArgument, "回环捕获对象不存在或已释放")
            })?;

        match call.method.as_str() {
            "capture.redirect-uri" => {
                Self::decode_empty(&call.payload)?;
                Ok(Reply {
                    payload: Self::encode_cbor(&session.redirect_uri())?,
                    codec: Codec::Cbor,
                    handles: Vec::new(),
                })
            }
            "capture.wait" => {
                Self::decode_empty(&call.payload)?;
                let res = match session.wait_once().await {
                    Ok(query) => WitResult::Ok(Captured { query }),
                    Err(msg) => WitResult::Err(msg),
                };
                Ok(Reply {
                    payload: Self::encode_cbor(&res)?,
                    codec: Codec::Cbor,
                    handles: Vec::new(),
                })
            }
            other => Err(ZpfError::new(
                ErrorCode::InvalidArgument,
                format!("capture 资源不存在方法 `{other}`"),
            )),
        }
    }

    async fn open_stream(&self, _call: Call, _end: StreamEnd) -> Result<()> {
        Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            "zpf.loopback/redirect 不提供流方法",
        ))
    }
}

#[cfg(test)]
mod tests {
    use std::io::ErrorKind;
    use std::net::SocketAddr;
    use std::path::Path;
    use std::sync::{Arc, Mutex};
    use std::time::Duration;

    use async_trait::async_trait;
    use bytes::Bytes;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;
    use zpf_codec::serde_support::{from_slice, to_vec};
    use zpf_codec::WitResult;
    use zpf_contract_kernel::DirContractRegistry;
    use zpf_kernel::error::{ErrorCode, Result};
    use zpf_kernel::grants::KernelPermissions;
    use zpf_kernel::host::{HostCtx, PluginFactory};
    use zpf_kernel::instance::{Call, Codec, Instance, Reply};
    use zpf_kernel::kernel::{AuditEvent, Kernel, PluginSpec};
    use zpf_kernel::loopback::{FnLoopbackApprover, LoopbackApproval, LoopbackApprovalRequest};
    use zpf_kernel::manifest::Manifest;
    use zpf_kernel::router::{BindMode, InvokeOpts};
    use zpf_kernel::security::SecurityPolicy;
    use zpf_kernel::state::PluginState;
    use zpf_kernel::stream::StreamEnd;

    use super::*;
    use crate::bindings::zpf_loopback::redirect::{self, CaptureRequest, Captured};
    use crate::http::MAX_SUCCESS_HTML_LEN;

    const TEST_PUBLISHER: &str = "ed25519:7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3k";

    #[derive(serde::Serialize)]
    #[serde(crate = "::zpf_codec::serde")]
    struct TestOpenArgs {
        req: CaptureRequest,
    }

    struct CallerPlugin {
        host: HostCtx,
    }

    struct CallerFactory;

    #[async_trait]
    impl PluginFactory for CallerFactory {
        async fn create(&self, host: HostCtx) -> Result<Arc<dyn Instance>> {
            Ok(Arc::new(CallerPlugin { host }))
        }
    }

    #[async_trait]
    impl Instance for CallerPlugin {
        async fn init(&self, _config: Bytes) -> Result<()> {
            self.host.register("demo.caller/api@1.0.0", &[])?;
            Ok(())
        }

        async fn start(&self) -> Result<()> {
            Ok(())
        }

        async fn stop(&self) -> Result<()> {
            Ok(())
        }

        async fn invoke(&self, call: Call) -> Result<Reply> {
            let svc = self
                .host
                .lookup_one(redirect::REQUIREMENT, None, BindMode::Rebindable)?;
            let payload = match call.method.as_str() {
                "open-raw" => {
                    let rep = self
                        .host
                        .invoke(
                            svc,
                            "open",
                            call.payload,
                            Codec::Cbor,
                            InvokeOpts {
                                origin: call.meta.origin,
                                ..Default::default()
                            },
                        )
                        .await?;
                    let _ = self.host.release(svc);
                    return Ok(rep);
                }
                "redirect-uri" => {
                    let handle = call.handles[0];
                    let rep = self
                        .host
                        .invoke(
                            zpf_kernel::host::ServiceRef(handle),
                            "capture.redirect-uri",
                            Bytes::new(),
                            Codec::Cbor,
                            InvokeOpts::default(),
                        )
                        .await?;
                    let _ = self.host.release(svc);
                    return Ok(rep);
                }
                "wait" => {
                    let handle = call.handles[0];
                    let rep = self
                        .host
                        .invoke(
                            zpf_kernel::host::ServiceRef(handle),
                            "capture.wait",
                            Bytes::new(),
                            Codec::Cbor,
                            InvokeOpts {
                                no_deadline: true,
                                ..Default::default()
                            },
                        )
                        .await?;
                    let _ = self.host.release(svc);
                    return Ok(rep);
                }
                "release-handle" => {
                    let handle = call.handles[0];
                    self.host.release(zpf_kernel::host::ServiceRef(handle))?;
                    Bytes::new()
                }
                _ => {
                    return Err(zpf_kernel::error::ZpfError::new(
                        ErrorCode::InvalidArgument,
                        "未知测试方法",
                    ));
                }
            };
            let _ = self.host.release(svc);
            Ok(Reply {
                payload,
                codec: Codec::Raw,
                handles: Vec::new(),
            })
        }

        async fn open_stream(&self, _call: Call, _end: StreamEnd) -> Result<()> {
            Err(zpf_kernel::error::ZpfError::new(
                ErrorCode::InvalidArgument,
                "不支持流",
            ))
        }
    }

    fn caller_spec(name: &str) -> PluginSpec {
        let toml = format!(
            r#"
schema = 1

[plugin]
name = "{name}"
version = "1.0.0"
publisher = "{TEST_PUBLISHER}"

[runtime]
loader = "native"

[contracts]
"zpf.loopback" = "^1.0"

[permissions]
loopback = ["capture"]

[[requires]]
interface = "zpf.loopback/redirect@^1.0"

[[provides]]
interface = "demo.caller/api@1.0.0"
"#
        );
        let manifest = Manifest::parse(&toml, "caller.toml").unwrap();
        PluginSpec::new(manifest, Arc::new(CallerFactory)).with_kernel_permissions(
            KernelPermissions {
                loopback_capture: true,
                ..Default::default()
            },
        )
    }

    async fn build_kernel_with_spec(
        loopback_spec: PluginSpec,
        policy: SecurityPolicy,
        seen_reqs: Arc<Mutex<Vec<LoopbackApprovalRequest>>>,
    ) -> (Kernel, tokio::sync::broadcast::Receiver<AuditEvent>) {
        let contracts_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("contracts");
        let contracts = Arc::new(DirContractRegistry::open(&contracts_dir));
        assert!(contracts.invalid().is_empty(), "{:?}", contracts.invalid());

        let approver = Arc::new(FnLoopbackApprover::new(move |req| {
            let seen = seen_reqs.clone();
            let cloned = req.clone();
            async move {
                seen.lock().unwrap().push(cloned);
                LoopbackApproval::Allow
            }
        }));

        let host_req = zpf_kernel::ids::InterfaceReq::parse("demo.caller/api@^1").unwrap();
        let kernel = Kernel::builder()
            .contracts(contracts)
            .with_security_policy(policy)
            .with_loopback_approver(approver)
            .with_host_requires(vec![(TEST_PUBLISHER.to_string(), host_req)])
            .plugin(loopback_spec)
            .plugin(caller_spec("demo.caller"))
            .build()
            .unwrap();
        let audit_rx = kernel.subscribe_audit();
        kernel.start().await.unwrap();
        assert_eq!(kernel.state("zpf.loopback"), Some(PluginState::Active));
        assert_eq!(kernel.state("demo.caller"), Some(PluginState::Active));
        (kernel, audit_rx)
    }

    async fn build_kernel_with_loopback(
        cfg: LoopbackConfig,
        policy: SecurityPolicy,
        seen_reqs: Arc<Mutex<Vec<LoopbackApprovalRequest>>>,
    ) -> (Kernel, tokio::sync::broadcast::Receiver<AuditEvent>) {
        build_kernel_with_spec(plugin_spec_with_config(cfg).unwrap(), policy, seen_reqs).await
    }

    fn drain_loopback_audits(rx: &mut tokio::sync::broadcast::Receiver<AuditEvent>) -> Vec<String> {
        let mut out = Vec::new();
        while let Ok(ev) = rx.try_recv() {
            if let AuditEvent::LoopbackCapture(detail) = ev {
                out.push(detail);
            }
        }
        out
    }

    /// 轮询等待目标回环地址关闭并返回 `ConnectionRefused`，避免固定时长 `sleep`。
    async fn wait_until_port_closed(addr: SocketAddr, timeout: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if matches!(
                TcpStream::connect(addr).await,
                Err(e) if e.kind() == ErrorKind::ConnectionRefused
            ) {
                return true;
            }
            if tokio::time::Instant::now() >= deadline {
                return false;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    /// 轮询收集 `LoopbackCapture` 审计事件直到谓词成立或超时。
    async fn collect_loopback_audits_until(
        rx: &mut tokio::sync::broadcast::Receiver<AuditEvent>,
        timeout: Duration,
        predicate: impl Fn(&[String]) -> bool,
    ) -> Vec<String> {
        let mut out = Vec::new();
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            out.extend(drain_loopback_audits(rx));
            if predicate(&out) {
                return out;
            }
            let Some(remaining) = deadline.checked_duration_since(tokio::time::Instant::now())
            else {
                return out;
            };
            match tokio::time::timeout(remaining, rx.recv()).await {
                Ok(Ok(AuditEvent::LoopbackCapture(detail))) => out.push(detail),
                Ok(Ok(_)) => {}
                Ok(Err(tokio::sync::broadcast::error::RecvError::Lagged(_))) => {}
                Ok(Err(tokio::sync::broadcast::error::RecvError::Closed)) | Err(_) => return out,
            }
        }
    }

    fn encode_open(req: CaptureRequest) -> Bytes {
        Bytes::from(to_vec(&TestOpenArgs { req }).unwrap())
    }

    fn parse_addr_from_uri(uri: &str) -> SocketAddr {
        let rest = uri.strip_prefix("http://").unwrap();
        let host_port = rest.split('/').next().unwrap();
        host_port.parse().unwrap()
    }

    async fn send_http_get(addr: SocketAddr, target: &str) -> String {
        let mut s = TcpStream::connect(addr).await.unwrap();
        let req = format!("GET {target} HTTP/1.1\r\nHost: {addr}\r\n\r\n");
        s.write_all(req.as_bytes()).await.unwrap();
        let mut buf = Vec::new();
        s.read_to_end(&mut buf).await.unwrap();
        String::from_utf8_lossy(&buf).into_owned()
    }

    #[tokio::test]
    async fn plugin_spec_passes_contract_fingerprint_verification() {
        let contracts_dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("contracts");
        let contracts = Arc::new(DirContractRegistry::open(&contracts_dir));
        assert!(contracts.invalid().is_empty(), "{:?}", contracts.invalid());

        let kernel = Kernel::builder()
            .contracts(contracts)
            .plugin(plugin_spec().unwrap())
            .build()
            .unwrap();
        kernel.start().await.unwrap();
        assert_eq!(kernel.state("zpf.loopback"), Some(PluginState::Active));
        kernel.shutdown().await;
    }

    #[tokio::test]
    async fn non_loopback_default_bind_host_fails_plugin_init() {
        let bad_spec = plugin_spec_with_config(LoopbackConfig {
            default_bind_host: "0.0.0.0".to_string(),
            ..Default::default()
        })
        .unwrap();
        let kernel = Kernel::builder().plugin(bad_spec).build().unwrap();
        kernel.start().await.unwrap();
        assert_eq!(kernel.state("zpf.loopback"), Some(PluginState::Failed));
        kernel.shutdown().await;
    }

    #[tokio::test]
    async fn unprivileged_loopback_spec_without_provider_flag_is_denied() {
        let manifest = Manifest::parse(MANIFEST_TOML, "plugins/zpf.loopback/zpf.toml").unwrap();
        let spec_without_flag = PluginSpec::new(manifest, Arc::new(LoopbackFactory));
        let seen_reqs = Arc::new(Mutex::new(Vec::new()));
        let (kernel, _audit_rx) = build_kernel_with_spec(
            spec_without_flag,
            SecurityPolicy::permissive_default(),
            seen_reqs.clone(),
        )
        .await;
        let host = kernel.host_context();
        let caller = host
            .lookup_one("demo.caller/api@^1", None, BindMode::Rebindable)
            .unwrap();

        let err = host
            .invoke(
                caller,
                "open-raw",
                encode_open(CaptureRequest {
                    path: "/oauth/cb".to_string(),
                    bind_host: None,
                    timeout_ms: 5_000,
                    success_html: None,
                }),
                Codec::Cbor,
                InvokeOpts::default(),
            )
            .await
            .expect_err("缺少 with_loopback_provider 能力位时必须拒绝");
        assert_eq!(err.code, ErrorCode::PermissionDenied);
        assert!(seen_reqs.lock().unwrap().is_empty());

        host.release(caller).unwrap();
        kernel.shutdown().await;
    }

    #[tokio::test]
    async fn end_to_end_open_redirect_uri_wait_and_approval_identity() {
        let seen_reqs = Arc::new(Mutex::new(Vec::new()));
        let (kernel, mut audit_rx) = build_kernel_with_loopback(
            LoopbackConfig::default(),
            SecurityPolicy::permissive_default(),
            seen_reqs.clone(),
        )
        .await;
        let host = kernel.host_context();
        let caller = host
            .lookup_one("demo.caller/api@^1", None, BindMode::Rebindable)
            .unwrap();

        let open_rep = host
            .invoke(
                caller,
                "open-raw",
                encode_open(CaptureRequest {
                    path: "/oauth/cb".to_string(),
                    bind_host: None,
                    timeout_ms: 5_000,
                    success_html: None,
                }),
                Codec::Cbor,
                InvokeOpts::default(),
            )
            .await
            .unwrap();
        let open_res: WitResult<HandleIndex, String> = from_slice(&open_rep.payload).unwrap();
        assert_eq!(open_res, WitResult::Ok(HandleIndex(0)));
        assert_eq!(open_rep.handles.len(), 1);
        let cap_handle = open_rep.handles[0];

        // 验证传给审批回调的 caller_plugin 与 caller_id / origin 真实一致
        let recorded = seen_reqs.lock().unwrap().clone();
        assert_eq!(recorded.len(), 1);
        assert_eq!(recorded[0].caller_plugin, "demo.caller");
        assert_eq!(recorded[0].caller_id.name, "demo.caller");
        assert_eq!(recorded[0].bind_host, "127.0.0.1");
        assert_eq!(recorded[0].path, "/oauth/cb");
        assert_eq!(recorded[0].timeout_ms, 5_000);
        assert!(!recorded[0].origin.is_empty());

        let uri_rep = host
            .invoke(
                caller,
                "redirect-uri",
                Bytes::new(),
                Codec::Cbor,
                InvokeOpts {
                    handles: vec![zpf_kernel::router::HandleArg::Borrow(cap_handle)],
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let uri: String = from_slice(&uri_rep.payload).unwrap();
        let addr = parse_addr_from_uri(&uri);
        assert!(uri.ends_with("/oauth/cb"), "{uri}");

        let wait_task = {
            let host_cl = host.clone();
            tokio::spawn(async move {
                host_cl
                    .invoke(
                        caller,
                        "wait",
                        Bytes::new(),
                        Codec::Cbor,
                        InvokeOpts {
                            no_deadline: true,
                            handles: vec![zpf_kernel::router::HandleArg::Borrow(cap_handle)],
                            ..Default::default()
                        },
                    )
                    .await
            })
        };

        let resp = send_http_get(addr, "/oauth/cb?code=abc123&state=xyz").await;
        assert!(resp.starts_with("HTTP/1.1 200 OK\r\n"), "{resp}");

        let wait_rep = wait_task.await.unwrap().unwrap();
        let wait_res: WitResult<Captured, String> = from_slice(&wait_rep.payload).unwrap();
        assert_eq!(
            wait_res,
            WitResult::Ok(Captured {
                query: vec![
                    ("code".to_string(), "abc123".to_string()),
                    ("state".to_string(), "xyz".to_string()),
                ],
            })
        );

        // 二次请求在 TCP 层被拒绝
        assert_eq!(
            TcpStream::connect(addr).await.unwrap_err().kind(),
            ErrorKind::ConnectionRefused
        );

        // 释放匿名句柄后确保审计携带 mode=permissive 且不含敏感值
        host.release(zpf_kernel::host::ServiceRef(cap_handle))
            .unwrap();
        let audits = collect_loopback_audits_until(&mut audit_rx, Duration::from_secs(2), |logs| {
            logs.iter()
                .any(|m| m.contains("action=approved") && m.contains("mode=permissive"))
                && logs
                    .iter()
                    .any(|m| m.contains("action=opened") && m.contains("mode=permissive"))
                && logs
                    .iter()
                    .any(|m| m.contains("action=captured") && m.contains("mode=permissive"))
        })
        .await;
        assert!(
            audits
                .iter()
                .any(|m| m.contains("action=approved") && m.contains("mode=permissive")),
            "{audits:?}"
        );
        assert!(
            audits
                .iter()
                .any(|m| m.contains("action=opened") && m.contains("mode=permissive")),
            "{audits:?}"
        );
        assert!(
            audits
                .iter()
                .any(|m| m.contains("action=captured") && m.contains("mode=permissive")),
            "{audits:?}"
        );
        assert!(
            audits.iter().all(|m| !m.contains("abc123")),
            "审计不得泄露查询参数值: {audits:?}"
        );

        host.release(caller).unwrap();
        kernel.shutdown().await;
    }

    #[tokio::test]
    async fn release_closes_pending_listener_and_frees_concurrency_slot() {
        let seen_reqs = Arc::new(Mutex::new(Vec::new()));
        let (kernel, mut audit_rx) = build_kernel_with_loopback(
            LoopbackConfig {
                max_active_captures: 1,
                ..Default::default()
            },
            SecurityPolicy::permissive_default(),
            seen_reqs,
        )
        .await;
        let host = kernel.host_context();
        let caller = host
            .lookup_one("demo.caller/api@^1", None, BindMode::Rebindable)
            .unwrap();

        let open_rep = host
            .invoke(
                caller,
                "open-raw",
                encode_open(CaptureRequest {
                    path: "/oauth/release".to_string(),
                    bind_host: None,
                    timeout_ms: 60_000,
                    success_html: None,
                }),
                Codec::Cbor,
                InvokeOpts::default(),
            )
            .await
            .unwrap();
        let cap_handle = open_rep.handles[0];
        let uri_rep = host
            .invoke(
                caller,
                "redirect-uri",
                Bytes::new(),
                Codec::Cbor,
                InvokeOpts {
                    handles: vec![zpf_kernel::router::HandleArg::Borrow(cap_handle)],
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let addr = parse_addr_from_uri(&from_slice::<String>(&uri_rep.payload).unwrap());

        // 释放匿名能力对象后触发 $release，监听必须立即关闭且槽位可复用
        host.release(zpf_kernel::host::ServiceRef(cap_handle))
            .unwrap();
        assert!(
            wait_until_port_closed(addr, Duration::from_secs(2)).await,
            "释放句柄后监听端口必须关闭"
        );

        let reopen_rep = host
            .invoke(
                caller,
                "open-raw",
                encode_open(CaptureRequest {
                    path: "/oauth/reopen".to_string(),
                    bind_host: None,
                    timeout_ms: 60_000,
                    success_html: None,
                }),
                Codec::Cbor,
                InvokeOpts::default(),
            )
            .await
            .unwrap();
        let reopen_res: WitResult<HandleIndex, String> = from_slice(&reopen_rep.payload).unwrap();
        assert_eq!(reopen_res, WitResult::Ok(HandleIndex(0)));
        assert_eq!(reopen_rep.handles.len(), 1);
        host.release(zpf_kernel::host::ServiceRef(reopen_rep.handles[0]))
            .unwrap();

        let audits = collect_loopback_audits_until(&mut audit_rx, Duration::from_secs(2), |logs| {
            logs.iter().any(|m| {
                m.contains("action=closed")
                    && m.contains("mode=permissive")
                    && m.contains("path=/oauth/release")
            })
        })
        .await;
        assert!(
            audits.iter().any(|m| m.contains("action=closed")
                && m.contains("mode=permissive")
                && m.contains("path=/oauth/release")),
            "{audits:?}"
        );

        host.release(caller).unwrap();
        kernel.shutdown().await;
    }

    #[tokio::test]
    async fn rejected_inputs_are_redacted_and_include_mode_in_audit() {
        let seen_reqs = Arc::new(Mutex::new(Vec::new()));
        let mut policy = SecurityPolicy::strict_default();
        policy.allow_loopback_capture = true;
        let (kernel, mut audit_rx) = build_kernel_with_loopback(
            LoopbackConfig {
                max_timeout_ms: 10_000,
                max_active_captures: 1,
                ..Default::default()
            },
            policy,
            seen_reqs.clone(),
        )
        .await;
        let host = kernel.host_context();
        let caller = host
            .lookup_one("demo.caller/api@^1", None, BindMode::Rebindable)
            .unwrap();

        let bad_cases = vec![
            (
                CaptureRequest {
                    path: "/cb?code=LEAK_FROM_BIND".to_string(),
                    bind_host: Some("0.0.0.0\r\nEVIL=1".to_string()),
                    timeout_ms: 5_000,
                    success_html: None,
                },
                "non_loopback_bind_host",
                "bind=<invalid> path=<invalid>",
            ),
            (
                CaptureRequest {
                    path: "/cb?code=LEAK_PATH\r\nX=1".to_string(),
                    bind_host: Some("127.0.0.1".to_string()),
                    timeout_ms: 5_000,
                    success_html: None,
                },
                "invalid_path",
                "bind=127.0.0.1 path=<invalid>",
            ),
            (
                CaptureRequest {
                    path: "/cb".to_string(),
                    bind_host: None,
                    timeout_ms: 20_000,
                    success_html: None,
                },
                "invalid_timeout",
                "bind=127.0.0.1 path=/cb",
            ),
            (
                CaptureRequest {
                    path: "/cb".to_string(),
                    bind_host: None,
                    timeout_ms: 5_000,
                    success_html: Some("a".repeat(MAX_SUCCESS_HTML_LEN + 1)),
                },
                "success_html_too_large",
                "bind=127.0.0.1 path=/cb",
            ),
        ];

        for (req, expected_reason, expected_fields) in bad_cases {
            let rep = host
                .invoke(
                    caller,
                    "open-raw",
                    encode_open(req),
                    Codec::Cbor,
                    InvokeOpts::default(),
                )
                .await
                .unwrap();
            let res: WitResult<HandleIndex, String> = from_slice(&rep.payload).unwrap();
            assert!(
                matches!(res, WitResult::Err(_)),
                "{expected_reason}: {res:?}"
            );
            assert!(rep.handles.is_empty());

            let audits = drain_loopback_audits(&mut audit_rx);
            assert!(
                audits.iter().any(|m| m.contains("action=rejected")
                    && m.contains("mode=strict")
                    && m.contains(expected_fields)
                    && m.contains(&format!("reason={expected_reason}"))),
                "缺少预期审计 reason={expected_reason} ({expected_fields}): {audits:?}"
            );
            assert!(
                audits.iter().all(|m| !m.contains("0.0.0.0")
                    && !m.contains("EVIL")
                    && !m.contains("LEAK_FROM_BIND")
                    && !m.contains("LEAK_PATH")
                    && !m.contains('\r')
                    && !m.contains('\n')),
                "审计未脱敏: {audits:?}"
            );
        }

        // 所有参数校验拒绝均不得触发审批回调
        assert!(seen_reqs.lock().unwrap().is_empty());

        // 并发上限校验（max_active_captures = 1）
        let ok_rep = host
            .invoke(
                caller,
                "open-raw",
                encode_open(CaptureRequest {
                    path: "/cb".to_string(),
                    bind_host: None,
                    timeout_ms: 5_000,
                    success_html: None,
                }),
                Codec::Cbor,
                InvokeOpts::default(),
            )
            .await
            .unwrap();
        let ok_res: WitResult<HandleIndex, String> = from_slice(&ok_rep.payload).unwrap();
        assert_eq!(ok_res, WitResult::Ok(HandleIndex(0)));
        assert_eq!(ok_rep.handles.len(), 1);
        let cap_handle = ok_rep.handles[0];
        let uri_rep = host
            .invoke(
                caller,
                "redirect-uri",
                Bytes::new(),
                Codec::Cbor,
                InvokeOpts {
                    handles: vec![zpf_kernel::router::HandleArg::Borrow(cap_handle)],
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let addr = parse_addr_from_uri(&from_slice::<String>(&uri_rep.payload).unwrap());

        let limit_rep = host
            .invoke(
                caller,
                "open-raw",
                encode_open(CaptureRequest {
                    path: "/cb2".to_string(),
                    bind_host: None,
                    timeout_ms: 5_000,
                    success_html: None,
                }),
                Codec::Cbor,
                InvokeOpts::default(),
            )
            .await
            .unwrap();
        let limit_res: WitResult<HandleIndex, String> = from_slice(&limit_rep.payload).unwrap();
        assert!(matches!(limit_res, WitResult::Err(_)));
        let audits = drain_loopback_audits(&mut audit_rx);
        assert!(
            audits.iter().any(|m| m.contains("action=rejected")
                && m.contains("mode=strict")
                && m.contains("bind=127.0.0.1 path=/cb2")
                && m.contains("reason=concurrency_limit")),
            "{audits:?}"
        );

        // 不显式 release 直接 shutdown，stop() 必须清理所有活跃会话并关闭监听端口
        host.release(caller).unwrap();
        kernel.shutdown().await;
        assert!(
            wait_until_port_closed(addr, Duration::from_secs(2)).await,
            "kernel.shutdown() 后监听端口必须关闭"
        );
    }
}
