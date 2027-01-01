//! ADR-021 一次性回环回调捕获的宿主审批回调与内核门禁控制器。

use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Weak};

use async_trait::async_trait;

use crate::error::{ErrorCode, Result, ZpfError};
use crate::ids::PluginId;
use crate::kernel::{AuditEvent, Inner};
use crate::security::{SecurityMode, SecurityPolicy};

/// 一次性回环回调捕获请求的审批上下文（由内核基于不可伪造元数据构建并传给宿主审批回调）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LoopbackApprovalRequest {
    /// 发起请求的直接插件名（不可伪造）。
    pub caller_plugin: String,
    /// 发起请求的完整插件标识（名称、版本、发布者/origin）。
    pub caller_id: PluginId,
    /// 完整不可伪造调用来源链（防混淆代理）。
    ///
    /// 注意：内核的 `loopback.capture` 权限校验仅针对直接调用方 `caller_id`
    /// （允许无 `loopback.capture` 的上游宿主/TUI 触发持有该权限的认证插件完成登录）；
    /// 完整上游调用链 `origin` 原样透传给 [`LoopbackApprover`]，由宿主或用户据此识别并拦截混淆代理请求。
    pub origin: Vec<PluginId>,
    /// 请求绑定的回环地址（仅 `"127.0.0.1"` 或 `"::1"`）。
    pub bind_host: String,
    /// 请求监听的回调路径（以 `/` 开头）。
    pub path: String,
    /// 超时时长（毫秒）。
    pub timeout_ms: u64,
    /// 当前内核生效安全模式（由内核控制器覆盖，防止调用方伪报）。
    pub security_mode: SecurityMode,
}

/// 宿主对单次回环捕获请求的审批裁决。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoopbackApproval {
    /// 批准本次一次性回环监听。
    Allow,
    /// 拒绝本次回环监听并附带原因。
    Deny(String),
}

/// 宿主侧异步审批回调（ADR-021）。
///
/// `permissive` 模式下每次调用 `zpf.loopback/redirect.open` 必须调用本回调确认；
/// 宿主未注册审批回调时，`permissive` 模式默认 fail-closed 拒绝。
#[async_trait]
pub trait LoopbackApprover: Send + Sync {
    async fn approve(&self, req: &LoopbackApprovalRequest) -> LoopbackApproval;
}

type BoxApprovalFuture = Pin<Box<dyn Future<Output = LoopbackApproval> + Send>>;

/// 将异步闭包包装为 [`LoopbackApprover`] 的便捷适配器。
pub struct FnLoopbackApprover {
    func: Box<dyn Fn(&LoopbackApprovalRequest) -> BoxApprovalFuture + Send + Sync>,
}

impl FnLoopbackApprover {
    pub fn new<F, Fut>(f: F) -> Self
    where
        F: Fn(&LoopbackApprovalRequest) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = LoopbackApproval> + Send + 'static,
    {
        Self {
            func: Box::new(move |req| Box::pin(f(req))),
        }
    }
}

#[async_trait]
impl LoopbackApprover for FnLoopbackApprover {
    async fn approve(&self, req: &LoopbackApprovalRequest) -> LoopbackApproval {
        (self.func)(req).await
    }
}

/// 净化写入审计日志的回调路径：先在 `?` 或 `#` 处截断以彻底剥离查询参数与片段，
/// 再将控制字符与空白替换为 `_`；若为空则以 `<invalid>` 占位（内核边界最后一道防线）。
fn sanitize_audit_path(path: &str) -> String {
    let stripped = path.split(['?', '#']).next().unwrap_or("");
    let cleaned: String = stripped
        .chars()
        .map(|c| {
            if c.is_control() || c.is_whitespace() {
                '_'
            } else {
                c
            }
        })
        .collect();
    if cleaned.is_empty() {
        "<invalid>".to_string()
    } else {
        cleaned
    }
}

/// 净化单行键值审计字段中的控制字符与空白，防止伪造换行或注入额外审计字段。
fn sanitize_audit_token(s: &str) -> String {
    s.chars()
        .map(|c| {
            if c.is_control() || c.is_whitespace() {
                '_'
            } else {
                c
            }
        })
        .collect()
}

/// 内核持有的回环捕获策略、审批回调与审计协调器。
///
/// 只持有 `Weak<Inner>`，不与 `Inner` 形成引用环。
pub(crate) struct LoopbackController {
    inner: Weak<Inner>,
    policy: SecurityPolicy,
    approver: Option<Arc<dyn LoopbackApprover>>,
}

impl LoopbackController {
    pub(crate) fn new(
        inner: Weak<Inner>,
        policy: SecurityPolicy,
        approver: Option<Arc<dyn LoopbackApprover>>,
    ) -> Self {
        Self {
            inner,
            policy,
            approver,
        }
    }

    /// 返回当前内核生效安全模式标签（`"strict"` / `"permissive"` / `"dev"`），供全生命周期审计统一记录 `mode=<mode>`。
    pub(crate) fn mode_label(&self) -> &'static str {
        self.policy.mode.as_str()
    }

    pub(crate) fn emit_audit(&self, detail: String) {
        if let Some(inner) = self.inner.upgrade() {
            inner.emit_audit(AuditEvent::LoopbackCapture(detail));
        }
    }

    /// 执行 ADR-021 完整门禁裁决并全路径写入脱敏审计。
    ///
    /// 身份与调用链语义：
    /// - 权限校验针对直接调用方 `caller_id`（允许无 `loopback.capture` 的上游宿主/TUI 触发持有该权限的认证插件完成登录）；
    /// - 完整上游调用链 `origin` 透传给 [`LoopbackApprover`]，由宿主或用户依据调用链识别并拦截混淆代理请求；
    /// - 若传入的 `caller_plugin` 非空且与 `caller_id.name` 不一致，直接返回 `InvalidArgument`；
    /// - 所有写入 `AuditEvent::LoopbackCapture` 的字段均先剥离查询参数/片段并净化控制字符与空白。
    pub(crate) async fn authorize(&self, req: &LoopbackApprovalRequest) -> Result<()> {
        let inner = self
            .inner
            .upgrade()
            .ok_or_else(|| ZpfError::new(ErrorCode::Unavailable, "内核已关闭"))?;

        if !req.caller_plugin.is_empty() && req.caller_plugin != req.caller_id.name {
            return Err(ZpfError::new(
                ErrorCode::InvalidArgument,
                format!(
                    "回环捕获请求身份不一致：caller_plugin=`{}` 与 caller_id.name=`{}` 不匹配",
                    sanitize_audit_token(&req.caller_plugin),
                    sanitize_audit_token(&req.caller_id.name)
                ),
            ));
        }

        let mode = self.policy.mode;
        let mode_str = mode.as_str();
        let safe_caller = sanitize_audit_token(&req.caller_id.name);
        let safe_bind = sanitize_audit_token(&req.bind_host);
        let safe_path = sanitize_audit_path(&req.path);

        if !inner.has_loopback_capture_permission(&req.caller_id) {
            let msg =
                format!("插件 `{safe_caller}` 未持有生效权限 `loopback.capture`，拒绝回环回调捕获");
            inner.emit_audit(AuditEvent::AclDenied(msg.clone()));
            inner.emit_audit(AuditEvent::LoopbackCapture(format!(
                "action=denied caller={safe_caller} mode={mode_str} bind={safe_bind} path={safe_path} reason=missing_permission"
            )));
            return Err(ZpfError::new(ErrorCode::PermissionDenied, msg));
        }

        if !self.policy.allow_loopback_capture {
            let reason = match mode {
                SecurityMode::Strict => "strict_policy_disallowed",
                SecurityMode::Permissive => "permissive_policy_disallowed",
                SecurityMode::Dev => "dev_policy_disallowed",
            };
            inner.emit_audit(AuditEvent::LoopbackCapture(format!(
                "action=denied caller={safe_caller} mode={mode_str} bind={safe_bind} path={safe_path} reason={reason}"
            )));
            return Err(ZpfError::new(
                ErrorCode::PermissionDenied,
                format!(
                    "{mode_str} 安全策略未显式允许 `loopback.capture`（需配置 allow_loopback_capture = true）"
                ),
            ));
        }

        let mut normalized = req.clone();
        normalized.caller_plugin = req.caller_id.name.clone();
        normalized.security_mode = mode;

        match mode {
            SecurityMode::Permissive => {
                let Some(approver) = &self.approver else {
                    inner.emit_audit(AuditEvent::LoopbackCapture(format!(
                        "action=denied caller={safe_caller} mode={mode_str} bind={safe_bind} path={safe_path} reason=no_approver_registered"
                    )));
                    return Err(ZpfError::new(
                        ErrorCode::PermissionDenied,
                        "permissive 模式下每次使用 `loopback.capture` 都必须经宿主审批回调确认，但宿主未注册 LoopbackApprover",
                    ));
                };
                match approver.approve(&normalized).await {
                    LoopbackApproval::Allow => {
                        inner.emit_audit(AuditEvent::LoopbackCapture(format!(
                            "action=approved caller={safe_caller} mode={mode_str} bind={safe_bind} path={safe_path} timeout_ms={}",
                            normalized.timeout_ms
                        )));
                        Ok(())
                    }
                    LoopbackApproval::Deny(reason) => {
                        let safe_reason = sanitize_audit_token(&reason);
                        inner.emit_audit(AuditEvent::LoopbackCapture(format!(
                            "action=denied caller={safe_caller} mode={mode_str} bind={safe_bind} path={safe_path} reason=approver_denied:{safe_reason}"
                        )));
                        Err(ZpfError::new(
                            ErrorCode::PermissionDenied,
                            format!("宿主审批回调拒绝了回环回调捕获请求: {reason}"),
                        ))
                    }
                }
            }
            SecurityMode::Strict | SecurityMode::Dev => {
                if let Some(approver) = &self.approver {
                    if let LoopbackApproval::Deny(reason) = approver.approve(&normalized).await {
                        let safe_reason = sanitize_audit_token(&reason);
                        inner.emit_audit(AuditEvent::LoopbackCapture(format!(
                            "action=denied caller={safe_caller} mode={mode_str} bind={safe_bind} path={safe_path} reason=approver_denied:{safe_reason}"
                        )));
                        return Err(ZpfError::new(
                            ErrorCode::PermissionDenied,
                            format!("宿主审批回调拒绝了回环回调捕获请求: {reason}"),
                        ));
                    }
                }
                inner.emit_audit(AuditEvent::LoopbackCapture(format!(
                    "action=approved caller={safe_caller} mode={mode_str} bind={safe_bind} path={safe_path} timeout_ms={}",
                    normalized.timeout_ms
                )));
                Ok(())
            }
        }
    }
}
