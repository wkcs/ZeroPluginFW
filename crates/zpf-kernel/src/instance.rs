//! 内核核心看到的插件实例抽象。
//!
//! 注册表、路由、生命周期都只认识 [`Instance`]，不接触 C ABI 类型。
//! 静态插件与动态插件都由 `NativeInstance`（计划 C）适配成它；纯 Rust 测试插件直接实现它。

use std::collections::BTreeMap;

use async_trait::async_trait;
use bytes::Bytes;
use tokio::time::Instant;

use crate::error::{ErrorCode, Result, ZpfError};
use crate::ids::PluginId;
use crate::stream::StreamEnd;

/// 单次调用的请求头总大小上限（01 章 6.3 节）。
pub const MAX_HEADERS_SIZE: usize = 4 * 1024;
/// 内核保留的请求头前缀。
pub const RESERVED_HEADER_PREFIX: &str = "zpf-";

/// 载荷编码标记。M1 中载荷是不透明的字节，内核既不解码也不检查。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Codec {
    #[default]
    Cbor,
    Json,
    Raw,
}

/// 调用元数据（01 章 6.3 节）。
///
/// `caller` 与 `origin` 由内核填写。注意：`origin` 的前半段来自调用方在
/// [`crate::router::InvokeOpts`] 中传入的“入站链”，M1 不校验其真实性，防混淆代理在 M4 实现。
#[derive(Debug, Clone, Default)]
pub struct Metadata {
    pub caller: Option<PluginId>,
    pub origin: Vec<PluginId>,
    pub traceparent: Option<String>,
    pub deadline: Option<Instant>,
    pub headers: BTreeMap<String, String>,
}

#[derive(Debug, Clone)]
pub struct Call {
    pub method: String,
    pub payload: Bytes,
    pub codec: Codec,
    pub meta: Metadata,
    /// 随请求传来的句柄，已经是被调用方名下的编号，顺序与调用方给出的一致。
    /// `own` 是转移过来的原编号；`borrow` 是本次调用期间有效的临时编号，只能使用，不能转移。
    pub handles: Vec<u64>,
    /// 0 表示调用接口本身；非 0 表示调用匿名服务，值是提供者登记时给出的 token。
    pub object_id: u64,
}

#[derive(Debug, Clone)]
pub struct Reply {
    pub payload: Bytes,
    pub codec: Codec,
    /// 随应答转移给调用方的句柄：提供者给出的是它名下的编号，
    /// 路由转移之后调用方拿到的是同一个编号（所有者已经变成调用方）。
    pub handles: Vec<u64>,
}

/// 内核保留方法：有状态蓝绿升级导出状态。
pub const EXPORT_STATE_METHOD: &str = "$export_state";
/// 内核保留方法：有状态蓝绿升级导入状态。
pub const IMPORT_STATE_METHOD: &str = "$import_state";

/// 一个已装入的插件实例。
///
/// - 生命周期函数（`init`、`start`、`stop`）由内核串行调用。
/// - `invoke` 与 `open_stream` 可能在任意任务上并发调用。
/// - **丢弃 `invoke` 返回的 Future 即取消调用**，实现方应在 Drop 时通知插件。
/// - 实例的销毁通过 `Drop` 完成（与设计稿里的 `destroy(self: Box<Self>)` 等价，但可以放进 `Arc`）。
#[async_trait]
pub trait Instance: Send + Sync {
    async fn init(&self, config: Bytes) -> Result<()>;
    async fn start(&self) -> Result<()>;
    async fn stop(&self) -> Result<()>;
    async fn invoke(&self, call: Call) -> Result<Reply>;
    /// 打开一条双向流。`end` 是提供者一侧的流端点，实现方通常把它交给一个后台任务。
    async fn open_stream(&self, call: Call, end: StreamEnd) -> Result<()>;

    /// 有状态蓝绿热升级：导出当前实例内存状态（04 章第 6.2 节）。
    async fn export_state(&self) -> Result<Bytes> {
        Ok(Bytes::new())
    }

    /// 有状态蓝绿热升级：在 `init` 之后、`start` 之前恢复状态（04 章第 6.2 节）。
    async fn import_state(&self, _state: Bytes) -> Result<()> {
        Ok(())
    }

    /// 是否仍存在尚未完成的 C ABI `ZCompletion`（用于 04 章第 7 节 `unload_safe` 物理卸载安全检查）。
    fn has_pending_completions(&self) -> bool {
        false
    }

    /// 否决物理 `dlclose` 卸载，令底层动态库在实例销毁时退回逻辑卸载。
    fn veto_physical_unload(&self) {}

    /// 运行期在线更新生效权限（ADR-016）。返回 `None` 表示实例未提供 `update_grants` 入口。
    fn update_grants(&self, _grants: Bytes) -> Option<Result<crate::kernel::GrantOutcome>> {
        None
    }
}

/// 校验请求头：总大小不超过 4 KiB，键名不得以保留前缀 `zpf-` 开头。
pub fn validate_headers(headers: &BTreeMap<String, String>) -> Result<()> {
    let mut total = 0usize;
    for (k, v) in headers {
        // HTTP 头名不区分大小写，`ZPF-` 与 `zpf-` 同样保留
        let prefix = RESERVED_HEADER_PREFIX.as_bytes();
        if k.len() >= prefix.len() && k.as_bytes()[..prefix.len()].eq_ignore_ascii_case(prefix) {
            return Err(ZpfError::new(
                ErrorCode::InvalidArgument,
                format!("请求头 `{k}` 使用了内核保留前缀 `{RESERVED_HEADER_PREFIX}`"),
            ));
        }
        total += k.len() + v.len();
    }
    if total > MAX_HEADERS_SIZE {
        return Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            format!("请求头总大小 {total} 字节，超过上限 {MAX_HEADERS_SIZE} 字节"),
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn headers(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn empty_and_normal_headers_are_accepted() {
        assert!(validate_headers(&BTreeMap::new()).is_ok());
        assert!(validate_headers(&headers(&[("x-trace", "abc"), ("tenant", "t1")])).is_ok());
    }

    #[test]
    fn reserved_prefix_is_rejected() {
        let err = validate_headers(&headers(&[("zpf-internal", "1")])).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidArgument);
        assert!(err.message.contains("zpf-internal"));
    }

    #[test]
    fn reserved_prefix_is_case_insensitive() {
        for key in ["ZPF-x", "Zpf-x", "zPf-"] {
            let err = validate_headers(&headers(&[(key, "1")])).unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidArgument, "{key}");
        }
        assert!(validate_headers(&headers(&[("zpf", "1"), ("zp", "1"), ("项目-x", "1")])).is_ok());
    }

    #[test]
    fn headers_total_size_is_limited() {
        let ok = "x".repeat(MAX_HEADERS_SIZE - 1);
        assert!(validate_headers(&headers(&[("k", &ok)])).is_ok());
        let too_big = "x".repeat(MAX_HEADERS_SIZE);
        let err = validate_headers(&headers(&[("k", &too_big)])).unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidArgument);
    }

    #[test]
    fn default_codec_is_cbor() {
        assert_eq!(Codec::default(), Codec::Cbor);
    }
}
