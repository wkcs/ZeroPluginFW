//! 受权限策略约束的 `wasi:http/outgoing-handler` 类型安全宿主实现与资源清理。
//!
//! 通过 `wasmtime_wasi_http::p2::bindings::http::outgoing_handler::Host` + `add_to_linker` 挂载：
//! - `allowed_net == None`（`net` 为空）时作为权限桩，清理入参 `request` 与 `options` 后立即返回 `HttpRequestDenied`；
//! - `allowed_net == Some(set)`（`net` 非空）时按未解析 DNS 的精确 `主机:端口` 白名单检查：
//!   拒绝时清理 `request` 与 `options`；放行时在底层 `Host::handle` 返回后兜底回收残留的 `RequestOptions`。

use std::collections::BTreeSet;

use wasmtime::component::{HasData, Resource, ResourceTable};
use wasmtime_wasi::p2::{DynInputStream, DynOutputStream, DynPollable};
use wasmtime_wasi_http::p2::bindings::http::{
    self,
    types::{self, ErrorCode as HttpErrorCode, Method, Scheme, StatusCode, Trailers},
};
use wasmtime_wasi_http::p2::body::{HostFutureTrailers, HostIncomingBody, HostOutgoingBody};
use wasmtime_wasi_http::p2::types::{
    HostFutureIncomingResponse, HostIncomingRequest, HostIncomingResponse, HostOutgoingRequest,
    HostOutgoingResponse, HostRequestOptions, HostResponseOutparam,
};
use wasmtime_wasi_http::p2::{HeaderError, HeaderResult, HttpError, HttpResult, WasiHttpCtxView};
use wasmtime_wasi_http::FieldMap;

pub(super) struct PolicyHttp;

pub(crate) struct PolicyHttpView<'a> {
    pub(crate) inner: WasiHttpCtxView<'a>,
    /// `None` 表示 `net` 为空（整段拒绝桩）；`Some` 表示支持运行期 `update-grants` 原地刷新的 `主机:端口` 集合。
    pub(crate) allowed_net: Option<&'a std::sync::RwLock<BTreeSet<String>>>,
}

impl HasData for PolicyHttp {
    type Data<'a> = PolicyHttpView<'a>;
}

impl http::outgoing_handler::Host for PolicyHttpView<'_> {
    fn handle(
        &mut self,
        request_id: Resource<HostOutgoingRequest>,
        options: Option<Resource<types::RequestOptions>>,
    ) -> HttpResult<Resource<HostFutureIncomingResponse>> {
        let Some(allowed_net) = self.allowed_net else {
            cleanup_rejected(&mut self.inner, request_id, options)?;
            return Err(HttpErrorCode::HttpRequestDenied.into());
        };

        let allowed = {
            let req = self.inner.table.get(&request_id)?;
            let guard = allowed_net
                .read()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            http_request_target(req.scheme.as_ref(), req.authority.as_deref())
                .is_some_and(|target| guard.contains(&target))
        };
        if !allowed {
            cleanup_rejected(&mut self.inner, request_id, options)?;
            return Err(HttpErrorCode::HttpRequestDenied.into());
        }

        // 上游 wasmtime-wasi-http 46.0.3 只对 options 调用 table.get 而未 delete，
        // 这里记下 owned rep 并在底层 handle 返回后按类型检查兜底删除，防止长生命周期 Store 泄漏槽位。
        let opts_rep = options.as_ref().filter(|o| o.owned()).map(Resource::rep);
        let result = http::outgoing_handler::Host::handle(&mut self.inner, request_id, options);
        if let Some(rep) = opts_rep {
            reclaim_leftover_options(self.inner.table, rep);
        }
        result
    }
}

fn reclaim_leftover_options(table: &mut ResourceTable, rep: u32) {
    let leftover = Resource::<HostRequestOptions>::new_own(rep);
    if table.get(&leftover).is_ok() {
        let _ = table.delete(leftover);
    }
}

fn cleanup_rejected(
    view: &mut WasiHttpCtxView<'_>,
    request_id: Resource<HostOutgoingRequest>,
    options: Option<Resource<types::RequestOptions>>,
) -> HttpResult<()> {
    let _ = view.table.delete(request_id)?;
    if let Some(opts) = options {
        let _ = view.table.delete(opts)?;
    }
    Ok(())
}

/// 从 guest 请求的 `scheme` 与 `authority` 提取未解析 DNS 的精确 `主机:端口`。
fn http_request_target(scheme: Option<&Scheme>, authority: Option<&str>) -> Option<String> {
    let default_port: u16 = match scheme.unwrap_or(&Scheme::Https) {
        Scheme::Http => 80,
        Scheme::Https => 443,
        Scheme::Other(_) => return None,
    };
    let auth = authority?;
    if auth.is_empty()
        || auth.contains('@')
        || auth.contains('/')
        || auth.chars().any(char::is_whitespace)
    {
        return None;
    }

    if auth.starts_with('[') {
        let end = auth.find(']')?;
        let ipv6_host = &auth[..=end];
        if ipv6_host.len() <= 2 {
            return None;
        }
        let rest = &auth[end + 1..];
        if rest.is_empty() {
            return Some(format!("{ipv6_host}:{default_port}"));
        }
        let port_str = rest.strip_prefix(':')?;
        let port: u16 = port_str.parse().ok()?;
        Some(format!("{ipv6_host}:{port}"))
    } else {
        match auth.split_once(':') {
            None => Some(format!("{auth}:{default_port}")),
            Some((host, port_str)) => {
                if host.is_empty() || host.contains(':') {
                    return None;
                }
                let port: u16 = port_str.parse().ok()?;
                Some(format!("{host}:{port}"))
            }
        }
    }
}

/// 将 `outgoing_handler::add_to_linker` 关联要求的 `wasi:http/types` trait 方法委托给内层 `WasiHttpCtxView`。
macro_rules! delegate_http_trait {
    ($trait_path:path {
        $(
            fn $method:ident(&mut self $(, $arg:ident : $arg_ty:ty)* $(,)?) -> $ret:ty;
        )*
    }) => {
        impl $trait_path for PolicyHttpView<'_> {
            $(
                fn $method(&mut self $(, $arg : $arg_ty)*) -> $ret {
                    <WasiHttpCtxView<'_> as $trait_path>::$method(&mut self.inner $(, $arg)*)
                }
            )*
        }
    };
}

delegate_http_trait!(types::Host {
    fn convert_error_code(&mut self, err: HttpError) -> wasmtime::Result<types::ErrorCode>;
    fn convert_header_error(&mut self, err: HeaderError) -> wasmtime::Result<types::HeaderError>;
    fn http_error_code(&mut self, err: Resource<types::IoError>) -> wasmtime::Result<Option<types::ErrorCode>>;
});

delegate_http_trait!(types::HostFields {
    fn new(&mut self) -> wasmtime::Result<Resource<FieldMap>>;
    fn from_list(&mut self, entries: Vec<(String, Vec<u8>)>) -> HeaderResult<Resource<FieldMap>>;
    fn drop(&mut self, fields: Resource<FieldMap>) -> wasmtime::Result<()>;
    fn get(&mut self, fields: Resource<FieldMap>, name: String) -> wasmtime::Result<Vec<Vec<u8>>>;
    fn has(&mut self, fields: Resource<FieldMap>, name: String) -> wasmtime::Result<bool>;
    fn set(&mut self, fields: Resource<FieldMap>, name: String, byte_values: Vec<Vec<u8>>) -> HeaderResult<()>;
    fn delete(&mut self, fields: Resource<FieldMap>, name: String) -> HeaderResult<()>;
    fn append(&mut self, fields: Resource<FieldMap>, name: String, value: Vec<u8>) -> HeaderResult<()>;
    fn entries(&mut self, fields: Resource<FieldMap>) -> wasmtime::Result<Vec<(String, Vec<u8>)>>;
    fn clone(&mut self, fields: Resource<FieldMap>) -> wasmtime::Result<Resource<FieldMap>>;
});

delegate_http_trait!(types::HostIncomingRequest {
    fn method(&mut self, id: Resource<HostIncomingRequest>) -> wasmtime::Result<Method>;
    fn path_with_query(&mut self, id: Resource<HostIncomingRequest>) -> wasmtime::Result<Option<String>>;
    fn scheme(&mut self, id: Resource<HostIncomingRequest>) -> wasmtime::Result<Option<Scheme>>;
    fn authority(&mut self, id: Resource<HostIncomingRequest>) -> wasmtime::Result<Option<String>>;
    fn headers(&mut self, id: Resource<HostIncomingRequest>) -> wasmtime::Result<Resource<FieldMap>>;
    fn consume(&mut self, id: Resource<HostIncomingRequest>) -> wasmtime::Result<Result<Resource<HostIncomingBody>, ()>>;
    fn drop(&mut self, id: Resource<HostIncomingRequest>) -> wasmtime::Result<()>;
});

delegate_http_trait!(types::HostOutgoingRequest {
    fn new(&mut self, headers: Resource<FieldMap>) -> wasmtime::Result<Resource<HostOutgoingRequest>>;
    fn body(&mut self, request: Resource<HostOutgoingRequest>) -> wasmtime::Result<Result<Resource<HostOutgoingBody>, ()>>;
    fn drop(&mut self, request: Resource<HostOutgoingRequest>) -> wasmtime::Result<()>;
    fn method(&mut self, request: Resource<types::OutgoingRequest>) -> wasmtime::Result<Method>;
    fn set_method(&mut self, request: Resource<types::OutgoingRequest>, method: Method) -> wasmtime::Result<Result<(), ()>>;
    fn path_with_query(&mut self, request: Resource<types::OutgoingRequest>) -> wasmtime::Result<Option<String>>;
    fn set_path_with_query(&mut self, request: Resource<types::OutgoingRequest>, path_with_query: Option<String>) -> wasmtime::Result<Result<(), ()>>;
    fn scheme(&mut self, request: Resource<types::OutgoingRequest>) -> wasmtime::Result<Option<Scheme>>;
    fn set_scheme(&mut self, request: Resource<types::OutgoingRequest>, scheme: Option<Scheme>) -> wasmtime::Result<Result<(), ()>>;
    fn authority(&mut self, request: Resource<types::OutgoingRequest>) -> wasmtime::Result<Option<String>>;
    fn set_authority(&mut self, request: Resource<types::OutgoingRequest>, authority: Option<String>) -> wasmtime::Result<Result<(), ()>>;
    fn headers(&mut self, request: Resource<types::OutgoingRequest>) -> wasmtime::Result<Resource<FieldMap>>;
});

delegate_http_trait!(types::HostResponseOutparam {
    fn drop(&mut self, id: Resource<HostResponseOutparam>) -> wasmtime::Result<()>;
    fn set(&mut self, id: Resource<HostResponseOutparam>, resp: Result<Resource<HostOutgoingResponse>, types::ErrorCode>) -> wasmtime::Result<()>;
    fn send_informational(&mut self, id: Resource<HostResponseOutparam>, status: u16, headers: Resource<FieldMap>) -> HttpResult<()>;
});

delegate_http_trait!(types::HostIncomingResponse {
    fn drop(&mut self, response: Resource<HostIncomingResponse>) -> wasmtime::Result<()>;
    fn status(&mut self, response: Resource<HostIncomingResponse>) -> wasmtime::Result<StatusCode>;
    fn headers(&mut self, response: Resource<HostIncomingResponse>) -> wasmtime::Result<Resource<FieldMap>>;
    fn consume(&mut self, response: Resource<HostIncomingResponse>) -> wasmtime::Result<Result<Resource<HostIncomingBody>, ()>>;
});

delegate_http_trait!(types::HostFutureTrailers {
    fn drop(&mut self, id: Resource<HostFutureTrailers>) -> wasmtime::Result<()>;
    fn subscribe(&mut self, index: Resource<HostFutureTrailers>) -> wasmtime::Result<Resource<DynPollable>>;
    fn get(&mut self, id: Resource<HostFutureTrailers>) -> wasmtime::Result<Option<Result<Result<Option<Resource<Trailers>>, types::ErrorCode>, ()>>>;
});

delegate_http_trait!(types::HostIncomingBody {
    fn stream(&mut self, id: Resource<HostIncomingBody>) -> wasmtime::Result<Result<Resource<DynInputStream>, ()>>;
    fn finish(&mut self, id: Resource<HostIncomingBody>) -> wasmtime::Result<Resource<HostFutureTrailers>>;
    fn drop(&mut self, id: Resource<HostIncomingBody>) -> wasmtime::Result<()>;
});

delegate_http_trait!(types::HostOutgoingResponse {
    fn new(&mut self, headers: Resource<FieldMap>) -> wasmtime::Result<Resource<HostOutgoingResponse>>;
    fn body(&mut self, id: Resource<HostOutgoingResponse>) -> wasmtime::Result<Result<Resource<HostOutgoingBody>, ()>>;
    fn status_code(&mut self, id: Resource<HostOutgoingResponse>) -> wasmtime::Result<types::StatusCode>;
    fn set_status_code(&mut self, id: Resource<HostOutgoingResponse>, status: types::StatusCode) -> wasmtime::Result<Result<(), ()>>;
    fn headers(&mut self, id: Resource<HostOutgoingResponse>) -> wasmtime::Result<Resource<FieldMap>>;
    fn drop(&mut self, id: Resource<HostOutgoingResponse>) -> wasmtime::Result<()>;
});

delegate_http_trait!(types::HostFutureIncomingResponse {
    fn drop(&mut self, id: Resource<HostFutureIncomingResponse>) -> wasmtime::Result<()>;
    fn get(&mut self, id: Resource<HostFutureIncomingResponse>) -> wasmtime::Result<Option<Result<Result<Resource<HostIncomingResponse>, types::ErrorCode>, ()>>>;
    fn subscribe(&mut self, id: Resource<HostFutureIncomingResponse>) -> wasmtime::Result<Resource<DynPollable>>;
});

delegate_http_trait!(types::HostOutgoingBody {
    fn write(&mut self, id: Resource<HostOutgoingBody>) -> wasmtime::Result<Result<Resource<DynOutputStream>, ()>>;
    fn finish(&mut self, id: Resource<HostOutgoingBody>, ts: Option<Resource<Trailers>>) -> HttpResult<()>;
    fn drop(&mut self, id: Resource<HostOutgoingBody>) -> wasmtime::Result<()>;
});

delegate_http_trait!(types::HostRequestOptions {
    fn new(&mut self) -> wasmtime::Result<Resource<types::RequestOptions>>;
    fn connect_timeout(&mut self, opts: Resource<types::RequestOptions>) -> wasmtime::Result<Option<types::Duration>>;
    fn set_connect_timeout(&mut self, opts: Resource<types::RequestOptions>, duration: Option<types::Duration>) -> wasmtime::Result<Result<(), ()>>;
    fn first_byte_timeout(&mut self, opts: Resource<types::RequestOptions>) -> wasmtime::Result<Option<types::Duration>>;
    fn set_first_byte_timeout(&mut self, opts: Resource<types::RequestOptions>, duration: Option<types::Duration>) -> wasmtime::Result<Result<(), ()>>;
    fn between_bytes_timeout(&mut self, opts: Resource<types::RequestOptions>) -> wasmtime::Result<Option<types::Duration>>;
    fn set_between_bytes_timeout(&mut self, opts: Resource<types::RequestOptions>, duration: Option<types::Duration>) -> wasmtime::Result<Result<(), ()>>;
    fn drop(&mut self, rep: Resource<types::RequestOptions>) -> wasmtime::Result<()>;
});

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn 提取_http_请求目标主机与端口() {
        assert_eq!(
            http_request_target(Some(&Scheme::Http), Some("127.0.0.1:9")).as_deref(),
            Some("127.0.0.1:9")
        );
        assert_eq!(
            http_request_target(Some(&Scheme::Http), Some("api.example")).as_deref(),
            Some("api.example:80")
        );
        assert_eq!(
            http_request_target(Some(&Scheme::Https), Some("api.example")).as_deref(),
            Some("api.example:443")
        );
        assert_eq!(
            http_request_target(None, Some("api.example")).as_deref(),
            Some("api.example:443")
        );
        assert_eq!(
            http_request_target(Some(&Scheme::Http), Some("[::1]:9")).as_deref(),
            Some("[::1]:9")
        );
        assert_eq!(
            http_request_target(Some(&Scheme::Http), Some("[::1]")).as_deref(),
            Some("[::1]:80")
        );
        assert!(http_request_target(Some(&Scheme::Http), Some("user@127.0.0.1:9")).is_none());
        assert!(http_request_target(Some(&Scheme::Http), Some("")).is_none());
        assert!(http_request_target(Some(&Scheme::Other("ftp".into())), Some("a:21")).is_none());
    }

    #[test]
    fn 兜底回收_request_options_时仅删除原类型而不误删复用槽位的新资源() {
        let mut table = ResourceTable::new();

        // 1. 槽位仍为未消费的 HostRequestOptions 时，应被干净删除
        let opts = table.push(HostRequestOptions::default()).unwrap();
        let rep = opts.rep();
        reclaim_leftover_options(&mut table, rep);
        assert!(table.is_empty(), "残留的 HostRequestOptions 应被兜底回收");

        // 2. 若底层已删除 HostRequestOptions 并将同一 rep 复用给返回值 HostFutureIncomingResponse，
        //    不得因盲目 table.delete 而把新资源误删成悬空句柄
        let opts2 = table.push(HostRequestOptions::default()).unwrap();
        let rep2 = opts2.rep();
        let _ = table.delete(opts2).unwrap();
        let reused_resp = table
            .push(HostFutureIncomingResponse::ready(Ok(Err(
                HttpErrorCode::ConnectionRefused,
            ))))
            .unwrap();
        assert_eq!(
            reused_resp.rep(),
            rep2,
            "ResourceTable 空闲链表应复用刚释放的槽位"
        );

        reclaim_leftover_options(&mut table, rep2);
        assert!(
            table.get(&reused_resp).is_ok(),
            "复用同一 rep 的 HostFutureIncomingResponse 绝不能被误删"
        );
        let _ = table.delete(reused_resp).unwrap();
        assert!(table.is_empty());
    }
}
