//! `zpf-dynamic`：运行期动态契约解析、JSON ↔ 确定性 CBOR 编解码校验与动态调用执行器。
//!
//! 支撑 `zpf call` 命令行诊断工具与动态脚本宿主，在不生成静态 Rust/TS 绑定的情况下，
//! 直接依据 `.wit` 契约文件或契约目录发起强类型校验的一元调用与流式调用。

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use bytes::Bytes;
use semver::{Version, VersionReq};
use zpf_codec::{cbor, json, Value};
use zpf_contract::{
    parse_dir, parse_str, Contract, ExpandedFunction, ExpandedInterface, FuncKind, MethodTimeout,
    XDef, XType,
};
use zpf_contract_kernel::KERNEL_CONTRACT_WIT;
use zpf_kernel::error::ZpfError;
use zpf_kernel::host::HostCtx;
use zpf_kernel::ids::{InterfaceId, InterfaceReq};
use zpf_kernel::instance::Codec;
use zpf_kernel::router::{BindMode, InvokeOpts};
use zpf_kernel::stream::Frame;

/// 动态调用与编解码错误。
#[derive(Debug, thiserror::Error)]
pub enum DynamicError {
    /// 读取契约路径失败。
    #[error("无法读取契约路径 {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    /// WIT 契约解析或展开失败。
    #[error("契约解析失败: {0}")]
    Contract(String),
    /// 接口请求字符串无效。
    #[error("无效的接口请求 `{0}`: {1}")]
    InvalidInterfaceReq(String, String),
    /// 找不到匹配的契约包或接口版本。
    #[error("在已加载契约中找不到匹配 `{0}` 的接口定义")]
    InterfaceNotFound(String),
    /// 在目标接口中找不到指定方法。
    #[error("接口 `{interface}` 中不存在方法 `{method}`（可用方法：{available}）")]
    MethodNotFound {
        interface: String,
        method: String,
        available: String,
    },
    /// JSON 入参或流帧未通过 WIT 类型校验。
    #[error("参数校验或编解码失败: {0}")]
    Codec(String),
    /// 调用形态与输入参数不匹配（例如非客户端流传入了 `--input-frames`）。
    #[error("调用形态不匹配: {0}")]
    ShapeMismatch(String),
    /// 内核路由或远端插件返回的调用错误。
    #[error("{0}")]
    Kernel(#[from] ZpfError),
    /// `result<stream<T>, E>` 首帧返回了业务错误 `Err(E)`（附带其规范 JSON 文本）。
    #[error("流返回业务错误: {0}")]
    StreamBusinessError(String),
}

struct LoadedPackage {
    wit_name: String,
    version: Version,
    contract: Contract,
}

/// 运行期动态契约目录索引。
#[derive(Default)]
pub struct DynamicCatalog {
    /// 键为内核包名（`ns.name`）。
    packages: BTreeMap<String, Vec<LoadedPackage>>,
}

impl DynamicCatalog {
    /// 创建仅包含内置 `zpf:kernel@1.0.0` 元契约的目录索引。
    pub fn new() -> Self {
        let mut cat = Self::default();
        let builtin =
            parse_str("builtin:kernel.wit", KERNEL_CONTRACT_WIT).expect("内置 kernel.wit 必须合法");
        cat.insert_contract(builtin);
        cat
    }

    /// 从单个 `.wit` 文件或契约目录加载全部契约（并附带内置 `zpf:kernel@1.0.0`）。
    pub fn from_path(path: &Path) -> Result<Self, DynamicError> {
        let mut cat = Self::new();
        cat.load_path(path)?;
        Ok(cat)
    }

    /// 追加加载一个 `.wit` 文件或契约目录。
    pub fn load_path(&mut self, path: &Path) -> Result<(), DynamicError> {
        if path.is_file() {
            let text = std::fs::read_to_string(path).map_err(|source| DynamicError::Io {
                path: path.to_path_buf(),
                source,
            })?;
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_else(|| path.display().to_string());
            let contract =
                parse_str(&name, &text).map_err(|e| DynamicError::Contract(e.to_string()))?;
            self.insert_contract(contract);
            return Ok(());
        }
        if path.is_dir() {
            // 若目录自身符合单包 WIT 目录（含可选 deps/），优先整体解析以支持跨文件 use；
            // 若目录下放了多个独立包的单文件 .wit（例如应用 contracts/ 目录），回退逐文件加载。
            match parse_dir(path) {
                Ok(contract) => {
                    self.insert_contract(contract);
                    return Ok(());
                }
                Err(dir_err) => {
                    let entries = std::fs::read_dir(path).map_err(|source| DynamicError::Io {
                        path: path.to_path_buf(),
                        source,
                    })?;
                    let mut files: Vec<PathBuf> = entries
                        .flatten()
                        .map(|e| e.path())
                        .filter(|p| p.is_file() && p.extension().is_some_and(|ext| ext == "wit"))
                        .collect();
                    files.sort();
                    if files.is_empty() {
                        return Err(DynamicError::Contract(dir_err.to_string()));
                    }
                    for file in files {
                        let text =
                            std::fs::read_to_string(&file).map_err(|source| DynamicError::Io {
                                path: file.clone(),
                                source,
                            })?;
                        let fname = file
                            .file_name()
                            .map(|n| n.to_string_lossy().into_owned())
                            .unwrap_or_default();
                        let contract = parse_str(&fname, &text).map_err(|e| {
                            DynamicError::Contract(format!("{}: {e}", file.display()))
                        })?;
                        self.insert_contract(contract);
                    }
                    return Ok(());
                }
            }
        }
        Err(DynamicError::Io {
            path: path.to_path_buf(),
            source: std::io::Error::new(std::io::ErrorKind::NotFound, "路径不存在"),
        })
    }

    fn insert_contract(&mut self, contract: Contract) {
        for pkg in &contract.packages {
            let key = pkg.name.replace(':', ".");
            let list = self.packages.entry(key).or_default();
            if list.iter().all(|p| p.version != pkg.version) {
                list.push(LoadedPackage {
                    wit_name: pkg.name.clone(),
                    version: pkg.version.clone(),
                    contract: contract.clone(),
                });
            }
        }
    }

    /// 按接口请求（如 `demo.calc/api@^1` 或精确 `demo.calc/api@1.0.0`）与方法名解析方法签名。
    pub fn resolve_method(
        &self,
        interface_req_or_id: &str,
        method: &str,
    ) -> Result<ResolvedMethod, DynamicError> {
        let req = parse_flexible_interface_req(interface_req_or_id)?;
        let candidates = self
            .packages
            .get(&req.package)
            .ok_or_else(|| DynamicError::InterfaceNotFound(interface_req_or_id.to_string()))?;

        let best = candidates
            .iter()
            .filter(|c| req.req.matches(&c.version))
            .filter(|c| {
                c.contract
                    .package(&c.wit_name)
                    .and_then(|p| p.interface(&req.interface))
                    .is_some()
            })
            .max_by(|a, b| a.version.cmp(&b.version))
            .ok_or_else(|| DynamicError::InterfaceNotFound(interface_req_or_id.to_string()))?;

        let expanded: ExpandedInterface = best
            .contract
            .expand_interface(&best.wit_name, &req.interface)
            .map_err(|e| DynamicError::Contract(e.to_string()))?;

        let available: Vec<String> = expanded.functions.iter().map(wire_method_name).collect();
        let func = expanded
            .functions
            .into_iter()
            .find(|f| wire_method_name(f) == method)
            .ok_or_else(|| DynamicError::MethodNotFound {
                interface: format!("{}/{}@{}", req.package, req.interface, best.version),
                method: method.to_string(),
                available: available.join(", "),
            })?;

        ResolvedMethod::from_expanded(req, best.version.clone(), func)
    }
}

/// 将精确 `InterfaceId`（`pkg/iface@1.0.0` -> `=1.0.0`）或范围 `InterfaceReq`（`pkg/iface@^1`）统一解析为 `InterfaceReq`。
pub fn parse_flexible_interface_req(raw: &str) -> Result<InterfaceReq, DynamicError> {
    if let Ok(id) = InterfaceId::parse(raw) {
        let exact_req = VersionReq::parse(&format!("={}", id.version))
            .map_err(|e| DynamicError::InvalidInterfaceReq(raw.to_string(), e.to_string()))?;
        return Ok(InterfaceReq {
            package: id.package,
            interface: id.interface,
            req: exact_req,
        });
    }
    InterfaceReq::parse(raw).map_err(|e| DynamicError::InvalidInterfaceReq(raw.to_string(), e))
}

/// 函数在内核线上的方法名（与 `zpf-bindgen` 的 `kernel_method` 一致）。
pub fn wire_method_name(f: &ExpandedFunction) -> String {
    match &f.kind {
        FuncKind::Free => f.name.clone(),
        FuncKind::Constructor(r) => format!("{r}.new"),
        FuncKind::Method(r) | FuncKind::Static(r) => format!("{r}.{}", f.name),
    }
}

/// 动态调用形态。
#[derive(Debug, Clone, PartialEq)]
pub enum DynamicShape {
    /// 一元调用：`f(a) -> R`
    Unary { ret: Option<XType> },
    /// 服务端流：`f(a) -> stream<T>`
    ServerStream { item: XType },
    /// 带首帧业务错误的服务端流：`f(a) -> result<stream<T>, E>`
    ServerStreamResult { item: XType, err: Option<XType> },
    /// 客户端流：`f(a, input: stream<I>) -> R`
    ClientStream { input: XType, ret: Option<XType> },
    /// 双向流：`f(a, input: stream<I>) -> stream<T>`
    Duplex { input: XType, item: XType },
    /// 带首帧业务错误的双向流：`f(a, input: stream<I>) -> result<stream<T>, E>`
    DuplexResult {
        input: XType,
        item: XType,
        err: Option<XType>,
    },
}

/// 解析完成的方法描述。
#[derive(Debug, Clone)]
pub struct ResolvedMethod {
    /// 用于 `HostCtx::lookup_one` 的接口请求。
    pub interface_req: InterfaceReq,
    /// 选中的契约版本。
    pub resolved_version: Version,
    /// 内核线方法名。
    pub wire_method: String,
    /// 除 `stream<I>` 参数外的命名参数列表（编码为 CBOR record map）。
    pub non_stream_params: Vec<(String, XType)>,
    /// 调用形态。
    pub shape: DynamicShape,
    /// 契约标注的默认超时。
    pub timeout: Option<MethodTimeout>,
}

impl ResolvedMethod {
    fn from_expanded(
        interface_req: InterfaceReq,
        resolved_version: Version,
        func: ExpandedFunction,
    ) -> Result<Self, DynamicError> {
        let wire_method = wire_method_name(&func);
        let mut non_stream_params = Vec::new();
        let mut input_stream: Option<XType> = None;

        for (pname, pty) in func.params {
            if let XType::Stream(inner) = pty {
                if input_stream.is_some() {
                    return Err(DynamicError::Contract(format!(
                        "方法 `{wire_method}` 包含多个输入流参数"
                    )));
                }
                input_stream = Some(*inner);
            } else {
                non_stream_params.push((pname, pty));
            }
        }

        let effective_ret = match &func.kind {
            FuncKind::Constructor(r) => Some(XType::Own(r.clone())),
            _ => func.result,
        };

        let shape = match (input_stream, effective_ret) {
            (None, Some(XType::Stream(item))) => DynamicShape::ServerStream { item: *item },
            (
                None,
                Some(XType::Result {
                    ok: Some(ok_box),
                    err,
                }),
            ) if matches!(&*ok_box, XType::Stream(_)) => {
                let XType::Stream(item) = *ok_box else {
                    unreachable!()
                };
                DynamicShape::ServerStreamResult {
                    item: *item,
                    err: err.map(|b| *b),
                }
            }
            (None, ret) => DynamicShape::Unary { ret },
            (Some(input), Some(XType::Stream(item))) => DynamicShape::Duplex { input, item: *item },
            (
                Some(input),
                Some(XType::Result {
                    ok: Some(ok_box),
                    err,
                }),
            ) if matches!(&*ok_box, XType::Stream(_)) => {
                let XType::Stream(item) = *ok_box else {
                    unreachable!()
                };
                DynamicShape::DuplexResult {
                    input,
                    item: *item,
                    err: err.map(|b| *b),
                }
            }
            (Some(input), ret) => DynamicShape::ClientStream { input, ret },
        };

        Ok(Self {
            interface_req,
            resolved_version,
            wire_method,
            non_stream_params,
            shape,
            timeout: func.timeout,
        })
    }

    fn args_record_type(&self) -> XType {
        XType::Named {
            name: format!("{}-args", self.wire_method),
            def: Box::new(XDef::Record(self.non_stream_params.clone())),
        }
    }

    /// 校验 JSON 对象入参并编码为确定性 CBOR。空字符串视为空对象 `{}`。
    pub fn encode_args_json(&self, args_json: &str) -> Result<Bytes, DynamicError> {
        let trimmed = args_json.trim();
        let effective = if trimmed.is_empty() { "{}" } else { trimmed };
        let ty = self.args_record_type();
        let val = json::decode(&ty, effective).map_err(|e| DynamicError::Codec(e.to_string()))?;
        let cbor_bytes = cbor::encode(&ty, &val).map_err(|e| DynamicError::Codec(e.to_string()))?;
        Ok(Bytes::from(cbor_bytes))
    }

    /// 校验单帧客户端流 JSON 值并编码为确定性 CBOR。
    pub fn encode_input_frame_json(&self, frame_json: &str) -> Result<Bytes, DynamicError> {
        let input_ty = match &self.shape {
            DynamicShape::ClientStream { input, .. }
            | DynamicShape::Duplex { input, .. }
            | DynamicShape::DuplexResult { input, .. } => input,
            _ => {
                return Err(DynamicError::ShapeMismatch(format!(
                    "方法 `{}` 没有输入流参数",
                    self.wire_method
                )))
            }
        };
        let val = json::decode(input_ty, frame_json.trim())
            .map_err(|e| DynamicError::Codec(e.to_string()))?;
        let bytes = cbor::encode(input_ty, &val).map_err(|e| DynamicError::Codec(e.to_string()))?;
        Ok(Bytes::from(bytes))
    }

    /// 将一元调用返回的 CBOR 应答（或客户端流的单帧返回值）解码并格式化为规范 JSON。
    pub fn decode_return_cbor_to_json(&self, cbor_bytes: &[u8]) -> Result<String, DynamicError> {
        let ret_ty = match &self.shape {
            DynamicShape::Unary { ret } | DynamicShape::ClientStream { ret, .. } => ret.as_ref(),
            _ => {
                return Err(DynamicError::ShapeMismatch(format!(
                    "方法 `{}` 的返回类型是流而非单值",
                    self.wire_method
                )))
            }
        };
        match ret_ty {
            None => {
                if !cbor_bytes.is_empty() {
                    // 校验空返回值为合法 CBOR unit (null / f6)
                    let unit_ty = XType::Tuple(Vec::new());
                    let _ = cbor::decode(&unit_ty, cbor_bytes)
                        .map_err(|e| DynamicError::Codec(e.to_string()))?;
                }
                Ok("null".to_string())
            }
            Some(ty) => {
                let val =
                    cbor::decode(ty, cbor_bytes).map_err(|e| DynamicError::Codec(e.to_string()))?;
                json::encode(ty, &val).map_err(|e| DynamicError::Codec(e.to_string()))
            }
        }
    }

    /// 将服务端流 / 双向流的单帧 CBOR 数据解码为规范 JSON。
    pub fn decode_stream_item_cbor_to_json(
        &self,
        cbor_bytes: &[u8],
    ) -> Result<String, DynamicError> {
        let item_ty = match &self.shape {
            DynamicShape::ServerStream { item }
            | DynamicShape::ServerStreamResult { item, .. }
            | DynamicShape::Duplex { item, .. }
            | DynamicShape::DuplexResult { item, .. } => item,
            _ => {
                return Err(DynamicError::ShapeMismatch(format!(
                    "方法 `{}` 不是输出流方法",
                    self.wire_method
                )))
            }
        };
        let val =
            cbor::decode(item_ty, cbor_bytes).map_err(|e| DynamicError::Codec(e.to_string()))?;
        json::encode(item_ty, &val).map_err(|e| DynamicError::Codec(e.to_string()))
    }

    /// 解码 `result<stream<T>, E>` 的首帧 `result<_, E>`：成功返回 `Ok(())`，业务错误返回 `Err(err_json)`。
    pub fn decode_result_stream_header(
        &self,
        cbor_bytes: &[u8],
    ) -> Result<std::result::Result<(), String>, DynamicError> {
        let err_ty = match &self.shape {
            DynamicShape::ServerStreamResult { err, .. }
            | DynamicShape::DuplexResult { err, .. } => err.clone(),
            _ => {
                return Err(DynamicError::ShapeMismatch(format!(
                    "方法 `{}` 不带 result<stream> 首帧",
                    self.wire_method
                )))
            }
        };
        let header_ty = XType::Result {
            ok: None,
            err: err_ty.clone().map(Box::new),
        };
        let val =
            cbor::decode(&header_ty, cbor_bytes).map_err(|e| DynamicError::Codec(e.to_string()))?;
        match val {
            Value::Result(Ok(_)) => Ok(Ok(())),
            Value::Result(Err(err_box)) => {
                let err_json = match (err_ty.as_ref(), err_box) {
                    (Some(ety), Some(eval)) => {
                        json::encode(ety, &eval).map_err(|e| DynamicError::Codec(e.to_string()))?
                    }
                    _ => "null".to_string(),
                };
                Ok(Err(err_json))
            }
            other => Err(DynamicError::Codec(format!(
                "result<stream> 首帧解码结果异常: {other:?}"
            ))),
        }
    }

    /// 合并用户指定的 `InvokeOpts` 与契约方法级 `@timeout` 默认超时。
    pub fn effective_opts(&self, mut opts: InvokeOpts) -> InvokeOpts {
        if opts.deadline.is_none() && !opts.no_deadline {
            match self.timeout {
                Some(MethodTimeout::DurationMs(ms)) => {
                    opts.deadline =
                        tokio::time::Instant::now().checked_add(Duration::from_millis(ms));
                }
                Some(MethodTimeout::None) => {
                    opts.no_deadline = true;
                }
                None => {}
            }
        }
        opts
    }
}

/// 把 `--input-frames` 的 JSON 数组文本拆解为每一帧独立的原始 JSON 文本列表。
pub fn split_json_array_frames(raw_array_json: &str) -> Result<Vec<String>, DynamicError> {
    let parsed: serde_json::Value = serde_json::from_str(raw_array_json)
        .map_err(|e| DynamicError::Codec(format!("输入流帧必须是合法 JSON 数组: {e}")))?;
    let serde_json::Value::Array(items) = parsed else {
        return Err(DynamicError::Codec(
            "输入流帧顶层必须是 JSON 数组（如 `[1, 2, 3]`）".to_string(),
        ));
    };
    items
        .into_iter()
        .map(|v| serde_json::to_string(&v).map_err(|e| DynamicError::Codec(e.to_string())))
        .collect()
}

/// 通过内核 [`HostCtx`] 执行一次完整的动态调用（一元或任意流形态），每产出一行 JSON 即回调 `on_json_line`。
pub async fn call_dynamic<F>(
    host: &HostCtx,
    resolved: &ResolvedMethod,
    selector: Option<&str>,
    args_json: &str,
    input_frames_json: &[String],
    opts: InvokeOpts,
    mut on_json_line: F,
) -> Result<(), DynamicError>
where
    F: FnMut(&str),
{
    let has_input_stream = matches!(
        resolved.shape,
        DynamicShape::ClientStream { .. }
            | DynamicShape::Duplex { .. }
            | DynamicShape::DuplexResult { .. }
    );
    if !has_input_stream && !input_frames_json.is_empty() {
        return Err(DynamicError::ShapeMismatch(format!(
            "方法 `{}` 不接受客户端输入流帧",
            resolved.wire_method
        )));
    }

    let payload = resolved.encode_args_json(args_json)?;
    let encoded_inputs: Vec<Bytes> = input_frames_json
        .iter()
        .map(|s| resolved.encode_input_frame_json(s))
        .collect::<Result<Vec<_>, _>>()?;

    let req_str = resolved.interface_req.to_string();
    let sel = selector.filter(|s| !s.is_empty());
    let svc = host.lookup_one(&req_str, sel, BindMode::Rebindable)?;
    let call_opts = resolved.effective_opts(opts);

    let outcome = execute_on_service(
        host,
        svc,
        resolved,
        payload,
        &encoded_inputs,
        call_opts,
        &mut on_json_line,
    )
    .await;

    let _ = host.release(svc);
    outcome
}

async fn execute_on_service<F>(
    host: &HostCtx,
    svc: zpf_kernel::host::ServiceRef,
    resolved: &ResolvedMethod,
    payload: Bytes,
    encoded_inputs: &[Bytes],
    opts: InvokeOpts,
    on_json_line: &mut F,
) -> Result<(), DynamicError>
where
    F: FnMut(&str),
{
    match &resolved.shape {
        DynamicShape::Unary { .. } => {
            let reply = host
                .invoke(svc, &resolved.wire_method, payload, Codec::Cbor, opts)
                .await?;
            if reply.codec != Codec::Cbor {
                return Err(DynamicError::Codec(format!(
                    "提供者返回的编码为 {:?}，动态调用期望 CBOR",
                    reply.codec
                )));
            }
            let json_text = resolved.decode_return_cbor_to_json(&reply.payload)?;
            on_json_line(&json_text);
            // 若返回了匿名句柄（如构造函数），动态单次调用立即释放避免句柄泄漏
            for h in reply.handles {
                let _ = host.release(zpf_kernel::host::ServiceRef(h));
            }
            Ok(())
        }
        DynamicShape::ServerStream { .. } => {
            let mut st = host
                .open_stream(svc, &resolved.wire_method, payload, Codec::Cbor, opts)
                .await?;
            let _ = st.tx.send(Frame::End).await;
            drop(st.tx);
            while let Some(frame) = st.rx.recv().await {
                match frame {
                    Frame::Data(b) => {
                        let line = resolved.decode_stream_item_cbor_to_json(&b)?;
                        on_json_line(&line);
                    }
                    Frame::End => break,
                    Frame::Error(err) => return Err(DynamicError::Kernel(err)),
                }
            }
            Ok(())
        }
        DynamicShape::ServerStreamResult { .. } => {
            let mut st = host
                .open_stream(svc, &resolved.wire_method, payload, Codec::Cbor, opts)
                .await?;
            let _ = st.tx.send(Frame::End).await;
            drop(st.tx);
            read_result_stream_frames(&mut st.rx, resolved, on_json_line).await
        }
        DynamicShape::ClientStream { .. } => {
            let mut st = host
                .open_stream(svc, &resolved.wire_method, payload, Codec::Cbor, opts)
                .await?;
            for item in encoded_inputs {
                st.tx.send(Frame::Data(item.clone())).await?;
            }
            st.tx.send(Frame::End).await?;
            drop(st.tx);
            let data = match st.rx.recv().await {
                Some(Frame::Data(b)) => b,
                Some(Frame::Error(err)) => return Err(DynamicError::Kernel(err)),
                Some(Frame::End) | None => {
                    return Err(DynamicError::Codec(format!(
                        "客户端流方法 `{}` 在返回单值前提前结束",
                        resolved.wire_method
                    )))
                }
            };
            let line = resolved.decode_return_cbor_to_json(&data)?;
            match st.rx.recv().await {
                Some(Frame::End) | None => {
                    on_json_line(&line);
                    Ok(())
                }
                Some(Frame::Error(err)) => Err(DynamicError::Kernel(err)),
                Some(Frame::Data(_)) => Err(DynamicError::Codec(format!(
                    "客户端流方法 `{}` 返回值之后仍有多余数据帧",
                    resolved.wire_method
                ))),
            }
        }
        DynamicShape::Duplex { .. } => {
            let mut st = host
                .open_stream(svc, &resolved.wire_method, payload, Codec::Cbor, opts)
                .await?;
            for item in encoded_inputs {
                st.tx.send(Frame::Data(item.clone())).await?;
            }
            st.tx.send(Frame::End).await?;
            drop(st.tx);
            while let Some(frame) = st.rx.recv().await {
                match frame {
                    Frame::Data(b) => {
                        let line = resolved.decode_stream_item_cbor_to_json(&b)?;
                        on_json_line(&line);
                    }
                    Frame::End => break,
                    Frame::Error(err) => return Err(DynamicError::Kernel(err)),
                }
            }
            Ok(())
        }
        DynamicShape::DuplexResult { .. } => {
            let mut st = host
                .open_stream(svc, &resolved.wire_method, payload, Codec::Cbor, opts)
                .await?;
            for item in encoded_inputs {
                st.tx.send(Frame::Data(item.clone())).await?;
            }
            st.tx.send(Frame::End).await?;
            drop(st.tx);
            read_result_stream_frames(&mut st.rx, resolved, on_json_line).await
        }
    }
}

async fn read_result_stream_frames<F>(
    rx: &mut zpf_kernel::stream::FrameReceiver,
    resolved: &ResolvedMethod,
    on_json_line: &mut F,
) -> Result<(), DynamicError>
where
    F: FnMut(&str),
{
    let first_bytes = match rx.recv().await {
        Some(Frame::Data(b)) => b,
        Some(Frame::Error(err)) => return Err(DynamicError::Kernel(err)),
        Some(Frame::End) | None => {
            return Err(DynamicError::Codec(format!(
                "方法 `{}` 的 result<stream> 在首帧之前结束",
                resolved.wire_method
            )))
        }
    };
    if let Err(err_json) = resolved.decode_result_stream_header(&first_bytes)? {
        return Err(DynamicError::StreamBusinessError(err_json));
    }
    while let Some(frame) = rx.recv().await {
        match frame {
            Frame::Data(b) => {
                let line = resolved.decode_stream_item_cbor_to_json(&b)?;
                on_json_line(&line);
            }
            Frame::End => break,
            Frame::Error(err) => return Err(DynamicError::Kernel(err)),
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE_WIT: &str = r#"package demo:math@1.2.0;

interface calc {
  /// @open
  variant expr {
    lit(s64),
    neg(s64),
  }

  sum-pair: func(a: s64, b: s64, label: option<string>) -> string;
  passthrough: func(e: expr) -> expr;
  seq: func(n: u32) -> stream<u32>;
  checked-seq: func(n: s32) -> result<stream<s32>, string>;
}
"#;

    fn sample_catalog() -> DynamicCatalog {
        let mut cat = DynamicCatalog::new();
        let contract = parse_str("math.wit", SAMPLE_WIT).unwrap();
        cat.insert_contract(contract);
        cat
    }

    #[test]
    fn resolves_builtin_kernel_and_custom_contracts() {
        let cat = sample_catalog();
        let status_fn = cat
            .resolve_method("zpf.kernel/lifecycle@^1", "status")
            .unwrap();
        assert_eq!(status_fn.wire_method, "status");

        let sum_fn = cat
            .resolve_method("demo.math/calc@1.2.0", "sum-pair")
            .unwrap();
        assert_eq!(sum_fn.resolved_version, Version::new(1, 2, 0));
        assert!(matches!(sum_fn.shape, DynamicShape::Unary { .. }));
    }

    #[test]
    fn validates_json_args_and_roundtrips_open_variants() {
        let cat = sample_catalog();
        let sum_fn = cat.resolve_method("demo.math/calc@^1", "sum-pair").unwrap();

        // 省略 option 字段自动视作 None
        let cbor_ok = sum_fn.encode_args_json(r#"{"a": 10, "b": 32}"#).unwrap();
        assert!(!cbor_ok.is_empty());

        // 缺少必填字段 b 被严格拒绝
        let missing_err = sum_fn.encode_args_json(r#"{"a": 10}"#).unwrap_err();
        assert!(
            matches!(missing_err, DynamicError::Codec(_)),
            "{missing_err}"
        );

        // 类型不匹配（字符串传给 s64）被拒绝
        let type_err = sum_fn
            .encode_args_json(r#"{"a": "oops", "b": 1}"#)
            .unwrap_err();
        assert!(matches!(type_err, DynamicError::Codec(_)), "{type_err}");

        // 开放变体未知分支透传：v2 端发回 {"cube": 9}，v1 动态客户端可无损转成 JSON
        let pass_fn = cat
            .resolve_method("demo.math/calc@^1", "passthrough")
            .unwrap();
        let unknown_cbor =
            zpf_codec::serde_support::to_vec(&BTreeMap::from([("cube", 9_i64)])).unwrap();
        let json_out = pass_fn.decode_return_cbor_to_json(&unknown_cbor).unwrap();
        assert_eq!(json_out, r#"{"cube":9}"#);
    }

    #[test]
    fn decodes_result_stream_header_ok_and_err() {
        let cat = sample_catalog();
        let m = cat
            .resolve_method("demo.math/calc@^1", "checked-seq")
            .unwrap();
        let ok_bytes =
            zpf_codec::serde_support::to_vec(&zpf_codec::WitResult::<(), String>::Ok(())).unwrap();
        assert_eq!(m.decode_result_stream_header(&ok_bytes).unwrap(), Ok(()));

        let err_bytes = zpf_codec::serde_support::to_vec(&zpf_codec::WitResult::<(), String>::Err(
            "bad-n".into(),
        ))
        .unwrap();
        assert_eq!(
            m.decode_result_stream_header(&err_bytes).unwrap(),
            Err(r#""bad-n""#.to_string())
        );
    }
}
