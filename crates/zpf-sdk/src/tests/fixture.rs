//! 测试插件：按方法名表现出各种行为，用来驱动 SDK 的各条路径。
//!
//! 每个测试用独一无二的插件标识取得自己的 [`TestEnv`]（全局表按标识索引，测试之间互不干扰）。

use std::collections::HashMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use async_trait::async_trait;
use bytes::Bytes;

use crate::wire::lock;
use crate::{
    Arg, BindMode, Call, Codec, Error, ErrorCode, Frame, Handle, HostContext, InvokeOpts, LogLevel,
    Plugin, Reply, Result, ServiceRef, StreamEnd,
};

/// 出站调用携带句柄的测试统一打到这个编号上（假内核不校验句柄）。
pub(crate) const PEER: ServiceRef = ServiceRef(9);

/// 一个测试实例的可观测状态。
#[derive(Default)]
pub(crate) struct TestEnv {
    pub events: Mutex<Vec<String>>,
    pub config: Mutex<Vec<u8>>,
    pub ctx: Mutex<Option<HostContext>>,
    /// `DropFlag` 被丢弃的次数（用来确认被取消的处理函数确实被中止了）
    pub drops: AtomicUsize,
    /// 处理函数已经开始执行并挂起的次数
    pub parked: AtomicUsize,
    /// `count` 流已经发出的数据帧数
    pub sent: AtomicUsize,
    /// 处理函数留下的句柄（测试控制它们何时被丢弃）
    pub stash: Mutex<Vec<Handle>>,
}

impl TestEnv {
    pub(crate) fn event(&self, what: &str) {
        lock(&self.events).push(what.to_string());
    }

    pub(crate) fn events(&self) -> Vec<String> {
        lock(&self.events).clone()
    }

    pub(crate) fn ctx(&self) -> HostContext {
        lock(&self.ctx).clone().expect("init 尚未成功")
    }
}

pub(crate) fn env(id: &str) -> Arc<TestEnv> {
    static ENVS: OnceLock<Mutex<HashMap<String, Arc<TestEnv>>>> = OnceLock::new();
    lock(ENVS.get_or_init(Default::default))
        .entry(id.to_string())
        .or_default()
        .clone()
}

/// 丢弃时计数，用来观察处理函数的 Future 是否被丢弃。
struct DropFlag(Arc<TestEnv>);

impl Drop for DropFlag {
    fn drop(&mut self) {
        self.0.drops.fetch_add(1, Ordering::SeqCst);
    }
}

pub(crate) struct TestPlugin {
    ctx: HostContext,
    env: Arc<TestEnv>,
}

fn text(bytes: &[u8]) -> String {
    String::from_utf8_lossy(bytes).into_owned()
}

fn parse_usize(bytes: &[u8]) -> usize {
    text(bytes).parse().expect("载荷是十进制数字")
}

fn handle_and_rest(payload: &[u8]) -> (ServiceRef, Bytes) {
    let handle = u64::from_le_bytes(payload[..8].try_into().expect("载荷以 8 字节句柄开头"));
    (ServiceRef(handle), Bytes::copy_from_slice(&payload[8..]))
}

pub(crate) fn with_handle(handle: u64, rest: &[u8]) -> Vec<u8> {
    let mut v = handle.to_le_bytes().to_vec();
    v.extend_from_slice(rest);
    v
}

#[async_trait]
impl Plugin for TestPlugin {
    async fn init(ctx: &HostContext) -> Result<Self> {
        let env = env(ctx.plugin_id());
        env.event("init");
        *lock(&env.config) = ctx.config().to_vec();
        match ctx.config().as_ref() {
            b"fail" => return Err(Error::internal("init 失败（测试注入）")),
            b"panic" => panic!("init 里 panic"),
            _ => {}
        }
        *lock(&env.ctx) = Some(ctx.clone());
        Ok(TestPlugin {
            ctx: ctx.clone(),
            env,
        })
    }

    async fn start(&self) -> Result<()> {
        self.env.event("start");
        Ok(())
    }

    async fn stop(&self) -> Result<()> {
        self.env.event("stop");
        Ok(())
    }

    async fn invoke(&self, call: Call) -> Result<Reply> {
        let env = &self.env;
        match call.method.as_str() {
            "echo" => {
                let mut out = b"echo:".to_vec();
                out.extend_from_slice(&call.payload);
                Ok(Reply::new(out, call.codec))
            }
            "meta" => {
                let m = &call.meta;
                let origin: Vec<String> = m
                    .origin
                    .iter()
                    .map(|o| format!("{}/{}/{}", o.name, o.version, o.publisher))
                    .collect();
                let headers: Vec<String> =
                    m.headers.iter().map(|(k, v)| format!("{k}={v}")).collect();
                Ok(Reply::new(
                    format!(
                        "caller={};origin={};trace={};headers={};deadline={}",
                        m.caller.clone().unwrap_or_default(),
                        origin.join(","),
                        m.traceparent.clone().unwrap_or_default(),
                        headers.join(","),
                        m.deadline.is_some()
                    ),
                    Codec::Raw,
                ))
            }
            "fail" => {
                let code = ErrorCode::from_u32(parse_usize(&call.payload) as u32).unwrap();
                Err(Error::new(code, "处理函数返回的错误").with_retryable(true))
            }
            "panic" => panic!("处理函数炸了"),
            "hold" => {
                let _flag = DropFlag(env.clone());
                env.parked.fetch_add(1, Ordering::SeqCst);
                std::future::pending::<()>().await;
                unreachable!()
            }
            "sleep" => {
                tokio::time::sleep(std::time::Duration::from_millis(
                    parse_usize(&call.payload) as u64
                ))
                .await;
                Ok(Reply::new(call.payload, Codec::Raw))
            }
            "thread" => {
                let name = std::thread::current().name().unwrap_or("").to_string();
                let workers = tokio::runtime::Handle::current().metrics().num_workers();
                Ok(Reply::new(format!("{name}|{workers}"), Codec::Raw))
            }
            "relay" => {
                let (handle, rest) = handle_and_rest(&call.payload);
                let mut opts = InvokeOpts::default();
                if let Some(ms) = call.meta.headers.get("timeout-ms") {
                    opts = opts.with_timeout(std::time::Duration::from_millis(
                        ms.parse().expect("timeout-ms 是数字"),
                    ));
                }
                if let Some(v) = call.meta.headers.get("out-header") {
                    opts = opts.with_header("x-out", v.clone());
                }
                // 下游的错误原样返回，不做任何改写
                self.ctx.invoke(handle, "m", rest, Codec::Raw, opts).await
            }
            "register" => {
                let id = self
                    .ctx
                    .register("test.iface/x@1.0.0", &[("vendor", "zpf"), ("k", "v")])?;
                Ok(Reply::new(id.to_le_bytes().to_vec(), Codec::Raw))
            }
            "lookup" => {
                let svc = self
                    .ctx
                    .lookup_one("test.iface/x@^1", "vendor=zpf", BindMode::Sticky)?;
                Ok(Reply::new(svc.0.to_le_bytes().to_vec(), Codec::Raw))
            }
            "lookup-missing" => {
                self.ctx
                    .lookup_one("test.missing/x@^1", "", BindMode::Rebindable)?;
                unreachable!("假内核对 missing 返回 NotFound")
            }
            "lookup-all" => {
                let all = self.ctx.lookup_all("test.iface/x@^1", "")?;
                let ids: Vec<String> = all.iter().map(|s| s.0.to_string()).collect();
                Ok(Reply::new(ids.join(","), Codec::Raw))
            }
            "release" => {
                self.ctx
                    .release(ServiceRef(parse_usize(&call.payload) as u64))?;
                Ok(Reply::new(Bytes::new(), Codec::Raw))
            }
            "log" => {
                self.ctx.log(LogLevel::Info, &text(&call.payload));
                Ok(Reply::new(Bytes::new(), Codec::Raw))
            }
            "consume" => {
                let (handle, _) = handle_and_rest(&call.payload);
                let end = self
                    .ctx
                    .open_stream(
                        handle,
                        "stream",
                        Bytes::new(),
                        Codec::Raw,
                        InvokeOpts::default(),
                    )
                    .await?;
                let StreamEnd { tx, mut rx } = end;
                for i in 0..5 {
                    tx.send(i.to_string()).await?;
                }
                tx.end()?;
                let mut got = Vec::new();
                loop {
                    match rx.recv().await {
                        Some(Frame::Data(d)) => got.push(text(&d)),
                        Some(Frame::End) | None => break,
                        Some(Frame::Error(e)) => return Err(e),
                    }
                }
                Ok(Reply::new(got.join(","), Codec::Raw))
            }
            "open-fail" => {
                let (handle, _) = handle_and_rest(&call.payload);
                let err = self
                    .ctx
                    .open_stream(
                        handle,
                        "stream",
                        Bytes::new(),
                        Codec::Raw,
                        InvokeOpts::default(),
                    )
                    .await
                    .err()
                    .expect("假内核让打开失败");
                Err(err)
            }
            // ----- 句柄 -----
            "anon" => {
                let handle = self
                    .ctx
                    .register_anonymous(parse_usize(&call.payload) as u64)?;
                Ok(Reply::with_handles(
                    handle.id().to_string(),
                    Codec::Raw,
                    vec![handle],
                ))
            }
            "anon-drop" => {
                let handle = self
                    .ctx
                    .register_anonymous(parse_usize(&call.payload) as u64)?;
                let id = handle.id();
                drop(handle);
                Ok(Reply::new(id.to_string(), Codec::Raw))
            }
            "object" => {
                let ids: Vec<String> = call.handles.iter().map(|h| h.id().to_string()).collect();
                Ok(Reply::new(
                    format!("object={};handles={}", call.object_id, ids.join(",")),
                    Codec::Raw,
                ))
            }
            "take-first" => {
                let mut call = call;
                let first = call.handles.remove(0);
                Ok(Reply::with_handles(Bytes::new(), Codec::Raw, vec![first]))
            }
            "$release" => {
                env.event(&format!("$release:{}", call.object_id));
                Ok(Reply::new(Bytes::new(), Codec::Raw))
            }
            "pass-own" => {
                let handle = self.ctx.register_anonymous(5)?;
                let id = handle.id();
                let outcome = self
                    .ctx
                    .invoke_with_handles(
                        PEER,
                        "m",
                        Bytes::new(),
                        Codec::Raw,
                        InvokeOpts::default(),
                        vec![Arg::Own(handle)],
                    )
                    .await;
                let tag = match outcome {
                    Ok(_) => "ok".to_string(),
                    Err(e) => format!("{:?}", e.code),
                };
                Ok(Reply::new(format!("{tag}:{id}"), Codec::Raw))
            }
            "pass-borrow" => {
                let handle = self.ctx.register_anonymous(6)?;
                self.ctx
                    .invoke_with_handles(
                        PEER,
                        "m",
                        Bytes::new(),
                        Codec::Raw,
                        InvokeOpts::default(),
                        vec![Arg::Borrow(&handle)],
                    )
                    .await?;
                // 借出之后原句柄仍然可以使用
                self.ctx
                    .invoke(
                        handle.service(),
                        "after",
                        Bytes::new(),
                        Codec::Raw,
                        InvokeOpts::default(),
                    )
                    .await?;
                Ok(Reply::new(handle.id().to_string(), Codec::Raw))
            }
            "recv-obj" => {
                let reply = self
                    .ctx
                    .invoke(PEER, "m", Bytes::new(), Codec::Raw, InvokeOpts::default())
                    .await?;
                let mut ids = Vec::new();
                for handle in &reply.handles {
                    self.ctx
                        .invoke(
                            handle.service(),
                            "use",
                            Bytes::new(),
                            Codec::Raw,
                            InvokeOpts::default(),
                        )
                        .await?;
                    ids.push(handle.id().to_string());
                }
                Ok(Reply::new(ids.join(","), Codec::Raw))
            }
            "stash" => {
                let handle = self.ctx.register_anonymous(8)?;
                let id = handle.id();
                lock(&env.stash).push(handle);
                Ok(Reply::new(id.to_string(), Codec::Raw))
            }
            other => Err(Error::invalid_argument(format!("未知方法 {other}"))),
        }
    }

    async fn open_stream(&self, call: Call, end: StreamEnd) -> Result<()> {
        let env = &self.env;
        match call.method.as_str() {
            "count" => {
                for i in 0..parse_usize(&call.payload) {
                    end.tx.send(i.to_string()).await?;
                    env.sent.fetch_add(1, Ordering::SeqCst);
                }
                Ok(())
            }
            "echo" => {
                let StreamEnd { tx, mut rx } = end;
                loop {
                    match rx.recv().await {
                        Some(Frame::Data(d)) => tx.send(d).await?,
                        Some(Frame::End) | None => return Ok(()),
                        Some(Frame::Error(e)) => return Err(e),
                    }
                }
            }
            "sink" => {
                let StreamEnd { tx: _tx, mut rx } = end;
                loop {
                    match rx.recv().await {
                        Some(Frame::Data(_)) => {}
                        Some(Frame::End) | None => return Ok(()),
                        Some(Frame::Error(e)) => return Err(e),
                    }
                }
            }
            "reject" => Err(Error::invalid_argument("拒绝这条流")),
            "object" => {
                end.tx.send(format!("object={}", call.object_id)).await?;
                Ok(())
            }
            "fail-after" => {
                end.tx.send("first").await?;
                Err(Error::not_found("后来失败"))
            }
            "panic-after" => {
                end.tx.send("first").await?;
                panic!("流处理函数炸了");
            }
            "panic-before" => panic!("流处理函数在使用流之前炸了"),
            "hold" => {
                let _flag = DropFlag(env.clone());
                end.accept();
                env.parked.fetch_add(1, Ordering::SeqCst);
                std::future::pending::<()>().await;
                unreachable!()
            }
            "hold-unaccepted" => {
                let _flag = DropFlag(env.clone());
                let _end = end;
                env.parked.fetch_add(1, Ordering::SeqCst);
                std::future::pending::<()>().await;
                unreachable!()
            }
            "oversize" => {
                let too_big = vec![0u8; end.tx.max_frame_size() + 1];
                let err = end.tx.send(too_big).await.expect_err("超大帧必须被拒绝");
                assert_eq!(err.code, ErrorCode::InvalidArgument);
                end.tx.send("after").await?;
                Ok(())
            }
            "send-after-end" => {
                end.tx.end()?;
                let err = end.tx.send("late").await.expect_err("End 之后不能再发数据");
                assert_eq!(err.code, ErrorCode::InvalidArgument);
                assert!(end.tx.end().is_err());
                Ok(())
            }
            _ => Err(Error::invalid_argument(format!(
                "方法不存在: {}",
                call.method
            ))),
        }
    }
}

/// 只用默认方法的最小插件（测试 `open_stream` 的默认实现与 `entry_v1`）。
pub(crate) struct NullPlugin;

#[async_trait]
impl Plugin for NullPlugin {
    async fn init(_ctx: &HostContext) -> Result<Self> {
        Ok(NullPlugin)
    }

    async fn invoke(&self, call: Call) -> Result<Reply> {
        Ok(Reply::new(call.payload, call.codec))
    }
}
