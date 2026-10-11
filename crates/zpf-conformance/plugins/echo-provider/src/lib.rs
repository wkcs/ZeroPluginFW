//! 一致性测试用的提供者插件：提供 `test.echo/echo@1.0.0`。
//!
//! 插件名可以不是 `test.echo`（`zpf-conformance` 会用同一份代码、另一份清单装出 `test.echo2`），
//! 所以回显前缀取自 `ctx.plugin_id()` 里的插件名，测试据此区分是哪个实例应答。
//!
//! # 一元方法
//!
//! | 方法 | 载荷 | 行为 |
//! |------|------|------|
//! | `echo` | 任意 | 回显 `"<插件名>:<载荷>"`，编码原样带回 |
//! | `sleep` | 毫秒数（十进制 ASCII） | 睡眠后返回 `"slept"`；调用被取消（Future 被丢弃）时累加取消计数 |
//! | `panic` | 忽略 | 处理函数 panic |
//! | `fail` | 错误码数字（1..=10） | 返回对应错误码的错误 |
//! | `whoami` | 忽略 | 返回 `caller=<调用方>;origin=<入口链>;traceparent=<...>`，入口链每项是 `名称@版本#发布者指纹`，以逗号分隔 |
//! | `cancelled_count` | 忽略 | 返回 `sleep` 被取消的累计次数（十进制） |
//! | `started_count` | 忽略 | 返回进入 `sleep` 处理函数的累计次数，测试据此确认调用已经到达插件 |
//! | `stream_started_count` | 忽略 | 返回已接受的流的累计条数 |
//! | `stream_sent_count` | 忽略 | 返回 `count` 流成功发出的数据帧累计数 |
//! | `stream_stopped_count` | 忽略 | 返回流因下游断开（错误帧、发送失败）而提前停止的累计次数 |
//!
//! # 流方法
//!
//! - `count`：载荷 n，依次发送 n 个数据帧（内容是序号的十进制文本），然后结束；
//!   发送失败（下游断开、额度被关闭）就停下；
//! - `echo`：回显收到的数据帧，直到对端结束。
//!
//! # 能力对象（手写，不使用 bindgen）
//!
//! 接口上的方法（`object_id == 0`）：
//!
//! | 方法 | 载荷 | 行为 |
//! |------|------|------|
//! | `obj-new` | token（十进制） | 登记 token 的匿名服务，句柄放进应答交给调用方，应答文本是句柄编号 |
//! | `obj-release-count` | token | 返回该 token 收到 `$release` 的累计次数 |
//! | `obj-borrow-probe` | 忽略，请求带 1 个句柄 | 用这个（借来的）句柄调用对象的 `obj-whoami`，再试图把它作为 `own` 参数转移；返回 `used=<应答>;transfer=<错误码>` |
//! | `obj-keep` | 忽略，请求带 1 个句柄 | 留下这个句柄（替换之前留下的），返回它的编号 |
//! | `obj-kept-call` | 忽略 | 在留下的句柄上调用 `obj-whoami`，错误原样返回 |
//! | `obj-kept-drop` | 忽略 | 丢弃留下的句柄，返回 `dropped` |
//!
//! 对象上的方法（`object_id != 0`，即 token）：一元 `obj-whoami` 返回 `object=<object_id>`；
//! `$release` 累加该 token 的计数；流方法 `obj-stream` 发送一帧 `object=<object_id>` 后结束。
//!
//! 计数器属于实例而不是进程：同一个进程里的多个内核、多个用例互不干扰。

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Mutex;
use std::time::Duration;

use zpf_sdk::prelude::*;

/// 这个实例的各种计数，供测试从插件一侧观察取消、超时与流的行为。
#[derive(Default)]
struct Stats {
    /// 进入 `sleep` 处理函数的次数
    started: AtomicUsize,
    /// `sleep` 的处理函数在完成前被丢弃的次数
    cancelled: AtomicUsize,
    /// 接受的流的条数
    stream_started: AtomicUsize,
    /// `count` 流成功发出的数据帧数
    stream_sent: AtomicUsize,
    /// 因下游断开而提前停止的流的条数
    stream_stopped: AtomicUsize,
}

/// 处理函数在没有走到终点就被丢弃时累加计数。
struct CancelGuard<'a> {
    counter: &'a AtomicUsize,
    armed: bool,
}

impl Drop for CancelGuard<'_> {
    fn drop(&mut self) {
        if self.armed {
            self.counter.fetch_add(1, Ordering::SeqCst);
        }
    }
}

/// 测试用的提供者。
pub struct EchoProvider {
    ctx: HostContext,
    /// 插件名（不含版本与发布者），用作回显前缀
    name: String,
    stats: Stats,
    /// 每个 token 收到的 `$release` 次数
    releases: Mutex<BTreeMap<u64, usize>>,
    /// `obj-keep` 留下的句柄
    kept: Mutex<Option<Handle>>,
}

fn lock<T>(mutex: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

/// 请求里恰好一个句柄。
fn single_handle(call: Call) -> Result<Handle> {
    let mut handles = call.handles;
    match (handles.pop(), handles.is_empty()) {
        (Some(handle), true) => Ok(handle),
        _ => Err(Error::invalid_argument(format!(
            "{} 需要恰好一个句柄参数",
            call.method
        ))),
    }
}

fn text_of(reply: &Reply) -> String {
    String::from_utf8_lossy(&reply.payload).into_owned()
}

impl EchoProvider {
    async fn whoami(&self, target: ServiceRef) -> Result<Reply> {
        self.ctx
            .invoke(
                target,
                "obj-whoami",
                Default::default(),
                Codec::Raw,
                InvokeOpts::default(),
            )
            .await
    }

    /// 打在匿名服务上的一元调用。
    fn invoke_object(&self, call: Call) -> Result<Reply> {
        match call.method.as_str() {
            "obj-whoami" => Ok(Reply::new(format!("object={}", call.object_id), Codec::Raw)),
            "$release" => {
                *lock(&self.releases).entry(call.object_id).or_default() += 1;
                Ok(Reply::new("", Codec::Raw))
            }
            other => Err(Error::invalid_argument(format!("对象方法不存在: {other}"))),
        }
    }

    async fn borrow_probe(&self, call: Call) -> Result<Reply> {
        let handle = single_handle(call)?;
        let used = text_of(&self.whoami(handle.service()).await?);
        let target = handle.service();
        let transfer = match self
            .ctx
            .invoke_with_handles(
                target,
                "obj-whoami",
                Default::default(),
                Codec::Raw,
                InvokeOpts::default(),
                vec![Arg::Own(handle)],
            )
            .await
        {
            Ok(_) => "ok".to_string(),
            Err(e) => format!("{:?}", e.code),
        };
        Ok(Reply::new(
            format!("used={used};transfer={transfer}"),
            Codec::Raw,
        ))
    }
}

fn parse_number(payload: &[u8], what: &str) -> Result<u64> {
    std::str::from_utf8(payload)
        .ok()
        .and_then(|text| text.trim().parse::<u64>().ok())
        .ok_or_else(|| Error::invalid_argument(format!("{what} 需要十进制数字载荷")))
}

fn count_reply(counter: &AtomicUsize) -> Reply {
    Reply::new(counter.load(Ordering::SeqCst).to_string(), Codec::Raw)
}

#[zpf_plugin]
#[async_trait::async_trait]
impl Plugin for EchoProvider {
    async fn init(ctx: &HostContext) -> Result<Self> {
        ctx.register("test.echo/echo@1.0.0", &[])?;
        // `plugin_id()` 的形式是 `名称@版本#指纹`
        let name = ctx
            .plugin_id()
            .split('@')
            .next()
            .unwrap_or_default()
            .to_string();
        Ok(EchoProvider {
            ctx: ctx.clone(),
            name,
            stats: Stats::default(),
            releases: Mutex::new(BTreeMap::new()),
            kept: Mutex::new(None),
        })
    }

    async fn invoke(&self, call: Call) -> Result<Reply> {
        if call.object_id != 0 {
            return self.invoke_object(call);
        }
        match call.method.as_str() {
            "obj-new" => {
                let token = parse_number(&call.payload, "obj-new")?;
                let handle = self.ctx.register_anonymous(token)?;
                Ok(Reply::with_handles(
                    handle.id().to_string(),
                    Codec::Raw,
                    vec![handle],
                ))
            }
            "obj-release-count" => {
                let token = parse_number(&call.payload, "obj-release-count")?;
                let count = lock(&self.releases).get(&token).copied().unwrap_or(0);
                Ok(Reply::new(count.to_string(), Codec::Raw))
            }
            "obj-borrow-probe" => self.borrow_probe(call).await,
            "obj-keep" => {
                let handle = single_handle(call)?;
                let id = handle.id();
                // 替换下来的旧句柄在锁外丢弃
                let old = lock(&self.kept).replace(handle);
                drop(old);
                Ok(Reply::new(id.to_string(), Codec::Raw))
            }
            "obj-kept-call" => {
                let target = lock(&self.kept)
                    .as_ref()
                    .map(Handle::service)
                    .ok_or_else(|| Error::invalid_argument("没有留下的句柄"))?;
                self.whoami(target).await
            }
            "obj-kept-drop" => {
                let kept = lock(&self.kept).take();
                drop(kept);
                Ok(Reply::new("dropped", Codec::Raw))
            }
            _ => self.invoke_interface(call).await,
        }
    }

    async fn open_stream(&self, call: Call, end: StreamEnd) -> Result<()> {
        if call.object_id != 0 {
            return match call.method.as_str() {
                "obj-stream" => {
                    end.tx.send(format!("object={}", call.object_id)).await?;
                    Ok(())
                }
                other => Err(Error::invalid_argument(format!(
                    "对象流方法不存在: {other}"
                ))),
            };
        }
        self.open_interface_stream(call, end).await
    }
}

impl EchoProvider {
    async fn invoke_interface(&self, call: Call) -> Result<Reply> {
        match call.method.as_str() {
            "echo" => {
                let mut out = format!("{}:", self.name).into_bytes();
                out.extend_from_slice(&call.payload);
                Ok(Reply::new(out, call.codec))
            }
            "sleep" => {
                let millis = parse_number(&call.payload, "sleep")?;
                self.stats.started.fetch_add(1, Ordering::SeqCst);
                let mut guard = CancelGuard {
                    counter: &self.stats.cancelled,
                    armed: true,
                };
                tokio::time::sleep(Duration::from_millis(millis)).await;
                guard.armed = false;
                Ok(Reply::new("slept", Codec::Raw))
            }
            "panic" => panic!("{} 的 panic 方法被调用", self.name),
            "fail" => {
                let number = parse_number(&call.payload, "fail")?;
                let code = u32::try_from(number)
                    .ok()
                    .and_then(ErrorCode::from_u32)
                    .ok_or_else(|| Error::invalid_argument(format!("无效的错误码 {number}")))?;
                Err(Error::new(code, "fail 方法按请求失败"))
            }
            "whoami" => {
                let meta = &call.meta;
                let origin = meta
                    .origin
                    .iter()
                    .map(|o| format!("{}@{}#{}", o.name, o.version, o.publisher))
                    .collect::<Vec<_>>()
                    .join(",");
                let text = format!(
                    "caller={};origin={origin};traceparent={}",
                    meta.caller.as_deref().unwrap_or(""),
                    meta.traceparent.as_deref().unwrap_or("")
                );
                Ok(Reply::new(text, Codec::Raw))
            }
            "cancelled_count" => Ok(count_reply(&self.stats.cancelled)),
            "started_count" => Ok(count_reply(&self.stats.started)),
            "stream_started_count" => Ok(count_reply(&self.stats.stream_started)),
            "stream_sent_count" => Ok(count_reply(&self.stats.stream_sent)),
            "stream_stopped_count" => Ok(count_reply(&self.stats.stream_stopped)),
            other => Err(Error::invalid_argument(format!("方法不存在: {other}"))),
        }
    }

    async fn open_interface_stream(&self, call: Call, end: StreamEnd) -> Result<()> {
        match call.method.as_str() {
            "count" => {
                // 先校验参数：载荷不对就在碰流之前拒绝，对端的打开直接失败
                let n = parse_number(&call.payload, "count")?;
                self.stats.stream_started.fetch_add(1, Ordering::SeqCst);
                // 接收端留着不丢弃，免得对端的帧被当成“没人读”
                let StreamEnd { tx, rx: _rx } = end;
                for i in 0..n {
                    if let Err(e) = tx.send(i.to_string()).await {
                        // 下游断开（错误帧、对端离开、额度被关闭）：停下
                        self.stats.stream_stopped.fetch_add(1, Ordering::SeqCst);
                        return Err(e);
                    }
                    self.stats.stream_sent.fetch_add(1, Ordering::SeqCst);
                }
                Ok(())
            }
            "echo" => {
                self.stats.stream_started.fetch_add(1, Ordering::SeqCst);
                let StreamEnd { tx, mut rx } = end;
                while let Some(frame) = rx.recv().await {
                    match frame {
                        Frame::Data(data) => {
                            if let Err(e) = tx.send(data).await {
                                self.stats.stream_stopped.fetch_add(1, Ordering::SeqCst);
                                return Err(e);
                            }
                        }
                        // 对端正常结束：返回 Ok，由 SDK 补发 End
                        Frame::End => return Ok(()),
                        Frame::Error(_) => {
                            self.stats.stream_stopped.fetch_add(1, Ordering::SeqCst);
                            return Ok(());
                        }
                    }
                }
                Ok(())
            }
            other => Err(Error::invalid_argument(format!("方法不存在: {other}"))),
        }
    }
}
