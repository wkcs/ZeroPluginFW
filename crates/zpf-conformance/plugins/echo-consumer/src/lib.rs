//! 一致性测试用的消费者插件：依赖 `test.echo/echo@^1`，自己提供 `test.consumer/relay@1.0.0`。
//!
//! `init` 里按 `[[requires]]` 以 rebindable 方式查找 echo，并调用一次它的 `echo`，
//! 这只有在 echo 已经先启动（`when = "start"` 的启动顺序依赖）时才会成功。
//!
//! # 方法
//!
//! | 方法 | 行为 |
//! |------|------|
//! | `ping` | 转调 echo 的 `echo`，原样返回应答（跨插件一元调用） |
//! | `whoami` | 转调 echo 的 `whoami`，返回其应答，用来验证 `origin` 链里有入口调用方和本插件 |
//! | `relay-panic` | 转调 echo 的 `panic`，结果（成功或错误）原样返回；验证下游故障被内核转成 `Unavailable` 而本插件不受牵连（I-4） |
//! | `relay-sleep` | 转调 echo 的 `sleep`；入站的取消与 deadline 会向下游传播 |
//! | `self-check` | 不使用 provider，返回 `consumer:ok;init-echo=<init 时 echo 的应答>` |
//! | `acl-probe` | 查找一个本插件没有声明的包，用来验证 ACL 拒绝能穿过 ABI 边界 |
//!
//! # 能力对象（手写，不使用 bindgen）
//!
//! 本插件按名字保存收到的对象句柄（[`Handle`]），载荷里的 `<名字>` 指其中一个；名字不存在时返回 `InvalidArgument`。
//!
//! | 方法 | 载荷 | 行为 |
//! |------|------|------|
//! | `obj-make` | `<名字>:<token>` | 调用 echo 的 `obj-new`，把应答里的对象句柄以该名字保存，返回句柄编号 |
//! | `obj-call` | `<名字>` | 在对象上调用 `obj-whoami`，原样返回应答或错误 |
//! | `obj-stream` | `<名字>` | 在对象上打开流 `obj-stream`，返回收到的全部数据帧（拼接） |
//! | `obj-drop` | `<名字>` | 丢弃（释放）该对象句柄，返回 `dropped` |
//! | `obj-borrow-probe` | `<名字>` | 把对象以 `borrow` 参数交给 echo 的 `obj-borrow-probe`，返回其应答 |
//! | `obj-borrow-keep` | `<名字>` | 把对象以 `borrow` 参数交给 echo 的 `obj-keep`，返回其应答（provider 名下的编号） |
//! | `obj-give` | `<名字>` | 把对象以 `own` 参数交给 echo 的 `obj-keep`，再用原编号调用对象；返回 `kept=<echo 的应答>;after-give=<错误码>` |

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};

use zpf_sdk::prelude::*;

/// 测试用的消费者。
pub struct EchoConsumer {
    ctx: HostContext,
    /// 指向 echo 的 rebindable 句柄
    echo: ServiceRef,
    /// `init` 里调用 echo 得到的应答文本
    init_echo: String,
    /// 按名字保存的对象句柄。`Arc` 只是为了能在不持锁的情况下借出（`borrow` 参数跨越 await）。
    objects: Mutex<HashMap<String, Arc<Handle>>>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn text_of(reply: &Reply) -> String {
    String::from_utf8_lossy(&reply.payload).into_owned()
}

fn payload_text(call: &Call) -> Result<&str> {
    std::str::from_utf8(&call.payload).map_err(|_| Error::invalid_argument("载荷不是 UTF-8"))
}

impl EchoConsumer {
    /// 把入站调用原样转给 echo 的同名或指定方法。
    async fn forward(&self, method: &str, call: Call) -> Result<Reply> {
        self.ctx
            .invoke(
                self.echo,
                method,
                call.payload,
                call.codec,
                InvokeOpts::default(),
            )
            .await
    }

    fn object(&self, name: &str) -> Result<Arc<Handle>> {
        lock(&self.objects)
            .get(name)
            .cloned()
            .ok_or_else(|| Error::invalid_argument(format!("没有名为 {name} 的对象")))
    }

    fn take_object(&self, name: &str) -> Result<Handle> {
        let object = lock(&self.objects)
            .remove(name)
            .ok_or_else(|| Error::invalid_argument(format!("没有名为 {name} 的对象")))?;
        Arc::try_unwrap(object).map_err(|_| Error::internal(format!("对象 {name} 仍在使用中")))
    }

    /// 调用第二个提供者 `test.echo2`（不存在时回退到 `self.echo`）上的 `method`，带上句柄参数。
    /// 优先打向独立的第二个实例，避免借入方或接收方在回调对象方法时形成对提供者自身的自调用。
    async fn call_echo(&self, method: &str, handles: Vec<Arg<'_>>) -> Result<Reply> {
        let peer = self
            .ctx
            .lookup_one(
                "test.echo/echo@^1",
                "zpf.provider=test.echo2",
                BindMode::Sticky,
            )
            .ok();
        let target = peer.unwrap_or(self.echo);
        let result = self
            .ctx
            .invoke_with_handles(
                target,
                method,
                Default::default(),
                Codec::Raw,
                InvokeOpts::default(),
                handles,
            )
            .await;
        if let Some(echo2) = peer {
            let _ = self.ctx.release(echo2);
        }
        result
    }

    async fn on_object(&self, target: ServiceRef, method: &str) -> Result<Reply> {
        self.ctx
            .invoke(
                target,
                method,
                Default::default(),
                Codec::Raw,
                InvokeOpts::default(),
            )
            .await
    }

    async fn invoke_objects(&self, call: Call) -> Result<Reply> {
        let arg = payload_text(&call)?.to_string();
        match call.method.as_str() {
            "obj-make" => {
                let (name, token) = arg
                    .split_once(':')
                    .ok_or_else(|| Error::invalid_argument("obj-make 的载荷是 <名字>:<token>"))?;
                let mut reply = self
                    .ctx
                    .invoke(
                        self.echo,
                        "obj-new",
                        token.to_string().into(),
                        Codec::Raw,
                        InvokeOpts::default(),
                    )
                    .await?;
                let handle = reply
                    .handles
                    .pop()
                    .ok_or_else(|| Error::internal("obj-new 的应答没有带句柄"))?;
                let id = handle.id();
                let old = lock(&self.objects).insert(name.to_string(), Arc::new(handle));
                drop(old);
                Ok(Reply::new(id.to_string(), Codec::Raw))
            }
            "obj-call" => {
                let object = self.object(&arg)?;
                self.on_object(object.service(), "obj-whoami").await
            }
            "obj-stream" => {
                let object = self.object(&arg)?;
                let StreamEnd { tx, mut rx } = self
                    .ctx
                    .open_stream(
                        object.service(),
                        "obj-stream",
                        Default::default(),
                        Codec::Raw,
                        InvokeOpts::default(),
                    )
                    .await?;
                tx.end()?;
                let mut got = String::new();
                loop {
                    match rx.recv().await {
                        Some(Frame::Data(data)) => got.push_str(&String::from_utf8_lossy(&data)),
                        Some(Frame::End) | None => break,
                        Some(Frame::Error(e)) => return Err(e),
                    }
                }
                Ok(Reply::new(got, Codec::Raw))
            }
            "obj-drop" => {
                let object = self.take_object(&arg)?;
                drop(object);
                Ok(Reply::new("dropped", Codec::Raw))
            }
            "obj-borrow-probe" | "obj-borrow-keep" => {
                let object = self.object(&arg)?;
                let method = if call.method == "obj-borrow-probe" {
                    "obj-borrow-probe"
                } else {
                    "obj-keep"
                };
                self.call_echo(method, vec![Arg::Borrow(&object)]).await
            }
            "obj-give" => {
                let object = self.take_object(&arg)?;
                let old = object.service();
                let kept = text_of(&self.call_echo("obj-keep", vec![Arg::Own(object)]).await?);
                // 所有权已经转走：原编号不再属于本插件
                let after = match self.on_object(old, "obj-whoami").await {
                    Ok(reply) => format!("ok:{}", text_of(&reply)),
                    Err(e) => format!("{:?}", e.code),
                };
                Ok(Reply::new(
                    format!("kept={kept};after-give={after}"),
                    Codec::Raw,
                ))
            }
            other => Err(Error::invalid_argument(format!("方法不存在: {other}"))),
        }
    }
}

#[zpf_plugin]
#[async_trait::async_trait]
impl Plugin for EchoConsumer {
    async fn init(ctx: &HostContext) -> Result<Self> {
        ctx.register("test.consumer/relay@1.0.0", &[])?;
        let echo = ctx.lookup_one("test.echo/echo@^1", "", BindMode::Rebindable)?;
        let reply = ctx
            .invoke(
                echo,
                "echo",
                "init".into(),
                Codec::Raw,
                InvokeOpts::default(),
            )
            .await?;
        let init_echo = String::from_utf8_lossy(&reply.payload).into_owned();
        Ok(EchoConsumer {
            ctx: ctx.clone(),
            echo,
            init_echo,
            objects: Mutex::new(HashMap::new()),
        })
    }

    async fn invoke(&self, call: Call) -> Result<Reply> {
        match call.method.as_str() {
            "ping" => self.forward("echo", call).await,
            "whoami" => self.forward("whoami", call).await,
            "relay-panic" => self.forward("panic", call).await,
            "relay-sleep" => self.forward("sleep", call).await,
            "self-check" => Ok(Reply::new(
                format!("consumer:ok;init-echo={}", self.init_echo),
                Codec::Raw,
            )),
            "acl-probe" => {
                // 本插件只声明了 test.echo，查找别的包必须被拒绝
                self.ctx
                    .lookup_one("test.forbidden/x@^1", "", BindMode::Rebindable)
                    .map(|_| Reply::new("unexpected: 查找没有被拒绝", Codec::Raw))
            }
            method if method.starts_with("obj-") => self.invoke_objects(call).await,
            other => Err(Error::invalid_argument(format!("方法不存在: {other}"))),
        }
    }
}
