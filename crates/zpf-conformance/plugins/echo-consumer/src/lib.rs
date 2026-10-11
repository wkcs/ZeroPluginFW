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

use zpf_sdk::prelude::*;

/// 测试用的消费者。
pub struct EchoConsumer {
    ctx: HostContext,
    /// 指向 echo 的 rebindable 句柄
    echo: ServiceRef,
    /// `init` 里调用 echo 得到的应答文本
    init_echo: String,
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
            other => Err(Error::invalid_argument(format!("方法不存在: {other}"))),
        }
    }
}
