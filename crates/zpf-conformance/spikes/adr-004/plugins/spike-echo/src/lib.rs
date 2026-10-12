//! ADR-004 预研插件（方案 A）：最小的回显插件，用真实的 `#[zpf_plugin]` 与 SDK 实现。
//!
//! 所有 30 份拷贝、延迟测量的 cdylib 都由这个 crate 构建。它不依赖任何内核代码，
//! 与生产插件一样只依赖 `zpf-sdk`。
//!
//! # 方法
//!
//! | 方法 | 载荷 | 行为 |
//! |------|------|------|
//! | `echo` | 任意（延迟测量用 1 KiB，`Raw` 编码） | 原样返回载荷与编码，不拷贝（`Bytes` 引用计数） |
//! | `echo_cbor` | CBOR 字节串（`list<u8>`，测量用 1024 字节） | 解码后再按确定性 CBOR 编码返回。供含 CBOR 的全链路校准 |
//! | `static_addr` | 忽略 | 返回本动态库内一个静态变量的地址（十进制）。不同文件的拷贝被各自装入，地址互不相同，用来证明 30 份拷贝确实是 30 份独立的映像 |
//! | `thread_name` | 忽略 | 返回处理函数所在线程的名字，用来证明处理函数跑在插件自建运行时的工作线程上 |

use zpf_sdk::prelude::*;

/// 用来取地址的静态变量：每个被装入的动态库映像各有一份。
static MARKER: u8 = 0;

/// 回显插件。
pub struct SpikeEcho;

#[zpf_plugin]
#[async_trait::async_trait]
impl Plugin for SpikeEcho {
    async fn init(ctx: &HostContext) -> Result<Self> {
        // 所有拷贝提供同一个接口，驱动用 `lookup_all` 逐个绑定
        ctx.register("spike.echo/echo@1.0.0", &[])?;
        Ok(SpikeEcho)
    }

    async fn invoke(&self, call: Call) -> Result<Reply> {
        match call.method.as_str() {
            "echo" => Ok(Reply::new(call.payload, call.codec)),
            "echo_cbor" => {
                let body: zpf_codec::serde_support::serde_bytes::ByteBuf =
                    zpf_codec::serde_support::from_slice(&call.payload)
                        .map_err(|e| Error::invalid_argument(e.to_string()))?;
                let encoded = zpf_codec::serde_support::to_vec(&body)
                    .map_err(|e| Error::internal(e.to_string()))?;
                Ok(Reply::new(encoded, Codec::Cbor))
            }
            "static_addr" => {
                let addr = std::ptr::addr_of!(MARKER) as usize;
                Ok(Reply::new(addr.to_string(), Codec::Raw))
            }
            "thread_name" => {
                let name = std::thread::current().name().unwrap_or("").to_string();
                Ok(Reply::new(name, Codec::Raw))
            }
            other => Err(Error::invalid_argument(format!("方法不存在: {other}"))),
        }
    }
}
