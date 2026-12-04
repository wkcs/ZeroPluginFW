//! zpf 进程外插件通信协议（ZPP）。
//!
//! 本 crate 提供：
//! - [`frame`]：4 字节大端无符号长度前缀异步分帧与 `max_frame_size` 防放大检查；
//! - [`codec`]：MessagePack（默认，原生二进制 `bin`）与 JSON（调试，标准 base64）双编码及 JSON-RPC 2.0 [`Envelope`]；
//! - [`messages`]：ZPP 对称方法名常量与全套请求/应答/通知载荷结构体；
//! - [`transport`]：`stdio` 与 Unix Domain Socket（`$DATA/run/` 目录 `0700`、文件 `0600`，绝不监听 TCP）；
//! - [`connection`]：读写分离、防管道缓冲死锁的对称多路复用连接 [`Connection`]。
//!
//! 本 crate 保持协议层纯粹性，不依赖 `zpf-abi`、`zpf-kernel` 或 `zpf-sdk`。

pub mod codec;
pub mod connection;
pub mod error;
pub mod frame;
pub mod messages;
pub mod transport;

pub use codec::{
    Envelope, RpcError, RpcErrorData, WireValue, ZppBytes, ZppCodec, DEFAULT_MAX_FRAME_SIZE,
    HANDSHAKE_MAX_FRAME_SIZE, MAX_ALLOWED_FRAME_SIZE, MIN_MAX_FRAME_SIZE, PROTOCOL_VERSION,
};
pub use connection::{BoxRpcFuture, Connection, NoopHandler, RpcHandler};
pub use error::{status, ConnectionError, ProtocolError, ZppError};
