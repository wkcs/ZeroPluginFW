//! 最小的 `zpf:guest@1` 回显组件。
//!
//! 本 crate 不是工作区成员。绑定指向 `zpf-loader-wasm/wit` 目录：`guest.wit`
//! 导入了 WASI 0.2，这些包在同目录的 `deps/` 里，单文件路径解析不到它们。
//!
//! 测试只调用一次 `cargo build --target wasm32-wasip2`。该目标直接产出组件。
//! 若某次工具链改成只产出 core module，再在构建脚本里接 `wasm-tools component new`，
//! 不要让测试多跑一条命令。

wit_bindgen::generate!({
    path: "../../../zpf-loader-wasm/wit",
    world: "zpf-plugin",
    generate_all,
});

use std::sync::atomic::{AtomicUsize, Ordering};

use zpf::guest::types::{Call, Codec, Error, Frame, Reply};

/// 与 native echo 相同的流计数。每个组件实例一份线性内存，静态量不会串到别的实例。
static STREAM_STARTED: AtomicUsize = AtomicUsize::new(0);
static STREAM_SENT: AtomicUsize = AtomicUsize::new(0);
static STREAM_STOPPED: AtomicUsize = AtomicUsize::new(0);

struct Echo;

/// 与内核 `ErrorCode::default_retryable` 相同：
/// 只有 2（Unavailable）和 9（PluginFault）默认可重试。
fn default_retryable(code: u32) -> bool {
    matches!(code, 2 | 9)
}

fn guest_error(code: u32, message: impl Into<String>) -> Error {
    Error {
        code,
        message: message.into(),
        details: None,
        retryable: default_retryable(code),
    }
}

fn plain(call: Call) -> Reply {
    Reply {
        payload: call.payload,
        codec: call.codec,
        handles: Vec::new(),
    }
}

/// 载荷是十进制错误码（1..=10）。`retryable` 按上面的默认表硬编码。
fn fail(payload: &[u8]) -> Result<Reply, Error> {
    let text = std::str::from_utf8(payload).unwrap_or("");
    let code = text.trim().parse::<u32>().unwrap_or(0);
    if !(1..=10).contains(&code) {
        return Err(guest_error(4, "无效的错误码"));
    }
    Err(Error {
        code,
        message: "fail 方法按请求失败".into(),
        details: None,
        retryable: default_retryable(code),
    })
}

/// 把入站元数据打成一行，供加载器测试核对解码结果。
fn meta_line(call: &Call) -> String {
    let deadline = call
        .meta
        .deadline_ms
        .map(|n| n.to_string())
        .unwrap_or_default();
    let trace = call.meta.traceparent.clone().unwrap_or_default();
    let headers = call
        .meta
        .headers
        .iter()
        .map(|(key, value)| format!("{key}={value}"))
        .collect::<Vec<_>>()
        .join(",");
    let handles = call
        .handles
        .iter()
        .map(|handle| handle.to_string())
        .collect::<Vec<_>>()
        .join(",");
    format!(
        "caller={};origin={};trace={trace};deadline={deadline};headers={headers};object={};handles={handles}",
        call.meta.caller,
        call.meta.origin.join(","),
        call.object_id,
    )
}

impl exports::zpf::guest::plugin::Guest for Echo {
    fn init(_config: Vec<u8>) -> Result<(), Error> {
        Ok(())
    }

    fn start() -> Result<(), Error> {
        Ok(())
    }

    fn stop() -> Result<(), Error> {
        Ok(())
    }

    fn handle_invoke(call: Call) -> Result<Reply, Error> {
        // `hold` 让装入测试停在宿主导入里，用来观察 destroy / cancel。
        if call.method == "hold" {
            zpf::guest::host::log(1, "hold");
            return Ok(plain(call));
        }
        // 加载器探针（`meta` 等）也会带上非 0 的 object-id，不能在这里全部截走。
        if call.object_id != 0 && call.method == "obj-whoami" {
            return Ok(Reply {
                payload: format!("object={}", call.object_id).into_bytes(),
                codec: Codec::Raw,
                handles: Vec::new(),
            });
        }
        match call.method.as_str() {
            // 载荷与编码原样返回。不能附加标记，否则和“没进 guest”分不清。
            "echo" => Ok(plain(call)),
            // 只有这条会附加标记。实例化测试靠它确认调用进了 guest。
            "probe" => {
                let mut payload = call.payload;
                payload.extend_from_slice(b"|zpf-guest");
                Ok(Reply {
                    payload,
                    codec: call.codec,
                    handles: Vec::new(),
                })
            }
            "fail" => fail(&call.payload),
            "meta" => Ok(Reply {
                payload: meta_line(&call).into_bytes(),
                codec: zpf::guest::types::Codec::Raw,
                handles: Vec::new(),
            }),
            // 应答里带一个普通句柄，加载器应原样写进 ZResult。
            "give-handle" => Ok(Reply {
                payload: Vec::new(),
                codec: call.codec,
                handles: vec![5],
            }),
            // 位 63 置位。加载器应向内核返回 PluginFault，且不要把这张表写进 ZResult。
            "bad-handle" => Ok(Reply {
                payload: Vec::new(),
                codec: call.codec,
                handles: vec![1 << 63],
            }),
            // 应答一个位 63 为 0 的句柄。加载器应写成 8 字节小端。
            "reply-seven" => Ok(Reply {
                payload: Vec::new(),
                codec: call.codec,
                handles: vec![7],
            }),
            // token 原样交给内核；返回的句柄编号与 token 不是同一个数。
            "obj-new" => {
                let token = parse_number(&call.payload, "obj-new")?;
                let handle = zpf::guest::host::register_anonymous(token)?;
                Ok(Reply {
                    payload: handle.to_string().into_bytes(),
                    codec: Codec::Raw,
                    handles: vec![handle],
                })
            }
            "stream_started_count" => Ok(count_reply(&STREAM_STARTED)),
            "stream_sent_count" => Ok(count_reply(&STREAM_SENT)),
            "stream_stopped_count" => Ok(count_reply(&STREAM_STOPPED)),
            _ => Err(guest_error(4, format!("方法不存在: {}", call.method))),
        }
    }

    fn handle_stream(call: Call, sid: u64) -> Result<(), Error> {
        if call.object_id != 0 {
            return match call.method.as_str() {
                "obj-stream" => {
                    STREAM_STARTED.fetch_add(1, Ordering::SeqCst);
                    let text = format!("object={}", call.object_id);
                    write_data(sid, text.as_bytes())?;
                    Ok(())
                }
                other => Err(guest_error(4, format!("对象流方法不存在: {other}"))),
            };
        }
        match call.method.as_str() {
            "count" => count_stream(sid, &call.payload),
            "echo" => echo_stream(sid),
            "cancel-queued" => cancel_queued(sid),
            other => Err(guest_error(4, format!("方法不存在: {other}"))),
        }
    }

    fn export_state() -> Result<Vec<u8>, Error> {
        Ok(Vec::new())
    }

    fn import_state(_state: Vec<u8>) -> Result<(), Error> {
        Ok(())
    }
}

fn count_reply(counter: &AtomicUsize) -> Reply {
    Reply {
        payload: counter.load(Ordering::SeqCst).to_string().into_bytes(),
        codec: Codec::Raw,
        handles: Vec::new(),
    }
}

fn parse_number(payload: &[u8], what: &str) -> Result<u64, Error> {
    std::str::from_utf8(payload)
        .ok()
        .and_then(|text| text.trim().parse::<u64>().ok())
        .ok_or_else(|| guest_error(4, format!("{what} 需要十进制数字载荷")))
}

fn write_data(sid: u64, data: &[u8]) -> Result<(), Error> {
    zpf::guest::host::stream_write(sid, &Frame::Data(data.to_vec()))
}

/// 依次发送 `0..n`。额度不足时 `stream-write` 挂起，不在这里返回错误。
fn count_stream(sid: u64, payload: &[u8]) -> Result<(), Error> {
    let n = parse_number(payload, "count")?;
    STREAM_STARTED.fetch_add(1, Ordering::SeqCst);
    // 测试靠这条日志确认已经进入发送，并且还没有从 `stream-write` 返回。
    zpf::guest::host::log(1, "before-write");
    for i in 0..n {
        if let Err(err) = write_data(sid, i.to_string().as_bytes()) {
            STREAM_STOPPED.fetch_add(1, Ordering::SeqCst);
            return Err(err);
        }
        STREAM_SENT.fetch_add(1, Ordering::SeqCst);
        zpf::guest::host::log(1, "wrote");
    }
    Ok(())
}

/// 先停住，等测试把数据帧放进队列，再取消这条流，然后把排在前面的数据帧读出来。
fn cancel_queued(sid: u64) -> Result<(), Error> {
    zpf::guest::host::log(1, "before-cancel");
    zpf::guest::host::log(1, "hold");
    zpf::guest::host::stream_cancel(sid);
    zpf::guest::host::log(1, "after-cancel");
    match zpf::guest::host::stream_read(sid) {
        Ok(Frame::Data(data)) => {
            let text = String::from_utf8_lossy(&data);
            zpf::guest::host::log(1, &format!("data:{text}"));
            Ok(())
        }
        Ok(Frame::End) => {
            zpf::guest::host::log(1, "saw-end");
            Ok(())
        }
        Ok(Frame::Failed(err)) => {
            zpf::guest::host::log(1, &format!("cancel-frame:{}", err.code));
            Ok(())
        }
        Err(err) => Err(err),
    }
}

/// 回显数据帧，直到对端结束。没有帧时停在 `stream-read`。
fn echo_stream(sid: u64) -> Result<(), Error> {
    STREAM_STARTED.fetch_add(1, Ordering::SeqCst);
    zpf::guest::host::log(1, "before-read");
    loop {
        match zpf::guest::host::stream_read(sid) {
            Ok(Frame::Data(data)) => {
                let text = String::from_utf8_lossy(&data);
                zpf::guest::host::log(1, &format!("data:{text}"));
                if let Err(err) = write_data(sid, &data) {
                    STREAM_STOPPED.fetch_add(1, Ordering::SeqCst);
                    return Err(err);
                }
            }
            Ok(Frame::End) => return Ok(()),
            Ok(Frame::Failed(_)) => {
                STREAM_STOPPED.fetch_add(1, Ordering::SeqCst);
                return Ok(());
            }
            Err(err) => {
                zpf::guest::host::log(1, &format!("read-err:{}", err.code));
                return Err(err);
            }
        }
    }
}

export!(Echo);
