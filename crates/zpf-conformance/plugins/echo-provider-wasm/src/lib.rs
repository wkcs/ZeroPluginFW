//! 一致性测试与加载器单测共用的 `zpf:guest@1` 提供者组件。
//!
//! 本 crate 不是工作区成员。绑定指向 `zpf-loader-wasm/wit` 目录：`guest.wit`
//! 导入了 WASI 0.2，这些包在同目录的 `deps/` 里，单文件路径解析不到它们。
//!
//! - 未调用 `init` 时（`zpf-loader-wasm` 单测），`echo` 原样返回载荷，不带插件名前缀；
//! - 调用 `init` 后（经真实内核启动），登记 `test.echo/echo@1.0.0`，从 WASI 预打开目录提取
//!   插件名作为回显前缀（`<插件名>:`），并把在途观测计数同步落盘到 `$PLUGIN_DATA`。

wit_bindgen::generate!({
    path: "../../../zpf-loader-wasm/wit",
    world: "zpf-plugin",
    generate_all,
});

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock, PoisonError};

use zpf::guest::types::{Call, Codec, Error, Frame, Reply};

const BORROW_FLAG: u64 = 1 << 63;

const COUNTER_FILES: [&str; 5] = [
    "started_count",
    "cancelled_count",
    "stream_started_count",
    "stream_sent_count",
    "stream_stopped_count",
];

/// 每个组件实例一份线性内存，静态量不会串到别的实例。
static STARTED: AtomicUsize = AtomicUsize::new(0);
static CANCELLED: AtomicUsize = AtomicUsize::new(0);
static STREAM_STARTED: AtomicUsize = AtomicUsize::new(0);
static STREAM_SENT: AtomicUsize = AtomicUsize::new(0);
static STREAM_STOPPED: AtomicUsize = AtomicUsize::new(0);

static ECHO_PREFIX: Mutex<String> = Mutex::new(String::new());
static DATA_DIR: Mutex<Option<String>> = Mutex::new(None);
static RELEASES: Mutex<BTreeMap<u64, usize>> = Mutex::new(BTreeMap::new());
static KEPT: Mutex<Option<u64>> = Mutex::new(None);
static NEXT_CALL_ID: AtomicU64 = AtomicU64::new(100);

struct Echo;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn next_call_id() -> u64 {
    NEXT_CALL_ID.fetch_add(1, Ordering::Relaxed)
}

/// 与内核 `ErrorCode::default_retryable` 相同：
/// 只有 2（Unavailable）和 9（PluginFault）默认可重试。
fn default_retryable(code: u32) -> bool {
    matches!(code, 2 | 9)
}

fn error_code_name(code: u32) -> &'static str {
    match code {
        1 => "NotFound",
        2 => "Unavailable",
        3 => "PermissionDenied",
        4 => "InvalidArgument",
        5 => "Incompatible",
        6 => "DeadlineExceeded",
        7 => "Cancelled",
        8 => "ResourceExhausted",
        9 => "PluginFault",
        10 => "Internal",
        _ => "Unknown",
    }
}

fn guest_error(code: u32, message: impl Into<String>) -> Error {
    Error {
        code,
        message: message.into(),
        details: None,
        retryable: default_retryable(code),
    }
}

fn raw_handle_id(handle: u64) -> u64 {
    handle & !BORROW_FLAG
}

fn preopen_dir() -> Option<String> {
    static PREOPEN: OnceLock<Option<(wasi::filesystem0_2_0::types::Descriptor, String)>> =
        OnceLock::new();
    PREOPEN
        .get_or_init(|| {
            wasi::filesystem0_2_0::preopens::get_directories()
                .into_iter()
                .last()
        })
        .as_ref()
        .map(|(_, path)| path.clone())
}

fn plugin_name_from_path(path: &str) -> String {
    let segments: Vec<&str> = path
        .split(['/', '\\'])
        .filter(|seg| !seg.is_empty())
        .collect();
    for window in segments.windows(2).rev() {
        if window[0] == "plugins" && !window[1].is_empty() {
            return window[1].to_string();
        }
    }
    "test.echo".to_string()
}

fn write_counter_file(dir: &str, name: &str, value: usize) {
    let final_path = format!("{dir}/{name}");
    let tmp_path = format!("{dir}/.{name}.tmp");
    let text = value.to_string();
    if std::fs::write(&tmp_path, text.as_bytes()).is_ok()
        && std::fs::rename(&tmp_path, &final_path).is_ok()
    {
        return;
    }
    let _ = std::fs::write(&final_path, text.as_bytes());
}

fn inc_counter(counter: &AtomicUsize, name: &str) {
    let value = counter.fetch_add(1, Ordering::SeqCst) + 1;
    if let Some(dir) = lock(&DATA_DIR).as_deref() {
        write_counter_file(dir, name, value);
    }
}

fn plain(call: Call) -> Reply {
    let prefix = lock(&ECHO_PREFIX).clone();
    let mut payload = Vec::with_capacity(prefix.len() + call.payload.len());
    payload.extend_from_slice(prefix.as_bytes());
    payload.extend_from_slice(&call.payload);
    Reply {
        payload,
        codec: call.codec,
        handles: Vec::new(),
    }
}

/// 载荷是十进制错误码（1..=10）。`retryable` 按默认表编码。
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

fn whoami_reply(call: &Call) -> Reply {
    let origin = call
        .meta
        .origin
        .chunks_exact(3)
        .map(|o| format!("{}@{}#{}", o[0], o[1], o[2]))
        .collect::<Vec<_>>()
        .join(",");
    let text = format!(
        "caller={};origin={origin};traceparent={}",
        call.meta.caller,
        call.meta.traceparent.as_deref().unwrap_or("")
    );
    Reply {
        payload: text.into_bytes(),
        codec: Codec::Raw,
        handles: Vec::new(),
    }
}

fn sleep_via_driver(payload: &[u8]) -> Result<Reply, Error> {
    let millis = parse_number(payload, "sleep")?;
    inc_counter(&STARTED, "started_count");
    let probe = zpf::guest::host::lookup_one("test.driver/probe@^1", None)?;
    let outcome = zpf::guest::host::invoke(
        probe,
        next_call_id(),
        "sleep",
        millis.to_string().as_bytes(),
        Codec::Raw,
        &[],
        None,
    );
    zpf::guest::host::release(probe);
    match outcome {
        Ok(reply) => {
            for h in reply.handles {
                zpf::guest::host::release(raw_handle_id(h));
            }
            Ok(Reply {
                payload: b"slept".to_vec(),
                codec: Codec::Raw,
                handles: Vec::new(),
            })
        }
        Err(err) => {
            inc_counter(&CANCELLED, "cancelled_count");
            Err(err)
        }
    }
}

fn single_handle(call: &Call) -> Result<u64, Error> {
    if call.handles.len() != 1 {
        for h in &call.handles {
            zpf::guest::host::release(raw_handle_id(*h));
        }
        return Err(guest_error(
            4,
            format!("{} 需要恰好一个句柄参数", call.method),
        ));
    }
    Ok(raw_handle_id(call.handles[0]))
}

fn borrow_probe(call: &Call) -> Result<Reply, Error> {
    let target = single_handle(call)?;
    let whoami = match zpf::guest::host::invoke(
        target,
        next_call_id(),
        "obj-whoami",
        &[],
        Codec::Raw,
        &[],
        None,
    ) {
        Ok(reply) => reply,
        Err(err) => {
            zpf::guest::host::release(target);
            return Err(err);
        }
    };
    for h in whoami.handles {
        zpf::guest::host::release(raw_handle_id(h));
    }
    let used = String::from_utf8_lossy(&whoami.payload).into_owned();
    // 试图将借来的句柄作为 own（不置位借用位）转移给下游，内核必须拒绝。
    let transfer = match zpf::guest::host::invoke(
        target,
        next_call_id(),
        "obj-whoami",
        &[],
        Codec::Raw,
        &[target],
        None,
    ) {
        Ok(reply) => {
            for h in reply.handles {
                zpf::guest::host::release(raw_handle_id(h));
            }
            "ok".to_string()
        }
        Err(err) => {
            zpf::guest::host::release(target);
            error_code_name(err.code).to_string()
        }
    };
    Ok(Reply {
        payload: format!("used={used};transfer={transfer}").into_bytes(),
        codec: Codec::Raw,
        handles: Vec::new(),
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
        match zpf::guest::host::register("test.echo/echo@1.0.0", &[]) {
            Ok(_) => {}
            Err(err) if err.message == "register 桩" => return Ok(()),
            Err(err) => return Err(err),
        }
        STARTED.store(0, Ordering::SeqCst);
        CANCELLED.store(0, Ordering::SeqCst);
        STREAM_STARTED.store(0, Ordering::SeqCst);
        STREAM_SENT.store(0, Ordering::SeqCst);
        STREAM_STOPPED.store(0, Ordering::SeqCst);
        if let Some(dir) = preopen_dir() {
            let plugin_name = plugin_name_from_path(&dir);
            *lock(&ECHO_PREFIX) = format!("{plugin_name}:");
            for file in COUNTER_FILES {
                write_counter_file(&dir, file, 0);
            }
            *lock(&DATA_DIR) = Some(dir);
        } else {
            *lock(&ECHO_PREFIX) = "test.echo:".to_string();
        }
        Ok(())
    }

    fn start() -> Result<(), Error> {
        Ok(())
    }

    fn stop() -> Result<(), Error> {
        if let Some(id) = lock(&KEPT).take() {
            zpf::guest::host::release(id);
        }
        Ok(())
    }

    fn handle_invoke(call: Call) -> Result<Reply, Error> {
        // `hold` 让装入测试停在宿主导入里，用来观察 destroy / cancel。
        if call.method == "hold" {
            zpf::guest::host::log(1, "hold");
            return Ok(plain(call));
        }
        // 加载器探针 `meta` 会带上非 0 的 object-id，保留在对象路由之前。
        if call.method == "meta" {
            return Ok(Reply {
                payload: meta_line(&call).into_bytes(),
                codec: Codec::Raw,
                handles: Vec::new(),
            });
        }
        if call.object_id != 0 {
            return match call.method.as_str() {
                "obj-whoami" => Ok(Reply {
                    payload: format!("object={}", call.object_id).into_bytes(),
                    codec: Codec::Raw,
                    handles: Vec::new(),
                }),
                "$release" => {
                    *lock(&RELEASES).entry(call.object_id).or_default() += 1;
                    Ok(Reply {
                        payload: Vec::new(),
                        codec: Codec::Raw,
                        handles: Vec::new(),
                    })
                }
                other => Err(guest_error(4, format!("对象方法不存在: {other}"))),
            };
        }
        match call.method.as_str() {
            "echo" => Ok(plain(call)),
            // 原样回传载荷，不加插件名前缀、不做额外业务分配，专供一元调用延迟基准测量边界开销。
            "raw-echo" => Ok(Reply {
                payload: call.payload,
                codec: call.codec,
                handles: Vec::new(),
            }),
            "sleep" => sleep_via_driver(&call.payload),
            "panic" => unreachable!(),
            "fail" => fail(&call.payload),
            "fail-details" => Err(Error {
                code: 4,
                message: "fail-details 按请求附带详情".into(),
                details: Some(call.payload),
                retryable: false,
            }),
            "whoami" => Ok(whoami_reply(&call)),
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
            "obj-release-count" => {
                let token = parse_number(&call.payload, "obj-release-count")?;
                let count = lock(&RELEASES).get(&token).copied().unwrap_or(0);
                Ok(Reply {
                    payload: count.to_string().into_bytes(),
                    codec: Codec::Raw,
                    handles: Vec::new(),
                })
            }
            "obj-borrow-probe" => borrow_probe(&call),
            "obj-keep" => {
                let id = single_handle(&call)?;
                let old = lock(&KEPT).replace(id);
                if let Some(old_id) = old {
                    zpf::guest::host::release(old_id);
                }
                Ok(Reply {
                    payload: id.to_string().into_bytes(),
                    codec: Codec::Raw,
                    handles: Vec::new(),
                })
            }
            "obj-kept-call" => {
                let target = (*lock(&KEPT)).ok_or_else(|| guest_error(4, "没有留下的句柄"))?;
                zpf::guest::host::invoke(
                    target,
                    next_call_id(),
                    "obj-whoami",
                    &[],
                    Codec::Raw,
                    &[],
                    None,
                )
            }
            "obj-kept-drop" => {
                if let Some(id) = lock(&KEPT).take() {
                    zpf::guest::host::release(id);
                }
                Ok(Reply {
                    payload: b"dropped".to_vec(),
                    codec: Codec::Raw,
                    handles: Vec::new(),
                })
            }
            "cancelled_count" => Ok(count_reply(&CANCELLED)),
            "started_count" => Ok(count_reply(&STARTED)),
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
                    inc_counter(&STREAM_STARTED, "stream_started_count");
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
    inc_counter(&STREAM_STARTED, "stream_started_count");
    // 测试靠这条日志确认已经进入发送，并且还没有从 `stream-write` 返回。
    zpf::guest::host::log(1, "before-write");
    for i in 0..n {
        if let Err(err) = write_data(sid, i.to_string().as_bytes()) {
            inc_counter(&STREAM_STOPPED, "stream_stopped_count");
            return Err(err);
        }
        inc_counter(&STREAM_SENT, "stream_sent_count");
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
    inc_counter(&STREAM_STARTED, "stream_started_count");
    zpf::guest::host::log(1, "before-read");
    loop {
        match zpf::guest::host::stream_read(sid) {
            Ok(Frame::Data(data)) => {
                let text = String::from_utf8_lossy(&data);
                zpf::guest::host::log(1, &format!("data:{text}"));
                if let Err(err) = write_data(sid, &data) {
                    inc_counter(&STREAM_STOPPED, "stream_stopped_count");
                    return Err(err);
                }
            }
            Ok(Frame::End) => return Ok(()),
            Ok(Frame::Failed(_)) => {
                inc_counter(&STREAM_STOPPED, "stream_stopped_count");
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
