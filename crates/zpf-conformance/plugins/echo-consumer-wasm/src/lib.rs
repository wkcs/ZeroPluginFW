//! 一致性测试与加载器单测共用的 `zpf:guest@1` 消费者组件。
//!
//! - 真实内核一致性环境下（`register("test.consumer/relay@1.0.0")` 成功）：
//!   在 `init` 中查找并调用 `echo` 保存 `init_echo`，所有方法与 native `echo-consumer` 对齐；
//! - 假宿主单测环境下（`register` 返回 `"register 桩"`）：
//!   保留原有的 `PING_CALL_ID = 11`、`deadline_ms = Some(42)`、`stop` 出站调用等探针行为不变。

wit_bindgen::generate!({
    path: "../../../zpf-loader-wasm/wit",
    world: "zpf-plugin",
    generate_all,
});

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, PoisonError};

use zpf::guest::types::{Call, Codec, Error, Frame, Metadata, Reply};

/// 假宿主单测核对的精确接口标识。
const ECHO_INTERFACE_LEGACY: &str = "test.echo/echo@1.0.0";
/// 一致性环境按契约版本范围查找。
const ECHO_INTERFACE_REQ: &str = "test.echo/echo@^1";
const FORBIDDEN_REQ: &str = "test.forbidden/x@^1";

const BORROW_FLAG: u64 = 1 << 63;

/// 假宿主单测核对的固定出站调用号。
const PING_CALL_ID: u64 = 11;
/// `stop` 里另一次出站调用，用来确认上一次取消不会串过来。
const STOP_CALL_ID: u64 = 12;

static CONFORMANCE_MODE: AtomicBool = AtomicBool::new(false);
static ECHO: Mutex<u64> = Mutex::new(0);
static INIT_ECHO: Mutex<String> = Mutex::new(String::new());
static OBJECTS: Mutex<BTreeMap<String, u64>> = Mutex::new(BTreeMap::new());
static NEXT_CALL_ID: AtomicU64 = AtomicU64::new(100);

struct Consumer;

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

fn next_call_id() -> u64 {
    NEXT_CALL_ID.fetch_add(1, Ordering::Relaxed)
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
        retryable: matches!(code, 2 | 9),
    }
}

fn echo_handle() -> Result<u64, Error> {
    let handle = *lock(&ECHO);
    if handle == 0 {
        return Err(guest_error(4, "尚未 lookup echo"));
    }
    Ok(handle)
}

fn payload_text(call: &Call) -> Result<&str, Error> {
    std::str::from_utf8(&call.payload).map_err(|_| guest_error(4, "载荷不是 UTF-8"))
}

fn text_of(reply: &Reply) -> String {
    String::from_utf8_lossy(&reply.payload).into_owned()
}

fn forward(method: &str, call: &Call) -> Result<Reply, Error> {
    let target = echo_handle()?;
    zpf::guest::host::invoke(
        target,
        next_call_id(),
        method,
        &call.payload,
        call.codec,
        &[],
        None,
    )
}

/// 优先调用独立的第二个提供者 `test.echo2`（不存在时回退到 `ECHO`），避免对象借用/转移后回调形成自调用。
fn call_peer_echo(method: &str, handles: &[u64]) -> Result<Reply, Error> {
    let peer =
        zpf::guest::host::lookup_one(ECHO_INTERFACE_REQ, Some("zpf.provider=test.echo2")).ok();
    let target = match peer {
        Some(h) => h,
        None => echo_handle()?,
    };
    let result = zpf::guest::host::invoke(
        target,
        next_call_id(),
        method,
        &[],
        Codec::Raw,
        handles,
        None,
    );
    if let Some(echo2) = peer {
        zpf::guest::host::release(echo2);
    }
    result
}

fn object_id(name: &str) -> Result<u64, Error> {
    lock(&OBJECTS)
        .get(name)
        .copied()
        .ok_or_else(|| guest_error(4, format!("没有名为 {name} 的对象")))
}

fn take_object_id(name: &str) -> Result<u64, Error> {
    lock(&OBJECTS)
        .remove(name)
        .ok_or_else(|| guest_error(4, format!("没有名为 {name} 的对象")))
}

fn invoke_objects(call: &Call) -> Result<Reply, Error> {
    let arg = payload_text(call)?;
    match call.method.as_str() {
        "obj-make" => {
            let (name, token) = arg
                .split_once(':')
                .ok_or_else(|| guest_error(4, "obj-make 的载荷是 <名字>:<token>"))?;
            let target = echo_handle()?;
            let mut reply = zpf::guest::host::invoke(
                target,
                next_call_id(),
                "obj-new",
                token.as_bytes(),
                Codec::Raw,
                &[],
                None,
            )?;
            let raw = reply
                .handles
                .pop()
                .ok_or_else(|| guest_error(10, "obj-new 的应答没有带句柄"))?;
            for extra in reply.handles {
                zpf::guest::host::release(extra & !BORROW_FLAG);
            }
            let id = raw & !BORROW_FLAG;
            if let Some(old) = lock(&OBJECTS).insert(name.to_string(), id) {
                zpf::guest::host::release(old);
            }
            Ok(Reply {
                payload: id.to_string().into_bytes(),
                codec: Codec::Raw,
                handles: Vec::new(),
            })
        }
        "obj-call" => {
            let id = object_id(arg)?;
            zpf::guest::host::invoke(id, next_call_id(), "obj-whoami", &[], Codec::Raw, &[], None)
        }
        "obj-stream" => {
            let id = object_id(arg)?;
            let sid = zpf::guest::host::stream_open(
                id,
                next_call_id(),
                "obj-stream",
                &[],
                Codec::Raw,
                None,
            )?;
            zpf::guest::host::stream_write(sid, &Frame::End)?;
            let mut got = Vec::new();
            loop {
                match zpf::guest::host::stream_read(sid)? {
                    Frame::Data(data) => got.extend_from_slice(&data),
                    Frame::End => break,
                    Frame::Failed(err) => return Err(err),
                }
            }
            Ok(Reply {
                payload: got,
                codec: Codec::Raw,
                handles: Vec::new(),
            })
        }
        "obj-drop" => {
            let id = take_object_id(arg)?;
            zpf::guest::host::release(id);
            Ok(Reply {
                payload: b"dropped".to_vec(),
                codec: Codec::Raw,
                handles: Vec::new(),
            })
        }
        "obj-borrow-probe" | "obj-borrow-keep" => {
            let id = object_id(arg)?;
            let method = if call.method == "obj-borrow-probe" {
                "obj-borrow-probe"
            } else {
                "obj-keep"
            };
            call_peer_echo(method, &[id | BORROW_FLAG])
        }
        "obj-give" => {
            let id = take_object_id(arg)?;
            let kept_reply = call_peer_echo("obj-keep", &[id])?;
            for h in &kept_reply.handles {
                zpf::guest::host::release(*h & !BORROW_FLAG);
            }
            let kept = text_of(&kept_reply);
            // 所有权已经随 own 参数转走，再次用原编号调用应被内核拒绝（NotFound）
            let after = match zpf::guest::host::invoke(
                id,
                next_call_id(),
                "obj-whoami",
                &[],
                Codec::Raw,
                &[],
                None,
            ) {
                Ok(reply) => {
                    for h in &reply.handles {
                        zpf::guest::host::release(*h & !BORROW_FLAG);
                    }
                    format!("ok:{}", text_of(&reply))
                }
                Err(err) => error_code_name(err.code).to_string(),
            };
            Ok(Reply {
                payload: format!("kept={kept};after-give={after}").into_bytes(),
                codec: Codec::Raw,
                handles: Vec::new(),
            })
        }
        other => Err(guest_error(4, format!("方法不存在: {other}"))),
    }
}

impl exports::zpf::guest::plugin::Guest for Consumer {
    fn init(_config: Vec<u8>) -> Result<(), Error> {
        match zpf::guest::host::register("test.consumer/relay@1.0.0", &[]) {
            Ok(_) => {
                CONFORMANCE_MODE.store(true, Ordering::SeqCst);
                let handle = zpf::guest::host::lookup_one(ECHO_INTERFACE_REQ, None)?;
                *lock(&ECHO) = handle;
                let reply = zpf::guest::host::invoke(
                    handle,
                    next_call_id(),
                    "echo",
                    b"init",
                    Codec::Raw,
                    &[],
                    None,
                )?;
                for h in reply.handles {
                    zpf::guest::host::release(h & !BORROW_FLAG);
                }
                *lock(&INIT_ECHO) = String::from_utf8_lossy(&reply.payload).into_owned();
                Ok(())
            }
            Err(err) if err.message == "register 桩" => {
                CONFORMANCE_MODE.store(false, Ordering::SeqCst);
                let handle = zpf::guest::host::lookup_one(ECHO_INTERFACE_LEGACY, None)?;
                *lock(&ECHO) = handle;
                Ok(())
            }
            Err(err) => Err(err),
        }
    }

    fn start() -> Result<(), Error> {
        Ok(())
    }

    fn stop() -> Result<(), Error> {
        if !CONFORMANCE_MODE.load(Ordering::SeqCst) {
            let target = echo_handle()?;
            zpf::guest::host::invoke(
                target,
                STOP_CALL_ID,
                "echo",
                b"from-stop",
                Codec::Raw,
                &[],
                None,
            )?;
            return Ok(());
        }
        let handles: Vec<u64> = std::mem::take(&mut *lock(&OBJECTS)).into_values().collect();
        for id in handles {
            zpf::guest::host::release(id);
        }
        let echo = std::mem::replace(&mut *lock(&ECHO), 0);
        if echo != 0 {
            zpf::guest::host::release(echo);
        }
        Ok(())
    }

    fn handle_invoke(call: Call) -> Result<Reply, Error> {
        match call.method.as_str() {
            "open-sid" => open_sid(),
            "relay-stream" => relay_stream(&call),
            "relay-handles" => relay_handles(&call),
            "ping" if !CONFORMANCE_MODE.load(Ordering::SeqCst) => legacy_ping(&call),
            "ping" => forward("echo", &call),
            "whoami" => forward("whoami", &call),
            "relay-panic" => forward("panic", &call),
            "relay-sleep" => forward("sleep", &call),
            "self-check" => Ok(Reply {
                payload: format!("consumer:ok;init-echo={}", lock(&INIT_ECHO)).into_bytes(),
                codec: Codec::Raw,
                handles: Vec::new(),
            }),
            "acl-probe" => match zpf::guest::host::lookup_one(FORBIDDEN_REQ, None) {
                Ok(h) => {
                    zpf::guest::host::release(h);
                    Ok(Reply {
                        payload: "unexpected: 查找没有被拒绝".as_bytes().to_vec(),
                        codec: Codec::Raw,
                        handles: Vec::new(),
                    })
                }
                Err(err) => Err(err),
            },
            method if method.starts_with("obj-") => invoke_objects(&call),
            other => Err(guest_error(4, format!("方法不存在: {other}"))),
        }
    }

    fn handle_stream(call: Call, _sid: u64) -> Result<(), Error> {
        // 消费者不提供流。与 native 的默认实现一样，在使用流之前拒绝。
        Err(guest_error(4, format!("方法不存在: {}", call.method)))
    }

    fn export_state() -> Result<Vec<u8>, Error> {
        Ok(Vec::new())
    }

    fn import_state(_state: Vec<u8>) -> Result<(), Error> {
        Ok(())
    }
}

fn legacy_ping(call: &Call) -> Result<Reply, Error> {
    let target = echo_handle()?;
    // caller 与 origin 故意填上。加载器必须忽略 guest 的值，改用入站上下文或留空由内核填写。
    let meta = Metadata {
        caller: "from-guest".into(),
        origin: vec!["from-guest".into()],
        traceparent: None,
        deadline_ms: Some(42),
        headers: Vec::new(),
    };
    let reply = zpf::guest::host::invoke(
        target,
        PING_CALL_ID,
        "echo",
        &call.payload,
        call.codec,
        &[],
        Some(&meta),
    )?;
    // 出站已经成功、句柄已在应答里。测试可在这条日志里取消入站调用。
    zpf::guest::host::log(0, "after-invoke");
    Ok(reply)
}

/// 打开一条流并返回加载器分配的 sid。测试据此核对奇数编号。
fn open_sid() -> Result<Reply, Error> {
    let target = echo_handle()?;
    let sid = zpf::guest::host::stream_open(target, 21, "echo", &[], Codec::Raw, None)?;
    Ok(Reply {
        payload: sid.to_string().into_bytes(),
        codec: Codec::Raw,
        handles: Vec::new(),
    })
}

/// 把载荷写进 echo 的流，再把读到的数据帧拼回来。
fn relay_stream(call: &Call) -> Result<Reply, Error> {
    let target = echo_handle()?;
    let sid = zpf::guest::host::stream_open(target, 31, "echo", &[], call.codec, None)?;
    zpf::guest::host::stream_write(sid, &Frame::Data(call.payload.clone()))?;
    zpf::guest::host::stream_write(sid, &Frame::End)?;
    let mut got = Vec::new();
    loop {
        match zpf::guest::host::stream_read(sid)? {
            Frame::Data(data) => got.extend_from_slice(&data),
            Frame::End => break,
            Frame::Failed(err) => return Err(err),
        }
    }
    Ok(Reply {
        payload: got,
        codec: Codec::Raw,
        handles: Vec::new(),
    })
}

/// 把入站句柄原样交给 `host.invoke`，再把内核应答里的句柄编号写进载荷。
///
/// 应答句柄可能带借用位。不能放进这次入站应答的 `handles`，否则加载器会当成插件故障。
fn relay_handles(call: &Call) -> Result<Reply, Error> {
    let target = echo_handle()?;
    let reply = zpf::guest::host::invoke(
        target,
        13,
        "echo",
        &call.payload,
        call.codec,
        &call.handles,
        None,
    )?;
    let text = reply
        .handles
        .iter()
        .map(|handle| handle.to_string())
        .collect::<Vec<_>>()
        .join(",");
    Ok(Reply {
        payload: text.into_bytes(),
        codec: Codec::Raw,
        handles: Vec::new(),
    })
}

export!(Consumer);
