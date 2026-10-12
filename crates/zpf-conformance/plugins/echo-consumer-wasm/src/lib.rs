//! 最小的 `zpf:guest@1` 消费者。
//!
//! `init` 查找 native echo 实际登记的接口，`ping` 通过 `host.invoke` 把载荷转出去。
//! 本 crate 不是工作区成员。

wit_bindgen::generate!({
    path: "../../../zpf-loader-wasm/wit",
    world: "zpf-plugin",
    generate_all,
});

use std::sync::Mutex;

use zpf::guest::types::{Call, Codec, Error, Frame, Metadata, Reply};

/// native `echo-provider` 在 `init` 里 `register` 的接口，原样复制。
const ECHO_INTERFACE: &str = "test.echo/echo@1.0.0";

/// `lookup-one` 得到的句柄。0 表示还没查找。
static ECHO: Mutex<u64> = Mutex::new(0);

/// 出站调用号。测试据此确认加载器使用 guest 传入的 id。
const PING_CALL_ID: u64 = 11;
/// `stop` 里另一次出站调用，用来确认上一次取消不会串过来。
const STOP_CALL_ID: u64 = 12;

struct Consumer;

fn guest_error(code: u32, message: impl Into<String>) -> Error {
    Error {
        code,
        message: message.into(),
        details: None,
        retryable: false,
    }
}

fn echo_handle() -> Result<u64, Error> {
    let handle = *ECHO.lock().unwrap_or_else(|err| err.into_inner());
    if handle == 0 {
        return Err(guest_error(4, "尚未 lookup echo"));
    }
    Ok(handle)
}

impl exports::zpf::guest::plugin::Guest for Consumer {
    fn init(_config: Vec<u8>) -> Result<(), Error> {
        let handle = zpf::guest::host::lookup_one(ECHO_INTERFACE, None)?;
        *ECHO.lock().unwrap_or_else(|err| err.into_inner()) = handle;
        Ok(())
    }

    fn start() -> Result<(), Error> {
        Ok(())
    }

    fn stop() -> Result<(), Error> {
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
        Ok(())
    }

    fn handle_invoke(call: Call) -> Result<Reply, Error> {
        if call.method == "open-sid" {
            return open_sid();
        }
        if call.method == "relay-stream" {
            return relay_stream(&call);
        }
        if call.method == "relay-handles" {
            return relay_handles(&call);
        }
        if call.method != "ping" {
            return Err(guest_error(4, format!("方法不存在: {}", call.method)));
        }
        let target = echo_handle()?;
        // caller 与 origin 故意填上。加载器必须改成空字节，由内核填写。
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

/// 把载荷写进 echo 的流，再把读到的数据帧拼回来。对象上的 `obj-stream` 留到双向一致性测试。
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
