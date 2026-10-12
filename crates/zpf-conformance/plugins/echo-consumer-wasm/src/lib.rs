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

use zpf::guest::types::{Call, Codec, Error, Metadata, Reply};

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
        if call.method != "ping" {
            return Err(guest_error(4, "方法不存在"));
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

    fn handle_stream(_call: Call, _sid: u64) -> Result<(), Error> {
        Ok(())
    }

    fn export_state() -> Result<Vec<u8>, Error> {
        Ok(Vec::new())
    }

    fn import_state(_state: Vec<u8>) -> Result<(), Error> {
        Ok(())
    }
}

export!(Consumer);
