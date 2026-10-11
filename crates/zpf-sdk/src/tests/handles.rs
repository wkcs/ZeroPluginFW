//! 句柄：`register_anonymous`、入站句柄的收养与释放、`own`/`borrow` 参数、应答携带句柄。

use std::sync::atomic::Ordering;
use std::time::Duration;

use bytes::Bytes;
use zpf_abi::handle::BORROW_FLAG;
use zpf_abi::{codec, frame_kind, status};

use super::fake_kernel::{wait_until, CallSpec, Harness};
use super::fixture::{env, PEER};
use crate::wire::lock;
use crate::{Arg, Codec, ErrorCode, InvokeOpts};

fn started(id: &str) -> Harness {
    let h = Harness::new(id, 0);
    assert_eq!(h.init(b"").code, status::OK);
    assert_eq!(h.start().code, status::OK);
    h
}

/// 给异步释放留一点时间后，确认某个句柄的释放次数。用于“不应释放”的负向断言。
fn settle() {
    std::thread::sleep(Duration::from_millis(50));
}

#[test]
fn register_anonymous_往返且放进应答的句柄不被释放() {
    let h = started("t.anon@1.0.0");
    let out = h.call(1, "anon", b"7");
    assert_eq!(out.code, status::OK, "{}", out.text());
    let anonymous = lock(&h.kernel.anonymous).clone();
    assert_eq!(anonymous.len(), 1);
    let (token, handle) = anonymous[0];
    assert_eq!(token, 7);
    assert_eq!(out.text(), handle.to_string());
    // 应答携带的句柄交给了内核，最高位没有置位
    assert_eq!(out.handles, [handle]);
    settle();
    assert_eq!(
        h.kernel.release_count(handle),
        0,
        "已转移给内核，不能再释放"
    );
}

#[test]
fn 未放进应答的匿名句柄在丢弃时释放恰好一次() {
    let h = started("t.anon-drop@1.0.0");
    let out = h.call(1, "anon-drop", b"3");
    assert_eq!(out.code, status::OK);
    let handle: u64 = out.text().parse().unwrap();
    assert!(out.handles.is_empty());
    wait_until("句柄被释放", || h.kernel.release_count(handle) == 1);
    settle();
    assert_eq!(h.kernel.release_count(handle), 1);
}

#[test]
fn register_anonymous_的错误原样返回() {
    let h = started("t.anon-zero@1.0.0");
    let out = h.call(1, "anon", b"0");
    assert_eq!(out.code, status::INVALID_ARGUMENT);
    assert!(out.text().contains("token"), "{}", out.text());
}

#[test]
fn 入站句柄与_object_id_送达且未取走的在_call_丢弃时释放() {
    let h = started("t.inbound-handles@1.0.0");
    let mut spec = CallSpec::new(1, "object", b"");
    spec.handles = vec![11, 12];
    spec.object_id = 7;
    let out = h.invoke(&spec).wait();
    assert_eq!(out.code, status::OK, "{}", out.text());
    assert_eq!(out.text(), "object=7;handles=11,12");
    assert!(out.handles.is_empty());
    wait_until("入站句柄被释放", || {
        h.kernel.release_count(11) == 1 && h.kernel.release_count(12) == 1
    });
    // 句柄数组的缓冲本身也被释放了
    wait_until("缓冲释放", || {
        h.released.load(Ordering::SeqCst) >= spec.buffer_count()
    });
    assert_eq!(h.released.load(Ordering::SeqCst), spec.buffer_count());

    // 没有句柄、object_id 为 0（调用接口本身）
    assert_eq!(h.call(2, "object", b"").text(), "object=0;handles=");
}

#[test]
fn 入站句柄被取走放进应答时只释放剩下的() {
    let h = started("t.take-first@1.0.0");
    let mut spec = CallSpec::new(1, "take-first", b"");
    spec.handles = vec![21, 22];
    let out = h.invoke(&spec).wait();
    assert_eq!(out.code, status::OK, "{}", out.text());
    assert_eq!(out.handles, [21]);
    wait_until("没有取走的句柄被释放", || {
        h.kernel.release_count(22) == 1
    });
    settle();
    assert_eq!(h.kernel.release_count(21), 0);
    assert_eq!(h.kernel.release_count(22), 1);
}

#[test]
fn 入站的_release_作为普通调用交给插件() {
    let id = "t.inbound-release@1.0.0";
    let h = started(id);
    let mut spec = CallSpec::new(1, "$release", b"");
    spec.object_id = 9;
    assert_eq!(h.invoke(&spec).wait().code, status::OK);
    assert!(env(id).events().contains(&"$release:9".to_string()));
}

#[test]
fn 入站流也收到_object_id() {
    let h = started("t.stream-object@1.0.0");
    let mut spec = CallSpec::new(1, "object", b"");
    spec.object_id = 3;
    assert_eq!(h.stream_open(&spec, 2, 4, 1024).wait().code, status::OK);
    wait_until("流结束", || {
        h.kernel.kinds_of(2).last() == Some(&frame_kind::END)
    });
    assert_eq!(h.kernel.data_of(2), [b"object=3".to_vec()]);
}

#[test]
fn 入站句柄长度非法时以_invalid_argument_完成且释放完整的句柄() {
    let h = started("t.bad-handles@1.0.0");
    let mut spec = CallSpec::new(1, "object", b"");
    let mut raw = 61u64.to_le_bytes().to_vec();
    raw.extend_from_slice(&[1, 2, 3, 4]);
    spec.handles_raw = Some(raw);
    let out = h.invoke(&spec).wait();
    assert_eq!(out.code, status::INVALID_ARGUMENT);
    assert!(out.text().contains("handles"), "{}", out.text());
    wait_until("完整的句柄被释放", || {
        h.kernel.release_count(61) == 1
    });
    assert_eq!(h.released.load(Ordering::SeqCst), spec.buffer_count());
}

#[test]
fn 释放已被内核删除的临时条目不报错() {
    let h = started("t.release-gone@1.0.0");
    lock(&h.kernel.release_fail).insert(51);
    let mut spec = CallSpec::new(1, "object", b"");
    spec.handles = vec![51];
    let out = h.invoke(&spec).wait();
    assert_eq!(out.code, status::OK, "{}", out.text());
    wait_until("尝试过释放", || h.kernel.release_count(51) == 1);
    // 错误被吞掉：实例照常工作
    assert_eq!(h.call(2, "echo", b"x").text(), "echo:x");
}

#[test]
fn own_参数交给内核后不再释放_调用失败也不回收() {
    let h = started("t.pass-own@1.0.0");
    let out = h.call(1, "pass-own", b"");
    assert_eq!(out.code, status::OK, "{}", out.text());
    let (tag, id) = out
        .text()
        .split_once(':')
        .map(|(a, b)| (a.to_string(), b.parse::<u64>().unwrap()))
        .unwrap();
    assert_eq!(tag, "ok");
    let calls = h.kernel.outbound_calls();
    assert_eq!(calls.len(), 1);
    assert_eq!(calls[0].handle, PEER.0);
    assert_eq!(calls[0].handles, [id], "own 不置位最高位");
    assert_eq!(calls[0].object_id, 0, "目标由句柄决定，插件填 0");

    // 调用失败：句柄已经被内核接管，SDK 不回收
    h.kernel
        .set_invoke_hook(|_, _, done| done.err(status::UNAVAILABLE, "下游不可用"));
    let out = h.call(2, "pass-own", b"");
    let (tag, failed_id) = out
        .text()
        .split_once(':')
        .map(|(a, b)| (a.to_string(), b.parse::<u64>().unwrap()))
        .unwrap();
    assert_eq!(tag, format!("{:?}", ErrorCode::Unavailable));
    settle();
    assert_eq!(h.kernel.release_count(id), 0);
    assert_eq!(h.kernel.release_count(failed_id), 0);
}

#[test]
fn borrow_参数置位最高位且调用后原句柄仍然有效() {
    let h = started("t.pass-borrow@1.0.0");
    let out = h.call(1, "pass-borrow", b"");
    assert_eq!(out.code, status::OK, "{}", out.text());
    let id: u64 = out.text().parse().unwrap();
    let calls = h.kernel.outbound_calls();
    assert_eq!(calls.len(), 2);
    assert_eq!(calls[0].handles, [id | BORROW_FLAG]);
    // 借出之后在原句柄上发起调用
    assert_eq!(calls[1].handle, id);
    assert_eq!(calls[1].method, "after");
    assert!(calls[1].handles.is_empty());
    // 处理函数结束时原句柄被丢弃，恰好释放一次
    wait_until("原句柄被释放", || h.kernel.release_count(id) == 1);
    settle();
    assert_eq!(h.kernel.release_count(id), 1);
}

#[test]
fn 应答里的句柄被收养为_handle_用完后释放() {
    let h = started("t.recv-obj@1.0.0");
    h.kernel.set_invoke_hook(|_, call, done| {
        if call.method == "m" {
            done.ok_with_handles(b"x", codec::RAW, &[31, 32]);
        } else {
            done.ok(b"", codec::RAW);
        }
    });
    let out = h.call(1, "recv-obj", b"");
    assert_eq!(out.code, status::OK, "{}", out.text());
    assert_eq!(out.text(), "31,32");
    let used: Vec<u64> = h
        .kernel
        .outbound_calls()
        .iter()
        .filter(|c| c.method == "use")
        .map(|c| c.handle)
        .collect();
    assert_eq!(used, [31, 32]);
    wait_until("收到的句柄被释放", || {
        h.kernel.release_count(31) == 1 && h.kernel.release_count(32) == 1
    });
}

#[test]
fn 失败应答里的句柄被释放() {
    let h = started("t.recv-obj-err@1.0.0");
    h.kernel.set_invoke_hook(|_, _, done| {
        let mut result = zpf_abi::ZResult::err(status::NOT_FOUND, false, zpf_abi::ZBytes::EMPTY);
        let bytes = super::fake_kernel::encode_handles(&[35]);
        result.handles = zpf_abi::ZBytes::borrowed(&bytes);
        // SAFETY: `done` 来自插件，只调用一次；借用的缓冲在调用期间有效。
        unsafe { (done.0.complete)(done.0.ctx, result) }
    });
    assert_eq!(h.call(1, "recv-obj", b"").code, status::NOT_FOUND);
    wait_until("失败应答里的句柄被释放", || {
        h.kernel.release_count(35) == 1
    });
}

#[test]
fn 出站调用被放弃后迟到应答里的句柄被释放() {
    let h = started("t.late-reply@1.0.0");
    h.kernel.hold_invokes();
    h.kernel.quiet_cancel.store(true, Ordering::SeqCst);
    let probe = h.invoke(&CallSpec::new(5, "recv-obj", b""));
    wait_until("出站调用到达内核", || {
        h.kernel.outbound_calls().len() == 1
    });
    let out_id = h.kernel.outbound_calls()[0].call_id;
    h.cancel(5);
    assert_eq!(probe.wait().code, status::CANCELLED);
    wait_until("内核收到取消", || {
        h.kernel.cancels.lock().unwrap().contains(&out_id)
    });
    // 没有人在等这个应答了：里面的句柄不能留在插件名下
    let held = h.kernel.held.lock().unwrap().remove(&out_id).unwrap();
    held.ok_with_handles(b"late", codec::RAW, &[41]);
    wait_until("迟到应答里的句柄被释放", || {
        h.kernel.release_count(41) == 1
    });
}

#[test]
fn destroy_之后丢弃_handle_与带句柄的调用都不再调用内核() {
    let id = "t.handle-after-destroy@1.0.0";
    let mut h = started(id);
    let e = env(id);
    let handle_id: u64 = h.call(1, "stash", b"").text().parse().unwrap();
    let ctx = e.ctx();

    h.destroy();
    let handles: Vec<_> = lock(&e.stash).drain(..).collect();
    assert_eq!(handles.len(), 1);
    assert_eq!(handles[0].id(), handle_id);
    assert_eq!(handles[0].service().0, handle_id);
    drop(handles);

    assert_eq!(
        ctx.register_anonymous(1).unwrap_err().code,
        ErrorCode::Unavailable
    );
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let err = rt
        .block_on(ctx.invoke_with_handles(
            PEER,
            "m",
            Bytes::new(),
            Codec::Raw,
            InvokeOpts::default(),
            Vec::<Arg<'_>>::new(),
        ))
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::Unavailable);
    assert_eq!(h.late_calls(), 0, "destroy 之后不能再调用 ZHostApi");
    assert_eq!(h.kernel.release_count(handle_id), 0);
}
