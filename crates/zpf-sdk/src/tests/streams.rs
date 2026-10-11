//! 流：双向收发、额度、拒绝、错误终止、取消。

use std::sync::atomic::Ordering;
use std::time::Duration;

use zpf_abi::{frame_kind, status};

use super::fake_kernel::{wait_until, CallSpec, Harness};
use super::fixture::{env, with_handle, TestPlugin};
use crate::entry::{stream_count, task_count};

fn started(id: &str) -> Harness {
    let h = Harness::new(id, 0);
    assert_eq!(h.init(b"").code, status::OK);
    assert_eq!(h.start().code, status::OK);
    h
}

fn streams(h: &Harness) -> usize {
    stream_count::<TestPlugin>(h.this())
}

fn tasks(h: &Harness) -> usize {
    task_count::<TestPlugin>(h.this())
}

fn settle() {
    std::thread::sleep(Duration::from_millis(60));
}

#[test]
fn 提供者发送受额度门控_额度归还后继续() {
    let h = started("t.stream-count@1.0.0");
    let sid = 2;
    // 内核给插件的初始发送额度是 2
    let open = h.stream_open(&CallSpec::new(1, "count", b"5"), sid, 2, 1024);
    assert_eq!(open.wait().code, status::OK, "接受流");

    wait_until("前两帧到达", || h.kernel.data_of(sid).len() == 2);
    settle();
    assert_eq!(h.kernel.data_of(sid).len(), 2, "额度用完后发送被门控");

    // 内核每处理完一帧归还一点额度
    for expected in 3..=5 {
        h.grant_to_plugin(sid, 1);
        wait_until("下一帧到达", || {
            h.kernel.data_of(sid).len() == expected
        });
    }
    // 处理函数返回后 SDK 自动补发 End
    wait_until("End 到达", || {
        h.kernel.kinds_of(sid).last() == Some(&frame_kind::END)
    });
    let data: Vec<String> = h
        .kernel
        .data_of(sid)
        .iter()
        .map(|d| String::from_utf8(d.clone()).unwrap())
        .collect();
    assert_eq!(data, ["0", "1", "2", "3", "4"]);
    assert_eq!(h.kernel.credit_violations.load(Ordering::SeqCst), 0);
    assert!(h.kernel.max_outstanding.load(Ordering::SeqCst) <= 2);

    // 对端也结束之后，流从表里移除
    assert_eq!(streams(&h), 1);
    h.send_end(sid);
    wait_until("流表清空", || streams(&h) == 0);
    wait_until("任务表清空", || tasks(&h) == 0);
    assert_eq!(open.count(), 1);
}

#[test]
fn 提供者双向收发_接收时归还额度() {
    let h = started("t.stream-echo@1.0.0");
    let sid = 4;
    // 插件的发送额度只有 1：回显必须等内核归还
    let open = h.stream_open(&CallSpec::new(1, "echo", b""), sid, 1, 1024);
    assert_eq!(open.wait().code, status::OK);

    for (i, word) in ["a", "b", "c"].iter().enumerate() {
        h.send_data(sid, word.as_bytes());
        wait_until("回显到达", || h.kernel.data_of(sid).len() == i + 1);
        h.grant_to_plugin(sid, 1);
    }
    h.send_end(sid);
    wait_until("End 到达", || {
        h.kernel.kinds_of(sid).last() == Some(&frame_kind::END)
    });
    assert_eq!(
        h.kernel.data_of(sid),
        [b"a".to_vec(), b"b".to_vec(), b"c".to_vec()]
    );
    // 接收端每取出一个数据帧就归还 1 点额度
    assert_eq!(h.kernel.grants_of(sid), 3);
    assert_eq!(h.kernel.credit_violations.load(Ordering::SeqCst), 0);
    wait_until("流表清空", || streams(&h) == 0);
}

#[test]
fn 拒绝的流让打开失败且不留残余() {
    let h = started("t.stream-reject@1.0.0");
    let sid = 6;
    let open = h.stream_open(&CallSpec::new(1, "reject", b""), sid, 2, 1024);
    let out = open.wait();
    assert_eq!(out.code, status::INVALID_ARGUMENT);
    assert_eq!(out.text(), "拒绝这条流");
    wait_until("流表清空", || streams(&h) == 0);
    wait_until("任务表清空", || tasks(&h) == 0);
    assert!(h.kernel.frames.lock().unwrap().is_empty(), "没有发出任何帧");

    // 迟到的帧与额度被安全地忽略
    h.send_data(sid, b"late");
    h.grant_to_plugin(sid, 1);
    settle();
    assert_eq!(open.count(), 1);
    assert_eq!(h.kernel.grants_of(sid), 0, "没有人读的流不应该产生额度");
    // 方法不存在同样被拒绝
    let out = h
        .stream_open(&CallSpec::new(2, "nope", b""), 8, 2, 1024)
        .wait();
    assert_eq!(out.code, status::INVALID_ARGUMENT);
    assert!(out.text().contains("方法不存在"));
}

#[test]
fn 接受之后处理函数返回错误_以错误帧终止流() {
    let h = started("t.stream-fail@1.0.0");
    let sid = 2;
    let open = h.stream_open(&CallSpec::new(1, "fail-after", b""), sid, 4, 1024);
    assert_eq!(open.wait().code, status::OK, "第一次发送时流已经被接受");
    wait_until("错误帧到达", || {
        h.kernel.kinds_of(sid).last() == Some(&frame_kind::ERROR)
    });
    let frames = h.kernel.frames_of(sid);
    assert_eq!(frames.len(), 2);
    assert_eq!(frames[0].kind, frame_kind::DATA);
    assert_eq!(frames[1].kind, frame_kind::ERROR);
    assert_eq!(frames[1].code, status::NOT_FOUND);
    assert_eq!(frames[1].data, "后来失败".as_bytes());
    assert_eq!(open.count(), 1);
    h.send_end(sid);
    wait_until("流表清空", || streams(&h) == 0);
}

#[test]
fn 流处理函数_panic_被隔离() {
    let h = started("t.stream-panic@1.0.0");
    // 接受之后 panic：错误帧带 PLUGIN_FAULT 与 panic 文本
    let open = h.stream_open(&CallSpec::new(1, "panic-after", b""), 2, 4, 1024);
    assert_eq!(open.wait().code, status::OK);
    wait_until("错误帧到达", || {
        h.kernel.kinds_of(2).last() == Some(&frame_kind::ERROR)
    });
    let err = h.kernel.frames_of(2).pop().unwrap();
    assert_eq!(err.code, status::PLUGIN_FAULT);
    assert!(String::from_utf8_lossy(&err.data).contains("流处理函数炸了"));

    // 使用流之前 panic：打开直接以 PLUGIN_FAULT 失败
    let out = h
        .stream_open(&CallSpec::new(2, "panic-before", b""), 4, 4, 1024)
        .wait();
    assert_eq!(out.code, status::PLUGIN_FAULT);
    assert!(out.text().contains("使用流之前炸了"));

    // 之后调用与新流仍然可用
    assert_eq!(h.call(3, "echo", b"x").code, status::OK);
    let open = h.stream_open(&CallSpec::new(4, "count", b"1"), 6, 4, 1024);
    assert_eq!(open.wait().code, status::OK);
    wait_until("流 6 结束", || {
        h.kernel.kinds_of(6).last() == Some(&frame_kind::END)
    });
}

#[test]
fn 接受之前被取消的流以_cancelled_完成并摘出流表() {
    let id = "t.stream-cancel-early@1.0.0";
    let h = started(id);
    let e = env(id);
    let open = h.stream_open(&CallSpec::new(11, "hold-unaccepted", b""), 2, 4, 1024);
    wait_until("处理函数已挂起", || {
        e.parked.load(Ordering::SeqCst) == 1
    });
    assert_eq!(streams(&h), 1);

    h.cancel(11);
    assert_eq!(open.wait().code, status::CANCELLED);
    wait_until("处理函数被中止", || {
        e.drops.load(Ordering::SeqCst) == 1
    });
    wait_until("流表清空", || streams(&h) == 0);
    wait_until("任务表清空", || tasks(&h) == 0);
    assert_eq!(open.count(), 1);
}

#[test]
fn 接受之后收到_cancel_不中止流() {
    let id = "t.stream-cancel-late@1.0.0";
    let mut h = started(id);
    let e = env(id);
    let open = h.stream_open(&CallSpec::new(12, "hold", b""), 2, 4, 1024);
    assert_eq!(open.wait().code, status::OK);
    wait_until("处理函数已挂起", || {
        e.parked.load(Ordering::SeqCst) == 1
    });

    // 内核只在 `done` 之前才会取消；接受之后的 cancel 不能把整条流打掉
    h.cancel(12);
    settle();
    assert_eq!(e.drops.load(Ordering::SeqCst), 0);
    assert_eq!(open.count(), 1);

    // 销毁实例才会中止它
    h.destroy();
    wait_until("处理函数被中止", || {
        e.drops.load(Ordering::SeqCst) == 1
    });
    assert_eq!(h.late_calls(), 0);
}

#[test]
fn 超过帧大小上限的数据被本地拒绝而不是毒死整条流() {
    let h = started("t.stream-oversize@1.0.0");
    let open = h.stream_open(&CallSpec::new(1, "oversize", b""), 2, 4, 16);
    assert_eq!(open.wait().code, status::OK);
    wait_until("End 到达", || {
        h.kernel.kinds_of(2).last() == Some(&frame_kind::END)
    });
    assert_eq!(h.kernel.data_of(2), [b"after".to_vec()]);
    assert_eq!(h.kernel.kinds_of(2), [frame_kind::DATA, frame_kind::END]);
}

#[test]
fn 终止帧之后不能再发送() {
    let h = started("t.stream-after-end@1.0.0");
    let open = h.stream_open(&CallSpec::new(1, "send-after-end", b""), 2, 4, 1024);
    assert_eq!(open.wait().code, status::OK);
    wait_until("End 到达", || {
        h.kernel.kinds_of(2).last() == Some(&frame_kind::END)
    });
    settle();
    // 处理函数里的断言失败会 panic 并变成错误帧；这里确认只有一个 End
    assert_eq!(h.kernel.kinds_of(2), [frame_kind::END]);
}

#[test]
fn 对端的错误帧让被额度卡住的发送端醒来() {
    let id = "t.stream-peer-error@1.0.0";
    let h = started(id);
    let e = env(id);
    // 额度 1：发出第一帧后卡在额度上
    let open = h.stream_open(&CallSpec::new(1, "count", b"100"), 2, 1, 1024);
    assert_eq!(open.wait().code, status::OK);
    wait_until("第一帧到达", || h.kernel.data_of(2).len() == 1);
    settle();
    assert_eq!(e.sent.load(Ordering::SeqCst), 1);

    h.stream_frame(
        2,
        frame_kind::ERROR,
        status::CANCELLED,
        "对端放弃".as_bytes(),
    );
    wait_until("任务结束", || tasks(&h) == 0);
    assert_eq!(e.sent.load(Ordering::SeqCst), 1, "被终止后不再发送");
    wait_until("流表清空", || streams(&h) == 0);
}

#[test]
fn 处理函数返回后到达的数据帧立即归还额度() {
    let h = started("t.stream-gone@1.0.0");
    let open = h.stream_open(&CallSpec::new(1, "count", b"0"), 2, 4, 1024);
    assert_eq!(open.wait().code, status::OK);
    wait_until("End 到达", || {
        h.kernel.kinds_of(2).last() == Some(&frame_kind::END)
    });
    // 处理函数已经结束，对端还在发：额度被立即归还，免得对端卡住
    for _ in 0..3 {
        h.send_data(2, b"x");
    }
    wait_until("额度归还", || h.kernel.grants_of(2) == 3);
    h.send_end(2);
    wait_until("流表清空", || streams(&h) == 0);
}

#[test]
fn 未知_sid_的帧与额度被忽略() {
    let h = started("t.stream-unknown@1.0.0");
    h.send_data(100, b"x");
    h.grant_to_plugin(100, 5);
    h.send_end(100);
    wait_until("日志里有记录", || {
        h.kernel
            .log_texts()
            .iter()
            .filter(|t| t.contains("未知流 100"))
            .count()
            >= 3
    });
    // 无效帧类型被丢弃并记警告，不影响实例
    h.stream_frame(2, 77, 0, b"");
    wait_until("警告日志", || {
        h.kernel.log_texts().iter().any(|t| t.contains("无效的帧"))
    });
    assert_eq!(h.call(1, "echo", b"x").code, status::OK);
}

#[test]
fn 插件作为消费者_双向收发与额度() {
    let id = "t.stream-consume@1.0.0";
    let h = started(id);
    // 内核给插件的初始发送额度是 2
    *h.kernel.params.lock().unwrap() = Some(zpf_abi::ZStreamParams {
        initial_credit: 2,
        max_frame_size: 1024,
    });
    let call = h.invoke(&CallSpec::new(1, "consume", &with_handle(3, b"")));

    wait_until("流打开到达内核", || {
        h.kernel.outbound_calls().len() == 1
    });
    let opened = h.kernel.outbound_calls().remove(0);
    let sid = opened.sid;
    assert_eq!(sid % 2, 1, "插件分配奇数 sid");
    assert_eq!(opened.handle, 3);
    assert_eq!(opened.method, "stream");

    wait_until("前两帧到达", || h.kernel.data_of(sid).len() == 2);
    settle();
    assert_eq!(h.kernel.data_of(sid).len(), 2, "额度用完后发送被门控");
    for expected in 3..=5 {
        h.grant_to_plugin(sid, 1);
        wait_until("下一帧到达", || {
            h.kernel.data_of(sid).len() == expected
        });
    }
    wait_until("End 到达", || {
        h.kernel.kinds_of(sid).last() == Some(&frame_kind::END)
    });
    assert_eq!(h.kernel.credit_violations.load(Ordering::SeqCst), 0);
    let sent: Vec<String> = h
        .kernel
        .data_of(sid)
        .iter()
        .map(|d| String::from_utf8(d.clone()).unwrap())
        .collect();
    assert_eq!(sent, ["0", "1", "2", "3", "4"]);

    // 内核向插件发三帧再结束；接收端每取出一帧归还 1 点额度
    for word in ["x", "y", "z"] {
        h.send_data(sid, word.as_bytes());
    }
    h.send_end(sid);
    let out = call.wait();
    assert_eq!(out.code, status::OK);
    assert_eq!(out.text(), "x,y,z");
    assert_eq!(h.kernel.grants_of(sid), 3);
    wait_until("流表清空", || streams(&h) == 0);

    // 第二条流用新的奇数 sid
    let call = h.invoke(&CallSpec::new(2, "consume", &with_handle(3, b"")));
    wait_until("第二条流打开", || {
        h.kernel.outbound_calls().len() == 2
    });
    let second = h.kernel.outbound_calls()[1].sid;
    assert_eq!(second, sid + 2);
    for i in 0..5 {
        wait_until("帧到达", || h.kernel.data_of(second).len() > i);
        h.grant_to_plugin(second, 1);
    }
    h.send_end(second);
    assert_eq!(call.wait().text(), "");
}

#[test]
fn 插件打开流失败_错误原样返回并清理流表() {
    let h = started("t.stream-open-fail@1.0.0");
    *h.kernel.open_error.lock().unwrap() = Some((status::UNAVAILABLE, "没有提供者".into()));
    let out = h.call(1, "open-fail", &with_handle(3, b""));
    assert_eq!(out.code, status::UNAVAILABLE);
    assert_eq!(out.text(), "没有提供者");
    assert_eq!(streams(&h), 0);
}

#[test]
fn 重复的_sid_被拒绝() {
    let h = started("t.stream-dup-sid@1.0.0");
    let first = h.stream_open(&CallSpec::new(1, "hold", b""), 2, 4, 1024);
    assert_eq!(first.wait().code, status::OK);
    let out = h
        .stream_open(&CallSpec::new(2, "hold", b""), 2, 4, 1024)
        .wait();
    assert_eq!(out.code, status::INVALID_ARGUMENT);
    assert!(out.text().contains("sid"));
    assert_eq!(streams(&h), 1, "已有的流不受影响");
}
