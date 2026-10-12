//! 生命周期、入口与 panic 防线。

use std::sync::atomic::Ordering;

use zpf_abi::{check_entry, status, StaticPlugin, ZInstance, ZPluginEntry};

use super::fake_kernel::{CallSpec, Harness};
use super::fixture::{env, NullPlugin, TestPlugin};
use crate::entry::{entry_v1, set_inject_panic, static_plugin};

#[test]
fn 生命周期_init_start_stop_destroy() {
    let id = "t.lifecycle@1.0.0";
    let mut h = Harness::new(id, 0);
    let out = h.init(b"cfg = 1");
    assert_eq!(out.code, status::OK);
    let e = env(id);
    assert_eq!(&*e.config.lock().unwrap(), b"cfg = 1");
    assert_eq!(e.ctx().plugin_id(), id);
    assert_eq!(e.ctx().config().as_ref(), b"cfg = 1");

    assert_eq!(h.start().code, status::OK);
    assert_eq!(h.call(1, "echo", b"x").code, status::OK);
    assert_eq!(h.stop().code, status::OK);
    h.destroy();

    assert_eq!(e.events(), ["init", "start", "stop"]);
    assert_eq!(h.late_calls(), 0);
    // init 的配置缓冲、echo 调用的缓冲都被释放了
    assert_eq!(
        h.released.load(Ordering::SeqCst),
        1 + CallSpec::new(1, "echo", b"x").buffer_count()
    );
}

#[test]
fn init_之前_invoke_得到_unavailable() {
    let h = Harness::new("t.before-init@1.0.0", 0);
    let out = h.call(1, "echo", b"x");
    assert_eq!(out.code, status::UNAVAILABLE);
    assert!(out.retryable);
    assert!(out.text().contains("尚未初始化"), "{}", out.text());
    // 启动、停止同样需要先初始化
    assert_eq!(h.start().code, status::UNAVAILABLE);
    assert_eq!(h.stop().code, status::UNAVAILABLE);
    // 被拒绝的调用不会泄漏内核交来的缓冲
    assert_eq!(
        h.released.load(Ordering::SeqCst),
        CallSpec::new(1, "echo", b"x").buffer_count()
    );
}

#[test]
fn init_失败后_invoke_仍然是_unavailable() {
    let h = Harness::new("t.init-fail@1.0.0", 0);
    let out = h.init(b"fail");
    assert_eq!(out.code, status::INTERNAL);
    assert!(out.text().contains("init 失败"));
    assert_eq!(h.call(1, "echo", b"x").code, status::UNAVAILABLE);
}

#[test]
fn init_panic_以_plugin_fault_完成() {
    let h = Harness::new("t.init-panic@1.0.0", 0);
    let out = h.init(b"panic");
    assert_eq!(out.code, status::PLUGIN_FAULT);
    assert!(out.text().contains("init 里 panic"), "{}", out.text());
    assert_eq!(h.call(1, "echo", b"x").code, status::UNAVAILABLE);
}

#[test]
fn 重复_init_被拒绝且不影响已有实例() {
    let h = Harness::new("t.init-twice@1.0.0", 0);
    assert_eq!(h.init(b"").code, status::OK);
    let second = h.init(b"");
    assert_eq!(second.code, status::INTERNAL);
    assert!(second.text().contains("重复"));
    assert_eq!(h.call(1, "echo", b"x").code, status::OK);
}

#[test]
fn extern_入口_panic_被拦截并以_plugin_fault_完成() {
    let h = Harness::new("t.entry-panic@1.0.0", 0);
    assert_eq!(h.init(b"").code, status::OK);

    set_inject_panic(true);
    let probe = h.invoke(&CallSpec::new(1, "echo", b"x"));
    let lifecycle_probe = h.start_nowait();
    h.cancel(99);
    h.stream_frame(2, zpf_abi::frame_kind::DATA, 0, b"x");
    set_inject_panic(false);

    let out = probe.wait();
    assert_eq!(out.code, status::PLUGIN_FAULT);
    assert!(out.text().contains("测试注入的 panic"));
    assert_eq!(probe.count(), 1);
    assert_eq!(lifecycle_probe.wait().code, status::PLUGIN_FAULT);

    // panic 之后实例仍然可用，且被 panic 的调用没有泄漏缓冲
    assert_eq!(h.call(2, "echo", b"y").code, status::OK);
    let buffers = CallSpec::new(1, "echo", b"x").buffer_count()
        + CallSpec::new(2, "echo", b"y").buffer_count()
        + 1; // 注入 panic 时收到的数据帧缓冲
    assert_eq!(h.released.load(Ordering::SeqCst), buffers);
}

#[test]
fn static_plugin_可以初始化_static_且入口可用() {
    static PLUGIN: StaticPlugin = static_plugin::<TestPlugin>("[plugin]\nname = \"x\"");
    assert_eq!(PLUGIN.manifest, "[plugin]\nname = \"x\"");
    assert_eq!(check_entry(&PLUGIN.entry), Ok(()));
    assert_eq!(PLUGIN.entry.size, std::mem::size_of::<ZPluginEntry>());

    // 用它的 `create` 真的能跑起来
    let h = Harness::with_create("t.static@1.0.0", 0, PLUGIN.entry.create);
    assert_eq!(h.init(b"").code, status::OK);
    assert_eq!(h.call(1, "echo", b"hi").text(), "echo:hi");
}

#[test]
fn entry_v1_填写入口并拒绝空指针() {
    let mut entry = std::mem::MaybeUninit::<ZPluginEntry>::uninit();
    // SAFETY: `entry` 可写。
    let rc = unsafe { entry_v1::<NullPlugin>(entry.as_mut_ptr()) };
    assert_eq!(rc, status::OK);
    // SAFETY: `entry_v1` 返回 OK 时已写入。
    let entry = unsafe { entry.assume_init() };
    assert_eq!(check_entry(&entry), Ok(()));
    assert_eq!(entry.abi_major, zpf_abi::ABI_MAJOR);
    assert_eq!(entry.abi_minor, zpf_abi::ABI_MINOR);

    // SAFETY: 传空指针是被允许并被拒绝的输入。
    let rc = unsafe { entry_v1::<NullPlugin>(std::ptr::null_mut()) };
    assert_eq!(rc, status::INVALID_ARGUMENT);
}

#[test]
fn create_拒绝空指针与过小的函数表() {
    use crate::entry::create;
    let mut out = std::mem::MaybeUninit::<ZInstance>::uninit();
    // SAFETY: 空指针是被允许并被拒绝的输入。
    unsafe {
        assert_eq!(
            create::<NullPlugin>(std::ptr::null(), out.as_mut_ptr()),
            status::INVALID_ARGUMENT
        );
    }
    let h = Harness::new("t.create-small@1.0.0", 0);
    let mut small = Box::new(zpf_abi::ZHostApi {
        size: 8,
        host: h.api().host,
        plugin_id: zpf_abi::ZBytes::EMPTY,
        worker_threads: 0,
        _pad: 0,
        register: h.api().register,
        register_anonymous: h.api().register_anonymous,
        lookup_one: h.api().lookup_one,
        lookup_all: h.api().lookup_all,
        invoke: h.api().invoke,
        cancel: h.api().cancel,
        open_stream: h.api().open_stream,
        stream_frame: h.api().stream_frame,
        stream_grant: h.api().stream_grant,
        release_handle: h.api().release_handle,
        log: h.api().log,
        register_loader: h.api().register_loader,
        unregister: h.api().unregister,
    });
    // SAFETY: `small` 有效；`out` 可写。
    unsafe {
        assert_eq!(
            create::<NullPlugin>(&*small, out.as_mut_ptr()),
            status::INCOMPATIBLE
        );
        assert_eq!(
            create::<NullPlugin>(&*small, std::ptr::null_mut()),
            status::INVALID_ARGUMENT
        );
    }
    small.size = std::mem::size_of::<zpf_abi::ZHostApi>();
}
