//! `zpf:guest@1` 的宿主绑定。
//!
//! wasmtime 46 的 `bindgen!` 不再接受 `async: true`。会进入内核的宿主导入和
//! guest 导出都标成 `async`，这样调用挂在 fiber 上，而不是退回同步绑定。
//! WASI 接口用 wasmtime 46 已生成的绑定，避免再生成一套。

wasmtime::component::bindgen!({
    path: "wit",
    world: "zpf-plugin",
    imports: { default: async },
    exports: { default: async },
    require_store_data_send: true,
    with: {
        "wasi:cli": wasmtime_wasi::p2::bindings::cli,
        "wasi:clocks": wasmtime_wasi::p2::bindings::clocks,
        "wasi:filesystem": wasmtime_wasi::p2::bindings::filesystem,
        "wasi:http": wasmtime_wasi_http::p2::bindings::http,
        "wasi:io": wasmtime_wasi::p2::bindings::io,
        "wasi:random": wasmtime_wasi::p2::bindings::random,
        "wasi:sockets": wasmtime_wasi::p2::bindings::sockets,
    },
});
