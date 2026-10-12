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

struct Echo;

impl exports::zpf::guest::plugin::Guest for Echo {
    fn init(_config: Vec<u8>) -> Result<(), zpf::guest::types::Error> {
        Ok(())
    }

    fn start() -> Result<(), zpf::guest::types::Error> {
        Ok(())
    }

    fn stop() -> Result<(), zpf::guest::types::Error> {
        Ok(())
    }

    fn handle_invoke(
        call: zpf::guest::types::Call,
    ) -> Result<zpf::guest::types::Reply, zpf::guest::types::Error> {
        // `hold` 让装入测试停在宿主导入里，用来观察 destroy / cancel。
        if call.method == "hold" {
            zpf::guest::host::log(1, "hold");
        }
        let mut payload = call.payload;
        // 只有真正执行了 guest 才会出现这个后缀。
        payload.extend_from_slice(b"|zpf-guest");
        Ok(zpf::guest::types::Reply {
            payload,
            codec: call.codec,
            handles: Vec::new(),
        })
    }

    fn handle_stream(
        _call: zpf::guest::types::Call,
        _sid: u64,
    ) -> Result<(), zpf::guest::types::Error> {
        Ok(())
    }

    fn export_state() -> Result<Vec<u8>, zpf::guest::types::Error> {
        Ok(Vec::new())
    }

    fn import_state(_state: Vec<u8>) -> Result<(), zpf::guest::types::Error> {
        Ok(())
    }
}

export!(Echo);
