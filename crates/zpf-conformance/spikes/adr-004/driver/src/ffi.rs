//! 方案 B 原型的宿主侧：`dlopen` 插件，直接 `.await` 它导出的、返回 `FfiFuture` 的函数。
//!
//! 只测边界：宿主的 tokio 运行时 poll 插件的 Future，没有线程切换、没有完成回调。
//! 插件里没有运行时（见 `spike-ffi`）。

use std::path::Path;

use async_ffi::FfiFuture;
use bytes::Bytes;
use zpf_abi::ZBytes;

type EchoFn = extern "C" fn(ZBytes) -> FfiFuture<ZBytes>;

/// 已经 `dlopen` 的方案 B 插件。
pub struct FfiPlugin {
    echo: EchoFn,
    echo_yield: EchoFn,
}

impl FfiPlugin {
    /// 装入 `path`（库永不 `dlclose`）并取出两个导出函数。
    pub fn load(path: &Path) -> FfiPlugin {
        // SAFETY: 加载动态库会执行库的初始化代码，这里装入的是自己刚构建的预研插件。
        let library = unsafe { libloading::Library::new(path) }
            .unwrap_or_else(|e| panic!("dlopen {} 失败: {e}", path.display()));
        let library: &'static libloading::Library = Box::leak(Box::new(library));
        // SAFETY: 约定两个符号的签名是 `extern "C" fn(ZBytes) -> FfiFuture<ZBytes>`；库不会被卸载，函数指针永远有效。
        let (echo, echo_yield) = unsafe {
            (
                *library
                    .get::<EchoFn>(b"spike_b_echo\0")
                    .unwrap_or_else(|e| panic!("缺少 spike_b_echo: {e}")),
                *library
                    .get::<EchoFn>(b"spike_b_echo_yield\0")
                    .unwrap_or_else(|e| panic!("缺少 spike_b_echo_yield: {e}")),
            )
        };
        FfiPlugin { echo, echo_yield }
    }

    /// 回显：第一次 poll 就完成。
    pub async fn echo(&self, payload: &Bytes) -> Bytes {
        take(((self.echo)(ZBytes::borrowed(payload))).await)
    }

    /// 回显：处理函数里先让出一次，宿主运行时要 poll 两次。
    pub async fn echo_yield(&self, payload: &Bytes) -> Bytes {
        take(((self.echo_yield)(ZBytes::borrowed(payload))).await)
    }
}

/// 接管插件返回的 `ZBytes`：复制内容，再调用它的 `release`（由插件的分配器释放）。
fn take(mut out: ZBytes) -> Bytes {
    // SAFETY: 缓冲由插件分配并在 `release` 之前有效；复制之后立即释放，不再触碰原指针。
    unsafe {
        let copy = Bytes::copy_from_slice(out.as_slice());
        out.release();
        copy
    }
}
