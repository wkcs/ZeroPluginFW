//! ADR-004 预研插件（方案 B 原型）：用 `async-ffi` 把插件的异步处理函数包成 `FfiFuture`，
//! 由**宿主**的 tokio 运行时 poll。插件里没有运行时，也没有线程。
//!
//! 这是方案 B 的“边界开销下限”原型：不接入内核路由，只导出两个返回 `FfiFuture` 的 C 函数，
//! 宿主侧 `dlopen` 之后直接 `.await`。方案 B 的固有限制（插件内部不能使用 tokio 的 IO 与定时器，
//! 因为动态库里那份 tokio 没有运行时上下文）不在本原型里体现，见 ADR-004。
//!
//! # 导出函数
//!
//! | 符号 | 行为 |
//! |------|------|
//! | `spike_b_echo` | 拷贝载荷，异步处理函数原样返回，第一次 poll 就完成 |
//! | `spike_b_echo_yield` | 同上，但处理函数先让出一次（返回 `Pending` 并唤醒自己），要求宿主运行时再 poll 一次 |
//!
//! # 所有权约定
//!
//! - 入参 `payload` 是**借用**的 `ZBytes`（`release == None`），函数返回前就被拷贝，`FfiFuture` 不引用宿主内存；
//! - 返回的 `ZBytes` 是**插件分配**的，宿主读完后必须调用它的 `release`（由插件的分配器释放）。

use std::ffi::c_void;
use std::future::Future;
use std::pin::Pin;
use std::task::{Context, Poll};

use async_ffi::{FfiFuture, FutureExt};
use zpf_abi::ZBytes;

/// 异步处理函数：原样返回载荷。方案 B 里宿主 poll 的就是它；基线测量也直接调用它。
pub async fn handle(payload: Vec<u8>) -> Vec<u8> {
    payload
}

/// 先让出一次再返回：模拟处理函数内部有一次需要宿主重新调度的 `.await`。
pub async fn handle_yield(payload: Vec<u8>) -> Vec<u8> {
    YieldOnce(false).await;
    payload
}

/// 只依赖标准库的让出一次的 Future，不需要任何运行时。
struct YieldOnce(bool);

impl Future for YieldOnce {
    type Output = ();

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<()> {
        if self.0 {
            Poll::Ready(())
        } else {
            self.0 = true;
            // 请求宿主再 poll 一次：唤醒经由 async-ffi 的 FfiWaker 回到宿主运行时
            cx.waker().wake_by_ref();
            Poll::Pending
        }
    }
}

unsafe extern "C" fn release_vec(owner: *mut c_void) {
    // SAFETY: `owner` 由 `into_zbytes` 用 `Box::into_raw(Box<Vec<u8>>)` 得到，`ZBytes::release` 保证只调用一次。
    drop(unsafe { Box::from_raw(owner.cast::<Vec<u8>>()) });
}

/// 把 `Vec<u8>` 变成由本动态库释放的 `ZBytes`。
fn into_zbytes(data: Vec<u8>) -> ZBytes {
    let owner = Box::new(data);
    // `Vec` 的堆缓冲地址在 `Box` 里移动时不变
    let (ptr, len) = (owner.as_ptr(), owner.len());
    ZBytes {
        ptr,
        len,
        owner: Box::into_raw(owner).cast::<c_void>(),
        release: Some(release_vec),
    }
}

/// 拷贝借用的载荷，使 `FfiFuture` 不引用宿主的内存。
fn copy_payload(payload: &ZBytes) -> Vec<u8> {
    // SAFETY: 宿主保证借用的缓冲在本次调用期间有效（`ZBytes` 的借用约定）。
    unsafe { payload.as_slice() }.to_vec()
}

/// 方案 B 的导出函数：返回 FFI 安全的 Future，宿主 `.await` 它。
#[no_mangle]
pub extern "C" fn spike_b_echo(payload: ZBytes) -> FfiFuture<ZBytes> {
    let data = copy_payload(&payload);
    async move { into_zbytes(handle(data).await) }.into_ffi()
}

/// 同 [`spike_b_echo`]，但处理函数里有一次让出。
#[no_mangle]
pub extern "C" fn spike_b_echo_yield(payload: ZBytes) -> FfiFuture<ZBytes> {
    let data = copy_payload(&payload);
    async move { into_zbytes(handle_yield(data).await) }.into_ffi()
}
