//! 面向单线程 Wasm 组件的零外部依赖协作式异步执行器。
//!
//! `zpf:guest@1` 的宿主导入在 guest 侧是同步阻塞（由宿主 Wasmtime async fiber 挂起），
//! 因此普通跨插件调用在单次 `poll` 内即完成；当插件在组件内部使用本地回路流（`in_process` / `spawn_local`）时，
//! 由线程局部任务队列协作推进，并在无唤醒进展时确定性报错而不死循环。

use std::cell::{Cell, RefCell};
use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, RawWaker, RawWakerVTable, Waker};

type BoxTask = Pin<Box<dyn Future<Output = ()> + 'static>>;

thread_local! {
    static LOCAL_TASKS: RefCell<VecDeque<BoxTask>> = const { RefCell::new(VecDeque::new()) };
    static WOKEN: Cell<bool> = const { Cell::new(false) };
}

fn raw_waker() -> RawWaker {
    unsafe fn clone(_: *const ()) -> RawWaker {
        raw_waker()
    }
    unsafe fn wake(_: *const ()) {
        WOKEN.with(|w| w.set(true));
    }
    unsafe fn wake_by_ref(_: *const ()) {
        WOKEN.with(|w| w.set(true));
    }
    unsafe fn drop(_: *const ()) {}

    static VTABLE: RawWakerVTable = RawWakerVTable::new(clone, wake, wake_by_ref, drop);
    RawWaker::new(std::ptr::null(), &VTABLE)
}

fn executor_waker() -> Waker {
    // SAFETY: VTABLE 所有函数均不解引用空数据指针且无资源释放要求。
    unsafe { Waker::from_raw(raw_waker()) }
}

/// 投递一个在当前线程协作推进的本地异步任务（供生成代码的本地对象流转发使用）。
pub fn spawn_local(task: impl Future<Output = ()> + 'static) {
    LOCAL_TASKS.with(|q| q.borrow_mut().push_back(Box::pin(task)));
    WOKEN.with(|w| w.set(true));
}

fn poll_ready_background_tasks(cx: &mut Context<'_>) -> bool {
    let mut made_progress = false;
    let count = LOCAL_TASKS.with(|q| q.borrow().len());
    for _ in 0..count {
        let Some(mut task) = LOCAL_TASKS.with(|q| q.borrow_mut().pop_front()) else {
            break;
        };
        match task.as_mut().poll(cx) {
            Poll::Ready(()) => {
                made_progress = true;
            }
            Poll::Pending => {
                LOCAL_TASKS.with(|q| q.borrow_mut().push_back(task));
            }
        }
    }
    made_progress
}

/// 在当前单线程执行器上运行 `fut` 直至完成。
pub fn block_on<F: Future>(fut: F) -> F::Output {
    let waker = executor_waker();
    let mut cx = Context::from_waker(&waker);
    let mut fut = Box::pin(fut);

    loop {
        WOKEN.with(|w| w.set(false));
        if let Poll::Ready(out) = fut.as_mut().poll(&mut cx) {
            // 顺带推进一次后台本地任务收尾（例如 settle_local_result_direction）
            let _ = poll_ready_background_tasks(&mut cx);
            return out;
        }
        let bg_progress = poll_ready_background_tasks(&mut cx);
        let woken = WOKEN.with(Cell::get);
        assert!(
            bg_progress || woken,
            "zpf-sdk-wasm 单线程执行器死锁：主 Future 与本地任务均处于挂起状态且无唤醒信号"
        );
    }
}

/// 排空当前全部可完成的后台本地任务（测试与收尾辅助）。
pub fn drain_local_tasks() {
    let waker = executor_waker();
    let mut cx = Context::from_waker(&waker);
    loop {
        WOKEN.with(|w| w.set(false));
        let has_tasks = LOCAL_TASKS.with(|q| !q.borrow().is_empty());
        if !has_tasks {
            break;
        }
        let progressed = poll_ready_background_tasks(&mut cx);
        if !progressed && !WOKEN.with(Cell::get) {
            break;
        }
    }
}

/// 轻量异步互斥锁（用于 `result<stream<T>, E>` 首帧串行化）。
pub(crate) struct AsyncGate {
    state: Arc<Mutex<GateState>>,
}

struct GateState {
    locked: bool,
    waiters: VecDeque<Waker>,
}

pub(crate) struct AsyncGateGuard {
    state: Arc<Mutex<GateState>>,
}

impl AsyncGate {
    pub(crate) fn new() -> Self {
        Self {
            state: Arc::new(Mutex::new(GateState {
                locked: false,
                waiters: VecDeque::new(),
            })),
        }
    }

    pub(crate) async fn lock(&self) -> AsyncGateGuard {
        std::future::poll_fn(|cx| {
            let mut st = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if !st.locked {
                st.locked = true;
                Poll::Ready(AsyncGateGuard {
                    state: Arc::clone(&self.state),
                })
            } else {
                st.waiters.push_back(cx.waker().clone());
                Poll::Pending
            }
        })
        .await
    }
}

impl Drop for AsyncGateGuard {
    fn drop(&mut self) {
        let waker = {
            let mut st = self
                .state
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            st.locked = false;
            st.waiters.pop_front()
        };
        if let Some(w) = waker {
            w.wake();
        }
    }
}

/// 面向进程内回路流的异步无界通道。
pub(crate) fn unbounded_channel<T>() -> (LocalTx<T>, LocalRx<T>) {
    let shared = Arc::new(Mutex::new(ChannelState {
        queue: VecDeque::new(),
        closed: false,
        waker: None,
    }));
    (
        LocalTx {
            shared: Arc::clone(&shared),
        },
        LocalRx { shared },
    )
}

struct ChannelState<T> {
    queue: VecDeque<T>,
    closed: bool,
    waker: Option<Waker>,
}

pub(crate) struct LocalTx<T> {
    shared: Arc<Mutex<ChannelState<T>>>,
}

impl<T> Clone for LocalTx<T> {
    fn clone(&self) -> Self {
        Self {
            shared: Arc::clone(&self.shared),
        }
    }
}

impl<T> LocalTx<T> {
    pub(crate) fn send(&self, item: T) -> bool {
        let waker = {
            let mut st = self
                .shared
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if st.closed {
                return false;
            }
            st.queue.push_back(item);
            st.waker.take()
        };
        if let Some(w) = waker {
            w.wake();
        }
        true
    }
}

impl<T> Drop for LocalTx<T> {
    fn drop(&mut self) {
        // 仅当这是最后一个发送端（Arc 强引用只剩自身 + LocalRx = 2，或仅剩自身 = 1）时，
        // 若仍有其他克隆存在则不关闭。这里通过强引用计数 <= 2 且存在接收端时唤醒潜在等待者：
        let waker = {
            let mut st = self
                .shared
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if Arc::strong_count(&self.shared) <= 2 {
                st.closed = true;
                st.waker.take()
            } else {
                None
            }
        };
        if let Some(w) = waker {
            w.wake();
        }
    }
}

pub(crate) struct LocalRx<T> {
    shared: Arc<Mutex<ChannelState<T>>>,
}

impl<T> LocalRx<T> {
    pub(crate) async fn recv(&mut self) -> Option<T> {
        std::future::poll_fn(|cx| {
            let mut st = self
                .shared
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            if let Some(item) = st.queue.pop_front() {
                Poll::Ready(Some(item))
            } else if st.closed || Arc::strong_count(&self.shared) == 1 {
                Poll::Ready(None)
            } else {
                st.waker = Some(cx.waker().clone());
                Poll::Pending
            }
        })
        .await
    }
}

impl<T> Drop for LocalRx<T> {
    fn drop(&mut self) {
        let mut st = self
            .shared
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        st.closed = true;
        st.queue.clear();
    }
}
