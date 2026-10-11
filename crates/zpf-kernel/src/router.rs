//! 路由：ServiceRef 绑定表、调用与流的转发、在途计数、deadline 与取消（01 章第 5、6 节）。
//!
//! 一次调用的流程：
//! 1. 校验请求头与调用链深度，检查 deadline 是否已过；
//! 2. 解析 ServiceRef：`Rebindable` 按原查询从注册表快照重新挑选，`Sticky` 取绑定的实例；
//! 3. 在目标槽位登记在途数（槽位已停止接受则返回 `Unavailable`，`Rebindable` 会重新挑选）；
//! 4. 填写 `caller`、`origin`、`traceparent`，调用 [`Instance::invoke`]；
//! 5. 完成、超时、被取消，或消费者丢弃 Future 时释放在途数。
//!    **丢弃 `invoke` 的 Future 就是向提供者发送取消**。
//!
//! 句柄编号全局递增，但每个句柄记录了所有者，别的插件拿到同一个整数也无法使用。

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

use bytes::Bytes;
use tokio::sync::mpsc;
use tokio::time::Instant;

use crate::acl;
use crate::error::{ErrorCode, Result, ZpfError};
use crate::ids::PluginId;
use crate::instance::{validate_headers, Call, Codec, Metadata, Reply};
use crate::registry::{Entry, Query, Registry};
use crate::slot::{InFlightGuard, InstanceId, InstanceSlot};
use crate::stream::{self, StreamEnd, StreamLimits};

/// `Rebindable` 句柄在槽位恰好停止时重新挑选提供者的最大次数。
const REBIND_ATTEMPTS: usize = 3;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BindMode {
    /// 绑定到“满足查询条件的某个提供者”，提供者离开时按原查询重新挑选。
    Rebindable,
    /// 绑定到某个具体的提供者实例，该实例离开后句柄永久失效。
    Sticky,
}

/// 发起调用的插件实例。由 `HostCtx` 构造，所以不可伪造。
#[derive(Debug, Clone)]
pub struct Caller {
    pub plugin: PluginId,
    pub instance: InstanceId,
}

#[derive(Debug, Clone, Default)]
pub struct InvokeOpts {
    pub deadline: Option<Instant>,
    pub headers: std::collections::BTreeMap<String, String>,
    /// 缺省时由内核生成
    pub traceparent: Option<String>,
    /// 调用方正在处理的入站调用的 `origin` 链，由 SDK 在发起出站调用时带上。
    /// M1 不校验其真实性。
    pub origin: Vec<PluginId>,
}

enum Target {
    Rebindable(Query),
    Sticky(Arc<InstanceSlot>),
}

struct Binding {
    owner: InstanceId,
    target: Target,
}

pub struct Router {
    registry: Arc<Registry>,
    limits: StreamLimits,
    bindings: Mutex<HashMap<u64, Binding>>,
    next_handle: AtomicU64,
    /// 提供者返回 `PluginFault` 时，把实例编号送给生命周期编排去标记 `Failed`
    faults: mpsc::UnboundedSender<InstanceId>,
}

struct Prepared {
    slot: Arc<InstanceSlot>,
    guard: InFlightGuard,
    call: Call,
    deadline: Option<Instant>,
}

impl Router {
    pub fn new(
        registry: Arc<Registry>,
        limits: StreamLimits,
        faults: mpsc::UnboundedSender<InstanceId>,
    ) -> Self {
        Self {
            registry,
            limits,
            bindings: Mutex::new(HashMap::new()),
            next_handle: AtomicU64::new(1),
            faults,
        }
    }

    pub fn registry(&self) -> &Arc<Registry> {
        &self.registry
    }

    /// 为 `caller` 创建一个 ServiceRef。当前没有任何匹配的提供者时返回 `NotFound`。
    pub fn bind(&self, caller: &Caller, query: Query, mode: BindMode) -> Result<u64> {
        let entry = self.registry.lookup_one(&query).ok_or_else(|| {
            ZpfError::new(
                ErrorCode::NotFound,
                format!("找不到匹配 `{}` 的提供者", query.req),
            )
        })?;
        let target = match mode {
            BindMode::Rebindable => Target::Rebindable(query),
            BindMode::Sticky => Target::Sticky(entry.slot.clone()),
        };
        Ok(self.insert(caller.instance, target))
    }

    /// 绑定到某个具体的提供者（用于 ServiceSet 的成员），总是 `Sticky`。
    pub fn bind_entry(&self, caller: &Caller, entry: &Arc<Entry>) -> u64 {
        self.insert(caller.instance, Target::Sticky(entry.slot.clone()))
    }

    fn insert(&self, owner: InstanceId, target: Target) -> u64 {
        let handle = self.next_handle.fetch_add(1, Ordering::Relaxed);
        self.bindings
            .lock()
            .unwrap()
            .insert(handle, Binding { owner, target });
        handle
    }

    /// 释放一个句柄。句柄不存在或不属于该实例时返回 `NotFound`。
    pub fn release(&self, owner: InstanceId, handle: u64) -> Result<()> {
        let mut bindings = self.bindings.lock().unwrap();
        match bindings.get(&handle) {
            Some(b) if b.owner == owner => {
                bindings.remove(&handle);
                Ok(())
            }
            _ => Err(invalid_handle(handle)),
        }
    }

    /// 实例卸载时回收它持有的全部句柄，返回回收的个数。
    pub fn release_owner(&self, owner: InstanceId) -> usize {
        let mut bindings = self.bindings.lock().unwrap();
        let before = bindings.len();
        bindings.retain(|_, b| b.owner != owner);
        before - bindings.len()
    }

    /// 当前存活的句柄总数，用于诊断和泄漏测试。
    pub fn handle_count(&self) -> usize {
        self.bindings.lock().unwrap().len()
    }

    /// 一元调用。
    pub async fn invoke(
        &self,
        caller: &Caller,
        handle: u64,
        method: &str,
        payload: Bytes,
        codec: Codec,
        opts: InvokeOpts,
    ) -> Result<Reply> {
        let Prepared {
            slot,
            guard,
            call,
            deadline,
        } = self.prepare(caller, handle, method, payload, codec, opts)?;
        let Some(instance) = slot.instance() else {
            return Err(unavailable_released(&slot));
        };
        let result = tokio::select! {
            result = instance.invoke(call) => result,
            _ = sleep_until_opt(deadline) => Err(ZpfError::new(
                ErrorCode::DeadlineExceeded,
                format!("调用 `{method}` 超过 deadline"),
            )),
            _ = slot.cancel_token().cancelled() => Err(slot.cancel_error()),
        };
        // 先让上面被丢弃的 Future 通知提供者取消，再释放在途数
        drop(guard);
        self.report_fault(&slot, &result);
        result
    }

    /// 打开一条双向流，返回消费者一侧的端点。
    ///
    /// 在途数从流打开计到两个端点都被释放；`deadline` 作用于整条流。
    pub async fn open_stream(
        &self,
        caller: &Caller,
        handle: u64,
        method: &str,
        payload: Bytes,
        codec: Codec,
        opts: InvokeOpts,
    ) -> Result<StreamEnd> {
        let Prepared {
            slot,
            guard,
            call,
            deadline,
        } = self.prepare(caller, handle, method, payload, codec, opts)?;
        let Some(instance) = slot.instance() else {
            return Err(unavailable_released(&slot));
        };
        let fallback = {
            let slot = slot.clone();
            Arc::new(move || slot.cancel_error())
        };
        let (consumer, provider, control) =
            stream::pair_with_fallback(self.limits, slot.cancel_token(), fallback, guard);
        if let Some(deadline) = deadline {
            control.abort_at(deadline);
        }
        let opened = tokio::select! {
            opened = instance.open_stream(call, provider) => opened,
            _ = sleep_until_opt(deadline) => Err(ZpfError::new(
                ErrorCode::DeadlineExceeded,
                format!("打开流 `{method}` 超过 deadline"),
            )),
            _ = slot.cancel_token().cancelled() => Err(slot.cancel_error()),
        };
        match opened {
            Ok(()) => Ok(consumer),
            Err(e) => {
                self.report_fault(&slot, &Err::<(), _>(e.clone()));
                Err(e)
            }
        }
    }

    fn prepare(
        &self,
        caller: &Caller,
        handle: u64,
        method: &str,
        payload: Bytes,
        codec: Codec,
        opts: InvokeOpts,
    ) -> Result<Prepared> {
        validate_headers(&opts.headers)?;
        acl::check_depth(opts.origin.len())?;
        if opts.deadline.is_some_and(|d| d <= Instant::now()) {
            return Err(ZpfError::new(
                ErrorCode::DeadlineExceeded,
                "发起调用时 deadline 已经过期",
            ));
        }
        let (slot, guard) = self.admit(caller, handle)?;
        let mut origin = opts.origin;
        origin.push(caller.plugin.clone());
        let call = Call {
            method: method.to_string(),
            payload,
            codec,
            meta: Metadata {
                caller: Some(caller.plugin.clone()),
                origin,
                traceparent: Some(opts.traceparent.unwrap_or_else(new_traceparent)),
                deadline: opts.deadline,
                headers: opts.headers,
            },
        };
        Ok(Prepared {
            slot,
            guard,
            call,
            deadline: opts.deadline,
        })
    }

    /// 解析句柄并在目标槽位登记在途数。
    fn admit(&self, caller: &Caller, handle: u64) -> Result<(Arc<InstanceSlot>, InFlightGuard)> {
        enum Resolved {
            Rebindable(Query),
            Sticky(Arc<InstanceSlot>),
        }
        let resolved = {
            let bindings = self.bindings.lock().unwrap();
            match bindings.get(&handle) {
                Some(b) if b.owner == caller.instance => match &b.target {
                    Target::Rebindable(q) => Resolved::Rebindable(q.clone()),
                    Target::Sticky(slot) => Resolved::Sticky(slot.clone()),
                },
                _ => return Err(invalid_handle(handle)),
            }
        };
        match resolved {
            Resolved::Sticky(slot) => {
                let guard = slot.enter()?;
                Ok((slot, guard))
            }
            Resolved::Rebindable(query) => {
                let mut last = None;
                for _ in 0..REBIND_ATTEMPTS {
                    let Some(entry) = self.registry.lookup_one(&query) else {
                        break;
                    };
                    match entry.slot.enter() {
                        Ok(guard) => return Ok((entry.slot.clone(), guard)),
                        Err(e) => last = Some(e),
                    }
                }
                Err(last.unwrap_or_else(|| {
                    ZpfError::new(
                        ErrorCode::Unavailable,
                        format!("`{}` 当前没有可用的提供者", query.req),
                    )
                }))
            }
        }
    }

    fn report_fault<T>(&self, slot: &InstanceSlot, result: &Result<T>) {
        if let Err(e) = result {
            if e.code == ErrorCode::PluginFault {
                tracing::warn!("插件 {} 报告 PluginFault: {}", slot.plugin(), e.message);
                // 接收端已关闭只意味着内核正在关闭，忽略即可
                let _ = self.faults.send(slot.id());
            }
        }
    }
}

fn unavailable_released(slot: &InstanceSlot) -> ZpfError {
    ZpfError::new(
        ErrorCode::Unavailable,
        format!("插件 {} 已经卸载", slot.plugin()),
    )
}

fn invalid_handle(handle: u64) -> ZpfError {
    ZpfError::new(ErrorCode::NotFound, format!("无效的句柄 {handle}"))
}

async fn sleep_until_opt(deadline: Option<Instant>) {
    match deadline {
        Some(deadline) => tokio::time::sleep_until(deadline).await,
        None => std::future::pending().await,
    }
}

/// 生成 W3C Trace Context 格式的 `traceparent`。M1 只保证格式合法、同一进程内不重复。
fn new_traceparent() -> String {
    static SEQ: AtomicU64 = AtomicU64::new(1);
    let seq = SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(1);
    let trace_id = nanos.wrapping_add(u128::from(seq)).max(1);
    format!("00-{trace_id:032x}-{seq:016x}-01")
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::Ordering::SeqCst;
    use std::time::Duration;

    use super::*;
    use crate::ids::InterfaceReq;
    use crate::registry::Registry;
    use crate::selector::Selector;
    use crate::slot::DrainOutcome;
    use crate::stream::Frame;
    use crate::testutil::{fp, mock_slot_from, plugin_id, MockInstance};

    struct Harness {
        registry: Arc<Registry>,
        router: Router,
        faults: mpsc::UnboundedReceiver<InstanceId>,
    }

    fn harness_with(limits: StreamLimits) -> Harness {
        let registry = Arc::new(Registry::new());
        let (tx, faults) = mpsc::unbounded_channel();
        Harness {
            router: Router::new(registry.clone(), limits, tx),
            registry,
            faults,
        }
    }

    fn harness() -> Harness {
        harness_with(StreamLimits::default())
    }

    fn caller(name: &str) -> Caller {
        Caller {
            plugin: plugin_id(name),
            instance: InstanceId::next(),
        }
    }

    fn query() -> Query {
        Query {
            publisher: fp(),
            req: InterfaceReq::parse("test.echo/echo@^1").unwrap(),
            selector: Selector::default(),
        }
    }

    /// 发布一个提供 `test.echo/echo@1.0.0` 的插件。
    fn publish(h: &Harness, mock: MockInstance) -> (Arc<MockInstance>, Arc<InstanceSlot>) {
        let (mock, slot) = mock_slot_from(mock);
        h.registry
            .register(
                slot.id(),
                crate::ids::InterfaceId::parse("test.echo/echo@1.0.0").unwrap(),
                Default::default(),
            )
            .unwrap();
        h.registry.publish(&slot);
        (mock, slot)
    }

    /// 与 Kernel 停止一个插件时相同的顺序：先从注册表移除，再关闭槽位。
    fn leave(h: &Harness, slot: &Arc<InstanceSlot>) {
        h.registry.withdraw(slot.id());
        slot.close();
    }

    async fn call(
        h: &Harness,
        c: &Caller,
        handle: u64,
        method: &str,
        payload: &str,
    ) -> Result<Reply> {
        h.router
            .invoke(
                c,
                handle,
                method,
                Bytes::copy_from_slice(payload.as_bytes()),
                Codec::Raw,
                InvokeOpts::default(),
            )
            .await
    }

    fn text(reply: &Reply) -> String {
        String::from_utf8(reply.payload.to_vec()).unwrap()
    }

    #[tokio::test]
    async fn unary_call_reaches_the_provider() {
        let h = harness();
        publish(&h, MockInstance::new("p1"));
        let c = caller("consumer");
        let handle = h.router.bind(&c, query(), BindMode::Rebindable).unwrap();
        let reply = call(&h, &c, handle, "echo", "hi").await.unwrap();
        assert_eq!(text(&reply), "p1:hi");
        assert_eq!(reply.codec, Codec::Raw);
    }

    #[tokio::test]
    async fn bind_without_any_provider_is_not_found() {
        let h = harness();
        let err = h
            .router
            .bind(&caller("c"), query(), BindMode::Rebindable)
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::NotFound);
    }

    #[tokio::test]
    async fn handles_are_private_to_their_owner_and_can_be_released() {
        let h = harness();
        publish(&h, MockInstance::new("p1"));
        let (owner, thief) = (caller("owner"), caller("thief"));
        let handle = h
            .router
            .bind(&owner, query(), BindMode::Rebindable)
            .unwrap();

        let err = call(&h, &thief, handle, "echo", "x").await.unwrap_err();
        assert_eq!(err.code, ErrorCode::NotFound, "别的插件不能使用这个句柄");
        assert_eq!(
            h.router.release(thief.instance, handle).unwrap_err().code,
            ErrorCode::NotFound
        );

        h.router.release(owner.instance, handle).unwrap();
        assert_eq!(h.router.handle_count(), 0);
        let err = call(&h, &owner, handle, "echo", "x").await.unwrap_err();
        assert_eq!(err.code, ErrorCode::NotFound, "释放后句柄失效");
    }

    #[tokio::test]
    async fn release_owner_reclaims_all_handles_of_an_instance() {
        let h = harness();
        publish(&h, MockInstance::new("p1"));
        let (a, b) = (caller("a"), caller("b"));
        for _ in 0..3 {
            h.router.bind(&a, query(), BindMode::Rebindable).unwrap();
        }
        h.router.bind(&b, query(), BindMode::Sticky).unwrap();
        assert_eq!(h.router.release_owner(a.instance), 3);
        assert_eq!(h.router.handle_count(), 1);
    }

    #[tokio::test]
    async fn rebindable_handle_moves_to_another_provider_and_recovers() {
        let h = harness();
        let (_m1, s1) = publish(&h, MockInstance::new("p1"));
        let (_m2, _s2) = publish(&h, MockInstance::new("p2"));
        let c = caller("c");
        let handle = h.router.bind(&c, query(), BindMode::Rebindable).unwrap();
        assert_eq!(
            text(&call(&h, &c, handle, "echo", "").await.unwrap()),
            "p1:"
        );

        leave(&h, &s1);
        assert_eq!(
            text(&call(&h, &c, handle, "echo", "").await.unwrap()),
            "p2:",
            "重新绑定到 p2"
        );
    }

    #[tokio::test]
    async fn rebindable_handle_is_unavailable_without_providers_then_recovers() {
        let h = harness();
        let (_m1, s1) = publish(&h, MockInstance::new("p1"));
        let c = caller("c");
        let handle = h.router.bind(&c, query(), BindMode::Rebindable).unwrap();

        leave(&h, &s1);
        let err = call(&h, &c, handle, "echo", "").await.unwrap_err();
        assert_eq!(err.code, ErrorCode::Unavailable);
        assert!(err.retryable);

        publish(&h, MockInstance::new("p3"));
        assert_eq!(
            text(&call(&h, &c, handle, "echo", "").await.unwrap()),
            "p3:",
            "新提供者出现后自动恢复"
        );
    }

    #[tokio::test]
    async fn rebindable_skips_a_provider_that_closed_before_it_was_withdrawn() {
        let h = harness();
        let (_m1, s1) = publish(&h, MockInstance::new("p1"));
        publish(&h, MockInstance::new("p2"));
        let c = caller("c");
        let handle = h.router.bind(&c, query(), BindMode::Rebindable).unwrap();
        // 槽位已关闭但还留在注册表快照里（竞态窗口）：重新挑选只会再次选中它，最终返回 Unavailable
        s1.close();
        let err = call(&h, &c, handle, "echo", "").await.unwrap_err();
        assert_eq!(err.code, ErrorCode::Unavailable);
    }

    #[tokio::test]
    async fn sticky_handle_never_rebinds_after_its_provider_leaves() {
        let h = harness();
        let (_m1, s1) = publish(&h, MockInstance::new("p1"));
        publish(&h, MockInstance::new("p2"));
        let c = caller("c");
        let sticky = h.router.bind(&c, query(), BindMode::Sticky).unwrap();
        assert_eq!(
            text(&call(&h, &c, sticky, "echo", "").await.unwrap()),
            "p1:"
        );

        leave(&h, &s1);
        for _ in 0..3 {
            let err = call(&h, &c, sticky, "echo", "").await.unwrap_err();
            assert_eq!(
                err.code,
                ErrorCode::Unavailable,
                "sticky 句柄永久失效，不会改绑 p2"
            );
        }
    }

    #[tokio::test]
    async fn bind_entry_creates_a_sticky_handle_for_a_service_set_member() {
        let h = harness();
        publish(&h, MockInstance::new("p1"));
        let (_m2, s2) = publish(&h, MockInstance::new("p2"));
        let c = caller("c");
        let members = h.registry.lookup_all(&query());
        let p2 = members.iter().find(|e| e.plugin.name == "p2").unwrap();
        let handle = h.router.bind_entry(&c, p2);
        assert_eq!(
            text(&call(&h, &c, handle, "echo", "").await.unwrap()),
            "p2:"
        );
        leave(&h, &s2);
        assert_eq!(
            call(&h, &c, handle, "echo", "").await.unwrap_err().code,
            ErrorCode::Unavailable
        );
    }

    #[tokio::test(start_paused = true)]
    async fn inflight_count_covers_the_whole_call() {
        let h = Arc::new(harness());
        let (_m, slot) = publish(
            &h,
            MockInstance::new("p1").with_delay(Duration::from_secs(5)),
        );
        let c = caller("c");
        let handle = h.router.bind(&c, query(), BindMode::Rebindable).unwrap();
        let task = {
            let h = h.clone();
            let c = c.clone();
            tokio::spawn(async move { call(&h, &c, handle, "sleep", "").await })
        };
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(slot.inflight(), 1);
        task.await.unwrap().unwrap();
        assert_eq!(slot.inflight(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn deadline_exceeded_cancels_the_provider() {
        let h = harness();
        let (mock, slot) = publish(
            &h,
            MockInstance::new("p1").with_delay(Duration::from_secs(60)),
        );
        let c = caller("c");
        let handle = h.router.bind(&c, query(), BindMode::Rebindable).unwrap();
        let opts = InvokeOpts {
            deadline: Some(Instant::now() + Duration::from_secs(2)),
            ..Default::default()
        };
        let err = h
            .router
            .invoke(&c, handle, "sleep", Bytes::new(), Codec::Raw, opts)
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::DeadlineExceeded);
        assert_eq!(
            mock.cancelled.load(SeqCst),
            1,
            "提供者的 Future 被丢弃，即收到取消"
        );
        assert_eq!(slot.inflight(), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn expired_deadline_is_rejected_before_reaching_the_provider() {
        let h = harness();
        let (mock, _slot) = publish(&h, MockInstance::new("p1"));
        let c = caller("c");
        let handle = h.router.bind(&c, query(), BindMode::Rebindable).unwrap();
        let opts = InvokeOpts {
            deadline: Some(Instant::now()),
            ..Default::default()
        };
        let err = h
            .router
            .invoke(&c, handle, "echo", Bytes::new(), Codec::Raw, opts)
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::DeadlineExceeded);
        assert_eq!(mock.invoked.load(SeqCst), 0);
    }

    #[tokio::test(start_paused = true)]
    async fn dropping_the_call_future_cancels_the_provider() {
        let h = Arc::new(harness());
        let (mock, slot) = publish(
            &h,
            MockInstance::new("p1").with_delay(Duration::from_secs(60)),
        );
        let c = caller("c");
        let handle = h.router.bind(&c, query(), BindMode::Rebindable).unwrap();
        let task = {
            let h = h.clone();
            let c = c.clone();
            tokio::spawn(async move { call(&h, &c, handle, "sleep", "").await })
        };
        tokio::time::sleep(Duration::from_secs(1)).await;
        assert_eq!(slot.inflight(), 1);
        task.abort();
        let _ = task.await;
        assert_eq!(mock.cancelled.load(SeqCst), 1);
        assert_eq!(slot.inflight(), 0, "取消后在途数归零");
    }

    #[tokio::test(start_paused = true)]
    async fn forced_drain_ends_inflight_calls_with_cancelled() {
        let h = Arc::new(harness());
        let (mock, slot) = publish(
            &h,
            MockInstance::new("p1").with_delay(Duration::from_secs(600)),
        );
        let c = caller("c");
        let handle = h.router.bind(&c, query(), BindMode::Rebindable).unwrap();
        let task = {
            let h = h.clone();
            let c = c.clone();
            tokio::spawn(async move { call(&h, &c, handle, "sleep", "").await })
        };
        tokio::time::sleep(Duration::from_secs(1)).await;
        h.registry.withdraw(slot.id());
        let outcome = slot
            .drain(Duration::from_secs(10), Duration::from_secs(2))
            .await;
        assert_eq!(outcome, DrainOutcome::Forced { cancelled: 1 });
        let err = task.await.unwrap().unwrap_err();
        assert_eq!(err.code, ErrorCode::Cancelled);
        assert_eq!(mock.cancelled.load(SeqCst), 1);
    }

    #[tokio::test]
    async fn reserved_headers_are_rejected_before_reaching_the_provider() {
        let h = harness();
        let (mock, _slot) = publish(&h, MockInstance::new("p1"));
        let c = caller("c");
        let handle = h.router.bind(&c, query(), BindMode::Rebindable).unwrap();
        let opts = InvokeOpts {
            headers: [("zpf-secret".to_string(), "1".to_string())].into(),
            ..Default::default()
        };
        let err = h
            .router
            .invoke(&c, handle, "echo", Bytes::new(), Codec::Raw, opts)
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidArgument);
        assert_eq!(mock.invoked.load(SeqCst), 0);
    }

    #[tokio::test]
    async fn call_chain_that_is_too_deep_is_denied() {
        let h = harness();
        publish(&h, MockInstance::new("p1"));
        let c = caller("c");
        let handle = h.router.bind(&c, query(), BindMode::Rebindable).unwrap();
        let opts = InvokeOpts {
            origin: vec![plugin_id("x"); acl::MAX_CALL_DEPTH],
            ..Default::default()
        };
        let err = h
            .router
            .invoke(&c, handle, "echo", Bytes::new(), Codec::Raw, opts)
            .await
            .unwrap_err();
        assert_eq!(err.code, ErrorCode::PermissionDenied);
    }

    #[tokio::test]
    async fn kernel_fills_caller_origin_and_traceparent() {
        let h = harness();
        let (mock, _slot) = publish(&h, MockInstance::new("p1"));
        let c = caller("middle");
        let handle = h.router.bind(&c, query(), BindMode::Rebindable).unwrap();
        let opts = InvokeOpts {
            origin: vec![plugin_id("first")],
            headers: [("x-tenant".to_string(), "t1".to_string())].into(),
            ..Default::default()
        };
        h.router
            .invoke(&c, handle, "echo", Bytes::new(), Codec::Cbor, opts)
            .await
            .unwrap();
        let seen = mock.last_call.lock().unwrap().clone().unwrap();
        assert_eq!(seen.meta.caller.as_ref().unwrap().name, "middle");
        let chain: Vec<&str> = seen.meta.origin.iter().map(|p| p.name.as_str()).collect();
        assert_eq!(chain, ["first", "middle"], "调用方被追加到链尾");
        let tp = seen.meta.traceparent.unwrap();
        assert_eq!(tp.len(), 55, "00-<32>-<16>-01");
        assert!(tp.starts_with("00-") && tp.ends_with("-01"));
        assert_eq!(seen.meta.headers["x-tenant"], "t1");
        assert_eq!(seen.codec, Codec::Cbor);
    }

    #[tokio::test]
    async fn caller_supplied_traceparent_is_preserved() {
        let h = harness();
        let (mock, _slot) = publish(&h, MockInstance::new("p1"));
        let c = caller("c");
        let handle = h.router.bind(&c, query(), BindMode::Rebindable).unwrap();
        let tp = "00-4bf92f3577b34da6a3ce929d0e0e4736-00f067aa0ba902b7-01".to_string();
        let opts = InvokeOpts {
            traceparent: Some(tp.clone()),
            ..Default::default()
        };
        h.router
            .invoke(&c, handle, "echo", Bytes::new(), Codec::Raw, opts)
            .await
            .unwrap();
        let seen = mock.last_call.lock().unwrap().clone().unwrap();
        assert_eq!(seen.meta.traceparent, Some(tp));
    }

    #[tokio::test]
    async fn plugin_fault_is_reported_but_other_errors_are_not() {
        let mut h = harness();
        publish(
            &h,
            MockInstance::new("p1").with_fail_code(ErrorCode::InvalidArgument),
        );
        let c = caller("c");
        let handle = h.router.bind(&c, query(), BindMode::Rebindable).unwrap();
        let err = call(&h, &c, handle, "fail", "").await.unwrap_err();
        assert_eq!(err.code, ErrorCode::InvalidArgument);
        assert!(h.faults.try_recv().is_err(), "普通错误不触发故障上报");

        let (_m, bad) = publish(
            &h,
            MockInstance::new("p0").with_fail_code(ErrorCode::PluginFault),
        );
        // 用 sticky 句柄直接指向 p0
        let members = h.registry.lookup_all(&query());
        let p0 = members.iter().find(|e| e.plugin.name == "p0").unwrap();
        let handle = h.router.bind_entry(&c, p0);
        let err = call(&h, &c, handle, "fail", "").await.unwrap_err();
        assert_eq!(err.code, ErrorCode::PluginFault);
        assert_eq!(h.faults.try_recv().unwrap(), bad.id());
        assert!(h.faults.try_recv().is_err());
    }

    async fn open(
        h: &Harness,
        c: &Caller,
        handle: u64,
        method: &str,
        payload: &str,
        opts: InvokeOpts,
    ) -> Result<StreamEnd> {
        h.router
            .open_stream(
                c,
                handle,
                method,
                Bytes::copy_from_slice(payload.as_bytes()),
                Codec::Raw,
                opts,
            )
            .await
    }

    fn data_text(frame: Option<Frame>) -> String {
        match frame {
            Some(Frame::Data(b)) => String::from_utf8(b.to_vec()).unwrap(),
            other => panic!("期望数据帧，实际是 {other:?}"),
        }
    }

    #[tokio::test]
    async fn stream_delivers_all_frames_then_end() {
        let h = harness();
        let (_m, slot) = publish(&h, MockInstance::new("p1"));
        let c = caller("c");
        let handle = h.router.bind(&c, query(), BindMode::Rebindable).unwrap();
        let mut end = open(&h, &c, handle, "count", "3", InvokeOpts::default())
            .await
            .unwrap();
        assert_eq!(slot.inflight(), 1, "流打开期间计入在途数");
        for expected in ["0", "1", "2"] {
            assert_eq!(data_text(end.rx.recv().await), expected);
        }
        assert_eq!(end.rx.recv().await, Some(Frame::End));
        drop(end);
        tokio::task::yield_now().await;
        assert_eq!(slot.inflight(), 0, "流关闭后在途数归零");
    }

    #[tokio::test]
    async fn stream_is_bidirectional() {
        let h = harness();
        publish(&h, MockInstance::new("p1"));
        let c = caller("c");
        let handle = h.router.bind(&c, query(), BindMode::Rebindable).unwrap();
        let mut end = open(&h, &c, handle, "echo", "", InvokeOpts::default())
            .await
            .unwrap();
        end.tx
            .send(Frame::Data(Bytes::from_static(b"ping")))
            .await
            .unwrap();
        assert_eq!(data_text(end.rx.recv().await), "ping");
        end.tx.send(Frame::End).await.unwrap();
        assert_eq!(end.rx.recv().await, Some(Frame::End));
    }

    #[tokio::test(start_paused = true)]
    async fn stream_backpressure_follows_credit() {
        let h = harness_with(StreamLimits {
            initial_credit: 2,
            max_frame_size: 1024,
        });
        publish(&h, MockInstance::new("p1"));
        let c = caller("c");
        let handle = h.router.bind(&c, query(), BindMode::Rebindable).unwrap();
        let mut end = open(&h, &c, handle, "count", "5", InvokeOpts::default())
            .await
            .unwrap();
        assert_eq!(data_text(end.rx.recv().await), "0");
        assert_eq!(data_text(end.rx.recv().await), "1");
        let stalled = tokio::time::timeout(Duration::from_millis(100), end.rx.recv()).await;
        assert!(stalled.is_err(), "额度用完，提供者的第三帧被挂起");

        end.rx.grant(10);
        for expected in ["2", "3", "4"] {
            assert_eq!(data_text(end.rx.recv().await), expected);
        }
        assert_eq!(end.rx.recv().await, Some(Frame::End));
    }

    #[tokio::test(start_paused = true)]
    async fn dropping_the_consumer_end_cancels_the_provider_and_releases_inflight() {
        let h = harness_with(StreamLimits {
            initial_credit: 1,
            max_frame_size: 1024,
        });
        let (_m, slot) = publish(&h, MockInstance::new("p1"));
        let c = caller("c");
        let handle = h.router.bind(&c, query(), BindMode::Rebindable).unwrap();
        let mut end = open(&h, &c, handle, "count", "1000", InvokeOpts::default())
            .await
            .unwrap();
        assert_eq!(data_text(end.rx.recv().await), "0");
        drop(end);
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert_eq!(slot.inflight(), 0, "提供者的后台任务发现取消后退出");
    }

    #[tokio::test(start_paused = true)]
    async fn stream_deadline_ends_the_stream_with_deadline_exceeded() {
        let h = harness_with(StreamLimits {
            initial_credit: 1,
            max_frame_size: 1024,
        });
        publish(&h, MockInstance::new("p1"));
        let c = caller("c");
        let handle = h.router.bind(&c, query(), BindMode::Rebindable).unwrap();
        let opts = InvokeOpts {
            deadline: Some(Instant::now() + Duration::from_secs(5)),
            ..Default::default()
        };
        let mut end = open(&h, &c, handle, "count", "1000", opts).await.unwrap();
        assert_eq!(data_text(end.rx.recv().await), "0");
        match end.rx.recv().await {
            Some(Frame::Error(e)) => assert_eq!(e.code, ErrorCode::DeadlineExceeded),
            other => panic!("期望 DeadlineExceeded，实际是 {other:?}"),
        }
    }

    #[tokio::test(start_paused = true)]
    async fn forced_drain_cancels_open_streams() {
        let h = harness_with(StreamLimits {
            initial_credit: 1,
            max_frame_size: 1024,
        });
        let (_m, slot) = publish(&h, MockInstance::new("p1"));
        let c = caller("c");
        let handle = h.router.bind(&c, query(), BindMode::Rebindable).unwrap();
        let mut end = open(&h, &c, handle, "count", "1000", InvokeOpts::default())
            .await
            .unwrap();
        assert_eq!(data_text(end.rx.recv().await), "0");
        h.registry.withdraw(slot.id());
        // 消费者没有读完也没有释放端点，排空超时后被强制取消
        let drain = tokio::spawn({
            let slot = slot.clone();
            async move {
                slot.drain(Duration::from_secs(1), Duration::from_secs(1))
                    .await
            }
        });
        match end.rx.recv().await {
            Some(Frame::Error(e)) => assert_eq!(e.code, ErrorCode::Cancelled),
            other => panic!("期望 Cancelled，实际是 {other:?}"),
        }
        drop(end);
        let outcome = drain.await.unwrap();
        assert!(
            matches!(outcome, DrainOutcome::Forced { .. }),
            "{outcome:?}"
        );
    }

    #[tokio::test]
    async fn opening_an_unknown_stream_method_fails_and_releases_inflight() {
        let h = harness();
        let (_m, slot) = publish(&h, MockInstance::new("p1"));
        let c = caller("c");
        let handle = h.router.bind(&c, query(), BindMode::Rebindable).unwrap();
        let err = open(&h, &c, handle, "nope", "", InvokeOpts::default())
            .await
            .err()
            .expect("应当失败");
        assert_eq!(err.code, ErrorCode::InvalidArgument);
        assert_eq!(slot.inflight(), 0);
    }

    #[tokio::test]
    async fn traceparents_are_unique_and_well_formed() {
        let a = new_traceparent();
        let b = new_traceparent();
        assert_ne!(a, b);
        for tp in [&a, &b] {
            let parts: Vec<&str> = tp.split('-').collect();
            assert_eq!(parts.len(), 4);
            assert_eq!(
                (parts[0], parts[1].len(), parts[2].len(), parts[3]),
                ("00", 32, 16, "01")
            );
            assert!(tp.chars().all(|c| c.is_ascii_hexdigit() || c == '-'));
        }
    }
}
