//! `zpf.event`：官方基于主题通配与头部过滤的去中心化发布/订阅事件总线插件。
//!
//! 关键设计：
//! - **不可伪造的发布者盖章**：`Event.publisher` 强制取自入站 `Call.meta.caller`；
//! - **多级主题通配**：
//!   - 精确段匹配，例如 `agent.turn.completed`；
//!   - `*` 匹配任意单个非空段，例如 `agent.*.completed`；
//!   - `>`（或 `#`）在模式末尾匹配零个或多个剩余段，例如 `agent.>` 同时匹配 `agent`（若单前缀）或 `agent.turn.completed`；单独 `>` / `#` 匹配所有主题；
//! - **头部属性过滤**：订阅请求中的 `header-filter` 按 AND 语义做精确键值筛选。

pub mod bindings {
    include!(concat!(env!("OUT_DIR"), "/bindings.rs"));
}

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use bindings::zpf_event::bus::{self, Bus, BusServer, Event, Header, Subscription};
use tokio::sync::broadcast;
use tokio::sync::broadcast::error::RecvError;
use zpf_codec::WitResult;
use zpf_sdk::contract::TypedSender;
use zpf_sdk::prelude::*;

const DEFAULT_CHANNEL_CAPACITY: usize = 512;

tokio::task_local! {
    static CALLER_PLUGIN: String;
}

fn caller_name_from_meta(meta: &Metadata) -> String {
    meta.caller
        .as_deref()
        .and_then(|s| s.split('@').next())
        .filter(|s| !s.is_empty())
        .unwrap_or("unknown")
        .to_string()
}

fn validate_topic(topic: &str) -> std::result::Result<(), String> {
    if topic.is_empty() {
        return Err("事件主题不能为空".into());
    }
    for seg in topic.split('.') {
        if seg.is_empty() {
            return Err(format!("事件主题 `{topic}` 包含空段"));
        }
        if seg.contains('*') || seg.contains('>') || seg.contains('#') {
            return Err(format!("发布的事件主题 `{topic}` 不能包含通配符"));
        }
    }
    Ok(())
}

/// 校验并匹配主题通配模式：
/// - `*` 匹配单个段；
/// - `>` 或 `#` 出现在最后一段时匹配 0 个或多个段（单独 `>` / `#` 匹配全部主题）。
pub fn topic_matches(pattern: &str, topic: &str) -> bool {
    if pattern == ">" || pattern == "#" || pattern == "*" && !topic.contains('.') {
        return !topic.is_empty();
    }
    let pat_segs: Vec<&str> = pattern.split('.').collect();
    let top_segs: Vec<&str> = topic.split('.').collect();

    for (idx, p) in pat_segs.iter().enumerate() {
        if *p == ">" || *p == "#" {
            // 多段通配作为最后一段时匹配剩余任意数量（含 0 个或 1+ 个）段：
            // 例如 `agent.>` 匹配 `agent.a`、`agent.a.b`（也兼容 `agent` 本身当 idx <= top_segs.len()）
            return idx == pat_segs.len() - 1 && top_segs.len() >= idx;
        }
        let Some(t) = top_segs.get(idx) else {
            return false;
        };
        if *p != "*" && p != t {
            return false;
        }
    }
    pat_segs.len() == top_segs.len()
}

fn headers_match(filter: &[Header], event_headers: &[Header]) -> bool {
    filter.iter().all(|req| {
        event_headers
            .iter()
            .any(|h| h.key == req.key && h.value == req.value)
    })
}

fn subscription_matches(sub: &Subscription, ev: &Event) -> bool {
    topic_matches(&sub.topic_pattern, &ev.topic) && headers_match(&sub.header_filter, &ev.headers)
}

struct EventBusHandler {
    next_seq: AtomicU64,
    tx: broadcast::Sender<Arc<Event>>,
}

/// `zpf.event` 官方事件总线插件实例。
pub struct EventPlugin {
    server: BusServer<EventBusHandler>,
}

#[zpf_plugin(manifest = "zpf.toml")]
#[zpf_sdk::async_trait]
impl Plugin for EventPlugin {
    async fn init(ctx: &HostContext) -> Result<Self> {
        let mut capacity = DEFAULT_CHANNEL_CAPACITY;
        if let Ok(cfg_text) = std::str::from_utf8(ctx.config()) {
            if !cfg_text.trim().is_empty() {
                let tbl: toml::Table = toml::from_str(cfg_text)
                    .map_err(|e| Error::invalid_argument(format!("zpf.event 配置解析失败: {e}")))?;
                if let Some(cap) = tbl.get("capacity").and_then(toml::Value::as_integer) {
                    if let Ok(c) = usize::try_from(cap) {
                        capacity = c.max(16);
                    }
                }
            }
        }
        let (tx, _) = broadcast::channel(capacity);
        ctx.register(bus::INTERFACE, &bus::register_attributes())?;
        let server = bus::serve_bus(
            ctx,
            EventBusHandler {
                next_seq: AtomicU64::new(1),
                tx,
            },
        );
        Ok(Self { server })
    }

    async fn invoke(&self, call: Call) -> Result<Reply> {
        let caller = caller_name_from_meta(&call.meta);
        CALLER_PLUGIN
            .scope(caller, self.server.dispatch(call))
            .await
    }

    async fn open_stream(&self, call: Call, stream: StreamEnd) -> Result<()> {
        let caller = caller_name_from_meta(&call.meta);
        CALLER_PLUGIN
            .scope(caller, self.server.dispatch_stream(call, stream))
            .await
    }
}

#[zpf_sdk::async_trait]
impl Bus for EventBusHandler {
    async fn publish(
        &self,
        topic: String,
        headers: Vec<Header>,
        payload: Vec<u8>,
    ) -> Result<WitResult<u64, String>> {
        if let Err(reason) = validate_topic(&topic) {
            return Ok(WitResult::Err(reason));
        }
        let publisher = CALLER_PLUGIN
            .try_with(Clone::clone)
            .unwrap_or_else(|_| "unknown".to_string());
        let seq = self.next_seq.fetch_add(1, Ordering::Relaxed);
        let timestamp_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
            .unwrap_or(0);

        let ev = Arc::new(Event {
            seq,
            topic,
            publisher,
            timestamp_ms,
            headers,
            payload,
        });
        let _ = self.tx.send(ev);
        Ok(WitResult::Ok(seq))
    }

    async fn subscribe(&self, sub: Subscription, out: TypedSender<Event>) -> Result<()> {
        if sub.topic_pattern.trim().is_empty() {
            return Err(Error::invalid_argument("topic-pattern 不能为空"));
        }
        out.accept();
        let mut rx = self.tx.subscribe();
        loop {
            tokio::select! {
                biased;
                () = out.closed() => return Ok(()),
                item = rx.recv() => match item {
                    Ok(ev) => {
                        if subscription_matches(&sub, &ev) && out.send(&ev).await.is_err() {
                            return Ok(());
                        }
                    }
                    Err(RecvError::Lagged(_)) => continue,
                    Err(RecvError::Closed) => return Ok(()),
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::bindings::zpf_event::bus::{Event, Header, Subscription};
    use super::{topic_matches, PLUGIN};
    use bytes::Bytes;
    use zpf_codec::serde_support::{from_slice, to_vec};
    use zpf_codec::WitResult;
    use zpf_kernel::ids::InterfaceReq;
    use zpf_kernel::kernel::{Kernel, PluginSpec};

    const PUB_OFFICIAL: &str = "ed25519:7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3k";

    #[test]
    fn wildcard_topic_matching_rules() {
        assert!(topic_matches("agent.turn.done", "agent.turn.done"));
        assert!(!topic_matches("agent.turn.done", "agent.turn.fail"));
        assert!(topic_matches("agent.*.done", "agent.turn.done"));
        assert!(!topic_matches("agent.*.done", "agent.a.b.done"));
        assert!(topic_matches("agent.>", "agent.turn.done"));
        assert!(topic_matches("agent.>", "agent.x"));
        assert!(!topic_matches("agent.>", "system.boot"));
        assert!(topic_matches(">", "any.topic.at.all"));
    }

    mod emitter_plugin {
        use super::super::bindings::zpf_event::bus::{BusClient, Header};
        use bytes::Bytes;
        use zpf_codec::WitResult;
        use zpf_sdk::prelude::*;

        pub struct Emitter {
            ctx: HostContext,
        }

        #[zpf_sdk::async_trait]
        impl Plugin for Emitter {
            async fn init(ctx: &HostContext) -> Result<Self> {
                ctx.register("demo.emitter/api@1.0.0", &[])?;
                Ok(Self { ctx: ctx.clone() })
            }

            async fn invoke(&self, call: Call) -> Result<Reply> {
                let bus_ref = self
                    .ctx
                    .lookup_one("zpf.event/bus@^1", "", BindMode::Rebindable)?;
                let client = BusClient::with_service(&self.ctx, bus_ref);
                let topic = String::from_utf8_lossy(&call.payload).into_owned();
                let res = client
                    .publish(
                        topic,
                        vec![
                            Header {
                                key: "env".into(),
                                value: "prod".into(),
                            },
                            Header {
                                key: "region".into(),
                                value: "cn".into(),
                            },
                        ],
                        b"payload-bytes".to_vec(),
                        InvokeOpts::default(),
                    )
                    .await?;
                let _ = self.ctx.release(bus_ref);
                match res {
                    WitResult::Ok(seq) => Ok(Reply::new(Bytes::from(seq.to_string()), Codec::Raw)),
                    WitResult::Err(e) => Err(Error::invalid_argument(e)),
                }
            }
        }

        pub static EMITTER_PLUGIN: StaticPlugin = static_plugin::<Emitter>(
            r#"
schema = 1

[plugin]
name = "demo.emitter"
version = "1.0.0"
publisher = "ed25519:7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3k"

[runtime]
loader = "native"

[contracts]
"zpf.event" = "^1.0"

[[requires]]
interface = "zpf.event/bus@^1"

[[provides]]
interface = "demo.emitter/api@1.0.0"
"#,
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn zpf_event_bus_pubsub_wildcard_header_filter_and_publisher_stamp() {
        let kernel = Kernel::builder()
            .with_host_requires(vec![
                (
                    PUB_OFFICIAL.to_string(),
                    InterfaceReq::parse("zpf.event/bus@^1").unwrap(),
                ),
                (
                    PUB_OFFICIAL.to_string(),
                    InterfaceReq::parse("demo.emitter/api@^1").unwrap(),
                ),
            ])
            .plugin(PluginSpec::static_native(&PLUGIN).unwrap())
            .plugin(PluginSpec::static_native(&emitter_plugin::EMITTER_PLUGIN).unwrap())
            .build()
            .unwrap();

        kernel.start().await.unwrap();
        let host = kernel.host_context();
        let bus_ref = host
            .lookup_one(
                "zpf.event/bus@^1",
                None,
                zpf_kernel::router::BindMode::Rebindable,
            )
            .unwrap();
        let emitter_ref = host
            .lookup_one(
                "demo.emitter/api@^1",
                None,
                zpf_kernel::router::BindMode::Rebindable,
            )
            .unwrap();

        // 订阅 `agent.*.done` 且头部要求 `env=prod`
        let mut sub_end = host
            .open_stream(
                bus_ref,
                "subscribe",
                Bytes::from(
                    to_vec(&SubArgs {
                        sub: Subscription {
                            topic_pattern: "agent.*.done".into(),
                            header_filter: vec![Header {
                                key: "env".into(),
                                value: "prod".into(),
                            }],
                        },
                    })
                    .unwrap(),
                ),
                zpf_kernel::instance::Codec::Cbor,
                zpf_kernel::router::InvokeOpts {
                    no_deadline: true,
                    ..Default::default()
                },
            )
            .await
            .unwrap();

        // 1) 发布不匹配的主题 `agent.turn.started` -> 订阅者不会收到
        let s1 = host
            .invoke(
                emitter_ref,
                "emit",
                Bytes::from_static(b"agent.turn.started"),
                zpf_kernel::instance::Codec::Raw,
                Default::default(),
            )
            .await
            .unwrap();
        assert_eq!(&s1.payload[..], b"1");

        // 2) 发布匹配的主题 `agent.turn.done` -> 订阅者收到 seq == 2，且 publisher == "demo.emitter"
        let s2 = host
            .invoke(
                emitter_ref,
                "emit",
                Bytes::from_static(b"agent.turn.done"),
                zpf_kernel::instance::Codec::Raw,
                Default::default(),
            )
            .await
            .unwrap();
        assert_eq!(&s2.payload[..], b"2");

        let Some(zpf_kernel::stream::Frame::Data(ev_bytes)) =
            tokio::time::timeout(Duration::from_secs(2), sub_end.rx.recv())
                .await
                .unwrap()
        else {
            panic!("应当收到匹配的事件帧");
        };
        let ev: Event = from_slice(&ev_bytes).unwrap();
        assert_eq!(ev.seq, 2);
        assert_eq!(ev.topic, "agent.turn.done");
        assert_eq!(
            ev.publisher, "demo.emitter",
            "发布者身份必须由内核调用方盖章"
        );
        assert_eq!(ev.payload, b"payload-bytes");

        // 3) 非法含通配符的主题发布被拒绝
        let bad_pub = host
            .invoke(
                emitter_ref,
                "emit",
                Bytes::from_static(b"agent.*.bad"),
                zpf_kernel::instance::Codec::Raw,
                Default::default(),
            )
            .await
            .expect_err("含通配符主题发布应返回错误");
        assert_eq!(bad_pub.code, zpf_kernel::error::ErrorCode::InvalidArgument);
        let _ = WitResult::<u64, String>::Ok(0);

        drop(sub_end);
        host.release(bus_ref).unwrap();
        host.release(emitter_ref).unwrap();
        kernel.shutdown().await;
    }

    #[derive(serde::Serialize)]
    struct SubArgs {
        sub: Subscription,
    }
}
