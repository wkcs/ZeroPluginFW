//! 真实 `zpf-kernel` + Native `zpf-sdk`（`scope@2.0.0`、`ext@2.0.0`、`zpf-hook-handle` 自动分发）端到端集成测试。
//!
//! 说明：本测试借用 `zpf-sdk-wasm` 已有的 `zpf-kernel` 开发依赖，验证 Native `zpf-sdk` 与真实 `zpf-kernel` 的端到端闭环；
//! 真实 `wasm32-wasip2` 组件端到端联调由后续 `zpf-conformance` 测试覆盖。
//!
//! 零 mock 验证三件事：
//! 1. `zpf-sdk::ext` 的确定性 CBOR 编码与真实内核 `cbor_wire` 100% 逐字节互通（含 Tag 40101、s32 负优先级、option/result/tuple/stream）；
//! 2. `zpf-sdk::entry` 优先拦截入站 `zpf-hook-handle` 分发至 `subscribe_with_fn` / `register_hook_handler` 注册的闭包；
//! 3. `ScopeHandle` Drop 触发内核 `$release`，自动 LIFO 回收子作用域绑定的 Hook 点、订阅、贡献与 `register_scoped` 注册项。

use std::fs;
use std::sync::Mutex;
use std::time::Duration;

use zpf_kernel::boot::Boot;
use zpf_kernel::state::PluginState;
use zpf_sdk::{
    async_trait, static_plugin, BindMode, Call, Decision, DecisionOutcome, ExtEvent, FailPolicy,
    FireContext, HookMode, HookOutcome, HookPointSpec, HostContext, Plugin, Reply,
    Result as SdkResult, StaticPlugin, SubscriptionSpec,
};

const PUBLISHER: &str = "ed25519:7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3k";

static ALPHA_CTX: Mutex<Option<HostContext>> = Mutex::new(None);
static BETA_CTX: Mutex<Option<HostContext>> = Mutex::new(None);

struct AlphaPlugin;

const ALPHA_MANIFEST: &str = r#"schema = 1

[plugin]
name = "demo.ext.alpha"
version = "1.0.0"
publisher = "ed25519:7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3k"

[runtime]
loader = "native"

[runtime.native.targets]
"placeholder-target" = "placeholder/libdemo_ext_alpha"

[permissions.hooks]
declare = ["demo.>"]
fire = ["demo.>"]
observe = ["demo.>"]
transform = ["demo.>"]
gate = ["demo.>"]
collect = ["demo.>"]

[[provides]]
interface = "demo.ext.alpha/ephemeral@1.0.0"
"#;

#[async_trait]
impl Plugin for AlphaPlugin {
    async fn init(ctx: &HostContext) -> SdkResult<Self> {
        *ALPHA_CTX.lock().unwrap() = Some(ctx.clone());
        Ok(Self)
    }

    async fn invoke(&self, call: Call) -> SdkResult<Reply> {
        Err(zpf_sdk::Error::invalid_argument(format!(
            "alpha 不处理 {}",
            call.method
        )))
    }
}

struct BetaPlugin;

const BETA_MANIFEST: &str = r#"schema = 1

[plugin]
name = "demo.ext.beta"
version = "1.0.0"
publisher = "ed25519:7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3k"

[runtime]
loader = "native"

[runtime.native.targets]
"placeholder-target" = "placeholder/libdemo_ext_beta"

[permissions.hooks]
observe = ["demo.>"]
transform = ["demo.>"]
gate = ["demo.>"]
collect = ["demo.>"]
"#;

#[async_trait]
impl Plugin for BetaPlugin {
    async fn init(ctx: &HostContext) -> SdkResult<Self> {
        *BETA_CTX.lock().unwrap() = Some(ctx.clone());
        Ok(Self)
    }

    async fn invoke(&self, call: Call) -> SdkResult<Reply> {
        Err(zpf_sdk::Error::invalid_argument(format!(
            "beta 不处理 {}",
            call.method
        )))
    }
}

static ALPHA_STATIC: StaticPlugin = static_plugin::<AlphaPlugin>(ALPHA_MANIFEST);
static BETA_STATIC: StaticPlugin = static_plugin::<BetaPlugin>(BETA_MANIFEST);

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn rust_sdk_ext_and_scope_end_to_end_against_real_kernel() {
    let tmp = tempfile::tempdir().unwrap();
    let profile_path = tmp.path().join("zpf.app.toml");
    fs::write(
        &profile_path,
        format!(
            r#"schema = 1

[app]
name = "sdk-ext-e2e"

[publishers]
pub1 = {{ key = "{PUBLISHER}" }}

[plugins]
"demo.ext.alpha" = {{ version = "^1" }}
"demo.ext.beta" = {{ version = "^1" }}

[grants."demo.ext.alpha".hooks]
declare = ["demo.>"]
fire = ["demo.>"]
observe = ["demo.>"]
transform = ["demo.>"]
gate = ["demo.>"]
collect = ["demo.>"]

[grants."demo.ext.beta".hooks]
observe = ["demo.>"]
transform = ["demo.>"]
gate = ["demo.>"]
collect = ["demo.>"]
"#
        ),
    )
    .unwrap();

    let kernel = Boot::new()
        .profile(&profile_path)
        .static_plugin(&ALPHA_STATIC)
        .static_plugin(&BETA_STATIC)
        .build()
        .unwrap();

    let _ = kernel.start().await;
    assert_eq!(
        kernel.state("demo.ext.alpha"),
        Some(PluginState::Active),
        "statuses = {:?}",
        kernel.status()
    );
    assert_eq!(
        kernel.state("demo.ext.beta"),
        Some(PluginState::Active),
        "statuses = {:?}",
        kernel.status()
    );

    let alpha = ALPHA_CTX.lock().unwrap().take().unwrap();
    let beta = BETA_CTX.lock().unwrap().take().unwrap();

    // 1. 层级 ScopeHandle：root -> child -> id / label / register_scoped
    let root_scope = alpha.scope_root(Some("root-sess")).await.unwrap();
    assert!(root_scope.id().await.unwrap() > 0);
    assert_eq!(root_scope.label().await.unwrap(), "root-sess");

    let child_scope = root_scope.child("ephemeral-child").await.unwrap();
    assert_ne!(
        child_scope.id().await.unwrap(),
        root_scope.id().await.unwrap()
    );
    assert_eq!(child_scope.label().await.unwrap(), "ephemeral-child");

    let _reg_id = alpha
        .register_scoped(&child_scope, "demo.ext.alpha/ephemeral@1.0.0", &[])
        .await
        .unwrap();
    let ephemeral_ref = alpha
        .lookup_one("demo.ext.alpha/ephemeral@^1", "", BindMode::Rebindable)
        .unwrap();
    let _ = alpha.release(ephemeral_ref);

    // 2. 开启实时 watch 事件流
    let mut watch = alpha.ext().watch(Some("demo.")).await.unwrap();

    // 3. 在 child_scope 下声明 Transform 与 Gate Hook 点，以及扩展点
    let transform_point = HookPointSpec {
        id: "demo.prompt.transform".into(),
        mode: HookMode::Transform,
        payload_type: String::new(),
        matcher_field: None,
        timeout_ms: Some(2000),
        fail: FailPolicy::Closed,
        aliases: vec![],
        doc: "变换提示词".into(),
    };
    alpha
        .ext()
        .declare_point(&transform_point, Some(&child_scope))
        .await
        .unwrap();

    let gate_point = HookPointSpec {
        id: "demo.tool.gate".into(),
        mode: HookMode::Gate,
        payload_type: String::new(),
        matcher_field: None,
        timeout_ms: Some(2000),
        fail: FailPolicy::Closed,
        aliases: vec![],
        doc: "门控校验".into(),
    };
    alpha
        .ext()
        .declare_point(&gate_point, Some(&child_scope))
        .await
        .unwrap();

    alpha
        .ext()
        .declare_extension_point("demo.tools", None, "工具扩展点", Some(&child_scope))
        .await
        .unwrap();

    // 4. Beta 使用负优先级 (-20) 与正优先级 (+10) 订阅 Transform，并验证顺序执行
    let mut sub_first = SubscriptionSpec::new("demo.prompt.transform", "");
    sub_first.priority = -20;
    let first_id = beta
        .ext()
        .subscribe_with_fn(sub_first, None, |req| async move {
            let mut next = req.payload;
            next.extend_from_slice(b"->neg20");
            Ok(HookOutcome {
                replace: Some(next),
                ..HookOutcome::default()
            })
        })
        .await
        .unwrap();

    let mut sub_second = SubscriptionSpec::new("demo.prompt.transform", "");
    sub_second.priority = 10;
    let _second_id = beta
        .ext()
        .subscribe_with_fn(sub_second, None, |req| async move {
            let mut next = req.payload;
            next.extend_from_slice(b"->pos10");
            Ok(HookOutcome {
                replace: Some(next),
                ..HookOutcome::default()
            })
        })
        .await
        .unwrap();

    // Gate 订阅使用显式 register_hook_handler + subscribe
    beta.register_hook_handler("gate-check", |req| async move {
        if req.payload == b"danger" {
            Ok(HookOutcome::deny("危险操作被阻断"))
        } else {
            Ok(HookOutcome::allow())
        }
    });
    let gate_sub_id = beta
        .ext()
        .subscribe(&SubscriptionSpec::new("demo.tool.gate", "gate-check"), None)
        .await
        .unwrap();

    // 贡献扩展条目到 child_scope
    let contrib_id = alpha
        .ext()
        .contribute("demo.tools", b"tool-descriptor", Some(&child_scope))
        .await
        .unwrap();

    // 5. 触发 fire 验证真实内核调度 + zpf-sdk::entry 自动分发 + s32 负优先级顺序
    let transformed = alpha
        .ext()
        .fire("demo.prompt.transform", b"init", &FireContext::default())
        .await
        .unwrap();
    assert_eq!(
        transformed.replace.as_deref(),
        Some(b"init->neg20->pos10".as_slice())
    );

    let denied = alpha
        .ext()
        .fire("demo.tool.gate", b"danger", &FireContext::default())
        .await
        .unwrap();
    assert_eq!(
        denied.decision,
        Some(DecisionOutcome {
            kind: Decision::Deny,
            reason: Some("危险操作被阻断".into()),
        })
    );

    // 6. 查询列表 API
    let points = alpha.ext().list_points(Some("demo.")).await.unwrap();
    assert_eq!(points.len(), 2);
    let subs = alpha
        .ext()
        .list_subscriptions("demo.prompt.transform")
        .await
        .unwrap();
    assert_eq!(subs.len(), 2);
    assert!(subs
        .iter()
        .any(|s| s.id == first_id && s.sub.priority == -20));
    let contribs = alpha.ext().list_contributions("demo.tools").await.unwrap();
    assert_eq!(contribs.len(), 1);
    assert_eq!(contribs[0].id, contrib_id);
    assert_eq!(contribs[0].descriptor, b"tool-descriptor");

    // 7. 校验 watch 实时事件流收到点声明与贡献事件
    let mut saw_declared = false;
    let mut saw_contributed = false;
    for _ in 0..8 {
        match tokio::time::timeout(Duration::from_millis(500), watch.next()).await {
            Ok(Ok(Some(ev))) => {
                match ev {
                    ExtEvent::PointDeclared(p) if p.id == "demo.prompt.transform" => {
                        saw_declared = true;
                    }
                    ExtEvent::Contributed(id, pt) if id == contrib_id && pt == "demo.tools" => {
                        saw_contributed = true;
                    }
                    _ => {}
                }
                if saw_declared && saw_contributed {
                    break;
                }
            }
            Ok(Ok(None)) | Err(_) => break,
            Ok(Err(e)) => panic!("watch 流意外出错: {e}"),
        }
    }
    assert!(saw_declared, "watch 应收到 demo.prompt.transform 声明事件");
    assert!(saw_contributed, "watch 应收到 demo.tools 贡献事件");

    // 8. 丢弃 child_scope：内核应自动按 LIFO 回收全部子作用域资源（点、贡献、受管能力注册）
    drop(child_scope);

    let mut cleaned = false;
    for _ in 0..40 {
        let pts_left = alpha.ext().list_points(Some("demo.")).await.unwrap();
        let contribs_left = alpha.ext().list_contributions("demo.tools").await.unwrap();
        let reg_gone = alpha
            .lookup_one("demo.ext.alpha/ephemeral@^1", "", BindMode::Rebindable)
            .is_err();
        if pts_left.is_empty() && contribs_left.is_empty() && reg_gone {
            cleaned = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    assert!(
        cleaned,
        "丢弃 child_scope 后，其绑定的 Hook 点、贡献和 register_scoped 能力应全部被内核自动撤销"
    );

    // 清理剩余句柄并停机
    beta.ext().unsubscribe(gate_sub_id).await.unwrap();
    drop(watch);
    drop(root_scope);
    drop(alpha);
    drop(beta);
    kernel.shutdown().await;
}
