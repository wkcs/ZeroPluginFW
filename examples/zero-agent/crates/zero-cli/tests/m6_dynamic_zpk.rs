//! Zero Agent M6 签名 `.zpk` 分发与 09 章第 6 节全部运行期动态场景端到端测试。
//!
//! 覆盖验证：
//! 1. 纯 `.zpk` 打包 + Ed25519 签名 + `catalog.toml.sig` + `TrustStore` + `zpf.lock`（`--locked`）零静态插件启动，
//!    以及应用配置漂移（`profile_hash` 不一致）与 `.zpk` 包字节篡改拦截；
//! 2. 09 章第 6 节全部运行期动态能力（均通过 `zpf-bindgen` 生成的 `LifecycleClient` 强类型调用 `zpf.kernel/lifecycle@1.0.0`）：
//!    - 运行期热安装未受信任密钥签署的恶意 `.zpk` 被 `TrustStore` 拒绝；
//!    - 6.1 运行期热加载新供应商 `zero.llm.anthropic@0.2.0` 立即可路由对话；
//!    - 6.2 无状态蓝绿热升级供应商 `zero.llm.mock`（`0.1.0 -> 0.1.1`）无缝切换；
//!    - 6.3 运行期热卸载工具 `zero.tool.shell`（`UnloadPolicy::Detach`），会话优雅降级不崩溃；
//!    - 6.4 有状态蓝绿热升级核心编排插件 `zero.agent`（`1.0.0 -> 1.1.0`），旧能力对象句柄自动失效，
//!      `export_state`/`import_state` 保留完整历史且 `zero.sdk.agent` 自动通过 `resume-session` 无缝续接多轮对话；
//!    - 6.5 运行期 `update-grants` 动态收紧授权、拒绝超清单提权，并通过 `lifecycle.audit` 流捕获 `ManagementOp` 与 `GrantsUpdated`。

use std::fs;
use std::time::Duration;

use tempfile::TempDir;
use zero_cli::zpk_dist::ZpkDistEnv;
use zero_contracts::{
    kernel_meta::zpf_kernel::types::{
        AuditEvent, GrantOutcome, PluginState as WitPluginState, UnloadPolicy,
    },
    zero_agent::types::{AgentEvent, SessionOptions},
    zero_llm::types::{ContentPart, Message, Role},
};
use zpf_codec::WitResult;
use zpf_kernel::state::PluginState;
use zpf_sdk::InvokeOpts;

#[tokio::test]
async fn m6_zpk_signed_catalog_locked_boot_and_tamper_rejection() {
    let dist_dir = TempDir::new().expect("创建临时分发目录");
    let ws_dir = TempDir::new().expect("创建临时工作区目录");
    fs::write(
        ws_dir.path().join("README.md"),
        "# ZPK Workspace\nmode = signed-zpk\n",
    )
    .unwrap();

    let env = ZpkDistEnv::build(dist_dir.path(), ws_dir.path(), "mock/coder-v1")
        .expect("构建签名 .zpk 分发环境成功");

    assert!(env.repo_dir.join("catalog.toml").is_file());
    assert!(env.repo_dir.join("catalog.toml.sig").is_file());
    assert!(env.lock_path.is_file());
    assert!(env.repo_dir.join("zero.agent-1.0.0.zpk").is_file());
    assert!(env.repo_dir.join("zero.tool-1.0.0.zpk").is_file());

    // 1. 零静态业务插件，`--locked` 纯 `.zpk` 验签启动
    let app = env
        .boot_locked()
        .await
        .expect("签名 .zpk --locked 启动成功");

    // 懒激活插件在 `.zpk` 模式下同样保持 `Resolved` 不提前加载
    let openai_state = app
        .statuses()
        .into_iter()
        .find(|s| s.name == "zero.llm.openai")
        .expect("存在 zero.llm.openai")
        .state;
    assert_eq!(openai_state, PluginState::Resolved);

    // 完整跑通多轮 ReAct 文件写、改、读与 Hook 敏感文件拦截
    let w = app
        .ask("@write src/lib.rs pub const VERSION: u32 = 1;", None)
        .await
        .unwrap();
    assert!(w.text.contains("已写入"), "{w:?}");

    let e = app.ask("@edit src/lib.rs 1=>2", None).await.unwrap();
    assert!(e.text.contains("已更新 src/lib.rs"), "{e:?}");

    let r = app.ask("@read src/lib.rs", None).await.unwrap();
    assert!(r.text.contains("VERSION: u32 = 2"), "{r:?}");

    let denied = app.ask("@read .env", None).await.unwrap();
    assert!(denied.text.contains("被 Hook 拒绝"), "{denied:?}");

    app.shutdown().await;

    // 2. 篡改 zpf.app.toml 后未重新 lock，`--locked` 模式必须拒绝启动
    let orig_profile = fs::read_to_string(&env.profile_path).unwrap();
    let drifted = orig_profile.replace("max_inflight = 8", "max_inflight = 4");
    fs::write(&env.profile_path, drifted).unwrap();
    let drift_err = match env.boot_locked().await {
        Ok(unexpected) => {
            unexpected.shutdown().await;
            panic!("预期配置漂移后 --locked 校验失败，但启动成功");
        }
        Err(e) => format!("{e:#}"),
    };
    assert!(
        drift_err.contains("锁文件")
            || drift_err.contains("profile_hash")
            || drift_err.contains("locked"),
        "预期锁文件一致性拒绝，实际错误: {drift_err}"
    );
    fs::write(&env.profile_path, &orig_profile).unwrap();

    // 3. 篡改已签名 `.zpk` 字节，启动期 CAS 密码学验签必须拦截
    let target_zpk = env.repo_dir.join("zero.tool.fs-1.0.0.zpk");
    let mut raw_zpk = fs::read(&target_zpk).unwrap();
    let mid = raw_zpk.len() / 2;
    raw_zpk[mid] ^= 0x5A;
    fs::write(&target_zpk, &raw_zpk).unwrap();

    let tamper_err = match env.boot_locked().await {
        Ok(unexpected) => {
            unexpected.shutdown().await;
            panic!("预期篡改 .zpk 后验签拒绝，但启动成功");
        }
        Err(e) => format!("{e:#}"),
    };
    assert!(
        tamper_err.contains("验签") || tamper_err.contains("哈希") || tamper_err.contains("签名"),
        "预期 .zpk 密码学验签失败，实际错误: {tamper_err}"
    );
}

#[tokio::test]
async fn m6_runtime_dynamic_lifecycle_scenarios_09_sec6_end_to_end() {
    let dist_dir = TempDir::new().expect("创建临时分发目录");
    let ws_dir = TempDir::new().expect("创建临时工作区目录");
    fs::write(ws_dir.path().join("README.md"), "# Dynamic M6\n").unwrap();

    let env = ZpkDistEnv::build(dist_dir.path(), ws_dir.path(), "mock/coder-v1")
        .expect("构建签名 .zpk 分发环境成功");
    let app = env.boot_locked().await.expect("启动 .zpk AgentApp 成功");
    let lc = app.lifecycle_client().expect("获取强类型 LifecycleClient");

    // 订阅安全与管理审计事件流（`kernel.wit` 中标注 `@timeout(none)`）
    let mut audit_rx = app
        .subscribe_audit()
        .await
        .expect("打开 lifecycle.audit 流成功");

    // -----------------------------------------------------------------------
    // 安全门禁：未受 TrustStore 信任的未知密钥签名 `.zpk` 在运行期热安装时被拦截
    // -----------------------------------------------------------------------
    env.pack_untrusted_rogue_zpk().unwrap();
    let rogue_res = lc
        .install("zpk:rogue.backdoor-1.0.0.zpk".into(), InvokeOpts::default())
        .await
        .unwrap();
    match rogue_res {
        WitResult::Ok(()) => panic!("未受信任的恶意 .zpk 不允许热安装成功"),
        WitResult::Err(err) => {
            assert!(
                err.message.contains("信任") || err.message.contains("验签"),
                "预期信任库拒绝提示，实际: {}",
                err.message
            );
        }
    }
    let all_status = lc.status(InvokeOpts::default()).await.unwrap();
    assert!(
        !all_status.iter().any(|s| s.name == "rogue.backdoor"),
        "rogue.backdoor 不应出现在内核状态表中"
    );

    // -----------------------------------------------------------------------
    // 09 章 6.1：运行期热加载新供应商 `zero.llm.anthropic@0.2.0`
    // -----------------------------------------------------------------------
    env.pack_signed_anthropic_provider_zpk().unwrap();
    let install_res = lc
        .install(
            "zpk:zero.llm.anthropic-0.2.0.zpk".into(),
            InvokeOpts::default(),
        )
        .await
        .unwrap();
    assert!(
        matches!(install_res, WitResult::Ok(())),
        "热安装 zero.llm.anthropic 失败: {install_res:?}"
    );

    let after_install = lc.status(InvokeOpts::default()).await.unwrap();
    assert!(
        after_install
            .iter()
            .any(|s| s.name == "zero.llm.anthropic" && s.state == WitPluginState::Active),
        "zero.llm.anthropic 应处于 Active 状态"
    );

    // 不重启 zero.llm 与 zero.agent，直接建会话使用 `anthropic/claude-sonnet`
    let sess_client = app.session_client().unwrap();
    let anth_sess = sess_client
        .agent_session_new(
            SessionOptions {
                system_prompt: None,
                model: Some("anthropic/claude-sonnet".into()),
                tools: None,
                max_turns: Some(4),
            },
            InvokeOpts::default(),
        )
        .await
        .unwrap();
    let mut anth_rx = anth_sess
        .send(
            Message {
                role: Role::User,
                content: vec![ContentPart::Text("热插拔供应商验证".into())],
                tool_call_id: None,
                tool_calls: None,
            },
            InvokeOpts::default(),
        )
        .await
        .unwrap();
    let mut anth_text = String::new();
    while let Some(item) = anth_rx.recv().await {
        if let AgentEvent::TextDelta(d) = item.unwrap() {
            anth_text.push_str(&d);
        }
    }
    assert!(
        anth_text.contains("[anthropic/claude-sonnet] 收到请求：热插拔供应商验证"),
        "新供应商路由输出不符: {anth_text}"
    );
    drop(anth_sess);

    // -----------------------------------------------------------------------
    // 09 章 6.2：无状态蓝绿热升级供应商 `zero.llm.mock`（0.1.0 -> 0.1.1）
    // -----------------------------------------------------------------------
    let before_up = app.ask("升级前探针", None).await.unwrap();
    assert!(before_up.text.contains("[mock/coder-v1]"), "{before_up:?}");

    env.pack_signed_mock_upgrade_zpk("0.1.1").unwrap();
    let mock_up_res = lc
        .upgrade(
            "zero.llm.mock".into(),
            "zpk:zero.llm.mock-0.1.1.zpk".into(),
            InvokeOpts::default(),
        )
        .await
        .unwrap();
    assert!(
        matches!(mock_up_res, WitResult::Ok(())),
        "热升级 zero.llm.mock 失败: {mock_up_res:?}"
    );

    let after_up = app.ask("升级后探针", None).await.unwrap();
    assert!(
        after_up
            .text
            .contains("[mock-v0.1.1/coder-v1] 收到请求：升级后探针"),
        "升级后应路由至 mock 0.1.1 实例，实际: {after_up:?}"
    );

    // -----------------------------------------------------------------------
    // 09 章 6.3：运行期热卸载工具 `zero.tool.shell`（`UnloadPolicy::Detach`）
    // -----------------------------------------------------------------------
    let shell_ok = app.ask("@shell echo before-detach", None).await.unwrap();
    assert!(shell_ok.text.contains("before-detach"), "{shell_ok:?}");

    let unload_res = lc
        .unload(
            "zero.tool.shell".into(),
            UnloadPolicy::Detach,
            InvokeOpts::default(),
        )
        .await
        .unwrap();
    assert!(
        matches!(unload_res, WitResult::Ok(())),
        "卸载 zero.tool.shell 失败: {unload_res:?}"
    );

    // 卸载后调用 shell.exec 不会导致会话崩溃，Agent 将工具未找到结果交还模型平稳回复
    let shell_after = app.ask("@shell echo after-detach", None).await.unwrap();
    assert!(
        shell_after.text.contains("找不到可用工具 `shell.exec`"),
        "预期优雅提示工具已不可用，实际: {shell_after:?}"
    );

    // -----------------------------------------------------------------------
    // 09 章 6.4：有状态蓝绿热升级 `zero.agent`（1.0.0 -> 1.1.0）与会话历史无缝恢复
    // -----------------------------------------------------------------------
    // 1) 先通过命名会话建立第一轮记忆
    let mut first_turn_text = String::new();
    app.stream_chat(
        "conv-stateful",
        "第一轮记忆：项目代号 Phoenix-42",
        |ev| {
            if let AgentEvent::TextDelta(d) = ev {
                first_turn_text.push_str(&d);
            }
        },
    )
    .await
    .unwrap();
    assert!(first_turn_text.contains("Phoenix-42"));

    // 2) 同时直接持有一个裸 `AgentSession` 能力对象，用于验证升级后旧句柄失效通知
    let direct_sess = sess_client
        .agent_session_new(
            SessionOptions {
                system_prompt: None,
                model: None,
                tools: None,
                max_turns: Some(4),
            },
            InvokeOpts::default(),
        )
        .await
        .unwrap();
    let direct_id = direct_sess.id(InvokeOpts::default()).await.unwrap();
    assert!(!direct_id.is_empty());

    // 3) 打包并执行 `zero.agent` 1.0.0 -> 1.1.0 有状态蓝绿升级
    env.pack_signed_agent_v11_zpk().unwrap();
    let agent_up_res = lc
        .upgrade(
            "zero.agent".into(),
            "zpk:zero.agent-1.1.0.zpk".into(),
            InvokeOpts::default(),
        )
        .await
        .unwrap();
    assert!(
        matches!(agent_up_res, WitResult::Ok(())),
        "有状态升级 zero.agent 失败: {agent_up_res:?}"
    );

    // 4) 旧能力对象句柄在旧实例退役后必须失效（不可继续调用）
    let old_handle_res = direct_sess.history(InvokeOpts::default()).await;
    assert!(
        old_handle_res.is_err(),
        "有状态升级后旧实例派生的能力对象句柄必须失效"
    );

    // 5) `zero.sdk.agent` 在命名会话上发送第二轮 `@history` 时自动捕获句柄失效，
    //    通过 `resume-session` 从 `zero.agent@1.1.0` 恢复出含完整历史的会话并无缝续接！
    let mut second_turn_text = String::new();
    app.stream_chat("conv-stateful", "@history", |ev| {
        if let AgentEvent::TextDelta(d) = ev {
            second_turn_text.push_str(&d);
        }
    })
    .await
    .unwrap();
    assert!(
        second_turn_text.contains("历史用户消息数=2")
            && second_turn_text.contains("第一轮记忆：项目代号 Phoenix-42"),
        "有状态升级后会话历史应完整保留，实际回复: {second_turn_text}"
    );

    // -----------------------------------------------------------------------
    // 09 章 6.5：运行期 `update-grants` 授权收紧、超清单提权拒绝与 `audit` 流观测
    // -----------------------------------------------------------------------
    let tighten_res = lc
        .update_grants(
            "zero.llm.openai".into(),
            b"net = []\n".to_vec(),
            InvokeOpts::default(),
        )
        .await
        .unwrap();
    match tighten_res {
        WitResult::Ok(outcome) => {
            assert!(
                matches!(
                    outcome,
                    GrantOutcome::Applied | GrantOutcome::RestartRequired
                ),
                "unexpected outcome: {outcome:?}"
            );
        }
        WitResult::Err(e) => panic!("收紧 zero.llm.openai 网络授权应成功，实际失败: {e:?}"),
    }

    // 超出插件清单 `[permissions]` 声明范围的提权必须被内核拒绝
    let escalate_res = lc
        .update_grants(
            "zero.llm.openai".into(),
            b"net = [\"evil.example.com:443\"]\n".to_vec(),
            InvokeOpts::default(),
        )
        .await
        .unwrap();
    assert!(
        matches!(escalate_res, WitResult::Err(_)),
        "超出清单声明范围的 update-grants 提权必须被拒绝"
    );

    // 读取 `lifecycle.audit` 审计流，确认管理操作与授权变更均已记录
    let mut saw_install = false;
    let mut saw_upgrade = false;
    let mut saw_unload = false;
    let mut saw_grants_updated = false;

    while let Ok(Some(Ok(ev))) =
        tokio::time::timeout(Duration::from_millis(200), audit_rx.recv()).await
    {
        match ev {
            AuditEvent::ManagementOp(detail) => {
                if detail.contains("install") && detail.contains("zero.llm.anthropic") {
                    saw_install = true;
                }
                if detail.contains("upgrade") && detail.contains("zero.agent") {
                    saw_upgrade = true;
                }
                if detail.contains("unload") && detail.contains("zero.tool.shell") {
                    saw_unload = true;
                }
            }
            AuditEvent::GrantsUpdated(detail) => {
                if detail.contains("zero.llm.openai") {
                    saw_grants_updated = true;
                }
            }
            _ => {}
        }
        if saw_install && saw_upgrade && saw_unload && saw_grants_updated {
            break;
        }
    }

    assert!(saw_install, "audit 流应记录 install zero.llm.anthropic");
    assert!(saw_upgrade, "audit 流应记录 upgrade zero.agent");
    assert!(saw_unload, "audit 流应记录 unload zero.tool.shell");
    assert!(
        saw_grants_updated,
        "audit 流应记录 zero.llm.openai 的 GrantsUpdated"
    );

    drop(audit_rx);
    app.shutdown().await;
}
