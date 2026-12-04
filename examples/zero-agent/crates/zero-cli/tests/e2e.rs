//! Zero Agent 示例 E1 端到端集成测试套件。
//!
//! 覆盖验证 09 章与 ADR-015 / ADR-016 / ADR-017 / M3.5 的全部核心能力：
//! 1. 多轮 ReAct 完整文件读写、精确编辑、全文搜索（`fs.read`/`fs.write`/`fs.edit`/`fs.grep`）与流式事件；
//! 2. `zero.exec` 受限能力对象签发与 `$release` 自动回收（ADR-016 第 3 小节）及 `shell.exec` 执行；
//! 3. `zero.hook.audit` 高优先级 Hook 拦截敏感路径（`.env`）、拦截危险命令（`rm`）与虚拟路径改写（`Rewrite`）；
//! 4. 混淆代理防护（09 章第 5 节）：绕过 `zero.agent` 直接调用 `zero.tool.fs` 因 `origin` 不含 `zero.agent` 被拒绝；
//! 5. M3.5 ① Active 期运行期动态注册与注销：`zero.mcp.bridge` 动态挂载新 MCP 工具立即可被 Agent 调用，卸载后立即消失；
//! 6. M3.5 ③ 插件懒激活与路由器自动回退：`zero.llm.openai` 启动时保持在 `Resolved` 状态（零加载开销），
//!    首次请求 `openai/gpt-4.1-mini` 时触发懒激活进入 `Active`，因未配密钥返回 `AuthFailed` 并由 `zero.llm` 无缝回退到 `mock/coder-v1`。

use std::collections::BTreeMap;
use std::time::Duration;

use tempfile::TempDir;
use zero_cli::{write_workspace_profile, AgentApp};
use zero_contracts::{
    zero_agent::types::AgentEvent,
    zero_mcp::bridge::McpToolDef,
    zero_tool::{tool::ToolClient, types::ToolError},
};
use zpf_codec::WitResult;
use zpf_kernel::state::PluginState;
use zpf_sdk::InvokeOpts;

async fn setup_test_app(default_model: &str) -> (TempDir, TempDir, AgentApp) {
    let app_dir = TempDir::new().expect("创建临时 app 目录");
    let ws_dir = TempDir::new().expect("创建临时 workspace 目录");
    std::fs::write(
        ws_dir.path().join("README.md"),
        "# Demo Workspace\nversion = 0.1.0\n",
    )
    .unwrap();

    let profile = write_workspace_profile(app_dir.path(), ws_dir.path(), default_model).unwrap();
    let app = AgentApp::boot(&profile).await.expect("启动 AgentApp 成功");
    (app_dir, ws_dir, app)
}

#[tokio::test]
async fn e2e_fs_write_edit_grep_read_and_streaming_chat() {
    let (_app_dir, ws_dir, app) = setup_test_app("mock/coder-v1").await;

    // 1. 写入新文件
    let w = app
        .ask("@write src/hello.rs fn greet() { println!(\"v1\"); }", None)
        .await
        .unwrap();
    assert!(w.text.contains("已写入"), "{w:?}");
    assert_eq!(w.turns, 2);

    // 2. 编辑替换内容
    let e = app
        .ask("@edit src/hello.rs v1=>v2-plugin", None)
        .await
        .unwrap();
    assert!(e.text.contains("已更新 src/hello.rs"), "{e:?}");

    // 3. grep 搜索刚改好的标记
    let g = app.ask("@grep v2-plugin", None).await.unwrap();
    assert!(g.text.contains("src/hello.rs:1:"), "{g:?}");

    // 4. 流式对话读取确认并检查增量事件
    let mut events = Vec::new();
    app.stream_chat("conv-1", "@read src/hello.rs", |ev| events.push(ev))
        .await
        .unwrap();
    assert!(
        events
            .iter()
            .any(|e| matches!(e, AgentEvent::ToolStarted(tc) if tc.name == "fs.read")),
        "应收到 ToolStarted(fs.read) 事件"
    );
    assert!(
        events.iter().any(|e| matches!(e, AgentEvent::Completed)),
        "应以 Completed 结束"
    );
    let on_disk = std::fs::read_to_string(ws_dir.path().join("src/hello.rs")).unwrap();
    assert!(on_disk.contains("v2-plugin"));

    app.shutdown().await;
}

#[tokio::test]
async fn e2e_adr016_capability_object_exec_and_release_reclamation() {
    let (_app_dir, _ws_dir, app) = setup_test_app("mock/coder-v1").await;
    let exec = app.exec_client().unwrap();
    assert_eq!(exec.stats(InvokeOpts::default()).await.unwrap(), (0, 0));

    let res = app
        .ask("@shell echo hello-capability-sandbox", None)
        .await
        .unwrap();
    assert!(res.text.contains("hello-capability-sandbox"), "{res:?}");

    // 等待异步 $release 送达 zero.exec，验证活跃租约归零、累计释放计数 +1
    for _ in 0..50 {
        let (active, released) = exec.stats(InvokeOpts::default()).await.unwrap();
        if active == 0 && released == 1 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(
        exec.stats(InvokeOpts::default()).await.unwrap(),
        (0, 1),
        "zero.tool.shell 丢弃受限 lease 句柄后必须触发一次 $release 回收"
    );

    app.shutdown().await;
}

#[tokio::test]
async fn e2e_audit_hook_denies_sensitive_targets_and_rewrites_alias_and_checks_origin() {
    let (_app_dir, _ws_dir, app) = setup_test_app("mock/coder-v1").await;

    // 1. Hook 拦截读取 .env，Agent 将拒绝原因交还模型生成汇总，会话不崩溃
    let denied = app.ask("@read .env", None).await.unwrap();
    assert!(
        denied.text.contains("被 Hook 拒绝") && denied.text.contains(".env"),
        "{denied:?}"
    );

    // 2. Hook 拦截危险命令 rm
    let rm_denied = app
        .ask("@shell rm -rf /tmp/nonexistent", None)
        .await
        .unwrap();
    assert!(rm_denied.text.contains("禁止执行高危程序"), "{rm_denied:?}");

    // 3. Hook Rewrite：读取虚拟路径 `@readme` 自动改写为工作区 `README.md`
    let rewritten = app.ask("@read @readme", None).await.unwrap();
    assert!(rewritten.text.contains("Demo Workspace"), "{rewritten:?}");

    // 4. 混淆代理防护：宿主直接绕过 zero.agent 调用 zero.tool.fs，因 origin 链不含 zero.agent 被拒绝！
    let direct_fs = ToolClient::lookup(app.host_context(), Some("name=fs.read")).unwrap();
    let mut headers = BTreeMap::new();
    headers.insert("x-tool-name".to_string(), "fs.read".to_string());
    let direct_res = direct_fs
        .call(
            r#"{"path":"README.md"}"#.to_string(),
            InvokeOpts {
                headers,
                ..InvokeOpts::default()
            },
        )
        .await
        .unwrap();
    assert!(
        matches!(&direct_res, WitResult::Err(ToolError::Denied(msg)) if msg.contains("origin")),
        "绕过 zero.agent 的直接工具调用必须被拒绝: {direct_res:?}"
    );

    app.shutdown().await;
}

#[tokio::test]
async fn e2e_m3_5_runtime_dynamic_mcp_registration_and_lazy_provider_fallback() {
    let (_app_dir, _ws_dir, app) = setup_test_app("mock/coder-v1").await;

    // 1. 验证 M3.5 ③ 懒激活：启动完毕后 zero.llm.openai 仍保持在 Resolved 状态（未装入未初始化！）
    let st_before = app
        .statuses()
        .into_iter()
        .find(|s| s.name == "zero.llm.openai")
        .unwrap();
    assert_eq!(
        st_before.state,
        PluginState::Resolved,
        "配置了 activation = lazy 的 zero.llm.openai 在被调用前应停留在 Resolved"
    );

    // 2. 验证 M3.5 ① Active 期动态注册与注销 MCP 工具
    let mounted = app
        .mount_mcp_tools(
            "github",
            vec![McpToolDef {
                name: "issue_search".into(),
                description: "搜索仓库 Issue".into(),
                canned_response: "找到 Issue #42: 支持插件热升级".into(),
            }],
        )
        .await
        .unwrap();
    assert_eq!(mounted, 1);

    // 挂载后立即可通过 Agent 调用新工具 `mcp.github.issue_search`！
    let mcp_ok = app
        .ask(r#"@mcp mcp.github.issue_search {"q":"hot-reload"}"#, None)
        .await
        .unwrap();
    assert!(mcp_ok.text.contains("Issue #42"), "{mcp_ok:?}");

    // 动态卸载该 MCP 服务后，工具立即从注册表撤回
    let unmounted = app.unmount_mcp_tools("github").await.unwrap();
    assert_eq!(unmounted, 1);
    let mcp_gone = app
        .ask(r#"@mcp mcp.github.issue_search {"q":"hot-reload"}"#, None)
        .await
        .unwrap();
    assert!(
        mcp_gone.text.contains("找不到可用工具"),
        "注销后应立即不可见: {mcp_gone:?}"
    );

    app.shutdown().await;

    // 3. 启动默认路由为 openai/gpt-4.1-mini 的实例：首次调用自动懒激活 zero.llm.openai -> Active，
    //    因未设置 ZERO_DEMO_OPENAI_KEY 返回 AuthFailed，再由 zero.llm 自动 fallback 到 mock/coder-v1 成功回答！
    std::env::remove_var("ZERO_DEMO_OPENAI_KEY");
    let (_app_dir2, _ws_dir2, app2) = setup_test_app("openai/gpt-4.1-mini").await;
    assert_eq!(
        app2.statuses()
            .into_iter()
            .find(|s| s.name == "zero.llm.openai")
            .unwrap()
            .state,
        PluginState::Resolved
    );

    let fallback_ans = app2.ask("测试懒激活与自动回退", None).await.unwrap();
    assert!(
        fallback_ans.text.contains("[mock/coder-v1]"),
        "应自动回退到备用模型并成功返回: {fallback_ans:?}"
    );
    assert_eq!(
        app2.statuses()
            .into_iter()
            .find(|s| s.name == "zero.llm.openai")
            .unwrap()
            .state,
        PluginState::Active,
        "首次调用后 zero.llm.openai 应已完成懒激活进入 Active"
    );

    app2.shutdown().await;
}
