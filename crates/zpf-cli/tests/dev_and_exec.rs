//! `zpf.loader.exec` 通用可执行文件加载器与 `zpf dev` 开发模式自动热重载端到端集成测试。

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::Bytes;
use tokio::sync::{mpsc, oneshot};
use zpf_cli::dev::execute_dev_with;
use zpf_cli::format::Outcome;
use zpf_conformance::DriverFactory;
use zpf_kernel::boot::Boot;
use zpf_kernel::error::ErrorCode;
use zpf_kernel::instance::Codec;
use zpf_kernel::router::{BindMode, InvokeOpts};
use zpf_kernel::state::PluginState;

const PUBLISHER: &str = "ed25519:7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3k";

#[derive(Clone, Default)]
struct MemOut(Arc<Mutex<Vec<u8>>>);

impl Write for MemOut {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .expect("workspace root")
        .to_path_buf()
}

/// 验证通用 `zpf.loader.exec` 能直接启动任意讲 ZPP 协议的可执行程序，强制清理未授权环境变量并拦截伪造 `origin`。
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn exec_loader_runs_standalone_zpp_executable_and_enforces_env_and_origin() {
    use std::os::unix::fs::PermissionsExt;

    std::env::set_var("ZPF_EXEC_TEST_ALLOWED", "visible-val");
    std::env::set_var("ZPF_EXEC_TEST_SECRET", "must-not-leak");

    let tmp = tempfile::tempdir().unwrap();
    let pkg_dir = tmp.path().join("plugins/custom-exec/artifacts");
    fs::create_dir_all(&pkg_dir).unwrap();

    let sdk_index = workspace_root().join("packages/plugin-sdk/src/index.mjs");
    let sdk_url = format!("file://{}", sdk_index.display());

    // 编写一个独立自包含可执行程序（模拟第三方语言编译出的二进制或脚本，直接读写 stdin/stdout ZPP 帧）
    let bin_path = pkg_dir.join("zpp-worker");
    let worker_script = format!(
        r#"#!/usr/bin/env node
import process from "node:process";
import {{ Readable, Writable }} from "node:stream";
import {{ Codec, ZppConnection, ZppMethod, ZpfError }} from {sdk_url:?};

const conn = new ZppConnection(Readable.toWeb(process.stdin), Writable.toWeb(process.stdout), {{
  codec: process.env.ZPF_ZPP_CODEC === "json" ? "json" : "msgpack",
  isChild: true,
}});

const enc = (s) => new TextEncoder().encode(String(s));

conn.requestHandler = async (method, params) => {{
  if (method === ZppMethod.PLUGIN_INIT) {{
    await conn.request(ZppMethod.HOST_REGISTER, {{
      interface: "test.echo/echo@1.0.0",
      attributes: [],
    }});
    return {{}};
  }}
  if (method === ZppMethod.PLUGIN_START || method === ZppMethod.PLUGIN_STOP) {{
    return {{}};
  }}
  if (method === ZppMethod.PLUGIN_INVOKE) {{
    if (params.method === "inspect-env") {{
      const allowed = process.env.ZPF_EXEC_TEST_ALLOWED ?? "";
      const secret = process.env.ZPF_EXEC_TEST_SECRET ?? "STRIPPED";
      const pidEnv = process.env.ZPF_PLUGIN_ID ?? "";
      const argvJoin = process.argv.slice(2).join(" ");
      return {{
        payload: enc(`allowed=${{allowed}};secret=${{secret}};id=${{pidEnv}};argv=${{argvJoin}}`),
        codec: Codec.RAW,
        handles: [],
      }};
    }}
    if (params.method === "forge-origin") {{
      const res = await conn.request(ZppMethod.HOST_LOOKUP_ONE, {{
        interface_req: "test.echo/echo@^1",
        mode: 0,
      }});
      await conn.request(ZppMethod.HOST_INVOKE, {{
        target: BigInt(res.handle),
        call_id: 77n,
        method: "inspect-env",
        payload: new Uint8Array(0),
        codec: Codec.RAW,
        handles: [],
        meta: {{
          caller: "",
          origin: ["evil.plugin", "1.0.0", "{PUBLISHER}"],
          headers: [],
        }},
      }});
      return {{ payload: enc("UNEXPECTED"), codec: Codec.RAW, handles: [] }};
    }}
  }}
  throw ZpfError.invalidArgument("unknown method");
}};

const hello = await conn.request(ZppMethod.ZPP_HELLO, {{
  protocol_version: 1,
  sdk_version: "0.1.0",
  plugin_id: process.env.ZPF_PLUGIN_ID ?? "test.echo",
}});
conn.setNegotiatedParams({{
  codec: hello.codec,
  maxFrameSize: Number(hello.max_frame_size),
  initialCredit: Number(hello.initial_credit),
}});
await conn.closedPromise;
"#
    );
    fs::write(&bin_path, worker_script).unwrap();
    fs::set_permissions(&bin_path, fs::Permissions::from_mode(0o755)).unwrap();

    let manifest = format!(
        r#"schema = 1

[plugin]
name = "test.echo"
version = "1.0.0"
publisher = "{PUBLISHER}"

[runtime]
loader = "exec"
entry = "artifacts/zpp-worker"

[runtime.exec]
args = ["--custom-flag"]

[permissions]
env = ["PATH", "ZPF_EXEC_TEST_ALLOWED"]

[[provides]]
interface = "test.echo/echo@1.0.0"
"#
    );
    fs::write(tmp.path().join("plugins/custom-exec/zpf.toml"), manifest).unwrap();

    let profile_path = tmp.path().join("zpf.app.toml");
    let profile = format!(
        r#"schema = 1

[app]
name = "exec-app"

[publishers]
zero = {{ key = "{PUBLISHER}" }}

[sources]
catalogs = ["dir:./plugins"]

[plugins]
"zpf.loader.exec" = {{ version = "^1" }}
"test.echo" = {{ version = "^1" }}

[grants."test.echo"]
env = ["PATH", "ZPF_EXEC_TEST_ALLOWED"]
"#
    );
    fs::write(&profile_path, profile).unwrap();

    let driver = DriverFactory::new();
    let kernel = Boot::new()
        .profile(&profile_path)
        .static_plugin(&zpf_loader_exec::PLUGIN)
        .into_builder()
        .unwrap()
        .plugin(driver.spec())
        .build()
        .unwrap();
    kernel.start().await.unwrap();
    assert_eq!(kernel.state("test.echo"), Some(PluginState::Active));

    let host = driver.host();
    let svc = host
        .lookup_one("test.echo/echo@^1", None, BindMode::Sticky)
        .unwrap();
    let reply = host
        .invoke(
            svc,
            "inspect-env",
            Bytes::new(),
            Codec::Raw,
            InvokeOpts::default(),
        )
        .await
        .unwrap();
    let text = String::from_utf8(reply.payload.to_vec()).unwrap();
    assert!(text.contains("allowed=visible-val"), "{text}");
    assert!(text.contains("secret=STRIPPED"), "{text}");
    assert!(text.contains("id=test.echo@1.0.0#"), "{text}");
    assert!(text.contains("--custom-flag"), "{text}");

    let err = host
        .invoke(
            svc,
            "forge-origin",
            Bytes::new(),
            Codec::Raw,
            InvokeOpts::default(),
        )
        .await
        .unwrap_err();
    assert_eq!(err.code, ErrorCode::PermissionDenied, "{err}");

    let _ = host.release(svc);
    kernel.shutdown().await;
}

/// 验证 `zpf dev` 监听目录插件产物变更后自动按“停止 -> 卸载 -> 重新装入”热重载生效，且容忍中间短暂语法错误。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn zpf_dev_reloads_automatically_when_plugin_file_changes() {
    let tmp = tempfile::tempdir().unwrap();
    let echo_dir = tmp.path().join("plugins/echo/artifacts");
    fs::create_dir_all(&echo_dir).unwrap();

    let manifest = format!(
        r#"schema = 1

[plugin]
name = "test.echo"
version = "1.0.0"
publisher = "{PUBLISHER}"

[runtime]
loader = "js"
entry = "artifacts/index.mjs"

[[provides]]
interface = "test.echo/echo@1.0.0"
"#
    );
    fs::write(tmp.path().join("plugins/echo/zpf.toml"), manifest).unwrap();

    let make_js = |ver: &str| {
        format!(
            r#"import {{ Codec, definePlugin }} from "@zpf/plugin-sdk";
export default definePlugin({{
  async init(ctx) {{
    await ctx.register("test.echo/echo@1.0.0", {{}});
    return {{
      async invoke() {{
        return {{ payload: new TextEncoder().encode({ver:?}), codec: Codec.RAW }};
      }},
    }};
  }},
}});
"#
        )
    };
    let entry_file = echo_dir.join("index.mjs");
    fs::write(&entry_file, make_js("v1")).unwrap();

    let profile_path = tmp.path().join("zpf.app.toml");
    let valid_profile = format!(
        r#"schema = 1

[app]
name = "dev-reload-test"

[publishers]
zero = {{ key = "{PUBLISHER}" }}

[sources]
catalogs = ["dir:./plugins"]

[plugins]
"zpf.loader.js" = {{ version = "^1" }}
"test.echo" = {{ version = "^1" }}
"#
    );
    fs::write(&profile_path, &valid_profile).unwrap();

    let (gen_tx, mut gen_rx) = mpsc::unbounded_channel::<(usize, Arc<DriverFactory>)>();
    let (stop_tx, stop_rx) = oneshot::channel::<()>();
    let current_driver: Arc<Mutex<Option<Arc<DriverFactory>>>> = Arc::new(Mutex::new(None));
    let current_driver_build = Arc::clone(&current_driver);
    let current_driver_cb = Arc::clone(&current_driver);

    let profile_for_task = profile_path.clone();
    let out = MemOut::default();
    let dev_handle = tokio::spawn(async move {
        execute_dev_with(
            &profile_for_task,
            Duration::from_millis(40),
            move |boot| {
                let drv = DriverFactory::new();
                *current_driver_build.lock().unwrap() = Some(Arc::clone(&drv));
                Ok(boot.into_builder()?.plugin(drv.spec()).build()?)
            },
            move |gen_idx, _kernel| {
                if let Some(drv) = current_driver_cb.lock().unwrap().clone() {
                    let _ = gen_tx.send((gen_idx, drv));
                }
            },
            Arc::new(Mutex::new(out)),
            async move {
                let _ = stop_rx.await;
            },
        )
        .await
    });

    // 1. 第 1 代启动并返回 v1
    let (gen1, drv1) = tokio::time::timeout(Duration::from_secs(10), gen_rx.recv())
        .await
        .expect("等待第 1 代启动超时")
        .unwrap();
    assert_eq!(gen1, 1);
    let svc1 = drv1
        .host()
        .lookup_one("test.echo/echo@^1", None, BindMode::Rebindable)
        .unwrap();
    let rep1 = drv1
        .host()
        .invoke(
            svc1,
            "echo",
            Bytes::new(),
            Codec::Raw,
            InvokeOpts::default(),
        )
        .await
        .unwrap();
    assert_eq!(rep1.payload.as_ref(), b"v1");

    // 2. 修改 JS 插件源码为 v2，断言 zpf dev 自动停止旧内核并重新装入第 2 代
    fs::write(&entry_file, make_js("v2")).unwrap();
    let (gen2, drv2) = tokio::time::timeout(Duration::from_secs(10), gen_rx.recv())
        .await
        .expect("等待文件变更触发第 2 代重载超时")
        .unwrap();
    assert_eq!(gen2, 2);
    let svc2 = drv2
        .host()
        .lookup_one("test.echo/echo@^1", None, BindMode::Rebindable)
        .unwrap();
    let rep2 = drv2
        .host()
        .invoke(
            svc2,
            "echo",
            Bytes::new(),
            Codec::Raw,
            InvokeOpts::default(),
        )
        .await
        .unwrap();
    assert_eq!(rep2.payload.as_ref(), b"v2");

    // 3. 写入暂时损坏的 app.toml，随后修复并更新插件为 v3，断言 zpf dev 不退出并成功恢复
    fs::write(&profile_path, "invalid = [toml").unwrap();
    tokio::time::sleep(Duration::from_millis(120)).await;
    fs::write(&entry_file, make_js("v3")).unwrap();
    fs::write(&profile_path, &valid_profile).unwrap();

    let (gen_recovered, drv3) = tokio::time::timeout(Duration::from_secs(10), gen_rx.recv())
        .await
        .expect("语法错误修复后 zpf dev 应自动恢复重载")
        .unwrap();
    assert!(gen_recovered >= 3);
    let svc3 = drv3
        .host()
        .lookup_one("test.echo/echo@^1", None, BindMode::Rebindable)
        .unwrap();
    let rep3 = drv3
        .host()
        .invoke(
            svc3,
            "echo",
            Bytes::new(),
            Codec::Raw,
            InvokeOpts::default(),
        )
        .await
        .unwrap();
    assert_eq!(rep3.payload.as_ref(), b"v3");

    let _ = stop_tx.send(());
    let outcome = dev_handle.await.unwrap().expect("zpf dev 退出不应报错");
    assert_eq!(outcome, Outcome::Clean);
}
