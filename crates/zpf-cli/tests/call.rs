//! `zpf call` 端到端集成测试：结合 `zpf bindgen --lang ts` + `@zpf/plugin-sdk` 提供者，
//! 验证运行期 WIT 加载、JSON 参数校验、一元调用输出、服务端流与双向流 NDJSON 输出，以及业务流错误退出码。

use std::fs;
use std::io::Write;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

use zpf_bindgen::{generate_for_lang, Lang, Options as BindgenOptions, Side};
use zpf_cli::call::{execute_call, CallArgs};

const PUBLISHER: &str = "ed25519:7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3k";

#[derive(Clone, Default)]
struct BufOut(Arc<Mutex<Vec<u8>>>);

impl Write for BufOut {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().write(buf)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl BufOut {
    fn lines(&self) -> Vec<String> {
        String::from_utf8(self.0.lock().unwrap().clone())
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect()
    }
}

fn setup_demo_app() -> (tempfile::TempDir, PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let contracts_dir = tmp.path().join("contracts");
    fs::create_dir_all(&contracts_dir).unwrap();

    let wit = r#"package demo:calc@1.0.0;

interface api {
  sum-pair: func(a: s64, b: s64) -> s64;
  seq: func(start: s64, count: u32) -> stream<s64>;
  checked-seq: func(count: s32) -> result<stream<s32>, string>;
  running-sum: func(seed: s64, input: stream<s64>) -> stream<s64>;
}
"#;
    let wit_path = contracts_dir.join("calc.wit");
    fs::write(&wit_path, wit).unwrap();

    let ts_bindings = generate_for_lang(
        Lang::Ts,
        &BindgenOptions {
            contract: wit_path,
            package: None,
            side: Side::Server,
        },
    )
    .unwrap();

    let pkg_dir = tmp.path().join("plugins/calc/artifacts");
    fs::create_dir_all(&pkg_dir).unwrap();
    fs::write(pkg_dir.join("bindings.ts"), ts_bindings).unwrap();

    let index_ts = r#"import { definePlugin } from "@zpf/plugin-sdk";
import { implementApi } from "./bindings.ts";

export default definePlugin({
  async init(ctx) {
    await ctx.register(
      implementApi({
        async sumPair(a: bigint, b: bigint): Promise<bigint> {
          return a + b;
        },
        async *seq(start: bigint, count: number) {
          for (let i = 0; i < count; i++) {
            yield start + BigInt(i);
          }
        },
        async checkedSeq(count: number, out) {
          if (count < 0) {
            return { tag: "err" as const, val: "负数被拒绝" };
          }
          for (let i = 0; i < count; i++) {
            await out!.send(i);
          }
          return { tag: "ok" as const, val: undefined };
        },
        async *runningSum(seed: bigint, input: AsyncIterable<bigint>) {
          let acc = seed;
          for await (const item of input) {
            acc += item;
            yield acc;
          }
        },
      }),
    );
  },
});
"#;
    fs::write(pkg_dir.join("index.ts"), index_ts).unwrap();

    fs::write(
        tmp.path().join("plugins/calc/zpf.toml"),
        format!(
            r#"schema = 1

[plugin]
name = "demo.calc"
version = "1.0.0"
publisher = "{PUBLISHER}"

[runtime]
loader = "js"
entry = "artifacts/index.ts"

[[provides]]
interface = "demo.calc/api@1.0.0"
"#
        ),
    )
    .unwrap();

    let app_path = tmp.path().join("zpf.app.toml");
    fs::write(
        &app_path,
        format!(
            r#"schema = 1

[app]
name = "call-e2e"

[publishers]
zero = {{ key = "{PUBLISHER}" }}

[sources]
catalogs = ["dir:./plugins"]

[plugins]
"zpf.loader.js" = {{ version = "^1" }}
"demo.calc" = {{ version = "^1" }}
"#
        ),
    )
    .unwrap();

    (tmp, app_path)
}

async fn run_call(args: CallArgs) -> (u8, Vec<String>, Vec<String>) {
    let out = BufOut::default();
    let err = BufOut::default();
    let code = execute_call(
        &args,
        Arc::new(Mutex::new(out.clone())),
        Arc::new(Mutex::new(err.clone())),
    )
    .await;
    (code, out.lines(), err.lines())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn zpf_call_validates_json_and_executes_unary_and_streams() {
    let (_tmp, app_path) = setup_demo_app();

    // 1. 类型错误在启动内核前即拦截，退出码 2
    let (code_bad, out_bad, err_bad) = run_call(CallArgs {
        app: app_path.clone(),
        contract: None,
        selector: None,
        publisher: None,
        timeout_ms: None,
        input_frames: None,
        interface_req: "demo.calc/api@^1".into(),
        method: "sum-pair".into(),
        args_json: Some(r#"{"a": "not-an-int", "b": 2}"#.into()),
    })
    .await;
    assert_eq!(code_bad, 2);
    assert!(out_bad.is_empty());
    assert!(!err_bad.is_empty(), "{err_bad:?}");

    // 2. 一元调用：sum-pair(19, 23) -> 42
    let (code_u, out_u, err_u) = run_call(CallArgs {
        app: app_path.clone(),
        contract: None,
        selector: None,
        publisher: None,
        timeout_ms: Some(5_000),
        input_frames: None,
        interface_req: "demo.calc/api@^1".into(),
        method: "sum-pair".into(),
        args_json: Some(r#"{"a": 19, "b": 23}"#.into()),
    })
    .await;
    assert_eq!(code_u, 0, "stderr={err_u:?}");
    assert_eq!(out_u, vec!["42"]);

    // 3. 服务端流：seq(10, 3) -> 逐行输出 10, 11, 12
    let (code_s, out_s, err_s) = run_call(CallArgs {
        app: app_path.clone(),
        contract: None,
        selector: None,
        publisher: None,
        timeout_ms: None,
        input_frames: None,
        interface_req: "demo.calc/api@^1".into(),
        method: "seq".into(),
        args_json: Some(r#"{"start": 10, "count": 3}"#.into()),
    })
    .await;
    assert_eq!(code_s, 0, "stderr={err_s:?}");
    assert_eq!(out_s, vec!["10", "11", "12"]);

    // 4. result<stream> 业务错误：checked-seq(-1) -> 退出码 1 且 stderr 含业务错误 JSON
    let (code_rs_err, out_rs_err, err_rs_err) = run_call(CallArgs {
        app: app_path.clone(),
        contract: None,
        selector: None,
        publisher: None,
        timeout_ms: None,
        input_frames: None,
        interface_req: "demo.calc/api@^1".into(),
        method: "checked-seq".into(),
        args_json: Some(r#"{"count": -1}"#.into()),
    })
    .await;
    assert_eq!(code_rs_err, 1);
    assert!(out_rs_err.is_empty());
    assert!(
        err_rs_err.iter().any(|l| l.contains("负数被拒绝")),
        "{err_rs_err:?}"
    );

    // 5. 双向流：running-sum(100, [5, 10, 15]) -> 105, 115, 130
    let (code_dup, out_dup, err_dup) = run_call(CallArgs {
        app: app_path,
        contract: None,
        selector: None,
        publisher: None,
        timeout_ms: None,
        input_frames: Some("[5, 10, 15]".into()),
        interface_req: "demo.calc/api@^1".into(),
        method: "running-sum".into(),
        args_json: Some(r#"{"seed": 100}"#.into()),
    })
    .await;
    assert_eq!(code_dup, 0, "stderr={err_dup:?}");
    assert_eq!(out_dup, vec!["105", "115", "130"]);
}
