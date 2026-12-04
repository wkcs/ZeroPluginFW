//! `zpf-sdk-wasm` + `zpf-bindgen` 真实 `wasm32-wasip2` 组件端到端集成测试。
//!
//! 覆盖：
//! 1. 将依赖 `zpf-sdk = { package = "zpf-sdk-wasm" }` 与 `zpf-bindgen`（`Side::Both`）的 `calc-wasm` 编译为真实 `wasm32-wasip2` 组件；
//! 2. 通过真实 `zpf-kernel` + `zpf-loader-wasm` + `DirContractRegistry`（契约指纹校验）启动；
//! 3. 验证一元调用、`@open` 开放变体未知分支无损透传、Wasm -> Native 出站强类型调用（`relay-double`）、
//!    服务端流（`range-stream`）、`result<stream<T>, E>`（`checked-countdown` 业务错误）、
//!    双向流（`running-sum`）以及资源能力对象 `own`/`borrow`/`$release` 全生命周期。

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, Mutex};

use bytes::Bytes;
use zpf_codec::serde_support::{from_slice, to_vec};
use zpf_codec::{HandleIndex, WitResult};
use zpf_contract_kernel::DirContractRegistry;
use zpf_kernel::boot::Boot;
use zpf_kernel::state::PluginState;
use zpf_sdk::{
    async_trait, static_plugin, Arg, BindMode, Call, Codec, Frame, HostContext, InvokeOpts, Plugin,
    Reply, Result as SdkResult, StaticPlugin,
};

const PUBLISHER: &str = "ed25519:7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3k";

struct PeerNativePlugin;

const PEER_MANIFEST: &str = r#"schema = 1

[plugin]
name = "demo.peer"
version = "1.0.0"
publisher = "ed25519:7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3k"

[runtime]
loader = "native"

[runtime.native.targets]
"placeholder-target" = "placeholder/libdemo_peer"

[contracts]
"demo.calc" = "^1"

[[provides]]
interface = "demo.calc/peer@1.0.0"
"#;

#[async_trait]
impl Plugin for PeerNativePlugin {
    async fn init(ctx: &HostContext) -> SdkResult<Self> {
        let contract_path = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/contracts/calc.wit");
        let parsed = ContractHelper::fingerprint(&contract_path, "demo:calc", "peer");
        ctx.register("demo.calc/peer@1.0.0", &[("zpf.fingerprint", &parsed)])?;
        Ok(Self)
    }

    async fn invoke(&self, call: Call) -> SdkResult<Reply> {
        if call.method == "double-val" {
            let args: BTreeMap<String, i64> = from_slice(&call.payload)
                .map_err(|e| zpf_sdk::Error::invalid_argument(e.to_string()))?;
            let x = *args.get("x").unwrap_or(&0);
            let out = to_vec(&(x * 2)).map_err(|e| zpf_sdk::Error::internal(e.to_string()))?;
            return Ok(Reply::new(out, Codec::Cbor));
        }
        Err(zpf_sdk::Error::invalid_argument("unknown method"))
    }
}

static DRV_CTX: Mutex<Option<HostContext>> = Mutex::new(None);

struct SdkDriverPlugin;

const DRIVER_MANIFEST: &str = r#"schema = 1

[plugin]
name = "demo.driver"
version = "1.0.0"
publisher = "ed25519:7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3kx2ab7q3k"

[runtime]
loader = "native"

[runtime.native.targets]
"placeholder-target" = "placeholder/libdemo_driver"

[contracts]
"demo.calc" = "^1"

[[requires]]
interface = "demo.calc/api@^1"
"#;

#[async_trait]
impl Plugin for SdkDriverPlugin {
    async fn init(ctx: &HostContext) -> SdkResult<Self> {
        *DRV_CTX.lock().unwrap() = Some(ctx.clone());
        Ok(Self)
    }

    async fn invoke(&self, _call: Call) -> SdkResult<Reply> {
        Err(zpf_sdk::Error::invalid_argument("driver does not serve"))
    }
}

struct ContractHelper;

impl ContractHelper {
    fn fingerprint(wit_file: &Path, pkg: &str, iface: &str) -> String {
        let gen = zpf_bindgen::generate(&zpf_bindgen::Options {
            contract: wit_file.to_path_buf(),
            package: Some(pkg.to_string()),
            side: zpf_bindgen::Side::Client,
        })
        .unwrap();
        let marker = format!("pub mod {} {{", iface.replace('-', "_"));
        let sub = gen.split(&marker).nth(1).expect("找到接口模块");
        let fp_line = sub
            .lines()
            .find(|l| l.contains("pub const FINGERPRINT: &str = "))
            .expect("找到 FINGERPRINT 常量");
        fp_line
            .split('"')
            .nth(1)
            .expect("提取指纹字符串")
            .to_string()
    }
}

static PEER_STATIC: StaticPlugin = static_plugin::<PeerNativePlugin>(PEER_MANIFEST);
static DRIVER_STATIC: StaticPlugin = static_plugin::<SdkDriverPlugin>(DRIVER_MANIFEST);

fn build_calc_wasm() -> PathBuf {
    let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
    let fixture_dir = manifest_dir.join("tests/fixtures/calc-wasm");
    let target_dir = manifest_dir
        .parent()
        .and_then(Path::parent)
        .unwrap()
        .join("target/wasm-sdk-test-target");

    let cargo = std::env::var_os("CARGO").unwrap_or_else(|| "cargo".into());
    let output = Command::new(cargo)
        .current_dir(&fixture_dir)
        .env("CARGO_TARGET_DIR", &target_dir)
        .env_remove("RUSTFLAGS")
        .env_remove("CARGO_ENCODED_RUSTFLAGS")
        .args(["build", "--target", "wasm32-wasip2", "--quiet"])
        .output()
        .expect("启动 cargo build --target wasm32-wasip2 失败");
    assert!(
        output.status.success(),
        "编译 calc-wasm 失败：\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    target_dir.join("wasm32-wasip2/debug/calc_wasm.wasm")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wasm_sdk_and_bindgen_end_to_end_across_unary_streams_and_resources() {
    let wasm_file = build_calc_wasm();
    assert!(wasm_file.is_file(), "组件不存在: {}", wasm_file.display());

    let tmp = tempfile::tempdir().unwrap();
    let contracts_dir = tmp.path().join("contracts");
    fs::create_dir_all(&contracts_dir).unwrap();
    fs::copy(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/contracts/calc.wit"),
        contracts_dir.join("calc.wit"),
    )
    .unwrap();

    let plugin_dir = tmp.path().join("plugins/calc/artifacts");
    fs::create_dir_all(&plugin_dir).unwrap();
    fs::copy(&wasm_file, plugin_dir.join("plugin.wasm")).unwrap();
    fs::write(
        tmp.path().join("plugins/calc/zpf.toml"),
        format!(
            r#"schema = 1

[plugin]
name = "demo.calc"
version = "1.0.0"
publisher = "{PUBLISHER}"

[runtime]
loader = "wasm"
entry = "artifacts/plugin.wasm"

[[provides]]
interface = "demo.calc/api@1.0.0"

[[requires]]
interface = "demo.calc/peer@^1"
"#
        ),
    )
    .unwrap();

    let profile_path = tmp.path().join("zpf.app.toml");
    fs::write(
        &profile_path,
        format!(
            r#"schema = 1

[app]
name = "wasm-sdk-e2e"

[publishers]
zero = {{ key = "{PUBLISHER}" }}

[sources]
catalogs = ["dir:./plugins"]

[plugins]
"zpf.loader.wasm" = {{ version = "^1" }}
"demo.peer" = {{ version = "^1" }}
"demo.calc" = {{ version = "^1" }}
"demo.driver" = {{ version = "^1" }}
"#
        ),
    )
    .unwrap();

    let contracts = Arc::new(DirContractRegistry::open(&contracts_dir));
    let kernel = Boot::new()
        .profile(&profile_path)
        .contracts(contracts)
        .static_plugin(&zpf_loader_wasm::PLUGIN)
        .static_plugin(&PEER_STATIC)
        .static_plugin(&DRIVER_STATIC)
        .build()
        .unwrap();

    let _ = kernel.start().await;
    assert_eq!(
        kernel.state("demo.calc"),
        Some(PluginState::Active),
        "statuses = {:?}",
        kernel.status()
    );

    let host = DRV_CTX
        .lock()
        .unwrap()
        .take()
        .expect("driver HostContext 已就绪");
    let api = host
        .lookup_one("demo.calc/api@^1", "", BindMode::Sticky)
        .unwrap();

    // 1. 一元调用：eval Add((19, 23)) -> Add((42, 0))
    let mut add_variant = BTreeMap::new();
    add_variant.insert("add".to_string(), (19_i64, 23_i64));
    let mut eval_args = BTreeMap::new();
    eval_args.insert("expr".to_string(), add_variant);
    let rep = host
        .invoke(
            api,
            "eval",
            Bytes::from(to_vec(&eval_args).unwrap()),
            Codec::Cbor,
            InvokeOpts::default(),
        )
        .await
        .unwrap();
    let eval_out: BTreeMap<String, (i64, i64)> = from_slice(&rep.payload).unwrap();
    assert_eq!(eval_out.get("add"), Some(&(42, 0)));

    // 2. 开放变体未知分支无损透传（ADR-015）：发送 {"pow": [2, 10]}，原样返回
    let mut unknown_variant = BTreeMap::new();
    unknown_variant.insert("pow".to_string(), (2_i64, 10_i64));
    let mut unknown_args = BTreeMap::new();
    unknown_args.insert("expr".to_string(), unknown_variant.clone());
    let rep_unknown = host
        .invoke(
            api,
            "eval",
            Bytes::from(to_vec(&unknown_args).unwrap()),
            Codec::Cbor,
            InvokeOpts::default(),
        )
        .await
        .unwrap();
    assert_eq!(
        rep_unknown.payload.as_ref(),
        to_vec(&unknown_variant).unwrap().as_slice()
    );

    // 3. Wasm -> Native 出站强类型调用：relay-double(21) -> 42
    let mut relay_args = BTreeMap::new();
    relay_args.insert("x".to_string(), 21_i64);
    let rep_relay = host
        .invoke(
            api,
            "relay-double",
            Bytes::from(to_vec(&relay_args).unwrap()),
            Codec::Cbor,
            InvokeOpts::default(),
        )
        .await
        .unwrap();
    let doubled: i64 = from_slice(&rep_relay.payload).unwrap();
    assert_eq!(doubled, 42);

    // 4. 服务端流：range-stream(10, 4) -> 10, 11, 12, 13
    #[derive(serde::Serialize)]
    struct RangeArgs {
        start: i64,
        count: u32,
    }
    let mut st = host
        .open_stream(
            api,
            "range-stream",
            Bytes::from(
                to_vec(&RangeArgs {
                    start: 10,
                    count: 4,
                })
                .unwrap(),
            ),
            Codec::Cbor,
            InvokeOpts::default(),
        )
        .await
        .unwrap();
    drop(st.tx);
    let mut nums = Vec::new();
    while let Some(frame) = st.rx.recv().await {
        match frame {
            Frame::Data(b) => nums.push(from_slice::<i64>(&b).unwrap()),
            Frame::End => break,
            Frame::Error(e) => panic!("流意外报错: {e}"),
        }
    }
    assert_eq!(nums, vec![10, 11, 12, 13]);

    // 5. result<stream<T>, E> 业务错误分支：checked-countdown(-1)
    let mut neg_args = BTreeMap::new();
    neg_args.insert("start-from".to_string(), -1_i64);
    let mut err_st = host
        .open_stream(
            api,
            "checked-countdown",
            Bytes::from(to_vec(&neg_args).unwrap()),
            Codec::Cbor,
            InvokeOpts::default(),
        )
        .await
        .unwrap();
    drop(err_st.tx);
    let Some(Frame::Data(first_err)) = err_st.rx.recv().await else {
        panic!("应收到业务错误首帧");
    };
    let parsed_first: WitResult<(), String> = from_slice(&first_err).unwrap();
    assert_eq!(parsed_first, WitResult::Err("起点不能为负数".to_string()));

    // 6. 双向流：running-sum(100, [5, 15, 20]) -> [105, 120, 140]
    let mut seed_args = BTreeMap::new();
    seed_args.insert("seed".to_string(), 100_i64);
    let mut dup = host
        .open_stream(
            api,
            "running-sum",
            Bytes::from(to_vec(&seed_args).unwrap()),
            Codec::Cbor,
            InvokeOpts::default(),
        )
        .await
        .unwrap();
    for v in [5_i64, 15, 20] {
        dup.tx.send(Bytes::from(to_vec(&v).unwrap())).await.unwrap();
    }
    dup.tx.end().unwrap();
    let mut sums = Vec::new();
    while let Some(frame) = dup.rx.recv().await {
        match frame {
            Frame::Data(b) => sums.push(from_slice::<i64>(&b).unwrap()),
            Frame::End => break,
            Frame::Error(e) => panic!("双向流报错: {e}"),
        }
    }
    assert_eq!(sums, vec![105, 120, 140]);

    // 7. 资源能力对象生命周期：counter.new(10) -> counter.add(5) -> consume-counter(own) -> $release
    let mut ctor_args = BTreeMap::new();
    ctor_args.insert("initial".to_string(), 10_i64);
    let mut ctor_rep = host
        .invoke(
            api,
            "counter.new",
            Bytes::from(to_vec(&ctor_args).unwrap()),
            Codec::Cbor,
            InvokeOpts::default(),
        )
        .await
        .unwrap();
    assert_eq!(ctor_rep.handles.len(), 1);
    let counter_handle = ctor_rep.handles.pop().unwrap();

    let mut add_args = BTreeMap::new();
    add_args.insert("delta".to_string(), 5_i64);
    let add_rep = host
        .invoke(
            counter_handle.service(),
            "counter.add",
            Bytes::from(to_vec(&add_args).unwrap()),
            Codec::Cbor,
            InvokeOpts::default(),
        )
        .await
        .unwrap();
    assert_eq!(from_slice::<i64>(&add_rep.payload).unwrap(), 15);

    let empty_map: BTreeMap<String, ()> = BTreeMap::new();
    let read_rep = host
        .invoke(
            counter_handle.service(),
            "counter.read",
            Bytes::from(to_vec(&empty_map).unwrap()),
            Codec::Cbor,
            InvokeOpts::default(),
        )
        .await
        .unwrap();
    assert_eq!(from_slice::<i64>(&read_rep.payload).unwrap(), 15);

    #[derive(serde::Serialize)]
    struct ConsumeArgs {
        c: HandleIndex,
    }
    let own_arg_payload = to_vec(&ConsumeArgs { c: HandleIndex(0) }).unwrap();
    let consumed_rep = host
        .invoke_with_handles(
            api,
            "consume-counter",
            Bytes::from(own_arg_payload),
            Codec::Cbor,
            InvokeOpts::default(),
            vec![Arg::Own(counter_handle)],
        )
        .await
        .unwrap();
    assert_eq!(from_slice::<i64>(&consumed_rep.payload).unwrap(), 777);

    // 验证 Wasm 实例内 LiveCounter 已随最后一份引用消失收到 $release 并执行 Drop
    let mut released = 0_u32;
    for _ in 0..20 {
        let rel_rep = host
            .invoke(
                api,
                "released-counters",
                Bytes::from(to_vec(&empty_map).unwrap()),
                Codec::Cbor,
                InvokeOpts::default(),
            )
            .await
            .unwrap();
        released = from_slice::<u32>(&rel_rep.payload).unwrap();
        if released == 1 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
    assert_eq!(released, 1);

    let _ = host.release(api);
    drop(host);
    kernel.shutdown().await;
}
