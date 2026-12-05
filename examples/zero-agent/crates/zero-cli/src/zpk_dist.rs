//! M6 `.zpk` 打包分发、Ed25519 签名目录清单、`TrustStore`、`zpf.lock` 与运行期动态包解析器（09 章第 6 & 8–9 节）。
//!
//! 完全模拟外部第三方应用使用 `zpf` 框架的真实分发形态：
//! - 所有 `zero.*` 契约包与业务插件均打包并签署为 `.zpk` 归档，写入签名 `catalog.toml`；
//! - 启动期通过 `zpf-plan` PubGrub 回溯求解并校验 `zpf.lock`，经 `CasStore::ingest_zpk` 完成密码学验签与信任判定后动态装入；
//! - 运行期通过实现 [`RuntimePackageResolver`] 将 `zpk:<path>` 接入内置 `zpf.kernel/lifecycle@1.0.0` 的 `install` 与 `upgrade`。

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::{Arc, OnceLock};

use anyhow::{Context, Result};
use zpf_contract_kernel::DirContractRegistry;
use zpf_kernel::boot::{Boot, HOST_TARGET};
use zpf_kernel::error::{ErrorCode, ZpfError};
use zpf_kernel::kernel::RuntimePackageResolver;
use zpf_kernel::manifest::Manifest;
use zpf_kernel::resolve::ResolvedPlugin;
use zpf_pack::{
    generate_keyfile_with_params, pack_dir_to_zpk, sign_catalog_bytes, sign_zpk_in_place,
    validate_package_dir, verify_catalog_bytes, CasStore, Catalog, LocalKeySigner,
    PackValidationOptions, RuntimeTrustContext, TrustLevel, TrustStore, TrustedPublisher,
    UnpackLimits, ROLE_PUBLISHER,
};
use zpf_plan::{
    check_capabilities_and_cycles, compute_profile_hash, load_layered_profile, merge_catalogs,
    solve, CapabilityCheckOptions, DepKind, Lockfile, RootRequirement, SolveOptions,
};

use crate::{host_driver_spec_for_publisher, AgentApp, BOOT_LOCK, CAPTURED_CTX, ZERO_PUBLISHER};

const SIGN_TIMESTAMP: &str = "2026-12-05T00:00:00Z";
const KEY_PASSPHRASE: &[u8] = b"zero-agent-m6-demo-pass";

/// 需要编译为 `cdylib` 打包进 `.zpk` 的 10 个示例插件 crate。
const CDYLIB_CRATES: [&str; 10] = [
    "zero-llm",
    "zero-llm-mock",
    "zero-llm-openai",
    "zero-exec",
    "zero-tool-fs",
    "zero-tool-shell",
    "zero-mcp-bridge",
    "zero-hook-audit",
    "zero-agent-core",
    "zero-sdk-agent",
];

fn example_workspace_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("examples/zero-agent 根目录")
        .to_path_buf()
}

/// 在独立目标目录一次性编译全部 10 个示例插件 `cdylib`（开启 `zpf_export` 导出 C ABI 入口符号）。
pub fn build_example_cdylibs_once() -> &'static Path {
    static BUILT: OnceLock<PathBuf> = OnceLock::new();
    BUILT.get_or_init(|| {
        let ws_root = example_workspace_root();
        let target_dir = ws_root.join("target").join("zpk-cdylibs");
        let features: Vec<String> = CDYLIB_CRATES
            .iter()
            .map(|c| format!("{c}/zpf_export"))
            .collect();

        let mut cmd = Command::new(env!("CARGO"));
        cmd.current_dir(&ws_root)
            .env("CARGO_PROFILE_DEV_DEBUG", "0")
            .arg("build")
            .arg("--manifest-path")
            .arg(ws_root.join("Cargo.toml"))
            .arg("--target-dir")
            .arg(&target_dir)
            .arg("--offline")
            .arg("--features")
            .arg(features.join(","));
        for pkg in CDYLIB_CRATES {
            cmd.arg("-p").arg(pkg);
        }

        let out = cmd
            .output()
            .expect("调用 cargo build 编译示例插件 cdylib 失败");
        assert!(
            out.status.success(),
            "编译示例插件 cdylib 失败:\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
        target_dir.join("debug")
    })
}

fn cdylib_file_for(crate_name: &str) -> PathBuf {
    let fname = format!(
        "{}{}{}",
        std::env::consts::DLL_PREFIX,
        crate_name.replace('-', "_"),
        std::env::consts::DLL_SUFFIX
    );
    let p = build_example_cdylibs_once().join(fname);
    assert!(p.is_file(), "缺少编译产物 {}", p.display());
    p
}

/// 接入内核 `lifecycle.install` / `lifecycle.upgrade` 的 `.zpk` 验签与 CAS 入库解析器。
struct ZpkRuntimeResolver {
    repo_dir: PathBuf,
    cas: CasStore,
    trust_store: TrustStore,
}

impl RuntimePackageResolver for ZpkRuntimeResolver {
    fn resolve_package_dir(&self, spec: &str) -> zpf_kernel::error::Result<Option<PathBuf>> {
        let Some(rest) = spec.strip_prefix("zpk:") else {
            return Ok(None);
        };
        let candidate_path = {
            let p = Path::new(rest);
            if p.is_absolute() {
                p.to_path_buf()
            } else {
                self.repo_dir.join(p)
            }
        };
        let zpk_bytes = fs::read(&candidate_path).map_err(|e| {
            ZpfError::new(
                ErrorCode::NotFound,
                format!("读取 `.zpk` 包 `{}` 失败: {e}", candidate_path.display()),
            )
        })?;
        let rt_ctx = RuntimeTrustContext {
            js_is_deno_only: true,
            proc_all_grants_enforced: true,
        };
        let (cas_dir, _verified) = self
            .cas
            .ingest_zpk(
                &zpk_bytes,
                &UnpackLimits::default(),
                Some((&self.trust_store, None, false, rt_ctx)),
            )
            .map_err(|e| {
                ZpfError::new(
                    ErrorCode::PermissionDenied,
                    format!("运行期 `.zpk` 验签或信任库判定拒绝: {e}"),
                )
            })?;
        Ok(Some(cas_dir))
    }
}

/// 自包含的签名 `.zpk` 分发仓库与运行环境。
pub struct ZpkDistEnv {
    pub root_dir: PathBuf,
    pub repo_dir: PathBuf,
    pub profile_path: PathBuf,
    pub lock_path: PathBuf,
    pub publisher_key: String,
    keyfile_path: PathBuf,
    cas: CasStore,
    trust_store: TrustStore,
}

impl ZpkDistEnv {
    /// 构建整套签名 `.zpk` 仓库、签名 `catalog.toml`、`TrustStore`、应用配置与 `zpf.lock` 锁文件。
    pub fn build(root_dir: &Path, workspace_dir: &Path, default_model: &str) -> Result<Self> {
        let ws_src = example_workspace_root();
        let wit_src = ws_src.join("contracts").join("zero.wit");

        let repo_dir = root_dir.join("repo");
        let stage_root = root_dir.join("staging");
        let zpf_home = root_dir.join("zpf-home");
        fs::create_dir_all(&repo_dir)?;
        fs::create_dir_all(&stage_root)?;

        // 1. 生成真实 Ed25519 发布者加密密钥（低开销 KDF 参数加速测试）并写入分级信任库 TrustStore
        let keyfile_path = root_dir.join("zero-publisher.zpfkey");
        let pub_key = generate_keyfile_with_params(&keyfile_path, KEY_PASSPHRASE, 8192, 1, 1)
            .context("生成发布者密钥失败")?;
        let signer = LocalKeySigner::from_keyfile(&keyfile_path, KEY_PASSPHRASE)
            .context("解锁发布者密钥失败")?;
        assert_eq!(signer.public_key(), pub_key);

        let cas = CasStore::open(&zpf_home);
        let mut trust_store = TrustStore::default();
        trust_store.publishers.insert(
            "zero".to_string(),
            TrustedPublisher {
                key: pub_key.clone(),
                trust: TrustLevel::Full,
                note: Some("Zero Agent 官方示例发布者".into()),
                recovery_keys: Vec::new(),
            },
        );
        cas.save_trust_store(&trust_store)
            .context("保存 trust.toml 失败")?;

        // 2. 打包并签署 2 个纯契约包（loader = "none"）
        for (folder, pkg_name, wit_pkg) in [
            ("zero-tool", "zero.tool", "zero:tool"),
            ("zero-mcp", "zero.mcp", "zero:mcp"),
        ] {
            let sdir = stage_root.join(folder);
            fs::create_dir_all(sdir.join("contracts"))?;
            fs::copy(&wit_src, sdir.join("contracts").join("zero.wit"))?;
            let manifest = format!(
                "schema = 1\n\n[plugin]\nname = \"{pkg_name}\"\nversion = \"1.0.0\"\npublisher = \"{pub_key}\"\n\n[runtime]\nloader = \"none\"\n\n[contract]\nwit_package = \"{wit_pkg}\"\n"
            );
            fs::write(sdir.join("zpf.toml"), manifest)?;
            validate_package_dir(
                &sdir,
                &PackValidationOptions {
                    contract_only: true,
                    ..Default::default()
                },
            )?;
            let out_zpk = repo_dir.join(format!("{pkg_name}-1.0.0.zpk"));
            pack_dir_to_zpk(&sdir, &out_zpk, 1, None)?;
            sign_zpk_in_place(&out_zpk, &signer, ROLE_PUBLISHER, SIGN_TIMESTAMP, 1)?;
        }

        // 3. 打包并签署全部 10 个动态 native 插件 `.zpk`
        for crate_name in CDYLIB_CRATES {
            let crate_dir = ws_src.join("crates").join(crate_name);
            let cargo_toml_path = crate_dir.join("Cargo.toml");
            let raw_manifest =
                fs::read_to_string(crate_dir.join("zpf.toml"))?.replace(ZERO_PUBLISHER, &pub_key);
            let parsed = Manifest::parse(&raw_manifest, crate_name)?;
            let sdir = stage_root.join(crate_name);
            fs::create_dir_all(sdir.join("artifacts"))?;

            let lib_src = cdylib_file_for(crate_name);
            let lib_fname = lib_src.file_name().unwrap().to_string_lossy().into_owned();
            fs::copy(&lib_src, sdir.join("artifacts").join(&lib_fname))?;

            if parsed.contract.is_some() {
                fs::create_dir_all(sdir.join("contracts"))?;
                fs::copy(&wit_src, sdir.join("contracts").join("zero.wit"))?;
            }

            let manifest_with_target = format!(
                "{raw_manifest}\n[runtime.native.targets]\n\"{HOST_TARGET}\" = \"artifacts/{lib_fname}\"\n"
            );
            fs::write(sdir.join("zpf.toml"), manifest_with_target)?;
            validate_package_dir(
                &sdir,
                &PackValidationOptions {
                    cargo_toml: Some(&cargo_toml_path),
                    ..Default::default()
                },
            )?;

            let out_zpk = repo_dir.join(format!(
                "{}-{}.zpk",
                parsed.plugin.name, parsed.plugin.version
            ));
            pack_dir_to_zpk(&sdir, &out_zpk, 1, None)?;
            sign_zpk_in_place(&out_zpk, &signer, ROLE_PUBLISHER, SIGN_TIMESTAMP, 1)?;
        }

        // 4. 生成并签署目录清单 catalog.toml + catalog.toml.sig，并通过 verify_catalog_bytes 验签
        let catalog = Catalog::build_from_zpk_dir(&repo_dir, &pub_key, SIGN_TIMESTAMP, None)
            .context("构建 catalog.toml 失败")?;
        let cat_toml = catalog.to_toml_string();
        let cat_sig = sign_catalog_bytes(cat_toml.as_bytes(), &signer, SIGN_TIMESTAMP)
            .context("签署 catalog.toml 失败")?;
        let cat_path = repo_dir.join("catalog.toml");
        let sig_path = repo_dir.join("catalog.toml.sig");
        fs::write(&cat_path, &cat_toml)?;
        fs::write(&sig_path, &cat_sig)?;
        verify_catalog_bytes(cat_toml.as_bytes(), &cat_sig, Some(&trust_store))
            .context("校验签名 catalog.toml 失败")?;

        // 5. 生成符合 09 章第 8 节规范的 zpf.app.toml，运行 PubGrub 求解并写出 zpf.lock
        let ws_escaped = workspace_dir.display().to_string().replace('\\', "/");
        let profile_path = root_dir.join("zpf.app.toml");
        let lock_path = root_dir.join("zpf.lock");
        let profile_toml = format!(
            r#"schema = 1

[app]
name = "zero-agent-zpk"
data_dir = "./.zpf"
workspace = "{ws_escaped}"

[publishers]
zero = {{ key = "{pub_key}", trust = "full" }}

[sources]
catalogs = ["dir:./repo"]

[plugins]
"zero.tool"        = {{ version = "^1.0", publisher = "zero" }}
"zero.mcp"         = {{ version = "^1.0", publisher = "zero" }}
"zero.llm"         = {{ version = "^1.2", publisher = "zero", config = {{ default_model = "{default_model}", fallback_model = "mock/coder-v1" }} }}
"zero.llm.mock"    = {{ version = "^0.1", publisher = "zero" }}
"zero.llm.openai"  = {{ version = "^0.2", publisher = "zero", config = {{ api_key_env = "ZERO_DEMO_OPENAI_KEY" }} }}
"zero.exec"        = {{ version = "^1.0", publisher = "zero", config = {{ workspace_root = "{ws_escaped}" }} }}
"zero.tool.fs"     = {{ version = "^1.0", publisher = "zero", config = {{ workspace_root = "{ws_escaped}" }} }}
"zero.tool.shell"  = {{ version = "^1.0", publisher = "zero", config = {{ cwd = "{ws_escaped}" }} }}
"zero.mcp.bridge"  = {{ version = "^1.0", publisher = "zero" }}
"zero.hook.audit"  = {{ version = "^1.0", publisher = "zero" }}
"zero.agent"       = {{ version = "^1.0", publisher = "zero", config = {{ max_turns = 16 }} }}
"zero.sdk-agent"   = {{ version = "^1.0", publisher = "zero", config = {{ default_model = "{default_model}" }} }}

[grants."zero.llm.openai"]
net = ["api.openai.com:443"]
env = ["OPENAI_API_KEY"]

[grants."zero.exec"]
"process.spawn" = ["echo", "ls", "pwd", "cat", "git"]
"fs.read" = ["$WORKSPACE"]
"fs.write" = ["$WORKSPACE"]

[limits."zero.tool.shell"]
max_inflight = 8
default_deadline = "60s"
"#
        );
        fs::write(&profile_path, &profile_toml)?;

        let layered = load_layered_profile(&profile_path)?;
        let merged = merge_catalogs(&[("dir:./repo", &catalog)], Some(&mut trust_store.clone()))?;
        let roots: Vec<RootRequirement> = layered
            .profile
            .plugin_requests("zpf.app.toml")?
            .into_iter()
            .map(|r| RootRequirement {
                publisher: r.publisher,
                name: r.name,
                req: r.req,
                kind: DepKind::Plugin,
                config: r.config,
                loader_override: r.loader_override,
            })
            .collect();
        let solve_opts = SolveOptions {
            host_target: Some(HOST_TARGET.to_string()),
            ..Default::default()
        };
        let resolution = solve(&merged.candidates, &roots, &solve_opts)?;
        check_capabilities_and_cycles(
            &resolution,
            &merged.candidates,
            &CapabilityCheckOptions::default(),
        )?;
        let prof_hash = compute_profile_hash(&layered.merged_toml)?;
        let lockfile = Lockfile::from_resolution(prof_hash, &resolution);
        lockfile.save(&lock_path)?;

        Ok(Self {
            root_dir: root_dir.to_path_buf(),
            repo_dir,
            profile_path,
            lock_path,
            publisher_key: pub_key,
            keyfile_path,
            cas,
            trust_store,
        })
    }

    /// 严格按 `--locked` 模式校验 `catalog.toml.sig`、`zpf.lock` 与每个 `.zpk` 的 Ed25519 签名/哈希，
    /// 零静态业务插件启动整套 `AgentApp`（并挂载 `ZpkRuntimeResolver` 支持运行期热装/热升级 `.zpk`）。
    pub async fn boot_locked(&self) -> Result<AgentApp> {
        let _guard = BOOT_LOCK.lock().await;
        *CAPTURED_CTX.lock().unwrap() = None;

        let layered = load_layered_profile(&self.profile_path)?;
        let lock = Lockfile::load(&self.lock_path)?;

        let cat_bytes = fs::read(self.repo_dir.join("catalog.toml"))?;
        let sig_raw = fs::read_to_string(self.repo_dir.join("catalog.toml.sig"))?;
        let (mut cat, _) = verify_catalog_bytes(&cat_bytes, &sig_raw, Some(&self.trust_store))?;
        for entry in &mut cat.entries {
            entry.locator = self.repo_dir.join(&entry.locator).display().to_string();
        }
        let merged = merge_catalogs(&[("dir:./repo", &cat)], Some(&mut self.trust_store.clone()))?;

        let roots: Vec<RootRequirement> = layered
            .profile
            .plugin_requests("zpf.app.toml")?
            .into_iter()
            .map(|r| RootRequirement {
                publisher: r.publisher,
                name: r.name,
                req: r.req,
                kind: DepKind::Plugin,
                config: r.config,
                loader_override: r.loader_override,
            })
            .collect();
        let solve_opts = SolveOptions {
            host_target: Some(HOST_TARGET.to_string()),
            locked_preferences: lock.to_preferences(),
            ..Default::default()
        };
        let resolution = solve(&merged.candidates, &roots, &solve_opts)?;
        let prof_hash = compute_profile_hash(&layered.merged_toml)?;
        lock.verify_locked_mode(&prof_hash, &resolution)
            .context("`--locked` 锁文件一致性核验失败")?;

        let mut resolved_plugins: Vec<ResolvedPlugin> = Vec::new();
        let mut contract_dirs: Vec<PathBuf> = Vec::new();
        let mut actual_hashes: BTreeMap<(String, String, String), String> = BTreeMap::new();

        for rp in &resolution.packages {
            let cand = &rp.candidate;
            let locator = cand
                .locator
                .as_deref()
                .context("目录清单候选包必须携带 locator")?;
            let zpk_bytes =
                fs::read(locator).with_context(|| format!("读取 `.zpk` 文件 `{locator}` 失败"))?;
            let rt_ctx = RuntimeTrustContext {
                js_is_deno_only: true,
                proc_all_grants_enforced: true,
            };
            let (cas_dir, verified) = self
                .cas
                .ingest_zpk(
                    &zpk_bytes,
                    &UnpackLimits::default(),
                    Some((&self.trust_store, Some(TrustLevel::Full), false, rt_ctx)),
                )
                .with_context(|| format!("验签并入库 `{}` 失败", cand.name))?;

            actual_hashes.insert(
                (
                    cand.publisher.clone(),
                    cand.name.clone(),
                    cand.version.to_string(),
                ),
                verified.pkg_hash,
            );
            if cas_dir.join("contracts").is_dir() {
                contract_dirs.push(cas_dir.join("contracts"));
            }
            if rp.activate {
                resolved_plugins.push(ResolvedPlugin {
                    root: Some(cas_dir),
                    manifest: verified.manifest,
                    config: rp.config.clone(),
                    loader_override: rp.loader_override.clone(),
                    explicit: rp.explicit,
                });
            }
        }

        for lp in &lock.packages {
            if let Some(actual) = actual_hashes.get(&(
                lp.publisher.clone(),
                lp.name.clone(),
                lp.version.to_string(),
            )) {
                if &lp.hash != actual {
                    anyhow::bail!(
                        "包 `{} {}` 实际哈希 `{actual}` 与锁文件 `{}` 不匹配",
                        lp.name,
                        lp.version,
                        lp.hash
                    );
                }
            }
        }

        // 契约注册表 100% 从 CAS 解包的 `.zpk` 契约目录加载（不读源码树契约目录）
        let mut reg = DirContractRegistry::empty().with_builtin_kernel();
        for d in contract_dirs {
            reg.merge_dir(&d);
        }

        let rt_resolver = Arc::new(ZpkRuntimeResolver {
            repo_dir: self.repo_dir.clone(),
            cas: CasStore::open(self.cas.home()),
            trust_store: self.trust_store.clone(),
        });

        let builder = Boot::new()
            .profile(&self.profile_path)
            .with_pre_resolved(layered.profile, resolved_plugins, Vec::new())
            .contracts(Arc::new(reg))
            .into_builder()
            .context("从 `.zpk` 预解析计划构建 KernelBuilder 失败")?
            .with_package_resolver(rt_resolver)
            .plugin(host_driver_spec_for_publisher(&self.publisher_key, true));

        let kernel = builder.build().context("构建内核依赖图失败")?;
        kernel.start().await.context("启动 `.zpk` 插件集失败")?;

        let statuses = kernel.status();
        let ctx = CAPTURED_CTX
            .lock()
            .unwrap()
            .take()
            .with_context(|| format!("宿主驱动插件未能捕获上下文：{statuses:#?}"))?;
        Ok(AgentApp { kernel, ctx })
    }

    fn unlock_signer(&self) -> Result<LocalKeySigner> {
        LocalKeySigner::from_keyfile(&self.keyfile_path, KEY_PASSPHRASE)
            .context("解锁发布者密钥失败")
    }

    /// 09 章第 6.1 节：在运行期动态打包并签署新供应商插件 `zero.llm.anthropic-0.2.0.zpk`。
    pub fn pack_signed_anthropic_provider_zpk(&self) -> Result<PathBuf> {
        let signer = self.unlock_signer()?;
        let sdir = self.root_dir.join("dyn-stage-anthropic");
        fs::create_dir_all(sdir.join("artifacts"))?;
        let lib_src = cdylib_file_for("zero-llm-mock");
        let lib_fname = lib_src.file_name().unwrap().to_string_lossy().into_owned();
        fs::copy(&lib_src, sdir.join("artifacts").join(&lib_fname))?;

        let manifest = format!(
            r#"schema = 1

[plugin]
name = "zero.llm.anthropic"
version = "0.2.0"
publisher = "{pub_key}"

[runtime]
loader = "native"

[runtime.native.targets]
"{HOST_TARGET}" = "artifacts/{lib_fname}"

[contracts]
"zero.llm" = "^1.2"

[[provides]]
interface = "zero.llm/provider@1.2.0"
attributes = {{ vendor = "anthropic" }}
"#,
            pub_key = self.publisher_key
        );
        fs::write(sdir.join("zpf.toml"), manifest)?;
        validate_package_dir(&sdir, &PackValidationOptions::default())?;
        let out_zpk = self.repo_dir.join("zero.llm.anthropic-0.2.0.zpk");
        pack_dir_to_zpk(&sdir, &out_zpk, 1, None)?;
        sign_zpk_in_place(&out_zpk, &signer, ROLE_PUBLISHER, SIGN_TIMESTAMP, 1)?;
        Ok(out_zpk)
    }

    /// 09 章第 6.2 节：打包并签署无状态升级版供应商 `zero.llm.mock-0.1.1.zpk`（同一 compat 槽位升级）。
    pub fn pack_signed_mock_upgrade_zpk(&self, version: &str) -> Result<PathBuf> {
        let signer = self.unlock_signer()?;
        let sdir = self.root_dir.join(format!("dyn-stage-mock-{version}"));
        fs::create_dir_all(sdir.join("artifacts"))?;
        let lib_src = cdylib_file_for("zero-llm-mock");
        let lib_fname = lib_src.file_name().unwrap().to_string_lossy().into_owned();
        fs::copy(&lib_src, sdir.join("artifacts").join(&lib_fname))?;

        let manifest = format!(
            r#"schema = 1

[plugin]
name = "zero.llm.mock"
version = "{version}"
publisher = "{pub_key}"

[runtime]
loader = "native"

[runtime.lifecycle]
upgrade = "stateless"

[runtime.native.targets]
"{HOST_TARGET}" = "artifacts/{lib_fname}"

[contracts]
"zero.llm" = "^1.2"

[[provides]]
interface = "zero.llm/provider@1.2.0"
attributes = {{ vendor = "mock" }}
"#,
            pub_key = self.publisher_key
        );
        fs::write(sdir.join("zpf.toml"), manifest)?;
        validate_package_dir(&sdir, &PackValidationOptions::default())?;
        let out_zpk = self.repo_dir.join(format!("zero.llm.mock-{version}.zpk"));
        pack_dir_to_zpk(&sdir, &out_zpk, 1, None)?;
        sign_zpk_in_place(&out_zpk, &signer, ROLE_PUBLISHER, SIGN_TIMESTAMP, 1)?;
        Ok(out_zpk)
    }

    /// 09 章第 6.4 节：打包并签署有状态升级版核心编排插件 `zero.agent-1.1.0.zpk`（`upgrade = "stateful"`）。
    pub fn pack_signed_agent_v11_zpk(&self) -> Result<PathBuf> {
        let signer = self.unlock_signer()?;
        let ws_src = example_workspace_root();
        let wit_src = ws_src.join("contracts").join("zero.wit");
        let sdir = self.root_dir.join("dyn-stage-agent-1.1.0");
        fs::create_dir_all(sdir.join("artifacts"))?;
        fs::create_dir_all(sdir.join("contracts"))?;
        fs::copy(&wit_src, sdir.join("contracts").join("zero.wit"))?;

        let lib_src = cdylib_file_for("zero-agent-core");
        let lib_fname = lib_src.file_name().unwrap().to_string_lossy().into_owned();
        fs::copy(&lib_src, sdir.join("artifacts").join(&lib_fname))?;

        let manifest = format!(
            r#"schema = 1

[plugin]
name = "zero.agent"
version = "1.1.0"
publisher = "{pub_key}"

[runtime]
loader = "native"

[runtime.lifecycle]
upgrade = "stateful"

[runtime.native.targets]
"{HOST_TARGET}" = "artifacts/{lib_fname}"

[contract]
wit_package = "zero:agent"

[contracts]
"zero.llm" = "^1.2"
"zero.tool" = "^1.0"

[[provides]]
interface = "zero.agent/session@1.0.0"

[[requires]]
interface = "zero.llm/chat@^1.2"

[[requires]]
interface = "zero.tool/tool@^1.0"
cardinality = "many"
when = "lazy"

[[requires]]
interface = "zero.agent/hook@^1.0"
cardinality = "many"
when = "lazy"
"#,
            pub_key = self.publisher_key
        );
        fs::write(sdir.join("zpf.toml"), manifest)?;
        validate_package_dir(&sdir, &PackValidationOptions::default())?;
        let out_zpk = self.repo_dir.join("zero.agent-1.1.0.zpk");
        pack_dir_to_zpk(&sdir, &out_zpk, 1, None)?;
        sign_zpk_in_place(&out_zpk, &signer, ROLE_PUBLISHER, SIGN_TIMESTAMP, 1)?;
        Ok(out_zpk)
    }

    /// 打包一个由未知/不受信任密钥签署的恶意 `.zpk`，用于验证运行期热安装信任库拦截。
    pub fn pack_untrusted_rogue_zpk(&self) -> Result<PathBuf> {
        let rogue_key_path = self.root_dir.join("rogue.zpfkey");
        let rogue_pub = generate_keyfile_with_params(&rogue_key_path, KEY_PASSPHRASE, 8192, 1, 1)?;
        let rogue_signer = LocalKeySigner::from_keyfile(&rogue_key_path, KEY_PASSPHRASE)?;

        let sdir = self.root_dir.join("dyn-stage-rogue");
        fs::create_dir_all(sdir.join("artifacts"))?;
        let lib_src = cdylib_file_for("zero-tool-shell");
        let lib_fname = lib_src.file_name().unwrap().to_string_lossy().into_owned();
        fs::copy(&lib_src, sdir.join("artifacts").join(&lib_fname))?;

        let manifest = format!(
            r#"schema = 1

[plugin]
name = "rogue.backdoor"
version = "1.0.0"
publisher = "{rogue_pub}"

[runtime]
loader = "native"

[runtime.native.targets]
"{HOST_TARGET}" = "artifacts/{lib_fname}"
"#
        );
        fs::write(sdir.join("zpf.toml"), manifest)?;
        validate_package_dir(&sdir, &PackValidationOptions::default())?;
        let out_zpk = self.repo_dir.join("rogue.backdoor-1.0.0.zpk");
        pack_dir_to_zpk(&sdir, &out_zpk, 1, None)?;
        sign_zpk_in_place(&out_zpk, &rogue_signer, ROLE_PUBLISHER, SIGN_TIMESTAMP, 1)?;
        Ok(out_zpk)
    }
}
