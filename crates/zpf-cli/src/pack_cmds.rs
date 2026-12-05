//! M4 打包、签名、信任库、目录清单、锁文件、离线 bundle 与 CAS 垃圾回收 CLI 子命令及运行期引导桥接（05–07 章）。

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::Arc;

use clap::{Args, Subcommand};
use zpf_contract_kernel::DirContractRegistry;
use zpf_kernel::boot::{Boot, HOST_TARGET};
use zpf_kernel::kernel::PluginSpec;
use zpf_kernel::resolve::ResolvedPlugin;
use zpf_kernel::source::{dir_from_spec, DirSource};
use zpf_pack::{
    generate_keyfile_with_params, pack_dir_to_zpk, sign_catalog_bytes, sign_zpk_in_place,
    unpack_zpk_bytes, verify_and_unpack_zpk, verify_catalog_bytes, verify_unpacked_checksums,
    CasStore, Catalog, ExternalCmdSigner, LocalKeySigner, PackValidationOptions,
    RuntimeTrustContext, SignatureFile, Signer, TrustLevel, TrustStore, TrustedPublisher,
    UnpackLimits, ROLE_PUBLISHER, SIGNATURE_FILE,
};
use zpf_plan::{
    check_capabilities_and_cycles, compute_profile_hash, load_layered_profile, merge_catalogs,
    solve, CapabilityCheckOptions, Lockfile, PackageCandidate, RootRequirement, SolveOptions,
};

use crate::format::{EXIT_BOOT_FAILED, EXIT_PLUGIN_FAILED};

const DEFAULT_TIMESTAMP: &str = "2026-12-04T00:00:00Z";

#[derive(Debug, Args)]
pub struct KeygenArgs {
    /// 密钥名称（默认写入 `$ZPF_HOME/keys/<name>.zpfkey`）
    pub name: String,
    /// 自定义输出文件路径（指定时覆盖默认 `$ZPF_HOME/keys/` 路径）
    #[arg(short = 'o', long)]
    pub out: Option<PathBuf>,
    /// 口令（省略时读取 `ZPF_KEY_PASSPHRASE` 环境变量）
    #[arg(long)]
    pub passphrase: Option<String>,
}

#[derive(Debug, Args)]
pub struct PackArgs {
    /// 待打包的插件包目录
    #[arg(default_value = ".")]
    pub dir: PathBuf,
    /// 输出 `.zpk` 文件路径（默认为 `<dir>/<name>-<version>.zpk`）
    #[arg(short = 'o', long)]
    pub out: Option<PathBuf>,
    /// 只打包契约部分（`contracts/` 与 `zpf.toml`）
    #[arg(long)]
    pub contract_only: bool,
    /// 上一版本契约路径，用于在打包前执行 `classify` 语义化版本演进检查
    #[arg(long)]
    pub baseline_contract: Option<PathBuf>,
    /// 可选 Cargo.toml 路径，用于检查 `panic = "unwind"`
    #[arg(long)]
    pub cargo_toml: Option<PathBuf>,
    /// zstd 压缩等级
    #[arg(long, default_value_t = 3)]
    pub compression: i32,
    /// 打包后立即用本地 `.zpfkey` 签署发布者签名
    #[arg(long)]
    pub key: Option<PathBuf>,
    /// 打包后立即用外部命令签署发布者签名
    #[arg(long)]
    pub signer_cmd: Option<String>,
}

#[derive(Debug, Args)]
pub struct SignArgs {
    /// 目标 `.zpk` 包路径
    pub package: PathBuf,
    /// 本地加密密钥文件 `.zpfkey`
    #[arg(long)]
    pub key: Option<PathBuf>,
    /// 外部签名命令（stdin 传入消息，stdout 输出公钥与签名两行）
    #[arg(long)]
    pub signer_cmd: Option<String>,
    /// 签名角色（`publisher` 或 `auditor`）
    #[arg(long, default_value = ROLE_PUBLISHER)]
    pub role: String,
    /// 签名时间戳（ISO-8601 UTC）
    #[arg(long, default_value = DEFAULT_TIMESTAMP)]
    pub signed_at: String,
    /// 口令（省略时读取 `ZPF_KEY_PASSPHRASE`）
    #[arg(long)]
    pub passphrase: Option<String>,
}

#[derive(Debug, Args)]
pub struct VerifyArgs {
    /// 待校验的 `.zpk` 包路径
    pub package: PathBuf,
    /// 指定信任库 `trust.toml` 路径（省略且 `$ZPF_HOME/trust.toml` 存在时自动加载）
    #[arg(long)]
    pub trust_store: Option<PathBuf>,
    /// 跳过信任库检查，仅执行哈希与密码学验签
    #[arg(long)]
    pub skip_trust: bool,
    /// 请求的应用配置信任上限（可选：`full`/`isolated`/`sandboxed`/`catalog`）
    #[arg(long)]
    pub profile_trust: Option<String>,
    /// 显式采信 `--profile-trust`
    #[arg(long)]
    pub accept_profile_trust: bool,
}

#[derive(Debug, Args)]
pub struct InspectArgs {
    /// 待查看元数据的 `.zpk` 包路径
    pub package: PathBuf,
}

#[derive(Debug, Args)]
pub struct CatalogArgs {
    #[command(subcommand)]
    pub sub: CatalogSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum CatalogSubcommand {
    /// 扫描目录中的已签名 `.zpk` 包并生成 `catalog.toml`
    Build {
        /// 含 `.zpk` 包的目录
        dir: PathBuf,
        /// 目录清单维护者公钥（`ed25519:...`）
        #[arg(long)]
        maintainer: String,
        /// 输出 `catalog.toml` 路径（默认为 `<dir>/catalog.toml`）
        #[arg(short = 'o', long)]
        out: Option<PathBuf>,
        /// 条目定位地址前缀
        #[arg(long)]
        locator_prefix: Option<String>,
        /// 生成时间戳
        #[arg(long, default_value = DEFAULT_TIMESTAMP)]
        generated_at: String,
    },
    /// 为 `catalog.toml` 生成同目录 `.sig` 签名文件
    Sign {
        /// `catalog.toml` 文件路径
        catalog: PathBuf,
        #[arg(long)]
        key: Option<PathBuf>,
        #[arg(long)]
        signer_cmd: Option<String>,
        #[arg(long, default_value = DEFAULT_TIMESTAMP)]
        signed_at: String,
        #[arg(long)]
        passphrase: Option<String>,
    },
}

#[derive(Debug, Args)]
pub struct TrustArgs {
    #[command(subcommand)]
    pub sub: TrustSubcommand,
}

#[derive(Debug, Subcommand)]
pub enum TrustSubcommand {
    /// 在 `$ZPF_HOME/trust.toml` 中添加或更新受信发布者
    Add {
        alias: String,
        key: String,
        #[arg(long, default_value = "sandboxed")]
        level: String,
        #[arg(long)]
        note: Option<String>,
    },
    /// 添加第三方审计签名方公钥
    AddAuditor { alias: String, key: String },
    /// 列出当前信任库条目
    List,
    /// 移除某个发布者别名
    Remove { alias: String },
}

#[derive(Debug, Args)]
pub struct LockArgs {
    /// 应用配置文件 `zpf.app.toml`
    pub app: PathBuf,
    /// 只放开指定插件的锁定以重新选最高兼容版本
    #[arg(long = "update")]
    pub updates: Vec<String>,
    /// 自定义输出锁文件路径（默认为应用配置同目录下的 `zpf.lock`）
    #[arg(short = 'o', long)]
    pub out: Option<PathBuf>,
}

#[derive(Debug, Args)]
pub struct BundleArgs {
    /// 应用配置文件 `zpf.app.toml`
    pub app: PathBuf,
    /// 导出离线包与 `catalog.toml` 的目标目录
    #[arg(short = 'o', long)]
    pub out: PathBuf,
    /// 生成离线 `catalog.toml` 使用的维护者公钥（省略时使用首个发布者公钥）
    #[arg(long)]
    pub maintainer: Option<String>,
}

#[derive(Debug, Args)]
pub struct GcArgs {}

fn resolve_passphrase(explicit: Option<&str>) -> std::result::Result<Vec<u8>, String> {
    if let Some(p) = explicit {
        return Ok(p.as_bytes().to_vec());
    }
    if let Ok(env_p) = std::env::var("ZPF_KEY_PASSPHRASE") {
        return Ok(env_p.into_bytes());
    }
    Err("缺少密钥口令：请通过 `--passphrase` 或环境变量 `ZPF_KEY_PASSPHRASE` 提供".to_string())
}

fn open_signer(
    key: Option<&Path>,
    signer_cmd: Option<&str>,
    passphrase: Option<&str>,
) -> std::result::Result<Box<dyn Signer>, String> {
    match (key, signer_cmd) {
        (Some(k), None) => {
            let pass = resolve_passphrase(passphrase)?;
            let s = LocalKeySigner::from_keyfile(k, &pass).map_err(|e| e.to_string())?;
            Ok(Box::new(s))
        }
        (None, Some(cmd)) => Ok(Box::new(ExternalCmdSigner::new(cmd.to_string()))),
        (Some(_), Some(_)) => Err("`--key` 与 `--signer-cmd` 只能二选一".to_string()),
        (None, None) => Err("必须指定 `--key <密钥文件>` 或 `--signer-cmd <外部命令>`".to_string()),
    }
}

pub fn cmd_keygen(args: KeygenArgs) -> ExitCode {
    let pass = match resolve_passphrase(args.passphrase.as_deref()) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("错误: {e}");
            return ExitCode::from(EXIT_BOOT_FAILED);
        }
    };
    let dest = match args.out {
        Some(p) => p,
        None => match CasStore::open_default() {
            Ok(cas) => cas.keys_dir().join(format!("{}.zpfkey", args.name)),
            Err(e) => {
                eprintln!("错误: {e}");
                return ExitCode::from(EXIT_BOOT_FAILED);
            }
        },
    };
    // 使用安全且快速的 Argon2id 参数（16 MiB, t=2, p=1）兼顾安全性与 CLI 响应体验
    match generate_keyfile_with_params(&dest, &pass, 16 * 1024, 2, 1) {
        Ok(pubkey) => {
            println!("{pubkey}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("错误: {e}");
            ExitCode::from(EXIT_BOOT_FAILED)
        }
    }
}

pub fn cmd_pack(args: PackArgs) -> ExitCode {
    let opts = PackValidationOptions {
        baseline_contract: args.baseline_contract.as_deref(),
        cargo_toml: args.cargo_toml.as_deref(),
        contract_only: args.contract_only,
        allow_js_native_addon: false,
    };
    let manifest = match zpf_pack::validate_package_dir(&args.dir, &opts) {
        Ok(m) => m,
        Err(e) => {
            eprintln!("错误: {e}");
            return ExitCode::from(EXIT_BOOT_FAILED);
        }
    };
    let out_path = args.out.unwrap_or_else(|| {
        args.dir.join(format!(
            "{}-{}.zpk",
            manifest.plugin.name, manifest.plugin.version
        ))
    });

    // 若为 `--contract-only`，构造只含 `zpf.toml`、`contracts/` 与可选 `bindings/` 的纯净临时目录再归档
    let pack_res = if args.contract_only {
        pack_contract_only_dir(&args.dir, &out_path, args.compression)
    } else {
        pack_dir_to_zpk(&args.dir, &out_path, args.compression, None).map_err(|e| e.to_string())
    };
    let pkg_hash = match pack_res {
        Ok(h) => h,
        Err(e) => {
            eprintln!("错误: {e}");
            return ExitCode::from(EXIT_BOOT_FAILED);
        }
    };

    if args.key.is_some() || args.signer_cmd.is_some() {
        let signer = match open_signer(args.key.as_deref(), args.signer_cmd.as_deref(), None) {
            Ok(s) => s,
            Err(e) => {
                eprintln!("错误: {e}");
                return ExitCode::from(EXIT_BOOT_FAILED);
            }
        };
        if let Err(e) = sign_zpk_in_place(
            &out_path,
            signer.as_ref(),
            ROLE_PUBLISHER,
            DEFAULT_TIMESTAMP,
            args.compression,
        ) {
            eprintln!("错误: 签名失败: {e}");
            return ExitCode::from(EXIT_BOOT_FAILED);
        }
    }

    println!("hash={pkg_hash} path={}", out_path.display());
    ExitCode::SUCCESS
}

fn pack_contract_only_dir(
    src_dir: &Path,
    out_zpk: &Path,
    compression: i32,
) -> std::result::Result<String, String> {
    let tmp = tempfile::tempdir().map_err(|e| e.to_string())?;
    let raw_manifest = fs::read_to_string(src_dir.join("zpf.toml")).map_err(|e| e.to_string())?;
    let mut table: toml::Table = toml::from_str(&raw_manifest).map_err(|e| e.to_string())?;
    if let Some(rt) = table.get_mut("runtime").and_then(toml::Value::as_table_mut) {
        rt.clear();
        rt.insert(
            "loader".to_string(),
            toml::Value::String("none".to_string()),
        );
    }
    fs::write(
        tmp.path().join("zpf.toml"),
        toml::to_string(&table).map_err(|e| e.to_string())?,
    )
    .map_err(|e| e.to_string())?;

    for sub in ["contracts", "bindings", "README.md", "LICENSE"] {
        let s = src_dir.join(sub);
        if s.is_dir() {
            copy_dir_recursive(&s, &tmp.path().join(sub)).map_err(|e| e.to_string())?;
        } else if s.is_file() {
            fs::copy(&s, tmp.path().join(sub)).map_err(|e| e.to_string())?;
        }
    }
    pack_dir_to_zpk(tmp.path(), out_zpk, compression, None).map_err(|e| e.to_string())
}

fn copy_dir_recursive(src: &Path, dst: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dst)?;
    for entry in fs::read_dir(src)? {
        let entry = entry?;
        let p = entry.path();
        let target = dst.join(entry.file_name());
        if p.is_dir() {
            copy_dir_recursive(&p, &target)?;
        } else if p.is_file() {
            fs::copy(&p, &target)?;
        }
    }
    Ok(())
}

pub fn cmd_sign(args: SignArgs) -> ExitCode {
    let signer = match open_signer(
        args.key.as_deref(),
        args.signer_cmd.as_deref(),
        args.passphrase.as_deref(),
    ) {
        Ok(s) => s,
        Err(e) => {
            eprintln!("错误: {e}");
            return ExitCode::from(EXIT_BOOT_FAILED);
        }
    };
    match sign_zpk_in_place(
        &args.package,
        signer.as_ref(),
        &args.role,
        &args.signed_at,
        3,
    ) {
        Ok(hash) => {
            println!("signed role={} hash={hash}", args.role);
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("错误: {e}");
            ExitCode::from(EXIT_BOOT_FAILED)
        }
    }
}

pub fn cmd_verify(args: VerifyArgs) -> ExitCode {
    let bytes = match fs::read(&args.package) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("错误: 读取 {} 失败: {e}", args.package.display());
            return ExitCode::from(EXIT_BOOT_FAILED);
        }
    };
    let prof_lvl = match &args.profile_trust {
        Some(s) => match TrustLevel::parse(s) {
            Ok(l) => Some(l),
            Err(e) => {
                eprintln!("错误: {e}");
                return ExitCode::from(EXIT_BOOT_FAILED);
            }
        },
        None => None,
    };

    let loaded_store: Option<TrustStore> = if args.skip_trust {
        None
    } else if let Some(tp) = &args.trust_store {
        match TrustStore::load(tp) {
            Ok(s) => Some(s),
            Err(e) => {
                eprintln!("错误: {e}");
                return ExitCode::from(EXIT_BOOT_FAILED);
            }
        }
    } else if let Ok(cas) = CasStore::open_default() {
        if cas.trust_path().is_file() {
            cas.load_trust_store().ok()
        } else {
            None
        }
    } else {
        None
    };

    let tmp = match tempfile::tempdir() {
        Ok(t) => t,
        Err(e) => {
            eprintln!("错误: {e}");
            return ExitCode::from(EXIT_BOOT_FAILED);
        }
    };
    let trust_arg = loaded_store.as_ref().map(|s| {
        (
            s,
            prof_lvl,
            args.accept_profile_trust,
            RuntimeTrustContext::default(),
        )
    });

    match verify_and_unpack_zpk(
        &bytes,
        &tmp.path().join("pkg"),
        &UnpackLimits::default(),
        trust_arg,
    ) {
        Ok(v) => {
            let trust_str = v
                .effective_trust
                .map(|t| t.to_string())
                .unwrap_or_else(|| "unverified-store".to_string());
            println!(
                "verified name={} version={} publisher={} hash={} trust={trust_str} signatures={}",
                v.manifest.plugin.name,
                v.manifest.plugin.version,
                v.manifest.plugin.publisher,
                v.pkg_hash,
                v.signatures.signatures.len()
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("校验失败: {e}");
            ExitCode::from(EXIT_PLUGIN_FAILED)
        }
    }
}

pub fn cmd_inspect(args: InspectArgs) -> ExitCode {
    let bytes = match fs::read(&args.package) {
        Ok(b) => b,
        Err(e) => {
            eprintln!("错误: 读取 {} 失败: {e}", args.package.display());
            return ExitCode::from(EXIT_BOOT_FAILED);
        }
    };
    let tmp = match tempfile::tempdir() {
        Ok(t) => t,
        Err(e) => {
            eprintln!("错误: {e}");
            return ExitCode::from(EXIT_BOOT_FAILED);
        }
    };
    let dest = tmp.path().join("inspect");
    if let Err(e) = unpack_zpk_bytes(&bytes, &dest, &UnpackLimits::default()) {
        eprintln!("错误: 解包失败: {e}");
        return ExitCode::from(EXIT_BOOT_FAILED);
    }
    let pkg_hash = match verify_unpacked_checksums(&dest) {
        Ok(h) => h,
        Err(e) => {
            eprintln!("错误: 校验和无效: {e}");
            return ExitCode::from(EXIT_BOOT_FAILED);
        }
    };
    let manifest_raw = fs::read_to_string(dest.join("zpf.toml")).unwrap_or_default();
    let sig_raw = fs::read_to_string(dest.join(SIGNATURE_FILE)).unwrap_or_default();

    println!("# Package Hash\n{pkg_hash}\n\n# Manifest (zpf.toml)\n{manifest_raw}");
    if !sig_raw.is_empty() {
        if let Ok(sf) = SignatureFile::parse(&sig_raw) {
            println!("# Signatures ({})", sf.signatures.len());
            for s in sf.signatures {
                println!("role={} key={} signed_at={}", s.role, s.key, s.signed_at);
            }
        }
    }
    ExitCode::SUCCESS
}

pub fn cmd_catalog(args: CatalogArgs) -> ExitCode {
    match args.sub {
        CatalogSubcommand::Build {
            dir,
            maintainer,
            out,
            locator_prefix,
            generated_at,
        } => {
            let cat = match Catalog::build_from_zpk_dir(
                &dir,
                &maintainer,
                &generated_at,
                locator_prefix.as_deref(),
            ) {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("错误: 构建目录清单失败: {e}");
                    return ExitCode::from(EXIT_BOOT_FAILED);
                }
            };
            let out_file = out.unwrap_or_else(|| dir.join("catalog.toml"));
            if let Err(e) = fs::write(&out_file, cat.to_toml_string()) {
                eprintln!("错误: 写入 {} 失败: {e}", out_file.display());
                return ExitCode::from(EXIT_BOOT_FAILED);
            }
            println!(
                "catalog entries={} path={}",
                cat.entries.len(),
                out_file.display()
            );
            ExitCode::SUCCESS
        }
        CatalogSubcommand::Sign {
            catalog,
            key,
            signer_cmd,
            signed_at,
            passphrase,
        } => {
            let signer =
                match open_signer(key.as_deref(), signer_cmd.as_deref(), passphrase.as_deref()) {
                    Ok(s) => s,
                    Err(e) => {
                        eprintln!("错误: {e}");
                        return ExitCode::from(EXIT_BOOT_FAILED);
                    }
                };
            let cat_bytes = match fs::read(&catalog) {
                Ok(b) => b,
                Err(e) => {
                    eprintln!("错误: 读取 {} 失败: {e}", catalog.display());
                    return ExitCode::from(EXIT_BOOT_FAILED);
                }
            };
            let sig_toml = match sign_catalog_bytes(&cat_bytes, signer.as_ref(), &signed_at) {
                Ok(s) => s,
                Err(e) => {
                    eprintln!("错误: {e}");
                    return ExitCode::from(EXIT_BOOT_FAILED);
                }
            };
            let sig_path = PathBuf::from(format!("{}.sig", catalog.display()));
            if let Err(e) = fs::write(&sig_path, sig_toml) {
                eprintln!("错误: 写入 {} 失败: {e}", sig_path.display());
                return ExitCode::from(EXIT_BOOT_FAILED);
            }
            println!("signed catalog_sig={}", sig_path.display());
            ExitCode::SUCCESS
        }
    }
}

pub fn cmd_trust(args: TrustArgs) -> ExitCode {
    let cas = match CasStore::open_default() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("错误: {e}");
            return ExitCode::from(EXIT_BOOT_FAILED);
        }
    };
    let mut store = match cas.load_trust_store() {
        Ok(s) => s,
        Err(e) => {
            eprintln!("错误: {e}");
            return ExitCode::from(EXIT_BOOT_FAILED);
        }
    };

    match args.sub {
        TrustSubcommand::Add {
            alias,
            key,
            level,
            note,
        } => {
            let lvl = match TrustLevel::parse(&level) {
                Ok(l) => l,
                Err(e) => {
                    eprintln!("错误: {e}");
                    return ExitCode::from(EXIT_BOOT_FAILED);
                }
            };
            if let Err(e) = zpf_kernel::ids::validate_publisher(&key) {
                eprintln!("错误: 无效的公钥指纹 `{key}`: {e}");
                return ExitCode::from(EXIT_BOOT_FAILED);
            }
            store.publishers.insert(
                alias.clone(),
                TrustedPublisher {
                    key,
                    trust: lvl,
                    note,
                    recovery_keys: Vec::new(),
                },
            );
            if let Err(e) = cas.save_trust_store(&store) {
                eprintln!("错误: 保存信任库失败: {e}");
                return ExitCode::from(EXIT_BOOT_FAILED);
            }
            println!("trusted alias={alias} level={lvl}");
            ExitCode::SUCCESS
        }
        TrustSubcommand::AddAuditor { alias, key } => {
            if let Err(e) = zpf_kernel::ids::validate_publisher(&key) {
                eprintln!("错误: 无效的审计公钥 `{key}`: {e}");
                return ExitCode::from(EXIT_BOOT_FAILED);
            }
            store
                .auditors
                .insert(alias.clone(), zpf_pack::TrustedAuditor { key, note: None });
            if let Err(e) = cas.save_trust_store(&store) {
                eprintln!("错误: 保存信任库失败: {e}");
                return ExitCode::from(EXIT_BOOT_FAILED);
            }
            println!("trusted_auditor alias={alias}");
            ExitCode::SUCCESS
        }
        TrustSubcommand::List => {
            for (alias, pub_entry) in &store.publishers {
                println!(
                    "publisher alias={alias} trust={} key={}",
                    pub_entry.trust, pub_entry.key
                );
            }
            for (alias, aud) in &store.auditors {
                println!("auditor alias={alias} key={}", aud.key);
            }
            ExitCode::SUCCESS
        }
        TrustSubcommand::Remove { alias } => {
            store.publishers.remove(&alias);
            store.auditors.remove(&alias);
            if let Err(e) = cas.save_trust_store(&store) {
                eprintln!("错误: {e}");
                return ExitCode::from(EXIT_BOOT_FAILED);
            }
            println!("removed alias={alias}");
            ExitCode::SUCCESS
        }
    }
}

pub fn cmd_lock(args: LockArgs) -> ExitCode {
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("错误: {e}");
            return ExitCode::from(EXIT_BOOT_FAILED);
        }
    };
    match rt.block_on(execute_lock(&args)) {
        Ok(lock_path) => {
            println!("locked path={}", lock_path.display());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("错误: {e}");
            ExitCode::from(EXIT_BOOT_FAILED)
        }
    }
}

async fn execute_lock(args: &LockArgs) -> std::result::Result<PathBuf, String> {
    let cas = CasStore::open_default().map_err(|e| e.to_string())?;
    let mut trust_store = cas.load_trust_store().unwrap_or_default();
    let layered = load_layered_profile(&args.app).map_err(|e| e.to_string())?;
    let base_dir = args
        .app
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    let lock_path = args
        .out
        .clone()
        .or_else(|| {
            layered
                .profile
                .kernel
                .lockfile
                .as_ref()
                .map(|l| base_dir.join(l))
        })
        .unwrap_or_else(|| base_dir.join("zpf.lock"));

    let existing_lock = Lockfile::load(&lock_path).ok();
    let (universe, _locators) = gather_universe(
        &layered.profile,
        base_dir,
        &cas,
        Some(&mut trust_store),
        &[],
    )
    .await?;
    let roots = build_root_requirements(&layered.profile, &args.app.display().to_string())?;

    let mut solve_opts = SolveOptions {
        host_target: Some(HOST_TARGET.to_string()),
        unlocked_names: args.updates.iter().cloned().collect(),
        ..Default::default()
    };
    if let Some(lock) = &existing_lock {
        solve_opts.locked_preferences = lock.to_preferences();
    }

    let resolution = solve(&universe, &roots, &solve_opts).map_err(|e| e.to_string())?;
    check_capabilities_and_cycles(&resolution, &universe, &CapabilityCheckOptions::default())
        .map_err(|e| e.to_string())?;

    let prof_hash = compute_profile_hash(&layered.merged_toml).map_err(|e| e.to_string())?;
    let new_lock = Lockfile::from_resolution(prof_hash, &resolution);
    new_lock.save(&lock_path).map_err(|e| e.to_string())?;

    let hashes: Vec<String> = new_lock
        .packages
        .iter()
        .filter(|p| p.hash.starts_with("blake3:") && p.hash != "blake3:local")
        .map(|p| p.hash.clone())
        .collect();
    let _ = cas.register_lock_root(&lock_path, &hashes);
    Ok(lock_path)
}

pub fn cmd_bundle(args: BundleArgs) -> ExitCode {
    let rt = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(r) => r,
        Err(e) => {
            eprintln!("错误: {e}");
            return ExitCode::from(EXIT_BOOT_FAILED);
        }
    };
    match rt.block_on(execute_bundle(&args)) {
        Ok(count) => {
            println!("bundled packages={count} out={}", args.out.display());
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("错误: {e}");
            ExitCode::from(EXIT_BOOT_FAILED)
        }
    }
}

async fn execute_bundle(args: &BundleArgs) -> std::result::Result<usize, String> {
    let cas = CasStore::open_default().map_err(|e| e.to_string())?;
    let mut trust_store = cas.load_trust_store().unwrap_or_default();
    let layered = load_layered_profile(&args.app).map_err(|e| e.to_string())?;
    let base_dir = args
        .app
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    let (universe, locators) = gather_universe(
        &layered.profile,
        base_dir,
        &cas,
        Some(&mut trust_store),
        &[],
    )
    .await?;
    let roots = build_root_requirements(&layered.profile, &args.app.display().to_string())?;
    let solve_opts = SolveOptions {
        host_target: Some(HOST_TARGET.to_string()),
        ..Default::default()
    };
    let resolution = solve(&universe, &roots, &solve_opts).map_err(|e| e.to_string())?;

    fs::create_dir_all(&args.out)
        .map_err(|e| format!("无法创建导出目录 {}: {e}", args.out.display()))?;
    let mut exported = 0usize;

    for rp in &resolution.packages {
        let c = &rp.candidate;
        let zpk_bytes = fetch_candidate_zpk_bytes(c, base_dir, &cas, &locators).await?;
        let dest_zpk = args.out.join(format!("{}-{}.zpk", c.name, c.version));
        fs::write(&dest_zpk, &zpk_bytes).map_err(|e| e.to_string())?;
        exported += 1;
    }

    let maint = args
        .maintainer
        .clone()
        .or_else(|| {
            layered
                .profile
                .publishers
                .values()
                .next()
                .map(|p| p.key.clone())
        })
        .or_else(|| {
            resolution
                .packages
                .first()
                .map(|p| p.candidate.publisher.clone())
        })
        .ok_or_else(|| {
            "无法确定目录清单 maintainer 公钥，请通过 `--maintainer` 指定".to_string()
        })?;

    let bundle_cat = Catalog::build_from_zpk_dir(&args.out, &maint, DEFAULT_TIMESTAMP, None)
        .map_err(|e| e.to_string())?;
    fs::write(args.out.join("catalog.toml"), bundle_cat.to_toml_string())
        .map_err(|e| e.to_string())?;

    Ok(exported)
}

pub fn cmd_gc(_args: GcArgs) -> ExitCode {
    let cas = match CasStore::open_default() {
        Ok(c) => c,
        Err(e) => {
            eprintln!("错误: {e}");
            return ExitCode::from(EXIT_BOOT_FAILED);
        }
    };
    match cas.gc() {
        Ok(rep) => {
            println!(
                "gc removed={} kept={} freed_bytes={}",
                rep.removed_hashes.len(),
                rep.kept_hashes,
                rep.freed_bytes
            );
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("错误: {e}");
            ExitCode::from(EXIT_BOOT_FAILED)
        }
    }
}

/// 判断一次 `zpf run` 是否需要启用 M4 规划器流水线（`--locked`、`--accept-profile-trust`、`include` 分层、存在 `zpf.lock`、远程来源或目录中含 `.zpk`/`catalog.toml`）。
pub fn needs_m4_planner(app_path: &Path, locked: bool, accept_profile_trust: bool) -> bool {
    if locked || accept_profile_trust {
        return true;
    }
    let Ok(raw) = fs::read_to_string(app_path) else {
        return false;
    };
    let Ok(tbl) = toml::from_str::<toml::Table>(&raw) else {
        return false;
    };
    if tbl.contains_key("include") {
        return true;
    }
    let base_dir = app_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    if base_dir.join("zpf.lock").is_file() {
        return true;
    }
    if tbl
        .get("kernel")
        .and_then(toml::Value::as_table)
        .and_then(|k| k.get("lockfile"))
        .is_some()
    {
        return true;
    }
    if let Some(cats) = tbl
        .get("sources")
        .and_then(toml::Value::as_table)
        .and_then(|s| s.get("catalogs"))
        .and_then(toml::Value::as_array)
    {
        for c in cats.iter().filter_map(toml::Value::as_str) {
            if !c.starts_with("dir:") {
                return true;
            }
            if let Ok(d) = dir_from_spec(c, base_dir) {
                if d.join("catalog.toml").is_file() || dir_contains_zpk(&d) {
                    return true;
                }
            }
        }
    }
    false
}

fn dir_contains_zpk(dir: &Path) -> bool {
    let Ok(rd) = fs::read_dir(dir) else {
        return false;
    };
    rd.flatten()
        .any(|e| e.path().extension().is_some_and(|ext| ext == "zpk"))
}

/// 执行完整的 M4 应用配置分层合并、目录清单验签、PubGrub 求解、`zpf.lock` 校验、`.zpk` 验签信任判定与 CAS 入库，构造就绪的 [`Boot`]。
pub async fn plan_and_prepare_boot(
    base_boot: Boot,
    app_path: &Path,
    locked: bool,
    accept_profile_trust: bool,
) -> std::result::Result<Boot, String> {
    if accept_profile_trust {
        tracing::warn!(
            "安全警告：已启用 `--accept-profile-trust`，将直接采信应用配置 `{}` 中的信任级别声明",
            app_path.display()
        );
    }

    let cas = CasStore::open_default().map_err(|e| e.to_string())?;
    let mut trust_store = cas.load_trust_store().unwrap_or_default();
    let has_trust_file = cas.trust_path().is_file();

    let layered = load_layered_profile(app_path).map_err(|e| e.to_string())?;
    let base_dir = app_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));

    let lock_path = layered
        .profile
        .kernel
        .lockfile
        .as_ref()
        .map(|l| base_dir.join(l))
        .unwrap_or_else(|| base_dir.join("zpf.lock"));

    let existing_lock = if lock_path.is_file() {
        Some(Lockfile::load(&lock_path).map_err(|e| e.to_string())?)
    } else if locked {
        return Err(format!(
            "`--locked` 模式下找不到锁文件 `{}`",
            lock_path.display()
        ));
    } else {
        None
    };

    let (universe, locators) = gather_universe(
        &layered.profile,
        base_dir,
        &cas,
        if has_trust_file {
            Some(&mut trust_store)
        } else {
            None
        },
        base_boot.static_plugins(),
    )
    .await?;

    let roots = build_root_requirements(&layered.profile, &app_path.display().to_string())?;
    let mut solve_opts = SolveOptions {
        host_target: Some(HOST_TARGET.to_string()),
        ..Default::default()
    };
    if let Some(lock) = &existing_lock {
        solve_opts.locked_preferences = lock.to_preferences();
    }

    let resolution = solve(&universe, &roots, &solve_opts).map_err(|e| e.to_string())?;
    let prof_hash = compute_profile_hash(&layered.merged_toml).map_err(|e| e.to_string())?;

    if locked {
        existing_lock
            .as_ref()
            .expect("locked 已检查存在")
            .verify_locked_mode(&prof_hash, &resolution)
            .map_err(|e| e.to_string())?;
    }

    // 针对需要落地的包（包括纯契约依赖）执行下载、完整密码学验签、信任策略判定与 CAS 入库
    let mut actual_hashes: BTreeMap<(String, String, semver::Version), String> = BTreeMap::new();
    let mut resolved_plugins: Vec<ResolvedPlugin> = Vec::new();
    let mut rejected_plugins: Vec<(String, String)> = Vec::new();
    let mut contract_dirs: Vec<PathBuf> = Vec::new();

    if base_dir.join("contracts").is_dir() {
        contract_dirs.push(base_dir.join("contracts"));
    }

    let prof_trust_by_key = collect_profile_trust_map(&layered.profile)?;

    for rp in &resolution.packages {
        let c = &rp.candidate;
        // 静态插件或本地未打包目录插件
        if c.locator.is_none() && c.hash.is_none() {
            if let Some(m) = &c.manifest {
                if let Some(r) = &c.local_root {
                    if r.join("contracts").is_dir() {
                        contract_dirs.push(r.join("contracts"));
                    }
                }
                if rp.activate {
                    resolved_plugins.push(ResolvedPlugin {
                        root: c.local_root.clone(),
                        manifest: m.clone(),
                        config: rp.config.clone(),
                        loader_override: rp.loader_override.clone(),
                        explicit: rp.explicit,
                    });
                }
            }
            continue;
        }

        let zpk_bytes = fetch_candidate_zpk_bytes(c, base_dir, &cas, &locators).await?;
        let requested_trust = prof_trust_by_key.get(&c.publisher).copied();
        let enforce_trust = has_trust_file || accept_profile_trust || requested_trust.is_some();
        let rt_ctx = inspect_runtime_trust_context(c);
        let trust_arg = if enforce_trust {
            Some((&trust_store, requested_trust, accept_profile_trust, rt_ctx))
        } else {
            None
        };

        match cas.ingest_zpk(&zpk_bytes, &UnpackLimits::default(), trust_arg) {
            Ok((cas_dir, verified)) => {
                actual_hashes.insert(
                    (c.publisher.clone(), c.name.clone(), c.version.clone()),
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
            Err(pack_err) => {
                // 若存在锁文件，内容哈希不匹配属于供应链篡改，必须直接硬失败（05 章第 4 节）
                if existing_lock.is_some()
                    && matches!(
                        pack_err,
                        zpf_pack::PackError::ChecksumMismatch(_)
                            | zpf_pack::PackError::InvalidArchive(_)
                    )
                {
                    return Err(pack_err.to_string());
                }
                rejected_plugins.push((c.name.clone(), pack_err.to_string()));
            }
        }
    }

    if let Some(lock) = &existing_lock {
        // 核验所有成功下载包的实际包哈希与锁文件完全一致
        for ((pub_k, name, ver), actual_h) in &actual_hashes {
            if let Some(lp) = lock
                .packages
                .iter()
                .find(|p| &p.publisher == pub_k && &p.name == name && &p.version == ver)
            {
                if lp.hash != "blake3:local" && &lp.hash != actual_h {
                    return Err(zpf_plan::PlanError::HashMismatch(Box::new(
                        zpf_plan::HashMismatchDetail {
                            name: name.clone(),
                            version: ver.clone(),
                            locator: lp.source.clone(),
                            expected: lp.hash.clone(),
                            actual: actual_h.clone(),
                        },
                    ))
                    .to_string());
                }
            }
        }
    }

    let mut boot = base_boot.with_pre_resolved(layered.profile, resolved_plugins, rejected_plugins);
    if !contract_dirs.is_empty() {
        let mut reg = DirContractRegistry::empty().with_builtin_kernel();
        for d in contract_dirs {
            reg.merge_dir(&d);
        }
        boot = boot.contracts(Arc::new(reg));
    }
    Ok(boot)
}

fn collect_profile_trust_map(
    profile: &zpf_kernel::profile::AppProfile,
) -> std::result::Result<BTreeMap<String, TrustLevel>, String> {
    let mut map = BTreeMap::new();
    for entry in profile.publishers.values() {
        if let Some(raw_t) = &entry.trust {
            let lvl = TrustLevel::parse(raw_t).map_err(|e| e.to_string())?;
            map.insert(entry.key.clone(), lvl);
        }
    }
    Ok(map)
}

fn inspect_runtime_trust_context(cand: &PackageCandidate) -> RuntimeTrustContext {
    let js_is_deno_only = cand
        .manifest
        .as_ref()
        .and_then(|m| m.runtime.loader_options.get("js"))
        .and_then(toml::Value::as_table)
        .and_then(|t| t.get("engines"))
        .and_then(toml::Value::as_array)
        .is_some_and(|arr| {
            !arr.is_empty()
                && arr
                    .iter()
                    .all(|v| v.as_str().is_some_and(|s| s.starts_with("deno")))
        });
    let has_non_empty_net = cand
        .manifest
        .as_ref()
        .and_then(|m| m.permissions.get("net"))
        .and_then(toml::Value::as_array)
        .is_some_and(|arr| !arr.is_empty());
    let proc_all_grants_enforced =
        zpf_loader_proc::sandbox::probe_host_sandbox().all_grants_enforced(has_non_empty_net);
    RuntimeTrustContext {
        js_is_deno_only,
        proc_all_grants_enforced,
    }
}

fn build_root_requirements(
    profile: &zpf_kernel::profile::AppProfile,
    file_label: &str,
) -> std::result::Result<Vec<RootRequirement>, String> {
    let reqs = profile
        .plugin_requests(file_label)
        .map_err(|e| e.to_string())?;
    Ok(reqs
        .into_iter()
        .map(|r| RootRequirement {
            publisher: r.publisher,
            name: r.name,
            req: r.req,
            kind: zpf_plan::DepKind::Plugin,
            config: r.config,
            loader_override: r.loader_override,
        })
        .collect())
}

type LocatorMap = BTreeMap<(String, String, semver::Version), Vec<String>>;

async fn gather_universe(
    profile: &zpf_kernel::profile::AppProfile,
    base_dir: &Path,
    cas: &CasStore,
    trust_store: Option<&mut TrustStore>,
    statics: &[&'static zpf_abi::StaticPlugin],
) -> std::result::Result<(Vec<PackageCandidate>, LocatorMap), String> {
    let mut candidates: Vec<PackageCandidate> = Vec::new();
    let mut loaded_catalogs: Vec<(String, Catalog)> = Vec::new();
    let mut seen_static: BTreeSet<(String, String, semver::Version)> = BTreeSet::new();

    for &sp in statics {
        if let Ok(spec) = PluginSpec::static_native(sp) {
            seen_static.insert((
                spec.manifest.plugin.publisher.clone(),
                spec.manifest.plugin.name.clone(),
                spec.manifest.plugin.version.clone(),
            ));
            candidates.push(PackageCandidate::from_manifest(
                spec.manifest,
                None,
                None,
                None,
            ));
        }
    }

    for spec in &profile.sources.catalogs {
        if let Some(rel) = spec.strip_prefix("dir:") {
            let dir = base_dir.join(rel);
            let cat_file = dir.join("catalog.toml");
            if cat_file.is_file() {
                let mut cat = load_and_verify_local_catalog(&cat_file, trust_store.as_deref())?;
                for e in &mut cat.entries {
                    if !e.locator.contains("://")
                        && !e.locator.starts_with("file:")
                        && !e.locator.starts_with("git+")
                    {
                        e.locator = format!("file:{}", dir.join(&e.locator).display());
                    }
                }
                loaded_catalogs.push((spec.clone(), cat));
            } else {
                // 既支持扫描解包目录，也支持直接扫描目录里的独立 `.zpk` 文件
                if let Ok(ds) = DirSource::scan(&dir) {
                    for c in ds.candidates {
                        let key = (
                            c.manifest.plugin.publisher.clone(),
                            c.manifest.plugin.name.clone(),
                            c.manifest.plugin.version.clone(),
                        );
                        if !seen_static.contains(&key) {
                            candidates.push(PackageCandidate::from_manifest(
                                c.manifest, c.root, None, None,
                            ));
                        }
                    }
                }
                scan_loose_zpks_in_dir(&dir, &mut candidates)?;
            }
        } else if let Some(rel) = spec.strip_prefix("file:") {
            let p = base_dir.join(rel);
            if p.extension().is_some_and(|e| e == "toml") {
                let mut cat = load_and_verify_local_catalog(&p, trust_store.as_deref())?;
                let p_parent = p.parent().unwrap_or_else(|| Path::new("."));
                for e in &mut cat.entries {
                    if !e.locator.contains("://")
                        && !e.locator.starts_with("file:")
                        && !e.locator.starts_with("git+")
                    {
                        e.locator = format!("file:{}", p_parent.join(&e.locator).display());
                    }
                }
                loaded_catalogs.push((spec.clone(), cat));
            } else {
                candidates.push(inspect_zpk_candidate(&p)?);
            }
        } else if spec.starts_with("http://") || spec.starts_with("https://") {
            let (cat_bytes, sig_opt) = zpf_source_http::fetch_http_catalog_with_sig(spec).await?;
            let mut cat =
                parse_remote_catalog(spec, &cat_bytes, sig_opt.as_deref(), trust_store.as_deref())?;
            for e in &mut cat.entries {
                e.locator = zpf_source_http::resolve_relative_url(spec, &e.locator);
            }
            loaded_catalogs.push((spec.clone(), cat));
        } else if spec.starts_with("git+") {
            let work = cas.catalogs_dir().join("git-work");
            let (cat_bytes, sig_opt, clean_base) =
                zpf_source_git::fetch_git_catalog_with_sig(spec, &work).await?;
            let mut cat =
                parse_remote_catalog(spec, &cat_bytes, sig_opt.as_deref(), trust_store.as_deref())?;
            for e in &mut cat.entries {
                e.locator = zpf_source_git::rewrite_git_locator(&clean_base, &e.locator);
            }
            loaded_catalogs.push((spec.clone(), cat));
        } else {
            return Err(format!("暂未挂载处理 `{spec}` 的来源插件"));
        }
    }

    let cat_refs: Vec<(&str, &Catalog)> = loaded_catalogs
        .iter()
        .map(|(name, cat)| (name.as_str(), cat))
        .collect();
    let merged = merge_catalogs(&cat_refs, trust_store).map_err(|e| e.to_string())?;
    candidates.extend(merged.candidates);

    Ok((candidates, merged.locators_by_pkg))
}

fn load_and_verify_local_catalog(
    cat_file: &Path,
    trust_store: Option<&TrustStore>,
) -> std::result::Result<Catalog, String> {
    let bytes =
        fs::read(cat_file).map_err(|e| format!("读取目录清单 {} 失败: {e}", cat_file.display()))?;
    let sig_file = PathBuf::from(format!("{}.sig", cat_file.display()));
    if sig_file.is_file() {
        let sig_raw = fs::read_to_string(&sig_file).map_err(|e| e.to_string())?;
        let (cat, _) =
            verify_catalog_bytes(&bytes, &sig_raw, trust_store).map_err(|e| e.to_string())?;
        Ok(cat)
    } else if trust_store.is_some() {
        Err(format!(
            "信任库启用时，目录清单 `{}` 必须附带 `.sig` 签名文件",
            cat_file.display()
        ))
    } else {
        let text = String::from_utf8(bytes).map_err(|e| e.to_string())?;
        Catalog::parse(&text).map_err(|e| e.to_string())
    }
}

fn parse_remote_catalog(
    spec: &str,
    cat_bytes: &[u8],
    sig_opt: Option<&str>,
    trust_store: Option<&TrustStore>,
) -> std::result::Result<Catalog, String> {
    match sig_opt {
        Some(sig_raw) => {
            let (cat, _) =
                verify_catalog_bytes(cat_bytes, sig_raw, trust_store).map_err(|e| e.to_string())?;
            Ok(cat)
        }
        None if trust_store.is_some() => {
            Err(format!("远端目录清单 `{spec}` 缺少必需的 `.sig` 签名"))
        }
        None => {
            let text = String::from_utf8(cat_bytes.to_vec()).map_err(|e| e.to_string())?;
            Catalog::parse(&text).map_err(|e| e.to_string())
        }
    }
}

fn scan_loose_zpks_in_dir(
    dir: &Path,
    out: &mut Vec<PackageCandidate>,
) -> std::result::Result<(), String> {
    let Ok(rd) = fs::read_dir(dir) else {
        return Ok(());
    };
    let mut files: Vec<PathBuf> = rd
        .flatten()
        .map(|e| e.path())
        .filter(|p| p.is_file() && p.extension().is_some_and(|ext| ext == "zpk"))
        .collect();
    files.sort();
    for f in files {
        out.push(inspect_zpk_candidate(&f)?);
    }
    Ok(())
}

fn inspect_zpk_candidate(zpk_path: &Path) -> std::result::Result<PackageCandidate, String> {
    let bytes =
        fs::read(zpk_path).map_err(|e| format!("读取包 {} 失败: {e}", zpk_path.display()))?;
    let tmp = tempfile::tempdir().map_err(|e| e.to_string())?;
    let unpack_dir = tmp.path().join("pkg");
    let verified = verify_and_unpack_zpk(&bytes, &unpack_dir, &UnpackLimits::default(), None)
        .map_err(|e| format!("包 {} 验签失败: {e}", zpk_path.display()))?;
    Ok(PackageCandidate::from_manifest(
        verified.manifest,
        Some(unpack_dir),
        Some(verified.pkg_hash),
        Some(format!("file:{}", zpk_path.display())),
    ))
}

async fn fetch_candidate_zpk_bytes(
    cand: &PackageCandidate,
    base_dir: &Path,
    cas: &CasStore,
    locators_map: &LocatorMap,
) -> std::result::Result<Vec<u8>, String> {
    if let Some(h) = &cand.hash {
        if let Ok(existing_zpk) = cas.raw_zpk_path_for(h) {
            if existing_zpk.is_file() {
                return fs::read(&existing_zpk).map_err(|e| e.to_string());
            }
        }
    }
    if let Some(local_dir) = &cand.local_root {
        if cand.locator.is_none() && local_dir.is_dir() {
            let (bytes, _) = zpf_pack::build_deterministic_zpk_bytes(local_dir, 3, None)
                .map_err(|e| e.to_string())?;
            return Ok(bytes);
        }
    }

    let key = (
        cand.publisher.clone(),
        cand.name.clone(),
        cand.version.clone(),
    );
    let mut try_list: Vec<String> = locators_map.get(&key).cloned().unwrap_or_default();
    if let Some(loc) = &cand.locator {
        if !try_list.contains(loc) {
            try_list.insert(0, loc.clone());
        }
    }

    let mut errors = Vec::new();
    for loc in &try_list {
        let res = if let Some(rel) = loc.strip_prefix("file:") {
            let p = Path::new(rel);
            let full = if p.is_absolute() {
                p.to_path_buf()
            } else {
                base_dir.join(p)
            };
            fs::read(&full).map_err(|e| format!("读取本地文件 {} 失败: {e}", full.display()))
        } else if loc.starts_with("http://") || loc.starts_with("https://") {
            zpf_source_http::fetch_http_bytes(loc).await
        } else if loc.starts_with("git+") {
            let dl_dir = cas.catalogs_dir().join("git-dl");
            match zpf_source_git::fetch_git_locator_to_dir(loc, &dl_dir).await {
                Ok((p, _)) => fs::read(&p).map_err(|e| e.to_string()),
                Err(e) => Err(e),
            }
        } else {
            let p = base_dir.join(loc);
            fs::read(&p).map_err(|e| format!("无法获取定位地址 `{loc}`: {e}"))
        };

        match res {
            Ok(bytes) => return Ok(bytes),
            Err(err) => errors.push(format!("{loc}: {err}")),
        }
    }

    Err(format!(
        "获取包 `{} {}` 的全部候选来源均失败: {}",
        cand.name,
        cand.version,
        errors.join("；")
    ))
}
