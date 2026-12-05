//! 打包阶段静态校验（06 章第 1.2 & 6 节）：
//! - 清单与必需目录文件校验（`[contract]` 要求 `contracts/`，`[config]` 要求 `config.schema.json`）；
//! - 契约演进兼容性校验（接入 `zpf_contract::classify`，拒绝未升 major 的破坏性变更或未升 minor 的新增变更）；
//! - native Cargo 配置 `panic = "unwind"` 检查（拒绝 `panic = "abort"`，03 章第 2.3 节）；
//! - JS/TS 插件禁止携带 `.node` 原生扩展，并支持单文件 ESM 打包校验。

use std::fs;
use std::path::Path;

use semver::Version;
use zpf_contract::{classify, parse_dir, parse_str, Change, Contract};
use zpf_kernel::manifest::{LoaderKind, Manifest};

use crate::error::{PackError, Result};

/// 打包前校验选项。
#[derive(Debug, Default, Clone)]
pub struct PackValidationOptions<'a> {
    /// 可选的上一版本 WIT 契约路径（文件或目录），用于校验本次版本号升级是否满足 `classify` 演进要求。
    pub baseline_contract: Option<&'a Path>,
    /// 可选的 native 插件 `Cargo.toml` 路径，用于检查是否误开启了 `panic = "abort"`。
    pub cargo_toml: Option<&'a Path>,
    /// 是否仅打包契约（`--contract-only`）。
    pub contract_only: bool,
    /// 是否显式允许 JS 插件包含 `.node` 原生扩展（默认 `false` 禁止）。
    pub allow_js_native_addon: bool,
}

fn load_contract_from_dir_or_file(path: &Path) -> Result<Contract> {
    if path.is_file() {
        let text = fs::read_to_string(path).map_err(|source| PackError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        return parse_str(&path.display().to_string(), &text)
            .map_err(|e| PackError::Validation(format!("解析契约 {} 失败: {e}", path.display())));
    }
    match parse_dir(path) {
        Ok(c) => Ok(c),
        Err(first_err) => {
            let rd = fs::read_dir(path).map_err(|source| PackError::Io {
                path: path.to_path_buf(),
                source,
            })?;
            for entry in rd.flatten() {
                let p = entry.path();
                if p.is_file() && p.extension().is_some_and(|e| e == "wit") {
                    let text = fs::read_to_string(&p).map_err(|source| PackError::Io {
                        path: p.clone(),
                        source,
                    })?;
                    return parse_str(&p.display().to_string(), &text).map_err(|e| {
                        PackError::Validation(format!("解析契约 {} 失败: {e}", p.display()))
                    });
                }
            }
            Err(PackError::Validation(format!(
                "契约目录 {} 无效: {first_err}",
                path.display()
            )))
        }
    }
}

/// 校验 Cargo.toml 的 `[profile.release]` / `[profile.dev]` 未配置 `panic = "abort"`（native 插件必须保持 `unwind` 以在 FFI 边界 `catch_unwind`）。
pub fn check_cargo_panic_unwind(cargo_toml_path: &Path) -> Result<()> {
    let raw = fs::read_to_string(cargo_toml_path).map_err(|source| PackError::Io {
        path: cargo_toml_path.to_path_buf(),
        source,
    })?;
    let table: toml::Table = toml::from_str(&raw).map_err(|e| {
        PackError::Validation(format!("解析 {} 失败: {e}", cargo_toml_path.display()))
    })?;
    if let Some(profiles) = table.get("profile").and_then(toml::Value::as_table) {
        for (prof_name, prof_val) in profiles {
            if let Some(panic_mode) = prof_val
                .as_table()
                .and_then(|t| t.get("panic"))
                .and_then(toml::Value::as_str)
            {
                if panic_mode == "abort" {
                    return Err(PackError::Validation(format!(
                        "{} 的 `[profile.{prof_name}]` 设置了 `panic = \"abort\"`；native 插件必须使用 `panic = \"unwind\"` 以保证宿主进程 panic 隔离",
                        cargo_toml_path.display()
                    )));
                }
            }
        }
    }
    Ok(())
}

/// 校验新旧契约演进幅度与语义化版本号升级一致（08 章第 5 节 & 06 章第 6 节）。
pub fn check_contract_evolution(
    old_contract: &Contract,
    new_contract: &Contract,
    old_ver: &Version,
    new_ver: &Version,
) -> Result<Change> {
    if new_ver < old_ver {
        return Err(PackError::Validation(format!(
            "新契约版本 ({new_ver}) 不能低于基线版本 ({old_ver})"
        )));
    }
    let mut worst = Change::Identical;
    for old_pkg in &old_contract.packages {
        let Some(new_pkg) = new_contract
            .packages
            .iter()
            .find(|p| p.name == old_pkg.name)
        else {
            worst = Change::Major;
            break;
        };
        for old_iface in &old_pkg.interfaces {
            let Some(_new_iface) = new_pkg.interface(&old_iface.name) else {
                worst = Change::Major;
                break;
            };
            let old_exp = old_contract
                .expand_interface(&old_pkg.name, &old_iface.name)
                .map_err(|e| PackError::Validation(format!("展开旧契约接口失败: {e}")))?;
            let new_exp = new_contract
                .expand_interface(&new_pkg.name, &old_iface.name)
                .map_err(|e| PackError::Validation(format!("展开新契约接口失败: {e}")))?;
            let ch = classify(&old_exp, &new_exp);
            worst = max_change(worst, ch);
        }
        // 新增了接口属于 Minor
        for new_iface in &new_pkg.interfaces {
            if old_pkg.interface(&new_iface.name).is_none() {
                worst = max_change(worst, Change::Minor);
            }
        }
    }

    match worst {
        Change::Identical => Ok(Change::Identical),
        Change::Minor => {
            let bumped = if old_ver.major >= 1 {
                new_ver.major > old_ver.major || new_ver.minor > old_ver.minor
            } else {
                new_ver.major > 0 || new_ver.minor > old_ver.minor || new_ver.patch > old_ver.patch
            };
            if !bumped {
                return Err(PackError::Validation(format!(
                    "契约包含 minor 新增变更，版本号必须从 {old_ver} 至少升级 minor（当前为 {new_ver}）"
                )));
            }
            Ok(Change::Minor)
        }
        Change::Major => {
            let major_bumped = if old_ver.major >= 1 {
                new_ver.major > old_ver.major
            } else if old_ver.minor >= 1 {
                new_ver.major > 0 || new_ver.minor > old_ver.minor
            } else {
                new_ver > old_ver
            };
            if !major_bumped {
                return Err(PackError::Validation(format!(
                    "契约包含破坏性 major 变更，版本号必须从 {old_ver} 升级主版本槽位（当前为 {new_ver}）"
                )));
            }
            Ok(Change::Major)
        }
    }
}

fn max_change(a: Change, b: Change) -> Change {
    match (a, b) {
        (Change::Major, _) | (_, Change::Major) => Change::Major,
        (Change::Minor, _) | (_, Change::Minor) => Change::Minor,
        _ => Change::Identical,
    }
}

fn scan_for_node_addons(dir: &Path) -> Result<()> {
    if !dir.is_dir() {
        return Ok(());
    }
    let rd = fs::read_dir(dir).map_err(|source| PackError::Io {
        path: dir.to_path_buf(),
        source,
    })?;
    for entry in rd.flatten() {
        let p = entry.path();
        if p.is_dir() {
            scan_for_node_addons(&p)?;
        } else if p.extension().is_some_and(|ext| ext == "node") {
            return Err(PackError::Validation(format!(
                "JS/TS 插件包中默认禁止包含原生 `.node` 扩展文件: {}",
                p.display()
            )));
        }
    }
    Ok(())
}

/// 对待打包的包目录执行完整静态校验，返回解析通过的 [`Manifest`]。
pub fn validate_package_dir(pkg_dir: &Path, opts: &PackValidationOptions<'_>) -> Result<Manifest> {
    let manifest_path = pkg_dir.join("zpf.toml");
    let raw = fs::read_to_string(&manifest_path).map_err(|source| PackError::Io {
        path: manifest_path.clone(),
        source,
    })?;
    let manifest = Manifest::parse(&raw, &manifest_path.display().to_string())
        .map_err(|e| PackError::Validation(e.to_string()))?;

    if let Some(contract_sec) = &manifest.contract {
        let contracts_dir = pkg_dir.join("contracts");
        if !contracts_dir.is_dir() {
            return Err(PackError::Validation(
                "清单声明了 [contract]，但包目录下缺少 `contracts/` 目录".to_string(),
            ));
        }
        let current_contract = load_contract_from_dir_or_file(&contracts_dir)?;
        let current_pkg = current_contract
            .packages
            .iter()
            .find(|p| p.name == contract_sec.wit_package)
            .or_else(|| current_contract.packages.last());
        if let Some(base_path) = opts.baseline_contract {
            let base_contract = load_contract_from_dir_or_file(base_path)?;
            if let (Some(base_pkg), Some(cur_pkg)) = (
                base_contract
                    .packages
                    .iter()
                    .find(|p| p.name == contract_sec.wit_package)
                    .or_else(|| base_contract.packages.last()),
                current_pkg,
            ) {
                check_contract_evolution(
                    &base_contract,
                    &current_contract,
                    &base_pkg.version,
                    &cur_pkg.version,
                )?;
            }
        }
    }

    if manifest.config.is_some() && !pkg_dir.join("config.schema.json").is_file() {
        return Err(PackError::Validation(
            "清单声明了 [config]，但包目录下缺少 `config.schema.json`".to_string(),
        ));
    }

    if opts.contract_only {
        return Ok(manifest);
    }

    match manifest.runtime.loader {
        LoaderKind::Native => {
            if let Some(cargo_path) = opts.cargo_toml {
                check_cargo_panic_unwind(cargo_path)?;
            } else if pkg_dir.join("Cargo.toml").is_file() {
                check_cargo_panic_unwind(&pkg_dir.join("Cargo.toml"))?;
            }
        }
        LoaderKind::Js => {
            if !opts.allow_js_native_addon {
                scan_for_node_addons(pkg_dir)?;
            }
            if let Some(entry) = &manifest.runtime.entry {
                if !pkg_dir.join(entry).is_file() {
                    return Err(PackError::Validation(format!(
                        "JS 入口文件 `{entry}` 不存在"
                    )));
                }
            }
        }
        LoaderKind::Wasm | LoaderKind::Proc | LoaderKind::Exec => {
            if let Some(entry) = &manifest.runtime.entry {
                if !pkg_dir.join(entry).is_file() {
                    return Err(PackError::Validation(format!(
                        "插件入口产物 `{entry}` 不存在"
                    )));
                }
            }
        }
        LoaderKind::ContractOnly => {}
    }

    Ok(manifest)
}
