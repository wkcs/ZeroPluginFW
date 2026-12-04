//! `zpf.lock` 锁文件生成、读写、增量锁定偏好提取与 `--locked` 强校验（05 章第 4 节）。

use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

use semver::Version;
use serde::{Deserialize, Serialize};

use crate::error::{PlanError, Result};
use crate::slot::Slot;
use crate::solver::Resolution;

pub const SUPPORTED_LOCK_VERSION: u32 = 1;

fn default_true() -> bool {
    true
}

/// `zpf.lock` 顶层结构。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Lockfile {
    pub version: u32,
    pub profile_hash: String,
    #[serde(rename = "package", default)]
    pub packages: Vec<LockedPackage>,
}

/// 锁文件中的单个包记录。
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct LockedPackage {
    pub name: String,
    pub publisher: String,
    pub version: Version,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub contract_version: Option<Version>,
    pub loader: String,
    pub hash: String,
    pub source: String,
    #[serde(default = "default_true")]
    pub activate: bool,
    #[serde(default)]
    pub dependencies: Vec<String>,
    #[serde(default)]
    pub contracts: Vec<String>,
}

/// 对应用配置计算确定性 `blake3:...` 哈希（归一化 TOML 键值顺序，忽略空白和注释差异）。
pub fn compute_profile_hash(profile_toml: &str) -> Result<String> {
    let table: toml::Table = toml::from_str(profile_toml)
        .map_err(|e| PlanError::InvalidFormat(format!("解析应用配置以计算哈希失败: {e}")))?;
    let canonical = canonicalize_toml_value(&toml::Value::Table(table));
    let encoded = toml::to_string(&canonical)
        .map_err(|e| PlanError::InvalidFormat(format!("序列化规范化配置失败: {e}")))?;
    Ok(format!(
        "blake3:{}",
        blake3::hash(encoded.as_bytes()).to_hex()
    ))
}

fn canonicalize_toml_value(val: &toml::Value) -> toml::Value {
    match val {
        toml::Value::Table(t) => {
            // `toml::Table` 在默认配置下按字典序迭代，递归规范化子表即可
            let mut sorted: BTreeMap<String, toml::Value> = BTreeMap::new();
            for (k, v) in t {
                sorted.insert(k.clone(), canonicalize_toml_value(v));
            }
            let mut out = toml::Table::new();
            for (k, v) in sorted {
                out.insert(k, v);
            }
            toml::Value::Table(out)
        }
        toml::Value::Array(arr) => {
            toml::Value::Array(arr.iter().map(canonicalize_toml_value).collect())
        }
        other => other.clone(),
    }
}

impl Lockfile {
    pub fn parse(raw: &str) -> Result<Self> {
        let lock: Self = toml::from_str(raw)
            .map_err(|e| PlanError::InvalidFormat(format!("解析 `zpf.lock` 失败: {e}")))?;
        if lock.version != SUPPORTED_LOCK_VERSION {
            return Err(PlanError::InvalidFormat(format!(
                "不支持的 `zpf.lock` 版本 {}（期望 {}）",
                lock.version, SUPPORTED_LOCK_VERSION
            )));
        }
        Ok(lock)
    }

    pub fn load(path: &Path) -> Result<Self> {
        let raw = fs::read_to_string(path).map_err(|source| PlanError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Self::parse(&raw)
    }

    pub fn to_toml_string(&self) -> String {
        toml::to_string_pretty(self).expect("Lockfile 序列化不应失败")
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|source| PlanError::Io {
                    path: parent.to_path_buf(),
                    source,
                })?;
            }
        }
        fs::write(path, self.to_toml_string()).map_err(|source| PlanError::Io {
            path: path.to_path_buf(),
            source,
        })
    }

    /// 由一次成功的 `Resolution` 生成确定性 `Lockfile`。
    pub fn from_resolution(profile_hash: String, resolution: &Resolution) -> Self {
        let mut packages: Vec<LockedPackage> = resolution
            .packages
            .iter()
            .map(|rp| {
                let c = &rp.candidate;
                let mut deps = Vec::new();
                if rp.activate {
                    for d in &c.dependencies {
                        if let Some(target) = resolution.packages.iter().find(|other| {
                            other.activate
                                && other.candidate.publisher == d.publisher
                                && other.candidate.name == d.name
                                && d.req.matches(&other.candidate.version)
                        }) {
                            deps.push(format_dep_ref(
                                &c.publisher,
                                &target.candidate.publisher,
                                &target.candidate.name,
                                &target.candidate.version,
                            ));
                        }
                    }
                }
                deps.sort();

                let mut contracts = Vec::new();
                for cd in &c.contracts {
                    if let Some(target) = resolution.packages.iter().find(|other| {
                        other.candidate.publisher == cd.publisher
                            && other.candidate.name == cd.name
                            && other
                                .candidate
                                .matches_req(crate::error::DepKind::Contract, &cd.req)
                    }) {
                        contracts.push(format_dep_ref(
                            &c.publisher,
                            &target.candidate.publisher,
                            &target.candidate.name,
                            &target.candidate.version,
                        ));
                    }
                }
                contracts.sort();

                LockedPackage {
                    name: c.name.clone(),
                    publisher: c.publisher.clone(),
                    version: c.version.clone(),
                    contract_version: c.contract_version.clone(),
                    loader: c.loader.as_str().to_string(),
                    hash: c.hash.clone().unwrap_or_else(|| "blake3:local".to_string()),
                    source: c
                        .locator
                        .clone()
                        .or_else(|| {
                            c.local_root
                                .as_ref()
                                .map(|p| format!("dir:{}", p.display()))
                        })
                        .unwrap_or_else(|| "builtin".to_string()),
                    activate: rp.activate,
                    dependencies: deps,
                    contracts,
                }
            })
            .collect();

        packages.sort_by(|a, b| {
            a.name
                .cmp(&b.name)
                .then_with(|| a.publisher.cmp(&b.publisher))
                .then_with(|| a.version.cmp(&b.version))
        });

        Self {
            version: SUPPORTED_LOCK_VERSION,
            profile_hash,
            packages,
        }
    }

    /// 提取供增量求解器使用的 `Slot -> Version` 锁定偏好表。
    pub fn to_preferences(&self) -> BTreeMap<Slot, Version> {
        let mut prefs = BTreeMap::new();
        for p in &self.packages {
            prefs.insert(
                Slot::for_version(&p.publisher, &p.name, &p.version),
                p.version.clone(),
            );
        }
        prefs
    }

    /// `--locked` 模式校验：校验 `profile_hash` 与全部解析包版本、哈希一致。
    pub fn verify_locked_mode(
        &self,
        expected_profile_hash: &str,
        resolution: &Resolution,
    ) -> Result<()> {
        if self.profile_hash != expected_profile_hash {
            return Err(PlanError::LockedMismatch(format!(
                "应用配置已变更（锁文件记录 `{}`，当前配置为 `{expected_profile_hash}`）；请先运行 `zpf lock` 更新锁文件",
                self.profile_hash
            )));
        }
        let fresh = Self::from_resolution(expected_profile_hash.to_string(), resolution);
        if self.packages.len() != fresh.packages.len() {
            return Err(PlanError::LockedMismatch(format!(
                "解析出的包数量（{}）与锁文件（{}）不一致",
                fresh.packages.len(),
                self.packages.len()
            )));
        }
        for (locked_pkg, fresh_pkg) in self.packages.iter().zip(fresh.packages.iter()) {
            if locked_pkg.name != fresh_pkg.name
                || locked_pkg.publisher != fresh_pkg.publisher
                || locked_pkg.version != fresh_pkg.version
                || locked_pkg.activate != fresh_pkg.activate
            {
                return Err(PlanError::LockedMismatch(format!(
                    "锁文件条目 `{} {}` 与当前解析结果 `{} {}` 不一致",
                    locked_pkg.name, locked_pkg.version, fresh_pkg.name, fresh_pkg.version
                )));
            }
            if locked_pkg.hash != "blake3:local"
                && fresh_pkg.hash != "blake3:local"
                && locked_pkg.hash != fresh_pkg.hash
            {
                return Err(PlanError::HashMismatch(Box::new(
                    crate::error::HashMismatchDetail {
                        name: locked_pkg.name.clone(),
                        version: locked_pkg.version.clone(),
                        locator: fresh_pkg.source.clone(),
                        expected: locked_pkg.hash.clone(),
                        actual: fresh_pkg.hash.clone(),
                    },
                )));
            }
        }
        Ok(())
    }

    /// 强制比对实际获取到的包哈希与锁文件记录的 `hash`；只要不一致一律报错拒绝，绝无绕过开关（05 章第 4 节）。
    pub fn verify_fetched_hashes(
        &self,
        actual_hashes: &BTreeMap<(String, String, Version), String>,
    ) -> Result<()> {
        for pkg in &self.packages {
            if pkg.hash == "blake3:local" {
                continue;
            }
            let key = (pkg.publisher.clone(), pkg.name.clone(), pkg.version.clone());
            let Some(actual) = actual_hashes.get(&key) else {
                return Err(PlanError::LockedMismatch(format!(
                    "缺少已锁定包 `{} {}` 的内容哈希校验结果",
                    pkg.name, pkg.version
                )));
            };
            if actual != &pkg.hash {
                return Err(PlanError::HashMismatch(Box::new(
                    crate::error::HashMismatchDetail {
                        name: pkg.name.clone(),
                        version: pkg.version.clone(),
                        locator: pkg.source.clone(),
                        expected: pkg.hash.clone(),
                        actual: actual.clone(),
                    },
                )));
            }
        }
        Ok(())
    }
}

fn format_dep_ref(
    from_pub: &str,
    target_pub: &str,
    target_name: &str,
    target_ver: &Version,
) -> String {
    if from_pub == target_pub {
        format!("{target_name} {target_ver}")
    } else {
        format!(
            "{target_name}#{} {target_ver}",
            zpf_kernel::ids::short_fingerprint(target_pub)
        )
    }
}
