//! 多目录清单按序叠加、哈希冲突检测、备用来源地址收集与密钥轮换/吊销声明传播（06 章第 5.3 & 7 节）。

use std::collections::BTreeMap;

use semver::Version;
use zpf_pack::{Catalog, CatalogEntry, TrustStore};

use crate::error::{CatalogHashConflictDetail, PlanError, Result};
use crate::solver::{DepConstraint, PackageCandidate};

/// 多份 `Catalog` 叠加合并后的候选宇宙。
#[derive(Debug, Clone, Default)]
pub struct MergedCatalogs {
    pub candidates: Vec<PackageCandidate>,
    /// 同一 `(publisher, name, version)` 按目录清单顺序收集的全部 `locator` 列表（首项为主地址，其余为失败回退地址）。
    pub locators_by_pkg: BTreeMap<(String, String, Version), Vec<String>>,
}

/// 将单个 [`CatalogEntry`] 转换为求解器使用的 [`PackageCandidate`]。
pub fn candidate_from_catalog_entry(entry: &CatalogEntry) -> PackageCandidate {
    let dependencies = entry
        .dependencies
        .iter()
        .map(|(dep_name, spec)| DepConstraint {
            publisher: entry.dep_publisher(spec),
            name: dep_name.clone(),
            req: spec.req().clone(),
            optional: spec.optional(),
        })
        .collect();
    let contracts = entry
        .contracts
        .iter()
        .map(|(dep_name, spec)| DepConstraint {
            publisher: entry.dep_publisher(spec),
            name: dep_name.clone(),
            req: spec.req().clone(),
            optional: spec.optional(),
        })
        .collect();

    PackageCandidate {
        publisher: entry.publisher.clone(),
        name: entry.name.clone(),
        version: entry.version.clone(),
        contract_version: entry.contract_version.clone(),
        loader: entry.loader,
        targets: entry.targets.clone(),
        dependencies,
        contracts,
        provides: entry.provides.iter().map(|cp| cp.0.clone()).collect(),
        requires: entry.requires.clone(),
        hash: Some(entry.hash.clone()),
        locator: Some(entry.locator.clone()),
        local_root: None,
        manifest: None,
        yanked: entry.yanked,
    }
}

/// 按顺序叠加多份 `(目录清单标识, &Catalog)`：
/// - 若提供了 `trust_store`，依次套用每份清单附带的 `[[statement]]`（`rotate` / `revoke`）；
/// - 若同一 `(publisher, name, version)` 在不同目录清单中的 `hash` 不一致，立即报错 [`PlanError::CatalogHashConflict`]；
/// - 若 `hash` 相同，则把后出现的 `locator` 追加到 `locators_by_pkg` 以供主镜像不可达时顺次重试（06 章第 7 节），且只要任一清单将其标为 `yanked = true` 则标记撤回。
pub fn merge_catalogs(
    catalogs: &[(&str, &Catalog)],
    mut trust_store: Option<&mut TrustStore>,
) -> Result<MergedCatalogs> {
    struct SlotRecord {
        first_catalog: String,
        cand: PackageCandidate,
        locators: Vec<String>,
    }

    let mut map: BTreeMap<(String, String, Version), SlotRecord> = BTreeMap::new();

    for (cat_name, cat) in catalogs {
        if let Some(store) = trust_store.as_deref_mut() {
            for stmt in &cat.statements {
                store.apply_statement(stmt)?;
            }
        }
        for entry in &cat.entries {
            let key = (
                entry.publisher.clone(),
                entry.name.clone(),
                entry.version.clone(),
            );
            if let Some(existing) = map.get_mut(&key) {
                let first_hash = existing.cand.hash.as_deref().unwrap_or_default();
                if first_hash != entry.hash {
                    return Err(PlanError::CatalogHashConflict(Box::new(
                        CatalogHashConflictDetail {
                            publisher: entry.publisher.clone(),
                            name: entry.name.clone(),
                            version: entry.version.clone(),
                            first_catalog: existing.first_catalog.clone(),
                            first_hash: first_hash.to_string(),
                            second_catalog: (*cat_name).to_string(),
                            second_hash: entry.hash.clone(),
                        },
                    )));
                }
                if !existing.locators.contains(&entry.locator) {
                    existing.locators.push(entry.locator.clone());
                }
                if entry.yanked {
                    existing.cand.yanked = true;
                }
            } else {
                map.insert(
                    key,
                    SlotRecord {
                        first_catalog: (*cat_name).to_string(),
                        cand: candidate_from_catalog_entry(entry),
                        locators: vec![entry.locator.clone()],
                    },
                );
            }
        }
    }

    let mut candidates = Vec::with_capacity(map.len());
    let mut locators_by_pkg = BTreeMap::new();
    for (k, rec) in map {
        candidates.push(rec.cand);
        locators_by_pkg.insert(k, rec.locators);
    }

    Ok(MergedCatalogs {
        candidates,
        locators_by_pkg,
    })
}
