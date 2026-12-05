//! 能力检查（05 章第 2.4 节）与启动依赖图环检测（含 `when = "lazy"` 破环建议，05 章第 6 节）。

use std::collections::{BTreeMap, BTreeSet};

use zpf_kernel::ids::{InterfaceId, InterfaceReq};
use zpf_kernel::manifest::{LoaderKind, Require, When};
use zpf_kernel::selector::Selector;

use crate::error::{PlanError, Result};
use crate::slot::Slot;
use crate::solver::{PackageCandidate, Resolution};

/// 能力检查输入选项。
#[derive(Debug, Clone, Default)]
pub struct CapabilityCheckOptions {
    /// 宿主内置已就绪的加载器种类（如 `Native`、`Wasm` 等）。
    pub builtin_loaders: BTreeSet<LoaderKind>,
    /// 宿主自身 `[host]` 段声明需要的能力依赖（若存在）。
    pub host_requires: Vec<Require>,
}

/// 校验所有已激活插件及宿主的 `[[requires]]`、隐式加载器依赖与启动拓扑无环性。
///
/// 返回可选能力缺失产生的非致命警告列表。
pub fn check_capabilities_and_cycles(
    resolution: &Resolution,
    universe: &[PackageCandidate],
    opts: &CapabilityCheckOptions,
) -> Result<Vec<String>> {
    let mut warnings = Vec::new();
    let active_pkgs: Vec<_> = resolution.packages.iter().filter(|p| p.activate).collect();

    // 1. 收集所有已激活提供者暴露的接口 `(Slot, plugin_name, InterfaceId, attributes)`
    let mut active_provides: Vec<(&Slot, &str, InterfaceId, &BTreeMap<String, String>)> =
        Vec::new();
    for pkg in &active_pkgs {
        for prov in &pkg.candidate.provides {
            if let Ok(iface_id) = prov.id() {
                active_provides.push((&pkg.slot, &pkg.candidate.name, iface_id, &prov.attributes));
            }
        }
    }

    // 2. 检查隐式加载器依赖（`loader != ContractOnly` 时，必须内置或由某个已激活提供者提供 `zpf.kernel/loader@^1` 且 `kind = loader`）
    let loader_iface_req = InterfaceReq::parse("zpf.kernel/loader@^1").unwrap();
    for pkg in &active_pkgs {
        let loader = pkg.candidate.loader;
        if loader == LoaderKind::ContractOnly || opts.builtin_loaders.contains(&loader) {
            continue;
        }
        let has_loader = active_provides.iter().any(|(_, _, id, attrs)| {
            loader_iface_req.matches(id)
                && attrs.get("kind").map(String::as_str) == Some(loader.as_str())
        });
        if !has_loader && !opts.builtin_loaders.is_empty() {
            return Err(PlanError::MissingLoader {
                requester: format!("{} {}", pkg.candidate.name, pkg.candidate.version),
                loader: loader.as_str().to_string(),
            });
        }
    }

    // 3. 检查每个已激活插件与宿主 `[host]` 的 `[[requires]]`（不自动引入提供者，严守 ADR-013）
    for pkg in &active_pkgs {
        let requester_label = format!("{} {}", pkg.candidate.name, pkg.candidate.version);
        check_require_list(
            &requester_label,
            &pkg.candidate.requires,
            &active_provides,
            universe,
            &mut warnings,
        )?;
    }
    if !opts.host_requires.is_empty() {
        check_require_list(
            "[host]",
            &opts.host_requires,
            &active_provides,
            universe,
            &mut warnings,
        )?;
    }

    // 4. 构建启动顺序有向图（`from -> to` 表示 `from` 启动前要求 `to` 先处于 Active）并检测环
    #[derive(Clone)]
    struct DepEdge {
        to: usize,
        via_interface: Option<String>,
    }

    let n = active_pkgs.len();
    let mut adj: Vec<Vec<DepEdge>> = vec![Vec::new(); n];

    for (i, pkg) in active_pkgs.iter().enumerate() {
        // 硬依赖 `[dependencies]` 总是产生启动顺序边
        for dep in &pkg.candidate.dependencies {
            for (j, target) in active_pkgs.iter().enumerate() {
                if i != j
                    && target.candidate.publisher == dep.publisher
                    && target.candidate.name == dep.name
                    && dep.req.matches(&target.candidate.version)
                {
                    adj[i].push(DepEdge {
                        to: j,
                        via_interface: None,
                    });
                }
            }
        }
        // `when = "start"` 的能力依赖产生启动顺序边；`when = "lazy"` 不产生
        for req in &pkg.candidate.requires {
            if req.when != When::Start {
                continue;
            }
            let Ok(iface_req) = req.req() else {
                continue;
            };
            let selector = req
                .selector
                .as_deref()
                .and_then(|s| Selector::parse(s).ok())
                .unwrap_or_default();
            for (j, target) in active_pkgs.iter().enumerate() {
                if i == j {
                    continue;
                }
                let provides_match = target.candidate.provides.iter().any(|p| {
                    p.id().is_ok_and(|id| iface_req.matches(&id))
                        && selector.matches(&target.candidate.name, &p.attributes)
                });
                if provides_match {
                    adj[i].push(DepEdge {
                        to: j,
                        via_interface: Some(req.interface.clone()),
                    });
                }
            }
        }
    }

    // DFS 环检测：0 = 未访问，1 = 栈中，2 = 已完成
    let mut color = vec![0u8; n];
    let mut stack: Vec<(usize, Option<String>)> = Vec::new();

    fn dfs_cycle(
        u: usize,
        adj: &[Vec<DepEdge>],
        active_names: &[String],
        color: &mut [u8],
        stack: &mut Vec<(usize, Option<String>)>,
    ) -> Option<(String, String)> {
        color[u] = 1;
        for edge in &adj[u] {
            let v = edge.to;
            if color[v] == 1 {
                // 找到环：提取从 v 开始的环路径及其中可改为 lazy 的能力边
                let pos = stack.iter().position(|(node, _)| *node == v).unwrap_or(0);
                let mut cycle_nodes: Vec<String> = vec![active_names[v].clone()];
                let mut lazy_candidates: Vec<(String, String)> = Vec::new();
                for idx in pos..stack.len() {
                    let (from_node, ref via) = stack[idx];
                    let next_node = if idx + 1 < stack.len() {
                        stack[idx + 1].0
                    } else {
                        u
                    };
                    cycle_nodes.push(active_names[next_node].clone());
                    if let Some(iface) = via {
                        lazy_candidates.push((active_names[from_node].clone(), iface.clone()));
                    }
                }
                cycle_nodes.push(active_names[v].clone());
                if let Some(iface) = &edge.via_interface {
                    lazy_candidates.push((active_names[u].clone(), iface.clone()));
                }
                let cycle_str = cycle_nodes.join(" -> ");
                let lazy_hint = if let Some((who, iface)) = lazy_candidates.first() {
                    format!("；建议：将 `{who}` 对 `{iface}` 的能力依赖改为 `when = \"lazy\"` 以打破启动环")
                } else {
                    String::new()
                };
                return Some((cycle_str, lazy_hint));
            }
            if color[v] == 0 {
                stack.push((u, edge.via_interface.clone()));
                if let Some(found) = dfs_cycle(v, adj, active_names, color, stack) {
                    return Some(found);
                }
                stack.pop();
            }
        }
        color[u] = 2;
        None
    }

    let active_names: Vec<String> = active_pkgs
        .iter()
        .map(|p| format!("{} {}", p.candidate.name, p.candidate.version))
        .collect();
    for start in 0..n {
        if color[start] == 0 {
            if let Some((cycle, lazy_hint)) =
                dfs_cycle(start, &adj, &active_names, &mut color, &mut stack)
            {
                return Err(PlanError::DependencyCycle { cycle, lazy_hint });
            }
        }
    }

    Ok(warnings)
}

fn check_require_list(
    requester: &str,
    requires: &[Require],
    active_provides: &[(&Slot, &str, InterfaceId, &BTreeMap<String, String>)],
    universe: &[PackageCandidate],
    warnings: &mut Vec<String>,
) -> Result<()> {
    for req in requires {
        let iface_req = req.req().map_err(|e| {
            PlanError::InvalidFormat(format!("无效接口约束 `{}`: {e}", req.interface))
        })?;
        let selector = match &req.selector {
            Some(s) => Selector::parse(s)
                .map_err(|e| PlanError::InvalidFormat(format!("无效选择器 `{s}`: {e}")))?,
            None => Selector::default(),
        };
        let min = req.effective_min();
        if min == 0 {
            continue;
        }
        let mut matched_providers: BTreeSet<&Slot> = BTreeSet::new();
        for (slot, pname, id, attrs) in active_provides {
            if iface_req.matches(id) && selector.matches(pname, attrs) {
                matched_providers.insert(*slot);
            }
        }
        let actual = matched_providers.len() as u32;
        if actual < min {
            if req.optional {
                warnings.push(format!(
                    "可选能力 `{}`（由 `{requester}` 请求）当前仅 {actual}/{min} 个提供者，已优雅降级",
                    req.interface
                ));
                continue;
            }
            // 在已知包宇宙（目录清单）中检索能够提供该接口的候选名称作为提示（05 章第 2.4 节）
            let mut known_candidates: BTreeSet<String> = BTreeSet::new();
            for cand in universe {
                if cand.yanked {
                    continue;
                }
                let can_provide = cand.provides.iter().any(|p| {
                    p.id().is_ok_and(|id| iface_req.matches(&id))
                        && selector.matches(&cand.name, &p.attributes)
                });
                if can_provide {
                    known_candidates.insert(cand.name.clone());
                }
            }
            let candidate_hint = if known_candidates.is_empty() {
                "；本地已知目录清单中暂无候选提供者".to_string()
            } else {
                let list: Vec<String> = known_candidates.into_iter().collect();
                format!("；已知的候选有 {}", list.join("、"))
            };
            return Err(PlanError::MissingCapability {
                requester: requester.to_string(),
                interface: req.interface.clone(),
                min,
                actual,
                candidate_hint,
            });
        }
    }
    Ok(())
}
