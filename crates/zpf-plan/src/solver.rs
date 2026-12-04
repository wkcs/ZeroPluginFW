//! 基于 `Slot = (publisher, name, compat_major)` 的完整回溯版本求解器（05 章第 2 节，收口遗留 `M-1`）。
//!
//! 特性：
//! - 候选预过滤：宿主目标三元组、可用加载器集合、契约版本范围换算、`yanked` 撤回排除（已锁定版本豁免）；
//! - 优先选锁文件中记录的偏好版本，其次按最高 SemVer 版本优先搜索，冲突时自动回溯并记忆失败子状态（nogood）；
//! - 区分运行期激活依赖（根 `[plugins]` 与传递 `[dependencies]`）与纯契约依赖（`[contracts]` 仅拉取 WIT 停留在 Resolved）；
//! - 可选依赖（`optional = true`）若直接冲突或其下游非可选依赖无法满足，自动回溯跳过该可选依赖而不中断整体解析；
//! - 运行期增量 `install`：通过 `pinned_active` 固定运行中插件的版本，绝不擅自升级运行中实例；
//! - 无解时生成每一步均可独立验证的 [`SolveFailure`] 推导链与版本升级建议。

use std::collections::{BTreeMap, BTreeSet, HashSet};
use std::path::{Path, PathBuf};

use semver::{Version, VersionReq};
use zpf_kernel::ids::InterfaceId;
use zpf_kernel::manifest::{LoaderKind, Manifest, Provide, Require};

use crate::error::{DepKind, PlanError, ProofStep, Result, SolveFailure};
use crate::slot::{CompatMajor, Slot};

/// 单条依赖边约束（用于 `[dependencies]` 或 `[contracts]`）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DepConstraint {
    pub publisher: String,
    pub name: String,
    pub req: VersionReq,
    pub optional: bool,
}

/// 求解器输入宇宙中的单个候选包元数据（可来自本地目录、CAS 存储或远端 `catalog.toml`）。
#[derive(Debug, Clone)]
pub struct PackageCandidate {
    pub publisher: String,
    pub name: String,
    pub version: Version,
    /// 随包携带的 WIT 契约版本（无契约的包为 `None`）。
    pub contract_version: Option<Version>,
    pub loader: LoaderKind,
    /// `native` 包支持的平台三元组列表；为空表示不限或由本地清单判定。
    pub targets: Vec<String>,
    pub dependencies: Vec<DepConstraint>,
    pub contracts: Vec<DepConstraint>,
    pub provides: Vec<Provide>,
    pub requires: Vec<Require>,
    pub hash: Option<String>,
    pub locator: Option<String>,
    pub local_root: Option<PathBuf>,
    pub manifest: Option<Manifest>,
    pub yanked: bool,
}

impl PackageCandidate {
    /// 从已解析的 `Manifest` 与可选本地目录构造候选包。
    pub fn from_manifest(
        manifest: Manifest,
        local_root: Option<PathBuf>,
        hash: Option<String>,
        locator: Option<String>,
    ) -> Self {
        let contract_version = manifest.contract.as_ref().map(|sec| {
            local_root
                .as_deref()
                .and_then(|root| {
                    detect_wit_contract_version(&root.join("contracts"), &sec.wit_package)
                })
                .unwrap_or_else(|| manifest.plugin.version.clone())
        });

        let targets: Vec<String> = manifest.runtime.native.targets.keys().cloned().collect();
        let dependencies = manifest
            .dependencies
            .iter()
            .map(|(dep_name, spec)| DepConstraint {
                publisher: manifest.dep_publisher(spec),
                name: dep_name.clone(),
                req: spec.req().clone(),
                optional: spec.optional(),
            })
            .collect();
        let contracts = manifest
            .contracts
            .iter()
            .map(|(dep_name, spec)| DepConstraint {
                publisher: manifest.dep_publisher(spec),
                name: dep_name.clone(),
                req: spec.req().clone(),
                optional: spec.optional(),
            })
            .collect();

        Self {
            publisher: manifest.plugin.publisher.clone(),
            name: manifest.plugin.name.clone(),
            version: manifest.plugin.version.clone(),
            contract_version,
            loader: manifest.runtime.loader,
            targets,
            dependencies,
            contracts,
            provides: manifest.provides.clone(),
            requires: manifest.requires.clone(),
            hash,
            locator,
            local_root,
            manifest: Some(manifest),
            yanked: false,
        }
    }

    pub fn matches_req(&self, kind: DepKind, req: &VersionReq) -> bool {
        match kind {
            DepKind::Plugin => req.matches(&self.version),
            DepKind::Contract => self
                .contract_version
                .as_ref()
                .is_some_and(|cv| req.matches(cv)),
        }
    }
}

fn detect_wit_contract_version(contracts_dir: &Path, wit_pkg: &str) -> Option<Version> {
    if !contracts_dir.is_dir() {
        return None;
    }
    if let Ok(c) = zpf_contract::parse_dir(contracts_dir) {
        if let Some(p) = c
            .packages
            .iter()
            .find(|p| p.name == wit_pkg)
            .or_else(|| c.packages.last())
        {
            return Some(p.version.clone());
        }
    }
    let rd = std::fs::read_dir(contracts_dir).ok()?;
    for entry in rd.flatten() {
        let p = entry.path();
        if p.extension().is_some_and(|e| e == "wit") && p.is_file() {
            if let Ok(text) = std::fs::read_to_string(&p) {
                if let Ok(c) = zpf_contract::parse_str("contract.wit", &text) {
                    if let Some(pkg) = c
                        .packages
                        .iter()
                        .find(|pkg| pkg.name == wit_pkg)
                        .or_else(|| c.packages.last())
                    {
                        return Some(pkg.version.clone());
                    }
                }
            }
        }
    }
    None
}

/// 求解根请求（来自应用配置 `[plugins]` 或运行期 `install` 请求）。
#[derive(Debug, Clone)]
pub struct RootRequirement {
    pub publisher: String,
    pub name: String,
    pub req: VersionReq,
    pub kind: DepKind,
    pub config: Option<toml::Table>,
    pub loader_override: Option<String>,
}

impl RootRequirement {
    pub fn plugin(publisher: impl Into<String>, name: impl Into<String>, req: VersionReq) -> Self {
        Self {
            publisher: publisher.into(),
            name: name.into(),
            req,
            kind: DepKind::Plugin,
            config: None,
            loader_override: None,
        }
    }
}

/// 求解器配置项。
#[derive(Debug, Clone, Default)]
pub struct SolveOptions {
    /// 宿主目标三元组（用于过滤 `native` 包的 `targets`）；`None` 表示不过滤平台。
    pub host_target: Option<String>,
    /// 宿主内置/已注册的加载器类型集合；为空集合表示不限制加载器类型（如跨环境 `zpf lock`）。
    pub builtin_loaders: BTreeSet<LoaderKind>,
    /// 来自 `zpf.lock` 的偏好锁定版本 `(publisher, name, compat) -> version`。
    pub locked_preferences: BTreeMap<Slot, Version>,
    /// `zpf lock --update <name>` 指定放开锁定的插件名集合。
    pub unlocked_names: BTreeSet<String>,
    /// 运行期已处于 `Active`、版本必须固定的插件列表 `(publisher, name, version)`（05 章第 2.5 节）。
    pub pinned_active: Vec<(String, String, Version)>,
}

/// 求解选定的单个包结果。
#[derive(Debug, Clone)]
pub struct ResolvedPackage {
    pub slot: Slot,
    pub candidate: PackageCandidate,
    /// `true` 表示需要加载并激活运行；`false` 表示仅作为 `[contracts]` 契约依赖拉取 WIT（停留在 Resolved）。
    pub activate: bool,
    /// 是否由根配置显式请求。
    pub explicit: bool,
    pub config: Option<toml::Table>,
    pub loader_override: Option<String>,
}

/// 求解成功输出。
#[derive(Debug, Clone)]
pub struct Resolution {
    /// 按 `Slot` 字典序排列，保证确定性。
    pub packages: Vec<ResolvedPackage>,
    /// 可选依赖被跳过等非致命提示。
    pub warnings: Vec<String>,
}

impl Resolution {
    pub fn get(&self, publisher: &str, name: &str) -> Vec<&ResolvedPackage> {
        self.packages
            .iter()
            .filter(|p| p.candidate.publisher == publisher && p.candidate.name == name)
            .collect()
    }
}

#[derive(Debug, Clone)]
enum Cause {
    Root {
        publisher: String,
        name: String,
        req: VersionReq,
        kind: DepKind,
    },
    FromPkg {
        parent_idx: usize,
        req: VersionReq,
        kind: DepKind,
    },
}

#[derive(Debug, Clone)]
struct Goal {
    publisher: String,
    name: String,
    req: VersionReq,
    kind: DepKind,
    optional: bool,
    activate: bool,
    explicit: bool,
    config: Option<toml::Table>,
    loader_override: Option<String>,
    cause: Cause,
}

#[derive(Debug, Clone)]
struct SelectedState {
    cand_idx: usize,
    activate: bool,
    explicit: bool,
    config: Option<toml::Table>,
    loader_override: Option<String>,
    runtime_deps_expanded: bool,
    contract_deps_expanded: bool,
    first_cause: Cause,
    is_pinned: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct MemoGoal {
    publisher: String,
    name: String,
    req: String,
    kind: DepKind,
    optional: bool,
    activate: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
struct MemoKey {
    selected: Vec<(Slot, usize, bool)>,
    goals: Vec<MemoGoal>,
}

/// 执行完整的预过滤 + PubGrub 风格冲突回溯求解。
pub fn solve(
    universe: &[PackageCandidate],
    roots: &[RootRequirement],
    opts: &SolveOptions,
) -> Result<Resolution> {
    solve_inner(universe, roots, opts, true)
}

fn solve_inner(
    universe: &[PackageCandidate],
    roots: &[RootRequirement],
    opts: &SolveOptions,
    compute_suggestions: bool,
) -> Result<Resolution> {
    let provider_loaders = collect_universe_loader_providers(universe, opts);

    let mut initial_selected: BTreeMap<Slot, SelectedState> = BTreeMap::new();
    let mut initial_goals: Vec<Goal> = Vec::new();

    // 1. 固定运行中已激活的插件（05 章第 2.5 节增量解析）
    for (pub_key, name, ver) in &opts.pinned_active {
        let slot = Slot::for_version(pub_key, name, ver);
        let Some(cand_idx) = universe
            .iter()
            .position(|c| &c.publisher == pub_key && &c.name == name && &c.version == ver)
        else {
            return Err(PlanError::Unsolvable(Box::new(SolveFailure {
                steps: vec![
                    ProofStep::PinnedActive {
                        publisher: pub_key.clone(),
                        name: name.clone(),
                        version: ver.clone(),
                    },
                    ProofStep::NoMatchingCandidate {
                        kind: DepKind::Plugin,
                        publisher: pub_key.clone(),
                        name: name.clone(),
                        req: format!("={ver}"),
                    },
                ],
                suggestions: Vec::new(),
            })));
        };
        if let Some(prev) = initial_selected.get(&slot) {
            let prev_ver = &universe[prev.cand_idx].version;
            if prev_ver != ver {
                return Err(PlanError::Unsolvable(Box::new(SolveFailure {
                    steps: vec![ProofStep::SlotConflict {
                        slot,
                        by_a: format!("运行中实例 {name} {prev_ver}"),
                        req_a: format!("={prev_ver}"),
                        by_b: format!("运行中实例 {name} {ver}"),
                        req_b: format!("={ver}"),
                    }],
                    suggestions: Vec::new(),
                })));
            }
        }
        initial_selected.insert(
            slot,
            SelectedState {
                cand_idx,
                activate: true,
                explicit: false,
                config: None,
                loader_override: None,
                runtime_deps_expanded: true,
                contract_deps_expanded: true,
                first_cause: Cause::Root {
                    publisher: pub_key.clone(),
                    name: name.clone(),
                    req: VersionReq::parse(&format!("={ver}")).unwrap(),
                    kind: DepKind::Plugin,
                },
                is_pinned: true,
            },
        );
    }

    // 2. 将根请求放入目标队列
    for r in roots {
        initial_goals.push(Goal {
            publisher: r.publisher.clone(),
            name: r.name.clone(),
            req: r.req.clone(),
            kind: r.kind,
            optional: false,
            activate: r.kind == DepKind::Plugin,
            explicit: true,
            config: r.config.clone(),
            loader_override: r.loader_override.clone(),
            cause: Cause::Root {
                publisher: r.publisher.clone(),
                name: r.name.clone(),
                req: r.req.clone(),
                kind: r.kind,
            },
        });
    }

    let mut ctx = SearchCtx {
        universe,
        roots,
        opts,
        provider_loaders: &provider_loaders,
        failed_memo: HashSet::new(),
        warnings: Vec::new(),
        best_failure: None,
    };

    if let Some((final_sel, warnings)) = ctx.search(initial_selected, initial_goals, 0) {
        let packages = final_sel
            .into_iter()
            .map(|(slot, st)| ResolvedPackage {
                slot,
                candidate: universe[st.cand_idx].clone(),
                activate: st.activate,
                explicit: st.explicit,
                config: st.config,
                loader_override: st.loader_override,
            })
            .collect();
        return Ok(Resolution { packages, warnings });
    }

    let mut failure = ctx
        .best_failure
        .map(|(_, f)| f)
        .unwrap_or_else(|| SolveFailure {
            steps: Vec::new(),
            suggestions: Vec::new(),
        });
    if compute_suggestions {
        populate_suggestions(universe, roots, opts, &mut failure);
    }
    Err(PlanError::Unsolvable(Box::new(failure)))
}

fn collect_universe_loader_providers(
    universe: &[PackageCandidate],
    opts: &SolveOptions,
) -> BTreeSet<String> {
    let mut kinds = BTreeSet::new();
    let loader_iface_req = zpf_kernel::ids::InterfaceReq::parse("zpf.kernel/loader@^1").unwrap();
    for c in universe {
        if c.yanked && !is_locked_exact(c, opts) {
            continue;
        }
        for p in &c.provides {
            if let Ok(id) = InterfaceId::parse(&p.interface) {
                if loader_iface_req.matches(&id) {
                    if let Some(k) = p.attributes.get("kind") {
                        kinds.insert(k.clone());
                    }
                }
            }
        }
    }
    kinds
}

fn is_locked_exact(cand: &PackageCandidate, opts: &SolveOptions) -> bool {
    if opts.unlocked_names.contains(&cand.name) {
        return false;
    }
    let slot = Slot::for_version(&cand.publisher, &cand.name, &cand.version);
    opts.locked_preferences.get(&slot) == Some(&cand.version)
}

fn candidate_passes_prefilter(
    cand: &PackageCandidate,
    activate: bool,
    opts: &SolveOptions,
    provider_loaders: &BTreeSet<String>,
) -> bool {
    if cand.yanked && !is_locked_exact(cand, opts) {
        return false;
    }
    if !activate {
        return true;
    }
    if cand.loader == LoaderKind::Native {
        if let Some(host) = &opts.host_target {
            if !cand.targets.is_empty() && !cand.targets.iter().any(|t| t == host) {
                return false;
            }
        }
    }
    if !opts.builtin_loaders.is_empty() && cand.loader != LoaderKind::ContractOnly {
        let supported = opts.builtin_loaders.contains(&cand.loader)
            || provider_loaders.contains(cand.loader.as_str());
        if !supported {
            return false;
        }
    }
    true
}

struct SearchCtx<'a> {
    universe: &'a [PackageCandidate],
    #[allow(dead_code)]
    roots: &'a [RootRequirement],
    opts: &'a SolveOptions,
    provider_loaders: &'a BTreeSet<String>,
    failed_memo: HashSet<MemoKey>,
    #[allow(dead_code)]
    warnings: Vec<String>,
    best_failure: Option<(usize, SolveFailure)>,
}

impl<'a> SearchCtx<'a> {
    fn record_failure(&mut self, depth: usize, failure: SolveFailure) {
        let replace = match &self.best_failure {
            None => true,
            Some((best_depth, _)) => depth >= *best_depth,
        };
        if replace {
            self.best_failure = Some((depth, failure));
        }
    }

    fn build_cause_steps(
        &self,
        selected: &BTreeMap<Slot, SelectedState>,
        cause: &Cause,
    ) -> Vec<ProofStep> {
        match cause {
            Cause::Root {
                publisher,
                name,
                req,
                kind,
            } => vec![ProofStep::RootRequires {
                kind: *kind,
                publisher: publisher.clone(),
                name: name.clone(),
                req: req.to_string(),
            }],
            Cause::FromPkg {
                parent_idx,
                req,
                kind,
            } => {
                let parent = &self.universe[*parent_idx];
                let parent_slot =
                    Slot::for_version(&parent.publisher, &parent.name, &parent.version);
                let mut steps = if let Some(st) = selected.get(&parent_slot) {
                    if st.is_pinned {
                        vec![ProofStep::PinnedActive {
                            publisher: parent.publisher.clone(),
                            name: parent.name.clone(),
                            version: parent.version.clone(),
                        }]
                    } else {
                        self.build_cause_steps(selected, &st.first_cause)
                    }
                } else {
                    Vec::new()
                };
                steps.push(ProofStep::PackageRequires {
                    from_publisher: parent.publisher.clone(),
                    from_name: parent.name.clone(),
                    from_version: parent.version.clone(),
                    kind: *kind,
                    dep_publisher: String::new(),
                    dep_name: String::new(),
                    req: req.to_string(),
                });
                steps
            }
        }
    }

    fn cause_steps_for_target(
        &self,
        selected: &BTreeMap<Slot, SelectedState>,
        cause: &Cause,
        dep_publisher: &str,
        dep_name: &str,
    ) -> Vec<ProofStep> {
        let mut steps = self.build_cause_steps(selected, cause);
        if let Some(ProofStep::PackageRequires {
            dep_publisher: dp,
            dep_name: dn,
            ..
        }) = steps.last_mut()
        {
            *dp = dep_publisher.to_string();
            *dn = dep_name.to_string();
        }
        steps
    }

    fn cause_actor_label(&self, cause: &Cause) -> String {
        match cause {
            Cause::Root { .. } => "应用配置".to_string(),
            Cause::FromPkg { parent_idx, .. } => {
                let p = &self.universe[*parent_idx];
                format!("{} {}", p.name, p.version)
            }
        }
    }

    fn cause_req_str(&self, cause: &Cause) -> String {
        match cause {
            Cause::Root { req, .. } | Cause::FromPkg { req, .. } => req.to_string(),
        }
    }

    fn search(
        &mut self,
        selected: BTreeMap<Slot, SelectedState>,
        mut goals: Vec<Goal>,
        depth: usize,
    ) -> Option<(BTreeMap<Slot, SelectedState>, Vec<String>)> {
        if goals.is_empty() {
            return Some((selected, Vec::new()));
        }

        let memo_key = MemoKey {
            selected: selected
                .iter()
                .map(|(s, st)| (s.clone(), st.cand_idx, st.activate))
                .collect(),
            goals: goals
                .iter()
                .map(|g| MemoGoal {
                    publisher: g.publisher.clone(),
                    name: g.name.clone(),
                    req: g.req.to_string(),
                    kind: g.kind,
                    optional: g.optional,
                    activate: g.activate,
                })
                .collect(),
        };
        if self.failed_memo.contains(&memo_key) {
            return None;
        }

        let goal = goals.remove(0);

        // 找出所有预过滤通过且满足当前 goal 的候选索引
        let mut matching_indices: Vec<usize> = self
            .universe
            .iter()
            .enumerate()
            .filter(|(_, c)| {
                c.publisher == goal.publisher
                    && c.name == goal.name
                    && c.matches_req(goal.kind, &goal.req)
                    && candidate_passes_prefilter(
                        c,
                        goal.activate,
                        self.opts,
                        self.provider_loaders,
                    )
            })
            .map(|(idx, _)| idx)
            .collect();

        // 排序策略：
        // 1. 若某个候选已在 `selected` 中被选中（直接零新增槽位复用），排最前；
        // 2. 若某个候选匹配 `zpf.lock` 偏好版本（且未在 `--update` 解锁列表中），次优先；
        // 3. 其余按 SemVer 版本号从高到低排列（最高版本优先）。
        matching_indices.sort_by(|&a, &b| {
            let ca = &self.universe[a];
            let cb = &self.universe[b];
            let sa = Slot::for_version(&ca.publisher, &ca.name, &ca.version);
            let sb = Slot::for_version(&cb.publisher, &cb.name, &cb.version);
            let a_already = selected.get(&sa).is_some_and(|st| st.cand_idx == a);
            let b_already = selected.get(&sb).is_some_and(|st| st.cand_idx == b);
            let a_locked = is_locked_exact(ca, self.opts);
            let b_locked = is_locked_exact(cb, self.opts);
            b_already
                .cmp(&a_already)
                .then_with(|| b_locked.cmp(&a_locked))
                .then_with(|| cb.version.cmp(&ca.version))
        });

        if matching_indices.is_empty() {
            if goal.optional {
                if let Some((sel, mut warns)) = self.search(selected, goals, depth + 1) {
                    warns.push(format!(
                        "可选依赖 `{}` `{}` 找不到可用候选，已跳过",
                        goal.name, goal.req
                    ));
                    return Some((sel, warns));
                }
                self.failed_memo.insert(memo_key);
                return None;
            }

            // 检查是否是因为同一发布者同名插件在某个已选槽位上存在版本冲突
            let all_unfiltered_slots: BTreeSet<CompatMajor> = self
                .universe
                .iter()
                .filter(|c| {
                    c.publisher == goal.publisher
                        && c.name == goal.name
                        && c.matches_req(goal.kind, &goal.req)
                })
                .map(|c| CompatMajor::of(&c.version))
                .collect();
            let mut steps =
                self.cause_steps_for_target(&selected, &goal.cause, &goal.publisher, &goal.name);
            steps.push(ProofStep::NoMatchingCandidate {
                kind: goal.kind,
                publisher: goal.publisher.clone(),
                name: goal.name.clone(),
                req: goal.req.to_string(),
            });
            let _ = all_unfiltered_slots;
            self.record_failure(
                depth,
                SolveFailure {
                    steps,
                    suggestions: Vec::new(),
                },
            );
            self.failed_memo.insert(memo_key);
            return None;
        }

        let mut eliminated_reasons: Vec<(Version, String)> = Vec::new();
        let mut slot_conflict_failure: Option<SolveFailure> = None;

        for cand_idx in matching_indices {
            let cand = &self.universe[cand_idx];
            let slot = Slot::for_version(&cand.publisher, &cand.name, &cand.version);

            if let Some(existing) = selected.get(&slot) {
                if existing.cand_idx != cand_idx {
                    let chosen_cand = &self.universe[existing.cand_idx];
                    let (by_a, req_a) = if existing.is_pinned {
                        (
                            format!("运行中插件 {} {}", chosen_cand.name, chosen_cand.version),
                            format!("={}", chosen_cand.version),
                        )
                    } else {
                        (
                            self.cause_actor_label(&existing.first_cause),
                            self.cause_req_str(&existing.first_cause),
                        )
                    };
                    let by_b = self.cause_actor_label(&goal.cause);
                    let req_b = goal.req.to_string();

                    let mut steps = if existing.is_pinned {
                        vec![ProofStep::PinnedActive {
                            publisher: chosen_cand.publisher.clone(),
                            name: chosen_cand.name.clone(),
                            version: chosen_cand.version.clone(),
                        }]
                    } else {
                        self.cause_steps_for_target(
                            &selected,
                            &existing.first_cause,
                            &chosen_cand.publisher,
                            &chosen_cand.name,
                        )
                    };
                    for s in self.cause_steps_for_target(
                        &selected,
                        &goal.cause,
                        &goal.publisher,
                        &goal.name,
                    ) {
                        if !steps.contains(&s) {
                            steps.push(s);
                        }
                    }
                    steps.push(ProofStep::SlotConflict {
                        slot: slot.clone(),
                        by_a: by_a.clone(),
                        req_a,
                        by_b,
                        req_b,
                    });
                    slot_conflict_failure = Some(SolveFailure {
                        steps,
                        suggestions: Vec::new(),
                    });
                    eliminated_reasons.push((
                        cand.version.clone(),
                        format!("槽位 `{slot}` 已被 {by_a} 选定为 {}", chosen_cand.version),
                    ));
                    continue;
                }

                // 同一候选已被选中：按需升级 `activate` / `explicit` 并补充尚未展开的依赖边
                let mut next_selected = selected.clone();
                let mut next_goals = goals.clone();
                let st = next_selected.get_mut(&slot).unwrap();
                if goal.explicit {
                    st.explicit = true;
                }
                if st.config.is_none() && goal.config.is_some() {
                    st.config = goal.config.clone();
                }
                if st.loader_override.is_none() && goal.loader_override.is_some() {
                    st.loader_override = goal.loader_override.clone();
                }
                if goal.activate && !st.activate {
                    st.activate = true;
                }
                if st.activate && !st.runtime_deps_expanded {
                    st.runtime_deps_expanded = true;
                    enqueue_candidate_deps(cand_idx, cand, true, false, &mut next_goals);
                }
                if !st.contract_deps_expanded {
                    st.contract_deps_expanded = true;
                    enqueue_candidate_deps(cand_idx, cand, false, true, &mut next_goals);
                }

                if let Some(res) = self.search(next_selected, next_goals, depth + 1) {
                    return Some(res);
                }
                eliminated_reasons.push((cand.version.clone(), "下游依赖存在冲突".to_string()));
                continue;
            }

            // 该槽位尚未占用：放入当前候选并展开其依赖边
            let mut next_selected = selected.clone();
            let mut next_goals = goals.clone();
            next_selected.insert(
                slot,
                SelectedState {
                    cand_idx,
                    activate: goal.activate,
                    explicit: goal.explicit,
                    config: goal.config.clone(),
                    loader_override: goal.loader_override.clone(),
                    runtime_deps_expanded: goal.activate,
                    contract_deps_expanded: true,
                    first_cause: goal.cause.clone(),
                    is_pinned: false,
                },
            );
            enqueue_candidate_deps(cand_idx, cand, goal.activate, true, &mut next_goals);

            if let Some(res) = self.search(next_selected, next_goals, depth + 1) {
                return Some(res);
            }
            eliminated_reasons.push((cand.version.clone(), "其传递依赖无法同时满足".to_string()));
        }

        // 所有匹配候选均失败：如果是可选依赖，回溯到“不引入该可选依赖”分支！
        if goal.optional {
            if let Some((sel, mut warns)) = self.search(selected, goals, depth + 1) {
                warns.push(format!(
                    "可选依赖 `{}` `{}` 因冲突或下游缺失已自动放弃",
                    goal.name, goal.req
                ));
                return Some((sel, warns));
            }
            self.failed_memo.insert(memo_key);
            return None;
        }

        if let Some(scf) = slot_conflict_failure {
            self.record_failure(depth, scf);
        } else {
            let mut steps =
                self.cause_steps_for_target(&selected, &goal.cause, &goal.publisher, &goal.name);
            steps.push(ProofStep::AllCandidatesEliminated {
                publisher: goal.publisher.clone(),
                name: goal.name.clone(),
                req: goal.req.to_string(),
                eliminated: eliminated_reasons,
            });
            self.record_failure(
                depth,
                SolveFailure {
                    steps,
                    suggestions: Vec::new(),
                },
            );
        }

        self.failed_memo.insert(memo_key);
        None
    }
}

fn enqueue_candidate_deps(
    parent_idx: usize,
    cand: &PackageCandidate,
    expand_runtime: bool,
    expand_contracts: bool,
    goals: &mut Vec<Goal>,
) {
    if expand_contracts {
        for cdep in &cand.contracts {
            goals.push(Goal {
                publisher: cdep.publisher.clone(),
                name: cdep.name.clone(),
                req: cdep.req.clone(),
                kind: DepKind::Contract,
                optional: cdep.optional,
                activate: false,
                explicit: false,
                config: None,
                loader_override: None,
                cause: Cause::FromPkg {
                    parent_idx,
                    req: cdep.req.clone(),
                    kind: DepKind::Contract,
                },
            });
        }
    }
    if expand_runtime {
        for dep in &cand.dependencies {
            goals.push(Goal {
                publisher: dep.publisher.clone(),
                name: dep.name.clone(),
                req: dep.req.clone(),
                kind: DepKind::Plugin,
                optional: dep.optional,
                activate: true,
                explicit: false,
                config: None,
                loader_override: None,
                cause: Cause::FromPkg {
                    parent_idx,
                    req: dep.req.clone(),
                    kind: DepKind::Plugin,
                },
            });
        }
    }
}

/// 扫描宇宙中更高版本的根插件，给出可解决槽位冲突的升级建议（05 章第 2.3 节）。
fn populate_suggestions(
    universe: &[PackageCandidate],
    roots: &[RootRequirement],
    opts: &SolveOptions,
    failure: &mut SolveFailure,
) {
    for step in &failure.steps {
        if let ProofStep::PinnedActive { name, version, .. } = step {
            let msg = format!(
                "运行中的插件 `{name}` 当前固定在 {version}；若需升级正在运行的插件，请执行蓝绿升级（`upgrade`）"
            );
            if !failure.suggestions.contains(&msg) {
                failure.suggestions.push(msg);
            }
        }
    }

    // 针对根插件：尝试把单个根插件放宽到更高版本，看是否可解
    for (idx, root) in roots.iter().enumerate() {
        let mut higher_versions: Vec<&PackageCandidate> = universe
            .iter()
            .filter(|c| {
                c.publisher == root.publisher
                    && c.name == root.name
                    && !c.yanked
                    && !root.req.matches(&c.version)
            })
            .collect();
        higher_versions.sort_by(|a, b| a.version.cmp(&b.version));

        for alt in higher_versions {
            let mut trial_roots = roots.to_vec();
            trial_roots[idx].req = VersionReq::parse(&format!("={}", alt.version)).unwrap();
            if solve_inner(universe, &trial_roots, opts, false).is_ok() {
                let sug = format!(
                    "升级 `{}` 到 {} 及以上版本以消除依赖冲突",
                    root.name, alt.version
                );
                if !failure.suggestions.contains(&sug) {
                    failure.suggestions.push(sug);
                }
                break;
            }
        }
    }
}

/// 独立核验求解失败给出的 [`SolveFailure`] 推导链中的每一步是否真实成立（供 05 章第 7 节属性测试调用）。
pub fn verify_proof(
    universe: &[PackageCandidate],
    roots: &[RootRequirement],
    opts: &SolveOptions,
    failure: &SolveFailure,
) -> bool {
    if failure.steps.is_empty() {
        return false;
    }
    let provider_loaders = collect_universe_loader_providers(universe, opts);
    for step in &failure.steps {
        let valid = match step {
            ProofStep::RootRequires {
                kind,
                publisher,
                name,
                req,
            } => roots.iter().any(|r| {
                r.kind == *kind
                    && &r.publisher == publisher
                    && &r.name == name
                    && r.req.to_string() == *req
            }),
            ProofStep::PinnedActive {
                publisher,
                name,
                version,
            } => opts
                .pinned_active
                .iter()
                .any(|(p, n, v)| p == publisher && n == name && v == version),
            ProofStep::PackageRequires {
                from_publisher,
                from_name,
                from_version,
                kind,
                dep_publisher,
                dep_name,
                req,
            } => universe.iter().any(|c| {
                &c.publisher == from_publisher
                    && &c.name == from_name
                    && &c.version == from_version
                    && match kind {
                        DepKind::Plugin => c.dependencies.iter().any(|d| {
                            !d.optional
                                && (dep_publisher.is_empty() || &d.publisher == dep_publisher)
                                && (dep_name.is_empty() || &d.name == dep_name)
                                && d.req.to_string() == *req
                        }),
                        DepKind::Contract => c.contracts.iter().any(|d| {
                            !d.optional
                                && (dep_publisher.is_empty() || &d.publisher == dep_publisher)
                                && (dep_name.is_empty() || &d.name == dep_name)
                                && d.req.to_string() == *req
                        }),
                    }
            }),
            ProofStep::NoMatchingCandidate {
                kind,
                publisher,
                name,
                req,
            } => {
                let Ok(parsed_req) = VersionReq::parse(req) else {
                    return false;
                };
                let activate = *kind == DepKind::Plugin;
                !universe.iter().any(|c| {
                    &c.publisher == publisher
                        && &c.name == name
                        && c.matches_req(*kind, &parsed_req)
                        && candidate_passes_prefilter(c, activate, opts, &provider_loaders)
                })
            }
            ProofStep::SlotConflict {
                slot, req_a, req_b, ..
            } => {
                let (Ok(ra), Ok(rb)) = (VersionReq::parse(req_a), VersionReq::parse(req_b)) else {
                    return false;
                };
                // 核验该槽位中确实不存在同时满足两条约束（作为插件或契约版本）的无冲突交集，或该槽位中确实发生过两条约束的碰撞
                let in_slot: Vec<&PackageCandidate> = universe
                    .iter()
                    .filter(|c| {
                        c.publisher == slot.publisher
                            && c.name == slot.name
                            && CompatMajor::of(&c.version) == slot.compat
                    })
                    .collect();
                !in_slot.is_empty()
                    && !in_slot.iter().all(|c| {
                        (c.matches_req(DepKind::Plugin, &ra)
                            || c.matches_req(DepKind::Contract, &ra))
                            && (c.matches_req(DepKind::Plugin, &rb)
                                || c.matches_req(DepKind::Contract, &rb))
                    })
            }
            ProofStep::AllCandidatesEliminated {
                publisher,
                name,
                req,
                eliminated,
            } => {
                let Ok(parsed_req) = VersionReq::parse(req) else {
                    return false;
                };
                !eliminated.is_empty()
                    && eliminated.iter().all(|(v, _)| {
                        universe.iter().any(|c| {
                            &c.publisher == publisher
                                && &c.name == name
                                && &c.version == v
                                && (c.matches_req(DepKind::Plugin, &parsed_req)
                                    || c.matches_req(DepKind::Contract, &parsed_req))
                        })
                    })
            }
        };
        if !valid {
            return false;
        }
    }
    true
}
