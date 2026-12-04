//! 依赖图：边 `A -> B` 表示 A 必须先于 B 进入 `Active`。
//!
//! 边的来源（04 章 3.1 节）：
//! 1. 硬依赖；2. 启动期（`when = "start"`）的能力依赖；3. 加载器依赖。
//!
//! `when = "lazy"` 和 `[contracts]` 不产生边。
//!
//! 依赖不满足的节点记录在 `unsatisfied` 中，它们仍然参与分层，由生命周期编排把它们标为失败。

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use crate::ids::{InterfaceId, InterfaceReq};
use crate::manifest::{LoaderKind, Manifest, When};
use crate::selector::Selector;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unsatisfied {
    pub node: usize,
    pub message: String,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum GraphError {
    #[error("依赖图存在环: {}", .0.join(" -> "))]
    Cycle(Vec<String>),
}

#[derive(Debug, Clone)]
pub struct Graph {
    names: Vec<String>,
    preds: Vec<BTreeSet<usize>>,
    succs: Vec<BTreeSet<usize>>,
    /// 必须依赖：任何一个前驱不可用，该节点就不能启动（必需的硬依赖、加载器依赖）。
    hard_preds: Vec<BTreeSet<usize>>,
    /// 必需的能力依赖：存活的提供者少于 `need` 个，该节点就不能启动。
    /// 同一能力有多个提供者时，一个提供者失败并不一定让消费者无法启动。
    groups: Vec<Vec<RequirementGroup>>,
    pub unsatisfied: Vec<Unsatisfied>,
}

#[derive(Debug, Clone)]
struct RequirementGroup {
    providers: Vec<usize>,
    need: usize,
}

type Provided<'a> = Vec<(InterfaceId, &'a BTreeMap<String, String>)>;

impl Graph {
    pub fn build(manifests: &[&Manifest]) -> Graph {
        let n = manifests.len();
        let provided: Vec<Provided<'_>> = manifests
            .iter()
            .map(|m| {
                m.provides
                    .iter()
                    .filter_map(|p| p.id().ok().map(|id| (id, &p.attributes)))
                    .collect()
            })
            .collect();
        let mut g = Graph {
            names: manifests.iter().map(|m| m.plugin.name.clone()).collect(),
            preds: vec![BTreeSet::new(); n],
            succs: vec![BTreeSet::new(); n],
            hard_preds: vec![BTreeSet::new(); n],
            groups: vec![Vec::new(); n],
            unsatisfied: Vec::new(),
        };

        for (i, m) in manifests.iter().enumerate() {
            g.add_hard_dependency_edges(i, manifests);
            g.add_requirement_edges(i, m, &provided);
            g.add_loader_edges(i, m, &provided);
        }
        g
    }

    fn add_hard_dependency_edges(&mut self, i: usize, manifests: &[&Manifest]) {
        let m = manifests[i];
        for (dep_name, spec) in &m.dependencies {
            let publisher = m.dep_publisher(spec);
            let found: Vec<usize> = (0..manifests.len())
                .filter(|&j| {
                    let p = &manifests[j].plugin;
                    j != i
                        && p.name == *dep_name
                        && p.publisher == publisher
                        && spec.req().matches(&p.version)
                })
                .collect();
            if found.is_empty() {
                if !spec.optional() {
                    self.unsatisfied.push(Unsatisfied {
                        node: i,
                        message: format!("硬依赖 `{dep_name}`（{}）不在应用中", spec.req()),
                    });
                }
                continue;
            }
            for j in found {
                self.add_edge(j, i);
                if !spec.optional() {
                    self.hard_preds[i].insert(j);
                }
            }
        }
    }

    fn add_requirement_edges(&mut self, i: usize, m: &Manifest, provided: &[Provided<'_>]) {
        for r in &m.requires {
            if r.when != When::Start {
                continue;
            }
            let Ok(req) = r.req() else { continue };
            let selector = match Selector::parse(r.selector.as_deref().unwrap_or("")) {
                Ok(selector) => selector,
                Err(e) => {
                    self.unsatisfied.push(Unsatisfied {
                        node: i,
                        message: format!("能力依赖 `{req}` 的选择器无效: {e}"),
                    });
                    continue;
                }
            };
            let providers: Vec<usize> = (0..provided.len())
                .filter(|&j| {
                    j != i
                        && provided[j].iter().any(|(id, attrs)| {
                            req.matches(id) && selector.matches(&self.names[j], attrs)
                        })
                })
                .collect();
            for &j in &providers {
                self.add_edge(j, i);
            }
            let need = r.effective_min() as usize;
            if !r.optional && need > 0 {
                self.groups[i].push(RequirementGroup {
                    providers: providers.clone(),
                    need,
                });
            }
            if providers.len() < need && !r.optional {
                let hints: Vec<String> = (0..provided.len())
                    .filter(|&j| {
                        j != i
                            && !providers.contains(&j)
                            && provided[j].iter().any(|(id, _)| {
                                id.package == req.package && id.interface == req.interface
                            })
                    })
                    .map(|j| self.names[j].clone())
                    .collect();
                let hint = if hints.is_empty() {
                    String::new()
                } else {
                    format!(
                        "；提示: 已列出的插件 {} 提供了同名接口，但版本不匹配",
                        hints.join(", ")
                    )
                };
                self.unsatisfied.push(Unsatisfied {
                    node: i,
                    message: format!(
                        "能力依赖 `{req}` 的提供者不足（需要 {need} 个，实际 {} 个）{hint}",
                        providers.len()
                    ),
                });
            }
        }
    }

    fn add_loader_edges(&mut self, i: usize, m: &Manifest, provided: &[Provided<'_>]) {
        if !matches!(
            m.runtime.loader,
            LoaderKind::Wasm | LoaderKind::Js | LoaderKind::Proc | LoaderKind::Exec
        ) {
            return;
        }
        let kind = m.runtime.loader.as_str();
        let loader_req = InterfaceReq::parse("zpf.kernel/loader@^1").expect("常量接口标识必须合法");
        let loaders: Vec<usize> = (0..provided.len())
            .filter(|&j| {
                j != i
                    && provided[j].iter().any(|(id, attrs)| {
                        loader_req.matches(id)
                            && attrs.get("kind").map(String::as_str) == Some(kind)
                    })
            })
            .collect();
        if loaders.is_empty() {
            self.unsatisfied.push(Unsatisfied {
                node: i,
                message: format!("找不到 kind = {kind} 的加载器"),
            });
            return;
        }
        for j in loaders {
            self.add_edge(j, i);
            self.hard_preds[i].insert(j);
        }
    }

    /// 加一条启动顺序边（`from` 先于 `to`）。是否必须依赖由 `hard_preds` / `groups` 另外记录。
    fn add_edge(&mut self, from: usize, to: usize) {
        self.succs[from].insert(to);
        self.preds[to].insert(from);
    }

    pub fn len(&self) -> usize {
        self.names.len()
    }

    pub fn is_empty(&self) -> bool {
        self.names.is_empty()
    }

    pub fn name(&self, node: usize) -> &str {
        &self.names[node]
    }

    pub fn predecessors(&self, node: usize) -> &BTreeSet<usize> {
        &self.preds[node]
    }

    /// 拓扑分层：同一层可以并行启动。层内和层间的顺序都是确定的（按节点序号）。
    /// 停止时把结果逆序即可。
    pub fn layers(&self) -> Result<Vec<Vec<usize>>, GraphError> {
        let n = self.len();
        let mut indegree: Vec<usize> = self.preds.iter().map(BTreeSet::len).collect();
        let mut current: Vec<usize> = (0..n).filter(|&i| indegree[i] == 0).collect();
        let mut layers = Vec::new();
        let mut done = 0;
        while !current.is_empty() {
            done += current.len();
            let mut next = Vec::new();
            for &i in &current {
                for &s in &self.succs[i] {
                    indegree[s] -= 1;
                    if indegree[s] == 0 {
                        next.push(s);
                    }
                }
            }
            next.sort_unstable();
            layers.push(std::mem::replace(&mut current, next));
        }
        if done < n {
            return Err(GraphError::Cycle(self.find_cycle(&indegree)));
        }
        Ok(layers)
    }

    /// 某节点失败时，所有（传递）依赖它的下游节点。
    pub fn downstream(&self, node: usize) -> BTreeSet<usize> {
        let mut seen = BTreeSet::new();
        let mut queue = VecDeque::from([node]);
        while let Some(i) = queue.pop_front() {
            for &s in &self.succs[i] {
                if seen.insert(s) {
                    queue.push_back(s);
                }
            }
        }
        seen
    }

    /// 判断 `node` 能否启动。`unavailable` 是已经失败或被跳过的节点。
    /// 不能启动时返回导致它被阻塞的那个上游节点。
    ///
    /// - 必须依赖（必需的硬依赖、加载器）：前驱不可用就阻塞；
    /// - 必需的能力依赖：存活的提供者少于 `min` 个才阻塞，所以另一个提供者还在时消费者照常启动；
    /// - 可选依赖、可选的能力依赖永远不阻塞（04 章 3.2 节）。
    ///
    /// 所有前驱都在更早的层里，按层启动并把被跳过的节点也并入 `unavailable`，
    /// 逐节点的一步判断就等价于沿依赖链的传递闭包。
    pub fn blocked_by(&self, node: usize, unavailable: &BTreeSet<usize>) -> Option<usize> {
        if let Some(&p) = self.hard_preds[node]
            .iter()
            .find(|p| unavailable.contains(p))
        {
            return Some(p);
        }
        for group in &self.groups[node] {
            let alive = group
                .providers
                .iter()
                .filter(|p| !unavailable.contains(p))
                .count();
            if alive < group.need {
                return group
                    .providers
                    .iter()
                    .copied()
                    .find(|p| unavailable.contains(p));
            }
        }
        None
    }

    /// 判断是否存在尚未失败的下游节点对 `node` 声明了必须的硬依赖（或加载器依赖）。
    /// 硬依赖要求上游在下游启动前已进入 `Active`，不能延迟激活。
    pub fn has_live_hard_dependents(&self, node: usize, unavailable: &BTreeSet<usize>) -> bool {
        self.succs[node]
            .iter()
            .any(|&s| !unavailable.contains(&s) && self.hard_preds[s].contains(&node))
    }

    /// Kahn 算法结束后，`indegree > 0` 的节点都至少有一个同样未处理的前驱。
    /// 沿前驱一直走，必然会回到走过的节点，这一段就是环。
    fn find_cycle(&self, indegree: &[usize]) -> Vec<String> {
        let Some(start) = (0..self.len()).find(|&i| indegree[i] > 0) else {
            return Vec::new();
        };
        let mut order: Vec<usize> = Vec::new();
        let mut position: BTreeMap<usize, usize> = BTreeMap::new();
        let mut current = start;
        loop {
            if let Some(&p) = position.get(&current) {
                let mut cycle: Vec<usize> = order[p..].to_vec();
                cycle.reverse(); // 前驱方向反过来，才是“被依赖者在前”的执行顺序
                cycle.push(cycle[0]);
                return cycle.into_iter().map(|i| self.names[i].clone()).collect();
            }
            position.insert(current, order.len());
            order.push(current);
            match self.preds[current].iter().find(|&&p| indegree[p] > 0) {
                Some(&p) => current = p,
                None => return order.into_iter().map(|i| self.names[i].clone()).collect(),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::manifest::Manifest;
    use crate::testutil::manifest_toml;

    fn plugin(name: &str, extra: &str) -> Manifest {
        Manifest::parse(&manifest_toml(name, "1.0.0", extra), "t.toml").unwrap()
    }

    fn graph_of(ms: &[Manifest]) -> Graph {
        let refs: Vec<&Manifest> = ms.iter().collect();
        Graph::build(&refs)
    }

    const PROVIDES_A: &str = "[[provides]]\ninterface = \"test.a/svc@1.0.0\"";
    const REQUIRES_A: &str =
        "[contracts]\n\"test.a\" = \"^1\"\n[[requires]]\ninterface = \"test.a/svc@^1\"";

    #[test]
    fn independent_plugins_share_one_layer() {
        let g = graph_of(&[
            plugin("test.a", ""),
            plugin("test.b", ""),
            plugin("test.c", ""),
        ]);
        assert_eq!(g.layers().unwrap(), vec![vec![0, 1, 2]]);
        assert!(g.unsatisfied.is_empty());
    }

    #[test]
    fn hard_dependency_creates_an_edge() {
        let g = graph_of(&[
            plugin("test.b", "[dependencies]\n\"test.a\" = \"^1\""),
            plugin("test.a", ""),
        ]);
        assert_eq!(g.layers().unwrap(), vec![vec![1], vec![0]]);
    }

    #[test]
    fn missing_hard_dependency_is_unsatisfied_unless_optional() {
        let g = graph_of(&[plugin("test.b", "[dependencies]\n\"test.a\" = \"^1\"")]);
        assert_eq!(g.unsatisfied.len(), 1);
        assert_eq!(g.unsatisfied[0].node, 0);
        assert!(g.unsatisfied[0].message.contains("test.a"));

        let g = graph_of(&[plugin(
            "test.b",
            "[dependencies]\n\"test.a\" = { version = \"^1\", optional = true }",
        )]);
        assert!(g.unsatisfied.is_empty());
    }

    #[test]
    fn start_requirement_creates_an_edge_from_provider() {
        let g = graph_of(&[plugin("test.b", REQUIRES_A), plugin("test.a", PROVIDES_A)]);
        assert_eq!(g.layers().unwrap(), vec![vec![1], vec![0]]);
        assert!(g.unsatisfied.is_empty());
    }

    #[test]
    fn lazy_requirement_creates_no_edge() {
        let lazy = REQUIRES_A.replace(
            "interface = \"test.a/svc@^1\"",
            "interface = \"test.a/svc@^1\"\nwhen = \"lazy\"",
        );
        let g = graph_of(&[plugin("test.b", &lazy), plugin("test.a", PROVIDES_A)]);
        assert_eq!(g.layers().unwrap(), vec![vec![0, 1]]);
    }

    #[test]
    fn many_requirement_connects_every_provider() {
        use crate::testutil::{fp, fp2};
        // 两个发布者各自发布一个同名插件 test.a，都提供 test.a/svc@1.0.0
        let a1 = plugin("test.a", PROVIDES_A);
        let a2_text = manifest_toml("test.a", "1.0.0", PROVIDES_A).replace(&fp(), &fp2());
        let a2 = Manifest::parse(&a2_text, "a2.toml").unwrap();
        let many = "[contracts]\n\"test.a\" = \"^1\"\n[[requires]]\ninterface = \"test.a/svc@^1\"\ncardinality = \"many\"\nmin = 2";
        let b = plugin("test.b", many);
        let g = graph_of(&[b, a1, a2]);
        assert!(g.unsatisfied.is_empty(), "{:?}", g.unsatisfied);
        assert_eq!(g.layers().unwrap(), vec![vec![1, 2], vec![0]]);
        assert_eq!(g.predecessors(0).len(), 2);
    }

    #[test]
    fn unsatisfied_requirement_reports_hint_for_other_versions() {
        let provider_v2 = "[[provides]]\ninterface = \"test.a/svc@2.0.0\"";
        let g = graph_of(&[plugin("test.b", REQUIRES_A), plugin("test.a", provider_v2)]);
        assert_eq!(g.unsatisfied.len(), 1);
        let msg = &g.unsatisfied[0].message;
        assert!(msg.contains("test.a/svc"), "{msg}");
        assert!(msg.contains("提示"), "{msg}");
        assert!(msg.contains("test.a"), "{msg}");
    }

    #[test]
    fn optional_or_zero_min_requirement_is_never_unsatisfied() {
        let optional = REQUIRES_A.to_string() + "\noptional = true";
        let g = graph_of(&[plugin("test.b", &optional)]);
        assert!(g.unsatisfied.is_empty());

        let many = "[contracts]\n\"test.a\" = \"^1\"\n[[requires]]\ninterface = \"test.a/svc@^1\"\ncardinality = \"many\"";
        let g = graph_of(&[plugin("test.b", many)]);
        assert!(g.unsatisfied.is_empty());
    }

    #[test]
    fn non_native_loader_needs_a_matching_loader_provider() {
        let wasm = manifest_toml("test.w", "1.0.0", "")
            .replace("loader = \"native\"", "loader = \"wasm\"");
        let w = Manifest::parse(&wasm, "w.toml").unwrap();

        let g = graph_of(std::slice::from_ref(&w));
        assert_eq!(g.unsatisfied.len(), 1);
        assert!(g.unsatisfied[0].message.contains("wasm"));

        let loader = plugin(
            "zpf.loader.wasm",
            "[[provides]]\ninterface = \"zpf.kernel/loader@1.0.0\"\nattributes = { kind = \"wasm\" }",
        );
        let g = graph_of(&[w.clone(), loader]);
        assert!(g.unsatisfied.is_empty());
        assert_eq!(g.layers().unwrap(), vec![vec![1], vec![0]]);

        let wrong_kind = plugin(
            "zpf.loader.js",
            "[[provides]]\ninterface = \"zpf.kernel/loader@1.0.0\"\nattributes = { kind = \"js\" }",
        );
        let g = graph_of(&[w, wrong_kind]);
        assert_eq!(g.unsatisfied.len(), 1);
    }

    #[test]
    fn native_and_contract_only_loaders_need_no_provider() {
        let none = manifest_toml("test.n", "1.0.0", "")
            .replace("loader = \"native\"", "loader = \"none\"");
        let m = Manifest::parse(&none, "n.toml").unwrap();
        let g = graph_of(&[m, plugin("test.x", "")]);
        assert!(g.unsatisfied.is_empty());
    }

    #[test]
    fn cycle_is_detected_with_a_path() {
        let a = plugin(
            "test.a",
            "[[provides]]\ninterface = \"test.a/svc@1.0.0\"\n[contracts]\n\"test.b\" = \"^1\"\n[[requires]]\ninterface = \"test.b/svc@^1\"",
        );
        let b = plugin(
            "test.b",
            "[[provides]]\ninterface = \"test.b/svc@1.0.0\"\n[contracts]\n\"test.a\" = \"^1\"\n[[requires]]\ninterface = \"test.a/svc@^1\"",
        );
        let g = graph_of(&[a, b]);
        let GraphError::Cycle(path) = g.layers().unwrap_err();
        assert!(path.len() >= 3, "{path:?}");
        assert_eq!(path.first(), path.last());
        assert!(path.contains(&"test.a".to_string()));
        assert!(path.contains(&"test.b".to_string()));
    }

    #[test]
    fn cycle_path_excludes_non_cycle_downstream_nodes() {
        let a = plugin(
            "test.a",
            "[[provides]]\ninterface = \"test.a/svc@1.0.0\"\n[contracts]\n\"test.b\" = \"^1\"\n[[requires]]\ninterface = \"test.b/svc@^1\"",
        );
        let b = plugin(
            "test.b",
            "[[provides]]\ninterface = \"test.b/svc@1.0.0\"\n[contracts]\n\"test.a\" = \"^1\"\n[[requires]]\ninterface = \"test.a/svc@^1\"",
        );
        // c 硬依赖 a，挂在环的下游，但自己不在环上
        let c = plugin("test.c", "[dependencies]\n\"test.a\" = \"^1\"");
        let g = graph_of(&[a, b, c]);
        let GraphError::Cycle(path) = g.layers().unwrap_err();
        assert_eq!(path.first(), path.last());
        assert!(path.contains(&"test.a".to_string()), "{path:?}");
        assert!(path.contains(&"test.b".to_string()), "{path:?}");
        assert!(!path.contains(&"test.c".to_string()), "{path:?}");
    }

    #[test]
    fn lazy_edge_breaks_a_cycle() {
        let a = plugin(
            "test.a",
            "[[provides]]\ninterface = \"test.a/svc@1.0.0\"\n[contracts]\n\"test.b\" = \"^1\"\n[[requires]]\ninterface = \"test.b/svc@^1\"\nwhen = \"lazy\"",
        );
        let b = plugin(
            "test.b",
            "[[provides]]\ninterface = \"test.b/svc@1.0.0\"\n[contracts]\n\"test.a\" = \"^1\"\n[[requires]]\ninterface = \"test.a/svc@^1\"",
        );
        let g = graph_of(&[a, b]);
        assert_eq!(g.layers().unwrap(), vec![vec![0], vec![1]]);
    }

    #[test]
    fn downstream_is_transitive_and_excludes_unrelated_nodes() {
        // c -> b -> a（a 最先启动），d 无关
        let g = graph_of(&[
            plugin("test.a", ""),
            plugin("test.b", "[dependencies]\n\"test.a\" = \"^1\""),
            plugin("test.c", "[dependencies]\n\"test.b\" = \"^1\""),
            plugin("test.d", ""),
        ]);
        let down: Vec<usize> = g.downstream(0).into_iter().collect();
        assert_eq!(down, vec![1, 2]);
        assert!(g.downstream(3).is_empty());
        assert_eq!(g.downstream(2).len(), 0);
    }

    #[test]
    fn predecessors_and_names_are_exposed() {
        let g = graph_of(&[
            plugin("test.a", ""),
            plugin("test.b", "[dependencies]\n\"test.a\" = \"^1\""),
        ]);
        assert_eq!(g.len(), 2);
        assert_eq!(g.name(1), "test.b");
        assert!(g.predecessors(1).contains(&0));
    }

    const PROVIDES_A_OPENAI: &str =
        "[[provides]]\ninterface = \"test.a/svc@1.0.0\"\nattributes = { vendor = \"openai\" }";

    fn requires_a_with(extra_fields: &str) -> String {
        format!(
            "[contracts]\n\"test.a\" = \"^1\"\n[[requires]]\ninterface = \"test.a/svc@^1\"\n{extra_fields}"
        )
    }

    #[test]
    fn selector_must_match_provider_attributes_to_create_an_edge() {
        let requires = requires_a_with("selector = \"vendor=claude\"");
        let g = graph_of(&[
            plugin("test.b", &requires),
            plugin("test.a", PROVIDES_A_OPENAI),
        ]);
        assert_eq!(
            g.layers().unwrap(),
            vec![vec![0, 1]],
            "选择器不匹配，不连边"
        );
        assert_eq!(g.unsatisfied.len(), 1);
        assert!(g.unsatisfied[0].message.contains("提供者不足"));

        let requires = requires_a_with("selector = \"vendor=openai\"");
        let g = graph_of(&[
            plugin("test.b", &requires),
            plugin("test.a", PROVIDES_A_OPENAI),
        ]);
        assert_eq!(g.layers().unwrap(), vec![vec![1], vec![0]]);
        assert!(g.unsatisfied.is_empty());
    }

    #[test]
    fn selector_can_pin_a_provider_by_plugin_name() {
        // 两个不同名的插件通过 [contracts] 实现同一个契约包 test.a 的接口
        let implements_a = format!("[contracts]\n\"test.a\" = \"^1\"\n{PROVIDES_A}");
        let requires = requires_a_with("selector = \"zpf.provider=test.a2\"");
        let g = graph_of(&[
            plugin("test.b", &requires),
            plugin("test.a1", &implements_a),
            plugin("test.a2", &implements_a),
        ]);
        // 只有 test.a2（下标 2）连边
        assert_eq!(
            g.predecessors(0).iter().copied().collect::<Vec<_>>(),
            vec![2]
        );
    }

    fn blocked(g: &Graph, node: usize, unavailable: &[usize]) -> Option<usize> {
        g.blocked_by(node, &unavailable.iter().copied().collect())
    }

    #[test]
    fn hard_dependency_blocks_but_optional_one_does_not() {
        let g = graph_of(&[
            plugin("test.a", ""),
            plugin(
                "test.b",
                "[dependencies]\n\"test.a\" = { version = \"^1\", optional = true }",
            ),
            plugin("test.c", "[dependencies]\n\"test.a\" = \"^1\""),
        ]);
        assert_eq!(g.downstream(0).len(), 2, "downstream 包含全部下游");
        assert_eq!(blocked(&g, 1, &[0]), None, "可选依赖方不受影响");
        assert_eq!(blocked(&g, 2, &[0]), Some(0));
        assert_eq!(blocked(&g, 2, &[]), None);
    }

    #[test]
    fn blocking_propagates_when_skipped_nodes_are_added_to_unavailable() {
        let g = graph_of(&[
            plugin("test.a", ""),
            plugin("test.b", "[dependencies]\n\"test.a\" = \"^1\""),
            plugin("test.c", "[dependencies]\n\"test.b\" = \"^1\""),
        ]);
        assert_eq!(blocked(&g, 1, &[0]), Some(0));
        assert_eq!(blocked(&g, 2, &[0, 1]), Some(1));
    }

    #[test]
    fn an_edge_that_is_both_required_and_optional_is_required() {
        // test.b 同时通过必需的硬依赖和可选的能力依赖指向 test.a
        let extra = "[dependencies]\n\"test.a\" = \"^1\"\n[[requires]]\ninterface = \"test.a/svc@^1\"\noptional = true";
        let g = graph_of(&[plugin("test.a", PROVIDES_A), plugin("test.b", extra)]);
        assert_eq!(blocked(&g, 1, &[0]), Some(0));
    }

    #[test]
    fn optional_requirement_alone_does_not_block_downstream() {
        let extra = "[contracts]\n\"test.a\" = \"^1\"\n[[requires]]\ninterface = \"test.a/svc@^1\"\noptional = true";
        let g = graph_of(&[plugin("test.a", PROVIDES_A), plugin("test.b", extra)]);
        assert_eq!(blocked(&g, 1, &[0]), None);
        assert_eq!(g.downstream(0).len(), 1, "但启动顺序仍然先 a 后 b");
    }

    const REQUIRES_A_MIN2: &str = "[contracts]\n\"test.a\" = \"^1\"\n[[requires]]\ninterface = \"test.a/svc@^1\"\ncardinality = \"many\"\nmin = 2";

    fn two_providers_and_a_consumer(consumer_extra: &str) -> Graph {
        let implements_a = format!("[contracts]\n\"test.a\" = \"^1\"\n{PROVIDES_A}");
        graph_of(&[
            plugin("test.a1", &implements_a),
            plugin("test.a2", &implements_a),
            plugin("test.c", consumer_extra),
        ])
    }

    #[test]
    fn one_of_two_providers_failing_does_not_block_a_consumer_that_needs_one() {
        let g = two_providers_and_a_consumer(REQUIRES_A);
        assert_eq!(blocked(&g, 2, &[0]), None, "还有 a2 可用");
        assert_eq!(blocked(&g, 2, &[1]), None, "还有 a1 可用");
        assert!(blocked(&g, 2, &[0, 1]).is_some(), "两个都不可用才阻塞");
    }

    #[test]
    fn min_decides_how_many_live_providers_are_needed() {
        let g = two_providers_and_a_consumer(REQUIRES_A_MIN2);
        assert_eq!(blocked(&g, 2, &[]), None);
        assert_eq!(blocked(&g, 2, &[0]), Some(0), "min = 2，少一个就阻塞");
    }
}
