//! `zpf-plan`：规划期版本回溯求解器（PubGrub/CDCL）、能力检查、锁文件管理与分层应用配置（05 章 & 07 章，ADR-017）。
//!
//! 运行期 `zpf-kernel` 不依赖本 crate（由 `dependency_closure` 测试锁死）。

pub mod capability;
pub mod catalog_set;
pub mod error;
pub mod lockfile;
pub mod overlay;
pub mod slot;
pub mod solver;

pub use capability::{check_capabilities_and_cycles, CapabilityCheckOptions};
pub use catalog_set::{candidate_from_catalog_entry, merge_catalogs, MergedCatalogs};
pub use error::{
    CatalogHashConflictDetail, DepKind, HashMismatchDetail, PlanError, ProofStep, Result,
    SolveFailure,
};
pub use lockfile::{compute_profile_hash, LockedPackage, Lockfile, SUPPORTED_LOCK_VERSION};
pub use overlay::{apply_overlay, load_layered_profile, merge_profile_layers, LayeredProfile};
pub use slot::{CompatMajor, Slot};
pub use solver::{
    solve, verify_proof, DepConstraint, PackageCandidate, Resolution, ResolvedPackage,
    RootRequirement, SolveOptions,
};

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};
    use std::fs;

    use proptest::prelude::*;
    use semver::{Version, VersionReq};
    use zpf_kernel::manifest::{Cardinality, LoaderKind, Provide, Require, When};
    use zpf_pack::LocalKeySigner;

    use super::*;

    fn pub_a() -> String {
        "ed25519:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa".to_string()
    }

    fn pub_b() -> String {
        "ed25519:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb".to_string()
    }

    fn mk_pkg(
        publisher: &str,
        name: &str,
        ver: &str,
        contract_ver: Option<&str>,
        deps: &[(&str, &str, bool)],
        contracts: &[(&str, &str, bool)],
    ) -> PackageCandidate {
        PackageCandidate {
            publisher: publisher.to_string(),
            name: name.to_string(),
            version: Version::parse(ver).unwrap(),
            contract_version: contract_ver.map(|v| Version::parse(v).unwrap()),
            loader: LoaderKind::Wasm,
            targets: Vec::new(),
            dependencies: deps
                .iter()
                .map(|(n, r, opt)| DepConstraint {
                    publisher: publisher.to_string(),
                    name: (*n).to_string(),
                    req: VersionReq::parse(r).unwrap(),
                    optional: *opt,
                })
                .collect(),
            contracts: contracts
                .iter()
                .map(|(n, r, opt)| DepConstraint {
                    publisher: publisher.to_string(),
                    name: (*n).to_string(),
                    req: VersionReq::parse(r).unwrap(),
                    optional: *opt,
                })
                .collect(),
            provides: Vec::new(),
            requires: Vec::new(),
            hash: Some(format!("blake3:{name}-{ver}")),
            locator: Some(format!("https://mirror.intra/{name}-{ver}.zpk")),
            local_root: None,
            manifest: None,
            yanked: false,
        }
    }

    #[test]
    fn compat_major_matches_cargo_semver_rules() {
        assert_eq!(
            CompatMajor::of(&Version::new(1, 0, 0)),
            CompatMajor::Major(1)
        );
        assert_eq!(
            CompatMajor::of(&Version::new(2, 9, 4)),
            CompatMajor::Major(2)
        );
        assert_eq!(
            CompatMajor::of(&Version::new(0, 3, 1)),
            CompatMajor::ZeroMinor(3)
        );
        assert_eq!(
            CompatMajor::of(&Version::new(0, 0, 7)),
            CompatMajor::ZeroPatch(7)
        );
    }

    #[test]
    fn solver_backtracks_on_diamond_conflict_and_supports_multi_slot_coexistence() {
        // M-1 收口验证：贪心若选 core 1.3.0 会与 plugin-b 的 `<1.2.0` 冲突，回溯器自动退回选 core 1.1.0；
        // 同时 plugin-c 需要 core ^2.0，分属 Major(2) 槽位，可与 core 1.1.0 合法共存！
        let p = pub_a();
        let universe = vec![
            mk_pkg(
                &p,
                "demo.a",
                "1.0.0",
                None,
                &[("demo.core", "^1.0", false)],
                &[],
            ),
            mk_pkg(
                &p,
                "demo.b",
                "1.0.0",
                None,
                &[("demo.core", ">=1.0.0, <1.2.0", false)],
                &[],
            ),
            mk_pkg(
                &p,
                "demo.c",
                "1.0.0",
                None,
                &[("demo.core", "^2.0", false)],
                &[],
            ),
            mk_pkg(&p, "demo.core", "1.1.0", None, &[], &[]),
            mk_pkg(&p, "demo.core", "1.3.0", None, &[], &[]),
            mk_pkg(&p, "demo.core", "2.0.1", None, &[], &[]),
        ];
        let roots = vec![
            RootRequirement::plugin(&p, "demo.a", VersionReq::parse("^1").unwrap()),
            RootRequirement::plugin(&p, "demo.b", VersionReq::parse("^1").unwrap()),
            RootRequirement::plugin(&p, "demo.c", VersionReq::parse("^1").unwrap()),
        ];

        let res = solve(&universe, &roots, &SolveOptions::default()).unwrap();
        let core_vers: Vec<String> = res
            .get(&p, "demo.core")
            .into_iter()
            .map(|r| r.candidate.version.to_string())
            .collect();
        assert_eq!(
            core_vers,
            vec!["1.1.0", "2.0.1"],
            "应回溯选中 1.1.0 并允许与 2.0.1 双主版本共存"
        );
    }

    #[test]
    fn multi_publisher_same_name_and_contract_only_dep_remain_unactivated() {
        let pa = pub_a();
        let pb = pub_b();
        let universe = vec![
            mk_pkg(&pa, "demo.spec", "1.5.0", Some("1.2.0"), &[], &[]),
            mk_pkg(
                &pa,
                "demo.worker",
                "1.0.0",
                None,
                &[],
                &[("demo.spec", "^1.2", false)],
            ),
            mk_pkg(&pb, "demo.worker", "1.0.0", None, &[], &[]),
        ];
        let roots = vec![
            RootRequirement::plugin(&pa, "demo.worker", VersionReq::parse("^1").unwrap()),
            RootRequirement::plugin(&pb, "demo.worker", VersionReq::parse("^1").unwrap()),
        ];
        let res = solve(&universe, &roots, &SolveOptions::default()).unwrap();
        assert_eq!(res.packages.len(), 3);
        let spec_pkg = res.get(&pa, "demo.spec")[0];
        assert!(
            !spec_pkg.activate,
            "仅被 [contracts] 依赖的包应保持 activate = false（Resolved 态不加载）"
        );
    }

    #[test]
    fn optional_dependency_with_missing_transitive_hard_dep_backtracks_cleanly() {
        // M1 resolve.rs 遗留边缘情形：可选依赖自身存在，但它的硬依赖缺失时，应回溯放弃该可选依赖而非整体失败
        let p = pub_a();
        let universe = vec![
            mk_pkg(
                &p,
                "demo.main",
                "1.0.0",
                None,
                &[("demo.opt", "^1", true)],
                &[],
            ),
            mk_pkg(
                &p,
                "demo.opt",
                "1.0.0",
                None,
                &[("demo.missing", "^1", false)],
                &[],
            ),
        ];
        let roots = vec![RootRequirement::plugin(
            &p,
            "demo.main",
            VersionReq::parse("^1").unwrap(),
        )];
        let res = solve(&universe, &roots, &SolveOptions::default()).unwrap();
        assert_eq!(res.packages.len(), 1);
        assert_eq!(res.packages[0].candidate.name, "demo.main");
        assert!(!res.warnings.is_empty());
    }

    #[test]
    fn conflict_derivation_chain_and_upgrade_suggestion_match_chapter_05_spec() {
        // 复现 05 章 2.3 节经典推导案例：
        // app-host 1.0.0 需要契约 core.api ^1.2
        // provider.ext 0.3.0 需要契约 core.api >=1.1.0, <1.2.0
        // provider.ext 0.4.0 需要契约 core.api ^1.2 -> 求解器应给出升级到 0.4.0 的建议！
        let p = pub_a();
        let universe = vec![
            mk_pkg(&p, "core.api", "1.1.5", Some("1.1.5"), &[], &[]),
            mk_pkg(&p, "core.api", "1.2.2", Some("1.2.2"), &[], &[]),
            mk_pkg(
                &p,
                "app.host",
                "1.0.0",
                None,
                &[],
                &[("core.api", "^1.2", false)],
            ),
            mk_pkg(
                &p,
                "provider.ext",
                "0.3.0",
                None,
                &[],
                &[("core.api", ">=1.1.0, <1.2.0", false)],
            ),
            mk_pkg(
                &p,
                "provider.ext",
                "0.4.0",
                None,
                &[],
                &[("core.api", "^1.2", false)],
            ),
        ];
        let roots = vec![
            RootRequirement::plugin(&p, "app.host", VersionReq::parse("^1.0").unwrap()),
            RootRequirement::plugin(&p, "provider.ext", VersionReq::parse("^0.3").unwrap()),
        ];

        let err = solve(&universe, &roots, &SolveOptions::default()).unwrap_err();
        let PlanError::Unsolvable(failure) = &err else {
            panic!("应返回 Unsolvable: {err}");
        };
        assert!(verify_proof(
            &universe,
            &roots,
            &SolveOptions::default(),
            failure
        ));
        let rendered = err.to_string();
        assert!(rendered.contains("core.api"), "{rendered}");
        assert!(
            rendered.contains("升级 `provider.ext` 到 0.4.0"),
            "应提示升级到 0.4.0：{rendered}"
        );
    }

    #[test]
    fn incremental_runtime_install_never_upgrades_pinned_active_plugin() {
        let p = pub_a();
        let universe = vec![
            mk_pkg(&p, "demo.running", "1.0.0", None, &[], &[]),
            mk_pkg(&p, "demo.running", "1.2.0", None, &[], &[]),
            mk_pkg(
                &p,
                "demo.addon",
                "1.0.0",
                None,
                &[("demo.running", ">=1.2.0", false)],
                &[],
            ),
        ];
        let opts = SolveOptions {
            pinned_active: vec![(p.clone(), "demo.running".into(), Version::new(1, 0, 0))],
            ..Default::default()
        };
        let roots = vec![RootRequirement::plugin(
            &p,
            "demo.addon",
            VersionReq::parse("^1").unwrap(),
        )];
        let err = solve(&universe, &roots, &opts).unwrap_err();
        let msg = err.to_string();
        assert!(
            msg.contains("1.0.0") && msg.contains("蓝绿升级"),
            "运行期增量求解冲突应拒绝擅自升级运行中插件并给出 upgrade 提示: {msg}"
        );
    }

    #[test]
    fn capability_check_gives_catalog_candidate_hints_and_lazy_cycle_advice() {
        let p = pub_a();
        let mut consumer = mk_pkg(&p, "demo.consumer", "1.0.0", None, &[], &[]);
        consumer.requires.push(Require {
            interface: "demo.rpc/call@^1".into(),
            cardinality: Cardinality::One,
            min: Some(1),
            when: When::Start,
            selector: None,
            optional: false,
        });
        let mut provider = mk_pkg(&p, "demo.provider.fast", "1.0.0", None, &[], &[]);
        provider.provides.push(Provide {
            interface: "demo.rpc/call@1.1.0".into(),
            attributes: BTreeMap::new(),
        });

        let universe = vec![consumer.clone(), provider.clone()];
        let roots = vec![RootRequirement::plugin(
            &p,
            "demo.consumer",
            VersionReq::parse("^1").unwrap(),
        )];
        // 严守 ADR-013：求解器绝不自动引入能力提供者
        let res = solve(&universe, &roots, &SolveOptions::default()).unwrap();
        assert_eq!(res.packages.len(), 1);

        // 能力检查失败时应从 universe 检索并提示 `demo.provider.fast`
        let cap_err =
            check_capabilities_and_cycles(&res, &universe, &CapabilityCheckOptions::default())
                .unwrap_err();
        assert!(
            cap_err.to_string().contains("demo.provider.fast"),
            "应提示目录中的候选提供者：{cap_err}"
        );

        // 构造双向 when = "start" 能力环，验证检测出环并给出改为 `when = "lazy"` 的建议
        let mut provider_with_back_req = provider;
        provider_with_back_req.requires.push(Require {
            interface: "demo.cb/hook@^1".into(),
            cardinality: Cardinality::One,
            min: Some(1),
            when: When::Start,
            selector: None,
            optional: false,
        });
        consumer.provides.push(Provide {
            interface: "demo.cb/hook@1.0.0".into(),
            attributes: BTreeMap::new(),
        });
        let cyc_universe = vec![consumer, provider_with_back_req];
        let cyc_roots = vec![
            RootRequirement::plugin(&p, "demo.consumer", VersionReq::parse("^1").unwrap()),
            RootRequirement::plugin(&p, "demo.provider.fast", VersionReq::parse("^1").unwrap()),
        ];
        let cyc_res = solve(&cyc_universe, &cyc_roots, &SolveOptions::default()).unwrap();
        let cyc_err = check_capabilities_and_cycles(
            &cyc_res,
            &cyc_universe,
            &CapabilityCheckOptions::default(),
        )
        .unwrap_err();
        assert!(
            cyc_err.to_string().contains("when = \"lazy\""),
            "启动环应提示改为 lazy：{cyc_err}"
        );
    }

    #[test]
    fn lockfile_roundtrip_update_preference_locked_mode_and_tamper_rejection() {
        let p = pub_a();
        let v1_universe = vec![
            mk_pkg(
                &p,
                "demo.app",
                "1.0.0",
                None,
                &[("demo.lib", "^1", false)],
                &[],
            ),
            mk_pkg(&p, "demo.lib", "1.0.0", None, &[], &[]),
        ];
        let roots = vec![RootRequirement::plugin(
            &p,
            "demo.app",
            VersionReq::parse("^1").unwrap(),
        )];
        let prof_toml = format!(
            "schema = 1\n[app]\nname = \"x\"\n[publishers.p]\nkey = {p:?}\n[plugins.\"demo.app\"]\nversion = \"^1\"\npublisher = \"p\"\n"
        );
        let prof_hash = compute_profile_hash(&prof_toml).unwrap();

        let res1 = solve(&v1_universe, &roots, &SolveOptions::default()).unwrap();
        let lock1 = Lockfile::from_resolution(prof_hash.clone(), &res1);
        let parsed_lock = Lockfile::parse(&lock1.to_toml_string()).unwrap();
        assert_eq!(lock1, parsed_lock);

        // 新版本 1.2.0 出现在目录中，但传入锁文件偏好时应保持 1.0.0（即使 1.0.0 后来被标为 yanked 也允许沿用）
        let mut lib_v1_yanked = mk_pkg(&p, "demo.lib", "1.0.0", None, &[], &[]);
        lib_v1_yanked.yanked = true;
        let v2_universe = vec![
            mk_pkg(
                &p,
                "demo.app",
                "1.0.0",
                None,
                &[("demo.lib", "^1", false)],
                &[],
            ),
            lib_v1_yanked,
            mk_pkg(&p, "demo.lib", "1.2.0", None, &[], &[]),
        ];
        let locked_opts = SolveOptions {
            locked_preferences: parsed_lock.to_preferences(),
            ..Default::default()
        };
        let res_kept = solve(&v2_universe, &roots, &locked_opts).unwrap();
        assert_eq!(
            res_kept.get(&p, "demo.lib")[0].candidate.version,
            Version::new(1, 0, 0)
        );
        parsed_lock
            .verify_locked_mode(&prof_hash, &res_kept)
            .unwrap();

        // 执行 `--update demo.lib` 解锁后，应升级到 1.2.0
        let mut update_opts = locked_opts.clone();
        update_opts.unlocked_names.insert("demo.lib".into());
        let res_updated = solve(&v2_universe, &roots, &update_opts).unwrap();
        assert_eq!(
            res_updated.get(&p, "demo.lib")[0].candidate.version,
            Version::new(1, 2, 0)
        );

        // `--locked` 模式下若解析结果变了或包哈希被篡改，必须直接失败
        assert!(parsed_lock
            .verify_locked_mode(&prof_hash, &res_updated)
            .is_err());
        let mut tampered_hashes = BTreeMap::new();
        tampered_hashes.insert(
            (p.clone(), "demo.app".into(), Version::new(1, 0, 0)),
            "blake3:demo.app-1.0.0".into(),
        );
        tampered_hashes.insert(
            (p.clone(), "demo.lib".into(), Version::new(1, 0, 0)),
            "blake3:TAMPERED".into(),
        );
        assert!(matches!(
            parsed_lock.verify_fetched_hashes(&tampered_hashes),
            Err(PlanError::HashMismatch(_))
        ));
    }

    #[test]
    fn profile_include_overlay_enforces_trust_and_grants_tightening_only() {
        let dir = tempfile::tempdir().unwrap();
        let pub_key = LocalKeySigner::ephemeral().public_key().to_string();

        let base_path = dir.path().join("base.toml");
        fs::write(
            &base_path,
            format!(
                "schema = 1\n[app]\nname = \"demo\"\n\
                 [publishers.team]\nkey = {pub_key:?}\ntrust = \"isolated\"\n\
                 [plugins.\"demo.worker\"]\nversion = \"^1\"\npublisher = \"team\"\n\
                 [grants.\"demo.worker\"]\nenv = [\"API_URL\", \"LOG_LEVEL\"]\n\
                 [grants.\"demo.worker\".fs]\nread = [\"/var/data\"]\n\
                 [grants.\"demo.worker\".process]\nspawn = false\n"
            ),
        )
        .unwrap();

        // 1. 合法收紧：trust isolated -> sandboxed，env 缩减，fs.read 收窄到子目录
        let prod_ok = dir.path().join("prod.toml");
        fs::write(
            &prod_ok,
            "include = [\"base.toml\"]\n\
             [app]\nmode = \"production\"\n\
             [publishers.team]\ntrust = \"sandboxed\"\n\
             [grants.\"demo.worker\"]\nenv = [\"LOG_LEVEL\"]\n\
             [grants.\"demo.worker\".fs]\nread = [\"/var/data/ro\"]\n",
        )
        .unwrap();
        let loaded = load_layered_profile(&prod_ok).unwrap();
        assert_eq!(
            loaded.profile.publishers["team"].trust.as_deref(),
            Some("sandboxed")
        );

        // 2. 非法放宽信任：isolated -> full 必须拒绝
        let bad_trust = dir.path().join("bad_trust.toml");
        fs::write(
            &bad_trust,
            "include = [\"base.toml\"]\n[publishers.team]\ntrust = \"full\"\n",
        )
        .unwrap();
        assert!(matches!(
            load_layered_profile(&bad_trust),
            Err(PlanError::OverlayViolation { .. })
        ));

        // 3. 非法放宽权限：开启 spawn = true 或读取 /etc 必须拒绝
        let bad_grant = dir.path().join("bad_grant.toml");
        fs::write(
            &bad_grant,
            "include = [\"base.toml\"]\n[grants.\"demo.worker\".process]\nspawn = true\n",
        )
        .unwrap();
        assert!(matches!(
            load_layered_profile(&bad_grant),
            Err(PlanError::OverlayViolation { .. })
        ));

        let bad_fs = dir.path().join("bad_fs.toml");
        fs::write(
            &bad_fs,
            "include = [\"base.toml\"]\n[grants.\"demo.worker\".fs]\nread = [\"/etc\"]\n",
        )
        .unwrap();
        assert!(matches!(
            load_layered_profile(&bad_fs),
            Err(PlanError::OverlayViolation { .. })
        ));
    }

    // --- 05 章第 7 节属性测试：随机包宇宙与依赖图 ---
    proptest! {
        #![proptest_config(ProptestConfig::with_cases(64))]
        #[test]
        fn prop_random_universe_soundness_and_verifiable_proofs(
            // 为 4 个包 `p0..p3` 生成随机版本集合与有向无环下游依赖约束
            p0_vers in prop::collection::btree_set(0u64..4, 1..=3),
            p1_vers in prop::collection::btree_set(0u64..4, 1..=3),
            p2_vers in prop::collection::btree_set(0u64..4, 1..=3),
            p3_vers in prop::collection::btree_set(0u64..4, 0..=3),
            edges in prop::collection::vec((0usize..3, 1usize..4, 0u8..4), 0..=6),
            req_p0 in 0u8..3,
            req_p1 in 0u8..3,
        ) {
            let pub_id = pub_a();
            let names = ["pkg.p0", "pkg.p1", "pkg.p2", "pkg.p3"];
            let ver_sets = [p0_vers, p1_vers, p2_vers, p3_vers];
            let req_choices = ["^1.0", ">=1.1.0, <1.3.0", ">=1.2.0", "^2.0"];

            let mut universe: Vec<PackageCandidate> = Vec::new();
            for (pkg_idx, minors) in ver_sets.iter().enumerate() {
                for &m in minors {
                    let v = if m == 3 {
                        Version::new(2, 0, 0)
                    } else {
                        Version::new(1, m, 0)
                    };
                    let mut deps = Vec::new();
                    for &(from, to, req_kind) in &edges {
                        if from == pkg_idx && to > from {
                            deps.push(DepConstraint {
                                publisher: pub_id.clone(),
                                name: names[to].to_string(),
                                req: VersionReq::parse(req_choices[(req_kind as usize + m as usize) % req_choices.len()]).unwrap(),
                                optional: false,
                            });
                        }
                    }
                    // 去重同名下游依赖，模拟真实 TOML 表键唯一性
                    let mut dedup_deps: BTreeMap<String, DepConstraint> = BTreeMap::new();
                    for d in deps {
                        dedup_deps.entry(d.name.clone()).or_insert(d);
                    }
                    universe.push(PackageCandidate {
                        publisher: pub_id.clone(),
                        name: names[pkg_idx].to_string(),
                        version: v,
                        contract_version: None,
                        loader: LoaderKind::Wasm,
                        targets: Vec::new(),
                        dependencies: dedup_deps.into_values().collect(),
                        contracts: Vec::new(),
                        provides: Vec::new(),
                        requires: Vec::new(),
                        hash: None,
                        locator: None,
                        local_root: None,
                        manifest: None,
                        yanked: false,
                    });
                }
            }

            let roots = vec![
                RootRequirement::plugin(&pub_id, names[0], VersionReq::parse(req_choices[req_p0 as usize]).unwrap()),
                RootRequirement::plugin(&pub_id, names[1], VersionReq::parse(req_choices[req_p1 as usize]).unwrap()),
            ];
            let opts = SolveOptions::default();

            match solve(&universe, &roots, &opts) {
                Ok(res) => {
                    // 性质 1：求解成功时，每个槽位至多一个版本，且所有根约束与传递依赖约束 100% 满足
                    let mut seen_slots = BTreeSet::new();
                    for rp in &res.packages {
                        prop_assert!(seen_slots.insert(rp.slot.clone()));
                    }
                    for r in &roots {
                        let matched = res.packages.iter().any(|rp| {
                            rp.activate
                                && rp.candidate.publisher == r.publisher
                                && rp.candidate.name == r.name
                                && r.req.matches(&rp.candidate.version)
                        });
                        prop_assert!(matched, "根请求未满足: {r:?}");
                    }
                    for rp in &res.packages {
                        if rp.activate {
                            for d in &rp.candidate.dependencies {
                                let matched = res.packages.iter().any(|other| {
                                    other.activate
                                        && other.candidate.publisher == d.publisher
                                        && other.candidate.name == d.name
                                        && d.req.matches(&other.candidate.version)
                                });
                                prop_assert!(matched, "传递依赖未满足: {d:?}");
                            }
                        }
                    }
                }
                Err(PlanError::Unsolvable(failure)) => {
                    // 性质 2：求解失败时，推导链中的每一步都可以被独立核验通过
                    prop_assert!(
                        verify_proof(&universe, &roots, &opts, &failure),
                        "推导链核验失败: {failure}"
                    );
                }
                Err(other) => prop_assert!(false, "意外错误: {other}"),
            }
        }
    }
}
