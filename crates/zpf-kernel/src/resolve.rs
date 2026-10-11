//! 版本选择：从应用配置列出的插件出发，加上它们的硬依赖。
//!
//! M1 约束：每个插件只允许一个版本（多版本共存与 PubGrub 在 M4）；
//! 不自动引入能力依赖的提供者（ADR-013）；不自动引入契约依赖（M2）。
//!
//! 已知限制：可选依赖本身存在、但它自己的非可选依赖缺失时，整个 `resolve` 仍返回 `NotFound`，
//! 而不是只放弃这个可选依赖。可选依赖的“版本冲突”已经按设计被忽略，这一种情形留待 M4 的 PubGrub。

use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;

use semver::{Version, VersionReq};

use crate::manifest::Manifest;
use crate::profile::PluginRequest;
use crate::source::DirSource;

#[derive(Debug, Clone)]
pub struct ResolvedPlugin {
    /// 包根目录；静态链接的插件没有目录，为 `None`
    pub root: Option<PathBuf>,
    pub manifest: Manifest,
    /// 来自应用配置的启动配置
    pub config: Option<toml::Table>,
    pub loader_override: Option<String>,
    /// 是否由应用配置的 `[plugins]` 显式列出（否则是作为硬依赖被引入）
    pub explicit: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum ResolveError {
    #[error("找不到插件 `{name}`（发布者 {publisher}）满足 `{req}` 的版本；已有版本: {available}{invalid_hint}")]
    NotFound {
        name: String,
        publisher: String,
        req: VersionReq,
        available: String,
        /// 来源中存在无效清单时的提示（可能掩盖了真实原因）；没有则为空字符串
        invalid_hint: String,
    },
    #[error("版本冲突: 插件 `{name}` 已选定 {chosen}，但 {required_by} 要求 `{req}`；M1 每个插件只允许一个版本")]
    Conflict {
        name: String,
        chosen: Version,
        req: VersionReq,
        required_by: String,
    },
}

struct Want {
    name: String,
    publisher: String,
    req: VersionReq,
    required_by: String,
    optional: bool,
    explicit: bool,
    config: Option<toml::Table>,
    loader_override: Option<String>,
}

/// 结果按（发布者，名称）排序，保证确定性。
pub fn resolve(
    requests: &[PluginRequest],
    sources: &[DirSource],
) -> Result<Vec<ResolvedPlugin>, ResolveError> {
    let mut chosen: BTreeMap<(String, String), ResolvedPlugin> = BTreeMap::new();
    let mut queue: VecDeque<Want> = requests
        .iter()
        .map(|r| Want {
            name: r.name.clone(),
            publisher: r.publisher.clone(),
            req: r.req.clone(),
            required_by: "应用配置".to_string(),
            optional: false,
            explicit: true,
            config: r.config.clone(),
            loader_override: r.loader_override.clone(),
        })
        .collect();

    while let Some(want) = queue.pop_front() {
        let key = (want.publisher.clone(), want.name.clone());
        if let Some(existing) = chosen.get(&key) {
            if !want.req.matches(&existing.manifest.plugin.version) {
                if want.optional {
                    tracing::warn!(
                        "可选依赖无法满足，已忽略: 插件 `{}` 已选定 {}，但 {} 要求 `{}`",
                        want.name,
                        existing.manifest.plugin.version,
                        want.required_by,
                        want.req
                    );
                    continue;
                }
                return Err(ResolveError::Conflict {
                    name: want.name,
                    chosen: existing.manifest.plugin.version.clone(),
                    req: want.req,
                    required_by: want.required_by,
                });
            }
            continue;
        }

        let Some(best) = pick_best(sources, &want) else {
            if want.optional {
                continue;
            }
            return Err(ResolveError::NotFound {
                available: available_versions(sources, &want),
                invalid_hint: invalid_hint(sources),
                name: want.name,
                publisher: want.publisher,
                req: want.req,
            });
        };

        let who = best.manifest.identity().to_string();
        for (dep_name, spec) in &best.manifest.dependencies {
            queue.push_back(Want {
                name: dep_name.clone(),
                publisher: best.manifest.dep_publisher(spec),
                req: spec.req().clone(),
                required_by: who.clone(),
                optional: spec.optional(),
                explicit: false,
                config: None,
                loader_override: None,
            });
        }
        chosen.insert(
            key,
            ResolvedPlugin {
                root: best.root.clone(),
                manifest: best.manifest.clone(),
                config: want.config,
                loader_override: want.loader_override,
                explicit: want.explicit,
            },
        );
    }
    Ok(chosen.into_values().collect())
}

/// 版本最高者胜出；版本相同时，排在前面的来源胜出。
fn pick_best<'a>(sources: &'a [DirSource], want: &Want) -> Option<&'a crate::source::Candidate> {
    let mut best: Option<&crate::source::Candidate> = None;
    for c in sources.iter().flat_map(|s| s.candidates.iter()) {
        let m = &c.manifest.plugin;
        if m.name != want.name || m.publisher != want.publisher || !want.req.matches(&m.version) {
            continue;
        }
        if best.is_some_and(|b| m.version <= b.manifest.plugin.version) {
            continue;
        }
        best = Some(c);
    }
    best
}

/// 汇总所有来源中的无效清单（最多列 5 个），没有则返回空字符串。
fn invalid_hint(sources: &[DirSource]) -> String {
    const MAX_LISTED: usize = 5;
    let invalid: Vec<String> = sources
        .iter()
        .flat_map(|s| s.invalid.iter())
        .map(|e| e.to_string())
        .collect();
    if invalid.is_empty() {
        return String::new();
    }
    let listed = invalid
        .iter()
        .take(MAX_LISTED)
        .cloned()
        .collect::<Vec<_>>()
        .join("; ");
    let more = if invalid.len() > MAX_LISTED {
        " 等"
    } else {
        ""
    };
    format!(
        "；提示: 来源中有 {} 个无效清单: {listed}{more}",
        invalid.len()
    )
}

fn available_versions(sources: &[DirSource], want: &Want) -> String {
    let mut versions: Vec<String> = sources
        .iter()
        .flat_map(|s| s.candidates.iter())
        .filter(|c| {
            c.manifest.plugin.name == want.name && c.manifest.plugin.publisher == want.publisher
        })
        .map(|c| c.manifest.plugin.version.to_string())
        .collect();
    versions.sort();
    versions.dedup();
    if versions.is_empty() {
        "无".to_string()
    } else {
        versions.join(", ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{fp, manifest_toml, write_plugin};
    use semver::VersionReq;

    fn request(name: &str, req: &str) -> PluginRequest {
        PluginRequest {
            name: name.into(),
            short_fp: None,
            publisher: fp(),
            req: VersionReq::parse(req).unwrap(),
            config: None,
            loader_override: None,
        }
    }

    fn resolved_versions(r: &[ResolvedPlugin]) -> Vec<(String, String)> {
        r.iter()
            .map(|p| {
                (
                    p.manifest.plugin.name.clone(),
                    p.manifest.plugin.version.to_string(),
                )
            })
            .collect()
    }

    #[test]
    fn picks_highest_matching_version() {
        let dir = tempfile::tempdir().unwrap();
        write_plugin(dir.path(), "a1", "test.a", "1.0.0", "");
        write_plugin(dir.path(), "a2", "test.a", "1.4.0", "");
        write_plugin(dir.path(), "a3", "test.a", "2.0.0", "");
        let src = DirSource::scan(dir.path()).unwrap();
        let r = resolve(&[request("test.a", "^1")], &[src]).unwrap();
        assert_eq!(
            resolved_versions(&r),
            vec![("test.a".into(), "1.4.0".into())]
        );
        assert!(r[0].explicit);
    }

    #[test]
    fn includes_hard_dependencies_automatically() {
        let dir = tempfile::tempdir().unwrap();
        write_plugin(
            dir.path(),
            "a",
            "test.a",
            "1.0.0",
            "[dependencies]\n\"test.b\" = \"^1\"",
        );
        write_plugin(dir.path(), "b1", "test.b", "1.0.0", "");
        write_plugin(dir.path(), "b2", "test.b", "1.2.0", "");
        write_plugin(dir.path(), "b3", "test.b", "2.0.0", "");
        let src = DirSource::scan(dir.path()).unwrap();
        let r = resolve(&[request("test.a", "^1")], &[src]).unwrap();
        assert_eq!(
            resolved_versions(&r),
            vec![
                ("test.a".into(), "1.0.0".into()),
                ("test.b".into(), "1.2.0".into())
            ]
        );
        assert!(r[0].explicit);
        assert!(!r[1].explicit);
    }

    #[test]
    fn transitive_dependencies_are_included() {
        let dir = tempfile::tempdir().unwrap();
        write_plugin(
            dir.path(),
            "a",
            "test.a",
            "1.0.0",
            "[dependencies]\n\"test.b\" = \"^1\"",
        );
        write_plugin(
            dir.path(),
            "b",
            "test.b",
            "1.0.0",
            "[dependencies]\n\"test.c\" = \"^1\"",
        );
        write_plugin(dir.path(), "c", "test.c", "1.0.0", "");
        let src = DirSource::scan(dir.path()).unwrap();
        let r = resolve(&[request("test.a", "^1")], &[src]).unwrap();
        assert_eq!(r.len(), 3);
    }

    #[test]
    fn explicit_config_is_preserved() {
        let dir = tempfile::tempdir().unwrap();
        write_plugin(dir.path(), "a", "test.a", "1.0.0", "");
        let src = DirSource::scan(dir.path()).unwrap();
        let mut req = request("test.a", "^1");
        let mut cfg = toml::Table::new();
        cfg.insert("k".into(), toml::Value::Integer(1));
        req.config = Some(cfg);
        let r = resolve(&[req], &[src]).unwrap();
        assert_eq!(r[0].config.as_ref().unwrap()["k"].as_integer(), Some(1));
    }

    #[test]
    fn missing_plugin_reports_available_versions() {
        let dir = tempfile::tempdir().unwrap();
        write_plugin(dir.path(), "a", "test.a", "2.0.0", "");
        let src = DirSource::scan(dir.path()).unwrap();
        let err = resolve(&[request("test.a", "^1")], &[src]).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("test.a"), "{msg}");
        assert!(msg.contains("2.0.0"), "{msg}");
    }

    #[test]
    fn missing_optional_dependency_is_skipped() {
        let dir = tempfile::tempdir().unwrap();
        write_plugin(
            dir.path(),
            "a",
            "test.a",
            "1.0.0",
            "[dependencies]\n\"test.b\" = { version = \"^1\", optional = true }",
        );
        let src = DirSource::scan(dir.path()).unwrap();
        let r = resolve(&[request("test.a", "^1")], &[src]).unwrap();
        assert_eq!(r.len(), 1);
    }

    #[test]
    fn missing_required_dependency_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        write_plugin(
            dir.path(),
            "a",
            "test.a",
            "1.0.0",
            "[dependencies]\n\"test.b\" = \"^1\"",
        );
        let src = DirSource::scan(dir.path()).unwrap();
        let err = resolve(&[request("test.a", "^1")], &[src]).unwrap_err();
        assert!(matches!(err, ResolveError::NotFound { .. }));
    }

    #[test]
    fn conflicting_version_requirements_are_reported() {
        let dir = tempfile::tempdir().unwrap();
        write_plugin(
            dir.path(),
            "a",
            "test.a",
            "1.0.0",
            "[dependencies]\n\"test.b\" = \">=2\"",
        );
        write_plugin(dir.path(), "b1", "test.b", "1.0.0", "");
        write_plugin(dir.path(), "b2", "test.b", "2.0.0", "");
        let src = DirSource::scan(dir.path()).unwrap();
        // 显式要求 b ^1，随后 a 的硬依赖要求 >=2：M1 每个插件只允许一个版本，必须报冲突
        let err = resolve(&[request("test.b", "^1"), request("test.a", "^1")], &[src]).unwrap_err();
        assert!(matches!(err, ResolveError::Conflict { .. }), "{err}");
    }

    #[test]
    fn optional_dependency_conflict_does_not_fail_resolution() {
        let dir = tempfile::tempdir().unwrap();
        write_plugin(
            dir.path(),
            "a",
            "test.a",
            "1.0.0",
            "[dependencies]\n\"test.b\" = { version = \">=2\", optional = true }",
        );
        write_plugin(dir.path(), "b1", "test.b", "1.2.0", "");
        write_plugin(dir.path(), "b2", "test.b", "2.0.0", "");
        let src = DirSource::scan(dir.path()).unwrap();
        // 先请求 b ^1 使其先被选定，随后 a 的可选依赖要求 >=2：无法满足但不应影响启动
        let r = resolve(&[request("test.b", "^1"), request("test.a", "^1")], &[src]).unwrap();
        assert_eq!(
            resolved_versions(&r),
            vec![
                ("test.a".into(), "1.0.0".into()),
                ("test.b".into(), "1.2.0".into())
            ]
        );
    }

    #[test]
    fn not_found_reports_invalid_manifests() {
        let dir = tempfile::tempdir().unwrap();
        let bad = dir.path().join("bad");
        std::fs::create_dir(&bad).unwrap();
        std::fs::write(bad.join("zpf.toml"), manifest_toml("Bad.Name", "1.0.0", "")).unwrap();
        let src = DirSource::scan(dir.path()).unwrap();
        let err = resolve(&[request("test.a", "^1")], &[src]).unwrap_err();
        let msg = err.to_string();
        assert!(msg.contains("无效清单"), "{msg}");
        assert!(msg.contains("plugin.name"), "{msg}");
    }

    #[test]
    fn not_found_without_invalid_manifests_has_no_hint() {
        let dir = tempfile::tempdir().unwrap();
        write_plugin(dir.path(), "a", "test.a", "2.0.0", "");
        let src = DirSource::scan(dir.path()).unwrap();
        let err = resolve(&[request("test.a", "^1")], &[src]).unwrap_err();
        assert!(!err.to_string().contains("无效清单"), "{err}");
    }

    #[test]
    fn explicit_entry_requested_after_dependent_keeps_config_and_explicit() {
        let dir = tempfile::tempdir().unwrap();
        write_plugin(
            dir.path(),
            "a",
            "test.a",
            "1.0.0",
            "[dependencies]\n\"test.b\" = \"^1\"",
        );
        write_plugin(dir.path(), "b", "test.b", "1.0.0", "");
        let src = DirSource::scan(dir.path()).unwrap();
        let mut b = request("test.b", "^1");
        let mut cfg = toml::Table::new();
        cfg.insert("k".into(), toml::Value::Integer(1));
        b.config = Some(cfg);
        let r = resolve(&[request("test.a", "^1"), b], &[src]).unwrap();
        let b = r
            .iter()
            .find(|p| p.manifest.plugin.name == "test.b")
            .unwrap();
        assert!(b.explicit);
        assert_eq!(b.config.as_ref().unwrap()["k"].as_integer(), Some(1));
    }

    #[test]
    fn plugins_from_other_publishers_are_not_matched() {
        let dir = tempfile::tempdir().unwrap();
        write_plugin(dir.path(), "a", "test.a", "1.0.0", "");
        let src = DirSource::scan(dir.path()).unwrap();
        let mut req = request("test.a", "^1");
        req.publisher = crate::testutil::fp2();
        assert!(matches!(
            resolve(&[req], &[src]),
            Err(ResolveError::NotFound { .. })
        ));
    }

    #[test]
    fn earlier_source_wins_on_equal_versions() {
        let d1 = tempfile::tempdir().unwrap();
        let d2 = tempfile::tempdir().unwrap();
        write_plugin(d1.path(), "a", "test.a", "1.0.0", "");
        write_plugin(d2.path(), "a", "test.a", "1.0.0", "");
        let s1 = DirSource::scan(d1.path()).unwrap();
        let s2 = DirSource::scan(d2.path()).unwrap();
        let r = resolve(&[request("test.a", "^1")], &[s1, s2]).unwrap();
        assert!(r[0].root.as_ref().unwrap().starts_with(d1.path()));
    }
}
