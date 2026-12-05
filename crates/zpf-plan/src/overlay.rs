//! 应用配置 `include` / overlay 分层加载与“只能收紧、不能放宽”安全校验（07 章第 2.3 & 3.1 节）。
//!
//! 规则：
//! - `zpf.app.toml` 顶层支持 `include = ["base.toml", ...]`（相对当前配置文件所在目录解析，检测循环包含）；
//! - 合并顺序：先按顺序递归展开所有 `include` 基线层，最后叠加当前文件层，并剥离 `include` 键后交给 [`AppProfile::parse`]；
//! - **信任只减不增**：overlay 覆盖基线已声明的 `[publishers.<alias>]` 时，不得篡改 `key`，且 `trust` 级别不得高于基线层；
//!   若基线已声明 `[publishers]`，overlay 新增发布者的 `trust` 最高只允许 `catalog`（禁止在 overlay 中私自注入高信任发布者）；
//! - **权限只收紧不放宽**：overlay 覆盖基线的 `[grants."<plugin>"]` 时，布尔开关不允许从 `false`/未授予变为 `true`，
//!   字符串列表（`env`、`net`、`fs.read`、`fs.write`）中的每一项都必须被基线对应列表覆盖（`fs` 支持子目录前缀收紧，如 `"/data"` -> `"/data/ro"`）。

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};

use zpf_kernel::profile::AppProfile;
use zpf_pack::TrustLevel;

use crate::error::{PlanError, Result};

/// 加载并合并后的应用配置产物（既返回强类型 [`AppProfile`]，也返回剥离 `include` 后的规范化合并 TOML 文本以计算 `profile_hash`）。
#[derive(Debug, Clone)]
pub struct LayeredProfile {
    pub profile: AppProfile,
    pub merged_toml: String,
}

/// 从磁盘路径递归加载支持 `include = [...]` 的分层 `zpf.app.toml`。
pub fn load_layered_profile(path: &Path) -> Result<LayeredProfile> {
    let mut visiting = BTreeSet::new();
    let merged_table = load_table_recursive(path, &mut visiting)?;
    let merged_toml = toml::to_string(&merged_table)
        .map_err(|e| PlanError::InvalidFormat(format!("序列化合并后的应用配置失败: {e}")))?;
    let profile = AppProfile::parse(&merged_toml, &path.display().to_string())
        .map_err(|e| PlanError::InvalidFormat(e.to_string()))?;
    Ok(LayeredProfile {
        profile,
        merged_toml,
    })
}

/// 在内存中按序合并多层 `(文件名, TOML文本)`，常用于 CLI `--overlay` 或单元测试。
pub fn merge_profile_layers(layers: &[(&str, &str)]) -> Result<LayeredProfile> {
    let Some((first_name, first_raw)) = layers.first() else {
        return Err(PlanError::InvalidFormat("至少需要一层应用配置".to_string()));
    };
    let mut acc: toml::Table = toml::from_str(first_raw)
        .map_err(|e| PlanError::InvalidFormat(format!("解析 `{first_name}` 失败: {e}")))?;
    acc.remove("include");
    let mut acc_label = (*first_name).to_string();

    for (ov_name, ov_raw) in &layers[1..] {
        let mut ov_table: toml::Table = toml::from_str(ov_raw)
            .map_err(|e| PlanError::InvalidFormat(format!("解析 `{ov_name}` 失败: {e}")))?;
        ov_table.remove("include");
        acc = apply_overlay(&acc_label, &acc, ov_name, &ov_table)?;
        acc_label = (*ov_name).to_string();
    }

    let merged_toml = toml::to_string(&acc)
        .map_err(|e| PlanError::InvalidFormat(format!("序列化合并配置失败: {e}")))?;
    let profile = AppProfile::parse(&merged_toml, &acc_label)
        .map_err(|e| PlanError::InvalidFormat(e.to_string()))?;
    Ok(LayeredProfile {
        profile,
        merged_toml,
    })
}

fn load_table_recursive(path: &Path, visiting: &mut BTreeSet<PathBuf>) -> Result<toml::Table> {
    let canonical = fs::canonicalize(path).map_err(|source| PlanError::Io {
        path: path.to_path_buf(),
        source,
    })?;
    if !visiting.insert(canonical.clone()) {
        return Err(PlanError::InvalidFormat(format!(
            "应用配置 `include` 存在循环引用: {}",
            canonical.display()
        )));
    }

    let raw = fs::read_to_string(&canonical).map_err(|source| PlanError::Io {
        path: canonical.clone(),
        source,
    })?;
    let mut self_table: toml::Table = toml::from_str(&raw)
        .map_err(|e| PlanError::InvalidFormat(format!("解析 {} 失败: {e}", canonical.display())))?;

    let includes = extract_includes(&mut self_table, &canonical)?;
    if includes.is_empty() {
        visiting.remove(&canonical);
        return Ok(self_table);
    }

    let parent_dir = canonical.parent().unwrap_or_else(|| Path::new("."));
    let mut base_acc: Option<(String, toml::Table)> = None;

    for inc_rel in includes {
        let inc_path = parent_dir.join(&inc_rel);
        let inc_table = load_table_recursive(&inc_path, visiting)?;
        let inc_label = inc_path.display().to_string();
        base_acc = match base_acc {
            None => Some((inc_label, inc_table)),
            Some((prev_label, prev_table)) => {
                let merged = apply_overlay(&prev_label, &prev_table, &inc_label, &inc_table)?;
                Some((inc_label, merged))
            }
        };
    }

    let (base_label, base_table) = base_acc.expect("includes 非空");
    let self_label = canonical.display().to_string();
    let final_table = apply_overlay(&base_label, &base_table, &self_label, &self_table)?;
    visiting.remove(&canonical);
    Ok(final_table)
}

fn extract_includes(table: &mut toml::Table, file: &Path) -> Result<Vec<String>> {
    let Some(val) = table.remove("include") else {
        return Ok(Vec::new());
    };
    match val {
        toml::Value::String(s) => Ok(vec![s]),
        toml::Value::Array(arr) => {
            let mut out = Vec::with_capacity(arr.len());
            for item in arr {
                let Some(s) = item.as_str() else {
                    return Err(PlanError::InvalidFormat(format!(
                        "{}: `include` 数组元素必须是路径字符串",
                        file.display()
                    )));
                };
                out.push(s.to_string());
            }
            Ok(out)
        }
        _ => Err(PlanError::InvalidFormat(format!(
            "{}: `include` 必须是字符串或字符串数组",
            file.display()
        ))),
    }
}

/// 将 `overlay` 叠加在 `base` 上，严格强制 `[publishers]` 与 `[grants]` 只能收紧、不能放宽。
pub fn apply_overlay(
    base_name: &str,
    base: &toml::Table,
    overlay_name: &str,
    overlay: &toml::Table,
) -> Result<toml::Table> {
    let mut merged = base.clone();

    for (key, ov_val) in overlay {
        match key.as_str() {
            "publishers" => {
                let ov_pubs = ov_val.as_table().ok_or_else(|| {
                    PlanError::InvalidFormat(format!("`{overlay_name}` 的 `[publishers]` 必须是表"))
                })?;
                let empty_table = toml::Table::new();
                let base_pubs = base
                    .get("publishers")
                    .and_then(toml::Value::as_table)
                    .unwrap_or(&empty_table);
                let merged_pubs =
                    merge_publishers_tightening(base_name, base_pubs, overlay_name, ov_pubs)?;
                merged.insert("publishers".to_string(), toml::Value::Table(merged_pubs));
            }
            "grants" => {
                let ov_grants = ov_val.as_table().ok_or_else(|| {
                    PlanError::InvalidFormat(format!("`{overlay_name}` 的 `[grants]` 必须是表"))
                })?;
                let empty_table = toml::Table::new();
                let base_grants = base
                    .get("grants")
                    .and_then(toml::Value::as_table)
                    .unwrap_or(&empty_table);
                let merged_grants =
                    merge_grants_tightening(base_name, base_grants, overlay_name, ov_grants)?;
                merged.insert("grants".to_string(), toml::Value::Table(merged_grants));
            }
            _ => {
                if let (Some(base_sub), Some(ov_sub)) = (
                    merged.get(key).and_then(toml::Value::as_table),
                    ov_val.as_table(),
                ) {
                    let sub_merged = deep_merge_tables(base_sub, ov_sub);
                    merged.insert(key.clone(), toml::Value::Table(sub_merged));
                } else {
                    merged.insert(key.clone(), ov_val.clone());
                }
            }
        }
    }

    Ok(merged)
}

fn deep_merge_tables(base: &toml::Table, overlay: &toml::Table) -> toml::Table {
    let mut out = base.clone();
    for (k, v) in overlay {
        if let (Some(b_sub), Some(o_sub)) =
            (out.get(k).and_then(toml::Value::as_table), v.as_table())
        {
            out.insert(
                k.clone(),
                toml::Value::Table(deep_merge_tables(b_sub, o_sub)),
            );
        } else {
            out.insert(k.clone(), v.clone());
        }
    }
    out
}

fn merge_publishers_tightening(
    base_name: &str,
    base_pubs: &toml::Table,
    overlay_name: &str,
    ov_pubs: &toml::Table,
) -> Result<toml::Table> {
    let mut out = base_pubs.clone();

    for (alias, ov_entry_val) in ov_pubs {
        let ov_entry = ov_entry_val.as_table().ok_or_else(|| {
            PlanError::InvalidFormat(format!("`{overlay_name}` 的 `publishers.{alias}` 必须是表"))
        })?;
        let ov_trust = parse_opt_trust(
            ov_entry.get("trust").and_then(toml::Value::as_str),
            overlay_name,
            alias,
        )?;

        if let Some(base_entry) = base_pubs.get(alias).and_then(toml::Value::as_table) {
            let base_key = base_entry.get("key").and_then(toml::Value::as_str);
            if let Some(ov_key) = ov_entry.get("key").and_then(toml::Value::as_str) {
                if let Some(bk) = base_key {
                    if bk != ov_key {
                        return Err(PlanError::OverlayViolation {
                            base: base_name.to_string(),
                            overlay: overlay_name.to_string(),
                            field: format!("publishers.{alias}.key"),
                            reason: "禁止在 overlay 层替换已存在发布者别名的公钥".to_string(),
                        });
                    }
                }
            }
            let base_trust = parse_opt_trust(
                base_entry.get("trust").and_then(toml::Value::as_str),
                base_name,
                alias,
            )?;
            if let Some(ot) = ov_trust {
                match base_trust {
                    Some(bt) if ot > bt => {
                        return Err(PlanError::OverlayViolation {
                            base: base_name.to_string(),
                            overlay: overlay_name.to_string(),
                            field: format!("publishers.{alias}.trust"),
                            reason: format!(
                                "信任级别只能收紧不能放宽：基线为 `{bt}`，overlay 尝试提升为 `{ot}`"
                            ),
                        });
                    }
                    None => {
                        return Err(PlanError::OverlayViolation {
                            base: base_name.to_string(),
                            overlay: overlay_name.to_string(),
                            field: format!("publishers.{alias}.trust"),
                            reason: format!("基线未授予额外信任级别，overlay 不得放宽为 `{ot}`"),
                        });
                    }
                    _ => {}
                }
            }

            // 合并（允许 overlay 省略 `key` 直接继承基线 `key` 而仅收紧 `trust`）
            let mut merged_entry = base_entry.clone();
            for (ek, ev) in ov_entry {
                merged_entry.insert(ek.clone(), ev.clone());
            }
            out.insert(alias.clone(), toml::Value::Table(merged_entry));
        } else {
            // 基线中未出现的发布者：overlay 最多只能声明 `catalog`（或省略 trust），绝不能私自注入高权限发布者
            if let Some(ot) = ov_trust {
                if ot > TrustLevel::Catalog {
                    return Err(PlanError::OverlayViolation {
                        base: base_name.to_string(),
                        overlay: overlay_name.to_string(),
                        field: format!("publishers.{alias}.trust"),
                        reason: format!(
                            "overlay 新增发布者 `{alias}` 不得声明高于 `catalog` 的信任级别（收到 `{ot}`）"
                        ),
                    });
                }
            }
            out.insert(alias.clone(), ov_entry_val.clone());
        }
    }

    Ok(out)
}

fn parse_opt_trust(raw: Option<&str>, file_name: &str, alias: &str) -> Result<Option<TrustLevel>> {
    match raw {
        None => Ok(None),
        Some(s) => TrustLevel::parse(s).map(Some).map_err(|e| {
            PlanError::InvalidFormat(format!("`{file_name}` publishers.{alias}: {e}"))
        }),
    }
}

fn merge_grants_tightening(
    base_name: &str,
    base_grants: &toml::Table,
    overlay_name: &str,
    ov_grants: &toml::Table,
) -> Result<toml::Table> {
    let mut out = base_grants.clone();

    for (plugin_name, ov_plugin_val) in ov_grants {
        let ov_plugin_tbl = ov_plugin_val.as_table().ok_or_else(|| {
            PlanError::InvalidFormat(format!(
                "`{overlay_name}` 的 `grants.{plugin_name}` 必须是表"
            ))
        })?;
        let empty_tbl = toml::Table::new();
        let base_plugin_tbl = base_grants
            .get(plugin_name)
            .and_then(toml::Value::as_table)
            .unwrap_or(&empty_tbl);

        let merged_plugin = merge_grant_scope(
            base_name,
            base_plugin_tbl,
            overlay_name,
            ov_plugin_tbl,
            &format!("grants.{plugin_name}"),
        )?;
        out.insert(plugin_name.clone(), toml::Value::Table(merged_plugin));
    }

    Ok(out)
}

fn merge_grant_scope(
    base_name: &str,
    base_scope: &toml::Table,
    overlay_name: &str,
    ov_scope: &toml::Table,
    path_prefix: &str,
) -> Result<toml::Table> {
    let mut out = base_scope.clone();

    for (k, ov_v) in ov_scope {
        let field_path = format!("{path_prefix}.{k}");
        let base_v = base_scope.get(k);

        match ov_v {
            toml::Value::Boolean(ov_b) => {
                let base_b = base_v.and_then(toml::Value::as_bool).unwrap_or(false);
                if *ov_b && !base_b {
                    return Err(PlanError::OverlayViolation {
                        base: base_name.to_string(),
                        overlay: overlay_name.to_string(),
                        field: field_path,
                        reason:
                            "权限只能收紧不能放宽：基线未授予该布尔权限，overlay 不得开启 `true`"
                                .to_string(),
                    });
                }
                out.insert(k.clone(), toml::Value::Boolean(*ov_b));
            }
            toml::Value::Array(ov_arr) => {
                let empty_vec = Vec::new();
                let base_arr = base_v.and_then(toml::Value::as_array).unwrap_or(&empty_vec);
                let is_fs_path_list = path_prefix.ends_with(".fs")
                    || k == "read"
                    || k == "write"
                    || field_path.contains(".fs.");
                let is_net_list = path_prefix.ends_with(".net") || k == "net";
                for item in ov_arr {
                    let Some(ov_str) = item.as_str() else {
                        return Err(PlanError::InvalidFormat(format!(
                            "`{overlay_name}` 的 `{field_path}` 数组元素必须是字符串"
                        )));
                    };
                    let covered = base_arr
                        .iter()
                        .filter_map(toml::Value::as_str)
                        .any(|b_str| {
                            if is_fs_path_list {
                                fs_path_is_subset(ov_str, b_str)
                            } else if is_net_list {
                                net_host_is_subset(ov_str, b_str)
                            } else {
                                ov_str == b_str
                            }
                        });
                    if !covered {
                        return Err(PlanError::OverlayViolation {
                            base: base_name.to_string(),
                            overlay: overlay_name.to_string(),
                            field: field_path,
                            reason: format!(
                                "权限只能收紧不能放宽：条目 `{ov_str}` 超出了基线授予范围"
                            ),
                        });
                    }
                }
                out.insert(k.clone(), toml::Value::Array(ov_arr.clone()));
            }
            toml::Value::Table(ov_sub) => {
                let empty_sub = toml::Table::new();
                let base_sub = base_v.and_then(toml::Value::as_table).unwrap_or(&empty_sub);
                let merged_sub =
                    merge_grant_scope(base_name, base_sub, overlay_name, ov_sub, &field_path)?;
                out.insert(k.clone(), toml::Value::Table(merged_sub));
            }
            other => {
                if base_v != Some(other) {
                    return Err(PlanError::OverlayViolation {
                        base: base_name.to_string(),
                        overlay: overlay_name.to_string(),
                        field: field_path,
                        reason: "overlay 不得在 `[grants]` 中设置超出基线的新权限值".to_string(),
                    });
                }
            }
        }
    }

    Ok(out)
}

fn fs_path_is_subset(narrow: &str, broad: &str) -> bool {
    if narrow == broad {
        return true;
    }
    Path::new(narrow).starts_with(Path::new(broad))
}

fn net_host_is_subset(narrow: &str, broad: &str) -> bool {
    if narrow == broad || broad == "*" {
        return true;
    }
    if let Some(suffix) = broad.strip_prefix("*.") {
        return narrow.ends_with(&format!(".{suffix}"));
    }
    false
}
