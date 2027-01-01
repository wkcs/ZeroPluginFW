//! 生效权限：清单 `[permissions]` 与应用配置 `[grants]` 的交集。
//!
//! 只用于 wasm / js / proc 的装入。native 插件不走这里，权限仍然只是声明。

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Component, Path, PathBuf};

use crate::error::{ErrorCode, ZpfError};
use crate::ids::short_fingerprint;
use crate::profile::parse_plugin_key;

/// 展开路径变量时用的绝对路径。本模块不读文件系统，相对路径接到 [`Paths::config_dir`]。
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Paths {
    pub data: PathBuf,
    pub workspace: PathBuf,
    pub plugin_data: PathBuf,
    /// 配置文件所在目录。权限列表里的相对路径接到这里。
    pub config_dir: PathBuf,
}

const PERMISSION_KEYS: [&str; 5] = ["net", "fs.read", "fs.write", "env", "process.spawn"];

/// 按应用配置算出传给加载器的路径。
///
/// `data_dir` 缺省为 `<配置目录>/.zpf`，`workspace` 缺省为配置目录。
/// 相对路径相对配置目录解析。`plugin_data` 是 `$DATA/plugins/<插件名>`。
/// 结果做词法规范化（展开 `.` 与 `..`），不要求目录存在。
pub(crate) fn paths_for(
    config_dir: &Path,
    data_dir: Option<&str>,
    workspace: Option<&str>,
    plugin_name: &str,
) -> Result<Paths, String> {
    let config_dir = absolute_lexical(config_dir)?;
    let data = match data_dir {
        Some(raw) => resolve_against(&config_dir, raw)?,
        None => lexical_normalize(&config_dir.join(".zpf")),
    };
    let workspace = match workspace {
        Some(raw) => resolve_against(&config_dir, raw)?,
        None => config_dir.clone(),
    };
    let plugin_data = lexical_normalize(&data.join("plugins").join(plugin_name));
    Ok(Paths {
        data,
        workspace,
        plugin_data,
        config_dir,
    })
}

/// 核级 Hook 权限集合（6 个维度均采用点分通配模式列表）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HookPermissions {
    pub declare: Vec<String>,
    pub fire: Vec<String>,
    pub gate: Vec<String>,
    pub transform: Vec<String>,
    pub collect: Vec<String>,
    pub observe: Vec<String>,
}

impl HookPermissions {
    /// 允许所有 Hook 点与全部 6 个权限维度。
    pub fn allow_all() -> Self {
        let all = vec!["*".to_string()];
        Self {
            declare: all.clone(),
            fire: all.clone(),
            gate: all.clone(),
            transform: all.clone(),
            collect: all.clone(),
            observe: all,
        }
    }

    /// 判定给定权限维度（`declare` / `fire` / `gate` / `transform` / `collect` / `observe`）是否覆盖目标 Hook 点。
    pub fn matches_for(&self, kind: &str, point_id: &str) -> bool {
        let list = match kind {
            "declare" => &self.declare,
            "fire" => &self.fire,
            "gate" => &self.gate,
            "transform" => &self.transform,
            "collect" => &self.collect,
            "observe" => &self.observe,
            _ => return false,
        };
        list.iter().any(|pat| hook_pattern_matches(pat, point_id))
    }
}

/// 点分 Hook ID 通配匹配：
/// - `*`（单独）或 `>` / `#`（单独）匹配任意非空 ID；
/// - 中间段的 `*` 匹配单个非空段；
/// - 末尾段的 `>` 或 `#` 匹配零个或多个剩余段（如 `demo.>` 匹配 `demo`、`demo.a`、`demo.a.b`）。
pub fn hook_pattern_matches(pattern: &str, target: &str) -> bool {
    if target.is_empty() || pattern.is_empty() {
        return false;
    }
    if target.split('.').any(str::is_empty) {
        return false;
    }
    if pattern == "*" || pattern == ">" || pattern == "#" {
        return true;
    }
    if pattern.split('.').any(str::is_empty) {
        return false;
    }
    let pat_segs: Vec<&str> = pattern.split('.').collect();
    let tgt_segs: Vec<&str> = target.split('.').collect();
    for (idx, p) in pat_segs.iter().enumerate() {
        if *p == ">" || *p == "#" {
            return idx == pat_segs.len() - 1 && tgt_segs.len() >= idx;
        }
        let Some(t) = tgt_segs.get(idx) else {
            return false;
        };
        if *p != "*" && p != t {
            return false;
        }
    }
    pat_segs.len() == tgt_segs.len()
}

/// 判定模式 `narrow` 是否被模式 `broad` 覆盖（用于 `declared ∩ granted` 单向收紧）。
fn hook_pattern_covers(broad: &str, narrow: &str) -> bool {
    if broad.is_empty() || narrow.is_empty() {
        return false;
    }
    if broad == narrow || broad == "*" || broad == ">" || broad == "#" {
        return true;
    }
    if narrow == "*" || narrow == ">" || narrow == "#" {
        return false;
    }
    if !narrow.contains('*') && !narrow.contains('>') && !narrow.contains('#') {
        return hook_pattern_matches(broad, narrow);
    }
    // 两者均含通配符时：broad 必须以 `prefix.>` / `prefix.#` 结尾且 narrow 拥有相同段前缀
    if let Some(prefix) = broad
        .strip_suffix(".>")
        .or_else(|| broad.strip_suffix(".#"))
    {
        return narrow == prefix || narrow.starts_with(&format!("{prefix}."));
    }
    false
}

fn read_hook_perm_list(table: &toml::Table, sub_key: &str) -> Vec<String> {
    let dotted = format!("hooks.{sub_key}");
    let val = table.get(&dotted).or_else(|| {
        table
            .get("hooks")
            .and_then(toml::Value::as_table)
            .and_then(|t| t.get(sub_key))
    });
    match val {
        Some(toml::Value::Array(arr)) => arr
            .iter()
            .filter_map(|v| v.as_str().map(str::to_string))
            .collect(),
        Some(toml::Value::String(s)) => vec![s.clone()],
        _ => Vec::new(),
    }
}

fn intersect_hook_patterns(declared: &[String], granted: &[String]) -> Vec<String> {
    let mut out = Vec::new();
    for g in granted {
        if declared.iter().any(|d| hook_pattern_covers(d, g)) && !out.contains(g) {
            out.push(g.clone());
        }
    }
    for d in declared {
        if granted.iter().any(|g| hook_pattern_covers(g, d)) && !out.contains(d) {
            out.push(d.clone());
        }
    }
    out
}

/// 内核自身在路由与生命周期层强制执行的权限开关（07 章第 3.2 & 4 节、ADR-021：无论 native 还是沙箱运行时均强制生效）。
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct KernelPermissions {
    /// `kernel.manage`：允许调用 `zpf.kernel/lifecycle` 的管理操作。
    pub kernel_manage: bool,
    /// `host.stdio`：允许独占宿主进程 stdio（全局最多一个活跃持有者）。
    pub host_stdio: bool,
    /// `host.tty`：允许访问宿主终端尺寸与信号转发。
    pub host_tty: bool,
    /// `hooks.*`：6 维 Hook 权限集合。
    pub hooks: HookPermissions,
    /// `loopback.capture`：允许向 `zpf.loopback/redirect@1` 申请一次性回环回调捕获（默认拒绝，ADR-021）。
    pub loopback_capture: bool,
}

impl KernelPermissions {
    /// 宿主与内核内部上下文使用的全权限集（`loopback_capture` 必须保持默认 `false`，守住默认拒绝边界，ADR-021）。
    pub fn full_host() -> Self {
        Self {
            kernel_manage: true,
            host_stdio: false,
            host_tty: false,
            hooks: HookPermissions::allow_all(),
            loopback_capture: false,
        }
    }

    /// 按清单自身声明授予全部内核级权限（供 Core 静态核心插件使用）。
    pub fn from_declared(declared: &toml::Table) -> Self {
        compute_kernel_permissions(declared, declared)
    }
}

pub(crate) fn has_named_perm(table: &toml::Table, group: &str, item: &str) -> bool {
    if let Some(arr) = table.get(group).and_then(toml::Value::as_array) {
        if arr.iter().any(|v| v.as_str() == Some(item)) {
            return true;
        }
    }
    if let Some(sub) = table.get(group).and_then(toml::Value::as_table) {
        if sub.get(item).and_then(toml::Value::as_bool) == Some(true) {
            return true;
        }
    }
    let dotted = format!("{group}.{item}");
    table.get(&dotted).and_then(toml::Value::as_bool) == Some(true)
}

/// 计算 `declared ∩ granted` 得到的内核级生效权限。
pub fn compute_kernel_permissions(
    declared: &toml::Table,
    granted: &toml::Table,
) -> KernelPermissions {
    let hooks = HookPermissions {
        declare: intersect_hook_patterns(
            &read_hook_perm_list(declared, "declare"),
            &read_hook_perm_list(granted, "declare"),
        ),
        fire: intersect_hook_patterns(
            &read_hook_perm_list(declared, "fire"),
            &read_hook_perm_list(granted, "fire"),
        ),
        gate: intersect_hook_patterns(
            &read_hook_perm_list(declared, "gate"),
            &read_hook_perm_list(granted, "gate"),
        ),
        transform: intersect_hook_patterns(
            &read_hook_perm_list(declared, "transform"),
            &read_hook_perm_list(granted, "transform"),
        ),
        collect: intersect_hook_patterns(
            &read_hook_perm_list(declared, "collect"),
            &read_hook_perm_list(granted, "collect"),
        ),
        observe: intersect_hook_patterns(
            &read_hook_perm_list(declared, "observe"),
            &read_hook_perm_list(granted, "observe"),
        ),
    };
    KernelPermissions {
        kernel_manage: has_named_perm(declared, "kernel", "manage")
            && has_named_perm(granted, "kernel", "manage"),
        host_stdio: has_named_perm(declared, "host", "stdio")
            && has_named_perm(granted, "host", "stdio"),
        host_tty: has_named_perm(declared, "host", "tty") && has_named_perm(granted, "host", "tty"),
        hooks,
        loopback_capture: has_named_perm(declared, "loopback", "capture")
            && has_named_perm(granted, "loopback", "capture"),
    }
}

/// 找出这个插件的授予表。
///
/// 键用 [`parse_plugin_key`] 解析。先按插件名匹配；键里有短指纹时，还得对上发布者指纹。
/// 没有相符条目时返回空表（调用方仍然会补上 `$PLUGIN_DATA`）。
/// 同名时，短指纹相符的条目优先于只写插件名的条目。
pub fn grant_for(
    grants: &BTreeMap<String, toml::Table>,
    name: &str,
    publisher: &str,
) -> toml::Table {
    let short = short_fingerprint(publisher);
    let mut by_name = None;
    let mut by_fingerprint = None;
    for (key, table) in grants {
        let Ok(parsed) = parse_plugin_key(key) else {
            continue;
        };
        if parsed.name != name {
            continue;
        }
        match parsed.short_fp.as_deref() {
            Some(fp) if fp == short => by_fingerprint = Some(table),
            Some(_) => {}
            None => by_name = Some(table),
        }
    }
    by_fingerprint.or(by_name).cloned().unwrap_or_default()
}

/// 计算生效权限 TOML，以及授予超出声明的警告。
///
/// 只输出 `net`、`fs.read`、`fs.write`、`env`、`process.spawn`。列表按展开后的字符串精确求交。
/// `net`、`env`、`process.spawn` 不做路径展开。`fs.read` 与 `fs.write` 在交集之后将 `$PLUGIN_DATA`
/// 去重并固定放在最后一项，供加载器按该不变式识别并自动创建插件数据目录。
/// 授予了但没有声明的条目只出现在警告里，不让函数失败。
pub(crate) fn effective_permissions_toml(
    declared: &toml::Table,
    granted: &toml::Table,
    paths: &Paths,
) -> Result<(String, Vec<String>), ZpfError> {
    let roots = RootText::from_paths(paths)?;
    let mut table = toml::Table::new();
    let mut warnings = Vec::new();
    for key in PERMISSION_KEYS {
        let expand = key == "fs.read" || key == "fs.write";
        let declared_items = entries(declared, key, expand, &roots)?;
        let granted_items = entries(granted, key, expand, &roots)?;
        let (mut kept, extra) = intersect(&declared_items, &granted_items, expand);
        if expand {
            push_last_unique(&mut kept, roots.plugin_data.clone());
        }
        for (original, expanded) in extra {
            warnings.push(extra_warning(key, &original, &expanded));
        }
        if !kept.is_empty() {
            let array = kept.into_iter().map(toml::Value::String).collect();
            table.insert(key.to_string(), toml::Value::Array(array));
        }
    }
    let text = emit_toml(&table)?;
    Ok((text, warnings))
}

struct RootText {
    data: String,
    workspace: String,
    plugin_data: String,
    config_dir: PathBuf,
}

impl RootText {
    fn from_paths(paths: &Paths) -> Result<Self, ZpfError> {
        Ok(Self {
            data: utf8_path(&paths.data, "$DATA")?,
            workspace: utf8_path(&paths.workspace, "$WORKSPACE")?,
            plugin_data: utf8_path(&paths.plugin_data, "$PLUGIN_DATA")?,
            config_dir: paths.config_dir.clone(),
        })
    }
}

struct Entry {
    original: String,
    expanded: String,
}

fn entries(
    table: &toml::Table,
    key: &str,
    expand: bool,
    roots: &RootText,
) -> Result<Vec<Entry>, ZpfError> {
    string_list(table, key)?
        .into_iter()
        .map(|original| {
            let expanded = if expand {
                expand_path(&original, roots)?
            } else {
                original.clone()
            };
            Ok(Entry { original, expanded })
        })
        .collect()
}

fn string_list(table: &toml::Table, key: &str) -> Result<Vec<String>, ZpfError> {
    let Some(value) = table.get(key) else {
        return Ok(Vec::new());
    };
    let Some(items) = value.as_array() else {
        return Err(ZpfError::new(
            ErrorCode::InvalidArgument,
            format!("权限 `{key}` 必须是字符串数组"),
        ));
    };
    let mut out = Vec::with_capacity(items.len());
    for (i, item) in items.iter().enumerate() {
        let Some(text) = item.as_str() else {
            return Err(ZpfError::new(
                ErrorCode::InvalidArgument,
                format!("权限 `{key}` 的第 {} 项必须是字符串", i + 1),
            ));
        };
        out.push(text.to_string());
    }
    Ok(out)
}

pub(crate) fn expand_permission_path(raw: &str, paths: &Paths) -> Result<String, ZpfError> {
    let roots = RootText::from_paths(paths)?;
    expand_path(raw, &roots)
}

/// 先替换 `$PLUGIN_DATA`，再替换 `$DATA`，避免较长的变量名被 `$DATA` 前缀改写。
fn expand_path(raw: &str, roots: &RootText) -> Result<String, ZpfError> {
    let replaced = raw
        .replace("$PLUGIN_DATA", &roots.plugin_data)
        .replace("$DATA", &roots.data)
        .replace("$WORKSPACE", &roots.workspace);
    let path = Path::new(&replaced);
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        roots.config_dir.join(path)
    };
    utf8_path(&lexical_normalize(&joined), "权限路径")
}

/// 交集：先保留精确命中的声明顺序条目，再补充落在声明目录子路径或 `*` 通配范围内的收窄授予项。
fn intersect(
    declared: &[Entry],
    granted: &[Entry],
    is_path: bool,
) -> (Vec<String>, Vec<(String, String)>) {
    let declared_set: BTreeSet<&str> = declared.iter().map(|item| item.expanded.as_str()).collect();
    let granted_set: BTreeSet<&str> = granted.iter().map(|item| item.expanded.as_str()).collect();
    let has_wildcard = !is_path && declared_set.contains("*");

    let mut kept = Vec::new();
    let mut seen_kept = BTreeSet::new();
    for item in declared {
        if granted_set.contains(item.expanded.as_str()) && seen_kept.insert(item.expanded.clone()) {
            kept.push(item.expanded.clone());
        }
    }
    let mut extra = Vec::new();
    let mut seen_extra = BTreeSet::new();
    for item in granted {
        if declared_set.contains(item.expanded.as_str()) {
            continue;
        }
        let narrowed_allowed = if is_path {
            declared.iter().any(|d| {
                Path::new(item.expanded.as_str()).starts_with(Path::new(d.expanded.as_str()))
            })
        } else {
            has_wildcard
        };
        if narrowed_allowed {
            if seen_kept.insert(item.expanded.clone()) {
                kept.push(item.expanded.clone());
            }
        } else if seen_extra.insert(item.original.clone()) {
            extra.push((item.original.clone(), item.expanded.clone()));
        }
    }
    (kept, extra)
}

fn push_last_unique(list: &mut Vec<String>, item: String) {
    list.retain(|existing| existing != &item);
    list.push(item);
}

fn extra_warning(key: &str, original: &str, expanded: &str) -> String {
    if original == expanded {
        format!("授予了未声明的权限 {key} = \"{original}\"")
    } else {
        format!("授予了未声明的权限 {key} = \"{original}\"（展开后为 {expanded}）")
    }
}

/// 带点的键写成 `"fs.read"`，避免被解析成嵌套表。
fn emit_toml(table: &toml::Table) -> Result<String, ZpfError> {
    let mut out = String::new();
    for (key, value) in table {
        let Some(items) = value.as_array() else {
            continue;
        };
        let encoded = items
            .iter()
            .filter_map(toml::Value::as_str)
            .map(quote_toml)
            .collect::<Vec<_>>()
            .join(", ");
        out.push_str(&format!("{} = [{encoded}]\n", quote_toml(key)));
    }
    Ok(out)
}

fn quote_toml(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len() + 2);
    escaped.push('"');
    for ch in text.chars() {
        match ch {
            '\\' | '"' => {
                escaped.push('\\');
                escaped.push(ch);
            }
            '\n' => escaped.push_str("\\n"),
            '\r' => escaped.push_str("\\r"),
            '\t' => escaped.push_str("\\t"),
            other => escaped.push(other),
        }
    }
    escaped.push('"');
    escaped
}

fn utf8_path(path: &Path, what: &str) -> Result<String, ZpfError> {
    path.to_str().map(str::to_string).ok_or_else(|| {
        ZpfError::new(
            ErrorCode::InvalidArgument,
            format!("{what} 不是 UTF-8: {}", path.display()),
        )
    })
}

fn absolute_lexical(path: &Path) -> Result<PathBuf, String> {
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::path::absolute(path)
            .map_err(|err| format!("无法解析路径 {}: {err}", path.display()))?
    };
    Ok(lexical_normalize(&abs))
}

fn resolve_against(config_dir: &Path, raw: &str) -> Result<PathBuf, String> {
    let path = Path::new(raw);
    let joined = if path.is_absolute() {
        path.to_path_buf()
    } else {
        config_dir.join(path)
    };
    Ok(lexical_normalize(&joined))
}

/// 解析 `.` 与 `..`，不访问文件系统，也不要求目录存在。
fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::*;
    use crate::ids::short_fingerprint;
    use crate::testutil::{fp, fp2};

    fn toml_table(text: &str) -> toml::Table {
        toml::from_str(text).unwrap()
    }

    /// 把该键的数组收成 `Vec<String>`；键不存在时当作空数组。
    fn strings(value: &toml::Value, key: &str) -> Vec<String> {
        value
            .get(key)
            .and_then(toml::Value::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(|item| item.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default()
    }

    fn demo_paths() -> Paths {
        Paths {
            data: "/var/app/.zpf".into(),
            workspace: "/work".into(),
            plugin_data: "/var/app/.zpf/plugins/demo".into(),
            config_dir: "/var/app".into(),
        }
    }

    #[test]
    fn effective_permissions_are_the_intersection_after_expansion() {
        let declared = toml_table(
            r#"
        net = ["a.example:443", "b.example:80"]
        "fs.read" = ["$DATA/cache", "$WORKSPACE/src"]
        env = ["OPENAI_API_KEY", "OTHER"]
    "#,
        );
        let granted = toml_table(
            r#"
        net = ["a.example:443", "not-declared:1"]
        "fs.read" = ["$DATA/cache"]
        env = ["OPENAI_API_KEY"]
        "fs.write" = ["/tmp/extra"]
    "#,
        );
        let (text, warnings) = effective_permissions_toml(
            &declared,
            &granted,
            &Paths {
                data: "/var/app/.zpf".into(),
                workspace: "/work".into(),
                plugin_data: "/var/app/.zpf/plugins/demo".into(),
                config_dir: "/var/app".into(),
            },
        )
        .unwrap();
        let value: toml::Value = toml::from_str(&text).unwrap();
        // 键是 "fs.read" 这种带点的字符串，不是嵌套表 fs.read
        assert_eq!(strings(&value, "net"), vec!["a.example:443"]);
        assert_eq!(
            strings(&value, "fs.read"),
            vec!["/var/app/.zpf/cache", "/var/app/.zpf/plugins/demo"]
        );
        assert_eq!(
            strings(&value, "fs.write"),
            vec!["/var/app/.zpf/plugins/demo"]
        );
        assert_eq!(strings(&value, "env"), vec!["OPENAI_API_KEY"]);
        assert!(!text.contains("OTHER"));
        assert!(!text.contains("/tmp/extra"));
        assert!(warnings.iter().any(|w| w.contains("not-declared")));
        assert!(warnings
            .iter()
            .any(|w| w.contains("fs.write") && w.contains("/tmp/extra")));
    }

    #[test]
    fn missing_grant_still_includes_plugin_data() {
        let (text, warnings) =
            effective_permissions_toml(&toml::Table::new(), &toml::Table::new(), &demo_paths())
                .unwrap();
        let value: toml::Value = toml::from_str(&text).unwrap();
        assert_eq!(
            strings(&value, "fs.read"),
            vec!["/var/app/.zpf/plugins/demo"]
        );
        assert_eq!(
            strings(&value, "fs.write"),
            vec!["/var/app/.zpf/plugins/demo"]
        );
        assert!(strings(&value, "net").is_empty());
        assert!(strings(&value, "env").is_empty());
        assert!(warnings.is_empty());
    }

    #[test]
    fn relative_paths_are_joined_and_lexically_normalized() {
        let declared = toml_table(
            r#"
        "fs.read" = ["$PLUGIN_DATA/logs", "rel/./dir", "../outside", "$DATA/../cache"]
    "#,
        );
        let (text, warnings) =
            effective_permissions_toml(&declared, &declared, &demo_paths()).unwrap();
        let value: toml::Value = toml::from_str(&text).unwrap();
        assert_eq!(
            strings(&value, "fs.read"),
            vec![
                "/var/app/.zpf/plugins/demo/logs",
                "/var/app/rel/dir",
                "/var/outside",
                "/var/app/cache",
                "/var/app/.zpf/plugins/demo",
            ]
        );
        assert!(warnings.is_empty(), "{warnings:?}");
    }

    #[test]
    fn net_and_env_are_not_path_expanded() {
        let declared = toml_table(
            r#"
        net = ["$DATA:443"]
        env = ["$DATA"]
    "#,
        );
        let (text, _) = effective_permissions_toml(&declared, &declared, &demo_paths()).unwrap();
        let value: toml::Value = toml::from_str(&text).unwrap();
        assert_eq!(strings(&value, "net"), vec!["$DATA:443"]);
        assert_eq!(strings(&value, "env"), vec!["$DATA"]);
    }

    #[test]
    fn keys_other_than_the_five_are_omitted_and_process_spawn_intersected() {
        let declared = toml_table(
            r#"
        "process.spawn" = ["git", "sh"]
        "kernel.manage" = true
        net = ["a:1"]
    "#,
        );
        let granted = toml_table(
            r#"
        "process.spawn" = ["git"]
        "kernel.manage" = true
        net = ["a:1"]
    "#,
        );
        let (text, warnings) =
            effective_permissions_toml(&declared, &granted, &demo_paths()).unwrap();
        let value: toml::Value = toml::from_str(&text).unwrap();
        assert_eq!(strings(&value, "net"), vec!["a:1"]);
        assert_eq!(strings(&value, "process.spawn"), vec!["git"]);
        assert!(!text.contains("kernel.manage"));
        assert!(warnings.is_empty(), "{warnings:?}");
    }

    #[test]
    fn explicit_plugin_data_before_extra_dirs_still_places_plugin_data_last() {
        let declared = toml_table(
            r#"
        "fs.read" = ["$PLUGIN_DATA", "$WORKSPACE/ro-extra"]
        "fs.write" = ["$PLUGIN_DATA", "$WORKSPACE/rw-extra"]
    "#,
        );
        let (text, warnings) =
            effective_permissions_toml(&declared, &declared, &demo_paths()).unwrap();
        let value: toml::Value = toml::from_str(&text).unwrap();
        assert_eq!(
            strings(&value, "fs.read"),
            vec!["/work/ro-extra", "/var/app/.zpf/plugins/demo"],
            "显式声明 $PLUGIN_DATA 在前时，产出数组也必须去重并保持 $PLUGIN_DATA 在最后一项"
        );
        assert_eq!(
            strings(&value, "fs.write"),
            vec!["/work/rw-extra", "/var/app/.zpf/plugins/demo"],
            "显式声明 $PLUGIN_DATA 在前时，产出数组也必须去重并保持 $PLUGIN_DATA 在最后一项"
        );
        assert!(warnings.is_empty(), "{warnings:?}");
    }

    #[test]
    fn paths_for_defaults_and_relative_app_dirs() {
        let paths = paths_for(Path::new("/work/app"), None, None, "demo").unwrap();
        assert_eq!(paths.data, PathBuf::from("/work/app/.zpf"));
        assert_eq!(paths.workspace, PathBuf::from("/work/app"));
        assert_eq!(
            paths.plugin_data,
            PathBuf::from("/work/app/.zpf/plugins/demo")
        );
        assert_eq!(paths.config_dir, PathBuf::from("/work/app"));

        let paths = paths_for(
            Path::new("/work/app"),
            Some("var/data"),
            Some("/abs/ws"),
            "demo.plugin",
        )
        .unwrap();
        assert_eq!(paths.data, PathBuf::from("/work/app/var/data"));
        assert_eq!(paths.workspace, PathBuf::from("/abs/ws"));
        assert_eq!(
            paths.plugin_data,
            PathBuf::from("/work/app/var/data/plugins/demo.plugin")
        );
    }

    #[test]
    fn grant_matches_name_and_optional_short_fingerprint() {
        let mut grants = BTreeMap::new();
        grants.insert("demo".into(), toml_table("env = [\"PLAIN\"]"));
        assert_eq!(
            grant_for(&grants, "demo", &fp())["env"][0].as_str(),
            Some("PLAIN")
        );

        let mut grants = BTreeMap::new();
        grants.insert(
            format!("demo#{}", short_fingerprint(&fp())),
            toml_table("env = [\"MATCH\"]"),
        );
        grants.insert(
            format!("demo#{}", short_fingerprint(&fp2())),
            toml_table("env = [\"OTHER\"]"),
        );
        assert_eq!(
            grant_for(&grants, "demo", &fp())["env"][0].as_str(),
            Some("MATCH")
        );
        assert_eq!(
            grant_for(&grants, "demo", &fp2())["env"][0].as_str(),
            Some("OTHER")
        );

        let only_other = BTreeMap::from([(
            format!("demo#{}", short_fingerprint(&fp2())),
            toml_table("env = [\"OTHER\"]"),
        )]);
        assert!(
            grant_for(&only_other, "demo", &fp()).is_empty(),
            "短指纹不符时应按空授予"
        );

        let mut both = BTreeMap::new();
        both.insert("demo".into(), toml_table("env = [\"PLAIN\"]"));
        both.insert(
            format!("demo#{}", short_fingerprint(&fp())),
            toml_table("env = [\"MATCH\"]"),
        );
        assert_eq!(
            grant_for(&both, "demo", &fp())["env"][0].as_str(),
            Some("MATCH"),
            "短指纹相符的条目优先于只写插件名的条目"
        );
    }

    #[test]
    fn hook_pattern_matching_and_permission_intersection() {
        assert!(hook_pattern_matches("*", "demo.tool.pre"));
        assert!(hook_pattern_matches(">", "demo.tool.pre"));
        assert!(hook_pattern_matches("#", "demo.tool.pre"));
        assert!(hook_pattern_matches("demo.*", "demo.tool"));
        assert!(!hook_pattern_matches("demo.*", "demo.tool.pre"));
        assert!(hook_pattern_matches("demo.>", "demo.tool.pre"));
        assert!(hook_pattern_matches("demo.>", "demo"));
        assert!(hook_pattern_matches("demo.#", "demo.tool.pre"));
        assert!(hook_pattern_matches("demo.#", "demo"));
        assert!(hook_pattern_matches("demo.tool.*", "demo.tool.pre"));
        assert!(!hook_pattern_matches("demo.tool.*", "other.tool.pre"));
        assert!(!hook_pattern_matches("demo.>.pre", "demo.tool.pre"));
        assert!(!hook_pattern_matches("", "demo.tool.pre"));
        assert!(!hook_pattern_matches("demo.>", ""));
        // 空段拒判（含前导/尾随点、连续点与通配符）
        for bad in ["", ".", "a..b", ".a", "a."] {
            assert!(!hook_pattern_matches("*", bad), "* 不应匹配 `{bad}`");
            assert!(!hook_pattern_matches(">", bad), "> 不应匹配 `{bad}`");
            assert!(!hook_pattern_matches("#", bad), "# 不应匹配 `{bad}`");
            assert!(
                !hook_pattern_matches("a.*.b", bad),
                "a.*.b 不应匹配 `{bad}`"
            );
            assert!(!hook_pattern_matches(bad, "a.b"), "`{bad}` 不应匹配 a.b");
        }
        assert!(!hook_pattern_matches("a.*.b", "a..b"));
        assert!(!hook_pattern_matches("a..b", "a..b"));
        // 空串 covers 显式返回 false
        assert!(!hook_pattern_covers("", ""));
        assert!(!hook_pattern_covers("*", ""));
        assert!(!hook_pattern_covers("", "demo.a"));
        assert!(hook_pattern_covers("demo.>", "demo.a"));

        let declared = toml_table(
            r#"
        "hooks.gate" = ["demo.tool.>"]
        "hooks.observe" = ["*"]
        "hooks.declare" = ["shared.>"]
    "#,
        );
        let granted = toml_table(
            r#"
        "hooks.gate" = ["demo.tool.pre", "other.tool.pre"]
        "hooks.observe" = ["demo.>"]
    "#,
        );
        let perms = compute_kernel_permissions(&declared, &granted);
        assert_eq!(perms.hooks.gate, vec!["demo.tool.pre"]);
        assert_eq!(perms.hooks.observe, vec!["demo.>"]);
        assert!(perms.hooks.declare.is_empty());

        // 嵌套 [hooks] 表写法与单字符串写法
        let nested_declared = toml_table(
            r#"
        [hooks]
        fire = "demo.alpha.>"
        collect = ["demo.collect.>"]
    "#,
        );
        let nested_granted = toml_table(
            r#"
        [hooks]
        fire = ["demo.alpha.ready", "demo.beta.ready"]
        collect = "demo.collect.item"
    "#,
        );
        let nested_perms = compute_kernel_permissions(&nested_declared, &nested_granted);
        assert_eq!(nested_perms.hooks.fire, vec!["demo.alpha.ready"]);
        assert_eq!(nested_perms.hooks.collect, vec!["demo.collect.item"]);

        // full_host 与 from_declared
        let host = KernelPermissions::full_host();
        assert!(host.kernel_manage);
        assert!(!host.host_stdio);
        assert!(!host.host_tty);
        assert!(host.hooks.matches_for("declare", "any.point"));
        assert!(host.hooks.matches_for("fire", "any.point"));
        assert!(host.hooks.matches_for("gate", "any.point"));
        assert!(host.hooks.matches_for("transform", "any.point"));
        assert!(host.hooks.matches_for("collect", "any.point"));
        assert!(host.hooks.matches_for("observe", "any.point"));
        assert!(!host.hooks.matches_for("unknown", "any.point"));

        let from_decl = KernelPermissions::from_declared(&declared);
        assert_eq!(from_decl.hooks.gate, vec!["demo.tool.>"]);
        assert_eq!(from_decl.hooks.observe, vec!["*"]);
        assert_eq!(from_decl.hooks.declare, vec!["shared.>"]);
    }

    #[test]
    fn compute_kernel_permissions_enforces_loopback_capture_default_deny_and_three_forms() {
        assert!(!KernelPermissions::default().loopback_capture);
        assert!(!KernelPermissions::full_host().loopback_capture);
        let empty = toml::Table::new();
        assert!(!compute_kernel_permissions(&empty, &empty).loopback_capture);

        let forms = [
            r#"loopback = ["capture"]"#,
            "[loopback]\ncapture = true",
            r#""loopback.capture" = true"#,
        ];
        for decl_src in forms {
            let decl = toml_table(decl_src);
            assert!(!compute_kernel_permissions(&decl, &empty).loopback_capture);
            assert!(!compute_kernel_permissions(&empty, &decl).loopback_capture);
            assert!(KernelPermissions::from_declared(&decl).loopback_capture);
            for grant_src in forms {
                let grant = toml_table(grant_src);
                assert!(compute_kernel_permissions(&decl, &grant).loopback_capture);
            }
        }
    }
}
