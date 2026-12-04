//! `ZLoadRequest.permissions` 解析：提取 `$PLUGIN_DATA`、过滤 `env` 白名单并推导 UDS `$DATA/run/` 目录。

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use zpf_abi::status;

use crate::options::ProcLoadError;

const ALLOWED_PERMISSION_KEYS: [&str; 5] = ["net", "fs.read", "fs.write", "env", "process.spawn"];

/// 解析通过后的子进程工作目录、环境变量白名单、文件系统/网络/子进程权限与 UDS 运行目录策略。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnvPolicy {
    plugin_data: PathBuf,
    allowed_env: Vec<String>,
    fs_read: Vec<String>,
    fs_write: Vec<String>,
    net: Vec<String>,
    process_spawn: Vec<String>,
}

impl EnvPolicy {
    /// 从生效权限 TOML 字节解析策略并确保 `$PLUGIN_DATA` 目录存在。
    pub fn from_permissions(
        permissions: &[u8],
        artifact_path: &Path,
    ) -> Result<Self, ProcLoadError> {
        let cwd = std::env::current_dir().map_err(|e| {
            ProcLoadError::new(
                status::INVALID_ARGUMENT,
                format!("无法获取当前工作目录: {e}"),
            )
        })?;
        Self::from_permissions_with_base(permissions, artifact_path, &cwd)
    }

    pub(crate) fn from_permissions_with_base(
        permissions: &[u8],
        artifact_path: &Path,
        fallback_base: &Path,
    ) -> Result<Self, ProcLoadError> {
        let parsed = parse_permissions_toml(permissions)?;

        let plugin_data = match parsed.fs_write.last() {
            Some(last) => {
                let p = PathBuf::from(last);
                if !p.is_absolute() {
                    return Err(ProcLoadError::new(
                        status::INVALID_ARGUMENT,
                        format!("fs.write 中的插件数据目录必须是绝对路径: {last}"),
                    ));
                }
                p
            }
            None => fallback_plugin_data(fallback_base, artifact_path),
        };

        std::fs::create_dir_all(&plugin_data).map_err(|e| {
            ProcLoadError::new(
                status::INVALID_ARGUMENT,
                format!("创建插件数据目录 {} 失败: {e}", plugin_data.display()),
            )
        })?;

        let mut seen = BTreeSet::new();
        let allowed_env = parsed
            .env
            .into_iter()
            .filter(|k| !k.is_empty() && seen.insert(k.clone()))
            .collect();

        Ok(Self {
            plugin_data,
            allowed_env,
            fs_read: parsed.fs_read,
            fs_write: parsed.fs_write,
            net: parsed.net,
            process_spawn: parsed.process_spawn,
        })
    }

    /// 子进程的工作目录 `$PLUGIN_DATA`。
    pub fn plugin_data(&self) -> &Path {
        &self.plugin_data
    }

    /// 授权的环境变量名列表。
    pub fn allowed_env_keys(&self) -> &[String] {
        &self.allowed_env
    }

    /// 授权的只读文件系统路径列表。
    pub fn fs_read(&self) -> &[String] {
        &self.fs_read
    }

    /// 授权的可写文件系统路径列表。
    pub fn fs_write(&self) -> &[String] {
        &self.fs_write
    }

    /// 授权的出站网络主机端口列表（如 `api.openai.com:443`）。
    pub fn net(&self) -> &[String] {
        &self.net
    }

    /// 授权启动的外部命令列表。
    pub fn process_spawn(&self) -> &[String] {
        &self.process_spawn
    }

    /// 从宿主 `std::env::var_os` 仅提取白名单中当前存在的环境变量键值对。
    pub fn filtered_env(&self) -> Vec<(String, std::ffi::OsString)> {
        self.filtered_env_with(|k| std::env::var_os(k))
    }

    /// 使用注入查询函数过滤白名单环境变量（便于无全局状态单测）。
    pub fn filtered_env_with<V>(
        &self,
        mut lookup: impl FnMut(&str) -> Option<V>,
    ) -> Vec<(String, V)> {
        let mut out = Vec::new();
        for key in &self.allowed_env {
            if let Some(val) = lookup(key) {
                out.push((key.clone(), val));
            }
        }
        out
    }

    /// 推导 UDS 套接字存放目录：
    /// - 标准 `<data>/plugins/<plugin_name>` 布局返回 `<data>/run`；
    /// - 其余布局回退返回 `<plugin_data>/run`。
    pub fn uds_run_dir(&self) -> PathBuf {
        if let Some(plugins_dir) = self.plugin_data.parent() {
            if plugins_dir.file_name().and_then(|s| s.to_str()) == Some("plugins") {
                if let Some(data_dir) = plugins_dir.parent() {
                    return data_dir.join("run");
                }
            }
        }
        self.plugin_data.join("run")
    }
}

fn fallback_plugin_data(base: &Path, artifact_path: &Path) -> PathBuf {
    let stem = artifact_path
        .file_stem()
        .and_then(|s| s.to_str())
        .filter(|s| !s.is_empty())
        .unwrap_or("proc-plugin");
    base.join(".zpf").join("plugins").join(stem)
}

#[derive(Default)]
struct ParsedPermissions {
    net: Vec<String>,
    fs_read: Vec<String>,
    fs_write: Vec<String>,
    env: Vec<String>,
    process_spawn: Vec<String>,
}

fn parse_permissions_toml(raw: &[u8]) -> Result<ParsedPermissions, ProcLoadError> {
    if raw.is_empty() || raw.iter().all(u8::is_ascii_whitespace) {
        return Ok(ParsedPermissions::default());
    }
    let text = std::str::from_utf8(raw)
        .map_err(|_| ProcLoadError::new(status::INVALID_ARGUMENT, "生效权限不是合法 UTF-8"))?;
    let table: toml::Table = toml::from_str(text).map_err(|e| {
        ProcLoadError::new(
            status::INVALID_ARGUMENT,
            format!("解析生效权限 TOML 失败: {e}"),
        )
    })?;
    for key in table.keys() {
        if !ALLOWED_PERMISSION_KEYS.contains(&key.as_str()) {
            return Err(ProcLoadError::new(
                status::INVALID_ARGUMENT,
                format!("未知的生效权限键 `{key}`"),
            ));
        }
    }
    Ok(ParsedPermissions {
        net: extract_str_array(&table, "net")?,
        fs_read: extract_str_array(&table, "fs.read")?,
        fs_write: extract_str_array(&table, "fs.write")?,
        env: extract_str_array(&table, "env")?,
        process_spawn: extract_str_array(&table, "process.spawn")?,
    })
}

fn extract_str_array(table: &toml::Table, key: &str) -> Result<Vec<String>, ProcLoadError> {
    let Some(val) = table.get(key) else {
        return Ok(Vec::new());
    };
    let Some(arr) = val.as_array() else {
        return Err(ProcLoadError::new(
            status::INVALID_ARGUMENT,
            format!("权限 `{key}` 必须是字符串数组"),
        ));
    };
    let mut out = Vec::with_capacity(arr.len());
    for (idx, item) in arr.iter().enumerate() {
        let Some(s) = item.as_str() else {
            return Err(ProcLoadError::new(
                status::INVALID_ARGUMENT,
                format!("权限 `{key}` 第 {} 项必须是字符串", idx + 1),
            ));
        };
        out.push(s.to_owned());
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_plugin_data_filters_env_and_derives_uds_run_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let data_dir = tmp.path().join("app-data");
        let plugin_data = data_dir.join("plugins").join("test.echo");
        let toml = format!(
            "\"fs.write\" = [\"/tmp\", \"{}\"]\nenv = [\"ALLOW_A\", \"ALLOW_B\", \"ALLOW_A\"]\n",
            plugin_data.display()
        );

        let policy = EnvPolicy::from_permissions_with_base(
            toml.as_bytes(),
            Path::new("/plugins/libecho.so"),
            tmp.path(),
        )
        .unwrap();

        assert_eq!(policy.plugin_data(), plugin_data.as_path());
        assert!(plugin_data.is_dir(), "$PLUGIN_DATA 应已自动创建");
        assert_eq!(policy.uds_run_dir(), data_dir.join("run"));

        let filtered = policy.filtered_env_with(|k| match k {
            "ALLOW_A" => Some("v1"),
            "SECRET_KEY" => Some("leaked"),
            _ => None,
        });
        assert_eq!(filtered, vec![("ALLOW_A".to_string(), "v1")]);
    }

    #[test]
    fn fallback_plugin_data_and_nonstandard_uds_dir() {
        let tmp = tempfile::tempdir().unwrap();
        let custom_dir = tmp.path().join("custom-work");
        let toml = format!("\"fs.write\" = [\"{}\"]\n", custom_dir.display());
        let policy = EnvPolicy::from_permissions_with_base(
            toml.as_bytes(),
            Path::new("/plugins/libecho.so"),
            tmp.path(),
        )
        .unwrap();
        assert_eq!(policy.plugin_data(), custom_dir.as_path());
        assert_eq!(policy.uds_run_dir(), custom_dir.join("run"));

        // 空权限回退到 <base>/.zpf/plugins/<stem>
        let empty =
            EnvPolicy::from_permissions_with_base(b"", Path::new("/x/libmy_plug.so"), tmp.path())
                .unwrap();
        assert_eq!(
            empty.plugin_data(),
            tmp.path().join(".zpf/plugins/libmy_plug")
        );
        assert_eq!(empty.uds_run_dir(), tmp.path().join(".zpf/run"));
    }
}
