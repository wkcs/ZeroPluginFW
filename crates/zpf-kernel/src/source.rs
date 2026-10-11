//! 本地目录来源：扫描目录下每个子目录里的 `zpf.toml`。
//!
//! 内核内置的来源只有这一种（01 章 1.1 节“本地文件来源”）。

use std::fs;
use std::path::{Path, PathBuf};

use crate::error::ConfigError;
use crate::manifest::Manifest;

#[derive(Debug, thiserror::Error)]
pub enum SourceError {
    #[error("读取目录或文件 {path} 失败: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },
    #[error("无效的来源 `{0}`")]
    InvalidSpec(String),
}

/// 一个可用的插件包：包根目录加上已通过静态校验的清单。
#[derive(Debug, Clone)]
pub struct Candidate {
    /// 包根目录；静态链接的插件没有目录，为 `None`（引导时用它与目录插件区分）
    pub root: Option<PathBuf>,
    pub manifest: Manifest,
}

/// 扫描结果。清单无效的目录不会让整个扫描失败，而是记录在 `invalid` 中，
/// 由内核报告为对应插件的“校验失败”。
#[derive(Debug, Clone, Default)]
pub struct DirSource {
    pub dir: PathBuf,
    pub candidates: Vec<Candidate>,
    pub invalid: Vec<ConfigError>,
}

impl DirSource {
    /// 扫描 `dir` 下每个含 `zpf.toml` 的子目录。
    ///
    /// 只有 `dir` 本身无法列出时才返回错误；单个插件包的问题都不会让整个扫描失败：
    ///
    /// - `zpf.toml` 无法读取、不是 UTF-8、或解析/校验失败：记入 [`DirSource::invalid`]；
    /// - 子目录里的 `zpf.toml` 无法探测（例如没有权限）、目录项本身读取失败：`tracing::warn!` 后跳过；
    /// - 同名同版本同发布者的重复包：都保留（排在前面的路径在 `resolve` 里胜出），并 `tracing::warn!`。
    pub fn scan(dir: &Path) -> Result<Self, SourceError> {
        let io_err = |path: &Path, source| SourceError::Io {
            path: path.to_path_buf(),
            source,
        };
        let mut roots: Vec<PathBuf> = Vec::new();
        for entry in fs::read_dir(dir).map_err(|e| io_err(dir, e))? {
            let path = match entry {
                Ok(entry) => entry.path(),
                Err(e) => {
                    tracing::warn!(dir = %dir.display(), error = %e, "读取目录项失败，已跳过");
                    continue;
                }
            };
            if !path.is_dir() {
                continue;
            }
            let manifest_path = path.join("zpf.toml");
            match fs::metadata(&manifest_path) {
                Ok(meta) if meta.is_file() => roots.push(path),
                Ok(_) => {}
                // 没有清单的普通目录是正常情况，不需要提示
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => tracing::warn!(
                    path = %manifest_path.display(),
                    error = %e,
                    "无法访问插件清单，已跳过该目录"
                ),
            }
        }
        roots.sort();

        let mut out = DirSource {
            dir: dir.to_path_buf(),
            ..Default::default()
        };
        for root in roots {
            let file = root.join("zpf.toml");
            let display = file.display().to_string();
            let text = match fs::read(&file) {
                Ok(bytes) => match String::from_utf8(bytes) {
                    Ok(text) => text,
                    Err(_) => {
                        let e = ConfigError::new(&display, "", "清单文件不是有效的 UTF-8");
                        tracing::warn!(error = %e, "忽略无效的插件清单");
                        out.invalid.push(e);
                        continue;
                    }
                },
                Err(e) => {
                    let e = ConfigError::new(&display, "", format!("无法读取清单文件: {e}"));
                    tracing::warn!(error = %e, "忽略无法读取的插件清单");
                    out.invalid.push(e);
                    continue;
                }
            };
            match Manifest::parse(&text, &display) {
                Ok(manifest) => {
                    if let Some(first) = out.candidates.iter().find(|c| {
                        let (a, b) = (&c.manifest.plugin, &manifest.plugin);
                        a.name == b.name && a.version == b.version && a.publisher == b.publisher
                    }) {
                        tracing::warn!(
                            "重复的插件包 {}: {} 与 {} 同名同版本同发布者，路径靠前者优先",
                            manifest.identity(),
                            first
                                .root
                                .as_deref()
                                .map_or_else(String::new, |p| p.display().to_string()),
                            root.display()
                        );
                    }
                    out.candidates.push(Candidate {
                        root: Some(root),
                        manifest,
                    });
                }
                Err(e) => {
                    tracing::warn!(error = %e, "忽略无效的插件清单");
                    out.invalid.push(e);
                }
            }
        }
        Ok(out)
    }
}

/// 解析应用配置中的 `dir:<路径>`，相对路径相对于 `base`（应用配置所在目录）。
pub fn dir_from_spec(spec: &str, base: &Path) -> Result<PathBuf, SourceError> {
    let Some(path) = spec.strip_prefix("dir:") else {
        return Err(SourceError::InvalidSpec(spec.to_string()));
    };
    if path.is_empty() {
        return Err(SourceError::InvalidSpec(spec.to_string()));
    }
    let path = Path::new(path);
    Ok(if path.is_absolute() {
        path.to_path_buf()
    } else {
        base.join(path)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testutil::{manifest_toml, write_plugin};
    use std::fs;

    #[test]
    fn scan_finds_valid_manifests_sorted_by_path() {
        let dir = tempfile::tempdir().unwrap();
        write_plugin(dir.path(), "b-plugin", "test.b", "1.0.0", "");
        write_plugin(dir.path(), "a-plugin", "test.a", "1.0.0", "");
        let src = DirSource::scan(dir.path()).unwrap();
        let names: Vec<&str> = src
            .candidates
            .iter()
            .map(|c| c.manifest.plugin.name.as_str())
            .collect();
        assert_eq!(names, vec!["test.a", "test.b"]);
        assert!(src.candidates[0]
            .root
            .as_ref()
            .unwrap()
            .ends_with("a-plugin"));
        assert!(src.invalid.is_empty());
    }

    #[test]
    fn scan_ignores_directories_without_manifest_and_plain_files() {
        let dir = tempfile::tempdir().unwrap();
        fs::create_dir(dir.path().join("empty")).unwrap();
        fs::write(dir.path().join("note.txt"), "x").unwrap();
        let src = DirSource::scan(dir.path()).unwrap();
        assert!(src.candidates.is_empty());
        assert!(src.invalid.is_empty());
    }

    #[test]
    fn scan_records_invalid_manifests_without_failing() {
        let dir = tempfile::tempdir().unwrap();
        write_plugin(dir.path(), "good", "test.good", "1.0.0", "");
        let bad = dir.path().join("bad");
        fs::create_dir(&bad).unwrap();
        fs::write(bad.join("zpf.toml"), manifest_toml("Bad.Name", "1.0.0", "")).unwrap();
        let src = DirSource::scan(dir.path()).unwrap();
        assert_eq!(src.candidates.len(), 1);
        assert_eq!(src.invalid.len(), 1);
        assert_eq!(src.invalid[0].field, "plugin.name");
        assert!(src.invalid[0].file.contains("bad"));
    }

    #[test]
    fn scan_non_utf8_manifest_is_recorded_without_failing() {
        let dir = tempfile::tempdir().unwrap();
        write_plugin(dir.path(), "good", "test.good", "1.0.0", "");
        let bad = dir.path().join("bad");
        fs::create_dir(&bad).unwrap();
        // 不是合法 UTF-8 的字节序列：确定性地构造“读得出但无法解码”的清单，不依赖文件权限
        fs::write(bad.join("zpf.toml"), [0xff, 0xfe, 0x00, 0x80]).unwrap();
        let src = DirSource::scan(dir.path()).unwrap();
        assert_eq!(src.candidates.len(), 1);
        assert_eq!(src.candidates[0].manifest.plugin.name, "test.good");
        assert_eq!(src.invalid.len(), 1);
        assert!(src.invalid[0].file.contains("bad"), "{}", src.invalid[0]);
        assert!(
            src.invalid[0].message.contains("UTF-8"),
            "{}",
            src.invalid[0]
        );
    }

    #[test]
    fn scan_ignores_a_directory_named_like_the_manifest() {
        // `zpf.toml` 是目录而不是文件：不算清单，既不是候选也不是无效清单
        let dir = tempfile::tempdir().unwrap();
        write_plugin(dir.path(), "good", "test.good", "1.0.0", "");
        fs::create_dir_all(dir.path().join("dir-manifest").join("zpf.toml")).unwrap();
        let src = DirSource::scan(dir.path()).unwrap();
        assert_eq!(src.candidates.len(), 1);
        assert!(src.invalid.is_empty());
    }

    #[test]
    fn scan_warns_about_duplicate_packages_and_keeps_both() {
        let dir = tempfile::tempdir().unwrap();
        write_plugin(dir.path(), "a-first", "test.a", "1.0.0", "");
        write_plugin(dir.path(), "b-second", "test.a", "1.0.0", "");
        write_plugin(dir.path(), "c-other-version", "test.a", "1.1.0", "");
        let (src, warnings) = crate::testutil::capture_warnings(|| DirSource::scan(dir.path()));
        let src = src.unwrap();
        assert_eq!(src.candidates.len(), 3);
        assert_eq!(
            warnings.len(),
            1,
            "只有同名同版本的重复才警告: {warnings:?}"
        );
        assert!(warnings[0].contains("重复"), "{}", warnings[0]);
        assert!(warnings[0].contains("a-first"), "{}", warnings[0]);
        assert!(warnings[0].contains("b-second"), "{}", warnings[0]);
    }

    #[test]
    fn scan_without_duplicates_emits_no_warning() {
        let dir = tempfile::tempdir().unwrap();
        write_plugin(dir.path(), "a", "test.a", "1.0.0", "");
        fs::create_dir(dir.path().join("empty")).unwrap();
        let (src, warnings) = crate::testutil::capture_warnings(|| DirSource::scan(dir.path()));
        src.unwrap();
        assert!(warnings.is_empty(), "{warnings:?}");
    }

    #[test]
    fn scan_missing_directory_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let err = DirSource::scan(&dir.path().join("nope")).unwrap_err();
        assert!(err.to_string().contains("nope"));
    }

    #[test]
    fn dir_spec_is_resolved_relative_to_base() {
        let base = std::path::Path::new("/app");
        assert_eq!(
            dir_from_spec("dir:./plugins", base).unwrap(),
            std::path::PathBuf::from("/app/./plugins")
        );
        assert_eq!(
            dir_from_spec("dir:/abs/plugins", base).unwrap(),
            std::path::PathBuf::from("/abs/plugins")
        );
        assert!(dir_from_spec("git+https://x", base).is_err());
        assert!(dir_from_spec("dir:", base).is_err());
    }
}
