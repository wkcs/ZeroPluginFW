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
    pub root: PathBuf,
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
    pub fn scan(dir: &Path) -> Result<Self, SourceError> {
        let io_err = |path: &Path, source| SourceError::Io {
            path: path.to_path_buf(),
            source,
        };
        let mut roots: Vec<PathBuf> = Vec::new();
        for entry in fs::read_dir(dir).map_err(|e| io_err(dir, e))? {
            let path = entry.map_err(|e| io_err(dir, e))?.path();
            if path.is_dir() && path.join("zpf.toml").is_file() {
                roots.push(path);
            }
        }
        roots.sort();

        let mut out = DirSource {
            dir: dir.to_path_buf(),
            ..Default::default()
        };
        for root in roots {
            let file = root.join("zpf.toml");
            let text = fs::read_to_string(&file).map_err(|e| io_err(&file, e))?;
            match Manifest::parse(&text, &file.display().to_string()) {
                Ok(manifest) => out.candidates.push(Candidate { root, manifest }),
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
        assert!(src.candidates[0].root.ends_with("a-plugin"));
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
