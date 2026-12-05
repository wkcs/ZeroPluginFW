//! `zpf.source.git`：官方 Git 仓库包与签名目录清单搬运来源插件（06 章第 5 节）。
//!
//! 支持地址形式：
//! - `git+https://host/repo#tag`
//! - `git+ssh://git@host/repo#branch`
//! - `git+file:///abs/path/to/repo#tag`
//!
//! 仓库根目录需提供 `catalog.toml`（及可选 `catalog.toml.sig`），包文件位于仓库内相对路径（通过 `?path=<rel>` 编码到 `locator` 中）或绝对远程 URL。

pub mod bindings {
    include!(concat!(env!("OUT_DIR"), "/bindings.rs"));
}

use std::fs;
use std::path::{Component, Path, PathBuf};

use bindings::zpf_kernel::source::{self, Candidate, Fetched, KernelError, Source, SourceServer};
use zpf_pack::Catalog;
use zpf_sdk::prelude::*;

/// `zpf.source.git` 插件实例。
pub struct GitSourcePlugin {
    server: SourceServer<GitSourceHandler>,
}

struct GitSourceHandler {
    cache_dir: PathBuf,
}

#[zpf_plugin(manifest = "zpf.toml")]
#[zpf_sdk::async_trait]
impl Plugin for GitSourcePlugin {
    async fn init(ctx: &HostContext) -> Result<Self> {
        let mut attrs = source::register_attributes().to_vec();
        attrs.push(("schemes", "git+https,git+ssh,git+file"));
        ctx.register(source::INTERFACE, &attrs)?;
        let cache_dir = std::env::temp_dir().join(format!("zpf-git-source-{}", std::process::id()));
        let _ = fs::create_dir_all(&cache_dir);
        let server = source::serve_source(ctx, GitSourceHandler { cache_dir });
        Ok(Self { server })
    }

    async fn invoke(&self, call: Call) -> Result<Reply> {
        self.server.dispatch(call).await
    }
}

#[zpf_sdk::async_trait]
impl Source for GitSourceHandler {
    async fn schemes(&self) -> Result<Vec<String>> {
        Ok(vec![
            "git+https".to_string(),
            "git+ssh".to_string(),
            "git+file".to_string(),
        ])
    }

    async fn resolve(
        &self,
        spec: String,
    ) -> Result<zpf_codec::WitResult<Vec<Candidate>, KernelError>> {
        match resolve_git_catalog(&spec, &self.cache_dir).await {
            Ok((cat, base_spec)) => {
                let candidates = cat
                    .entries
                    .into_iter()
                    .filter(|e| !e.yanked)
                    .map(|e| Candidate {
                        name: e.name,
                        version: e.version.to_string(),
                        publisher: e.publisher,
                        locator: rewrite_git_locator(&base_spec, &e.locator),
                    })
                    .collect();
                Ok(zpf_codec::WitResult::Ok(candidates))
            }
            Err(msg) => Ok(zpf_codec::WitResult::Err(KernelError {
                code: 5,
                message: msg,
                details: None,
                retryable: true,
            })),
        }
    }

    async fn fetch(&self, c: Candidate) -> Result<zpf_codec::WitResult<Fetched, KernelError>> {
        match fetch_git_locator_to_dir(&c.locator, &self.cache_dir).await {
            Ok((path, hash)) => Ok(zpf_codec::WitResult::Ok(Fetched {
                path: path.display().to_string(),
                hash,
            })),
            Err(msg) => Ok(zpf_codec::WitResult::Err(KernelError {
                code: 5,
                message: msg,
                details: None,
                retryable: true,
            })),
        }
    }
}

/// 解析 `git+<repo_url>[#<ref>][?path=<rel>]`。
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedGitSpec {
    pub repo_url: String,
    pub git_ref: Option<String>,
    pub sub_path: Option<String>,
}

pub fn parse_git_spec(spec: &str) -> std::result::Result<ParsedGitSpec, String> {
    let raw = spec
        .strip_prefix("git+")
        .ok_or_else(|| format!("Git 来源地址必须以 `git+` 开头: `{spec}`"))?;
    if !raw.starts_with("https://") && !raw.starts_with("ssh://") && !raw.starts_with("file://") {
        return Err(format!("不支持的 Git 传输协议: `{spec}`"));
    }

    let (before_query, sub_path) = match raw.split_once("?path=") {
        Some((prefix, p)) => (prefix, Some(p.to_string())),
        None => (raw, None),
    };
    let (repo_url, git_ref) = match before_query.split_once('#') {
        Some((u, r)) if !r.is_empty() => (u.to_string(), Some(r.to_string())),
        Some((u, _)) => (u.to_string(), None),
        None => (before_query.to_string(), None),
    };

    if let Some(rel) = &sub_path {
        validate_safe_rel_path(rel)?;
    }

    Ok(ParsedGitSpec {
        repo_url,
        git_ref,
        sub_path,
    })
}

fn validate_safe_rel_path(rel: &str) -> std::result::Result<(), String> {
    let p = Path::new(rel);
    if p.is_absolute() {
        return Err(format!("仓库内相对路径不允许是绝对路径: `{rel}`"));
    }
    for comp in p.components() {
        if !matches!(comp, Component::Normal(_)) {
            return Err(format!("仓库内路径包含非法段: `{rel}`"));
        }
    }
    Ok(())
}

pub fn rewrite_git_locator(base_spec: &str, entry_locator: &str) -> String {
    if entry_locator.contains("://") || entry_locator.starts_with("git+") {
        return entry_locator.to_string();
    }
    let clean_base = base_spec.split("?path=").next().unwrap_or(base_spec);
    format!(
        "{clean_base}?path={}",
        entry_locator.trim_start_matches('/')
    )
}

/// 浅克隆目标仓库（及指定分支/tag/commit）到临时工作目录。
async fn checkout_repo(
    parsed: &ParsedGitSpec,
    work_parent: &Path,
) -> std::result::Result<tempfile::TempDir, String> {
    fs::create_dir_all(work_parent)
        .map_err(|e| format!("无法创建 Git 缓存目录 {}: {e}", work_parent.display()))?;
    let tmp = tempfile::Builder::new()
        .prefix("checkout-")
        .tempdir_in(work_parent)
        .map_err(|e| format!("创建临时检出目录失败: {e}"))?;

    let mut clone_cmd = tokio::process::Command::new("git");
    clone_cmd.arg("clone").arg("--depth").arg("1");
    if let Some(r) = &parsed.git_ref {
        clone_cmd.arg("--branch").arg(r);
    }
    clone_cmd.arg("--").arg(&parsed.repo_url).arg(tmp.path());

    let out = clone_cmd
        .output()
        .await
        .map_err(|e| format!("无法调用 `git clone`: {e}"))?;

    if out.status.success() {
        return Ok(tmp);
    }

    // 若 `--branch <ref>` 因 `<ref>` 是裸 commit SHA 而失败，回退为 `git init` + `git fetch` + `git checkout`
    if let Some(r) = &parsed.git_ref {
        let _ = fs::remove_dir_all(tmp.path());
        fs::create_dir_all(tmp.path()).map_err(|e| e.to_string())?;
        for args in [
            vec!["init", "-q"],
            vec!["remote", "add", "origin", parsed.repo_url.as_str()],
            vec!["fetch", "-q", "--depth", "1", "origin", r.as_str()],
            vec!["checkout", "-q", "FETCH_HEAD"],
        ] {
            let step = tokio::process::Command::new("git")
                .current_dir(tmp.path())
                .args(&args)
                .output()
                .await
                .map_err(|e| format!("执行 git {:?} 失败: {e}", args))?;
            if !step.status.success() {
                return Err(format!(
                    "检出 Git 来源 `{}`#`{r}` 失败: {}",
                    parsed.repo_url,
                    String::from_utf8_lossy(&step.stderr).trim()
                ));
            }
        }
        return Ok(tmp);
    }

    Err(format!(
        "`git clone {}` 失败: {}",
        parsed.repo_url,
        String::from_utf8_lossy(&out.stderr).trim()
    ))
}

/// 从 Git 仓库根目录读取 `catalog.toml`（以及可选的 `catalog.toml.sig`）。
pub async fn fetch_git_catalog_with_sig(
    spec: &str,
    work_parent: &Path,
) -> std::result::Result<(Vec<u8>, Option<String>, String), String> {
    let parsed = parse_git_spec(spec)?;
    let checkout = checkout_repo(&parsed, work_parent).await?;
    let cat_path = checkout.path().join("catalog.toml");
    let cat_bytes = fs::read(&cat_path)
        .map_err(|e| format!("Git 仓库 `{spec}` 根目录下缺少 `catalog.toml`: {e}"))?;
    let sig_opt = fs::read_to_string(checkout.path().join("catalog.toml.sig")).ok();
    let clean_base = spec.split("?path=").next().unwrap_or(spec).to_string();
    Ok((cat_bytes, sig_opt, clean_base))
}

pub async fn resolve_git_catalog(
    spec: &str,
    work_parent: &Path,
) -> std::result::Result<(Catalog, String), String> {
    let (bytes, _, clean_base) = fetch_git_catalog_with_sig(spec, work_parent).await?;
    let raw = String::from_utf8(bytes).map_err(|e| format!("`catalog.toml` 非 UTF-8: {e}"))?;
    let mut cat = Catalog::parse(&raw).map_err(|e| e.to_string())?;
    for entry in &mut cat.entries {
        entry.locator = rewrite_git_locator(&clean_base, &entry.locator);
    }
    Ok((cat, clean_base))
}

/// 从 `git+<repo>[#<ref>]?path=<rel_zpk>` 提取包文件到 `dest_dir` 并返回 `(路径, "blake3:<hex>")`。
pub async fn fetch_git_locator_to_dir(
    locator: &str,
    dest_dir: &Path,
) -> std::result::Result<(PathBuf, String), String> {
    let parsed = parse_git_spec(locator)?;
    let rel = parsed
        .sub_path
        .as_deref()
        .ok_or_else(|| format!("Git 包定位地址缺少 `?path=<仓库内相对路径>`: `{locator}`"))?;
    let checkout = checkout_repo(&parsed, dest_dir).await?;
    let pkg_file = checkout.path().join(rel);
    let data = fs::read(&pkg_file).map_err(|e| format!("Git 仓库中找不到包文件 `{rel}`: {e}"))?;
    let pkg_hash = zpf_pack::peek_zpk_pkg_hash(&data, &zpf_pack::UnpackLimits::default())
        .unwrap_or_else(|_| format!("blake3:{}", blake3::hash(&data).to_hex()));
    let file_stem = pkg_hash.strip_prefix("blake3:").unwrap_or("pkg");
    let out_file = dest_dir.join(format!("{file_stem}.zpk"));
    fs::write(&out_file, &data).map_err(|e| format!("写入本地缓存包失败: {e}"))?;
    Ok((out_file, pkg_hash))
}

#[cfg(test)]
mod tests {
    use std::process::Command as StdCommand;
    use zpf_pack::{
        pack_dir_to_zpk, sign_catalog_bytes, sign_zpk_in_place, verify_catalog_bytes, Catalog,
        LocalKeySigner, ROLE_PUBLISHER,
    };

    use super::*;

    fn run_git(repo: &Path, args: &[&str]) {
        let st = StdCommand::new("git")
            .current_dir(repo)
            .args(args)
            .env("GIT_AUTHOR_NAME", "test")
            .env("GIT_AUTHOR_EMAIL", "test@example.intra")
            .env("GIT_COMMITTER_NAME", "test")
            .env("GIT_COMMITTER_EMAIL", "test@example.intra")
            .status()
            .unwrap();
        assert!(st.success(), "git {args:?} failed");
    }

    #[tokio::test]
    async fn resolves_and_fetches_tagged_zpk_from_local_git_repository() {
        let tmp = tempfile::tempdir().unwrap();
        let pub_signer = LocalKeySigner::ephemeral();
        let maint_signer = LocalKeySigner::ephemeral();

        let pkg_src = tmp.path().join("pkg_src");
        fs::create_dir_all(pkg_src.join("artifacts")).unwrap();
        fs::write(pkg_src.join("artifacts/mod.wasm"), b"\0asm\x01\0\0\0").unwrap();
        fs::write(
            pkg_src.join("zpf.toml"),
            format!(
                "schema = 1\n[plugin]\nname = \"demo.git\"\nversion = \"0.2.0\"\npublisher = {:?}\n\
                 [runtime]\nloader = \"wasm\"\nentry = \"artifacts/mod.wasm\"\n",
                pub_signer.public_key()
            ),
        )
        .unwrap();

        let repo_dir = tmp.path().join("repo");
        fs::create_dir_all(repo_dir.join("pkgs")).unwrap();
        let zpk_file = repo_dir.join("pkgs/demo.git-0.2.0.zpk");
        let expected_hash = pack_dir_to_zpk(&pkg_src, &zpk_file, 3, None).unwrap();
        sign_zpk_in_place(
            &zpk_file,
            &pub_signer,
            ROLE_PUBLISHER,
            "2026-12-04T00:00:00Z",
            3,
        )
        .unwrap();

        let cat = Catalog::build_from_zpk_dir(
            &repo_dir.join("pkgs"),
            maint_signer.public_key(),
            "2026-12-04T00:00:00Z",
            Some("pkgs"),
        )
        .unwrap();
        let cat_toml = cat.to_toml_string();
        let sig_toml =
            sign_catalog_bytes(cat_toml.as_bytes(), &maint_signer, "2026-12-04T00:00:00Z").unwrap();
        fs::write(repo_dir.join("catalog.toml"), &cat_toml).unwrap();
        fs::write(repo_dir.join("catalog.toml.sig"), &sig_toml).unwrap();

        run_git(&repo_dir, &["init", "-q"]);
        run_git(&repo_dir, &["add", "."]);
        run_git(&repo_dir, &["commit", "-q", "-m", "release v0.2.0"]);
        run_git(&repo_dir, &["tag", "v0.2.0"]);

        let spec = format!("git+file://{}#v0.2.0", repo_dir.display());
        let work = tmp.path().join("work");
        let (cat_bytes, sig_opt, _) = fetch_git_catalog_with_sig(&spec, &work).await.unwrap();
        let (verified_cat, _) =
            verify_catalog_bytes(&cat_bytes, sig_opt.as_deref().unwrap(), None).unwrap();
        assert_eq!(verified_cat.entries.len(), 1);
        assert_eq!(verified_cat.entries[0].hash, expected_hash);

        let handler = GitSourceHandler { cache_dir: work };
        let zpf_codec::WitResult::Ok(cands) = handler.resolve(spec).await.unwrap() else {
            panic!("resolve failed");
        };
        assert_eq!(cands.len(), 1);
        let zpf_codec::WitResult::Ok(fetched) = handler.fetch(cands[0].clone()).await.unwrap()
        else {
            panic!("fetch failed");
        };
        assert_eq!(fetched.hash, expected_hash);
        let dl_bytes = fs::read(&fetched.path).unwrap();
        let verified_pkg = zpf_pack::verify_and_unpack_zpk(
            &dl_bytes,
            &tmp.path().join("unpacked"),
            &zpf_pack::UnpackLimits::default(),
            None,
        )
        .unwrap();
        assert_eq!(verified_pkg.pkg_hash, expected_hash);
    }
}
