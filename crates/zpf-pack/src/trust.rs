//! 信任库（`trust.toml`）、分级信任判定、密钥轮换/吊销与同公钥短指纹去重（06 章第 3.3 节、07 章第 2 节，收口 `M-3`）。

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::fs;
use std::path::Path;

use serde::{Deserialize, Serialize};
use zpf_kernel::ids::{short_fingerprint, validate_publisher, validate_short_fingerprint};
use zpf_kernel::manifest::LoaderKind;

use crate::error::{PackError, Result};
use crate::keys::{revoke_statement_message, rotate_statement_message, verify_ed25519};
use crate::signature::{SignatureFile, ROLE_AUDITOR};

/// 发布者信任级别（有序：`Catalog < Sandboxed < Isolated < Full`）。
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TrustLevel {
    /// 仅允许签署目录清单，不允许运行任何插件
    Catalog,
    /// 允许 `wasm`、`none`，以及强制使用 Deno 的 `js`
    Sandboxed,
    /// 允许 `wasm`、`none`、`js`，以及在全部授予权限均已被平台沙箱强制时的 `proc`/`exec`
    Isolated,
    /// 允许全部加载器（含进程内 `native` 与含“仅声明”权限的 `proc`）
    Full,
}

impl TrustLevel {
    pub fn parse(s: &str) -> Result<Self> {
        match s {
            "catalog" => Ok(Self::Catalog),
            "sandboxed" => Ok(Self::Sandboxed),
            "isolated" => Ok(Self::Isolated),
            "full" => Ok(Self::Full),
            other => Err(PackError::TrustDenied(format!(
                "未知的信任级别 `{other}`（期望 full|isolated|sandboxed|catalog）"
            ))),
        }
    }
}

impl fmt::Display for TrustLevel {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            Self::Catalog => "catalog",
            Self::Sandboxed => "sandboxed",
            Self::Isolated => "isolated",
            Self::Full => "full",
        };
        f.write_str(s)
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedPublisher {
    pub key: String,
    pub trust: TrustLevel,
    #[serde(default)]
    pub note: Option<String>,
    /// 可选的恢复密钥列表（允许签署该发布者密钥的 `revoke` 吊销声明）。
    #[serde(default)]
    pub recovery_keys: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedAuditor {
    pub key: String,
    #[serde(default)]
    pub note: Option<String>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum UnknownPublisherPolicy {
    #[default]
    Deny,
    Prompt,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustPolicy {
    #[serde(default)]
    pub native_requires_auditor: bool,
    #[serde(default)]
    pub require_auditor_exempt: Vec<String>,
    #[serde(default)]
    pub unknown_publisher: UnknownPublisherPolicy,
}

/// 目录清单中传播的密钥轮换或吊销声明（06 章第 3.3 节）。
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "lowercase")]
pub enum KeyStatement {
    Rotate {
        old: String,
        new: String,
        at: String,
        sig: String,
    },
    Revoke {
        key: String,
        since: String,
        #[serde(default)]
        reason: String,
        sig: String,
        /// 若由恢复密钥签署，注明签署者公钥；缺省表示由 `key` 自身签署。
        #[serde(default)]
        signer: Option<String>,
    },
}

/// 已生效的吊销记录。
#[derive(Debug, Clone)]
pub struct RevocationRecord {
    pub since: String,
    pub reason: String,
}

/// 本地信任库（对应 `$ZPF_HOME/trust.toml`）。
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustStore {
    #[serde(default)]
    pub publishers: BTreeMap<String, TrustedPublisher>,
    #[serde(default)]
    pub auditors: BTreeMap<String, TrustedAuditor>,
    #[serde(default)]
    pub policy: TrustPolicy,
    #[serde(skip)]
    pub revocations: BTreeMap<String, RevocationRecord>,
}

/// 加载器上下文信息（用于判定 `sandboxed` 下 JS 是否限制为 Deno，以及 `proc` 是否全部强制沙箱）。
#[derive(Debug, Clone, Copy, Default)]
pub struct RuntimeTrustContext {
    /// 当 `loader == js` 时是否强制只允许 Deno 引擎。
    pub js_is_deno_only: bool,
    /// 当 `loader == proc | exec` 时，所有授予权限是否均已由当前平台沙箱强制执行。
    pub proc_all_grants_enforced: bool,
}

impl TrustStore {
    pub fn parse(raw: &str) -> Result<Self> {
        let store: Self = toml::from_str(raw)
            .map_err(|e| PackError::TrustDenied(format!("解析 trust.toml 失败: {e}")))?;
        store.validate()?;
        Ok(store)
    }

    pub fn from_file(path: &Path) -> Result<Self> {
        let text = fs::read_to_string(path).map_err(|source| PackError::Io {
            path: path.to_path_buf(),
            source,
        })?;
        Self::parse(&text)
    }

    /// 加载信任库文件；文件不存在时返回空默认信任库。
    pub fn load(path: &Path) -> Result<Self> {
        if !path.exists() {
            return Ok(Self::default());
        }
        Self::from_file(path)
    }

    pub fn save(&self, path: &Path) -> Result<()> {
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                fs::create_dir_all(parent).map_err(|source| PackError::Io {
                    path: parent.to_path_buf(),
                    source,
                })?;
            }
        }
        let encoded = toml::to_string_pretty(self)
            .map_err(|e| PackError::Validation(format!("序列化 trust.toml 失败: {e}")))?;
        fs::write(path, encoded).map_err(|source| PackError::Io {
            path: path.to_path_buf(),
            source,
        })
    }

    pub fn validate(&self) -> Result<()> {
        for (alias, pub_entry) in &self.publishers {
            validate_publisher(&pub_entry.key)
                .map_err(|e| PackError::TrustDenied(format!("publishers.{alias}.key 无效: {e}")))?;
            for rk in &pub_entry.recovery_keys {
                validate_publisher(rk).map_err(|e| {
                    PackError::TrustDenied(format!("publishers.{alias}.recovery_keys 无效: {e}"))
                })?;
            }
        }
        for (alias, aud) in &self.auditors {
            validate_publisher(&aud.key)
                .map_err(|e| PackError::TrustDenied(format!("auditors.{alias}.key 无效: {e}")))?;
        }
        Ok(())
    }

    /// 按 8 位短指纹解析唯一公钥：若多个别名指向**同一个** `ed25519:...` 公钥，自动去重返回该公钥（收口遗留 `M-3`）；
    /// 只有当匹配到不同公钥时才报错。
    pub fn resolve_short_fingerprint(&self, short_fp: &str) -> Result<String> {
        validate_short_fingerprint(short_fp).map_err(PackError::TrustDenied)?;
        let matched_keys: BTreeSet<&str> = self
            .publishers
            .values()
            .map(|p| p.key.as_str())
            .filter(|k| short_fingerprint(k) == short_fp)
            .collect();
        match matched_keys.len() {
            0 => Err(PackError::TrustDenied(format!(
                "信任库中没有匹配短指纹 `{short_fp}` 的发布者"
            ))),
            1 => Ok((*matched_keys.iter().next().unwrap()).to_string()),
            _ => Err(PackError::TrustDenied(format!(
                "短指纹 `{short_fp}` 匹配到多个不同发布者公钥，请使用完整指纹消歧"
            ))),
        }
    }

    /// 查询某公钥在信任库中的最高信任级别及其对应的别名集合。
    pub fn lookup_publisher_key(&self, key: &str) -> Option<(TrustLevel, Vec<&str>)> {
        let mut max_trust: Option<TrustLevel> = None;
        let mut aliases = Vec::new();
        for (alias, entry) in &self.publishers {
            if entry.key == key {
                aliases.push(alias.as_str());
                max_trust = Some(match max_trust {
                    Some(cur) => cur.max(entry.trust),
                    None => entry.trust,
                });
            }
        }
        max_trust.map(|t| (t, aliases))
    }

    /// 应用一条密钥轮换或吊销声明（06 章第 3.3 节）。
    pub fn apply_statement(&mut self, stmt: &KeyStatement) -> Result<()> {
        match stmt {
            KeyStatement::Rotate { old, new, at, sig } => {
                validate_publisher(old).map_err(PackError::Signature)?;
                validate_publisher(new).map_err(PackError::Signature)?;
                let msg = rotate_statement_message(old, new, at);
                verify_ed25519(old, &msg, sig)?;

                // 将信任库中所有指向 old 的条目无缝迁移至 new（保留原信任级别与豁免别名）
                for entry in self.publishers.values_mut() {
                    if &entry.key == old {
                        entry.key = new.clone();
                    }
                }
                Ok(())
            }
            KeyStatement::Revoke {
                key,
                since,
                reason,
                sig,
                signer,
            } => {
                validate_publisher(key).map_err(PackError::Signature)?;
                let verify_key = match signer {
                    None => key.as_str(),
                    Some(sk) if sk == key => key.as_str(),
                    Some(sk) => {
                        let allowed = self
                            .publishers
                            .values()
                            .any(|p| &p.key == key && p.recovery_keys.iter().any(|rk| rk == sk));
                        if !allowed {
                            return Err(PackError::Signature(format!(
                                "公钥 `{sk}` 不是 `{key}` 在信任库中登记的恢复密钥"
                            )));
                        }
                        sk.as_str()
                    }
                };
                let msg = revoke_statement_message(key, since, reason);
                verify_ed25519(verify_key, &msg, sig)?;
                self.revocations.insert(
                    key.clone(),
                    RevocationRecord {
                        since: since.clone(),
                        reason: reason.clone(),
                    },
                );
                Ok(())
            }
        }
    }

    /// 计算发布者的生效信任级别（07 章第 2.3 节）：
    /// 默认 `min(store_trust, profile_trust)`；仅当 `accept_profile_trust == true` 时允许应用配置直接赋予信任。
    pub fn effective_trust(
        &self,
        publisher_key: &str,
        profile_requested: Option<TrustLevel>,
        accept_profile_trust: bool,
    ) -> Result<TrustLevel> {
        let store_trust = self.lookup_publisher_key(publisher_key).map(|(t, _)| t);
        match (store_trust, profile_requested, accept_profile_trust) {
            (Some(st), Some(pt), false) => Ok(st.min(pt)),
            (Some(st), None, _) => Ok(st),
            (_, Some(pt), true) => Ok(pt),
            (None, _, false) => Err(PackError::TrustDenied(format!(
                "未知发布者 `{publisher_key}` 未在信任库中登记（可执行 `zpf trust` 添加信任）"
            ))),
            (None, None, true) => Err(PackError::TrustDenied(format!(
                "发布者 `{publisher_key}` 在信任库与应用配置中均未指定信任级别"
            ))),
        }
    }

    /// 对一个已通过密码学验签的包执行完整信任策略判定（含吊销 `since` 检查、加载器门槛与审计签名要求）。
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_package(
        &self,
        publisher_key: &str,
        signed_at: &str,
        loader: LoaderKind,
        sig_file: &SignatureFile,
        profile_requested: Option<TrustLevel>,
        accept_profile_trust: bool,
        rt_ctx: RuntimeTrustContext,
    ) -> Result<TrustLevel> {
        // 1. 检查吊销声明（ISO-8601 UTC 字符串按字典序比较：signed_at >= since 一律拒绝）
        if let Some(rev) = self.revocations.get(publisher_key) {
            if signed_at >= rev.since.as_str() {
                return Err(PackError::TrustDenied(format!(
                    "发布者密钥 `{publisher_key}` 已自 {} 起吊销（原因：{}），拒绝签署于 {signed_at} 的包",
                    rev.since, rev.reason
                )));
            }
        }

        // 2. 计算生效信任级别
        let eff = self.effective_trust(publisher_key, profile_requested, accept_profile_trust)?;

        // 3. 对照 07 章第 2.1 / 3.2 节表格校验加载器门槛
        let required = match loader {
            LoaderKind::ContractOnly | LoaderKind::Wasm => TrustLevel::Sandboxed,
            LoaderKind::Js => {
                if eff == TrustLevel::Sandboxed && !rt_ctx.js_is_deno_only {
                    return Err(PackError::TrustDenied(
                        "sandboxed 信任级别的 JS 插件只允许在 Deno 引擎下运行（需设置 engines = [\"deno>=2\"]）"
                            .to_string(),
                    ));
                }
                TrustLevel::Sandboxed
            }
            LoaderKind::Proc | LoaderKind::Exec => {
                if rt_ctx.proc_all_grants_enforced {
                    TrustLevel::Isolated
                } else {
                    TrustLevel::Full
                }
            }
            LoaderKind::Native => TrustLevel::Full,
        };

        if eff < required {
            return Err(PackError::TrustDenied(format!(
                "发布者 `{publisher_key}` 当前生效信任级别为 `{eff}`，不足以加载 `{loader:?}` 插件（至少需要 `{required}`；可通过 `zpf trust` 调整）"
            )));
        }

        // 4. native 审计签名检查（07 章第 2.2 节）
        if loader == LoaderKind::Native && self.policy.native_requires_auditor {
            let aliases = self
                .lookup_publisher_key(publisher_key)
                .map(|(_, a)| a)
                .unwrap_or_default();
            let is_exempt = aliases
                .iter()
                .any(|a| self.policy.require_auditor_exempt.iter().any(|ex| ex == a));
            if !is_exempt {
                let trusted_auditor_keys: BTreeSet<&str> =
                    self.auditors.values().map(|a| a.key.as_str()).collect();
                let has_trusted_auditor = sig_file.signatures.iter().any(|s| {
                    s.role == ROLE_AUDITOR && trusted_auditor_keys.contains(s.key.as_str())
                });
                if !has_trusted_auditor {
                    return Err(PackError::TrustDenied(format!(
                        "策略要求非豁免发布者 `{publisher_key}` 的 native 插件必须附带至少一个受信 auditor 签名"
                    )));
                }
            }
        }

        Ok(eff)
    }

    /// 校验目录清单维护者是否至少具备 `catalog` 级别信任。
    pub fn verify_catalog_maintainer(&self, maintainer_key: &str) -> Result<TrustLevel> {
        let (lvl, _) = self.lookup_publisher_key(maintainer_key).ok_or_else(|| {
            PackError::TrustDenied(format!("目录清单维护者 `{maintainer_key}` 不在信任库中"))
        })?;
        if lvl < TrustLevel::Catalog {
            return Err(PackError::TrustDenied(format!(
                "维护者 `{maintainer_key}` 信任级别不足"
            )));
        }
        Ok(lvl)
    }
}
