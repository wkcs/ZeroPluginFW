//! `zpf-plan` 错误定义与可验证推导链表示（05 章第 6 节）。

use std::path::PathBuf;

use semver::Version;

use crate::slot::Slot;

pub type Result<T> = std::result::Result<T, PlanError>;

/// 依赖类型区分：插件硬依赖 vs 契约依赖。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum DepKind {
    Plugin,
    Contract,
}

impl DepKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Plugin => "插件依赖",
            Self::Contract => "契约依赖",
        }
    }
}

/// 求解失败推导链中的单步事实（可由测试器逐条核验，满足 05 章第 7 节属性测试要求）。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProofStep {
    /// 根请求声明了某个包约束。
    RootRequires {
        kind: DepKind,
        publisher: String,
        name: String,
        req: String,
    },
    /// 运行期增量解析固定了已激活插件的版本。
    PinnedActive {
        publisher: String,
        name: String,
        version: Version,
    },
    /// 某个具体候选包声明了对下游包的约束。
    PackageRequires {
        from_publisher: String,
        from_name: String,
        from_version: Version,
        kind: DepKind,
        dep_publisher: String,
        dep_name: String,
        req: String,
    },
    /// 包宇宙中不存在任何满足该约束的候选版本。
    NoMatchingCandidate {
        kind: DepKind,
        publisher: String,
        name: String,
        req: String,
    },
    /// 同一 `Slot` 上两条约束不存在公共可满足版本。
    SlotConflict {
        slot: Slot,
        by_a: String,
        req_a: String,
        by_b: String,
        req_b: String,
    },
    /// 满足局部约束的所有候选版本都因下游冲突被排除。
    AllCandidatesEliminated {
        publisher: String,
        name: String,
        req: String,
        eliminated: Vec<(Version, String)>,
    },
}

impl std::fmt::Display for ProofStep {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::RootRequires {
                kind,
                publisher,
                name,
                req,
            } => write!(
                f,
                "应用配置需要{} `{name}`（发布者 {}）满足 `{req}`",
                kind.label(),
                zpf_kernel::ids::short_fingerprint(publisher)
            ),
            Self::PinnedActive {
                publisher,
                name,
                version,
            } => write!(
                f,
                "运行中的插件 `{name}`（发布者 {}）已固定在版本 {version}",
                zpf_kernel::ids::short_fingerprint(publisher)
            ),
            Self::PackageRequires {
                from_name,
                from_version,
                kind,
                dep_name,
                req,
                ..
            } => write!(
                f,
                "{from_name} {from_version} 需要{} {dep_name} {req}",
                kind.label()
            ),
            Self::NoMatchingCandidate {
                kind,
                publisher,
                name,
                req,
            } => write!(
                f,
                "没有找到满足{} `{name} {req}`（发布者 {}）的可用候选版本",
                kind.label(),
                zpf_kernel::ids::short_fingerprint(publisher)
            ),
            Self::SlotConflict {
                slot,
                by_a,
                req_a,
                by_b,
                req_b,
            } => write!(
                f,
                "{by_a} 要求 `{req_a}`，而 {by_b} 要求 `{req_b}`；`{}` 在发布者 {} 下的 `{}` 槽位只能选一个版本",
                slot.name,
                zpf_kernel::ids::short_fingerprint(&slot.publisher),
                slot.compat
            ),
            Self::AllCandidatesEliminated {
                name,
                req,
                eliminated,
                ..
            } => {
                let details: Vec<String> = eliminated
                    .iter()
                    .map(|(v, why)| format!("{v}（{why}）"))
                    .collect();
                write!(
                    f,
                    "`{name}` 满足 `{req}` 的全部候选均不可用：{}",
                    details.join("；")
                )
            }
        }
    }
}

/// 结构化无解诊断结果。
#[derive(Debug, Clone)]
pub struct SolveFailure {
    pub steps: Vec<ProofStep>,
    pub suggestions: Vec<String>,
}

impl std::fmt::Display for SolveFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        writeln!(f, "无法解析：")?;
        for step in &self.steps {
            writeln!(f, "  {step}")?;
        }
        for sug in &self.suggestions {
            writeln!(f, "建议：{sug}")?;
        }
        Ok(())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum PlanError {
    #[error("I/O 错误 ({path}): {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("{0}")]
    Unsolvable(Box<SolveFailure>),

    #[error("能力缺失：插件 `{requester}` 要求接口 `{interface}` 至少 {min} 个提供者（当前 {actual} 个）{candidate_hint}")]
    MissingCapability {
        requester: String,
        interface: String,
        min: u32,
        actual: u32,
        candidate_hint: String,
    },

    #[error(
        "隐式加载器缺失：插件 `{requester}` 使用 `{loader}` 加载器，但应用中没有对应的加载器提供者"
    )]
    MissingLoader { requester: String, loader: String },

    #[error("启动依赖存在环：{cycle}{lazy_hint}")]
    DependencyCycle { cycle: String, lazy_hint: String },

    #[error("{0}")]
    CatalogHashConflict(Box<CatalogHashConflictDetail>),

    #[error("锁文件校验失败（--locked）：{0}")]
    LockedMismatch(String),

    #[error("{0}")]
    HashMismatch(Box<HashMismatchDetail>),

    #[error("应用配置分层违规（`{overlay}` 覆盖 `{base}` 的 `{field}`）：{reason}")]
    OverlayViolation {
        base: String,
        overlay: String,
        field: String,
        reason: String,
    },

    #[error("配置或格式错误: {0}")]
    InvalidFormat(String),

    #[error(transparent)]
    Pack(#[from] zpf_pack::PackError),
}

#[derive(Debug, Clone)]
pub struct CatalogHashConflictDetail {
    pub publisher: String,
    pub name: String,
    pub version: Version,
    pub first_catalog: String,
    pub first_hash: String,
    pub second_catalog: String,
    pub second_hash: String,
}

impl std::fmt::Display for CatalogHashConflictDetail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "目录清单哈希冲突：包 `{}` {}（发布者 {}）在 `{}` 中为 `{}`，但在 `{}` 中为 `{}`",
            self.name,
            self.version,
            self.publisher,
            self.first_catalog,
            self.first_hash,
            self.second_catalog,
            self.second_hash
        )
    }
}

#[derive(Debug, Clone)]
pub struct HashMismatchDetail {
    pub name: String,
    pub version: Version,
    pub locator: String,
    pub expected: String,
    pub actual: String,
}

impl std::fmt::Display for HashMismatchDetail {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "包哈希与锁文件不一致：包 `{}` {}（来源 `{}`）期望哈希 `{}`，实际为 `{}`",
            self.name, self.version, self.locator, self.expected, self.actual
        )
    }
}
