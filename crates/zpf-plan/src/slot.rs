//! 兼容主版本槽位 `Slot = (publisher_fingerprint, name, compat_major)`（05 章第 2.1 节）。

use std::fmt;

use semver::Version;

/// 与 Cargo SemVer 规则一致的兼容主版本标识：
/// - `x.y.z (x >= 1)` -> `Major(x)`
/// - `0.y.z (y >= 1)` -> `ZeroMinor(y)`
/// - `0.0.z` -> `ZeroPatch(z)`
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CompatMajor {
    Major(u64),
    ZeroMinor(u64),
    ZeroPatch(u64),
}

impl CompatMajor {
    pub fn of(v: &Version) -> Self {
        if v.major >= 1 {
            Self::Major(v.major)
        } else if v.minor >= 1 {
            Self::ZeroMinor(v.minor)
        } else {
            Self::ZeroPatch(v.patch)
        }
    }
}

impl fmt::Display for CompatMajor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Major(x) => write!(f, "{x}.x"),
            Self::ZeroMinor(y) => write!(f, "0.{y}.x"),
            Self::ZeroPatch(z) => write!(f, "0.0.{z}"),
        }
    }
}

/// 求解器的基本排他槽位：同一槽位在一次解析中最多只能选中一个版本；
/// 不同 `compat` 或不同 `publisher` 的同名插件分属不同槽位，允许同时共存（05 章第 3 节）。
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Slot {
    pub publisher: String,
    pub name: String,
    pub compat: CompatMajor,
}

impl Slot {
    pub fn for_version(publisher: impl Into<String>, name: impl Into<String>, v: &Version) -> Self {
        Self {
            publisher: publisher.into(),
            name: name.into(),
            compat: CompatMajor::of(v),
        }
    }
}

impl fmt::Display for Slot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "{}#{}@{}",
            self.name,
            zpf_kernel::ids::short_fingerprint(&self.publisher),
            self.compat
        )
    }
}
