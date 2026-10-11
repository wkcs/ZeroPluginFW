//! 选择器：以逗号分隔的属性等值条件（01 章 4.2 节）。
//!
//! 示例：`vendor=openai,region=cn`。各条件之间是“与”的关系。
//! 特殊键 `zpf.provider=<插件名>` 用来指定某个具体的提供者。

use std::collections::BTreeMap;

/// 内核保留的特殊键：提供者的插件名。
pub const PROVIDER_KEY: &str = "zpf.provider";

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Selector {
    conditions: Vec<(String, String)>,
}

impl Selector {
    /// 解析选择器文本。空串（或只有空白）表示“不限”。
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut conditions = Vec::new();
        if text.trim().is_empty() {
            return Ok(Self { conditions });
        }
        for part in text.split(',') {
            let (key, value) = part
                .split_once('=')
                .ok_or_else(|| format!("选择器条件 `{}` 缺少 `=`", part.trim()))?;
            let (key, value) = (key.trim(), value.trim());
            if key.is_empty() {
                return Err(format!("选择器条件 `{}` 的键为空", part.trim()));
            }
            conditions.push((key.to_string(), value.to_string()));
        }
        Ok(Self { conditions })
    }

    pub fn is_empty(&self) -> bool {
        self.conditions.is_empty()
    }

    /// 判断某个提供者（插件名为 `provider`，属性为 `attrs`）是否满足全部条件。
    pub fn matches(&self, provider: &str, attrs: &BTreeMap<String, String>) -> bool {
        self.conditions.iter().all(|(key, value)| {
            if key == PROVIDER_KEY {
                provider == value
            } else {
                attrs.get(key) == Some(value)
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn attrs(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn empty_selector_matches_everything() {
        for text in ["", "   "] {
            let s = Selector::parse(text).unwrap();
            assert!(s.is_empty());
            assert!(s.matches("any", &attrs(&[])));
        }
    }

    #[test]
    fn conditions_are_anded() {
        let s = Selector::parse("vendor=openai, region=cn").unwrap();
        assert!(s.matches("p", &attrs(&[("vendor", "openai"), ("region", "cn")])));
        assert!(!s.matches("p", &attrs(&[("vendor", "openai")])));
        assert!(!s.matches("p", &attrs(&[("vendor", "openai"), ("region", "us")])));
    }

    #[test]
    fn provider_key_matches_the_plugin_name() {
        let s = Selector::parse("zpf.provider=zero.llm.openai").unwrap();
        assert!(s.matches("zero.llm.openai", &attrs(&[])));
        assert!(!s.matches("zero.llm.claude", &attrs(&[])));
    }

    #[test]
    fn empty_value_is_allowed_and_must_match_exactly() {
        let s = Selector::parse("tag=").unwrap();
        assert!(s.matches("p", &attrs(&[("tag", "")])));
        assert!(!s.matches("p", &attrs(&[])));
    }

    #[test]
    fn malformed_selectors_are_rejected() {
        assert!(Selector::parse("vendor").unwrap_err().contains("缺少"));
        assert!(Selector::parse("=x").unwrap_err().contains("键为空"));
        assert!(Selector::parse("a=1,,b=2").is_err());
        assert!(Selector::parse("a=1,").is_err());
    }
}
