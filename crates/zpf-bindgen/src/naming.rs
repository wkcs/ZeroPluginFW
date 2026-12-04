//! WIT 名字（kebab-case）到 Rust 标识符的转换与冲突检测。
//!
//! - 类型、variant/enum 分支：PascalCase（`chat-request` → `ChatRequest`）；
//! - 字段、函数、参数、模块：snake_case（`max-tokens` → `max_tokens`）；
//! - flags 的常量：SCREAMING_SNAKE_CASE（`read-only` → `READ_ONLY`）。
//!
//! WIT 的每个词要么全小写、要么全大写，转换时统一按“首字母大写、其余小写”或全小写处理，
//! 所以 `HTTP-client` 与 `http-client` 会得到相同的 Rust 名字，由冲突检测报错。
//! 以数字开头的词（`a-2b`）原样拼接：`a_2b` / `A2b`。
//!
//! Rust 关键字加 `r#` 前缀（`type` → `r#type`）；不能做 raw 标识符的 `self`、`Self`、`super`、
//! `crate` 加后缀 `_`。规范化之后撞名时报错，不自动改名。

use std::collections::BTreeMap;

/// 全部 Rust 关键字（严格、保留与各版本新增的）。
const KEYWORDS: &[&str] = &[
    "abstract", "as", "async", "await", "become", "box", "break", "const", "continue", "crate",
    "do", "dyn", "else", "enum", "extern", "false", "final", "fn", "for", "gen", "if", "impl",
    "in", "let", "loop", "macro", "match", "mod", "move", "mut", "override", "priv", "pub", "ref",
    "return", "self", "Self", "static", "struct", "super", "trait", "true", "try", "type",
    "typeof", "unsafe", "unsized", "use", "virtual", "where", "while", "yield",
];

/// 不能写成 raw 标识符的关键字。
const NOT_RAW: &[&str] = &["self", "Self", "super", "crate"];

fn words(name: &str) -> impl Iterator<Item = &str> {
    name.split('-').filter(|w| !w.is_empty())
}

/// 把拼好的名字处理成合法的 Rust 标识符：关键字加 `r#` 或后缀 `_`。
pub fn escape(ident: String) -> String {
    if NOT_RAW.contains(&ident.as_str()) {
        format!("{ident}_")
    } else if KEYWORDS.contains(&ident.as_str()) {
        format!("r#{ident}")
    } else {
        ident
    }
}

/// kebab-case → snake_case（未处理关键字）。
pub fn snake_raw(name: &str) -> String {
    words(name)
        .map(str::to_ascii_lowercase)
        .collect::<Vec<_>>()
        .join("_")
}

/// kebab-case → snake_case 标识符（已处理关键字）。
pub fn snake(name: &str) -> String {
    escape(snake_raw(name))
}

/// kebab-case → PascalCase 标识符（已处理关键字）。
pub fn pascal(name: &str) -> String {
    let mut out = String::new();
    for w in words(name) {
        let mut chars = w.chars();
        if let Some(first) = chars.next() {
            out.push(first.to_ascii_uppercase());
            out.extend(chars.map(|c| c.to_ascii_lowercase()));
        }
    }
    escape(out)
}

/// kebab-case → SCREAMING_SNAKE_CASE 标识符。
pub fn screaming(name: &str) -> String {
    escape(snake_raw(name).to_ascii_uppercase())
}

/// TypeScript / JavaScript 保留字与严格模式关键字。
const TS_KEYWORDS: &[&str] = &[
    "break",
    "case",
    "catch",
    "class",
    "const",
    "continue",
    "debugger",
    "default",
    "delete",
    "do",
    "else",
    "enum",
    "export",
    "extends",
    "false",
    "finally",
    "for",
    "function",
    "if",
    "import",
    "in",
    "instanceof",
    "new",
    "null",
    "return",
    "super",
    "switch",
    "this",
    "throw",
    "true",
    "try",
    "typeof",
    "var",
    "void",
    "while",
    "with",
    "as",
    "implements",
    "interface",
    "let",
    "package",
    "private",
    "protected",
    "public",
    "static",
    "yield",
    "await",
    "constructor",
    "eval",
    "arguments",
];

/// 将拼好的标识符转义为合法的 TypeScript 标识符（撞关键字时追加 `_`）。
pub fn ts_escape(ident: String) -> String {
    if TS_KEYWORDS.contains(&ident.as_str()) {
        format!("{ident}_")
    } else {
        ident
    }
}

/// kebab-case → camelCase（未转义关键字）。
pub fn camel_raw(name: &str) -> String {
    let mut out = String::new();
    for (idx, w) in words(name).enumerate() {
        if idx == 0 {
            out.push_str(&w.to_ascii_lowercase());
        } else {
            let mut chars = w.chars();
            if let Some(first) = chars.next() {
                out.push(first.to_ascii_uppercase());
                out.extend(chars.map(|c| c.to_ascii_lowercase()));
            }
        }
    }
    out
}

/// kebab-case → camelCase TypeScript 标识符（已转义关键字）。
pub fn ts_camel(name: &str) -> String {
    ts_escape(camel_raw(name))
}

/// kebab-case → PascalCase TypeScript 标识符（已转义关键字）。
pub fn ts_pascal(name: &str) -> String {
    let mut out = String::new();
    for w in words(name) {
        let mut chars = w.chars();
        if let Some(first) = chars.next() {
            out.push(first.to_ascii_uppercase());
            out.extend(chars.map(|c| c.to_ascii_lowercase()));
        }
    }
    ts_escape(out)
}

/// kebab-case → snake_case TypeScript 模块标识符（已转义关键字）。
pub fn ts_snake(name: &str) -> String {
    ts_escape(snake_raw(name))
}

/// 冲突检测：同一作用域里登记 `(目标语言名, WIT 原名)`，名字重复时返回两个原名。
#[derive(Default)]
pub struct Names {
    seen: BTreeMap<String, String>,
}

impl Names {
    /// 登记一个名字；与已登记的名字冲突时返回先登记的那个 WIT 原名。
    pub fn insert(&mut self, rust: &str, wit: &str) -> Result<(), String> {
        match self.seen.get(rust) {
            Some(prev) => Err(prev.clone()),
            None => {
                self.seen.insert(rust.to_string(), wit.to_string());
                Ok(())
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn snake_与_pascal_的基本转换() {
        assert_eq!(snake("max-tokens"), "max_tokens");
        assert_eq!(snake("id"), "id");
        assert_eq!(pascal("chat-request"), "ChatRequest");
        assert_eq!(pascal("x"), "X");
        assert_eq!(screaming("read-only"), "READ_ONLY");
    }

    #[test]
    fn 全大写的词按首字母大写处理() {
        assert_eq!(pascal("HTTP-client"), "HttpClient");
        assert_eq!(snake("HTTP-client"), "http_client");
        assert_eq!(screaming("HTTP-client"), "HTTP_CLIENT");
    }

    #[test]
    fn 数字开头的词原样拼接() {
        assert_eq!(snake("a-2b"), "a_2b");
        assert_eq!(pascal("a-2b"), "A2b");
        assert_eq!(pascal("v2-api"), "V2Api");
        assert_eq!(screaming("a-2b"), "A_2B");
    }

    #[test]
    fn 关键字加_raw_前缀() {
        assert_eq!(snake("type"), "r#type");
        assert_eq!(snake("async"), "r#async");
        assert_eq!(snake("gen"), "r#gen");
        assert_eq!(snake("match"), "r#match");
        // 拼接后才成为关键字的不算
        assert_eq!(snake("type-id"), "type_id");
    }

    #[test]
    fn 不能做_raw_标识符的关键字加后缀() {
        assert_eq!(snake("self"), "self_");
        assert_eq!(snake("super"), "super_");
        assert_eq!(snake("crate"), "crate_");
        assert_eq!(pascal("self"), "Self_");
    }

    #[test]
    fn 冲突检测返回先登记的原名() {
        let mut names = Names::default();
        names.insert(&pascal("a-2b"), "a-2b").unwrap();
        names.insert(&pascal("a-b"), "a-b").unwrap();
        assert_eq!(names.insert(&pascal("a2b"), "a2b"), Err("a-2b".to_string()));
        assert_eq!(
            names.insert(&pascal("A-B"), "A-B"),
            Err("a-b".to_string()),
            "大小写不同的词规范化后相同"
        );
    }
}
