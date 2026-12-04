//! 类型定义的生成，严格按计划“类型映射”表与 `zpf-codec/tests/serde_equiv.rs` 的约束清单。
//!
//! - 嵌套位置（`list`/`option`/`tuple`/`result`/variant 载荷/别名右侧）：`f32`/`f64` 用
//!   `F32`/`F64`，`list<u8>` 用 `ByteBuf`；
//! - record 字段位置：`f32`/`f64` 用原生类型加 `with = "…_shortest"`，`list<u8>` 用 `Vec<u8>` 加
//!   `with = "…serde_bytes"`；解析到 `option` 的字段（含经由别名）加 `default`；
//! - record 字段按“编码后键的字节序”（先长度、再字节）声明，每个字段 `rename` 成 WIT 原名；
//! - variant/enum 的每个分支 `rename` 成 WIT 原名（与 `rename_all = "kebab-case"` 等价，但对
//!   `a-2b` 之类的名字也正确）；有载荷的分支只用 newtype 形式；
//! - `own<R>` / `borrow<R>` 写成资源类型 `R`（由 B3 生成）；含句柄的类型只派生 `Debug`。
//!
//! 标准库类型一律写全路径（`::std::vec::Vec`），契约里的类型名（如 `vec`）不会遮蔽它们。

use zpf_contract::{Type, TypeDef, TypeDefKind};

use crate::emit::{Cx, Gen};
use crate::naming::{pascal, screaming, snake, Names};
use crate::writer::Writer;
use crate::BindgenError;

const SERDE_CRATE: &str = "#[serde(crate = \"::zpf_codec::serde\")]";
const DERIVE_DATA: &str =
    "#[derive(Debug, Clone, PartialEq, __serde::Serialize, __serde::Deserialize)]";
const DERIVE_HANDLES: &str = "#[derive(Debug, __serde::Serialize, __serde::Deserialize)]";
const DERIVE_ENUM: &str =
    "#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, __serde::Serialize, __serde::Deserialize)]";
const DERIVE_FLAGS: &str = "#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]";
const DERIVE_OPEN_DATA: &str = "#[derive(Debug, Clone, PartialEq)]";
const DERIVE_OPEN_HANDLES: &str = "#[derive(Debug)]";
const DERIVE_OPEN_ENUM: &str = "#[derive(Debug, Clone, PartialEq, Eq, Hash)]";
const DERIVE_OPEN_FLAGS: &str = "#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]";
const UNKNOWN_DOC: &str = "/// 本端契约不认识的分支；只用于接收与透传，业务代码不应主动构造。";

const F32: &str = "::zpf_codec::serde_support::F32";
const F64: &str = "::zpf_codec::serde_support::F64";
const BYTE_BUF: &str = "::zpf_codec::serde_support::serde_bytes::ByteBuf";

/// flags 的位集是 `u64`。
const MAX_FLAGS: usize = 64;

impl Gen<'_> {
    pub(crate) fn typedef(
        &self,
        out: &mut Writer,
        cx: &Cx<'_>,
        t: &TypeDef,
    ) -> Result<(), BindgenError> {
        let name = pascal(&t.name);
        let path = format!("{}.{}", cx.iface.name, t.name);
        out.docs(&t.docs);
        match &t.kind {
            TypeDefKind::Record(fields) => {
                let mut names = Names::default();
                for f in fields {
                    self.unique(&mut names, &snake(&f.name), &f.name, &path, "字段")?;
                }
                out.line(self.derive(&t.kind));
                out.line(SERDE_CRATE);
                if fields.is_empty() {
                    out.line(format!("pub struct {name} {{}}"));
                    return Ok(());
                }
                let mut sorted: Vec<_> = fields.iter().collect();
                sorted.sort_by(|a, b| {
                    (a.name.len(), a.name.as_bytes()).cmp(&(b.name.len(), b.name.as_bytes()))
                });
                out.open(format!("pub struct {name} {{"));
                for f in sorted {
                    let (ty, with) = self.field_type(&f.ty);
                    let mut attr = format!("rename = \"{}\"", f.name);
                    if let Some(with) = with {
                        attr.push_str(&format!(", with = \"{with}\""));
                    }
                    if self.is_option(&f.ty) {
                        attr.push_str(", default");
                    }
                    out.line(format!("#[serde({attr})]"));
                    out.line(format!("pub {}: {ty},", snake(&f.name)));
                }
                out.close("}");
            }
            TypeDefKind::Variant(cases) => {
                let mut names = Names::default();
                for c in cases {
                    self.unique(&mut names, &pascal(&c.name), &c.name, &path, "分支")?;
                }
                if t.open {
                    self.reserve_unknown(&mut names, &path, "variant")?;
                    self.open_variant(out, &name, &t.name, cases);
                } else {
                    out.line(self.derive(&t.kind));
                    out.line(SERDE_CRATE);
                    enum_block(out, &name, cases.is_empty(), |out| {
                        for c in cases {
                            out.line(format!("#[serde(rename = \"{}\")]", c.name));
                            match &c.ty {
                                Some(ty) => out.line(format!(
                                    "{}({}),",
                                    pascal(&c.name),
                                    self.rust_type(ty)
                                )),
                                None => out.line(format!("{},", pascal(&c.name))),
                            }
                        }
                    });
                }
            }
            TypeDefKind::Enum(cases) => {
                let mut names = Names::default();
                for c in cases {
                    self.unique(&mut names, &pascal(c), c, &path, "分支")?;
                }
                if t.open {
                    self.reserve_unknown(&mut names, &path, "enum")?;
                    open_enum(out, &name, cases);
                } else {
                    out.line(DERIVE_ENUM);
                    out.line(SERDE_CRATE);
                    enum_block(out, &name, cases.is_empty(), |out| {
                        for c in cases {
                            out.line(format!("#[serde(rename = \"{c}\")]"));
                            out.line(format!("{},", pascal(c)));
                        }
                    });
                }
            }
            TypeDefKind::Flags(flags) => {
                if flags.len() > MAX_FLAGS {
                    return Err(self.err(
                        path,
                        format!(
                            "flags 至多 {MAX_FLAGS} 个标志（位集是 u64），实际有 {} 个",
                            flags.len()
                        ),
                    ));
                }
                let mut names = Names::default();
                for f in flags {
                    self.unique(&mut names, &screaming(f), f, &path, "标志")?;
                }
                if t.open {
                    open_flags_type(out, &name, &t.name, flags);
                } else {
                    flags_type(out, &name, &t.name, flags);
                }
            }
            TypeDefKind::Alias(ty) => {
                out.line(format!("pub type {name} = {};", self.rust_type(ty)));
            }
        }
        Ok(())
    }

    fn unique(
        &self,
        names: &mut Names,
        rust: &str,
        wit: &str,
        path: &str,
        what: &str,
    ) -> Result<(), BindgenError> {
        names.insert(rust, wit).map_err(|prev| {
            self.err(
                format!("{path}.{wit}"),
                format!("{what} `{wit}` 与 `{prev}` 生成的 Rust 名字都是 `{rust}`"),
            )
        })
    }

    fn reserve_unknown(
        &self,
        names: &mut Names,
        path: &str,
        kind: &str,
    ) -> Result<(), BindgenError> {
        names.insert("Unknown", "@open").map_err(|prev| {
            self.err(
                format!("{path}.{prev}"),
                format!("开放 {kind} 的保留兜底分支 `Unknown` 与分支 `{prev}` 冲突"),
            )
        })
    }

    /// 开放 variant（ADR-015）：`#[non_exhaustive]` 枚举 + `Unknown(UnknownCase)`，
    /// 手写 `Serialize` 并实现 `OpenVariant`。
    fn open_variant(&self, out: &mut Writer, name: &str, wit: &str, cases: &[zpf_contract::Case]) {
        let handles = cases
            .iter()
            .any(|c| c.ty.as_ref().is_some_and(|t| self.has_handle(t)));
        out.line(if handles {
            DERIVE_OPEN_HANDLES
        } else {
            DERIVE_OPEN_DATA
        });
        out.line("#[non_exhaustive]");
        out.open(format!("pub enum {name} {{"));
        for c in cases {
            match &c.ty {
                Some(ty) => out.line(format!("{}({}),", pascal(&c.name), self.rust_type(ty))),
                None => out.line(format!("{},", pascal(&c.name))),
            }
        }
        out.line(UNKNOWN_DOC);
        out.line("Unknown(::zpf_codec::serde_support::UnknownCase),");
        out.close("}");

        out.sep();
        out.open(format!("impl __serde::Serialize for {name} {{"));
        out.open(
            "fn serialize<S: __serde::Serializer>(&self, s: S) -> ::std::result::Result<S::Ok, S::Error> {",
        );
        out.open("match self {");
        for c in cases {
            let rust = pascal(&c.name);
            let w = &c.name;
            match &c.ty {
                None => out.line(format!(
                    "Self::{rust} => ::zpf_codec::serde_support::ser_unit(s, \"{w}\"),"
                )),
                Some(_) => out.line(format!(
                    "Self::{rust}(v) => ::zpf_codec::serde_support::ser_payload(s, \"{w}\", v),"
                )),
            }
        }
        out.line("Self::Unknown(u) => __serde::Serialize::serialize(u, s),");
        out.close("}");
        out.close("}");
        out.close("}");

        let units: Vec<_> = cases.iter().filter(|c| c.ty.is_none()).collect();
        let payloads: Vec<_> = cases.iter().filter(|c| c.ty.is_some()).collect();

        out.sep();
        out.open(format!(
            "impl ::zpf_codec::serde_support::OpenVariant for {name} {{"
        ));
        out.line(format!("const NAME: &'static str = \"{wit}\";"));
        out.sep();
        out.open("fn unit(case: &str) -> ::std::option::Option<Self> {");
        if units.is_empty() {
            out.line("let _ = case;");
            out.line("::std::option::Option::None");
        } else {
            out.open("match case {");
            for c in &units {
                out.line(format!(
                    "\"{}\" => ::std::option::Option::Some(Self::{}),",
                    c.name,
                    pascal(&c.name)
                ));
            }
            out.line("_ => ::std::option::Option::None,");
            out.close("}");
        }
        out.close("}");
        out.sep();
        out.open("fn has_payload(case: &str) -> bool {");
        if payloads.is_empty() {
            out.line("let _ = case;");
            out.line("false");
        } else {
            let pat: Vec<String> = payloads.iter().map(|c| format!("\"{}\"", c.name)).collect();
            out.line(format!("::std::matches!(case, {})", pat.join(" | ")));
        }
        out.close("}");
        out.sep();
        out.open(
            "fn payload<'de, A: __serde::de::MapAccess<'de>>(case: &str, map: &mut A) -> ::std::result::Result<Self, A::Error> {",
        );
        if payloads.is_empty() {
            out.line("let _ = (case, map);");
            out.line("::std::unreachable!(\"调用方已检查 has_payload\")");
        } else {
            out.open("match case {");
            for c in &payloads {
                out.line(format!(
                    "\"{}\" => map.next_value().map(Self::{}),",
                    c.name,
                    pascal(&c.name)
                ));
            }
            out.line("_ => ::std::unreachable!(\"调用方已检查 has_payload\"),");
            out.close("}");
        }
        out.close("}");
        out.sep();
        out.open("fn unknown(u: ::zpf_codec::serde_support::UnknownCase) -> Self {");
        out.line("Self::Unknown(u)");
        out.close("}");
        out.close("}");

        out.sep();
        out.open(format!("impl<'de> __serde::Deserialize<'de> for {name} {{"));
        out.open(
            "fn deserialize<D: __serde::Deserializer<'de>>(d: D) -> ::std::result::Result<Self, D::Error> {",
        );
        out.line("::zpf_codec::serde_support::deserialize_open_variant(d)");
        out.close("}");
        out.close("}");
    }

    fn derive(&self, kind: &TypeDefKind) -> &'static str {
        let handles = match kind {
            TypeDefKind::Record(fields) => fields.iter().any(|f| self.has_handle(&f.ty)),
            TypeDefKind::Variant(cases) => cases
                .iter()
                .any(|c| c.ty.as_ref().is_some_and(|t| self.has_handle(t))),
            _ => false,
        };
        if handles {
            DERIVE_HANDLES
        } else {
            DERIVE_DATA
        }
    }

    /// record 字段位置的 Rust 类型与 `with` 模块。
    pub(crate) fn field_type(&self, ty: &Type) -> (String, Option<&'static str>) {
        match ty {
            Type::F32 => (
                "f32".into(),
                Some("::zpf_codec::serde_support::f32_shortest"),
            ),
            Type::F64 => (
                "f64".into(),
                Some("::zpf_codec::serde_support::f64_shortest"),
            ),
            Type::List(inner) if **inner == Type::U8 => (
                "::std::vec::Vec<u8>".into(),
                Some("::zpf_codec::serde_support::serde_bytes"),
            ),
            other => (self.rust_type(other), None),
        }
    }

    /// 嵌套位置的 Rust 类型。外部类型与资源已经 `pub use` 进当前模块，直接写名字。
    pub(crate) fn rust_type(&self, ty: &Type) -> String {
        match ty {
            Type::Bool => "bool".into(),
            Type::U8 => "u8".into(),
            Type::U16 => "u16".into(),
            Type::U32 => "u32".into(),
            Type::U64 => "u64".into(),
            Type::S8 => "i8".into(),
            Type::S16 => "i16".into(),
            Type::S32 => "i32".into(),
            Type::S64 => "i64".into(),
            Type::F32 => F32.into(),
            Type::F64 => F64.into(),
            Type::Char => "char".into(),
            Type::String => "::std::string::String".into(),
            Type::List(inner) if **inner == Type::U8 => BYTE_BUF.into(),
            Type::List(inner) => format!("::std::vec::Vec<{}>", self.rust_type(inner)),
            Type::Option(inner) => format!("::std::option::Option<{}>", self.rust_type(inner)),
            Type::Tuple(items) => match items.as_slice() {
                [one] => format!("({},)", self.rust_type(one)),
                items => {
                    let items: Vec<String> = items.iter().map(|t| self.rust_type(t)).collect();
                    format!("({})", items.join(", "))
                }
            },
            Type::Result { ok, err } => {
                let side = |t: &Option<Box<Type>>| match t {
                    Some(t) => self.rust_type(t),
                    None => "()".into(),
                };
                format!("::zpf_codec::WitResult<{}, {}>", side(ok), side(err))
            }
            Type::Named(r) => pascal(&r.name),
            Type::Own(r) | Type::Borrow(r) => pascal(r),
            Type::Stream(_) => unreachable!("嵌套位置的 stream 已在校验阶段拒绝"),
        }
    }

    /// 类型里（穿过命名类型）是否含有句柄。环已被 `expand_interface` 拒绝。
    pub(crate) fn has_handle(&self, ty: &Type) -> bool {
        match ty {
            Type::Own(_) | Type::Borrow(_) => true,
            Type::List(t) | Type::Option(t) | Type::Stream(t) => self.has_handle(t),
            Type::Tuple(items) => items.iter().any(|t| self.has_handle(t)),
            Type::Result { ok, err } => ok.iter().chain(err).any(|t| self.has_handle(t)),
            Type::Named(r) => match self.contract.resolve_ref(r).map(|d| &d.kind) {
                Some(TypeDefKind::Record(fields)) => fields.iter().any(|f| self.has_handle(&f.ty)),
                Some(TypeDefKind::Variant(cases)) => cases
                    .iter()
                    .any(|c| c.ty.as_ref().is_some_and(|t| self.has_handle(t))),
                Some(TypeDefKind::Alias(t)) => self.has_handle(t),
                Some(TypeDefKind::Enum(_) | TypeDefKind::Flags(_)) | None => false,
            },
            _ => false,
        }
    }

    /// 类型里（穿过命名类型）是否含有 `borrow<R>`。`own<R>` 不算。
    pub(crate) fn contains_borrow(&self, ty: &Type) -> bool {
        match ty {
            Type::Borrow(_) => true,
            Type::List(t) | Type::Option(t) | Type::Stream(t) => self.contains_borrow(t),
            Type::Tuple(items) => items.iter().any(|t| self.contains_borrow(t)),
            Type::Result { ok, err } => ok.iter().chain(err).any(|t| self.contains_borrow(t)),
            Type::Named(r) => match self.contract.resolve_ref(r).map(|d| &d.kind) {
                Some(TypeDefKind::Record(fields)) => {
                    fields.iter().any(|f| self.contains_borrow(&f.ty))
                }
                Some(TypeDefKind::Variant(cases)) => cases
                    .iter()
                    .any(|c| c.ty.as_ref().is_some_and(|t| self.contains_borrow(t))),
                Some(TypeDefKind::Alias(t)) => self.contains_borrow(t),
                _ => false,
            },
            _ => false,
        }
    }

    /// 类型（穿过别名）是否是 `option<T>`：这样的 record 字段缺失时视为 none。
    pub(crate) fn is_option(&self, ty: &Type) -> bool {
        match ty {
            Type::Option(_) => true,
            Type::Named(r) => match self.contract.resolve_ref(r).map(|d| &d.kind) {
                Some(TypeDefKind::Alias(t)) => self.is_option(t),
                _ => false,
            },
            _ => false,
        }
    }
}

/// `pub enum name { ... }`；没有分支时写成 `pub enum name {}`。
fn enum_block(out: &mut Writer, name: &str, empty: bool, body: impl FnOnce(&mut Writer)) {
    if empty {
        out.line(format!("pub enum {name} {{}}"));
    } else {
        out.open(format!("pub enum {name} {{"));
        body(out);
        out.close("}");
    }
}

/// flags：`u64` 位集，手写 serde（按声明顺序只输出置位的名字；未知或重复的名字报错）。
fn flags_type(out: &mut Writer, name: &str, wit: &str, flags: &[String]) {
    let all: u64 = if flags.len() == MAX_FLAGS {
        u64::MAX
    } else {
        (1u64 << flags.len()) - 1
    };
    out.line(DERIVE_FLAGS);
    out.open(format!("pub struct {name} {{"));
    out.line("bits: u64,");
    out.close("}");

    out.sep();
    out.open(format!("impl {name} {{"));
    for (i, f) in flags.iter().enumerate() {
        out.line(format!(
            "pub const {}: Self = Self {{ bits: 1 << {i} }};",
            screaming(f)
        ));
    }
    let names: Vec<String> = flags
        .iter()
        .enumerate()
        .map(|(i, f)| format!("(\"{f}\", 1 << {i})"))
        .collect();
    out.line(format!(
        "const __NAMES: [(&'static str, u64); {}] = [{}];",
        flags.len(),
        names.join(", ")
    ));
    out.sep();
    out.line("/// 不含任何标志。");
    out.open("pub const fn empty() -> Self {");
    out.line("Self { bits: 0 }");
    out.close("}");
    out.sep();
    out.line("/// 含全部标志。");
    out.open("pub const fn all() -> Self {");
    out.line(format!("Self {{ bits: {all:#x} }}"));
    out.close("}");
    out.sep();
    out.line("/// 位集的原始值（第 i 个声明的标志是第 i 位）。");
    out.open("pub const fn bits(self) -> u64 {");
    out.line("self.bits");
    out.close("}");
    out.sep();
    out.line("/// 是否不含任何标志。");
    out.open("pub const fn is_empty(self) -> bool {");
    out.line("self.bits == 0");
    out.close("}");
    out.sep();
    out.line("/// 是否含有 `other` 的全部标志。");
    out.open("pub const fn contains(self, other: Self) -> bool {");
    out.line("self.bits & other.bits == other.bits");
    out.close("}");
    out.sep();
    out.line("/// 加入 `other` 的全部标志。");
    out.open("pub fn insert(&mut self, other: Self) {");
    out.line("self.bits |= other.bits;");
    out.close("}");
    out.sep();
    out.line("/// 去掉 `other` 的全部标志。");
    out.open("pub fn remove(&mut self, other: Self) {");
    out.line("self.bits &= !other.bits;");
    out.close("}");
    out.sep();
    out.line("/// 并集。");
    out.open("pub const fn union(self, other: Self) -> Self {");
    out.line("Self { bits: self.bits | other.bits }");
    out.close("}");
    out.close("}");

    out.sep();
    out.open(format!("impl ::std::ops::BitOr for {name} {{"));
    out.line("type Output = Self;");
    out.sep();
    out.open("fn bitor(self, other: Self) -> Self {");
    out.line("self.union(other)");
    out.close("}");
    out.close("}");

    out.sep();
    out.open(format!("impl ::std::ops::BitOrAssign for {name} {{"));
    out.open("fn bitor_assign(&mut self, other: Self) {");
    out.line("self.insert(other);");
    out.close("}");
    out.close("}");

    out.sep();
    out.open(format!("impl __serde::Serialize for {name} {{"));
    out.open(
        "fn serialize<S: __serde::Serializer>(&self, s: S) -> ::std::result::Result<S::Ok, S::Error> {",
    );
    out.line("use __serde::ser::SerializeSeq as _;");
    out.line("let set = |bit: u64| self.bits & bit != 0;");
    out.line("let count = Self::__NAMES.iter().filter(|(_, bit)| set(*bit)).count();");
    out.line("let mut seq = s.serialize_seq(Some(count))?;");
    out.open("for (name, bit) in Self::__NAMES {");
    out.open("if set(bit) {");
    out.line("seq.serialize_element(name)?;");
    out.close("}");
    out.close("}");
    out.line("seq.end()");
    out.close("}");
    out.close("}");

    out.sep();
    out.open(format!("impl<'de> __serde::Deserialize<'de> for {name} {{"));
    out.open(
        "fn deserialize<D: __serde::Deserializer<'de>>(d: D) -> ::std::result::Result<Self, D::Error> {",
    );
    out.line("use __serde::de::Error as _;");
    out.line(
        "let names = <::std::vec::Vec<::std::string::String> as __serde::Deserialize>::deserialize(d)?;",
    );
    out.line("let mut out = Self::empty();");
    out.open("for name in &names {");
    out.open(
        "let Some(&(_, bit)) = Self::__NAMES.iter().find(|(n, _)| *n == name.as_str()) else {",
    );
    out.line(format!(
        "return Err(D::Error::custom(::std::format!(\"flags `{wit}` 中没有名为 `{{name}}` 的标志\")));"
    ));
    out.close("};");
    out.open("if out.bits & bit != 0 {");
    out.line(format!(
        "return Err(D::Error::custom(::std::format!(\"flags `{wit}` 中的标志 `{{name}}` 重复\")));"
    ));
    out.close("}");
    out.line("out.bits |= bit;");
    out.close("}");
    out.line("Ok(out)");
    out.close("}");
    out.close("}");
}

/// 开放 enum（ADR-015）：`#[non_exhaustive]` 枚举 + `Unknown(String)`，用文本往返序列化。
fn open_enum(out: &mut Writer, name: &str, cases: &[String]) {
    out.line(DERIVE_OPEN_ENUM);
    out.line("#[non_exhaustive]");
    out.open(format!("pub enum {name} {{"));
    for c in cases {
        out.line(format!("{},", pascal(c)));
    }
    out.line(UNKNOWN_DOC);
    out.line("Unknown(::std::string::String),");
    out.close("}");

    out.sep();
    out.open(format!("impl __serde::Serialize for {name} {{"));
    out.open(
        "fn serialize<S: __serde::Serializer>(&self, s: S) -> ::std::result::Result<S::Ok, S::Error> {",
    );
    out.open("let name = match self {");
    for c in cases {
        out.line(format!("Self::{} => \"{c}\",", pascal(c)));
    }
    out.line("Self::Unknown(u) => u.as_str(),");
    out.close("};");
    out.line("s.serialize_str(name)");
    out.close("}");
    out.close("}");

    out.sep();
    out.open(format!("impl<'de> __serde::Deserialize<'de> for {name} {{"));
    out.open(
        "fn deserialize<D: __serde::Deserializer<'de>>(d: D) -> ::std::result::Result<Self, D::Error> {",
    );
    out.line("let name = <::std::string::String as __serde::Deserialize>::deserialize(d)?;");
    out.open("Ok(match name.as_str() {");
    for c in cases {
        out.line(format!("\"{c}\" => Self::{},", pascal(c)));
    }
    out.line("_ => Self::Unknown(name),");
    out.close("})");
    out.close("}");
    out.close("}");
}

/// 开放 flags（ADR-015）：`u64` 位集加未知标志列表；已知标志按声明顺序写出，未知标志排在最后。
fn open_flags_type(out: &mut Writer, name: &str, wit: &str, flags: &[String]) {
    let all: u64 = if flags.len() == MAX_FLAGS {
        u64::MAX
    } else {
        (1u64 << flags.len()) - 1
    };
    out.line(DERIVE_OPEN_FLAGS);
    out.open(format!("pub struct {name} {{"));
    out.line("bits: u64,");
    out.line("unknown: ::std::vec::Vec<::std::string::String>,");
    out.close("}");

    out.sep();
    out.open(format!("impl {name} {{"));
    for (i, f) in flags.iter().enumerate() {
        out.line(format!(
            "pub const {}: Self = Self {{ bits: 1 << {i}, unknown: ::std::vec::Vec::new() }};",
            screaming(f)
        ));
    }
    let names: Vec<String> = flags
        .iter()
        .enumerate()
        .map(|(i, f)| format!("(\"{f}\", 1 << {i})"))
        .collect();
    out.line(format!(
        "const __NAMES: [(&'static str, u64); {}] = [{}];",
        flags.len(),
        names.join(", ")
    ));
    out.sep();
    out.line("/// 不含任何标志。");
    out.open("pub const fn empty() -> Self {");
    out.line("Self { bits: 0, unknown: ::std::vec::Vec::new() }");
    out.close("}");
    out.sep();
    out.line("/// 含全部已知标志。");
    out.open("pub const fn all() -> Self {");
    out.line(format!(
        "Self {{ bits: {all:#x}, unknown: ::std::vec::Vec::new() }}"
    ));
    out.close("}");
    out.sep();
    out.line("/// 已知标志位集的原始值（第 i 个声明的标志是第 i 位）。");
    out.open("pub const fn bits(&self) -> u64 {");
    out.line("self.bits");
    out.close("}");
    out.sep();
    out.line("/// 本端契约不认识的标志名（按收到的顺序）。");
    out.open("pub fn unknown(&self) -> &[::std::string::String] {");
    out.line("&self.unknown");
    out.close("}");
    out.sep();
    out.line("/// 是否不含任何已知或未知标志。");
    out.open("pub fn is_empty(&self) -> bool {");
    out.line("self.bits == 0 && self.unknown.is_empty()");
    out.close("}");
    out.sep();
    out.line("/// 是否含有 `other` 的全部标志。");
    out.open("pub fn contains(&self, other: impl ::std::borrow::Borrow<Self>) -> bool {");
    out.line("let other = other.borrow();");
    out.line(
        "self.bits & other.bits == other.bits && other.unknown.iter().all(|u| self.unknown.contains(u))",
    );
    out.close("}");
    out.sep();
    out.line("/// 加入 `other` 的全部标志。");
    out.open("pub fn insert(&mut self, other: Self) {");
    out.line("self.bits |= other.bits;");
    out.open("for u in other.unknown {");
    out.open("if !self.unknown.contains(&u) {");
    out.line("self.unknown.push(u);");
    out.close("}");
    out.close("}");
    out.close("}");
    out.sep();
    out.line("/// 去掉 `other` 的全部标志。");
    out.open("pub fn remove(&mut self, other: impl ::std::borrow::Borrow<Self>) {");
    out.line("let other = other.borrow();");
    out.line("self.bits &= !other.bits;");
    out.line("self.unknown.retain(|u| !other.unknown.contains(u));");
    out.close("}");
    out.sep();
    out.line("/// 并集。");
    out.open("pub fn union(mut self, other: Self) -> Self {");
    out.line("self.insert(other);");
    out.line("self");
    out.close("}");
    out.close("}");

    out.sep();
    out.open(format!("impl ::std::ops::BitOr for {name} {{"));
    out.line("type Output = Self;");
    out.sep();
    out.open("fn bitor(self, other: Self) -> Self {");
    out.line("self.union(other)");
    out.close("}");
    out.close("}");

    out.sep();
    out.open(format!("impl ::std::ops::BitOrAssign for {name} {{"));
    out.open("fn bitor_assign(&mut self, other: Self) {");
    out.line("self.insert(other);");
    out.close("}");
    out.close("}");

    out.sep();
    out.open(format!("impl __serde::Serialize for {name} {{"));
    out.open(
        "fn serialize<S: __serde::Serializer>(&self, s: S) -> ::std::result::Result<S::Ok, S::Error> {",
    );
    out.line("use __serde::ser::SerializeSeq as _;");
    out.line("let set = |bit: u64| self.bits & bit != 0;");
    out.line(
        "let count = Self::__NAMES.iter().filter(|(_, bit)| set(*bit)).count() + self.unknown.len();",
    );
    out.line("let mut seq = s.serialize_seq(Some(count))?;");
    out.open("for (name, bit) in Self::__NAMES {");
    out.open("if set(bit) {");
    out.line("seq.serialize_element(name)?;");
    out.close("}");
    out.close("}");
    out.open("for name in &self.unknown {");
    out.line("seq.serialize_element(name)?;");
    out.close("}");
    out.line("seq.end()");
    out.close("}");
    out.close("}");

    out.sep();
    out.open(format!("impl<'de> __serde::Deserialize<'de> for {name} {{"));
    out.open(
        "fn deserialize<D: __serde::Deserializer<'de>>(d: D) -> ::std::result::Result<Self, D::Error> {",
    );
    out.line("use __serde::de::Error as _;");
    out.line(
        "let names = <::std::vec::Vec<::std::string::String> as __serde::Deserialize>::deserialize(d)?;",
    );
    out.line("let mut out = Self::empty();");
    out.open("for name in names {");
    out.open("if let Some(&(_, bit)) = Self::__NAMES.iter().find(|(n, _)| *n == name.as_str()) {");
    out.open("if out.bits & bit != 0 {");
    out.line(format!(
        "return Err(D::Error::custom(::std::format!(\"flags `{wit}` 中的标志 `{{name}}` 重复\")));"
    ));
    out.close("}");
    out.line("out.bits |= bit;");
    out.line("continue;");
    out.close("}");
    out.open("if out.unknown.contains(&name) {");
    out.line(format!(
        "return Err(D::Error::custom(::std::format!(\"flags `{wit}` 中的标志 `{{name}}` 重复\")));"
    ));
    out.close("}");
    out.line("out.unknown.push(name);");
    out.close("}");
    out.line("Ok(out)");
    out.close("}");
    out.close("}");
}
