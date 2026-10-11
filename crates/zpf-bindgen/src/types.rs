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
                out.line(self.derive(&t.kind));
                out.line(SERDE_CRATE);
                enum_block(out, &name, cases.is_empty(), |out| {
                    for c in cases {
                        out.line(format!("#[serde(rename = \"{}\")]", c.name));
                        match &c.ty {
                            Some(ty) => {
                                out.line(format!("{}({}),", pascal(&c.name), self.rust_type(ty)))
                            }
                            None => out.line(format!("{},", pascal(&c.name))),
                        }
                    }
                });
            }
            TypeDefKind::Enum(cases) => {
                let mut names = Names::default();
                for c in cases {
                    self.unique(&mut names, &pascal(c), c, &path, "分支")?;
                }
                out.line(DERIVE_ENUM);
                out.line(SERDE_CRATE);
                enum_block(out, &name, cases.is_empty(), |out| {
                    for c in cases {
                        out.line(format!("#[serde(rename = \"{c}\")]"));
                        out.line(format!("{},", pascal(c)));
                    }
                });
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
                flags_type(out, &name, &t.name, flags);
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
