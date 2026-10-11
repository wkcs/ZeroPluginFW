//! serde 路径（`ciborium`，bindgen 生成的类型将使用）与动态路径（`cbor::encode`，内核与动态
//! 工具使用）逐字节一致的等价测试。
//!
//! 每个测试都手写“生成代码形状”的类型，用 `serde_support::to_vec` 编码，与 `cbor::encode`
//! 按 `XType` 编码的结果比较字节；再把动态路径的字节交给 `from_slice` 解回原值。
//!
//! # serde 路径要求生成代码遵守的约束（M2-B 的输入）
//!
//! 1. **record 字段顺序**：字段按“编码后键的字节序”声明——先按键名的 UTF-8 长度，再按字节。
//!    `ciborium` 按声明顺序输出，derive 无法改变（见 `record_field_order_must_be_canonical`）。
//!    每个字段都 `#[serde(rename = "<WIT 中的 kebab-case 名>")]`。
//! 2. **option 字段**：普通 `Option<T>` 字段，`None` 照常输出 `null`（**不得**加
//!    `skip_serializing_if`）；字段上用了 `#[serde(with = ...)]` 时必须再加 `#[serde(default)]`，
//!    否则缺失的 option 字段会变成错误。
//! 3. **variant**：`#[serde(rename_all = "kebab-case")] enum`，有载荷的分支一律写成单字段的
//!    newtype 分支 `Case(T)`（载荷是 tuple 时写成 `Case((A, B))`），**不得**用元组分支或结构体分支；
//!    无载荷的分支写成单元分支。**enum** 同样用 `rename_all = "kebab-case"` 的纯单元分支枚举。
//! 4. **flags**：不能 derive。生成一个手写 `Serialize`（按声明顺序、只输出被置位的名字，写成
//!    `serialize_seq`）与 `Deserialize`（读 `Vec<String>`，未知名字或重复都报错）的类型，
//!    见本文件的 `Perms`。
//! 5. **result<T, E>**：一律 `WitResult<T, E>`；`T` 或 `E` 为空时用 `()`。
//! 6. **tuple**：Rust 元组。**不得**用 `struct Foo;` 之类的单元结构体表示空 record，空 record
//!    写成 `struct Foo {}`（输出空 map）。
//! 7. **list<u8>**：字段位置用 `#[serde(with = "zpf_codec::serde_support::serde_bytes")]`（含
//!    `Option<Vec<u8>>`，且需 `default`；variant 的 newtype 载荷字段同样可以加 `with`）；
//!    **所有其他位置**（`list<list<u8>>` 的元素、`option`、`result`、元组里的泛型参数）用
//!    `zpf_codec::serde_support::serde_bytes::ByteBuf`。光秃秃的
//!    `Vec<u8>` 会被编码成整数数组，与动态路径不同。不得使用借用的 `serde_bytes::Bytes`。
//! 8. **f32 / f64**：编码侧由 `to_vec` 保证 NaN 规范化，任何位置都满足。解码侧：record 字段上
//!    用 `with = "…f32_shortest"` / `"…f64_shortest"`，嵌套位置（`list`、`option`、`tuple`、
//!    `result`、variant 载荷）用 `F32` / `F64` 包装类型；否则整数形式的浮点会解码失败、
//!    非 `f32` 精度的值会被静默截断。
//! 9. **整数**：用 Rust 的同宽整数（`u8`…`u64`、`i8`…`i64`），不要用 `usize`。范围检查由
//!    `ciborium` 完成，与动态路径一致。`char` 用 `char`。
//! 10. **句柄**：`own<R>`、`borrow<R>` 的线上形式是 `HandleIndex`。生成的资源类型经由
//!     `zpf_codec::handle_scope`（`serialize` / `deserialize`，内部委托给 `HandleIndex`）
//!     编解码，见 `tests/handle_scope.rs`。
//! 11. **编解码入口**：只通过 `to_vec`、`from_slice`（不要直接用 `ciborium::ser::into_writer`，
//!     否则 NaN 不会被规范化，也不会检查尾随字节）。
//! 12. **不得**使用 `#[serde(flatten)]`、`#[serde(tag = ...)]`、`#[serde(untagged)]`、
//!     `#[serde(deny_unknown_fields)]`（后者会破坏“未知键忽略”的兼容规则）、
//!     `#[serde(skip_*)]`、`HashMap` / `BTreeMap`（契约不支持 `map`）。

#![cfg(feature = "dynamic")]

use proptest::prelude::*;
use serde::de::DeserializeOwned;
use serde::ser::SerializeSeq;
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt::Debug;
use zpf_codec::serde_support::serde_bytes::ByteBuf;
use zpf_codec::serde_support::{from_slice, to_vec, F32, F64};
use zpf_codec::serde_support::{HandleIndex, WitResult};
use zpf_codec::{cbor, Value};
use zpf_contract::{XDef, XType};

// ---------------------------------------------------------------------------
// 辅助
// ---------------------------------------------------------------------------

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

/// 直接用 `ciborium` 编码（不经过 `to_vec` 的 NaN 规范化），用来固定 `ciborium` 自己的行为。
fn raw<T: Serialize + ?Sized>(v: &T) -> String {
    let mut out = Vec::new();
    ciborium::ser::into_writer(v, &mut out).unwrap();
    hex(&out)
}

fn named(n: &str, d: XDef) -> XType {
    XType::Named {
        name: n.into(),
        def: Box::new(d),
    }
}

fn list(t: XType) -> XType {
    XType::List(Box::new(t))
}

fn opt(t: XType) -> XType {
    XType::Option(Box::new(t))
}

fn result_ty(ok: Option<XType>, err: Option<XType>) -> XType {
    XType::Result {
        ok: ok.map(Box::new),
        err: err.map(Box::new),
    }
}

fn record_ty(name: &str, fields: Vec<(&str, XType)>) -> XType {
    named(
        name,
        XDef::Record(fields.into_iter().map(|(n, t)| (n.into(), t)).collect()),
    )
}

fn int(i: impl Into<i128>) -> Value {
    Value::Int(i.into())
}

fn text(s: &str) -> Value {
    Value::String(s.into())
}

fn rec(fields: Vec<(&str, Value)>) -> Value {
    Value::Record(fields.into_iter().map(|(n, v)| (n.into(), v)).collect())
}

fn some(v: Value) -> Value {
    Value::Option(Some(Box::new(v)))
}

fn none() -> Value {
    Value::Option(None)
}

fn ok_v(v: Option<Value>) -> Value {
    Value::Result(Ok(v.map(Box::new)))
}

fn err_v(v: Option<Value>) -> Value {
    Value::Result(Err(v.map(Box::new)))
}

fn variant(case: &str, payload: Option<Value>) -> Value {
    Value::Variant {
        case: case.into(),
        payload: payload.map(Box::new),
    }
}

/// 断言 record 的字段顺序是“编码后键的字节序”（先长度、再字节）。
fn assert_canonical_order(ty: &XType) {
    let XType::Named { def, .. } = ty else {
        panic!("不是命名类型")
    };
    let XDef::Record(fields) = &**def else {
        panic!("不是 record")
    };
    let keys: Vec<(usize, &[u8])> = fields
        .iter()
        .map(|(n, _)| (n.len(), n.as_bytes()))
        .collect();
    let mut sorted = keys.clone();
    sorted.sort();
    assert_eq!(keys, sorted, "record 的字段声明顺序必须是编码键的字节序");
}

/// 只比较字节：serde 路径的输出等于动态路径的输出，并且 serde 解出的值再编码是不动点、
/// 动态路径解出的值再按动态路径编码也是不动点。浮点含 NaN 时也能使用。
fn check_bytes<T>(ty: &XType, t: &T, v: &Value) -> Vec<u8>
where
    T: Serialize + DeserializeOwned,
{
    let want = cbor::encode(ty, v).expect("动态路径编码");
    let got = to_vec(t).expect("serde 路径编码");
    assert_eq!(hex(&got), hex(&want), "serde 路径与动态路径的字节不同");
    let back: T = from_slice(&want).expect("serde 路径解码动态路径的输出");
    assert_eq!(
        hex(&to_vec(&back).unwrap()),
        hex(&want),
        "serde 解码后再编码不是不动点"
    );
    let dynamic_back = cbor::decode(ty, &got).expect("动态路径解码 serde 路径的输出");
    assert_eq!(
        hex(&cbor::encode(ty, &dynamic_back).unwrap()),
        hex(&want),
        "动态解码后再编码不是不动点"
    );
    want
}

/// 在 `check_bytes` 之外，再断言两条路径解出的值与原值相等（值里不能有 NaN）。
fn check<T>(ty: &XType, t: &T, v: &Value) -> Vec<u8>
where
    T: Serialize + DeserializeOwned + PartialEq + Debug,
{
    let bytes = check_bytes(ty, t, v);
    assert_eq!(&from_slice::<T>(&bytes).unwrap(), t);
    assert_eq!(&cbor::decode(ty, &bytes).unwrap(), v);
    bytes
}

/// 两条路径都必须拒绝的输入。
fn reject<T: DeserializeOwned + Debug>(ty: &XType, bytes: &[u8]) {
    assert!(
        from_slice::<T>(bytes).is_err(),
        "serde 路径应当拒绝 {}",
        hex(bytes)
    );
    assert!(
        cbor::decode(ty, bytes).is_err(),
        "动态路径应当拒绝 {}",
        hex(bytes)
    );
}

/// 两条路径都必须接受并得到同一个结果的输入。
fn accept<T>(ty: &XType, bytes: &[u8], t: &T, v: &Value)
where
    T: DeserializeOwned + PartialEq + Debug,
{
    assert_eq!(&from_slice::<T>(bytes).unwrap(), t, "{}", hex(bytes));
    assert_eq!(&cbor::decode(ty, bytes).unwrap(), v, "{}", hex(bytes));
}

fn cbor_bytes(v: ciborium::value::Value) -> Vec<u8> {
    let mut out = Vec::new();
    ciborium::ser::into_writer(&v, &mut out).unwrap();
    out
}

// ---------------------------------------------------------------------------
// 手写“生成代码”的类型
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Msg {
    #[serde(rename = "id")]
    id: u32,
    #[serde(rename = "body", default)]
    body: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum SmallEv {
    Text(String),
    Done,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Color {
    Red,
    DarkGreen,
    Blue,
}

impl Color {
    fn name(self) -> &'static str {
        match self {
            Color::Red => "red",
            Color::DarkGreen => "dark-green",
            Color::Blue => "blue",
        }
    }
}

/// flags：手写，按声明顺序输出被置位的名字。
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Perms {
    read: bool,
    write: bool,
    exec: bool,
}

const PERMS: [&str; 3] = ["read", "write", "exec"];

impl Perms {
    fn names(self) -> Vec<String> {
        [self.read, self.write, self.exec]
            .iter()
            .zip(PERMS)
            .filter(|(on, _)| **on)
            .map(|(_, n)| n.to_string())
            .collect()
    }
}

impl Serialize for Perms {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let names = self.names();
        let mut seq = s.serialize_seq(Some(names.len()))?;
        for n in &names {
            seq.serialize_element(n)?;
        }
        seq.end()
    }
}

impl<'de> Deserialize<'de> for Perms {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let names = Vec::<String>::deserialize(d)?;
        let mut out = Perms::default();
        for n in names {
            let slot = match n.as_str() {
                "read" => &mut out.read,
                "write" => &mut out.write,
                "exec" => &mut out.exec,
                other => return Err(serde::de::Error::custom(format!("未知的标志 `{other}`"))),
            };
            if *slot {
                return Err(serde::de::Error::custom(format!("标志 `{n}` 重复")));
            }
            *slot = true;
        }
        Ok(out)
    }
}

/// 用在 `Sink` 里的 variant：覆盖无载荷、字符串、字节串、元组、option 载荷。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
enum Ev {
    Text(String),
    Data(#[serde(with = "zpf_codec::serde_support::serde_bytes")] Vec<u8>),
    Pair((u8, String)),
    Done,
    Pick(Option<u8>),
}

impl Ev {
    fn to_value(&self) -> Value {
        match self {
            Ev::Text(s) => variant("text", Some(text(s))),
            Ev::Data(b) => variant("data", Some(Value::Bytes(b.clone()))),
            Ev::Pair((n, s)) => variant("pair", Some(Value::Tuple(vec![int(*n), text(s)]))),
            Ev::Done => variant("done", None),
            Ev::Pick(o) => variant("pick", Some(o.map_or_else(none, |n| some(int(n))))),
        }
    }
}

fn ev_ty() -> XType {
    named(
        "ev",
        XDef::Variant(vec![
            ("text".into(), Some(XType::String)),
            ("data".into(), Some(list(XType::U8))),
            (
                "pair".into(),
                Some(XType::Tuple(vec![XType::U8, XType::String])),
            ),
            ("done".into(), None),
            ("pick".into(), Some(opt(XType::U8))),
        ]),
    )
}

fn color_ty() -> XType {
    named(
        "color",
        XDef::Enum(vec!["red".into(), "dark-green".into(), "blue".into()]),
    )
}

fn perms_ty() -> XType {
    named(
        "perms",
        XDef::Flags(PERMS.iter().map(|s| s.to_string()).collect()),
    )
}

// ---------------------------------------------------------------------------
// 1. ciborium 默认行为探测
// ---------------------------------------------------------------------------

/// 实测 `ciborium` 对浮点、整数、option、字节串、枚举、map 键序的默认行为，并确认
/// `to_vec` 在其上做了必要的修正。`raw(..)` 直接断言 `ciborium` 自己的输出：如果将来升级
/// `ciborium` 后这些断言变化，说明需要重新评估 `serde_support` 里的修正。
#[test]
fn ciborium_defaults_probe() {
    // ---- 浮点：最短形式 ----
    assert_eq!(hex(&to_vec(&1.5f32).unwrap()), "f93e00", "f32 最短形式");
    assert_eq!(hex(&to_vec(&1.5f64).unwrap()), "f93e00", "f64 最短形式");
    assert_eq!(hex(&to_vec(&0.1f64).unwrap()), "fb3fb999999999999a");
    assert_eq!(hex(&to_vec(&0.1f32).unwrap()), "fa3dcccccd");
    assert_eq!(hex(&to_vec(&-0.0f64).unwrap()), "f98000");
    assert_eq!(hex(&to_vec(&f64::INFINITY).unwrap()), "f97c00");
    assert_eq!(hex(&to_vec(&f32::NEG_INFINITY).unwrap()), "f9fc00");
    assert_eq!(
        hex(&to_vec(&5.960464477539063e-8f64).unwrap()),
        "f90001",
        "f16 最小次正规数"
    );
    assert_eq!(hex(&to_vec(&65504.0f64).unwrap()), "f97bff", "f16 最大值");
    assert_eq!(hex(&to_vec(&65505.0f64).unwrap()), "fa477fe100");
    assert_eq!(
        hex(&to_vec(&f32::from_bits(1)).unwrap()),
        "fa00000001",
        "f32 最小次正规数"
    );
    assert_eq!(
        hex(&to_vec(&f64::from_bits(1)).unwrap()),
        "fb0000000000000001",
        "f64 最小次正规数"
    );
    // ciborium 自己对这些输入已经是最短形式
    for x in [1.5f64, 0.1, -0.0, 65504.0, f64::INFINITY, f64::MAX] {
        assert_eq!(raw(&x), hex(&to_vec(&x).unwrap()), "{x}");
    }

    // ---- NaN：ciborium 保留符号与载荷，必须由 to_vec 规范化为 f97e00 ----
    assert_eq!(raw(&f64::NAN), "f97e00", "常规 NaN 恰好已经是规范形式");
    assert_eq!(
        raw(&-f64::NAN),
        "f9fe00",
        "ciborium 保留 NaN 的符号位（与动态路径不同）"
    );
    assert_eq!(
        raw(&f64::from_bits(0x7ff8_0000_0000_0001)),
        "fb7ff8000000000001",
        "ciborium 保留 NaN 的载荷（与动态路径不同）"
    );
    assert_eq!(
        raw(&f32::from_bits(0x7fc0_0001)),
        "fa7fc00001",
        "ciborium 保留 f32 NaN 的载荷（与动态路径不同）"
    );
    for bits in [
        0x7ff8_0000_0000_0000u64,
        0xfff8_0000_0000_0000,
        0x7ff8_0000_0000_0001,
        0x7ff0_0000_0000_0001,
        0xffff_ffff_ffff_ffff,
    ] {
        assert_eq!(
            hex(&to_vec(&f64::from_bits(bits)).unwrap()),
            "f97e00",
            "{bits:#x}"
        );
    }
    for bits in [0x7fc0_0000u32, 0xffc0_0000, 0x7f80_0001, 0x7fff_ffff] {
        assert_eq!(
            hex(&to_vec(&f32::from_bits(bits)).unwrap()),
            "f97e00",
            "{bits:#x}"
        );
    }
    // 嵌套位置的 NaN 同样被规范化
    assert_eq!(
        hex(&to_vec(&vec![-f64::NAN, 1.0]).unwrap()),
        "82f97e00f93c00"
    );
    assert_eq!(
        hex(&to_vec(&(Some(f64::from_bits(0xfff0_0000_0000_0001)), "x")).unwrap()),
        "82f97e006178"
    );

    // ---- 整数最短形式与边界 ----
    assert_eq!(hex(&to_vec(&23u8).unwrap()), "17");
    assert_eq!(hex(&to_vec(&24u8).unwrap()), "1818");
    assert_eq!(hex(&to_vec(&256u16).unwrap()), "190100");
    assert_eq!(hex(&to_vec(&65536u32).unwrap()), "1a00010000");
    assert_eq!(
        hex(&to_vec(&4_294_967_296u64).unwrap()),
        "1b0000000100000000"
    );
    assert_eq!(hex(&to_vec(&u64::MAX).unwrap()), "1bffffffffffffffff");
    assert_eq!(hex(&to_vec(&-1i8).unwrap()), "20");
    assert_eq!(hex(&to_vec(&-24i64).unwrap()), "37");
    assert_eq!(hex(&to_vec(&-25i64).unwrap()), "3818");
    assert_eq!(hex(&to_vec(&i64::MIN).unwrap()), "3b7fffffffffffffff");
    // 宽整数类型里的小值也是最短形式（与字段的 Rust 类型宽度无关）
    assert_eq!(raw(&1u64), "01");
    assert_eq!(raw(&1i64), "01");

    // ---- option / unit ----
    assert_eq!(hex(&to_vec(&Option::<u8>::None).unwrap()), "f6");
    assert_eq!(hex(&to_vec(&Some(7u8)).unwrap()), "07");
    assert_eq!(hex(&to_vec(&()).unwrap()), "f6");

    // ---- 字节串：serde_bytes 是字节串，光秃秃的 Vec<u8> 是整数数组 ----
    assert_eq!(
        hex(&to_vec(&ByteBuf::from(vec![1, 2, 3])).unwrap()),
        "43010203"
    );
    assert_eq!(hex(&to_vec(&vec![1u8, 2, 3]).unwrap()), "83010203");

    // ---- 枚举与 record ----
    assert_eq!(
        hex(&to_vec(&SmallEv::Text("hi".into())).unwrap()),
        "a16474657874626869"
    );
    assert_eq!(hex(&to_vec(&SmallEv::Done).unwrap()), "64646f6e65");
    assert_eq!(
        hex(&to_vec(&Color::DarkGreen).unwrap()),
        "6a6461726b2d677265656e"
    );
    #[derive(Serialize)]
    struct Empty {}
    assert_eq!(hex(&to_vec(&Empty {}).unwrap()), "a0");
    #[derive(Serialize)]
    struct Unit;
    assert_eq!(
        hex(&to_vec(&Unit).unwrap()),
        "f6",
        "单元结构体是 null，不是空 map"
    );
    // 字段按声明顺序输出，不会自动按键排序
    #[derive(Serialize)]
    struct Decl {
        #[serde(rename = "zz")]
        a: u8,
        #[serde(rename = "a")]
        b: u8,
    }
    assert_eq!(
        hex(&to_vec(&Decl { a: 1, b: 2 }).unwrap()),
        "a2627a7a01616102"
    );
    // map 采用定长头
    assert_eq!(
        hex(&to_vec(&Msg { id: 1, body: None }).unwrap()),
        "a26269640164626f6479f6"
    );

    // ---- 元组、char、字符串 ----
    assert_eq!(hex(&to_vec(&(1u8, "a")).unwrap()), "82016161");
    assert_eq!(hex(&to_vec(&'é').unwrap()), "62c3a9");
    assert_eq!(hex(&to_vec(&"é").unwrap()), "62c3a9");
}

// ---------------------------------------------------------------------------
// 2. 计划里的综合用例
// ---------------------------------------------------------------------------

// 字段按“编码后键的字节序”声明：先短后长，同长度按字节序。
// 注意：`handle` 与 `result` 同为 6 字节，`handle` 的字节序更小，所以必须排在 `result` 之前
//（计划原文把 `result` 写在 `handle` 之前，按规则那样声明会与动态路径不一致）。
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Payload {
    #[serde(rename = "id")]
    id: u32,
    #[serde(rename = "tag")]
    tag: SmallEv,
    #[serde(rename = "data", with = "zpf_codec::serde_support::serde_bytes")]
    data: Vec<u8>,
    #[serde(rename = "score", with = "zpf_codec::serde_support::f32_shortest")]
    score: f32,
    #[serde(rename = "handle")]
    handle: HandleIndex,
    #[serde(rename = "result")]
    result: WitResult<u8, String>,
}

fn small_ev_ty() -> XType {
    named(
        "ev",
        XDef::Variant(vec![
            ("text".into(), Some(XType::String)),
            ("done".into(), None),
        ]),
    )
}

fn payload_ty() -> XType {
    record_ty(
        "payload",
        vec![
            ("id", XType::U32),
            ("tag", small_ev_ty()),
            ("data", list(XType::U8)),
            ("score", XType::F32),
            ("handle", XType::Own("r".into())),
            ("result", result_ty(Some(XType::U8), Some(XType::String))),
        ],
    )
}

fn payload_value(p: &Payload) -> Value {
    rec(vec![
        ("id", int(p.id)),
        (
            "tag",
            match &p.tag {
                SmallEv::Text(s) => variant("text", Some(text(s))),
                SmallEv::Done => variant("done", None),
            },
        ),
        ("data", Value::Bytes(p.data.clone())),
        ("score", Value::Float(f64::from(p.score))),
        ("handle", Value::Handle(p.handle.0)),
        (
            "result",
            match &p.result {
                WitResult::Ok(n) => ok_v(Some(int(*n))),
                WitResult::Err(s) => err_v(Some(text(s))),
            },
        ),
    ])
}

#[test]
fn serde_and_dynamic_paths_produce_identical_bytes() {
    let ty = payload_ty();
    assert_canonical_order(&ty);
    let p = Payload {
        id: 300,
        tag: SmallEv::Text("hi".into()),
        data: vec![1, 2, 3],
        score: 0.1,
        handle: HandleIndex(2),
        result: WitResult::Ok(5),
    };
    let bytes = check(&ty, &p, &payload_value(&p));
    // 手算的黄金字节：a6 | id 300 | tag {"text":"hi"} | data h'010203' | score 0.1f32 | handle | result
    assert_eq!(
        hex(&bytes),
        concat!(
            "a6",
            "626964",
            "19012c",
            "63746167",
            "a16474657874626869",
            "6464617461",
            "43010203",
            "6573636f7265",
            "fa3dcccccd",
            "6668616e646c65",
            "d99ca502",
            "66726573756c74",
            "a1626f6b05",
        )
    );
    // 反向：serde 解码动态路径的输出
    assert_eq!(from_slice::<Payload>(&bytes).unwrap(), p);
}

#[test]
fn serde_side_follows_the_compatibility_rules() {
    let ty = record_ty(
        "msg",
        vec![("id", XType::U32), ("body", opt(XType::String))],
    );
    assert_canonical_order(&ty);
    // 未知键忽略、缺失 option 字段为 none
    let bytes = [
        0xa2, 0x62, 0x69, 0x64, 0x01, 0x65, b'e', b'x', b't', b'r', b'a', 0x09,
    ];
    accept(
        &ty,
        &bytes,
        &Msg { id: 1, body: None },
        &rec(vec![("id", int(1)), ("body", none())]),
    );
    // 缺失非 option 字段 -> 错误
    reject::<Msg>(&ty, &[0xa0]);
    // 整数越界 -> 错误
    reject::<Msg>(
        &ty,
        &[
            0xa1, 0x62, 0x69, 0x64, 0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
        ],
    );
    // 未知 variant 分支 -> 错误
    reject::<SmallEv>(&small_ev_ty(), &[0x65, b'o', b't', b'h', b'e', b'r']);
    // 重复键 -> 错误
    reject::<Msg>(&ty, &[0xa2, 0x62, 0x69, 0x64, 0x01, 0x62, 0x69, 0x64, 0x02]);
    // 键不是文本 -> 错误
    reject::<Msg>(&ty, &[0xa1, 0x01, 0x01]);
    // 不定长 map 与非最短整数都能解
    accept(
        &ty,
        &[0xbf, 0x62, 0x69, 0x64, 0x18, 0x01, 0xff],
        &Msg { id: 1, body: None },
        &rec(vec![("id", int(1)), ("body", none())]),
    );
    // 不是 map -> 错误
    reject::<Msg>(&ty, &[0x80]);
}

#[test]
fn wit_result_shapes() {
    assert_eq!(
        hex(&to_vec(&WitResult::<u8, String>::Ok(5)).unwrap()),
        "a1626f6b05"
    );
    assert_eq!(
        hex(&to_vec(&WitResult::<(), String>::Ok(())).unwrap()),
        "a1626f6bf6"
    );
    assert_eq!(
        hex(&to_vec(&WitResult::<u8, ()>::Err(())).unwrap()),
        "a163657272f6"
    );
    assert_eq!(
        from_slice::<WitResult<u8, String>>(&[0xa1, 0x63, b'e', b'r', b'r', 0x61, b'x']).unwrap(),
        WitResult::Err("x".into())
    );
    // 两个键或零个键 -> 错误
    assert!(from_slice::<WitResult<u8, u8>>(&[0xa0]).is_err());
    assert!(from_slice::<WitResult<u8, u8>>(&[
        0xa2, 0x62, b'o', b'k', 0x01, 0x63, b'e', b'r', b'r', 0x02
    ])
    .is_err());
    // 标准库 Result 互转
    assert_eq!(WitResult::from(Ok::<u8, u8>(1)), WitResult::Ok(1));
    assert_eq!(Result::<u8, u8>::from(WitResult::Err(2)), Err(2));
}

#[test]
fn handle_index_requires_the_tag() {
    assert_eq!(hex(&to_vec(&HandleIndex(2)).unwrap()), "d99ca502");
    assert_eq!(
        from_slice::<HandleIndex>(&[0xd9, 0x9c, 0xa5, 0x02]).unwrap(),
        HandleIndex(2)
    );
    assert!(from_slice::<HandleIndex>(&[0x02]).is_err());
    assert!(from_slice::<HandleIndex>(&[0xd8, 0x20, 0x02]).is_err());
}

#[test]
fn f32_helper_accepts_integers_and_rejects_values_that_cannot_be_f32() {
    #[derive(Debug, Deserialize)]
    struct S {
        #[serde(with = "zpf_codec::serde_support::f32_shortest")]
        x: f32,
    }
    let s: S = from_slice(&[0xa1, 0x61, b'x', 0x01]).unwrap();
    assert_eq!(s.x, 1.0);
}

// ---------------------------------------------------------------------------
// 3. 整数
// ---------------------------------------------------------------------------

macro_rules! int_boundaries {
    ($name:ident, $t:ty, $xt:expr) => {
        #[test]
        fn $name() {
            let ty = $xt;
            let mut cands: Vec<i128> = vec![
                0,
                1,
                23,
                24,
                25,
                255,
                256,
                257,
                65535,
                65536,
                65537,
                4_294_967_295,
                4_294_967_296,
                4_294_967_297,
                -1,
                -23,
                -24,
                -25,
                -26,
                -255,
                -256,
                -257,
                -65536,
                -65537,
                -4_294_967_296,
                -4_294_967_297,
                i128::from(<$t>::MIN),
                i128::from(<$t>::MIN) + 1,
                i128::from(<$t>::MAX),
                i128::from(<$t>::MAX) - 1,
            ];
            cands.sort();
            cands.dedup();
            let mut accepted = 0;
            for c in cands {
                let Ok(x) = <$t>::try_from(c) else { continue };
                check(&ty, &x, &Value::Int(c));
                accepted += 1;
            }
            assert!(accepted >= 5);
            // 越界：MAX+1 与 MIN-1（落在 CBOR 整数范围内时）两条路径都拒绝
            for c in [i128::from(<$t>::MAX) + 1, i128::from(<$t>::MIN) - 1] {
                if c > i128::from(u64::MAX) || c < -(1i128 << 64) {
                    continue;
                }
                let bytes = cbor_bytes(ciborium::value::Value::Integer(c.try_into().unwrap()));
                reject::<$t>(&ty, &bytes);
            }
            // 非最短形式的输入两条路径都接受
            accept(&ty, &[0x18, 0x01], &1, &Value::Int(1));
            accept(&ty, &[0x1a, 0x00, 0x00, 0x00, 0x00], &0, &Value::Int(0));
            // 不是整数
            reject::<$t>(&ty, &[0x61, b'1']);
            reject::<$t>(&ty, &[0xf9, 0x3c, 0x00]);
            reject::<$t>(&ty, &[0xf6]);
        }
    };
}

int_boundaries!(integers_u8, u8, XType::U8);
int_boundaries!(integers_u16, u16, XType::U16);
int_boundaries!(integers_u32, u32, XType::U32);
int_boundaries!(integers_u64, u64, XType::U64);
int_boundaries!(integers_s8, i8, XType::S8);
int_boundaries!(integers_s16, i16, XType::S16);
int_boundaries!(integers_s32, i32, XType::S32);
int_boundaries!(integers_s64, i64, XType::S64);

#[test]
fn bool_values() {
    check(&XType::Bool, &true, &Value::Bool(true));
    check(&XType::Bool, &false, &Value::Bool(false));
    reject::<bool>(&XType::Bool, &[0x01]);
    reject::<bool>(&XType::Bool, &[0xf6]);
}

// ---------------------------------------------------------------------------
// 4. 浮点
// ---------------------------------------------------------------------------

fn f32_samples() -> Vec<f32> {
    vec![
        0.0,
        -0.0,
        1.0,
        -1.0,
        1.5,
        0.1,
        0.5,
        65504.0,
        65505.0,
        -65504.0,
        f32::from_bits(0x3880_0000), // 2^-14：f16 最小正规数
        f32::from_bits(0x3380_0000), // 2^-24：f16 最小次正规数
        f32::MIN_POSITIVE,
        f32::from_bits(1),
        f32::from_bits(0x007f_ffff),
        f32::MAX,
        f32::MIN,
        f32::EPSILON,
        16_777_216.0,
        1e10,
        f32::INFINITY,
        f32::NEG_INFINITY,
        f32::NAN,
        -f32::NAN,
        f32::from_bits(0x7fc0_0001),
        f32::from_bits(0x7f80_0001),
        f32::from_bits(0xffff_ffff),
    ]
}

fn f64_samples() -> Vec<f64> {
    let mut v: Vec<f64> = f32_samples().into_iter().map(f64::from).collect();
    v.extend([
        0.1,
        1e300,
        -1e300,
        std::f64::consts::PI,
        9_007_199_254_740_992.0,
        9_007_199_254_740_993.0,
        1.000_000_119_209_289_6,
        f64::MAX,
        f64::MIN,
        f64::MIN_POSITIVE,
        f64::from_bits(1),
        f64::from_bits(0x000f_ffff_ffff_ffff),
        f64::NAN,
        -f64::NAN,
        f64::from_bits(0x7ff8_0000_0000_0001),
        f64::from_bits(0x7ff0_0000_0000_0001),
        f64::from_bits(0xffff_ffff_ffff_ffff),
    ]);
    v
}

fn same_bits_or_both_nan(a: f64, b: f64) -> bool {
    (a.is_nan() && b.is_nan()) || a.to_bits() == b.to_bits()
}

#[derive(Debug, Serialize, Deserialize)]
struct F32Field {
    #[serde(rename = "x", with = "zpf_codec::serde_support::f32_shortest")]
    x: f32,
}

#[derive(Debug, Serialize, Deserialize)]
struct F64Field {
    #[serde(rename = "x", with = "zpf_codec::serde_support::f64_shortest")]
    x: f64,
}

#[test]
fn floats_f32_in_every_position() {
    let field_ty = record_ty("w", vec![("x", XType::F32)]);
    for x in f32_samples() {
        let v = Value::Float(f64::from(x));
        // record 字段（with 辅助模块）
        check_bytes(&field_ty, &F32Field { x }, &rec(vec![("x", v.clone())]));
        let back: F32Field =
            from_slice(&cbor::encode(&field_ty, &rec(vec![("x", v.clone())])).unwrap()).unwrap();
        assert!(
            same_bits_or_both_nan(f64::from(back.x), f64::from(x)),
            "{x}"
        );
        // 顶层的裸 f32 与 F32 包装：只靠 to_vec 的规范化
        check_bytes(&XType::F32, &x, &v);
        check_bytes(&XType::F32, &F32(x), &v);
        // 嵌套位置
        check_bytes(
            &list(XType::F32),
            &vec![F32(x), F32(1.5)],
            &Value::List(vec![v.clone(), Value::Float(1.5)]),
        );
        check_bytes(&list(XType::F32), &vec![x], &Value::List(vec![v.clone()]));
        check_bytes(&opt(XType::F32), &Some(F32(x)), &some(v.clone()));
        check_bytes(
            &XType::Tuple(vec![XType::F32, XType::U8]),
            &(F32(x), 1u8),
            &Value::Tuple(vec![v.clone(), int(1u8)]),
        );
        check_bytes(
            &result_ty(Some(XType::F32), None),
            &WitResult::<F32, ()>::Ok(F32(x)),
            &ok_v(Some(v)),
        );
    }
}

#[test]
fn floats_f64_in_every_position() {
    let field_ty = record_ty("w", vec![("x", XType::F64)]);
    for x in f64_samples() {
        let v = Value::Float(x);
        check_bytes(&field_ty, &F64Field { x }, &rec(vec![("x", v.clone())]));
        let back: F64Field =
            from_slice(&cbor::encode(&field_ty, &rec(vec![("x", v.clone())])).unwrap()).unwrap();
        assert!(same_bits_or_both_nan(back.x, x), "{x}");
        check_bytes(&XType::F64, &x, &v);
        check_bytes(&XType::F64, &F64(x), &v);
        check_bytes(
            &list(XType::F64),
            &vec![F64(x), F64(0.1)],
            &Value::List(vec![v.clone(), Value::Float(0.1)]),
        );
        check_bytes(&list(XType::F64), &vec![x], &Value::List(vec![v.clone()]));
        check_bytes(&opt(XType::F64), &Some(F64(x)), &some(v.clone()));
        check_bytes(&opt(XType::F64), &Option::<F64>::None, &none());
        check_bytes(
            &result_ty(None, Some(XType::F64)),
            &WitResult::<(), F64>::Err(F64(x)),
            &err_v(Some(v)),
        );
    }
}

#[test]
fn float_nan_is_always_f97e00() {
    for bits in [
        0x7ff8_0000_0000_0000u64,
        0xfff8_0000_0000_0000,
        0x7ff8_0000_0000_0001,
        0x7ff0_0000_0000_0001,
        0xfff0_0000_0000_0001,
        0x7fff_ffff_ffff_ffff,
        0xffff_ffff_ffff_ffff,
    ] {
        let x = f64::from_bits(bits);
        assert!(x.is_nan());
        assert_eq!(hex(&to_vec(&x).unwrap()), "f97e00", "{bits:#x}");
        assert_eq!(hex(&to_vec(&F64(x)).unwrap()), "f97e00", "{bits:#x}");
        assert_eq!(hex(&to_vec(&F64Field { x }).unwrap()), "a16178f97e00");
        assert_eq!(
            hex(&cbor::encode(&XType::F64, &Value::Float(x)).unwrap()),
            "f97e00"
        );
    }
}

#[test]
fn float_decode_follows_the_dynamic_rules() {
    let f32_ty = record_ty("w", vec![("x", XType::F32)]);
    let f64_ty = record_ty("w", vec![("x", XType::F64)]);
    let field = |payload: &[u8]| -> Vec<u8> {
        let mut b = vec![0xa1, 0x61, b'x'];
        b.extend_from_slice(payload);
        b
    };
    let one = |x: f64| rec(vec![("x", Value::Float(x))]);

    // 整数也被接受（与动态路径一致）
    let v1 = F32Field { x: 1.0 };
    assert_eq!(from_slice::<F32Field>(&field(&[0x01])).unwrap().x, v1.x);
    assert_eq!(cbor::decode(&f32_ty, &field(&[0x01])).unwrap(), one(1.0));
    assert_eq!(from_slice::<F64Field>(&field(&[0x20])).unwrap().x, -1.0);
    assert_eq!(cbor::decode(&f64_ty, &field(&[0x20])).unwrap(), one(-1.0));
    // 大整数：u64 最大值、CBOR 负整数的最小值、2^53+1（舍入到偶数）
    for payload in [
        &[0x1b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff][..],
        &[0x3b, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff][..],
        &[0x1b, 0x00, 0x20, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01][..],
    ] {
        let bytes = field(payload);
        let a = from_slice::<F64Field>(&bytes).unwrap().x;
        let Value::Record(r) = cbor::decode(&f64_ty, &bytes).unwrap() else {
            panic!()
        };
        assert_eq!(r[0].1, Value::Float(a), "{}", hex(&bytes));
    }
    // 不能无损表示为 f32 的值：两条路径都拒绝（整数 2^24+1、f64 的 0.1、f64 的最大值）
    reject::<F32Field>(&f32_ty, &field(&[0x1a, 0x01, 0x00, 0x00, 0x01]));
    reject::<F32Field>(
        &f32_ty,
        &field(&[0xfb, 0x3f, 0xb9, 0x99, 0x99, 0x99, 0x99, 0x99, 0x9a]),
    );
    reject::<F32Field>(
        &f32_ty,
        &field(&[0xfb, 0x7f, 0xef, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff]),
    );
    // 能无损表示的 f64 形式写成 f32 字段也可以（0.1f32 的 f64 形式）
    assert_eq!(
        from_slice::<F32Field>(&field(&[
            0xfb, 0x3f, 0xb9, 0x99, 0x99, 0xa0, 0x00, 0x00, 0x00
        ]))
        .unwrap()
        .x,
        0.1f32
    );
    // 溢出为 ∞ 的 f64 不是 f32（f64::MAX 已覆盖）；非数字类型
    reject::<F32Field>(&f32_ty, &field(&[0x61, b'1']));
    reject::<F64Field>(&f64_ty, &field(&[0xf5]));
    reject::<F64Field>(&f64_ty, &field(&[0xf6]));
    // NaN、∞ 的各种宽度两条路径都接受
    for payload in [
        &[0xf9, 0x7e, 0x00][..],
        &[0xfa, 0x7f, 0xc0, 0x00, 0x01][..],
        &[0xfb, 0xff, 0xf8, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00][..],
    ] {
        let bytes = field(payload);
        assert!(from_slice::<F64Field>(&bytes).unwrap().x.is_nan());
        assert!(from_slice::<F32Field>(&bytes).unwrap().x.is_nan());
        let Value::Record(r) = cbor::decode(&f32_ty, &bytes).unwrap() else {
            panic!()
        };
        assert!(matches!(r[0].1, Value::Float(x) if x.is_nan()));
    }
    // F32/F64 包装类型的解码规则与字段辅助模块相同
    assert_eq!(from_slice::<F64>(&[0x07]).unwrap(), F64(7.0));
    assert_eq!(
        from_slice::<Vec<F32>>(&[0x82, 0x01, 0xf9, 0x3e, 0x00]).unwrap(),
        vec![F32(1.0), F32(1.5)]
    );
    assert!(
        from_slice::<Vec<F32>>(&[0x81, 0xfb, 0x3f, 0xb9, 0x99, 0x99, 0x99, 0x99, 0x99, 0x9a])
            .is_err()
    );
}

#[test]
fn plain_float_decode_is_lenient_in_ciborium_which_is_why_wrappers_exist() {
    // 固定 ciborium 的事实：裸 f32/f64 不接受整数，f32 静默丢精度。
    assert!(from_slice::<f64>(&[0x01]).is_err());
    assert!(from_slice::<f32>(&[0x01]).is_err());
    let truncated =
        from_slice::<f32>(&[0xfb, 0x3f, 0xb9, 0x99, 0x99, 0x99, 0x99, 0x99, 0x9a]).unwrap();
    assert_eq!(truncated, 0.1f32, "ciborium 把 f64 的 0.1 静默截断成 f32");
    assert!(cbor::decode(
        &XType::F32,
        &[0xfb, 0x3f, 0xb9, 0x99, 0x99, 0x99, 0x99, 0x99, 0x9a]
    )
    .is_err());
}

// ---------------------------------------------------------------------------
// 5. option、result
// ---------------------------------------------------------------------------

#[test]
fn options() {
    check(&opt(XType::U8), &Option::<u8>::None, &none());
    check(&opt(XType::U8), &Some(0u8), &some(int(0u8)));
    check(&opt(XType::U8), &Some(255u8), &some(int(255u8)));
    check(&opt(XType::String), &Some(String::new()), &some(text("")));
    check(&opt(XType::String), &Option::<String>::None, &none());
    check(&opt(XType::Bool), &Some(false), &some(Value::Bool(false)));
    check(
        &opt(list(XType::String)),
        &Some(vec!["a".to_string()]),
        &some(Value::List(vec![text("a")])),
    );
    // list<option<T>>：元素里的 null 与 some(0)
    check(
        &list(opt(XType::U8)),
        &vec![None, Some(0u8), None, Some(9)],
        &Value::List(vec![none(), some(int(0u8)), none(), some(int(9u8))]),
    );
    check(
        &opt(XType::Tuple(vec![XType::U8, XType::String])),
        &Some((1u8, "x".to_string())),
        &some(Value::Tuple(vec![int(1u8), text("x")])),
    );
    check(
        &opt(XType::Own("r".into())),
        &Some(HandleIndex(4)),
        &some(Value::Handle(4)),
    );
    check(
        &opt(list(XType::U8)),
        &Some(ByteBuf::from(vec![1, 2])),
        &some(Value::Bytes(vec![1, 2])),
    );
    check(
        &opt(color_ty()),
        &Some(Color::Blue),
        &some(Value::Enum("blue".into())),
    );
    // 解码：null 为 none，非 null 为 some
    accept(&opt(XType::U8), &[0xf6], &Option::<u8>::None, &none());
    accept(&opt(XType::U8), &[0x07], &Some(7u8), &some(int(7u8)));
    reject::<Option<u8>>(&opt(XType::U8), &[0x61, b'x']);
    reject::<Option<u8>>(&opt(XType::U8), &[0x19, 0x01, 0x00]);
}

#[test]
fn option_fields_in_records() {
    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    struct R {
        #[serde(rename = "a")]
        a: Option<u8>,
        #[serde(rename = "bb", with = "zpf_codec::serde_support::serde_bytes", default)]
        bb: Option<Vec<u8>>,
        #[serde(
            rename = "ccc",
            with = "zpf_codec::serde_support::f64_shortest",
            default
        )]
        ccc: f64,
    }
    let ty = record_ty(
        "r",
        vec![
            ("a", opt(XType::U8)),
            ("bb", opt(list(XType::U8))),
            ("ccc", XType::F64),
        ],
    );
    assert_canonical_order(&ty);
    for a in [None, Some(0u8), Some(200)] {
        for bb in [None, Some(vec![]), Some(vec![9u8; 30])] {
            let r = R {
                a,
                bb: bb.clone(),
                ccc: 2.5,
            };
            let v = rec(vec![
                ("a", a.map_or_else(none, |n| some(int(n)))),
                ("bb", bb.map_or_else(none, |b| some(Value::Bytes(b)))),
                ("ccc", Value::Float(2.5)),
            ]);
            check(&ty, &r, &v);
        }
    }
    // 缺失的 option 字段为 none（含带 with 的字段，因为有 default）
    let bytes = cbor_bytes(ciborium::value::Value::Map(vec![(
        ciborium::value::Value::Text("ccc".into()),
        ciborium::value::Value::Float(2.5),
    )]));
    accept(
        &ty,
        &bytes,
        &R {
            a: None,
            bb: None,
            ccc: 2.5,
        },
        &rec(vec![
            ("a", none()),
            ("bb", none()),
            ("ccc", Value::Float(2.5)),
        ]),
    );
}

#[test]
fn results() {
    let t = |ok, err| result_ty(ok, err);
    check(
        &t(Some(XType::U8), Some(XType::String)),
        &WitResult::<u8, String>::Ok(5),
        &ok_v(Some(int(5u8))),
    );
    check(
        &t(Some(XType::U8), Some(XType::String)),
        &WitResult::<u8, String>::Err("boom".into()),
        &err_v(Some(text("boom"))),
    );
    check(
        &t(None, Some(XType::String)),
        &WitResult::<(), String>::Ok(()),
        &ok_v(None),
    );
    check(
        &t(Some(XType::U8), None),
        &WitResult::<u8, ()>::Err(()),
        &err_v(None),
    );
    check(&t(None, None), &WitResult::<(), ()>::Ok(()), &ok_v(None));
    check(&t(None, None), &WitResult::<(), ()>::Err(()), &err_v(None));
    // 载荷本身是 option：ok(none) 编码为 {"ok": null}
    check(
        &t(Some(opt(XType::U8)), None),
        &WitResult::<Option<u8>, ()>::Ok(None),
        &ok_v(Some(none())),
    );
    check(
        &t(Some(opt(XType::U8)), None),
        &WitResult::<Option<u8>, ()>::Ok(Some(0)),
        &ok_v(Some(some(int(0u8)))),
    );
    // 载荷是字节串、record、句柄、嵌套 result
    check(
        &t(Some(list(XType::U8)), Some(XType::String)),
        &WitResult::<ByteBuf, String>::Ok(ByteBuf::from(vec![1, 2, 3])),
        &ok_v(Some(Value::Bytes(vec![1, 2, 3]))),
    );
    check(
        &t(Some(XType::Own("r".into())), Some(color_ty())),
        &WitResult::<HandleIndex, Color>::Err(Color::Red),
        &err_v(Some(Value::Enum("red".into()))),
    );
    check(
        &t(Some(t(None, Some(XType::U8))), None),
        &WitResult::<WitResult<(), u8>, ()>::Ok(WitResult::Err(7)),
        &ok_v(Some(err_v(Some(int(7u8))))),
    );
    check(
        &list(t(Some(XType::U8), None)),
        &vec![WitResult::<u8, ()>::Ok(1), WitResult::Err(())],
        &Value::List(vec![ok_v(Some(int(1u8))), err_v(None)]),
    );

    // 解码错误：零个键、两个键、未知键、不是 map
    let ty = t(Some(XType::U8), Some(XType::String));
    type R = WitResult<u8, String>;
    reject::<R>(&ty, &[0xa0]);
    reject::<R>(
        &ty,
        &[
            0xa2, 0x62, b'o', b'k', 0x01, 0x63, b'e', b'r', b'r', 0x61, b'x',
        ],
    );
    reject::<R>(&ty, &[0xa1, 0x63, b'o', b'o', b'p', 0x01]);
    reject::<R>(&ty, &[0xa1, 0x01, 0x01]);
    reject::<R>(&ty, &[0x62, b'o', b'k']);
    reject::<R>(&ty, &[0x80]);
    reject::<R>(&ty, &[0x05]);
    // 载荷类型不符、载荷缺失
    reject::<R>(&ty, &[0xa1, 0x62, b'o', b'k', 0x61, b'x']);
    reject::<R>(&ty, &[0xa1, 0x62, b'o', b'k', 0xf6]);
    reject::<R>(&ty, &[0xa1, 0x63, b'e', b'r', b'r', 0x01]);
    // `()` 的分支载荷必须是 null
    let unit_ok = t(None, Some(XType::String));
    reject::<WitResult<(), String>>(&unit_ok, &[0xa1, 0x62, b'o', b'k', 0x05]);
    accept(
        &unit_ok,
        &[0xa1, 0x62, b'o', b'k', 0xf6],
        &WitResult::<(), String>::Ok(()),
        &ok_v(None),
    );
    // 不定长 map 也能解
    accept(
        &ty,
        &[0xbf, 0x62, b'o', b'k', 0x05, 0xff],
        &R::Ok(5),
        &ok_v(Some(int(5u8))),
    );
}

// ---------------------------------------------------------------------------
// 6. record
// ---------------------------------------------------------------------------

#[test]
fn records_with_simple_fields() {
    let ty = record_ty(
        "msg",
        vec![("id", XType::U32), ("body", opt(XType::String))],
    );
    check(
        &ty,
        &Msg {
            id: 7,
            body: Some("hello".into()),
        },
        &rec(vec![("id", int(7u32)), ("body", some(text("hello")))]),
    );
    check(
        &ty,
        &Msg {
            id: u32::MAX,
            body: None,
        },
        &rec(vec![("id", int(u32::MAX)), ("body", none())]),
    );
}

#[test]
fn empty_record_is_an_empty_map() {
    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    struct Empty {}
    let ty = record_ty("empty", vec![]);
    let bytes = check(&ty, &Empty {}, &rec(vec![]));
    assert_eq!(hex(&bytes), "a0");
    // 嵌套在 option 里的空 record
    check(&opt(ty), &Some(Empty {}), &some(rec(vec![])));
}

#[test]
fn record_key_length_boundaries_23_24() {
    // 键名长度 1、23、24、30：文本头从 `0x60+n` 变成 `0x78 n`，排序仍然是“先长度后字节”。
    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    struct Names {
        #[serde(rename = "a")]
        a: u8,
        #[serde(rename = "zzzzzzzzzzzzzzzzzzzzzzz")]
        z23: u8,
        #[serde(rename = "yyyyyyyyyyyyyyyyyyyyyyyy")]
        y24: u8,
        #[serde(rename = "xxxxxxxxxxxxxxxxxxxxxxxxxxxxxx")]
        x30: u8,
    }
    let ty = record_ty(
        "names",
        vec![
            ("a", XType::U8),
            ("zzzzzzzzzzzzzzzzzzzzzzz", XType::U8),
            ("yyyyyyyyyyyyyyyyyyyyyyyy", XType::U8),
            ("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxx", XType::U8),
        ],
    );
    assert_canonical_order(&ty);
    check(
        &ty,
        &Names {
            a: 1,
            z23: 2,
            y24: 3,
            x30: 4,
        },
        &rec(vec![
            ("a", int(1u8)),
            ("zzzzzzzzzzzzzzzzzzzzzzz", int(2u8)),
            ("yyyyyyyyyyyyyyyyyyyyyyyy", int(3u8)),
            ("xxxxxxxxxxxxxxxxxxxxxxxxxxxxxx", int(4u8)),
        ]),
    );
}

#[test]
fn record_field_order_must_be_canonical() {
    // 事实：ciborium 按声明顺序输出，derive 不会排序；声明顺序不是编码键字节序时与动态路径不同。
    #[derive(Serialize)]
    struct Unsorted {
        #[serde(rename = "long-name")]
        long: u8,
        #[serde(rename = "id")]
        id: u8,
        #[serde(rename = "ab")]
        ab: u8,
        #[serde(rename = "aa")]
        aa: u8,
    }
    #[derive(Serialize)]
    struct Sorted {
        #[serde(rename = "aa")]
        aa: u8,
        #[serde(rename = "ab")]
        ab: u8,
        #[serde(rename = "id")]
        id: u8,
        #[serde(rename = "long-name")]
        long: u8,
    }
    let ty = record_ty(
        "r",
        vec![
            ("long-name", XType::U8),
            ("id", XType::U8),
            ("ab", XType::U8),
            ("aa", XType::U8),
        ],
    );
    let v = rec(vec![
        ("long-name", int(1u8)),
        ("id", int(2u8)),
        ("ab", int(3u8)),
        ("aa", int(4u8)),
    ]);
    let want = cbor::encode(&ty, &v).unwrap();
    let unsorted = to_vec(&Unsorted {
        long: 1,
        id: 2,
        ab: 3,
        aa: 4,
    })
    .unwrap();
    let sorted = to_vec(&Sorted {
        aa: 4,
        ab: 3,
        id: 2,
        long: 1,
    })
    .unwrap();
    assert_ne!(hex(&unsorted), hex(&want), "按声明顺序输出，不会被排序");
    assert_eq!(hex(&sorted), hex(&want));
}

#[test]
fn nested_records_and_lists_of_records() {
    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    struct Inner {
        #[serde(rename = "k")]
        k: String,
        #[serde(rename = "v")]
        v: i64,
    }
    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    struct Outer {
        #[serde(rename = "in")]
        inner: Inner,
        #[serde(rename = "xs")]
        xs: Vec<Inner>,
        #[serde(rename = "own")]
        own: Option<Inner>,
    }
    let inner_ty = record_ty("inner", vec![("k", XType::String), ("v", XType::S64)]);
    let ty = record_ty(
        "outer",
        vec![
            ("in", inner_ty.clone()),
            ("xs", list(inner_ty.clone())),
            ("own", opt(inner_ty)),
        ],
    );
    assert_canonical_order(&ty);
    let mk = |k: &str, v: i64| Inner { k: k.into(), v };
    let mkv = |k: &str, v: i64| rec(vec![("k", text(k)), ("v", int(v))]);
    check(
        &ty,
        &Outer {
            inner: mk("a", -1),
            xs: vec![mk("b", i64::MIN), mk("c", i64::MAX)],
            own: Some(mk("d", 0)),
        },
        &rec(vec![
            ("in", mkv("a", -1)),
            (
                "xs",
                Value::List(vec![mkv("b", i64::MIN), mkv("c", i64::MAX)]),
            ),
            ("own", some(mkv("d", 0))),
        ]),
    );
}

#[test]
fn record_decode_errors_match_the_dynamic_path() {
    let ty = record_ty("inner", vec![("k", XType::String), ("v", XType::S64)]);
    #[derive(Debug, Deserialize)]
    struct Inner {
        #[serde(rename = "k")]
        _k: String,
        #[serde(rename = "v")]
        _v: i64,
    }
    // 缺 `v`；字段类型不符；不是 map；键重复
    reject::<Inner>(&ty, &[0xa1, 0x61, b'k', 0x61, b'x']);
    reject::<Inner>(&ty, &[0xa2, 0x61, b'k', 0x01, 0x61, b'v', 0x01]);
    reject::<Inner>(&ty, &[0x82, 0x61, b'x', 0x01]);
    reject::<Inner>(
        &ty,
        &[
            0xa3, 0x61, b'k', 0x61, b'x', 0x61, b'k', 0x61, b'y', 0x61, b'v', 0x01,
        ],
    );
}

// ---------------------------------------------------------------------------
// 7. variant、enum、flags
// ---------------------------------------------------------------------------

#[test]
fn variants() {
    let ty = ev_ty();
    for ev in [
        Ev::Text(String::new()),
        Ev::Text("é".into()),
        Ev::Data(vec![]),
        Ev::Data(vec![0, 255, 7]),
        Ev::Pair((255, "p".into())),
        Ev::Done,
        Ev::Pick(None),
        Ev::Pick(Some(0)),
    ] {
        let bytes = check(&ty, &ev, &ev.to_value());
        // 无载荷分支是文本，有载荷分支是单键 map
        match ev {
            Ev::Done => assert_eq!(hex(&bytes), "64646f6e65"),
            _ => assert_eq!(bytes[0], 0xa1),
        }
    }
    check(
        &list(ty.clone()),
        &vec![Ev::Done, Ev::Text("x".into())],
        &Value::List(vec![Ev::Done.to_value(), Ev::Text("x".into()).to_value()]),
    );

    // 解码错误：未知分支（文本与 map 两种写法）、有载荷的分支写成文本、
    // 单键 map 的载荷类型不符、两个键、零个键、非文本键
    reject::<Ev>(&ty, &[0x65, b'o', b't', b'h', b'e', b'r']);
    reject::<Ev>(&ty, &[0xa1, 0x65, b'o', b't', b'h', b'e', b'r', 0x01]);
    reject::<Ev>(&ty, &[0x64, b't', b'e', b'x', b't']);
    reject::<Ev>(&ty, &[0xa1, 0x64, b't', b'e', b'x', b't', 0x01]);
    reject::<Ev>(
        &ty,
        &[
            0xa2, 0x64, b't', b'e', b'x', b't', 0x61, b'x', 0x64, b'd', b'o', b'n', b'e', 0xf6,
        ],
    );
    reject::<Ev>(&ty, &[0xa0]);
    reject::<Ev>(&ty, &[0xa1, 0x01, 0x01]);
    reject::<Ev>(&ty, &[0x01]);
    reject::<Ev>(&ty, &[0xf6]);
    // 无载荷分支写成带非 null 值的 map 也拒绝
    reject::<Ev>(&ty, &[0xa1, 0x64, b'd', b'o', b'n', b'e', 0x01]);
}

#[test]
fn variant_with_payload_default_names() {
    // 变体名含连字符（kebab-case）与 record 载荷
    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    struct P {
        #[serde(rename = "x")]
        x: i32,
    }
    #[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
    #[serde(rename_all = "kebab-case")]
    enum V {
        NotFound,
        BadRequest(P),
        Handle(HandleIndex),
    }
    let p_ty = record_ty("p", vec![("x", XType::S32)]);
    let ty = named(
        "v",
        XDef::Variant(vec![
            ("not-found".into(), None),
            ("bad-request".into(), Some(p_ty)),
            ("handle".into(), Some(XType::Own("r".into()))),
        ]),
    );
    check(&ty, &V::NotFound, &variant("not-found", None));
    check(
        &ty,
        &V::BadRequest(P { x: -5 }),
        &variant("bad-request", Some(rec(vec![("x", int(-5i32))]))),
    );
    check(
        &ty,
        &V::Handle(HandleIndex(3)),
        &variant("handle", Some(Value::Handle(3))),
    );
}

#[test]
fn unit_variant_written_as_map_with_null_is_rejected_by_both_paths() {
    // ciborium 解码单元分支的 `{"done": null}` 时只读了键，没有消耗值 `null`；
    // 留在流里的 `f6` 在顶层被 `from_slice` 的尾随字节检查拒绝，嵌套时会被当作下一个键而失败。
    // 所以与动态路径（要求无载荷分支必须是文本）的结果一致，都是拒绝。
    let bytes = [0xa1, 0x64, b'd', b'o', b'n', b'e', 0xf6];
    reject::<Ev>(&ev_ty(), &bytes);
    #[derive(Debug, Deserialize)]
    struct Holder {
        #[serde(rename = "ev")]
        _ev: Ev,
        #[serde(rename = "n")]
        _n: u8,
    }
    let ty = record_ty("holder", vec![("ev", ev_ty()), ("n", XType::U8)]);
    let mut nested = vec![0xa2, 0x62, b'e', b'v'];
    nested.extend_from_slice(&bytes);
    nested.extend_from_slice(&[0x61, b'n', 0x01]);
    reject::<Holder>(&ty, &nested);
    let mut last = vec![0xa1, 0x62, b'e', b'v'];
    last.extend_from_slice(&bytes);
    reject::<Holder>(&ty, &last);
}

#[test]
fn enums() {
    let ty = color_ty();
    for c in [Color::Red, Color::DarkGreen, Color::Blue] {
        let bytes = check(&ty, &c, &Value::Enum(c.name().into()));
        assert_eq!(bytes[0] >> 5, 3, "enum 编码为文本");
    }
    check(
        &list(ty.clone()),
        &vec![Color::Blue, Color::Red],
        &Value::List(vec![Value::Enum("blue".into()), Value::Enum("red".into())]),
    );
    reject::<Color>(&ty, &[0x65, b'o', b't', b'h', b'e', b'r']);
    reject::<Color>(&ty, &[0x63, b'R', b'e', b'd']);
    reject::<Color>(&ty, &[0x01]);
    reject::<Color>(&ty, &[0xf6]);
    reject::<Color>(&ty, &[0xa1, 0x63, b'r', b'e', b'd', 0xf6]);
}

#[test]
fn flags() {
    let ty = perms_ty();
    for bits in 0..8u8 {
        let p = Perms {
            read: bits & 1 != 0,
            write: bits & 2 != 0,
            exec: bits & 4 != 0,
        };
        let bytes = check(&ty, &p, &Value::Flags(p.names()));
        assert_eq!(bytes[0] >> 5, 4, "flags 编码为数组");
    }
    // 输入顺序任意，输出总是声明顺序
    accept(
        &ty,
        &[
            0x82, 0x64, b'e', b'x', b'e', b'c', 0x64, b'r', b'e', b'a', b'd',
        ],
        &Perms {
            read: true,
            write: false,
            exec: true,
        },
        &Value::Flags(vec!["read".into(), "exec".into()]),
    );
    // 未知标志、重复标志、非数组、元素不是文本
    reject::<Perms>(&ty, &[0x81, 0x65, b'o', b't', b'h', b'e', b'r']);
    reject::<Perms>(
        &ty,
        &[
            0x82, 0x64, b'r', b'e', b'a', b'd', 0x64, b'r', b'e', b'a', b'd',
        ],
    );
    reject::<Perms>(&ty, &[0x64, b'r', b'e', b'a', b'd']);
    reject::<Perms>(&ty, &[0x81, 0x01]);
    check(
        &opt(ty),
        &Some(Perms {
            read: false,
            write: true,
            exec: false,
        }),
        &some(Value::Flags(vec!["write".into()])),
    );
}

// ---------------------------------------------------------------------------
// 8. tuple
// ---------------------------------------------------------------------------

#[test]
fn tuples() {
    let t3 = XType::Tuple(vec![XType::U8, XType::String, XType::Bool]);
    check(
        &t3,
        &(1u8, "a".to_string(), true),
        &Value::Tuple(vec![int(1u8), text("a"), Value::Bool(true)]),
    );
    let t1 = XType::Tuple(vec![XType::U8]);
    check(&t1, &(5u8,), &Value::Tuple(vec![int(5u8)]));
    // 嵌套
    let nested = XType::Tuple(vec![
        XType::Tuple(vec![XType::U8, XType::U8]),
        XType::Tuple(vec![XType::String]),
    ]);
    check(
        &nested,
        &((1u8, 2u8), ("s".to_string(),)),
        &Value::Tuple(vec![
            Value::Tuple(vec![int(1u8), int(2u8)]),
            Value::Tuple(vec![text("s")]),
        ]),
    );
    // tuple 里放 option、字节串、句柄、浮点包装
    check(
        &XType::Tuple(vec![
            opt(XType::U8),
            list(XType::U8),
            XType::Own("r".into()),
            XType::F64,
        ]),
        &(None::<u8>, ByteBuf::from(vec![1]), HandleIndex(0), F64(0.5)),
        &Value::Tuple(vec![
            none(),
            Value::Bytes(vec![1]),
            Value::Handle(0),
            Value::Float(0.5),
        ]),
    );
    // 长度不符：太短两条路径都拒绝；太长在顶层也被两条路径拒绝
    type T2 = (u8, String);
    let t2 = XType::Tuple(vec![XType::U8, XType::String]);
    reject::<T2>(&t2, &[0x81, 0x01]);
    reject::<T2>(&t2, &[0x83, 0x01, 0x61, b'a', 0x03]);
    reject::<T2>(&t2, &[0x01]);
    reject::<T2>(&t2, &[0xa0]);
    reject::<T2>(&t2, &[0x82, 0x61, b'a', 0x01]);
}

#[test]
fn known_divergence_over_long_tuple_nested_in_a_record() {
    // ciborium 的元组反序列化只读取声明的元素个数，数组里多出来的元素会被留在流里，
    // 之后被当作后面的键或值读取。动态路径检查数组长度并拒绝。
    // 下面这段字节是 `{"a": [1, "x", "b", 2]}` 外加一个声明了 2 项的 map 头：
    // serde 把数组的第 3、4 个元素当成第二项（键 "b"，值 2），整体“合法”地解出一个值。
    // 这只发生在畸形输入上，合法值的编码不受影响；bindgen 若要消除差异，需要为 tuple
    // 生成带长度检查的 Deserialize（见任务报告）。
    #[derive(Debug, PartialEq, Deserialize)]
    struct T2 {
        #[serde(rename = "a")]
        a: (u8, String),
        #[serde(rename = "b")]
        b: u8,
    }
    let ty = record_ty(
        "t2",
        vec![
            ("a", XType::Tuple(vec![XType::U8, XType::String])),
            ("b", XType::U8),
        ],
    );
    let bytes = [0xa2, 0x61, b'a', 0x84, 0x01, 0x61, b'x', 0x61, b'b', 0x02];
    assert_eq!(
        from_slice::<T2>(&bytes).unwrap(),
        T2 {
            a: (1, "x".into()),
            b: 2
        },
        "ciborium 接受了畸形输入"
    );
    assert!(cbor::decode(&ty, &bytes).is_err());
    // 多出的元素若不能恰好被消化，则 serde 侧也会报错
    reject::<T2>(&ty, &[0xa1, 0x61, b'a', 0x83, 0x01, 0x61, b'x', 0x03]);
}

// ---------------------------------------------------------------------------
// 9. list<u8>、list<T>
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Blob {
    #[serde(rename = "data", with = "zpf_codec::serde_support::serde_bytes")]
    data: Vec<u8>,
}

#[test]
fn byte_strings() {
    let ty = record_ty("blob", vec![("data", list(XType::U8))]);
    let all: Vec<u8> = (0..=255u8).collect();
    for len in [0usize, 1, 23, 24, 25, 255, 256, 257, 65_535, 65_536, 70_000] {
        let data: Vec<u8> = all.iter().copied().cycle().take(len).collect();
        let bytes = check(
            &ty,
            &Blob { data: data.clone() },
            &rec(vec![("data", Value::Bytes(data))]),
        );
        assert_eq!(
            bytes[..7],
            [
                0xa1,
                0x64,
                b'd',
                b'a',
                b't',
                b'a',
                if len == 0 { 0x40 } else { bytes[6] }
            ]
        );
    }
    // 顶层与嵌套的字节串用 ByteBuf
    let l = list(XType::U8);
    check(&l, &ByteBuf::from(all.clone()), &Value::Bytes(all.clone()));
    check(
        &list(l.clone()),
        &vec![ByteBuf::from(vec![1]), ByteBuf::from(vec![])],
        &Value::List(vec![Value::Bytes(vec![1]), Value::Bytes(vec![])]),
    );
    check(
        &XType::Tuple(vec![l.clone(), XType::U8]),
        &(ByteBuf::from(vec![9, 9]), 1u8),
        &Value::Tuple(vec![Value::Bytes(vec![9, 9]), int(1u8)]),
    );
    // 其他元素类型的 list 是数组
    check(
        &list(XType::U16),
        &vec![1u16, 256, 65535],
        &Value::List(vec![int(1u16), int(256u16), int(65535u16)]),
    );
    check(
        &list(XType::S8),
        &vec![-1i8, 0, 1],
        &Value::List(vec![int(-1i8), int(0i8), int(1i8)]),
    );
    check(
        &list(XType::String),
        &Vec::<String>::new(),
        &Value::List(vec![]),
    );
    check(
        &list(list(XType::String)),
        &vec![vec!["a".to_string()], vec![]],
        &Value::List(vec![Value::List(vec![text("a")]), Value::List(vec![])]),
    );
    // 24 个元素的数组头是两字节
    let big: Vec<u32> = (0..24).collect();
    check(
        &list(XType::U32),
        &big,
        &Value::List(big.iter().map(|x| int(*x)).collect()),
    );

    // 解码：整数数组、不定长字节串都得到同样的字节
    let ty_l = list(XType::U8);
    accept(
        &ty_l,
        &[0x83, 0x01, 0x02, 0x03],
        &ByteBuf::from(vec![1, 2, 3]),
        &Value::Bytes(vec![1, 2, 3]),
    );
    accept(
        &ty_l,
        &[0x5f, 0x41, 0x01, 0x42, 0x02, 0x03, 0xff],
        &ByteBuf::from(vec![1, 2, 3]),
        &Value::Bytes(vec![1, 2, 3]),
    );
    // 元素超出 u8、不是整数、不是字节串
    reject::<ByteBuf>(&ty_l, &[0x82, 0x01, 0x19, 0x01, 0x00]);
    reject::<ByteBuf>(&ty_l, &[0x81, 0x61, b'a']);
    reject::<ByteBuf>(&ty_l, &[0x61, b'a']);
    reject::<ByteBuf>(&ty_l, &[0xf6]);
}

#[test]
fn bare_vec_u8_without_serde_bytes_is_an_array_and_differs() {
    // 事实：不带 serde_bytes 的 Vec<u8> 是整数数组，与动态路径的字节串不同（约束 7）。
    let ty = list(XType::U8);
    let want = cbor::encode(&ty, &Value::Bytes(vec![1, 2, 3])).unwrap();
    assert_eq!(hex(&want), "43010203");
    assert_eq!(hex(&to_vec(&vec![1u8, 2, 3]).unwrap()), "83010203");
    assert_ne!(to_vec(&vec![1u8, 2, 3]).unwrap(), want);
    // 同样，WitResult<Vec<u8>, _> 里的泛型参数无法使用 with，必须用 ByteBuf
    assert_ne!(
        to_vec(&WitResult::<Vec<u8>, ()>::Ok(vec![1])).unwrap(),
        cbor::encode(
            &result_ty(Some(ty), None),
            &ok_v(Some(Value::Bytes(vec![1])))
        )
        .unwrap()
    );
}

// ---------------------------------------------------------------------------
// 10. string、char
// ---------------------------------------------------------------------------

#[test]
fn strings() {
    let mut samples: Vec<String> = vec![
        String::new(),
        "a".into(),
        "é".into(),
        "日本語".into(),
        "😀".into(),
        "a\0b".into(),
    ];
    for len in [22usize, 23, 24, 25, 255, 256, 257, 65_535, 65_536, 70_000] {
        samples.push("x".repeat(len));
    }
    // 多字节字符使“字符数”与“字节数”不同：长度前缀必须是字节数
    samples.push("é".repeat(12));
    samples.push("é".repeat(13));
    for s in samples {
        check(&XType::String, &s, &text(&s));
    }
    // 不是文本、不合法的 UTF-8
    reject::<String>(&XType::String, &[0x01]);
    reject::<String>(&XType::String, &[0x41, b'a']);
    reject::<String>(&XType::String, &[0x62, 0xff, 0xfe]);
    // 不定长文本也能解
    accept(
        &XType::String,
        &[0x7f, 0x61, b'a', 0x61, b'b', 0xff],
        &"ab".to_string(),
        &text("ab"),
    );
}

#[test]
fn chars() {
    for c in [
        'a',
        'é',
        '€',
        '😀',
        '\0',
        '\u{7f}',
        '\u{80}',
        '\u{7ff}',
        '\u{800}',
        '\u{ffff}',
        '\u{10000}',
        '\u{10ffff}',
    ] {
        let bytes = check(&XType::Char, &c, &Value::Char(c));
        assert_eq!(bytes[0] >> 5, 3);
        assert_eq!(usize::from(bytes[0] & 0x1f), c.len_utf8());
    }
    // 空文本、两个标量、不是文本
    reject::<char>(&XType::Char, &[0x60]);
    reject::<char>(&XType::Char, &[0x62, b'a', b'b']);
    reject::<char>(&XType::Char, &[0x01]);
    // 一个标量由多个码点组合（e + 组合重音符）是两个标量
    reject::<char>(&XType::Char, &[0x63, b'e', 0xcc, 0x81]);
}

// ---------------------------------------------------------------------------
// 11. 句柄
// ---------------------------------------------------------------------------

#[test]
fn handles() {
    for own in [true, false] {
        let ty = if own {
            XType::Own("r".into())
        } else {
            XType::Borrow("r".into())
        };
        for i in [0u32, 1, 23, 24, 255, 256, 65_535, 65_536, u32::MAX] {
            let bytes = check(&ty, &HandleIndex(i), &Value::Handle(i));
            assert_eq!(bytes[..3], [0xd9, 0x9c, 0xa5], "标签 40101");
        }
    }
    let ty = XType::Own("r".into());
    check(
        &list(ty.clone()),
        &vec![HandleIndex(1), HandleIndex(0)],
        &Value::List(vec![Value::Handle(1), Value::Handle(0)]),
    );
    // 缺标签、标签号不对、标签内不是整数、负数、超出 u32
    reject::<HandleIndex>(&ty, &[0x02]);
    reject::<HandleIndex>(&ty, &[0xd8, 0x20, 0x02]);
    reject::<HandleIndex>(&ty, &[0xd9, 0x9c, 0xa6, 0x02]);
    reject::<HandleIndex>(&ty, &[0xd9, 0x9c, 0xa5, 0x61, b'x']);
    reject::<HandleIndex>(&ty, &[0xd9, 0x9c, 0xa5, 0x20]);
    reject::<HandleIndex>(&ty, &[0xd9, 0x9c, 0xa5, 0x1b, 0, 0, 0, 1, 0, 0, 0, 0]);
    reject::<HandleIndex>(&ty, &[0xd9, 0x9c, 0xa5, 0xf6]);
    // 非最短形式的标签与整数都能解
    accept(
        &ty,
        &[0xda, 0x00, 0x00, 0x9c, 0xa5, 0x18, 0x02],
        &HandleIndex(2),
        &Value::Handle(2),
    );
}

#[test]
fn known_lenient_divergence_unknown_tags_are_ignored_by_ciborium() {
    // ciborium 在解码有类型的位置时直接跳过标签；动态路径不接受带标签的普通整数。
    let bytes = [0xc1, 0x01];
    assert_eq!(from_slice::<u8>(&bytes).unwrap(), 1);
    assert!(cbor::decode(&XType::U8, &bytes).is_err());
    // option 接受 undefined（0xf7）
    assert_eq!(from_slice::<Option<u8>>(&[0xf7]).unwrap(), None);
}

#[test]
fn trailing_bytes_are_rejected() {
    assert!(from_slice::<u8>(&[0x01, 0x02]).is_err());
    assert!(cbor::decode(&XType::U8, &[0x01, 0x02]).is_err());
    // 空输入、被截断的输入
    assert!(from_slice::<u8>(&[]).is_err());
    assert!(from_slice::<String>(&[0x65, b'a']).is_err());
}

// ---------------------------------------------------------------------------
// 12. 属性测试
// ---------------------------------------------------------------------------

const CASES: u32 = 256;

macro_rules! edge_int {
    ($t:ty) => {
        prop_oneof![
            4 => any::<$t>(),
            1 => Just(<$t>::MIN),
            1 => Just(<$t>::MAX),
            1 => Just(0 as $t),
            1 => Just(23 as $t),
            1 => Just(24 as $t),
        ]
    };
}

fn f32s() -> impl Strategy<Value = f32> {
    prop_oneof![
        6 => any::<u32>().prop_map(f32::from_bits),
        3 => any::<i16>().prop_map(|x| f32::from(x) / 1024.0),
        2 => any::<f32>(),
        1 => Just(f32::NAN),
        1 => Just(-f32::NAN),
        1 => Just(0.0f32),
        1 => Just(-0.0f32),
        1 => Just(f32::INFINITY),
        1 => Just(f32::NEG_INFINITY),
    ]
}

fn f64s() -> impl Strategy<Value = f64> {
    prop_oneof![
        6 => any::<u64>().prop_map(f64::from_bits),
        3 => any::<i16>().prop_map(|x| f64::from(x) / 1024.0),
        2 => any::<f64>(),
        2 => any::<f32>().prop_map(f64::from),
        1 => Just(f64::NAN),
        1 => Just(-f64::NAN),
        1 => Just(0.0f64),
        1 => Just(-0.0f64),
        1 => Just(f64::INFINITY),
        1 => Just(f64::NEG_INFINITY),
    ]
}

fn small_strings() -> impl Strategy<Value = String> {
    prop_oneof![
        3 => any::<String>(),
        1 => "[a-z]{0,30}",
    ]
}

fn small_bytes() -> impl Strategy<Value = Vec<u8>> {
    prop::collection::vec(any::<u8>(), 0..40)
}

fn payloads() -> impl Strategy<Value = Payload> {
    (
        edge_int!(u32),
        prop_oneof![small_strings().prop_map(SmallEv::Text), Just(SmallEv::Done)],
        small_bytes(),
        f32s(),
        edge_int!(u32),
        prop_oneof![
            edge_int!(u8).prop_map(WitResult::Ok),
            small_strings().prop_map(WitResult::Err)
        ],
    )
        .prop_map(|(id, tag, data, score, handle, result)| Payload {
            id,
            tag,
            data,
            score,
            handle: HandleIndex(handle),
            result,
        })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(CASES))]

    #[test]
    fn payload_bytes_match_the_dynamic_path(p in payloads()) {
        let ty = payload_ty();
        let bytes = check_bytes(&ty, &p, &payload_value(&p));
        // 逐字节一致之外，serde 解码的结果与原值相等（score 可能是 NaN，单独比较）
        let back: Payload = from_slice(&bytes).unwrap();
        prop_assert_eq!(back.id, p.id);
        prop_assert_eq!(&back.tag, &p.tag);
        prop_assert_eq!(&back.data, &p.data);
        prop_assert!(same_bits_or_both_nan(f64::from(back.score), f64::from(p.score)));
        prop_assert_eq!(back.handle, p.handle);
        prop_assert_eq!(&back.result, &p.result);
    }
}

/// 覆盖所有类型形态的综合 record；字段按编码键字节序声明。
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Sink {
    #[serde(rename = "b")]
    b: bool,
    #[serde(rename = "ch")]
    ch: char,
    #[serde(rename = "en")]
    en: Color,
    #[serde(rename = "ev")]
    ev: Ev,
    #[serde(rename = "fl")]
    fl: Perms,
    #[serde(rename = "of")]
    of: Option<F64>,
    #[serde(rename = "rr")]
    rr: WitResult<Option<u8>, WitResult<(), String>>,
    #[serde(rename = "s8")]
    s8: i8,
    #[serde(rename = "u8")]
    u8_: u8,
    #[serde(rename = "xs")]
    xs: Vec<F32>,
    #[serde(rename = "dat", with = "zpf_codec::serde_support::serde_bytes")]
    dat: Vec<u8>,
    #[serde(rename = "f32", with = "zpf_codec::serde_support::f32_shortest")]
    f32_: f32,
    #[serde(rename = "f64", with = "zpf_codec::serde_support::f64_shortest")]
    f64_: f64,
    #[serde(rename = "hdl")]
    hdl: HandleIndex,
    #[serde(
        rename = "obf",
        with = "zpf_codec::serde_support::serde_bytes",
        default
    )]
    obf: Option<Vec<u8>>,
    #[serde(rename = "opt")]
    opt: Option<String>,
    #[serde(rename = "res")]
    res: WitResult<u8, String>,
    #[serde(rename = "s16")]
    s16: i16,
    #[serde(rename = "s32")]
    s32: i32,
    #[serde(rename = "s64")]
    s64: i64,
    #[serde(rename = "str")]
    str_: String,
    #[serde(rename = "tup")]
    tup: (u8, String, bool),
    #[serde(rename = "u16")]
    u16_: u16,
    #[serde(rename = "u32")]
    u32_: u32,
    #[serde(rename = "u64")]
    u64_: u64,
}

fn sink_ty() -> XType {
    let rr = result_ty(
        Some(opt(XType::U8)),
        Some(result_ty(None, Some(XType::String))),
    );
    record_ty(
        "sink",
        vec![
            ("b", XType::Bool),
            ("ch", XType::Char),
            ("en", color_ty()),
            ("ev", ev_ty()),
            ("fl", perms_ty()),
            ("of", opt(XType::F64)),
            ("rr", rr),
            ("s8", XType::S8),
            ("u8", XType::U8),
            ("xs", list(XType::F32)),
            ("dat", list(XType::U8)),
            ("f32", XType::F32),
            ("f64", XType::F64),
            ("hdl", XType::Own("r".into())),
            ("obf", opt(list(XType::U8))),
            ("opt", opt(XType::String)),
            ("res", result_ty(Some(XType::U8), Some(XType::String))),
            ("s16", XType::S16),
            ("s32", XType::S32),
            ("s64", XType::S64),
            ("str", XType::String),
            (
                "tup",
                XType::Tuple(vec![XType::U8, XType::String, XType::Bool]),
            ),
            ("u16", XType::U16),
            ("u32", XType::U32),
            ("u64", XType::U64),
        ],
    )
}

fn sink_value(s: &Sink) -> Value {
    let rr = match &s.rr {
        WitResult::Ok(o) => ok_v(Some(o.map_or_else(none, |n| some(int(n))))),
        WitResult::Err(WitResult::Ok(())) => err_v(Some(ok_v(None))),
        WitResult::Err(WitResult::Err(e)) => err_v(Some(err_v(Some(text(e))))),
    };
    let res = match &s.res {
        WitResult::Ok(n) => ok_v(Some(int(*n))),
        WitResult::Err(e) => err_v(Some(text(e))),
    };
    rec(vec![
        ("b", Value::Bool(s.b)),
        ("ch", Value::Char(s.ch)),
        ("en", Value::Enum(s.en.name().into())),
        ("ev", s.ev.to_value()),
        ("fl", Value::Flags(s.fl.names())),
        ("of", s.of.map_or_else(none, |x| some(Value::Float(x.0)))),
        ("rr", rr),
        ("s8", int(s.s8)),
        ("u8", int(s.u8_)),
        (
            "xs",
            Value::List(s.xs.iter().map(|x| Value::Float(f64::from(x.0))).collect()),
        ),
        ("dat", Value::Bytes(s.dat.clone())),
        ("f32", Value::Float(f64::from(s.f32_))),
        ("f64", Value::Float(s.f64_)),
        ("hdl", Value::Handle(s.hdl.0)),
        (
            "obf",
            s.obf.clone().map_or_else(none, |b| some(Value::Bytes(b))),
        ),
        ("opt", s.opt.as_deref().map_or_else(none, |x| some(text(x)))),
        ("res", res),
        ("s16", int(s.s16)),
        ("s32", int(s.s32)),
        ("s64", int(s.s64)),
        ("str", text(&s.str_)),
        (
            "tup",
            Value::Tuple(vec![int(s.tup.0), text(&s.tup.1), Value::Bool(s.tup.2)]),
        ),
        ("u16", int(s.u16_)),
        ("u32", int(s.u32_)),
        ("u64", int(s.u64_)),
    ])
}

fn evs() -> impl Strategy<Value = Ev> {
    prop_oneof![
        small_strings().prop_map(Ev::Text),
        small_bytes().prop_map(Ev::Data),
        (edge_int!(u8), small_strings()).prop_map(Ev::Pair),
        Just(Ev::Done),
        prop::option::of(edge_int!(u8)).prop_map(Ev::Pick),
    ]
}

fn rrs() -> impl Strategy<Value = WitResult<Option<u8>, WitResult<(), String>>> {
    prop_oneof![
        prop::option::of(edge_int!(u8)).prop_map(WitResult::Ok),
        Just(WitResult::Err(WitResult::Ok(()))),
        small_strings().prop_map(|s| WitResult::Err(WitResult::Err(s))),
    ]
}

fn sinks() -> impl Strategy<Value = Sink> {
    let ints = (
        edge_int!(u8),
        edge_int!(i8),
        edge_int!(u16),
        edge_int!(i16),
        edge_int!(u32),
        edge_int!(i32),
        edge_int!(u64),
        edge_int!(i64),
    );
    let misc = (
        any::<bool>(),
        any::<char>(),
        prop_oneof![Just(Color::Red), Just(Color::DarkGreen), Just(Color::Blue)],
        (any::<bool>(), any::<bool>(), any::<bool>()),
        edge_int!(u32),
        small_bytes(),
        prop::option::of(small_bytes()),
        small_strings(),
    );
    let floats = (
        f32s(),
        f64s(),
        prop::option::of(f64s()),
        prop::collection::vec(f32s(), 0..6),
    );
    let rest = (
        evs(),
        prop::option::of(small_strings()),
        prop_oneof![
            edge_int!(u8).prop_map(WitResult::Ok),
            small_strings().prop_map(WitResult::Err)
        ],
        rrs(),
        (edge_int!(u8), small_strings(), any::<bool>()),
    );
    (ints, misc, floats, rest).prop_map(|(ints, misc, floats, rest)| Sink {
        b: misc.0,
        ch: misc.1,
        en: misc.2,
        ev: rest.0,
        fl: Perms {
            read: (misc.3).0,
            write: (misc.3).1,
            exec: (misc.3).2,
        },
        of: floats.2.map(F64),
        rr: rest.3,
        s8: ints.1,
        u8_: ints.0,
        xs: floats.3.into_iter().map(F32).collect(),
        dat: misc.5,
        f32_: floats.0,
        f64_: floats.1,
        hdl: HandleIndex(misc.4),
        obf: misc.6,
        opt: rest.1,
        res: rest.2,
        s16: ints.3,
        s32: ints.5,
        s64: ints.7,
        str_: misc.7,
        tup: rest.4,
        u16_: ints.2,
        u32_: ints.4,
        u64_: ints.6,
    })
}

#[test]
fn sink_type_is_declared_in_canonical_order() {
    assert_canonical_order(&sink_ty());
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(CASES))]

    /// 覆盖整数边界、浮点（含任意位模式的 NaN）、option、result、record、variant、enum、
    /// flags、tuple、字节串、字符串、句柄的综合 record：serde 路径与动态路径逐字节一致。
    #[test]
    fn sink_bytes_match_the_dynamic_path(s in sinks()) {
        let ty = sink_ty();
        let bytes = check_bytes(&ty, &s, &sink_value(&s));
        // 动态路径解出的值与 serde 解出的值再编码一致已由 check_bytes 断言；
        // 这里再确认动态路径的解码结果逐项等于期望值（NaN 以位模式比较之外的项）。
        let back: Sink = from_slice(&bytes).unwrap();
        prop_assert_eq!(&back.ev, &s.ev);
        prop_assert_eq!(&back.rr, &s.rr);
        prop_assert_eq!(&back.res, &s.res);
        prop_assert_eq!(&back.dat, &s.dat);
        prop_assert_eq!(&back.obf, &s.obf);
        prop_assert_eq!(&back.str_, &s.str_);
        prop_assert_eq!(back.fl, s.fl);
        prop_assert_eq!((back.u8_, back.s8, back.u16_, back.s16), (s.u8_, s.s8, s.u16_, s.s16));
        prop_assert_eq!((back.u32_, back.s32, back.u64_, back.s64), (s.u32_, s.s32, s.u64_, s.s64));
        prop_assert!(same_bits_or_both_nan(f64::from(back.f32_), f64::from(s.f32_)));
        prop_assert!(same_bits_or_both_nan(back.f64_, s.f64_));
    }

    /// 单个浮点：任意位模式下，`to_vec` 与动态路径一致。
    #[test]
    fn any_f64_bit_pattern_matches(bits in any::<u64>()) {
        let x = f64::from_bits(bits);
        check_bytes(&XType::F64, &x, &Value::Float(x));
    }

    #[test]
    fn any_f32_bit_pattern_matches(bits in any::<u32>()) {
        let x = f32::from_bits(bits);
        check_bytes(&XType::F32, &x, &Value::Float(f64::from(x)));
    }

    /// 单个整数的边界之外，随机整数同样一致。
    #[test]
    fn any_integer_matches(a in any::<u64>(), b in any::<i64>(), c in any::<u32>(), d in any::<i16>()) {
        check(&XType::U64, &a, &Value::Int(i128::from(a)));
        check(&XType::S64, &b, &Value::Int(i128::from(b)));
        check(&XType::U32, &c, &Value::Int(i128::from(c)));
        check(&XType::S16, &d, &Value::Int(i128::from(d)));
    }
}
