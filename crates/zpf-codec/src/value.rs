//! 动态路径使用的值模型。

/// 与具体编码无关的动态值，形状由 [`zpf_contract::XType`] 决定。
#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    /// `bool`
    Bool(bool),
    /// 所有整数类型（`u8`…`u64`、`s8`…`s64`）；取值范围由类型检查。
    Int(i128),
    /// `f32` 与 `f64`
    Float(f64),
    /// `char`
    Char(char),
    /// `string`
    String(String),
    /// `list<u8>`
    Bytes(Vec<u8>),
    /// `list<T>`
    List(Vec<Value>),
    /// `tuple<...>`
    Tuple(Vec<Value>),
    /// `option<T>`
    Option(Option<Box<Value>>),
    /// `record`，字段按类型声明的顺序。
    Record(Vec<(String, Value)>),
    /// `variant`；`payload` 为 `None` 表示该分支没有载荷。
    Variant {
        /// 分支名。
        case: String,
        /// 分支载荷。
        payload: Option<Box<Value>>,
    },
    /// `enum` 的分支名。
    Enum(String),
    /// `flags` 中被置位的名字，按类型声明的顺序。
    Flags(Vec<String>),
    /// `result<T, E>`；载荷为 `None` 表示 `T` 或 `E` 为空。
    Result(std::result::Result<Option<Box<Value>>, Option<Box<Value>>>),
    /// `own<R>` 与 `borrow<R>` 共用：`handles` 列表的下标。
    Handle(u32),
}
