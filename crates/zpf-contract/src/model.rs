//! 与解析器内部 id 无关的契约类型树。

/// 一次解析得到的全部契约包（依赖包在前，主包在后）。
#[derive(Debug, Clone, PartialEq)]
pub struct Contract {
    /// 全部包。
    pub packages: Vec<Package>,
}

/// 一个 WIT 包。
#[derive(Debug, Clone, PartialEq)]
pub struct Package {
    /// 形如 `ns:name`，不含版本。
    pub name: String,
    /// 包版本，即契约版本。
    pub version: semver::Version,
    /// 按声明顺序排列的接口。
    pub interfaces: Vec<Interface>,
}

/// 一个 WIT 接口。
#[derive(Debug, Clone, PartialEq)]
pub struct Interface {
    /// 接口名。
    pub name: String,
    /// 文档注释。
    pub docs: String,
    /// 本接口自己声明的类型，按声明顺序；`use` 进来的类型不在其中。
    pub types: Vec<TypeDef>,
    /// 本接口声明的 resource 名，按声明顺序。
    pub resources: Vec<String>,
    /// 函数（含 resource 的构造函数、方法与静态函数）。
    pub functions: Vec<Function>,
}

/// 接口里声明的一个命名类型。
#[derive(Debug, Clone, PartialEq)]
pub struct TypeDef {
    /// 类型名。
    pub name: String,
    /// 文档注释。
    pub docs: String,
    /// 类型定义。
    pub kind: TypeDefKind,
    /// 文档里是否标注了 `@open`（开放变体，见 ADR-015）。只可能出现在 variant、enum、flags 上。
    pub open: bool,
}

/// 命名类型的定义。
#[derive(Debug, Clone, PartialEq)]
pub enum TypeDefKind {
    /// 记录。
    Record(Vec<Field>),
    /// 变体。
    Variant(Vec<Case>),
    /// 枚举。
    Enum(Vec<String>),
    /// 标志集合。
    Flags(Vec<String>),
    /// 类型别名。
    Alias(Type),
}

/// 记录的字段。
#[derive(Debug, Clone, PartialEq)]
pub struct Field {
    /// 字段名。
    pub name: String,
    /// 字段类型。
    pub ty: Type,
}

/// 变体的分支。
#[derive(Debug, Clone, PartialEq)]
pub struct Case {
    /// 分支名。
    pub name: String,
    /// 分支载荷类型。
    pub ty: Option<Type>,
}

/// 类型表达式。
#[derive(Debug, Clone, PartialEq)]
pub enum Type {
    /// `bool`
    Bool,
    /// `u8`
    U8,
    /// `u16`
    U16,
    /// `u32`
    U32,
    /// `u64`
    U64,
    /// `s8`
    S8,
    /// `s16`
    S16,
    /// `s32`
    S32,
    /// `s64`
    S64,
    /// `f32`
    F32,
    /// `f64`
    F64,
    /// `char`
    Char,
    /// `string`
    String,
    /// `list<T>`
    List(Box<Type>),
    /// `tuple<...>`
    Tuple(Vec<Type>),
    /// `option<T>`
    Option(Box<Type>),
    /// `result<T, E>`，`ok`、`err` 为 `None` 表示 `_` 或省略。
    Result {
        /// 成功类型。
        ok: Option<Box<Type>>,
        /// 失败类型。
        err: Option<Box<Type>>,
    },
    /// 对某个接口里声明的命名类型的引用。
    Named(TypeRef),
    /// `own<R>`，保存 resource 名。
    Own(String),
    /// `borrow<R>`，保存 resource 名。
    Borrow(String),
    /// `stream<T>`
    Stream(Box<Type>),
}

/// 指向某个接口里声明的类型。`package` 形如 `ns:name@1.2.0`（带版本）。
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct TypeRef {
    /// 带版本的包名。
    pub package: String,
    /// 接口名。
    pub interface: String,
    /// 类型名。
    pub name: String,
}

/// 函数的种类。
#[derive(Debug, Clone, PartialEq)]
pub enum FuncKind {
    /// 接口级的自由函数。
    Free,
    /// resource 的构造函数，保存 resource 名。
    Constructor(String),
    /// resource 的方法，保存 resource 名。
    Method(String),
    /// resource 的静态函数，保存 resource 名。
    Static(String),
}

/// 函数参数。
#[derive(Debug, Clone, PartialEq)]
pub struct Param {
    /// 参数名。
    pub name: String,
    /// 参数类型。
    pub ty: Type,
}

/// 接口里的函数。resource 的方法在 `name` 里只保留方法名（如 `add`），资源名放在 `kind` 里。
#[derive(Debug, Clone, PartialEq)]
pub struct Function {
    /// 函数名。
    pub name: String,
    /// 文档注释。
    pub docs: String,
    /// 函数种类。
    pub kind: FuncKind,
    /// 参数（method 的 `self` 已去掉）。
    pub params: Vec<Param>,
    /// 返回类型；构造函数的返回值由 `kind` 表达，这里为 `None`。
    pub result: Option<Type>,
    /// 文档里是否标注了 `@idempotent`。
    pub idempotent: bool,
    /// 文档里可选标注的方法级 `@timeout(...)`。
    pub timeout: Option<MethodTimeout>,
}

/// 方法级超时注解取值。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MethodTimeout {
    /// `@timeout(none)`：显式豁免内核默认 deadline。
    None,
    /// `@timeout(<duration>)`：方法默认超时毫秒数（`> 0`）。
    DurationMs(u64),
}

impl Contract {
    /// 按 `ns:name`（不含版本）查找包；有多个版本时返回先出现的那个。
    pub fn package(&self, name: &str) -> Option<&Package> {
        self.packages.iter().find(|p| p.name == name)
    }

    /// 按 `package`（带版本）、`interface`、`name` 查找被引用的类型定义。
    pub fn resolve_ref(&self, r: &TypeRef) -> Option<&TypeDef> {
        let pkg = self
            .packages
            .iter()
            .find(|p| format!("{}@{}", p.name, p.version) == r.package)?;
        pkg.interface(&r.interface)?
            .types
            .iter()
            .find(|t| t.name == r.name)
    }
}

impl Package {
    /// 按名字查找接口。
    pub fn interface(&self, name: &str) -> Option<&Interface> {
        self.interfaces.iter().find(|i| i.name == name)
    }
}
