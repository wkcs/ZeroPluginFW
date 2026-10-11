//! 句柄作用域：让句柄出现在载荷的任意嵌套位置。
//!
//! 载荷里的句柄是标签 40101 包裹的下标（[`HandleIndex`]），下标指向随调用或应答传递的
//! `handles` 数组。serde 的 `Serialize` / `Deserialize` 拿不到这个数组，所以编码与解码期间
//! 在线程局部变量里挂一个**作用域**：
//!
//! - [`with_encode`]（收集）：句柄字段序列化时调用 [`push`] 交出一个条目，得到下标并写出
//!   `HandleIndex`；作用域结束后按下标顺序返回全部条目，由调用方（SDK）转换成请求或应答的
//!   `handles` 数组；
//! - [`with_decode`]（还原）：调用方先提供条目（通常是收到的句柄），句柄字段反序列化时读出下标并
//!   [`take`] 对应的条目；每个下标只能取一次；作用域结束后返回没有被取用的条目。
//!
//! 条目是类型擦除的（[`Entry`]），本模块不关心它是什么：具体类型由使用者（`zpf_sdk::contract`）
//! 定义。线上形式与 [`HandleIndex`] 完全相同，所以与动态路径逐字节一致。
//!
//! # 规则
//!
//! - 作用域必须在**同步**的编码/解码代码里创建与销毁（闭包形式的 API 保证了这一点），不能跨
//!   `.await`；`to_vec` / `from_slice` 本身是同步的；
//! - **不允许嵌套**：已经有作用域时再调用 [`with_encode`] / [`with_decode`] 返回错误，外层作用域
//!   不受影响；
//! - 没有作用域时，句柄字段的序列化与反序列化返回错误“句柄只能在调用的编码/解码过程中使用”；
//!   编码作用域里不能 [`take`]、解码作用域里不能 [`push`]；
//! - 作用域由 RAII 守卫管理：闭包 panic 时作用域照样被拆除，其中的条目被丢弃，线程局部状态
//!   恢复为空；
//! - 作用域是线程局部的，不同线程互不影响。
//!
//! 本模块只依赖 serde 与标准库，关闭默认特性时同样可用。

use std::any::Any;
use std::cell::RefCell;

use serde::{de, ser, Deserialize, Deserializer, Serialize, Serializer};

use crate::error::{CodecError, Result};
use crate::serde_support::HandleIndex;

/// 作用域里的一个条目（类型擦除）。
pub type Entry = Box<dyn Any + Send>;

/// 当前线程上作用域的种类。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// 编码（收集）
    Encode,
    /// 解码（还原）
    Decode,
}

enum State {
    Encode(Vec<Entry>),
    Decode(Vec<Option<Entry>>),
}

thread_local! {
    static SCOPE: RefCell<Option<State>> = const { RefCell::new(None) };
}

fn no_scope() -> CodecError {
    CodecError::new("", "句柄只能在调用的编码/解码过程中使用")
}

/// 拆除作用域的守卫：正常结束与 panic 展开都经过它，保证线程局部状态被清空。
struct Guard;

impl Drop for Guard {
    fn drop(&mut self) {
        // 先摘下来、再在借用之外丢弃：条目的 `Drop` 可能做任何事
        let state = SCOPE.try_with(|s| s.borrow_mut().take()).ok().flatten();
        drop(state);
    }
}

impl Guard {
    fn enter(state: State) -> Result<Guard> {
        SCOPE.with(|s| {
            let mut s = s.borrow_mut();
            if s.is_some() {
                return Err(CodecError::new("", "句柄作用域不能嵌套"));
            }
            *s = Some(state);
            Ok(Guard)
        })
    }

    fn leave(self) -> Option<State> {
        SCOPE.with(|s| s.borrow_mut().take())
    }
}

/// 在编码作用域里运行 `f`，返回 `f` 的结果与按下标顺序收集到的条目。
///
/// 已经有作用域时返回错误，`f` 不会被调用。
pub fn with_encode<R>(f: impl FnOnce() -> R) -> Result<(R, Vec<Entry>)> {
    let guard = Guard::enter(State::Encode(Vec::new()))?;
    let out = f();
    match guard.leave() {
        Some(State::Encode(entries)) => Ok((out, entries)),
        _ => unreachable!("作用域只能由守卫拆除，`push`/`take` 不改变作用域的种类"),
    }
}

/// 在解码作用域里运行 `f`：`entries[i]` 对应载荷里的下标 `i`。返回 `f` 的结果与没有被取用的条目
/// （按下标顺序）。
///
/// 已经有作用域时返回错误，`f` 不会被调用，`entries` 被丢弃。
pub fn with_decode<R>(entries: Vec<Entry>, f: impl FnOnce() -> R) -> Result<(R, Vec<Entry>)> {
    let guard = Guard::enter(State::Decode(entries.into_iter().map(Some).collect()))?;
    let out = f();
    match guard.leave() {
        Some(State::Decode(rest)) => Ok((out, rest.into_iter().flatten().collect())),
        _ => unreachable!("作用域只能由守卫拆除，`push`/`take` 不改变作用域的种类"),
    }
}

/// 当前线程上的作用域种类；没有作用域时为 `None`。
pub fn current() -> Option<Mode> {
    SCOPE.with(|s| match &*s.borrow() {
        Some(State::Encode(_)) => Some(Mode::Encode),
        Some(State::Decode(_)) => Some(Mode::Decode),
        None => None,
    })
}

/// 在编码作用域里交出一个条目，返回它的下标（从 0 开始，按调用顺序递增）。
pub fn push(entry: Entry) -> Result<u32> {
    let mut entry = Some(entry);
    let out = SCOPE.with(|s| match s.borrow_mut().as_mut() {
        Some(State::Encode(entries)) => {
            let index = u32::try_from(entries.len())
                .map_err(|_| CodecError::new("", "一次调用里的句柄超过 u32 能表示的个数"))?;
            entries.extend(entry.take());
            Ok(index)
        }
        Some(State::Decode(_)) => Err(CodecError::new("", "解码过程中不能写出句柄")),
        None => Err(no_scope()),
    });
    // 失败时没有交出的条目在借用之外丢弃
    drop(entry);
    out
}

/// 在解码作用域里取出下标 `index` 的条目。越界、已经被取用都返回错误。
pub fn take(index: u32) -> Result<Entry> {
    take_if(index, |_| true)
}

/// 取出下标 `index` 的条目并还原为 `T`。条目类型不是 `T` 时返回错误，条目留在原位。
pub fn take_as<T: Any + Send>(index: u32) -> Result<T> {
    let entry = take_if(index, |e| e.is::<T>())?;
    match entry.downcast::<T>() {
        Ok(v) => Ok(*v),
        Err(_) => unreachable!("取出之前已经检查过条目的类型"),
    }
}

fn take_if(index: u32, accept: impl FnOnce(&(dyn Any + Send)) -> bool) -> Result<Entry> {
    SCOPE.with(|s| match s.borrow_mut().as_mut() {
        Some(State::Decode(entries)) => {
            let total = entries.len();
            let slot = usize::try_from(index)
                .ok()
                .and_then(|i| entries.get_mut(i))
                .ok_or_else(|| {
                    CodecError::new("", format!("句柄下标 {index} 越界（共 {total} 个句柄）"))
                })?;
            match slot {
                None => Err(CodecError::new("", format!("句柄下标 {index} 已经被取用"))),
                Some(e) if !accept(&**e) => Err(CodecError::new(
                    "",
                    format!("句柄下标 {index} 的条目类型不符"),
                )),
                Some(_) => Ok(slot.take().expect("上一个分支已经确认非空")),
            }
        }
        Some(State::Encode(_)) => Err(CodecError::new("", "编码过程中不能读取句柄")),
        None => Err(no_scope()),
    })
}

/// 句柄字段的序列化：把 `entry` 交给编码作用域，写出 `HandleIndex`（标签 40101 + 下标）。
pub fn serialize<S: Serializer, T: Any + Send>(
    entry: T,
    s: S,
) -> std::result::Result<S::Ok, S::Error> {
    let index = push(Box::new(entry)).map_err(|e| ser::Error::custom(e.message))?;
    HandleIndex(index).serialize(s)
}

/// 句柄字段的反序列化：读出 `HandleIndex`，从解码作用域取出对应的条目并还原为 `T`。
pub fn deserialize<'de, D: Deserializer<'de>, T: Any + Send>(
    d: D,
) -> std::result::Result<T, D::Error> {
    let HandleIndex(index) = HandleIndex::deserialize(d)?;
    take_as::<T>(index).map_err(|e| de::Error::custom(e.message))
}

/// 经由作用域编解码的句柄字段：序列化时交出 `T` 的一份克隆，反序列化时取回一个 `T`。
///
/// 线上形式与 [`HandleIndex`] 相同。SDK 的句柄类型直接调用 [`serialize`] / [`deserialize`]，
/// 这个包装主要用于测试与不需要额外逻辑的场合。
#[derive(Debug, Clone, PartialEq, Eq, Hash, Default)]
pub struct Scoped<T>(pub T);

impl<T: Clone + Any + Send> Serialize for Scoped<T> {
    fn serialize<S: Serializer>(&self, s: S) -> std::result::Result<S::Ok, S::Error> {
        serialize(self.0.clone(), s)
    }
}

impl<'de, T: Any + Send> Deserialize<'de> for Scoped<T> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        deserialize(d).map(Scoped)
    }
}
