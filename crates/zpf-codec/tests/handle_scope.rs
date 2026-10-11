//! 句柄作用域（`zpf_codec::handle_scope`）的行为测试。
//!
//! 只用 serde 路径的部分在关闭默认特性时同样运行；与动态路径的字节对比需要 `dynamic` 特性。

use std::any::Any;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Barrier};

use serde::{Deserialize, Serialize};
use zpf_codec::handle_scope::{self, Mode, Scoped};
use zpf_codec::serde_support::{from_slice, to_vec, HandleIndex};
use zpf_codec::WitResult;

fn hex(b: &[u8]) -> String {
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn entry<T: Any + Send>(v: T) -> handle_scope::Entry {
    Box::new(v)
}

/// 被丢弃时计数的条目，用来确认作用域结束（含 panic）时条目确实被清理。
struct Counted(Arc<AtomicUsize>);

impl Drop for Counted {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

// ---------------------------------------------------------------------------
// 生成代码形状的类型：句柄字段用 `Scoped<T>`，对照组用 `HandleIndex`
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct Holder {
    #[serde(rename = "a")]
    a: Scoped<String>,
    #[serde(rename = "list")]
    list: Vec<Scoped<String>>,
    #[serde(rename = "maybe")]
    maybe: Option<Scoped<String>>,
    #[serde(rename = "result")]
    result: WitResult<Scoped<String>, u8>,
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
struct HolderIdx {
    #[serde(rename = "a")]
    a: HandleIndex,
    #[serde(rename = "list")]
    list: Vec<HandleIndex>,
    #[serde(rename = "maybe")]
    maybe: Option<HandleIndex>,
    #[serde(rename = "result")]
    result: WitResult<HandleIndex, u8>,
}

fn holder() -> Holder {
    Holder {
        a: Scoped("a".into()),
        list: vec![Scoped("l0".into()), Scoped("l1".into())],
        maybe: Some(Scoped("m".into())),
        result: WitResult::Ok(Scoped("r".into())),
    }
}

// ---------------------------------------------------------------------------
// 编码
// ---------------------------------------------------------------------------

#[test]
fn 编码作用域按写出顺序分配下标且字节与_handle_index_相同() {
    let (bytes, entries) = handle_scope::with_encode(|| to_vec(&holder())).unwrap();
    let bytes = bytes.unwrap();
    let names: Vec<String> = entries
        .into_iter()
        .map(|e| *e.downcast::<String>().unwrap())
        .collect();
    assert_eq!(names, ["a", "l0", "l1", "m", "r"]);

    let want = to_vec(&HolderIdx {
        a: HandleIndex(0),
        list: vec![HandleIndex(1), HandleIndex(2)],
        maybe: Some(HandleIndex(3)),
        result: WitResult::Ok(HandleIndex(4)),
    })
    .unwrap();
    assert_eq!(hex(&bytes), hex(&want));
    // 标签 40101 = 0x9ca5
    assert!(hex(&bytes).contains("d99ca500"), "{}", hex(&bytes));
}

#[test]
fn push_返回递增的下标() {
    let ((), entries) = handle_scope::with_encode(|| {
        assert_eq!(handle_scope::push(entry(1u8)).unwrap(), 0);
        assert_eq!(handle_scope::push(entry(2u8)).unwrap(), 1);
        assert_eq!(handle_scope::push(entry(3u8)).unwrap(), 2);
    })
    .unwrap();
    assert_eq!(entries.len(), 3);
}

#[test]
fn 没有作用域时句柄字段的编解码报错() {
    let err = to_vec(&holder()).unwrap_err();
    assert!(
        err.message.contains("句柄只能在调用的编码/解码过程中使用"),
        "{err}"
    );
    let bytes = to_vec(&HandleIndex(0)).unwrap();
    let err = from_slice::<Scoped<String>>(&bytes).unwrap_err();
    assert!(
        err.message.contains("句柄只能在调用的编码/解码过程中使用"),
        "{err}"
    );
    assert!(handle_scope::push(entry(1u8)).is_err());
    assert!(handle_scope::take(0).is_err());
    assert_eq!(handle_scope::current(), None);
}

// ---------------------------------------------------------------------------
// 解码
// ---------------------------------------------------------------------------

#[test]
fn 解码作用域按下标取出条目并交回未取用的条目() {
    let bytes = to_vec(&HolderIdx {
        a: HandleIndex(4),
        list: vec![HandleIndex(0), HandleIndex(2)],
        maybe: None,
        result: WitResult::Ok(HandleIndex(1)),
    })
    .unwrap();
    let entries = ["e0", "e1", "e2", "e3", "e4"]
        .into_iter()
        .map(|s| entry(s.to_string()))
        .collect();
    let (got, rest) = handle_scope::with_decode(entries, || from_slice::<Holder>(&bytes)).unwrap();
    let got = got.unwrap();
    assert_eq!(
        got,
        Holder {
            a: Scoped("e4".into()),
            list: vec![Scoped("e0".into()), Scoped("e2".into())],
            maybe: None,
            result: WitResult::Ok(Scoped("e1".into())),
        }
    );
    let rest: Vec<String> = rest
        .into_iter()
        .map(|e| *e.downcast::<String>().unwrap())
        .collect();
    assert_eq!(rest, ["e3"], "未取用的条目按下标顺序交回");
}

#[test]
fn 解码时下标越界_重复取用_类型不符都报错且带路径() {
    #[derive(Debug, Deserialize)]
    struct Two {
        #[serde(rename = "x")]
        _x: Scoped<String>,
        #[serde(rename = "y")]
        _y: Scoped<String>,
    }
    #[derive(Serialize)]
    struct TwoIdx {
        x: HandleIndex,
        y: HandleIndex,
    }
    let one = || vec![entry("only".to_string())];

    let bytes = to_vec(&TwoIdx {
        x: HandleIndex(0),
        y: HandleIndex(5),
    })
    .unwrap();
    let (r, _) = handle_scope::with_decode(one(), || from_slice::<Two>(&bytes)).unwrap();
    let err = r.unwrap_err();
    assert_eq!(err.path, ".y", "{err}");
    assert!(err.message.contains("越界"), "{err}");

    let bytes = to_vec(&TwoIdx {
        x: HandleIndex(0),
        y: HandleIndex(0),
    })
    .unwrap();
    let (r, _) = handle_scope::with_decode(one(), || from_slice::<Two>(&bytes)).unwrap();
    let err = r.unwrap_err();
    assert_eq!(err.path, ".y", "{err}");
    assert!(err.message.contains("已经被取用"), "{err}");

    // 条目类型不符时条目留在原位，仍可被正确的类型取走
    let bytes = to_vec(&HandleIndex(0)).unwrap();
    let ((), rest) = handle_scope::with_decode(one(), || {
        let err = from_slice::<Scoped<u64>>(&bytes).unwrap_err();
        assert!(err.message.contains("类型不符"), "{err}");
        let ok = from_slice::<Scoped<String>>(&bytes).unwrap();
        assert_eq!(ok.0, "only");
    })
    .unwrap();
    assert!(rest.is_empty());
}

#[test]
fn 解码作用域里不能写出句柄_编码作用域里不能取出句柄() {
    let ((), _) = handle_scope::with_decode(Vec::new(), || {
        assert_eq!(handle_scope::current(), Some(Mode::Decode));
        let err = handle_scope::push(entry(1u8)).unwrap_err();
        assert!(err.message.contains("解码"), "{err}");
    })
    .unwrap();
    let ((), _) = handle_scope::with_encode(|| {
        assert_eq!(handle_scope::current(), Some(Mode::Encode));
        let err = handle_scope::take(0).unwrap_err();
        assert!(err.message.contains("编码"), "{err}");
    })
    .unwrap();
}

// ---------------------------------------------------------------------------
// 嵌套、panic、多线程
// ---------------------------------------------------------------------------

#[test]
fn 嵌套作用域被拒绝且外层不受影响() {
    let (inner, entries) = handle_scope::with_encode(|| {
        handle_scope::push(entry("outer".to_string())).unwrap();
        let nested_encode = handle_scope::with_encode(|| ()).map(|_| ());
        let nested_decode = handle_scope::with_decode(Vec::new(), || ()).map(|_| ());
        handle_scope::push(entry("outer2".to_string())).unwrap();
        (nested_encode, nested_decode)
    })
    .unwrap();
    let (e, d) = inner;
    assert!(e.unwrap_err().message.contains("不能嵌套"));
    assert!(d.unwrap_err().message.contains("不能嵌套"));
    assert_eq!(entries.len(), 2, "外层作用域的条目完整");
    assert_eq!(handle_scope::current(), None);
}

#[test]
fn 作用域内_panic_后线程局部状态被清理且条目被丢弃() {
    let drops = Arc::new(AtomicUsize::new(0));
    let d = drops.clone();
    let r = catch_unwind(AssertUnwindSafe(|| {
        handle_scope::with_encode(|| {
            handle_scope::push(entry(Counted(d.clone()))).unwrap();
            handle_scope::push(entry(Counted(d.clone()))).unwrap();
            panic!("编码过程中 panic");
        })
    }));
    assert!(r.is_err());
    assert_eq!(handle_scope::current(), None);
    assert_eq!(drops.load(Ordering::SeqCst), 2);

    let d = drops.clone();
    let r = catch_unwind(AssertUnwindSafe(|| {
        handle_scope::with_decode(vec![entry(Counted(d))], || panic!("解码过程中 panic"))
    }));
    assert!(r.is_err());
    assert_eq!(handle_scope::current(), None);
    assert_eq!(drops.load(Ordering::SeqCst), 3);

    // 之后照常可用
    let ((), entries) = handle_scope::with_encode(|| {
        handle_scope::push(entry(1u8)).unwrap();
    })
    .unwrap();
    assert_eq!(entries.len(), 1);
}

#[test]
fn 多线程并行使用互不影响() {
    const THREADS: usize = 8;
    let barrier = Arc::new(Barrier::new(THREADS));
    let handles: Vec<_> = (0..THREADS)
        .map(|t| {
            let barrier = barrier.clone();
            std::thread::spawn(move || {
                let ((), entries) = handle_scope::with_encode(|| {
                    barrier.wait();
                    for i in 0..100usize {
                        assert_eq!(handle_scope::push(entry((t, i))).unwrap(), i as u32);
                    }
                    barrier.wait();
                })
                .unwrap();
                let got: Vec<(usize, usize)> = entries
                    .into_iter()
                    .map(|e| *e.downcast::<(usize, usize)>().unwrap())
                    .collect();
                let want: Vec<(usize, usize)> = (0..100).map(|i| (t, i)).collect();
                assert_eq!(got, want);
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
}

// ---------------------------------------------------------------------------
// 与动态路径的字节一致
// ---------------------------------------------------------------------------

#[cfg(feature = "dynamic")]
#[test]
fn 作用域写出的句柄与动态路径的字节一致() {
    use zpf_codec::{cbor, Value};
    use zpf_contract::{XDef, XType};

    let ty = XType::Named {
        name: "holder".into(),
        def: Box::new(XDef::Record(vec![
            ("a".into(), XType::Own("r".into())),
            ("list".into(), XType::List(Box::new(XType::Own("r".into())))),
            (
                "maybe".into(),
                XType::Option(Box::new(XType::Borrow("r".into()))),
            ),
            (
                "result".into(),
                XType::Result {
                    ok: Some(Box::new(XType::Own("r".into()))),
                    err: Some(Box::new(XType::U8)),
                },
            ),
        ])),
    };
    let value = Value::Record(vec![
        ("a".into(), Value::Handle(0)),
        (
            "list".into(),
            Value::List(vec![Value::Handle(1), Value::Handle(2)]),
        ),
        (
            "maybe".into(),
            Value::Option(Some(Box::new(Value::Handle(3)))),
        ),
        (
            "result".into(),
            Value::Result(Ok(Some(Box::new(Value::Handle(4))))),
        ),
    ]);
    let want = cbor::encode(&ty, &value).unwrap();
    let (got, _) = handle_scope::with_encode(|| to_vec(&holder())).unwrap();
    assert_eq!(hex(&got.unwrap()), hex(&want));

    // 动态路径的字节在解码作用域里解回同一组条目
    let entries = (0..5).map(|i| entry(format!("h{i}"))).collect();
    let (back, rest) = handle_scope::with_decode(entries, || from_slice::<Holder>(&want)).unwrap();
    let back = back.unwrap();
    assert_eq!(back.a.0, "h0");
    assert_eq!(back.list[1].0, "h2");
    assert!(rest.is_empty());
}
