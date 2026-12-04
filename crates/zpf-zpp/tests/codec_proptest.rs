//! ZPP 编解码、二进制 `ZppBytes`、JSON-RPC 2.0 封包校验与 `proptest` 属性测试。

use bytes::Bytes;
use proptest::prelude::*;
use zpf_zpp::messages::{InvokeParams, ZppMeta};
use zpf_zpp::{
    status, Envelope, ProtocolError, RpcError, RpcErrorData, WireValue, ZppBytes, ZppCodec,
};

#[test]
fn zpp_bytes_uses_msgpack_bin_and_json_base64() {
    let raw = ZppBytes::from(&[0x00, 0xff, 0x42][..]);

    // MessagePack 编码首字节必须是原生 bin8 (0xc4)，不能退化成整数数组。
    let mp = rmp_serde::to_vec(&raw).unwrap();
    assert_eq!(mp, vec![0xc4, 0x03, 0x00, 0xff, 0x42]);
    let mp_back: ZppBytes = rmp_serde::from_slice(&mp).unwrap();
    assert_eq!(mp_back, raw);

    // JSON 编码必须是无换行的标准 base64 字符串。
    let js = serde_json::to_string(&raw).unwrap();
    assert_eq!(js, "\"AP9C\"");
    assert!(!js.contains('\n'));
    let js_back: ZppBytes = serde_json::from_str(&js).unwrap();
    assert_eq!(js_back, raw);

    // 经 WireValue 包装的 InvokeParams 在 MessagePack 下也保持原生 bin 标记。
    let params = InvokeParams {
        call_id: 7,
        object_id: 0,
        method: "echo".into(),
        payload: ZppBytes::from(&[0x00, 0xff][..]),
        codec: 0,
        handles: vec![],
        meta: ZppMeta::default(),
    };
    let wire = WireValue::from_typed(&params).unwrap();
    let env = Envelope::Request {
        id: 1,
        method: "plugin/invoke".into(),
        params: wire,
    };
    let encoded_mp = ZppCodec::Msgpack.encode_envelope(&env).unwrap();
    assert!(
        encoded_mp.windows(4).any(|w| w == [0xc4, 0x02, 0x00, 0xff]),
        "MessagePack 载荷应包含原生 bin8 (0xc4 0x02 0x00 0xff)：{encoded_mp:02x?}"
    );
    for codec in [ZppCodec::Msgpack, ZppCodec::Json] {
        let bytes = codec.encode_envelope(&env).unwrap();
        let decoded = codec.decode_envelope(&bytes).unwrap();
        let Envelope::Request {
            id: 1, params: p, ..
        } = decoded
        else {
            panic!("应解出 Request");
        };
        let back: InvokeParams = p.into_typed().unwrap();
        assert_eq!(back, params);
    }
}

#[test]
fn zpp_codec_parse_and_malformed_envelopes() {
    assert_eq!(ZppCodec::parse_str("msgpack").unwrap(), ZppCodec::Msgpack);
    assert_eq!(
        ZppCodec::parse_str("  MSGPACK ").unwrap(),
        ZppCodec::Msgpack
    );
    assert_eq!(ZppCodec::parse_str("Json").unwrap(), ZppCodec::Json);
    assert!(ZppCodec::parse_str("cbor").is_err());

    for bad_json in [
        r#"{"id":1,"method":"x","params":{}}"#,
        r#"{"jsonrpc":"1.0","id":1,"method":"x","params":{}}"#,
        r#"{"jsonrpc":"2.0","id":1,"result":{},"error":{"code":1,"message":"e"}}"#,
        r#"{"jsonrpc":"2.0","id":1}"#,
        r#"{"jsonrpc":"2.0","params":{}}"#,
        r#"{"jsonrpc":"2.0","method":"","params":{}}"#,
        r#"{"jsonrpc":"2.0","id":1,"error":{"code":4,"message":"bad","data":{"retryable":false,"details":"!!!not_base64!!!"}}}"#,
        r#"{"jsonrpc":"2.0","id":1,"method":"x","params":{},"extra":1}"#,
    ] {
        let err = ZppCodec::Json
            .decode_envelope(bad_json.as_bytes())
            .unwrap_err();
        assert!(
            matches!(err, ProtocolError::Decode(_)),
            "畸形输入应返回 Decode 错误：{bad_json} -> {err:?}"
        );
    }

    assert_eq!(status::normalize(999), status::INTERNAL);
    assert_eq!(
        status::normalize(status::PERMISSION_DENIED),
        status::PERMISSION_DENIED
    );
}

fn arb_wire_value(include_bytes: bool, depth: u32) -> BoxedStrategy<WireValue> {
    let mut leaves: Vec<BoxedStrategy<WireValue>> = vec![
        Just(WireValue::Null).boxed(),
        any::<bool>().prop_map(WireValue::Bool).boxed(),
        (-1_000_000i64..-1).prop_map(WireValue::Int).boxed(),
        any::<u32>()
            .prop_map(|n| WireValue::Uint(u64::from(n)))
            .boxed(),
        prop::sample::select(vec![0.5f64, -1.25, 42.125])
            .prop_map(WireValue::Float)
            .boxed(),
        "[a-zA-Z0-9_/-]{0,16}".prop_map(WireValue::Str).boxed(),
    ];
    if include_bytes {
        leaves.push(
            prop::collection::vec(any::<u8>(), 0..32)
                .prop_map(WireValue::Bytes)
                .boxed(),
        );
    }
    let leaf = prop::strategy::Union::new(leaves).boxed();
    if depth == 0 {
        return leaf;
    }
    prop_oneof![
        leaf,
        prop::collection::vec(arb_wire_value(include_bytes, depth - 1), 0..4)
            .prop_map(WireValue::Array),
        prop::collection::vec(
            (
                "[a-z][a-z0-9_]{0,8}",
                arb_wire_value(include_bytes, depth - 1)
            ),
            0..4
        )
        .prop_map(WireValue::Map),
    ]
    .boxed()
}

fn arb_rpc_error() -> impl Strategy<Value = RpcError> {
    (
        1u32..=10,
        ".{0,24}",
        prop::option::of((
            any::<bool>(),
            prop::option::of(
                prop::collection::vec(any::<u8>(), 0..32).prop_map(|v| ZppBytes(Bytes::from(v))),
            ),
            prop::option::of(any::<bool>()),
        )),
    )
        .prop_map(|(code, message, data)| RpcError {
            code,
            message,
            data: data.map(|(retryable, details, fatal)| RpcErrorData {
                retryable,
                details,
                fatal,
            }),
        })
}

fn arb_envelope(include_raw_bytes: bool) -> impl Strategy<Value = Envelope> {
    let map_params = prop::collection::vec(
        ("[a-z][a-z0-9_]{0,8}", arb_wire_value(include_raw_bytes, 2)),
        0..4,
    )
    .prop_map(WireValue::Map);

    prop_oneof![
        (1u64..100_000, "[a-z]+/[a-zA-Z]+", map_params.clone())
            .prop_map(|(id, method, params)| Envelope::Request { id, method, params }),
        (1u64..100_000, arb_wire_value(include_raw_bytes, 2))
            .prop_map(|(id, result)| Envelope::Response { id, result }),
        (1u64..100_000, arb_rpc_error()).prop_map(|(id, error)| Envelope::Error { id, error }),
        ("[a-z]+/[a-zA-Z]+", map_params)
            .prop_map(|(method, params)| Envelope::Notification { method, params }),
    ]
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    #[test]
    fn msgpack_envelope_roundtrip(env in arb_envelope(true)) {
        let bytes = ZppCodec::Msgpack.encode_envelope(&env).unwrap();
        let back = ZppCodec::Msgpack.decode_envelope(&bytes).unwrap();
        prop_assert_eq!(back, env);
    }

    #[test]
    fn json_envelope_roundtrip(env in arb_envelope(false)) {
        let bytes = ZppCodec::Json.encode_envelope(&env).unwrap();
        let back = ZppCodec::Json.decode_envelope(&bytes).unwrap();
        prop_assert_eq!(back, env);
    }
}
