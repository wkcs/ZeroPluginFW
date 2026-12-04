// ZPP 双编码器：MessagePack（原生 bin + 64 位无符号/有符号 BigInt 无损保留）与 JSON（base64 + 大整数保护）。

import { base64Decode, base64Encode, ZpfError } from "./errors.mjs";

const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder("utf-8", { fatal: true });
const MAX_SAFE = BigInt(Number.MAX_SAFE_INTEGER);
const MIN_SAFE = BigInt(Number.MIN_SAFE_INTEGER);
const U64_MAX = 0xffffffffffffffffn;
const I64_MIN = -0x8000000000000000n;

class ByteWriter {
  constructor(initial = 256) {
    this.buf = new Uint8Array(initial);
    this.view = new DataView(this.buf.buffer);
    this.pos = 0;
  }

  ensure(extra) {
    if (this.pos + extra <= this.buf.length) return;
    let next = this.buf.length * 2;
    while (next < this.pos + extra) next *= 2;
    const nb = new Uint8Array(next);
    nb.set(this.buf.subarray(0, this.pos));
    this.buf = nb;
    this.view = new DataView(this.buf.buffer);
  }

  u8(v) {
    this.ensure(1);
    this.buf[this.pos++] = v & 0xff;
  }

  u16(v) {
    this.ensure(2);
    this.view.setUint16(this.pos, v, false);
    this.pos += 2;
  }

  u32(v) {
    this.ensure(4);
    this.view.setUint32(this.pos, v >>> 0, false);
    this.pos += 4;
  }

  u64(b) {
    this.ensure(8);
    this.view.setBigUint64(this.pos, b, false);
    this.pos += 8;
  }

  i8(v) {
    this.ensure(1);
    this.view.setInt8(this.pos, v);
    this.pos += 1;
  }

  i16(v) {
    this.ensure(2);
    this.view.setInt16(this.pos, v, false);
    this.pos += 2;
  }

  i32(v) {
    this.ensure(4);
    this.view.setInt32(this.pos, v, false);
    this.pos += 4;
  }

  i64(b) {
    this.ensure(8);
    this.view.setBigInt64(this.pos, b, false);
    this.pos += 8;
  }

  f64(v) {
    this.ensure(8);
    this.view.setFloat64(this.pos, v, false);
    this.pos += 8;
  }

  bytes(arr) {
    this.ensure(arr.length);
    this.buf.set(arr, this.pos);
    this.pos += arr.length;
  }

  finish() {
    return this.buf.subarray(0, this.pos);
  }
}

function writeInt(w, b) {
  if (b >= 0n) {
    if (b > U64_MAX) {
      throw ZpfError.invalidArgument(`MessagePack 整数超出 u64 上限: ${b}`);
    }
    if (b <= 0x7fn) {
      w.u8(Number(b));
    } else if (b <= 0xffn) {
      w.u8(0xcc);
      w.u8(Number(b));
    } else if (b <= 0xffffn) {
      w.u8(0xcd);
      w.u16(Number(b));
    } else if (b <= 0xffffffffn) {
      w.u8(0xce);
      w.u32(Number(b));
    } else {
      w.u8(0xcf);
      w.u64(b);
    }
  } else {
    if (b < I64_MIN) {
      throw ZpfError.invalidArgument(`MessagePack 负整数超出 i64 下限: ${b}`);
    }
    if (b >= -32n) {
      w.u8(Number(b) & 0xff);
    } else if (b >= -128n) {
      w.u8(0xd0);
      w.i8(Number(b));
    } else if (b >= -32768n) {
      w.u8(0xd1);
      w.i16(Number(b));
    } else if (b >= -2147483648n) {
      w.u8(0xd2);
      w.i32(Number(b));
    } else {
      w.u8(0xd3);
      w.i64(b);
    }
  }
}

function encodeMpValue(w, val) {
  if (val === null || val === undefined) {
    w.u8(0xc0);
    return;
  }
  if (typeof val === "boolean") {
    w.u8(val ? 0xc3 : 0xc2);
    return;
  }
  if (typeof val === "bigint") {
    writeInt(w, val);
    return;
  }
  if (typeof val === "number") {
    if (Number.isInteger(val) && !Object.is(val, -0) && Number.isSafeInteger(val)) {
      writeInt(w, BigInt(val));
    } else {
      w.u8(0xcb);
      w.f64(val);
    }
    return;
  }
  if (typeof val === "string") {
    const utf8 = TEXT_ENCODER.encode(val);
    const len = utf8.length;
    if (len <= 31) {
      w.u8(0xa0 | len);
    } else if (len <= 0xff) {
      w.u8(0xd9);
      w.u8(len);
    } else if (len <= 0xffff) {
      w.u8(0xda);
      w.u16(len);
    } else {
      w.u8(0xdb);
      w.u32(len);
    }
    w.bytes(utf8);
    return;
  }
  if (val instanceof Uint8Array) {
    const len = val.length;
    if (len <= 0xff) {
      w.u8(0xc4);
      w.u8(len);
    } else if (len <= 0xffff) {
      w.u8(0xc5);
      w.u16(len);
    } else {
      w.u8(0xc6);
      w.u32(len);
    }
    w.bytes(val);
    return;
  }
  if (Array.isArray(val)) {
    const len = val.length;
    if (len <= 15) {
      w.u8(0x90 | len);
    } else if (len <= 0xffff) {
      w.u8(0xdc);
      w.u16(len);
    } else {
      w.u8(0xdd);
      w.u32(len);
    }
    for (let i = 0; i < len; i++) {
      encodeMpValue(w, val[i]);
    }
    return;
  }
  if (typeof val === "object") {
    const entries = Object.entries(val).filter(([, v]) => v !== undefined);
    const len = entries.length;
    if (len <= 15) {
      w.u8(0x80 | len);
    } else if (len <= 0xffff) {
      w.u8(0xde);
      w.u16(len);
    } else {
      w.u8(0xdf);
      w.u32(len);
    }
    for (const [k, v] of entries) {
      encodeMpValue(w, k);
      encodeMpValue(w, v);
    }
    return;
  }
  throw ZpfError.invalidArgument(`不支持的 MessagePack 值类型: ${typeof val}`);
}

export function msgpackEncode(val) {
  const w = new ByteWriter();
  encodeMpValue(w, val);
  return w.finish();
}

class MpReader {
  constructor(bytes) {
    this.bytes = bytes;
    this.view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    this.pos = 0;
  }

  need(n) {
    if (this.pos + n > this.bytes.length) {
      throw ZpfError.invalidArgument("MessagePack 帧意外截断");
    }
  }

  u8() {
    this.need(1);
    return this.bytes[this.pos++];
  }

  u16() {
    this.need(2);
    const v = this.view.getUint16(this.pos, false);
    this.pos += 2;
    return v;
  }

  u32() {
    this.need(4);
    const v = this.view.getUint32(this.pos, false);
    this.pos += 4;
    return v;
  }

  u64() {
    this.need(8);
    const b = this.view.getBigUint64(this.pos, false);
    this.pos += 8;
    return b <= MAX_SAFE ? Number(b) : b;
  }

  i8() {
    this.need(1);
    const v = this.view.getInt8(this.pos);
    this.pos += 1;
    return v;
  }

  i16() {
    this.need(2);
    const v = this.view.getInt16(this.pos, false);
    this.pos += 2;
    return v;
  }

  i32() {
    this.need(4);
    const v = this.view.getInt32(this.pos, false);
    this.pos += 4;
    return v;
  }

  i64() {
    this.need(8);
    const b = this.view.getBigInt64(this.pos, false);
    this.pos += 8;
    return b >= MIN_SAFE && b <= MAX_SAFE ? Number(b) : b;
  }

  f32() {
    this.need(4);
    const v = this.view.getFloat32(this.pos, false);
    this.pos += 4;
    return v;
  }

  f64() {
    this.need(8);
    const v = this.view.getFloat64(this.pos, false);
    this.pos += 8;
    return v;
  }

  slice(len) {
    this.need(len);
    const sub = this.bytes.slice(this.pos, this.pos + len);
    this.pos += len;
    return sub;
  }

  str(len) {
    this.need(len);
    const sub = this.bytes.subarray(this.pos, this.pos + len);
    this.pos += len;
    return TEXT_DECODER.decode(sub);
  }

  readValue() {
    const b = this.u8();
    if (b <= 0x7f) return b;
    if (b >= 0xe0) return b - 256;
    if ((b & 0xe0) === 0xa0) return this.str(b & 0x1f);
    if ((b & 0xf0) === 0x90) return this.readArray(b & 0x0f);
    if ((b & 0xf0) === 0x80) return this.readMap(b & 0x0f);

    switch (b) {
      case 0xc0:
        return null;
      case 0xc2:
        return false;
      case 0xc3:
        return true;
      case 0xc4:
        return this.slice(this.u8());
      case 0xc5:
        return this.slice(this.u16());
      case 0xc6:
        return this.slice(this.u32());
      case 0xca:
        return this.f32();
      case 0xcb:
        return this.f64();
      case 0xcc:
        return this.u8();
      case 0xcd:
        return this.u16();
      case 0xce:
        return this.u32();
      case 0xcf:
        return this.u64();
      case 0xd0:
        return this.i8();
      case 0xd1:
        return this.i16();
      case 0xd2:
        return this.i32();
      case 0xd3:
        return this.i64();
      case 0xd9:
        return this.str(this.u8());
      case 0xda:
        return this.str(this.u16());
      case 0xdb:
        return this.str(this.u32());
      case 0xdc:
        return this.readArray(this.u16());
      case 0xdd:
        return this.readArray(this.u32());
      case 0xde:
        return this.readMap(this.u16());
      case 0xdf:
        return this.readMap(this.u32());
      default:
        throw ZpfError.invalidArgument(`不支持的 MessagePack 标记字节: 0x${b.toString(16)}`);
    }
  }

  readArray(len) {
    const arr = new Array(len);
    for (let i = 0; i < len; i++) {
      arr[i] = this.readValue();
    }
    return arr;
  }

  readMap(len) {
    const obj = {};
    for (let i = 0; i < len; i++) {
      const k = String(this.readValue());
      obj[k] = this.readValue();
    }
    return obj;
  }
}

export function msgpackDecode(bytes) {
  const reader = new MpReader(bytes);
  const val = reader.readValue();
  if (reader.pos !== bytes.length) {
    throw ZpfError.invalidArgument("MessagePack 帧尾部存在多余字节");
  }
  return val;
}

// ───────────────────── ZPP JSON 编解码（含 Uint8Array base64 与 u64 BigInt 保护）─────────────────────

function serializeJsonNode(val) {
  if (val === null || val === undefined) return "null";
  if (typeof val === "boolean") return val ? "true" : "false";
  if (typeof val === "bigint") return val.toString(10);
  if (typeof val === "number") {
    if (!Number.isFinite(val)) return "null";
    return JSON.stringify(val);
  }
  if (typeof val === "string") return JSON.stringify(val);
  if (val instanceof Uint8Array) return JSON.stringify(base64Encode(val));
  if (Array.isArray(val)) {
    return "[" + val.map((item) => serializeJsonNode(item)).join(",") + "]";
  }
  if (typeof val === "object") {
    const parts = [];
    for (const [k, v] of Object.entries(val)) {
      if (v === undefined) continue;
      parts.push(`${JSON.stringify(k)}:${serializeJsonNode(v)}`);
    }
    return "{" + parts.join(",") + "}";
  }
  throw ZpfError.invalidArgument(`无法序列化 ZPP JSON 值: ${typeof val}`);
}

/**
 * 在 JSON.parse 前将字符串字面量外的超安全范围整数替换为特殊包装标记，防止 `BORROW_FLAG` 等 64 位整数在 JS 中丢失低位精度。
 */
const BIGINT_SENTINEL_PREFIX = "__zpf_u64__:";

function protectLargeJsonIntegers(jsonText) {
  let out = "";
  let inStr = false;
  let i = 0;
  const n = jsonText.length;
  while (i < n) {
    const ch = jsonText[i];
    if (inStr) {
      out += ch;
      if (ch === "\\" && i + 1 < n) {
        out += jsonText[i + 1];
        i += 2;
        continue;
      }
      if (ch === '"') inStr = false;
      i++;
      continue;
    }
    if (ch === '"') {
      inStr = true;
      out += ch;
      i++;
      continue;
    }
    if (ch === "-" || (ch >= "0" && ch <= "9")) {
      let j = i + 1;
      let isFloat = false;
      while (j < n) {
        const c = jsonText[j];
        if (c >= "0" && c <= "9") {
          j++;
        } else if (c === "." || c === "e" || c === "E" || c === "+") {
          isFloat = true;
          j++;
        } else {
          break;
        }
      }
      const token = jsonText.slice(i, j);
      if (!isFloat && token.replace("-", "").length >= 16) {
        const bi = BigInt(token);
        if (bi > MAX_SAFE || bi < MIN_SAFE) {
          out += JSON.stringify(BIGINT_SENTINEL_PREFIX + token);
          i = j;
          continue;
        }
      }
      out += token;
      i = j;
      continue;
    }
    out += ch;
    i++;
  }
  return out;
}

export function zppJsonEncode(env) {
  return TEXT_ENCODER.encode(serializeJsonNode(env));
}

export function zppJsonDecode(bytes) {
  const raw = TEXT_DECODER.decode(bytes);
  const safe = protectLargeJsonIntegers(raw);
  return JSON.parse(safe, (_k, v) => {
    if (typeof v === "string" && v.startsWith(BIGINT_SENTINEL_PREFIX)) {
      return BigInt(v.slice(BIGINT_SENTINEL_PREFIX.length));
    }
    return v;
  });
}

export function ensureBytes(val) {
  if (val instanceof Uint8Array) return val;
  if (typeof val === "string") return base64Decode(val);
  if (val === null || val === undefined) return new Uint8Array(0);
  throw ZpfError.invalidArgument("期望二进制字节或 base64 字符串");
}
