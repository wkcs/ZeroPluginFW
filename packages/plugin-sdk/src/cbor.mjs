// 确定性 CBOR 与 JSON 契约载荷编解码器（与 crates/zpf-codec 逐字节 100% 对齐）。
// - 遵循 RFC 8949 Section 4.2 确定性编码：最短整数、无不定长、编码后键字节字典序 map、最短无损浮点（f16/f32/f64，NaN = f9 7e 00）
// - 标签 40101 句柄下标收集与还原（ADR-006）
// - @open 开放变体/枚举/标志集的 $unknown 无损透传及未知载荷禁带句柄检查（ADR-015）

import { base64Decode, base64Encode, Codec, HANDLE_TAG, ZpfError } from "./errors.mjs";

const TEXT_ENCODER = new TextEncoder();
const TEXT_DECODER = new TextDecoder("utf-8", { fatal: true });

const INT_RANGES = {
  u8: [0n, 0xffn, false],
  u16: [0n, 0xffffn, false],
  u32: [0n, 0xffffffffn, false],
  u64: [0n, 0xffffffffffffffffn, true],
  s8: [-0x80n, 0x7fn, false],
  s16: [-0x8000n, 0x7fffn, false],
  s32: [-0x80000000n, 0x7fffffffn, false],
  s64: [-0x8000000000000000n, 0x7fffffffffffffffn, true],
};

const F64_SCRATCH = new ArrayBuffer(8);
const F64_VIEW = new DataView(F64_SCRATCH);

function f64ToF16Bits(val) {
  F64_VIEW.setFloat64(0, val, false);
  const hi = F64_VIEW.getUint32(0, false);
  const lo = F64_VIEW.getUint32(4, false);
  const sign = (hi >>> 16) & 0x8000;
  const exp64 = (hi >>> 20) & 0x7ff;
  const mantHi = hi & 0xfffff;

  if (exp64 === 0x7ff) {
    if (mantHi !== 0 || lo !== 0) {
      return 0x7e00;
    }
    return sign | 0x7c00;
  }
  if (exp64 === 0 && mantHi === 0 && lo === 0) {
    return sign;
  }

  const unbias = exp64 - 1023;
  if (unbias > 15) {
    return sign | 0x7c00;
  }
  if (unbias < -24) {
    return sign;
  }

  // 53 位尾数（含隐式最高位 1）：高 21 位在 (0x100000 | mantHi)，低 32 位在 lo
  const fullMant = (BigInt(0x100000 | mantHi) << 32n) | BigInt(lo);
  if (unbias < -14) {
    // subnormal f16: shift = -14 - unbias + 42
    const shift = BigInt(28 - unbias);
    const halfBit = 1n << (shift - 1n);
    const mask = (1n << shift) - 1n;
    let m16 = fullMant >> shift;
    const rem = fullMant & mask;
    if (rem > halfBit || (rem === halfBit && (m16 & 1n) === 1n)) {
      m16 += 1n;
    }
    return sign | Number(m16);
  }

  // normal f16: 52 fractional bits -> 10 fractional bits (shift 42)
  const shift = 42n;
  const halfBit = 1n << 41n;
  const mask = (1n << 42n) - 1n;
  let m16 = (fullMant >> shift) & 0x3ffn;
  let e16 = unbias + 15;
  const rem = fullMant & mask;
  if (rem > halfBit || (rem === halfBit && (m16 & 1n) === 1n)) {
    m16 += 1n;
    if (m16 === 0x400n) {
      m16 = 0n;
      e16 += 1;
      if (e16 >= 31) {
        return sign | 0x7c00;
      }
    }
  }
  return sign | (e16 << 10) | Number(m16);
}

function f16BitsToF64(bits) {
  const sign = (bits & 0x8000) !== 0 ? -1 : 1;
  const exp = (bits >>> 10) & 0x1f;
  const mant = bits & 0x3ff;
  if (exp === 0) {
    if (mant === 0) return sign < 0 ? -0.0 : 0.0;
    return sign * Math.pow(2, -14) * (mant / 1024);
  }
  if (exp === 0x1f) {
    return mant === 0 ? sign * Infinity : NaN;
  }
  return sign * Math.pow(2, exp - 15) * (1 + mant / 1024);
}

function compareBytes(a, b) {
  const minLen = Math.min(a.length, b.length);
  for (let i = 0; i < minLen; i++) {
    if (a[i] !== b[i]) return a[i] - b[i];
  }
  return a.length - b.length;
}

function writeHead(out, major, arg) {
  const m = (major << 5) & 0xe0;
  const b = typeof arg === "bigint" ? arg : BigInt(arg);
  if (b < 24n) {
    out.push(m | Number(b));
  } else if (b <= 0xffn) {
    out.push(m | 24, Number(b));
  } else if (b <= 0xffffn) {
    const n = Number(b);
    out.push(m | 25, (n >>> 8) & 0xff, n & 0xff);
  } else if (b <= 0xffffffffn) {
    const n = Number(b);
    out.push(
      m | 26,
      (n >>> 24) & 0xff,
      (n >>> 16) & 0xff,
      (n >>> 8) & 0xff,
      n & 0xff,
    );
  } else {
    F64_VIEW.setBigUint64(0, b, false);
    out.push(m | 27);
    for (let i = 0; i < 8; i++) out.push(F64_VIEW.getUint8(i));
  }
}

function writeCborInt(out, bi) {
  if (bi >= 0n) {
    writeHead(out, 0, bi);
  } else {
    writeHead(out, 1, -1n - bi);
  }
}

function writeCborText(out, str) {
  const utf8 = TEXT_ENCODER.encode(str);
  writeHead(out, 3, utf8.length);
  for (let i = 0; i < utf8.length; i++) out.push(utf8[i]);
}

function encodeTextBytes(str) {
  const out = [];
  writeCborText(out, str);
  return new Uint8Array(out);
}

function writeCborFloat(out, x) {
  if (Number.isNaN(x)) {
    out.push(0xf9, 0x7e, 0x00);
    return;
  }
  const bits16 = f64ToF16Bits(x);
  if (Object.is(f16BitsToF64(bits16), x)) {
    out.push(0xf9, (bits16 >>> 8) & 0xff, bits16 & 0xff);
    return;
  }
  const f32 = Math.fround(x);
  if (Object.is(f32, x)) {
    F64_VIEW.setFloat32(0, f32, false);
    out.push(
      0xfa,
      F64_VIEW.getUint8(0),
      F64_VIEW.getUint8(1),
      F64_VIEW.getUint8(2),
      F64_VIEW.getUint8(3),
    );
    return;
  }
  F64_VIEW.setFloat64(0, x, false);
  out.push(0xfb);
  for (let i = 0; i < 8; i++) out.push(F64_VIEW.getUint8(i));
}

function writeSortedMap(out, entries) {
  entries.sort((a, b) => compareBytes(a[0], b[0]));
  writeHead(out, 5, entries.length);
  for (const [kBytes, vBytes] of entries) {
    for (let i = 0; i < kBytes.length; i++) out.push(kBytes[i]);
    for (let i = 0; i < vBytes.length; i++) out.push(vBytes[i]);
  }
}

function resolveDesc(desc) {
  let cur = desc;
  while (cur && cur.k === "ref") {
    cur = cur.get();
  }
  return cur;
}

// ─────────────────────────── CBOR 原始 AST 读取器 ───────────────────────────

class CborReader {
  constructor(bytes) {
    this.bytes = bytes;
    this.view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    this.pos = 0;
  }

  need(n) {
    if (this.pos + n > this.bytes.length) {
      throw ZpfError.invalidArgument("CBOR 数据截断");
    }
  }

  readArg(ai) {
    if (ai < 24) return BigInt(ai);
    if (ai === 24) {
      this.need(1);
      return BigInt(this.bytes[this.pos++]);
    }
    if (ai === 25) {
      this.need(2);
      const v = this.view.getUint16(this.pos, false);
      this.pos += 2;
      return BigInt(v);
    }
    if (ai === 26) {
      this.need(4);
      const v = this.view.getUint32(this.pos, false);
      this.pos += 4;
      return BigInt(v);
    }
    if (ai === 27) {
      this.need(8);
      const v = this.view.getBigUint64(this.pos, false);
      this.pos += 8;
      return v;
    }
    throw ZpfError.invalidArgument(`非法的 CBOR 附加信息字节: ${ai}`);
  }

  readItem() {
    const start = this.pos;
    this.need(1);
    const initial = this.bytes[this.pos++];
    const major = initial >>> 5;
    const ai = initial & 0x1f;

    if (major === 0) {
      const val = this.readArg(ai);
      return { kind: "int", val, raw: this.bytes.slice(start, this.pos) };
    }
    if (major === 1) {
      const arg = this.readArg(ai);
      return { kind: "int", val: -1n - arg, raw: this.bytes.slice(start, this.pos) };
    }
    if (major === 2) {
      if (ai === 31) {
        const chunks = [];
        let total = 0;
        while (true) {
          this.need(1);
          if (this.bytes[this.pos] === 0xff) {
            this.pos++;
            break;
          }
          const sub = this.readItem();
          if (sub.kind !== "bytes") throw ZpfError.invalidArgument("不定长字节串分块类型非法");
          chunks.push(sub.val);
          total += sub.val.length;
        }
        const merged = new Uint8Array(total);
        let off = 0;
        for (const c of chunks) {
          merged.set(c, off);
          off += c.length;
        }
        return { kind: "bytes", val: merged, raw: this.bytes.slice(start, this.pos) };
      }
      const len = Number(this.readArg(ai));
      this.need(len);
      const val = this.bytes.slice(this.pos, this.pos + len);
      this.pos += len;
      return { kind: "bytes", val, raw: this.bytes.slice(start, this.pos) };
    }
    if (major === 3) {
      if (ai === 31) {
        let s = "";
        while (true) {
          this.need(1);
          if (this.bytes[this.pos] === 0xff) {
            this.pos++;
            break;
          }
          const sub = this.readItem();
          if (sub.kind !== "text") throw ZpfError.invalidArgument("不定长文本串分块类型非法");
          s += sub.val;
        }
        return { kind: "text", val: s, raw: this.bytes.slice(start, this.pos) };
      }
      const len = Number(this.readArg(ai));
      this.need(len);
      const val = TEXT_DECODER.decode(this.bytes.subarray(this.pos, this.pos + len));
      this.pos += len;
      return { kind: "text", val, raw: this.bytes.slice(start, this.pos) };
    }
    if (major === 4) {
      const items = [];
      if (ai === 31) {
        while (true) {
          this.need(1);
          if (this.bytes[this.pos] === 0xff) {
            this.pos++;
            break;
          }
          items.push(this.readItem());
        }
      } else {
        const len = Number(this.readArg(ai));
        for (let i = 0; i < len; i++) items.push(this.readItem());
      }
      return { kind: "array", val: items, raw: this.bytes.slice(start, this.pos) };
    }
    if (major === 5) {
      const entries = [];
      if (ai === 31) {
        while (true) {
          this.need(1);
          if (this.bytes[this.pos] === 0xff) {
            this.pos++;
            break;
          }
          entries.push([this.readItem(), this.readItem()]);
        }
      } else {
        const len = Number(this.readArg(ai));
        for (let i = 0; i < len; i++) entries.push([this.readItem(), this.readItem()]);
      }
      return { kind: "map", val: entries, raw: this.bytes.slice(start, this.pos) };
    }
    if (major === 6) {
      const tag = Number(this.readArg(ai));
      const inner = this.readItem();
      return { kind: "tag", tag, val: inner, raw: this.bytes.slice(start, this.pos) };
    }
    if (major === 7) {
      if (ai === 20) return { kind: "bool", val: false, raw: this.bytes.slice(start, this.pos) };
      if (ai === 21) return { kind: "bool", val: true, raw: this.bytes.slice(start, this.pos) };
      if (ai === 22 || ai === 23) return { kind: "null", val: null, raw: this.bytes.slice(start, this.pos) };
      if (ai === 25) {
        this.need(2);
        const bits = this.view.getUint16(this.pos, false);
        this.pos += 2;
        return { kind: "float", val: f16BitsToF64(bits), raw: this.bytes.slice(start, this.pos) };
      }
      if (ai === 26) {
        this.need(4);
        const v = this.view.getFloat32(this.pos, false);
        this.pos += 4;
        return { kind: "float", val: v, raw: this.bytes.slice(start, this.pos) };
      }
      if (ai === 27) {
        this.need(8);
        const v = this.view.getFloat64(this.pos, false);
        this.pos += 8;
        return { kind: "float", val: v, raw: this.bytes.slice(start, this.pos) };
      }
    }
    throw ZpfError.invalidArgument(`不支持的 CBOR 项头: 0x${initial.toString(16)}`);
  }
}

function checkNoHandleInCborItem(item, path) {
  if (item.kind === "tag") {
    if (item.tag === HANDLE_TAG) {
      throw ZpfError.invalidArgument(`${path}: 开放变体的未知分支载荷不允许携带资源句柄（标签 40101）`);
    }
    checkNoHandleInCborItem(item.val, path);
  } else if (item.kind === "array") {
    for (const sub of item.val) checkNoHandleInCborItem(sub, path);
  } else if (item.kind === "map") {
    for (const [k, v] of item.val) {
      checkNoHandleInCborItem(k, path);
      checkNoHandleInCborItem(v, path);
    }
  }
}

// ─────────────────────────── 按 WitTypeDesc 编码 CBOR ───────────────────────────

function encValue(desc, val, path, out, handleSink) {
  if (desc === null) {
    out.push(0xf6);
    return;
  }
  const d = resolveDesc(desc);
  switch (d.k) {
    case "bool": {
      if (typeof val !== "boolean") throw ZpfError.invalidArgument(`${path}: 期望 boolean`);
      out.push(val ? 0xf5 : 0xf4);
      return;
    }
    case "u8":
    case "u16":
    case "u32":
    case "u64":
    case "s8":
    case "s16":
    case "s32":
    case "s64": {
      let bi;
      if (typeof val === "bigint") {
        bi = val;
      } else if (typeof val === "number" && Number.isInteger(val) && Number.isSafeInteger(val)) {
        bi = BigInt(val);
      } else {
        throw ZpfError.invalidArgument(`${path}: 期望整数 (${d.k})`);
      }
      const [lo, hi] = INT_RANGES[d.k];
      if (bi < lo || bi > hi) {
        throw ZpfError.invalidArgument(`${path}: 整数 ${bi} 超出 ${d.k} 取值范围`);
      }
      writeCborInt(out, bi);
      return;
    }
    case "f32":
    case "f64": {
      if (typeof val !== "number") throw ZpfError.invalidArgument(`${path}: 期望浮点数 (${d.k})`);
      if (d.k === "f32" && !Number.isNaN(val) && Math.fround(val) !== val) {
        throw ZpfError.invalidArgument(`${path}: 浮点数 ${val} 不能无损表示为 f32`);
      }
      writeCborFloat(out, val);
      return;
    }
    case "char": {
      if (typeof val !== "string" || [...val].length !== 1) {
        throw ZpfError.invalidArgument(`${path}: char 必须是单个 Unicode 标量字符`);
      }
      const cp = val.codePointAt(0);
      if (cp !== undefined && cp >= 0xd800 && cp <= 0xdfff) {
        throw ZpfError.invalidArgument(`${path}: 非法孤立代理项`);
      }
      writeCborText(out, val);
      return;
    }
    case "string": {
      if (typeof val !== "string") throw ZpfError.invalidArgument(`${path}: 期望 string`);
      writeCborText(out, val);
      return;
    }
    case "bytes": {
      if (!(val instanceof Uint8Array)) throw ZpfError.invalidArgument(`${path}: 期望 Uint8Array`);
      writeHead(out, 2, val.length);
      for (let i = 0; i < val.length; i++) out.push(val[i]);
      return;
    }
    case "list": {
      if (!Array.isArray(val)) throw ZpfError.invalidArgument(`${path}: 期望数组`);
      writeHead(out, 4, val.length);
      for (let i = 0; i < val.length; i++) {
        encValue(d.elem, val[i], `${path}.${i}`, out, handleSink);
      }
      return;
    }
    case "tuple": {
      if (!Array.isArray(val) || val.length !== d.items.length) {
        throw ZpfError.invalidArgument(`${path}: tuple 长度不匹配，期望 ${d.items.length}`);
      }
      writeHead(out, 4, d.items.length);
      for (let i = 0; i < d.items.length; i++) {
        encValue(d.items[i], val[i], `${path}.${i}`, out, handleSink);
      }
      return;
    }
    case "option": {
      if (val === null || val === undefined) {
        out.push(0xf6);
      } else {
        encValue(d.inner, val, path, out, handleSink);
      }
      return;
    }
    case "result": {
      if (!val || typeof val !== "object" || (val.tag !== "ok" && val.tag !== "err")) {
        throw ZpfError.invalidArgument(`${path}: 期望 WitResult ({ tag: "ok" | "err", val })`);
      }
      const isOk = val.tag === "ok";
      const label = isOk ? "ok" : "err";
      const subDesc = isOk ? d.ok : d.err;
      const body = [];
      if (subDesc === null) {
        body.push(0xf6);
      } else {
        encValue(subDesc, val.val, `${path}.${label}`, body, handleSink);
      }
      writeSortedMap(out, [[encodeTextBytes(label), new Uint8Array(body)]]);
      return;
    }
    case "record": {
      if (!val || typeof val !== "object" || Array.isArray(val)) {
        throw ZpfError.invalidArgument(`${path}: 期望 record 对象`);
      }
      const entries = [];
      for (const f of d.fields) {
        const fv = val[f.js];
        const fBytes = [];
        if (fv === undefined) {
          if (!f.optional) {
            throw ZpfError.invalidArgument(`${path}.${f.wit}: 缺失必填字段`);
          }
          fBytes.push(0xf6);
        } else {
          encValue(f.ty, fv, `${path}.${f.wit}`, fBytes, handleSink);
        }
        entries.push([encodeTextBytes(f.wit), new Uint8Array(fBytes)]);
      }
      writeSortedMap(out, entries);
      return;
    }
    case "enum": {
      if (typeof val === "string") {
        if (!d.cases.includes(val)) {
          throw ZpfError.invalidArgument(`${path}: 未知枚举分支 "${val}"`);
        }
        writeCborText(out, val);
        return;
      }
      if (d.open && val && typeof val === "object" && typeof val.$unknown === "string") {
        writeCborText(out, val.$unknown);
        return;
      }
      throw ZpfError.invalidArgument(`${path}: 非法 enum 值`);
    }
    case "variant": {
      if (!val || typeof val !== "object") {
        throw ZpfError.invalidArgument(`${path}: 期望 variant 对象`);
      }
      if (d.open && typeof val.$unknown === "string") {
        if (val.payload === undefined) {
          writeCborText(out, val.$unknown);
          return;
        }
        if (!(val.payload instanceof Uint8Array)) {
          throw ZpfError.invalidArgument(`${path}: $unknown.payload 必须是原始 CBOR Uint8Array`);
        }
        const r = new CborReader(val.payload);
        const parsed = r.readItem();
        if (r.pos !== val.payload.length) {
          throw ZpfError.invalidArgument(`${path}: $unknown.payload 不是单个完整 CBOR 数据项`);
        }
        checkNoHandleInCborItem(parsed, path);
        writeSortedMap(out, [[encodeTextBytes(val.$unknown), val.payload]]);
        return;
      }
      const found = d.cases.find((c) => c.js === val.tag || c.wit === val.tag);
      if (!found) {
        throw ZpfError.invalidArgument(`${path}: 未知 variant 分支 "${val.tag}"`);
      }
      if (found.ty === null) {
        writeCborText(out, found.wit);
      } else {
        const body = [];
        encValue(found.ty, val.val, `${path}.${found.wit}`, body, handleSink);
        writeSortedMap(out, [[encodeTextBytes(found.wit), new Uint8Array(body)]]);
      }
      return;
    }
    case "flags": {
      let knownInput;
      let unknownInput = [];
      if (d.open && val && typeof val === "object" && !Array.isArray(val)) {
        knownInput = Array.isArray(val.flags) ? val.flags : [];
        unknownInput = Array.isArray(val.$unknown) ? val.$unknown : [];
      } else if (Array.isArray(val)) {
        knownInput = val;
      } else {
        throw ZpfError.invalidArgument(`${path}: 期望 flags 数组或对象`);
      }
      const set = new Set();
      for (const f of knownInput) {
        if (!d.flags.includes(f)) {
          throw ZpfError.invalidArgument(`${path}: 未知标志 "${f}"`);
        }
        set.add(f);
      }
      const ordered = [];
      for (const decl of d.flags) {
        if (set.has(decl)) ordered.push(decl);
      }
      if (d.open) {
        for (const u of unknownInput) {
          if (typeof u !== "string") throw ZpfError.invalidArgument(`${path}: $unknown 标志必须是字符串`);
          if (!set.has(u) && !ordered.includes(u)) ordered.push(u);
        }
      }
      writeHead(out, 4, ordered.length);
      for (const f of ordered) writeCborText(out, f);
      return;
    }
    case "own":
    case "borrow": {
      if (!handleSink) {
        throw ZpfError.invalidArgument(`${path}: 当前上下文不允许编码资源句柄`);
      }
      const idx = handleSink(val, d.k === "borrow", d.resource, path);
      writeHead(out, 6, HANDLE_TAG);
      writeHead(out, 0, idx);
      return;
    }
    default:
      throw ZpfError.internal(`未知的 WitTypeDesc 种类: ${d.k}`);
  }
}

// ─────────────────────────── 按 WitTypeDesc 解码 CBOR ───────────────────────────

function decValue(desc, item, path, handleSource) {
  if (desc === null) {
    return undefined;
  }
  const d = resolveDesc(desc);
  switch (d.k) {
    case "bool": {
      if (item.kind !== "bool") throw ZpfError.invalidArgument(`${path}: 期望布尔值`);
      return item.val;
    }
    case "u8":
    case "u16":
    case "u32":
    case "u64":
    case "s8":
    case "s16":
    case "s32":
    case "s64": {
      if (item.kind !== "int") throw ZpfError.invalidArgument(`${path}: 期望整数`);
      const [lo, hi, asBigInt] = INT_RANGES[d.k];
      if (item.val < lo || item.val > hi) {
        throw ZpfError.invalidArgument(`${path}: 整数 ${item.val} 超出 ${d.k} 范围`);
      }
      return asBigInt ? item.val : Number(item.val);
    }
    case "f32":
    case "f64": {
      let num;
      if (item.kind === "float") {
        num = item.val;
      } else if (item.kind === "int") {
        num = Number(item.val);
      } else {
        throw ZpfError.invalidArgument(`${path}: 期望浮点数`);
      }
      return d.k === "f32" ? Math.fround(num) : num;
    }
    case "char": {
      if (item.kind !== "text" || [...item.val].length !== 1) {
        throw ZpfError.invalidArgument(`${path}: 期望单字符 char`);
      }
      return item.val;
    }
    case "string": {
      if (item.kind !== "text") throw ZpfError.invalidArgument(`${path}: 期望字符串`);
      return item.val;
    }
    case "bytes": {
      if (item.kind === "bytes") return item.val;
      if (item.kind === "array") {
        const arr = new Uint8Array(item.val.length);
        for (let i = 0; i < item.val.length; i++) {
          arr[i] = decValue({ k: "u8" }, item.val[i], `${path}.${i}`, handleSource);
        }
        return arr;
      }
      throw ZpfError.invalidArgument(`${path}: 期望字节串`);
    }
    case "list": {
      if (item.kind !== "array") throw ZpfError.invalidArgument(`${path}: 期望数组`);
      return item.val.map((sub, i) => decValue(d.elem, sub, `${path}.${i}`, handleSource));
    }
    case "tuple": {
      if (item.kind !== "array" || item.val.length !== d.items.length) {
        throw ZpfError.invalidArgument(`${path}: tuple 长度不匹配`);
      }
      return d.items.map((subDesc, i) => decValue(subDesc, item.val[i], `${path}.${i}`, handleSource));
    }
    case "option": {
      if (item.kind === "null") return null;
      return decValue(d.inner, item, path, handleSource);
    }
    case "result": {
      if (item.kind !== "map" || item.val.length !== 1 || item.val[0][0].kind !== "text") {
        throw ZpfError.invalidArgument(`${path}: 期望单键 result map`);
      }
      const branch = item.val[0][0].val;
      const payloadItem = item.val[0][1];
      if (branch === "ok") {
        if (d.ok === null) {
          if (payloadItem.kind !== "null") throw ZpfError.invalidArgument(`${path}.ok: 期望 null`);
          return { tag: "ok", val: null };
        }
        return { tag: "ok", val: decValue(d.ok, payloadItem, `${path}.ok`, handleSource) };
      }
      if (branch === "err") {
        if (d.err === null) {
          if (payloadItem.kind !== "null") throw ZpfError.invalidArgument(`${path}.err: 期望 null`);
          return { tag: "err", val: null };
        }
        return { tag: "err", val: decValue(d.err, payloadItem, `${path}.err`, handleSource) };
      }
      throw ZpfError.invalidArgument(`${path}: 非法 result 分支 "${branch}"`);
    }
    case "record": {
      if (item.kind !== "map") throw ZpfError.invalidArgument(`${path}: 期望 record map`);
      const byWit = new Map();
      for (const [kItem, vItem] of item.val) {
        if (kItem.kind === "text") {
          byWit.set(kItem.val, vItem);
        }
      }
      const outObj = {};
      for (const f of d.fields) {
        const present = byWit.get(f.wit);
        if (present === undefined) {
          if (!f.optional) {
            throw ZpfError.invalidArgument(`${path}.${f.wit}: 缺失非 option 字段`);
          }
          outObj[f.js] = null;
        } else {
          outObj[f.js] = decValue(f.ty, present, `${path}.${f.wit}`, handleSource);
        }
      }
      return outObj;
    }
    case "enum": {
      if (item.kind !== "text") throw ZpfError.invalidArgument(`${path}: 期望 enum 字符串`);
      if (d.cases.includes(item.val)) return item.val;
      if (d.open) return { $unknown: item.val };
      throw ZpfError.invalidArgument(`${path}: 封闭 enum 遇到未知分支 "${item.val}"`);
    }
    case "variant": {
      if (item.kind === "text") {
        const found = d.cases.find((c) => c.wit === item.val);
        if (found) {
          if (found.ty !== null) {
            throw ZpfError.invalidArgument(`${path}.${item.val}: 分支需要载荷但收到纯文本`);
          }
          return { tag: found.js };
        }
        if (d.open) return { $unknown: item.val };
        throw ZpfError.invalidArgument(`${path}: 封闭 variant 遇到未知分支 "${item.val}"`);
      }
      if (item.kind === "map" && item.val.length === 1 && item.val[0][0].kind === "text") {
        const caseWit = item.val[0][0].val;
        const payloadItem = item.val[0][1];
        const found = d.cases.find((c) => c.wit === caseWit);
        if (found) {
          if (found.ty === null) {
            throw ZpfError.invalidArgument(`${path}.${caseWit}: 无载荷分支不应为 map`);
          }
          return {
            tag: found.js,
            val: decValue(found.ty, payloadItem, `${path}.${caseWit}`, handleSource),
          };
        }
        if (d.open) {
          checkNoHandleInCborItem(payloadItem, `${path}.${caseWit}`);
          return { $unknown: caseWit, payload: payloadItem.raw };
        }
        throw ZpfError.invalidArgument(`${path}: 封闭 variant 遇到未知分支 "${caseWit}"`);
      }
      throw ZpfError.invalidArgument(`${path}: 非法 variant 编码`);
    }
    case "flags": {
      if (item.kind !== "array") throw ZpfError.invalidArgument(`${path}: 期望 flags 字符串数组`);
      const known = [];
      const unknown = [];
      const seen = new Set();
      for (const el of item.val) {
        if (el.kind !== "text") throw ZpfError.invalidArgument(`${path}: flag 项必须是字符串`);
        if (seen.has(el.val)) throw ZpfError.invalidArgument(`${path}: 重复的 flag "${el.val}"`);
        seen.add(el.val);
        if (d.flags.includes(el.val)) {
          known.push(el.val);
        } else if (d.open) {
          unknown.push(el.val);
        } else {
          throw ZpfError.invalidArgument(`${path}: 封闭 flags 遇到未知标志 "${el.val}"`);
        }
      }
      // 按 WIT 声明顺序规范化已知标志
      const orderedKnown = d.flags.filter((f) => known.includes(f));
      if (d.open) {
        return unknown.length > 0 ? { flags: orderedKnown, $unknown: unknown } : { flags: orderedKnown };
      }
      return orderedKnown;
    }
    case "own":
    case "borrow": {
      if (item.kind !== "tag" || item.tag !== HANDLE_TAG || item.val.kind !== "int") {
        throw ZpfError.invalidArgument(`${path}: 期望标签 40101 句柄下标`);
      }
      if (!handleSource) {
        throw ZpfError.invalidArgument(`${path}: 当前上下文不允许解码资源句柄`);
      }
      const idx = Number(item.val.val);
      return handleSource(idx, d.wrap, path);
    }
    default:
      throw ZpfError.internal(`未知的 WitTypeDesc 种类: ${d.k}`);
  }
}

export function encodeCborValue(desc, val, handleSink = null) {
  const out = [];
  encValue(desc, val, "", out, handleSink);
  return new Uint8Array(out);
}

export function decodeCborValue(desc, bytes, handleSource = null) {
  if (desc === null && bytes.length === 0) {
    return undefined;
  }
  const reader = new CborReader(bytes);
  const item = reader.readItem();
  if (reader.pos !== bytes.length) {
    throw ZpfError.invalidArgument(`CBOR 数据项后存在 ${bytes.length - reader.pos} 个多余字节`);
  }
  return decValue(desc, item, "", handleSource);
}

// ─────────────────────────── JSON 契约载荷辅助（Codec.JSON = 1）───────────────────────────

const MAX_JSON_SAFE = BigInt(Number.MAX_SAFE_INTEGER);
const MIN_JSON_SAFE = BigInt(Number.MIN_SAFE_INTEGER);

function toJsonCompatible(desc, val, path, handleSink) {
  if (desc === null) return null;
  const d = resolveDesc(desc);
  switch (d.k) {
    case "bool":
    case "char":
    case "string":
      return val;
    case "u8":
    case "u16":
    case "u32":
    case "s8":
    case "s16":
    case "s32":
      return Number(val);
    case "u64":
    case "s64": {
      const bi = typeof val === "bigint" ? val : BigInt(val);
      return bi > MAX_JSON_SAFE || bi < MIN_JSON_SAFE ? bi.toString(10) : Number(bi);
    }
    case "f32":
    case "f64": {
      if (Number.isNaN(val)) return "NaN";
      if (val === Infinity) return "Infinity";
      if (val === -Infinity) return "-Infinity";
      return val;
    }
    case "bytes":
      return base64Encode(val);
    case "list":
      return val.map((el, i) => toJsonCompatible(d.elem, el, `${path}.${i}`, handleSink));
    case "tuple":
      return d.items.map((td, i) => toJsonCompatible(td, val[i], `${path}.${i}`, handleSink));
    case "option":
      return val === null || val === undefined
        ? null
        : toJsonCompatible(d.inner, val, path, handleSink);
    case "result":
      return val.tag === "ok"
        ? { ok: d.ok === null ? null : toJsonCompatible(d.ok, val.val, `${path}.ok`, handleSink) }
        : { err: d.err === null ? null : toJsonCompatible(d.err, val.val, `${path}.err`, handleSink) };
    case "record": {
      const obj = {};
      for (const f of d.fields) {
        const fv = val[f.js];
        obj[f.wit] =
          fv === undefined ? null : toJsonCompatible(f.ty, fv, `${path}.${f.wit}`, handleSink);
      }
      return obj;
    }
    case "enum":
      return typeof val === "string" ? val : val.$unknown;
    case "variant": {
      if (d.open && typeof val.$unknown === "string") {
        return val.$unknown;
      }
      const found = d.cases.find((c) => c.js === val.tag || c.wit === val.tag);
      if (!found) throw ZpfError.invalidArgument(`${path}: 未知 variant 分支`);
      return found.ty === null
        ? found.wit
        : { [found.wit]: toJsonCompatible(found.ty, val.val, `${path}.${found.wit}`, handleSink) };
    }
    case "flags":
      return Array.isArray(val) ? val : [...(val.flags ?? []), ...(val.$unknown ?? [])];
    case "own":
    case "borrow": {
      const idx = handleSink(val, d.k === "borrow", d.resource, path);
      return { $handle: idx };
    }
    default:
      throw ZpfError.internal(`未知类型描述符: ${d.k}`);
  }
}

function fromJsonCompatible(desc, raw, path, handleSource) {
  if (desc === null) return undefined;
  const d = resolveDesc(desc);
  switch (d.k) {
    case "bool":
    case "char":
    case "string":
      return raw;
    case "u8":
    case "u16":
    case "u32":
    case "s8":
    case "s16":
    case "s32":
      return Number(raw);
    case "u64":
    case "s64":
      return BigInt(raw);
    case "f32":
    case "f64":
      if (raw === "NaN") return NaN;
      if (raw === "Infinity") return Infinity;
      if (raw === "-Infinity") return -Infinity;
      return Number(raw);
    case "bytes":
      return base64Decode(raw);
    case "list":
      return raw.map((el, i) => fromJsonCompatible(d.elem, el, `${path}.${i}`, handleSource));
    case "tuple":
      return d.items.map((td, i) => fromJsonCompatible(td, raw[i], `${path}.${i}`, handleSource));
    case "option":
      return raw === null || raw === undefined
        ? null
        : fromJsonCompatible(d.inner, raw, path, handleSource);
    case "result":
      if ("ok" in raw) {
        return {
          tag: "ok",
          val: d.ok === null ? null : fromJsonCompatible(d.ok, raw.ok, `${path}.ok`, handleSource),
        };
      }
      return {
        tag: "err",
        val: d.err === null ? null : fromJsonCompatible(d.err, raw.err, `${path}.err`, handleSource),
      };
    case "record": {
      const obj = {};
      for (const f of d.fields) {
        obj[f.js] =
          raw[f.wit] === undefined || raw[f.wit] === null
            ? f.optional
              ? null
              : fromJsonCompatible(f.ty, raw[f.wit], `${path}.${f.wit}`, handleSource)
            : fromJsonCompatible(f.ty, raw[f.wit], `${path}.${f.wit}`, handleSource);
      }
      return obj;
    }
    case "enum":
      return d.cases.includes(raw) ? raw : d.open ? { $unknown: raw } : (() => { throw ZpfError.invalidArgument(`${path}: 未知枚举`); })();
    case "variant": {
      if (typeof raw === "string") {
        const found = d.cases.find((c) => c.wit === raw);
        return found ? { tag: found.js } : d.open ? { $unknown: raw } : (() => { throw ZpfError.invalidArgument(`${path}: 未知分支`); })();
      }
      const [caseWit, v] = Object.entries(raw)[0];
      const found = d.cases.find((c) => c.wit === caseWit);
      if (found) {
        return { tag: found.js, val: fromJsonCompatible(found.ty, v, `${path}.${caseWit}`, handleSource) };
      }
      if (d.open) return { $unknown: caseWit };
      throw ZpfError.invalidArgument(`${path}: 未知分支 "${caseWit}"`);
    }
    case "flags":
      return d.open ? { flags: raw.filter((x) => d.flags.includes(x)), $unknown: raw.filter((x) => !d.flags.includes(x)) } : raw;
    case "own":
    case "borrow":
      return handleSource(Number(raw.$handle), d.wrap, path);
    default:
      throw ZpfError.internal(`未知类型描述符: ${d.k}`);
  }
}

export function encodePayload(desc, val, codec = Codec.CBOR, handleSink = null) {
  if (codec === Codec.CBOR) {
    return encodeCborValue(desc, val, handleSink);
  }
  if (codec === Codec.JSON) {
    const j = toJsonCompatible(desc, val, "", handleSink);
    return TEXT_ENCODER.encode(JSON.stringify(j));
  }
  if (val instanceof Uint8Array) return val;
  throw ZpfError.invalidArgument(`不支持的载荷编码标识: ${codec}`);
}

export function decodePayload(desc, bytes, codec = Codec.CBOR, handleSource = null) {
  if (codec === Codec.CBOR) {
    return decodeCborValue(desc, bytes, handleSource);
  }
  if (codec === Codec.JSON) {
    const parsed = JSON.parse(TEXT_DECODER.decode(bytes));
    return fromJsonCompatible(desc, parsed, "", handleSource);
  }
  return bytes;
}
