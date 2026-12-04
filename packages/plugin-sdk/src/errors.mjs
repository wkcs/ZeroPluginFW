// ZPF 状态码、载荷编码与标准错误定义（与 crates/zpf-abi 数值严格对齐）。

export const ErrorCode = Object.freeze({
  OK: 0,
  NOT_FOUND: 1,
  UNAVAILABLE: 2,
  PERMISSION_DENIED: 3,
  INVALID_ARGUMENT: 4,
  INCOMPATIBLE: 5,
  DEADLINE_EXCEEDED: 6,
  CANCELLED: 7,
  RESOURCE_EXHAUSTED: 8,
  PLUGIN_FAULT: 9,
  INTERNAL: 10,
});

export const Codec = Object.freeze({
  CBOR: 0,
  JSON: 1,
  RAW: 2,
});

export const LogLevel = Object.freeze({
  TRACE: 0,
  DEBUG: 1,
  INFO: 2,
  WARN: 3,
  ERROR: 4,
});

export const BORROW_FLAG = 0x8000000000000000n;
export const DEADLINE_NONE = 0xffffffffffffffffn;
export const HANDLE_TAG = 40101;

export function normalizeErrorCode(code) {
  const n = Number(code);
  if (Number.isInteger(n) && n >= 1 && n <= 10) {
    return n;
  }
  return ErrorCode.INTERNAL;
}

export function defaultRetryable(code) {
  return code === ErrorCode.UNAVAILABLE || code === ErrorCode.PLUGIN_FAULT;
}

export class ZpfError extends Error {
  /**
   * @param {number} code
   * @param {string} message
   * @param {{ retryable?: boolean, details?: Uint8Array | null, fatal?: boolean | null }} [opts]
   */
  constructor(code, message, opts = {}) {
    super(String(message ?? ""));
    this.name = "ZpfError";
    const normCode = normalizeErrorCode(code);
    this.code = normCode;
    this.retryable =
      opts.retryable !== undefined ? Boolean(opts.retryable) : defaultRetryable(normCode);
    this.details = opts.details ?? null;
    this.fatal =
      opts.fatal !== undefined ? opts.fatal : normCode === ErrorCode.PLUGIN_FAULT ? true : null;
  }

  withRetryable(retryable = true) {
    this.retryable = Boolean(retryable);
    return this;
  }

  toRpcError() {
    const data = { retryable: this.retryable };
    if (this.details instanceof Uint8Array) {
      data.details = this.details;
    }
    if (typeof this.fatal === "boolean") {
      data.fatal = this.fatal;
    }
    return {
      code: this.code,
      message: this.message,
      data,
    };
  }

  static fromRpcError(rpcErr) {
    if (!rpcErr || typeof rpcErr !== "object") {
      return ZpfError.internal("未知的远端 RPC 错误");
    }
    const data = rpcErr.data && typeof rpcErr.data === "object" ? rpcErr.data : {};
    let details = null;
    if (data.details instanceof Uint8Array) {
      details = data.details;
    } else if (typeof data.details === "string") {
      details = base64Decode(data.details);
    }
    return new ZpfError(rpcErr.code, rpcErr.message ?? "", {
      retryable: Boolean(data.retryable),
      details,
      fatal: typeof data.fatal === "boolean" ? data.fatal : null,
    });
  }

  static notFound(msg) {
    return new ZpfError(ErrorCode.NOT_FOUND, msg);
  }
  static unavailable(msg, retryable = true) {
    return new ZpfError(ErrorCode.UNAVAILABLE, msg, { retryable });
  }
  static permissionDenied(msg) {
    return new ZpfError(ErrorCode.PERMISSION_DENIED, msg);
  }
  static invalidArgument(msg) {
    return new ZpfError(ErrorCode.INVALID_ARGUMENT, msg);
  }
  static incompatible(msg) {
    return new ZpfError(ErrorCode.INCOMPATIBLE, msg);
  }
  static deadlineExceeded(msg) {
    return new ZpfError(ErrorCode.DEADLINE_EXCEEDED, msg);
  }
  static cancelled(msg) {
    return new ZpfError(ErrorCode.CANCELLED, msg);
  }
  static resourceExhausted(msg) {
    return new ZpfError(ErrorCode.RESOURCE_EXHAUSTED, msg);
  }
  static pluginFault(msg, fatal = true) {
    return new ZpfError(ErrorCode.PLUGIN_FAULT, msg, { fatal });
  }
  static internal(msg) {
    return new ZpfError(ErrorCode.INTERNAL, msg);
  }
}

const B64_CHARS = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const B64_LOOKUP = new Int16Array(128).fill(-1);
for (let i = 0; i < B64_CHARS.length; i++) {
  B64_LOOKUP[B64_CHARS.charCodeAt(i)] = i;
}

/**
 * 纯 Web 标准无外部依赖 Base64 编码。
 * @param {Uint8Array} bytes
 * @returns {string}
 */
export function base64Encode(bytes) {
  let out = "";
  const len = bytes.length;
  let i = 0;
  for (; i + 2 < len; i += 3) {
    const n = (bytes[i] << 16) | (bytes[i + 1] << 8) | bytes[i + 2];
    out +=
      B64_CHARS[(n >>> 18) & 63] +
      B64_CHARS[(n >>> 12) & 63] +
      B64_CHARS[(n >>> 6) & 63] +
      B64_CHARS[n & 63];
  }
  const rem = len - i;
  if (rem === 1) {
    const n = bytes[i] << 16;
    out += B64_CHARS[(n >>> 18) & 63] + B64_CHARS[(n >>> 12) & 63] + "==";
  } else if (rem === 2) {
    const n = (bytes[i] << 16) | (bytes[i + 1] << 8);
    out +=
      B64_CHARS[(n >>> 18) & 63] +
      B64_CHARS[(n >>> 12) & 63] +
      B64_CHARS[(n >>> 6) & 63] +
      "=";
  }
  return out;
}

/**
 * 纯 Web 标准无外部依赖 Base64 解码。
 * @param {string} str
 * @returns {Uint8Array}
 */
export function base64Decode(str) {
  const clean = str.replace(/[\r\n\s]/g, "");
  if (clean.length === 0) {
    return new Uint8Array(0);
  }
  if (clean.length % 4 !== 0) {
    throw ZpfError.invalidArgument("非法 base64 字符串长度");
  }
  let pad = 0;
  if (clean.endsWith("==")) pad = 2;
  else if (clean.endsWith("=")) pad = 1;
  const outLen = (clean.length / 4) * 3 - pad;
  const out = new Uint8Array(outLen);
  let outIdx = 0;
  for (let i = 0; i < clean.length; i += 4) {
    const c0 = clean.charCodeAt(i);
    const c1 = clean.charCodeAt(i + 1);
    const c2 = clean.charCodeAt(i + 2);
    const c3 = clean.charCodeAt(i + 3);
    const b0 = c0 < 128 ? B64_LOOKUP[c0] : -1;
    const b1 = c1 < 128 ? B64_LOOKUP[c1] : -1;
    const b2 = c2 === 61 ? 0 : c2 < 128 ? B64_LOOKUP[c2] : -1;
    const b3 = c3 === 61 ? 0 : c3 < 128 ? B64_LOOKUP[c3] : -1;
    if (b0 < 0 || b1 < 0 || b2 < 0 || b3 < 0) {
      throw ZpfError.invalidArgument("非法 base64 字符");
    }
    const triple = (b0 << 18) | (b1 << 12) | (b2 << 6) | b3;
    if (outIdx < outLen) out[outIdx++] = (triple >>> 16) & 0xff;
    if (outIdx < outLen) out[outIdx++] = (triple >>> 8) & 0xff;
    if (outIdx < outLen) out[outIdx++] = triple & 0xff;
  }
  return out;
}
