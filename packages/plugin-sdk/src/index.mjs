// @zpf/plugin-sdk 主入口：definePlugin、HostContext、Handle、ServiceRef 与 ZPP 会话驱动。

import { AsyncLocalStorage } from "node:async_hooks";
import * as contractNs from "./contract.mjs";
import { ObjectTable } from "./contract.mjs";
import { decodeCborValue, decodePayload, encodeCborValue, encodePayload } from "./cbor.mjs";
import {
  base64Decode,
  base64Encode,
  BORROW_FLAG,
  Codec,
  DEADLINE_NONE,
  ErrorCode,
  HANDLE_TAG,
  LogLevel,
  ZpfError,
} from "./errors.mjs";
import { ensureBytes, msgpackDecode, msgpackEncode, zppJsonDecode, zppJsonEncode } from "./msgpack.mjs";
import { ZppConnection, ZppMethod, ZppStreamSession } from "./zpp.mjs";

export {
  base64Decode,
  base64Encode,
  BORROW_FLAG,
  Codec,
  DEADLINE_NONE,
  decodeCborValue,
  decodePayload,
  encodeCborValue,
  encodePayload,
  ErrorCode,
  HANDLE_TAG,
  LogLevel,
  msgpackDecode,
  msgpackEncode,
  ZpfError,
  zppJsonDecode,
  zppJsonEncode,
  ZppConnection,
  ZppMethod,
};

export const contract = contractNs;
export const ContractResource = contractNs.ContractResource;
export const TypedSender = contractNs.TypedSender;
export const ClientStream = contractNs.ClientStream;
export const PendingStream = contractNs.PendingStream;

const CALL_SCOPE_ALS = new AsyncLocalStorage();

export class ServiceRef {
  constructor(id) {
    this.id = BigInt(id);
  }
}

const HANDLE_FINALIZER =
  typeof FinalizationRegistry === "function"
    ? new FinalizationRegistry(({ ctx, id, state }) => {
        if (state.armed) {
          state.armed = false;
          void ctx.releaseQuietly(id);
        }
      })
    : null;

export class Handle {
  constructor(ctx, id, armed = true) {
    this.#ctx = ctx;
    this.id = BigInt(id);
    this.#state = { armed: Boolean(armed) };
    if (this.#state.armed && HANDLE_FINALIZER) {
      HANDLE_FINALIZER.register(this, { ctx, id: this.id, state: this.#state }, this);
    }
  }
  #ctx;
  #state;

  service() {
    return new ServiceRef(this.id);
  }

  disarm() {
    if (!this.#state.armed) return;
    this.#state.armed = false;
    if (HANDLE_FINALIZER) HANDLE_FINALIZER.unregister(this);
  }

  intoWire() {
    this.disarm();
    return this.id;
  }

  async release() {
    if (!this.#state.armed) return;
    this.#state.armed = false;
    if (HANDLE_FINALIZER) HANDLE_FINALIZER.unregister(this);
    await this.#ctx.releaseQuietly(this.id);
  }
}

const EMPTY_REC_DESC = { k: "record", fields: [] };
const KERNEL_ERROR_DESC = {
  k: "record",
  fields: [
    { wit: "code", js: "code", ty: { k: "u32" }, optional: false },
    { wit: "message", js: "message", ty: { k: "string" }, optional: false },
    { wit: "details", js: "details", ty: { k: "option", inner: { k: "bytes" } }, optional: true },
    { wit: "retryable", js: "retryable", ty: { k: "bool" }, optional: false },
  ],
};
const KV_PAIR_DESC = {
  k: "record",
  fields: [
    { wit: "key", js: "key", ty: { k: "string" }, optional: false },
    { wit: "value", js: "value", ty: { k: "string" }, optional: false },
  ],
};
const KV_LIST_DESC = { k: "list", elem: KV_PAIR_DESC };
const UNIT_RESULT_DESC = { k: "result", ok: null, err: KERNEL_ERROR_DESC };
const U64_RESULT_DESC = { k: "result", ok: { k: "u64" }, err: KERNEL_ERROR_DESC };

// zpf:kernel/scope@2.0.0 与 zpf:kernel/ext@2.0.0 线协议 CBOR 描述符
const SCOPE_INTERFACE_REQ = "zpf.kernel/scope@^2";
const EXT_INTERFACE_REQ = "zpf.kernel/ext@^2";
const HOOK_HANDLE_METHOD = "zpf-hook-handle";

const OWN_SCOPE_DESC = {
  k: "own",
  resource: "scope",
  wrap: (ctx, handle) => new KernelScope(ctx, handle),
};
const BORROW_SCOPE_DESC = {
  k: "borrow",
  resource: "scope",
  wrap: () => null,
};
const OPT_BORROW_SCOPE_DESC = { k: "option", inner: BORROW_SCOPE_DESC };

const SCOPE_ROOT_ARGS_DESC = {
  k: "record",
  fields: [
    { wit: "label", js: "label", ty: { k: "option", inner: { k: "string" } }, optional: true },
  ],
};
const SCOPE_CHILD_ARGS_DESC = {
  k: "record",
  fields: [{ wit: "label", js: "label", ty: { k: "string" }, optional: false }],
};
const SCOPE_BIND_REG_ARGS_DESC = {
  k: "record",
  fields: [{ wit: "registration", js: "registration", ty: { k: "u64" }, optional: false }],
};

const HOOK_MODE_DESC = {
  k: "enum",
  open: false,
  cases: ["observe", "transform", "gate", "collect"],
};
const FAIL_POLICY_DESC = {
  k: "enum",
  open: false,
  cases: ["open", "closed"],
};
const DECISION_DESC = {
  k: "enum",
  open: false,
  cases: ["allow", "ask", "defer", "deny"],
};
const HOOK_POINT_DESC = {
  k: "record",
  fields: [
    { wit: "id", js: "id", ty: { k: "string" }, optional: false },
    { wit: "mode", js: "mode", ty: HOOK_MODE_DESC, optional: false },
    { wit: "payload-type", js: "payloadType", ty: { k: "string" }, optional: false },
    { wit: "matcher-field", js: "matcherField", ty: { k: "option", inner: { k: "string" } }, optional: true },
    { wit: "timeout-ms", js: "timeoutMs", ty: { k: "option", inner: { k: "u64" } }, optional: true },
    { wit: "fail", js: "fail", ty: FAIL_POLICY_DESC, optional: false },
    { wit: "aliases", js: "aliases", ty: { k: "list", elem: { k: "string" } }, optional: false },
    { wit: "doc", js: "doc", ty: { k: "string" }, optional: false },
  ],
};
const SUBSCRIPTION_DESC = {
  k: "record",
  fields: [
    { wit: "point", js: "point", ty: { k: "string" }, optional: false },
    { wit: "handler", js: "handler", ty: { k: "string" }, optional: false },
    { wit: "matcher", js: "matcher", ty: { k: "option", inner: { k: "string" } }, optional: true },
    { wit: "filter", js: "filter", ty: KV_LIST_DESC, optional: false },
    { wit: "priority", js: "priority", ty: { k: "s32" }, optional: false },
    { wit: "timeout-ms", js: "timeoutMs", ty: { k: "option", inner: { k: "u64" } }, optional: true },
  ],
};
const SUBSCRIPTION_INFO_DESC = {
  k: "record",
  fields: [
    { wit: "id", js: "id", ty: { k: "u64" }, optional: false },
    { wit: "subscriber", js: "subscriber", ty: { k: "string" }, optional: false },
    { wit: "sub", js: "sub", ty: SUBSCRIPTION_DESC, optional: false },
    { wit: "dormant", js: "dormant", ty: { k: "bool" }, optional: false },
  ],
};
const CONTRIBUTION_INFO_DESC = {
  k: "record",
  fields: [
    { wit: "id", js: "id", ty: { k: "u64" }, optional: false },
    { wit: "owner", js: "owner", ty: { k: "string" }, optional: false },
    { wit: "point", js: "point", ty: { k: "string" }, optional: false },
    { wit: "descriptor", js: "descriptor", ty: { k: "bytes" }, optional: false },
  ],
};
const FIRE_CONTEXT_DESC = {
  k: "record",
  fields: [
    { wit: "attrs", js: "attrs", ty: KV_LIST_DESC, optional: false },
    { wit: "await-observers", js: "awaitObservers", ty: { k: "bool" }, optional: false },
  ],
};
const DECISION_OUTCOME_DESC = {
  k: "record",
  fields: [
    { wit: "kind", js: "kind", ty: DECISION_DESC, optional: false },
    { wit: "reason", js: "reason", ty: { k: "option", inner: { k: "string" } }, optional: true },
  ],
};
const HOOK_OUTCOME_DESC = {
  k: "record",
  fields: [
    { wit: "decision", js: "decision", ty: { k: "option", inner: DECISION_OUTCOME_DESC }, optional: true },
    { wit: "replace", js: "replace", ty: { k: "option", inner: { k: "bytes" } }, optional: true },
    { wit: "patch", js: "patch", ty: { k: "option", inner: { k: "string" } }, optional: true },
    { wit: "updated-input", js: "updatedInput", ty: { k: "option", inner: { k: "bytes" } }, optional: true },
    { wit: "context", js: "context", ty: { k: "list", elem: { k: "bytes" } }, optional: false },
    { wit: "halt", js: "halt", ty: { k: "option", inner: { k: "string" } }, optional: true },
    { wit: "message", js: "message", ty: { k: "option", inner: { k: "string" } }, optional: true },
  ],
};
const HOOK_OUTCOME_RESULT_DESC = {
  k: "result",
  ok: HOOK_OUTCOME_DESC,
  err: KERNEL_ERROR_DESC,
};
const EXT_EVENT_DESC = {
  k: "variant",
  open: true,
  cases: [
    { wit: "point-declared", js: "pointDeclared", ty: HOOK_POINT_DESC },
    { wit: "point-removed", js: "pointRemoved", ty: { k: "string" } },
    { wit: "subscribed", js: "subscribed", ty: { k: "tuple", items: [{ k: "u64" }, { k: "string" }] } },
    { wit: "unsubscribed", js: "unsubscribed", ty: { k: "u64" } },
    { wit: "contributed", js: "contributed", ty: { k: "tuple", items: [{ k: "u64" }, { k: "string" }] } },
    { wit: "withdrawn", js: "withdrawn", ty: { k: "u64" } },
  ],
};
const DECLARE_POINT_ARGS_DESC = {
  k: "record",
  fields: [
    { wit: "p", js: "p", ty: HOOK_POINT_DESC, optional: false },
    { wit: "s", js: "s", ty: OPT_BORROW_SCOPE_DESC, optional: true },
  ],
};
const SUBSCRIBE_ARGS_DESC = {
  k: "record",
  fields: [
    { wit: "sub", js: "sub", ty: SUBSCRIPTION_DESC, optional: false },
    { wit: "s", js: "s", ty: OPT_BORROW_SCOPE_DESC, optional: true },
  ],
};
const ID_ARGS_DESC = {
  k: "record",
  fields: [{ wit: "id", js: "id", ty: { k: "u64" }, optional: false }],
};
const FIRE_ARGS_DESC = {
  k: "record",
  fields: [
    { wit: "point", js: "point", ty: { k: "string" }, optional: false },
    { wit: "payload", js: "payload", ty: { k: "bytes" }, optional: false },
    { wit: "ctx", js: "ctx", ty: FIRE_CONTEXT_DESC, optional: false },
  ],
};
const DECLARE_EXT_POINT_ARGS_DESC = {
  k: "record",
  fields: [
    { wit: "id", js: "id", ty: { k: "string" }, optional: false },
    { wit: "schema", js: "schema", ty: { k: "option", inner: { k: "string" } }, optional: true },
    { wit: "doc", js: "doc", ty: { k: "string" }, optional: false },
    { wit: "s", js: "s", ty: OPT_BORROW_SCOPE_DESC, optional: true },
  ],
};
const CONTRIBUTE_ARGS_DESC = {
  k: "record",
  fields: [
    { wit: "point", js: "point", ty: { k: "string" }, optional: false },
    { wit: "descriptor", js: "descriptor", ty: { k: "bytes" }, optional: false },
    { wit: "s", js: "s", ty: OPT_BORROW_SCOPE_DESC, optional: true },
  ],
};
const OPT_PREFIX_ARGS_DESC = {
  k: "record",
  fields: [
    { wit: "prefix", js: "prefix", ty: { k: "option", inner: { k: "string" } }, optional: true },
  ],
};
const POINT_ARGS_DESC = {
  k: "record",
  fields: [{ wit: "point", js: "point", ty: { k: "string" }, optional: false }],
};
const HOOK_HANDLE_ARGS_DESC = {
  k: "record",
  fields: [
    { wit: "point", js: "point", ty: { k: "string" }, optional: false },
    { wit: "handler", js: "handler", ty: { k: "string" }, optional: false },
    { wit: "payload", js: "payload", ty: { k: "bytes" }, optional: false },
    { wit: "ctx", js: "ctx", ty: FIRE_CONTEXT_DESC, optional: false },
  ],
};
const HOOK_POINT_LIST_DESC = { k: "list", elem: HOOK_POINT_DESC };
const SUBSCRIPTION_INFO_LIST_DESC = { k: "list", elem: SUBSCRIPTION_INFO_DESC };
const CONTRIBUTION_INFO_LIST_DESC = { k: "list", elem: CONTRIBUTION_INFO_DESC };

const TEXT_ENCODER = new TextEncoder();

function kernelErrorToZpfError(errObj, fallbackMsg) {
  const obj = errObj && typeof errObj === "object" ? errObj : {};
  return new ZpfError(Number(obj.code ?? ErrorCode.INTERNAL), String(obj.message ?? fallbackMsg), {
    retryable: Boolean(obj.retryable),
    details: obj.details instanceof Uint8Array ? obj.details : null,
  });
}

function unwrapUnitResult(bytes, fallbackMsg) {
  const res = decodeCborValue(UNIT_RESULT_DESC, bytes);
  if (res.tag === "ok") return;
  throw kernelErrorToZpfError(res.val, fallbackMsg);
}

function unwrapU64Result(bytes, fallbackMsg) {
  const res = decodeCborValue(U64_RESULT_DESC, bytes);
  if (res.tag === "ok") return BigInt(res.val);
  throw kernelErrorToZpfError(res.val, fallbackMsg);
}

function toKvPairs(input) {
  if (!input) return [];
  if (Array.isArray(input)) {
    return input.map((item) => {
      if (Array.isArray(item) && item.length >= 2) {
        return { key: String(item[0]), value: String(item[1]) };
      }
      if (item && typeof item === "object" && "key" in item && "value" in item) {
        return { key: String(item.key), value: String(item.value) };
      }
      throw new TypeError("键值对列表元素必须是 [key, value] 或 { key, value }");
    });
  }
  if (typeof input === "object") {
    return Object.entries(input).map(([k, v]) => ({ key: String(k), value: String(v) }));
  }
  throw new TypeError("键值对参数必须是对象或数组");
}

function toBytesArg(val, fieldName) {
  if (val === null || val === undefined) {
    return new Uint8Array(0);
  }
  if (val instanceof Uint8Array) {
    return val;
  }
  if (ArrayBuffer.isView(val)) {
    return new Uint8Array(val.buffer, val.byteOffset, val.byteLength);
  }
  if (typeof val === "string") {
    return TEXT_ENCODER.encode(val);
  }
  throw new TypeError(`${fieldName} 必须是 Uint8Array 或字符串`);
}

function normalizeOptionalU64(val) {
  if (val === null || val === undefined) return null;
  if (typeof val === "bigint") return val;
  if (typeof val === "number" && Number.isInteger(val) && val >= 0) return BigInt(val);
  throw new TypeError("超时时间必须是非负整数或 null");
}

const VALID_DECISIONS = new Set(["allow", "ask", "defer", "deny"]);

function normalizeHookOutcome(raw) {
  if (raw === null || raw === undefined) {
    return {
      decision: null,
      replace: null,
      patch: null,
      updatedInput: null,
      context: [],
      halt: null,
      message: null,
    };
  }
  if (typeof raw !== "object" || Array.isArray(raw)) {
    throw ZpfError.invalidArgument("Hook 处理器返回值必须是对象或空");
  }
  let decision = null;
  if (raw.decision !== null && raw.decision !== undefined) {
    if (typeof raw.decision !== "object" || Array.isArray(raw.decision)) {
      throw ZpfError.invalidArgument("HookOutcome.decision 必须是对象");
    }
    const kind = String(raw.decision.kind);
    if (!VALID_DECISIONS.has(kind)) {
      throw ZpfError.invalidArgument(`未知的 decision.kind: ${kind}（支持 allow、ask、defer、deny）`);
    }
    decision = {
      kind,
      reason: raw.decision.reason !== undefined && raw.decision.reason !== null ? String(raw.decision.reason) : null,
    };
  }
  const replaceRaw = raw.replace;
  const updatedRaw = raw.updatedInput ?? raw.updated_input;
  const contextRaw = raw.context ?? [];
  if (!Array.isArray(contextRaw)) {
    throw ZpfError.invalidArgument("HookOutcome.context 必须是字节数组列表");
  }
  return {
    decision,
    replace: replaceRaw !== null && replaceRaw !== undefined ? toBytesArg(replaceRaw, "HookOutcome.replace") : null,
    patch: raw.patch !== null && raw.patch !== undefined ? String(raw.patch) : null,
    updatedInput:
      updatedRaw !== null && updatedRaw !== undefined
        ? toBytesArg(updatedRaw, "HookOutcome.updatedInput")
        : null,
    context: contextRaw.map((c, idx) => toBytesArg(c, `HookOutcome.context[${idx}]`)),
    halt: raw.halt !== null && raw.halt !== undefined ? String(raw.halt) : null,
    message: raw.message !== null && raw.message !== undefined ? String(raw.message) : null,
  };
}

function encodeWithOptionalScope(desc, argsObj, scope) {
  const wireHandles = [];
  const handleSink = (val, isBorrow, _resource, path) => {
    if (!isBorrow) {
      throw ZpfError.invalidArgument(`${path}: 作用域参数仅允许借用传递`);
    }
    const handle = val instanceof KernelScope ? val._requireHandle() : val instanceof Handle ? val : null;
    if (!handle) {
      throw new TypeError(`${path}: scope 参数必须是有效的 KernelScope 实例`);
    }
    const idx = wireHandles.length;
    wireHandles.push(handle.id | BORROW_FLAG);
    return idx;
  };
  const payload = encodeCborValue(desc, { ...argsObj, s: scope ?? null }, handleSink);
  return { payload, wireHandles };
}

function decodeScopeFromReply(ctx, reply) {
  return decodeCborValue(OWN_SCOPE_DESC, reply.payload, (idx, wrap, path) => {
    if (idx < 0 || idx >= reply.handles.length) {
      throw ZpfError.internal(`${path}: 作用域句柄下标 ${idx} 超出应答句柄数量 ${reply.handles.length}`);
    }
    return wrap(ctx, reply.handles[idx]);
  });
}

/**
 * 内核层级效应作用域（对应 `zpf:kernel/scope@2.0.0.scope`）。
 * 调用 `dispose()` 释放底层句柄触发内核 `$release`，按 LIFO 递归回收本作用域及全部子作用域资源。
 */
export class KernelScope {
  constructor(ctx, handle) {
    this.#ctx = ctx;
    this.#handle = handle;
    this.#disposed = false;
    this.#localCleanups = [];
    this.#detachFromParent = null;
  }
  #ctx;
  #handle;
  #disposed;
  #localCleanups;
  #detachFromParent;

  _requireHandle() {
    if (this.#disposed || !this.#handle) {
      throw ZpfError.unavailable("KernelScope 已被释放");
    }
    return this.#handle;
  }

  _setDetachFromParent(fn) {
    this.#detachFromParent = typeof fn === "function" ? fn : null;
  }

  /** 注册仅作用于本地状态的清理回调；返回幂等摘除句柄（不会触发执行）。 */
  _addLocalCleanup(fn) {
    if (typeof fn !== "function") {
      throw new TypeError("KernelScope._addLocalCleanup 需要传入清理函数");
    }
    if (this.#disposed) {
      try {
        const ret = fn();
        if (ret && typeof ret.then === "function") {
          void Promise.resolve(ret).catch(() => {});
        }
      } catch {
        // 已释放作用域上的兜底本地清理不抛错
      }
      return () => {};
    }
    const entry = { fn };
    this.#localCleanups.push(entry);
    return () => {
      const idx = this.#localCleanups.indexOf(entry);
      if (idx >= 0) {
        this.#localCleanups.splice(idx, 1);
      }
    };
  }

  async _runLocalCleanups() {
    const list = this.#localCleanups.splice(0).reverse();
    for (const entry of list) {
      try {
        await entry.fn();
      } catch {
        // 单条本地清理异常不阻塞后续级联清理
      }
    }
  }

  async _cascadeDisposeLocal() {
    this.#disposed = true;
    const detach = this.#detachFromParent;
    this.#detachFromParent = null;
    if (detach) detach();
    const h = this.#handle;
    this.#handle = null;
    try {
      if (h) {
        try {
          await h.release();
        } catch {
          // 父作用域可能已先行回收该子句柄，忽略已失效错误以免阻断后续清理
        }
      }
    } finally {
      await this._runLocalCleanups();
    }
  }

  handle() {
    return this.#disposed ? null : this.#handle;
  }

  service() {
    return this._requireHandle().service();
  }

  /** 在当前作用域下创建一个嵌套子作用域。 */
  async child(label) {
    const h = this._requireHandle();
    const rep = await this.#ctx.invoke(
      h.service(),
      "scope.child",
      encodeCborValue(SCOPE_CHILD_ARGS_DESC, { label: String(label) }),
      Codec.CBOR,
    );
    const childScope = decodeScopeFromReply(this.#ctx, rep);
    const detach = this._addLocalCleanup(() => childScope._cascadeDisposeLocal());
    childScope._setDetachFromParent(detach);
    return childScope;
  }

  /** 查询当前作用域全局唯一 ID。 */
  async id() {
    const h = this._requireHandle();
    const rep = await this.#ctx.invoke(
      h.service(),
      "scope.id",
      encodeCborValue(EMPTY_REC_DESC, {}),
      Codec.CBOR,
    );
    return BigInt(decodeCborValue({ k: "u64" }, rep.payload));
  }

  /** 查询当前作用域标签。 */
  async label() {
    const h = this._requireHandle();
    const rep = await this.#ctx.invoke(
      h.service(),
      "scope.label",
      encodeCborValue(EMPTY_REC_DESC, {}),
      Codec.CBOR,
    );
    return decodeCborValue({ k: "string" }, rep.payload);
  }

  /** 将本实例已注册的能力编号绑定到当前作用域，作用域释放时自动 unregister。 */
  async bindRegistration(regId) {
    const h = this._requireHandle();
    const rep = await this.#ctx.invoke(
      h.service(),
      "scope.bind-registration",
      encodeCborValue(SCOPE_BIND_REG_ARGS_DESC, { registration: BigInt(regId) }),
      Codec.CBOR,
    );
    unwrapUnitResult(rep.payload, "scope.bind-registration 失败");
  }

  /** 幂等释放作用域句柄，触发内核按 LIFO 递归回收整棵子树并级联执行本地清理。 */
  async dispose() {
    if (this.#disposed) return;
    this.#disposed = true;
    const detach = this.#detachFromParent;
    this.#detachFromParent = null;
    if (detach) detach();
    const h = this.#handle;
    this.#handle = null;
    try {
      if (h) {
        await h.release();
      }
    } finally {
      await this._runLocalCleanups();
    }
  }
}
const LOOKUP_ARGS_DESC = {
  k: "record",
  fields: [
    { wit: "interface-req", js: "interfaceReq", ty: { k: "string" }, optional: false },
    { wit: "selector", js: "selector", ty: { k: "option", inner: { k: "string" } }, optional: true },
  ],
};
const CAP_INFO_DESC = {
  k: "record",
  fields: [
    { wit: "interface-id", js: "interfaceId", ty: { k: "string" }, optional: false },
    { wit: "provider", js: "provider", ty: { k: "string" }, optional: false },
    {
      wit: "attributes",
      js: "attributes",
      ty: {
        k: "list",
        elem: {
          k: "record",
          fields: [
            { wit: "key", js: "key", ty: { k: "string" }, optional: false },
            { wit: "value", js: "value", ty: { k: "string" }, optional: false },
          ],
        },
      },
      optional: false,
    },
  ],
};
const SNAPSHOT_DESC = {
  k: "record",
  fields: [
    { wit: "version", js: "version", ty: { k: "u64" }, optional: false },
    { wit: "members", js: "members", ty: { k: "list", elem: CAP_INFO_DESC }, optional: false },
  ],
};
const CAP_EVENT_DESC = {
  k: "variant",
  open: false,
  cases: [
    { wit: "added", js: "added", ty: CAP_INFO_DESC },
    { wit: "removed", js: "removed", ty: CAP_INFO_DESC },
  ],
};

function toAttrMap(attrList) {
  const attrs = Object.create(null);
  if (Array.isArray(attrList)) {
    for (const kv of attrList) {
      if (kv && typeof kv === "object") {
        attrs[String(kv.key)] = String(kv.value);
      }
    }
  }
  return attrs;
}

export class LiveServiceSet {
  constructor(ctx, handle) {
    this.#ctx = ctx;
    this.#handle = handle;
  }
  #ctx;
  #handle;

  service() {
    return this.#handle.service();
  }

  async version() {
    const rep = await this.#ctx.invoke(
      this.#handle.service(),
      "version",
      encodeCborValue(EMPTY_REC_DESC, {}),
      Codec.CBOR,
    );
    return BigInt(decodeCborValue({ k: "u64" }, rep.payload));
  }

  async snapshot() {
    const rep = await this.#ctx.invoke(
      this.#handle.service(),
      "snapshot",
      encodeCborValue(EMPTY_REC_DESC, {}),
      Codec.CBOR,
    );
    const decoded = decodeCborValue(SNAPSHOT_DESC, rep.payload);
    const members = decoded.members.map((m, idx) => ({
      info: {
        interfaceId: m.interfaceId,
        provider: m.provider,
        attributes: toAttrMap(m.attributes),
      },
      handle: rep.handles[idx],
    }));
    return {
      version: BigInt(decoded.version),
      members,
    };
  }

  async *watch(opts = {}) {
    const session = await this.#ctx.openStream(
      this.#handle.service(),
      "watch",
      encodeCborValue(EMPTY_REC_DESC, {}),
      Codec.CBOR,
      { ...opts, noDeadline: true },
    );
    for (;;) {
      const frame = await session.recvFrame();
      if (frame.kind === "end") break;
      if (frame.kind === "failed") throw frame.error;
      const ev = decodeCborValue(CAP_EVENT_DESC, frame.data);
      if (ev.tag === "added" || ev.tag === "removed") {
        yield {
          kind: ev.tag,
          info: {
            interfaceId: ev.val.interfaceId,
            provider: ev.val.provider,
            attributes: toAttrMap(ev.val.attributes),
          },
        };
      }
    }
  }

  async release() {
    await this.#handle.release();
  }
}

function unflattenOrigin(flatList) {
  const entries = [];
  if (!Array.isArray(flatList)) return entries;
  for (let i = 0; i + 2 < flatList.length; i += 3) {
    entries.push({
      name: String(flatList[i]),
      version: String(flatList[i + 1]),
      publisher: String(flatList[i + 2]),
    });
  }
  return entries;
}

/**
 * 声明式作用域资源回收器：按 LIFO 逆序执行清理函数，单条异常不阻塞后续资源回收。
 */
export class EffectScope {
  #disposers = [];
  #disposed = false;

  /**
   * 登记一条清理函数，返回幂等取消句柄；调用句柄时会立即执行该清理并移出作用域。
   * @param {() => void | Promise<void>} disposeFn
   * @returns {() => void}
   */
  add(disposeFn) {
    if (typeof disposeFn !== "function") {
      throw new TypeError("EffectScope.add 需要传入清理函数");
    }
    if (this.#disposed) {
      void Promise.resolve().then(() => disposeFn()).catch(() => {});
      return () => {};
    }
    const entry = { fn: disposeFn };
    this.#disposers.push(entry);
    return () => {
      if (this.#disposed) return;
      const idx = this.#disposers.indexOf(entry);
      if (idx < 0) return;
      this.#disposers.splice(idx, 1);
      try {
        const ret = entry.fn();
        if (ret && typeof ret.then === "function") {
          void Promise.resolve(ret).catch(() => {});
        }
      } catch {
        // 单项取消时捕获同步异常，避免中断调用方流程
      }
    };
  }

  /**
   * 按 LIFO 逆序执行作用域内所有清理函数（幂等，单条异常不阻塞后续清理）。
   * @returns {Promise<void>}
   */
  async dispose() {
    if (this.#disposed) return;
    this.#disposed = true;
    const list = this.#disposers.splice(0).reverse();
    for (const entry of list) {
      try {
        await entry.fn();
      } catch {
        // 单条清理异常不阻塞其余资源回收
      }
    }
  }
}

export class HostContext {
  constructor(conn, pluginId) {
    this.#conn = conn;
    this.#pluginId = pluginId;
    this.#config = new Uint8Array(0);
    this.#objectTable = new ObjectTable();
    this.#boundServers = [];
    this.#scope = new EffectScope();
    this.#hookHandlers = new Map();
    this.#explicitHookHandlers = new Map();
    this.#hookSubscriptions = new Map();
    this.#nextHookSeq = 0;
  }
  #conn;
  #pluginId;
  #config;
  #objectTable;
  #boundServers;
  #scope;
  #hookHandlers;
  #explicitHookHandlers;
  #hookSubscriptions;
  #nextHookSeq;

  _setConfig(bytes) {
    this.#config = bytes;
  }

  _setPluginId(id) {
    this.#pluginId = String(id);
  }

  _boundServers() {
    return this.#boundServers;
  }

  pluginId() {
    return this.#pluginId;
  }

  config() {
    return this.#config;
  }

  configText() {
    return new TextDecoder().decode(this.#config);
  }

  objectTable() {
    return this.#objectTable;
  }

  currentCallScope() {
    return CALL_SCOPE_ALS.getStore() ?? null;
  }

  /**
   * 支持两种注册形式：
   * 1. `await ctx.register(implementProvider({ ... }), { vendor: "openai" })`
   * 2. `await ctx.register("demo.echo/echo@1.0.0", { ... })`
   */
  async #registerInternal(interfaceOrBound, attributes = {}) {
    let interfaceId;
    let mergedAttrs = {};
    let server = null;
    if (
      interfaceOrBound &&
      typeof interfaceOrBound === "object" &&
      interfaceOrBound.__zpfBoundService === true
    ) {
      server = contractNs.createServer(this, interfaceOrBound.spec, interfaceOrBound.impl);
      this.#boundServers.push(server);
      interfaceId = interfaceOrBound.spec.interfaceId;
      Object.assign(mergedAttrs, interfaceOrBound.spec.attributes);
    } else if (typeof interfaceOrBound === "string") {
      interfaceId = interfaceOrBound;
    } else {
      throw ZpfError.invalidArgument("register 第一个参数必须是接口标识字符串或 implementXxx 返回值");
    }

    if (Array.isArray(attributes)) {
      for (const [k, v] of attributes) mergedAttrs[String(k)] = String(v);
    } else if (attributes && typeof attributes === "object") {
      for (const [k, v] of Object.entries(attributes)) mergedAttrs[String(k)] = String(v);
    }

    const attrPairs = Object.entries(mergedAttrs);
    try {
      const res = await this.#conn.request(ZppMethod.HOST_REGISTER, {
        interface: interfaceId,
        attributes: attrPairs,
      });
      return { regId: BigInt(res.registration), server };
    } catch (err) {
      if (server !== null) {
        const idx = this.#boundServers.indexOf(server);
        if (idx >= 0) this.#boundServers.splice(idx, 1);
      }
      throw err;
    }
  }

  async register(interfaceOrBound, attributes = {}) {
    const { regId } = await this.#registerInternal(interfaceOrBound, attributes);
    return regId;
  }

  async unregister(registration) {
    await this.#conn.request(ZppMethod.HOST_UNREGISTER, {
      registration: BigInt(registration),
    });
  }

  async registerAnonymous(token) {
    const res = await this.#conn.request(ZppMethod.HOST_REGISTER_ANONYMOUS, {
      token: BigInt(token),
    });
    return new Handle(this, BigInt(res.handle), true);
  }

  async lookupOne(interfaceReq, selector = "", mode = "rebindable") {
    const modeNum = mode === "sticky" || mode === 1 ? 1 : 0;
    const params = {
      interface_req: interfaceReq,
      mode: modeNum,
    };
    if (selector && selector.length > 0) {
      params.selector = selector;
    }
    const res = await this.#conn.request(ZppMethod.HOST_LOOKUP_ONE, params);
    return new ServiceRef(BigInt(res.handle));
  }

  async lookupAll(interfaceReq, selector = "") {
    const params = { interface_req: interfaceReq };
    if (selector && selector.length > 0) {
      params.selector = selector;
    }
    const res = await this.#conn.request(ZppMethod.HOST_LOOKUP_ALL, params);
    return (res.handles ?? []).map((h) => new ServiceRef(BigInt(h)));
  }

  /**
   * 通过内置 `zpf.kernel/registry@^1` 查找动态活集合（01 章第 4.3 节）。
   */
  async lookupLiveSet(interfaceReq, selector = "") {
    const regRef = await this.lookupOne("zpf.kernel/registry@^1", "", "rebindable");
    try {
      const args = {
        interfaceReq: String(interfaceReq),
        selector: selector && selector.length > 0 ? String(selector) : null,
      };
      const rep = await this.invoke(
        regRef,
        "lookup-all",
        encodeCborValue(LOOKUP_ARGS_DESC, args),
        Codec.CBOR,
      );
      const decoded = decodeCborValue(U64_RESULT_DESC, rep.payload);
      if (decoded.tag === "ok") {
        return new LiveServiceSet(this, new Handle(this, BigInt(decoded.val), true));
      }
      const errObj = decoded.val ?? {};
      throw new ZpfError(
        Number(errObj.code ?? ErrorCode.INTERNAL),
        String(errObj.message ?? "lookup-all 失败"),
        Boolean(errObj.retryable),
      );
    } finally {
      await this.releaseQuietly(regRef.id);
    }
  }

  /**
   * 异步等待指定 Sticky ServiceRef 或匿名能力对象 Handle 的提供者离开（M-13）。
   */
  async waitHandleInvalidated(serviceOrHandle, opts = {}) {
    const id =
      serviceOrHandle instanceof Handle || serviceOrHandle instanceof ServiceRef
        ? serviceOrHandle.id
        : BigInt(serviceOrHandle);
    const regRef = await this.lookupOne("zpf.kernel/registry@^1", "", "rebindable");
    try {
      const stream = await this.openStreamRaw(
        regRef,
        "watch-handle",
        encodeCborValue(EMPTY_REC_DESC, {}),
        Codec.CBOR,
        { ...opts, noDeadline: true },
        [id | BORROW_FLAG],
      );
      const frame = await stream.recvFrame();
      if (frame.kind === "failed") {
        throw frame.error;
      }
    } finally {
      await this.releaseQuietly(regRef.id);
    }
  }

  async release(serviceRef) {
    const id = serviceRef instanceof ServiceRef ? serviceRef.id : BigInt(serviceRef);
    await this.#conn.request(ZppMethod.HOST_RELEASE, { handle: id });
  }

  async releaseQuietly(handleId) {
    try {
      await this.#conn.request(ZppMethod.HOST_RELEASE, { handle: BigInt(handleId) });
    } catch {
      // ignore
    }
  }

  log(level, message) {
    void this.#conn
      .notify(ZppMethod.HOST_LOG, {
        level: Number(level),
        message: String(message),
      })
      .catch(() => {});
  }

  #buildOutboundMeta(opts = {}) {
    const scope = CALL_SCOPE_ALS.getStore();
    const origin = scope ? scope.originFlat : [];
    const traceparent = opts.traceparent ?? scope?.traceparent ?? undefined;

    let inboundRemainingMs = null;
    if (scope?.deadlineAtMs !== null && scope?.deadlineAtMs !== undefined) {
      const rem = Math.max(1, Math.floor(scope.deadlineAtMs - performance.now()));
      inboundRemainingMs = BigInt(rem);
    }

    let explicitMs = null;
    if (opts.deadlineMs !== undefined && opts.deadlineMs !== null) {
      explicitMs = BigInt(Math.max(1, Math.floor(Number(opts.deadlineMs))));
    } else if (opts.timeoutMs !== undefined && opts.timeoutMs !== null) {
      explicitMs = BigInt(Math.max(1, Math.floor(Number(opts.timeoutMs))));
    }

    let deadlineField = undefined;
    if (inboundRemainingMs !== null && explicitMs !== null) {
      deadlineField = inboundRemainingMs < explicitMs ? inboundRemainingMs : explicitMs;
    } else if (inboundRemainingMs !== null) {
      deadlineField = inboundRemainingMs;
    } else if (explicitMs !== null) {
      deadlineField = explicitMs;
    } else if (opts.noDeadline) {
      deadlineField = DEADLINE_NONE;
    }

    const headers = [];
    if (opts.headers) {
      if (Array.isArray(opts.headers)) {
        for (const [k, v] of opts.headers) headers.push([String(k), String(v)]);
      } else {
        for (const [k, v] of Object.entries(opts.headers)) headers.push([String(k), String(v)]);
      }
    }

    const meta = {
      caller: "",
      origin,
      headers,
    };
    if (traceparent) meta.traceparent = traceparent;
    if (deadlineField !== undefined) meta.deadline_ms = deadlineField;

    // 组合入站取消信号与显式取消信号
    let signal = opts.signal ?? scope?.signal ?? undefined;
    if (opts.signal && scope?.signal) {
      signal = AbortSignal.any([opts.signal, scope.signal]);
    }
    return { meta, signal };
  }

  async invoke(service, method, payload, codec = Codec.CBOR, opts = {}) {
    return await this.invokeRaw(service, method, payload, codec, opts, []);
  }

  async invokeRaw(service, method, payload, codec = Codec.CBOR, opts = {}, wireHandles = []) {
    const target = service instanceof ServiceRef ? service.id : BigInt(service);
    const callId = this.#conn.allocCallId();
    const { meta, signal } = this.#buildOutboundMeta(opts);
    const res = await this.#conn.request(
      ZppMethod.HOST_INVOKE,
      {
        target,
        call_id: callId,
        method,
        payload: payload instanceof Uint8Array ? payload : new Uint8Array(payload),
        codec,
        handles: wireHandles,
        meta,
      },
      { signal, callId },
    );
    const replyHandles = (res.handles ?? []).map((h) => new Handle(this, BigInt(h), true));
    return {
      payload: ensureBytes(res.payload),
      codec: Number(res.codec ?? codec),
      handles: replyHandles,
    };
  }

  async openStream(service, method, payload, codec = Codec.CBOR, opts = {}) {
    return await this.openStreamRaw(service, method, payload, codec, opts, []);
  }

  async openStreamRaw(service, method, payload, codec = Codec.CBOR, opts = {}, wireHandles = []) {
    const target = service instanceof ServiceRef ? service.id : BigInt(service);
    const callId = this.#conn.allocCallId();
    const sid = this.#conn.allocSid();
    const { meta, signal } = this.#buildOutboundMeta(opts);

    // 必须先登记 sid 会话，防止对端在 stream/open 应答返回前立即推送首帧
    const streamSession = new ZppStreamSession(
      this.#conn,
      sid,
      0,
      this.#conn.maxFrameSize,
      this.#conn.initialCredit,
    );
    this.#conn.streams.set(sid, streamSession);

    try {
      const res = await this.#conn.request(
        ZppMethod.STREAM_OPEN,
        {
          target,
          call_id: callId,
          sid,
          object_id: 0n,
          method,
          payload: payload instanceof Uint8Array ? payload : new Uint8Array(payload),
          codec,
          handles: wireHandles,
          meta,
          initial_credit: this.#conn.initialCredit,
          max_frame_size: this.#conn.maxFrameSize,
        },
        { signal, callId },
      );
      streamSession.maxFrameSize = Number(res.max_frame_size ?? this.#conn.maxFrameSize);
      streamSession.onGrant(Number(res.initial_credit ?? 0));
      return streamSession;
    } catch (err) {
      this.#conn.streams.delete(sid);
      throw err;
    }
  }

  /**
   * 向当前插件会话的作用域登记一条副作用清理函数，返回幂等取消句柄。
   * @param {() => void | Promise<void>} disposeFn
   * @returns {() => void}
   */
  effect(disposeFn) {
    return this.#scope.add(disposeFn);
  }

  /**
   * 注册随插件作用域自动回收的周期定时器，返回幂等取消句柄。
   * 同步抛错或返回的 Rejected Promise 会被内部捕获，避免中断宿主进程。
   * @param {number} intervalMs
   * @param {() => void | Promise<void>} fn
   * @returns {() => void}
   */
  timer(intervalMs, fn) {
    if (typeof fn !== "function") {
      throw new TypeError("HostContext.timer 需要传入回调函数");
    }
    const id = setInterval(() => {
      try {
        const ret = fn();
        if (ret && typeof ret.then === "function") {
          ret.catch(() => {});
        }
      } catch {
        // 定时回调异常不阻塞后续周期或引发未捕获异常
      }
    }, intervalMs);
    return this.effect(() => clearInterval(id));
  }

  /**
   * 通过内置 `zpf.kernel/scope@^2` 在本插件根作用域下创建层级效应作用域。
   * @param {string | null} [label]
   * @returns {Promise<KernelScope>}
   */
  async createScope(label = null) {
    const scopeSvc = await this.lookupOne(SCOPE_INTERFACE_REQ, "", "rebindable");
    try {
      const rep = await this.invoke(
        scopeSvc,
        "root",
        encodeCborValue(SCOPE_ROOT_ARGS_DESC, {
          label: label !== undefined && label !== null ? String(label) : null,
        }),
        Codec.CBOR,
      );
      return decodeScopeFromReply(this, rep);
    } finally {
      await this.releaseQuietly(scopeSvc.id);
    }
  }

  /**
   * 注册能力并将其绑定到指定 KernelScope；若绑定失败则立即按精确对象引用移除 bound server 并 unregister 回滚。
   * @param {KernelScope} scope
   * @param {string | any} interfaceOrBound
   * @param {Record<string, string> | Array<[string, string]>} [attributes]
   * @returns {Promise<bigint>}
   */
  async registerScoped(scope, interfaceOrBound, attributes = {}) {
    if (!(scope instanceof KernelScope)) {
      throw new TypeError("registerScoped 第一个参数必须是 KernelScope 实例");
    }
    const { regId, server } = await this.#registerInternal(interfaceOrBound, attributes);
    try {
      await scope.bindRegistration(regId);
      return regId;
    } catch (err) {
      if (server !== null) {
        const idx = this.#boundServers.indexOf(server);
        if (idx >= 0) this.#boundServers.splice(idx, 1);
      }
      await this.unregister(regId).catch(() => {});
      throw err;
    }
  }

  async #invokeExt(method, payload, opts = {}, wireHandles = []) {
    const extSvc = await this.lookupOne(EXT_INTERFACE_REQ, "", "rebindable");
    try {
      return await this.invokeRaw(extSvc, method, payload, Codec.CBOR, opts, wireHandles);
    } finally {
      await this.releaseQuietly(extSvc.id);
    }
  }

  /**
   * 向内核 `zpf.kernel/ext@^2` 声明一个 Hook 点。
   */
  async declareHookPoint(spec, opts = {}) {
    if (!spec || typeof spec !== "object" || typeof spec.id !== "string" || spec.id.length === 0) {
      throw new TypeError("declareHookPoint 需要包含有效 id 的 HookPointSpec 对象");
    }
    const scope = opts?.scope ?? spec.scope ?? null;
    const pointRecord = {
      id: spec.id,
      mode: String(spec.mode ?? "observe"),
      payloadType: String(spec.payloadType ?? spec.payload_type ?? ""),
      matcherField:
        spec.matcherField !== undefined
          ? spec.matcherField
          : spec.matcher_field !== undefined
            ? spec.matcher_field
            : null,
      timeoutMs: normalizeOptionalU64(spec.timeoutMs ?? spec.timeout_ms ?? null),
      fail: String(spec.fail ?? "open"),
      aliases: Array.isArray(spec.aliases) ? spec.aliases.map(String) : [],
      doc: String(spec.doc ?? ""),
    };
    const { payload, wireHandles } = encodeWithOptionalScope(
      DECLARE_POINT_ARGS_DESC,
      { p: pointRecord },
      scope,
    );
    const rep = await this.#invokeExt("declare-point", payload, {}, wireHandles);
    unwrapUnitResult(rep.payload, "declare-point 失败");
  }

  #releaseHookHandler(handlerName, fn) {
    if (this.#hookHandlers.get(handlerName) !== fn) {
      return;
    }
    // 优先切换到剩余活跃订阅中最近注册的同 handlerName 条目（Map 迭代保序，支持 LIFO 退订）。
    let lastActive = null;
    for (const active of this.#hookSubscriptions.values()) {
      if (active.handlerName === handlerName) {
        lastActive = active;
      }
    }
    if (lastActive !== null) {
      this.#hookHandlers.set(handlerName, lastActive.fn);
    } else if (this.#explicitHookHandlers.has(handlerName)) {
      this.#hookHandlers.set(handlerName, this.#explicitHookHandlers.get(handlerName));
    } else {
      this.#hookHandlers.delete(handlerName);
    }
  }

  /**
   * 登记一个命名异步 Hook 处理器（供清单 `[[hooks]]` 静态声明绑定或显式 subscribe 使用）。
   * 返回幂等注销函数。
   * @param {string} name
   * @param {(req: any) => any | Promise<any>} handler
   * @returns {() => void}
   */
  registerHookHandler(name, handler) {
    if (typeof name !== "string" || name.length === 0) {
      throw new TypeError("registerHookHandler 需要非空处理器名称");
    }
    if (typeof handler !== "function") {
      throw new TypeError("registerHookHandler 需要传入处理函数");
    }
    this.#explicitHookHandlers.set(name, handler);
    this.#hookHandlers.set(name, handler);
    return () => {
      if (this.#explicitHookHandlers.get(name) === handler) {
        this.#explicitHookHandlers.delete(name);
      }
      if (this.#hookHandlers.get(name) === handler) {
        this.#hookHandlers.delete(name);
      }
    };
  }

  /**
   * 登记 JS 异步回调并向内核 `zpf.kernel/ext@^2` 订阅指定 Hook 点。
   * 返回幂等异步取消函数（含只读 `.id` 属性）。
   * 若传入 `opts.scope`（子 `KernelScope`），仅将本地清理挂到该子作用域，随作用域销毁时不再重复发内核退订 RPC；
   * 否则纳入插件根 `EffectScope`，在 `disposeEffects()` 时退订并清理本地映射。
   */
  async hook(point, optsOrHandler, maybeHandler) {
    const isTwoArg = typeof optsOrHandler === "function";
    const opts = isTwoArg ? {} : optsOrHandler && typeof optsOrHandler === "object" ? optsOrHandler : {};
    const fn = isTwoArg ? optsOrHandler : maybeHandler;
    if (typeof point !== "string" || point.length === 0) {
      throw new TypeError("HostContext.hook 需要非空 Hook 点名称");
    }
    if (typeof fn !== "function") {
      throw new TypeError("HostContext.hook 需要传入处理函数");
    }

    const scope = opts.scope ?? null;
    const handlerName =
      typeof opts.handler === "string" && opts.handler.length > 0
        ? opts.handler
        : `__zpf_js_hook_${++this.#nextHookSeq}`;
    const rawPriority = opts.priority !== undefined ? Number(opts.priority) : 100;
    const priority = Number.isFinite(rawPriority) ? Math.trunc(rawPriority) : 100;

    const subRecord = {
      point,
      handler: handlerName,
      matcher: opts.matcher !== undefined && opts.matcher !== null ? String(opts.matcher) : null,
      filter: toKvPairs(opts.filter),
      priority,
      timeoutMs: normalizeOptionalU64(opts.timeoutMs ?? opts.timeout_ms ?? null),
    };

    this.#hookHandlers.set(handlerName, fn);

    let subId;
    try {
      const { payload, wireHandles } = encodeWithOptionalScope(
        SUBSCRIBE_ARGS_DESC,
        { sub: subRecord },
        scope,
      );
      const rep = await this.#invokeExt("subscribe", payload, {}, wireHandles);
      subId = unwrapU64Result(rep.payload, "subscribe 失败");
    } catch (err) {
      this.#releaseHookHandler(handlerName, fn);
      throw err;
    }

    let entry = null;
    const cleanupLocal = () => {
      if (!entry || entry.cleaned) return;
      entry.cleaned = true;
      entry.cancelled = true;
      this.#hookSubscriptions.delete(subId);
      this.#releaseHookHandler(handlerName, fn);
      entry.detachScope();
    };
    entry = {
      subId,
      handlerName,
      fn,
      cleaned: false,
      cancelled: false,
      detachScope: () => {},
      cleanupLocal,
    };
    this.#hookSubscriptions.set(subId, entry);

    const unsubscribe = async () => {
      if (entry.cancelled) return;
      entry.cancelled = true;
      cleanupLocal();
      try {
        await this.unsubscribe(subId);
      } catch (err) {
        if (err instanceof ZpfError && err.code === ErrorCode.NOT_FOUND) {
          return;
        }
        throw err;
      }
    };
    Object.defineProperty(unsubscribe, "id", {
      value: subId,
      enumerable: true,
      writable: false,
      configurable: false,
    });

    if (scope instanceof KernelScope) {
      // 绑定到子 KernelScope 时，作用域释放仅需清理本地映射，避免重复发送内核 unsubscribe RPC
      entry.detachScope = scope._addLocalCleanup(cleanupLocal);
    } else if (scope === null) {
      entry.detachScope = this.#scope.add(() => unsubscribe());
    }
    return unsubscribe;
  }

  /**
   * 取消一条内核 Hook 订阅，并在成功或订阅已不存在时同步清理本地回调与作用域挂载项。
   * @param {bigint | number} id
   */
  async unsubscribe(id) {
    const subId = BigInt(id);
    try {
      const rep = await this.#invokeExt(
        "unsubscribe",
        encodeCborValue(ID_ARGS_DESC, { id: subId }),
      );
      unwrapUnitResult(rep.payload, "unsubscribe 失败");
    } catch (err) {
      if (err instanceof ZpfError && err.code === ErrorCode.NOT_FOUND) {
        this.#hookSubscriptions.get(subId)?.cleanupLocal();
      }
      throw err;
    }
    this.#hookSubscriptions.get(subId)?.cleanupLocal();
  }

  /**
   * 通过内核 `zpf.kernel/ext@^2` 触发指定 Hook 点（默认豁免超时 `@timeout(none)`）。
   */
  async fire(point, payload = new Uint8Array(0), opts = {}) {
    if (typeof point !== "string" || point.length === 0) {
      throw new TypeError("HostContext.fire 需要非空 Hook 点名称");
    }
    const payloadBytes = toBytesArg(payload, "fire payload");
    const fireCtx = {
      attrs: toKvPairs(opts?.attrs),
      awaitObservers: Boolean(opts?.awaitObservers ?? opts?.await_observers ?? false),
    };
    const invokeOpts = { ...opts };
    if (
      invokeOpts.timeoutMs === undefined &&
      invokeOpts.deadlineMs === undefined &&
      invokeOpts.noDeadline === undefined
    ) {
      invokeOpts.noDeadline = true;
    }
    const rep = await this.#invokeExt(
      "fire",
      encodeCborValue(FIRE_ARGS_DESC, { point, payload: payloadBytes, ctx: fireCtx }),
      invokeOpts,
    );
    const decoded = decodeCborValue(HOOK_OUTCOME_RESULT_DESC, rep.payload);
    if (decoded.tag === "ok") {
      return decoded.val;
    }
    throw kernelErrorToZpfError(decoded.val, "fire 失败");
  }

  /**
   * 向内核 `zpf.kernel/ext@^2` 声明一个扩展点。
   */
  async declareExtensionPoint(id, opts = {}) {
    if (typeof id !== "string" || id.length === 0) {
      throw new TypeError("declareExtensionPoint 需要非空扩展点标识");
    }
    const { payload, wireHandles } = encodeWithOptionalScope(
      DECLARE_EXT_POINT_ARGS_DESC,
      {
        id,
        schema: opts?.schema !== undefined && opts?.schema !== null ? String(opts.schema) : null,
        doc: String(opts?.doc ?? ""),
      },
      opts?.scope ?? null,
    );
    const rep = await this.#invokeExt("declare-extension-point", payload, {}, wireHandles);
    unwrapUnitResult(rep.payload, "declare-extension-point 失败");
  }

  /**
   * 向内核 `zpf.kernel/ext@^2` 指定扩展点提交贡献条目，返回贡献 ID。
   */
  async contribute(point, descriptor, opts = {}) {
    if (typeof point !== "string" || point.length === 0) {
      throw new TypeError("HostContext.contribute 需要非空扩展点名称");
    }
    if (typeof opts === "function") {
      throw new TypeError(
        "HostContext.contribute 已迁移至内核 ext@2.0.0：签名为 contribute(point, descriptorBytes, { scope? })",
      );
    }
    const descBytes = toBytesArg(descriptor, "contribute descriptor");
    const { payload, wireHandles } = encodeWithOptionalScope(
      CONTRIBUTE_ARGS_DESC,
      { point, descriptor: descBytes },
      opts?.scope ?? null,
    );
    const rep = await this.#invokeExt("contribute", payload, {}, wireHandles);
    return unwrapU64Result(rep.payload, "contribute 失败");
  }

  /**
   * 撤回一条已提交的扩展贡献。
   * @param {bigint | number} id
   */
  async withdraw(id) {
    const rep = await this.#invokeExt(
      "withdraw",
      encodeCborValue(ID_ARGS_DESC, { id: BigInt(id) }),
    );
    unwrapUnitResult(rep.payload, "withdraw 失败");
  }

  /**
   * 列出内核已声明的 Hook 点（可按前缀过滤）。
   */
  async listPoints(prefix = null) {
    const rep = await this.#invokeExt(
      "list-points",
      encodeCborValue(OPT_PREFIX_ARGS_DESC, {
        prefix: prefix !== undefined && prefix !== null ? String(prefix) : null,
      }),
    );
    return decodeCborValue(HOOK_POINT_LIST_DESC, rep.payload);
  }

  /**
   * 列出指定 Hook 点的全部订阅快照。
   */
  async listSubscriptions(point) {
    const rep = await this.#invokeExt(
      "list-subscriptions",
      encodeCborValue(POINT_ARGS_DESC, { point: String(point) }),
    );
    const list = decodeCborValue(SUBSCRIPTION_INFO_LIST_DESC, rep.payload);
    return list.map((info) => ({
      id: BigInt(info.id),
      subscriber: info.subscriber,
      dormant: Boolean(info.dormant),
      sub: {
        ...info.sub,
        filter: toAttrMap(info.sub.filter),
      },
    }));
  }

  /**
   * 列出指定扩展点的全部贡献快照。
   */
  async listContributions(point) {
    const rep = await this.#invokeExt(
      "list-contributions",
      encodeCborValue(POINT_ARGS_DESC, { point: String(point) }),
    );
    const list = decodeCborValue(CONTRIBUTION_INFO_LIST_DESC, rep.payload);
    return list.map((info) => ({
      id: BigInt(info.id),
      owner: info.owner,
      point: info.point,
      descriptor: info.descriptor,
    }));
  }

  /**
   * 订阅内核 `zpf.kernel/ext@^2` 变更事件流（默认豁免超时 `@timeout(none)`）。
   */
  async *watchExt(prefix = null, opts = {}) {
    const extSvc = await this.lookupOne(EXT_INTERFACE_REQ, "", "rebindable");
    const invokeOpts = { ...opts };
    if (
      invokeOpts.timeoutMs === undefined &&
      invokeOpts.deadlineMs === undefined &&
      invokeOpts.noDeadline === undefined
    ) {
      invokeOpts.noDeadline = true;
    }
    let session;
    try {
      session = await this.openStream(
        extSvc,
        "watch",
        encodeCborValue(OPT_PREFIX_ARGS_DESC, {
          prefix: prefix !== undefined && prefix !== null ? String(prefix) : null,
        }),
        Codec.CBOR,
        invokeOpts,
      );
    } finally {
      await this.releaseQuietly(extSvc.id);
    }
    let completed = false;
    try {
      for (;;) {
        const frame = await session.recvFrame();
        if (frame.kind === "end") {
          completed = true;
          break;
        }
        if (frame.kind === "failed") {
          completed = true;
          throw frame.error;
        }
        yield decodeCborValue(EXT_EVENT_DESC, frame.data);
      }
    } finally {
      if (!completed) {
        await session.cancel?.("watchExt 消费者提前退出").catch?.(() => {});
      }
    }
  }

  /**
   * 内部：拦截入站 `zpf-hook-handle` 并分发至本上下文登记的处理器；未命中返回 `null`。
   */
  async _dispatchHook(call) {
    if (call.objectId !== 0n || call.method !== HOOK_HANDLE_METHOD || this.#hookHandlers.size === 0) {
      return null;
    }
    const req = decodeCborValue(HOOK_HANDLE_ARGS_DESC, call.payload);
    const fn = this.#hookHandlers.get(req.handler);
    if (!fn) {
      return null;
    }
    const hookReq = {
      point: req.point,
      handler: req.handler,
      payload: req.payload,
      ctx: {
        attrs: toAttrMap(req.ctx.attrs),
        awaitObservers: Boolean(req.ctx.awaitObservers),
      },
    };
    let resultValue;
    try {
      const outcome = normalizeHookOutcome(await fn(hookReq));
      resultValue = { tag: "ok", val: outcome };
    } catch (err) {
      const zerr =
        err instanceof ZpfError
          ? err
          : ZpfError.internal(err instanceof Error ? err.message : String(err));
      resultValue = {
        tag: "err",
        val: {
          code: zerr.code,
          message: zerr.message,
          details: zerr.details instanceof Uint8Array ? zerr.details : null,
          retryable: Boolean(zerr.retryable),
        },
      };
    }
    return {
      payload: encodeCborValue(HOOK_OUTCOME_RESULT_DESC, resultValue),
      codec: Codec.CBOR,
      handles: [],
    };
  }

  /**
   * 释放当前插件上下文登记的所有副作用（幂等）。
   * @returns {Promise<void>}
   */
  async disposeEffects() {
    await this.#scope.dispose();
  }
}

/**
 * 定义一个 JS/TS 插件。
 * @template TState
 * @param {PluginDefinition<TState>} def
 */
export function definePlugin(def) {
  if (!def || typeof def !== "object" || typeof def.init !== "function") {
    throw new TypeError("definePlugin 需要包含 init(ctx) 函数的配置对象");
  }
  return Object.freeze({
    __zpfPluginDef: true,
    ...def,
  });
}

/**
 * 在给定的双向流上运行一个插件的完整 ZPP 会话。
 */
export async function runPluginSession({
  readable,
  writable,
  pluginId,
  pluginDef,
  loadError = null,
  codec = "msgpack",
  sdkVersion = "0.1.0",
}) {
  const conn = new ZppConnection(readable, writable, { codec, isChild: true });
  let ctx = new HostContext(conn, pluginId);
  let userInstance = null;

  const parseInboundCall = (params, signal) => {
    const rawMeta = params.meta ?? {};
    const originFlat = Array.isArray(rawMeta.origin) ? rawMeta.origin.map(String) : [];
    const headersObj = {};
    if (Array.isArray(rawMeta.headers)) {
      for (const [k, v] of rawMeta.headers) headersObj[String(k)] = String(v);
    }
    let deadlineAtMs = null;
    if (rawMeta.deadline_ms !== undefined && rawMeta.deadline_ms !== null) {
      const d = BigInt(rawMeta.deadline_ms);
      if (d > 0n && d !== DEADLINE_NONE) {
        deadlineAtMs = performance.now() + Number(d);
      }
    }
    const handles = (params.handles ?? []).map((rawH) => {
      const bi = BigInt(rawH);
      const isBorrow = (bi & BORROW_FLAG) !== 0n;
      const bareId = bi & ~BORROW_FLAG;
      return new Handle(ctx, bareId, !isBorrow);
    });
    const scope = {
      originFlat,
      traceparent: rawMeta.traceparent ?? null,
      deadlineAtMs,
      signal,
    };
    const call = {
      callId: BigInt(params.call_id ?? 0),
      objectId: BigInt(params.object_id ?? 0),
      method: String(params.method ?? ""),
      payload: ensureBytes(params.payload),
      codec: Number(params.codec ?? Codec.CBOR),
      handles,
      signal,
      meta: {
        caller: rawMeta.caller ? String(rawMeta.caller) : null,
        origin: unflattenOrigin(originFlat),
        traceparent: rawMeta.traceparent ?? null,
        deadlineMs:
          rawMeta.deadline_ms !== undefined && rawMeta.deadline_ms !== null
            ? Number(BigInt(rawMeta.deadline_ms))
            : null,
        headers: headersObj,
      },
    };
    return { call, scope };
  };

  conn.shutdownHandler = async () => {
    // 宿主会在 stop 后发 zpp/shutdown，此处兜底清理未经过 stop 的副作用
    await ctx.disposeEffects();
  };

  conn.requestHandler = async (method, params, signal) => {
    if (method === ZppMethod.PLUGIN_INIT) {
      const cfgBytes = ensureBytes(params.config);
      ctx._setConfig(cfgBytes);
      const ret = await pluginDef.init(ctx);
      userInstance = ret ?? {};
      return {};
    }

    if (method === ZppMethod.PLUGIN_START) {
      const fn = userInstance?.start ?? pluginDef.start;
      if (typeof fn === "function") {
        await fn.call(userInstance, ctx);
      }
      return {};
    }

    if (method === ZppMethod.PLUGIN_STOP) {
      const fn = userInstance?.stop ?? pluginDef.stop;
      try {
        if (typeof fn === "function") {
          await fn.call(userInstance, ctx);
        }
      } finally {
        await ctx.disposeEffects();
      }
      return {};
    }

    if (method === ZppMethod.PLUGIN_EXPORT_STATE) {
      const fn = userInstance?.exportState ?? pluginDef.exportState;
      if (typeof fn === "function") {
        const state = await fn.call(userInstance, ctx);
        return { state: state instanceof Uint8Array ? state : new Uint8Array(0) };
      }
      return { state: new Uint8Array(0) };
    }

    if (method === ZppMethod.PLUGIN_IMPORT_STATE) {
      const fn = userInstance?.importState ?? pluginDef.importState;
      if (typeof fn === "function") {
        await fn.call(userInstance, ensureBytes(params.state), ctx);
      }
      return {};
    }

    if (method === ZppMethod.PLUGIN_INVOKE) {
      const { call, scope } = parseInboundCall(params, signal);
      return await CALL_SCOPE_ALS.run(scope, async () => {
        if (call.objectId === 0n && call.method === HOOK_HANDLE_METHOD) {
          const hookReply = await ctx._dispatchHook(call);
          if (hookReply !== null) {
            return hookReply;
          }
        }
        for (const srv of ctx._boundServers()) {
          if (srv.canHandle(call)) {
            const reply = await srv.dispatch(call);
            return {
              payload: reply.payload,
              codec: reply.codec,
              handles: reply.handles ?? [],
            };
          }
        }
        const invokeFn = userInstance?.invoke ?? pluginDef.invoke;
        if (typeof invokeFn === "function") {
          const reply = await invokeFn.call(userInstance, call, ctx);
          const wireHandles = (reply.handles ?? []).map((h) =>
            h instanceof Handle ? h.intoWire() : BigInt(h),
          );
          return {
            payload: reply.payload instanceof Uint8Array ? reply.payload : new Uint8Array(0),
            codec: reply.codec ?? call.codec,
            handles: wireHandles,
          };
        }
        throw ZpfError.invalidArgument(`未知的调用方法: ${call.method}`);
      });
    }

    if (method === ZppMethod.STREAM_OPEN) {
      const sid = BigInt(params.sid);
      const peerMaxFrame = Number(params.max_frame_size ?? conn.maxFrameSize);
      const peerCredit = Number(params.initial_credit ?? conn.initialCredit);
      const streamSession = new ZppStreamSession(
        conn,
        sid,
        peerCredit,
        peerMaxFrame,
        conn.initialCredit,
      );
      conn.streams.set(sid, streamSession);

      const { call, scope } = parseInboundCall(params, signal);
      let matchedServer = null;
      for (const srv of ctx._boundServers()) {
        if (srv.canHandle(call)) {
          matchedServer = srv;
          break;
        }
      }
      const openFn = userInstance?.openStream ?? pluginDef.openStream;
      if (!matchedServer && typeof openFn !== "function") {
        conn.streams.delete(sid);
        throw ZpfError.invalidArgument(`未知的流方法: ${call.method}`);
      }

      // 延迟接受（deferred accept）：若在首次碰流（sendData/sendEnd/recvFrame）前抛错，
      // 直接作为 stream/open 的 RPC 错误拒绝打开；碰流后抛错才发 failed 终止帧。
      return await new Promise((resolveOpen, rejectOpen) => {
        let settled = false;
        streamSession.setDeferredAccept(() => {
          if (settled) return;
          settled = true;
          resolveOpen({
            initial_credit: conn.initialCredit,
            max_frame_size: conn.maxFrameSize,
          });
        });

        void CALL_SCOPE_ALS.run(scope, async () => {
          try {
            if (matchedServer) {
              await matchedServer.dispatchStream(call, streamSession);
            } else {
              await openFn.call(userInstance, call, streamSession, ctx);
              await streamSession.sendEnd();
            }
            streamSession.accept();
          } catch (err) {
            if (!settled) {
              settled = true;
              conn.streams.delete(sid);
              rejectOpen(err);
            } else {
              await streamSession.sendFailed(err).catch(() => {});
            }
          }
        });
      });
    }

    throw ZpfError.invalidArgument(`不支持的 ZPP 入站方法: ${method}`);
  };

  // 发送 zpp/hello 握手
  const helloParams = {
    protocol_version: 1,
    sdk_version: sdkVersion,
    plugin_id: pluginId,
  };
  if (loadError) {
    const zerr = loadError instanceof ZpfError ? loadError : ZpfError.pluginFault(String(loadError));
    helloParams.load_error = zerr.toRpcError();
  }

  const helloRes = await conn.request(ZppMethod.ZPP_HELLO, helloParams);
  if (loadError) {
    await conn.close();
    return;
  }

  if (helloRes.plugin_id) {
    ctx._setPluginId(helloRes.plugin_id);
  }
  conn.setNegotiatedParams({
    codec: helloRes.codec,
    maxFrameSize: Number(helloRes.max_frame_size ?? conn.maxFrameSize),
    initialCredit: Number(helloRes.initial_credit ?? conn.initialCredit),
  });

  try {
    await conn.closedPromise;
  } finally {
    await ctx.disposeEffects();
  }
}
