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
const U64_RESULT_DESC = { k: "result", ok: { k: "u64" }, err: KERNEL_ERROR_DESC };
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
  const attrs = {};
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
    this.#contributions = new Map();
    this.#hooks = new Map();
    this.#listeners = new Map();
  }
  #conn;
  #pluginId;
  #config;
  #objectTable;
  #boundServers;
  #scope;
  #contributions;
  #hooks;
  #listeners;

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
  async register(interfaceOrBound, attributes = {}) {
    let interfaceId;
    let mergedAttrs = {};
    if (
      interfaceOrBound &&
      typeof interfaceOrBound === "object" &&
      interfaceOrBound.__zpfBoundService === true
    ) {
      const server = contractNs.createServer(this, interfaceOrBound.spec, interfaceOrBound.impl);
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
    const res = await this.#conn.request(ZppMethod.HOST_REGISTER, {
      interface: interfaceId,
      attributes: attrPairs,
    });
    return BigInt(res.registration);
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
   * 向指定扩展点注册贡献条目，并在作用域销毁或提前取消时自动注销。
   * 当前为 JS 进程内本地扩展总线，跨进程桥接内核 `zpf.kernel/ext` 将在后续版本接入。
   * @param {string} point
   * @param {Record<string, unknown>} descriptor
   * @param {(...args: any[]) => unknown} handler
   * @returns {() => void}
   */
  contribute(point, descriptor, handler) {
    if (typeof handler !== "function") {
      throw new TypeError("HostContext.contribute 需要传入处理函数");
    }
    const entry = { point, descriptor, handler };
    const list = this.#contributions.get(point) ?? [];
    list.push(entry);
    this.#contributions.set(point, list);
    return this.effect(() => {
      const cur = this.#contributions.get(point);
      if (!cur) return;
      const idx = cur.indexOf(entry);
      if (idx >= 0) cur.splice(idx, 1);
      if (cur.length === 0) this.#contributions.delete(point);
    });
  }

  /**
   * 查询指定扩展点当前已注册的贡献条目快照。
   * 当前为 JS 进程内本地扩展总线，跨进程桥接内核 `zpf.kernel/ext` 将在后续版本接入。
   * @param {string} point
   */
  listContributions(point) {
    return [...(this.#contributions.get(point) ?? [])];
  }

  /**
   * 向指定流水线钩子点注册拦截处理器（按 priority 升序执行，默认 100）。
   * 当前为 JS 进程内本地扩展总线，跨进程桥接内核 `zpf.kernel/ext` 将在后续版本接入。
   * @template T
   * @param {string} point
   * @param {{ priority?: number } | ((payload: T) => T | Promise<T>)} opts
   * @param {(payload: T) => T | Promise<T>} [handler]
   * @returns {() => void}
   */
  hook(point, opts, handler) {
    const fn = typeof opts === "function" ? opts : handler;
    if (typeof fn !== "function") {
      throw new TypeError("HostContext.hook 需要传入处理函数");
    }
    const raw =
      typeof opts === "object" && opts !== null && opts.priority !== undefined
        ? Number(opts.priority)
        : 100;
    const priority = Number.isFinite(raw) ? raw : 100;
    const entry = { priority, fn };
    const list = this.#hooks.get(point) ?? [];
    list.push(entry);
    list.sort((a, b) => a.priority - b.priority);
    this.#hooks.set(point, list);
    return this.effect(() => {
      const cur = this.#hooks.get(point);
      if (!cur) return;
      const idx = cur.indexOf(entry);
      if (idx >= 0) cur.splice(idx, 1);
      if (cur.length === 0) this.#hooks.delete(point);
    });
  }

  /**
   * 按优先级顺序串行执行指定钩子点的瀑布流转换。
   * 当前为 JS 进程内本地扩展总线，跨进程桥接内核 `zpf.kernel/ext` 将在后续版本接入。
   * @template T
   * @param {string} point
   * @param {T} initial
   * @returns {Promise<T>}
   */
  async runWaterfall(point, initial) {
    const list = [...(this.#hooks.get(point) ?? [])];
    let acc = initial;
    for (const item of list) {
      acc = await item.fn(acc);
    }
    return acc;
  }

  /**
   * 订阅指定主题的本地事件，并在作用域销毁或提前取消时自动退订。
   * 当前为 JS 进程内本地扩展总线，跨进程桥接内核 `zpf.kernel/ext` 将在后续版本接入。
   * @template T
   * @param {string} topic
   * @param {(payload: T) => void | Promise<void>} handler
   * @returns {() => void}
   */
  on(topic, handler) {
    if (typeof handler !== "function") {
      throw new TypeError("HostContext.on 需要传入事件处理函数");
    }
    const list = this.#listeners.get(topic) ?? [];
    list.push(handler);
    this.#listeners.set(topic, list);
    return this.effect(() => {
      const cur = this.#listeners.get(topic);
      if (!cur) return;
      const idx = cur.indexOf(handler);
      if (idx >= 0) cur.splice(idx, 1);
      if (cur.length === 0) this.#listeners.delete(topic);
    });
  }

  /**
   * 向指定主题的当前订阅者依次派发本地事件（单观察者异常不阻塞其余订阅者）。
   * 当前为 JS 进程内本地扩展总线，跨进程桥接内核 `zpf.kernel/ext` 将在后续版本接入。
   * @template T
   * @param {string} topic
   * @param {T} payload
   * @returns {Promise<void>}
   */
  async emitEvent(topic, payload) {
    const list = [...(this.#listeners.get(topic) ?? [])];
    for (const fn of list) {
      try {
        await fn(payload);
      } catch {
        // 单观察者异常不阻塞其余订阅者
      }
    }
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
