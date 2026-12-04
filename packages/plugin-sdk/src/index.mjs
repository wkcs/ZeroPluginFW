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

export class HostContext {
  constructor(conn, pluginId) {
    this.#conn = conn;
    this.#pluginId = pluginId;
    this.#config = new Uint8Array(0);
    this.#objectTable = new ObjectTable();
    this.#boundServers = [];
  }
  #conn;
  #pluginId;
  #config;
  #objectTable;
  #boundServers;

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
    // 宿主会在 stop 后发 zpp/shutdown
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
      if (typeof fn === "function") {
        await fn.call(userInstance, ctx);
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

  await conn.closedPromise;
}
