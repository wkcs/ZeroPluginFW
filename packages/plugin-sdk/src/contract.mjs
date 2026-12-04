// 面向 zpf-bindgen (--lang ts) 生成代码的契约运行时辅助层。

import { decodePayload, encodePayload } from "./cbor.mjs";
import { BORROW_FLAG, Codec, ZpfError } from "./errors.mjs";

const FINALIZATION =
  typeof FinalizationRegistry !== "undefined"
    ? new FinalizationRegistry(({ ctx, handleId }) => {
        void ctx.releaseQuietly(handleId);
      })
    : null;

/**
 * 插件实例唯一的能力对象表（与 Rust HostContext::object_table 语义对齐）。
 */
export class ObjectTable {
  constructor() {
    this.nextToken = 1n;
    /** @type {Map<bigint, { resource: string, impl: any }>} */
    this.entries = new Map();
  }

  insert(resource, impl) {
    const token = this.nextToken++;
    this.entries.set(token, { resource, impl });
    return token;
  }

  get(token, expectedResource) {
    const entry = this.entries.get(BigInt(token));
    if (!entry || entry.resource !== expectedResource) {
      throw ZpfError.invalidArgument("对象不存在");
    }
    return entry.impl;
  }

  remove(token) {
    const entry = this.entries.get(BigInt(token));
    this.entries.delete(BigInt(token));
    return entry ?? null;
  }
}

/**
 * 生成资源类的公共基类：同时表达本地未导出对象与远端能力句柄。
 */
export class ContractResource {
  /**
   * @param {{ kind: "local", resource: string, impl: any } | { kind: "remote", resource: string, ctx: any, handle: any, borrowed: boolean }} state
   */
  constructor(state) {
    this._resourceName = state.resource;
    if (state.kind === "local") {
      this._localImpl = state.impl;
      this._ctx = null;
      this._handle = null;
      this._borrowed = false;
      this._transferred = false;
    } else {
      this._localImpl = null;
      this._ctx = state.ctx;
      this._handle = state.handle;
      this._borrowed = Boolean(state.borrowed);
      this._transferred = false;
      if (!this._borrowed && FINALIZATION && this._handle) {
        FINALIZATION.register(this, { ctx: this._ctx, handleId: this._handle.id }, this);
      }
    }
  }

  handle() {
    if (this._localImpl !== null || this._transferred || !this._handle) {
      return null;
    }
    return this._handle;
  }

  service() {
    const h = this.handle();
    return h ? h.service() : null;
  }

  async dispose() {
    if (this._localImpl !== null) {
      const impl = this._localImpl;
      this._localImpl = null;
      if (typeof impl.onRelease === "function") {
        await impl.onRelease();
      }
      return;
    }
    if (this._transferred || this._borrowed || !this._handle) {
      return;
    }
    this._transferred = true;
    if (FINALIZATION) FINALIZATION.unregister(this);
    const h = this._handle;
    this._handle = null;
    await h.release();
  }

  [Symbol.dispose]() {
    void this.dispose();
  }

  _callTarget() {
    if (this._transferred || !this._handle || !this._ctx) {
      throw ZpfError.invalidArgument(`资源句柄 ${this._resourceName} 已转移或已释放`);
    }
    return { ctx: this._ctx, svc: this._handle.service() };
  }

  _takeForTransfer(expectedResource, path) {
    if (this._resourceName !== expectedResource) {
      throw ZpfError.invalidArgument(`${path}: 资源类型不匹配，期望 ${expectedResource}`);
    }
    if (this._localImpl !== null) {
      const impl = this._localImpl;
      this._localImpl = null;
      this._transferred = true;
      return { kind: "local", resource: expectedResource, impl };
    }
    if (this._transferred || !this._handle) {
      throw ZpfError.invalidArgument(`${path}: own 资源句柄已被转移或释放`);
    }
    if (this._borrowed) {
      throw ZpfError.invalidArgument(`${path}: borrow 借用句柄不能作为 own 转移所有权`);
    }
    this._transferred = true;
    if (FINALIZATION) FINALIZATION.unregister(this);
    const h = this._handle;
    this._handle = null;
    h.disarm();
    return { kind: "wire", wire: BigInt(h.id) };
  }

  _borrowWire(expectedResource, path) {
    if (this._resourceName !== expectedResource) {
      throw ZpfError.invalidArgument(`${path}: 资源类型不匹配，期望 ${expectedResource}`);
    }
    if (this._localImpl !== null) {
      return { kind: "localBorrow", resource: expectedResource, impl: this._localImpl };
    }
    if (this._transferred || !this._handle) {
      throw ZpfError.invalidArgument(`${path}: 资源句柄已失效，无法借用`);
    }
    return { kind: "wire", wire: BigInt(this._handle.id) | BORROW_FLAG };
  }
}

export class TypedSender {
  constructor(rawStream, elemDesc, codec = Codec.CBOR, beforeFirstSend = null) {
    this.#stream = rawStream;
    this.#desc = elemDesc;
    this.#codec = codec;
    this.#beforeFirstSend = beforeFirstSend;
    this.#sentAny = false;
  }
  #stream;
  #desc;
  #codec;
  #beforeFirstSend;
  #sentAny;

  get sentAny() {
    return this.#sentAny;
  }

  async send(item) {
    if (!this.#sentAny && this.#beforeFirstSend) {
      this.#sentAny = true;
      await this.#beforeFirstSend();
    } else {
      this.#sentAny = true;
    }
    const bytes = encodePayload(this.#desc, item, this.#codec, null);
    await this.#stream.sendData(bytes);
  }

  async close() {
    if (!this.#sentAny && this.#beforeFirstSend) {
      this.#sentAny = true;
      await this.#beforeFirstSend();
    }
    await this.#stream.sendEnd();
  }
}

export class ClientStream {
  constructor(sender, finishFn) {
    this.#sender = sender;
    this.#finishFn = finishFn;
  }
  #sender;
  #finishFn;

  sender() {
    return this.#sender;
  }

  async send(item) {
    await this.#sender.send(item);
  }

  async finish() {
    await this.#sender.close();
    return await this.#finishFn();
  }
}

export class PendingStream {
  constructor(readyFn) {
    this.#readyFn = readyFn;
  }
  #readyFn;

  async ready() {
    return await this.#readyFn();
  }
}

function applyDefaultTimeout(opts, defaultTimeout) {
  const merged = { ...(opts ?? {}) };
  if (merged.timeoutMs === undefined && merged.deadlineMs === undefined && !merged.noDeadline) {
    if (defaultTimeout?.kind === "ms") {
      merged.timeoutMs = defaultTimeout.ms;
    } else if (defaultTimeout?.kind === "none") {
      merged.noDeadline = true;
    }
  }
  return merged;
}

async function encodeWithHandles(ctx, desc, val, codec, allowBorrow) {
  const staged = [];
  const sink = (resObj, isBorrow, expectedRes, path) => {
    if (!(resObj instanceof ContractResource)) {
      throw ZpfError.invalidArgument(`${path}: 期望资源实例 ${expectedRes}`);
    }
    if (isBorrow) {
      if (!allowBorrow) {
        throw ZpfError.invalidArgument(`${path}: 应答中不允许返回 borrow 句柄`);
      }
      staged.push(resObj._borrowWire(expectedRes, path));
    } else {
      staged.push(resObj._takeForTransfer(expectedRes, path));
    }
    return staged.length - 1;
  };

  const payload = encodePayload(desc, val, codec, sink);
  const wireHandles = [];
  const createdTokens = [];
  const tempBorrowTokens = [];
  try {
    for (const item of staged) {
      if (item.kind === "wire") {
        wireHandles.push(item.wire);
      } else if (item.kind === "local") {
        const token = ctx.objectTable().insert(item.resource, item.impl);
        createdTokens.push(token);
        const h = await ctx.registerAnonymous(token);
        const id = BigInt(h.id);
        h.disarm();
        wireHandles.push(id);
      } else if (item.kind === "localBorrow") {
        const token = ctx.objectTable().insert(item.resource, item.impl);
        const h = await ctx.registerAnonymous(token);
        tempBorrowTokens.push({ token, handle: h });
        wireHandles.push(BigInt(h.id) | BORROW_FLAG);
      }
    }
    return {
      payload,
      wireHandles,
      cleanupBorrow: async () => {
        for (const b of tempBorrowTokens) {
          ctx.objectTable().remove(b.token);
          await b.handle.release().catch(() => {});
        }
      },
    };
  } catch (err) {
    for (const token of createdTokens) {
      ctx.objectTable().remove(token);
    }
    for (const b of tempBorrowTokens) {
      ctx.objectTable().remove(b.token);
      await b.handle.release().catch(() => {});
    }
    throw err;
  }
}

function decodeWithHandles(ctx, desc, bytes, codec, handles) {
  const used = new Set();
  const source = (idx, wrapFn, path) => {
    if (idx < 0 || idx >= handles.length) {
      throw ZpfError.invalidArgument(`${path}: 句柄下标 ${idx} 越界（共 ${handles.length} 个）`);
    }
    if (used.has(idx)) {
      throw ZpfError.invalidArgument(`${path}: 同一句柄下标 ${idx} 被重复引用`);
    }
    used.add(idx);
    return wrapFn(ctx, handles[idx]);
  };
  try {
    const val = decodePayload(desc, bytes, codec, source);
    // 释放未被载荷引用的多余句柄
    for (let i = 0; i < handles.length; i++) {
      if (!used.has(i)) {
        void handles[i].release().catch(() => {});
      }
    }
    return val;
  } catch (err) {
    for (let i = 0; i < handles.length; i++) {
      if (!used.has(i)) {
        void handles[i].release().catch(() => {});
      }
    }
    throw err;
  }
}

function makeParamsRecordDesc(params) {
  return { k: "record", fields: params };
}

function makeTypedAsyncIterable(rawStream, elemDesc, codec) {
  return {
    async *[Symbol.asyncIterator]() {
      try {
        while (true) {
          const frame = await rawStream.recvFrame();
          if (frame.kind === "end") return;
          if (frame.kind === "failed") throw frame.error;
          yield decodePayload(elemDesc, frame.data, codec, null);
        }
      } finally {
        if (!rawStream.recvEnded) {
          await rawStream.cancel("消费者提前退出迭代").catch(() => {});
        }
      }
    },
  };
}

const STREAM_HEAD_RESULT_DESC = (errDesc) => ({
  k: "result",
  ok: null,
  err: errDesc,
});

export async function callUnary(
  target,
  method,
  paramsDesc,
  argsObj,
  retDesc,
  opts,
  defaultTimeout,
) {
  const { ctx, svc } = target;
  const mergedOpts = applyDefaultTimeout(opts, defaultTimeout);
  const codec = mergedOpts.codec ?? Codec.CBOR;
  const { payload, wireHandles, cleanupBorrow } = await encodeWithHandles(
    ctx,
    makeParamsRecordDesc(paramsDesc),
    argsObj,
    codec,
    true,
  );
  try {
    const reply = await ctx.invokeRaw(svc, method, payload, codec, mergedOpts, wireHandles);
    if (retDesc === null) {
      for (const h of reply.handles) void h.release().catch(() => {});
      return undefined;
    }
    return decodeWithHandles(ctx, retDesc, reply.payload, reply.codec, reply.handles);
  } finally {
    await cleanupBorrow();
  }
}

export async function openServerStream(
  target,
  method,
  paramsDesc,
  argsObj,
  elemDesc,
  opts,
  defaultTimeout,
) {
  const { ctx, svc } = target;
  const mergedOpts = applyDefaultTimeout(opts, defaultTimeout);
  const codec = mergedOpts.codec ?? Codec.CBOR;
  const { payload, wireHandles, cleanupBorrow } = await encodeWithHandles(
    ctx,
    makeParamsRecordDesc(paramsDesc),
    argsObj,
    codec,
    true,
  );
  let stream;
  try {
    stream = await ctx.openStreamRaw(svc, method, payload, codec, mergedOpts, wireHandles);
  } finally {
    await cleanupBorrow();
  }
  await stream.sendEnd();
  return makeTypedAsyncIterable(stream, elemDesc, codec);
}

export async function openServerStreamResult(
  target,
  method,
  paramsDesc,
  argsObj,
  elemDesc,
  errDesc,
  opts,
  defaultTimeout,
) {
  const { ctx, svc } = target;
  const mergedOpts = applyDefaultTimeout(opts, defaultTimeout);
  const codec = mergedOpts.codec ?? Codec.CBOR;
  const { payload, wireHandles, cleanupBorrow } = await encodeWithHandles(
    ctx,
    makeParamsRecordDesc(paramsDesc),
    argsObj,
    codec,
    true,
  );
  let stream;
  try {
    stream = await ctx.openStreamRaw(svc, method, payload, codec, mergedOpts, wireHandles);
  } finally {
    await cleanupBorrow();
  }
  await stream.sendEnd();

  const first = await stream.recvFrame();
  if (first.kind === "failed") throw first.error;
  if (first.kind === "end") {
    throw ZpfError.pluginFault("result<stream<T>, E> 缺少首帧状态头");
  }
  const head = decodePayload(STREAM_HEAD_RESULT_DESC(errDesc), first.data, codec, null);
  if (head.tag === "err") {
    const tail = await stream.recvFrame();
    if (tail.kind === "failed") throw tail.error;
    return { tag: "err", val: head.val };
  }
  return { tag: "ok", val: makeTypedAsyncIterable(stream, elemDesc, codec) };
}

export async function openClientStream(
  target,
  method,
  paramsDesc,
  argsObj,
  inDesc,
  retDesc,
  opts,
  defaultTimeout,
) {
  const { ctx, svc } = target;
  const mergedOpts = applyDefaultTimeout(opts, defaultTimeout);
  const codec = mergedOpts.codec ?? Codec.CBOR;
  const { payload, wireHandles, cleanupBorrow } = await encodeWithHandles(
    ctx,
    makeParamsRecordDesc(paramsDesc),
    argsObj,
    codec,
    true,
  );
  let stream;
  try {
    stream = await ctx.openStreamRaw(svc, method, payload, codec, mergedOpts, wireHandles);
  } finally {
    await cleanupBorrow();
  }
  const sender = new TypedSender(stream, inDesc, codec);
  return new ClientStream(sender, async () => {
    const first = await stream.recvFrame();
    if (first.kind === "failed") throw first.error;
    if (first.kind === "end") {
      throw ZpfError.pluginFault("客户端流提供者未返回结果数据帧");
    }
    const val =
      retDesc === null ? undefined : decodePayload(retDesc, first.data, codec, null);
    const end = await stream.recvFrame();
    if (end.kind === "failed") throw end.error;
    if (end.kind !== "end") {
      throw ZpfError.pluginFault("客户端流提供者返回了多余的数据帧");
    }
    return val;
  });
}

export async function openDuplexStream(
  target,
  method,
  paramsDesc,
  argsObj,
  inDesc,
  elemDesc,
  opts,
  defaultTimeout,
) {
  const { ctx, svc } = target;
  const mergedOpts = applyDefaultTimeout(opts, defaultTimeout);
  const codec = mergedOpts.codec ?? Codec.CBOR;
  const { payload, wireHandles, cleanupBorrow } = await encodeWithHandles(
    ctx,
    makeParamsRecordDesc(paramsDesc),
    argsObj,
    codec,
    true,
  );
  let stream;
  try {
    stream = await ctx.openStreamRaw(svc, method, payload, codec, mergedOpts, wireHandles);
  } finally {
    await cleanupBorrow();
  }
  const sender = new TypedSender(stream, inDesc, codec);
  return [sender, makeTypedAsyncIterable(stream, elemDesc, codec)];
}

export async function openDuplexStreamResult(
  target,
  method,
  paramsDesc,
  argsObj,
  inDesc,
  elemDesc,
  errDesc,
  opts,
  defaultTimeout,
) {
  const { ctx, svc } = target;
  const mergedOpts = applyDefaultTimeout(opts, defaultTimeout);
  const codec = mergedOpts.codec ?? Codec.CBOR;
  const { payload, wireHandles, cleanupBorrow } = await encodeWithHandles(
    ctx,
    makeParamsRecordDesc(paramsDesc),
    argsObj,
    codec,
    true,
  );
  let stream;
  try {
    stream = await ctx.openStreamRaw(svc, method, payload, codec, mergedOpts, wireHandles);
  } finally {
    await cleanupBorrow();
  }
  const sender = new TypedSender(stream, inDesc, codec);
  const pending = new PendingStream(async () => {
    const first = await stream.recvFrame();
    if (first.kind === "failed") throw first.error;
    if (first.kind === "end") {
      throw ZpfError.pluginFault("双向 result<stream<T>, E> 缺少首帧状态头");
    }
    const head = decodePayload(STREAM_HEAD_RESULT_DESC(errDesc), first.data, codec, null);
    if (head.tag === "err") {
      await stream.recvFrame();
      return { tag: "err", val: head.val };
    }
    return { tag: "ok", val: makeTypedAsyncIterable(stream, elemDesc, codec) };
  });
  return [sender, pending];
}

export function localServerStream(runFn) {
  return {
    async *[Symbol.asyncIterator]() {
      const queue = [];
      let done = false;
      let err = null;
      let wake = null;
      const notify = () => {
        if (wake) {
          const w = wake;
          wake = null;
          w();
        }
      };
      const fakeRaw = {
        async sendData(bytes) {
          queue.push(bytes);
          notify();
        },
        async sendEnd() {
          done = true;
          notify();
        },
      };
      // 直接传递对象
      const fakeSender = {
        async send(item) {
          queue.push(item);
          notify();
        },
        async close() {
          done = true;
          notify();
        },
      };
      void fakeRaw;
      Promise.resolve(runFn(fakeSender))
        .then(async (ret) => {
          if (ret && typeof ret[Symbol.asyncIterator] === "function") {
            for await (const x of ret) {
              queue.push(x);
              notify();
            }
          }
          done = true;
          notify();
        })
        .catch((e) => {
          err = e;
          done = true;
          notify();
        });

      while (true) {
        if (queue.length > 0) {
          yield queue.shift();
          continue;
        }
        if (err) throw err;
        if (done) return;
        await new Promise((r) => {
          wake = r;
        });
      }
    },
  };
}

// ─────────────────────────── 服务端分发器 ───────────────────────────

function isAsyncIterable(v) {
  return v !== null && typeof v === "object" && typeof v[Symbol.asyncIterator] === "function";
}

async function driveServerStream(rawStream, mSpec, targetImpl, argValues, codec) {
  if (mSpec.kind === "serverStream") {
    const sender = new TypedSender(rawStream, mSpec.elem, codec);
    const ret = targetImpl[mSpec.js](...argValues, sender);
    if (isAsyncIterable(ret)) {
      for await (const item of ret) {
        await sender.send(item);
      }
    } else {
      await ret;
    }
    await rawStream.sendEnd();
    return;
  }

  if (mSpec.kind === "serverStreamResult") {
    const headDesc = STREAM_HEAD_RESULT_DESC(mSpec.err);
    const sendOkHead = async () => {
      const okBytes = encodePayload(headDesc, { tag: "ok", val: null }, codec, null);
      await rawStream.sendData(okBytes);
    };
    const sender = new TypedSender(rawStream, mSpec.elem, codec, sendOkHead);
    const ret = targetImpl[mSpec.js](...argValues, sender);
    if (isAsyncIterable(ret)) {
      for await (const item of ret) {
        await sender.send(item);
      }
      if (!sender.sentAny) {
        await sendOkHead();
      }
      await rawStream.sendEnd();
      return;
    }
    const resolved = await ret;
    if (resolved && typeof resolved === "object" && resolved.tag === "err") {
      if (sender.sentAny) {
        throw ZpfError.internal("流已发送数据帧，不能再返回业务错误");
      }
      const errBytes = encodePayload(headDesc, resolved, codec, null);
      await rawStream.sendData(errBytes);
      await rawStream.sendEnd();
      return;
    }
    if (!sender.sentAny) {
      await sendOkHead();
    }
    await rawStream.sendEnd();
    return;
  }

  if (mSpec.kind === "clientStream") {
    const inputIter = makeTypedAsyncIterable(rawStream, mSpec.input, codec);
    const resVal = await targetImpl[mSpec.js](...argValues, inputIter);
    const outBytes = encodePayload(mSpec.ret, resVal, codec, null);
    await rawStream.sendData(outBytes);
    await rawStream.sendEnd();
    return;
  }

  if (mSpec.kind === "duplex") {
    const inputIter = makeTypedAsyncIterable(rawStream, mSpec.input, codec);
    const sender = new TypedSender(rawStream, mSpec.elem, codec);
    const ret = targetImpl[mSpec.js](...argValues, inputIter, sender);
    if (isAsyncIterable(ret)) {
      for await (const item of ret) {
        await sender.send(item);
      }
    } else {
      await ret;
    }
    await rawStream.sendEnd();
    return;
  }

  if (mSpec.kind === "duplexResult") {
    const headDesc = STREAM_HEAD_RESULT_DESC(mSpec.err);
    const sendOkHead = async () => {
      const okBytes = encodePayload(headDesc, { tag: "ok", val: null }, codec, null);
      await rawStream.sendData(okBytes);
    };
    const inputIter = makeTypedAsyncIterable(rawStream, mSpec.input, codec);
    const sender = new TypedSender(rawStream, mSpec.elem, codec, sendOkHead);
    const ret = targetImpl[mSpec.js](...argValues, inputIter, sender);
    if (isAsyncIterable(ret)) {
      for await (const item of ret) {
        await sender.send(item);
      }
      if (!sender.sentAny) await sendOkHead();
      await rawStream.sendEnd();
      return;
    }
    const resolved = await ret;
    if (resolved && typeof resolved === "object" && resolved.tag === "err") {
      if (sender.sentAny) throw ZpfError.internal("流已发送数据帧，不能再返回业务错误");
      const errBytes = encodePayload(headDesc, resolved, codec, null);
      await rawStream.sendData(errBytes);
      await rawStream.sendEnd();
      return;
    }
    if (!sender.sentAny) await sendOkHead();
    await rawStream.sendEnd();
    return;
  }

  throw ZpfError.invalidArgument(`未知的流方法形态: ${mSpec.kind}`);
}

export function createServer(ctx, spec, impl) {
  const ifaceMethods = new Map();
  for (const m of spec.methods) {
    ifaceMethods.set(m.kernel, m);
  }
  const resourceMap = new Map();
  for (const r of spec.resources) {
    const mMap = new Map();
    for (const m of r.methods) mMap.set(m.kernel, m);
    resourceMap.set(r.resource, mMap);
  }

  function resolveTarget(call) {
    const objId = BigInt(call.objectId ?? 0);
    if (objId === 0n) {
      const mSpec = ifaceMethods.get(call.method);
      if (!mSpec) return null;
      return { targetImpl: impl, mSpec };
    }
    const dot = call.method.indexOf(".");
    const resName = dot > 0 ? call.method.slice(0, dot) : "";
    const mMap = resourceMap.get(resName);
    if (!mMap) return null;
    const mSpec = mMap.get(call.method);
    if (!mSpec) return null;
    const objImpl = ctx.objectTable().get(objId, resName);
    return { targetImpl: objImpl, mSpec };
  }

  return {
    spec,
    canHandle(call) {
      if (call.method === "$release" && BigInt(call.objectId ?? 0) !== 0n) {
        const entry = ctx.objectTable().entries.get(BigInt(call.objectId));
        return entry ? resourceMap.has(entry.resource) : true;
      }
      return resolveTarget(call) !== null;
    },
    async dispatch(call) {
      const objId = BigInt(call.objectId ?? 0);
      if (call.method === "$release" && objId !== 0n) {
        const removed = ctx.objectTable().remove(objId);
        if (removed && typeof removed.impl?.onRelease === "function") {
          await removed.impl.onRelease();
        }
        return {
          payload: encodePayload(null, undefined, call.codec, null),
          codec: call.codec,
          handles: [],
        };
      }
      const resolved = resolveTarget(call);
      if (!resolved || resolved.mSpec.kind !== "unary") {
        throw ZpfError.invalidArgument(`未知的一元方法: ${call.method}`);
      }
      const { targetImpl, mSpec } = resolved;
      const decodedArgs = decodeWithHandles(
        ctx,
        makeParamsRecordDesc(mSpec.params),
        call.payload,
        call.codec,
        call.handles,
      );
      const argValues = mSpec.params.map((p) => decodedArgs[p.js]);
      const retVal = await targetImpl[mSpec.js](...argValues);
      const { payload, wireHandles } = await encodeWithHandles(
        ctx,
        mSpec.ret,
        retVal,
        call.codec,
        false,
      );
      return {
        payload,
        codec: call.codec,
        handles: wireHandles,
      };
    },
    async dispatchStream(call, rawStream) {
      const resolved = resolveTarget(call);
      if (!resolved || resolved.mSpec.kind === "unary") {
        throw ZpfError.invalidArgument(`未知的流方法: ${call.method}`);
      }
      const { targetImpl, mSpec } = resolved;
      const decodedArgs = decodeWithHandles(
        ctx,
        makeParamsRecordDesc(mSpec.params),
        call.payload,
        call.codec,
        call.handles,
      );
      const argValues = mSpec.params.map((p) => decodedArgs[p.js]);
      await driveServerStream(rawStream, mSpec, targetImpl, argValues, call.codec);
    },
  };
}

export function bindService(spec, impl) {
  return {
    __zpfBoundService: true,
    spec,
    impl,
  };
}
