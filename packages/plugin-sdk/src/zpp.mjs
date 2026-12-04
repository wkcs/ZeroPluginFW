// 基于 Web 标准 ReadableStream / WritableStream 的 ZPP 4 字节大端分帧与对称 JSON-RPC 2.0 多路复用连接。

import { ensureBytes, msgpackDecode, msgpackEncode, zppJsonDecode, zppJsonEncode } from "./msgpack.mjs";
import { ErrorCode, ZpfError } from "./errors.mjs";

export const HANDSHAKE_MAX_FRAME_SIZE = 1024 * 1024;
export const DEFAULT_MAX_FRAME_SIZE = 16 * 1024 * 1024;
export const DEFAULT_INITIAL_CREDIT = 16;

export const ZppMethod = Object.freeze({
  ZPP_HELLO: "zpp/hello",
  ZPP_SHUTDOWN: "zpp/shutdown",
  PLUGIN_INIT: "plugin/init",
  PLUGIN_START: "plugin/start",
  PLUGIN_STOP: "plugin/stop",
  PLUGIN_INVOKE: "plugin/invoke",
  PLUGIN_EXPORT_STATE: "plugin/exportState",
  PLUGIN_IMPORT_STATE: "plugin/importState",
  HOST_REGISTER: "host/register",
  HOST_REGISTER_ANONYMOUS: "host/registerAnonymous",
  HOST_UNREGISTER: "host/unregister",
  HOST_LOOKUP_ONE: "host/lookupOne",
  HOST_LOOKUP_ALL: "host/lookupAll",
  HOST_RELEASE: "host/release",
  HOST_INVOKE: "host/invoke",
  HOST_LOG: "host/log",
  STREAM_OPEN: "stream/open",
  STREAM_FRAME: "stream/frame",
  STREAM_GRANT: "stream/grant",
  STREAM_CANCEL: "stream/cancel",
  CANCEL: "$/cancel",
  PING: "$/ping",
});

/**
 * 双向流会话内部状态（背压发送窗口 + 异步帧接收队列）。
 */
export class ZppStreamSession {
  constructor(conn, sid, sendCredit, maxFrameSize, peerInitialCredit) {
    this.conn = conn;
    this.sid = BigInt(sid);
    this.sendCredit = sendCredit;
    this.maxFrameSize = maxFrameSize;
    this.peerInitialCredit = peerInitialCredit;
    this.creditWaiters = [];
    this.recvQueue = [];
    this.recvWaiters = [];
    this.sendEnded = false;
    this.recvEnded = false;
    this.cancelledReason = null;
    this.accepted = true;
    this.#acceptFn = null;
  }
  #acceptFn;

  setDeferredAccept(fn) {
    this.accepted = false;
    this.#acceptFn = fn;
  }

  accept() {
    if (this.accepted) return false;
    this.accepted = true;
    const fn = this.#acceptFn;
    this.#acceptFn = null;
    if (fn) fn();
    return true;
  }

  onGrant(credit) {
    const add = Number(credit);
    if (add <= 0) return;
    this.sendCredit += add;
    while (this.sendCredit > 0 && this.creditWaiters.length > 0) {
      const w = this.creditWaiters.shift();
      w.resolve();
    }
  }

  onFrame(params) {
    if (this.recvEnded) return;
    const kind = params.kind;
    let item;
    if (kind === "data") {
      item = { kind: "data", data: ensureBytes(params.data) };
    } else if (kind === "end") {
      this.recvEnded = true;
      item = { kind: "end" };
    } else if (kind === "failed") {
      const err = ZpfError.fromRpcError(params.error);
      this.recvEnded = true;
      this.sendEnded = true;
      this.cancelledReason = err.message || "流因对端错误终止";
      while (this.creditWaiters.length > 0) {
        this.creditWaiters.shift().reject(err);
      }
      item = { kind: "failed", error: err };
    } else {
      return;
    }

    if (this.recvWaiters.length > 0) {
      const w = this.recvWaiters.shift();
      w.resolve(item);
    } else {
      this.recvQueue.push(item);
    }
  }

  onPeerCancel(reason) {
    this.recvEnded = true;
    this.sendEnded = true;
    this.cancelledReason = reason ?? "流被对端取消";
    const err = ZpfError.cancelled(this.cancelledReason);
    while (this.creditWaiters.length > 0) {
      this.creditWaiters.shift().reject(err);
    }
    while (this.recvWaiters.length > 0) {
      this.recvWaiters.shift().resolve({ kind: "failed", error: err });
    }
  }

  onConnectionClosed(err) {
    this.recvEnded = true;
    this.sendEnded = true;
    while (this.creditWaiters.length > 0) {
      this.creditWaiters.shift().reject(err);
    }
    while (this.recvWaiters.length > 0) {
      this.recvWaiters.shift().resolve({ kind: "failed", error: err });
    }
  }

  async waitForSendCredit() {
    while (this.sendCredit <= 0) {
      if (this.sendEnded) {
        throw ZpfError.cancelled(this.cancelledReason ?? "流已关闭");
      }
      await new Promise((resolve, reject) => {
        this.creditWaiters.push({ resolve, reject });
      });
    }
    this.sendCredit -= 1;
  }

  async sendData(bytes) {
    if (this.accept()) {
      await Promise.resolve();
    }
    if (this.sendEnded) {
      throw ZpfError.cancelled(this.cancelledReason ?? "流发送端已关闭");
    }
    if (bytes.length > this.maxFrameSize) {
      throw ZpfError.resourceExhausted(
        `流数据帧大小 ${bytes.length} 超过上限 ${this.maxFrameSize}`,
      );
    }
    await this.waitForSendCredit();
    await this.conn.notify(ZppMethod.STREAM_FRAME, {
      sid: this.sid,
      kind: "data",
      data: bytes,
    });
  }

  async sendEnd() {
    if (this.accept()) {
      await Promise.resolve();
    }
    if (this.sendEnded) return;
    this.sendEnded = true;
    await this.conn.notify(ZppMethod.STREAM_FRAME, {
      sid: this.sid,
      kind: "end",
    });
    this.maybeCleanup();
  }

  async sendFailed(err) {
    if (this.accept()) {
      await Promise.resolve();
    }
    if (this.sendEnded) return;
    this.sendEnded = true;
    this.recvEnded = true;
    const zerr = err instanceof ZpfError ? err : ZpfError.pluginFault(err?.message ?? String(err));
    await this.conn.notify(ZppMethod.STREAM_FRAME, {
      sid: this.sid,
      kind: "failed",
      error: zerr.toRpcError(),
    });
    this.conn.streams.delete(this.sid);
  }

  async cancel(reason = "主动取消流") {
    if (this.sendEnded && this.recvEnded) return;
    this.sendEnded = true;
    this.recvEnded = true;
    await this.conn.notify(ZppMethod.STREAM_CANCEL, {
      sid: this.sid,
      reason,
    });
    this.conn.streams.delete(this.sid);
  }

  async recvFrame() {
    this.accept();
    let item;
    if (this.recvQueue.length > 0) {
      item = this.recvQueue.shift();
    } else if (this.recvEnded) {
      return { kind: "end" };
    } else {
      item = await new Promise((resolve) => {
        this.recvWaiters.push({ resolve });
      });
    }

    if (item.kind === "data") {
      // 消费一帧后立即向对端回补 1 个发送额度，维持流水线顺畅
      void this.conn.notify(ZppMethod.STREAM_GRANT, {
        sid: this.sid,
        credit: 1,
      }).catch(() => {});
    } else {
      this.maybeCleanup();
    }
    return item;
  }

  maybeCleanup() {
    if (this.sendEnded && this.recvEnded && this.recvQueue.length === 0) {
      this.conn.streams.delete(this.sid);
    }
  }
}

/**
 * 对称 ZPP 连接（读写分离，写侧单队列串行 FIFO 防止交错与管道死锁）。
 */
export class ZppConnection {
  /**
   * @param {ReadableStream<Uint8Array>} readable
   * @param {WritableStream<Uint8Array>} writable
   * @param {{ codec?: "msgpack" | "json", maxFrameSize?: number, initialCredit?: number, isChild?: boolean }} [opts]
   */
  constructor(readable, writable, opts = {}) {
    this.readable = readable;
    this.writer = writable.getWriter();
    this.codecName = opts.codec === "json" ? "json" : "msgpack";
    this.maxFrameSize = opts.maxFrameSize ?? HANDSHAKE_MAX_FRAME_SIZE;
    this.initialCredit = opts.initialCredit ?? DEFAULT_INITIAL_CREDIT;
    this.nextRpcId = 1n;
    this.nextCallId = 1n;
    this.nextSid = (opts.isChild ?? true) ? 1n : 2n;

    this.pending = new Map();
    this.inboundAbortControllers = new Map();
    this.streams = new Map();
    this.requestHandler = null;
    this.shutdownHandler = null;
    this.closed = false;
    this.writeChain = Promise.resolve();
    this.#activeReader = null;

    this.closedPromise = this.#readLoop();
  }
  #activeReader;

  setNegotiatedParams({ codec, maxFrameSize, initialCredit }) {
    if (codec === "json" || codec === "msgpack") {
      this.codecName = codec;
    }
    if (typeof maxFrameSize === "number" && maxFrameSize > 0) {
      this.maxFrameSize = maxFrameSize;
    }
    if (typeof initialCredit === "number" && initialCredit > 0) {
      this.initialCredit = initialCredit;
    }
  }

  allocCallId() {
    const id = this.nextCallId;
    this.nextCallId += 1n;
    return id;
  }

  allocSid() {
    const sid = this.nextSid;
    this.nextSid += 2n;
    return sid;
  }

  #encodeEnvelope(env) {
    return this.codecName === "json" ? zppJsonEncode(env) : msgpackEncode(env);
  }

  #decodeEnvelope(bytes) {
    return this.codecName === "json" ? zppJsonDecode(bytes) : msgpackDecode(bytes);
  }

  #enqueueFrame(bodyBytes) {
    if (this.closed) {
      return Promise.reject(ZpfError.unavailable("ZPP 连接已关闭", false));
    }
    if (bodyBytes.length > this.maxFrameSize) {
      return Promise.reject(
        ZpfError.resourceExhausted(
          `ZPP 发送帧大小 ${bodyBytes.length} 超过 max_frame_size ${this.maxFrameSize}`,
        ),
      );
    }
    const framed = new Uint8Array(4 + bodyBytes.length);
    const dv = new DataView(framed.buffer);
    dv.setUint32(0, bodyBytes.length >>> 0, false);
    framed.set(bodyBytes, 4);

    const next = this.writeChain.then(() => this.writer.write(framed));
    this.writeChain = next.catch(() => {});
    return next;
  }

  async request(method, params = {}, opts = {}) {
    const id = this.nextRpcId++;
    const env = {
      jsonrpc: "2.0",
      id,
      method,
      params,
    };
    const body = this.#encodeEnvelope(env);
    return await new Promise((resolve, reject) => {
      const key = id.toString();
      let onAbort = null;
      if (opts.signal) {
        if (opts.signal.aborted) {
          reject(ZpfError.cancelled("请求在发送前已取消"));
          return;
        }
        onAbort = () => {
          if (this.pending.delete(key)) {
            void this.notify(ZppMethod.CANCEL, {
              id,
              ...(opts.callId !== undefined ? { call_id: opts.callId } : {}),
            }).catch(() => {});
            reject(ZpfError.cancelled("请求已取消"));
          }
        };
        opts.signal.addEventListener("abort", onAbort, { once: true });
      }
      this.pending.set(key, { resolve, reject, onAbort, signal: opts.signal });
      this.#enqueueFrame(body).catch((err) => {
        if (this.pending.delete(key)) {
          if (onAbort && opts.signal) opts.signal.removeEventListener("abort", onAbort);
          reject(err);
        }
      });
    });
  }

  async notify(method, params = {}) {
    const env = {
      jsonrpc: "2.0",
      method,
      params,
    };
    const body = this.#encodeEnvelope(env);
    await this.#enqueueFrame(body);
  }

  async close() {
    if (this.closed) return;
    this.closed = true;
    await this.writeChain.catch(() => {});
    try {
      await this.writer.close();
    } catch {
      // 忽略底层管道已关闭
    }
    if (this.#activeReader) {
      try {
        await this.#activeReader.cancel();
      } catch {
        // 忽略读端取消异常
      }
    }
  }

  async #readLoop() {
    const reader = this.readable.getReader();
    this.#activeReader = reader;
    let buffer = new Uint8Array(0);
    let fatalErr = null;

    const appendChunk = (chunk) => {
      if (buffer.length === 0) {
        buffer = chunk;
        return;
      }
      const next = new Uint8Array(buffer.length + chunk.length);
      next.set(buffer, 0);
      next.set(chunk, buffer.length);
      buffer = next;
    };

    try {
      while (!this.closed) {
        const { value, done } = await reader.read();
        if (done) break;
        if (!value || value.length === 0) continue;
        appendChunk(value);

        while (buffer.length >= 4) {
          const dv = new DataView(buffer.buffer, buffer.byteOffset, buffer.byteLength);
          const frameLen = dv.getUint32(0, false);
          if (frameLen > this.maxFrameSize) {
            throw ZpfError.resourceExhausted(
              `收到的 ZPP 帧长度 ${frameLen} 超过 max_frame_size ${this.maxFrameSize}`,
            );
          }
          if (buffer.length < 4 + frameLen) {
            break;
          }
          const frameBytes = buffer.slice(4, 4 + frameLen);
          buffer = buffer.subarray(4 + frameLen);
          const msg = this.#decodeEnvelope(frameBytes);
          this.#dispatchIncoming(msg);
        }
      }
    } catch (err) {
      fatalErr =
        err instanceof ZpfError
          ? err
          : ZpfError.pluginFault(`ZPP 读取循环异常: ${err?.message ?? String(err)}`);
    } finally {
      this.closed = true;
      const closeErr = fatalErr ?? ZpfError.unavailable("ZPP 连接已断开", false);
      for (const [, entry] of this.pending) {
        if (entry.onAbort && entry.signal) {
          entry.signal.removeEventListener("abort", entry.onAbort);
        }
        entry.reject(closeErr);
      }
      this.pending.clear();
      for (const [, stream] of this.streams) {
        stream.onConnectionClosed(closeErr);
      }
      this.streams.clear();
      try {
        reader.releaseLock();
      } catch {
        // ignore
      }
    }
  }

  #dispatchIncoming(msg) {
    if (!msg || typeof msg !== "object" || msg.jsonrpc !== "2.0") {
      throw ZpfError.invalidArgument("非法 JSON-RPC 2.0 消息");
    }

    // 1. 应答消息（含 id 且无 method）
    if (msg.id !== undefined && msg.method === undefined) {
      const key = BigInt(msg.id).toString();
      const entry = this.pending.get(key);
      if (!entry) return;
      this.pending.delete(key);
      if (entry.onAbort && entry.signal) {
        entry.signal.removeEventListener("abort", entry.onAbort);
      }
      if (msg.error !== undefined && msg.error !== null) {
        entry.reject(ZpfError.fromRpcError(msg.error));
      } else {
        entry.resolve(msg.result);
      }
      return;
    }

    const method = msg.method;
    const params = msg.params ?? {};

    // 2. 通知消息（无 id）
    if (msg.id === undefined || msg.id === null) {
      if (method === ZppMethod.STREAM_FRAME) {
        const s = this.streams.get(BigInt(params.sid));
        if (s) s.onFrame(params);
      } else if (method === ZppMethod.STREAM_GRANT) {
        const s = this.streams.get(BigInt(params.sid));
        if (s) s.onGrant(params.credit);
      } else if (method === ZppMethod.STREAM_CANCEL) {
        const sid = BigInt(params.sid);
        const s = this.streams.get(sid);
        if (s) {
          s.onPeerCancel(params.reason);
          this.streams.delete(sid);
        }
      } else if (method === ZppMethod.CANCEL) {
        if (params.call_id !== undefined && params.call_id !== null) {
          const ac = this.inboundAbortControllers.get(BigInt(params.call_id).toString());
          if (ac) ac.abort();
        }
        if (params.id !== undefined && Number(params.id) !== 0) {
          const ac = this.inboundAbortControllers.get(`rpc:${BigInt(params.id).toString()}`);
          if (ac) ac.abort();
        }
      }
      return;
    }

    // 3. 入站请求消息（含 id 与 method）
    const reqId = msg.id;
    if (method === ZppMethod.PING) {
      const reply = { jsonrpc: "2.0", id: reqId, result: { seq: params.seq ?? 0 } };
      void this.#enqueueFrame(this.#encodeEnvelope(reply)).catch(() => {});
      return;
    }

    if (method === ZppMethod.ZPP_SHUTDOWN) {
      Promise.resolve(this.shutdownHandler ? this.shutdownHandler() : undefined)
        .then(() => {
          const reply = { jsonrpc: "2.0", id: reqId, result: {} };
          return this.#enqueueFrame(this.#encodeEnvelope(reply));
        })
        .finally(() => {
          void this.close();
        });
      return;
    }

    const ac = new AbortController();
    const rpcKey = `rpc:${BigInt(reqId).toString()}`;
    const callKey =
      params.call_id !== undefined && params.call_id !== null
        ? BigInt(params.call_id).toString()
        : null;
    this.inboundAbortControllers.set(rpcKey, ac);
    if (callKey) this.inboundAbortControllers.set(callKey, ac);

    Promise.resolve()
      .then(async () => {
        if (!this.requestHandler) {
          throw ZpfError.internal("未绑定 ZPP 入站请求处理器");
        }
        return await this.requestHandler(method, params, ac.signal);
      })
      .then((result) => {
        const reply = { jsonrpc: "2.0", id: reqId, result: result ?? {} };
        return this.#enqueueFrame(this.#encodeEnvelope(reply));
      })
      .catch((err) => {
        let zerr;
        if (ac.signal.aborted && !(err instanceof ZpfError)) {
          zerr = ZpfError.cancelled("调用已取消");
        } else if (err instanceof ZpfError) {
          zerr = err;
        } else {
          zerr = ZpfError.pluginFault(err?.message ?? String(err));
        }
        const reply = { jsonrpc: "2.0", id: reqId, error: zerr.toRpcError() };
        return this.#enqueueFrame(this.#encodeEnvelope(reply));
      })
      .finally(() => {
        this.inboundAbortControllers.delete(rpcKey);
        if (callKey) this.inboundAbortControllers.delete(callKey);
      });
  }
}
