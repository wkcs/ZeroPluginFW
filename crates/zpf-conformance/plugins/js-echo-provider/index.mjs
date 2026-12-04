// JS 一致性测试提供者插件：完整实现与 native/wasm echo-provider 对齐的契约方法、流、取消与匿名能力对象。

import { Codec, definePlugin, ErrorCode, ZpfError } from "@zpf/plugin-sdk";

const enc = (s) => new TextEncoder().encode(String(s));
const dec = (b) => new TextDecoder().decode(b);

const ERROR_CODE_NAMES = {
  [ErrorCode.NOT_FOUND]: "NotFound",
  [ErrorCode.UNAVAILABLE]: "Unavailable",
  [ErrorCode.PERMISSION_DENIED]: "PermissionDenied",
  [ErrorCode.INVALID_ARGUMENT]: "InvalidArgument",
  [ErrorCode.INCOMPATIBLE]: "Incompatible",
  [ErrorCode.DEADLINE_EXCEEDED]: "DeadlineExceeded",
  [ErrorCode.CANCELLED]: "Cancelled",
  [ErrorCode.RESOURCE_EXHAUSTED]: "ResourceExhausted",
  [ErrorCode.PLUGIN_FAULT]: "PluginFault",
  [ErrorCode.INTERNAL]: "Internal",
};

function parseDecimalU64(payload, what) {
  let text;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(payload).trim();
  } catch {
    throw ZpfError.invalidArgument(`${what} 需要十进制数字载荷`);
  }
  if (!/^\d+$/.test(text)) {
    throw ZpfError.invalidArgument(`${what} 需要十进制数字载荷`);
  }
  const val = BigInt(text);
  if (val > 0xffffffffffffffffn) {
    throw ZpfError.invalidArgument(`${what} 数字超出 u64 范围`);
  }
  return val;
}

function singleHandle(call) {
  if (!Array.isArray(call.handles) || call.handles.length !== 1) {
    throw ZpfError.invalidArgument(`${call.method} 需要恰好一个句柄参数`);
  }
  return call.handles[0];
}

export default definePlugin({
  async init(ctx) {
    await ctx.register("test.echo/echo@1.0.0", {});
    const name = ctx.pluginId().split("@")[0] ?? "test.echo";
    const stats = {
      started: 0,
      cancelled: 0,
      streamStarted: 0,
      streamSent: 0,
      streamStopped: 0,
    };
    const releases = new Map();
    let kept = null;
    let savedNote = "";

    const whoamiOn = async (svc) => {
      return await ctx.invoke(svc, "obj-whoami", new Uint8Array(0), Codec.RAW);
    };

    return {
      async stop() {
        if (kept) {
          const old = kept;
          kept = null;
          await old.release();
        }
      },

      async exportState() {
        return enc(JSON.stringify({ stats, savedNote }));
      },

      async importState(bytes) {
        if (bytes.length === 0) return;
        const parsed = JSON.parse(dec(bytes));
        if (parsed.stats) Object.assign(stats, parsed.stats);
        if (typeof parsed.savedNote === "string") savedNote = parsed.savedNote;
      },

      async invoke(call) {
        if (call.objectId !== 0n) {
          if (call.method === "obj-whoami") {
            return { payload: enc(`object=${call.objectId}`), codec: Codec.RAW };
          }
          if (call.method === "$release") {
            releases.set(call.objectId, (releases.get(call.objectId) ?? 0) + 1);
            return { payload: new Uint8Array(0), codec: Codec.RAW };
          }
          throw ZpfError.invalidArgument(`对象方法不存在: ${call.method}`);
        }

        switch (call.method) {
          case "obj-new": {
            const token = parseDecimalU64(call.payload, "obj-new");
            const handle = await ctx.registerAnonymous(token);
            return {
              payload: enc(handle.id.toString()),
              codec: Codec.RAW,
              handles: [handle],
            };
          }
          case "obj-release-count": {
            const token = parseDecimalU64(call.payload, "obj-release-count");
            const cnt = releases.get(token) ?? 0;
            return { payload: enc(String(cnt)), codec: Codec.RAW };
          }
          case "obj-borrow-probe": {
            const handle = singleHandle(call);
            const usedReply = await whoamiOn(handle.service());
            const used = dec(usedReply.payload);
            let transfer;
            try {
              await ctx.invokeRaw(
                handle.service(),
                "obj-whoami",
                new Uint8Array(0),
                Codec.RAW,
                {},
                [handle.id],
              );
              transfer = "ok";
            } catch (e) {
              transfer = ERROR_CODE_NAMES[e?.code] ?? String(e?.code ?? "Unknown");
            }
            return {
              payload: enc(`used=${used};transfer=${transfer}`),
              codec: Codec.RAW,
            };
          }
          case "obj-keep": {
            const handle = singleHandle(call);
            const idStr = handle.id.toString();
            const old = kept;
            kept = handle;
            if (old) await old.release();
            return { payload: enc(idStr), codec: Codec.RAW };
          }
          case "obj-kept-call": {
            if (!kept) {
              throw ZpfError.invalidArgument("没有留下的句柄");
            }
            return await whoamiOn(kept.service());
          }
          case "obj-kept-drop": {
            const old = kept;
            kept = null;
            if (old) await old.release();
            return { payload: enc("dropped"), codec: Codec.RAW };
          }
          case "echo": {
            const prefix = enc(`${name}:`);
            const out = new Uint8Array(prefix.length + call.payload.length);
            out.set(prefix, 0);
            out.set(call.payload, prefix.length);
            return { payload: out, codec: call.codec };
          }
          case "raw-echo": {
            return { payload: call.payload, codec: call.codec };
          }
          case "pid": {
            const pid = globalThis.process?.pid ?? 0;
            return { payload: enc(String(pid)), codec: Codec.RAW };
          }
          case "set-note": {
            savedNote = dec(call.payload);
            return { payload: enc("ok"), codec: Codec.RAW };
          }
          case "get-note": {
            return { payload: enc(savedNote), codec: Codec.RAW };
          }
          case "sleep": {
            const millis = Number(parseDecimalU64(call.payload, "sleep"));
            stats.started += 1;
            if (call.signal?.aborted) {
              stats.cancelled += 1;
              throw ZpfError.cancelled("sleep 在开始前已取消");
            }
            await new Promise((resolve, reject) => {
              const onAbort = () => {
                clearTimeout(timer);
                stats.cancelled += 1;
                reject(ZpfError.cancelled("sleep 已取消"));
              };
              const timer = setTimeout(() => {
                if (call.signal) {
                  call.signal.removeEventListener("abort", onAbort);
                }
                resolve();
              }, millis);
              if (call.signal) {
                call.signal.addEventListener("abort", onAbort, { once: true });
              }
            });
            return { payload: enc("slept"), codec: Codec.RAW };
          }
          case "panic": {
            throw ZpfError.pluginFault(`${name} 的 panic 方法被调用`, true);
          }
          case "fail": {
            const num = Number(parseDecimalU64(call.payload, "fail"));
            if (num < 1 || num > 10) {
              throw ZpfError.invalidArgument(`无效的错误码 ${num}`);
            }
            throw new ZpfError(num, "fail 方法按请求失败", { fatal: false });
          }
          case "whoami": {
            const origin = (call.meta.origin ?? [])
              .map((o) => `${o.name}@${o.version}#${o.publisher}`)
              .join(",");
            const caller = call.meta.caller ?? "";
            const tp = call.meta.traceparent ?? "";
            return {
              payload: enc(`caller=${caller};origin=${origin};traceparent=${tp}`),
              codec: Codec.RAW,
            };
          }
          case "cancelled_count":
            return { payload: enc(String(stats.cancelled)), codec: Codec.RAW };
          case "started_count":
            return { payload: enc(String(stats.started)), codec: Codec.RAW };
          case "stream_started_count":
            return { payload: enc(String(stats.streamStarted)), codec: Codec.RAW };
          case "stream_sent_count":
            return { payload: enc(String(stats.streamSent)), codec: Codec.RAW };
          case "stream_stopped_count":
            return { payload: enc(String(stats.streamStopped)), codec: Codec.RAW };
          default:
            throw ZpfError.invalidArgument(`方法不存在: ${call.method}`);
        }
      },

      async openStream(call, streamSession) {
        if (call.objectId !== 0n) {
          if (call.method === "obj-stream") {
            await streamSession.sendData(enc(`object=${call.objectId}`));
            return;
          }
          throw ZpfError.invalidArgument(`对象流方法不存在: ${call.method}`);
        }

        if (call.method === "count") {
          const n = Number(parseDecimalU64(call.payload, "count"));
          stats.streamStarted += 1;
          streamSession.accept();
          for (let i = 0; i < n; i++) {
            try {
              await streamSession.sendData(enc(String(i)));
              stats.streamSent += 1;
            } catch {
              stats.streamStopped += 1;
              return;
            }
          }
          return;
        }

        if (call.method === "echo") {
          stats.streamStarted += 1;
          streamSession.accept();
          while (true) {
            const frame = await streamSession.recvFrame();
            if (frame.kind === "data") {
              try {
                await streamSession.sendData(frame.data);
              } catch {
                stats.streamStopped += 1;
                return;
              }
            } else if (frame.kind === "end") {
              return;
            } else if (frame.kind === "failed") {
              stats.streamStopped += 1;
              return;
            }
          }
        }

        throw ZpfError.invalidArgument(`方法不存在: ${call.method}`);
      },
    };
  },
});
