// JS 一致性测试消费者插件：完整实现与 native/wasm echo-consumer 对齐的转调、ACL 探测与能力对象操作。

import { BORROW_FLAG, Codec, definePlugin, ErrorCode, ZpfError } from "@zpf/plugin-sdk";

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

function payloadUtf8(payload) {
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(payload);
  } catch {
    throw ZpfError.invalidArgument("载荷不是 UTF-8");
  }
}

export default definePlugin({
  async init(ctx) {
    await ctx.register("test.consumer/relay@1.0.0", {});
    const echo = await ctx.lookupOne("test.echo/echo@^1", "", "rebindable");
    const initReply = await ctx.invoke(echo, "echo", enc("init"), Codec.RAW);
    const initEcho = dec(initReply.payload);
    const objects = new Map();

    const getObject = (name) => {
      const h = objects.get(name);
      if (!h) throw ZpfError.invalidArgument(`没有名为 ${name} 的对象`);
      return h;
    };

    const takeObject = (name) => {
      const h = objects.get(name);
      if (!h) throw ZpfError.invalidArgument(`没有名为 ${name} 的对象`);
      objects.delete(name);
      return h;
    };

    const callEchoWithHandles = async (method, wireHandles) => {
      let peer = null;
      try {
        peer = await ctx.lookupOne("test.echo/echo@^1", "zpf.provider=test.echo2", "sticky");
      } catch {
        peer = null;
      }
      const target = peer ?? echo;
      try {
        return await ctx.invokeRaw(
          target,
          method,
          new Uint8Array(0),
          Codec.RAW,
          {},
          wireHandles,
        );
      } finally {
        if (peer) await ctx.releaseQuietly(peer.id);
      }
    };

    return {
      async stop() {
        for (const [, h] of objects) {
          await h.release();
        }
        objects.clear();
      },

      async invoke(call) {
        switch (call.method) {
          case "ping":
            return await ctx.invoke(echo, "echo", call.payload, call.codec);
          case "whoami":
            return await ctx.invoke(echo, "whoami", call.payload, call.codec);
          case "relay-panic":
            return await ctx.invoke(echo, "panic", call.payload, call.codec);
          case "relay-sleep":
            return await ctx.invoke(echo, "sleep", call.payload, call.codec);
          case "self-check":
            return {
              payload: enc(`consumer:ok;init-echo=${initEcho}`),
              codec: Codec.RAW,
            };
          case "acl-probe": {
            await ctx.lookupOne("test.forbidden/x@^1", "", "rebindable");
            return { payload: enc("unexpected: 查找没有被拒绝"), codec: Codec.RAW };
          }
          default:
            break;
        }

        if (!call.method.startsWith("obj-")) {
          throw ZpfError.invalidArgument(`方法不存在: ${call.method}`);
        }

        const arg = payloadUtf8(call.payload);
        switch (call.method) {
          case "obj-make": {
            const colon = arg.indexOf(":");
            if (colon < 0) {
              throw ZpfError.invalidArgument("obj-make 的载荷是 <名字>:<token>");
            }
            const name = arg.slice(0, colon);
            const token = arg.slice(colon + 1);
            const reply = await ctx.invoke(echo, "obj-new", enc(token), Codec.RAW);
            if (!reply.handles || reply.handles.length === 0) {
              throw ZpfError.internal("obj-new 的应答没有带句柄");
            }
            const handle = reply.handles[reply.handles.length - 1];
            const idStr = handle.id.toString();
            const old = objects.get(name);
            objects.set(name, handle);
            if (old) await old.release();
            return { payload: enc(idStr), codec: Codec.RAW };
          }
          case "obj-call": {
            const obj = getObject(arg);
            return await ctx.invoke(obj.service(), "obj-whoami", new Uint8Array(0), Codec.RAW);
          }
          case "obj-stream": {
            const obj = getObject(arg);
            const s = await ctx.openStream(
              obj.service(),
              "obj-stream",
              new Uint8Array(0),
              Codec.RAW,
            );
            await s.sendEnd();
            let got = "";
            while (true) {
              const frame = await s.recvFrame();
              if (frame.kind === "data") {
                got += dec(frame.data);
              } else if (frame.kind === "end") {
                break;
              } else if (frame.kind === "failed") {
                throw frame.error;
              }
            }
            return { payload: enc(got), codec: Codec.RAW };
          }
          case "obj-drop": {
            const obj = takeObject(arg);
            await obj.release();
            return { payload: enc("dropped"), codec: Codec.RAW };
          }
          case "obj-borrow-probe":
          case "obj-borrow-keep": {
            const obj = getObject(arg);
            const targetMethod =
              call.method === "obj-borrow-probe" ? "obj-borrow-probe" : "obj-keep";
            return await callEchoWithHandles(targetMethod, [obj.id | BORROW_FLAG]);
          }
          case "obj-give": {
            const obj = takeObject(arg);
            const oldSvc = obj.service();
            const wireId = obj.intoWire();
            const keptReply = await callEchoWithHandles("obj-keep", [wireId]);
            const kept = dec(keptReply.payload);
            let after;
            try {
              const r = await ctx.invoke(oldSvc, "obj-whoami", new Uint8Array(0), Codec.RAW);
              after = `ok:${dec(r.payload)}`;
            } catch (e) {
              after = ERROR_CODE_NAMES[e?.code] ?? String(e?.code ?? "Unknown");
            }
            return {
              payload: enc(`kept=${kept};after-give=${after}`),
              codec: Codec.RAW,
            };
          }
          default:
            throw ZpfError.invalidArgument(`方法不存在: ${call.method}`);
        }
      },
    };
  },
});
