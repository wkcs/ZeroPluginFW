import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import {
  definePlugin,
  HostContext,
  runPluginSession,
  ZppConnection,
  ZppMethod,
} from "../src/index.mjs";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "../../..");
const SDK_INDEX = path.resolve(__dirname, "../src/index.mjs");

test("zpf bindgen --lang ts 生成的 bindings.ts 在 Node 22 下直接运行：覆盖一元、result<stream>、资源句柄与 $release", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "zpf-ts-bindgen-test-"));
  const witPath = path.join(tmpDir, "calc.wit");
  fs.writeFileSync(
    witPath,
    `package demo:calc@1.0.0;

interface api {
  /// @open
  variant step {
    tick(u32),
    done(string),
  }

  resource counter {
    constructor(initial: u32);
    add: func(delta: u32) -> u32;
    watch: func(times: u32) -> result<stream<step>, string>;
  }

  sum-pair: func(pair: tuple<u64, u64>) -> u64;
}
`,
    "utf8",
  );

  const zpfBin = path.join(REPO_ROOT, "target/debug/zpf");
  execFileSync(zpfBin, [
    "bindgen",
    "--contract",
    witPath,
    "--side",
    "both",
    "--lang",
    "ts",
    "--out",
    tmpDir,
  ]);

  let tsCode = fs.readFileSync(path.join(tmpDir, "bindings.ts"), "utf8");
  tsCode = tsCode.replace('"@zpf/plugin-sdk"', JSON.stringify(pathToFileURL(SDK_INDEX).href));
  const rewrittenTs = path.join(tmpDir, "bindings_local.ts");
  fs.writeFileSync(rewrittenTs, tsCode, "utf8");

  const gen = await import(pathToFileURL(rewrittenTs).href);
  let releasedCount = 0;

  // 1. 使用生成的 implementApi 定义服务端插件
  const serverPlugin = definePlugin({
    async init(ctx) {
      await ctx.register(
        gen.implementApi({
          async sumPair([a, b]) {
            return a + b;
          },
          async counterNew(initial) {
            let cur = initial;
            return gen.Counter.local({
              async add(delta) {
                cur += delta;
                return cur;
              },
              async *watch(times) {
                if (times === 0) {
                  return;
                }
                for (let i = 1; i <= times; i++) {
                  yield { tag: "tick", val: cur + i };
                }
                yield { tag: "done", val: `final=${cur + times}` };
              },
              onRelease() {
                releasedCount += 1;
              },
            });
          },
        }),
      );
    },
  });

  // 2. 建立模拟内核路由连接两端（clientCtx -> hostConn -> serverPlugin）
  const c2s = new TransformStream();
  const s2c = new TransformStream();
  const hostConn = new ZppConnection(c2s.readable, s2c.writable, { isChild: false });

  // 简易匿名对象表路由：handle 100 -> serverPlugin 接口，101+ -> 匿名对象 token
  let nextAnonHandle = 101n;
  const anonHandleToToken = new Map();

  hostConn.requestHandler = async (method, params) => {
    if (method === ZppMethod.ZPP_HELLO) {
      return {
        protocol_version: 1,
        codec: "msgpack",
        max_frame_size: 1024 * 1024,
        initial_credit: 16,
        plugin_id: params.plugin_id,
        worker_threads: 1,
      };
    }
    if (method === ZppMethod.HOST_REGISTER) {
      return { registration: 1 };
    }
    if (method === ZppMethod.HOST_REGISTER_ANONYMOUS) {
      const h = nextAnonHandle++;
      anonHandleToToken.set(h, BigInt(params.token));
      return { handle: h };
    }
    throw new Error(`unexpected host request: ${method}`);
  };

  const sessionPromise = runPluginSession({
    readable: s2c.readable,
    writable: c2s.writable,
    pluginId: "demo.calc@1.0.0",
    pluginDef: serverPlugin,
  });

  await new Promise((r) => setTimeout(r, 20));
  await hostConn.request(ZppMethod.PLUGIN_INIT, { config: new Uint8Array(0) });
  await hostConn.request(ZppMethod.PLUGIN_START, {});

  // 构造客户端侧桥接连接以使用生成的 ApiClient
  const clientC2H = new TransformStream();
  const clientH2C = new TransformStream();
  const clientSideConn = new ZppConnection(clientH2C.readable, clientC2H.writable, {
    isChild: true,
  });
  const clientHostSide = new ZppConnection(clientC2H.readable, clientH2C.writable, {
    isChild: false,
  });

  clientHostSide.requestHandler = async (method, params) => {
    if (method === ZppMethod.HOST_LOOKUP_ONE) {
      return { handle: 100n };
    }
    if (method === ZppMethod.HOST_INVOKE) {
      const target = BigInt(params.target);
      const objectId = target === 100n ? 0n : (anonHandleToToken.get(target) ?? 0n);
      return await hostConn.request(ZppMethod.PLUGIN_INVOKE, {
        call_id: params.call_id,
        object_id: objectId,
        method: params.method,
        payload: params.payload,
        codec: params.codec,
        handles: params.handles,
        meta: params.meta,
      });
    }
    if (method === ZppMethod.STREAM_OPEN) {
      const target = BigInt(params.target);
      const objectId = target === 100n ? 0n : (anonHandleToToken.get(target) ?? 0n);
      const outSid = 200n + BigInt(params.sid);
      const clientSid = BigInt(params.sid);

      hostConn.streams.set(outSid, {
        onFrame(p) {
          void clientHostSide.notify(ZppMethod.STREAM_FRAME, { ...p, sid: clientSid });
        },
        onGrant(c) {
          void clientHostSide.notify(ZppMethod.STREAM_GRANT, { sid: clientSid, credit: c });
        },
        onPeerCancel(r) {
          void clientHostSide.notify(ZppMethod.STREAM_CANCEL, { sid: clientSid, reason: r });
        },
        onConnectionClosed() {},
      });
      clientHostSide.streams.set(clientSid, {
        onFrame(p) {
          void hostConn.notify(ZppMethod.STREAM_FRAME, { ...p, sid: outSid });
        },
        onGrant(c) {
          void hostConn.notify(ZppMethod.STREAM_GRANT, { sid: outSid, credit: c });
        },
        onPeerCancel(r) {
          void hostConn.notify(ZppMethod.STREAM_CANCEL, { sid: outSid, reason: r });
        },
        onConnectionClosed() {},
      });

      return await hostConn.request(ZppMethod.STREAM_OPEN, {
        call_id: params.call_id,
        sid: outSid,
        object_id: objectId,
        method: params.method,
        payload: params.payload,
        codec: params.codec,
        handles: params.handles,
        meta: params.meta,
        initial_credit: params.initial_credit,
        max_frame_size: params.max_frame_size,
      });
    }
    if (method === ZppMethod.HOST_RELEASE) {
      const h = BigInt(params.handle);
      const token = anonHandleToToken.get(h);
      if (token !== undefined) {
        anonHandleToToken.delete(h);
        await hostConn.request(ZppMethod.PLUGIN_INVOKE, {
          call_id: 999,
          object_id: token,
          method: "$release",
          payload: new Uint8Array(0),
          codec: 0,
          handles: [],
          meta: { caller: "kernel", origin: [], headers: [] },
        });
      }
      return {};
    }
    return {};
  };

  const clientCtx = new HostContext(clientSideConn, "demo.caller@1.0.0");
  const api = await gen.ApiClient.lookup(clientCtx);

  // A. 测试 u64 tuple 一元调用
  const sum = await api.sumPair([1000000000000n, 2345678901234n]);
  assert.equal(sum, 3345678901234n);

  // B. 测试资源构造、方法调用与 result<stream<step>, string>
  const counter = await api.counterNew(10);
  assert.equal(await counter.add(5), 15);

  const watchRes = await counter.watch(2);
  assert.equal(watchRes.tag, "ok");
  const steps = [];
  for await (const s of watchRes.val) {
    steps.push(s);
  }
  assert.deepEqual(steps, [
    { tag: "tick", val: 16 },
    { tag: "tick", val: 17 },
    { tag: "done", val: "final=17" },
  ]);

  // C. 测试 dispose() 释放句柄触发服务端 $release 回调
  assert.equal(releasedCount, 0);
  await counter.dispose();
  assert.equal(releasedCount, 1);

  await clientSideConn.close();
  await clientHostSide.close();
  await hostConn.request(ZppMethod.PLUGIN_STOP, {});
  await hostConn.request(ZppMethod.ZPP_SHUTDOWN, {});
  await hostConn.close();
  await sessionPromise;
  fs.rmSync(tmpDir, { recursive: true, force: true });
});
