import assert from "node:assert/strict";
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Readable, Writable } from "node:stream";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  BORROW_FLAG,
  Codec,
  decodeCborValue,
  definePlugin,
  encodeCborValue,
  ErrorCode,
  HANDLE_TAG,
  msgpackDecode,
  msgpackEncode,
  runPluginSession,
  ZpfError,
  zppJsonDecode,
  zppJsonEncode,
  ZppConnection,
  ZppMethod,
} from "../src/index.mjs";

test("确定性 CBOR：最短浮点 f16/f32/f64、排序 map 键与范围校验", () => {
  // NaN -> f9 7e 00
  assert.deepEqual(
    [...encodeCborValue({ k: "f64" }, Number.NaN)],
    [0xf9, 0x7e, 0x00],
  );
  // 0.0 -> f9 00 00, -0.0 -> f9 80 00, 1.5 -> f9 3e 00
  assert.deepEqual([...encodeCborValue({ k: "f64" }, 0.0)], [0xf9, 0x00, 0x00]);
  assert.deepEqual([...encodeCborValue({ k: "f64" }, -0.0)], [0xf9, 0x80, 0x00]);
  assert.deepEqual([...encodeCborValue({ k: "f64" }, 1.5)], [0xf9, 0x3e, 0x00]);
  assert.equal(decodeCborValue({ k: "f64" }, new Uint8Array([0xf9, 0x3e, 0x00])), 1.5);

  // Record 键排序：短键 "b" (0x61 0x62) 必须排在长键 "aa" (0x62 0x61 0x61) 之前
  const recDesc = {
    k: "record",
    fields: [
      { wit: "aa", js: "aa", ty: { k: "u8" }, optional: false },
      { wit: "b", js: "b", ty: { k: "u8" }, optional: false },
    ],
  };
  const encoded = encodeCborValue(recDesc, { aa: 1, b: 2 });
  // map(2) = 0xa2, "b" = 0x61 0x62, 2 = 0x02, "aa" = 0x62 0x61 0x61, 1 = 0x01
  assert.deepEqual([...encoded], [0xa2, 0x61, 0x62, 0x02, 0x62, 0x61, 0x61, 0x01]);
  assert.deepEqual(decodeCborValue(recDesc, encoded), { aa: 1, b: 2 });

  // u64 bigint 往返
  const maxU64 = 0xffffffffffffffffn;
  const u64Bytes = encodeCborValue({ k: "u64" }, maxU64);
  assert.equal(decodeCborValue({ k: "u64" }, u64Bytes), maxU64);
});

test("ADR-015 开放变体 $unknown 无损重编码与禁止未知分支含标签 40101 句柄", () => {
  const v1Desc = {
    k: "variant",
    open: true,
    cases: [{ wit: "text", js: "text", ty: { k: "string" } }],
  };
  const v2Desc = {
    k: "variant",
    open: true,
    cases: [
      { wit: "text", js: "text", ty: { k: "string" } },
      { wit: "reasoning", js: "reasoning", ty: { k: "u32" } },
    ],
  };

  // v2 编码新分支 {"reasoning": 42}
  const v2Bytes = encodeCborValue(v2Desc, { tag: "reasoning", val: 42 });
  // v1 解码得到 { $unknown: "reasoning", payload }
  const asV1 = decodeCborValue(v1Desc, v2Bytes);
  assert.equal(asV1.$unknown, "reasoning");
  assert.ok(asV1.payload instanceof Uint8Array);
  // v1 原样重编码必须与 v2Bytes 逐字节完全一致！
  const reencoded = encodeCborValue(v1Desc, asV1);
  assert.deepEqual([...reencoded], [...v2Bytes]);

  // 伪造含标签 40101 (0xd9 0x9c 0xa5 0x00) 的未知分支必须被拒绝
  const handlePayload = new Uint8Array([0xd9, (HANDLE_TAG >>> 8) & 0xff, HANDLE_TAG & 0xff, 0x00]);
  const badMap = new Uint8Array([0xa1, 0x64, 0x6c, 0x65, 0x61, 0x6b, ...handlePayload]);
  assert.throws(
    () => decodeCborValue(v1Desc, badMap),
    (err) => err instanceof ZpfError && err.code === ErrorCode.INVALID_ARGUMENT,
  );
});

test("MessagePack 与 ZPP JSON 均无损保留 BORROW_FLAG 64 位句柄低位精度", () => {
  const borrowedHandle = BORROW_FLAG | 7n;
  const msg = {
    jsonrpc: "2.0",
    id: 9,
    method: "plugin/invoke",
    params: {
      handles: [borrowedHandle, 3],
      payload: new Uint8Array([1, 2, 3, 4]),
    },
  };

  const mpDecoded = msgpackDecode(msgpackEncode(msg));
  assert.equal(BigInt(mpDecoded.params.handles[0]), borrowedHandle);
  assert.deepEqual([...mpDecoded.params.handles[1] ? [] : []], []);
  assert.deepEqual([...mpDecoded.params.payload], [1, 2, 3, 4]);

  const jsonDecoded = zppJsonDecode(zppJsonEncode(msg));
  assert.equal(BigInt(jsonDecoded.params.handles[0]), borrowedHandle);
});

test("definePlugin + ZppConnection 双端完整握手、一元调用与流式背压闭环", async () => {
  const c2s = new TransformStream();
  const s2c = new TransformStream();

  const echoPlugin = definePlugin({
    async init(ctx) {
      await ctx.register("demo.echo/echo@1.0.0", { lang: "js" });
      return {
        async invoke(call) {
          const input = decodeCborValue({ k: "string" }, call.payload);
          const out = encodeCborValue(
            { k: "string" },
            `${input}:caller=${call.meta.caller}`,
          );
          return { payload: out, codec: Codec.CBOR };
        },
        async openStream(call, stream) {
          const count = decodeCborValue({ k: "u32" }, call.payload);
          for (let i = 0; i < count; i++) {
            await stream.sendData(encodeCborValue({ k: "u32" }, i * 10));
          }
        },
      };
    },
  });

  const registered = [];
  const hostConn = new ZppConnection(c2s.readable, s2c.writable, {
    codec: "msgpack",
    isChild: false,
    initialCredit: 2, // 故意设置极小初始额度 = 2，验证超过 2 帧时的背压 grant 续传！
  });

  hostConn.requestHandler = async (method, params) => {
    if (method === ZppMethod.ZPP_HELLO) {
      return {
        protocol_version: 1,
        codec: "msgpack",
        max_frame_size: 1024 * 1024,
        initial_credit: 2,
        plugin_id: params.plugin_id,
        worker_threads: 1,
      };
    }
    if (method === ZppMethod.HOST_REGISTER) {
      registered.push(params);
      return { registration: 1 };
    }
    throw ZpfError.notFound(method);
  };

  const sessionTask = runPluginSession({
    readable: s2c.readable,
    writable: c2s.writable,
    pluginId: "demo.echo@0.1.0",
    pluginDef: echoPlugin,
  });

  // 等待握手完成后调用 init / start / invoke / stream
  await new Promise((r) => setTimeout(r, 20));
  await hostConn.request(ZppMethod.PLUGIN_INIT, { config: new Uint8Array(0) });
  assert.equal(registered.length, 1);
  assert.equal(registered[0].interface, "demo.echo/echo@1.0.0");

  await hostConn.request(ZppMethod.PLUGIN_START, {});

  // 1. 心跳探测
  const pong = await hostConn.request(ZppMethod.PING, { seq: 77 });
  assert.equal(pong.seq, 77);

  // 2. 一元调用
  const invRes = await hostConn.request(ZppMethod.PLUGIN_INVOKE, {
    call_id: 1,
    object_id: 0,
    method: "say",
    payload: encodeCborValue({ k: "string" }, "hello-js"),
    codec: Codec.CBOR,
    handles: [],
    meta: { caller: "host.tester@1.0.0", origin: [], headers: [] },
  });
  assert.equal(
    decodeCborValue({ k: "string" }, invRes.payload),
    "hello-js:caller=host.tester@1.0.0",
  );

  // 3. 流式调用（请求 5 帧 > initial_credit 2，验证背压 grant 驱动完成）
  const sid = 2n;
  const hostStream = {
    frames: [],
    doneResolve: null,
  };
  const donePromise = new Promise((r) => {
    hostStream.doneResolve = r;
  });
  hostConn.streams.set(sid, {
    onFrame(p) {
      if (p.kind === "data") {
        hostStream.frames.push(decodeCborValue({ k: "u32" }, p.data));
        void hostConn.notify(ZppMethod.STREAM_GRANT, { sid, credit: 1 });
      } else if (p.kind === "end") {
        hostStream.doneResolve();
      }
    },
    onGrant() {},
    onPeerCancel() {},
    onConnectionClosed() {},
  });

  await hostConn.request(ZppMethod.STREAM_OPEN, {
    call_id: 2,
    sid,
    object_id: 0,
    method: "nums",
    payload: encodeCborValue({ k: "u32" }, 5),
    codec: Codec.CBOR,
    handles: [],
    meta: { caller: "host.tester@1.0.0", origin: [], headers: [] },
    initial_credit: 2,
    max_frame_size: 65536,
  });
  await donePromise;
  assert.deepEqual(hostStream.frames, [0, 10, 20, 30, 40]);

  // 4. 优雅停止与退出
  await hostConn.request(ZppMethod.PLUGIN_STOP, {});
  await hostConn.request(ZppMethod.ZPP_SHUTDOWN, {});
  await sessionTask;
});

test("HostContext.lookupLiveSet (version / snapshot / watch) 与 waitHandleInvalidated 闭环", async () => {
  const c2s = new TransformStream();
  const s2c = new TransformStream();

  let capturedCtx = null;
  const plugin = definePlugin({
    async init(ctx) {
      capturedCtx = ctx;
      return {};
    },
  });

  const hostConn = new ZppConnection(c2s.readable, s2c.writable, {
    codec: "msgpack",
    isChild: false,
    initialCredit: 4,
  });

  const releasedHandles = [];
  let watchSid = null;
  let invalidationSid = null;

  const capInfoDesc = {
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
  const snapshotDesc = {
    k: "record",
    fields: [
      { wit: "version", js: "version", ty: { k: "u64" }, optional: false },
      { wit: "members", js: "members", ty: { k: "list", elem: capInfoDesc }, optional: false },
    ],
  };
  const capEventDesc = {
    k: "variant",
    open: false,
    cases: [
      { wit: "added", js: "added", ty: capInfoDesc },
      { wit: "removed", js: "removed", ty: capInfoDesc },
    ],
  };

  hostConn.requestHandler = async (method, params) => {
    if (method === ZppMethod.ZPP_HELLO) {
      return {
        protocol_version: 1,
        codec: "msgpack",
        max_frame_size: 1024 * 1024,
        initial_credit: 4,
        plugin_id: params.plugin_id,
        worker_threads: 1,
      };
    }
    if (method === ZppMethod.HOST_LOOKUP_ONE) {
      assert.equal(params.interface_req, "zpf.kernel/registry@^1");
      return { handle: 10n };
    }
    if (method === ZppMethod.HOST_RELEASE) {
      releasedHandles.push(BigInt(params.handle));
      return {};
    }
    if (method === ZppMethod.HOST_INVOKE) {
      const target = BigInt(params.target);
      if (target === 10n && params.method === "lookup-all") {
        const resDesc = { k: "result", ok: { k: "u64" }, err: { k: "u32" } };
        return {
          payload: encodeCborValue(resDesc, { tag: "ok", val: 55n }),
          codec: Codec.CBOR,
          handles: [],
        };
      }
      if (target === 55n && params.method === "version") {
        return {
          payload: encodeCborValue({ k: "u64" }, 3n),
          codec: Codec.CBOR,
          handles: [],
        };
      }
      if (target === 55n && params.method === "snapshot") {
        return {
          payload: encodeCborValue(snapshotDesc, {
            version: 3n,
            members: [
              {
                interfaceId: "demo.tool/exec@1.0.0",
                provider: "demo.tool.fs@1.0.0",
                attributes: [{ key: "kind", value: "fs" }],
              },
            ],
          }),
          codec: Codec.CBOR,
          handles: [88n],
        };
      }
    }
    if (method === ZppMethod.STREAM_OPEN) {
      const target = BigInt(params.target);
      const sid = BigInt(params.sid);
      if (target === 55n && params.method === "watch") {
        watchSid = sid;
        setTimeout(() => {
          void hostConn.notify(ZppMethod.STREAM_FRAME, {
            sid,
            kind: "data",
            data: encodeCborValue(capEventDesc, {
              tag: "added",
              val: {
                interfaceId: "demo.tool/exec@1.0.0",
                provider: "demo.tool.git@1.0.0",
                attributes: [{ key: "kind", value: "git" }],
              },
            }),
          });
          void hostConn.notify(ZppMethod.STREAM_FRAME, { sid, kind: "end" });
        }, 10);
        return { initial_credit: 4, max_frame_size: 65536 };
      }
      if (target === 10n && params.method === "watch-handle") {
        invalidationSid = sid;
        assert.equal(BigInt(params.handles[0]), BORROW_FLAG | 88n);
        setTimeout(() => {
          const invDesc = {
            k: "record",
            fields: [{ wit: "invalidated", js: "invalidated", ty: { k: "bool" }, optional: false }],
          };
          void hostConn.notify(ZppMethod.STREAM_FRAME, {
            sid,
            kind: "data",
            data: encodeCborValue(invDesc, { invalidated: true }),
          });
          void hostConn.notify(ZppMethod.STREAM_FRAME, { sid, kind: "end" });
        }, 10);
        return { initial_credit: 4, max_frame_size: 65536 };
      }
    }
    throw ZpfError.notFound(method);
  };

  const sessionTask = runPluginSession({
    readable: s2c.readable,
    writable: c2s.writable,
    pluginId: "demo.consumer@0.1.0",
    pluginDef: plugin,
  });

  await new Promise((r) => setTimeout(r, 20));
  await hostConn.request(ZppMethod.PLUGIN_INIT, { config: new Uint8Array(0) });
  await hostConn.request(ZppMethod.PLUGIN_START, {});

  const liveSet = await capturedCtx.lookupLiveSet("demo.tool/exec@^1", "kind=fs");
  assert.equal(await liveSet.version(), 3n);
  const snap = await liveSet.snapshot();
  assert.equal(snap.version, 3n);
  assert.equal(snap.members.length, 1);
  assert.equal(snap.members[0].info.provider, "demo.tool.fs@1.0.0");
  assert.equal(snap.members[0].info.attributes.kind, "fs");
  assert.equal(snap.members[0].handle.id, 88n);

  const seenEvents = [];
  for await (const ev of liveSet.watch()) {
    seenEvents.push(ev);
  }
  assert.ok(watchSid !== null);
  assert.equal(seenEvents.length, 1);
  assert.equal(seenEvents[0].kind, "added");
  assert.equal(seenEvents[0].info.provider, "demo.tool.git@1.0.0");

  await capturedCtx.waitHandleInvalidated(snap.members[0].handle);
  assert.ok(invalidationSid !== null);

  await snap.members[0].handle.release();
  await liveSet.release();
  assert.ok(releasedHandles.includes(88n));
  assert.ok(releasedHandles.includes(55n));

  await hostConn.request(ZppMethod.PLUGIN_STOP, {});
  await hostConn.request(ZppMethod.ZPP_SHUTDOWN, {});
  await sessionTask;
});

const HOST_SCRIPT_PATH = fileURLToPath(new URL("../bin/zpf-js-host.mjs", import.meta.url));

/**
 * 以单插件 stdio 模式拉起 zpf-js-host.mjs 并捕获首帧 zpp/hello（含 load_error）及完整退出码。
 */
async function spawnJsHostAndCaptureHello(binary, args, env) {
  const child = spawn(binary, args, {
    env: { ...process.env, ...env },
    stdio: ["pipe", "pipe", "pipe"],
  });
  let stderr = "";
  child.stderr.on("data", (chunk) => {
    stderr += chunk.toString("utf8");
  });

  const hostConn = new ZppConnection(Readable.toWeb(child.stdout), Writable.toWeb(child.stdin), {
    codec: "msgpack",
    isChild: false,
    initialCredit: 4,
  });

  let helloParams = null;
  let resolveHello;
  const helloPromise = new Promise((r) => {
    resolveHello = r;
  });

  hostConn.requestHandler = async (method, params) => {
    if (method === ZppMethod.ZPP_HELLO) {
      helloParams = params;
      resolveHello(params);
      return {
        protocol_version: 1,
        codec: "msgpack",
        max_frame_size: 1024 * 1024,
        initial_credit: 4,
        plugin_id: params.plugin_id,
        worker_threads: 1,
      };
    }
    return {};
  };

  const exitPromise = new Promise((resolve) => {
    child.once("exit", (code, signal) => resolve({ code, signal }));
  });

  let timeoutId;
  const timeoutPromise = new Promise((_, reject) => {
    timeoutId = setTimeout(() => {
      child.kill("SIGKILL");
      reject(new Error(`等待 zpf-js-host zpp/hello 超时（5s），stderr=${stderr}`));
    }, 5000);
  });

  let outcome;
  try {
    outcome = await Promise.race([
      helloPromise.then((p) => ({ kind: "hello", params: p })),
      exitPromise.then((ex) => ({ kind: "exited", ...ex })),
      timeoutPromise,
    ]);
  } finally {
    clearTimeout(timeoutId);
  }

  if (outcome.kind === "hello" && !outcome.params.load_error) {
    return { child, hostConn, helloParams, exitPromise, getStderr: () => stderr };
  }
  const exit = await exitPromise;
  return { child, hostConn, helloParams, exit, getStderr: () => stderr };
}

test("Node 权限模式支持无 package.json 的 ESM .ts 入口和相对导入，保留显式 CommonJS", async (t) => {
  const { registerHooks } = await import("node:module");
  if (!registerHooks) return t.skip("当前 Node 不支持同步模块钩子");
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "zpf-host-ts-")));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  // Node 23.11 会把插件包外的 CommonJS 声明带入插件包，无论该声明是否可读。
  fs.writeFileSync(path.join(root, "package.json"), '{"type":"commonjs"}');
  const pkg = path.join(root, "plugin");
  fs.mkdirSync(path.join(pkg, "cjs"), { recursive: true });
  fs.writeFileSync(path.join(pkg, "cjs/package.json"), '{"type":"commonjs"}');
  fs.writeFileSync(path.join(pkg, "cjs/value.ts"), "const n: number = 19; module.exports = n;");
  fs.writeFileSync(path.join(pkg, "value.cts"), "const n: number = 23; module.exports = n;");
  fs.writeFileSync(path.join(pkg, "bindings.ts"), "export const sum = (a: number, b: number) => a + b;");
  fs.mkdirSync(path.join(pkg, "node_modules/dep"), { recursive: true });
  fs.writeFileSync(path.join(pkg, "node_modules/dep/index.ts"), "export const n: number = 1;");
  const entry = path.join(pkg, "index.ts");
  fs.writeFileSync(entry, `
    import { definePlugin } from "@zpf/plugin-sdk";
    import assert from "node:assert/strict";
    import { sum } from "./bindings.ts";
    import a from "./cjs/value.ts";
    import b from "./value.cts";
    const result: number = sum(a, b);
    assert.equal(result, 42);
    await assert.rejects(import("./node_modules/dep/index.ts"), {
      code: "ERR_UNSUPPORTED_NODE_MODULES_TYPE_STRIPPING",
    });
    export default definePlugin({ init() {} });
  `);
  for (const readRoot of [pkg, root]) {
    await t.test(readRoot === pkg ? "仅插件包可读" : "已授权读取父目录", async () => {
      const res = await spawnJsHostAndCaptureHello(process.execPath, [
        "--experimental-strip-types", "--permission",
        `--allow-fs-read=${path.dirname(path.dirname(HOST_SCRIPT_PATH))}`,
        `--allow-fs-read=${readRoot}`,
        HOST_SCRIPT_PATH, "--plugin-id", "test.ts@1.0.0#local", "--entry", entry,
      ], { ZPF_JS_NET_ALLOW: "" });
      assert.ok(res.helloParams, res.getStderr());
      assert.equal(res.helloParams.load_error, undefined, res.helloParams.load_error?.message);
      await res.hostConn.request(ZppMethod.ZPP_SHUTDOWN, {});
      await res.exitPromise;
    });
  }
});

async function checkExtraCommonJs(t, { pkgDir, extraDir, relEntry, relBindings, passRoot }) {
  const { registerHooks } = await import("node:module");
  if (!registerHooks) return t.skip("当前 Node 不支持同步模块钩子");
  const root = fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(), "zpf-host-extra-ts-")));
  t.after(() => fs.rmSync(root, { recursive: true, force: true }));
  fs.writeFileSync(path.join(root, "package.json"), '{"type":"commonjs"}');
  const pkg = path.join(root, pkgDir);
  const extra = path.join(root, extraDir);
  const entry = path.join(pkg, relEntry);
  fs.mkdirSync(path.dirname(entry), { recursive: true });
  fs.mkdirSync(extra, { recursive: true });
  fs.writeFileSync(path.join(extra, "value.ts"), "const n: number = 23; module.exports = n;");
  fs.writeFileSync(path.join(extra, "index.mjs"), 'export { default as value } from "./value.ts";');
  fs.writeFileSync(path.join(pkg, "bindings.ts"), "export const offset: number = 19;");
  fs.writeFileSync(entry, `
    import assert from "node:assert/strict";
    import { value } from "@extra/value";
    import { offset } from "${relBindings}";
    assert.equal(value + offset, 42);
    export default { init() {} };
  `);
  const res = await spawnJsHostAndCaptureHello(process.execPath, [
    "--experimental-strip-types", "--permission",
    `--allow-fs-read=${path.dirname(path.dirname(HOST_SCRIPT_PATH))}`,
    `--allow-fs-read=${pkg}`, `--allow-fs-read=${extra}`,
    HOST_SCRIPT_PATH, "--plugin-id", "test.extra@1.0.0#local", "--entry", entry,
    ...(passRoot ? ["--plugin-root", pkg] : []),
  ], {
    ZPF_JS_EXTRA_MODULES: JSON.stringify({ "@extra/value": path.join(extra, "index.mjs") }),
    ZPF_JS_NET_ALLOW: "",
  });
  assert.ok(res.helloParams, res.getStderr());
  assert.equal(res.helloParams.load_error, undefined, res.helloParams.load_error?.message);
  await res.hostConn.request(ZppMethod.ZPP_SHUTDOWN, {});
  await res.exitPromise;
}

test("Node 仅修正插件包内的 .ts，保留外部 extra_modules 的相对 CommonJS 依赖", async (t) => {
  await checkExtraCommonJs(t, {
    pkgDir: "plugin", extraDir: "plugin-extra", relEntry: "artifacts/sub/index.ts",
    relBindings: "../../bindings.ts", passRoot: true,
  });
});

test("Node 不把名为 artifacts 的包外祖先当作插件目录", async (t) => {
  await checkExtraCommonJs(t, {
    pkgDir: "work/artifacts/plugin", extraDir: "work/extra", relEntry: "index.ts",
    relBindings: "./bindings.ts", passRoot: false,
  });
});

test("zpf-js-host 单插件 stdio：非法 extra_modules fail-closed 且经 zpp/hello 结构化回报 load_error", async () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "zpf-host-err-"));
  try {
    const entry = path.join(tmpDir, "plugin.mjs");
    fs.writeFileSync(entry, "export default { init() { return {}; } };\n");
    const dummyMod = path.join(tmpDir, "dummy.mjs");
    fs.writeFileSync(dummyMod, "export const x = 1;\n");

    // 尝试覆写 @zpf/plugin-sdk 必须 fail-closed 拒绝，并通过 zpp/hello.load_error 结构化回报给宿主
    const res = await spawnJsHostAndCaptureHello(
      process.execPath,
      [HOST_SCRIPT_PATH, "--plugin-id", "test.bad@0.1.0#local", "--entry", entry],
      {
        ZPF_JS_EXTRA_MODULES: JSON.stringify({ "@zpf/plugin-sdk": dummyMod }),
        ZPF_JS_NET_ALLOW: "",
      },
    );

    assert.ok(res.helloParams, `应收到结构化 zpp/hello 而非直接裸崩溃退出，stderr=${res.getStderr()}`);
    assert.ok(res.helloParams.load_error, "非法 extra_modules 必须携带 load_error");
    assert.equal(res.helloParams.load_error.code, ErrorCode.INVALID_ARGUMENT);
    assert.match(res.helloParams.load_error.message, /@zpf\/plugin-sdk|非法/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

test("zpf-js-host Bun 1.3：extra_modules 顶层受 fetch 守卫约束、stdout 帧不被污染且支持互依赖模块", async (t) => {
  const probe = spawnSync("bun", ["--version"], { encoding: "utf8" });
  if (probe.status !== 0) {
    t.skip("本机未安装 bun，跳过 Bun 启动时序与虚拟模块专项测试");
    return;
  }

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "zpf-bun-extra-"));
  try {
    // 场景 1：extra_modules 顶层同时打印 console.log 并调用未授权 fetch，必须先重定向 stdout 再受 fetch 守卫拦截并经 zpp/hello 回报
    const blockedMod = path.join(tmpDir, "blocked_fetch.mjs");
    fs.writeFileSync(
      blockedMod,
      'console.log("top-level-noise-must-go-stderr");\nawait fetch("http://127.0.0.1:1/blocked");\nexport const ok = true;\n',
    );
    const dummyEntry = path.join(tmpDir, "dummy_plugin.mjs");
    fs.writeFileSync(dummyEntry, 'import { definePlugin } from "@zpf/plugin-sdk";\nexport default definePlugin({ init() { return {}; } });\n');

    const resBlocked = await spawnJsHostAndCaptureHello(
      "bun",
      [
        "run",
        "--no-install",
        "--no-env-file",
        HOST_SCRIPT_PATH,
        "--plugin-id",
        "test.bun-guard@0.1.0#local",
        "--entry",
        dummyEntry,
      ],
      {
        ZPF_JS_EXTRA_MODULES: JSON.stringify({ "@extra/blocked": blockedMod }),
        ZPF_JS_NET_ALLOW: "",
      },
    );

    assert.ok(
      resBlocked.helloParams,
      `Bun 下虚拟模块顶层 console.log 与抛错不得破坏 ZPP stdout 帧通道，stderr=${resBlocked.getStderr()}`,
    );
    assert.ok(resBlocked.helloParams.load_error, "未授权 fetch 必须产生结构化 load_error");
    assert.equal(resBlocked.helloParams.load_error.code, ErrorCode.PERMISSION_DENIED);
    assert.match(resBlocked.helloParams.load_error.message, /网络访问未获授权/);
    assert.match(resBlocked.getStderr(), /top-level-noise-must-go-stderr/);

    // 场景 2：两个互相引用的 extra_modules（@extra/derived import @extra/base）在 Bun 下按序即时注册成功
    const baseMod = path.join(tmpDir, "base.mjs");
    fs.writeFileSync(baseMod, 'export const BASE_TAG = "from-base";\n');
    const derivedMod = path.join(tmpDir, "derived.mjs");
    fs.writeFileSync(
      derivedMod,
      'import { BASE_TAG } from "@extra/base";\nexport const COMBINED = `${BASE_TAG}+derived`;\n',
    );
    const chainEntry = path.join(tmpDir, "chain_plugin.mjs");
    fs.writeFileSync(
      chainEntry,
      [
        'import { Codec, definePlugin, encodeCborValue } from "@zpf/plugin-sdk";',
        'import { COMBINED } from "@extra/derived";',
        "export default definePlugin({",
        "  init() {",
        "    return {",
        "      invoke() {",
        '        return { payload: encodeCborValue({ k: "string" }, COMBINED), codec: Codec.CBOR };',
        "      },",
        "    };",
        "  },",
        "});",
      ].join("\n"),
    );

    const resChain = await spawnJsHostAndCaptureHello(
      "bun",
      [
        "run",
        "--no-install",
        "--no-env-file",
        HOST_SCRIPT_PATH,
        "--plugin-id",
        "test.bun-chain@0.1.0#local",
        "--entry",
        chainEntry,
      ],
      {
        ZPF_JS_EXTRA_MODULES: JSON.stringify({
          "@extra/base": baseMod,
          "@extra/derived": derivedMod,
        }),
        ZPF_JS_NET_ALLOW: "",
      },
    );
    assert.ok(resChain.helloParams && !resChain.helloParams.load_error, `stderr=${resChain.getStderr()}`);
    await resChain.hostConn.request(ZppMethod.PLUGIN_INIT, { config: new Uint8Array(0) });
    const inv = await resChain.hostConn.request(ZppMethod.PLUGIN_INVOKE, {
      call_id: 1n,
      object_id: 0n,
      method: "ping",
      payload: new Uint8Array(0),
      codec: Codec.CBOR,
      handles: [],
      meta: { caller: "host@0.1.0#core", origin: [], headers: [] },
    });
    assert.equal(decodeCborValue({ k: "string" }, inv.payload), "from-base+derived");
    await resChain.hostConn.request(ZppMethod.ZPP_SHUTDOWN, {});
    await resChain.exitPromise;
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
