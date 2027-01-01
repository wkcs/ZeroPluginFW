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
  DEADLINE_NONE,
  decodeCborValue,
  definePlugin,
  encodeCborValue,
  ErrorCode,
  HANDLE_TAG,
  KernelScope,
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

test("KernelScope / registerScoped / ext@2.0.0 全部方法、watchExt 流与 zpf-hook-handle 自动分发闭环", async () => {
  const c2s = new TransformStream();
  const s2c = new TransformStream();

  let capturedCtx = null;
  let fallbackCalls = 0;

  const plugin = definePlugin({
    async init(ctx) {
      capturedCtx = ctx;
      ctx.registerHookHandler("static-guard", async (req) => {
        if (new TextDecoder().decode(req.payload) === "bad") {
          return {
            decision: { kind: "deny", reason: "static-denied" },
          };
        }
        return { decision: { kind: "allow", reason: null } };
      });
      ctx.registerHookHandler("err-handler", async () => {
        throw ZpfError.permissionDenied("hook-denied");
      });
      return {
        async invoke(call) {
          fallbackCalls += 1;
          return {
            payload: encodeCborValue({ k: "string" }, `fallback:${call.method}`),
            codec: Codec.CBOR,
          };
        },
      };
    },
  });

  const KERNEL_ERR_DESC = {
    k: "record",
    fields: [
      { wit: "code", js: "code", ty: { k: "u32" }, optional: false },
      { wit: "message", js: "message", ty: { k: "string" }, optional: false },
      { wit: "details", js: "details", ty: { k: "option", inner: { k: "bytes" } }, optional: true },
      { wit: "retryable", js: "retryable", ty: { k: "bool" }, optional: false },
    ],
  };
  const KV_LIST_DESC = {
    k: "list",
    elem: {
      k: "record",
      fields: [
        { wit: "key", js: "key", ty: { k: "string" }, optional: false },
        { wit: "value", js: "value", ty: { k: "string" }, optional: false },
      ],
    },
  };
  const HOOK_POINT_DESC = {
    k: "record",
    fields: [
      { wit: "id", js: "id", ty: { k: "string" }, optional: false },
      { wit: "mode", js: "mode", ty: { k: "enum", open: false, cases: ["observe", "transform", "gate", "collect"] }, optional: false },
      { wit: "payload-type", js: "payloadType", ty: { k: "string" }, optional: false },
      { wit: "matcher-field", js: "matcherField", ty: { k: "option", inner: { k: "string" } }, optional: true },
      { wit: "timeout-ms", js: "timeoutMs", ty: { k: "option", inner: { k: "u64" } }, optional: true },
      { wit: "fail", js: "fail", ty: { k: "enum", open: false, cases: ["open", "closed"] }, optional: false },
      { wit: "aliases", js: "aliases", ty: { k: "list", elem: { k: "string" } }, optional: false },
      { wit: "doc", js: "doc", ty: { k: "string" }, optional: false },
    ],
  };
  const SUB_DESC = {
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
  const FIRE_CTX_DESC = {
    k: "record",
    fields: [
      { wit: "attrs", js: "attrs", ty: KV_LIST_DESC, optional: false },
      { wit: "await-observers", js: "awaitObservers", ty: { k: "bool" }, optional: false },
    ],
  };
  const DECISION_OUTCOME_DESC = {
    k: "record",
    fields: [
      { wit: "kind", js: "kind", ty: { k: "enum", open: false, cases: ["allow", "ask", "defer", "deny"] }, optional: false },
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
  const HOOK_OUTCOME_RES_DESC = { k: "result", ok: HOOK_OUTCOME_DESC, err: KERNEL_ERR_DESC };
  const HOOK_HANDLE_ARGS_DESC = {
    k: "record",
    fields: [
      { wit: "point", js: "point", ty: { k: "string" }, optional: false },
      { wit: "handler", js: "handler", ty: { k: "string" }, optional: false },
      { wit: "payload", js: "payload", ty: { k: "bytes" }, optional: false },
      { wit: "ctx", js: "ctx", ty: FIRE_CTX_DESC, optional: false },
    ],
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

  const hostConn = new ZppConnection(c2s.readable, s2c.writable, {
    codec: "msgpack",
    isChild: false,
    initialCredit: 4,
  });

  const released = [];
  const unregistered = [];
  const recordedExtCalls = [];
  let failBindReg = false;
  let capturedSubHandler = null;
  let nextReg = 10n;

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
    if (method === ZppMethod.HOST_REGISTER) {
      return { registration: nextReg++ };
    }
    if (method === ZppMethod.HOST_UNREGISTER) {
      unregistered.push(BigInt(params.registration));
      return {};
    }
    if (method === ZppMethod.HOST_LOOKUP_ONE) {
      if (params.interface_req === "zpf.kernel/scope@^2") return { handle: 100n };
      if (params.interface_req === "zpf.kernel/ext@^2") return { handle: 200n };
      throw ZpfError.notFound(params.interface_req);
    }
    if (method === ZppMethod.HOST_RELEASE) {
      released.push(BigInt(params.handle));
      return {};
    }
    if (method === ZppMethod.HOST_INVOKE) {
      const target = BigInt(params.target);
      const handles = (params.handles ?? []).map((x) => BigInt(x));
      if (target === 100n && params.method === "root") {
        return {
          payload: new Uint8Array([0xd9, 0x9c, 0xa5, 0x00]),
          codec: Codec.CBOR,
          handles: [301n],
        };
      }
      if ((target === 301n || target === 302n) && params.method === "scope.child") {
        return {
          payload: new Uint8Array([0xd9, 0x9c, 0xa5, 0x00]),
          codec: Codec.CBOR,
          handles: [302n],
        };
      }
      if ((target === 301n || target === 302n) && params.method === "scope.id") {
        return {
          payload: encodeCborValue({ k: "u64" }, target === 301n ? 1n : 2n),
          codec: Codec.CBOR,
          handles: [],
        };
      }
      if ((target === 301n || target === 302n) && params.method === "scope.label") {
        return {
          payload: encodeCborValue({ k: "string" }, target === 301n ? "sess" : "child"),
          codec: Codec.CBOR,
          handles: [],
        };
      }
      if ((target === 301n || target === 302n) && params.method === "scope.bind-registration") {
        if (failBindReg) {
          return {
            payload: encodeCborValue(
              { k: "result", ok: null, err: KERNEL_ERR_DESC },
              {
                tag: "err",
                val: { code: ErrorCode.NOT_FOUND, message: "scope gone", details: null, retryable: false },
              },
            ),
            codec: Codec.CBOR,
            handles: [],
          };
        }
        return {
          payload: encodeCborValue({ k: "result", ok: null, err: KERNEL_ERR_DESC }, { tag: "ok", val: null }),
          codec: Codec.CBOR,
          handles: [],
        };
      }
      if (target === 200n) {
        recordedExtCalls.push({
          method: params.method,
          handles,
          deadlineMs: params.meta?.deadline_ms,
          payload: params.payload,
        });
        if (
          params.method === "declare-point" ||
          params.method === "unsubscribe" ||
          params.method === "declare-extension-point" ||
          params.method === "withdraw"
        ) {
          return {
            payload: encodeCborValue({ k: "result", ok: null, err: KERNEL_ERR_DESC }, { tag: "ok", val: null }),
            codec: Codec.CBOR,
            handles: [],
          };
        }
        if (params.method === "subscribe") {
          const decodedSub = decodeCborValue(
            {
              k: "record",
              fields: [
                { wit: "sub", js: "sub", ty: SUB_DESC, optional: false },
                { wit: "s", js: "s", ty: { k: "option", inner: { k: "borrow", resource: "scope", wrap: () => null } }, optional: true },
              ],
            },
            params.payload,
            (idx) => idx,
          );
          capturedSubHandler = decodedSub.sub.handler;
          assert.equal(decodedSub.sub.priority, -15);
          return {
            payload: encodeCborValue({ k: "result", ok: { k: "u64" }, err: KERNEL_ERR_DESC }, { tag: "ok", val: 41n }),
            codec: Codec.CBOR,
            handles: [],
          };
        }
        if (params.method === "contribute") {
          return {
            payload: encodeCborValue({ k: "result", ok: { k: "u64" }, err: KERNEL_ERR_DESC }, { tag: "ok", val: 88n }),
            codec: Codec.CBOR,
            handles: [],
          };
        }
        if (params.method === "fire") {
          return {
            payload: encodeCborValue(HOOK_OUTCOME_RES_DESC, {
              tag: "ok",
              val: {
                decision: { kind: "ask", reason: "need-ok" },
                replace: new Uint8Array([9, 8]),
                patch: null,
                updatedInput: null,
                context: [new Uint8Array([1, 2])],
                halt: null,
                message: "ok-msg",
              },
            }),
            codec: Codec.CBOR,
            handles: [],
          };
        }
        if (params.method === "list-points") {
          return {
            payload: encodeCborValue({ k: "list", elem: HOOK_POINT_DESC }, [
              {
                id: "demo.gate",
                mode: "gate",
                payloadType: "",
                matcherField: "tool",
                timeoutMs: 1000n,
                fail: "closed",
                aliases: ["old.gate"],
                doc: "gate doc",
              },
            ]),
            codec: Codec.CBOR,
            handles: [],
          };
        }
        if (params.method === "list-subscriptions") {
          return {
            payload: encodeCborValue(
              {
                k: "list",
                elem: {
                  k: "record",
                  fields: [
                    { wit: "id", js: "id", ty: { k: "u64" }, optional: false },
                    { wit: "subscriber", js: "subscriber", ty: { k: "string" }, optional: false },
                    { wit: "sub", js: "sub", ty: SUB_DESC, optional: false },
                    { wit: "dormant", js: "dormant", ty: { k: "bool" }, optional: false },
                  ],
                },
              },
              [
                {
                  id: 41n,
                  subscriber: "demo.js@1.0.0",
                  sub: {
                    point: "demo.gate",
                    handler: capturedSubHandler ?? "h",
                    matcher: "^bash$",
                    filter: [{ key: "env", value: "prod" }],
                    priority: -15,
                    timeoutMs: 500n,
                  },
                  dormant: false,
                },
              ],
            ),
            codec: Codec.CBOR,
            handles: [],
          };
        }
        if (params.method === "list-contributions") {
          return {
            payload: encodeCborValue(
              {
                k: "list",
                elem: {
                  k: "record",
                  fields: [
                    { wit: "id", js: "id", ty: { k: "u64" }, optional: false },
                    { wit: "owner", js: "owner", ty: { k: "string" }, optional: false },
                    { wit: "point", js: "point", ty: { k: "string" }, optional: false },
                    { wit: "descriptor", js: "descriptor", ty: { k: "bytes" }, optional: false },
                  ],
                },
              },
              [
                {
                  id: 88n,
                  owner: "demo.js@1.0.0",
                  point: "demo.tools",
                  descriptor: new TextEncoder().encode("desc"),
                },
              ],
            ),
            codec: Codec.CBOR,
            handles: [],
          };
        }
      }
    }
    if (method === ZppMethod.STREAM_OPEN) {
      const sid = BigInt(params.sid);
      assert.equal(BigInt(params.target), 200n);
      assert.equal(params.method, "watch");
      assert.equal(BigInt(params.meta.deadline_ms), DEADLINE_NONE);
      setTimeout(() => {
        void hostConn.notify(ZppMethod.STREAM_FRAME, {
          sid,
          kind: "data",
          data: encodeCborValue(EXT_EVENT_DESC, {
            tag: "subscribed",
            val: [41n, "demo.js@1.0.0"],
          }),
        });
        void hostConn.notify(ZppMethod.STREAM_FRAME, {
          sid,
          kind: "data",
          data: encodeCborValue(EXT_EVENT_DESC, { tag: "withdrawn", val: 88n }),
        });
        void hostConn.notify(ZppMethod.STREAM_FRAME, { sid, kind: "end" });
      }, 10);
      return { initial_credit: 4, max_frame_size: 65536 };
    }
    throw ZpfError.notFound(method);
  };

  const sessionTask = runPluginSession({
    readable: s2c.readable,
    writable: c2s.writable,
    pluginId: "demo.js@1.0.0",
    pluginDef: plugin,
  });

  await new Promise((r) => setTimeout(r, 20));
  await hostConn.request(ZppMethod.PLUGIN_INIT, { config: new Uint8Array(0) });
  await hostConn.request(ZppMethod.PLUGIN_START, {});

  // 1. KernelScope 生命周期与 registerScoped（含失败自动 unregister 回滚）
  const rootScope = await capturedCtx.createScope("sess");
  assert.ok(rootScope instanceof KernelScope);
  assert.equal(await rootScope.id(), 1n);
  assert.equal(await rootScope.label(), "sess");

  const childScope = await rootScope.child("child");
  assert.equal(await childScope.id(), 2n);
  assert.equal(await childScope.label(), "child");

  const regOk = await capturedCtx.registerScoped(childScope, "demo.js/ephemeral@1.0.0", { k: "v" });
  assert.equal(regOk, 10n);
  assert.deepEqual(unregistered, []);

  failBindReg = true;
  await assert.rejects(
    () => capturedCtx.registerScoped(childScope, "demo.js/fail@1.0.0"),
    (err) => err instanceof ZpfError && err.code === ErrorCode.NOT_FOUND,
  );
  assert.deepEqual(unregistered, [11n]);
  failBindReg = false;

  // 2. declareHookPoint / hook / fire / declareExtensionPoint / contribute / list* / watchExt
  await capturedCtx.declareHookPoint(
    {
      id: "demo.gate",
      mode: "gate",
      matcherField: "tool",
      timeoutMs: 1000,
      fail: "closed",
      aliases: ["old.gate"],
      doc: "gate doc",
    },
    { scope: childScope },
  );

  const offHook = await capturedCtx.hook(
    "demo.gate",
    { matcher: "^bash$", filter: { env: "prod" }, priority: -15, timeoutMs: 500, scope: childScope },
    async (req) => ({
      replace: new Uint8Array([...req.payload, 0x21]),
      message: `from=${req.ctx.attrs.env}`,
    }),
  );
  assert.equal(offHook.id, 41n);

  const fireRes = await capturedCtx.fire("demo.gate", new Uint8Array([1, 2]), {
    attrs: { env: "prod" },
    awaitObservers: true,
  });
  assert.equal(fireRes.decision.kind, "ask");
  assert.equal(fireRes.decision.reason, "need-ok");
  assert.deepEqual([...fireRes.replace], [9, 8]);
  assert.equal(fireRes.context.length, 1);
  assert.equal(fireRes.message, "ok-msg");

  await capturedCtx.declareExtensionPoint("demo.tools", {
    schema: "schema-v1",
    doc: "tools",
    scope: childScope,
  });
  const contribId = await capturedCtx.contribute("demo.tools", new TextEncoder().encode("desc"), {
    scope: childScope,
  });
  assert.equal(contribId, 88n);

  const points = await capturedCtx.listPoints("demo.");
  assert.equal(points.length, 1);
  assert.equal(points[0].id, "demo.gate");

  const subs = await capturedCtx.listSubscriptions("demo.gate");
  assert.equal(subs.length, 1);
  assert.equal(subs[0].sub.priority, -15);
  assert.equal(subs[0].sub.filter.env, "prod");

  const contribs = await capturedCtx.listContributions("demo.tools");
  assert.equal(contribs.length, 1);
  assert.equal(new TextDecoder().decode(contribs[0].descriptor), "desc");

  const watchEvents = [];
  for await (const ev of capturedCtx.watchExt("demo.")) {
    watchEvents.push(ev);
  }
  assert.deepEqual(watchEvents, [
    { tag: "subscribed", val: [41n, "demo.js@1.0.0"] },
    { tag: "withdrawn", val: 88n },
  ]);

  // 校验 borrow 句柄位与 @timeout(none)
  const subRec = recordedExtCalls.find((c) => c.method === "subscribe");
  assert.deepEqual(subRec.handles, [BORROW_FLAG | 302n]);
  const fireRec = recordedExtCalls.find((c) => c.method === "fire");
  assert.equal(BigInt(fireRec.deadlineMs), DEADLINE_NONE);

  // 3. 入站 zpf-hook-handle 回环：命中 ctx.hook、命中 registerHookHandler、错误转 result.err、未命中回落 invoke
  const hookHit = await hostConn.request(ZppMethod.PLUGIN_INVOKE, {
    call_id: 100n,
    object_id: 0n,
    method: "zpf-hook-handle",
    payload: encodeCborValue(HOOK_HANDLE_ARGS_DESC, {
      point: "demo.gate",
      handler: capturedSubHandler,
      payload: new Uint8Array([0x41]),
      ctx: { attrs: [{ key: "env", value: "prod" }], awaitObservers: false },
    }),
    codec: Codec.CBOR,
    handles: [],
    meta: { caller: "zpf.kernel@2.0.0", origin: [], headers: [] },
  });
  const hookHitRes = decodeCborValue(HOOK_OUTCOME_RES_DESC, hookHit.payload);
  assert.equal(hookHitRes.tag, "ok");
  assert.deepEqual([...hookHitRes.val.replace], [0x41, 0x21]);
  assert.equal(hookHitRes.val.message, "from=prod");

  const staticHit = await hostConn.request(ZppMethod.PLUGIN_INVOKE, {
    call_id: 101n,
    object_id: 0n,
    method: "zpf-hook-handle",
    payload: encodeCborValue(HOOK_HANDLE_ARGS_DESC, {
      point: "demo.gate",
      handler: "static-guard",
      payload: new TextEncoder().encode("bad"),
      ctx: { attrs: [], awaitObservers: false },
    }),
    codec: Codec.CBOR,
    handles: [],
    meta: { caller: "zpf.kernel@2.0.0", origin: [], headers: [] },
  });
  const staticHitRes = decodeCborValue(HOOK_OUTCOME_RES_DESC, staticHit.payload);
  assert.equal(staticHitRes.tag, "ok");
  assert.equal(staticHitRes.val.decision.kind, "deny");
  assert.equal(staticHitRes.val.decision.reason, "static-denied");

  const errHit = await hostConn.request(ZppMethod.PLUGIN_INVOKE, {
    call_id: 102n,
    object_id: 0n,
    method: "zpf-hook-handle",
    payload: encodeCborValue(HOOK_HANDLE_ARGS_DESC, {
      point: "demo.gate",
      handler: "err-handler",
      payload: new Uint8Array(0),
      ctx: { attrs: [], awaitObservers: false },
    }),
    codec: Codec.CBOR,
    handles: [],
    meta: { caller: "zpf.kernel@2.0.0", origin: [], headers: [] },
  });
  const errHitRes = decodeCborValue(HOOK_OUTCOME_RES_DESC, errHit.payload);
  assert.equal(errHitRes.tag, "err");
  assert.equal(errHitRes.val.code, ErrorCode.PERMISSION_DENIED);
  assert.equal(errHitRes.val.message, "hook-denied");

  // 未注册 handler 回落至 userInstance.invoke
  const missHit = await hostConn.request(ZppMethod.PLUGIN_INVOKE, {
    call_id: 103n,
    object_id: 0n,
    method: "zpf-hook-handle",
    payload: encodeCborValue(HOOK_HANDLE_ARGS_DESC, {
      point: "demo.gate",
      handler: "unknown-handler",
      payload: new Uint8Array(0),
      ctx: { attrs: [], awaitObservers: false },
    }),
    codec: Codec.CBOR,
    handles: [],
    meta: { caller: "zpf.kernel@2.0.0", origin: [], headers: [] },
  });
  assert.equal(decodeCborValue({ k: "string" }, missHit.payload), "fallback:zpf-hook-handle");
  assert.equal(fallbackCalls, 1);

  // 4. 显式退订、撤回贡献、释放作用域
  await offHook();
  await capturedCtx.withdraw(contribId);
  await childScope.dispose();
  await rootScope.dispose();
  assert.ok(released.includes(302n));
  assert.ok(released.includes(301n));

  await hostConn.request(ZppMethod.PLUGIN_STOP, {});
  await hostConn.request(ZppMethod.ZPP_SHUTDOWN, {});
  await sessionTask;
});

test("registerScoped 并发回滚、子作用域本地级联清理、decision 校验、watchExt noDeadline:false 与 toAttrMap 防污染", async () => {
  const c2s = new TransformStream();
  const s2c = new TransformStream();
  let capturedCtx = null;
  let fallbackCount = 0;

  const plugin = definePlugin({
    async init(ctx) {
      capturedCtx = ctx;
      return {
        invoke(call) {
          fallbackCount += 1;
          return {
            payload: encodeCborValue({ k: "string" }, `fallback:${call.method}`),
            codec: Codec.CBOR,
          };
        },
      };
    },
  });

  const KERNEL_ERR_DESC = {
    k: "record",
    fields: [
      { wit: "code", js: "code", ty: { k: "u32" }, optional: false },
      { wit: "message", js: "message", ty: { k: "string" }, optional: false },
      { wit: "details", js: "details", ty: { k: "option", inner: { k: "bytes" } }, optional: true },
      { wit: "retryable", js: "retryable", ty: { k: "bool" }, optional: false },
    ],
  };
  const KV_LIST_DESC = {
    k: "list",
    elem: {
      k: "record",
      fields: [
        { wit: "key", js: "key", ty: { k: "string" }, optional: false },
        { wit: "value", js: "value", ty: { k: "string" }, optional: false },
      ],
    },
  };
  const FIRE_CTX_DESC = {
    k: "record",
    fields: [
      { wit: "attrs", js: "attrs", ty: KV_LIST_DESC, optional: false },
      { wit: "await-observers", js: "awaitObservers", ty: { k: "bool" }, optional: false },
    ],
  };
  const HOOK_HANDLE_ARGS_DESC = {
    k: "record",
    fields: [
      { wit: "point", js: "point", ty: { k: "string" }, optional: false },
      { wit: "handler", js: "handler", ty: { k: "string" }, optional: false },
      { wit: "payload", js: "payload", ty: { k: "bytes" }, optional: false },
      { wit: "ctx", js: "ctx", ty: FIRE_CTX_DESC, optional: false },
    ],
  };
  const HOOK_OUTCOME_DESC = {
    k: "record",
    fields: [
      {
        wit: "decision",
        js: "decision",
        ty: {
          k: "option",
          inner: {
            k: "record",
            fields: [
              { wit: "kind", js: "kind", ty: { k: "enum", open: false, cases: ["allow", "ask", "defer", "deny"] }, optional: false },
              { wit: "reason", js: "reason", ty: { k: "option", inner: { k: "string" } }, optional: true },
            ],
          },
        },
        optional: true,
      },
      { wit: "replace", js: "replace", ty: { k: "option", inner: { k: "bytes" } }, optional: true },
      { wit: "patch", js: "patch", ty: { k: "option", inner: { k: "string" } }, optional: true },
      { wit: "updated-input", js: "updatedInput", ty: { k: "option", inner: { k: "bytes" } }, optional: true },
      { wit: "context", js: "context", ty: { k: "list", elem: { k: "bytes" } }, optional: false },
      { wit: "halt", js: "halt", ty: { k: "option", inner: { k: "string" } }, optional: true },
      { wit: "message", js: "message", ty: { k: "option", inner: { k: "string" } }, optional: true },
    ],
  };
  const HOOK_OUTCOME_RES_DESC = { k: "result", ok: HOOK_OUTCOME_DESC, err: KERNEL_ERR_DESC };
  const SUB_DESC = {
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

  const hostConn = new ZppConnection(c2s.readable, s2c.writable, {
    codec: "msgpack",
    isChild: false,
    initialCredit: 4,
  });

  const unsubscribed = [];
  const unregistered = [];
  const released = [];
  const watchDeadlines = [];
  let nextReg = 1n;
  let nextSub = 1n;
  let nextScopeHandle = 500n;
  let releaseBindGate;
  const bindGate = new Promise((resolve) => {
    releaseBindGate = resolve;
  });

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
    if (method === ZppMethod.HOST_REGISTER) {
      return { registration: nextReg++ };
    }
    if (method === ZppMethod.HOST_UNREGISTER) {
      unregistered.push(BigInt(params.registration));
      return {};
    }
    if (method === ZppMethod.HOST_LOOKUP_ONE) {
      if (params.interface_req === "zpf.kernel/scope@^2") return { handle: 100n };
      if (params.interface_req === "zpf.kernel/ext@^2") return { handle: 200n };
      throw ZpfError.notFound(params.interface_req);
    }
    if (method === ZppMethod.HOST_RELEASE) {
      released.push(BigInt(params.handle));
      return {};
    }
    if (method === ZppMethod.HOST_INVOKE) {
      const target = BigInt(params.target);
      if (target === 100n && params.method === "root") {
        return {
          payload: new Uint8Array([0xd9, 0x9c, 0xa5, 0x00]),
          codec: Codec.CBOR,
          handles: [nextScopeHandle++],
        };
      }
      if (target >= 500n && params.method === "scope.child") {
        return {
          payload: new Uint8Array([0xd9, 0x9c, 0xa5, 0x00]),
          codec: Codec.CBOR,
          handles: [nextScopeHandle++],
        };
      }
      if (target >= 500n && params.method === "scope.bind-registration") {
        // 等待并发的另一个 ctx.register 完成后再让 bind-registration 失败
        await bindGate;
        return {
          payload: encodeCborValue(
            { k: "result", ok: null, err: KERNEL_ERR_DESC },
            { tag: "err", val: { code: ErrorCode.NOT_FOUND, message: "bind-failed", details: null, retryable: false } },
          ),
          codec: Codec.CBOR,
          handles: [],
        };
      }
      if (target === 200n && params.method === "subscribe") {
        return {
          payload: encodeCborValue({ k: "result", ok: { k: "u64" }, err: KERNEL_ERR_DESC }, { tag: "ok", val: nextSub++ }),
          codec: Codec.CBOR,
          handles: [],
        };
      }
      if (target === 200n && params.method === "unsubscribe") {
        const { id } = decodeCborValue(
          { k: "record", fields: [{ wit: "id", js: "id", ty: { k: "u64" }, optional: false }] },
          params.payload,
        );
        unsubscribed.push(BigInt(id));
        return {
          payload: encodeCborValue({ k: "result", ok: null, err: KERNEL_ERR_DESC }, { tag: "ok", val: null }),
          codec: Codec.CBOR,
          handles: [],
        };
      }
      if (target === 200n && params.method === "list-subscriptions") {
        return {
          payload: encodeCborValue(
            {
              k: "list",
              elem: {
                k: "record",
                fields: [
                  { wit: "id", js: "id", ty: { k: "u64" }, optional: false },
                  { wit: "subscriber", js: "subscriber", ty: { k: "string" }, optional: false },
                  { wit: "sub", js: "sub", ty: SUB_DESC, optional: false },
                  { wit: "dormant", js: "dormant", ty: { k: "bool" }, optional: false },
                ],
              },
            },
            [
              {
                id: 1n,
                subscriber: "demo.js@1.0.0",
                sub: {
                  point: "demo.pt",
                  handler: "h",
                  matcher: null,
                  filter: [
                    { key: "__proto__", value: "polluted" },
                    { key: "env", value: "prod" },
                  ],
                  priority: 0,
                  timeoutMs: null,
                },
                dormant: false,
              },
            ],
          ),
          codec: Codec.CBOR,
          handles: [],
        };
      }
    }
    if (method === ZppMethod.STREAM_OPEN) {
      watchDeadlines.push(params.meta?.deadline_ms);
      const sid = BigInt(params.sid);
      setTimeout(() => {
        void hostConn.notify(ZppMethod.STREAM_FRAME, { sid, kind: "end" });
      }, 5);
      return { initial_credit: 4, max_frame_size: 65536 };
    }
    throw ZpfError.notFound(method);
  };

  const sessionTask = runPluginSession({
    readable: s2c.readable,
    writable: c2s.writable,
    pluginId: "demo.js.fixes@1.0.0",
    pluginDef: plugin,
  });

  await new Promise((r) => setTimeout(r, 20));
  await hostConn.request(ZppMethod.PLUGIN_INIT, { config: new Uint8Array(0) });

  // 1. registerScoped 与另一 ctx.register(boundServer) 并发且前者 bindRegistration 失败时，后者 bound server 仍完好保留
  const rootScope = await capturedCtx.createScope("root");
  const failingBound = {
    __zpfBoundService: true,
    spec: {
      interfaceId: "demo.svc/fail@1.0.0",
      attributes: {},
      methods: [{ kind: "unary", kernel: "fail-op", js: "failOp", params: [], ret: { k: "string" } }],
      resources: [],
    },
    impl: { failOp: async () => "fail" },
  };
  const survivingBound = {
    __zpfBoundService: true,
    spec: {
      interfaceId: "demo.svc/keep@1.0.0",
      attributes: {},
      methods: [{ kind: "unary", kernel: "keep-op", js: "keepOp", params: [], ret: { k: "string" } }],
      resources: [],
    },
    impl: { keepOp: async () => "survived" },
  };

  const pScoped = capturedCtx.registerScoped(rootScope, failingBound);
  const pKeep = capturedCtx.register(survivingBound);
  await pKeep;
  releaseBindGate();
  await assert.rejects(() => pScoped, /bind-failed/);
  assert.deepEqual(unregistered, [1n]);

  const keepRes = await hostConn.request(ZppMethod.PLUGIN_INVOKE, {
    call_id: 1n,
    object_id: 0n,
    method: "keep-op",
    payload: new Uint8Array([0xa0]),
    codec: Codec.CBOR,
    handles: [],
    meta: { caller: "tester", origin: [], headers: [] },
  });
  assert.equal(decodeCborValue({ k: "string" }, keepRes.payload), "survived");
  assert.equal(fallbackCount, 0);

  // 2. childScope.dispose() 与 parentScope.dispose() 自动清理本地 handler，不补发多余 unsubscribe
  const childA = await rootScope.child("child-a");
  await capturedCtx.hook("demo.pt", { handler: "h-child-a", scope: childA }, async () => ({
    message: "from-child-a",
  }));
  await childA.dispose();
  assert.deepEqual(unsubscribed, []);

  await hostConn.request(ZppMethod.PLUGIN_INVOKE, {
    call_id: 2n,
    object_id: 0n,
    method: "zpf-hook-handle",
    payload: encodeCborValue(HOOK_HANDLE_ARGS_DESC, {
      point: "demo.pt",
      handler: "h-child-a",
      payload: new Uint8Array(0),
      ctx: { attrs: [], awaitObservers: false },
    }),
    codec: Codec.CBOR,
    handles: [],
    meta: { caller: "zpf.kernel@2.0.0", origin: [], headers: [] },
  });
  assert.equal(fallbackCount, 1);

  const childB = await rootScope.child("child-b");
  await capturedCtx.hook("demo.pt", { handler: "h-child-b", scope: childB }, async () => ({
    message: "from-child-b",
  }));
  await rootScope.dispose();
  assert.deepEqual(unsubscribed, []);
  // 父作用域级联释放时必须主动 release 子作用域句柄，不能依赖 GC
  assert.ok(released.includes(500n));
  assert.ok(released.includes(502n));

  await hostConn.request(ZppMethod.PLUGIN_INVOKE, {
    call_id: 3n,
    object_id: 0n,
    method: "zpf-hook-handle",
    payload: encodeCborValue(HOOK_HANDLE_ARGS_DESC, {
      point: "demo.pt",
      handler: "h-child-b",
      payload: new Uint8Array(0),
      ctx: { attrs: [], awaitObservers: false },
    }),
    codec: Codec.CBOR,
    handles: [],
    meta: { caller: "zpf.kernel@2.0.0", origin: [], headers: [] },
  });
  assert.equal(fallbackCount, 2);

  // 2b. 同名显式 handler 多订阅 LIFO 退订与同作用域双订阅释放
  capturedCtx.registerHookHandler("shared", async () => ({ message: "explicit" }));
  const offShared1 = await capturedCtx.hook("demo.pt", { handler: "shared" }, async () => ({
    message: "fn1",
  }));
  const offShared2 = await capturedCtx.hook("demo.pt", { handler: "shared" }, async () => ({
    message: "fn2",
  }));
  await offShared2();
  const afterLifoPop = await hostConn.request(ZppMethod.PLUGIN_INVOKE, {
    call_id: 31n,
    object_id: 0n,
    method: "zpf-hook-handle",
    payload: encodeCborValue(HOOK_HANDLE_ARGS_DESC, {
      point: "demo.pt",
      handler: "shared",
      payload: new Uint8Array(0),
      ctx: { attrs: [], awaitObservers: false },
    }),
    codec: Codec.CBOR,
    handles: [],
    meta: { caller: "zpf.kernel@2.0.0", origin: [], headers: [] },
  });
  assert.equal(decodeCborValue(HOOK_OUTCOME_RES_DESC, afterLifoPop.payload).val.message, "fn1");
  await offShared1();
  const afterBothPop = await hostConn.request(ZppMethod.PLUGIN_INVOKE, {
    call_id: 32n,
    object_id: 0n,
    method: "zpf-hook-handle",
    payload: encodeCborValue(HOOK_HANDLE_ARGS_DESC, {
      point: "demo.pt",
      handler: "shared",
      payload: new Uint8Array(0),
      ctx: { attrs: [], awaitObservers: false },
    }),
    codec: Codec.CBOR,
    handles: [],
    meta: { caller: "zpf.kernel@2.0.0", origin: [], headers: [] },
  });
  assert.equal(decodeCborValue(HOOK_OUTCOME_RES_DESC, afterBothPop.payload).val.message, "explicit");

  // 同一子作用域挂两条同名订阅，dispose 后干净恢复显式或彻底移除
  const scopeShared = await capturedCtx.createScope("shared-scope");
  await capturedCtx.hook("demo.pt", { handler: "shared", scope: scopeShared }, async () => ({
    message: "scoped-fn1",
  }));
  await capturedCtx.hook("demo.pt", { handler: "shared", scope: scopeShared }, async () => ({
    message: "scoped-fn2",
  }));
  await capturedCtx.hook("demo.pt", { handler: "no-exp-js", scope: scopeShared }, async () => ({
    message: "no-exp-1",
  }));
  await capturedCtx.hook("demo.pt", { handler: "no-exp-js", scope: scopeShared }, async () => ({
    message: "no-exp-2",
  }));
  await scopeShared.dispose();
  const afterScopedShared = await hostConn.request(ZppMethod.PLUGIN_INVOKE, {
    call_id: 33n,
    object_id: 0n,
    method: "zpf-hook-handle",
    payload: encodeCborValue(HOOK_HANDLE_ARGS_DESC, {
      point: "demo.pt",
      handler: "shared",
      payload: new Uint8Array(0),
      ctx: { attrs: [], awaitObservers: false },
    }),
    codec: Codec.CBOR,
    handles: [],
    meta: { caller: "zpf.kernel@2.0.0", origin: [], headers: [] },
  });
  assert.equal(
    decodeCborValue(HOOK_OUTCOME_RES_DESC, afterScopedShared.payload).val.message,
    "explicit",
  );
  await hostConn.request(ZppMethod.PLUGIN_INVOKE, {
    call_id: 34n,
    object_id: 0n,
    method: "zpf-hook-handle",
    payload: encodeCborValue(HOOK_HANDLE_ARGS_DESC, {
      point: "demo.pt",
      handler: "no-exp-js",
      payload: new Uint8Array(0),
      ctx: { attrs: [], awaitObservers: false },
    }),
    codec: Codec.CBOR,
    handles: [],
    meta: { caller: "zpf.kernel@2.0.0", origin: [], headers: [] },
  });
  assert.equal(fallbackCount, 3);

  // 3. _dispatchHook 返回非法 decision.kind 时返回契约 result.err(INVALID_ARGUMENT) 而非抛 RPC 异常
  capturedCtx.registerHookHandler("bad-decision", async () => ({
    decision: { kind: "maybe-later", reason: "nope" },
  }));
  const badDecRep = await hostConn.request(ZppMethod.PLUGIN_INVOKE, {
    call_id: 4n,
    object_id: 0n,
    method: "zpf-hook-handle",
    payload: encodeCborValue(HOOK_HANDLE_ARGS_DESC, {
      point: "demo.pt",
      handler: "bad-decision",
      payload: new Uint8Array(0),
      ctx: { attrs: [], awaitObservers: false },
    }),
    codec: Codec.CBOR,
    handles: [],
    meta: { caller: "zpf.kernel@2.0.0", origin: [], headers: [] },
  });
  const badDecRes = decodeCborValue(HOOK_OUTCOME_RES_DESC, badDecRep.payload);
  assert.equal(badDecRes.tag, "err");
  assert.equal(badDecRes.val.code, ErrorCode.INVALID_ARGUMENT);

  // 4. watchExt 尊重显式 noDeadline: false
  for await (const _ of capturedCtx.watchExt("demo.")) {
    // 仅验证默认参数
  }
  for await (const _ of capturedCtx.watchExt("demo.", { noDeadline: false })) {
    // 仅验证显式 noDeadline: false
  }
  assert.equal(BigInt(watchDeadlines[0]), DEADLINE_NONE);
  assert.equal(watchDeadlines[1], undefined);

  // 5. toAttrMap 含 __proto__ 键安全无污染（覆盖 listSubscriptions 与 zpf-hook-handle req.ctx.attrs）
  const subs = await capturedCtx.listSubscriptions("demo.pt");
  assert.equal(Object.getPrototypeOf(subs[0].sub.filter), null);
  assert.equal(subs[0].sub.filter["__proto__"], "polluted");
  assert.equal({}.polluted, undefined);

  let seenProtoAttr = null;
  let seenProtoOf = "unset";
  capturedCtx.registerHookHandler("proto-check", async (req) => {
    seenProtoAttr = req.ctx.attrs["__proto__"];
    seenProtoOf = Object.getPrototypeOf(req.ctx.attrs);
    return { message: "ok" };
  });
  await hostConn.request(ZppMethod.PLUGIN_INVOKE, {
    call_id: 5n,
    object_id: 0n,
    method: "zpf-hook-handle",
    payload: encodeCborValue(HOOK_HANDLE_ARGS_DESC, {
      point: "demo.pt",
      handler: "proto-check",
      payload: new Uint8Array(0),
      ctx: { attrs: [{ key: "__proto__", value: "polluted" }], awaitObservers: false },
    }),
    codec: Codec.CBOR,
    handles: [],
    meta: { caller: "zpf.kernel@2.0.0", origin: [], headers: [] },
  });
  assert.equal(seenProtoOf, null);
  assert.equal(seenProtoAttr, "polluted");
  assert.equal({}.polluted, undefined);

  await hostConn.request(ZppMethod.PLUGIN_STOP, {});
  await hostConn.request(ZppMethod.ZPP_SHUTDOWN, {});
  await sessionTask;
});
