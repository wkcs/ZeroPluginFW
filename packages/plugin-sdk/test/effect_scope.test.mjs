import assert from "node:assert/strict";
import test from "node:test";
import {
  Codec,
  decodeCborValue,
  definePlugin,
  EffectScope,
  encodeCborValue,
  HostContext,
  runPluginSession,
  ZppConnection,
  ZppMethod,
} from "../src/index.mjs";

const OK_UNIT_DESC = { k: "result", ok: null, err: { k: "u32" } };
const OK_U64_DESC = { k: "result", ok: { k: "u64" }, err: { k: "u32" } };
const ID_ARGS_DESC = {
  k: "record",
  fields: [{ wit: "id", js: "id", ty: { k: "u64" }, optional: false }],
};

/** 构造仅响应 zpf.kernel/ext@^2 subscribe / unsubscribe 的最小模拟 ZPP 宿主处理器。 */
function createMockExtHostHandler(state) {
  let nextSubId = 1n;
  return async (method, params) => {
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
      if (params.interface_req === "zpf.kernel/ext@^2") {
        return { handle: 200n };
      }
      if (params.interface_req === "zpf.kernel/scope@^2") {
        return { handle: 100n };
      }
    }
    if (method === ZppMethod.HOST_RELEASE) {
      state.released.push(BigInt(params.handle));
      return {};
    }
    if (method === ZppMethod.HOST_INVOKE) {
      if (BigInt(params.target) === 200n && params.method === "subscribe") {
        const id = nextSubId++;
        state.subscribed.push(id);
        return {
          payload: encodeCborValue(OK_U64_DESC, { tag: "ok", val: id }),
          codec: Codec.CBOR,
          handles: [],
        };
      }
      if (BigInt(params.target) === 200n && params.method === "unsubscribe") {
        const { id } = decodeCborValue(ID_ARGS_DESC, params.payload);
        state.unsubscribed.push(id);
        return {
          payload: encodeCborValue(OK_UNIT_DESC, { tag: "ok", val: null }),
          codec: Codec.CBOR,
          handles: [],
        };
      }
    }
    return {};
  };
}

test("EffectScope 逆序执行清理函数且单条异常不阻塞后续清理", async () => {
  const scope = new EffectScope();
  const order = [];
  scope.add(() => order.push("first"));
  scope.add(() => {
    order.push("thrower");
    throw new Error("boom");
  });
  scope.add(async () => order.push("last"));

  await scope.dispose();
  assert.deepEqual(order, ["last", "thrower", "first"]);

  // 幂等：重复调用不再执行
  await scope.dispose();
  assert.deepEqual(order, ["last", "thrower", "first"]);
});

test("旧进程本地假总线方法（runWaterfall / emitEvent / on）已彻底移除", () => {
  const fakeConn = { request: async () => ({}) };
  const ctx = new HostContext(fakeConn, "npm:@demo/clean-api@1.0.0");
  assert.equal("runWaterfall" in ctx, false);
  assert.equal("emitEvent" in ctx, false);
  assert.equal("on" in ctx, false);
});

test("HostContext.timer 与 ctx.effect 在 disposeEffects 与提前取消时正确回收", async () => {
  const fakeConn = { request: async () => ({}) };
  const ctx = new HostContext(fakeConn, "npm:@demo/timer@1.0.0");

  assert.throws(() => ctx.timer(50, "not-fn"), TypeError);

  let customDisposed = 0;
  const cancelCustom = ctx.effect(() => {
    customDisposed += 1;
  });

  let ticks = 0;
  const stopTimer = ctx.timer(30, () => {
    ticks += 1;
  });

  cancelCustom();
  cancelCustom();
  assert.equal(customDisposed, 1);

  stopTimer();
  const ticksAtStop = ticks;
  await new Promise((r) => setTimeout(r, 80));
  assert.equal(ticks, ticksAtStop);

  // 另一个未提前取消的 timer 在 disposeEffects 时自动停止
  let ticks2 = 0;
  ctx.timer(30, () => {
    ticks2 += 1;
  });
  await ctx.disposeEffects();
  const afterDispose = ticks2;
  await new Promise((r) => setTimeout(r, 80));
  assert.equal(ticks2, afterDispose);
  assert.equal(customDisposed, 1);
});

test("runPluginSession 在 PLUGIN_STOP 执行用户 stop() 后自动退订 ctx.hook 并释放 EffectScope", async () => {
  const c2s = new TransformStream();
  const s2c = new TransformStream();
  const events = [];
  const state = { subscribed: [], unsubscribed: [], released: [] };
  let offEarly = null;

  const plugin = definePlugin({
    async init(ctx) {
      ctx.effect(() => {
        events.push("effect-disposed");
      });
      offEarly = await ctx.hook("demo.early", async () => ({}));
      await ctx.hook("demo.keep", { priority: 10 }, async () => ({}));
      return {
        stop() {
          events.push("user-stop");
          assert.deepEqual(state.unsubscribed, [1n]);
        },
      };
    },
  });

  const hostConn = new ZppConnection(c2s.readable, s2c.writable, {
    codec: "msgpack",
    isChild: false,
    initialCredit: 4,
  });
  hostConn.requestHandler = createMockExtHostHandler(state);

  const sessionTask = runPluginSession({
    readable: s2c.readable,
    writable: c2s.writable,
    pluginId: "npm:@demo/stop-dispose@1.0.0",
    pluginDef: plugin,
  });

  await new Promise((r) => setTimeout(r, 20));
  await hostConn.request(ZppMethod.PLUGIN_INIT, { config: new Uint8Array(0) });
  await hostConn.request(ZppMethod.PLUGIN_START, {});
  assert.deepEqual(state.subscribed, [1n, 2n]);

  // 提前取消第 1 条订阅：立刻触发内核 unsubscribe 且幂等
  await offEarly();
  await offEarly();
  assert.deepEqual(state.unsubscribed, [1n]);

  // PLUGIN_STOP：先跑用户 stop()，再自动 disposeEffects() 退订剩余第 2 条，不重复退订第 1 条
  await hostConn.request(ZppMethod.PLUGIN_STOP, {});
  assert.deepEqual(events, ["user-stop", "effect-disposed"]);
  assert.deepEqual(state.unsubscribed, [1n, 2n]);

  await hostConn.request(ZppMethod.ZPP_SHUTDOWN, {});
  await sessionTask;
});

test("PLUGIN_STOP 中用户 stop() 抛错时仍会触发 disposeEffects() 兜底退订", async () => {
  const c2s = new TransformStream();
  const s2c = new TransformStream();
  let disposed = false;
  const state = { subscribed: [], unsubscribed: [], released: [] };

  const plugin = definePlugin({
    async init(ctx) {
      ctx.effect(() => {
        disposed = true;
      });
      await ctx.hook("demo.cleanup", async () => ({}));
      return {
        stop() {
          throw new Error("user stop failed");
        },
      };
    },
  });

  const hostConn = new ZppConnection(c2s.readable, s2c.writable, {
    codec: "msgpack",
    isChild: false,
    initialCredit: 4,
  });
  hostConn.requestHandler = createMockExtHostHandler(state);

  const sessionTask = runPluginSession({
    readable: s2c.readable,
    writable: c2s.writable,
    pluginId: "npm:@demo/stop-throws@1.0.0",
    pluginDef: plugin,
  });

  await new Promise((r) => setTimeout(r, 20));
  await hostConn.request(ZppMethod.PLUGIN_INIT, { config: new Uint8Array(0) });
  await assert.rejects(() => hostConn.request(ZppMethod.PLUGIN_STOP, {}), /user stop failed/);
  assert.equal(disposed, true);
  assert.deepEqual(state.unsubscribed, [1n]);

  await hostConn.request(ZppMethod.ZPP_SHUTDOWN, {});
  await sessionTask;
});

test("已销毁 EffectScope 上 add 抛错或返回 rejected Promise 不引发未捕获 Rejection", async () => {
  const scope = new EffectScope();
  await scope.dispose();

  let unhandled = false;
  const onUnhandled = () => {
    unhandled = true;
  };
  process.on("unhandledRejection", onUnhandled);
  try {
    let syncCalled = false;
    let asyncCalled = false;
    const cancel1 = scope.add(() => {
      syncCalled = true;
      throw new Error("late");
    });
    const cancel2 = scope.add(async () => {
      asyncCalled = true;
      throw new Error("late-async");
    });
    cancel1();
    cancel2();

    await new Promise((r) => setTimeout(r, 30));
    assert.equal(syncCalled, true);
    assert.equal(asyncCalled, true);
    assert.equal(unhandled, false);
  } finally {
    process.off("unhandledRejection", onUnhandled);
  }
});

test("EffectScope.add 重复登记同一函数时取消句柄精确定位自身条目", async () => {
  const scope = new EffectScope();
  let calls = 0;
  const shared = () => {
    calls += 1;
  };
  const cancelFirst = scope.add(shared);
  const cancelSecond = scope.add(shared);

  cancelSecond();
  assert.equal(calls, 1);

  cancelSecond();
  assert.equal(calls, 1);

  await scope.dispose();
  assert.equal(calls, 2);

  cancelFirst();
  assert.equal(calls, 2);
});

test("ctx.unsubscribe(id) 同步清理本地 handler 与作用域挂载，disposeEffects 不重复退订", async () => {
  const c2s = new TransformStream();
  const s2c = new TransformStream();
  const state = { subscribed: [], unsubscribed: [], released: [] };
  let capturedCtx = null;
  let fallbackHits = 0;

  const plugin = definePlugin({
    async init(ctx) {
      capturedCtx = ctx;
      return {
        invoke(call) {
          fallbackHits += 1;
          return {
            payload: encodeCborValue({ k: "string" }, `fallback:${call.method}`),
            codec: Codec.CBOR,
          };
        },
      };
    },
  });

  const hostConn = new ZppConnection(c2s.readable, s2c.writable, {
    codec: "msgpack",
    isChild: false,
    initialCredit: 4,
  });
  hostConn.requestHandler = createMockExtHostHandler(state);

  const sessionTask = runPluginSession({
    readable: s2c.readable,
    writable: c2s.writable,
    pluginId: "npm:@demo/unsub-clean@1.0.0",
    pluginDef: plugin,
  });

  await new Promise((r) => setTimeout(r, 20));
  await hostConn.request(ZppMethod.PLUGIN_INIT, { config: new Uint8Array(0) });

  const off = await capturedCtx.hook("demo.pt", { handler: "direct-unsub" }, async () => ({
    message: "hit",
  }));
  await capturedCtx.unsubscribe(off.id);
  assert.deepEqual(state.unsubscribed, [1n]);

  // 本地 handler 已被清理，入站 zpf-hook-handle 必须回落 invoke
  const hookArgsDesc = {
    k: "record",
    fields: [
      { wit: "point", js: "point", ty: { k: "string" }, optional: false },
      { wit: "handler", js: "handler", ty: { k: "string" }, optional: false },
      { wit: "payload", js: "payload", ty: { k: "bytes" }, optional: false },
      {
        wit: "ctx",
        js: "ctx",
        ty: {
          k: "record",
          fields: [
            {
              wit: "attrs",
              js: "attrs",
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
            { wit: "await-observers", js: "awaitObservers", ty: { k: "bool" }, optional: false },
          ],
        },
        optional: false,
      },
    ],
  };
  await hostConn.request(ZppMethod.PLUGIN_INVOKE, {
    call_id: 1n,
    object_id: 0n,
    method: "zpf-hook-handle",
    payload: encodeCborValue(hookArgsDesc, {
      point: "demo.pt",
      handler: "direct-unsub",
      payload: new Uint8Array(0),
      ctx: { attrs: [], awaitObservers: false },
    }),
    codec: Codec.CBOR,
    handles: [],
    meta: { caller: "zpf.kernel@2.0.0", origin: [], headers: [] },
  });
  assert.equal(fallbackHits, 1);

  // PLUGIN_STOP -> disposeEffects() 不应再重复发送 unsubscribe
  await hostConn.request(ZppMethod.PLUGIN_STOP, {});
  assert.deepEqual(state.unsubscribed, [1n]);

  await hostConn.request(ZppMethod.ZPP_SHUTDOWN, {});
  await sessionTask;
});
