import assert from "node:assert/strict";
import test from "node:test";
import {
  definePlugin,
  EffectScope,
  HostContext,
  runPluginSession,
  ZppConnection,
  ZppMethod,
} from "../src/index.mjs";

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

test("HostContext 声明式 contribute / hook / on / timer 在 disposeEffects 时全部原子回收", async () => {
  const fakeConn = { request: async () => ({}) };
  const ctx = new HostContext(fakeConn, "npm:@demo/ext@1.0.0");

  ctx.contribute("tool", { name: "hello" }, async (args) => `hi ${args.name}`);
  ctx.hook("prompt:transform", { priority: 20 }, (p) => ({ text: `${p.text}+20` }));
  ctx.hook("prompt:transform", { priority: 10 }, (p) => ({ text: `${p.text}+10` }));

  let ticks = 0;
  ctx.timer(50, () => {
    ticks += 1;
  });

  let received = 0;
  ctx.on("flow:completed", () => {
    received += 1;
  });

  assert.equal(ctx.listContributions("tool").length, 1);
  const transformed = await ctx.runWaterfall("prompt:transform", { text: "root" });
  assert.equal(transformed.text, "root+10+20");

  await ctx.emitEvent("flow:completed", { flowId: "f1" });
  assert.equal(received, 1);

  await ctx.disposeEffects();
  const afterTicks = ticks;
  assert.equal(ctx.listContributions("tool").length, 0);
  const afterTransform = await ctx.runWaterfall("prompt:transform", { text: "root" });
  assert.equal(afterTransform.text, "root");
  await ctx.emitEvent("flow:completed", { flowId: "f2" });
  assert.equal(received, 1);

  await new Promise((r) => setTimeout(r, 120));
  assert.equal(ticks, afterTicks);
});

test("runPluginSession 在 PLUGIN_STOP 执行用户 stop() 后自动调用 ctx.disposeEffects()", async () => {
  const c2s = new TransformStream();
  const s2c = new TransformStream();
  const events = [];
  let capturedCtx = null;

  const plugin = definePlugin({
    init(ctx) {
      capturedCtx = ctx;
      ctx.effect(() => {
        events.push("effect-disposed");
      });
      ctx.contribute("tool", { name: "demo" }, () => "ok");
      return {
        stop() {
          events.push("user-stop");
          assert.equal(ctx.listContributions("tool").length, 1);
        },
      };
    },
  });

  const hostConn = new ZppConnection(c2s.readable, s2c.writable, {
    codec: "msgpack",
    isChild: false,
    initialCredit: 4,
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
    return {};
  };

  const sessionTask = runPluginSession({
    readable: s2c.readable,
    writable: c2s.writable,
    pluginId: "npm:@demo/stop-dispose@1.0.0",
    pluginDef: plugin,
  });

  await new Promise((r) => setTimeout(r, 20));
  await hostConn.request(ZppMethod.PLUGIN_INIT, { config: new Uint8Array(0) });
  await hostConn.request(ZppMethod.PLUGIN_START, {});
  assert.equal(capturedCtx.listContributions("tool").length, 1);

  await hostConn.request(ZppMethod.PLUGIN_STOP, {});
  assert.deepEqual(events, ["user-stop", "effect-disposed"]);
  assert.equal(capturedCtx.listContributions("tool").length, 0);

  await hostConn.request(ZppMethod.ZPP_SHUTDOWN, {});
  await sessionTask;
});

test("提前调用 timer/on/contribute/hook 取消句柄会立即清理且 disposeEffects 不重复执行", async () => {
  const fakeConn = { request: async () => ({}) };
  const ctx = new HostContext(fakeConn, "npm:@demo/cancel@1.0.0");

  let customDisposed = 0;
  const cancelCustom = ctx.effect(() => {
    customDisposed += 1;
  });

  let ticks = 0;
  const stopTimer = ctx.timer(30, () => {
    ticks += 1;
  });

  let events = 0;
  const offEvent = ctx.on("ev", () => {
    events += 1;
  });

  const offContrib = ctx.contribute("tool", { name: "x" }, () => 1);
  const offHook = ctx.hook("pipe", (x) => `${x}!`);

  assert.equal(ctx.listContributions("tool").length, 1);
  assert.equal(await ctx.runWaterfall("pipe", "a"), "a!");
  await ctx.emitEvent("ev", {});
  assert.equal(events, 1);

  // 立即调用取消句柄：应当立刻生效且幂等
  cancelCustom();
  cancelCustom();
  assert.equal(customDisposed, 1);

  stopTimer();
  const ticksAtStop = ticks;
  offEvent();
  offContrib();
  offHook();

  assert.equal(ctx.listContributions("tool").length, 0);
  assert.equal(await ctx.runWaterfall("pipe", "a"), "a");
  await ctx.emitEvent("ev", {});
  assert.equal(events, 1);

  await new Promise((r) => setTimeout(r, 80));
  assert.equal(ticks, ticksAtStop);

  // disposeEffects 不应重复执行已被提前取消的清理函数
  await ctx.disposeEffects();
  assert.equal(customDisposed, 1);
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

test("PLUGIN_STOP 中用户 stop() 抛错时仍会触发 disposeEffects() 兜底清理", async () => {
  const c2s = new TransformStream();
  const s2c = new TransformStream();
  let disposed = false;
  let capturedCtx = null;

  const plugin = definePlugin({
    init(ctx) {
      capturedCtx = ctx;
      ctx.effect(() => {
        disposed = true;
      });
      ctx.contribute("tool", { name: "cleanup-check" }, () => "ok");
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
    return {};
  };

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
  assert.equal(capturedCtx.listContributions("tool").length, 0);

  await hostConn.request(ZppMethod.ZPP_SHUTDOWN, {});
  await sessionTask;
});

test("timer/contribute/hook/on 入参校验与 hook 非法 priority 按 100 处理", async () => {
  const fakeConn = { request: async () => ({}) };
  const ctx = new HostContext(fakeConn, "npm:@demo/validation@1.0.0");

  assert.throws(() => ctx.timer(50, "not-fn"), TypeError);
  assert.throws(() => ctx.contribute("tool", { name: "x" }, null), TypeError);
  assert.throws(() => ctx.hook("pipe", { priority: 10 }), TypeError);
  assert.throws(() => ctx.hook("pipe", "not-fn"), TypeError);
  assert.throws(() => ctx.on("topic", 123), TypeError);

  ctx.hook("pipe", { priority: 50 }, (s) => `${s}->50`);
  ctx.hook("pipe", { priority: Number.NaN }, (s) => `${s}->nan100`);
  ctx.hook("pipe", { priority: "bad" }, (s) => `${s}->bad100`);
  ctx.hook("pipe", { priority: 150 }, (s) => `${s}->150`);

  const res = await ctx.runWaterfall("pipe", "start");
  assert.equal(res, "start->50->nan100->bad100->150");
  await ctx.disposeEffects();
});

test("emitEvent 单观察者同步抛错或 reject 不阻塞后续订阅者", async () => {
  const fakeConn = { request: async () => ({}) };
  const ctx = new HostContext(fakeConn, "npm:@demo/emit-isolation@1.0.0");

  const received = [];
  ctx.on("alert", () => {
    throw new Error("sync observer error");
  });
  ctx.on("alert", async () => {
    throw new Error("async observer error");
  });
  ctx.on("alert", (payload) => {
    received.push(payload);
  });

  await ctx.emitEvent("alert", { id: 42 });
  assert.deepEqual(received, [{ id: 42 }]);
  await ctx.disposeEffects();
});

test("EffectScope.add 重复登记同一函数时取消句柄精确定位自身条目", async () => {
  const scope = new EffectScope();
  let calls = 0;
  const shared = () => {
    calls += 1;
  };
  const cancelFirst = scope.add(shared);
  const cancelSecond = scope.add(shared);

  // 取消第二条应只执行并移除第二条，不影响第一条
  cancelSecond();
  assert.equal(calls, 1);

  // 再次调用第二条必须幂等，不得误删第一条
  cancelSecond();
  assert.equal(calls, 1);

  // 销毁作用域时第一条仍必须执行一次
  await scope.dispose();
  assert.equal(calls, 2);

  cancelFirst();
  assert.equal(calls, 2);
});

