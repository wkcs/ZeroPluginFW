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
