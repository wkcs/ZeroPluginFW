// 跨运行时 JS Hook 与层级 EffectScope 探针插件（零构建 ESM，接入 @zpf/plugin-sdk）。

import { Codec, definePlugin, ZpfError } from "@zpf/plugin-sdk";

const enc = (s) => new TextEncoder().encode(String(s));
const dec = (b) => new TextDecoder().decode(b);

export default definePlugin({
  async init(ctx) {
    await ctx.register("test.cross.probe/ctrl@1.0.0", { runtime: "js" });

    let gateHits = 0;
    let collectRootHits = 0;
    let collectTmpHits = 0;
    let obsHits = 0;
    let sleepStarted = 0;

    const rootScope = await ctx.createScope("js-root");
    let childScope = await rootScope.child("tmp");

    // 声明插件自有命名空间 Hook 点，用于热卸载零残留验证
    await ctx.declareHookPoint(
      { id: "test.probe.js.own", mode: "observe", doc: "JS 探针自有观测点" },
      { scope: rootScope },
    );

    // 1. Gate 拦截处理器 + matcher = "blockme" 下推零调用验证
    await ctx.hook(
      "test.cross.gate",
      { handler: "js-gate", priority: 30, matcher: "blockme", scope: rootScope },
      async () => {
        gateHits += 1;
        return {
          decision: { kind: "deny", reason: "js-blocked" },
          context: ["gate:js"],
        };
      },
    );

    // 2. 父作用域 Collect / Observe 与扩展点贡献
    await ctx.hook(
      "test.cross.collect",
      { handler: "js-collect-root", priority: 30, scope: rootScope },
      async () => {
        collectRootHits += 1;
        return { context: ["collect:js:root"] };
      },
    );

    await ctx.hook(
      "test.cross.obs",
      { handler: "js-obs", priority: 30, scope: rootScope },
      async () => {
        obsHits += 1;
        return {};
      },
    );

    await ctx.contribute("test.cross.ext", "contrib:js:root", { scope: rootScope });

    // 3. 子作用域 scope.child("tmp") 临时 Collect 订阅与贡献
    await ctx.hook(
      "test.cross.collect",
      { handler: "js-collect-tmp", priority: 130, scope: childScope },
      async () => {
        collectTmpHits += 1;
        return { context: ["collect:js:tmp"] };
      },
    );

    await ctx.contribute("test.cross.ext", "contrib:js:tmp", { scope: childScope });

    return {
      async stop() {
        if (childScope) {
          const s = childScope;
          childScope = null;
          await s.dispose();
        }
        await rootScope.dispose();
      },

      async invoke(call) {
        switch (call.method) {
          case "stats":
            return {
              payload: enc(
                `gate=${gateHits};collect_root=${collectRootHits};collect_tmp=${collectTmpHits};obs=${obsHits};last_arg=;pid=${process.pid}`,
              ),
              codec: Codec.RAW,
            };
          case "drop-child-scope": {
            if (childScope) {
              const s = childScope;
              childScope = null;
              await s.dispose();
              return { payload: enc("dropped"), codec: Codec.RAW };
            }
            return { payload: enc("already-dropped"), codec: Codec.RAW };
          }
          case "sleep": {
            const ms = Number.parseInt(dec(call.payload).trim(), 10);
            if (!Number.isFinite(ms) || ms < 0) {
              throw ZpfError.invalidArgument("sleep 需要非负整数毫秒数");
            }
            sleepStarted += 1;
            await new Promise((resolve) => setTimeout(resolve, ms));
            return { payload: enc("slept"), codec: Codec.RAW };
          }
          case "sleep-started":
            return { payload: enc(String(sleepStarted)), codec: Codec.RAW };
          default:
            throw ZpfError.invalidArgument(`js-hook-probe 不支持方法: ${call.method}`);
        }
      },
    };
  },
});
