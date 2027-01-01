# ADR-020 双轨扩展模型与内核 EffectScope

- 状态：已决定
- 日期：2026-12-31
- 决策方式：拍板
- 负责人：ZeroPluginFW 架构负责人
- 截止：v2 M1

## 背景

ZeroPluginFW v1 严格遵循“一切扩展皆 WIT 契约”的设计，要求消费者与提供者先定义独立 WIT 文件、运行 `zpf-bindgen`、在 `zpf.toml` 静态声明 `[contracts]` 与 `[[provides]]`，同时 JS 加载器按旧 [ADR-009](ADR-009-JS默认引擎.md) 锁定在 `["deno>=2", "node>=20"]`、拒绝 `bun` 且默认开启 Deno `--cached-only`、未放行私有 `node_modules`。

在实际接入 ZeroFlow 的过程中暴露出三个架构级痛点：
1. 编写轻量级扩展（工具、斜杠命令、生命周期 Hook、UI 插槽）的开发链路过长，远不如 DeepSeek Harness（`dsh` / Cordis）的 `apply(ctx)` 直观敏捷；
2. `crates/zpf-kernel/src/boot/deferred.rs` 的 `DeferredLoaderFactory` 为 `pub(crate)`，且缺少内存级契约/宿主服务注入 API，导致嵌入式宿主不得不往磁盘写入临时 `zpf.toml`、`zpf.app.toml` 和假驱动插件来桥接；
3. 社区 JS/TS 插件无法零构建直接运行 `.ts`、无法读取私有 `node_modules` 依赖，且 Windows 子进程拉起缺少 `CREATE_NO_WINDOW`。

## 选项

| 选项 | 说明 | 优点 | 缺点 |
| --- | --- | --- | --- |
| A：继续纯 WIT 静态扩展 + 旧 ADR-009 | 仅微调文档与示例，要求所有业务扩展都定义 WIT 包 | 契约静态性极强 | 开发体验重，嵌入式宿主 Hack 难以消除，社区 TS 生态难以繁荣 |
| B：抛弃 WIT 全面转向动态弱类型 JS 钩子 | 退化为纯 Cordis 风格弱类型事件容器 | 入门最简单 | 丧失多语言混布、流式协议、资源句柄租约与系统适配器稳定性 |
| C：双轨扩展模型 + 内核 `EffectScope` + 三轨清单 + `EmbeddedKernel` + 修订 ADR-009 | 保留 WIT 强类型轨道，新增 `zpf.kernel/ext` 动态轨道与自动回收 `EffectScope`；三轨清单平权；升级 `zpf-loader-js` 支持 Bun/Node22+ TS | 兼得 ZPF 系统级强契约与 Cordis 级开发敏捷度，彻底消除嵌入式宿主 Hack | 内核需维护 `EffectScope` 与三种清单归一化解析器 |

## 判定标准

1. **轻重分离**：系统级高频/流式接口保持强契约；轻量工具/命令/Hook/UI 扩展无需修改 `.wit` 文件即可注册。
2. **零残留可组合性**：插件卸载、热重载或崩溃后，宿主须撤销旧实例的动态贡献、Hook 与事件订阅，并按各自生命周期回收服务和句柄。
3. **宿主嵌入式友好**：嵌入式宿主只需一套 Rust Builder 即可完成内存契约注册、多 Loader 加载与运行期安装，无需向磁盘伪造清单文件。

## 决策

采用**选项 C**，并正式修订 [ADR-009](ADR-009-JS默认引擎.md)：

1. **双轨扩展模型与内核级 `EffectScope`**：
   - **轨道 A**：保留 WIT 强类型服务（用于 Runtime、VCS、Channel、Checker、Notifier 等系统级适配器与流式协议）；
   - **轨道 B**：新增内置元服务 `zpf.kernel/ext`，支持宿主声明带 JSON Schema 的扩展点（`ExtensionPoint`）与三模式钩子点（`Waterfall` / `Parallel` / `Decision`）；
   - 内核按实例在锁内移除动态贡献、Hook 和事件监听，释放锁后逆序执行清理回调。已取得监听器快照的调用可能继续。JS SDK 单独管理本地副作用，进程崩溃时无法保证执行 JS 清理回调。
2. **三轨清单平权与 `EmbeddedKernel`**：
   - `zpf-kernel::manifest` 原生按 `zpf.toml` → `package.json`（`zpf` 字段，允许宿主注册别名）→ `Cargo.toml`（`[package.metadata.zpf]`）解析至同一 `Manifest` IR，并新增 `zpf.bundle` 组合包与 Profile 叠加模型；
   - 公开 `EmbeddedKernelBuilder` 与 `PluginFactoryBuilder::from_manifest`（公开原 `pub(crate)` 的 `DeferredLoaderFactory` 能力），支持内存注册 WIT 源与宿主服务。
3. **修订 [ADR-009](ADR-009-JS默认引擎.md)（升级 `zpf-loader-js` v2）**：
   - 默认 JS 引擎探测顺序调整为 `["deno>=2", "node>=22", "bun>=1"]`（安全优先：优先带引擎级沙箱的 Deno / Node 22+，Node 22+ 自动带 `--experimental-strip-types` 实现零构建运行 `.ts`，二者不可用或显式指定时回退 Bun 并记录非沙箱审计告警）；`strict` 模式下仍推荐使用配置文件显式指定的 Deno 以强化引擎级沙箱；
   - 允许只读访问插件包私有 `<pkg_root>/node_modules`（仍禁止运行期联网拉取未缓存依赖）；
   - 复用 `host_group` 多插件共享守护进程能力（M1 保持**显式 opt-in**且禁止 `debug_inspect` 合池，默认均走独立进程，隔离强度取决于引擎，避免共享进程尚未收敛全组权限前出现权限倒挂；待共享进程补齐全组路径白名单与 Node `--permission` 后再默认自动分池）；
   - 当前各模式均使用本机引擎。托管运行时属于后续规划，`strict` 模式禁止自动下载。
   - 所有子进程加载器（`js` / `proc` / `exec`）在 Windows 上必须注入 `CREATE_NO_WINDOW`。

## 理由

- 强契约与动态扩展各有最佳适用边界，双轨制避免“用重锤砸小钉”或“用胶带绑承重墙”。
- 内核级 `EffectScope` 把生命周期清理从“靠插件作者自觉”升级为“由微内核强保证”，在多语言场景下尤其关键。
- 修订 ADR-009 后，TypeScript 插件作者可真正做到写一个 `package.json` + `src/index.ts` 即插即用，显著降低社区参与门槛。

## 影响

- 新增设计规范：[11-v2-开放生态与双安全模式重构总设计](../design/11-v2-开放生态与双安全模式重构总设计.md)（第 4、5、6、8 章）。
- 修订既有决策：[ADR-009](ADR-009-JS默认引擎.md) 中“默认引擎顺序”“不直接支持 Bun”“仅限合规手动指定二进制”条款在 `permissive` 模式下由本 ADR 修订，`strict` 模式维持原安全取向。
- 影响 crate：`zpf-kernel`、`zpf-loader-js`、`zpf-loader-proc`、`zpf-loader-exec`、`packages/plugin-sdk`。
- 可逆性：属于 v2 核心架构基线，将在 M1 落地后通过一致性测试与 ZeroFlow 接入验证。
