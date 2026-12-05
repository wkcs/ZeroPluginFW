# M5 设计规格：运行期动态性、活集合、官方基础插件与进程外 OS 级沙箱

- 日期：2026-12-04
- 状态：已完成
- 关联章节：[04-生命周期与热插拔](../../design/04-生命周期与热插拔.md)、[07-安全与权限](../../design/07-安全与权限.md)、[ADR-007](../../adr/ADR-007-proc加载器操作系统级沙箱.md)、[ADR-011](../../adr/ADR-011-内核日志能力.md)、[ADR-016](../../adr/ADR-016-运行期授权调整.md)

---

## 1. 交付拆分（五步依次测试全绿并推送 GitHub）

1. **M5a `zpf.kernel/lifecycle@1.0.0` 暴露、运行期热插拔、蓝绿升级与退避重启**：
   - 内核自动注册内置系统能力 `zpf.kernel/lifecycle@1.0.0`（只读 `status`/`watch`/`audit` 面向已声明包插件开放，管理方法 `install`/`unload`/`upgrade`/`restart`/`update-grants` 强制要求 `kernel.manage`）；
   - 实现运行期 `install(spec)`（动态装入目录插件或包，增量解析锁定所有已 `Active` 插件版本，冲突时明确返回需升级提示而非擅自升级运行中插件）；
   - 实现 `unload(plugin, policy)` 三种策略（`block` / `cascade` / `detach`）、在途调用与流排空（`drain_timeout` + 2s 宽限取消）、以及 `unload_safe` 动态库物理卸载检查（匿名对象持有数归零且无未完成 `ZCompletion` 时释放 `Library` 执行 `dlclose`，否则退回逻辑卸载并在残留库数超过阈值 8 时告警，收口 `D-3`、`M2-1`、`M2-2`）；
   - 实现同兼容主版本内无状态（`upgrade = "stateless"`）与有状态（`upgrade = "stateful"`，切换窗口新调用在槽位门控排队，通过内核保留方法 `$export_state` / `$import_state` 统一打通 native / wasm / proc / js / exec 状态迁移）蓝绿热升级，以及新实例 `load`/`init`/`import_state`/`start` 任一步失败自动回滚（`Stopping -> Active` 放行排队调用）；
   - 实现运行期故障指数退避重启策略（`restart = "never" | "on-failure" | "always"`，`max_restarts`，`restart_backoff`）与 `lifecycle.audit` 审计流；
   - 完成持续并发压测下零丢调用热升级测试与 04 章故障注入测试。
2. **M5b 活集合、监控与失效事件**：
   - 内核内置注册并实现 `zpf.kernel/registry@1.0.0`（含 `watch` 流）；
   - 完善 `ServiceSet` 活集合（原子快照、单调递增版本号、`added`/`removed` 变更流）并暴露到 Rust SDK 与 TS SDK；
   - 实现 sticky 句柄与匿名能力对象的提供者失效事件订阅通知（收口 `M-13`）；
   - 统一收口流帧内 `PluginFault` 向路由器的故障上报（收口 `M-7（流）`）。
3. **M5c 框架级官方基础插件**：
   - `plugins/zpf.log`（结构化日志汇聚、按插件级别过滤与环形缓冲/文件落盘，未安装时 SDK 自动回退 stderr，ADR-011）；
   - `plugins/zpf.config`（插件配置查询与热刷新订阅）；
   - `plugins/zpf.event`（基于主题与选择器的去中心化发布/订阅事件总线插件）。
4. **M5d 进程外加载器 OS 级沙箱（Linux + macOS，ADR-007 第一阶段）**：
   - Linux：在 `zpf-plugin-host` / `zpf-loader-proc` 子进程装载动态库前应用 Linux Landlock ABI 文件系统白名单（按 `fs.read`、`fs.write` 与运行必需只读系统路径收口）+ `seccomp-bpf`（未授 `process.spawn` 时拦截 `fork`/`vfork`/`clone3`/`execve`/`execveat`）；
   - macOS（`#[cfg(target_os = "macos")]`）：按生效权限生成 SBPL 策略并支持通过 `sandbox-exec -p` 包裹子进程（提供跨平台单测校验生成的 SBPL 文本）；
   - 启动期探测平台沙箱能力，不支持时按策略回退为“仅声明”并写入审计事件；补齐 Linux 沙箱逃逸拦截回归测试。
5. **M5e 运行期授权调整（`lifecycle.update-grants`）与终端能力（`host.tty`）**：
   - 实现 `lifecycle.update-grants(plugin, grants)`（ADR-016）：校验调用方 `kernel.manage`、禁止调整自身、禁止调整 `kernel.*` 与 `host.*`、校验新授权为清单 `[permissions]` 子集、写入 `grants-updated` 审计事件；对实现 `ZInstanceVTable.update_grants` 的实例原地调用返回 `GrantOutcome::Applied`，否则返回 `GrantOutcome::RestartRequired`；
   - 实现 `host.tty` 独占终端权限校验与终端窗口尺寸变化（`SIGWINCH`）/ 中断信号（`SIGINT`）转发。
