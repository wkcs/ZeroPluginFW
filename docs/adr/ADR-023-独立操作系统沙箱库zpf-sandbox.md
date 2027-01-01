# ADR-023 将三平台操作系统级沙箱抽取为独立基础库 `zpf-sandbox`

- 状态：已决定
- 日期：2027-01-01
- 决策方式：拍板
- 负责人：安全负责人
- 截止：v2 M0

## 背景

[ADR-007](ADR-007-proc加载器操作系统级沙箱.md) 在 `crates/zpf-loader-proc/src/sandbox.rs` 中落地了 Linux（Landlock + Seccomp-BPF）、macOS（`sandbox-exec` SBPL）、Windows（AppContainer + Job Object）三平台 OS 沙箱。但在框架演进过程中暴露出三个结构性问题：

1. **反向重依赖**：`zpf-plugin-host` 仅需反序列化沙箱策略并调用自装函数，却不得不依赖整个 `zpf-loader-proc` 加载器插件 crate（连带拉入 `zpf-sdk`、`toml`、`humantime-serde`）；`zpf-cli` 也为了一次平台能力探测而耦合 `zpf-loader-proc::sandbox`。
2. **无法复用给通用命令执行**：现有 `SandboxSpec` 与 `proc` 插件强绑定（硬编码 `artifact_path`、`host_bin`、`$PLUGIN_DATA` 及 `EnvPolicy`），且 Linux 沙箱只能由子进程合作调用 `apply_current_process_sandbox`，无法直接被上层应用（例如宿主外部命令工具、Shell 执行器、Hook 命令运行器）用于沙箱化任意第三方可执行程序。
3. **缺少面向通用执行器的网络代理与资源限额抽象**：现有网络模型仅支持 `host:port` 列表，缺少显式的 `None`（完全禁网）、`LoopbackOnly`（仅回环）与 `Proxy`（域名代理端点留接口）策略，也缺少统一的 `ResourceLimits`（CPU、内存、打开文件数、文件大小、子进程树回收）与异步子进程句柄。

## 选项

| 选项 | 说明 | 优点 | 缺点 |
| --- | --- | --- | --- |
| A：继续留在 `zpf-loader-proc` 中对外暴露 | 在 `zpf-loader-proc` 中扩张 `sandbox` 模块并允许上层依赖 | 短期改动少 | 上层应用被迫依赖加载器插件与 ZPP/ABI 栈；`zpf-plugin-host` 无法解耦；维护双套沙箱的风险极高 |
| B：抽取为独立底层 crate `zpf-sandbox`，不依赖任何 `zpf-*` 业务/ABI crate，直接迁移全部调用方且不做兼容层 | 将三平台探针、策略生成与执行器独立成基础库，同时支持任意命令 `pre_exec` 与宿主自装双模式 | 依赖图彻底干净；`zpf-loader-proc`、`zpf-plugin-host`、上层应用共用唯一沙箱实现；零兼容层包袱 | 需同步迁移 `zpf-loader-proc`、`zpf-plugin-host`、`zpf-loader-exec`、`zpf-loader-js`、`zpf-cli` |
| C：抽取 `zpf-sandbox` 但在 `zpf-loader-proc` 中保留旧 `sandbox` 兼容层 | 保留 `SandboxSpec` 与旧函数重导出 | 迁移期调用方改动略小 | 长期并存两套概念（`SandboxSpec` vs `SandboxProfile`），增加维护和审计复杂度 |

## 判定标准

1. **单一事实来源**：三平台 OS 沙箱探测、策略生成与逃逸防护只能存在一份实现，避免上层应用再造轮子。
2. **依赖洁净**：沙箱库不得依赖 `zpf-abi`、`zpf-kernel`、`zpf-sdk`、`zpf-zpp`，且 `zpf-plugin-host` 迁移后不再依赖 `zpf-loader-proc`。
3. **不降低既有安全强度**：ADR-007 与 ADR-010 的全部约束（默认保守、绝不静默放行、严禁监听、强制清零环境变量）100% 保留，且对各平台能力边界（如 Linux Landlock 仅按端口过滤、macOS 仅支持 `localhost`/`*`、Windows 网络粗粒度放行）在能力探测中如实汇报。

## 决策

采用**选项 B**，修订并扩展 [ADR-007](ADR-007-proc加载器操作系统级沙箱.md)：

1. 新增工作区 crate `crates/zpf-sandbox`，仅依赖 `serde`、`serde_json`、`thiserror`、`tokio`、`tracing` 与 Unix `libc`（Windows 直连系统 Win32 DLL），不依赖任何其他 `zpf-*` crate。
2. 提供统一公共 API：`SandboxProfile`（可读/可写/可执行路径、子进程策略、UDS 路径、网络策略 `None`/`LoopbackOnly`/`Proxy`/`AllowEndpoints`、环境变量白名单、工作目录、资源限制、模式与降级策略）、`SandboxCommand`、`supports()` 能力探测、`evaluate_plan()` 策略评估、`spawn()` 异步沙箱化启动（返回跨平台 `SandboxedChild` 句柄，支持进程树回收）与 `apply_to_current_process()` 自装入口。
3. Linux 区分两种实施时机：
   - `PreExec`（默认，面向任意外部命令）：在 `fork` 前预构建零堆分配规则，于 `pre_exec` 中施加 `setpgid`、`setrlimit`、`PR_SET_NO_NEW_PRIVS`、Landlock（含目标程序 RX 规则）与 Seccomp；由于 classic seccomp-bpf 无法仅放行首跳 `execve` 而拦截后续原地替换映像，该模式下 seccomp-bpf **完全不拦截 `execve`/`execveat`**，受限进程仅受 `ProcessPolicy::Deny` 的 `fork`/`vfork`/`clone3`/`clone(!CLONE_THREAD)` 拦截以及 Landlock 的 `EXECUTE` 路径白名单约束；禁网/UDS 代理时拦截 `AF_INET`/`AF_INET6`。
   - `ChildSelfApply`（面向 `zpf-plugin-host`）：允许子进程先完成 UDS 预连接，再于多线程初始化与 `dlopen` 前调用 `apply_to_current_process()` 自装 seccomp，完整拦截 `execve`/`execveat`。
4. 彻底删除 `crates/zpf-loader-proc/src/sandbox.rs`，全工作区直接迁移到 `zpf-sandbox`，不做兼容层；`zpf-kernel` 维持原有极简依赖闭包不变。

## 理由

- 将 OS 沙箱下沉为基础库后，框架进程外加载器与上层应用的命令沙箱化共用同一套经三平台回归验证的实现，消除重复开发与安全缺口。
- `zpf-sandbox` 零框架内部依赖，可以独立被外部 Rust 应用或插件直接以 crate 方式消费。
- 零兼容层避免 API 碎片化，框架当前尚未进入 1.0 稳定期，是收敛结构的最佳窗口。

## 影响

- 修订并扩展：[ADR-007](ADR-007-proc加载器操作系统级沙箱.md)。
- 同步更新设计文档：`docs/design/07-安全与权限.md` 第 3.2 节、`docs/design/10-工程结构与路线图.md` 第 1–2 节。
- 详细设计规格：`docs/superpowers/specs/2027-01-01-zpf-d-sandbox-design.md`。
- 影响 crate：新增 `zpf-sandbox`；修改 `zpf-loader-proc`、`zpf-plugin-host`、`zpf-loader-exec`、`zpf-loader-js`、`zpf-cli`。
