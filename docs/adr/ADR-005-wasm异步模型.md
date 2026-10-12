# ADR-005 wasm 的异步模型

- 状态：已决定（选项 A）
- 日期：2026-10-11
- 决定日期：2026-10-12
- 决策方式：实测加外部条件
- 负责人：wasm 加载器负责人
- 截止：M3 开工时检查

## 背景

WASI 0.2 的组件导出函数是同步的，单个实例同一时刻只能处理一个调用。WASI 0.3 引入了组件模型原生的 async 以及 `stream<T>` / `future<T>`，可以让单个实例并发处理多个调用。但这套能力在工具链中是否成熟，取决于 wasmtime、wit-bindgen、cargo-component 的进度。

## 选项

| 选项 | 做法 | 优点 | 缺点 |
| --- | --- | --- | --- |
| A：同步导出，加 fiber 挂起，加实例池（`zpf:guest@1`） | 宿主函数在 wasmtime async 模式下挂起 fiber；需要并发时使用多实例 | 技术成熟，现在就能做 | 单实例串行处理；实例池要求插件无状态 |
| B：直接采用 WASI 0.3 原生 async（`zpf:guest@2`） | guest 导出 async 函数，流使用原生的 `stream<T>` | 单实例即可并发，模型更自然 | 依赖外部工具链的成熟度 |

## 判定标准

在 M3 开工时检查以下条件。**全部满足**就直接采用 B；否则先采用 A，并在每个后续里程碑开工时重新检查一次：

1. wasmtime 的稳定版本默认支持组件模型 async，不需要开启实验性的特性开关。
2. wit-bindgen 的 Rust guest 端稳定支持 async 导出和 `stream<T>`。
3. cargo-component（或者其替代工具）能够产出这类组件。
4. 一致性测试套件中的流、取消、背压用例，在 B 方案下能够全部通过。

## 决策

2026-10-12 开工检查，采用 **A：`zpf:guest@1`**（同步导出，宿主函数在 wasmtime async 模式下挂起 fiber，并发用实例池）。

| 条件 | 结果 |
| --- | --- |
| 1. wasmtime 稳定版默认支持组件模型 async | 满足。Wasmtime 46 起默认启用 `component-model-async`，并默认支持 WASI 0.3.0 |
| 2. wit-bindgen 的 Rust guest 端稳定支持 async 导出和 `stream<T>` | 不满足。0.58 有 `async` 特性，但 `wasm32-wasip3` 仍是 Tier 3，没有预编译标准库。官方示例仍用 `wasm32-wasip2` 交叉生成，稳定版 rustc 的组件链接器也不能作为可依赖的 `@2` 工具链 |
| 3. cargo-component 或其替代工具能产出这类组件 | 不满足。可依赖的路径仍是 WASI 0.2 的 reactor 组件，不是稳定的 0.3 组件产出 |
| 4. 流、取消、背压的一致性用例在 B 下全部通过 | 不满足。尚未实现，无法作为开工条件 |

四项没有全部满足。下一个里程碑开工时按同一张表再查一次。加载器钉 wasmtime 46（该版本的最低 rustc 是 1.94）。

## 影响

- `docs/design/03-运行时与加载器.md` 第 3 节。
- **可逆**：world 带有版本号，`zpf.loader.wasm` 可以同时支持 `@1` 和 `@2`，已有的 wasm 插件不需要重新构建。
