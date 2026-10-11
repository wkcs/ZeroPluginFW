# zpf-cli

`zpf` 命令行。M1 只有一个子命令：

```text
zpf run <app.toml>
```

流程：读取应用配置并构建内核（`Boot`）→ 订阅生命周期事件，逐行打印到 stdout → 启动全部插件 →
等待 Ctrl-C（SIGINT）或 SIGTERM（非 unix 平台只支持 Ctrl-C）→ 按启动的逆序停止 → 打印每个插件的最终状态。

- **stdout** 只有下面描述的事件行与状态行，格式固定，便于脚本和测试解析；
- **stderr** 是日志（`tracing`），级别由环境变量 `RUST_LOG` 控制，默认 `info`；引导失败时的错误链也打到 stderr。

## stdout 行格式

每行一条记录，字段以单个空格分隔：`<种类> <键>=<值> ...`。

```text
event plugin=test.echo from=Initialized to=Active
event plugin=test.missing from=Discovered to=Failed reason="无法解析: ..."
status plugin=test.echo state=Unloaded
```

| 种类 | 字段（按顺序） | 含义 |
| --- | --- | --- |
| `event` | `plugin`、`from`、`to`，有原因时再加 `reason` | 一次生命周期迁移。启动与停止期间实时输出，全部排在 `status` 行之前 |
| `status` | `plugin`、`state`，有原因时再加 `reason` | 停止完成后每个插件的最终状态，每个插件一行 |

- 状态取值：`Discovered`、`Resolved`、`Loaded`、`Initialized`、`Active`、`Stopping`、`Stopped`、`Unloaded`、`Failed`。
  正常停止的插件最终状态是 `Unloaded`。
- `reason` 是 Rust 字符串的调试写法：用双引号包围，内部的 `"`、`\`、换行等被转义，所以一条记录永远只占一行；
  它总是行的最后一个字段。
- 插件名由内核校验，不含空白，可以直接按空格切分各字段。
- 没有任何插件时 stdout 为空。

## 退出码

| 退出码 | 含义 |
| --- | --- |
| 0 | 正常停止，没有插件处于 `Failed` |
| 1 | 停止之后至少有一个插件处于 `Failed`（包括装入前就被拒绝的插件），或内核启动编排本身出错 |
| 2 | 引导失败：应用配置无法读取或无效、插件来源不可用、内核构建失败（错误链打到 stderr，stdout 为空）；命令行用法错误时 clap 同样退出 2 |

## 信号

- 启动完成后收到 SIGINT 或 SIGTERM：立即开始逆序停止。
- 启动**期间**收到信号：等启动编排结束后立刻停止（不会丢弃启动，也不会留下半启动的内核）。
- 信号处理在启动之前登记，所以启动期间的信号不会让进程被默认行为直接终止。

## 示例

见 [`examples/echo-app`](../../examples/echo-app/README.md)。
