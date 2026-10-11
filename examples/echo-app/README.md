# echo-app：最小示例应用

用 `zpf run` 加载两个 native 动态插件（`dlopen`），观察生命周期事件，再用 Ctrl-C 按逆序停止。

| 文件 | 说明 |
| --- | --- |
| `zpf.app.toml` | 应用配置：请求 `test.echo` 与 `test.consumer`，`sources.catalogs` 指向相对于配置文件的 `plugins/` 目录 |
| `build.sh` | 构建两个插件的动态库，并把产物和清单摆进 `plugins/` |
| `plugins/` | `build.sh` 的生成物，已被 `.gitignore` 忽略，**不提交任何二进制** |

## 插件从哪里来

示例**直接复用** `crates/zpf-conformance/plugins/` 下的两个测试插件 crate，没有复制任何代码：

- `echo-provider`（插件名 `test.echo`）：提供 `test.echo/echo@1.0.0`；
- `echo-consumer`（插件名 `test.consumer`）：在启动期依赖 `test.echo`，`init` 里就会调用它。

因为 `test.consumer` 依赖 `test.echo`，启动顺序是 echo 先、consumer 后；停止顺序相反。

## 构建

在仓库根目录执行：

```sh
examples/echo-app/build.sh            # debug
examples/echo-app/build.sh --release  # release
```

脚本做三件事：

1. `cargo build -p echo-provider -p echo-consumer --features echo-provider/zpf_export,echo-consumer/zpf_export`
   （`zpf_export` 特性打开后，插件才会导出动态库入口符号 `zpf_plugin_entry_v1`）；
2. 用 `rustc -vV` 的 `host:` 行取得当前宿主的目标三元组（例如 `aarch64-apple-darwin`）；
3. 生成 `plugins/<插件目录>/`：复制动态库到 `artifacts/`，并把插件 `zpf.toml` 里占位的
   `[runtime.native.targets]` 改写成 `"<三元组>" = "artifacts/<动态库文件名>"`。

```text
plugins/
├── echo-provider/
│   ├── zpf.toml
│   └── artifacts/libecho_provider.dylib   （Linux 是 .so）
└── echo-consumer/
    ├── zpf.toml
    └── artifacts/libecho_consumer.dylib
```

可选环境变量：

| 变量 | 默认值 | 说明 |
| --- | --- | --- |
| `ZPF_EXAMPLE_OUT` | 脚本所在目录 | 应用目录，`plugins/` 生成在其下（每次都会先清空旧的 `plugins/`） |
| `ZPF_EXAMPLE_TARGET_DIR` | `CARGO_TARGET_DIR`，没有则 `<工作区>/target` | cargo 的 `--target-dir` |
| `CARGO`、`RUSTC` | `cargo`、`rustc` | 指定使用的可执行文件 |

例如把应用拷到别处，不污染仓库目录：

```sh
APP=$(mktemp -d)
cp -R examples/echo-app "$APP/echo-app"
ZPF_EXAMPLE_OUT="$APP/echo-app" examples/echo-app/build.sh
```

## 运行

```sh
cargo run -p zpf-cli -- run examples/echo-app/zpf.app.toml
# 或者先 cargo build -p zpf-cli，再
target/debug/zpf run examples/echo-app/zpf.app.toml
```

`sources.catalogs = ["dir:./plugins"]` 以配置文件所在目录为基准，所以不论从哪个目录运行都能找到插件。
按 Ctrl-C（SIGINT）或发送 SIGTERM 停止。

## 输出

stdout 每行一个事件（格式见下），stderr 是日志。一次正常运行的 stdout（实际输出；同一阶段内不同插件的事件先后可能互换）：

```text
event plugin=test.consumer from=Discovered to=Resolved
event plugin=test.echo from=Discovered to=Resolved
event plugin=test.echo from=Resolved to=Loaded
event plugin=test.echo from=Loaded to=Initialized
event plugin=test.echo from=Initialized to=Active
event plugin=test.consumer from=Resolved to=Loaded
event plugin=test.consumer from=Loaded to=Initialized
event plugin=test.consumer from=Initialized to=Active
（此处进程在等待信号，按 Ctrl-C 之后：）
event plugin=test.consumer from=Active to=Stopping
event plugin=test.consumer from=Stopping to=Stopped
event plugin=test.consumer from=Stopped to=Unloaded
event plugin=test.echo from=Active to=Stopping
event plugin=test.echo from=Stopping to=Stopped
event plugin=test.echo from=Stopped to=Unloaded
status plugin=test.consumer state=Unloaded
status plugin=test.echo state=Unloaded
```

要点：

- 启动时 `test.echo` 先到 `Active`，`test.consumer` 后到；
- 停止时 `test.consumer` 先停（`Stopped`），`test.echo` 之后才开始停止；
- 最后每个插件一行 `status`，是停止完成后的最终状态。

### 事件行格式

每行一条记录，字段以单个空格分隔：`<种类> <键>=<值> ...`。

| 种类 | 字段（按顺序） | 含义 |
| --- | --- | --- |
| `event` | `plugin`、`from`、`to`，有原因时再加 `reason` | 一次生命周期迁移 |
| `status` | `plugin`、`state`，有原因时再加 `reason` | 停止完成后每个插件的最终状态 |

- 状态取值：`Discovered`、`Resolved`、`Loaded`、`Initialized`、`Active`、`Stopping`、`Stopped`、`Unloaded`、`Failed`；
- `reason` 是 Rust 字符串的调试写法（双引号包围，内部的 `"`、`\`、换行被转义），所以一条记录永远只占一行，且 `reason` 总是最后一个字段；
- 所有 `event` 行都排在 `status` 行之前。

## 退出码

| 退出码 | 含义 |
| --- | --- |
| 0 | 正常停止，没有插件处于 `Failed` |
| 1 | 停止之后至少有一个插件处于 `Failed`（包括装入前就被拒绝的插件） |
| 2 | 引导失败（应用配置无法读取或无效、`plugins/` 目录不存在等，错误链打到 stderr）；命令行用法错误也是 2 |

注意：没有运行 `build.sh` 就直接运行时，`plugins/` 目录不存在，属于“插件来源不可用”，退出码是 **2**；
目录存在但里面没有要求的插件时，两个插件都会以 `Failed` 出现，退出码是 **1**。

## 自动化测试

`crates/zpf-cli/tests/run.rs` 会调用本目录的 `build.sh`（输出与 target-dir 都放在工作区 `target/` 下），
把应用拷到临时目录后启动 `zpf run`，等两个插件都 `Active` 后发送 SIGINT / SIGTERM，断言退出码 0 与停止顺序。
