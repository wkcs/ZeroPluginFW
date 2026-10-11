# ADR-004 技术预研：native 插件的异步运行时

本目录是 [ADR-004](../../../../docs/adr/ADR-004-native插件异步运行时.md) 的预研代码：用**实测数据**比较方案 A（每个插件一个独立的 tokio 运行时）与方案 B（`async-ffi`，由宿主 poll 插件的 Future）。
结论与实测数据写在 ADR 的“决策”一节，本文只说明目录结构与**怎样复现**。

这些 crate 都是独立的工作区成员（`publish = false`），**不进入内核**，也不被任何生产 crate 依赖。
默认的 `cargo test --workspace` 只运行其中快速、确定的正确性测试；耗时的测量只在你显式运行下面的命令时才执行。

## 目录结构

```text
spikes/adr-004/
├── README.md                     本文
├── plugins/
│   ├── spike-echo/               方案 A 的最小回显插件（真实 #[zpf_plugin] + zpf-sdk），rlib + cdylib
│   ├── spike-ffi/                方案 B 原型：用 async-ffi 导出返回 FfiFuture 的 C 函数，rlib + cdylib
│   └── spike-fetch/              用 reqwest（纯 HTTP，无 TLS）的插件，fetch 只允许访问 127.0.0.1，rlib + cdylib
└── driver/                       驱动 crate adr004-driver
    ├── src/
    │   ├── procstat.rs           跨平台（macOS、Linux）读取进程 RSS 与线程数
    │   ├── plugins.rs            构建插件 cdylib（独立目标目录 target/zpf-adr004-plugins，debug 或 release）
    │   ├── app.rs                把 cdylib 拷贝成 N 份不同文件 + 不同清单，经 Boot 真实 dlopen；驱动插件与 Env
    │   ├── boundary.rs           绕过内核 Router，直接 ZInstanceVTable.invoke + ZCompletion（A 的“仅边界”原型）
    │   ├── ffi.rs                方案 B 原型的宿主侧：dlopen 后直接 .await 插件导出的 FfiFuture
    │   ├── sysinfo.rs            记录测量环境（机器、OS、rustc、负载）
    │   ├── stats.rs              中位数、最小、最大
    │   └── bin/footprint.rs      测量 30 个插件的线程数与常驻内存（子进程隔离）
    ├── benches/boundary.rs       跨边界延迟基准（criterion + 逐次计时直方图）
    └── tests/
        ├── reqwest_compat.rs     生态兼容性（进 cargo test --workspace）
        ├── ffi_correctness.rs    方案 B 原型的正确性（进 cargo test --workspace）
        └── boundary_paths.rs     基准里各条路径的快速正确性（进 cargo test --workspace）
```

## 默认会运行的测试（快速、确定、只用回环）

```bash
cargo test --workspace            # 或者只跑本预研：cargo test -p adr004-driver -p spike-fetch
```

- `reqwest_compat`：reqwest 插件经 dlopen + 内核路由拿到 `127.0.0.1` 回环服务器的响应体；非 `127.0.0.1` 主机被拒绝且没有发出请求；
  不跟随重定向；宿主与插件的 tokio 是两份（宿主线程上插件那份 tokio 没有运行时上下文）。
- `ffi_correctness`：方案 B 原型 1 KiB、空、1 MiB 载荷往返，让出一次的 Future，200 个并发的 `FfiFuture`。
- `boundary_paths`：延迟基准里的全链路与仅边界路径确实在回显 1 KiB，并且 3 份拷贝是 3 份独立映像。
- `spike-fetch` 的单元测试：`check_url` 对各种主机写法（域名、`localhost`、其他回环地址、IPv6、用户信息欺骗、非 http）的校验，纯函数，不做网络请求。

首次运行会用 `cargo build` 构建插件 cdylib（debug，目标目录 `target/zpf-adr004-plugins`），其中包含 reqwest 的编译；之后是增量构建，几乎不耗时。
测试期间插件构建使用 `--offline`，依赖需要在此之前已经下载好（`cargo test --workspace` 本身的编译会先下载）。

## 复现三项测量

**必须在 release 下运行**，并且尽量在空闲机器上；程序启动时会打印测量环境（机器、OS、`rustc -V`、负载）。
以下命令都在仓库根目录执行，测量用的 cdylib 由程序自己用 `--release` 构建。

### 1. 30 个 native 插件的线程数与常驻内存（方案 A）

```bash
cargo run --release -p adr004-driver --bin footprint -- --reps 7
```

可选参数：`--reps N`（每种配置的重复次数，至少 5，默认 7）、`--count N`（插件数，默认 30）、`--kinds echo,fetch`（默认两种都测：
`echo` 是只依赖 SDK 的最小插件，`fetch` 额外带 reqwest，代表较重的插件）。

做法：

- 每次测量都在**独立的子进程**里完成（程序以 `child` 子命令重新启动自己）；
- 基线子进程：内核已启动，只有驱动插件（纯 Rust，不创建运行时和线程），零个 native 插件；
- 对比子进程：通过 `Boot` 真实 `dlopen` 30 个**不同文件**的 cdylib 拷贝（文件名与清单里的插件名都不同），每个插件完成一次 1 KiB 回显调用，
  并校验 30 份映像里的静态变量地址互不相同；
- 子进程就绪后空闲，由父进程读取它的 RSS 与线程数（macOS：`ps -o rss= -p`、`ps -M -p`，并用 `proc_pidinfo` 交叉校验；Linux：`/proc/<pid>/status`），
  读两次（间隔 500 ms）确认线程数稳定；子进程还用 `getrusage` 自报峰值 RSS 作为独立读数；
- 每种配置（`worker_threads = 1`，以及清单不写的当前默认值 2）重复 `--reps` 次，基线与对比交替执行，增量按同一轮相减，报告中位数、最小、最大。

`worker_threads` 的来源：清单 `[runtime.native] worker_threads` -> 内核 `HostCtx::worker_threads()` -> `ZHostApi.worker_threads` -> SDK `create`（0 表示默认 2）。
这条配置路径在预研之前就存在，预研没有改动任何内核或 SDK 代码。

原始数据同时写入 `target/adr004/footprint.json`。

### 2. 跨边界调用延迟（方案 A 全链路、A 仅边界、方案 B）

```bash
cargo bench -p adr004-driver --bench boundary -- --warm-up-time 1 --measurement-time 3
```

连续运行至少 3 轮确认结论稳定。环境变量：`ADR004_ONLY=子串` 只运行名字包含该子串的场景；`ADR004_SAMPLES=N` 逐次计时的样本数（默认 200000）。
`cargo bench` 默认使用 release 风格的 bench profile；程序在 debug 下会拒绝运行。

场景（详见 `benches/boundary.rs` 开头的文档）：

| 场景 | 含义 |
| --- | --- |
| `timer_floor` | 空 Future，`Instant` 计时的下限 |
| `floor_thread_roundtrip`、`floor_tokio_spawn_hop` | 下限参照：纯操作系统线程往返、纯 tokio 跨运行时 spawn（均不含 FFI 与 SDK） |
| `base_a_direct`、`base_b_direct`、`base_b_yield_direct` | 基线：同进程纯 Rust 直接调用同一处理函数 |
| `b_ffi_echo`、`b_ffi_yield` | **(b)** 方案 B 原型：宿主 tokio `.await` dlopen 插件导出的 `FfiFuture` |
| `c_boundary_wt{1,2}_tokio`、`c_boundary_wt1_sync` | **(c)** A 的仅边界原型：直接 `ZInstanceVTable.invoke` + `ZCompletion`，不经内核 Router |
| `a_full_wt{1,2}` | **(a)** 方案 A 全链路：内核 Router -> NativeInstance -> dlopen 的 cdylib（SDK 自建运行时）-> ZCompletion -> 返回 |

统计：criterion 的 `iter_custom` 批量计时（slope 估计，以及从 `new/sample.json` 算出的每样本均值的中位数）+ 逐次调用计时的 hdrhistogram（p50、p90、p99、p99.9）。
批量计时不受计时器分辨率影响；逐次计时才能得到真正的 p50/p99，但 `Instant` 在 Apple Silicon 上分辨率约 41.7 ns。
原始数据同时写入 `target/adr004/boundary-latency.json`，criterion 自己的输出在 `target/criterion/boundary/`（或 `$CARGO_TARGET_DIR/criterion/boundary/`）。

### 3. 生态兼容性（reqwest）

```bash
cargo test -p adr004-driver --test reqwest_compat
cargo test -p spike-fetch
```

这一项就是上面“默认会运行的测试”，不需要额外步骤。

## 公平性与局限

- (b) 与 (c) 同样只包含插件边界，可以直接比较；(a) 额外包含内核路由（Router、绑定表、ACL、在途计数、取消守卫、全局完成表），用来对照 10 章“小于 5 µs”的达标线。
  (a)、(c) 不是同一个量，不要拿 (a) 去与 (b) 比。
- (c) 的 `ZCall` 没有 `caller`、`origin`、`traceparent`、`headers`，载荷是借用的 `ZBytes`，所以它给出的是 A 边界开销的下限。
- 方案 B 原型的处理函数不做 IO、不 `await` 任何需要别的线程完成的事件：第一次 poll 就完成（或让出一次后立刻被唤醒）。
  这正是方案 B 适用的“纯计算”场景；如果插件的 Future 真的要等待另一个线程完成的事件，B 同样要付出线程唤醒的代价，这一点**没有测量**。
- 所有延迟场景都是顺序闭环（同一时刻一个调用在途），测的是空闲系统上的单次端到端耗时，不是吞吐，也没有测流。
- 载荷是 `Raw` 编码的 1 KiB，不含 CBOR 编解码；10 章的 5 µs 目标含 CBOR，所以本预研的 A 全链路数据**不含**编解码耗时。
- 测量机器上同时运行着其他应用，不是严格意义上的空闲机器；每次运行都记录了负载，结论依据多轮结果与稳定性，而不是单次数值。
