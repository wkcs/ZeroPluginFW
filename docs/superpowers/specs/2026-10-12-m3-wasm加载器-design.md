# M3-A wasm 加载器设计

- 日期：2026-10-12
- 对应里程碑：[10 章](../../design/10-工程结构与路线图.md) 的 M3，本规格只覆盖其中的 wasm 加载器
- 关联设计：[03 章](../../design/03-运行时与加载器.md) 第 3 节、[02 章](../../design/02-插件清单与标识.md) 的 `entry` 与 `[permissions]`、[07 章](../../design/07-安全与权限.md) 的生效权限
- 关联 ADR：[ADR-005](../../adr/ADR-005-wasm异步模型.md)（已决定选项 A）、[ADR-012](../../adr/ADR-012-加载器形态约束.md)（加载器必须是进程内 native 插件）
- 前置：M2 已完成并在 `main` 上。内核今天只装入 native 插件；`loader = "wasm"` 会在启动时被拒绝。

## 1. 目标与完成标准

目标：wasm 组件插件和 native 插件可以互相调用。加载器是进程内 native 插件 `zpf.loader.wasm`，内核不知道 wasmtime。

完成标准（全部满足才算这一段完成）：

1. `zpf.loader.wasm` 可以静态链接，也可以作为动态库装入。它在 `init` 时登记 `kind = wasm`。`zpf-kernel` 的依赖树里没有 wasmtime。
2. native 调用 wasm、wasm 调用 native 两个方向，都跑通第 9 节列出的一致性用例。
3. 未授予的网络和文件系统操作被 WASI 桩拒绝；授予的目录被预打开；环境变量只有授权名单；声明了 `process.spawn` 的 wasm 插件在清单校验阶段失败。
4. `concurrency = "pooled"` 时，多个调用同时进入不同实例。`upgrade = "stateful"` 与 `pooled` 同时出现时，装入失败。
5. 死循环在 deadline 或 `epoch_deadline` 到达时被 epoch 打断，调用方得到 `DeadlineExceeded`，实例被换掉，插件保持 `Active`。
6. 打开 `fuel` 后，耗尽指令的调用得到 `ResourceExhausted`，实例被换掉，插件保持 `Active`。
7. guest trap：调用方得到 `PluginFault`。重启策略允许时换实例并重新 `init`、`start`，插件保持 `Active`。连续 trap 达到上限后插件进入 `Failed`，能力被撤回。
8. 健康实例上 `export-state` 再 `import-state` 得到同一份字节。trap 之后的实例不再调用 `export-state`。
9. native 到 wasm 的一元调用基准有实测数字，写入 10 章。目标仍是 1 KiB 载荷、p50 小于 20 µs。超过时记下数字，不为此改架构。

## 2. 范围

### 2.1 本段要做

| 单元 | 内容 |
| --- | --- |
| `zpf-abi`（改） | `ZHostApi` 末尾追加 `register_loader`；新增 `ZLoaderVTable`、`ZLoadRequest`；`ABI_MINOR` 提到 2 |
| `zpf-sdk`（改） | 加载器在 `init` 里调用的 `register_loader` 封装 |
| `zpf-kernel`（改） | 按 kind 登记加载器、wasm 的延迟工厂、生效权限、`PluginFault` 的 fatal 标记、wasm 清单校验 |
| `zpf-loader-wasm`（新） | wasmtime 46 上的加载器插件，实现 `zpf:guest@1` 的宿主侧 |
| `zpf-conformance`（改） | wasm 版 echo 提供者与消费者，以及第 9 节的用例 |

### 2.2 本段不做

| 不做 | 原因与去向 |
| --- | --- |
| ZPP、`zpf.loader.js`、`zpf.loader.proc`、TypeScript 绑定 | M3 的后续段 |
| `zpf:guest@2`、WASI 0.3 的 `async func` / `stream<T>` | [ADR-005](../../adr/ADR-005-wasm异步模型.md) 本次不采用。M4 开工时复检 |
| 信任级别（`full` / `isolated` / `sandboxed`） | M4。本段不因为发布者信任级别拒绝 wasm |
| 完整 ACL 矩阵、`kernel.manage`、`host.stdio` 的新语义 | 沿用内核现有 ACL。本段只强制 wasm 的 `net`、`fs.*`、`env` |
| `lookup-all` 的活集合、`set-snapshot`、`set-version`、`watch` | M5。guest 的 `lookup-all` 返回当前 sticky 快照，与今天的 `ZHostApi.lookup_all` 一致 |
| 蓝绿升级的编排 | M5。本段只提供健康实例上的 `export-state` / `import-state`，内核的 `Instance` trait 不增加这两个方法 |
| 流帧携带句柄 | 与 M2 相同，`ZFrame` 没有 `handles`。guest 的流帧也不带句柄 |
| D-5：在 Linux 上重测 native 延迟 | 与 wasm 加载器无关，仍留在遗留事项里 |

## 3. ADR-005

采用 A。判定过程写在 [ADR-005](../../adr/ADR-005-wasm异步模型.md)。guest 导出同步函数。会进入内核的宿主函数在 wasmtime 的 async 模式下挂起 fiber，不阻塞宿主线程。并发靠实例池，不靠单个实例的 async 导出。

加载器依赖 `wasmtime` 46（含 `wasmtime-wasi` 的 WASI 0.2 接口）。该版本要求 rustc 1.94，工作区 `rust-version` 因此提到 1.94。

## 4. 加载器怎么接入内核

内核只增加一张 C ABI 虚表。wasmtime 只出现在 `zpf-loader-wasm`。

### 4.1 ABI

`ABI_MINOR` 从 1 提到 2。次版本 2 只在 `ZHostApi` **末尾追加** `register_loader` 与 `unregister`，不改 `ZCall`、`ZResult`、`ZInstanceVTable`、`ZPluginEntry` 的布局。内核仍然只拒绝 `abi_minor < 1` 的动态库。已经按次版本 1 编译的 native 插件不用重编。加载器调用新函数前检查 `size`。

```rust
// ZHostApi 末尾追加
pub register_loader: unsafe extern "C" fn(
    host: *mut c_void,
    kind: ZBytes,                      // 借用的 UTF-8，例如 "wasm"
    this: *mut c_void,
    vtable: *const ZLoaderVTable,
) -> ZResult,
/// 按 `register` 返回的注册号撤回单条能力。释放调用句柄仍走 `release_handle`。
pub unregister: unsafe extern "C" fn(host: *mut c_void, registration: u64) -> ZResult,

#[repr(C)]
pub struct ZLoaderVTable {
    pub size: usize,
    pub load: unsafe extern "C" fn(
        this: *mut c_void,
        req: *const ZLoadRequest,
        out: *mut ZInstance,
    ) -> u32,                          // status 码
}

#[repr(C)]
pub struct ZLoadRequest {
    pub size: usize,
    pub host: *const ZHostApi,         // 被装插件的函数表，调用者身份是该插件，不是加载器
    pub path: ZBytes,                  // entry 的绝对路径，UTF-8
    pub config: ZBytes,                // 应用配置里的 config，TOML 文本；没有则为空
    pub permissions: ZBytes,           // 生效权限的 TOML 文本，见第 6 节
    pub options: ZBytes,               // [runtime.wasm] 表的 TOML 文本；没有则为空
    pub upgrade: u8,                   // 0 = stateless，1 = stateful
    pub restart: u8,                   // 0 = never，1 = on-failure，2 = always
    pub _pad: [u8; 2],
    pub max_restarts: u32,             // 清单缺省时为 3
}
```

`kind` 为空、或同一个 kind 已经由别的实例登记，返回 `InvalidArgument`。登记记下加载器的实例编号。该实例进入 `Failed` 或 `Unloaded` 时，内核撤掉它登记的 kind。

`load` 成功时填写一张普通的 `ZInstance`。之后的 `init`、`start`、`stop`、`invoke`、`cancel`、流和 `destroy` 都走 `ZInstanceVTable`，与 native 实例同一条路径。01 章 WIT 里的 `unload` 就落在 `destroy` 上，没有第二次调用。

guest 回调 `register`、`invoke`、`release_handle` 时使用 `ZLoadRequest.host`。调用者身份是 wasm 插件本身。

### 4.2 引导

`loader = "wasm"` 的插件不再被「M1 不支持」拒绝。`entry` 必填，相对插件根目录，指向组件文件。缺 `entry`、路径越出插件根目录、或文件不存在，插件进入 `Failed`，原因写明。

引导给它挂一个延迟工厂。`create` 时才按 kind 查找已经登记的加载器并调用 `load`。依赖图里「wasm 插件依赖 `kind = wasm` 的加载器」这条边已经存在，加载器会先完成 `init`。找不到加载器时，插件进入 `Failed`，原因是找不到 kind。

`loader_override` 不再在引导阶段一刀切拒绝。覆盖成 `wasm` 走上面的路径。覆盖成 `js` 或 `proc` 时同样挂延迟工厂，`create` 时若该 kind 没有加载器则失败。覆盖成 `native` 仍走现有的动态库路径。

停止顺序已经是依赖层的逆序：wasm 插件先 `destroy`，加载器后停止。本段保持这个顺序，避免加载器卸掉之后适配对象还在调用它。

`zpf-loader-wasm` 同时提供动态库入口和 `StaticPlugin`。静态链接时宿主写 `.static_plugin(zpf_loader_wasm::PLUGIN)`，`init` 里同样调用 `register_loader`。

### 4.3 重入

一个 wasm 实例的 `Store` 同一时刻只跑一个调用，适配对象用每实例一把锁守住它。锁会跨过挂起的宿主函数。

宿主函数再次进入**同一个插件**时，如果池里没有空闲实例，立即返回 `Unavailable`（可重试），不把请求排进会被自己堵住的队列。池里有空闲实例则正常调度。因此 `serial`（池大小为 1）的自调用失败而不是死锁。跨插件调用不受影响，对方使用自己的池。

## 5. `zpf:guest@1`

权威文本放在 `crates/zpf-loader-wasm/wit/guest.wit`。实现时用它替换 03 章第 3.2 节里的 world。与该节原稿的差别如下，都是为了对齐 M2 已经落地的内核：

| 原稿 | 本段 |
| --- | --- |
| `register-anonymous: func()` | `register-anonymous: func(token: u64)`。`token` 原样成为之后入站调用的 `object-id` |
| `call.target` 同时表示入站对象和出站句柄 | 入站 `call.object-id`：0 是接口本身，非 0 是 `register-anonymous` 的 token。出站 `invoke` / `stream-open` 的 `target` 才是内核句柄 |
| `handles` 没有借用位 | 与 `zpf-abi` 相同：请求里 bit 63 置位表示 `borrow`，否则为 `own`。应答里的句柄全部是 `own`，出现借用位则加载器向调用方返回 `PluginFault` |
| `lookup-all` 返回 ServiceSet，另有 `set-snapshot`、`set-version` | `lookup-all` 直接返回 `list<handle>`，成员是 sticky 快照。活集合留到 M5 |
| 没有一元调用的取消 | 宿主增加 `cancel(id)`，取消 guest 自己发出的、尚未完成的 `invoke` 或 `stream-open` |
| 流帧可以扩展出句柄 | 流帧只有 `data` / `end` / `failed`，与 `ZFrame` 一致 |
| `register` 的参数名写成 `interface` | wit-parser 0.251 把 `interface` 当作关键字，参数名仍是 `interface`，源文件写成 `%interface` |

```wit
package zpf:guest@1.0.0;

interface types {
  type handle = u64;
  type call-id = u64;
  type stream-id = u64;

  enum codec { cbor, json, raw }

  record metadata {
    caller: string,
    origin: list<string>,
    traceparent: option<string>,
    deadline-ms: option<u64>,
    headers: list<tuple<string, string>>,
  }

  record call {
    id: call-id,
    object-id: u64,
    method: string,
    payload: list<u8>,
    codec: codec,
    handles: list<handle>,
    meta: metadata,
  }

  record reply {
    payload: list<u8>,
    codec: codec,
    handles: list<handle>,
  }

  record error {
    code: u32,
    message: string,
    details: option<list<u8>>,
    retryable: bool,
  }

  variant frame {
    data(list<u8>),
    end,
    failed(error),
  }
}

interface host {
  use types.{handle, call-id, reply, error, frame, stream-id, codec, metadata};

  register: func(%interface: string, attributes: list<tuple<string, string>>) -> result<handle, error>;
  register-anonymous: func(token: u64) -> result<handle, error>;
  unregister: func(h: handle) -> result<_, error>;
  lookup-one: func(interface-req: string, selector: option<string>) -> result<handle, error>;
  lookup-all: func(interface-req: string, selector: option<string>) -> result<list<handle>, error>;
  release: func(h: handle);

  invoke: func(target: handle, id: call-id, method: string, payload: list<u8>, codec: codec,
               handles: list<handle>, meta: option<metadata>) -> result<reply, error>;
  cancel: func(id: call-id);

  stream-open: func(target: handle, id: call-id, method: string, payload: list<u8>, codec: codec,
                    meta: option<metadata>) -> result<stream-id, error>;
  stream-read: func(sid: stream-id) -> result<frame, error>;
  stream-write: func(sid: stream-id, f: frame) -> result<_, error>;
  stream-cancel: func(sid: stream-id);

  log: func(level: u8, message: string);
}

interface plugin {
  use types.{call, reply, error, stream-id};

  init: func(config: list<u8>) -> result<_, error>;
  start: func() -> result<_, error>;
  stop: func() -> result<_, error>;
  handle-invoke: func(c: call) -> result<reply, error>;
  handle-stream: func(c: call, sid: stream-id) -> result<_, error>;
  export-state: func() -> result<list<u8>, error>;
  import-state: func(state: list<u8>) -> result<_, error>;
}

world zpf-plugin {
  import host;
  import wasi:http/outgoing-handler@0.2.0;
  import wasi:sockets/tcp@0.2.0;
  import wasi:filesystem/preopens@0.2.0;
  import wasi:cli/environment@0.2.0;
  import wasi:clocks/monotonic-clock@0.2.0;
  import wasi:random/random@0.2.0;
  export plugin;
}
```

宿主填写入站 `metadata` 的 `caller` 和 `origin`，忽略 guest 在出站 `meta` 里传入的这两项。`deadline-ms` 是剩余毫秒。`traceparent` 与 `headers` 沿用内核现有的校验。

会挂起 fiber 的宿主函数：`invoke`、`stream-open`、`stream-read`、`stream-write`。其余宿主函数在 wasmtime 里同步完成。

流的对应关系：

- 内核调用 `open_stream` 时，加载器分配 `stream-id`，调用 guest 的 `handle-stream`。guest 用 `stream-read` / `stream-write` 访问内核传来的那一端。
- guest 调用 `stream-open` 时，加载器替它向内核分配奇数 `sid`（与现有 SDK 约定相同），把返回的 `stream-id` 交给 guest。
- `stream-read` 没有数据时挂起。`stream-write` 在额度不足时挂起，不返回错误。取消或 deadline 到期时，挂起的读写返回对应错误码。
- 内核调用 `ZInstanceVTable.cancel` 时，加载器中断该 `call-id` 的 wasmtime 调用。卡在宿主函数里的 guest 收到 `cancelled`。正在纯计算时，这次调用在下一次回到宿主或被 epoch 打断时结束为 `cancelled`。

`invoke` 的 `id` 由 guest 分配，在该插件实例内唯一。加载器把它当作 `ZCall.call_id` 传给内核，供 `cancel` 使用。

`lookup-one` 固定使用 rebindable（内核 `mode = 0`）。`lookup-all` 返回的句柄是 sticky，与今天的 `ZHostApi.lookup_all` 一致。

`release` 只释放调用句柄和匿名服务句柄，对应 `ZHostApi.release_handle`。`unregister` 撤回的是 `register` 返回的注册号，对应 `ZHostApi.unregister`。内核目前只能按实例一次撤回全部注册，本段补上按注册号撤回单条能力的操作。

## 6. 权限与 WASI

### 6.1 生效权限

内核在 `load` 之前计算生效权限，编码成 TOML 放进 `ZLoadRequest.permissions`。加载器不再做一次交集。

```
生效列表 = 清单里声明的列表 ∩ 应用配置 [grants] 里授予的列表
```

规则：

- 比较前先展开路径变量。`$DATA` 是应用配置 `data_dir` 的绝对路径，缺省为配置文件所在目录下的 `.zpf`。`$WORKSPACE` 是 `workspace` 的绝对路径，缺省为配置文件所在目录。`$PLUGIN_DATA` 是 `$DATA/plugins/<插件名>`。相对路径相对配置文件所在目录。展开后做词法规范化，不访问未声明的上级目录。
- `net` 的条目是精确的 `主机:端口`，没有通配符。检查 guest 请求的名字，不检查解析之后的 IP。允许名单写的是 IP 时，guest 必须直接连接该 IP。
- 声明了但没有授予的条目不生效，插件仍然启动，对应操作被拒绝。
- 授予了但没有声明的条目丢弃，内核打一条 `tracing` 警告。
- 每个插件额外拥有 `$PLUGIN_DATA` 的读和写，不需要声明，也不需要授予。加载器装入时创建这个目录。其他预打开路径不存在则装入失败，错误里带上路径。不替插件创建那些目录。

native 插件的这些权限仍然只是声明，本段不改变它们的执行强度。

wasm 插件的清单里出现 `process.spawn` 这个键（哪怕列表为空）时，清单校验失败，错误说明 wasm 不支持启动进程。

### 6.2 WASI 0.2 链接

world 里的 WASI 导入全部链接，这样组件总能实例化。没有授予的能力用桩，桩返回权限错误，而不是从 world 里拿掉该导入。

| 权限 | 链接 |
| --- | --- |
| 时钟、随机数 | 始终链接真实的 `wasi:clocks/monotonic-clock@0.2.0` 与 `wasi:random/random@0.2.0` |
| `env` | 链接 `wasi:cli/environment@0.2.0`。guest 只能看见授权名单里的变量，其余变量不存在 |
| `fs.read` / `fs.write` | 预打开展开后的目录。只读与读写重叠时按读写。guest 看不到其他路径。始终额外预打开 `$PLUGIN_DATA`（读写） |
| `net` | 名单非空时链接 `wasi:http/outgoing-handler@0.2.0` 与 `wasi:sockets/tcp@0.2.0`，连接前检查 `主机:端口`。名单为空时这两个接口整段换成桩 |
| 监听 | 即使授予了 `net`，`bind` 与 `listen` 也是桩。v1 没有 `net.listen` |
| 未授予的接口 | 桩，返回 WASI 自己的权限错误。zpf 宿主函数（`register`、`invoke` 等）的拒绝仍然用 `error.code = 3`。测试断言操作失败，并且没有访问允许名单之外的资源 |

`max_memory` 的默认值是 256 MiB，在实例化时设为线性内存上限。

## 7. 并发、epoch、fuel

`[runtime.wasm]` 由加载器解析，内核不解释。缺省和非法值：

| 选项 | 缺省 | 非法时 |
| --- | --- | --- |
| `max_memory` | `256MiB` | 装入失败，`InvalidArgument` |
| `concurrency` | `serial` | 不是 `serial` 或 `pooled` 则装入失败 |
| `pool_size` | 4 | `pooled` 时必须 ≥ 1，否则装入失败。`serial` 忽略它，池大小固定为 1 |
| `epoch_deadline` | 不额外限制 | 用 humantime 解析。解析失败则装入失败 |
| `fuel` | 不启用 | 0 表示关闭。正整数是**每次调用**的指令上限 |

`upgrade = "stateful"` 且 `concurrency = "pooled"`：装入失败。实例池要求插件无状态。缺省 `upgrade` 是 `stateless`。

调度：把调用分给在途数最少的空闲实例。全部在忙时排队。排队期间 deadline 到期则返回 `DeadlineExceeded`，不进入 wasm。

epoch：

- 这次调用有 deadline：在该时刻打断。
- 同时配置了 `epoch_deadline`：取它和调用 deadline 的较早者。调用没有 deadline 时，只用 `epoch_deadline`。
- 两者都没有：这次调用不武装 epoch。
- epoch 打断映射为 `DeadlineExceeded`，不是 `PluginFault`。实例的 `Store` 已经报废，加载器换一个新实例并执行 `init`、`start`。这次替换**不计入**连续 trap 次数，插件保持 `Active`。

`fuel` 耗尽映射为 `ResourceExhausted`，同样换实例、不计入连续 trap、插件保持 `Active`。

## 8. 故障与状态迁移

wasmtime 的 `Store` 一旦 trap 就不能再调用。因此 trap 之后**不能**执行 `export-state`。03 章第 3.6 节里「trap 前先 export-state」这一点在实现时改正。

| 事件 | 调用方看到的错误 | 实例 | 是否计入连续 trap | 插件状态 |
| --- | --- | --- | --- | --- |
| guest trap（`unreachable`、越界、超过 `max_memory`） | `PluginFault`，可重试 | 丢弃并换新，然后 `init`、`start` | 是 | 未达上限则保持 `Active` |
| epoch 打断 | `DeadlineExceeded` | 换新 | 否 | `Active` |
| fuel 耗尽 | `ResourceExhausted` | 换新 | 否 | `Active` |
| 换新时 `init` 或 `start` 失败 | `PluginFault` | 不再换 | 视为已经耗尽 | `Failed` |
| 连续 trap 达到上限 | `PluginFault` | 不再换 | — | `Failed` |

连续次数在一次成功的 `invoke` 或成功的流打开之后清零。

重启策略来自 `[runtime.lifecycle]`，经 `ZLoadRequest` 传给加载器：

- `never`：第一次计入的 trap 就不再换实例。
- `on-failure`：成功换实例的次数不超过 `max_restarts`（缺省 3，`0` 表示一次都不换）。下一次计入的 trap 使插件失败。
- `always`：对 wasm trap 与 `on-failure` 相同。`always` 描述的是进程退出后拉起，wasm 没有独立进程。

内核今天把提供者返回的任何 `PluginFault` 都标成 `Failed`。本段给 `ZpfError` 增加 `fatal: bool`。`ZpfError::new` 对 `PluginFault` 默认 `fatal = true`，其余为 `false`，因此 native 的 panic 隔离行为不变。加载器在成功换实例之后返回的 `PluginFault` 使用 `fatal = false`。路由只在 `fatal` 为真时通知生命周期编排。达到上限或换实例的 `init`/`start` 失败时，`fatal = true`。

`export-state` 与 `import-state` 只在健康实例上调用。`zpf-loader-wasm` 的具体类型提供这两个方法，供本 crate 的测试和以后的 M5 使用。内核的 `Instance` trait 不增加它们。trap 路径不调用。

## 9. 测试

### 9.1 一致性

wasm 版 echo 提供者与 echo 消费者放在 `crates/zpf-conformance/plugins/echo-provider-wasm` 和 `echo-consumer-wasm`。它们实现 `zpf:guest@1`，不加入主 workspace 的 `members`，避免宿主目标去编译 guest。测试进程自己执行 `cargo build --target wasm32-wasip2 --offline`，产物目录与现有动态插件一样隔离。本机没有 `wasm32-wasip2` 目标时，测试失败并提示 `rustup target add wasm32-wasip2`，不静默跳过。

两个方向各跑一组：

- wasm 提供者 + native 消费者
- native 提供者 + wasm 消费者

复用现有用例的语义：一元往返、流与背压、取消、一元与流的 deadline、deadline 向下游传播、调用元数据、能力对象的应答调用与释放、`borrow`、`own` 转移、提供者卸载后 `Unavailable`、启停顺序、下游故障对中间插件显示为 `Unavailable`、整体停止。断言里依赖 native panic 文本的地方，改成断言 wasm trap 的错误码和插件状态，不要求同一句英文或中文。

panic 隔离用例对 wasm 使用 `restart = "never"`，期望与 native 相同：调用得到 `PluginFault`，插件进入 `Failed`，能力撤回。

另加本段专有的用例：

- `on-failure` 且 `max_restarts = 1`：第一次 trap 后插件仍是 `Active`，下一次普通调用成功；紧接着的第二次 trap 使插件 `Failed`。
- 成功调用清零：trap 一次、成功一次、再 trap 一次，插件仍是 `Active`。
- `pooled` 且 `pool_size = 2`：两个调用各自进入 guest 后挂在宿主函数上，测试观察到两段执行重叠。两者不互相等待对方返回，避免把调度测试写成死锁。
- `stateful` + `pooled` 装入失败。
- 死循环加短 deadline，得到 `DeadlineExceeded`，随后普通调用仍然成功。
- `fuel` 很小的调用得到 `ResourceExhausted`，随后普通调用仍然成功。
- 未授予 `net` 时出站连接失败；授予的 `主机:端口` 才能发起连接尝试。未预打开的路径读失败；授予的目录能读写（写只在 `fs.write` 上）。未授权的环境变量读不到，授权的能读到。`bind` 失败。
- 清单含 `process.spawn` 的 wasm 插件校验失败。
- 健康实例 `export-state` 的字节经 `import-state` 进入新实例后，guest 能读回同一份状态。
- `serial` 插件在一次尚未返回的宿主调用里再调用自己，得到 `Unavailable`，原调用仍能正常返回。
- `cargo tree -p zpf-kernel -e normal` 的输出不含 `wasmtime`。

### 9.2 基准

在 `zpf-conformance` 里为 native 调用 wasm echo（1 KiB 载荷，不含业务上的额外分配）加一个基准。跑完把 p50 写入 10 章第 4 节 native 到 wasm 那一行的备注。超过 20 µs 时同时写进遗留事项，不阻塞本段收口。

## 10. 实现时要同步的文档

- 03 章第 3.2 节换成第 5 节的 world。
- 03 章第 3.6 节改为第 8 节的表：trap 之后不调用 `export-state`。
- 10 章的性能备注写入基准数字。
- `zpf-abi` 的 crate 文档写明次版本 2 是追加 `register_loader`，拒绝线仍是 `abi_minor < 1`。
