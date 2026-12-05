# M4 设计规格：包、依赖、信任与完整安全矩阵（`zpf-pack` + `zpf-plan` + 来源插件 + 07 章 ACL）

- 日期：2026-12-04
- 状态：已完成
- 关联章节：[05-依赖与版本管理](../../design/05-依赖与版本管理.md)、[06-打包分发与信任](../../design/06-打包分发与信任.md)、[07-安全与权限](../../design/07-安全与权限.md)、[ADR-008](../../adr/ADR-008-发布者密钥保管.md)、[ADR-017](../../adr/ADR-017-路线图调整与示例定位.md)

---

## 1. 交付范围与四步推进计划

1. **M4a `crates/zpf-pack`（打包、签名、防御性解包与分级信任库）**
   - 确定性 `.zpk`（tar + zstd）打包与防御性限流解包（防路径穿越、防符号链接/硬链接/设备文件、防压缩炸弹，配 `proptest` 属性模糊测试）；
   - 打包期静态校验：WIT 演进 `classify` 版本号升级幅度校验、native Cargo profile `panic = "unwind"` 检查、JS/TS 单文件离线打包与默认禁止 `.node` 原生扩展；
   - 发布者密钥与签名（ADR-008）：Argon2id + XChaCha20-Poly1305 本地加密 `.zpfkey` 密钥文件（Unix `0600` 权限）、`--signer-cmd` 外部签名程序协议、`CHECKSUMS.blake3` + `SIGNATURE` Ed25519 多角色签名（追加 `auditor` 签名不改变包哈希）；
   - 分级信任库（`full` / `isolated` / `sandboxed` / `catalog`、`effective = min(store, profile)`、native 审计签名策略、`rotate` 密钥轮换、`revoke` 按 `since` 吊销，以及同公钥短指纹别名去重以收口遗留 `M-3`）。
2. **M4b `crates/zpf-plan` 与跨文件 `DirContractRegistry`**
   - 独立规划期 crate `crates/zpf-plan`（运行期 `zpf-kernel` 绝不依赖它，由 `dependency_closure` 测试锁死，ADR-017）；
   - 基于 `Slot = (publisher, name, compat_major)` 的 PubGrub 回溯求解器（支持契约版本预过滤、锁文件优先偏好版本与人类可读冲突推导链，收口遗留 `M-1`）；
   - `zpf.lock` 生成、增量 `--update` 与 `--locked` 严格可复现校验模式；
   - 应用配置 `include` / overlay 分层加载，严格执行信任与权限“只能收紧、不能放宽”规则（07 章 §2.3）；
   - 升级 `DirContractRegistry` 支持目录内跨文件 `use` 与 `deps/` 依赖解析（收口遗留 `M2-7`）。
3. **M4c 签名目录清单（Catalog）、CAS 本地存储、来源插件与 CLI 子命令**
   - 签名目录清单（`.sig` 维护者签名校验、多清单叠加、同版本哈希冲突拒绝、`yanked` 语义）；
   - `$ZPF_HOME/store/blake3/<hash>/` 只读内容寻址存储与锁文件根引用垃圾回收；
   - 官方来源插件 `plugins/zpf.source.http` 与 `plugins/zpf.source.git`（实现 `zpf.kernel/source@1.0.0`）；
   - 补齐 `crates/zpf-cli` 子命令：`keygen`、`pack`、`sign`、`verify`、`inspect`、`catalog`、`lock`、`bundle`、`gc`。
4. **M4d 完整 ACL 矩阵、`[host]` 配置段与安全回归套件**
   - 在 `zpf-kernel` 落地 07 章第 4 节完整 ACL 矩阵（`lookup` 严格校验 `[[requires]]` / `[contracts]` / `[dependencies]`、`zpf.kernel/lifecycle` 管理操作要求生效 `kernel.manage`、`zpf.kernel/loader` 与 `zpf.kernel/source` 仅内核可调用、`host.stdio` 全局唯一独占仲裁）；
   - 解析应用配置 `[host]` 段并正式开启 `AppProfile` 顶层 `#[serde(deny_unknown_fields)]`（收口遗留 `M-5`）；
   - 建立完整恶意包样例集与 ACL 全组合矩阵回归测试。
