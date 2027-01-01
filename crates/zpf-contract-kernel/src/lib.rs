//! 基于契约目录的 [`ContractRegistry`] 实现（M2 设计 8.3 节）。
//!
//! [`DirContractRegistry`] 扫描一个目录下的 `*.wit` 文件，用 `zpf-contract` 解析成类型树并按包名索引；
//! 提供者注册接口时，内核调用 [`ContractRegistry::check`]，这里把提供者构建时所用契约
//! （指纹 + 类型树 JSON）与目录里**同包同接口同版本**的当前契约比较，给出 [`ContractVerdict`]。
//!
//! # 包名与版本的对应
//!
//! - WIT 包 `ns:name` 对应内核 [`InterfaceId::package`] 的 `ns.name`（`:` 换成 `.`），接口名相同；
//! - 版本按**精确版本**匹配：只对包版本与 [`InterfaceId::version`] 相等的包校验。
//!   提供者注册的接口版本，就是它构建时所用契约的包版本，所以目录里没有这个版本时无从比较，返回 `Unknown`；
//! - 同一个包名的多个版本全部保留，互不影响。
//!
//! # 目录的读取规则
//!
//! - 支持三种组织形式（M4 收口 `M2-7`）：
//!   1. **包级子目录**：`contracts/<pkg>/`（可含多个互相 `use` 的 `.wit` 文件及 `deps/` 依赖子目录），用 [`zpf_contract::parse_dir`] 解析；
//!   2. **单包多文件 + `deps/` 根目录**：当顶层含 `deps/` 子目录，或多个顶层 `.wit` 文件同属一个 WIT 包并跨文件 `use` 时，优先用 [`zpf_contract::parse_dir`] 整体解析；
//!   3. **顶层多包平铺**：顶层直接放置多个不同包或不同版本的 `*.wit` 文件时，自动按文件名排序逐个用 [`zpf_contract::parse_str`] 解析；
//! - 解析失败的文件或子目录记入 [`DirContractRegistry::invalid`]，**不让构造失败**；
//! - 目录不存在、不可读，等同空目录，并带一条 `invalid` 记录说明原因；
//! - 同一个（包名，版本）重复定义时，排序靠前的生效，后面的记入 `invalid`（子目录 `deps/` 中附带的依赖包若已存在则静默复用）。

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use semver::Version;
use zpf_contract::{classify, Change, Contract, ExpandedInterface};
use zpf_kernel::ids::InterfaceId;
use zpf_kernel::{ContractRegistry, ContractVerdict, ProviderContract};

/// 差异摘要里最多列出的条目数，避免原因过长。
const MAX_DIFF_ITEMS: usize = 5;

/// 内置内核元契约 `zpf:kernel@1.0.0` 的 WIT 源文本（含 `registry`、`lifecycle`、`loader`、`source`，ADR-016）。
pub const KERNEL_CONTRACT_WIT: &str = include_str!("../contracts/kernel.wit");

/// 内置内核元契约 `zpf:kernel@2.0.0` 的 WIT 源文本（含 `scope`、`ext`、`hook-handler`，ADR-022）。
pub const KERNEL_CONTRACT_V2_WIT: &str = include_str!("../contracts/kernel-v2.wit");

/// 目录里某个包的某个版本。
struct PackageEntry {
    /// WIT 形式的包名，`ns:name`（不含版本）。
    wit_name: String,
    version: Version,
    /// 来源文件或目录，用于日志与错误信息。
    file: PathBuf,
    /// 解析出的完整契约（`expand_interface` 需要它及其中携带的 `deps` 包）。
    contract: Contract,
}

/// 基于契约目录的 [`ContractRegistry`]。
pub struct DirContractRegistry {
    /// 键是内核形式的包名（`ns.name`）；值是该包名下的全部版本，按加入顺序排列。
    packages: BTreeMap<String, Vec<PackageEntry>>,
    invalid: Vec<(PathBuf, String)>,
}

impl DirContractRegistry {
    /// 构造一个空的契约注册表。
    pub fn empty() -> DirContractRegistry {
        DirContractRegistry {
            packages: BTreeMap::new(),
            invalid: Vec::new(),
        }
    }

    /// 扫描 `dir` 下的契约文件与包级子目录。**不会失败**：无法解析的文件、子目录或不存在的目录都记入 [`invalid`](Self::invalid)。
    pub fn open(dir: &Path) -> DirContractRegistry {
        let mut registry = Self::empty();
        registry.merge_dir(dir);
        registry
    }

    /// 把另一个契约目录中的包合并进当前注册表（已存在的 `(包名, 版本)` 保持先入为主）。
    pub fn merge_dir(&mut self, dir: &Path) {
        let entries = match std::fs::read_dir(dir) {
            Ok(entries) => entries,
            Err(e) => {
                let reason = if e.kind() == std::io::ErrorKind::NotFound {
                    "契约目录不存在，按空目录处理".to_string()
                } else {
                    format!("无法读取契约目录，按空目录处理：{e}")
                };
                self.invalid.push((dir.to_path_buf(), reason));
                return;
            }
        };

        let mut files = Vec::new();
        let mut subdirs = Vec::new();
        let mut has_deps_dir = false;
        for entry in entries {
            match entry {
                Ok(entry) => {
                    let path = entry.path();
                    let is_wit = path.extension().is_some_and(|ext| ext == "wit");
                    if is_wit && path.is_file() {
                        files.push(path);
                    } else if path.is_dir() {
                        if path.file_name().is_some_and(|n| n == "deps") {
                            has_deps_dir = true;
                        } else {
                            subdirs.push(path);
                        }
                    }
                }
                Err(e) => self
                    .invalid
                    .push((dir.to_path_buf(), format!("读取目录项失败：{e}"))),
            }
        }
        files.sort();
        subdirs.sort();

        if !files.is_empty() {
            let loaded_as_dir = if has_deps_dir || files.len() > 1 {
                match zpf_contract::parse_dir(dir) {
                    Ok(contract) => {
                        let source = files.first().cloned().unwrap_or_else(|| dir.to_path_buf());
                        self.insert_parsed_dir_contract(source, contract);
                        true
                    }
                    Err(_) => false,
                }
            } else {
                false
            };

            if !loaded_as_dir {
                for file in files {
                    self.load_file(file);
                }
            }
        }

        for subdir in subdirs {
            self.load_pkg_dir(subdir);
        }
    }

    /// 预载内置内核元契约 `zpf:kernel@1.0.0` 与 `zpf:kernel@2.0.0`（若目录中已提供同版本则保留目录文件）。
    pub fn with_builtin_kernel(mut self) -> Self {
        for (source, wit_text) in [
            ("<builtin:zpf:kernel@1.0.0>", KERNEL_CONTRACT_WIT),
            ("<builtin:zpf:kernel@2.0.0>", KERNEL_CONTRACT_V2_WIT),
        ] {
            let contract = zpf_contract::parse_str(source, wit_text)
                .unwrap_or_else(|e| panic!("内置 {source} 必须合法: {e}"));
            for package in &contract.packages {
                let key = kernel_package_name(&package.name);
                let versions = self.packages.entry(key).or_default();
                if versions.iter().all(|p| p.version != package.version) {
                    versions.push(PackageEntry {
                        wit_name: package.name.clone(),
                        version: package.version.clone(),
                        file: PathBuf::from(source),
                        contract: contract.clone(),
                    });
                }
            }
        }
        self
    }

    /// 解析失败（或被忽略）的文件/子目录及原因。目录本身有问题时，路径是目录。
    pub fn invalid(&self) -> &[(PathBuf, String)] {
        &self.invalid
    }

    fn load_pkg_dir(&mut self, pkg_dir: PathBuf) {
        match zpf_contract::parse_dir(&pkg_dir) {
            Ok(contract) => self.insert_parsed_dir_contract(pkg_dir, contract),
            Err(e) => self.invalid.push((pkg_dir, e.to_string())),
        }
    }

    fn insert_parsed_dir_contract(&mut self, source: PathBuf, contract: Contract) {
        let last_idx = contract.packages.len().saturating_sub(1);
        for (idx, package) in contract.packages.iter().enumerate() {
            let is_main = idx == last_idx;
            let key = kernel_package_name(&package.name);
            let versions = self.packages.entry(key).or_default();
            if let Some(existing) = versions.iter().find(|p| p.version == package.version) {
                if is_main {
                    self.invalid.push((
                        source.clone(),
                        format!(
                            "包 `{}@{}` 已在 `{}` 中定义，忽略 `{}` 里的重复定义",
                            package.name,
                            package.version,
                            existing.file.display(),
                            source.display()
                        ),
                    ));
                }
                continue;
            }
            versions.push(PackageEntry {
                wit_name: package.name.clone(),
                version: package.version.clone(),
                file: source.clone(),
                contract: contract.clone(),
            });
        }
    }

    fn load_file(&mut self, file: PathBuf) {
        let text = match std::fs::read_to_string(&file) {
            Ok(text) => text,
            Err(e) => {
                self.invalid.push((file, format!("无法读取文件：{e}")));
                return;
            }
        };
        let name = file
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let contract = match zpf_contract::parse_str(&name, &text) {
            Ok(contract) => contract,
            Err(e) => {
                self.invalid.push((file, e.to_string()));
                return;
            }
        };
        for package in &contract.packages {
            let key = kernel_package_name(&package.name);
            let versions = self.packages.entry(key).or_default();
            if let Some(existing) = versions.iter().find(|p| p.version == package.version) {
                self.invalid.push((
                    file.clone(),
                    format!(
                        "包 `{}@{}` 已在 `{}` 中定义，忽略本文件里的重复定义",
                        package.name,
                        package.version,
                        existing.file.display()
                    ),
                ));
                continue;
            }
            versions.push(PackageEntry {
                wit_name: package.name.clone(),
                version: package.version.clone(),
                file: file.clone(),
                contract: contract.clone(),
            });
        }
    }
}

impl ContractRegistry for DirContractRegistry {
    fn check(&self, interface: &InterfaceId, provider: &ProviderContract) -> ContractVerdict {
        // 1. 按（包名，接口名，精确版本）找当前契约；找不到就无从比较
        let Some(entry) = self
            .packages
            .get(&interface.package)
            .and_then(|versions| versions.iter().find(|p| p.version == interface.version))
        else {
            return ContractVerdict::Unknown;
        };
        let current = match entry
            .contract
            .expand_interface(&entry.wit_name, &interface.interface)
        {
            Ok(current) => current,
            // 目录里有这个包但没有这个接口：同样无从比较
            Err(_) if !has_interface(entry, &interface.interface) => {
                return ContractVerdict::Unknown
            }
            // 接口存在但无法展开（例如引用了找不到的类型）：目录里的契约本身有问题，不能拿来判定提供者
            Err(e) => {
                tracing::warn!(
                    "契约 `{interface}`（{}）无法展开，跳过校验：{e}",
                    entry.file.display()
                );
                return ContractVerdict::Unknown;
            }
        };

        // 2. 指纹相同
        if provider.fingerprint == current.fingerprint() {
            return ContractVerdict::Identical;
        }

        // 3. 指纹不同：必须有类型树才能判断
        let Some(tree_json) = provider.tree_json.as_deref() else {
            return ContractVerdict::Incompatible(format!(
                "提供者的契约指纹（{}）与当前契约（{}）不同，且没有附带类型树，无法判断是否兼容",
                provider.fingerprint,
                current.fingerprint()
            ));
        };
        let old = match ExpandedInterface::from_canonical_json(tree_json) {
            Ok(old) => old,
            Err(e) => {
                return ContractVerdict::Incompatible(format!(
                    "提供者附带的类型树损坏，无法判断是否兼容：{e}"
                ))
            }
        };

        // 注意：`classify` 对“只有顺序等差异”的两份类型树返回 Identical，但指纹不同，这里以 classify 为准
        match classify(&old, &current) {
            Change::Identical => ContractVerdict::Identical,
            Change::Minor => ContractVerdict::MinorCompatible,
            Change::Major => ContractVerdict::Incompatible(format!(
                "major 不兼容：提供者构建时的契约相对当前契约（{}）不是向后兼容的变更；{}",
                entry.file.display(),
                describe_difference(&old, &current)
            )),
        }
    }
}

/// `ns:name` -> `ns.name`。
fn kernel_package_name(wit_name: &str) -> String {
    wit_name.replace(':', ".")
}

fn has_interface(entry: &PackageEntry, interface: &str) -> bool {
    entry
        .contract
        .package(&entry.wit_name)
        .is_some_and(|p| p.interface(interface).is_some())
}

/// 列出 `old` 与 `current` 的差异项（只用名字比较，不重新判定级别），供 `Incompatible` 的原因使用。
fn describe_difference(old: &ExpandedInterface, current: &ExpandedInterface) -> String {
    let mut items: Vec<String> = Vec::new();
    if old.name != current.name {
        items.push(format!("接口名 `{}` -> `{}`", old.name, current.name));
    }
    for r in &old.resources {
        if !current.resources.contains(r) {
            items.push(format!("resource `{r}` 已被移除"));
        }
    }
    for t in &old.types {
        match current.types.iter().find(|c| c.name == t.name) {
            None => items.push(format!("类型 `{}` 已被移除", t.name)),
            Some(c) if c.def != t.def => items.push(format!("类型 `{}` 的定义不同", t.name)),
            Some(_) => {}
        }
    }
    for f in &old.functions {
        let same_key = |c: &&zpf_contract::ExpandedFunction| c.name == f.name && c.kind == f.kind;
        match current.functions.iter().find(same_key) {
            None => items.push(format!("函数 `{}` 已被移除", display_function(f))),
            Some(c) if c != f => items.push(format!("函数 `{}` 的签名不同", display_function(f))),
            Some(_) => {}
        }
    }
    if items.is_empty() {
        return "差异点：无法按名字定位（可能是函数种类或接口结构的变化）".to_string();
    }
    let total = items.len();
    items.truncate(MAX_DIFF_ITEMS);
    let mut text = format!("差异项：{}", items.join("；"));
    if total > MAX_DIFF_ITEMS {
        text.push_str(&format!("；等共 {total} 项"));
    }
    text
}

fn display_function(f: &zpf_contract::ExpandedFunction) -> String {
    use zpf_contract::FuncKind;
    match &f.kind {
        FuncKind::Free => f.name.clone(),
        FuncKind::Constructor(r) | FuncKind::Method(r) | FuncKind::Static(r) => {
            format!("{r}.{}", f.name)
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    /// 基线：`zero:llm@1.0.0` 的 `chat` 接口。
    const BASE: &str = "package zero:llm@1.0.0;\n\
        interface chat {\n\
          record msg { text: string }\n\
          say: func(m: msg) -> string;\n\
        }\n";

    /// 同版本号下追加了一个函数：相对 BASE 是 minor 增量。
    const MINOR: &str = "package zero:llm@1.0.0;\n\
        interface chat {\n\
          record msg { text: string }\n\
          say: func(m: msg) -> string;\n\
          shout: func(m: msg) -> string;\n\
        }\n";

    /// 同版本号下 `say` 的参数类型变了：相对 BASE 是 major 不兼容。
    const MAJOR: &str = "package zero:llm@1.0.0;\n\
        interface chat {\n\
          record msg { text: string }\n\
          say: func(m: string) -> string;\n\
        }\n";

    fn id(s: &str) -> InterfaceId {
        InterfaceId::parse(s).unwrap()
    }

    fn expand(wit: &str) -> ExpandedInterface {
        let contract = zpf_contract::parse_str("test.wit", wit).unwrap();
        let package = &contract.packages[0];
        contract
            .expand_interface(&package.name, &package.interfaces[0].name)
            .unwrap()
    }

    /// 用真实的 WIT 文本生成带类型树的 `ProviderContract`。
    fn provider(wit: &str) -> ProviderContract {
        let ex = expand(wit);
        ProviderContract {
            fingerprint: ex.fingerprint(),
            tree_json: Some(ex.to_canonical_json()),
        }
    }

    /// 在临时目录里写入若干文件并打开。
    fn registry_with(files: &[(&str, &str)]) -> (tempfile::TempDir, DirContractRegistry) {
        let dir = tempfile::tempdir().unwrap();
        for (name, text) in files {
            fs::write(dir.path().join(name), text).unwrap();
        }
        let registry = DirContractRegistry::open(dir.path());
        (dir, registry)
    }

    #[test]
    fn identical_fingerprint_is_identical() {
        let (_dir, registry) = registry_with(&[("llm.wit", BASE)]);
        let verdict = registry.check(&id("zero.llm/chat@1.0.0"), &provider(BASE));
        assert_eq!(verdict, ContractVerdict::Identical);
        assert!(registry.invalid().is_empty(), "{:?}", registry.invalid());
    }

    #[test]
    fn identical_fingerprint_without_tree_is_still_identical() {
        let (_dir, registry) = registry_with(&[("llm.wit", BASE)]);
        let mut p = provider(BASE);
        p.tree_json = None;
        assert_eq!(
            registry.check(&id("zero.llm/chat@1.0.0"), &p),
            ContractVerdict::Identical
        );
    }

    #[test]
    fn provider_built_from_older_minor_is_minor_compatible() {
        let (_dir, registry) = registry_with(&[("llm.wit", MINOR)]);
        let verdict = registry.check(&id("zero.llm/chat@1.0.0"), &provider(BASE));
        assert_eq!(verdict, ContractVerdict::MinorCompatible);
    }

    #[test]
    fn provider_with_major_change_is_incompatible_with_readable_reason() {
        let (_dir, registry) = registry_with(&[("llm.wit", BASE)]);
        let verdict = registry.check(&id("zero.llm/chat@1.0.0"), &provider(MAJOR));
        let ContractVerdict::Incompatible(reason) = verdict else {
            panic!("应当是 Incompatible，实际 {verdict:?}");
        };
        assert!(reason.contains("major 不兼容"), "{reason}");
        assert!(reason.contains("say"), "原因应指出差异的函数：{reason}");
    }

    #[test]
    fn removed_function_is_listed_in_the_reason() {
        // 提供者是 MINOR（有 shout），当前是 BASE（没有）：旧有新无，major
        let (_dir, registry) = registry_with(&[("llm.wit", BASE)]);
        let verdict = registry.check(&id("zero.llm/chat@1.0.0"), &provider(MINOR));
        let ContractVerdict::Incompatible(reason) = verdict else {
            panic!("应当是 Incompatible，实际 {verdict:?}");
        };
        assert!(reason.contains("major 不兼容"), "{reason}");
        assert!(reason.contains("`shout` 已被移除"), "{reason}");
    }

    #[test]
    fn field_order_difference_follows_classify_not_fingerprint() {
        const AB: &str = "package zero:llm@1.0.0;\n\
            interface chat {\n\
              record msg { a: string, b: u32 }\n\
              say: func(m: msg) -> string;\n\
            }\n";
        const BA: &str = "package zero:llm@1.0.0;\n\
            interface chat {\n\
              record msg { b: u32, a: string }\n\
              say: func(m: msg) -> string;\n\
            }\n";
        let (current, old) = (provider(AB), provider(BA));
        assert_ne!(current.fingerprint, old.fingerprint, "前提：指纹不同");
        let (_dir, registry) = registry_with(&[("llm.wit", AB)]);
        // classify 认为类型树语义相同（Identical），所以不是 Incompatible
        assert_eq!(
            registry.check(&id("zero.llm/chat@1.0.0"), &old),
            ContractVerdict::Identical
        );
    }

    #[test]
    fn unknown_when_package_interface_or_version_is_not_in_the_directory() {
        let (_dir, registry) = registry_with(&[("llm.wit", BASE)]);
        let p = provider(BASE);
        // 包不存在
        assert_eq!(
            registry.check(&id("zero.tool/chat@1.0.0"), &p),
            ContractVerdict::Unknown
        );
        // 接口不存在
        assert_eq!(
            registry.check(&id("zero.llm/other@1.0.0"), &p),
            ContractVerdict::Unknown
        );
        // 版本不存在（只按精确版本匹配）
        assert_eq!(
            registry.check(&id("zero.llm/chat@1.1.0"), &p),
            ContractVerdict::Unknown
        );
        assert_eq!(
            registry.check(&id("zero.llm/chat@2.0.0"), &p),
            ContractVerdict::Unknown
        );
    }

    #[test]
    fn different_fingerprint_without_tree_is_incompatible() {
        let (_dir, registry) = registry_with(&[("llm.wit", BASE)]);
        let mut p = provider(MAJOR);
        p.tree_json = None;
        let verdict = registry.check(&id("zero.llm/chat@1.0.0"), &p);
        let ContractVerdict::Incompatible(reason) = verdict else {
            panic!("应当是 Incompatible，实际 {verdict:?}");
        };
        assert!(reason.contains("没有附带类型树"), "{reason}");
        assert!(reason.contains(&p.fingerprint), "{reason}");
    }

    #[test]
    fn corrupt_tree_is_incompatible_and_mentions_the_parse_error() {
        let (_dir, registry) = registry_with(&[("llm.wit", BASE)]);
        let mut p = provider(MAJOR);
        p.tree_json = Some("{这不是 JSON".into());
        let verdict = registry.check(&id("zero.llm/chat@1.0.0"), &p);
        let ContractVerdict::Incompatible(reason) = verdict else {
            panic!("应当是 Incompatible，实际 {verdict:?}");
        };
        assert!(reason.contains("类型树损坏"), "{reason}");
        assert!(reason.contains("JSON"), "{reason}");

        // 合法 JSON 但结构不对，同样是损坏
        p.tree_json = Some("{}".into());
        assert!(matches!(
            registry.check(&id("zero.llm/chat@1.0.0"), &p),
            ContractVerdict::Incompatible(r) if r.contains("类型树损坏")
        ));
    }

    #[test]
    fn invalid_wit_files_are_recorded_and_do_not_block_valid_ones() {
        let (dir, registry) = registry_with(&[
            (
                "bad.wit",
                "package zero:bad@1.0.0;\ninterface x { f: func( }\n",
            ),
            ("llm.wit", BASE),
            ("readme.txt", "不是 wit 文件，应当被忽略"),
        ]);
        assert_eq!(registry.invalid().len(), 1, "{:?}", registry.invalid());
        assert_eq!(registry.invalid()[0].0, dir.path().join("bad.wit"));
        assert!(!registry.invalid()[0].1.is_empty());
        assert_eq!(
            registry.check(&id("zero.llm/chat@1.0.0"), &provider(BASE)),
            ContractVerdict::Identical
        );
    }

    #[test]
    fn unsupported_types_make_the_file_invalid() {
        // 缺少包版本、含不支持的类型，都属于解析失败
        let (_dir, registry) = registry_with(&[
            (
                "noversion.wit",
                "package zero:nover;\ninterface x { f: func(); }\n",
            ),
            (
                "future.wit",
                "package zero:fut@1.0.0;\ninterface x { f: func(a: future<u8>); }\n",
            ),
        ]);
        assert_eq!(registry.invalid().len(), 2, "{:?}", registry.invalid());
    }

    #[test]
    fn missing_directory_is_an_empty_registry_with_one_invalid_record() {
        let dir = tempfile::tempdir().unwrap();
        let missing = dir.path().join("不存在");
        let registry = DirContractRegistry::open(&missing);
        assert_eq!(registry.invalid().len(), 1);
        assert_eq!(registry.invalid()[0].0, missing);
        assert!(
            registry.invalid()[0].1.contains("不存在"),
            "{}",
            registry.invalid()[0].1
        );
        assert_eq!(
            registry.check(&id("zero.llm/chat@1.0.0"), &provider(BASE)),
            ContractVerdict::Unknown
        );
    }

    #[test]
    fn empty_directory_has_no_invalid_records() {
        let (_dir, registry) = registry_with(&[]);
        assert!(registry.invalid().is_empty());
    }

    #[test]
    fn several_versions_of_one_package_are_all_kept_and_matched_exactly() {
        let v11 = MINOR.replace("1.0.0", "1.1.0");
        let v2 = MAJOR.replace("1.0.0", "2.0.0");
        let (_dir, registry) = registry_with(&[
            ("llm-1.0.wit", BASE),
            ("llm-1.1.wit", &v11),
            ("llm-2.wit", &v2),
        ]);
        assert!(registry.invalid().is_empty(), "{:?}", registry.invalid());

        // 1.0.0：与 BASE 比较
        assert_eq!(
            registry.check(&id("zero.llm/chat@1.0.0"), &provider(BASE)),
            ContractVerdict::Identical
        );
        // 1.1.0：BASE 构建的提供者相对 1.1.0 是 minor 增量
        assert_eq!(
            registry.check(&id("zero.llm/chat@1.1.0"), &provider(BASE)),
            ContractVerdict::MinorCompatible
        );
        // 1.1.0 自己
        assert_eq!(
            registry.check(&id("zero.llm/chat@1.1.0"), &provider(&v11)),
            ContractVerdict::Identical
        );
        // 2.0.0：BASE 构建的提供者相对 2.0.0 是 major
        assert!(matches!(
            registry.check(&id("zero.llm/chat@2.0.0"), &provider(BASE)),
            ContractVerdict::Incompatible(_)
        ));
        // 没有的版本
        assert_eq!(
            registry.check(&id("zero.llm/chat@1.2.0"), &provider(BASE)),
            ContractVerdict::Unknown
        );
    }

    #[test]
    fn duplicate_package_version_in_two_files_keeps_the_first_and_records_the_second() {
        let (dir, registry) = registry_with(&[("a.wit", BASE), ("b.wit", MAJOR)]);
        assert_eq!(registry.invalid().len(), 1, "{:?}", registry.invalid());
        assert_eq!(registry.invalid()[0].0, dir.path().join("b.wit"));
        // a.wit（BASE）生效
        assert_eq!(
            registry.check(&id("zero.llm/chat@1.0.0"), &provider(BASE)),
            ContractVerdict::Identical
        );
    }

    #[test]
    fn package_names_with_dashes_map_colon_to_dot() {
        const WIT: &str =
            "package my-ns:my-pkg@0.3.0;\ninterface the-api { ping: func() -> u32; }\n";
        let (_dir, registry) = registry_with(&[("p.wit", WIT)]);
        assert_eq!(
            registry.check(&id("my-ns.my-pkg/the-api@0.3.0"), &provider(WIT)),
            ContractVerdict::Identical
        );
    }

    #[test]
    fn builtin_kernel_contract_parses_and_defines_update_grants() {
        let (_dir, base) = registry_with(&[]);
        let registry = base.with_builtin_kernel();
        let contract = zpf_contract::parse_str("kernel.wit", KERNEL_CONTRACT_WIT).unwrap();

        for iface in ["registry", "lifecycle", "loader", "source"] {
            let expanded = contract.expand_interface("zpf:kernel", iface).unwrap();
            let json = expanded.to_canonical_json();
            let prov = ProviderContract {
                fingerprint: expanded.fingerprint(),
                tree_json: Some(json),
            };
            assert_eq!(
                registry.check(&id(&format!("zpf.kernel/{iface}@1.0.0")), &prov),
                ContractVerdict::Identical,
                "内置接口 zpf.kernel/{iface}@1.0.0 校验应一致"
            );
        }

        let lifecycle_json = contract
            .expand_interface("zpf:kernel", "lifecycle")
            .unwrap()
            .to_canonical_json();
        assert!(
            lifecycle_json.contains("\"name\":\"update-grants\""),
            "lifecycle 契约必须包含 update-grants: {lifecycle_json}"
        );
        assert!(
            lifecycle_json.contains("\"applied\"")
                && lifecycle_json.contains("\"restart-required\""),
            "grant-outcome 必须包含 applied 与 restart-required: {lifecycle_json}"
        );
        assert!(
            lifecycle_json.contains("\"loopback-capture\""),
            "audit-event 必须包含 loopback-capture 审计变体: {lifecycle_json}"
        );
    }

    #[test]
    fn cross_file_use_and_deps_directory_are_resolved() {
        let dir = tempfile::tempdir().unwrap();
        // 1. 根目录下含 deps/ 子目录与跨文件 use
        let deps_shared = dir.path().join("deps/shared");
        fs::create_dir_all(&deps_shared).unwrap();
        fs::write(
            deps_shared.join("shared.wit"),
            "package demo:shared@1.0.0;\ninterface common {\n  record meta { trace-id: string }\n}\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("types.wit"),
            "package demo:app@1.2.0;\ninterface types {\n  use demo:shared/common@1.0.0.{meta};\n  record req { m: meta, count: u32 }\n}\n",
        )
        .unwrap();
        fs::write(
            dir.path().join("service.wit"),
            "interface service {\n  use types.{req};\n  handle: func(r: req) -> bool;\n}\n",
        )
        .unwrap();

        let registry = DirContractRegistry::open(dir.path());
        assert!(registry.invalid().is_empty(), "{:?}", registry.invalid());

        let expected = zpf_contract::parse_dir(dir.path())
            .unwrap()
            .expand_interface("demo:app", "service")
            .unwrap();
        let prov = ProviderContract {
            fingerprint: expected.fingerprint(),
            tree_json: Some(expected.to_canonical_json()),
        };
        assert_eq!(
            registry.check(&id("demo.app/service@1.2.0"), &prov),
            ContractVerdict::Identical
        );
    }

    #[test]
    fn package_subdirectories_with_independent_deps_and_invalid_isolation() {
        let dir = tempfile::tempdir().unwrap();

        // 子目录 A：合法多文件 + deps
        let sub_a = dir.path().join("pkg-a");
        fs::create_dir_all(sub_a.join("deps/base")).unwrap();
        fs::write(
            sub_a.join("deps/base/base.wit"),
            "package demo:base@1.0.0;\ninterface prim { type token = string; }\n",
        )
        .unwrap();
        fs::write(
            sub_a.join("a1.wit"),
            "package demo:alpha@2.0.0;\ninterface model { use demo:base/prim@1.0.0.{token}; record auth { t: token } }\n",
        )
        .unwrap();
        fs::write(
            sub_a.join("a2.wit"),
            "interface rpc { use model.{auth}; verify: func(a: auth) -> bool; }\n",
        )
        .unwrap();

        // 子目录 B：复用同一个 demo:base@1.0.0 依赖且不应报重复错误
        let sub_b = dir.path().join("pkg-b");
        fs::create_dir_all(sub_b.join("deps/base")).unwrap();
        fs::write(
            sub_b.join("deps/base/base.wit"),
            "package demo:base@1.0.0;\ninterface prim { type token = string; }\n",
        )
        .unwrap();
        fs::write(
            sub_b.join("b.wit"),
            "package demo:beta@1.0.0;\ninterface worker { use demo:base/prim@1.0.0.{token}; run: func(t: token); }\n",
        )
        .unwrap();

        // 子目录 C：损坏的契约，只记入 invalid()，不阻断 A 与 B
        let sub_bad = dir.path().join("pkg-bad");
        fs::create_dir_all(&sub_bad).unwrap();
        fs::write(
            sub_bad.join("broken.wit"),
            "package demo:bad@1.0.0;\ninterface x { f: func( }\n",
        )
        .unwrap();

        let registry = DirContractRegistry::open(dir.path());
        assert_eq!(registry.invalid().len(), 1, "{:?}", registry.invalid());
        assert_eq!(registry.invalid()[0].0, sub_bad);

        let exp_a = zpf_contract::parse_dir(&sub_a)
            .unwrap()
            .expand_interface("demo:alpha", "rpc")
            .unwrap();
        let exp_b = zpf_contract::parse_dir(&sub_b)
            .unwrap()
            .expand_interface("demo:beta", "worker")
            .unwrap();
        assert_eq!(
            registry.check(
                &id("demo.alpha/rpc@2.0.0"),
                &ProviderContract {
                    fingerprint: exp_a.fingerprint(),
                    tree_json: Some(exp_a.to_canonical_json()),
                }
            ),
            ContractVerdict::Identical
        );
        assert_eq!(
            registry.check(
                &id("demo.beta/worker@1.0.0"),
                &ProviderContract {
                    fingerprint: exp_b.fingerprint(),
                    tree_json: Some(exp_b.to_canonical_json()),
                }
            ),
            ContractVerdict::Identical
        );
    }

    #[test]
    fn builtin_kernel_preloads_v1_and_v2_contracts() {
        let registry = DirContractRegistry::empty().with_builtin_kernel();
        let v2 = zpf_contract::parse_str("builtin:kernel-v2.wit", KERNEL_CONTRACT_V2_WIT)
            .expect("内置 kernel-v2.wit 必须合法");
        for iface in ["scope", "ext", "hook-handler"] {
            let expanded = v2.expand_interface("zpf:kernel", iface).unwrap();
            let prov = ProviderContract {
                fingerprint: expanded.fingerprint(),
                tree_json: Some(expanded.to_canonical_json()),
            };
            assert_eq!(
                registry.check(&id(&format!("zpf.kernel/{iface}@2.0.0")), &prov),
                ContractVerdict::Identical,
                "内置接口 zpf.kernel/{iface}@2.0.0 校验应一致"
            );
        }
        // 确认 v1 契约不受影响
        let v1 = zpf_contract::parse_str("builtin:kernel.wit", KERNEL_CONTRACT_WIT).unwrap();
        let reg_v1 = v1.expand_interface("zpf:kernel", "registry").unwrap();
        let prov_v1 = ProviderContract {
            fingerprint: reg_v1.fingerprint(),
            tree_json: Some(reg_v1.to_canonical_json()),
        };
        assert_eq!(
            registry.check(&id("zpf.kernel/registry@1.0.0"), &prov_v1),
            ContractVerdict::Identical
        );
    }
}
