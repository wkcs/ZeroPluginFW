//! 动态库（dlopen）装入：把一个满足 `zpf_plugin_entry_v1` 约定的共享库变成 [`NativeFactory`]。
//!
//! 与 [`crate::native`] 一样，C ABI 类型只出现在 `boot` 与 `native` 里。

use std::fs;
use std::io::ErrorKind;
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

use async_trait::async_trait;
use libloading::Library;
#[cfg(test)]
use zpf_abi::ABI_MINOR;
use zpf_abi::{check_entry, status, EntryFn, ZHostApi, ZInstance, ZPluginEntry, ENTRY_SYMBOL};

use crate::error::{ErrorCode, Result, ZpfError};
use crate::host::{HostCtx, PluginFactory};
use crate::instance::Instance;
use crate::native::NativeFactory;

/// 把清单里 `[runtime.native.targets]` 给出的相对路径解析到插件根目录下。
///
/// 这是一项安全检查：产物必须位于插件根目录**之内**，所以拒绝空路径、绝对路径（包括 Windows 的盘符与
/// UNC 前缀）和任何含 `..` 的路径。只做词法检查，不会跟随符号链接（插件包的作者本来就能在包里放任何文件，
/// 符号链接指向外部属于部署问题，不在清单校验的范围内）。
///
/// 返回的路径是 `root.join(relative)`，不要求文件存在。
pub fn artifact_path(root: &Path, relative: &str) -> Result<PathBuf> {
    let invalid = |why: &str| {
        ZpfError::new(
            ErrorCode::InvalidArgument,
            format!("动态库路径 `{relative}` 不合法: {why}"),
        )
    };
    if relative.is_empty() {
        return Err(invalid("路径为空"));
    }
    let path = Path::new(relative);
    if path.is_absolute() || path.has_root() {
        return Err(invalid("必须是相对插件根目录的路径，不能是绝对路径"));
    }
    for component in path.components() {
        match component {
            Component::Normal(_) | Component::CurDir => {}
            Component::ParentDir => {
                return Err(invalid("不能含有 `..`，产物必须位于插件根目录之内"))
            }
            Component::RootDir | Component::Prefix(_) => {
                return Err(invalid("必须是相对插件根目录的路径，不能是绝对路径"))
            }
        }
    }
    if path.components().all(|c| matches!(c, Component::CurDir)) {
        return Err(invalid("路径没有指向任何文件"));
    }
    Ok(root.join(path))
}

/// 动态库必须达到的最低 ABI 次版本。
///
/// 次版本 1 改变了 `ZCall`、`ZResult` 与 `ZHostApi.register_anonymous` 的布局，旧构建（次版本 0）
/// 与新内核的 `abi_major` 相同，不拒绝就会读错内存，所以动态加载时必须在这里挡住。
const MIN_ABI_MINOR: u16 = 1;

/// 动态库入口的版本协商：先过 [`check_entry`]（主版本、`size`），再要求 `abi_minor >= MIN_ABI_MINOR`。
///
/// 返回应当以 `Incompatible` 拒绝加载的原因。静态插件与内核同源编译，不走这条路径。
fn check_dynamic_entry(entry: &ZPluginEntry) -> std::result::Result<(), String> {
    check_entry(entry).map_err(str::to_string)?;
    if entry.abi_minor < MIN_ABI_MINOR {
        return Err(format!(
            "插件构建时使用的 ABI 次版本是 {}，低于内核要求的 {MIN_ABI_MINOR}（结构布局不兼容），需要用当前版本的 zpf-sdk 重新构建插件",
            entry.abi_minor
        ));
    }
    Ok(())
}

/// 占位的入口函数：只用来给 `ZPluginEntry` 一个合法的初始值，库没有填写入口时 `check_entry` 会拒绝。
unsafe extern "C" fn unfilled_create(_host: *const ZHostApi, _out: *mut ZInstance) -> u32 {
    status::INTERNAL
}

/// 通过 `dlopen` 装入的 native 插件的工厂。
///
/// 构造 [`DynamicFactory::load`] 时就会 `dlopen` 并调用入口函数、做 ABI 版本协商，
/// 所以库缺失、符号缺失、版本不兼容都在引导阶段暴露，不会拖到插件启动时。
pub struct DynamicFactory {
    path: PathBuf,
    inner: NativeFactory,
}

impl DynamicFactory {
    /// 装入 `path` 指向的动态库。
    ///
    /// 错误映射（消息里都带路径和原因）：
    ///
    /// - 文件不存在：`NotFound`；
    /// - 不是文件、`dlopen` 失败、缺少 [`ENTRY_SYMBOL`]、入口函数返回非零、`check_entry` 拒绝、`abi_minor` 低于 1（旧构建，需要重新构建插件）：`Incompatible`
    ///   （入口函数返回的状态码能映射成 `ErrorCode` 时用它自己的码）。
    ///
    /// **库句柄永不 `dlclose`**：成功 `dlopen` 之后库就被泄漏（包括之后的各个失败分支）。
    /// 插件内部的异步任务、线程可能在 `destroy` 返回后仍在执行库里的代码，
    /// 此时 `dlclose` 会让这些线程跳进已卸载的代码，造成野指针；M1 只做逻辑卸载（见计划 C 第 2.3 节）。
    pub fn load(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        // 相对路径必须先变成绝对路径：不含 `/` 的相对路径会被 dlopen 当作库名去系统搜索路径里找
        let abs = std::path::absolute(path).map_err(|e| {
            ZpfError::new(
                ErrorCode::Incompatible,
                format!("无法确定动态库 {} 的绝对路径: {e}", path.display()),
            )
        })?;
        let fail = |code: ErrorCode, why: String| {
            ZpfError::new(code, format!("动态库 {}: {why}", abs.display()))
        };

        match fs::metadata(&abs) {
            Ok(meta) if meta.is_file() => {}
            Ok(_) => return Err(fail(ErrorCode::Incompatible, "不是普通文件".into())),
            Err(e) if e.kind() == ErrorKind::NotFound => {
                return Err(fail(ErrorCode::NotFound, "文件不存在".into()))
            }
            Err(e) => {
                return Err(fail(ErrorCode::Incompatible, format!("无法访问: {e}")));
            }
        }

        // SAFETY: `Library::new` 会执行库里的初始化代码（构造函数），这是加载任何动态插件的固有风险。
        // 内核只装入应用配置明确引用的插件包里、清单声明的产物，不做沙箱（M4 的签名校验才提供信任保证）。
        let library = unsafe { Library::new(&abs) }
            .map_err(|e| fail(ErrorCode::Incompatible, format!("dlopen 失败: {e}")))?;
        // 永不 dlclose：见函数文档。泄漏得到 `&'static`，之后取出的符号天然不会悬空
        let library: &'static Library = Box::leak(Box::new(library));

        // SAFETY: 约定该符号的签名是 `EntryFn`（`zpf-abi` 的 `ENTRY_SYMBOL` 与 `EntryFn` 成对定义），
        // 取出函数指针后库不会被卸载，所以指针永远有效。
        let entry_fn: EntryFn = unsafe { library.get::<EntryFn>(ENTRY_SYMBOL) }
            .map(|symbol| *symbol)
            .map_err(|e| {
                fail(
                    ErrorCode::Incompatible,
                    format!("缺少入口符号 zpf_plugin_entry_v1: {e}"),
                )
            })?;

        let mut entry = ZPluginEntry {
            size: 0,
            abi_major: 0,
            abi_minor: 0,
            _pad: 0,
            create: unfilled_create,
        };
        // SAFETY: `entry` 是有效的可写位置；入口函数只应当填写它并返回状态码。
        let code = unsafe { entry_fn(&mut entry) };
        if code != status::OK {
            let mapped = ErrorCode::from_u32(code).unwrap_or(ErrorCode::Internal);
            return Err(fail(mapped, format!("入口函数返回状态码 {code}")));
        }
        check_dynamic_entry(&entry).map_err(|reason| fail(ErrorCode::Incompatible, reason))?;

        Ok(Self {
            path: abs,
            // 库已经被泄漏，不需要 keepalive
            inner: NativeFactory::new(entry, None),
        })
    }

    /// 动态库的绝对路径。
    pub fn path(&self) -> &Path {
        &self.path
    }

    /// 包成 `Arc<dyn PluginFactory>`，直接交给 `PluginSpec::new`。
    pub fn into_factory(self) -> Arc<dyn PluginFactory> {
        Arc::new(self)
    }

    /// 懒激活模式下的动态库工厂：引导期不执行 `dlopen`，首次调用 `create` 时才按需装入。
    pub fn deferred(path: PathBuf) -> Arc<dyn PluginFactory> {
        Arc::new(DeferredDynamicFactory {
            path,
            loaded: std::sync::OnceLock::new(),
        })
    }
}

#[async_trait]
impl PluginFactory for DynamicFactory {
    async fn create(&self, host: HostCtx) -> Result<Arc<dyn Instance>> {
        self.inner.create(host).await
    }
}

struct DeferredDynamicFactory {
    path: PathBuf,
    loaded: std::sync::OnceLock<Result<DynamicFactory>>,
}

#[async_trait]
impl PluginFactory for DeferredDynamicFactory {
    async fn create(&self, host: HostCtx) -> Result<Arc<dyn Instance>> {
        let factory = self
            .loaded
            .get_or_init(|| DynamicFactory::load(&self.path))
            .as_ref()
            .map_err(Clone::clone)?;
        factory.create(host).await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn artifact_path_joins_relative_paths_under_the_root() {
        let root = Path::new("/plugins/echo");
        assert_eq!(
            artifact_path(root, "artifacts/libecho.so").unwrap(),
            PathBuf::from("/plugins/echo/artifacts/libecho.so")
        );
        assert_eq!(
            artifact_path(root, "./libecho.so").unwrap(),
            PathBuf::from("/plugins/echo/./libecho.so")
        );
    }

    #[test]
    fn artifact_path_rejects_escaping_and_absolute_paths() {
        let root = Path::new("/plugins/echo");
        for bad in [
            "",
            ".",
            "./",
            "/etc/libx.so",
            "../libx.so",
            "a/../../libx.so",
            "a/b/../../../libx.so",
            "..",
        ] {
            let err = artifact_path(root, bad).unwrap_err();
            assert_eq!(err.code, ErrorCode::InvalidArgument, "路径 `{bad}`");
            assert!(err.message.contains(bad), "{err}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn artifact_path_rejects_windows_roots() {
        let root = Path::new(r"C:\plugins\echo");
        for bad in [
            r"C:\x\libx.dll",
            r"\x\libx.dll",
            r"C:libx.dll",
            r"\\server\share\x.dll",
        ] {
            assert!(artifact_path(root, bad).is_err(), "路径 `{bad}`");
        }
    }

    fn entry_with_minor(abi_minor: u16) -> ZPluginEntry {
        ZPluginEntry {
            size: std::mem::size_of::<ZPluginEntry>(),
            abi_major: zpf_abi::ABI_MAJOR,
            abi_minor,
            _pad: 0,
            create: unfilled_create,
        }
    }

    #[test]
    fn dynamic_entry_with_abi_minor_0_is_rejected_asking_for_a_rebuild() {
        let reason = check_dynamic_entry(&entry_with_minor(0)).unwrap_err();
        assert!(reason.contains("重新构建"), "{reason}");
        assert!(reason.contains("次版本"), "{reason}");
        assert!(
            reason.contains("需要用当前版本的 zpf-sdk 重新构建"),
            "{reason}"
        );
    }

    #[test]
    fn dynamic_entry_with_abi_minor_1_or_newer_is_accepted() {
        assert_eq!(check_dynamic_entry(&entry_with_minor(1)), Ok(()));
        assert_eq!(check_dynamic_entry(&entry_with_minor(2)), Ok(()));
        assert_eq!(check_dynamic_entry(&entry_with_minor(ABI_MINOR)), Ok(()));
        // 比内核更新的次版本靠 size 字段兼容，不拒绝
        assert_eq!(
            check_dynamic_entry(&entry_with_minor(ABI_MINOR + 1)),
            Ok(())
        );
    }

    #[test]
    fn dynamic_entry_still_rejects_a_mismatched_major() {
        let mut entry = entry_with_minor(ABI_MINOR);
        entry.abi_major += 1;
        assert!(check_dynamic_entry(&entry).unwrap_err().contains("主版本"));
    }

    #[test]
    fn load_missing_file_is_not_found_with_the_path() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("libnothing.so");
        let err = DynamicFactory::load(&path).err().expect("应当失败");
        assert_eq!(err.code, ErrorCode::NotFound);
        assert!(err.message.contains("libnothing.so"), "{err}");
    }

    #[test]
    fn load_relative_missing_file_is_not_found_and_does_not_search_the_system() {
        let err = DynamicFactory::load("libzpf-definitely-missing.so")
            .err()
            .expect("应当失败");
        assert_eq!(err.code, ErrorCode::NotFound);
        // 消息里是绝对路径，说明没有把相对名交给 dlopen 去系统路径搜索
        assert!(
            err.message
                .contains(std::env::current_dir().unwrap().to_str().unwrap()),
            "{err}"
        );
    }

    #[test]
    fn load_directory_is_incompatible() {
        let dir = tempfile::tempdir().unwrap();
        let err = DynamicFactory::load(dir.path()).err().expect("应当失败");
        assert_eq!(err.code, ErrorCode::Incompatible);
    }

    #[test]
    fn load_a_file_that_is_not_a_library_is_incompatible() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("libfake.so");
        std::fs::write(&path, "这不是动态库").unwrap();
        let err = DynamicFactory::load(&path).err().expect("应当失败");
        assert_eq!(err.code, ErrorCode::Incompatible);
        assert!(err.message.contains("libfake.so"), "{err}");
        assert!(err.message.contains("dlopen"), "{err}");
    }
}
