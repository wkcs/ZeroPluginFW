//! 原生插件动态库加载、入口符号查找与 ABI 版本校验。

use std::fs;
use std::io::ErrorKind;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::Path;

use libloading::Library;
use zpf_abi::{
    check_entry, status, EntryFn, ZHostApi, ZInstance, ZInstanceVTable, ZPluginEntry, ENTRY_SYMBOL,
};
use zpf_zpp::RpcError;

/// 动态库必须满足的最低 ABI 次版本（与内核 `DynamicFactory` 一致）。
const MIN_ABI_MINOR: u16 = 1;

unsafe extern "C" fn unfilled_create(_host: *const ZHostApi, _out: *mut ZInstance) -> u32 {
    status::INTERNAL
}

/// 加载 `path` 指向的原生插件动态库，校验 ABI 并调用 `entry.create(host_api, &mut instance)`。
///
/// 库句柄通过 `Box::leak` 常驻进程地址空间直到子进程退出（不执行 `dlclose`，防止插件后台线程析构竞态）。
pub fn load_and_create(path: &Path, host_api: *const ZHostApi) -> Result<ZInstance, RpcError> {
    let abs = std::path::absolute(path).map_err(|e| {
        RpcError::new(
            status::INCOMPATIBLE,
            format!("无法解析动态库 {} 的绝对路径: {e}", path.display()),
        )
    })?;

    let fail =
        |code: u32, why: String| RpcError::new(code, format!("动态库 {}: {why}", abs.display()));

    match fs::metadata(&abs) {
        Ok(meta) if meta.is_file() => {}
        Ok(_) => return Err(fail(status::INCOMPATIBLE, "不是普通文件".to_string())),
        Err(e) if e.kind() == ErrorKind::NotFound => {
            return Err(fail(status::NOT_FOUND, "文件不存在".to_string()));
        }
        Err(e) => {
            return Err(fail(status::INCOMPATIBLE, format!("无法访问文件: {e}")));
        }
    }

    // SAFETY: 加载应用清单指定的原生插件共享库。
    let library = unsafe { Library::new(&abs) }
        .map_err(|e| fail(status::INCOMPATIBLE, format!("dlopen 失败: {e}")))?;
    let library: &'static Library = Box::leak(Box::new(library));

    // SAFETY: `ENTRY_SYMBOL` 与 `EntryFn` 签名由 `zpf-abi` 约定，库永不卸载故函数指针恒有效。
    let entry_fn: EntryFn = unsafe { library.get::<EntryFn>(ENTRY_SYMBOL) }
        .map(|sym| *sym)
        .map_err(|e| {
            fail(
                status::INCOMPATIBLE,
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

    let entry_code = catch_unwind(AssertUnwindSafe(|| unsafe { entry_fn(&mut entry) }));
    let code = match entry_code {
        Ok(c) => c,
        Err(_) => {
            return Err(
                fail(status::PLUGIN_FAULT, "插件入口函数发生 panic".to_string()).with_data(
                    false,
                    None,
                    Some(true),
                ),
            );
        }
    };
    if code != status::OK {
        let mapped = if (1..=10).contains(&code) {
            code
        } else {
            status::INTERNAL
        };
        return Err(fail(mapped, format!("入口函数返回非零状态码 {code}")));
    }

    if let Err(reason) = check_entry(&entry) {
        return Err(fail(status::INCOMPATIBLE, reason.to_string()));
    }
    if entry.abi_minor < MIN_ABI_MINOR {
        return Err(fail(
            status::INCOMPATIBLE,
            format!(
                "插件 ABI 次版本 {} 低于最低要求 {MIN_ABI_MINOR}",
                entry.abi_minor
            ),
        ));
    }

    let mut instance = ZInstance {
        this: std::ptr::null_mut(),
        vtable: std::ptr::null(),
    };
    let create_res = catch_unwind(AssertUnwindSafe(|| unsafe {
        (entry.create)(host_api, &mut instance)
    }));
    let create_code = match create_res {
        Ok(c) => c,
        Err(_) => {
            return Err(fail(
                status::PLUGIN_FAULT,
                "插件 create 函数发生 panic".to_string(),
            )
            .with_data(false, None, Some(true)));
        }
    };
    if create_code != status::OK {
        let mapped = if (1..=10).contains(&create_code) {
            create_code
        } else {
            status::INTERNAL
        };
        let mut err = fail(mapped, format!("插件 create 返回状态码 {create_code}"));
        if mapped == status::PLUGIN_FAULT {
            err = err.with_data(false, None, Some(true));
        }
        return Err(err);
    }

    if instance.vtable.is_null() {
        return Err(fail(
            status::INCOMPATIBLE,
            "插件 create 返回的 vtable 为空指针".to_string(),
        ));
    }
    if unsafe { ZInstanceVTable::read_compat(instance.vtable) }.is_err() {
        let vt_size = unsafe { core::ptr::addr_of!((*instance.vtable).size).read() };
        return Err(fail(
            status::INCOMPATIBLE,
            format!(
                "插件 ZInstanceVTable.size ({vt_size}) 过小，至少需要 {}",
                ZInstanceVTable::MIN_SIZE
            ),
        ));
    }

    Ok(instance)
}
