//! 进程内的加载器登记表。
//!
//! native 加载器插件在 `init` 里按 kind 登记 [`ZLoaderVTable`]。
//! wasm / js / proc 插件的延迟工厂在 `create` 时按 kind 取出函数表并调用 `load`。
//! 登记随加载器实例进入 `Failed` 或卸载而撤销；实例仍是 `Active` 时登记保留。

use std::collections::HashMap;
use std::ffi::c_void;
use std::mem::size_of;
use std::sync::{Mutex, MutexGuard, PoisonError};

use zpf_abi::ZLoaderVTable;

use crate::error::{ErrorCode, Result, ZpfError};
use crate::slot::InstanceId;

/// 加锁并忽略中毒。持锁期间只改表，不执行用户代码。
fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

/// 一次加载器登记。
///
/// `this` 与 `vtable` 的有效期由加载器保证，直到 [`LoaderTable::remove_owner`]。
/// 内核只在该加载器实例仍处于 `Active` 时通过 [`LoaderTable::get`] 使用这些指针。
#[derive(Clone, Copy)]
pub struct Registration {
    pub owner: InstanceId,
    pub this: *mut c_void,
    pub vtable: *const ZLoaderVTable,
}

// SAFETY: 裸指针不在本类型里解引用。调用方只在加载器保证指针有效的窗口内使用它们。
unsafe impl Send for Registration {}
unsafe impl Sync for Registration {}

/// 按 kind 索引的加载器表。同一进程一份，经 [`crate::host::HostCtx`] 交给每个实例。
pub struct LoaderTable {
    entries: Mutex<HashMap<String, Registration>>,
}

impl LoaderTable {
    pub fn new() -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
        }
    }

    /// 登记一种加载器。
    ///
    /// - kind 为空，或去掉首尾空白后为空：`InvalidArgument`；
    /// - 同一 kind 已有登记：`InvalidArgument`，消息包含 kind；
    /// - `vtable` 为空，或 `size` 小于 [`ZLoaderVTable`]：`Incompatible`。
    ///
    /// 函数保持安全：非法函数表用 `Result` 拒绝，调用方不必写 `unsafe`。
    /// 空指针在读取 `size` 之前就被排除。
    #[allow(clippy::not_unsafe_ptr_arg_deref)]
    pub fn register(
        &self,
        owner: InstanceId,
        kind: &str,
        this: *mut c_void,
        vtable: *const ZLoaderVTable,
    ) -> Result<()> {
        let kind = kind.trim();
        if kind.is_empty() {
            return Err(ZpfError::new(
                ErrorCode::InvalidArgument,
                "加载器 kind 不能为空",
            ));
        }
        if vtable.is_null() {
            return Err(ZpfError::new(ErrorCode::Incompatible, "加载器函数表为空"));
        }
        // SAFETY: 上面已经排除空指针。函数只读取 `size` 字段。
        unsafe { read_vtable_size(vtable) }?;
        let mut entries = lock(&self.entries);
        if entries.contains_key(kind) {
            return Err(ZpfError::new(
                ErrorCode::InvalidArgument,
                format!("加载器 kind `{kind}` 已经登记"),
            ));
        }
        entries.insert(
            kind.to_string(),
            Registration {
                owner,
                this,
                vtable,
            },
        );
        Ok(())
    }

    /// 删掉该实例登记的全部 kind。重复调用没有效果。
    pub fn remove_owner(&self, owner: InstanceId) {
        lock(&self.entries).retain(|_, registration| registration.owner != owner);
    }

    /// 返回登记时的指针。kind 会去掉首尾空白后再查找。
    pub fn get(&self, kind: &str) -> Option<Registration> {
        lock(&self.entries).get(kind.trim()).copied()
    }

    /// 按字母序返回全部已登记加载器的 kind 列表（供宿主诊断与自省使用）。
    pub fn registered_kinds(&self) -> Vec<String> {
        let mut kinds: Vec<String> = lock(&self.entries).keys().cloned().collect();
        kinds.sort();
        kinds
    }
}

impl Default for LoaderTable {
    fn default() -> Self {
        Self::new()
    }
}

/// 只读取函数表的 `size`。过小则 `Incompatible`。
///
/// # Safety
///
/// `vtable` 必须非空，并且至少指向一个有效的 `size: usize`。
unsafe fn read_vtable_size(vtable: *const ZLoaderVTable) -> Result<()> {
    // SAFETY: 调用方已经排除空指针。这里只读 `size`，不碰后面的函数指针。
    let vtable_size = unsafe { (*vtable).size };
    if vtable_size < size_of::<ZLoaderVTable>() {
        Err(ZpfError::new(
            ErrorCode::Incompatible,
            format!(
                "加载器函数表过小（{vtable_size} 字节，至少需要 {} 字节）",
                size_of::<ZLoaderVTable>()
            ),
        ))
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zpf_abi::{status, ZInstance, ZLoadRequest};

    unsafe extern "C" fn noop_load(
        _this: *mut c_void,
        _req: *const ZLoadRequest,
        _out: *mut ZInstance,
    ) -> u32 {
        status::OK
    }

    static DUMMY_VTABLE: ZLoaderVTable = ZLoaderVTable {
        size: size_of::<ZLoaderVTable>(),
        load: noop_load,
    };

    #[test]
    fn registered_kinds_returns_sorted_kinds_and_tracks_removal() {
        let table = LoaderTable::new();
        assert!(table.registered_kinds().is_empty());

        let owner_a = InstanceId::next();
        let owner_b = InstanceId::next();

        table
            .register(owner_a, "wasm", std::ptr::null_mut(), &DUMMY_VTABLE)
            .unwrap();
        table
            .register(owner_b, "proc", std::ptr::null_mut(), &DUMMY_VTABLE)
            .unwrap();
        table
            .register(owner_a, "js", std::ptr::null_mut(), &DUMMY_VTABLE)
            .unwrap();

        assert_eq!(table.registered_kinds(), vec!["js", "proc", "wasm"]);

        table.remove_owner(owner_a);
        assert_eq!(table.registered_kinds(), vec!["proc"]);

        table.remove_owner(owner_b);
        assert!(table.registered_kinds().is_empty());
    }
}
