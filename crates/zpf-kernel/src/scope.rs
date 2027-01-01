//! 层级 `EffectScope` 树（ADR-022 / F2）。
//!
//! 每个插件实例拥有唯一的隐式根作用域；可按需创建任意深度的子作用域（如会话、子任务、临时能力激活）。
//! 丢弃 `own<scope>` 或卸载实例时，在锁内摘除整棵子树与关联记录，释锁后按 LIFO 逆序执行清理回调并隔离 panic。

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};

use crate::error::{ErrorCode, Result, ZpfError};
use crate::registry::{RegistrationId, Registry};
use crate::slot::InstanceId;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ScopeId(pub u64);

pub type CleanupFn = Box<dyn FnOnce() + Send + 'static>;

struct ScopeNode {
    #[allow(dead_code)] // 保留节点自身 ID 便于后续自省与诊断输出
    id: ScopeId,
    owner: InstanceId,
    parent: Option<ScopeId>,
    label: String,
    children: Vec<ScopeId>,
    registrations: Vec<RegistrationId>,
    cleanups: Vec<CleanupFn>,
}

#[derive(Default)]
struct ScopeState {
    roots: HashMap<InstanceId, ScopeId>,
    nodes: HashMap<ScopeId, ScopeNode>,
}

pub struct ScopeTree {
    next_id: AtomicU64,
    state: Mutex<ScopeState>,
    registry: Arc<Registry>,
}

impl ScopeTree {
    pub fn new(registry: Arc<Registry>) -> Self {
        Self {
            next_id: AtomicU64::new(1),
            state: Mutex::new(ScopeState::default()),
            registry,
        }
    }

    fn alloc(&self) -> ScopeId {
        ScopeId(self.next_id.fetch_add(1, Ordering::Relaxed))
    }

    /// 获取或惰性创建该实例的隐式根作用域。
    pub fn root_of(&self, owner: InstanceId) -> ScopeId {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(&id) = st.roots.get(&owner) {
            return id;
        }
        let id = self.alloc();
        st.roots.insert(owner, id);
        st.nodes.insert(
            id,
            ScopeNode {
                id,
                owner,
                parent: None,
                label: "instance-root".into(),
                children: Vec::new(),
                registrations: Vec::new(),
                cleanups: Vec::new(),
            },
        );
        id
    }

    /// 在 `parent` 下创建子作用域（要求 `parent` 存在且归属 `owner`）。
    pub fn create_child(
        &self,
        owner: InstanceId,
        parent: ScopeId,
        label: String,
    ) -> Result<ScopeId> {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(pnode) = st.nodes.get(&parent) else {
            return Err(ZpfError::new(
                ErrorCode::NotFound,
                format!("父作用域 #{} 不存在或已销毁", parent.0),
            ));
        };
        if pnode.owner != owner {
            return Err(ZpfError::new(
                ErrorCode::PermissionDenied,
                format!("作用域 #{} 不属于当前插件实例", parent.0),
            ));
        }
        let id = self.alloc();
        st.nodes.get_mut(&parent).unwrap().children.push(id);
        st.nodes.insert(
            id,
            ScopeNode {
                id,
                owner,
                parent: Some(parent),
                label,
                children: Vec::new(),
                registrations: Vec::new(),
                cleanups: Vec::new(),
            },
        );
        Ok(id)
    }

    pub fn verify_owner(&self, scope: ScopeId, owner: InstanceId) -> Result<()> {
        let st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(node) = st.nodes.get(&scope) else {
            return Err(ZpfError::new(
                ErrorCode::NotFound,
                format!("作用域 #{} 不存在或已销毁", scope.0),
            ));
        };
        if node.owner != owner {
            return Err(ZpfError::new(
                ErrorCode::PermissionDenied,
                format!("作用域 #{} 不属于当前插件实例", scope.0),
            ));
        }
        Ok(())
    }

    pub fn label_of(&self, scope: ScopeId, owner: InstanceId) -> Result<String> {
        let st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(node) = st.nodes.get(&scope) else {
            return Err(ZpfError::new(
                ErrorCode::NotFound,
                format!("作用域 #{} 不存在或已销毁", scope.0),
            ));
        };
        if node.owner != owner {
            return Err(ZpfError::new(
                ErrorCode::PermissionDenied,
                format!("作用域 #{} 不属于当前插件实例", scope.0),
            ));
        }
        Ok(node.label.clone())
    }

    /// 绑定能力注册号：先校验作用域归属与注册号归属，作用域释放时自动 `registry.unregister`。
    pub fn bind_registration(
        &self,
        scope: ScopeId,
        owner: InstanceId,
        reg_id: RegistrationId,
    ) -> Result<()> {
        // 先校验作用域存在且归属 owner，防止跨实例探针探测他人注册号是否存在
        self.verify_owner(scope, owner)?;
        if !self.registry.owns_registration(owner, reg_id) {
            return Err(ZpfError::new(
                ErrorCode::NotFound,
                format!("注册号 #{reg_id} 不存在或不属于当前实例"),
            ));
        }
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(node) = st.nodes.get_mut(&scope) else {
            return Err(ZpfError::new(
                ErrorCode::NotFound,
                format!("作用域 #{} 不存在或已销毁", scope.0),
            ));
        };
        if node.owner != owner {
            return Err(ZpfError::new(
                ErrorCode::PermissionDenied,
                format!("作用域 #{} 不属于当前插件实例", scope.0),
            ));
        }
        if !node.registrations.contains(&reg_id) {
            node.registrations.push(reg_id);
        }
        Ok(())
    }

    /// 登记一条清理回调到指定作用域。
    pub fn register_cleanup(
        &self,
        scope: ScopeId,
        owner: InstanceId,
        cleanup: CleanupFn,
    ) -> Result<()> {
        let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let Some(node) = st.nodes.get_mut(&scope) else {
            return Err(ZpfError::new(
                ErrorCode::NotFound,
                format!("作用域 #{} 不存在或已销毁", scope.0),
            ));
        };
        if node.owner != owner {
            return Err(ZpfError::new(
                ErrorCode::PermissionDenied,
                format!("作用域 #{} 不属于当前插件实例", scope.0),
            ));
        }
        node.cleanups.push(cleanup);
        Ok(())
    }

    /// 递归按后序（先子后父、同层 LIFO）摘除并清理指定作用域子树（幂等）。
    pub fn dispose_scope(&self, scope: ScopeId) {
        let mut collected_regs: Vec<(InstanceId, RegistrationId)> = Vec::new();
        let mut collected_cleanups: Vec<(InstanceId, CleanupFn)> = Vec::new();
        {
            let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(node) = st.nodes.get(&scope) {
                let owner = node.owner;
                if let Some(parent) = node.parent {
                    if let Some(pnode) = st.nodes.get_mut(&parent) {
                        pnode.children.retain(|&c| c != scope);
                    }
                } else if st.roots.get(&owner) == Some(&scope) {
                    st.roots.remove(&owner);
                }
            }
            Self::collect_subtree_lifo(
                &mut st,
                scope,
                &mut collected_regs,
                &mut collected_cleanups,
            );
        }
        // 释锁后执行注销与清理回调，避免重入死锁并隔离单回调 panic
        for (owner, reg_id) in collected_regs {
            let _ = self.registry.unregister(owner, reg_id);
        }
        for (owner, f) in collected_cleanups {
            if std::panic::catch_unwind(std::panic::AssertUnwindSafe(f)).is_err() {
                tracing::error!(owner = ?owner, "EffectScope 清理回调 panic，已隔离并继续清理");
            }
        }
    }

    /// 清理指定插件实例的整棵作用域树（实例卸载、升级退役或崩溃时调用）。
    pub fn dispose_instance(&self, owner: InstanceId) {
        let root = {
            let mut st = self.state.lock().unwrap_or_else(PoisonError::into_inner);
            st.roots.remove(&owner)
        };
        if let Some(root_id) = root {
            self.dispose_scope(root_id);
        }
    }

    fn collect_subtree_lifo(
        st: &mut ScopeState,
        id: ScopeId,
        regs: &mut Vec<(InstanceId, RegistrationId)>,
        cleanups: &mut Vec<(InstanceId, CleanupFn)>,
    ) {
        let Some(node) = st.nodes.remove(&id) else {
            return;
        };
        // 先逆序销毁后创建的子作用域，再逆序销毁本作用域自身资源
        for child in node.children.into_iter().rev() {
            Self::collect_subtree_lifo(st, child, regs, cleanups);
        }
        for r in node.registrations.into_iter().rev() {
            regs.push((node.owner, r));
        }
        for f in node.cleanups.into_iter().rev() {
            cleanups.push((node.owner, f));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Mutex;

    use super::*;
    use crate::ids::{InterfaceId, InterfaceReq};
    use crate::registry::Query;
    use crate::selector::Selector;
    use crate::testutil::{fp, mock_slot};

    fn query(req: &str) -> Query {
        Query {
            publisher: fp(),
            req: InterfaceReq::parse(req).unwrap(),
            selector: Selector::parse("").unwrap(),
        }
    }

    #[test]
    fn nested_three_level_subtree_disposes_in_lifo_order() {
        let reg = Arc::new(Registry::new());
        let scopes = ScopeTree::new(reg.clone());
        let (_m, slot) = mock_slot("plugin-a");
        let owner = slot.id();

        let root = scopes.root_of(owner);
        let child_a = scopes.create_child(owner, root, "a".into()).unwrap();
        let child_b = scopes.create_child(owner, root, "b".into()).unwrap();
        let grand_b1 = scopes.create_child(owner, child_b, "b1".into()).unwrap();
        let grand_b2 = scopes.create_child(owner, child_b, "b2".into()).unwrap();

        let log = Arc::new(Mutex::new(Vec::new()));
        let push = |tag: &'static str| {
            let log = log.clone();
            Box::new(move || log.lock().unwrap().push(tag))
        };

        scopes
            .register_cleanup(root, owner, push("root-1"))
            .unwrap();
        scopes
            .register_cleanup(root, owner, push("root-2"))
            .unwrap();
        scopes
            .register_cleanup(child_a, owner, push("a-1"))
            .unwrap();
        scopes
            .register_cleanup(child_b, owner, push("b-1"))
            .unwrap();
        scopes
            .register_cleanup(grand_b1, owner, push("b1-1"))
            .unwrap();
        scopes
            .register_cleanup(grand_b2, owner, push("b2-1"))
            .unwrap();
        scopes
            .register_cleanup(grand_b2, owner, push("b2-2"))
            .unwrap();

        let reg_b = reg
            .register(
                owner,
                InterfaceId::parse("test.scope/svc-b@1.0.0").unwrap(),
                BTreeMap::new(),
            )
            .unwrap();
        let reg_root = reg
            .register(
                owner,
                InterfaceId::parse("test.scope/svc-root@1.0.0").unwrap(),
                BTreeMap::new(),
            )
            .unwrap();
        reg.publish(&slot);
        scopes.bind_registration(grand_b1, owner, reg_b).unwrap();
        scopes.bind_registration(root, owner, reg_root).unwrap();

        // 先释放 child_b 子树：b2(2,1) -> b1(1) -> b(1)，且仅注销 reg_b，保留 root 与 child_a
        scopes.dispose_scope(child_b);
        assert_eq!(*log.lock().unwrap(), vec!["b2-2", "b2-1", "b1-1", "b-1"]);
        assert!(reg.lookup_one(&query("test.scope/svc-b@^1")).is_none());
        assert!(reg.lookup_one(&query("test.scope/svc-root@^1")).is_some());
        assert_eq!(
            scopes.verify_owner(child_b, owner).unwrap_err().code,
            ErrorCode::NotFound
        );
        assert_eq!(
            scopes.verify_owner(grand_b1, owner).unwrap_err().code,
            ErrorCode::NotFound
        );
        assert!(scopes.verify_owner(child_a, owner).is_ok());

        // 再释放实例整棵树：a-1 -> root-2 -> root-1，并注销 reg_root
        scopes.dispose_instance(owner);
        assert_eq!(
            *log.lock().unwrap(),
            vec!["b2-2", "b2-1", "b1-1", "b-1", "a-1", "root-2", "root-1"]
        );
        assert!(reg.lookup_one(&query("test.scope/svc-root@^1")).is_none());
    }

    #[test]
    fn dispose_isolates_panic_and_continues_remaining_cleanups_and_unregisters() {
        let reg = Arc::new(Registry::new());
        let scopes = ScopeTree::new(reg.clone());
        let (_m, slot) = mock_slot("panic-owner");
        let owner = slot.id();

        let root = scopes.root_of(owner);
        let child = scopes.create_child(owner, root, "child".into()).unwrap();
        let reg_id = reg
            .register(
                owner,
                InterfaceId::parse("test.scope/panic@1.0.0").unwrap(),
                BTreeMap::new(),
            )
            .unwrap();
        reg.publish(&slot);
        scopes.bind_registration(root, owner, reg_id).unwrap();

        let log = Arc::new(Mutex::new(Vec::new()));
        let l1 = log.clone();
        scopes
            .register_cleanup(
                root,
                owner,
                Box::new(move || l1.lock().unwrap().push("root")),
            )
            .unwrap();
        scopes
            .register_cleanup(child, owner, Box::new(|| panic!("子作用域清理 panic")))
            .unwrap();
        let l2 = log.clone();
        scopes
            .register_cleanup(
                child,
                owner,
                Box::new(move || l2.lock().unwrap().push("child-top")),
            )
            .unwrap();

        scopes.dispose_scope(root);
        assert_eq!(*log.lock().unwrap(), vec!["child-top", "root"]);
        assert!(reg.lookup_one(&query("test.scope/panic@^1")).is_none());
    }

    #[test]
    fn cross_instance_ownership_and_foreign_registration_are_rejected() {
        let reg = Arc::new(Registry::new());
        let scopes = ScopeTree::new(reg.clone());
        let (_m1, slot_a) = mock_slot("owner-a");
        let (_m2, slot_b) = mock_slot("owner-b");
        let a = slot_a.id();
        let b = slot_b.id();

        let root_a = scopes.root_of(a);
        let child_a = scopes.create_child(a, root_a, "sess-a".into()).unwrap();
        assert_eq!(scopes.label_of(child_a, a).unwrap(), "sess-a");

        assert_eq!(
            scopes
                .create_child(b, child_a, "evil".into())
                .unwrap_err()
                .code,
            ErrorCode::PermissionDenied
        );
        assert_eq!(
            scopes.verify_owner(child_a, b).unwrap_err().code,
            ErrorCode::PermissionDenied
        );
        assert_eq!(
            scopes.label_of(child_a, b).unwrap_err().code,
            ErrorCode::PermissionDenied
        );
        assert_eq!(
            scopes
                .register_cleanup(child_a, b, Box::new(|| {}))
                .unwrap_err()
                .code,
            ErrorCode::PermissionDenied
        );

        let reg_a = reg
            .register(
                a,
                InterfaceId::parse("test.scope/a@1.0.0").unwrap(),
                BTreeMap::new(),
            )
            .unwrap();
        let reg_b = reg
            .register(
                b,
                InterfaceId::parse("test.scope/b@1.0.0").unwrap(),
                BTreeMap::new(),
            )
            .unwrap();

        // b 不能把自己的注册绑到 a 的作用域，也不能把 a 的注册绑到自己的作用域
        let root_b = scopes.root_of(b);
        assert_eq!(
            scopes
                .bind_registration(child_a, b, reg_b)
                .unwrap_err()
                .code,
            ErrorCode::PermissionDenied
        );
        assert_eq!(
            scopes.bind_registration(root_b, b, reg_a).unwrap_err().code,
            ErrorCode::NotFound
        );
        assert_eq!(
            scopes
                .bind_registration(root_b, b, 999_999)
                .unwrap_err()
                .code,
            ErrorCode::NotFound
        );
    }

    #[test]
    fn dispose_scope_is_idempotent_and_handles_pending_registration_and_root_recreate() {
        let reg = Arc::new(Registry::new());
        let scopes = ScopeTree::new(reg.clone());
        let (_m, slot) = mock_slot("idem-owner");
        let owner = slot.id();

        let root = scopes.root_of(owner);
        assert_eq!(scopes.root_of(owner), root);

        let pending_reg = reg
            .register(
                owner,
                InterfaceId::parse("test.scope/pending@1.0.0").unwrap(),
                BTreeMap::new(),
            )
            .unwrap();
        assert_eq!(reg.pending_count(), 1);
        scopes.bind_registration(root, owner, pending_reg).unwrap();
        // 重复绑定同一注册号保持幂等
        scopes.bind_registration(root, owner, pending_reg).unwrap();

        let hits = Arc::new(Mutex::new(0usize));
        let h = hits.clone();
        scopes
            .register_cleanup(root, owner, Box::new(move || *h.lock().unwrap() += 1))
            .unwrap();

        scopes.dispose_scope(root);
        scopes.dispose_scope(root);
        scopes.dispose_instance(owner);
        assert_eq!(*hits.lock().unwrap(), 1);
        assert_eq!(reg.pending_count(), 0);

        // 直接销毁根作用域后再次查询 root_of 应创建全新的有效根作用域
        let new_root = scopes.root_of(owner);
        assert_ne!(new_root, root);
        assert!(scopes.verify_owner(new_root, owner).is_ok());
    }
}
