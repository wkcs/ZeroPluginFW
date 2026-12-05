//! 按 `ZLoadRequest.permissions` 解析生效权限并装配受控的 WASI 0.2 上下文与链接器。
//!
//! 生效权限已在内核侧完成变量展开与交集计算，这里只消费四个顶层字符串数组键：
//! `net`、`fs.read`、`fs.write`、`env`。
//! - 文件系统：仅预打开名单中的绝对路径（及必有的 `$PLUGIN_DATA`），重叠路径合并为读写；
//!   除 `$PLUGIN_DATA` 外缺失目录直接报错 `INVALID_ARGUMENT`，不替插件创建目录。
//!   不对 `guest_path` 做 `canonicalize`，避免 macOS `/var` -> `/private/var` 破坏前缀匹配。
//! - 环境变量：不继承宿主环境，仅注入白名单中宿主当前存在的变量。
//! - 网络：始终禁用 UDP 与 DNS 解析；`net` 为空时 `wasi:sockets/tcp` 与
//!   `wasi:http/outgoing-handler` 整段替换为返回权限错误的桩；`net` 非空时连接前按精确
//!   `主机:端口` 字符串校验，且 `bind` / `listen` / `accept` 仍由权限桩拒绝。

mod http;
mod tcp;

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use wasmtime::component::{HasData, Linker, ResourceTable};
use wasmtime_wasi::cli::{WasiCli, WasiCliView as _};
use wasmtime_wasi::clocks::{WasiClocks, WasiClocksView as _};
use wasmtime_wasi::filesystem::{WasiFilesystem, WasiFilesystemView as _};
use wasmtime_wasi::p2::bindings::{cli, clocks, filesystem, io, random, sockets, LinkOptions};
use wasmtime_wasi::random::WasiRandom;
use wasmtime_wasi::sockets::{SocketAddrUse, WasiSockets, WasiSocketsView as _};
use wasmtime_wasi::{DirPerms, FilePerms, WasiCtx, WasiView as _};
use wasmtime_wasi_http::p2::bindings::{http as wasi_http, LinkOptions as HttpLinkOptions};
use wasmtime_wasi_http::p2::{WasiHttp, WasiHttpView as _};
use zpf_abi::status;

use crate::adapter::OpenError;
use crate::state::State;

use self::http::PolicyHttp;
pub(crate) use self::http::PolicyHttpView;
use self::tcp::{DeniedTcp, DeniedTcpView, FilteredTcp, FilteredTcpView};

const ALLOWED_KEYS: [&str; 4] = ["net", "fs.read", "fs.write", "env"];

#[derive(Debug, Clone, PartialEq, Eq)]
struct PreopenSpec {
    host_path: PathBuf,
    guest_path: String,
    writable: bool,
}

/// 解析并校验通过后的 WASI 生效权限策略。
#[derive(Debug, Clone)]
pub(crate) struct WasiPolicy {
    preopens: Vec<PreopenSpec>,
    allowed_env: Vec<String>,
    allowed_net: Arc<std::sync::RwLock<BTreeSet<String>>>,
    net_linker_enabled: bool,
    component_path: PathBuf,
}

impl WasiPolicy {
    /// 解析 `ZLoadRequest.permissions` 的 TOML 字节，校验预打开目录并确保 `$PLUGIN_DATA` 存在。
    pub(crate) fn from_permissions(
        permissions: &[u8],
        component_path: &Path,
    ) -> Result<Self, OpenError> {
        let cwd = std::env::current_dir().map_err(|err| {
            OpenError::new(
                status::INVALID_ARGUMENT,
                format!("无法获取当前工作目录以构造插件数据路径: {err}"),
            )
        })?;
        Self::from_permissions_with_base(permissions, component_path, &cwd)
    }

    fn from_permissions_with_base(
        permissions: &[u8],
        component_path: &Path,
        fallback_base: &Path,
    ) -> Result<Self, OpenError> {
        let (net, fs_read, fs_write, env) = parse_permission_lists(permissions)?;

        for raw in fs_read.iter().chain(fs_write.iter()) {
            validate_absolute_path(raw)?;
        }

        // 内核生效权限保证将 `$PLUGIN_DATA` 放在 `fs.write` 的最后一项；单测未提供 `fs.write` 时退回默认路径。
        let plugin_data_str = match fs_write.last() {
            Some(last) => last.clone(),
            None => fallback_plugin_data_dir(fallback_base, component_path)?,
        };

        // 先校验所有非 `$PLUGIN_DATA` 的预打开目录必须已存在，绝不自动创建它们。
        for raw in fs_read.iter().chain(fs_write.iter()) {
            if raw != &plugin_data_str && !Path::new(raw).is_dir() {
                return Err(OpenError::new(
                    status::INVALID_ARGUMENT,
                    format!("预打开目录 {raw} 不存在"),
                ));
            }
        }

        let plugin_data_path = PathBuf::from(&plugin_data_str);
        std::fs::create_dir_all(&plugin_data_path).map_err(|err| {
            OpenError::new(
                status::INVALID_ARGUMENT,
                format!(
                    "创建插件数据目录 {} 失败: {err}",
                    plugin_data_path.display()
                ),
            )
        })?;

        let writable_set: BTreeSet<&str> = fs_write
            .iter()
            .map(String::as_str)
            .chain(std::iter::once(plugin_data_str.as_str()))
            .collect();

        // 去重合并只读与读写目录，并将 `$PLUGIN_DATA` 固定放在最后一项。
        let mut preopens = Vec::new();
        let mut seen = BTreeSet::new();
        for raw in fs_read.iter().chain(fs_write.iter()) {
            if raw == &plugin_data_str || !seen.insert(raw.clone()) {
                continue;
            }
            preopens.push(PreopenSpec {
                host_path: PathBuf::from(raw),
                guest_path: raw.clone(),
                writable: writable_set.contains(raw.as_str()),
            });
        }
        preopens.push(PreopenSpec {
            host_path: plugin_data_path,
            guest_path: plugin_data_str,
            writable: true,
        });

        let mut env_seen = BTreeSet::new();
        let allowed_env = env
            .into_iter()
            .filter(|k| env_seen.insert(k.clone()))
            .collect();

        let net_set: BTreeSet<String> = net.into_iter().collect();
        let net_linker_enabled = !net_set.is_empty();
        let allowed_net = Arc::new(std::sync::RwLock::new(net_set));

        Ok(Self {
            preopens,
            allowed_env,
            allowed_net,
            net_linker_enabled,
            component_path: component_path.to_path_buf(),
        })
    }

    pub(crate) fn allowed_net(&self) -> Arc<std::sync::RwLock<BTreeSet<String>>> {
        Arc::clone(&self.allowed_net)
    }

    pub(crate) fn has_net(&self) -> bool {
        self.net_linker_enabled
    }

    /// ADR-016 运行期在线更新生效权限：
    /// - 若 `fs.*` 预打开目录或 `env` 发生改变，返回 `RESTART_REQUIRED`；
    /// - 若启动时 `net` 为空（链接了 `DeniedTcp` 桩）而新权限开启了非空 `net`，返回 `RESTART_REQUIRED`；
    /// - 其余情况（原地收窄/放宽已启用网络白名单，或权限未变化）立即原子替换 `allowed_net` 并返回 `APPLIED`。
    pub(crate) fn update_grants(&self, new_permissions: &[u8]) -> u32 {
        let Ok(next) = Self::from_permissions(new_permissions, &self.component_path) else {
            return status::INVALID_ARGUMENT;
        };
        if next.preopens != self.preopens || next.allowed_env != self.allowed_env {
            return zpf_abi::grant_outcome::RESTART_REQUIRED;
        }
        let next_net = next
            .allowed_net
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();
        if !self.net_linker_enabled && !next_net.is_empty() {
            return zpf_abi::grant_outcome::RESTART_REQUIRED;
        }
        *self
            .allowed_net
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = next_net;
        zpf_abi::grant_outcome::APPLIED
    }

    /// 返回 `$PLUGIN_DATA` 对应的宿主目录（固定位于 `preopens` 最后一项）。
    pub(crate) fn plugin_data_dir(&self) -> &Path {
        &self
            .preopens
            .last()
            .expect("preopens 至少包含 $PLUGIN_DATA")
            .host_path
    }

    /// 构造受当前策略约束的 [`WasiCtx`]（生产路径从 `std::env::var` 读取白名单变量）。
    pub(crate) fn build_wasi_ctx(&self) -> Result<WasiCtx, OpenError> {
        self.build_wasi_ctx_with_env(|key| std::env::var(key).ok())
    }

    /// 按自定义环境查询函数构造 [`WasiCtx`]，便于单测无全局副作用地验证环境变量注入。
    pub(crate) fn build_wasi_ctx_with_env<F>(&self, lookup_env: F) -> Result<WasiCtx, OpenError>
    where
        F: Fn(&str) -> Option<String>,
    {
        let mut builder = WasiCtx::builder();

        for spec in &self.preopens {
            let (dir_perms, file_perms) = if spec.writable {
                (DirPerms::all(), FilePerms::all())
            } else {
                (DirPerms::READ, FilePerms::READ)
            };
            builder
                .preopened_dir(&spec.host_path, &spec.guest_path, dir_perms, file_perms)
                .map_err(|err| {
                    OpenError::new(
                        status::INVALID_ARGUMENT,
                        format!("预打开目录 {} 失败: {err}", spec.host_path.display()),
                    )
                })?;
        }

        for key in &self.allowed_env {
            if let Some(val) = lookup_env(key) {
                builder.env(key, val);
            }
        }

        builder.allow_udp(false);
        builder.allow_ip_name_lookup(false);

        if self.has_net() {
            builder.allow_tcp(true);
            let allowed = Arc::clone(&self.allowed_net);
            builder.socket_addr_check(move |addr, reason| {
                let ok = match reason {
                    SocketAddrUse::TcpConnect => allowed
                        .read()
                        .unwrap_or_else(std::sync::PoisonError::into_inner)
                        .contains(&addr.to_string()),
                    SocketAddrUse::TcpBind
                    | SocketAddrUse::UdpBind
                    | SocketAddrUse::UdpConnect
                    | SocketAddrUse::UdpOutgoingDatagram => false,
                };
                Box::pin(async move { ok })
            });
        } else {
            builder.allow_tcp(false);
        }

        Ok(builder.build())
    }

    /// 将 WASI 0.2 与 WASI HTTP 接口按生效权限链接到 `linker`。
    pub(crate) fn add_to_linker(&self, linker: &mut Linker<State>) -> wasmtime::Result<()> {
        let wasi_opts = LinkOptions::default();

        io::error::add_to_linker::<State, PolicyIo>(linker, |s| s.ctx().table)?;
        io::poll::add_to_linker::<State, PolicyIo>(linker, |s| s.ctx().table)?;
        io::streams::add_to_linker::<State, PolicyIo>(linker, |s| s.ctx().table)?;

        clocks::wall_clock::add_to_linker::<State, WasiClocks>(linker, State::clocks)?;
        clocks::monotonic_clock::add_to_linker::<State, WasiClocks>(linker, State::clocks)?;
        filesystem::preopens::add_to_linker::<State, WasiFilesystem>(linker, State::filesystem)?;
        filesystem::types::add_to_linker::<State, WasiFilesystem>(linker, State::filesystem)?;
        random::random::add_to_linker::<State, WasiRandom>(linker, |s| s.ctx().ctx.random())?;
        random::insecure::add_to_linker::<State, WasiRandom>(linker, |s| s.ctx().ctx.random())?;
        random::insecure_seed::add_to_linker::<State, WasiRandom>(linker, |s| {
            s.ctx().ctx.random()
        })?;
        cli::exit::add_to_linker::<State, WasiCli>(linker, State::cli)?;
        cli::environment::add_to_linker::<State, WasiCli>(linker, State::cli)?;
        cli::stdin::add_to_linker::<State, WasiCli>(linker, State::cli)?;
        cli::stdout::add_to_linker::<State, WasiCli>(linker, State::cli)?;
        cli::stderr::add_to_linker::<State, WasiCli>(linker, State::cli)?;
        cli::terminal_input::add_to_linker::<State, WasiCli>(linker, State::cli)?;
        cli::terminal_output::add_to_linker::<State, WasiCli>(linker, State::cli)?;
        cli::terminal_stdin::add_to_linker::<State, WasiCli>(linker, State::cli)?;
        cli::terminal_stdout::add_to_linker::<State, WasiCli>(linker, State::cli)?;
        cli::terminal_stderr::add_to_linker::<State, WasiCli>(linker, State::cli)?;

        sockets::tcp_create_socket::add_to_linker::<State, WasiSockets>(linker, State::sockets)?;
        sockets::udp_create_socket::add_to_linker::<State, WasiSockets>(linker, State::sockets)?;
        sockets::udp::add_to_linker::<State, WasiSockets>(linker, State::sockets)?;
        sockets::instance_network::add_to_linker::<State, WasiSockets>(linker, State::sockets)?;
        sockets::network::add_to_linker::<State, WasiSockets>(
            linker,
            &(&wasi_opts).into(),
            State::sockets,
        )?;
        // v1 不开放 guest DNS 解析，统一由权限桩返回 access-denied。
        sockets::ip_name_lookup::add_to_linker::<State, DeniedTcp>(linker, |s| DeniedTcpView {
            inner: s.sockets(),
        })?;

        let http_opts = HttpLinkOptions::default();
        wasi_http::types::add_to_linker::<State, WasiHttp>(
            linker,
            &(&http_opts).into(),
            State::http,
        )?;

        if self.has_net() {
            sockets::tcp::add_to_linker::<State, FilteredTcp>(linker, |s| FilteredTcpView {
                inner: s.sockets(),
            })?;
            wasi_http::outgoing_handler::add_to_linker::<State, PolicyHttp>(
                linker,
                State::filtered_http,
            )?;
        } else {
            // net 为空时完全不链接真实的 TCP 与 HTTP outgoing-handler，整段替换为权限拒绝桩。
            sockets::tcp::add_to_linker::<State, DeniedTcp>(linker, |s| DeniedTcpView {
                inner: s.sockets(),
            })?;
            wasi_http::outgoing_handler::add_to_linker::<State, PolicyHttp>(
                linker,
                State::denied_http,
            )?;
        }

        Ok(())
    }
}

struct PolicyIo;

impl HasData for PolicyIo {
    type Data<'a> = &'a mut ResourceTable;
}

type PermissionLists = (Vec<String>, Vec<String>, Vec<String>, Vec<String>);

fn parse_permission_lists(permissions: &[u8]) -> Result<PermissionLists, OpenError> {
    if permissions.is_empty() {
        return Ok((Vec::new(), Vec::new(), Vec::new(), Vec::new()));
    }
    let text = std::str::from_utf8(permissions)
        .map_err(|_| OpenError::new(status::INVALID_ARGUMENT, "生效权限不是合法 UTF-8"))?;
    let table: toml::Table = toml::from_str(text).map_err(|err| {
        OpenError::new(
            status::INVALID_ARGUMENT,
            format!("解析生效权限 TOML 失败: {err}"),
        )
    })?;
    for key in table.keys() {
        if !ALLOWED_KEYS.contains(&key.as_str()) {
            return Err(OpenError::new(
                status::INVALID_ARGUMENT,
                format!("未知或非法的权限键 `{key}`"),
            ));
        }
    }
    let net = extract_string_array(&table, "net")?;
    let fs_read = extract_string_array(&table, "fs.read")?;
    let fs_write = extract_string_array(&table, "fs.write")?;
    let env = extract_string_array(&table, "env")?;
    Ok((net, fs_read, fs_write, env))
}

fn extract_string_array(table: &toml::Table, key: &str) -> Result<Vec<String>, OpenError> {
    let Some(val) = table.get(key) else {
        return Ok(Vec::new());
    };
    let Some(items) = val.as_array() else {
        return Err(OpenError::new(
            status::INVALID_ARGUMENT,
            format!("权限 `{key}` 必须是字符串数组"),
        ));
    };
    let mut out = Vec::with_capacity(items.len());
    for (idx, item) in items.iter().enumerate() {
        let Some(s) = item.as_str() else {
            return Err(OpenError::new(
                status::INVALID_ARGUMENT,
                format!("权限 `{key}` 的第 {} 项必须是字符串", idx + 1),
            ));
        };
        out.push(s.to_string());
    }
    Ok(out)
}

fn validate_absolute_path(raw: &str) -> Result<(), OpenError> {
    if raw.is_empty() || !Path::new(raw).is_absolute() {
        return Err(OpenError::new(
            status::INVALID_ARGUMENT,
            format!("预打开目录必须是绝对路径: {raw}"),
        ));
    }
    Ok(())
}

fn fallback_plugin_data_dir(base: &Path, component: &Path) -> Result<String, OpenError> {
    let name = component
        .file_stem()
        .and_then(|stem| stem.to_str())
        .filter(|stem| !stem.is_empty())
        .unwrap_or("wasm-guest");
    let dir = base.join(".zpf").join("plugins").join(name);
    dir.to_str().map(str::to_string).ok_or_else(|| {
        OpenError::new(
            status::INVALID_ARGUMENT,
            format!("插件数据路径不是 UTF-8: {}", dir.display()),
        )
    })
}

#[cfg(test)]
mod tests {
    use tempfile::TempDir;
    use wasmtime_wasi::cli::WasiCliCtxView;
    use wasmtime_wasi::p2::bindings::cli::environment::Host as _;

    use super::*;

    #[test]
    fn 只读与读写重叠目录合并为读写且_plugin_data_固定排在末尾() {
        let temp = TempDir::new().unwrap();
        let dir_ro = temp.path().join("ro");
        let dir_rw = temp.path().join("rw");
        let dir_pd = temp.path().join("pd");
        std::fs::create_dir_all(&dir_ro).unwrap();
        std::fs::create_dir_all(&dir_rw).unwrap();

        let toml = format!(
            "\"fs.read\" = [{ro:?}, {pd:?}, {rw:?}]\n\"fs.write\" = [{rw:?}, {pd:?}]\n",
            ro = dir_ro.display().to_string(),
            rw = dir_rw.display().to_string(),
            pd = dir_pd.display().to_string(),
        );
        let policy = WasiPolicy::from_permissions_with_base(
            toml.as_bytes(),
            Path::new("probe.wasm"),
            temp.path(),
        )
        .expect("解析生效权限");

        assert_eq!(policy.preopens.len(), 3, "重叠目录只能预打开一次");
        assert_eq!(policy.preopens[0].guest_path, dir_ro.display().to_string());
        assert!(!policy.preopens[0].writable);
        assert_eq!(policy.preopens[1].guest_path, dir_rw.display().to_string());
        assert!(policy.preopens[1].writable);
        assert_eq!(policy.preopens[2].guest_path, dir_pd.display().to_string());
        assert!(policy.preopens[2].writable);
    }

    #[test]
    fn 仅提供_fs_read_未提供_fs_write_时不会把只读目录误当成_plugin_data() {
        let temp = TempDir::new().unwrap();
        let existing_ro = temp.path().join("only-ro");
        let missing_ro = temp.path().join("only-ro-missing");
        std::fs::create_dir_all(&existing_ro).unwrap();

        let fake_component = PathBuf::from("fallback_only_ro_probe.wasm");
        let expected_fallback = temp.path().join(".zpf/plugins/fallback_only_ro_probe");

        // 1. 缺失的 fs.read 即使在没有 fs.write 时也必须报错且不创建
        let bad_toml = format!("\"fs.read\" = [{:?}]\n", missing_ro.display().to_string());
        let err = WasiPolicy::from_permissions_with_base(
            bad_toml.as_bytes(),
            &fake_component,
            temp.path(),
        )
        .expect_err("缺失的只读目录必须拒绝装入");
        assert_eq!(err.status, status::INVALID_ARGUMENT);
        assert!(err.message.contains(&missing_ro.display().to_string()));
        assert!(!missing_ro.exists());

        // 2. 已存在的 fs.read 保持只读，后备 $PLUGIN_DATA 单独可写且排在最后
        let ok_toml = format!("\"fs.read\" = [{:?}]\n", existing_ro.display().to_string());
        let policy = WasiPolicy::from_permissions_with_base(
            ok_toml.as_bytes(),
            &fake_component,
            temp.path(),
        )
        .expect("解析仅含 fs.read 的权限");
        assert_eq!(policy.preopens.len(), 2);
        assert_eq!(
            policy.preopens[0].guest_path,
            existing_ro.display().to_string()
        );
        assert!(
            !policy.preopens[0].writable,
            "fs.read 目录不能被误判为可写的 $PLUGIN_DATA"
        );
        assert_eq!(
            policy.preopens[1].guest_path,
            expected_fallback.display().to_string()
        );
        assert!(policy.preopens[1].writable);
    }

    #[test]
    fn 注入环境查询闭包精确过滤_openai_api_key_且无全局副作用() {
        let temp = TempDir::new().unwrap();
        let pd = temp.path().join("pd");
        let toml = format!(
            "env = [\"OPENAI_API_KEY\", \"OPENAI_API_KEY\", \"ABSENT_KEY\"]\n\
             \"fs.write\" = [{:?}]\n",
            pd.display().to_string()
        );
        let policy = WasiPolicy::from_permissions_with_base(
            toml.as_bytes(),
            Path::new("probe.wasm"),
            temp.path(),
        )
        .expect("解析权限");

        let mut wasi_ctx = policy
            .build_wasi_ctx_with_env(|key| match key {
                "OPENAI_API_KEY" => Some("sk-injected-secret".to_string()),
                "UNGRANTED_SECRET" => Some("must-not-appear".to_string()),
                _ => None,
            })
            .expect("构造 WasiCtx");
        let mut table = ResourceTable::new();
        let mut cli_view = WasiCliCtxView {
            ctx: wasi_ctx.cli(),
            table: &mut table,
        };
        let envs = cli_view.get_environment().expect("读取注入后的环境变量");
        assert_eq!(
            envs,
            vec![(
                "OPENAI_API_KEY".to_string(),
                "sk-injected-secret".to_string()
            )]
        );
    }
}
