//! Windows 原生 AppContainer + DACL + Job Object 沙箱实施模块（ADR-007 & ADR-023）。

#![cfg(target_os = "windows")]
#![allow(non_camel_case_types)]

use std::ffi::{c_void, OsStr, OsString};
use std::mem::{size_of, size_of_val};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::io::RawHandle;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::ptr::{null, null_mut};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use tokio::net::windows::named_pipe::{NamedPipeServer, ServerOptions};
use tokio::process::Command;

use crate::capabilities::supports;
use crate::child::SandboxedChild;
use crate::command::{resolve_effective_env, SandboxCommand, StdioMode};
use crate::error::SandboxError;
use crate::profile::{SandboxFallbackPolicy, SandboxMode, SandboxProfile};
use crate::windows_plan::{generate_windows_sandbox_plan, WindowsDaclAccess, WindowsSandboxPlan};

type HANDLE = *mut c_void;
type BOOL = i32;
type WORD = u16;
type DWORD = u32;
type HRESULT = i32;
type PSID = *mut c_void;
type PACL = *mut c_void;
type PSECURITY_DESCRIPTOR = *mut c_void;
type LPCWSTR = *const u16;
type LPWSTR = *mut u16;
type LPBYTE = *mut u8;
type LPPROC_THREAD_ATTRIBUTE_LIST = *mut c_void;

const ERROR_SUCCESS: DWORD = 0;
const ERROR_INSUFFICIENT_BUFFER: DWORD = 122;
const HRESULT_ALREADY_EXISTS: HRESULT = -2_147_024_713; // 0x800700B7
const INVALID_HANDLE_VALUE: HANDLE = -1isize as HANDLE;

const STD_INPUT_HANDLE: DWORD = (-10i32) as DWORD;
const STD_OUTPUT_HANDLE: DWORD = (-11i32) as DWORD;
const STD_ERROR_HANDLE: DWORD = (-12i32) as DWORD;
const DUPLICATE_SAME_ACCESS: DWORD = 0x0000_0002;

const JOB_OBJECT_BASIC_UI_RESTRICTIONS_CLASS: i32 = 4;
const JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS: i32 = 9;
const JOB_OBJECT_LIMIT_JOB_TIME: DWORD = 0x0000_0004;
const JOB_OBJECT_LIMIT_ACTIVE_PROCESS: DWORD = 0x0000_0008;
const JOB_OBJECT_LIMIT_JOB_MEMORY: DWORD = 0x0000_0200;
const JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION: DWORD = 0x0000_0400;
const JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE: DWORD = 0x0000_2000;

const SE_FILE_OBJECT: i32 = 1;
const SE_KERNEL_OBJECT: i32 = 6;
const DACL_SECURITY_INFORMATION: DWORD = 0x0000_0004;
const GRANT_ACCESS: i32 = 1;
const NO_INHERITANCE: DWORD = 0x0;
const OBJECT_AND_CONTAINER_INHERIT: DWORD = 0x3;
const TRUSTEE_IS_SID: i32 = 0;
const TRUSTEE_IS_UNKNOWN: i32 = 0;
const GENERIC_ALL_MASK: DWORD = 0x1000_0000;
const GENERIC_READ_MASK: DWORD = 0x8000_0000;
const GENERIC_WRITE_MASK: DWORD = 0x4000_0000;
const GENERIC_READ_EXECUTE_MASK: DWORD = 0xA000_0000;
const GENERIC_READ_WRITE_MASK: DWORD = 0xC000_0000;
const SE_GROUP_ENABLED: DWORD = 0x0000_0004;

const FILE_SHARE_READ_WRITE: DWORD = 0x0000_0001 | 0x0000_0002;
const OPEN_EXISTING: DWORD = 3;
const FILE_ATTRIBUTE_NORMAL: DWORD = 0x0000_0080;

const STARTF_USESTDHANDLES: DWORD = 0x0000_0100;
const CREATE_SUSPENDED: DWORD = 0x0000_0004;
const CREATE_UNICODE_ENVIRONMENT: DWORD = 0x0000_0400;
const EXTENDED_STARTUPINFO_PRESENT: DWORD = 0x0008_0000;
const CREATE_NO_WINDOW: DWORD = 0x0800_0000;

const WAIT_OBJECT_0: DWORD = 0;
const WAIT_TIMEOUT: DWORD = 0x0000_0102;
const INFINITE: DWORD = 0xFFFF_FFFF;

const PROC_THREAD_ATTRIBUTE_HANDLE_LIST: usize = 0x0002_0002;
const PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES: usize = 0x0002_0009;

static NEXT_STDIO_PIPE_SEQ: AtomicU64 = AtomicU64::new(1);
static CREATE_PROCESS_LOCK: Mutex<()> = Mutex::new(());

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct JOBOBJECT_BASIC_LIMIT_INFORMATION {
    per_process_user_time_limit: i64,
    per_job_user_time_limit: i64,
    limit_flags: DWORD,
    minimum_working_set_size: usize,
    maximum_working_set_size: usize,
    active_process_limit: DWORD,
    affinity: usize,
    priority_class: DWORD,
    scheduling_class: DWORD,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct IO_COUNTERS {
    read_operation_count: u64,
    write_operation_count: u64,
    other_operation_count: u64,
    read_transfer_count: u64,
    write_transfer_count: u64,
    other_transfer_count: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct JOBOBJECT_EXTENDED_LIMIT_INFORMATION {
    basic_limit_information: JOBOBJECT_BASIC_LIMIT_INFORMATION,
    io_counters: IO_COUNTERS,
    process_memory_limit: usize,
    job_memory_limit: usize,
    peak_process_memory_used: usize,
    peak_job_memory_used: usize,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct JOBOBJECT_BASIC_UI_RESTRICTIONS {
    ui_restrictions_class: DWORD,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SID_AND_ATTRIBUTES {
    sid: PSID,
    attributes: DWORD,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SECURITY_CAPABILITIES {
    app_container_sid: PSID,
    capabilities: *mut SID_AND_ATTRIBUTES,
    capability_count: DWORD,
    reserved: DWORD,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct SECURITY_ATTRIBUTES {
    n_length: DWORD,
    lp_security_descriptor: *mut c_void,
    b_inherit_handle: BOOL,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct STARTUPINFOW {
    cb: DWORD,
    lp_reserved: LPWSTR,
    lp_desktop: LPWSTR,
    lp_title: LPWSTR,
    dw_x: DWORD,
    dw_y: DWORD,
    dw_x_size: DWORD,
    dw_y_size: DWORD,
    dw_x_count_chars: DWORD,
    dw_y_count_chars: DWORD,
    dw_fill_attribute: DWORD,
    dw_flags: DWORD,
    w_show_window: WORD,
    cb_reserved2: WORD,
    lp_reserved2: LPBYTE,
    h_std_input: HANDLE,
    h_std_output: HANDLE,
    h_std_error: HANDLE,
}

#[repr(C)]
struct STARTUPINFOEXW {
    startup_info: STARTUPINFOW,
    lp_attribute_list: LPPROC_THREAD_ATTRIBUTE_LIST,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct PROCESS_INFORMATION {
    h_process: HANDLE,
    h_thread: HANDLE,
    dw_process_id: DWORD,
    dw_thread_id: DWORD,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct TRUSTEE_W {
    p_multiple_trustee: *mut TRUSTEE_W,
    multiple_trustee_operation: i32,
    trustee_form: i32,
    trustee_type: i32,
    ptstr_name: LPWSTR,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct EXPLICIT_ACCESS_W {
    grf_access_permissions: DWORD,
    grf_access_mode: i32,
    grf_inheritance: DWORD,
    trustee: TRUSTEE_W,
}

#[link(name = "kernel32")]
extern "system" {
    fn CreateJobObjectW(lp_job_attributes: *mut c_void, lp_name: LPCWSTR) -> HANDLE;
    fn SetInformationJobObject(
        h_job: HANDLE,
        job_object_info_class: i32,
        lp_job_object_info: *const c_void,
        cb_job_object_info_length: DWORD,
    ) -> BOOL;
    fn AssignProcessToJobObject(h_job: HANDLE, h_process: HANDLE) -> BOOL;
    fn TerminateJobObject(h_job: HANDLE, u_exit_code: u32) -> BOOL;
    fn CloseHandle(h_object: HANDLE) -> BOOL;
    fn LocalFree(h_mem: *mut c_void) -> *mut c_void;
    fn GetLastError() -> DWORD;
    fn GetCurrentProcess() -> HANDLE;
    fn GetStdHandle(n_std_handle: DWORD) -> HANDLE;
    fn DuplicateHandle(
        h_source_process_handle: HANDLE,
        h_source_handle: HANDLE,
        h_target_process_handle: HANDLE,
        lp_target_handle: *mut HANDLE,
        dw_desired_access: DWORD,
        b_inherit_handle: BOOL,
        dw_options: DWORD,
    ) -> BOOL;
    fn InitializeProcThreadAttributeList(
        lp_attribute_list: LPPROC_THREAD_ATTRIBUTE_LIST,
        dw_attribute_count: DWORD,
        dw_flags: DWORD,
        lp_size: *mut usize,
    ) -> BOOL;
    fn UpdateProcThreadAttribute(
        lp_attribute_list: LPPROC_THREAD_ATTRIBUTE_LIST,
        dw_flags: DWORD,
        attribute: usize,
        lp_value: *const c_void,
        cb_size: usize,
        lp_previous_value: *mut c_void,
        lp_return_size: *mut usize,
    ) -> BOOL;
    fn DeleteProcThreadAttributeList(lp_attribute_list: LPPROC_THREAD_ATTRIBUTE_LIST);
    fn CreateFileW(
        lp_file_name: LPCWSTR,
        dw_desired_access: DWORD,
        dw_share_mode: DWORD,
        lp_security_attributes: *const SECURITY_ATTRIBUTES,
        dw_creation_disposition: DWORD,
        dw_flags_and_attributes: DWORD,
        h_template_file: HANDLE,
    ) -> HANDLE;
    fn CreateProcessW(
        lp_application_name: LPCWSTR,
        lp_command_line: LPWSTR,
        lp_process_attributes: *const SECURITY_ATTRIBUTES,
        lp_thread_attributes: *const SECURITY_ATTRIBUTES,
        b_inherit_handles: BOOL,
        dw_creation_flags: DWORD,
        lp_environment: *const c_void,
        lp_current_directory: LPCWSTR,
        lp_startup_info: *const STARTUPINFOW,
        lp_process_information: *mut PROCESS_INFORMATION,
    ) -> BOOL;
    fn ResumeThread(h_thread: HANDLE) -> DWORD;
    fn TerminateProcess(h_process: HANDLE, u_exit_code: u32) -> BOOL;
    fn WaitForSingleObject(h_handle: HANDLE, dw_milliseconds: DWORD) -> DWORD;
    fn GetExitCodeProcess(h_process: HANDLE, lp_exit_code: *mut DWORD) -> BOOL;
}

#[link(name = "userenv")]
extern "system" {
    fn CreateAppContainerProfile(
        psz_app_container_name: LPCWSTR,
        psz_display_name: LPCWSTR,
        psz_description: LPCWSTR,
        p_capabilities: *mut SID_AND_ATTRIBUTES,
        dw_capability_count: DWORD,
        pp_sid_app_container_sid: *mut PSID,
    ) -> HRESULT;
    fn DeriveAppContainerSidFromAppContainerName(
        psz_app_container_name: LPCWSTR,
        ppsid_app_container_sid: *mut PSID,
    ) -> HRESULT;
    fn DeleteAppContainerProfile(psz_app_container_name: LPCWSTR) -> HRESULT;
}

#[link(name = "advapi32")]
extern "system" {
    fn FreeSid(p_sid: PSID) -> *mut c_void;
    fn ConvertStringSidToSidW(string_sid: LPCWSTR, sid: *mut PSID) -> BOOL;
    fn GetNamedSecurityInfoW(
        p_object_name: LPCWSTR,
        object_type: i32,
        security_info: DWORD,
        ppsid_owner: *mut PSID,
        ppsid_group: *mut PSID,
        pp_dacl: *mut PACL,
        pp_sacl: *mut PACL,
        pp_security_descriptor: *mut PSECURITY_DESCRIPTOR,
    ) -> DWORD;
    fn SetEntriesInAclW(
        c_count_of_explicit_entries: DWORD,
        p_list_of_explicit_entries: *const EXPLICIT_ACCESS_W,
        old_acl: PACL,
        new_acl: *mut PACL,
    ) -> DWORD;
    fn SetNamedSecurityInfoW(
        p_object_name: LPWSTR,
        object_type: i32,
        security_info: DWORD,
        psid_owner: PSID,
        psid_group: PSID,
        p_dacl: PACL,
        p_sacl: PACL,
    ) -> DWORD;
    fn GetSecurityInfo(
        handle: HANDLE,
        object_type: i32,
        security_info: DWORD,
        ppsid_owner: *mut PSID,
        ppsid_group: *mut PSID,
        pp_dacl: *mut PACL,
        pp_sacl: *mut PACL,
        pp_security_descriptor: *mut PSECURITY_DESCRIPTOR,
    ) -> DWORD;
    fn SetSecurityInfo(
        handle: HANDLE,
        object_type: i32,
        security_info: DWORD,
        psid_owner: PSID,
        psid_group: PSID,
        p_dacl: PACL,
        p_sacl: PACL,
    ) -> DWORD;
}

fn to_wide_nul(s: &str) -> Vec<u16> {
    OsStr::new(s)
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

fn path_to_wide_nul(p: &Path) -> Vec<u16> {
    p.as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect()
}

/// 探测当前 Windows 环境的 Job Object 与 AppContainer 可用性。
pub(crate) fn probe_windows_sandbox() -> (bool, bool) {
    let job_ok = unsafe {
        let h = CreateJobObjectW(null_mut(), null());
        if h.is_null() {
            false
        } else {
            let mut info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
            info.basic_limit_information.limit_flags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
            let ok = SetInformationJobObject(
                h,
                JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
                std::ptr::from_ref(&info).cast(),
                size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as DWORD,
            ) != 0;
            CloseHandle(h);
            ok
        }
    };

    if std::env::var_os("ZPF_WINDOWS_APPCONTAINER")
        .is_some_and(|v| v == "0" || v.eq_ignore_ascii_case("false"))
    {
        return (job_ok, false);
    }

    let probe_name = format!("zpf.sbx.probe.{}", std::process::id());
    let w_name = to_wide_nul(&probe_name);
    let w_disp = to_wide_nul("ZPF Probe AppContainer");
    let appcontainer_ok = unsafe {
        let mut sid: PSID = null_mut();
        let hr = CreateAppContainerProfile(
            w_name.as_ptr(),
            w_disp.as_ptr(),
            w_disp.as_ptr(),
            null_mut(),
            0,
            &mut sid,
        );
        if hr == 0 {
            if !sid.is_null() {
                FreeSid(sid);
            }
            let _ = DeleteAppContainerProfile(w_name.as_ptr());
            true
        } else if hr == HRESULT_ALREADY_EXISTS {
            let hr2 = DeriveAppContainerSidFromAppContainerName(w_name.as_ptr(), &mut sid);
            if !sid.is_null() {
                FreeSid(sid);
            }
            // 尽力清理历史残留的探测 Profile，避免长期堆积。
            let _ = DeleteAppContainerProfile(w_name.as_ptr());
            hr2 == 0
        } else {
            false
        }
    };

    (job_ok, appcontainer_ok)
}

/// 受管 Win32 Job Object 句柄：随 `SandboxedChild` 存活，确保进程数、内存、CPU 上限与进程树强杀生效。
#[derive(Debug)]
pub(crate) struct WindowsJobGuard {
    handle: HANDLE,
}
unsafe impl Send for WindowsJobGuard {}
unsafe impl Sync for WindowsJobGuard {}

impl WindowsJobGuard {
    /// 强制终止绑定到该 Job Object 的整棵进程树（含所有孙子进程）。
    pub(crate) fn terminate(&self) -> std::io::Result<()> {
        if self.handle.is_null() {
            return Ok(());
        }
        // SAFETY: `self.handle` 为 `WindowsJobGuard` 持有的有效 Job Object 句柄。
        let ok = unsafe { TerminateJobObject(self.handle, 1) };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }
}

impl Drop for WindowsJobGuard {
    fn drop(&mut self) {
        if !self.handle.is_null() {
            unsafe {
                CloseHandle(self.handle);
            }
        }
    }
}

fn attach_child_to_job_object(
    plan: &WindowsSandboxPlan,
    child_handle: RawHandle,
    strict_mode: bool,
) -> Result<WindowsJobGuard, SandboxError> {
    if child_handle.is_null() {
        return Err(SandboxError::Platform(
            "子进程句柄为空，无法绑定 Windows Job Object".to_string(),
        ));
    }
    let job = unsafe { CreateJobObjectW(null_mut(), null()) };
    if job.is_null() {
        return Err(SandboxError::Platform(format!(
            "CreateJobObjectW 失败 (err={})",
            unsafe { GetLastError() }
        )));
    }
    let guard = WindowsJobGuard { handle: job };

    let mut ext = JOBOBJECT_EXTENDED_LIMIT_INFORMATION::default();
    let mut flags = JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
    if plan.job_kill_on_close {
        flags |= JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    }
    if let Some(limit) = plan.job_active_process_limit {
        flags |= JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
        ext.basic_limit_information.active_process_limit = limit;
    }
    if let Some(mem_bytes) = plan.job_memory_limit {
        flags |= JOB_OBJECT_LIMIT_JOB_MEMORY;
        ext.job_memory_limit = mem_bytes;
    }
    if let Some(cpu_100ns) = plan.job_cpu_time_limit_100ns {
        flags |= JOB_OBJECT_LIMIT_JOB_TIME;
        ext.basic_limit_information.per_job_user_time_limit = cpu_100ns;
    }
    ext.basic_limit_information.limit_flags = flags;

    let ok_ext = unsafe {
        SetInformationJobObject(
            guard.handle,
            JOB_OBJECT_EXTENDED_LIMIT_INFORMATION_CLASS,
            std::ptr::from_ref(&ext).cast(),
            size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as DWORD,
        )
    };
    if ok_ext == 0 {
        return Err(SandboxError::Platform(format!(
            "SetInformationJobObject(ExtendedLimit) 失败 (err={})",
            unsafe { GetLastError() }
        )));
    }

    if plan.job_ui_restrictions != 0 {
        let ui = JOBOBJECT_BASIC_UI_RESTRICTIONS {
            ui_restrictions_class: plan.job_ui_restrictions,
        };
        let ok_ui = unsafe {
            SetInformationJobObject(
                guard.handle,
                JOB_OBJECT_BASIC_UI_RESTRICTIONS_CLASS,
                std::ptr::from_ref(&ui).cast(),
                size_of::<JOBOBJECT_BASIC_UI_RESTRICTIONS>() as DWORD,
            )
        };
        if ok_ui == 0 {
            let err = unsafe { GetLastError() };
            if strict_mode {
                return Err(SandboxError::Platform(format!(
                    "SetInformationJobObject(BasicUIRestrictions) 失败 (err={err})"
                )));
            }
            tracing::warn!(
                target: "zpf_sandbox",
                "SetInformationJobObject(BasicUIRestrictions) 失败 (err={err})，已记录并继续"
            );
        }
    }

    let assigned = unsafe { AssignProcessToJobObject(guard.handle, child_handle.cast()) };
    if assigned == 0 {
        return Err(SandboxError::Platform(format!(
            "AssignProcessToJobObject 失败 (err={})",
            unsafe { GetLastError() }
        )));
    }

    Ok(guard)
}

/// 跨线程引用计数托管的 Win32 进程句柄，避免 `wait()` Future 被取消并 `Drop` 后提前 `CloseHandle` 引发 UAF/UB。
struct OwnedProcessHandle(HANDLE);

// SAFETY: Win32 进程句柄可安全跨线程共享，`Arc<OwnedProcessHandle>` 保证在全部等待线程退出后才关闭句柄。
unsafe impl Send for OwnedProcessHandle {}
unsafe impl Sync for OwnedProcessHandle {}

impl OwnedProcessHandle {
    fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedProcessHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: 仅在最后一个 `Arc` 引用释放时调用一次 `CloseHandle`。
            unsafe {
                CloseHandle(self.0);
            }
            self.0 = null_mut();
        }
    }
}

pub(crate) struct WindowsSpawnedProcess {
    pid: u32,
    handle: Arc<OwnedProcessHandle>,
}

impl WindowsSpawnedProcess {
    fn new(pid: u32, raw_handle: HANDLE) -> Self {
        Self {
            pid,
            handle: Arc::new(OwnedProcessHandle(raw_handle)),
        }
    }

    pub(crate) fn id(&self) -> u32 {
        self.pid
    }

    pub(crate) async fn wait(&mut self) -> std::io::Result<u32> {
        let handle = Arc::clone(&self.handle);
        tokio::task::spawn_blocking(move || {
            let h = handle.raw();
            let wait_rc = unsafe { WaitForSingleObject(h, INFINITE) };
            if wait_rc != WAIT_OBJECT_0 {
                return Err(std::io::Error::last_os_error());
            }
            let mut code: DWORD = 0;
            if unsafe { GetExitCodeProcess(h, &mut code) } == 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(code)
        })
        .await
        .map_err(std::io::Error::other)?
    }

    pub(crate) fn start_kill(&mut self) -> std::io::Result<()> {
        let h = self.handle.raw();
        if h.is_null() {
            return Ok(());
        }
        let ok = unsafe { TerminateProcess(h, 1) };
        if ok == 0 {
            if unsafe { WaitForSingleObject(h, 0) } == WAIT_OBJECT_0 {
                return Ok(());
            }
            return Err(std::io::Error::last_os_error());
        }
        Ok(())
    }

    pub(crate) fn try_wait(&mut self) -> std::io::Result<Option<u32>> {
        let h = self.handle.raw();
        if h.is_null() {
            return Ok(Some(0));
        }
        match unsafe { WaitForSingleObject(h, 0) } {
            WAIT_OBJECT_0 => {
                let mut code: DWORD = 0;
                if unsafe { GetExitCodeProcess(h, &mut code) } == 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(Some(code))
            }
            WAIT_TIMEOUT => Ok(None),
            _ => Err(std::io::Error::last_os_error()),
        }
    }
}

pub(crate) struct WindowsSpawnedIo {
    pub process: WindowsSpawnedProcess,
    pub stdin: Option<NamedPipeServer>,
    pub stdout: Option<NamedPipeServer>,
    pub stderr: Option<NamedPipeServer>,
    pub job_guard: Option<WindowsJobGuard>,
}

struct OwnedWinHandle(HANDLE);

// SAFETY: Win32 独占内核句柄（线程/文件句柄）可安全跨线程转移所有权，析构时仅调用一次 `CloseHandle`。
unsafe impl Send for OwnedWinHandle {}

impl OwnedWinHandle {
    fn owned(handle: HANDLE) -> Self {
        Self(handle)
    }

    fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedWinHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe {
                CloseHandle(self.0);
            }
            self.0 = null_mut();
        }
    }
}

struct ProcThreadAttrList {
    buf: Vec<u64>,
    initialized: bool,
}

impl ProcThreadAttrList {
    fn new(attr_count: DWORD) -> Result<Self, SandboxError> {
        let mut size: usize = 0;
        unsafe {
            InitializeProcThreadAttributeList(null_mut(), attr_count, 0, &mut size);
        }
        let err = unsafe { GetLastError() };
        if size == 0 || err != ERROR_INSUFFICIENT_BUFFER {
            return Err(SandboxError::Platform(format!(
                "InitializeProcThreadAttributeList 查询尺寸失败 (err={err})"
            )));
        }
        let words = size.div_ceil(size_of::<u64>());
        let mut buf = vec![0u64; words];
        let ok = unsafe {
            InitializeProcThreadAttributeList(buf.as_mut_ptr().cast(), attr_count, 0, &mut size)
        };
        if ok == 0 {
            return Err(SandboxError::Platform(format!(
                "InitializeProcThreadAttributeList 初始化失败 (err={})",
                unsafe { GetLastError() }
            )));
        }
        Ok(Self {
            buf,
            initialized: true,
        })
    }

    fn as_mut_ptr(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.buf.as_mut_ptr().cast()
    }

    unsafe fn update(
        &mut self,
        attribute: usize,
        value: *const c_void,
        size: usize,
    ) -> Result<(), SandboxError> {
        let ok = UpdateProcThreadAttribute(
            self.as_mut_ptr(),
            0,
            attribute,
            value,
            size,
            null_mut(),
            null_mut(),
        );
        if ok == 0 {
            return Err(SandboxError::Platform(format!(
                "UpdateProcThreadAttribute({attribute:#x}) 失败 (err={})",
                GetLastError()
            )));
        }
        Ok(())
    }
}

impl Drop for ProcThreadAttrList {
    fn drop(&mut self) {
        if self.initialized {
            unsafe {
                DeleteProcThreadAttributeList(self.as_mut_ptr());
            }
            self.initialized = false;
        }
    }
}

struct WindowsAppContainerContext {
    plan: WindowsSandboxPlan,
    app_sid: PSID,
    cap_sids: Vec<PSID>,
    cap_attrs: Vec<SID_AND_ATTRIBUTES>,
}
unsafe impl Send for WindowsAppContainerContext {}
unsafe impl Sync for WindowsAppContainerContext {}

impl Drop for WindowsAppContainerContext {
    fn drop(&mut self) {
        unsafe {
            if !self.app_sid.is_null() {
                FreeSid(self.app_sid);
            }
            for sid in self.cap_sids.drain(..) {
                if !sid.is_null() {
                    LocalFree(sid);
                }
            }
        }
    }
}

fn create_stdio_pipe(for_stdin: bool) -> Result<(NamedPipeServer, OwnedWinHandle), SandboxError> {
    let seq = NEXT_STDIO_PIPE_SEQ.fetch_add(1, Ordering::Relaxed);
    let pipe_name = format!(r"\\.\pipe\zpf-sbx-stdio-{}-{seq}", std::process::id());
    let mut opts = ServerOptions::new();
    opts.first_pipe_instance(true)
        .max_instances(1)
        .reject_remote_clients(true);
    if for_stdin {
        opts.access_inbound(false).access_outbound(true);
    } else {
        opts.access_inbound(true).access_outbound(false);
    }
    let server = opts
        .create(&pipe_name)
        .map_err(|e| SandboxError::Platform(format!("创建 stdio 命名管道失败: {e}")))?;

    let w_name = to_wide_nul(&pipe_name);
    let sa = SECURITY_ATTRIBUTES {
        n_length: size_of::<SECURITY_ATTRIBUTES>() as DWORD,
        lp_security_descriptor: null_mut(),
        b_inherit_handle: 1,
    };
    let access = if for_stdin {
        GENERIC_READ_MASK
    } else {
        GENERIC_WRITE_MASK
    };
    let client = unsafe {
        CreateFileW(
            w_name.as_ptr(),
            access,
            0,
            &sa,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        )
    };
    if client == INVALID_HANDLE_VALUE || client.is_null() {
        return Err(SandboxError::Platform(format!(
            "打开 stdio 管道客户端句柄失败 (err={})",
            unsafe { GetLastError() }
        )));
    }
    Ok((server, OwnedWinHandle::owned(client)))
}

fn open_nul_inheritable(access: DWORD) -> Result<OwnedWinHandle, SandboxError> {
    let w_nul = to_wide_nul("NUL");
    let sa = SECURITY_ATTRIBUTES {
        n_length: size_of::<SECURITY_ATTRIBUTES>() as DWORD,
        lp_security_descriptor: null_mut(),
        b_inherit_handle: 1,
    };
    let h = unsafe {
        CreateFileW(
            w_nul.as_ptr(),
            access,
            FILE_SHARE_READ_WRITE,
            &sa,
            OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL,
            null_mut(),
        )
    };
    if h == INVALID_HANDLE_VALUE || h.is_null() {
        return Err(SandboxError::Platform(format!(
            "打开 NUL 句柄失败 (err={})",
            unsafe { GetLastError() }
        )));
    }
    Ok(OwnedWinHandle::owned(h))
}

fn prepare_std_handle(
    mode: StdioMode,
    for_stdin: bool,
    std_id: DWORD,
) -> Result<(Option<NamedPipeServer>, OwnedWinHandle), SandboxError> {
    match mode {
        StdioMode::Piped => {
            let (srv, h) = create_stdio_pipe(for_stdin)?;
            Ok((Some(srv), h))
        }
        StdioMode::Null => {
            let access = if for_stdin {
                GENERIC_READ_MASK
            } else {
                GENERIC_WRITE_MASK
            };
            Ok((None, open_nul_inheritable(access)?))
        }
        StdioMode::Inherit => {
            let h = unsafe { GetStdHandle(std_id) };
            if h.is_null() || h == INVALID_HANDLE_VALUE {
                let access = if for_stdin {
                    GENERIC_READ_MASK
                } else {
                    GENERIC_WRITE_MASK
                };
                Ok((None, open_nul_inheritable(access)?))
            } else {
                // 通过 DuplicateHandle 生成独立且显式可继承（bInheritHandle = 1）的副本，
                // 避免原标准句柄不可继承或与其它标准流指向同一句柄导致 PROC_THREAD_ATTRIBUTE_HANDLE_LIST 失败。
                let cur = unsafe { GetCurrentProcess() };
                let mut dup: HANDLE = null_mut();
                let ok =
                    unsafe { DuplicateHandle(cur, h, cur, &mut dup, 0, 1, DUPLICATE_SAME_ACCESS) };
                if ok == 0 || dup.is_null() || dup == INVALID_HANDLE_VALUE {
                    return Err(SandboxError::Platform(format!(
                        "DuplicateHandle(std_id={std_id}) 复制可继承标准流句柄失败 (err={})",
                        unsafe { GetLastError() }
                    )));
                }
                Ok((None, OwnedWinHandle::owned(dup)))
            }
        }
    }
}

/// 构造传给 `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` 的句柄列表：过滤空/无效句柄并按指针值去重。
fn dedup_inherit_handles(candidates: &[HANDLE]) -> Vec<HANDLE> {
    let mut unique = Vec::with_capacity(candidates.len());
    for &h in candidates {
        if !h.is_null() && h != INVALID_HANDLE_VALUE && !unique.contains(&h) {
            unique.push(h);
        }
    }
    unique
}

fn append_windows_arg(cmdline: &mut Vec<u16>, arg: &OsStr) {
    let units: Vec<u16> = arg.encode_wide().collect();
    let needs_quote = units.is_empty()
        || units
            .iter()
            .any(|&u| u == b' ' as u16 || u == b'\t' as u16 || u == b'"' as u16);
    if !needs_quote {
        cmdline.extend_from_slice(&units);
        return;
    }
    cmdline.push(b'"' as u16);
    let mut backslashes: usize = 0;
    for &u in &units {
        if u == b'\\' as u16 {
            backslashes += 1;
        } else if u == b'"' as u16 {
            for _ in 0..(backslashes * 2 + 1) {
                cmdline.push(b'\\' as u16);
            }
            cmdline.push(b'"' as u16);
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                cmdline.push(b'\\' as u16);
            }
            backslashes = 0;
            cmdline.push(u);
        }
    }
    for _ in 0..(backslashes * 2) {
        cmdline.push(b'\\' as u16);
    }
    cmdline.push(b'"' as u16);
}

fn build_windows_cmdline(program: &Path, args: &[OsString]) -> Vec<u16> {
    let mut cmdline = Vec::new();
    append_windows_arg(&mut cmdline, program.as_os_str());
    for arg in args {
        cmdline.push(b' ' as u16);
        append_windows_arg(&mut cmdline, arg.as_os_str());
    }
    cmdline.push(0);
    cmdline
}

fn build_windows_env_block(envs: &[(String, OsString)]) -> Vec<u16> {
    let mut sorted: Vec<(&str, &OsStr)> = envs
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_os_str()))
        .collect();
    sorted.sort_by(|a, b| a.0.to_ascii_uppercase().cmp(&b.0.to_ascii_uppercase()));
    let mut block = Vec::new();
    for (k, v) in sorted {
        block.extend(k.encode_utf16());
        block.push(b'=' as u16);
        block.extend(v.encode_wide());
        block.push(0);
    }
    if block.is_empty() {
        block.push(0);
    }
    block.push(0);
    block
}

fn strip_verbatim_drive_prefix(path: &Path) -> Vec<u16> {
    let units: Vec<u16> = path.as_os_str().encode_wide().collect();
    let slice = if units.len() >= 6
        && units[0] == b'\\' as u16
        && units[1] == b'\\' as u16
        && units[2] == b'?' as u16
        && units[3] == b'\\' as u16
        && units[5] == b':' as u16
    {
        &units[4..]
    } else {
        &units[..]
    };
    let mut out = Vec::with_capacity(slice.len() + 1);
    out.extend_from_slice(slice);
    out.push(0);
    out
}

fn prepare_appcontainer_context(
    subject: &str,
    program_paths: &[PathBuf],
    profile: &SandboxProfile,
) -> Result<WindowsAppContainerContext, SandboxError> {
    let plan = generate_windows_sandbox_plan(subject, program_paths, profile)?;
    let w_name = to_wide_nul(&plan.container_name);
    let w_disp = to_wide_nul(&plan.display_name);

    let mut app_sid: PSID = null_mut();
    let hr = unsafe {
        CreateAppContainerProfile(
            w_name.as_ptr(),
            w_disp.as_ptr(),
            w_disp.as_ptr(),
            null_mut(),
            0,
            &mut app_sid,
        )
    };
    if hr != 0 {
        if hr == HRESULT_ALREADY_EXISTS {
            let hr2 =
                unsafe { DeriveAppContainerSidFromAppContainerName(w_name.as_ptr(), &mut app_sid) };
            if hr2 != 0 || app_sid.is_null() {
                return Err(SandboxError::Platform(format!(
                    "DeriveAppContainerSidFromAppContainerName 失败 (hr={hr2:#x})"
                )));
            }
        } else {
            return Err(SandboxError::Platform(format!(
                "CreateAppContainerProfile 失败 (hr={hr:#x})"
            )));
        }
    }

    let mut ctx = WindowsAppContainerContext {
        plan,
        app_sid,
        cap_sids: Vec::new(),
        cap_attrs: Vec::new(),
    };

    for sid_str in &ctx.plan.capability_sids {
        let w_sid = to_wide_nul(sid_str);
        let mut cap_psid: PSID = null_mut();
        let ok = unsafe { ConvertStringSidToSidW(w_sid.as_ptr(), &mut cap_psid) };
        if ok == 0 || cap_psid.is_null() {
            return Err(SandboxError::Platform(format!(
                "ConvertStringSidToSidW({sid_str}) 失败 (err={})",
                unsafe { GetLastError() }
            )));
        }
        ctx.cap_sids.push(cap_psid);
        ctx.cap_attrs.push(SID_AND_ATTRIBUTES {
            sid: cap_psid,
            attributes: SE_GROUP_ENABLED,
        });
    }

    for rule in &ctx.plan.dacl_rules {
        if !rule.path.exists() {
            continue;
        }
        let is_dir = rule.path.is_dir();
        let (mask, inherit) = match rule.access {
            WindowsDaclAccess::ReadExecute => (
                GENERIC_READ_EXECUTE_MASK,
                if is_dir {
                    OBJECT_AND_CONTAINER_INHERIT
                } else {
                    NO_INHERITANCE
                },
            ),
            WindowsDaclAccess::ReadWriteModify => (
                GENERIC_ALL_MASK,
                if is_dir {
                    OBJECT_AND_CONTAINER_INHERIT
                } else {
                    NO_INHERITANCE
                },
            ),
        };
        if let Err(e) = grant_sid_on_file_path(&rule.path, ctx.app_sid, mask, inherit) {
            if rule.access == WindowsDaclAccess::ReadWriteModify {
                return Err(e);
            }
            tracing::debug!(
                target: "zpf_sandbox",
                path = %rule.path.display(),
                error = %e,
                "跳过只读路径 DACL 授予失败（系统目录可能已具备默认读权或不可修改）"
            );
        }
    }

    Ok(ctx)
}

fn grant_sid_on_file_path(
    path: &Path,
    sid: PSID,
    access_mask: DWORD,
    inheritance: DWORD,
) -> Result<(), SandboxError> {
    let mut w_path = path_to_wide_nul(path);
    let mut old_dacl: PACL = null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();

    let get_rc = unsafe {
        GetNamedSecurityInfoW(
            w_path.as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            &mut old_dacl,
            null_mut(),
            &mut sd,
        )
    };
    if get_rc != ERROR_SUCCESS {
        return Err(SandboxError::Platform(format!(
            "GetNamedSecurityInfoW(`{}`) 失败: {get_rc}",
            path.display()
        )));
    }

    let ea = EXPLICIT_ACCESS_W {
        grf_access_permissions: access_mask,
        grf_access_mode: GRANT_ACCESS,
        grf_inheritance: inheritance,
        trustee: TRUSTEE_W {
            p_multiple_trustee: null_mut(),
            multiple_trustee_operation: 0,
            trustee_form: TRUSTEE_IS_SID,
            trustee_type: TRUSTEE_IS_UNKNOWN,
            ptstr_name: sid.cast(),
        },
    };

    let mut new_dacl: PACL = null_mut();
    let acl_rc = unsafe { SetEntriesInAclW(1, &ea, old_dacl, &mut new_dacl) };
    if acl_rc != ERROR_SUCCESS {
        unsafe {
            if !sd.is_null() {
                LocalFree(sd);
            }
        }
        return Err(SandboxError::Platform(format!(
            "SetEntriesInAclW(`{}`) 失败: {acl_rc}",
            path.display()
        )));
    }

    let set_rc = unsafe {
        SetNamedSecurityInfoW(
            w_path.as_mut_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            new_dacl,
            null_mut(),
        )
    };
    unsafe {
        if !new_dacl.is_null() {
            LocalFree(new_dacl);
        }
        if !sd.is_null() {
            LocalFree(sd);
        }
    }
    if set_rc != ERROR_SUCCESS {
        return Err(SandboxError::Platform(format!(
            "SetNamedSecurityInfoW(`{}`) 失败: {set_rc}",
            path.display()
        )));
    }
    Ok(())
}

fn grant_sid_on_kernel_handle(
    handle: HANDLE,
    sid: PSID,
    access_mask: DWORD,
) -> Result<(), SandboxError> {
    let mut old_dacl: PACL = null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = null_mut();
    let get_rc = unsafe {
        GetSecurityInfo(
            handle,
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            &mut old_dacl,
            null_mut(),
            &mut sd,
        )
    };
    if get_rc != ERROR_SUCCESS {
        return Err(SandboxError::Platform(format!(
            "GetSecurityInfo(kernel_handle) 失败: {get_rc}"
        )));
    }
    let ea = EXPLICIT_ACCESS_W {
        grf_access_permissions: access_mask,
        grf_access_mode: GRANT_ACCESS,
        grf_inheritance: NO_INHERITANCE,
        trustee: TRUSTEE_W {
            p_multiple_trustee: null_mut(),
            multiple_trustee_operation: 0,
            trustee_form: TRUSTEE_IS_SID,
            trustee_type: TRUSTEE_IS_UNKNOWN,
            ptstr_name: sid.cast(),
        },
    };
    let mut new_dacl: PACL = null_mut();
    let acl_rc = unsafe { SetEntriesInAclW(1, &ea, old_dacl, &mut new_dacl) };
    if acl_rc != ERROR_SUCCESS {
        unsafe {
            if !sd.is_null() {
                LocalFree(sd);
            }
        }
        return Err(SandboxError::Platform(format!(
            "SetEntriesInAclW(kernel_handle) 失败: {acl_rc}"
        )));
    }
    let set_rc = unsafe {
        SetSecurityInfo(
            handle,
            SE_KERNEL_OBJECT,
            DACL_SECURITY_INFORMATION,
            null_mut(),
            null_mut(),
            new_dacl,
            null_mut(),
        )
    };
    unsafe {
        if !new_dacl.is_null() {
            LocalFree(new_dacl);
        }
        if !sd.is_null() {
            LocalFree(sd);
        }
    }
    if set_rc != ERROR_SUCCESS {
        return Err(SandboxError::Platform(format!(
            "SetSecurityInfo(kernel_handle) 失败: {set_rc}"
        )));
    }
    Ok(())
}

struct WindowsSpawnParams<'a> {
    program: &'a Path,
    args: &'a [OsString],
    envs: &'a [(String, OsString)],
    current_dir: Option<&'a Path>,
    stdin_mode: StdioMode,
    stdout_mode: StdioMode,
    stderr_mode: StdioMode,
    strict_mode: bool,
}

/// 统一以 `CREATE_SUSPENDED` 启动受限 Win32 子进程（同时支持 AppContainer+Job 与 Job-only 路径）。
///
/// 关键时序保证：
/// 1. 在 `CREATE_PROCESS_LOCK` 保护下创建去重且显式可继承的 stdio 句柄列表并调用 `CreateProcessW(..., CREATE_SUSPENDED)`；
/// 2. 释放锁后立即将挂起子进程绑定至 Job Object（彻底消除绑定前的逃逸 TOCTOU 窗口）；
/// 3. 在 `ResumeThread` 之前对命名管道执行 `connect().await`（此时子进程挂起且必然持有客户端句柄，消除短命进程退出的 `ERROR_NO_DATA` 竞态）；
/// 4. 全部就绪后再 `ResumeThread` 恢复执行。
async fn spawn_suspended_win32_process(
    params: &WindowsSpawnParams<'_>,
    mut appcontainer: Option<&mut WindowsAppContainerContext>,
    job_plan: Option<&WindowsSandboxPlan>,
) -> Result<WindowsSpawnedIo, SandboxError> {
    let (mut process, thread_guard, stdin_server, stdout_server, stderr_server, job_guard) = {
        let w_app = path_to_wide_nul(params.program);
        let mut w_cmdline = build_windows_cmdline(params.program, params.args);
        let w_env = build_windows_env_block(params.envs);
        let w_cwd_buf = params.current_dir.map(strip_verbatim_drive_prefix);
        let w_cwd_ptr = w_cwd_buf.as_ref().map_or(null(), |v| v.as_ptr());

        let sec_caps = appcontainer
            .as_deref_mut()
            .map(|ctx| SECURITY_CAPABILITIES {
                app_container_sid: ctx.app_sid,
                capabilities: if ctx.cap_attrs.is_empty() {
                    null_mut()
                } else {
                    ctx.cap_attrs.as_mut_ptr()
                },
                capability_count: ctx.cap_attrs.len() as DWORD,
                reserved: 0,
            });

        let (stdin_server, stdout_server, stderr_server, pi) = {
            let _lock = CREATE_PROCESS_LOCK
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());

            let (stdin_server, child_stdin) =
                prepare_std_handle(params.stdin_mode, true, STD_INPUT_HANDLE)?;
            let (stdout_server, child_stdout) =
                prepare_std_handle(params.stdout_mode, false, STD_OUTPUT_HANDLE)?;
            let (stderr_server, child_stderr) =
                prepare_std_handle(params.stderr_mode, false, STD_ERROR_HANDLE)?;

            let inherit_handles =
                dedup_inherit_handles(&[child_stdin.raw(), child_stdout.raw(), child_stderr.raw()]);

            let attr_count =
                DWORD::from(sec_caps.is_some()) + DWORD::from(!inherit_handles.is_empty());
            let mut attr_list = ProcThreadAttrList::new(attr_count)?;
            if let Some(ref caps) = sec_caps {
                unsafe {
                    attr_list.update(
                        PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES,
                        std::ptr::from_ref(caps).cast(),
                        size_of::<SECURITY_CAPABILITIES>(),
                    )?;
                }
            }
            if !inherit_handles.is_empty() {
                unsafe {
                    attr_list.update(
                        PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
                        inherit_handles.as_ptr().cast(),
                        size_of_val(inherit_handles.as_slice()),
                    )?;
                }
            }

            let si = STARTUPINFOW {
                cb: size_of::<STARTUPINFOEXW>() as DWORD,
                lp_reserved: null_mut(),
                lp_desktop: null_mut(),
                lp_title: null_mut(),
                dw_x: 0,
                dw_y: 0,
                dw_x_size: 0,
                dw_y_size: 0,
                dw_x_count_chars: 0,
                dw_y_count_chars: 0,
                dw_fill_attribute: 0,
                dw_flags: STARTF_USESTDHANDLES,
                w_show_window: 0,
                cb_reserved2: 0,
                lp_reserved2: null_mut(),
                h_std_input: child_stdin.raw(),
                h_std_output: child_stdout.raw(),
                h_std_error: child_stderr.raw(),
            };
            let si_ex = STARTUPINFOEXW {
                startup_info: si,
                lp_attribute_list: attr_list.as_mut_ptr(),
            };
            let mut pi = PROCESS_INFORMATION {
                h_process: null_mut(),
                h_thread: null_mut(),
                dw_process_id: 0,
                dw_thread_id: 0,
            };

            let flags = EXTENDED_STARTUPINFO_PRESENT
                | CREATE_UNICODE_ENVIRONMENT
                | CREATE_NO_WINDOW
                | CREATE_SUSPENDED;
            let ok = unsafe {
                CreateProcessW(
                    w_app.as_ptr(),
                    w_cmdline.as_mut_ptr(),
                    null(),
                    null(),
                    1,
                    flags,
                    w_env.as_ptr().cast(),
                    w_cwd_ptr,
                    std::ptr::from_ref(&si_ex).cast(),
                    &mut pi,
                )
            };
            if ok == 0 {
                let mode_tag = if sec_caps.is_some() {
                    "AppContainer"
                } else {
                    "JobObject"
                };
                return Err(SandboxError::Platform(format!(
                    "CreateProcessW(`{}` {mode_tag}) 失败 (err={})",
                    params.program.display(),
                    unsafe { GetLastError() }
                )));
            }
            (stdin_server, stdout_server, stderr_server, pi)
        };

        let thread_guard = OwnedWinHandle::owned(pi.h_thread);
        let mut process = WindowsSpawnedProcess::new(pi.dw_process_id, pi.h_process);

        let job_guard = if let Some(plan) = job_plan {
            match attach_child_to_job_object(plan, pi.h_process.cast(), params.strict_mode) {
                Ok(g) => Some(g),
                Err(e) => {
                    let _ = process.start_kill();
                    return Err(e);
                }
            }
        } else {
            None
        };

        (
            process,
            thread_guard,
            stdin_server,
            stdout_server,
            stderr_server,
            job_guard,
        )
    };

    // 必须在 ResumeThread 之前完成命名管道 connect()：此时子进程处于挂起态且必然持有客户端句柄，
    // ConnectNamedPipe 会立即就绪，彻底消除短命子进程提前退出引发的 ERROR_NO_DATA (232) 竞态。
    if let Some(ref srv) = stdin_server {
        srv.connect().await.map_err(|e| {
            let _ = process.start_kill();
            SandboxError::Platform(format!("连接 stdin 命名管道失败: {e}"))
        })?;
    }
    if let Some(ref srv) = stdout_server {
        srv.connect().await.map_err(|e| {
            let _ = process.start_kill();
            SandboxError::Platform(format!("连接 stdout 命名管道失败: {e}"))
        })?;
    }
    if let Some(ref srv) = stderr_server {
        srv.connect().await.map_err(|e| {
            let _ = process.start_kill();
            SandboxError::Platform(format!("连接 stderr 命名管道失败: {e}"))
        })?;
    }

    let resumed = unsafe { ResumeThread(thread_guard.raw()) };
    drop(thread_guard);
    if resumed == u32::MAX {
        let err = unsafe { GetLastError() };
        let _ = process.start_kill();
        return Err(SandboxError::Platform(format!(
            "ResumeThread 失败 (err={err})"
        )));
    }

    Ok(WindowsSpawnedIo {
        process,
        stdin: stdin_server,
        stdout: stdout_server,
        stderr: stderr_server,
        job_guard,
    })
}

fn to_stdio(mode: StdioMode) -> Stdio {
    match mode {
        StdioMode::Piped => Stdio::piped(),
        StdioMode::Null => Stdio::null(),
        StdioMode::Inherit => Stdio::inherit(),
    }
}

/// 在 Windows 上启动受限子进程（优先 AppContainer + Job Object；能力降级时回退挂起态绑定 Job Object 或纯环境隔离）。
pub(crate) async fn spawn_windows(
    command: &SandboxCommand,
    primary_program: &Path,
    program_paths: &[PathBuf],
    profile: &SandboxProfile,
    subject: &str,
    apply_os_sandbox: bool,
    audit_warning: Option<String>,
) -> Result<SandboxedChild, SandboxError> {
    let caps = supports();
    let envs = resolve_effective_env(profile, command, |k| std::env::var_os(k))?;
    let strict_mode =
        profile.mode == SandboxMode::Strict || profile.fallback == SandboxFallbackPolicy::Deny;

    if apply_os_sandbox && caps.windows_appcontainer_available {
        let mut ctx = prepare_appcontainer_context(subject, program_paths, profile)?;
        for &raw_h in &command.windows_grant_handles {
            grant_sid_on_kernel_handle(raw_h as HANDLE, ctx.app_sid, GENERIC_READ_WRITE_MASK)?;
        }
        let spawn_params = WindowsSpawnParams {
            program: primary_program,
            args: &command.args,
            envs: &envs,
            current_dir: profile.working_dir.as_deref(),
            stdin_mode: command.stdin,
            stdout_mode: command.stdout,
            stderr_mode: command.stderr,
            strict_mode,
        };
        let attach_job_plan = caps.windows_job_available.then(|| ctx.plan.clone());
        let spawned =
            spawn_suspended_win32_process(&spawn_params, Some(&mut ctx), attach_job_plan.as_ref())
                .await?;
        return Ok(SandboxedChild::from_windows_appcontainer(
            spawned,
            profile.limits.kill_on_drop,
            true,
            audit_warning,
        ));
    }

    if apply_os_sandbox && caps.windows_job_available {
        // Job-only 回退路径同样采用 CREATE_SUSPENDED -> AssignProcessToJobObject -> connect() -> ResumeThread，
        // 彻底消除绑定前子进程逃逸 TOCTOU 窗口。
        let plan = generate_windows_sandbox_plan(subject, program_paths, profile)?;
        let spawn_params = WindowsSpawnParams {
            program: primary_program,
            args: &command.args,
            envs: &envs,
            current_dir: profile.working_dir.as_deref(),
            stdin_mode: command.stdin,
            stdout_mode: command.stdout,
            stderr_mode: command.stderr,
            strict_mode,
        };
        let spawned = spawn_suspended_win32_process(&spawn_params, None, Some(&plan)).await?;
        return Ok(SandboxedChild::from_windows_appcontainer(
            spawned,
            profile.limits.kill_on_drop,
            true,
            audit_warning,
        ));
    }

    let mut cmd = Command::new(primary_program);
    cmd.args(&command.args)
        .env_clear()
        .envs(envs)
        .stdin(to_stdio(command.stdin))
        .stdout(to_stdio(command.stdout))
        .stderr(to_stdio(command.stderr))
        .creation_flags(CREATE_NO_WINDOW)
        .kill_on_drop(profile.limits.kill_on_drop);
    if let Some(wd) = &profile.working_dir {
        cmd.current_dir(wd);
    }

    let child = cmd.spawn().map_err(|source| SandboxError::SpawnFailed {
        program: primary_program.to_path_buf(),
        source,
    })?;

    Ok(SandboxedChild::from_tokio(
        child,
        false,
        profile.limits.kill_on_drop,
        false,
        audit_warning,
        None,
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dedup_inherit_handles_filters_invalid_and_removes_duplicates() {
        let h1 = 0x10usize as HANDLE;
        let h2 = 0x20usize as HANDLE;
        let deduped = dedup_inherit_handles(&[null_mut(), h1, INVALID_HANDLE_VALUE, h2, h1]);
        assert_eq!(deduped, vec![h1, h2]);
    }
}
