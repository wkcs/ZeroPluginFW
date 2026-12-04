//! 跨平台读取进程的常驻内存（RSS）与线程数。
//!
//! - **Linux**：读 `/proc/<pid>/status` 的 `VmRSS`（kB）与 `Threads`；
//! - **macOS**：`ps -o rss= -p <pid>`（KiB）与 `ps -M -p <pid>`（每个线程一行，统计线程行数）；
//!   另外提供 [`read_via_proc_pidinfo`]（`libc::proc_pidinfo` 的 `PROC_PIDTASKINFO`）作为交叉校验。
//!
//! 测量总是由**另一个进程**对目标进程读取（目标进程在测量时处于空闲等待状态），避免读取动作本身扰动被测进程。

use std::io;
#[cfg(target_os = "macos")]
use std::process::Command;

/// 一次读取的结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ProcStats {
    /// 常驻内存，KiB
    pub rss_kib: u64,
    /// 线程数
    pub threads: u32,
}

/// 读取 `pid` 的常驻内存与线程数。目前支持 Linux 与 macOS。
pub fn read_process_stats(pid: u32) -> io::Result<ProcStats> {
    #[cfg(target_os = "linux")]
    {
        let text = std::fs::read_to_string(format!("/proc/{pid}/status"))?;
        parse_proc_status(&text).ok_or_else(|| invalid("无法解析 /proc/<pid>/status"))
    }
    #[cfg(target_os = "macos")]
    {
        let rss = run_ps(&["-o", "rss=", "-p", &pid.to_string()])?;
        let threads = run_ps(&["-M", "-p", &pid.to_string()])?;
        Ok(ProcStats {
            rss_kib: parse_ps_rss(&rss).ok_or_else(|| invalid("无法解析 ps -o rss= 的输出"))?,
            threads: parse_ps_threads(&threads, pid)
                .ok_or_else(|| invalid("无法解析 ps -M 的输出"))?,
        })
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = pid;
        Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "只支持 Linux 与 macOS",
        ))
    }
}

#[allow(dead_code)]
fn invalid(message: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.to_string())
}

#[cfg(target_os = "macos")]
fn run_ps(args: &[&str]) -> io::Result<String> {
    let output = Command::new("ps").args(args).output()?;
    if !output.status.success() {
        return Err(io::Error::other(format!(
            "ps {args:?} 失败: {}",
            output.status
        )));
    }
    Ok(String::from_utf8_lossy(&output.stdout).into_owned())
}

/// 解析 Linux `/proc/<pid>/status`：`VmRSS:  1234 kB` 与 `Threads:  5`。
pub fn parse_proc_status(text: &str) -> Option<ProcStats> {
    let field = |name: &str| -> Option<u64> {
        text.lines()
            .find_map(|line| line.strip_prefix(name))
            .and_then(|rest| rest.split_whitespace().next())
            .and_then(|value| value.parse().ok())
    };
    Some(ProcStats {
        rss_kib: field("VmRSS:")?,
        threads: u32::try_from(field("Threads:")?).ok()?,
    })
}

/// 解析 `ps -o rss= -p <pid>` 的输出（一个整数，KiB）。
pub fn parse_ps_rss(text: &str) -> Option<u64> {
    text.split_whitespace().next()?.parse().ok()
}

/// 解析 `ps -M -p <pid>` 的输出：第一行是表头，之后每个线程一行。
///
/// 第一条线程行以“用户名 PID”开头，其余线程行以 PID 开头（用户名留空），
/// 所以统计“前两个字段之一等于 pid”的行（避免命令行里的换行之类干扰）。
pub fn parse_ps_threads(text: &str, pid: u32) -> Option<u32> {
    let pid = pid.to_string();
    let mut lines = text.lines();
    lines.next()?; // 表头
    let count = lines
        .filter(|line| {
            let mut fields = line.split_whitespace();
            let first = fields.next();
            let second = fields.next();
            first == Some(pid.as_str()) || second == Some(pid.as_str())
        })
        .count();
    u32::try_from(count).ok().filter(|n| *n > 0)
}

/// macOS：用 `proc_pidinfo(PROC_PIDTASKINFO)` 读取，作为 `ps` 的交叉校验（不启动子进程）。
#[cfg(target_os = "macos")]
pub fn read_via_proc_pidinfo(pid: u32) -> io::Result<ProcStats> {
    let mut info: libc::proc_taskinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_taskinfo>() as libc::c_int;
    // SAFETY: `info` 是大小为 `size` 的有效可写缓冲；`proc_pidinfo` 只写入不超过 `size` 字节。
    let written = unsafe {
        libc::proc_pidinfo(
            pid as libc::c_int,
            libc::PROC_PIDTASKINFO,
            0,
            std::ptr::addr_of_mut!(info).cast::<libc::c_void>(),
            size,
        )
    };
    if written != size {
        return Err(io::Error::last_os_error());
    }
    Ok(ProcStats {
        rss_kib: info.pti_resident_size / 1024,
        threads: u32::try_from(info.pti_threadnum).unwrap_or(u32::MAX),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn 解析_linux_proc_status() {
        let text =
            "Name:\tfoo\nVmPeak:\t  999 kB\nVmRSS:\t   12345 kB\nThreads:\t7\nVoluntary:\t1\n";
        assert_eq!(
            parse_proc_status(text),
            Some(ProcStats {
                rss_kib: 12345,
                threads: 7
            })
        );
        assert_eq!(parse_proc_status("Name:\tfoo\n"), None);
    }

    #[test]
    fn 解析_macos_ps_输出() {
        assert_eq!(parse_ps_rss(" 29872\n"), Some(29872));
        assert_eq!(parse_ps_rss(""), None);
        let ps_m = "USER   PID   TT   %CPU STAT PRI     STIME     UTIME COMMAND\n\
                    nick 84862   ??    0.0 S    46T   0:00.93   0:00.60 Cursor Helper: pty-host\n\
                    \x20    84862         0.0 S    37T   0:00.24   0:00.46 \n\
                    \x20    84862         0.0 S    37T   0:00.00   0:00.00 \n";
        assert_eq!(parse_ps_threads(ps_m, 84862), Some(3));
        // 只有表头：没有这个进程
        assert_eq!(parse_ps_threads("USER PID\n", 1), None);
    }

    /// 真的读一次自己：线程数至少 1，常驻内存大于 0。
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    #[test]
    fn 能读取当前进程() {
        let stats = read_process_stats(std::process::id()).expect("读取自身失败");
        assert!(stats.threads >= 1, "{stats:?}");
        assert!(stats.rss_kib > 0, "{stats:?}");
    }

    /// macOS 上两种读取方式的线程数应当一致，常驻内存应当接近（读取时间点不同，允许小幅差异）。
    #[cfg(target_os = "macos")]
    #[test]
    fn macos_两种读取方式相互印证() {
        let pid = std::process::id();
        let ps = read_process_stats(pid).unwrap();
        let info = read_via_proc_pidinfo(pid).unwrap();
        assert_eq!(ps.threads, info.threads);
        let diff = ps.rss_kib.abs_diff(info.rss_kib);
        assert!(diff * 10 <= ps.rss_kib, "ps={ps:?} proc_pidinfo={info:?}");
    }
}
