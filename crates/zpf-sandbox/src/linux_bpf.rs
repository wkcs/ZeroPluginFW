//! Linux Seccomp Classic BPF 字节码生成器（跨平台可编译与单测，Linux 下送入 `seccomp` 系统调用）。

/// Linux Classic BPF 单条指令（对应 `struct sock_filter`）。
#[repr(C)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SockFilter {
    pub code: u16,
    pub jt: u8,
    pub jf: u8,
    pub k: u32,
}

const BPF_LD: u16 = 0x00;
const BPF_W: u16 = 0x00;
const BPF_ABS: u16 = 0x20;
const BPF_JMP: u16 = 0x05;
const BPF_JEQ: u16 = 0x10;
const BPF_JGE: u16 = 0x30;
const BPF_JSET: u16 = 0x40;
const BPF_K: u16 = 0x00;
const BPF_RET: u16 = 0x06;

pub const SECCOMP_RET_KILL_PROCESS: u32 = 0x8000_0000;
pub const SECCOMP_RET_ERRNO: u32 = 0x0005_0000;
pub const SECCOMP_RET_ALLOW: u32 = 0x7fff_0000;

/// 生成拦截 `execve`/`fork`/`clone`（放行 `CLONE_THREAD` 线程创建）与未授权 IPv4/IPv6 套接字的 cBPF 指令序列。
///
/// - `block_execve`：是否在过滤器中拦截 `execve`/`execveat`。
///   - `CurrentProcess` 自装模式（如 `zpf-plugin-host`）且禁止派生子进程时设为 `true`；
///   - `PreExec` 通用命令模式必须设为 `false`，避免拦住即将启动目标程序的那次 `execve`，
///     此时依靠 `block_fork_clone = true` 禁止派生子进程，并依靠 Landlock `EXECUTE` 白名单限定可执行程序。
/// - `block_fork_clone`：是否拦截 `fork`/`vfork`/`clone3`(返回 `ENOSYS` 让 pthread 回退)/无 `CLONE_THREAD` 的 `clone`。
/// - `block_inet_socket`：是否拦截 `socket(AF_INET|AF_INET6)`（放行 `AF_UNIX`，从而同时阻断 IPv4/IPv6 监听与 `bind`）。
#[allow(clippy::too_many_arguments)]
pub fn build_seccomp_bpf_program(
    expected_arch: u32,
    check_x32_bit: bool,
    block_execve: bool,
    block_fork_clone: bool,
    block_inet_socket: bool,
    sys_execve: u32,
    sys_execveat: u32,
    sys_fork: Option<u32>,
    sys_vfork: Option<u32>,
    sys_clone: u32,
    sys_clone3: u32,
    clone_thread_flag: u32,
    sys_socket: u32,
    af_inet: u32,
    af_inet6: u32,
    errno_eacces: u16,
    errno_enosys: u16,
) -> Vec<SockFilter> {
    let ret_eacces = SECCOMP_RET_ERRNO | u32::from(errno_eacces);
    let ret_enosys = SECCOMP_RET_ERRNO | u32::from(errno_enosys);

    let mut prog = Vec::with_capacity(32);

    // 1. 校验 seccomp_data.arch（offset = 4），防止 32 位兼容系统调用绕过编号表
    prog.push(SockFilter {
        code: BPF_LD | BPF_W | BPF_ABS,
        jt: 0,
        jf: 0,
        k: 4,
    });
    prog.push(SockFilter {
        code: BPF_JMP | BPF_JEQ | BPF_K,
        jt: 1,
        jf: 0,
        k: expected_arch,
    });
    prog.push(SockFilter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_KILL_PROCESS,
    });

    // 2. 加载 seccomp_data.nr（offset = 0）
    prog.push(SockFilter {
        code: BPF_LD | BPF_W | BPF_ABS,
        jt: 0,
        jf: 0,
        k: 0,
    });

    // x86_64 额外拦截 __X32_SYSCALL_BIT (0x4000_0000)
    if check_x32_bit {
        prog.push(SockFilter {
            code: BPF_JMP | BPF_JGE | BPF_K,
            jt: 0,
            jf: 1,
            k: 0x4000_0000,
        });
        prog.push(SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: ret_eacces,
        });
    }

    let push_deny_syscall = |prog: &mut Vec<SockFilter>, nr: u32, ret: u32| {
        prog.push(SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 0,
            jf: 1,
            k: nr,
        });
        prog.push(SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: ret,
        });
    };

    if block_execve {
        push_deny_syscall(&mut prog, sys_execve, ret_eacces);
        push_deny_syscall(&mut prog, sys_execveat, ret_eacces);
    }

    if block_fork_clone {
        if let Some(nr_fork) = sys_fork {
            push_deny_syscall(&mut prog, nr_fork, ret_eacces);
        }
        if let Some(nr_vfork) = sys_vfork {
            push_deny_syscall(&mut prog, nr_vfork, ret_eacces);
        }
        // clone3 返回 ENOSYS，使 glibc pthread_create 平滑回退到可检查 flags 的 clone
        push_deny_syscall(&mut prog, sys_clone3, ret_enosys);

        // clone：仅放行携带 CLONE_THREAD 的线程创建，拦截进程级 fork/clone
        prog.push(SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 0,
            jf: 4,
            k: sys_clone,
        });
        prog.push(SockFilter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: 16, // args[0] 低 32 位（小端序下 flags）
        });
        prog.push(SockFilter {
            code: BPF_JMP | BPF_JSET | BPF_K,
            jt: 1,
            jf: 0,
            k: clone_thread_flag,
        });
        prog.push(SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: ret_eacces,
        });
        prog.push(SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        });
    }

    if block_inet_socket {
        // socket(domain, ...)：拦截 AF_INET / AF_INET6，放行 AF_UNIX 等本地通信
        prog.push(SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 0,
            jf: 5,
            k: sys_socket,
        });
        prog.push(SockFilter {
            code: BPF_LD | BPF_W | BPF_ABS,
            jt: 0,
            jf: 0,
            k: 16, // args[0] 低 32 位（domain）
        });
        prog.push(SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 2,
            jf: 0,
            k: af_inet,
        });
        prog.push(SockFilter {
            code: BPF_JMP | BPF_JEQ | BPF_K,
            jt: 1,
            jf: 0,
            k: af_inet6,
        });
        prog.push(SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: SECCOMP_RET_ALLOW,
        });
        prog.push(SockFilter {
            code: BPF_RET | BPF_K,
            jt: 0,
            jf: 0,
            k: ret_eacces,
        });
    }

    prog.push(SockFilter {
        code: BPF_RET | BPF_K,
        jt: 0,
        jf: 0,
        k: SECCOMP_RET_ALLOW,
    });

    prog
}

#[cfg(test)]
mod tests {
    use super::*;

    /// 校验所有跳转指令目标均在指令序列边界内，且末尾为 `RET`。
    fn assert_bpf_bounds(prog: &[SockFilter]) {
        assert!(!prog.is_empty(), "BPF 程序不能为空");
        assert_eq!(prog.last().unwrap().code, BPF_RET | BPF_K);
        for (idx, insn) in prog.iter().enumerate() {
            if matches!(
                insn.code,
                c if c == (BPF_JMP | BPF_JEQ | BPF_K)
                    || c == (BPF_JMP | BPF_JGE | BPF_K)
                    || c == (BPF_JMP | BPF_JSET | BPF_K)
            ) {
                assert!(
                    idx + 1 + usize::from(insn.jt) < prog.len(),
                    "指令 {idx} 的 jt={} 越界",
                    insn.jt
                );
                assert!(
                    idx + 1 + usize::from(insn.jf) < prog.len(),
                    "指令 {idx} 的 jf={} 越界",
                    insn.jf
                );
            }
        }
    }

    /// 内存级 cBPF 解释器，用于在全平台上确定性验证 seccomp 字节码跳转逻辑。
    fn eval_bpf(prog: &[SockFilter], nr: u32, arch: u32, arg0_lo: u32) -> u32 {
        assert_bpf_bounds(prog);
        let mut pc = 0usize;
        let mut acc = 0u32;
        while pc < prog.len() {
            let insn = prog[pc];
            match insn.code {
                c if c == (BPF_LD | BPF_W | BPF_ABS) => {
                    acc = match insn.k {
                        0 => nr,
                        4 => arch,
                        16 => arg0_lo,
                        other => panic!("未知 seccomp_data 偏移 {other}"),
                    };
                    pc += 1;
                }
                c if c == (BPF_JMP | BPF_JEQ | BPF_K) => {
                    let step = if acc == insn.k { insn.jt } else { insn.jf };
                    pc += 1 + usize::from(step);
                }
                c if c == (BPF_JMP | BPF_JGE | BPF_K) => {
                    let step = if acc >= insn.k { insn.jt } else { insn.jf };
                    pc += 1 + usize::from(step);
                }
                c if c == (BPF_JMP | BPF_JSET | BPF_K) => {
                    let step = if (acc & insn.k) != 0 {
                        insn.jt
                    } else {
                        insn.jf
                    };
                    pc += 1 + usize::from(step);
                }
                c if c == (BPF_RET | BPF_K) => return insn.k,
                other => panic!("未知 BPF 指令码 {other:#x}"),
            }
        }
        panic!("BPF 程序未以 RET 结束");
    }

    #[test]
    fn self_apply_bpf_blocks_execve_fork_clone_and_inet_while_allowing_threads_and_unix() {
        let arch = 0xc000_003e;
        let prog = build_seccomp_bpf_program(
            arch,
            true,
            true,
            true,
            true,
            59,  // execve
            322, // execveat
            Some(57),
            Some(58),
            56,          // clone
            435,         // clone3
            0x0001_0000, // CLONE_THREAD
            41,          // socket
            2,           // AF_INET
            10,          // AF_INET6
            13,          // EACCES
            38,          // ENOSYS
        );
        let eacces = SECCOMP_RET_ERRNO | 13;
        let enosys = SECCOMP_RET_ERRNO | 38;

        assert_eq!(
            eval_bpf(&prog, 59, 0x4000_0003, 0),
            SECCOMP_RET_KILL_PROCESS
        );
        assert_eq!(eval_bpf(&prog, 0x4000_0000 | 59, arch, 0), eacces);
        assert_eq!(eval_bpf(&prog, 59, arch, 0), eacces);
        assert_eq!(eval_bpf(&prog, 322, arch, 0), eacces);
        assert_eq!(eval_bpf(&prog, 57, arch, 0), eacces);
        assert_eq!(eval_bpf(&prog, 58, arch, 0), eacces);
        assert_eq!(eval_bpf(&prog, 435, arch, 0), enosys);
        assert_eq!(eval_bpf(&prog, 56, arch, 17), eacces);
        assert_eq!(eval_bpf(&prog, 56, arch, 0x0001_0900), SECCOMP_RET_ALLOW);
        assert_eq!(eval_bpf(&prog, 41, arch, 2), eacces);
        assert_eq!(eval_bpf(&prog, 41, arch, 10), eacces);
        assert_eq!(eval_bpf(&prog, 41, arch, 1), SECCOMP_RET_ALLOW);
        assert_eq!(eval_bpf(&prog, 0, arch, 0), SECCOMP_RET_ALLOW);
    }

    #[test]
    fn pre_exec_bpf_allows_initial_execve_while_still_blocking_fork_and_inet() {
        let arch = 0xc000_003e;
        let prog = build_seccomp_bpf_program(
            arch,
            true,
            false, // PreExec 模式不拦 execve
            true,
            true,
            59,
            322,
            Some(57),
            Some(58),
            56,
            435,
            0x0001_0000,
            41,
            2,
            10,
            13,
            38,
        );
        let eacces = SECCOMP_RET_ERRNO | 13;
        let enosys = SECCOMP_RET_ERRNO | 38;

        assert_eq!(eval_bpf(&prog, 59, arch, 0), SECCOMP_RET_ALLOW);
        assert_eq!(eval_bpf(&prog, 322, arch, 0), SECCOMP_RET_ALLOW);
        assert_eq!(eval_bpf(&prog, 57, arch, 0), eacces);
        assert_eq!(eval_bpf(&prog, 58, arch, 0), eacces);
        assert_eq!(eval_bpf(&prog, 435, arch, 0), enosys);
        assert_eq!(eval_bpf(&prog, 56, arch, 17), eacces);
        assert_eq!(eval_bpf(&prog, 56, arch, 0x0001_0900), SECCOMP_RET_ALLOW);
        assert_eq!(eval_bpf(&prog, 41, arch, 2), eacces);
        assert_eq!(eval_bpf(&prog, 41, arch, 10), eacces);
        assert_eq!(eval_bpf(&prog, 41, arch, 1), SECCOMP_RET_ALLOW);
    }

    #[test]
    fn aarch64_bpf_handles_no_fork_vfork_and_no_x32_check() {
        let arch = 0xc000_00b7; // AUDIT_ARCH_AARCH64
        let eacces = SECCOMP_RET_ERRNO | 13;
        let enosys = SECCOMP_RET_ERRNO | 38;

        let self_apply = build_seccomp_bpf_program(
            arch,
            false,
            true,
            true,
            true,
            221, // execve
            281, // execveat
            None,
            None,
            220,         // clone
            435,         // clone3
            0x0001_0000, // CLONE_THREAD
            198,         // socket
            2,           // AF_INET
            10,          // AF_INET6
            13,          // EACCES
            38,          // ENOSYS
        );
        // 架构不匹配直接杀进程
        assert_eq!(
            eval_bpf(&self_apply, 221, 0xc000_003e, 0),
            SECCOMP_RET_KILL_PROCESS
        );
        // 未启用 x32 位检查时，高位普通编号不会被误拦截
        assert_eq!(
            eval_bpf(&self_apply, 0x4000_0001, arch, 0),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(eval_bpf(&self_apply, 221, arch, 0), eacces);
        assert_eq!(eval_bpf(&self_apply, 281, arch, 0), eacces);
        assert_eq!(eval_bpf(&self_apply, 435, arch, 0), enosys);
        assert_eq!(eval_bpf(&self_apply, 220, arch, 17), eacces);
        assert_eq!(
            eval_bpf(&self_apply, 220, arch, 0x0001_0900),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(eval_bpf(&self_apply, 198, arch, 2), eacces);
        assert_eq!(eval_bpf(&self_apply, 198, arch, 10), eacces);
        assert_eq!(eval_bpf(&self_apply, 198, arch, 1), SECCOMP_RET_ALLOW);
        assert_eq!(eval_bpf(&self_apply, 63, arch, 0), SECCOMP_RET_ALLOW);

        let pre_exec = build_seccomp_bpf_program(
            arch,
            false,
            false,
            true,
            true,
            221,
            281,
            None,
            None,
            220,
            435,
            0x0001_0000,
            198,
            2,
            10,
            13,
            38,
        );
        assert_eq!(eval_bpf(&pre_exec, 221, arch, 0), SECCOMP_RET_ALLOW);
        assert_eq!(eval_bpf(&pre_exec, 281, arch, 0), SECCOMP_RET_ALLOW);
        assert_eq!(eval_bpf(&pre_exec, 435, arch, 0), enosys);
        assert_eq!(eval_bpf(&pre_exec, 220, arch, 17), eacces);
        assert_eq!(eval_bpf(&pre_exec, 198, arch, 2), eacces);
        assert_eq!(eval_bpf(&pre_exec, 198, arch, 10), eacces);
        assert_eq!(eval_bpf(&pre_exec, 198, arch, 1), SECCOMP_RET_ALLOW);
    }

    #[test]
    fn bpf_switches_toggle_fork_and_inet_independently() {
        let arch = 0xc000_003e;
        let eacces = SECCOMP_RET_ERRNO | 13;

        // 仅拦 IPv4/IPv6，放行 execve 与 fork/clone
        let inet_only = build_seccomp_bpf_program(
            arch,
            true,
            false,
            false,
            true,
            59,
            322,
            Some(57),
            Some(58),
            56,
            435,
            0x0001_0000,
            41,
            2,
            10,
            13,
            38,
        );
        assert_eq!(eval_bpf(&inet_only, 59, arch, 0), SECCOMP_RET_ALLOW);
        assert_eq!(eval_bpf(&inet_only, 57, arch, 0), SECCOMP_RET_ALLOW);
        assert_eq!(eval_bpf(&inet_only, 435, arch, 0), SECCOMP_RET_ALLOW);
        assert_eq!(eval_bpf(&inet_only, 56, arch, 17), SECCOMP_RET_ALLOW);
        assert_eq!(eval_bpf(&inet_only, 41, arch, 2), eacces);
        assert_eq!(eval_bpf(&inet_only, 41, arch, 10), eacces);
        assert_eq!(eval_bpf(&inet_only, 41, arch, 1), SECCOMP_RET_ALLOW);

        // 仅拦 fork/clone（允许 inet 与 execve）
        let fork_only = build_seccomp_bpf_program(
            arch,
            false,
            false,
            true,
            false,
            59,
            322,
            Some(57),
            Some(58),
            56,
            435,
            0x0001_0000,
            41,
            2,
            10,
            13,
            38,
        );
        assert_eq!(eval_bpf(&fork_only, 59, arch, 0), SECCOMP_RET_ALLOW);
        assert_eq!(eval_bpf(&fork_only, 57, arch, 0), eacces);
        assert_eq!(eval_bpf(&fork_only, 56, arch, 17), eacces);
        assert_eq!(
            eval_bpf(&fork_only, 56, arch, 0x0001_0000),
            SECCOMP_RET_ALLOW
        );
        assert_eq!(eval_bpf(&fork_only, 41, arch, 2), SECCOMP_RET_ALLOW);
        assert_eq!(eval_bpf(&fork_only, 41, arch, 10), SECCOMP_RET_ALLOW);

        // 全部关闭时仍保留架构校验，本架构调用全部放行
        let arch_only = build_seccomp_bpf_program(
            arch,
            false,
            false,
            false,
            false,
            59,
            322,
            Some(57),
            Some(58),
            56,
            435,
            0x0001_0000,
            41,
            2,
            10,
            13,
            38,
        );
        assert_eq!(
            eval_bpf(&arch_only, 59, 0x4000_0003, 0),
            SECCOMP_RET_KILL_PROCESS
        );
        assert_eq!(eval_bpf(&arch_only, 59, arch, 0), SECCOMP_RET_ALLOW);
        assert_eq!(eval_bpf(&arch_only, 41, arch, 2), SECCOMP_RET_ALLOW);
    }
}
