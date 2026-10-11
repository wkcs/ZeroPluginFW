//! 记录测量环境：机器型号、CPU、核数、内存、OS、`rustc -V`、构建 profile、当前负载。
//!
//! 全部通过系统自带的命令或 `/proc` 读取；读不到的项写“未知”，不猜测。

use std::process::Command;

fn run(program: &str, args: &[&str]) -> Option<String> {
    let output = Command::new(program).args(args).output().ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout).trim().to_string();
    (!text.is_empty()).then_some(text)
}

fn or_unknown(value: Option<String>) -> String {
    value.unwrap_or_else(|| "未知".to_string())
}

/// 测量环境的描述，每项（名称，值）。
pub fn describe() -> Vec<(String, String)> {
    let mut items: Vec<(String, String)> = Vec::new();
    let mut push = |name: &str, value: String| items.push((name.to_string(), value));

    let rustc = std::env::var("RUSTC").unwrap_or_else(|_| "rustc".to_string());
    push("rustc", or_unknown(run(&rustc, &["-V"])));
    push("uname", or_unknown(run("uname", &["-srm"])));

    #[cfg(target_os = "macos")]
    {
        push("机器型号", or_unknown(run("sysctl", &["-n", "hw.model"])));
        push(
            "CPU",
            or_unknown(run("sysctl", &["-n", "machdep.cpu.brand_string"])),
        );
        push(
            "物理核数",
            or_unknown(run("sysctl", &["-n", "hw.physicalcpu"])),
        );
        push(
            "性能核数",
            or_unknown(run("sysctl", &["-n", "hw.perflevel0.physicalcpu"])),
        );
        push(
            "能效核数",
            or_unknown(run("sysctl", &["-n", "hw.perflevel1.physicalcpu"])),
        );
        let mem = run("sysctl", &["-n", "hw.memsize"])
            .and_then(|v| v.parse::<u64>().ok())
            .map(|bytes| format!("{} GiB", bytes >> 30));
        push("内存", or_unknown(mem));
        push("macOS", or_unknown(run("sw_vers", &["-productVersion"])));
    }
    #[cfg(target_os = "linux")]
    {
        let cpuinfo = std::fs::read_to_string("/proc/cpuinfo").unwrap_or_default();
        let model = cpuinfo
            .lines()
            .find_map(|l| l.strip_prefix("model name"))
            .and_then(|rest| rest.split(':').nth(1))
            .map(|v| v.trim().to_string());
        push("CPU", or_unknown(model));
        let meminfo = std::fs::read_to_string("/proc/meminfo").unwrap_or_default();
        let mem = meminfo
            .lines()
            .find_map(|l| l.strip_prefix("MemTotal:"))
            .and_then(|rest| rest.split_whitespace().next())
            .and_then(|v| v.parse::<u64>().ok())
            .map(|kib| format!("{} GiB", kib >> 20));
        push("内存", or_unknown(mem));
    }

    let logical = std::thread::available_parallelism()
        .map(|n| n.get().to_string())
        .unwrap_or_else(|_| "未知".to_string());
    push("逻辑核数", logical);
    push(
        "本二进制 profile",
        if cfg!(debug_assertions) {
            "debug（不能用于测量）"
        } else {
            "release"
        }
        .to_string(),
    );
    push("测量开始时负载", or_unknown(run("uptime", &[])));
    items
}

/// 把 [`describe`] 打印成 Markdown 列表。
pub fn print_environment() {
    for (name, value) in describe() {
        println!("- {name}: {value}");
    }
}
