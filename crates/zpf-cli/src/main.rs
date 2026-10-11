//! `zpf` 可执行文件：所有逻辑都在库里（`zpf_cli::run`），这里只负责把命令行参数交给它。

fn main() -> std::process::ExitCode {
    zpf_cli::run(std::env::args_os())
}
