#![cfg_attr(windows, windows_subsystem = "windows")]

fn main() {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.len() == 1 && args[0] == "--version" {
        println!("acct-scheduled {}", env!("CARGO_PKG_VERSION"));
        return;
    }
    // The Windows scheduler owns this process's lifetime and receives the
    // underlying CLI exit status. No credential or private output is logged.
    #[cfg(windows)]
    let code = acct_core::schedule::run_windows_scheduled(args).unwrap_or(1);
    #[cfg(not(windows))]
    let code = {
        let _ = args;
        2
    };
    std::process::exit(code);
}
