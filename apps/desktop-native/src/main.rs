#![cfg_attr(all(windows, not(debug_assertions)), windows_subsystem = "windows")]
fn main() {
    // Only the explicit, isolated demo flag changes the mode. No argv is accepted as a device action.
    let demo = std::env::args_os().skip(1).any(|arg| arg == "--demo");
    if let Err(error) = account_switcher_desktop::app::run(demo) {
        eprintln!("{error}");
        rfd::MessageDialog::new()
            .set_title("LoginFerry")
            .set_description(&error)
            .set_level(rfd::MessageLevel::Error)
            .show();
    }
}
