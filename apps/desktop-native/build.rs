fn main() {
    #[cfg(windows)]
    {
        println!("cargo:rerun-if-changed=icons/icon.ico");
        let mut resources = tauri_winres::WindowsResource::new();
        resources.set_icon("icons/icon.ico");
        resources.set("ProductName", "AccountSwitcher");
        resources.set("FileDescription", "LoginFerry");
        resources.set("OriginalFilename", "account-switcher-desktop.exe");
        resources
            .compile()
            .expect("compile Windows application resources");
    }
}
