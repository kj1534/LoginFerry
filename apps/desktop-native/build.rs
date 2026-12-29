fn main() {
    #[cfg(windows)]
    {
        println!("cargo:rerun-if-changed=resources.rc");
        println!("cargo:rerun-if-changed=icons/icon.ico");
        // The fixed PE version fields use the numeric semver components.
        // String fields preserve the full package version, including pre-release.
        let component = |name: &str| {
            std::env::var(name)
                .expect("Cargo package version component")
                .parse::<u16>()
                .expect("Windows version component must fit u16")
        };
        let version = std::env::var("CARGO_PKG_VERSION").expect("Cargo package version");
        let defines = [
            format!("LF_MAJOR={}", component("CARGO_PKG_VERSION_MAJOR")),
            format!("LF_MINOR={}", component("CARGO_PKG_VERSION_MINOR")),
            format!("LF_PATCH={}", component("CARGO_PKG_VERSION_PATCH")),
            format!(r#"LF_VERSION="{version}""#),
        ];
        embed_resource::compile("resources.rc", defines)
            .manifest_required()
            .expect("compile Windows application resources");
    }
}
