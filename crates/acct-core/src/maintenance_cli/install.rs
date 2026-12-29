use crate::{app::batch_switch, paths::Paths, process, vault, CoreError};
use acct_protocol::maintenance_cli::{CliInstallSource, CliTool, CliUpdateMethod};
use sha2::{Digest, Sha256};
use std::{
    env,
    fs::{self, File},
    io::{self, Read},
    path::{Component, Path, PathBuf},
    process::Command,
    time::{SystemTime, UNIX_EPOCH},
};

const REVIEW_TTL: u64 = 300;
const MAX_MANIFEST: u64 = 256 * 1024;
const MAX_HASHED_FILE: u64 = 512 * 1024 * 1024;

pub(super) struct Found {
    pub installed: Option<bool>,
    pub path: Option<PathBuf>,
    pub version: Option<String>,
    pub source: CliInstallSource,
    pub method: CliUpdateMethod,
    pub reason: Option<String>,
    pub plan: Option<Plan>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct Plan {
    launcher: PathBuf,
    target: PathBuf,
    prefix: PathBuf,
    node: Option<PathBuf>,
    npm: Option<PathBuf>,
    package: Option<&'static str>,
    pub version: String,
    pub method: CliUpdateMethod,
    stamp: [u8; 32],
}

fn agy_default() -> Option<PathBuf> {
    #[cfg(windows)]
    {
        Some(PathBuf::from(env::var_os("LOCALAPPDATA")?).join("agy/bin/agy.exe"))
    }
    #[cfg(not(windows))]
    {
        Some(env::home_dir()?.join(".local/bin/agy"))
    }
}

pub(super) fn locate(tool: CliTool) -> Option<PathBuf> {
    process::find_program(Path::new(tool.as_str())).or_else(|| {
        (tool == CliTool::Agy)
            .then(agy_default)
            .flatten()
            .filter(|p| process::executable(p))
    })
}

pub(super) fn installed(tool: CliTool) -> Option<bool> {
    if locate(tool).is_some() {
        return Some(true);
    }
    if env::var_os("PATH").is_none()
        || process::find_unusable_program(Path::new(tool.as_str())).is_some()
        || (tool == CliTool::Agy && agy_default().is_some_and(|p| p.try_exists().unwrap_or(true)))
    {
        None
    } else {
        Some(false)
    }
}

fn expected_package(tool: CliTool) -> Option<&'static str> {
    match tool {
        CliTool::Codex => Some("@openai/codex"),
        CliTool::Pi => Some("@earendil-works/pi-coding-agent"),
        CliTool::Agy => None,
    }
}

fn version_parts(version: &str) -> Option<[u64; 3]> {
    let mut parts = version.split('.');
    let mut out = [0; 3];
    for part in &mut out {
        let value = parts.next()?;
        if value.is_empty()
            || (value.starts_with('0') && value != "0")
            || !value.bytes().all(|b| b.is_ascii_digit())
        {
            return None;
        }
        *part = value.parse().ok()?;
    }
    parts.next().is_none().then_some(out)
}

pub(super) fn version_less(current: &str, previous: &str) -> bool {
    version_parts(current)
        .zip(version_parts(previous))
        .is_none_or(|(a, b)| a < b)
}

fn regular(path: &Path) -> Result<PathBuf, CoreError> {
    let path = path.canonicalize()?;
    vault::check_file(&path)?;
    if !path.is_file() {
        return Err(CoreError::blocked("Expected an installed regular file"));
    }
    Ok(path)
}

fn strict_path(path: &Path) -> Result<(), CoreError> {
    let absolute = std::path::absolute(path)?;
    for part in absolute.ancestors() {
        if acct_path_guard::is_indirect(&fs::symlink_metadata(part)?) {
            return Err(CoreError::blocked(
                "Linked installation paths are not supported for CLI maintenance",
            ));
        }
    }
    Ok(())
}

fn small_file(path: &Path) -> Result<Vec<u8>, CoreError> {
    vault::check_file(path)?;
    let mut data = Vec::new();
    File::open(path)?
        .take(MAX_MANIFEST + 1)
        .read_to_end(&mut data)?;
    if data.len() as u64 > MAX_MANIFEST {
        return Err(CoreError::blocked("Installation manifest is too large"));
    }
    Ok(data)
}

fn manifest(
    root: &Path,
    package: &str,
    command: &str,
) -> Result<(PathBuf, String, Vec<u8>), CoreError> {
    strict_path(root)?;
    let root = root.canonicalize()?;
    strict_path(&root.join("package.json"))?;
    let raw = small_file(&root.join("package.json"))?;
    let json: serde_json::Value = serde_json::from_slice(&raw)
        .map_err(|_| CoreError::blocked("Invalid CLI package manifest"))?;
    if json["name"].as_str() != Some(package) {
        return Err(CoreError::blocked(
            "The installed package is not the expected official package",
        ));
    }
    let version = json["version"]
        .as_str()
        .filter(|v| version_parts(v).is_some())
        .ok_or_else(|| CoreError::blocked("The CLI package version/channel is unknown"))?
        .to_owned();
    let bin = json["bin"][command]
        .as_str()
        .or_else(|| json["bin"].as_str())
        .ok_or_else(|| {
            CoreError::blocked("The installed package has no matching CLI entry point")
        })?;
    let relative = Path::new(bin);
    // Fixed upstream npm entries; do not probe arbitrary JS from a fork with
    // a self-declared official package name. Pi v1.7.0 and current upstream
    // both use dist/bundle/cli.js.
    let expected = match (package, command) {
        ("@openai/codex", "codex") => "bin/codex.js",
        ("@earendil-works/pi-coding-agent", "pi") => "dist/bundle/cli.js",
        ("npm", "npm") => "bin/npm-cli.js",
        _ => return Err(CoreError::blocked("Unknown installed CLI package")),
    };
    if bin != expected && bin.strip_prefix("./") != Some(expected) {
        return Err(CoreError::blocked(
            "The installed package has an unrecognized CLI entry point",
        ));
    }
    if relative.is_absolute()
        || relative
            .components()
            .any(|c| !matches!(c, Component::Normal(_) | Component::CurDir))
    {
        return Err(CoreError::blocked("Invalid CLI package entry point"));
    }
    strict_path(&root.join(relative))?;
    let target = regular(&root.join(relative))?;
    if !target.starts_with(&root) {
        return Err(CoreError::blocked(
            "CLI package entry point escapes the installed package",
        ));
    }
    Ok((target, version, raw))
}

fn user_owned_prefix(paths: &Paths, prefix: &Path) -> bool {
    let contained = super::activity::profile_home(paths).is_ok_and(|p| prefix.starts_with(p));
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        contained
            && prefix
                .metadata()
                .is_ok_and(|m| m.uid() == unsafe { libc::geteuid() } && m.mode() & 0o022 == 0)
    }
    #[cfg(windows)]
    {
        contained
    }
}

// An official-looking manifest alone is not installer provenance. Require npm
// registry resolution and integrity metadata, before any candidate JS is run.
// This identifies the recorded source; it is not a signature or file audit.
fn registry_entry(entry: &serde_json::Value, package: &str, version: &str, legacy: bool) -> bool {
    use base64::Engine;
    let resolved = entry[if legacy { "_resolved" } else { "resolved" }].as_str();
    let integrity = entry[if legacy { "_integrity" } else { "integrity" }].as_str();
    let Some(short) = package.rsplit('/').next() else {
        return false;
    };
    let expected = format!("https://registry.npmjs.org/{package}/-/{short}-{version}.tgz");
    resolved.is_some_and(|value| value == expected)
        && integrity
            .and_then(|v| v.strip_prefix("sha512-"))
            .and_then(|v| base64::engine::general_purpose::STANDARD.decode(v).ok())
            .is_some_and(|v| v.len() == 64)
        && entry["version"].as_str() == Some(version)
        && entry.get("link").is_none_or(|v| v == false)
        && entry
            .get("name")
            .is_none_or(|v| v.as_str() == Some(package))
}

fn registry_proof(
    root: &Path,
    package: &str,
    version: &str,
    manifest_raw: &[u8],
) -> Result<Vec<u8>, CoreError> {
    let metadata: serde_json::Value = serde_json::from_slice(manifest_raw)
        .map_err(|_| CoreError::blocked("Invalid package provenance metadata"))?;
    let fail = || {
        CoreError::blocked("The package's official npm registry origin could not be verified; use its owning installer manually")
    };
    if (metadata.get("_resolved").is_some() || metadata.get("_integrity").is_some())
        && !registry_entry(&metadata, package, version, true)
    {
        return Err(fail());
    }
    let modules = root.parent().and_then(Path::parent).ok_or_else(fail)?;
    let lock_path = modules.join(".package-lock.json");
    if lock_path.try_exists()? {
        strict_path(&lock_path)?;
    }
    match small_file(&lock_path) {
        Ok(raw) => {
            let lock: serde_json::Value = serde_json::from_slice(&raw).map_err(|_| fail())?;
            if lock["lockfileVersion"]
                .as_u64()
                .is_none_or(|v| !(2..=3).contains(&v))
                || !registry_entry(
                    &lock["packages"][format!("node_modules/{package}")],
                    package,
                    version,
                    false,
                )
            {
                return Err(fail());
            }
            // Hash only the exact relevant entry, not unrelated packages.
            serde_json::to_vec(&lock["packages"][format!("node_modules/{package}")])
                .map_err(|_| fail())
        }
        Err(CoreError::Io(error))
            if error.kind() == io::ErrorKind::NotFound
                && registry_entry(&metadata, package, version, true) =>
        {
            Ok(Vec::new())
        }
        Err(_) => Err(fail()),
    }
}

fn native_binary(path: &Path, expected: &str) -> Result<PathBuf, CoreError> {
    if !path
        .file_name()
        .is_some_and(|n| n.eq_ignore_ascii_case(expected))
    {
        return Err(CoreError::blocked(
            "The selected installer runtime is not a native executable",
        ));
    }
    strict_path(path)?;
    let resolved = regular(path)?;
    let mut magic = [0u8; 4];
    File::open(&resolved)?.read_exact(&mut magic)?;
    #[cfg(windows)]
    let format = magic.starts_with(b"MZ");
    #[cfg(unix)]
    let format = magic == *b"\x7fELF";
    if !format {
        return Err(CoreError::blocked(
            "The selected installer runtime is not a native executable",
        ));
    }
    Ok(resolved)
}

fn package_root(prefix: &Path, package: &str) -> PathBuf {
    #[cfg(windows)]
    {
        prefix.join("node_modules").join(package)
    }
    #[cfg(not(windows))]
    {
        prefix.join("lib/node_modules").join(package)
    }
}

// npm's supported Node cmd-shim forms. Refuse arbitrary wrappers even when
// they happen to mention the correct package. The updater never executes them.
#[cfg(any(windows, test))]
fn standard_windows_shim(raw: &[u8], relative: &str) -> bool {
    let Ok(text) = std::str::from_utf8(raw) else {
        return false;
    };
    let lines: Vec<_> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty())
        .collect();
    let head = [
        "@ECHO off",
        "GOTO start",
        ":find_dp0",
        "SET dp0=%~dp0",
        "EXIT /b",
        ":start",
        "SETLOCAL",
        "CALL :find_dp0",
        "IF EXIST \"%dp0%\\node.exe\" (",
        "SET \"_prog=%dp0%\\node.exe\"",
        ") ELSE (",
        "SET \"_prog=node\"",
    ];
    if !lines.starts_with(&head) {
        return false;
    }
    let old = format!("endLocal & goto #_undefined_# 2>NUL || title %COMSPEC% & \"%_prog%\" \"%dp0%\\{relative}\" %*");
    let new = format!("endLocal & goto #_undefined_# 2>NUL || title %COMSPEC% & set PATHEXT=%PATHEXT:;.JS;=;% & \"%_prog%\"  \"%dp0%\\{relative}\" %*");
    let new_single = new.replace("\"%_prog%\"  ", "\"%_prog%\" ");
    let rest = &lines[head.len()..];
    rest == ["SET PATHEXT=%PATHEXT:;.JS;=;%", ")", old.as_str()]
        || rest == [")", new.as_str()]
        || rest == [")", new_single.as_str()]
}

fn shim_matches(launcher: &Path, target: &Path, prefix: &Path) -> bool {
    #[cfg(unix)]
    {
        let _ = prefix;
        fs::symlink_metadata(launcher).is_ok_and(|m| m.file_type().is_symlink())
            && launcher.canonicalize().is_ok_and(|p| p == target)
    }
    #[cfg(windows)]
    {
        let Ok(relative) = target.strip_prefix(prefix) else {
            return false;
        };
        let Some(relative) = relative.to_str() else {
            return false;
        };
        launcher
            .extension()
            .is_some_and(|ext| ext.eq_ignore_ascii_case("cmd"))
            && strict_path(launcher).is_ok()
            && small_file(launcher)
                .is_ok_and(|raw| standard_windows_shim(&raw, &relative.replace('/', "\\")))
    }
    #[cfg(not(any(windows, unix)))]
    {
        let _ = (launcher, target, prefix);
        false
    }
}

fn codex_target() -> Option<(&'static str, &'static str)> {
    Some(match (std::env::consts::OS, std::env::consts::ARCH) {
        ("windows", "x86_64") => ("x86_64-pc-windows-msvc", "win32-x64"),
        ("windows", "aarch64") => ("aarch64-pc-windows-msvc", "win32-arm64"),
        ("linux", "x86_64") => ("x86_64-unknown-linux-musl", "linux-x64"),
        ("linux", "aarch64") => ("aarch64-unknown-linux-musl", "linux-arm64"),
        _ => return None,
    })
}

fn direct_codex_install(binary: &Path) -> Option<PathBuf> {
    if !binary.is_absolute() {
        return None;
    }
    let expected = if cfg!(windows) { "codex.exe" } else { "codex" };
    let (triple, platform) = codex_target()?;
    let Ok(path) = native_binary(binary, expected) else {
        return None;
    };
    let root = path.ancestors().nth(4)?;
    let vendor = root.join("vendor").join(triple);
    // Older official bundles used codex/, newer ones bin/.
    if !["codex", "bin"]
        .iter()
        .any(|dir| path == vendor.join(dir).join(expected))
    {
        return None;
    }
    let alias = format!("@openai/codex-{platform}");
    let optional = root.ends_with(Path::new("node_modules").join(&alias));
    let module_dir = root.ancestors().nth(2)?;
    let main = if optional {
        if let Some(parent) = module_dir
            .parent()
            .filter(|p| p.ends_with("node_modules/@openai/codex"))
        {
            parent.to_owned()
        } else {
            module_dir.join("@openai/codex")
        }
    } else if root.ends_with("node_modules/@openai/codex") {
        root.to_owned()
    } else {
        return None;
    };
    let Ok((_, version, raw)) = manifest(&main, "@openai/codex", "codex") else {
        return None;
    };
    if registry_proof(&main, "@openai/codex", &version, &raw).is_err() {
        return None;
    }
    if !optional {
        return Some(main);
    }
    // Npm installs the platform artifact as an alias of the published codex
    // package. Bind its resolved registry entry to that *exact* dependency.
    let version = format!("{version}-{platform}");
    let Ok(main_json) = serde_json::from_slice::<serde_json::Value>(&raw) else {
        return None;
    };
    if main_json["optionalDependencies"][&alias].as_str()
        != Some(&format!("npm:@openai/codex@{version}"))
    {
        return None;
    }
    let metadata = root.join("package.json");
    if strict_path(&metadata).is_err() {
        return None;
    }
    let meta = small_file(&metadata)
        .ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())?;
    if meta["name"] != "@openai/codex" || meta["version"] != version {
        return None;
    }
    let outer_modules = main.ancestors().nth(2)?;
    let lock = outer_modules.join(".package-lock.json");
    if strict_path(&lock).is_err() {
        return None;
    }
    let lock = small_file(&lock)
        .ok()
        .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())?;
    let key = if module_dir == outer_modules {
        format!("node_modules/{alias}")
    } else {
        format!("node_modules/@openai/codex/node_modules/{alias}")
    };
    registry_entry(&lock["packages"][key], "@openai/codex", &version, false).then_some(main)
}

fn selected_codex_root(launcher: &Path) -> Option<PathBuf> {
    if launcher.file_name().is_some_and(|name| name == "codex.js") {
        let root = launcher.parent()?.parent()?.canonicalize().ok()?;
        if !root.ends_with("node_modules/@openai/codex") {
            return None;
        }
        let (target, version, raw) = manifest(&root, "@openai/codex", "codex").ok()?;
        if target != launcher.canonicalize().ok()? {
            return None;
        }
        registry_proof(&root, "@openai/codex", &version, &raw).ok()?;
        return Some(root);
    }
    let directory = launcher.parent()?;
    #[cfg(windows)]
    let prefix = directory;
    #[cfg(unix)]
    let prefix = directory.parent().filter(|_| directory.ends_with("bin"))?;
    let prefix = prefix.canonicalize().ok()?;
    let root = package_root(&prefix, "@openai/codex");
    let (target, version, raw) = manifest(&root, "@openai/codex", "codex").ok()?;
    if !shim_matches(launcher, &target, &prefix) {
        return None;
    }
    registry_proof(&root, "@openai/codex", &version, &raw).ok()?;
    Some(root)
}

pub(crate) struct NpmCodexCommand {
    program: PathBuf,
    selected: PathBuf,
    package_root: PathBuf,
}
impl NpmCodexCommand {
    pub(crate) fn program(&self) -> &Path {
        &self.program
    }

    /// Current launcher exports package manager/root; older launchers
    /// prepend the target-specific vendor/path when present.
    pub(crate) fn command(&self) -> Result<Command, CoreError> {
        let mut command = Command::new(self.program());
        for name in [
            "CODEX_MANAGED_BY_BUN",
            "CODEX_MANAGED_BY_PNPM",
            "CODEX_MANAGED_BY_VITE_PLUS",
        ] {
            command.env_remove(name);
        }
        command
            .env("CODEX_MANAGED_BY_NPM", "1")
            .env("CODEX_MANAGED_PACKAGE_ROOT", &self.package_root);
        let tools = self
            .program
            .parent()
            .and_then(Path::parent)
            .ok_or_else(unsupported_codex)?
            .join("path");
        if tools.try_exists()? {
            strict_path(&tools)?;
            if !tools.is_dir() {
                return Err(unsupported_codex());
            }
            let old = env::var_os("PATH").unwrap_or_default();
            let new = env::join_paths(
                std::iter::once(tools)
                    .chain(env::split_paths(&old).filter(|p| !p.as_os_str().is_empty())),
            )
            .map_err(|_| unsupported_codex())?;
            command.env("PATH", new);
        }
        #[cfg(windows)]
        for name in ["OSC7577_TOKEN", "PROGRAM_RESUME_TOKEN"] {
            command.env_remove(name);
        }
        Ok(command)
    }

    /// Durable resume also binds argv and environment in its own journal.
    pub(crate) fn evidence(&self) -> Result<[u8; 32], CoreError> {
        let platform_root = self
            .program
            .ancestors()
            .nth(4)
            .ok_or_else(unsupported_codex)?;
        let js = self.package_root.join("bin/codex.js");
        let manifest = self.package_root.join("package.json");
        let platform_manifest = platform_root.join("package.json");
        let modules = self
            .package_root
            .ancestors()
            .nth(2)
            .ok_or_else(unsupported_codex)?;
        let lock = modules.join(".package-lock.json");
        let mut paths = vec![
            self.program.as_path(),
            self.selected.as_path(),
            js.as_path(),
            manifest.as_path(),
        ];
        if platform_root != self.package_root {
            paths.push(&platform_manifest);
        }
        if lock.try_exists()? {
            paths.push(&lock);
        }
        stamp(&paths, &[])
    }
}

fn unsupported_codex() -> CoreError {
    CoreError::ProviderNotStarted("The selected command is not a verified native Codex/npm launcher. Use the original account or the direct native binary of its verified npm installation; Cospan and arbitrary wrappers lack positive provider completion evidence and cannot safely reuse managed OAuth.".into())
}

/// A bare codex uses the PATH winner; explicit paths are never redirected to
/// a same-named program in an unrelated installation.
pub(crate) fn resolve_npm_codex_command(selected: &Path) -> Result<NpmCodexCommand, CoreError> {
    let selected = if selected.components().count() == 1 {
        if selected.extension().is_some() {
            let search = env::var_os("PATH").ok_or_else(unsupported_codex)?;
            env::split_paths(&search)
                .filter(|dir| !dir.as_os_str().is_empty())
                .map(|dir| dir.join(selected))
                .find(|p| process::executable(p))
                .and_then(|p| std::path::absolute(p).ok())
                .ok_or_else(unsupported_codex)?
        } else {
            process::find_program(selected).ok_or_else(unsupported_codex)?
        }
    } else {
        std::path::absolute(selected)?
    };
    if let Some(package_root) = direct_codex_install(&selected) {
        let program = selected.canonicalize()?;
        return Ok(NpmCodexCommand {
            program,
            selected,
            package_root,
        });
    }
    let package_root = selected_codex_root(&selected).ok_or_else(unsupported_codex)?;
    let (triple, platform) = codex_target().ok_or_else(unsupported_codex)?;
    let alias = format!("@openai/codex-{platform}");
    let outer = package_root
        .ancestors()
        .nth(2)
        .ok_or_else(unsupported_codex)?;
    // Node resolves its own dependencies first. Found but inconsistent
    // package metadata is a refusal, not permission to try a different one.
    let nested = package_root.join("node_modules").join(&alias);
    let sibling = outer.join(&alias);
    let actual = if nested.try_exists()? {
        nested
    } else if sibling.try_exists()? {
        sibling
    } else {
        package_root.clone()
    };
    let vendor = actual.join("vendor").join(triple);
    let expected = if cfg!(windows) { "codex.exe" } else { "codex" };
    let current = vendor.join("bin").join(expected);
    let legacy = vendor.join("codex").join(expected);
    let program = match (current.try_exists()?, legacy.try_exists()?) {
        (true, false) => current,
        (false, true) => legacy,
        _ => return Err(unsupported_codex()),
    };
    if direct_codex_install(&program).as_ref() != Some(&package_root) {
        return Err(unsupported_codex());
    }
    Ok(NpmCodexCommand {
        program: program.canonicalize()?,
        selected,
        package_root,
    })
}

fn native_command(path: &Path) -> Command {
    let mut command = Command::new(path);
    command
        .env_remove("NODE_OPTIONS")
        .env_remove("NODE_PATH")
        .env_remove("PI_SELF_UPDATE_COMMAND")
        .env("CI", "1")
        .env("TERM", "dumb")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("DEBIAN_FRONTEND", "noninteractive");
    command
}

fn output(mut command: Command, timeout: u64) -> Result<Vec<u8>, CoreError> {
    let (ok, bytes) = process::output(&mut command, "CLI maintenance", timeout)?;
    if ok {
        Ok(bytes)
    } else {
        Err(CoreError::CommandFailed(
            "The CLI maintenance command did not complete successfully".into(),
        ))
    }
}

fn exact_version(mut command: Command, tool: CliTool) -> Result<String, CoreError> {
    let private = tempfile::tempdir()?;
    command.current_dir(private.path());
    match tool {
        CliTool::Codex => {
            command.env("CODEX_HOME", private.path());
        }
        CliTool::Pi => {
            command.env("PI_CODING_AGENT_DIR", private.path()).args([
                "--no-extensions",
                "--no-mcp",
                "--no-approve",
                "--offline",
            ]);
        }
        CliTool::Agy => {
            let mut flag = std::ffi::OsString::from("--gemini_dir=");
            flag.push(private.path());
            command
                .arg(flag)
                .env("AGY_CLI_FORCE_FILE_TOKEN_STORAGE", "1");
            #[cfg(unix)]
            command.env("HOME", private.path());
        }
    }
    command.arg("--version");
    // The AGY version check must not enable its background updater. Pi's
    // version check does not require provider auth or a network connection.
    command
        .env("AGY_CLI_DISABLE_AUTO_UPDATE", "true")
        .env("PI_OFFLINE", "1");
    let raw = output(command, 8)?;
    let text = std::str::from_utf8(&raw)
        .map_err(|_| CoreError::blocked("CLI version could not be decoded"))?
        .trim();
    let text = if tool == CliTool::Codex {
        text.strip_prefix("codex-cli ").unwrap_or(text)
    } else {
        text
    };
    if version_parts(text).is_none() {
        return Err(CoreError::blocked(
            "The CLI version/channel could not be confirmed",
        ));
    }
    Ok(text.to_owned())
}

fn pi_custom_update() -> Result<bool, CoreError> {
    if env::var_os("PI_SELF_UPDATE_COMMAND").is_some()
        || env::var_os("PI_CODING_AGENT_DIR").is_some()
    {
        return Ok(true);
    }
    let home = env::home_dir()
        .ok_or_else(|| CoreError::blocked("Cannot identify Pi's configuration directory"))?;
    let file = home.join(".pi/agent/settings.json");
    let raw = match small_file(&file) {
        Ok(raw) => raw,
        Err(CoreError::Io(error)) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    };
    let json: serde_json::Value = serde_json::from_slice(&raw)
        .map_err(|_| CoreError::blocked("Pi update configuration cannot be verified"))?;
    Ok(!json.is_object()
        || json
            .get("selfUpdateCommand")
            .is_some_and(|value| !value.is_null()))
}

fn stamp(paths: &[&Path], extra: &[&[u8]]) -> Result<[u8; 32], CoreError> {
    let mut digest = Sha256::new();
    for path in paths {
        // A symlink may be the actual npm launcher; hash its resolved contents
        // and bind both names. Never hash account data or package configuration.
        let resolved = regular(path)?;
        for p in [*path, resolved.as_path()] {
            let b = p.as_os_str().as_encoded_bytes();
            digest.update((b.len() as u64).to_be_bytes());
            digest.update(b);
        }
        let mut file = File::open(resolved)?;
        let size = file.metadata()?.len();
        if size > MAX_HASHED_FILE {
            return Err(CoreError::blocked(
                "CLI executable exceeds verification limit",
            ));
        }
        digest.update(size.to_be_bytes());
        let read = io::copy(&mut file.by_ref().take(MAX_HASHED_FILE + 1), &mut digest)?;
        if read != size {
            return Err(CoreError::blocked(
                "CLI executable changed during verification",
            ));
        }
    }
    for bytes in extra {
        digest.update((bytes.len() as u64).to_be_bytes());
        digest.update(bytes);
    }
    Ok(digest.finalize().into())
}

fn npm_plan(paths: &Paths, launcher: &Path, tool: CliTool) -> Result<Plan, CoreError> {
    if tool == CliTool::Pi && pi_custom_update()? {
        return Err(CoreError::blocked(
            "Pi uses a custom update or configuration path; use its owning installer manually",
        ));
    }
    let package =
        expected_package(tool).ok_or_else(|| CoreError::blocked("No npm package for this CLI"))?;
    let directory = launcher
        .parent()
        .ok_or_else(|| CoreError::blocked("CLI installation has no parent directory"))?;
    strict_path(directory)?;
    #[cfg(windows)]
    let prefix = directory.canonicalize()?;
    #[cfg(not(windows))]
    let prefix = directory
        .parent()
        .filter(|_| directory.file_name().is_some_and(|n| n == "bin"))
        .ok_or_else(|| CoreError::blocked("Unknown npm prefix"))?
        .canonicalize()?;
    if !user_owned_prefix(paths, &prefix) {
        return Err(CoreError::blocked(
            "CLI installation is not a confirmed per-user npm prefix",
        ));
    }
    let root = package_root(&prefix, package);
    let (target, version, raw) = manifest(&root, package, tool.as_str())?;
    let provenance = registry_proof(&root, package, &version, &raw)?;
    if !shim_matches(launcher, &target, &prefix) {
        return Err(CoreError::blocked(
            "CLI shim does not match the installed official package",
        ));
    }
    #[cfg(windows)]
    let node_candidate = prefix.join("node.exe");
    #[cfg(not(windows))]
    let node_candidate = prefix.join("bin/node");
    let node = if process::executable(&node_candidate) {
        native_binary(
            &node_candidate,
            if cfg!(windows) { "node.exe" } else { "node" },
        )?
    } else {
        #[cfg(windows)]
        {
            native_binary(
                &process::find_program(Path::new("node"))
                    .ok_or_else(|| CoreError::blocked("No owning Node installation"))?,
                "node.exe",
            )?
        }
        #[cfg(not(windows))]
        {
            return Err(CoreError::blocked("No same-prefix Node installation"));
        }
    };
    #[cfg(windows)]
    {
        let known = super::activity::program_files()
            .ok()
            .and_then(|p| p.join("nodejs").canonicalize().ok());
        if !node
            .parent()
            .is_some_and(|p| user_owned_prefix(paths, p) || known.as_deref() == Some(p))
        {
            return Err(CoreError::blocked("Unknown owning Node installation"));
        }
    }
    #[cfg(windows)]
    let manager_root = node
        .parent()
        .ok_or_else(|| CoreError::blocked("Unknown Node installation"))?
        .join("node_modules/npm");
    #[cfg(not(windows))]
    let manager_root = prefix.join("lib/node_modules/npm");
    let (npm, _, npm_manifest) = manifest(&manager_root, "npm", "npm")?;
    let manager = process::find_program(Path::new("npm"))
        .ok_or_else(|| CoreError::blocked("npm manager is unavailable"))?;
    #[cfg(windows)]
    {
        // npm.cmd can be a special npm launcher rather than a regular package
        // shim. It is never executed: require its location to belong to this
        // Node installation, then invoke the confirmed npm JS entry directly.
        if manager
            .parent()
            .and_then(|p| p.canonicalize().ok())
            .as_deref()
            != node.parent()
            || !manager
                .extension()
                .is_some_and(|e| e.eq_ignore_ascii_case("cmd"))
        {
            return Err(CoreError::blocked(
                "The selected npm manager belongs to a different Node installation",
            ));
        }
    }
    #[cfg(not(windows))]
    if manager.canonicalize()? != npm {
        return Err(CoreError::blocked(
            "The selected npm manager does not belong to the CLI prefix",
        ));
    }
    // Query only the prefix, never npm configuration or auth values. Confirm
    // that it is precisely the package/shim's prefix, before issuing a plan.
    let cwd = tempfile::tempdir()?;
    let mut command = native_command(&node);
    command.current_dir(cwd.path());
    command.arg(&npm).args(["prefix", "--global", "--offline"]);
    let answer = output(command, 8)?;
    let answer = std::str::from_utf8(&answer)
        .map_err(|_| CoreError::blocked("npm global prefix could not be decoded"))?
        .trim();
    if answer.contains(['\r', '\n'])
        || Path::new(answer).canonicalize().as_ref().ok() != Some(&prefix)
    {
        return Err(CoreError::blocked("npm reports a different global prefix"));
    }
    let mut command = native_command(&node);
    command.arg(&target);
    if exact_version(command, tool)? != version {
        return Err(CoreError::blocked(
            "The native CLI version does not match its package manifest",
        ));
    }
    let stamp = stamp(
        &[launcher, &target, &node, &npm, &manager],
        &[&raw, &npm_manifest, &provenance],
    )?;
    Ok(Plan {
        launcher: launcher.to_owned(),
        target,
        prefix,
        node: Some(node),
        npm: Some(npm),
        package: Some(package),
        version,
        method: CliUpdateMethod::Npm,
        stamp,
    })
}

fn agy_plan(paths: &Paths, launcher: &Path) -> Result<Plan, CoreError> {
    #[cfg(windows)]
    let default = super::activity::local_app_data(paths)?.join("agy/bin/agy.exe");
    #[cfg(unix)]
    let default = super::activity::profile_home(paths)?.join(".local/bin/agy");
    let target = native_binary(launcher, if cfg!(windows) { "agy.exe" } else { "agy" })?;
    let expected = regular(&default)?;
    // Recognize only the documented direct user-local installation. A PATH
    // wrapper or alternate installation is not automatically managed.
    if target != expected
        || !fs::symlink_metadata(launcher)?.is_file()
        || !fs::symlink_metadata(&default)?.is_file()
    {
        return Err(CoreError::blocked(
            "AGY is not at its confirmed native installer location",
        ));
    }
    let prefix = target
        .parent()
        .ok_or_else(|| CoreError::blocked("Unknown AGY location"))?
        .to_owned();
    if !user_owned_prefix(paths, &prefix) {
        return Err(CoreError::blocked("AGY is not a per-user installation"));
    }
    let version = exact_version(native_command(&target), CliTool::Agy)?;
    let stamp = stamp(&[launcher, &target], &[])?;
    Ok(Plan {
        launcher: launcher.to_owned(),
        target,
        prefix,
        node: None,
        npm: None,
        package: None,
        version,
        method: CliUpdateMethod::NativeAgy,
        stamp,
    })
}

pub(super) fn metadata_only(tool: CliTool) -> Found {
    let installed = installed(tool);
    Found {
        installed,
        path: locate(tool),
        version: None,
        source: if installed == Some(false) {
            CliInstallSource::NotInstalled
        } else {
            CliInstallSource::Unknown
        },
        method: CliUpdateMethod::Unsupported,
        reason: Some(
            if installed == Some(false) {
                "No executable was found on the target user's CLI search path"
            } else {
                "Installation has not been inspected"
            }
            .into(),
        ),
        plan: None,
    }
}

pub(super) fn inspect(paths: &Paths, tool: CliTool) -> Found {
    let Some(path) = locate(tool) else {
        let installed = installed(tool);
        return Found {
            installed,
            path: None,
            version: None,
            source: if installed == Some(false) {
                CliInstallSource::NotInstalled
            } else {
                CliInstallSource::Unknown
            },
            method: CliUpdateMethod::Unsupported,
            reason: Some(
                if installed == Some(false) {
                    "No executable was found on the target user's CLI search path"
                } else {
                    "The target user's CLI search path or installation is unavailable"
                }
                .into(),
            ),
            plan: None,
        };
    };
    let result = if tool == CliTool::Agy {
        agy_plan(paths, &path)
    } else {
        npm_plan(paths, &path, tool)
    };
    match result {
        Ok(plan) => Found { installed:Some(true),path:Some(path),version:Some(plan.version.clone()),source:if tool==CliTool::Agy {CliInstallSource::OfficialAgy}else{CliInstallSource::OfficialNpm},method:plan.method,reason:None,plan:Some(plan) },
        Err(error) => Found { installed:Some(true),path:Some(path),version:None,source:CliInstallSource::Manual,method:CliUpdateMethod::Manual,reason:Some(match error {
            CoreError::PreflightBlocked{message,..} if matches!(message.as_str(),
                "Pi uses a custom update or configuration path; use its owning installer manually" |
                "The package's official npm registry origin could not be verified; use its owning installer manually" |
                "The installed package is not the expected official package" |
                "The installed package has an unrecognized CLI entry point" |
                "Linked installation paths are not supported for CLI maintenance" |
                "AGY is not at its confirmed native installer location" |
                "CLI installation is not a confirmed per-user npm prefix" |
                "The selected npm manager belongs to a different Node installation" |
                "npm reports a different global prefix" )=>message,
            _=>"Installation source, command entry point or version could not be fully verified. Use the owning installer manually; no automatic fallback.".into()
        }),plan:None }
    }
}

fn seconds() -> Result<u64, CoreError> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|v| v.as_secs())
        .map_err(|_| CoreError::blocked("Cannot determine CLI review time"))
}

pub(super) fn valid_binding(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

#[derive(Default, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ReviewLedger {
    high_water: u64,
    active: Option<IssuedReview>,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct IssuedReview {
    nonce: String,
    digest: String,
    issued_at: u64,
}

impl ReviewLedger {
    fn path(paths: &Paths, tool: CliTool) -> Result<PathBuf, CoreError> {
        Ok(super::activity::gate_root(paths)?.join(format!("{}-review.json", tool.as_str())))
    }
    fn load(paths: &Paths, tool: CliTool) -> Result<Self, CoreError> {
        let path = Self::path(paths, tool)?;
        let ledger = match small_file(&path) {
            Ok(raw) => serde_json::from_slice::<Self>(&raw).map_err(|_| {
                CoreError::blocked(
                    "CLI maintenance review history is invalid; no update was started",
                )
            })?,
            Err(CoreError::Io(error)) if error.kind() == io::ErrorKind::NotFound => Self::default(),
            Err(error) => return Err(error),
        };
        if ledger.active.as_ref().is_some_and(|entry| {
            !valid_binding(&entry.nonce)
                || !valid_binding(&entry.digest)
                || entry.issued_at > ledger.high_water
        }) {
            return Err(CoreError::blocked(
                "CLI maintenance review history is invalid",
            ));
        }
        Ok(ledger)
    }
    fn save(&self, paths: &Paths, tool: CliTool) -> Result<(), CoreError> {
        vault::atomic_write(
            &Self::path(paths, tool)?,
            &serde_json::to_vec(self)
                .map_err(|_| CoreError::Internal("Could not encode CLI review history".into()))?,
        )
    }
    fn current(&self, nonce: &str, now: u64) -> Option<&IssuedReview> {
        self.active.as_ref().filter(|entry| {
            entry.nonce == nonce
                && now >= self.high_water
                && now
                    .checked_sub(entry.issued_at)
                    .is_some_and(|age| age <= REVIEW_TTL)
        })
    }
}

pub(super) fn issued_review_exists(
    paths: &Paths,
    tool: CliTool,
    nonce: &str,
) -> Result<bool, CoreError> {
    Ok(ReviewLedger::load(paths, tool)?
        .current(nonce, seconds()?)
        .is_some())
}

/// The caller holds the exclusive, profile-wide maintenance gate. A failed
/// or disconnected updater never makes the reviewed request reusable.
pub(super) fn consume_review(
    paths: &Paths,
    tool: CliTool,
    value: &str,
    plan: &Plan,
) -> Result<(), CoreError> {
    let mut ledger = ReviewLedger::load(paths, tool)?;
    let now = seconds()?;
    let entry=ledger.current(value,now).ok_or_else(||CoreError::blocked("This CLI update review was not issued, expired, changed or has already been used; inspect again"))?;
    if plan.review_digest(paths, tool, entry.issued_at)? != entry.digest {
        return Err(CoreError::blocked(
            "CLI installation changed; inspect again",
        ));
    }
    ledger.high_water = now;
    ledger.active = None;
    ledger.save(paths, tool)
}

impl Plan {
    fn review_digest(&self, paths: &Paths, tool: CliTool, time: u64) -> Result<String, CoreError> {
        let mut h = Sha256::new();
        h.update(b"loginferry-cli-review-v1\0");
        h.update(batch_switch::machine()?);
        h.update(batch_switch::principal()?);
        let home = super::activity::profile_home(paths)?;
        let home = home.as_os_str().as_encoded_bytes();
        h.update((home.len() as u64).to_be_bytes());
        h.update(home);
        let data = super::activity::data_root(paths)?;
        let data = data.as_os_str().as_encoded_bytes();
        h.update((data.len() as u64).to_be_bytes());
        h.update(data);
        h.update(tool.as_str().as_bytes());
        h.update(time.to_be_bytes());
        h.update(self.stamp);
        h.update(self.version.as_bytes());
        for path in [
            Some(&self.launcher),
            Some(&self.target),
            Some(&self.prefix),
            self.node.as_ref(),
            self.npm.as_ref(),
        ]
        .into_iter()
        .flatten()
        {
            let bytes = path.as_os_str().as_encoded_bytes();
            h.update((bytes.len() as u64).to_be_bytes());
            h.update(bytes);
        }
        Ok(format!("{:x}", h.finalize()))
    }
    pub(super) fn binding(&self, paths: &Paths, tool: CliTool) -> Result<String, CoreError> {
        use ring::rand::{SecureRandom, SystemRandom};
        let now = seconds()?;
        let mut ledger = ReviewLedger::load(paths, tool)?;
        if now < ledger.high_water {
            return Err(CoreError::blocked(
                "Local clock changed; inspect the clock before updating",
            ));
        }
        let mut bytes = [0u8; 32];
        SystemRandom::new()
            .fill(&mut bytes)
            .map_err(|_| CoreError::Internal("Cannot generate an update review ID".into()))?;
        let nonce = bytes.iter().map(|b| format!("{b:02x}")).collect::<String>();
        ledger.high_water = now;
        ledger.active = Some(IssuedReview {
            nonce: nonce.clone(),
            digest: self.review_digest(paths, tool, now)?,
            issued_at: now,
        });
        ledger.save(paths, tool)?;
        Ok(nonce)
    }
    pub(super) fn matches(
        &self,
        paths: &Paths,
        tool: CliTool,
        value: &str,
    ) -> Result<bool, CoreError> {
        let ledger = ReviewLedger::load(paths, tool)?;
        let Some(entry) = ledger.current(value, seconds()?) else {
            return Ok(false);
        };
        Ok(self.review_digest(paths, tool, entry.issued_at)? == entry.digest)
    }
    pub(super) fn same_installation(&self, other: &Self) -> bool {
        self.launcher == other.launcher
            && self.target == other.target
            && self.prefix == other.prefix
            && self.node == other.node
            && self.npm == other.npm
            && self.package == other.package
            && self.method == other.method
    }

    pub(super) fn run(&self, tool: CliTool) -> Result<(), CoreError> {
        match self.method {
            CliUpdateMethod::NativeAgy if tool == CliTool::Agy => {
                let mut command = native_command(&self.target);
                command
                    .arg("update")
                    .env_remove("AGY_CLI_DISABLE_AUTO_UPDATE");
                output(command, 300)?;
            }
            CliUpdateMethod::Npm if self.package == expected_package(tool) => {
                let node = self
                    .node
                    .as_ref()
                    .ok_or_else(|| CoreError::blocked("No reviewed Node installation"))?;
                let npm = self
                    .npm
                    .as_ref()
                    .ok_or_else(|| CoreError::blocked("No reviewed npm installer"))?;
                let package = self
                    .package
                    .ok_or_else(|| CoreError::blocked("No reviewed npm package"))?;
                // Explicit public registry and prefix, empty config, no lifecycle
                // hooks or arbitrary package commands. Do not reveal npm output.
                let temp = tempfile::tempdir()?;
                let config = temp.path().join("empty-npmrc");
                let global_config = temp.path().join("empty-global-npmrc");
                fs::write(&config, b"")?;
                fs::write(&global_config, b"")?;
                let mut command = native_command(node);
                for (key, _) in env::vars_os() {
                    if key
                        .to_string_lossy()
                        .to_ascii_lowercase()
                        .starts_with("npm_config_")
                    {
                        command.env_remove(key);
                    }
                }
                command
                    .current_dir(temp.path())
                    .arg(npm)
                    .args([
                        "--global",
                        "--ignore-scripts",
                        "--no-audit",
                        "--no-fund",
                        "--no-progress",
                        "--registry=https://registry.npmjs.org/",
                    ])
                    .arg("--userconfig")
                    .arg(&config)
                    .arg("--globalconfig")
                    .arg(&global_config)
                    .arg("--prefix")
                    .arg(&self.prefix)
                    .arg("install")
                    .arg(format!("{package}@latest"));
                output(command, 300)?;
            }
            _ => return Err(CoreError::blocked("Unverified CLI update method")),
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn versions_and_review_shape_are_strict() {
        assert_eq!(version_parts("1.2.3"), Some([1, 2, 3]));
        assert!(version_parts("1.2.3-alpha").is_none());
        assert!(version_parts("1.02.3").is_none());
        assert!(!valid_binding("0.bad"));
        assert!(version_less("1.2.3", "1.2.4"));
    }
    #[test]
    fn regular_manifest_requires_exact_package_and_bin() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::create_dir_all(root.join("dist/bundle")).unwrap();
        fs::write(root.join("dist/bundle/cli.js"), b"fixture").unwrap();
        fs::write(root.join("package.json"),br#"{"name":"@earendil-works/pi-coding-agent","version":"1.2.3","bin":{"pi":"dist/bundle/cli.js"}}"#).unwrap();
        assert!(manifest(root, "@earendil-works/pi-coding-agent", "pi").is_ok());
        assert!(manifest(root, "@mariozechner/pi-coding-agent", "pi").is_err());
        fs::write(root.join("package.json"),br#"{"name":"@earendil-works/pi-coding-agent","version":"1.2.3","bin":{"pi":"../cli.js"}}"#).unwrap();
        assert!(manifest(root, "@earendil-works/pi-coding-agent", "pi").is_err());
    }
    #[test]
    fn same_name_fork_and_git_resolution_are_not_registry_proof() {
        use base64::Engine;
        let dir = tempfile::tempdir().unwrap();
        let root = dir
            .path()
            .join("node_modules/@earendil-works/pi-coding-agent");
        fs::create_dir_all(&root).unwrap();
        let package = "@earendil-works/pi-coding-agent";
        let raw=br#"{"name":"@earendil-works/pi-coding-agent","version":"1.2.3","bin":{"pi":"dist/bundle/cli.js"}}"#;
        let lock = dir.path().join("node_modules/.package-lock.json");
        let digest = format!(
            "sha512-{}",
            base64::engine::general_purpose::STANDARD.encode([42u8; 64])
        );
        let mut entry = serde_json::json!({"version":"1.2.3","resolved":"git+https://example.invalid/fork.git","integrity":digest});
        let write = |entry: &serde_json::Value| {
            fs::write(&lock,serde_json::to_vec(&serde_json::json!({"lockfileVersion":3,"packages":{format!("node_modules/{package}"):entry}})).unwrap()).unwrap()
        };
        assert!(registry_proof(&root, package, "1.2.3", raw).is_err());
        write(&entry);
        assert!(registry_proof(&root, package, "1.2.3", raw).is_err());
        entry["resolved"]=serde_json::json!("https://registry.npmjs.org/@earendil-works/pi-coding-agent/-/pi-coding-agent-1.2.3.tgz");
        write(&entry);
        assert!(registry_proof(&root, package, "1.2.3", raw).is_ok());
        entry["link"] = serde_json::json!(true);
        write(&entry);
        assert!(registry_proof(&root, package, "1.2.3", raw).is_err());
    }

    #[test]
    fn issued_nonce_is_single_use_even_for_unchanged_or_failed_installer() {
        let dir = tempfile::tempdir().unwrap();
        let home = dir.path().to_owned();
        let paths = Paths::from_dirs(home.clone(), home.join("maintenance-test-data"), None, None);
        let tool = CliTool::Pi;
        let _gate = super::super::activity::gate(&paths, tool, true).unwrap();
        let plan = Plan {
            launcher: home.join("pi"),
            target: home.join("entry.js"),
            prefix: home.clone(),
            node: Some(home.join("node")),
            npm: Some(home.join("npm")),
            package: expected_package(tool),
            version: "1.2.3".into(),
            method: CliUpdateMethod::Npm,
            stamp: [7; 32],
        };
        let fabricated = "00".repeat(32);
        assert!(!plan.matches(&paths, tool, &fabricated).unwrap());
        assert!(consume_review(&paths, tool, &fabricated, &plan).is_err());
        let first = plan.binding(&paths, tool).unwrap();
        let second = plan.binding(&paths, tool).unwrap();
        assert_ne!(first, second);
        assert!(!plan.matches(&paths, tool, &first).unwrap());
        let mut changed = plan.clone();
        changed.stamp[0] = 9;
        assert!(!changed.matches(&paths, tool, &second).unwrap());
        assert!(consume_review(&paths, tool, &second, &changed).is_err());
        assert!(plan.matches(&paths, tool, &second).unwrap());
        for fake_success in [true, false] {
            let binding = if fake_success {
                second.clone()
            } else {
                plan.binding(&paths, tool).unwrap()
            };
            // Never launch a real updater. Count dispatch only after durable
            // consumption, preserving the nonce even if the reply is lost.
            let mut dispatches = 0;
            if consume_review(&paths, tool, &binding, &plan).is_ok() {
                dispatches += 1;
                let _unchanged_or_failed = fake_success;
            }
            if consume_review(&paths, tool, &binding, &plan).is_ok() {
                dispatches += 1;
            }
            assert_eq!(dispatches, 1);
            assert!(!issued_review_exists(&paths, tool, &binding).unwrap());
        }
    }
    #[test]
    fn rejects_custom_shim_even_if_it_mentions_the_expected_package() {
        assert!(!standard_windows_shim(
            b"@ECHO off\nnode node_modules/@openai/codex/bin/codex.js %*",
            "node_modules\\@openai\\codex\\bin\\codex.js"
        ));
    }

    #[test]
    fn linked_package_and_script_runtime_are_rejected_before_execution() {
        let dir = tempfile::tempdir().unwrap();
        let source = dir.path().join("source");
        let linked = dir.path().join("linked");
        fs::create_dir_all(source.join("bin")).unwrap();
        fs::write(source.join("bin/codex.js"), b"fixture").unwrap();
        fs::write(
            source.join("package.json"),
            br#"{"name":"@openai/codex","version":"1.2.3","bin":{"codex":"bin/codex.js"}}"#,
        )
        .unwrap();
        assert!(manifest(&source, "@openai/codex", "codex").is_ok());
        #[cfg(windows)]
        crate::vault::junction(&linked, &source);
        #[cfg(unix)]
        std::os::unix::fs::symlink(&source, &linked).unwrap();
        assert!(manifest(&linked, "@openai/codex", "codex").is_err());
        let name = if cfg!(windows) { "node.exe" } else { "node" };
        let runtime = dir.path().join(name);
        fs::write(&runtime, b"#!/bin/sh\necho forbidden").unwrap();
        assert!(native_binary(&runtime, name).is_err());
    }

    #[test]
    fn expired_or_future_review_is_rejected() {
        let nonce = "0a".repeat(32);
        let ledger = ReviewLedger {
            high_water: 100,
            active: Some(IssuedReview {
                nonce: nonce.clone(),
                digest: "ab".repeat(32),
                issued_at: 100,
            }),
        };
        assert!(ledger.current(&nonce, 100 + REVIEW_TTL).is_some());
        assert!(ledger.current(&nonce, 100 + REVIEW_TTL + 1).is_none());
        assert!(ledger.current(&nonce, 99).is_none());
    }
}
