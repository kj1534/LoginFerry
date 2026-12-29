//! LoginFerry NSIS-only signed updates, with fixed origin and exact signed identity.
use minisign_verify::{PublicKey, Signature};
use reqwest::{blocking::Client, Url};
use semver::Version;
use serde::Deserialize;
use std::{
    io::{Read, Write},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc, Mutex,
    },
    time::Duration,
};

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum UpdateState {
    Idle,
    Checking,
    Available {
        version: String,
    },
    Downloading {
        version: String,
        downloaded: u64,
        total: Option<u64>,
    },
    Downloaded {
        version: String,
    },
    Installing {
        version: String,
    },
    InstallBlocked {
        version: String,
        message: String,
    },
    Launched,
    Error {
        message: String,
    },
}
#[derive(Clone)]
struct Source {
    endpoint: Url,
    base: String,
    key: String,
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct Asset {
    version: String,
    url: Url,
    file: String,
    signature: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    schema_version: u32,
    version: String,
    windows_x86_64: Entry,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    url: String,
    signature: String,
}
#[cfg(any(windows, test))]
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InstallConfig {
    schema_version: u32,
    version: String,
    endpoint: String,
    public_key: String,
}
struct Cached {
    asset: Asset,
    bytes: Vec<u8>,
}
struct Inner {
    source: Option<Source>,
    busy: AtomicBool,
    state: Mutex<UpdateState>,
    cache: Mutex<Option<Cached>>,
    waker: Mutex<Option<cpui::Waker>>,
}
#[derive(Clone)]
pub struct Updater(Arc<Inner>);
impl Default for Updater {
    fn default() -> Self {
        Self::new(false)
    }
}
type Result<T> = std::result::Result<T, String>;
const LIMIT: u64 = 512 * 1024 * 1024;
fn https(u: &Url) -> bool {
    u.scheme() == "https"
        && u.host_str().is_some()
        && u.username().is_empty()
        && u.password().is_none()
        && u.port().is_none()
        && u.fragment().is_none()
}
const MANIFEST_LIMIT: u64 = 1024 * 1024;
#[cfg(any(windows, test))]
const MARKER: &str = "loginferry-nsis-v1";
const FEED_NAME: &str = "loginferry-update.json";

fn stable_version(text: &str) -> Result<Version> {
    let version = Version::parse(text).map_err(|_| "invalid version")?;
    if !version.pre.is_empty() || !version.build.is_empty() || version.to_string() != text {
        return Err("unsupported release version".into());
    }
    Ok(version)
}
#[cfg(any(windows, test))]
fn read_small_file(dir: &std::path::Path, name: &str, max: u64) -> Option<String> {
    let path = dir.join(name);
    if !acct_path_guard::checked_metadata(&path, None)
        .ok()??
        .is_file()
    {
        return None;
    }
    let mut text = String::new();
    #[cfg(windows)]
    let file = {
        use std::os::windows::fs::OpenOptionsExt;
        std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(0x0020_0000)
            .open(&path)
            .ok()?
    };
    #[cfg(not(windows))]
    let file = std::fs::File::open(&path).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || acct_path_guard::is_indirect(&meta) || meta.len() > max {
        return None;
    }
    file.take(max + 1).read_to_string(&mut text).ok()?;
    (text.len() as u64 <= max).then_some(text)
}
#[cfg(windows)]
fn local_app_data() -> Option<std::path::PathBuf> {
    use std::{ffi::OsString, os::windows::ffi::OsStringExt, ptr::null_mut};
    use windows_sys::Win32::UI::Shell::{
        SHGetFolderPathW, CSIDL_LOCAL_APPDATA, SHGFP_TYPE_CURRENT,
    };
    // CSIDL_LOCAL_APPDATA for the effective current user, exactly as the
    // per-user installer resolves $LOCALAPPDATA. Do not trust process env.
    let mut buffer = [0u16; 260]; // SHGetFolderPathW requires MAX_PATH WCHARs.
    let status = unsafe {
        SHGetFolderPathW(
            null_mut(),
            CSIDL_LOCAL_APPDATA as i32,
            null_mut(),
            SHGFP_TYPE_CURRENT as u32,
            buffer.as_mut_ptr(),
        )
    };
    if status != 0 {
        return None;
    }
    let len = buffer.iter().position(|&c| c == 0)?;
    let path = std::path::PathBuf::from(OsString::from_wide(&buffer[..len]));
    path.is_absolute().then_some(path)
}

#[cfg(windows)]
fn installed_executable_path(
    local: &std::path::Path,
    actual: &std::path::Path,
) -> Option<std::path::PathBuf> {
    if !local.is_absolute() {
        return None;
    }
    let expected = local
        .join("Programs")
        .join("LoginFerry")
        .join("app")
        .join("account-switcher-desktop.exe");
    acct_path_guard::windows_strip_prefix(actual, &expected)?
        .as_os_str()
        .is_empty()
        .then_some(expected)
}

#[cfg(windows)]
fn installed_executable_is_regular(local: &std::path::Path) -> bool {
    // The OS-known folder is the trusted base (it can be a relocated profile).
    // Inspect every child independently; path-guard's process-env base list
    // must not let a spoofed LOCALAPPDATA obscure one of these components.
    let mut path = local.to_owned();
    for (name, directory) in [
        ("Programs", true),
        ("LoginFerry", true),
        ("app", true),
        ("account-switcher-desktop.exe", false),
    ] {
        path.push(name);
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            return false;
        };
        if acct_path_guard::is_indirect(&meta)
            || if directory {
                !meta.is_dir()
            } else {
                !meta.is_file()
            }
        {
            return false;
        }
    }
    true
}

impl Source {
    fn new(endpoint: &str, key: &str) -> Result<Self> {
        let endpoint = Url::parse(endpoint).map_err(|_| "invalid update URL")?;
        if !https(&endpoint)
            || endpoint.query().is_some()
            || endpoint.host_str() != Some("github.com")
        {
            return Err("untrusted update URL".into());
        }
        let s: Vec<_> = endpoint
            .path_segments()
            .ok_or("invalid update URL")?
            .collect();
        if s.len() != 6
            || s[..2].iter().any(|v| {
                v.is_empty()
                    || *v == "."
                    || *v == ".."
                    || !v
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            })
            || s[2..] != ["releases", "latest", "download", FEED_NAME]
        {
            return Err("invalid release endpoint".into());
        }
        let base = format!("https://github.com/{}/{}/releases/download/", s[0], s[1]);
        let key = key.trim();
        if key.len() > 4096 || key.lines().count() != 2 {
            return Err("invalid public key".into());
        }
        PublicKey::decode(key).map_err(|_| "invalid public key")?;
        Ok(Self {
            endpoint,
            base,
            key: key.to_owned(),
        })
    }
    #[cfg(any(windows, test))]
    fn from_install(
        dir: &std::path::Path,
        endpoint: &str,
        key: &str,
        version: &str,
    ) -> Option<Self> {
        if read_small_file(dir, "install-kind.txt", 128)?.trim() != MARKER {
            return None;
        }
        let config: InstallConfig =
            serde_json::from_str(&read_small_file(dir, "update-config.json", 8192)?).ok()?;
        // The sidecar is a receipt, not a trust anchor; changing it cannot authorize a different key or endpoint.
        if config.schema_version != 1
            || config.version != version
            || config.endpoint != endpoint
            || config.public_key.trim() != key.trim()
        {
            return None;
        }
        Self::new(endpoint, key).ok()
    }
    fn installed(demo: bool) -> Option<Self> {
        if demo || !cfg!(all(windows, target_arch = "x86_64")) {
            return None;
        }
        #[cfg(windows)]
        {
            let local = local_app_data()?;
            let exe = std::env::current_exe().ok()?;
            let expected = installed_executable_path(&local, &exe)?;
            if !installed_executable_is_regular(&local) {
                return None;
            }
            Self::from_install(
                expected.parent()?,
                option_env!("LOGIN_FERRY_UPDATE_ENDPOINT")?,
                option_env!("LOGIN_FERRY_UPDATE_PUBLIC_KEY")?,
                env!("CARGO_PKG_VERSION"),
            )
        }
        #[cfg(not(windows))]
        None
    }
    fn asset(&self, m: Manifest, current: &Version) -> Result<Option<Asset>> {
        if m.schema_version != 1 {
            return Err("unsupported update schema".into());
        }
        let v = stable_version(&m.version)?;
        if v <= *current {
            return Ok(None);
        }
        let e = m.windows_x86_64;
        let u = Url::parse(&e.url).map_err(|_| "invalid package URL")?;
        let prefix = format!("{}v{v}/", self.base);
        let file = e.url.strip_prefix(&prefix).ok_or("untrusted package URL")?;
        let expected = format!("LoginFerry_{v}_x64-setup.exe");
        if file != expected || !https(&u) || u.query().is_some() || u.as_str() != e.url {
            return Err("untrusted package identity".into());
        }
        if e.signature.len() > 8192 || e.signature.lines().count() != 4 {
            return Err("invalid signature".into());
        }
        let sig = Signature::decode(&e.signature).map_err(|_| "invalid signature")?;
        if sig.trusted_comment() != format!("version:{v}\tfile:{file}") {
            return Err("signed identity does not match manifest".into());
        }
        Ok(Some(Asset {
            version: v.to_string(),
            url: u,
            file: file.into(),
            signature: e.signature,
        }))
    }
    fn latest(&self) -> Result<Option<Asset>> {
        let response = client(self, 30)?
            .get(self.endpoint.clone())
            .send()
            .map_err(|_| "manifest request failed")?
            .error_for_status()
            .map_err(|_| "manifest unavailable")?;
        let mut bytes = Vec::new();
        response
            .take(MANIFEST_LIMIT + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| "manifest read failed")?;
        if bytes.len() as u64 > MANIFEST_LIMIT {
            return Err("manifest too large".into());
        }
        self.asset(
            serde_json::from_slice(&bytes).map_err(|_| "invalid manifest")?,
            &Version::parse(env!("CARGO_PKG_VERSION"))
                .map_err(|_| "invalid application version")?,
        )
    }
    fn verify(&self, a: &Asset, bytes: &[u8]) -> Result<()> {
        let key = PublicKey::decode(&self.key).map_err(|_| "invalid key")?;
        let sig = Signature::decode(&a.signature).map_err(|_| "invalid signature")?;
        let version = stable_version(&a.version)?;
        if a.file != format!("LoginFerry_{version}_x64-setup.exe")
            || bytes.len() as u64 > LIMIT
            || !bytes.starts_with(b"MZ")
        {
            return Err("wrong package identity, format or size".into());
        }
        key.verify(bytes, &sig, false)
            .map_err(|_| "installer signature verification failed")?;
        if sig.trusted_comment() != format!("version:{}\tfile:{}", a.version, a.file) {
            return Err("signed identity does not match manifest".into());
        }
        Ok(())
    }
}
fn redirect_allowed(releases: &str, url: &Url, previous: usize) -> bool {
    previous < 5
        && https(url)
        && match url.host_str() {
            Some("github.com") => url.as_str().starts_with(releases),
            Some("release-assets.githubusercontent.com" | "objects.githubusercontent.com") => true,
            _ => false,
        }
}
fn client(source: &Source, seconds: u64) -> Result<Client> {
    let releases = source.base.trim_end_matches("download/").to_owned();
    Client::builder()
        .timeout(Duration::from_secs(seconds))
        .connect_timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::custom(move |a| {
            if redirect_allowed(&releases, a.url(), a.previous().len()) {
                a.follow()
            } else {
                a.error("untrusted redirect")
            }
        }))
        .build()
        .map_err(|_| "update transport initialization failed".into())
}
// Only the installed desktop's own local store. This neither retrieves the
// enrollment contents for display nor starts a peer command or listener.
fn check_install_preconditions(store: &crate::store::DesktopStore) -> Result<()> {
    match store.enrollment_pending() {
        Ok(None) => {}
        Ok(Some(_)) => return Err("仍有未结的 SSH 配对操作。请先用当前版本核对原 Host 与原设备，确认结果后再安装桌面更新；不要重发邀请。".into()),
        Err(_) => return Err("无法安全读取 SSH 配对状态，暂不能安装桌面更新。请保留原记录，用当前版本核对原 Host 与原设备。".into()),
    }
    let host_root = store
        .root()
        .parent()
        .ok_or("无法确认本机 Host 目录，暂不能安装更新。")?
        .join("peer-host");
    let run_lock = host_root.join("run.lock");
    // The Host acquires this exact OS lock before starting its listener.
    // Never infer liveness from a stale lock file or read its registry/key
    // material. An inaccessible/non-regular path cannot establish quiescence.
    let unknown =
        || "无法确认本机 Host 是否已停止。请在原设备核对 Host 状态后再安装同包型更新。".to_owned();
    let Some(meta) = acct_path_guard::checked_metadata(&run_lock, None).map_err(|_| unknown())?
    else {
        return Ok(());
    };
    if !meta.is_file() {
        return Err(unknown());
    }
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        // Do not follow a final-component reparse-point substitution.
        options.custom_flags(0x0020_0000);
    }
    let lock = options.open(&run_lock).map_err(|_| unknown())?;
    let opened = lock.metadata().map_err(|_| unknown())?;
    if !opened.is_file()
        || acct_path_guard::is_indirect(&opened)
        || !acct_path_guard::checked_metadata(&run_lock, None)
            .map_err(|_| unknown())?
            .is_some_and(|m| m.is_file())
    {
        return Err(unknown());
    }
    match lock.try_lock() {
        Ok(()) => lock.unlock().map_err(|_| unknown()),
        Err(std::fs::TryLockError::WouldBlock) => Err("本机 Host 仍占用运行锁。请在原 Host 终端明确停止服务，并确认设备进入维护窗口，再安装同包型更新。更新后按原地址启动 Host，不要重新配对。".into()),
        Err(_) => Err(unknown()),
    }
}

fn check_current_install_preconditions() -> Result<()> {
    let store = crate::store::DesktopStore::new()
        .map_err(|_| "无法安全定位 SSH 配对目录，暂不能安装桌面更新。".to_owned())?;
    check_install_preconditions(&store)
}

impl Updater {
    pub fn new(demo: bool) -> Self {
        Self(Arc::new(Inner {
            source: Source::installed(demo),
            busy: AtomicBool::new(false),
            state: Mutex::new(UpdateState::Idle),
            cache: Mutex::new(None),
            waker: Mutex::new(None),
        }))
    }
    pub fn enabled(&self) -> bool {
        self.0.source.is_some()
    }
    pub fn busy(&self) -> bool {
        self.0.busy.load(Ordering::Acquire)
    }
    pub fn state(&self) -> UpdateState {
        self.0.state.lock().unwrap().clone()
    }
    pub fn set_waker(&self, waker: cpui::Waker) {
        *self.0.waker.lock().unwrap() = Some(waker);
    }
    fn wake(&self) {
        if let Some(w) = self.0.waker.lock().unwrap().as_ref() {
            w.wake();
        }
    }
    fn publish(&self, state: UpdateState) {
        *self.0.state.lock().unwrap() = state;
        self.wake();
    }
    fn run(&self, op: impl FnOnce(&Source) -> Result<()>) -> Result<()> {
        let source = self
            .0
            .source
            .as_ref()
            .ok_or("signed updates unavailable in this installation")?;
        self.0
            .busy
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .map_err(|_| "another update operation is running")?;
        struct Release<'a>(&'a Updater);
        impl Drop for Release<'_> {
            fn drop(&mut self) {
                self.0 .0.busy.store(false, Ordering::Release);
                self.0.wake();
            }
        }
        let _release = Release(self);
        let r = op(source);
        if let Err(message) = &r {
            self.publish(UpdateState::Error {
                message: message.clone(),
            });
        }
        r
    }
    pub fn check(&self) -> Result<()> {
        self.run(|s| {
            self.0.cache.lock().unwrap().take();
            self.publish(UpdateState::Checking);
            self.publish(match s.latest()? {
                Some(a) => UpdateState::Available { version: a.version },
                None => UpdateState::Idle,
            });
            Ok(())
        })
    }
    pub fn download(&self, version: &str) -> Result<()> {
        self.run(|s| {
            self.0.cache.lock().unwrap().take();
            self.publish(UpdateState::Checking);
            let asset = s
                .latest()?
                .filter(|a| a.version == version)
                .ok_or("selected update no longer available")?;
            let mut response = client(s, 180)?
                .get(asset.url.clone())
                .send()
                .map_err(|_| "download failed")?
                .error_for_status()
                .map_err(|_| "installer unavailable")?;
            let total = response.content_length();
            if total.is_some_and(|n| n > LIMIT) {
                return Err("installer too large".into());
            }
            let mut bytes = Vec::new();
            let mut buf = vec![0; 256 * 1024];
            loop {
                let n = response
                    .read(&mut buf)
                    .map_err(|_| "download interrupted")?;
                if n == 0 {
                    break;
                }
                if bytes.len() as u64 + n as u64 > LIMIT {
                    return Err("installer too large".into());
                }
                bytes.extend_from_slice(&buf[..n]);
                self.publish(UpdateState::Downloading {
                    version: version.into(),
                    downloaded: bytes.len() as u64,
                    total,
                });
            }
            s.verify(&asset, &bytes)?;
            *self.0.cache.lock().unwrap() = Some(Cached { asset, bytes });
            self.publish(UpdateState::Downloaded {
                version: version.into(),
            });
            Ok(())
        })
    }
    pub fn install(&self, version: &str) -> Result<()> {
        self.install_with(
            version,
            check_current_install_preconditions,
            Source::latest,
            launch,
        )
    }

    // Test seams permit an injected preflight and manifest with no network
    // access. Production always revalidates the signed asset and dispatches
    // only through the existing verified installer launcher.
    fn install_with(
        &self,
        version: &str,
        mut preflight: impl FnMut() -> Result<()>,
        latest: impl FnOnce(&Source) -> Result<Option<Asset>>,
        launch_installer: impl FnOnce(&Source, Cached) -> Result<()>,
    ) -> Result<()> {
        self.run(|source| {
            let mut cache = self.0.cache.lock().unwrap();
            if !cache.as_ref().is_some_and(|c| c.asset.version == version) {
                cache.take();
                return Err("download the selected installer first".into());
            }
            if let Err(message) = preflight() {
                self.publish(UpdateState::InstallBlocked {
                    version: version.into(),
                    message,
                });
                return Ok(());
            }
            self.publish(UpdateState::Installing {
                version: version.into(),
            });
            let c = cache.as_ref().expect("verified selected cache");
            let current = match latest(source) {
                Ok(current) => current,
                Err(error) => {
                    cache.take();
                    return Err(error);
                }
            };
            if current.as_ref() != Some(&c.asset) {
                cache.take();
                return Err("release changed or withdrawn; download the current update".into());
            }
            if let Err(error) = source.verify(&c.asset, &c.bytes) {
                cache.take();
                return Err(error);
            }
            if let Err(message) = preflight() {
                self.publish(UpdateState::InstallBlocked {
                    version: version.into(),
                    message,
                });
                return Ok(());
            }
            let c = cache.take().ok_or("download an installer first")?;
            drop(cache);
            launch_installer(source, c)?;
            self.publish(UpdateState::Launched);
            Ok(())
        })
    }
}
#[cfg(not(windows))]
fn launch(_: &Source, _: Cached) -> Result<()> {
    Err("automatic installation is unsupported on this platform".into())
}
#[cfg(windows)]
struct StagedInstaller {
    // Close the locked image and directory before the TempDir removes its tree.
    _file: std::fs::File,
    _directory: std::fs::File,
    dir: tempfile::TempDir,
    path: std::path::PathBuf,
}
#[cfg(windows)]
fn stage_installer(s: &Source, c: Cached) -> Result<StagedInstaller> {
    use std::{fs::OpenOptions, os::windows::fs::OpenOptionsExt};
    s.verify(&c.asset, &c.bytes)?;
    let dir = tempfile::Builder::new()
        .prefix("loginferry-update-")
        .tempdir()
        .map_err(|_| "could not stage installer")?;
    let path = dir.path().join(&c.asset.file);
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .open(&path)
        .map_err(|_| "could not create installer")?;
    file.write_all(&c.bytes)
        .and_then(|_| file.sync_all())
        .map_err(|_| "could not persist installer")?;
    drop(file);
    if !acct_path_guard::checked_metadata(&path, Some(dir.path()))
        .map_err(|_| "unsafe installer path")?
        .is_some_and(|m| m.is_file())
    {
        return Err("unsafe installer path".into());
    }
    // Keep both the directory and exact verified file open without delete (and
    // the file without write) sharing until CreateProcess has opened the image.
    // No reparse point can stand in for either object.
    let hold_dir = OpenOptions::new()
        .read(true)
        .share_mode(0x1 | 0x2)
        .custom_flags(0x0200_0000 | 0x0020_0000)
        .open(dir.path())
        .map_err(|_| "could not hold staged installer directory")?;
    let staged = OpenOptions::new()
        .read(true)
        .share_mode(0x1)
        .custom_flags(0x0020_0000)
        .open(&path)
        .map_err(|_| "could not hold staged installer")?;
    let dir_meta = hold_dir
        .metadata()
        .map_err(|_| "unsafe installer directory")?;
    let meta = staged.metadata().map_err(|_| "unsafe installer file")?;
    if !dir_meta.is_dir()
        || acct_path_guard::is_indirect(&dir_meta)
        || !meta.is_file()
        || acct_path_guard::is_indirect(&meta)
        || meta.len() != c.bytes.len() as u64
    {
        return Err("unsafe installer path".into());
    }
    let mut reread = Vec::new();
    (&staged)
        .take(LIMIT + 1)
        .read_to_end(&mut reread)
        .map_err(|_| "could not re-read installer")?;
    s.verify(&c.asset, &reread)?;
    Ok(StagedInstaller {
        _file: staged,
        _directory: hold_dir,
        dir,
        path,
    })
}
#[cfg(windows)]
fn launch(s: &Source, c: Cached) -> Result<()> {
    use std::process::{Command, Stdio};
    let staged = stage_installer(s, c)?;
    // The installer waits (bounded) for this application's normal exit and all
    // installed companions. It never kills them, never relaunches the app.
    Command::new(&staged.path)
        .arg("/LFUPDATE")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "could not launch signed installer")?;
    let _ = staged.dir.keep();
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn update_preflight_blocks_existing_pending_and_invalid_marker_without_touching_files() {
        use crate::store::{DesktopStore, EnrollmentMarker, EnrollmentPhase};
        let temp = tempfile::tempdir().unwrap();
        let desktop = temp.path().join("desktop");
        let store = DesktopStore::with_root(&desktop);
        assert!(check_install_preconditions(&store).is_ok());
        assert!(!desktop.exists());
        let marker = EnrollmentMarker {
            version: 1,
            host: acct_peer::HostBinding {
                host_id: "a".repeat(64),
                endpoint: "127.0.0.1:34177".parse().unwrap(),
                host_fingerprint: "b".repeat(64),
            },
            host_scope: "c".repeat(64),
            route: "d".repeat(64),
            executable: None,
            agent_scope: None,
            device_id: None,
            generation: None,
            rotation_proof_id: None,
            phase: EnrollmentPhase::Preparing,
        };
        let reservation = store.reserve_enrollment().unwrap();
        let path = desktop.join("ssh-enrollment-pending-v1.json");
        store
            .set_enrollment_pending(&reservation, None, Some(&marker))
            .unwrap();
        let before = std::fs::read(&path).unwrap();
        assert!(check_install_preconditions(&store)
            .unwrap_err()
            .contains("未结的 SSH"));
        assert_eq!(before, std::fs::read(&path).unwrap());
        store
            .set_enrollment_pending(&reservation, Some(&marker), None)
            .unwrap();
        assert!(check_install_preconditions(&store).is_ok()); // valid completed marker is allowed
        std::fs::write(&path, b"malformed fixture").unwrap();
        assert!(check_install_preconditions(&store)
            .unwrap_err()
            .contains("无法安全读取"));
        assert_eq!(std::fs::read(&path).unwrap(), b"malformed fixture");
        std::fs::remove_file(&path).unwrap();
        std::fs::create_dir(&path).unwrap(); // unexpected non-file marker, not silently absent
        assert!(check_install_preconditions(&store).is_err());
    }

    #[test]
    fn update_preflight_distinguishes_held_and_stale_host_run_lock_without_registry() {
        let temp = tempfile::tempdir().unwrap();
        let desktop = temp.path().join("desktop");
        let store = crate::store::DesktopStore::with_root(&desktop);
        let host = temp.path().join("peer-host");
        std::fs::create_dir(&host).unwrap();
        let path = host.join("run.lock");
        assert!(check_install_preconditions(&store).is_ok());
        assert!(!path.exists());
        let lock = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(&path)
            .unwrap();
        assert!(check_install_preconditions(&store).is_ok()); // existing file is not liveness
        lock.try_lock().unwrap();
        assert!(check_install_preconditions(&store)
            .unwrap_err()
            .contains("占用运行锁"));
        lock.unlock().unwrap();
        assert!(check_install_preconditions(&store).is_ok());
        assert!(!host.join("state").exists()); // never opened or fabricated a registry
        assert!(!desktop.exists()); // preflight never created a desktop store
    }

    #[test]
    fn demo_disabled() {
        assert!(!Updater::new(true).enabled());
    }
    // Public-only fixture emitted by the actual new signer using a disposable
    // generated test key; the secret was never persisted or included.
    fn manifest_fixture() -> (Source, serde_json::Value) {
        let fixture: serde_json::Value =
            serde_json::from_str(include_str!("updater-test-fixture.json")).unwrap();
        let source = Source::new(
            "https://github.com/example/project/releases/latest/download/loginferry-update.json",
            fixture["public"].as_str().unwrap(),
        )
        .unwrap();
        (source, fixture["manifest"].clone())
    }
    fn signed_update_fixture() -> (Source, Asset) {
        let (source, json) = manifest_fixture();
        let manifest = serde_json::from_value(json).unwrap();
        let asset = source
            .asset(manifest, &Version::parse("0.0.0").unwrap())
            .unwrap()
            .unwrap();
        (source, asset)
    }

    #[test]
    fn manifest_exact_target_and_no_legacy_feed() {
        let (source, fixture) = manifest_fixture();
        let current = Version::parse("0.0.0").unwrap();
        let parse = |value: serde_json::Value| serde_json::from_value::<Manifest>(value);
        assert_eq!(
            source
                .asset(parse(fixture.clone()).unwrap(), &current)
                .unwrap()
                .unwrap()
                .file,
            "LoginFerry_0.4.1_x64-setup.exe"
        );
        assert!(source
            .asset(
                parse(fixture.clone()).unwrap(),
                &Version::parse("2.0.0").unwrap()
            )
            .unwrap()
            .is_none());
        let mut changed = fixture.clone();
        changed["schema_version"] = 2.into();
        assert!(source.asset(parse(changed).unwrap(), &current).is_err());
        let mut changed = fixture.clone();
        changed["windows_x86_64"]["url"] = "https://github.com/elsewhere/project/releases/download/v0.4.1/LoginFerry_0.4.1_x64-setup.exe".into();
        assert!(source.asset(parse(changed).unwrap(), &current).is_err());
        let mut changed = fixture.clone();
        changed["version"] = "0.4.2".into();
        changed["windows_x86_64"]["url"] =
            "https://github.com/example/project/releases/download/v0.4.2/LoginFerry_0.4.2_x64-setup.exe".into();
        assert!(source.asset(parse(changed).unwrap(), &current).is_err());
        let mut changed = fixture.clone();
        changed["version"] = "0.4.1-beta".into();
        assert!(source.asset(parse(changed).unwrap(), &current).is_err());
        assert!(parse(serde_json::json!({"version":"0.4.1","platforms":{}})).is_err());
        assert!(Source::new(
            "https://github.com/example/project/releases/latest/download/latest.json",
            &source.key
        )
        .is_err());
        assert!(Source::new(
            "https://github.com/example/project/releases/latest/download/loginferry-update.json",
            "base64-legacy-wrapper"
        )
        .is_err());
    }
    #[test]
    fn redirects_stay_on_configured_release_and_known_https_asset_hosts() {
        let (source, _) = manifest_fixture();
        let releases = source.base.trim_end_matches("download/");
        let allowed = |url: &str, hops| redirect_allowed(releases, &Url::parse(url).unwrap(), hops);
        assert!(allowed(
            "https://github.com/example/project/releases/download/v0.4.1/loginferry-update.json",
            1
        ));
        assert!(allowed(
            "https://release-assets.githubusercontent.com/download?temporary=1",
            2
        ));
        assert!(allowed("https://objects.githubusercontent.com/path", 2));
        assert!(!allowed(
            "https://github.com/other/project/releases/download/v0.4.1/loginferry-update.json",
            1
        ));
        assert!(!allowed("https://github.com/example/project/issues", 1));
        assert!(!allowed(
            "http://release-assets.githubusercontent.com/download",
            2
        ));
        assert!(!allowed("https://evil.example/project", 1));
        assert!(!allowed(
            "https://name@release-assets.githubusercontent.com/download",
            2
        ));
        assert!(!allowed(
            "https://release-assets.githubusercontent.com:444/download",
            2
        ));
        assert!(!allowed(
            "https://release-assets.githubusercontent.com/download",
            5
        ));
    }
    #[cfg(windows)]
    #[test]
    fn installed_path_is_exact_under_the_os_known_folder() {
        use std::path::Path;
        let local = Path::new(r"D:\Redirected\Local");
        let good =
            Path::new(r"D:\Redirected\Local\Programs\LoginFerry\app\account-switcher-desktop.exe");
        assert_eq!(
            installed_executable_path(local, good).as_deref(),
            Some(good)
        );
        for wrong in [
            r"C:\Redirected\Local\Programs\LoginFerry\app\account-switcher-desktop.exe",
            r"D:\Redirected\Local-elsewhere\Programs\LoginFerry\app\account-switcher-desktop.exe",
            r"D:\Redirected\Local\Programs\LoginFerry-copy\app\account-switcher-desktop.exe",
            r"D:\Redirected\Local\Programs\LoginFerry\account-switcher-desktop.exe",
            r"D:\Redirected\Local\Programs\LoginFerry\app\account-switcher-desktop.exe.bak",
            r"D:\Redirected\Local\Programs\LoginFerry\app\account-switcher-desktop.exe\other",
        ] {
            assert!(installed_executable_path(local, Path::new(wrong)).is_none());
        }
        assert!(installed_executable_path(Path::new("relative"), good).is_none());
    }

    #[cfg(windows)]
    #[test]
    fn installed_path_requires_regular_direct_components() {
        let root = tempfile::tempdir().unwrap();
        let app = root.path().join("Programs/LoginFerry/app");
        std::fs::create_dir_all(&app).unwrap();
        let exe = app.join("account-switcher-desktop.exe");
        assert!(!installed_executable_is_regular(root.path()));
        std::fs::create_dir(&exe).unwrap();
        assert!(!installed_executable_is_regular(root.path()));
        std::fs::remove_dir(&exe).unwrap();
        std::fs::write(&exe, b"synthetic fixture only").unwrap();
        assert!(installed_executable_is_regular(root.path()));
    }

    #[test]
    fn exact_install_receipt_never_changes_the_compiled_trust_anchor() {
        let (source, _) = manifest_fixture();
        let root = tempfile::tempdir().unwrap();
        let endpoint = source.endpoint.as_str();
        let key = source.key.as_str();
        let version = "0.4.1";
        assert!(Source::from_install(root.path(), endpoint, key, version).is_none());
        let marker = root.path().join("install-kind.txt");
        let config = root.path().join("update-config.json");
        let json = serde_json::json!({
            "schema_version":1, "version":version, "endpoint":endpoint, "public_key":key
        });
        std::fs::write(&config, serde_json::to_vec(&json).unwrap()).unwrap();
        std::fs::write(&marker, b"nsis").unwrap();
        assert!(Source::from_install(root.path(), endpoint, key, version).is_none());
        std::fs::write(&marker, MARKER).unwrap();
        assert!(Source::from_install(root.path(), endpoint, key, version).is_some());
        assert!(Source::from_install(root.path(), endpoint, key, "0.4.2").is_none());
        let mut changed = json.clone();
        changed["public_key"] = "attacker public key".into();
        std::fs::write(&config, serde_json::to_vec(&changed).unwrap()).unwrap();
        assert!(Source::from_install(root.path(), endpoint, key, version).is_none());
        let mut changed = json.clone();
        changed["endpoint"] =
            "https://github.com/elsewhere/project/releases/latest/download/loginferry-update.json"
                .into();
        std::fs::write(&config, serde_json::to_vec(&changed).unwrap()).unwrap();
        assert!(Source::from_install(root.path(), endpoint, key, version).is_none());
        std::fs::write(&config, b"not JSON").unwrap();
        assert!(Source::from_install(root.path(), endpoint, key, version).is_none());
    }

    #[test]
    fn blocked_install_keeps_only_exact_cached_asset_and_rechecks_every_time() {
        use std::cell::Cell;
        let (source, asset) = signed_update_fixture();
        let updater = Updater(Arc::new(Inner {
            source: Some(source),
            busy: AtomicBool::new(false),
            state: Mutex::new(UpdateState::Downloaded {
                version: asset.version.clone(),
            }),
            cache: Mutex::new(Some(Cached {
                asset: asset.clone(),
                bytes: b"MZ fixture".to_vec(),
            })),
            waker: Mutex::new(None),
        }));
        let checks = Cell::new(0);
        let mut check = || {
            checks.set(checks.get() + 1);
            if checks.get() == 2 {
                Err("synthetic preflight blocked".into())
            } else {
                Ok(())
            }
        };
        updater
            .install_with(
                &asset.version,
                &mut check,
                |_| Ok(Some(asset.clone())),
                |_, _| panic!("blocked installer launched"),
            )
            .unwrap();
        assert_eq!(checks.get(), 2);
        assert!(
            matches!(updater.state(),UpdateState::InstallBlocked{version,..} if version==asset.version)
        );
        assert!(updater.0.cache.lock().unwrap().is_some());
        // A changed release is a general error, not a retryable preflight block.
        let mut changed = asset.clone();
        changed.signature = "changed".into();
        assert!(updater
            .install_with(
                &asset.version,
                || Ok(()),
                |_| Ok(Some(changed)),
                |_, _| panic!("changed installer launched")
            )
            .is_err());
        assert!(matches!(updater.state(), UpdateState::Error { .. }));
        assert!(updater.0.cache.lock().unwrap().is_none());

        *updater.0.cache.lock().unwrap() = Some(Cached {
            asset: asset.clone(),
            bytes: b"MZ fixture".to_vec(),
        });
        let reads = Cell::new(0);
        updater
            .install_with(
                &asset.version,
                || Err("first check blocked".into()),
                |_| {
                    reads.set(reads.get() + 1);
                    Ok(Some(asset.clone()))
                },
                |_, _| panic!("blocked installer launched"),
            )
            .unwrap();
        assert_eq!(reads.get(), 0);
        assert!(matches!(
            updater.state(),
            UpdateState::InstallBlocked { .. }
        ));
        let mut launched = false;
        updater
            .install_with(
                &asset.version,
                || Ok(()),
                |_| Ok(Some(asset.clone())),
                |_, cached| {
                    assert_eq!(cached.asset, asset);
                    launched = true;
                    Ok(())
                },
            )
            .unwrap();
        assert!(launched);
        assert_eq!(updater.state(), UpdateState::Launched);
        assert!(updater.0.cache.lock().unwrap().is_none());
    }

    #[cfg(windows)]
    #[test]
    fn staged_installer_is_reverified_and_cannot_be_replaced_while_held() {
        let (source, asset) = signed_update_fixture();
        assert!(stage_installer(
            &source,
            Cached {
                asset: asset.clone(),
                bytes: b"MZ tampered".to_vec()
            }
        )
        .is_err());
        let staged = stage_installer(
            &source,
            Cached {
                asset,
                bytes: b"MZ fixture".to_vec(),
            },
        )
        .unwrap();
        assert_eq!(std::fs::read(&staged.path).unwrap(), b"MZ fixture");
        assert!(std::fs::OpenOptions::new()
            .write(true)
            .open(&staged.path)
            .is_err());
        assert!(std::fs::remove_file(&staged.path).is_err());
        let path = staged.dir.path().to_owned();
        drop(staged);
        assert!(!path.exists());
    }

    #[test]
    fn signed_installer_rejects_mutation_and_wrong_identity() {
        let (source, asset) = signed_update_fixture();
        assert!(source.verify(&asset, b"MZ fixture").is_ok());
        assert!(source.verify(&asset, b"MZ tampered").is_err());
        let mut changed = asset.clone();
        changed.version = "2.0.1".into();
        assert!(source.verify(&changed, b"MZ fixture").is_err());
        changed = asset.clone();
        changed.file = "LoginFerry_0.4.1_arm64-setup.exe".into();
        assert!(source.verify(&changed, b"MZ fixture").is_err());
        changed.signature.clear();
        assert!(source.verify(&changed, b"MZ fixture").is_err());
    }
}
