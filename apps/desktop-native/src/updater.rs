//! Fixed-origin signed updates, with package-kind and signed version binding.
use base64::{engine::general_purpose::STANDARD, Engine};
use minisign_verify::{PublicKey, Signature};
use reqwest::{blocking::Client, Url};
use semver::Version;
use serde::Deserialize;
use std::{
    collections::BTreeMap,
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
    kind: &'static str,
    arch: &'static str,
}
#[derive(Clone, Debug, PartialEq, Eq)]
struct Asset {
    version: String,
    url: Url,
    file: String,
    signature: String,
}
#[derive(Deserialize)]
struct Manifest {
    version: String,
    platforms: BTreeMap<String, Entry>,
}
#[derive(Deserialize)]
struct Entry {
    url: String,
    signature: String,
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
fn decode(s: &str) -> Result<String> {
    String::from_utf8(
        STANDARD
            .decode(s.trim())
            .map_err(|_| "invalid update metadata encoding")?,
    )
    .map_err(|_| "invalid update metadata encoding".into())
}
impl Source {
    fn new(endpoint: &str, key: &str, kind: &'static str, arch: &'static str) -> Result<Self> {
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
                    || !v
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
            })
            || s[2..] != ["releases", "latest", "download", "latest.json"]
        {
            return Err("invalid release endpoint".into());
        }
        let base = format!("https://github.com/{}/{}/releases/download/", s[0], s[1]);
        let key = decode(key)?;
        PublicKey::decode(&key).map_err(|_| "invalid public key")?;
        Ok(Self {
            endpoint,
            base,
            key,
            kind,
            arch,
        })
    }
    fn installed(demo: bool) -> Option<Self> {
        if demo || !cfg!(windows) {
            return None;
        }
        let dir = std::env::current_exe().ok()?.parent()?.to_owned();
        let marker = dir.join("install-kind.txt");
        if !acct_path_guard::checked_metadata(&marker, Some(&dir))
            .ok()??
            .is_file()
        {
            return None;
        }
        let kind = match std::fs::read_to_string(marker).ok()?.trim() {
            "nsis" => "nsis",
            "msi" => "msi",
            _ => return None,
        };
        let arch = match std::env::consts::ARCH {
            "x86_64" => "x64",
            "aarch64" => "arm64",
            _ => return None,
        };
        Self::new(
            option_env!("TAURI_UPDATER_ENDPOINT")?,
            option_env!("TAURI_SIGNING_PUBLIC_KEY")?,
            kind,
            arch,
        )
        .ok()
    }
    fn asset(&self, m: Manifest, current: &Version) -> Result<Option<Asset>> {
        let v = Version::parse(&m.version).map_err(|_| "invalid version")?;
        if v <= *current {
            return Ok(None);
        }
        if !v.build.is_empty() {
            return Err("unsupported version".into());
        }
        let arch = if self.arch == "x64" {
            "x86_64"
        } else {
            "aarch64"
        };
        let e = m
            .platforms
            .get(&format!("windows-{arch}-{}", self.kind))
            .ok_or("no update for installed package type and architecture")?;
        let u = Url::parse(&e.url).map_err(|_| "invalid package URL")?;
        let prefix = format!("{}v{v}/", self.base);
        let file = e.url.strip_prefix(&prefix).ok_or("untrusted package URL")?;
        let stem = format!("AccountSwitcher_{v}_{}", self.arch);
        let expected = if self.kind == "nsis" {
            format!("{stem}-setup.exe")
        } else {
            format!("{stem}_zh-CN.msi")
        };
        if file != expected || !https(&u) || u.query().is_some() || u.as_str() != e.url {
            return Err("untrusted package identity".into());
        }
        Ok(Some(Asset {
            version: v.to_string(),
            url: u,
            file: file.into(),
            signature: e.signature.clone(),
        }))
    }
    fn latest(&self) -> Result<Option<Asset>> {
        let response = client(30)?
            .get(self.endpoint.clone())
            .send()
            .map_err(|_| "manifest request failed")?
            .error_for_status()
            .map_err(|_| "manifest unavailable")?;
        let mut bytes = Vec::new();
        response
            .take(1024 * 1024 + 1)
            .read_to_end(&mut bytes)
            .map_err(|_| "manifest read failed")?;
        if bytes.len() > 1024 * 1024 {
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
        let sig = Signature::decode(&decode(&a.signature)?).map_err(|_| "invalid signature")?;
        key.verify(bytes, &sig, false)
            .map_err(|_| "installer signature verification failed")?;
        for (field, expected) in [("version:", a.version.as_str()), ("file:", a.file.as_str())] {
            let mut values = sig
                .trusted_comment()
                .split('\t')
                .filter_map(|v| v.strip_prefix(field));
            if values.next() != Some(expected) || values.next().is_some() {
                return Err("signed identity does not match manifest".into());
            }
        }
        let magic: &[u8] = if self.kind == "nsis" {
            b"MZ"
        } else {
            &[0xd0, 0xcf, 0x11, 0xe0, 0xa1, 0xb1, 0x1a, 0xe1]
        };
        if !bytes.starts_with(magic) {
            return Err("wrong package format".into());
        }
        Ok(())
    }
}
fn client(seconds: u64) -> Result<Client> {
    Client::builder()
        .timeout(Duration::from_secs(seconds))
        .connect_timeout(Duration::from_secs(10))
        .redirect(reqwest::redirect::Policy::custom(|a| {
            if a.previous().len() >= 5
                || !https(a.url())
                || !matches!(
                    a.url().host_str(),
                    Some(
                        "github.com"
                            | "release-assets.githubusercontent.com"
                            | "objects.githubusercontent.com"
                    )
                )
            {
                a.error("untrusted redirect")
            } else {
                a.follow()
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
            let mut response = client(180)?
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
fn launch(s: &Source, c: Cached) -> Result<()> {
    use std::{
        fs::OpenOptions,
        os::windows::ffi::OsStringExt,
        path::PathBuf,
        process::{Command, Stdio},
    };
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
    s.verify(
        &c.asset,
        &std::fs::read(&path).map_err(|_| "could not re-read installer")?,
    )?;
    let mut cmd = if s.kind == "nsis" {
        let mut cmd = Command::new(&path);
        // The matching Tauri-bundler NSIS template recognizes these fixed update/reopen flags.
        cmd.args(["/P", "/R", "/UPDATE"]);
        cmd
    } else {
        let mut buf = vec![0u16; 32768];
        let n = unsafe {
            windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW(
                buf.as_mut_ptr(),
                buf.len() as u32,
            )
        } as usize;
        if n == 0 || n >= buf.len() {
            return Err("system installer location unavailable".into());
        }
        let exe = PathBuf::from(std::ffi::OsString::from_wide(&buf[..n])).join("msiexec.exe");
        let mut cmd = Command::new(exe);
        cmd.arg("/i")
            .arg(&path)
            .args(["/passive", "/norestart", "AUTOLAUNCHAPP=True"]);
        cmd
    };
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|_| "could not launch signed installer")?;
    let _ = dir.keep();
    Ok(())
}
#[cfg(test)]
mod tests {
    use super::*;
    const KEY:&str="untrusted comment: minisign public key: A49EF4746FA6E6D7\nRWTX5qZvdPSepDGWg2bz8n6ArQnBMwgQK1geVosorcbLzcunD+KJ+cYe";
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
    #[test]
    fn manifest_exact_target() {
        let source = Source::new(
            "https://github.com/example/project/releases/latest/download/latest.json",
            &STANDARD.encode(KEY),
            "nsis",
            "x64",
        )
        .unwrap();
        let manifest = |version: &str, url: &str, key: &str| Manifest {
            version: version.into(),
            platforms: BTreeMap::from([(
                key.into(),
                Entry {
                    url: url.into(),
                    signature: "fixture".into(),
                },
            )]),
        };
        let current = Version::parse("1.0.0").unwrap();
        let url="https://github.com/example/project/releases/download/v2.0.0/AccountSwitcher_2.0.0_x64-setup.exe";
        assert!(source
            .asset(manifest("2.0.0", url, "windows-x86_64-nsis"), &current)
            .unwrap()
            .is_some());
        assert!(source
            .asset(manifest("0.9.0", url, "windows-x86_64-nsis"), &current)
            .unwrap()
            .is_none());
        assert!(source
            .asset(manifest("2.0.0", url, "windows-x86_64-msi"), &current)
            .is_err());
        assert!(source
            .asset(
                manifest(
                    "2.0.0",
                    "https://example.invalid/payload.exe",
                    "windows-x86_64-nsis"
                ),
                &current
            )
            .is_err());
    }

    #[test]
    fn native_candidate_upgrades_030_with_exact_installer_type() {
        let current = Version::parse("0.3.0").unwrap();
        let next = env!("CARGO_PKG_VERSION");
        assert!(Version::parse(next).unwrap() > current);
        for (format, label, suffix) in [
            ("nsis", "windows-x86_64-nsis", "x64-setup.exe"),
            ("msi", "windows-x86_64-msi", "x64_zh-CN.msi"),
        ] {
            let source = Source::new(
                "https://github.com/example/project/releases/latest/download/latest.json",
                &STANDARD.encode(KEY),
                format,
                "x64",
            )
            .unwrap();
            let asset = format!("AccountSwitcher_{next}_{suffix}");
            let manifest = Manifest {
                version: next.into(),
                platforms: BTreeMap::from([(
                    label.into(),
                    Entry {
                        url: format!(
                            "https://github.com/example/project/releases/download/v{next}/{asset}"
                        ),
                        signature: "fixture".into(),
                    },
                )]),
            };
            assert_eq!(
                source.asset(manifest, &current).unwrap().unwrap().file,
                asset
            );
        }
    }

    fn signed_update_fixture() -> (Source, Asset) {
        const PUBLIC: &str = "dW50cnVzdGVkIGNvbW1lbnQ6IGRpc3Bvc2FibGUgdGVzdCBrZXkKUldRQkFRRUJBUUVCQVUwL1hnaGtvYjVUaHRPSVRLZDY0UDhyYzVnbTFDcFh1SWdSb2p5UW1jNlE=";
        const PROOF: &str = "dW50cnVzdGVkIGNvbW1lbnQ6IGZpeHR1cmUKUlVRQkFRRUJBUUVCQWFuREN5Y2xEdkFBek0yV21GajlYMEhXdTdvQzdhcGFnekIwM0luQVRCYklBWDZ0VlAveWhYZGZZQVlNeDAxWUdLNDJPM0w4enNOc2RNaW0rNnBtdmdFPQp0cnVzdGVkIGNvbW1lbnQ6IHRpbWVzdGFtcDoxCWZpbGU6QWNjb3VudFN3aXRjaGVyXzIuMC4wX3g2NC1zZXR1cC5leGUJdmVyc2lvbjoyLjAuMApPYVMwdEJLb092eTNxRkc1YjFYVGR1bDQ0WHhMYVh1VG9hR3hnU3B1dloxM1RDQXc2WHpVNVJYTW04VTh6S20rS0JjclpidloyemI0aVdQb1kvVFpEZz09";
        let source = Source::new(
            "https://github.com/example/project/releases/latest/download/latest.json",
            PUBLIC,
            "nsis",
            "x64",
        )
        .unwrap();
        let asset = Asset { version:"2.0.0".into(), file:"AccountSwitcher_2.0.0_x64-setup.exe".into(), url:Url::parse("https://github.com/example/project/releases/download/v2.0.0/AccountSwitcher_2.0.0_x64-setup.exe").unwrap(), signature:PROOF.into() };
        (source, asset)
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

    #[test]
    fn signed_installer_rejects_mutation_and_wrong_identity() {
        let (source, asset) = signed_update_fixture();
        assert!(source.verify(&asset, b"MZ fixture").is_ok());
        assert!(source.verify(&asset, b"MZ tampered").is_err());
        let mut changed = asset.clone();
        changed.version = "2.0.1".into();
        assert!(source.verify(&changed, b"MZ fixture").is_err());
        changed = asset.clone();
        changed.file = "AccountSwitcher_2.0.0_arm64-setup.exe".into();
        assert!(source.verify(&changed, b"MZ fixture").is_err());
        changed.signature.clear();
        assert!(source.verify(&changed, b"MZ fixture").is_err());
    }
}
