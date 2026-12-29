//! Native host lifecycle. Activation is a request to show the window, not an IPC
//! command channel. The same process owns the tray and desktop operation model.
use cpui::{AppControl, Bitmap, Color, Locale, Options, Theme, Waker, Window};
use cpui_desktop::{Acquired, SingleInstance, Tray, TrayEvent, TrayItem, TrayMenu};

const APP_ID: &str = "io.github.account-switcher.desktop";
const DEMO_ID: &str = "io.github.account-switcher.desktop.demo";
#[cfg(any(windows, test))]
const LEGACY_MUTEX_NAME: &str = "io.github.account-switcher.desktop-sim";

#[cfg(any(windows, test))]
fn legacy_mutex_fresh(handle_valid: bool, last_error: u32) -> bool {
    handle_valid && last_error == 0
}

#[cfg(windows)]
struct LegacyMutex(windows_sys::Win32::Foundation::HANDLE);

#[cfg(windows)]
impl LegacyMutex {
    fn acquire() -> Result<Self, String> {
        use windows_sys::Win32::{
            Foundation::{CloseHandle, GetLastError, SetLastError, ERROR_ALREADY_EXISTS},
            System::Threading::CreateMutexW,
        };
        let name: Vec<u16> = LEGACY_MUTEX_NAME.encode_utf16().chain(Some(0)).collect();
        // Tauri single-instance 2.5.5 (without semver) tests existence of
        // this session-local mutex. We hold the same object for the life of
        // the production host, but do not create a Tauri activation window.
        let (handle, last_error) = unsafe {
            SetLastError(0);
            let handle = CreateMutexW(std::ptr::null(), 1, name.as_ptr());
            (handle, GetLastError())
        };
        if legacy_mutex_fresh(!handle.is_null(), last_error) {
            return Ok(Self(handle));
        }
        if !handle.is_null() {
            // ERROR_ALREADY_EXISTS does not grant ownership. Do not release
            // the other application's mutex; only close the returned handle.
            unsafe {
                CloseHandle(handle);
            }
        }
        if last_error == ERROR_ALREADY_EXISTS {
            Err("请先关闭旧版 AccountSwitcher 桌面程序，再启动 LoginFerry。".into())
        } else {
            Err("无法确认旧版 AccountSwitcher 实例是否退出，请核对后重试。".into())
        }
    }
}

#[cfg(windows)]
impl Drop for LegacyMutex {
    fn drop(&mut self) {
        use windows_sys::Win32::{Foundation::CloseHandle, System::Threading::ReleaseMutex};
        // The host is owned by the desktop event thread. Only release our
        // successfully created mutex, and close the existence guard.
        unsafe {
            ReleaseMutex(self.0);
            CloseHandle(self.0);
        }
    }
}

fn app_id(demo: bool) -> &'static str {
    if demo {
        DEMO_ID
    } else {
        APP_ID
    }
}

pub fn window_options(demo: bool) -> Options {
    let options = Options::new(if demo {
        "LoginFerry · 演示"
    } else {
        "LoginFerry"
    })
    .app_id(app_id(demo))
    .locale(Locale::zh_cn())
    .themes(
        Theme::light()
            .with_accent(Color::hex(0x244fc0))
            .with_font_size(14.0),
        Theme::dark()
            .with_accent(Color::hex(0x9bb8ff))
            .with_font_size(14.0),
    )
    .size(1200, 780)
    .min_size(900, 600);
    match Bitmap::from_png(include_bytes!("../icons/32x32.png")) {
        Ok(icon) => options.icon(icon),
        Err(_) => options,
    }
}

pub struct Host {
    instance: SingleInstance,
    #[cfg(windows)]
    _legacy_mutex: Option<LegacyMutex>,
    tray: Option<Tray>,
    tray_attempted: bool,
    demo: bool,
    pending_hide: bool,
    waker: Option<Waker>,
}

impl Host {
    pub fn acquire(demo: bool) -> Result<Option<Self>, String> {
        // Never transmit a CLI argument to another process. The activation is
        // only a request to show the main window, and its cwd is ignored.
        match SingleInstance::acquire_with(app_id(demo), std::iter::empty::<std::ffi::OsString>()) {
            Ok(Acquired::Held(instance)) => {
                #[cfg(windows)]
                let legacy_mutex = if demo {
                    None
                } else {
                    Some(LegacyMutex::acquire()?)
                };
                if !demo {
                    reject_old_instance()?;
                }
                Ok(Some(Self {
                    instance,
                    #[cfg(windows)]
                    _legacy_mutex: legacy_mutex,
                    tray: None,
                    tray_attempted: false,
                    demo,
                    pending_hide: false,
                    waker: None,
                }))
            }
            Ok(Acquired::Forwarded) => Ok(None),
            Err(_) => {
                Err("另一个 LoginFerry 实例可能正在运行，无法安全启动。请关闭旧窗口后重试。".into())
            }
        }
    }

    pub fn tray_available(&self) -> bool {
        self.tray.is_some()
    }

    /// The caller still decides whether an operation in progress may be interrupted.
    pub fn close_requested(&mut self, window: Window, close_to_tray: bool) -> bool {
        if window == Window::MAIN && close_to_tray && self.tray_available() {
            self.pending_hide = true;
            if let Some(waker) = &self.waker {
                waker.wake();
            }
            false
        } else {
            true
        }
    }

    fn show(&self, app: &mut AppControl<'_>, token: Option<&str>) {
        if app.windows().contains(&Window::MAIN) {
            app.focus_window_with_token(Window::MAIN, token);
        } else {
            app.open_window(Window::MAIN, window_options(self.demo));
        }
    }

    /// Returns true only for an explicit tray Quit. App::update owns the
    /// operation guard and makes the final quit decision.
    pub fn update(&mut self, app: &mut AppControl<'_>) -> bool {
        if self.waker.is_none() {
            self.waker = Some(app.waker());
        }
        self.instance.wake_with(app.waker());
        if !self.tray_attempted {
            self.tray_attempted = true;
            if let Ok(icon) = Bitmap::from_png(include_bytes!("../icons/32x32.png")) {
                if let Ok(tray) = Tray::new(app_id(self.demo), &icon) {
                    tray.wake_with(app.waker());
                    tray.set_tooltip(if self.demo {
                        "LoginFerry · 演示"
                    } else {
                        "LoginFerry"
                    });
                    tray.set_menu(
                        &TrayMenu::new()
                            .item(TrayItem::new("show", "打开 LoginFerry"))
                            .separator()
                            .item(TrayItem::new("quit", "退出")),
                    );
                    self.tray = Some(tray);
                }
            }
        }
        if std::mem::take(&mut self.pending_hide) {
            app.hide_window(Window::MAIN);
        }
        for activation in self.instance.activations() {
            self.show(app, activation.activation_token());
        }
        if app.reopened() {
            self.show(app, None);
        }
        let events: Vec<_> = self.tray.iter().flat_map(Tray::events).collect();
        let mut quit = false;
        for event in events {
            match event {
                TrayEvent::Clicked => self.show(app, None),
                TrayEvent::Menu(id) if id == "show" => self.show(app, None),
                TrayEvent::Menu(id) if id == "quit" => quit = true,
                _ => {}
            }
        }
        quit
    }
}

#[cfg(not(windows))]
fn reject_old_instance() -> Result<(), String> {
    Ok(())
}

#[cfg(any(windows, test))]
fn existing_instance_owner(same_user: Option<bool>) -> Result<(), String> {
    match same_user {
        Some(false) => Ok(()),
        Some(true) => Err(
            "请先关闭当前 Windows 用户的旧版 AccountSwitcher 桌面程序，再启动 LoginFerry。".into(),
        ),
        None => {
            Err("无法安全确认另一个 AccountSwitcher 实例的归属。请确认旧程序已退出后重试。".into())
        }
    }
}

#[cfg(windows)]
fn reject_old_instance() -> Result<(), String> {
    use windows_sys::Win32::{
        Foundation::{
            CloseHandle, GetLastError, ERROR_NO_MORE_FILES, HANDLE, INVALID_HANDLE_VALUE,
        },
        Security::{EqualSid, GetTokenInformation, IsValidSid, TokenUser, TOKEN_QUERY, TOKEN_USER},
        System::{
            Diagnostics::ToolHelp::{
                CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
                TH32CS_SNAPPROCESS,
            },
            Threading::{
                GetCurrentProcess, OpenProcess, OpenProcessToken, PROCESS_QUERY_LIMITED_INFORMATION,
            },
        },
    };

    struct OwnedHandle(HANDLE);
    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            // Only handles returned by successful open/snapshot calls are owned.
            unsafe {
                CloseHandle(self.0);
            }
        }
    }

    // TOKEN_USER contains a pointer into its own storage. Keep the aligned
    // allocation fixed until comparison, and inspect only its user SID.
    struct UserSid(Box<[u64; 16]>);
    impl UserSid {
        fn query(process: HANDLE) -> Option<Self> {
            let mut token: HANDLE = std::ptr::null_mut();
            if unsafe { OpenProcessToken(process, TOKEN_QUERY, &mut token) } == 0 {
                return None;
            }
            let token = OwnedHandle(token);
            // 128 aligned bytes exceed TOKEN_USER plus the maximum Windows SID.
            let mut storage = Box::new([0u64; 16]);
            let mut used = 0u32;
            if unsafe {
                GetTokenInformation(
                    token.0,
                    TokenUser,
                    storage.as_mut_ptr().cast(),
                    std::mem::size_of_val(storage.as_ref()) as u32,
                    &mut used,
                )
            } == 0
                || (used as usize) < std::mem::size_of::<TOKEN_USER>()
            {
                return None;
            }
            let value = Self(storage);
            if value.sid().is_null() || unsafe { IsValidSid(value.sid()) } == 0 {
                return None;
            }
            Some(value)
        }

        fn sid(&self) -> windows_sys::Win32::Security::PSID {
            // Query succeeded and the TOKEN_USER lives in this fixed allocation.
            unsafe { (*self.0.as_ptr().cast::<TOKEN_USER>()).User.Sid }
        }

        fn same_owner(&self, pid: u32) -> Option<bool> {
            // Do not inspect argv, environment, token groups or credential data.
            let process = unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
            if process.is_null() {
                return None;
            }
            let process = OwnedHandle(process);
            let other = Self::query(process.0)?;
            Some(unsafe { EqualSid(self.sid(), other.sid()) } != 0)
        }
    }

    let current = UserSid::query(unsafe { GetCurrentProcess() });
    unsafe {
        let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snapshot == INVALID_HANDLE_VALUE {
            return Err("无法安全确认现有桌面实例，请稍后重试。".into());
        }
        let _guard = OwnedHandle(snapshot);
        let mut entry: PROCESSENTRY32W = std::mem::zeroed();
        entry.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        if Process32FirstW(snapshot, &mut entry) == 0 {
            return Err("无法安全确认现有桌面实例，请稍后重试。".into());
        }
        loop {
            let len = entry
                .szExeFile
                .iter()
                .position(|c| *c == 0)
                .unwrap_or(entry.szExeFile.len());
            if entry.th32ProcessID != std::process::id()
                && String::from_utf16_lossy(&entry.szExeFile[..len])
                    .eq_ignore_ascii_case("account-switcher-desktop.exe")
            {
                existing_instance_owner(
                    current
                        .as_ref()
                        .and_then(|sid| sid.same_owner(entry.th32ProcessID)),
                )?;
            }
            if Process32NextW(snapshot, &mut entry) == 0 {
                return if GetLastError() == ERROR_NO_MORE_FILES {
                    Ok(())
                } else {
                    Err("无法安全确认现有桌面实例，请稍后重试。".into())
                };
            }
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn legacy_mutex_uses_exact_old_name_and_refuses_existing_or_failed_claim() {
        assert_eq!(LEGACY_MUTEX_NAME, format!("{}-sim", app_id(false)));
        assert!(legacy_mutex_fresh(true, 0));
        assert!(!legacy_mutex_fresh(true, 183)); // ERROR_ALREADY_EXISTS
        assert!(!legacy_mutex_fresh(false, 5)); // ERROR_ACCESS_DENIED
        assert!(!legacy_mutex_fresh(false, 0));
    }

    #[test]
    fn old_instance_blocks_same_or_unknown_owner_only() {
        assert!(existing_instance_owner(Some(false)).is_ok());
        assert!(existing_instance_owner(Some(true)).is_err());
        assert!(existing_instance_owner(None).is_err());
    }

    #[test]
    fn demo_and_production_never_share_instance_identity() {
        assert_ne!(app_id(true), app_id(false));
        assert_eq!(app_id(false), "io.github.account-switcher.desktop");
    }
}
