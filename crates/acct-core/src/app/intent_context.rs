//! Non-secret OS boot-generation evidence for reviewed write intents.
//! Historical receipts deliberately do not use this short-lived binding.
use crate::CoreError;
use sha2::{Digest, Sha256};

fn unavailable() -> CoreError {
    CoreError::blocked(
        "The OS boot generation could not be confirmed; inspect the original device again",
    )
}

#[cfg(windows)]
fn windows_boot_ticks() -> Result<u64, CoreError> {
    use std::{ffi::OsString, os::windows::ffi::OsStringExt, path::PathBuf, process::Command};
    use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;
    let mut directory = vec![0u16; 32768];
    // SAFETY: the allocated UTF-16 buffer is writable and its size is passed.
    let length = unsafe { GetSystemDirectoryW(directory.as_mut_ptr(), directory.len() as u32) };
    if length == 0 || length as usize >= directory.len() {
        return Err(unavailable());
    }
    let powershell = PathBuf::from(OsString::from_wide(&directory[..length as usize]))
        .join("WindowsPowerShell/v1.0");
    // Win32_OperatingSystem.LastBootUpTime is a documented local Windows
    // metadata value. Use the OS-owned executable and module only; no
    // profiles, arbitrary user scripts, provider clients, credentials or
    // remote WMI session. Do not approximate boot using wall-clock minus
    // uptime or accept a missing result.
    let mut command = Command::new(powershell.join("powershell.exe"));
    command.env("PSModulePath", powershell.join("Modules")).args([
        "-NoLogo", "-NoProfile", "-NonInteractive", "-Command",
        "$ErrorActionPreference='Stop'; Import-Module ($PSHOME+'\\Modules\\CimCmdlets\\CimCmdlets.psd1') -ErrorAction Stop; $os=@(CimCmdlets\\Get-CimInstance -ClassName Win32_OperatingSystem -Property LastBootUpTime -ErrorAction Stop); if($os.Count -ne 1 -or $null -eq $os[0].LastBootUpTime){exit 2}; [Console]::WriteLine($os[0].LastBootUpTime.ToUniversalTime().Ticks.ToString([System.Globalization.CultureInfo]::InvariantCulture))",
    ]);
    let (success, stdout) = crate::process::output(&mut command, "local OS boot metadata", 8)
        .map_err(|_| unavailable())?;
    let text = std::str::from_utf8(&stdout)
        .map_err(|_| unavailable())?
        .trim();
    if !success || text.is_empty() || text.len() > 20 || !text.bytes().all(|b| b.is_ascii_digit()) {
        return Err(unavailable());
    }
    text.parse::<u64>()
        .ok()
        .filter(|v| *v > 0)
        .ok_or_else(unavailable)
}

pub(crate) fn boot_generation() -> Result<[u8; 32], CoreError> {
    let mut hash = Sha256::new();
    hash.update(b"LoginFerry.OS-boot-generation.v1\0");
    #[cfg(windows)]
    {
        use std::sync::OnceLock;
        // A process cannot survive a new OS boot. Separate acct processes
        // each obtain their own authoritative value.
        static BOOT: OnceLock<Option<u64>> = OnceLock::new();
        let ticks = BOOT
            .get_or_init(|| windows_boot_ticks().ok())
            .ok_or_else(unavailable)?;
        hash.update(ticks.to_be_bytes());
    }
    #[cfg(target_os = "linux")]
    {
        let raw = std::fs::read("/proc/sys/kernel/random/boot_id").map_err(|_| unavailable())?;
        let boot = std::str::from_utf8(&raw).map_err(|_| unavailable())?.trim();
        if boot.len() != 36
            || !boot.bytes().enumerate().all(|(position, byte)| {
                if matches!(position, 8 | 13 | 18 | 23) {
                    byte == b'-'
                } else {
                    byte.is_ascii_hexdigit()
                }
            })
        {
            return Err(unavailable());
        }
        hash.update(boot.as_bytes());
    }
    #[cfg(not(any(windows, target_os = "linux")))]
    return Err(unavailable());
    #[cfg(any(windows, target_os = "linux"))]
    Ok(hash.finalize().into())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn boot_generation_is_available_and_stable_within_one_run() {
        let first = boot_generation().unwrap();
        assert_ne!(first, [0; 32]);
        assert_eq!(boot_generation().unwrap(), first);
        #[cfg(windows)]
        {
            // Verify the authoritative value rather than only that a cached
            // value is stable. No reboot, provider or account operation.
            assert_eq!(windows_boot_ticks().unwrap(), windows_boot_ticks().unwrap());
        }
    }
}
