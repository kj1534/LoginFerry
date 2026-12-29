//! Narrow read-only recognition of the user-maintained Linux CLI Hub aliases.
//! Never follow a generic symlink, never pass the alias to a mutation path.
use crate::{vault::reject_reparse_or_symlink, CoreError};
use std::{
    ffi::{CStr, CString, OsStr},
    fs::{self, File},
    io::{self, Read},
    os::unix::{
        ffi::OsStrExt,
        io::{AsRawFd, FromRawFd, OwnedFd},
    },
    path::Path,
};
const TOKEN: &CStr = c"antigravity-oauth-token-unified";
const SESSION: &CStr = c"antigravity-oauth-token-unified-session";
const TOKEN_ALIAS: &CStr = c"jetski-standalone-oauth-token-unified";
const SESSION_ALIAS: &CStr = c"jetski-standalone-oauth-token-unified-session";
const MAX: usize = 1024 * 1024;
fn blocked() -> CoreError {
    CoreError::blocked("The Linux AGY CLI Hub alias layout is not the exact same-user relative pair. Preserve both links and credential files; no account or service was changed")
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Stamp {
    device: u64,
    inode: u64,
    uid: u32,
    mode: u32,
    links: u64,
    size: i64,
    mtime: i64,
    mtime_ns: i64,
    ctime: i64,
    ctime_ns: i64,
}
impl Stamp {
    // libc::stat field widths vary by Linux ABI (including st_nlink). Keep
    // canonical comparison widths rather than relying on the host typedefs.
    #[allow(clippy::unnecessary_cast)]
    fn from_stat(s: libc::stat) -> Self {
        Self {
            device: s.st_dev as u64,
            inode: s.st_ino as u64,
            uid: s.st_uid,
            mode: s.st_mode as u32,
            links: s.st_nlink as u64,
            size: s.st_size as i64,
            mtime: s.st_mtime as i64,
            mtime_ns: s.st_mtime_nsec as i64,
            ctime: s.st_ctime as i64,
            ctime_ns: s.st_ctime_nsec as i64,
        }
    }
    fn owner(self) -> bool {
        self.uid == unsafe { libc::geteuid() }
    }
    fn directory(self) -> bool {
        self.owner() && self.mode & libc::S_IFMT == libc::S_IFDIR && self.mode & 0o022 == 0
    }
    fn regular(self) -> bool {
        self.owner()
            && self.mode & libc::S_IFMT == libc::S_IFREG
            && self.links == 1
            && self.mode & 0o022 == 0
            && self.size >= 0
            && self.size <= MAX as i64
    }
    fn link(self) -> bool {
        self.owner() && self.mode & libc::S_IFMT == libc::S_IFLNK && self.links == 1
    }
}
fn held(fd: &OwnedFd) -> Result<Stamp, CoreError> {
    let mut s = std::mem::MaybeUninit::<libc::stat>::uninit();
    if unsafe { libc::fstat(fd.as_raw_fd(), s.as_mut_ptr()) } != 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(Stamp::from_stat(unsafe { s.assume_init() }))
}
fn at(dir: &OwnedFd, name: &CStr) -> Result<Option<Stamp>, CoreError> {
    let mut s = std::mem::MaybeUninit::<libc::stat>::uninit();
    if unsafe {
        libc::fstatat(
            dir.as_raw_fd(),
            name.as_ptr(),
            s.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    } != 0
    {
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::NotFound {
            return Ok(None);
        }
        return Err(err.into());
    }
    Ok(Some(Stamp::from_stat(unsafe { s.assume_init() })))
}
fn open_dir(path: &Path) -> Result<OwnedFd, CoreError> {
    reject_reparse_or_symlink(path)?;
    let p = CString::new(path.as_os_str().as_bytes()).map_err(|_| blocked())?;
    let fd = unsafe {
        libc::open(
            p.as_ptr(),
            libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error().into());
    }
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    if !held(&fd)?.directory() {
        return Err(blocked());
    }
    Ok(fd)
}
fn open_at(dir: &OwnedFd, name: &CStr, is_dir: bool) -> Result<OwnedFd, CoreError> {
    let flags = libc::O_RDONLY
        | libc::O_NOFOLLOW
        | libc::O_CLOEXEC
        | libc::O_NONBLOCK
        | if is_dir { libc::O_DIRECTORY } else { 0 };
    let fd = unsafe { libc::openat(dir.as_raw_fd(), name.as_ptr(), flags) };
    if fd < 0 {
        return Err(io::Error::last_os_error().into());
    }
    Ok(unsafe { OwnedFd::from_raw_fd(fd) })
}
fn verify_alias(dir: &OwnedFd, alias: &CStr, expected: &CStr) -> Result<Stamp, CoreError> {
    let s = at(dir, alias)?.filter(|s| s.link()).ok_or_else(blocked)?;
    let mut value = [0u8; 256];
    let n = unsafe {
        libc::readlinkat(
            dir.as_raw_fd(),
            alias.as_ptr(),
            value.as_mut_ptr().cast(),
            value.len(),
        )
    };
    let target = [b"antigravity-cli/".as_slice(), expected.to_bytes()].concat();
    if n < 0
        || n as usize >= value.len()
        || value[..n as usize] != target
        || at(dir, alias)? != Some(s)
    {
        return Err(blocked());
    }
    Ok(s)
}
fn initial_hint(root: &Path) -> Result<bool, CoreError> {
    for name in [TOKEN_ALIAS, SESSION_ALIAS] {
        match fs::symlink_metadata(root.join(OsStr::from_bytes(name.to_bytes()))) {
            Ok(m) if m.file_type().is_symlink() => return Ok(true),
            Ok(_) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }
    Ok(false)
}
/// Internal read-only provider input. Never expose raw bytes or paths on wire.
pub(crate) struct Observation {
    pub(crate) cli: Vec<u8>,
    pub(crate) session_present: bool,
}
/// The production entry is anchored to the OS principal's physical home,
/// not an override HOME or a user-controlled arbitrary symlink.
pub(crate) fn observe(root: &Path) -> Result<Option<Observation>, CoreError> {
    if !initial_hint(root)? {
        return Ok(None);
    }
    let expected = crate::paths::os_home()?;
    observe_for(root, &expected)
}
#[cfg(test)]
pub(crate) fn observe_fixture(
    root: &Path,
    fixture_home: &Path,
) -> Result<Option<Observation>, CoreError> {
    observe_for(root, fixture_home)
}
fn observe_for(root: &Path, home: &Path) -> Result<Option<Observation>, CoreError> {
    observe_for_checked(root, home, || {})
}
fn observe_for_checked(
    root: &Path,
    home: &Path,
    after_read: impl FnOnce(),
) -> Result<Option<Observation>, CoreError> {
    if !initial_hint(root)? {
        return Ok(None);
    }
    let canonical_home = home.canonicalize()?;
    let expected = canonical_home.join(".gemini");
    if root.canonicalize()? != expected
        || root.parent().ok_or_else(blocked)?.canonicalize()? != canonical_home
    {
        return Err(blocked());
    }
    // Open each fixed component from the owned physical home. No ordinary
    // symlink is dereferenced as an input; the two aliases are readlink only.
    reject_reparse_or_symlink(home)?;
    reject_reparse_or_symlink(root)?;
    let h = open_dir(&canonical_home)?;
    let r = open_at(&h, c".gemini", true)?;
    let dir_stamp = held(&r)?;
    if !dir_stamp.directory() {
        return Err(blocked());
    }
    let c = open_at(&r, c"antigravity-cli", true)?;
    let cli_stamp = held(&c)?;
    if !cli_stamp.directory() {
        return Err(blocked());
    }
    if at(&r, c"jetski-standalone-oauth-token")?.is_some()
        || at(&c, c"antigravity-oauth-token")?.is_some()
    {
        return Err(blocked());
    }
    let token_alias = verify_alias(&r, TOKEN_ALIAS, TOKEN)?;
    let session_alias = verify_alias(&r, SESSION_ALIAS, SESSION)?;
    let token = open_at(&c, TOKEN, false)?;
    let session = open_at(&c, SESSION, false)?;
    let token_stamp = held(&token)?;
    let session_stamp = held(&session)?;
    if !token_stamp.regular()
        || !session_stamp.regular()
        || token_stamp.inode == session_stamp.inode && token_stamp.device == session_stamp.device
    {
        return Err(blocked());
    }
    let mut bytes = Vec::new();
    let mut file = File::from(token);
    (&mut file).take((MAX + 1) as u64).read_to_end(&mut bytes)?;
    let token: OwnedFd = file.into();
    after_read();
    if bytes.is_empty()
        || bytes.len() as i64 != token_stamp.size
        || held(&token)? != token_stamp
        || held(&session)? != session_stamp
        || at(&c, TOKEN)? != Some(token_stamp)
        || at(&c, SESSION)? != Some(session_stamp)
        || verify_alias(&r, TOKEN_ALIAS, TOKEN)? != token_alias
        || verify_alias(&r, SESSION_ALIAS, SESSION)? != session_alias
        || at(&r, c"antigravity-cli")? != Some(cli_stamp)
        || at(&h, c".gemini")? != Some(dir_stamp)
        || at(&r, c"jetski-standalone-oauth-token")?.is_some()
        || at(&c, c"antigravity-oauth-token")?.is_some()
        || held(&open_dir(&canonical_home)?)? != held(&h)?
        || root.canonicalize()? != expected
    {
        return Err(blocked());
    }
    Ok(Some(Observation {
        cli: bytes,
        session_present: true,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        os::unix::fs::{symlink, PermissionsExt},
        path::PathBuf,
    };
    fn fixture() -> (tempfile::TempDir, PathBuf) {
        let temp = tempfile::tempdir().unwrap();
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let root = temp.path().join(".gemini");
        let cli = root.join("antigravity-cli");
        fs::create_dir_all(&cli).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        fs::set_permissions(&cli, fs::Permissions::from_mode(0o700)).unwrap();
        fs::write(
            cli.join("antigravity-oauth-token-unified"),
            b"synthetic-only",
        )
        .unwrap();
        fs::write(cli.join("antigravity-oauth-token-unified-session"), b"").unwrap();
        symlink(
            "antigravity-cli/antigravity-oauth-token-unified",
            root.join("jetski-standalone-oauth-token-unified"),
        )
        .unwrap();
        symlink(
            "antigravity-cli/antigravity-oauth-token-unified-session",
            root.join("jetski-standalone-oauth-token-unified-session"),
        )
        .unwrap();
        (temp, root)
    }
    #[test]
    fn exact_same_home_alias_pair_is_read_only_not_a_desktop_credential_copy() {
        let (t, root) = fixture();
        let val = observe_for(&root, t.path()).unwrap().unwrap();
        assert_eq!(val.cli, b"synthetic-only");
        assert!(val.session_present);
        assert!(
            fs::symlink_metadata(root.join("jetski-standalone-oauth-token-unified"))
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }
    #[test]
    fn exact_same_target_text_replacement_or_source_entity_drift_is_not_a_success() {
        for changed in ["alias", "token", "session", "directory"] {
            let (t, root) = fixture();
            let out = observe_for_checked(&root, t.path(), || match changed {
                "alias" => {
                    let p = root.join("jetski-standalone-oauth-token-unified");
                    fs::rename(&p, t.path().join("old-alias")).unwrap();
                    symlink("antigravity-cli/antigravity-oauth-token-unified", &p).unwrap();
                }
                "token" => {
                    let p = root.join("antigravity-cli/antigravity-oauth-token-unified");
                    fs::rename(&p, t.path().join("old-token")).unwrap();
                    fs::write(&p, b"synthetic-only").unwrap();
                }
                "session" => {
                    let p = root.join("antigravity-cli/antigravity-oauth-token-unified-session");
                    fs::rename(&p, t.path().join("old-session")).unwrap();
                    fs::write(&p, b"").unwrap();
                }
                _ => {
                    let p = root.join("antigravity-cli");
                    fs::rename(&p, t.path().join("old-dir")).unwrap();
                    fs::create_dir(&p).unwrap();
                }
            });
            assert!(out.is_err(), "{changed}");
        }
    }
    #[test]
    fn rejects_foreign_target_mixed_layout_hardlinks_and_real_desktop() {
        for scenario in [
            "wrong",
            "absolute",
            "missing",
            "real",
            "mixed",
            "hardlink",
            "target_link",
            "wrong_home",
        ] {
            let (t, root) = fixture();
            let alias = root.join("jetski-standalone-oauth-token-unified");
            let token = root.join("antigravity-cli/antigravity-oauth-token-unified");
            match scenario {
                "wrong" => {
                    fs::remove_file(&alias).unwrap();
                    symlink("../external", &alias).unwrap();
                }
                "absolute" => {
                    fs::remove_file(&alias).unwrap();
                    symlink(&token, &alias).unwrap();
                }
                "missing" => fs::remove_file(&alias).unwrap(),
                "real" => {
                    fs::remove_file(&alias).unwrap();
                    fs::write(&alias, b"synthetic desktop").unwrap();
                }
                "mixed" => {
                    fs::write(root.join("antigravity-cli/antigravity-oauth-token"), b"").unwrap()
                }
                "hardlink" => fs::hard_link(&token, t.path().join("second")).unwrap(),
                "target_link" => {
                    fs::remove_file(&token).unwrap();
                    let foreign = t.path().join("foreign");
                    fs::write(&foreign, b"synthetic").unwrap();
                    symlink(foreign, &token).unwrap();
                }
                _ => {}
            }
            let result = observe_for(
                &root,
                if scenario == "wrong_home" {
                    root.as_path()
                } else {
                    t.path()
                },
            );
            assert!(result.is_err(), "{scenario}");
        }
    }
}
