//! State is user-DPAPI encrypted, inside a protected current-user-only DACL.
use super::*;
use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
use windows_sys::Win32::Storage::FileSystem::{
    FileIdInfo, GetFileInformationByHandle, GetFileInformationByHandleEx,
    BY_HANDLE_FILE_INFORMATION, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_ID_INFO, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
};

use std::{
    ffi::{c_void, OsStr},
    os::windows::{ffi::OsStrExt, fs::MetadataExt},
    ptr, slice,
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, LocalFree, HANDLE},
    Security::{
        Authorization::{
            ConvertSidToStringSidW, ConvertStringSecurityDescriptorToSecurityDescriptorW,
            GetNamedSecurityInfoW, SE_FILE_OBJECT,
        },
        Cryptography::{
            CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
        },
        EqualSid, GetAce, GetSecurityDescriptorControl, GetTokenInformation, TokenOwner, TokenUser,
        ACCESS_ALLOWED_ACE, ACL, DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION,
        PSECURITY_DESCRIPTOR, PSID, SECURITY_ATTRIBUTES, SE_DACL_PROTECTED, TOKEN_OWNER,
        TOKEN_QUERY, TOKEN_USER,
    },
    Storage::FileSystem::{CreateDirectoryW, FILE_ATTRIBUTE_REPARSE_POINT},
    System::Threading::{GetCurrentProcess, OpenProcessToken},
};

fn wide(s: &OsStr) -> Vec<u16> {
    s.encode_wide().chain(Some(0)).collect()
}
struct LocalAllocation(*mut c_void);
impl Drop for LocalAllocation {
    fn drop(&mut self) {
        // SAFETY: this guard is only constructed for LocalAlloc-returned pointers.
        if !self.0.is_null() {
            unsafe {
                LocalFree(self.0);
            }
        }
    }
}
struct ProcessToken(HANDLE);
impl Drop for ProcessToken {
    fn drop(&mut self) {
        unsafe {
            CloseHandle(self.0);
        }
    }
}
impl ProcessToken {
    fn open() -> Result<Self> {
        let mut token = ptr::null_mut();
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) } == 0 {
            return Err(Error::PrivateStorage);
        }
        Ok(Self(token))
    }
    fn info(&self, class: i32) -> Result<Vec<usize>> {
        let mut len = 0;
        // First invocation obtains the exact required size; use aligned backing storage.
        unsafe {
            GetTokenInformation(self.0, class, ptr::null_mut(), 0, &mut len);
        }
        if len == 0 || len > 64 * 1024 {
            return Err(Error::PrivateStorage);
        }
        let mut storage = vec![0usize; (len as usize).div_ceil(std::mem::size_of::<usize>())];
        let allocated = len;
        if unsafe {
            GetTokenInformation(
                self.0,
                class,
                storage.as_mut_ptr().cast(),
                allocated,
                &mut len,
            )
        } == 0
        {
            return Err(Error::PrivateStorage);
        }
        Ok(storage)
    }
}
fn current_sids() -> Result<(Vec<usize>, Vec<usize>)> {
    let token = ProcessToken::open()?;
    Ok((token.info(TokenUser)?, token.info(TokenOwner)?))
}
fn user_sid(user: &[usize]) -> PSID {
    // SAFETY: backing allocation is aligned and populated by GetTokenInformation(TokenUser).
    unsafe { (*(user.as_ptr().cast::<TOKEN_USER>())).User.Sid }
}
fn owner_sid(owner: &[usize]) -> PSID {
    // SAFETY: likewise for TokenOwner.
    unsafe { (*(owner.as_ptr().cast::<TOKEN_OWNER>())).Owner }
}
fn sid_string(sid: PSID) -> Result<String> {
    let mut out = ptr::null_mut();
    if unsafe { ConvertSidToStringSidW(sid, &mut out) } == 0 || out.is_null() {
        return Err(Error::PrivateStorage);
    }
    let _free = LocalAllocation(out.cast());
    let mut len = 0usize;
    // Win32 returns a NUL-terminated string.
    while unsafe { *out.add(len) } != 0 {
        len += 1;
    }
    String::from_utf16(unsafe { slice::from_raw_parts(out, len) })
        .map_err(|_| Error::PrivateStorage)
}
pub fn create_dir(path: &Path) -> Result<()> {
    let (user, _) = current_sids()?;
    let sid = sid_string(user_sid(&user))?;
    // Inheritable for files and subdirectories, protected against parent ACL
    // inheritance. Supply this at creation: no interval with public defaults.
    let sddl = format!("O:{sid}D:P(A;OICI;FA;;;{sid})");
    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    if unsafe {
        ConvertStringSecurityDescriptorToSecurityDescriptorW(
            wide(OsStr::new(&sddl)).as_ptr(),
            1,
            &mut sd,
            ptr::null_mut(),
        )
    } == 0
    {
        return Err(Error::PrivateStorage);
    }
    let _free = LocalAllocation(sd);
    let attrs = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd,
        bInheritHandle: 0,
    };
    if unsafe { CreateDirectoryW(wide(path.as_os_str()).as_ptr(), &attrs) } == 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}
pub fn check(path: &Path, directory: bool) -> Result<()> {
    let m = fs::symlink_metadata(path)?;
    if m.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0
        || m.is_dir() != directory
        || (!directory && !m.is_file())
    {
        return Err(Error::PrivateStorage);
    }
    let (user, owner) = current_sids()?;
    let sid = user_sid(&user);
    let mut owner_of_file: PSID = ptr::null_mut();
    let mut acl: *mut ACL = ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    let status = unsafe {
        GetNamedSecurityInfoW(
            wide(path.as_os_str()).as_ptr(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | OWNER_SECURITY_INFORMATION,
            &mut owner_of_file,
            ptr::null_mut(),
            &mut acl,
            ptr::null_mut(),
            &mut sd,
        )
    };
    let _free = LocalAllocation(sd);
    if status != 0 || sd.is_null() || acl.is_null() || owner_of_file.is_null() {
        return Err(Error::PrivateStorage);
    }
    // The process token's default owner may be the elevated administrative
    // owner of newly created files. The actual ACL must nevertheless grant
    // access exclusively to this account's SID.
    if unsafe {
        EqualSid(owner_of_file, sid) == 0
            && (directory || EqualSid(owner_of_file, owner_sid(&owner)) == 0)
    } {
        return Err(Error::PrivateStorage);
    }
    if directory {
        let mut control = 0u16;
        let mut revision = 0u32;
        if unsafe { GetSecurityDescriptorControl(sd, &mut control, &mut revision) } == 0
            || control & SE_DACL_PROTECTED == 0
        {
            return Err(Error::PrivateStorage);
        }
    }
    // All grant ACEs must be ordinary access-allowed ACEs for this account.
    // Null DACL, empty DACL, other accounts/groups, or unfamiliar ACE types
    // fail closed rather than rewriting a pre-existing directory.
    let count = unsafe { (*acl).AceCount };
    if count == 0 {
        return Err(Error::PrivateStorage);
    }
    for index in 0..u32::from(count) {
        let mut ace = ptr::null_mut();
        if unsafe { GetAce(acl, index, &mut ace) } == 0 || ace.is_null() {
            return Err(Error::PrivateStorage);
        }
        let allowed = ace.cast::<ACCESS_ALLOWED_ACE>();
        // ACCESS_ALLOWED_ACE_TYPE == 0. The SID is inline after mask.
        if unsafe {
            (*allowed).Header.AceType != 0
                || EqualSid(ptr::addr_of_mut!((*allowed).SidStart).cast(), sid) == 0
        } {
            return Err(Error::PrivateStorage);
        }
    }
    Ok(())
}
pub type Identity = (u64, [u8; 16]);

pub fn guard_options(options: &mut OpenOptions, lock: bool) {
    options.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    // Holding the lock's open handle denies a competing rename/delete of
    // that exact lock object, while allowing cooperating read/write opens.
    let share = FILE_SHARE_READ | FILE_SHARE_WRITE | if lock { 0 } else { FILE_SHARE_DELETE };
    options.share_mode(share);
}
fn open_identity(path: &Path, directory: bool) -> Result<File> {
    let mut options = OpenOptions::new();
    options
        .access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(
            FILE_FLAG_OPEN_REPARSE_POINT
                | if directory {
                    FILE_FLAG_BACKUP_SEMANTICS
                } else {
                    0
                },
        );
    Ok(options.open(path)?)
}
pub fn file_identity(file: &File, directory: bool) -> Result<Identity> {
    let meta = file.metadata()?;
    if acct_path_guard::is_indirect(&meta)
        || meta.is_dir() != directory
        || (!directory && !meta.is_file())
    {
        return Err(Error::PrivateStorage);
    }
    let mut id = FILE_ID_INFO::default();
    let mut basic = BY_HANDLE_FILE_INFORMATION::default();
    // Attribute-only queries against the exact opened file object.
    let valid = unsafe {
        GetFileInformationByHandleEx(
            file.as_raw_handle(),
            FileIdInfo,
            (&mut id as *mut FILE_ID_INFO).cast(),
            std::mem::size_of::<FILE_ID_INFO>() as u32,
        ) != 0
            && GetFileInformationByHandle(file.as_raw_handle(), &mut basic) != 0
    };
    if !valid || id.FileId.Identifier == [0; 16] || (!directory && basic.nNumberOfLinks != 1) {
        return Err(Error::PrivateStorage);
    }
    Ok((id.VolumeSerialNumber, id.FileId.Identifier))
}
pub fn path_identity(path: &Path, directory: bool) -> Result<Identity> {
    file_identity(&open_identity(path, directory)?, directory)
}
pub fn encrypt(plain: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    crypt(plain, true)
}
pub fn decrypt(data: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    crypt(data, false)
}
fn crypt(input: &[u8], protect: bool) -> Result<Zeroizing<Vec<u8>>> {
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: input.len().try_into().map_err(|_| Error::State)?,
        pbData: input.as_ptr().cast_mut(),
    };
    let mut out = CRYPT_INTEGER_BLOB {
        cbData: 0,
        pbData: ptr::null_mut(),
    };
    // User-bound DPAPI (no LOCAL_MACHINE flag), no UI and no optional entropy.
    let ok = unsafe {
        if protect {
            CryptProtectData(
                &in_blob,
                ptr::null(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        } else {
            CryptUnprotectData(
                &in_blob,
                ptr::null_mut(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
                CRYPTPROTECT_UI_FORBIDDEN,
                &mut out,
            )
        }
    };
    let _free = LocalAllocation(out.pbData.cast());
    if ok == 0 || out.pbData.is_null() || out.cbData == 0 {
        return Err(Error::PrivateStorage);
    }
    // DPAPI allocates output; copy privately and erase its temporary buffer.
    let buf = unsafe { slice::from_raw_parts_mut(out.pbData, out.cbData as usize) };
    let result = Zeroizing::new(buf.to_vec());
    zeroize::Zeroize::zeroize(buf);
    Ok(result)
}
