use std::{
    fs::{File, OpenOptions},
    io,
    mem::{size_of, size_of_val},
    os::windows::{
        ffi::OsStrExt,
        fs::OpenOptionsExt,
        io::{AsRawHandle, FromRawHandle, OwnedHandle},
    },
    path::Path,
    ptr::null_mut,
};

use windows_sys::Win32::{
    Foundation::{
        GetHandleInformation, LocalFree, GENERIC_READ, GENERIC_WRITE, HANDLE_FLAG_INHERIT,
        INVALID_HANDLE_VALUE,
    },
    Security::{
        AclSizeInformation, AddAccessAllowedAce,
        Authorization::{GetSecurityInfo, SE_FILE_OBJECT},
        CopySid, CreateWellKnownSid, EqualSid, GetAce, GetAclInformation, GetLengthSid,
        GetSecurityDescriptorControl, GetTokenInformation, InitializeAcl,
        InitializeSecurityDescriptor, IsValidAcl, IsValidSid, SetSecurityDescriptorControl,
        SetSecurityDescriptorDacl, SetSecurityDescriptorOwner, TokenUser, WinLocalSystemSid,
        ACCESS_ALLOWED_ACE, ACL, ACL_REVISION, ACL_SIZE_INFORMATION, DACL_SECURITY_INFORMATION,
        OWNER_SECURITY_INFORMATION, PSID, SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR,
        SE_DACL_PRESENT, SE_DACL_PROTECTED, TOKEN_QUERY, TOKEN_USER,
    },
    Storage::FileSystem::{
        CreateFileW, FileIdInfo, GetFileInformationByHandle, GetFileInformationByHandleEx,
        GetVolumeInformationByHandleW, BY_HANDLE_FILE_INFORMATION, CREATE_NEW, FILE_ALL_ACCESS,
        FILE_ATTRIBUTE_DIRECTORY, FILE_ATTRIBUTE_NORMAL, FILE_ATTRIBUTE_REPARSE_POINT,
        FILE_FLAG_OPEN_REPARSE_POINT, FILE_ID_INFO, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE,
        FILE_SHARE_READ, FILE_SHARE_WRITE, READ_CONTROL,
    },
    System::{
        SystemServices::{
            ACCESS_ALLOWED_ACE_TYPE, FILE_PERSISTENT_ACLS, SECURITY_DESCRIPTOR_REVISION,
        },
        Threading::{GetCurrentProcess, OpenProcessToken},
    },
};

const SHARE: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

fn unverified() -> io::Error {
    io::Error::other("The Windows private credential file security could not be verified")
}

// Windows writes SIDs into DWORD-aligned storage. Keep binary identifiers
// entirely in memory and never render them in errors or receipts.
struct Sid([u32; 64]);
impl Sid {
    // Win32 uses PSID for read-only parameters as well as output buffers.
    fn ptr(&self) -> PSID {
        self.0.as_ptr().cast_mut().cast()
    }
    fn output_ptr(&mut self) -> PSID {
        self.0.as_mut_ptr().cast()
    }

    fn current_user() -> io::Result<Self> {
        let mut handle = null_mut();
        if unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut handle) } == 0 {
            return Err(io::Error::last_os_error());
        }
        let token = unsafe { OwnedHandle::from_raw_handle(handle) };
        let mut user = [0usize; 128];
        let mut used = 0u32;
        if unsafe {
            GetTokenInformation(
                token.as_raw_handle(),
                TokenUser,
                user.as_mut_ptr().cast(),
                size_of_val(&user) as u32,
                &mut used,
            )
        } == 0
        {
            return Err(io::Error::last_os_error());
        }
        if used < size_of::<TOKEN_USER>() as u32 || used as usize > size_of_val(&user) {
            return Err(unverified());
        }
        let source = unsafe { (*user.as_ptr().cast::<TOKEN_USER>()).User.Sid };
        if source.is_null() || unsafe { IsValidSid(source) } == 0 {
            return Err(unverified());
        }
        let mut sid = Self([0; 64]);
        if unsafe { CopySid(size_of_val(&sid.0) as u32, sid.output_ptr(), source) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(sid)
    }

    fn well_known(kind: windows_sys::Win32::Security::WELL_KNOWN_SID_TYPE) -> io::Result<Self> {
        let mut sid = Self([0; 64]);
        let mut size = size_of_val(&sid.0) as u32;
        if unsafe { CreateWellKnownSid(kind, null_mut(), sid.output_ptr(), &mut size) } == 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(sid)
    }
    fn matches(&self, other: PSID) -> bool {
        !other.is_null() && unsafe { EqualSid(self.ptr(), other) } != 0
    }
}

pub(super) struct PrivateAcl {
    owner: Sid,
    system: Sid,
}
impl PrivateAcl {
    pub(super) fn current() -> io::Result<Self> {
        Ok(Self {
            owner: Sid::current_user()?,
            system: Sid::well_known(WinLocalSystemSid)?,
        })
    }

    fn principals(&self) -> impl Iterator<Item = &Sid> {
        std::iter::once(&self.owner)
            .chain((!self.owner.matches(self.system.ptr())).then_some(&self.system))
    }

    fn prepare_acl(&self, buffer: &mut [u32]) -> io::Result<*mut ACL> {
        let acl = buffer.as_mut_ptr().cast::<ACL>();
        if unsafe { InitializeAcl(acl, size_of_val(buffer) as u32, ACL_REVISION) } == 0 {
            return Err(io::Error::last_os_error());
        }
        for principal in self.principals() {
            if unsafe { AddAccessAllowedAce(acl, ACL_REVISION, FILE_ALL_ACCESS, principal.ptr()) }
                == 0
            {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(acl)
    }

    fn protected_descriptor(&self, acl: *mut ACL) -> io::Result<SECURITY_DESCRIPTOR> {
        let mut descriptor = SECURITY_DESCRIPTOR::default();
        let raw = (&mut descriptor as *mut SECURITY_DESCRIPTOR).cast();
        if unsafe {
            InitializeSecurityDescriptor(raw, SECURITY_DESCRIPTOR_REVISION) == 0
                || SetSecurityDescriptorOwner(raw, self.owner.ptr(), 0) == 0
                || SetSecurityDescriptorDacl(raw, 1, acl, 0) == 0
                || SetSecurityDescriptorControl(raw, SE_DACL_PROTECTED, SE_DACL_PROTECTED) == 0
        } {
            return Err(io::Error::last_os_error());
        }
        Ok(descriptor)
    }

    /// Security attributes are supplied atomically with CREATE_NEW, before any
    /// credential bytes are written or inherited handles could be retained.
    pub(super) fn open_new(&self, path: &Path) -> io::Result<File> {
        let mut acl_buffer = [0u32; 128];
        let acl = self.prepare_acl(&mut acl_buffer)?;
        let mut descriptor = self.protected_descriptor(acl)?;
        let attrs = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: (&mut descriptor as *mut SECURITY_DESCRIPTOR).cast(),
            bInheritHandle: 0,
        };
        let name = wide_path(path)?;
        let handle = unsafe {
            CreateFileW(
                name.as_ptr(),
                GENERIC_READ | GENERIC_WRITE | READ_CONTROL,
                SHARE,
                &attrs,
                CREATE_NEW,
                FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT,
                null_mut(),
            )
        };
        if handle == INVALID_HANDLE_VALUE {
            return Err(io::Error::last_os_error());
        }
        Ok(unsafe { File::from_raw_handle(handle) })
    }

    fn verify(&self, file: &File) -> io::Result<(u64, [u8; 16])> {
        let handle = file.as_raw_handle();
        let mut flags = 0;
        if unsafe { GetHandleInformation(handle, &mut flags) } == 0
            || flags & HANDLE_FLAG_INHERIT != 0
        {
            return Err(unverified());
        }
        let mut features = 0;
        if unsafe {
            GetVolumeInformationByHandleW(
                handle,
                null_mut(),
                0,
                null_mut(),
                null_mut(),
                &mut features,
                null_mut(),
                0,
            )
        } == 0
            || features & FILE_PERSISTENT_ACLS == 0
        {
            return Err(unverified());
        }
        let mut owner = null_mut();
        let mut dacl = null_mut();
        let mut descriptor = null_mut();
        let code = unsafe {
            GetSecurityInfo(
                handle,
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                &mut owner,
                null_mut(),
                &mut dacl,
                null_mut(),
                &mut descriptor,
            )
        };
        struct Descriptor(*mut core::ffi::c_void);
        impl Drop for Descriptor {
            fn drop(&mut self) {
                if !self.0.is_null() {
                    unsafe {
                        LocalFree(self.0);
                    }
                }
            }
        }
        let descriptor = Descriptor(descriptor);
        if code != 0
            || descriptor.0.is_null()
            || !self.owner.matches(owner)
            || dacl.is_null()
            || unsafe { IsValidAcl(dacl) } == 0
        {
            return Err(unverified());
        }
        let mut control = 0u16;
        let mut revision = 0;
        if unsafe { GetSecurityDescriptorControl(descriptor.0, &mut control, &mut revision) } == 0
            || control & (SE_DACL_PRESENT | SE_DACL_PROTECTED)
                != (SE_DACL_PRESENT | SE_DACL_PROTECTED)
        {
            return Err(unverified());
        }
        let mut acl_info = ACL_SIZE_INFORMATION::default();
        if unsafe {
            GetAclInformation(
                dacl,
                (&mut acl_info as *mut ACL_SIZE_INFORMATION).cast(),
                size_of::<ACL_SIZE_INFORMATION>() as u32,
                AclSizeInformation,
            )
        } == 0
            || acl_info.AceCount as usize != self.principals().count()
        {
            return Err(unverified());
        }
        // Exactly one allow ACE for each intended principal; no inherited,
        // broad, object-specific, deny, or inheritable entries.
        let mut owner_seen = false;
        let mut system_seen = false;
        for index in 0..acl_info.AceCount {
            let mut raw = null_mut();
            if unsafe { GetAce(dacl, index, &mut raw) } == 0 || raw.is_null() {
                return Err(unverified());
            }
            let header = unsafe { &*raw.cast::<windows_sys::Win32::Security::ACE_HEADER>() };
            if u32::from(header.AceType) != ACCESS_ALLOWED_ACE_TYPE
                || header.AceFlags != 0
                || usize::from(header.AceSize)
                    < size_of::<ACCESS_ALLOWED_ACE>() - size_of::<u32>() + 8
            {
                return Err(unverified());
            }
            let ace = unsafe { &*raw.cast::<ACCESS_ALLOWED_ACE>() };
            let sid = (&ace.SidStart as *const u32).cast_mut().cast();
            if ace.Mask != FILE_ALL_ACCESS
                || unsafe { IsValidSid(sid) } == 0
                || usize::from(header.AceSize)
                    != size_of::<ACCESS_ALLOWED_ACE>() - size_of::<u32>()
                        + unsafe { GetLengthSid(sid) } as usize
            {
                return Err(unverified());
            }
            if self.owner.matches(sid) && !owner_seen {
                owner_seen = true;
            } else if !self.owner.matches(sid) && self.system.matches(sid) && !system_seen {
                system_seen = true;
            } else {
                return Err(unverified());
            }
        }
        if !owner_seen || (!self.owner.matches(self.system.ptr()) && !system_seen) {
            return Err(unverified());
        }
        let mut info = BY_HANDLE_FILE_INFORMATION::default();
        if unsafe { GetFileInformationByHandle(handle, &mut info) } == 0
            || info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)
                != 0
            || info.nNumberOfLinks != 1
        {
            return Err(unverified());
        }
        // FileIdInfo also covers filesystems with 128-bit IDs (e.g. ReFS).
        // A truncated legacy index or unsupported ID is not identity evidence.
        let mut id = FILE_ID_INFO::default();
        if unsafe {
            GetFileInformationByHandleEx(
                handle,
                FileIdInfo,
                (&mut id as *mut FILE_ID_INFO).cast(),
                size_of::<FILE_ID_INFO>() as u32,
            )
        } == 0
            || id.FileId.Identifier == [0; 16]
        {
            return Err(unverified());
        }
        Ok((id.VolumeSerialNumber, id.FileId.Identifier))
    }

    /// Verify the retained object and a separate pathname metadata handle.
    /// No credential bytes are opened on the second handle.
    pub(super) fn verify_named_file(&self, path: &Path, file: &File) -> io::Result<()> {
        let a = self.verify(file)?;
        let named = OpenOptions::new()
            .read(true)
            .access_mode(READ_CONTROL | FILE_READ_ATTRIBUTES)
            .share_mode(SHARE)
            .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
            .open(path)?;
        let b = self.verify(&named)?;
        if a != b {
            return Err(unverified());
        }
        Ok(())
    }
}

fn wide_path(path: &Path) -> io::Result<Vec<u16>> {
    let mut name: Vec<u16> = path.as_os_str().encode_wide().collect();
    if name.contains(&0) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Invalid Windows credential path",
        ));
    }
    name.push(0);
    Ok(name)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fs, io::Write};
    use windows_sys::Win32::{
        Security::{AddAccessAllowedAceEx, WinWorldSid, INHERIT_ONLY_ACE, OBJECT_INHERIT_ACE},
        Storage::FileSystem::{CreateDirectoryW, FILE_GENERIC_READ},
    };

    fn broad_inheritance_parent(root: &Path, acl: &PrivateAcl) -> std::path::PathBuf {
        // Only this newly created synthetic child directory grants Everyone
        // inherited read. The real parent ACL is never changed.
        let parent = root.join("synthetic-parent");
        let mut buffer = [0u32; 128];
        let dacl = acl.prepare_acl(&mut buffer).unwrap();
        for principal in acl.principals() {
            assert_ne!(
                unsafe {
                    AddAccessAllowedAceEx(
                        dacl,
                        ACL_REVISION,
                        OBJECT_INHERIT_ACE | INHERIT_ONLY_ACE,
                        FILE_ALL_ACCESS,
                        principal.ptr(),
                    )
                },
                0
            );
        }
        let world = Sid::well_known(WinWorldSid).unwrap();
        assert_ne!(
            unsafe {
                AddAccessAllowedAceEx(
                    dacl,
                    ACL_REVISION,
                    OBJECT_INHERIT_ACE | INHERIT_ONLY_ACE,
                    FILE_GENERIC_READ,
                    world.ptr(),
                )
            },
            0
        );
        let mut descriptor = acl.protected_descriptor(dacl).unwrap();
        let attrs = SECURITY_ATTRIBUTES {
            nLength: size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: (&mut descriptor as *mut SECURITY_DESCRIPTOR).cast(),
            bInheritHandle: 0,
        };
        assert_ne!(
            unsafe { CreateDirectoryW(wide_path(&parent).unwrap().as_ptr(), &attrs) },
            0
        );
        parent
    }

    #[test]
    fn explicit_acl_exists_before_writes_and_survives_atomic_replacement() {
        let tmp = tempfile::tempdir().unwrap();
        let acl = PrivateAcl::current().unwrap();
        let parent = broad_inheritance_parent(tmp.path(), &acl);
        // Confirm the synthetic inherited baseline does not satisfy our
        // private-file check, so the test exercises the actual boundary.
        let ordinary = tempfile::NamedTempFile::new_in(&parent).unwrap();
        assert!(acl.verify(ordinary.as_file()).is_err());
        let path = parent.join("synthetic-auth.json");
        let opener = acl.open_new(&path).unwrap();
        assert_eq!(opener.metadata().unwrap().len(), 0);
        acl.verify_named_file(&path, &opener).unwrap();
        assert!(
            matches!(acl.open_new(&path), Err(err) if err.kind() == io::ErrorKind::AlreadyExists)
        );
        (&opener).write_all(b"fixture before replacement").unwrap();
        drop(opener);
        assert_eq!(fs::read(&path).unwrap(), b"fixture before replacement");
        crate::vault::atomic_write(&path, b"fixture after replacement").unwrap();
        let current = File::open(&path).unwrap();
        acl.verify_named_file(&path, &current).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"fixture after replacement");
        let another = parent.join("same-permissions-different-object");
        let different = acl.open_new(&another).unwrap();
        assert!(
            acl.verify_named_file(&path, &different).is_err(),
            "matching DACL does not prove a matching file object"
        );
        // Deliberately external/shared writes keep their prior inheritance.
        let external = parent.join("synthetic-shared.txt");
        crate::vault::atomic_write_external(&external, b"shared fixture").unwrap();
        assert!(acl.verify(&File::open(&external).unwrap()).is_err());
    }

    #[test]
    fn existing_inherited_file_is_replaced_by_protected_new_object() {
        let tmp = tempfile::tempdir().unwrap();
        let acl = PrivateAcl::current().unwrap();
        let parent = broad_inheritance_parent(tmp.path(), &acl);
        let path = parent.join("old-fixture.json");
        fs::write(&path, b"public synthetic old fixture").unwrap();
        let old = File::open(&path).unwrap();
        assert!(acl.verify(&old).is_err());
        drop(old);
        crate::vault::atomic_write(&path, b"private synthetic new fixture").unwrap();
        let new = File::open(&path).unwrap();
        acl.verify_named_file(&path, &new).unwrap();
        assert_eq!(fs::read(&path).unwrap(), b"private synthetic new fixture");
    }
}
