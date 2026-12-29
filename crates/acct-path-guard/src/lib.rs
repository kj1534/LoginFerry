//! Shared filesystem boundary for the CLI and the independent desktop workspace.
use std::{fs::Metadata, io, path::Path};

#[cfg(windows)]
use std::path::{Component, Prefix};

#[cfg(windows)]
pub fn windows_strip_prefix<'a>(path: &'a Path, dir: &Path) -> Option<&'a Path> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Globalization::{CompareStringOrdinal, CSTR_EQUAL};

    let mut parts = path.components();
    for component in dir.components() {
        let part = parts.next()?;
        if part == component {
            continue;
        }
        if let (Component::Prefix(a), Component::Prefix(b)) = (part, component) {
            if let (
                Prefix::Disk(x) | Prefix::VerbatimDisk(x),
                Prefix::Disk(y) | Prefix::VerbatimDisk(y),
            ) = (a.kind(), b.kind())
            {
                if x == y {
                    continue;
                }
            }
        }
        let left: Vec<_> = part.as_os_str().encode_wide().collect();
        let right: Vec<_> = component.as_os_str().encode_wide().collect();
        // SAFETY: both slices remain live for the specified UTF-16 lengths.
        let equal = unsafe {
            CompareStringOrdinal(
                left.as_ptr(),
                i32::try_from(left.len()).ok()?,
                right.as_ptr(),
                i32::try_from(right.len()).ok()?,
                1,
            ) == CSTR_EQUAL
        };
        if !equal {
            return None;
        }
    }
    Some(parts.as_path())
}

#[cfg(windows)]
fn checked_depth(path: &Path, root: Option<&Path>) -> io::Result<usize> {
    use std::{env, path::PathBuf};

    // Work on the original spelling. Canonicalizing the whole path first would
    // hide junctions below the boundary. A file is always checked, even if its
    // name happens to match an OS directory.
    if path.components().any(|part| part == Component::ParentDir) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "Unresolved parent directory",
        ));
    }
    let depth = |base: &Path| {
        let suffix = windows_strip_prefix(path, base)?;
        Some(suffix.components().count().max(1))
    };
    // For an external annotation under LOCALAPPDATA, TEMP can be a more
    // specific mounted OS base. Always match whole path components.
    let bases = [
        root.map(std::path::absolute).transpose()?,
        env::home_dir(),
        env::var_os("LOCALAPPDATA").map(PathBuf::from),
        env::var_os("APPDATA").map(PathBuf::from),
        Some(env::temp_dir()),
    ];
    Ok(bases
        .into_iter()
        .flatten()
        .filter(|base| base.is_absolute())
        .filter_map(|base| depth(&base))
        .min()
        .unwrap_or(usize::MAX))
}

pub fn is_indirect(meta: &Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;
        if meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0 {
            return true;
        }
    }
    meta.is_symlink()
}

/// Inspect the path from the first untrusted component down to the target.
/// Only Windows allows a relocated profile or an explicitly mounted work root.
/// Missing components are allowed so callers can check before creating parents.
pub fn checked_metadata(path: &Path, root: Option<&Path>) -> io::Result<Option<Metadata>> {
    inspect(path, root, false)
}

/// A CLI directory override may be mounted itself, but must not gain trust
/// for unrelated links between an OS base and the specified directory.
#[cfg(windows)]
pub fn check_parent(path: &Path) -> io::Result<()> {
    inspect(path, None, true).map(|_| ())
}

fn inspect(path: &Path, root: Option<&Path>, parents_only: bool) -> io::Result<Option<Metadata>> {
    let absolute = std::path::absolute(path)?;
    #[cfg(windows)]
    let depth = checked_depth(&absolute, root)?;
    #[cfg(not(windows))]
    let depth = {
        let _ = root;
        usize::MAX
    };
    let parts: Vec<_> = absolute
        .ancestors()
        .take(depth)
        .skip(usize::from(parents_only))
        .collect();
    for part in parts.into_iter().rev() {
        let meta = match part.symlink_metadata() {
            Ok(meta) => meta,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Err(error) => return Err(error),
        };
        if is_indirect(&meta) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Symbolic links and reparse points are unsupported",
            ));
        }
        if part == absolute {
            return Ok(Some(meta));
        }
        if !meta.is_dir() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "Expected a directory",
            ));
        }
    }
    Ok(None)
}

pub fn is_config(path: &Path) -> bool {
    path.file_name().is_some_and(|name| {
        let name = name.to_string_lossy();
        #[cfg(windows)]
        let name = name
            .split(':')
            .next()
            .unwrap_or_default()
            .trim_end_matches(['.', ' ']);
        name.eq_ignore_ascii_case("config.toml")
    })
}
#[cfg(windows)]
mod atomic_replace;
#[cfg(windows)]
pub use atomic_replace::{retry_atomic_replace, AtomicTempCleanup, RETAINED_TEMP_HINT};
