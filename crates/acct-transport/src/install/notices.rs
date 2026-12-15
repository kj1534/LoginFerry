//! Side-load only the four verified texts. The directory is the SHA-256
//! computed from the verified archive, never a tag or an archive path.
use super::{
    check_install_path, sha256_hex, stage_binary, verify_staged_digest, windows_command,
    NodeTarget, Path, ReleaseFiles, Transport, TransportError, INSTALL_TIMEOUT_SECS,
};
use base64::{engine::general_purpose::STANDARD, Engine as _};

pub(super) fn install_local(
    binary: &Path,
    files: &ReleaseFiles,
    archive_hash: &str,
) -> Result<(), TransportError> {
    let dir = binary.with_file_name("acct-licenses").join(archive_hash);
    for (name, bytes) in &files.notices {
        let path = dir.join(name);
        let staged = stage_binary(&path, bytes, Some(0o644))?;
        let expected = sha256_hex(bytes);
        verify_staged_digest(&staged.path, &expected)?;
        staged.commit()?;
        check_install_path(&path)?;
        verify_staged_digest(&path, &expected)?;
    }
    Ok(())
}

pub(super) fn install_remote<T: Transport + ?Sized>(
    transport: &T,
    target: &NodeTarget,
    files: &ReleaseFiles,
    archive_hash: &str,
    windows: bool,
    via_wsl: bool,
) -> Result<(), TransportError> {
    let (mut script, bytes) = transfer(files, archive_hash, windows);
    if windows {
        script = windows_command(&script, via_wsl);
    }
    let result = transport.exec_script_with_stdin(target, &script, &bytes, INSTALL_TIMEOUT_SECS)?;
    if !result.success() {
        return Err(TransportError::command_failed(
            "the target could not store and verify the release licenses",
            &result,
        ));
    }
    if result.stdout_text().trim() != format!("acct-licenses:{archive_hash}") {
        return Err(TransportError::protocol(
            "the target did not confirm the release licenses",
            "",
        ));
    }
    Ok(())
}

// Only fixed names, byte lengths and locally calculated digests are put in a
// script. All text goes through stdin, so no license can become shell input.
fn transfer(files: &ReleaseFiles, archive_hash: &str, windows: bool) -> (String, Vec<u8>) {
    let mut calls = String::new();
    let mut body = Vec::new();
    for (name, bytes) in &files.notices {
        let digest = sha256_hex(bytes);
        if windows {
            calls.push_str(&format!("Save-Notice '{name}' '{digest}'\n"));
            body.extend_from_slice(STANDARD.encode(bytes).as_bytes());
            body.push(b'\n');
        } else {
            calls.push_str(&format!(
                "save_notice '{name}' {} '{digest}'\n",
                bytes.len()
            ));
            body.extend_from_slice(bytes);
        }
    }
    let source = if windows { WINDOWS } else { POSIX };
    (
        source
            .replace("@HASH@", archive_hash)
            .replace("@FILES@", &calls),
        body,
    )
}

const POSIX: &str = r#"set -eu
umask 077
dir="$HOME"
for part in .local bin acct-licenses '@HASH@'; do
    dir="$dir/$part"
    [ ! -L "$dir" ] || exit 1
    if [ ! -d "$dir" ]; then mkdir "$dir"; fi
done
digest() {
    if command -v sha256sum >/dev/null 2>&1; then sha256sum < "$1" | cut -d' ' -f1
    elif command -v shasum >/dev/null 2>&1; then shasum -a 256 < "$1" | cut -d' ' -f1
    else openssl dgst -sha256 < "$1" | sed 's/^.*= *//'
    fi
}
tmp=
trap 'if [ -n "$tmp" ]; then rm -f "$tmp"; fi' EXIT HUP INT TERM
save_notice() {
    file="$dir/$1"
    [ ! -L "$file" ] || exit 1
    if [ -e "$file" ] && [ ! -f "$file" ]; then exit 1; fi
    tmp=$(mktemp "$dir/.acct.tmp.XXXXXX")
    head -c "$2" > "$tmp"
    [ "$(digest "$tmp")" = "$3" ] || exit 1
    mv -fT "$tmp" "$file"
    tmp=
    [ -f "$file" ] && [ ! -L "$file" ] && [ "$(digest "$file")" = "$3" ] || exit 1
}
@FILES@
printf '%s\n' 'acct-licenses:@HASH@'
"#;

const WINDOWS: &str = r#"
$ErrorActionPreference = 'Stop'
$dir = $env:LOCALAPPDATA
if (!$dir) { throw 'LOCALAPPDATA missing' }
foreach ($part in 'AccountSwitcher', 'bin', 'acct-licenses', '@HASH@') {
    $dir = [IO.Path]::Combine($dir, $part)
    $item = [IO.Directory]::CreateDirectory($dir)
    if ($item.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Redirected license path' }
}
function Save-Notice($name, $expected) {
    $bytes = [Convert]::FromBase64String([Console]::In.ReadLine())
    $path = [IO.Path]::Combine($dir, $name)
    $tmp = [IO.Path]::Combine($dir, '.acct.tmp.' + [guid]::NewGuid().ToString('N'))
    $stream = [IO.File]::Open($tmp, [IO.FileMode]::CreateNew)
    try {
        try { $stream.Write($bytes, 0, $bytes.Length) } finally { $stream.Dispose() }
        $sha = [Security.Cryptography.SHA256]::Create()
        try {
            foreach ($file in $tmp, $path) {
                $info = [IO.FileInfo]::new($file)
                if (($info.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $info.Length -ne $bytes.Length) {
                    throw 'Invalid license file'
                }
                $hash = [BitConverter]::ToString($sha.ComputeHash([IO.File]::ReadAllBytes($file))).Replace('-', '')
                if ($hash -ne $expected) { throw 'License digest mismatch' }
                if ($file -eq $tmp -and ![IO.File]::Exists($path)) { [IO.File]::Move($tmp, $path) }
            }
        } finally { $sha.Dispose() }
    } finally { [IO.File]::Delete($tmp) }
}
@FILES@
[Console]::WriteLine('acct-licenses:@HASH@')
"#;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::process;
    use std::fs;

    fn sample() -> ReleaseFiles {
        let runtime = if cfg!(windows) {
            super::super::WINDOWS_NOTICE
        } else {
            super::super::LINUX_NOTICE
        };
        let mut files = ReleaseFiles::default();
        for name in [
            "LICENSE",
            super::super::NOTICE_MANIFEST,
            super::super::NOTICE_FILE,
            runtime,
        ] {
            files.notices.insert(
                name,
                format!("{name}\n'$(exit 7)' \u{00e9}\n")
                    .repeat(8000)
                    .into_bytes(),
            );
        }
        files
    }

    fn check_files(folder: &Path, files: &ReleaseFiles) {
        assert_eq!(fs::read_dir(folder).unwrap().count(), 4);
        for (name, body) in &files.notices {
            assert_eq!(&fs::read(folder.join(name)).unwrap(), body);
        }
    }

    #[test]
    fn local_licenses_are_isolated_by_digest_and_refuse_directories() {
        let home = tempfile::tempdir().unwrap();
        let binary = home.path().join("acct");
        let files = sample();
        let hash = sha256_hex(b"first");
        let base = home.path().join("acct-licenses");
        install_local(&binary, &files, &hash).unwrap();
        install_local(&binary, &files, &hash).unwrap();
        let next = sha256_hex(b"second");
        fs::create_dir_all(base.join(&next).join("LICENSE")).unwrap();
        assert!(install_local(&binary, &files, &next).is_err());
        check_files(&base.join(hash), &files);
        assert!(!binary.exists());
    }

    #[test]
    fn target_scripts_write_and_verify_exact_bytes_before_acknowledging() {
        let home = tempfile::tempdir().unwrap();
        let files = sample();
        let hash = sha256_hex(b"release");
        let (source, mut payload) = transfer(&files, &hash, cfg!(windows));
        let run = |payload: &[u8]| {
            #[cfg(unix)]
            let mut cmd = process::hidden_command("sh");
            #[cfg(unix)]
            cmd.args(["-c", &source]).env("HOME", home.path());
            #[cfg(windows)]
            let mut cmd = process::hidden_command("powershell.exe");
            #[cfg(windows)]
            cmd.args([
                "-NoProfile",
                "-NoLogo",
                "-NonInteractive",
                "-EncodedCommand",
                &process::powershell_encode(&source),
            ])
            .env("LOCALAPPDATA", home.path());
            process::run_with_stdin(cmd, payload, 30)
        };
        let bin = if cfg!(windows) {
            home.path().join("AccountSwitcher/bin")
        } else {
            home.path().join(".local/bin")
        };
        let dir = bin.join("acct-licenses").join(&hash);
        for _ in 0..2 {
            let output = run(&payload).unwrap();
            assert!(output.success(), "{}", output.stderr_text());
            assert_eq!(output.stdout_text().trim(), format!("acct-licenses:{hash}"));
            check_files(&dir, &files);
        }
        payload[0] ^= 1;
        assert!(!run(&payload).is_ok_and(|o| o.success()));
        check_files(&dir, &files);
    }

    #[cfg(unix)]
    #[test]
    fn local_and_posix_paths_reject_redirected_license_roots() {
        let home = tempfile::tempdir().unwrap();
        let bin = home.path().join(".local/bin");
        let outside = home.path().join("outside");
        fs::create_dir_all(&bin).unwrap();
        fs::create_dir(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, bin.join("acct-licenses")).unwrap();
        let files = sample();
        let hash = sha256_hex(b"release");
        assert!(install_local(&bin.join("acct"), &files, &hash).is_err());
        let (source, payload) = transfer(&files, &hash, false);
        let mut cmd = process::hidden_command("sh");
        cmd.args(["-c", &source]).env("HOME", home.path());
        assert!(!process::run_with_stdin(cmd, &payload, 30).is_ok_and(|o| o.success()));
        assert_eq!(fs::read_dir(outside).unwrap().count(), 0);
    }
}
