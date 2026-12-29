//! Independent Minisign release signer. Only this process receives the private key.
use clap::{Parser, Subcommand};
use minisign::{KeyPair, PublicKey, PublicKeyBox, SecretKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    env,
    fs::{self, OpenOptions},
    io::{Cursor, Read, Write},
    path::{Path, PathBuf},
};

const VERSION: &str = env!("CARGO_PKG_VERSION");
const LIMIT: u64 = 512 * 1024 * 1024;
const FEED: &str = "loginferry-update.json";
type Result<T> = std::result::Result<T, &'static str>;

#[derive(Parser)]
#[command(about = "Generate a LoginFerry Minisign key or sign the exact Windows release installer")]
struct Arguments {
    #[command(subcommand)]
    command: Action,
}
#[derive(Subcommand)]
enum Action {
    /// Explicitly generate a fresh encrypted key pair. Choose a private directory
    /// for the secret; Windows inherits the directory ACL. Never overwrite.
    Keygen {
        #[arg(long)]
        secret: PathBuf,
        #[arg(long)]
        public: PathBuf,
    },
    /// Rebuild a public key if key generation saved its secret but public output failed.
    RecoverPublic {
        #[arg(long)]
        secret: PathBuf,
        #[arg(long)]
        public: PathBuf,
    },
    /// Sign the exact build version and filename, then write a new update manifest.
    Sign {
        #[arg(long)]
        installer: PathBuf,
        #[arg(long)]
        repo: String,
        #[arg(long)]
        output: PathBuf,
    },
}
#[derive(Serialize)]
struct Manifest {
    schema_version: u32,
    version: String,
    windows_x86_64: Entry,
}
#[derive(Serialize)]
struct Entry {
    url: String,
    signature: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct InstallConfig {
    schema_version: u32,
    version: String,
    endpoint: String,
    public_key: String,
}

fn valid_component(s: &str) -> bool {
    !s.is_empty()
        && s != "."
        && s != ".."
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

fn filename(version: &str) -> String {
    format!("LoginFerry_{version}_x64-setup.exe")
}
fn read_installer(path: &Path) -> Result<Vec<u8>> {
    if path.file_name().and_then(|p| p.to_str()) != Some(filename(VERSION).as_str()) {
        return Err("installer filename does not match the workspace release version");
    }
    let bytes = read_regular(path, LIMIT)?;
    if bytes.len() as u64 > LIMIT || !bytes.starts_with(b"MZ") {
        return Err("invalid installer format or size");
    }
    Ok(bytes)
}
fn read_regular(path: &Path, limit: u64) -> Result<Vec<u8>> {
    let meta = acct_path_guard::checked_metadata(path, None)
        .map_err(|_| "unsafe release input")?
        .ok_or("release input unavailable")?;
    if !meta.is_file() || meta.len() > limit {
        return Err("invalid release input type or size");
    }
    #[cfg(windows)]
    let file = {
        use std::os::windows::fs::OpenOptionsExt;
        OpenOptions::new()
            .read(true)
            .custom_flags(0x0020_0000)
            .open(path)
    };
    #[cfg(not(windows))]
    let file = fs::File::open(path);
    let file = file.map_err(|_| "release input unavailable")?;
    let opened = file.metadata().map_err(|_| "release input unavailable")?;
    if !opened.is_file() || acct_path_guard::is_indirect(&opened) || opened.len() > limit {
        return Err("invalid release input type or size");
    }
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "could not read release input")?;
    if bytes.len() as u64 > limit {
        return Err("release input too large");
    }
    Ok(bytes)
}
fn parent(path: &Path) -> Result<&Path> {
    let parent = path.parent().ok_or("missing release output directory")?;
    Ok(if parent.as_os_str().is_empty() {
        Path::new(".")
    } else {
        parent
    })
}
fn check_build_receipt(
    installer: &Path,
    output: &Path,
    repo: &str,
    public: &str,
    data: &[u8],
) -> Result<()> {
    let (owner, project) = repo.split_once('/').ok_or("expected owner/repo")?;
    if !valid_component(owner) || !valid_component(project) {
        return Err("expected owner/repo");
    }
    let dir = parent(installer)?;
    if fs::canonicalize(dir).map_err(|_| "invalid release directory")?
        != fs::canonicalize(parent(output)?).map_err(|_| "invalid manifest directory")?
    {
        return Err("manifest must be in the same directory as the installer");
    }
    let config: InstallConfig =
        serde_json::from_slice(&read_regular(&dir.join("update-config.json"), 8192)?)
            .map_err(|_| "invalid build update configuration receipt")?;
    if config.schema_version != 1
        || config.version != VERSION
        || config.endpoint != format!("https://github.com/{repo}/releases/latest/download/{FEED}")
        || config.public_key.trim() != public.trim()
    {
        return Err("build version, feed or trusted public key differs from signing request");
    }
    let sums = String::from_utf8(read_regular(&dir.join("SHA256SUMS.txt"), 1024 * 1024)?)
        .map_err(|_| "invalid build checksums")?;
    let expected = filename(VERSION);
    let expected_hash = format!("{:x}", Sha256::digest(data));
    let mut hashes = sums
        .lines()
        .filter_map(|line| line.split_once("  "))
        .filter_map(|(hash, file)| (file == expected).then_some(hash));
    if hashes.next() != Some(expected_hash.as_str()) || hashes.next().is_some() {
        return Err("installer bytes do not match the unique build checksum");
    }
    Ok(())
}
fn manifest(repo: &str, public: &str, secret: &SecretKey, data: &[u8]) -> Result<Manifest> {
    let parts: Vec<_> = VERSION.split('.').collect();
    if parts.len() != 3
        || parts.iter().any(|part| {
            part.parse::<u64>()
                .map(|n| n.to_string() != *part)
                .unwrap_or(true)
        })
    {
        return Err("signer requires an exact stable workspace release version");
    }
    let (owner, project) = repo.split_once('/').ok_or("expected owner/repo")?;
    if !valid_component(owner) || !valid_component(project) {
        return Err("expected owner/repo");
    }
    if public.trim().len() > 4096 || public.trim().lines().count() != 2 {
        return Err("invalid Minisign public key");
    }
    let verifier =
        minisign_verify::PublicKey::decode(public.trim()).map_err(|_| "invalid public key")?;
    let key = PublicKey::from_box(
        PublicKeyBox::from_string(public.trim()).map_err(|_| "invalid public key")?,
    )
    .map_err(|_| "invalid public key")?;
    let derived =
        PublicKey::from_secret_key(secret).map_err(|_| "could not derive signing public key")?;
    if derived.to_bytes() != key.to_bytes() {
        return Err("secret key does not match the trusted build public key");
    }
    let file = filename(VERSION);
    let identity = format!("version:{VERSION}\tfile:{file}");
    let proof = minisign::sign(Some(&key), secret, Cursor::new(data), Some(&identity), None)
        .map_err(|_| "signing failed: key mismatch or signing error")?;
    let signature = proof.to_string();
    // Verify with exactly the independent implementation used by native updates.
    let decoded = minisign_verify::Signature::decode(&signature)
        .map_err(|_| "generated signature is not compatible with the native verifier")?;
    verifier
        .verify(data, &decoded, false)
        .map_err(|_| "generated signature failed independent verification")?;
    if decoded.trusted_comment() != identity {
        return Err("generated signature identity mismatch");
    }
    Ok(Manifest {
        schema_version: 1,
        version: VERSION.into(),
        windows_x86_64: Entry {
            url: format!("https://github.com/{repo}/releases/download/v{VERSION}/{file}"),
            signature,
        },
    })
}

fn new_file(path: &Path, bytes: &[u8], private: bool) -> Result<()> {
    let mut opts = OpenOptions::new();
    opts.create_new(true).write(true);
    #[cfg(unix)]
    if private {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    #[cfg(not(unix))]
    let _ = private;
    let mut f = opts
        .open(path)
        .map_err(|_| "output must be a new file in an existing directory")?;
    if f.write_all(bytes).and_then(|_| f.sync_all()).is_err() {
        drop(f);
        let _ = fs::remove_file(path);
        return Err("could not persist new file");
    }
    Ok(())
}
fn keygen(secret: &Path, public: &Path) -> Result<()> {
    if secret == public || secret.exists() || public.exists() {
        return Err("choose two distinct unused key paths");
    }
    // Explicit operator action only; hidden terminal prompts, never CLI argument/env.
    let password = rpassword::prompt_password("New key password: ")
        .map_err(|_| "could not securely obtain password")?;
    if password.is_empty() || password.len() > 1024 {
        return Err("a nonempty signing key password is required");
    }
    let confirm = rpassword::prompt_password("Confirm password: ")
        .map_err(|_| "could not securely obtain password")?;
    if password != confirm {
        return Err("password confirmation differs");
    }
    let pair =
        KeyPair::generate_encrypted_keypair(Some(password)).map_err(|_| "key generation failed")?;
    let secret_box = pair.sk.to_box(None).map_err(|_| "key encoding failed")?;
    let public_box = pair.pk.to_box().map_err(|_| "key encoding failed")?;
    new_file(secret, &secret_box.to_bytes(), true)?;
    // Do not delete an operator's newly created signing key if public output fails.
    // Report the partial outcome explicitly; the key path was never printed.
    new_file(public, &public_box.to_bytes(), false)
        .map_err(|_| "encrypted secret key saved but public output failed; keep it and use recover-public with a new public path")?;
    Ok(())
}
fn recover_public(secret: &Path, public: &Path) -> Result<()> {
    if public.exists() {
        return Err("choose an unused public key path");
    }
    let password = rpassword::prompt_password("Signing key password: ")
        .map_err(|_| "could not securely obtain password")?;
    if password.is_empty() || password.len() > 1024 {
        return Err("a nonempty signing key password is required");
    }
    let secret = SecretKey::from_file(secret, Some(password))
        .map_err(|_| "could not decrypt the Minisign signing key")?;
    let key = PublicKey::from_secret_key(&secret)
        .and_then(|key| key.to_box())
        .map_err(|_| "could not recover public key")?;
    new_file(public, &key.to_bytes(), false)
}
fn sign(installer: &Path, repo: &str, output: &Path) -> Result<()> {
    if output.file_name().and_then(|s| s.to_str()) != Some(FEED) || output.exists() {
        return Err("output must be a new loginferry-update.json");
    }
    let public = env::var("LOGIN_FERRY_UPDATE_PUBLIC_KEY")
        .map_err(|_| "missing trusted public Minisign key")?;
    let signing_key = env::var_os("LOGIN_FERRY_UPDATE_SECRET_KEY_FILE")
        .ok_or("missing secret key file setting")?;
    let data = read_installer(installer)?;
    check_build_receipt(installer, output, repo, &public, &data)?;
    // Password is entered with no echo, or supplied only to this signer process.
    let password = match env::var("LOGIN_FERRY_UPDATE_SECRET_KEY_PASSWORD") {
        Ok(value) if !value.is_empty() && value.len() <= 1024 => Some(value),
        Ok(_) => return Err("empty signing key password is not allowed"),
        Err(env::VarError::NotPresent) => {
            let password = rpassword::prompt_password("Signing key password: ")
                .map_err(|_| "could not securely obtain password")?;
            if password.is_empty() || password.len() > 1024 {
                return Err("empty signing key password is not allowed");
            }
            Some(password)
        }
        Err(_) => return Err("invalid signing password encoding"),
    };
    let secret = SecretKey::from_file(signing_key, password)
        .map_err(|_| "could not decrypt the Minisign signing key")?;
    let m = manifest(repo, &public, &secret, &data)?;
    let json = serde_json::to_vec_pretty(&m).map_err(|_| "could not serialize manifest")?;
    new_file(output, &json, false)?;
    println!(
        "Signed and independently verified the exact LoginFerry {VERSION} Windows x64 installer"
    );
    Ok(())
}
fn main() {
    let result = match Arguments::parse().command {
        Action::Keygen { secret, public } => keygen(&secret, &public),
        Action::RecoverPublic { secret, public } => recover_public(&secret, &public),
        Action::Sign {
            installer,
            repo,
            output,
        } => sign(&installer, &repo, &output),
    };
    if let Err(message) = result {
        eprintln!("{message}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn generated_key_signs_and_assembles_exact_update() {
        let key = KeyPair::generate_unencrypted_keypair().unwrap();
        let public = key.pk.to_box().unwrap().to_string();
        let bytes = b"MZ fixture";
        let m = manifest("example/project", &public, &key.sk, bytes).unwrap();
        let json = serde_json::to_value(&m).unwrap();
        assert_eq!(json["schema_version"], 1);
        assert_eq!(json["version"], VERSION);
        assert_eq!(
            m.windows_x86_64.url,
            format!(
                "https://github.com/example/project/releases/download/v{VERSION}/{}",
                filename(VERSION)
            )
        );
        let proof = minisign_verify::Signature::decode(&m.windows_x86_64.signature).unwrap();
        let verifier = minisign_verify::PublicKey::decode(public.trim()).unwrap();
        assert_eq!(
            proof.trusted_comment(),
            format!("version:{VERSION}\tfile:{}", filename(VERSION))
        );
        assert!(verifier.verify(bytes, &proof, false).is_ok());
        assert!(verifier.verify(b"MZ mutated", &proof, false).is_err());
        let wrong = KeyPair::generate_unencrypted_keypair().unwrap();
        assert!(manifest("example/project", &public, &wrong.sk, bytes).is_err());
        assert!(manifest("example/../project", &public, &key.sk, bytes).is_err());
    }
    #[test]
    fn exact_filename_and_never_overwrite() {
        let temp = tempfile::tempdir().unwrap();
        let installer = temp.path().join(filename(VERSION));
        new_file(&installer, b"MZ fixture", false).unwrap();
        assert!(new_file(&installer, b"MZ overwritten", false).is_err());
        assert_eq!(read_installer(&installer).unwrap(), b"MZ fixture");
        assert!(read_installer(&temp.path().join("arbitrary.exe")).is_err());
    }
}
