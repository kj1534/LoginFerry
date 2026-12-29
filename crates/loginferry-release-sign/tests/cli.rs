use minisign::KeyPair;
use sha2::{Digest, Sha256};
use std::{fs, process::Command};

#[test]
fn encrypted_synthetic_key_actual_cli_signs_and_will_not_overwrite() {
    const PASSWORD: &str = "disposable signer fixture";
    let temp = tempfile::tempdir().unwrap();
    let private = temp.path().join("fixture.key");
    let installer = temp.path().join(format!(
        "LoginFerry_{}_x64-setup.exe",
        env!("CARGO_PKG_VERSION")
    ));
    let output = temp.path().join("loginferry-update.json");
    let data = b"MZ synthetic test fixture";
    let key = KeyPair::generate_encrypted_keypair(Some(PASSWORD.to_owned())).unwrap();
    fs::write(&private, key.sk.to_box(None).unwrap().to_bytes()).unwrap();
    let public = key.pk.to_box().unwrap().to_string();
    fs::write(&installer, data).unwrap();
    let config = temp.path().join("update-config.json");
    let sums = temp.path().join("SHA256SUMS.txt");
    let metadata = serde_json::json!({
        "schema_version":1,"version":env!("CARGO_PKG_VERSION"),
        "endpoint":"https://github.com/example/project/releases/latest/download/loginferry-update.json",
        "public_key":public.trim()
    });
    let write_receipt = || {
        fs::write(&config, serde_json::to_vec(&metadata).unwrap()).unwrap();
        fs::write(
            &sums,
            format!(
                "{:x}  {}\n",
                Sha256::digest(data),
                installer.file_name().unwrap().to_str().unwrap()
            ),
        )
        .unwrap();
    };
    write_receipt();
    let run = |password: &str| {
        Command::new(env!("CARGO_BIN_EXE_loginferry-release-sign"))
            .args(["sign", "--repo", "example/project", "--installer"])
            .arg(&installer)
            .arg("--output")
            .arg(&output)
            .env("LOGIN_FERRY_UPDATE_PUBLIC_KEY", &public)
            .env("LOGIN_FERRY_UPDATE_SECRET_KEY_FILE", &private)
            .env("LOGIN_FERRY_UPDATE_SECRET_KEY_PASSWORD", password)
            .output()
            .unwrap()
    };
    fs::write(&config, b"{}").unwrap();
    assert!(!run(PASSWORD).status.success());
    assert!(!output.exists());
    write_receipt();
    fs::write(&sums, b"wrong build hash").unwrap();
    assert!(!run(PASSWORD).status.success());
    assert!(!output.exists());
    write_receipt();
    fs::write(&installer, b"MZ changed after build").unwrap();
    assert!(!run(PASSWORD).status.success());
    assert!(!output.exists());
    fs::write(&installer, data).unwrap();
    let wrong = KeyPair::generate_encrypted_keypair(Some(PASSWORD.to_owned())).unwrap();
    fs::write(&private, wrong.sk.to_box(None).unwrap().to_bytes()).unwrap();
    assert!(!run(PASSWORD).status.success());
    assert!(!output.exists());
    fs::write(&private, key.sk.to_box(None).unwrap().to_bytes()).unwrap();
    assert!(!run("wrong synthetic password").status.success());
    assert!(!output.exists());
    let result = run(PASSWORD);
    assert!(result.status.success(), "synthetic signing failed");
    let text = fs::read(&output).unwrap();
    let m: serde_json::Value = serde_json::from_slice(&text).unwrap();
    let signature =
        minisign_verify::Signature::decode(m["windows_x86_64"]["signature"].as_str().unwrap())
            .unwrap();
    let verifier = minisign_verify::PublicKey::decode(public.trim()).unwrap();
    assert!(verifier.verify(data, &signature, false).is_ok());
    assert!(verifier.verify(b"MZ tampered", &signature, false).is_err());
    assert!(!run(PASSWORD).status.success());
    assert_eq!(fs::read(&output).unwrap(), text);
}
