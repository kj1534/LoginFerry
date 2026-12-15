use std::fs;

use super::*;

#[test]
fn default_is_optional_and_explicit_toml_overrides_it() {
    let dir = tempfile::TempDir::new_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let mut paths = Paths::from_dirs(dir.path().join("home"), dir.path().into(), None, None);
    assert!(read(&paths).unwrap().is_empty());
    let default = dir.path().join("magpie-annotations.toml");
    fs::write(&default, "[[").unwrap();
    assert!(matches!(read(&paths), Err(CoreError::InvalidConfig(_))));

    let explicit = dir.path().join("custom.toml");
    paths.config = Some(explicit.clone());
    assert!(matches!(read(&paths), Err(CoreError::InvalidConfig(_))));
    fs::write(
        explicit,
        r#"
        [[annotations]]
        model = "auto/example"
        multiplier = "0x"
        promo_until = "2026-12-14"
        note = "Limited-time promo"
        [[annotations]]
        model = "optional"
        multiplier = "1x"
    "#,
    )
    .unwrap();
    let annotations = read(&paths).unwrap();
    assert_eq!(annotations.len(), 2);
    assert_eq!(annotations[0].model, "auto/example");
    assert_eq!(annotations[0].multiplier, "0x");
    assert_eq!(annotations[0].promo_until.as_deref(), Some("2026-12-14"));
    assert_eq!(annotations[0].note.as_deref(), Some("Limited-time promo"));
    assert_eq!(annotations[0].source, MagpieAnnotationSource::Annotated);
    assert!(annotations[1].promo_until.is_none() && annotations[1].note.is_none());
}

#[test]
fn trims_overlay_fields_and_removes_embedded_credentials() {
    let temp = tempfile::TempDir::new_in(std::env::temp_dir().canonicalize().unwrap()).unwrap();
    let paths = Paths::from_dirs(temp.path().join("home"), temp.path().into(), None, None);
    fs::write(
        paths.data_dir.join("magpie-annotations.toml"),
        r#"
        [[annotations]]
        model = " sample "
        multiplier = " 1x "
        note = " apiKey=fixture-hidden "
    "#,
    )
    .unwrap();
    let annotations = read(&paths).unwrap();
    assert_eq!(annotations[0].model, "sample");
    assert_eq!(annotations[0].multiplier, "1x");
    assert_eq!(annotations[0].note.as_deref(), Some("apiKey=[hidden]"));
}
