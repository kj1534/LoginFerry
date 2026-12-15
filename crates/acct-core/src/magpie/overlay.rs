use acct_protocol::{MagpieAnnotation, MagpieAnnotationSource};
use serde::Deserialize;

use crate::{paths::Paths, redact::redact_text, vault::read_bytes, CoreError};

#[derive(Deserialize)]
struct File {
    #[serde(default)]
    annotations: Vec<Annotation>,
}

#[derive(Deserialize)]
struct Annotation {
    model: String,
    multiplier: String,
    promo_until: Option<String>,
    note: Option<String>,
}

pub fn read(paths: &Paths) -> Result<Vec<MagpieAnnotation>, CoreError> {
    let default = paths.data_dir.join("magpie-annotations.toml");
    let path = paths.config.as_ref().unwrap_or(&default);
    let Some(bytes) = read_bytes(path, true)? else {
        if paths.config.is_some() {
            return Err(CoreError::InvalidConfig(
                "Specified Magpie annotations file does not exist".into(),
            ));
        }
        return Ok(Vec::new());
    };
    let invalid = || CoreError::InvalidConfig("Invalid Magpie annotations TOML".into());
    let text = std::str::from_utf8(&bytes).map_err(|_| invalid())?;
    let file: File = toml::from_str(text).map_err(|_| invalid())?;
    file.annotations
        .into_iter()
        .map(|annotation| {
            if annotation.model.trim().is_empty() || annotation.multiplier.trim().is_empty() {
                return Err(invalid());
            }
            let safe = |text: String| redact_text(text.trim(), &[]);
            Ok(MagpieAnnotation {
                model: safe(annotation.model),
                multiplier: safe(annotation.multiplier),
                promo_until: annotation.promo_until.map(safe),
                note: annotation.note.map(safe),
                source: MagpieAnnotationSource::Annotated,
            })
        })
        .collect()
}

#[cfg(test)]
mod tests;
