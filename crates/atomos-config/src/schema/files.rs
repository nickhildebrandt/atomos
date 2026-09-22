// SPDX-License-Identifier: Apache-2.0

//! Files copied into the image at build time.
//!
//! The escape hatch for everything no module covers yet, and deliberately a
//! narrow one: a path in, a path out, and the metadata the destination needs.
//! There is no templating and no content in the file itself, because a
//! configuration that carries payload stops being readable at a glance.

use serde::Deserialize;
use serde_saphyr::Spanned;

use super::at;
use crate::error::ConfigError;

/// One file copied into the image.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct FileCopy {
    /// Source path on the build machine, relative to the configuration file.
    pub from: Spanned<String>,

    /// Absolute destination path inside the image.
    pub to: Spanned<String>,

    /// Permission bits, as an octal string such as `"0644"`.
    #[serde(default)]
    pub mode: Option<Spanned<String>>,

    /// Owning user. Defaults to `root`.
    #[serde(default)]
    pub owner: Option<Spanned<String>>,

    /// Owning group. Defaults to `root`.
    #[serde(default)]
    pub group: Option<Spanned<String>>,
}

/// The mode a copied file gets when none is declared.
pub const DEFAULT_MODE: &str = "0644";

impl FileCopy {
    /// The permission bits this file will have, declared or defaulted.
    #[must_use]
    pub fn mode_or_default(&self) -> &str {
        self.mode.as_ref().map_or(DEFAULT_MODE, |m| &m.value)
    }

    /// The owner this file will have, declared or defaulted.
    #[must_use]
    pub fn owner_or_default(&self) -> &str {
        self.owner.as_ref().map_or("root", |o| &o.value)
    }

    /// The group this file will have, declared or defaulted.
    #[must_use]
    pub fn group_or_default(&self) -> &str {
        self.group.as_ref().map_or("root", |g| &g.value)
    }

    /// The mode as a number, or `None` when it is not octal. Level one rejects
    /// that, so by the time anything else asks, it is `Some`.
    #[must_use]
    pub fn mode_bits(&self) -> Option<u32> {
        u32::from_str_radix(self.mode_or_default(), 8).ok()
    }
}

/// Check every declared copy.
///
/// # Errors
///
/// Returns the first [`ConfigError::Invalid`] found.
pub(super) fn validate(path: &str, files: &[FileCopy]) -> Result<(), ConfigError> {
    for file in files {
        validate_source(path, &file.from)?;
        super::validate_absolute_path(path, &file.to, "files.to")?;
        if let Some(mode) = &file.mode {
            validate_mode(path, mode)?;
        }
        for (field, value) in [("files.owner", &file.owner), ("files.group", &file.group)] {
            if let Some(value) = value {
                validate_account_name(path, value, field)?;
            }
        }
    }
    Ok(())
}

/// The source is read on the build machine. It may be relative — and usually
/// is, because a configuration and the files it ships travel together — but it
/// may not climb out of the directory the configuration lives in.
fn validate_source(path: &str, from: &Spanned<String>) -> Result<(), ConfigError> {
    let value = &from.value;
    let ok = !value.is_empty() && !value.split('/').any(|part| part == "..");
    if ok {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(from),
        field: "files.from".to_owned(),
        problem: if value.is_empty() {
            "no source path".to_owned()
        } else {
            "the source climbs out of the configuration's directory".to_owned()
        },
        expected: "a path relative to the configuration file, or an absolute one".to_owned(),
        found: format!("{value:?}"),
        remedy: "a configuration and the files it ships travel together; a `..` makes the \
                 build depend on where the file happened to be checked out"
            .to_owned(),
    }
    .at())
}

/// Three or four octal digits.
///
/// The field is a string rather than a number because a mode is not a
/// quantity: `0644` and `644` mean the same thing and `420` means neither.
/// serde-saphyr hands the scalar over as written, so an unquoted `0644`
/// arrives with its leading zero intact — quoting it is still the clearer
/// form for a reader, but nothing breaks without it.
fn validate_mode(path: &str, mode: &Spanned<String>) -> Result<(), ConfigError> {
    let value = &mode.value;
    let ok = (3..=4).contains(&value.len())
        && value.chars().all(|c| ('0'..='7').contains(&c))
        && u32::from_str_radix(value, 8).is_ok();
    if ok {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(mode),
        field: "files.mode".to_owned(),
        problem: "not an octal permission string".to_owned(),
        expected: "three or four octal digits in quotes, such as \"0644\" or \"755\"".to_owned(),
        found: format!("{value:?}"),
        remedy: "a mode is not a quantity: write the bits, not a number. Four digits with \
                 the leading zero is the clearest form"
            .to_owned(),
    }
    .at())
}

fn validate_account_name(
    path: &str,
    value: &Spanned<String>,
    field: &str,
) -> Result<(), ConfigError> {
    let name = &value.value;
    let mut chars = name.chars();
    let ok = chars
        .next()
        .is_some_and(|c| c.is_ascii_lowercase() || c == '_')
        && name.len() <= 32
        && chars.all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '_' | '-'));
    if ok {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(value),
        field: field.to_owned(),
        problem: "not a usable account name".to_owned(),
        expected: "a login or group name".to_owned(),
        found: format!("{name:?}"),
        remedy: "give the name, not a numeric id: the id a name resolves to is decided when \
                 the image is built, not when the file is written"
            .to_owned(),
    }
    .at())
}
