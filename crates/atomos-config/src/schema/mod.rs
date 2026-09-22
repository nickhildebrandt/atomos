// SPDX-License-Identifier: Apache-2.0

//! The configuration schema.
//!
//! One file describes one system. `schema: 2` is the only version, and there is
//! no migration path from v1 — v1 is not a compatibility target in any respect.
//!
//! Every type here rejects unknown fields. A misspelled key is a mistake the
//! reader wants to hear about immediately, not a setting silently ignored.

mod delivery;
mod files;
pub(crate) mod firewall;
pub(crate) mod networks;
mod packages;
mod ssh;
pub(crate) mod storage;
mod system;
mod users;

pub use delivery::{Artefact, DEFAULT_OUTPUT, Target, artefacts};
pub use files::{DEFAULT_MODE, FileCopy};
pub use firewall::{Allow, Rule};
pub use networks::{Network, Role};
pub use ssh::{KeySource, Ssh, SshUser};
pub use storage::{Pool, Storage, Subvolume};
pub use system::{DEFAULT_KEYBOARD, DEFAULT_LOCALE, DEFAULT_TIMEZONE, System};
pub use users::{DEFAULT_SHELL, User};

use serde::Deserialize;
use serde_saphyr::Spanned;

use crate::error::{ConfigError, Location};

/// The only schema version this build understands.
pub const SCHEMA_VERSION: u32 = 2;

/// A complete system description.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Schema version. Must be [`SCHEMA_VERSION`].
    pub schema: Spanned<u32>,

    /// Identifies the build. Mixed into the cache chain, so renaming it forks a
    /// fresh chain rather than invalidating the old one.
    pub name: Spanned<String>,

    /// Free text for a human reader.
    #[serde(default)]
    pub description: Option<String>,

    /// Hostname, timezone, keyboard and locale.
    #[serde(default)]
    pub system: Option<System>,

    /// Debian packages to install. Recommends are never pulled in.
    #[serde(default)]
    pub packages: Vec<Spanned<String>>,

    /// Files copied into the image at build time.
    #[serde(default)]
    pub files: Vec<FileCopy>,

    /// Accounts, their groups and their SSH keys.
    #[serde(default)]
    pub users: Vec<User>,

    /// Logical networks and what we are on each of them.
    #[serde(default)]
    pub networks: Vec<Network>,

    /// Who may reach whom. Everything not written is denied.
    #[serde(default)]
    pub firewall: Vec<Rule>,

    /// Remote access. Absent means SSH is off.
    #[serde(default)]
    pub ssh: Option<Ssh>,

    /// Pools and the subvolumes mounted from them.
    #[serde(default)]
    pub storage: Option<Storage>,

    /// How this system reaches the machine it runs on. Defaults to an
    /// installation.
    #[serde(default)]
    pub target: Option<Spanned<Target>>,

    /// What a build run produces. Defaults to the UKI alone, and sits last in
    /// the file because it is the last thing worth knowing.
    #[serde(default)]
    pub output: Vec<Spanned<Artefact>>,
}

impl Config {
    /// The target this system is built for, declared or defaulted.
    #[must_use]
    pub fn target_or_default(&self) -> Target {
        self.target
            .as_ref()
            .map_or(Target::Installation, |t| t.value)
    }
}

impl Config {
    /// Check that the configuration describes a system that could exist.
    ///
    /// Two levels, in order: every declaration on its own terms, then the file
    /// as a whole (master prompt section 24).
    ///
    /// # Errors
    ///
    /// Returns the first [`ConfigError::Invalid`] or
    /// [`ConfigError::Contradiction`] found, naming every line involved and
    /// what to do about it.
    pub fn validate(&self, path: &str) -> Result<(), ConfigError> {
        if self.schema.value != SCHEMA_VERSION {
            return Err(crate::error::Invalid {
                path: path.to_owned(),
                location: at(&self.schema),
                field: "schema".to_owned(),
                problem: "unsupported schema version".to_owned(),
                expected: SCHEMA_VERSION.to_string(),
                found: self.schema.value.to_string(),
                remedy: if self.schema.value < SCHEMA_VERSION {
                    "this is a v1 file; schema 2 is a clean break and v1 files are not converted"
                        .to_owned()
                } else {
                    "this file was written for a newer atomos; upgrade the tool".to_owned()
                },
            }
            .at());
        }

        validate_name(path, &self.name)?;

        if let Some(system) = &self.system {
            system.validate(path)?;
        }
        packages::validate(path, &self.packages)?;
        files::validate(path, &self.files)?;
        users::validate(path, &self.users)?;
        networks::validate(path, &self.networks)?;
        if let Some(storage) = &self.storage {
            storage::validate(path, storage)?;
        }
        if let Some(ssh) = &self.ssh {
            ssh::validate(path, ssh)?;
        }

        // Level two runs only once every declaration is valid on its own
        // terms. Looking for contradictions between values that are themselves
        // wrong produces confident nonsense.
        crate::coherence::validate(path, self)?;

        Ok(())
    }
}

/// The build name reaches `os-release` and the cache chain, so it is restricted
/// to what both can carry without quoting.
fn validate_name(path: &str, name: &Spanned<String>) -> Result<(), ConfigError> {
    let value = &name.value;
    let ok = !value.is_empty()
        && value.len() <= 64
        && value
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '_');
    if ok {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(name),
        field: "name".to_owned(),
        problem: "not a usable build name".to_owned(),
        expected: "1 to 64 characters of a-z, 0-9 and underscore".to_owned(),
        found: if value.is_empty() {
            "an empty string".to_owned()
        } else {
            format!("{value:?}")
        },
        remedy: "the name reaches os-release and the cache chain, so it cannot contain spaces, \
                 uppercase or punctuation"
            .to_owned(),
    }
    .at())
}

/// An absolute, normalised path inside the image.
///
/// Shared by every block that names one, because a path that needs
/// normalising is a path the reader and the system can disagree about, and
/// disagreeing about that in two different ways would be worse.
pub(crate) fn validate_absolute_path(
    path: &str,
    value: &Spanned<String>,
    field: &str,
) -> Result<(), ConfigError> {
    let text = &value.value;
    let ok = text.starts_with('/')
        && !text.contains("//")
        && !text.split('/').any(|part| part == "." || part == "..")
        && (text == "/" || !text.ends_with('/'));
    if ok {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(value),
        field: field.to_owned(),
        problem: "not a usable absolute path".to_owned(),
        expected: "an absolute, normalised path such as /etc/motd".to_owned(),
        found: format!("{text:?}"),
        remedy: "no relative paths, no `.` or `..`, no doubled or trailing slash: a path that                  needs normalising is one the reader and the system can disagree about"
            .to_owned(),
    }
    .at())
}

/// Where a spanned value was written.
pub(crate) fn at<T>(spanned: &Spanned<T>) -> Location {
    Location {
        line: spanned.defined.line(),
        column: spanned.defined.column(),
    }
}
