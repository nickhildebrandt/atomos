// SPDX-License-Identifier: Apache-2.0

//! The configuration schema.
//!
//! One file describes one system. `schema: 2` is the only version, and there is
//! no migration path from v1 — v1 is not a compatibility target in any respect.
//!
//! Every type here rejects unknown fields. A misspelled key is a mistake the
//! reader wants to hear about immediately, not a setting silently ignored.

mod delivery;
pub mod dns;
pub mod drivers;
mod files;
pub mod firewall;
pub mod networks;
mod packages;
mod services;
mod ssh;
pub mod storage;
mod system;
mod users;
pub mod variables;
mod vault_ref;

pub use delivery::{Artefact, DEFAULT_OUTPUT, Target, artefacts};
pub use dns::{Dns, RESILIENT};
pub use drivers::Driver;
pub use files::{FileCopy, parse_mode};
pub use firewall::{
    Client, Counted, Firewall, Group, Port, Protocol, Rate, Route, Window, parse_port, parse_rate,
};
pub use networks::{Authentication, Dhcp, Network, Pppoe, Role, Wlan};
pub use services::Service;
pub use ssh::{KeySource, Ssh, SshUser};
pub use storage::{Pool, Storage, Subvolume};
pub use system::{DEFAULT_KEYBOARD, DEFAULT_LOCALE, DEFAULT_TIMEZONE, System};
pub use users::{DEFAULT_SHELL, User};
pub use variables::Variable;
pub use vault_ref::VaultRef;

use serde::Deserialize;
use serde_saphyr::Spanned;

use crate::error::{ConfigError, Location};

/// The only schema version this build understands.
pub const SCHEMA_VERSION: u32 = 2;

/// The Debian release a configuration is built from when it says nothing.
///
/// The one this project is developed and tested against. `stable` is available
/// for anybody who wants the moving one, and is not the default because a
/// configuration nobody edited should not change what it builds.
pub const DEFAULT_RELEASE: &str = "trixie";

/// Every release this project will build from.
///
/// A closed list, so that a typo is a refusal rather than a base image nobody
/// has (§11b). `stable` is Debian's own alias and resolves when the image is
/// fetched; the others are codenames. Unreleased suites are deliberately absent:
/// nothing here is tested against a moving target, and an appliance built from
/// one is an appliance that changes without anybody asking.
pub const RELEASES: &[&str] = &["stable", "forky", "trixie", "bookworm", "bullseye"];

/// A complete system description.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    /// Schema version. Must be [`SCHEMA_VERSION`].
    pub schema: Spanned<u32>,

    /// Identifies the build. Mixed into the cache chain, so renaming it forks a
    /// fresh chain rather than invalidating the old one.
    pub name: Spanned<String>,

    /// The one domain this instance answers under, inside and out. Networks
    /// take subdomains below it.
    #[serde(default)]
    pub domain: Option<Spanned<String>>,

    /// Free text for a human reader.
    #[serde(default)]
    pub description: Option<String>,

    /// Which Debian release this system is built from.
    ///
    /// A codename — `trixie` — or `stable`, which is whatever Debian calls
    /// stable at the moment the build runs. It decides the base image and,
    /// through it, the suites the packages come from: the package module reads
    /// the release back out of the image rather than trusting this field twice.
    ///
    /// Defaulted to [`DEFAULT_RELEASE`] rather than to `stable`, because an image
    /// that changes release under a configuration nobody edited is an image
    /// nobody chose.
    #[serde(default)]
    pub release: Option<Spanned<String>>,

    /// Values this configuration looks up once, before anything is built.
    ///
    /// Each may be used anywhere in the file as `{{ name }}`: the file is
    /// rendered with the resolved values and only then parsed (§14b), so what
    /// reaches the rest of the schema has nothing left to look up.
    #[serde(default)]
    pub variables: std::collections::BTreeMap<String, variables::Variable>,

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

    /// Which hardware this machine has to work with, in coarse categories.
    ///
    /// Everything here adds; nothing here takes anything away (§12c). An empty
    /// list is a machine with the Debian standard and no more, which is what a
    /// server wants.
    #[serde(default)]
    pub drivers: Vec<Spanned<drivers::Driver>>,

    /// Where this machine asks about names it does not serve. Needed once it
    /// serves a network of its own, and meaningless before that.
    #[serde(default)]
    pub dns: Option<Dns>,

    /// Who may reach whom. Everything not written is denied.
    #[serde(default)]
    pub firewall: Firewall,

    /// Services the operator runs.
    #[serde(default)]
    pub services: Vec<Service>,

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

    /// Which Debian release this is built from, declared or defaulted.
    #[must_use]
    pub fn release_or_default(&self) -> &str {
        self.release
            .as_ref()
            .map_or(DEFAULT_RELEASE, |release| release.value.as_str())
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
        if let Some(release) = &self.release {
            validate_release(path, release)?;
        }

        if let Some(system) = &self.system {
            system.validate(path)?;
        }
        packages::validate(path, &self.packages)?;
        files::validate(path, &self.files)?;
        services::validate(path, &self.services)?;
        users::validate(path, &self.users)?;
        networks::validate(path, &self.networks)?;
        drivers::validate(path, &self.drivers)?;
        variables::validate(path, &self.variables)?;
        if let Some(dns) = &self.dns {
            dns::validate(path, dns)?;
        }
        firewall::validate(path, &self.firewall)?;
        if let Some(domain) = &self.domain {
            validate_domain(path, domain)?;
        }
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

/// A release this project will build from.
///
/// A closed list, because the alternative is a base image nobody has: `debian:`
/// plus a codename with a typo in it is a registry error halfway through a build
/// rather than a refusal before it starts.
fn validate_release(path: &str, release: &Spanned<String>) -> Result<(), ConfigError> {
    if RELEASES.contains(&release.value.as_str()) {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(release),
        field: "release".to_owned(),
        problem: "not a Debian release this project builds from".to_owned(),
        expected: RELEASES.join(", "),
        found: format!("{:?}", release.value),
        remedy: "a codename, or `stable` for whatever Debian calls stable when the build runs. \
                 Unreleased suites are deliberately absent: nothing here is tested against a \
                 moving target"
            .to_owned(),
    }
    .at())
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

/// A fully qualified domain name: dot-separated labels, at most 253 characters.
///
/// There is exactly one per instance, and it is the same name inside and out —
/// either a local FQDN or a public one. A machine that answers to two
/// different names depending on where you ask from is a machine nobody can
/// write a certificate for.
fn validate_domain(path: &str, domain: &Spanned<String>) -> Result<(), ConfigError> {
    let value = &domain.value;
    let label_ok = |l: &str| {
        !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
    };
    if !value.is_empty()
        && value.len() <= 253
        && value.contains('.')
        && value.split('.').all(label_ok)
    {
        return Ok(());
    }
    Err(crate::error::Invalid {
        path: path.to_owned(),
        location: at(domain),
        field: "domain".to_owned(),
        problem: "not a fully qualified domain name".to_owned(),
        expected: "at least two dot-separated labels, such as office.example.com or gw.local"
            .to_owned(),
        found: format!("{value:?}"),
        remedy: "one name, used inside and out. A single label would resolve differently                  depending on the resolver's search list"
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

/// One place a configuration names a secret.
///
/// What the check step resolves against the vault, and what the build hands to
/// whatever needs the secret. The configuration never holds one (§11c), so
/// every secret in a system is one of these.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reference<'a> {
    /// The field path, as the file writes it: `networks.wlan.passphrase`.
    pub field: &'static str,
    /// The line it is written on.
    pub line: u64,
    /// The entry it names.
    pub entry: &'a str,
}

impl Config {
    /// Every secret this configuration names, in the order it names them.
    ///
    /// Collected here rather than by each caller walking the schema, because
    /// a field added without being collected is a secret nothing checks —
    /// which is the same failure as a field added without an expectation, and
    /// is caught the same way: by there being one place to add it to.
    #[must_use]
    pub fn references(&self) -> Vec<Reference<'_>> {
        let mut out = Vec::new();
        for network in &self.networks {
            if let Some(wlan) = &network.wlan {
                out.push(Reference {
                    field: "networks.wlan.passphrase",
                    line: wlan.passphrase.defined.line(),
                    entry: wlan.passphrase.value.entry(),
                });
            }
            if let Some(pppoe) = &network.pppoe {
                out.push(Reference {
                    field: "networks.pppoe.password",
                    line: pppoe.password.defined.line(),
                    entry: pppoe.password.value.entry(),
                });
            }
        }
        out
    }
}
