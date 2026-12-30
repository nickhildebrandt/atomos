// SPDX-License-Identifier: Apache-2.0

//! A workload's secrets, each named once where it is used (roadmap M5.37;
//! research `platform-services.md` §5.10, §6.3): the variables of its
//! `environment` that take a secret of the project's vault, the files it
//! reads under `/run/secrets/` with no variable, and the entries the build
//! makes for it.
//!
//! ```yaml
//! workloads:
//!   - name: shop
//!     environment:
//!       - { name: STRIPE_API_KEY_FILE, secret_file: vault:stripe-key }
//!       - { name: SECRET_KEY_BASE, secret: vault:shop-key-base }
//!     secret_files: [vault:shop-signing-certificate]
//!     generated: [vault:shop-key-base]
//! ```
//!
//! **One source per variable** ([`EnvironmentVariable::source`], [`Source`]): an
//! entry of a list, its name first (rule S2: a name is data, never a key),
//! and one of the sources' keys beside it (rule S3), as a variable of the
//! configuration's own takes `value`, `file` or `command`. Both, or
//! neither, are refused by validation at the variable's line, as a
//! configuration's variable is: what derives from a variable reads its one
//! [`Source`] only after that. The sources here are
//! the secret ones; the plain value and the references to the workload's
//! entries are the projection's of `/bindings` (roadmap M5.89), added to
//! the same type.
//!
//! - `secret_file`: the variable is the absolute path of a file that holds
//!   the entry's value, `/run/secrets/<variable>` -- the `_FILE` convention
//!   images follow (`POSTGRES_PASSWORD_FILE`, Docker's and Compose's
//!   secrets).
//! - `secret`: the variable is the entry's value itself -- the weakening
//!   `secret-in-environment`, held until the project acknowledges it: a
//!   variable is inherited by every child process, readable in
//!   `/proc/<pid>/environ` by the same user and printed by many frameworks'
//!   error pages. The file `/run/secrets/<variable>` holds it too.
//!
//! A variable's file is named by the variable, so that a program reading
//! `/run/secrets/<NAME>` finds one path on a server and in a development
//! environment, whose secrets are files of their names too (D-20261228-0320-4,
//! `projectsecrets` §2.9). A file read with no variable (`secret_files`)
//! keeps its entry's name; one name for two files is refused.
//!
//! **Generated** (`generated`): an entry the build makes into the project's
//! vault for this workload -- 256 random bits as 43 letters and digits, a
//! value nobody chose and nobody types -- and changes by overlapping
//! generations when an operator asks ([`atomos_vault::generation`]):
//! the workload's own key, Rails' `SECRET_KEY_BASE`, which no counterpart
//! outside it checks.

use atomos_yaml::Spanned;
use serde::Deserialize;

use super::vault_ref::{self, VaultRef};
use super::{at, once};
use crate::error::Error;
use crate::schema::registry::{Absence, Block, Described, Field, Kind};

/// The directory a workload's secrets are files in, mounted whole.
pub const DIRECTORY: &str = "/run/secrets";

/// The most characters a variable's name has: a key of a Kubernetes
/// Secret's data at the most (`IsConfigMapKey`, a DNS subdomain's 253),
/// which its file is projected from.
pub const LONGEST_VARIABLE: usize = 253;

/// The prefixes by which a web framework puts a variable into the pages it
/// serves, by design: what a secret never takes (`projectsecrets` §2.2,
/// each from its framework's documentation). The one table of them, for
/// the server's workloads here and for a development environment's names
/// (06-secretvariables).
pub const PUBLIC_PREFIXES: [Public; 6] = [
    Public {
        prefix: "VITE_",
        framework: "Vite",
    },
    Public {
        prefix: "NEXT_PUBLIC_",
        framework: "Next.js",
    },
    Public {
        prefix: "REACT_APP_",
        framework: "Create React App",
    },
    Public {
        prefix: "PUBLIC_",
        framework: "SvelteKit",
    },
    Public {
        prefix: "NUXT_PUBLIC_",
        framework: "Nuxt",
    },
    Public {
        prefix: "EXPO_PUBLIC_",
        framework: "Expo",
    },
];

/// A prefix a framework puts into its pages.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Public {
    /// The prefix, as a name begins with it.
    pub prefix: &'static str,
    /// The framework whose pages carry it.
    pub framework: &'static str,
}

/// The framework that puts a variable named `name` into its pages, where
/// one does.
#[must_use]
pub fn public(name: &str) -> Option<Public> {
    PUBLIC_PREFIXES
        .into_iter()
        .find(|public| name.starts_with(public.prefix))
}

/// One variable of a workload's environment: its name, and the key of each
/// source beside it -- exactly one of which validation lets stand
/// ([`EnvironmentVariable::source`]), as a configuration's own variable
/// takes one of `value`, `file` or `command`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EnvironmentVariable {
    /// Its name, as the image reads it: the name of its file under
    /// `/run/secrets` too.
    pub name: Spanned<String>,
    /// The entry whose file's path the variable holds.
    #[serde(default)]
    pub secret_file: Option<Spanned<VaultRef>>,
    /// The entry whose value the variable holds: `secret-in-environment`.
    #[serde(default)]
    pub secret: Option<Spanned<VaultRef>>,
}

impl Described for EnvironmentVariable {
    const BLOCK: &'static Block = {
        let (name, secret_file, secret) = match None::<&Self> {
            Some(Self {
                name,
                secret_file,
                secret,
            }) => (Some(name), Some(secret_file), Some(secret)),
            None => (None, None, None),
        };
        &Block {
            name: "EnvironmentVariable",
            help: "A variable of a workload's environment that takes a secret of the project's \
                vault: its name and exactly one source.",
            closed: true,
            fields: &[
                Field::of(
                    name,
                    "name",
                    Kind::Identity,
                    Absence::Refused("the variable, as the image reads it, by its name"),
                    "Its name, as the image reads it: the name of its file under \
                        `/run/secrets` too.",
                ),
                Field::of(
                    secret_file,
                    "secret_file",
                    Kind::Fact,
                    Absence::Nothing(
                        "none: the variable holds the value itself, `secret`; exactly one of \
                            the two is written",
                    ),
                    "The entry whose file's path the variable holds, \
                        `/run/secrets/<variable>`.",
                ),
                Field::of(
                    secret,
                    "secret",
                    Kind::Fact,
                    Absence::Nothing(
                        "none: the variable holds its file's path, `secret_file`; exactly one \
                            of the two is written",
                    ),
                    "The entry whose value the variable holds itself: the held finding \
                        `secret-in-environment`.",
                ),
            ],
        }
    };
}

impl EnvironmentVariable {
    /// Where this variable takes its value.
    ///
    /// Never `None` for a variable validation has seen: it is what makes
    /// exactly one of the two present. The `None` is for a caller that
    /// skipped it.
    #[must_use]
    pub fn source(&self) -> Option<Source> {
        match (&self.secret_file, &self.secret) {
            (Some(entry), None) => Some(Source::SecretFile(entry.clone())),
            (None, Some(entry)) => Some(Source::Secret(entry.clone())),
            _ => None,
        }
    }
}

/// Where one variable of a workload's environment takes its value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Source {
    /// The path of the file that holds the entry's value,
    /// `/run/secrets/<variable>`.
    SecretFile(Spanned<VaultRef>),
    /// The entry's value itself: `secret-in-environment`, held until
    /// acknowledged.
    Secret(Spanned<VaultRef>),
}

impl Source {
    /// The entry it reads.
    #[must_use]
    pub fn entry(&self) -> &Spanned<VaultRef> {
        match self {
            Self::SecretFile(entry) | Self::Secret(entry) => entry,
        }
    }

    /// Its word, as the file writes it.
    #[must_use]
    pub fn word(&self) -> &'static str {
        match self {
            Self::SecretFile(_) => "secret_file",
            Self::Secret(_) => "secret",
        }
    }

    /// Whether the variable holds the value itself rather than a path.
    #[must_use]
    pub fn holds_the_value(&self) -> bool {
        matches!(self, Self::Secret(_))
    }
}

/// The file the variable `variable`'s secret is projected as.
#[must_use]
pub fn file_of(variable: &str) -> String {
    format!("{DIRECTORY}/{variable}")
}

/// Whether `name` is a variable's name every shell and every program takes
/// (POSIX.1-2017, 8.1: letters, digits and the underscore, no digit first)
/// and a Secret's key holds.
#[must_use]
pub fn is_variable(name: &str) -> bool {
    (1..=LONGEST_VARIABLE).contains(&name.len())
        && name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
        && !name.starts_with(|first: char| first.is_ascii_digit())
}

/// A refusal of a workload's secret.
fn refused(
    path: &str,
    location: crate::error::Location,
    field: &str,
    (problem, expected): (&str, &str),
    found: String,
    remedy: &str,
) -> Error {
    crate::error::Invalid {
        path: path.to_owned(),
        location,
        field: field.to_owned(),
        problem: problem.to_owned(),
        expected: expected.to_owned(),
        found,
        remedy: remedy.to_owned(),
    }
    .at()
}

/// A workload's secrets on their own terms: each variable a name every
/// program takes, once; each reference an entry's name,
/// each file named once, each entry generated used by the workload and
/// generated once.
///
/// # Errors
///
/// The first [`Error::Invalid`] found.
pub(crate) fn validate(
    path: &str,
    environment: &[EnvironmentVariable],
    secret_files: &[Spanned<VaultRef>],
    generated: &[Spanned<VaultRef>],
) -> Result<(), Error> {
    for variable in environment {
        let name = &variable.name;
        if !is_variable(&name.value) {
            return Err(refused(
                path,
                at(name),
                "workloads.environment.name",
                (
                    "no variable's name",
                    "letters, digits and underscores, no digit first, at most 253 characters",
                ),
                format!("{:?}", name.value),
                "name the variable as the image reads it: every shell and program takes such a \
                 name, and its file under /run/secrets is named by it",
            ));
        }
        let Some(source) = variable.source() else {
            let both = variable.secret_file.is_some();
            return Err(refused(
                path,
                at(name),
                "workloads.environment",
                (
                    if both {
                        "a variable with both `secret_file` and `secret`"
                    } else {
                        "a variable with neither `secret_file` nor `secret`"
                    },
                    "exactly one source: `secret_file` or `secret`",
                ),
                format!(
                    "{:?} with {}",
                    name.value,
                    if both { "both" } else { "neither" }
                ),
                "one source per variable, so that what its value came from is one line rather \
                 than a precedence rule",
            ));
        };
        vault_ref::validate(
            path,
            &format!("workloads.environment.{}", source.word()),
            source.entry(),
        )?;
    }
    let names: Vec<Spanned<String>> = environment
        .iter()
        .map(|variable| variable.name.clone())
        .collect();
    once(path, &names, "workloads.environment.name", "variable")?;
    for file in secret_files {
        vault_ref::validate(path, "workloads.secret_files", file)?;
    }
    once(path, secret_files, "workloads.secret_files", "file")?;
    if let Some(file) = secret_files
        .iter()
        .find(|file| names.iter().any(|name| name.value == file.value.entry()))
    {
        return Err(refused(
            path,
            at(file),
            "workloads.secret_files",
            (
                "one file under /run/secrets named twice",
                "a variable's file named by the variable, a file read with no variable by its \
                 entry, each name once",
            ),
            format!("{}/{}", DIRECTORY, file.value.entry()),
            "rename the variable, or read the entry through it alone: two secrets cannot be one \
             file",
        ));
    }
    for made in generated {
        vault_ref::validate(path, "workloads.generated", made)?;
    }
    once(path, generated, "workloads.generated", "entry")?;
    let used = |made: &Spanned<VaultRef>| {
        environment
            .iter()
            .filter_map(EnvironmentVariable::source)
            .any(|source| source.entry().value == made.value)
            || secret_files.iter().any(|file| file.value == made.value)
    };
    if let Some(unused) = generated.iter().find(|made| !used(made)) {
        return Err(refused(
            path,
            at(unused),
            "workloads.generated",
            (
                "an entry generated for nothing",
                "an entry the workload's environment or secret_files reads",
            ),
            unused.value.to_string(),
            "name it where the workload reads it -- a variable's `secret_file` or `secret`, or \
             `secret_files` -- or take it out: what the build makes, a workload uses",
        ));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{PUBLIC_PREFIXES, file_of, is_variable, public};

    /// Verifies: REQ-CLUSTER-155. Technique: boundary, partition. Oracle:
    /// POSIX.1-2017 8.1's portable names and the API's key bound.
    #[test]
    fn a_variable_is_a_portable_name_of_a_key_s_length() {
        for name in ["A", "_", "STRIPE_API_KEY_FILE", "a1", &"A".repeat(253)] {
            assert!(is_variable(name), "{name}");
        }
        for name in ["", "1A", "A-B", "A.B", "A B", "\u{c4}", &"A".repeat(254)] {
            assert!(!is_variable(name), "{name}");
        }
    }

    /// Verifies: REQ-CLUSTER-155. Technique: partition. Oracle:
    /// projectsecrets §2.2's table -- a name under a public prefix is the
    /// framework's, any other none.
    #[test]
    fn each_public_prefix_names_its_framework() {
        for row in PUBLIC_PREFIXES {
            assert_eq!(public(&format!("{}KEY", row.prefix)), Some(row));
        }
        assert_eq!(public("STRIPE_KEY").map(|row| row.framework), None);
        assert_eq!(public("VITE").map(|row| row.framework), None);
        assert_eq!(file_of("STRIPE_KEY"), "/run/secrets/STRIPE_KEY");
    }
}
