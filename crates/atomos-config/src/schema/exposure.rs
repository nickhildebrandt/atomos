// SPDX-License-Identifier: Apache-2.0

//! What the internet reaches (Q-018, Q-132): one block for the whole machine,
//! naming what it runs that the internet reaches -- apps, containers and
//! pods, each by its name in a list of its kind -- while every one's own
//! `reachable_from` names internal networks alone.
//!
//! ```yaml
//! exposure:
//!   apps: [shop]
//!   containers: [whoami]
//! ```
//!
//! A site named here is reached from the public network on 443, 80
//! redirecting there; one whose port is opened as it is, on that port.
//! `WireGuard`'s port needs no line: reaching it from outside is what an access
//! is for. Without the block, nothing else is reached from outside. Every
//! one named here warns: a site of the user's own reachable from the
//! internet, or a port of theirs the proxy does not stand in front of
//! (Q-200).

use serde::Deserialize;
use serde_saphyr::Spanned;

use super::at;
use super::served::Runs;
use crate::error::ConfigError;

/// A list of names, where it was written, so that an empty one can be
/// pointed at.
pub type Names = Spanned<Vec<Spanned<String>>>;

/// The block itself.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Exposure {
    /// The apps the public network reaches, by name.
    #[serde(default)]
    pub apps: Option<Names>,
    /// The containers in no pod it reaches.
    #[serde(default)]
    pub containers: Option<Names>,
    /// The pods it reaches.
    #[serde(default)]
    pub pods: Option<Names>,
}

impl Exposure {
    /// The names of one kind, as written; none where its list is not.
    #[must_use]
    pub fn list(&self, runs: Runs) -> &[Spanned<String>] {
        self.of(runs).map_or(&[], |names| names.value.as_slice())
    }

    /// The list of one kind, where it is written.
    #[must_use]
    pub fn of(&self, runs: Runs) -> Option<&Names> {
        match runs {
            Runs::App => self.apps.as_ref(),
            Runs::Container => self.containers.as_ref(),
            Runs::Pod => self.pods.as_ref(),
        }
    }

    /// Every list written, with the kind it names, in the order of the
    /// block's fields.
    #[must_use]
    pub fn written(&self) -> Vec<(Runs, &Names)> {
        [Runs::App, Runs::Container, Runs::Pod]
            .into_iter()
            .filter_map(|runs| self.of(runs).map(|names| (runs, names)))
            .collect()
    }
}

/// Every check the block makes of itself; that each name is one of its
/// kind's, with a port, on a machine with a public network, is the coherence
/// check's.
pub(super) fn validate(path: &str, exposure: &Spanned<Exposure>) -> Result<(), ConfigError> {
    let written = exposure.value.written();
    if written.is_empty() {
        return Err(crate::error::Invalid {
            path: path.to_owned(),
            location: at(exposure),
            field: "exposure".to_owned(),
            problem: "the block exposes nothing".to_owned(),
            expected: "the apps, containers or pods the internet reaches, by name".to_owned(),
            found: "no list".to_owned(),
            remedy: "name what the internet reaches, or take the block out: without it the \
                     internet reaches nothing but WireGuard"
                .to_owned(),
        }
        .at());
    }
    for (runs, names) in written {
        let field = format!("exposure.{}", runs.block());
        if names.value.is_empty() {
            return Err(crate::error::Invalid {
                path: path.to_owned(),
                location: at(names),
                field,
                problem: "the list exposes nothing".to_owned(),
                expected: format!("the {} the internet reaches, by name", runs.block()),
                found: "an empty list".to_owned(),
                remedy: "name one, or take the list out".to_owned(),
            }
            .at());
        }
        super::once(path, &names.value, &field, runs.block())?;
    }
    Ok(())
}
