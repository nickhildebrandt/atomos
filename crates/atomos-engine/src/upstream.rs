// SPDX-License-Identifier: Apache-2.0

//! Asking what the outside a build installs from looks like now (Q-079).
//!
//! The modules say what they install from and what it looks like
//! ([`atomos_modulekit::upstream`]); this decides what a build does with the
//! answers. Three outcomes, and only one of them is quiet:
//!
//! - **Answered.** The results of every step from the first one that installs
//!   packages are kept under the answer as well as their key. When Debian
//!   publishes a security update, the answer changes, those steps run again,
//!   and apt — which then decides everything else (§13) — installs it.
//! - **Not answered, but answered before.** The build uses the last checked
//!   answer and **says so, loudly** (Q-082): the packages in this image are as of
//!   that answer, and a person has to know that.
//! - **Never answered.** Those steps neither come from the cache nor go into
//!   it. apt runs, and asks for itself.
//!
//! Asked only when a step installs packages: a build that installs nothing
//! makes no request at all.

use std::time::SystemTime;

use atomos_modulekit::upstream::State;
use atomos_modulekit::{Registry, Rootfs};
use sha2::{Digest as _, Sha256};

use crate::store::{Cache, Remembered, Unstored};

/// What a build found out about the outside it installs from.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Asked {
    /// Nothing was asked: no step installs packages, or no module installs from
    /// an outside it can describe.
    Nothing,
    /// Asked, and answered with something that was checked.
    Answered {
        /// What was asked, in words.
        source: String,
        /// The state it is in.
        state: [u8; 32],
    },
    /// Not answered; the last checked answer stands in for it.
    Remembered {
        /// What was asked, in words.
        source: String,
        /// The state it was in when it was last answered.
        state: [u8; 32],
        /// When that was.
        since: SystemTime,
        /// Why this build got no answer.
        why: String,
    },
    /// Not answered, and never answered before on this machine.
    Unknown {
        /// What was asked, in words.
        source: String,
        /// Why there is no answer.
        why: String,
    },
}

impl Asked {
    /// What the cache keeps results under: `None` when nothing is known.
    ///
    /// Only meaningful when something was asked; [`Asked::Nothing`] leaves the
    /// cache as it is.
    #[must_use]
    pub fn state(&self) -> Option<[u8; 32]> {
        match self {
            Self::Answered { state, .. } | Self::Remembered { state, .. } => Some(*state),
            Self::Nothing | Self::Unknown { .. } => None,
        }
    }

    /// What a person has to be told about it, if anything.
    ///
    /// Nothing for an answer and for a build that asked nothing; a warning for
    /// both of the others, because a build that quietly used yesterday's
    /// archive is the pin §13 rules out (§6a).
    #[must_use]
    pub fn warning(&self) -> Option<String> {
        match self {
            Self::Nothing | Self::Answered { .. } => None,
            Self::Remembered {
                source, since, why, ..
            } => Some(format!(
                "{source} could not be asked ({why}). Steps that install packages were taken \
                 from the cache as of its last answer, {}: security updates published since \
                 then are not in this image",
                crate::moment::readable(*since)
            )),
            Self::Unknown { source, why } => Some(format!(
                "{source} could not be asked ({why}), and has never been answered on this \
                 machine: no step that installs packages could be taken from the cache, and apt \
                 has to reach the archive itself"
            )),
        }
    }
}

/// Ask every module what it installs from, and work out what that means for
/// this build.
///
/// `installs` is whether any step of the plan installs packages: when none
/// does, nothing is asked at all. Answers as well what could not be kept for
/// a later build — an answer the cache refused to remember — which costs that
/// later build its fallback and is said rather than swallowed (§6a).
#[must_use]
pub fn ask(
    registry: &Registry,
    base: &Rootfs,
    cache: &Cache,
    installs: bool,
) -> (Asked, Option<Unstored>) {
    if !installs {
        return (Asked::Nothing, None);
    }
    // In the order the modules run in, so that the same registry gives the same
    // digest. A registry that cannot be ordered has already refused to plan.
    let answers: Vec<_> = registry
        .ordered()
        .unwrap_or_default()
        .into_iter()
        .filter_map(|module| module.upstream(base))
        .collect();
    if answers.is_empty() {
        return (Asked::Nothing, None);
    }

    let source = answers
        .iter()
        .map(|answer| answer.source.as_str())
        .collect::<Vec<_>>()
        .join("; ");
    let refused: Vec<&str> = answers
        .iter()
        .filter_map(|answer| match &answer.state {
            State::Unknown(why) => Some(why.as_str()),
            State::Known(_) => None,
        })
        .collect();

    if refused.is_empty() {
        let mut hasher = Sha256::new();
        for answer in &answers {
            if let State::Known(state) = &answer.state {
                hasher.update((answer.source.len() as u64).to_le_bytes());
                hasher.update(answer.source.as_bytes());
                hasher.update(state);
            }
        }
        let state: [u8; 32] = hasher.finalize().into();
        // Kept for a later build that cannot ask; a cache that cannot keep it
        // costs that later build its fallback, not this one anything.
        let unkept = cache
            .remember(
                &source,
                Remembered {
                    state,
                    since: SystemTime::now(),
                },
            )
            .err()
            .map(|why| Unstored {
                summary: format!("the answer of {source}, for a build that cannot ask"),
                why,
            });
        return (Asked::Answered { source, state }, unkept);
    }

    let why = refused.join("; ");
    let asked = match cache.remembered(&source) {
        Some(Remembered { state, since }) => Asked::Remembered {
            source,
            state,
            since,
            why,
        },
        None => Asked::Unknown { source, why },
    };
    (asked, None)
}
