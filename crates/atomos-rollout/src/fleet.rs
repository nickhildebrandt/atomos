// SPDX-License-Identifier: Apache-2.0

//! What a plan is derived from (decision 0359): the version, and the
//! machines it reaches, each as the attested inventory (M17.3) and the
//! project say it -- the image it runs, its hardware model, its site, its
//! cluster, its roles, whether it is online and in use, and whether it is a
//! machine of the Management Plane (M9.60).
//!
//! Nothing here reads anything: the caller assembles a [`Fleet`] from the
//! project and the inventory, and [`crate::plan::plan`] holds it to its
//! grammar before it plans.

use std::collections::BTreeSet;
use std::str::FromStr;

/// A word that spells none of a kind's values, in a plan's text.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{word:?} is no {kind}")]
pub struct Unknown {
    /// The kind: `presence`, `change`, `profile`.
    pub kind: &'static str,
    /// The word.
    pub word: String,
}

/// A hardware model, as the inventory reads it from the firmware's
/// DMI tables: the system's vendor and product (`atomos_hardware::parts`,
/// decision 0308). Two machines of one model are told apart by nothing a
/// version could depend on.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Model {
    /// The system's vendor, `LENOVO`.
    pub vendor: String,
    /// The system's product, `21HM0042GE`.
    pub product: String,
}

/// Whether a machine can stand for its image and model now (Q-385: the
/// canary is "online and in active use, never an offline client"), as the
/// presence tracker says it (M17.18).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Presence {
    /// Online and in use: a person's session is active on it, or it serves
    /// what its project gives it to serve. Only such a machine is a canary.
    InUse,
    /// Online, and nobody uses it now: it takes its wave, and stands for
    /// nothing.
    Idle,
    /// Not online -- a machine that may be off, and is: no wave of this plan
    /// reaches it, and a later plan does once it is back.
    Absent,
}

impl Presence {
    /// Its spelling in a plan's text.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::InUse => "in-use",
            Self::Idle => "idle",
            Self::Absent => "absent",
        }
    }
}

impl FromStr for Presence {
    type Err = Unknown;

    /// The presence `word` spells.
    fn from_str(word: &str) -> Result<Self, Unknown> {
        [Self::InUse, Self::Idle, Self::Absent]
            .into_iter()
            .find(|presence| presence.word() == word)
            .ok_or_else(|| Unknown {
                kind: "presence",
                word: word.to_owned(),
            })
    }
}

/// A machine of the project, as the plan sees it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Member {
    /// Its name in the project: a single machine's host name, a class's
    /// machine's.
    pub machine: String,
    /// The version it runs, proven and marked good.
    pub runs: String,
    /// The image it runs, by a name its driver gives: machines of one name
    /// carry the same image, the pair M9.64's canary covers with its model.
    pub image: String,
    /// Its hardware model.
    pub model: Model,
    /// Its site, one of the project's [`Fleet::sites`].
    pub site: String,
    /// The cluster it is a member of, if any -- a router pair, a quorum --
    /// whose majority keeps running while it is updated.
    pub cluster: Option<String>,
    /// The roles it has in the project: each is covered by the canary.
    pub roles: BTreeSet<String>,
    /// Whether it is online and in use.
    pub presence: Presence,
    /// Whether it is a machine of the Management Plane: those update last,
    /// in waves of their own (M9.60).
    pub plane: bool,
}

impl Member {
    /// The pair of image and model it stands for (M9.64).
    #[must_use]
    pub fn pair(&self) -> (&str, &Model) {
        (&self.image, &self.model)
    }
}

/// The project's machines, and its sites in the order the project writes
/// them: the order the waves take them in (Q-385, "sites in order").
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Fleet {
    /// The project's sites, in its order.
    pub sites: Vec<String>,
    /// Its machines, in any order: the plan orders them by itself.
    pub members: Vec<Member>,
}

/// What a version changes, as its dossier says: what the observation
/// window after each wave is derived from (fleet-management-complete
/// §4.2.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Change {
    /// A patch version of the line the machines run.
    Patch,
    /// A new line: a release.
    Release,
}

impl Change {
    /// Its spelling in a plan's text.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Patch => "patch",
            Self::Release => "release",
        }
    }
}

impl FromStr for Change {
    type Err = Unknown;

    /// The change `word` spells.
    fn from_str(word: &str) -> Result<Self, Unknown> {
        [Self::Patch, Self::Release]
            .into_iter()
            .find(|change| change.word() == word)
            .ok_or_else(|| Unknown {
                kind: "change",
                word: word.to_owned(),
            })
    }
}

/// The version a plan carries out: its name, what it changes, and the
/// models it brings firmware for (M9.9), each of which makes the window
/// after a wave that holds one the longest of all.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Version {
    /// Its name, the build's moment: `20261225t0600z`.
    pub name: String,
    /// What it changes.
    pub change: Change,
    /// The models it updates the firmware of.
    pub firmware: BTreeSet<Model>,
}
