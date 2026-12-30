// SPDX-License-Identifier: Apache-2.0

//! The one compliance data set (decision 0088, roadmap M4.8, M14.30 and
//! M17.30): every requirement of a framework atomos follows, mapped once
//! to how atomos stands to it -- the decisions that carry it, the claims
//! a built machine is held to it by, what is still missing and the row of
//! the roadmap that brings it, or what the operator's organisation answers
//! and what atomos supplies to it.
//!
//! One data set serves three readers, none of which keeps a copy: the
//! development's continuous mapping (M4.8), which every block keeps
//! current as the rulebook; the release document's chapter of mappings
//! (M14.30), which renders a project's view of it; and the fleet's
//! compliance (M17.30), which evaluates the claims a row names against
//! each machine. What depends on a project -- whether it backs up, the
//! zones it has -- is derived by the reader at render time and never
//! written here.
//!
//! - [`annex_a`]: ISO/IEC 27001:2022's Annex A, its 93 controls.
//! - [`grundschutz`]: the BSI's Grundschutz++, its user catalogue pinned
//!   by the SHA-256 of the OSCAL document it is published as, and the
//!   requirements atomos carries.
//!
//! **A requirement is in one row.** Each framework's rows are a table of
//! this crate's Rust, checked as it compiles: Annex A's is an array of
//! exactly 93 rows whose controls stand in the published order, and
//! Grundschutz++'s names each requirement by the UUID the catalogue keeps
//! across its releases and its label, each of the catalogue's form, given
//! once, and held to the pinned release by `cargo xtask validate compliance`.
//!
//! **A row says how its requirement was read.** Annex A's controls were
//! mapped from their published titles alone -- the standard's text is paid
//! -- and Grundschutz++'s from the catalogue's text ([`Reading`], decision
//! 0088's consequence): a reader of an Annex A row knows that no clause's
//! text was checked.
//!
//! **The words are atomos's own.** ISO's and IEC's texts are paid: a
//! control is named by its number and the title of the standard's
//! published table of contents, and what a row says is atomos's wording,
//! never a paraphrase of the control (decision 0088's consequence). The
//! Grundschutz++ catalogue is German and under CC BY-SA 4.0: a requirement
//! is named by its identifiers alone, and none of its text is here -- nor
//! any identifier of it but those a row cites.
//!
//! ```
//! use atomos_compliance::{Framework, Standing, rows};
//!
//! // Annex A's control 8.20, the security of networks, and what carries it.
//! let row = rows()
//!     .find(|row| row.requirement.identifier() == "8.20")
//!     .expect("every control has its row");
//! assert_eq!(row.requirement.framework(), Framework::Iso27001AnnexA);
//! let Standing::Implemented(carrying) = &row.standing else {
//!     panic!("atomos writes every machine's firewall from its configuration");
//! };
//! // The firewall's ruleset, read, evaluated and proved (decision 0309).
//! assert!(carrying.decisions.iter().any(|decision| decision.number() == 309));
//! ```

#![forbid(unsafe_code)]

use std::fmt;

pub mod annex_a;
pub mod grundschutz;

/// A framework whose requirements the data set maps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Framework {
    /// ISO/IEC 27001:2022, the controls of its Annex A.
    Iso27001AnnexA,
    /// The BSI's Grundschutz++, its user catalogue (BSI-Standard 300-1,
    /// published 2026-10-26).
    GrundschutzPlusPlus,
}

impl Framework {
    /// Every framework, in the order the release document shows them.
    pub const ALL: [Self; 2] = [Self::Iso27001AnnexA, Self::GrundschutzPlusPlus];

    /// Its name, as a reader knows it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Iso27001AnnexA => "ISO/IEC 27001:2022 Annex A",
            Self::GrundschutzPlusPlus => "BSI Grundschutz++",
        }
    }

    /// How its requirements were read to map them.
    #[must_use]
    pub const fn reading(self) -> Reading {
        match self {
            Self::Iso27001AnnexA => Reading::TitleOnly,
            Self::GrundschutzPlusPlus => Reading::Text,
        }
    }
}

/// How a framework's requirements were read to map them (decision 0088:
/// the mapping says where a clause was read only by its title).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Reading {
    /// By each requirement's text.
    Text,
    /// By each requirement's title alone, the framework's text being one
    /// atomos holds no copy of: a row's standing is what atomos does
    /// toward the title, not a reading of the clause.
    TitleOnly,
}

/// One requirement of a framework.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Requirement {
    /// A control of ISO/IEC 27001:2022's Annex A.
    AnnexA(annex_a::Control),
    /// A requirement of the Grundschutz++ catalogue.
    Grundschutz(grundschutz::Requirement),
}

impl Requirement {
    /// The framework it is of.
    #[must_use]
    pub const fn framework(&self) -> Framework {
        match self {
            Self::AnnexA(_) => Framework::Iso27001AnnexA,
            Self::Grundschutz(_) => Framework::GrundschutzPlusPlus,
        }
    }

    /// The identifier its framework gives it and a reader looks it up by:
    /// `8.24`; `KONF.2.1`. Within a framework no two requirements share
    /// one.
    #[must_use]
    pub fn identifier(&self) -> String {
        match self {
            Self::AnnexA(control) => control.to_string(),
            Self::Grundschutz(requirement) => requirement.label.to_owned(),
        }
    }
}

/// One row: a requirement, and how atomos stands to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Row {
    /// The requirement.
    pub requirement: Requirement,
    /// How atomos stands to it.
    pub standing: Standing,
}

/// How atomos stands to a requirement: the research's applicability and
/// status (release-document §2.8) in one value, so that no row can say a
/// requirement is not applicable and implemented at once. Applicable and
/// implemented is [`Standing::Implemented`]; applicable and implemented in
/// part, [`Standing::Partial`]; organisational, the customer's with what
/// atomos supplies, [`Standing::Organisational`]; not applicable, with its
/// reason, [`Standing::NotApplicable`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing {
    /// atomos carries the requirement whole.
    Implemented(Carrying),
    /// atomos carries part of it; the rest is a gap, said and given the
    /// rows of the roadmap that close it where rows do.
    Partial {
        /// What atomos carries.
        carrying: Carrying,
        /// What is missing, in atomos's words.
        gap: &'static str,
        /// The rows of the roadmap that close the gap, none where no row
        /// does yet: a gap listed, never silent (decision 0088).
        closed_by: &'static [RoadmapRow],
    },
    /// The operator's organisation answers it -- a policy, people,
    /// premises, contracts -- and atomos supplies what it can as input:
    /// how, the decisions and the claims of what it supplies, an empty
    /// `how` where it supplies nothing.
    Organisational(Carrying),
    /// It does not apply to what atomos is.
    NotApplicable {
        /// Why, in atomos's words.
        reason: &'static str,
    },
}

/// What atomos carries of a requirement, or supplies to the operator who
/// answers it: how, the decisions that settle it and the claims a built
/// machine is held to it by.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Carrying {
    /// How, in atomos's words.
    pub how: &'static str,
    /// The decisions that carry it.
    pub decisions: &'static [Decision],
    /// The claims a built machine is held to it by: evidence on every
    /// machine of a project that has what the claim is about.
    pub claims: &'static [Claim],
}

/// A decision of atomos's, by its number: `docs/decisions/0074-...`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Decision(pub u16);

impl Decision {
    /// Its number.
    #[must_use]
    pub const fn number(self) -> u16 {
        self.0
    }
}

impl fmt::Display for Decision {
    /// Its number as the decisions' index writes it, four digits: `0074`.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{:04}", self.0)
    }
}

/// A claim a built machine is held to, by the stem of its identifier:
/// the whole identifier where it has no parameter (`ssh:ciphers`), its
/// beginning up to the first parameter where it has one (`firewall:port/`
/// for every `firewall:port/<networks>/<port>`, `files:mode` for every
/// `files:mode/<path>`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Claim(pub &'static str);

impl Claim {
    /// Whether the claim `id` a machine is asked is one this names: `id`
    /// itself, or `id` continued past the stem where a parameter begins
    /// -- after a stem that ends at a separator (`firewall:port/`,
    /// `updates:brake_`), or at a `/` after a whole identifier -- so that
    /// `ssh:key` names `ssh:key/root` and never `ssh:keys`, and
    /// `updates:hardware` never `updates:hardware_disks`, another claim.
    #[must_use]
    pub fn names(self, id: &str) -> bool {
        id.strip_prefix(self.0).is_some_and(|rest| {
            rest.is_empty()
                || self.0.ends_with(|end: char| !end.is_ascii_alphanumeric())
                || rest.starts_with('/')
        })
    }
}

/// A row of the roadmap, by its identifier: `M4.76`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RoadmapRow(pub &'static str);

/// Every row of the data set: each framework's, in [`Framework::ALL`]'s
/// order, each in its framework's own.
pub fn rows() -> impl Iterator<Item = &'static Row> {
    annex_a::ROWS.iter().chain(grundschutz::ROWS.iter())
}
