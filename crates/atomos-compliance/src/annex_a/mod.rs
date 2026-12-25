// SPDX-License-Identifier: Apache-2.0

//! ISO/IEC 27001:2022's Annex A: its 93 controls in four themes, and how
//! atomos stands to each ([`ROWS`]), ready to be taken into an operator's
//! Statement of Applicability (the standard's clause 6.1.3 d).
//!
//! A control is named by its number and its title as the standard's
//! published table of contents gives them; ISO's text is paid, so what a
//! row says is atomos's own wording, never the control's (decision 0088's
//! consequence, which says it of IEC's texts, holds for ISO's by the same
//! reason). The titles are written here by hand from that table of
//! contents, which no tool can read: the one table of this crate that is
//! no generated copy of its source (CONTRIBUTING §5d rule 7), held to the
//! source's published counts by the crate's tests.
//!
//! [`ROWS`] is an array of exactly 93 rows, and it compiles only with its
//! controls in the published order -- theme 5's from 5.1, then 6, 7 and 8,
//! each theme's numbered on from 1 without a gap -- so that every control
//! has its row and none has two.

mod rows;

use std::fmt;

pub use rows::ROWS;

/// A theme of Annex A: the clause its controls are numbered under.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Theme {
    /// Clause 5, organisational controls.
    Organisational,
    /// Clause 6, people controls.
    People,
    /// Clause 7, physical controls.
    Physical,
    /// Clause 8, technological controls.
    Technological,
}

impl Theme {
    /// Every theme, in the standard's order.
    pub const ALL: [Self; 4] = [
        Self::Organisational,
        Self::People,
        Self::Physical,
        Self::Technological,
    ];

    /// The clause its controls are numbered under: 5 to 8.
    #[must_use]
    pub const fn clause(self) -> u8 {
        match self {
            Self::Organisational => 5,
            Self::People => 6,
            Self::Physical => 7,
            Self::Technological => 8,
        }
    }

    /// Its title, as the standard's table of contents gives it.
    #[must_use]
    pub const fn title(self) -> &'static str {
        match self {
            Self::Organisational => "Organizational controls",
            Self::People => "People controls",
            Self::Physical => "Physical controls",
            Self::Technological => "Technological controls",
        }
    }
}

/// A control of Annex A.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Control {
    /// Its theme.
    pub theme: Theme,
    /// Its number within the theme, from 1.
    pub number: u8,
    /// Its title, as the standard's table of contents gives it.
    pub title: &'static str,
}

impl fmt::Display for Control {
    /// Its number as the standard writes it: `8.24`.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}.{}", self.theme.clause(), self.number)
    }
}

/// Whether the controls of `rows` stand in the published order: the
/// first is 5.1; each next is the next number of its theme, or number 1
/// of the next theme.
///
/// Class: C.
#[must_use]
pub const fn in_published_order(rows: &[crate::Row]) -> bool {
    let mut index = 0;
    let mut before: Option<Control> = None;
    while index < rows.len() {
        let crate::Requirement::AnnexA(control) = rows[index].requirement else {
            return false;
        };
        let follows = match before {
            None => control.theme.clause() == 5 && control.number == 1,
            Some(before) => {
                (control.theme.clause() == before.theme.clause()
                    && control.number == before.number + 1)
                    || (control.theme.clause() == before.theme.clause() + 1 && control.number == 1)
            }
        };
        if !follows {
            return false;
        }
        before = Some(control);
        index += 1;
    }
    true
}
