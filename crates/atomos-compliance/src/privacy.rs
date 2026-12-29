// SPDX-License-Identifier: Apache-2.0

//! The GDPR's technical and organisational measures (Article 32(1) of
//! Regulation (EU) 2016/679) as a view of Annex A's rows ([`MEASURES`]):
//! each point of the Article names the controls of ISO/IEC 27001:2022's
//! Annex A whose rows answer it, and how atomos stands to the point is what
//! those rows say -- no row of its own, so that nothing is mapped twice and
//! the view cannot say other than the rows it is made of.
//!
//! ```
//! use atomos_compliance::privacy;
//!
//! // Point (c): restoring availability and access in time after an
//! // incident, which backup and continuity answer.
//! let point = privacy::MEASURES.iter().find(|measure| measure.point == 'c').expect("(c)");
//! let controls: Vec<String> = privacy::rows(point).map(|row| row.requirement.identifier()).collect();
//! assert!(controls.contains(&"8.13".to_owned()));
//! ```

use crate::Row;
use crate::annex_a::{self, Control, Theme};

/// A point of the GDPR's Article 32(1), and the controls of Annex A that
/// answer it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Measure {
    /// Its point: `a` to `d`.
    pub point: char,
    /// Its title: atomos's short name of the point.
    pub title: &'static str,
    /// The controls of Annex A whose rows answer it, each by its theme and
    /// number.
    pub controls: &'static [(Theme, u8)],
}

/// The four points of the GDPR's Article 32(1), in the Regulation's order.
pub const MEASURES: [Measure; 4] = [
    Measure {
        point: 'a',
        title: "Pseudonymisation and encryption of personal data",
        controls: &[(Theme::Technological, 11), (Theme::Technological, 24)],
    },
    Measure {
        point: 'b',
        title: "Ongoing confidentiality, integrity, availability and resilience of processing \
                systems and services",
        controls: &[
            (Theme::Organisational, 15),
            (Theme::Technological, 3),
            (Theme::Technological, 5),
            (Theme::Technological, 7),
            (Theme::Technological, 14),
            (Theme::Technological, 20),
            (Theme::Technological, 22),
        ],
    },
    Measure {
        point: 'c',
        title: "Restoring the availability of and access to personal data in a timely manner \
                after an incident",
        controls: &[
            (Theme::Organisational, 30),
            (Theme::Technological, 13),
            (Theme::Technological, 14),
        ],
    },
    Measure {
        point: 'd',
        title: "Regularly testing, assessing and evaluating the effectiveness of the measures",
        controls: &[
            (Theme::Organisational, 35),
            (Theme::Organisational, 36),
            (Theme::Technological, 29),
        ],
    },
];

/// The rows of Annex A that answer `measure`, in its order: one for each
/// control it names, as every control it names has its row ([`answered`]).
pub fn rows(measure: &Measure) -> impl Iterator<Item = &'static Row> {
    measure
        .controls
        .iter()
        .filter_map(|&(theme, number)| annex_a::ROWS.iter().find(|row| is(row, theme, number)))
}

/// Whether `row` is Annex A's control `number` of `theme`.
const fn is(row: &Row, theme: Theme, number: u8) -> bool {
    matches!(
        row.requirement,
        crate::Requirement::AnnexA(Control { theme: at, number: of, .. })
            if at.clause() == theme.clause() && of == number
    )
}

/// Whether every control each of `measures` names has its row in Annex A.
///
/// Class: C.
#[must_use]
pub const fn answered(measures: &[Measure]) -> bool {
    let mut measure = 0;
    while measure < measures.len() {
        let mut control = 0;
        while control < measures[measure].controls.len() {
            let (theme, number) = measures[measure].controls[control];
            let mut row = 0;
            while row < annex_a::ROWS.len() && !is(&annex_a::ROWS[row], theme, number) {
                row += 1;
            }
            if row == annex_a::ROWS.len() {
                return false;
            }
            control += 1;
        }
        measure += 1;
    }
    true
}

/// Every control the view names has its row.
const _: () = assert!(answered(&MEASURES));
