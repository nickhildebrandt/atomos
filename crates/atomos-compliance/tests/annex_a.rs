// SPDX-License-Identifier: Apache-2.0

//! ISO/IEC 27001:2022's Annex A as the data set holds it: one row for each
//! of its 93 controls, in the order and the themes of the standard's
//! published table of contents.

use std::collections::BTreeMap;

use atomos_compliance::annex_a::{Control, ROWS, Theme, in_published_order};
use atomos_compliance::{Carrying, Requirement, Row, Standing};

/// The controls each theme has, as ISO/IEC 27001:2022's table of contents
/// publishes them: 37 organisational, 8 people, 14 physical and 34
/// technological, 93 in all.
const PUBLISHED: [(Theme, u8); 4] = [
    (Theme::Organisational, 37),
    (Theme::People, 8),
    (Theme::Physical, 14),
    (Theme::Technological, 34),
];

/// The control of `row`.
fn control(row: &Row) -> Control {
    match row.requirement {
        Requirement::AnnexA(control) => control,
        other => panic!("{other:?} among Annex A's rows"),
    }
}

/// Verifies: REQ-COMPLIANCE-1. Technique: exhaustive (every control of
/// every theme). Oracle: specification -- ISO/IEC 27001:2022's published
/// table of contents: 93 controls, 37, 8, 14 and 34 by theme, each
/// theme's numbered from 1 under clauses 5 to 8.
///
/// Class: P.
#[test]
fn annex_a_holds_a_row_for_each_of_its_93_controls_by_its_themes() {
    let mut by_theme: BTreeMap<Theme, Vec<u8>> = BTreeMap::new();
    for row in &ROWS {
        let control = control(row);
        by_theme
            .entry(control.theme)
            .or_default()
            .push(control.number);
    }
    for (theme, count) in PUBLISHED {
        let numbers = by_theme.remove(&theme).unwrap_or_default();
        assert_eq!(numbers, (1..=count).collect::<Vec<_>>(), "{theme:?}");
    }
    assert!(by_theme.is_empty(), "{by_theme:?}");
    assert_eq!(ROWS.len(), 93);
    assert_eq!(
        Theme::ALL.map(Theme::clause),
        [5, 6, 7, 8],
        "the clauses the themes are numbered under"
    );
    assert_eq!(
        Theme::ALL.map(Theme::title),
        [
            "Organizational controls",
            "People controls",
            "Physical controls",
            "Technological controls"
        ]
    );
}

/// Verifies: REQ-COMPLIANCE-1, REQ-COMPLIANCE-9. Technique: partition (a
/// control of each theme, the first and the last). Oracle: specification
/// -- the standard's numbering and its table of contents' titles.
///
/// Class: P.
#[test]
fn a_control_is_named_by_its_number_and_its_published_title() {
    let named: Vec<(String, &str)> = [0, 36, 37, 44, 45, 58, 59, 82, 92]
        .map(|index| {
            let control = control(&ROWS[index]);
            (control.to_string(), control.title)
        })
        .into();
    assert_eq!(
        named,
        [
            ("5.1".to_owned(), "Policies for information security"),
            ("5.37".to_owned(), "Documented operating procedures"),
            ("6.1".to_owned(), "Screening"),
            ("6.8".to_owned(), "Information security event reporting"),
            ("7.1".to_owned(), "Physical security perimeters"),
            ("7.14".to_owned(), "Secure disposal or re-use of equipment"),
            ("8.1".to_owned(), "User end point devices"),
            ("8.24".to_owned(), "Use of cryptography"),
            (
                "8.34".to_owned(),
                "Protection of information systems during audit testing"
            ),
        ]
    );
    for row in &ROWS {
        assert_eq!(row.requirement.identifier(), control(row).to_string());
    }
}

/// A row of control `number` of `theme`, of no standing that matters.
const fn at(theme: Theme, number: u8) -> Row {
    Row {
        requirement: Requirement::AnnexA(Control {
            theme,
            number,
            title: "A control",
        }),
        standing: Standing::NotApplicable { reason: "a test's" },
    }
}

/// Verifies: REQ-COMPLIANCE-1. Technique: partition (the published order;
/// a start elsewhere than 5.1, a gap, a number twice, a theme skipped, a
/// theme that goes back, a row of another framework, a theme begun
/// elsewhere than at 1; no row at all). Oracle: specification -- the
/// published order, each theme numbered on from 1 without a gap.
///
/// Class: C.
#[test]
fn only_the_published_order_of_the_controls_compiles() {
    use Theme::{Organisational, People, Physical, Technological};
    assert!(in_published_order(&ROWS));
    assert!(in_published_order(&[]));
    assert!(in_published_order(&[
        at(Organisational, 1),
        at(Organisational, 2),
        at(People, 1),
        at(Physical, 1),
        at(Technological, 1),
    ]));
    let grundschutz = Row {
        requirement: atomos_compliance::grundschutz::ROWS[0].requirement,
        standing: Standing::Organisational(Carrying {
            how: "",
            decisions: &[],
            claims: &[],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    };
    for broken in [
        vec![at(Organisational, 2)],
        vec![at(People, 1)],
        vec![at(Organisational, 1), at(Organisational, 3)],
        vec![at(Organisational, 1), at(Organisational, 1)],
        vec![at(Organisational, 1), at(Physical, 1)],
        vec![at(Organisational, 1), at(People, 1), at(Organisational, 2)],
        vec![at(Organisational, 1), at(People, 2)],
        vec![at(Organisational, 1), grundschutz],
    ] {
        assert!(!in_published_order(&broken), "{broken:?}");
    }
}

/// Verifies: REQ-COMPLIANCE-11. Technique: partition (each framework).
/// Oracle: specification -- decision 0088: the mapping says where a clause
/// was read only by its title; Annex A's controls and IEC 62443's
/// requirements were mapped from their published titles, Grundschutz++'s
/// requirements from the catalogue's text and NIS2's from the Directive's.
///
/// Class: P.
#[test]
fn every_annex_a_row_says_its_control_was_read_by_its_title_alone() {
    use atomos_compliance::{Framework, Reading};
    for row in &ROWS {
        assert_eq!(row.requirement.framework().reading(), Reading::TitleOnly);
    }
    assert_eq!(
        Framework::ALL.map(Framework::reading),
        [
            Reading::TitleOnly,
            Reading::Text,
            Reading::TitleOnly,
            Reading::TitleOnly,
            Reading::Text
        ]
    );
}
