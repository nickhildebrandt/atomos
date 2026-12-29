// SPDX-License-Identifier: Apache-2.0

//! NIS2's measures and the GDPR's view: the ten points of the Directive's
//! Article 21(2), each with the number of § 30 (2) BSIG that transposes it,
//! one row each; and the GDPR's Article 32(1) made of Annex A's rows alone.

use std::collections::BTreeSet;

use atomos_compliance::nis2::{self, Measure, ROWS};
use atomos_compliance::{Framework, Reading, Requirement, Row, annex_a, privacy, rows};

/// The measure of `row`.
fn measure(row: &Row) -> Measure {
    match row.requirement {
        Requirement::Nis2(measure) => measure,
        other => panic!("{other:?} among NIS2's rows"),
    }
}

/// Verifies: REQ-COMPLIANCE-24. Technique: exhaustive (points (a) to (j))
/// and count. Oracle: specification -- Directive (EU) 2022/2555, Article
/// 21(2), points (a) to (j), and § 30 (2) BSIG, numbers 1 to 10 in the
/// same order: ten measures, one row each, no measure mapped twice.
///
/// Class: P.
#[test]
fn nis2_holds_ten_rows_a_to_j_each_with_its_point_of_section_30_bsig() {
    assert_eq!(ROWS.len(), 10);
    let points: String = ROWS.iter().map(|row| measure(row).point).collect();
    assert_eq!(points, "abcdefghij");
    let identifiers: Vec<String> = ROWS
        .iter()
        .map(|row| row.requirement.identifier())
        .collect();
    assert_eq!(identifiers[0], "21(2)(a)");
    assert_eq!(identifiers[9], "21(2)(j)");
    let transposed: Vec<String> = ROWS.iter().map(|row| measure(row).transposed()).collect();
    assert_eq!(transposed[0], "§ 30 (2) no. 1 BSIG");
    assert_eq!(transposed[9], "§ 30 (2) no. 10 BSIG");
    let bsig: BTreeSet<u8> = ROWS.iter().map(|row| measure(row).bsig).collect();
    assert_eq!(bsig, (1..=10).collect());
    for row in &ROWS {
        assert_eq!(row.requirement.framework(), Framework::Nis2);
        let title = row.requirement.title().expect("a measure's title");
        assert!(title.is_ascii() && !title.ends_with('.'), "{title}");
    }
    assert_eq!(Framework::Nis2.reading(), Reading::Text);
    assert!(nis2::in_published_order(&ROWS));
    // Neither the Directive nor the BSIG is a framework of its own: a
    // measure is one row under both names.
    assert_eq!(
        rows()
            .filter(|row| row.requirement.framework() == Framework::Nis2)
            .count(),
        10
    );
}

/// Verifies: REQ-COMPLIANCE-24. Technique: partition (points swapped, a
/// number of the BSIG out of its place, a row of another framework, one
/// missing). Oracle: specification -- the Directive's order the array
/// compiles only in.
///
/// Class: P.
#[test]
fn measures_out_of_the_directive_s_order_are_no_rows_of_nis2() {
    let mut swapped = ROWS.to_vec();
    swapped.swap(2, 3);
    assert!(!nis2::in_published_order(&swapped));
    let mut renumbered = ROWS.to_vec();
    renumbered[4].requirement = Requirement::Nis2(Measure {
        bsig: 6,
        ..measure(&ROWS[4])
    });
    assert!(!nis2::in_published_order(&renumbered));
    let mut foreign = ROWS.to_vec();
    foreign[0] = annex_a::ROWS[0];
    assert!(!nis2::in_published_order(&foreign));
    assert!(!nis2::in_published_order(&ROWS[..9]));
}

/// Verifies: REQ-COMPLIANCE-25. Technique: property (every point of the
/// view, every control it names). Oracle: invariant -- release-document
/// §2.8's "a view of" Annex A: every point of the GDPR's Article 32(1) is
/// answered by rows of Annex A alone, each a row of the one data set, and
/// the view adds no row of its own.
///
/// Class: P.
#[test]
fn every_gdpr_measure_derives_from_annex_a_rows_and_adds_none() {
    let points: String = privacy::MEASURES
        .iter()
        .map(|measure| measure.point)
        .collect();
    assert_eq!(points, "abcd");
    let data_set: Vec<&Row> = rows().collect();
    for measure in &privacy::MEASURES {
        let answered: Vec<&Row> = privacy::rows(measure).collect();
        assert_eq!(answered.len(), measure.controls.len(), "{}", measure.point);
        for row in answered {
            assert_eq!(row.requirement.framework(), Framework::Iso27001AnnexA);
            assert!(data_set.contains(&row));
        }
        assert!(measure.title.is_ascii() && !measure.title.ends_with('.'));
    }
    assert!(privacy::answered(&privacy::MEASURES));
    // A control Annex A does not have answers nothing.
    let unknown = [privacy::Measure {
        point: 'a',
        title: "Pseudonymisation and encryption of personal data",
        controls: &[(annex_a::Theme::People, 9)],
    }];
    assert!(!privacy::answered(&unknown));
    // Point (a) is answered by the cryptography and masking controls.
    let encryption: Vec<String> = privacy::rows(&privacy::MEASURES[0])
        .map(|row| row.requirement.identifier())
        .collect();
    assert_eq!(encryption, ["8.11", "8.24"]);
}
