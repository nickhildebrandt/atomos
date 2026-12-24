// SPDX-License-Identifier: Apache-2.0

//! A test's class, read from the one registry (decisions 0259 §1, §2 and
//! §6, 0279 §1): the requirements its `Verifies:` line names, each a row
//! of `docs/specification/`, with the quality characteristic and the
//! integrity level the row records. What may never be left out is said by
//! those two columns, typed here, never by words in a test's name: a
//! requirement of security or of safety, and every critical one -- whose
//! failure can breach a machine or its secrets, lose or corrupt data,
//! leave a machine unbootable, accept an artefact that is not the one
//! signed, or let a gate pass that should fail (0259 §6), which is where
//! traffic, data loss, updates, rollback, backup and the installer stand.
//! A test whose class is not known -- no trace, or an id that is no
//! requirement of the specification -- is never left out either.

use std::collections::BTreeMap;

use crate::Tree;

/// Where the specification's pages are.
pub const SPECIFICATION: &str = "docs/specification/";

/// A quality characteristic of ISO/IEC 25010, as the specification's
/// column names it: the 2023 edition's names, and the 2011 edition's for
/// the two it renamed (usability, portability), each one characteristic.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Characteristic {
    /// Functional suitability.
    FunctionalSuitability,
    /// Performance efficiency.
    PerformanceEfficiency,
    /// Compatibility.
    Compatibility,
    /// Interaction capability, the 2011 edition's usability.
    InteractionCapability,
    /// Reliability.
    Reliability,
    /// Security.
    Security,
    /// Maintainability.
    Maintainability,
    /// Flexibility, the 2011 edition's portability.
    Flexibility,
    /// Safety.
    Safety,
}

impl Characteristic {
    /// The characteristic a cell of the specification's column names: its
    /// words before the sub-characteristic's colon, in any case.
    #[must_use]
    pub fn of(cell: &str) -> Option<Self> {
        let name = cell
            .split_once(':')
            .map_or(cell, |(name, _)| name)
            .trim()
            .to_ascii_lowercase();
        Some(match name.as_str() {
            "functional suitability" => Self::FunctionalSuitability,
            "performance efficiency" => Self::PerformanceEfficiency,
            "compatibility" => Self::Compatibility,
            "interaction capability" | "usability" => Self::InteractionCapability,
            "reliability" => Self::Reliability,
            "security" => Self::Security,
            "maintainability" => Self::Maintainability,
            "flexibility" | "portability" => Self::Flexibility,
            "safety" => Self::Safety,
            _ => return None,
        })
    }
}

/// A requirement's integrity level (decision 0259 §6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Integrity {
    /// Its failure can breach a machine, lose data, leave a machine
    /// unbootable, ship what is not signed, or let a gate pass that should
    /// fail.
    Critical,
    /// A function a person relies on fails, visibly and recoverably.
    Major,
    /// Cosmetic, or for developers alone.
    Minor,
}

impl Integrity {
    /// The level a cell of the specification's column names.
    #[must_use]
    pub fn of(cell: &str) -> Option<Self> {
        match cell.trim().to_ascii_lowercase().as_str() {
            "critical" => Some(Self::Critical),
            "major" => Some(Self::Major),
            "minor" => Some(Self::Minor),
            _ => None,
        }
    }
}

/// A requirement of the specification, by what decides whether a test of
/// it may be left out.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Requirement {
    /// Its quality characteristic.
    pub characteristic: Characteristic,
    /// Its integrity level.
    pub integrity: Integrity,
}

/// Why a test may never be left out, by the class of a requirement it
/// verifies.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Protection {
    /// The requirement's characteristic is security or safety.
    Characteristic(Characteristic),
    /// The requirement is critical.
    Critical,
}

impl std::fmt::Display for Protection {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Characteristic(Characteristic::Safety) => formatter.write_str("of safety"),
            Self::Characteristic(_) => formatter.write_str("of security"),
            Self::Critical => formatter.write_str("critical"),
        }
    }
}

/// Why a test's class is not known.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Unclassed {
    /// It names no requirement: no `Verifies:` line.
    Untraced,
    /// An id it names is no requirement of the specification with a known
    /// characteristic and level: a standard's, a rule's, or none.
    Unregistered(String),
}

/// What the class of a test that verifies `ids` allows, by the
/// `requirements` of the specification: nothing where every id is a
/// requirement neither of security nor of safety nor critical; else the
/// first id that protects the test, or that leaves its class unknown.
///
/// # Errors
///
/// The id and its protection, or why the class is not known.
pub fn admitted(
    ids: &[String],
    requirements: &BTreeMap<String, Requirement>,
) -> Result<(), Withheld> {
    if ids.is_empty() {
        return Err(Withheld::Unclassed(Unclassed::Untraced));
    }
    for id in ids {
        let Some(requirement) = requirements.get(id) else {
            return Err(Withheld::Unclassed(Unclassed::Unregistered(id.clone())));
        };
        if matches!(
            requirement.characteristic,
            Characteristic::Security | Characteristic::Safety
        ) {
            return Err(Withheld::Protected(
                id.clone(),
                Protection::Characteristic(requirement.characteristic),
            ));
        }
        if requirement.integrity == Integrity::Critical {
            return Err(Withheld::Protected(id.clone(), Protection::Critical));
        }
    }
    Ok(())
}

/// Why a test is withheld from the list by its class.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Withheld {
    /// A requirement it verifies protects it.
    Protected(String, Protection),
    /// Its class is not known.
    Unclassed(Unclassed),
}

/// The requirements of every page of the specification in `tree`, each by
/// its id: a row of a page's table, `| REQ-<AREA>-<n> | ... |`, whose
/// characteristic and integrity -- the fourth and third columns from its
/// end, counted after an escaped bar (`\|`) inside a cell is taken out --
/// name one each. A row whose either is no known name is left out, and a
/// test of it is so of no known class.
#[must_use]
pub fn requirements(tree: &Tree) -> BTreeMap<String, Requirement> {
    let mut found = BTreeMap::new();
    for (path, bytes) in tree.under(&[SPECIFICATION]) {
        if !crate::syntax::has_extension(path, "md") {
            continue;
        }
        for line in String::from_utf8_lossy(bytes).lines() {
            if let Some((id, requirement)) = row(line) {
                found.entry(id).or_insert(requirement);
            }
        }
    }
    found
}

/// The requirement a line of a page's table states, by its id.
fn row(line: &str) -> Option<(String, Requirement)> {
    let line = line.replace("\\|", "");
    let cells: Vec<&str> = line.trim_end().split('|').collect();
    let [first, id, ..] = cells.as_slice() else {
        return None;
    };
    let id = id.trim();
    if !first.trim().is_empty() || !id.starts_with("REQ-") {
        return None;
    }
    let [.., characteristic, integrity, _, last] = cells.as_slice() else {
        return None;
    };
    if !last.is_empty() || cells.len() < 9 {
        return None;
    }
    Some((
        id.to_owned(),
        Requirement {
            characteristic: Characteristic::of(characteristic)?,
            integrity: Integrity::of(integrity)?,
        },
    ))
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::{
        Characteristic, Integrity, Protection, Requirement, Unclassed, Withheld, admitted,
        requirements,
    };
    use crate::Tree;

    /// A page of the specification of three rows: one critical, one of
    /// security, one major; and lines that are none.
    const PAGE: &str = "# Specification: a\n\n\
        | Id | Requirement | Source | Status | Characteristic | Integrity | Verified by |\n\
        | --- | --- | --- | --- | --- | --- | --- |\n\
        | REQ-A-1 | The gate shall fail \\| refuse. | 0259 | In force | Functional suitability: correctness | Critical | Test: `t` |\n\
        | REQ-A-2 | The key shall stay. | 0259 | In force | Security: confidentiality | Major | Test: `u` |\n\
        | REQ-A-3 | The page shall show. | 0259 | In force | Usability: operability | Major | Test: `v` |\n\
        | REQ-A-4 | No level. | 0259 | In force | Reliability: maturity | Middling | Test: `w` |\n\
        | REQ-A-5 | No characteristic. | 0259 | In force | Beauty | Minor | Test: `x` |\n\
        | REQ-A-6 | Too few. | Minor |\n\
        | REQ-A-8\n\
        | STD-SEC-1 | A standard. | 0259 | In force | Security | Critical | Review |\n\
        text | REQ-A-7 | x | y | z | Reliability | Minor | t |\n";

    /// Verifies: REQ-CI-616. Technique: equivalence partitioning over a
    /// row's forms. Oracle: specification -- 0259 §1's table, its
    /// characteristic and level read from the row's end.
    #[test]
    fn a_page_s_rows_are_read_by_their_characteristic_and_level_from_the_end() {
        let mut tree = Tree::new();
        tree.insert("docs/specification/a.md", PAGE);
        tree.insert(
            "docs/specification/README",
            PAGE.replace("REQ-A-3", "REQ-B-3"),
        );
        let read = requirements(&tree);
        assert_eq!(
            read,
            BTreeMap::from([
                (
                    "REQ-A-1".to_owned(),
                    Requirement {
                        characteristic: Characteristic::FunctionalSuitability,
                        integrity: Integrity::Critical,
                    }
                ),
                (
                    "REQ-A-2".to_owned(),
                    Requirement {
                        characteristic: Characteristic::Security,
                        integrity: Integrity::Major,
                    }
                ),
                (
                    "REQ-A-3".to_owned(),
                    Requirement {
                        characteristic: Characteristic::InteractionCapability,
                        integrity: Integrity::Major,
                    }
                ),
            ])
        );
    }

    /// Verifies: REQ-CI-616. Technique: equivalence partitioning over the
    /// closed sets of names. Oracle: specification -- ISO/IEC 25010's nine
    /// characteristics in both editions' names, and 0259 §6's three levels.
    #[test]
    fn every_characteristic_and_level_is_read_by_its_name_and_no_other_word() {
        for (cell, characteristic) in [
            (
                "Functional suitability: completeness",
                Characteristic::FunctionalSuitability,
            ),
            (
                "Performance efficiency",
                Characteristic::PerformanceEfficiency,
            ),
            ("compatibility: co-existence", Characteristic::Compatibility),
            (
                "Interaction capability",
                Characteristic::InteractionCapability,
            ),
            (
                "Usability: operability",
                Characteristic::InteractionCapability,
            ),
            ("Reliability: availability", Characteristic::Reliability),
            ("Security: integrity", Characteristic::Security),
            (
                "Maintainability: testability",
                Characteristic::Maintainability,
            ),
            ("Flexibility", Characteristic::Flexibility),
            ("Portability: adaptability", Characteristic::Flexibility),
            ("Safety", Characteristic::Safety),
        ] {
            assert_eq!(Characteristic::of(cell), Some(characteristic), "{cell}");
        }
        assert_eq!(Characteristic::of("Securityish"), None);
        assert_eq!(Integrity::of(" Critical "), Some(Integrity::Critical));
        assert_eq!(Integrity::of("major"), Some(Integrity::Major));
        assert_eq!(Integrity::of("Minor"), Some(Integrity::Minor));
        assert_eq!(Integrity::of("High"), None);
    }

    /// Verifies: REQ-CI-616. Technique: decision table over a test's ids.
    /// Oracle: specification -- the rule's point 4 (never security, data,
    /// update, rollback, backup or the installer, which 0259 §6 makes
    /// critical) and the brief's "where the class isn't known the row is
    /// refused".
    #[test]
    fn a_test_is_admitted_only_where_every_requirement_it_verifies_is_ordinary() {
        let requirement = |characteristic, integrity| Requirement {
            characteristic,
            integrity,
        };
        let known = BTreeMap::from([
            (
                "REQ-A-1".to_owned(),
                requirement(Characteristic::Reliability, Integrity::Major),
            ),
            (
                "REQ-A-2".to_owned(),
                requirement(Characteristic::Security, Integrity::Minor),
            ),
            (
                "REQ-A-3".to_owned(),
                requirement(Characteristic::Maintainability, Integrity::Critical),
            ),
            (
                "REQ-A-4".to_owned(),
                requirement(Characteristic::Safety, Integrity::Minor),
            ),
            (
                "REQ-A-5".to_owned(),
                requirement(Characteristic::Compatibility, Integrity::Minor),
            ),
        ]);
        let ids = |ids: &[&str]| ids.iter().map(|id| (*id).to_owned()).collect::<Vec<_>>();
        assert_eq!(admitted(&ids(&["REQ-A-1", "REQ-A-5"]), &known), Ok(()));
        assert_eq!(
            admitted(&ids(&[]), &known),
            Err(Withheld::Unclassed(Unclassed::Untraced))
        );
        assert_eq!(
            admitted(&ids(&["REQ-A-1", "STD-SEC-1"]), &known),
            Err(Withheld::Unclassed(Unclassed::Unregistered(
                "STD-SEC-1".to_owned()
            )))
        );
        assert_eq!(
            admitted(&ids(&["REQ-A-1", "REQ-A-2"]), &known),
            Err(Withheld::Protected(
                "REQ-A-2".to_owned(),
                Protection::Characteristic(Characteristic::Security)
            ))
        );
        assert_eq!(
            admitted(&ids(&["REQ-A-3"]), &known),
            Err(Withheld::Protected(
                "REQ-A-3".to_owned(),
                Protection::Critical
            ))
        );
        assert_eq!(
            admitted(&ids(&["REQ-A-4"]), &known),
            Err(Withheld::Protected(
                "REQ-A-4".to_owned(),
                Protection::Characteristic(Characteristic::Safety)
            ))
        );
        assert_eq!(
            Protection::Characteristic(Characteristic::Security).to_string(),
            "of security"
        );
        assert_eq!(
            Protection::Characteristic(Characteristic::Safety).to_string(),
            "of safety"
        );
        assert_eq!(Protection::Critical.to_string(), "critical");
    }
}
