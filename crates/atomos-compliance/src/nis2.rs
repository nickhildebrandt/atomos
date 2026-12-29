// SPDX-License-Identifier: Apache-2.0

//! The measures of NIS2's Article 21(2): the ten an essential or important
//! entity's cybersecurity risk-management measures include at least, points
//! (a) to (j) of Directive (EU) 2022/2555, a row each ([`ROWS`]).
//!
//! **One measure, one row.** Germany transposes the ten into § 30 (2) BSIG,
//! numbers 1 to 10 in the Directive's order; a measure is one requirement
//! under two names, so its row carries both ([`Measure::bsig`]) and no
//! measure is mapped twice.
//!
//! The Directive is the European Union's law, free to reuse; a measure's
//! title here is atomos's short name of its point, and what a row says is
//! atomos's own.
//!
//! [`ROWS`] is an array of exactly ten rows, and it compiles only with the
//! points in the Directive's order, (a) to (j), each with the number of
//! § 30 (2) BSIG of its place.

use std::fmt;

use crate::{Carrying, Claim, Decision, Requirement, RoadmapRow, Row, Standing};

/// A measure of NIS2's Article 21(2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Measure {
    /// Its point: `a` to `j`.
    pub point: char,
    /// Its title: atomos's short name of the point.
    pub title: &'static str,
    /// The number of § 30 (2) BSIG that transposes it: 1 to 10.
    pub bsig: u8,
}

impl fmt::Display for Measure {
    /// As the Directive cites it: `21(2)(e)`.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "21(2)({})", self.point)
    }
}

impl Measure {
    /// The point of § 30 (2) BSIG that transposes it, as German law cites
    /// it: `§ 30 (2) no. 5 BSIG`.
    #[must_use]
    pub fn transposed(&self) -> String {
        format!("§ 30 (2) no. {} BSIG", self.bsig)
    }
}

/// The measure of point `point`, titled `title`, number `bsig` of § 30 (2)
/// BSIG, and how atomos stands to it.
const fn row(point: char, bsig: u8, title: &'static str, standing: Standing) -> Row {
    Row {
        requirement: Requirement::Nis2(Measure { point, title, bsig }),
        standing,
    }
}

/// What atomos carries or supplies, `how`, by the decisions and claims
/// named.
const fn carried(
    how: &'static str,
    decisions: &'static [Decision],
    claims: &'static [Claim],
) -> Carrying {
    Carrying {
        how,
        decisions,
        claims,
        rules: &[],
        code: &[],
        tests: &[],
    }
}

/// The ten measures of NIS2's Article 21(2), a row each, in the Directive's
/// order.
pub const ROWS: [Row; 10] = [
    row(
        'a',
        1,
        "Policies on risk analysis and information system security",
        Standing::Organisational(carried(
            "atomos supplies each version's risk analysis, every finding of its configuration \
             with its answer, and the signed release document that states the system's security.",
            &[Decision(154), Decision(314)],
            &[],
        )),
    ),
    row(
        'b',
        2,
        "Incident handling",
        Standing::Partial {
            carrying: carried(
                "Every machine keeps its journal by the clock as set, and the incident assistant \
                 is decided.",
                &[Decision(83), Decision(295)],
                &[Claim("journal:keep")],
            ),
            gap: "The incident block, its reporting clocks and its contacts by role are not \
                  built yet.",
            closed_by: &[RoadmapRow("M4.43")],
        },
    ),
    row(
        'c',
        3,
        "Business continuity, backup management, disaster recovery and crisis management",
        Standing::Partial {
            carrying: carried(
                "Machines back up on a schedule, append-only, their backups restored in a test, \
                 and a machine returns to the image before or is built again from its \
                 configuration.",
                &[Decision(58), Decision(84), Decision(61)],
                &[Claim("backup:scheduled/"), Claim("backup:restorable/")],
            ),
            gap: "Restart plans per machine and the emergency manual are not generated yet.",
            closed_by: &[RoadmapRow("M14.31")],
        },
    ),
    row(
        'd',
        4,
        "Supply chain security",
        Standing::Partial {
            carrying: carried(
                "Every image has its bill of materials, and atomos builds its images itself from \
                 pinned sources.",
                &[Decision(46), Decision(24), Decision(115)],
                &[Claim("packages:installed/")],
            ),
            gap: "The suppliers' own security is not assessed by atomos.",
            closed_by: &[RoadmapRow("M4.1")],
        },
    ),
    row(
        'e',
        5,
        "Security in acquisition, development and maintenance, with vulnerability handling and \
         disclosure",
        Standing::Partial {
            carrying: carried(
                "atomos is developed by its tested rules, reads software advisories in one step, \
                 and writes and signs its own updates.",
                &[Decision(59), Decision(162), Decision(67)],
                &[Claim("updates:writer"), Claim("updates:blessed")],
            ),
            gap: "The advisories are not yet matched against every image's bill of materials.",
            closed_by: &[RoadmapRow("M4.82")],
        },
    ),
    row(
        'f',
        6,
        "Policies and procedures to assess the effectiveness of risk-management measures",
        Standing::Partial {
            carrying: carried(
                "Every claim of the configuration is proved in a test image and broken by its \
                 breaker, and the release document says which of them a version carries.",
                &[Decision(259), Decision(314)],
                &[],
            ),
            gap: "The claims are not yet evaluated on the machines in operation.",
            closed_by: &[RoadmapRow("M17.30")],
        },
    ),
    row(
        'g',
        7,
        "Basic cyber hygiene practices and cybersecurity training",
        Standing::Organisational(carried(
            "atomos's choices are secure where nothing is written, a departure being written and \
             acknowledged, and its manuals explain each principle.",
            &[Decision(100), Decision(87)],
            &[],
        )),
    ),
    row(
        'h',
        8,
        "Policies and procedures on cryptography and encryption",
        Standing::Partial {
            carrying: carried(
                "One crate holds the cryptography policy as data, every program of atomos uses \
                 it, a pool the project encrypts has a key never on its disk, and traffic is \
                 encrypted with a post-quantum key exchange.",
                &[Decision(74), Decision(261), Decision(66), Decision(54)],
                &[
                    Claim("traffic:encrypted"),
                    Claim("storage:key_not_on_disk/"),
                ],
            ),
            gap: "A pool is encrypted only where the project writes `encrypted: true` on it, which \
                  is not the default, and the register of keys and certificates and their \
                  rotation is not built yet.",
            closed_by: &[RoadmapRow("M8.4"), RoadmapRow("M4.62")],
        },
    ),
    row(
        'i',
        9,
        "Human resources security, access control policies and asset management",
        Standing::Partial {
            carrying: carried(
                "Administrators and their rights stand in one signed list, every machine admits \
                 by it, and every image has its inventory.",
                &[Decision(57), Decision(96), Decision(46)],
                &[Claim("ssh:allowed/"), Claim("packages:installed/")],
            ),
            gap: "The inventory of the machines in operation is not gathered yet, and the \
                  people side is the operator's.",
            closed_by: &[RoadmapRow("M17.3")],
        },
    ),
    row(
        'j',
        10,
        "Multi-factor or continuous authentication, secured communications and emergency \
         communication",
        Standing::Partial {
            carrying: carried(
                "An administrator's key may be a hardware security key that signs only with a \
                 touch, and every link of atomos's is encrypted.",
                &[Decision(60), Decision(66)],
                &[Claim("ssh:security_key/"), Claim("traffic:encrypted")],
            ),
            gap: "A second factor is not asked of a person who logs in, and voice, video and \
                  emergency communication are the operator's.",
            closed_by: &[RoadmapRow("M4.288")],
        },
    ),
];

/// Whether `rows` are the measures in the Directive's order, (a) to (j),
/// each with the number of § 30 (2) BSIG of its place.
///
/// Class: C.
#[must_use]
pub const fn in_published_order(rows: &[Row]) -> bool {
    let mut index = 0;
    while index < rows.len() {
        let Requirement::Nis2(measure) = rows[index].requirement else {
            return false;
        };
        if measure.point as usize != 'a' as usize + index || measure.bsig as usize != index + 1 {
            return false;
        }
        index += 1;
    }
    index == 10
}

/// The rows stand in the Directive's order.
const _: () = assert!(in_published_order(&ROWS));

#[cfg(test)]
mod tests {
    use super::{ROWS, carried, row};

    /// Verifies: REQ-COMPLIANCE-24. Technique: exhaustive (every row, built
    /// again at run time). Oracle: specification -- a row is its measure,
    /// (a) to (j) in the Directive's order with numbers 1 to 10 of § 30 (2)
    /// BSIG, and its standing.
    ///
    /// Class: C.
    #[test]
    fn each_row_is_its_measure_and_its_standing() {
        for ((point, bsig), each) in ('a'..='j').zip(1..).zip(ROWS) {
            let rebuilt = each
                .requirement
                .title()
                .map(|title| row(point, bsig, title, each.standing));
            assert_eq!(rebuilt, Some(each));
            let named = each.standing.carrying();
            let again = named.map(|named| carried(named.how, named.decisions, named.claims));
            assert_eq!(again.as_ref(), named);
        }
    }
}
