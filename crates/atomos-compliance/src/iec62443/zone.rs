// SPDX-License-Identifier: Apache-2.0

//! IEC 62443-3-2's zone and conduit requirements: a row each, ZCR 1 to 7.
//!
//! They ask an asset owner's process of risk assessment for a system's
//! design, so each is the operator's: what a row names is what atomos
//! supplies to it from a project -- the system under consideration, its
//! zones and conduits, the risk analysis, the security level each zone is
//! capable of beside the one the owner set, and the release document, which
//! is the cybersecurity requirements specification ZCR 6 asks for. The
//! owner's approval of ZCR 7 happens outside atomos, on the signed document
//! (Q-504): atomos has no act for it.

use super::{ZoneRequirement, zones_in_published_order};
use crate::{Carrying, Decision, Requirement, Row, Standing};

/// The requirement ZCR `number`, titled `title`, the operator's, with what
/// atomos supplies to it: `how`, by `decisions`.
const fn row(
    number: u8,
    title: &'static str,
    how: &'static str,
    decisions: &'static [Decision],
) -> Row {
    Row {
        requirement: Requirement::Zone(ZoneRequirement { number, title }),
        standing: Standing::Organisational(Carrying {
            how,
            decisions,
            claims: &[],
            rules: &[],
            code: &[],
            tests: &[],
        }),
    }
}

/// Every zone and conduit requirement of IEC 62443-3-2, in the published
/// order.
pub const ZONE_ROWS: [Row; 7] = [
    row(
        1,
        "Identify the SUC",
        "The release document's system context names the project's sites and machines, \
         and its compliance mappings each network of the project as a zone: the boundary of \
         what atomos builds.",
        &[Decision(314)],
    ),
    row(
        2,
        "Initial cyber security risk assessment",
        "The risk analysis weighs each machine's level from the project's scale and the \
         findings its configuration raises.",
        &[Decision(154)],
    ),
    row(
        3,
        "Partition the SUC into zones and conduits",
        "The release document's compliance mappings give each network of the project as a \
         zone, read from the configuration; conduits, the flows between zones, are not in the \
         document yet (roadmap M4.288).",
        &[Decision(309)],
    ),
    row(4, "Risk comparison", "", &[]),
    row(
        5,
        "Perform a detailed cyber security risk assessment",
        "The release document's risk analysis gives each machine's findings with the \
         configuration's answer, an acknowledged one by its signers and where its reason \
         stands, and its compliance mappings each zone's security level beside the target its \
         asset owner set.",
        &[Decision(154), Decision(314)],
    ),
    row(
        6,
        "Document cyber security requirements, assumptions and constraints",
        "The release document of every version is the system's cybersecurity requirements \
         specification, signed, its chapters generated from the configuration and the build.",
        &[Decision(314)],
    ),
    row(
        7,
        "Asset owner approval",
        "The approval happens outside atomos on the signed release document, which names its \
         version by digest.",
        &[Decision(314)],
    ),
];

/// The rows stand in the published order.
const _: () = assert!(zones_in_published_order(&ZONE_ROWS));

#[cfg(test)]
mod tests {
    use super::{ZONE_ROWS, row};

    /// Verifies: REQ-COMPLIANCE-23. Technique: exhaustive (every row, built
    /// again at run time). Oracle: specification -- a row is its zone and
    /// conduit requirement, ZCR 1 to 7 in their order, the operator's, with
    /// what atomos supplies.
    ///
    /// Class: C.
    #[test]
    fn each_row_is_its_requirement_and_what_atomos_supplies() {
        for (number, each) in (1..).zip(ZONE_ROWS) {
            let rebuilt = each
                .standing
                .carrying()
                .zip(each.requirement.title())
                .map(|(supplied, title)| row(number, title, supplied.how, supplied.decisions));
            assert_eq!(rebuilt, Some(each));
        }
    }
}
