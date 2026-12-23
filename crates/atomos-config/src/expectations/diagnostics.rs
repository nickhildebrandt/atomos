// SPDX-License-Identifier: Apache-2.0

//! The claims of a machine whose image raises the detail of components
//! (decision 0352): the diagnostic record's journald listens. A machine
//! without the block claims nothing here: nothing of it is raised, and
//! nothing listens. That detail reaches every component -- systemd gives
//! each service the build raised `DEBUG_INVOCATION=1`, each raised program
//! of atomos's that runs says into the record that it says its debug
//! entries (`detail-raised`), and where `system` is raised the service
//! manager's debug is in the journal -- is no claim here: it returns as a
//! typed check the test daemon answers (roadmap M7.133), never a shell
//! loop (D-20261227-1526-3), and the QEMU test `diagnosed` shows it until
//! then.

use super::{Breaker, Check, Expectation, Level, Origin, Outcome};
use crate::schema::Config;

/// The record's socket unit, which `sockets.target` wants.
const RECORD_UNIT: &str = "systemd-journald@atomos-record.socket";

/// What a machine whose image raises detail claims.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let Some(block) = &config.diagnostics else {
        return Vec::new();
    };
    vec![Expectation {
        breaker: Breaker::Commands {
            breaks: format!("systemctl stop {RECORD_UNIT}"),
            mends: format!("systemctl start {RECORD_UNIT}"),
            outcome: Outcome::Otherwise,
        },
        id: "diagnostics:record_listens".to_owned(),
        level: Level::Two,
        // The block itself, whatever it raises: the record listens
        // wherever it is written.
        origin: Origin::placed("diagnostics", block),
        check: Check::CommandSucceeds {
            argv: atomos_test_world::claim::Argv::from([
                "systemctl",
                "is-active",
                "--quiet",
                RECORD_UNIT,
            ]),
        },
    }]
}

#[cfg(test)]
mod tests {
    use super::derive;

    /// Verifies: decision 0352, as amended 2027-01-01. Technique:
    /// equivalence-partitioning: the block absent, and raising `system`, a
    /// component, and everything. Oracle: specification.
    ///
    /// A raised machine claims its record listens and nothing more, and a
    /// machine without the block claims nothing.
    #[test]
    fn a_raised_machine_claims_its_record_listens_and_nothing_more() {
        for (block, claimed) in [
            ("", &[][..]),
            (
                "diagnostics:\n  debug: [system]\n  expires: 2027-01-31\n",
                &["diagnostics:record_listens"][..],
            ),
            (
                "diagnostics:\n  debug: [time]\n  expires: 2027-01-31\n",
                &["diagnostics:record_listens"],
            ),
            (
                "diagnostics:\n  debug: [everything]\n  expires: 2027-01-31\n",
                &["diagnostics:record_listens"],
            ),
        ] {
            let config = crate::recommended::alone("gw.atomos.yaml", "gw", block)
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let ids = derive(&config)
                .into_iter()
                .map(|claim| claim.id)
                .collect::<Vec<_>>();
            assert_eq!(ids, claimed, "{block:?}");
        }
    }
}
