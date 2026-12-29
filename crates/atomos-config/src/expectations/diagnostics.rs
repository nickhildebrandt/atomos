// SPDX-License-Identifier: Apache-2.0

//! The claims of a machine whose image raises the detail of components
//! (decision 0352): systemd gives each service the build raised
//! `DEBUG_INVOCATION=1`, and what they say at debug arrives -- each raised
//! program of atomos's that runs has said into the record, from inside its
//! unit, that it says its debug entries (`detail-raised`), and where
//! `system` is raised the service manager's debug is in the journal -- and
//! the diagnostic record's journald listens. A machine without the block
//! claims nothing here: nothing of it is raised, and nothing listens.

use super::{Breaker, Check, Expectation, Level, Origin, Outcome};
use crate::schema::Config;

/// The drop-in the build writes over each service it raises, as systemd
/// names it among a unit's drop-ins.
const DROP_IN: &str = "50-atomos-diagnostics.conf";

/// The record's socket unit, which `sockets.target` wants.
const RECORD_UNIT: &str = "systemd-journald@atomos-record.socket";

/// A shell loop over every service systemd has loaded whose drop-ins hold
/// the build's -- by its own name, its template's or a prefix of its name
/// -- each in `$unit`, running `body`, and counting them in `$raised`.
fn each_raised(body: &str) -> String {
    format!(
        "raised=0; for unit in $(systemctl list-units --type=service --all --plain \
         --no-legend | cut -d' ' -f1); do case \"$(systemctl show --property=DropInPaths \
         --value \"$unit\")\" in *{DROP_IN}*) raised=$((raised + 1)); {body};; esac; done"
    )
}

/// What the record holds of each raised program of atomos's that runs:
/// the services among the raised whose program is atomos's and that are
/// active, each in `$atomos`; and of those, one at least -- where any runs
/// -- whose `detail-raised` entry of this boot is in the record. A raised
/// program sends its debug there from inside its unit, so the entry shows
/// the record's socket reachable there, not only the signal set.
fn arrived() -> String {
    format!(
        "{{ atomos=; {}; found=; for unit in $atomos; do journalctl --namespace=atomos-record \
         --boot --quiet --lines=1 \"_SYSTEMD_UNIT=$unit\" MESSAGE_ID={} | grep -q . && \
         found=1; done; [ -z \"$atomos\" ] || [ -n \"$found\" ]; }}",
        each_raised(
            "systemctl is-active --quiet \"$unit\" && systemctl show --property=ExecStart \
             --value \"$unit\" | grep -q /atomos- && atomos=\"$atomos $unit\""
        ),
        DETAIL_RAISED_ID
    )
}

/// The identifier of the message `detail-raised`, as journald files it
/// (`MESSAGE_ID`): the claim reads what the journal's catalogue raises at
/// its one place, `atomos_journal`'s journal of a raised program (C-WARNINGS-2),
/// and its test holds the two the same.
const DETAIL_RAISED_ID: &str = "835d4d3e00c04f1d887ac29016e87dec";

/// What the journal holds of the service manager at debug this boot,
/// where `system` is raised: what no namespace takes.
const MANAGER_AT_DEBUG: &str = "journalctl --boot --quiet --lines=1 _PID=1 PRIORITY=7 | grep -q .";

/// What a machine whose image raises detail claims.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let Some(block) = &config.diagnostics else {
        return Vec::new();
    };
    let raised = || Origin::placed("diagnostics.debug", &block.value.debug);
    let manager = if block.value.raises(crate::schema::diagnostics::SYSTEM) {
        format!(" && {MANAGER_AT_DEBUG}")
    } else {
        String::new()
    };
    vec![
        Expectation {
            // Each service's environment, as systemd made it of the unit and
            // its drop-ins: another value said after the build's replaces it.
            breaker: Breaker::Commands {
                breaks: format!(
                    "{} && systemctl daemon-reload",
                    each_raised(
                        "mkdir -p /run/systemd/system/$unit.d && printf \
                         '[Service]\\nEnvironment=DEBUG_INVOCATION=0\\n' > \
                         /run/systemd/system/$unit.d/zz-atomos-broken.conf"
                    )
                ),
                mends: "rm /run/systemd/system/*.service.d/zz-atomos-broken.conf && systemctl \
                        daemon-reload"
                    .to_owned(),
                outcome: Outcome::Otherwise,
            },
            id: "diagnostics:detail_reaches_every_component".to_owned(),
            level: Level::Two,
            origin: raised(),
            check: Check::CommandSucceeds {
                argv: vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    format!(
                        "{} && test \"$raised\" -gt 0 && {}{manager}",
                        each_raised(
                            "systemctl show --property=Environment --value \"$unit\" | tr ' ' \
                             '\\n' | grep -qx DEBUG_INVOCATION=1 || exit 1"
                        ),
                        arrived()
                    ),
                ],
            },
        },
        Expectation {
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
                argv: ["systemctl", "is-active", "--quiet", RECORD_UNIT]
                    .map(str::to_owned)
                    .to_vec(),
            },
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::{Check, DETAIL_RAISED_ID, MANAGER_AT_DEBUG, derive};

    /// Verifies: decision 0352 (the review's finding 6). Technique:
    /// equivalence-partitioning: `system` raised, by name and within
    /// `everything`, and not. Oracle: specification.
    ///
    /// The service manager's debug is asked of the journal where `system`
    /// is raised, and only there.
    #[test]
    fn the_manager_s_debug_is_asked_where_the_system_is_raised() {
        for (debug, asked) in [
            ("[everything]", true),
            ("[system]", true),
            ("[time]", false),
        ] {
            let config = crate::recommended::alone(
                "gw.atomos.yaml",
                "gw",
                &format!("diagnostics:\n  debug: {debug}\n  expires: 2027-01-31\n"),
            )
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            let claims = derive(&config);
            let Check::CommandSucceeds { argv } = &claims[0].check else {
                panic!("{:?}", claims[0].check);
            };
            assert_eq!(
                argv[2].contains(MANAGER_AT_DEBUG),
                asked,
                "{debug}: {argv:?}"
            );
        }
    }

    /// Verifies: decision 0352 (the review's finding 6). Technique: one
    /// case. Oracle: the journal's catalogue.
    ///
    /// The claim looks for the entry a raised program says by the
    /// catalogue's own identifier of it.
    #[test]
    fn the_claim_reads_the_catalogue_s_detail_raised() {
        assert_eq!(
            DETAIL_RAISED_ID,
            atomos_journal::message::id(&atomos_journal::message::journal::DETAIL_RAISED)
        );
    }
}
