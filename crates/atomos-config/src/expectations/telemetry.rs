// SPDX-License-Identifier: Apache-2.0

//! Expectations derived from the project's `telemetry` block (roadmap M7.5,
//! decision 0122): the machine's shipper ships to the receiver the block
//! names, and holds the certificate the keyring gave it.
//!
//! What the shipper read it says once as it starts -- the journal's
//! directory, the receiver, the machine's name -- and the claim asks that
//! line for the receiver, as `dyndns:reads/` asks the dyndns program's. That
//! the journal arrives is the receiver's to say: a booted test's receiver
//! stands for it. That the unit runs, and under its ceiling, is the
//! hardening's claim (`hardening:confined/atomos-node-journal.service`).

use super::{Breaker, Check, Expectation, Level, Origin, Why, covered};
use crate::schema::Config;
use crate::schema::telemetry::UNIT;

/// The credential the keyring gives the unit, as the program names it.
const CREDENTIAL: &str = "telemetry-client";

/// The shipper's journal, this boot's.
fn journal() -> Vec<String> {
    [
        "journalctl",
        "--boot",
        &format!("--unit={UNIT}"),
        "--output=cat",
        "--no-pager",
    ]
    .map(str::to_owned)
    .to_vec()
}

/// What the shipper says it ships to, and the certificate it was given --
/// on a machine that ships its journal, and nothing elsewhere: the warning
/// `unbuilt-telemetry` says why there.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let Some(telemetry) = config
        .telemetry
        .as_ref()
        .filter(|_| config.ships_its_journal())
    else {
        return Vec::new();
    };
    let line = telemetry.value.to.defined.line();
    vec![
        Expectation {
            breaker: Breaker::Unbreakable(
                Why::Said,
                "what the shipper said in this boot's journal when it started, which the \
                 journal keeps until the machine starts again",
            ),
            id: "telemetry:reads/to".to_owned(),
            level: Level::Three,
            origin: Origin::declared("telemetry.to", line),
            check: Check::CommandOutputContains {
                argv: journal(),
                needle: format!(" to {} as ", telemetry.value.to.value),
            },
        },
        // Given by the keyring as the unit started, into its own credential
        // directory: whether the receiver takes it is the receiver's to say.
        Expectation {
            breaker: covered(&format!("/run/credentials/{UNIT}")),
            id: "telemetry:given".to_owned(),
            level: Level::Three,
            origin: Origin::declared("telemetry.to", line),
            check: Check::CommandSucceeds {
                argv: vec![
                    "test".to_owned(),
                    "-s".to_owned(),
                    format!("/run/credentials/{UNIT}/{CREDENTIAL}"),
                ],
            },
        },
    ]
}

#[cfg(test)]
mod tests {
    use super::derive;
    use crate::expectations::Check;

    fn shipping(vault: &str) -> crate::schema::Config {
        crate::recommended::on(
            "domain: office.example.com\ntelemetry:\n  to: https://telemetry.office.example.com\n",
            &format!("vault:\n  unlock: {vault}\n"),
        )
        .unwrap_or_else(|error| panic!("it assembles:\n{}", atomos_error::said(&error)))
    }

    #[test]
    fn a_machine_that_ships_is_asked_what_it_ships_to_and_whether_it_was_given_its_certificate() {
        let claims = derive(&shipping("passphrase"));
        let ids: Vec<&str> = claims.iter().map(|claim| claim.id.as_str()).collect();
        assert_eq!(ids, ["telemetry:reads/to", "telemetry:given"]);
        let Check::CommandOutputContains { needle, .. } = &claims[0].check else {
            panic!("the journal asked");
        };
        assert_eq!(needle, " to https://telemetry.office.example.com as ");
        // The TPM's vault opens at boot as well (decision 0258).
        assert_eq!(derive(&shipping("tpm")).len(), 2);
    }
}
