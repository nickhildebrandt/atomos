// SPDX-License-Identifier: Apache-2.0

//! The claims about how every image finds an account systemd makes up for a
//! service (Q-232): the package that answers by name, and the machine's way
//! of finding accounts asking it.

use atomos_test_world::claim::Argv;

use super::{Breaker, Check, Expectation, Level, Origin, Outcome};

/// What every image claims about finding its made-up accounts.
pub(super) fn derive() -> Vec<Expectation> {
    vec![
        Expectation {
            breaker: super::off_the_list("libnss-systemd"),
            id: "nss:installed".to_owned(),
            level: Level::Two,
            origin: Origin::defaulted("nss"),
            check: super::installed("libnss-systemd"),
        },
        Expectation {
            // The word taken out of the line, and the file put back as it
            // was: a machine that no longer asks systemd finds no account
            // of a service's by its name.
            breaker: Breaker::Commands {
                breaks: "cp /etc/nsswitch.conf /run/atomos-nsswitch.kept && sed -i \
                         '/^passwd:/s/ systemd//' /etc/nsswitch.conf"
                    .to_owned(),
                mends: "cp /run/atomos-nsswitch.kept /etc/nsswitch.conf".to_owned(),
                outcome: Outcome::Otherwise,
            },
            id: "nss:asked".to_owned(),
            level: Level::Two,
            origin: Origin::defaulted("nss"),
            // Debian's package writes the word into the line when it is
            // installed; this asks that it is there.
            check: Check::CommandSucceeds {
                argv: Argv::new(
                    "grep".to_owned(),
                    vec![
                        "-qE".to_owned(),
                        "^passwd:.*[[:space:]]systemd([[:space:]]|$)".to_owned(),
                        "/etc/nsswitch.conf".to_owned(),
                    ],
                ),
            },
        },
    ]
}
