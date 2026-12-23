// SPDX-License-Identifier: Apache-2.0

//! The claim that the documentation in the image can be read.
//!
//! Not derived from a field, because there is none: §11b, and an option here
//! would be an option somebody turns off to save a few megabytes and regrets at
//! three in the morning. It is a promise this project makes about every image —
//! **`man nft` works** — and an unchecked promise is a sentence in a document.
//!
//! `nft` is the page it asks about rather than a page of its own choosing: the
//! firewall is on every machine this project builds (§12), so its manual page is
//! the one that is always there to find.

use atomos_test_world::claim::Argv;

use super::{Breaker, Check, Expectation, Level, Origin};

/// What every image promises about its own documentation.
pub(super) fn derive() -> Vec<Expectation> {
    vec![
        Expectation {
            // The page asked for, moved aside.
            breaker: Breaker::Commands {
                breaks: "mv /usr/share/man/man8/nft.8.gz /run/atomos-broken-nft.8.gz".to_owned(),
                mends: "mv /run/atomos-broken-nft.8.gz /usr/share/man/man8/nft.8.gz".to_owned(),
            },
            id: "manuals:readable".to_owned(),
            level: Level::Three,
            origin: Origin::defaulted("manuals"),
            check: Check::CommandOutputContains {
                // `-w` asks where the page is rather than formatting it, which is
                // the same question with no pager in the way.
                argv: Argv::new("man".to_owned(), vec!["-w".to_owned(), "nft".to_owned()]),
                // The path, not the name: `man` says `No manual entry for nft` when
                // it finds nothing, and a needle that appears in the failure is a
                // claim that proves nothing.
                needle: "/usr/share/man/".to_owned(),
            },
        },
        // And the index the pages need is made when the image is, not by a
        // timer on a machine that rebuilds nothing: the module unlinks it,
        // and the machine is asked whether that held, as for apt's timers.
        Expectation {
            breaker: Breaker::Commands {
                breaks: "systemctl enable --quiet man-db.timer".to_owned(),
                mends: "systemctl disable --quiet man-db.timer".to_owned(),
            },
            id: "manuals:not_periodic/man-db.timer".to_owned(),
            level: Level::Three,
            origin: Origin::defaulted("manuals"),
            check: Check::CommandOutputContains {
                argv: Argv::new(
                    "systemctl".to_owned(),
                    vec!["is-enabled".to_owned(), "man-db.timer".to_owned()],
                ),
                needle: "disabled".to_owned(),
            },
        },
    ]
}
