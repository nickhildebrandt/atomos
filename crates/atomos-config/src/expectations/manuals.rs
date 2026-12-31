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

use super::{Breaker, Check, Expectation, Level, Origin, Outcome, Section, not_shipped};
use crate::expectations::subjects::Id;

/// What every image promises about its own documentation.
pub(super) fn derive() -> Vec<Expectation> {
    vec![
        Expectation {
            // The page asked for, moved aside.
            breaker: Breaker::Commands {
                breaks: "mv /usr/share/man/man8/nft.8.gz /run/atomos-broken-nft.8.gz".to_owned(),
                mends: "mv /run/atomos-broken-nft.8.gz /usr/share/man/man8/nft.8.gz".to_owned(),
                outcome: Outcome::Otherwise,
            },
            id: Id::of("manuals:readable"),
            level: Level::Three,
            origin: Origin::defaulted("manuals"),
            check: Check::CommandOutputContains {
                // The page formatted, as somebody at the console reads it: man
                // finds it, groff sets it, and `cat` stands in for the pager. A
                // groff file left out of the image wrongly fails it, which a
                // `man -w` that only finds the page never would.
                argv: vec!["man".to_owned(), "--pager=cat".to_owned(), "nft".to_owned()],
                // A heading on a line of its own, as groff sets it: the page's
                // source says `.SH "SYNOPSIS"`, and `man` says `No manual entry
                // for nft` when it finds nothing -- a needle that appears in a
                // failure is a claim that proves nothing.
                needle: "\nSYNOPSIS\n".to_owned(),
            },
        },
        // And the index the pages need is made when the image is, not by a
        // timer on a machine that rebuilds nothing: dpkg leaves the timer and
        // its service out of man-db's package, and the machine is asked
        // whether systemd knows either.
        not_shipped(
            "manuals",
            Origin::defaulted("manuals"),
            "man-db.timer",
            Section::Timer,
            "OnCalendar=daily",
        ),
        not_shipped(
            "manuals",
            Origin::defaulted("manuals"),
            "man-db.service",
            Section::Service,
            "ExecStart=/usr/bin/mandb",
        ),
    ]
}
