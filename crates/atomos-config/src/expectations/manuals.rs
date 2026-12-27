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

use super::{AddedUnit, Breaker, Check, Expectation, Level, Origin, Section};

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
        not_shipped("man-db.timer", Section::Timer, "OnCalendar=daily"),
        not_shipped(
            "man-db.service",
            Section::Service,
            "ExecStart=/usr/bin/mandb",
        ),
    ]
}

/// That `unit`, of man-db's package, is not in the image: systemd finds no
/// file of it. Broken by one added where systemd reads it before the
/// package's place ([`AddedUnit`]), with `line` in its `section`, and taken
/// away again.
fn not_shipped(unit: &str, section: Section, line: &str) -> Expectation {
    let added = AddedUnit::new(unit);
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!(
                "{} && systemctl daemon-reload",
                added.laid(&[(section, line)])
            ),
            mends: format!("rm {} && systemctl daemon-reload", added.file()),
        },
        id: format!("manuals:not_shipped/{unit}"),
        level: Level::Three,
        origin: Origin::defaulted("manuals"),
        check: Check::CommandOutputContains {
            // The whole answer: `LoadState=not-found` is what `show` says of
            // a unit no file of which is anywhere systemd reads units.
            argv: vec![
                "systemctl".to_owned(),
                "show".to_owned(),
                "--property=LoadState".to_owned(),
                unit.to_owned(),
            ],
            needle: "LoadState=not-found".to_owned(),
        },
    }
}
