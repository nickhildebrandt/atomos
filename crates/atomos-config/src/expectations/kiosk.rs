// SPDX-License-Identifier: Apache-2.0

//! The kiosk, claimed on the running machine (Q-109).
//!
//! That it **runs**: the unit is up, which with Weston telling systemd itself
//! means the compositor has the screen. That it **shows the page, as the
//! account**: a Chromium runs as that account with the page's address -- the
//! process, not the unit file, because a unit that names a user and a page is
//! a unit and not a screen. And that it is **confined as described**: the
//! baseline as systemd reads it, with the three differences a browser is and
//! nothing else moved.
//!
//! What is on the screen, in which language and on which keyboard, is the
//! acceptance test's to see: it reads the guest's display, and a machine
//! cannot look at its own screen from inside.

use super::services::BASELINE_AS_SYSTEMD_SHOWS;
use super::{Check, Expectation, Level, Origin};
use crate::schema::Config;
use crate::schema::kiosk::UNIT;

/// What a browser is, against the baseline, as systemd shows it: its scripts
/// compiled while it runs, `/proc` read beyond the processes, and the three
/// namespaces its sandbox is made of.
const A_BROWSER: &[(&str, &str)] = &[
    ("MemoryDenyWriteExecute", "no"),
    ("ProcSubset", "all"),
    ("RestrictNamespaces", "net pid user"),
];

/// That the kiosk runs, shows its page as its account, and is confined.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let Some(kiosk) = &config.kiosk else {
        return Vec::new();
    };
    let (user, url) = (&kiosk.user.value, &kiosk.url.value);
    // A process of the account's, started as chromium with the page: looked
    // for in /proc, the account by name and the program and the address as
    // words of its command line. Not by the process's name, which Chromium
    // changes to that of its main thread; and the words split at spaces as
    // well, because Chromium writes its command line back as one string. An
    // address holds no space (`kiosk.url` is checked for that).
    let showing = format!(
        "for process in /proc/[0-9]*; do \
         [ \"$(stat -c %U \"$process\" 2>/dev/null)\" = {} ] || continue; \
         words=$(tr '\\0 ' '\\n\\n' < \"$process/cmdline\" 2>/dev/null) || continue; \
         case \"$(printf '%s\\n' \"$words\" | head -n 1)\" in */chromium) ;; *) continue ;; esac; \
         printf '%s\\n' \"$words\" | grep -qxF -- {} && exit 0; \
         done; exit 1",
        quoted(user),
        quoted(url)
    );
    vec![
        Expectation {
            id: "kiosk:running".to_owned(),
            level: Level::Three,
            origin: Origin::defaulted("kiosk"),
            check: Check::CommandOutputContains {
                argv: vec![
                    "systemctl".to_owned(),
                    "show".to_owned(),
                    "--property=ActiveState".to_owned(),
                    format!("{UNIT}.service"),
                ],
                needle: "ActiveState=active".to_owned(),
            },
        },
        Expectation {
            id: "kiosk:shows".to_owned(),
            level: Level::Three,
            origin: Origin::declared("kiosk.url", kiosk.url.defined.line()),
            check: Check::CommandSucceeds {
                argv: vec!["sh".to_owned(), "-c".to_owned(), showing],
            },
        },
        hardened(Origin::declared("kiosk.user", kiosk.user.defined.line())),
    ]
}

/// A word as `sh` reads it back: in single quotes, and each single quote in it
/// closed, escaped and opened again -- an address may hold one.
fn quoted(word: &str) -> String {
    format!("'{}'", word.replace('\'', "'\\''"))
}

/// The baseline as systemd reads the kiosk's unit, with a browser's three
/// differences and every other property where it was.
fn hardened(origin: Origin) -> Expectation {
    let expected: Vec<String> = BASELINE_AS_SYSTEMD_SHOWS
        .iter()
        .map(|&(property, value)| {
            let value = A_BROWSER
                .iter()
                .find(|(lifted, _)| *lifted == property)
                .map_or(value, |&(_, instead)| instead);
            format!("'{property}={value}'")
        })
        .collect();
    let properties: Vec<&str> = BASELINE_AS_SYSTEMD_SHOWS
        .iter()
        .map(|&(property, _)| property)
        .collect();
    // Sorted on both sides: systemd prints them in an order of its own.
    let script = format!(
        "[ \"$(systemctl show --property={} {UNIT}.service | sort)\" = \"$(printf '%s\\n' {} | \
         sort)\" ]",
        properties.join(","),
        expected.join(" ")
    );
    Expectation {
        id: "kiosk:hardened".to_owned(),
        level: Level::Two,
        origin,
        check: Check::CommandSucceeds {
            argv: vec!["sh".to_owned(), "-c".to_owned(), script],
        },
    }
}
