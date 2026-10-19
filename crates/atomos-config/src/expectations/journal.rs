// SPDX-License-Identifier: Apache-2.0

//! Expectations about the journal (Q-136), and about the owner's rule that
//! everything logs to it.
//!
//! What a running machine is asked: that nothing under `/var/log` is a file of
//! its own beside the journal; that the journal is kept on the pool where
//! there is one -- journald says so itself, when it moves what it held in
//! memory there -- and nowhere but in memory where there is not; and that
//! nothing is handed to a syslog daemon there is none of.
//!
//! What is asked of systemd's own view of the configuration rather than of
//! journald: how long, and how much. journald does not report how long it
//! keeps anything, and the limit it reports is the smaller of the one it was
//! given and what the filesystem leaves -- on a machine with little memory,
//! less than 64 MiB -- so the number it says is not the number it was told.

use super::{Breaker, Check, Expectation, Level, Origin, quoted};
use crate::schema::Config;
use crate::schema::journal::Journal;
use crate::schema::journal::{DIRECTORY, SUBVOLUME, for_journald};

/// The one login record a machine keeps under `/var/log` (Q-145): `sshd`'s,
/// through libwtmpdb, at every login -- the named exception to everything
/// logging to the journal (CONTRIBUTING §12d). `wtmp`, `btmp` and `lastlog`
/// are not in the image, and nothing makes them.
const LOGIN_RECORDS: &[&str] = &["/var/log/wtmp.db"];

/// Where the logs a program keeps of its own would be.
const LOGS: &str = "/var/log";

/// What systemd makes of journald's configuration, every file in its place.
fn journald_conf() -> Vec<String> {
    ["systemd-analyze", "cat-config", "systemd/journald.conf"]
        .map(str::to_owned)
        .to_vec()
}

/// What journald has said about itself this boot: where it keeps the journal
/// and how much of it.
fn journald_said() -> Vec<String> {
    [
        "journalctl",
        "--boot",
        "--unit",
        "systemd-journald.service",
        "--output",
        "cat",
    ]
    .map(str::to_owned)
    .to_vec()
}

pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    let written = config.journal.as_ref().map(|journal| &journal.value);
    let mut out = vec![
        Expectation {
            breaker: Breaker::OfItsKind,
            id: "journal:no_log_files".to_owned(),
            // What the machine does once it runs: nothing writes a file of
            // its own where logs are kept.
            level: Level::Three,
            origin: Origin::defaulted("journal"),
            check: Check::NoLogFiles {
                root: LOGS.to_owned(),
                excused: std::iter::once(DIRECTORY)
                    .chain(LOGIN_RECORDS.iter().copied())
                    .map(str::to_owned)
                    .collect(),
            },
        },
        Expectation {
            breaker: Breaker::OfItsKind,
            id: "journal:not_forwarded".to_owned(),
            // Debian has journald hand every line to a syslog daemon, and an
            // atomos machine has none: what is in effect never says so.
            level: Level::Two,
            origin: Origin::defaulted("journal"),
            check: Check::CommandOutputExcludes {
                argv: journald_conf(),
                needle: "ForwardToSyslog=yes".to_owned(),
            },
        },
        Expectation {
            breaker: Breaker::OfItsKind,
            id: "journal:read_whole".to_owned(),
            // journald names a file of its configuration only to say a line
            // of it was not read: an unknown key, a value it could not parse.
            level: Level::Three,
            origin: Origin::defaulted("journal"),
            check: Check::CommandOutputExcludes {
                argv: journald_said(),
                needle: "journald.conf.d/".to_owned(),
            },
        },
        Expectation {
            breaker: Breaker::OfItsKind,
            id: "journal:compressed".to_owned(),
            level: Level::Two,
            origin: Origin::defaulted("journal"),
            check: Check::CommandOutputContains {
                argv: journald_conf(),
                needle: "Compress=yes".to_owned(),
            },
        },
        Expectation {
            breaker: Breaker::OfItsKind,
            id: "journal:in_memory_at_most".to_owned(),
            level: Level::Two,
            origin: Origin::defaulted("journal"),
            check: Check::CommandOutputContains {
                argv: journald_conf(),
                needle: format!(
                    "RuntimeMaxUse={}",
                    for_journald(crate::schema::journal::IN_MEMORY)
                ),
            },
        },
        Expectation {
            breaker: Breaker::OfItsKind,
            id: "journal:keep".to_owned(),
            level: Level::Two,
            origin: Origin::written(
                "journal.keep",
                written
                    .and_then(|journal| journal.keep.as_ref())
                    .map(|keep| keep.defined.line()),
            ),
            check: Check::CommandOutputContains {
                argv: journald_conf(),
                needle: format!("MaxRetentionSec={}d", config.journal_keeps()),
            },
        },
    ];
    out.extend(where_kept(config, written));
    out
}

/// Where the journal is kept: on the first pool, its subvolume mounted
/// `noexec` and as large as `size` says; or nowhere but in memory.
fn where_kept(config: &Config, written: Option<&Journal>) -> Vec<Expectation> {
    let mut out = Vec::new();
    let Some(pool) = config.journal_pool() else {
        // Nowhere but in memory: journald never says it moved the journal
        // anywhere.
        out.push(Expectation {
            breaker: Breaker::OfItsKind,
            id: "journal:kept".to_owned(),
            level: Level::Three,
            origin: Origin::defaulted("storage.pools"),
            check: Check::CommandOutputExcludes {
                argv: journald_said(),
                needle: "System Journal (".to_owned(),
            },
        });
        return out;
    };

    let on_the_pool = Origin::declared("storage.pools.name", pool.name.defined.line());
    out.push(Expectation {
        breaker: Breaker::OfItsKind,
        id: "journal:kept".to_owned(),
        level: Level::Three,
        origin: on_the_pool.clone(),
        check: Check::CommandOutputContains {
            argv: journald_said(),
            needle: format!("System Journal ({DIRECTORY}/"),
        },
    });
    // The pool's subvolume, and nothing on it that runs: the journal's files
    // are read, never executed.
    for (facet, option) in [
        ("subvol", format!("subvol=/{SUBVOLUME}")),
        ("noexec", "noexec".to_owned()),
    ] {
        out.push(Expectation {
            breaker: Breaker::OfItsKind,
            id: format!("journal:{facet}"),
            level: Level::Three,
            origin: on_the_pool.clone(),
            check: Check::CommandSucceeds {
                argv: vec![
                    "sh".to_owned(),
                    "-c".to_owned(),
                    format!(
                        "findmnt -n -o OPTIONS {} | tr , '\\n' | grep -qx {}",
                        quoted(DIRECTORY),
                        quoted(&option)
                    ),
                ],
            },
        });
    }
    if let Some((size, bytes)) = written
        .and_then(|journal| journal.size.as_ref())
        .zip(written.and_then(Journal::size_bytes))
    {
        out.push(Expectation {
            breaker: Breaker::OfItsKind,
            id: "journal:size".to_owned(),
            level: Level::Two,
            origin: Origin::declared("journal.size", size.defined.line()),
            check: Check::CommandOutputContains {
                argv: journald_conf(),
                needle: format!("SystemMaxUse={}", for_journald(bytes)),
            },
        });
    }
    out
}
