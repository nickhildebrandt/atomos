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

use super::{Breaker, Check, Expectation, Level, Origin, Why, answers, quoted};
use crate::schema::Config;
use crate::schema::journal::Journal;
use crate::schema::journal::{DATASET, DIRECTORY, for_journald};
use crate::schema::storage::dataset;

/// The one login record a machine keeps under `/var/log` (Q-145): `sshd`'s,
/// through libwtmpdb, at every login -- the named exception to everything
/// logging to the journal (CONTRIBUTING §12d). `wtmp`, `btmp` and `lastlog`
/// are not in the image, and nothing makes them.
const LOGIN_RECORDS: &[&str] = &["/var/log/wtmp.db"];

/// Where journald keeps the journal in memory, on a machine with no pool.
const VOLATILE_DIRECTORY: &str = "/run/log/journal";

/// Where the logs a program keeps of its own would be.
const LOGS: &str = "/var/log";

/// What systemd makes of journald's configuration, every file in its place --
/// the value in effect for `key` the last it assigns, as later files override
/// earlier ones -- held to `held`: a script that fails where it does not hold.
fn in_effect(key: &str, held: &str) -> Check {
    Check::CommandSucceeds {
        argv: vec![
            "sh".to_owned(),
            "-c".to_owned(),
            format!(
                "value=$(systemd-analyze cat-config systemd/journald.conf | sed -n 's/^{key}=//p' \
                 | tail -n 1) && {held}"
            ),
        ],
    }
}

/// The value in effect for `key` is `value`.
fn is(key: &str, value: &str) -> Check {
    in_effect(key, &format!("test \"$value\" = {}", quoted(value)))
}

/// A breaker that sets `key` to `value` in a file of journald's
/// configuration read after every other, and takes it away (Q-230).
fn set(key: &str, value: &str) -> Breaker {
    let file = "/run/systemd/journald.conf.d/zz-atomos-broken.conf";
    Breaker::Commands {
        breaks: format!(
            "mkdir -p /run/systemd/journald.conf.d && printf %s {} > {file}",
            quoted(&format!("[Journal]\n{key}={value}\n"))
        ),
        mends: format!("rm {file}"),
    }
}

/// What journald says when it starts, which stays in the boot's journal.
const SAID_AT_BOOT: &str = "what journald said when it started, which stays in this boot's journal: \
                            broken, it could not be mended without a reboot";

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

/// What the journal claims: no log file of its own beside it, kept on the pool
/// where there is one and in memory where there is not, and nothing handed to
/// a syslog daemon.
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
            breaker: set("ForwardToSyslog", "yes"),
            id: "journal:not_forwarded".to_owned(),
            // Debian has journald hand every line to a syslog daemon, and an
            // atomos machine has none: what is in effect never says so.
            level: Level::Two,
            origin: Origin::defaulted("journal"),
            check: in_effect("ForwardToSyslog", "test \"$value\" != yes"),
        },
        Expectation {
            breaker: Breaker::Unbreakable(Why::Said, SAID_AT_BOOT),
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
            breaker: set("Compress", "no"),
            id: "journal:compressed".to_owned(),
            level: Level::Two,
            origin: Origin::defaulted("journal"),
            check: is("Compress", "yes"),
        },
        Expectation {
            breaker: set("RuntimeMaxUse", "1G"),
            id: "journal:in_memory_at_most".to_owned(),
            level: Level::Two,
            origin: Origin::defaulted("journal"),
            check: is(
                "RuntimeMaxUse",
                &for_journald(crate::schema::journal::IN_MEMORY),
            ),
        },
        Expectation {
            breaker: set(
                "MaxRetentionSec",
                if config.journal_keeps() == 1 {
                    "2d"
                } else {
                    "1d"
                },
            ),
            id: "journal:keep".to_owned(),
            level: Level::Two,
            origin: Origin::written(
                "journal.keep",
                written
                    .and_then(|journal| journal.keep.as_ref())
                    .map(|keep| keep.defined.line()),
            ),
            check: is("MaxRetentionSec", &format!("{}d", config.journal_keeps())),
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
            breaker: Breaker::Unbreakable(Why::Said, SAID_AT_BOOT),
            id: "journal:kept".to_owned(),
            level: Level::Three,
            origin: Origin::defaulted("storage.pools"),
            check: Check::CommandOutputExcludes {
                argv: journald_said(),
                needle: "System Journal (".to_owned(),
            },
        });
        // Readable by `adm` there too: tmpfiles sets the same ACL on the
        // journal in memory, which a tmpfs carries (Q-305).
        out.push(Expectation {
            breaker: Breaker::OfItsKind,
            id: "journal:readable_by_adm".to_owned(),
            level: Level::Three,
            origin: Origin::defaulted("storage.pools"),
            check: Check::FileAcl {
                path: VOLATILE_DIRECTORY.to_owned(),
                entry: "group:adm:r-x".to_owned(),
            },
        });
        return out;
    };

    let on_the_pool = Origin::declared("storage.pools.name", pool.name.defined.line());
    out.push(boot_kept(on_the_pool.clone()));
    out.push(Expectation {
        breaker: Breaker::Unbreakable(Why::Said, SAID_AT_BOOT),
        id: "journal:kept".to_owned(),
        level: Level::Three,
        origin: on_the_pool.clone(),
        check: Check::CommandOutputContains {
            argv: journald_said(),
            needle: format!("System Journal ({DIRECTORY}/"),
        },
    });
    // Readable by the group `adm`, as Debian's systemd has tmpfiles set at
    // every boot: an ACL, which no image carries (Q-305), so it is the boot
    // that puts it there.
    out.push(Expectation {
        breaker: Breaker::OfItsKind,
        id: "journal:readable_by_adm".to_owned(),
        level: Level::Three,
        origin: on_the_pool.clone(),
        check: Check::FileAcl {
            path: DIRECTORY.to_owned(),
            entry: "group:adm:r-x".to_owned(),
        },
    });
    // The pool's dataset, whole -- `data/atomos-journal` is not
    // `data/atomos-journal-old` -- and nothing on it that runs: the
    // journal's files are read, never executed.
    out.push(Expectation {
        breaker: Breaker::Unbreakable(
            Why::StoodOn,
            "which dataset is mounted there is the mount itself: another would move the journal \
             from under journald",
        ),
        id: "journal:dataset".to_owned(),
        level: Level::Three,
        origin: on_the_pool.clone(),
        check: answers(
            &format!("findmnt -n -o SOURCE {}", quoted(DIRECTORY)),
            &dataset(&pool.name.value, DATASET),
        ),
    });
    out.push(Expectation {
        breaker: Breaker::Commands {
            breaks: format!("mount -o remount,exec {}", quoted(DIRECTORY)),
            mends: format!("mount -o remount,noexec {}", quoted(DIRECTORY)),
        },
        id: "journal:noexec".to_owned(),
        level: Level::Three,
        origin: on_the_pool.clone(),
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                format!(
                    "findmnt -n -o OPTIONS {} | tr , '\\n' | grep -qx noexec",
                    quoted(DIRECTORY)
                ),
            ],
        },
    });
    if let Some((size, bytes)) = written
        .and_then(|journal| journal.size.as_ref())
        .zip(written.and_then(Journal::size_bytes))
    {
        out.push(Expectation {
            breaker: set("SystemMaxUse", "1"),
            id: "journal:size".to_owned(),
            level: Level::Two,
            origin: Origin::declared("journal.size", size.defined.line()),
            check: is("SystemMaxUse", &for_journald(bytes)),
        });
    }
    out
}

/// What journald writes now goes to the kept journal (Q-287): a line of this
/// boot's, said and synced, found there. A pool filled once left journald
/// writing nowhere for the rest of the boot. Broken by telling journald to
/// write to memory, mended by moving it back.
fn boot_kept(origin: Origin) -> Expectation {
    Expectation {
        breaker: Breaker::Commands {
            breaks: "journalctl --relinquish-var".to_owned(),
            mends: "journalctl --flush".to_owned(),
        },
        id: "journal:boot_kept".to_owned(),
        level: Level::Three,
        origin,
        check: Check::CommandSucceeds {
            argv: vec![
                "sh".to_owned(),
                "-c".to_owned(),
                format!(
                    "mark=\"kept $(cat /proc/sys/kernel/random/uuid)\"; \
                     echo \"$mark\" | systemd-cat -t atomos-claim && journalctl --sync && \
                     journalctl --directory={} --boot --quiet --output=cat \
                     --identifier=atomos-claim | grep -qxF \"$mark\"",
                    quoted(DIRECTORY)
                ),
            ],
        },
    }
}
