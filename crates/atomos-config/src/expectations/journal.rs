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
//! Where the journal is kept, it is sealed (Q-439, decision 0255): from the
//! moment the clock is trusted every file journald begins carries its seal,
//! the sealing key is root's alone, and the escrow of the key that verifies
//! it lies beside it. That the seal holds against a changed file is asked by
//! an administrator with the escrowed key, off the machine: the acceptance
//! test does so across reboots with a wrong clock, and breaks it with a byte
//! flipped in a file sealed before.
//!
//! What is asked of systemd's own view of the configuration rather than of
//! journald: how long, and how much. journald does not report how long it
//! keeps anything, and the limit it reports is the smaller of the one it was
//! given and what the filesystem leaves -- on a machine with little memory,
//! less than 64 MiB -- so the number it says is not the number it was told.

use atomos_vault::sealing::{CONTINUOUS, ESCROW, SEALING_KEY};

use super::{Breaker, Check, Expectation, Level, Origin, Why, answers, quoted};
use crate::schema::Config;
use crate::schema::backup::DATASETS;
use crate::schema::journal::{
    DATASET, DIRECTORY, PRESENTED, SEALING_DATASET, SEALING_DIRECTORY, for_journald,
};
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
            origin: Origin::declared("journal.keep", config.journal.value.keep.defined.line()),
            check: is("MaxRetentionSec", &format!("{}d", config.journal_keeps())),
        },
    ];
    out.extend(where_kept(config));
    out
}

/// Where the journal is kept: on the state pool, its dataset mounted
/// `noexec`; or nowhere but in memory.
fn where_kept(config: &Config) -> Vec<Expectation> {
    let mut out = Vec::new();
    let Some(pool) = config.journal_pool() else {
        // Nowhere but in memory: journald never says it moved the journal
        // anywhere.
        out.push(Expectation {
            breaker: Breaker::Unbreakable(Why::Said, SAID_AT_BOOT),
            id: "journal:kept".to_owned(),
            level: Level::Three,
            origin: Origin::defaulted("pools"),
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
            origin: Origin::defaulted("pools"),
            check: Check::FileAcl {
                path: VOLATILE_DIRECTORY.to_owned(),
                entry: "group:adm:r-x".to_owned(),
            },
        });
        return out;
    };

    let on_the_pool = Origin::declared("pools.name", pool.name.defined.line());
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
    out.push(sealed(config, on_the_pool.clone()));
    out.push(one_file(config, on_the_pool.clone()));
    out.push(never_snapshotted(
        config,
        &pool.name.value,
        on_the_pool.clone(),
    ));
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
                     echo \"$mark\" | systemd-cat -t atomos-claim && journalctl --sync && {}",
                    super::reading::says_line(
                        &format!(
                            "--directory={} --boot --quiet --output=cat --identifier=atomos-claim",
                            quoted(DIRECTORY)
                        ),
                        "\"$mark\"",
                        super::reading::LATE
                    )
                ),
            ],
        },
    }
}

/// The machine's own journal directory, as a script on it names it.
const OWN: &str = "/var/log/journal/$(cat /etc/machine-id)";

/// The journal sealed (Q-439, decisions 0083 and 0255): its sealing key
/// root's alone, kept in its own dataset; the link journald reads it through
/// leading there by way of [`PRESENTED`], which is there only while the
/// clock is trusted; the escrow of its verification key beside the journal;
/// and the file journald writes now sealed continuously ([`CONTINUOUS`]: the
/// one IACR ePrint 2023/867's correction verifies). Each boot's first file,
/// written before the clock is trusted, is not sealed, and a file sealed
/// before is never reopened: that the sealed files verify, and that a
/// changed one does not, is asked by an administrator with the escrowed key,
/// off the machine. That nothing copies the key is [`never_snapshotted`]'s.
/// Broken by journald told not to seal and restarted, which has the unit
/// that presents the key begin a file without it; mended by journald
/// sealing again and restarted. Where the machine does not seal its
/// journal, said to be not built, and why.
fn sealed(config: &Config, origin: Origin) -> Expectation {
    let broken = "/run/systemd/journald.conf.d/zz-atomos-broken.conf";
    let kept = format!("{SEALING_DIRECTORY}/{SEALING_KEY}");
    let check = Check::CommandSucceeds {
        argv: vec![
            "sh".to_owned(),
            "-c".to_owned(),
            format!(
                "test \"$(readlink {OWN}/{SEALING_KEY})\" = {presented} && \
                 test \"$(readlink {presented})\" = {kept} && \
                 test \"$(stat -c %a:%U {kept})\" = 600:root && \
                 head -n 1 {OWN}/{ESCROW} | grep -qx 'atomos project vault' && \
                 journalctl --header --file={OWN}/system.journal \
                 | grep -Eq '^Compatible flags:.* {CONTINUOUS}( |$)'",
                presented = quoted(&format!("{PRESENTED}/{SEALING_KEY}")),
                kept = quoted(&kept),
            ),
        ],
    };
    let check = if config.seals_its_journal() {
        check
    } else {
        Check::Unbuilt {
            why: unsealed(config).to_owned(),
            claim: Box::new(check),
        }
    };
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!(
                "mkdir -p /run/systemd/journald.conf.d && printf %s {} > {broken} && \
                 systemctl restart systemd-journald",
                quoted("[Journal]\nSeal=no\n")
            ),
            mends: format!("rm {broken} && systemctl restart systemd-journald"),
        },
        id: "journal:sealed".to_owned(),
        level: Level::Three,
        origin,
        check,
    }
}

/// One sealed file for everybody where the journal is sealed (decision
/// 0255): `SplitMode=none` in effect, so that journald keeps no file of a
/// person's, which would share the sealing key's state with the machine's
/// and fail. Broken by splitting by user again; where the machine does not
/// seal its journal, said to be not built, and why.
fn one_file(config: &Config, origin: Origin) -> Expectation {
    let check = is("SplitMode", "none");
    let check = if config.seals_its_journal() {
        check
    } else {
        Check::Unbuilt {
            why: unsealed(config).to_owned(),
            claim: Box::new(check),
        }
    };
    Expectation {
        breaker: set("SplitMode", "uid"),
        id: "journal:one_file".to_owned(),
        level: Level::Two,
        origin,
        check,
    }
}

/// The snapshot a breaker takes of a dataset nothing may snapshot.
const BROKEN_BY: &str = "taken-by-a-breaker";

/// No copy of the journal's sealing key anywhere on the machine (Q-439,
/// Q-454): of each dataset [`Config::never_snapshotted`] names, no snapshot
/// -- one would keep an older epoch's key, from which every later one is
/// derived -- and no power of ZFS's delegated over it, on it or on its pool,
/// so that none of the backup's accounts, which snapshot and send by
/// delegation alone, could take one; and where the machine is backed up,
/// the backup's list of its pool's datasets, which is all its snapshots,
/// sends and restores take, there and naming none of them. Broken by a
/// snapshot of each, mended by destroying it. Where the machine does not
/// seal its journal, said to be not built, and why -- of the sealing key's
/// dataset it would keep on `pool`.
fn never_snapshotted(config: &Config, pool: &str, origin: Origin) -> Expectation {
    let never = if config.seals_its_journal() {
        config.never_snapshotted()
    } else {
        vec![dataset(pool, SEALING_DATASET)]
    };
    let backed_up = config
        .backup
        .as_ref()
        .is_some_and(|backup| backup.to.is_some());
    let mut held: Vec<String> = never
        .iter()
        .map(|dataset| {
            let name = quoted(dataset);
            format!(
                "snapshots=$(zfs list -H -t snapshot -o name -d 1 {name}) && \
                 granted=$(zfs allow {name}) && {{ [ -z \"$snapshots\" ] || {{ echo \"{dataset} \
                 is snapshotted: $snapshots\" >&2; exit 1; }}; }} && {{ [ -z \"$granted\" ] || {{ \
                 echo \"{dataset} delegates: $granted\" >&2; exit 1; }}; }}"
            )
        })
        .collect();
    if backed_up {
        held.extend(never.iter().filter_map(|dataset| {
            let (pool, name) = dataset.split_once('/')?;
            let list = quoted(&format!("{DATASETS}/{pool}"));
            Some(format!(
                "test -f {list} && {{ ! grep -q {} {list} || {{ echo \"the backup lists \
                 {dataset}\" >&2; exit 1; }}; }}",
                quoted(&format!("^{name} "))
            ))
        }));
    }
    let check = Check::CommandSucceeds {
        argv: vec!["sh".to_owned(), "-c".to_owned(), held.join(" && ")],
    };
    let check = if config.seals_its_journal() {
        check
    } else {
        Check::Unbuilt {
            why: unsealed(config).to_owned(),
            claim: Box::new(check),
        }
    };
    let each = |command: &str| {
        never
            .iter()
            .map(|dataset| {
                format!(
                    "zfs {command} {}",
                    quoted(&format!("{dataset}@{BROKEN_BY}"))
                )
            })
            .collect::<Vec<_>>()
            .join(" && ")
    };
    Expectation {
        breaker: Breaker::Commands {
            breaks: each("snapshot"),
            mends: each("destroy"),
        },
        id: "journal:sealing_key_never_snapshotted".to_owned(),
        level: Level::Three,
        origin,
        check,
    }
}

/// Why a machine that keeps its journal does not seal it: what
/// [`crate::unbuilt`] says, and the claim's reason.
pub(crate) fn unsealed(config: &Config) -> &'static str {
    if config.runtime_vault_pool().is_none() {
        "the verification key is escrowed by the keyring, which an image carries with a vault \
         opened at boot -- until then the journal is kept unsealed"
    } else {
        "the project admits no administrator to escrow the verification key to -- until then \
         the journal is kept unsealed"
    }
}
