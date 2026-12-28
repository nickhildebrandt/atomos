// SPDX-License-Identifier: Apache-2.0

//! Expectations about the journal (Q-136), and about the owner's rule that
//! everything logs to it.
//!
//! What a running machine is asked: that nothing under `/var/log` is a file of
//! its own beside the journal; that the journal is kept on the pool where
//! there is one -- journald says so itself, when it moves what it held in
//! memory there -- and nowhere but in memory where there is not; and that
//! nothing is handed to a syslog daemon there is none of. Where the journal
//! is on the pool, journald is synchronised before it is asked to leave it
//! as the machine stops (REQ-OBSERVE-391), over the package's stop as the
//! package ships it.
//!
//! Where the journal is kept, each person reads the entries of their own
//! programs, and neither the system's nor another person's, and an
//! administrator reads all of them (`SplitMode=uid`, Q-557). Nothing is
//! asked of a seal: journald seals nothing, and a machine's journal is not
//! tamper-evident until atomos seals it itself (roadmap M4.123).
//!
//! What is asked of systemd's own view of the configuration rather than of
//! journald: how long, and how much. journald does not report how long it
//! keeps anything, and the limit it reports is the smaller of the one it was
//! given and what the filesystem leaves -- on a machine with little memory,
//! less than 64 MiB -- so the number it says is not the number it was told.

use super::{
    Argv, Breaker, Check, Expectation, Level, Origin, Outcome, Scripted, Section, Why, answers,
    quoted, reading,
};
use crate::accounts::OF_THE_MOMENT;
use crate::schema::Config;
use crate::schema::journal::{
    DATASET, DIRECTORY, FLUSH, RECORD_DIRECTORY, RELINQUISH, RETENTION, SYNCHRONISED_STOP,
    VOLATILE_DIRECTORY, for_journald, retention_kept,
};
use crate::schema::storage::dataset;

/// The one login record a machine keeps under `/var/log` (Q-145): `sshd`'s,
/// through libwtmpdb, at every login -- the named exception to everything
/// logging to the journal (CONTRIBUTING §12d). `wtmp`, `btmp` and `lastlog`
/// are not in the image, and nothing makes them.
const LOGIN_RECORDS: &[&str] = &["/var/log/wtmp.db"];

/// Where the logs a program keeps of its own would be.
const LOGS: &str = "/var/log";

/// What systemd makes of journald's configuration, every file in its place --
/// the value in effect for `key` the last it assigns, as later files override
/// earlier ones -- held to `held`: a script that fails where it does not hold,
/// the claim of `family`, whose id has no variable part: its id and its check.
fn in_effect(family: Scripted, key: &str, held: &str) -> (String, Check) {
    let (id, argv) = family.claim(
        "",
        vec![
            "sh".to_owned(),
            "-c".to_owned(),
            format!(
                "value=$(systemd-analyze cat-config systemd/journald.conf | sed -n 's/^{key}=//p' \
                 | tail -n 1) && {held}"
            ),
        ],
    );
    (id, Check::CommandSucceeds { argv })
}

/// The value in effect for `key` is `value`, the claim of `family`.
fn is(family: Scripted, key: &str, value: &str) -> (String, Check) {
    in_effect(family, key, &format!("test \"$value\" = {}", quoted(value)))
}

/// A breaker that sets `key` to `value` in a file of journald's
/// configuration read after every other, and takes it away (Q-230): its
/// claim, the value in effect as systemd reads it, meets another answer.
fn set(key: &str, value: &str) -> Breaker {
    let (breaks, mends) = dropped_in(key, value);
    Breaker::Commands {
        breaks,
        mends,
        outcome: Outcome::Otherwise,
    }
}

/// The scripts that write `key=value` into a drop-in of journald's under
/// `/run`, after every file of the image's, and take it away again.
fn dropped_in(key: &str, value: &str) -> (String, String) {
    let file = "/run/systemd/journald.conf.d/zz-atomos-broken.conf";
    (
        format!(
            "mkdir -p /run/systemd/journald.conf.d && printf %s {} > {file}",
            quoted(&format!("[Journal]\n{key}={value}\n"))
        ),
        format!("rm {file}"),
    )
}

/// What journald says when it starts, which stays in the boot's journal.
const SAID_AT_BOOT: &str = "what journald said when it started, which stays in this boot's journal: \
                            broken, it could not be mended without a reboot";

/// What journald has said about itself this boot: where it keeps the journal
/// and how much of it.
fn journald_said() -> Argv {
    Argv::new([
        "journalctl",
        "--boot",
        "--unit",
        "systemd-journald.service",
        "--output",
        "cat",
    ])
}

/// What the journal claims: no log file of its own beside it, kept on the pool
/// where there is one and in memory where there is not, and nothing handed to
/// a syslog daemon.
pub(super) fn derive(config: &Config) -> Vec<Expectation> {
    // Debian has journald hand every line to a syslog daemon, and an atomos
    // machine has none: what is in effect never says so.
    let (forwarded_id, forwarded) = in_effect(
        Scripted::JournalNotForwarded,
        "ForwardToSyslog",
        "test \"$value\" != yes",
    );
    let (compressed_id, compressed) = is(Scripted::JournalCompressed, "Compress", "yes");
    let (in_memory_id, in_memory) = is(
        Scripted::JournalInMemoryAtMost,
        "RuntimeMaxUse",
        &for_journald(crate::schema::journal::IN_MEMORY),
    );
    let (files_id, files) = is(
        Scripted::JournalFilesAtMost,
        "SystemMaxFileSize",
        &for_journald(atomos_journal::room::FILE_MOST),
    );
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
                // And the diagnostic record's dataset where the image
                // raises detail: journald's namespace, beside the journal
                // by its link (decision 0352).
                excused: std::iter::once(DIRECTORY)
                    .chain(LOGIN_RECORDS.iter().copied())
                    .chain(config.diagnostics.as_ref().map(|_| RECORD_DIRECTORY))
                    .map(str::to_owned)
                    .collect(),
            },
        },
        Expectation {
            breaker: set("ForwardToSyslog", "yes"),
            id: forwarded_id,
            level: Level::Two,
            origin: Origin::defaulted("journal"),
            check: forwarded,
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
            id: compressed_id,
            level: Level::Two,
            origin: Origin::defaulted("journal"),
            check: compressed,
        },
        Expectation {
            breaker: set("RuntimeMaxUse", "1G"),
            id: in_memory_id,
            level: Level::Two,
            origin: Origin::defaulted("journal"),
            check: in_memory,
        },
        Expectation {
            breaker: set("SystemMaxFileSize", "128M"),
            id: files_id,
            level: Level::Two,
            origin: Origin::defaulted("journal"),
            check: files,
        },
        kept_for(config),
    ];
    out.extend(where_kept(config));
    out
}

/// The journal kept for `retention.security_evidence` by the clock as the time service set
/// it (decision 0295): `atomos-time-retain-journal` told the days, its
/// timer started, a run of it started here saying its own verdict that the
/// journal is kept for them ([`retention_kept`]) -- a run that could not
/// remove a file, held one its stamps say has passed its days, or found
/// the clock not set yet ends without it -- and journald told to remove
/// nothing by age itself -- `MaxRetentionSec=0` in effect, as systemd reads
/// its configuration -- which would judge an entry by the clock as it read
/// when the entry came. The run's verdict, not its `Result=`: systemd 257
/// may count a run with `PrivatePIDs=yes` done while it still runs, kill it
/// and record a success, and a run so cut short never says it. The run's
/// lines are read as the unit's after where the journal ended as it was
/// started, never by the run's invocation: a line said after systemd
/// counted the run done -- by a run that then ended well -- carries no
/// `_SYSTEMD_INVOCATION_ID` (seen 2026-12-30, two of five starts of a
/// unit with `PrivatePIDs=yes` on one machine). Started here, as the timer
/// starts it only at its hour and the claim is asked from the boot on,
/// once the timer's start -- which waits for `time-sync.target`, as every
/// timer on the calendar does -- is over, as its manager says it: asked
/// before, the timer was inactive, and held only as the settling asked it
/// again (QA's protection matrix on 1e482aeb1c7). Broken by journald told
/// to keep the days itself again, mended by taking that away.
fn kept_for(config: &Config) -> Expectation {
    let days = config.journal_keeps();
    let program = crate::schema::time::PROGRAM;
    // The days are the command's first operand, after whatever options
    // come before the operands, as GNU reads them.
    let held = format!(
        "test \"$value\" = 0 && systemctl show -P ExecStart {RETENTION}.service | grep -qE \
         {} && systemctl is-active --quiet {RETENTION}.timer && cursor=$({}) && systemctl start \
         {RETENTION}.service && {}",
        quoted(&format!(
            "argv\\[\\]={program} retain-journal (-[^ ]+ )*{days} "
        )),
        reading::cursor(),
        reading::says_line(
            &format!(
                "--quiet --output=cat _SYSTEMD_UNIT={RETENTION}.service --after-cursor=\"$cursor\""
            ),
            &quoted(&retention_kept(days)),
            reading::LATE
        )
    );
    let (id, check) = in_effect(Scripted::JournalKeep, "MaxRetentionSec", &held);
    Expectation {
        breaker: set("MaxRetentionSec", &format!("{days}d")),
        id,
        level: Level::Three,
        origin: Origin::in_the_project(
            "retention.security_evidence",
            Some(config.retention.security_evidence.at),
        ),
        check: Check::OnceStarted {
            unit: format!("{RETENTION}.timer"),
            within: crate::schema::time::WAITER_AT_MOST,
            claim: Box::new(check),
        },
    }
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

    let on_the_pool = Origin::placed("pools.name", &pool.name);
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
    let (id, check) = answers(
        Scripted::JournalDataset,
        "",
        &format!("findmnt -n -o SOURCE {}", quoted(DIRECTORY)),
        &dataset(&pool.name.value, DATASET),
    );
    out.push(Expectation {
        breaker: Breaker::Unbreakable(
            Why::StoodOn,
            "which dataset is mounted there is the mount itself: another would move the journal \
             from under journald",
        ),
        id,
        level: Level::Three,
        origin: on_the_pool.clone(),
        check,
    });
    let (id, argv) = Scripted::JournalNoexec.claim(
        "",
        vec![
            "sh".to_owned(),
            "-c".to_owned(),
            format!(
                "findmnt -n -o OPTIONS {} | tr , '\\n' | grep -qx noexec",
                quoted(DIRECTORY)
            ),
        ],
    );
    out.push(Expectation {
        breaker: Breaker::Commands {
            breaks: format!("mount -o remount,exec {}", quoted(DIRECTORY)),
            mends: format!("mount -o remount,noexec {}", quoted(DIRECTORY)),
            outcome: Outcome::Otherwise,
        },
        id,
        level: Level::Three,
        origin: on_the_pool.clone(),
        check: Check::CommandSucceeds { argv },
    });
    out.push(synchronised_at_stop(on_the_pool.clone()));
    out.push(read_by_whom(on_the_pool));
    out
}

/// Where the package ships its units, [`FLUSH`] among them.
const PACKAGE_UNITS: &str = "/usr/lib/systemd/system";

/// journald synchronised before it leaves the pool (REQ-OBSERVE-391): what
/// systemd runs to stop [`FLUSH`] is `journalctl --sync`, then the
/// package's `--smart-relinquish-var`, and nothing else -- and the package's
/// own stop is still that one command, which the image's drop-in restates
/// after the synchronisation: a package that stops otherwise fails it,
/// never left out from under the drop-in unseen. Broken by a drop-in that
/// puts the package's stop back alone, mended by taking it away.
fn synchronised_at_stop(origin: Origin) -> Expectation {
    // The package's stop as its unit says it, by systemd's search path.
    let shipped = format!("journalctl {RELINQUISH}");
    let synchronised = SYNCHRONISED_STOP.map(|argv| argv.join(" ")).join("\n");
    let (id, argv) = Scripted::JournalSynchronisedAtStop.claim(
        "",
        vec![
            "sh".to_owned(),
            "-c".to_owned(),
            format!(
                "stop=$(systemctl show -P ExecStop {FLUSH} | sed -n 's/^.* argv\\[\\]=\\([^;]*\\) ;.*$/\\1/p') \
                 && test \"$stop\" = {} && test \"$(sed -n 's/^ExecStop=//p' {PACKAGE_UNITS}/{FLUSH})\" = {}",
                quoted(&synchronised),
                quoted(&shipped),
            ),
        ],
    );
    Expectation {
        breaker: super::dropped_in(
            FLUSH,
            Section::Service,
            &format!("ExecStop=\nExecStop={shipped}\n"),
        ),
        id,
        level: Level::Two,
        origin,
        check: Check::CommandSucceeds { argv },
    }
}

/// What journald writes now goes to the kept journal (Q-287): a line of this
/// boot's, said and synced, found there. A pool filled once left journald
/// writing nowhere for the rest of the boot. The line is waited for in the
/// journal journald writes now, whichever it is -- it reads the line from
/// its writer's stream after the writer has gone on ([`super::reading::LATE`])
/// -- and then read once in the kept journal, where it is as soon as it is
/// anywhere if journald writes there: a line that went to memory fails the
/// claim as soon as it is read there, never after the whole wait for a line
/// that cannot come (the flagship's breaking run of 2026-12-26 waited 29.4 s
/// for it; roadmap M0.549). Broken by telling journald to write to memory,
/// mended by moving it back.
fn boot_kept(origin: Origin) -> Expectation {
    let (id, argv) = Scripted::JournalBootKept.claim(
        "",
        vec![
            "sh".to_owned(),
            "-c".to_owned(),
            format!(
                "mark=\"kept $(cat /proc/sys/kernel/random/uuid)\"; \
                 echo \"$mark\" | systemd-cat -t atomos-claim && journalctl --sync && {} && \
                 {}",
                super::reading::says_line(
                    "--boot --quiet --output=cat --identifier=atomos-claim",
                    "\"$mark\"",
                    super::reading::LATE
                ),
                super::reading::says_line(
                    &format!(
                        "--directory={} --boot --quiet --output=cat --identifier=atomos-claim",
                        quoted(DIRECTORY)
                    ),
                    "\"$mark\"",
                    0
                )
            ),
        ],
    );
    Expectation {
        breaker: Breaker::Commands {
            breaks: "journalctl --relinquish-var".to_owned(),
            mends: "journalctl --flush".to_owned(),
            outcome: Outcome::Otherwise,
        },
        id,
        level: Level::Three,
        origin,
        check: Check::CommandSucceeds { argv },
    }
}

/// The persons the claim of [`read_by_whom`] writes and reads as -- the
/// first two each a person of their own, the third an administrator, a
/// member of `adm` and of nothing else: the three ids just below
/// [`OF_THE_MOMENT`], in the range systemd leaves unused between its own
/// (60578 to 61183, `UIDS-GIDS.md`), which no account of an image's has --
/// above [`crate::accounts::PEOPLE`] -- and which journald counts as
/// persons' all the same (`uid_for_system_journal`).
const READERS: [u32; 3] = [
    *OF_THE_MOMENT.start() - 1,
    *OF_THE_MOMENT.start() - 2,
    *OF_THE_MOMENT.start() - 3,
];

/// Who reads the journal kept on the pool (Q-557, systemd's standard): a
/// line of each of two persons and one of the system's, and an
/// administrator -- of the group `adm`, whose ACL systemd's tmpfiles gives
/// every file of the journal -- reads all three; a person reads their own
/// line, in the file journald keeps for them alone (`SplitMode=uid`), and
/// neither the other person's nor the system's. journald splits the
/// journal by person only where it keeps it on a disk: in memory, one file
/// holds everything, which administrators alone read. The person's read is
/// of what journald has stored, since journald synchronises for root alone:
/// the script synchronises as root (`journalctl --sync`) after the lines
/// are written and before anyone reads them. Broken by journald
/// told to keep one file for everybody, where the person reads nothing of
/// their own; mended by the split restored.
fn read_by_whom(origin: Origin) -> Expectation {
    let [own, other, administrator] = READERS;
    let person = |id: u32| format!("setpriv --reuid={id} --regid={id} --clear-groups");
    let read = format!(
        "--directory={} --quiet --output=cat --identifier=atomos-claim",
        quoted(DIRECTORY)
    );
    let seen_by_the_administrator = ["system", "own", "other"]
        .map(|whose| {
            format!(
                "setpriv --reuid={administrator} --regid={administrator} --groups=adm {}",
                super::reading::says_line(
                    &read,
                    &format!("\"{whose} $mark\""),
                    super::reading::LATE
                )
            )
        })
        .join(" && ");
    // One file for everybody, in effect once journald starts again.
    let restarted = "systemctl restart systemd-journald";
    let (breaks, mends) = dropped_in("SplitMode", "none");
    let (id, argv) = Scripted::JournalReadByWhom.claim(
        "",
        vec![
            "sh".to_owned(),
            "-c".to_owned(),
            format!(
                "mark=$(cat /proc/sys/kernel/random/uuid) && \
                 echo \"system $mark\" | systemd-cat -t atomos-claim && \
                 echo \"own $mark\" | {own_person} systemd-cat -t atomos-claim && \
                 echo \"other $mark\" | {other_person} systemd-cat -t atomos-claim && \
                 journalctl --sync && {seen_by_the_administrator} && \
                 seen=$({own_person} {}) && printf '%s\\n' \"$seen\" | grep -qx \"own $mark\" && \
                 {{ ! printf '%s\\n' \"$seen\" | grep -q -e \"system $mark\" -e \"other $mark\" \
                 || {{ echo \"a person read what is not theirs: $seen\" >&2; exit 1; }}; }}",
                super::reading::read(&read),
                own_person = person(own),
                other_person = person(other),
            ),
        ],
    );
    Expectation {
        breaker: Breaker::Commands {
            breaks: format!("{breaks} && {restarted}"),
            mends: format!("{mends} && {restarted}"),
            outcome: Outcome::Otherwise,
        },
        id,
        level: Level::Three,
        origin,
        check: Check::CommandSucceeds { argv },
    }
}
