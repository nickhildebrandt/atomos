// SPDX-License-Identifier: Apache-2.0

//! What the kernel's enforcers refused a machine -- `AppArmor`, a
//! system-call filter, Landlock -- as its serial line shows it: the
//! kernel's audit records, which it prints to its console -- `[<seconds>]
//! audit: type=...` -- read by the one reader of the record and of a
//! console's lines ([`atomos_test_world::refusal::Console`]). Any refusal
//! fails the test that booted the machine (the owner, 2026-12-06 and
//! D-20261227-1526-6; roadmap M4.97, M4.283), and so does a record that
//! does not read, the kernel's word that it lost records or lines, and a
//! console that could not show them all: where it shows the kernel's
//! notices -- the level its records are printed at -- a serial of its
//! records missing, the first among them; where it shows the kernel's lines
//! and not its notices, that alone.
//!
//! The serial line is the reading of a machine that runs no test daemon:
//! a machine the kit builds of a kernel and a program of its own, which the
//! kit's tests boot with the kit's own words on its command line
//! ([`FITTING`]). Where the daemon runs, `hardening:nothing_refused`
//! reads the journal too -- the kernel's own records told from what a
//! process wrote -- which a serial line cannot do: anything that writes to
//! the console itself can write any line there, and any process can have
//! journald forward one there. The kernel prints its records into such a
//! forwarded line where it stands unended, so a record is read wherever its
//! stamp stands: what a process wrote that reads as one fails the test and
//! passes none ([`Console`]).
//!
//! A machine that prints its records by the hundred -- a boot with
//! `AppArmor`'s profiles in complain mode -- may be named to be judged by
//! its journal instead ([`Records::Journal`], its reason with it): the same
//! rules over the kernel's own lines as journald read them from the
//! kernel's log -- the kernel's facility, never a line a process wrote
//! there -- each a line of its own; each boot's copy beginning with the
//! kernel's banner, its first line -- the machine hands its journal over
//! from there (`atomos-testd`'s `hand-journal`, row 8d6b2bf092), and the
//! console fills nothing in --; and a journal that could not be read whole,
//! begun after a boot's start, the copier's word that entries are missing
//! at a place in it ([`atomos_test_world::JOURNAL_LACKS`]), or journald's
//! that it missed the kernel's lines, failing the test as a gap does.
//!
//! Where the daemon runs, it says in its transcript -- its own port, which
//! no other writer shares ([`atomos_test_world::transcript`]) -- the
//! records it passed over for a claim that declares the refusal its probe
//! provokes (`provoking`; `TESTD excused`,
//! [`atomos_test_world::refusal::Excused`]), and the judge passes over
//! exactly those records, by their stamps, and no other: never a refusal as
//! a kind (the coordinator's ruling of 2026-12-29 on denialsall's review). A
//! line of that shape on the console passes over nothing.

use std::path::Path;

use atomos_journal_export::Exported;
use atomos_test_world::refusal::{self, Borne, Console, Named};

/// The words every machine the kit's tests boot carries on its kernel's
/// command line, beside its console's: the printk rate limit off -- with no
/// audit daemon `kauditd` prints each record under it, and past ten lines
/// in five seconds drops the rest, saying so only at the next record after
/// the interval, which may never come -- as a test image's command line
/// turns it off (roadmap M4.97).
pub const FITTING: &str = atomos_image_names::KERNEL_LOG_UNLIMITED;

atomos_error::error! {
    /// What a machine's serial line shows that fails the test that booted it.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Refused {
        /// An enforcer refused, a record of the kernel's does not read, the
        /// kernel lost records, or the console could not show them all: each
        /// said a line, the refusals first, under the wall that refused.
        #[error("{}", lines.join("\n"))]
        OnTheSerialLine {
            /// What was seen, a line each.
            lines: Vec<String>,
        },
        /// The same, read from the machine's journal ([`Records::Journal`]),
        /// for the reason said.
        #[error("read from the machine's journal ({why}):\n{}", lines.join("\n"))]
        InTheJournal {
            /// Why the machine is judged by its journal.
            why: &'static str,
            /// What was seen, a line each.
            lines: Vec<String>,
        },
    }
}

/// Where the end of a machine reads the kernel's records from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Records {
    /// Its serial line ([`refused_nothing`]): every machine's, but one
    /// named otherwise.
    #[default]
    Console,
    /// Its journal, as it leaves the machine (`JOURNAL`), for the reason
    /// `why`: a machine whose console cannot show its records each on a
    /// line of its own ([`refused_nothing_in_the_journal`]).
    Journal {
        /// Why its console cannot.
        why: &'static str,
    },
}

/// The kernel's records of a machine read from `records`: `said`, its serial
/// line's whole lines, or the journal exported into the file `journal`:
/// none where the machine's journal port reaches no file; the records the
/// test daemon says in `transcript`, its transcript, it passed over passed
/// over.
///
/// # Errors
///
/// As [`refused_nothing`] or [`refused_nothing_in_the_journal`] says;
/// and a journal that could not be read.
pub fn judged(
    records: Records,
    said: &str,
    transcript: &str,
    journal: Option<&Path>,
) -> Result<(), Refused> {
    judged_provoking(records, (said, transcript), journal, (None, &[]))
}

/// The one table that names a system call in what fails a test.
const NAMED: Named<'static> = &atomos_syscall::seccomp::name_of;

/// [`judged`], the refusals of the profile `provoked` names excused and
/// wanted -- a test that makes that profile refuse its own service -- and
/// each program's refusal `excused` declares excused and wanted
/// ([`atomos_test_world::refusal::Console::failures_provoking`]).
///
/// # Errors
///
/// As [`judged`]; no refusal of `provoked`'s profile at all; and no record
/// of a refusal `excused` declares.
pub fn judged_provoking(
    records: Records,
    (said, transcript): (&str, &str),
    journal: Option<&Path>,
    (provoked, excused): (Option<&str>, &[Borne]),
) -> Result<(), Refused> {
    let Records::Journal { why } = records else {
        let lines = Console::read(said)
            .excusing(transcript)
            .bearing(borne())
            .failures_provoking(NAMED, provoked, excused);
        return if lines.is_empty() {
            Ok(())
        } else {
            Err(Refused::OnTheSerialLine { lines })
        };
    };
    let unread = |what: String| Refused::InTheJournal {
        why,
        lines: vec![what],
    };
    let journal = journal.ok_or_else(|| unread("its journal's port reaches no file".to_owned()))?;
    let export = std::fs::read(journal).map_err(|error| {
        unread(format!(
            "{}: not read: {}",
            journal.display(),
            atomos_error::said(&error)
        ))
    })?;
    let (read, mut lines) = journal_s_console(&export);
    let mut failures = read
        .excusing(transcript)
        .bearing(borne())
        .failures_provoking(NAMED, provoked, excused);
    failures.append(&mut lines);
    if failures.is_empty() {
        Ok(())
    } else {
        Err(Refused::InTheJournal {
            why,
            lines: failures,
        })
    }
}

/// The entries of `export`, a machine's journal as journald forwards it,
/// read by the journal's one reader of the format
/// ([`atomos_journal_export::forwarded`]). Or, where `export` does not read
/// to its end, the entry, counted from one, where it stops: that reader
/// keeps a cut entry's whole fields and reads on after it, which a judge of
/// what was lost may not, so that each entry read is held to the bytes it
/// stands on -- its fields framed again, an empty line after them -- and
/// the first that is not them, or the bytes left after the last, are where
/// the journal stops. The last entry's own empty line may be missing.
fn read_whole(export: &[u8]) -> Result<Vec<Exported>, usize> {
    let entries = atomos_journal_export::forwarded(export);
    let blank = |at: usize| {
        at + export
            .get(at..)
            .unwrap_or_default()
            .iter()
            .take_while(|&&byte| byte == b'\n')
            .count()
    };
    let mut at = 0;
    for (number, entry) in entries.iter().enumerate() {
        at = blank(at);
        let mut framed = Vec::new();
        for field in &entry.fields {
            framed.extend_from_slice(&field.name);
            if field.binary {
                framed.push(b'\n');
                framed.extend(
                    u64::try_from(field.value.len())
                        .unwrap_or(u64::MAX)
                        .to_le_bytes(),
                );
            } else {
                framed.push(b'=');
            }
            framed.extend_from_slice(&field.value);
            framed.push(b'\n');
        }
        framed.push(b'\n');
        let stands = export.get(at..).unwrap_or_default();
        // The last entry's empty line may be missing: its fields are whole.
        if !stands.starts_with(&framed) && framed.strip_suffix(b"\n") != Some(stands) {
            return Err(number + 1);
        }
        at = (at + framed.len()).min(export.len());
    }
    if blank(at) == export.len() {
        Ok(entries)
    } else {
        Err(entries.len() + 1)
    }
}

/// The kernel's records in `export`, a machine's journal in journald's
/// export format, as [`refused_nothing`] reads a serial line's: none
/// refused, none lost. A line of the kernel's is an entry journald read
/// from its log with the kernel's own facility (`_TRANSPORT=kernel`,
/// `SYSLOG_FACILITY=0`; a process that writes to `/dev/kmsg` is given
/// another), each its own line. Read whole and from each boot's start, or
/// failing: a journal that stops inside an entry, a boot's copy that does
/// not begin with the kernel's banner, the copier's word that it lacks
/// entries, journald's that it missed lines of the kernel's, and a journal without a line of the kernel's
/// each fail. Nothing is taken from the console: what a boot's copy left
/// out of its start is lost to the judge, and fails.
///
/// # Errors
///
/// [`Refused::InTheJournal`], `why` its reason: what an enforcer refused,
/// what could not be read, and what was or could have been lost.
pub fn refused_nothing_in_the_journal(export: &[u8], why: &'static str) -> Result<(), Refused> {
    let (read, lines) = journal_s_console(export);
    let mut failures = read.failures(NAMED, &[]);
    failures.extend(lines);
    if failures.is_empty() {
        Ok(())
    } else {
        Err(Refused::InTheJournal {
            why,
            lines: failures,
        })
    }
}

/// The kernel's records of `export`, as [`refused_nothing_in_the_journal`]
/// reads them, and what of the journal itself fails it: an entry it stops
/// inside, a boot's copy begun after its start ([`begun_late`]), the
/// copier's word that it lacks entries
/// ([`atomos_test_world::JOURNAL_LACKS`]), journald's that it missed lines
/// of the kernel's, no line of the kernel's at all.
fn journal_s_console(export: &[u8]) -> (Console, Vec<String>) {
    let mut lines = Vec::new();
    let mut kernel_s = String::new();
    let (entries, stopped) = match read_whole(export) {
        Ok(entries) => (entries, None),
        Err(entry) => (Vec::new(), Some(entry)),
    };
    if let Some(entry) = stopped {
        lines.push(format!(
            "the journal stops inside its entry {entry}: it was not read whole"
        ));
    }
    lines.extend(begun_late(&entries));
    for entry in &entries {
        let field = |name: &str| entry.value(name).map(String::from_utf8_lossy);
        let message = field("MESSAGE").unwrap_or_default();
        let message = message.as_ref();
        match (
            field("_TRANSPORT").as_deref(),
            field("SYSLOG_FACILITY").as_deref(),
        ) {
            // Read by the console's reader: a line of the kernel's begins
            // with its time.
            (Some("kernel"), Some("0")) => {
                kernel_s.push_str("[0.000000] ");
                kernel_s.push_str(message);
                kernel_s.push('\n');
            }
            (Some("driver"), _) if refusal::journald_missed_kernel_lines(message) => {
                lines.push(format!("journald said: {message}"));
            }
            (Some(atomos_test_world::JOURNAL_LACKS), _) => lines.push(format!(
                "the machine handed the journal of boot {} over with entries missing: {message}",
                field("_BOOT_ID").unwrap_or_else(|| "(unnamed)".into())
            )),
            _ => {}
        }
    }
    let read = Console::read(&kernel_s);
    if !read.kernel {
        lines.push("the journal holds no line of the kernel's: it was not read".to_owned());
    }
    (read, lines)
}

/// The kernel's first line in every boot, its banner: `Linux version`,
/// read from its log.
const BANNER: &str = "Linux version ";

/// A line for each boot of `entries` -- told apart by `_BOOT_ID`, those
/// that name none one boot -- whose copy does not begin with the kernel's
/// banner ([`BANNER`], `_TRANSPORT=kernel`): the machine hands its journal
/// over from each boot's first entry, which journald reads from the
/// kernel's log as it starts, so a copy begun later lost its start
/// (`early_sealed`'s barrier breaker on 7b51f0c9407 and C7g-apparmor on
/// 1e482aeb1c7, whose copies began seconds in).
fn begun_late(entries: &[Exported]) -> Vec<String> {
    let mut seen: Vec<Option<&[u8]>> = Vec::new();
    let mut late = Vec::new();
    for entry in entries {
        let boot = entry.value("_BOOT_ID");
        if seen.contains(&boot) {
            continue;
        }
        seen.push(boot);
        let banner = entry.text("_TRANSPORT") == Some("kernel")
            && entry
                .text("MESSAGE")
                .is_some_and(|message| message.starts_with(BANNER));
        if !banner {
            let message = entry
                .value("MESSAGE")
                .map_or_else(Default::default, String::from_utf8_lossy);
            late.push(format!(
                "the journal of boot {} begins after the kernel's banner, at \"{}\": its start \
                 was not handed over, and what it refused there was not read",
                boot.map_or_else(|| "(unnamed)".into(), String::from_utf8_lossy),
                message.chars().take(120).collect::<String>()
            ));
        }
    }
    late
}

/// The refusals the programs bear by design, as their walls declare them
/// beside their units' (`atomos_program_manifest::Borne`): the one
/// declaration the test daemon's claim reads too, passed over here.
fn borne() -> Vec<refusal::Borne> {
    atomos_program_manifest::borne()
        .filter_map(|borne| {
            refusal::Borne::of(borne.program, borne.enforcer, borne.wall, borne.call)
        })
        .collect()
}

/// The kernel's records in `said`, a machine's serial line: none refused
/// but the programs' refusals the test declares it provokes, `provoked`,
/// each of which came, those the test daemon says in `transcript`, its
/// transcript, it passed over, and those the programs bear by design
/// ([`atomos_program_manifest::BORNE`]); none lost; a system call named by
/// the one table of them (`atomos_syscall::seccomp::name_of`).
///
/// # Errors
///
/// [`Refused::OnTheSerialLine`]: what an enforcer refused, a declared
/// refusal that never came, what could not be read, and what was or could
/// have been lost ([`Console::failures`]).
pub fn refused_nothing(said: &str, transcript: &str, provoked: &[Borne]) -> Result<(), Refused> {
    let lines = Console::read(said)
        .excusing(transcript)
        .bearing(borne())
        .failures(NAMED, provoked);
    if lines.is_empty() {
        Ok(())
    } else {
        Err(Refused::OnTheSerialLine { lines })
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{
        Records, Refused, judged, judged_provoking, refused_nothing, refused_nothing_in_the_journal,
    };

    const DENIED: &str = "audit: type=1400 audit(1798123974.596:2): apparmor=\"DENIED\" \
                          operation=\"open\" profile=\"/usr/sbin/unbound\" name=\"/etc/shadow\" \
                          pid=812 comm=\"unbound\" requested_mask=\"r\" denied_mask=\"r\"";

    /// A filter's end of a process, as the kernel records every one, the
    /// process under a profile whose label holds a space.
    const KILLED: &str = "audit: type=1326 audit(1798123974.700:4): auid=4294967295 uid=0 \
                          gid=0 ses=4294967295 subj=/usr/bin/x (enforce) pid=90 comm=\"x\" \
                          exe=\"/usr/bin/x\" sig=31 arch=c000003e syscall=9 compat=0 \
                          ip=0x7f0000000000 code=0x80000000";

    /// A boot's start as its console shows it: the banner and the first
    /// record.
    const BOOTED: &str = "[    0.000000] Linux version 6.12.48+deb13-amd64\r\n\
                          [    0.512345] audit: type=2000 audit(1798123975.738:1): \
                          state=initialized audit_enabled=0 res=1\r\nPROBE done\n";

    fn failed(said: &str) -> Vec<String> {
        let Err(Refused::OnTheSerialLine { lines }) = refused_nothing(said, "", &[]) else {
            panic!("it held:\n{said}");
        };
        lines
    }

    /// Verifies: M4.97, M4.283 (every QEMU test fails on a refusal).
    /// Technique: partition (none; one of `AppArmor`'s printed twice; a
    /// filter's end; one unreadable; the kernel's notice of loss). Oracle:
    /// the kernel's console line, `[time] text`, and the audit records'
    /// formats.
    #[test]
    fn a_refusal_on_the_serial_line_fails_naming_it_once_and_a_quiet_line_holds() {
        assert_eq!(refused_nothing(BOOTED, "", &[]), Ok(()));
        // Not the kernel's at all: a machine whose QEMU ended first.
        assert_eq!(refused_nothing("PROBE done\n", "", &[]), Ok(()));
        let said = format!(
            "{BOOTED}[   12.000001] {DENIED}\r\n[  12.000002] {DENIED}\n\
             [  13.0] audit: type=1400 audit(1.000:3): operation=\"open\"\n\
             [  13.5] {KILLED}\n\
             [  14.0] kauditd_printk_skb: 3 callbacks suppressed\n"
        );
        assert_eq!(
            failed(&said),
            vec![
                "refused, on the serial line:\napparmor profile /usr/sbin/unbound:\n  open \
                 /etc/shadow (asked r, refused r) by unbound (812) at \
                 audit(1798123974.596:2)\nseccomp system-call filter answering kill_process:\n  \
                 mmap by /usr/bin/x (90) at audit(1798123974.700:4)"
                    .to_owned(),
                "a record is unreadable: a record of type 1400 without AppArmor's verdict: \
                 operation=\"open\""
                    .to_owned(),
                "the kernel said: kauditd_printk_skb: 3 callbacks suppressed".to_owned(),
            ]
        );
        let cut = format!("{BOOTED}[ 1.0] audit: type=1400 audit(1.000");
        assert!(failed(&cut)[0].starts_with("a record is unreadable"));
    }

    /// Verifies: M4.9 (a version on trial whose profile refuses its own
    /// service). Technique: partition (the provoked profile's refusal; the
    /// same beside another profile's; none of it at all). Oracle: the audit
    /// record's `profile` field.
    #[test]
    fn a_provoked_profile_s_refusals_are_excused_and_wanted_and_no_other_s() {
        let journal = Some(Path::new("/nonexistent/journal.export"));
        let refused = format!("{BOOTED}[   12.000001] {DENIED}\r\n");
        assert_eq!(
            judged_provoking(
                Records::Console,
                (&refused, ""),
                journal,
                (Some("/usr/sbin/unbound"), &[])
            ),
            Ok(())
        );
        // Another profile's refusal is never excused: the console's lines
        // fail the test, that refusal first.
        let judged = judged_provoking(
            Records::Console,
            (&refused, ""),
            journal,
            (Some("atomos-zfs-arc"), &[]),
        );
        assert!(
            matches!(judged, Err(Refused::OnTheSerialLine { .. })),
            "{judged:?}"
        );
        let said = judged
            .err()
            .map_or_else(String::new, |refused| refused.to_string());
        assert!(
            said.starts_with("refused, on the serial line:\napparmor profile /usr/sbin/unbound:"),
            "{said}"
        );
        assert!(
            said.lines().any(|line| line
                == "no refusal of the profile atomos-zfs-arc, which the test provokes, is on the \
                    console"),
            "{said}"
        );
        assert_eq!(
            judged_provoking(
                Records::Console,
                (BOOTED, ""),
                journal,
                (Some("atomos-zfs-arc"), &[])
            ),
            Err(Refused::OnTheSerialLine {
                lines: vec![
                    "no refusal of the profile atomos-zfs-arc, which the test provokes, is on \
                     the console"
                        .to_owned()
                ]
            })
        );
    }

    /// Verifies: M4.97 (none lost unseen on a serial line). Technique:
    /// partition over what a console shows (its notices and every record;
    /// its notices and a gap; its notices and no record; the kernel's lines
    /// and not its notices; the console's own word of lines dropped).
    /// Oracle: the banner and the records share `KERN_NOTICE`
    /// (`init/main.c`, `kernel/audit.c`); the serials count from one.
    #[test]
    fn a_console_that_could_not_show_every_record_fails_saying_why() {
        let gap = format!("{BOOTED}[ 2.0] audit: type=1400 audit(1.000:3): apparmor=\"STATUS\"\n");
        assert_eq!(
            failed(&gap),
            vec!["the kernel's audit records 2 are not on the console: lost".to_owned()]
        );
        let gaps = format!("{BOOTED}[ 2.0] audit: type=1400 audit(1.000:5): apparmor=\"STATUS\"\n");
        assert_eq!(
            failed(&gaps),
            vec!["the kernel's audit records 2 to 4 are not on the console: lost".to_owned()]
        );
        assert_eq!(
            failed("[    0.000000] Linux version 6.12\n"),
            vec![
                "the console shows the kernel's notices and not its first audit record, which \
                 it makes as its audit subsystem starts: its records were not read"
                    .to_owned()
            ]
        );
        assert_eq!(
            failed("[    1.000000] Kernel panic - not syncing\n"),
            vec![
                "the console shows the kernel's lines and not its notices, which its audit \
                 records are printed at (a loglevel below 6): no refusal on it could be read"
                    .to_owned()
            ]
        );
        assert_eq!(
            failed(&format!("{BOOTED}[ 3.0] ** 4 printk messages dropped **\n")),
            vec!["the kernel said: ** 4 printk messages dropped **".to_owned()]
        );
    }

    /// Verifies: M4.97 (a record another writer's line broke into is read;
    /// a program's line without the kernel's stamp counts for nothing).
    /// Technique: partition over lines (the kernel's; after a status
    /// systemd redrew in place, coloured; a line journald forwarded and had
    /// not ended, the kernel's record after its text and its end on the
    /// next line, as a desktop's boot showed it; a program's own line).
    /// Oracle: the kernel prints a record whole, from its stamp, wherever
    /// the console stands.
    #[test]
    fn the_kernel_s_records_are_read_wherever_it_printed_them_and_a_program_s_line_never() {
        let redrawn = format!(
            "{BOOTED}\r\u{1b}[K[\u{1b}[0;31m*\u{1b}[0;1;31m*\u{1b}[0m\u{1b}[0;31m*   \u{1b}[0m] \
             A start job is running for x (12s / 1min 30s)[   12.300000] {DENIED}\n"
        );
        assert!(failed(&redrawn)[0].starts_with("refused, on the serial line:"));
        let forwarded = format!(
            "{BOOTED}[   12.300000] systemd[1]: Starting x.service - X...[   12.900000] {DENIED}\r\n\r\n"
        );
        assert_eq!(
            failed(&forwarded),
            vec![
                "refused, on the serial line:\napparmor profile /usr/sbin/unbound:\n  open \
                 /etc/shadow (asked r, refused r) by unbound (812) at \
                 audit(1798123974.596:2)"
                    .to_owned()
            ]
        );
        assert_eq!(
            refused_nothing(&format!("{BOOTED}PROBE {DENIED}\n"), "", &[]),
            Ok(())
        );
    }

    /// Verifies: M4.283 (a program's refusal a test declares it provokes
    /// passes, and no other; a declared one that never came fails, naming
    /// it). Technique: partition (declared; another program's; another
    /// wall's; another object's; declared and not on the line). Oracle: a
    /// declared refusal is its program, enforcer, wall and object exactly.
    #[test]
    fn a_program_s_refusal_the_test_declares_passes_and_no_other_and_it_must_come() {
        use atomos_test_world::refusal::Borne;
        let said = format!("{BOOTED}[   12.0] {}\n", KILLED.replace(":4)", ":2)"));
        let mmap = Borne::of("/usr/bin/x", "seccomp", "kill_process", "mmap").expect("declared");
        assert_eq!(
            refused_nothing(&said, "", std::slice::from_ref(&mmap)),
            Ok(())
        );
        for other in [
            Borne::of("/usr/bin/y", "seccomp", "kill_process", "mmap").expect("declared"),
            Borne::of("/usr/bin/x", "seccomp", "errno", "mmap").expect("declared"),
            Borne::of("/usr/bin/x", "seccomp", "kill_process", "uname").expect("declared"),
        ] {
            assert_eq!(
                refused_nothing(&said, "", std::slice::from_ref(&other)),
                Err(Refused::OnTheSerialLine {
                    lines: vec![
                        "refused, on the serial line:\nseccomp system-call filter answering \
                         kill_process:\n  mmap by /usr/bin/x (90) at audit(1798123974.700:2)"
                            .to_owned(),
                        format!("the test provokes {other}, and no such refusal came"),
                    ]
                })
            );
        }
        assert_eq!(
            refused_nothing(BOOTED, "", std::slice::from_ref(&mmap)),
            Err(Refused::OnTheSerialLine {
                lines: vec![
                    "the test provokes /usr/bin/x's refusal by seccomp system-call filter \
                     answering kill_process refusing mmap, and no such refusal came"
                        .to_owned()
                ]
            })
        );
    }

    /// Verifies: M4.283 (the records the daemon passed over, by its
    /// transcript alone). Technique: partition (its line in the transcript;
    /// the same line on the console; a line of another stamp). Oracle:
    /// docs/boot/testd.md's `TESTD excused` line, said on the daemon's port.
    #[test]
    fn the_records_the_daemon_passed_over_in_its_transcript_pass_and_no_line_on_the_console() {
        let said = format!("{BOOTED}[   12.0] {}\n", KILLED.replace(":4)", ":2)"));
        let excused = |serial: u32| {
            format!(
                "TESTD excused a:b\tseccomp\tkill_process\tmmap\taudit(1798123974.700:{serial})\n"
            )
        };
        assert_eq!(refused_nothing(&said, &excused(2), &[]), Ok(()));
        assert!(refused_nothing(&format!("{said}{}", excused(2)), "", &[]).is_err());
        assert!(refused_nothing(&said, &excused(3), &[]).is_err());
    }

    /// Why the journal's tests judge by it.
    const WHY: &str = "a boot that prints records in complain mode";

    /// The kernel's first record, as its audit subsystem starts.
    const FIRST: &str = "audit: type=2000 audit(1798123975.738:1): state=initialized \
                         audit_enabled=0 res=1";

    /// An entry of the kernel's own, `message`, as journald exports it.
    fn kernel_s(message: &str) -> String {
        format!("__CURSOR=s=1\n_TRANSPORT=kernel\nSYSLOG_FACILITY=0\nMESSAGE={message}\n\n")
    }

    /// A boot's journal: the kernel's banner and first record.
    fn journalled_boot() -> String {
        kernel_s("Linux version 6.12.48+deb13-amd64") + &kernel_s(FIRST)
    }

    /// A STATUS record of `AppArmor`'s, numbered `serial`.
    fn status(serial: u32) -> String {
        format!("audit: type=1400 audit(1.000:{serial}): apparmor=\"STATUS\"")
    }

    fn failed_in_the_journal(export: &str) -> Vec<String> {
        let Err(Refused::InTheJournal { why, lines }) =
            refused_nothing_in_the_journal(export.as_bytes(), WHY)
        else {
            panic!("it held:\n{export}");
        };
        assert_eq!(why, WHY);
        lines
    }

    /// Verifies: M4.97 (a refusal fails its test read from the journal as
    /// from the console). Technique: partition over entries (the kernel's
    /// own, quiet; a line a process wrote to the kernel's log, another
    /// facility; a process's own line; the kernel's refusal). Oracle:
    /// journald's fields (`_TRANSPORT`, `SYSLOG_FACILITY`), and
    /// `devkmsg_write`, which gives a process's line another facility.
    #[test]
    fn a_refusal_planted_in_the_journal_fails_and_a_forged_one_counts_for_nothing() {
        let booted = journalled_boot();
        assert_eq!(
            refused_nothing_in_the_journal(booted.as_bytes(), WHY),
            Ok(())
        );
        let forged = format!(
            "{booted}_TRANSPORT=kernel\nSYSLOG_FACILITY=1\nMESSAGE={DENIED}\n\n\
             _TRANSPORT=stdout\nMESSAGE={DENIED}\n\n"
        );
        assert_eq!(
            refused_nothing_in_the_journal(forged.as_bytes(), WHY),
            Ok(())
        );
        let refused = format!("{booted}{}", kernel_s(DENIED));
        assert_eq!(
            failed_in_the_journal(&refused),
            vec![
                "refused, on the serial line:\napparmor profile /usr/sbin/unbound:\n  open \
                 /etc/shadow (asked r, refused r) by unbound (812) at \
                 audit(1798123974.596:2)"
                    .to_owned()
            ]
        );
        let said = Refused::InTheJournal {
            why: WHY,
            lines: vec!["a".to_owned(), "b".to_owned()],
        }
        .to_string();
        assert_eq!(
            said,
            format!("read from the machine's journal ({WHY}):\na\nb")
        );
    }

    /// Verifies: M4.97 (none lost unseen read from the journal). Technique:
    /// partition over the serials (the journal's whole; a gap within it,
    /// which the console does not fill, though it shows the records).
    /// Oracle: the serials count from one.
    #[test]
    fn a_gap_planted_in_the_journal_fails_and_the_console_fills_nothing() {
        assert_eq!(
            refused_nothing_in_the_journal(journalled_boot().as_bytes(), WHY),
            Ok(())
        );
        let gap = format!("{}{}", journalled_boot(), kernel_s(&status(4)));
        assert_eq!(
            failed_in_the_journal(&gap),
            vec!["the kernel's audit records 2 to 3 are not on the console: lost".to_owned()]
        );
        let console = format!("{BOOTED}[ 0.6] {}\n[ 0.7] {}\n", status(2), status(3));
        let Err(Refused::InTheJournal { lines, .. }) = judged(
            Records::Journal { why: WHY },
            &console,
            "",
            Some(&written(&gap).1),
        ) else {
            panic!("a gap the console showed held");
        };
        assert_eq!(
            lines,
            vec!["the kernel's audit records 2 to 3 are not on the console: lost".to_owned()]
        );
    }

    /// `export` written to a file of its own: its directory, kept while it
    /// lives, and its path.
    fn written(export: &str) -> (tempfile::TempDir, std::path::PathBuf) {
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let journal = scratch.path().join("journal.export");
        std::fs::write(&journal, export).expect("a writable scratch");
        (scratch, journal)
    }

    /// An entry of the kernel's own, `message`, of the boot `boot`.
    fn kernel_s_of(boot: &str, message: &str) -> String {
        format!(
            "__CURSOR=s=1\n_BOOT_ID={boot}\n_TRANSPORT=kernel\nSYSLOG_FACILITY=0\n\
             MESSAGE={message}\n\n"
        )
    }

    /// Verifies: row 8d6b2bf092 (a hand-over begun late must fail; no
    /// fallback to the console). Technique: fault injection -- a copy begun
    /// after the kernel's banner, its console showing the banner and the
    /// records before it, quiet and refused; partition over the boots (the
    /// first whole and the second begun late; each whole; one begun with a
    /// line of the kernel's that is not its banner, one with a process's
    /// line). Oracle: the kernel's first line in every boot is its banner.
    #[test]
    fn a_journal_handed_over_late_fails_whatever_the_console_showed() {
        let late = kernel_s(FIRST) + &kernel_s(&status(2));
        let begun_late = "the journal of boot (unnamed) begins after the kernel's banner, at \
                          \"audit: type=2000 audit(1798123975.738:1): state=initialized \
                          audit_enabled=0 res=1\": its start was not handed over, and what it \
                          refused there was not read";
        // Without its banner, its records' level is not known either.
        let not_its_notices = "the console shows the kernel's lines and not its notices, which \
                               its audit records are printed at (a loglevel below 6): no \
                               refusal on it could be read";
        let alone = vec![not_its_notices.to_owned(), begun_late.to_owned()];
        assert_eq!(failed_in_the_journal(&late), alone);
        let (_scratch, journal) = written(&late);
        for console in [
            BOOTED.to_owned(),
            format!("{BOOTED}[ 0.6] {DENIED}\n"),
            String::new(),
        ] {
            let Err(Refused::InTheJournal { lines, .. }) =
                judged(Records::Journal { why: WHY }, &console, "", Some(&journal))
            else {
                panic!("a copy begun late held beside:\n{console}");
            };
            assert_eq!(lines, alone, "{console}");
        }
        let banner = "Linux version 6.12.48+deb13-amd64";
        let first = kernel_s_of("a", banner) + &kernel_s_of("a", FIRST);
        let second = kernel_s_of("b", banner) + &kernel_s_of("b", FIRST);
        assert_eq!(
            refused_nothing_in_the_journal(format!("{first}{second}").as_bytes(), WHY),
            Ok(())
        );
        let second_late = kernel_s_of("b", FIRST);
        let lines = failed_in_the_journal(&format!("{first}{second_late}"));
        assert!(
            lines.len() == 1 && lines[0].starts_with("the journal of boot b begins after"),
            "{lines:?}"
        );
        let a_process_first = format!("_BOOT_ID=c\n_TRANSPORT=stdout\nMESSAGE=started\n\n{second}")
            .replace("_BOOT_ID=b", "_BOOT_ID=c");
        let lines = failed_in_the_journal(&a_process_first);
        assert!(
            lines.len() == 1
                && lines[0].starts_with(
                    "the journal of boot c begins after the kernel's banner, at \"started\""
                ),
            "{lines:?}"
        );
    }

    /// Verifies: row d16b2c2768 (a boot's journal handed over in part fails).
    /// Technique: fault injection -- the kernel's banner, a hole and the
    /// stream after it, as the machine's copier says one; partition over
    /// what says so (the copier's entry; the same words as a process's own
    /// line). Oracle: what was refused in the hole was read by no one, and
    /// journald alone gives an entry its `_TRANSPORT`.
    #[test]
    fn a_journal_handed_over_with_a_hole_after_the_banner_fails() {
        let banner = kernel_s_of("a", "Linux version 6.12.48+deb13-amd64");
        let stream = kernel_s_of("a", FIRST);
        let said = |transport: &str| {
            format!("{banner}_BOOT_ID=a\n_TRANSPORT={transport}\nMESSAGE=1 of 2\n\n{stream}")
        };
        assert_eq!(
            failed_in_the_journal(&said(atomos_test_world::JOURNAL_LACKS)),
            ["the machine handed the journal of boot a over with entries missing: 1 of 2"]
        );
        assert_eq!(
            refused_nothing_in_the_journal(said("stdout").as_bytes(), WHY),
            Ok(())
        );
    }

    /// Verifies: M4.97 (a journal not read whole fails). Technique:
    /// partition over the journal (a field of bytes, read; one cut short,
    /// its size past the end, its line's end missing, a line without its
    /// end; journald's word that it missed the kernel's lines; no line of
    /// the kernel's; its file missing, or whole) and over the source (the
    /// console, the journal). Oracle: journald's export format (a field of
    /// bytes is its name alone on a line, its size in eight bytes,
    /// little-endian, its bytes and a line's end), and systemd 257's
    /// `journald-kmsg.c`.
    #[test]
    fn a_journal_not_read_whole_fails_saying_why() {
        let booted = journalled_boot();
        let mut binary =
            format!("{booted}_TRANSPORT=kernel\nSYSLOG_FACILITY=0\nMESSAGE\n").into_bytes();
        binary.extend(u64::try_from(DENIED.len()).expect("a size").to_le_bytes());
        binary.extend(DENIED.as_bytes());
        binary.extend(b"\n\n");
        let Err(Refused::InTheJournal { lines, .. }) = refused_nothing_in_the_journal(&binary, WHY)
        else {
            panic!("a refusal in a field of bytes held");
        };
        assert!(
            lines[0].starts_with("refused, on the serial line"),
            "{lines:?}"
        );
        let stops = |cut: &[u8]| {
            let mut export = booted.clone().into_bytes();
            export.extend(cut);
            let Err(Refused::InTheJournal { lines, .. }) =
                refused_nothing_in_the_journal(&export, WHY)
            else {
                panic!("a journal cut short held: {cut:?}");
            };
            lines
        };
        for cut in [
            &b"MESSAGE\n\x10\0\0"[..],
            b"MESSAGE\n\x10\0\0\0\0\0\0\0abc",
            b"MESSAGE\n\x03\0\0\0\0\0\0\0abcd",
            b"MESSAGE=abc",
        ] {
            assert!(
                stops(cut).contains(
                    &"the journal stops inside its entry 3: it was not read whole".to_owned()
                ),
                "{cut:?}"
            );
        }
        let missed = format!("{booted}_TRANSPORT=driver\nMESSAGE=Missed 12 kernel messages\n\n");
        assert_eq!(
            failed_in_the_journal(&missed),
            vec!["journald said: Missed 12 kernel messages".to_owned()]
        );
        assert_eq!(
            failed_in_the_journal(""),
            vec!["the journal holds no line of the kernel's: it was not read".to_owned()]
        );
        let scratch = crate::shallow::directory("journal").expect("a directory of the test's own");
        let journal = scratch.path().join("journal.export");
        assert_eq!(
            judged(Records::default(), BOOTED, "", Some(&journal)),
            Ok(())
        );
        let by_its_journal = Records::Journal { why: WHY };
        let Err(Refused::InTheJournal { lines, .. }) =
            judged(by_its_journal, BOOTED, "", Some(&journal))
        else {
            panic!("a journal not there held");
        };
        assert!(
            lines[0].ends_with("journal.export: not read: No such file or directory (os error 2)"),
            "{lines:?}"
        );
        std::fs::write(&journal, &booted).expect("a writable scratch");
        assert_eq!(judged(by_its_journal, "", "", Some(&journal)), Ok(()));
        assert!(
            judged(
                Records::Console,
                &format!("{BOOTED}[ 1.0] {DENIED}\n"),
                "",
                Some(Path::new("/"))
            )
            .is_err()
        );
    }

    /// Verifies: M4.9, M4.97, M4.283 (a refusal the test provokes, and one
    /// it declares, fail no test). Technique: fault injection -- a machine whose
    /// serial line holds a refusal by the profile the test provokes and the
    /// kernel's record of a start refused for want of its profile, which the
    /// test declares; ended and dropped. Oracle: the test ends, judged.
    #[test]
    fn a_machine_whose_line_holds_what_its_test_provokes_and_declares_passes_its_end() {
        let workspace = tempfile::tempdir().expect("a directory of the test's own");
        let said = format!(
            "{}[   12.000001] audit: type=1400 audit(1798123974.596:2): apparmor=\"DENIED\" \
             operation=\"open\" profile=\"atomos-zfs-arc\" name=\"/etc/atomos/zfs-arc-share\" \
             pid=812 comm=\"atomos-zfs-arc\" requested_mask=\"r\" denied_mask=\"r\"\n\
             [   13.000001] audit: type=1400 audit(1798123975.596:3): apparmor=\"DENIED\" \
             operation=\"change_onexec\" info=\"label not found\" error=-2 \
             profile=\"unconfined\" name=\"atomos-other\" pid=813 comm=\"(sd-pidns-child\"\n",
            crate::qemu::tests::kernel_started("enabled")
        );
        let mut machine = crate::qemu::tests::ended_before_its_line(workspace.path(), &said);
        machine.provoking("atomos-zfs-arc");
        machine.excusing(
            atomos_test_world::refusal::Borne::of(
                "(sd-pidns-child",
                "apparmor",
                "unconfined",
                "change_onexec atomos-other",
            )
            .expect("a declaration of an enforcer's"),
        );
        drop(machine);
    }

    /// Verifies: M4.283 (a refusal the test declares it provokes, and which
    /// never came, fails the test). Technique: fault injection -- a machine
    /// whose serial line holds no refusal, its test declaring one program's;
    /// ended and dropped. Oracle: the declared refusal named where the test
    /// ends.
    #[test]
    #[should_panic(
        expected = "the test provokes /usr/lib/atomos/atomos-testd's refusal by seccomp system-call \
                    filter answering errno refusing openat2, and no such refusal came"
    )]
    fn a_machine_whose_test_declares_a_refusal_that_never_came_fails_its_test_at_its_end() {
        let workspace = tempfile::tempdir().expect("a directory of the test's own");
        let mut machine = crate::qemu::tests::ended_before_its_line(
            workspace.path(),
            &crate::qemu::tests::kernel_started("enabled"),
        );
        machine.excusing(
            atomos_test_world::refusal::Borne::of(
                "/usr/lib/atomos/atomos-testd",
                "seccomp",
                "errno",
                "openat2",
            )
            .expect("a declaration of an enforcer's"),
        );
        drop(machine);
    }
}
