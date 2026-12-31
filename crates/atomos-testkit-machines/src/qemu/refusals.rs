// SPDX-License-Identifier: Apache-2.0

//! What `AppArmor` refused a machine, as its serial line shows it: the
//! kernel's audit records, which it prints to its console -- `[<seconds>]
//! audit: type=...` -- read by the one reader of the record and of a
//! console's lines ([`atomos_test_world::refusal::Console`]). Any refusal
//! fails the test that booted the machine (the owner, 2026-12-06; roadmap
//! M4.97), and so does a record that does not read, the kernel's word that
//! it lost records or lines, and a console that could not show them all:
//! where it shows the kernel's notices -- the level its records are printed
//! at -- a serial of its records missing, the first among them; where it
//! shows the kernel's lines and not its notices, that alone.
//!
//! The serial line is the reading of a machine that runs no test daemon:
//! a machine the kit builds of a kernel and a program of its own, which the
//! kit's tests boot with the kit's own words on its command line
//! ([`FITTING`]). Where the daemon runs, `hardening:apparmor/nothing_denied`
//! reads the journal too -- the kernel's own records told from what a
//! process wrote -- which a serial line cannot do: anything that writes to
//! the console itself can write any line there. A line journald forwarded
//! there is a process's, and never read as the kernel's.
//!
//! A machine that prints its records by the hundred -- a boot with
//! `AppArmor`'s profiles in complain mode -- shows some of them on no line
//! of their own: one printed while a process's line was half written
//! continues it, which no reader may take for the kernel's, and the judge
//! finds it lost. Such a machine is named to be judged by the journal
//! instead ([`Records::Journal`], its reason with it): the same rules over
//! the kernel's own lines as journald read them from the kernel's log --
//! the kernel's facility, never a line a process wrote there -- each a
//! line of its own; the records the kernel made before journald first
//! read its log taken from the console; and a journal that could not be
//! read whole, or journald's word that it missed the kernel's lines,
//! failing the test as a gap does.

use std::path::Path;

use atomos_journal_export::Exported;
use atomos_test_world::refusal::{self, Console, Provoked};

/// The words every machine the kit's tests boot carries on its kernel's
/// command line, beside its console's: the printk rate limit off -- with no
/// audit daemon `kauditd` prints each record under it, and past ten lines
/// in five seconds drops the rest, saying so only at the next record after
/// the interval, which may never come -- as a test image's command line
/// turns it off (roadmap M4.97).
pub const FITTING: &str = atomos_image_names::KERNEL_LOG_UNLIMITED;

/// What a machine's serial line shows that fails the test that booted it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refused {
    /// `AppArmor` refused, a record of the kernel's does not read, the
    /// kernel lost records, or the console could not show them all: each
    /// said a line, the refusals first, under the profile that refused.
    #[error("{}", .lines.join("\n"))]
    OnTheSerialLine {
        /// What was seen, a line each.
        lines: Vec<String>,
    },
    /// The same, read from the machine's journal ([`Records::Journal`]),
    /// for the reason said.
    #[error("read from the machine's journal ({why}):\n{}", .lines.join("\n"))]
    InTheJournal {
        /// Why the machine is judged by its journal.
        why: &'static str,
        /// What was seen, a line each.
        lines: Vec<String>,
    },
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
/// none where the machine's journal port reaches no file.
///
/// # Errors
///
/// As [`refused_nothing`] or [`refused_nothing_in_the_journal`] says;
/// and a journal that could not be read.
pub fn judged(records: Records, said: &str, journal: Option<&Path>) -> Result<(), Refused> {
    judged_provoking(records, said, journal, (None, &[]))
}

/// [`judged`], the refusals of the profile `provoked` names excused and
/// wanted -- a test that makes that profile refuse its own service -- and
/// each refusal `excused` declares excused where it came
/// ([`atomos_test_world::refusal::Console::failures_provoked`]).
///
/// # Errors
///
/// As [`judged`]; and no refusal of `provoked`'s profile at all.
pub fn judged_provoking(
    records: Records,
    said: &str,
    journal: Option<&Path>,
    (provoked, excused): (Option<&str>, &[Provoked]),
) -> Result<(), Refused> {
    let Records::Journal { why } = records else {
        let lines = Console::read(said).failures_provoked(provoked, excused);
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
    let mut read = journal_s_console(&export, said);
    let mut failures = read.0.failures_provoked(provoked, excused);
    failures.append(&mut read.1);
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
/// another), each its own line. The records the kernel made before the
/// journal's first are taken from `said`, its serial line, which shows the
/// kernel's lines from its start -- so that the two join, and a serial
/// missing between them is a gap as any. Read whole, or failing: a
/// journal that stops inside an entry, journald's word that it missed
/// lines of the kernel's, and a journal without a line of the kernel's
/// each fail.
///
/// # Errors
///
/// [`Refused::InTheJournal`], `why` its reason: what `AppArmor` refused,
/// what could not be read, and what was or could have been lost.
pub fn refused_nothing_in_the_journal(
    export: &[u8],
    said: &str,
    why: &'static str,
) -> Result<(), Refused> {
    let (read, lines) = journal_s_console(export, said);
    let mut failures = read.failures();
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

/// The kernel's records of `export` and of `said` before its first, as
/// [`refused_nothing_in_the_journal`] reads them, and what of the journal
/// itself fails it: an entry it stops inside, journald's word that it
/// missed lines of the kernel's, no line of the kernel's at all.
fn journal_s_console(export: &[u8], said: &str) -> (Console, Vec<String>) {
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
            _ => {}
        }
    }
    let mut read = Console::read(&kernel_s);
    if !read.kernel {
        lines.push("the journal holds no line of the kernel's: it was not read".to_owned());
    }
    let first = read.records.iter().map(|record| record.stamp.serial).min();
    let before = Console::read(said)
        .records
        .into_iter()
        .filter(|record| first.is_some_and(|first| record.stamp.serial < first));
    read.records.extend(before);
    (read, lines)
}

/// The kernel's records in `said`, a machine's serial line: none refused,
/// none lost.
///
/// # Errors
///
/// [`Refused::OnTheSerialLine`]: what `AppArmor` refused, what could not be
/// read, and what was or could have been lost ([`Console::failures`]).
pub fn refused_nothing(said: &str) -> Result<(), Refused> {
    let lines = Console::read(said).failures();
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

    /// A boot's start as its console shows it: the banner and the first
    /// record.
    const BOOTED: &str = "[    0.000000] Linux version 6.12.48+deb13-amd64\r\n\
                          [    0.512345] audit: type=2000 audit(1798123975.738:1): \
                          state=initialized audit_enabled=0 res=1\r\nPROBE done\n";

    fn failed(said: &str) -> Vec<String> {
        let Err(Refused::OnTheSerialLine { lines }) = refused_nothing(said) else {
            panic!("it held:\n{said}");
        };
        lines
    }

    /// Verifies: M4.97 (every QEMU test fails on a refusal). Technique:
    /// partition (none; one printed twice; one unreadable; the kernel's
    /// notice of loss). Oracle: the kernel's console line, `[time] text`,
    /// and the audit record's format.
    #[test]
    fn a_refusal_on_the_serial_line_fails_naming_it_once_and_a_quiet_line_holds() {
        assert_eq!(refused_nothing(BOOTED), Ok(()));
        // Not the kernel's at all: a machine whose QEMU ended first.
        assert_eq!(refused_nothing("PROBE done\n"), Ok(()));
        let said = format!(
            "{BOOTED}[   12.000001] {DENIED}\r\n[  12.000002] {DENIED}\n\
             [  13.0] audit: type=1400 audit(1.000:3): operation=\"open\"\n\
             [  14.0] kauditd_printk_skb: 3 callbacks suppressed\n"
        );
        assert_eq!(
            failed(&said),
            vec![
                "AppArmor refused, on the serial line:\nprofile /usr/sbin/unbound:\n  open \
                 /etc/shadow (asked r, refused r) by unbound (812) at \
                 audit(1798123974.596:2)"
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
                &refused,
                journal,
                (Some("/usr/sbin/unbound"), &[])
            ),
            Ok(())
        );
        // Another profile's refusal is never excused: the console's lines
        // fail the test, that refusal first.
        let judged = judged_provoking(
            Records::Console,
            &refused,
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
            said.starts_with("AppArmor refused, on the serial line:\nprofile /usr/sbin/unbound:"),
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
                BOOTED,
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

    /// Verifies: M4.97 (a forged line counts for nothing; a line another
    /// writer broke into is read). Technique: partition over lines (the
    /// kernel's; after a status systemd redrew in place, coloured; a
    /// process's journald forwarded, timed, naming a record with a time in
    /// its text; a program's own line). Oracle: the kernel begins its lines
    /// with its time; journald forwards a process's with its name and
    /// process before the text.
    #[test]
    fn only_the_kernel_s_lines_are_read_and_a_forwarded_one_never() {
        let redrawn = format!(
            "{BOOTED}\r\u{1b}[K[\u{1b}[0;31m*\u{1b}[0;1;31m*\u{1b}[0m\u{1b}[0;31m*   \u{1b}[0m] \
             A start job is running for x (12s / 1min 30s)[   12.300000] {DENIED}\n"
        );
        assert!(failed(&redrawn)[0].starts_with("AppArmor refused, on the serial line:"));
        let forwarded = format!(
            "{BOOTED}[   12.300000] x[90]: x [1.0] {}\n",
            DENIED.replace(":2)", ":5)")
        );
        assert_eq!(refused_nothing(&forwarded), Ok(()));
        assert_eq!(
            refused_nothing(&format!("{BOOTED}PROBE {DENIED}\n")),
            Ok(())
        );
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

    fn failed_in_the_journal(export: &str, said: &str) -> Vec<String> {
        let Err(Refused::InTheJournal { why, lines }) =
            refused_nothing_in_the_journal(export.as_bytes(), said, WHY)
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
            refused_nothing_in_the_journal(booted.as_bytes(), "", WHY),
            Ok(())
        );
        let forged = format!(
            "{booted}_TRANSPORT=kernel\nSYSLOG_FACILITY=1\nMESSAGE={DENIED}\n\n\
             _TRANSPORT=stdout\nMESSAGE={DENIED}\n\n"
        );
        assert_eq!(
            refused_nothing_in_the_journal(forged.as_bytes(), "", WHY),
            Ok(())
        );
        let refused = format!("{booted}{}", kernel_s(DENIED));
        assert_eq!(
            failed_in_the_journal(&refused, ""),
            vec![
                "AppArmor refused, on the serial line:\nprofile /usr/sbin/unbound:\n  open \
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

    /// Verifies: M4.97 (none lost unseen read from the journal; the console
    /// and the journal join without a hole). Technique: partition over the
    /// serials (the journal's whole; a gap within it, which the console
    /// does not fill; the journal begun late, the console showing what came
    /// before -- all of it, or not). Oracle: the serials count from one.
    #[test]
    fn a_gap_planted_in_the_journal_fails_and_the_console_fills_only_what_came_before_it() {
        let gap = format!("{}{}", journalled_boot(), kernel_s(&status(4)));
        let console = format!("{BOOTED}[ 0.6] {}\n[ 0.7] {}\n", status(2), status(3));
        assert_eq!(
            failed_in_the_journal(&gap, &console),
            vec!["the kernel's audit records 2 to 3 are not on the console: lost".to_owned()]
        );
        let late = kernel_s("Linux version 6.12") + &kernel_s(&status(3));
        let before = format!("{BOOTED}[ 0.6] {}\n", status(2));
        assert_eq!(
            refused_nothing_in_the_journal(late.as_bytes(), &before, WHY),
            Ok(())
        );
        assert_eq!(
            failed_in_the_journal(&late, BOOTED),
            vec!["the kernel's audit records 2 are not on the console: lost".to_owned()]
        );
        let refused_before = format!("{BOOTED}[ 0.6] {DENIED}\n");
        assert!(failed_in_the_journal(&late, &refused_before)[0].starts_with("AppArmor refused"));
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
        let Err(Refused::InTheJournal { lines, .. }) =
            refused_nothing_in_the_journal(&binary, "", WHY)
        else {
            panic!("a refusal in a field of bytes held");
        };
        assert!(lines[0].starts_with("AppArmor refused"), "{lines:?}");
        let stops = |cut: &[u8]| {
            let mut export = booted.clone().into_bytes();
            export.extend(cut);
            let Err(Refused::InTheJournal { lines, .. }) =
                refused_nothing_in_the_journal(&export, "", WHY)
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
            failed_in_the_journal(&missed, ""),
            vec!["journald said: Missed 12 kernel messages".to_owned()]
        );
        assert_eq!(
            failed_in_the_journal("", BOOTED),
            vec!["the journal holds no line of the kernel's: it was not read".to_owned()]
        );
        let scratch =
            atomos_testkit::shallow::directory("journal").expect("a directory of the test's own");
        let journal = scratch.path().join("journal.export");
        assert_eq!(judged(Records::default(), BOOTED, Some(&journal)), Ok(()));
        let by_its_journal = Records::Journal { why: WHY };
        let Err(Refused::InTheJournal { lines, .. }) =
            judged(by_its_journal, BOOTED, Some(&journal))
        else {
            panic!("a journal not there held");
        };
        assert!(
            lines[0].ends_with("journal.export: not read: No such file or directory (os error 2)"),
            "{lines:?}"
        );
        std::fs::write(&journal, &booted).expect("a writable scratch");
        assert_eq!(judged(by_its_journal, "", Some(&journal)), Ok(()));
        assert!(
            judged(
                Records::Console,
                &format!("{BOOTED}[ 1.0] {DENIED}\n"),
                Some(Path::new("/"))
            )
            .is_err()
        );
    }

    /// Verifies: M4.9, M4.97 (a refusal the test provokes, and one it
    /// declares, fail no test). Technique: fault injection -- a machine whose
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
             profile=\"unconfined\" name=\"atomos-other\" pid=813 comm=\"(other)\"\n",
            crate::qemu::tests::kernel_started("enabled")
        );
        let mut machine = crate::qemu::tests::ended_before_its_line(workspace.path(), &said);
        machine.provoking("atomos-zfs-arc");
        machine.excusing(atomos_test_world::refusal::Provoked::of(
            "unconfined",
            "change_onexec",
            "atomos-other",
        ));
        drop(machine);
    }
}
