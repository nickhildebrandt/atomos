// SPDX-License-Identifier: Apache-2.0

//! The journal handed to the test's harness on its port from the boot's
//! first entry (docs/boot/testd.md, "Its journal, as it is written"; row
//! 8d6b2bf092): `hand-journal`, which an instance of the test image's
//! copier runs for journald's connection.
//!
//! journald forwards each entry it takes to the socket the test image names
//! (`ForwardToSocket=`), as it takes it -- before it writes it to its file,
//! one entry at a time, the two with the same time (systemd 257,
//! `journald-server.c`, `server_forward_socket` then
//! `server_write_to_journal`) -- and an entry taken while no socket took it
//! it forwards nowhere, and says nothing of it: the socket stands once udev
//! has seen the port, seconds into the boot, and a copy of the stream alone
//! began there (C7g-apparmor on 1e482aeb1c7: the profiles' loader spoke at
//! 3.217 s, the copy began at 3.512 s); and journald started again in the
//! boot connects anew, refused while the last connection's copier still
//! runs (`MaxConnections=1`). So the first entry journald forwards on a
//! connection is read first, the boot's journal read as journalctl exports
//! it, and every entry that stands there after the last one an earlier
//! connection handed over -- kept in `/run` as it ended
//! ([`atomos_test_world::JOURNAL_HANDED_UP_TO`]) -- or from the boot's
//! first, and before that first one -- what was forwarded nowhere, each
//! once -- handed over before it, written as journald forwards one
//! ([`atomos_journal_export::between`]); then the first, and the stream as
//! it comes, each entry as soon as it has come: the boot whole, without a
//! gap or an entry twice. Where the boot's journal holds no such entries --
//! the first not yet written after [`READS`] reads, or the last handed
//! over not before it -- nothing is handed over before the first, and that
//! is said on the copier's error output, its unit failing: the harness's
//! judge then finds the copy begun after the boot's first line and fails
//! (`atomos_testkit`'s `refused_nothing_in_the_journal`), never passing
//! what it did not see.

use std::io::{BufRead, Write};
use std::path::Path;
use std::process::ExitCode;

use atomos_journal_export::{Exported, as_forwarded, between, followed};

use crate::answer::output_within;
use crate::journal::JOURNALCTL;

/// How many times the boot's journal is read for the first entry journald
/// forwarded, which it writes to its file as soon as it has forwarded it:
/// a read begun in between finds it in the next.
pub(crate) const READS: usize = 3;

/// How long one read of the boot's journal may take: a boot's first
/// seconds, read whole.
const PATIENCE: std::time::Duration = std::time::Duration::from_mins(1);

/// `hand-journal`: journald's forwarded entries, its standard input,
/// handed to `port`, its standard output, from where the boot's copy
/// stands ([`handed`]); 1 where the output could not be written, or the
/// head was not found, each said on its error output.
pub(crate) fn hand_verb(port: &mut impl Write) -> ExitCode {
    let forwarded = std::io::stdin().lock();
    let said = |why: &str| crate::journal::complained("hand-journal", why);
    let kept_at = Path::new(atomos_test_world::JOURNAL_HANDED_UP_TO);
    match handed(forwarded, port, JOURNALCTL, kept_at, &said) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(why) => {
            said(&why);
            ExitCode::FAILURE
        }
    }
}

/// `bytes` written to `port` and flushed, so that the harness has each
/// entry as soon as it has come.
fn written(port: &mut dyn Write, bytes: &[u8]) -> Result<(), String> {
    port.write_all(bytes)
        .and_then(|()| port.flush())
        .map_err(|error| {
            format!(
                "the port could not be written: {}",
                atomos_error::said(&error)
            )
        })
}

/// Every entry of `forwarded` -- journald's connection -- written to `port`
/// as it comes, the entries of the boot's journal, as `journalctl` -- a
/// stand-in in tests -- exports them, between the last an earlier
/// connection handed over, kept in `kept_at`, and the first of this one
/// written first; the last handed over kept in `kept_at` as the connection
/// ends: whether the head was found, a head not found said by `said` at
/// once, the stream handed over all the same from its first entry.
///
/// # Errors
///
/// Where `port` could not be written.
pub(crate) fn handed(
    forwarded: impl BufRead,
    port: &mut impl Write,
    journalctl: &str,
    kept_at: &Path,
    said: &dyn Fn(&str),
) -> Result<bool, String> {
    let mut entries = followed::entries(forwarded);
    let Some(first) = entries.next() else {
        return Ok(true);
    };
    let found = match handed_up_to(kept_at, &first)
        .and_then(|after| head(after.as_ref(), &first, journalctl))
    {
        Ok(head) => {
            written(port, &head)?;
            true
        }
        Err(why) => {
            said(&why);
            false
        }
    };
    let mut last = as_forwarded(&first);
    written(port, &last)?;
    for entry in entries {
        last = as_forwarded(&entry);
        written(port, &last)?;
    }
    if let Err(why) = kept(kept_at, &last) {
        said(&why);
        return Ok(false);
    }
    Ok(found)
}

/// The last entry of `first`'s boot an earlier connection handed over, as
/// it kept it in `kept_at`: none where none did -- no file, or one of
/// another boot.
fn handed_up_to(kept_at: &Path, first: &Exported) -> Result<Option<Exported>, String> {
    let bytes = match std::fs::read(kept_at) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => {
            return Err(format!(
                "{}, the last entry handed over, could not be read: {}: the boot's entries \
                 before the first forwarded were not handed over",
                kept_at.display(),
                atomos_error::said(&error)
            ));
        }
    };
    let mut read = atomos_journal_export::forwarded(&bytes);
    let last = match (read.pop(), read.is_empty()) {
        (Some(last), true) if last.addressed_last() => last,
        _ => {
            return Err(format!(
                "{} does not hold one entry, as journald forwards one: the boot's entries \
                 before the first forwarded were not handed over",
                kept_at.display()
            ));
        }
    };
    Ok((last.value("_BOOT_ID") == first.value("_BOOT_ID")).then_some(last))
}

/// `last`, an entry as journald forwards one, kept in `kept_at` whole or not
/// at all: replaced the one way (`atomos_syscall_process::replacement`).
fn kept(kept_at: &Path, last: &[u8]) -> Result<(), String> {
    use atomos_syscall_process::replacement::{Attributes, Existing, replace};

    replace(
        kept_at,
        Attributes::mode(0o600),
        Existing::Replaced,
        |mut file| file.write_all(last),
    )
    .map_err(|error| {
        format!(
            "the last entry handed over could not be kept in {}: {}: a connection after \
             this one hands the boot over from its first entry again",
            kept_at.display(),
            atomos_error::said(&error)
        )
    })
}

/// The entries of the boot's journal after `after` -- from its first where
/// none -- and before `first`, read [`READS`] times at most until it holds
/// them, or why none were found.
fn head(after: Option<&Exported>, first: &Exported, journalctl: &str) -> Result<Vec<u8>, String> {
    let boot = first.text("_BOOT_ID").ok_or_else(|| {
        "journald's first forwarded entry names no boot (_BOOT_ID): the boot's entries before \
         it were not handed over"
            .to_owned()
    })?;
    let matched = format!("_BOOT_ID={boot}");
    let argv = [journalctl, "--quiet", "--output=export", matched.as_str()];
    let mut last = String::new();
    for _ in 0..READS {
        let ran = output_within(&argv, PATIENCE)?;
        if let Some(head) = between(&ran.bytes, after, first) {
            return Ok(head);
        }
        last = crate::answer::shorten(ran.said.trim());
    }
    let from = if after.is_some() {
        ", after the last an earlier connection handed over,"
    } else {
        ""
    };
    Err(format!(
        "the boot's journal held no entry that is journald's first forwarded one{from} in \
         {READS} reads ({}): the boot's entries before it were not handed over; the last read \
         said: {last}",
        argv.join(" ")
    ))
}

#[cfg(test)]
mod tests {
    use super::{READS, handed};

    /// A boot's journal as journalctl exports it: the kernel's banner, a
    /// line of the profiles' loader, and the first entry journald then
    /// forwarded.
    const KEPT: &str = "__CURSOR=s=1\n__REALTIME_TIMESTAMP=100\n__MONOTONIC_TIMESTAMP=10\n\
                        _BOOT_ID=b\n_TRANSPORT=kernel\nMESSAGE=Linux version 6\n\n\
                        __CURSOR=s=2\n__REALTIME_TIMESTAMP=200\n__MONOTONIC_TIMESTAMP=20\n\
                        _BOOT_ID=b\nMESSAGE=loaded\n\n\
                        __CURSOR=s=3\n__REALTIME_TIMESTAMP=300\n__MONOTONIC_TIMESTAMP=30\n\
                        _BOOT_ID=b\nMESSAGE=first\n\n";

    /// What journald forwarded: its first entry, and one after it.
    const FORWARDED: &str = "_BOOT_ID=b\nMESSAGE=first\n__REALTIME_TIMESTAMP=300\n\
                             __MONOTONIC_TIMESTAMP=30\n\n_BOOT_ID=b\nMESSAGE=after\n\
                             __REALTIME_TIMESTAMP=400\n__MONOTONIC_TIMESTAMP=40\n\n";

    /// A stand-in for journalctl in `at` that prints `kept` and counts its
    /// runs in `at/runs`.
    fn journalctl(at: &std::path::Path, kept: &str) -> String {
        let program = at.join("journalctl");
        std::fs::write(at.join("kept"), kept).expect("the journal written");
        atomos_testkit::executable::write(
            &program,
            format!(
                "#!/bin/sh\necho run >> {runs}\ncat {kept}\n",
                runs = at.join("runs").display(),
                kept = at.join("kept").display()
            ),
            0o755,
        );
        program.display().to_string()
    }

    /// The journal is handed over from the boot's first entry.
    ///
    /// Verifies: REQ-SEC-255. Technique: scenario (journald's socket stood
    /// after the kernel's banner and a line of the loader). Oracle:
    /// specification (the boot's entries in order, each once, every one in
    /// journald's forwarded form).
    #[test]
    fn the_boot_s_entries_before_the_first_forwarded_are_handed_over_first_each_once() {
        let at = tempfile::tempdir().expect("a directory");
        let mut port = Vec::new();
        let kept_at = at.path().join("handed");
        let found = handed(
            FORWARDED.as_bytes(),
            &mut port,
            &journalctl(at.path(), KEPT),
            &kept_at,
            &|why| panic!("{why}"),
        )
        .expect("handed over");
        assert!(found);
        assert_eq!(
            messages(&port),
            ["Linux version 6", "loaded", "first", "after"]
        );
        assert!(
            atomos_journal_export::forwarded(&port)
                .iter()
                .all(atomos_journal_export::Exported::addressed_last)
        );
        assert_eq!(
            messages(&std::fs::read(&kept_at).expect("the last kept")),
            ["after"]
        );
    }

    /// The messages of `copy`, entries as journald forwards them.
    fn messages(copy: &[u8]) -> Vec<String> {
        atomos_journal_export::forwarded(copy)
            .iter()
            .map(|entry| entry.text("MESSAGE").unwrap_or_default().to_owned())
            .collect()
    }

    /// The journal is handed over without a gap or an entry twice.
    ///
    /// Verifies: REQ-SEC-255. Technique: scenario (journald started again in
    /// the boot, two entries taken while no connection took them). Oracle:
    /// specification (the boot's entries in order, each once, across the two
    /// connections' copies).
    #[test]
    fn a_second_connection_of_the_boot_hands_over_from_where_the_first_ended() {
        let at = tempfile::tempdir().expect("a directory");
        let kept_at = at.path().join("handed");
        let restarted = format!(
            "{KEPT}__CURSOR=s=4\n__REALTIME_TIMESTAMP=400\n__MONOTONIC_TIMESTAMP=40\n\
             _BOOT_ID=b\nMESSAGE=after\n\n\
             __CURSOR=s=5\n__REALTIME_TIMESTAMP=500\n__MONOTONIC_TIMESTAMP=50\n\
             _BOOT_ID=b\nMESSAGE=stopping\n\n\
             __CURSOR=s=6\n__REALTIME_TIMESTAMP=600\n__MONOTONIC_TIMESTAMP=60\n\
             _BOOT_ID=b\nMESSAGE=started\n\n\
             __CURSOR=s=7\n__REALTIME_TIMESTAMP=700\n__MONOTONIC_TIMESTAMP=70\n\
             _BOOT_ID=b\nMESSAGE=again\n\n"
        );
        let journalctl = journalctl(at.path(), &restarted);
        let mut copy = Vec::new();
        let fail = |why: &str| panic!("{why}");
        assert!(
            handed(
                FORWARDED.as_bytes(),
                &mut copy,
                &journalctl,
                &kept_at,
                &fail
            )
            .expect("one")
        );
        let again = "_BOOT_ID=b\nMESSAGE=again\n__REALTIME_TIMESTAMP=700\n\
                     __MONOTONIC_TIMESTAMP=70\n\n";
        assert!(handed(again.as_bytes(), &mut copy, &journalctl, &kept_at, &fail).expect("two"));
        assert_eq!(
            messages(&copy),
            [
                "Linux version 6",
                "loaded",
                "first",
                "after",
                "stopping",
                "started",
                "again"
            ]
        );
        // Of another boot, what is kept is not where this one's copy stands.
        let other = again.replace("_BOOT_ID=b", "_BOOT_ID=c");
        let mut its = Vec::new();
        let said = std::cell::RefCell::new(Vec::new());
        assert!(
            !handed(other.as_bytes(), &mut its, &journalctl, &kept_at, &|why| {
                said.borrow_mut().push(why.to_owned());
            })
            .expect("handed over")
        );
        assert_eq!(messages(&its), ["again"]);
        assert!(
            said.into_inner()[0]
                .contains("held no entry that is journald's first forwarded one in")
        );
    }

    /// A hand-over begun late must fail.
    ///
    /// Verifies: REQ-SEC-255. Technique: fault-injection (a boot's journal that
    /// never holds the first forwarded entry). Oracle: specification (the
    /// stream is handed over all the same, nothing before it, and the copier
    /// says why, after [`READS`] reads).
    #[test]
    fn a_head_not_found_hands_the_stream_over_alone_and_says_so() {
        let at = tempfile::tempdir().expect("a directory");
        let mut port = Vec::new();
        let said = std::cell::RefCell::new(Vec::new());
        let found = handed(
            FORWARDED.as_bytes(),
            &mut port,
            &journalctl(at.path(), &KEPT.replace("MESSAGE=first", "MESSAGE=other")),
            &at.path().join("handed"),
            &|why| said.borrow_mut().push(why.to_owned()),
        )
        .expect("the stream handed over");
        assert!(!found);
        let said = said.into_inner();
        assert!(
            said.len() == 1
                && said[0].contains("the boot's entries before it were not handed over"),
            "{said:?}"
        );
        assert_eq!(port, FORWARDED.as_bytes());
        assert_eq!(
            std::fs::read_to_string(at.path().join("runs"))
                .expect("counted")
                .lines()
                .count(),
            READS
        );
    }
}
