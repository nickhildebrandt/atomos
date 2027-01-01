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
//! gap or an entry twice.
//!
//! The boot's journal is as long as the boot, so it is held nowhere (row
//! d16b2c2768): one read finds the first entry and writes nothing, and a
//! second writes each entry as it comes, gone on with from the last one
//! written where it breaks off ([`READS`] reads each). The two are compared
//! by how many entries they passed and by a digest of them
//! ([`atomos_journal_export::Written`]). Where the journal holds no such
//! entries -- the first not yet written, or the last handed over not before
//! it --, or the two reads differ -- a file vacuumed, renamed or left out
//! between them --, what stands before the first was handed over not at all
//! or in part: an entry of the copier's own is written in its place, before
//! the first ([`atomos_test_world::JOURNAL_LACKS`]), which fails the
//! harness's judge whatever the copy begins with (`atomos_testkit`'s
//! `refused_nothing_in_the_journal`), and the same is said on the copier's
//! error output, its unit failing: never passing what it did not see.

use std::io::{BufRead, BufReader, BufWriter, Write};
use std::path::Path;
use std::process::ExitCode;

use atomos_journal_export::{Exported, Field, Written, as_forwarded, between, followed};

use crate::journal::{JOURNALCTL, PAUSE};

/// How many times the boot's journal is read for the first entry journald
/// forwarded, which it writes to its file as soon as it has forwarded it:
/// a read begun in between finds it in the next. And how many times at
/// most it is then read to be handed over, each from where the one before
/// broke off.
pub(crate) const READS: usize = 3;

/// How long one read of the boot's journal that writes nothing may take: a
/// boot's first seconds, or, where journald started again, all of it until
/// then.
const PATIENCE: std::time::Duration = std::time::Duration::from_mins(1);

/// How long one read of the boot's journal handed over as it comes may
/// take: journalctl waits for the port there, which takes what the machine's
/// host writes to its disk, beside every other machine of the host.
const HANDING: std::time::Duration = std::time::Duration::from_mins(5);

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
        .map_err(|error| unwritten(&error))
}

/// That the port took no write, and why.
fn unwritten(error: &std::io::Error) -> String {
    format!(
        "the port could not be written: {}",
        atomos_error::said(error)
    )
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
        .map_err(Unread::Journal)
        .and_then(|after| head(after.as_ref(), &first, journalctl, port))
    {
        Ok(()) => true,
        Err(Unread::Journal(why)) => {
            said(&why);
            written(port, &as_forwarded(&lacking(&first, &why)))?;
            false
        }
        Err(Unread::Port(why)) => return Err(why),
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

/// The copier's own entry, `why` its message, of `first`'s boot and times,
/// before which it stands: entries before `first` are missing
/// ([`atomos_test_world::JOURNAL_LACKS`]).
fn lacking(first: &Exported, why: &str) -> Exported {
    let own = [
        ("_TRANSPORT", atomos_test_world::JOURNAL_LACKS),
        ("MESSAGE", why),
    ]
    .map(|(name, value)| Field {
        name: name.as_bytes().to_vec(),
        value: value.as_bytes().to_vec(),
        binary: value.contains('\n'),
    });
    let of_first = first.fields.iter().filter(|field| {
        [
            &b"_BOOT_ID"[..],
            b"__REALTIME_TIMESTAMP",
            b"__MONOTONIC_TIMESTAMP",
        ]
        .contains(&field.name.as_slice())
    });
    Exported {
        fields: own.into_iter().chain(of_first.cloned()).collect(),
    }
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

/// What one read of the boot's journal came to.
struct HeadRead {
    /// Whether the journal held the first forwarded entry, and the last
    /// handed over before it.
    found: bool,
    /// What `journalctl` complained of.
    complained: String,
}

impl HeadRead {
    /// Whether `journalctl` left a file of the journal out.
    fn left_a_file_out(&self) -> bool {
        crate::journal::complained_of_a_file(&self.complained)
    }
}

/// Why a read of the boot's journal handed nothing, or not all, over.
#[derive(Debug)]
enum Unread {
    /// The port took no write: why, said.
    Port(String),
    /// The journal gave no answer, or not the head: why, said.
    Journal(String),
}

impl From<String> for Unread {
    fn from(why: String) -> Self {
        Self::Journal(why)
    }
}

impl From<&str> for Unread {
    fn from(why: &str) -> Self {
        Self::Journal(why.to_owned())
    }
}

/// The entries of the boot's journal between `after` and `first`, as
/// `argv`, a `journalctl`, exports it, written onto `head` as they are read
/// and counted in `written`, one held at a time ([`between`]): a boot's journal is as long as the
/// boot, and the copier lives beside what the machine is asked. The read is
/// ended once `patience` has passed.
///
/// # Errors
///
/// [`Unread::Port`] where `head` could not be written; [`Unread::Journal`]
/// where `journalctl` could not be run, or did not end in time.
fn read(
    (argv, patience): (&[&str], std::time::Duration),
    after: Option<&Exported>,
    first: &Exported,
    written: &mut Written,
    head: &mut impl Write,
) -> Result<HeadRead, Unread> {
    let mut running = crate::answer::talk_to(argv)?;
    let output = running.output().ok_or("no standard output to read")?;
    let mut errors = running.errors().ok_or("no standard error to read")?;
    let complaints = std::thread::spawn(move || {
        let mut complained = Vec::new();
        let _ = std::io::Read::read_to_end(&mut errors, &mut complained);
        String::from_utf8_lossy(&complained).into_owned()
    });
    // Waited for beside the read: past its patience it is ended, which
    // ends the read.
    let waiting = std::thread::spawn(move || running.waited(patience));
    // The output is closed once the first is met: journalctl, with more of
    // the boot to write, ends by that.
    let found = between(BufReader::new(output), after, first, written, head);
    let ended = waiting.join().ok().flatten();
    let complained = complaints.join().unwrap_or_default();
    let found = found.map_err(|error| Unread::Port(unwritten(&error)))?;
    if !found && ended.is_none() {
        return Err(format!(
            "{} did not answer within {} seconds",
            argv.join(" "),
            patience.as_secs()
        )
        .into());
    }
    Ok(HeadRead { found, complained })
}

/// The entries of the boot's journal after `after` -- from its first where
/// none -- and before `first`, written to `port` as they are read. The
/// journal is read [`READS`] times at most until it holds them, nothing
/// written, a file it left out given a [`PAUSE`] to be there again; then
/// it is read to be handed over ([`handed_on`]).
///
/// # Errors
///
/// [`Unread::Port`] where `port` could not be written; [`Unread::Journal`]
/// where the journal did not hold them, nothing written, or not all of them
/// were handed over.
fn head(
    after: Option<&Exported>,
    first: &Exported,
    journalctl: &str,
    port: &mut impl Write,
) -> Result<(), Unread> {
    let boot = first.text("_BOOT_ID").ok_or(
        "journald's first forwarded entry names no boot (_BOOT_ID): the boot's entries before \
         it were not handed over",
    )?;
    let matched = format!("_BOOT_ID={boot}");
    let argv = [journalctl, "--quiet", "--output=export", matched.as_str()];
    let mut last = String::new();
    for reads in 1..=READS {
        let mut held = Written::default();
        let asked = (&argv[..], PATIENCE);
        let read = read(asked, after, first, &mut held, &mut std::io::sink())?;
        if read.left_a_file_out() && reads < READS {
            crate::journal::paused(PAUSE);
        } else if read.found {
            return handed_on((&argv, HANDING), after, first, &held, port);
        }
        last = crate::answer::shorten(read.complained.trim());
    }
    let from = if after.is_some() {
        ", after the last an earlier connection handed over,"
    } else {
        ""
    };
    Err(Unread::Journal(format!(
        "the boot's journal held no entry that is journald's first forwarded one{from} in \
         {READS} reads ({}): the boot's entries before it were not handed over; the last read \
         said: {last}",
        argv.join(" ")
    )))
}

/// The entries between `after` and `first` that a read which wrote nothing
/// passed, `held`, written to `port` as `asked` -- a journalctl and how long
/// one read may take -- is read again: each from the last entry written on
/// where the read before broke off -- cut, ended, or a file rotated beneath
/// it --, [`READS`] reads at most.
///
/// # Errors
///
/// [`Unread::Port`] where `port` could not be written; [`Unread::Journal`]
/// where no read came to `first`, or what was written is not what `held`
/// counted: what is missing from it was not handed over.
fn handed_on(
    asked: (&[&str], std::time::Duration),
    after: Option<&Exported>,
    first: &Exported,
    held: &Written,
    port: &mut impl Write,
) -> Result<(), Unread> {
    let mut onto = BufWriter::new(port);
    let mut handed = Written::default();
    let mut found = false;
    let mut last = String::new();
    for _ in 1..=READS {
        let from = handed.last().cloned();
        let from = from.as_ref().or(after);
        last = match read(asked, from, first, &mut handed, &mut onto) {
            Ok(read) => {
                found = read.found;
                crate::answer::shorten(read.complained.trim())
            }
            Err(Unread::Journal(why)) => why,
            Err(port) => return Err(port),
        };
        if found {
            break;
        }
    }
    onto.flush()
        .map_err(|error| Unread::Port(unwritten(&error)))?;
    if found && handed.same(held) {
        return Ok(());
    }
    let lacking = if found {
        "not the same ones"
    } else {
        "no read coming to that one"
    };
    Err(Unread::Journal(format!(
        "the boot's journal held {} entries before journald's first forwarded one, and {} were \
         handed over as it was read again, {lacking} ({}): what is missing was not handed over; \
         the last read said: {last}",
        held.entries(),
        handed.entries(),
        asked.0.join(" ")
    )))
}

#[cfg(test)]
mod tests {
    use atomos_journal_export::Written;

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

    /// Verifies: row 8d6b2bf092 (the journal handed over from the boot's
    /// first entry). Technique: scenario -- journald's socket stood after
    /// the kernel's banner and a line of the loader. Oracle: the boot's
    /// entries in order, each once, every one in journald's forwarded form.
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

    /// Verifies: row 8d6b2bf092 (without a gap or an entry twice). Technique:
    /// scenario -- journald started again in the boot, two entries taken
    /// while no connection took them. Oracle: the boot's entries in order,
    /// each once, across the two connections' copies; where the second's are
    /// not found, the copier's own entry before its first.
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
        // One the journal never holds, after the last handed over.
        let mut gone_on = Vec::new();
        let unwritten = again.replace("MESSAGE=again", "MESSAGE=unwritten");
        let said = std::cell::RefCell::new(Vec::new());
        assert!(
            !handed(
                unwritten.as_bytes(),
                &mut gone_on,
                &journalctl,
                &kept_at,
                &|why| said.borrow_mut().push(why.to_owned())
            )
            .expect("handed over")
        );
        let said = said.into_inner();
        assert!(
            said[0].contains(
                "first forwarded one, after the last an earlier connection handed over, in"
            )
        );
        assert_eq!(
            String::from_utf8_lossy(&gone_on),
            lacks(&said[0], "700", "70") + &unwritten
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
        let said = said.into_inner();
        assert!(said[0].contains("held no entry that is journald's first forwarded one in"));
        let hole = lacks(&said[0], "700", "70").replace("_BOOT_ID=b", "_BOOT_ID=c");
        assert_eq!(String::from_utf8_lossy(&its), hole + &other);
    }

    /// Verifies: row 8d6b2bf092 (a hand-over begun late must fail).
    /// Technique: fault injection -- a boot's journal that never holds the
    /// first forwarded entry. Oracle: the stream is handed over all the
    /// same, nothing before it, and the copier says why, after [`READS`]
    /// reads.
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
        assert_eq!(
            port,
            [lacks(&said[0], "300", "30"), FORWARDED.to_owned()]
                .concat()
                .as_bytes()
        );
        assert_eq!(
            std::fs::read_to_string(at.path().join("runs"))
                .expect("counted")
                .lines()
                .count(),
            READS
        );
    }

    /// The copier's own entry as journald forwards one, `why` its message, of
    /// the boot and the two times of the entry it stands before.
    fn lacks(why: &str, realtime: &str, monotonic: &str) -> String {
        format!(
            "_TRANSPORT=atomos-test-journal-lacks\nMESSAGE={why}\n_BOOT_ID=b\n\
             __REALTIME_TIMESTAMP={realtime}\n__MONOTONIC_TIMESTAMP={monotonic}\n\n"
        )
    }

    /// A stand-in for journalctl in `at` whose run `$run`, counted from 1,
    /// does as `when` says, a shell's line, with the files `kept`; `middle`,
    /// without its second entry; `later`, the third another one, taken
    /// later; and `cut`, ended inside the second: not there where `when` is
    /// `absent`.
    fn reads(at: &std::path::Path, when: &str) -> String {
        let program = journalctl(at, KEPT);
        let parts: Vec<&str> = KEPT.split_inclusive("\n\n").collect();
        let another = parts[2].replace("=first", "=after").replace("=30", "=40");
        let cut = KEPT.find("MESSAGE=loaded").expect("the second entry");
        for (name, export) in [
            ("middle", [parts[0], parts[2]].concat()),
            ("later", [parts[0], parts[1], &another].concat()),
            ("cut", KEPT[..cut].to_owned()),
        ] {
            std::fs::write(at.join(name), export).expect("the journal written");
        }
        if when == "absent" {
            std::fs::remove_file(&program).expect("removed");
            return program;
        }
        atomos_testkit::executable::write(
            std::path::Path::new(&program),
            format!(
                "#!/bin/sh\ncd {}\necho run >> runs\nrun=$(wc -l < runs)\n{when}\n",
                at.display()
            ),
            0o755,
        );
        program
    }

    /// Verifies: row d16b2c2768 (a head is read twice, held never, and one
    /// handed over in part fails). Technique: fault injection -- the reads
    /// after the first lack a middle entry and hold the first forwarded one,
    /// lack that one and hold a later, are cut inside an entry, once and
    /// every time, or are empty; a file left out of the first read, of every
    /// one, and said of the second, which holds all; no journalctl.
    /// Oracle: the port's exact bytes -- the boot's entries in order, each
    /// once and whole; where one is missing, the copier's entry where the
    /// stream begins, and the harness's judge failing on it.
    #[test]
    fn a_head_that_a_second_read_lacks_is_said_to_be_handed_over_in_part() {
        let complaint = "echo 'Journal file x is truncated, ignoring file.' >&2";
        let (banner, loaded) = (
            "_BOOT_ID=b\n_TRANSPORT=kernel\nMESSAGE=Linux version 6\n\
             __REALTIME_TIMESTAMP=100\n__MONOTONIC_TIMESTAMP=10\n\n",
            "_BOOT_ID=b\nMESSAGE=loaded\n__REALTIME_TIMESTAMP=200\n__MONOTONIC_TIMESTAMP=20\n\n",
        );
        let whole = [banner, loaded];
        for (when, before, lost) in [
            (
                format!("[ $run = 1 ] && {complaint}; cat kept"),
                &whole[..],
                None,
            ),
            (
                format!("[ $run = 2 ] && {complaint}; cat kept"),
                &whole,
                None,
            ),
            (format!("{complaint}; cat kept"), &whole, None),
            (
                "[ $run = 1 ] && cat kept || cat middle".to_owned(),
                &[banner],
                Some("held 2 entries before journald's first forwarded one, and 1 were"),
            ),
            (
                "[ $run = 1 ] && cat kept || cat later".to_owned(),
                &whole,
                Some("and 2 were handed over as it was read again, no read coming to that one"),
            ),
            (
                "[ $run = 2 ] && cat cut || cat kept".to_owned(),
                &whole,
                None,
            ),
            (
                "[ $run = 1 ] && cat kept || cat cut".to_owned(),
                &[banner],
                Some("and 1 were handed over as it was read again, no read coming to that one"),
            ),
            (
                "[ $run = 1 ] && cat kept".to_owned(),
                &[],
                Some("and 0 were handed over as it was read again, no read coming to that one"),
            ),
            ("absent".to_owned(), &[], Some("could not be")),
        ] {
            let at = tempfile::tempdir().expect("a directory");
            let program = reads(at.path(), &when);
            let mut port = Vec::new();
            let said = std::cell::RefCell::new(Vec::new());
            let found = handed(
                FORWARDED.as_bytes(),
                &mut port,
                &program,
                &at.path().join("handed"),
                &|why| said.borrow_mut().push(why.to_owned()),
            )
            .expect("the stream handed over");
            let said = said.into_inner();
            assert_eq!(found, lost.is_none(), "{when}: {said:?}");
            assert_eq!(said.len(), usize::from(lost.is_some()), "{when}: {said:?}");
            assert!(
                lost.is_none_or(|lost| said[0].contains(lost)),
                "{when}: {said:?}"
            );
            let hole = said.first().map(|why| lacks(why, "300", "30"));
            let handed_over = [&before.concat(), &hole.unwrap_or_default(), FORWARDED].concat();
            assert_eq!(
                String::from_utf8_lossy(&port),
                handed_over,
                "{when}: {said:?}"
            );
            let judged = atomos_testkit::qemu::refused_nothing_in_the_journal(&port, "its journal");
            assert_eq!(
                format!("{judged:?}").contains("with entries missing"),
                lost.is_some(),
                "{when}: {judged:?}"
            );
        }
    }

    /// Verifies: row d16b2c2768 (each read bounded). Technique: fault
    /// injection -- a journalctl that never ends, asked for what is not
    /// written and for what is handed over, a first entry that names
    /// no boot to ask it for, and a port that takes nothing. Oracle: the
    /// read is ended and said so, and so is the boot not named; a port that
    /// takes no write is the copier's own failure, not the journal's.
    #[test]
    fn a_read_that_never_ends_is_ended_and_a_port_that_takes_nothing_is_an_error() {
        let at = tempfile::tempdir().expect("a directory");
        let program = at.path().join("journalctl");
        atomos_testkit::executable::write(&program, "#!/bin/sh\nexec sleep 600\n", 0o755);
        let first = atomos_journal_export::forwarded(FORWARDED.as_bytes()).remove(0);
        let why = super::read(
            (
                &[program.to_str().expect("a path in UTF-8")],
                std::time::Duration::ZERO,
            ),
            None,
            &first,
            &mut Written::default(),
            &mut std::io::sink(),
        )
        .err();
        assert!(
            matches!(&why, Some(super::Unread::Journal(why)) if why.contains("did not answer within")),
            "{why:?}"
        );

        let mut held = Written::default();
        atomos_journal_export::between(
            KEPT.as_bytes(),
            None,
            &first,
            &mut held,
            &mut std::io::sink(),
        )
        .expect("a sink takes every write");
        let asked = (
            &[program.to_str().expect("a path in UTF-8")][..],
            std::time::Duration::ZERO,
        );
        let why = super::handed_on(asked, None, &first, &held, &mut Vec::new()).err();
        assert!(
            matches!(&why, Some(super::Unread::Journal(why))
                if why.contains("held 2 entries") && why.contains("and 0 were")
                    && why.contains("did not answer within 0 seconds")),
            "{why:?}"
        );

        let said = std::cell::RefCell::new(Vec::new());
        let bootless = FORWARDED.replace("_BOOT_ID=b\n", "");
        assert!(
            !handed(
                bootless.as_bytes(),
                &mut Vec::new(),
                &journalctl(at.path(), KEPT),
                &at.path().join("handed"),
                &|why| said.borrow_mut().push(why.to_owned()),
            )
            .expect("the stream handed over")
        );
        assert!(said.into_inner()[0].contains("names no boot (_BOOT_ID)"));

        // Found as the head is flushed, and as it is written where it is
        // longer than what is gathered for one write.
        for loaded in ["loaded".to_owned(), "loaded ".repeat(4096)] {
            let mut full = &mut [0u8; 8][..];
            let kept = KEPT.replace("loaded", &loaded);
            let why = handed(
                FORWARDED.as_bytes(),
                &mut full,
                &journalctl(at.path(), &kept),
                &at.path().join("handed"),
                &|why| panic!("{why}"),
            )
            .expect_err("no write taken");
            assert!(why.starts_with("the port could not be written: "), "{why}");
        }
    }
}
