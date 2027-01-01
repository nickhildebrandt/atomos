// SPDX-License-Identifier: Apache-2.0

//! What a QEMU test's machines answered of their claims, kept in its record
//! as `claims`, passed or failed (roadmap M0.268): every answer line a test
//! daemon or a prober said on any console of the test -- the harness's
//! machines' and those `atomos test` kept in the workspace -- in the one
//! form every reader of an answer reads it by, `atomos-test-world`'s answer
//! line (`docs/boot/testd.md`, "What it says"), so that a run that passed
//! can be read back claim by claim: what was asked, the raw answer or its
//! length and digest, the verdict and when it was given.
//!
//! A line each, a [`Claim`] -- written by its one writer and read by its
//! one reader, `atomos_test_record::qemu` -- in the order the transcripts
//! are numbered in the record's `transcripts/`, by the console each was
//! written beside, and in the order each said them: the transcript's
//! number, a tab, where it was said -- `start <n>`, the start of a machine
//! by its number among the record's `starts`; `program <n>`, a console
//! the `atomos test` the test ran as its program `<n>` kept, whose starts
//! the harness did not begin; or `workspace`, any other: a console the
//! workspace holds, what a transcript held before the harness began its
//! machine, or all of a transcript whose starts could not be placed in it,
//! as `left-out` says --, a tab, and the answer as the line's writer
//! writes it, what a console put around it left behind:
//!
//! ```text
//! 1<TAB>start 2<TAB>TESTD ok system:hostname/live [hostname:4]<TAB><TAB>took=1<TAB>kind=file-equals<TAB>...
//! ```
//!
//! **Placed by where each start began.** A machine's daemon writes its
//! transcript from every start of it into one file, which QEMU appends to:
//! the harness notes the file's length as each start of the machine
//! begins, and an answer is the start's whose length its record begins at
//! or after, and before the next's
//! (`atomos_test_world::transcript::Transcript::parted`).
//!
//! **Bounded.** A test's `claims` holds at most [`Bounds::claims`] bytes,
//! and a run's tests together at most [`RUN`]: what a run's records keep is
//! counted beside its directory of records, in the run's own directory, in
//! [`LEDGER`] -- never among the records, whose directory holds a
//! directory a test program and nothing else --, which a test reads,
//! cuts its claims by and books what it kept in under the file's lock, and
//! gives back to as its record is taken away for the next. What does not
//! fit is left out by whole lines from the end, and `left-out` says how many answers of how many were kept and which
//! bound cut them. A file is written even where no machine answered
//! anything: an empty one says so, never silence. Where a console holds a
//! test daemon's summary ([`SUMMARY`]) and no console an answer, the
//! daemon answered a round its claims would keep nothing of: the record is
//! kept whole, as evidence, and refused -- the test fails for it -- rather
//! than passing with nothing behind it.
//!
//! **No secret in it.** Its answers are read from each console as the
//! record keeps it, redacted once by the one redaction of evidence
//! ([`crate::evidence`]'s `redacted`): a secret the console's text names --
//! by its name on one line, its value bare in an answer on another -- is
//! withheld in both, and the console kept and its claims agree answer for
//! answer. A daemon says content -- a file's, what a command printed, a
//! request's body -- by its length and digest alone, never whole.
//!
//! It is the evidence module's part of a record ([`crate::evidence`]),
//! which keeps it as the test's record ends.
//!
//! [`Bounds::claims`]: crate::evidence::Bounds::claims

use std::io::{Read as _, Seek as _, Write as _};
use std::path::{Path, PathBuf};

use atomos_syscall_process::locked::{Locked, opened};
use atomos_test_record::qemu::{CLAIMS, Claim, Place, RECORDS};
use atomos_test_world::answer::{Answer, PREFIX, SUMMARY};

use crate::evidence::{Transcribed, Unkept, at, transcribed, transcript_beside};

/// What a run counts the bytes its tests' `claims` keep in, a decimal
/// number, in the directory that holds its directory of records
/// ([`ledger`]): the room [`RUN`] leaves the next.
pub const LEDGER: &str = "claims-kept";

/// The ledger of the run whose directory of records is `run`: [`LEDGER`]
/// in the directory that holds it, the run's own -- `target/ci/<run>/`
/// beside its `qemu/` --, so that the records' directory holds a directory
/// a test program and nothing else, as every reader of it reads it.
#[must_use]
pub fn ledger(run: &Path) -> PathBuf {
    run.parent().unwrap_or(run).join(LEDGER)
}

/// The most a run's tests' `claims` hold together: 64 mebibytes, a few
/// hundred kilobytes for each of a feature tier's two hundred machine tests,
/// what the gate brings home of a run that passed.
pub const RUN: u64 = 64 << 20;

/// What was kept of a test's claims.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Kept {
    /// The bytes `claims` holds.
    pub(crate) bytes: u64,
    /// A line for `left-out`, where answers were left out.
    pub(crate) left_out: Option<String>,
    /// The first transcript that holds a test daemon's summary
    /// ([`SUMMARY`]), where none said an answer: claims that keep nothing
    /// of a round a daemon answered, which the record refuses once it is
    /// kept.
    pub(crate) unanswered: Option<PathBuf>,
    /// The first transcript that does not read, and how: claims that keep
    /// none of what it said, which the record refuses once it is kept.
    pub(crate) torn: Option<(PathBuf, atomos_test_world::transcript::Torn)>,
}

/// A transcript a record reads its claims from: the number of the console
/// it was written beside, that console, where what was said outside every
/// start of its machine was said, and each start of its machine -- its
/// number among the record's starts and the transcript's length, in bytes,
/// as it began; none where the harness started no machine on the console.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Transcribing<'a> {
    /// The console's number, as the record numbers its consoles.
    pub(crate) number: usize,
    /// The console.
    pub(crate) console: &'a Path,
    /// Where what was said before its machine's first start the harness
    /// began was said: the program's that kept the console, or the
    /// workspace.
    pub(crate) place: Place,
    /// Each start of its machine, in the order begun.
    pub(crate) starts: Vec<(u32, u64)>,
}

impl Transcribing<'_> {
    /// Where in its transcript each start of its machine began, in bytes:
    /// the places it is parted at.
    pub(crate) fn places(&self) -> Vec<usize> {
        self.starts
            .iter()
            .map(|(_, began)| usize::try_from(*began).unwrap_or(usize::MAX))
            .collect()
    }
}

/// Every answer the transcripts `transcripts` say -- each read beside its
/// console as the record numbers it, each redacted as the record keeps it,
/// each answer placed into the start it was said in -- kept in `record`'s
/// `claims`,
/// within `bound` bytes and the room the run whose directory of records is
/// `run` has left of `run_bound`, where the test is one of a run's; the
/// lines the test typed, `typed`, withheld as from every file.
///
/// # Errors
///
/// A console, the file or the run's ledger that could not be read or
/// written.
pub(crate) fn kept(
    transcripts: &[Transcribing<'_>],
    record: &Path,
    bound: u64,
    run: Option<(&Path, u64)>,
    typed: &[String],
) -> Result<Kept, Unkept> {
    // The run's ledger held from the room's reckoning to the booking of
    // what was kept, so that the tests a run keeps side by side share it.
    let ledger = run
        .map(|(run, run_bound)| Ledger::held(&ledger(run)).map(|held| (held, run_bound)))
        .transpose()?;
    let (room, cut_by) = match &ledger {
        Some((held, run_bound)) if run_bound.saturating_sub(held.used) < bound => (
            run_bound.saturating_sub(held.used),
            format!("the run's bound of {run_bound} bytes"),
        ),
        _ => (bound, format!("the test's bound of {bound} bytes")),
    };
    let room = usize::try_from(room).unwrap_or(usize::MAX);
    let mut said = String::new();
    let (mut answers, mut cut) = (0_usize, false);
    let (mut summed, mut torn) = (None, None);
    for transcript in transcripts {
        let number = u32::try_from(transcript.number).unwrap_or(u32::MAX);
        let summary = answered(transcript, typed, &mut torn, |place, answer| {
            answers += 1;
            let claim = Claim {
                transcript: number,
                place,
                answer,
            };
            let entry = format!("{}\n", claim.line());
            cut = cut || said.len() + entry.len() > room;
            if !cut {
                said.push_str(&entry);
            }
        })?;
        if summary && summed.is_none() {
            summed = Some(transcript_beside(transcript.console));
        }
    }
    let kept_answers = said.lines().count();
    let path = record.join(CLAIMS);
    std::fs::write(&path, &said).map_err(at(&path))?;
    let bytes = u64::try_from(said.len()).unwrap_or(u64::MAX);
    if let Some((held, _)) = ledger {
        held.booked(bytes)?;
    }
    Ok(Kept {
        bytes,
        left_out: left_out(&said, (kept_answers, answers), &cut_by),
        unanswered: summed.filter(|_| answers == 0),
        torn,
    })
}

/// The line for `left-out` of claims `kept`, `answers` of all kept: cut
/// past `cut_by`, or none where every answer was kept.
fn left_out(kept: &str, (kept_answers, answers): (usize, usize), cut_by: &str) -> Option<String> {
    (kept_answers < answers).then(|| {
        format!(
            "{CLAIMS}: {kept_answers} of {answers} answers kept, {} bytes: the rest past \
             {cut_by}\n",
            kept.len()
        )
    })
}

/// The directory of a run's records the record at `record` is one of: the
/// one the driver names in [`RECORDS`], where it holds `record`.
pub(crate) fn run_of(record: &Path) -> Option<PathBuf> {
    run_within(std::env::var_os(RECORDS), record)
}

/// [`run_of`], the driver naming `records`.
fn run_within(records: Option<std::ffi::OsString>, record: &Path) -> Option<PathBuf> {
    records
        .filter(|run| !run.is_empty())
        .map(PathBuf::from)
        .filter(|run| record.starts_with(run))
}

/// The bytes the record at `record` kept in its `claims` given back to its
/// run's ledger, as the record is taken away for the next: a case run
/// again, a test retried, keeps its claims once. Nothing where the record
/// keeps none or is no run's: `run`, the directory of the run's records.
///
/// # Errors
///
/// The run's ledger that could not be read or written.
pub(crate) fn given_back(record: &Path, run: Option<&Path>) -> Result<(), Unkept> {
    let Some(run) = run else {
        return Ok(());
    };
    let Ok(kept) = std::fs::metadata(record.join(CLAIMS)) else {
        return Ok(());
    };
    let mut held = Ledger::held(&ledger(run))?;
    held.used = held.used.saturating_sub(kept.len());
    held.booked(0)
}

/// The answers the transcript `transcript` says, beside its console
/// ([`transcript_beside`]), redacted as the record keeps it -- `typed`
/// withheld --, each as its writer writes it, handed to `each` in order
/// with where it was said: a line that holds [`PREFIX`] and reads as an
/// answer. Whether it holds a test daemon's summary ([`SUMMARY`]). A
/// transcript that is not there says none; one cut, what its whole records
/// do -- the record says it in `left-out` as it keeps the transcript -- and
/// one torn none, its path and how it is torn given to `torn` where none
/// was before.
fn answered(
    transcript: &Transcribing<'_>,
    typed: &[String],
    torn: &mut Option<(PathBuf, atomos_test_world::transcript::Torn)>,
    mut each: impl FnMut(Place, String),
) -> Result<bool, Unkept> {
    let parts = match transcribed(
        transcript.console,
        typed,
        &mut Vec::new(),
        &transcript.places(),
    )? {
        None => return Ok(false),
        Some(Transcribed::Read(parts)) => parts,
        Some(Transcribed::Torn(_, path, how)) => {
            torn.get_or_insert((path, how));
            return Ok(false);
        }
    };
    let mut summary = false;
    for (index, part) in parts.iter().enumerate() {
        // The first part is what was said before the machine's first start
        // the harness began: in no start.
        let place = index
            .checked_sub(1)
            .and_then(|index| transcript.starts.get(index))
            .map_or(transcript.place, |(number, _)| Place::Start(*number));
        for line in part.split('\n') {
            summary |= line.contains(SUMMARY);
            if line.contains(PREFIX)
                && let Some(answer) = Answer::read(line)
            {
                each(place, answer.written());
            }
        }
    }
    Ok(summary)
}

/// A run's ledger, held under its lock: the bytes its records' `claims`
/// keep.
struct Ledger {
    /// The file, locked until dropped.
    locked: Locked,
    /// Where it is.
    path: PathBuf,
    /// What it counted as it was taken. A ledger that says no number counts
    /// nothing kept: the room is the run's whole bound, never none.
    used: u64,
}

impl Ledger {
    /// The ledger at `path`, made where there is none, locked and read.
    fn held(path: &Path) -> Result<Self, Unkept> {
        let locked = Locked::exclusive(opened(path, true).map_err(at(path))?).map_err(at(path))?;
        let mut counted = String::new();
        locked
            .file()
            .read_to_string(&mut counted)
            .map_err(at(path))?;
        Ok(Self {
            locked,
            path: path.to_owned(),
            used: counted.trim().parse().unwrap_or(0),
        })
    }

    /// `bytes` more booked, written back, and the lock let go.
    fn booked(self, bytes: u64) -> Result<(), Unkept> {
        let mut file = self.locked.file();
        file.rewind().map_err(at(&self.path))?;
        file.set_len(0).map_err(at(&self.path))?;
        file.write_all(self.used.saturating_add(bytes).to_string().as_bytes())
            .map_err(at(&self.path))
    }
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;
    use std::path::{Path, PathBuf};

    use atomos_test_record::Said;
    use atomos_test_record::qemu::{Claim, Place};
    use atomos_test_world::answer::{Answer, Speaker, Verdict};
    use atomos_test_world::transcript::record;

    use super::{
        CLAIMS, Transcribing, given_back, kept, ledger, left_out, run_within, transcript_beside,
    };

    /// The consoles `found`, numbered as `consoles/` numbers them, each a
    /// console of the workspace's: in no start the harness began.
    fn numbered(found: &[PathBuf]) -> Vec<Transcribing<'_>> {
        found
            .iter()
            .enumerate()
            .map(|(index, console)| Transcribing {
                number: index + 1,
                console: console.as_path(),
                place: Place::Workspace,
                starts: Vec::new(),
            })
            .collect()
    }

    /// An answer line as a daemon writes it, held, with its evidence.
    fn held(id: &str, raw: &str) -> String {
        Answer {
            took: Some(2),
            kind: Some("file-equals".to_owned()),
            asked: Some(Said::Whole(format!("/etc/{id}\t{raw}"))),
            raw: Some(Said::Whole(raw.to_owned())),
            at: Some(1_798_134_594_000),
            ..Answer::new(
                Speaker::Machine,
                Verdict::Ok,
                &format!("system:{id}"),
                "x:1",
            )
        }
        .written()
    }

    /// A directory of the test's own holding the consoles `said`, each
    /// `<n>.serial.log`, the transcript beside each as its daemon wrote it
    /// -- a record of what each line says from its first `TESTD `, a line
    /// the console's end cuts begun and cut --, and a record directory
    /// beside them.
    fn consoles(said: &[&str]) -> (tempfile::TempDir, Vec<std::path::PathBuf>) {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let paths = said
            .iter()
            .enumerate()
            .map(|(n, text)| {
                let path = directory.path().join(format!("{n}.serial.log"));
                std::fs::write(&path, text).expect("written");
                let mut records = String::new();
                let mut number = 0;
                for line in text.split_inclusive('\n') {
                    let Some(at) = line.find("TESTD ") else {
                        continue;
                    };
                    number += 1;
                    let daemon = line[at..].trim_end_matches(['\r', '\n']);
                    if line.ends_with('\n') {
                        records.push_str(&record(number, daemon));
                    } else {
                        let _ = write!(records, "{number} {} {daemon}", daemon.len() + 9);
                    }
                }
                std::fs::write(transcript_beside(&path), records).expect("written");
                path
            })
            .collect();
        std::fs::create_dir(directory.path().join("record")).expect("made");
        (directory, paths)
    }

    fn read(record: &Path) -> String {
        std::fs::read_to_string(record.join(CLAIMS)).expect("the claims kept")
    }

    #[test]
    fn every_answer_of_every_console_is_kept_as_its_writer_writes_it() {
        // Technique: example of a passing run's consoles -- an answer the
        // kernel's time and the journal's prefix stand before on the
        // console, one a carriage return ends there, a prober's, and lines
        // that are no answer; each transcript what its daemon wrote. Oracle:
        // the answer line's one definition: each answer of the transcripts
        // read and written back, numbered by its console, in the order said.
        let first = held("hostname", "gw");
        let second = held("timezone", "Europe/Berlin");
        let probed = "TESTD probed ok ssh:reachable/lan [ssh:2]\t\tfrom=lan\tat=7".to_owned();
        let (directory, paths) = consoles(&[
            &format!(
                "[    3.1] atomos-testd[431]: {first}\r\nTESTD summary 2 answered, 0 failed\n\
                 Welcome to gw!\n{second}\n"
            ),
            &format!("TESTD probing: on every wire\n{probed}\n"),
        ]);
        let record = directory.path().join("record");
        let came = kept(&numbered(&paths), &record, 1 << 20, None, &[]).expect("kept");
        let expected =
            format!("1\tworkspace\t{first}\n1\tworkspace\t{second}\n2\tworkspace\t{probed}\n");
        assert_eq!(read(&record), expected);
        assert_eq!(
            came,
            super::Kept {
                bytes: u64::try_from(expected.len()).expect("small"),
                left_out: None,
                unanswered: None,
                torn: None,
            }
        );
    }

    #[test]
    fn each_answer_is_placed_into_the_start_its_machine_said_it_in() {
        // Technique: example of a machine started three times on one
        // transcript -- its second start saying nothing, its third begun
        // where the second left the file -- beside a console a program
        // kept. Oracle: the module's rule: an answer is the start's whose
        // length of the transcript its record begins at or after, and
        // before the next's; a program's console's answers are in none.
        let first = held("hostname", "gw");
        let second = held("timezone", "Europe/Berlin");
        let third = held("locale", "de_DE");
        let (directory, paths) = consoles(&["", &format!("{third}\n")]);
        let one = record(1, &first) + &record(2, "TESTD summary 1 answered, 0 failed");
        let other = record(1, &second);
        std::fs::write(transcript_beside(&paths[0]), format!("{one}{other}")).expect("written");
        let began = |length: &str| u64::try_from(length.len()).expect("small");
        let transcripts = [
            super::Transcribing {
                number: 1,
                console: &paths[0],
                place: Place::Workspace,
                starts: vec![(1, 0), (3, began(&one)), (4, began(&one))],
            },
            super::Transcribing {
                number: 2,
                console: &paths[1],
                place: Place::Program(1),
                starts: Vec::new(),
            },
        ];
        let record = directory.path().join("record");
        kept(&transcripts, &record, 1 << 20, None, &[]).expect("kept");
        assert_eq!(
            read(&record),
            format!("1\tstart 1\t{first}\n1\tstart 4\t{second}\n2\tprogram 1\t{third}\n")
        );
        let read_back: Vec<Claim> = read(&record)
            .lines()
            .map(|line| Claim::read(line).expect("a claim"))
            .collect();
        assert_eq!(
            read_back
                .iter()
                .map(|claim| claim.place)
                .collect::<Vec<_>>(),
            [Place::Start(1), Place::Start(4), Place::Program(1)],
            "read by the one reader as it was placed"
        );
    }

    #[test]
    fn consoles_that_said_a_daemon_s_summary_and_no_answer_are_named_unanswered() {
        // Technique: decision table of the empty pass -- transcripts of
        // which the second and third hold a daemon's summary and none an
        // answer it reads; a prober's summary alone, which is no daemon's;
        // and no transcript with anything. Oracle: the module's rule: the
        // first transcript that holds a summary is named where none said an
        // answer, and the empty claims are written all the same.
        let summary = "[    9.3] atomos-testd[664]: TESTD summary 1 answered, 0 failed, 0 \
                       elsewhere, 0 unbuilt, 0 unjudged\r\n";
        let (directory, paths) = consoles(&["Welcome to gw!\n", summary, summary]);
        let record = directory.path().join("record");
        let came = kept(&numbered(&paths), &record, 1 << 20, None, &[]).expect("kept");
        assert_eq!(read(&record), "");
        assert_eq!(
            came.unanswered.as_deref(),
            Some(directory.path().join("1.transcript").as_path())
        );

        let (directory, paths) = consoles(&["TESTD probed summary 0 answered, 0 failed\n"]);
        let record = directory.path().join("record");
        let came = kept(&numbered(&paths), &record, 1 << 20, None, &[]).expect("kept");
        assert_eq!((came.bytes, came.unanswered), (0, None));
    }

    #[test]
    fn an_answer_the_kernel_broke_into_on_the_console_is_kept_whole_from_its_transcript() {
        // Technique: breaker, the red of 2026-12-29 -- the kernel printed
        // into the middle of an answer and of the summary on the shared
        // console. Oracle: the transcript, which the daemon alone writes:
        // the answer is kept as the daemon wrote it, and the summary is
        // read, so the record is not called unanswered.
        let first = held("hostname", "gw");
        let (left, right) = first.split_at(20);
        let summary = "TESTD summary 1 answered, 0 failed, 0 elsewhere, 0 unbuilt, 0 unjudged";
        let (directory, paths) = consoles(&[""]);
        std::fs::write(
            &paths[0],
            format!(
                "{left}[   32.244018] clocksource: Long readout interval\n{right}\n\
                 TESTD summary 1 answ[   32.3] clocksource: skipping\nered, 0 failed\n"
            ),
        )
        .expect("written");
        std::fs::write(
            transcript_beside(&paths[0]),
            record(1, &first) + &record(2, summary),
        )
        .expect("written");
        let record = directory.path().join("record");
        let came = kept(&numbered(&paths), &record, 1 << 20, None, &[]).expect("kept");
        assert_eq!(read(&record), format!("1\tworkspace\t{first}\n"));
        assert_eq!(came.unanswered, None);
    }

    #[test]
    fn a_transcript_torn_keeps_no_answer_of_it() {
        // Technique: fault injection, a transcript whose second record is
        // lost. Oracle: the one reader: records past a tear cannot be told
        // from bytes no daemon wrote, so none of the transcript is kept.
        let (directory, paths) = consoles(&[""]);
        std::fs::write(
            transcript_beside(&paths[0]),
            record(1, &held("a", "b")) + &record(3, &held("c", "d")),
        )
        .expect("written");
        let record = directory.path().join("record");
        let came = kept(&numbered(&paths), &record, 1 << 20, None, &[]).expect("kept");
        assert_eq!((read(&record).as_str(), came.unanswered), ("", None));
        assert_eq!(
            came.torn,
            Some((
                directory.path().join("0.transcript"),
                atomos_test_world::transcript::Torn::Lost {
                    after: 1,
                    number: 3,
                    at: atomos_test_world::transcript::record(1, &held("a", "b")).len(),
                }
            ))
        );
    }

    #[test]
    fn a_console_cut_in_the_middle_of_an_answer_keeps_the_whole_ones_before_it() {
        // Technique: fault injection, a run cut short -- its machine
        // stopped while its daemon wrote, the transcript's last record
        // begun and cut. Oracle: the one reader: a record cut is no line,
        // and the whole ones before it are kept.
        let first = held("hostname", "gw");
        let (directory, paths) = consoles(&[&format!("{first}\nTESTD ok system:timez")]);
        let record = directory.path().join("record");
        let came = kept(&numbered(&paths), &record, 1 << 20, None, &[]).expect("kept");
        assert_eq!(read(&record), format!("1\tworkspace\t{first}\n"));
        assert_eq!(came.left_out, None);
    }

    #[test]
    fn a_test_whose_machines_answered_nothing_keeps_an_empty_claims_file() {
        // Technique: boundary -- no console, and a console without an
        // answer. Oracle: the module's rule: the file is written, empty.
        let (directory, paths) = consoles(&["Welcome to gw!\n"]);
        let record = directory.path().join("record");
        let mut found = paths.clone();
        found.push(directory.path().join("not-there.serial.log"));
        let came = kept(&numbered(&found), &record, 1 << 20, None, &[]).expect("kept");
        assert_eq!(read(&record), "");
        assert_eq!(came.bytes, 0);
        assert_eq!(came.left_out, None);
    }

    #[test]
    fn claims_are_held_to_the_test_s_bound_and_the_run_s_by_whole_lines() {
        // Technique: boundary value analysis of both bounds -- room for
        // every line, for two, and a run with room for one test only.
        // Oracle: the bounds the module states: whole lines from the
        // beginning, `left-out` naming the bound that cut, and the run's
        // ledger counting what each test kept.
        let lines: Vec<String> = (0..4).map(|n| held(&format!("n{n}"), "v")).collect();
        let console = lines
            .iter()
            .fold(String::new(), |all, line| all + line + "\n");
        let (directory, paths) = consoles(&[&console]);
        let record = directory.path().join("record");
        let one = u64::try_from(lines[0].len() + "1\tworkspace\t\n".len()).expect("small");

        let came = kept(&numbered(&paths), &record, 2 * one + 1, None, &[]).expect("kept");
        assert_eq!(read(&record).lines().count(), 2);
        assert_eq!(came.bytes, 2 * one);
        let said = came.left_out.expect("said");
        assert!(
            said.starts_with("claims: 2 of 4 answers kept") && said.contains("the test's bound of"),
            "{said}"
        );

        // A run with room for five lines: the first test keeps its four,
        // the second one, the third none -- each said.
        let run = directory.path().join("run");
        std::fs::create_dir(&run).expect("made");
        let whole = kept(
            &numbered(&paths),
            &record,
            1 << 20,
            Some((&run, 5 * one)),
            &[],
        )
        .expect("kept");
        assert_eq!((whole.bytes, whole.left_out), (4 * one, None));
        let second = kept(
            &numbered(&paths),
            &record,
            1 << 20,
            Some((&run, 5 * one)),
            &[],
        )
        .expect("kept");
        assert_eq!(second.bytes, one);
        let said = second.left_out.expect("said");
        assert!(
            said.starts_with("claims: 1 of 4 answers kept") && said.contains("the run's bound"),
            "{said}"
        );
        let third = kept(
            &numbered(&paths),
            &record,
            1 << 20,
            Some((&run, 5 * one)),
            &[],
        )
        .expect("kept");
        assert_eq!(third.bytes, 0);
        assert_eq!(read(&record), "");
        assert_eq!(
            std::fs::read_to_string(ledger(&run)).expect("counted"),
            (5 * one).to_string()
        );
    }

    #[test]
    fn a_secret_an_answer_says_is_withheld() {
        // Technique: example, a token in a held answer's raw value.
        // Oracle: the one redaction of evidence: what the secrets scan
        // finds is the withheld word, the rest of the line as it was.
        // Made of parts, so that the repository's own scan finds no token
        // in this file.
        let token = ["gh", "p_", "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8"].concat();
        let line = held("token", &token);
        let (directory, paths) = consoles(&[&format!("{line}\n")]);
        let record = directory.path().join("record");
        kept(&numbered(&paths), &record, 1 << 20, None, &[]).expect("kept");
        let kept = read(&record);
        assert!(!kept.contains(&token), "{kept}");
        assert!(
            kept.contains(atomos_secret_patterns::WITHHELD)
                && kept.starts_with("1\tworkspace\tTESTD ok system:token [x:1]"),
            "{kept}"
        );
    }

    #[test]
    fn a_run_s_ledger_books_what_was_kept_and_is_given_it_back_as_a_record_goes() {
        // Technique: state transition of the ledger -- a test cut by its
        // own bound below the run's room, its record taken away for a case
        // run again, a record without claims and one of no run. Oracle: the
        // module's rule: the ledger counts the bytes the run's records keep,
        // no more.
        let lines: Vec<String> = (0..4).map(|n| held(&format!("n{n}"), "v")).collect();
        let console = lines
            .iter()
            .fold(String::new(), |all, line| all + line + "\n");
        let (directory, paths) = consoles(&[&console]);
        let record = directory.path().join("record");
        let one = u64::try_from(lines[0].len() + "1\tworkspace\t\n".len()).expect("small");
        let run = directory.path().join("run");
        std::fs::create_dir(&run).expect("made");
        let booked = || std::fs::read_to_string(ledger(&run)).expect("counted");
        // Beside the run's records, never among them.
        assert_eq!(
            ledger(Path::new("/t/ci/r/qemu")),
            Path::new("/t/ci/r/claims-kept")
        );

        // Room for two lines and a byte: two kept, two booked -- the byte
        // the cut left unused is not.
        let came = kept(
            &numbered(&paths),
            &record,
            2 * one + 1,
            Some((&run, 1 << 20)),
            &[],
        )
        .expect("kept");
        assert_eq!(came.bytes, 2 * one);
        assert_eq!(booked(), (2 * one).to_string());
        assert!(!run.join(super::LEDGER).exists());

        given_back(&record, Some(&run)).expect("given back");
        assert_eq!(booked(), "0");

        // A record whose claims are gone gives nothing back; one of no run
        // touches no ledger.
        std::fs::remove_file(record.join(CLAIMS)).expect("taken away");
        given_back(&record, Some(&run)).expect("given back");
        assert_eq!(booked(), "0");
        let other = directory.path().join("other");
        given_back(&record, Some(&other)).expect("given back");
        given_back(&record, None).expect("nothing to give back");
        assert!(!other.exists());
    }

    #[test]
    fn left_out_says_how_many_answers_a_bound_cut_and_nothing_where_none_was() {
        // Technique: decision table of the line `left-out` is given -- cut,
        // kept whole, nothing said. Oracle: the module's rule that loss of
        // an answer is always said, and why.
        let said = "1\tworkspace\tTESTD ok a [b]\n";
        assert_eq!(
            left_out(said, (1, 3), "the test's bound of 9 bytes").as_deref(),
            Some(
                "claims: 1 of 3 answers kept, 27 bytes: the rest past the test's bound of 9 bytes\n"
            )
        );
        assert_eq!(left_out(said, (1, 1), "x"), None);
        assert_eq!(left_out("", (0, 0), "x"), None);
    }

    #[test]
    fn a_secret_the_console_names_is_withheld_where_an_answer_says_it_bare() {
        // Technique: breaker of a redaction per file -- a service prints a
        // key by its name, and a failed claim's found value is the same key
        // without it, on another line. Oracle: the one redaction of the
        // console as the record keeps it: the key is in neither the claims
        // nor the console kept, and the claims' answer is the kept
        // console's, character for character.
        let key = ["Zq8", "vR2xK9mW4tL7", "pQ3nB6yH1"].concat();
        let failed = format!(
            "TESTD failed app:key [app:1]\twrong key\ttook=1\texpected=x\tfound={key}\tkind=file-equals\tat=1"
        );
        let console = format!("app[7]: api_key = \"{key}\"\n{failed}\n");
        let (directory, paths) = consoles(&[&console]);
        let record = directory.path().join("record");
        kept(&numbered(&paths), &record, 1 << 20, None, &[]).expect("kept");
        let claims = read(&record);
        let redacted = crate::evidence::redacted(&paths[0], &[])
            .expect("read")
            .expect("there");
        assert!(
            !claims.contains(&key) && !redacted.contains(&key),
            "{claims}\n{redacted}"
        );
        let answer = redacted
            .lines()
            .find(|line| line.starts_with("TESTD failed"))
            .expect("the answer kept");
        assert_eq!(claims, format!("1\tworkspace\t{answer}\n"));
    }

    #[test]
    fn a_line_the_test_typed_is_withheld_from_the_claims_as_from_its_console() {
        // Technique: breaker of the typed lines' withholding -- a passphrase
        // the test typed on a machine's console comes back as a failed
        // claim's found value. Oracle: the one redaction the record keeps
        // the console by, given the same typed lines: the passphrase is in
        // neither, and the claims' answer is the kept console's.
        let typed = "correct horse battery staple".to_owned();
        let failed = format!(
            "TESTD failed app:word [app:1]\twrong word\ttook=1\texpected=x\tfound={typed}\tkind=file-equals\tat=1"
        );
        let (directory, paths) = consoles(&[&format!("{failed}\n")]);
        let record = directory.path().join("record");
        let lines = std::slice::from_ref(&typed);
        kept(&numbered(&paths), &record, 1 << 20, None, lines).expect("kept");
        let claims = read(&record);
        let redacted = crate::evidence::redacted(&paths[0], lines)
            .expect("read")
            .expect("there");
        assert!(
            !claims.contains(&typed) && !redacted.contains(&typed),
            "{claims}\n{redacted}"
        );
        let answer = redacted
            .lines()
            .find(|line| line.starts_with("TESTD failed"))
            .expect("the answer kept");
        assert_eq!(claims, format!("1\tworkspace\t{answer}\n"));
    }

    #[test]
    fn a_record_is_one_of_a_run_s_where_the_driver_names_a_directory_that_holds_it() {
        // Technique: equivalence partitioning of what the driver names --
        // nothing, an empty name, a directory holding the record, one that
        // does not. Oracle: the rule that only a run's own records share
        // its room.
        let record = Path::new("/r/run/qemu/p/t");
        assert_eq!(run_within(None, record), None);
        assert_eq!(run_within(Some("".into()), record), None);
        assert_eq!(
            run_within(Some("/r/run".into()), record).as_deref(),
            Some(Path::new("/r/run"))
        );
        assert_eq!(run_within(Some("/r/other".into()), record), None);
        assert_eq!(run_within(Some("/r/ru".into()), record), None);
    }

    #[test]
    fn a_ledger_that_cannot_be_opened_is_said_and_no_claims_are_kept() {
        // Technique: fault injection, a directory where the run's ledger
        // is. Oracle: §6a, nothing silent: the error names the ledger and
        // the system's reason, and the test's claims are not written past
        // a room nobody could reckon.
        let (directory, paths) = consoles(&[&format!("{}\n", held("a", "b"))]);
        let record = directory.path().join("record");
        let run = directory.path().join("run");
        std::fs::create_dir(&run).expect("made");
        std::fs::create_dir(ledger(&run)).expect("a directory in its place");
        let refused = kept(
            &numbered(&paths),
            &record,
            1 << 20,
            Some((&run, 1 << 20)),
            &[],
        )
        .expect_err("a directory is no ledger");
        assert_eq!(
            atomos_error::said(&refused),
            format!(
                "the test's record could not be kept: {}: Is a directory (os error 21)",
                ledger(&run).display()
            )
        );
        assert!(!record.join(CLAIMS).exists());
    }

    #[test]
    fn a_ledger_that_says_no_number_counts_nothing_kept() {
        // Technique: fault injection, a ledger a run left garbled. Oracle:
        // the rule that the room is then the run's whole bound.
        let (directory, paths) = consoles(&[&format!("{}\n", held("a", "b"))]);
        let record = directory.path().join("record");
        let run = directory.path().join("run");
        std::fs::create_dir(&run).expect("made");
        std::fs::write(ledger(&run), "garbled").expect("written");
        let came = kept(
            &numbered(&paths),
            &record,
            1 << 20,
            Some((&run, 1 << 20)),
            &[],
        )
        .expect("kept");
        assert_eq!(came.left_out, None);
        assert_eq!(
            std::fs::read_to_string(ledger(&run)).expect("counted"),
            came.bytes.to_string()
        );
    }
}
