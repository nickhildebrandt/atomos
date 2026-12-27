// SPDX-License-Identifier: Apache-2.0

//! What a QEMU test's machines answered of their claims, kept in its record
//! as `claims`, passed or failed (roadmap M0.268): every answer line a test
//! daemon, a prober or `atomos test` said on its own line -- each machine's
//! test daemon's line (`testd.log` beside its console, `docs/boot/testd.md`,
//! "Said on its line"), `atomos test`'s own console -- in the one form every
//! reader of an answer reads it by, `atomos-test-world`'s answer line
//! (`docs/boot/testd.md`, "What it says"), so that a run that passed can be
//! read back claim by claim: what was asked, the raw answer or its length
//! and digest, the verdict and when it was given.
//!
//! **Read from the speakers' own lines, never from a console.** The kernel
//! and systemd write into the serial console where they please, and tear an
//! answer there; the daemon's line has one writer, and its records say each
//! line whole or say that it is not. A console with no daemon's line beside
//! it -- a machine without a test daemon -- answers nothing the claims read,
//! and `left-out` says so.
//!
//! A line each, in the order the lines are numbered in the record's
//! `daemon/` and in the order each said them: the line's number, a tab, and
//! the answer as the line's writer writes it:
//!
//! ```text
//! 1<TAB>TESTD ok system:hostname/live [hostname:4]<TAB><TAB>took=1<TAB>kind=file-equals<TAB>...
//! ```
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
//! anything: an empty one says so, never silence. Where a daemon's line
//! holds its summary ([`SUMMARY`]) and no line an answer, the daemon
//! answered a round its claims would keep nothing of: the record is kept
//! whole, as evidence, and refused -- the test fails for it -- rather than
//! passing with nothing behind it. So is one whose speaker's line holds an
//! answer its writer tore (`atomos_test_world::answer::torn`): a line
//! written whole by its one writer holds none, and one there is a defect
//! of the daemon's or of `atomos test`'s, never an answer passed over.
//!
//! **No secret in it.** Its answers are read from each line as the record
//! keeps it, each line withheld from alone by the one redaction of
//! evidence ([`crate::evidence`]'s `spoken`), so that the line kept and its
//! claims agree answer for answer. A daemon says content -- a file's, what
//! a command printed, a request's body -- by its length and digest alone,
//! never whole.
//!
//! It is the evidence module's part of a record ([`crate::evidence`]),
//! which keeps it as the test's record ends.
//!
//! [`Bounds::claims`]: crate::evidence::Bounds::claims

use std::io::{Read as _, Seek as _, Write as _};
use std::path::{Path, PathBuf};

use atomos_syscall_process::locked::{Locked, opened};
use atomos_test_record::qemu::RECORDS;
use atomos_test_world::answer::{Answer, torn};

use crate::evidence::{Spoken, Unkept, at};

/// The claims, in a test's record.
pub const CLAIMS: &str = "claims";

/// What a test daemon's summary of a round begins with, wherever a console
/// puts it (`docs/boot/testd.md`, "What it says"): a daemon that said it
/// answered its round, so that a record whose daemon's line holds one and
/// whose claims keep no answer did not read them.
pub const SUMMARY: &str = "TESTD summary ";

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
    /// The first daemon's line that holds its summary ([`SUMMARY`]), where
    /// no line said an answer: claims that keep nothing of a round a daemon
    /// answered, which the record refuses once it is kept.
    pub(crate) unanswered: Option<PathBuf>,
    /// The first speaker's line that holds an answer its writer tore, and
    /// that line: a defect, which the record refuses once it is kept.
    pub(crate) torn: Option<(PathBuf, String)>,
}

/// Every answer the speakers' lines `lines` say -- each numbered as the
/// record numbers it in `daemon/`, each as the record keeps it
/// ([`crate::evidence`]'s `spoken`) -- kept in `record`'s `claims`, within
/// `bound` bytes and the room the run whose directory of records is `run`
/// has left of `run_bound`, where the test is one of a run's.
///
/// # Errors
///
/// The file or the run's ledger that could not be read or written.
pub(crate) fn kept(
    lines: &[(usize, &Path, &Spoken)],
    record: &Path,
    bound: u64,
    run: Option<(&Path, u64)>,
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
    for (number, path, spoken) in lines {
        let read = answered(spoken, |line| {
            answers += 1;
            let entry = format!("{number}\t{line}\n");
            cut = cut || said.len() + entry.len() > room;
            if !cut {
                said.push_str(&entry);
            }
        });
        if read.summary && summed.is_none() {
            summed = Some(path.to_path_buf());
        }
        if torn.is_none() {
            torn = read.torn.map(|line| (path.to_path_buf(), line));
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

/// What a speaker's line said besides its answers.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Read {
    /// Whether it holds a test daemon's summary ([`SUMMARY`]).
    summary: bool,
    /// Its first answer its writer tore, where it holds one.
    torn: Option<String>,
}

/// The answers the speaker's line `spoken` says, each as its writer writes
/// it, handed to `each` in order: each line of its records -- a suite's
/// claim and its cases are lines of one -- that reads as an answer. Whether
/// it holds a test daemon's summary, and the first answer torn.
fn answered(spoken: &Spoken, mut each: impl FnMut(String)) -> Read {
    let mut read = Read::default();
    for line in spoken.lines.iter().flat_map(|record| record.split('\n')) {
        read.summary |= line.contains(SUMMARY);
        if let Some(answer) = Answer::read(line) {
            each(answer.written());
        } else if torn(line) && read.torn.is_none() {
            read.torn = Some(line.to_owned());
        }
    }
    read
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

/// The record's speakers' lines, numbered as `daemon/` numbers them.
pub(crate) fn numbered(found: &[(PathBuf, Spoken)]) -> Vec<(usize, &Path, &Spoken)> {
    found
        .iter()
        .enumerate()
        .map(|(index, (path, spoken))| (index + 1, path.as_path(), spoken))
        .collect()
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};

    use atomos_test_record::Said;
    use atomos_test_world::answer::{Answer, Speaker, Verdict};
    use atomos_test_world::record::encoded;

    use super::{CLAIMS, given_back, kept, ledger, left_out, numbered, run_within};
    use crate::evidence::{Spoken, spoken};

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

    /// The records of `lines`, as a daemon writes them on its line.
    fn records(lines: &[&str]) -> Vec<u8> {
        lines
            .iter()
            .flat_map(|line| encoded(line).expect("a line a record carries"))
            .collect()
    }

    /// A directory of the test's own holding the daemons' lines `said`, each
    /// `<n>.testd.log` holding the octets given, and a record directory
    /// beside them.
    fn written(said: &[Vec<u8>]) -> (tempfile::TempDir, Vec<PathBuf>) {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let paths = said
            .iter()
            .enumerate()
            .map(|(n, octets)| {
                let path = directory.path().join(format!("{n}.testd.log"));
                std::fs::write(&path, octets).expect("written");
                path
            })
            .collect();
        std::fs::create_dir(directory.path().join("record")).expect("made");
        (directory, paths)
    }

    /// A directory holding a daemon's line for each of `said`, its lines a
    /// record each, and a record directory beside them.
    fn lines(said: &[&[&str]]) -> (tempfile::TempDir, Vec<PathBuf>) {
        written(&said.iter().map(|lines| records(lines)).collect::<Vec<_>>())
    }

    /// Each line at `paths` as the record keeps it, `typed` withheld.
    fn kept_of(paths: &[PathBuf], typed: &[String]) -> Vec<(PathBuf, Spoken)> {
        paths
            .iter()
            .map(|path| (path.clone(), spoken(path, typed).expect("read")))
            .collect()
    }

    fn read(record: &Path) -> String {
        std::fs::read_to_string(record.join(CLAIMS)).expect("the claims kept")
    }

    #[test]
    fn every_answer_of_every_speaker_s_line_is_kept_as_its_writer_writes_it() {
        // Technique: example of a passing run's daemons' lines -- answers
        // among a daemon's other lines, a record holding a suite's claim
        // and its case, a line each, and a prober's. Oracle: the answer
        // line's one definition: each answer read and written back,
        // numbered by its line, in the order said.
        let first = held("hostname", "gw");
        let second = held("timezone", "Europe/Berlin");
        let suite = "TESTD ok tests:boot [t:1]\t\ttook=1\tkind=suite\tasked=q\traw=v\tat=7";
        let case = "TESTD ok tests:boot/first [t:1]\t\ttook=1\tkind=case\tasked=q\traw=v\tat=7";
        let probed = "TESTD probed ok ssh:reachable/lan [ssh:2]\t\tfrom=lan\tat=7";
        let both = format!("{suite}\n{case}");
        let (directory, paths) = lines(&[
            &[
                "TESTD booted 0d5f6d32-5b2e-4f3c-9c1a-6a3e2b1f9e7d",
                &first,
                "TESTD summary 2 answered, 0 failed",
                &second,
                &both,
            ],
            &["TESTD probing: on every wire", probed],
        ]);
        let record = directory.path().join("record");
        let said = kept_of(&paths, &[]);
        let stored = kept(&numbered(&said), &record, 1 << 20, None).expect("kept");
        let expected = format!("1\t{first}\n1\t{second}\n1\t{suite}\n1\t{case}\n2\t{probed}\n");
        assert_eq!(read(&record), expected);
        assert_eq!(
            stored,
            super::Kept {
                bytes: u64::try_from(expected.len()).expect("small"),
                left_out: None,
                unanswered: None,
                torn: None,
            }
        );
    }

    #[test]
    fn lines_that_said_a_daemon_s_summary_and_no_answer_are_named_unanswered() {
        // Technique: decision table of the empty pass -- daemons' lines of
        // which the second and third hold a daemon's summary and none an
        // answer; a prober's summary alone, which is no daemon's; and no
        // line with anything. Oracle: the module's rule: the first line
        // that holds a summary is named where no line said an answer, and
        // the empty claims are written all the same.
        let summary = "TESTD summary 1 answered, 0 failed, 0 elsewhere, 0 unbuilt, 0 unjudged";
        let (directory, paths) = lines(&[
            &["TESTD booted 0d5f6d32-5b2e-4f3c-9c1a-6a3e2b1f9e7d"],
            &[summary],
            &["TESTD round 1", summary],
        ]);
        let record = directory.path().join("record");
        let came = kept(&numbered(&kept_of(&paths, &[])), &record, 1 << 20, None).expect("kept");
        assert_eq!(read(&record), "");
        assert_eq!(came.unanswered.as_deref(), Some(paths[1].as_path()));

        let (directory, paths) = lines(&[&["TESTD probed summary 0 answered, 0 failed"]]);
        let record = directory.path().join("record");
        let came = kept(&numbered(&kept_of(&paths, &[])), &record, 1 << 20, None).expect("kept");
        assert_eq!((came.bytes, came.unanswered), (0, None));
    }

    #[test]
    fn a_line_cut_in_the_middle_of_a_record_keeps_the_whole_ones_before_it() {
        // Technique: fault injection, a run cut short -- its machine
        // stopped while its daemon wrote, the line's last record half
        // written. Oracle: the record's grammar: a record not whole is no
        // line, is not kept, and is said with where it lies.
        let first = held("hostname", "gw");
        let mut octets = records(&[&first]);
        let whole = octets.len();
        octets.extend_from_slice(&records(&["TESTD ok system:timezone [x:1]"])[..20]);
        let (directory, paths) = written(&[octets]);
        let record = directory.path().join("record");
        let said = kept_of(&paths, &[]);
        let came = kept(&numbered(&said), &record, 1 << 20, None).expect("kept");
        assert_eq!(read(&record), format!("1\t{first}\n"));
        assert_eq!((came.left_out, came.torn), (None, None));
        assert_eq!(
            said[0].1.lost,
            [format!(
                "octets {whole} to {}: {}",
                whole + 20,
                atomos_test_world::lost::UNENDED
            )]
        );
    }

    #[test]
    fn an_answer_torn_on_a_speaker_s_line_is_named_a_defect_and_the_whole_ones_kept() {
        // Technique: fault injection of a writer's defect -- a whole
        // record whose answer is cut before its origin's bracket closes,
        // between whole ones, and a second torn one after it. Oracle: the
        // module's rule: a speaker's line is written whole, so that a torn
        // answer on it is a defect, named with its line -- the first --
        // and never passed over as no answer; the whole answers are kept.
        let (first, last) = (held("hostname", "gw"), held("timezone", "UTC"));
        let torn = "TESTD ok system:locale [x:1";
        let (directory, paths) = lines(&[&[&first, torn, &last, "TESTD failed a:b"]]);
        let record = directory.path().join("record");
        let came = kept(&numbered(&kept_of(&paths, &[])), &record, 1 << 20, None).expect("kept");
        assert_eq!(read(&record), format!("1\t{first}\n1\t{last}\n"));
        assert_eq!(came.torn, Some((paths[0].clone(), torn.to_owned())));
        assert_eq!(came.unanswered, None);
    }

    #[test]
    fn a_test_whose_machines_answered_nothing_keeps_an_empty_claims_file() {
        // Technique: boundary -- no daemon's line, and a line without an
        // answer. Oracle: the module's rule: the file is written, empty.
        let (directory, paths) = lines(&[&["TESTD booted 0d5f6d32-5b2e-4f3c-9c1a-6a3e2b1f9e7d"]]);
        let record = directory.path().join("record");
        let gone = spoken(&directory.path().join("not-there.testd.log"), &[]).expect("read");
        assert_eq!(
            (gone.lines.len(), gone.records.len(), gone.lost.as_slice()),
            (0, 0, ["not there".to_owned()].as_slice())
        );
        let came = kept(&numbered(&kept_of(&paths, &[])), &record, 1 << 20, None).expect("kept");
        assert_eq!(read(&record), "");
        assert_eq!(came.bytes, 0);
        assert_eq!(came.left_out, None);
        let none = kept(&[], &record, 1 << 20, None).expect("kept");
        assert_eq!((read(&record).as_str(), none.bytes), ("", 0));
    }

    #[test]
    fn claims_are_held_to_the_test_s_bound_and_the_run_s_by_whole_lines() {
        // Technique: boundary value analysis of both bounds -- room for
        // every line, for two, and a run with room for one test only.
        // Oracle: the bounds the module states: whole lines from the
        // beginning, `left-out` naming the bound that cut, and the run's
        // ledger counting what each test kept.
        let answers: Vec<String> = (0..4).map(|n| held(&format!("n{n}"), "v")).collect();
        let said: Vec<&str> = answers.iter().map(String::as_str).collect();
        let (directory, paths) = lines(&[&said]);
        let spoken = kept_of(&paths, &[]);
        let record = directory.path().join("record");
        let one = u64::try_from(answers[0].len() + 3).expect("small");

        let came = kept(&numbered(&spoken), &record, 2 * one + 1, None).expect("kept");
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
        let whole =
            kept(&numbered(&spoken), &record, 1 << 20, Some((&run, 5 * one))).expect("kept");
        assert_eq!((whole.bytes, whole.left_out), (4 * one, None));
        let second =
            kept(&numbered(&spoken), &record, 1 << 20, Some((&run, 5 * one))).expect("kept");
        assert_eq!(second.bytes, one);
        let said = second.left_out.expect("said");
        assert!(
            said.starts_with("claims: 1 of 4 answers kept") && said.contains("the run's bound"),
            "{said}"
        );
        let third =
            kept(&numbered(&spoken), &record, 1 << 20, Some((&run, 5 * one))).expect("kept");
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
        let (directory, paths) = lines(&[&[&line]]);
        let record = directory.path().join("record");
        kept(&numbered(&kept_of(&paths, &[])), &record, 1 << 20, None).expect("kept");
        let kept = read(&record);
        assert!(!kept.contains(&token), "{kept}");
        assert!(
            kept.contains(atomos_secret_patterns::WITHHELD)
                && kept.starts_with("1\tTESTD ok system:token [x:1]"),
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
        let answers: Vec<String> = (0..4).map(|n| held(&format!("n{n}"), "v")).collect();
        let said: Vec<&str> = answers.iter().map(String::as_str).collect();
        let (directory, paths) = lines(&[&said]);
        let record = directory.path().join("record");
        let one = u64::try_from(answers[0].len() + 3).expect("small");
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
            &numbered(&kept_of(&paths, &[])),
            &record,
            2 * one + 1,
            Some((&run, 1 << 20)),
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
        let said = "1\tTESTD ok a [b]\n";
        assert_eq!(
            left_out(said, (1, 3), "the test's bound of 9 bytes").as_deref(),
            Some(
                "claims: 1 of 3 answers kept, 17 bytes: the rest past the test's bound of 9 bytes\n"
            )
        );
        assert_eq!(left_out(said, (1, 1), "x"), None);
        assert_eq!(left_out("", (0, 0), "x"), None);
    }

    #[test]
    fn a_secret_a_record_names_is_withheld_where_its_answer_says_it_bare() {
        // Technique: breaker of a redaction per record -- a record whose
        // first line prints a key by its name, and whose second, a failed
        // claim's, says the same key without it as its found value.
        // Oracle: the one redaction of the record as the line keeps it: the
        // key is in neither the claims nor the line kept, and the claims'
        // answer is the kept line's, character for character.
        let key = ["Zq8", "vR2xK9mW4tL7", "pQ3nB6yH1"].concat();
        let failed = format!(
            "TESTD failed app:key [app:1]\twrong key\ttook=1\texpected=x\tfound={key}\tkind=file-equals\tat=1"
        );
        let both = format!("app[7]: api_key = \"{key}\"\n{failed}");
        let (directory, paths) = lines(&[&[&both]]);
        let record = directory.path().join("record");
        let said = kept_of(&paths, &[]);
        kept(&numbered(&said), &record, 1 << 20, None).expect("kept");
        let claims = read(&record);
        let line = said[0].1.lines.concat();
        assert!(
            !claims.contains(&key) && !line.contains(&key),
            "{claims}\n{line}"
        );
        let answer = line
            .lines()
            .find(|line| line.starts_with("TESTD failed"))
            .expect("the answer kept");
        assert_eq!(claims, format!("1\t{answer}\n"));
        assert_eq!(
            said[0].1.records,
            [encoded(&line).expect("a line a record carries")]
        );
    }

    #[test]
    fn a_line_the_test_typed_is_withheld_from_the_claims_as_from_its_speaker_s_line() {
        // Technique: breaker of the typed lines' withholding -- a passphrase
        // the test typed on a machine's console comes back as a failed
        // claim's found value. Oracle: the one redaction the record keeps
        // the line by, given the same typed lines: the passphrase is in
        // neither, and the claims' answer is the kept line's.
        let typed = "correct horse battery staple".to_owned();
        let failed = format!(
            "TESTD failed app:word [app:1]\twrong word\ttook=1\texpected=x\tfound={typed}\tkind=file-equals\tat=1"
        );
        let (directory, paths) = lines(&[&[&failed]]);
        let record = directory.path().join("record");
        let typed_lines = std::slice::from_ref(&typed);
        let said = kept_of(&paths, typed_lines);
        kept(&numbered(&said), &record, 1 << 20, None).expect("kept");
        let claims = read(&record);
        let line = &said[0].1.lines[0];
        assert!(
            !claims.contains(&typed) && !line.contains(&typed),
            "{claims}\n{line}"
        );
        assert_eq!(claims, format!("1\t{line}\n"));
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
        let (directory, paths) = lines(&[&[&held("a", "b")]]);
        let record = directory.path().join("record");
        let run = directory.path().join("run");
        std::fs::create_dir(&run).expect("made");
        std::fs::create_dir(ledger(&run)).expect("a directory in its place");
        let refused = kept(
            &numbered(&kept_of(&paths, &[])),
            &record,
            1 << 20,
            Some((&run, 1 << 20)),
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
        let (directory, paths) = lines(&[&[&held("a", "b")]]);
        let record = directory.path().join("record");
        let run = directory.path().join("run");
        std::fs::create_dir(&run).expect("made");
        std::fs::write(ledger(&run), "garbled").expect("written");
        let came = kept(
            &numbered(&kept_of(&paths, &[])),
            &record,
            1 << 20,
            Some((&run, 1 << 20)),
        )
        .expect("kept");
        assert_eq!(came.left_out, None);
        assert_eq!(
            std::fs::read_to_string(ledger(&run)).expect("counted"),
            came.bytes.to_string()
        );
    }
}
