// SPDX-License-Identifier: Apache-2.0

//! The claims a run's machine tests judged, read back from their records
//! (roadmap M0.268): `cargo xtask __claims counted <RECORDS> <RAN>`, over the
//! run's directory of QEMU tests' records (`ATOMOS_CI_RECORDS`,
//! atomos-ci's `run::RECORDS`), `<RAN>` the number of acceptance test targets
//! the stage ran. It reads what each test daemon said from its transcript
//! (docs/boot/testd.md, "Its transcript"), which the daemon alone writes,
//! never from the shared serial console, where the kernel's messages tear
//! its lines.
//!
//! Each test's record (atomos-testkit's evidence module) keeps `claims`:
//! every answer its machines' test daemons and probers said, a line each,
//! `<console's number><TAB><answer line>`, the answer in its one form
//! (`atomos_test_answer`). The job
//!
//! - **counts them by the claim's kind and verdict** and says the table
//!   last, so that the stage's log ends with what its tests judged: how
//!   many claims of each kind held, failed, were asked elsewhere, are
//!   about unbuilt work or were not judged;
//! - **fails a test whose record does not keep what its machines
//!   answered**: a record without `claims`, a line of it that is no answer,
//!   or a transcript whose answers are not those its `claims` keeps of it
//!   -- read from the transcripts themselves (`transcripts/*.gz`, numbered
//!   as the consoles beside which they were written), not from what the
//!   record says of them. A transcript the record cut to its head and tail
//!   holds its first answers and its last; claims `left-out` says were cut
//!   to their bound hold a transcript's first answers, as many as were
//!   kept.
//! - **fails a held answer that does not carry its evidence**: an `ok` line
//!   without its kind, what was asked, its raw answer or its time, which
//!   every speaker's held answer carries by construction (the daemon's
//!   answer type has no `ok` without its raw answer) -- checked here on
//!   every run, not assumed. Every such line of a record is named and its
//!   answer counted with the rest: the first five whole, those beyond by
//!   their numbers alone.
//! - **fails a record that keeps no answer where a transcript holds a test
//!   daemon's summary** ([`SUMMARY`]): a daemon that reached its summary
//!   answered its round, and a `claims` without any answer then says that
//!   its answers were not read -- never a pass with nothing behind it. A
//!   record whose `left-out` says its claims were cut to their bound is
//!   held to what it kept.
//! - **fails a record whose transcript stops within a round** no word of
//!   the test's accounts for (`atomos_test_answer::lost`): a transcript
//!   that holds no summary ([`SUMMARY`]) at all, or a round asked on the
//!   daemon's line (`TESTD round <n>`) with none after it, holds fewer
//!   answers than its round's -- unless the record's `ended`
//!   ([`ENDED_BY_THE_TEST`]) holds the test's word that it ended that
//!   machine within that very round, the transcript holding the very lines
//!   it says (of a transcript the record cut, the round alone). A line of
//!   `ended` that is no word fails the record by its number. The record's
//!   keeper judges the daemon's last start besides, which the lines kept
//!   here no longer tell apart, and refuses a record whose transcript ends
//!   in a record cut.
//! - **fails a stage whose tests kept no record at all** where it ran any
//!   acceptance test target.
//!
//! A record set aside as a failed case's (`<test>.failed`) is the same
//! test's: held to the same rule, its answers not counted again.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use atomos_archive_decoder::{Bounds, PRESET_MEMORY, decode};
use atomos_archive_methods::Gzip;
use atomos_output::Output;
use atomos_test_answer::lost;
use atomos_test_answer::{Answer, PREFIX, Verdict};

/// The claims, in a test's record (atomos-testkit's
/// `claims::CLAIMS`, held equal by a test).
pub(crate) const CLAIMS: &str = "claims";

/// What a record says it left out, and how a cut `claims` is said there
/// (atomos-testkit's `evidence::LEFT_OUT`, held equal by a test).
pub(crate) const LEFT_OUT: &str = "left-out";

/// A record's test daemons' transcripts (atomos-testkit's
/// `evidence::KEPT_TRANSCRIPTS`, held equal by a test).
pub(crate) const TRANSCRIPTS: &str = "transcripts";

/// The test's words that it ended a machine itself, in a test's record
/// (atomos-testkit's `evidence::ENDED_BY_THE_TEST`, held equal by a test):
/// a line each, the transcript's number, a tab and the word
/// (`atomos_test_answer::lost::numbered`).
pub(crate) const ENDED_BY_THE_TEST: &str = "ended";

/// What a failed case's record set aside is named by, after its test's.
const FAILED_ASIDE: &str = ".failed";

/// How the line a record puts where it cut a console or a transcript
/// begins (atomos-testkit's `evidence::CONSOLE_CUT`, held equal by a test):
/// what stands before it is the file's head, what after its tail.
pub(crate) const CONSOLE_CUT: &str = "[the record leaves out ";

/// What a test daemon's summary of a round begins with (atomos-testkit's
/// `claims::SUMMARY`, held equal by a test).
pub(crate) const SUMMARY: &str = "TESTD summary ";

/// The most held lines without their evidence a record's findings quote
/// whole; those beyond are named by their numbers alone, so that a record
/// none of whose answers carries its evidence says a few lines, not
/// hundreds.
const QUOTED: usize = 5;

/// What could not be read or judged.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Error {
    /// A directory or file could not be read.
    #[error("{} could not be read", path.display())]
    Unread {
        /// What.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
}

/// The answers of a run's records: how many of each kind came out how, and
/// the tests whose records do not keep what their machines answered.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub(crate) struct Judged {
    /// The test records read, failed cases set aside not among them.
    pub(crate) tests: usize,
    /// Each kind's answers, by verdict, in [`Verdict::ALL`]'s order: a
    /// claim without a kind under `-`.
    pub(crate) counts: BTreeMap<String, [u64; 5]>,
    /// Each record that does not keep its answers, and why.
    pub(crate) unkept: Vec<String>,
}

/// `cargo xtask __claims counted RECORDS RAN`.
pub(crate) fn main(arguments: &[String], output: &Output) -> ExitCode {
    let judged = match arguments {
        [verb, records, ran] if verb == "counted" && !records.is_empty() => {
            match ran.parse::<usize>() {
                Ok(ran) => judged(Path::new(records)).map(|judged| ran_any(judged, ran, records)),
                Err(_) => return usage(output),
            }
        }
        _ => return usage(output),
    };
    match judged {
        Ok(judged) => {
            for unkept in &judged.unkept {
                output.error(unkept);
            }
            for line in table(&judged).lines() {
                output.note(line);
            }
            if judged.unkept.is_empty() {
                ExitCode::SUCCESS
            } else {
                ExitCode::FAILURE
            }
        }
        Err(error) => {
            output.error(&atomos_error::said(&error));
            ExitCode::FAILURE
        }
    }
}

/// A usage error's status: the build program's (atomos-ci's
/// `task::USAGE`), which `cargo xtask __claims` hands on.
const USAGE: u8 = 3;

/// The job's use, said through `output` as the command the person typed --
/// `cargo xtask __claims`, which starts this program -- and its exit.
fn usage(output: &Output) -> ExitCode {
    output.error(
        "usage: cargo xtask __claims counted RECORDS RAN: the run's directory of QEMU tests' \
         records and the number of acceptance test targets the stage ran",
    );
    ExitCode::from(USAGE)
}

/// `judged`, a stage that ran `ran` acceptance test targets and whose tests
/// kept no record in `records` named among its failures.
fn ran_any(mut judged: Judged, ran: usize, records: &str) -> Judged {
    if ran > 0 && judged.tests == 0 {
        judged.unkept.push(format!(
            "{} ran, and no test kept a record in {records}",
            counted(
                u64::try_from(ran).unwrap_or(u64::MAX),
                "acceptance test target",
                "acceptance test targets"
            )
        ));
    }
    judged
}

/// `count` and the noun it counts: `one` for one, `many` else.
fn counted(count: u64, one: &str, many: &str) -> String {
    format!("{count} {}", if count == 1 { one } else { many })
}

/// The answers the records under `records` keep -- `<program>/<test>/` each
/// -- counted, and each record that does not keep its machines' answers
/// named. A run with no records yet has none.
///
/// # Errors
///
/// A directory or file that could not be read.
pub(crate) fn judged(records: &Path) -> Result<Judged, Error> {
    let mut judged = Judged::default();
    for program in directories(records)? {
        for test in directories(&program)? {
            let name = test
                .strip_prefix(records)
                .unwrap_or(&test)
                .display()
                .to_string();
            let aside = name.ends_with(FAILED_ASIDE);
            // A failed case's answers are its test's, counted once: held
            // to the rule, counted apart and let go.
            let mut apart = BTreeMap::new();
            let counts = if aside {
                &mut apart
            } else {
                judged.tests += 1;
                &mut judged.counts
            };
            for why in record(&test, counts)? {
                judged.unkept.push(format!("{name}: {why}"));
            }
        }
    }
    Ok(judged)
}

/// The directories in `directory`, by name; none where it is not there.
fn directories(directory: &Path) -> Result<Vec<PathBuf>, Error> {
    let entries = match std::fs::read_dir(directory) {
        Ok(entries) => entries,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(source) => return Err(unread(directory)(source)),
    };
    let mut found = Vec::new();
    for entry in entries {
        let entry = entry.map_err(unread(directory))?;
        if entry.file_type().map_err(unread(&entry.path()))?.is_dir() {
            found.push(entry.path());
        }
    }
    found.sort();
    Ok(found)
}

/// The answers a kept transcript holds: its number, those before the line
/// where the record cut it, and those after, where it did.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Kept {
    /// Its number in the record, as `claims` numbers it: its console's.
    number: usize,
    /// Its answers, or those of its head where it was cut.
    head: Vec<String>,
    /// Those of its tail, where it was cut.
    tail: Option<Vec<String>>,
    /// Whether it holds a test daemon's summary ([`SUMMARY`]).
    summary: bool,
    /// Its lines, where the record kept it whole.
    lines: Option<usize>,
    /// The round it stops within (`atomos_test_answer::lost::unended`),
    /// where it does, as a finding says it.
    open: Option<lost::Unended>,
}

/// The record at `test` counted into `counts`; why it does not keep its
/// machines' answers, a finding each -- none where it does.
fn record(test: &Path, counts: &mut BTreeMap<String, [u64; 5]>) -> Result<Vec<String>, Error> {
    let transcripts = in_transcripts(test)?;
    let path = test.join(CLAIMS);
    let said = match std::fs::read_to_string(&path) {
        Ok(said) => said,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let answered: usize = transcripts
                .iter()
                .map(|kept| kept.head.len() + kept.tail.as_ref().map_or(0, Vec::len))
                .sum();
            return Ok(vec![format!(
                "the record keeps no {CLAIMS}, and its transcripts hold {}",
                counted(
                    u64::try_from(answered).unwrap_or(u64::MAX),
                    "answer",
                    "answers"
                )
            )]);
        }
        Err(source) => return Err(unread(&path)(source)),
    };
    let mut found = Vec::new();
    // The number of each held line without its evidence: named, and its
    // answer counted and held to its transcript with the rest, rather than
    // ending the reading at the first.
    let mut unproven_lines: Vec<String> = Vec::new();
    let mut kept: Vec<(usize, String)> = Vec::new();
    for (number, line) in said.lines().enumerate() {
        let answer = line
            .split_once('\t')
            .and_then(|(console, answer)| Some((console.parse::<usize>().ok()?, answer)))
            .and_then(|(console, answer)| Some((console, Answer::read(answer)?)));
        let Some((console, answer)) = answer else {
            found.push(format!(
                "line {} of its {CLAIMS} is no answer: {line:?}",
                number + 1
            ));
            return Ok(found);
        };
        if let Some(missing) = unproven(&answer) {
            if unproven_lines.len() < QUOTED {
                found.push(format!(
                    "line {} of its {CLAIMS} holds without its {missing}: {line:?}",
                    number + 1
                ));
            }
            unproven_lines.push((number + 1).to_string());
        }
        let kind = answer.kind.clone().unwrap_or_else(|| "-".to_owned());
        // Its verdict's column, in `Verdict::ALL`'s order, counted.
        let counted = counts.entry(kind).or_default();
        for (count, verdict) in counted.iter_mut().zip(Verdict::ALL) {
            *count += u64::from(verdict == answer.verdict);
        }
        kept.push((console, answer.written()));
    }
    if let Some(beyond) = unproven_lines
        .get(QUOTED..)
        .filter(|beyond| !beyond.is_empty())
    {
        found.push(format!(
            "{}: {}",
            counted(
                u64::try_from(beyond.len()).unwrap_or(u64::MAX),
                &format!("more line of its {CLAIMS} holds without its evidence"),
                &format!("more lines of its {CLAIMS} hold without their evidence"),
            ),
            beyond.join(", ")
        ));
    }
    let cut = std::fs::read_to_string(test.join(LEFT_OUT)).is_ok_and(|left_out| {
        left_out
            .lines()
            .any(|line| line.starts_with(&format!("{CLAIMS}: ")))
    });
    for transcript in &transcripts {
        let of: Vec<&str> = kept
            .iter()
            .filter(|(number, _)| *number == transcript.number)
            .map(|(_, answer)| answer.as_str())
            .collect();
        if let Some(apart) = apart(transcript, &of, cut) {
            found.push(format!(
                "transcript {}'s answers are not those its {CLAIMS} keeps of it: {apart}",
                transcript.number
            ));
            break;
        }
    }
    found.extend(ended_whole(test, &transcripts)?);
    // No pass with nothing behind it: a daemon that said its summary
    // answered its round, which claims that keep no answer -- and were not
    // cut to their bound -- were not read from.
    if kept.is_empty()
        && !cut
        && let Some(summed) = transcripts.iter().find(|transcript| transcript.summary)
    {
        found.push(format!(
            "transcript {} holds a test daemon's summary, and its {CLAIMS} keeps no answer: its \
             machines' answers were not read",
            summed.number
        ));
    }
    Ok(found)
}

/// Each transcript the record at `test` keeps, `transcripts`, that stops
/// within a round no word of the test's in its [`ENDED_BY_THE_TEST`]
/// accounts for, a finding each; a line there that is no word, one, by its
/// number.
fn ended_whole(test: &Path, transcripts: &[Kept]) -> Result<Vec<String>, Error> {
    let path = test.join(ENDED_BY_THE_TEST);
    let words = match std::fs::read_to_string(&path) {
        Ok(said) => match lost::read_numbered(&said) {
            Ok(words) => words,
            Err(refused) => {
                return Ok(vec![format!(
                    "its {ENDED_BY_THE_TEST}: {}",
                    atomos_error::said(&refused)
                )]);
            }
        },
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(source) => return Err(unread(&path)(source)),
    };
    let mut found = Vec::new();
    for transcript in transcripts {
        let Some(why) = &transcript.open else {
            continue;
        };
        let open = lost::Open {
            round: match why {
                lost::Unended::Unsummed => None,
                lost::Unended::WithinRound { round } => Some(round),
            },
        };
        let accounted = words
            .iter()
            .filter(|(number, _)| *number == transcript.number)
            .any(|(_, word)| match transcript.lines {
                Some(lines) => word.accounts_for(lines, open),
                None => word.open && word.round.as_deref() == open.round,
            });
        if !accounted {
            found.push(format!("transcript {}: {why}", transcript.number));
        }
    }
    Ok(found)
}

/// What of its evidence a held answer lacks -- its kind, what was asked,
/// its raw answer, its time, named in that order -- where it lacks any;
/// none for an answer that did not hold.
fn unproven(answer: &Answer) -> Option<String> {
    if answer.verdict != Verdict::Ok {
        return None;
    }
    let missing: Vec<&str> = [
        ("kind", answer.kind.is_none()),
        ("what was asked", answer.asked.is_none()),
        ("raw answer", answer.raw.is_none()),
        ("time", answer.at.is_none()),
    ]
    .into_iter()
    .filter_map(|(what, lacking)| lacking.then_some(what))
    .collect();
    (!missing.is_empty()).then(|| missing.join(", "))
}

/// Where the answers `of` a record's `claims` keeps of `transcript` part
/// from the transcript's own, where they do: each answer of an uncut
/// transcript kept in its order, the head's first and the tail's last of a
/// cut one; of claims `cut` to their bound, the transcript's first as many
/// as were kept.
fn apart(transcript: &Kept, of: &[&str], cut: bool) -> Option<String> {
    let head: Vec<&str> = transcript.head.iter().map(String::as_str).collect();
    let first_apart = |ours: &[&str], theirs: &[&str]| {
        ours.iter()
            .zip(theirs)
            .position(|(ours, theirs)| ours != theirs)
    };
    if cut {
        return first_apart(&head, of).map(|at| {
            format!(
                "its answer {} is {:?}, the claims' {:?}",
                at + 1,
                head[at],
                of[at]
            )
        });
    }
    let tail: Vec<&str> = transcript
        .tail
        .iter()
        .flatten()
        .map(String::as_str)
        .collect();
    if (transcript.tail.is_none() && head.len() != of.len()) || head.len() + tail.len() > of.len() {
        return Some(format!(
            "it holds {}, the claims {}",
            counted(
                u64::try_from(head.len() + tail.len()).unwrap_or(u64::MAX),
                "answer",
                "answers"
            ),
            counted(
                u64::try_from(of.len()).unwrap_or(u64::MAX),
                "answer",
                "answers"
            )
        ));
    }
    if let Some(at) = first_apart(&head, of) {
        return Some(format!(
            "its answer {} is {:?}, the claims' {:?}",
            at + 1,
            head[at],
            of[at]
        ));
    }
    let from = of.len() - tail.len();
    first_apart(&tail, &of[from..]).map(|at| {
        format!(
            "its answer {} from its end is {:?}, the claims' {:?}",
            tail.len() - at,
            tail[at],
            of[from + at]
        )
    })
}

/// The answers each transcript the record at `test` keeps holds, each as
/// its writer writes it, by its console's number.
fn in_transcripts(test: &Path) -> Result<Vec<Kept>, Error> {
    let transcripts = test.join(TRANSCRIPTS);
    let files: Vec<PathBuf> = match std::fs::read_dir(&transcripts) {
        Ok(entries) => entries.flatten().map(|entry| entry.path()).collect(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(source) => return Err(unread(&transcripts)(source)),
    };
    // `<number>-<where>.gz`: by the number, as `claims` numbers them -- the
    // tenth after the ninth, not after the first.
    let mut numbered: Vec<(usize, PathBuf)> = files
        .into_iter()
        .filter_map(|file| {
            let name = file.file_name()?.to_str()?;
            let number = name.split_once('-')?.0.parse().ok()?;
            Some((number, file))
        })
        .collect();
    numbered.sort();
    let mut found = Vec::new();
    for (number, file) in numbered {
        let packed = std::fs::read(&file).map_err(unread(&file))?;
        let unpacked = decode(Gzip::default(), &packed, KEPT)
            .map_err(std::io::Error::from)
            .map_err(unread(&file))?;
        let said = String::from_utf8_lossy(&unpacked);
        let daemon_s: Vec<&str> = atomos_test_answer::transcript::lines(&said)
            .filter(|line| !line.starts_with(CONSOLE_CUT))
            .collect();
        let cut_by_the_record =
            daemon_s.len() < atomos_test_answer::transcript::lines(&said).count();
        let mut transcript = Kept {
            number,
            head: Vec::new(),
            tail: None,
            summary: false,
            lines: (!cut_by_the_record).then_some(daemon_s.len()),
            open: lost::unended(daemon_s.iter().copied()).map(|open| {
                open.round.map_or(lost::Unended::Unsummed, |round| {
                    lost::Unended::WithinRound {
                        round: round.to_owned(),
                    }
                })
            }),
        };
        for line in unpacked.split(|byte| *byte == b'\n') {
            let line = String::from_utf8_lossy(line);
            transcript.summary |= line.contains(SUMMARY);
            if line.starts_with(CONSOLE_CUT) {
                transcript.tail = Some(Vec::new());
            } else if line.contains(PREFIX)
                && let Some(answer) = Answer::read(&line)
            {
                transcript
                    .tail
                    .as_mut()
                    .unwrap_or(&mut transcript.head)
                    .push(answer.written());
            }
        }
        found.push(transcript);
    }
    Ok(found)
}

/// The counts as the stage says them last: a row a kind, the answers of
/// each verdict, and the whole.
pub(crate) fn table(judged: &Judged) -> String {
    let total: u64 = judged.counts.values().flatten().sum();
    let mut out = format!(
        "claims judged on machines: {} in {}, by kind",
        counted(total, "answer", "answers"),
        counted(
            u64::try_from(judged.tests).unwrap_or(u64::MAX),
            "test record",
            "test records"
        )
    );
    if judged.counts.is_empty() {
        return out + "\n";
    }
    let width = judged
        .counts
        .keys()
        .map(String::len)
        .max()
        .unwrap_or(0)
        .max(4);
    // Into a string, which cannot fail to be written to.
    let _ = write!(out, "\n  {:<width$}", "kind");
    for verdict in Verdict::ALL {
        let _ = write!(out, " {:>9}", verdict.word());
    }
    for (kind, counted) in &judged.counts {
        let _ = write!(out, "\n  {kind:<width$}");
        for count in counted {
            let _ = write!(out, " {count:>9}");
        }
    }
    out + "\n"
}

/// What a transcript a record keeps may unpack to, by the workspace's one
/// bounded decoder (decision 0114): the test kit cuts a transcript, as a
/// console, to its head and its tail, 16 MiB in all, before it packs it
/// (`atomos_testkit::evidence`); twice that leaves room for the cut's line,
/// and a transcript past it is refused, not read.
const KEPT: Bounds = Bounds {
    expanded_bytes: 32 << 20,
    memory_bytes: PRESET_MEMORY,
};

/// What could not be read at `path`, made of why: made where the reading
/// is asked, so that the line that reads holds no closure of its own that
/// only a failure runs.
fn unread(path: &Path) -> impl FnOnce(std::io::Error) -> Error + '_ {
    |source| Error::Unread {
        path: path.to_owned(),
        source,
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;
    use std::path::Path;
    use std::process::ExitCode;

    use atomos_archive_encoder::{Encoder, Encoding};
    use atomos_archive_methods::Gzip;

    use super::{
        CLAIMS, CONSOLE_CUT, ENDED_BY_THE_TEST, Judged, LEFT_OUT, SUMMARY, TRANSCRIPTS, judged,
        main, ran_any, table,
    };

    /// A held answer of `kind` about `id`.
    fn held(id: &str, kind: &str) -> String {
        format!("TESTD ok {id} [x:1]\t\ttook=1\tkind={kind}\tasked=q\traw=v\tat=7")
    }

    /// A record of `test` under `records`, keeping `claims` -- none where
    /// it is `None` -- and transcripts holding `transcripts`, as the test
    /// kit keeps them (the lines a daemon said), gzip, numbered from one.
    fn record(records: &Path, test: &str, claims: Option<&str>, transcripts: &[&str]) {
        let summed: Vec<String> = transcripts
            .iter()
            .map(|transcript| {
                if transcript.is_empty() || transcript.contains(SUMMARY) {
                    (*transcript).to_owned()
                } else {
                    format!("{transcript}{SUMMED}\n")
                }
            })
            .collect();
        let summed: Vec<&str> = summed.iter().map(String::as_str).collect();
        record_as_is(records, test, claims, &summed);
    }

    /// A daemon's summary of its round.
    const SUMMED: &str = "TESTD summary 1 answered, 0 failed, 0 elsewhere, 0 unbuilt, 0 unjudged";

    /// [`record`], each transcript as it is given: one that holds no
    /// summary is not summed up at its end.
    fn record_as_is(records: &Path, test: &str, claims: Option<&str>, transcripts: &[&str]) {
        let at = records.join("qemu-test").join(test);
        std::fs::create_dir_all(at.join(TRANSCRIPTS)).expect("made");
        if let Some(claims) = claims {
            std::fs::write(at.join(CLAIMS), claims).expect("written");
        }
        for (number, transcript) in transcripts.iter().enumerate() {
            let mut gzip = Encoder::new(Encoding::Gzip(Gzip(6)), Vec::new()).expect("an encoder");
            gzip.write_all(transcript.as_bytes()).expect("compressed");
            std::fs::write(
                at.join(format!("{TRANSCRIPTS}/{}-transcript.gz", number + 1)),
                gzip.finish().expect("compressed"),
            )
            .expect("written");
        }
    }

    /// `left-out` of `test` under `records`, saying `said`.
    fn left_out(records: &Path, test: &str, said: &str) {
        std::fs::write(records.join("qemu-test").join(test).join("left-out"), said)
            .expect("written");
    }

    #[test]
    fn the_names_and_the_cut_line_are_the_test_kit_s() {
        // Oracle: the test kit's own names of the files it keeps and its
        // own opening of the line it cuts a file at: a change to either
        // that is not made here too fails this test, rather than every
        // long transcript reading its tail as its head.
        assert_eq!(CLAIMS, atomos_testkit::claims::CLAIMS);
        assert_eq!(LEFT_OUT, atomos_testkit::evidence::LEFT_OUT);
        assert_eq!(CONSOLE_CUT, atomos_testkit::evidence::CONSOLE_CUT);
        assert_eq!(TRANSCRIPTS, atomos_testkit::evidence::KEPT_TRANSCRIPTS);
        assert_eq!(SUMMARY, atomos_testkit::claims::SUMMARY);
        assert_eq!(SUMMARY, atomos_test_answer::lost::SUMMARY);
        assert_eq!(
            ENDED_BY_THE_TEST,
            atomos_testkit::evidence::ENDED_BY_THE_TEST
        );
    }

    #[test]
    fn a_held_answer_without_its_evidence_fails_its_record() {
        // Technique: decision table over the four pieces of a held
        // answer's evidence -- each left out alone, all there -- and a
        // failed answer without any. Oracle: the module's rule: a held
        // answer carries its kind, what was asked, its raw answer and its
        // time, and the missing ones are named in that order.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let records = directory.path();
        let whole = "TESTD ok a:1 [x:1]\t\ttook=1\tkind=k\tasked=q\traw=v\tat=7";
        let cases = [
            ("all", whole.to_owned()),
            ("no-kind", whole.replace("\tkind=k", "")),
            ("no-asked", whole.replace("\tasked=q", "")),
            ("no-raw", whole.replace("\traw=v", "")),
            ("no-at", whole.replace("\tat=7", "")),
            ("bare", "TESTD ok a:1 [x:1]".to_owned()),
            ("failed", "TESTD failed a:1 [x:1]\twhy".to_owned()),
        ];
        for (test, line) in &cases {
            record(
                records,
                test,
                Some(&format!("1\t{line}\n")),
                &[&format!("{line}\n")],
            );
        }
        let came = judged(records).expect("read");
        let said = |test: &str, missing: &str| {
            let line = &cases
                .iter()
                .find(|(name, _)| *name == test)
                .expect("a case")
                .1;
            format!(
                "qemu-test/{test}: line 1 of its claims holds without its {missing}: {:?}",
                format!("1\t{line}")
            )
        };
        assert_eq!(
            came.unkept,
            [
                said("bare", "kind, what was asked, raw answer, time"),
                said("no-asked", "what was asked"),
                said("no-at", "time"),
                said("no-kind", "kind"),
                said("no-raw", "raw answer"),
            ]
        );
    }

    #[test]
    fn every_held_line_without_its_evidence_is_named_and_its_answer_counted() {
        // Technique: example of a record whose held lines lost parts of
        // their evidence, as a kernel's message cut them on the shared
        // console before the transcript -- three, each losing another part,
        // between whole ones. Oracle: the module's
        // rule: each such line named by its number and what it lacks, the
        // reading not ended at the first, every answer counted by its kind.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let records = directory.path();
        let kernel = "[   86.204246] 32-bit emulation disabled";
        let (first, last) = (held("a:1", "k"), held("a:4", "k"));
        let torn = [
            format!("TESTD ok a:2 [x:1]\t{kernel}"),
            format!("TESTD ok a:3 [x:1]\t\ttook=1\tkind=k\tasked=q{kernel}"),
            "TESTD ok a:5 [x:1]\t\ttook=1\tkind=k\tasked=q\traw=v".to_owned(),
        ];
        let lines = [
            first.as_str(),
            torn[0].as_str(),
            torn[1].as_str(),
            last.as_str(),
            torn[2].as_str(),
        ];
        let claims = lines
            .into_iter()
            .fold(String::new(), |all, line| all + "1\t" + line + "\n");
        let transcript = lines
            .into_iter()
            .fold(String::new(), |all, line| all + line + "\n");
        record(records, "torn", Some(&claims), &[&transcript]);
        let came = judged(records).expect("read");
        assert_eq!(
            came.unkept,
            [
                format!(
                    "qemu-test/torn: line 2 of its claims holds without its kind, what was asked, \
                     raw answer, time: {:?}",
                    format!("1\t{}", torn[0])
                ),
                format!(
                    "qemu-test/torn: line 3 of its claims holds without its raw answer, time: {:?}",
                    format!("1\t{}", torn[1])
                ),
                format!(
                    "qemu-test/torn: line 5 of its claims holds without its time: {:?}",
                    format!("1\t{}", torn[2])
                ),
            ]
        );
        assert_eq!(
            came.counts.into_iter().collect::<Vec<_>>(),
            [
                ("-".to_owned(), [1, 0, 0, 0, 0]),
                ("k".to_owned(), [4, 0, 0, 0, 0])
            ]
        );
    }

    #[test]
    fn a_record_s_lines_without_their_evidence_are_quoted_to_a_bound_and_numbered_beyond_it() {
        // Technique: boundary value analysis of the bound on quoted lines
        // -- as many held lines without their time as it quotes, one more,
        // and two more. Oracle: the module's rule: the first five quoted
        // whole, every one beyond named by its number, said as one or many.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let records = directory.path();
        let torn = |n: usize| format!("TESTD ok a:{n} [x:1]\t\ttook=1\tkind=k\tasked=q\traw=v");
        for (test, count) in [("five", 5), ("six", 6), ("seven", 7)] {
            let lines: Vec<String> = (1..=count).map(torn).collect();
            let claims = lines
                .iter()
                .fold(String::new(), |all, line| all + "1\t" + line + "\n");
            let transcript = lines
                .iter()
                .fold(String::new(), |all, line| all + line + "\n");
            record(records, test, Some(&claims), &[&transcript]);
        }
        let quoted = |test: &str| -> Vec<String> {
            (1..=5)
                .map(|n| {
                    format!(
                        "qemu-test/{test}: line {n} of its claims holds without its time: {:?}",
                        format!("1\t{}", torn(n))
                    )
                })
                .collect()
        };
        let mut expected = quoted("five");
        expected.extend(quoted("seven"));
        expected.push(
            "qemu-test/seven: 2 more lines of its claims hold without their evidence: 6, 7"
                .to_owned(),
        );
        expected.extend(quoted("six"));
        expected.push(
            "qemu-test/six: 1 more line of its claims holds without its evidence: 6".to_owned(),
        );
        let came = judged(records).expect("read");
        assert_eq!(came.unkept, expected);
        assert_eq!(
            came.counts.into_iter().collect::<Vec<_>>(),
            [("k".to_owned(), [18, 0, 0, 0, 0])]
        );
    }

    #[test]
    fn a_record_whose_transcript_said_a_summary_and_whose_claims_keep_no_answer_fails() {
        // Technique: decision table of the empty pass -- a transcript that
        // holds a daemon's summary and no answer it reads, beside claims
        // that keep none; the same with claims keeping its answer; claims
        // left out by their bound; a prober's summary, which is no daemon's;
        // and a transcript that said neither. Oracle: the module's rules: a
        // daemon that reached its summary answered its round, so that claims
        // keeping no answer of it were not read, and say so; and one that
        // reached none stopped within its round.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let records = directory.path();
        let summary = "TESTD summary 1 answered, 0 failed, 0 elsewhere, 0 unbuilt, 0 unjudged\n";
        let a = held("a:1", "k");
        record_as_is(records, "empty", Some(""), &["", summary]);
        record_as_is(
            records,
            "answered",
            Some(&format!("1\t{a}\n")),
            &[&format!("{a}\n{summary}")],
        );
        record_as_is(records, "cut", Some(""), &[summary]);
        left_out(
            records,
            "cut",
            "claims: 0 of 1 answers kept, 0 bytes: the rest past the run's bound\n",
        );
        record_as_is(
            records,
            "probed",
            Some(""),
            &["TESTD probed summary 0 answered, 0 failed\n"],
        );
        record_as_is(records, "neither", Some(""), &["TESTD round 1\n"]);
        let came = judged(records).expect("read");
        assert_eq!(
            came.unkept,
            [
                "qemu-test/empty: transcript 2 holds a test daemon's summary, and its claims keeps \
                 no answer: its machines' answers were not read"
                    .to_owned(),
                format!(
                    "qemu-test/neither: transcript 1: {}",
                    atomos_test_answer::lost::Unended::WithinRound {
                        round: "TESTD round 1".to_owned()
                    }
                ),
                format!(
                    "qemu-test/probed: transcript 1: {}",
                    atomos_test_answer::lost::Unended::Unsummed
                ),
            ]
        );
        assert_eq!(came.tests, 5);
        assert_eq!(
            main(
                &[
                    "counted".to_owned(),
                    records.display().to_string(),
                    "5".to_owned()
                ],
                &atomos_output::Output::kept(false).0
            ),
            ExitCode::FAILURE
        );
    }

    #[test]
    fn a_round_left_open_passes_only_with_the_test_s_word_that_it_ended_the_machine_there() {
        // Technique: decision table -- a transcript without its summary with
        // the test's word and without it; one the daemon said more in after
        // the word; a round asked on its line left open with the word for
        // it and with a word for another round; a word cut to a line that
        // is none; a cut transcript's round. Oracle: atomos_test_answer::lost's
        // rule: accepted only for that machine, those lines and that round.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let records = directory.path();
        let (a, b) = (held("a:1", "k"), held("a:2", "k"));
        let (one, both) = (format!("1\t{a}\n"), format!("1\t{a}\n1\t{b}\n"));
        let asked_again = format!("{a}\n{SUMMED}\nTESTD round 2\n{b}\n");
        let cut_again = format!("{a}\n{CONSOLE_CUT}99 bytes]\nTESTD round 2\n{b}\n");
        let cases: [(&str, String, &str, Option<&str>); 8] = [
            ("ended", format!("{a}\n"), "1\t1\t1\n", None),
            ("unended", format!("{a}\n"), "", Some("unsummed")),
            (
                "after",
                format!("{a}\n{b}\n"),
                "1\t1\t1\n",
                Some("unsummed"),
            ),
            (
                "other-machine",
                format!("{a}\n"),
                "2\t1\t1\n",
                Some("unsummed"),
            ),
            ("round", asked_again.clone(), "1\t4\tTESTD round 2\n", None),
            (
                "other-round",
                asked_again,
                "1\t4\tTESTD round 3\n",
                Some("round"),
            ),
            ("cut", cut_again, "1\t9\tTESTD round 2\n", None),
            (
                "unread",
                format!("{a}\n"),
                "1\t1\t1\nnone\n",
                Some("unread"),
            ),
        ];
        for (test, transcript, words, _) in &cases {
            let claims = if transcript.contains(&b) { &both } else { &one };
            record_as_is(records, test, Some(claims.as_str()), &[transcript.as_str()]);
            if !words.is_empty() {
                std::fs::write(
                    records.join("qemu-test").join(test).join(ENDED_BY_THE_TEST),
                    words,
                )
                .expect("written");
            }
        }
        let came = judged(records).expect("read");
        let mut expected: Vec<String> = cases
            .iter()
            .filter_map(|(test, _, _, red)| {
                let why = match (*red)? {
                    "unsummed" => atomos_test_answer::lost::Unended::Unsummed.to_string(),
                    "round" => atomos_test_answer::lost::Unended::WithinRound {
                        round: "TESTD round 2".to_owned(),
                    }
                    .to_string(),
                    _ => {
                        return Some(format!(
                            "qemu-test/{test}: its {ENDED_BY_THE_TEST}: {}",
                            atomos_test_answer::lost::Unread { line: 2 }
                        ));
                    }
                };
                Some(format!("qemu-test/{test}: transcript 1: {why}"))
            })
            .collect();
        expected.sort();
        let mut unkept = came.unkept.clone();
        unkept.sort();
        assert_eq!(unkept, expected);
    }

    #[test]
    fn a_run_s_answers_are_counted_by_kind_and_verdict() {
        // Technique: example of a passing run's records -- two tests, a
        // kind's answers in each, an answer without a kind, a failed case
        // set aside, and a stray file beside the programs. Oracle: the
        // answers counted by hand.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let records = directory.path();
        let (a, b) = (held("a:1", "file-equals"), held("a:2", "nts-time"));
        let failed = "TESTD failed a:3 [x:1]\twhy\ttook=1\tkind=file-equals\tat=8";
        let unkinded = "TESTD failed a:4 [x:1]\tnot asked: no such claim\tat=9";
        record(
            records,
            "one",
            Some(&format!("1\t{a}\n1\t{b}\n2\t{unkinded}\n")),
            &[
                &format!("[ 1.0] {a}\r\n{b}\nWelcome\n"),
                &format!("{unkinded}\n"),
            ],
        );
        record(
            records,
            "two",
            Some(&format!("1\t{failed}\n")),
            &[&format!("{failed}\n")],
        );
        record(
            records,
            "two.failed",
            Some(&format!("1\t{failed}\n")),
            &[&format!("{failed}\n")],
        );
        // A file among the records -- none belongs there -- is passed over.
        std::fs::write(records.join("stray"), "120").expect("written");
        let came = judged(records).expect("read");
        assert_eq!(came.tests, 2);
        assert!(came.unkept.is_empty(), "{:?}", came.unkept);
        assert_eq!(
            came.counts.into_iter().collect::<Vec<_>>(),
            [
                ("-".to_owned(), [0, 1, 0, 0, 0]),
                ("file-equals".to_owned(), [1, 1, 0, 0, 0]),
                ("nts-time".to_owned(), [1, 0, 0, 0, 0]),
            ]
        );
    }

    #[test]
    fn a_record_that_does_not_keep_its_machines_answers_is_named() {
        // Technique: the breakers of the rule -- a record with no claims
        // whose transcript answered, one whose claims miss an answer its
        // transcript holds, one whose claims hold one it does not,
        // one in another order, a line that is no answer, and a failed
        // case set aside that lost one. Oracle: the rule the module states.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let records = directory.path();
        let (a, b) = (held("a:1", "file-equals"), held("a:2", "file-equals"));
        let both = format!("{a}\n{b}\n");
        record(records, "none", None, &[&format!("{a}\n")]);
        record(records, "short", Some(&format!("1\t{a}\n")), &[&both]);
        record(
            records,
            "long",
            Some(&format!("1\t{a}\n1\t{b}\n")),
            &[&format!("{a}\n")],
        );
        record(
            records,
            "turned",
            Some(&format!("1\t{b}\n1\t{a}\n")),
            &[&both],
        );
        record(
            records,
            "garbled",
            Some("1\tTESTD summary 1 answered\n"),
            &[""],
        );
        record(records, "lost.failed", Some(""), &[&format!("{a}\n")]);
        let came = judged(records).expect("read");
        assert_eq!(
            came.unkept,
            [
                "qemu-test/garbled: line 1 of its claims is no answer: \
                 \"1\\tTESTD summary 1 answered\""
                    .to_owned(),
                "qemu-test/long: transcript 1's answers are not those its claims keeps of it: it \
                 holds 1 answer, the claims 2 answers"
                    .to_owned(),
                "qemu-test/lost.failed: transcript 1's answers are not those its claims keeps of \
                 it: it holds 1 answer, the claims 0 answers"
                    .to_owned(),
                "qemu-test/lost.failed: transcript 1 holds a test daemon's summary, and its \
                 claims keeps no answer: its machines' answers were not read"
                    .to_owned(),
                "qemu-test/none: the record keeps no claims, and its transcripts hold 1 answer"
                    .to_owned(),
                "qemu-test/short: transcript 1's answers are not those its claims keeps of it: it \
                 holds 2 answers, the claims 1 answer"
                    .to_owned(),
                format!(
                    "qemu-test/turned: transcript 1's answers are not those its claims keeps of it: \
                     its answer 1 is {a:?}, the claims' {b:?}"
                ),
            ]
        );
        assert_eq!(came.tests, 5);
    }

    #[test]
    fn what_a_record_cut_is_held_to_what_it_kept() {
        // Technique: the exceptions of the rule and their breakers --
        // claims cut to their bound keeping a transcript's first answers,
        // and keeping others; a transcript cut to its head and tail whose first
        // and last answers the claims keep, and one whose last they do
        // not. Oracle: the rule the module states.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let records = directory.path();
        let answers: Vec<String> = (1..=4).map(|n| held(&format!("a:{n}"), "k")).collect();
        let all = answers.iter().fold(String::new(), |all, a| all + a + "\n");
        let cut_said = "claims: 1 of 4 answers kept, 70 bytes: the rest past the run's bound\n";
        record(
            records,
            "cut",
            Some(&format!("1\t{}\n", answers[0])),
            &[&all],
        );
        left_out(records, "cut", cut_said);
        record(
            records,
            "cut-wrong",
            Some(&format!("1\t{}\n", answers[1])),
            &[&all],
        );
        left_out(records, "cut-wrong", cut_said);
        let transcript_cut = format!(
            "{}\n[the record leaves out 9 bytes of this file here: it keeps ...]\n{}\n",
            answers[0], answers[3]
        );
        let kept_all = answers
            .iter()
            .fold(String::new(), |all, a| all + "1\t" + a + "\n");
        record(records, "bounded-cut", Some(&kept_all), &[&transcript_cut]);
        let kept_three = answers[..3]
            .iter()
            .fold(String::new(), |all, a| all + "1\t" + a + "\n");
        record(
            records,
            "bounded-cut-wrong",
            Some(&kept_three),
            &[&transcript_cut],
        );
        let came = judged(records).expect("read");
        assert_eq!(
            came.unkept,
            [
                format!(
                    "qemu-test/bounded-cut-wrong: transcript 1's answers are not those its claims \
                     keeps of it: its answer 1 from its end is {:?}, the claims' {:?}",
                    answers[3], answers[2]
                ),
                format!(
                    "qemu-test/cut-wrong: transcript 1's answers are not those its claims keeps of \
                     it: its answer 1 is {:?}, the claims' {:?}",
                    answers[0], answers[1]
                ),
            ]
        );
        assert_eq!(came.tests, 4);
        assert_eq!(
            table(&came).lines().next(),
            Some("claims judged on machines: 9 answers in 4 test records, by kind")
        );
    }

    #[test]
    fn transcripts_are_held_to_the_claims_by_their_number_the_tenth_after_the_ninth() {
        // Technique: boundary of the transcripts' names -- ten, whose names
        // sort the tenth before the second. Oracle: the record's numbering
        // of its consoles and their transcripts, which `claims` numbers
        // them by.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let records = directory.path();
        let answers: Vec<String> = (1..=10).map(|n| held(&format!("a:{n}"), "k")).collect();
        let transcripts: Vec<String> = answers.iter().map(|a| format!("{a}\n")).collect();
        let transcripts: Vec<&str> = transcripts.iter().map(String::as_str).collect();
        let claims = answers
            .iter()
            .enumerate()
            .fold(String::new(), |all, (n, a)| {
                all + &(n + 1).to_string() + "\t" + a + "\n"
            });
        record(records, "ten", Some(&claims), &transcripts);
        let came = judged(records).expect("read");
        assert!(came.unkept.is_empty(), "{:?}", came.unkept);
    }

    #[test]
    fn a_stage_that_ran_tests_and_kept_no_record_fails() {
        // Technique: boundary, no directory of records at all, with and
        // without a target run. Oracle: the table's first line, every count
        // zero, and the rule that tests that ran keep records.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let came = judged(&directory.path().join("none")).expect("read");
        assert_eq!(came, Judged::default());
        assert_eq!(
            table(&came),
            "claims judged on machines: 0 answers in 0 test records, by kind\n"
        );
        assert_eq!(ran_any(came.clone(), 0, "r"), Judged::default());
        assert_eq!(
            ran_any(came, 1, "r").unkept,
            ["1 acceptance test target ran, and no test kept a record in r"]
        );
    }

    #[test]
    fn what_cannot_be_read_is_said_with_its_path_and_why_and_fails_the_job() {
        // Technique: fault injection -- a file where the records are read
        // as a directory, a record whose transcripts are a file, one whose
        // claims are a directory, and a transcript that is no gzip. Oracle:
        // the module's errors: each names the path that could not be read
        // and the system's reason, and the job fails on it.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let said =
            |records: &Path| atomos_error::said(&judged(records).expect_err("a fault injected"));

        let file = directory.path().join("a-file");
        std::fs::write(&file, "records").expect("written");
        assert_eq!(
            said(&file),
            format!(
                "{} could not be read: Not a directory (os error 20)",
                file.display()
            )
        );
        let records = file.display().to_string();
        assert_eq!(
            main(
                &["counted".to_owned(), records, "1".to_owned()],
                &atomos_output::Output::kept(false).0
            ),
            ExitCode::FAILURE
        );

        let transcripts = directory.path().join("transcripts-a-file");
        let test = transcripts.join("qemu-test/t");
        std::fs::create_dir_all(&test).expect("made");
        std::fs::write(test.join(TRANSCRIPTS), "").expect("written");
        assert_eq!(
            said(&transcripts),
            format!(
                "{} could not be read: Not a directory (os error 20)",
                test.join(TRANSCRIPTS).display()
            )
        );

        let claims = directory.path().join("claims-a-directory");
        let test = claims.join("qemu-test/t");
        std::fs::create_dir_all(test.join(CLAIMS)).expect("made");
        assert_eq!(
            said(&claims),
            format!(
                "{} could not be read: Is a directory (os error 21)",
                test.join(CLAIMS).display()
            )
        );

        let garbled = directory.path().join("no-gzip");
        record(&garbled, "t", Some(""), &[]);
        let transcript = garbled.join("qemu-test/t/transcripts/1-transcript.gz");
        std::fs::write(&transcript, "this transcript is no gzip\n").expect("written");
        assert_eq!(
            said(&garbled),
            format!(
                "{} could not be read: the gzip stream does not decode: invalid gzip header",
                transcript.display()
            )
        );
    }

    #[test]
    fn the_table_says_each_kind_s_answers_under_its_verdicts() {
        // Oracle: the table's layout -- a header of the five verdicts, a
        // row a kind, the columns aligned.
        let came = Judged {
            tests: 3,
            counts: [
                ("file-equals".to_owned(), [120, 1, 0, 0, 0]),
                ("port-open".to_owned(), [0, 0, 7, 0, 0]),
            ]
            .into_iter()
            .collect(),
            ..Judged::default()
        };
        assert_eq!(
            table(&came),
            "claims judged on machines: 128 answers in 3 test records, by kind\n  \
             kind               ok    failed elsewhere   unbuilt  unjudged\n  \
             file-equals       120         1         0         0         0\n  \
             port-open           0         0         7         0         0\n"
        );
    }
}
