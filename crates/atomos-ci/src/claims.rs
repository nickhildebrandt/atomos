// SPDX-License-Identifier: Apache-2.0

//! The claims a run's machine tests judged, read back from their records
//! (roadmap M0.268): `cargo xtask claims counted <records> <ran>`, at the
//! end of the effect stage, over the run's directory of QEMU tests' records
//! (`ATOMOS_CI_RECORDS`, [`crate::run::RECORDS`]), `<ran>` the number of
//! acceptance test targets the stage ran.
//!
//! Each test's record (atomos-testkit's evidence module) keeps `claims`:
//! every answer its machines' test daemons and probers and `atomos test`
//! said, a line each, `<line's number><TAB><answer line>`, the answer in
//! its one form (`atomos_test_world::answer`), read from the speakers' own
//! lines the record keeps in `daemon/` -- each machine's test daemon's line
//! and `atomos test`'s own console, a record a line
//! (`atomos_test_world::record`) --, never from a console, whose lines the
//! kernel's messages tear. The job
//!
//! - **counts them by the claim's kind and verdict** and says the table
//!   last, so that the stage's log ends with what its tests judged: how
//!   many claims of each kind held, failed, were asked elsewhere, are
//!   about unbuilt work or were not judged;
//! - **fails a test whose record does not keep what its machines
//!   answered**: a record without `claims`, a line of it that is no answer,
//!   or a speaker's line whose answers are not those its `claims` keeps of
//!   it -- read from the lines themselves (`daemon/*.gz`), not from what
//!   the record says of them. A line the record cut to its head and tail
//!   holds its first answers and its last; claims `left-out` says were cut
//!   to their bound hold a line's first answers, as many as were kept.
//! - **fails a speaker's line that is not whole**: octets of it that are
//!   no record -- the record keeps whole records alone --, and an answer
//!   its writer tore (`atomos_test_world::answer::torn`): the daemon and
//!   `atomos test` write their lines whole, so that a torn answer there is
//!   a defect of the writer, never the kernel's doing.
//! - **fails a held answer that does not carry its evidence**: an `ok` line
//!   without its kind, what was asked, its raw answer or its time, which
//!   every speaker's held answer carries by construction (the daemon's
//!   answer type has no `ok` without its raw answer) -- checked here on
//!   every run, not assumed. Every such line of a record is named and its
//!   answer counted with the rest: the first five whole, those beyond by
//!   their numbers alone.
//! - **fails a record that keeps no answer where a daemon's line holds its
//!   summary** ([`SUMMARY`]): a daemon that reached its summary answered its
//!   round, and a `claims` without any answer then says that its answers
//!   were not read -- never a pass with nothing behind it. A record whose
//!   `left-out` says its claims were cut to their bound is held to what it
//!   kept.
//! - **fails a stage whose tests kept no record at all** where it ran any
//!   acceptance test target.
//! - **says each console with no daemon's line beside it**, a note each
//!   and never a failure: a machine without a test daemon -- a firmware's,
//!   a foreign image's -- answers nothing the claims read.
//!
//! A record set aside as a failed case's (`<test>.failed`) is the same
//! test's: held to the same rule, its answers not counted again.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use atomos_archive_decoder::{Bounds, Gzip, PRESET_MEMORY, decode};
use atomos_output::Output;
use atomos_test_world::answer::{Answer, Verdict, torn};

/// The claims, in a test's record (atomos-testkit's
/// `claims::CLAIMS`, held equal by a test).
pub const CLAIMS: &str = "claims";

/// What a record says it left out, and how a cut `claims` is said there
/// (atomos-testkit's `evidence::LEFT_OUT`, held equal by a test).
pub const LEFT_OUT: &str = "left-out";

/// A record's consoles.
const CONSOLES: &str = "consoles";

/// A record's speakers' own lines (atomos-testkit's
/// `evidence::KEPT_DAEMON`, held equal by a test).
pub const DAEMON: &str = "daemon";

/// What a machine's console is named, alone or after its machine's name.
const SERIAL_LOG: &str = "serial.log";

/// What a machine's daemon's line is named beside it (atomos-testkit's
/// `evidence::DAEMON_LOG`, held equal by a test).
pub const DAEMON_LOG: &str = "testd.log";

/// `atomos test`'s own console, a speaker's line of its own
/// (atomos-testkit's `evidence::RUN_CONSOLE`, held equal by a test).
pub const RUN_CONSOLE: &str = "atomos-test.serial.log";

/// What a failed case's record set aside is named by, after its test's.
const FAILED_ASIDE: &str = ".failed";

/// How the line a record puts where it cut a console or a speaker's line
/// begins (atomos-testkit's `evidence::CONSOLE_CUT`, held equal by a test):
/// what stands before it is the head, what after it the tail.
pub const CONSOLE_CUT: &str = "[the record leaves out ";

/// What a test daemon's summary of a round begins with, wherever a line
/// puts it (atomos-testkit's `claims::SUMMARY`, held equal by a test).
pub const SUMMARY: &str = "TESTD summary ";

/// The most held lines without their evidence a record's findings quote
/// whole; those beyond are named by their numbers alone, so that a record
/// whose every answer lacks its evidence says a few lines, not hundreds.
const QUOTED: usize = 5;

/// What could not be read or judged.
#[derive(Debug, thiserror::Error)]
pub enum Error {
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
pub struct Judged {
    /// The test records read, failed cases set aside not among them.
    pub tests: usize,
    /// Each kind's answers, by verdict, in [`Verdict::ALL`]'s order: a
    /// claim without a kind under `-`.
    pub counts: BTreeMap<String, [u64; Verdict::ALL.len()]>,
    /// Each record that does not keep its answers, and why.
    pub unkept: Vec<String>,
    /// Each console a record keeps with no daemon's line beside it: said,
    /// never failed.
    pub silent: Vec<String>,
}

/// `cargo xtask claims <verb> ...`.
pub fn main(arguments: &[String], output: &Output) -> ExitCode {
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
            for silent in &judged.silent {
                output.note(silent);
            }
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

/// The job's use, said through `output`, and its exit.
fn usage(output: &Output) -> ExitCode {
    crate::task::usage_error(
        output,
        "claims takes counted, the run's directory of QEMU tests' records and the number of \
         acceptance test targets the stage ran",
    );
    ExitCode::from(crate::task::USAGE)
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
pub fn judged(records: &Path) -> Result<Judged, Error> {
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
            for console in silent(&test)? {
                judged.silent.push(format!(
                    "{name}: {CONSOLES}/{console} has no daemon's line beside it; the claims \
                     read no answer of its"
                ));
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

/// The answers a kept speaker's line holds: its number, those before the
/// record where the record cut it, and those after, where it did.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Line {
    /// Its number in the record, as `claims` numbers it.
    number: usize,
    /// Its answers, or those of its head where it was cut.
    head: Vec<String>,
    /// Those of its tail, where it was cut.
    tail: Option<Vec<String>>,
    /// Whether it holds a test daemon's summary ([`SUMMARY`]).
    summary: bool,
    /// Its first answer its writer tore, where it holds one.
    torn: Option<String>,
    /// Its first octets that are no record, where it holds any.
    damaged: Option<String>,
}

/// A speaker's line that is not whole: a defect of its writer, or of the
/// record's keeping, each named.
fn defects(lines: &[Line]) -> Vec<String> {
    let mut found = Vec::new();
    for line in lines {
        if let Some(damaged) = &line.damaged {
            found.push(format!(
                "{DAEMON}/{} is no line of whole records: {damaged}",
                line.number
            ));
        }
        if let Some(torn) = &line.torn {
            found.push(format!(
                "{DAEMON}/{} holds an answer its writer tore, a defect of the writer: {torn:?}",
                line.number
            ));
        }
    }
    found
}

/// The record at `test` counted into `counts`; why it does not keep its
/// machines' answers, a finding each -- none where it does.
fn record(
    test: &Path,
    counts: &mut BTreeMap<String, [u64; Verdict::ALL.len()]>,
) -> Result<Vec<String>, Error> {
    let lines = in_lines(test)?;
    let path = test.join(CLAIMS);
    let said = match std::fs::read_to_string(&path) {
        Ok(said) => said,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let answered: usize = lines
                .iter()
                .map(|line| line.head.len() + line.tail.as_ref().map_or(0, Vec::len))
                .sum();
            return Ok(vec![format!(
                "the record keeps no {CLAIMS}, and its speakers' lines hold {}",
                counted(
                    u64::try_from(answered).unwrap_or(u64::MAX),
                    "answer",
                    "answers"
                )
            )]);
        }
        Err(source) => return Err(unread(&path)(source)),
    };
    let mut found = defects(&lines);
    // The number of each held line without its evidence: named, and its
    // answer counted and held to its console with the rest, rather than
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
    for line in &lines {
        let of: Vec<&str> = kept
            .iter()
            .filter(|(number, _)| *number == line.number)
            .map(|(_, answer)| answer.as_str())
            .collect();
        if let Some(apart) = apart(line, &of, cut) {
            found.push(format!(
                "{DAEMON}/{}'s answers are not those its {CLAIMS} keeps of it: {apart}",
                line.number
            ));
            break;
        }
    }
    // No pass with nothing behind it: a daemon that said its summary
    // answered its round, which claims that keep no answer -- and were not
    // cut to their bound -- were not read from.
    if kept.is_empty()
        && !cut
        && let Some(summed) = lines.iter().find(|line| line.summary)
    {
        found.push(format!(
            "{DAEMON}/{} holds a test daemon's summary, and its {CLAIMS} keeps no answer: its \
             machines' answers were not read",
            summed.number
        ));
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

/// Where the answers `of` a record's `claims` keeps of `line` part from
/// the line's own, where they do: each answer of an uncut line kept in its
/// order, the head's first and the tail's last of a cut one; of claims
/// `cut` to their bound, the line's first as many as were kept.
fn apart(line: &Line, of: &[&str], cut: bool) -> Option<String> {
    let head: Vec<&str> = line.head.iter().map(String::as_str).collect();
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
    let tail: Vec<&str> = line.tail.iter().flatten().map(String::as_str).collect();
    if (line.tail.is_none() && head.len() != of.len()) || head.len() + tail.len() > of.len() {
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

/// The files of the directory `directory` of a record, `<number>-<where>`,
/// by the number -- the tenth after the ninth, not after the first --, as
/// `claims` numbers them, each with where it stood in its workspace (`/`
/// written `-`, `.gz` left off); none where it is not there.
fn numbered(directory: &Path) -> Result<Vec<(usize, PathBuf, String)>, Error> {
    let files: Vec<PathBuf> = match std::fs::read_dir(directory) {
        Ok(entries) => entries.flatten().map(|entry| entry.path()).collect(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(source) => return Err(unread(directory)(source)),
    };
    let mut numbered: Vec<(usize, PathBuf, String)> = files
        .into_iter()
        .filter_map(|file| {
            let name = file.file_name()?.to_str()?;
            let (number, place) = name.split_once('-')?;
            let place = place.trim_end_matches(".gz").to_owned();
            Some((number.parse().ok()?, file, place))
        })
        .collect();
    numbered.sort();
    Ok(numbered)
}

/// The answers each speaker's line the record at `test` keeps holds, each
/// as its writer writes it, by the line's number.
fn in_lines(test: &Path) -> Result<Vec<Line>, Error> {
    let mut found = Vec::new();
    for (number, file, _) in numbered(&test.join(DAEMON))? {
        let packed = std::fs::read(&file).map_err(unread(&file))?;
        let unpacked = decode(Gzip, &packed, CONSOLE)
            .map_err(std::io::Error::from)
            .map_err(unread(&file))?;
        let reading = atomos_test_world::record::read(&unpacked);
        let mut line = Line {
            number,
            head: Vec::new(),
            tail: None,
            summary: false,
            torn: None,
            damaged: reading
                .damaged
                .first()
                .map(ToString::to_string)
                .or_else(|| {
                    (reading.pending > 0)
                        .then(|| format!("its last {} octets, a record not whole", reading.pending))
                }),
        };
        for said in reading.lines.iter().flat_map(|record| record.split('\n')) {
            line.summary |= said.contains(SUMMARY);
            if said.starts_with(CONSOLE_CUT) {
                line.tail = Some(Vec::new());
            } else if let Some(answer) = Answer::read(said) {
                line.tail
                    .as_mut()
                    .unwrap_or(&mut line.head)
                    .push(answer.written());
            } else if torn(said) && line.torn.is_none() {
                line.torn = Some(said.to_owned());
            }
        }
        found.push(line);
    }
    Ok(found)
}

/// The consoles the record at `test` keeps with no speaker's line beside
/// them in `daemon/`, each by its name there: a machine's console beside
/// which no daemon's line was kept.
fn silent(test: &Path) -> Result<Vec<String>, Error> {
    let lines: Vec<String> = numbered(&test.join(DAEMON))?
        .into_iter()
        .map(|(_, _, place)| place)
        .collect();
    let mut silent = Vec::new();
    for (number, _, at) in numbered(&test.join(CONSOLES))? {
        let beside = if at.ends_with(RUN_CONSOLE) {
            at.clone()
        } else {
            format!("{}{DAEMON_LOG}", at.trim_end_matches(SERIAL_LOG))
        };
        if !lines.contains(&beside) {
            silent.push(format!("{number}-{at}.gz"));
        }
    }
    Ok(silent)
}

/// The counts as the stage says them last: a row a kind, the answers of
/// each verdict, and the whole.
pub fn table(judged: &Judged) -> String {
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

/// What a speaker's line a record keeps may unpack to, by the workspace's
/// one bounded decoder (decision 0114): the test kit cuts it to its head
/// and its tail, 16 MiB in all, before it packs it
/// (`atomos_testkit::evidence`); twice that leaves room for the cut's line,
/// and a console past it is refused, not read.
const CONSOLE: Bounds = Bounds {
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
    use atomos_syscall_process::replacement::{Existing, Name, moved};
    use atomos_test_world::record::encoded;

    use super::{
        CLAIMS, CONSOLE_CUT, DAEMON, DAEMON_LOG, Judged, LEFT_OUT, RUN_CONSOLE, SUMMARY, judged,
        main, ran_any, table,
    };

    /// A held answer of `kind` about `id`.
    fn held(id: &str, kind: &str) -> String {
        format!("TESTD ok {id} [x:1]\t\ttook=1\tkind={kind}\tasked=q\traw=v\tat=7")
    }

    /// `octets` written at `at`, gzip.
    fn packed(at: &Path, octets: &[u8]) {
        let mut gzip = Encoder::new(Encoding::Gzip(6), Vec::new()).expect("an encoder");
        gzip.write_all(octets).expect("compressed");
        std::fs::write(at, gzip.finish().expect("compressed")).expect("written");
    }

    /// Each line of `said` as a record of a daemon's line.
    fn as_records(said: &str) -> Vec<u8> {
        said.split_terminator('\n')
            .flat_map(|line| encoded(line).expect("a line a record carries"))
            .collect()
    }

    /// A record of `test` under `records`, keeping `claims` -- none where
    /// it is `None` -- and daemons' lines saying `lines`, each line of each
    /// a record, gzip, numbered from one.
    fn record(records: &Path, test: &str, claims: Option<&str>, lines: &[&str]) {
        let at = records.join("qemu-test").join(test);
        std::fs::create_dir_all(at.join(DAEMON)).expect("made");
        if let Some(claims) = claims {
            std::fs::write(at.join(CLAIMS), claims).expect("written");
        }
        for (number, said) in lines.iter().enumerate() {
            let line = at.join(format!("{DAEMON}/{}-{DAEMON_LOG}.gz", number + 1));
            packed(&line, &as_records(said));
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
        // own opening of the line it cuts a console at: a change to either
        // that is not made here too fails this test, rather than every
        // long console reading its tail as its head.
        assert_eq!(CLAIMS, atomos_testkit::claims::CLAIMS);
        assert_eq!(LEFT_OUT, atomos_testkit::evidence::LEFT_OUT);
        assert_eq!(CONSOLE_CUT, atomos_testkit::evidence::CONSOLE_CUT);
        assert_eq!(SUMMARY, atomos_testkit::claims::SUMMARY);
        assert_eq!(DAEMON, atomos_testkit::evidence::KEPT_DAEMON);
        assert_eq!(DAEMON_LOG, atomos_testkit::evidence::DAEMON_LOG);
        assert_eq!(RUN_CONSOLE, atomos_testkit::evidence::RUN_CONSOLE);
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
        // Technique: example of a record whose daemon's line holds held
        // answers without their evidence -- three, each lacking another part
        // of it, one a kernel's message stands in, between whole ones -- as
        // the console's tear left them before the claims were read from the
        // daemon's own line. Oracle: the module's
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
        let console = lines
            .into_iter()
            .fold(String::new(), |all, line| all + line + "\n");
        record(records, "torn", Some(&claims), &[&console]);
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
                ("-".to_owned(), [1, 0, 0, 0, 0, 0]),
                ("k".to_owned(), [4, 0, 0, 0, 0, 0])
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
            let console = lines
                .iter()
                .fold(String::new(), |all, line| all + line + "\n");
            record(records, test, Some(&claims), &[&console]);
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
            [("k".to_owned(), [18, 0, 0, 0, 0, 0])]
        );
    }

    #[test]
    fn a_record_whose_console_said_a_summary_and_whose_claims_keep_no_answer_fails() {
        // Technique: decision table of the empty pass -- a console that
        // holds a daemon's summary and no answer it reads, beside claims
        // that keep none; the same with claims keeping its answer; claims
        // left out by their bound; a prober's summary, which is no daemon's;
        // and a console that said neither, which passes as it always has.
        // Oracle: the module's rule: a daemon that reached its summary
        // answered its round, so that claims keeping no answer of it were
        // not read, and say so.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let records = directory.path();
        let summary = "[    9.3] atomos-testd[664]: TESTD summary 1 answered, 0 failed, 0 \
                       elsewhere, 0 unbuilt, 0 unjudged\n";
        let a = held("a:1", "k");
        record(records, "empty", Some(""), &["Welcome\n", summary]);
        record(
            records,
            "answered",
            Some(&format!("1\t{a}\n")),
            &[&format!("{a}\n{summary}")],
        );
        record(records, "cut", Some(""), &[summary]);
        left_out(
            records,
            "cut",
            "claims: 0 of 1 answers kept, 0 bytes: the rest past the run's bound\n",
        );
        record(
            records,
            "probed",
            Some(""),
            &["TESTD probed summary 0 answered, 0 failed\n"],
        );
        record(records, "neither", Some(""), &["Welcome\n"]);
        let came = judged(records).expect("read");
        assert_eq!(
            came.unkept,
            [
                "qemu-test/empty: daemon/2 holds a test daemon's summary, and its claims keeps \
                 no answer: its machines' answers were not read"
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
                &format!("TESTD booted 0d5f6d32\n{a}\n{b}\nTESTD round 1\n"),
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
                ("-".to_owned(), [0, 1, 0, 0, 0, 0]),
                ("file-equals".to_owned(), [1, 1, 0, 0, 0, 0]),
                ("nts-time".to_owned(), [1, 0, 0, 0, 0, 0]),
            ]
        );
    }

    #[test]
    fn a_record_that_does_not_keep_its_machines_answers_is_named() {
        // Technique: the breakers of the rule -- a record with no claims
        // whose console answered, one whose claims miss an answer its
        // console holds, one whose claims hold one its console does not,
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
                "qemu-test/long: daemon/1's answers are not those its claims keeps of it: it \
                 holds 1 answer, the claims 2 answers"
                    .to_owned(),
                "qemu-test/lost.failed: daemon/1's answers are not those its claims keeps of \
                 it: it holds 1 answer, the claims 0 answers"
                    .to_owned(),
                "qemu-test/none: the record keeps no claims, and its speakers' lines hold 1 answer"
                    .to_owned(),
                "qemu-test/short: daemon/1's answers are not those its claims keeps of it: it \
                 holds 2 answers, the claims 1 answer"
                    .to_owned(),
                format!(
                    "qemu-test/turned: daemon/1's answers are not those its claims keeps of it: \
                     its answer 1 is {a:?}, the claims' {b:?}"
                ),
            ]
        );
        assert_eq!(came.tests, 5);
    }

    #[test]
    fn what_a_record_cut_is_held_to_what_it_kept() {
        // Technique: the exceptions of the rule and their breakers --
        // claims cut to their bound keeping a console's first answers, and
        // keeping others; a console cut to its head and tail whose first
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
        let console_cut = format!(
            "{}\n[the record leaves out 9 bytes of this console here: it keeps ...]\n{}\n",
            answers[0], answers[3]
        );
        let kept_all = answers
            .iter()
            .fold(String::new(), |all, a| all + "1\t" + a + "\n");
        record(records, "console-cut", Some(&kept_all), &[&console_cut]);
        let kept_three = answers[..3]
            .iter()
            .fold(String::new(), |all, a| all + "1\t" + a + "\n");
        record(
            records,
            "console-cut-wrong",
            Some(&kept_three),
            &[&console_cut],
        );
        let came = judged(records).expect("read");
        assert_eq!(
            came.unkept,
            [
                format!(
                    "qemu-test/console-cut-wrong: daemon/1's answers are not those its claims \
                     keeps of it: its answer 1 from its end is {:?}, the claims' {:?}",
                    answers[3], answers[2]
                ),
                format!(
                    "qemu-test/cut-wrong: daemon/1's answers are not those its claims keeps of \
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
    fn consoles_are_held_to_the_claims_by_their_number_the_tenth_after_the_ninth() {
        // Technique: boundary of the consoles' names -- ten consoles, whose
        // names sort the tenth before the second. Oracle: the record's
        // numbering of its consoles, which `claims` numbers them by.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let records = directory.path();
        let answers: Vec<String> = (1..=10).map(|n| held(&format!("a:{n}"), "k")).collect();
        let consoles: Vec<String> = answers.iter().map(|a| format!("{a}\n")).collect();
        let consoles: Vec<&str> = consoles.iter().map(String::as_str).collect();
        let claims = answers
            .iter()
            .enumerate()
            .fold(String::new(), |all, (n, a)| {
                all + &(n + 1).to_string() + "\t" + a + "\n"
            });
        record(records, "ten", Some(&claims), &consoles);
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
        // as a directory, a record whose consoles are a file, one whose
        // claims are a directory, a daemon's line that is no gzip, and a
        // record whose daemons' lines are a file. Oracle:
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

        let consoles = directory.path().join("consoles-a-file");
        let test = consoles.join("qemu-test/t");
        std::fs::create_dir_all(&test).expect("made");
        std::fs::write(test.join("consoles"), "").expect("written");
        assert_eq!(
            said(&consoles),
            format!(
                "{} could not be read: Not a directory (os error 20)",
                test.join("consoles").display()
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
        let line = garbled.join("qemu-test/t/daemon/1-testd.log.gz");
        std::fs::write(&line, "this line is no gzip\n").expect("written");
        assert_eq!(
            said(&garbled),
            format!(
                "{} could not be read: the gzip stream does not decode: invalid gzip header",
                line.display()
            )
        );

        let lines = directory.path().join("daemon-a-file");
        let test = lines.join("qemu-test/t");
        std::fs::create_dir_all(&test).expect("made");
        std::fs::write(test.join(DAEMON), "").expect("written");
        assert_eq!(
            said(&lines),
            format!(
                "{} could not be read: Not a directory (os error 20)",
                test.join(DAEMON).display()
            )
        );
    }

    #[test]
    fn an_answer_torn_on_the_console_and_whole_on_the_daemon_s_line_is_read_whole() {
        // Technique: example of the effect runs' tear (2026-12-28: about
        // 150 answers in a whole look) -- the record's console holds the
        // answer a kernel's message cut, its daemon's line the answer
        // whole, and its claims the answer as the daemon wrote it. Oracle:
        // the module's rule: the claims are read from the speakers' lines,
        // never from a console -- the record keeps its answers, and its
        // answer counts as held with its evidence.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let records = directory.path();
        let a = held("a:1", "k");
        let (before, after) = a.split_at(30);
        record(
            records,
            "t",
            Some(&format!("1\t{a}\n")),
            &[&format!("{a}\n")],
        );
        let at = records.join("qemu-test/t");
        std::fs::create_dir_all(at.join("consoles")).expect("made");
        packed(
            &at.join("consoles/1-serial.log.gz"),
            format!("{before}[   86.204246] 32-bit emulation disabled\n{after}\n").as_bytes(),
        );
        let came = judged(records).expect("read");
        assert!(came.unkept.is_empty(), "{:?}", came.unkept);
        assert!(came.silent.is_empty(), "{:?}", came.silent);
        assert_eq!(
            came.counts.into_iter().collect::<Vec<_>>(),
            [("k".to_owned(), [1, 0, 0, 0, 0, 0])]
        );
    }

    #[test]
    fn a_speaker_s_line_that_is_not_whole_fails_its_record_as_a_defect() {
        // Technique: fault injection of a writer's defect and of a record
        // kept wrong -- a whole record whose answer is cut before its
        // origin closes, a line whose octets begin with no record, and one
        // whose last record is not whole -- each beside a whole one.
        // Oracle: the module's rule: a speaker's line is written whole by
        // its one writer and kept as whole records, so that each is a
        // defect, named with its line, and fails the run.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let records = directory.path();
        let a = held("a:1", "k");
        let torn = "TESTD ok a:2 [x:1";
        record(
            records,
            "torn",
            Some(&format!("1\t{a}\n")),
            &[&format!("{a}\n{torn}\n")],
        );
        record(records, "stray", Some(&format!("1\t{a}\n")), &[]);
        let mut octets = b"noise".to_vec();
        octets.extend_from_slice(&as_records(&format!("{a}\n")));
        packed(
            &records.join(format!("qemu-test/stray/{DAEMON}/1-{DAEMON_LOG}.gz")),
            &octets,
        );
        record(records, "short", Some(&format!("1\t{a}\n")), &[]);
        let mut octets = as_records(&format!("{a}\n"));
        octets.extend_from_slice(&as_records(&format!("{a}\n"))[..9]);
        packed(
            &records.join(format!("qemu-test/short/{DAEMON}/1-{DAEMON_LOG}.gz")),
            &octets,
        );
        let came = judged(records).expect("read");
        assert_eq!(
            came.unkept,
            [
                "qemu-test/short: daemon/1 is no line of whole records: its last 9 octets, a \
                 record not whole"
                    .to_owned(),
                "qemu-test/stray: daemon/1 is no line of whole records: octets 0 to 5: octets \
                 that begin no record"
                    .to_owned(),
                format!(
                    "qemu-test/torn: daemon/1 holds an answer its writer tore, a defect of the \
                     writer: {torn:?}"
                ),
            ]
        );
        assert_eq!(
            main(
                &[
                    "counted".to_owned(),
                    records.display().to_string(),
                    "3".to_owned()
                ],
                &atomos_output::Output::kept(false).0
            ),
            ExitCode::FAILURE
        );
    }

    #[test]
    fn a_console_with_no_daemon_s_line_beside_it_is_said_and_fails_nothing() {
        // Technique: partition of a record's consoles -- one with its
        // daemon's line beside it, one without (a firmware's machine), and
        // `atomos test`'s own console, which is a line of its own. Oracle:
        // the module's rule: the console without one is said, a note, and
        // the record passes.
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let records = directory.path();
        let a = held("a:1", "k");
        let run = "TESTD run ok uki:built [-]\t\tkind=uki\tasked=q\traw=v\tat=7";
        record(
            records,
            "t",
            Some(&format!("1\t{a}\n2\t{run}\n")),
            &[&format!("{a}\n"), &format!("{run}\n")],
        );
        let at = records.join("qemu-test/t");
        moved(
            Name::path(&at.join(format!("{DAEMON}/1-{DAEMON_LOG}.gz"))),
            Name::path(&at.join(format!("{DAEMON}/1-gw.{DAEMON_LOG}.gz"))),
            Existing::Refused,
        )
        .expect("named");
        moved(
            Name::path(&at.join(format!("{DAEMON}/2-{DAEMON_LOG}.gz"))),
            Name::path(&at.join(format!("{DAEMON}/2-{RUN_CONSOLE}.gz"))),
            Existing::Refused,
        )
        .expect("named");
        std::fs::create_dir_all(at.join("consoles")).expect("made");
        for console in [
            "1-gw.serial.log",
            "2-fw-serial.log",
            "3-atomos-test.serial.log",
        ] {
            packed(&at.join(format!("consoles/{console}.gz")), b"Welcome\n");
        }
        let came = judged(records).expect("read");
        assert!(came.unkept.is_empty(), "{:?}", came.unkept);
        assert_eq!(
            came.silent,
            [
                "qemu-test/t: consoles/2-fw-serial.log.gz has no daemon's line beside it; the \
                 claims read no answer of its"
            ]
        );
        assert_eq!(
            main(
                &[
                    "counted".to_owned(),
                    records.display().to_string(),
                    "1".to_owned()
                ],
                &atomos_output::Output::kept(false).0
            ),
            ExitCode::SUCCESS
        );
    }

    #[test]
    fn the_table_says_each_kind_s_answers_under_its_verdicts() {
        // Oracle: the table's layout -- a header of the six verdicts, a
        // row a kind, the columns aligned.
        let came = Judged {
            tests: 3,
            counts: [
                ("file-equals".to_owned(), [120, 1, 0, 0, 0, 0]),
                ("port-open".to_owned(), [0, 0, 7, 0, 0, 0]),
            ]
            .into_iter()
            .collect(),
            ..Judged::default()
        };
        assert_eq!(
            table(&came),
            "claims judged on machines: 128 answers in 3 test records, by kind\n  \
             kind               ok    failed elsewhere   unbuilt   skipped  unjudged\n  \
             file-equals       120         1         0         0         0         0\n  \
             port-open           0         0         7         0         0         0\n"
        );
    }
}
