// SPDX-License-Identifier: Apache-2.0

//! The claims a run's machine tests judged, read back from their records
//! (roadmap M0.268): `cargo xtask claims counted <records> <ran>`, at the
//! end of the effect stage, over the run's directory of QEMU tests' records
//! (`ATOMOS_CI_RECORDS`, [`crate::run::RECORDS`]), `<ran>` the number of
//! acceptance test targets the stage ran.
//!
//! Each test's record (atomos-testkit's evidence module) keeps `claims`:
//! every answer its machines' test daemons and probers said, a line each,
//! `<console's number><TAB><answer line>`, the answer in its one form
//! (`atomos_test_world::answer`). The job
//!
//! - **counts them by the claim's kind and verdict** and says the table
//!   last, so that the stage's log ends with what its tests judged: how
//!   many claims of each kind held, failed, were asked elsewhere, are
//!   about unbuilt work or were not judged;
//! - **fails a test whose record does not keep what its machines
//!   answered**: a record without `claims`, a line of it that is no answer,
//!   or a console whose answers are not those its `claims` keeps of it --
//!   read from the consoles themselves (`consoles/*.gz`), not from what the
//!   record says of them. A console the record cut to its head and tail
//!   holds its first answers and its last; claims `left-out` says were cut
//!   to their bound hold a console's first answers, as many as were kept.
//! - **fails a held answer that does not carry its evidence**: an `ok` line
//!   without its kind, what was asked, its raw answer or its time, which
//!   every speaker's held answer carries by construction (the daemon's
//!   answer type has no `ok` without its raw answer) -- checked here on
//!   every run, not assumed.
//! - **fails a stage whose tests kept no record at all** where it ran any
//!   acceptance test target.
//!
//! A record set aside as a failed case's (`<test>.failed`) is the same
//! test's: held to the same rule, its answers not counted again.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use atomos_archive_decoder::{Bounds, Gzip, PRESET_MEMORY, decode};
use atomos_output::Output;
use atomos_test_world::answer::{Answer, PREFIX, Verdict};

/// The claims, in a test's record (atomos-testkit's
/// `claims::CLAIMS`, held equal by a test).
pub const CLAIMS: &str = "claims";

/// What a record says it left out, and how a cut `claims` is said there
/// (atomos-testkit's `evidence::LEFT_OUT`, held equal by a test).
pub const LEFT_OUT: &str = "left-out";

/// A record's consoles.
const CONSOLES: &str = "consoles";

/// What a failed case's record set aside is named by, after its test's.
const FAILED_ASIDE: &str = ".failed";

/// How the line a record puts where it cut a console begins
/// (atomos-testkit's `evidence::CONSOLE_CUT`, held equal by a test): what
/// stands before it is the console's head, what after its tail.
pub const CONSOLE_CUT: &str = "[the record leaves out ";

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
    pub counts: BTreeMap<String, [u64; 5]>,
    /// Each record that does not keep its answers, and why.
    pub unkept: Vec<String>,
}

/// `cargo xtask claims <verb> ...`.
pub fn main(arguments: &[String]) -> ExitCode {
    let output = Output::new(false);
    let judged = match arguments {
        [verb, records, ran] if verb == "counted" && !records.is_empty() => {
            match ran.parse::<usize>() {
                Ok(ran) => judged(Path::new(records)).map(|judged| ran_any(judged, ran, records)),
                Err(_) => return usage(),
            }
        }
        _ => return usage(),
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

/// The job's use, said, and its exit.
fn usage() -> ExitCode {
    crate::task::usage_error(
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
            match record(&test, counts)? {
                Kept::Whole => {}
                Kept::Not(why) => judged.unkept.push(format!("{name}: {why}")),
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

/// What a record keeps of its machines' answers.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Kept {
    /// What the rule asks.
    Whole,
    /// Not what its machines answered, and why.
    Not(String),
}

/// The answers a kept console holds: its number, those before the line
/// where the record cut it, and those after, where it did.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Console {
    /// Its number in the record, as `claims` numbers it.
    number: usize,
    /// Its answers, or those of its head where it was cut.
    head: Vec<String>,
    /// Those of its tail, where it was cut.
    tail: Option<Vec<String>>,
}

/// The record at `test` counted into `counts`; whether it keeps its
/// machines' answers.
fn record(test: &Path, counts: &mut BTreeMap<String, [u64; 5]>) -> Result<Kept, Error> {
    let consoles = in_consoles(test)?;
    let path = test.join(CLAIMS);
    let said = match std::fs::read_to_string(&path) {
        Ok(said) => said,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let answered: usize = consoles
                .iter()
                .map(|console| console.head.len() + console.tail.as_ref().map_or(0, Vec::len))
                .sum();
            return Ok(Kept::Not(format!(
                "the record keeps no {CLAIMS}, and its consoles hold {}",
                counted(
                    u64::try_from(answered).unwrap_or(u64::MAX),
                    "answer",
                    "answers"
                )
            )));
        }
        Err(source) => return Err(unread(&path)(source)),
    };
    let mut kept: Vec<(usize, String)> = Vec::new();
    for (number, line) in said.lines().enumerate() {
        let answer = line
            .split_once('\t')
            .and_then(|(console, answer)| Some((console.parse::<usize>().ok()?, answer)))
            .and_then(|(console, answer)| Some((console, Answer::read(answer)?)));
        let Some((console, answer)) = answer else {
            return Ok(Kept::Not(format!(
                "line {} of its {CLAIMS} is no answer: {line:?}",
                number + 1
            )));
        };
        if let Some(missing) = unproven(&answer) {
            return Ok(Kept::Not(format!(
                "line {} of its {CLAIMS} holds without its {missing}: {line:?}",
                number + 1
            )));
        }
        let kind = answer.kind.clone().unwrap_or_else(|| "-".to_owned());
        // Its verdict's column, in `Verdict::ALL`'s order, counted.
        let counted = counts.entry(kind).or_default();
        for (count, verdict) in counted.iter_mut().zip(Verdict::ALL) {
            *count += u64::from(verdict == answer.verdict);
        }
        kept.push((console, answer.written()));
    }
    let cut = std::fs::read_to_string(test.join(LEFT_OUT)).is_ok_and(|left_out| {
        left_out
            .lines()
            .any(|line| line.starts_with(&format!("{CLAIMS}: ")))
    });
    for console in &consoles {
        let of: Vec<&str> = kept
            .iter()
            .filter(|(number, _)| *number == console.number)
            .map(|(_, answer)| answer.as_str())
            .collect();
        if let Some(apart) = apart(console, &of, cut) {
            return Ok(Kept::Not(format!(
                "console {}'s answers are not those its {CLAIMS} keeps of it: {apart}",
                console.number
            )));
        }
    }
    Ok(Kept::Whole)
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

/// Where the answers `of` a record's `claims` keeps of `console` part from
/// the console's own, where they do: each answer of an uncut console kept
/// in its order, the head's first and the tail's last of a cut one; of
/// claims `cut` to their bound, the console's first as many as were kept.
fn apart(console: &Console, of: &[&str], cut: bool) -> Option<String> {
    let head: Vec<&str> = console.head.iter().map(String::as_str).collect();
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
    let tail: Vec<&str> = console.tail.iter().flatten().map(String::as_str).collect();
    if (console.tail.is_none() && head.len() != of.len()) || head.len() + tail.len() > of.len() {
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

/// The answers each console the record at `test` keeps holds, each as its
/// writer writes it, by the console's number.
fn in_consoles(test: &Path) -> Result<Vec<Console>, Error> {
    let consoles = test.join(CONSOLES);
    let files: Vec<PathBuf> = match std::fs::read_dir(&consoles) {
        Ok(entries) => entries.flatten().map(|entry| entry.path()).collect(),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(source) => return Err(unread(&consoles)(source)),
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
        let unpacked = decode(Gzip, &packed, CONSOLE)
            .map_err(std::io::Error::from)
            .map_err(unread(&file))?;
        let mut console = Console {
            number,
            head: Vec::new(),
            tail: None,
        };
        for line in unpacked.split(|byte| *byte == b'\n') {
            let line = String::from_utf8_lossy(line);
            if line.starts_with(CONSOLE_CUT) {
                console.tail = Some(Vec::new());
            } else if line.contains(PREFIX)
                && let Some(answer) = Answer::read(&line)
            {
                console
                    .tail
                    .as_mut()
                    .unwrap_or(&mut console.head)
                    .push(answer.written());
            }
        }
        found.push(console);
    }
    Ok(found)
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

/// What a console a record keeps may unpack to, by the workspace's one
/// bounded decoder (decision 0114): the test kit cuts a console to its
/// head and its tail, 16 MiB in all, before it packs it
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

    use super::{CLAIMS, CONSOLE_CUT, Judged, LEFT_OUT, judged, main, ran_any, table};

    /// A held answer of `kind` about `id`.
    fn held(id: &str, kind: &str) -> String {
        format!("TESTD ok {id} [x:1]\t\ttook=1\tkind={kind}\tasked=q\traw=v\tat=7")
    }

    /// A record of `test` under `records`, keeping `claims` -- none where
    /// it is `None` -- and consoles holding `consoles`, gzip, numbered from
    /// one.
    fn record(records: &Path, test: &str, claims: Option<&str>, consoles: &[&str]) {
        let at = records.join("qemu-test").join(test);
        std::fs::create_dir_all(at.join("consoles")).expect("made");
        if let Some(claims) = claims {
            std::fs::write(at.join(CLAIMS), claims).expect("written");
        }
        for (number, console) in consoles.iter().enumerate() {
            let mut gzip = Encoder::new(Encoding::Gzip(6), Vec::new()).expect("an encoder");
            gzip.write_all(console.as_bytes()).expect("compressed");
            std::fs::write(
                at.join(format!("consoles/{}-serial.log.gz", number + 1)),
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
        // own opening of the line it cuts a console at: a change to either
        // that is not made here too fails this test, rather than every
        // long console reading its tail as its head.
        assert_eq!(CLAIMS, atomos_testkit::claims::CLAIMS);
        assert_eq!(LEFT_OUT, atomos_testkit::evidence::LEFT_OUT);
        assert_eq!(CONSOLE_CUT, atomos_testkit::evidence::CONSOLE_CUT);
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
                "qemu-test/long: console 1's answers are not those its claims keeps of it: it \
                 holds 1 answer, the claims 2 answers"
                    .to_owned(),
                "qemu-test/lost.failed: console 1's answers are not those its claims keeps of \
                 it: it holds 1 answer, the claims 0 answers"
                    .to_owned(),
                "qemu-test/none: the record keeps no claims, and its consoles hold 1 answer"
                    .to_owned(),
                "qemu-test/short: console 1's answers are not those its claims keeps of it: it \
                 holds 2 answers, the claims 1 answer"
                    .to_owned(),
                format!(
                    "qemu-test/turned: console 1's answers are not those its claims keeps of it: \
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
                    "qemu-test/console-cut-wrong: console 1's answers are not those its claims \
                     keeps of it: its answer 1 from its end is {:?}, the claims' {:?}",
                    answers[3], answers[2]
                ),
                format!(
                    "qemu-test/cut-wrong: console 1's answers are not those its claims keeps of \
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
        // claims are a directory, and a console that is no gzip. Oracle:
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
            main(&["counted".to_owned(), records, "1".to_owned()]),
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
        let console = garbled.join("qemu-test/t/consoles/1-serial.log.gz");
        std::fs::write(&console, "this console is no gzip\n").expect("written");
        assert_eq!(
            said(&garbled),
            format!(
                "{} could not be read: the gzip stream does not decode: invalid gzip header",
                console.display()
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
