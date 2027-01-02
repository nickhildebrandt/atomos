// SPDX-License-Identifier: Apache-2.0

//! The record of a scheduled job's runs' ends, written where each run ends
//! (the brief jobsalive's addendum of assurance-r6): every job's service
//! runs `cargo xtask __schedule ended <job>` as its `ExecStopPost=`, which
//! systemd runs inside the service's own stop -- after a clean end, a
//! failure, and a stop at the machine's shutdown alike, where it refuses
//! to start any other unit, an `OnFailure=` one among them
//! (`systemd.service(5)`, `ExecStopPost=`: "executed after the service is
//! stopped ... where the service exited unexpectedly"). It reads how the
//! run ended from the variables systemd sets for it there --
//! `$SERVICE_RESULT`, `$EXIT_CODE`, `$EXIT_STATUS` and the run's own
//! `$INVOCATION_ID` -- and, where the run did not end well, the last line
//! that run said, never another run's (assurance-r14: a failed run's line
//! once said another boot's reason). The lines are read by the service
//! after the journal's cursor `cargo xtask __schedule began <job>` took as
//! the run's `ExecCondition=`, before anything of the run -- never by the
//! invocation, which a line journald takes up only once the run has ended
//! lacks (decision 0256 §1, measurement 0523) --, and only where that
//! cursor is the run's own, by the invocation it was taken in. A hard
//! power-off runs nothing: the watch's age rule says that one.
//!
//! Each job keeps its own record, `ended/<job>.tsv` beneath
//! [`STATE`], two rows at most: its newest run's end, and its newest good
//! run's -- all a reading asks ([`super::reading`]) -- written whole, so
//! that a reader meets the record before or after an end, never between.

use std::io::Write as _;
use std::path::{Path, PathBuf};

use atomos_syscall_process::replacement::{Attributes, Existing, replace};
use atomos_tsv::Form;
use jiff::Timestamp;

use super::reading::{
    Machine, Malformed, SAID_CHARACTERS, Unasked, is_cursor, is_invocation, is_job, is_word,
    of_quoted, quoted,
};

/// The jobs' state beneath the person's home, beside the watch's: the
/// machine's reading and every job's ends.
pub const STATE: &str = ".local/state/atomos-jobs";

/// The directory of the jobs' records of ends, in [`STATE`].
pub const ENDED: &str = "ended";

/// The directory of the jobs' records of their runs' starts, in [`STATE`].
pub const BEGAN: &str = "began";

/// systemd's result of a run that ended well.
pub const SUCCESS: &str = "success";

/// The form of a job's record of ends: which run -- `newest` or `good` --,
/// when it ended, systemd's result, how its main process ended, its
/// status, its invocation and the line it said last.
pub const FORM: Form<7> = Form::new([
    "run",
    "ended",
    "result",
    "exit",
    "status",
    "invocation",
    "said",
]);

/// The record's head.
const HEAD: &str = "\
# A scheduled job's newest run's end and its newest good run's, as
# `cargo xtask __schedule ended <job>` recorded them from its service's
# `ExecStopPost=` (docs/ci.md, \"Scheduled jobs\"): read by the machine's
# reading of its jobs. `-` where there is nothing; `unread` where the
# lines of a run that did not end well were not read.
# kind: data
";

/// How one run ended.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct End {
    /// When its end was recorded, to the second.
    pub at: Timestamp,
    /// systemd's result: `success`, `exit-code`, `signal`, `timeout`, ...
    pub result: String,
    /// How its main process ended: `exited`, `killed`, `dumped`; `-` where
    /// it started none.
    pub exit: String,
    /// Its status, or the signal's name that ended it; `-` where none.
    pub status: String,
    /// The run's invocation, where systemd named it.
    pub invocation: Option<String>,
    /// What the run said where it did not end well.
    pub said: Said,
}

/// What a run said, as its end keeps it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Said {
    /// Its last line that says why it did not end well: its last error's
    /// where it said one.
    Line(String),
    /// Nothing: its lines after its own start were read, and none was --
    /// or it ended well, and none was asked.
    Nothing,
    /// Its lines were not read: its start was not recorded as its own, or
    /// journald did not answer.
    Unread,
}

/// The word a record writes for [`Said::Unread`].
const UNREAD: &str = "unread";

impl End {
    /// Whether the run ended well: systemd's result success, its main
    /// process not ended by a signal. A service not of `Type=oneshot` that
    /// a stop (the machine's shutdown) ends by `TERM` is a success to
    /// systemd, its work no less cut short.
    #[must_use]
    pub fn good(&self) -> bool {
        self.result == SUCCESS && !matches!(self.exit.as_str(), "killed" | "dumped")
    }

    /// How it ended, as a person reads it.
    #[must_use]
    pub fn how(&self) -> String {
        let ended = self.ended();
        match &self.said {
            _ if self.good() => ended,
            Said::Line(said) => format!("{ended}, its last line {}", quoted(said)),
            Said::Nothing => format!("{ended} and said nothing"),
            Said::Unread => format!("{ended}, its lines not read"),
        }
    }

    /// How it ended, as an item anyone may read says it: [`End::how`]
    /// without the line the run said, which may hold what only its
    /// machine's own records keep (a crash's place, an address, an
    /// advisory not yet public), and named where that line is kept.
    #[must_use]
    pub fn how_in_public(&self) -> String {
        match &self.said {
            Said::Line(_) if !self.good() => {
                format!("{}, its last line kept in its record of runs", self.ended())
            }
            _ => self.how(),
        }
    }

    /// How its main process ended, in words.
    fn ended(&self) -> String {
        match (self.result.as_str(), self.exit.as_str()) {
            ("signal" | "core-dump", _) | (_, "killed" | "dumped") => {
                format!("was ended by the signal {}", self.status)
            }
            (SUCCESS, _) => "ended well".to_owned(),
            // systemd names the status of the main process alone: a run
            // whose command before it failed has none.
            ("exit-code", "-") => "failed in a command before its program".to_owned(),
            ("exit-code", _) => format!("ended with status {}", self.status),
            (result, _) => format!("ended with systemd's result {result}"),
        }
    }

    /// Its columns past the first, as a row writes them.
    #[must_use]
    pub fn columns(&self) -> [String; 6] {
        [
            self.at.to_string(),
            self.result.clone(),
            self.exit.clone(),
            self.status.clone(),
            self.invocation.clone().unwrap_or_else(|| "-".to_owned()),
            match &self.said {
                Said::Line(said) => quoted(said),
                Said::Nothing => "-".to_owned(),
                Said::Unread => UNREAD.to_owned(),
            },
        ]
    }

    /// The end `columns` write -- or the column out of its kind, and what
    /// it should be.
    ///
    /// # Errors
    ///
    /// The first column that holds no value of its kind, and its kind.
    pub fn of_columns(
        [at, result, exit, status, invocation, said]: [&str; 6],
    ) -> Result<Self, (&'static str, &'static str)> {
        let at = at.parse().map_err(|_| ("ended", "moment in RFC 3339"))?;
        for (column, word) in [("end result", result), ("exit", exit), ("status", status)] {
            if !is_word(word) {
                return Err((column, "word of systemd's"));
            }
        }
        let invocation = match invocation {
            "-" => None,
            invocation if is_invocation(invocation) => Some(invocation.to_owned()),
            _ => return Err(("invocation", "invocation of systemd's")),
        };
        let said = match said {
            "-" => Said::Nothing,
            UNREAD => Said::Unread,
            said => Said::Line(of_quoted(said).ok_or(("said", "quoted text"))?),
        };
        Ok(Self {
            at,
            result: result.to_owned(),
            exit: exit.to_owned(),
            status: status.to_owned(),
            invocation,
            said,
        })
    }
}

/// A job's record of ends: its newest run's, and its newest good run's.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Ends {
    /// The newest run's end.
    pub newest: Option<End>,
    /// The newest good run's end.
    pub good: Option<End>,
}

atomos_error::error! {
    /// Why a job's record of ends could not be read.
    #[derive(Debug)]
    pub enum Unread {
        /// The file could not be read.
        #[error("{} could not be read", path.display())]
        File {
            /// The file.
            path: PathBuf,
            /// Why.
            #[source]
            source: std::io::Error,
        },
        /// The file is out of its form.
        #[error("{} is out of its form", path.display())]
        Form {
            /// The file.
            path: PathBuf,
            /// Why.
            #[source]
            source: Malformed,
        },
    }
}

atomos_error::error! {
    /// Why a run's end could not be recorded.
    #[derive(Debug)]
    pub enum Unrecorded {
        /// The program was not run by systemd as a service's `ExecStopPost=`
        /// or `ExecCondition=`: a variable systemd sets there is not set, or
        /// holds no word.
        #[error(
            "${0} is not set as systemd sets it for a service's command: __schedule began and ended run there alone"
        )]
        Unset(&'static str),
        /// The journal's cursor could not be taken.
        #[error("the journal's cursor could not be taken")]
        Uncursored(#[source] Unasked),
        /// No job of the name.
        #[error("no job's name is {0:?}")]
        Unnamed(String),
        /// The record before could not be read.
        #[error(transparent)]
        Unread(#[from] Unread),
        /// The record could not be written.
        #[error("{} could not be written", path.display())]
        Written {
            /// The file.
            path: PathBuf,
            /// Why.
            #[source]
            source: std::io::Error,
        },
    }
}

/// The record of `job`'s ends beneath `state` ([`STATE`]).
#[must_use]
pub fn path(state: &Path, job: &str) -> PathBuf {
    state.join(ENDED).join(format!("{job}.tsv"))
}

/// The record's text.
#[must_use]
pub fn written(ends: &Ends) -> String {
    let mut text = format!("{HEAD}# columns:\t{}\n", FORM.names().join("\t"));
    for (run, end) in [("newest", &ends.newest), ("good", &ends.good)] {
        if let Some(end) = end {
            text.push_str(run);
            for column in end.columns() {
                text.push('\t');
                text.push_str(&column);
            }
            text.push('\n');
        }
    }
    text
}

/// The ends of a record's `text`.
///
/// # Errors
///
/// [`Malformed`]: its head declares another form, a line is no row, a
/// value is out of its kind, a run is no `newest` or `good` or is named
/// twice, or the good run's end is no good one.
pub fn read(text: &str) -> Result<Ends, Malformed> {
    FORM.declared(text).map_err(Malformed::Undeclared)?;
    let mut ends = Ends::default();
    for row in FORM.rows(text) {
        let row = row?;
        let line = row.line;
        let [run, columns @ ..] = row.values;
        let end = End::of_columns(columns).map_err(|(column, kind)| Malformed::Value {
            line,
            column,
            kind,
        })?;
        let place = match run {
            "newest" => &mut ends.newest,
            "good" if end.good() => &mut ends.good,
            _ => return Err(Malformed::Run { line }),
        };
        if place.replace(end).is_some() {
            return Err(Malformed::Again { line });
        }
    }
    Ok(ends)
}

/// `job`'s ends as its record beneath `state` keeps them: none where it
/// keeps none.
///
/// # Errors
///
/// [`Unread`]: the record could not be read, or is out of its form.
pub fn kept(state: &Path, job: &str) -> Result<Ends, Unread> {
    let path = path(state, job);
    match std::fs::read_to_string(&path) {
        Ok(text) => read(&text).map_err(|source| Unread::Form { path, source }),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Ends::default()),
        Err(source) => Err(Unread::File { path, source }),
    }
}

/// Of the lines a run said, the line that says why it did not end well:
/// its last that begins `error:` -- the driver's and every tool's of
/// atomos's way of saying a failure (CONTRIBUTING §6b) --, else its last
/// that is not blank; cut to [`SAID_CHARACTERS`]. None where it said
/// nothing.
#[must_use]
pub fn why(lines: &[String]) -> Option<String> {
    let last = |error: bool| {
        lines
            .iter()
            .map(|line| line.trim())
            .rfind(|line| !line.is_empty() && (!error || line.starts_with("error:")))
    };
    last(true)
        .or_else(|| last(false))
        .map(|line| line.chars().take(SAID_CHARACTERS).collect())
}

/// The end systemd's `variable` -- its environment of a service's
/// `ExecStopPost=` -- says, `now`, for a run of the person's unit `unit`
/// asked through `machine` for the lines it said where it did not end
/// well: those after the cursor `began` took at the run's start, where it
/// is the run's own invocation's. The result is systemd's always; how its
/// main process ended and its status are none where it started none (a
/// run that failed before its main process).
///
/// # Errors
///
/// [`Unrecorded::Unset`]: `$SERVICE_RESULT` is not set, or a variable
/// holds no word -- the program was not run by systemd there.
pub fn end(
    variable: &dyn Fn(&'static str) -> Option<String>,
    unit: &str,
    began: Option<&Began>,
    machine: &dyn Machine,
    now: Timestamp,
) -> Result<End, Unrecorded> {
    let word = |name: &'static str, needed: bool| match variable(name) {
        Some(word) if is_word(&word) => Ok(word),
        None if !needed => Ok("-".to_owned()),
        _ => Err(Unrecorded::Unset(name)),
    };
    let result = word("SERVICE_RESULT", true)?;
    let exit = word("EXIT_CODE", false)?;
    let status = word("EXIT_STATUS", false)?;
    let invocation = match variable("INVOCATION_ID") {
        Some(invocation) if is_invocation(&invocation) => Some(invocation),
        None => None,
        Some(_) => return Err(Unrecorded::Unset("INVOCATION_ID")),
    };
    let mut end = End {
        at: Timestamp::from_second(now.as_second()).unwrap_or(now),
        result,
        exit,
        status,
        invocation,
        said: Said::Nothing,
    };
    // The lines after the run's own start alone: a start another run
    // recorded -- this run's record failed, or the run has none -- or
    // lines journald could not give leave them unread, never said as
    // another run's.
    if !end.good() {
        let own =
            began.filter(|began| end.invocation.as_deref() == Some(began.invocation.as_str()));
        end.said = match own.map(|began| machine.said(unit, &began.cursor)) {
            Some(Ok(lines)) => why(&lines).map_or(Said::Nothing, Said::Line),
            Some(Err(_)) | None => Said::Unread,
        };
    }
    Ok(end)
}

/// `end`, `job`'s run's, recorded beneath `state` ([`STATE`]): its newest,
/// and its newest good where it ended well, the record before kept for
/// the other.
///
/// # Errors
///
/// [`Unrecorded`]: no job is `job`, or the record could not be read or
/// written.
pub fn record(state: &Path, job: &str, end: End) -> Result<(), Unrecorded> {
    if !is_job(job) || crate::schedule::named(job).is_none() {
        return Err(Unrecorded::Unnamed(job.to_owned()));
    }
    let mut ends = kept(state, job)?;
    if end.good() {
        ends.good = Some(end.clone());
    }
    ends.newest = Some(end);
    kept_whole(&path(state, job), &written(&ends))
}

/// `text` written to `path` whole, its directory made where there is
/// none: a reader meets the file before or after, never between.
///
/// # Errors
///
/// [`Unrecorded::Written`]: the directory or the file could not be
/// written.
fn kept_whole(path: &Path, text: &str) -> Result<(), Unrecorded> {
    let unwritten = |source| Unrecorded::Written {
        path: path.to_owned(),
        source,
    };
    std::fs::create_dir_all(atomos_syscall_process::replacement::directory_of(path))
        .map_err(unwritten)?;
    replace(
        path,
        Attributes::mode(super::RECORDS),
        Existing::Replaced,
        |mut file| file.write_all(text.as_bytes()),
    )
    .map_err(unwritten)
}

/// `job`'s run's end, as systemd's `variable`s say it to its service's
/// `ExecStopPost=` at `now` -- its lines asked of `machine` where it did
/// not end well, after the start [`began`] recorded --, recorded beneath
/// `home` ([`STATE`]).
///
/// # Errors
///
/// [`Unrecorded`]: as [`end`] and [`record`].
pub fn ended(
    home: &Path,
    job: &str,
    variable: &dyn Fn(&'static str) -> Option<String>,
    machine: &dyn Machine,
    now: Timestamp,
) -> Result<End, Unrecorded> {
    let named = crate::schedule::named(job).ok_or_else(|| Unrecorded::Unnamed(job.to_owned()))?;
    let state = home.join(STATE);
    // A start that cannot be read is no start of this run's: its lines
    // are then said unread.
    let began = std::fs::read_to_string(began_path(&state, job))
        .ok()
        .and_then(|text| began_read(&text).ok());
    let unit = format!("{}.service", named.unit());
    let end = end(variable, &unit, began.as_ref(), machine, now)?;
    record(&state, job, end.clone())?;
    Ok(end)
}

/// A run's start as `cargo xtask __schedule began <job>` recorded it: the
/// run's invocation, and the journal's cursor taken before anything of
/// the run.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Began {
    /// The run's invocation, as systemd named it.
    pub invocation: String,
    /// The journal's cursor at the run's start.
    pub cursor: String,
}

/// The form of a record of a run's start: one row.
pub const BEGAN_FORM: Form<2> = Form::new(["invocation", "cursor"]);

/// The head of a record of a run's start.
const BEGAN_HEAD: &str = "\
# A scheduled job's newest run's start, as `cargo xtask __schedule began
# <job>` recorded it from its service's `ExecCondition=` (docs/ci.md,
# \"Scheduled jobs\"): the journal's cursor before anything of the run,
# after which `cargo xtask __schedule ended <job>` reads the run's lines.
# kind: data
";

/// The record of `job`'s newest run's start beneath `state` ([`STATE`]).
#[must_use]
pub fn began_path(state: &Path, job: &str) -> PathBuf {
    state.join(BEGAN).join(format!("{job}.tsv"))
}

/// The text of the record of the start `began`.
#[must_use]
pub fn began_written(began: &Began) -> String {
    format!(
        "{BEGAN_HEAD}# columns:\t{}\n{}\t{}\n",
        BEGAN_FORM.names().join("\t"),
        began.invocation,
        began.cursor
    )
}

/// The start a record's `text` holds.
///
/// # Errors
///
/// [`Malformed`]: its head declares another form, a line is no row, a
/// value is out of its kind, or it holds no row or more than one.
pub fn began_read(text: &str) -> Result<Began, Malformed> {
    BEGAN_FORM.declared(text).map_err(Malformed::Undeclared)?;
    let mut began = Vec::new();
    for row in BEGAN_FORM.rows(text) {
        let row = row?;
        let line = row.line;
        let [invocation, cursor] = row.values;
        if !is_invocation(invocation) {
            return Err(Malformed::Value {
                line,
                column: "invocation",
                kind: "invocation of systemd's",
            });
        }
        if !is_cursor(cursor) {
            return Err(Malformed::Value {
                line,
                column: "cursor",
                kind: "cursor of the journal's",
            });
        }
        began.push(Began {
            invocation: invocation.to_owned(),
            cursor: cursor.to_owned(),
        });
    }
    match <[Began; 1]>::try_from(began) {
        Ok([began]) => Ok(began),
        Err(rows) => Err(Malformed::Rows { rows: rows.len() }),
    }
}

/// `job`'s run's start, as systemd's `variable`s say it to its service's
/// `ExecCondition=`: its invocation and the journal's cursor `machine`
/// gives now, recorded beneath `home` ([`STATE`]), written whole.
///
/// # Errors
///
/// [`Unrecorded`]: no job is `job`, `$INVOCATION_ID` is not set as systemd
/// sets it, the cursor could not be taken, or the record could not be
/// written.
pub fn began(
    home: &Path,
    job: &str,
    variable: &dyn Fn(&'static str) -> Option<String>,
    machine: &dyn Machine,
) -> Result<Began, Unrecorded> {
    if !is_job(job) || crate::schedule::named(job).is_none() {
        return Err(Unrecorded::Unnamed(job.to_owned()));
    }
    let invocation = variable("INVOCATION_ID")
        .filter(|invocation| is_invocation(invocation))
        .ok_or(Unrecorded::Unset("INVOCATION_ID"))?;
    let cursor = machine.cursor().map_err(Unrecorded::Uncursored)?;
    let began = Began { invocation, cursor };
    kept_whole(&began_path(&home.join(STATE), job), &began_written(&began))?;
    Ok(began)
}

#[cfg(test)]
mod tests {
    //! A run's end read from systemd's variables, its reason from its own
    //! invocation's lines alone, and the record written and read back. The
    //! oracle is `systemd.exec(5)`'s variables of `ExecStopPost=` and the
    //! brief's addenda (assurance-r6, assurance-r14).

    use std::cell::RefCell;
    use std::collections::BTreeMap;

    use jiff::Timestamp;

    use super::super::reading::{Machine, Malformed, Unasked};
    use super::{
        Began, End, Ends, Said, Unrecorded, began, began_read, began_written, end, kept, read,
        record, why, written,
    };

    const INVOCATION: &str = "9bc1ca59b0904f4b869efb04178b4175";
    const EARLIER: &str = "0123456789abcdef0123456789abcdef";
    /// The journal's cursor before the earlier run, and before the run
    /// asked of.
    const EARLIER_CURSOR: &str = "s=5f1c;i=1a0;b=77e2;m=10;t=1;x=9";
    const CURSOR: &str = "s=5f1c;i=1a7;b=77e2;m=20;t=2;x=9";
    const UNIT: &str = "atomos-mutation.service";

    /// A journal of two runs of one unit: an earlier run that said an
    /// error, and the run asked of, which said nothing -- each asked after
    /// the cursor taken at its start.
    struct Journal {
        asked: RefCell<Vec<(String, String)>>,
        /// Whether journald answers no cursor.
        deaf: bool,
    }

    impl Journal {
        fn new() -> Self {
            Self {
                asked: RefCell::new(Vec::new()),
                deaf: false,
            }
        }
    }

    impl Machine for Journal {
        fn name(&self) -> Result<String, Unasked> {
            Ok("here".to_owned())
        }

        fn units(&self, _units: &[String]) -> Result<String, Unasked> {
            Ok(String::new())
        }

        fn cursor(&self) -> Result<String, Unasked> {
            if self.deaf {
                return Err(Unasked {
                    asked: "journalctl".to_owned(),
                    why: "Failed to open the journal".to_owned(),
                });
            }
            Ok(CURSOR.to_owned())
        }

        fn said(&self, unit: &str, cursor: &str) -> Result<Vec<String>, Unasked> {
            self.asked
                .borrow_mut()
                .push((unit.to_owned(), cursor.to_owned()));
            assert_eq!(unit, UNIT);
            if self.deaf {
                return Err(Unasked {
                    asked: "journalctl".to_owned(),
                    why: "Failed to open the journal".to_owned(),
                });
            }
            // After the earlier run's start, its line; after the run's own,
            // none.
            Ok(if cursor == EARLIER_CURSOR {
                vec![
                    "error: the pipeline failed at mutation/legacy: it ended with status 1"
                        .to_owned(),
                ]
            } else {
                Vec::new()
            })
        }
    }

    fn now() -> Timestamp {
        "2026-12-30T23:42:18.137Z".parse().expect("a moment")
    }

    fn variables(pairs: &[(&'static str, &str)]) -> impl Fn(&'static str) -> Option<String> {
        let pairs: BTreeMap<&'static str, String> = pairs
            .iter()
            .map(|(name, value)| (*name, (*value).to_owned()))
            .collect();
        move |name| pairs.get(name).cloned()
    }

    fn started(invocation: &str, cursor: &str) -> Began {
        Began {
            invocation: invocation.to_owned(),
            cursor: cursor.to_owned(),
        }
    }

    /// Verifies: REQ-CI-6241. Technique: fault injection of the breaker the
    /// brief names -- an earlier run of the same unit said an error line;
    /// the run asked of ended with status 128 and said nothing: its end
    /// says so, never the earlier run's line, its lines asked after its own
    /// start's cursor alone; where its start went unrecorded and the record
    /// is the earlier run's, nothing is asked.
    #[test]
    fn a_failed_run_says_its_own_line_never_another_run_s() {
        let journal = Journal::new();
        let failed = variables(&[
            ("SERVICE_RESULT", "exit-code"),
            ("EXIT_CODE", "exited"),
            ("EXIT_STATUS", "128"),
            ("INVOCATION_ID", INVOCATION),
        ]);
        let own = started(INVOCATION, CURSOR);
        let ended = end(&failed, UNIT, Some(&own), &journal, now()).expect("ended");
        assert_eq!(
            *journal.asked.borrow(),
            [(UNIT.to_owned(), CURSOR.to_owned())]
        );
        assert_eq!(ended.said, Said::Nothing);
        assert_eq!(ended.how(), "ended with status 128 and said nothing");
        assert_eq!(ended.at, "2026-12-30T23:42:18Z".parse().expect("a moment"));
        // The start the record keeps is the earlier run's: read after it,
        // the earlier run's line would be said as this one's.
        let stale = started(EARLIER, EARLIER_CURSOR);
        let unstarted = end(&failed, UNIT, Some(&stale), &journal, now()).expect("ended");
        assert_eq!(unstarted.how(), "ended with status 128, its lines not read");
        assert_eq!(journal.asked.borrow().len(), 1, "nothing asked");
        // Where journald does not answer, the lines are unread too.
        let deaf = Journal {
            deaf: true,
            ..Journal::new()
        };
        let unheard = end(&failed, UNIT, Some(&own), &deaf, now()).expect("ended");
        assert_eq!(unheard.said, Said::Unread);
        // The earlier run, after its own start, says its own line.
        let earlier = end(
            &variables(&[
                ("SERVICE_RESULT", "exit-code"),
                ("EXIT_CODE", "exited"),
                ("EXIT_STATUS", "1"),
                ("INVOCATION_ID", EARLIER),
            ]),
            UNIT,
            Some(&stale),
            &journal,
            now(),
        )
        .expect("ended");
        assert_eq!(
            earlier.how(),
            "ended with status 1, its last line \"error: the pipeline failed at \
             mutation/legacy: it ended with status 1\""
        );
    }

    /// Verifies: REQ-CI-6241. Technique: decision-table of systemd's
    /// variables -- a clean end (nothing asked of the journal), a run ended
    /// by the shutdown's TERM, as a oneshot's failure and as another
    /// type's success, a run that failed before its main process (no
    /// exit), one whose command before it failed (a failing result, no
    /// status), a run systemd named no invocation of; and the refusals: no
    /// result, a variable that holds no word.
    #[test]
    fn a_run_s_end_is_read_from_systemd_s_variables() {
        let journal = Journal::new();
        let own = started(EARLIER, EARLIER_CURSOR);
        let ended = |pairs: &[(&'static str, &str)]| {
            end(&variables(pairs), UNIT, Some(&own), &journal, now()).expect("ended")
        };
        let clean = ended(&[
            ("SERVICE_RESULT", "success"),
            ("EXIT_CODE", "exited"),
            ("EXIT_STATUS", "0"),
            ("INVOCATION_ID", EARLIER),
        ]);
        assert!(clean.good());
        assert_eq!(clean.how(), "ended well");
        assert_eq!(clean.how_in_public(), "ended well");
        assert!(journal.asked.borrow().is_empty());
        for result in ["signal", "success"] {
            let shutdown = ended(&[
                ("SERVICE_RESULT", result),
                ("EXIT_CODE", "killed"),
                ("EXIT_STATUS", "TERM"),
                ("INVOCATION_ID", EARLIER),
            ]);
            assert!(!shutdown.good(), "{result}");
            assert!(
                shutdown
                    .how()
                    .starts_with("was ended by the signal TERM, its last line"),
                "{result}"
            );
        }
        let unstarted = ended(&[("SERVICE_RESULT", "resources")]);
        assert_eq!(
            (unstarted.exit.as_str(), unstarted.status.as_str()),
            ("-", "-")
        );
        assert_eq!(
            unstarted.how(),
            "ended with systemd's result resources, its lines not read"
        );
        assert_eq!(unstarted.how_in_public(), unstarted.how());
        let before = ended(&[("SERVICE_RESULT", "exit-code"), ("INVOCATION_ID", EARLIER)]);
        assert_eq!(
            before.how(),
            "failed in a command before its program, its last line \"error: the pipeline failed \
             at mutation/legacy: it ended with status 1\""
        );
        // In public, the line the run said is named by where it is kept,
        // never quoted.
        assert_eq!(
            before.how_in_public(),
            "failed in a command before its program, its last line kept in its record of runs"
        );
        assert_eq!(
            journal.asked.borrow().len(),
            3,
            "no invocation, nothing asked"
        );
        let refused = |pairs: &[(&'static str, &str)]| {
            end(&variables(pairs), UNIT, None, &journal, now()).map(|_| ())
        };
        assert!(matches!(
            refused(&[]),
            Err(Unrecorded::Unset("SERVICE_RESULT"))
        ));
        assert!(matches!(
            refused(&[("SERVICE_RESULT", "exit-code"), ("EXIT_STATUS", "1 2")]),
            Err(Unrecorded::Unset("EXIT_STATUS"))
        ));
        assert!(matches!(
            refused(&[("SERVICE_RESULT", "exit-code"), ("INVOCATION_ID", "x")]),
            Err(Unrecorded::Unset("INVOCATION_ID"))
        ));
    }

    /// Verifies: REQ-CI-6241. Technique: scenario -- a run's start
    /// recorded as `ExecCondition=` records it, read back as written; and
    /// the refusals: an unknown job, no invocation, a cursor not taken, a
    /// record of no row, of two, of a value out of its kind.
    #[test]
    fn a_run_s_start_is_recorded_with_the_journal_s_cursor() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let home = directory.path();
        let journal = Journal::new();
        let variable = variables(&[("INVOCATION_ID", INVOCATION)]);
        let recorded = began(home, "mutation", &variable, &journal).expect("recorded");
        assert_eq!(recorded, started(INVOCATION, CURSOR));
        let path = super::began_path(&home.join(super::STATE), "mutation");
        let text = std::fs::read_to_string(&path).expect("kept");
        assert_eq!(began_read(&text), Ok(recorded.clone()));
        assert!(matches!(
            began(home, "no-such-job", &variable, &journal),
            Err(Unrecorded::Unnamed(_))
        ));
        assert!(matches!(
            began(home, "mutation", &variables(&[]), &journal),
            Err(Unrecorded::Unset("INVOCATION_ID"))
        ));
        // The stand-in's own answers, which a start does not ask.
        assert_eq!(
            (journal.name(), journal.units(&[])),
            (Ok("here".to_owned()), Ok(String::new()))
        );
        let deaf = Journal {
            deaf: true,
            ..Journal::new()
        };
        assert!(matches!(
            began(home, "mutation", &variable, &deaf),
            Err(Unrecorded::Uncursored(_))
        ));
        let head: String = text.split_inclusive('\n').take(6).collect();
        assert_eq!(began_read(&head), Err(Malformed::Rows { rows: 0 }));
        assert_eq!(
            began_read(&format!("{text}{INVOCATION}\t{CURSOR}\n")),
            Err(Malformed::Rows { rows: 2 })
        );
        for (from, to, column) in [(INVOCATION, "x", "invocation"), (CURSOR, "s=1 2", "cursor")] {
            assert!(matches!(
                began_read(&text.replacen(from, to, 1)),
                Err(Malformed::Value { column: found, .. }) if found == column
            ));
        }
        assert!(began_read("# kind: data\n# columns:\tcursor\n").is_err());
        std::fs::remove_file(&path).expect("removed");
        std::fs::create_dir(&path).expect("made");
        assert!(matches!(
            began(home, "mutation", &variable, &journal),
            Err(Unrecorded::Written { .. })
        ));
        assert_eq!(
            began_written(&recorded).lines().last(),
            Some(format!("{INVOCATION}\t{CURSOR}").as_str())
        );
    }

    /// Verifies: REQ-CI-6241. Technique: equivalence partitioning of a run's
    /// lines -- an error line before others, none, blank ones alone, a line
    /// past the bound.
    #[test]
    fn the_line_that_says_why_is_the_last_error_else_the_last_said() {
        let lines = |lines: &[&str]| {
            lines
                .iter()
                .map(|line| (*line).to_owned())
                .collect::<Vec<_>>()
        };
        assert_eq!(
            why(&lines(&["a", "error: first", "error: second", "  b  ", ""])),
            Some("error: second".to_owned())
        );
        assert_eq!(why(&lines(&["a", "  b  ", ""])), Some("b".to_owned()));
        assert_eq!(why(&lines(&["", "  "])), None);
        assert_eq!(why(&[]), None);
        let long = "x".repeat(super::SAID_CHARACTERS + 10);
        assert_eq!(
            why(&lines(&[&long])).map(|said| said.chars().count()),
            Some(super::SAID_CHARACTERS)
        );
    }

    fn ended(at: &str, result: &str) -> End {
        End {
            at: at.parse().expect("a moment"),
            result: result.to_owned(),
            exit: "exited".to_owned(),
            status: "0".to_owned(),
            invocation: Some(INVOCATION.to_owned()),
            said: match result {
                "success" => Said::Nothing,
                "exit-code" => Said::Unread,
                _ => Said::Line("error: a\tb".to_owned()),
            },
        }
    }

    /// Verifies: REQ-CI-6241. Technique: scenario -- a good end recorded,
    /// then a failed one: the newest is the failed one and the good one
    /// kept; the record reads back as written; an unknown job and a record
    /// out of form are refused.
    #[test]
    fn a_job_s_record_keeps_its_newest_end_and_its_newest_good_one() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let state = directory.path();
        assert_eq!(
            kept(state, "budgets-judged").expect("none"),
            Ends::default()
        );
        let good = ended("2026-12-29T00:13:00Z", "success");
        record(state, "budgets-judged", good.clone()).expect("recorded");
        let failed = ended("2026-12-30T02:01:48Z", "signal");
        record(state, "budgets-judged", failed.clone()).expect("recorded");
        let ends = kept(state, "budgets-judged").expect("read");
        assert_eq!(
            ends,
            Ends {
                newest: Some(failed),
                good: Some(good)
            }
        );
        assert_eq!(read(&written(&ends)), Ok(ends.clone()));
        let unread = Ends {
            newest: Some(ended("2026-12-30T03:00:00Z", "exit-code")),
            good: None,
        };
        assert_eq!(read(&written(&unread)), Ok(unread));
        assert!(matches!(
            record(
                state,
                "no-such-job",
                ended("2026-12-29T00:13:00Z", "success")
            ),
            Err(Unrecorded::Unnamed(_))
        ));
        let text = written(&ends);
        for (from, to) in [
            ("newest\t", "oldest\t"),
            (
                "good\t2026-12-29T00:13:00Z\tsuccess",
                "good\t2026-12-29T00:13:00Z\tsignal",
            ),
            ("2026-12-30T02:01:48Z", "later"),
            ("\tsignal\t", "\tsig nal\t"),
            (INVOCATION, "x"),
            ("\"error: a\\tb\"", "error"),
        ] {
            assert!(text.contains(from), "{from}");
            assert!(read(&text.replacen(from, to, 1)).is_err(), "{from}");
        }
        let newest = text
            .lines()
            .find(|line| line.starts_with("newest"))
            .expect("a row");
        assert!(read(&format!("{text}{newest}\n")).is_err());
        assert!(read("# kind: data\n# columns:\trun\n").is_err());
        std::fs::write(super::path(state, "budgets-judged"), "x\n").expect("written");
        assert!(matches!(
            kept(state, "budgets-judged"),
            Err(super::Unread::Form { .. })
        ));
        std::fs::remove_file(super::path(state, "budgets-judged")).expect("removed");
        std::fs::create_dir(super::path(state, "budgets-judged")).expect("made");
        assert!(matches!(
            kept(state, "budgets-judged"),
            Err(super::Unread::File { .. })
        ));
    }
}
