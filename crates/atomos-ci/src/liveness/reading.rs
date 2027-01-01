// SPDX-License-Identifier: Apache-2.0

//! One machine's reading of its scheduled jobs (decision 0412 point 3; the
//! brief jobsalive, item 1): for every job of [`crate::schedule::JOBS`],
//! what systemd's user manager keeps of its service and its timer --
//! present, enabled, active, the result of its last run and how often it
//! restarted it by itself -- the end its last run recorded and the end of
//! its last good run ([`super::ends`]), the newest and the last good
//! result of a job that keeps a record of its own results
//! ([`super::results`]), and the schedule's code the program that read it
//! was built from. The scheduled job `jobs-read`
//! takes it on every machine that runs stages 1 and 2 and keeps it as
//! [`READING`] beneath the person's state; the upstream watch judges it
//! there, its own machine's taken as it runs and every other machine's
//! pulled beside its state (the watch's machine holds no credential of
//! another, decision 0412 point 3).
//!
//! A reading is a table of one form ([`FORM`]), a row a job, each row
//! naming the machine, when it was read and the code it was read by, so
//! that a row read alone still says where and when it holds. Its reader
//! ([`read`]) refuses every line out of that form, a second row of one
//! job and rows of two machines or two moments: a reading is read whole
//! or not at all, never in part.
//!
//! systemd is asked through its own client, `systemctl show` ([`shown`]
//! reads its answer), and the lines a run said through journald's,
//! `journalctl`, by the run's unit after a cursor taken before it began
//! (decision 0256 §1) -- systemd's documented readers: the driver links no
//! reader of the journal's files, which are the product's (decision 0200,
//! "the driver links nothing of the product").

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_terminal_text::{Foreign, unquoted};
use atomos_tsv::Form;
use jiff::Timestamp;

use super::ends::End;
use super::results::Produced;
use crate::process::Program;

/// The reading's file beneath a job's state ([`super::ends::STATE`]).
pub const READING: &str = "reading.tsv";

/// The properties of a unit the reading asks systemd for.
pub const PROPERTIES: &str = "Id,LoadState,UnitFileState,ActiveState,Result,NRestarts";

/// The longest a machine's name may be: a host name's label, as DNS
/// bounds it, read as a file's name by the watch.
pub const NAME_BYTES: usize = 63;

/// The longest a word systemd says of a unit may be.
const WORD_BYTES: usize = 64;

/// The longest a cursor of the journal's may be: journald's six fields,
/// the longest 32 hexadecimal digits, are far shorter.
const CURSOR_BYTES: usize = 512;

/// The longest a line a run said is kept: the line that says why is short,
/// and a longer one is cut there.
pub const SAID_CHARACTERS: usize = 400;

/// How long systemd and journald are waited for.
const ASKED: Duration = Duration::from_secs(60);

/// The form of a reading: the machine, when it was read, the schedule's
/// code the program that read it was built from, the job; its service's
/// load state, file state, active state, result and restarts; its timer's
/// load, file and active state; the end of its last good run; its last
/// run's end -- when, systemd's result, how its main process ended, its
/// status, the run's invocation and the line it said last --; and, of a job
/// that keeps a record of its own results, its newest result's end and
/// what it came to, and its last good result's end and revision
/// ([`super::results`]).
pub const FORM: Form<23> = Form::new([
    "machine",
    "read",
    "code",
    "job",
    "service",
    "enabled",
    "active",
    "result",
    "restarts",
    "timer",
    "timer enabled",
    "timer active",
    "good",
    "ended",
    "end result",
    "exit",
    "status",
    "invocation",
    "said",
    "newest result",
    "result said",
    "good result",
    "good revision",
]);

/// The reading's head: what it is, and its form.
const HEAD: &str = "\
# One machine's scheduled jobs as `cargo xtask schedule run jobs-read`
# read them (decision 0412 point 3): each job's service and timer as
# systemd's user manager keeps them, the end of its last good run and its
# last run's end as `cargo xtask __schedule ended` recorded them, its newest
# and last good result as its own record of results holds them, and the
# schedule's code the reading program was built from. Written whole by the
# job; judged by the upstream watch, its liveness items. `-` where there
# is nothing.
# kind: data
";

/// What systemd keeps of one unit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Unit {
    /// `LoadState`: `loaded`, or `not-found` where no unit of the name is.
    pub load: String,
    /// `UnitFileState`: `enabled`, `disabled`, `static` -- `-` where
    /// systemd says none.
    pub enabled: String,
    /// `ActiveState`: `active`, `inactive`, `activating`, `failed`.
    pub active: String,
    /// `Result`: `success`, or why its last run failed.
    pub result: String,
    /// `NRestarts`: how often systemd restarted it by itself since its
    /// last start by its timer or a person.
    pub restarts: u32,
}

impl Unit {
    /// A unit of a name no unit has, as systemd says it.
    #[must_use]
    pub fn absent() -> Self {
        Self {
            load: "not-found".to_owned(),
            enabled: "-".to_owned(),
            active: "inactive".to_owned(),
            result: "success".to_owned(),
            restarts: 0,
        }
    }

    /// Whether systemd has a unit of the name.
    #[must_use]
    pub fn loaded(&self) -> bool {
        self.load == "loaded"
    }

    /// Whether it runs, or is about to: active, starting, reloading, or
    /// waiting to be started again.
    #[must_use]
    pub fn running(&self) -> bool {
        matches!(
            self.active.as_str(),
            "active" | "activating" | "reloading" | "refreshing"
        )
    }
}

/// One job as a machine's reading says it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seen {
    /// The job's name.
    pub job: String,
    /// Its service, `atomos-<job>.service`.
    pub service: Unit,
    /// Its timer, `atomos-<job>.timer`.
    pub timer: Unit,
    /// When its last good run ended.
    pub good: Option<Timestamp>,
    /// Its last run's end.
    pub ended: Option<End>,
    /// What its own record of results says, where it keeps one.
    pub produced: Produced,
}

/// One machine's reading of its jobs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reading {
    /// The machine's name.
    pub machine: String,
    /// When it was read, to the second.
    pub read: Timestamp,
    /// The SHA-256 of the schedule's code the reading program was built
    /// from ([`code`]).
    pub code: String,
    /// Each job, in the order of [`crate::schedule::JOBS`].
    pub jobs: Vec<Seen>,
}

atomos_error::error! {
    /// Why something a reading asks of its machine could not be had.
    #[error("{asked} could not be read: {why}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unasked {
        /// What was asked.
        pub asked: String,
        /// Why, said.
        pub why: String,
    }
}

atomos_error::error! {
    /// A reading, a record of a job's runs ([`super::ends`]), or an answer of
    /// systemd's, out of its form.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Malformed {
        /// Its head does not declare the form its reader reads.
        #[error("its head does not declare its form")]
        Undeclared(#[source] atomos_tsv::Undeclared),
        /// A line is no row of the form.
        #[error(transparent)]
        Row(#[from] atomos_tsv::Refused),
        /// A column of a row holds no value of its kind.
        #[error("line {line}: its {column} is no {kind}")]
        Value {
            /// The line, from one.
            line: usize,
            /// The column.
            column: &'static str,
            /// What it should be.
            kind: &'static str,
        },
        /// A row names another machine, moment or code than the first.
        #[error("line {line} is of another reading than the first row's")]
        Mixed {
            /// The line, from one.
            line: usize,
        },
        /// A second row of one job.
        #[error("line {line} names the job {job} a second time")]
        Twice {
            /// The line, from one.
            line: usize,
            /// The job.
            job: String,
        },
        /// No row at all: a reading names its machine on every row.
        #[error("it has no row, so it names no machine")]
        Empty,
        /// A block of systemd's answer names no unit.
        #[error("block {block} of systemd's answer names no unit")]
        Unnamed {
            /// The block, from one.
            block: usize,
        },
        /// A block of systemd's answer holds a line that is no property.
        #[error("block {block} of systemd's answer holds a line that is no property")]
        Property {
            /// The block, from one.
            block: usize,
        },
        /// A record's row names a run that is neither its newest nor a good
        /// one.
        #[error("line {line}: its run is neither newest nor a good one")]
        Run {
            /// The line, from one.
            line: usize,
        },
        /// A record's row names a run a row before named.
        #[error("line {line}: its run is named a second time")]
        Again {
            /// The line, from one.
            line: usize,
        },
        /// A record of a run's start holds no row, or more than one.
        #[error("it holds {rows} rows, where a run's start is one")]
        Rows {
            /// The rows it holds.
            rows: usize,
        },
    }
}

/// What a reading asks of its machine: the machine is the place's own, so
/// that a test asks a stand-in and never the machine it runs on.
pub trait Machine {
    /// The machine's name.
    ///
    /// # Errors
    ///
    /// [`Unasked`]: it could not be read.
    fn name(&self) -> Result<String, Unasked>;

    /// systemd's answer of [`PROPERTIES`] of each unit of `units`, as
    /// `systemctl --user show` gives it.
    ///
    /// # Errors
    ///
    /// [`Unasked`]: systemd could not be asked.
    fn units(&self, units: &[String]) -> Result<String, Unasked>;

    /// The journal's cursor now, its newest entry's: taken before a run
    /// starts, so that its lines are read after it.
    ///
    /// # Errors
    ///
    /// [`Unasked`]: journald could not be asked, or named no cursor.
    fn cursor(&self) -> Result<String, Unasked>;

    /// The lines the person's unit `unit` said after the journal's cursor
    /// `cursor`, as journald keeps them, the last of them last.
    ///
    /// # Errors
    ///
    /// [`Unasked`]: journald could not be asked.
    fn said(&self, unit: &str, cursor: &str) -> Result<Vec<String>, Unasked>;
}

/// The machine this program runs on, asked through systemd's own programs
/// for the person: its user manager and its journal.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Systemd {
    /// The kernel's file of the machine's name.
    pub hostname: PathBuf,
    /// systemd's client of its managers.
    pub systemctl: PathBuf,
    /// journald's reader.
    pub journalctl: PathBuf,
}

impl Systemd {
    /// The machine this program runs on: its kernel's file, and systemd's
    /// programs by the path.
    #[must_use]
    pub fn this() -> Self {
        Self {
            hostname: PathBuf::from("/proc/sys/kernel/hostname"),
            systemctl: PathBuf::from("systemctl"),
            journalctl: PathBuf::from("journalctl"),
        }
    }

    /// What `program` with `arguments` said on its standard output, where
    /// it ended well within [`ASKED`].
    fn answer(program: &Path, arguments: &[String]) -> Result<String, Unasked> {
        let asked = format!("{} {}", program.display(), arguments.join(" "));
        let unasked = |why: String| Unasked {
            asked: asked.clone(),
            why,
        };
        let said = Program::new(program)
            .args(arguments)
            .output(ASKED)
            .map_err(|error| unasked(atomos_error::said(&error)))?;
        if !said.exit.success() {
            return Err(unasked(format!(
                "it ended with status {}: {}",
                said.exit.status(),
                String::from_utf8_lossy(&said.errors).trim()
            )));
        }
        String::from_utf8(said.output).map_err(|_| unasked("its answer is no UTF-8".to_owned()))
    }
}

impl Machine for Systemd {
    fn name(&self) -> Result<String, Unasked> {
        std::fs::read_to_string(&self.hostname)
            .map(|name| name.trim().to_owned())
            .map_err(|error| Unasked {
                asked: self.hostname.display().to_string(),
                why: atomos_error::said(&error),
            })
    }

    fn units(&self, units: &[String]) -> Result<String, Unasked> {
        let mut arguments = vec![
            "--user".to_owned(),
            "show".to_owned(),
            format!("--property={PROPERTIES}"),
            "--".to_owned(),
        ];
        arguments.extend(units.iter().cloned());
        Self::answer(&self.systemctl, &arguments)
    }

    fn cursor(&self) -> Result<String, Unasked> {
        let arguments = [
            "--user".to_owned(),
            "--lines=0".to_owned(),
            "--show-cursor".to_owned(),
            "--quiet".to_owned(),
        ];
        let answer = Self::answer(&self.journalctl, &arguments)?;
        answer
            .lines()
            .find_map(|line| line.strip_prefix("-- cursor: "))
            .filter(|cursor| is_cursor(cursor))
            .map(str::to_owned)
            .ok_or_else(|| Unasked {
                asked: format!("{} {}", self.journalctl.display(), arguments.join(" ")),
                why: format!("its answer names no cursor: {}", quoted(answer.trim())),
            })
    }

    fn said(&self, unit: &str, cursor: &str) -> Result<Vec<String>, Unasked> {
        // By the person's unit after a cursor taken before the run began,
        // never by its invocation, which a line journald takes up once the
        // run has ended lacks (decision 0256 §1, measurement 0523).
        // Every line after the cursor: journalctl's `--lines=` counts from
        // the cursor on, so that it would keep a long run's first lines.
        let arguments = [
            "--user".to_owned(),
            "--output=cat".to_owned(),
            "--no-pager".to_owned(),
            format!("--after-cursor={cursor}"),
            format!("_SYSTEMD_USER_UNIT={unit}"),
        ];
        Self::answer(&self.journalctl, &arguments)
            .map(|text| text.lines().map(str::to_owned).collect())
    }
}

/// Whether `text` is a word systemd says of a unit or of a run's end: a
/// state, a result, an exit's kind, a status or a signal's name.
#[must_use]
pub fn is_word(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= WORD_BYTES
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_')
}

/// Whether `text` is a machine's name a reading may carry: a host name's
/// label or labels, which the watch keeps a file by.
#[must_use]
pub fn is_machine(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= NAME_BYTES
        && text
            .bytes()
            .next()
            .is_some_and(|byte| byte.is_ascii_alphanumeric())
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'.')
}

/// Whether `text` is a job's name: lower-case words joined by `-`.
#[must_use]
pub fn is_job(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= WORD_BYTES
        && text
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

/// Whether `text` is a SHA-256 as the driver writes one.
fn is_digest(text: &str) -> bool {
    text.len() == 64
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// Whether `text` is a cursor of the journal's as journald names one:
/// its fields `name=value` joined by `;`, letters, digits and those two.
#[must_use]
pub fn is_cursor(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= CURSOR_BYTES
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'=' || byte == b';')
}

/// Whether `text` is a run's invocation as systemd names it: 128 bits in
/// lower-case hexadecimal.
#[must_use]
pub fn is_invocation(text: &str) -> bool {
    text.len() == 32
        && text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

/// `text` as one value of a row: quoted as every text another wrote is
/// (CONTRIBUTING §6b), so that what a run said ends no column and no line.
#[must_use]
pub fn quoted(text: &str) -> String {
    Foreign::new(text.as_bytes()).quoted()
}

/// The text a value [`quoted`] was made of, where `value` is one.
#[must_use]
pub fn of_quoted(value: &str) -> Option<String> {
    unquoted(value).and_then(|bytes| String::from_utf8(bytes).ok())
}

/// The SHA-256 of the schedule's code `files` -- each file's path and the
/// SHA-256 of its bytes, a line each --, so that a reading says which code
/// read it in 64 characters and the watch holds it to a checkout's.
#[must_use]
pub fn code<'f>(files: impl IntoIterator<Item = (&'f str, &'f [u8])>) -> String {
    let mut listed = String::new();
    for (path, bytes) in files {
        let _ = writeln!(listed, "{path}\t{}", crate::digest::of_bytes(bytes));
    }
    crate::digest::of_bytes(listed.as_bytes())
}

/// The SHA-256 of the schedule's code this program was built from
/// ([`crate::schedule::CODE`]).
#[must_use]
pub fn own_code() -> String {
    code(crate::schedule::CODE.iter().copied())
}

/// The SHA-256 of the schedule's code the checkout at `root` holds, by the
/// paths of [`crate::schedule::CODE`]: what a machine's reading is held to.
///
/// # Errors
///
/// [`Unasked`]: a file of the code the checkout does not hold, or that
/// cannot be read.
pub fn code_of(root: &Path) -> Result<String, Unasked> {
    let mut files = Vec::new();
    for (path, _) in crate::schedule::CODE {
        let file = root.join(path);
        let bytes = std::fs::read(&file).map_err(|error| Unasked {
            asked: file.display().to_string(),
            why: atomos_error::said(&error),
        })?;
        files.push((path, bytes));
    }
    Ok(code(
        files.iter().map(|(path, bytes)| (*path, bytes.as_slice())),
    ))
}

/// A word of a row, or `-` for none.
fn value(word: &str) -> &str {
    if word.is_empty() { "-" } else { word }
}

/// The reading's text.
#[must_use]
pub fn written(reading: &Reading) -> String {
    let mut text = HEAD.to_owned();
    let _ = writeln!(text, "# columns:\t{}", FORM.names().join("\t"));
    let read = reading.read.to_string();
    for seen in &reading.jobs {
        let restarts = seen.service.restarts.to_string();
        let good = seen
            .good
            .map_or_else(|| "-".to_owned(), |good| good.to_string());
        let end: [String; 6] = seen
            .ended
            .as_ref()
            .map_or_else(|| std::array::from_fn(|_| "-".to_owned()), End::columns);
        let produced = seen.produced.columns();
        let row = [
            reading.machine.as_str(),
            &read,
            &reading.code,
            &seen.job,
            value(&seen.service.load),
            value(&seen.service.enabled),
            value(&seen.service.active),
            value(&seen.service.result),
            &restarts,
            value(&seen.timer.load),
            value(&seen.timer.enabled),
            value(&seen.timer.active),
            &good,
            &end[0],
            &end[1],
            &end[2],
            &end[3],
            &end[4],
            &end[5],
            &produced[0],
            &produced[1],
            &produced[2],
            &produced[3],
        ];
        let _ = writeln!(text, "{}", row.join("\t"));
    }
    text
}

/// The words of `columns`, each by its column's name, on the line `line`
/// of a reading: or the first that is no word of systemd's.
fn words<const N: usize>(
    line: usize,
    columns: [(&'static str, &str); N],
) -> Result<[String; N], Malformed> {
    if let Some((column, _)) = columns.iter().find(|(_, word)| !is_word(word)) {
        return Err(Malformed::Value {
            line,
            column,
            kind: "word of systemd's",
        });
    }
    Ok(columns.map(|(_, word)| word.to_owned()))
}

/// The service and timer of a reading's row on the line `line`, from its
/// columns service to timer active.
fn units(line: usize, columns: [&str; 8]) -> Result<(Unit, Unit), Malformed> {
    let [
        service,
        enabled,
        active,
        result,
        restarts,
        timer,
        timer_enabled,
        timer_active,
    ] = columns;
    let [load, enabled, active, result] = words(
        line,
        [
            ("service", service),
            ("enabled", enabled),
            ("active", active),
            ("result", result),
        ],
    )?;
    let service = Unit {
        load,
        enabled,
        active,
        result,
        restarts: restarts.parse::<u32>().map_err(|_| Malformed::Value {
            line,
            column: "restarts",
            kind: "count",
        })?,
    };
    let [load, enabled, active] = words(
        line,
        [
            ("timer", timer),
            ("timer enabled", timer_enabled),
            ("timer active", timer_active),
        ],
    )?;
    let timer = Unit {
        load,
        enabled,
        active,
        result: "-".to_owned(),
        restarts: 0,
    };
    Ok((service, timer))
}

/// The reading of `text`.
///
/// # Errors
///
/// [`Malformed`]: its head declares another form; a line is no row of
/// it, or holds a value out of its kind; a row of another machine, moment
/// or code than the first, or of a job a row before named; no row.
pub fn read(text: &str) -> Result<Reading, Malformed> {
    FORM.declared(text).map_err(Malformed::Undeclared)?;
    let mut reading: Option<Reading> = None;
    let mut jobs = BTreeSet::new();
    for row in FORM.rows(text) {
        let row = row?;
        let line = row.line;
        let [
            machine,
            read,
            code,
            job,
            service,
            enabled,
            active,
            result,
            restarts,
            timer,
            timer_enabled,
            timer_active,
            good,
            at,
            end_result,
            exit,
            status,
            invocation,
            said,
            produced @ ..,
        ] = row.values;
        let wrong =
            |column: &'static str, kind: &'static str| Malformed::Value { line, column, kind };
        if !is_machine(machine) {
            return Err(wrong("machine", "machine's name"));
        }
        let read: Timestamp = read
            .parse()
            .map_err(|_| wrong("read", "moment in RFC 3339"))?;
        if !is_digest(code) {
            return Err(wrong("code", "SHA-256 in lower-case hexadecimal"));
        }
        if !is_job(job) {
            return Err(wrong("job", "job's name"));
        }
        let (service, timer) = units(
            line,
            [
                service,
                enabled,
                active,
                result,
                restarts,
                timer,
                timer_enabled,
                timer_active,
            ],
        )?;
        let good = match good {
            "-" => None,
            good => Some(
                good.parse()
                    .map_err(|_| wrong("good", "moment in RFC 3339"))?,
            ),
        };
        let ended = match [at, end_result, exit, status, invocation, said] {
            ["-", "-", "-", "-", "-", "-"] => None,
            columns => {
                Some(End::of_columns(columns).map_err(|(column, kind)| wrong(column, kind))?)
            }
        };
        let produced =
            Produced::of_columns(produced).map_err(|(column, kind)| wrong(column, kind))?;
        // The first row names the reading; every other row names the same.
        let first = reading.get_or_insert_with(|| Reading {
            machine: machine.to_owned(),
            read,
            code: code.to_owned(),
            jobs: Vec::new(),
        });
        if (first.machine.as_str(), first.read, first.code.as_str()) != (machine, read, code) {
            return Err(Malformed::Mixed { line });
        }
        if !jobs.insert(job.to_owned()) {
            return Err(Malformed::Twice {
                line,
                job: job.to_owned(),
            });
        }
        first.jobs.push(Seen {
            job: job.to_owned(),
            service,
            timer,
            good,
            ended,
            produced,
        });
    }
    reading.ok_or(Malformed::Empty)
}

/// systemd's answer to `systemctl show --property=`[`PROPERTIES`], read: each
/// unit it names by its `Id`, with what it keeps of it -- a property it
/// says none of, or empty, `-`; restarts nought where it says none, as of a
/// timer.
///
/// # Errors
///
/// [`Malformed`]: a block that names no unit or holds a line that is no
/// property, or a word that is none.
pub fn shown(text: &str) -> Result<BTreeMap<String, Unit>, Malformed> {
    let mut units = BTreeMap::new();
    for (index, block) in text
        .split("\n\n")
        .filter(|block| !block.trim().is_empty())
        .enumerate()
    {
        let number = index + 1;
        let mut properties: BTreeMap<&str, &str> = BTreeMap::new();
        for line in block.lines() {
            let (name, value) = line
                .split_once('=')
                .ok_or(Malformed::Property { block: number })?;
            properties.insert(name, value);
        }
        let block = number;
        let id = properties
            .get("Id")
            .copied()
            .filter(|id| !id.is_empty())
            .ok_or(Malformed::Unnamed { block })?;
        let word = |name: &'static str| {
            let word = value(properties.get(name).copied().unwrap_or_default());
            if is_word(word) {
                Ok(word.to_owned())
            } else {
                Err(Malformed::Value {
                    line: block,
                    column: name,
                    kind: "word of systemd's",
                })
            }
        };
        let restarts = match properties.get("NRestarts").copied() {
            None | Some("") => 0,
            Some(count) => count.parse::<u32>().map_err(|_| Malformed::Value {
                line: block,
                column: "NRestarts",
                kind: "count",
            })?,
        };
        units.insert(
            id.to_owned(),
            Unit {
                load: word("LoadState")?,
                enabled: word("UnitFileState")?,
                active: word("ActiveState")?,
                result: word("Result")?,
                restarts,
            },
        );
    }
    Ok(units)
}

atomos_error::error! {
    /// Why a machine's reading could not be taken.
    #[derive(Debug)]
    pub enum Untaken {
        /// The machine could not be asked.
        #[error(transparent)]
        Unasked(#[from] Unasked),
        /// Its name is none a reading may carry.
        #[error("the machine's name {0:?} is none a reading carries: a host name's label or labels")]
        Unnamed(String),
        /// systemd's answer is out of its form.
        #[error("systemd's answer could not be read")]
        Answer(#[source] Malformed),
        /// A job's ends could not be read.
        #[error(transparent)]
        Ends(#[from] super::ends::Unread),
        /// The jobs' own records of results could not be read.
        #[error("the jobs' records of their results could not be read")]
        Results(#[from] crate::continuous::results::Error),
        /// The reading could not be kept.
        #[error("{} could not be written", path.display())]
        Written {
            /// The file or its directory.
            path: std::path::PathBuf,
            /// Why.
            #[source]
            source: std::io::Error,
        },
    }
}

/// The reading of `machine` at `now`, the ends its jobs' runs recorded
/// read beneath `state` ([`super::ends::STATE`]), the jobs' own records of
/// results in `results` ([`crate::continuous::results::HOME`]), the code
/// `code` -- the schedule's this program was built from.
///
/// # Errors
///
/// [`Untaken`]: the machine, systemd, a job's ends or the jobs' records of
/// results could not be read.
pub fn take(
    machine: &dyn Machine,
    state: &Path,
    results: &Path,
    code: &str,
    now: Timestamp,
) -> Result<Reading, Untaken> {
    let name = machine.name()?;
    if !is_machine(&name) {
        return Err(Untaken::Unnamed(name));
    }
    let mut names = Vec::new();
    for job in &crate::schedule::JOBS {
        names.push(format!("{}.service", job.unit()));
        names.push(format!("{}.timer", job.unit()));
    }
    let units = shown(&machine.units(&names)?).map_err(Untaken::Answer)?;
    let unit = |name: String| units.get(&name).cloned().unwrap_or_else(Unit::absent);
    let records = crate::continuous::results::records(results)?;
    let mut jobs = Vec::new();
    for job in &crate::schedule::JOBS {
        let ends = super::ends::kept(state, job.name)?;
        jobs.push(Seen {
            job: job.name.to_owned(),
            service: unit(format!("{}.service", job.unit())),
            timer: Unit {
                result: "-".to_owned(),
                restarts: 0,
                ..unit(format!("{}.timer", job.unit()))
            },
            good: ends.good.map(|good| good.at),
            ended: ends.newest,
            produced: super::results::produced(job.name, &records),
        });
    }
    Ok(Reading {
        machine: name,
        read: Timestamp::from_second(now.as_second()).unwrap_or(now),
        code: code.to_owned(),
        jobs,
    })
}

/// This machine's reading, taken through `machine` at `now` by the
/// schedule's code this program was built from, and kept beneath `home`
/// ([`super::ends::STATE`], [`READING`]), written whole: the reading and
/// where it is kept.
///
/// # Errors
///
/// [`Untaken`]: as [`take`], or the reading could not be written.
pub fn keep(
    home: &Path,
    machine: &dyn Machine,
    now: Timestamp,
) -> Result<(Reading, std::path::PathBuf), Untaken> {
    use std::io::Write as _;
    let state = home.join(super::ends::STATE);
    let reading = take(
        machine,
        &state,
        &home.join(crate::continuous::results::HOME),
        &own_code(),
        now,
    )?;
    let path = state.join(READING);
    let unwritten = |source| Untaken::Written {
        path: path.clone(),
        source,
    };
    std::fs::create_dir_all(&state).map_err(unwritten)?;
    atomos_syscall_process::replacement::replace(
        &path,
        atomos_syscall_process::replacement::Attributes::mode(super::RECORDS),
        atomos_syscall_process::replacement::Existing::Replaced,
        |mut file| file.write_all(written(&reading).as_bytes()),
    )
    .map_err(unwritten)?;
    Ok((reading, path))
}

/// What a reading says of each job installed on its machine, a line each.
#[must_use]
pub fn lines(reading: &Reading) -> Vec<String> {
    reading
        .jobs
        .iter()
        .filter(|seen| seen.service.loaded())
        .map(|seen| {
            format!(
                "{}: {}, {}, systemd's result {}, restarted {} time(s); its last run {}",
                seen.job,
                seen.service.enabled,
                seen.service.active,
                seen.service.result,
                seen.service.restarts,
                seen.ended.as_ref().map_or_else(
                    || "has recorded no end".to_owned(),
                    |end| format!("recorded at {}, {}", end.at, end.how())
                )
            )
        })
        .collect()
}

#[cfg(test)]
mod tests {
    //! The reading's form, written and read back, and every way a text is
    //! none; systemd's answer read as systemctl writes it; the code of a
    //! checkout held to the program's.

    use jiff::Timestamp;

    use super::super::ends::End;
    use super::super::results::Produced;
    use super::{Machine, Malformed, Reading, Seen, Systemd, Unit, code, read, shown, written};

    fn moment(text: &str) -> Timestamp {
        text.parse().expect("a moment")
    }

    fn unit(load: &str, active: &str, result: &str, restarts: u32) -> Unit {
        Unit {
            load: load.to_owned(),
            enabled: "enabled".to_owned(),
            active: active.to_owned(),
            result: result.to_owned(),
            restarts,
        }
    }

    /// A reading of two jobs: one whose last run was ended by a signal and
    /// said a line with a tab and a quote, one never run, without a timer.
    fn reading() -> Reading {
        Reading {
            machine: "atomos-build4".to_owned(),
            read: moment("2026-12-31T06:00:00Z"),
            code: "a".repeat(64),
            jobs: vec![
                Seen {
                    job: "coverage".to_owned(),
                    service: unit("loaded", "inactive", "signal", 2),
                    timer: Unit {
                        result: "-".to_owned(),
                        ..unit("loaded", "active", "-", 0)
                    },
                    good: Some(moment("2026-12-29T00:13:00Z")),
                    ended: Some(End {
                        at: moment("2026-12-30T02:01:48Z"),
                        result: "signal".to_owned(),
                        exit: "killed".to_owned(),
                        status: "TERM".to_owned(),
                        invocation: Some("9bc1ca59b0904f4b869efb04178b4175".to_owned()),
                        said: super::super::ends::Said::Line(
                            "error: a \"quoted\"\tword".to_owned(),
                        ),
                    }),
                    produced: Produced::default(),
                },
                Seen {
                    job: "sanitizers".to_owned(),
                    service: Unit {
                        enabled: "-".to_owned(),
                        ..unit("not-found", "inactive", "success", 0)
                    },
                    timer: Unit {
                        enabled: "-".to_owned(),
                        result: "-".to_owned(),
                        ..unit("not-found", "inactive", "-", 0)
                    },
                    good: None,
                    ended: None,
                    produced: Produced {
                        newest: Some((
                            moment("2026-12-31T01:00:00Z"),
                            "thread-0123456789ab at 0123456789ab: did not run every unit"
                                .to_owned(),
                        )),
                        good: Some((moment("2026-12-30T01:00:00Z"), "0123abcd".to_owned())),
                    },
                },
            ],
        }
    }

    /// Verifies: REQ-CI-6239. Technique: round trip -- a reading written and
    /// read back is the same reading, what a run said kept byte for byte.
    #[test]
    fn a_reading_written_reads_back_as_it_was() {
        let text = written(&reading());
        assert!(
            text.contains("# columns:\tmachine\tread\tcode\tjob\t"),
            "{text}"
        );
        assert!(
            text.contains("\t\"error: a \\\"quoted\\\"\\tword\"\t-\t-\t-\t-\n"),
            "{text}"
        );
        assert_eq!(read(&text), Ok(reading()));
    }

    /// Verifies: REQ-CI-6239. Technique: equivalence partitioning of the
    /// ways a text is no reading, each refused with its line and column:
    /// another form, a value of no kind per column, a row of another
    /// machine, a job twice, no row.
    #[test]
    fn a_text_out_of_the_reading_s_form_is_refused_at_its_line() {
        let text = written(&reading());
        let changed = |from: &str, to: &str| {
            assert!(text.contains(from), "{from}");
            read(&text.replacen(from, to, 1))
        };
        assert!(matches!(
            read("# kind: data\n# columns:\tmachine\n"),
            Err(Malformed::Undeclared(_))
        ));
        let value = |result: Result<Reading, Malformed>| match result {
            Err(Malformed::Value { line, column, .. }) => Some((line, column)),
            _ => None,
        };
        assert_eq!(value(read("")), None, "no value, but no head");
        assert_eq!(
            value(changed("atomos-build4\t", "-host\t")),
            Some((11, "machine"))
        );
        assert_eq!(
            value(changed("2026-12-31T06:00:00Z", "yesterday")),
            Some((11, "read"))
        );
        assert_eq!(
            value(changed(&"a".repeat(64), &"A".repeat(64))),
            Some((11, "code"))
        );
        assert_eq!(
            value(changed("\tcoverage\t", "\tCoverage\t")),
            Some((11, "job"))
        );
        assert_eq!(
            value(changed("\tloaded\t", "\tlo aded\t")),
            Some((11, "service"))
        );
        assert_eq!(value(changed("\t2\t", "\ttwo\t")), Some((11, "restarts")));
        assert_eq!(
            value(changed("2026-12-29T00:13:00Z", "then")),
            Some((11, "good"))
        );
        assert_eq!(
            value(changed("\tsignal\tkilled", "\tsignal\tki lled")),
            Some((11, "exit"))
        );
        assert_eq!(
            value(changed("9bc1ca59b0904f4b869efb04178b4175", "9BC1")),
            Some((11, "invocation"))
        );
        assert_eq!(value(changed("\"error:", "error:")), Some((11, "said")));
        assert_eq!(
            value(changed("\t0123abcd\n", "\tHEAD\n")),
            Some((12, "good revision"))
        );
        let second = text.lines().last().expect("a row").to_owned();
        assert_eq!(
            read(&format!(
                "{text}{}\n",
                second.replacen("atomos-build4", "atomos-build5", 1)
            )),
            Err(Malformed::Mixed { line: 13 })
        );
        assert_eq!(
            read(&format!("{text}{second}\n")),
            Err(Malformed::Twice {
                line: 13,
                job: "sanitizers".to_owned()
            })
        );
        let head: String = text.split_inclusive('\n').take(10).collect();
        assert_eq!(read(&head), Err(Malformed::Empty));
    }

    /// Verifies: REQ-CI-6239. Technique: scenario on systemctl's own form --
    /// blocks a blank line apart, properties in its order, an unknown
    /// unit's `not-found` and empty file state, a timer without restarts --
    /// and its refusals: a block without `Id`, a word that is none, a count
    /// that is none.
    #[test]
    fn systemd_s_answer_is_read_unit_by_unit() {
        let answer = "Id=atomos-coverage.service\nNRestarts=1269\nResult=exit-code\n\
                      LoadState=loaded\nActiveState=failed\nUnitFileState=disabled\n\n\
                      Id=atomos-coverage.timer\nLoadState=not-found\nActiveState=inactive\n\
                      Result=success\nUnitFileState=\n";
        let units = shown(answer).expect("read");
        assert_eq!(
            units["atomos-coverage.service"],
            Unit {
                enabled: "disabled".to_owned(),
                ..unit("loaded", "failed", "exit-code", 1269)
            }
        );
        assert_eq!(
            units["atomos-coverage.timer"],
            Unit {
                result: "success".to_owned(),
                ..Unit::absent()
            }
        );
        assert!(!units["atomos-coverage.timer"].loaded());
        assert!(!units["atomos-coverage.service"].running());
        assert_eq!(
            shown("LoadState=loaded\n"),
            Err(Malformed::Unnamed { block: 1 })
        );
        assert_eq!(
            shown("Id=a\n\nId=b\nno property\n"),
            Err(Malformed::Property { block: 2 })
        );
        assert!(matches!(
            shown("Id=a\n\nId=b\nActiveState=a b\n"),
            Err(Malformed::Value {
                line: 2,
                column: "ActiveState",
                ..
            })
        ));
        assert!(matches!(
            shown("Id=a\nNRestarts=-1\n"),
            Err(Malformed::Value {
                column: "NRestarts",
                ..
            })
        ));
    }

    /// Verifies: REQ-CI-6239. Technique: scenario -- the code of a checkout
    /// that holds the schedule's code as this program was built from it is
    /// this program's; one file changed, or gone, it is another, or none.
    #[test]
    fn a_checkout_s_code_is_the_program_s_where_its_files_are_the_same() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        for (path, bytes) in crate::schedule::CODE {
            let file = root.join(path);
            std::fs::create_dir_all(file.parent().expect("a directory")).expect("made");
            std::fs::write(file, bytes).expect("written");
        }
        assert_eq!(super::code_of(root).expect("read"), super::own_code());
        let (first, _) = crate::schedule::CODE[0];
        std::fs::write(root.join(first), b"// another\n").expect("written");
        assert_ne!(super::code_of(root).expect("read"), super::own_code());
        std::fs::remove_file(root.join(first)).expect("removed");
        assert!(super::code_of(root).is_err());
        // The path is of it: the same bytes under another path are other
        // code.
        assert_ne!(
            code([("a", b"x".as_slice())]),
            code([("b", b"x".as_slice())])
        );
    }

    /// systemd's programs stood in for in `directory`, which the test owns:
    /// a machine named `atomos-build4`, a `systemctl` that knows the
    /// judged budgets' service, a `journalctl` with a cursor and two lines, and
    /// the programs `failing`, `silent` and `binary` beside them.
    fn stand_ins(directory: &std::path::Path) -> Systemd {
        let at = |name: &str| directory.join(name);
        std::fs::write(at("hostname"), "atomos-build4\n").expect("written");
        for (name, text) in [
            (
                "systemctl",
                "#!/bin/sh\nprintf 'Id=atomos-budgets-judged.service\\nLoadState=loaded\\n'\n",
            ),
            (
                "journalctl",
                "#!/bin/sh\ncase \"$*\" in\n*--show-cursor*) printf -- '-- cursor: s=1;i=2\\n' ;;\n\
                 *) printf 'building\\nerror: the stage ended\\n' ;;\nesac\n",
            ),
            (
                "failing",
                "#!/bin/sh\necho 'Failed to connect to bus' >&2\nexit 1\n",
            ),
            ("silent", "#!/bin/sh\necho 'No entries'\n"),
            ("binary", "#!/bin/sh\nprintf '\\377\\n'\n"),
        ] {
            atomos_testkit::executable::write(at(name), text, 0o755);
        }
        Systemd {
            hostname: at("hostname"),
            systemctl: at("systemctl"),
            journalctl: at("journalctl"),
        }
    }

    /// Verifies: REQ-CI-6239, REQ-CI-6241. Technique: fault injection
    /// through systemd's own programs, stand-ins the test writes -- each
    /// asked as the machine asks it, and each way an answer fails: a
    /// machine's name unread, a program that ends with a failure, one that
    /// cannot be started, a journal that names no cursor, an answer that is
    /// no UTF-8. Oracle: `systemctl(1)` and `journalctl(1)`.
    #[test]
    fn systemd_is_asked_through_its_own_programs() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let at = |name: &str| directory.path().join(name);
        let systemd = stand_ins(directory.path());
        assert_eq!(systemd.name(), Ok("atomos-build4".to_owned()));
        assert_eq!(
            systemd.units(&["atomos-budgets-judged.service".to_owned()]),
            Ok("Id=atomos-budgets-judged.service\nLoadState=loaded\n".to_owned())
        );
        assert_eq!(systemd.cursor(), Ok("s=1;i=2".to_owned()));
        assert_eq!(
            systemd.said("atomos-coverage.service", "s=1;i=2"),
            Ok(vec![
                "building".to_owned(),
                "error: the stage ended".to_owned()
            ])
        );
        let failing = Systemd {
            hostname: at("nowhere"),
            systemctl: at("failing"),
            journalctl: at("silent"),
        };
        assert!(failing.name().is_err());
        let unasked = failing.units(&[]).expect_err("failed");
        assert!(
            unasked
                .why
                .ends_with("it ended with status 1: Failed to connect to bus"),
            "{unasked:?}"
        );
        let unnamed = failing.cursor().expect_err("no cursor");
        assert_eq!(unnamed.why, "its answer names no cursor: \"No entries\"");
        let broken = Systemd {
            hostname: at("hostname"),
            systemctl: at("no-such-program"),
            journalctl: at("binary"),
        };
        assert!(broken.units(&[]).is_err());
        assert_eq!(
            broken
                .said("atomos-coverage.service", "s=1")
                .map_err(|unasked| unasked.why),
            Err("its answer is no UTF-8".to_owned())
        );
        assert_eq!(
            Systemd::this().hostname,
            std::path::Path::new("/proc/sys/kernel/hostname")
        );
    }

    /// Verifies: REQ-CI-6239. Technique: scenario through stand-ins of
    /// systemd's programs -- a machine's name that is none, the jobs'
    /// records of results out of their form and in it, a job installed that
    /// recorded no end. Oracle: specification -- no reading taken under a
    /// name or from a record out of form; the fuzzing job's campaign read.
    #[test]
    fn a_reading_is_taken_of_the_machine_s_systemd_and_records() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let at = |name: &str| directory.path().join(name);
        let systemd = stand_ins(directory.path());
        // A name that is no machine's: no reading is taken under it.
        std::fs::write(at("elsewhere"), "../elsewhere\n").expect("written");
        let unnamed = Systemd {
            hostname: at("elsewhere"),
            ..systemd.clone()
        };
        let results = directory.path().join("results");
        assert!(matches!(
            super::take(&unnamed, directory.path(), &results, &"c".repeat(64), moment("2026-12-31T06:00:00Z")),
            Err(super::Untaken::Unnamed(name)) if name == "../elsewhere"
        ));
        // A record of the jobs' results out of its form: no reading.
        std::fs::create_dir(&results).expect("made");
        std::fs::write(results.join("fuzzing.tsv"), "yesterday\n").expect("written");
        assert!(matches!(
            super::take(
                &systemd,
                directory.path(),
                &results,
                &"c".repeat(64),
                moment("2026-12-31T06:00:00Z")
            ),
            Err(super::Untaken::Results(_))
        ));
        // A job installed that has recorded no end says so; the fuzzing
        // job's campaign read from its record.
        std::fs::write(
            results.join("fuzzing.tsv"),
            "2026-12-31T01:00:00Z\t0123abcd\tread_tar\tcompleted\n",
        )
        .expect("written");
        let taken = super::take(
            &systemd,
            directory.path(),
            &results,
            &"c".repeat(64),
            moment("2026-12-31T06:00:00Z"),
        )
        .expect("taken");
        assert_eq!(
            taken
                .jobs
                .iter()
                .find(|seen| seen.job == "fuzzing")
                .and_then(|seen| seen.produced.good.clone()),
            Some((moment("2026-12-31T01:00:00Z"), "0123abcd".to_owned()))
        );
        assert_eq!(
            super::lines(&taken),
            [
                "budgets-judged: -, -, systemd's result -, restarted 0 time(s); its last run has \
              recorded no end"
            ]
        );
    }
}
