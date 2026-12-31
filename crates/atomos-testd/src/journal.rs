// SPDX-License-Identifier: Apache-2.0

//! The journal as a claim reads it: whole, and after what the claim did.
//!
//! `journalctl` lists the journal's directory and then opens each file by
//! its name. A rotation between the two -- the file renamed to an archive,
//! a new one made under its name and not yet written -- leaves it a file it
//! calls truncated and skips, and what the archive holds unread. A claim
//! asked of such a read failed on a machine that held it:
//! `hardening:kernel/iommu_strict`, 13 ms after `iommu_translated` held on
//! the same boot's kernel lines, said no line, only the start of
//! journalctl's complaint of a file, "Journal file /run/log/journal/..."
//! (effect stage, 18a03c1b6, 2026-12-21). So every `journalctl` the daemon
//! runs is read again where it says it left a file out ([`read_whole`]),
//! through [`crate::answer::output_within`], which every command the daemon
//! runs goes through.
//!
//! A claim's script reads the journal by this daemon too, never by
//! `journalctl` itself (atomos-config refuses a claim whose script does,
//! and an operator's test that does): a line a program wrote is in the
//! journal only once journald has read it from the program's stream, which
//! may be after the next command runs, and a script that read it once
//! raced it -- the threat tests failed so in the effect stage (2026-12-20,
//! 2026-12-21: the refusal read before unbound's line of it was in). The
//! daemon's own verbs, run as `atomos-testd <verb>`:
//!
//! - `journal-cursor`: where the journal ends now, for a read after what a
//!   script then does (`--after-cursor=`).
//! - `journal-says [--within SECONDS] (--contains TEXT ... | --line TEXT) --
//!   ARGUMENTS`: whether `journalctl ARGUMENTS` prints a line that holds
//!   every `TEXT` -- or is `TEXT` -- read again until it does, `SECONDS` at
//!   most, and saying what it read where it never did.
//! - `read-journal ARGUMENTS`: what `journalctl ARGUMENTS` prints, read
//!   whole -- once synchronised where root reads, and of what journald has
//!   stored where a person does ([`may_synchronise`]) -- or nothing, and a
//!   failure, where it could not be synchronised or every read left a file
//!   out. A script that reads as a person and needs the newest entry
//!   synchronises as root first (`journalctl --sync`).
//!
//! And an operator's test of a unit's journal (`journal`, roadmap M3.150) is
//! a claim of its own kind, answered here ([`about`]): the unit's lines since
//! the machine started, read whole as `journalctl --unit` reads them, as
//! JSON so that a line's severity and identifier are its fields, never its
//! text. A step's `journal` among a test's steps (decision 0277 §3) asked
//! after an act reads the unit's lines since the journal's end was marked
//! just before the act ([`cursor`], [`about_by`]): what the unit logged
//! after the act, as a command's test of its line asked it before steps --
//! and, where those hold none, a line of no unit since the mark that would
//! be it, named in the failure as the way out (decision 0256 §1), all of it
//! within what `atomos test` waits for a step's answer.

use std::process::ExitCode;
use std::time::Duration;

use atomos_journal::Priority;
use atomos_journal::identity::{self, Read};
use atomos_journal::message::Message;
use atomos_monotonic::{Deadline, Monotonic};

use crate::answer::{Answer, Ran, Unran, ran_once};

/// How often a journal read is asked at most: once, and twice again where
/// `journalctl` says it left a file out ([`left_a_file_out`]).
pub(crate) const READS: usize = 3;

/// How long a journal read waits before it is asked again: longer than
/// journald takes to open the file it rotated to.
pub(crate) const PAUSE: Duration = Duration::from_secs(1);

/// How long [`says`] waits between reads that did not find the line: as
/// long as [`PAUSE`], since a line is late by journald's reading of a
/// stream, which takes no longer.
const AGAIN: Duration = PAUSE;

/// The program read.
pub(crate) const JOURNALCTL: &str = "journalctl";

/// What `journalctl --show-cursor` prints before the cursor.
const CURSOR: &str = "-- cursor: ";

/// The longest a verb waits, in seconds: a day, beyond any claim's or
/// test's own time -- and a wait that ends on the clock, never past it.
const LONGEST: u64 = 86_400;

/// `--within`'s value: a number of seconds, a day at most.
fn within_of(value: &str) -> Result<Duration, String> {
    value
        .parse()
        .ok()
        .filter(|seconds| *seconds <= LONGEST)
        .map(Duration::from_secs)
        .ok_or_else(|| format!("--within {value:?}: not a number of seconds up to {LONGEST}"))
}

/// [`ran_once`] -- and a journal read that `journalctl` says left a file
/// out read again, `pause` apart, [`READS`] times at most: the last read's
/// answer, [`Ran::whole`] where it was read whole.
pub(crate) fn read_whole(argv: &[&str], patience: Duration, pause: Duration) -> Result<Ran, Unran> {
    let mut ran = ran_once(argv, patience)?;
    for _ in 1..READS {
        if !left_a_file_out(argv, &ran) {
            return Ok(ran);
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "a read that left a rotated file out asked again once journald has had the \
                      time to open the file it rotated to, which it says nowhere"
        )]
        std::thread::sleep(pause);
        ran = ran_once(argv, patience)?;
    }
    ran.whole = !left_a_file_out(argv, &ran);
    Ok(ran)
}

/// Whether `argv` is `journalctl` and it complained of a file it skipped:
/// truncated, corrupted, of a feature it does not know or not opened at
/// all, each said as systemd 257's journalctl says it ("Journal file ... is
/// truncated, ignoring file.", "An error was encountered while opening
/// journal file or directory ..., ignoring file: ..."). A read can also be
/// incomplete and say nothing -- the directory listed, the file renamed,
/// and its successor written before journalctl opens it -- which no
/// second read is asked for.
fn left_a_file_out(argv: &[&str], ran: &Ran) -> bool {
    let journalctl = argv
        .first()
        .and_then(|program| std::path::Path::new(program).file_name())
        .is_some_and(|name| name == JOURNALCTL);
    journalctl && ran.complained().contains(", ignoring file")
}

/// `journalctl` with `arguments` run within `patience`: journald
/// synchronised first ([`synced`]) where `synchronising`, so that the read
/// holds what was written before it is asked, and then the journal read
/// whole ([`read_whole`]) -- how it ended and what it said, or why it shows
/// nothing that can be relied on: a synchronisation that failed, a
/// `journalctl` that could not be run, or a read that left a file out in
/// each of its reads. The one way every read of what was written goes:
/// [`read_synchronised`] and `read-journal`, which synchronises where
/// journald does that for its reader ([`may_synchronise`]).
fn ran_read(
    journalctl: &str,
    arguments: &[&str],
    patience: Duration,
    synchronising: bool,
) -> Result<Ran, String> {
    if synchronising {
        synced(journalctl, patience).map_err(|unsynced| unsynced.detail().to_owned())?;
    }
    let argv: Vec<&str> = std::iter::once(journalctl)
        .chain(arguments.iter().copied())
        .collect();
    let ran = read_whole(&argv, patience, PAUSE)?;
    if ran.whole {
        Ok(ran)
    } else {
        Err(format!(
            "{} left a journal file out in each of its {READS} reads, so what it did not print \
             says nothing: {}",
            argv.join(" "),
            crate::answer::shorten(ran.complained().trim())
        ))
    }
}

/// Whether journald synchronises for this process: for root alone. It
/// serves `journalctl --sync` on its Varlink socket, `io.systemd.Journal`,
/// which is root's (systemd-journald.service(8)); a person's says "Failed
/// to connect to Varlink socket: Permission denied" -- and so every
/// person's `read-journal` failed, `journal:read_by_whom` among them, in
/// train K's QEMU tests (2026-12-26). A person reads what journald has
/// stored, which a script that writes as others and reads as a person has
/// synchronised as root before, as that claim does.
fn may_synchronise() -> bool {
    atomos_syscall::process::geteuid().is_root()
}

/// What `journalctl` with `arguments` prints of what was written before it
/// is asked ([`ran_read`], synchronised) -- or why not, a `journalctl` that
/// ended otherwise than well among the reasons.
pub(crate) fn read_synchronised(
    journalctl: &str,
    arguments: &[&str],
    patience: Duration,
) -> Result<String, String> {
    let ran = ran_read(journalctl, arguments, patience, true)?;
    if ran.worked {
        Ok(ran.printed)
    } else {
        Err(format!(
            "{journalctl} {} exited with {}: {}",
            arguments.join(" "),
            ran.status(),
            crate::answer::shorten(ran.said.trim())
        ))
    }
}

/// What a line has to be to be the one looked for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Line {
    /// A line holding every one of these.
    Holding(Vec<String>),
    /// This line, whole.
    Being(String),
}

impl Line {
    /// Whether `line` is one.
    fn is(&self, line: &str) -> bool {
        match self {
            Self::Holding(parts) => parts.iter().all(|part| line.contains(part.as_str())),
            Self::Being(whole) => line == whole,
        }
    }
}

impl std::fmt::Display for Line {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Holding(parts) => write!(formatter, "holding {parts:?}"),
            Self::Being(whole) => write!(formatter, "that is {whole:?}"),
        }
    }
}

/// Whether `journalctl` -- [`JOURNALCTL`], a test's stand-in in tests --
/// with `arguments` prints a line that is `line`, read again,
/// [`AGAIN`] apart, until it does or `within` has passed -- or, where it
/// never does, what it was asked, how long, and what its last read said:
/// that it left a file out each time, where it did.
pub(crate) fn says(
    journalctl: &str,
    arguments: &[&str],
    line: &Line,
    within: Duration,
    patience: Duration,
) -> Result<(), String> {
    let argv: Vec<&str> = std::iter::once(journalctl)
        .chain(arguments.iter().copied())
        .collect();
    let deadline = Deadline::after(&Monotonic, within);
    loop {
        let ran = read_whole(&argv, patience, PAUSE)?;
        if ran.printed.lines().any(|printed| line.is(printed)) {
            return Ok(());
        }
        // Less left than the pause before the next read: none comes.
        if deadline.left() < AGAIN {
            let read = if !ran.worked {
                format!("it exited with {}", ran.status())
            } else if ran.whole {
                "it read the journal whole".to_owned()
            } else {
                format!("it left a journal file out in each of its {READS} reads")
            };
            return Err(format!(
                "{} printed no line {line} within {} s; {read}: {}",
                argv.join(" "),
                within.as_secs(),
                crate::answer::shorten(ran.said.trim())
            ));
        }
        #[expect(
            clippy::disallowed_methods,
            reason = "debt (ci/polls.tsv): a poll of the journal for the line; the event would be the line as \
                      `journalctl --follow` prints it once journald has it"
        )]
        std::thread::sleep(AGAIN);
    }
}

/// Where the journal ends now: the cursor of its last entry, read whole,
/// from which [`says`] and `--after-cursor=` read what came after.
pub(crate) fn cursor(journalctl: &str, patience: Duration) -> Result<String, String> {
    synced(journalctl, patience).map_err(|unsynced| unsynced.detail().to_owned())?;
    let argv = [
        journalctl,
        "--quiet",
        "--show-cursor",
        "--lines=1",
        "--output=cat",
    ];
    let ran = read_whole(&argv, patience, PAUSE)?;
    if !ran.whole {
        return Err(format!(
            "{} left a journal file out in each of its {READS} reads: {}",
            argv.join(" "),
            crate::answer::shorten(ran.complained().trim())
        ));
    }
    ran.printed
        .lines()
        .find_map(|printed| printed.strip_prefix(CURSOR))
        .map(str::to_owned)
        .ok_or_else(|| {
            format!(
                "{} said no cursor: {}",
                argv.join(" "),
                crate::answer::shorten(ran.said.trim())
            )
        })
}

/// What `unit` said after `cursor`, the cursor taken before it was
/// started (`hardware-seen`, `card-returned`), at `severity` or more severe
/// where one is given: journald's queue written first, the unit's own lines
/// after the cursor, whatever their count, then the lines of no unit after
/// it that may be its own ([`Whose`]), each marked so -- a line a program
/// said by datagram just before it ended may have come without its unit
/// (decision 0256 §1), and one of its stream, where its unit runs as
/// another user than root (measurement 0431). Never by the run's
/// invocation, which a stream journald takes up once the run has ended
/// does not carry (measurement 0523). Each read given `patience`; or why they could
/// not be read.
pub(crate) fn said_since(
    asking: Asking<'_>,
    unit: &str,
    (cursor, severity): (&str, Option<Priority>),
    patience: Duration,
) -> Result<String, String> {
    let journalctl = asking.journalctl;
    let unsaid = |unread: Answer| unread.detail().to_owned();
    synced(journalctl, patience).map_err(unsaid)?;
    let selected = format!("--unit={unit}");
    let after = format!("--after-cursor={cursor}");
    let at = severity.map(|severity| format!("--priority={}", severity.level()));
    let mut argv = vec![
        journalctl,
        "--boot",
        "--quiet",
        "--output=cat",
        &selected,
        &after,
    ];
    argv.extend(at.as_deref());
    let own = read_whole(&argv, patience, PAUSE)?;
    if !own.worked {
        return Err(format!(
            "{} exited with {}: {}",
            argv.join(" "),
            own.status(),
            crate::answer::shorten(own.said.trim())
        ));
    }
    let entries = json_entries(&whose_read(journalctl, &selected), patience).map_err(unsaid)?;
    let user = users_number(asking, unit, patience).map_err(unsaid)?;
    let whose = Whose::of(unit, &entries, user);
    let narrowing = Narrowing {
        whose: Some(&whose),
        severity,
        message_id: None,
        text: None,
    };
    let unattributed =
        unattributed(journalctl, (Some(cursor), narrowing), |_| true, patience).map_err(unsaid)?;
    Ok(own
        .printed
        .lines()
        .map(str::to_owned)
        .chain(unattributed.iter().map(|line| {
            format!(
                "{} (said as {} by process {}, with no unit)",
                line.message, line.identifier, line.pid
            )
        }))
        .collect::<Vec<_>>()
        .join("\n"))
}

/// The read of `unit` (`--unit=` and its name) by `journalctl` that
/// [`Whose`] is taken from: this boot's lines, the name each was said under
/// and the process that said it.
fn whose_read<'a>(journalctl: &'a str, unit: &'a str) -> [&'a str; 7] {
    [
        journalctl,
        "--boot",
        "--quiet",
        "--all",
        "--output=json",
        "--output-fields=SYSLOG_IDENTIFIER,_PID,_UID,_SYSTEMD_UNIT",
        unit,
    ]
}

/// What a claim says where the lines of no unit, any of which may be the
/// one it asks of, could not be read: `unread`, why.
fn unread_lines(unread: &str) -> String {
    format!("the lines journald gave no unit, which may hold it, could not be read: {unread}")
}

/// `atomos-testd journal-cursor`: the cursor, on a line of its own.
#[expect(
    clippy::print_stdout,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
pub(crate) fn cursor_verb(rest: &[String]) -> ExitCode {
    if !rest.is_empty() {
        return refused("journal-cursor", "journal-cursor takes no arguments");
    }
    match cursor(JOURNALCTL, crate::answer::PATIENCE) {
        Ok(cursor) => {
            println!("{cursor}");
            ExitCode::SUCCESS
        }
        Err(why) => refused("journal-cursor", &why),
    }
}

/// `atomos-testd journal-says [--within SECONDS] (--contains TEXT ... |
/// --line TEXT) -- ARGUMENTS`: whether [`says`] holds -- quiet where it
/// does, as `grep -q` is, and saying why where it does not.
pub(crate) fn says_verb(rest: &[String]) -> ExitCode {
    let asked = match says_asked(rest) {
        Ok(asked) => asked,
        Err(why) => return refused("journal-says", &why),
    };
    let arguments: Vec<&str> = asked.arguments.iter().map(String::as_str).collect();
    match says(
        JOURNALCTL,
        &arguments,
        &asked.line,
        asked.within,
        crate::answer::PATIENCE,
    ) {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => refused("journal-says", &why),
    }
}

/// What `journal-says` is asked.
#[derive(Debug, PartialEq, Eq)]
struct SaysAsked {
    /// How long it may read again.
    within: Duration,
    /// The line it looks for.
    line: Line,
    /// journalctl's arguments.
    arguments: Vec<String>,
}

/// `journal-says`'s arguments read: refused where they say no line, both
/// kinds of line, a time that is not a number of seconds, or no `--`
/// before journalctl's.
fn says_asked(rest: &[String]) -> Result<SaysAsked, String> {
    const USAGE: &str =
        "journal-says [--within SECONDS] (--contains TEXT ... | --line TEXT) -- ARGUMENTS";
    let (options, arguments) = optioned(rest, USAGE)?;
    let arguments =
        arguments.ok_or_else(|| format!("no -- before journalctl's arguments: {USAGE}"))?;
    let (mut within, mut holding, mut being) = (Duration::ZERO, Vec::new(), None);
    for (option, value) in options {
        match option {
            "--within" => {
                within = within_of(value)?;
            }
            "--contains" => holding.push(value.clone()),
            "--line" => {
                if being.replace(value.clone()).is_some() {
                    return Err(format!(
                        "one --line, or --contains and nothing else: {USAGE}"
                    ));
                }
            }
            _ => return Err(format!("{option:?} is not an option of {USAGE}")),
        }
    }
    let line = match (holding.is_empty(), being) {
        (false, None) => Line::Holding(holding),
        (true, Some(whole)) => Line::Being(whole),
        _ => {
            return Err(format!(
                "one --line, or --contains and nothing else: {USAGE}"
            ));
        }
    };
    Ok(SaysAsked {
        within,
        line,
        arguments: arguments.to_vec(),
    })
}

/// `atomos-testd read-journal ARGUMENTS`: what `journalctl ARGUMENTS`
/// printed and complained of, journald synchronised first ([`ran_read`])
/// where it does that for the reader ([`may_synchronise`]),
/// and how it ended -- or, where the synchronisation failed or each read left
/// a file out, nothing printed and a failure, so that a script that takes
/// it into a variable fails there and one that looks for a line in it finds
/// none.
#[expect(
    clippy::disallowed_methods,
    reason = "the test daemon answers the harness on its serial line's standard output, never a person (CONTRIBUTING.md §6b)"
)]
pub(crate) fn read_verb(rest: &[String]) -> ExitCode {
    use std::io::Write as _;

    let arguments: Vec<&str> = rest.iter().map(String::as_str).collect();
    let ran = match ran_read(
        JOURNALCTL,
        &arguments,
        crate::answer::PATIENCE,
        may_synchronise(),
    ) {
        Ok(ran) => ran,
        Err(why) => return refused("read-journal", &why),
    };
    let written = std::io::stdout()
        .write_all(ran.printed.as_bytes())
        .and_then(|()| std::io::stderr().write_all(ran.complained().as_bytes()));
    if written.is_ok() && ran.worked {
        ExitCode::SUCCESS
    } else {
        ExitCode::FAILURE
    }
}

/// A verb's options, each an option's name and the word after it, and what
/// follows `--` -- none where no `--` ends them.
type Optioned<'a> = (Vec<(&'a str, &'a String)>, Option<&'a [String]>);

/// [`Optioned`] of a verb's words. A word in an option's place is an
/// option, and `--` there their end: a value of `--`, a line that holds it,
/// is a value.
fn optioned<'a>(rest: &'a [String], usage: &str) -> Result<Optioned<'a>, String> {
    let mut options = Vec::new();
    let mut at = 0;
    while let Some(option) = rest.get(at) {
        if option == "--" {
            return Ok((options, rest.get(at + 1..)));
        }
        let value = rest
            .get(at + 1)
            .ok_or_else(|| format!("{option} with nothing after it: {usage}"))?;
        options.push((option.as_str(), value));
        at += 2;
    }
    Ok((options, None))
}

/// What a test of a unit's journal asks of a line (`journal`): the unit's,
/// and -- each where the test says it -- at the severity or more severe, of
/// the identifier, holding the text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Logged {
    /// The unit, as `journalctl --unit` takes it.
    unit: String,
    /// The severity the line is at, or more severe.
    severity: Option<Priority>,
    /// The identifier of the message it is an instance of: by its
    /// `MESSAGE_ID`, or, for a message of atomos's catalogue, by the name a
    /// program of atomos's wrote at the head of its text
    /// ([`atomos_journal::identity`]).
    message_id: Option<String>,
    /// A text its message holds.
    contains: Option<String>,
}

impl Logged {
    /// What a `journal` claim's fields ask: the unit, the severity's name or
    /// `-`, the identifier or `-`, and the text where it says one
    /// (docs/boot/testd.md).
    fn of(fields: &[&str]) -> Result<Self, String> {
        let [unit, severity, message_id, contains @ ..] = fields else {
            return Err(format!(
                "a journal claim with {} field(s): a unit, a severity, an identifier and a \
                 text are asked",
                fields.len()
            ));
        };
        if contains.len() > 1 {
            return Err("a journal claim with more than one text".to_owned());
        }
        let severity = match *severity {
            "-" => None,
            name => {
                Some(Priority::of_word(name).ok_or_else(|| format!("{name:?} is no severity"))?)
            }
        };
        Ok(Self {
            unit: (*unit).to_owned(),
            severity,
            message_id: (*message_id != "-").then(|| (*message_id).to_owned()),
            contains: contains.first().map(|text| (*text).to_owned()),
        })
    }

    /// Whether `entry`, a line of `journalctl --output=json`, is one: its
    /// `PRIORITY` at the severity's level or below; an instance of the
    /// message the identifier names -- one of atomos's catalogue as the one
    /// function of the journal finds it, by its `MESSAGE_ID` or by the name
    /// a program of atomos's wrote at the head of its text
    /// ([`atomos_journal::identity`]), any other by its `MESSAGE_ID` alone
    /// --; and its text holding the text asked, the name at its head left
    /// out where it names its message -- a message journald kept as bytes
    /// that are no UTF-8, written as an array of numbers, read as the text
    /// they make.
    fn is(&self, entry: &atomos_json::Value) -> bool {
        let field = |name: &str| entry.get(name).map(message);
        let at = self.severity.is_none_or(|severity| {
            entry
                .get("PRIORITY")
                .and_then(atomos_json::Value::as_str)
                .and_then(|level| level.parse::<u8>().ok())
                .is_some_and(|level| level <= severity.level())
        });
        let id = field("MESSAGE_ID");
        let identifier = field("SYSLOG_IDENTIFIER");
        let text = field("MESSAGE").unwrap_or_default();
        let found = identity::identity(&Read {
            id: id.as_deref(),
            identifier: identifier.as_deref(),
            text: &text,
        });
        let of_the_message = self
            .message_id
            .as_ref()
            .is_none_or(|asked| match catalogued(asked) {
                Some(wanted) => found.is_some_and(|found| found.message.id == wanted.id),
                None => id.as_deref() == Some(asked.as_str()),
            });
        let said = found.map_or(text.as_str(), |found| found.text);
        let holding = self
            .contains
            .as_ref()
            .is_none_or(|asked| said.contains(asked.as_str()));
        at && of_the_message && holding
    }
}

/// What it asks, as a failure says it: `at err or more severe, holding
/// "x"`.
impl std::fmt::Display for Logged {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut parts = Vec::new();
        parts.extend(
            self.severity
                .map(|severity| format!("at {} or more severe", severity.word())),
        );
        parts.extend(self.message_id.as_ref().map(|identifier| {
            catalogued(identifier).map_or_else(
                || format!("of MESSAGE_ID {identifier}"),
                |message| format!("of the message {} ({identifier})", message.name),
            )
        }));
        parts.extend(
            self.contains
                .as_ref()
                .map(|text| format!("holding {text:?}")),
        );
        formatter.write_str(&parts.join(", "))
    }
}

/// The message of atomos's catalogue whose identifier is `id`, as the
/// journal's one function finds an entry's message by its `MESSAGE_ID`
/// ([`atomos_journal::identity`]); none for an identifier of another
/// catalogue.
fn catalogued(id: &str) -> Option<&'static Message> {
    identity::identity(&Read {
        id: Some(id),
        identifier: None,
        text: "",
    })
    .map(|found| found.message)
}

/// A message as `journalctl --output=json` writes it: text; the bytes of
/// one that is no UTF-8, as an array of numbers; or, where an entry holds
/// the field more than once, an array of those, said a line each.
pub(crate) fn message(value: &atomos_json::Value) -> String {
    match value {
        atomos_json::Value::String(text) => text.clone(),
        atomos_json::Value::Array(items) if items.iter().all(atomos_json::Value::is_number) => {
            String::from_utf8_lossy(
                &items
                    .iter()
                    .filter_map(|byte| byte.as_u64().and_then(|byte| u8::try_from(byte).ok()))
                    .collect::<Vec<u8>>(),
            )
            .into_owned()
        }
        atomos_json::Value::Array(values) => {
            values.iter().map(message).collect::<Vec<_>>().join("\n")
        }
        _ => String::new(),
    }
}

/// Since when a claim of a unit's journal reads its lines.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Since<'a> {
    /// Since the machine started: this boot's lines.
    Boot,
    /// Since the journal's end was marked, just before a test's act: the
    /// lines after that cursor ([`cursor`]).
    Marked(&'a str),
}

impl<'a> Since<'a> {
    /// `journalctl`'s option for it.
    fn option(self) -> String {
        match self {
            Self::Boot => "--boot".to_owned(),
            Self::Marked(cursor) => format!("--after-cursor={cursor}"),
        }
    }

    /// How a failure says it: `since the machine started`.
    fn said(self) -> &'static str {
        match self {
            Self::Boot => "since the machine started",
            Self::Marked(_) => "since the act before it",
        }
    }

    /// The cursor the lines of no unit are read after, where a mark is.
    fn cursor(self) -> Option<&'a str> {
        match self {
            Self::Boot => None,
            Self::Marked(cursor) => Some(cursor),
        }
    }
}

/// The answer to a claim of a unit's journal, `journal` or `journal-not`
/// ([`Logged`]), of its lines since the machine started, or none for a
/// claim of another kind; a step's after an act reads since its mark
/// ([`about_by`] with [`Since::Marked`]).
pub(crate) fn about(kind: &str, fields: &[&str]) -> Option<Answer> {
    about_by(Asking::machine(), kind, fields, Since::Boot)
}

/// [`about`], the journal read as `asking` says, its lines since `since`.
pub(crate) fn about_by(
    asking: Asking<'_>,
    kind: &str,
    fields: &[&str],
    since: Since<'_>,
) -> Option<Answer> {
    let logged = match kind {
        "journal" => true,
        "journal-not" => false,
        _ => return None,
    };
    Some(match Logged::of(fields) {
        Ok(asked) => answered(asking, &asked, (logged, since)),
        Err(why) => Answer::Failed(why),
    })
}

/// Whether the unit logged such a line since `since` -- or, not `logged`,
/// none: read whole, as JSON, by `journalctl` at `journalctl`, once it has
/// said that journald wrote every line sent before it ([`synced`]) -- so
/// that a step's `journal`, asked once after the act, reads the line a unit
/// wrote in the act even where journald had not yet read it from the
/// unit's stream. A read that left a file out, or failed, answers neither:
/// what it did not print says nothing.
///
/// Where the unit's lines hold none, the lines journald could give no unit
/// are asked too ([`unattributed`]): one such that would be the line makes
/// the claim fail either way, saying the line and that its unit is not
/// known, since the journal cannot say whether it is the unit's -- a
/// `journal-not` that held over it would hold over the very line it
/// denies. Which weigh: for a `journal-not` that names a text or a
/// `MESSAGE_ID`, every such line -- the claim may fail once too often,
/// never hold over the line --; otherwise those that may be the unit's
/// ([`Whose`]), as a claim of the unit's severity alone would fail on any
/// program's.
fn answered(asking: Asking<'_>, asked: &Logged, (logged, since): (bool, Since<'_>)) -> Answer {
    let journalctl = asking.journalctl;
    if let Err(unsynced) = synced(journalctl, crate::answer::PATIENCE) {
        return unsynced;
    }
    let unit = format!("--unit={}", asked.unit);
    let after = since.option();
    let argv = [
        journalctl,
        after.as_str(),
        "--quiet",
        "--all",
        "--output=json",
        "--output-fields=MESSAGE,MESSAGE_ID,PRIORITY,SYSLOG_IDENTIFIER,_PID,_UID,_SYSTEMD_UNIT",
        unit.as_str(),
    ];
    let entries = match json_entries(&argv, crate::answer::PATIENCE) {
        Ok(entries) => entries,
        Err(unread) => return unread,
    };
    let what = asked.to_string();
    if let Some(entry) = entries.iter().find(|entry| asked.is(entry)) {
        let line = entry.get("MESSAGE").map_or_default(message);
        return if logged {
            // The line found -- content, which may hold a secret beside
            // what was sought.
            Answer::Ok(crate::answer::content(line))
        } else {
            Answer::Failed(format!(
                "{} logged a line {what}: {}",
                asked.unit,
                crate::answer::shorten(&line)
            ))
        };
    }
    // Failed as the read that could not be made failed: one that did not
    // end in time leaves the claim with no answer, whatever the unit's own
    // lines said.
    let unread = |failed: Answer| {
        failed.reworded(|why| {
            format!(
                "{} logged no line {what} under its unit {}, of {} line(s); {}",
                asked.unit,
                since.said(),
                entries.len(),
                unread_lines(why)
            )
        })
    };
    let every = !logged && (asked.contains.is_some() || asked.message_id.is_some());
    let whose = if every {
        None
    } else {
        match users_number(asking, &asked.unit, crate::answer::PATIENCE) {
            Ok(user) => Some(Whose::of(&asked.unit, &entries, user)),
            Err(why) => return unread(why),
        }
    };
    let narrowing = Narrowing {
        whose: whose.as_ref(),
        severity: asked.severity,
        message_id: asked
            .message_id
            .as_deref()
            .filter(|id| catalogued(id).is_none()),
        text: asked.contains.as_deref(),
    };
    let unattributed = match unattributed(
        journalctl,
        (since.cursor(), narrowing),
        |entry| asked.is(entry),
        crate::answer::PATIENCE,
    ) {
        Ok(unattributed) => unattributed,
        Err(why) => return unread(why),
    };
    match (logged, unattributed.first()) {
        // That none was among what was read.
        (false, None) => Answer::Ok(crate::answer::value(format!(
            "no line {what} of {}",
            crate::answer::counted(entries.len(), "line", "lines")
        ))),
        (true, None) => Answer::Failed(format!(
            "{} logged no line {what} {}, of {} line(s)",
            asked.unit,
            since.said(),
            entries.len()
        )),
        (_, Some(first)) => Answer::Failed(format!(
            "{} logged no line {what} under its unit {}, of {} line(s); {}",
            asked.unit,
            since.said(),
            entries.len(),
            first.said(unattributed.len())
        )),
    }
}

/// What a journal claim asks of the machine: its journal, by `journalctl`;
/// a unit's user, by `systemctl`; and that user's number, by the accounts'
/// file -- the machine's ([`Self::machine`]), or a test's stand-ins.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Asking<'a> {
    /// The program that reads the journal.
    pub(crate) journalctl: &'a str,
    /// The program that asks the service manager of a unit.
    pub(crate) systemctl: &'a str,
    /// The accounts' file, `/etc/passwd`'s format.
    pub(crate) passwd: &'a str,
}

impl Asking<'static> {
    /// The machine's own.
    pub(crate) fn machine() -> Self {
        Self {
            journalctl: JOURNALCTL,
            systemctl: "systemctl",
            passwd: atomos_accounts::Database::Passwd.path(),
        }
    }
}

/// The number of `unit`'s own user, as its `User=` names it and the
/// accounts number it, where that is no root's: none for a unit of root's,
/// or of a user of the moment, whom the accounts do not hold -- the
/// numbers its own lines came from stand for that ([`Whose`]). Asked of
/// `systemctl show`, given `patience`.
fn users_number(asking: Asking<'_>, unit: &str, patience: Duration) -> Result<Option<u32>, Answer> {
    let argv = [asking.systemctl, "show", unit, "--property=User", "--value"];
    let ran = crate::answer::ran_once(&argv, patience)?;
    if !ran.worked {
        return Err(Answer::Failed(format!(
            "{} exited with {}, so the unit's user is not known: {}",
            argv.join(" "),
            ran.status(),
            crate::answer::shorten(ran.said.trim())
        )));
    }
    let name = ran.printed.trim();
    if name.is_empty() {
        return Ok(None);
    }
    let accounts = std::fs::read_to_string(asking.passwd).map_err(|error| {
        Answer::failed_by(
            error.kind(),
            format!(
                "{} could not be read for the number of the unit's user {name}: {}",
                asking.passwd,
                atomos_error::said(&error)
            ),
        )
    })?;
    Ok(atomos_accounts::Database::Passwd
        .identities(&accounts)
        .find(|identity| identity.name == name)
        .map(|identity| identity.id)
        .filter(|id| *id != 0))
}

/// `journalctl --sync` at `journalctl`: journald has written every line
/// sent before it once it returns (journalctl(1)), so that a line still in
/// journald's queue is read -- or why it did not say so, where a read
/// after it would say nothing of such a line.
pub(crate) fn synced(journalctl: &str, patience: Duration) -> Result<(), Answer> {
    let argv = [journalctl, "--sync"];
    let ran = crate::answer::ran_once(&argv, patience)?;
    if ran.worked {
        Ok(())
    } else {
        Err(Answer::Failed(format!(
            "{} exited with {}, so a line journald has not written yet would not be read: {}",
            argv.join(" "),
            ran.status(),
            crate::answer::shorten(ran.said.trim())
        )))
    }
}

/// systemd's catalogued message of a unit's process that ended
/// (`SD_MESSAGE_UNIT_PROCESS_EXIT`, "Unit process exited", systemd 257's
/// catalogue): how each run of a unit ended, in its manager's words --
/// what a unit running again no longer says of the run before.
const PROCESS_EXITED: &str = "98e322203f7a4ed290d09fe03c09fe15";

/// What a unit said last ([`said_last`]): its lines, and how the last of
/// its processes that ended ended, as its manager said it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Said {
    /// Its last lines, in the order the journal holds them.
    pub(crate) lines: Vec<String>,
    /// How the last of its processes that ended ended, as its manager's
    /// word of it says it (`EXIT_CODE=` and `EXIT_STATUS=`: `exited,
    /// status 124`): what a unit running again no longer says of the run
    /// before, kept apart from its lines, which a program that says much
    /// would push it out of. None where none ended in this boot.
    pub(crate) ended: Option<String>,
}

/// What `unit` said last in this boot, `count` lines at most, in the order
/// the journal holds them: what its processes wrote (`_SYSTEMD_UNIT=`),
/// and its manager's word of each of its processes that ended
/// ([`PROCESS_EXITED`]), each by its message as journald keeps it
/// ([`message`]); and how the last of them ended, by the manager's last
/// such word. The manager's words are those journald stamped as sent by
/// process 1 (`_PID=1`, a field no sender sets): a unit's own process may
/// send any other field, `UNIT=` and `MESSAGE_ID=` among them, and so
/// could otherwise say an end of its own. Read whole once journald has written every line sent
/// before it ([`synced`]), by `journalctl` at `journalctl`, each read given
/// `patience`; or why it says nothing. A unit's lines are the program's
/// own: what is said of them is the caller's to bound and escape.
pub(crate) fn said_last(
    journalctl: &str,
    unit: &str,
    count: usize,
    patience: Duration,
) -> Result<Said, String> {
    let unsaid = |unread: Answer| unread.detail().to_owned();
    synced(journalctl, patience).map_err(unsaid)?;
    let lines = format!("--lines={count}");
    let own = format!("_SYSTEMD_UNIT={unit}");
    let manager_s = format!("UNIT={unit}");
    let exited = format!("MESSAGE_ID={PROCESS_EXITED}");
    let by_the_manager = "_PID=1";
    let read = |fields: &str, lines: &str, matches: &[&str]| {
        let argv: Vec<&str> = [
            journalctl,
            "--boot",
            "--quiet",
            "--all",
            "--output=json",
            fields,
            lines,
        ]
        .into_iter()
        .chain(matches.iter().copied())
        .collect();
        json_entries(&argv, patience).map_err(unsaid)
    };
    let said = read(
        "--output-fields=MESSAGE",
        &lines,
        // journalctl(1): `+` joins two groups of matches, either of which
        // an entry meets.
        &[&own, "+", &manager_s, &exited, by_the_manager],
    )?;
    let ended = read(
        "--output-fields=EXIT_CODE,EXIT_STATUS",
        "--lines=1",
        &[&manager_s, &exited, by_the_manager],
    )?;
    let field = |entry: &atomos_json::Value, name: &str| entry.get(name).map_or_default(message);
    Ok(Said {
        lines: said.iter().map(|entry| field(entry, "MESSAGE")).collect(),
        ended: ended.last().map(|entry| {
            format!(
                "{}, status {}",
                field(entry, "EXIT_CODE"),
                field(entry, "EXIT_STATUS")
            )
        }),
    })
}

/// What `journalctl` at `argv[0]` printed with `argv`, an entry of its
/// `--output=json` a line, each read given `patience`: read whole, or why
/// it says nothing.
fn json_entries(argv: &[&str], patience: Duration) -> Result<Vec<atomos_json::Value>, Answer> {
    let read = argv.join(" ");
    // A line that is no JSON is said by its number and the reader's place
    // in it, never by what it held, which may be anything a program logged
    // (C-SECRET-1).
    printed_whole(argv, patience)?
        .lines()
        .enumerate()
        .filter(|(_, line)| !line.trim().is_empty())
        .map(|(index, line)| {
            atomos_json::from_str::<atomos_json::Value>(line).map_err(|refused| {
                // The place is said once, here: atomos-json's words
                // without theirs (clarity-r23 C23-a).
                Answer::Failed(format!(
                    "{read} wrote a line that is no JSON, its line {}, column {}: {}",
                    index + 1,
                    refused.column(),
                    refused.fault()
                ))
            })
        })
        .collect()
}

/// What `argv`, a `journalctl` read, printed, each read given `patience`
/// -- read whole ([`read_whole`]), nothing where its `--grep` matched no
/// line ([`grepped_nothing`]) -- or the failed answer of why it says
/// nothing: it failed, or left a file out in each of its reads -- and none
/// where a read did not end within `patience` (M3.226).
pub(crate) fn printed_whole(argv: &[&str], patience: Duration) -> Result<String, Answer> {
    let ran = read_whole(argv, patience, PAUSE)?;
    let read = argv.join(" ");
    if grepped_nothing(argv, &ran) {
        return Ok(String::new());
    }
    if !ran.worked {
        return Err(Answer::Failed(format!(
            "{read} exited with {}: {}",
            ran.status(),
            crate::answer::shorten(ran.said.trim())
        )));
    }
    if !ran.whole {
        return Err(Answer::Failed(format!(
            "{read} left a journal file out in each of its {READS} reads, so what it did not \
             print says nothing: {}",
            crate::answer::shorten(ran.complained().trim())
        )));
    }
    Ok(ran.printed)
}

/// Whether `ran`, journalctl's run of `argv`, is its word that `--grep`
/// matched no line: exit status 1, nothing printed and nothing said, as
/// grep(1) ends (systemd 257.13, journalctl-show.c:492-497, `-ENOENT`
/// returned where the pattern matched nothing) -- a read whole, of none.
fn grepped_nothing(argv: &[&str], ran: &Ran) -> bool {
    argv.iter().any(|word| word.starts_with("--grep="))
        && ran.status() == "exit status: 1"
        && ran.said.trim().is_empty()
}

/// The transports a line comes by from a process, whose unit journald
/// reads from the process (systemd.journal-fields(7), `_TRANSPORT=`): the
/// native protocol's datagrams, syslog's and a stream's. The kernel's,
/// the audit's and journald's own come from no process of a unit.
const FROM_A_PROCESS: [&str; 3] = [
    "_TRANSPORT=journal",
    "_TRANSPORT=syslog",
    "_TRANSPORT=stdout",
];

/// What may make a line journald gave no unit the unit's: the names the
/// unit's own lines were said under (`SYSLOG_IDENTIFIER`), the processes
/// that said them (`_PID`) and the users they came from (`_UID`), root's
/// aside, all this boot's -- its own, under its `_SYSTEMD_UNIT`, not
/// systemd's lines about it, which `--unit` shows too --; the number of its
/// own `User=`, root's aside, which a datagram always carries; the unit's
/// name without its type and, for an instance, without its instance, the
/// name a program says its lines under where it is the unit's own; and the
/// identifiers of the programs known to end in it
/// ([`atomos_journal::ending`], `sshd-session` of `ssh.service`). A line of
/// root's said under another name by a process that never said one of the
/// unit's is another program's as far as the journal shows, and weighs
/// nothing for a claim of the unit's severity alone, or one that it said a
/// line; a `journal-not` with a text or a `MESSAGE_ID` weighs every line
/// ([`answered`]).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct Whose {
    /// The names its lines may be said under.
    identifiers: std::collections::BTreeSet<String>,
    /// The processes that said its lines.
    pids: std::collections::BTreeSet<String>,
    /// The users other than root its processes run as.
    uids: std::collections::BTreeSet<String>,
}

impl Whose {
    /// What makes a line `unit`'s, its own lines `entries`, as
    /// `journalctl --output=json` writes them, and the number of its
    /// `User=`, `user`, where it names one other than root.
    fn of(unit: &str, entries: &[atomos_json::Value], user: Option<u32>) -> Self {
        let named = unit.rsplit_once('.').map_or(unit, |(name, _)| name);
        let program = named.split_once('@').map_or(named, |(program, _)| program);
        let own = |entry: &&atomos_json::Value| {
            entry
                .get("_SYSTEMD_UNIT")
                .map(message)
                .is_some_and(|under| under == unit || under.strip_suffix(".service") == Some(unit))
        };
        let field = |name: &str| {
            entries
                .iter()
                .filter(own)
                .filter_map(move |entry| entry.get(name).map(message))
                .collect::<std::collections::BTreeSet<String>>()
        };
        let mut identifiers = field("SYSLOG_IDENTIFIER");
        identifiers.extend([named.to_owned(), program.to_owned()]);
        identifiers.extend(atomos_journal::ending::identifiers_of(unit).map(str::to_owned));
        let mut uids = field("_UID");
        uids.extend(user.map(|user| user.to_string()));
        uids.remove("0");
        Self {
            identifiers,
            pids: field("_PID"),
            uids,
        }
    }

    /// Whether `entry`, a line of no unit, may be the unit's.
    fn may_be(&self, entry: &atomos_json::Value) -> bool {
        let among = |name: &str, set: &std::collections::BTreeSet<String>| {
            entry
                .get(name)
                .is_some_and(|value| set.contains(&message(value)))
        };
        among("SYSLOG_IDENTIFIER", &self.identifiers)
            || among("_PID", &self.pids)
            || among("_UID", &self.uids)
    }

    /// Its fields, each with the values that may make a line the unit's, a
    /// field with none left out.
    fn fields(&self) -> impl Iterator<Item = (&'static str, &std::collections::BTreeSet<String>)> {
        [
            ("SYSLOG_IDENTIFIER", &self.identifiers),
            ("_PID", &self.pids),
            ("_UID", &self.uids),
        ]
        .into_iter()
        .filter(|(_, values)| !values.is_empty())
    }
}

/// What the read of the lines with no unit asks journalctl to leave out
/// itself, rather than read every line of the boot as JSON -- a million
/// lines are 495 MB of it, read in 11 to 17 s, where these words read the
/// ten that weigh in 0.1 to 2.2 s (measured on a build VM, 2026-12-26,
/// journalreaders' first fix round): lines that may not be the unit's ([`Whose`], where only those
/// weigh), less severe than the claim's severity, of another `MESSAGE_ID`
/// where the claim's names no message of atomos's catalogue, or whose
/// message does not hold the claim's text. What is left a claim
/// reads as the unit's own ([`Logged::is`]), and `_SYSTEMD_UNIT`'s absence,
/// which no match of journalctl's can ask.
#[derive(Debug, Clone, Copy)]
struct Narrowing<'a> {
    /// What makes a line the unit's, or none where every line weighs.
    whose: Option<&'a Whose>,
    /// The claim's severity, or none.
    severity: Option<Priority>,
    /// The claim's `MESSAGE_ID` where it names no message of atomos's
    /// catalogue, or none: an instance of one of atomos's said on a stream
    /// carries no such field, and is found by its text's name
    /// ([`Logged::is`]).
    message_id: Option<&'a str>,
    /// The text the claim's line holds, or none.
    text: Option<&'a str>,
}

impl Narrowing<'_> {
    /// journalctl's words for it: `--priority=`; `--grep=` of the text as
    /// it is, every character itself (PCRE2's `\Q...\E`), matched in its
    /// case; and its matches (journalctl(1)) -- a group for each field of
    /// [`Whose`], each of the transports from a process
    /// ([`FROM_A_PROCESS`]) and the `MESSAGE_ID`, the groups joined by `+`:
    /// a line of a transport, of the identifier, and of one of the names,
    /// the processes or the users.
    fn words(&self) -> Vec<String> {
        let mut words: Vec<String> = self
            .severity
            .map(|severity| format!("--priority={}", severity.level()))
            .into_iter()
            .collect();
        if let Some(text) = self.text {
            words.push("--case-sensitive=true".to_owned());
            words.push(format!("--grep={}", literally(text)));
        }
        let common: Vec<String> = FROM_A_PROCESS
            .iter()
            .map(|transport| (*transport).to_owned())
            .chain(self.message_id.map(|id| format!("MESSAGE_ID={id}")))
            .collect();
        let groups: Vec<Vec<String>> = match self.whose {
            None => vec![Vec::new()],
            Some(whose) => whose
                .fields()
                .map(|(field, values)| {
                    values
                        .iter()
                        .map(|value| format!("{field}={value}"))
                        .collect()
                })
                .collect(),
        };
        for (at, group) in groups.into_iter().enumerate() {
            if at > 0 {
                words.push("+".to_owned());
            }
            words.extend(common.iter().cloned());
            words.extend(group);
        }
        words
    }
}

/// `text` as a PCRE2 pattern that matches it and nothing else: quoted
/// whole (`\Q...\E`), an `\E` within it ended, said as itself and quoted
/// on.
fn literally(text: &str) -> String {
    format!("\\Q{}\\E", text.replace("\\E", "\\E\\\\E\\Q"))
}

/// A line journald gave no unit: its sender had ended before journald read
/// it, so its `/proc` named none (decision 0256 §1, "Stated openly") --
/// what is left of whose it is, the fields the line brought itself.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Unattributed {
    /// Its message.
    message: String,
    /// The name it was said under, `SYSLOG_IDENTIFIER`.
    identifier: String,
    /// Its sender's process, as the socket's credentials named it.
    pid: String,
    /// Its sender's user, as the socket's credentials named it.
    uid: String,
}

impl Unattributed {
    /// What a claim that met `count` such lines, this the first, says of
    /// them: that the journal cannot say whose they are, and the way out.
    fn said(&self, count: usize) -> String {
        format!(
            "{count} such line(s) came with no unit, from a process that ended before journald \
             read the line (journald reads a line's unit from its sender's /proc, decision 0256 \
             \u{a7}1), so the journal cannot say whether the unit said it: {:?} said as {} by \
             process {} of user {}, its unit not known. A program that ends says its lines on \
             its standard output or error, whose unit journald knows as the stream opens",
            crate::answer::shorten(&self.message),
            self.identifier,
            self.pid,
            self.uid
        )
    }
}

/// The lines of this boot's journal, after the cursor `after` names where
/// it names one, that came from a process journald could give no unit
/// ([`FROM_A_PROCESS`], without `_SYSTEMD_UNIT`), as narrowed (`narrowing`)
/// and that `wanted` takes: read whole, each read given `patience`, or why
/// they could not be read.
fn unattributed(
    journalctl: &str,
    (after, narrowing): (Option<&str>, Narrowing<'_>),
    wanted: impl Fn(&atomos_json::Value) -> bool,
    patience: Duration,
) -> Result<Vec<Unattributed>, Answer> {
    let after = after.map(|cursor| format!("--after-cursor={cursor}"));
    let narrowed = narrowing.words();
    let mut argv = vec![journalctl, "--boot"];
    argv.extend(after.as_deref());
    argv.extend([
        "--quiet",
        "--all",
        "--output=json",
        "--output-fields=MESSAGE,MESSAGE_ID,PRIORITY,SYSLOG_IDENTIFIER,_PID,_UID,_SYSTEMD_UNIT",
    ]);
    argv.extend(narrowed.iter().map(String::as_str));
    let text = |entry: &atomos_json::Value, name: &str| {
        entry.get(name).map_or_else(|| "-".to_owned(), message)
    };
    Ok(json_entries(&argv, patience)?
        .iter()
        .filter(|entry| {
            entry.get("_SYSTEMD_UNIT").is_none()
                && narrowing.whose.is_none_or(|whose| whose.may_be(entry))
                && wanted(entry)
        })
        .map(|entry| Unattributed {
            message: text(entry, "MESSAGE"),
            identifier: text(entry, "SYSLOG_IDENTIFIER"),
            pid: text(entry, "_PID"),
            uid: text(entry, "_UID"),
        })
        .collect())
}

/// A verb's failure, said on standard error.
#[expect(
    clippy::print_stderr,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
fn refused(verb: &str, why: &str) -> ExitCode {
    eprintln!("{verb}: {why}");
    ExitCode::FAILURE
}

#[cfg(test)]
pub(crate) mod tests {
    use std::time::Duration;

    use atomos_journal::message::keyring::{KEYRING_PERIODS, KEYRING_STOPPED};

    use super::{Line, Logged, READS, answered, read_whole};
    use crate::answer::Answer;

    /// What a claim asks of a test: `journalctl` its stand-in, a unit's user
    /// none -- `true` prints no `User=` --, and no accounts' file it reads.
    pub(crate) fn asking(journalctl: &str) -> super::Asking<'_> {
        super::Asking {
            journalctl,
            systemctl: "true",
            passwd: "/nonexistent-atomos/passwd",
        }
    }

    /// A program at `name` in a directory of its own that counts its runs in
    /// `runs` beside it and, on its `n`th, does what `script` says for `$n`.
    pub(crate) fn counting(name: &str, script: &str) -> (tempfile::TempDir, String) {
        let directory = tempfile::tempdir().expect("a directory");
        let program = directory.path().join(name);
        atomos_testkit::executable::write(
            &program,
            format!(
                "#!/bin/sh\nn=$(($(cat {runs} 2>/dev/null || echo 0) + 1))\necho $n > {runs}\n\
                 {script}\n",
                runs = directory.path().join("runs").display()
            ),
            0o755,
        );
        (directory, program.display().to_string())
    }

    /// How often the program of [`counting`] in `directory` ran.
    pub(crate) fn runs(directory: &tempfile::TempDir) -> String {
        std::fs::read_to_string(directory.path().join("runs"))
            .expect("it ran")
            .trim()
            .to_owned()
    }

    /// The bound a test's reads are given.
    fn patience() -> Duration {
        atomos_testkit::timeout::Timeout::Start.duration()
    }

    #[test]
    fn a_journal_read_that_left_a_file_out_is_read_again_and_its_second_answer_taken() {
        // The first read meets a file rotated under it; the second reads it
        // whole.
        let (directory, journalctl) = counting(
            "journalctl",
            "if [ $n = 1 ]; then echo 'Journal file /run/log/journal/x/system.journal is \
             truncated, ignoring file.' >&2; else echo 'iommu: DMA domain TLB invalidation \
             policy: strict mode'; fi",
        );
        let ran =
            read_whole(&[&journalctl, "--dmesg"], patience(), Duration::ZERO).expect("it ran");
        assert_eq!(runs(&directory), "2");
        assert!(ran.worked && ran.whole);
        assert_eq!(
            ran.printed,
            "iommu: DMA domain TLB invalidation policy: strict mode\n"
        );
        assert!(!ran.said.contains("ignoring file"), "{}", ran.said);
    }

    #[test]
    fn a_journal_read_that_leaves_a_file_out_every_time_is_asked_three_times_and_says_so() {
        let (directory, journalctl) = counting(
            "journalctl",
            "echo 'Journal file /run/log/journal/x/system.journal corrupted, ignoring file.' >&2",
        );
        let ran = read_whole(&[&journalctl], patience(), Duration::ZERO).expect("it ran");
        assert_eq!(runs(&directory), READS.to_string());
        assert!(!ran.whole);
        assert_eq!(ran.printed, "");
        assert!(
            ran.said.contains("corrupted, ignoring file."),
            "{}",
            ran.said
        );
    }

    #[test]
    fn a_read_is_asked_once_where_it_is_whole_no_journal_or_prints_the_words_itself() {
        // journalctl that read every file; another program saying journalctl's
        // words; journalctl printing them as a line of the journal -- each is
        // asked once, and whole.
        for (name, script) in [
            ("journalctl", "echo 'a line'"),
            (
                "sh",
                "echo 'Journal file x is truncated, ignoring file.' >&2",
            ),
            (
                "journalctl",
                "echo 'Journal file x is truncated, ignoring file.'",
            ),
        ] {
            let (directory, program) = counting(name, script);
            let ran = read_whole(&[&program], patience(), Duration::ZERO).expect("it ran");
            assert_eq!(runs(&directory), "1", "{name}: {script}");
            assert!(ran.worked && ran.whole, "{name}: {script}");
        }
    }

    /// A stand-in of journald and its `journalctl` in a directory of its
    /// own: `pending` holds what programs wrote and journald has not
    /// stored yet, `stored` what it has; `--sync` stores what is pending,
    /// as journald does before it answers, and a read prints what is
    /// stored. `sync` is what `--sync` does instead where it is given.
    fn journald(stored: &str, pending: &str, sync: Option<&str>) -> (tempfile::TempDir, String) {
        let (directory, journalctl) = counting(
            "journalctl",
            &format!(
                "cd \"$(dirname \"$0\")\"\ncase \"$1\" in --sync) {}; exit 0;; esac\ncat stored",
                sync.unwrap_or("cat pending >> stored; : > pending")
            ),
        );
        std::fs::write(directory.path().join("stored"), stored).expect("written");
        std::fs::write(directory.path().join("pending"), pending).expect("written");
        (directory, journalctl)
    }

    /// Requirement: the journal is read by what was written before it is
    /// asked (the hardwaresaid brief; the effect stage's failure of
    /// a9472066df). Technique: state transition -- a line written and not
    /// yet stored. Oracle: journalctl(1), `--sync`: it returns once every
    /// message written before it is stored. A read alone misses the late
    /// line, which a synchronised read holds.
    #[test]
    fn a_line_journald_has_not_stored_yet_is_read_once_it_is_synchronised() {
        let (_directory, journalctl) = journald("early\n", "late\n", None);
        let alone =
            read_whole(&[&journalctl, "--boot"], patience(), Duration::ZERO).expect("it ran");
        assert_eq!(
            alone.printed, "early\n",
            "a read alone: the late line not in"
        );
        assert_eq!(
            super::read_synchronised(&journalctl, &["--boot"], patience()),
            Ok("early\nlate\n".to_owned())
        );
    }

    /// Requirement: a person's read is of what journald has stored, asking
    /// no synchronisation journald refuses them (`journal:read_by_whom`,
    /// train K's QEMU tests, 2026-12-26). Technique: equivalence partitions
    /// -- a reader journald synchronises for, and one it does not. Oracle:
    /// systemd-journald.service(8), its Varlink socket root's: a stand-in
    /// whose `--sync` fails as journald's does for a person.
    #[test]
    fn a_person_s_read_is_of_what_journald_stored_and_asks_no_synchronisation() {
        let (directory, journalctl) = journald(
            "early\n",
            "late\n",
            Some("echo 'Failed to connect to Varlink socket: Permission denied' >&2; exit 1"),
        );
        let ran = super::ran_read(&journalctl, &["--boot"], patience(), false).expect("read");
        assert_eq!(runs(&directory), "1", "one read, no --sync");
        assert!(ran.worked && ran.whole);
        assert_eq!(ran.printed, "early\n");
        let why = super::ran_read(&journalctl, &["--boot"], patience(), true)
            .expect_err("not synchronised");
        assert!(why.ends_with("Permission denied"), "{why}");
        assert_eq!(
            super::may_synchronise(),
            atomos_syscall::process::geteuid().is_root()
        );
    }

    /// Requirement: a synchronisation that does not end is bounded, and
    /// said. Technique: boundary -- a `--sync` that never returns, given no
    /// time at all. Oracle: the patience given.
    #[test]
    fn a_synchronisation_that_never_ends_is_given_up_after_its_patience_and_said() {
        let (_directory, journalctl) = journald("early\n", "late\n", Some("exec sleep 60"));
        let started = std::time::Instant::now();
        let why = super::read_synchronised(&journalctl, &["--boot"], Duration::ZERO)
            .expect_err("never synchronised");
        assert!(
            started.elapsed() < atomos_testkit::timeout::Timeout::Answer.duration(),
            "{:?}",
            started.elapsed()
        );
        assert!(
            why.ends_with("journalctl --sync did not answer within 0 seconds"),
            "{why}"
        );
    }

    /// Requirement: a synchronised read that cannot be relied on says
    /// why. Technique: equivalence partitions -- the synchronisation
    /// failed, the read failed, the read left a file out each time.
    /// Oracle: journalctl's exit status and its complaints.
    #[test]
    fn a_synchronised_read_that_shows_nothing_to_rely_on_says_which_step_failed() {
        let (_directory, unsynchronised) =
            journald("", "", Some("echo 'Failed to connect' >&2; exit 1"));
        let why = super::read_synchronised(&unsynchronised, &["--boot"], patience())
            .expect_err("not synchronised");
        assert!(
            why.contains("journalctl --sync exited with exit status: 1, so")
                && why.ends_with(": Failed to connect"),
            "{why}"
        );
        let (_directory, failing) = counting(
            "journalctl",
            "[ \"$1\" = --sync ] && exit 0; echo 'no such boot' >&2; exit 1",
        );
        let why = super::read_synchronised(&failing, &["--boot"], patience())
            .expect_err("a read that failed");
        assert!(
            why.ends_with("journalctl --boot exited with exit status: 1: no such boot"),
            "{why}"
        );
        let (_directory, skipping) = counting(
            "journalctl",
            "[ \"$1\" = --sync ] && exit 0; echo 'Journal file x corrupted, ignoring file.' >&2",
        );
        let why = super::read_synchronised(&skipping, &["--boot"], patience())
            .expect_err("an incomplete read");
        assert!(
            why.contains(
                "journalctl --boot left a journal file out in each of its 3 reads, so what it did \
                 not print says nothing: Journal file x corrupted"
            ),
            "{why}"
        );
    }

    #[test]
    fn a_line_is_one_that_holds_every_part_or_is_the_line_whole() {
        let holding = Line::Holding(vec!["feodo: ".to_owned(), "is kept, 1 entries".to_owned()]);
        assert!(holding.is("feodo: unreached; the version fetched 0 hours ago is kept, 1 entries"));
        assert!(!holding.is("drop: unreached; the version fetched 0 hours ago is kept, 1 entries"));
        let being = Line::Being("kept 1234".to_owned());
        assert!(being.is("kept 1234"));
        assert!(!being.is("kept 12345"));
        assert!(!being.is(" kept 1234"));
    }

    #[test]
    fn a_line_said_late_is_found_by_reading_again_and_one_never_said_is_said_missing() {
        // journald has the line only from the third read on.
        let (directory, journalctl) = counting(
            "journalctl",
            "[ $n -ge 3 ] && echo 'rpz: applied [feodo] 192.0.2.7/32 rpz-nxdomain'; true",
        );
        let line = Line::Holding(vec!["rpz: applied [feodo] 192.0.2.7/32".to_owned()]);
        let within = atomos_testkit::timeout::Timeout::Answer.duration();
        super::says(&journalctl, &["--boot"], &line, within, patience()).expect("said in time");
        assert_eq!(runs(&directory), "3");

        let (_directory, silent) = counting("journalctl", "echo 'another line'");
        // Read once, and said missing at once.
        let short = Duration::ZERO;
        let why = super::says(&silent, &["--boot"], &line, short, patience())
            .expect_err("a line never said");
        assert!(why.contains("printed no line holding"), "{why}");
        assert!(
            why.contains("it read the journal whole: another line"),
            "{why}"
        );

        let (_directory, skipping) = counting(
            "journalctl",
            "echo 'Journal file x is truncated, ignoring file.' >&2",
        );
        let why = super::says(&skipping, &["--boot"], &line, short, patience())
            .expect_err("a line never read");
        assert!(
            why.contains("it left a journal file out in each of its 3 reads"),
            "{why}"
        );

        let (_directory, failing) = counting("journalctl", "echo 'no such unit' >&2; exit 1");
        let why = super::says(&failing, &["--boot"], &line, short, patience())
            .expect_err("a read that failed");
        assert!(
            why.contains("it exited with exit status: 1: no such unit"),
            "{why}"
        );
    }

    #[test]
    fn the_cursor_is_the_last_entry_s_and_none_where_the_read_was_not_whole_or_said_none() {
        let (_directory, journalctl) =
            counting("journalctl", "echo 'a line'; echo '-- cursor: s=1;i=2'");
        assert_eq!(
            super::cursor(&journalctl, patience()),
            Ok("s=1;i=2".to_owned())
        );
        let (_directory, none) = counting("journalctl", "echo 'a line'");
        let why = super::cursor(&none, patience()).expect_err("no cursor");
        assert!(why.contains("said no cursor"), "{why}");
        let (_directory, skipping) = counting(
            "journalctl",
            "echo '-- cursor: s=1'; echo 'Journal file x corrupted, ignoring file.' >&2",
        );
        let why = super::cursor(&skipping, patience()).expect_err("an incomplete read");
        assert!(
            why.contains("left a journal file out in each of its 3 reads"),
            "{why}"
        );
    }

    /// `journal-says`'s words, as a script writes them.
    fn asked(words: &[&str]) -> Result<super::SaysAsked, String> {
        super::says_asked(
            &words
                .iter()
                .map(|word| (*word).to_owned())
                .collect::<Vec<_>>(),
        )
    }

    #[test]
    fn journal_says_reads_its_line_its_time_and_journalctl_s_arguments() {
        assert_eq!(
            asked(&[
                "--within",
                "30",
                "--contains",
                "rpz: applied",
                "--contains",
                "nxdomain",
                "--",
                "--boot",
                "--unit=unbound.service",
            ])
            .map(|asked| (asked.within.as_secs(), asked.line, asked.arguments)),
            Ok((
                30,
                Line::Holding(vec!["rpz: applied".to_owned(), "nxdomain".to_owned()]),
                vec!["--boot".to_owned(), "--unit=unbound.service".to_owned()],
            ))
        );
        assert_eq!(
            asked(&["--line", "--", "--", "--boot"]).map(|asked| asked.line),
            Ok(Line::Being("--".to_owned()))
        );
        assert_eq!(
            asked(&["--line", "kept 1", "--", "--boot"]).map(|asked| asked.line),
            Ok(Line::Being("kept 1".to_owned()))
        );
        for (words, refusal) in [
            (
                &["--contains", "x", "--boot"][..],
                "--boot with nothing after it",
            ),
            (&["--contains", "x", "--boot", "-o"], "no -- before"),
            (&["--", "--boot"], "one --line, or --contains"),
            (
                &["--line", "a", "--contains", "b", "--"],
                "one --line, or --contains",
            ),
            (
                &["--line", "a", "--line", "b", "--"],
                "one --line, or --contains",
            ),
            (
                &["--within", "half", "--line", "a", "--"],
                "not a number of seconds",
            ),
            (&["--within"], "--within with nothing after it"),
            (
                &["--within", "86401", "--line", "a", "--"],
                "not a number of seconds up to 86400",
            ),
            (&["--within", "--"], "no -- before"),
            (&["--line"], "--line with nothing after it"),
            (&["--grep", "a", "--"], "is not an option"),
        ] {
            let why = asked(words).expect_err("refused");
            assert!(why.contains(refusal), "{words:?}: {why}");
        }
    }

    /// Three lines of a unit's journal as `journalctl --output=json` writes
    /// them (journalctl(1), "json"): the oracle of the reading is that
    /// format, written here as journald 257 writes such entries.
    const ENTRIES: &str = r#"{"__CURSOR":"s=1","PRIORITY":"6","MESSAGE":"readings: started on 0.0.0.0:8080","SYSLOG_IDENTIFIER":"readings","_PID":"12","_SYSTEMD_UNIT":"readings.service"}
{"__CURSOR":"s=2","PRIORITY":"4","MESSAGE":"readings: calibration is old","MESSAGE_ID":"39f53479d3a045ac8e11786248231fbf"}
{"__CURSOR":"s=3","PRIORITY":"3","MESSAGE":[114,101,97,100,105,110,103,115,58,32,255,32,102,97,105,108,101,100]}
"#;

    /// Lines journald gave no unit, as `journalctl --output=json` writes
    /// them with the fields the read asks: one whose sender ended before
    /// journald read it -- `SYSLOG_IDENTIFIER` and `_PID` its own, no
    /// `_SYSTEMD_UNIT` -- and one of a unit, which the read leaves out.
    const UNATTRIBUTED: &str = r#"{"__CURSOR":"s=7","PRIORITY":"3","MESSAGE":"readings: the sensor is gone","SYSLOG_IDENTIFIER":"readings","_PID":"4242"}
{"__CURSOR":"s=8","PRIORITY":"2","MESSAGE":"other: failed","SYSLOG_IDENTIFIER":"other","_PID":"77","_SYSTEMD_UNIT":"other.service"}
"#;

    /// A `journalctl` that writes down each call's words, in `calls` beside
    /// it, and answers as journald would: `--sync` as `sync` says, a read
    /// of the transports from a process with `unattributed`, and any other
    /// read with `unit`.
    fn journal_of(unit: &str, unattributed: &str, sync: &str) -> (tempfile::TempDir, String) {
        counting(
            "journalctl",
            &format!(
                "echo \"$*\" >> \"$(dirname \"$0\")/calls\"\n\
                 case \"$*\" in\n\
                 --sync) {sync};;\n\
                 *_TRANSPORT=*) cat <<'EOF'\n{unattributed}EOF\n;;\n\
                 *) cat <<'EOF'\n{unit}EOF\n;;\n\
                 esac"
            ),
        )
    }

    /// The words of each call the `journalctl` of [`journal_of`] in
    /// `directory` was asked, in order.
    fn calls(directory: &tempfile::TempDir) -> Vec<String> {
        std::fs::read_to_string(directory.path().join("calls"))
            .expect("it was asked")
            .lines()
            .map(str::to_owned)
            .collect()
    }

    /// What a journal claim with these fields answers of [`ENTRIES`], read
    /// by a `journalctl` that prints them, turned round where not `logged`.
    fn of_entries(fields: &[&str], logged: bool) -> Answer {
        let (_directory, journalctl) = journal_of(ENTRIES, "", "true");
        answered(
            asking(&journalctl),
            &Logged::of(fields).expect("a claim's fields"),
            (logged, super::Since::Boot),
        )
    }

    /// Requirement M3.150 (`journal`), equivalence partitions of each field
    /// and the severity at each level's boundary: a line at the severity
    /// asked or more severe is one, a less severe one is not; the
    /// identifier matches its field, never the text; a text is looked for in
    /// a message, one of bytes that are no UTF-8 too.
    #[test]
    fn a_unit_s_line_is_found_by_its_severity_identifier_and_text() {
        let holds = |fields: &[&str]| matches!(of_entries(fields, true), Answer::Ok(_));
        assert!(holds(&["readings.service", "err", "-"]), "the line at err");
        assert!(
            holds(&["readings.service", "warning", "-"]),
            "err is more severe"
        );
        assert!(!holds(&["readings.service", "crit", "-"]), "none at crit");
        assert!(holds(&[
            "readings.service",
            "-",
            "39f53479d3a045ac8e11786248231fbf"
        ]));
        assert!(!holds(&[
            "readings.service",
            "-",
            "00000000000000000000000000000000"
        ]));
        assert!(holds(&["readings.service", "-", "-", "started on"]));
        assert!(
            holds(&["readings.service", "err", "-", "failed"]),
            "bytes as text"
        );
        assert!(
            !holds(&["readings.service", "err", "-", "started on"]),
            "one line, both"
        );
        assert!(holds(&[
            "readings.service",
            "warning",
            "39f53479d3a045ac8e11786248231fbf",
            "calibration"
        ]));
    }

    /// Requirement (decision 0256 as amended 2026-12-27, the coordinator's
    /// ruling on the kept stream): a claim of a message of atomos's
    /// catalogue finds its instance in either form -- its `MESSAGE_ID`, or
    /// the name a program of atomos's wrote at the head of its text on its
    /// stream -- and a foreign program's bracketed text is none; the text
    /// asked is looked for beside the name, never in it. Technique:
    /// partition of the form (field, text) by the sayer (its own program, a
    /// foreign one). Oracle: the catalogue, through `atomos_journal::identity`.
    #[test]
    fn a_message_of_the_catalogue_is_found_by_its_field_or_by_its_own_program_s_text() {
        let periods = KEYRING_PERIODS.id();
        let id = periods.as_str();
        let by_text = "{\"__CURSOR\":\"s=1\",\"PRIORITY\":\"6\",\"MESSAGE\":\"[keyring-periods] \
                       the keyring keeps the long run's short periods\",\
                       \"SYSLOG_IDENTIFIER\":\"atomos-keyring\",\"_PID\":\"9\",\
                       \"_SYSTEMD_UNIT\":\"atomos-keyring.service\"}\n";
        let by_field = format!(
            "{{\"__CURSOR\":\"s=1\",\"PRIORITY\":\"6\",\"MESSAGE\":\"the keyring keeps the long \
             run's short periods\",\"MESSAGE_ID\":\"{id}\",\"SYSLOG_IDENTIFIER\":\
             \"atomos-keyring\",\"_PID\":\"9\",\"_SYSTEMD_UNIT\":\"atomos-keyring.service\"}}\n"
        );
        let foreign = "{\"__CURSOR\":\"s=1\",\"PRIORITY\":\"6\",\"MESSAGE\":\"[keyring-periods] \
                       the keyring keeps the long run's short periods\",\
                       \"SYSLOG_IDENTIFIER\":\"readings\",\"_PID\":\"9\",\
                       \"_SYSTEMD_UNIT\":\"atomos-keyring.service\"}\n";
        let answer = |entries: &str, fields: &[&str]| {
            let (_directory, journalctl) = journal_of(entries, "", "true");
            answered(
                asking(&journalctl),
                &Logged::of(fields).expect("a claim's fields"),
                (true, super::Since::Boot),
            )
        };
        let holds =
            |entries: &str, fields: &[&str]| matches!(answer(entries, fields), Answer::Ok(_));
        let unit = "atomos-keyring.service";
        for entries in [by_text, by_field.as_str()] {
            assert!(holds(entries, &[unit, "info", id]), "{entries}");
            assert!(
                holds(entries, &[unit, "-", id, "the long run's short periods"]),
                "{entries}"
            );
        }
        // The name is the identity, not the text.
        assert!(!holds(by_text, &[unit, "-", id, "[keyring-periods]"]));
        // Another message of the catalogue is not this one.
        assert!(!holds(by_text, &[unit, "-", KEYRING_STOPPED.id().as_str()]));
        // A foreign program's bracketed text is its own words.
        let Answer::Failed(why) = answer(foreign, &[unit, "-", id]) else {
            panic!("a foreign program's text taken for the keyring's message");
        };
        assert!(
            why.contains(&format!("of the message keyring-periods ({id})")),
            "{why}"
        );
    }

    /// Equivalence partition of the turned round claim and the oracle of
    /// what a failure says: no such line holds; one there fails, quoting
    /// it; a line asked for and not there fails, saying what was asked and
    /// how many lines were read.
    #[test]
    fn turned_round_no_such_line_holds_and_each_failure_says_what_it_found() {
        assert_eq!(
            of_entries(&["readings.service", "crit", "-"], false),
            Answer::Ok(crate::answer::value(
                "no line at crit or more severe of 3 lines"
            ))
        );
        assert_eq!(
            of_entries(&["readings.service", "err", "-"], false),
            Answer::Failed(
                "readings.service logged a line at err or more severe: readings: \u{fffd} failed"
                    .to_owned()
            )
        );
        assert_eq!(
            of_entries(&["readings.service", "crit", "-", "x"], true),
            Answer::Failed(
                "readings.service logged no line at crit or more severe, holding \"x\" since \
                 the machine started, of 3 line(s)"
                    .to_owned()
            )
        );
    }

    /// Equivalence partition of a read that is no evidence either way: a
    /// journalctl that fails, one that left a file out in every read, and
    /// one that writes what is no JSON each fail the claim, asked or
    /// turned round.
    #[test]
    fn a_read_that_shows_nothing_fails_the_claim_either_way() {
        for (script, said) in [
            ("echo broken >&2; exit 1", "exited with exit status: 1"),
            (
                "echo 'Journal file /x is truncated, ignoring file.' >&2",
                "left a journal file out in each of its 3 reads",
            ),
            ("echo 'not json'", "wrote a line that is no JSON"),
        ] {
            // journald's queue written, as `--sync` says; the read after
            // it what fails.
            let (_directory, journalctl) = counting(
                "journalctl",
                &format!("case \"$*\" in --sync) ;; *) {script};; esac"),
            );
            for logged in [true, false] {
                let answer = answered(
                    asking(&journalctl),
                    &Logged::of(&["u.service", "err", "-"]).expect("fields"),
                    (logged, super::Since::Boot),
                );
                // A line that is no JSON is said by its kind, never
                // quoted: it may be anything a program wrote (C-SECRET-1).
                assert!(
                    matches!(&answer, Answer::Failed(why)
                        if why.contains(said) && !why.contains("not json")
                            && !why.contains("at line")),
                    "{script}: {answer:?}"
                );
            }
        }
    }

    /// What a claim says of the unit-less line of [`UNATTRIBUTED`] that it
    /// met, beside the unit's own lines it read.
    const LOST: &str = "1 such line(s) came with no unit, from a process that ended before \
                        journald read the line (journald reads a line's unit from its sender's \
                        /proc, decision 0256 \u{a7}1), so the journal cannot say whether the unit \
                        said it: \"readings: the sensor is gone\" said as readings by process \
                        4242 of user -, its unit not known. A program that ends says its lines \
                        on its standard output or error, whose unit journald knows as the stream \
                        opens";

    /// Decision 0256 §1's lost unit, equivalence partitions of what the
    /// journal holds where the unit's own lines hold no such line: a line
    /// of no unit that would be it fails the claim either way -- a
    /// `journal-not` that held over it would hold over the very line it
    /// denies --, saying whose it may be and the way out; one of another
    /// unit changes nothing. The oracle of the order: journald's queue
    /// written first, then the unit's lines read, then the lines of none --
    /// for a `journal-not` with a text every one, for a `journal` those of
    /// the unit's names, processes and users, its user asked of systemd.
    #[test]
    fn a_line_that_lost_its_unit_is_no_proof_that_the_unit_said_none() {
        let (directory, journalctl) = journal_of(ENTRIES, UNATTRIBUTED, "true");
        let asked = Logged::of(&["readings.service", "-", "-", "sensor is gone"]).expect("fields");
        for logged in [false, true] {
            assert_eq!(
                answered(asking(&journalctl), &asked, (logged, super::Since::Boot)),
                Answer::Failed(format!(
                    "readings.service logged no line holding \"sensor is gone\" under its unit \
                     since the machine started, of 3 line(s); {LOST}"
                )),
                "logged: {logged}"
            );
        }
        let fields =
            "--output-fields=MESSAGE,MESSAGE_ID,PRIORITY,SYSLOG_IDENTIFIER,_PID,_UID,_SYSTEMD_UNIT";
        assert_eq!(
            calls(&directory)[..6],
            [
                "--sync".to_owned(),
                format!("--boot --quiet --all --output=json {fields} --unit=readings.service"),
                format!(
                    "--boot --quiet --all --output=json {fields} --case-sensitive=true \
                     --grep=\\Qsensor is gone\\E _TRANSPORT=journal _TRANSPORT=syslog \
                     _TRANSPORT=stdout"
                ),
                "--sync".to_owned(),
                format!("--boot --quiet --all --output=json {fields} --unit=readings.service"),
                format!(
                    "--boot --quiet --all --output=json {fields} --case-sensitive=true \
                     --grep=\\Qsensor is gone\\E _TRANSPORT=journal _TRANSPORT=syslog \
                     _TRANSPORT=stdout SYSLOG_IDENTIFIER=readings + _TRANSPORT=journal \
                     _TRANSPORT=syslog _TRANSPORT=stdout _PID=12"
                ),
            ]
        );
        // `other.service`'s line at crit is its unit's: none of no unit is.
        let crit = Logged::of(&["readings.service", "crit", "-"]).expect("fields");
        assert_eq!(
            answered(asking(&journalctl), &crit, (false, super::Since::Boot)),
            Answer::Ok(crate::answer::value(
                "no line at crit or more severe of 3 lines"
            ))
        );
        // A line of the unit's own is the answer, whatever else came.
        let gone = Logged::of(&["readings.service", "err", "-"]).expect("fields");
        assert_eq!(
            answered(asking(&journalctl), &gone, (true, super::Since::Boot)),
            Answer::Ok(crate::answer::content("readings: \u{fffd} failed"))
        );
    }

    /// The unit's lines of [`ENTRIES`] as `journalctl --unit` shows them,
    /// with systemd's own line about the unit, under `init.scope`.
    const WITH_SYSTEMD_S: &str = r#"{"__CURSOR":"s=1","PRIORITY":"6","MESSAGE":"readings: started on 0.0.0.0:8080","SYSLOG_IDENTIFIER":"readings","_PID":"12","_SYSTEMD_UNIT":"readings.service"}
{"__CURSOR":"s=2","PRIORITY":"6","MESSAGE":"Started readings.service.","SYSLOG_IDENTIFIER":"systemd","_PID":"1","_SYSTEMD_UNIT":"init.scope"}
"#;

    /// Lines of no unit, one of each kind [`Whose`] tells apart: another
    /// program's name said by a process the unit's lines never named --
    /// one a program known to end in `ssh.service` says under; systemd's,
    /// whose line about the unit is no line of the unit's; the same text
    /// under a name the unit's lines were said under; and under another
    /// name by a process that said one of the unit's lines.
    const OF_WHOM: &str = r#"{"__CURSOR":"s=9","PRIORITY":"3","MESSAGE":"session closed","SYSLOG_IDENTIFIER":"sshd-session","_PID":"5"}
{"__CURSOR":"s=10","PRIORITY":"3","MESSAGE":"reload failed","SYSLOG_IDENTIFIER":"systemd","_PID":"1"}
{"__CURSOR":"s=11","PRIORITY":"3","MESSAGE":"lease lost","SYSLOG_IDENTIFIER":"readings","_PID":"6"}
{"__CURSOR":"s=12","PRIORITY":"3","MESSAGE":"probe failed","SYSLOG_IDENTIFIER":"probe","_PID":"12"}
"#;

    /// Equivalence partitions of whose a line of no unit may be, for a
    /// claim that the unit said a line: one said under another program's
    /// name by a process none of the unit's own lines came from weighs
    /// nothing -- the claim fails as the unit's lines alone say --,
    /// systemd's too, whose line about the unit `--unit` shows; one under a
    /// name the unit's lines were said under, or the unit's own name, or
    /// the name of a program known to end in it, or by a process of the
    /// unit's lines, fails the claim, naming it. And for a `journal-not`
    /// with a text, every line weighs. Boundary of the unit's name: its
    /// type, and an instance's instance, are left off.
    #[test]
    fn a_line_of_no_unit_weighs_only_where_its_name_or_process_is_the_unit_s() {
        let (_directory, journalctl) = journal_of(WITH_SYSTEMD_S, OF_WHOM, "true");
        let answer = |unit: &str, text: &str, logged: bool| {
            answered(
                asking(&journalctl),
                &Logged::of(&[unit, "err", "-", text]).expect("fields"),
                (logged, super::Since::Boot),
            )
        };
        let lost = |answer: Answer| matches!(answer, Answer::Failed(why) if why.contains("1 such line(s) came with no unit"));
        for text in ["session closed", "reload failed"] {
            assert_eq!(
                answer("readings.service", text, true),
                Answer::Failed(format!(
                    "readings.service logged no line at err or more severe, holding {text:?} \
                     since the machine started, of 2 line(s)"
                ))
            );
            // Denied, the line weighs whoever said it.
            assert!(lost(answer("readings.service", text, false)), "{text}");
        }
        for (unit, text) in [
            ("readings.service", "lease lost"),
            ("readings.service", "probe failed"),
            ("ssh.service", "session closed"),
            ("ssh", "session closed"),
        ] {
            for logged in [false, true] {
                assert!(
                    lost(answer(unit, text, logged)),
                    "{unit} {text}, logged: {logged}"
                );
            }
        }
        let whose = |unit: &str| super::Whose::of(unit, &[], None).identifiers;
        assert_eq!(
            whose("sshd-session@1.service"),
            ["sshd-session", "sshd-session@1"].map(str::to_owned).into()
        );
        assert_eq!(
            whose("readings.service"),
            ["readings"].map(str::to_owned).into()
        );
        assert_eq!(whose("readings"), ["readings"].map(str::to_owned).into());
        assert_eq!(
            whose("ssh.service"),
            ["ssh", "sshd-session"].map(str::to_owned).into()
        );
    }

    /// Lines of no unit at `err`: another program's, of root's, and one of
    /// the user numbered 1001, under a name and by a process the unit's
    /// lines never carried.
    const OF_A_USER: &str = r#"{"__CURSOR":"s=9","PRIORITY":"3","MESSAGE":"session closed","SYSLOG_IDENTIFIER":"sshd-session","_PID":"5","_UID":"0"}
{"__CURSOR":"s=13","PRIORITY":"3","MESSAGE":"upload failed","SYSLOG_IDENTIFIER":"checker","_PID":"99","_UID":"1001"}
"#;

    /// Review 2's first finding (the coordinator's ruling (b)): a line of
    /// no unit is the unit's where it came from the unit's own user, its
    /// `User=` as systemd holds it, numbered by the accounts -- a script's
    /// `logger -t checker`, which ends at once, said as no name of the
    /// unit's. Equivalence partitions of the user: the unit's, root's, one
    /// the accounts do not hold, none; and a unit's user systemd cannot be
    /// asked for fails the claim, saying so.
    #[test]
    fn a_line_of_no_unit_from_the_unit_s_own_user_is_weighed_as_the_unit_s() {
        let (directory, journalctl) = journal_of(WITH_SYSTEMD_S, OF_A_USER, "true");
        let passwd = directory.path().join("passwd");
        std::fs::write(
            &passwd,
            "root:x:0:0:root:/root:/bin/sh\nreadings:x:1001:1001::/:/usr/sbin/nologin\n",
        )
        .expect("the accounts written");
        let passwd = passwd.to_str().expect("a path of text");
        let severe = Logged::of(&["readings.service", "err", "-"]).expect("fields");
        let user = |name: &str| {
            let (stand_in, systemctl) = counting(
                "systemctl",
                &format!("echo \"$*\" > \"$(dirname \"$0\")/asked\"; echo {name}"),
            );
            let answer = answered(
                super::Asking {
                    journalctl: &journalctl,
                    systemctl: &systemctl,
                    passwd,
                },
                &severe,
                (false, super::Since::Boot),
            );
            let asked = std::fs::read_to_string(stand_in.path().join("asked")).expect("asked");
            (answer, asked)
        };
        let (answer, asked) = user("readings");
        assert!(
            matches!(&answer, Answer::Failed(why) if why.contains(
                "1 such line(s) came with no unit, from a process that ended before journald read \
                 the line"
            ) && why.contains("\"upload failed\" said as checker by process 99 of user 1001, \
                 its unit not known")),
            "{answer:?}"
        );
        assert_eq!(asked, "show readings.service --property=User --value\n");
        for name in ["root", "nobody-here", ""] {
            assert_eq!(
                user(name).0,
                Answer::Ok(crate::answer::value(
                    "no line at err or more severe of 2 lines"
                )),
                "{name:?}"
            );
        }
        // The user named, the accounts unread: not known, said.
        let (_named, naming) = counting("systemctl", "echo readings");
        let answer = answered(
            super::Asking {
                journalctl: &journalctl,
                systemctl: &naming,
                passwd: "/nonexistent-atomos/passwd",
            },
            &severe,
            (false, super::Since::Boot),
        );
        assert!(
            matches!(&answer, Answer::Failed(why) if why.contains(
                "/nonexistent-atomos/passwd could not be read for the number of the unit's user \
                 readings: "
            )),
            "{answer:?}"
        );
        let (_stand_in, failing) =
            counting("systemctl", "echo 'Failed to connect to bus' >&2; exit 1");
        let answer = answered(
            super::Asking {
                journalctl: &journalctl,
                systemctl: &failing,
                passwd,
            },
            &severe,
            (false, super::Since::Boot),
        );
        assert!(
            matches!(&answer, Answer::Failed(why) if why.contains(
                "--property=User --value exited with exit status: 1, so the unit's user is not \
                 known: Failed to connect to bus"
            )),
            "{answer:?}"
        );
    }

    /// journalctl's word that `--grep` matched nothing (systemd 257.13,
    /// journalctl-show.c:492-497): exit status 1, silent -- no line, read
    /// whole. Equivalence partitions: the same without `--grep`, and with
    /// a complaint, are failures still.
    #[test]
    fn a_grep_that_matched_nothing_is_a_read_of_no_line() {
        let (_directory, silent) = counting("journalctl", "exit 1");
        assert_eq!(
            super::json_entries(&[&silent, "--grep=\\Qx\\E"], patience()),
            Ok(Vec::new())
        );
        assert!(super::json_entries(&[&silent, "--boot"], patience()).is_err());
        let (_directory, failing) =
            counting("journalctl", "echo 'Failed to compile pattern' >&2; exit 1");
        assert!(super::json_entries(&[&failing, "--grep=\\Qx\\E"], patience()).is_err());
    }

    /// Requirement: M3.226 -- a read of the journal that does not end
    /// within its patience leaves a journal claim with no answer, never
    /// with another one. Technique: error guessing, a `journalctl` that
    /// never ends, asked to write journald's queue and to read. Oracle: the
    /// failed answer's kind, and what it says it waited for.
    #[test]
    fn a_journal_read_that_does_not_end_in_time_is_no_answer() {
        let (_directory, journalctl) = counting("journalctl", "exec sleep 30");
        // Given no time at all: what never ends is given up on at once.
        let within = Duration::ZERO;
        let Err(Answer::Silent(why)) = super::synced(&journalctl, within) else {
            panic!("a sync that never ended was answered");
        };
        assert!(
            why.ends_with("--sync did not answer within 0 seconds"),
            "{why}"
        );
        let Err(Answer::Silent(why)) = super::json_entries(&[&journalctl, "--boot"], within) else {
            panic!("a read that never ended was answered");
        };
        assert!(
            why.ends_with("--boot did not answer within 0 seconds"),
            "{why}"
        );
    }

    /// The narrowing's words, the oracle journalctl(1)'s matches: fields of
    /// one name or'ed, of two and'ed, `+` between groups; `--priority=N`
    /// the level and all more severe. Equivalence partitions: every line,
    /// with a `MESSAGE_ID`, at a severity; the unit's names, processes and
    /// users, a field with no value left out.
    #[test]
    fn the_lines_of_no_unit_are_narrowed_by_journalctl_itself() {
        let transports = "_TRANSPORT=journal _TRANSPORT=syslog _TRANSPORT=stdout";
        let words = |narrowing: super::Narrowing<'_>| narrowing.words().join(" ");
        assert_eq!(
            words(super::Narrowing {
                whose: None,
                severity: None,
                message_id: None,
                text: None,
            }),
            transports
        );
        assert_eq!(
            words(super::Narrowing {
                whose: None,
                severity: Some(atomos_journal::Priority::Error),
                message_id: Some("39f53479d3a045ac8e11786248231fbf"),
                text: None,
            }),
            format!("--priority=3 {transports} MESSAGE_ID=39f53479d3a045ac8e11786248231fbf")
        );
        let entries: Vec<atomos_json::Value> = WITH_SYSTEMD_S
            .lines()
            .map(|line| atomos_json::from_str(line).expect("JSON"))
            .collect();
        let whose = super::Whose::of("readings.service", &entries, Some(1001));
        assert_eq!(
            words(super::Narrowing {
                whose: Some(&whose),
                severity: None,
                message_id: None,
                text: None,
            }),
            format!(
                "{transports} SYSLOG_IDENTIFIER=readings + {transports} _PID=12 + {transports} \
                 _UID=1001"
            )
        );
        assert_eq!(
            words(super::Narrowing {
                whose: None,
                severity: None,
                message_id: None,
                text: Some(r"a.b \E(c"),
            }),
            format!(r"--case-sensitive=true --grep=\Qa.b \E\\E\Q(c\E {transports}")
        );
        let root_s = super::Whose::of("readings.service", &[], Some(0));
        assert_eq!(
            words(super::Narrowing {
                whose: Some(&root_s),
                severity: None,
                message_id: None,
                text: None,
            }),
            format!("{transports} SYSLOG_IDENTIFIER=readings")
        );
    }

    /// Equivalence partition of the reads a claim cannot be judged without:
    /// journald's queue not written, and the lines of no unit not read --
    /// each fails the claim either way, saying why.
    #[test]
    fn a_claim_is_judged_only_once_journald_wrote_its_queue_and_every_line_was_read() {
        let (_directory, journalctl) =
            journal_of(ENTRIES, "", "echo 'Failed to connect' >&2; exit 1");
        let asked = Logged::of(&["readings.service", "crit", "-"]).expect("fields");
        for logged in [false, true] {
            assert_eq!(
                answered(asking(&journalctl), &asked, (logged, super::Since::Boot)),
                Answer::Failed(format!(
                    "{journalctl} --sync exited with exit status: 1, so a line journald has not \
                     written yet would not be read: Failed to connect"
                ))
            );
        }
        let (_directory, journalctl) = journal_of(ENTRIES, "not json\n", "true");
        assert!(matches!(
            answered(asking(&journalctl), &asked, (false, super::Since::Boot)),
            Answer::Failed(why) if why.starts_with(
                "readings.service logged no line at crit or more severe under its unit since \
                 the machine started, of 3 line(s); the lines journald gave no unit, which may \
                 hold it, could not be read: "
            ) && why.contains("_PID=12 wrote a line that is no JSON")
                && !why.contains("not json")
        ));
    }

    /// Equivalence partition of a claim's fields, the oracle the line
    /// format of docs/boot/testd.md: three or four fields, a severity by its
    /// name; anything else is the two halves disagreeing, and said.
    #[test]
    fn a_journal_claim_s_fields_are_read_as_the_format_says() {
        assert_eq!(
            Logged::of(&["u.service", "-", "-", "x"]).map(|asked| asked.to_string()),
            Ok("holding \"x\"".to_owned())
        );
        assert!(Logged::of(&["u.service", "-"]).is_err());
        assert!(Logged::of(&["u.service", "-", "-", "x", "y"]).is_err());
        assert_eq!(
            Logged::of(&["u.service", "error", "-"]),
            Err("\"error\" is no severity".to_owned())
        );
        assert_eq!(super::about("file-equals", &[]), None);
        assert!(matches!(
            super::about("journal", &["u.service"]),
            Some(Answer::Failed(_))
        ));
    }

    /// Equivalence partition of a claim's kind, the oracle the line format
    /// of docs/boot/testd.md: `journal` asks a line, `journal-not` turns it
    /// round, each read by the `journalctl` it is given; and a `journalctl`
    /// that cannot be started is no evidence either way.
    #[test]
    fn a_journal_claim_is_asked_by_its_kind_and_turned_round_by_its_not() {
        let (_directory, journalctl) = journal_of(ENTRIES, "", "true");
        let fields = ["readings.service", "err", "-"];
        assert_eq!(
            super::about_by(asking(&journalctl), "journal", &fields, super::Since::Boot),
            Some(Answer::Ok(crate::answer::content(
                "readings: \u{fffd} failed"
            )))
        );
        assert!(matches!(
            super::about_by(asking(&journalctl), "journal-not", &fields, super::Since::Boot),
            Some(Answer::Failed(why)) if why.starts_with("readings.service logged a line at err")
        ));
        assert_eq!(
            super::about_by(asking(&journalctl), "http", &fields, super::Since::Boot),
            None
        );
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let missing = directory.path().join("journalctl");
        let missing = missing.to_str().expect("a path in UTF-8");
        for kind in ["journal", "journal-not"] {
            assert!(
                matches!(
                    super::about_by(asking(missing), kind, &fields, super::Since::Boot),
                    Some(Answer::Failed(_))
                ),
                "{kind}"
            );
        }
    }

    /// Requirement decision 0277 §3 (a step's `journal` after an act reads
    /// what the unit logged since the act): equivalence partition of the
    /// two readings, the oracle journalctl(1)'s `--after-cursor=` and
    /// `--boot`. A stand-in journalctl prints one line after the mark and
    /// another for the boot alone: marked, the first holds and the second is
    /// no line of it, said as since the act. The line after the mark is
    /// stored only once journald was asked to sync (journalctl(1),
    /// `--sync`): a marked read that did not sync first would not find it.
    #[test]
    fn a_step_s_journal_after_an_act_reads_the_unit_s_lines_since_the_mark_alone() {
        let directory = tempfile::tempdir().expect("a directory");
        let stored = directory.path().join("stored");
        let (_directory, journalctl) = counting(
            "journalctl",
            &format!(
                "case \"$*\" in \
                 --sync) touch {stored};; \
                 *_TRANSPORT=*) ;; \
                 *--after-cursor=s=7*--unit=readings.service*) [ -e {stored} ] && \
                   echo '{{\"PRIORITY\":\"6\",\"MESSAGE\":\"readings: calibrated\"}}';; \
                 *--boot*--unit=readings.service*) \
                   echo '{{\"PRIORITY\":\"6\",\"MESSAGE\":\"readings: started\"}}';; \
                 *) exit 3;; esac",
                stored = stored.display()
            ),
        );
        let marked = super::Since::Marked("s=7");
        let asked = |text: &str, since| {
            super::about_by(
                asking(&journalctl),
                "journal",
                &["readings.service", "-", "-", text],
                since,
            )
        };
        assert_eq!(
            asked("calibrated", marked),
            Some(Answer::Ok(crate::answer::content("readings: calibrated")))
        );
        assert!(matches!(
            asked("started", marked),
            Some(Answer::Failed(why))
                if why == "readings.service logged no line holding \"started\" since the act \
                           before it, of 1 line(s)"
        ));
        assert_eq!(
            asked("started", super::Since::Boot),
            Some(Answer::Ok(crate::answer::content("readings: started")))
        );
    }

    /// Requirement decision 0277 §3: error guessing, the oracle journalctl(1).
    /// A journald that would not sync is no evidence: a marked read whose
    /// sync failed fails, saying the sync, and reads nothing.
    #[test]
    fn a_step_s_journal_whose_sync_fails_fails_saying_it() {
        let (directory, journalctl) = counting(
            "journalctl",
            "case \"$*\" in --sync) echo 'no journald' >&2; exit 1;; *) exit 3;; esac",
        );
        assert!(matches!(
            super::about_by(
                asking(&journalctl),
                "journal",
                &["readings.service", "-", "-", "calibrated"],
                super::Since::Marked("s=7"),
            ),
            Some(Answer::Failed(why))
                if why.ends_with(
                    "--sync exited with exit status: 1, so a line journald has not written yet \
                     would not be read: no journald"
                )
        ));
        assert_eq!(runs(&directory), "1");
    }

    /// Decision 0256 §1's lost unit for a step's `journal` after an act,
    /// as it held for `journal-after`, which the steps replaced (decision
    /// 0277 §3): equivalence partition of where the line is. Where the
    /// unit's lines since the act's mark never hold the text, a line of no
    /// unit since the mark that does is said in the failure, as the way
    /// out -- its words, its writer's name and process, and that its unit
    /// is not known; the lines of no unit are read after the mark, never
    /// since the boot, so that one before the act is never asked for; and
    /// where they cannot be read, the failure says both. The oracle:
    /// journalctl(1)'s `--after-cursor=` and the transports a process's
    /// line comes by.
    #[test]
    fn a_step_s_journal_after_an_act_says_a_line_that_came_without_its_unit() {
        let rpz = "rpz: applied [feodo] 192.0.2.7/32";
        let fields = ["unbound.service", "-", "-", rpz];
        let asked = |journalctl: &str| {
            super::about_by(
                asking(journalctl),
                "journal",
                &fields,
                super::Since::Marked("s=7"),
            )
        };
        let (directory, journalctl) = journal_of(
            "",
            &format!(
                "{{\"MESSAGE\":\"{rpz}\",\"SYSLOG_IDENTIFIER\":\"unbound\",\"_PID\":\"9\"}}\n"
            ),
            "true",
        );
        assert_eq!(
            asked(&journalctl),
            Some(Answer::Failed(format!(
                "unbound.service logged no line holding \"{rpz}\" under its unit since the act \
                 before it, of 0 line(s); 1 such line(s) came with no unit, from a process that \
                 ended before journald read the line (journald reads a line's unit from its \
                 sender's /proc, decision 0256 \u{a7}1), so the journal cannot say whether the \
                 unit said it: \"{rpz}\" said as unbound by process 9 of user -, its unit not \
                 known. A program that ends says its lines on its standard output or error, \
                 whose unit journald knows as the stream opens"
            )))
        );
        let calls = calls(&directory);
        assert_eq!(calls.len(), 3, "{calls:?}");
        assert!(
            calls[1].starts_with("--after-cursor=s=7 --quiet"),
            "the unit's lines since the mark: {calls:?}"
        );
        assert!(
            calls[2].starts_with("--boot --after-cursor=s=7 --quiet")
                && calls[2].ends_with("_TRANSPORT=stdout SYSLOG_IDENTIFIER=unbound"),
            "the lines of no unit since the mark, of the unit's name: {calls:?}"
        );
        // The lines of no unit unread: the failure says both.
        let (_directory, journalctl) = journal_of("", "not json\n", "true");
        assert!(
            matches!(
                asked(&journalctl),
                Some(Answer::Failed(why))
                    if why.starts_with(&format!(
                        "unbound.service logged no line holding \"{rpz}\" under its unit since \
                         the act before it, of 0 line(s); the lines journald gave no unit, which \
                         may hold it, could not be read: "
                    )) && why.contains("wrote a line that is no JSON, its line 1, column ")
                        && !why.contains("not json")
            ),
            "{:?}",
            asked(&journalctl)
        );
    }

    /// The bound `journal-after` kept on what it said past its wait (its
    /// review's second finding), as it holds for a step's `journal`, which
    /// waits for nothing: it is asked once, after the act's settling.
    /// Boundary: the most every read of it may take -- journald's queue
    /// written, the unit's lines since the mark and the lines of no unit
    /// since it, each read whole in [`READS`] reads [`super::PAUSE`] apart, and the
    /// unit's user asked of systemd -- each given the daemon's patience,
    /// stays within what `atomos test` waits for a step's answer
    /// ([`atomos_test_world::patience::A_TEST`]), so that the failure comes
    /// with the line of no unit it names, or with why those were unread --
    /// never cut off before it is said. The oracle: the reads
    /// [`super::answered`] makes, one of each, in its order.
    #[test]
    fn what_a_step_s_journal_says_of_lines_of_no_unit_comes_within_the_step_s_wait() {
        use atomos_test_world::patience::{A_TEST, PATIENCE};

        let reads = u32::try_from(READS).expect("a few reads");
        let whole = PATIENCE * reads + super::PAUSE * (reads - 1);
        let synced = PATIENCE;
        let users = PATIENCE;
        let longest = synced + whole + users + whole;
        assert!(longest < A_TEST, "{longest:?} of {A_TEST:?}");
        // The daemon's own patience is the one every read is given.
        assert_eq!(crate::answer::PATIENCE, PATIENCE);
    }

    /// Equivalence partition of a message's forms in journalctl's JSON
    /// (systemd.journal-fields(7), "JSON"): text; bytes that are no UTF-8,
    /// an array of numbers; and a field the entry holds twice, an array of
    /// either -- each value a line of what the claim reads.
    #[test]
    fn a_message_is_read_in_each_form_journalctl_writes_it() {
        use atomos_json::json;

        assert_eq!(super::message(&json!("started")), "started");
        assert_eq!(super::message(&json!([104, 105, 255])), "hi\u{fffd}");
        assert_eq!(super::message(&json!(["one", [116, 119, 111]])), "one\ntwo");
        assert_eq!(super::message(&json!(null)), "");
    }

    /// The variable that makes this test's own run, in [`the_held_journal`],
    /// a sender that says the line the claim denies by journald's socket,
    /// named in it, and ends.
    const SENDER: &str = "ATOMOS_TESTD_ENDED_SENDER";

    /// The variable that makes this test's own run, in the held journald's
    /// namespace, the reader that asks the claims and writes their answers
    /// into the file it names.
    const READER: &str = "ATOMOS_TESTD_HELD_READER";

    /// What the oracle's lines are said under.
    const ORACLE: &str = "atomos-oracle";

    /// The oracle's own name, as `--exact` takes it.
    const HELD: &str =
        "journal::tests::a_journal_not_claim_fails_where_the_line_it_denies_lost_its_unit";

    /// What the reader writes of the held journal: the unit the living
    /// test's line came under, whether the unit's own lines -- the read of
    /// a `journal-not` before decision 0256 §1's mend -- hold the line said
    /// and ended, and the answers to `journal` of the living line and to
    /// `journal-not` of the ended one, a line each.
    fn the_held_journal() -> String {
        let journalctl = super::JOURNALCTL;
        // Each step said as it ends, with how long it took, on the standard
        // error the held journald's script keeps: a reader its timeout ends
        // writes no answers, and these lines say where it was (the
        // mechanism stage of 2026-12-26 ended it at 60 s, where it takes
        // 0.35 s whole on a build VM).
        let began = std::time::Instant::now();
        let step =
            |what: &str| eprintln!("reader: {what} after {} ms", began.elapsed().as_millis());
        let controls = super::json_entries(
            &[
                journalctl,
                "--boot",
                "--output=json",
                "--output-fields=MESSAGE,_SYSTEMD_UNIT",
                &format!("SYSLOG_IDENTIFIER={ORACLE}"),
            ],
            crate::answer::PATIENCE,
        )
        .expect("the held journal read");
        step("the controls read");
        let unit = controls
            .iter()
            .find(|entry| {
                entry.get("MESSAGE").map(super::message).as_deref() == Some("still there")
            })
            .and_then(|entry| entry.get("_SYSTEMD_UNIT"))
            .and_then(atomos_json::Value::as_str)
            .unwrap_or_else(|| panic!("the living line's unit: {controls:?}"))
            .to_owned();
        let units_own = super::json_entries(
            &[
                journalctl,
                "--boot",
                "--output=json",
                "--output-fields=MESSAGE",
                &format!("--unit={unit}"),
            ],
            crate::answer::PATIENCE,
        )
        .expect("the unit's lines read")
        .iter()
        .any(|entry| {
            entry.get("MESSAGE").map(super::message).as_deref() == Some("the sensor is gone")
        });
        step("the unit's own lines read");
        let asked = |kind: &str, fields: &[&str]| {
            let mut words = vec![unit.as_str()];
            words.extend(fields);
            // A claim that held is said as held: what it keeps as its
            // evidence (the line's digest, what was read) is no question
            // here.
            let answer = match super::about_by(asking(journalctl), kind, &words, super::Since::Boot)
            {
                Some(Answer::Ok(_)) => "Some(Ok)".to_owned(),
                other => format!("{other:?}"),
            };
            step(&format!("{kind} {fields:?} answered"));
            answer
        };
        format!(
            "unit {unit}\nunit's own lines hold it: {units_own}\njournal: {}\njournal-not: {}\n\
             journal at err: {}\njournal-not at crit: {}\njournal-not of err alone: {}\n",
            asked("journal", &["-", "-", "still there"]),
            asked("journal-not", &["-", "-", "the sensor is gone"]),
            asked("journal", &["err", "-", "the sensor is gone"]),
            asked("journal-not", &["crit", "-", "the sensor is gone"]),
            asked("journal-not", &["err", "-"]),
        )
    }

    /// Decision 0256 §1's lost unit on journald itself, the oracle of the
    /// mend of `journal-not`: journald of Debian's systemd, held
    /// ([`atomos_testkit::held_journald`]) while a short program of the
    /// test's unit says the line a `journal-not` denies and ends. The unit's
    /// own lines then do not hold it -- the read alone, which answered
    /// `journal-not` before the mend, held the claim over the very line --,
    /// and the claim fails, naming the line of no unit; a line of the
    /// living test's is found under the unit as always.
    #[test]
    #[ignore = "an oracle: needs journalctl, systemd-journald, systemd-notify, unshare and timeout, and the mechanism stage runs it"]
    fn a_journal_not_claim_fails_where_the_line_it_denies_lost_its_unit() {
        use atomos_journal::Journal as _;
        use atomos_journal::entry::Entry;

        if let Some(socket) = std::env::var_os(SENDER) {
            atomos_journal::System::to(std::path::Path::new(&socket), ORACLE)
                .expect("journald's socket")
                .record(&Entry::new(
                    atomos_journal::Priority::Error,
                    &atomos_journal::message::journal::ENTRIES_LEFT_OUT,
                    "the sensor is gone",
                ));
            return;
        }
        if let Some(answers) = std::env::var_os(READER) {
            std::fs::write(answers, the_held_journal()).expect("the answers written");
            return;
        }
        let program = std::env::current_exe().expect("this test's program");
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let answers = scratch.path().join("answers");
        let reader = format!("{READER}={}", answers.display());
        let mut journald = atomos_testkit::held_journald::Held::started(&[
            std::ffi::OsStr::new("env"),
            reader.as_ref(),
            program.as_os_str(),
            "--exact".as_ref(),
            HELD.as_ref(),
            "--ignored".as_ref(),
            // Its steps on the standard error as they end, not kept back
            // until the test ends, which a timeout's end never reaches.
            "--nocapture".as_ref(),
        ]);
        let datagrams = journald.datagrams();
        atomos_journal::System::to(&datagrams, ORACLE)
            .expect("journald takes entries")
            .record(&Entry::new(
                atomos_journal::Priority::Info,
                &atomos_journal::message::journal::ENTRIES_LEFT_OUT,
                "still there",
            ));
        journald.stop();
        let sent = atomos_testkit::run::command(&program)
            .args(["--exact", HELD, "--ignored"])
            .env(SENDER, &datagrams)
            .status()
            .expect("the sender runs");
        assert!(sent.success(), "the sender ended {sent:?}");
        let _ = journald.released();
        let said = std::fs::read_to_string(&answers).expect("the reader's answers");
        let lines: Vec<&str> = said.lines().collect();
        assert_eq!(
            lines.get(1..3),
            Some(&["unit's own lines hold it: false", "journal: Some(Ok)"][..]),
            "{said}"
        );
        // Read by journalctl's own matches (`Narrowing`): every line of no
        // unit for the line denied; at `err` and more severe, of the names,
        // processes and users of the unit's own lines, for the line
        // claimed and for the severity alone denied; at `crit`, none.
        for (at, kind) in [
            (3, "journal-not: "),
            (4, "journal at err: "),
            (6, "journal-not of err alone: "),
        ] {
            let answer = lines.get(at).copied().unwrap_or_default();
            assert!(
                answer.starts_with(&format!("{kind}Some(Failed("))
                    && answer.contains("1 such line(s) came with no unit")
                    && answer
                        .contains("\\\"the sensor is gone\\\" said as atomos-oracle by process "),
                "{kind}{said}"
            );
        }
        assert_eq!(
            lines.get(5).copied(),
            Some("journal-not at crit: Some(Ok)"),
            "{said}"
        );
    }

    /// Requirement: what a unit said since a cursor at a severity is its own
    /// lines at that severity or more severe, and the lines of no unit that
    /// may be its own at it, each marked -- the card's refused run read so
    /// (decision 0256 §1, measurement 0523). Technique: a stand-in journalctl
    /// that answers each read as journald would, its lines of a lower
    /// severity given only where no `--priority=` asks them away. Oracle:
    /// journalctl(1)'s `--priority=`.
    #[test]
    fn a_unit_s_lines_since_its_cursor_at_a_severity_are_its_own_and_those_of_no_unit_at_it() {
        let (_journal, journalctl) = counting(
            "journalctl",
            "case \"$*\" in\n\
             --sync) exit 0 ;;\n\
             *--output=cat*) echo 'the refusal'; case \"$*\" in *--priority=3*) ;; *) echo \
             'a notice' ;; esac ;;\n\
             *--output-fields=SYSLOG_IDENTIFIER,_PID,_UID,_SYSTEMD_UNIT*) echo \
             '{\"SYSLOG_IDENTIFIER\":\"atomos-ingress\",\"_PID\":\"7\",\"_UID\":\"990\",\
             \"_SYSTEMD_UNIT\":\"card.service\"}' ;;\n\
             *--output-fields=MESSAGE,*) case \"$*\" in *--priority=3*) ;; *) echo \
             '{\"MESSAGE\":\"a notice of no unit\",\"PRIORITY\":\"5\",\
             \"SYSLOG_IDENTIFIER\":\"atomos-ingress\",\"_PID\":\"8\",\"_UID\":\"990\"}' ;; esac; \
             echo '{\"MESSAGE\":\"lost its unit\",\"PRIORITY\":\"3\",\
             \"SYSLOG_IDENTIFIER\":\"atomos-ingress\",\"_PID\":\"8\",\"_UID\":\"990\"}' ;;\n\
             *) exit 1 ;;\n\
             esac",
        );
        let (_manager, systemctl) = counting("systemctl", "exit 0");
        let asking = super::Asking {
            journalctl: &journalctl,
            systemctl: &systemctl,
            passwd: "/nonexistent-atomos/passwd",
        };
        assert_eq!(
            super::said_since(
                asking,
                "card.service",
                ("s=1", Some(atomos_journal::Priority::Error)),
                patience(),
            ),
            Ok(
                "the refusal\nlost its unit (said as atomos-ingress by process 8, with no unit)"
                    .to_owned()
            )
        );
        // At no severity, every line of both.
        assert_eq!(
            super::said_since(asking, "card.service", ("s=1", None), patience()),
            Ok(
                "the refusal\na notice\na notice of no unit (said as atomos-ingress by process \
                8, with no unit)\nlost its unit (said as atomos-ingress by process 8, with no \
                unit)"
                    .to_owned()
            )
        );
    }

    /// Requirement: the hardware claim's read of what its unit said since
    /// its cursor that journalctl refuses says the read and its complaint,
    /// never an empty run (decision 0256 §1, hardware-seen). Technique:
    /// error guessing -- the synchronisation answered, the read refused.
    /// Oracle: journalctl's exit status and what it said.
    #[test]
    fn a_unit_s_read_since_its_cursor_that_journalctl_refuses_says_so() {
        let (_directory, failing) = counting(
            "journalctl",
            "[ \"$1\" = --sync ] && exit 0; echo 'no such boot' >&2; exit 1",
        );
        let why = super::said_since(
            super::Asking {
                journalctl: &failing,
                systemctl: "/nonexistent-atomos/systemctl",
                passwd: "/nonexistent-atomos/passwd",
            },
            "hardware-seen.service",
            ("s=0", None),
            patience(),
        )
        .expect_err("a read journalctl refused");
        assert!(
            why.contains(" --boot --quiet --output=cat --unit=hardware-seen.service --after-cursor=s=0 exited with exit status: 1: no such boot"),
            "{why}"
        );
        // At a severity, the unit's own lines at it or more severe
        // (`card-returned`'s refused run).
        let why = super::said_since(
            super::Asking {
                journalctl: &failing,
                systemctl: "/nonexistent-atomos/systemctl",
                passwd: "/nonexistent-atomos/passwd",
            },
            "atomos-ingress-card@trunk-1.service",
            ("s=1", Some(atomos_journal::Priority::Error)),
            patience(),
        )
        .expect_err("a read journalctl refused");
        assert!(
            why.contains(
                " --boot --quiet --output=cat --unit=atomos-ingress-card@trunk-1.service \
                 --after-cursor=s=1 --priority=3 exited with exit status: 1: no such boot"
            ),
            "{why}"
        );
    }

    /// Verifies: REQ-SERVICES-37. Technique: partition, fault-injection. Oracle: specification.
    /// What a unit said last is its processes' lines and its manager's word of
    /// each process of it that ended, this boot's, a bounded number, read once
    /// journald wrote what it was sent -- or why not. A stand-in journalctl
    /// keeps its arguments, held to journalctl(1)'s matches, `+` an OR of two
    /// groups; a synchronisation and a read refused are injected.
    #[test]
    fn what_a_unit_said_last_is_its_own_lines_and_its_manager_s_word_of_each_end() {
        let (directory, journalctl) = counting(
            "journalctl",
            "[ \"$1\" = --sync ] && exit 0; echo \"$*\" >> \"$(dirname \"$0\")/asked\"; case \
             \"$*\" in *EXIT_CODE*) printf '%s\\n' '{\"EXIT_CODE\":\"exited\",\"EXIT_STATUS\":\"124\"}'; \
             exit 0;; esac; printf '%s\\n' '{\"MESSAGE\":\"cannot read /etc/greeter/greeter.toml\"}' \
             '{\"MESSAGE\":[104,105]}' '{\"__CURSOR\":\"s=1\"}'",
        );
        let said = super::said_last(&journalctl, "greeter.service", 6, patience()).expect("read");
        assert_eq!(
            said,
            super::Said {
                lines: [
                    "cannot read /etc/greeter/greeter.toml".to_owned(),
                    "hi".to_owned(),
                    String::new()
                ]
                .to_vec(),
                ended: Some("exited, status 124".to_owned()),
            }
        );
        assert_eq!(
            std::fs::read_to_string(directory.path().join("asked")).expect("asked"),
            "--boot --quiet --all --output=json --output-fields=MESSAGE --lines=6 \
             _SYSTEMD_UNIT=greeter.service + UNIT=greeter.service \
             MESSAGE_ID=98e322203f7a4ed290d09fe03c09fe15 _PID=1\n--boot --quiet --all \
             --output=json --output-fields=EXIT_CODE,EXIT_STATUS --lines=1 UNIT=greeter.service \
             MESSAGE_ID=98e322203f7a4ed290d09fe03c09fe15 _PID=1\n"
        );
        // A unit none of whose processes ended: no end said.
        let (_quiet, quiet) = counting("journalctl", "[ \"$1\" = --sync ] && exit 0; exit 0");
        assert_eq!(
            super::said_last(&quiet, "greeter.service", 6, patience()),
            Ok(super::Said {
                lines: Vec::new(),
                ended: None
            })
        );
        let (_unsynchronised, refusing) =
            counting("journalctl", "echo 'Permission denied' >&2; exit 1");
        let why = super::said_last(&refusing, "greeter.service", 6, patience())
            .expect_err("journald not synchronised");
        assert!(why.contains("--sync exited with exit status: 1"), "{why}");
        let (_unread, failing) = counting(
            "journalctl",
            "[ \"$1\" = --sync ] && exit 0; echo 'no such boot' >&2; exit 1",
        );
        let why = super::said_last(&failing, "greeter.service", 6, patience())
            .expect_err("a read journalctl refused");
        assert!(
            why.ends_with("exited with exit status: 1: no such boot"),
            "{why}"
        );
    }
}
