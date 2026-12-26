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
//! What a program wrote before the daemon asks -- a unit that has ended, a
//! boot's assessment, `atomos-init`'s lines of the kernel's log -- is read
//! by [`read_synchronised`]: journald told first to store every message
//! written before (`journalctl --sync`, which returns only then:
//! journalctl(1)), then read whole once. A line is in the journal only
//! once journald has read it from the program's stream, and it reads a
//! stream after systemd has said the program ended, and slowly where it
//! forwards each line to a serial console: `updates:hardware` read the
//! reader's unit's last eight lines 108 ms after `systemctl start` said it
//! failed, and found systemd's lines and the reader's first, without the
//! two that said why (the effect stage, a9472066df, 2026-12-26). A read
//! once synchronised holds every line, however many a program wrote: no
//! line known beforehand has to be waited for.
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
//! - `journal-cursor`: where the journal ends now, once synchronised, for a
//!   read after what a script then does (`--after-cursor=`).
//! - `journal-says [--within SECONDS] (--contains TEXT ... | --line TEXT) --
//!   ARGUMENTS`: whether `journalctl ARGUMENTS` prints a line that holds
//!   every `TEXT` -- or is `TEXT` -- read again until it does, `SECONDS` at
//!   most, and saying what it read where it never did.
//! - `read-journal ARGUMENTS`: what `journalctl ARGUMENTS` prints, once
//!   synchronised, read whole -- or nothing, and a failure, where it could
//!   not be synchronised or every read left a file out.
//! - `journal-after --unit UNIT --contains TEXT --within SECONDS -- COMMAND`:
//!   an operator's test that says `journal:` beside its `command` ([`after`]):
//!   the cursor taken before the command, the unit's lines after it read
//!   until one holds `TEXT`.
//!
//! And an operator's test of a unit's journal (`journal`, roadmap M3.150) is
//! a claim of its own kind, answered here ([`about`]): the unit's lines since
//! the machine started, read whole as `journalctl --unit` reads them, as
//! JSON so that a line's severity and identifier are its fields, never its
//! text.

use std::process::ExitCode;
use std::time::{Duration, Instant};

use atomos_journal::Priority;

use crate::answer::{Answer, Ran, ran_once};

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
pub(crate) fn read_whole(
    argv: &[&str],
    patience: Duration,
    pause: Duration,
) -> Result<Ran, String> {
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

/// journald told by `journalctl` -- [`JOURNALCTL`], a test's stand-in in
/// tests -- to store every message written before (`journalctl --sync`),
/// within `patience`: done, or why not.
fn synchronised(journalctl: &str, patience: Duration) -> Result<(), String> {
    let synchronising = [journalctl, "--sync"];
    let ran = ran_once(&synchronising, patience)?;
    if ran.worked {
        Ok(())
    } else {
        Err(format!(
            "{} exited with {}: {}",
            synchronising.join(" "),
            ran.status(),
            crate::answer::shorten(ran.said.trim())
        ))
    }
}

/// `journalctl` with `arguments` run on what was written before it is
/// asked: journald synchronised first ([`synchronised`]), then the journal
/// read whole ([`read_whole`]), each within `patience` -- how it ended and
/// what it said, or why it shows nothing that can be relied on: a
/// synchronisation that failed, a `journalctl` that could not be run, or a
/// read that left a file out in each of its reads. The one way every read
/// of what was written goes: [`read_synchronised`] and `read-journal`.
fn ran_synchronised(
    journalctl: &str,
    arguments: &[&str],
    patience: Duration,
) -> Result<Ran, String> {
    synchronised(journalctl, patience)?;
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

/// What `journalctl` with `arguments` prints of what was written before it
/// is asked ([`ran_synchronised`]) -- or why not, a `journalctl` that ended
/// otherwise than well among the reasons.
pub(crate) fn read_synchronised(
    journalctl: &str,
    arguments: &[&str],
    patience: Duration,
) -> Result<String, String> {
    let ran = ran_synchronised(journalctl, arguments, patience)?;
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
    let deadline = Instant::now() + within;
    loop {
        let ran = read_whole(&argv, patience, PAUSE)?;
        if ran.printed.lines().any(|printed| line.is(printed)) {
            return Ok(());
        }
        if Instant::now() + AGAIN > deadline {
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

/// Where the journal ends now: the cursor of its last entry, read whole
/// once journald has stored every message written before ([`synchronised`]),
/// from which [`says`] and `--after-cursor=` read what came after -- a line
/// written before and stored late is no line after it.
pub(crate) fn cursor(journalctl: &str, patience: Duration) -> Result<String, String> {
    synchronised(journalctl, patience)?;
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

/// What an operator's test that reads `unit`'s journal after `command`
/// asks (Q-186): the cursor taken before the command, the command ended
/// with 0, and a line of the unit's after the cursor holding `contains` --
/// read again until one does, for what is left of `limit`. The command runs
/// under a `timeout` of the test's own, and is given what the daemon gives
/// such a command ([`crate::answer::patience_of`]): that and ten seconds
/// more, for `timeout` to end what it runs and say so, rather than the
/// daemon ending `timeout` alone and leaving the program running.
pub(crate) fn after(
    journalctl: &str,
    command: &[&str],
    (unit, contains): (&str, &str),
    limit: Duration,
) -> Result<(), String> {
    let started = Instant::now();
    let cursor = cursor(journalctl, crate::answer::PATIENCE)?;
    let ran = crate::answer::output_within(command, crate::answer::patience_of(command))?;
    if !ran.worked {
        return Err(format!(
            "{} exited with {}: {}",
            command.join(" "),
            ran.status(),
            crate::answer::shorten(ran.said.trim())
        ));
    }
    let unit = format!("--unit={unit}");
    let after = format!("--after-cursor={cursor}");
    says(
        journalctl,
        &["--quiet", "--output=cat", &unit, &after],
        &Line::Holding(vec![contains.to_owned()]),
        limit.saturating_sub(started.elapsed()),
        crate::answer::PATIENCE,
    )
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
/// printed and complained of, and how it ended, journald synchronised first
/// ([`synchronised`]) -- or, where it could not be, or each read left a file
/// out, nothing printed and a failure, so that a script that takes
/// it into a variable fails there and one that looks for a line in it finds
/// none.
#[expect(
    clippy::disallowed_methods,
    reason = "the test daemon answers the harness on its serial line's standard output, never a person (CONTRIBUTING.md §6b)"
)]
pub(crate) fn read_verb(rest: &[String]) -> ExitCode {
    use std::io::Write as _;

    let arguments: Vec<&str> = rest.iter().map(String::as_str).collect();
    let ran = match ran_synchronised(JOURNALCTL, &arguments, crate::answer::PATIENCE) {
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

/// `atomos-testd journal-after --unit UNIT --contains TEXT --within
/// SECONDS -- COMMAND`: whether [`after`] holds, saying why where not.
pub(crate) fn after_verb(rest: &[String]) -> ExitCode {
    let asked = match after_asked(rest) {
        Ok(asked) => asked,
        Err(why) => return refused("journal-after", &why),
    };
    let command: Vec<&str> = asked.command.iter().map(String::as_str).collect();
    match after(
        JOURNALCTL,
        &command,
        (&asked.unit, &asked.contains),
        asked.within,
    ) {
        Ok(()) => ExitCode::SUCCESS,
        Err(why) => refused("journal-after", &why),
    }
}

/// What `journal-after` is asked.
#[derive(Debug, PartialEq, Eq)]
struct AfterAsked {
    /// The unit whose line is waited for.
    unit: String,
    /// What the line holds.
    contains: String,
    /// How long it all may take.
    within: Duration,
    /// The command run first.
    command: Vec<String>,
}

/// `journal-after`'s arguments read: each option once, all three, and a
/// command after `--`.
fn after_asked(rest: &[String]) -> Result<AfterAsked, String> {
    const USAGE: &str = "journal-after --unit UNIT --contains TEXT --within SECONDS -- COMMAND";
    let (options, command) = optioned(rest, USAGE)?;
    let command = command
        .filter(|command| !command.is_empty())
        .ok_or_else(|| format!("no command after --: {USAGE}"))?;
    let (mut unit, mut contains, mut within) = (None, None, None);
    for (option, value) in options {
        let slot = match option {
            "--unit" => &mut unit,
            "--contains" => &mut contains,
            "--within" => &mut within,
            _ => return Err(format!("{option:?} is not an option of {USAGE}")),
        };
        if slot.replace(value.clone()).is_some() {
            return Err(format!("{option} twice: {USAGE}"));
        }
    }
    let (Some(unit), Some(contains), Some(within)) = (unit, contains, within) else {
        return Err(format!(
            "--unit, --contains and --within, each once: {USAGE}"
        ));
    };
    let within = within_of(&within)?;
    Ok(AfterAsked {
        unit,
        contains,
        within,
        command: command.to_vec(),
    })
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
    /// The identifier in its `MESSAGE_ID` field.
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
    /// `PRIORITY` at the severity's level or below, its `MESSAGE_ID` the
    /// identifier, its `MESSAGE` holding the text -- a message journald kept
    /// as bytes that are no UTF-8, written as an array of numbers, read as
    /// the text they make.
    fn is(&self, entry: &serde_json::Value) -> bool {
        let field = |name: &str| entry.get(name);
        let at = self.severity.is_none_or(|severity| {
            field("PRIORITY")
                .and_then(serde_json::Value::as_str)
                .and_then(|level| level.parse::<u8>().ok())
                .is_some_and(|level| level <= severity.level())
        });
        let identified = self.message_id.as_ref().is_none_or(|identifier| {
            field("MESSAGE_ID").and_then(serde_json::Value::as_str) == Some(identifier.as_str())
        });
        let holding = self.contains.as_ref().is_none_or(|text| {
            field("MESSAGE")
                .map(message)
                .is_some_and(|message| message.contains(text.as_str()))
        });
        at && identified && holding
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
        parts.extend(
            self.message_id
                .as_ref()
                .map(|identifier| format!("of MESSAGE_ID {identifier}")),
        );
        parts.extend(
            self.contains
                .as_ref()
                .map(|text| format!("holding {text:?}")),
        );
        formatter.write_str(&parts.join(", "))
    }
}

/// A message as `journalctl --output=json` writes it: text; the bytes of
/// one that is no UTF-8, as an array of numbers; or, where an entry holds
/// the field more than once, an array of those, said a line each.
fn message(value: &serde_json::Value) -> String {
    match value {
        serde_json::Value::String(text) => text.clone(),
        serde_json::Value::Array(items) if items.iter().all(serde_json::Value::is_number) => {
            String::from_utf8_lossy(
                &items
                    .iter()
                    .filter_map(|byte| byte.as_u64().and_then(|byte| u8::try_from(byte).ok()))
                    .collect::<Vec<u8>>(),
            )
            .into_owned()
        }
        serde_json::Value::Array(values) => {
            values.iter().map(message).collect::<Vec<_>>().join("\n")
        }
        _ => String::new(),
    }
}

/// The answer to a claim of a unit's journal, `journal` or `journal-not`
/// ([`Logged`]), or none for a claim of another kind.
pub(crate) fn about(kind: &str, fields: &[&str]) -> Option<Answer> {
    about_by(JOURNALCTL, kind, fields)
}

/// [`about`], the journal read by the `journalctl` at `journalctl`.
fn about_by(journalctl: &str, kind: &str, fields: &[&str]) -> Option<Answer> {
    let logged = match kind {
        "journal" => true,
        "journal-not" => false,
        _ => return None,
    };
    Some(match Logged::of(fields) {
        Ok(asked) => answered(journalctl, &asked, logged),
        Err(why) => Answer::Failed(why),
    })
}

/// Whether the unit logged such a line since the machine started -- or,
/// not `logged`, none: read as JSON by `journalctl` at `journalctl`, once
/// synchronised ([`read_synchronised`]). A read that left a file out, or
/// failed, answers neither: what it did not print says nothing.
fn answered(journalctl: &str, asked: &Logged, logged: bool) -> Answer {
    let unit = format!("--unit={}", asked.unit);
    let arguments = [
        "--boot",
        "--quiet",
        "--all",
        "--output=json",
        "--output-fields=MESSAGE,MESSAGE_ID,PRIORITY",
        unit.as_str(),
    ];
    let printed = match read_synchronised(journalctl, &arguments, crate::answer::PATIENCE) {
        Ok(printed) => printed,
        Err(why) => return Answer::Failed(why),
    };
    let mut entries = 0;
    let mut found = None;
    for line in printed.lines().filter(|line| !line.trim().is_empty()) {
        let Ok(entry) = serde_json::from_str::<serde_json::Value>(line) else {
            return Answer::Failed(format!(
                "{journalctl} {} wrote a line that is no JSON: {}",
                arguments.join(" "),
                crate::answer::shorten(line)
            ));
        };
        entries += 1;
        if found.is_none() && asked.is(&entry) {
            found = Some(entry.get("MESSAGE").map_or_default(message));
        }
    }
    let what = asked.to_string();
    match (logged, found) {
        (true, Some(_)) | (false, None) => Answer::Ok,
        (true, None) => Answer::Failed(format!(
            "{} logged no line {what} since the machine started, of {entries} line(s)",
            asked.unit
        )),
        (false, Some(line)) => Answer::Failed(format!(
            "{} logged a line {what}: {}",
            asked.unit,
            crate::answer::shorten(&line)
        )),
    }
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

    use super::{Line, Logged, READS, answered, read_whole};
    use crate::answer::Answer;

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
            why.ends_with("journalctl --sync exited with exit status: 1: Failed to connect"),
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

    #[test]
    fn a_test_after_its_command_reads_the_unit_s_lines_after_the_cursor_taken_before_it() {
        let directory = tempfile::tempdir().expect("a directory");
        let done = directory.path().join("done");
        // The journal: its cursor, and -- once the command has run, and only
        // after that cursor, of that unit -- the line.
        let (_journal, journalctl) = counting(
            "journalctl",
            &format!(
                "case \"$*\" in *--show-cursor*) echo '-- cursor: before'; exit 0;; esac; \
                 case \"$*\" in *'--unit=unbound.service --after-cursor=before'*) ;; *) exit 0;; \
                 esac; [ -e {done} ] && echo 'rpz: applied [feodo] 192.0.2.7/32 rpz-nxdomain'; true",
                done = done.display()
            ),
        );
        let touch = format!("touch {}", done.display());
        let command = ["/bin/sh", "-c", touch.as_str()];
        let limit = atomos_testkit::timeout::Timeout::Answer.duration();
        let line = ("unbound.service", "rpz: applied [feodo] 192.0.2.7/32");
        super::after(&journalctl, &command, line, limit).expect("said after the command");

        let failed = ["/bin/sh", "-c", "echo 'not refused' >&2; exit 3"];
        let why = super::after(&journalctl, &failed, line, limit).expect_err("a failed command");
        assert!(
            why.contains("exited with exit status: 3: not refused"),
            "{why}"
        );

        let elsewhere = ("named.service", line.1);
        let why = super::after(&journalctl, &command, elsewhere, Duration::ZERO)
            .expect_err("another unit's journal");
        assert!(
            why.contains("--unit=named.service --after-cursor=before printed no line"),
            "{why}"
        );
    }

    /// `journal-after`'s words, as a claim writes them.
    fn after_asked(words: &[&str]) -> Result<super::AfterAsked, String> {
        super::after_asked(
            &words
                .iter()
                .map(|word| (*word).to_owned())
                .collect::<Vec<_>>(),
        )
    }

    #[test]
    fn journal_after_reads_its_unit_its_line_its_time_and_the_command() {
        assert_eq!(
            after_asked(&[
                "--unit",
                "unbound.service",
                "--contains",
                "rpz: applied",
                "--within",
                "120",
                "--",
                "timeout",
                "120",
                "/usr/bin/dig",
                "listed.example",
            ])
            .map(|asked| (
                asked.unit,
                asked.contains,
                asked.within.as_secs(),
                asked.command
            )),
            Ok((
                "unbound.service".to_owned(),
                "rpz: applied".to_owned(),
                120,
                ["timeout", "120", "/usr/bin/dig", "listed.example"]
                    .map(str::to_owned)
                    .to_vec(),
            ))
        );
        // A line that holds `--` is a value, not the end of the options.
        assert_eq!(
            after_asked(&[
                "--unit",
                "u.service",
                "--contains",
                "--",
                "--within",
                "1",
                "--",
                "true"
            ])
            .map(|asked| asked.contains),
            Ok("--".to_owned())
        );
    }

    #[test]
    fn journal_after_refuses_words_that_ask_no_one_line_of_one_unit_within_a_day() {
        for (words, refusal) in [
            (
                &["--unit", "u.service", "--contains", "x", "--within", "1"][..],
                "no command after --",
            ),
            (
                &[
                    "--unit",
                    "u.service",
                    "--contains",
                    "x",
                    "--within",
                    "1",
                    "--",
                ],
                "no command after --",
            ),
            (
                &["--unit", "u.service", "--within", "1", "--", "true"],
                "each once",
            ),
            (
                &["--unit", "a", "--unit", "b", "--", "true"],
                "--unit twice",
            ),
            (
                &["--unit", "--", "--contains"],
                "--contains with nothing after it",
            ),
            (&["--grep", "x", "--", "true"], "is not an option"),
            (
                &[
                    "--unit",
                    "u.service",
                    "--contains",
                    "x",
                    "--within",
                    "soon",
                    "--",
                    "true",
                ],
                "not a number of seconds",
            ),
            (
                &[
                    "--unit",
                    "u.service",
                    "--contains",
                    "x",
                    "--within",
                    "18446744073709551615",
                    "--",
                    "true",
                ],
                "not a number of seconds up to 86400",
            ),
        ] {
            let why = after_asked(words).expect_err("refused");
            assert!(why.contains(refusal), "{words:?}: {why}");
        }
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
    const ENTRIES: &str = r#"{"__CURSOR":"s=1","PRIORITY":"6","MESSAGE":"readings: started on 0.0.0.0:8080"}
{"__CURSOR":"s=2","PRIORITY":"4","MESSAGE":"readings: calibration is old","MESSAGE_ID":"39f53479d3a045ac8e11786248231fbf"}
{"__CURSOR":"s=3","PRIORITY":"3","MESSAGE":[114,101,97,100,105,110,103,115,58,32,255,32,102,97,105,108,101,100]}
"#;

    /// What a journal claim with these fields answers of [`ENTRIES`], read
    /// by a `journalctl` that prints them, turned round where not `logged`.
    fn of_entries(fields: &[&str], logged: bool) -> Answer {
        let (_directory, journalctl) =
            counting("journalctl", &format!("cat <<'EOF'\n{ENTRIES}EOF"));
        answered(
            &journalctl,
            &Logged::of(fields).expect("a claim's fields"),
            logged,
        )
    }

    /// Requirement M3.150 (`journal`), equivalence partitions of each field
    /// and the severity at each level's boundary: a line at the severity
    /// asked or more severe is one, a less severe one is not; the
    /// identifier matches its field, never the text; a text is looked for in
    /// a message, one of bytes that are no UTF-8 too.
    #[test]
    fn a_unit_s_line_is_found_by_its_severity_identifier_and_text() {
        let holds = |fields: &[&str]| of_entries(fields, true) == Answer::Ok;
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

    /// Equivalence partition of the turned round claim and the oracle of
    /// what a failure says: no such line holds; one there fails, quoting
    /// it; a line asked for and not there fails, saying what was asked and
    /// how many lines were read.
    #[test]
    fn turned_round_no_such_line_holds_and_each_failure_says_what_it_found() {
        assert_eq!(
            of_entries(&["readings.service", "crit", "-"], false),
            Answer::Ok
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
            let (_directory, journalctl) = counting("journalctl", script);
            for logged in [true, false] {
                let answer = answered(
                    &journalctl,
                    &Logged::of(&["u.service", "err", "-"]).expect("fields"),
                    logged,
                );
                assert!(
                    matches!(&answer, Answer::Failed(why) if why.contains(said)),
                    "{script}: {answer:?}"
                );
            }
        }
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
        let (_directory, journalctl) =
            counting("journalctl", &format!("cat <<'EOF'\n{ENTRIES}EOF"));
        let fields = ["readings.service", "err", "-"];
        assert_eq!(
            super::about_by(&journalctl, "journal", &fields),
            Some(Answer::Ok)
        );
        assert!(matches!(
            super::about_by(&journalctl, "journal-not", &fields),
            Some(Answer::Failed(why)) if why.starts_with("readings.service logged a line at err")
        ));
        assert_eq!(super::about_by(&journalctl, "http", &fields), None);
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let missing = directory.path().join("journalctl");
        let missing = missing.to_str().expect("a path in UTF-8");
        for kind in ["journal", "journal-not"] {
            assert!(
                matches!(
                    super::about_by(missing, kind, &fields),
                    Some(Answer::Failed(_))
                ),
                "{kind}"
            );
        }
    }

    /// Equivalence partition of a message's forms in journalctl's JSON
    /// (systemd.journal-fields(7), "JSON"): text; bytes that are no UTF-8,
    /// an array of numbers; and a field the entry holds twice, an array of
    /// either -- each value a line of what the claim reads.
    #[test]
    fn a_message_is_read_in_each_form_journalctl_writes_it() {
        use serde_json::json;

        assert_eq!(super::message(&json!("started")), "started");
        assert_eq!(super::message(&json!([104, 105, 255])), "hi\u{fffd}");
        assert_eq!(super::message(&json!(["one", [116, 119, 111]])), "one\ntwo");
        assert_eq!(super::message(&json!(null)), "");
    }
}
