// SPDX-License-Identifier: Apache-2.0

//! How every atomos tool shows what it does (CONTRIBUTING §6b).
//!
//! One crate, so that building an image, writing one to a disk, checking a
//! settings file and installing a machine look the same and cannot drift
//! apart. Every tool prints through it and nothing prints around it.
//!
//! - **The route first.** A command works out every step it will take, says
//!   how many there are, and walks them: [`Route`].
//! - **One line per running step**, with the activity indicator and its place
//!   on the route on it; **a finished step is a line of its own with a check
//!   mark**.
//! - **The summary at the end is laid out**, in a frame: [`Summary`]; a
//!   table in it names its columns.
//! - **A message keeps its shape.** A label's text continues a fixed step
//!   in (`look::STEP`, two columns), never at the label's width; a
//!   paragraph keeps its own indentation; a diagnostic is laid out as a
//!   compiler lays one out
//!   ([`Diagnostic`]); and a text to copy ([`Verbatim`]) is never wrapped or
//!   re-indented.
//! - **One answer of `--json`**, in one envelope: [`envelope`].
//! - **One switch for detail.** Without it, the steps, the warnings and the
//!   summary; with it, everything every part of atomos logs, between the
//!   steps, laid out the same way.
//!
//! **Another's text is escaped where it enters.** Every text the display is
//! handed -- a title, a step's name, a label's or an outcome's text, a
//! summary's cell, a relayed program's output, a logged line's message and
//! its fields -- is escaped before it is laid out and coloured
//! (`atomos_terminal_text::Foreign`), so that nothing but the display's own
//! colours and drawing ever drives the terminal: a program's escape sequence
//! is shown as `\x1b[2J`, not obeyed.
//!
//! **Secret material only on a terminal** (CLI-044). What atomos made and
//! keeps nowhere -- the project's recovery key, shown once -- is a
//! [`Disclosure`], which [`Output::disclose`] writes only to the
//! [`Terminal`] standard output was found to be before the command's first
//! step ([`Output::terminal`]): a pipe, a file and a log get none, by
//! construction, and the command names a file to write it to instead.
//!
//! Status goes to standard error and what a command answers -- a summary, a
//! report, a script -- to standard output, so that a pipe gets the answer and
//! nothing drawn. Where standard error is not a terminal nothing is drawn at
//! all: a finished step is still its line, and no line is ever redrawn into a
//! log -- and a step still running after thirty seconds is a line there too,
//! and again at each later bound, so that a log of a run that hangs names the
//! step that hangs (decision 0028, 2026-12-30). A display made to keep
//! ([`Output::kept`]) writes neither: it keeps the status and the answers for
//! whoever made it to read ([`Kept`]), as a test does with the work it runs in
//! its own process.

#![forbid(unsafe_code)]

mod board;
mod diagnostic;
mod disclosure;
pub mod envelope;
mod kept;
pub mod log;
mod look;
mod outcome;
mod route;
mod summary;
pub mod timeline;
pub mod vocabulary;

use std::collections::BTreeSet;
use std::io::{IsTerminal as _, Write as _};
use std::path::Path;
use std::sync::{Arc, Mutex, OnceLock, PoisonError, Weak};
use std::time::Instant;

use atomos_terminal_text::{Margins, wrap};

use timeline::Timed;

pub use diagnostic::{Diagnostic, Excerpt, Verbatim};
pub use disclosure::{DisclosedTable, Disclosure, Terminal};
pub use kept::Kept;
pub use look::{Look, duration, span};
pub use outcome::{Concluded, Ended, Outcome, StepOutcome};
pub use route::{Route, Timing};
pub use summary::{Summary, Table};

/// How far an outcome is in from the edge: under the name of the step that
/// asked it, past the step's mark and place.
const OUTCOME_INDENT: usize = 5;

/// The label before why a command failed ([`Output::error`]): where nothing
/// is drawn, the line begins with it and a space, so that a program that
/// runs another reads that program's last word after it.
pub const ERROR: &str = "error:";

/// What a shell reports for a command a closed pipe stopped: 128 and the
/// signal's number, 13.
pub const THE_READER_IS_GONE: i32 = 141;

/// Where the manual is published: the website's `manual/`, at atomos's
/// one domain (decision 0319).
pub const MANUAL: &str = concat!("https://", atomos_namespace::domain!(), "/manual/");

/// The web address of the page of the catalogue's entry `id`, in the
/// manual: what a finding said names for a person to read on (roadmap
/// M14.8). Given here, where findings are said, and not by the catalogue,
/// a shared part that links no member of atomos's but another shared part
/// (D-20261230-0011-4).
#[must_use]
pub fn warning_page(id: &str) -> String {
    format!("{MANUAL}reference/warnings/{id}.html")
}

/// The web address of the catalogue's index in the manual: every
/// identifier, each linked to its page.
#[must_use]
pub fn warnings_index() -> String {
    format!("{MANUAL}reference/warnings.html")
}

/// Where a command shows what it does.
///
/// One per process, made before anything is shown and handed to whatever
/// shows something. Cheap to clone: every clone is the same display.
#[derive(Clone)]
pub struct Output {
    shared: Arc<Shared>,
}

impl std::fmt::Debug for Output {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("Output")
            .field("verbose", &self.shared.verbose)
            .field("drawn", &self.shared.drawn)
            .finish_non_exhaustive()
    }
}

struct Shared {
    verbose: bool,
    drawn: bool,
    look: look::Look,
    /// Where every line of status goes: above the running steps' lines,
    /// where they are drawn.
    board: board::Board,
    /// How wide the terminal is now, where it is drawn: asked at each line,
    /// so that a terminal resized is laid out to at once.
    columns: Arc<dyn Fn() -> usize + Send + Sync>,
    started: Instant,
    /// The route being walked, which a log line is about.
    following: Mutex<Weak<route::Shared>>,
    /// The timeline, where one is asked for ([`Output::timed_into`]).
    timeline: OnceLock<timeline::Timeline>,
    /// Where the answers are kept, where they are: on standard output
    /// where not.
    answers: Option<kept::Buffer>,
    /// Every finding said once a run ([`Output::finding_once`]), by its
    /// entry's identifier and its text.
    said: Mutex<BTreeSet<(&'static str, String)>>,
    /// The identifiers of the findings said, each once, in the order first
    /// said: what [`Output::read_on`] names.
    read_on: Mutex<Vec<&'static str>>,
}

/// Where the status and the answers go.
enum Sink {
    /// Standard error and standard output, as every command has them.
    Standard,
    /// Kept, for whoever made the display to read.
    Kept(Kept),
}

impl Output {
    /// The display of a command, on its standard error: drawn when that is a
    /// terminal, in colour when it is and `NO_COLOR` does not say otherwise,
    /// and saying everything when `verbose`.
    #[must_use]
    #[expect(
        clippy::disallowed_methods,
        reason = "atomos-output is the one crate every tool shows what it does through (CONTRIBUTING.md §6b)"
    )]
    pub fn new(verbose: bool) -> Self {
        let drawn = std::io::stderr().is_terminal() && !dumb();
        Self::with(
            verbose,
            drawn,
            drawn && coloured(),
            &Sink::Standard,
            Arc::new(|| terminal_width(&std::io::stderr())),
        )
    }

    /// The display, its one thread -- the clock that turns its indicator and
    /// keeps a running step's time, started with the first step and stopped
    /// with the last -- started by `start`, which is handed what starts it.
    /// A program that asks for a secret on the terminal starts it apart
    /// from the terminal's signals (`atomos_tui::apart`), so that the prompt
    /// is the thread that takes them. Where `start` does not call it, the
    /// display goes on unturned and asks again with its next step. The
    /// first a display is handed holds.
    #[must_use]
    pub fn threads_started_by(
        self,
        start: impl Fn(&mut dyn FnMut()) + Send + Sync + 'static,
    ) -> Self {
        self.shared.board.starting_by(Box::new(start));
        self
    }

    /// A display that draws nothing, in no colour, and keeps every line of
    /// status and every answer it is given rather than writing them to
    /// standard error and standard output, saying everything when
    /// `verbose`: what it kept is read through the [`Kept`] returned.
    ///
    /// What a test hands the work it runs in its own process, so that what
    /// the work says reaches the test, never the test program's own
    /// streams, which libtest does not capture and the CI's job log holds.
    #[must_use]
    pub fn kept(verbose: bool) -> (Self, Kept) {
        let kept = Kept::new();
        (
            Self::with(
                verbose,
                false,
                false,
                &Sink::Kept(kept.clone()),
                Arc::new(|| look::PLAIN_WIDTH),
            ),
            kept,
        )
    }

    /// As [`Output::kept`], and drawn in place as on a terminal 80 columns
    /// wide, the width a terminal that says none is taken for, in no
    /// colour: a running step shows what it does now in a line under it.
    /// What a test of that line hands the work it runs.
    #[must_use]
    pub fn kept_drawn(verbose: bool) -> (Self, Kept) {
        let kept = Kept::new();
        (
            Self::with(
                verbose,
                true,
                false,
                &Sink::Kept(kept.clone()),
                Arc::new(|| 80),
            ),
            kept,
        )
    }

    /// A display on `sink`, `columns()` wide where it is `drawn`, on the
    /// machine's clock.
    fn with(
        verbose: bool,
        drawn: bool,
        colour: bool,
        sink: &Sink,
        columns: Arc<dyn Fn() -> usize + Send + Sync>,
    ) -> Self {
        Self::clocked(
            verbose,
            drawn,
            colour,
            sink,
            columns,
            board::Clock::system(),
        )
    }

    /// [`Output::with`], keeping the time by `clock`: the time every step
    /// begins and ends by, a running step's is drawn and said by, and a
    /// logged line is laid out with.
    #[expect(
        clippy::disallowed_methods,
        reason = "atomos-output is the one crate every tool shows what it does through (CONTRIBUTING.md §6b)"
    )]
    fn clocked(
        verbose: bool,
        drawn: bool,
        colour: bool,
        sink: &Sink,
        columns: Arc<dyn Fn() -> usize + Send + Sync>,
        clock: board::Clock,
    ) -> Self {
        let look = look::Look::new(colour);
        let (out, answers): (Box<dyn std::io::Write + Send>, _) = match sink {
            Sink::Standard => (Box::new(std::io::stderr()), None),
            Sink::Kept(kept) => (Box::new(kept.status.clone()), Some(kept.answers.clone())),
        };
        let width: Box<dyn Fn() -> usize + Send> = if drawn {
            let columns = Arc::clone(&columns);
            Box::new(move || columns())
        } else {
            Box::new(|| look::PLAIN_WIDTH)
        };
        let started = clock.now();
        Self {
            shared: Arc::new(Shared {
                verbose,
                drawn,
                look,
                board: board::Board::new(drawn, look, clock, out, width),
                columns,
                started,
                following: Mutex::new(Weak::new()),
                timeline: OnceLock::new(),
                answers,
                said: Mutex::new(BTreeSet::new()),
                read_on: Mutex::new(Vec::new()),
            }),
        }
    }

    /// Write the command's timeline into the file at `path` from now on:
    /// every step of every route as it ends, and every span of atomos's own
    /// as it closes, in the Trace Event Format, the times counted from when
    /// the display was made (roadmap M15.49): the spans it is told of
    /// ([`Output::span`]). Once: a second file asked for is not written.
    ///
    /// # Errors
    ///
    /// The file could not be made.
    pub fn timed_into(&self, path: &Path) -> Result<(), std::io::Error> {
        if self.shared.timeline.get().is_some() {
            return Ok(());
        }
        let made = timeline::Timeline::create(path, self.shared.started)?;
        let _ = self.shared.timeline.set(made);
        Ok(())
    }

    /// Say a line of the log: `message`, an instance of the catalogue's
    /// message `name` where it names one, with its own `fields` by name,
    /// said by the module `module` -- as `module_path!` names it -- at
    /// `level`. What atomos's parts say through their events
    /// (`atomos_journal::event`) comes here, handed on by the command line
    /// (`atomos_cli::events`), so that the display links no part of the
    /// product (decision 0200). Laid out between the steps with `--verbose`,
    /// `name` in brackets before it; an error whatever is asked for, and
    /// below an error what the running step is doing now, each as the
    /// message says it.
    pub fn log(
        &self,
        level: log::Level,
        module: &str,
        name: Option<&str>,
        message: &[u8],
        fields: &[(&str, &str)],
    ) {
        let record = log::Record {
            name,
            message,
            fields,
        };
        self.logged(level, module, &record);
    }

    /// A span of atomos's own work, `name` of the module `module`, from
    /// `started` until now: written into the timeline, where one is asked
    /// for ([`Output::timed_into`]).
    pub fn span(&self, name: &str, module: &str, started: Instant) {
        self.timed(|timeline| timeline.span((name, module), started));
    }

    /// Something written into the timeline, where one is asked for; what
    /// first kept it from being written is said, once.
    pub(crate) fn timed(
        &self,
        event: impl FnOnce(&timeline::Timeline) -> Result<(), timeline::Error>,
    ) {
        // Nothing to write, and nothing to say, where none was asked for.
        let written = self.shared.timeline.get().map_or(Ok(()), event);
        self.noted(written);
    }

    /// What kept the timeline from being written, said: once, since a
    /// timeline that failed tries nothing more.
    fn noted(&self, written: Result<(), timeline::Error>) {
        if let Err(error) = written {
            self.note(&atomos_error::said(&error));
        }
    }

    /// A new route's track on the timeline, named after its `title`, where
    /// a timeline is asked for.
    pub(crate) fn track(&self, title: &str) -> Option<u64> {
        let (track, named) = self.shared.timeline.get()?.track(title);
        self.noted(named);
        Some(track)
    }

    /// A route, under a title that says what the command does to what:
    /// `Build office-gateway`.
    #[must_use]
    pub fn route(&self, title: impl Into<String>) -> Route {
        Route::new(self.clone(), &title.into(), Timed::OTHER)
    }

    /// [`Output::route`], every step of which is of one phase of the
    /// command's work, `timed`, unless it says otherwise
    /// ([`Route::add_timed`]): a test's disturbances.
    #[must_use]
    pub fn route_timed(&self, title: impl Into<String>, timed: Timed) -> Route {
        Route::new(self.clone(), &title.into(), timed)
    }

    /// The summary, in its frame, answered ([`Output::answer`]): on standard
    /// output, as wide as its terminal where it is one; kept, as a file
    /// has it, where the display keeps.
    #[expect(
        clippy::disallowed_methods,
        reason = "atomos-output is the one crate every tool shows what it does through (CONTRIBUTING.md §6b)"
    )]
    pub fn summary(&self, summary: &Summary) {
        if self.shared.answers.is_some() {
            self.answer(&summary.framed(Look::new(false), look::PLAIN_WIDTH));
            return;
        }
        let width = if answered_on_a_terminal() {
            terminal_width(&std::io::stdout())
        } else {
            look::PLAIN_WIDTH
        };
        self.answer(&summary.framed(answer_look(), width));
    }

    /// What the command answers, as it is: on standard output ([`answer`]),
    /// or kept where the display keeps ([`Output::kept`]).
    pub fn answer(&self, text: &str) {
        self.answer_bytes(text.as_bytes());
    }

    /// What the command answers, as its bytes are ([`answer_bytes`]): on
    /// standard output, or kept where the display keeps.
    pub fn answer_bytes(&self, bytes: &[u8]) {
        match &self.shared.answers {
            Some(kept) => kept.append(bytes),
            None => answer_bytes(bytes),
        }
    }

    /// Standard output as the terminal a [`Disclosure`] is written to, where
    /// it is one: none where it is a pipe, a file or a socket.
    #[must_use]
    #[expect(
        clippy::disallowed_methods,
        reason = "atomos-output is the one crate every tool shows what it does through (CONTRIBUTING.md §6b)"
    )]
    pub fn terminal(&self) -> Option<Terminal> {
        std::io::stdout()
            .is_terminal()
            .then_some(Terminal { _found: () })
    }

    /// `disclosure`, in its frame, on `terminal`: the one way secret
    /// material reaches standard output (CLI-044). The frame's text is
    /// written straight to the terminal -- what standard output's stream
    /// held flushed before it, and its buffer passed by -- and wiped once
    /// it is written.
    #[expect(
        clippy::disallowed_methods,
        reason = "atomos-output is the one crate every tool shows what it does through (CONTRIBUTING.md §6b)"
    )]
    pub fn disclose(&self, disclosure: &Disclosure, _terminal: &Terminal) {
        use std::os::fd::AsFd as _;
        let width = terminal_width(&std::io::stdout());
        let text = disclosure.framed(answer_look(), width);
        let mut stream = std::io::stdout().lock();
        let written = stream
            .flush()
            .and_then(|()| stream.as_fd().try_clone_to_owned())
            .map(std::fs::File::from)
            .and_then(|mut terminal| terminal.write_all(text.expose_secret()));
        unless_the_reader_is_gone(&written);
    }

    /// Do something with nothing drawn: ask a question, between two steps.
    /// What is drawn comes back afterwards.
    pub fn suspended<R>(&self, work: impl FnOnce() -> R) -> R {
        self.shared.board.suspended(work)
    }

    /// One finding of the catalogue, said where a person sees it whatever
    /// they asked for (decision 0154, roadmap M3.114): by its entry, whose
    /// kind gives its label -- `warning[<id>]:` for what is held or met,
    /// `note[<id>]:` for information, `error[<id>]:` for a refusal -- so that
    /// no diagnostic is said without its identifier, or under another kind's
    /// label.
    pub fn finding(&self, entry: &'static atomos_catalogue::Entry, text: &str) {
        self.remembered(entry);
        self.labelled(&self.label(entry), &escaped(text));
    }

    /// One finding of the catalogue, as [`Output::finding`] says it, said
    /// once a run however often the command comes to it: a fact of what it
    /// reads, which a command that reads the same thing again would say
    /// again -- the same text of the same entry, said already, is not.
    pub fn finding_once(&self, entry: &'static atomos_catalogue::Entry, text: &str) {
        let first = self
            .shared
            .said
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .insert((entry.id, text.to_owned()));
        if first {
            self.finding(entry, text);
        }
    }

    /// The label of a finding of `entry`, in the colour of its kind.
    fn label(&self, entry: &'static atomos_catalogue::Entry) -> String {
        let label = format!("{}:", entry.label());
        match entry.kind {
            atomos_catalogue::Kind::Held | atomos_catalogue::Kind::Operational => {
                self.shared.look.warn(&label)
            }
            atomos_catalogue::Kind::Information => self.shared.look.strong(&label),
            atomos_catalogue::Kind::Refused => self.shared.look.bad(&label),
        }
    }

    /// A diagnostic as a compiler shows one ([`Diagnostic`]): the entry's
    /// label and its header, the header's later lines the hanging step in;
    /// then its parts, the marks of its gutter at that step -- what it says
    /// wrapped where it is drawn, a file's lines and a block to copy never,
    /// so that a mark stays under what it marks. Every text of it is escaped
    /// where it enters, as every foreign text is: a file's name or a key a
    /// person wrote can hold a control sequence, which is shown, never
    /// obeyed.
    pub fn diagnostic(&self, entry: &'static atomos_catalogue::Entry, diagnostic: &Diagnostic) {
        self.remembered(entry);
        let diagnostic = diagnostic.escaped();
        self.labelled(&self.label(entry), diagnostic.header());
        for line in diagnostic.laid_out(self.drawn_width()) {
            self.emit(&line);
        }
    }

    /// A finding the configuration acknowledged, with the reason it gave:
    /// still said, so that what is deliberate stays visible, and grey, so
    /// that it does not stand where what is not stands (round 16).
    pub fn acknowledged(&self, entry: &'static atomos_catalogue::Entry, because: &str) {
        self.remembered(entry);
        let label = format!("{} acknowledged:", entry.label());
        let look = self.shared.look;
        let text: Vec<String> = self
            .lines(&escaped(because), look::width(&label) + 1)
            .iter()
            .map(|line| look.dim(line))
            .collect();
        self.emit(&format!("{} {}", look.dim(&label), text.join("\n")));
    }

    /// One thing a command checked, said as soon as it is known -- a test's
    /// claim as its answer arrives: its mark, what it is, its outcome's word
    /// where the mark alone does not name it -- every outcome but held and
    /// failed: `not asked`, `held while broken` -- and why. Above whatever
    /// is drawn, under the step that asked it; on a terminal wrapped where
    /// the terminal ends, its later lines under its first, and never cut
    /// (decision 0028, 2026-12-13).
    pub fn outcome(&self, outcome: Outcome, what: &str, why: &str) {
        let why = match outcome {
            Outcome::Held | Outcome::Failed => why.to_owned(),
            named if why.is_empty() => named.to_string(),
            named => format!("{named}: {why}"),
        };
        let (what, why) = (escaped(what), escaped(&why));
        let look = self.shared.look;
        let mark = match outcome {
            Outcome::Held => look.good(outcome.mark()),
            failing if failing.fails() => look.bad(failing.mark()),
            other => look.dim(other.mark()),
        };
        let plain = if why.is_empty() {
            what.clone()
        } else {
            format!("{what}: {why}")
        };
        // What it is as it is, why in the colour of how it came out: the
        // claim's own bytes, line by line, before the rest. Each line is the
        // text from where it stands in it -- a break takes whatever spaces it
        // falls on -- so the claim ends in it where the claim ends in the text.
        let colour = |rest: &str| {
            if outcome.fails() {
                look.bad(rest)
            } else {
                look.dim(rest)
            }
        };
        let indent = OUTCOME_INDENT + 2;
        let width = self.drawn_width();
        let margins = Margins {
            first: indent,
            indent,
            hang: 0,
        };
        let mut read = 0;
        let lines: Vec<String> = wrap(&plain, width.unwrap_or(usize::MAX), margins)
            .iter()
            .enumerate()
            .map(|(number, line)| {
                // Every line but the first stands at the indent, which the
                // join below writes.
                let line = if number == 0 {
                    line.as_str()
                } else {
                    line.get(indent..).unwrap_or(line)
                };
                // A paragraph's own leading spaces stand before its text,
                // which is what is found in what was said.
                let text = line.trim_start_matches(' ');
                let lead = line.len() - text.len();
                let at = plain
                    .get(read..)
                    .and_then(|rest| rest.find(text))
                    .map_or(read, |found| read + found);
                read = at + text.len();
                let split = lead + what.len().saturating_sub(at).min(text.len());
                let (own, rest) = line.split_at_checked(split).unwrap_or((line, ""));
                if rest.is_empty() {
                    own.to_owned()
                } else {
                    format!("{own}{}", colour(rest))
                }
            })
            .collect();
        self.emit(&format!(
            "{}{mark} {}",
            " ".repeat(OUTCOME_INDENT),
            lines.join(&format!("\n{}", " ".repeat(indent)))
        ));
    }

    /// An entry a finding said names beside its own -- the held finding a
    /// stop says no acknowledgement answers -- named in the note after the
    /// last finding as a finding said is ([`Output::read_on`]).
    pub fn named(&self, entry: &'static atomos_catalogue::Entry) {
        self.remembered(entry);
    }

    /// The identifier of `entry`, kept for [`Output::read_on`] where it is
    /// not yet.
    fn remembered(&self, entry: &'static atomos_catalogue::Entry) {
        let mut said = self
            .shared
            .read_on
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        if !said.contains(&entry.id) {
            said.push(entry.id);
        }
    }

    /// How to read on about every finding said since the last time it was
    /// asked: one note after the last of them, naming each identifier once,
    /// in the order first said, and where its page is on the web -- the
    /// page the manual shows (roadmap M14.8; decision D-20261227-1912-7:
    /// the only help a command gives is `--help`), as rustc names the codes
    /// it has explanations of once after its last error. Nothing where no
    /// finding was said.
    pub fn read_on(&self) {
        let said = std::mem::take(
            &mut *self
                .shared
                .read_on
                .lock()
                .unwrap_or_else(PoisonError::into_inner),
        );
        let text = match said.as_slice() {
            [] => return,
            [one] => format!("what it means and what to do: {}", warning_page(one)),
            several => format!(
                "what each means and what to do: {}, for {}",
                warning_page("<id>"),
                several.join(", ")
            ),
        };
        self.note(&text);
    }

    /// Something worth knowing that is not wrong: a fact the command decided
    /// or found, said once.
    pub fn note(&self, text: &str) {
        self.labelled(&self.shared.look.strong("note:"), &escaped(text));
    }

    /// What an administrator has to know before anything else the command
    /// says: the velocity brake's alerts, first in every run (decision
    /// 0097).
    pub fn alert(&self, text: &str) {
        self.labelled(&self.shared.look.bad("ALERT:"), &escaped(text));
    }

    /// Lines another program wrote, relayed as it wrote them, above whatever
    /// is drawn: what a job of the CI's driver said (decision 0200). Its
    /// bytes need not be UTF-8. A line ends at a line feed, or a carriage
    /// return and a line feed, as `str::lines` has it, and so does the last
    /// where none follows; each is escaped
    /// (`atomos_terminal_text::Foreign::escaped`), so that a relayed
    /// program's escape that would move the cursor or clear the screen is
    /// shown and cannot break what is drawn.
    pub fn relayed(&self, output: impl AsRef<[u8]>) {
        for line in output.as_ref().split_inclusive(|byte| *byte == b'\n') {
            let line = line
                .strip_suffix(b"\n")
                .map_or(line, |line| line.strip_suffix(b"\r").unwrap_or(line));
            self.emit(&escaped(line));
        }
    }

    /// Why the command failed, where no entry of the catalogue names it:
    /// the last thing it says. A failure an entry names is said as that
    /// [`Output::finding`].
    pub fn error(&self, text: &str) {
        self.labelled(&self.shared.look.bad(ERROR), &escaped(text));
    }

    /// A label and a text, escaped both: the text's first line beside the
    /// label, its later lines the hanging step in ([`look::STEP`]), never at
    /// the label's width, each paragraph keeping its own indentation -- and
    /// on a terminal broken to its width, so that a line is never cut where
    /// the terminal ends.
    fn labelled(&self, label: &str, text: &str) {
        let text = self.lines(text, look::width(label) + 1).join("\n");
        self.emit(&format!("{label} {text}"));
    }

    /// `text` in the lines it is said in after a label `first` wide, its
    /// later lines with the hanging step before them: wrapped where it is
    /// drawn, at its line feeds alone where not.
    fn lines(&self, text: &str, first: usize) -> Vec<String> {
        let width = if self.shared.drawn {
            self.width()
        } else {
            usize::MAX
        };
        wrap(
            text,
            width,
            Margins {
                first,
                indent: look::STEP,
                hang: 0,
            },
        )
    }

    /// A line of status, above whatever is drawn.
    pub(crate) fn emit(&self, line: &str) {
        self.shared.board.above(line);
    }

    /// A line something logged: laid out between the steps when everything
    /// is asked for, the catalogue's name of its message before it
    /// ([`log::Record::named`]); an error whatever is asked for; and below
    /// an error, in either case, what the running step is doing now. An
    /// error and a step's line show the message alone, as the terminal has
    /// always shown them. Its message and its fields are escaped as they are
    /// said ([`log::Record::said`]).
    pub(crate) fn logged(&self, level: log::Level, module: &str, record: &log::Record<'_>) {
        let look = self.shared.look;
        let message = record.said();
        if self.shared.verbose {
            self.emit(&log::laid_out(
                look,
                self.shared
                    .board
                    .now()
                    .saturating_duration_since(self.shared.started),
                level,
                &escaped(module.as_bytes()),
                &record.named(),
            ));
        } else if level == log::Level::Error {
            self.labelled(&look.bad(ERROR), &message);
        }
        let doing = match level {
            log::Level::Error => None,
            log::Level::Info => Some(message),
            log::Level::Debug => record.doing(),
        };
        if let Some(doing) = doing {
            let following = self
                .shared
                .following
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
                .upgrade();
            if let Some(route) = following {
                route.said(&self.shared.board, &doing);
            }
        }
    }

    /// The route a log line is about from now on.
    pub(crate) fn follow(&self, route: &Arc<route::Shared>) {
        *self
            .shared
            .following
            .lock()
            .unwrap_or_else(PoisonError::into_inner) = Arc::downgrade(route);
    }

    /// The look the output was made with: its colours and its marks.
    pub(crate) fn look(&self) -> look::Look {
        self.shared.look
    }

    /// Where every line of status goes, above the running steps' lines.
    pub(crate) fn board(&self) -> &board::Board {
        &self.shared.board
    }

    /// How wide a status line is.
    pub(crate) fn width(&self) -> usize {
        if self.shared.drawn {
            (self.shared.columns)()
        } else {
            look::PLAIN_WIDTH
        }
    }

    /// How wide a status line is where it is drawn; none where it is not.
    pub(crate) fn drawn_width(&self) -> Option<usize> {
        self.shared.drawn.then(|| self.width())
    }
}

/// The look of what a command answers on standard output: in colour where
/// standard output is a terminal that draws -- `TERM` is not `dumb` -- and
/// `NO_COLOR` does not say otherwise. atomos's one colour policy (decision
/// 0156), which the display on standard error ([`Output::new`]), the
/// summary and every program that colours its answer -- the test harness's
/// `ok` and `FAILED` -- read alike.
#[must_use]
pub fn answer_look() -> Look {
    Look::new(answered_on_a_terminal() && coloured())
}

/// Whether standard output is a terminal that draws.
#[expect(
    clippy::disallowed_methods,
    reason = "atomos-output is the one crate every tool shows what it does through (CONTRIBUTING.md §6b)"
)]
fn answered_on_a_terminal() -> bool {
    std::io::stdout().is_terminal() && !dumb()
}

/// What a command answers, on standard output, as it is.
///
/// A reader that stopped listening -- `atomos validate --plan | head` -- ends
/// the command the way it ends every other tool, with the status a shell
/// reports for a closed pipe, rather than a panic over the rest of the answer.
/// A command has everything it leaves behind in place before it answers, so
/// nothing is lost by stopping there.
pub fn answer(text: &str) {
    answer_bytes(text.as_bytes());
}

/// What a command answers, on standard output, as its bytes are: an answer
/// that holds what it was asked byte for byte, a name that is no UTF-8
/// among it ([`answer`]).
#[expect(
    clippy::disallowed_methods,
    reason = "atomos-output is the one crate every tool shows what it does through (CONTRIBUTING.md §6b)"
)]
pub fn answer_bytes(bytes: &[u8]) {
    let mut out = std::io::stdout().lock();
    unless_the_reader_is_gone(&out.write_all(bytes).and_then(|()| out.flush()));
}

/// `written`, or the end of the command with the status a shell reports
/// for a closed pipe, where standard output could not be written.
fn unless_the_reader_is_gone(written: &Result<(), std::io::Error>) {
    if written.is_err() {
        std::process::exit(THE_READER_IS_GONE);
    }
}

/// What this process's command line asks of `program`, answered as
/// `atomos_arguments::invocation` answers it -- the help or the `version`
/// line on standard output, a refusal on standard error with the usage
/// status -- or the invocation to run. The one place a program's help, version
/// and refusal reach its streams, which the person or the unit that started
/// it reads, as every GNU program answers its own.
#[expect(
    clippy::disallowed_methods,
    reason = "atomos-output is the one crate every tool shows what it does through (CONTRIBUTING.md §6b)"
)]
pub fn invoked(
    program: &atomos_arguments::Program,
    version: &dyn std::fmt::Display,
) -> std::ops::ControlFlow<u8, atomos_arguments::Invocation> {
    invoked_with_refusals(program, version, &mut std::io::stderr().lock())
}

/// [`invoked`], its refusals written to `refusals` rather than plain on
/// standard error: a daemon says a refused command line in the journal, at
/// its priority and as the catalogue's entry, through a writer of the
/// journal's lines (`atomos_journal::Lines`; the coordinator's ruling of
/// 2026-12-27, coretech-r14 item 5). Its help and its version are on
/// standard output still, which the person or the unit that asked reads.
#[expect(
    clippy::disallowed_methods,
    reason = "atomos-output is the one crate every tool shows what it does through (CONTRIBUTING.md §6b)"
)]
pub fn invoked_with_refusals(
    program: &atomos_arguments::Program,
    version: &dyn std::fmt::Display,
    refusals: &mut dyn std::io::Write,
) -> std::ops::ControlFlow<u8, atomos_arguments::Invocation> {
    let (called, words) = atomos_arguments::called(program);
    atomos_arguments::invocation(
        program,
        &words,
        &atomos_arguments::Environment::of_process(program),
        &called,
        version,
        &mut std::io::stdout().lock(),
        refusals,
    )
}

/// A line of what a command answers, on standard output: [`answer`], with the
/// line's end.
#[macro_export]
macro_rules! say {
    () => {
        $crate::answer("\n")
    };
    ($($line:tt)*) => {
        $crate::answer(&format!("{}\n", format_args!($($line)*)))
    };
}

/// Another's `text` as the display shows it: escaped where it enters, before
/// it is laid out and coloured (`atomos_terminal_text::Foreign::escaped`).
pub(crate) fn escaped(text: impl AsRef<[u8]>) -> String {
    atomos_terminal_text::Foreign::new(text.as_ref()).escaped()
}

/// Whether the terminal says it can draw nothing: `TERM=dumb`, as an editor's
/// shell has it.
fn dumb() -> bool {
    std::env::var_os("TERM").is_some_and(|term| term == "dumb")
}

/// Whether colour is wanted: always, unless `NO_COLOR` says otherwise -- set
/// and not empty, as no-color.org has it.
fn coloured() -> bool {
    std::env::var_os("NO_COLOR").is_none_or(|value| value.is_empty())
}

/// The width of the terminal `stream` is, as the kernel has it -- or, where
/// it does not say, the width a terminal has by default -- and never less than
/// the narrowest a line is laid out for.
fn terminal_width(stream: &impl std::os::fd::AsFd) -> usize {
    atomos_syscall_process::termios::tcgetwinsize(stream)
        .ok()
        .map(|size| usize::from(size.ws_col))
        .filter(|columns| *columns > 0)
        .unwrap_or(80)
        .max(look::NARROWEST)
}

#[cfg(test)]
mod tests {
    //! What a command shows, read back as a log file would have it.

    use std::sync::Arc;

    use proptest::strategy::Strategy as _;

    use crate::log::Level;
    use crate::{Ended, Kept, Outcome, Output, Summary};

    /// A terminal `width` columns wide, for a display drawn in a test.
    pub(crate) fn columns(width: usize) -> Arc<dyn Fn() -> usize + Send + Sync> {
        Arc::new(move || width)
    }

    /// What was said, as text.
    fn said(kept: &Kept) -> String {
        String::from_utf8(kept.status.bytes()).expect("text")
    }

    /// Every line, with what is at its end taken off: what a step took is the one
    /// thing a test cannot know.
    fn timeless(text: &str) -> Vec<String> {
        text.lines()
            .map(|line| {
                let line = line.trim_end();
                match line.rsplit_once("  ") {
                    Some((left, right)) if right.ends_with("\u{a0}s") || right == "cached" => {
                        left.trim_end().to_owned()
                    }
                    _ => line.to_owned(),
                }
            })
            .collect()
    }

    #[test]
    fn the_route_is_said_with_its_length_and_every_step_numbered_from_one() {
        let (output, kept) = Output::kept(false);
        let route = output.route("Build gw");
        // Two steps before the rest is known, as a build reads its configuration.
        route
            .step("Read configuration", || Ok::<_, ()>(()))
            .expect("read");
        route
            .step("Derive build plan", || Ok::<_, ()>(()))
            .expect("planned");
        assert_eq!(said(&kept), "", "held until the route's length is known");
        let fetch = route.add("Lay the root filesystem");
        let install = route.add("Install packages: vim");
        route.plan();
        route.run(fetch, || Ok::<_, ()>(())).expect("fetched");
        route.begin(install);
        route.end(install, Ended::Cached);
        assert_eq!(
            timeless(&said(&kept)),
            [
                "Build gw \u{b7} 4 steps",
                " \u{2713} [1/4] Read configuration",
                " \u{2713} [2/4] Derive build plan",
                " \u{2713} [3/4] Lay the root filesystem",
                " \u{2713} [4/4] Install packages: vim",
            ]
        );
        assert!(
            said(&kept)
                .lines()
                .last()
                .is_some_and(|line| line.ends_with(" cached"))
        );
        assert_eq!(
            said(&kept).lines().nth(1).map(str::len),
            Some(100 + 2 + 1),
            "spread across the width, the check mark two bytes more than its column and the \
             no-break space of the time one"
        );
    }

    #[test]
    fn a_route_that_ends_before_its_plan_still_says_what_ended() {
        // A command that stops outside any step -- a cache nobody can say
        // where it is -- still shows the steps that had ended.
        let (output, kept) = Output::kept(false);
        let route = output.route("Build gw");
        route
            .step("Read configuration", || Ok::<_, ()>(()))
            .expect("read");
        assert_eq!(said(&kept), "", "held while the route may still be planned");
        drop(route);
        assert!(
            said(&kept).starts_with(" \u{2713} [1] Read configuration"),
            "{}",
            said(&kept)
        );
    }

    #[test]
    fn a_step_that_fails_before_the_plan_says_what_ended_before_it() {
        let (output, kept) = Output::kept(false);
        let route = output.route("Build gw");
        route
            .step("Read configuration", || Ok::<_, ()>(()))
            .expect("read");
        let failed = route.step("Derive build plan", || Err::<(), _>("no"));
        assert_eq!(failed, Err("no"));
        let text = said(&kept);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2, "{text}");
        assert!(
            lines[0].starts_with(" \u{2713} [1] Read configuration"),
            "{text}"
        );
        assert!(lines[1].starts_with("   [2] Derive build plan"), "{text}");
        assert!(lines[1].contains("failed after "), "{text}");
    }

    #[test]
    fn a_step_that_fails_on_a_planned_route_says_so_in_its_place() {
        let (output, kept) = Output::kept(false);
        let route = output.route("Write image");
        let only = route.add("Write raw image");
        route.add("never reached");
        route.plan();
        route.begin(only);
        route.bytes(only, 1, 2);
        route.fail(only);
        let text = said(&kept);
        assert!(text.starts_with("Write image \u{b7} 2 steps\n"), "{text}");
        assert!(text.contains("   [1/2] Write raw image"), "{text}");
        assert!(!text.contains("never reached"), "{text}");
    }

    #[test]
    fn one_step_is_one_step() {
        let (output, kept) = Output::kept(false);
        let route = output.route("Check");
        route.add("the one");
        route.plan();
        route.plan();
        assert_eq!(said(&kept), "Check \u{b7} 1 step\n", "and planned once");
    }

    /// Verifies: REQ-OUT-1. Technique: partition (a plain line, a tab, an
    /// escape sequence, a line a carriage return ends, a malformed byte, an
    /// empty line, no output, a carriage return no line feed follows). Oracle: specification (ECMA-48's controls
    /// shown in the escaped form).
    #[test]
    fn a_relayed_program_s_lines_are_said_as_written_with_what_moves_the_cursor_shown() {
        let (output, kept) = Output::kept(false);
        output.relayed(b"== lint\n  ok\tlint (0.4 s)\n\x1b[2Jcleared\r\n\ncaf\xe9\n");
        output.relayed("last, unended");
        output.relayed("");
        output.relayed("progress\r");
        assert_eq!(
            said(&kept),
            "== lint\n  ok\\tlint (0.4 s)\n\\x1b[2Jcleared\n\ncaf\\xe9\nlast, unended\n\
             progress\\r\n"
        );
        let (output, kept) = Output::kept(false);
        output.relayed("\n");
        assert_eq!(said(&kept), "\n", "one empty line, as str::lines has it");
    }

    #[test]
    fn a_place_that_is_not_on_the_route_changes_nothing() {
        let (output, kept) = Output::kept(false);
        let route = output.route("Check");
        route.plan();
        route.begin(7);
        route.bytes(7, 1, 2);
        route.end(7, Ended::Done);
        route.fail(8);
        // A step ended twice, or never begun, ends at once.
        let index = route.add("late");
        route.end(index, Ended::Done);
        assert_eq!(
            timeless(&said(&kept)),
            ["Check \u{b7} 0 steps", " \u{2713} [1/1] late"]
        );
        assert!(format!("{route:?}").contains("planned: true"));
    }

    #[test]
    fn the_summary_is_framed_as_wide_as_a_line_and_its_columns_line_up() {
        let mut summary = Summary::new("Build complete");
        summary
            .row(["Configuration", "gw.atomos.yaml"])
            .row(["Steps", "21 run, 0 cached"])
            .section("Files");
        summary
            .table(["File", "Format", "Size"])
            .row(["gw.efi", "UKI", "93.7 MiB"])
            .row(["gw.qcow2", "qcow2", "120.1 MiB"]);
        summary.section("Empty");
        // Eighty wide, as every line is on an eighty-column terminal: the
        // frame's right edge where the steps' times end.
        let framed = summary.framed(crate::look::Look::new(false), 80);
        let across = |count: usize| "\u{2500}".repeat(count);
        let row = |text: &str| format!("\u{2502} {text:<76} \u{2502}");
        let expected = [
            format!("\u{250c}\u{2500} Build complete {}\u{2510}", across(61)),
            row("Configuration  gw.atomos.yaml"),
            row("Steps          21 run, 0 cached"),
            format!("\u{251c}\u{2500} Files {}\u{2524}", across(70)),
            row("File      Format  Size"),
            row("gw.efi    UKI     93.7 MiB"),
            row("gw.qcow2  qcow2   120.1 MiB"),
            format!("\u{251c}\u{2500} Empty {}\u{2524}", across(70)),
            format!("\u{2514}{}\u{2518}", across(78)),
        ];
        assert_eq!(framed, format!("{}\n", expected.join("\n")));
        assert!(framed.lines().all(|line| crate::look::width(line) == 80));
    }

    #[test]
    fn a_crowded_table_gives_its_last_column_the_room() {
        // Three columns in forty: the last needs more than a third of the
        // room after the gaps, so the two before it share the rest by need
        // -- the choice whole, the name no more than a third -- and the last
        // has what is left.
        let mut summary = Summary::new("Decided");
        summary.table(["What", "Choice", "Why"]).row([
            "a name far wider than a third",
            "a choice",
            "and a reason that has to wrap",
        ]);
        let framed = summary.framed(crate::look::Look::new(false), 44);
        let lines: Vec<&str> = framed.lines().collect();
        assert!(
            lines.iter().all(|line| line.chars().count() == 44),
            "{framed}"
        );
        assert_eq!(
            lines[1..5],
            [
                inside("What          Choice    Why", 44),
                inside("a name far    a choice  and a reason", 44),
                inside(
                    &format!("wider than a{}that has to wrap", " ".repeat(12)),
                    44
                ),
                inside("third", 44),
            ],
            "{framed}"
        );
    }

    #[test]
    fn a_summary_wider_than_the_terminal_wraps_its_last_column() {
        let mut summary = Summary::new("Valid");
        summary
            .row([
                "decided",
                "a long reason that does not fit on one line of this",
            ])
            .section("Second")
            .line("only");
        let framed = summary.framed(crate::look::Look::new(false), 32);
        let lines: Vec<&str> = framed.lines().collect();
        assert!(
            lines.iter().all(|line| line.chars().count() == 32),
            "every line as wide as the frame:\n{framed}"
        );
        assert!(
            lines[1].starts_with("\u{2502} decided  a long reason"),
            "{framed}"
        );
        assert!(
            lines[2].starts_with("\u{2502}          does not fit"),
            "{framed}"
        );
    }

    /// The build's rows of files, as `atomos build` says them: the format,
    /// the size, and the path -- wider here than the room its column has.
    fn files(path: &str) -> Summary {
        let mut summary = Summary::new("Build complete");
        summary
            .row(["Configuration", "runner.atomos.yaml"])
            .section("Files");
        summary
            .table(["File", "Size", "Path"])
            .row(["uki", "201.7 MiB (211534336 bytes)", "/srv/image.efi"])
            .row(["verity", "4.5 MiB (4759552 bytes)", path])
            .row(["record", "", "/srv/image.manifest.json"]);
        summary
    }

    /// The lines of a frame, as they are drawn: colour taken out.
    fn drawn_lines(framed: &str) -> Vec<String> {
        crate::board::tests::screen(framed.as_bytes())
            .into_iter()
            .filter(|line| !line.is_empty())
            .collect()
    }

    /// A line inside a frame `width` wide, holding `text`.
    fn inside(text: &str, width: usize) -> String {
        let padding = " ".repeat((width - 4).saturating_sub(crate::look::width(text)));
        format!("\u{2502} {text}{padding} \u{2502}")
    }

    #[test]
    fn a_path_wider_than_its_column_is_whole_on_a_line_of_its_own_across_the_frame() {
        // The laptop's: no terminal, a hundred columns, and a path no
        // column beside a size has room for. Set under its row from the
        // frame's left edge, it has the frame's whole width.
        let path = "/var/tmp/atomos-qemu-3fe239-backup-written/image.root-verity.raw";
        for (look, width) in [
            (crate::look::Look::new(false), crate::look::PLAIN_WIDTH),
            (crate::look::Look::new(true), crate::look::PLAIN_WIDTH),
            (crate::look::Look::new(true), 80),
        ] {
            let framed = files(path).framed(look, width);
            let lines = drawn_lines(&framed);
            let at = lines
                .iter()
                .position(|line| line.starts_with("\u{2502} verity  "))
                .unwrap_or_else(|| panic!("the row:\n{framed}"));
            assert_eq!(
                lines[at..at + 3],
                [
                    inside("verity  4.5 MiB (4759552 bytes)", width),
                    inside(path, width),
                    inside(
                        &format!("record{}/srv/image.manifest.json", " ".repeat(31)),
                        width
                    ),
                ],
                "the path whole and at the left edge, the next row after it:\n{framed}"
            );
            assert!(
                lines.iter().all(|line| crate::look::width(line) == width),
                "every line as wide as the frame:\n{framed}"
            );
        }
    }

    #[test]
    fn a_path_wider_than_the_frame_runs_past_its_edge_whole() {
        let path = format!("/var/tmp/{}/image.raw", "a-very-long-name-".repeat(4));
        for width in [40, 60] {
            let framed = files(&path).framed(crate::look::Look::new(false), width);
            let lines = drawn_lines(&framed);
            let line = lines
                .iter()
                .find(|line| line.contains(&path))
                .unwrap_or_else(|| panic!("the path whole:\n{framed}"));
            assert_eq!(
                line.as_str(),
                format!("\u{2502} {path} \u{2502}"),
                "from the left edge, the frame's right edge after it:\n{framed}"
            );
            assert!(
                lines
                    .iter()
                    .filter(|line| !line.contains(&path))
                    .all(|line| crate::look::width(line) == width),
                "{framed}"
            );
        }
    }

    #[test]
    fn a_long_name_before_the_last_column_takes_a_line_and_widens_no_column() {
        // A table of claims, crowded at eighty columns: the reasons need
        // more than a third of the room, so the names and levels share the
        // rest by need, the levels whole and the names a third at most. The
        // one name wider than that is on a line of its own; the rows around
        // it keep their columns, as wide as what they hold, and the reasons
        // stay on one line.
        let mut summary = Summary::new("Expectations");
        summary
            .table(["Claim", "Level", "From"])
            .row([
                "identity:image_id",
                "level One",
                "from atomos.project.yaml: machines.name:32",
            ])
            .row([
                "kiosk:shows/an-application-by-its-command",
                "level Three",
                "from kiosk.command:12",
            ])
            .row([
                "system:fqdn",
                "level Three",
                "from atomos.project.yaml: domain:9",
            ]);
        let framed = summary.framed(crate::look::Look::new(false), 80);
        let lines: Vec<&str> = framed.lines().collect();
        assert_eq!(
            lines[1..6],
            [
                inside("Claim              Level        From", 80),
                inside(
                    "identity:image_id  level One    from atomos.project.yaml: machines.name:32",
                    80
                ),
                inside("kiosk:shows/an-application-by-its-command", 80),
                inside(
                    &format!("{}level Three  from kiosk.command:12", " ".repeat(19)),
                    80
                ),
                inside(
                    "system:fqdn        level Three  from atomos.project.yaml: domain:9",
                    80
                ),
            ],
            "{framed}"
        );
        // Where the row fits -- at a hundred and twenty -- each column is
        // as wide as its widest cell, and a row is a line.
        let framed = summary.framed(crate::look::Look::new(false), 120);
        assert_eq!(framed.lines().count(), 6, "{framed}");
    }

    #[test]
    fn a_cell_set_on_its_own_lines_stays_between_the_cells_around_it() {
        // In the middle of its row, wider than its column: after what is
        // before it, before what is after it, and wrapped across the whole
        // frame where it has words to wrap at.
        let mut summary = Summary::new("Ordered");
        summary
            .table(["One", "Two", "Three"])
            .row(["first", "short", "the last of a wide row"])
            .row([
                "second",
                "a-middle-cell-wider-than-its-share and more",
                "after",
            ]);
        let framed = summary.framed(crate::look::Look::new(false), 44);
        let lines: Vec<&str> = framed.lines().collect();
        assert_eq!(
            lines[2..6],
            [
                inside("first   short  the last of a wide row", 44),
                inside("second", 44),
                inside("a-middle-cell-wider-than-its-share and", 44),
                inside("more", 44),
            ],
            "{framed}"
        );
        assert_eq!(
            lines[6],
            inside(&format!("{}after", " ".repeat(15)), 44),
            "{framed}"
        );
    }

    #[test]
    fn a_number_stays_on_the_line_of_its_unit_where_a_cell_wraps() {
        let mut summary = Summary::new("Cache");
        // "3.2" would end the first line, were the space before "GB" one
        // to break at.
        summary.row(["Holds", "kept, used lately 3.2\u{a0}GB"]);
        let framed = summary.framed(crate::look::Look::new(false), 32);
        let lines: Vec<&str> = framed.lines().collect();
        assert_eq!(
            lines[1..3],
            [
                inside("Holds  kept, used lately", 32),
                inside("       3.2\u{a0}GB", 32),
            ],
            "{framed}"
        );
    }

    #[test]
    fn no_line_of_the_frame_is_empty_and_two_spaces_are_only_a_gap() {
        // A row with nothing in it, and an empty label beside a path set on
        // a line of its own -- the vault's rows under a heading: neither
        // leaves an empty line. A cell's own run of spaces is one space, so
        // that two are always the gap between columns.
        let path = format!("/srv/{}/key.txt", "deep".repeat(12));
        let mut summary = Summary::new("Kept");
        summary
            .row(["Vault", "sealed  for   two"])
            .row(["", ""])
            .row([String::new(), path.clone()])
            .row(["Key", "kept\n\nhere"]);
        let framed = summary.framed(crate::look::Look::new(false), 44);
        let lines: Vec<&str> = framed.lines().collect();
        assert_eq!(
            lines[1..lines.len() - 1],
            [
                inside("Vault  sealed for two", 44),
                inside(&path, 44),
                inside("Key    kept", 44),
                inside("       here", 44),
            ],
            "{framed}"
        );
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Whatever a summary holds and however wide its frame, every word of
        /// every cell is on a line of it, whole; no line inside the frame is
        /// empty; and every line is as wide as the frame -- which is never
        /// narrower than twenty-four, twenty inside -- but a line that is one
        /// word wider than the frame has room for, which runs past its edge.
        #[test]
        fn a_summary_cuts_no_word(
            rows in (1_usize..5).prop_flat_map(|columns| proptest::collection::vec(
                proptest::collection::vec(
                    "[a-z/.-]{0,24}( {1,2}[a-z/.-]{1,24}){0,4}",
                    columns..=columns,
                ),
                1..6,
            )),
            width in 20_usize..120,
        ) {
            let summary = Summary::laid("Laid out", &rows);
            let framed = summary.framed(crate::look::Look::new(false), width);
            let said: std::collections::BTreeSet<&str> = framed
                .lines()
                .flat_map(str::split_whitespace)
                .collect();
            for word in rows.iter().flatten().flat_map(|cell| cell.split_whitespace()) {
                proptest::prop_assert!(said.contains(word), "{} in\n{}", word, framed);
            }
            let drawn = width.max(24);
            for line in framed.lines() {
                let wide = crate::look::width(line);
                let text = line.trim_start_matches("\u{2502} ").trim_end_matches(" \u{2502}");
                proptest::prop_assert!(!text.trim().is_empty(), "an empty line:\n{}", framed);
                proptest::prop_assert!(
                    wide == drawn
                        || (wide > drawn
                            && !text.contains(' ')
                            && crate::look::width(text) > drawn - 4),
                    "{:?} at {}:\n{}", line, width, framed
                );
            }
        }
    }

    /// Verifies: REQ-CI-6115. Technique: scenario -- status and
    /// answers said through a display that keeps. Oracle: the module's
    /// split -- status where standard error would have it, every answer,
    /// the summary framed as a file has it, where standard output would.
    #[test]
    fn a_kept_display_keeps_its_status_apart_from_its_answers() {
        let (output, kept) = Output::kept(false);
        output.note("a fact");
        output.error("closes failed");
        output.answer("FAIL\tan answer\n");
        output.answer_bytes(b"\xffbytes\n");
        let mut summary = Summary::new("Run");
        summary.row(["format/rustfmt", "failed"]);
        output.summary(&summary);
        assert_eq!(kept.status(), "note: a fact\nerror: closes failed\n");
        assert_eq!(
            kept.answered(),
            format!(
                "FAIL\tan answer\n\u{fffd}bytes\n{}",
                summary.framed(crate::look::Look::new(false), crate::look::PLAIN_WIDTH)
            )
        );
    }

    /// What [`a_display_of_the_standard_streams_answers_on_standard_output`]
    /// starts its child with: it answers through the standard streams.
    const ANSWERING: &str = "ATOMOS_OUTPUT_TEST_ANSWERING";

    /// Verifies: REQ-CI-6115. Technique: scenario, in a child of the test's
    /// own whose standard output is read. Oracle: the module's split -- a
    /// display that does not keep answers on standard output, as it is, and
    /// its summary after it, in its frame, as a file has it; the free
    /// [`crate::answer`] and `say!` after them, as they are.
    #[test]
    fn a_display_of_the_standard_streams_answers_on_standard_output() {
        let mut summary = Summary::new("Answered");
        summary.row(["Key", "value"]);
        if std::env::var_os(ANSWERING).is_some() {
            let output = Output::new(false);
            output.answer("an answer\n");
            output.summary(&summary);
            crate::answer("a free answer\n");
            crate::say!("a said {}", "line");
            crate::say!();
            return;
        }
        let said = atomos_testkit::run::test_output(
            "tests::a_display_of_the_standard_streams_answers_on_standard_output",
            ANSWERING,
            "1",
            atomos_testkit::timeout::Timeout::Start,
        )
        .expect("the child ran");
        let answered = String::from_utf8_lossy(&said.stdout);
        assert!(said.status.success(), "{answered}");
        assert!(
            answered.contains(&format!(
                "an answer\n{}a free answer\na said line\n\n",
                summary.framed(crate::look::Look::new(false), crate::look::PLAIN_WIDTH)
            )),
            "{answered}"
        );
    }

    #[test]
    fn an_outcome_is_its_mark_what_it_is_and_why_where_it_did_not_hold() {
        let (output, kept) = Output::kept(false);
        output.outcome(Outcome::Held, "ssh:reachable/private", "");
        output.outcome(Outcome::Failed, "dns:reaches/9.9.9.9", "nothing matched");
        output.outcome(Outcome::NotBuilt, "vault:sealed", "the installer seals it");
        output.outcome(Outcome::Invalid, "drag", "too few frames");
        assert_eq!(
            said(&kept),
            "     \u{2713} ssh:reachable/private\n     \u{2717} dns:reaches/9.9.9.9: nothing \
             matched\n     - vault:sealed: not built: the installer seals it\n     ? drag: \
             invalid: too few frames\n"
        );
    }

    /// Requirement: every outcome is drawn with its own mark and, where the
    /// mark alone does not name it, its word, in the colour of a failure
    /// exactly where it fails the run -- a held claim green, what has no
    /// verdict or nothing to judge dim. Technique:
    /// exhaustive over the vocabulary. Oracle: `Outcome::mark` and
    /// `Outcome::fails`, the standard's table.
    #[test]
    fn every_outcome_is_drawn_with_its_mark_and_the_colour_of_its_weight() {
        let look = crate::Look::new(true);
        for outcome in Outcome::ALL {
            let kept = Kept::new();
            let output = Output::with(
                false,
                false,
                true,
                &crate::Sink::Kept(kept.clone()),
                columns(80),
            );
            output.outcome(outcome, "a:claim", "why");
            let mark = match outcome {
                Outcome::Held => look.good(outcome.mark()),
                _ if outcome.fails() => look.bad(outcome.mark()),
                _ => look.dim(outcome.mark()),
            };
            let text = match outcome {
                Outcome::Held | Outcome::Failed => ": why".to_owned(),
                named => format!(": {named}: why"),
            };
            let why = if outcome.fails() {
                look.bad(&text)
            } else {
                look.dim(&text)
            };
            assert_eq!(
                said(&kept),
                format!("     {mark} a:claim{why}\n"),
                "{outcome:?}"
            );
        }
    }

    #[test]
    fn an_outcome_wraps_where_the_terminal_ends_whole_and_coloured_after() {
        let kept = Kept::new();
        let output = Output::with(
            false,
            true,
            true,
            &crate::Sink::Kept(kept.clone()),
            columns(80),
        );
        let path = format!("/var/tmp/{}/image.root-verity.raw", "deep".repeat(20));
        output.outcome(
            Outcome::Failed,
            "services:ntp/dmz",
            &format!("{}{path}", "udp/123 does not answer ".repeat(5)),
        );
        let drawn = kept.status.bytes();
        let screen = crate::board::tests::screen(&drawn);
        let first = screen
            .iter()
            .position(|line| line.contains("services:ntp/dmz"))
            .expect("said");
        let said: Vec<&str> = screen[first..]
            .iter()
            .map(|line| line.trim_end())
            .take_while(|line| !line.is_empty())
            .collect();
        assert!(said.len() > 2, "wrapped, not cut: {said:?}");
        assert!(
            said.iter().all(|line| !line.contains('\u{2026}')),
            "{said:?}"
        );
        assert!(
            said.iter().skip(1).all(|line| line.starts_with("       ")),
            "its later lines under its first: {said:?}"
        );
        assert!(
            said.iter().any(|line| line.trim_start() == path),
            "the path wider than the terminal whole, on a line of its own: {said:?}"
        );
        assert!(
            said.iter()
                .filter(|line| !line.contains(&path))
                .all(|line| crate::look::width(line) <= output.width()),
            "{said:?}"
        );
        // Red from the reason on, the claim itself as it is.
        let text = String::from_utf8_lossy(&drawn);
        assert!(text.contains("services:ntp/dmz\u{1b}["), "{text:?}");
    }

    #[test]
    fn a_claim_wider_than_its_line_keeps_its_own_colour_across_the_break() {
        let kept = Kept::new();
        let output = Output::with(
            false,
            true,
            true,
            &crate::Sink::Kept(kept.clone()),
            columns(80),
        );
        let claim = "a claim of many words ".repeat(6);
        output.outcome(Outcome::Held, claim.trim_end(), "");
        let drawn = kept.status.bytes();
        let text = String::from_utf8_lossy(&drawn);
        assert!(
            !text.contains("\u{1b}[2m"),
            "nothing dimmed: all of it is the claim's own: {text:?}"
        );
        let screen = crate::board::tests::screen(&drawn);
        assert!(
            screen.iter().filter(|line| line.contains("claim")).count() > 1,
            "{screen:?}"
        );
    }

    #[test]
    fn a_break_that_takes_a_run_of_spaces_moves_no_colour_and_splits_no_character() {
        // At eighty columns a line of the claim holds seventy-three: the
        // break after its first word takes four of its seven spaces, and
        // the claim ends four bytes into the next line, before a reason
        // whose first character is two bytes long.
        let kept = Kept::new();
        let output = Output::with(
            false,
            true,
            true,
            &crate::Sink::Kept(kept.clone()),
            columns(80),
        );
        let claim = format!("{}{}tail", "w".repeat(70), " ".repeat(7));
        output.outcome(Outcome::Failed, &claim, "\u{e9}t\u{e9} gone");
        let drawn = kept.status.bytes();
        let text = String::from_utf8_lossy(&drawn);
        assert!(
            text.contains(&format!("\n{}tail\u{1b}[", " ".repeat(7))),
            "the claim as it is, red from the reason on: {text:?}"
        );
        let screen = crate::board::tests::screen(&drawn);
        assert!(
            screen
                .iter()
                .any(|line| line.trim() == "tail: \u{e9}t\u{e9} gone"),
            "{screen:?}"
        );
    }

    /// An entry of each kind, as the catalogue declares one.
    const fn of(id: &'static str, kind: atomos_catalogue::Kind) -> atomos_catalogue::Entry {
        atomos_catalogue::Entry {
            id,
            category: atomos_catalogue::Category::Security,
            kind,
            known: atomos_catalogue::Known::Configuration,
            subject: None,
            title: "A finding",
            impact: None,
            explanation: atomos_catalogue::Explanation::Written(&atomos_catalogue::Written {
                says: "It says something.",
                matters: "It matters.",
                example: None,
                remedy: "Mend it.",
            }),
            message_id: None,
        }
    }
    static HELD: atomos_catalogue::Entry = of("root-over-ssh", atomos_catalogue::Kind::Held);
    static MET: atomos_catalogue::Entry = of("not-kept", atomos_catalogue::Kind::Operational);
    static INFORMATION: atomos_catalogue::Entry =
        of("package-unit-disabled", atomos_catalogue::Kind::Information);
    static REFUSED: atomos_catalogue::Entry =
        of("below-image-minimum", atomos_catalogue::Kind::Refused);

    #[test]
    fn an_acknowledged_warning_is_said_with_its_reason_under_its_label() {
        // Requirement: an acknowledged finding is said with its entry's
        // label and its reason (round 16). Oracle: the label's form.
        let (output, kept) = Output::kept(false);
        output.acknowledged(&HELD, "the console\nis remote");
        assert_eq!(
            said(&kept),
            "warning[root-over-ssh] acknowledged: the console\n  is remote\n"
        );
    }

    #[test]
    fn a_diagnostic_s_body_is_said_line_by_line_as_it_is() {
        // Requirement: a refusal's excerpt keeps its mark under what it
        // marks (D-20261225-0413-6). Oracle: rustc's layout.
        let (output, kept) = Output::kept(false);
        let mut refused = crate::Diagnostic::new("a: refused");
        refused.place("f.yaml:1:4").excerpt(crate::Excerpt {
            number: 1,
            text: "a: *".to_owned(),
            marked: 3..4,
            primary: true,
            note: None,
        });
        output.diagnostic(&REFUSED, &refused);
        assert_eq!(
            said(&kept),
            "error[below-image-minimum]: a: refused\n --> f.yaml:1:4\n  |\n1 | a: *\n  |    ^\n"
        );
    }

    #[test]
    fn a_drawn_diagnostic_wraps_what_it_says_and_never_its_block() {
        // Requirement: a text to copy is never wrapped or re-indented, and
        // what a diagnostic says keeps its marks at its lines' start (the
        // brief's items 1 and 2). Technique: boundary (forty columns, the
        // narrowest). Oracle: the block's lines, whole, at one indent.
        let kept = Kept::new();
        let output = Output::with(
            false,
            true,
            false,
            &crate::Sink::Kept(kept.clone()),
            columns(80),
        );
        let mut held = crate::Diagnostic::new(
            "web.atomos.yaml: warning[reached-from-the-internet] holds the build",
        );
        held.place("web.atomos.yaml, line 20, services.speaks")
            .said("mend it -- docs/warnings/reached-from-the-internet.md says how -- or acknowledge it")
            .block(crate::Verbatim::new(
                "acknowledge:\n  - warning: reached-from-the-internet\n    subject: service console\n",
            ));
        output.diagnostic(&HELD, &held);
        let screen = crate::board::tests::screen(&kept.status.bytes());
        let lines: Vec<&str> = screen
            .iter()
            .map(|line| line.trim_end())
            .filter(|line| !line.is_empty())
            .collect();
        assert!(
            lines.iter().any(|line| line.starts_with(" --> ")),
            "{lines:#?}"
        );
        assert!(
            lines.iter().any(|line| line.starts_with("  = mend it")),
            "{lines:#?}"
        );
        let at = lines
            .iter()
            .position(|line| line.trim() == "acknowledge:")
            .expect("the block");
        assert_eq!(
            lines[at..at + 3],
            [
                "      acknowledge:",
                "        - warning: reached-from-the-internet",
                "          subject: service console",
            ],
            "the block as given, a step in from the text before it: {lines:#?}"
        );
        assert!(
            lines[..at]
                .iter()
                .all(|line| crate::look::width(line) <= output.width()),
            "what is said wrapped at the terminal: {lines:#?}"
        );
        assert!(
            lines[1..at]
                .iter()
                .all(|line| line.starts_with("  ") || line.starts_with(" -->")),
            "every later line the step in: {lines:#?}"
        );
    }

    #[test]
    fn a_block_to_copy_is_whole_at_forty_eighty_and_a_hundred_and_twenty_columns() {
        // Requirement: the review of outputforms, finding 1 -- a refusal's
        // lines to copy, a machine's hardware held until acknowledged, are
        // a block laid out as written, never broken where the terminal
        // ends; what is said around them is. Technique: boundary -- the
        // narrowest terminal, the usual, a wide one. Oracle: the block's
        // lines, whole and in order, and every other line inside the
        // terminal.
        let block = [
            "acknowledge:",
            "  - warning: below-recommended-capabilities",
            "    because: <why this machine is right anyway>",
        ];
        for width in [40, 80, 120] {
            let kept = Kept::new();
            let output = Output::with(
                false,
                true,
                false,
                &crate::Sink::Kept(kept.clone()),
                columns(width),
            );
            let mut held = crate::Diagnostic::new(
                "the machine's hardware raises what the configuration does not acknowledge -- \
                 the processor lacks aes -- mend it, or acknowledge in the machine's file, each \
                 with why this machine is right anyway: below-recommended-capabilities",
            );
            held.said("in the machine's file, each with its reason:")
                .block(crate::Verbatim::new(&block.join("\n")));
            output.diagnostic(&HELD, &held);
            let screen = crate::board::tests::screen(&kept.status.bytes());
            let lines: Vec<&str> = screen
                .iter()
                .map(|line| line.trim_end())
                .filter(|line| !line.is_empty())
                .collect();
            let at = lines
                .iter()
                .position(|line| line.trim() == "acknowledge:")
                .expect("the block");
            let indent = " ".repeat(6);
            assert_eq!(
                lines[at..],
                block.map(|line| [indent.as_str(), line].concat()),
                "{width} columns, the block as given at one indent: {lines:#?}"
            );
            assert!(
                lines[..at]
                    .iter()
                    .all(|line| crate::look::width(line) <= width),
                "{width} columns, what is said wrapped: {lines:#?}"
            );
        }
    }

    #[test]
    fn a_diagnostic_s_body_shows_a_control_sequence_and_never_obeys_it() {
        // Requirement: another's text is escaped where it enters the display
        // (this crate's rule); a key or a file's name in a refusal is foreign.
        // Technique: error guessing -- an escape that clears the screen in a
        // file's name. Oracle: the escaped form the finding's text takes.
        let (output, kept) = Output::kept(false);
        let mut refused = crate::Diagnostic::new("a\u{1b}[2J: refused");
        refused
            .place("f\u{1b}[2J.yaml:1:4")
            .excerpt(crate::Excerpt {
                number: 1,
                text: "a\u{1b}[2J: *".to_owned(),
                marked: 0..1,
                primary: true,
                note: Some("\u{1b}[2J".to_owned()),
            })
            .said("found \u{1b}[2J")
            .block(crate::Verbatim::new("key: \u{1b}[2J"));
        output.diagnostic(&REFUSED, &refused);
        let said = said(&kept);
        assert!(!said.contains('\u{1b}'), "{said:?}");
        assert_eq!(said.matches("\\x1b[2J").count(), 6, "{said}");
    }

    #[test]
    fn a_label_s_text_continues_the_step_in_and_a_paragraph_keeps_its_indentation() {
        // Requirement: a continuation of a labelled text hangs a fixed step,
        // never the label's width, and a paragraph keeps its own leading
        // spaces (the brief's item 2). Technique: boundary (a terminal of
        // eighty columns, the default where it says none; a label of
        // thirty-three). Oracle: the step's column.
        static LONG: atomos_catalogue::Entry =
            of("finding-not-acknowledged", atomos_catalogue::Kind::Refused);
        let kept = Kept::new();
        let output = Output::with(
            false,
            true,
            false,
            &crate::Sink::Kept(kept.clone()),
            columns(80),
        );
        output.finding(
            &LONG,
            &format!(
                "{}\n  - an item of its own, indented as written",
                "word ".repeat(30)
            ),
        );
        let screen = crate::board::tests::screen(&kept.status.bytes());
        let lines: Vec<&str> = screen
            .iter()
            .map(|line| line.trim_end())
            .filter(|line| !line.is_empty())
            .collect();
        assert!(
            lines[0].starts_with("error[finding-not-acknowledged]: word word"),
            "{lines:#?}"
        );
        assert!(lines[0].len() <= 80, "{lines:#?}");
        assert!(
            lines[1..lines.len() - 1]
                .iter()
                .all(|line| line.starts_with("  word")),
            "the later lines two in, not thirty-three: {lines:#?}"
        );
        assert_eq!(
            lines.last().copied(),
            Some("    - an item of its own, indented as written"),
            "its own two spaces after the step: {lines:#?}"
        );
    }

    #[test]
    fn a_warning_s_later_lines_stand_the_step_in() {
        let (output, kept) = Output::kept(false);
        output.finding(&MET, "first\nsecond");
        output.note("a fact");
        output.finding(&INFORMATION, "one\ntwo");
        output.finding(&REFUSED, "memory\nshort");
        output.finding(&HELD, "root");
        output.error("why");
        output.alert("blocked\nuntil approved");
        assert_eq!(
            said(&kept),
            "warning[not-kept]: first\n  second\nnote: a fact\n\
             note[package-unit-disabled]: one\n  two\n\
             error[below-image-minimum]: memory\n  short\n\
             warning[root-over-ssh]: root\nerror: why\n\
             ALERT: blocked\n  until approved\n"
        );
    }

    /// Verifies: decision 0154. Technique: partition. Oracle: specification.
    ///
    /// The same entry and text again, through a clone of the display too;
    /// the same text of another entry; another text of the same entry: a
    /// finding said once a run is said the first time alone, and one said
    /// by [`Output::finding`] whenever it is.
    #[test]
    fn a_finding_said_once_a_run_is_said_the_first_time_alone() {
        let (output, kept) = Output::kept(false);
        output.finding_once(&MET, "the same");
        output.clone().finding_once(&MET, "the same");
        output.finding_once(&HELD, "the same");
        output.finding_once(&MET, "another");
        output.finding_once(&MET, "the same");
        output.finding(&MET, "the same");
        assert_eq!(
            said(&kept),
            "warning[not-kept]: the same\nwarning[root-over-ssh]: the same\n\
             warning[not-kept]: another\nwarning[not-kept]: the same\n"
        );
    }

    /// Verifies: REQ-OBSERVE-400. Technique: partition -- no finding, one,
    /// several with one said twice, one acknowledged and two named beside
    /// another's. Oracle:
    /// specification -- one note after the last, each identifier once in
    /// the order first said, and where its page is.
    #[test]
    fn every_finding_said_is_named_once_with_how_to_read_on_after_the_last() {
        let (output, kept) = Output::kept(false);
        output.note("a fact");
        output.read_on();
        assert_eq!(
            said(&kept),
            "note: a fact
"
        );
        let (output, kept) = Output::kept(false);
        output.finding(&REFUSED, "memory");
        output.read_on();
        assert_eq!(
            said(&kept),
            "error[below-image-minimum]: memory
note: what it means and what to do: \
             https://atomos.ts13.de/manual/reference/warnings/below-image-minimum.html
"
        );
        let (output, kept) = Output::kept(false);
        output.finding(&MET, "first");
        output.acknowledged(&HELD, "remote");
        output.finding(&MET, "again");
        output.finding(&INFORMATION, "one");
        // An entry a finding names beside its own is named once, as one
        // said is: never a second time, said or named.
        output.named(&HELD);
        output.named(&REFUSED);
        output.read_on();
        // Asked again, nothing more has been said.
        output.read_on();
        assert_eq!(
            said(&kept).lines().last(),
            Some(
                "note: what each means and what to do: \
                 https://atomos.ts13.de/manual/reference/warnings/<id>.html, for not-kept, \
                 root-over-ssh, package-unit-disabled, below-image-minimum"
            )
        );
        assert_eq!(said(&kept).matches("note: what").count(), 1);
    }

    /// Run `log` with a display, and answer what it said.
    fn heard(verbose: bool, log: impl FnOnce(&Output)) -> String {
        let (output, kept) = Output::kept(verbose);
        log(&output);
        said(&kept)
    }

    /// Verifies: REQ-OUT-6. Technique: partition. Oracle: specification --
    /// without `--verbose` an error is said as an error, as its message
    /// says it, the catalogue's name of the message not before it, its
    /// fields after it, and nothing quieter; the classes are the three
    /// levels, and an error of a message the catalogue names and one of
    /// none.
    #[test]
    fn without_verbose_only_errors_are_said_as_their_message_says_them() {
        let text = heard(false, |output| {
            output.log(
                Level::Debug,
                "atomos_engine",
                Some("step-ran"),
                b"debugging",
                &[],
            );
            output.log(Level::Info, "atomos_engine", None, b"informing", &[]);
            output.log(
                Level::Error,
                "atomos_engine",
                Some("stage-overran"),
                b"an error",
                &[("ENTRY", "x")],
            );
            output.log(Level::Error, "atomos_engine", None, b"another", &[]);
        });
        assert_eq!(
            text, "error: an error ENTRY=x\nerror: another\n",
            "fields after the message, the name nowhere"
        );
    }

    /// Verifies: REQ-OUT-6. Technique: partition. Oracle: specification --
    /// each line's word and part, and the second line's indent. With
    /// `--verbose` every line is laid out under the word of its level --
    /// when, how loud, which part of atomos without the name every part
    /// starts with, what -- and a message's later lines under its first;
    /// the classes are the three levels, a message of two lines, one of
    /// fields alone, one the catalogue names -- its name in brackets before
    /// it -- and a part of another's.
    #[test]
    fn with_verbose_every_line_is_laid_out() {
        let text = heard(true, |output| {
            output.log(
                Level::Debug,
                "atomos_engine::sandbox",
                None,
                b"first\nsecond",
                &[],
            );
            output.log(Level::Debug, "atomos_engine", None, b"", &[("COUNT", "3")]);
            output.log(Level::Info, "atomos_engine", None, b"informing", &[]);
            output.log(
                Level::Info,
                "atomos_engine",
                Some("step-ran"),
                b"named",
                &[],
            );
            output.log(Level::Error, "atomos_engine", None, b"an error", &[]);
            output.log(Level::Info, "elsewhere", None, b"theirs", &[]);
        });
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 7, "{text}");
        assert!(
            lines[0].ends_with(" debug engine::sandbox  first"),
            "{text}"
        );
        let indent = lines[0].find("first").expect("the message");
        assert_eq!(lines[1], format!("{}second", " ".repeat(indent)));
        assert!(
            lines[2].ends_with(" debug engine           COUNT=3"),
            "{text}"
        );
        assert!(lines[3].contains(" info  "), "{text}");
        assert!(
            lines[4].ends_with(" info  engine           [step-ran] named"),
            "{text}"
        );
        assert!(lines[5].contains(" error "), "{text}");
        assert!(lines[6].ends_with(" elsewhere        theirs"), "{text}");
    }

    /// Verifies: REQ-OUT-6. Technique: state-transition. Oracle:
    /// specification -- a line said before a route, while its step runs and
    /// after the route ended is said harmlessly: without `--verbose`, none
    /// of them is a line of its own.
    #[test]
    fn a_line_logged_while_a_step_runs_is_what_it_does_now() {
        // Nothing is drawn here, so what the step shows is not to be seen; what
        // is checked is that saying it to a route, running or not, is harmless.
        let (output, kept) = Output::kept(false);
        let route = output.route("Build gw");
        let index = route.add("Install packages: vim");
        route.plan();
        output.log(Level::Info, "atomos_engine", None, b"before", &[]);
        route.begin(index);
        output.log(Level::Debug, "atomos_engine", None, b"Unpacking vim", &[]);
        route.end(index, Ended::Done);
        drop(route);
        output.log(Level::Debug, "atomos_engine", None, b"after the route", &[]);
        assert_eq!(timeless(&said(&kept)).len(), 2);
    }

    /// Verifies: REQ-OUT-5. Technique: partition (a field whose value is a
    /// word, one with a space and an equals sign, one with an escape and a
    /// quote, an empty one; the message with an escape, and the message as
    /// bytes that are no UTF-8). Oracle: specification (each field
    /// `<name>=<value>`, what is no word quoted, every value escaped by the
    /// one escape).
    #[test]
    fn a_logged_line_s_fields_are_kept_as_data_and_said_escaped() {
        let text = heard(false, |output| {
            output.log(
                Level::Error,
                "atomos_engine",
                None,
                b"msg\x1b[2J",
                &[
                    ("STATE", "done"),
                    ("SPACED", "a b=c"),
                    ("NAME", "a \"b\"\u{1b}"),
                    ("EMPTY", ""),
                ],
            );
            output.log(
                Level::Error,
                "atomos_engine",
                None,
                b"line\xff\x1b]0;owned\x07",
                &[],
            );
        });
        assert_eq!(
            text,
            "error: msg\\x1b[2J STATE=done SPACED=\"a b=c\" NAME=\"a \\\"b\\\"\\x1b\" \
             EMPTY=\"\"\nerror: line\\xff\\x1b]0;owned\\x07\n"
        );
    }

    /// Verifies: REQ-OUT-1. Technique: scenario (what a program in the
    /// build's sandbox writes, said as the sandbox says it -- its line's
    /// bytes as the message -- and with `--verbose` on a terminal in
    /// colour). Oracle: specification (ECMA-48: the only escape sequences
    /// written are the display's own select graphic renditions).
    #[test]
    fn a_sandboxed_program_s_sequences_are_shown_and_the_display_s_own_colour_drawn() {
        let kept = Kept::new();
        let output = Output::with(
            true,
            false,
            true,
            &crate::Sink::Kept(kept.clone()),
            columns(80),
        );
        output.log(
            Level::Debug,
            "atomos_engine::sandbox",
            None,
            b"  \x1b]52;c;b3duZWQ=\x07\x1b[2J\xff dpkg",
            &[],
        );
        let drawn = kept.status.bytes();
        let text = String::from_utf8(drawn).expect("the escaped form is UTF-8");
        assert!(
            text.contains("  \\x1b]52;c;b3duZWQ=\\x07\\x1b[2J\\xff dpkg"),
            "{text:?}"
        );
        assert!(
            text.contains("\u{1b}[2mdebug\u{1b}[0m"),
            "the level dimmed: {text:?}"
        );
        assert_eq!(foreign_controls(&text), "", "{text:?}");
    }

    /// The characters of `text` that act on a terminal, as ECMA-48 and UAX
    /// #9 have them -- C0 controls but the line feed, DELETE, C1 controls
    /// and the bidirectional formatting characters -- once the display's own
    /// select graphic renditions, `ESC [` digits and semicolons `m`, are
    /// taken out.
    fn foreign_controls(text: &str) -> String {
        let mut left = String::new();
        let mut rest = text;
        while let Some(at) = rest.find('\u{1b}') {
            left.push_str(&rest[..at]);
            let after = &rest[at + 1..];
            let own = after.strip_prefix('[').and_then(|inside| {
                let end = inside
                    .find(|character: char| !character.is_ascii_digit() && character != ';')?;
                inside[end..].strip_prefix('m')
            });
            if let Some(past) = own {
                rest = past;
            } else {
                left.push('\u{1b}');
                rest = after;
            }
        }
        left.push_str(rest);
        left.chars()
            .filter(|character| {
                let code = u32::from(*character);
                (code < 0x20 && *character != '\n')
                    || (0x7f..=0x9f).contains(&code)
                    || matches!(code, 0x61c | 0x200e | 0x200f | 0x202a..=0x202e | 0x2066..=0x2069)
            })
            .collect()
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-OUT-1. Technique: property (any text, handed to
        /// every way into the display, in colour). Oracle: invariant (only
        /// the display's own select graphic renditions act; ECMA-48, UAX #9).
        #[test]
        fn nothing_handed_to_the_display_acts_on_the_terminal(
            text in proptest::collection::vec(
                proptest::prop_oneof![
                    proptest::strategy::Strategy::prop_map(
                        proptest::sample::select(vec![
                            "\u{1b}[2J", "\u{1b}]0;title\u{7}", "\u{9b}31m", "\u{202e}", "\r",
                            "\t", "\u{7f}", "\n", "a word", " ", "\\", "\u{65e5}",
                        ]),
                        str::to_owned,
                    ),
                    "\\PC{0,8}",
                ],
                0..12,
            ).prop_map(|pieces: Vec<String>| pieces.concat()),
        ) {
            let kept = Kept::new();
            let output = Output::with(false, false, true, &crate::Sink::Kept(kept.clone()), columns(80));
            for entry in [&HELD, &MET, &INFORMATION, &REFUSED] {
                output.finding(entry, &text);
            }
            output.acknowledged(&HELD, &text);
            output.outcome(Outcome::Failed, &text, &text);
            output.note(&text);
            output.alert(&text);
            output.error(&text);
            output.relayed(&text);
            let route = output.route(text.clone());
            let index = route.add(text.clone());
            route.plan();
            route.run(index, || Ok::<_, ()>(())).expect("ran");
            drop(route);
            let mut summary = Summary::new(text.clone());
            summary.row([text.clone(), text.clone()]).section(text.clone());
            let framed = summary.framed(crate::look::Look::new(true), 60);
            let drawn = kept.status.bytes();
            let said = String::from_utf8(drawn).expect("the escaped form is UTF-8");
            proptest::prop_assert_eq!(foreign_controls(&said), "", "{:?}", said);
            proptest::prop_assert_eq!(foreign_controls(&framed), "", "{:?}", framed);
        }
    }

    #[test]
    fn the_display_says_how_it_was_made() {
        let (output, _) = Output::kept(true);
        let debugged = format!("{output:?}");
        assert!(debugged.contains("verbose: true") && debugged.contains("drawn: false"));
    }

    /// Verifies: REQ-OBSERVE-398. Technique: partition. Oracle: specification
    /// -- where a page is on the web, which a finding said names.
    #[test]
    fn a_page_is_reached_by_its_address() {
        assert_eq!(
            crate::warning_page("pool-room"),
            "https://atomos.ts13.de/manual/reference/warnings/pool-room.html"
        );
        assert!(crate::warning_page("x").starts_with(crate::MANUAL));
        assert_eq!(
            crate::warnings_index(),
            "https://atomos.ts13.de/manual/reference/warnings.html"
        );
    }
}
