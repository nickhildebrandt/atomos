// SPDX-License-Identifier: Apache-2.0

//! The build side's events, shown: what the engine, the modules and the
//! registry client say through `atomos_journal::event` is heard, for the
//! whole command, by its display, `atomos-output` -- each entry a line of
//! the log under its priority's word ([`Output::log`]), each span of the
//! work at the priority of information or louder timed into the command's
//! timeline ([`Output::span`]). Bound here, where both are linked, so that
//! the display links no part of the product and the CI's driver, which
//! shows its work through it, builds whatever state the product is in
//! (decision 0200). One entry, one standard (decision 0256 as amended
//! 2026-12-28): a line shows what the journal keeps of the same entry --
//! its priority, its message, its catalogue's name -- the name where
//! `--verbose` lays the line out, as its text on a stream reads; the
//! terminal's own lines, an error and what a running step does now, as
//! they always read, the message alone.

use std::sync::Arc;

use atomos_journal::Priority;
use atomos_journal::entry::Entry;
use atomos_journal::event::Listener;
use atomos_journal::span::Span;
use atomos_output::Output;
use atomos_output::log::Level;

/// Makes `output` hear what every part of atomos says, from now on, for
/// the rest of the process -- and its spans, for a timeline asked for
/// ([`Output::timed_into`]).
///
/// Once per process: a second display that asked is heard by nobody, and
/// that is no error -- a test starts several commands in one process.
#[expect(
    clippy::disallowed_methods,
    reason = "the command's display hears the build side's events for the process (CONTRIBUTING.md §6b; decision 0023 as amended 2026-12-28)"
)]
pub fn listen(output: &Output) {
    let _ = atomos_journal::event::listen(Arc::new(Shown(output.clone())));
}

/// A display, as what hears the build side's events.
struct Shown(Output);

impl Listener for Shown {
    /// Every line: the running step shows what is said below an error
    /// whatever is asked for.
    fn hears(&self) -> Priority {
        atomos_journal::event::EVERY
    }

    fn said(&self, entry: &Entry<'_>, module: &'static str) {
        self.0.log(
            level(entry.priority),
            module,
            entry.identity.map(|message| message.id),
            entry.message.as_bytes(),
            &fields(entry),
        );
    }

    fn begun(&self, _: &Span) {}

    fn ended(&self, span: &Span) {
        if timed(span) {
            self.0.span(span.name(), span.module(), span.started());
        }
    }
}

/// The word the display says an entry of `priority` under: the four most
/// urgent each an error, a notice as information. A warning is no word of
/// the display's: the build side's are the configuration's catalogue's,
/// said at the end (decision 0042), and its events take none
/// (`atomos_journal::event!` refuses `Warning`); an entry of one, which
/// nothing the display hears says, is information.
fn level(priority: Priority) -> Level {
    match priority {
        Priority::Emergency | Priority::Alert | Priority::Critical | Priority::Error => {
            Level::Error
        }
        Priority::Warning | Priority::Notice | Priority::Info => Level::Info,
        Priority::Debug(_) => Level::Debug,
    }
}

/// `entry`'s fields of its own as the display is handed them: each its
/// name's word and its value, in the order the entry holds them.
fn fields<'a>(entry: &'a Entry<'_>) -> Vec<(&'a str, &'a str)> {
    entry
        .fields
        .iter()
        .map(|field| (field.name().word(), field.value()))
        .collect()
}

/// Whether `span` goes into the timeline: work at the priority of
/// information or louder, as a measurement wants it -- a quieter span is
/// what only whoever looks for a fault needs.
fn timed(span: &Span) -> bool {
    span.priority() <= Priority::Info
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use atomos_engine::sandbox::{COMMAND, PROGRAM_LINE, PROGRAM_WROTE};
    use atomos_journal::Priority;
    use atomos_journal::entry::{Entry, FieldName, LibraryPlace};
    use atomos_journal::event::Listener as _;
    use atomos_journal::field::{Field, Technical};
    use atomos_journal::message::build::STAGE_OVERRAN;
    use atomos_journal::message::journal::ENTRIES_LEFT_OUT;
    use atomos_output::Output;
    use atomos_output::log::Level;

    /// Verifies: REQ-OUT-6. Technique: partition. Oracle: reference -- the
    /// journal's native datagram and its text on a stream, read against the
    /// level and the line `--verbose` lays out. One entry, one standard
    /// (decision 0256 as amended 2026-12-28): what the display shows of an
    /// entry with `--verbose` is what the journal keeps of it -- its
    /// priority, its message and its catalogue's identity -- the display in
    /// the stream's form, the journal with its fields; the display's own
    /// tests hold how it lays a line out under its level's word. The
    /// classes are the eight priorities, an entry of the catalogue at each,
    /// and one of no catalogue's, a library's.
    #[test]
    fn an_entry_the_display_shows_is_the_one_the_journal_keeps() {
        // Each priority's syslog level is its place in `Priority::ALL`,
        // which lists them from 0: the number is the journal's own to write
        // (decision 0352).
        for (level, priority) in Priority::ALL.into_iter().enumerate() {
            let entry = Entry::new(priority, &ENTRIES_LEFT_OUT, "3 entries were left out");
            let streamed = entry.text();
            let said = streamed
                .strip_prefix(&format!("<{level}>"))
                .expect("the stream's priority")
                .trim_end();
            assert_eq!(said, "[entries-left-out] 3 entries were left out");
            let (output, kept) = Output::kept(true);
            super::Shown(output).said(&entry, "atomos_engine");
            let shown = kept.status();
            assert!(shown.trim_end().ends_with(&format!(" {said}")), "{shown}");
            let native = String::from_utf8(entry.native("atomos")).expect("text");
            assert!(native.contains(&format!("\nPRIORITY={level}\n")));
            assert!(native.contains(&format!(
                "\nMESSAGE_ID={}\n",
                atomos_journal::message::id(&ENTRIES_LEFT_OUT)
            )));
            assert!(native.ends_with("\nMESSAGE=3 entries were left out\n"));
        }
        let plain = Entry::library(Priority::Info, "plain", LibraryPlace::default());
        let (output, kept) = Output::kept(true);
        super::Shown(output).said(&plain, "atomos_engine");
        let shown = kept.status();
        assert!(
            shown.trim_end().ends_with(" plain") && !shown.contains('['),
            "{shown}"
        );
        let levels: Vec<Level> = Priority::ALL.into_iter().map(super::level).collect();
        assert_eq!(
            levels,
            [
                Level::Error,
                Level::Error,
                Level::Error,
                Level::Error,
                Level::Info,
                Level::Info,
                Level::Info,
                Level::Debug
            ]
        );
    }

    /// Verifies: REQ-OUT-6. Technique: partition. Oracle: specification
    /// (A22-4: the terminal's form stays the goldens'). Without `--verbose`
    /// the terminal's own lines show what the build side says as a person
    /// reads it, the catalogue's name nowhere: an error under `error:`, and
    /// of a debug line -- a constant text and its fields (decision 0352) --
    /// the words a program wrote as what the running step does now, under
    /// the step, drawn as on a terminal, the line's text and its other field
    /// nowhere; with `--verbose` the same lines are laid out whole, the name
    /// before the error's and none before the debug line's, an instance of
    /// no message. Said through the binding as the build side says them, by
    /// `atomos_journal::event!`.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "the binding's own test hears on its thread as a command's process does (CONTRIBUTING.md §6b)"
    )]
    fn the_terminal_s_own_lines_show_the_message_and_verbose_its_name_too() {
        const PROGRAM: FieldName = FieldName::new("ATOMOS_PROGRAM");
        let say = || {
            atomos_journal::event!(
                Debug,
                fields = &[
                    (PROGRAM_LINE, "  Unpacking vim (2:9.1) ..."),
                    (PROGRAM, "dpkg"),
                ],
                PROGRAM_WROTE
            );
            atomos_journal::event!(Error, &STAGE_OVERRAN, "the stage ran over");
        };
        let (output, kept) = Output::kept_drawn(false);
        let route = output.route("Build gw");
        let step = route.add("Install packages: vim");
        route.plan();
        route.begin(step);
        let listening = atomos_journal::event::listen_here(Arc::new(super::Shown(output.clone())));
        say();
        drop(listening);
        let shown = kept.status();
        assert!(shown.contains("Unpacking vim (2:9.1) ..."), "{shown:?}");
        assert!(
            !shown.contains(PROGRAM_WROTE) && !shown.contains("ATOMOS_"),
            "the words alone: {shown:?}"
        );
        assert!(shown.contains("error: the stage ran over"), "{shown:?}");
        assert!(!shown.contains("[stage-overran]"), "no name: {shown:?}");
        let (output, kept) = Output::kept(true);
        let listening = atomos_journal::event::listen_here(Arc::new(super::Shown(output)));
        say();
        drop(listening);
        let shown = kept.status();
        assert!(
            shown.contains(
                " a program wrote ATOMOS_PROGRAM_LINE=\"  Unpacking vim (2:9.1) ...\" \
                 ATOMOS_PROGRAM=dpkg"
            ) && !shown.contains("] a program wrote"),
            "{shown}"
        );
        assert!(
            shown.contains("[stage-overran] the stage ran over"),
            "{shown}"
        );
    }

    /// Verifies: REQ-OUT-6. Technique: specification-based. Oracle:
    /// specification -- the names compared whole. The fields a running step
    /// shows ([`atomos_output::log::DOING`]) are those the build side says
    /// the words its work is on by: the line a program in the sandbox wrote
    /// and a command run, each named once on either side and bound here,
    /// where both are linked.
    #[test]
    fn the_step_shows_the_fields_the_build_side_says_its_work_by() {
        assert_eq!(
            atomos_output::log::DOING,
            [PROGRAM_LINE.word(), COMMAND.word()]
        );
    }

    /// Verifies: REQ-OUT-6. Technique: partition. Oracle: specification --
    /// the pairs compared whole. The fields of an entry reach the display
    /// each by its name's word and its value, in the entry's order; the
    /// classes are none, one, and two whose order differs from their names'.
    #[test]
    fn an_entry_s_fields_reach_the_display_by_name_in_their_order() {
        const STEP: FieldName = FieldName::new("ATOMOS_STEP");
        const CAUSE: FieldName = FieldName::new("ATOMOS_CAUSE");
        let none = Entry::new(Priority::Info, &ENTRIES_LEFT_OUT, "none");
        assert_eq!(super::fields(&none), Vec::<(&str, &str)>::new());
        let one = [Field::new(STEP, &Technical("apt"))];
        let one = Entry::new(Priority::Info, &ENTRIES_LEFT_OUT, "one").with(&one);
        assert_eq!(super::fields(&one), [("ATOMOS_STEP", "apt")]);
        let two = [
            Field::new(STEP, &Technical("apt")),
            Field::new(CAUSE, &Technical("a lock")),
        ];
        let two = Entry::new(Priority::Info, &ENTRIES_LEFT_OUT, "two").with(&two);
        assert_eq!(
            super::fields(&two),
            [("ATOMOS_STEP", "apt"), ("ATOMOS_CAUSE", "a lock")]
        );
    }

    /// Verifies: REQ-OUT-6. Technique: partition. Oracle: specification --
    /// the timeline's file, read back. A span of the build side's work is
    /// timed into the command's timeline as it ends, at the priority of
    /// information or louder, with the module that did it (roadmap M15.49);
    /// the classes are a span's priority, information and debugging.
    #[test]
    #[expect(
        clippy::disallowed_methods,
        reason = "the binding's own test hears on its thread as a command's process does (CONTRIBUTING.md §6b)"
    )]
    fn a_span_of_information_or_louder_is_timed_and_a_quieter_one_is_not() {
        let directory = tempfile::tempdir().expect("a directory");
        let path = directory.path().join("timeline.json");
        let (output, _kept) = Output::kept(false);
        output.timed_into(&path).expect("made");
        let listening = atomos_journal::event::listen_here(Arc::new(super::Shown(output.clone())));
        drop(atomos_journal::span!(Info, "resolve"));
        drop(atomos_journal::span!(Debug, "quiet"));
        drop(listening);
        drop(output);
        let read = std::fs::read_to_string(&path).expect("the timeline");
        assert!(read.contains(r#""name":"resolve""#), "{read}");
        assert!(read.contains(module_path!()), "{read}");
        assert!(!read.contains("quiet"), "{read}");
    }
}
