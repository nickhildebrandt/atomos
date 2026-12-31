// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/reader/reader.rs`; the syntax highlighting split
//! from the reader, its names by atomos's rules, and tested.
//!
//! Syntax highlighting of the command line, computed on a background thread.

use std::time::Instant;

use super::{HIGHLIGHT_TIMEOUT_FOR_EXECUTION, Reader, read_generation_count};
use crate::{
    editable_line::EditableLine,
    flog::flog,
    highlight::{HighlightSpec, highlight_shell},
    operation_context::get_bg_context,
    parser::Parser,
    prelude::*,
    threads::assert_is_main_thread,
};

/// The colours computed for one text of the command line, handed from the background thread
/// back to the reader, which applies them only if the command line still has that text.
#[derive(Default)]
pub(super) struct HighlightResult {
    /// One highlight per character of the text.
    colours: Vec<HighlightSpec>,
    /// The text the colours were computed for.
    text: WString,
}

/// Given the line and whether I/O is allowed, returns a function that performs highlighting.
/// The function may be invoked on a background thread.
pub(super) fn get_highlight_performer(
    parser: &Parser,
    el: &EditableLine,
    io_ok: bool,
) -> impl FnOnce() -> HighlightResult + use<> {
    let vars = parser.vars().snapshot();
    let generation_count = read_generation_count();
    let position = el.position();
    let text = el.text().to_owned();
    move || {
        if text.is_empty() {
            return HighlightResult::default();
        }
        let ctx = &mut get_bg_context(&vars, generation_count);
        let mut colours = vec![];
        highlight_shell(&text, &mut colours, ctx, io_ok, Some(position));
        HighlightResult { colours, text }
    }
}

impl Reader<'_> {
    /// Takes the result of a highlight request: if the command line still has the text that was
    /// highlighted, applies the colours and repaints when they changed.
    ///
    /// # Panics
    ///
    /// Panics when the result does not have one colour per character of the command line.
    pub(super) fn highlight_completed(&mut self, result: HighlightResult) {
        assert_is_main_thread();
        self.in_flight_highlight_request.clear();
        if result.text == self.command_line.text() {
            assert_eq!(result.colours.len(), self.command_line.len());
            if self.is_repaint_needed(Some(&result.colours)) {
                self.command_line.set_colours(result.colours);
                self.layout_and_repaint(L!("highlight"));
            }
        }
    }

    /// Highlight the command line in a super, plentiful way.
    pub(super) fn super_highlight_me_plenty(&mut self) {
        if !self.conf.highlight_ok {
            return;
        }

        // Do nothing if this text is already in flight.
        if self.command_line.text() == self.in_flight_highlight_request {
            return;
        }
        self.in_flight_highlight_request = self.command_line.text().to_owned();

        flog!(reader_render, "Highlighting");
        let highlight_performer =
            get_highlight_performer(self.parser(), &self.command_line, /*io_ok=*/ true);
        self.debouncers.highlight.perform(highlight_performer);
    }

    /// Finish up any outstanding syntax highlighting, before execution.
    /// This plays some tricks to not block on I/O for too long.
    pub(super) fn finish_highlighting_before_exec(&mut self) {
        // Early-out if highlighting is not OK.
        if !self.conf.highlight_ok {
            return;
        }

        // Decide if our current highlighting is OK. If not we will do a quick highlight without I/O.
        let mut current_highlight_ok = false;
        if self.in_flight_highlight_request.is_empty() {
            // There is no in-flight highlight request. Two possibilities:
            // 1: The user hit return after highlighting finished, so current highlighting is correct.
            // 2: The user hit return before highlighting started, so current highlighting is stale.
            // We can distinguish these based on what we last rendered.
            current_highlight_ok = self.rendered_layout.text == self.command_line.text();
        } else if self.in_flight_highlight_request == self.command_line.text() {
            // The user hit return while our in-flight highlight request was still processing the text.
            // Wait for its completion to run, but not forever.
            let mut now = Instant::now();
            let deadline = now + HIGHLIGHT_TIMEOUT_FOR_EXECUTION;
            while now < deadline {
                let timeout = deadline - now;
                if let Some(result) = self.debouncers.highlight.take_result_with_timeout(timeout) {
                    self.highlight_completed(result);
                }
                if self.in_flight_highlight_request.is_empty() {
                    break;
                }
                now = Instant::now();
            }

            // If our in_flight_highlight_request is now empty, it means it completed and we highlighted
            // successfully.
            current_highlight_ok = self.in_flight_highlight_request.is_empty();
        }

        if !current_highlight_ok {
            // We need to do a quick highlight without I/O.
            let highlight_no_io =
                get_highlight_performer(self.parser(), &self.command_line, /*io_ok=*/ false);
            self.highlight_completed(highlight_no_io());
        }
    }
}

#[cfg(test)]
mod tests {

    use super::super::Reader;
    use super::super::tests::{background_result, with_reader};
    use super::{HighlightResult, get_highlight_performer};
    use crate::highlight::HighlightRole;
    use crate::prelude::*;
    use crate::tty_handoff::XTVERSION;

    /// Lets the reader highlight, and gives the terminal's version the empty answer the shell
    /// assumes when the terminal sends none, which the reader's painting reads.
    fn prepare(reader: &mut Reader<'_>) {
        XTVERSION.get_or_init(WString::new);
        reader.conf.highlight_ok = true;
    }

    /// Hands the reader the colours its background thread computed, once the thread signals
    /// them, waiting `Timeout::Answer` at most.
    fn finish_highlighting(reader: &mut Reader<'_>) {
        let result = background_result(&mut reader.debouncers, |debouncers| {
            &mut debouncers.highlight
        });
        reader.highlight_completed(result);
    }

    /// The foreground roles of the reader's command line's colours.
    fn roles(reader: &Reader<'_>) -> Vec<HighlightRole> {
        reader
            .command_line
            .colours()
            .iter()
            .map(|colour| colour.foreground)
            .collect()
    }

    /// Whether `role` colours a command: a builtin, or a command where highlighting without I/O
    /// does not look the name up.
    fn is_command(role: HighlightRole) -> bool {
        matches!(role, HighlightRole::Builtin | HighlightRole::Command)
    }

    /// Verifies: REQ-SHELL-278. Technique: boundary. Oracle: invariant.
    ///
    /// Highlighting gives one colour per character of the line it was asked for, colouring the
    /// command as a command and its argument as a parameter, and nothing for an empty line (no
    /// REQ row covers syntax highlighting; the oracle is its one-colour-per-character bound).
    #[test]
    fn highlighting_gives_one_colour_per_character_of_its_line() {
        with_reader("echo hi^", |reader| {
            let performer = get_highlight_performer(reader.parser(), &reader.command_line, false);
            let HighlightResult { colours, text } = performer();
            assert_eq!(text, L!("echo hi"));
            assert_eq!(colours.len(), 7);
            assert!(is_command(colours[0].foreground));
            assert_eq!(colours[5].foreground, HighlightRole::Param);
        });
        with_reader("^", |reader| {
            let performer = get_highlight_performer(reader.parser(), &reader.command_line, true);
            let HighlightResult { colours, text } = performer();
            assert!(text.is_empty() && colours.is_empty());
        });
    }

    /// Verifies: REQ-SHELL-278. Technique: state-transition. Oracle: invariant.
    ///
    /// A highlight request runs once per text, its colours are applied while the line still
    /// has that text and dropped for a line changed meanwhile, and a reader not asked to
    /// highlight asks for nothing.
    #[test]
    fn highlight_requests_colour_only_the_text_they_were_made_for() {
        with_reader("echo hi^", |reader| {
            reader.super_highlight_me_plenty();
            assert!(reader.in_flight_highlight_request.is_empty());

            prepare(reader);
            reader.super_highlight_me_plenty();
            assert_eq!(reader.in_flight_highlight_request, L!("echo hi"));
            // The same text is in flight, so this asks for nothing new.
            reader.super_highlight_me_plenty();
            finish_highlighting(reader);
            assert!(reader.in_flight_highlight_request.is_empty());
            assert_eq!(roles(reader).len(), 7);
            assert!(is_command(roles(reader)[0]));
            // The same colours again change nothing.
            let performer = get_highlight_performer(reader.parser(), &reader.command_line, true);
            let before = roles(reader);
            reader.highlight_completed(performer());
            assert_eq!(roles(reader), before);

            let stale = HighlightResult {
                colours: vec![],
                text: L!("echo other").to_owned(),
            };
            reader.in_flight_highlight_request = L!("echo other").to_owned();
            reader.highlight_completed(stale);
            assert!(reader.in_flight_highlight_request.is_empty());
            assert_eq!(roles(reader).len(), 7);
        });
    }

    /// Verifies: REQ-SHELL-283. Technique: decision-table. Oracle: invariant.
    ///
    /// Before a line runs, its highlighting is finished: by the request in flight for it, by a
    /// quick highlight where the request was for another text, none was made or its result does
    /// not come in time, and not at all where the line shown is already highlighted or
    /// highlighting is off.
    #[test]
    fn highlighting_is_finished_before_the_line_runs() {
        // Off: nothing is highlighted.
        with_reader("echo hi^", |reader| {
            reader.finish_highlighting_before_exec();
            assert!(
                roles(reader)
                    .iter()
                    .all(|role| *role == HighlightRole::Normal)
            );
        });
        // No request made and the line not yet shown: a quick highlight colours it.
        with_reader("echo hi^", |reader| {
            prepare(reader);
            reader.finish_highlighting_before_exec();
            assert!(is_command(roles(reader)[0]));
        });
        // The line shown as it is: its colours are kept.
        with_reader("echo hi^", |reader| {
            prepare(reader);
            reader.rendered_layout.text = L!("echo hi").to_owned();
            reader.finish_highlighting_before_exec();
            assert!(
                roles(reader)
                    .iter()
                    .all(|role| *role == HighlightRole::Normal)
            );
        });
        // A request in flight for the line: its result is waited for and applied.
        with_reader("echo hi^", |reader| {
            prepare(reader);
            reader.super_highlight_me_plenty();
            reader.finish_highlighting_before_exec();
            assert!(is_command(roles(reader)[0]));
        });
        // A request recorded for the line whose result never comes: after the bounded wait, a
        // quick highlight colours the line.
        with_reader("echo hi^", |reader| {
            prepare(reader);
            reader.in_flight_highlight_request = L!("echo hi").to_owned();
            reader.finish_highlighting_before_exec();
            assert!(is_command(roles(reader)[0]));
        });
        // A request in flight for another text: a quick highlight colours the line.
        with_reader("echo hi^", |reader| {
            prepare(reader);
            reader.in_flight_highlight_request = L!("echo other").to_owned();
            reader.finish_highlighting_before_exec();
            assert!(is_command(roles(reader)[0]));
        });
    }
}
