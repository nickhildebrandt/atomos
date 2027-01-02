// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/reader/reader.rs`; split from the reader by
//! concern, its names by atomos's rules, its flash ended by input and its tests
//! added.
//!
//! What the reader draws: the layout of the prompt, the command line and the
//! autosuggestion, the repaint decision and the flash of the line.

use std::{
    borrow::Cow,
    ops::Range,
    time::{Duration, Instant},
};

use atomos_aosh_common::get_obfuscation_read_char;

use super::{
    EditableLineTag, LayoutData, Reader, autosuggestion::combine_command_and_autosuggestion,
    current_reader_data, querying_allowed,
};
use crate::{
    env::Environment as _,
    fd_readable_set::{Timeout, is_fd_readable},
    flog::{flog, flogf},
    highlight::{HighlightRole, HighlightSpec},
    input::{InputEventQueuer as _, RecurrentQuery, TerminalQuery},
    parse_util::compute_indents,
    prelude::*,
    terminal::{
        Outputter,
        TerminalCommand::{
            QueryBackgroundColour, QueryCursorPosition, QueryPrimaryDeviceAttribute,
        },
    },
    termsize::termsize_last,
    text_face::parse_text_face,
};

/// Records the terminal's current status as the one the current reader's screen last saw, so
/// that a change the shell itself made to the tty does not cause a repaint; does nothing when no
/// reader is active.
pub fn reader_save_screen_state() {
    if let Ok(mut data) = current_reader_data() {
        data.save_screen_state();
    }
}

impl Reader<'_> {
    /// Sends the terminal the queries a recurrent query asks for (the background colour, the
    /// cursor position, or both), followed by a Primary Device Attribute query that marks the
    /// end of the answers, and records the query as the one being waited for.
    ///
    /// Nothing is sent when queries are not allowed or the test environment variable
    /// `FISH_TEST_NO_RECURRENT_QUERIES` is set.
    ///
    /// # Panics
    ///
    /// Panics when the query asks for nothing, or when another query is still waited for.
    pub(super) fn query(&mut self, query_state: RecurrentQuery) {
        assert_ne!(query_state, RecurrentQuery::default());
        if self
            .vars()
            .get_unless_empty(L!("FISH_TEST_NO_RECURRENT_QUERIES"))
            .is_some()
        {
            return;
        }
        if !querying_allowed(self.vars()) {
            return;
        }
        let query = self.blocking_query_mut();
        assert!(query.is_none());
        {
            let mut out = Outputter::stdoutput().borrow_mut();
            out.begin_buffering();
            if query_state.background_colour.is_some() {
                out.write_command(QueryBackgroundColour);
            }
            if query_state.cursor_position.is_some() {
                out.write_command(QueryCursorPosition);
            }
            out.write_command(QueryPrimaryDeviceAttribute);
            out.end_buffering();
        }
        *query = Some(TerminalQuery::Recurrent(query_state));
        self.save_screen_state();
    }

    /// Returns true if the command line has changed and repainting is needed. If `maybe_colours`
    /// has a value, then also returns true if the colours have changed.
    pub(super) fn is_repaint_needed(&self, maybe_colours: Option<&[HighlightSpec]>) -> bool {
        // Note: this function is responsible for detecting all of the ways that the command line may
        // change, by comparing it to what is present in rendered_layout.
        // The pager is the problem child, it has its own update logic.
        let check = |val: bool, reason: &str| {
            if val {
                flog!(reader_render, "repaint needed because", reason, "change");
            }
            val
        };

        let focused_on_pager = self.active_edit_line_tag() == EditableLineTag::SearchField;
        let pager_search_field_position = focused_on_pager.then(|| self.pager.cursor_position());
        let last = &self.rendered_layout;
        check(self.force_exec_prompt_and_repaint, "forced")
            || check(self.command_line.text() != last.text, "text")
            || check(
                maybe_colours.is_some_and(|colours| colours != last.colours),
                "highlight",
            )
            || check(self.selection != last.selection, "selection")
            || check(self.command_line.position() != last.position, "position")
            || check(
                pager_search_field_position != last.pager_search_field_position,
                "pager_search_field_position",
            )
            || check(
                self.history_search.search_range_if_active() != last.history_search_range,
                "history search",
            )
            || check(
                self.autosuggestion.text != last.autosuggestion,
                "autosuggestion",
            )
            || check(
                self.left_prompt_buff != last.left_prompt_buff,
                "left_prompt",
            )
            || check(
                self.mode_prompt_buff != last.mode_prompt_buff,
                "mode_prompt",
            )
            || check(
                self.right_prompt_buff != last.right_prompt_buff,
                "right_prompt",
            )
            || check(
                self.pager
                    .rendering_needs_update(&self.current_page_rendering),
                "pager",
            )
    }

    /// Generates new layout data from the current state of the world.
    ///
    /// # Panics
    ///
    /// Panics when the command line's colours do not have one entry per character.
    pub(super) fn make_layout_data(&self) -> LayoutData {
        let mut result = LayoutData::default();
        let focused_on_pager = self.active_edit_line_tag() == EditableLineTag::SearchField;
        result.text = self.command_line.text().to_owned();
        result.colours = self.command_line.colours().to_vec();
        assert_eq!(result.text.len(), result.colours.len());
        result.position = self.command_line.position();
        result.pager_search_field_position = focused_on_pager.then(|| self.pager.cursor_position());
        result.selection = self.selection;
        result.history_search_range = self.history_search.search_range_if_active();
        result.autosuggestion = self.autosuggestion.text.clone();
        result.left_prompt_buff = self.left_prompt_buff.clone();
        result.mode_prompt_buff = self.mode_prompt_buff.clone();
        result.right_prompt_buff = self.right_prompt_buff.clone();
        result
    }

    /// Generates new layout data from the current state of the world, and paints with it.
    /// `reason` is used in the log to explain why.
    pub(super) fn layout_and_repaint(&mut self, reason: &wstr) {
        self.rendered_layout = self.make_layout_data();
        self.paint_layout(reason, false);
    }

    /// Generates new layout data and paints it as the final rendering of the command line
    /// before it is executed, so that the screen keeps the line as it was run.
    pub(super) fn layout_and_repaint_before_execution(&mut self) {
        self.rendered_layout = self.make_layout_data();
        self.paint_layout(L!("prepare to execute"), true);
    }

    /// Paints the last rendered layout. `reason` is used in the log to explain why;
    /// `is_final_rendering` says that the line is painted for the last time, before execution.
    pub(super) fn paint_layout(&mut self, reason: &wstr, is_final_rendering: bool) {
        flogf!(reader_render, "Repainting from %s", reason);
        let with_autosuggestion = self.is_at_line_with_autosuggestion();
        let (data, parser) = self.state_and_parser();
        let cmd_line = &data.command_line;

        let (full_line, autosuggested_range) = if data.conf.in_silent_mode {
            (
                Cow::Owned(
                    wstr::from_char_slice(&[get_obfuscation_read_char()]).repeat(cmd_line.len()),
                ),
                None,
            )
        } else if with_autosuggestion {
            // Combine the command and autosuggestion into one string.
            let autosuggestion = &data.autosuggestion;
            let search_string_range = &autosuggestion.search_string_range;
            let autosuggested_start = search_string_range.end;
            let autosuggested_end = search_string_range.start + autosuggestion.text.len();
            (
                Cow::Owned(combine_command_and_autosuggestion(
                    cmd_line.text(),
                    autosuggestion.search_string_range.clone(),
                    &autosuggestion.text,
                )),
                Some(autosuggested_start..autosuggested_end),
            )
        } else {
            (Cow::Borrowed(cmd_line.text()), None)
        };
        let autosuggested_range = autosuggested_range.unwrap_or(full_line.len()..full_line.len());

        // Copy the colours and insert the autosuggestion colour.
        let layout = &data.rendered_layout;
        let mut colours = layout.colours.clone();

        // Highlight any history search.
        if let Some(range) = layout.history_search_range {
            // TODO(MSRV>=1.88): feature(let_chains)
            if !data.conf.in_silent_mode {
                let mut range = range.as_usize();
                if range.end > colours.len() {
                    range.start = range.start.min(colours.len());
                    range.end = colours.len();
                }

                let explicit_foreground = parser
                    .vars()
                    .get_unless_empty(L!("fish_color_search_match"))
                    .is_some_and(|var| parse_text_face(var.as_list()).fg.is_some());

                for colour in &mut colours[range] {
                    if explicit_foreground {
                        colour.foreground = HighlightRole::SearchMatch;
                    }
                    colour.background = HighlightRole::SearchMatch;
                }
            }
        }

        // Apply any selection.
        if let Some(selection) = layout.selection {
            let selection_colour = HighlightSpec::with_both(HighlightRole::Selection);
            let end = std::cmp::min(selection.stop, colours.len());
            for colour in &mut colours[selection.start.min(end)..end] {
                *colour = selection_colour;
            }
        }

        // Extend our colours with the autosuggestion.
        let pos = autosuggested_range.start;
        colours.splice(
            pos..pos,
            vec![
                if data.flash_autosuggestion {
                    HighlightSpec::with_both(HighlightRole::SearchMatch)
                } else {
                    HighlightSpec::with_fg(HighlightRole::Autosuggestion)
                };
                autosuggested_range.len()
            ],
        );

        // Compute the indentation.
        let indents = compute_indents(&full_line);

        let screen = &mut data.screen;
        let pager = &mut data.pager;
        let current_page_rendering = &mut data.current_page_rendering;
        let curr_termsize = termsize_last();
        screen.write(
            curr_termsize,
            // Prepend the mode prompt to the left prompt.
            &(data.mode_prompt_buff.clone() + &data.left_prompt_buff[..]),
            &data.right_prompt_buff,
            &full_line,
            autosuggested_range,
            colours,
            indents,
            layout.position,
            layout.pager_search_field_position,
            parser.vars(),
            pager,
            current_page_rendering,
            is_final_rendering,
        );
        screen.autoscroll(curr_termsize.height());
    }
}

/// How long a flash lasts when nothing is typed meanwhile.
const FLASH_DURATION: Duration = Duration::from_millis(100);

impl Reader<'_> {
    /// Flashes the screen: changes the colour of the range of the current line momentarily.
    pub(super) fn flash(&mut self, mut flash_range: Range<usize>) {
        // Multiple flashes may be enqueued by keypress repeat events and can pile up to cause a
        // significant delay in processing future input while all the flash() calls complete, as we
        // effectively sleep for 100 ms each go. See fish-shell issue 8610.
        let now = Instant::now();
        if self
            .last_flash
            .is_some_and(|last_flash| now.duration_since(last_flash) < Duration::from_millis(50))
            || flash_range.is_empty() && !self.flash_autosuggestion
        {
            self.last_flash = Some(now);
            return;
        }

        let mut data = self.make_layout_data();

        // Save off the colours and set the background.
        let saved_colours = data.colours.clone();
        if flash_range.end > data.colours.len() {
            flash_range.start = flash_range.start.min(data.colours.len());
            flash_range.end = data.colours.len();
        }
        for colour in &mut data.colours[flash_range] {
            colour.foreground = HighlightRole::SearchMatch;
            colour.background = HighlightRole::SearchMatch;
        }
        self.rendered_layout = data;
        self.paint_layout(L!("flash"), false);

        self.flash_autosuggestion = false;
        // The flash lasts 100 ms, or until the person types on: what is read
        // next ends it, so that flashes never hold back input (fish-shell
        // issue 8610). Whether the input became readable is not asked: either
        // way the flash ends here.
        _ = is_fd_readable(self.conf.inputfd, Timeout::Duration(FLASH_DURATION));

        // Re-render with our saved data.
        self.rendered_layout.colours = saved_colours;
        self.paint_layout(L!("unflash"), false);

        // Save the time we stopped flashing as the time of the most recent flash. We can't just
        // increment the old `now` value because the wait is non-deterministic.
        self.last_flash = Some(Instant::now());
    }
}

#[cfg(test)]
mod tests {
    use std::os::fd::AsRawFd;
    use std::time::Instant;

    use super::super::tests::{erase_functions, quiet_terminal, with_reader};
    use super::super::{EditableLineTag, Reader, SelectionData};
    use super::{FLASH_DURATION, reader_save_screen_state};
    use crate::env::EnvMode;
    use crate::highlight::{HighlightRole, HighlightSpec};
    use crate::input::{BackgroundColourQuery, RecurrentQuery};
    use crate::parse_constants::SourceRange;
    use crate::parser::ParserEnvSetMode;
    use crate::prelude::*;

    /// Runs `body` on a reader whose command line is `before` (the cursor
    /// at `^`), painted once, with no title written and no query sent.
    fn with_painted_reader<R>(before: &str, body: impl FnOnce(&mut Reader<'_>) -> R) -> R {
        with_reader(before, |reader| {
            reader.with_parser(quiet_terminal);
            reader.layout_and_repaint(L!("test"));
            let result = body(reader);
            reader.with_parser(|parser| {
                erase_functions(parser, "fish_title");
            });
            result
        })
    }

    /// Verifies: REQ-SHELL-392. Technique: decision-table. Oracle: relation.
    ///
    /// Right after a repaint none is needed; any change of what is shown
    /// (the text, the cursor, the colours, the selection, the
    /// autosuggestion, a prompt, or a forced repaint) needs one.
    #[test]
    fn any_change_of_what_is_shown_needs_a_repaint() {
        type Change = fn(&mut Reader<'_>);
        let changes: [(&str, Change); 8] = [
            ("forced", |reader| {
                reader.force_exec_prompt_and_repaint = true;
            }),
            ("text", |reader| {
                reader.insert_string(EditableLineTag::Commandline, "x".into());
            }),
            ("cursor", |reader| reader.command_line.set_position(0)),
            ("selection", |reader| {
                reader.selection = Some(SelectionData::default());
            }),
            ("autosuggestion", |reader| {
                reader.autosuggestion.text = "abcdef".into();
            }),
            ("left prompt", |reader| {
                reader.left_prompt_buff = "> ".into();
            }),
            ("mode prompt", |reader| {
                reader.mode_prompt_buff = "[I]".into();
            }),
            ("right prompt", |reader| {
                reader.right_prompt_buff = "<".into();
            }),
        ];
        with_painted_reader("ab^c", |reader| {
            assert!(!reader.is_repaint_needed(None));
            let shown_colours = reader.rendered_layout.colours.clone();
            assert!(!reader.is_repaint_needed(Some(&shown_colours)));
            let other_colours = vec![HighlightSpec::with_fg(HighlightRole::Error); 3];
            assert!(reader.is_repaint_needed(Some(&other_colours)));
            for (name, change) in changes {
                change(reader);
                assert!(reader.is_repaint_needed(None), "{name}");
                reader.force_exec_prompt_and_repaint = false;
                reader.layout_and_repaint(L!("test"));
                assert!(!reader.is_repaint_needed(None), "{name}");
            }
        });
    }

    /// Verifies: REQ-SHELL-392. Technique: partition. Oracle: relation.
    ///
    /// The layout holds the command line, its colours, the cursor, the
    /// autosuggestion and the prompts as the reader has them.
    #[test]
    fn layout_holds_the_line_the_cursor_and_the_prompts() {
        with_painted_reader("ab^c", |reader| {
            reader.left_prompt_buff = "left".into();
            reader.mode_prompt_buff = "mode".into();
            reader.right_prompt_buff = "right".into();
            reader.autosuggestion.text = "abcdef".into();
            let layout = reader.make_layout_data();
            assert_eq!(layout.text, L!("abc"));
            assert_eq!(layout.colours.len(), 3);
            assert_eq!(layout.position, 2);
            assert_eq!(layout.pager_search_field_position, None);
            assert_eq!(layout.autosuggestion, L!("abcdef"));
            assert_eq!(layout.left_prompt_buff, L!("left"));
            assert_eq!(layout.mode_prompt_buff, L!("mode"));
            assert_eq!(layout.right_prompt_buff, L!("right"));
            assert!(layout.selection.is_none());
            assert!(layout.history_search_range.is_none());
        });
    }

    /// Verifies: REQ-SHELL-278. Technique: partition, boundary. Oracle: invariant.
    ///
    /// The line is painted with an autosuggestion, a history search match
    /// and a selection reaching past its end, obscured in silent mode, and
    /// the painting leaves the layout as it was.
    #[test]
    fn painting_keeps_the_layout_it_paints() {
        with_painted_reader("abc^", |reader| {
            reader.with_parser(|parser| {
                parser.set_one(
                    L!("fish_color_search_match"),
                    ParserEnvSetMode::new(EnvMode::LOCAL),
                    L!("red").to_owned(),
                )
            });
            reader.autosuggestion.text = "abcdef".into();
            reader.autosuggestion.search_string_range = 0..3;
            let mut layout = reader.make_layout_data();
            layout.history_search_range = Some(SourceRange::new(1, 10));
            layout.selection = Some(SelectionData {
                begin: 2,
                start: 2,
                stop: 9,
            });
            for (silent, flash) in [(false, false), (false, true), (true, false)] {
                reader.conf.in_silent_mode = silent;
                reader.flash_autosuggestion = flash;
                reader.rendered_layout = layout.clone();
                reader.paint_layout(L!("test"), false);
                assert_eq!(reader.rendered_layout.text, layout.text);
                assert_eq!(reader.rendered_layout.colours, layout.colours);
            }
            reader.conf.in_silent_mode = false;
            reader.flash_autosuggestion = false;
            reader.layout_and_repaint_before_execution();
            assert!(!reader.is_repaint_needed(None));
        });
    }

    /// Verifies: REQ-SHELL-392. Technique: state-transition. Oracle: relation.
    ///
    /// A flash paints the range and then the line's own colours again; an
    /// empty range without a flashing autosuggestion, or a flash right
    /// after another, paints nothing but is counted as a flash.
    #[test]
    fn flash_returns_to_the_line_colours_and_skips_repeats() {
        with_painted_reader("abc^", |reader| {
            let colours = reader.rendered_layout.colours.clone();
            reader.last_flash = None;
            reader.flash_autosuggestion = true;
            reader.flash(1..10);
            assert_eq!(reader.rendered_layout.colours, colours);
            assert!(!reader.flash_autosuggestion);
            assert!(reader.last_flash.is_some());

            reader.last_flash = None;
            reader.rendered_layout.text = "unpainted".into();
            reader.flash(1..1);
            assert_eq!(reader.rendered_layout.text, L!("unpainted"));
            assert!(reader.last_flash.is_some());

            reader.last_flash = Some(Instant::now());
            reader.flash(0..2);
            assert_eq!(reader.rendered_layout.text, L!("unpainted"));

            reader.last_flash = None;
            reader.flash(0..1);
            assert_eq!(reader.rendered_layout.text, L!("abc"));
            assert_eq!(reader.rendered_layout.colours, colours);
        });
    }

    /// Verifies: REQ-SHELL-392. Technique: partition. Oracle: relation.
    ///
    /// A flash lasts its full `FLASH_DURATION` while nothing is typed, and a
    /// key already waiting on the input ends it at once, so that it is
    /// shorter than a flash with no key; the key is left to be read.
    #[test]
    fn a_typed_key_ends_the_flash_at_once() {
        with_painted_reader("abc^", |reader| {
            let (read_end, write_end) = nix::unistd::pipe().unwrap();
            let original_input = reader.conf.inputfd;
            reader.conf.inputfd = read_end.as_raw_fd();
            let flash_taking = |reader: &mut Reader<'_>| {
                reader.last_flash = None;
                let start = Instant::now();
                reader.flash(0..1);
                start.elapsed()
            };
            let without_a_key = flash_taking(reader);
            nix::unistd::write(&write_end, b"x").unwrap();
            let with_a_key = flash_taking(reader);
            reader.conf.inputfd = original_input;
            assert!(without_a_key >= FLASH_DURATION, "{without_a_key:?}");
            assert!(
                with_a_key < without_a_key,
                "{with_a_key:?} against {without_a_key:?}"
            );
            let mut left = [0_u8; 1];
            assert_eq!(nix::unistd::read(&read_end, &mut left).unwrap(), 1);
        });
    }

    /// Verifies: REQ-SHELL-393. Technique: partition. Oracle: specification.
    ///
    /// No query is sent while the test variable turns recurrent queries
    /// off, nor where queries are not allowed, and none is then waited
    /// for.
    #[test]
    fn recurrent_query_is_not_sent_where_queries_are_off() {
        with_painted_reader("^", |reader| {
            let colour = || RecurrentQuery {
                background_colour: Some(BackgroundColourQuery::default()),
                cursor_position: None,
            };
            reader.query(colour());
            assert!(reader.input_data.blocking_query.is_none());
            reader.with_parser(|parser| {
                parser.set_one(
                    L!("FISH_TEST_NO_RECURRENT_QUERIES"),
                    ParserEnvSetMode::new(EnvMode::LOCAL),
                    L!("1").to_owned(),
                )
            });
            reader.query(colour());
            assert!(reader.input_data.blocking_query.is_none());
            reader.lend(reader_save_screen_state);
        });
    }
}
