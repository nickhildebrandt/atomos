// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-31 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/screen.rs`; split by concern into the drawing,
//! the layout and the prompt's measure; its names by atomos's rules, its long
//! functions split, the WSL check cut and its drawing tested.
//!
//! The screen of the interactive reader: the prompts, the command line with
//! its autosuggestion, and the pager below, drawn with as few terminal
//! commands as it can. The screen keeps a model of what the terminal shows
//! and of what it should show, and writes the difference alone: the shared
//! beginning of each line is skipped, the rest written, and what is left of
//! the old line cleared. It cannot move blocks of text around, as ncurses
//! can, to show an insertion with fewer commands.
//!
//! A module of its own because the reader draws through it alone, while the
//! pager fills its lines and the `string` builtin shares its measure of
//! escape sequences.

use std::cell::RefCell;
use std::cmp::Ordering;
use std::io::Write as _;
use std::num::NonZeroU16;
use std::ops::Range;
use std::os::fd::RawFd;
use std::sync::PoisonError;
use std::sync::atomic::AtomicU32;
use std::time::SystemTime;

use atomos_aosh_common::write_loop;
use atomos_aosh_fallback::{fish_wcswidth_canonicalising, fish_wcwidth};
use atomos_aosh_widestring::{char_offset, wcs2bytes};
use libc::{STDERR_FILENO, STDOUT_FILENO};
use nix::sys::termios;

use crate::common::{get_omitted_newline_str, shell_modes};
use crate::env::Environment;
use crate::flog::{flog, flogf};
use crate::global_safety::RelaxedAtomicBool;
use crate::highlight::{HighlightColourResolver, HighlightRole, HighlightSpec};
use crate::key::ViewportPosition;
use crate::pager::{PAGER_MIN_HEIGHT, PageRendering, Pager};
use crate::prelude::*;
use crate::terminal::SgrTerminalCommand::EnterDimMode;
use crate::terminal::TerminalCommand::{
    self, ClearToEndOfLine, ClearToEndOfScreen, CursorDown, CursorLeft, CursorMove, CursorRight,
    CursorUp, Osc133PromptEnd, Osc133PromptStart, ScrollContentUp,
};
use crate::terminal::{BufferedOutputter, CardinalDirection, Outputter};
use crate::termsize::Termsize;
use crate::wutil::fstat;
use layout::{ScreenLayout, compute_layout};
use prompt::{LAYOUT_CACHE_SHARED, PromptLayout};

pub(crate) use prompt::escape_code_length;

mod layout;
mod prompt;

/// What a cell of the screen shows, so that a click on it can be taken back
/// to the command line or the pager.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub(crate) enum CharOffset {
    /// Nothing a click selects.
    #[default]
    None,
    /// The command line's character at this offset.
    Cmd(usize),
    /// The command line's position this cell stands for: the prompt and
    /// the autosuggestion stand for where they begin.
    Pointer(usize),
    /// The pager's completion of this index.
    Pager(usize),
}

/// A cell of a line: a character with its highlighting and what it shows.
#[derive(Debug, Clone, Default)]
struct HighlightedChar {
    /// How the character is drawn.
    highlight: HighlightSpec,
    /// The character, a control character as its control picture.
    character: char,
    /// What the cell shows of the command line.
    offset_in_cmdline: CharOffset,
}

/// One line of the screen: its cells, whether it continues on the next line
/// by the terminal's wrapping, and the width of its indentation.
#[derive(Debug, Clone, Default)]
pub(crate) struct Line {
    /// The cells, from the left.
    text: Vec<HighlightedChar>,
    /// Whether the line goes on in the next by the terminal's wrapping
    /// rather than by a newline.
    is_soft_wrapped: bool,
    /// The width of the indentation: the prompt's and the block's.
    indentation: usize,
}

impl Line {
    /// An empty line, for the pager to fill.
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// Empties the line.
    fn clear(&mut self) {
        self.text.clear();
    }

    /// Appends `character`, drawn as `highlight`, showing `offset_in_cmdline`.
    pub(crate) fn append(
        &mut self,
        character: char,
        highlight: HighlightSpec,
        offset_in_cmdline: CharOffset,
    ) {
        self.text.push(HighlightedChar {
            highlight,
            character: rendered_character(character),
            offset_in_cmdline,
        });
    }

    /// Appends each character of `text`, drawn as `highlight`, each showing
    /// `offset_in_cmdline`.
    pub(crate) fn append_str(
        &mut self,
        text: &wstr,
        highlight: HighlightSpec,
        offset_in_cmdline: CharOffset,
    ) {
        for character in text.chars() {
            self.append(character, highlight, offset_in_cmdline);
        }
    }

    /// The number of cells.
    pub(crate) fn len(&self) -> usize {
        self.text.len()
    }

    /// The character of cell `index`.
    pub(crate) fn char_at(&self, index: usize) -> char {
        self.text[index].character
    }

    /// The highlighting of cell `index`.
    fn colour_at(&self, index: usize) -> HighlightSpec {
        self.text[index].highlight
    }

    /// Appends the cells of `line`.
    pub(crate) fn append_line(&mut self, line: &Line) {
        self.text.extend_from_slice(&line.text);
    }

    /// The width of the first `max` cells, a character of no width (-1)
    /// counted as none.
    fn wcswidth_min_0(&self, max: usize) -> usize {
        self.text[..max.min(self.text.len())]
            .iter()
            .map(|cell| wcwidth_rendered_min_0(cell.character))
            .sum()
    }
}

/// A position on the screen: the column and the line.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
struct Cursor {
    /// The column.
    x: usize,
    /// The line, from the prompt's first.
    y: usize,
}

/// What a screen shows: its lines, its width, the cursor, and how many of
/// the lines are the prompt's.
#[derive(Debug, Clone, Default)]
pub(crate) struct ScreenData {
    /// The lines, from the prompt's first.
    line_datas: Vec<Line>,
    /// The width of the screen, once it is drawn.
    screen_width: Option<usize>,
    /// Where the next character is put while the lines are filled, and
    /// afterwards where the cursor stands.
    cursor: Cursor,
    /// How many lines of the prompt are on the screen.
    visible_prompt_lines: usize,
}

impl ScreenData {
    /// Appends an empty line and returns it, for the pager to fill.
    pub(crate) fn add_line(&mut self) -> &mut Line {
        let index = self.line_datas.len();
        self.line_datas.push(Line::new());
        &mut self.line_datas[index]
    }

    /// Removes every line.
    pub(crate) fn clear_lines(&mut self) {
        self.line_datas.clear();
    }

    /// Keeps `size` lines, adding empty ones where there are fewer.
    fn resize(&mut self, size: usize) {
        self.line_datas.resize(size, Line::default());
    }

    /// Line `index`, adding empty lines up to it where it is not there yet.
    pub(crate) fn create_line(&mut self, index: usize) -> &mut Line {
        if index >= self.line_datas.len() {
            self.line_datas.resize(index + 1, Line::default());
        }
        self.line_mut(index)
    }

    /// Inserts an empty line at `index` and returns it, for the pager's
    /// search field above its completions.
    ///
    /// # Panics
    ///
    /// If `index` lies beyond the last line's end.
    pub(crate) fn insert_line_at_index(&mut self, index: usize) -> &mut Line {
        assert!(
            index <= self.line_datas.len(),
            "a line is inserted at most after the last"
        );
        self.line_datas.insert(index, Line::default());
        &mut self.line_datas[index]
    }

    /// Line `index`.
    pub(crate) fn line(&self, index: usize) -> &Line {
        &self.line_datas[index]
    }

    /// Line `index`, to change.
    fn line_mut(&mut self, index: usize) -> &mut Line {
        &mut self.line_datas[index]
    }

    /// The number of lines.
    pub(crate) fn line_count(&self) -> usize {
        self.line_datas.len()
    }

    /// Appends the lines of `other`.
    fn append_lines(&mut self, other: &ScreenData) {
        self.line_datas.extend_from_slice(&other.line_datas);
    }

    /// Whether there is no line, for the pager to know it rendered nothing.
    pub(crate) fn is_empty(&self) -> bool {
        self.line_datas.is_empty()
    }
}

/// Where the cursor goes after the command line is filled in, and by how
/// many lines the screen is scrolled to show it.
#[derive(Debug, Clone, Copy)]
struct ScrolledCursor {
    /// The cursor's position on the unscrolled screen.
    cursor: Cursor,
    /// The lines scrolled out at the top.
    scroll_amount: usize,
}

/// The screen of the interactive reader: what the terminal shows, what it
/// should show, and how to get from the one to the other.
#[derive(Debug)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "four independent facts of the last drawing: no two of them are states of one thing"
)]
pub(crate) struct Screen {
    /// Whether the last autosuggestion drawn was cut short or hidden.
    pub(crate) autosuggestion_is_truncated: bool,
    /// Whether the last drawing was so long that only a part of the
    /// command line could be shown.
    pub(crate) scrolled: bool,
    /// The writer of the terminal.
    outputter: &'static RefCell<Outputter>,
    /// The terminal's descriptor, for what is written past the writer:
    /// the carriage returns of a reset and the drawing of a dumb terminal.
    terminal_fd: RawFd,
    /// The descriptors whose modification times tell that someone else
    /// wrote to the terminal: standard output and standard error.
    watched_fds: [RawFd; 2],
    /// The line of the terminal's window the prompt begins on, where the
    /// terminal said.
    viewport_y: Option<usize>,
    /// What the screen should show.
    desired: ScreenData,
    /// What the terminal shows.
    actual: ScreenData,
    /// The left prompt last drawn, or none where it must be drawn again.
    actual_left_prompt: Option<WString>,
    /// The width of the right prompt last drawn.
    last_right_prompt_width: usize,
    /// Where the terminal's wrapping takes the cursor after the last
    /// character written, without a cursor command.
    soft_wrap_location: Option<Cursor>,
    /// Whether the parts of the lines the screen did not fill may hold
    /// something, so that each line, those of `actual_lines_before_reset`
    /// too, is cleared to its end.
    need_clear_lines: bool,
    /// Whether there may be something below the lines, so that the screen
    /// is cleared to its end.
    need_clear_to_end: bool,
    /// The lines the terminal showed before a reset, to be cleared where a
    /// wider window needs fewer lines.
    actual_lines_before_reset: usize,
    /// The modification times of the watched descriptors after the
    /// screen's last write.
    watched_mtimes: [Option<SystemTime>; 2],
}

impl Default for Screen {
    fn default() -> Self {
        Self::new(
            Outputter::stdoutput(),
            STDOUT_FILENO,
            [STDOUT_FILENO, STDERR_FILENO],
        )
    }
}

impl Screen {
    /// A screen writing through `outputter` and to `terminal_fd`, watching
    /// `watched_fds` for the writes of others.
    fn new(
        outputter: &'static RefCell<Outputter>,
        terminal_fd: RawFd,
        watched_fds: [RawFd; 2],
    ) -> Self {
        Self {
            autosuggestion_is_truncated: false,
            scrolled: false,
            outputter,
            terminal_fd,
            watched_fds,
            viewport_y: None,
            desired: ScreenData::default(),
            actual: ScreenData::default(),
            actual_left_prompt: None,
            last_right_prompt_width: 0,
            soft_wrap_location: None,
            need_clear_lines: false,
            need_clear_to_end: false,
            actual_lines_before_reset: 0,
            watched_mtimes: [None; 2],
        }
    }

    /// Shows `left_prompt` and `right_prompt`, the command line
    /// `commandline` -- its part `autosuggested_range` the autosuggestion,
    /// each character drawn as `colours` says and indented by `indent` --
    /// with the cursor at `cursor_pos`, and the pager below, on a terminal
    /// of `curr_termsize`, writing only what differs from what it shows.
    /// The cursor goes to the pager's search field at
    /// `pager_search_field_position` where the pager has room. The final
    /// drawing of a command line, before it runs, is not scrolled to the
    /// cursor.
    ///
    /// # Panics
    ///
    /// If `cursor_pos` lies beyond the command line shown.
    #[expect(
        clippy::too_many_arguments,
        reason = "the reader hands over its whole state of one drawing at once, and the screen keeps none of it"
    )]
    pub(crate) fn write(
        &mut self,
        curr_termsize: Termsize,
        left_prompt: &wstr,
        right_prompt: &wstr,
        commandline: &wstr,
        autosuggested_range: Range<usize>,
        mut colours: Vec<HighlightSpec>,
        mut indent: Vec<i32>,
        cursor_pos: usize,
        pager_search_field_position: Option<usize>,
        vars: &dyn Environment,
        pager: &mut Pager,
        page_rendering: &mut PageRendering,
        is_final_rendering: bool,
    ) {
        static REPAINTS: AtomicU32 = AtomicU32::new(0);
        let screen_width = curr_termsize.width();
        let screen_height = curr_termsize.height();
        flogf!(
            screen,
            "Repaint %u",
            1 + REPAINTS.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        );

        // The command line: the explicit part and the autosuggestion.
        let explicit_before_suggestion = &commandline[..autosuggested_range.start];
        let autosuggestion = &commandline[autosuggested_range.clone()];
        let explicit_after_suggestion = &commandline[autosuggested_range.end..];

        // A dumb terminal is shown the text alone, without a right prompt.
        if is_dumb() {
            self.write_dumb(
                left_prompt,
                explicit_before_suggestion,
                explicit_after_suggestion,
            );
            return;
        }

        self.check_status();

        // A screen too narrow for anything is left alone.
        if screen_width < 4 {
            return;
        }

        let layout = compute_layout(
            screen_width,
            screen_height,
            self.viewport_y,
            left_prompt,
            right_prompt,
            explicit_before_suggestion,
            &mut colours,
            &mut indent,
            autosuggestion,
        );
        self.autosuggestion_is_truncated =
            !autosuggestion.is_empty() && autosuggestion != layout.autosuggestion;

        let effective_commandline = explicit_before_suggestion.to_owned()
            + &layout.autosuggestion[..]
            + explicit_after_suggestion;
        assert!(
            cursor_pos <= effective_commandline.len(),
            "the cursor stands within the command line or at its end"
        );
        let cells = CommandLineCells {
            text: &effective_commandline,
            colours: &colours,
            indent: &indent,
            before_suggestion: explicit_before_suggestion.len(),
            suggestion: layout.autosuggestion.len(),
            search_field_shown: pager.search_field_shown,
        };
        let scrolled_cursor = self.desire_command_line(
            &layout,
            &cells,
            (screen_width, screen_height),
            cursor_pos,
            is_final_rendering,
        );

        // An empty line follows a full last line, unless the autosuggestion
        // filled it.
        if self
            .desired
            .line_datas
            .last()
            .is_some_and(|line| line.len() == screen_width)
            && (commandline.is_empty()
                || autosuggestion.is_empty()
                || !explicit_after_suggestion.is_empty())
        {
            self.desired.add_line();
        }

        self.desire_pager(
            curr_termsize,
            scrolled_cursor,
            pager_search_field_position,
            pager,
            page_rendering,
            is_final_rendering,
        );
        self.desired.visible_prompt_lines =
            layout
                .left_prompt_lines
                .saturating_sub(if is_final_rendering {
                    0
                } else {
                    scrolled_cursor.scroll_amount
                });

        self.with_buffered_output(|screen| {
            screen.update(
                vars,
                screen_width,
                &layout.left_prompt,
                &layout.right_prompt,
            );
        });
        self.save_status();
    }

    /// Writes the prompt and the explicit command line, without the
    /// autosuggestion, straight to a dumb terminal.
    fn write_dumb(&self, left_prompt: &wstr, before_suggestion: &wstr, after_suggestion: &wstr) {
        _ = write_loop(&self.terminal_fd, b"\r");
        _ = write_loop(&self.terminal_fd, &wcs2bytes(left_prompt));
        _ = write_loop(&self.terminal_fd, &wcs2bytes(before_suggestion));
        _ = write_loop(&self.terminal_fd, &wcs2bytes(after_suggestion));
    }

    /// Fills the desired screen with room for the prompt and the command
    /// line `cells`, a screen of `size` (width, height), and returns where
    /// the cursor at `cursor_pos` stands and how far the screen scrolls to
    /// show it.
    fn desire_command_line(
        &mut self,
        layout: &ScreenLayout,
        cells: &CommandLineCells<'_>,
        (screen_width, screen_height): (usize, usize),
        cursor_pos: usize,
        is_final_rendering: bool,
    ) -> ScrolledCursor {
        self.desired.screen_width = Some(screen_width);
        self.desired.cursor = Cursor {
            x: 0,
            y: layout.left_prompt_lines - 1,
        };
        self.desired.clear_lines();
        self.desired.resize(layout.left_prompt_lines);

        // Spaces for the left prompt.
        let prompt_room = Placement {
            offset: if cells.search_field_shown {
                CharOffset::None
            } else {
                CharOffset::Pointer(0)
            },
            max_y: usize::MAX,
            indent: 0,
            prompt_width: layout.left_prompt_space,
            screen_width,
        };
        for _ in 0..layout.left_prompt_space {
            self.desired_append_char(&prompt_room, ' ', HighlightSpec::new(), 1);
        }

        // Where the prompt does not fill its last line, the command line's
        // lines begin where the prompt ends.
        let mut placement = Placement {
            prompt_width: if layout.left_prompt_space == screen_width {
                0
            } else {
                layout.left_prompt_space
            },
            ..prompt_room
        };

        // Before the cursor nothing is cut: no line limit holds.
        let characters = cells.text.as_char_slice();
        for index in 0..cursor_pos {
            cells.place(&mut placement, index);
            self.desired_append_char(
                &placement,
                characters[index],
                cells.colours[index],
                wcwidth_rendered_min_0(characters[index]),
            );
        }

        let last_soft_wrapped = self
            .desired
            .line_datas
            .last()
            .is_some_and(|line| line.is_soft_wrapped);
        let scrolled_cursor = ScrolledCursor {
            cursor: self.desired.cursor,
            scroll_amount: (self.desired.line_count() + usize::from(last_soft_wrapped))
                .saturating_sub(screen_height),
        };

        // After the cursor, the lines end with the screen's, or with the
        // cursor's where the screen scrolls; a final drawing shows all.
        placement.max_y = if is_final_rendering {
            usize::MAX
        } else if scrolled_cursor.scroll_amount != 0 {
            scrolled_cursor.cursor.y
        } else {
            screen_height - 1
        };
        for index in cursor_pos..characters.len() {
            cells.place(&mut placement, index);
            if !self.desired_append_char(
                &placement,
                characters[index],
                cells.colours[index],
                wcwidth_rendered_min_0(characters[index]),
            ) {
                break;
            }
        }
        scrolled_cursor
    }

    /// Puts the cursor where it goes -- the pager's search field, or its
    /// place in the command line, scrolled -- and the pager's lines, given
    /// the room left below the command line on a terminal of
    /// `curr_termsize`.
    fn desire_pager(
        &mut self,
        curr_termsize: Termsize,
        scrolled_cursor: ScrolledCursor,
        pager_search_field_position: Option<usize>,
        pager: &mut Pager,
        page_rendering: &mut PageRendering,
        is_final_rendering: bool,
    ) {
        // A line wrapped by the autosuggestion alone, the cursor at the
        // start of the next, does not count as the command line's.
        let cursor = self.desired.cursor;
        let wrapped_by_suggestion = cursor.x == 0
            && cursor.y.checked_sub(1).is_some_and(|y| {
                let line = &self.desired.line_datas[y];
                line.is_soft_wrapped
                    && line.colour_at(line.len() - 1).foreground == HighlightRole::Autosuggestion
            });
        let full_line_count = cursor.y + 1 - usize::from(wrapped_by_suggestion);
        let pager_available_height = reduced_height(curr_termsize.height_u16(), full_line_count);

        self.desired.cursor = match pager_search_field_position {
            Some(x) if usize::from(pager_available_height.get()) >= PAGER_MIN_HEIGHT => Cursor {
                x,
                y: self.desired.line_count(),
            },
            _ => {
                let ScrolledCursor {
                    mut cursor,
                    scroll_amount,
                } = scrolled_cursor;
                if scroll_amount != 0 && !is_final_rendering {
                    self.desired.line_datas = self.desired.line_datas.split_off(scroll_amount);
                    cursor.y -= scroll_amount;
                }
                cursor
            }
        };

        // The pager gets the terminal's width and the height the command
        // line leaves.
        pager.set_term_size(&Termsize::new(
            curr_termsize.width_u16(),
            pager_available_height,
        ));
        pager.update_rendering(page_rendering);
        self.desired.append_lines(&page_rendering.screen_data);
        self.scrolled = scrolled_cursor.scroll_amount != 0;
    }

    /// Forgets what the terminal shows, so that the next drawing writes
    /// everything, the prompt too where `repaint_prompt`; the cursor is
    /// taken to be still on the line it was.
    pub(crate) fn reset_line(&mut self, repaint_prompt: bool) {
        // Remember how many lines were written, to clear those the next
        // drawing does not fill: a window made wider needs fewer.
        self.actual_lines_before_reset =
            self.actual_lines_before_reset.max(self.actual.line_count());

        if repaint_prompt {
            self.actual_left_prompt = None;
            self.need_clear_to_end = true;
        }
        self.actual.clear_lines();
        self.need_clear_lines = true;

        // To the line's start, so that the next drawing knows the column.
        _ = write_loop(&self.terminal_fd, b"\r");
        self.actual.cursor.x = 0;

        self.save_status();
    }

    /// Scrolls the lines above the prompt out of the window, into the
    /// terminal's scrollback, so that the prompt begins at its top.
    pub(crate) fn push_to_scrollback(&mut self) {
        let Some(lines_to_scroll) = self.viewport_y else {
            return;
        };
        flog!(reader, "Pushing to scrollback");
        if lines_to_scroll == 0 {
            return;
        }
        let mut out = BufferedOutputter::new(self.outputter);
        out.write_command(ScrollContentUp {
            lines: lines_to_scroll,
        });
        out.write_command(CursorMove(CardinalDirection::Up, lines_to_scroll));
        self.set_position_in_viewport("scrollback-push", Some(0));
    }

    /// Takes the prompt to begin on line `viewport_y` of the window, as
    /// `whence` found.
    pub(crate) fn set_position_in_viewport(&mut self, whence: &str, viewport_y: Option<usize>) {
        flogf!(
            reader,
            "Setting screen y to %s due to %s",
            viewport_y.map_or("<none>".to_owned(), |y| format!("{y}")),
            whence,
        );
        self.viewport_y = viewport_y;
    }

    /// Takes the prompt to have moved up where the lines drawn below it
    /// would pass the bottom of a window of `screen_height` lines: the
    /// terminal scrolled them up.
    pub(crate) fn autoscroll(&mut self, screen_height: usize) {
        let Some(viewport_y) = self.viewport_y else {
            return;
        };
        let actual_lines = self.actual.line_count();
        let remaining_vertical_space = screen_height.saturating_sub(actual_lines);
        if viewport_y > remaining_vertical_space {
            flogf!(
                reader,
                "printing %u lines at y=%u would exceed window height (%u); \
                    assuming the extra lines have been pushed to scrollback, setting screen y to %d",
                actual_lines,
                viewport_y,
                screen_height,
                remaining_vertical_space,
            );
            self.set_position_in_viewport("autoscroll", Some(remaining_vertical_space));
        }
    }

    /// The window's line the prompt begins on, the terminal having
    /// reported the cursor on line `viewport_cursor_y`; the top where that
    /// is above the screen's cursor.
    pub(crate) fn command_line_y_given_cursor_y(&mut self, viewport_cursor_y: usize) -> usize {
        let prompt_y = viewport_cursor_y.checked_sub(self.actual.cursor.y);
        prompt_y.unwrap_or_else(|| {
            flog!(
                reader,
                "Reported cursor line index",
                viewport_cursor_y,
                "is above fish's cursor",
                self.actual.cursor.y
            );
            0
        })
    }

    /// What the cell at `viewport_position` of the window shows, for a
    /// click: the nearest cell of the command line or the pager, the
    /// position after a line's end where the click is past it.
    pub(crate) fn offset_in_cmdline_given_cursor(
        &mut self,
        viewport_position: ViewportPosition,
    ) -> CharOffset {
        // A reset empties what is shown but keeps the viewport's line, which
        // the terminal's next cursor position answer sets again: a click
        // before the next drawing shows nothing.
        let (Some(viewport_y), Some(last_line)) =
            (self.viewport_y, self.actual.line_count().checked_sub(1))
        else {
            return CharOffset::None;
        };
        let y = viewport_position
            .y
            .checked_sub(viewport_y)
            .unwrap_or_else(|| {
                flog!(
                    reader,
                    "Given y",
                    viewport_position.y,
                    "exceeds the prompt's y",
                    viewport_y,
                    "inferred from reported cursor position",
                );
                0
            })
            .max(self.actual.visible_prompt_lines.saturating_sub(1))
            .min(last_line);
        let line = self.actual.line(y);
        let x = viewport_position.x.max(line.indentation);
        let offset = line
            .text
            .get(x)
            .or(line.text.last())
            .or(if y > 0 {
                self.actual.line(y - 1).text.last()
            } else {
                None
            })
            .map_or(CharOffset::Pointer(0), |cell| cell.offset_in_cmdline);
        match offset {
            CharOffset::Cmd(value) if x >= line.len() => CharOffset::Cmd(value + 1),
            CharOffset::Pager(_) if x >= line.len() => CharOffset::None,
            offset => offset,
        }
    }

    /// Forgets what the terminal shows and goes to a new line, marking a
    /// line that output left without a newline (the `PROMPT_SP` mark) on a
    /// screen of `screen_width`.
    pub(crate) fn reset_abandoning_line(&mut self, screen_width: Option<usize>) {
        self.actual.cursor.y = 0;
        self.actual.clear_lines();
        self.actual_left_prompt = None;
        self.need_clear_lines = true;

        _ = write_loop(
            &self.terminal_fd,
            &abandon_line_string(screen_width, get_omitted_newline_str()),
        );
        self.actual.cursor.x = 0;

        self.save_status();
    }

    /// Notes the watched descriptors' modification times, so that the
    /// screen's own writes are not taken for another's.
    pub(crate) fn save_status(&mut self) {
        self.watched_mtimes = modification_times(self.watched_fds);
    }

    /// Whether the cursor is taken to stand on a line of its own, wrapped
    /// there from the full line above; never on a dumb terminal.
    pub(crate) fn cursor_is_wrapped_to_own_line(&self) -> bool {
        self.actual.cursor.x == 0
            && self.actual.cursor.y + 1 != self.actual.visible_prompt_lines
            && self.actual.cursor.y + 1 == self.actual.line_count()
            && self
                .actual
                .cursor
                .y
                .checked_sub(1)
                .is_some_and(|previous_y| self.actual.line(previous_y).is_soft_wrapped)
            && !is_dumb()
    }

    /// Appends `character`, drawn as `highlight` and `width` wide, to the
    /// desired screen at its cursor, as `placement` says: a newline begins
    /// an indented line, a carriage return empties the line, and a
    /// character past the screen's width wraps. Whether it fitted below
    /// line `placement.max_y`.
    fn desired_append_char(
        &mut self,
        placement: &Placement,
        character: char,
        highlight: HighlightSpec,
        width: usize,
    ) -> bool {
        let mut line_no = self.desired.cursor.y;

        if character == '\n' {
            // The line ends here; the next begins indented.
            if self.desired.cursor.y + 1 > placement.max_y {
                return false;
            }
            self.desired.create_line(self.desired.cursor.y + 1);
            self.desired.line_mut(self.desired.cursor.y).is_soft_wrapped = false;
            self.desired.cursor.y += 1;
            let line_no = self.desired.cursor.y;
            self.desired.cursor.x = 0;
            let indentation = placement.prompt_width + placement.indent * INDENT_STEP;
            self.desired.line_mut(line_no).indentation = indentation;
            for _ in 0..indentation {
                if !self.desired_append_char(placement, ' ', HighlightSpec::default(), 1) {
                    return false;
                }
            }
        } else if character == '\r' {
            self.desired.line_mut(line_no).clear();
            self.desired.cursor.x = 0;
        } else {
            if line_no > placement.max_y {
                return false;
            }
            self.desired.create_line(line_no);

            // At the end of the line, continue on the next.
            if self.desired.cursor.x + width > placement.screen_width {
                if self.desired.cursor.y + 1 > placement.max_y {
                    return false;
                }
                self.desired.line_mut(self.desired.cursor.y).is_soft_wrapped = true;
                line_no = self.desired.line_count();
                self.desired.add_line();
                self.desired.cursor.y += 1;
                self.desired.cursor.x = 0;
            }

            self.desired
                .line_mut(line_no)
                .append(character, highlight, placement.offset);
            self.desired.cursor.x += width;

            // The cursor wraps at the last column even where the line does
            // not, which avoids surprises there.
            if self.desired.cursor.x >= placement.screen_width {
                self.desired.line_mut(line_no).is_soft_wrapped = true;
                self.desired.cursor.x = 0;
                self.desired.cursor.y += 1;
            }
        }
        true
    }

    /// Forgets what the terminal shows where someone else wrote to it since
    /// the screen's last write: the cursor is taken to be still on its
    /// line, and everything is drawn again.
    fn check_status(&mut self) {
        flush_standard_streams();
        if self.watched_mtimes != modification_times(self.watched_fds) {
            let previous_line = self.actual.cursor.y;
            self.reset_line(true);
            self.actual.cursor.y = previous_line;
        }
    }

    /// Moves the terminal's cursor to (`new_x`, `new_y`), where it is not
    /// there.
    fn r#move(&mut self, new_x: usize, new_y: usize) {
        if self.actual.cursor.x == new_x && self.actual.cursor.y == new_y {
            return;
        }
        self.with_buffered_output(|screen| screen.do_move(new_x, new_y));
    }

    /// Writes the commands that move the cursor to (`new_x`, `new_y`).
    fn do_move(&mut self, new_x: usize, new_y: usize) {
        // At the end of the window the cursor either stuck to the edge or
        // did not; a carriage return, or a newline to go down, settles it.
        if self.actual.screen_width == Some(self.actual.cursor.x) {
            if new_y <= self.actual.cursor.y {
                self.outputter.borrow_mut().push(b'\r');
            } else {
                self.outputter.borrow_mut().push(b'\n');
                self.actual.cursor.y += 1;
            }
            self.actual.cursor.x = 0;
        }

        let vertical = match new_y.cmp(&self.actual.cursor.y) {
            Ordering::Less => Some(CursorUp),
            Ordering::Greater => {
                // Cursor down is a newline (fish-shell issue 4505); with ONLCR
                // the terminal's line discipline also returns the carriage.
                if shell_modes()
                    .output_flags
                    .contains(termios::OutputFlags::ONLCR)
                {
                    self.actual.cursor.x = 0;
                }
                Some(CursorDown)
            }
            Ordering::Equal => None,
        };
        if let Some(command) = vertical {
            for _ in 0..new_y.abs_diff(self.actual.cursor.y) {
                self.outputter.borrow_mut().write_command(command.clone());
            }
        }

        let mut from_x = self.actual.cursor.x;
        if from_x != new_x && new_x == 0 {
            self.outputter.borrow_mut().push(b'\r');
            from_x = 0;
        }

        // Written at once, which avoids glitches in iTerm (fish-shell issue 1448).
        let steps = new_x.abs_diff(from_x);
        let direction = if new_x < from_x {
            CardinalDirection::Left
        } else {
            CardinalDirection::Right
        };
        let mut out = BufferedOutputter::new(self.outputter);
        match (steps, direction) {
            (0, _) => {}
            (1, CardinalDirection::Left) => {
                out.write_command(CursorLeft);
            }
            (1, _) => {
                out.write_command(CursorRight);
            }
            (_, direction) => {
                out.write_command(CursorMove(direction, steps));
            }
        }

        self.actual.cursor.x = new_x;
        self.actual.cursor.y = new_y;
    }

    /// Writes `character`, `width` wide, at the cursor.
    fn write_char(&mut self, character: char, width: usize) {
        self.actual.cursor.x = self.actual.cursor.x.wrapping_add(width);
        self.outputter.borrow_mut().writech(character);
        if Some(self.actual.cursor.x) == self.actual.screen_width {
            // Some terminals keep the cursor at the margin, others let it
            // go past the end without wrapping; the next move settles it.
            self.soft_wrap_location = Some(Cursor {
                x: 0,
                y: self.actual.cursor.y + 1,
            });
        } else {
            self.soft_wrap_location = None;
        }
    }

    /// Writes `command` to the terminal, for the reader's commands that
    /// must go out in order with the screen's.
    pub(crate) fn write_command(&mut self, command: TerminalCommand<'_>) {
        self.outputter.borrow_mut().write_command(command);
    }

    /// Writes `text`.
    fn write_str(&mut self, text: &wstr) {
        self.outputter.borrow_mut().write_wstr(text);
    }

    /// Takes the cursor to be at (`x`, `y`) already where the terminal's
    /// wrapping took it there and the line above is soft wrapped, so that
    /// the terminal wraps and a copied text has no newline in it.
    fn handle_soft_wrap(&mut self, x: usize, y: usize) {
        if let Some(location) = self.soft_wrap_location.filter(|location| {
            (location.x, location.y) == (x, y) && self.desired.line(y - 1).is_soft_wrapped
        }) {
            self.actual.cursor = location;
        }
    }

    /// Whether line `i` should be left by the terminal's wrapping: it is
    /// soft wrapped and the next line is new or begins differently.
    fn should_wrap(&self, i: usize) -> bool {
        self.desired.line(i).is_soft_wrapped
            && i + 1 < self.desired.line_count()
            && (i + 1 >= self.actual.line_count()
                || line_shared_prefix(self.actual.line(i + 1), self.desired.line(i + 1)) == 0)
    }

    /// Runs `write` with the output buffered, written at once at its end.
    fn with_buffered_output(&mut self, write: impl FnOnce(&mut Self)) {
        self.outputter.borrow_mut().begin_buffering();
        write(self);
        self.outputter.borrow_mut().end_buffering();
    }

    /// Writes what the terminal needs to show the desired screen of
    /// `screen_width`, with `left_prompt` and `right_prompt` (cut to the
    /// width already), colours resolved in `vars`.
    fn update(
        &mut self,
        vars: &dyn Environment,
        screen_width: usize,
        left_prompt: &wstr,
        right_prompt: &wstr,
    ) {
        let (left_prompt_layout, right_prompt_width) = {
            let mut cached_layouts = LAYOUT_CACHE_SHARED
                .lock()
                .unwrap_or_else(PoisonError::into_inner);
            let left_prompt_layout =
                cached_layouts.calc_prompt_layout(left_prompt, None, usize::MAX);
            let right_prompt_layout =
                cached_layouts.calc_prompt_layout(right_prompt, None, usize::MAX);
            (left_prompt_layout, right_prompt_layout.last_line_width)
        };

        // How many lines below to clear (mostly none).
        let actual_lines_before_reset = std::mem::take(&mut self.actual_lines_before_reset);

        let is_prompt_visible = self.desired.visible_prompt_lines > 0;
        let prompt_last_line_width = left_prompt_layout.last_line_width;
        let mut redraw = Redraw {
            vars,
            colour_resolver: HighlightColourResolver::new(),
            screen_width,
            right_prompt,
            right_prompt_width,
            is_prompt_visible,
            prompt_last_line: self.desired.visible_prompt_lines.saturating_sub(1),
            prompt_last_line_width,
            prompt_last_line_screen_wide: is_prompt_visible
                && prompt_last_line_width == screen_width,
            need_clear_lines: self.need_clear_lines,
            need_clear_to_end: self.need_clear_to_end,
            has_cleared_screen: false,
            prompt_rewritten: false,
        };

        if self.actual.screen_width != Some(screen_width) {
            // No clearing for the very first output (fish-shell issue 402).
            if self.actual.screen_width.is_some_and(|width| width > 0) {
                redraw.need_clear_to_end = true;
                self.r#move(0, 0);
                self.reset_line(false);

                redraw.need_clear_lines |= self.need_clear_lines;
                redraw.need_clear_to_end |= self.need_clear_to_end;
            }
            self.actual.screen_width = Some(screen_width);
        }

        self.need_clear_lines = false;
        self.need_clear_to_end = false;

        // Lines that hold something the desired screen does not need are
        // cleared.
        let lines_with_stuff = actual_lines_before_reset.max(self.actual.line_count());
        if self.desired.line_count() < lines_with_stuff {
            redraw.need_clear_to_end = true;
        }

        self.update_left_prompt(&mut redraw, left_prompt, &left_prompt_layout);

        let commandline_start =
            redraw.prompt_last_line + usize::from(redraw.prompt_last_line_screen_wide);
        for i in commandline_start..self.desired.line_count() {
            self.update_line(&mut redraw, i);
        }

        // To the line's start, in case the width is wrong somewhere; not in
        // Midnight Commander (https://midnight-commander.org/ticket/4258).
        if !MIDNIGHT_COMMANDER_HACK.load() {
            self.r#move(0, self.actual.cursor.y);
        }

        // Clear the lines left below, where the screen was not cleared.
        if !redraw.has_cleared_screen && redraw.need_clear_to_end {
            redraw.set_colour(self.outputter, HighlightSpec::new());
            for i in self.desired.line_count()..lines_with_stuff {
                self.r#move(0, i);
                self.write_command(ClearToEndOfLine);
            }
        }

        let Cursor { x, y } = self.desired.cursor;
        self.r#move(x, y);
        redraw.set_colour(self.outputter, HighlightSpec::new());

        // The terminal now shows the desired screen.
        self.actual = self.desired.clone();
        self.last_right_prompt_width = right_prompt_width;
    }

    /// Writes the left prompt where it changed, or where its last line
    /// fills the screen and must be written again for the terminal to
    /// wrap; writes the prompt's marks alone where it is not visible.
    fn update_left_prompt(
        &mut self,
        redraw: &mut Redraw<'_>,
        left_prompt: &wstr,
        layout: &PromptLayout,
    ) {
        let prompt_changed = redraw.is_prompt_visible
            && (self
                .actual_left_prompt
                .as_ref()
                .is_none_or(|prompt| prompt != left_prompt)
                || self.actual.visible_prompt_lines != self.desired.visible_prompt_lines);
        let prompt_last_line_should_wrap =
            redraw.prompt_last_line_screen_wide && self.should_wrap(redraw.prompt_last_line);

        redraw.prompt_rewritten = prompt_changed;
        if prompt_changed || prompt_last_line_should_wrap {
            let mut start;
            if prompt_changed {
                self.r#move(0, 0);
                let prompt_first_visible_line =
                    layout.line_starts.len() - self.desired.visible_prompt_lines;
                start = layout.line_starts[prompt_first_visible_line];
                if self.desired.visible_prompt_lines == 1 {
                    self.write_command(Osc133PromptStart);
                }
                for (i, &next_line) in layout.line_starts[prompt_first_visible_line + 1..]
                    .iter()
                    .enumerate()
                {
                    self.write_command(ClearToEndOfLine);
                    if i == 0 {
                        self.write_command(Osc133PromptStart);
                    }
                    self.write_str(&left_prompt[start..next_line]);
                    start = next_line;
                }
            } else {
                self.r#move(0, redraw.prompt_last_line);
                start = layout.line_starts.last().copied().unwrap_or_default();
            }
            self.write_str(&left_prompt[start..]);
            self.write_command(Osc133PromptEnd);
            self.actual_left_prompt = Some(left_prompt.to_owned());
            self.actual.cursor.x = redraw.prompt_last_line_width;
            self.actual.cursor.y = redraw.prompt_last_line;
            if prompt_last_line_should_wrap {
                self.soft_wrap_location = Some(Cursor {
                    x: 0,
                    y: redraw.prompt_last_line + 1,
                });
            }
        } else if self.actual_left_prompt.is_none() {
            // Drawn again with the prompt out of sight: its marks alone.
            self.r#move(0, 0);
            self.write_command(Osc133PromptStart);
            self.write_command(Osc133PromptEnd);
            self.actual_left_prompt = Some(left_prompt.to_owned());
        }
    }

    /// Writes what line `i` needs: past the part it shares with what the
    /// terminal shows, its characters, then a clearing of what is left of
    /// the old line, and the right prompt on the prompt's line.
    fn update_line(&mut self, redraw: &mut Redraw<'_>, i: usize) {
        self.actual.create_line(i);
        let is_prompt_line = redraw.is_prompt_visible && i == redraw.prompt_last_line;
        let start_pos = if is_prompt_line {
            redraw.prompt_last_line_width
        } else {
            0
        };
        let mut has_cleared_line = false;

        // The last line clears the screen below, unless the cursor will end
        // in the last column (fish-shell issue 6951).
        let should_clear_screen_this_line = redraw.need_clear_to_end
            && i + 1 == self.desired.line_count()
            && !(self.desired.cursor.x == 0 && self.desired.cursor.y == self.desired.line_count());

        let previously_prompt_line = self.actual.visible_prompt_lines > i + 1
            || (self.actual.visible_prompt_lines == i + 1 && !is_prompt_line);

        // Where the prompt was written again, the columns of a longer
        // prompt before still show its text, not the spaces the screen
        // keeps for it: nothing of the prompt's line is taken as shown.
        let shared_prefix = if self.scrolled
            || previously_prompt_line
            || (is_prompt_line && redraw.prompt_rewritten)
        {
            0
        } else {
            line_shared_prefix(self.desired.line(i), self.actual.line(i))
        };
        let mut skip_prefix = shared_prefix;
        let indentation = self.desired.line(i).indentation;
        if shared_prefix < indentation || previously_prompt_line {
            if !redraw.has_cleared_screen
                && (indentation > self.actual.line(i).indentation || previously_prompt_line)
            {
                redraw.set_colour(self.outputter, HighlightSpec::new());
                self.r#move(start_pos, i);
                self.write_command(if should_clear_screen_this_line {
                    ClearToEndOfScreen
                } else {
                    ClearToEndOfLine
                });
                if i == 0 && start_pos == 0 {
                    // The prompt's marks were cleared with the line.
                    self.write_command(Osc133PromptStart);
                    self.write_command(Osc133PromptEnd);
                }
                redraw.has_cleared_screen = should_clear_screen_this_line;
                has_cleared_line = true;
            }
            skip_prefix = indentation;
        }

        // Skip at least the prompt, and the width of what is unchanged.
        let mut skip_remaining = start_pos;
        if skip_prefix > 0 {
            let skip_width = if shared_prefix < skip_prefix {
                skip_prefix
            } else {
                self.desired.line(i).wcswidth_min_0(shared_prefix)
            };
            skip_remaining = skip_remaining.max(skip_width);
        }

        // A soft wrapped line whose next line changes at its start keeps
        // its last two characters to be written again, so that it wraps.
        if !should_clear_screen_this_line && self.should_wrap(i) {
            skip_remaining = skip_remaining.min(redraw.screen_width - 2);
            if is_prompt_line {
                skip_remaining = skip_remaining.max(redraw.prompt_last_line_width);
            }
        }

        let current_width =
            self.write_line_from(redraw, i, skip_remaining, should_clear_screen_this_line);

        // Clear the rest of the line where it may hold something, but not
        // after writing to the last column: the sticky right edge would
        // clear the character written there.
        let clear_remainder = if redraw.has_cleared_screen
            || has_cleared_line
            || current_width >= redraw.screen_width
        {
            false
        } else if redraw.need_clear_lines
            || redraw.right_prompt_width < self.last_right_prompt_width
        {
            true
        } else {
            // The old line's width is measured only where it is not a
            // prefix of the new one: the measure is costly.
            let previous = self.actual.line(i);
            previous.text.len() != shared_prefix
                && previous.wcswidth_min_0(usize::MAX) > current_width
        };

        // The colour is reset even without a clearing, so that the next
        // line begins in the default background.
        redraw.set_colour(self.outputter, HighlightSpec::new());
        if clear_remainder {
            self.r#move(current_width, i);
            self.write_command(ClearToEndOfLine);
        }

        if is_prompt_line && redraw.right_prompt_width > 0 {
            self.write_right_prompt(redraw, i);
        }
    }

    /// Writes line `i` from its first character past `skip_remaining`
    /// columns, clearing the screen below first where it should; returns
    /// the width the line is written to.
    fn write_line_from(
        &mut self,
        redraw: &mut Redraw<'_>,
        i: usize,
        skip_remaining: usize,
        should_clear_screen_this_line: bool,
    ) -> usize {
        let length = self.desired.line(i).len();
        let mut current_width = 0;
        let mut j = 0;
        while j < length {
            let width = wcwidth_rendered_min_0(self.desired.line(i).char_at(j));
            if current_width + width > skip_remaining {
                break;
            }
            current_width += width;
            j += 1;
        }

        loop {
            let done = j >= length;
            // The screen is cleared before the last column is written to:
            // after it, the sticky right cursor would lose the character
            // there; much earlier, the soft wrapping would be lost.
            if should_clear_screen_this_line
                && !redraw.has_cleared_screen
                && (done
                    || current_width + wcwidth_rendered_min_0(self.desired.line(i).char_at(j))
                        >= redraw.screen_width)
            {
                redraw.set_colour(self.outputter, HighlightSpec::new());
                self.r#move(current_width, i);
                self.write_command(ClearToEndOfScreen);
                if i == 0 && current_width == 0 {
                    // The prompt's mark was cleared with the screen.
                    self.write_command(Osc133PromptStart);
                }
                redraw.has_cleared_screen = true;
            }
            if done {
                break;
            }

            self.handle_soft_wrap(current_width, i);
            self.r#move(current_width, i);
            let colour = self.desired.line(i).colour_at(j);
            redraw.set_colour(self.outputter, colour);
            let character = self.desired.line(i).char_at(j);
            let width = wcwidth_rendered_min_0(character);
            self.with_buffered_output(|screen| screen.write_char(character, width));
            current_width += width;
            j += 1;
        }
        current_width
    }

    /// Writes the right prompt at the end of line `i`, then returns to the
    /// line's start by moving left: a carriage return could take a cursor
    /// wrapped by a narrowed window to the next line's start.
    fn write_right_prompt(&mut self, redraw: &mut Redraw<'_>, i: usize) {
        // To the line's start first, independent of the width, against a
        // staircase where the Shell and the terminal disagree.
        self.r#move(0, i);
        self.r#move(redraw.screen_width - redraw.right_prompt_width, i);
        redraw.set_colour(self.outputter, HighlightSpec::new());
        self.write_str(redraw.right_prompt);
        self.actual.cursor.x += redraw.right_prompt_width;

        let Cursor { x, y } = self.actual.cursor;
        self.r#move(x - redraw.right_prompt_width, y);
        self.write_str(L!("\r"));
        self.actual.cursor.x = 0;
    }
}

/// The command line as the screen fills it in: its text with the shown
/// autosuggestion in place, and how each character is drawn.
struct CommandLineCells<'a> {
    /// The text.
    text: &'a wstr,
    /// Each character's highlighting.
    colours: &'a [HighlightSpec],
    /// Each character's block depth.
    indent: &'a [i32],
    /// The length of the explicit part before the autosuggestion.
    before_suggestion: usize,
    /// The length of the autosuggestion shown.
    suggestion: usize,
    /// Whether the pager's search field takes the clicks.
    search_field_shown: bool,
}

impl CommandLineCells<'_> {
    /// Sets in `placement` what character `index` shows and its block depth.
    fn place(&self, placement: &mut Placement, index: usize) {
        placement.offset = if self.search_field_shown {
            CharOffset::None
        } else if index < self.before_suggestion {
            CharOffset::Cmd(index)
        } else if index < self.before_suggestion + self.suggestion {
            CharOffset::Pointer(self.before_suggestion)
        } else {
            CharOffset::Cmd(index - self.suggestion)
        };
        placement.indent = usize::try_from(self.indent[index]).unwrap_or_default();
    }
}

/// How a character is put on the desired screen.
#[derive(Debug, Clone, Copy)]
struct Placement {
    /// What the character shows.
    offset: CharOffset,
    /// The last line it may go on.
    max_y: usize,
    /// The block depth of a line a newline begins.
    indent: usize,
    /// The width a line a newline begins is indented by first.
    prompt_width: usize,
    /// The screen's width.
    screen_width: usize,
}

/// What one update keeps while it writes the lines.
#[expect(
    clippy::struct_excessive_bools,
    reason = "independent facts of one update: what is visible and what is still to be cleared"
)]
struct Redraw<'a> {
    /// The variables the colours are resolved in.
    vars: &'a dyn Environment,
    /// The resolver of the colours, caching for one update.
    colour_resolver: HighlightColourResolver,
    /// The screen's width.
    screen_width: usize,
    /// The right prompt.
    right_prompt: &'a wstr,
    /// The right prompt's width.
    right_prompt_width: usize,
    /// Whether a line of the prompt is on the screen.
    is_prompt_visible: bool,
    /// The prompt's last line.
    prompt_last_line: usize,
    /// The width of the prompt's last line.
    prompt_last_line_width: usize,
    /// Whether the prompt is visible and its last line fills the screen.
    prompt_last_line_screen_wide: bool,
    /// Whether each line is cleared to its end.
    need_clear_lines: bool,
    /// Whether the screen is cleared below the last line.
    need_clear_to_end: bool,
    /// Whether the screen was cleared to its end in this update.
    has_cleared_screen: bool,
    /// Whether the left prompt was written again in this update.
    prompt_rewritten: bool,
}

impl Redraw<'_> {
    /// Draws what follows on `outputter` as `highlight` resolves to.
    fn set_colour(&mut self, outputter: &RefCell<Outputter>, highlight: HighlightSpec) {
        outputter
            .borrow_mut()
            .set_text_face(self.colour_resolver.resolve_spec(&highlight, self.vars));
    }
}

/// `height` less `lines`, at least one line.
fn reduced_height(height: NonZeroU16, lines: usize) -> NonZeroU16 {
    NonZeroU16::new(
        height
            .get()
            .saturating_sub(u16::try_from(lines).unwrap_or(u16::MAX)),
    )
    .unwrap_or(NonZeroU16::MIN)
}

/// What goes to the terminal to leave a line that output ended without a
/// newline, on a screen of `screen_width`, marking it with `omitted_newline`
/// (the `PROMPT_SP` mark): the mark dim, then spaces to the line's end, so
/// that a line ended by a newline wraps and a line without one keeps the
/// mark; then, on the new line, the mark overwritten and the line cleared.
fn abandon_line_string(screen_width: Option<usize>, omitted_newline: &str) -> Vec<u8> {
    use std::iter::repeat_n;

    let Some(screen_width) = screen_width else {
        return vec![b'\r'];
    };

    let mut abandon_line_string = Outputter::new_buffering_no_assume_normal();

    // The mark's width is not checked: common.rs chose a mark of width one
    // per character.
    let non_space_width = omitted_newline.chars().count();
    // Greater, not equal: one more space may be needed below.
    if screen_width > non_space_width {
        abandon_line_string
            .style_writer()
            .write_command(EnterDimMode);

        abandon_line_string.write_bytes(omitted_newline.as_bytes());
        abandon_line_string.reset_text_face();
        abandon_line_string
            .contents_mut()
            .extend(repeat_n(b' ', screen_width - non_space_width));
    }

    abandon_line_string.push(b'\r');
    abandon_line_string.write_bytes(omitted_newline.as_bytes());
    // On a new line now, perhaps with the mark dropped on it: spaces
    // overwrite it and the line is cleared, so that a copied log has an
    // empty line there rather than spaces (fish commit 4417a6ee).
    abandon_line_string
        .contents_mut()
        .extend(repeat_n(b' ', non_space_width));
    abandon_line_string.push(b'\r');
    abandon_line_string.write_command(ClearToEndOfLine);
    abandon_line_string.take_contents()
}

/// Writes out what Rust's standard streams keep, so that it reaches the
/// Shell's standard output and error before what comes next: the screen's
/// drawing, a builtin's output handed to its job, or the Shell's own exit.
#[expect(
    clippy::disallowed_methods,
    reason = "the Shell's own terminal streams: what a builtin printed through them must reach the terminal before the screen draws, before a builtin's output is written to its redirections and after a job's summary was printed"
)]
pub(crate) fn flush_standard_streams() {
    _ = std::io::stdout().flush();
    _ = std::io::stderr().flush();
}

/// The modification times of `fds`, none where there is none.
fn modification_times(fds: [RawFd; 2]) -> [Option<SystemTime>; 2] {
    fds.map(|fd| fstat(fd).and_then(|metadata| metadata.modified()).ok())
}

/// Clears the screen from the cursor to its end at once.
pub(crate) fn screen_force_clear_to_end() {
    Outputter::stdoutput()
        .borrow_mut()
        .write_command(ClearToEndOfScreen);
}

/// Whether the screen ends with a carriage return to the line's start: not
/// in Midnight Commander, which reads the prompt's last line from the
/// terminal and breaks on one (<https://midnight-commander.org/ticket/4258>).
static MIDNIGHT_COMMANDER_HACK: RelaxedAtomicBool = RelaxedAtomicBool::new(false);

/// Leaves out the carriage return after the prompt, for Midnight Commander.
pub(crate) fn screen_set_midnight_commander_hack() {
    MIDNIGHT_COMMANDER_HACK.store(true);
}

/// Turns the hack for Midnight Commander off again, as it was before a
/// test turned it on: the flag is the process's, and a test that sets it
/// puts it back.
#[cfg(test)]
pub(crate) fn screen_clear_midnight_commander_hack() {
    MIDNIGHT_COMMANDER_HACK.store(false);
}

/// The number of columns a block indents by.
const INDENT_STEP: usize = 4;

/// Whether `character` takes no column: a combining mark, or a character
/// without a width.
fn is_invisible(character: char) -> bool {
    matches!(fish_wcwidth(character), None | Some(0))
}

/// The length of the shared prefix of `a` and `b`: the cells equal in text
/// and colour. A prefix ending before a combining character ends before the
/// character it combines with too.
fn line_shared_prefix(a: &Line, b: &Line) -> usize {
    let max = a.len().min(b.len());
    let Some(mut index) = (0..max).find(|&index| {
        a.char_at(index) != b.char_at(index) || a.colour_at(index) != b.colour_at(index)
    }) else {
        return max;
    };
    if index > 0 {
        // A possible combining mark: back until two printable characters,
        // or to the start.
        let combining = if is_invisible(a.char_at(index)) {
            Some(a)
        } else if is_invisible(b.char_at(index)) {
            Some(b)
        } else {
            None
        };
        if let Some(line) = combining {
            while index > 1
                && (is_invisible(line.char_at(index - 1)) || is_invisible(line.char_at(index)))
            {
                index -= 1;
            }
            if index == 1 && is_invisible(line.char_at(index)) {
                index = 0;
            }
        }
    }
    index
}

/// Whether the terminal is dumb: `TERM` is `dumb`.
pub(crate) static IS_DUMB: RelaxedAtomicBool = RelaxedAtomicBool::new(false);
/// Whether only shades of grey are written: `TERM` names a monochrome
/// terminal (`ansi-m`, `linux-m`, `xterm-mono`).
pub(crate) static ONLY_GRAYSCALE: RelaxedAtomicBool = RelaxedAtomicBool::new(false);

/// Whether the terminal is dumb, and is written text alone.
pub(crate) fn is_dumb() -> bool {
    IS_DUMB.load()
}

/// Whether only shades of grey are written.
pub(crate) fn only_grayscale() -> bool {
    ONLY_GRAYSCALE.load()
}

/// `character` as the screen shows it: a control character as its control
/// picture (U+2400 to U+241F), so that a tab or a vertical tab does not
/// move the cursor in a way the screen does not follow; the carriage
/// return and the newline the screen handles before.
fn rendered_character(character: char) -> char {
    if character <= '\x1F' {
        char_offset('\u{2400}', u32::from(character))
    } else {
        character
    }
}

/// The width of `character` as shown, none counted for no width.
fn wcwidth_rendered_min_0(character: char) -> usize {
    wcwidth_rendered(character).unwrap_or_default()
}

/// The width of `character` as shown, for the pager's columns.
pub(crate) fn wcwidth_rendered(character: char) -> Option<usize> {
    fish_wcwidth(rendered_character(character))
}

/// The width of `text` as shown, for the pager's columns.
pub(crate) fn wcswidth_rendered(text: &wstr) -> usize {
    fish_wcswidth_canonicalising(text, rendered_character).unwrap_or_default()
}

#[cfg(test)]
mod tests {
    use std::cell::RefCell;
    use std::num::NonZeroU16;
    use std::ops::Range;
    use std::os::fd::AsRawFd as _;
    use std::sync::atomic::Ordering;
    use std::time::SystemTime;

    use atomos_aosh_tempfile::TempFile;
    use libc::{STDERR_FILENO, STDOUT_FILENO};
    use nix::sys::termios::OutputFlags;
    use rand::RngExt as _;
    use rand::rngs::SmallRng;

    use crate::common::shell_modes;
    use crate::flog::{categories, get_flog_file_fd, set_flog_file_fd};
    use crate::highlight::{HighlightRole, HighlightSpec};
    use crate::key::ViewportPosition;
    use crate::pager::{PageRendering, Pager};
    use crate::parse_util::compute_indents;
    use crate::prelude::*;
    use crate::screen::{
        CharOffset, Cursor, IS_DUMB, Line, Screen, ScreenData, abandon_line_string,
        line_shared_prefix, rendered_character, screen_clear_midnight_commander_hack,
        screen_force_clear_to_end, screen_set_midnight_commander_hack, wcswidth_rendered,
        wcwidth_rendered,
    };
    use crate::terminal::Outputter;
    use crate::termsize::Termsize;
    use crate::tests::prelude::{TestEnvironment, property, serial, test_init};

    /// A terminal of the part of ECMA-48 the screen writes, as xterm does
    /// it: text with automatic wrapping at the right margin (DECAWM, the
    /// wrap pending until the next character), CR, LF as CR LF (the line
    /// discipline's ONLCR), BS, CUU, CUF, CUB, EL and ED; SGR and OSC change
    /// nothing shown.
    #[derive(Debug)]
    struct Terminal {
        /// The number of columns.
        width: usize,
        /// The rows written to, from the first.
        rows: Vec<Vec<char>>,
        /// The cursor's column.
        x: usize,
        /// The cursor's row.
        y: usize,
        /// Whether the next character goes to the next row's start.
        wrap_pending: bool,
    }

    impl Terminal {
        /// A blank terminal of `width` columns, the cursor at the top left.
        fn new(width: usize) -> Self {
            Self {
                width,
                rows: Vec::new(),
                x: 0,
                y: 0,
                wrap_pending: false,
            }
        }

        /// The cursor's row.
        fn row(&mut self) -> &mut Vec<char> {
            while self.rows.len() <= self.y {
                self.rows.push(vec![' '; self.width]);
            }
            &mut self.rows[self.y]
        }

        /// Shows `character` at the cursor.
        fn print(&mut self, character: char) {
            if self.wrap_pending {
                self.wrap_pending = false;
                self.x = 0;
                self.y += 1;
            }
            let x = self.x;
            self.row()[x] = character;
            if x + 1 == self.width {
                self.wrap_pending = true;
            } else {
                self.x += 1;
            }
        }

        /// Carries out the control sequence of `parameters` and `final_byte`.
        fn control_sequence(&mut self, parameters: &str, final_byte: char) {
            let count = parameters.parse::<usize>().unwrap_or(1).max(1);
            assert!("ACDJKm".contains(final_byte), "{final_byte:?}");
            if final_byte == 'm' {
                return;
            }
            self.wrap_pending = false;
            match final_byte {
                'A' => self.y = self.y.saturating_sub(count),
                'C' => self.x = (self.x + count).min(self.width - 1),
                'D' => self.x = self.x.saturating_sub(count),
                // EL, or ED: the row, then those below.
                _ => {
                    let x = self.x;
                    self.row()[x..].fill(' ');
                    if final_byte == 'J' {
                        self.rows.truncate(self.y + 1);
                    }
                }
            }
        }

        /// Carries out what the screen wrote.
        fn feed(&mut self, bytes: &[u8]) {
            let text = std::str::from_utf8(bytes).expect("the screen writes UTF-8");
            let mut characters = text.chars();
            while let Some(character) = characters.next() {
                match character {
                    '\r' => {
                        self.wrap_pending = false;
                        self.x = 0;
                    }
                    '\n' => {
                        self.wrap_pending = false;
                        self.x = 0;
                        self.y += 1;
                    }
                    '\x08' => {
                        self.wrap_pending = false;
                        self.x = self.x.saturating_sub(1);
                    }
                    '\x1b' => {
                        let introducer = characters.next();
                        assert!(matches!(introducer, Some('[' | ']')), "{introducer:?}");
                        if introducer == Some('[') {
                            let mut parameters = String::new();
                            let final_byte = loop {
                                let next = characters.next().expect("an ended control sequence");
                                if ('@'..='~').contains(&next) {
                                    break next;
                                }
                                parameters.push(next);
                            };
                            self.control_sequence(&parameters, final_byte);
                        } else {
                            // OSC, up to BEL or ST.
                            let mut previous = ' ';
                            for next in characters.by_ref() {
                                if next == '\x07' || (previous == '\x1b' && next == '\\') {
                                    break;
                                }
                                previous = next;
                            }
                        }
                    }
                    character => self.print(character),
                }
            }
        }

        /// The rows shown, without trailing blanks or trailing empty rows.
        fn shown(&self) -> Vec<String> {
            let mut shown: Vec<String> = self
                .rows
                .iter()
                .map(|row| row.iter().collect::<String>().trim_end().to_owned())
                .collect();
            while shown.last().is_some_and(String::is_empty) {
                shown.pop();
            }
            shown
        }
    }

    /// The shell's terminal modes with ONLCR, as a terminal's line
    /// discipline has them, while held; the modes before restored after.
    struct NewlineReturns(OutputFlags);

    impl NewlineReturns {
        /// Sets ONLCR.
        fn set() -> Self {
            let mut modes = shell_modes();
            let before = modes.output_flags;
            modes.output_flags.insert(OutputFlags::ONLCR);
            Self(before)
        }
    }

    impl Drop for NewlineReturns {
        fn drop(&mut self) {
            shell_modes().output_flags = self.0;
        }
    }

    /// The screen's log categories on and the log written to a file, while
    /// held; the log's place and categories before restored after.
    struct Logged {
        /// The log.
        file: TempFile,
        /// The log's descriptor before.
        before: i32,
    }

    impl Logged {
        /// Starts logging the reader and the screen to a file.
        fn start() -> Self {
            let file = atomos_aosh_tempfile::new_file().expect("a file for the log");
            let before = get_flog_file_fd();
            set_flog_file_fd(file.get().as_raw_fd());
            categories::reader.enabled.store(true, Ordering::Relaxed);
            categories::screen.enabled.store(true, Ordering::Relaxed);
            Self { file, before }
        }

        /// What was logged.
        fn text(&self) -> String {
            std::fs::read_to_string(self.file.path()).expect("the log")
        }
    }

    impl Drop for Logged {
        fn drop(&mut self) {
            categories::reader.enabled.store(false, Ordering::Relaxed);
            categories::screen.enabled.store(false, Ordering::Relaxed);
            set_flog_file_fd(self.before);
        }
    }

    /// The terminal dumb while held.
    struct Dumb;

    impl Dumb {
        /// Makes the terminal dumb.
        fn set() -> Self {
            IS_DUMB.store(true);
            Self
        }
    }

    impl Drop for Dumb {
        fn drop(&mut self) {
            IS_DUMB.store(false);
        }
    }

    /// One drawing the reader asks of the screen.
    #[derive(Debug, Clone)]
    struct Frame {
        /// The terminal's width.
        width: u16,
        /// The terminal's height.
        height: u16,
        /// The left prompt.
        left_prompt: WString,
        /// The right prompt.
        right_prompt: WString,
        /// The command line with the autosuggestion.
        commandline: WString,
        /// The autosuggestion's part of the command line.
        autosuggestion: Range<usize>,
        /// Each character's highlighting role, by a letter of `role`'s.
        roles: String,
        /// The cursor's position in the command line.
        cursor: usize,
        /// The pager's search field position, where it is shown.
        search_field: Option<usize>,
        /// Whether this is the final drawing.
        is_final: bool,
    }

    impl Frame {
        /// The drawing of `commandline` between the prompts, `width` wide,
        /// the cursor at its end.
        fn new(width: u16, left_prompt: &str, right_prompt: &str, commandline: &str) -> Self {
            let commandline = WString::from_str(commandline);
            Self {
                width,
                height: 24,
                left_prompt: WString::from_str(left_prompt),
                right_prompt: WString::from_str(right_prompt),
                autosuggestion: commandline.len()..commandline.len(),
                roles: "n".repeat(commandline.len()),
                cursor: commandline.len(),
                commandline,
                search_field: None,
                is_final: false,
            }
        }

        /// The drawing with `suggestion` suggested after the command line.
        fn suggesting(mut self, suggestion: &str) -> Self {
            let start = self.commandline.len();
            self.commandline.push_utfstr(&WString::from_str(suggestion));
            self.autosuggestion = start..self.commandline.len();
            self.roles.push_str(&"s".repeat(suggestion.len()));
            self
        }
    }

    /// The highlighting of role letter `letter`: `c` a command, `p` a
    /// parameter, `s` an autosuggestion, any other normal text.
    fn role(letter: char) -> HighlightSpec {
        HighlightSpec::with_fg(match letter {
            'c' => HighlightRole::Command,
            'p' => HighlightRole::Param,
            's' => HighlightRole::Autosuggestion,
            _ => HighlightRole::Normal,
        })
    }

    /// A non-zero size.
    fn nonzero(value: u16) -> NonZeroU16 {
        NonZeroU16::new(value).expect("a size of at least one")
    }

    /// A screen writing into a kept buffer, its direct writes going to a
    /// file and its watched modification times a file's.
    struct Drawn {
        /// The screen.
        screen: Screen,
        /// What it writes through.
        outputter: &'static RefCell<Outputter>,
        /// What it writes past the writer.
        terminal: TempFile,
        /// What it watches.
        watched: TempFile,
    }

    impl Drawn {
        /// A screen that has drawn nothing.
        fn new() -> Self {
            let outputter: &'static RefCell<Outputter> =
                Box::leak(Box::new(RefCell::new(Outputter::new_buffering())));
            let terminal = atomos_aosh_tempfile::new_file().expect("a file for the terminal");
            let watched = atomos_aosh_tempfile::new_file().expect("a file to watch");
            let mut screen = Screen::new(
                outputter,
                terminal.get().as_raw_fd(),
                [watched.get().as_raw_fd(); 2],
            );
            screen.save_status();
            Self {
                screen,
                outputter,
                terminal,
                watched,
            }
        }

        /// What was written through the writer since the last call.
        fn written(&self) -> Vec<u8> {
            std::mem::take(self.outputter.borrow_mut().contents_mut())
        }

        /// What was written past the writer.
        fn written_directly(&self) -> Vec<u8> {
            std::fs::read(self.terminal.path()).expect("the terminal's file")
        }

        /// Draws `frame` and returns what was written.
        fn draw(&mut self, frame: &Frame) -> Vec<u8> {
            let mut pager = Pager::default();
            let mut rendering = PageRendering::default();
            pager.search_field_shown = frame.search_field.is_some();
            self.screen.write(
                Termsize::new(nonzero(frame.width), nonzero(frame.height)),
                &frame.left_prompt,
                &frame.right_prompt,
                &frame.commandline,
                frame.autosuggestion.clone(),
                frame.roles.chars().map(role).collect(),
                compute_indents(&frame.commandline),
                frame.cursor,
                frame.search_field,
                &TestEnvironment::default(),
                &mut pager,
                &mut rendering,
                frame.is_final,
            );
            self.written()
        }
    }

    /// What a terminal of `frames`' width shows after the screen drew them
    /// in order, and where its cursor stands.
    fn shown_after(frames: &[&Frame]) -> (Vec<String>, (usize, usize)) {
        let mut drawn = Drawn::new();
        let mut terminal = Terminal::new(usize::from(frames[0].width));
        for frame in frames {
            terminal.feed(&drawn.draw(frame));
        }
        (terminal.shown(), (terminal.x, terminal.y))
    }

    /// Rows as the terminal shows them.
    fn rows(rows: &[&str]) -> Vec<String> {
        rows.iter().map(|&row| row.to_owned()).collect()
    }

    /// A line of the screen holding `text`, each character's origin
    /// `offset`.
    fn line_of(text: &str, offset: CharOffset) -> Line {
        let mut line = Line::new();
        line.append_str(&WString::from_str(text), HighlightSpec::new(), offset);
        line
    }

    /// A drawing of random prompts and a random command line, `width`
    /// wide.
    fn random_frame(rng: &mut SmallRng, width: u16) -> Frame {
        const PROMPTS: [&str; 6] = [
            "",
            "> ",
            "user@host:~> ",
            "first\n> ",
            "\x1b[1m$\x1b[m ",
            "a prompt wider than the screen> ",
        ];
        const RIGHT_PROMPTS: [&str; 3] = ["", "<r", "[12:00]"];
        const ALPHABET: [char; 8] = ['a', 'b', 'c', ' ', ' ', '\n', '\t', 'x'];
        const ROLES: [char; 3] = ['n', 'c', 'p'];
        let text = |rng: &mut SmallRng, most: usize| -> String {
            let length = rng.random_range(0..most);
            (0..length)
                .map(|_| ALPHABET[rng.random_range(0..ALPHABET.len())])
                .collect()
        };
        let explicit = text(rng, 40);
        let suggestion = if rng.random() {
            text(rng, 20)
        } else {
            String::new()
        };
        let mut frame = Frame::new(
            width,
            PROMPTS[rng.random_range(0..PROMPTS.len())],
            RIGHT_PROMPTS[rng.random_range(0..RIGHT_PROMPTS.len())],
            &explicit,
        );
        frame.height = 100;
        frame.roles = (0..explicit.len())
            .map(|_| ROLES[rng.random_range(0..ROLES.len())])
            .collect();
        frame.cursor = rng.random_range(0..=explicit.len());
        frame.suggesting(&suggestion)
    }

    /// Verifies: REQ-SHELL-131. Technique: property. Oracle: relation.
    #[test]
    fn a_drawing_over_another_shows_what_the_drawing_afresh_shows() {
        let _serial = serial();
        test_init();
        let _newline_returns = NewlineReturns::set();
        property(
            "screen: a drawing over another shows what the drawing afresh shows",
            |rng| {
                let width = rng.random_range(8..=30);
                (random_frame(rng, width), random_frame(rng, width))
            },
            |(before, after)| {
                let over = shown_after(&[before, after]);
                let afresh = shown_after(&[after]);
                let why = format!("drawn over: {over:?}\ndrawn afresh: {afresh:?}");
                (over == afresh).then_some(()).ok_or(why)
            },
        );
    }

    /// Verifies: REQ-SHELL-131. Technique: partition. Oracle: specification.
    #[test]
    fn a_first_drawing_shows_the_prompts_and_the_command_line() {
        let _serial = serial();
        test_init();
        let _newline_returns = NewlineReturns::set();
        assert_eq!(
            shown_after(&[&Frame::new(20, "> ", "<r", "echo hi")]),
            (rows(&["> echo hi         <r"]), (9, 0))
        );
        assert_eq!(
            shown_after(&[&Frame::new(10, "> ", "", "abcdefghijklmnop")]),
            (rows(&["> abcdefgh", "ijklmnop"]), (8, 1))
        );
        assert_eq!(
            shown_after(&[&Frame::new(20, "> ", "", "if true\necho\nend")]),
            (rows(&["> if true", "      echo", "  end"]), (5, 2))
        );
        assert_eq!(
            shown_after(&[&Frame::new(20, "first\n> ", "", "ls")]),
            (rows(&["first", "> ls"]), (4, 1))
        );
        assert_eq!(
            shown_after(&[&Frame::new(20, "a\nb\n> ", "", "ls")]),
            (rows(&["a", "b", "> ls"]), (4, 2))
        );
        let deep = Frame::new(8, "> ", "", "begin\nbegin\nx");
        assert_eq!(shown_after(&[&deep, &deep]), shown_after(&[&deep]));
        let mut cursor_inside = Frame::new(20, "> ", "", "echo hi");
        cursor_inside.cursor = 2;
        assert_eq!(
            shown_after(&[&cursor_inside]),
            (rows(&["> echo hi"]), (4, 0))
        );
    }

    /// Verifies: REQ-SHELL-131. Technique: partition. Oracle: specification.
    #[test]
    fn a_drawing_over_another_writes_only_what_changed() {
        let _serial = serial();
        test_init();
        let _newline_returns = NewlineReturns::set();
        let mut drawn = Drawn::new();
        let mut terminal = Terminal::new(20);
        terminal.feed(&drawn.draw(&Frame::new(20, "> ", "", "echo hi")));
        let changed = drawn.draw(&Frame::new(20, "> ", "", "echo ho"));
        terminal.feed(&changed);
        assert_eq!(terminal.shown(), rows(&["> echo ho"]));
        let changed = String::from_utf8(changed).expect("UTF-8");
        assert!(!changed.contains("echo"), "{changed:?}");
        assert_eq!(
            drawn.draw(&Frame::new(20, "> ", "", "echo ho")),
            b"\r\x1b[9C"
        );

        // Nothing left of a longer line, the prompt's marks written again.
        let empty = Frame::new(20, "", "", "");
        let written = shown_after(&[&Frame::new(20, "", "", "a\nb"), &empty]);
        assert_eq!(written, (Vec::<String>::new(), (0, 0)));

        // A shorter prompt over a longer one, before plain spaces: fish
        // left the longer prompt's text there.
        let shorter = Frame::new(20, "", "", "   a");
        assert_eq!(
            shown_after(&[&Frame::new(20, "user> ", "", "x"), &shorter]),
            shown_after(&[&shorter])
        );
        assert_eq!(shown_after(&[&shorter]), (rows(&["   a"]), (4, 0)));
    }

    /// Verifies: REQ-SHELL-131. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_drawing_after_a_change_of_width_or_of_the_terminal_draws_all_again() {
        let _serial = serial();
        test_init();
        let frame = Frame::new(20, "> ", "", "echo");
        let mut drawn = Drawn::new();
        drawn.draw(&frame);
        let wider = drawn.draw(&Frame {
            width: 30,
            ..frame.clone()
        });
        assert_eq!(drawn.written_directly(), b"\r");
        let wider = String::from_utf8(wider).expect("UTF-8");
        assert!(
            wider.contains("echo") && wider.contains("\x1b[J"),
            "{wider:?}"
        );

        let mut drawn = Drawn::new();
        drawn.draw(&frame);
        drawn
            .watched
            .get()
            .set_modified(SystemTime::UNIX_EPOCH)
            .expect("a modification time set");
        let again = String::from_utf8(drawn.draw(&frame)).expect("UTF-8");
        assert_eq!(drawn.written_directly(), b"\r");
        assert!(again.contains("> ") && again.contains("echo"), "{again:?}");
    }

    /// Verifies: REQ-SHELL-131. Technique: partition. Oracle: specification.
    #[test]
    fn a_dumb_or_too_narrow_terminal_is_written_the_text_alone_or_nothing() {
        let _serial = serial();
        test_init();
        {
            let _dumb = Dumb::set();
            let mut drawn = Drawn::new();
            let frame = Frame::new(20, "> ", "<r", "ls").suggesting(" -l");
            assert_eq!(drawn.draw(&frame), b"");
            assert_eq!(drawn.written_directly(), b"\r> ls");
        }
        let mut drawn = Drawn::new();
        assert_eq!(drawn.draw(&Frame::new(3, "> ", "", "ls")), b"");
        assert_eq!(drawn.written_directly(), b"");
    }

    /// Verifies: REQ-SHELL-131. Technique: boundary. Oracle: specification.
    #[test]
    fn a_command_line_taller_than_the_screen_is_scrolled_to_the_cursor() {
        let _serial = serial();
        test_init();
        let _newline_returns = NewlineReturns::set();
        let mut frame = Frame::new(20, "> ", "", "a\nb\nc\nd\ne");
        frame.height = 3;
        let mut drawn = Drawn::new();
        let mut terminal = Terminal::new(20);
        terminal.feed(&drawn.draw(&frame));
        assert!(drawn.screen.scrolled);
        assert_eq!(terminal.shown(), rows(&["  c", "  d", "  e"]));

        frame.is_final = true;
        assert_eq!(
            shown_after(&[&frame]),
            (rows(&["> a", "  b", "  c", "  d", "  e"]), (3, 4))
        );
    }

    /// Verifies: REQ-SHELL-131. Technique: partition. Oracle: specification.
    #[test]
    fn the_pager_search_field_takes_the_cursor_where_the_pager_has_room() {
        let _serial = serial();
        test_init();
        let mut frame = Frame::new(20, "> ", "", "ls");
        frame.search_field = Some(3);
        let mut drawn = Drawn::new();
        drawn.draw(&frame);
        assert_eq!(drawn.screen.actual.cursor, Cursor { x: 3, y: 1 });
        assert_eq!(
            drawn.screen.actual.line(0).text[2].offset_in_cmdline,
            CharOffset::None
        );

        frame.height = 3;
        let mut drawn = Drawn::new();
        drawn.draw(&frame);
        assert_eq!(drawn.screen.actual.cursor, Cursor { x: 4, y: 0 });
    }

    /// Verifies: REQ-SHELL-131. Technique: decision-table. Oracle: specification.
    #[test]
    fn the_cursor_returns_to_the_line_start_unless_in_midnight_commander() {
        let _serial = serial();
        test_init();
        let frame = Frame::new(20, "> ", "", "echo hi");
        let written = Drawn::new().draw(&frame);
        assert!(written.contains(&b'\r'), "{written:?}");
        screen_set_midnight_commander_hack();
        let written = Drawn::new().draw(&frame);
        screen_clear_midnight_commander_hack();
        assert!(!written.contains(&b'\r'), "{written:?}");
    }

    /// The cells of line `index` the screen last drew, as text.
    fn drawn_line(drawn: &Drawn, index: usize) -> String {
        let line = drawn.screen.actual.line(index);
        (0..line.len()).map(|cell| line.char_at(cell)).collect()
    }

    /// Verifies: REQ-SHELL-131. Technique: boundary. Oracle: specification.
    #[test]
    fn a_line_ends_where_the_window_does_and_each_cell_shows_its_origin() {
        let _serial = serial();
        test_init();
        let mut drawn = Drawn::new();
        drawn.draw(&Frame::new(6, "> ", "", "abc\u{4e00}"));
        assert_eq!(
            (drawn_line(&drawn, 0), drawn_line(&drawn, 1)),
            ("  abc".to_owned(), "\u{4e00}".to_owned())
        );
        let cut = |commandline: &str, width, height| {
            let mut frame = Frame::new(width, "> ", "", commandline);
            frame.height = height;
            frame.cursor = 0;
            let mut drawn = Drawn::new();
            drawn.draw(&frame);
            (0..drawn.screen.actual.line_count())
                .map(|index| drawn_line(&drawn, index))
                .collect::<Vec<_>>()
        };
        assert_eq!(cut("abc\u{4e00}", 6, 1), ["  abc"]);
        assert_eq!(cut("abcdefgh", 6, 1), ["  abcd", ""]);
        assert_eq!(cut("begin\nn", 6, 2), ["  begi", "n"]);
        assert_eq!(
            cut("begin\nbegin\nx", 8, 4),
            ["  begin", "      be", "gin", "        ", ""]
        );
        drawn.draw(&Frame::new(20, "> ", "", "abc\rd"));
        assert_eq!(drawn_line(&drawn, 0), "d");

        let mut frame = Frame::new(20, "> ", "", "ab").suggesting("cd");
        frame.commandline.push_utfstr(L!("ef"));
        frame.roles.push_str("nn");
        frame.cursor = 6;
        drawn.draw(&frame);
        let origins: Vec<CharOffset> = drawn.screen.actual.line(0).text[2..]
            .iter()
            .map(|cell| cell.offset_in_cmdline)
            .collect();
        assert_eq!(
            origins,
            [
                CharOffset::Cmd(0),
                CharOffset::Cmd(1),
                CharOffset::Pointer(2),
                CharOffset::Pointer(2),
                CharOffset::Cmd(2),
                CharOffset::Cmd(3),
            ]
        );

        let _newline_returns = NewlineReturns::set();
        let mut drawn = Drawn::new();
        drawn.screen.set_position_in_viewport("a test", Some(0));
        let mut terminal = Terminal::new(8);
        terminal.feed(&drawn.draw(&Frame::new(8, "> ", "", "ab").suggesting("cdef")));
        assert_eq!(terminal.shown(), rows(&["> abcdef"]));
        assert_eq!((terminal.x, terminal.y), (4, 0));

        let mut data = ScreenData::default();
        data.insert_line_at_index(0)
            .append_line(&line_of("x", CharOffset::None));
        assert_eq!((data.line_count(), data.line(0).len()), (1, 1));
    }

    /// Verifies: REQ-SHELL-131. Technique: partition. Oracle: specification.
    #[test]
    fn the_screen_logs_its_repaints_and_the_positions_it_doubts() {
        let _serial = serial();
        test_init();
        let log = Logged::start();
        let mut drawn = Drawn::new();
        drawn.draw(&Frame::new(20, "> ", "", "a\nb"));
        drawn.screen.set_position_in_viewport("a test", Some(5));
        drawn.screen.autoscroll(6);
        drawn.screen.command_line_y_given_cursor_y(0);
        drawn
            .screen
            .offset_in_cmdline_given_cursor(ViewportPosition { x: 0, y: 0 });
        drawn.screen.set_position_in_viewport("a test", None);
        let text = log.text();
        drop(log);
        for said in [
            "Repaint",
            "Setting screen y to 5 due to a test",
            "would exceed window height",
            "is above fish's cursor",
            "exceeds the prompt's y",
            "Setting screen y to <none> due to a test",
        ] {
            assert!(text.contains(said), "{said:?} in {text:?}");
        }
    }

    /// Verifies: REQ-SHELL-131. Technique: decision-table. Oracle: specification.
    #[test]
    fn a_cursor_moved_down_keeps_its_column_unless_newlines_return_it() {
        let _serial = serial();
        test_init();
        for (onlcr, expected) in [(false, "\n\n"), (true, "\n\n\x1b[3C")] {
            let _newline_returns = onlcr.then(NewlineReturns::set);
            let mut drawn = Drawn::new();
            drawn.screen.actual.cursor = Cursor { x: 3, y: 0 };
            drawn.screen.r#move(3, 2);
            assert_eq!(drawn.written(), expected.as_bytes(), "ONLCR {onlcr}");
        }
        let mut drawn = Drawn::new();
        drawn.screen.actual.cursor = Cursor { x: 5, y: 2 };
        drawn.screen.r#move(4, 1);
        drawn.screen.r#move(5, 1);
        drawn.screen.r#move(1, 1);
        drawn.screen.r#move(0, 1);
        assert_eq!(drawn.written(), b"\x1b[A\x08\x1b[C\x1b[4D\r");
    }

    /// Verifies: REQ-SHELL-131. Technique: state-transition. Oracle: specification.
    #[test]
    fn the_prompt_line_is_followed_through_scrolling_and_reports() {
        let _serial = serial();
        test_init();
        let mut drawn = Drawn::new();
        drawn.screen.push_to_scrollback();
        drawn.screen.autoscroll(10);
        assert_eq!(drawn.screen.viewport_y, None);
        drawn.screen.set_position_in_viewport("a test", Some(0));
        drawn.screen.push_to_scrollback();
        assert_eq!(drawn.written(), b"");
        drawn.screen.set_position_in_viewport("a test", Some(3));
        drawn.screen.push_to_scrollback();
        assert_eq!(drawn.written(), b"\x1b[3S\x1b[3A");
        assert_eq!(drawn.screen.viewport_y, Some(0));

        drawn.draw(&Frame::new(20, "> ", "", "a\nb"));
        drawn.screen.set_position_in_viewport("a test", Some(5));
        drawn.screen.autoscroll(10);
        assert_eq!(drawn.screen.viewport_y, Some(5));
        drawn.screen.autoscroll(6);
        assert_eq!(drawn.screen.viewport_y, Some(4));
        assert_eq!(drawn.screen.command_line_y_given_cursor_y(5), 4);
        assert_eq!(drawn.screen.command_line_y_given_cursor_y(0), 0);
    }

    /// Verifies: REQ-SHELL-131. Technique: boundary. Oracle: specification.
    #[test]
    fn a_click_after_a_reset_and_before_the_next_drawing_shows_nothing() {
        let _serial = serial();
        test_init();
        let mut drawn = Drawn::new();
        drawn.draw(&Frame::new(20, "> ", "", "ab"));
        drawn.screen.reset_line(true);
        drawn.screen.set_position_in_viewport("a test", Some(5));
        assert_eq!(drawn.screen.actual.line_count(), 0);
        assert_eq!(
            drawn
                .screen
                .offset_in_cmdline_given_cursor(ViewportPosition { x: 0, y: 5 }),
            CharOffset::None
        );
    }

    /// Verifies: REQ-SHELL-131. Technique: partition. Oracle: specification.
    #[test]
    fn a_click_is_taken_to_the_command_line_position_it_shows() {
        let _serial = serial();
        test_init();
        let at = |x, y| ViewportPosition { x, y };
        let mut drawn = Drawn::new();
        assert_eq!(
            drawn.screen.offset_in_cmdline_given_cursor(at(0, 0)),
            CharOffset::None
        );
        drawn.draw(&Frame::new(20, "> ", "", "ab\ncd"));
        drawn.screen.set_position_in_viewport("a test", Some(5));
        let screen = &mut drawn.screen;
        assert_eq!(
            screen.offset_in_cmdline_given_cursor(at(3, 5)),
            CharOffset::Cmd(1)
        );
        assert_eq!(
            screen.offset_in_cmdline_given_cursor(at(9, 5)),
            CharOffset::Cmd(2)
        );
        assert_eq!(
            screen.offset_in_cmdline_given_cursor(at(0, 6)),
            CharOffset::Cmd(3)
        );
        assert_eq!(
            screen.offset_in_cmdline_given_cursor(at(0, 2)),
            CharOffset::Pointer(0)
        );
        assert_eq!(
            screen.offset_in_cmdline_given_cursor(at(3, 40)),
            CharOffset::Cmd(4)
        );

        screen.actual.line_datas = vec![line_of("x", CharOffset::Pager(4)), Line::new()];
        assert_eq!(
            screen.offset_in_cmdline_given_cursor(at(0, 5)),
            CharOffset::Pager(4)
        );
        assert_eq!(
            screen.offset_in_cmdline_given_cursor(at(3, 5)),
            CharOffset::None
        );
        screen.actual.line_datas = vec![line_of("x", CharOffset::Cmd(0)), Line::new()];
        assert_eq!(
            screen.offset_in_cmdline_given_cursor(at(0, 6)),
            CharOffset::Cmd(1)
        );
        screen.actual.line_datas = vec![Line::new()];
        assert_eq!(
            screen.offset_in_cmdline_given_cursor(at(0, 5)),
            CharOffset::Pointer(0)
        );
    }

    /// Verifies: REQ-SHELL-131. Technique: decision-table. Oracle: specification.
    #[test]
    fn the_cursor_is_on_a_line_of_its_own_only_after_a_full_soft_wrapped_line() {
        let _serial = serial();
        test_init();
        let mut drawn = Drawn::new();
        drawn.draw(&Frame::new(10, "> ", "", "abcdefgh"));
        assert!(drawn.screen.cursor_is_wrapped_to_own_line());
        {
            let _dumb = Dumb::set();
            assert!(!drawn.screen.cursor_is_wrapped_to_own_line());
        }
        drawn.draw(&Frame::new(10, "> ", "", "abc"));
        assert!(!drawn.screen.cursor_is_wrapped_to_own_line());
    }

    /// Verifies: REQ-SHELL-131. Technique: boundary. Oracle: specification.
    #[test]
    fn the_shared_prefix_of_two_lines_ends_before_a_combining_mark() {
        let line = |text| line_of(text, CharOffset::None);
        assert_eq!(line_shared_prefix(&line("abc"), &line("abc")), 3);
        assert_eq!(line_shared_prefix(&line("abc"), &line("abd")), 2);
        assert_eq!(line_shared_prefix(&line("xbc"), &line("abc")), 0);
        assert_eq!(line_shared_prefix(&line("ab\u{301}"), &line("abc")), 1);
        assert_eq!(line_shared_prefix(&line("abc"), &line("ab\u{301}")), 1);
        assert_eq!(
            line_shared_prefix(&line("a\u{301}\u{302}"), &line("a\u{301}x")),
            0
        );
        let mut coloured = Line::new();
        coloured.append(
            'a',
            HighlightSpec::with_fg(HighlightRole::Error),
            CharOffset::None,
        );
        assert_eq!(line_shared_prefix(&coloured, &line("a")), 0);
    }

    /// Verifies: REQ-SHELL-131. Technique: boundary. Oracle: specification.
    #[test]
    #[should_panic(expected = "a line is inserted at most after the last")]
    fn a_line_inserted_past_the_last_is_refused() {
        ScreenData::default().insert_line_at_index(1);
    }

    /// Verifies: REQ-SHELL-131. Technique: partition. Oracle: specification.
    #[test]
    fn the_screen_writes_to_standard_output_and_watches_both_streams() {
        let _serial = serial();
        let screen = Screen::default();
        assert_eq!(screen.terminal_fd, STDOUT_FILENO);
        assert_eq!(screen.watched_fds, [STDOUT_FILENO, STDERR_FILENO]);

        let stdoutput = Outputter::stdoutput();
        stdoutput.borrow_mut().begin_buffering();
        screen_force_clear_to_end();
        let written = std::mem::take(stdoutput.borrow_mut().contents_mut());
        stdoutput.borrow_mut().end_buffering();
        assert_eq!(written, b"\x1b[J");
    }

    /// Verifies: REQ-SHELL-135. Technique: boundary. Oracle: specification.
    #[test]
    fn a_cut_autosuggestion_is_drawn_with_its_ellipsis_and_marked_cut() {
        let _serial = serial();
        test_init();
        let _newline_returns = NewlineReturns::set();
        let frame = Frame::new(10, "> ", "", "ec").suggesting("ho hello world");
        let mut drawn = Drawn::new();
        let mut terminal = Terminal::new(10);
        terminal.feed(&drawn.draw(&frame));
        assert_eq!(terminal.shown(), rows(&["> echo he\u{2026}"]));
        assert_eq!((terminal.x, terminal.y), (4, 0));
        assert!(drawn.screen.autosuggestion_is_truncated);
        drawn.draw(&Frame::new(10, "> ", "", "ec").suggesting("ho"));
        assert!(!drawn.screen.autosuggestion_is_truncated);
    }

    /// Verifies: REQ-SHELL-134. Technique: partition. Oracle: specification.
    #[test]
    fn a_control_character_is_shown_as_its_control_picture() {
        let _serial = serial();
        test_init();
        assert_eq!(rendered_character('\x00'), '\u{2400}');
        assert_eq!(rendered_character('\t'), '\u{2409}');
        assert_eq!(rendered_character('\x1f'), '\u{241f}');
        assert_eq!(rendered_character(' '), ' ');
        assert_eq!(rendered_character('\u{7f}'), '\u{7f}');
        assert_eq!(wcwidth_rendered('\t'), Some(1));
        assert_eq!(wcswidth_rendered(L!("a\tb\x01")), 4);
        assert_eq!(line_of("\x01", CharOffset::None).char_at(0), '\u{2401}');

        let _newline_returns = NewlineReturns::set();
        assert_eq!(
            shown_after(&[&Frame::new(20, "> ", "", "a\tb\x0bc")]),
            (rows(&["> a\u{2409}b\u{240b}c"]), (7, 0))
        );
    }

    /// Verifies: REQ-SHELL-136. Technique: boundary. Oracle: specification.
    #[test]
    fn a_line_left_without_a_newline_is_marked_and_the_next_begins_cleared() {
        let _serial = serial();
        test_init();
        assert_eq!(abandon_line_string(None, "^J"), b"\r");
        assert_eq!(
            abandon_line_string(Some(10), "^J"),
            b"\x1b[2m^J\x1b[m        \r^J  \r\x1b[K"
        );
        assert_eq!(abandon_line_string(Some(2), "^J"), b"\r^J  \r\x1b[K");

        let mut drawn = Drawn::new();
        drawn.draw(&Frame::new(20, "> ", "", "ls"));
        drawn.screen.reset_abandoning_line(None);
        assert_eq!(drawn.written_directly(), b"\r");
        assert_eq!(drawn.screen.actual.line_count(), 0);
        let again = String::from_utf8(drawn.draw(&Frame::new(20, "> ", "", "ls"))).expect("UTF-8");
        assert!(again.contains("> ") && again.contains("ls"), "{again:?}");
    }
}
