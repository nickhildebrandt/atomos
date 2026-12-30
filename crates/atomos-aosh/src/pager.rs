// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/pager.rs`; the message catalogue's look-up cut,
//! English only; its names by atomos's rules, its drawing split into functions
//! and its tests split by concern.
//!
//! The pager: the completions laid out in columns below the command line,
//! the selection that moves through them, the disclosure of the rows beyond
//! the first few and the search field that filters them.

use std::borrow::Cow;
use std::collections::{HashMap, hash_map::Entry};
use std::iter::{once, repeat_n};

use atomos_aosh_common::{EscapeFlags, EscapeStringStyle, escape_string};
use atomos_aosh_wcstringutil::string_fuzzy_match_string;
use atomos_aosh_widestring::{ELLIPSIS_CHAR, decoded_width};

use crate::{
    complete::Completion,
    editable_line::EditableLine,
    highlight::{HighlightRole, HighlightSpec, highlight_shell},
    operation_context::OperationContext,
    prelude::*,
    screen::{CharOffset, Line, ScreenData, wcswidth_rendered, wcwidth_rendered},
    termsize::Termsize,
};

/// What the pager drew the last time: its lines, and the layout a motion
/// of the selection moves through. The reader keeps the last one to know
/// whether the pager has to draw again, and the screen shows its lines.
#[derive(Default)]
pub(crate) struct PageRendering {
    /// The terminal's width the pager was drawn for; none before the first drawing.
    pub(crate) term_width: Option<usize>,
    /// The terminal's height the pager was drawn for; none before the first drawing.
    pub(crate) term_height: Option<usize>,
    /// How many rows the completions take, shown or not.
    pub(crate) rows: usize,
    /// How many columns the completions take.
    pub(crate) cols: usize,
    /// The first row shown.
    pub(crate) row_start: usize,
    /// The row after the last one shown.
    pub(crate) row_end: usize,
    /// The completion drawn as selected.
    pub(crate) selected_completion_index: Option<usize>,
    /// The lines drawn.
    pub(crate) screen_data: ScreenData,
    /// How many rows are left to disclose.
    pub(crate) remaining_to_disclose: usize,
    /// Whether the search field was drawn (fish never sets it, so a pager
    /// whose search field shows is drawn again on every refresh).
    pub(crate) search_field_shown: bool,
    /// The search field's text and cursor as drawn.
    pub(crate) search_field_line: EditableLine,
}

/// A motion of the pager's selection, as the reader's commands ask for it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum SelectionMotion {
    /// One row up; above the first row, to the last row of the column before.
    North,
    /// One column right; beyond the last, to the first column of the next row.
    East,
    /// One row down; below the last row, to the first row of the next column.
    South,
    /// One column left; before the first, to the last column of the row before.
    West,
    /// A page of rows up.
    PageNorth,
    /// A page of rows down.
    PageSouth,
    /// The next completion in the list, after the last the first.
    Next,
    /// The completion before in the list, before the first the last.
    Prev,
    /// No completion selected.
    Deselect,
}

/// The space between adjacent completions.
const PAGER_SPACER_STRING: &wstr = L!("  ");

/// How many rows the pager shows at least before it is disclosed.
const PAGER_UNDISCLOSED_MAX_ROWS: usize = 4;

/// The minimum width (in cells) the terminal must have to show completions at all.
const PAGER_MIN_WIDTH: usize = 16;

/// The minimum height (in rows) the terminal must have to show completions
/// at all; the screen puts the cursor into the search field only where
/// the pager has this much room.
pub(crate) const PAGER_MIN_HEIGHT: usize = 4;

/// The maximum number of columns of completions to attempt to fit onto the screen.
const PAGER_MAX_COLS: usize = 6;

/// Width of the search field.
const PAGER_SEARCH_FIELD_WIDTH: usize = 12;

/// Text we use for the search field.
const SEARCH_FIELD_PROMPT: &wstr = L!("search:");

/// The pager: the completions the reader hands it, how they are filtered,
/// which is selected, and how much of them is disclosed.
#[derive(Default)]
#[expect(
    clippy::struct_excessive_bools,
    reason = "four switches of the pager each set and read on its own: disclosure, the search \
              field, whether completions wait to be drawn and whether the prefix is highlighted"
)]
pub(crate) struct Pager {
    /// The terminal's width the pager may use.
    available_term_width: usize,
    /// The terminal's height the pager may use.
    available_term_height: usize,
    /// The selected completion; it may lie beyond the list, as the column
    /// the selection moved in is remembered.
    pub(crate) selected_completion_index: Option<usize>,
    /// The first row to show, so that the selection is visible.
    suggested_row_start: usize,
    /// Fully disclosed means that we show all completions.
    fully_disclosed: bool,
    /// Whether we show the search field.
    pub(crate) search_field_shown: bool,
    /// The filtered list of completion infos.
    completion_infos: Vec<PagerComp>,
    /// The unfiltered list.
    unfiltered_completion_infos: Vec<PagerComp>,
    /// Whether the completion list changed since it was last drawn.
    have_unrendered_completions: bool,
    /// The text shown before each completion.
    prefix: Cow<'static, wstr>,
    /// Whether the prefix is drawn in its own role.
    highlight_prefix: bool,
    /// The text of the search field.
    pub(crate) search_field_line: EditableLine,
    /// Extra text to display at the bottom of the pager.
    pub(crate) extra_progress_text: WString,
}

/// The width of one column of the pager.
#[derive(Debug, Clone, Copy, Default)]
struct Column {
    /// The cells the column takes.
    width: usize,
    /// Where the column's descriptions start, so that they align.
    description_align: usize,
}

/// How an item of the pager is drawn: as most are, as one of every second
/// row, or as the selected one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ItemLook {
    /// An item of an even row.
    Plain,
    /// An item of an odd row.
    Secondary,
    /// The selected item.
    Selected,
}

/// A part of an item of the pager, each drawn in a role of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ItemPart {
    /// What is behind the item.
    Background,
    /// The prefix before the completion.
    Prefix,
    /// The completion.
    Completion,
    /// The description.
    Description,
}

/// The role a part of an item is drawn in, by the item's look.
fn item_role(part: ItemPart, look: ItemLook) -> HighlightRole {
    use HighlightRole as Role;
    match (look, part) {
        (ItemLook::Plain, ItemPart::Background) => Role::PagerBackground,
        (ItemLook::Plain, ItemPart::Prefix) => Role::PagerPrefix,
        (ItemLook::Plain, ItemPart::Completion) => Role::PagerCompletion,
        (ItemLook::Plain, ItemPart::Description) => Role::PagerDescription,
        (ItemLook::Secondary, ItemPart::Background) => Role::PagerSecondaryBackground,
        (ItemLook::Secondary, ItemPart::Prefix) => Role::PagerSecondaryPrefix,
        (ItemLook::Secondary, ItemPart::Completion) => Role::PagerSecondaryCompletion,
        (ItemLook::Secondary, ItemPart::Description) => Role::PagerSecondaryDescription,
        (ItemLook::Selected, ItemPart::Background) => Role::PagerSelectedBackground,
        (ItemLook::Selected, ItemPart::Prefix) => Role::PagerSelectedPrefix,
        (ItemLook::Selected, ItemPart::Completion) => Role::PagerSelectedCompletion,
        (ItemLook::Selected, ItemPart::Description) => Role::PagerSelectedDescription,
    }
}

/// How the item at `index` in `row` is drawn where `selected` is drawn as
/// selected.
fn item_look(index: usize, row: usize, selected: Option<usize>) -> ItemLook {
    if Some(index) == selected {
        ItemLook::Selected
    } else if row % 2 != 0 {
        ItemLook::Secondary
    } else {
        ItemLook::Plain
    }
}

/// The face of the character at `index` of a completion highlighted in
/// `colours`: its own, past their end the last one's, without any
/// `fallback`.
fn completion_face(
    colours: &[HighlightSpec],
    index: usize,
    fallback: HighlightSpec,
) -> HighlightSpec {
    colours
        .get(index)
        .or(colours.last())
        .copied()
        .unwrap_or(fallback)
}

/// The faces an item is drawn in.
#[derive(Debug, Clone, Copy)]
struct ItemFaces {
    /// How the item looks.
    look: ItemLook,
    /// The spaces of the item.
    background: HighlightSpec,
    /// The prefix.
    prefix: HighlightSpec,
    /// The completion.
    completion: HighlightSpec,
    /// The description.
    description: HighlightSpec,
    /// The parentheses round the description.
    parenthesis: HighlightSpec,
}

/// A cell of the pager's grid, at a row and a column.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Cell {
    /// The row.
    row: usize,
    /// The column.
    column: usize,
}

/// The grid the completions are laid out in, column by column.
#[derive(Debug, Clone, Copy)]
struct Grid {
    /// The rows of each column.
    rows: usize,
    /// The columns.
    columns: usize,
    /// The completions laid out.
    count: usize,
}

impl Grid {
    /// The cell a page up from `cell`, at most to the first row.
    #[expect(
        clippy::unused_self,
        reason = "every motion of the grid has one signature, so that a selection takes any"
    )]
    fn page_north(self, cell: Cell, page_height: usize) -> Cell {
        Cell {
            row: cell.row.saturating_sub(page_height),
            column: cell.column,
        }
    }

    /// The cell above `cell`; above the first row, the last row of the
    /// column before, before the first column the last one.
    fn north(self, cell: Cell, _page_height: usize) -> Cell {
        if cell.row > 0 {
            return Cell {
                row: cell.row - 1,
                column: cell.column,
            };
        }
        let column = if cell.column > 0 {
            cell.column - 1
        } else {
            self.columns - 1
        };
        Cell {
            row: self.rows - 1,
            column,
        }
    }

    /// The cell a page down from `cell`; beyond the last row, the last row,
    /// or the last completion's where the column ends before it.
    fn page_south(self, cell: Cell, page_height: usize) -> Cell {
        if cell.row + page_height < self.rows {
            return Cell {
                row: cell.row + page_height,
                column: cell.column,
            };
        }
        let mut row = self.rows - 1;
        if cell.column * self.rows + row >= self.count {
            row = (self.count - 1) % self.rows;
        }
        Cell {
            row,
            column: cell.column,
        }
    }

    /// The cell below `cell`; below the column's last completion, the first
    /// row of the next column, after the last column the first one.
    fn south(self, cell: Cell, _page_height: usize) -> Cell {
        if cell.row + 1 < self.rows && cell.column * self.rows + cell.row + 1 < self.count {
            return Cell {
                row: cell.row + 1,
                column: cell.column,
            };
        }
        Cell {
            row: 0,
            column: (cell.column + 1) % self.columns,
        }
    }

    /// The cell right of `cell`; beyond the row's last completion, the
    /// first column of the next row, after the last row the first one.
    fn east(self, cell: Cell, _page_height: usize) -> Cell {
        if cell.column + 1 < self.columns && (cell.column + 1) * self.rows + cell.row < self.count {
            return Cell {
                row: cell.row,
                column: cell.column + 1,
            };
        }
        Cell {
            row: (cell.row + 1) % self.rows,
            column: 0,
        }
    }

    /// The cell left of `cell`; before the first column, the last column of
    /// the row before, before the first row the last one.
    fn west(self, cell: Cell, _page_height: usize) -> Cell {
        if cell.column > 0 {
            return Cell {
                row: cell.row,
                column: cell.column - 1,
            };
        }
        let row = if cell.row > 0 {
            cell.row - 1
        } else {
            self.rows - 1
        };
        Cell {
            row,
            column: self.columns - 1,
        }
    }
}

impl Pager {
    /// The index of the completion drawn as selected in a layout of `rows`
    /// and `cols`: a selection beyond the list moves left by columns, then
    /// to the last completion ("column memory").
    fn visual_selected_completion_index(&self, rows: usize, cols: usize) -> Option<usize> {
        if self.completion_infos.is_empty() {
            return None;
        }
        let result = self.selected_completion_index;
        if result == Some(0) {
            return result;
        }
        if rows == 0 || cols == 0 {
            return None;
        }
        let count = self.completion_infos.len();
        result.map(|mut result| {
            while result >= count && result >= rows {
                result -= rows;
            }
            result.min(count - 1)
        })
    }

    /// How many rows of completions fit below the command line: the
    /// terminal's height less the progress line and the search field's;
    /// before disclosure, half of that, but at least 4 rows.
    fn rows_to_show(&self) -> usize {
        let height = self.available_term_height - 1 - usize::from(self.search_field_shown);
        if self.fully_disclosed {
            height
        } else {
            height.min((height / 2).max(PAGER_UNDISCLOSED_MAX_ROWS))
        }
    }

    /// Draws the completions in `column_count` columns into `rendering`.
    /// False if they do not fit the terminal's width in that many columns;
    /// one column always fits, cut to the width.
    fn completion_try_print(&self, column_count: usize, rendering: &mut PageRendering) -> bool {
        assert!(column_count > 0, "the pager lays out at least one column");

        // Skip completions on tiny terminals.
        if self.available_term_width < PAGER_MIN_WIDTH
            || self.available_term_height < PAGER_MIN_HEIGHT
        {
            return true;
        }

        let term_width = self.available_term_width;
        let mut term_height = self.rows_to_show();
        let row_count = divide_round_up(self.completion_infos.len(), column_count);

        // We have more to disclose if we are not fully disclosed and there are more rows than
        // fit.
        rendering.remaining_to_disclose = if !self.fully_disclosed && row_count > term_height {
            row_count - term_height
        } else {
            0
        };

        // If only one row remains to disclose, show it instead of a line saying so.
        if rendering.remaining_to_disclose == 1 {
            term_height += 1;
            rendering.remaining_to_disclose = 0;
        }

        let columns = measure_columns(&self.completion_infos, row_count, term_width);
        let total_width_needed = columns.iter().map(|column| column.width).sum::<usize>()
            + (column_count - 1) * PAGER_SPACER_STRING.len();
        if term_width < total_width_needed {
            assert!(
                column_count > 1,
                "a single column is cut to the terminal's width"
            );
            return false;
        }

        let (start_row, stop_row) = visible_rows(row_count, term_height, self.suggested_row_start);
        self.completion_print(column_count, &columns, start_row, stop_row, rendering);

        let progress_text = self.progress_text(
            rendering.remaining_to_disclose,
            start_row,
            stop_row,
            row_count,
        );
        if !progress_text.is_empty() {
            let line = rendering.screen_data.add_line();
            let spec = HighlightSpec::with_both(HighlightRole::PagerProgress);
            print_max(
                CharOffset::None,
                progress_text.chars(),
                spec,
                term_width,
                /*has_more=*/ true,
                line,
            );
        }

        if self.search_field_shown {
            self.draw_search_field(rendering, term_width);
        }
        true
    }

    /// The line below the completions: how many rows remain to disclose,
    /// which rows a scrolled list shows, or that the search matched none;
    /// the extra progress text after it.
    fn progress_text(
        &self,
        remaining_to_disclose: usize,
        start_row: usize,
        stop_row: usize,
        row_count: usize,
    ) -> WString {
        // Never one row remains to disclose: that one is shown.
        let mut text = if remaining_to_disclose > 1 {
            sprintf!("\u{2026}and %u more rows", remaining_to_disclose)
        } else if start_row > 0 || stop_row < row_count {
            // The rows are counted from 1; the stop row is past the last one shown.
            sprintf!("rows %u to %u of %u", start_row + 1, stop_row, row_count)
        } else if self.search_field_shown && self.completion_infos.is_empty() {
            L!("(no matches)").to_owned()
        } else {
            WString::new()
        };
        if !self.extra_progress_text.is_empty() {
            if !text.is_empty() {
                text.push_str(". ");
            }
            text.push_utfstr(&self.extra_progress_text);
        }
        text
    }

    /// Draws the search field as the rendering's first line: its prompt and
    /// its text, underlined and at least 12 cells wide, within one cell
    /// less than the terminal's width.
    fn draw_search_field(&self, rendering: &mut PageRendering, term_width: usize) {
        let mut text = self.search_field_line.text().to_owned();
        if text.len() < PAGER_SEARCH_FIELD_WIDTH {
            text.extend(repeat_n(' ', PAGER_SEARCH_FIELD_WIDTH - text.len()));
        }
        let line = rendering.screen_data.insert_line_at_index(0);
        let mut underline = HighlightSpec::new();
        underline.force_underline = true;
        let room = term_width - 1;
        let prompt_width = print_max(
            CharOffset::None,
            SEARCH_FIELD_PROMPT.chars().chain(once(' ')),
            HighlightSpec::new(),
            room,
            false,
            line,
        );
        print_max(
            CharOffset::None,
            text.chars(),
            underline,
            room - prompt_width,
            false,
            line,
        );
    }

    /// Measures each completion's and description's width, the prefix
    /// counted where a completion shows it.
    fn measure_completion_infos(&mut self) {
        let prefix_width = wcswidth_rendered(&self.prefix);
        for info in &mut self.unfiltered_completion_infos {
            let show_prefix = info.representative.wants_pager_prefix();
            for (position, completion) in info.completions.iter().enumerate() {
                // Joined completions are separated by two cells.
                if position >= 1 {
                    info.completion_width += 2;
                }
                if show_prefix {
                    info.completion_width += prefix_width;
                }
                info.completion_width += wcswidth_rendered(completion);
            }
            info.description_width = wcswidth_rendered(&info.description);
        }
    }

    /// Whether `info` passes the search field's filter: all do while the
    /// field is hidden or empty, else those whose description or prefixed
    /// completion the field's text matches fuzzily.
    fn completion_info_passes_filter(&self, info: &PagerComp) -> bool {
        if !self.search_field_shown || self.search_field_line.is_empty() {
            return true;
        }
        let needle = self.search_field_line.text();
        if string_fuzzy_match_string(needle, &info.description, false).is_some() {
            return true;
        }
        info.completions.iter().any(|candidate| {
            let mut text = self.prefix.clone().into_owned();
            text.push_utfstr(candidate);
            string_fuzzy_match_string(needle, &text, false).is_some()
        })
    }

    /// Draws the rows from `row_start` to before `row_stop` of the
    /// completions laid out in `column_count` of `columns`.
    fn completion_print(
        &self,
        column_count: usize,
        columns: &[Column; PAGER_MAX_COLS],
        row_start: usize,
        row_stop: usize,
        rendering: &mut PageRendering,
    ) {
        rendering.row_start = row_start;
        rendering.row_end = row_stop;

        let rows = divide_round_up(self.completion_infos.len(), column_count);
        let selected = self.visual_selected_completion_index(rows, column_count);

        for row in row_start..row_stop {
            for (column_index, column) in columns.iter().copied().enumerate() {
                let index = column_index * rows + row;
                let Some(info) = self.completion_infos.get(index) else {
                    continue;
                };
                let look = item_look(index, row, selected);
                let prefix = info
                    .representative
                    .wants_pager_prefix()
                    .then_some(&*self.prefix);
                let mut line = self.completion_print_item(
                    CharOffset::Pager(index),
                    prefix,
                    info,
                    column,
                    look,
                );

                // If there's more to come, append two spaces.
                if column_index + 1 < column_count {
                    line.append_str(PAGER_SPACER_STRING, HighlightSpec::new(), CharOffset::None);
                }

                rendering
                    .screen_data
                    .create_line(row - row_start)
                    .append_line(&line);
            }
        }
    }

    /// The faces of an item of `look`.
    fn item_faces(&self, look: ItemLook) -> ItemFaces {
        let background = item_role(ItemPart::Background, look);
        let face = |part| HighlightSpec::with_fg_bg(item_role(part, look), background);
        let prefix_part = if self.highlight_prefix {
            ItemPart::Prefix
        } else {
            ItemPart::Completion
        };
        let parenthesis = if look == ItemLook::Selected {
            HighlightRole::PagerSelectedCompletion
        } else {
            HighlightRole::PagerCompletion
        };
        ItemFaces {
            look,
            background: HighlightSpec::with_bg(background),
            prefix: face(prefix_part),
            completion: face(ItemPart::Completion),
            description: face(ItemPart::Description),
            parenthesis: HighlightSpec::with_fg_bg(parenthesis, background),
        }
    }

    /// Draws one item in `column`: its completions with `prefix`, then
    /// its description in parentheses, filled to the column's width.
    fn completion_print_item(
        &self,
        offset_in_cmdline: CharOffset,
        prefix: Option<&wstr>,
        info: &PagerComp,
        column: Column,
        look: ItemLook,
    ) -> Line {
        let faces = self.item_faces(look);
        let completion_width = info.width_in(column);
        let mut line = Line::new();
        let completion_remaining = draw_completions(
            &mut line,
            offset_in_cmdline,
            prefix,
            info,
            completion_width,
            &faces,
        );
        let description_room = column.width - completion_width + completion_remaining;
        draw_description(
            &mut line,
            offset_in_cmdline,
            info,
            column,
            description_room,
            &faces,
        );
        line
    }

    /// Takes `raw_completions` as the pager's, none selected: joined where
    /// the prefix is `-` and they share a description, measured, and
    /// filtered by the search field if `enable_refilter`.
    pub(crate) fn set_completions(
        &mut self,
        raw_completions: &[Completion],
        enable_refilter: bool,
    ) {
        self.selected_completion_index = None;
        self.unfiltered_completion_infos = process_completions_into_infos(raw_completions);
        if *self.prefix == "-" {
            join_completions(&mut self.unfiltered_completion_infos);
        }
        self.measure_completion_infos();
        if enable_refilter {
            self.refilter_completions();
        } else {
            self.completion_infos = self.unfiltered_completion_infos.clone();
        }
        self.have_unrendered_completions = true;
    }

    /// Sets the text shown before each completion, and whether it is drawn
    /// in its own role.
    pub(crate) fn set_prefix(&mut self, prefix: Cow<'static, wstr>, highlight: bool) {
        self.prefix = prefix;
        self.highlight_prefix = highlight;
    }

    /// Sets the terminal's size the pager may use.
    #[expect(
        clippy::trivially_copy_pass_by_ref,
        reason = "the screen hands the pager its size by reference, as fish's did (screen.rs)"
    )]
    pub(crate) fn set_term_size(&mut self, size: &Termsize) {
        self.available_term_width = size.width();
        self.available_term_height = size.height();
    }

    /// Moves the selection by `direction` through the layout of
    /// `rendering`, and the shown rows or the disclosure with it so that it
    /// stays visible. True if the selection changed.
    pub(crate) fn select_next_completion_in_direction(
        &mut self,
        direction: SelectionMotion,
        rendering: &PageRendering,
    ) -> bool {
        // Must have something to select.
        if self.completion_infos.is_empty() {
            return false;
        }
        let new_selection = match self.selected_completion_index {
            None => match self.first_selection(direction) {
                Some(first) => Some(first),
                None => return false,
            },
            Some(selected) => {
                let new_selection = self.moved_selection(selected, direction, rendering);
                if new_selection == Some(selected) {
                    return false;
                }
                new_selection
            }
        };
        self.selected_completion_index = new_selection;
        self.scroll_to_selection(direction, rendering);
        true
    }

    /// The selection a motion makes where none is: the first completion
    /// going down or forward, the last going up or back, else none.
    fn first_selection(&self, direction: SelectionMotion) -> Option<usize> {
        match direction {
            SelectionMotion::South | SelectionMotion::PageSouth | SelectionMotion::Next => Some(0),
            SelectionMotion::North | SelectionMotion::Prev => Some(self.completion_infos.len() - 1),
            SelectionMotion::East
            | SelectionMotion::West
            | SelectionMotion::PageNorth
            | SelectionMotion::Deselect => None,
        }
    }

    /// The selection `direction` makes of `selected`.
    fn moved_selection(
        &self,
        selected: usize,
        direction: SelectionMotion,
        rendering: &PageRendering,
    ) -> Option<usize> {
        let count = self.completion_infos.len();
        let cardinal = |motion: fn(Grid, Cell, usize) -> Cell| {
            Some(self.cardinal_selection(selected, rendering, motion))
        };
        match direction {
            SelectionMotion::Deselect => None,
            SelectionMotion::Next => Some(if selected + 1 >= count {
                0
            } else {
                selected + 1
            }),
            SelectionMotion::Prev => Some(if selected == 0 {
                count - 1
            } else {
                selected - 1
            }),
            SelectionMotion::North => cardinal(Grid::north),
            SelectionMotion::East => cardinal(Grid::east),
            SelectionMotion::South => cardinal(Grid::south),
            SelectionMotion::West => cardinal(Grid::west),
            SelectionMotion::PageNorth => cardinal(Grid::page_north),
            SelectionMotion::PageSouth => cardinal(Grid::page_south),
        }
    }

    /// The selection `motion` makes of `selected` in the grid of
    /// `rendering`; `selected` where the rendering shows no selection.
    fn cardinal_selection(
        &self,
        selected: usize,
        rendering: &PageRendering,
        motion: fn(Grid, Cell, usize) -> Cell,
    ) -> usize {
        let (Some(row), Some(column), Some(term_height)) = (
            self.get_selected_row(rendering),
            self.get_selected_column(rendering),
            rendering.term_height,
        ) else {
            return selected;
        };
        let grid = Grid {
            rows: rendering.rows,
            columns: rendering.cols,
            count: self.completion_infos.len(),
        };
        let page_height = term_height.saturating_sub(1).max(1);
        let cell = motion(grid, Cell { row, column }, page_height);
        cell.column * grid.rows + cell.row
    }

    /// Moves the shown rows so that the selection is among them; a motion
    /// down past the last undisclosed row discloses the rest.
    fn scroll_to_selection(&mut self, direction: SelectionMotion, rendering: &PageRendering) {
        let visible_row_count = rendering.row_end - rendering.row_start;
        if visible_row_count == 0 {
            // There was no room to draw the pager.
            return;
        }
        let Some(selected_row) = self.get_selected_row_given_rows(rendering.rows) else {
            return;
        };
        self.suggested_row_start = self.suggested_row_start.min(selected_row);
        if self.suggested_row_start + visible_row_count <= selected_row {
            // The selection moved past the last row shown.
            let discloses = matches!(direction, SelectionMotion::South | SelectionMotion::East)
                && !self.fully_disclosed
                && rendering.remaining_to_disclose > 0;
            if !discloses {
                self.suggested_row_start = selected_row - visible_row_count + 1;
            }
            // Disclosed now, also where a resized window scrolled it.
            self.fully_disclosed = true;
        }
    }

    /// The completion drawn as selected in `rendering`, which the reader
    /// puts into the command line.
    #[must_use]
    pub(crate) fn selected_completion(&self, rendering: &PageRendering) -> Option<&Completion> {
        self.visual_selected_completion_index(rendering.rows, rendering.cols)
            .and_then(|index| self.completion_infos.get(index))
            .map(|info| &info.representative)
    }

    /// The selected completion's index, which the history pager keeps
    /// across a new search.
    #[must_use]
    pub(crate) fn selected_completion_index(&self) -> Option<usize> {
        self.selected_completion_index
    }

    /// Selects the completion at `new_index`, one past the last as the last;
    /// nothing while there are no completions.
    pub(crate) fn set_selected_completion_index(&mut self, new_index: Option<usize>) {
        // Current users are off by one at most.
        let count = self.completion_infos.len();
        assert!(
            new_index.is_none_or(|new_index| new_index <= count),
            "a selection at most one past the last completion"
        );
        if count == 0 {
            return;
        }
        self.selected_completion_index = new_index.map(|new_index| new_index.min(count - 1));
    }

    /// The row of the selection drawn in `rendering`, which the reader
    /// reports as the pager's position.
    #[must_use]
    #[expect(
        clippy::unused_self,
        reason = "the reader asks the pager, as fish's did, for the row of its rendering (reader.rs)"
    )]
    pub(crate) fn get_selected_row(&self, rendering: &PageRendering) -> Option<usize> {
        if rendering.rows == 0 {
            return None;
        }
        rendering
            .selected_completion_index
            .map(|index| index % rendering.rows)
    }

    /// The column of the selection drawn in `rendering`, which the reader
    /// reports as the pager's position.
    #[must_use]
    #[expect(
        clippy::unused_self,
        reason = "the reader asks the pager, as fish's did, for the column of its rendering \
                  (reader.rs)"
    )]
    pub(crate) fn get_selected_column(&self, rendering: &PageRendering) -> Option<usize> {
        if rendering.rows == 0 {
            return None;
        }
        rendering
            .selected_completion_index
            .map(|index| index / rendering.rows)
    }

    /// The row of the selection in a layout of `rows` rows.
    fn get_selected_row_given_rows(&self, rows: usize) -> Option<usize> {
        if rows == 0 {
            return None;
        }
        self.selected_completion_index.map(|index| index % rows)
    }

    /// Draws the completions at the terminal's size, in the fewest rows of
    /// at most 6 columns that fit; of layouts of equal rows, the one of
    /// fewest columns.
    #[must_use]
    pub(crate) fn render(&self) -> PageRendering {
        let mut rendering = PageRendering {
            term_width: Some(self.available_term_width),
            term_height: Some(self.available_term_height),
            search_field_line: self.search_field_line.clone(),
            ..PageRendering::default()
        };
        let count = self.completion_infos.len();
        for columns in (1..=PAGER_MAX_COLS).rev() {
            rendering.screen_data.clear_lines();

            // 19 completions fit 6 columns of 4 rows, the last holding 1, or 5 columns of 4
            // rows: fewer columns of the same rows are better, so skip the 6.
            let rows = divide_round_up(count, columns);
            let columns_needed = divide_round_up(count, rows);
            if columns > 1 && columns_needed < columns {
                continue;
            }

            rendering.cols = columns;
            rendering.rows = rows;
            rendering.selected_completion_index =
                self.visual_selected_completion_index(rows, columns);
            if self.completion_try_print(columns, &mut rendering) {
                break;
            }
        }
        rendering
    }

    /// Whether `rendering` no longer shows the pager as it is.
    #[must_use]
    pub(crate) fn rendering_needs_update(&self, rendering: &PageRendering) -> bool {
        if self.have_unrendered_completions {
            return true;
        }
        // Common case is no pager.
        if self.is_empty() && rendering.screen_data.is_empty() {
            return false;
        }
        // An empty pager after clear() has to remove what was drawn.
        self.is_empty()
            || rendering.term_width != Some(self.available_term_width)
            || rendering.term_height != Some(self.available_term_height)
            || rendering.selected_completion_index
                != self.visual_selected_completion_index(rendering.rows, rendering.cols)
            || rendering.search_field_shown != self.search_field_shown
            || *rendering.search_field_line.text() != *self.search_field_line.text()
            || rendering.search_field_line.position() != self.search_field_line.position()
            || (rendering.remaining_to_disclose > 0 && self.fully_disclosed)
    }

    /// Draws `rendering` again where it no longer shows the pager as it is.
    pub(crate) fn update_rendering(&mut self, rendering: &mut PageRendering) {
        if self.rendering_needs_update(rendering) {
            *rendering = self.render();
            self.have_unrendered_completions = false;
        }
    }

    /// Whether there are no completions, and so nothing to draw.
    #[must_use]
    pub(crate) fn is_empty(&self) -> bool {
        self.unfiltered_completion_infos.is_empty()
    }

    /// Forgets the completions, the prefix, the selection, the disclosure,
    /// the search field and the extra progress text.
    pub(crate) fn clear(&mut self) {
        self.unfiltered_completion_infos.clear();
        self.completion_infos.clear();
        self.prefix = Cow::Borrowed(L!(""));
        self.highlight_prefix = false;
        self.selected_completion_index = None;
        self.fully_disclosed = false;
        self.search_field_shown = false;
        self.extra_progress_text.clear();
        self.suggested_row_start = 0;
    }

    /// Filters the completions again by the search field's text.
    pub(crate) fn refilter_completions(&mut self) {
        self.completion_infos = self
            .unfiltered_completion_infos
            .iter()
            .filter(|info| self.completion_info_passes_filter(info))
            .cloned()
            .collect();
    }

    /// Shows or hides the search field.
    pub(crate) fn set_search_field_shown(&mut self, shown: bool) {
        self.search_field_shown = shown;
    }

    /// Whether the search field shows.
    #[must_use]
    pub(crate) fn is_search_field_shown(&self) -> bool {
        self.search_field_shown
    }

    /// Whether a completion is selected; it may be while none is drawn,
    /// as when the search filtered out every completion.
    #[must_use]
    pub(crate) fn is_navigating_contents(&self) -> bool {
        self.selected_completion_index.is_some()
    }

    /// Discloses all rows.
    pub(crate) fn set_fully_disclosed(&mut self) {
        self.fully_disclosed = true;
    }

    /// Whether all rows are disclosed, which a test of the line editor
    /// reads after its completion.
    #[cfg(test)]
    pub(crate) const fn is_fully_disclosed(&self) -> bool {
        self.fully_disclosed
    }

    /// The cursor's column in the search field, at most one less than the
    /// terminal's width.
    #[must_use]
    pub(crate) fn cursor_position(&self) -> usize {
        let width = decoded_width(&sprintf!(
            "%s %s",
            SEARCH_FIELD_PROMPT,
            self.search_field_line.text()
        ));
        if self.available_term_width > 0 && width + 1 > self.available_term_width {
            self.available_term_width - 1
        } else {
            width
        }
    }
}

/// One item of the pager: a completion, or several of one description.
#[derive(Debug, Clone)]
struct PagerComp {
    /// The completions this item shows.
    completions: Vec<WString>,
    /// The description, its whitespace compressed.
    description: WString,
    /// The completion the item stands for.
    representative: Completion,
    /// The per-character highlighting, used when this is a full shell command.
    colours: Vec<HighlightSpec>,
    /// The cells the completions take.
    completion_width: usize,
    /// The cells the description takes.
    description_width: usize,
}

impl PagerComp {
    /// The cells the description takes with two spaces and parentheses
    /// round it; none without a description.
    fn description_punctuated_width(&self) -> usize {
        if self.description_width == 0 {
            0
        } else {
            self.description_width + 4
        }
    }

    /// The cells the item takes in full.
    fn preferred_width(&self) -> usize {
        self.completion_width + self.description_punctuated_width()
    }

    /// The cells the completions get in `column`: all they want where the
    /// item fits, else at most two thirds of the column less 4, or more
    /// where the description leaves more.
    fn width_in(&self, column: Column) -> usize {
        if self.preferred_width() <= column.width {
            return self.completion_width;
        }
        let width_minus_spacer = column.width.saturating_sub(4);
        // (width - 4) * 2 / 3, without overflow.
        let two_thirds_width = (width_minus_spacer / 3) * 2 + ((width_minus_spacer % 3) * 2) / 3;
        let width = self.completion_width.min(two_thirds_width);
        let description_width = self.description_punctuated_width();
        if column.width > description_width {
            width.max(column.width - description_width)
        } else {
            width
        }
    }
}

/// The widths of the columns of `infos` laid out in columns of `row_count`
/// rows, each cut to `term_width`.
fn measure_columns(
    infos: &[PagerComp],
    row_count: usize,
    term_width: usize,
) -> [Column; PAGER_MAX_COLS] {
    std::array::from_fn(|column_index| {
        let column = infos.iter().skip(column_index * row_count).take(row_count);
        let completion_width = column
            .clone()
            .map(|info| info.completion_width)
            .max()
            .unwrap_or(0);
        let description_width = column
            .map(PagerComp::description_punctuated_width)
            .max()
            .unwrap_or(0);
        Column {
            // Force-fit to the terminal's width, useful when one column.
            width: (completion_width + description_width).min(term_width),
            description_align: completion_width + 2,
        }
    })
}

/// The first row shown and the row after the last of `row_count` rows of
/// which `term_height` fit, starting at `suggested_start_row` as far as
/// the last rows allow.
fn visible_rows(
    row_count: usize,
    term_height: usize,
    suggested_start_row: usize,
) -> (usize, usize) {
    if row_count <= term_height {
        return (0, row_count);
    }
    let start_row = suggested_start_row.min(row_count - term_height);
    (start_row, start_row + term_height)
}

/// Draws an item's completions into `line` within `width` cells, each with
/// the prefix, joined ones two cells apart; how many cells are left.
fn draw_completions(
    line: &mut Line,
    offset_in_cmdline: CharOffset,
    prefix: Option<&wstr>,
    info: &PagerComp,
    width: usize,
    faces: &ItemFaces,
) -> usize {
    // A selected command is drawn in reverse video, so without its highlighting.
    let colours: &[HighlightSpec] = if faces.look == ItemLook::Selected {
        &[]
    } else {
        &info.colours
    };
    let mut remaining = width;
    for (position, completion) in info.completions.iter().enumerate() {
        if position > 0 {
            remaining -= print_max(
                offset_in_cmdline,
                PAGER_SPACER_STRING.chars(),
                faces.background,
                remaining,
                /*has_more=*/ true,
                line,
            );
        }
        if let Some(prefix) = prefix {
            remaining -= print_max(
                offset_in_cmdline,
                prefix.chars(),
                faces.prefix,
                remaining,
                !completion.is_empty(),
                line,
            );
        }
        remaining -= print_max_impl(
            offset_in_cmdline,
            completion.chars(),
            |index| completion_face(colours, index, faces.completion),
            remaining,
            position + 1 < info.completions.len(),
            line,
        );
    }
    remaining
}

/// Draws an item's description into `line` as `  (description)`, aligned
/// with the column's others, within `room` cells, and fills the rest of
/// them with spaces.
fn draw_description(
    line: &mut Line,
    offset_in_cmdline: CharOffset,
    info: &PagerComp,
    column: Column,
    room: usize,
    faces: &ItemFaces,
) {
    let mut remaining = room;
    if info.description_width > 0 && remaining > 4 {
        // Always at least two spaces between completion and description.
        remaining -= print_max(
            offset_in_cmdline,
            PAGER_SPACER_STRING.chars(),
            faces.background,
            remaining,
            false,
            line,
        );
        // Align the descriptions by spaces, unless the description is too wide (the 2 are its
        // parentheses).
        let padding = remaining.saturating_sub(
            column
                .width
                .saturating_sub(column.description_align)
                .max(info.description_width + 2),
        );
        remaining -= print_max(
            offset_in_cmdline,
            repeat_n(' ', padding),
            faces.background,
            remaining,
            false,
            line,
        );
        remaining -= print_max(
            offset_in_cmdline,
            once('('),
            faces.parenthesis,
            1,
            false,
            line,
        );
        remaining -= print_max(
            offset_in_cmdline,
            info.description.chars(),
            faces.description,
            remaining - 1,
            false,
            line,
        );
        remaining -= print_max(
            offset_in_cmdline,
            once(')'),
            faces.parenthesis,
            1,
            false,
            line,
        );
    }
    // Fill the column, so that the next one is aligned.
    print_max(
        offset_in_cmdline,
        repeat_n(' ', remaining),
        faces.background,
        remaining,
        false,
        line,
    );
}

/// `numerator / denominator`, rounded up; 0 / 0 is 0.
fn divide_round_up(numerator: usize, denominator: usize) -> usize {
    if numerator == 0 {
        return 0;
    }
    numerator.div_ceil(denominator)
}

/// Draws `chars` into `line` within `max` cells, the character at each
/// position in the face `face` gives it, and how many cells it took.
/// Characters without width are left out; where the text does not fit, or
/// `has_more` says more follows, its last cell is an ellipsis.
fn print_max_impl(
    offset_in_cmdline: CharOffset,
    chars: impl IntoIterator<Item = char>,
    face: impl Fn(usize) -> HighlightSpec,
    max: usize,
    has_more: bool,
    line: &mut Line,
) -> usize {
    let mut chars = chars.into_iter().peekable();
    let mut remaining = max;
    let mut printed = 0;
    while let Some(character) = chars.next() {
        let Some(width) = wcwidth_rendered(character) else {
            continue;
        };
        if width > remaining {
            break;
        }
        if width == remaining && (has_more || chars.peek().is_some()) {
            line.append(ELLIPSIS_CHAR, face(printed), offset_in_cmdline);
            remaining = remaining.saturating_sub(wcwidth_rendered(ELLIPSIS_CHAR).unwrap_or(0));
            break;
        }
        line.append(character, face(printed), offset_in_cmdline);
        remaining -= width;
        printed += 1;
    }
    max - remaining
}

/// [`print_max_impl`] with one face for every character.
fn print_max(
    offset_in_cmdline: CharOffset,
    chars: impl IntoIterator<Item = char>,
    face: HighlightSpec,
    max: usize,
    has_more: bool,
    line: &mut Line,
) -> usize {
    print_max_impl(offset_in_cmdline, chars, |_| face, max, has_more, line)
}

/// `description` without leading and trailing whitespace, each run of
/// whitespace inside a single space.
fn compress_description(description: &wstr) -> WString {
    let mut result = WString::new();
    let mut space_pending = false;
    for character in description.chars() {
        if character.is_whitespace() {
            space_pending = !result.is_empty();
        } else {
            if space_pending {
                result.push(' ');
                space_pending = false;
            }
            result.push(character);
        }
    }
    result
}

/// Joins items of one description into the first of them.
fn join_completions(infos: &mut Vec<PagerComp>) {
    // Each description's first item.
    let mut first_of_description: HashMap<WString, usize> = HashMap::new();
    // The list shrinks as items are joined.
    let mut index = 0;
    while index < infos.len() {
        if infos[index].description.is_empty() {
            index += 1;
            continue;
        }
        match first_of_description.entry(infos[index].description.clone()) {
            Entry::Vacant(entry) => {
                entry.insert(index);
                index += 1;
            }
            Entry::Occupied(entry) => {
                let joined = infos.remove(index);
                infos[*entry.get()].completions.extend(joined.completions);
            }
        }
    }
}

/// The pager's items of `completions`: each escaped with its nonprintable
/// characters as symbols, a command line highlighted, its description
/// compressed.
fn process_completions_into_infos(completions: &[Completion]) -> Vec<PagerComp> {
    completions
        .iter()
        .map(|completion| {
            let text = escape_string(
                &completion.completion,
                EscapeStringStyle::Script(EscapeFlags {
                    no_printables: true,
                    no_quoted: true,
                    symbolic: true,
                    ..Default::default()
                }),
            );
            // A command line is drawn highlighted. The highlighting is of the unescaped text, so
            // where escaping lengthened it, the colours are off from there (fish's own known
            // limit: the symbols take one character for a newline or tab, other nonprintables in
            // a command line are rare).
            let mut colours = Vec::new();
            if completion.replaces_line() {
                highlight_shell(
                    &completion.completion,
                    &mut colours,
                    &mut OperationContext::empty(),
                    false,
                    None,
                );
                assert!(
                    text.len() >= colours.len(),
                    "escaping never shortens a completion"
                );
            }
            PagerComp {
                completions: vec![text],
                description: compress_description(&completion.description),
                representative: completion.clone(),
                colours,
                completion_width: 0,
                description_width: 0,
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;
    use std::num::NonZeroU16;

    use atomos_aosh_wcstringutil::StringFuzzyMatch;

    use crate::complete::{CompleteFlags, Completion, ReplacementScope, WillReplaceToken};
    use crate::editable_line::Edit;
    use crate::highlight::{HighlightRole, HighlightSpec};
    use crate::pager::{
        Cell, Grid, ItemLook, ItemPart, PageRendering, Pager, SelectionMotion, completion_face,
        compress_description, divide_round_up, item_look, item_role, print_max, visible_rows,
    };
    use crate::prelude::*;
    use crate::screen::{CharOffset, Line};
    use crate::termsize::Termsize;
    use crate::tests::prelude::{serial, test_init};

    /// Completions of these texts and descriptions.
    fn completions(pairs: &[(&str, &str)]) -> Vec<Completion> {
        pairs
            .iter()
            .map(|(text, description)| {
                Completion::new(
                    WString::from(*text),
                    WString::from(*description),
                    StringFuzzyMatch::exact_match(),
                    CompleteFlags::default(),
                )
            })
            .collect()
    }

    /// `count` completions `abcdefghij` without description.
    fn alike(count: usize) -> Vec<(&'static str, &'static str)> {
        vec![("abcdefghij", ""); count]
    }

    /// A pager of these completions on a terminal of `width` and `height`.
    fn pager_of(pairs: &[(&str, &str)], width: u16, height: u16) -> Pager {
        let mut pager = Pager::default();
        pager.set_completions(&completions(pairs), true);
        resize(&mut pager, width, height);
        pager
    }

    /// Gives `pager` a terminal of `width` and `height`.
    fn resize(pager: &mut Pager, width: u16, height: u16) {
        let size = |cells| NonZeroU16::new(cells).expect("a terminal is at least a cell");
        pager.set_term_size(&Termsize::new(size(width), size(height)));
    }

    /// The text of the lines `rendering` drew.
    fn drawn(rendering: &PageRendering) -> Vec<String> {
        let lines = &rendering.screen_data;
        (0..lines.line_count())
            .map(|index| text_of(lines.line(index)))
            .collect()
    }

    /// The text of `line`.
    fn text_of(line: &Line) -> String {
        (0..line.len()).map(|index| line.char_at(index)).collect()
    }

    /// The lines `pager` draws at `width` and the default height.
    fn drawn_at(pager: &mut Pager, width: u16) -> Vec<String> {
        resize(pager, width, Termsize::DEFAULT_HEIGHT.get());
        drawn(&pager.render())
    }

    mod layout {
        use super::{
            CharOffset, CompleteFlags, Completion, Cow, HighlightRole, HighlightSpec, ItemLook,
            ItemPart, Line, Pager, ReplacementScope, StringFuzzyMatch, WillReplaceToken, alike,
            completion_face, completions, divide_round_up, drawn, drawn_at, item_look, item_role,
            pager_of, print_max, serial, test_init, text_of,
        };
        use crate::highlight::highlight_shell;
        use crate::operation_context::OperationContext;
        use crate::prelude::*;

        /// Checks that `pairs` drawn at each width are the lines given.
        fn check(pager: &mut Pager, pairs: &[(&str, &str)], expected: &[(u16, &[&str])]) {
            pager.set_completions(&completions(pairs), true);
            for (width, lines) in expected {
                assert_eq!(drawn_at(pager, *width), *lines, "width {width}");
            }
        }

        /// Verifies: REQ-SHELL-137. Technique: boundary. Oracle: specification.
        #[test]
        fn nineteen_completions_take_five_columns_of_four_rows() {
            let _serial = serial();
            test_init();
            // 19 completions of 10 cells, 2 cells apart: 6 columns of 4 rows (70 cells) and 5
            // columns of 4 rows (58 cells) fit 80 cells, 7 columns (82) do not; the 5 are better.
            let rendering = pager_of(&alike(19), 80, 24).render();
            assert_eq!(rendering.term_width, Some(80));
            assert_eq!(rendering.term_height, Some(24));
            assert_eq!((rendering.rows, rendering.cols), (4, 5));
            assert!(rendering.selected_completion_index.is_none());
            assert_eq!(
                drawn(&rendering)[3],
                "abcdefghij  abcdefghij  abcdefghij  abcdefghij  "
            );
        }

        /// Verifies: REQ-SHELL-137. Technique: boundary. Oracle: approved.
        #[test]
        fn one_completion_is_cut_to_the_width_with_an_ellipsis() {
            let _serial = serial();
            test_init();
            let mut pager = Pager::default();
            check(
                &mut pager,
                &[("abcdefghij", "1234567890")],
                &[
                    (26, &["abcdefghij  (1234567890)"]),
                    (24, &["abcdefghij  (1234567890)"]),
                    (23, &["abcdefghij  (12345678\u{2026})"]),
                    (19, &["abcdefghij  (1234\u{2026})"]),
                    (18, &["abcdefgh\u{2026}  (1234\u{2026})"]),
                    (17, &["abcdefg\u{2026}  (1234\u{2026})"]),
                    (16, &["abcdefg\u{2026}  (123\u{2026})"]),
                ],
            );
            check(
                &mut pager,
                &[("abcdefghijklmnopqrs", "1")],
                &[
                    (24, &["abcdefghijklmnopqrs  (1)"]),
                    (23, &["abcdefghijklmnopq\u{2026}  (1)"]),
                    (16, &["abcdefghij\u{2026}  (1)"]),
                ],
            );
            check(
                &mut pager,
                &[("abcdefghijklmnopqrst", "")],
                &[
                    (20, &["abcdefghijklmnopqrst"]),
                    (19, &["abcdefghijklmnopqr\u{2026}"]),
                    (16, &["abcdefghijklmno\u{2026}"]),
                ],
            );
        }

        /// Verifies: REQ-SHELL-137. Technique: partition. Oracle: approved.
        #[test]
        fn completions_of_uneven_widths_align_their_descriptions() {
            let _serial = serial();
            test_init();
            let mut pager = Pager::default();
            let branch = "Local Branch";
            check(
                &mut pager,
                &[
                    ("coverity_scan_master", branch),
                    ("curly-underlines", branch),
                    ("docker-builds", branch),
                    ("fish-reenable-cirrus", branch),
                    ("macos-apropos", branch),
                    ("master", branch),
                ],
                &[
                    (
                        80,
                        &[
                            "coverity_scan_master  (Local Branch)  fish-reenable-cirrus  (Local Branch)",
                            "curly-underlines      (Local Branch)  macos-apropos         (Local Branch)",
                            "docker-builds         (Local Branch)  master                (Local Branch)",
                        ],
                    ),
                    (
                        20,
                        &[
                            "coverity_\u{2026}  (Local\u{2026})",
                            "curly-und\u{2026}  (Local\u{2026})",
                            "docker-bu\u{2026}  (Local\u{2026})",
                            "fish-reen\u{2026}  (Local\u{2026})",
                            "macos-apr\u{2026}  (Local\u{2026})",
                            "master  (Local Bra\u{2026})",
                        ],
                    ),
                ],
            );
        }

        /// Verifies: REQ-SHELL-137. Technique: partition. Oracle: approved.
        #[test]
        fn descriptions_of_uneven_widths_are_aligned_and_cut() {
            let _serial = serial();
            test_init();
            let mut pager = Pager::default();
            check(
                &mut pager,
                &[
                    ("ab", "12345678"),
                    ("abcdefghi", "1234"),
                    ("a", "12"),
                    ("a", "123456789123456789"),
                    ("abcdefghijklmnopqrs", "123456789"),
                    ("abcdefghijklmnopqrst", "1"),
                ],
                &[
                    (
                        70,
                        &[
                            "ab         (12345678)  a                     (123456789123456789)",
                            "abcdefghi  (1234)      abcdefghijklmnopqrs   (123456789)         ",
                            "a          (12)        abcdefghijklmnopqrst  (1)                 ",
                        ],
                    ),
                    (
                        20,
                        &[
                            "ab        (12345678)",
                            "abcdefghi     (1234)",
                            "a               (12)",
                            "a  (12345678912345\u{2026})",
                            "abcdefghi\u{2026}  (12345\u{2026})",
                            "abcdefghijklmn\u{2026}  (1)",
                        ],
                    ),
                ],
            );
        }

        /// Verifies: REQ-SHELL-137. Technique: partition. Oracle: approved.
        #[test]
        fn wide_and_non_ascii_text_is_measured_in_cells() {
            let _serial = serial();
            test_init();
            let mut pager = Pager::default();
            check(
                &mut pager,
                &[
                    ("\u{444}\u{438}\u{448}", "123456789"),
                    ("abc", "\u{9c7c}\u{6bbc}\u{5c64}"),
                    (
                        "\u{9c7c}-",
                        "\u{967}\u{968}\u{969}\u{96a}\u{96b}\u{96c}\u{96d}\u{96e}\u{96f}",
                    ),
                ],
                &[(
                    20,
                    &[
                        "\u{444}\u{438}\u{448}  (123456789)",
                        "abc  (\u{9c7c}\u{6bbc}\u{5c64})   ",
                        "\u{9c7c}-  (\u{967}\u{968}\u{969}\u{96a}\u{96b}\u{96c}\u{96d}\u{96e}\u{96f})",
                    ],
                )],
            );
        }

        /// Verifies: REQ-SHELL-137. Technique: partition. Oracle: specification.
        #[test]
        fn a_newline_in_the_prefix_is_drawn_as_its_control_picture() {
            let _serial = serial();
            test_init();
            let mut pager = Pager::default();
            pager.set_prefix(Cow::Borrowed(L!("{\\\n")), false);
            check(&mut pager, &[("Hello", "")], &[(30, &["{\\\u{240a}Hello"])]);
        }

        /// Verifies: REQ-SHELL-137. Technique: partition. Oracle: specification.
        #[test]
        fn a_completion_replacing_its_token_may_be_shown_without_the_prefix() {
            let _serial = serial();
            test_init();
            let whole_token = CompleteFlags {
                replaces: Some(ReplacementScope::Token(WillReplaceToken {
                    show_pager_prefix: false,
                })),
                ..CompleteFlags::default()
            };
            let mut replacing = completions(&[("abc", ""), ("xyz", "")]);
            replacing[1] = Completion::new(
                L!("xyz").to_owned(),
                WString::new(),
                StringFuzzyMatch::exact_match(),
                whole_token,
            );
            let mut pager = Pager::default();
            pager.set_prefix(Cow::Borrowed(L!("pre")), true);
            pager.set_completions(&replacing, true);
            assert_eq!(drawn_at(&mut pager, 30), ["preabc  xyz"]);
        }

        /// Verifies: REQ-SHELL-137. Technique: boundary. Oracle: specification.
        #[test]
        fn a_terminal_below_the_minimum_size_shows_no_completions() {
            let _serial = serial();
            test_init();
            for (width, height, lines) in [(15, 24, 0), (16, 24, 1), (80, 3, 0), (80, 4, 1)] {
                let rendering = pager_of(&[("abc", "")], width, height).render();
                assert_eq!(drawn(&rendering).len(), lines, "{width}x{height}");
            }
        }

        /// Verifies: REQ-SHELL-137. Technique: boundary. Oracle: specification.
        #[test]
        fn a_character_without_width_is_left_out_and_a_wide_one_kept_whole() {
            let face = HighlightSpec::new();
            let mut line = Line::new();
            assert_eq!(
                print_max(
                    CharOffset::None,
                    "a\u{7f}b".chars(),
                    face,
                    5,
                    false,
                    &mut line
                ),
                2
            );
            assert_eq!(text_of(&line), "ab");
            let mut line = Line::new();
            assert_eq!(
                print_max(
                    CharOffset::None,
                    "a\u{9c7c}".chars(),
                    face,
                    2,
                    false,
                    &mut line
                ),
                1
            );
            assert_eq!(text_of(&line), "a");
            let mut line = Line::new();
            assert_eq!(
                print_max(CharOffset::None, "ab".chars(), face, 2, true, &mut line),
                2
            );
            assert_eq!(text_of(&line), "a\u{2026}");
            assert_eq!(divide_round_up(0, 0), 0);
            assert_eq!(divide_round_up(7, 3), 3);
            assert_eq!(divide_round_up(6, 3), 2);
        }

        /// Verifies: REQ-SHELL-137. Technique: decision-table. Oracle: specification.
        #[test]
        fn each_part_of_an_item_is_drawn_in_the_role_of_its_look() {
            use HighlightRole as Role;
            for (look, roles) in [
                (
                    ItemLook::Plain,
                    [
                        Role::PagerBackground,
                        Role::PagerPrefix,
                        Role::PagerCompletion,
                        Role::PagerDescription,
                    ],
                ),
                (
                    ItemLook::Secondary,
                    [
                        Role::PagerSecondaryBackground,
                        Role::PagerSecondaryPrefix,
                        Role::PagerSecondaryCompletion,
                        Role::PagerSecondaryDescription,
                    ],
                ),
                (
                    ItemLook::Selected,
                    [
                        Role::PagerSelectedBackground,
                        Role::PagerSelectedPrefix,
                        Role::PagerSelectedCompletion,
                        Role::PagerSelectedDescription,
                    ],
                ),
            ] {
                let parts = [
                    ItemPart::Background,
                    ItemPart::Prefix,
                    ItemPart::Completion,
                    ItemPart::Description,
                ];
                for (part, role) in parts.into_iter().zip(roles) {
                    assert_eq!(item_role(part, look), role, "{part:?} {look:?}");
                }
            }
        }

        /// Verifies: REQ-SHELL-137. Technique: partition. Oracle: specification.
        #[test]
        fn the_selected_item_and_every_second_row_are_drawn_in_their_roles() {
            use crate::highlight::HighlightRole as Role;
            use ItemLook::{Plain, Secondary, Selected};
            let fg_bg = HighlightSpec::with_fg_bg;
            assert_eq!(item_look(4, 0, Some(4)), Selected);
            assert_eq!(item_look(5, 1, Some(5)), Selected);
            assert_eq!(item_look(5, 1, Some(4)), Secondary);
            assert_eq!(item_look(6, 2, None), Plain);
            let mut pager = Pager::default();
            for (highlighted, look, prefix, completion, parenthesis) in [
                (
                    true,
                    Plain,
                    Role::PagerPrefix,
                    Role::PagerCompletion,
                    Role::PagerCompletion,
                ),
                (
                    false,
                    Plain,
                    Role::PagerCompletion,
                    Role::PagerCompletion,
                    Role::PagerCompletion,
                ),
                (
                    true,
                    Secondary,
                    Role::PagerSecondaryPrefix,
                    Role::PagerSecondaryCompletion,
                    Role::PagerCompletion,
                ),
                (
                    true,
                    Selected,
                    Role::PagerSelectedPrefix,
                    Role::PagerSelectedCompletion,
                    Role::PagerSelectedCompletion,
                ),
            ] {
                pager.set_prefix(Cow::Borrowed(L!("p")), highlighted);
                let faces = pager.item_faces(look);
                let background = item_role(ItemPart::Background, look);
                let description = item_role(ItemPart::Description, look);
                assert_eq!(faces.look, look);
                assert_eq!(faces.background, HighlightSpec::with_bg(background));
                assert_eq!(faces.prefix, fg_bg(prefix, background), "{look:?}");
                assert_eq!(faces.completion, fg_bg(completion, background));
                assert_eq!(faces.description, fg_bg(description, background));
                assert_eq!(faces.parenthesis, fg_bg(parenthesis, background));
            }
        }

        /// Verifies: REQ-SHELL-137. Technique: partition. Oracle: specification.
        #[test]
        fn a_command_line_completion_is_highlighted_unless_selected() {
            let _serial = serial();
            test_init();
            let flags = CompleteFlags {
                replaces: Some(ReplacementScope::Line),
                ..CompleteFlags::default()
            };
            let command = Completion::new(
                L!("echo hi").to_owned(),
                WString::new(),
                StringFuzzyMatch::exact_match(),
                flags,
            );
            let mut pager = Pager::default();
            pager.set_completions(&[command.clone(), command], true);
            super::resize(&mut pager, 40, 24);
            pager.set_selected_completion_index(Some(1));
            assert_eq!(drawn(&pager.render()), ["echo hi  echo hi"]);
            let mut colours = Vec::new();
            highlight_shell(
                L!("echo hi"),
                &mut colours,
                &mut OperationContext::empty(),
                false,
                None,
            );
            assert_eq!(colours.len(), 7);
            assert_eq!(pager.completion_infos[0].colours, colours);
            let fallback = HighlightSpec::with_bg(HighlightRole::PagerBackground);
            assert_eq!(completion_face(&colours, 0, fallback), colours[0]);
            assert_eq!(completion_face(&colours, 9, fallback), colours[6]);
            assert_eq!(completion_face(&[], 0, fallback), fallback);
        }
    }

    mod disclosure {
        use super::{
            Edit, PageRendering, Pager, alike, drawn, pager_of, serial, test_init, visible_rows,
        };
        use crate::prelude::*;

        /// Verifies: REQ-SHELL-138. Technique: boundary. Oracle: specification.
        #[test]
        fn rows_beyond_half_the_terminal_wait_behind_a_progress_line() {
            let _serial = serial();
            test_init();
            // 24 rows less the progress line: 23, of which half, 11, show before disclosure.
            let mut pager = pager_of(&alike(40), 21, 24);
            let rendering = pager.render();
            assert_eq!(rendering.remaining_to_disclose, 29);
            let lines = drawn(&rendering);
            assert_eq!(lines.len(), 12);
            assert_eq!(lines[11], "\u{2026}and 29 more rows");
            pager.set_fully_disclosed();
            let lines = drawn(&pager.render());
            assert_eq!(lines.len(), 24);
            assert_eq!(lines[23], "rows 1 to 23 of 40");
        }

        /// Verifies: REQ-SHELL-138. Technique: boundary. Oracle: specification.
        #[test]
        fn a_single_row_left_to_disclose_is_shown_instead() {
            let _serial = serial();
            test_init();
            let rendering = pager_of(&alike(12), 16, 24).render();
            assert_eq!(rendering.remaining_to_disclose, 0);
            assert_eq!(drawn(&rendering), vec!["abcdefghij"; 12]);
            let rendering = pager_of(&alike(4), 16, 4).render();
            assert_eq!(drawn(&rendering), vec!["abcdefghij"; 4]);
        }

        /// Verifies: REQ-SHELL-138. Technique: boundary. Oracle: specification.
        #[test]
        fn the_shown_rows_start_where_asked_as_far_as_the_last_rows_allow() {
            assert_eq!(visible_rows(5, 10, 3), (0, 5));
            assert_eq!(visible_rows(40, 23, 3), (3, 26));
            assert_eq!(visible_rows(40, 23, 30), (17, 40));
        }

        /// Verifies: REQ-SHELL-138. Technique: partition. Oracle: specification.
        #[test]
        fn the_search_field_heads_the_pager_and_says_when_nothing_matches() {
            let _serial = serial();
            test_init();
            let mut pager = pager_of(&[("abc", ""), ("abd", "")], 30, 24);
            pager.set_search_field_shown(true);
            assert!(pager.is_search_field_shown());
            let lines = drawn(&pager.render());
            assert_eq!(
                lines,
                [format!("search: {}", " ".repeat(12)), "abc  abd".to_owned()]
            );
            pager
                .search_field_line
                .push_edit(Edit::new(0..0, L!("xyz").to_owned()), false);
            pager.refilter_completions();
            assert_eq!(
                drawn(&pager.render()),
                [
                    format!("search: xyz{}", " ".repeat(9)),
                    "(no matches)".to_owned()
                ]
            );
            pager.search_field_line.push_edit(
                Edit::new(3..3, L!("0123456789abcdefghijkl").to_owned()),
                false,
            );
            let lines = drawn(&pager.render());
            assert_eq!(lines[0], "search: xyz0123456789abcdefg\u{2026}");
        }

        /// Verifies: REQ-SHELL-138. Technique: partition. Oracle: specification.
        #[test]
        fn extra_progress_text_follows_the_progress_line() {
            let _serial = serial();
            test_init();
            let mut pager = pager_of(&[("abc", "")], 30, 24);
            pager.extra_progress_text = L!("more").to_owned();
            assert_eq!(drawn(&pager.render()), ["abc", "more"]);
            let mut pager = pager_of(&alike(40), 21, 24);
            pager.extra_progress_text = L!("x").to_owned();
            assert_eq!(drawn(&pager.render())[11], "\u{2026}and 29 more rows. x");
        }

        /// Verifies: REQ-SHELL-138. Technique: boundary. Oracle: specification.
        #[test]
        fn the_cursor_stands_in_the_search_field_within_the_width() {
            let _serial = serial();
            test_init();
            let mut pager = Pager::default();
            pager
                .search_field_line
                .push_edit(Edit::new(0..0, L!("abc").to_owned()), false);
            assert_eq!(pager.cursor_position(), 11);
            let mut pager = pager_of(&[("abc", "")], 16, 24);
            assert_eq!(pager.cursor_position(), 8);
            pager
                .search_field_line
                .push_edit(Edit::new(0..0, L!("0123456789").to_owned()), false);
            assert_eq!(pager.cursor_position(), 15);
        }

        /// Verifies: REQ-SHELL-138. Technique: state-transition. Oracle: specification.
        #[test]
        fn a_rendering_is_drawn_again_only_when_the_pager_changed() {
            let _serial = serial();
            test_init();
            let mut pager = Pager::default();
            let mut rendering = PageRendering::default();
            assert!(!pager.rendering_needs_update(&rendering));
            pager = pager_of(&alike(40), 30, 24);
            assert!(pager.rendering_needs_update(&rendering));
            pager.update_rendering(&mut rendering);
            assert!(!pager.rendering_needs_update(&rendering));
            pager.update_rendering(&mut rendering);
            assert!(!pager.have_unrendered_completions);
            pager.set_fully_disclosed();
            assert!(pager.rendering_needs_update(&rendering));
            pager.update_rendering(&mut rendering);
            super::resize(&mut pager, 31, 24);
            assert!(pager.rendering_needs_update(&rendering));
            pager.update_rendering(&mut rendering);
            pager.selected_completion_index = Some(3);
            assert!(pager.rendering_needs_update(&rendering));
            pager.update_rendering(&mut rendering);
            pager.clear();
            assert!(pager.is_empty());
            assert!(pager.rendering_needs_update(&rendering));
            pager.update_rendering(&mut rendering);
            assert_eq!(drawn(&rendering), Vec::<String>::new());
            assert!(!pager.rendering_needs_update(&rendering));
        }
    }

    mod selection {
        use super::{
            Cell, Grid, PageRendering, Pager, SelectionMotion, alike, drawn, pager_of, serial,
            test_init,
        };
        use crate::prelude::*;

        /// Moves the selection of `pager` by `motion`, draws it again, and
        /// checks it is drawn at `expected`.
        fn step(
            pager: &mut Pager,
            rendering: &mut PageRendering,
            motion: SelectionMotion,
            expected: usize,
        ) {
            pager.select_next_completion_in_direction(motion, rendering);
            pager.update_rendering(rendering);
            assert_eq!(
                rendering.selected_completion_index,
                Some(expected),
                "{motion:?}"
            );
        }

        /// Verifies: REQ-SHELL-139. Technique: state-transition. Oracle: approved.
        #[test]
        fn the_selection_moves_through_the_columns_and_wraps_at_the_edges() {
            use SelectionMotion::{East, Next, North, PageNorth, PageSouth, West};
            let _serial = serial();
            test_init();
            // 19 completions in 5 columns of 4 rows: the last column holds 3.
            let mut pager = pager_of(&alike(19), 80, 24);
            let mut rendering = pager.render();
            for (motion, expected) in [
                (Next, 0),
                (West, 15),
                (East, 0),
                (West, 15),
                (West, 11),
                (East, 15),
                (East, 0),
                (Next, 1),
                (Next, 2),
                (West, 17),
                (East, 2),
                (East, 6),
                (East, 10),
                (East, 14),
                (East, 18),
                (West, 14),
                (East, 18),
                (East, 3),
                (East, 7),
                (East, 11),
                (East, 15),
                (PageNorth, 12),
                (PageSouth, 15),
                (PageNorth, 12),
                (East, 16),
                (PageSouth, 18),
                (East, 3),
                (North, 2),
                (PageNorth, 0),
                (PageSouth, 3),
            ] {
                step(&mut pager, &mut rendering, motion, expected);
            }
        }

        /// Verifies: REQ-SHELL-139. Technique: decision-table. Oracle: specification.
        #[test]
        fn a_first_motion_selects_the_first_or_last_completion_or_none() {
            use SelectionMotion::{
                Deselect, East, Next, North, PageNorth, PageSouth, Prev, South, West,
            };
            let _serial = serial();
            test_init();
            for (motion, expected) in [
                (South, Some(0)),
                (PageSouth, Some(0)),
                (Next, Some(0)),
                (North, Some(4)),
                (Prev, Some(4)),
                (East, None),
                (West, None),
                (PageNorth, None),
                (Deselect, None),
            ] {
                let mut pager = pager_of(&alike(5), 80, 24);
                let rendering = pager.render();
                let changed = pager.select_next_completion_in_direction(motion, &rendering);
                assert_eq!(changed, expected.is_some(), "{motion:?}");
                assert_eq!(pager.selected_completion_index, expected, "{motion:?}");
                assert_eq!(pager.is_navigating_contents(), expected.is_some());
            }
            let mut empty = Pager::default();
            assert!(!empty.select_next_completion_in_direction(Next, &PageRendering::default()));
        }

        /// Verifies: REQ-SHELL-139. Technique: state-transition. Oracle: specification.
        #[test]
        fn next_and_previous_wrap_round_the_list_and_deselect_ends_the_selection() {
            use SelectionMotion::{Deselect, Next, Prev};
            let _serial = serial();
            test_init();
            let mut pager = pager_of(&alike(3), 80, 24);
            let rendering = pager.render();
            pager.selected_completion_index = Some(2);
            for (motion, expected) in [(Next, 0), (Prev, 2), (Prev, 1), (Next, 2)] {
                assert!(pager.select_next_completion_in_direction(motion, &rendering));
                assert_eq!(
                    pager.selected_completion_index,
                    Some(expected),
                    "{motion:?}"
                );
            }
            assert!(pager.select_next_completion_in_direction(Deselect, &rendering));
            assert_eq!(pager.selected_completion_index(), None);
            let mut single = pager_of(&alike(1), 80, 24);
            let rendering = single.render();
            single.selected_completion_index = Some(0);
            assert!(!single.select_next_completion_in_direction(Next, &rendering));
        }

        /// Verifies: REQ-SHELL-139. Technique: decision-table. Oracle: specification.
        #[test]
        fn each_motion_in_the_grid_wraps_at_its_edge() {
            // 3 columns of 4 rows holding 10 completions: the last column ends at row 1.
            let grid = Grid {
                rows: 4,
                columns: 3,
                count: 10,
            };
            let cell = |row, column| Cell { row, column };
            assert_eq!(grid.north(cell(2, 1), 9), cell(1, 1));
            assert_eq!(grid.north(cell(0, 1), 9), cell(3, 0));
            assert_eq!(grid.north(cell(0, 0), 9), cell(3, 2));
            assert_eq!(grid.south(cell(1, 0), 9), cell(2, 0));
            assert_eq!(grid.south(cell(1, 2), 9), cell(0, 0));
            assert_eq!(grid.south(cell(3, 1), 9), cell(0, 2));
            assert_eq!(grid.east(cell(1, 1), 9), cell(1, 2));
            assert_eq!(grid.east(cell(2, 1), 9), cell(3, 0));
            assert_eq!(grid.east(cell(3, 2), 9), cell(0, 0));
            assert_eq!(grid.west(cell(2, 1), 9), cell(2, 0));
            assert_eq!(grid.west(cell(2, 0), 9), cell(1, 2));
            assert_eq!(grid.west(cell(0, 0), 9), cell(3, 2));
            assert_eq!(grid.page_north(cell(3, 1), 2), cell(1, 1));
            assert_eq!(grid.page_north(cell(1, 1), 2), cell(0, 1));
            assert_eq!(grid.page_south(cell(0, 1), 2), cell(2, 1));
            assert_eq!(grid.page_south(cell(2, 1), 2), cell(3, 1));
            assert_eq!(grid.page_south(cell(0, 2), 4), cell(1, 2));
        }

        /// Verifies: REQ-SHELL-139. Technique: boundary. Oracle: specification.
        #[test]
        fn a_selection_beyond_the_list_is_drawn_in_its_column_or_on_the_last() {
            let _serial = serial();
            test_init();
            let mut pager = pager_of(&alike(3), 80, 24);
            for (selected, rows, cols, shown) in [
                (Some(0), 0, 0, Some(0)),
                (Some(1), 0, 1, None),
                (Some(1), 1, 0, None),
                (None, 1, 1, None),
                (Some(10), 4, 1, Some(2)),
                (Some(3), 4, 1, Some(2)),
                (Some(5), 2, 2, Some(1)),
            ] {
                pager.selected_completion_index = selected;
                assert_eq!(
                    pager.visual_selected_completion_index(rows, cols),
                    shown,
                    "{selected:?} in {rows}x{cols}"
                );
            }
            let empty = Pager::default();
            assert_eq!(empty.visual_selected_completion_index(1, 1), None);
        }

        /// Verifies: REQ-SHELL-139. Technique: partition. Oracle: specification.
        #[test]
        fn a_motion_through_a_rendering_without_selection_changes_nothing() {
            let _serial = serial();
            test_init();
            let mut pager = pager_of(&alike(5), 80, 24);
            pager.selected_completion_index = Some(2);
            let blank = PageRendering::default();
            assert!(!pager.select_next_completion_in_direction(SelectionMotion::South, &blank));
            assert_eq!(pager.get_selected_row(&blank), None);
            assert_eq!(pager.get_selected_column(&blank), None);
            let rendering = PageRendering {
                rows: 2,
                cols: 3,
                selected_completion_index: Some(2),
                ..PageRendering::default()
            };
            assert!(!pager.select_next_completion_in_direction(SelectionMotion::South, &rendering));
            let rendering = PageRendering {
                term_height: Some(0),
                ..rendering
            };
            assert!(pager.select_next_completion_in_direction(SelectionMotion::South, &rendering));
            assert_eq!(pager.selected_completion_index, Some(3));
        }

        /// Verifies: REQ-SHELL-139. Technique: state-transition. Oracle: specification.
        #[test]
        fn moving_below_the_shown_rows_discloses_and_then_scrolls() {
            use SelectionMotion::{North, Prev, South};
            let _serial = serial();
            test_init();
            let mut pager = pager_of(&alike(40), 21, 24);
            let mut rendering = pager.render();
            pager.selected_completion_index = Some(10);
            pager.update_rendering(&mut rendering);
            assert!(pager.select_next_completion_in_direction(South, &rendering));
            assert!(pager.fully_disclosed);
            assert_eq!(pager.suggested_row_start, 0);
            pager.update_rendering(&mut rendering);
            assert_eq!(drawn(&rendering)[23], "rows 1 to 23 of 40");
            pager.selected_completion_index = Some(22);
            pager.update_rendering(&mut rendering);
            assert!(pager.select_next_completion_in_direction(South, &rendering));
            assert_eq!(pager.suggested_row_start, 1);
            pager.update_rendering(&mut rendering);
            assert_eq!(drawn(&rendering)[23], "rows 2 to 24 of 40");
            assert!(pager.select_next_completion_in_direction(Prev, &rendering));
            pager.update_rendering(&mut rendering);
            assert!(pager.select_next_completion_in_direction(North, &rendering));
            assert_eq!(pager.selected_completion_index, Some(21));
            pager.selected_completion_index = Some(0);
            pager.update_rendering(&mut rendering);
            assert!(pager.select_next_completion_in_direction(Prev, &rendering));
            assert_eq!(pager.suggested_row_start, 17);
            let selected = pager.selected_completion(&rendering);
            assert_eq!(
                selected.map(|completion| &completion.completion[..]),
                Some(L!("abcdefghij"))
            );
        }

        /// Verifies: REQ-SHELL-139. Technique: boundary. Oracle: specification.
        #[test]
        fn a_selection_set_by_index_stays_within_the_list() {
            let _serial = serial();
            test_init();
            let mut pager = Pager::default();
            pager.set_selected_completion_index(Some(0));
            assert_eq!(pager.selected_completion_index, None);
            let mut pager = pager_of(&alike(3), 21, 24);
            pager.set_selected_completion_index(Some(3));
            assert_eq!(pager.selected_completion_index(), Some(2));
            pager.set_selected_completion_index(Some(1));
            let rendering = pager.render();
            assert_eq!(pager.get_selected_row(&rendering), Some(1));
            assert_eq!(pager.get_selected_column(&rendering), Some(0));
            assert_eq!(pager.get_selected_row_given_rows(2), Some(1));
            assert_eq!(pager.get_selected_row_given_rows(0), None);
            pager.set_selected_completion_index(None);
            assert_eq!(pager.selected_completion_index(), None);
            let mut squeezed = pager_of(&alike(3), 15, 24);
            let rendering = squeezed.render();
            assert!(
                squeezed.select_next_completion_in_direction(SelectionMotion::Next, &rendering)
            );
        }

        /// Verifies: REQ-SHELL-139. Technique: boundary. Oracle: specification.
        #[test]
        #[should_panic(expected = "a selection at most one past the last completion")]
        fn a_selection_two_past_the_last_is_refused() {
            let _serial = serial();
            test_init();
            let mut pager = pager_of(&alike(3), 80, 24);
            pager.set_selected_completion_index(Some(4));
        }
    }

    mod filtering {
        use super::{
            Cow, Edit, Pager, completions, compress_description, drawn, drawn_at, pager_of, serial,
            test_init,
        };
        use crate::prelude::*;

        /// `pager` with `needle` in its search field.
        fn search(pager: &mut Pager, needle: &str) {
            let line = &mut pager.search_field_line;
            line.push_edit(Edit::new(0..line.len(), WString::from(needle)), false);
            pager.refilter_completions();
        }

        /// Verifies: REQ-SHELL-140. Technique: partition. Oracle: specification.
        #[test]
        fn the_search_field_keeps_completions_matching_by_description_or_text() {
            let _serial = serial();
            test_init();
            let pairs = [("alpha", "first letter"), ("beta", "second"), ("gamma", "")];
            let mut pager = Pager::default();
            pager.set_prefix(Cow::Borrowed(L!("x")), false);
            pager.set_completions(&completions(&pairs), true);
            super::resize(&mut pager, 24, 24);
            search(&mut pager, "zzz");
            assert_eq!(
                drawn(&pager.render()).len(),
                3,
                "a hidden field filters none"
            );
            pager.set_search_field_shown(true);
            search(&mut pager, "");
            assert_eq!(
                drawn(&pager.render()).len(),
                4,
                "an empty field filters none"
            );
            search(&mut pager, "letter");
            assert_eq!(drawn(&pager.render())[1], "xalpha  (first letter)");
            search(&mut pager, "xgam");
            assert_eq!(drawn(&pager.render())[1], "xgamma");
            search(&mut pager, "zzz");
            assert_eq!(drawn(&pager.render())[1], "(no matches)");
            pager.set_completions(&completions(&pairs), false);
            assert_eq!(drawn(&pager.render()).len(), 4, "refiltering not asked for");
        }

        /// Verifies: REQ-SHELL-140. Technique: partition. Oracle: specification.
        #[test]
        fn options_of_one_description_are_joined_into_one_item() {
            let _serial = serial();
            test_init();
            let pairs = [
                ("a", "all"),
                ("b", ""),
                ("c", "all"),
                ("d", "count"),
                ("e", "all"),
            ];
            let mut pager = Pager::default();
            pager.set_prefix(Cow::Borrowed(L!("-")), false);
            pager.set_completions(&completions(&pairs), true);
            assert_eq!(
                drawn_at(&mut pager, 20),
                [
                    "-a  -c  -e  (all)  ".to_owned(),
                    format!("-b{}", " ".repeat(17)),
                    "-d          (count)".to_owned(),
                ]
            );
        }

        /// Verifies: REQ-SHELL-140. Technique: partition. Oracle: specification.
        #[test]
        fn whitespace_in_a_description_is_compressed_to_single_spaces() {
            for (description, compressed) in [
                ("", ""),
                ("   ", ""),
                ("one", "one"),
                ("  one \t two\n\nthree  ", "one two three"),
            ] {
                assert_eq!(
                    compress_description(&WString::from(description)),
                    WString::from(compressed)
                );
            }
        }

        /// Verifies: REQ-SHELL-140. Technique: state-transition. Oracle: specification.
        #[test]
        fn clearing_the_pager_forgets_completions_search_and_disclosure() {
            let _serial = serial();
            test_init();
            let mut pager = pager_of(&[("abc", "")], 40, 24);
            pager.set_prefix(Cow::Borrowed(L!("x")), true);
            pager.set_search_field_shown(true);
            pager.set_fully_disclosed();
            pager.selected_completion_index = Some(0);
            pager.extra_progress_text = L!("more").to_owned();
            pager.clear();
            assert!(pager.is_empty());
            assert!(!pager.is_search_field_shown());
            assert!(!pager.is_navigating_contents());
            assert!(!pager.fully_disclosed);
            assert!(pager.extra_progress_text.is_empty());
            assert_eq!(drawn(&pager.render()), Vec::<String>::new());
        }
    }
}
