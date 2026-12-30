// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/screen.rs`; moved out of the screen as a pure
//! function, the autosuggestion's fitting split off, its names by atomos's
//! rules and its test split.
//!
//! The layout of a drawing: the prompts cut to the screen's width, whether
//! the right prompt fits beside the command line, and how much of the
//! autosuggestion fits in the window below the cursor. A module of its own
//! beside the screen because it is a pure function of the drawing's parts,
//! which the screen then fills in.

use std::sync::PoisonError;

use atomos_aosh_widestring::ELLIPSIS_CHAR;

use super::prompt::LAYOUT_CACHE_SHARED;
use super::{INDENT_STEP, wcwidth_rendered_min_0};
use crate::editable_line::line_at_cursor;
use crate::highlight::HighlightSpec;
use crate::prelude::*;

/// The layout of a drawing: the prompts cut to the screen, and the part of
/// the autosuggestion shown.
#[derive(Debug, PartialEq, Default)]
pub(super) struct ScreenLayout {
    /// The left prompt, cut to the screen's width.
    pub(super) left_prompt: WString,
    /// The number of lines of the left prompt.
    pub(super) left_prompt_lines: usize,
    /// The width of the left prompt's last line.
    pub(super) left_prompt_space: usize,
    /// The right prompt, or nothing where it does not fit.
    pub(super) right_prompt: WString,
    /// The part of the autosuggestion shown, an ellipsis ending one cut.
    pub(super) autosuggestion: WString,
}

/// The layout of a drawing on a screen of `screen_width` and
/// `screen_height`, the prompt at line `screen_viewport_y` of the window,
/// of the prompts `left_untrunc_prompt` and `right_untrunc_prompt`, the
/// command line `commandline_before_suggestion` and the autosuggestion
/// `autosuggestion_str` after it. The left prompt and the command line are
/// always shown; the right prompt only where it fits beside the first
/// line, the autosuggestion as far as it fits below. The highlighting and
/// the indentation of the autosuggestion's characters cut go from
/// `colours` and `indent`.
///
/// The command line is never put on a new line of its own to keep the
/// right prompt: a window made narrower would wrap the right prompt onto
/// the next line, and the screen could not go back to the line it was on.
#[expect(
    clippy::too_many_arguments,
    reason = "a pure function of the drawing's parts, which the screen holds apart"
)]
pub(super) fn compute_layout(
    screen_width: usize,
    screen_height: usize,
    screen_viewport_y: Option<usize>,
    left_untrunc_prompt: &wstr,
    right_untrunc_prompt: &wstr,
    commandline_before_suggestion: &wstr,
    colours: &mut Vec<HighlightSpec>,
    indent: &mut Vec<i32>,
    autosuggestion_str: &wstr,
) -> ScreenLayout {
    // Both prompts are cut to the screen's width (fish-shell issue 904).
    let mut left_prompt = WString::new();
    let mut right_prompt = WString::new();
    let (left_prompt_layout, right_prompt_layout) = {
        let mut cache = LAYOUT_CACHE_SHARED
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        (
            cache.calc_prompt_layout(left_untrunc_prompt, Some(&mut left_prompt), screen_width),
            cache.calc_prompt_layout(right_untrunc_prompt, Some(&mut right_prompt), screen_width),
        )
    };
    let left_prompt_width = left_prompt_layout.last_line_width;
    let right_prompt_width = right_prompt_layout.last_line_width;

    let commandline_before_suggestion_lines = commandline_before_suggestion
        .chars()
        .filter(|&character| character == '\n')
        .count();
    let cursor_y = left_prompt_layout.line_starts.len() - 1 + commandline_before_suggestion_lines;
    let available_vertical_space = screen_viewport_y.map_or(
        // Where the terminal reports no cursor position.
        1,
        |screen_viewport_y| screen_height.saturating_sub(screen_viewport_y + cursor_y),
    );
    let (suggestion_lines, truncated_vertically) = fitting_suggestion_lines(
        SuggestionRoom {
            screen_width,
            available_vertical_space,
            left_prompt_width,
            indent: indent.as_slice(),
        },
        commandline_before_suggestion,
        autosuggestion_str,
    );

    let mut result = ScreenLayout {
        left_prompt,
        left_prompt_space: left_prompt_width,
        left_prompt_lines: left_prompt_layout.line_starts.len(),
        ..Default::default()
    };

    // The right prompt is hidden where it does not fit on the first line.
    let first_command_line_width: usize = line_at_cursor(commandline_before_suggestion, 0)
        .chars()
        .map(wcwidth_rendered_min_0)
        .sum();
    let first_command_line_suggestion_width = if commandline_before_suggestion_lines == 0 {
        suggestion_lines
            .first()
            .map_or(0, |line| line.chars().map(wcwidth_rendered_min_0).sum())
    } else {
        0
    };
    if left_prompt_width
        + first_command_line_width
        + first_command_line_suggestion_width
        + right_prompt_width
        <= screen_width
    {
        result.right_prompt = right_prompt;
    }

    let mut autosuggestion = WString::new();
    for (line_index, autosuggestion_line) in suggestion_lines.iter().enumerate() {
        if line_index != 0 {
            autosuggestion.push('\n');
        }
        autosuggestion.push_utfstr(autosuggestion_line);
    }
    let displayed_len = autosuggestion.len();

    let truncated_chars = autosuggestion_str.len().saturating_sub(displayed_len);
    if truncated_chars > 0 {
        let suggestion_end = commandline_before_suggestion.len() + displayed_len;
        colours.drain(suggestion_end..suggestion_end + truncated_chars);
        indent.drain(suggestion_end..suggestion_end + truncated_chars);
        if truncated_vertically && displayed_len > 0 {
            let suggestion_last = suggestion_end - 1;
            autosuggestion.push(ELLIPSIS_CHAR);
            colours.insert(suggestion_end, colours[suggestion_last]);
            indent.insert(suggestion_end, indent[suggestion_last]);
        }
    }
    result.autosuggestion = autosuggestion;
    result
}

/// The room an autosuggestion has below the command line.
#[derive(Debug, Clone, Copy)]
struct SuggestionRoom<'a> {
    /// The screen's width.
    screen_width: usize,
    /// The lines left below the cursor's.
    available_vertical_space: usize,
    /// The width of the left prompt's last line.
    left_prompt_width: usize,
    /// The block depth of each character of the command line.
    indent: &'a [i32],
}

/// The lines of `autosuggestion_str` that fit in `room` after
/// `commandline_before_suggestion`, each soft wrapping as it does, the last
/// perhaps cut; and whether it was cut short.
fn fitting_suggestion_lines<'a>(
    room: SuggestionRoom<'_>,
    commandline_before_suggestion: &wstr,
    autosuggestion_str: &'a wstr,
) -> (Vec<&'a wstr>, bool) {
    let SuggestionRoom {
        screen_width,
        mut available_vertical_space,
        left_prompt_width,
        indent,
    } = room;
    let autosuggestion_line_explicit_width: usize = line_at_cursor(
        commandline_before_suggestion,
        commandline_before_suggestion.len(),
    )
    .chars()
    .map(wcwidth_rendered_min_0)
    .sum();
    let indent_width =
        |position: usize| usize::try_from(indent[position]).unwrap_or_default() * INDENT_STEP;

    let mut suggestion_lines = vec![];
    let mut suggestion_start = commandline_before_suggestion.len();
    for (line, autosuggestion_line) in autosuggestion_str
        .as_char_slice()
        .split(|&character| character == '\n')
        .enumerate()
    {
        if available_vertical_space == 0 {
            return (suggestion_lines, true);
        }
        let autosuggestion_line = wstr::from_char_slice(autosuggestion_line);

        // Where the line begins: after the command line's last line, or
        // its own indentation.
        let width = left_prompt_width
            + if line == 0 {
                autosuggestion_line_explicit_width
                    + commandline_before_suggestion
                        .chars()
                        .rposition(|character| character == '\n')
                        .map_or(0, indent_width)
            } else {
                indent_width(suggestion_start - "\n".len())
            };
        available_vertical_space = available_vertical_space.saturating_sub(width / screen_width);
        if available_vertical_space == 0 {
            return (suggestion_lines, true);
        }
        match consumed_lines_or_truncated_suggestion(
            screen_width,
            available_vertical_space,
            width % screen_width,
            autosuggestion_line,
        ) {
            Ok(lines) => {
                available_vertical_space -= lines;
                suggestion_lines.push(autosuggestion_line);
            }
            Err(truncated) => {
                suggestion_lines.push(truncated);
                return (suggestion_lines, true);
            }
        }
        suggestion_start += autosuggestion_line.len() + "\n".len();
    }
    (suggestion_lines, false)
}

/// The lines `autosuggestion_line` takes from `column` on a screen of
/// `screen_width`; or, where that is more than `available_vertical_space`,
/// the part of it that fits.
fn consumed_lines_or_truncated_suggestion(
    screen_width: usize,
    available_vertical_space: usize,
    mut column: usize,
    autosuggestion_line: &wstr,
) -> Result<usize, &wstr> {
    let mut lines = 1;
    for (i, character) in autosuggestion_line.char_indices() {
        let character_width = wcwidth_rendered_min_0(character);
        let new_column = column + character_width;
        if new_column >= screen_width {
            column = 0;
            lines += 1;
        }
        let barely_softwrapped = new_column == screen_width;
        if !barely_softwrapped {
            column += character_width;
        }
        if lines > available_vertical_space {
            return Err(autosuggestion_line.slice_to(i));
        }
    }
    Ok(lines)
}

#[cfg(test)]
mod tests {
    use crate::highlight::{HighlightRole, HighlightSpec};
    use crate::parse_util::compute_indents;
    use crate::prelude::*;
    use crate::screen::layout::{ScreenLayout, compute_layout};
    use crate::tests::prelude::{serial, test_init};

    /// The layout of a drawing at the window's top, the indentation of the
    /// command line after it.
    fn layout_of(
        screen_width: usize,
        (left_prompt, right_prompt): (&str, &str),
        (before, suggestion, after): (&str, &str, &str),
    ) -> (ScreenLayout, Vec<i32>) {
        let full_commandline = WString::from_str(&format!("{before}{suggestion}{after}"));
        let mut colours = vec![HighlightSpec::default(); full_commandline.len()];
        let mut indent = compute_indents(&full_commandline);
        let layout = compute_layout(
            screen_width,
            24,
            Some(0),
            &WString::from_str(left_prompt),
            &WString::from_str(right_prompt),
            &WString::from_str(before),
            &mut colours,
            &mut indent,
            &WString::from_str(suggestion),
        );
        (layout, indent)
    }

    /// Drawings of `left>`, a right prompt, a command line around an
    /// autosuggestion, at a width, and whether the right prompt fits:
    /// fish's own cases.
    const RIGHT_PROMPT_CASES: [(usize, &str, &str, &str, &str, bool); 16] = [
        (80, "<right", "command", " autosuggestion", "", true),
        (30, "<right", "command", " autosuggesTION", "", false),
        (30, "<right", "foo\ncommand", " autosuggestion", "", true),
        (
            30,
            "<right",
            "foo\ncommand",
            " autosuggestion tRUNCATED",
            "",
            true,
        ),
        (
            30,
            "<right",
            "if :\ncommand",
            " autosuggestiON  TRUNCATED",
            "",
            true,
        ),
        (
            30,
            "<right",
            "if :\ncommand",
            " autosuggestiON  TRUNCATED",
            "\nfoo",
            true,
        ),
        (18, "<RIGHT", "command", " autoSUGGESTION", "", false),
        (18, "<RIGHT", "command auto", "s", "", false),
        (18, "<RIGHT", "command auto", "SUGGESTION", "", false),
        (
            18,
            "<RIGHT",
            "command autos",
            "uggestion long soFT WRAP",
            "",
            false,
        ),
        (18, "<right", "if :\ncomm", "and AUTOSUGGESTION", "", true),
        (18, "<right", "if :\ncommand ", "AUTOSUGGESTION", "", true),
        (
            18,
            "<right",
            "if :\ncommand a",
            "utosuggestion sofT WRAP",
            "",
            true,
        ),
        (
            18,
            "<RIGHT",
            "if true\ncomm",
            "and AUTOSUGGESTION",
            "\nfoo",
            true,
        ),
        (
            18,
            "<RIGHT",
            "if true\ncommand ",
            "AUTOSUGGESTION",
            "\nfoo",
            true,
        ),
        (
            18,
            "<RIGHT",
            "if true\ncommand a",
            "utosuggestion sofT WRAP",
            "\nfoo",
            true,
        ),
    ];

    /// Verifies: REQ-SHELL-135. Technique: partition. Oracle: specification.
    #[test]
    fn the_right_prompt_is_shown_only_beside_a_first_line_it_fits() {
        let _serial = serial();
        test_init();
        for (width, right, before, suggestion, after, shown) in RIGHT_PROMPT_CASES {
            let right_shown = if shown { right } else { "" };
            let (layout, _) = layout_of(width, ("left>", right), (before, suggestion, after));
            let expected = ScreenLayout {
                left_prompt: L!("left>").to_owned(),
                left_prompt_lines: 1,
                left_prompt_space: 5,
                right_prompt: WString::from_str(right_shown),
                autosuggestion: WString::from_str(suggestion),
            };
            assert_eq!(layout, expected, "{before:?} {suggestion:?}");
        }
        let (_, indent) = layout_of(
            30,
            ("left>", "<right"),
            ("if :\ncommand", " autosuggestiON  TRUNCATED", "\nfoo"),
        );
        assert_eq!(indent["if :\ncommand autosuggestiON  TRUNCATED\n".len()], 1);
    }

    /// Verifies: REQ-SHELL-135. Technique: boundary. Oracle: specification.
    #[test]
    fn an_autosuggestion_is_cut_where_the_window_ends_with_an_ellipsis() {
        let _serial = serial();
        test_init();
        let cut = |viewport_y, before: &str, suggestion: &str| {
            let commandline = WString::from_str(&format!("{before}{suggestion}"));
            let mut colours = vec![HighlightSpec::new(); before.len()];
            colours.resize(
                commandline.len(),
                HighlightSpec::with_fg(HighlightRole::Autosuggestion),
            );
            let mut indent = vec![0; commandline.len()];
            let layout = compute_layout(
                20,
                24,
                Some(viewport_y),
                L!("> "),
                L!(""),
                &WString::from_str(before),
                &mut colours,
                &mut indent,
                &WString::from_str(suggestion),
            );
            assert_eq!(colours.len(), before.len() + layout.autosuggestion.len());
            assert_eq!(indent.len(), colours.len());
            layout.autosuggestion.to_string()
        };
        assert_eq!(cut(22, "ls", "aaaa\nbbbb\ncccc"), "aaaa\nbbbb\u{2026}");
        assert_eq!(
            cut(23, "ls", "a long autosuggestion that wraps"),
            "a long autosugg\u{2026}"
        );
        assert_eq!(cut(23, "a command line of 30 characters", "x"), "");
        assert_eq!(cut(0, "ls", "aaaa\nbbbb"), "aaaa\nbbbb");
    }
}
