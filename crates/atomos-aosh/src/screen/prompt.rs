// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/screen.rs`; moved out of the screen, its
//! out-parameters returned, a tmux passthrough recognised and its names by
//! atomos's rules.
//!
//! The measure of a prompt: its lines, the width of each with escape
//! sequences counted as none and tabs going to the next stop, and a line too
//! wide cut from its start behind an ellipsis. The escape sequences found
//! and the latest prompts' layouts are kept, as a prompt is measured at
//! every drawing. A module of its own beside the screen because the
//! `string` builtin measures escape sequences the same way.

use std::collections::VecDeque;
use std::sync::Mutex;

use atomos_aosh_wcstringutil::{fish_wcwidth_visible, string_prefixes_string};
use atomos_aosh_widestring::ELLIPSIS_CHAR;

use crate::prelude::*;

/// The layout of a prompt.
#[derive(Debug, Clone, PartialEq, Default)]
pub(super) struct PromptLayout {
    /// The offset each line of the cut prompt begins at.
    pub(super) line_starts: Vec<usize>,
    /// The width of the last line.
    pub(super) last_line_width: usize,
}

/// A prompt's layout, kept.
#[derive(Debug)]
struct PromptCacheEntry {
    /// The prompt.
    text: WString,
    /// The width it was cut to.
    max_line_width: usize,
    /// The prompt cut.
    trunc_text: WString,
    /// The layout.
    layout: PromptLayout,
}

/// The escape sequences found in prompts and like texts, and the layouts of
/// the last prompts, kept to be measured fast.
#[derive(Debug, Default)]
pub(super) struct LayoutCache {
    /// The escape sequences found, sorted.
    esc_cache: Vec<WString>,
    /// The latest prompts' layouts, the last used first.
    prompt_cache: VecDeque<PromptCacheEntry>,
}

/// The escape sequences and layouts of the prompts the screen drew.
pub(super) static LAYOUT_CACHE_SHARED: Mutex<LayoutCache> = Mutex::new(LayoutCache::new());

impl LayoutCache {
    /// The number of prompt layouts kept.
    const PROMPT_CACHE_MAX_SIZE: usize = 12;

    /// An empty cache.
    const fn new() -> Self {
        Self {
            esc_cache: Vec::new(),
            prompt_cache: VecDeque::new(),
        }
    }

    /// Keeps the escape sequence `sequence`, in its sorted place, where it is
    /// not kept yet.
    fn add_escape_code(&mut self, sequence: WString) {
        if let Err(position) = self.esc_cache.binary_search(&sequence) {
            self.esc_cache.insert(position, sequence);
        }
    }

    /// The length of the escape sequence `code` begins with, keeping it;
    /// none where it begins with none.
    fn escape_code_length(&mut self, code: &wstr) -> usize {
        if code.char_at(0) != '\x1B' {
            return 0;
        }
        let kept = self.find_escape_code(code);
        if kept != 0 {
            return kept;
        }
        escape_code_length(code).map_or(0, |length| {
            self.add_escape_code(code[..length].to_owned());
            length
        })
    }

    /// The length of the kept escape sequence `entry` begins with, none
    /// where there is none. Escape sequences are taken to be prefix-free:
    /// the only candidate is the one sorted right before `entry`.
    fn find_escape_code(&self, entry: &wstr) -> usize {
        match self
            .esc_cache
            .binary_search_by(|sequence| sequence[..].cmp(entry))
        {
            Ok(_) => entry.len(),
            Err(0) => 0,
            Err(position) => {
                let candidate = &self.esc_cache[position - 1];
                if string_prefixes_string(candidate, entry) {
                    candidate.len()
                } else {
                    0
                }
            }
        }
    }

    /// The layout of `prompt_str`, each line cut to `max_line_width`; the
    /// prompt cut goes to `out_trunc_prompt`.
    pub(super) fn calc_prompt_layout(
        &mut self,
        prompt_str: &wstr,
        out_trunc_prompt: Option<&mut WString>,
        max_line_width: usize,
    ) -> PromptLayout {
        if let Some(entry) = self.find_prompt_layout(prompt_str, max_line_width) {
            if let Some(prompt) = out_trunc_prompt {
                prompt.clone_from(&entry.trunc_text);
            }
            return entry.layout.clone();
        }

        let mut layout = PromptLayout {
            line_starts: vec![0],
            last_line_width: 0,
        };
        let mut trunc_prompt = WString::new();

        let mut run_start = 0;
        while run_start < prompt_str.len() {
            let (mut line_width, run_end) = measure_run_from(prompt_str, run_start, self);
            if line_width <= max_line_width {
                trunc_prompt.extend(prompt_str[run_start..run_end].chars());
            } else {
                let mut run_storage = prompt_str[run_start..run_end].to_owned();
                line_width = truncate_run(&mut run_storage, max_line_width, line_width, self);
                trunc_prompt.extend(run_storage.chars());
            }
            layout.last_line_width = line_width;

            let end_character = prompt_str.char_at(run_end);
            if end_character == '\0' {
                break;
            }
            if end_character == '\n' || end_character == '\x0C' {
                layout.line_starts.push(trunc_prompt.len() + 1);
                // A prompt ending in a newline has an empty last line.
                if run_end == prompt_str.len() - 1 {
                    layout.last_line_width = 0;
                }
            }
            trunc_prompt.push(end_character);
            run_start = run_end + 1;
        }
        if let Some(prompt) = out_trunc_prompt {
            prompt.clone_from(&trunc_prompt);
        }
        self.add_prompt_layout(PromptCacheEntry {
            text: prompt_str.to_owned(),
            max_line_width,
            trunc_text: trunc_prompt,
            layout: layout.clone(),
        });
        layout
    }

    /// Keeps `entry` first, dropping the least recently used beyond the
    /// number kept.
    fn add_prompt_layout(&mut self, entry: PromptCacheEntry) {
        self.prompt_cache.push_front(entry);
        if self.prompt_cache.len() > Self::PROMPT_CACHE_MAX_SIZE {
            self.prompt_cache.pop_back();
        }
    }

    /// The kept layout of `input` cut to `max_line_width`, moved first.
    fn find_prompt_layout(
        &mut self,
        input: &wstr,
        max_line_width: usize,
    ) -> Option<&PromptCacheEntry> {
        let position = self
            .prompt_cache
            .iter()
            .position(|entry| entry.text == input && entry.max_line_width == max_line_width)?;
        let entry = self.prompt_cache.remove(position)?;
        self.prompt_cache.push_front(entry);
        self.prompt_cache.front()
    }
}

/// The length of the escape sequence `code` begins with: a screen or tmux
/// name, an OSC, a three-byte or CSI sequence, or a two-byte one; none
/// where `code` does not begin with ESC or with a sequence of these.
pub(crate) fn escape_code_length(code: &wstr) -> Option<usize> {
    if code.char_at(0) != '\x1B' {
        return None;
    }

    is_screen_name_escape_seq(code)
        .or_else(|| is_osc_escape_seq(code))
        .or_else(|| is_three_byte_escape_seq(code))
        .or_else(|| is_csi_style_escape_seq(code))
        .or_else(|| is_two_byte_escape_seq(code))
}

/// The column of the next tab stop after `current_line_width`, the stops
/// every 8 columns.
fn next_tab_stop(current_line_width: usize) -> usize {
    const TAB_WIDTH: usize = 8;
    ((current_line_width / TAB_WIDTH) + 1) * TAB_WIDTH
}

/// The length of a screen name sequence, `ESC k ... ESC \`, or a tmux
/// passthrough, `ESC P tmux; ... ESC \` with each ESC of its payload
/// doubled, that `code` begins with; `ESC k` alone where no end follows.
fn is_screen_name_escape_seq(code: &wstr) -> Option<usize> {
    let tmux_seq = L!("Ptmux;");
    let mut is_tmux = false;
    if code.char_at(1) != 'k' {
        if code[1..].starts_with(tmux_seq) {
            is_tmux = true;
        } else {
            return None;
        }
    }
    let screen_name_end_sentinel = L!("\x1B\\");
    let mut offset = 2;
    loop {
        let Some(position) = code[offset..].find(screen_name_end_sentinel) else {
            // `ESC k` alone is the sequence; for tmux, too, nothing better
            // is known.
            return Some(2);
        };
        let screen_name_end = offset + position;
        // In a tmux payload each ESC is doubled: an ESC preceded by an odd
        // number of ESCs is not the end. The ESCs counted stop at `P`, so
        // never reach the sequence's own first ESC.
        if is_tmux {
            let esc_count = code.as_char_slice()[..screen_name_end]
                .iter()
                .rev()
                .take_while(|&&character| character == '\x1B')
                .count();
            if esc_count % 2 == 1 {
                offset = screen_name_end + 1;
                continue;
            }
        }
        return Some(screen_name_end + screen_name_end_sentinel.len());
    }
}

/// The length of an Operating System Command (OSC) sequence that `code`
/// begins with: ESC ], ended by BEL or by ESC \
/// (<https://invisible-island.net/xterm/ctlseqs/ctlseqs.html>,
/// <https://iterm2.com/documentation-escape-codes.html>).
fn is_osc_escape_seq(code: &wstr) -> Option<usize> {
    if code.char_at(1) == ']' {
        let code = code.as_char_slice();
        // Past ESC ].
        for cursor in 2..code.len() {
            if code[cursor] == '\x07' || (code[cursor] == '\\' && code[cursor - 1] == '\x1B') {
                return Some(cursor + 1);
            }
        }
    }
    None
}

/// The length of a VT100 three-byte sequence that `code` begins with: CSI
/// followed by a character of `@` to `_`.
fn is_three_byte_escape_seq(code: &wstr) -> Option<usize> {
    (code.char_at(1) == '[' && ('@'..='_').contains(&code.char_at(2))).then_some(3)
}

/// The length of a VT100 two-byte sequence that `code` begins with: ESC
/// followed by a character of `@` to `_`.
fn is_two_byte_escape_seq(code: &wstr) -> Option<usize> {
    ('@'..='_').contains(&code.char_at(1)).then_some(2)
}

/// The length of a VT100 CSI sequence that `code` begins with: ESC [, ASCII
/// characters outside `@` to `~`, and one inside, colour sequences
/// included; up to a character that is not ASCII, or the end.
fn is_csi_style_escape_seq(code: &wstr) -> Option<usize> {
    if code.char_at(1) != '[' {
        return None;
    }

    // Past ESC [.
    let mut cursor = 2;
    while cursor < code.len() {
        let character = code.as_char_slice()[cursor];
        if !character.is_ascii() {
            break;
        }
        cursor += 1;
        if ('@'..'~').contains(&character) {
            break;
        }
    }
    Some(cursor)
}

/// Whether `character` ends a run of a prompt that is measured.
fn is_run_terminator(character: char) -> bool {
    matches!(character, '\0' | '\n' | '\r' | '\x0C')
}

/// The width of the run of `input` from `start`, and where it ends: at a
/// run terminator, NUL at the latest. An escape sequence counts no width
/// and may hold a terminator; a tab goes to the next stop; a control
/// character takes a column back.
fn measure_run_from(input: &wstr, start: usize, cache: &mut LayoutCache) -> (usize, usize) {
    let mut width = 0;
    let mut index = start;
    while !is_run_terminator(input.char_at(index)) {
        let character = input.char_at(index);
        if character == '\x1B' {
            // One less: the loop goes on by one.
            let length = cache.escape_code_length(&input[index..]);
            index += length.saturating_sub(1);
        } else if character == '\t' {
            width = next_tab_stop(width);
        } else if let Ok(character_width) = usize::try_from(fish_wcwidth_visible(character)) {
            width += character_width;
        } else {
            width = width.saturating_sub(1);
        }
        index += 1;
    }
    (width, index)
}

/// Cuts the prompt run `run`, `width` wide -- wider than `desired_width`,
/// as the one caller asks -- to `desired_width` or less from its start,
/// behind an ellipsis, keeping its escape sequences; returns the width left.
fn truncate_run(
    run: &mut WString,
    desired_width: usize,
    width: usize,
    cache: &mut LayoutCache,
) -> usize {
    let mut current_width = width;

    // The ellipsis, one wide, goes first and stays.
    run.insert(0, ELLIPSIS_CHAR);
    current_width += 1;

    // Characters are taken from after the ellipsis.
    let mut index = 1;
    while current_width > desired_width && index < run.len() {
        let character = run.as_char_slice()[index];
        if character == '\x1B' {
            let length = cache.escape_code_length(&run[index..]);
            index += length.max(1);
        } else if character == '\t' {
            // A tab's width depends on what is before it: it goes, and the
            // run is measured again.
            run.remove(index);
            current_width = measure_run_from(run, 0, cache).0;
            index = 0;
        } else {
            // A backspace gives back no width here, as in fish.
            let character_width = usize::try_from(fish_wcwidth_visible(character)).unwrap_or(0);
            current_width -= current_width.min(character_width);
            run.remove(index);
        }
    }
    current_width
}

#[cfg(test)]
mod tests {
    use atomos_aosh_wcstringutil::join_strings;
    use atomos_aosh_widestring::ELLIPSIS_CHAR;

    use crate::prelude::*;
    use crate::screen::prompt::{
        LayoutCache, PromptCacheEntry, PromptLayout, escape_code_length, measure_run_from,
    };

    /// The layout of lines beginning at `line_starts`, the last
    /// `last_line_width` wide.
    fn prompt_layout(line_starts: &[usize], last_line_width: usize) -> PromptLayout {
        PromptLayout {
            line_starts: line_starts.to_vec(),
            last_line_width,
        }
    }

    /// Verifies: REQ-SHELL-133. Technique: partition. Oracle: specification.
    #[test]
    fn each_kind_of_escape_sequence_is_measured_to_its_end() {
        let length = |code: &str| escape_code_length(&WString::from_str(code));
        assert_eq!(length(""), None);
        assert_eq!(length("abcd"), None);
        assert_eq!(length("\x1B[2J"), Some(4));
        assert_eq!(length("\x1B[38;5;123mABC"), Some("\x1B[38;5;123m".len()));
        assert_eq!(length("\x1B[12"), Some(4));
        assert_eq!(length("\x1B[1\u{e9}"), Some(3));
        assert_eq!(length("\x1B@"), Some(2));
        assert_eq!(length("\x1B1"), None);
        assert_eq!(length("\x1Bkname\x1B\\rest"), Some(8));
        assert_eq!(length("\x1Bk"), Some(2));
        assert_eq!(length("\x1BPtmux;\x1B\x1B]0;t\x07\x1B\\rest"), Some(16));
        assert_eq!(length("\x1BPtmux;\x1B\x1B\\\x1B\\rest"), Some(12));
        assert_eq!(length("\x1BPtmux;abc"), Some(2));
        assert_eq!(length("\x1B]abc"), Some(2));
        // iTerm2's sequences.
        assert_eq!(
            length("\x1B]50;CurrentDir=test/foo\x1b\\NOT_PART_OF_SEQUENCE"),
            Some(26)
        );
        assert_eq!(
            length("\x1B]50;SetMark\x1b\\NOT_PART_OF_SEQUENCE"),
            Some(14)
        );
        assert_eq!(
            length("\x1B]6;1;bg;red;brightness;255\x1b\\NOT_PART_OF_SEQUENCE"),
            Some(29)
        );
        assert_eq!(length("\x1B]Pg4040ff\x1B\\NOT_PART_OF_SEQUENCE"), Some(12));
        assert_eq!(length("\x1B]blahblahblah\x1B\\"), Some(16));
        assert_eq!(length("\x1B]blahblahblah\x07"), Some(15));

        let mut cache = LayoutCache::new();
        assert_eq!(cache.escape_code_length(L!("")), 0);
        assert_eq!(cache.escape_code_length(L!("abcd")), 0);
        assert_eq!(cache.escape_code_length(L!("\x1B1")), 0);
        assert_eq!(cache.escape_code_length(L!("\x1B[2Jx")), 4);
        assert_eq!(cache.escape_code_length(L!("\x1B[2Jy")), 4);
        assert_eq!(cache.esc_cache.len(), 1);
    }

    /// Verifies: REQ-SHELL-133. Technique: state-transition. Oracle: specification.
    #[test]
    fn the_layout_cache_keeps_sequences_and_the_latest_prompts() {
        let mut seqs = LayoutCache::new();

        assert_eq!(seqs.find_escape_code(L!("abc")), 0);
        seqs.add_escape_code(L!("abc").to_owned());
        seqs.add_escape_code(L!("abc").to_owned());
        assert_eq!(seqs.esc_cache.len(), 1);
        assert_eq!(seqs.find_escape_code(L!("abc")), 3);
        assert_eq!(seqs.find_escape_code(L!("abcd")), 3);
        assert_eq!(seqs.find_escape_code(L!("abcde")), 3);
        assert_eq!(seqs.find_escape_code(L!("xabcde")), 0);
        seqs.add_escape_code(L!("ac").to_owned());
        assert_eq!(seqs.find_escape_code(L!("abcd")), 3);
        assert_eq!(seqs.find_escape_code(L!("acbd")), 2);
        seqs.add_escape_code(L!("wxyz").to_owned());
        assert_eq!(seqs.find_escape_code(L!("abc")), 3);
        assert_eq!(seqs.find_escape_code(L!("abcd")), 3);
        assert_eq!(seqs.find_escape_code(L!("wxyz123")), 4);
        assert_eq!(seqs.find_escape_code(L!("qwxyz123")), 0);
        assert_eq!(seqs.esc_cache.len(), 3);

        let huge = usize::MAX;
        for i in 0..LayoutCache::PROMPT_CACHE_MAX_SIZE {
            let input = i.to_wstring();
            assert!(seqs.find_prompt_layout(&input, huge).is_none());
            seqs.add_prompt_layout(PromptCacheEntry {
                text: input.clone(),
                max_line_width: huge,
                trunc_text: input.clone(),
                layout: PromptLayout {
                    line_starts: vec![],
                    last_line_width: i,
                },
            });
            let found = seqs
                .find_prompt_layout(&input, huge)
                .map(|entry| entry.layout.last_line_width);
            assert_eq!(found, Some(i));
        }

        let expected_evictee = 3;
        for i in 0..LayoutCache::PROMPT_CACHE_MAX_SIZE {
            if i != expected_evictee {
                let found = seqs
                    .find_prompt_layout(&i.to_wstring(), huge)
                    .map(|entry| entry.layout.last_line_width);
                assert_eq!(found, Some(i));
            }
        }

        seqs.add_prompt_layout(PromptCacheEntry {
            text: "whatever".into(),
            max_line_width: huge,
            trunc_text: "whatever".into(),
            layout: PromptLayout {
                line_starts: vec![],
                last_line_width: 100,
            },
        });
        assert!(
            seqs.find_prompt_layout(&expected_evictee.to_wstring(), huge)
                .is_none()
        );
        let found = seqs
            .find_prompt_layout(L!("whatever"), huge)
            .map(|entry| entry.layout.last_line_width);
        assert_eq!(found, Some(100));
    }

    /// Verifies: REQ-SHELL-133. Technique: boundary. Oracle: specification.
    #[test]
    fn a_prompt_is_cut_to_the_width_behind_an_ellipsis_keeping_its_sequences() {
        let mut cache = LayoutCache::new();
        let mut trunc = WString::new();
        let ellipsis = || WString::from_chars([ELLIPSIS_CHAR]);

        // Nothing cut, and the same layout kept.
        for _ in 0..2 {
            let found = cache.calc_prompt_layout(L!("abcd"), Some(&mut trunc), usize::MAX);
            assert_eq!(found, prompt_layout(&[0], 4));
            assert_eq!(trunc, L!("abcd"));
        }

        let lines = L!("abcdefghijklmnop\nuvwxyz\nABCDEFGHIJKLMNOP\nxyz");
        assert_eq!(
            cache.calc_prompt_layout(lines, Some(&mut trunc), 80),
            prompt_layout(&[0, 17, 24, 41], 3)
        );
        assert_eq!(
            cache.calc_prompt_layout(L!("abcdefghijklmnop"), Some(&mut trunc), 8),
            prompt_layout(&[0], 8)
        );
        assert_eq!(trunc, ellipsis() + L!("jklmnop"));
        assert_eq!(
            cache.calc_prompt_layout(lines, Some(&mut trunc), 8),
            prompt_layout(&[0, 9, 16, 25], 3)
        );
        assert_eq!(
            trunc,
            join_strings(
                &[
                    ellipsis() + L!("jklmnop"),
                    L!("uvwxyz").to_owned(),
                    ellipsis() + L!("JKLMNOP"),
                    L!("xyz").to_owned(),
                ],
                '\n',
            ),
        );

        // Escape sequences are kept, and newlines in them do not count.
        assert_eq!(
            cache.calc_prompt_layout(
                L!("\x1B]50;CurrentDir=test/foo\x1b\\NOT_PART_OF_SEQUENCE"),
                Some(&mut trunc),
                4
            ),
            prompt_layout(&[0], 4)
        );
        assert_eq!(
            trunc,
            ellipsis() + L!("\x1B]50;CurrentDir=test/foo\x1b\\NCE")
        );
        assert_eq!(
            cache.calc_prompt_layout(
                L!("\x1B]50;CurrentDir=\ntest/foo\x1b\\NOT_PART_OF_SEQUENCE"),
                Some(&mut trunc),
                4
            ),
            prompt_layout(&[0], 4)
        );
        assert_eq!(
            trunc,
            ellipsis() + L!("\x1B]50;CurrentDir=\ntest/foo\x1b\\NCE")
        );

        // Down to the ellipsis alone, if it must.
        assert_eq!(
            cache.calc_prompt_layout(L!("Yay"), Some(&mut trunc), 1),
            prompt_layout(&[0], 1)
        );
        assert_eq!(trunc, ellipsis());

        // A tab goes, and the rest is measured again.
        assert_eq!(
            cache.calc_prompt_layout(L!("a\tbcdefgh"), Some(&mut trunc), 8),
            prompt_layout(&[0], 8)
        );
        assert_eq!(trunc, ellipsis() + L!("bcdefgh"));
    }

    /// Verifies: REQ-SHELL-133. Technique: partition. Oracle: specification.
    #[test]
    fn a_prompt_is_measured_by_lines_tab_stops_and_zero_width_sequences() {
        let mut cache = LayoutCache::new();
        let measured = |text: &str, cache: &mut LayoutCache| {
            measure_run_from(&WString::from_str(text), 0, cache)
        };
        assert_eq!(measured("a\tb", &mut cache), (9, 3));
        assert_eq!(measured("abcdefgh\tb", &mut cache), (17, 10));
        assert_eq!(measured("ab\x08c", &mut cache), (2, 4));
        assert_eq!(measured("\x08", &mut cache), (0, 1));
        assert_eq!(measured("\x1b[1mab\x1b[m\nc", &mut cache), (2, 9));

        let layout = |text: &str, cache: &mut LayoutCache| {
            cache.calc_prompt_layout(&WString::from_str(text), None, usize::MAX)
        };
        assert_eq!(layout("> \n", &mut cache), prompt_layout(&[0, 3], 0));
        assert_eq!(layout("a\x0Cbc", &mut cache), prompt_layout(&[0, 2], 2));
        assert_eq!(layout("ab\rc", &mut cache), prompt_layout(&[0], 1));
        assert_eq!(layout("", &mut cache), prompt_layout(&[0], 0));
    }
}
