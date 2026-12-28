// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! Text wrapped as Python's `textwrap` wraps it with the settings Jinja2's
//! `wordwrap` gives it: tabs and whitespace kept as they are, whitespace
//! dropped where a line starts or ends, a word too long for a line broken --
//! after a hyphen in it where one allows that -- unless that is turned off.
//!
//! Python cuts the text into chunks with a regular expression; this cuts it
//! into the same chunks by reading it, with Python's own tables of what a
//! word character and a digit are. It reads the text where it lies: a chunk
//! is cut only when the line being laid needs it, and every line is a stretch
//! of the text, never a copy -- whitespace is dropped only at a line's ends,
//! and a chunk broken is broken at its front.

use crate::unicode::{is_decimal, is_space, is_word};

/// `textwrap`'s whitespace, which is ASCII's: what separates words.
fn is_blank(c: char) -> bool {
    matches!(c, '\t' | '\n' | '\u{b}' | '\u{c}' | '\r' | ' ')
}

/// What may stand before a dash between words: `[\w!"'&.,?]`.
fn ends_a_word(c: char) -> bool {
    is_word(c) || matches!(c, '!' | '"' | '\'' | '&' | '.' | ',' | '?')
}

/// A letter, as `textwrap` has it: `\w` and not `\d`.
fn is_letter(c: char) -> bool {
    is_word(c) && !is_decimal(c)
}

/// How `wrap` wraps, as Jinja2 sets Python's `TextWrapper`.
pub(crate) struct Settings {
    /// The most characters a line holds: nought for a width less than one,
    /// which still takes a character a line.
    pub(crate) width: usize,
    /// Whether the width had a fraction, which breaking a word refuses.
    pub(crate) fraction: bool,
    /// Whether a word too long for a line is broken -- `None` where asking
    /// is an error, which it is only once a word is too long.
    pub(crate) break_long_words: Option<bool>,
    /// Whether a hyphenated word is cut into chunks after its hyphens.
    pub(crate) hyphen_chunks: bool,
    /// Whether a long word is broken after a hyphen where one fits --
    /// `None` where asking is an error.
    pub(crate) hyphen_breaks: Option<bool>,
}

/// Why `wrap` stopped: what Python refuses once a word is too long.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Refused {
    /// A word broken at a width with a fraction.
    Fraction,
    /// `break_long_words` asked, which could not be.
    BreakLongWords,
    /// `break_on_hyphens` asked, which could not be.
    BreakOnHyphens,
}

/// A chunk of the text: where it starts and ends, in bytes, how many
/// characters it has, which is what a line's width counts, and where the
/// last of them that is no whitespace of Python's starts, if one is -- so
/// that what is left of a long word, broken line after line, is found blank
/// or not without reading it again.
#[derive(Clone, Copy)]
struct Chunk {
    start: usize,
    end: usize,
    characters: usize,
    solid: Option<usize>,
}

/// Where the last character of `text[start..end]` that is no whitespace of
/// Python's starts, if one does.
fn last_solid(text: &str, start: usize, end: usize) -> Option<usize> {
    text[start..end]
        .char_indices()
        .rev()
        .find(|&(_, c)| !is_space(c))
        .map(|(at, _)| start + at)
}

/// The lines `text` -- one paragraph, with no line break of Python's in it --
/// wraps into, each a stretch of it, one at a time.
pub(crate) fn wrap<'t>(text: &'t str, settings: &'t Settings) -> Lines<'t> {
    Lines {
        text,
        settings,
        next: 0,
        pending: None,
        laid: false,
    }
}

/// The lines a paragraph wraps into ([`wrap`]): each a stretch of the
/// paragraph, or what Python refuses once a word is too long, after which
/// there are none.
pub(crate) struct Lines<'t> {
    text: &'t str,
    settings: &'t Settings,
    /// Where the chunk after the pending one starts.
    next: usize,
    /// The chunk cut but not yet laid on a line -- what is left of it, where
    /// its front was broken off.
    pending: Option<Chunk>,
    /// Whether a line has been laid: whitespace that would start a line is
    /// dropped, but before the first, where it is the text's own.
    laid: bool,
}

impl Lines<'_> {
    /// The next chunk, cut if it is not yet.
    fn peek(&mut self) -> Option<Chunk> {
        if self.pending.is_none() && self.next < self.text.len() {
            let start = self.next;
            let (end, characters) = chunk_end(self.text, start, self.settings.hyphen_chunks);
            self.next = end;
            self.pending = Some(Chunk {
                start,
                end,
                characters,
                solid: last_solid(self.text, start, end),
            });
        }
        self.pending
    }

    /// Breaks `chunk`, too long for any line, where the settings allow it:
    /// as much of it as `room` holds -- up to and with its last hyphen
    /// within that, where there is one with something other than hyphens
    /// before it -- is its front, and the rest is pending. Nothing, where
    /// breaking is off.
    fn long_word(&mut self, chunk: Chunk, room: usize) -> Result<Option<Chunk>, Refused> {
        if !self
            .settings
            .break_long_words
            .ok_or(Refused::BreakLongWords)?
        {
            return Ok(None);
        }
        let hyphens = self.settings.hyphen_breaks.ok_or(Refused::BreakOnHyphens)?;
        // Python slices with the room, which is a whole number only where
        // the width was, or where it was less than one.
        if self.settings.fraction && self.settings.width > 0 {
            return Err(Refused::Fraction);
        }
        let text = &self.text[chunk.start..chunk.end];
        // The room is never more characters than the chunk has.
        let fits = text
            .char_indices()
            .nth(room)
            .map_or(text.len(), |(at, _)| at);
        let mut end = (fits, room);
        if hyphens
            && let Some(hyphen) = text[..fits].rfind('-')
            && text[..hyphen].bytes().any(|byte| byte != b'-')
        {
            end = (hyphen + 1, text[..=hyphen].chars().count());
        }
        let front_end = chunk.start + end.0;
        // The front is no wider than a line, and read again; the rest keeps
        // the chunk's last character that is no whitespace, if it holds it.
        let front = Chunk {
            start: chunk.start,
            end: front_end,
            characters: end.1,
            solid: last_solid(self.text, chunk.start, front_end),
        };
        self.pending = Some(Chunk {
            start: front_end,
            end: chunk.end,
            characters: chunk.characters - end.1,
            solid: chunk.solid.filter(|&at| at >= front_end),
        });
        Ok(Some(front))
    }
}

impl<'t> Iterator for Lines<'t> {
    type Item = Result<&'t str, Refused>;

    fn next(&mut self) -> Option<Result<&'t str, Refused>> {
        let width = self.settings.width;
        loop {
            let first = self.peek()?;
            if self.laid && first.solid.is_none() {
                self.pending = None;
            }
            // The line: where it starts, how many chunks are on it, how
            // wide they are, and the last of them.
            let mut line: Option<(usize, Chunk)> = None;
            let mut chunks = 0_usize;
            let mut used = 0;
            while let Some(next) = self.peek().filter(|next| used + next.characters <= width) {
                used += next.characters;
                chunks += 1;
                line = Some((line.map_or(next.start, |(start, _)| start), next));
                self.pending = None;
            }
            if let Some(next) = self.peek().filter(|next| next.characters > width) {
                // Less than one character wide, a line still takes one.
                let room = if width == 0 { 1 } else { width - used };
                let taken = match self.long_word(next, room) {
                    Ok(taken) => taken,
                    Err(refused) => {
                        self.pending = None;
                        self.next = self.text.len();
                        return Some(Err(refused));
                    }
                };
                match taken {
                    Some(front) => {
                        chunks += 1;
                        line = Some((line.map_or(front.start, |(start, _)| start), front));
                    }
                    None if line.is_none() => {
                        chunks += 1;
                        line = Some((next.start, next));
                        self.pending = None;
                    }
                    None => {}
                }
            }
            let Some((start, last)) = line else {
                continue;
            };
            // Whitespace that would end a line is dropped; a line of any
            // other chunk is laid, if only of what is left of a word broken
            // at its end, which is empty.
            let blank = last.solid.is_none();
            if chunks > 1 || !blank {
                self.laid = true;
                let end = if blank { last.start } else { last.end };
                return Some(Ok(&self.text[start..end]));
            }
        }
    }
}

/// Where the chunk that starts at `start` ends, and how many characters it
/// has: a run of whitespace, or a word -- with `hyphens`, also two dashes or
/// more between words, and a hyphenated word cut after each hyphen that
/// stands between letters.
fn chunk_end(text: &str, start: usize, hyphens: bool) -> (usize, usize) {
    let first = text[start..].chars().next().unwrap_or(' ');
    if is_blank(first) {
        run(text, start, is_blank)
    } else if !hyphens {
        run(text, start, |c| !is_blank(c))
    } else if let Some(end) = dashes(text, start) {
        (end, end - start)
    } else {
        word(text, start)
    }
}

/// Where the run of characters from `start` that `holds` ends, and how many
/// characters it has.
fn run(text: &str, start: usize, holds: impl Fn(char) -> bool) -> (usize, usize) {
    let mut characters = 0;
    let end = text[start..]
        .char_indices()
        .find(|&(_, c)| {
            characters += usize::from(holds(c));
            !holds(c)
        })
        .map_or(text.len(), |(at, _)| start + at);
    (end, characters)
}

/// The character that starts at `at`, if one does.
fn at(text: &str, at: usize) -> Option<char> {
    text.get(at..).and_then(|rest| rest.chars().next())
}

/// Where the character before `at` starts, and the character, if one is.
fn before(text: &str, at: usize) -> Option<(usize, char)> {
    text.get(..at)
        .and_then(|head| head.char_indices().next_back())
}

/// Where a dash between words that starts at `at` ends -- two hyphens or
/// more, after what may end a word and before a word character -- if one
/// does. The hyphens are a byte each, and counted only after what may end a
/// word: inside a run of them, which a word is read through a character at
/// a time, nothing is counted again.
fn dashes(text: &str, at: usize) -> Option<usize> {
    if !before(text, at).is_some_and(|(_, c)| ends_a_word(c)) {
        return None;
    }
    let end = at + text[at..].bytes().take_while(|&byte| byte == b'-').count();
    (end - at >= 2 && self::at(text, end).is_some_and(is_word)).then_some(end)
}

/// Where the word that starts at `start` ends, and how many characters it
/// has: at the first place, after a character of it, where a hyphen between
/// letters follows -- with that hyphen -- or whitespace or the end, or a
/// dash between words.
fn word(text: &str, start: usize) -> (usize, usize) {
    let letter = |c: Option<char>| c.is_some_and(is_letter);
    let mut end = start + text[start..].chars().next().map_or(0, char::len_utf8);
    let mut characters = 1;
    loop {
        let here = at(text, end);
        if here == Some('-') {
            // Two letters before it, or a letter, a hyphen and a letter;
            // and after it a letter, perhaps a hyphen, and a letter.
            let back = |count: usize| {
                let mut place = end;
                let mut found = None;
                for _ in 0..count {
                    found = before(text, place);
                    place = found.map_or(0, |(at, _)| at);
                }
                found.map(|(_, c)| c)
            };
            let after = |count: usize| text[end..].chars().nth(count);
            let before_it = (letter(back(2)) && letter(back(1)))
                || (letter(back(3)) && back(2) == Some('-') && letter(back(1)));
            let after_it = letter(after(1))
                && (letter(after(2)) || (after(2) == Some('-') && letter(after(3))));
            if before_it && after_it {
                return (end + 1, characters + 1);
            }
        }
        match here {
            None => return (end, characters),
            Some(c) if is_blank(c) => return (end, characters),
            Some(c) => {
                if dashes(text, end).is_some() {
                    return (end, characters);
                }
                end += c.len_utf8();
                characters += 1;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Refused, Settings, wrap};

    fn wrapped_with(text: &str, width: usize, break_long_words: bool) -> Vec<String> {
        let settings = Settings {
            width,
            fraction: false,
            break_long_words: Some(break_long_words),
            hyphen_chunks: true,
            hyphen_breaks: Some(true),
        };
        wrap(text, &settings)
            .map(|line| line.map(str::to_owned))
            .collect::<Result<_, _>>()
            .expect("wrapped")
    }

    fn wrapped(text: &str, width: usize) -> Vec<String> {
        wrapped_with(text, width, true)
    }

    #[test]
    fn words_are_wrapped_as_python_wraps_them() {
        assert_eq!(wrapped("foo bar baz", 7), ["foo bar", "baz"]);
        assert_eq!(wrapped("  foo  bar  ", 4), ["foo", "bar"]);
        assert_eq!(
            wrapped("Hello-world wide-open", 8),
            ["Hello-", "world", "wide-", "open"]
        );
        assert_eq!(wrapped("foo--bar", 5), ["foo--", "bar"]);
        assert_eq!(wrapped("abcdefghij", 4), ["abcd", "efgh", "ij"]);
        assert_eq!(wrapped("ab-cdefgh", 4), ["ab-c", "defg", "h"]);
        assert_eq!(wrapped("a1-bb", 4), ["a1-", "bb"]);
        assert_eq!(wrapped("", 4), Vec::<String>::new());
        assert_eq!(wrapped("   ", 4), Vec::<String>::new());
    }

    #[test]
    fn runs_of_hyphens_and_of_spaces_past_ascii_wrap_as_python_wraps_them() {
        // Python's `textwrap.TextWrapper` with Jinja2's settings: a run of
        // hyphens read once, however long; U+3000 is whitespace to
        // `str.strip` but not between words to `textwrap`.
        assert_eq!(
            wrapped(&format!("a {} b", "-".repeat(7)), 2),
            ["a ", "--", "--", "--", "-", "b"]
        );
        assert_eq!(
            wrapped(&format!("ab{}cd", "-".repeat(9)), 3),
            ["ab-", "---", "---", "--", "cd"]
        );
        assert_eq!(wrapped(&"-".repeat(8), 3), ["---", "---", "--"]);
        assert_eq!(
            wrapped("x\u{3000}\u{3000}\u{3000}\u{3000}x", 2),
            ["x\u{3000}", "\u{3000}x"]
        );
    }

    #[test]
    fn a_line_left_with_nothing_but_an_empty_chunk_is_laid_as_python_lays_it() {
        // Jinja2's `wordwrap(0.5)`: a width under one takes a character a
        // line, and what is left of a word broken at its end is an empty
        // chunk, which Python lays as an empty line before a space.
        let settings = Settings {
            width: 0,
            fraction: true,
            break_long_words: Some(true),
            hyphen_chunks: true,
            hyphen_breaks: Some(true),
        };
        let lines = |text: &str| {
            wrap(text, &settings)
                .map(|line| line.map(str::to_owned))
                .collect::<Result<Vec<_>, _>>()
                .expect("wrapped")
        };
        assert_eq!(lines("\u{a0} b"), ["", "b"]);
        assert_eq!(lines("\u{a0}\u{a0} b"), ["", "b"]);
        assert_eq!(lines("\u{3000} b"), ["", "b"]);
        assert_eq!(lines("a \u{a0} b"), ["a", "b"]);
        assert_eq!(lines("ab"), ["a", "b"]);
    }

    #[test]
    fn a_long_word_is_kept_whole_where_breaking_is_off() {
        assert_eq!(
            wrapped_with("a abcdefgh b", 4, false),
            ["a", "abcdefgh", "b"]
        );
    }

    #[test]
    fn breaking_a_word_asks_what_python_asks_only_then() {
        let settings = |fraction, break_long_words| Settings {
            width: 2,
            fraction,
            break_long_words,
            hyphen_chunks: true,
            hyphen_breaks: Some(true),
        };
        let lines = |text: &str, settings: &Settings| {
            wrap(text, settings)
                .map(|line| line.map(str::to_owned))
                .collect::<Result<Vec<_>, _>>()
        };
        assert!(lines("ab c", &settings(true, None)).is_ok());
        assert_eq!(
            lines("abc", &settings(false, None)),
            Err(Refused::BreakLongWords)
        );
        assert_eq!(
            lines("abc", &settings(true, Some(true))),
            Err(Refused::Fraction)
        );
        assert_eq!(
            lines("abc", &settings(true, Some(false))),
            Ok(vec!["abc".to_owned()])
        );
    }
}
