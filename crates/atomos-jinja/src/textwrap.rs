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
//! word character and a digit are.

use std::ops::Range;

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

/// The lines `text` -- one paragraph, with no line break of Python's in it --
/// wraps into.
///
/// # Errors
///
/// Where a word is too long for a line and breaking it asks what cannot
/// be answered.
pub(crate) fn wrap(text: &[char], settings: &Settings) -> Result<Vec<String>, Refused> {
    let width = settings.width;
    let mut chunks = chunks(text, settings.hyphen_chunks);
    chunks.reverse();
    let blank = |chunk: &Range<usize>| text[chunk.clone()].iter().all(|&c| is_space(c));
    let mut lines = Vec::new();
    while !chunks.is_empty() {
        let mut line: Vec<Range<usize>> = Vec::new();
        let mut used = 0;
        // Whitespace that would start a line is dropped, but before the
        // first line, where it is the text's own.
        if !lines.is_empty() && chunks.last().is_some_and(blank) {
            chunks.pop();
        }
        while let Some(next) = chunks.pop_if(|next| used + next.len() <= width) {
            used += next.len();
            line.push(next);
        }
        if chunks.last().is_some_and(|next| next.len() > width) {
            // Less than one character wide, a line still takes one.
            let room = if width == 0 { 1 } else { width - used };
            if !(long_word(text, &mut chunks, &mut line, room, settings)?) && line.is_empty() {
                line.extend(chunks.pop());
            }
        }
        if line.last().is_some_and(blank) {
            line.pop();
        }
        if !line.is_empty() {
            lines.push(line.into_iter().flat_map(|chunk| &text[chunk]).collect());
        }
    }
    Ok(lines)
}

/// Breaks the next chunk of `reversed`, too long for any line, where the
/// settings allow it: as much of it as `room` holds goes on `line` -- up to
/// and with its last hyphen within that, where there is one with something
/// other than hyphens before it. Whether it broke the chunk.
fn long_word(
    text: &[char],
    reversed: &mut [Range<usize>],
    line: &mut Vec<Range<usize>>,
    room: usize,
    settings: &Settings,
) -> Result<bool, Refused> {
    if !settings.break_long_words.ok_or(Refused::BreakLongWords)? {
        return Ok(false);
    }
    let hyphens = settings.hyphen_breaks.ok_or(Refused::BreakOnHyphens)?;
    // Python slices with the room, which is a whole number only where the
    // width was, or where it was less than one.
    if settings.fraction && settings.width > 0 {
        return Err(Refused::Fraction);
    }
    let Some(chunk) = reversed.last_mut() else {
        return Ok(false);
    };
    let mut end = room;
    if hyphens {
        let fits = &text[chunk.start..chunk.start + room];
        if let Some(hyphen) = fits.iter().rposition(|&c| c == '-')
            && fits[..hyphen].iter().any(|&c| c != '-')
        {
            end = hyphen + 1;
        }
    }
    line.push(chunk.start..chunk.start + end);
    chunk.start += end;
    Ok(true)
}

/// `text` cut into the chunks Python's `textwrap` cuts it into: runs of
/// whitespace, and words -- with `hyphens`, also two dashes or more between
/// words, and a hyphenated word cut after each hyphen that stands between
/// letters.
fn chunks(text: &[char], hyphens: bool) -> Vec<Range<usize>> {
    let mut chunks = Vec::new();
    let mut start = 0;
    while start < text.len() {
        let end = if is_blank(text[start]) {
            run(text, start, is_blank)
        } else if !hyphens {
            run(text, start, |c| !is_blank(c))
        } else if let Some(end) = dashes(text, start) {
            end
        } else {
            word(text, start)
        };
        chunks.push(start..end);
        start = end;
    }
    chunks
}

/// Where the run of characters from `start` that `holds` ends.
fn run(text: &[char], start: usize, holds: impl Fn(char) -> bool) -> usize {
    start + text[start..].iter().take_while(|&&c| holds(c)).count()
}

/// Where a dash between words that starts at `at` ends -- two hyphens or
/// more, after what may end a word and before a word character -- if one
/// does.
fn dashes(text: &[char], at: usize) -> Option<usize> {
    let end = run(text, at, |c| c == '-');
    (end - at >= 2
        && at > 0
        && ends_a_word(text[at - 1])
        && text.get(end).is_some_and(|&c| is_word(c)))
    .then_some(end)
}

/// Where the word that starts at `start` ends: at the first place, after a
/// character of it, where a hyphen between letters follows -- with that
/// hyphen -- or whitespace or the end, or a dash between words.
fn word(text: &[char], start: usize) -> usize {
    let letter = |at: usize| text.get(at).is_some_and(|&c| is_letter(c));
    let mut end = start + 1;
    loop {
        if text.get(end) == Some(&'-') {
            // Two letters before it, or a letter, a hyphen and a letter;
            // and after it a letter, perhaps a hyphen, and a letter.
            let before = (end >= 2 && letter(end - 2) && letter(end - 1))
                || (end >= 3 && letter(end - 3) && text[end - 2] == '-' && letter(end - 1));
            let after = letter(end + 1)
                && (letter(end + 2) || (text.get(end + 2) == Some(&'-') && letter(end + 3)));
            if before && after {
                return end + 1;
            }
        }
        match text.get(end) {
            None => return end,
            Some(&c) if is_blank(c) => return end,
            _ => {}
        }
        if ends_a_word(text[end - 1]) && dashes(text, end).is_some() {
            return end;
        }
        end += 1;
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
        wrap(&text.chars().collect::<Vec<_>>(), &settings).expect("wrapped")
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
        let short: Vec<char> = "ab c".chars().collect();
        let long: Vec<char> = "abc".chars().collect();
        assert!(wrap(&short, &settings(true, None)).is_ok());
        assert_eq!(
            wrap(&long, &settings(false, None)),
            Err(Refused::BreakLongWords)
        );
        assert_eq!(
            wrap(&long, &settings(true, Some(true))),
            Err(Refused::Fraction)
        );
        assert_eq!(
            wrap(&long, &settings(true, Some(false))),
            Ok(vec!["abc".to_owned()])
        );
    }
}
