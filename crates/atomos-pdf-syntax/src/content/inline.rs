// SPDX-License-Identifier: Apache-2.0
//
// From hayro-syntax's `content` (`image_end`, `follows_content`) at
// upstream commit abc33a272 by Laurenz Stampfl and the hayro authors,
// under Apache-2.0 OR MIT (ATTRIBUTION.md); the reading of what follows
// an `EI` by the syntax's own token rules, every index checked, is
// atomos's own.

//! Where an inline image's data ends (ISO 32000-2 section 8.9.7).
//!
//! The data of an inline image runs from the white space after `ID` to
//! `EI`, but nothing keeps `EI` out of the data: a binary image may hold
//! it anywhere. So the end is taken as the first `EI`, white space before
//! it (or the data's start) and after it (or the stream's end), that what
//! follows reads as content -- operands and operators -- within
//! [`WINDOW`] bytes; where none does, the first such `EI` after white
//! space, else the first at all.
//!
//! An image's search reads its data to the end it finds. One whose search
//! found no `EI` followed by content read the whole rest of the stream,
//! and learnt that no later `EI` is followed by content: every later
//! image then takes its first `EI`, without the look past it, so that the
//! images of a stream together read each byte a bounded number of times
//! (upstream #1979: a stream of many images and no content after them
//! read quadratically before).

use crate::scan::first_occurrence;
use crate::trivia::{is_regular_character, is_white_space_character};

/// How far past an `EI` the content that would follow it is read.
pub(crate) const WINDOW: usize = 256;

/// What the images of one stream have learnt of the rest of it.
#[derive(Debug, Clone, Default)]
pub(crate) struct Images {
    /// No `EI` from here to the stream's end is followed by content.
    no_end_ahead: bool,
}

impl Images {
    /// Where the data `data` of an image ends: the offset of its `EI`.
    pub(crate) fn end(&mut self, data: &[u8]) -> Option<usize> {
        let mut first = None;
        let mut first_after_white_space = None;
        let mut position = 0;
        while let Some(found) = data
            .get(position..)
            .and_then(|rest| first_occurrence(rest, b"EI"))
        {
            let end = position + found;
            position = end + 2;
            if !ends_image(data, end) {
                continue;
            }
            first.get_or_insert(end);
            if end == 0
                || data
                    .get(end - 1)
                    .copied()
                    .is_some_and(is_white_space_character)
            {
                first_after_white_space.get_or_insert(end);
            }
            if self.no_end_ahead {
                break;
            }
            if follows_content(data.get(end + 2..).unwrap_or_default()) {
                return Some(end);
            }
        }
        self.no_end_ahead = true;
        first_after_white_space.or(first)
    }
}

/// Whether the `EI` at `end` of `data` stands alone on its right: white
/// space or the data's end follows it.
fn ends_image(data: &[u8], end: usize) -> bool {
    data.get(end + 2)
        .copied()
        .is_none_or(is_white_space_character)
}

/// Whether `data`, the bytes after an `EI`, read as content within
/// [`WINDOW`] bytes: white space, comments, strings, names, arrays,
/// dictionaries' delimiters, numbers and operators of at most three
/// characters, until a `BI` or the window's end; anything else -- a
/// stray delimiter, a byte that is no ASCII, another `ID` or `EI`, a
/// long word -- is image data.
fn follows_content(data: &[u8]) -> bool {
    let cut = data.len() > WINDOW;
    let data = data.get(..WINDOW).unwrap_or(data);
    let mut index = 0;
    while let Some(&byte) = data.get(index) {
        match byte {
            _ if is_white_space_character(byte) => index += 1,
            b'%' => {
                while data
                    .get(index)
                    .is_some_and(|byte| !matches!(byte, b'\n' | b'\r'))
                {
                    index += 1;
                }
            }
            b'(' => index = skip_string(data, index),
            b'<' if data.get(index + 1) == Some(&b'<') => index += 2,
            b'>' if data.get(index + 1) == Some(&b'>') => index += 2,
            b'<' => {
                index += 1;
                while let Some(&digit) = data.get(index).filter(|&&byte| byte != b'>') {
                    if !digit.is_ascii_hexdigit() && !is_white_space_character(digit) {
                        return false;
                    }
                    index += 1;
                }
                index += 1;
            }
            b'[' | b']' => index += 1,
            b'/' => {
                index += 1;
                while data.get(index).copied().is_some_and(is_regular_character) {
                    index += 1;
                }
            }
            b')' | b'>' | b'{' | b'}' => return false,
            _ if !byte.is_ascii() => return false,
            _ => {
                let start = index;
                while data.get(index).copied().is_some_and(is_regular_character) {
                    index += 1;
                }
                let token = data.get(start..index).unwrap_or_default();
                let number = token
                    .iter()
                    .all(|byte| matches!(byte, b'0'..=b'9' | b'.' | b'+' | b'-'));
                let operator = token.len() <= 3
                    && token.iter().all(|byte| {
                        byte.is_ascii_alphanumeric() || matches!(byte, b'*' | b'\'' | b'"')
                    });
                // A token the window cuts may be longer than it reads.
                if cut && index == data.len() && (number || operator || token.len() < 5) {
                    break;
                }
                match token {
                    b"BI" => return true,
                    b"ID" | b"EI" => return false,
                    b"true" | b"false" | b"null" => {}
                    _ if number || operator => {}
                    _ => return false,
                }
            }
        }
    }
    true
}

/// The index after the literal string that opens at `start` of `data`:
/// its parentheses balanced, a backslash escaping the byte after it; the
/// data's end where it does not close.
fn skip_string(data: &[u8], start: usize) -> usize {
    let mut depth = 0_usize;
    let mut index = start;
    while let Some(&byte) = data.get(index) {
        match byte {
            b'\\' => index += 1,
            b'(' => depth += 1,
            b')' => depth = depth.saturating_sub(1),
            _ => {}
        }
        index += 1;
        if depth == 0 {
            break;
        }
    }
    index
}

#[cfg(test)]
mod tests {
    use super::Images;

    /// Verifies: REQ-PDF-239. Technique: state-transition testing.
    /// Oracle: specification (the module's rule: once a search found no
    /// `EI` that content follows, every later image takes its first `EI`
    /// without the look past it).
    #[test]
    fn a_search_without_content_after_ei_makes_the_later_take_their_first() {
        let mut images = Images::default();
        assert!(!images.no_end_ahead);
        assert_eq!(images.end(b"a EI ) b EI ) c"), Some(2));
        assert!(images.no_end_ahead);
        assert_eq!(images.end(b"x EI \x80 EI Q"), Some(2));
        let mut fresh = Images::default();
        assert_eq!(fresh.end(b"x EI \x80 EI Q"), Some(7));
        assert!(!fresh.no_end_ahead);
        assert_eq!(fresh.end(b"no end"), None);
        assert!(fresh.no_end_ahead);
    }
}
