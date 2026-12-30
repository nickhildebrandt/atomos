// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/history/yaml_backend.rs`; its unescaping and
//! offsets computed without `unsafe`, its items documented and its tests added.
//!
//! The history file's format, fish 2.0's nearly-valid YAML, read and
//! written: one item is
//!
//! ```text
//! - cmd: ssh blah blah blah
//!   when: 2348237
//!   added_when: 2348238
//!   paths:
//!     - /path/to/something
//!     - /path/to/something_else
//! ```
//!
//! where a command's and a path's backslash is written `\\` and its line
//! feed `\n`. A module of its own because the format is the file's, apart
//! from how the file is locked, loaded and rewritten (`file.rs`,
//! `store.rs`).

use std::borrow::Cow;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use atomos_aosh_widestring::{bytes2wcstring, subslice_position};

use super::item::{HistoryItem, PersistenceMode, Timestamps};
use crate::flog::flog;

/// The key of the line holding when an item was last added.
pub(super) const LAST_ADDED_TIMESTAMP_KEY: &str = "when";
/// The key of the line holding when an item was first added, written only
/// where that differs from when it was last added.
pub(super) const FIRST_ADDED_TIMESTAMP_KEY: &str = "added_when";

/// A line's key and value, each unescaped where it held an escape.
type KeyAndValue<'line> = (Cow<'line, [u8]>, Cow<'line, [u8]>);

/// The first line of `data` without its line feed, and how many bytes it
/// took with it; the whole rest, and nothing as the line, where no line
/// feed ends it.
fn read_line(data: &[u8]) -> (usize, &[u8]) {
    match data.iter().position(|&byte| byte == b'\n') {
        Some(newline) => (newline + 1, data.split_at(newline).0),
        None => (data.len(), b""),
    }
}

/// Escapes `text` in place for the file: each backslash written as two,
/// each line feed as a backslash and `n`.
pub(super) fn escape_yaml_fish_2_0(text: &mut Vec<u8>) {
    replace_all(text, b"\\", b"\\\\");
    replace_all(text, b"\n", b"\\n");
}

/// Replaces every `needle` in `text` by `replacement`, left to right, never
/// inside what was put in.
fn replace_all(text: &mut Vec<u8>, needle: &[u8], replacement: &[u8]) {
    let mut offset = 0;
    while let Some(relative) = text
        .get(offset..)
        .and_then(|rest| subslice_position(rest, needle))
    {
        offset += relative;
        text.splice(offset..(offset + needle.len()), replacement.iter().copied());
        offset += replacement.len();
    }
}

/// `text` unescaped, borrowed where it holds no backslash.
fn maybe_unescape_yaml_fish_2_0(text: &[u8]) -> Cow<'_, [u8]> {
    if text.contains(&b'\\') {
        unescape_yaml_fish_2_0(text).into()
    } else {
        text.into()
    }
}

/// `escaped` unescaped: `\\` read as a backslash and `\n` as a line feed;
/// any other backslash ends the text there, as fish reads it.
fn unescape_yaml_fish_2_0(escaped: &[u8]) -> Vec<u8> {
    let mut result = Vec::with_capacity(escaped.len());
    let mut rest = escaped;
    while let Some(backslash) = rest.iter().position(|&byte| byte == b'\\') {
        let (before, escape) = rest.split_at(backslash);
        result.extend_from_slice(before);
        match escape.get(1) {
            Some(b'\\') => result.push(b'\\'),
            Some(b'n') => result.push(b'\n'),
            _ => return result,
        }
        rest = escape.get(2..).unwrap_or_default();
    }
    result.extend_from_slice(rest);
    result
}

/// `text` without its leading ASCII white space.
fn trim_start(text: &[u8]) -> &[u8] {
    text.trim_ascii_start()
}

/// `text` without its leading spaces, and how many there were.
fn trim_leading_spaces(text: &[u8]) -> (usize, &[u8]) {
    let count = text.iter().take_while(|&&byte| byte == b' ').count();
    (count, text.split_at(count).1)
}

/// The key before a line's first colon and the value after it, white
/// space before the value dropped, each unescaped; none where the line has
/// no colon.
fn extract_prefix_and_unescape_yaml(line: &[u8]) -> Option<KeyAndValue<'_>> {
    let colon = line.iter().position(|&byte| byte == b':')?;
    let (key, value) = line.split_at(colon);
    let value = trim_start(value.get(1..).unwrap_or_default());
    Some((
        maybe_unescape_yaml_fish_2_0(key),
        maybe_unescape_yaml_fish_2_0(value),
    ))
}

/// The moment `seconds` after the epoch (before it where negative).
fn time_from_seconds(seconds: i64) -> SystemTime {
    match u64::try_from(seconds) {
        Ok(after) => UNIX_EPOCH + Duration::from_secs(after),
        Err(_) => UNIX_EPOCH - Duration::from_secs(seconds.unsigned_abs()),
    }
}

/// A timestamp's value: whole seconds since the epoch, or none.
fn timestamp_value(value: &[u8]) -> Option<SystemTime> {
    std::str::from_utf8(value)
        .ok()
        .and_then(|text| text.parse().ok())
        .map(time_from_seconds)
}

/// The item that begins `data`: its command, its timestamps (the epoch
/// where a line lacks or garbles one) and its paths, read until a line
/// leaves the item's indentation; none where `data` begins no item.
pub(super) fn decode_item_fish_2_0(mut data: &[u8]) -> Option<HistoryItem> {
    let (advance, line) = read_line(data);
    let line = trim_start(line);
    if !line.starts_with(b"- cmd") {
        return None;
    }
    let (_key, value) = extract_prefix_and_unescape_yaml(line)?;
    data = data.get(advance..).unwrap_or_default();
    let command = bytes2wcstring(&value);

    let mut indent = None;
    let mut last_added = None;
    let mut first_added = None;
    let mut paths = Vec::new();
    loop {
        let (advance, line) = read_line(data);
        let (this_indent, line) = trim_leading_spaces(line);
        let indent = *indent.get_or_insert(this_indent);
        if this_indent == 0 || indent != this_indent {
            break;
        }
        let Some((key, value)) = extract_prefix_and_unescape_yaml(line) else {
            break;
        };
        data = data.get(advance..).unwrap_or_default();

        if *key == *LAST_ADDED_TIMESTAMP_KEY.as_bytes() {
            last_added = timestamp_value(&value);
            first_added = first_added.or(last_added);
        } else if *key == *FIRST_ADDED_TIMESTAMP_KEY.as_bytes() {
            first_added = timestamp_value(&value);
        } else if *key == *b"paths" {
            // The lines beginning `- ` indented deeper than the keys.
            loop {
                let (advance, line) = read_line(data);
                let (leading_spaces, line) = trim_leading_spaces(line);
                if leading_spaces <= indent {
                    break;
                }
                let Some(path) = line.strip_prefix(b"- ") else {
                    break;
                };
                data = data.get(advance..).unwrap_or_default();
                paths.push(bytes2wcstring(&maybe_unescape_yaml_fish_2_0(path)));
            }
        }
    }

    let timestamps = Timestamps {
        last_added: last_added.unwrap_or(UNIX_EPOCH),
        first_added: first_added.unwrap_or(UNIX_EPOCH),
    };
    let mut item = HistoryItem::new(command, timestamps, PersistenceMode::Disk);
    item.set_required_paths(paths);
    Some(item)
}

/// The timestamp of a line `<spaces><key>:<spaces><seconds>`, or none.
fn parse_timestamp_line(key: &str, line: &[u8]) -> Option<SystemTime> {
    let value = trim_start(line)
        .strip_prefix(key.as_bytes())?
        .strip_prefix(b":")?;
    timestamp_value(trim_start(value))
}

/// The lines of `contents` from `start` that a line feed ends, each with
/// its offset in `contents`; a last line without one is left out.
fn complete_lines(contents: &[u8], start: usize) -> impl Iterator<Item = (usize, &[u8])> {
    let mut offset = start;
    contents
        .get(start..)
        .unwrap_or_default()
        .split_inclusive(|&byte| byte == b'\n')
        .filter_map(move |line| {
            let at = offset;
            offset += line.len();
            line.strip_suffix(b"\n").map(|line| (at, line))
        })
}

/// The offset of the next item of `contents` at or after `cursor`, which
/// it moves past the lines it read; none where no item is left. Lines that
/// begin no item (YAML's `%`, `---` and `...`, and corrupt ones) are
/// skipped. With `cutoff_timestamp`, an item first added after it (by its
/// `added_when`, else its `when`) is skipped: the items another session
/// added after this one started.
pub(super) fn offset_of_next_item_fish_2_0(
    contents: &[u8],
    cursor: &mut usize,
    cutoff_timestamp: Option<SystemTime>,
) -> Option<usize> {
    let mut lines = complete_lines(contents, *cursor).peekable();
    while let Some((offset, line)) = lines.next() {
        *cursor = offset + line.len() + 1;
        // A line beginning with a space is inside an item.
        if line.starts_with(b" ") {
            continue;
        }
        // YAML's directives, document starts and ends.
        if line.starts_with(b"%") || line.starts_with(b"---") || line.starts_with(b"...") {
            continue;
        }
        if line.starts_with(b"\0") {
            flog!(
                error,
                "ignoring corrupted history entry around offset",
                offset
            );
            continue;
        }
        if !line.starts_with(b"- cmd") {
            flog!(
                history,
                "ignoring corrupted history entry around offset",
                offset
            );
            continue;
        }

        if let Some(cutoff_timestamp) = cutoff_timestamp {
            // The item's lines, read for its timestamps; `added_when`, which
            // follows `when`, ends the search.
            let mut first_added = None;
            let mut last_added = None;
            while let Some((interior_offset, interior_line)) =
                lines.next_if(|(_, line)| line.starts_with(b" "))
            {
                *cursor = interior_offset + interior_line.len() + 1;
                first_added = parse_timestamp_line(FIRST_ADDED_TIMESTAMP_KEY, interior_line);
                if first_added.is_some() {
                    break;
                }
                last_added = last_added
                    .or_else(|| parse_timestamp_line(LAST_ADDED_TIMESTAMP_KEY, interior_line));
            }
            if first_added
                .or(last_added)
                .is_some_and(|added| added > cutoff_timestamp)
            {
                continue;
            }
        }
        return Some(offset);
    }
    *cursor = contents.len();
    None
}

#[cfg(test)]
mod tests {
    use std::time::{Duration, SystemTime, UNIX_EPOCH};

    use super::{decode_item_fish_2_0, offset_of_next_item_fish_2_0};

    /// The offsets of every item of `contents`, read as the file's reader
    /// reads them.
    fn offsets(contents: &[u8], cutoff: Option<SystemTime>) -> Vec<usize> {
        let mut cursor = 0;
        std::iter::from_fn(|| offset_of_next_item_fish_2_0(contents, &mut cursor, cutoff)).collect()
    }

    /// The commands of every item of `contents`.
    fn commands(contents: &[u8], cutoff: Option<SystemTime>) -> Vec<String> {
        offsets(contents, cutoff)
            .into_iter()
            .map(|offset| {
                decode_item_fish_2_0(&contents[offset..])
                    .unwrap()
                    .str()
                    .to_string()
            })
            .collect()
    }

    /// The moment `count` seconds after the epoch.
    fn seconds(count: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(count)
    }

    /// The moment `count` seconds before the epoch.
    fn before_epoch(count: u64) -> SystemTime {
        UNIX_EPOCH - Duration::from_secs(count)
    }

    mod escapes {
        use super::super::{
            escape_yaml_fish_2_0, maybe_unescape_yaml_fish_2_0, unescape_yaml_fish_2_0,
        };
        use crate::tests::prelude::property;

        /// Verifies: REQ-SHELL-301. Technique: partition. Oracle: the format fish's
        /// `tests/history_sample_fish_2_0` shows (`\\` and `\n` its only escapes).
        #[test]
        fn backslashes_and_line_feeds_are_escaped_and_nothing_else() {
            for (text, escaped) in [
                (&b"plain text"[..], &b"plain text"[..]),
                (b"a\\b", b"a\\\\b"),
                (b"a\nb", b"a\\nb"),
                (b"\\n\n\\", b"\\\\n\\n\\\\"),
                (b"", b""),
            ] {
                let mut written = text.to_vec();
                escape_yaml_fish_2_0(&mut written);
                assert_eq!(written, escaped);
            }
        }

        /// Verifies: REQ-SHELL-302. Technique: partition. Oracle: the format fish's
        /// `tests/history_sample_fish_2_0` shows (`\\` and `\n` its only escapes) and fish 4.10.0's
        /// reader, which ends the text at any other.
        #[test]
        fn the_two_escapes_are_read_and_any_other_backslash_ends_the_text() {
            for (escaped, text) in [
                (&b"plain"[..], &b"plain"[..]),
                (b"a\\\\b", b"a\\b"),
                (b"a\\nb", b"a\nb"),
                (b"a\\xb", b"a"),
                (b"ends\\", b"ends"),
                (b"\\\\\\n", b"\\\n"),
            ] {
                assert_eq!(unescape_yaml_fish_2_0(escaped), text);
                assert_eq!(&*maybe_unescape_yaml_fish_2_0(escaped), text);
            }
        }

        /// Verifies: REQ-SHELL-301, REQ-SHELL-302. Technique: property. Oracle: an invariant:
        /// unescaping inverts escaping, and an escaped text holds no line feed.
        #[test]
        fn every_text_escaped_reads_back_as_itself() {
            use rand::RngExt as _;
            property(
                "every_text_escaped_reads_back_as_itself",
                |random| {
                    let length = random.random_range(0..40);
                    (0..length)
                        .map(|_| match random.random_range(0..4) {
                            0 => b'\\',
                            1 => b'\n',
                            2 => b'n',
                            _ => random.random(),
                        })
                        .collect::<Vec<u8>>()
                },
                |text| {
                    let mut escaped = text.clone();
                    escape_yaml_fish_2_0(&mut escaped);
                    let read = unescape_yaml_fish_2_0(&escaped);
                    (!escaped.contains(&b'\n') && read == *text)
                        .then_some(())
                        .ok_or(format!("escaped as {escaped:?}, read back as {read:?}"))
                },
            );
        }
    }

    mod lines {
        use std::time::UNIX_EPOCH;

        use super::super::{
            complete_lines, extract_prefix_and_unescape_yaml, parse_timestamp_line, read_line,
            time_from_seconds,
        };
        use super::{before_epoch, seconds};

        /// Verifies: REQ-SHELL-302. Technique: partition. Oracle: the format fish's
        /// `tests/history_sample_fish_2_0` shows (each line ended by a line feed).
        #[test]
        fn a_line_is_read_up_to_its_line_feed_and_an_unended_one_is_not() {
            assert_eq!(read_line(b"one\ntwo"), (4, &b"one"[..]));
            assert_eq!(read_line(b"\n"), (1, &b""[..]));
            assert_eq!(read_line(b"unended"), (7, &b""[..]));
            assert_eq!(
                complete_lines(b"a\nbc\nunended", 0).collect::<Vec<_>>(),
                [(0, &b"a"[..]), (2, &b"bc"[..])]
            );
            assert_eq!(
                complete_lines(b"a\nbc\n", 2).collect::<Vec<_>>(),
                [(2, &b"bc"[..])]
            );
            assert_eq!(complete_lines(b"a\n", 9).count(), 0);
        }

        /// Verifies: REQ-SHELL-302. Technique: partition. Oracle: the format fish's
        /// `tests/history_sample_fish_2_0` shows (`key: value` lines).
        #[test]
        fn a_key_is_what_precedes_the_first_colon_and_its_value_follows_it() {
            let (key, value) = extract_prefix_and_unescape_yaml(b"- cmd:   echo a:b").unwrap();
            assert_eq!((&*key, &*value), (&b"- cmd"[..], &b"echo a:b"[..]));
            let (key, value) = extract_prefix_and_unescape_yaml(b"k\\\\:v\\n").unwrap();
            assert_eq!((&*key, &*value), (&b"k\\"[..], &b"v\n"[..]));
            assert!(extract_prefix_and_unescape_yaml(b"no colon").is_none());
        }

        /// Verifies: REQ-SHELL-302. Technique: partition. Oracle: the format fish's
        /// `tests/history_sample_fish_2_0` shows (`when:` and `added_when:` in whole seconds).
        #[test]
        fn a_timestamp_line_names_its_key_and_whole_seconds() {
            assert_eq!(
                parse_timestamp_line("when", b"   when:  1339717377"),
                Some(seconds(1_339_717_377))
            );
            assert_eq!(parse_timestamp_line("when", b" added_when: 5"), None);
            assert_eq!(parse_timestamp_line("when", b" when 5"), None);
            assert_eq!(parse_timestamp_line("when", b" when: five"), None);
            assert_eq!(
                parse_timestamp_line("when", b" when: -5"),
                Some(before_epoch(5))
            );
        }

        /// Verifies: REQ-SHELL-302. Technique: boundary. Oracle: an invariant: n seconds is the
        /// epoch moved by n, back for a negative n.
        #[test]
        fn seconds_before_the_epoch_are_read_as_before_it() {
            assert_eq!(time_from_seconds(0), UNIX_EPOCH);
            assert_eq!(time_from_seconds(1), seconds(1));
            assert_eq!(time_from_seconds(-1), before_epoch(1));
        }
    }

    mod items {
        use std::time::UNIX_EPOCH;

        use super::super::decode_item_fish_2_0;
        use super::seconds;
        use crate::prelude::*;

        /// Verifies: REQ-SHELL-302. Technique: partition. Oracle: the format fish's
        /// `tests/history_sample_fish_2_0` shows.
        #[test]
        fn an_item_is_read_with_its_timestamps_and_paths() {
            let item = decode_item_fish_2_0(
                b"- cmd: cp a\\\\b c\\nd\n  when: 20\n  added_when: 10\n  paths:\n    - a\\\\b\n    - c\n- cmd: next\n",
            )
            .unwrap();
            assert_eq!(item.str(), "cp a\\b c\nd");
            assert_eq!(item.last_added_timestamp(), seconds(20));
            assert_eq!(item.first_added_timestamp(), seconds(10));
            assert_eq!(
                item.get_required_paths(),
                [WString::from("a\\b"), WString::from("c")]
            );
        }

        /// Verifies: REQ-SHELL-302. Technique: partition. Oracle: the format fish's
        /// `tests/history_sample_fish_2_0` shows (`added_when:` only where it differs from
        /// `when:`).
        #[test]
        fn an_item_without_added_when_was_first_added_when_last() {
            let item = decode_item_fish_2_0(b"- cmd: ls\n   when: 7\n").unwrap();
            assert_eq!(item.first_added_timestamp(), seconds(7));
            assert_eq!(item.last_added_timestamp(), seconds(7));
            assert_eq!(item.get_required_paths(), Vec::<WString>::new());
        }

        /// Verifies: REQ-SHELL-302. Technique: partition. Oracle: fish's
        /// `tests/history_sample_corrupt1` and fish 4.10.0's reader, which reads a time it cannot
        /// read as 0.
        #[test]
        fn a_missing_or_garbled_timestamp_is_the_epoch() {
            for data in [
                &b"- cmd: ls\n"[..],
                b"- cmd: ls\n  when: soon\n",
                b"- cmd: ls\n  other: 5\n",
            ] {
                let item = decode_item_fish_2_0(data).unwrap();
                assert_eq!(item.last_added_timestamp(), UNIX_EPOCH);
                assert_eq!(item.first_added_timestamp(), UNIX_EPOCH);
            }
        }

        /// Verifies: REQ-SHELL-302. Technique: partition. Oracle: the format fish's
        /// `tests/history_sample_fish_2_0` shows (an item's keys at one indentation, its paths one
        /// deeper).
        #[test]
        fn an_item_ends_where_the_indentation_changes_or_a_line_has_no_key() {
            let item = decode_item_fish_2_0(b"- cmd: a\n  when: 1\n    when: 2\n").unwrap();
            assert_eq!(item.last_added_timestamp(), seconds(1));
            let item = decode_item_fish_2_0(b"- cmd: a\n  no key here\n  when: 2\n").unwrap();
            assert_eq!(item.last_added_timestamp(), UNIX_EPOCH);
            let item =
                decode_item_fish_2_0(b"- cmd: a\n  paths:\n    - p\n    not a path\n").unwrap();
            assert_eq!(item.get_required_paths(), [WString::from("p")]);
            let item = decode_item_fish_2_0(b"- cmd: a\n  paths:\n  when: 3\n").unwrap();
            assert_eq!(item.get_required_paths(), Vec::<WString>::new());
            assert_eq!(item.last_added_timestamp(), seconds(3));
        }

        /// Verifies: REQ-SHELL-302. Technique: partition. Oracle: the format fish's
        /// `tests/history_sample_fish_2_0` shows (an item begins `- cmd:`).
        #[test]
        fn data_that_begins_no_item_is_none() {
            assert!(decode_item_fish_2_0(b"  when: 5\n").is_none());
            assert!(decode_item_fish_2_0(b"- command: ls\n").is_none());
            assert!(decode_item_fish_2_0(b"- cmd\n").is_none());
            assert!(decode_item_fish_2_0(b"").is_none());
        }
    }

    mod offsets {
        use super::super::offset_of_next_item_fish_2_0;
        use super::{commands, offsets, seconds};

        /// Verifies: REQ-SHELL-302. Technique: partition. Oracle: fish's
        /// `tests/history_sample_corrupt1` (corrupt lines skipped) and YAML 1.2 (`%` directives,
        /// `---` and `...` markers).
        #[test]
        fn every_complete_item_is_found_and_other_lines_are_skipped() {
            let contents = b"%YAML 1.2\n---\n- cmd: one\n  when: 1\n\0garbage\nnot an item\n...\n- cmd: two\n- cmd: unended";
            assert_eq!(offsets(contents, None), [14, 60]);
            assert_eq!(commands(contents, None), ["one", "two"]);
        }

        /// Verifies: REQ-SHELL-302. Technique: boundary. Oracle: an invariant: the reader's cursor
        /// never passes the data's end.
        #[test]
        fn a_cursor_at_the_end_finds_nothing_and_stays_there() {
            let contents = b"- cmd: one\n";
            let mut cursor = contents.len();
            assert_eq!(
                offset_of_next_item_fish_2_0(contents, &mut cursor, None),
                None
            );
            assert_eq!(cursor, contents.len());
            let mut cursor = 0;
            assert_eq!(
                offset_of_next_item_fish_2_0(contents, &mut cursor, None),
                Some(0)
            );
            assert_eq!(cursor, contents.len());
            assert_eq!(offset_of_next_item_fish_2_0(b"", &mut 0, None), None);
        }

        /// Verifies: REQ-SHELL-303. Technique: boundary. Oracle: fish 4.10.0's
        /// `doc_src/cmds/history.rst` (`merge`: another session's later items are read only after
        /// it).
        #[test]
        fn items_first_added_after_the_cutoff_are_skipped() {
            let contents = b"- cmd: old\n  when: 10\n- cmd: at\n  when: 20\n- cmd: new\n  when: 21\n- cmd: reused\n  when: 30\n  added_when: 5\n- cmd: untimed\n";
            assert_eq!(
                commands(contents, Some(seconds(20))),
                ["old", "at", "reused", "untimed"]
            );
            assert_eq!(
                commands(contents, None),
                ["old", "at", "new", "reused", "untimed"]
            );
        }

        /// Verifies: REQ-SHELL-302. Technique: scenario. Oracle: fish's
        /// `tests/history_sample_fish_2_0` and `tests/history_sample_corrupt1`, read as fish
        /// 4.10.0's own test `test_history_formats` reads them.
        #[test]
        fn the_sample_files_of_fish_are_read_as_fish_reads_them() {
            let read = |name: &str| {
                std::fs::read(
                    crate::env::config_paths::workspace_root()
                        .join("tests/fixtures/history")
                        .join(name),
                )
                .unwrap()
            };
            assert_eq!(
                commands(&read("history_sample_fish_2_0"), None),
                [
                    "echo alpha",
                    "function foo\necho bar\nend",
                    "echo this has\\\nbackslashes"
                ]
            );
            assert_eq!(
                commands(&read("history_sample_corrupt1"), None),
                ["this_command_is_ok", "no_newline_at_end_of_file"]
            );
        }
    }
}
