// SPDX-License-Identifier: Apache-2.0

//! What the tests of the view runtime share: the kinds, properties and
//! events of a small component set, and a retained tree that applies a
//! flush's changes as the library's retained nodes do.

#![allow(dead_code, reason = "each test file uses a part of what is shared")]

pub(crate) mod kinds;
pub(crate) mod mirror;

/// The line of `source` -- a test file's text -- that holds `text`,
/// counted from one, as a record's place names it.
pub(crate) fn line_of(source: &str, text: &str) -> Option<u32> {
    let line = source.lines().position(|line| line.contains(text))?;
    u32::try_from(line + 1).ok()
}
