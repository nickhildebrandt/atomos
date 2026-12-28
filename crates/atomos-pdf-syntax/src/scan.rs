// SPDX-License-Identifier: Apache-2.0

//! Follows `hayro-syntax`: `hayro-syntax/src/util.rs`; the searches by
//! `memchr`'s two-way search alone are atomos's own.
//!
//! Searches of a file's bytes for a keyword, forwards and backwards, by
//! `memchr`'s two-way search: linear in the bytes searched, whatever a
//! document holds.

/// Where `needle` first occurs in `haystack`.
pub(crate) fn first_occurrence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    memchr::memmem::find(haystack, needle)
}

/// Where `needle` last occurs in `haystack`.
pub(crate) fn last_occurrence(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    memchr::memmem::rfind(haystack, needle)
}
