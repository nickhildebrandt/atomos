// SPDX-License-Identifier: Apache-2.0

//! The list of options IPv4's header and TCP's share in one layout (RFC
//! 791 section 3.1, RFC 9293 section 3.1): kind 0 ends the list, kind 1 is
//! a byte alone that aligns what follows, and every other kind is followed
//! by its length -- its kind and length bytes counted, two at least -- and
//! that many bytes less two of its own, within the header.
//!
//! The list is read as far as it can be: an option whose length byte is
//! missing, below two or past the header's end ends it, and the reading
//! says so ([`Options::malformed`]), so that a reader of hostile traffic
//! tells a list cut short from one that ended.

/// The kind of the option that ends the list.
pub const END: u8 = 0;

/// The kind of the option that is a byte alone, aligning what follows.
pub const NO_OPERATION: u8 = 1;

/// The options of a header's list, each its kind and the bytes after its
/// kind and length -- none for a no-operation -- as far as the list can be
/// read.
#[derive(Debug, Clone)]
pub struct Options<'a> {
    /// What is left of the list.
    rest: &'a [u8],
    /// Whether the reading stopped at an option that cannot be.
    malformed: bool,
}

impl Options<'_> {
    /// Whether the reading stopped at an option whose length byte is
    /// missing, below two or past the list's end, rather than at the end
    /// of the list or of its bytes. Said once the options are read.
    #[must_use]
    #[inline]
    pub fn malformed(&self) -> bool {
        self.malformed
    }
}

impl<'a> Iterator for Options<'a> {
    type Item = (u8, &'a [u8]);

    #[inline]
    fn next(&mut self) -> Option<Self::Item> {
        let (&kind, after) = self.rest.split_first()?;
        if kind == END {
            self.rest = &[];
            return None;
        }
        if kind == NO_OPERATION {
            self.rest = after;
            return Some((kind, &[]));
        }
        let read = after
            .first()
            .map(|length| usize::from(*length))
            .filter(|length| *length >= 2)
            .and_then(|length| Some((after.get(1..length - 1)?, self.rest.get(length..)?)));
        let Some((value, rest)) = read else {
            self.rest = &[];
            self.malformed = true;
            return None;
        };
        self.rest = rest;
        Some((kind, value))
    }
}

/// The options of `list`, a header's bytes after its twenty fixed ones.
#[must_use]
#[inline]
pub fn read(list: &[u8]) -> Options<'_> {
    Options {
        rest: list,
        malformed: false,
    }
}
