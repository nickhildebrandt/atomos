// SPDX-License-Identifier: Apache-2.0
//
// From hayro-syntax's `object::null` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md).

//! The null object (ISO 32000-2 section 7.3.9).
//!
//! The keyword `null` is the one object of its kind, equal to no other. An
//! indirect reference to an object that does not exist is a reference to
//! it, and a dictionary entry whose value is null is the same as no entry;
//! the reading also gives it for a token that is no object (see the
//! leniencies of [`crate::object`]).

use core::fmt::{Display, Formatter};

/// The null object.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Null;

/// The keyword `null`.
impl Display for Null {
    fn fmt(&self, f: &mut Formatter<'_>) -> core::fmt::Result {
        f.write_str("null")
    }
}
