// SPDX-License-Identifier: Apache-2.0

//! What the crate's tests share: the characters of a page they cut the
//! faces to.

use std::collections::BTreeSet;

/// The characters of a page in Latin script: printable ASCII and
/// Latin-1's.
pub(crate) fn latin() -> BTreeSet<char> {
    ('\u{20}'..='\u{7E}').chain('\u{A0}'..='\u{FF}').collect()
}
