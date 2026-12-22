// SPDX-License-Identifier: Apache-2.0

//! The configuration reference: one page for each block of the
//! configuration, every field with its type, its default, what refuses it
//! and the claims it derives -- generated from the configuration's own
//! types, as the command reference is from the grammar.
//!
//! Not built yet (roadmap M14.7). Its source is the walk over the
//! configuration's types that the reference block brings (M3.8), and the
//! schema registry with the JSON Schema it generates (M3.59): until one of
//! them is there for this generator to read, it generates no page, and the
//! chapter it is put under says so. When it reads them, it replaces the
//! leaf-name scan `ci/legacy.sh` checks the documentation of the schema's
//! fields with.

use std::collections::BTreeMap;

use super::commands::Generated;

/// Every block's page, by its path in the book: none, until the
/// configuration's types can be walked (M14.7).
pub(super) fn pages() -> BTreeMap<String, Generated> {
    BTreeMap::new()
}

#[cfg(test)]
mod tests {
    use super::pages;

    #[test]
    fn no_block_has_a_page_until_the_types_can_be_walked() {
        assert!(pages().is_empty());
    }
}
