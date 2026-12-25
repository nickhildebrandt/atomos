// SPDX-License-Identifier: Apache-2.0

//! An encoder's settings as the tests write them out, shared by the test
//! targets that compare settings (CONTRIBUTING 5d rule 30).

/// `expected` as settings are given: each a property's name and its value
/// as text.
pub(crate) fn pairs(expected: &[(&'static str, &str)]) -> Vec<(&'static str, String)> {
    expected
        .iter()
        .map(|(name, value)| (*name, (*value).to_owned()))
        .collect()
}
