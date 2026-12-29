// SPDX-License-Identifier: Apache-2.0

//! A validated value as the composition's tests spell one.

/// The value `read` takes `text` as; a text it refuses fails the test,
/// naming why.
pub(crate) fn valid<T, E: std::error::Error>(read: impl Fn(&str) -> Result<T, E>, text: &str) -> T {
    read(text).unwrap_or_else(|error| panic!("{text}: {}", atomos_error::said(&error)))
}
