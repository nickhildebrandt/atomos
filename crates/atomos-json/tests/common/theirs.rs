// SPDX-License-Identifier: MIT OR Apache-2.0

//! The unchanged `serde_json` 1.0.158's reading, as the differential tests
//! compare atomos-json's with it: the value read, as text, or [`REFUSED`] --
//! its refusal's words name the value read, where atomos-json's name its
//! kind alone (C-SECRET-1), so that the two agree where both refuse.

/// What a refusal of `serde_json`'s is said as.
pub(crate) const REFUSED: &str = "refused";

/// `serde_json`'s reading `read`: the value as `said` writes it, or
/// [`REFUSED`].
pub(crate) fn told<T>(
    read: Result<T, serde_json::Error>,
    said: impl FnOnce(T) -> String,
) -> String {
    read.map_or_else(|_| REFUSED.to_owned(), said)
}

/// Whether atomos-json's reading `ours` agrees with `serde_json`'s
/// `theirs`, each told as text: the same value, or a refusal of each --
/// ours a text that is no JSON value.
pub(crate) fn agree(ours: &str, theirs: &str) -> bool {
    ours == theirs
        || (theirs == REFUSED && serde_json::from_str::<serde_json::Value>(ours).is_err())
}
