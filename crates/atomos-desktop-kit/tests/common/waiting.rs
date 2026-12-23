// SPDX-License-Identifier: Apache-2.0

//! How the kit's test targets that drive the main context wait for a
//! condition: the test kit's wait, an answer's bound on the test's own time
//! at most (§5d rule 44). A module apart from `common`, so that a target
//! that drives no main context compiles none of it (CONTRIBUTING 5d rule
//! 30).

/// Runs the main context until `done`, and no further: the kit's
/// [`until_only`](atomos_desktop_testkit::main_loop::until_only).
#[track_caller]
pub(crate) fn awaited(what: &str, done: impl Fn() -> bool) {
    atomos_desktop_testkit::main_loop::until_only(what, done);
}
