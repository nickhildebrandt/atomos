// SPDX-License-Identifier: Apache-2.0

//! The suites the stages of the shell script name to the driver, `cargo
//! xtask __suites <SUITE>`, by their words, declared for the tree; the
//! driver's `Suite` of each, in this order, is held to them by its test
//! (`atomos_ci::suites`).

/// The words of the suites a stage asks the driver for, in the order of
/// the driver's `LISTED`, each its `Suite::word`.
pub const LISTED: [&str; 4] = ["network", "effect", "measurements", "feature-gated"];

/// The listed suites as `__suites`'s choice.
pub const LISTED_CHOICES: [&[&str]; LISTED.len()] = crate::grammar::choices(&LISTED);
