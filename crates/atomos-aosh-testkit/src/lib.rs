// SPDX-License-Identifier: GPL-2.0-only
//! atomos's own.
//!
//! The test kit of aosh, the atomos Shell (roadmap M24.47): what runs
//! fish's own checks, which the Shell keeps as its oracle in
//! `crates/atomos-aosh/data/littlecheck/checks/`, against the built `aosh`
//! as a program. What of it follows fish's own runner and driver --
//! littlecheck's notation and matching ([`littlecheck`]), the home fish's
//! driver lays ([`home`]) -- keeps fish's licence, GPL-2.0-only, and so
//! does the crate; its `ATTRIBUTION.md` says what follows which of fish's
//! files. Nothing of it goes into atomos-testkit, which no copyleft reaches
//! (the coordinator's ruling 4 of 2026-12-30).
//!
//! Its test target `checks` builds the Shell and fish's own test helper
//! (`fish_test_helper.c`, beside the checks, by the C compiler, as fish's
//! driver builds it), lays each check a home of its own ([`home`]), and
//! runs the check's command lines as littlecheck, fish's runner, runs them,
//! read and held in littlecheck's notation ([`littlecheck`]). This library
//! is what that target needs beside atomos's test kit: where cargo built a
//! program ([`built`]), a check's home and environment ([`home`]), and the
//! notation ([`littlecheck`]).
//!
//! ```
//! use atomos_aosh_testkit::home::Home;
//!
//! let root = tempfile::tempdir()?;
//! let home = Home::lay(root.path(), "aosh", &[], None)?;
//! assert!(home.functions().ends_with("xdg_config_home/aosh/functions"));
//! # Ok::<(), std::io::Error>(())
//! ```

#![forbid(unsafe_code)]

pub mod built;
pub mod home;
pub mod littlecheck;
