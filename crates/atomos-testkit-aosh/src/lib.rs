// SPDX-License-Identifier: Apache-2.0

//! The test kit of aosh, the atomos Shell (roadmap M24.47): what runs
//! fish's own checks, which the Shell keeps as its oracle in
//! `crates/atomos-aosh/data/littlecheck/checks/`, against the
//! built `aosh` as a program -- across the process boundary, so that this
//! crate, atomos's and Apache-2.0, links no crate of the Shell's,
//! GPL-2.0-only, nor the Shell one of atomos's (CONTRIBUTING §11, "The
//! atomos Shell's licence boundary"; D-20261223-0532).
//!
//! Its test target `checks` builds the Shell and fish's own test helper
//! (`fish_test_helper.c`, beside the checks, by the C compiler, as fish's
//! driver builds it), lays each check a home of its own ([`home`]),
//! and runs the check's command lines as littlecheck, fish's runner, runs
//! them -- read and held by atomos's one transcript runner,
//! `atomos_testkit::transcript`, in littlecheck's notation. This library is
//! what that target needs beside the test kit: where cargo built a program
//! ([`built`]), and a check's home and environment ([`home`]).
//!
//! ```
//! use atomos_testkit_aosh::home::Home;
//!
//! let root = tempfile::tempdir()?;
//! let home = Home::lay(root.path(), "aosh", &[], None)?;
//! assert!(home.functions().ends_with("xdg_config_home/aosh/functions"));
//! # Ok::<(), std::io::Error>(())
//! ```

#![forbid(unsafe_code)]

pub mod built;
pub mod home;
