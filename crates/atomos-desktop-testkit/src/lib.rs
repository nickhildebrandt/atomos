// SPDX-License-Identifier: Apache-2.0

//! The atomos Desktop's test harness. A test of an app's window runs in a
//! [`harness`] of its own: a `harness = false` target whose process starts a
//! headless Wayland [`display`] and a private session bus, and runs the tests
//! again in a child process that sees nothing of the machine's own session --
//! its environment written whole, its settings in memory, its fonts pinned --
//! on the one thread GTK was started on. In it a widget's rendering is held
//! to its reference [`picture`], its [`accessibility`] tree is read and
//! asserted, and an app's [`translations`] are compiled for the language a
//! test shows it in.
//!
//! The harness is only ever a development dependency (§5d rule 3), as
//! `atomos-testkit` is, whose timeouts it waits by; it says what failed by
//! returning it, and a test's `main` stops on it.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod accessibility;
pub mod display;
pub mod harness;
pub mod picture;
pub mod translations;
