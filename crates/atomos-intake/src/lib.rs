// SPDX-License-Identifier: Apache-2.0

//! The intake of the one upstream watch (roadmap M24.9):
//! what becomes of an upstream's new release for the line that follows it.
//!
//! atomos builds its base from its projects' official releases, and follows
//! each by one watch: the recipes it builds, the code adopted into crates of
//! its own, and the toolchain it is built with. Whatever a source says --
//! kernel.org's `releases.json`, GNOME's `cache.json`, chromiumdash, a
//! project's tags or its directory of signed tarballs -- comes here as a
//! [`version::Version`] and the day it came out, and one pure function
//! decides ([`rule::intake`]):
//!
//! - **taken** -- after a week in the line's own series, after eight weeks
//!   for a new series of a project that maintains its series, at once where
//!   it fixes an advisory a source other than the project rates severe
//!   (the fast lane, which skips the waiting alone);
//! - **held** until a day, or while its series is above the line's
//!   ceiling (the kernel's, by `OpenZFS`'s `Linux-Maximum`);
//! - **a person's**, with an alarm, where its signature did not hold;
//! - **passed over** where it is no newer, or of a development series.
//!
//! What the rule decides is a dated work item, addressed by what it is of
//! ([`item::Item`]): the record a bump of the line is traced to.
//!
//! A source's own form is read here where the CI's driver and the product
//! are both to read it, by its one reader: Google's listing of Chromium's
//! releases ([`chromiumdash`]), which the software-advisory step holds an
//! image's browser to (roadmap M4.257) and which the watch of every
//! upstream is to read for the recipes' `chromium` kind (02-watchall); no
//! watch reads it yet.
//!
//! A leaf of no crate of the workspace's but `atomos-error`'s one wording
//! of a JSON fault: the CI's driver, which links nothing of the product
//! (decision 0200), and the product's own readers of advisories decide by
//! the same function. Severe is no word of this crate's: it asks the
//! finding who rates it so ([`rule::Finding::severe_by`]), and weighs only
//! a source other than the project ([`rule::Line::independent`]).

#![forbid(unsafe_code)]

pub mod chromiumdash;
pub mod item;
pub mod rule;
pub mod version;
