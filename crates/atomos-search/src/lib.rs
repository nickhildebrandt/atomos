// SPDX-License-Identifier: Apache-2.0

//! The atomos Desktop's central search: a person's names index, its
//! change feed's follower and the shell's provider of file names on the
//! session bus (decision 0205, roadmap M22.48). The library is what the
//! search's program, `atomos-search serve` (`src/main.rs`), its
//! integration tests and its fuzz targets link; the change feed's
//! privileged step is `atomos-search-feed`'s.
//!
//! - [`names`]: every name of the home in memory, searched by one scan of
//!   their foldings, ranked by [`atomos_matching`]'s one score.
//! - [`exclusion`]: what the index leaves out: a repository's records,
//!   fetched packages, the caches and the trash, and every directory
//!   tagged as a cache.
//! - [`home`]: the home and the datasets beneath it the feed was granted
//!   for, as the index opens them.
//! - [`walk`]: a directory walked into the index by several threads,
//!   beneath the home and on its file systems alone.
//! - [`changes`]: a change the feed tells, applied.
//! - [`index`]: the index kept current -- walked once, then followed.
//! - [`store`]: the index kept between sessions in the person's cache.
//! - [`provider`]: the index as the shell's search provider, and as Files'
//!   search beneath a folder; the calls and answers both are
//!   `atomos-search-interface`'s, the protocol the service and those who
//!   ask it speak.
//! - [`queries`]: the queries answered on a thread of their own, a stale
//!   one given up.
//! - [`follower`]: the index kept current and kept, on a thread of its
//!   own.
//! - [`serving`]: the provider served on the session bus.
//! - [`command_line`]: its command line's tree, by which `main` reads its
//!   words.

#![forbid(unsafe_code)]

pub mod changes;
pub mod command_line;
pub mod exclusion;
pub mod follower;
pub mod home;
pub mod index;
pub mod names;
pub mod provider;
pub mod queries;
pub mod serving;
pub mod store;
pub mod walk;
