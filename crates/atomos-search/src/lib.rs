// SPDX-License-Identifier: Apache-2.0

//! The atomos Desktop's central search: a person's names index and its
//! change feed's follower (decision 0205). The library is what the
//! search's program will be, and what its integration tests and fuzz
//! targets link; the change feed itself is `atomos-search-feed`'s.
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
//! - [`provider`]: the index as the shell's search provider.

#![forbid(unsafe_code)]
#![warn(missing_docs)]

pub mod changes;
pub mod exclusion;
pub mod home;
pub mod index;
pub mod names;
pub mod provider;
pub mod store;
pub mod walk;
