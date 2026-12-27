// SPDX-License-Identifier: Apache-2.0

//! What atomos gives OpenZFS's libraries and what it reads of their
//! answers, without the libraries themselves (decision 0054): the half of
//! the binding `atomos-zfs` that links nothing, so that its logic is tested
//! and fuzzed on any machine.
//!
//! - [`nvlist`]: the name-value list, ZFS's one structured value, and its
//!   packed form, read and written as libnvpair reads and writes it;
//! - [`vdev`]: a pool's layout, the vdev tree `zpool_create()` takes;
//! - [`encryption`]: the encryption a dataset is made with;
//! - [`state`]: a pool's state, read from the configuration libzfs
//!   answers -- the one reading every reader of a pool's health takes;
//! - [`history`]: a pool's history, as typed records;
//! - [`pin`]: the one OpenZFS release atomos builds, links and ships;
//! - [`names`]: a dataset's, a snapshot's and a bookmark's name, a hold's
//!   tag and a user property's name, each checked as ZFS checks it;
//! - [`answer`], [`bookmarks`], [`holds`]: what the calls of snapshots,
//!   bookmarks and holds answer, read as typed values;
//! - [`delegation`]: the permissions atomos delegates, a grant of them,
//!   and the grants ZFS answers read back;
//! - [`resume`]: a receive's resume token, held to its bounds and to the
//!   scope a sender serves.
//!
//! Every name of ZFS's here is the one OpenZFS 2.4.5's headers give it,
//! the release atomos pins ([`pin`]).

#![forbid(unsafe_code)]

pub mod answer;
pub mod bookmarks;
pub mod delegation;
pub mod encryption;
pub mod history;
pub mod holds;
pub mod names;
pub mod nvlist;
pub mod pin;
pub mod resume;
pub mod state;
pub mod vdev;
