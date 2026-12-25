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
//! - [`pin`]: the one OpenZFS release atomos builds, links and ships.
//!
//! Every name of ZFS's here is the one OpenZFS 2.4.5's headers give it,
//! the release atomos pins ([`pin`]).

#![forbid(unsafe_code)]

pub mod encryption;
pub mod history;
pub mod nvlist;
pub mod pin;
pub mod state;
pub mod vdev;
