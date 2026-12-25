// SPDX-License-Identifier: Apache-2.0

//! What the crate's integration tests share: a plugin made of a cluster's
//! name, a generation and a key of one byte repeated, and the parts it is
//! made of.

#![allow(dead_code, reason = "each test file uses a part of what is shared")]

use std::num::NonZeroU32;

use atomos_kms::key::{Cluster, Generation, Kek};
use atomos_kms::plugin::Plugin;
use atomos_secret::{KEY, SecretBox};

/// A key encryption key of `bytes`.
pub(crate) fn kek(bytes: [u8; KEY]) -> Kek {
    Kek::new(SecretBox::new(Box::new(bytes)))
}

/// The cluster named `name`.
pub(crate) fn cluster(name: &str) -> Cluster {
    Cluster::new(name).expect("a cluster's name")
}

/// Generation `number`.
pub(crate) fn generation(number: u32) -> Generation {
    Generation::new(NonZeroU32::new(number).expect("not 0"))
}

/// The plugin of `name`'s generation `number`, its key `key`.
pub(crate) fn plugin(name: &str, number: u32, key: [u8; KEY]) -> Plugin {
    Plugin::new(cluster(name), generation(number), &kek(key)).expect("a plugin")
}
