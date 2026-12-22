// SPDX-License-Identifier: Apache-2.0

//! What the crate's integration tests share.

#![allow(dead_code, reason = "each test file uses a part of what is shared")]

use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash as _, Hasher as _};

use atomos_dns::name::Name;

/// `text` as a name, which it is.
pub(crate) fn name(text: &str) -> Name {
    text.parse().expect("a name")
}

/// How `name` hashes.
pub(crate) fn hashed(name: &Name) -> u64 {
    let mut hasher = DefaultHasher::new();
    name.hash(&mut hasher);
    hasher.finish()
}
