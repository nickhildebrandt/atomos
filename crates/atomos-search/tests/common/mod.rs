// SPDX-License-Identifier: Apache-2.0

//! What the search's integration tests share: the shell's terms as the
//! bus carries them, and a file of the test's own, opened as the
//! descriptor the index and the feed are handed. A feed relayed as the
//! feed's service relays one is the feed's own tests'
//! (`atomos-search-feed`'s `tests/followed.rs`), which link the service.

#![allow(dead_code, reason = "each test file uses a part of what is shared")]

use std::fs;
use std::os::fd::OwnedFd;
use std::path::Path;

use atomos_dbus::signature::Type;
use atomos_dbus::value::{Array, Value};

/// An `as` of `texts`, as the shell passes its terms.
pub(crate) fn strings(texts: &[&str]) -> Value {
    Value::Array(
        Array::new(
            Type::String,
            texts.iter().map(|&text| text.into()).collect(),
        )
        .expect("an as"),
    )
}

/// The file or directory at `path`, opened for reading.
pub(crate) fn opened(path: &Path) -> OwnedFd {
    OwnedFd::from(fs::File::open(path).expect("the file"))
}
