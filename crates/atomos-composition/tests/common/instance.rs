// SPDX-License-Identifier: Apache-2.0

//! An instance as the composition's tests declare one: the name and the
//! reason the files of a set's realisation carry.

use atomos_composition::realise::Instance;
use atomos_objects::{Line, Name};

/// The instance `name`, which declares because of a test; a name no reader
/// takes fails the test.
pub(crate) fn instance(name: &str) -> Instance {
    Instance {
        name: Name::read(name)
            .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error))),
        reason: Line::read("a test")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
    }
}
