// SPDX-License-Identifier: Apache-2.0

//! The kernel's settings as the composition's tests declare them: a
//! parameter set to a value and a module with its setting, each read from
//! its text.

use atomos_composition::Resource;
use atomos_composition::resource::{KernelModule, Setting, Sysctl};
use atomos_objects::{Line, ModuleName, SysctlKey};

/// The parameter `key` set to `value`; a text no reader takes fails the
/// test.
pub(crate) fn parameter(key: &str, value: &str) -> Resource {
    Resource::Sysctl(Sysctl {
        key: SysctlKey::read(key)
            .unwrap_or_else(|error| panic!("{key}: {}", atomos_error::said(&error))),
        value: Line::read(value)
            .unwrap_or_else(|error| panic!("{value}: {}", atomos_error::said(&error))),
    })
}

/// The module `name` with `setting`; a name no reader takes fails the test.
pub(crate) fn module(name: &str, setting: Setting) -> Resource {
    Resource::KernelModule(KernelModule {
        name: ModuleName::read(name)
            .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error))),
        setting,
    })
}
