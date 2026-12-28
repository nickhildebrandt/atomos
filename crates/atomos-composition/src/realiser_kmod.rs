// SPDX-License-Identifier: Apache-2.0

//! The kernel module's realiser (decision 0275 points 1 and 2, as amended
//! on 2026-12-28; roadmap M3.138), a set at a time: every module an
//! instance has loaded at boot a line of its file of `modules-load.d`, and
//! the options it gives a module a line `options <module> <options>` of
//! its file of `modprobe.d`, each in the order of the modules' names. A
//! module's presence and its options are two objects (the vocabulary's
//! aspects), so one instance may say both of one module. It reads nothing.
//!
//! A blocked module is refused: `blacklist` in modprobe.d(5) only keeps a
//! module from loading for an alias, and its `install` line runs a command
//! through a shell, so that a module is kept from loading however it is
//! asked for only by the kernel's command line (`module_blacklist=`, the
//! command line's owner's to write; roadmap M3.141).

use atomos_objects::{Aspect, KernelDirectory, Object};

use crate::declaration::Resource;
use crate::kernel_files::{Placed, realised};
use crate::node::ResourceKind;
use crate::realise::{Instance, Patch, Refusal};
use crate::resource::{KernelModule, Setting};

/// The files of `modules-load.d` and `modprobe.d` `instance`'s
/// `resources`, its modules' settings, make.
///
/// # Errors
///
/// [`Refusal::Mixed`] for a resource of another kind, and
/// [`Refusal::Unmet`] for a blocked module and for two options of one
/// module.
pub(crate) fn realise(instance: &Instance, resources: &[Resource]) -> Result<Patch, Refusal> {
    realised(instance, resources, placed)
}

/// The line a module's setting is in its instance's file of its directory.
fn placed(instance: &Instance, resource: &Resource) -> Result<Placed, Refusal> {
    let Resource::KernelModule(KernelModule { name, setting }) = resource else {
        return Err(Refusal::Mixed {
            kind: ResourceKind::KernelModule,
            resource: resource.canonical(),
        });
    };
    let object = |aspect| Object::KernelModule {
        name: name.clone(),
        aspect,
    };
    match setting {
        Setting::Load => Ok(Placed {
            directory: KernelDirectory::ModulesLoad,
            object: object(Aspect::Presence),
            line: name.to_string(),
        }),
        Setting::Options(options) => Ok(Placed {
            directory: KernelDirectory::Modprobe,
            object: object(Aspect::Options),
            line: format!("options {name} {options}"),
        }),
        Setting::Block => Err(Refusal::Unmet(format!(
            "{} is no line of {}'s {} files: a module is kept from loading however it is asked \
             for by the kernel's command line alone (module_blacklist=)",
            resource.canonical(),
            instance.name,
            ResourceKind::KernelModule.word(),
        ))),
    }
}

#[cfg(test)]
mod tests {
    use atomos_objects::{Line, Name, SysctlKey};

    use super::realise;
    use crate::declaration::Resource;
    use crate::node::ResourceKind;
    use crate::realise::{Instance, Refusal};
    use crate::resource::Sysctl;

    /// Verifies: REQ-RESOURCE-51. Technique: partition -- a resource of
    /// another kind handed to this realiser straight, past the registry,
    /// which refuses it before any realiser is asked. Oracle: decision 0275
    /// (one realiser a kind).
    #[test]
    fn a_resource_of_another_kind_is_no_line_of_a_module_s_file() {
        let instance = Instance {
            name: Name::read("f").unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
            reason: Line::read("a test")
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        };
        let other = Resource::Sysctl(Sysctl {
            key: SysctlKey::read("kernel.sysrq")
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
            value: Line::read("0").unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        });
        assert_eq!(
            realise(&instance, std::slice::from_ref(&other)),
            Err(Refusal::Mixed {
                kind: ResourceKind::KernelModule,
                resource: other.canonical(),
            })
        );
    }
}
