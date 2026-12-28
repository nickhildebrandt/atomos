// SPDX-License-Identifier: Apache-2.0

//! The kernel parameter's realiser (decision 0275 points 1 and 2, as
//! amended on 2026-12-28; roadmap M3.138), a set at a time: every
//! parameter an instance declares, a line `<key> = <value>` each of its
//! file of `sysctl.d` ([`KernelDirectory::Sysctl`]), in the order of
//! their keys. It reads nothing.

use atomos_objects::{KernelDirectory, Object};

use crate::declaration::Resource;
use crate::kernel_files::{Placed, realised};
use crate::node::ResourceKind;
use crate::realise::{Instance, Patch, Refusal};
use crate::resource::Sysctl;

/// The file of `sysctl.d` `instance`'s `resources`, its parameters, make.
///
/// # Errors
///
/// [`Refusal::Mixed`] for a resource of another kind, and
/// [`Refusal::Unmet`] for two values of one key.
pub(crate) fn realise(instance: &Instance, resources: &[Resource]) -> Result<Patch, Refusal> {
    realised(instance, resources, placed)
}

/// The line a parameter is in its instance's file.
fn placed(_: &Instance, resource: &Resource) -> Result<Placed, Refusal> {
    let Resource::Sysctl(Sysctl { key, value }) = resource else {
        return Err(Refusal::Mixed {
            kind: ResourceKind::Sysctl,
            resource: resource.canonical(),
        });
    };
    Ok(Placed {
        directory: KernelDirectory::Sysctl,
        object: Object::Sysctl(key.clone()),
        line: format!("{key} = {value}"),
    })
}

#[cfg(test)]
mod tests {
    use atomos_objects::{Line, Name, NormalPath};

    use super::realise;
    use crate::declaration::Resource;
    use crate::node::ResourceKind;
    use crate::realise::{Instance, Refusal};

    /// Verifies: REQ-RESOURCE-51. Technique: partition -- a resource of
    /// another kind handed to this realiser straight, past the registry,
    /// which refuses it before any realiser is asked. Oracle: decision 0275
    /// (one realiser a kind).
    #[test]
    fn a_resource_of_another_kind_is_no_line_of_a_parameters_file() {
        let instance = Instance {
            name: Name::read("f").unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
            reason: Line::read("a test")
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error))),
        };
        let other = Resource::read("(boot-critical nftables.service)")
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(
            realise(&instance, std::slice::from_ref(&other)),
            Err(Refusal::Mixed {
                kind: ResourceKind::Sysctl,
                resource: other.canonical(),
            })
        );
        assert!(
            realise(&instance, &[])
                .unwrap_or_else(|refusal| panic!("{}", atomos_error::said(&refusal)))
                .entries()
                .get(
                    &NormalPath::read("/etc/sysctl.d/f.conf")
                        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
                )
                .is_none(),
            "no parameter, no file"
        );
    }
}
