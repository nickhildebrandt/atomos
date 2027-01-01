// SPDX-License-Identifier: Apache-2.0

//! What a container that asked for the device is given (`Allocate`,
//! decision 0386): the device node `/dev/kvm`, at the same path in the
//! container, to read and write -- the API's `DeviceSpec`. The API's
//! answer for a container may also carry mounts, which are `hostPath`s by
//! another name, environment variables, annotations and CDI devices;
//! [`ContainerAllocation`] has no field for any of them, so this plugin's
//! answer holds device nodes alone and never a mount (a construction,
//! REQ-DEVICEPLUGIN-3). How the container runtime makes the node in the
//! container is the runtime's -- a device of the container's own device
//! cgroup, or, in a pod of its own user namespace (`hostUsers: false`), a
//! bind of the host's node -- and no property of the plugin's.
//!
//! A container that asked for several devices is given the node once: it
//! is one node, and one container's devices are made once each. A
//! request is refused whole where it names a device the plugin never
//! advertised, or where the kernel's device is not there: the kubelet
//! then refuses the pod at its admission, and says why.
//!
//! ```
//! use atomos_device_plugin::allocation::{self, Error};
//! use atomos_device_plugin::kvm::{Absence, Presence};
//!
//! let asked = [vec!["kvm-3".to_owned()]];
//! let absent = Presence::Absent(Absence::Missing);
//! assert_eq!(
//!     allocation::allocate(&asked, &absent),
//!     Err(Error::Absent(Absence::Missing))
//! );
//! ```

use crate::advertised::{self, Identifier};
use crate::kvm::{self, Absence, Presence};

/// A device node made in a container (the API's `DeviceSpec`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct DeviceNode {
    /// Where it is in the container (`container_path`).
    pub container_path: &'static str,
    /// Which node of the host it is (`host_path`).
    pub host_path: &'static str,
    /// What the container may do with it, in the cgroup's device
    /// controller's letters (`permissions`): `r` read and `w` write.
    pub permissions: &'static str,
}

/// The one node every container that asked is given: `/dev/kvm` at its
/// own path, to read and write, as KVM's `ioctl(2)`s need, and not to
/// make (`m`), which nothing in a job does.
pub const KVM: DeviceNode = DeviceNode {
    container_path: kvm::PATH,
    host_path: kvm::PATH,
    permissions: "rw",
};

/// What one container is given (the API's `ContainerAllocateResponse`,
/// of which this plugin fills `devices` alone).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct ContainerAllocation {
    /// The device nodes made in it (`devices`).
    pub devices: Vec<DeviceNode>,
}

atomos_error::error! {
    /// Why a request was refused.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// A container asked for a device the plugin never advertised.
        #[error("a container asked for a device this plugin does not advertise")]
        Unadvertised(#[source] advertised::Error),
        /// The kernel's device is not there.
        #[error("no container is given /dev/kvm")]
        Absent(#[source] Absence),
    }
}

/// What each container of `containers`, each the identifiers it asked
/// for, is given where the device is `presence`: one answer per
/// container, in their order -- [`KVM`] where it asked for one device or
/// more, nothing where it asked for none.
///
/// # Errors
///
/// [`Error::Unadvertised`] where an identifier is none the plugin
/// advertises, and [`Error::Absent`] where the device is not there.
pub fn allocate(
    containers: &[Vec<String>],
    presence: &Presence,
) -> Result<Vec<ContainerAllocation>, Error> {
    for identifier in containers.iter().flatten() {
        identifier
            .parse::<Identifier>()
            .map_err(Error::Unadvertised)?;
    }
    if let Presence::Absent(absence) = presence {
        return Err(Error::Absent(*absence));
    }
    Ok(containers
        .iter()
        .map(|asked| ContainerAllocation {
            devices: if asked.is_empty() {
                Vec::new()
            } else {
                vec![KVM]
            },
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{ContainerAllocation, Error, KVM, allocate};
    use crate::advertised::{Identifier, MOST_PODS};
    use crate::kvm::{Absence, Presence};

    /// Verifies: REQ-DEVICEPLUGIN-3. Technique: partition, containers
    /// that asked for one device, several and none. Oracle:
    /// specification, the device-plugin API's `AllocateResponse`: one
    /// `ContainerAllocateResponse` per `ContainerAllocateRequest`, in
    /// order; the node `/dev/kvm` read and written.
    #[test]
    fn a_container_that_asked_is_given_dev_kvm_and_nothing_else() {
        assert_eq!(
            (KVM.container_path, KVM.host_path, KVM.permissions),
            ("/dev/kvm", "/dev/kvm", "rw")
        );
        let asked = [
            vec!["kvm-0".to_owned()],
            vec!["kvm-1".to_owned(), "kvm-109".to_owned()],
            Vec::new(),
        ];
        assert_eq!(
            allocate(&asked, &Presence::Present),
            Ok(vec![
                ContainerAllocation { devices: vec![KVM] },
                ContainerAllocation { devices: vec![KVM] },
                ContainerAllocation {
                    devices: Vec::new()
                },
            ])
        );
        assert_eq!(allocate(&[], &Presence::Present), Ok(Vec::new()));
    }

    /// Verifies: REQ-DEVICEPLUGIN-3. Technique: partition, an identifier
    /// never advertised and the device absent, alone and together.
    /// Oracle: specification, decision 0386: a request the plugin cannot
    /// meet is refused whole, its first cause said.
    #[test]
    fn a_request_the_plugin_cannot_meet_is_refused_whole() {
        let unadvertised = [vec!["kvm-0".to_owned()], vec!["kvm-110".to_owned()]];
        let refused = allocate(&unadvertised, &Presence::Present).expect_err("refused");
        assert_eq!(
            refused,
            Error::Unadvertised("kvm-110".parse::<Identifier>().expect_err("not advertised"))
        );
        assert_eq!(
            atomos_error::said(&refused),
            "a container asked for a device this plugin does not advertise: \"kvm-110\" is no \
             device this plugin advertises"
        );
        // An unknown identifier is said before the device's absence.
        assert_eq!(
            allocate(&unadvertised, &Presence::Absent(Absence::Missing)),
            Err(Error::Unadvertised(
                "kvm-110".parse::<Identifier>().expect_err("not advertised")
            ))
        );
        let refused = allocate(
            &[vec!["kvm-5".to_owned()]],
            &Presence::Absent(Absence::NoCharacterDevice),
        )
        .expect_err("refused");
        assert_eq!(refused, Error::Absent(Absence::NoCharacterDevice));
        assert_eq!(
            atomos_error::said(&refused),
            "no container is given /dev/kvm: /dev/kvm is no character device"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-DEVICEPLUGIN-3. Technique: property,
        /// decision-table, every request of identifiers advertised and not
        /// with the device there and not. Oracle: specification, decision
        /// 0386 point 6: a request naming a device never advertised is
        /// refused by the first such, else one where the device is absent,
        /// else every container is answered in order, with the node alone
        /// exactly where it asked.
        #[test]
        fn every_request_is_answered_or_refused_as_the_decision_says(
            asked in prop::collection::vec(prop::collection::vec(0_u32..130, 0..4), 0..8),
            present in any::<bool>(),
        ) {
            let containers: Vec<Vec<String>> = asked
                .iter()
                .map(|numbers| numbers.iter().map(|number| format!("kvm-{number}")).collect())
                .collect();
            let presence = if present {
                Presence::Present
            } else {
                Presence::Absent(Absence::Missing)
            };
            let given = allocate(&containers, &presence);
            let unadvertised = asked.iter().flatten().find(|number| **number >= MOST_PODS);
            match (unadvertised, present) {
                (Some(number), _) => {
                    let text = format!("kvm-{number}");
                    prop_assert_eq!(
                        given,
                        Err(Error::Unadvertised(
                            text.parse::<Identifier>().expect_err("not advertised")
                        ))
                    );
                }
                (None, false) => prop_assert_eq!(given, Err(Error::Absent(Absence::Missing))),
                (None, true) => {
                    let given = given.expect("allocated");
                    prop_assert_eq!(given.len(), containers.len());
                    for (container, allocation) in containers.iter().zip(&given) {
                        let expected = if container.is_empty() { Vec::new() } else { vec![KVM] };
                        prop_assert_eq!(&allocation.devices, &expected);
                    }
                }
            }
        }
    }
}
