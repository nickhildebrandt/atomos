// SPDX-License-Identifier: Apache-2.0

//! The devices the kubelet is told of (`ListAndWatch`, decision 0386).
//! The device plugin API counts devices: a pod requests a number of them,
//! and the kubelet hands out each to one container. `/dev/kvm` is one node
//! every pod may share, so the plugin advertises it as many times as the
//! kubelet runs pods at the most, [`MOST_PODS`], each under an identifier
//! of its own: the resource never bounds how many pods a node runs, which
//! their requests of processor and memory do.
//!
//! Every device is healthy where the kernel's KVM device is there, and
//! every device unhealthy where it is not: the kubelet then keeps the
//! node's capacity and counts none of it allocatable, so that a pod that
//! asks for the device waits for a node that has it -- the node's status
//! shows the capacity beside an allocatable of none, and the plugin says
//! the absence in its journal (the API's `Device` carries no reason). The
//! device has no affinity to a NUMA node, so none is said.
//!
//! ```
//! use atomos_device_plugin::advertised::{self, Health, MOST_PODS};
//! use atomos_device_plugin::kvm::{Absence, Presence};
//!
//! let devices = advertised::devices(&Presence::Absent(Absence::Missing));
//! assert_eq!(devices.len(), MOST_PODS as usize);
//! assert!(devices.iter().all(|device| device.health == Health::Unhealthy));
//! assert_eq!(devices[0].identifier.to_string(), "kvm-0");
//! ```

use std::fmt;
use std::str::FromStr;

use crate::kvm::Presence;

/// The most pods a kubelet runs: its `maxPods` (`KubeletConfiguration`,
/// `--max-pods`) at Kubernetes' default, 110, which atomos's configuration
/// of k3s does not set (`atomos-modules`' k3s module and `atomos-node`'s
/// drop-in of the kubelet's arguments). The API counts devices per
/// container; a job's pod asks for the device in one.
pub const MOST_PODS: u32 = 110;

/// What every identifier begins with.
const PREFIX: &str = "kvm-";

/// A device's health, as the API words it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Health {
    /// The device may be handed out (`Healthy`).
    Healthy,
    /// It may not (`Unhealthy`).
    Unhealthy,
}

impl Health {
    /// Every advertised device's health where the device is `presence`.
    #[must_use]
    pub const fn of(presence: &Presence) -> Self {
        match presence {
            Presence::Present => Self::Healthy,
            Presence::Absent(_) => Self::Unhealthy,
        }
    }

    /// The word the API says it by: its constants `Healthy` and
    /// `Unhealthy`.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Healthy => "Healthy",
            Self::Unhealthy => "Unhealthy",
        }
    }
}

/// An advertised device's identifier: `kvm-` and its number below
/// [`MOST_PODS`], in decimal without a leading zero. No other is made or
/// read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Identifier(u32);

impl Identifier {
    /// Every identifier, in order.
    pub fn every() -> impl Iterator<Item = Self> {
        (0..MOST_PODS).map(Self)
    }
}

impl fmt::Display for Identifier {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{PREFIX}{}", self.0)
    }
}

atomos_error::error! {
    /// A text that is no identifier of an advertised device: what the kubelet
    /// asked for and the plugin never advertised.
    #[error("{0:?} is no device this plugin advertises")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Error(String);
}

impl FromStr for Identifier {
    type Err = Error;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        text.strip_prefix(PREFIX)
            .filter(|digits| {
                !digits.is_empty()
                    && digits.bytes().all(|byte| byte.is_ascii_digit())
                    && (*digits == "0" || !digits.starts_with('0'))
            })
            .and_then(|digits| digits.parse().ok())
            .filter(|number| *number < MOST_PODS)
            .map(Self)
            .ok_or_else(|| Error(text.to_owned()))
    }
}

/// A device as the kubelet is told of it (the API's `Device`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Device {
    /// Its identifier (`ID`).
    pub identifier: Identifier,
    /// Its health (`health`).
    pub health: Health,
}

/// Every device the kubelet is told of where the device is `presence`:
/// [`MOST_PODS`] of them, in the order of their identifiers, each of the
/// device's one health.
#[must_use]
pub fn devices(presence: &Presence) -> Vec<Device> {
    let health = Health::of(presence);
    Identifier::every()
        .map(|identifier| Device { identifier, health })
        .collect()
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{Device, Error, Health, Identifier, MOST_PODS, devices};
    use crate::kvm::{Absence, Presence};

    /// Verifies: REQ-DEVICEPLUGIN-2. Technique: partition, the device
    /// present and each class of its absence. Oracle: specification, the
    /// device-plugin API's `ListAndWatchResponse`: a device counted per
    /// pod the kubelet runs, `Healthy` or `Unhealthy`.
    #[test]
    fn the_kubelet_is_told_of_as_many_devices_as_it_runs_pods_healthy_where_kvm_is_there() {
        let present = devices(&Presence::Present);
        assert_eq!(present.len(), 110);
        assert_eq!(MOST_PODS, 110);
        assert_eq!(
            present.first(),
            Some(&Device {
                identifier: Identifier(0),
                health: Health::Healthy
            })
        );
        assert_eq!(
            present.last().map(|device| device.identifier.to_string()),
            Some("kvm-109".to_owned())
        );
        assert!(
            present
                .iter()
                .all(|device| device.health == Health::Healthy)
        );
        for absence in [
            Absence::Missing,
            Absence::Unreadable(std::io::ErrorKind::PermissionDenied),
            Absence::NoCharacterDevice,
            Absence::OtherDevice { major: 1, minor: 3 },
        ] {
            let absent = devices(&Presence::Absent(absence));
            assert_eq!(
                absent
                    .iter()
                    .map(|device| device.identifier)
                    .collect::<Vec<_>>(),
                present
                    .iter()
                    .map(|device| device.identifier)
                    .collect::<Vec<_>>(),
                "{}",
                atomos_error::said(&absence)
            );
            assert!(
                absent
                    .iter()
                    .all(|device| device.health == Health::Unhealthy),
                "{}",
                atomos_error::said(&absence)
            );
        }
        assert_eq!(Health::Healthy.word(), "Healthy");
        assert_eq!(Health::Unhealthy.word(), "Unhealthy");
    }

    /// Verifies: REQ-DEVICEPLUGIN-3. Technique: boundary, the first and
    /// last identifier, one past it, and each malformed class. Oracle:
    /// specification, the identifiers advertised.
    #[test]
    fn only_an_advertised_identifier_is_read() {
        for (text, number) in [("kvm-0", 0), ("kvm-9", 9), ("kvm-10", 10), ("kvm-109", 109)] {
            assert_eq!(text.parse(), Ok(Identifier(number)), "{text}");
        }
        for text in [
            "kvm-110",
            "kvm-4294967296",
            "kvm-",
            "kvm-00",
            "kvm-01",
            "kvm-+1",
            "kvm--1",
            "kvm-1 ",
            "kvm1",
            "KVM-1",
            "",
            "gpu-1",
        ] {
            assert_eq!(
                text.parse::<Identifier>(),
                Err(Error(text.to_owned())),
                "{text}"
            );
        }
        assert_eq!(
            Error("kvm-110".to_owned()).to_string(),
            "\"kvm-110\" is no device this plugin advertises"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-DEVICEPLUGIN-3. Technique: property, every text.
        /// Oracle: invariant, a text is read exactly where it is the text
        /// of an advertised identifier, and reads back as itself.
        #[test]
        fn a_text_is_read_exactly_where_it_is_an_advertised_identifier(
            text in prop_oneof!["kvm-[0-9]{1,4}", ".{0,12}"]
        ) {
            let advertised = Identifier::every().any(|identifier| identifier.to_string() == text);
            match text.parse::<Identifier>() {
                Ok(identifier) => {
                    prop_assert!(advertised);
                    prop_assert_eq!(identifier.to_string(), text);
                }
                Err(error) => {
                    prop_assert!(!advertised);
                    prop_assert_eq!(error, Error(text));
                }
            }
        }
    }
}
