// SPDX-License-Identifier: Apache-2.0

//! Where the system is going.
//!
//! `target` says how the image reaches its machine; whether anything outlives
//! a boot is the pools' (Q-114), not the target's. What a build produces
//! follows from nothing written: the UKI and the system for its slot, of
//! every target alike. Every delivery is the installer's, laid out for its
//! destination (decisions 0133 and 0141): an installation's disks by
//! `atomos install`, its installer medium and a virtual machine's disk by
//! `atomos installer write`, as the one raw image every hypervisor imports.

use serde::Deserialize;

use crate::schema::registry::{Shape, Shaped, Value, Word};

/// The target atomos Setup, the installer every image carries, starts into
/// (storage design §9.1, decision 0260): the second profile of every
/// image's UKI names it on the kernel's line, `systemd.unit=`, and the
/// `setup` module writes it into every image. `atomos-init`'s
/// `boot::SETUP_TARGET`, held equal to it.
pub const SETUP_TARGET: &str = "atomos-setup.target";

/// How this system reaches the machine it runs on: the one machine type
/// atomos supports, an x86-64 PC booting by UEFI from its disks (Q-405,
/// decision 0063), delivered by the installer or as a virtual machine's disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    /// Installed to a local disk by the installer, which makes its pools
    /// there.
    Installation,

    /// A virtual machine: `virtio` hardware, the console on the serial line,
    /// its pools partitions of its own disk (§14a) -- which the installer
    /// writes as the one sparse raw image every hypervisor imports
    /// (`atomos installer write <file>.img <machine>`, decision 0141, Q-427).
    Vm,
}

/// Why a machine of the test world alone is never delivered: said by every
/// command that delivers one, and by `validate` where a machine that ships
/// would depend on one.
pub const TEST_WORLD_ALONE: &str = "a machine with `target: test_world` exists in the project's \
     test world alone (decision 0277 §5): `atomos test` builds and boots it, and nothing \
     publishes, installs or writes it, nor depends on it in the field";

impl Shaped for Target {
    const SHAPE: Shape = {
        let (Some(Self::Installation | Self::Vm | Self::TestWorld) | None) = None::<Self>;
        Shape::Value(Value::Word(&[
            Word {
                word: Self::Installation.word(),
                help: "Installed to a local disk by the installer, which makes its pools there.",
            },
            Word {
                word: Self::Vm.word(),
                help: "A virtual machine: `virtio` hardware, the console on the serial line, its \
                    pools partitions of its own disk (\u{a7}14a) -- which the installer writes as \
                    the one sparse raw image every hypervisor imports (`atomos installer write \
                    <file>.img <machine>`, decision 0141, Q-427).",
            },
            Word {
                word: Self::TestWorld.word(),
                help: "A machine of the project's test world alone (decision 0277 \u{a7}5): built \
                    like every machine and booted by `atomos test` alone, a client that runs a \
                    person's own suites against the machines under test. Never delivered: \
                    `atomos publish`, `atomos installer write` and `atomos install` refuse it, \
                    and `validate` refuses a machine that ships naming it.",
            },
        ]))
    };
}

impl Target {
    /// The name as the configuration spells it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Installation => "installation",
            Self::Vm => "vm",
        }
    }
}

/// What `target: network_boot`, the way a machine was booted over the
/// network until Q-404, is refused with: there is no network boot, and no
/// target means the same.
const NETWORK_BOOT_REMOVED: &str = "network_boot is no target any more: no machine boots \
     over the network (Q-404, decision 0063). A machine boots from its own disk -- write \
     `installation`, and install it, or `vm` for a virtual machine";

impl<'de> Deserialize<'de> for Target {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let word = String::deserialize(deserializer)?;
        match word.as_str() {
            "installation" => Ok(Self::Installation),
            "vm" => Ok(Self::Vm),
            "network_boot" => Err(serde::de::Error::custom(NETWORK_BOOT_REMOVED)),
            _ => Err(serde::de::Error::unknown_variant(
                &word,
                &["installation", "vm"],
            )),
        }
    }
}
