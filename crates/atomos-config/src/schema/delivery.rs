// SPDX-License-Identifier: Apache-2.0

//! Where the system is going, and what a build run produces.
//!
//! `target` says how the image reaches its machine, and what a disk image of
//! it holds; whether anything outlives a boot is the pools' (Q-114), not the
//! target's. `outputs` sits last in the file on purpose: it is the last thing a
//! reader wants to know, after what the system *is*.

use serde::Deserialize;
use serde_saphyr::Spanned;

/// How this system reaches the machine it runs on: the one machine type
/// atomos supports, an x86-64 PC booting by UEFI from its disks (Q-405,
/// decision 0063), delivered by the installer or as a virtual machine's disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Target {
    /// Installed to a local disk by the installer, which makes its pools
    /// there.
    #[default]
    Installation,

    /// A virtual machine: its disk, in whichever formats `outputs` names,
    /// `virtio` hardware, the console on the serial line. Its pools are
    /// partitions of that disk (§14a).
    Vm,
}

impl Target {
    /// The name as the configuration spells it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Installation => "installation",
            Self::Vm => "vm",
        }
    }
}

/// What `target: network_boot`, the way a machine was booted over the
/// network until Q-404, is refused with: there is no network boot, and no
/// target means the same, so nothing is translated (Q-331).
const NETWORK_BOOT_REMOVED: &str = "network_boot is no target any more: no machine boots \
     over the network (Q-404, decision 0063). A machine boots from its own disk -- write \
     `installation`, the default, and install it, or `vm` for a virtual machine";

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

/// An artefact a build run produces.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Artefact {
    /// The Unified Kernel Image: the system itself, in one file.
    Uki,

    /// A bootable medium carrying the installer and this system's UKI.
    ///
    /// The UKI inside it is bit-identical to the one shipped on its own: one
    /// build run, one cache tree, not two builds of the same thing.
    LiveInstaller,

    /// A virtual machine's disk: a qcow2 file with the UKI on its ESP and a
    /// partition per storage pool. QEMU's, libvirt's and Proxmox's format.
    Qcow2,

    /// The same disk as a VMDK, stream-optimised: VMware's and VirtualBox's,
    /// and what the clouds that import a VMware disk take.
    Vmdk,

    /// The same disk as a fixed VHD: Hyper-V's, and the only format Azure
    /// takes.
    Vhd,

    /// The disk byte for byte, written sparse: what every hypervisor imports,
    /// and what `atomos write-image` puts onto a stick or a disk. For a target
    /// that is installed, it holds only the ESP: a boot stick, not an installed
    /// system -- the installer is what lays out the pools (Q-085).
    Raw,
}

impl Artefact {
    /// The name as the configuration spells it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Uki => "uki",
            Self::LiveInstaller => "live_installer",
            Self::Qcow2 => "qcow2",
            Self::Vmdk => "vmdk",
            Self::Vhd => "vhd",
            Self::Raw => "raw",
        }
    }

    /// The ending of its file.
    #[must_use]
    pub fn extension(self) -> &'static str {
        match self {
            Self::Uki => "efi",
            Self::LiveInstaller => "live.img",
            Self::Qcow2 => "qcow2",
            Self::Vmdk => "vmdk",
            Self::Vhd => "vhd",
            Self::Raw => "img",
        }
    }

    /// Whether it is a disk for a hypervisor -- a virtual machine's formats,
    /// which a machine that is not virtual has no use for.
    #[must_use]
    pub fn is_virtual_disk(self) -> bool {
        matches!(self, Self::Qcow2 | Self::Vmdk | Self::Vhd)
    }

    /// Whether it is a disk at all, with the UKI on an ESP of its own.
    #[must_use]
    pub fn is_disk(self) -> bool {
        self.is_virtual_disk() || self == Self::Raw
    }
}

/// What it is, as a person names it: `qcow2 disk image`.
impl std::fmt::Display for Artefact {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Uki => "unified kernel image",
            Self::LiveInstaller => "live installer medium",
            Self::Qcow2 => "qcow2 disk image",
            Self::Vmdk => "VMDK disk image",
            Self::Vhd => "VHD disk image",
            Self::Raw => "raw disk image",
        })
    }
}

/// The artefacts produced when `outputs` is not written, for an installation.
pub const DEFAULT_OUTPUT: &[Artefact] = &[Artefact::Uki];

/// The artefacts produced for a virtual machine when `outputs` is not written.
pub const DEFAULT_VM_OUTPUT: &[Artefact] = &[Artefact::Qcow2];

/// The artefacts this configuration produces, declared or defaulted.
///
/// The default follows from the target — a machine is booted from a UKI, a
/// virtual machine from its disk — and is one of the decisions printed when a
/// machine is built (§6a).
#[must_use]
pub fn artefacts(output: &[Spanned<Artefact>], target: Target) -> Vec<Artefact> {
    if output.is_empty() {
        return match target {
            Target::Vm => DEFAULT_VM_OUTPUT.to_vec(),
            Target::Installation => DEFAULT_OUTPUT.to_vec(),
        };
    }
    output.iter().map(|a| a.value).collect()
}

#[cfg(test)]
mod tests {
    use super::Artefact;

    #[test]
    fn every_format_has_a_name_and_an_ending_of_its_own_and_says_what_it_is() {
        let every = [
            Artefact::Uki,
            Artefact::LiveInstaller,
            Artefact::Qcow2,
            Artefact::Vmdk,
            Artefact::Vhd,
            Artefact::Raw,
        ];
        let mut names: Vec<&str> = every.iter().map(|format| format.word()).collect();
        let mut endings: Vec<&str> = every.iter().map(|format| format.extension()).collect();
        let mut described: Vec<String> = every.iter().map(ToString::to_string).collect();
        names.sort_unstable();
        names.dedup();
        endings.sort_unstable();
        endings.dedup();
        described.sort_unstable();
        described.dedup();
        assert_eq!(
            (names.len(), endings.len(), described.len()),
            (6, 6, 6),
            "two files of one name, or two formats one description"
        );
        let disks: Vec<&str> = every
            .iter()
            .filter(|format| format.is_disk())
            .map(|format| format.word())
            .collect();
        assert_eq!(disks, ["qcow2", "vmdk", "vhd", "raw"]);
        assert!(
            !Artefact::Raw.is_virtual_disk(),
            "a raw disk fits every target"
        );
    }
}
