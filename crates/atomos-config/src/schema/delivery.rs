// SPDX-License-Identifier: Apache-2.0

//! Where the system is going, and what a build run produces.
//!
//! `target` decides first-boot behaviour, because the two cases differ in
//! whether there is anywhere to remember that first boot already happened.
//! `output` sits last in the file on purpose: it is the last thing a reader
//! wants to know, after what the system *is*.

use serde::Deserialize;
use serde_saphyr::Spanned;

/// How this system reaches the machine it runs on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Target {
    /// Installed to a local disk. First-boot work runs once and is remembered
    /// by a marker on that disk.
    #[default]
    Installation,

    /// Booted over the network, with no local state. First-boot work runs on
    /// every boot, because there is nowhere to record that it did not need to.
    NetworkBoot,

    /// A virtual machine: its disk, in whichever formats `output` names,
    /// `virtio` hardware, the console on the serial line. First-boot work is remembered when the disk has a data
    /// partition to remember it on, and repeats when it has none (§14a).
    Vm,
}

impl Target {
    /// The name as the configuration spells it.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Installation => "installation",
            Self::NetworkBoot => "network_boot",
            Self::Vm => "vm",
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
    pub fn as_str(self) -> &'static str {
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

    /// What it is, as a person names it: `qcow2 disk image`.
    #[must_use]
    pub fn described(self) -> &'static str {
        match self {
            Self::Uki => "unified kernel image",
            Self::LiveInstaller => "live installer medium",
            Self::Qcow2 => "qcow2 disk image",
            Self::Vmdk => "VMDK disk image",
            Self::Vhd => "VHD disk image",
            Self::Raw => "raw disk image",
        }
    }
}

/// The artefacts produced when `output` is not written, for every target but
/// a virtual machine.
pub const DEFAULT_OUTPUT: &[Artefact] = &[Artefact::Uki];

/// The artefacts produced for a virtual machine when `output` is not written.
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
            Target::Installation | Target::NetworkBoot => DEFAULT_OUTPUT.to_vec(),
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
        let mut names: Vec<&str> = every.iter().map(|format| format.as_str()).collect();
        let mut endings: Vec<&str> = every.iter().map(|format| format.extension()).collect();
        let mut described: Vec<&str> = every.iter().map(|format| format.described()).collect();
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
            .map(|format| format.as_str())
            .collect();
        assert_eq!(disks, ["qcow2", "vmdk", "vhd", "raw"]);
        assert!(
            !Artefact::Raw.is_virtual_disk(),
            "a raw disk fits every target"
        );
    }
}
