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
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Target {
    /// Installed to a local disk by the installer, which makes its pools
    /// there.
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

/// An artefact a build run produces: the UKI, and a virtual machine's disk
/// in the formats its hypervisor takes. Every other delivery is the
/// installer's (decision 0133): an installation's disks are written by
/// `atomos install`, its installer medium by `atomos installer write`, each
/// laid out in the sectors of the disk it goes onto.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Artefact {
    /// The Unified Kernel Image: the system itself, in one file.
    Uki,

    /// A virtual machine's disk: a qcow2 file with the UKI on its ESP and a
    /// partition per storage pool. QEMU's, libvirt's and Proxmox's format.
    Qcow2,

    /// The same disk as a VMDK, stream-optimised: VMware's and VirtualBox's,
    /// and what the clouds that import a VMware disk take.
    Vmdk,

    /// The same disk as a fixed VHD: Hyper-V's, and the only format Azure
    /// takes.
    Vhd,

    /// The same disk byte for byte, written sparse: what every hypervisor
    /// imports.
    Raw,
}

impl Artefact {
    /// Every artefact, in the order a configuration's documentation lists
    /// them.
    pub const ALL: [Self; 5] = [Self::Uki, Self::Qcow2, Self::Vmdk, Self::Vhd, Self::Raw];

    /// The name as the configuration spells it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Uki => "uki",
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
            Self::Qcow2 => "qcow2",
            Self::Vmdk => "vmdk",
            Self::Vhd => "vhd",
            Self::Raw => "img",
        }
    }

    /// Whether it is a disk, with the UKI on an ESP of its own: a virtual
    /// machine's, in a format its hypervisor takes, which a machine that is
    /// not virtual has no use for -- its disks are the installer's
    /// (decision 0133).
    #[must_use]
    pub fn is_disk(self) -> bool {
        self != Self::Uki
    }
}

/// What it is, as a person names it: `qcow2 disk image`.
impl std::fmt::Display for Artefact {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Uki => "unified kernel image",
            Self::Qcow2 => "qcow2 disk image",
            Self::Vmdk => "VMDK disk image",
            Self::Vhd => "VHD disk image",
            Self::Raw => "raw disk image",
        })
    }
}

/// The artefacts a build of `target` produces, `outputs` the ones the file
/// writes (Q-518, decision 0100): an installation's UKI, which is what the
/// machine boots and follows from the target -- its disks and its installer
/// medium the installer's (decision 0133); a virtual machine's disks, in the
/// formats its hypervisor takes, which only the file can say, and the check
/// of the file refuses it left out.
#[must_use]
pub fn artefacts(outputs: &[Spanned<Artefact>], target: Target) -> Vec<Artefact> {
    let follows = match target {
        Target::Installation => Some(Artefact::Uki),
        Target::Vm => None,
    };
    follows
        .into_iter()
        .chain(outputs.iter().map(|artefact| artefact.value))
        .collect()
}

/// `outputs` for `target`, written at `at`: a virtual machine's says the
/// disk format its hypervisor takes, a fact only the file knows (D4); an
/// installation's never names the UKI, which follows from the target.
///
/// # Errors
///
/// [`Error::Invalid`] at `target` where a virtual machine writes no
/// `outputs`, and at the UKI where an installation names it.
pub(crate) fn validate(
    path: &str,
    outputs: &[Spanned<Artefact>],
    target: &Spanned<Target>,
) -> Result<(), crate::error::Error> {
    let refuse = |location, problem: &str, expected: &str, found: String, remedy: &str| {
        Err(crate::error::Invalid {
            path: path.to_owned(),
            location,
            field: "outputs".to_owned(),
            problem: problem.to_owned(),
            expected: expected.to_owned(),
            found,
            remedy: remedy.to_owned(),
        }
        .at())
    };
    match target.value {
        Target::Vm if !outputs.iter().any(|artefact| artefact.value.is_disk()) => refuse(
            super::at(target),
            "a virtual machine whose disk's format is not written",
            "outputs: the formats its hypervisor takes -- [qcow2] for QEMU, libvirt and \
             Proxmox, [vmdk] for VMware and VirtualBox, [vhd] for Hyper-V and Azure, [raw] \
             for any",
            if outputs.is_empty() {
                "no outputs".to_owned()
            } else {
                "no disk among the outputs".to_owned()
            },
            "a virtual machine boots from its disk, and which format its hypervisor reads is \
             a fact of the hypervisor's, which atomos cannot know (Q-518, decision 0100)",
        ),
        Target::Installation => match outputs
            .iter()
            .find(|artefact| artefact.value == Artefact::Uki)
        {
            Some(uki) => refuse(
                super::at(uki),
                "the UKI written for an installation, which boots it whatever is written",
                "no outputs: an installation's disks are written by `atomos install`, its \
                 installer medium by `atomos installer write` (decision 0133)",
                "uki".to_owned(),
                "take it out: an installation's UKI follows from `target: installation`, and a \
                 consequence written is refused (Q-518, decision 0100)",
            ),
            None => Ok(()),
        },
        Target::Vm => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::Artefact;

    #[test]
    fn every_format_has_a_name_and_an_ending_of_its_own_and_says_what_it_is() {
        let every = Artefact::ALL;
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
            (5, 5, 5),
            "two files of one name, or two formats one description"
        );
        let disks: Vec<&str> = every
            .iter()
            .filter(|format| format.is_disk())
            .map(|format| format.word())
            .collect();
        assert_eq!(
            disks,
            ["qcow2", "vmdk", "vhd", "raw"],
            "every disk a build writes is a virtual machine's (decision 0133)"
        );
    }

    #[test]
    fn each_format_is_read_by_its_word_and_no_other() {
        let read = |word: &str| serde_saphyr::from_str::<Artefact>(word);
        for artefact in Artefact::ALL {
            assert_eq!(read(artefact.word()).expect("its word"), artefact);
        }
        // No former spelling before 1.0: `live_installer` is a word like any
        // other that names no format.
        for word in ["iso", "live_installer"] {
            let unknown = atomos_journal::said(&read(word).expect_err("no such format"));
            assert!(
                unknown.contains(&format!(
                    "unknown variant `{word}`, expected one of uki, qcow2, vmdk, vhd, raw"
                )),
                "{unknown}"
            );
        }
    }
}
