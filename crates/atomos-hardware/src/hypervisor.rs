// SPDX-License-Identifier: Apache-2.0

//! Whether a machine is a virtual one: the facts that are its host's --
//! its memory's error correction, its power, its disks' recording, its
//! processor's flaws -- are no machine's of its own to judge (decision 0099
//! as amended 2026-12-24; the study hardwarefitness, §3.2 and §3.3, C1).
//!
//! Each sign is a one-way veto: any one of them makes the machine a
//! virtual one. A hypervisor may hide each of them, so that none of them
//! makes a machine bare metal for certain, only probably -- which is why a
//! fact a virtual machine's host owns is judged only where no sign is
//! there, and a machine wrongly taken for a virtual one is told nothing
//! rather than something false.
//!
//! | Sign | Read from | Why it is the hypervisor's |
//! | --- | --- | --- |
//! | The processor's hypervisor bit | CPUID leaf 1, ECX bit 31 ([`crate::cpuid::Processor::hypervisor`]) | A processor answers it nought; a hypervisor sets it for its guests |
//! | The kernel's hypervisor directory | `sys/hypervisor/type` | The kernel makes it under Xen, the guest's interface to its host |
//! | Hyper-V's bus | `sys/bus/vmbus` | `hv_vmbus` registers it only where Hyper-V initialised its guest |
//! | The firmware's maker or product | `sys/class/dmi/id/{sys_vendor,product_name,board_vendor,bios_vendor}` | Each hypervisor's firmware writes its own name there ([`MAKERS`]) |

use std::path::Path;

/// What a virtual machine's firmware writes as its maker or product, each
/// as one of `sys_vendor`, `product_name`, `board_vendor` or `bios_vendor`
/// says it whole: QEMU's and KVM's `SeaBIOS` and `OVMF`, VMware's, Hyper-V's
/// (Microsoft's "Virtual Machine"), Xen's, VirtualBox's (innotek's),
/// Parallels', bhyve's and Bochs'. A name a real machine's maker also
/// writes is none of them: Microsoft's own as a maker names its Surface
/// devices too, so Hyper-V is told by its product.
pub const MAKERS: [&str; 10] = [
    "QEMU",
    "KVM",
    "VMware, Inc.",
    "Virtual Machine",
    "Xen",
    "innotek GmbH",
    "Parallels Software International Inc.",
    "BHYVE",
    "Bochs",
    "VirtualBox",
];

/// Where the kernel says a machine's firmware's names, under the root.
const IDENTIFIED: [&str; 4] = [
    "sys/class/dmi/id/sys_vendor",
    "sys/class/dmi/id/product_name",
    "sys/class/dmi/id/board_vendor",
    "sys/class/dmi/id/bios_vendor",
];

/// One sign that a machine is a virtual one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Sign {
    /// The processor sets the hypervisor bit.
    Processor,
    /// The kernel names a hypervisor in `sys/hypervisor/type`.
    Hypervisor,
    /// The kernel registered Hyper-V's bus.
    Vmbus,
    /// The firmware names a hypervisor in the file named.
    Firmware(&'static str),
}

/// As a person reads it: `the processor's hypervisor bit`, `the firmware's
/// product_name`.
impl std::fmt::Display for Sign {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Processor => formatter.write_str("the processor's hypervisor bit"),
            Self::Hypervisor => formatter.write_str("the kernel's /sys/hypervisor"),
            Self::Vmbus => formatter.write_str("Hyper-V's bus"),
            Self::Firmware(file) => write!(formatter, "the firmware's {file}"),
        }
    }
}

/// Every sign that the machine whose root is `root`, its processor setting
/// the hypervisor bit where `hypervisor` says so, is a virtual one: none on
/// a machine of its own, as far as anything tells.
#[must_use]
pub fn signs(root: &Path, hypervisor: bool) -> Vec<Sign> {
    let mut signs = Vec::new();
    if hypervisor {
        signs.push(Sign::Processor);
    }
    if root.join("sys/hypervisor/type").is_file() {
        signs.push(Sign::Hypervisor);
    }
    if root.join("sys/bus/vmbus").is_dir() {
        signs.push(Sign::Vmbus);
    }
    for file in IDENTIFIED {
        // A file the firmware does not fill, or one that cannot be read, is
        // no sign: a veto is made by what is said, never by what is not.
        let Ok(Some(said)) = crate::inventory::said(&root.join(file)) else {
            continue;
        };
        if MAKERS
            .iter()
            .any(|maker| maker.as_bytes() == said.as_slice())
        {
            signs.push(Sign::Firmware(file.rsplit('/').next().unwrap_or(file)));
        }
    }
    signs
}

#[cfg(test)]
mod tests {
    use super::{Sign, signs};

    fn put(root: &std::path::Path, path: &str, contents: &str) {
        let at = root.join(path);
        std::fs::create_dir_all(at.parent().expect("a parent")).expect("made");
        std::fs::write(at, contents).expect("written");
    }

    /// Requirement: D-20261224-0220 (no false alarm) -- every sign of a
    /// hypervisor is a veto by itself. Technique: equivalence partitioning,
    /// each sign alone, all together and none. Oracle: the module's table.
    #[test]
    fn each_sign_alone_makes_a_virtual_machine_and_none_a_machine_of_its_own() {
        let bare = tempfile::tempdir().expect("a directory");
        put(bare.path(), "sys/class/dmi/id/sys_vendor", "ASUS\n");
        put(bare.path(), "sys/class/dmi/id/product_name", "\n");
        assert_eq!(signs(bare.path(), false), []);
        assert_eq!(signs(bare.path(), true), [Sign::Processor]);
        let xen = tempfile::tempdir().expect("a directory");
        put(xen.path(), "sys/hypervisor/type", "xen\n");
        assert_eq!(signs(xen.path(), false), [Sign::Hypervisor]);
        let hyperv = tempfile::tempdir().expect("a directory");
        std::fs::create_dir_all(hyperv.path().join("sys/bus/vmbus/devices")).expect("made");
        put(
            hyperv.path(),
            "sys/class/dmi/id/sys_vendor",
            "Microsoft Corporation\n",
        );
        put(
            hyperv.path(),
            "sys/class/dmi/id/product_name",
            "Virtual Machine\n",
        );
        assert_eq!(
            signs(hyperv.path(), true),
            [Sign::Processor, Sign::Vmbus, Sign::Firmware("product_name")]
        );
        // A file that cannot be read is no sign.
        let unreadable = tempfile::tempdir().expect("a directory");
        std::fs::create_dir_all(unreadable.path().join("sys/class/dmi/id/bios_vendor"))
            .expect("made");
        put(unreadable.path(), "sys/class/dmi/id/board_vendor", "QEMU\n");
        assert_eq!(
            signs(unreadable.path(), false),
            [Sign::Firmware("board_vendor")]
        );
        // Each said as a person reads it.
        assert_eq!(
            [
                Sign::Processor,
                Sign::Hypervisor,
                Sign::Vmbus,
                Sign::Firmware("sys_vendor")
            ]
            .map(|sign| sign.to_string()),
            [
                "the processor's hypervisor bit",
                "the kernel's /sys/hypervisor",
                "Hyper-V's bus",
                "the firmware's sys_vendor"
            ]
        );
    }
}
