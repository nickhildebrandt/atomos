// SPDX-License-Identifier: Apache-2.0

//! `devices-translated` (docs/boot/testd.md, REQ-PERIPHERAL-101): the IOMMU
//! translates what every PCI device of the machine reads and writes,
//! strictly -- asked of what the kernel made of its devices, never of the
//! words on its line: `iommu.passthrough=0` holds on a machine whose
//! integrated GPU Intel's driver leaves in a one-to-one domain
//! (`CONFIG_INTEL_IOMMU_DEFAULT_ON_INTGPU_OFF`, Debian's kernel), and
//! AMD's driver leaves every device that can take a PASID in one
//! (`amd_iommu_def_domain_type`) but one behind a port facing outward --
//! there the claim fails, as REQ-PERIPHERAL-101 leaves it open.
//!
//! | Read | From | Holds where |
//! | --- | --- | --- |
//! | The IOMMUs | `sys/class/iommu` | One at least, or the machine is a virtual one |
//! | Each device's group | `sys/bus/pci/devices/<device>/iommu_group`, a link to the group | Every device has one, but a host bridge and an IOMMU's own function |
//! | Each group's domain | `sys/kernel/iommu_groups/<n>/type` | `DMA` |
//!
//! A group's domain is the kernel's word for the domain its devices are
//! given by default (`iommu_group_show_type`, `drivers/iommu/iommu.c`,
//! Linux 6.12): `DMA` translates by the mappings the device's driver made,
//! each gone the moment it is taken back; `identity` lets the device reach
//! all memory as it is, untranslated; `DMA-FQ` keeps a mapping taken back
//! until a batch is flushed, the lazy mode `iommu.strict=1` refuses; and
//! `blocked` and `unmanaged`, which no kernel of the images gives a group by
//! default, fail as anything else would. A host bridge -- the root complex
//! -- and an IOMMU's own function master no DMA through an IOMMU, so a
//! kernel that puts them in no group leaves nothing untranslated.
//!
//! What the firmware did before the kernel -- a Thunderbolt domain's
//! `iommu_dma_protection` -- is not asked: it is the firmware's, not the
//! image's, and its absence a finding of the machine's posture
//! (REQ-PERIPHERAL-103), never a failed claim.
//!
//! A machine with no IOMMU holds the claim only where a sign says it is a
//! virtual one ([`atomos_hardware::hypervisor`]): what its devices reach is
//! its host's to contain, and the answer names it a virtual one by its
//! signs. A machine of its own without one fails.

use std::path::Path;

use crate::answer::Answer;

/// The kind it answers.
pub(crate) const KIND: &str = "devices-translated";

/// Where the kernel lists the IOMMUs it registered, under the root.
const IOMMUS: &str = "sys/class/iommu";

/// Where the kernel lists the PCI devices, under the root.
const DEVICES: &str = "sys/bus/pci/devices";

/// Where the kernel keeps each IOMMU group, under the root.
const GROUPS: &str = "sys/kernel/iommu_groups";

/// The one domain that translates what a device reads and writes,
/// strictly.
const TRANSLATED: &str = "DMA";

/// The classes of the devices that master no DMA through an IOMMU, as the
/// kernel's `class` begins: a host bridge (`0x0600`) and an IOMMU
/// (`0x0806`).
const MASTERING_NONE: [&str; 2] = ["0x0600", "0x0806"];

/// `devices-translated` asked with `fields`: none where there are any.
pub(crate) fn about(kind: &str, fields: &[&str]) -> Option<Answer> {
    match (kind, fields) {
        (KIND, []) => Some(answer(
            Path::new("/"),
            atomos_hardware::cpuid::Processor::detected().hypervisor,
        )),
        _ => None,
    }
}

/// What the kernel of the machine under `root` made of its devices,
/// judged; its processor setting the hypervisor bit where `hypervisor`
/// says so.
fn answer(root: &Path, hypervisor: bool) -> Answer {
    match Machine::read(root) {
        Ok(machine) => judged(
            &machine,
            &atomos_hardware::hypervisor::signs(root, hypervisor),
        ),
        Err(why) => Answer::Failed(why),
    }
}

/// One PCI device, as the kernel grouped it.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Device {
    /// Its address: `0000:00:02.0`.
    address: String,
    /// Its class, as the kernel says it: `0x030000`.
    class: String,
    /// Its group and that group's domain, where it is in one.
    group: Option<(String, String)>,
}

/// What the kernel made of a machine's devices.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Machine {
    /// The IOMMUs it registered, by their names.
    iommus: Vec<String>,
    /// Every PCI device, by its address.
    devices: Vec<Device>,
}

impl Machine {
    /// What the kernel of the machine under `root` says, each list by its
    /// names in order.
    ///
    /// # Errors
    ///
    /// A directory or a file the kernel makes that could not be read, said
    /// with why; the IOMMUs' directory, which the kernel makes only where
    /// it registered one, read as empty where it is not there.
    fn read(root: &Path) -> Result<Self, String> {
        let iommus = names(&root.join(IOMMUS), true)?;
        let devices = names(&root.join(DEVICES), false)?
            .into_iter()
            .map(|address| device(root, address))
            .collect::<Result<_, _>>()?;
        Ok(Self { iommus, devices })
    }
}

/// The names in the directory `at`, in order, by the hardware reader's
/// one listing ([`atomos_hardware::inventory::entries`]): none where it is
/// not there and `may_lack` says a machine may lack it.
fn names(at: &Path, may_lack: bool) -> Result<Vec<String>, String> {
    atomos_hardware::inventory::entries(at, may_lack)
        .map(|names| {
            names
                .into_iter()
                .map(|name| name.to_string_lossy().into_owned())
                .collect()
        })
        .map_err(|error| atomos_error::said(&error))
}

/// The file at `path`, trimmed.
fn read(path: &Path) -> Result<String, String> {
    std::fs::read_to_string(path)
        .map(|said| said.trim().to_owned())
        .map_err(|error| format!("{}: {}", path.display(), atomos_error::said(&error)))
}

/// The device at `address` of the machine under `root`: its class, and its
/// group -- the last part of the link `iommu_group` -- with that group's
/// domain, where it has the link.
fn device(root: &Path, address: String) -> Result<Device, String> {
    let at = root.join(DEVICES).join(&address);
    let class = read(&at.join("class"))?;
    let link = at.join("iommu_group");
    let group = match std::fs::read_link(&link) {
        Ok(target) => {
            let group = target
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .ok_or_else(|| {
                    format!("{} names no group: {}", link.display(), target.display())
                })?;
            let domain = read(&root.join(GROUPS).join(&group).join("type"))?;
            Some((group, domain))
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => {
            return Err(format!(
                "{}: {}",
                link.display(),
                atomos_error::said(&error)
            ));
        }
    };
    Ok(Device {
        address,
        class,
        group,
    })
}

/// Whether `machine`, a virtual one by `signs` where there are any, has
/// every device translated, strictly; said with every device it was judged
/// by.
fn judged(machine: &Machine, signs: &[atomos_hardware::hypervisor::Sign]) -> Answer {
    if machine.iommus.is_empty() {
        if signs.is_empty() {
            return Answer::Failed(format!(
                "no IOMMU translates on this machine of its own: the kernel registered none in \
                 /{IOMMUS}, so each of its {} PCI devices reaches all memory",
                machine.devices.len()
            ));
        }
        let named: Vec<String> = signs.iter().map(ToString::to_string).collect();
        return Answer::Measured(format!(
            "a virtual machine ({}) with no IOMMU: what its {} PCI devices reach is its host's \
             to contain",
            named.join(", "),
            machine.devices.len()
        ));
    }
    let mut failed = Vec::new();
    let mut seen = Vec::new();
    let mut apart = Vec::new();
    for device in &machine.devices {
        let Device { address, class, .. } = device;
        match &device.group {
            None if MASTERING_NONE.iter().any(|none| class.starts_with(none)) => {
                apart.push(format!("{address} (class {class})"));
            }
            None => failed.push(format!(
                "{address} (class {class}) is in no group: the IOMMU does not translate it"
            )),
            Some((group, domain)) if domain != TRANSLATED => {
                failed.push(format!(
                    "{address} (class {class}) is in group {group}, whose domain is `{domain}`: \
                     {}",
                    untranslated(domain)
                ));
            }
            Some((group, domain)) => seen.push(format!("{address} {group} {domain}")),
        }
    }
    if seen.is_empty() && failed.is_empty() {
        return Answer::Failed(format!(
            "{} registered, and no PCI device in a group to judge",
            machine.iommus.join(", ")
        ));
    }
    if !failed.is_empty() {
        return Answer::Failed(failed.join("; "));
    }
    let apart = if apart.is_empty() {
        String::new()
    } else {
        format!("; in no group, mastering no DMA: {}", apart.join(", "))
    };
    Answer::Measured(format!(
        "{} translates every device: {}{apart}",
        machine.iommus.join(", "),
        seen.join(", ")
    ))
}

/// Why a device in a group of `domain`, one that is not the strict
/// translating one, is not protected.
fn untranslated(domain: &str) -> &'static str {
    match domain {
        "identity" => "it reaches all memory, untranslated",
        "DMA-FQ" => "a mapping taken back from it stays until a batch is flushed",
        _ => "no domain the kernel gives a group by default to translate it, strictly",
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_hardware::hypervisor::Sign;

    use super::{Answer, KIND, about, answer};

    /// A device as [`grouped_tree`] lays it out: its address, its class, and its
    /// group with the group's domain where it is in one.
    type Grouped<'a> = (&'a str, &'a str, Option<(&'a str, &'a str)>);

    /// A machine's tree under a directory of the test's own: an IOMMU
    /// named in `iommus`, and each device of `devices` as the kernel lays
    /// it out, its device's link into `sys/devices/pci0000:00` and its
    /// group's into `sys/kernel/iommu_groups`.
    fn grouped_tree(iommus: &[&str], devices: &[Grouped<'_>]) -> tempfile::TempDir {
        let root = tempfile::tempdir().expect("a directory");
        let at = |relative: &str| root.path().join(relative);
        std::fs::create_dir_all(at("sys/bus/pci/devices")).expect("made");
        for iommu in iommus {
            std::fs::create_dir_all(at(&format!("sys/class/iommu/{iommu}"))).expect("made");
        }
        for (address, class, group) in devices {
            let device = at(&format!("sys/devices/pci0000:00/{address}"));
            std::fs::create_dir_all(&device).expect("made");
            std::fs::write(device.join("class"), format!("{class}\n")).expect("written");
            std::os::unix::fs::symlink(
                format!("../../../devices/pci0000:00/{address}"),
                at(&format!("sys/bus/pci/devices/{address}")),
            )
            .expect("linked");
            if let Some((group, domain)) = group {
                let place = at(&format!("sys/kernel/iommu_groups/{group}"));
                std::fs::create_dir_all(&place).expect("made");
                std::fs::write(place.join("type"), format!("{domain}\n")).expect("written");
                std::os::unix::fs::symlink(
                    format!("../../../kernel/iommu_groups/{group}"),
                    device.join("iommu_group"),
                )
                .expect("linked");
            }
        }
        root
    }

    /// The machine under `root`, judged as one of its own, or as a virtual
    /// one by the firmware's sign where `virtual_one` says so.
    fn judged_at(root: &Path, virtual_one: bool) -> Answer {
        if virtual_one {
            std::fs::create_dir_all(root.join("sys/class/dmi/id")).expect("made");
            std::fs::write(root.join("sys/class/dmi/id/sys_vendor"), "QEMU\n").expect("written");
        }
        answer(root, false)
    }

    /// The devices QEMU's Q35 machine with Intel's IOMMU shows, each in the
    /// group and the domain Linux 6.12 gave it on the image's line
    /// (measurement 0536): the host bridge, a root port, the chipset's
    /// three functions in one group, and a disk behind the port.
    const QEMU: [Grouped<'static>; 6] = [
        ("0000:00:00.0", "0x060000", Some(("0", "DMA"))),
        ("0000:00:10.0", "0x060400", Some(("1", "DMA"))),
        ("0000:00:1f.0", "0x060100", Some(("2", "DMA"))),
        ("0000:00:1f.2", "0x010601", Some(("2", "DMA"))),
        ("0000:00:1f.3", "0x0c0500", Some(("2", "DMA"))),
        ("0000:01:00.0", "0x010000", Some(("3", "DMA"))),
    ];

    /// The test laptop's 22 devices as Debian's kernel grouped them on a
    /// line without `intel_iommu=on` (measurement 0536): its integrated
    /// GPU, `0000:00:02.0`, in a one-to-one domain.
    const LAPTOP: [Grouped<'static>; 22] = [
        ("0000:00:00.0", "0x060000", Some(("1", "DMA"))),
        ("0000:00:02.0", "0x030000", Some(("0", "identity"))),
        ("0000:00:04.0", "0x118000", Some(("2", "DMA"))),
        ("0000:00:06.0", "0x060400", Some(("3", "DMA"))),
        ("0000:00:06.2", "0x060400", Some(("4", "DMA"))),
        ("0000:00:07.0", "0x060400", Some(("5", "DMA"))),
        ("0000:00:08.0", "0x088000", Some(("6", "DMA"))),
        ("0000:00:0d.0", "0x0c0330", Some(("7", "DMA"))),
        ("0000:00:0d.2", "0x0c0340", Some(("7", "DMA"))),
        ("0000:00:14.0", "0x0c0330", Some(("8", "DMA"))),
        ("0000:00:14.2", "0x050000", Some(("8", "DMA"))),
        ("0000:00:14.3", "0x028000", Some(("9", "DMA"))),
        ("0000:00:15.0", "0x0c8000", Some(("10", "DMA"))),
        ("0000:00:16.0", "0x078000", Some(("11", "DMA"))),
        ("0000:00:1e.0", "0x078000", Some(("12", "DMA"))),
        ("0000:00:1e.2", "0x0c8000", Some(("12", "DMA"))),
        ("0000:00:1f.0", "0x060100", Some(("13", "DMA"))),
        ("0000:00:1f.3", "0x040100", Some(("13", "DMA"))),
        ("0000:00:1f.4", "0x0c0500", Some(("13", "DMA"))),
        ("0000:00:1f.5", "0x0c8000", Some(("13", "DMA"))),
        ("0000:00:1f.6", "0x020000", Some(("13", "DMA"))),
        ("0000:02:00.0", "0x010802", Some(("14", "DMA"))),
    ];

    /// Verifies: REQ-PERIPHERAL-101, class P. Oracle: the groups Linux 6.12
    /// made on QEMU's machine with the image's line (measurement 0536).
    #[test]
    fn every_device_in_a_strict_translating_group_holds_and_is_named() {
        let root = grouped_tree(&["dmar0"], &QEMU);
        let Answer::Measured(said) = judged_at(root.path(), false) else {
            panic!("judged");
        };
        assert_eq!(
            said,
            "dmar0 translates every device: 0000:00:00.0 0 DMA, 0000:00:10.0 1 DMA, \
             0000:00:1f.0 2 DMA, 0000:00:1f.2 2 DMA, 0000:00:1f.3 2 DMA, 0000:01:00.0 3 DMA"
        );
    }

    /// Verifies: REQ-PERIPHERAL-101, class P. Oracle: the test laptop's
    /// groups without `intel_iommu=on` (measurement 0536).
    #[test]
    fn the_test_laptop_without_the_word_fails_by_its_integrated_gpu_alone() {
        let root = grouped_tree(&["dmar0", "dmar1"], &LAPTOP);
        assert_eq!(
            judged_at(root.path(), false),
            Answer::Failed(
                "0000:00:02.0 (class 0x030000) is in group 0, whose domain is `identity`: it \
                 reaches all memory, untranslated"
                    .to_owned()
            )
        );
    }

    /// Verifies: REQ-PERIPHERAL-101, class P. Oracle: the domains
    /// `iommu_group_show_type` says (Linux 6.12), `DMA-FQ` measured on QEMU
    /// with `iommu.strict=0` (measurement 0536).
    #[test]
    fn a_lazy_domain_a_device_in_no_group_and_any_other_domain_each_fail() {
        let root = grouped_tree(
            &["dmar0"],
            &[
                ("0000:00:02.0", "0x030000", None),
                ("0000:00:14.0", "0x0c0330", Some(("3", "DMA-FQ"))),
                ("0000:00:16.0", "0x078000", Some(("4", "unmanaged"))),
            ],
        );
        assert_eq!(
            judged_at(root.path(), false),
            Answer::Failed(
                "0000:00:02.0 (class 0x030000) is in no group: the IOMMU does not translate it; \
                 0000:00:14.0 (class 0x0c0330) is in group 3, whose domain is `DMA-FQ`: a \
                 mapping taken back from it stays until a batch is flushed; 0000:00:16.0 \
                 (class 0x078000) is in group 4, whose domain is `unmanaged`: no domain the \
                 kernel gives a group by default to translate it, strictly"
                    .to_owned()
            )
        );
    }

    /// Verifies: REQ-PERIPHERAL-101, class P.
    #[test]
    fn a_host_bridge_and_an_iommu_s_own_function_in_no_group_are_named_apart() {
        let root = grouped_tree(
            &["ivhd0"],
            &[
                ("0000:00:00.0", "0x060000", None),
                ("0000:00:00.2", "0x080600", None),
                ("0000:00:08.1", "0x060400", Some(("2", "DMA"))),
            ],
        );
        assert_eq!(
            judged_at(root.path(), false),
            Answer::Measured(
                "ivhd0 translates every device: 0000:00:08.1 2 DMA; in no group, mastering no \
                 DMA: 0000:00:00.0 (class 0x060000), 0000:00:00.2 (class 0x080600)"
                    .to_owned()
            )
        );
        // Without a device judged, nothing holds.
        let root = grouped_tree(&["ivhd0"], &[("0000:00:00.0", "0x060000", None)]);
        assert_eq!(
            judged_at(root.path(), false),
            Answer::Failed("ivhd0 registered, and no PCI device in a group to judge".to_owned())
        );
    }

    /// Verifies: REQ-PERIPHERAL-101, class P.
    #[test]
    fn no_iommu_fails_on_a_machine_of_its_own_and_holds_on_a_virtual_one() {
        let without = [
            ("0000:00:00.0", "0x060000", None),
            ("0000:00:01.0", "0x010000", None),
        ];
        let root = grouped_tree(&[], &without);
        assert_eq!(
            judged_at(root.path(), false),
            Answer::Failed(
                "no IOMMU translates on this machine of its own: the kernel registered none in \
                 /sys/class/iommu, so each of its 2 PCI devices reaches all memory"
                    .to_owned()
            )
        );
        // The processor's bit alone is a sign.
        assert_eq!(
            answer(root.path(), true),
            Answer::Measured(format!(
                "a virtual machine ({}) with no IOMMU: what its 2 PCI devices reach is its \
                 host's to contain",
                Sign::Processor
            ))
        );
        // And the firmware's name alone.
        assert_eq!(
            judged_at(root.path(), true),
            Answer::Measured(format!(
                "a virtual machine ({}) with no IOMMU: what its 2 PCI devices reach is its \
                 host's to contain",
                Sign::Firmware("sys_vendor")
            ))
        );
    }

    #[test]
    fn what_the_kernel_makes_on_every_machine_is_read_or_the_claim_fails() {
        // No PCI devices' directory: no machine the kernel runs on.
        let root = tempfile::tempdir().expect("a directory");
        let Answer::Failed(why) = answer(root.path(), false) else {
            panic!("refused");
        };
        assert!(why.contains("sys/bus/pci/devices"), "{why}");
        // A device's class and a group's domain, each missing, each said by
        // the path it is read at: a device's through its link.
        for (missing, said) in [
            (
                "sys/devices/pci0000:00/0000:00:00.0/class",
                "sys/bus/pci/devices/0000:00:00.0/class",
            ),
            (
                "sys/kernel/iommu_groups/0/type",
                "sys/kernel/iommu_groups/0/type",
            ),
        ] {
            let root = grouped_tree(
                &["dmar0"],
                &[("0000:00:00.0", "0x060000", Some(("0", "DMA")))],
            );
            std::fs::remove_file(root.path().join(missing)).expect("removed");
            let Answer::Failed(why) = answer(root.path(), false) else {
                panic!("refused without {missing}");
            };
            assert!(why.contains(said), "{why}");
        }
        // A device whose group link names no group, and one whose link
        // cannot be read for being no link.
        let root = grouped_tree(&["dmar0"], &[("0000:00:00.0", "0x060000", None)]);
        let link = root
            .path()
            .join("sys/devices/pci0000:00/0000:00:00.0/iommu_group");
        std::os::unix::fs::symlink("/", &link).expect("linked");
        let Answer::Failed(why) = answer(root.path(), false) else {
            panic!("refused");
        };
        assert!(why.ends_with("iommu_group names no group: /"), "{why}");
        std::fs::remove_file(&link).expect("removed");
        std::fs::create_dir(&link).expect("made");
        let Answer::Failed(why) = answer(root.path(), false) else {
            panic!("refused");
        };
        assert!(why.contains("iommu_group: "), "{why}");
        // The IOMMUs' directory a file: read, and refused.
        let root = grouped_tree(&[], &[]);
        std::fs::create_dir_all(root.path().join("sys/class")).expect("made");
        std::fs::write(root.path().join("sys/class/iommu"), "").expect("written");
        let Answer::Failed(why) = answer(root.path(), false) else {
            panic!("refused");
        };
        assert!(
            why.starts_with(&format!(
                "{}",
                root.path().join("sys/class/iommu").display()
            )),
            "{why}"
        );
    }

    #[test]
    fn it_is_asked_with_no_field_and_of_this_machine() {
        assert_eq!(about(KIND, &["x"]), None);
        assert_eq!(about("devices", &[]), None);
        // This machine's tree, read and judged: an answer in one of the
        // forms the judgement says.
        let said = match about(KIND, &[]).expect("its kind") {
            Answer::Measured(said) | Answer::Failed(said) => said,
            other => panic!("{other:?}"),
        };
        assert!(
            said.starts_with("a virtual machine (")
                || said.starts_with("no IOMMU translates")
                || said.contains(" translates every device: ")
                || said.contains(") is in "),
            "{said}"
        );
    }
}
