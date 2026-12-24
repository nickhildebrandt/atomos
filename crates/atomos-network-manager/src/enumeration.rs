// SPDX-License-Identifier: Apache-2.0

//! A card the plan names and the kernel has no link of, judged by the
//! hardware's own enumeration ([decision
//! 0338](../../../docs/decisions/0338-the-network-manager-s-preview-is-a-parameter-of-the-test-world.md),
//! netcardevents' decision 1): never by the first look at udev, whose
//! coldplug trigger ends before udev has loaded every driver or named every
//! card it was told of.
//!
//! The plan carries each card's identity ([`Card`]): the path udev names it
//! by, or the address its maker gave it. A card is **coming** where the
//! hardware says it is there and its link is not made or not named yet --
//! the kernel has a link with its permanent address under another name,
//! which udev renames; its bus enumerated a network controller at its path;
//! or, for a card known by its address, its bus enumerated a network
//! controller whose driver has made no link yet, which may be it, since a
//! card's permanent address is known only once its driver reads it. It is
//! **absent** only where none of that holds: the hardware enumerated no
//! such card. A coming card is made when its event brings it; an absent
//! one is the hardware's fault (Q-499, Q-517).
//!
//! A controller bound to a driver that makes no network device --
//! `vfio-pci` and its vendors' variants, which hand it to a virtual
//! machine, and `pci-stub` and `pci-pf-stub`, which hold it -- will never
//! bring a link: it is no card coming, and a card at its slot is absent,
//! said with the driver that holds it (the coordinator's ruling of
//! 2026-12-24 on decision 0338 item 4).
//!
//! The bus read is PCI's, through sysfs: every network controller (class
//! `0x02`, `pci_ids.h`'s `PCI_BASE_CLASS_NETWORK`, wireless ones among
//! them), the driver bound to it, and whether a link of the kernel's names
//! it or a device beneath it as its device -- `virtio_net`'s link is its
//! virtio device's, beneath the controller. A device or a link that goes
//! while it is read -- a driver unbound, a card pulled -- is read as gone,
//! never as a failure of the whole read: hotplug is what the reading is
//! for.

use std::path::{Path, PathBuf};

use atomos_network_plan::Card;

/// The PCI base class of network controllers (`PCI_BASE_CLASS_NETWORK`).
const NETWORK: u32 = 0x02;

/// A network controller its bus enumerated.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Controller {
    /// Its slot, as the bus names it: `0000:00:10.0`.
    pub slot: String,
    /// Whether a link of the kernel's is of it.
    pub linked: bool,
    /// The driver bound to it, by the name the bus gives it: none while
    /// none is.
    pub driver: Option<String>,
}

impl Controller {
    /// The driver bound to it where that driver makes no network device
    /// ([`holds_without_a_link`]).
    fn held(&self) -> Option<&str> {
        self.driver
            .as_deref()
            .filter(|driver| holds_without_a_link(driver))
    }
}

/// The network controllers the hardware enumerated.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Enumeration {
    /// Each, in the bus's order.
    pub controllers: Vec<Controller>,
}

/// What the hardware says of a card the kernel has no link of by its name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Presence {
    /// It is there, its link not made or not named yet: why, in words.
    Coming(String),
    /// It will bring no link: why, in words -- the hardware enumerated no
    /// such card, or its controller is held by a driver that makes none.
    Absent(String),
}

impl Enumeration {
    /// The network controllers under `sys` (`/sys`, on a machine): none
    /// where the machine has no PCI bus. A device or link that goes while
    /// it is read is left out.
    ///
    /// # Errors
    ///
    /// Where the bus's devices, a controller's class or driver or the
    /// kernel's links cannot be read, for a cause other than its going.
    pub fn read(sys: &Path) -> Result<Self, std::io::Error> {
        let devices = sys.join("bus/pci/devices");
        if !devices.is_dir() {
            return Ok(Self::default());
        }
        let linked = devices_of_links(&sys.join("class/net"))?;
        let mut controllers = Vec::new();
        for entry in std::fs::read_dir(&devices)? {
            let entry = entry?;
            let slot = entry.file_name().to_string_lossy().into_owned();
            if let Some(controller) = present(controller(slot, &entry.path(), &linked))?.flatten() {
                controllers.push(controller);
            }
        }
        controllers.sort_by(|one, other| one.slot.cmp(&other.slot));
        Ok(Self { controllers })
    }
}

/// The device at `slot`, `device` (its entry of the bus's devices), as a
/// network controller, or none where it is of another class.
fn controller(
    slot: String,
    device: &Path,
    linked: &[PathBuf],
) -> Result<Option<Controller>, std::io::Error> {
    if !is_network(&std::fs::read_to_string(device.join("class"))?) {
        return Ok(None);
    }
    let at = std::fs::canonicalize(device)?;
    let driver = present(std::fs::read_link(at.join("driver")))?
        .and_then(|driver| Some(driver.file_name()?.to_string_lossy().into_owned()));
    Ok(Some(Controller {
        slot,
        linked: linked.iter().any(|link| link.starts_with(&at)),
        driver,
    }))
}

/// `read`'s value, none where what it read is not there: gone while it
/// was read, or never there.
fn present<T>(read: Result<T, std::io::Error>) -> Result<Option<T>, std::io::Error> {
    match read {
        Ok(value) => Ok(Some(value)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(error),
    }
}

/// Whether a PCI class, as sysfs writes it (`0x020000`), is a network
/// controller's.
fn is_network(class: &str) -> bool {
    u32::from_str_radix(class.trim().trim_start_matches("0x"), 16)
        .is_ok_and(|class| class >> 16 == NETWORK)
}

/// Whether the driver named `driver` binds a controller without ever
/// making a network device of it: `vfio-pci` and its vendors' variants
/// (`mlx5_vfio_pci`, each `<vendor>_vfio_pci` by its module's name), which
/// hand the controller to a virtual machine, and `pci-stub` and
/// `pci-pf-stub`, which only hold it (the kernel's `drivers/vfio/pci`,
/// `drivers/pci/pci-stub.c`, `drivers/pci/pci-pf-stub.c`).
fn holds_without_a_link(driver: &str) -> bool {
    matches!(driver, "vfio-pci" | "pci-stub" | "pci-pf-stub") || driver.ends_with("_vfio_pci")
}

/// The device of every link of the kernel's under `net` (`/sys/class/net`)
/// that has one, where it is: a virtual link has none, and a link gone
/// while it is read is left out.
fn devices_of_links(net: &Path) -> Result<Vec<PathBuf>, std::io::Error> {
    let mut devices = Vec::new();
    for entry in std::fs::read_dir(net)? {
        devices.extend(present(std::fs::canonicalize(
            entry?.path().join("device"),
        ))?);
    }
    Ok(devices)
}

/// The card `card` that the kernel has no link of by its plan's name,
/// judged: coming where the kernel has it as `renamed` -- its permanent
/// address under another name --, or where `enumeration` says the hardware
/// has it and no driver holds it without a link; absent where not.
#[must_use]
pub fn judged(card: &Card, renamed: Option<&str>, enumeration: &Enumeration) -> Presence {
    if let Some(name) = renamed {
        return Presence::Coming(format!(
            "the kernel has it as {name}, which udev has not named yet"
        ));
    }
    let none = || Presence::Absent(format!("the hardware enumerated no card {card}"));
    match card {
        Card::Path(path) => enumeration
            .controllers
            .iter()
            .find(|controller| controller.slot == path.slot())
            .map_or_else(none, |controller| {
                if let Some(driver) = controller.held() {
                    Presence::Absent(format!(
                        "its bus enumerated it at {}, held by {driver}, a driver that makes no \
                         network device",
                        path.slot()
                    ))
                } else if controller.linked {
                    Presence::Coming(format!(
                        "its bus enumerated it at {}, and its link has another name yet",
                        path.slot()
                    ))
                } else {
                    Presence::Coming(format!(
                        "its bus enumerated it at {}, and its driver has made no link of it yet",
                        path.slot()
                    ))
                }
            }),
        Card::PermanentAddress(_) => enumeration
            .controllers
            .iter()
            .find(|controller| !controller.linked && controller.held().is_none())
            .map_or_else(none, |controller| {
                Presence::Coming(format!(
                    "its bus enumerated a network controller at {} whose driver has made no \
                     link yet, which may be it",
                    controller.slot
                ))
            }),
    }
}

#[cfg(test)]
mod tests {
    //! The judgement, by partition over the card's identity and what the
    //! hardware says; the reading of sysfs, over a tree laid out as the
    //! kernel lays it (`Documentation/ABI/testing/sysfs-bus-pci`,
    //! `sysfs-class-net`).

    use std::path::Path;

    use atomos_network_plan::Card;

    use super::{Controller, Enumeration, Presence, holds_without_a_link, is_network, judged};

    /// A card known by its path, at `slot`.
    fn at(slot: &str) -> Card {
        format!("pci-{slot}").parse().expect("a path")
    }

    /// A card known by the address its maker gave it.
    fn known_by_its_address() -> Card {
        "52:54:00:12:34:56".parse().expect("an address")
    }

    /// The hardware with `controllers`, each a slot and whether it is
    /// linked.
    fn enumerated(controllers: &[(&str, bool)]) -> Enumeration {
        Enumeration {
            controllers: controllers
                .iter()
                .map(|(slot, linked)| Controller {
                    slot: (*slot).to_owned(),
                    linked: *linked,
                    driver: None,
                })
                .collect(),
        }
    }

    #[test]
    fn a_card_the_kernel_has_under_another_name_is_coming_whatever_its_identity() {
        // Technique: partition -- renamed, for either identity, with the bus
        // saying nothing. Oracle: decision 0338 item 4's words.
        for card in [at("0000:00:10.0"), known_by_its_address()] {
            assert_eq!(
                judged(&card, Some("eth0"), &Enumeration::default()),
                Presence::Coming("the kernel has it as eth0, which udev has not named yet".into())
            );
        }
    }

    #[test]
    fn a_card_known_by_its_path_is_coming_where_its_bus_enumerated_it_and_absent_where_not() {
        // Technique: partition -- the slot enumerated linked, unlinked, or
        // not at all (another slot only). Oracle: decision 0338 item 4's words.
        let card = at("0000:00:10.0");
        assert_eq!(
            judged(&card, None, &enumerated(&[("0000:00:10.0", false)])),
            Presence::Coming(
                "its bus enumerated it at 0000:00:10.0, and its driver has made no link of it yet"
                    .into()
            )
        );
        assert_eq!(
            judged(&card, None, &enumerated(&[("0000:00:10.0", true)])),
            Presence::Coming(
                "its bus enumerated it at 0000:00:10.0, and its link has another name yet".into()
            )
        );
        let none = Presence::Absent("the hardware enumerated no card pci-0000:00:10.0".into());
        assert_eq!(
            judged(&card, None, &enumerated(&[("0000:00:11.0", false)])),
            none
        );
        assert_eq!(judged(&card, None, &Enumeration::default()), none);
    }

    #[test]
    fn a_card_known_by_its_address_is_coming_while_a_controller_has_no_link_and_absent_after() {
        // Technique: partition -- every controller linked, one not, none.
        // Oracle: decision 0338 item 4's words: an address is read by the driver, so a
        // controller without its link may be the card.
        let card = known_by_its_address();
        assert_eq!(
            judged(
                &card,
                None,
                &enumerated(&[("0000:00:03.0", true), ("0000:00:04.0", false)])
            ),
            Presence::Coming(
                "its bus enumerated a network controller at 0000:00:04.0 whose driver has made \
                 no link yet, which may be it"
                    .into()
            )
        );
        let none = Presence::Absent("the hardware enumerated no card 52:54:00:12:34:56".into());
        assert_eq!(
            judged(&card, None, &enumerated(&[("0000:00:03.0", true)])),
            none
        );
        assert_eq!(judged(&card, None, &Enumeration::default()), none);
    }

    /// The hardware with one controller at `slot`, without a link, bound
    /// to `driver`.
    fn bound(slot: &str, driver: &str) -> Enumeration {
        Enumeration {
            controllers: vec![Controller {
                slot: slot.to_owned(),
                linked: false,
                driver: Some(driver.to_owned()),
            }],
        }
    }

    #[test]
    fn a_controller_held_by_a_driver_that_makes_no_network_device_brings_no_card() {
        // Requirement: the coordinator's ruling of 2026-12-24 on decision
        // 0338 item 4, option (a) -- a controller handed to a virtual
        // machine or held by a stub is no card coming. Technique: partition
        // over the card's identity, and a driver that does make one beside
        // it. Oracle: the ruling's words.
        let card = at("0000:00:10.0");
        assert_eq!(
            judged(&card, None, &bound("0000:00:10.0", "vfio-pci")),
            Presence::Absent(
                "its bus enumerated it at 0000:00:10.0, held by vfio-pci, a driver that makes \
                 no network device"
                    .into()
            )
        );
        assert_eq!(
            judged(&card, None, &bound("0000:00:10.0", "e1000e")),
            Presence::Coming(
                "its bus enumerated it at 0000:00:10.0, and its driver has made no link of it yet"
                    .into()
            )
        );
        let address = known_by_its_address();
        assert_eq!(
            judged(&address, None, &bound("0000:00:04.0", "pci-stub")),
            Presence::Absent("the hardware enumerated no card 52:54:00:12:34:56".into())
        );
        assert!(matches!(
            judged(&address, None, &bound("0000:00:04.0", "iwlwifi")),
            Presence::Coming(_)
        ));
    }

    #[test]
    fn the_drivers_that_hold_a_controller_without_a_link_are_vfio_s_and_the_stubs() {
        // Technique: partition -- each holding driver, a vendor's variant of
        // vfio-pci, and drivers that make a network device. Oracle: the
        // kernel's drivers/vfio/pci and drivers/pci/pci-{pf-,}stub.c.
        for driver in ["vfio-pci", "pci-stub", "pci-pf-stub", "mlx5_vfio_pci"] {
            assert!(holds_without_a_link(driver), "{driver}");
        }
        for driver in ["e1000e", "virtio-pci", "iwlwifi", "mlx5_core", "vfio"] {
            assert!(!holds_without_a_link(driver), "{driver}");
        }
    }

    #[test]
    fn a_class_is_a_network_controller_s_by_its_base_class_alone() {
        // Technique: boundary over the base class, and a class sysfs would
        // not write. Oracle: pci_ids.h (PCI_BASE_CLASS_NETWORK 0x02,
        // Ethernet 0x0200, wireless 0x0280).
        assert!(is_network("0x020000\n"));
        assert!(is_network("0x028000"));
        assert!(!is_network("0x01ffff"));
        assert!(!is_network("0x030000"));
        assert!(!is_network("network"));
    }

    /// A PCI device at `slot` of `class` under `sys`, as the bus links it.
    fn device(sys: &Path, slot: &str, class: &str) -> std::path::PathBuf {
        let at = sys.join("devices/pci0000:00").join(slot);
        std::fs::create_dir_all(&at).expect("the device");
        std::fs::write(at.join("class"), format!("{class}\n")).expect("its class");
        std::os::unix::fs::symlink(&at, sys.join("bus/pci/devices").join(slot))
            .expect("the bus's link");
        at
    }

    /// `device`'s driver, `name`, as the bus binds it.
    fn bind(sys: &Path, device: &Path, name: &str) {
        let driver = sys.join("bus/pci/drivers").join(name);
        std::fs::create_dir_all(&driver).expect("the driver");
        std::os::unix::fs::symlink(&driver, device.join("driver")).expect("its binding");
    }

    /// A link of the kernel's, `name`, whose device is `device`, or none.
    fn link(sys: &Path, name: &str, device: Option<&Path>) {
        let at = sys.join("devices/virtual/net").join(name);
        std::fs::create_dir_all(&at).expect("the link");
        if let Some(device) = device {
            std::os::unix::fs::symlink(device, at.join("device")).expect("its device");
        }
        std::os::unix::fs::symlink(&at, sys.join("class/net").join(name))
            .expect("the class's link");
    }

    #[test]
    fn the_bus_is_read_as_sysfs_lays_it_out() {
        // Technique: scenario over one tree with each kind of device: a
        // card whose link is its own (e1000e), one whose link is its virtio
        // device's beneath it and no driver read, one with no link held by
        // vfio-pci, a controller of another class, a virtual link with no
        // device, and a device and a link that went while they were read
        // (the review's finding 4: hotplug is no failure of the read).
        // Oracle: sysfs's ABI -- the bus's devices, each `class` and
        // `driver`, and each link's `device`.
        let sys = tempfile::tempdir().expect("a tree of the test's own");
        let sys = sys.path();
        for directory in ["bus/pci/devices", "class/net"] {
            std::fs::create_dir_all(sys.join(directory)).expect("the tree");
        }
        let own = device(sys, "0000:00:19.0", "0x020000");
        let virtio = device(sys, "0000:00:03.0", "0x020000");
        let beneath = virtio.join("virtio0");
        std::fs::create_dir_all(&beneath).expect("the virtio device");
        let radio = device(sys, "0000:00:04.0", "0x028000");
        device(sys, "0000:00:1f.2", "0x010601");
        bind(sys, &own, "e1000e");
        bind(sys, &radio, "vfio-pci");
        link(sys, "eno1", Some(&own));
        link(sys, "ens3", Some(&beneath));
        link(sys, "lo", None);
        // A device and a link that went while the bus was read: an entry
        // left whose target is gone.
        std::os::unix::fs::symlink(
            sys.join("devices/pci0000:00/0000:00:05.0"),
            sys.join("bus/pci/devices/0000:00:05.0"),
        )
        .expect("a device gone");
        std::os::unix::fs::symlink(
            sys.join("devices/virtual/net/gone"),
            sys.join("class/net/gone"),
        )
        .expect("a link gone");
        assert_eq!(
            Enumeration::read(sys).expect("read"),
            Enumeration {
                controllers: vec![
                    Controller {
                        slot: "0000:00:03.0".to_owned(),
                        linked: true,
                        driver: None,
                    },
                    Controller {
                        slot: "0000:00:04.0".to_owned(),
                        linked: false,
                        driver: Some("vfio-pci".to_owned()),
                    },
                    Controller {
                        slot: "0000:00:19.0".to_owned(),
                        linked: true,
                        driver: Some("e1000e".to_owned()),
                    },
                ]
            }
        );
    }

    #[test]
    fn a_machine_without_a_pci_bus_enumerates_no_controller_and_an_unreadable_one_is_said() {
        // Technique: partition -- no bus, and a bus whose device's class
        // cannot be read for a cause other than its going (here a
        // directory where the file is). Oracle: the reader's contract.
        let sys = tempfile::tempdir().expect("a tree of the test's own");
        assert_eq!(
            Enumeration::read(sys.path()).expect("read"),
            Enumeration::default()
        );
        let class = sys.path().join("bus/pci/devices/0000:00:03.0/class");
        std::fs::create_dir_all(&class).expect("a class that is no file");
        std::fs::create_dir_all(sys.path().join("class/net")).expect("the links");
        let refused = Enumeration::read(sys.path()).expect_err("no class to read");
        assert_eq!(refused.kind(), std::io::ErrorKind::IsADirectory);
    }

    #[test]
    fn a_link_whose_device_cannot_be_resolved_but_is_not_gone_is_said() {
        // Technique: partition -- the third kind of a link's device beside
        // one there and one gone: one that cannot be resolved for another
        // cause, here a path through a file. Oracle: the reader's contract
        // (an error other than its going fails the read).
        let sys = tempfile::tempdir().expect("a tree of the test's own");
        let sys = sys.path();
        for directory in ["bus/pci/devices", "class/net", "devices/virtual/net/eth0"] {
            std::fs::create_dir_all(sys.join(directory)).expect("the tree");
        }
        std::fs::write(sys.join("a-file"), "").expect("a file");
        std::os::unix::fs::symlink(
            sys.join("a-file/below"),
            sys.join("devices/virtual/net/eth0/device"),
        )
        .expect("a device through a file");
        std::os::unix::fs::symlink(
            sys.join("devices/virtual/net/eth0"),
            sys.join("class/net/eth0"),
        )
        .expect("the class's link");
        let refused = Enumeration::read(sys).expect_err("a device through a file");
        assert_eq!(refused.kind(), std::io::ErrorKind::NotADirectory);
    }
}
