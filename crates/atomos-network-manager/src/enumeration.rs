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

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use atomos_network_plan::{Bus, Card, Found, Seen};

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

/// The network controllers the hardware enumerated, and the bus each of
/// the kernel's links is on.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Enumeration {
    /// Each, in the bus's order.
    pub controllers: Vec<Controller>,
    /// Each link of the kernel's with a device, by its name, and the bus
    /// its device is on, as udev's `ID_PATH` and `usb_id` say it
    /// ([`Bus::of_device`]). A link with none -- one of the machine's own -- is on
    /// no bus, and not here.
    pub links: BTreeMap<String, Bus>,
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
        let net = sys.join("class/net");
        if !devices.is_dir() {
            // No PCI bus: its links' buses all the same, a USB card's among
            // them.
            let links = if net.is_dir() {
                devices_of_links(&net)?.1
            } else {
                BTreeMap::new()
            };
            return Ok(Self {
                controllers: Vec::new(),
                links,
            });
        }
        let (linked, links) = devices_of_links(&net)?;
        let mut controllers = Vec::new();
        for entry in std::fs::read_dir(&devices)? {
            let entry = entry?;
            let slot = entry.file_name().to_string_lossy().into_owned();
            if let Some(controller) = present(controller(slot, &entry.path(), &linked))?.flatten() {
                controllers.push(controller);
            }
        }
        controllers.sort_by(|one, other| one.slot.cmp(&other.slot));
        Ok(Self { controllers, links })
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
/// while it is read is left out; and the bus each link is on, by its name
/// ([`Bus::of_device`]).
fn devices_of_links(net: &Path) -> Result<(Vec<PathBuf>, BTreeMap<String, Bus>), std::io::Error> {
    let mut devices = Vec::new();
    let mut links = BTreeMap::new();
    for entry in std::fs::read_dir(net)? {
        let entry = entry?;
        if let Some(device) = present(std::fs::canonicalize(entry.path().join("device")))? {
            links.insert(
                entry.file_name().to_string_lossy().into_owned(),
                Bus::of_device(&device),
            );
            devices.push(device);
        }
    }
    Ok((devices, links))
}

/// The card `card` that the kernel has no link of by its plan's name,
/// judged: coming where the kernel has it as one of `renamed` -- the
/// links that say its permanent address under another name -- on the bus
/// it was found on ([`Card::is`]), or where `enumeration` says the
/// hardware has it and no driver holds it without a link: a card by its
/// path at its slot, and one by its address found on PCI at any slot; a
/// card found on USB is on none of the PCI controllers the enumeration
/// lists. Absent where not. A link that says
/// the card's address and is on another bus, or is another USB device, is
/// another adapter (attack-r13-2): the card is absent, and the adapter
/// named.
#[must_use]
pub fn judged(card: &Card, renamed: &[&str], enumeration: &Enumeration) -> Presence {
    let seen = |name: &str| Seen {
        permanent: match card {
            Card::PermanentAddress { address, .. } => Some(*address),
            Card::Path(_) | Card::Unbound(_) => None,
        },
        on: enumeration.links.get(name).cloned().unwrap_or(Bus::Other),
    };
    if let Some(name) = renamed.iter().find(|name| card.is(&seen(name))) {
        return Presence::Coming(format!(
            "the kernel has it as {name}, which udev has not named yet"
        ));
    }
    if let Some(name) = renamed.first() {
        let found = match card {
            Card::PermanentAddress { found, .. } => format!(", which was found {found}"),
            Card::Path(_) | Card::Unbound(_) => String::new(),
        };
        return Presence::Absent(format!(
            "the kernel's link {name} says its address and is {}: another adapter than the \
             card{found}, and not given its name",
            said(&seen(name).on)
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
        // A card found on USB is none of the enumeration's PCI controllers:
        // a controller with no link yet is another card.
        Card::PermanentAddress {
            found: Found::Usb(_),
            ..
        } => none(),
        Card::PermanentAddress {
            found: Found::Pci, ..
        }
        | Card::Unbound(_) => enumeration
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

/// Where a card the kernel has is, in words.
fn said(bus: &Bus) -> String {
    match bus {
        Bus::Pci(path) => format!("in the PCI slot {}", path.slot()),
        Bus::Usb(device) => format!("on USB as {device}"),
        Bus::Other => "on neither PCI nor USB".to_owned(),
    }
}

#[cfg(test)]
mod tests {
    //! The judgement, by partition over the card's identity and what the
    //! hardware says; the reading of sysfs, over a tree laid out as the
    //! kernel lays it (`Documentation/ABI/testing/sysfs-bus-pci`,
    //! `sysfs-class-net`).

    use std::collections::BTreeMap;
    use std::path::Path;

    use atomos_network_plan::{Bus, Card, Found, UsbDevice};

    use super::{Controller, Enumeration, Presence, holds_without_a_link, is_network, judged};

    /// A card known by its path, at `slot`.
    fn at(slot: &str) -> Card {
        Card::Path(format!("pci-{slot}").parse().expect("a path"))
    }

    /// A card known by the address its maker gave it, found `found`.
    fn found(found: Found) -> Card {
        Card::PermanentAddress {
            address: "52:54:00:12:34:56".parse().expect("an address"),
            found,
        }
    }

    /// A card known by the address its maker gave it, found on PCI.
    fn known_by_its_address() -> Card {
        found(Found::Pci)
    }

    /// A USB device of QEMU's `usb-net`, with `serial`.
    fn usb(serial: &str) -> UsbDevice {
        UsbDevice {
            vendor: "0525".parse().expect("a vendor"),
            product: "a4a2".parse().expect("a product"),
            serial: Some(serial.parse().expect("a serial")),
        }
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
            links: BTreeMap::new(),
        }
    }

    /// The hardware with the link `eth0` on `bus`, and no controller.
    fn linked(bus: Bus) -> Enumeration {
        Enumeration {
            controllers: Vec::new(),
            links: BTreeMap::from([("eth0".to_owned(), bus)]),
        }
    }

    #[test]
    fn a_card_the_kernel_has_under_another_name_is_coming_where_it_is_the_card() {
        // Requirement: decision 0338 item 4; REQ-NET-888 -- renamed, a card
        // of either identity is coming where the link is it by the one
        // rule. Technique: partition over the identity. Oracle: the
        // decision's words.
        let slot = || Bus::Pci("pci-0000:00:10.0".parse().expect("a slot"));
        for (card, bus) in [
            (at("0000:00:10.0"), slot()),
            (known_by_its_address(), slot()),
            (found(Found::Usb(usb("dock-1"))), Bus::Usb(usb("dock-1"))),
        ] {
            assert_eq!(
                judged(&card, &["eth0"], &linked(bus)),
                Presence::Coming("the kernel has it as eth0, which udev has not named yet".into())
            );
        }
    }

    #[test]
    fn a_link_that_says_a_card_s_address_and_is_not_it_is_another_adapter_and_the_card_absent() {
        // Requirement: REQ-NET-890, attack-r13 decision 1 (a) -- a link that
        // says a card's address is it only on the bus the card was found
        // on, as the same USB device. Technique: partition -- the card on
        // PCI against a USB link, one of neither bus and one the
        // enumeration does not know; the card on USB against another
        // serial and against a PCI link. Oracle: the rule's words.
        let absent = |on: &str, found: &str| {
            Presence::Absent(format!(
                "the kernel's link eth0 says its address and is {on}: another adapter than the \
                 card, which was found {found}, and not given its name"
            ))
        };
        assert_eq!(
            judged(
                &known_by_its_address(),
                &["eth0"],
                &linked(Bus::Usb(usb("other-7")))
            ),
            absent("on USB as 0525:a4a2, serial other-7", "on PCI")
        );
        assert_eq!(
            judged(&known_by_its_address(), &["eth0"], &linked(Bus::Other)),
            absent("on neither PCI nor USB", "on PCI")
        );
        assert_eq!(
            judged(&known_by_its_address(), &["eth0"], &Enumeration::default()),
            absent("on neither PCI nor USB", "on PCI")
        );
        let on_usb = found(Found::Usb(usb("dock-1")));
        assert_eq!(
            judged(&on_usb, &["eth0"], &linked(Bus::Usb(usb("other-7")))),
            absent(
                "on USB as 0525:a4a2, serial other-7",
                "on USB as 0525:a4a2, serial dock-1"
            )
        );
        assert_eq!(
            judged(
                &on_usb,
                &["eth0"],
                &linked(Bus::Pci("pci-0000:00:10.0".parse().expect("a slot")))
            ),
            absent(
                "in the PCI slot 0000:00:10.0",
                "on USB as 0525:a4a2, serial dock-1"
            )
        );
        // A card by its slot is never looked for by an address; where the
        // kernel still names a link, it is it only in that slot.
        assert_eq!(
            judged(&at("0000:00:10.0"), &["eth0"], &linked(Bus::Other)),
            Presence::Absent(
                "the kernel's link eth0 says its address and is on neither PCI nor USB: another \
                 adapter than the card, and not given its name"
                    .into()
            )
        );
    }

    #[test]
    fn the_card_among_adapters_that_say_its_address_is_coming_whichever_the_kernel_lists_first() {
        // Requirement: REQ-NET-888, REQ-NET-890 -- another adapter saying
        // the card's address beside the card, neither named yet. Technique:
        // partition -- the impostor listed before the card, after it, and
        // alone. Oracle: the card is the link found where it was found.
        let card = found(Found::Usb(usb("dock-1")));
        let both = Enumeration {
            controllers: Vec::new(),
            links: BTreeMap::from([
                ("eth0".to_owned(), Bus::Usb(usb("other-7"))),
                ("eth1".to_owned(), Bus::Usb(usb("dock-1"))),
            ]),
        };
        let coming =
            Presence::Coming("the kernel has it as eth1, which udev has not named yet".into());
        assert_eq!(judged(&card, &["eth0", "eth1"], &both), coming);
        assert_eq!(judged(&card, &["eth1", "eth0"], &both), coming);
        assert!(matches!(
            judged(&card, &["eth0"], &both),
            Presence::Absent(why) if why.starts_with("the kernel's link eth0 says its address")
        ));
    }

    #[test]
    fn a_card_known_by_its_path_is_coming_where_its_bus_enumerated_it_and_absent_where_not() {
        // Technique: partition -- the slot enumerated linked, unlinked, or
        // not at all (another slot only). Oracle: decision 0338 item 4's words.
        let card = at("0000:00:10.0");
        assert_eq!(
            judged(&card, &[], &enumerated(&[("0000:00:10.0", false)])),
            Presence::Coming(
                "its bus enumerated it at 0000:00:10.0, and its driver has made no link of it yet"
                    .into()
            )
        );
        assert_eq!(
            judged(&card, &[], &enumerated(&[("0000:00:10.0", true)])),
            Presence::Coming(
                "its bus enumerated it at 0000:00:10.0, and its link has another name yet".into()
            )
        );
        let none = Presence::Absent("the hardware enumerated no card pci-0000:00:10.0".into());
        assert_eq!(
            judged(&card, &[], &enumerated(&[("0000:00:11.0", false)])),
            none
        );
        assert_eq!(judged(&card, &[], &Enumeration::default()), none);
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
                &[],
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
            judged(&card, &[], &enumerated(&[("0000:00:03.0", true)])),
            none
        );
        assert_eq!(judged(&card, &[], &Enumeration::default()), none);
    }

    #[test]
    fn a_card_found_on_usb_is_absent_whatever_pci_controller_has_no_link() {
        // Requirement: REQ-NET-888, REQ-NET-662 -- a dock's card, the dock
        // away, is said missing; a PCI controller whose driver made no
        // link (a Wi-Fi card whose firmware failed) is not it. Technique:
        // partition over where the card was found, against one unlinked
        // controller. Oracle: the rule's words.
        let hardware = enumerated(&[("0000:00:14.3", false)]);
        assert_eq!(
            judged(&found(Found::Usb(usb("dock-1"))), &[], &hardware),
            Presence::Absent("the hardware enumerated no card 52:54:00:12:34:56".into())
        );
        assert_eq!(
            judged(&known_by_its_address(), &[], &hardware),
            Presence::Coming(
                "its bus enumerated a network controller at 0000:00:14.3 whose driver has made \
                 no link yet, which may be it"
                    .into()
            )
        );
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
            links: BTreeMap::new(),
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
            judged(&card, &[], &bound("0000:00:10.0", "vfio-pci")),
            Presence::Absent(
                "its bus enumerated it at 0000:00:10.0, held by vfio-pci, a driver that makes \
                 no network device"
                    .into()
            )
        );
        assert_eq!(
            judged(&card, &[], &bound("0000:00:10.0", "e1000e")),
            Presence::Coming(
                "its bus enumerated it at 0000:00:10.0, and its driver has made no link of it yet"
                    .into()
            )
        );
        let address = known_by_its_address();
        assert_eq!(
            judged(&address, &[], &bound("0000:00:04.0", "pci-stub")),
            Presence::Absent("the hardware enumerated no card 52:54:00:12:34:56".into())
        );
        assert!(matches!(
            judged(&address, &[], &bound("0000:00:04.0", "iwlwifi")),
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
        of(sys, &at, "pci");
        at
    }

    /// `device` a device of the bus `bus`, as sysfs says it: its
    /// `subsystem` the bus's directory.
    fn of(sys: &Path, device: &Path, bus: &str) {
        let directory = sys.join("bus").join(bus);
        std::fs::create_dir_all(&directory).expect("the bus");
        std::os::unix::fs::symlink(directory, device.join("subsystem")).expect("its bus");
    }

    /// A USB device at `at`, of `vendor` and `product`, its `serial` as
    /// the descriptor says it where it says one, as sysfs lays it out.
    fn usb_device(sys: &Path, at: &Path, (vendor, product): (&str, &str), serial: Option<&str>) {
        std::fs::create_dir_all(at).expect("the USB device");
        of(sys, at, "usb");
        std::fs::write(at.join("idVendor"), format!("{vendor}\n")).expect("its vendor");
        std::fs::write(at.join("idProduct"), format!("{product}\n")).expect("its product");
        if let Some(serial) = serial {
            std::fs::write(at.join("serial"), format!("{serial}\n")).expect("its serial");
        }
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
        // (the review's finding 4: hotplug is no failure of the read); and
        // the bus of each link with a device, on PCI, through virtio, on
        // USB and on another bus (REQ-NET-890). Oracle: sysfs's ABI -- the
        // bus's devices, each `class`, `driver` and `subsystem`, each
        // link's `device`, a USB device's `idVendor`, `idProduct` and
        // `serial` -- and udev's `path_id` and `usb_id`, which record the
        // serial "  dock 1 " as `dock_1`.
        let sys = tempfile::tempdir().expect("a tree of the test's own");
        let sys = sys.path();
        for directory in ["bus/pci/devices", "class/net"] {
            std::fs::create_dir_all(sys.join(directory)).expect("the tree");
        }
        let own = device(sys, "0000:00:19.0", "0x020000");
        let virtio = device(sys, "0000:00:03.0", "0x020000");
        let beneath = virtio.join("virtio0");
        std::fs::create_dir_all(&beneath).expect("the virtio device");
        of(sys, &beneath, "virtio");
        let radio = device(sys, "0000:00:04.0", "0x028000");
        device(sys, "0000:00:1f.2", "0x010601");
        bind(sys, &own, "e1000e");
        bind(sys, &radio, "vfio-pci");
        link(sys, "eno1", Some(&own));
        link(sys, "ens3", Some(&beneath));
        link(sys, "lo", None);
        // Cards on USB, beneath the PCI controller of their bus: each a USB
        // interface of its device, which says its vendor, product and
        // serial; one with none; one whose serial is beyond ASCII, of which udev
        // records none; one whose vendor cannot
        // be read; and a card on another bus.
        let controller = device(sys, "0000:00:14.0", "0x0c0330");
        let hub = controller.join("usb1");
        for (device, serial, name) in [
            ("1-2", Some("  dock 1 "), "enx1"),
            ("1-3", None, "enx2"),
            ("1-4", Some("d\u{e4}ck"), "enx3"),
        ] {
            let at = hub.join(device);
            usb_device(sys, &at, ("0525", "a4a2"), serial);
            let interface = at.join(format!("{device}:1.0"));
            std::fs::create_dir_all(&interface).expect("the interface");
            of(sys, &interface, "usb");
            link(sys, name, Some(&interface));
        }
        let unnumbered = hub.join("1-5");
        usb_device(sys, &unnumbered, ("05250", "a4a2"), None);
        link(sys, "enx4", Some(&unnumbered));
        let platform = sys.join("devices/platform/fe300000.ethernet");
        std::fs::create_dir_all(&platform).expect("a platform device");
        of(sys, &platform, "platform");
        link(sys, "end0", Some(&platform));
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
                ],
                links: BTreeMap::from([
                    (
                        "eno1".to_owned(),
                        Bus::Pci("pci-0000:00:19.0".parse().expect("a slot"))
                    ),
                    (
                        "ens3".to_owned(),
                        Bus::Pci("pci-0000:00:03.0".parse().expect("a slot"))
                    ),
                    ("enx1".to_owned(), Bus::Usb(usb("dock_1"))),
                    (
                        "enx2".to_owned(),
                        Bus::Usb(UsbDevice {
                            serial: None,
                            ..usb("dock-1")
                        })
                    ),
                    (
                        "enx3".to_owned(),
                        Bus::Usb(UsbDevice {
                            serial: None,
                            ..usb("dock-1")
                        })
                    ),
                    ("enx4".to_owned(), Bus::Other),
                    ("end0".to_owned(), Bus::Other),
                ]),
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

    /// Verifies: REQ-NET-888. Technique: scenario. Oracle: specification.
    ///
    /// A machine with no PCI bus, whose card is a USB device's, beside a
    /// link of the machine's own: each link's bus as udev's `usb_id` says
    /// it, as `Bus::of_device` reads it.
    #[test]
    fn a_machine_without_a_pci_bus_still_says_the_bus_of_each_of_its_links() {
        let tree = tempfile::tempdir().expect("a tree of the test's own");
        let sys = tree.path();
        std::fs::create_dir_all(sys.join("class/net")).expect("the links");
        let dock = sys.join("devices/platform/usb1/1-2");
        usb_device(sys, &dock, ("0525", "a4a2"), Some("dock-1"));
        let interface = dock.join("1-2:1.0");
        std::fs::create_dir_all(&interface).expect("its interface");
        of(sys, &interface, "usb");
        link(sys, "enx1", Some(&interface));
        link(sys, "bond0", None);
        assert_eq!(
            Enumeration::read(sys).expect("read"),
            Enumeration {
                controllers: Vec::new(),
                links: BTreeMap::from([("enx1".to_owned(), Bus::Usb(usb("dock-1")))]),
            }
        );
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
