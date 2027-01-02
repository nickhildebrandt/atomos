// SPDX-License-Identifier: Apache-2.0

//! Which port a network's frames arrive on (decision 0086): the program
//! runs on ports alone, and judges a VLAN's frames on its port, as the
//! VLAN's -- every packet tap of a port, Kea's packet socket among them,
//! sees a frame tagged for one of its VLANs before the kernel hands it to
//! the VLAN's interface.
//!
//! A network that arrives untagged is its port: the card, or the bond,
//! named after the network -- or, on a port that carries VLANs as well, a
//! `passthru` macvlan link of the network's name on the port, which the
//! kernel hands none of the VLANs' frames (measurement 0487), the port named
//! `<network>_port`. One that arrives tagged is a VLAN's interface on a
//! port, whose number the configuration declares and the attachment
//! carries ([`Attachment::vlan`]); the kernel is asked only which
//! port the interface is on -- the index it is linked to,
//! `/sys/class/net/<name>/iflink`, which anyone may read. Its own list of
//! VLANs, `/proc/net/vlan`, is root's alone (mode 0600): the first breaking
//! boot of the gateway found the loader, which could not read it, told of no
//! VLAN at all, each VLAN's frames judged as its port's.
//!
//! A port that is a bond is judged on its cards ([`bond`], [`cards`]), and a
//! card is found by the socket the machine's binding names, by the one rule
//! every match of a card is made by ([`card`], atomos-network-plan's
//! `Card::is`): its slot, or its address and where it was found --
//! REQ-NET-888: an adapter elsewhere that says a card's address is not the
//! card.
//!
//! [`Attachment::vlan`]: atomos_ingress_definition::attachment::Attachment::vlan

use std::collections::BTreeSet;
use std::path::Path;

use atomos_network_plan::{Bus, Card, Seen};

/// Where the kernel lists its interfaces, each a directory of its name.
pub const INTERFACES: &str = "/sys/class/net";

/// The index the kernel gives the interface `name` now, as it lists
/// interfaces under `interfaces`: none for one it does not list.
#[must_use]
pub fn index(interfaces: &Path, name: &str) -> Option<u32> {
    number(interfaces, name, "ifindex")
}

/// The index of the port the interface `name` is linked to, as the kernel
/// lists interfaces under `interfaces` -- none for an interface linked to
/// itself, which is a port, or one the kernel does not list.
#[must_use]
pub fn port(interfaces: &Path, name: &str) -> Option<u32> {
    let parent = number(interfaces, name, "iflink")?;
    (Some(parent) != index(interfaces, name)).then_some(parent)
}

/// The name of the bond at the index `ifindex`, as the kernel lists
/// interfaces under `interfaces`: none where the interface there is no
/// bond.
///
/// A frame for one of a bond's VLANs reaches the bond with its tag taken
/// off: the kernel strips it on the card it arrived on, before the card
/// hands the frame to the bond (`__netif_receive_skb_core` runs a generic
/// program, then `skb_vlan_untag`, then the bond's receive handler). A
/// program on the bond, natively -- which the bond runs in its cards'
/// drivers -- or generically, would judge such a frame as the bond's
/// untagged network's, or as nobody's. So a network on a bond is judged on
/// the bond's cards, where the tag is still in the frame ([`cards`]).
#[must_use]
pub fn bond(interfaces: &Path, ifindex: u32) -> Option<String> {
    named(interfaces, ifindex).filter(|name| interfaces.join(name).join("bonding").is_dir())
}

/// The indices of the bond `bond`'s cards, as the kernel lists interfaces
/// under `interfaces`: each card it holds now (`lower_<card>`), and each of
/// `sockets` -- the cards the machine's binding gives it -- that is there,
/// held or not yet: NetworkManager makes a card a bond's only once the
/// bond is there, and the program is on the card before its first frame
/// for the bond's networks.
#[must_use]
pub fn cards(interfaces: &Path, bond: &str, sockets: &[Card]) -> BTreeSet<u32> {
    let held = std::fs::read_dir(interfaces.join(bond)).map_or_default(|entries| {
        entries
            .filter_map(Result::ok)
            .filter_map(|entry| {
                let name = entry.file_name().into_string().ok()?;
                index(interfaces, name.strip_prefix("lower_")?)
            })
            .collect::<BTreeSet<u32>>()
    });
    let named = sockets.iter().filter_map(|socket| card(interfaces, socket));
    held.into_iter().chain(named).collect()
}

/// The index of the card that is the socket `socket` -- a PCI slot, or a
/// hardware address and where the card was found -- as the kernel lists
/// interfaces under `interfaces`: none where no card is that socket now.
/// Only a card is asked, an interface with a device beneath it: a bond and
/// a VLAN take a card's hardware address as their own, and lie on no bus.
/// A card a bond holds says the address it came with
/// (`bonding_slave/perm_hwaddr`): the bond may have given it the bond's. A
/// card that is the socket by what it came with -- its slot, or the address
/// a bond keeps of it -- is the one before a card that has the address now:
/// a card a bond is taking has the bond's address a moment before the bond
/// keeps its own, and the bond's may be another card's. Either is the
/// socket only where it was found where the socket's card was
/// (`Card::is`): an adapter on USB that says a PCI card's address, or
/// another USB device's, is no card of the socket's.
#[must_use]
pub fn card(interfaces: &Path, socket: &Card) -> Option<u32> {
    let entries = std::fs::read_dir(interfaces).ok()?;
    entries
        .filter_map(Result::ok)
        .filter_map(|entry| {
            let named = is_socket(&entry.path(), socket)?;
            Some((named, index(interfaces, entry.file_name().to_str()?)?))
        })
        .max_by_key(|(named, _)| *named)
        .map(|(_, ifindex)| ifindex)
}

/// Whether the kernel lists an interface at the index `ifindex` under
/// `interfaces` now: none where the interface there went, a card taken
/// away or an interface made again -- which the kernel gives the next index
/// it has, not the one it had.
#[must_use]
pub fn exists(interfaces: &Path, ifindex: u32) -> bool {
    named(interfaces, ifindex).is_some()
}

/// Whether the interface at the index `ifindex` is held by another, as the
/// kernel lists interfaces under `interfaces` now: a card a bond holds
/// names it its `master`.
#[must_use]
pub fn held(interfaces: &Path, ifindex: u32) -> bool {
    named(interfaces, ifindex).is_some_and(|name| interfaces.join(name).join("master").exists())
}

/// The index of each card there, as the kernel lists interfaces under
/// `interfaces` now: each interface with a device beneath it, whether a
/// bond holds it, is taking it or none does.
///
/// Nothing a bond's taking of a card moves is asked. The kernel takes a
/// card in steps a reader of sysfs sees one by one (`bond_enslave`, Linux
/// 6.12, measurement 0532): the card's
/// `bonding_slave` made, the bond's address given it -- another card's --,
/// the card's `master` and the bond's `lower_<card>` linked, and the
/// address it came with kept last (`bonding_slave/perm_hwaddr`). A run
/// reads the files one at a time while the taking goes on, so what it
/// learns of the card by its socket, its bond or its address may be one
/// step's for one read and the next step's for the next. Its device and
/// its index stay from its appearing to its going: every run meets the same
/// set at every step.
#[must_use]
pub fn every_card(interfaces: &Path) -> BTreeSet<u32> {
    let Ok(entries) = std::fs::read_dir(interfaces) else {
        return BTreeSet::new();
    };
    entries
        .filter_map(Result::ok)
        .filter(|entry| entry.path().join("device").exists())
        .filter_map(|entry| index(interfaces, entry.file_name().to_str()?))
        .collect()
}

/// The name of the interface at the index `ifindex`, as the kernel lists
/// interfaces under `interfaces`: none where there is none.
fn named(interfaces: &Path, ifindex: u32) -> Option<String> {
    let entries = std::fs::read_dir(interfaces).ok()?;
    entries.filter_map(Result::ok).find_map(|entry| {
        let name = entry.file_name().into_string().ok()?;
        (index(interfaces, &name) == Some(ifindex)).then_some(name)
    })
}

/// How a card is a socket, the surer last.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Named {
    /// By the hardware address it has now.
    Now,
    /// By what it came with: its PCI slot, or the address a bond that
    /// holds it keeps of it.
    Kept,
}

/// How the interface at `at` is a card -- one with a device beneath it --
/// and the socket `socket` (`Card::is`): by its PCI slot, its device's bus;
/// by its hardware address, the one it came with as a bond holds it, or
/// else the one it has now, and where its device was found. None where it
/// is no card, or not that socket.
fn is_socket(at: &Path, socket: &Card) -> Option<Named> {
    let device = std::fs::canonicalize(at.join("device")).ok()?;
    let on = Bus::of_device(&device);
    let read = |file: &Path| std::fs::read_to_string(file).ok();
    let (said, named) = match socket {
        Card::Path(_) => (None, Named::Kept),
        _ => match read(&at.join("bonding_slave").join("perm_hwaddr")) {
            Some(kept) => (Some(kept), Named::Kept),
            None => (read(&at.join("address")), Named::Now),
        },
    };
    let permanent = said.and_then(|address| address.trim().parse().ok());
    socket.is(&Seen { permanent, on }).then_some(named)
}

/// The number in the file `file` of the interface `name`'s directory.
fn number(interfaces: &Path, name: &str, file: &str) -> Option<u32> {
    std::fs::read_to_string(interfaces.join(name).join(file))
        .ok()?
        .trim()
        .parse()
        .ok()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use atomos_network_plan::Card;

    use super::{bond, card, cards, every_card, exists, held, index, port};

    /// The socket a word says, as an attachment names it.
    fn socket(word: &str) -> Card {
        Card::of_word(word).expect("a socket")
    }

    fn interface(directory: &std::path::Path, name: &str, ifindex: &str, iflink: &str) {
        let at = directory.join(name);
        std::fs::create_dir_all(&at).expect("the interface's directory");
        std::fs::write(at.join("ifindex"), ifindex).expect("its index");
        std::fs::write(at.join("iflink"), iflink).expect("its link");
    }

    #[test]
    fn an_interface_is_on_the_port_it_is_linked_to() {
        let directory = tempfile::tempdir().expect("a directory");
        interface(directory.path(), "private", "3\n", "3\n");
        interface(directory.path(), "voice", "7\n", "3\n");
        assert_eq!(port(directory.path(), "voice"), Some(3));
        assert_eq!(index(directory.path(), "voice"), Some(7));
        // Linked to itself: a port.
        assert_eq!(port(directory.path(), "private"), None);
        assert_eq!(index(directory.path(), "private"), Some(3));
        assert_eq!(port(directory.path(), "gone"), None);
        assert_eq!(index(directory.path(), "gone"), None);
        std::fs::write(directory.path().join("voice").join("iflink"), "three")
            .expect("a link no number");
        assert_eq!(port(directory.path(), "voice"), None);
    }

    #[test]
    fn a_bond_is_the_interface_of_its_index_that_bonds() {
        let directory = tempfile::tempdir().expect("a directory");
        interface(directory.path(), "private", "4\n", "4\n");
        interface(directory.path(), "lan", "3\n", "3\n");
        std::fs::create_dir(directory.path().join("private").join("bonding")).expect("a bond");
        assert_eq!(bond(directory.path(), 4).as_deref(), Some("private"));
        assert_eq!(bond(directory.path(), 3), None);
        assert_eq!(bond(directory.path(), 9), None);
        assert_eq!(bond(&directory.path().join("none"), 4), None);
    }

    /// A card at `slot` on the PCI bus under `root`, with the interface
    /// `name` of `ifindex` and the hardware address `address` -- and, where
    /// a bond holds it, the address it came with.
    fn card_at(
        root: &std::path::Path,
        (name, ifindex): (&str, &str),
        slot: &str,
        addresses: (&str, Option<&str>),
    ) {
        let net = root.join("net");
        interface(&net, name, ifindex, ifindex);
        let pci = root.join("devices").join("pci0000:00").join(slot);
        let device = pci.join("virtio1");
        std::fs::create_dir_all(&device).expect("the card");
        on_bus(root, &pci, "pci");
        on_bus(root, &device, "virtio");
        addressed(&net, name, &device, addresses);
    }

    /// The device at `device` on the bus `bus`, as sysfs links it.
    fn on_bus(root: &std::path::Path, device: &std::path::Path, bus: &str) {
        std::os::unix::fs::symlink(root.join("bus").join(bus), device.join("subsystem"))
            .expect("its bus");
    }

    /// The interface `name` under `net` of the device at `device`, with the
    /// hardware address `address` -- and, where a bond holds it, the
    /// address it came with.
    fn addressed(
        net: &std::path::Path,
        name: &str,
        device: &std::path::Path,
        addresses: (&str, Option<&str>),
    ) {
        std::os::unix::fs::symlink(device, net.join(name).join("device")).expect("its device");
        std::fs::write(net.join(name).join("address"), format!("{}\n", addresses.0))
            .expect("its address");
        if let Some(permanent) = addresses.1 {
            let held = net.join(name).join("bonding_slave");
            std::fs::create_dir(&held).expect("held by a bond");
            std::fs::write(held.join("perm_hwaddr"), format!("{permanent}\n")).expect("its own");
        }
    }

    /// An adapter on USB under `root`, at the port `port` of the
    /// controller at `0000:00:14.0`, with the interface `name` of
    /// `ifindex`, the USB device's vendor `0525`, product `a4a2` and serial
    /// `serial`, and the hardware address `address`.
    fn adapter_at(
        root: &std::path::Path,
        (name, ifindex): (&str, &str),
        (port, serial): (&str, &str),
        address: &str,
    ) {
        let net = root.join("net");
        interface(&net, name, ifindex, ifindex);
        let controller = root.join("devices").join("pci0000:00").join("0000:00:14.0");
        let usb = controller.join("usb1").join(port);
        let function = usb.join(format!("{port}:1.0"));
        std::fs::create_dir_all(&function).expect("the adapter");
        if controller.join("subsystem").symlink_metadata().is_err() {
            on_bus(root, &controller, "pci");
        }
        on_bus(root, &usb, "usb");
        on_bus(root, &function, "usb");
        for (file, said) in [
            ("idVendor", "0525"),
            ("idProduct", "a4a2"),
            ("serial", serial),
        ] {
            std::fs::write(usb.join(file), format!("{said}\n")).expect("what it says");
        }
        addressed(&net, name, &function, (address, None));
    }

    /// Verifies: REQ-FIREWALL-222. Technique: partition. Oracle: specification.
    #[test]
    fn every_card_is_each_interface_with_a_device_whether_a_bond_holds_it_is_taking_it_or_none_does()
     {
        let root = tempfile::tempdir().expect("a directory");
        let net = root.path().join("net");
        // eth1 held, its own address kept; eth2 in no bond; eth3 inside the
        // taking, the bond's address given it -- eth1's -- and none of its
        // own kept yet, its `master` not linked.
        card_at(
            root.path(),
            ("eth1", "5"),
            "0000:00:05.0",
            ("52:54:00:00:00:01", Some("52:54:00:00:00:01")),
        );
        card_at(
            root.path(),
            ("eth2", "6"),
            "0000:00:06.0",
            ("52:54:00:00:00:02", None),
        );
        card_at(
            root.path(),
            ("eth3", "7"),
            "0000:00:07.0",
            ("52:54:00:00:00:01", None),
        );
        std::fs::create_dir(net.join("eth3").join("bonding_slave")).expect("being taken");
        // A bond, with eth1's address, and a VLAN on it: no card either.
        interface(&net, "trunk", "4", "4");
        std::fs::create_dir(net.join("trunk").join("bonding")).expect("a bond");
        std::fs::write(net.join("trunk").join("address"), "52:54:00:00:00:01\n")
            .expect("its address");
        interface(&net, "guests", "8", "4");
        assert_eq!(every_card(&net), BTreeSet::from([5, 6, 7]));
        // eth3 by no socket, as the taking leaves it: a card all the same.
        assert_eq!(card(&net, &socket("52:54:00:00:00:03~pci")), None);
        assert_eq!(every_card(&root.path().join("none")), BTreeSet::new());
    }

    #[test]
    fn a_bond_s_cards_are_those_it_holds_and_those_its_binding_names() {
        let root = tempfile::tempdir().expect("a directory");
        let net = root.path().join("net");
        // eth1 held by the bond, which gave it its own address; eth2 not
        // yet held; eth3 another card; trunk the bond, with eth1's address.
        card_at(
            root.path(),
            ("eth1", "5"),
            "0000:00:05.0",
            ("02:00:00:00:00:01", Some("52:54:00:00:00:01")),
        );
        card_at(
            root.path(),
            ("eth2", "6"),
            "0000:00:06.0",
            ("52:54:00:00:00:02", None),
        );
        card_at(
            root.path(),
            ("eth3", "7"),
            "0000:00:07.0",
            ("52:54:00:00:00:03", None),
        );
        interface(&net, "trunk", "4", "4");
        std::fs::write(net.join("trunk").join("address"), "02:00:00:00:00:01\n")
            .expect("its address");
        std::fs::create_dir(net.join("trunk").join("bonding")).expect("a bond");
        std::os::unix::fs::symlink("../eth1", net.join("trunk").join("lower_eth1")).expect("held");
        assert_eq!(card(&net, &socket("52:54:00:00:00:01~pci")), Some(5));
        assert_eq!(card(&net, &socket("52:54:00:00:00:02~pci")), Some(6));
        assert_eq!(card(&net, &socket("pci-0000:00:07.0")), Some(7));
        // The address the bond gave its card, the bond's own, is no socket.
        assert_eq!(card(&net, &socket("02:00:00:00:00:01~pci")), None);
        assert_eq!(card(&net, &socket("pci-0000:00:09.0")), None);
        assert_eq!(card(&net, &socket("52:54:00:00:00:09~pci")), None);
        assert_eq!(
            card(&root.path().join("none"), &socket("52:54:00:00:00:01~pci")),
            None
        );
        // A card a bond is taking, with the address the bond gave it --
        // eth1's -- and no address of its own kept yet, is not eth1.
        card_at(
            root.path(),
            ("eth4", "8"),
            "0000:00:08.0",
            ("52:54:00:00:00:01", None),
        );
        assert_eq!(card(&net, &socket("52:54:00:00:00:01~pci")), Some(5));
        assert_eq!(
            cards(
                &net,
                "trunk",
                &[socket("52:54:00:00:00:02~pci"), socket("pci-0000:00:09.0")]
            ),
            BTreeSet::from([5, 6])
        );
        assert_eq!(cards(&net, "gone", &[]), BTreeSet::new());
        std::os::unix::fs::symlink("../nothing", net.join("trunk").join("lower_nothing"))
            .expect("a stale link");
        assert_eq!(cards(&net, "trunk", &[]), BTreeSet::from([5]));
        // A card the bond holds is held, one it does not hold yet is not,
        // and neither is an index no interface has.
        std::os::unix::fs::symlink("../trunk", net.join("eth1").join("master")).expect("held");
        assert!(held(&net, 5));
        assert!(!held(&net, 6));
        assert!(!held(&net, 9));
        assert!(exists(&net, 6));
        assert!(!exists(&net, 9));
        assert!(!exists(&root.path().join("none"), 5));
    }

    /// Verifies: REQ-NET-888. Technique: partition -- a bond's card on PCI
    /// and adapters on USB that say its address, or the address of a card
    /// found on USB, from another device or the same. Oracle: the rule a
    /// card's `.link` file matches by: the address and where the card was
    /// found, never the address alone.
    #[test]
    fn an_adapter_that_says_a_card_s_address_elsewhere_is_no_card_of_the_socket() {
        let root = tempfile::tempdir().expect("a directory");
        let net = root.path().join("net");
        // eth1, a bond's card on PCI, holds the bond's address and keeps
        // its own; enx1 on USB says eth1's own, and is held by no bond.
        card_at(
            root.path(),
            ("eth1", "5"),
            "0000:00:05.0",
            ("02:00:00:00:00:01", Some("52:54:00:00:00:01")),
        );
        adapter_at(
            root.path(),
            ("enx1", "9"),
            ("1-2", "copy-1"),
            "52:54:00:00:00:01",
        );
        assert_eq!(card(&net, &socket("52:54:00:00:00:01~pci")), Some(5));
        // Without eth1, the adapter is still no card of the socket.
        std::fs::remove_file(net.join("eth1").join("device")).expect("eth1 gone");
        assert_eq!(card(&net, &socket("52:54:00:00:00:01~pci")), None);
        // A card found on USB is the adapter of its vendor, product and
        // serial, and not one of another serial that says its address.
        adapter_at(
            root.path(),
            ("enx2", "10"),
            ("1-3", "dock-1"),
            "02:5a:7e:13:00:01",
        );
        adapter_at(
            root.path(),
            ("enx3", "11"),
            ("1-4", "dock-2"),
            "02:5a:7e:13:00:01",
        );
        let dock = |serial: &[u8]| {
            socket(&format!(
                "02:5a:7e:13:00:01~usb~0525~a4a2~{}",
                atomos_hexadecimal::encode(serial)
            ))
        };
        assert_eq!(card(&net, &dock(b"dock-1")), Some(10));
        assert_eq!(card(&net, &dock(b"dock-2")), Some(11));
        assert_eq!(card(&net, &dock(b"dock-3")), None);
        assert_eq!(card(&net, &socket("02:5a:7e:13:00:01~pci")), None);
        // Nor is a PCI slot the adapter beneath its controller.
        assert_eq!(card(&net, &socket("pci-0000:00:14.0")), None);
    }
}
