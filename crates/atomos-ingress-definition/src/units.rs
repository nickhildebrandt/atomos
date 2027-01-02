// SPDX-License-Identifier: Apache-2.0

//! The names the build and the ingress program's units share (decision
//! 0086): each unit, the account the program runs as, where the program
//! lies, the rules of udev's that name each card of a bond, and the
//! device each network's unit, and each card's, is upheld by. The build writes the units by
//! them (atomos-modules' `ingress`), the configuration's expectations ask
//! the machine for them, and the program and the test daemon name them
//! alike.

use atomos_network_plan::Card;
use atomos_programs::unit_name;

use crate::attachment::Attachment;

/// The unit that loads and pins the program.
pub const UNIT: &str = "atomos-ingress.service";

/// The unit that writes the clients that hold a lease into the program's
/// table (atomos-ingress's `clients`).
pub const CLIENTS: &str = "atomos-ingress-clients.service";

/// The unit that assesses at boot what the program protects
/// (atomos-ingress's `assessment`).
pub const ASSESSMENT: &str = "atomos-ingress-assessment.service";

/// The account the program is loaded and attached as: the owner of what is
/// pinned, which outlives each run.
pub const ACCOUNT: &str = "atomos-ingress";

/// Where the program is on the machine: beside the other programs atomos
/// ships, in the verified system.
pub const PROGRAM: &str = atomos_programs::INGRESS.path;

/// The rules of udev's, which the build writes, that find each card of a
/// bond by the socket the machine's binding gives it and name it by its
/// name ([`card_name`]): an alias of the card's device's unit
/// ([`card_device`]), which upholds the card's unit ([`card_instance`]).
/// They name; they run nothing.
pub const RULES: &str = "/etc/udev/rules.d/90-atomos-ingress.rules";

/// The unit systemd has for the network device `interface`, its name
/// escaped as systemd escapes a path's: a `-` is `\x2d`.
#[must_use]
pub fn device(interface: &str) -> String {
    format!(
        "sys-subsystem-net-devices-{}.device",
        interface.replace('-', "\\x2d")
    )
}

/// The drop-in by which the device of `interface` upholds the network's
/// unit (`Upholds=`): while the device is there, systemd starts the unit
/// whenever it finds it stopped -- at boot, as the interface appears anew,
/// and once a stop the interface's going queued has run, though the
/// interface came back before it did.
#[must_use]
pub fn upholding(interface: &str) -> String {
    format!(
        "/etc/systemd/system/{}.d/10-atomos-upholds.conf",
        device(interface)
    )
}

/// The unit that protects the network whose interface is `interface`: one
/// for each network, started as its interface appears.
#[must_use]
pub fn instance(interface: &str) -> String {
    format!("atomos-ingress@{interface}.service")
}

/// The name of the card `socket` of a bond among `attachments`, as the
/// configuration knows it: the first network of them that arrives on the
/// card, and the card's number among that network's sockets, from 1 --
/// `<network>-<number>`, which needs no escape in a unit's name or a claim's
/// id. None where no network of them arrives on `socket`.
#[must_use]
pub fn card_name(attachments: &[Attachment], socket: &Card) -> Option<String> {
    attachments.iter().find_map(|attachment| {
        attachment
            .sockets
            .iter()
            .position(|named| named == socket)
            .map(|at| format!("{}-{}", attachment.interface, at + 1))
    })
}

/// The network and the number the card's name `name` is made of
/// ([`card_name`]): none where it is no such name -- a network's name of
/// letters, digits, `-` and `_`, a `-`, and a number from 1 written as it
/// reads.
#[must_use]
pub fn card_named(name: &str) -> Option<(&str, usize)> {
    let (network, number) = name.rsplit_once('-')?;
    let read: usize = number.parse().ok()?;
    let named = !network.is_empty()
        && network
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-' || byte == b'_');
    (named && read > 0 && read.to_string() == number).then_some((network, read))
}

/// The socket of the card `name` among `attachments`, looked up as
/// [`card_name`] names it: the socket at the card's number among its
/// network's, which is the one `name` names. None where `name` is no
/// card's name, its network is none of `attachments`, or the socket at its
/// number is none.
#[must_use]
pub fn card_socket(name: &str, attachments: &[Attachment]) -> Option<Card> {
    let (network, number) = card_named(name)?;
    let attachment = attachments
        .iter()
        .find(|attachment| attachment.interface == network)?;
    let socket = attachment.sockets.get(number - 1)?;
    (card_name(attachments, socket).as_deref() == Some(name)).then(|| socket.clone())
}

/// The path the card `name` ([`card_name`]) is known by among systemd's
/// devices: the alias udev gives the card's device (`SYSTEMD_ALIAS`,
/// systemd.device(5)), in a directory of the program's own beside systemd's
/// own names of the network devices, so that no interface's name is ever
/// one of them.
#[must_use]
pub fn card_alias(name: &str) -> String {
    format!("/sys/subsystem/net/atomos-cards/{name}")
}

/// The unit systemd has for the card `name`, by its alias
/// ([`card_alias`]): the path escaped by systemd's one escape
/// (`systemd-escape --path`, [`atomos_programs::unit_name`]). None where
/// `name` is no card's name ([`card_named`]).
#[must_use]
pub fn card_device(name: &str) -> Option<String> {
    let escaped = unit_name::escaped(&card_alias(name), unit_name::Mode::Path);
    escaped
        .filter(|_| card_named(name).is_some())
        .map(|device| format!("{device}.device"))
}

/// The drop-in by which the card `name`'s device upholds the card's unit
/// ([`card_instance`]), as [`upholding`] is a network's: none where
/// `name` is no card's name ([`card_device`]).
#[must_use]
pub fn card_upholding(name: &str) -> Option<String> {
    card_device(name).map(|device| format!("/etc/systemd/system/{device}.d/10-atomos-upholds.conf"))
}

/// The status a card's run ends with where no card is its socket yet: a
/// card a bond is taking, which carries another card's address and not
/// yet, in its `bonding_slave`, the one it came with -- the one failure of
/// a card's run that its unit's next start mends (`EX_TEMPFAIL`).
pub const NO_CARD_YET: u8 = 75;

/// The status a card's run ends with where the kernel refused it -- its
/// entries, its link, the pins' lock: said once, its refusal stated
/// ([`crate::protected::REFUSED`]), and no failure of its unit, which is
/// done and not started again until the card goes and comes back.
pub const CARD_REFUSED: u8 = 3;

/// The unit that judges the networks on a bond on its card `name`
/// ([`card_name`]): one for each card of a bond the machine's binding
/// names, started as the card appears.
#[must_use]
pub fn card_instance(name: &str) -> String {
    format!("atomos-ingress-card@{name}.service")
}

/// The word a network's unit is given after its attachment where the
/// cards of its bond have units of their own ([`card_instance`]): the
/// network's unit then leaves its entries on every card there to those
/// units, which made them and take them away as the cards go.
pub const CARDED: &str = "carded";

/// The words a network's unit runs the program with to `verb` -- `attach`
/// as it starts, `detach` as it stops -- for the network of `attachment`:
/// the verb, the attachment, and [`CARDED`] where a socket of `cards`, the
/// cards of the machine's bonds that have units of their own, is one the
/// network arrives on.
#[must_use]
pub fn network_words(verb: &str, attachment: &Attachment, cards: &[Card]) -> Vec<String> {
    let mut words = vec![verb.to_owned(), attachment.to_string()];
    if cards
        .iter()
        .any(|socket| attachment.sockets.contains(socket))
    {
        words.push(CARDED.to_owned());
    }
    words
}

#[cfg(test)]
mod tests {
    use atomos_network_plan::Card;

    use super::{
        card_alias, card_device, card_instance, card_name, card_named, card_socket, card_upholding,
        device, instance, network_words, upholding,
    };

    /// The card a word says.
    fn card(word: &str) -> Card {
        Card::of_word(word).expect("a card")
    }

    /// Verifies: REQ-FIREWALL-219. Technique: partition. Oracle: specification.
    #[test]
    fn a_network_s_unit_is_told_whether_the_cards_of_its_bond_have_units() {
        let bonded =
            crate::attachment::read("3:bond+52:54:00:00:00:01~pci+52:54:00:00:00:02~pci=early")
                .expect("an attachment");
        let cards = [
            card("52:54:00:00:00:02~pci"),
            card("52:54:00:00:00:09~pci"),
            card("52:54:00:00:00:01~pci"),
        ];
        assert_eq!(
            network_words("attach", &bonded, &cards),
            [
                "attach",
                "3:bond+52:54:00:00:00:01~pci+52:54:00:00:00:02~pci=early",
                "carded",
            ]
        );
        // A bond none of whose cards has a unit: nothing beside.
        assert_eq!(
            network_words("attach", &bonded, &cards[1..2]),
            [
                "attach",
                "3:bond+52:54:00:00:00:01~pci+52:54:00:00:00:02~pci=early"
            ]
        );
        // A network on a card in no bond: no card of its has a unit.
        let plain = crate::attachment::read("1:lan+52:54:00:00:00:07~pci=early").expect("one");
        assert_eq!(
            network_words("detach", &plain, &cards),
            ["detach", "1:lan+52:54:00:00:00:07~pci=early"]
        );
    }

    #[test]
    fn each_network_has_a_unit_of_its_own() {
        assert_eq!(instance("lan"), "atomos-ingress@lan.service");
    }

    /// Verifies: REQ-FIREWALL-219. Technique: partition. Oracle: specification.
    #[test]
    fn each_card_of_a_bond_has_a_unit_of_its_own_named_by_its_network_and_its_number() {
        // A card of a bond by its first network's name and its number
        // there, its device by the alias udev gives it, escaped as
        // systemd-escape --path escapes it: the unit's name needs no escape.
        assert_eq!(
            card_instance("lan-ber-2"),
            "atomos-ingress-card@lan-ber-2.service"
        );
        assert_eq!(card_alias("lan-2"), "/sys/subsystem/net/atomos-cards/lan-2");
        assert_eq!(
            card_device("lan-ber-2").as_deref(),
            Some("sys-subsystem-net-atomos\\x2dcards-lan\\x2dber\\x2d2.device")
        );
        assert_eq!(
            card_upholding("lan-2").as_deref(),
            Some(
                "/etc/systemd/system/sys-subsystem-net-atomos\\x2dcards-lan\\x2d2.device.d/\
                 10-atomos-upholds.conf"
            )
        );
        // What is no card's name names no card's device, whatever systemd
        // would make of its alias: a space, a `\`, a byte beyond ASCII, a
        // part of a path, a socket, no number, a number from 0 or written
        // with a 0 before it.
        for name in [
            ".a b\\\u{f6}-1",
            "a/b-1",
            "52:54:00:00:01:02",
            "lan",
            "lan-",
            "-1",
            "lan-0",
            "lan-01",
        ] {
            assert_eq!(card_named(name), None, "{name:?}");
            assert_eq!(card_device(name), None, "{name:?}");
            assert_eq!(card_upholding(name), None, "{name:?}");
        }
        assert_eq!(card_named("lan-ber-12"), Some(("lan-ber", 12)));
    }

    /// Verifies: REQ-FIREWALL-219. Technique: partition. Oracle:
    /// specification.
    #[test]
    fn a_card_is_named_by_the_first_network_on_it_and_its_number_and_looked_up_by_that_name() {
        let attachments = [
            "1:lan+52:54:00:00:00:07~pci=early",
            "3:bond+52:54:00:00:00:01~pci+pci-0000:00:10.0=early",
            "4:guests/20+52:54:00:00:00:01~pci+pci-0000:00:10.0=early",
        ]
        .map(|written| crate::attachment::read(written).expect("an attachment"));
        assert_eq!(
            card_name(&attachments, &card("pci-0000:00:10.0")).as_deref(),
            Some("bond-2")
        );
        assert_eq!(
            card_name(&attachments, &card("52:54:00:00:00:01~pci")).as_deref(),
            Some("bond-1")
        );
        assert_eq!(
            card_name(&attachments, &card("52:54:00:00:00:09~pci")),
            None
        );
        // The bond's card's address, found elsewhere, is another card.
        assert_eq!(
            card_name(&attachments, &card("52:54:00:00:00:01~usb~0525~a4a2")),
            None
        );
        assert_eq!(
            card_socket("bond-2", &attachments),
            Some(card("pci-0000:00:10.0"))
        );
        // Each card by the first network on it alone, at a number it has.
        for name in ["guests-1", "bond-3", "other-1", "bond-0", "bond"] {
            assert_eq!(card_socket(name, &attachments), None, "{name}");
        }
        // Given the bond's networks alone, as its card's unit is, a card's
        // name reads the same.
        assert_eq!(
            card_socket("bond-1", &attachments[1..]),
            Some(card("52:54:00:00:00:01~pci"))
        );
    }

    #[test]
    fn a_network_s_device_is_named_as_systemd_escapes_it() {
        assert_eq!(device("lan"), "sys-subsystem-net-devices-lan.device");
        assert_eq!(
            device("lan-ber"),
            "sys-subsystem-net-devices-lan\\x2dber.device"
        );
        assert_eq!(
            upholding("lan-ber"),
            "/etc/systemd/system/sys-subsystem-net-devices-lan\\x2dber.device.d/\
             10-atomos-upholds.conf"
        );
    }
}
