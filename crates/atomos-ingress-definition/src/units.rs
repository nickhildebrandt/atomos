// SPDX-License-Identifier: Apache-2.0

//! The names the build and the ingress program's units share (decision
//! 0086): each unit, the account the program runs as, where the program
//! lies, the rules of udev's that name each card of a bond, and the
//! device each network's unit, and each card's, is upheld by. The build writes the units by
//! them (atomos-modules' `ingress`), the configuration's expectations ask
//! the machine for them, and the program and the test daemon name them
//! alike.

use atomos_programs::unit_name;

use crate::attachment::socket_named;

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

/// The rules of udev's, which the build writes, that name each card of a
/// bond by the socket the machine's binding gives it: an alias of the
/// card's device's unit ([`card_device`]), which upholds the card's unit
/// ([`card_instance`]). They name; they run nothing.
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

/// The path the card `socket` is named by among systemd's devices: the
/// alias udev gives the card's device (`SYSTEMD_ALIAS`, systemd.device(5)),
/// in a directory of the program's own beside systemd's own names of the
/// network devices, so that no interface's name is ever one of them.
#[must_use]
pub fn card_alias(socket: &str) -> String {
    format!("/sys/subsystem/net/atomos-cards/{socket}")
}

/// The unit systemd has for the card `socket`, by its alias
/// ([`card_alias`]): the path escaped by systemd's one escape
/// (`systemd-escape --path`, [`atomos_programs::unit_name`]). None where
/// `socket` is no socket ([`socket_named`]), which names no card.
#[must_use]
pub fn card_device(socket: &str) -> Option<String> {
    let escaped = unit_name::escaped(&card_alias(socket), unit_name::Mode::Path);
    escaped
        .filter(|_| socket_named(socket))
        .map(|name| format!("{name}.device"))
}

/// The drop-in by which the card `socket`'s device upholds the card's unit
/// ([`card_instance`]), as [`upholding`] is a network's: none where
/// `socket` is no socket ([`card_device`]).
#[must_use]
pub fn card_upholding(socket: &str) -> Option<String> {
    card_device(socket)
        .map(|device| format!("/etc/systemd/system/{device}.d/10-atomos-upholds.conf"))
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

/// The unit that judges the networks on a bond on its card `socket`: one
/// for each card of a bond the machine's binding names, started as the
/// card appears.
#[must_use]
pub fn card_instance(socket: &str) -> String {
    format!("atomos-ingress-card@{socket}.service")
}

/// The words a network's unit runs the program with to `verb` -- `attach`
/// as it starts, `detach` as it stops -- for the network of `attachment`:
/// the verb, the attachment, and each socket of `cards`, the cards of the
/// machine's bonds that have units of their own ([`card_instance`]), that
/// the network arrives on -- whose entries the network's unit leaves to
/// those units.
#[must_use]
pub fn network_words(
    verb: &str,
    attachment: &crate::attachment::Attachment,
    cards: &[String],
) -> Vec<String> {
    [verb.to_owned(), attachment.to_string()]
        .into_iter()
        .chain(
            cards
                .iter()
                .filter(|socket| attachment.sockets.contains(socket))
                .cloned(),
        )
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{
        card_alias, card_device, card_instance, card_upholding, device, instance, network_words,
        upholding,
    };

    /// Verifies: REQ-FIREWALL-219. Technique: partition. Oracle: specification.
    #[test]
    fn a_network_s_unit_is_told_the_cards_of_its_own_that_have_units() {
        let bonded = crate::attachment::read("3:bond+52:54:00:00:00:01+52:54:00:00:00:02=early")
            .expect("an attachment");
        let cards = [
            "52:54:00:00:00:02".to_owned(),
            "52:54:00:00:00:09".to_owned(),
            "52:54:00:00:00:01".to_owned(),
        ];
        assert_eq!(
            network_words("attach", &bonded, &cards),
            [
                "attach",
                "3:bond+52:54:00:00:00:01+52:54:00:00:00:02=early",
                "52:54:00:00:00:02",
                "52:54:00:00:00:01",
            ]
        );
        // A network on a card in no bond: no card of its has a unit.
        let plain = crate::attachment::read("1:lan+52:54:00:00:00:07=early").expect("one");
        assert_eq!(
            network_words("detach", &plain, &cards),
            ["detach", "1:lan+52:54:00:00:00:07=early"]
        );
    }

    #[test]
    fn each_network_has_a_unit_of_its_own() {
        assert_eq!(instance("lan"), "atomos-ingress@lan.service");
    }

    /// Verifies: REQ-FIREWALL-219. Technique: partition. Oracle: specification.
    #[test]
    fn each_card_of_a_bond_has_a_unit_of_its_own_its_device_named_by_its_socket() {
        // A card of a bond by its socket, its device by the alias udev gives
        // it, escaped as systemd-escape --path escapes it.
        assert_eq!(
            card_instance("52:54:00:00:01:02"),
            "atomos-ingress-card@52:54:00:00:01:02.service"
        );
        assert_eq!(
            card_alias("pci-0000:00:10.0"),
            "/sys/subsystem/net/atomos-cards/pci-0000:00:10.0"
        );
        assert_eq!(
            card_device("pci-0000:00:10.0").as_deref(),
            Some("sys-subsystem-net-atomos\\x2dcards-pci\\x2d0000:00:10.0.device")
        );
        assert_eq!(
            card_device("52:54:00:00:01:02").as_deref(),
            Some("sys-subsystem-net-atomos\\x2dcards-52:54:00:00:01:02.device")
        );
        assert_eq!(
            card_upholding("52:54:00:00:01:02").as_deref(),
            Some(
                "/etc/systemd/system/sys-subsystem-net-atomos\\x2dcards-52:54:00:00:01:02.device.d/\
                 10-atomos-upholds.conf"
            )
        );
        // What is no socket names no card's device, whatever systemd would
        // make of its alias: a space, a `\`, a byte beyond ASCII, a `.`
        // that begins it, a part of a path.
        for socket in [".a b\\\u{f6}", "..", "a/b", "52:54:00:00:01:0g"] {
            assert_eq!(card_device(socket), None, "{socket:?}");
            assert_eq!(card_upholding(socket), None, "{socket:?}");
        }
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
