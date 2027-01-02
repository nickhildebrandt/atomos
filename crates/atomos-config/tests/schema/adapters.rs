// SPDX-License-Identifier: Apache-2.0

//! Where a card a socket names by its hardware address was found, recorded
//! in a machine's file (attack-r13-2, Q-119): read with the file, and each
//! record held to its form at its line.

use atomos_config::error::Error;
use atomos_network_plan::{Found, UsbDevice, UsbId};

use crate::common::projects::on;
use crate::common::refusals::expect_invalid_on;

/// The project's network the machine joins, which somebody else runs.
const LAN: &str = "networks:\n  - name: lan\n    internet: none\n";

/// The machine's file on [`LAN`], its socket the card `a4:bb:6d:00:1f:01`,
/// with the record `found` says of it.
fn recorded(found: &str) -> String {
    format!(
        "networks:\n  - network: lan\n    socket: a4:bb:6d:00:1f:01\n    tagged: \
         false\nadapters:\n  - adapter: a4:bb:6d:00:1f:01\n{found}"
    )
}

/// Verifies: REQ-NET-888. Technique: partition. Oracle: specification.
///
/// A machine's file that names its socket by the card's address and records
/// where the card was found assembles, the record read as the settings hold
/// it: on PCI, or on USB as the device of its vendor, product and serial.
#[test]
fn a_socket_by_address_and_the_record_of_its_card_are_read_together() {
    let on_usb = Found::Usb(UsbDevice {
        vendor: UsbId::from(0x0bda_u16),
        product: UsbId::from(0x8153_u16),
        serial: Some("000001".parse().expect("a serial udev records")),
    });
    for (found, expected) in [
        ("    bus: pci\n", Found::Pci),
        (
            "    bus: usb\n    vendor: 0bda\n    product: \"8153\"\n    serial: \"000001\"\n",
            on_usb,
        ),
    ] {
        let config = on(LAN, &recorded(found))
            .unwrap_or_else(|error| panic!("{found}: {}", atomos_error::said(&error)));
        assert_eq!(config.adapters.len(), 1, "{found}");
        let adapter = config.adapters[0]
            .recorded("gw.atomos.yaml")
            .unwrap_or_else(|error| panic!("{found}: {}", atomos_error::said(&error)));
        assert_eq!(
            (adapter.adapter.to_string(), adapter.bus),
            ("a4:bb:6d:00:1f:01".to_owned(), expected),
            "{found}"
        );
    }
}

/// Verifies: REQ-NET-888. Technique: partition. Oracle: specification.
///
/// A record the machine's file writes out of its form is refused at its own
/// line as its field, as the file is checked: a bus no word names, a key of
/// USB beside `bus: pci`, a USB record without its vendor -- at its `bus`
/// -- and an address in capitals.
#[test]
fn a_record_out_of_its_form_is_refused_at_its_line_as_the_file_is_checked() {
    for (found, field, line) in [
        (
            "    bus: pci\n    serial: \"000001\"\n",
            "adapters.serial",
            8,
        ),
        (
            "    bus: usb\n    product: \"8153\"\n",
            "adapters.vendor",
            7,
        ),
    ] {
        let invalid = expect_invalid_on(LAN, &recorded(found));
        assert_eq!(
            (invalid.field.as_str(), invalid.location.line),
            (field, line),
            "{found}"
        );
    }
    let capitals = "networks:\n  - network: lan\n    socket: pci-0000:03:00.0\n    tagged: \
                    false\nadapters:\n  - adapter: \"A4:BB:6D:00:1F:01\"\n    bus: pci\n";
    let invalid = expect_invalid_on(LAN, capitals);
    assert_eq!(
        (invalid.field.as_str(), invalid.location.line),
        ("adapters.adapter", 6)
    );
    let refusals = match on(LAN, &recorded("    bus: thunderbolt\n")) {
        Err(Error::Refusals(every)) => every,
        Err(one) => vec![one],
        Ok(_) => panic!("read: a bus no word names"),
    };
    assert!(
        refusals.iter().any(|refusal| matches!(
            refusal,
            Error::Parse { location: Some(location), .. } if location.line == 7
        )),
        "{}",
        refusals
            .iter()
            .map(|refusal| atomos_error::said(refusal))
            .collect::<Vec<_>>()
            .join("\n")
    );
}
