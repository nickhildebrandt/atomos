// SPDX-License-Identifier: Apache-2.0

//! A card's identity: its written forms, the one rule a card is matched by
//! ([`Card::is`]) and the `.link` keys it writes ([`Card::link_match`]).

use proptest::prelude::{any, proptest};

use super::{
    ANY_PCI_SLOT, Bus, Card, DevicePath, Found, HardwareAddress, Seen, Unidentified, UsbDevice,
    UsbId, UsbSerial,
};

/// The address every card below reports.
const ADDRESS: &str = "02:5a:7e:13:00:01";

fn address(written: &str) -> HardwareAddress {
    written.parse().expect("an address")
}

fn path(written: &str) -> DevicePath {
    written.parse().expect("a path")
}

fn usb(vendor: &str, product: &str, serial: Option<&str>) -> UsbDevice {
    UsbDevice {
        vendor: vendor.parse().expect("a vendor"),
        product: product.parse().expect("a product"),
        serial: serial.map(|serial| serial.parse().expect("a serial")),
    }
}

/// Whether `pattern` matches `text` as fnmatch(3) does with no flags, for
/// the two characters [`ANY_PCI_SLOT`] and the link files here use: `?`
/// any one character, and every other itself. The oracle udev's
/// `Path=` is judged by, written apart from the code under test.
fn fnmatch(pattern: &str, text: &str) -> bool {
    pattern.len() == text.len()
        && pattern
            .bytes()
            .zip(text.bytes())
            .all(|(wanted, had)| wanted == b'?' || wanted == had)
}

#[test]
fn a_hardware_address_is_six_lowercase_pairs_and_written_back_as_read() {
    // Requirement: decision 0338 item 4 -- a card known by the address
    // its maker gave it, as udev's `PermanentMACAddress=` and the
    // settings write it. Technique: partition and boundary values over
    // IEEE 802's written form. Oracle: IEEE 802's six octets, written
    // in lowercase hexadecimal pairs.
    for good in [
        "a4:bb:6d:00:1f:01",
        "00:00:00:00:00:00",
        "ff:ff:ff:ff:ff:ff",
    ] {
        let address: HardwareAddress = good.parse().expect(good);
        assert_eq!(address.to_string(), good);
        assert_eq!(String::from(address), good);
        assert_eq!(HardwareAddress::from(address.octets()), address);
    }
    assert_eq!(
        address("a4:bb:6d:00:1f:01").octets(),
        [0xa4, 0xbb, 0x6d, 0x00, 0x1f, 0x01]
    );
    for bad in [
        "",
        "A4:BB:6D:00:1F:01",
        "a4:bb:6d:00:1f",
        "a4:bb:6d:00:1f:01:02",
        "a4-bb-6d-00-1f-01",
        "a4:bb:6d:00:1f:1",
        "a4:bb:6d:00:1f:0g",
        "+4:bb:6d:00:1f:01",
    ] {
        let refused = bad.parse::<HardwareAddress>().expect_err(bad);
        assert_eq!(
            refused,
            Unidentified::Unnamed {
                written: bad.to_owned()
            }
        );
    }
}

#[test]
fn a_path_is_a_pci_slot_as_udev_writes_it() {
    // Requirement: decision 0338 item 4 -- a card known by its slot, as
    // udev's `ID_PATH` writes it. Technique: partition and boundary
    // values (the domain's, the device's and the function's bounds).
    // Oracle: the PCI slot's written form, `pci-DDDD:BB:DD.F`.
    for good in ["pci-0000:03:00.0", "pci-ffff:ff:1f.7"] {
        let path = path(good);
        assert_eq!(path.to_string(), good);
        assert_eq!(path.slot(), &good[4..]);
        assert_eq!(String::from(path), good);
        assert!(fnmatch(ANY_PCI_SLOT, good), "{good}");
    }
    for bad in [
        "",
        "0000:03:00.0",
        "pci-0000:03:00",
        "pci-0000:03:20.0",
        "pci-0000:03:00.8",
        "pci-0000:3:00.0",
        "pci-0000:03:00:00.0",
        "pci-0000:03:0A.0",
        "usb-0:2:1.0",
    ] {
        let refused = bad.parse::<DevicePath>().expect_err(bad);
        assert_eq!(
            refused,
            Unidentified::Unnamed {
                written: bad.to_owned()
            }
        );
    }
}

#[test]
fn a_usb_device_is_its_vendor_product_and_serial_as_udev_records_them() {
    // Requirement: REQ-NET-888 -- a card found on USB is known by the
    // device's vendor, product and serial, as udev records them.
    // Technique: partition and boundary values (four digits; a serial of
    // one character, of 126, of 127; every character udev keeps, and one
    // it replaces). Oracle: udev's `ID_VENDOR_ID` and `ID_MODEL_ID`, four
    // lowercase hex digits (`usb_id`, `%04x`), and its `ID_SERIAL_SHORT`,
    // `udev_replace_chars`' set, in a descriptor of 126 characters at most.
    for (written, number) in [("0bda", 0x0bda), ("0000", 0), ("ffff", 0xffff)] {
        let id: UsbId = written.parse().expect(written);
        assert_eq!(id.number(), number);
        assert_eq!(id, UsbId::from(number));
        assert_eq!(String::from(id), written);
    }
    for bad in ["", "bda", "0bda0", "0BDA", "0bdg", "+bda"] {
        assert_eq!(
            bad.parse::<UsbId>().expect_err(bad),
            Unidentified::NoUsbId {
                written: bad.to_owned()
            }
        );
    }
    let longest = "a".repeat(UsbSerial::LONGEST);
    for good in ["1", "000001", "AX88179:01#+-.=@_z", longest.as_str()] {
        let serial: UsbSerial = good.parse().expect(good);
        assert_eq!(serial.to_string(), good);
        assert_eq!(String::from(serial), good);
    }
    let too_long = "a".repeat(UsbSerial::LONGEST + 1);
    for bad in [
        "",
        "a b",
        "a*",
        "a?",
        "a[",
        "\"a\"",
        "a\\",
        "a/b",
        too_long.as_str(),
    ] {
        assert_eq!(
            bad.parse::<UsbSerial>().expect_err(bad),
            Unidentified::NoSerial {
                written: bad.to_owned()
            }
        );
    }
    assert_eq!(
        usb("0525", "a4a2", Some("dock-1")).to_string(),
        "0525:a4a2, serial dock-1"
    );
    assert_eq!(
        usb("0525", "a4a2", None).to_string(),
        "0525:a4a2, no serial"
    );
    assert_eq!(Found::Pci.to_string(), "on PCI");
    assert_eq!(
        Found::Usb(usb("0bda", "8153", Some("000001"))).to_string(),
        "on USB as 0bda:8153, serial 000001"
    );
}

#[test]
fn a_card_is_its_slot_or_its_address_and_where_it_was_found_and_nothing_else() {
    // Requirement: REQ-NET-888 -- a socket by address is no card without
    // the record of where it was found; decision 0338 item 4 -- a slot
    // is a card by itself. Technique: partition by form. Oracle: the two
    // forms and the record.
    let on_usb = Found::Usb(usb("0525", "a4a2", Some("dock-1")));
    assert_eq!(
        Card::of(ADDRESS, |_| Some(on_usb.clone())),
        Ok(Card::PermanentAddress {
            address: address(ADDRESS),
            found: on_usb.clone()
        })
    );
    let asked = std::cell::Cell::new(None);
    let recorded = Card::of(ADDRESS, |address| {
        asked.set(Some(address));
        Some(Found::Pci)
    })
    .expect("a recorded card");
    assert_eq!(asked.get(), Some(address(ADDRESS)));
    assert_eq!(recorded.to_string(), ADDRESS);
    assert_eq!(
        Card::of("pci-0000:03:00.0", |_| panic!("a slot needs no record")),
        Ok(Card::Path(path("pci-0000:03:00.0")))
    );
    assert_eq!(
        Card::of("pci-0000:03:00.0", |_| None).map(|card| card.to_string()),
        Ok("pci-0000:03:00.0".to_owned())
    );
    let unrecorded = Card::of(ADDRESS, |_| None).expect_err("no record");
    assert_eq!(
        unrecorded,
        Unidentified::Unrecorded {
            address: address(ADDRESS)
        }
    );
    assert!(
        unrecorded
            .to_string()
            .contains("any adapter's that says it")
    );
    let refused = Card::of("bond0", |_| Some(Found::Pci)).expect_err("a bond's name");
    assert_eq!(
        refused,
        Unidentified::Unnamed {
            written: "bond0".to_owned()
        }
    );
    assert!(refused.to_string().contains("pci-0000:03:00.0"));
}

/// A card bound by its address, as found as `found`, judged against each
/// card the kernel has of `rows`: its permanent address, its bus, whether it
/// is the card, and the row's name.
fn judged_rows(rows: Vec<(Found, Option<HardwareAddress>, Bus, bool, &str)>) {
    for (found, permanent, on, expected, row) in rows {
        let card = Card::PermanentAddress {
            address: address(ADDRESS),
            found,
        };
        assert_eq!(card.is(&Seen { permanent, on }), expected, "{row}");
    }
}

#[test]
fn a_card_is_matched_by_its_address_and_where_it_was_found_in_every_combination() {
    // Requirement: REQ-NET-888 -- the match of a card bound by its
    // address; attack-r13 decision 1, ruled (a); Q-119 (a card keeps its
    // network in another slot). Technique: decision table -- the card
    // found on PCI, against a card the kernel has on PCI, on USB or on
    // neither, its address the same or another; and a card by its slot.
    // Oracle: attack-r13 decision 1 (a) and Q-119, a row at a time.
    let recorded = usb("0525", "a4a2", Some("dock-1"));
    let other = address("02:5a:7e:13:00:02");
    let same = address(ADDRESS);
    let slot = |written: &str| Bus::Pci(path(written));
    judged_rows(vec![
        (
            Found::Pci,
            Some(same),
            slot("pci-0000:03:00.0"),
            true,
            "PCI, its slot",
        ),
        (
            Found::Pci,
            Some(same),
            slot("pci-0000:04:00.0"),
            true,
            "PCI, moved",
        ),
        (
            Found::Pci,
            Some(other),
            slot("pci-0000:03:00.0"),
            false,
            "PCI, another address",
        ),
        (
            Found::Pci,
            None,
            slot("pci-0000:03:00.0"),
            false,
            "PCI, no address",
        ),
        (
            Found::Pci,
            Some(same),
            Bus::Usb(recorded.clone()),
            false,
            "PCI's on USB",
        ),
        (
            Found::Pci,
            Some(same),
            Bus::Other,
            false,
            "PCI's, a link of its own",
        ),
    ]);
    // A card by its slot: that slot, whatever it says, and nothing else.
    let by_slot = Card::Path(path("pci-0000:03:00.0"));
    for (permanent, on, expected, row) in [
        (Some(other), slot("pci-0000:03:00.0"), true, "its slot"),
        (None, slot("pci-0000:03:00.0"), true, "its slot, no address"),
        (Some(same), slot("pci-0000:03:00.1"), false, "another slot"),
        (
            Some(same),
            Bus::Usb(usb("0525", "a4a2", None)),
            false,
            "on USB",
        ),
        (Some(same), Bus::Other, false, "a link of its own"),
    ] {
        assert_eq!(by_slot.is(&Seen { permanent, on }), expected, "{row}");
    }
}

#[test]
fn a_card_found_on_usb_is_matched_by_its_address_and_its_device_in_every_combination() {
    // Requirement: REQ-NET-888 -- the match of a card bound by its
    // address; attack-r13 decision 1, ruled (a); Q-119 (a card keeps its
    // network at another port). Technique: decision table -- the card
    // found on USB, with a serial or none, against a card the kernel has
    // on USB, on PCI or on neither, its address the same or another, and
    // its vendor, product and serial each the same or another. Oracle:
    // attack-r13 decision 1 (a) and Q-119, a row at a time.
    let recorded = usb("0525", "a4a2", Some("dock-1"));
    let other = address("02:5a:7e:13:00:02");
    let same = address(ADDRESS);
    let slot = |written: &str| Bus::Pci(path(written));
    judged_rows(vec![
        (
            Found::Usb(recorded.clone()),
            Some(same),
            Bus::Usb(recorded.clone()),
            true,
            "USB, all four",
        ),
        (
            Found::Usb(recorded.clone()),
            Some(other),
            Bus::Usb(recorded.clone()),
            false,
            "USB, another address",
        ),
        (
            Found::Usb(recorded.clone()),
            Some(same),
            Bus::Usb(usb("0bda", "a4a2", Some("dock-1"))),
            false,
            "USB, another vendor",
        ),
        (
            Found::Usb(recorded.clone()),
            Some(same),
            Bus::Usb(usb("0525", "8153", Some("dock-1"))),
            false,
            "USB, another product",
        ),
        (
            Found::Usb(recorded.clone()),
            Some(same),
            Bus::Usb(usb("0525", "a4a2", Some("other-7"))),
            false,
            "USB, another serial",
        ),
        (
            Found::Usb(recorded.clone()),
            Some(same),
            Bus::Usb(usb("0525", "a4a2", None)),
            false,
            "USB, no serial said",
        ),
        (
            Found::Usb(usb("0525", "a4a2", None)),
            Some(same),
            Bus::Usb(usb("0525", "a4a2", None)),
            true,
            "USB, none recorded, none said",
        ),
        (
            Found::Usb(usb("0525", "a4a2", None)),
            Some(same),
            Bus::Usb(recorded.clone()),
            true,
            // As the link file's `Property=` matches: no serial key, any
            // serial.
            "USB, none recorded, one said",
        ),
        (
            Found::Usb(recorded.clone()),
            Some(same),
            slot("pci-0000:03:00.0"),
            false,
            "USB's on PCI",
        ),
        (
            Found::Usb(recorded),
            Some(same),
            Bus::Other,
            false,
            "USB's, a link of its own",
        ),
    ]);
}

#[test]
fn the_link_file_matches_by_the_address_and_where_the_card_was_found() {
    // Requirement: REQ-NET-888, REQ-NET-889 -- the `.link` file's match
    // holds where the card was found, a key no link of the machine's own
    // carries. Technique: known answers, one per form. Oracle:
    // systemd.link(5)'s `[Match]` keys (`Path=`, `PermanentMACAddress=`,
    // `Property=`) and udev's `usb_id` property names.
    assert_eq!(
        Card::Path(path("pci-0000:03:00.0")).link_match().as_deref(),
        Some("Path=pci-0000:03:00.0")
    );
    let card = |found| Card::PermanentAddress {
        address: address(ADDRESS),
        found,
    };
    assert_eq!(
        card(Found::Pci).link_match().as_deref(),
        Some("PermanentMACAddress=02:5a:7e:13:00:01\nPath=pci-????:??:??.?")
    );
    assert_eq!(
        card(Found::Usb(usb("0525", "a4a2", Some("dock-1"))))
            .link_match()
            .as_deref(),
        Some(
            "PermanentMACAddress=02:5a:7e:13:00:01\n\
             Property=ID_BUS=usb ID_VENDOR_ID=0525 ID_MODEL_ID=a4a2 ID_SERIAL_SHORT=dock-1"
        )
    );
    assert_eq!(
        card(Found::Usb(usb("0525", "a4a2", None)))
            .link_match()
            .as_deref(),
        Some(
            "PermanentMACAddress=02:5a:7e:13:00:01\n\
             Property=ID_BUS=usb ID_VENDOR_ID=0525 ID_MODEL_ID=a4a2"
        )
    );
}

/// Verifies: REQ-NET-888. Technique: partition. Oracle: specification.
///
/// A card the plan holds by an address no settings bind matches no card
/// the kernel has, the address the same on every bus, and no `.link` file
/// names it: `Card::is` and `Card::link_match` as documented.
#[test]
fn a_card_no_settings_bind_is_no_card_s_match_and_no_link_file_names_it() {
    let card = Card::Unbound(address(ADDRESS));
    for on in [
        Bus::Pci(path("pci-0000:03:00.0")),
        Bus::Usb(usb("0525", "a4a2", Some("dock-1"))),
        Bus::Other,
    ] {
        let seen = Seen {
            permanent: Some(address(ADDRESS)),
            on,
        };
        assert!(!card.is(&seen), "{seen:?}");
    }
    assert_eq!(card.link_match(), None);
}

#[test]
fn a_card_reads_and_writes_in_the_plan_as_itself() {
    // Requirement: REQ-NET-656 -- a plan its writer writes reads back as
    // itself, a card's record with it. Technique: round trip, one per
    // form. Oracle: the value before the trip.
    for card in [
        Card::Path(path("pci-0000:03:00.0")),
        Card::PermanentAddress {
            address: address(ADDRESS),
            found: Found::Pci,
        },
        Card::PermanentAddress {
            address: address(ADDRESS),
            found: Found::Usb(usb("0525", "a4a2", Some("dock-1"))),
        },
        Card::PermanentAddress {
            address: address(ADDRESS),
            found: Found::Usb(usb("0525", "a4a2", None)),
        },
    ] {
        let written = atomos_json::to_string(&card).expect("a card written");
        let read: Card = atomos_json::from_str(&written).expect("a card read");
        assert_eq!(read, card, "{written}");
    }
    let written = atomos_json::to_string(&Card::PermanentAddress {
        address: address(ADDRESS),
        found: Found::Usb(usb("0525", "a4a2", None)),
    })
    .expect("a card written");
    assert!(!written.contains("serial"), "{written}");
}

#[test]
fn a_card_as_a_word_says_where_it_was_found_and_reads_back_as_itself() {
    // Requirement: REQ-NET-888 -- the word a program's command line names
    // a card by holds where it was found, so that the program matches it by
    // the card's rule. Technique: known answers and round trip, one per
    // form, a serial with the `+` and `=` of the words around it among
    // them; then each malformed form. Oracle: the value before the trip,
    // and the forms the word's description gives.
    let card = |found| Card::PermanentAddress {
        address: address(ADDRESS),
        found,
    };
    for (card, word) in [
        (Card::Path(path("pci-0000:03:00.0")), "pci-0000:03:00.0"),
        (card(Found::Pci), "02:5a:7e:13:00:01~pci"),
        (
            card(Found::Usb(usb("0525", "a4a2", Some("a+b=1")))),
            "02:5a:7e:13:00:01~usb~0525~a4a2~612b623d31",
        ),
        (
            card(Found::Usb(usb("0525", "a4a2", None))),
            "02:5a:7e:13:00:01~usb~0525~a4a2",
        ),
    ] {
        assert_eq!(card.word().as_deref(), Some(word));
        assert_eq!(Card::of_word(word), Ok(card), "{word}");
    }
    assert_eq!(Card::Unbound(address(ADDRESS)).word(), None);
    for word in [
        // An address alone says no card: where it was found is missing.
        "02:5a:7e:13:00:01",
        "02:5a:7e:13:00:01~",
        "02:5a:7e:13:00:01~pci~0525",
        "02:5a:7e:13:00:01~usb~0525",
        "02:5a:7e:13:00:01~usb~0525~A4A2",
        "02:5a:7e:13:00:01~usb~0525~a4a2~",
        "02:5a:7e:13:00:01~usb~0525~a4a2~6g",
        "02:5a:7e:13:00:01~usb~0525~a4a2~20",
        "02:5a:7e:13:00:01~usb~0525~a4a2~31~32",
        "02:5a:7e:13:00:01~firewire",
        "pci-0000:03:00.0~pci",
        "",
    ] {
        assert_eq!(
            Card::of_word(word),
            Err(Unidentified::Unworded {
                written: word.to_owned()
            }),
            "{word}"
        );
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-NET-888, REQ-NET-889. Technique: property -- any
    /// card found on PCI, any address, any slot, any USB device and port
    /// beneath a PCI controller. Oracle: the rule -- a card found on PCI
    /// never is a card the kernel has on USB or on no bus, and the
    /// `Path=` its link file writes, judged as fnmatch(3) judges it,
    /// matches every PCI card's `ID_PATH` and no USB card's beneath one.
    #[test]
    fn a_card_found_on_pci_is_never_one_on_usb_or_of_the_machine_s_own(
        octets in any::<[u8; 6]>(),
        (domain, bus, device, function) in (any::<u16>(), any::<u8>(), 0_u8..32, 0_u8..8),
        (vendor, product, port) in (any::<u16>(), any::<u16>(), 1_u8..16),
    ) {
        let slot = format!("pci-{domain:04x}:{bus:02x}:{device:02x}.{function}");
        let card = Card::PermanentAddress {
            address: HardwareAddress::from(octets),
            found: Found::Pci,
        };
        let permanent = Some(HardwareAddress::from(octets));
        let device = UsbDevice {
            vendor: vendor.into(),
            product: product.into(),
            serial: None,
        };
        let on_usb = Seen { permanent, on: Bus::Usb(device) };
        let on_no_bus = Seen { permanent, on: Bus::Other };
        let on_pci = Seen { permanent, on: Bus::Pci(path(&slot)) };
        proptest::prop_assert!(!card.is(&on_usb));
        proptest::prop_assert!(!card.is(&on_no_bus));
        proptest::prop_assert!(card.is(&on_pci));
        let matched = card.link_match().unwrap_or_default();
        let pattern = matched
            .lines()
            .find_map(|line| line.strip_prefix("Path="))
            .expect("a path matched");
        let through_usb = format!("{slot}-usb-0:{port}:1.0");
        proptest::prop_assert!(fnmatch(pattern, &slot));
        proptest::prop_assert!(!fnmatch(pattern, &through_usb));
    }
}

#[test]
fn a_serial_is_recorded_as_udev_records_the_descriptor_s() {
    // Requirement: REQ-NET-888 -- a USB device's serial "as udev records
    // it". Technique: equivalence classes of the descriptor's text -- plain,
    // spaces at the ends and in runs, characters udev replaces, characters
    // for which it records none, a `\x` escape it keeps, and nothing left.
    // Oracle: systemd's `usb_id` (src/udev/udev-builtin-usb_id.c: a byte
    // below 0x20, above 0x7f or a comma drops the serial), then
    // `udev_replace_whitespace` and `udev_replace_chars`, applied by hand.
    let recorded =
        |said: &str| UsbSerial::of_descriptor(said).map(|serial| serial.map(String::from));
    assert_eq!(recorded("000001"), Ok(Some("000001".to_owned())));
    assert_eq!(recorded("  dock   1 "), Ok(Some("dock_1".to_owned())));
    assert_eq!(recorded("a/b*c\\d\u{7f}"), Ok(Some("a_b_c_d_".to_owned())));
    assert_eq!(recorded("#+-.:=@_"), Ok(Some("#+-.:=@_".to_owned())));
    assert_eq!(recorded(""), Ok(None));
    assert_eq!(recorded("   "), Ok(None));
    // A control character, one beyond ASCII or a comma anywhere: udev
    // records no serial at all.
    for none in ["dock\t1", "dock 1\n", "d\u{e4}ck", "dock,1"] {
        assert_eq!(recorded(none), Ok(None), "{none:?}");
    }
    assert_eq!(
        recorded("a\\x41"),
        Err(Unidentified::NoSerial {
            written: "a\\x41".to_owned()
        })
    );
}

/// A device of the bus `bus` at `at` under `sys`, as sysfs says it: its
/// `subsystem` the bus's directory.
fn of(sys: &std::path::Path, at: &std::path::Path, bus: &str) {
    let directory = sys.join("bus").join(bus);
    std::fs::create_dir_all(&directory).expect("the bus");
    std::fs::create_dir_all(at).expect("the device");
    std::os::unix::fs::symlink(directory, at.join("subsystem")).expect("its bus");
}

/// A link of the kernel's, `name`, of `device` where it has one, its
/// `address` and `addr_assign_type`.
fn link(
    sys: &std::path::Path,
    name: &str,
    device: Option<&std::path::Path>,
    (address, assigned): (&str, u8),
) -> std::path::PathBuf {
    let at = sys.join("class/net").join(name);
    std::fs::create_dir_all(&at).expect("the link");
    std::fs::write(at.join("address"), format!("{address}\n")).expect("its address");
    std::fs::write(at.join("addr_assign_type"), format!("{assigned}\n")).expect("its type");
    if let Some(device) = device {
        std::os::unix::fs::symlink(device, at.join("device")).expect("its device");
    }
    at
}

#[test]
fn a_card_s_bus_is_read_as_udev_reads_it_from_sysfs() {
    // Requirement: REQ-NET-888, REQ-NET-890 -- the bus of a card the
    // kernel has, as udev records it. Technique: scenario over one tree
    // with a card of each kind -- in a PCI slot, a virtio device beneath
    // one, a USB interface of a device with a serial, of one with none, of
    // one whose serial udev records none of and of one whose vendor cannot
    // be read, a card on another bus, one with no bus said, and a link of the
    // machine's own -- and a card whose address is not its permanent one.
    // Oracle: sysfs's ABI (`subsystem`, a USB device's `idVendor`,
    // `idProduct` and `serial`, a link's `address` and `addr_assign_type`)
    // and udev's `path_id` and `usb_id`, which record the serial
    // "  dock 1 " as `dock_1`.
    let tree = atomos_testkit::shallow::directory("cards").expect("a tree of the test's own");
    let sys = tree.path();
    let pci = sys.join("devices/pci0000:00");
    let own = pci.join("0000:00:19.0");
    of(sys, &own, "pci");
    let virtio = pci.join("0000:00:03.0/virtio0");
    of(sys, virtio.parent().expect("its PCI device"), "pci");
    of(sys, &virtio, "virtio");
    let controller = pci.join("0000:00:14.0");
    of(sys, &controller, "pci");
    let device = |name: &str, (vendor, product): (&str, &str), serial: Option<&str>| {
        let at = controller.join("usb1").join(name);
        of(sys, &at, "usb");
        std::fs::write(at.join("idVendor"), format!("{vendor}\n")).expect("its vendor");
        std::fs::write(at.join("idProduct"), format!("{product}\n")).expect("its product");
        if let Some(serial) = serial {
            std::fs::write(at.join("serial"), format!("{serial}\n")).expect("its serial");
        }
        let interface = at.join(format!("{name}:1.0"));
        of(sys, &interface, "usb");
        interface
    };
    let dock = device("1-2", ("0525", "a4a2"), Some("  dock 1 "));
    let plain = device("1-3", ("0525", "a4a2"), None);
    let foreign = device("1-4", ("0525", "a4a2"), Some("d\u{e4}ck"));
    let unnumbered = device("1-5", ("05250", "a4a2"), None);
    let platform = sys.join("devices/platform/fe300000.ethernet");
    of(sys, &platform, "platform");
    let unsaid = sys.join("devices/nowhere");
    std::fs::create_dir_all(&unsaid).expect("a device of no bus");
    let slot = |written: &str| Bus::Pci(path(written));
    for (device, bus) in [
        (&own, slot("pci-0000:00:19.0")),
        (&virtio, slot("pci-0000:00:03.0")),
        (&dock, Bus::Usb(usb("0525", "a4a2", Some("dock_1")))),
        (&plain, Bus::Usb(usb("0525", "a4a2", None))),
        // A serial beyond ASCII: udev records none.
        (&foreign, Bus::Usb(usb("0525", "a4a2", None))),
        (&unnumbered, Bus::Other),
        (&platform, Bus::Other),
        (&unsaid, Bus::Other),
    ] {
        assert_eq!(Bus::of_device(device), bus, "{}", device.display());
    }
    assert_eq!(
        Seen::of_link(&link(sys, "enx1", Some(&dock), (ADDRESS, 0))),
        Some(Seen {
            permanent: Some(address(ADDRESS)),
            on: Bus::Usb(usb("0525", "a4a2", Some("dock_1"))),
        })
    );
    // An address the kernel was told -- a bond's, given its member -- is
    // no permanent one.
    assert_eq!(
        Seen::of_link(&link(sys, "eno1", Some(&own), (ADDRESS, 3))),
        Some(Seen {
            permanent: None,
            on: slot("pci-0000:00:19.0"),
        })
    );
    assert_eq!(
        Seen::of_link(&link(sys, "lo", None, ("00:00:00:00:00:00", 0))),
        None
    );
}
