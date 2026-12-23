// SPDX-License-Identifier: Apache-2.0

//! ipp-usb's quirks as rows (SC-23, roadmap M22.95): each row found for
//! the devices it names, by ids or by name as ipp-usb names a device, and
//! the default for every other.
//!
//! The oracle is ipp-usb's own files (`ipp-usb-quirks/*.conf`) and its
//! manual's matching rules: a device's name is its manufacturer's and
//! product's strings joined, `Hewlett-Packard` written `HP` as CUPS writes
//! it, and the name without that writing matched too.

use atomos_usb::ippusb::quirks::{self, Connection, DEFAULT, Quirks, Reset};

/// The quirks of a device of no ids a row names, named `manufacturer`
/// and `product`.
fn named(manufacturer: &str, product: &str) -> Quirks {
    quirks::of(0x03f0, 0x0001, manufacturer, product)
}

// Requirement: SC-23 -- every row is found for its device. Technique:
// specification, one case a row; oracle: ipp-usb's files.
#[test]
fn every_row_is_found_for_the_device_it_names() {
    let unserved = Quirks {
        served: false,
        ..DEFAULT
    };
    assert_eq!(named("HP Inc.", "HP Laser MFP 135a"), unserved);
    assert_eq!(named("HP Inc.", "HP Laser 107a"), unserved);
    assert_eq!(named("HP", "LaserJet M406"), unserved);
    assert_eq!(
        named("HP", "LaserJet MFP M28-M31").connection,
        Connection::KeepAlive
    );
    assert_eq!(
        named("HP", "OfficeJet Pro 8730").connection,
        Connection::Close
    );
    assert_eq!(named("HP", "ScanJet Pro 4500 fn1").most_interfaces, Some(1));
    assert_eq!(named("HP", "OfficeJet Pro 8710").reset, Reset::Soft);
    for product in [0x42e8, 0x42ea, 0x42e9] {
        assert_eq!(
            quirks::of(0x0924, product, "Xerox", "B2xx"),
            Quirks {
                reset: Reset::Hard,
                ..DEFAULT
            }
        );
    }
}

// Requirement: a device no row names gets the default -- ipp-usb's `[*]`,
// the `Connection` header taken out. Technique: partition; the owner's
// LiDE 400 among them.
#[test]
fn a_device_no_row_names_gets_the_default() {
    let lide = quirks::of(0x04a9, 0x1912, "Canon", "LiDE 400");
    assert_eq!(lide, DEFAULT);
    assert_eq!(lide.connection, Connection::Removed);
    assert!(lide.served);
    // A row's ids name the vendor's and the product's together.
    assert_eq!(quirks::of(0x0924, 0x0001, "Xerox", "B205"), DEFAULT);
    assert_eq!(quirks::of(0x0001, 0x42e8, "Xerox", "B205"), DEFAULT);
    // A name matches whole, and by case as ipp-usb's glob does.
    assert_eq!(named("HP", "LaserJet M406 Pro"), DEFAULT);
    assert_eq!(named("hp", "laserjet m406"), DEFAULT);
}

// Requirement: a device is named as ipp-usb names it. Technique:
// equivalence partitions of the manufacturer's writing; oracle:
// ipp-usb's makemodel.go.
#[test]
fn a_device_is_named_as_ipp_usb_names_it() {
    assert_eq!(
        quirks::make_and_model("Canon", "LiDE 400", true),
        "Canon LiDE 400"
    );
    assert_eq!(
        quirks::make_and_model("Hewlett-Packard", "HP LaserJet M406", true),
        "HP LaserJet M406"
    );
    assert_eq!(
        quirks::make_and_model("Hewlett-Packard", "LaserJet M406", true),
        "HP LaserJet M406"
    );
    assert_eq!(
        quirks::make_and_model("Hewlett-Packard", "LaserJet M406", false),
        "Hewlett-Packard LaserJet M406"
    );
    assert_eq!(
        quirks::make_and_model("LEXMARK INTERNATIONAL", "MB2236", true),
        "Lexmark MB2236"
    );
    assert_eq!(quirks::make_and_model("", "LiDE 400", true), "LiDE 400");
    // The row of a name CUPS's writing makes, found under either writing.
    assert!(!quirks::of(0x03f0, 1, "Hewlett-Packard", "LaserJet M406").served);
    // The name without CUPS's writing is matched too.
    assert!(!quirks::of(0x03f0, 1, "HP Inc.", "HP Laser 107a").served);
}

// Requirement: a row of ids comes before a row of a name. Technique:
// combinatorial -- a device both rows name.
#[test]
fn a_row_of_ids_wins_over_a_row_of_a_name() {
    // The OfficeJet Pro 8710 is soft-reset by its name; ids of a Xerox
    // row on a device of that name reset it hard.
    let both = quirks::of(0x0924, 0x42e8, "HP", "OfficeJet Pro 8710");
    assert_eq!(both.reset, Reset::Hard);
    assert_eq!(Connection::KeepAlive.value(), Some("keep-alive"));
    assert_eq!(Connection::Close.value(), Some("close"));
    assert_eq!(Connection::Removed.value(), None);
}
