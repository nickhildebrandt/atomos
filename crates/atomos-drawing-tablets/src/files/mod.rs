// SPDX-License-Identifier: Apache-2.0

//! The files an image installs beside a libinput built without libwacom,
//! written from the one database, so that what libwacom gave udev and
//! libinput outside libinput's own lookups is given still (the
//! coordinator's ruling of 2026-12-28 on the review of block tabletfacts,
//! roadmap M22.705):
//!
//! - [`hwdb`]: libwacom's hardware database (`65-libwacom.hwdb`), which
//!   udev's rules of libwacom (the release's `tools/65-libwacom.rules.in`,
//!   installed as `65-libwacom.rules`) look a device up in, and
//!   which classes a tablet's devices -- `ID_INPUT_TABLET`,
//!   `ID_INPUT_TABLET_PAD`, its touch as a touchscreen or a touchpad, and
//!   no joystick -- as libwacom's `libwacom-update-db.py` writes it in
//!   libwacom's build (`--buildsystem-mode`);
//! - [`quirks`]: libinput's quirks (`AttrTabletSmoothing`) that leave the
//!   motion of a Wacom tablet taking an AES pen unsmoothed, as libinput
//!   leaves it where libwacom tells it the tablet is one
//!   (`tablet_is_aes`, [`crate::tablet::Tablet::smoothed`]).
//!
//! An image writes the hardware database of the carried database where it
//! installs it: the tree holds no copy of it, whose every fact the database
//! holds already, and the oracle test holds it to libwacom's own build.
//! `tests/carried.rs` writes the quirks of the carried database into the
//! crate's `installed/`, held there as generated.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;

use crate::database::Database;
use crate::identity::{Bus, WACOM};

/// The tablet libwacom's build adds to its hardware database apart from
/// its files: Wacom's Wireless Accessory Kit, whose dongle's identifiers
/// the Bamboo and Intuos tablets it connects take (`libwacom-update-db.py`,
/// `wwak`), with a pad and touch.
const ACCESSORY_KIT: Entry<'static> = Entry {
    bus: "usb",
    vendor: WACOM,
    product: 0x0084,
    name: "Wacom Wireless Accessory Kit",
    touch: Touch::Touchpad,
    pad: true,
};

/// The most products one section of libinput's quirks matches
/// (`quirks.c`'s `match.product[64]`, zero-terminated).
const PRODUCTS_MOST: usize = 63;

/// A tablet's entry of the hardware database, as `libwacom-update-db.py`'s
/// `Tablet` holds it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Entry<'a> {
    /// Its bus's word: `usb` or `bluetooth`, the two the database is
    /// written for.
    bus: &'static str,
    /// Its vendor's identifier.
    vendor: u16,
    /// Its product's identifier.
    product: u16,
    /// Its tablet's name.
    name: &'a str,
    /// Its touch, where it has one.
    touch: Touch,
    /// Whether it has a pad.
    pad: bool,
}

/// A tablet's touch, as the script classes it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Touch {
    /// None.
    None,
    /// A touchpad: touch beside no display.
    Touchpad,
    /// A touchscreen: touch integrated in a display or in the system.
    Touchscreen,
}

atomos_error::error! {
    /// Why the quirks could not be written.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Error {
        /// Tablets of one bus, vendor and product of which libinput smooths
        /// one's pen and not another's: the quirks, which match by these
        /// alone, cannot tell them apart.
        #[error(
            "{bus} {vendor:04x}:{product:04x} is a tablet taking an AES pen and one taking none, \
         which the quirks cannot tell apart"
        )]
        Smoothing {
            /// The bus.
            bus: &'static str,
            /// The vendor's identifier.
            vendor: u16,
            /// The product's identifier.
            product: u16,
        },
    }
}

impl Entry<'_> {
    /// What the script sorts it by (`cmpstr`): its identifiers as a tablet
    /// file writes them, in lower case.
    fn key(&self) -> String {
        format!(
            "{}:{:04x}:{:04x}:{}",
            self.bus, self.vendor, self.product, self.name
        )
    }

    /// Its lines, as the script writes them (`_tablet_entry`).
    fn written(&self) -> String {
        let bus = if self.bus == "usb" { "0003" } else { "0005" };
        let matched = format!("b{bus}v{:04X}p{:04X}", self.vendor, self.product);
        let mut groups: Vec<(&str, &[&str])> = vec![(
            "*",
            &["ID_INPUT=1", "ID_INPUT_TABLET=1", "ID_INPUT_JOYSTICK=0"],
        )];
        match self.touch {
            Touch::None => {}
            Touch::Touchpad => groups.push(("* Finger", &["ID_INPUT_TOUCHPAD=1"])),
            Touch::Touchscreen => groups.push(("* Finger", &["ID_INPUT_TOUCHSCREEN=1"])),
        }
        if self.pad {
            groups.push(("* Pad", &["ID_INPUT_TABLET_PAD=1"]));
        }
        groups.push((
            "* Keyboard",
            &["ID_INPUT_TABLET=0", "ID_INPUT_TABLET_PAD=0"],
        ));
        groups.push(("* Mouse", &["ID_INPUT_TABLET=0", "ID_INPUT_TABLET_PAD=0"]));
        let mut lines = vec![format!("# {}", self.name)];
        for (name, properties) in groups {
            lines.push(format!("libwacom:name:{name}:input:{matched}*"));
            lines.extend(properties.iter().map(|property| format!(" {property}")));
            lines.push(String::new());
        }
        lines.join("\n")
    }
}

/// The hardware database of `database`, as libwacom's build writes it of
/// its files: the Accessory Kit's entry first, then an entry for each match
/// on USB or Bluetooth of every tablet, sorted by bus, vendor, product and
/// name as the script sorts them, the identifiers as the files write them;
/// a tablet's touch a touchscreen where it is integrated in a display or in
/// the system, its pad there where it has a `[Buttons]` or a `[Keys]`
/// group.
#[must_use]
pub fn hwdb(database: &Database) -> String {
    let mut entries: Vec<Entry<'_>> = Vec::new();
    for tablet in database.tablets() {
        let features = tablet.features();
        let touch = match (features.touch(), tablet.described_integration()) {
            (false, _) => Touch::None,
            (true, Some(integration)) if integration.display_tablet() => Touch::Touchscreen,
            (true, _) => Touch::Touchpad,
        };
        for each in tablet.matches() {
            let bus = match each.bus() {
                Some(Bus::Usb) => "usb",
                Some(Bus::Bluetooth) => "bluetooth",
                _ => continue,
            };
            entries.push(Entry {
                bus,
                vendor: each.vendor(),
                product: each.product(),
                name: tablet.name(),
                touch,
                pad: tablet.pad(),
            });
        }
    }
    entries.sort_by_key(Entry::key);
    entries.insert(0, ACCESSORY_KIT);
    let mut written = String::from(
        "# hwdb entries for libwacom supported devices\n\
         # This file is generated by libwacom, do not edit\n\
         #\n\
         # The lookup key is a contract between the udev rules and the hwdb entries.\n\
         # It is not considered public API and may change.\n\n",
    );
    for entry in &entries {
        let _ = writeln!(written, "{}", entry.written());
    }
    written
}

/// libinput's quirks of `database`: for each bus libinput's quirks match
/// (USB, Bluetooth and I2C), a section of Wacom's tablets on it that take
/// an AES pen, by their products, 63 at most a section (libinput's most),
/// each leaving their motion unsmoothed (`AttrTabletSmoothing=0`). A
/// tablet on a serial bus, which libinput's quirks name no bus of, takes no
/// AES pen in libwacom 2.20.1.
///
/// # Errors
///
/// [`Error::Smoothing`] where tablets of one bus and identifiers are smoothed
/// and not.
pub fn quirks(database: &Database) -> Result<String, Error> {
    let mut smoothed: BTreeMap<(&'static str, u16, u16), BTreeSet<bool>> = BTreeMap::new();
    for tablet in database.tablets() {
        for each in tablet.matches() {
            let bus = match each.bus() {
                Some(Bus::Usb) => "usb",
                Some(Bus::Bluetooth) => "bluetooth",
                Some(Bus::I2c) => "i2c",
                _ => continue,
            };
            smoothed
                .entry((bus, each.vendor(), each.product()))
                .or_default()
                .insert(tablet.smoothed(each.vendor()));
        }
    }
    let mut unsmoothed: BTreeMap<&'static str, Vec<u16>> = BTreeMap::new();
    for ((bus, vendor, product), each) in &smoothed {
        if each.len() > 1 {
            return Err(Error::Smoothing {
                bus,
                vendor: *vendor,
                product: *product,
            });
        }
        if each.contains(&false) {
            unsmoothed.entry(bus).or_default().push(*product);
        }
    }
    let mut written = String::from(
        "# @generated by atomos-drawing-tablets of libwacom's files, never by hand:\n\
         # libinput's quirks of the tablets libwacom's descriptions say take an AES\n\
         # pen, whose motion libinput does not smooth.\n",
    );
    for (bus, products) in &unsmoothed {
        for (part, products) in products.chunks(PRODUCTS_MOST).enumerate() {
            let listed: Vec<String> = products
                .iter()
                .map(|product| format!("0x{product:04X}"))
                .collect();
            let _ = write!(
                written,
                "\n[libwacom's AES tablets on {bus}, {}]\n\
                 MatchUdevType=tablet\n\
                 MatchBus={bus}\n\
                 MatchVendor=0x{WACOM:04X}\n\
                 MatchProduct={}\n\
                 AttrTabletSmoothing=0\n",
                part + 1,
                listed.join(";")
            );
        }
    }
    Ok(written)
}

#[cfg(test)]
mod tests;
