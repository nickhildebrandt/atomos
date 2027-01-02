// SPDX-License-Identifier: Apache-2.0

//! What a tablet and a stylus are known by: the bus a device is connected
//! by, a description's match of a device -- its bus, its vendor's and
//! product's identifiers, and where they are shared its name and its
//! unique identifier -- and a stylus's identifier, the vendor's and the
//! tool's.
//!
//! A match is read from a `DeviceMatch` or `PairedID` element as libwacom
//! reads one (`match_from_string`), and written as libwacom writes the
//! string it looks a device up by (`make_match_string`): two matches are
//! one where their strings are one, so that a lookup finds what libwacom
//! finds.

use std::borrow::Cow;
use std::fmt;

/// The vendor identifier of Wacom: the vendor a stylus written by its tool
/// identifier alone is of.
pub const WACOM: u16 = 0x056a;

/// The bus a tablet is connected by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Bus {
    /// USB.
    Usb,
    /// A serial line.
    Serial,
    /// Bluetooth.
    Bluetooth,
    /// I2C.
    I2c,
}

impl Bus {
    /// Every bus, in the order libwacom tries them where a lookup names
    /// none (`libwacom_new_from_builder`): USB, I2C, Bluetooth; a serial
    /// device is looked up only by its bus.
    pub const UNNAMED_ORDER: [Self; 3] = [Self::Usb, Self::I2c, Self::Bluetooth];

    /// The bus's word, as a match writes it.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Usb => "usb",
            Self::Serial => "serial",
            Self::Bluetooth => "bluetooth",
            Self::I2c => "i2c",
        }
    }

    /// The bus a kernel's bus type (`input_id.bustype`, `BUS_*` of
    /// `linux/input.h`) is, as libwacom reads a device's `PRODUCT`: USB,
    /// Bluetooth and I2C; none for any other, 0 among them, which libwacom
    /// looks a device up on every bus for
    /// ([`crate::database::Database::of_device`]).
    #[must_use]
    pub const fn of_kernel(bus_type: u16) -> Option<Self> {
        match bus_type {
            0x03 => Some(Self::Usb),
            0x05 => Some(Self::Bluetooth),
            0x18 => Some(Self::I2c),
            _ => None,
        }
    }

    /// The bus `word` names.
    fn of_word(word: &str) -> Option<Self> {
        [Self::Usb, Self::Serial, Self::Bluetooth, Self::I2c]
            .into_iter()
            .find(|bus| bus.word() == word)
    }
}

/// A description's match of a device.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Match {
    /// The bus; none for the generic description's match, which no device
    /// is looked up by.
    pub(crate) bus: Option<Bus>,
    /// The vendor's identifier.
    pub(crate) vendor: u16,
    /// The product's identifier.
    pub(crate) product: u16,
    /// The device's name, where its identifiers are shared; may be empty
    /// where a unique identifier follows it.
    pub(crate) name: Option<Cow<'static, str>>,
    /// The device's unique identifier, where its identifiers are shared.
    pub(crate) uniq: Option<Cow<'static, str>>,
}

atomos_error::error! {
    /// Why a match does not read.
    #[error(
        "{0:?} is no match: a bus (`usb`, `serial`, `bluetooth` or `i2c`), the vendor's and the \
     product's identifiers in hexadecimal digits within 16 bits, and the device's name and \
     unique identifier where they are given, separated by `|`"
    )]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unmatched(pub String);
}

/// The generic description's match, which no device is looked up by.
pub const GENERIC: &str = "generic";

impl Match {
    /// The match `text` reads as, as libwacom reads a `DeviceMatch`
    /// element: `generic`, or the bus, the vendor's and the product's
    /// identifiers, then the name and the unique identifier where they are
    /// given. Stricter than libwacom in one point: nothing after the unique
    /// identifier, which libwacom passes over.
    ///
    /// # Errors
    ///
    /// [`Unmatched`] where `text` is none.
    pub fn read(text: &str) -> Result<Self, Unmatched> {
        let refused = || Unmatched(text.to_owned());
        if text == GENERIC {
            return Ok(Self {
                bus: None,
                vendor: 0,
                product: 0,
                name: None,
                uniq: None,
            });
        }
        let parts: Vec<&str> = text.split('|').collect();
        let [bus, vendor, product, rest @ ..] = parts.as_slice() else {
            return Err(refused());
        };
        if rest.len() > 2 {
            return Err(refused());
        }
        Ok(Self {
            bus: Some(Bus::of_word(bus).ok_or_else(refused)?),
            vendor: identifier(vendor).ok_or_else(refused)?,
            product: identifier(product).ok_or_else(refused)?,
            name: rest.first().map(|name| Cow::Owned((*name).to_owned())),
            uniq: rest.get(1).map(|uniq| Cow::Owned((*uniq).to_owned())),
        })
    }

    /// A match a lookup makes of a device's facts.
    #[must_use]
    pub fn of(bus: Bus, vendor: u16, product: u16, name: Option<&str>, uniq: Option<&str>) -> Self {
        Self {
            bus: Some(bus),
            vendor,
            product,
            name: name.map(|name| Cow::Owned(name.to_owned())),
            uniq: uniq.map(|uniq| Cow::Owned(uniq.to_owned())),
        }
    }

    /// The bus; none for the generic match.
    #[must_use]
    pub const fn bus(&self) -> Option<Bus> {
        self.bus
    }

    /// The vendor's identifier.
    #[must_use]
    pub const fn vendor(&self) -> u16 {
        self.vendor
    }

    /// The product's identifier.
    #[must_use]
    pub const fn product(&self) -> u16 {
        self.product
    }

    /// The device's name, where the match gives one.
    #[must_use]
    pub fn name(&self) -> Option<&str> {
        self.name.as_deref()
    }

    /// The device's unique identifier, where the match gives one.
    #[must_use]
    pub fn uniq(&self) -> Option<&str> {
        self.uniq.as_deref()
    }

    /// Whether this is the match `bus`, `vendor`, `product`, `name` and
    /// `uniq` make ([`Match::of`]): whether the two write the same string,
    /// which libwacom looks a device up by -- an empty name and none the
    /// same where a unique identifier follows -- without writing either.
    #[must_use]
    pub fn is(
        &self,
        bus: Bus,
        vendor: u16,
        product: u16,
        name: Option<&str>,
        uniq: Option<&str>,
    ) -> bool {
        self.bus == Some(bus)
            && self.vendor == vendor
            && self.product == product
            && written(self.name.as_deref(), self.uniq.as_deref()) == written(name, uniq)
    }

    /// Whether this is the generic description's match.
    #[must_use]
    pub const fn is_generic(&self) -> bool {
        self.bus.is_none()
    }
}

/// A match's name and unique identifier as its string writes them: the
/// name, empty where it is none, wherever either is given.
fn written<'a>(name: Option<&'a str>, uniq: Option<&'a str>) -> (Option<&'a str>, Option<&'a str>) {
    (
        (name.is_some() || uniq.is_some()).then(|| name.unwrap_or("")),
        uniq,
    )
}

/// The match's string, as libwacom writes it and looks a device up by:
/// `generic`, or `bus|vvvv|pppp`, then `|` and the name where a name or a
/// unique identifier is given, then `|` and the unique identifier where it
/// is.
impl fmt::Display for Match {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let Some(bus) = self.bus else {
            return formatter.write_str(GENERIC);
        };
        let mut text = format!("{}|{:04x}|{:04x}", bus.word(), self.vendor, self.product);
        if self.name.is_some() || self.uniq.is_some() {
            text.push('|');
            text.push_str(self.name.as_deref().unwrap_or(""));
        }
        if let Some(uniq) = &self.uniq {
            text.push('|');
            text.push_str(uniq);
        }
        formatter.write_str(&text)
    }
}

/// An identifier of a match, as libwacom reads one
/// (`g_ascii_string_to_unsigned` in base 16, from 0 to 0xffff):
/// hexadecimal digits alone -- no sign, no blank and no `0x` -- and
/// within 16 bits. libwacom's example asks for four lowercase digits; the
/// release's `elan-2514-alt.tablet` gives `004f3`, which libwacom reads.
fn identifier(text: &str) -> Option<u16> {
    let digits = text.trim_start_matches('0');
    (!text.is_empty() && text.bytes().all(|byte| byte.is_ascii_hexdigit()) && digits.len() <= 4)
        .then(|| u16::from_str_radix(if digits.is_empty() { "0" } else { digits }, 16).ok())
        .flatten()
}

/// A device's unique identifier as libwacom looks it up (`parse_uniq`):
/// none where it is empty, and of a `UCLogic` firmware's name,
/// `<vendor>_<model>_<version>`, all but the part after its last `_`, so
/// that a firmware's update keeps its match.
#[must_use]
pub fn uniq_of(kernel: &str) -> Option<&str> {
    if kernel.is_empty() {
        return None;
    }
    // GLib's `(.*_.*)_.*$`: the greedy first part ends at the last `_`
    // that has another `_` before it.
    match kernel.rfind('_') {
        Some(last) if kernel[..last].contains('_') => Some(&kernel[..last]),
        _ => Some(kernel),
    }
}

/// A stylus's identifier: its vendor's and its tool's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct StylusId {
    /// The vendor's identifier: 0 for libwacom's generic styli.
    pub(crate) vendor: u16,
    /// The tool's identifier, as the kernel reports it (`ABS_MISC`).
    pub(crate) tool: u32,
}

atomos_error::error! {
    /// Why a stylus's identifier does not read.
    #[error(
        "{0:?} is no stylus: a tool's identifier, or a vendor's and a tool's separated by `:`, each \
     `0x` and hexadecimal digits"
    )]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unidentified(pub String);
}

impl StylusId {
    /// The stylus of `vendor` with the tool identifier `tool`.
    #[must_use]
    pub const fn new(vendor: u16, tool: u32) -> Self {
        Self { vendor, tool }
    }

    /// The identifier `text` reads as, as libwacom reads a stylus's
    /// (`parse_stylus_id`): `0x<tool>`, Wacom's, or `0x<vendor>:0x<tool>`;
    /// a vendor within 16 bits and a tool within C's `int`.
    ///
    /// # Errors
    ///
    /// [`Unidentified`] where `text` is none.
    pub fn read(text: &str) -> Result<Self, Unidentified> {
        let refused = || Unidentified(text.to_owned());
        let (vendor, tool) = match text.split_once(':') {
            Some((vendor, tool)) => (
                crate::code::hexadecimal(vendor)
                    .and_then(|vendor| u16::try_from(vendor).ok())
                    .ok_or_else(refused)?,
                tool,
            ),
            None => (WACOM, text),
        };
        let tool = crate::code::hexadecimal(tool)
            .filter(|tool| i32::try_from(*tool).is_ok())
            .ok_or_else(refused)?;
        Ok(Self { vendor, tool })
    }

    /// The vendor's identifier.
    #[must_use]
    pub const fn vendor(self) -> u16 {
        self.vendor
    }

    /// The tool's identifier.
    #[must_use]
    pub const fn tool(self) -> u32 {
        self.tool
    }
}

impl fmt::Display for StylusId {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{:#x}:{:#x}", self.vendor, self.tool)
    }
}

#[cfg(test)]
mod tests {
    use super::{Bus, GENERIC, Match, StylusId, Unidentified, Unmatched, WACOM, uniq_of};

    /// Verifies: REQ-COMPOSITOR-13. Technique: syntax (each form of a
    /// match libwacom's example names, the release's five digits, capitals,
    /// and each form libwacom refuses). Oracle: specification (libwacom
    /// 2.20.1's `data/wacom.example`, `match_from_string` over GLib's
    /// `g_ascii_string_to_unsigned`, and `make_match_string` for the string
    /// written).
    #[test]
    fn a_match_reads_as_libwacom_reads_it_and_writes_its_lookup_string() {
        for (text, written) in [
            ("usb|056a|00bc", "usb|056a|00bc"),
            ("bluetooth|056a|00bc", "bluetooth|056a|00bc"),
            ("i2c|27c6|0123", "i2c|27c6|0123"),
            ("serial|0000|0000", "serial|0000|0000"),
            (
                "usb|1234|abcd|SomeDevice Name",
                "usb|1234|abcd|SomeDevice Name",
            ),
            ("usb|1234|abcd||ABC_1234", "usb|1234|abcd||ABC_1234"),
            ("usb|1234|abcd|Name|ABC", "usb|1234|abcd|Name|ABC"),
            ("usb|1234|abcd|", "usb|1234|abcd|"),
            ("generic", "generic"),
            ("i2c|004f3|23db", "i2c|04f3|23db"),
            ("usb|56A|00BC", "usb|056a|00bc"),
        ] {
            let read = Match::read(text).expect(text);
            assert_eq!(read.to_string(), written);
        }
        for refused in [
            "usb|056a",
            "pci|056a|00bc",
            "usb|10000|00bc",
            "usb||00bc",
            "usb|+56a|00bc",
            "usb| 56a|00bc",
            "usb|0x56|00bc",
            "usb|1234|abcd|a|b|c",
            "",
        ] {
            assert_eq!(Match::read(refused), Err(Unmatched(refused.to_owned())));
        }
        let generic = Match::read("generic").expect("generic");
        assert!(generic.is_generic());
        assert_eq!(generic.bus(), None);
        let named = Match::read("usb|1234|abcd|Name|ABC").expect("read");
        assert_eq!(
            (
                named.bus(),
                named.vendor(),
                named.product(),
                named.name(),
                named.uniq()
            ),
            (Some(Bus::Usb), 0x1234, 0xabcd, Some("Name"), Some("ABC"))
        );
        assert_eq!(
            Match::of(Bus::I2c, 1, 2, None, Some("u")).to_string(),
            "i2c|0001|0002||u"
        );
    }

    /// Verifies: REQ-COMPOSITOR-13. Technique: partition (a match and a
    /// device's facts alike; of another bus, vendor, product, name and
    /// unique identifier; an empty name and none before a unique
    /// identifier, and without one). Oracle: specification (libwacom
    /// 2.20.1 looks a device up by the match's string,
    /// `make_match_string`: two facts that write one string are one match).
    #[test]
    fn a_match_is_a_device_s_facts_where_both_write_one_string() {
        let read = |text| Match::read(text).expect("a match");
        let named = read("usb|056a|0001|Pen|U_1");
        assert!(named.is(Bus::Usb, 0x56a, 1, Some("Pen"), Some("U_1")));
        assert!(!named.is(Bus::I2c, 0x56a, 1, Some("Pen"), Some("U_1")));
        assert!(!named.is(Bus::Usb, 0x56b, 1, Some("Pen"), Some("U_1")));
        assert!(!named.is(Bus::Usb, 0x56a, 2, Some("Pen"), Some("U_1")));
        assert!(!named.is(Bus::Usb, 0x56a, 1, Some("Ink"), Some("U_1")));
        assert!(!named.is(Bus::Usb, 0x56a, 1, Some("Pen"), None));
        let unnamed = read("usb|056a|0001||U_1");
        assert!(
            unnamed.is(Bus::Usb, 0x56a, 1, None, Some("U_1")),
            "|| either way"
        );
        assert!(unnamed.is(Bus::Usb, 0x56a, 1, Some(""), Some("U_1")));
        let empty = read("usb|056a|0001|");
        assert!(empty.is(Bus::Usb, 0x56a, 1, Some(""), None));
        assert!(!empty.is(Bus::Usb, 0x56a, 1, None, None), "a | more");
        assert!(!read(GENERIC).is(Bus::Usb, 0, 0, None, None));
    }

    /// Verifies: REQ-COMPOSITOR-13. Technique: partition (USB, Bluetooth,
    /// I2C and another bus). Oracle: specification (`linux/input.h`'s
    /// `BUS_*`, as libwacom's `get_bus_vid_pid` reads them).
    #[test]
    fn a_kernel_bus_is_usb_bluetooth_or_i2c() {
        assert_eq!(Bus::of_kernel(0x03), Some(Bus::Usb));
        assert_eq!(Bus::of_kernel(0x05), Some(Bus::Bluetooth));
        assert_eq!(Bus::of_kernel(0x18), Some(Bus::I2c));
        assert_eq!(Bus::of_kernel(0x11), None);
        assert_eq!(Bus::Serial.word(), "serial");
    }

    /// Verifies: REQ-COMPOSITOR-13. Technique: partition (empty, no `_`,
    /// one, two and three). Oracle: specification (libwacom's
    /// `parse_uniq` and its expression `(.*_.*)_.*$`).
    #[test]
    fn a_uclogic_firmware_s_version_leaves_its_unique_identifier() {
        assert_eq!(uniq_of(""), None);
        assert_eq!(uniq_of("ABC"), Some("ABC"));
        assert_eq!(uniq_of("GM001_T213"), Some("GM001_T213"));
        assert_eq!(uniq_of("HUION_T21j_221221"), Some("HUION_T21j"));
        assert_eq!(uniq_of("A_B_C_D"), Some("A_B_C"));
    }

    /// Verifies: REQ-COMPOSITOR-12. Technique: syntax. Oracle:
    /// specification (libwacom's `parse_stylus_id`: a tool alone is
    /// Wacom's).
    #[test]
    fn a_stylus_is_known_by_its_vendor_and_its_tool() {
        assert_eq!(StylusId::read("0x802"), Ok(StylusId::new(WACOM, 0x802)));
        assert_eq!(StylusId::read("0x0:0xfffff"), Ok(StylusId::new(0, 0xfffff)));
        assert_eq!(StylusId::read("0x56a:0x1").map(StylusId::tool), Ok(1));
        assert_eq!(StylusId::read("0x56a:0x1").map(StylusId::vendor), Ok(WACOM));
        for refused in [
            "802",
            "0x10000:0x1",
            "0x1:0x80000000",
            "0x1:",
            "@group",
            "0x1:0x2:0x3",
        ] {
            assert_eq!(
                StylusId::read(refused),
                Err(Unidentified(refused.to_owned()))
            );
        }
        assert_eq!(StylusId::new(0, 0xfffff).to_string(), "0x0:0xfffff");
    }
}
