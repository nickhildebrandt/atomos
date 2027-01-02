// SPDX-License-Identifier: Apache-2.0

//! Where each network adapter a socket names by its hardware address was
//! found, written in the configuration (attack-r13-2, Q-119).
//!
//! A hardware address is any adapter's that says it: a USB adapter says its
//! own -- `cdc_ether` reads it from the device's descriptor, and the kernel
//! records it as permanent -- and a `passthru` macvlan above a card wears the
//! card's. So a socket named by an address is matched by the address and
//! where its adapter was found (attack-r13 decision 1, ruled (a)): on PCI, by
//! the address and any PCI slot; on USB, by the address and the device's
//! vendor, product and serial as udev records them. Moved to another slot or
//! port, the adapter keeps its network, as Q-119 gives an address that
//! freedom. A socket named by its PCI slot needs no record.
//!
//! The record is the settings file's to write where only the machine in
//! front of the installer knows its adapters, and the configuration's where
//! every machine it builds has the same -- a single machine's, as a socket
//! by address is. Either way it is the same thing, the settings'
//! [`atomos_settings::Adapter`], and the rules that hold it -- every socket
//! by address recorded, no adapter nobody names, each adapter once -- are the
//! settings' one set, which the command line holds the configuration's
//! records to with its bindings.
//!
//! What is checked here is each record on its own terms: each value in the
//! form [`atomos_network_plan`]'s types read it in, and the keys that go
//! with its bus written and no others -- each refused at its line.

use atomos_network_plan::{Found, HardwareAddress, UsbDevice, UsbId, UsbSerial};
use atomos_yaml::Spanned;
use serde::Deserialize;

use super::at;
use crate::error::Error;
use crate::schema::registry::{Absence, Block, Described, Field, Kind, Shape, Shaped, Value, Word};

/// A network adapter a socket names by its hardware address, and where the
/// machine found it.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Adapter {
    /// Its permanent hardware address, which a network's `socket` or a
    /// bond's `sockets` names it by.
    pub adapter: Spanned<String>,

    /// The bus the machine found it on: in a PCI slot, or on USB.
    pub bus: Spanned<Bus>,

    /// On USB, the device's vendor, as udev records it (`ID_VENDOR_ID`).
    #[serde(default)]
    pub vendor: Option<Spanned<String>>,

    /// On USB, the device's product, as udev records it (`ID_MODEL_ID`).
    #[serde(default)]
    pub product: Option<Spanned<String>>,

    /// On USB, the device's serial number as udev records it
    /// (`ID_SERIAL_SHORT`), where the device reports one.
    #[serde(default)]
    pub serial: Option<Spanned<String>>,
}

impl Described for Adapter {
    const BLOCK: &'static Block = {
        let (adapter, bus, vendor, product, serial) = match None::<&Self> {
            Some(Self {
                adapter,
                bus,
                vendor,
                product,
                serial,
            }) => (
                Some(adapter),
                Some(bus),
                Some(vendor),
                Some(product),
                Some(serial),
            ),
            None => (None, None, None, None, None),
        };
        &Block {
            name: "Adapter",
            help: "A network adapter a socket names by its hardware address, and where the \
                machine found it: an address alone is any adapter's that says it.",
            closed: true,
            fields: &[
                Field::of(
                    adapter,
                    "adapter",
                    Kind::Identity,
                    Absence::Refused(
                        "the hardware address a network's `socket` or a bond's `sockets` names \
                            the adapter by",
                    ),
                    "Its permanent hardware address, which a socket names it by: \
                        `a4:bb:6d:00:1f:01`.",
                ),
                Field::of(
                    bus,
                    "bus",
                    Kind::Fact,
                    Absence::Refused(
                        "where the adapter was found, which its address does not say -- a USB \
                            adapter says an address of its own -- and atomos cannot know the \
                            machine's hardware",
                    ),
                    "Where the machine found it: in a PCI slot, or on USB.",
                ),
                Field::of(
                    vendor,
                    "vendor",
                    Kind::Fact,
                    Absence::Nothing(
                        "none: an adapter in a PCI slot, which is matched by its address and \
                            that it is in a PCI slot; refused missing on USB, and written on PCI",
                    ),
                    "On USB, the device's vendor as udev records it, four hexadecimal digits: \
                        `0bda`.",
                ),
                Field::of(
                    product,
                    "product",
                    Kind::Fact,
                    Absence::Nothing(
                        "none: an adapter in a PCI slot, which is matched by its address and \
                            that it is in a PCI slot; refused missing on USB, and written on PCI",
                    ),
                    "On USB, the device's product as udev records it, four hexadecimal digits: \
                        `8153`.",
                ),
                Field::of(
                    serial,
                    "serial",
                    Kind::Fact,
                    Absence::Nothing(
                        "none: a USB device that reports no serial number, matched by its \
                            address, vendor and product alone, or an adapter in a PCI slot; \
                            refused written on PCI",
                    ),
                    "On USB, the device's serial number as udev records it, where the device \
                        reports one.",
                ),
            ],
        }
    };
}

/// The bus a network adapter was found on, under the settings file's words.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Bus {
    /// In a PCI slot: built in, or a card in the machine.
    Pci,
    /// On USB: a dock's, an adapter's.
    Usb,
}

impl Shaped for Bus {
    const SHAPE: Shape = {
        let (Some(Self::Pci | Self::Usb) | None) = None::<Self>;
        Shape::Value(Value::Word(&[
            Word {
                word: Self::Pci.word(),
                help: "In a PCI slot: built into the machine, or a card in it.",
            },
            Word {
                word: Self::Usb.word(),
                help: "On USB: a dock's or an adapter's.",
            },
        ]))
    };
}

impl Bus {
    /// The word the configuration and the settings file write.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Pci => "pci",
            Self::Usb => "usb",
        }
    }
}

/// How `udevadm` says where a card the machine has was found, for a
/// refusal's remedy.
const UDEVADM: &str = "`udevadm info --query=property \
                       --property=ID_BUS,ID_VENDOR_ID,ID_MODEL_ID,ID_SERIAL_SHORT \
                       /sys/class/net/<interface>` says where an adapter was found, as udev \
                       records it";

impl Adapter {
    /// The adapter as the settings hold it: its address, and where it was
    /// found -- each value read by the type of [`atomos_network_plan`] that
    /// the settings file's is read by, and the keys that go with the bus
    /// written and no others.
    ///
    /// # Errors
    ///
    /// An [`Error::Invalid`] at the first value out of its form, at a key
    /// written beside `bus: pci`, or at the `bus` of an adapter on USB whose
    /// `vendor` or `product` is not written.
    pub fn recorded(&self, path: &str) -> Result<atomos_settings::Adapter, Error> {
        let address: HardwareAddress = self.adapter.value.parse().map_err(|_| {
            invalid(
                path,
                &self.adapter,
                "adapters.adapter",
                "not a hardware address",
                "a hardware address as six pairs of lowercase hex digits apart by colons, \
                 `a4:bb:6d:00:1f:01`",
                "the adapter is named by the permanent address its socket names it by -- \
                 `ethtool -P <interface>` says it",
            )
        })?;
        let bus = match self.bus.value {
            Bus::Pci => {
                let beside = [
                    (&self.vendor, "adapters.vendor"),
                    (&self.product, "adapters.product"),
                    (&self.serial, "adapters.serial"),
                ]
                .into_iter()
                .find_map(|(written, field)| Some((written.as_ref()?, field)));
                if let Some((written, field)) = beside {
                    return Err(invalid(
                        path,
                        written,
                        field,
                        "a USB device's key on an adapter in a PCI slot",
                        "no `vendor`, `product` or `serial` beside `bus: pci`",
                        &format!(
                            "an adapter in a PCI slot is matched by its address and that it is \
                             in a PCI slot, any slot: leave the key out, or write `bus: usb` for \
                             an adapter on USB -- {UDEVADM}"
                        ),
                    ));
                }
                Found::Pci
            }
            Bus::Usb => Found::Usb(self.usb(path)?),
        };
        Ok(atomos_settings::Adapter {
            adapter: address,
            bus,
        })
    }

    /// The USB device an adapter on USB was found as: its vendor and
    /// product, each written, and its serial where it is.
    fn usb(&self, path: &str) -> Result<UsbDevice, Error> {
        let (Some(vendor), Some(product)) = (&self.vendor, &self.product) else {
            let (missing, field) = if self.vendor.is_none() {
                ("vendor", "adapters.vendor")
            } else {
                ("product", "adapters.product")
            };
            return Err(crate::error::Invalid {
                path: path.to_owned(),
                location: at(&self.bus),
                field: field.to_owned(),
                problem: format!("an adapter on USB without its `{missing}`"),
                expected: "the USB device's `vendor` and `product`, as udev records them"
                    .to_owned(),
                found: format!("no `{missing}`"),
                remedy: format!(
                    "an adapter on USB is matched by its address and the device's vendor, \
                     product and serial: any USB adapter may say the address -- {UDEVADM}, and \
                     `lsusb` shows the vendor and the product"
                ),
            }
            .at());
        };
        let id = |written: &Spanned<String>, field: &str| -> Result<UsbId, Error> {
            written.value.parse().map_err(|_| {
                invalid(
                    path,
                    written,
                    field,
                    "not a USB vendor's or product's number",
                    "four lowercase hex digits, as udev records them: `0bda`",
                    &format!(
                        "write the number as udev records it and `lsusb` shows it -- {UDEVADM}"
                    ),
                )
            })
        };
        let vendor = id(vendor, "adapters.vendor")?;
        let product = id(product, "adapters.product")?;
        let serial = self
            .serial
            .as_ref()
            .map(|serial| {
                serial.value.parse::<UsbSerial>().map_err(|_| {
                    invalid(
                        path,
                        serial,
                        "adapters.serial",
                        "not a serial number as udev records one",
                        "1 to 126 of 0-9, A-Z, a-z and #+-.:=@_, as udev's ID_SERIAL_SHORT holds \
                         it",
                        "udev writes each other character as _: copy ID_SERIAL_SHORT as it says \
                         it, or leave the key out for a device that reports no serial number",
                    )
                })
            })
            .transpose()?;
        Ok(UsbDevice {
            vendor,
            product,
            serial,
        })
    }
}

/// Check every adapter on its own terms: each value in its form, the keys
/// its bus takes and no others, and each adapter recorded once.
///
/// # Errors
///
/// The first [`Error::Invalid`] found.
pub(super) fn validate(path: &str, adapters: &[Adapter]) -> Result<(), Error> {
    let mut seen: Vec<HardwareAddress> = Vec::new();
    for adapter in adapters {
        let recorded = adapter.recorded(path)?;
        if seen.contains(&recorded.adapter) {
            return Err(invalid(
                path,
                &adapter.adapter,
                "adapters.adapter",
                "an adapter recorded twice",
                "each adapter once",
                "one adapter is found in one place: keep the entry that says where it was found, \
                 and leave the other out",
            ));
        }
        seen.push(recorded.adapter);
    }
    Ok(())
}

fn invalid(
    path: &str,
    value: &Spanned<String>,
    field: &str,
    problem: &str,
    expected: &str,
    remedy: &str,
) -> Error {
    crate::error::Invalid {
        path: path.to_owned(),
        location: at(value),
        field: field.to_owned(),
        problem: problem.to_owned(),
        expected: expected.to_owned(),
        found: format!("{:?}", value.value),
        remedy: remedy.to_owned(),
    }
    .at()
}

#[cfg(test)]
mod tests {
    use atomos_network_plan::{Found, UsbDevice, UsbId};

    use super::{Adapter, Bus, validate};
    use crate::error::Error;

    /// The adapters `text`, a list as the configuration writes it, read as
    /// the reader reads them.
    fn read(text: &str) -> Vec<Adapter> {
        atomos_yaml::read(text).expect("adapters as the configuration writes them")
    }

    /// The field and line the check of `text` refuses, or none where it
    /// passes.
    fn refused(text: &str) -> Option<(String, u64)> {
        match validate("gw.atomos.yaml", &read(text)) {
            Ok(()) => None,
            Err(Error::Invalid(invalid)) => Some((invalid.field, invalid.location.line)),
            Err(other) => panic!("{}", atomos_error::said(&other)),
        }
    }

    /// Verifies: REQ-NET-888, S-VALUE-1. Technique: exhaustive. Oracle: reference.
    ///
    /// Each bus's word, as the schema and the settings file write it, is
    /// the one serde reads back as that bus, and no other bus's.
    #[test]
    fn each_bus_s_word_is_read_back_as_that_bus() {
        let every = [Bus::Pci, Bus::Usb];
        for bus in every {
            let read: Bus = atomos_yaml::read(bus.word()).expect("a bus's word");
            assert_eq!(read, bus, "{}", bus.word());
        }
        let words: std::collections::BTreeSet<&str> = every.iter().map(|bus| bus.word()).collect();
        assert_eq!(words.len(), every.len());
    }

    /// Verifies: REQ-NET-888. Technique: decision-table. Oracle: specification.
    ///
    /// The table of a bus and the USB device's keys written beside it, as
    /// the ruling of attack-r13 decision 1 (a) states it: on PCI, none of
    /// `vendor`, `product` and `serial`, each refused at its own line; on
    /// USB, `vendor` and `product` both, refused at `bus` where either is
    /// missing, and `serial` as the device reports one or not.
    #[test]
    fn a_bus_takes_the_keys_that_tell_its_adapters_apart_and_no_others() {
        // A bus, the keys beside it, and the field and line refused, if any.
        type Case<'a> = (&'a str, &'a str, Option<(&'a str, u64)>);
        let head = |bus: &str| format!("- adapter: a4:bb:6d:00:1f:01\n  bus: {bus}\n");
        let cases: [Case<'_>; 10] = [
            ("pci", "", None),
            ("pci", "  vendor: 0bda\n", Some(("adapters.vendor", 3))),
            (
                "pci",
                "  product: \"8153\"\n",
                Some(("adapters.product", 3)),
            ),
            ("pci", "  serial: 000001\n", Some(("adapters.serial", 3))),
            ("usb", "  vendor: 0bda\n  product: \"8153\"\n", None),
            (
                "usb",
                "  vendor: 0bda\n  product: \"8153\"\n  serial: 000001\n",
                None,
            ),
            ("usb", "", Some(("adapters.vendor", 2))),
            ("usb", "  product: \"8153\"\n", Some(("adapters.vendor", 2))),
            ("usb", "  vendor: 0bda\n", Some(("adapters.product", 2))),
            ("usb", "  serial: 000001\n", Some(("adapters.vendor", 2))),
        ];
        for (bus, keys, expected) in cases {
            let text = format!("{}{keys}", head(bus));
            assert_eq!(
                refused(&text),
                expected.map(|(field, line)| (field.to_owned(), line)),
                "{text}"
            );
        }
    }

    /// Verifies: REQ-NET-888. Technique: partition. Oracle: specification.
    ///
    /// Each value outside the form `atomos_network_plan`'s types read --
    /// an address in capitals or short, a USB number of three digits or in
    /// capitals, a serial with a space or longer than a string descriptor
    /// holds -- is refused at its own line, as its field; a value in its
    /// form passes.
    #[test]
    fn each_value_out_of_its_form_is_refused_at_its_line() {
        let usb = |adapter: &str, vendor: &str, product: &str, serial: &str| {
            format!(
                "- adapter: \"{adapter}\"\n  bus: usb\n  vendor: \"{vendor}\"\n  product: \
                 \"{product}\"\n  serial: \"{serial}\"\n"
            )
        };
        let longest = "A".repeat(126);
        let beyond = "A".repeat(127);
        let cases = [
            (
                usb("A4:BB:6D:00:1F:01", "0bda", "8153", "000001"),
                Some("adapters.adapter"),
                1,
            ),
            (
                usb("a4:bb:6d:00:1f", "0bda", "8153", "000001"),
                Some("adapters.adapter"),
                1,
            ),
            (
                usb("a4:bb:6d:00:1f:01", "bda", "8153", "000001"),
                Some("adapters.vendor"),
                3,
            ),
            (
                usb("a4:bb:6d:00:1f:01", "0bda", "81A3", "000001"),
                Some("adapters.product"),
                4,
            ),
            (
                usb("a4:bb:6d:00:1f:01", "0bda", "8153", "0001 02"),
                Some("adapters.serial"),
                5,
            ),
            (
                usb("a4:bb:6d:00:1f:01", "0bda", "8153", &beyond),
                Some("adapters.serial"),
                5,
            ),
            (usb("a4:bb:6d:00:1f:01", "0bda", "8153", &longest), None, 0),
            (
                usb("a4:bb:6d:00:1f:01", "0bda", "8153", "AB#+-.:=@_z9"),
                None,
                0,
            ),
        ];
        for (text, field, line) in cases {
            assert_eq!(
                refused(&text),
                field.map(|field| (field.to_owned(), line)),
                "{text}"
            );
        }
    }

    /// Verifies: REQ-NET-888. Technique: partition. Oracle: specification.
    ///
    /// An adapter recorded twice is refused at the second record's
    /// `adapter`; two adapters are each recorded once.
    #[test]
    fn an_adapter_recorded_twice_is_refused_at_the_second() {
        let twice = "- adapter: a4:bb:6d:00:1f:01\n  bus: pci\n- adapter: a4:bb:6d:00:1f:01\n  \
                     bus: usb\n  vendor: 0bda\n  product: \"8153\"\n";
        assert_eq!(refused(twice), Some(("adapters.adapter".to_owned(), 3)));
        let two = "- adapter: a4:bb:6d:00:1f:01\n  bus: pci\n- adapter: a4:bb:6d:00:1f:02\n  \
                   bus: pci\n";
        assert_eq!(refused(two), None);
    }

    /// Verifies: REQ-NET-888. Technique: partition. Oracle: specification.
    ///
    /// What the check passes is the settings' adapter the ruling names: on
    /// PCI, the address found on PCI; on USB, the address and the device's
    /// vendor, product and serial, each the number or text udev records --
    /// and no serial where the device reports none.
    #[test]
    fn a_record_is_the_settings_adapter_of_its_address_and_where_it_was_found() {
        let adapters = read(
            "- adapter: a4:bb:6d:00:1f:01\n  bus: pci\n- adapter: 00:e0:4c:68:00:02\n  bus: usb\n  \
             vendor: 0bda\n  product: \"8153\"\n  serial: 000001\n- adapter: 00:e0:4c:68:00:03\n  \
             bus: usb\n  vendor: 0bda\n  product: \"8153\"\n",
        );
        let recorded: Vec<(String, Found)> = adapters
            .iter()
            .map(|adapter| {
                let recorded = adapter.recorded("gw.atomos.yaml").expect("in its form");
                (recorded.adapter.to_string(), recorded.bus)
            })
            .collect();
        let device = |serial: Option<&str>| {
            Found::Usb(UsbDevice {
                vendor: UsbId::from(0x0bda_u16),
                product: UsbId::from(0x8153_u16),
                serial: serial.map(|serial| serial.parse().expect("a serial udev records")),
            })
        };
        assert_eq!(
            recorded,
            [
                ("a4:bb:6d:00:1f:01".to_owned(), Found::Pci),
                ("00:e0:4c:68:00:02".to_owned(), device(Some("000001"))),
                ("00:e0:4c:68:00:03".to_owned(), device(None)),
            ]
        );
    }
}
