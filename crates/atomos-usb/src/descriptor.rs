// SPDX-License-Identifier: Apache-2.0
//
// atomos's own, written from the Universal Serial Bus Specification,
// revision 2.0, chapter 9.6, and the kernel's reading of the same bytes,
// `drivers/usb/core/config.c` (Linux 6.12).

//! A USB device's descriptors, read as the kernel hands them on -- the
//! node's `read` under `/dev/bus/usb` and sysfs's `descriptors` give the
//! same bytes: the device's descriptor, then each configuration's whole,
//! its interfaces' settings and their endpoints in it.
//!
//! What a device describes is a peer's input: a device a person plugs in
//! may say anything (ippusbxd's CVE-2024-45062 was a device's descriptor
//! read past its end). So every length is checked before a byte under it
//! is read -- a descriptor's own `bLength`, and a configuration's
//! `wTotalLength` -- and the counts are bounded by what the kernel itself
//! keeps: [`MOST_CONFIGURATIONS`], [`MOST_SETTINGS`] and
//! [`MOST_ENDPOINTS`]. A descriptor of a kind this reader does not name --
//! a class's own, an interface association, a device's for another speed --
//! is passed over by its length, as the kernel passes it over; so is an
//! endpoint the kernel passes over -- one before any interface, one
//! numbered nought, one of packets of no bytes (`usb_parse_endpoint`).
//!
//! Where the kernel mends what a device describes, this reader refuses it:
//! the kernel reads a configuration up to a descriptor whose length is
//! under two bytes or past the configuration's end, passes over an
//! interface's or an endpoint's descriptor shorter than its kind's, keeps
//! the first of more interfaces, settings or endpoints than it holds
//! (`usb_parse_configuration`), and passes over a setting an interface
//! describes twice and an endpoint whose address one before it holds --
//! in its own setting, or in any setting of another interface
//! (`config_endpoint_is_duplicate`); here each is [`Malformed`]. A device that
//! cannot describe itself is not one the scan service speaks to: nothing
//! is guessed of a peer's input, and no device that carries IPP over USB
//! needs the mending.

use std::fmt;

/// `USB_DT_DEVICE`.
const DEVICE: u8 = 1;
/// `USB_DT_CONFIG`.
const CONFIGURATION: u8 = 2;
/// `USB_DT_INTERFACE`.
const INTERFACE: u8 = 4;
/// `USB_DT_ENDPOINT`.
const ENDPOINT: u8 = 5;

/// `USB_DT_DEVICE_SIZE`.
const DEVICE_SIZE: usize = 18;
/// `USB_DT_CONFIG_SIZE`.
const CONFIGURATION_SIZE: usize = 9;
/// `USB_DT_INTERFACE_SIZE`.
const INTERFACE_SIZE: usize = 9;
/// `USB_DT_ENDPOINT_SIZE`; an audio endpoint's is two bytes longer.
const ENDPOINT_SIZE: usize = 7;

/// `USB_MAXCONFIG`: the most configurations the kernel reads.
pub const MOST_CONFIGURATIONS: usize = 8;

/// The most interface settings read in one configuration: `USB_MAXINTERFACES`
/// (32) interfaces of four settings each on average -- far more than any
/// device has.
pub const MOST_SETTINGS: usize = 128;

/// `USB_MAXENDPOINTS`: the most endpoints of a setting, the default
/// control endpoint apart.
pub const MOST_ENDPOINTS: usize = 30;

/// A device, as its descriptors describe it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Device {
    /// `idVendor`.
    pub vendor: u16,
    /// `idProduct`.
    pub product: u16,
    /// `bDeviceClass`: nought where each interface says its own.
    pub class: u8,
    /// Its configurations, in the order the device gave them.
    pub configurations: Vec<Configuration>,
}

impl Device {
    /// The configuration whose `bConfigurationValue` is `value`.
    #[must_use]
    pub fn configuration(&self, value: u8) -> Option<&Configuration> {
        self.configurations
            .iter()
            .find(|configuration| configuration.value == value)
    }
}

/// A configuration: every setting of every interface in it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Configuration {
    /// `bConfigurationValue`, which `SET_CONFIGURATION` and sysfs's
    /// `bConfigurationValue` name it by.
    pub value: u8,
    /// Each interface's settings, in the order the device gave them.
    pub settings: Vec<Setting>,
}

/// One alternate setting of one interface.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Setting {
    /// `bInterfaceNumber`.
    pub interface: u8,
    /// `bAlternateSetting`.
    pub alternate: u8,
    /// `bInterfaceClass`.
    pub class: u8,
    /// `bInterfaceSubClass`.
    pub subclass: u8,
    /// `bInterfaceProtocol`.
    pub protocol: u8,
    /// Its endpoints, the default control endpoint apart.
    pub endpoints: Vec<Endpoint>,
}

/// An endpoint.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Endpoint {
    /// `bEndpointAddress`: its number, and in bit 7 its direction.
    pub address: u8,
    /// How it transfers, from `bmAttributes`.
    pub transfer: Transfer,
    /// `wMaxPacketSize`'s size bits: the longest packet, at least one.
    pub packet: u16,
}

impl Endpoint {
    /// Whether the device sends on it.
    #[must_use]
    pub const fn is_in(&self) -> bool {
        self.address & 0x80 != 0
    }

    /// Whether `other` takes this one's address, as the kernel's
    /// `endpoint_is_duplicate` judges it: the same address, or, where
    /// either is a control endpoint -- one of both directions -- the same
    /// number.
    fn repeated_by(self, other: Self) -> bool {
        self.address == other.address
            || ((self.transfer == Transfer::Control || other.transfer == Transfer::Control)
                && self.address & 0x0f == other.address & 0x0f)
    }
}

/// An endpoint's transfer type, bits 0 and 1 of `bmAttributes`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transfer {
    /// 0.
    Control,
    /// 1.
    Isochronous,
    /// 2.
    Bulk,
    /// 3.
    Interrupt,
}

impl Transfer {
    /// The type `attributes` names.
    const fn of(attributes: u8) -> Self {
        match attributes & 0x03 {
            0 => Self::Control,
            1 => Self::Isochronous,
            2 => Self::Bulk,
            _ => Self::Interrupt,
        }
    }
}

atomos_error::error! {
    /// Why the bytes are no device's descriptors.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Malformed {
        /// They do not begin with a device's descriptor of its length.
        #[error("the bytes do not begin with a device descriptor")]
        NoDevice,
        /// A configuration's descriptor is missing, shorter than its kind's, or
        /// says a total length shorter than itself or past the bytes' end.
        #[error("configuration {index} is cut short or says a length it does not have")]
        Configuration {
            /// Its place among the configurations, from nought.
            index: usize,
        },
        /// A descriptor inside a configuration says a length under two bytes,
        /// one past the configuration's end, or one shorter than its kind's.
        #[error(
            "a descriptor at byte {offset} of configuration {index} says a length it does not have"
        )]
        Descriptor {
            /// The configuration's place, from nought.
            index: usize,
            /// The descriptor's offset in the configuration.
            offset: usize,
        },
        /// More configurations, settings or endpoints than the kernel keeps.
        #[error("the device describes more {0} than any device has")]
        TooMany(Counted),
        /// An interface's setting described twice, or an endpoint whose address
        /// one described before it holds.
        #[error(
            "the descriptor at byte {offset} of configuration {index} repeats a setting or an endpoint described before it"
        )]
        Repeated {
            /// The configuration's place, from nought.
            index: usize,
            /// The repeating descriptor's offset in the configuration.
            offset: usize,
        },
    }
}

/// What [`Malformed::TooMany`] counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Counted {
    /// Configurations.
    Configurations,
    /// Settings of one configuration.
    Settings,
    /// Endpoints of one setting.
    Endpoints,
}

impl fmt::Display for Counted {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Configurations => "configurations",
            Self::Settings => "interface settings",
            Self::Endpoints => "endpoints",
        })
    }
}

/// A little-endian `u16` at `at`, which the caller checked is within.
fn word(bytes: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([bytes[at], bytes[at + 1]])
}

/// The descriptors `bytes` hold: the device's, then as many of its
/// configurations as it names and the bytes hold -- the kernel's copy holds
/// those it could read.
///
/// # Errors
///
/// [`Malformed`], naming what does not read.
pub fn read(bytes: &[u8]) -> Result<Device, Malformed> {
    let head = bytes.get(..DEVICE_SIZE).ok_or(Malformed::NoDevice)?;
    if usize::from(head[0]) < DEVICE_SIZE || head[1] != DEVICE {
        return Err(Malformed::NoDevice);
    }
    let named = usize::from(head[17]);
    if named > MOST_CONFIGURATIONS {
        return Err(Malformed::TooMany(Counted::Configurations));
    }
    let mut rest = &bytes[usize::from(head[0]).min(bytes.len())..];
    let mut configurations = Vec::with_capacity(named);
    while configurations.len() < named && !rest.is_empty() {
        let index = configurations.len();
        let malformed = Malformed::Configuration { index };
        if rest.len() < CONFIGURATION_SIZE
            || rest[1] != CONFIGURATION
            || usize::from(rest[0]) < CONFIGURATION_SIZE
        {
            return Err(malformed);
        }
        let total = usize::from(word(rest, 2));
        if total < usize::from(rest[0]) || total > rest.len() {
            return Err(malformed);
        }
        configurations.push(configuration(&rest[..total], index)?);
        rest = &rest[total..];
    }
    Ok(Device {
        vendor: word(head, 8),
        product: word(head, 10),
        class: head[4],
        configurations,
    })
}

/// One configuration's bytes, `wTotalLength` of them, read.
fn configuration(bytes: &[u8], index: usize) -> Result<Configuration, Malformed> {
    let mut settings: Vec<Setting> = Vec::new();
    let mut offset = usize::from(bytes[0]);
    while offset < bytes.len() {
        let length = usize::from(bytes[offset]);
        let malformed = Malformed::Descriptor { index, offset };
        if length < 2 || offset + length > bytes.len() {
            return Err(malformed);
        }
        let descriptor = &bytes[offset..offset + length];
        match descriptor[1] {
            INTERFACE => {
                if length < INTERFACE_SIZE {
                    return Err(malformed);
                }
                if settings.len() == MOST_SETTINGS {
                    return Err(Malformed::TooMany(Counted::Settings));
                }
                if settings.iter().any(|known| {
                    (known.interface, known.alternate) == (descriptor[2], descriptor[3])
                }) {
                    return Err(Malformed::Repeated { index, offset });
                }
                settings.push(Setting {
                    interface: descriptor[2],
                    alternate: descriptor[3],
                    class: descriptor[5],
                    subclass: descriptor[6],
                    protocol: descriptor[7],
                    endpoints: Vec::new(),
                });
            }
            ENDPOINT => {
                if length < ENDPOINT_SIZE {
                    return Err(malformed);
                }
                let packet = word(descriptor, 4) & 0x07ff;
                // Before any interface, numbered nought -- the control
                // endpoint's -- or of packets of no bytes: passed over, as
                // the kernel passes it over (`usb_parse_endpoint`).
                if let Some((setting, earlier)) = settings.split_last_mut()
                    && descriptor[2] & 0x0f != 0
                    && packet != 0
                {
                    if setting.endpoints.len() == MOST_ENDPOINTS {
                        return Err(Malformed::TooMany(Counted::Endpoints));
                    }
                    let endpoint = Endpoint {
                        address: descriptor[2],
                        transfer: Transfer::of(descriptor[3]),
                        packet,
                    };
                    let others = earlier
                        .iter()
                        .filter(|other| other.interface != setting.interface);
                    if std::iter::once(&*setting)
                        .chain(others)
                        .flat_map(|known| &known.endpoints)
                        .any(|known| known.repeated_by(endpoint))
                    {
                        return Err(Malformed::Repeated { index, offset });
                    }
                    setting.endpoints.push(endpoint);
                }
            }
            _ => {}
        }
        offset += length;
    }
    Ok(Configuration {
        value: bytes[5],
        settings,
    })
}
