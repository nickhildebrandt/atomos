// SPDX-License-Identifier: Apache-2.0
//
// atomos's own, written from the kernel's `Documentation/ABI/stable/
// sysfs-bus-usb`, `Documentation/ABI/testing/sysfs-bus-usb` and
// `drivers/usb/core/sysfs.c` (Linux 6.12).

//! The USB devices attached now, as sysfs lists them: under
//! `bus/usb/devices`, one directory a device, named for its port (`1-1`,
//! `1-1.4`), its root hub's `usb1`, and its interfaces' `1-1:1.0` beside
//! them. A device's directory says the bus and the number its node under
//! `/dev/bus/usb` is named by, its descriptors as the kernel read them, the
//! configuration that is active, and the strings it names itself by.
//!
//! Nothing is opened but sysfs's own files, which every user may read: a
//! list needs no right to a device. Each file is read up to a bound -- a
//! device's strings at most [`MOST_TEXT`] bytes, its descriptors at most
//! [`MOST_DESCRIPTORS`] -- and a device whose files do not read is passed
//! over with why, never guessed at: a device unplugged while it is listed
//! is one of them.

use std::io::Read as _;
use std::path::{Path, PathBuf};

use crate::descriptor::{self, Device};

/// The longest string of a device's read: a USB string descriptor holds
/// 126 UTF-16 units, at most three bytes each in UTF-8.
pub const MOST_TEXT: u64 = 512;

/// The most bytes of descriptors read: eight configurations of the longest
/// a device may describe are 512 KiB; no device near it is a scanner, and
/// the most found among the descriptors measured (scan.md section 9) is
/// under a kilobyte.
pub const MOST_DESCRIPTORS: u64 = 64 * 1024;

/// A device attached.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attached {
    /// Its port, as sysfs names its directory: `1-1.4`.
    pub port: String,
    /// The bus it is on.
    pub bus: u16,
    /// Its number on that bus, which a new plug changes.
    pub number: u16,
    /// Its descriptors.
    pub device: Device,
    /// The active configuration's `bConfigurationValue`; none while the
    /// device is unconfigured.
    pub configuration: Option<u8>,
    /// Its manufacturer's name, as it says it.
    pub manufacturer: Option<String>,
    /// Its product's name.
    pub product: Option<String>,
    /// Its serial number.
    pub serial: Option<String>,
}

/// The usbfs node of the device numbered `number` on bus `bus`, under
/// `devices` -- `/dev/bus/usb` on a machine: `<devices>/<bus>/<number>`,
/// each of three digits.
#[must_use]
pub fn node(devices: &Path, bus: u16, number: u16) -> PathBuf {
    devices
        .join(format!("{bus:03}"))
        .join(format!("{number:03}"))
}

atomos_error::error! {
    /// Why a device's directory was passed over.
    #[derive(Debug)]
    pub enum Unread {
        /// A file of it could not be read.
        #[error("{port}: {file} could not be read")]
        File {
            /// The device's port.
            port: String,
            /// The file's name.
            file: &'static str,
            /// Why.
            #[source]
            source: std::io::Error,
        },
        /// A file says what no such file says.
        #[error("{port}: {file} does not say a number")]
        Number {
            /// The device's port.
            port: String,
            /// The file's name.
            file: &'static str,
        },
        /// Its descriptors do not read.
        #[error("{port}: its descriptors do not read")]
        Descriptors {
            /// The device's port.
            port: String,
            /// Why.
            #[source]
            source: descriptor::Malformed,
        },
    }
}

/// The devices sysfs at `sysfs` -- `/sys` on a machine -- lists now, each
/// by its port, and those whose directories did not read, with why.
#[must_use]
pub fn listed(sysfs: &Path) -> (Vec<Attached>, Vec<Unread>) {
    let mut attached = Vec::new();
    let mut unread = Vec::new();
    let Ok(entries) = std::fs::read_dir(sysfs.join("bus/usb/devices")) else {
        return (attached, unread);
    };
    let mut ports: Vec<(String, PathBuf)> = entries
        .filter_map(Result::ok)
        .filter_map(|entry| Some((entry.file_name().into_string().ok()?, entry.path())))
        // An interface's directory names its device's port, a colon and
        // its configuration and number; a root hub's begins `usb`.
        .filter(|(port, _)| !port.contains(':') && !port.starts_with("usb"))
        .collect();
    ports.sort();
    for (port, directory) in ports {
        match device(&port, &directory) {
            Ok(device) => attached.push(device),
            Err(error) => unread.push(error),
        }
    }
    (attached, unread)
}

/// The device whose directory is `directory`.
fn device(port: &str, directory: &Path) -> Result<Attached, Unread> {
    let read = |file: &'static str, most: u64| -> Result<Option<Vec<u8>>, Unread> {
        match std::fs::File::open(directory.join(file)) {
            Ok(opened) => {
                let mut bytes = Vec::new();
                opened
                    .take(most)
                    .read_to_end(&mut bytes)
                    .map_err(|source| Unread::File {
                        port: port.to_owned(),
                        file,
                        source,
                    })?;
                Ok(Some(bytes))
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(source) => Err(Unread::File {
                port: port.to_owned(),
                file,
                source,
            }),
        }
    };
    let number = |file: &'static str| -> Result<Option<u16>, Unread> {
        read(file, MOST_TEXT)?
            .map(|bytes| {
                let text = String::from_utf8_lossy(&bytes);
                text.trim().parse::<u16>().map_err(|_| Unread::Number {
                    port: port.to_owned(),
                    file,
                })
            })
            .transpose()
    };
    let required = |file: &'static str| -> Result<u16, Unread> {
        number(file)?.ok_or_else(|| Unread::File {
            port: port.to_owned(),
            file,
            source: std::io::ErrorKind::NotFound.into(),
        })
    };
    let text = |file: &'static str| -> Result<Option<String>, Unread> {
        Ok(read(file, MOST_TEXT)?
            .map(|bytes| String::from_utf8_lossy(&bytes).trim_end().to_owned())
            .filter(|text| !text.is_empty()))
    };
    let descriptors = read("descriptors", MOST_DESCRIPTORS)?.unwrap_or_default();
    let device = descriptor::read(&descriptors).map_err(|source| Unread::Descriptors {
        port: port.to_owned(),
        source,
    })?;
    // An unconfigured device's file is there and empty.
    let configuration = match read("bConfigurationValue", MOST_TEXT)? {
        Some(bytes) if bytes.iter().all(u8::is_ascii_whitespace) => None,
        Some(_) => number("bConfigurationValue")?
            .map(|value| {
                u8::try_from(value).map_err(|_| Unread::Number {
                    port: port.to_owned(),
                    file: "bConfigurationValue",
                })
            })
            .transpose()?,
        None => None,
    };
    Ok(Attached {
        port: port.to_owned(),
        bus: required("busnum")?,
        number: required("devnum")?,
        device,
        configuration,
        manufacturer: text("manufacturer")?,
        product: text("product")?,
        serial: text("serial")?,
    })
}
