// SPDX-License-Identifier: Apache-2.0

//! The group a tablet's input device is in, as libinput reads it from
//! udev's `LIBINPUT_DEVICE_GROUP`: atomos's own helper in place of
//! libinput's `libinput-device-group` (the coordinator's ruling of
//! 2026-12-28), which libinput 1.33.1 builds with libwacom to group a
//! tablet's pen and its touch -- two devices of one tablet whose
//! identifiers differ, which libwacom's `PairedID` pairs -- and which
//! libinput's pen/touch arbitration reads.
//!
//! [`group`] is libinput's `udev/libinput-device-group.c` read whole: the
//! first device at or above the event device whose `phys` attribute is
//! there, its `phys` made safe as libinput's `str_sanitize` makes it (512
//! bytes at most, `%` doubled, a control byte `?`); that device's kernel
//! identifiers (`PRODUCT`), Wacom's Express Key Remote taken for the
//! nearest other Wacom device in the tree with that device's `phys`, and a
//! Wacom device's identifiers those of the device the database pairs it
//! with; then `bus/vendor/product:phys` in hexadecimal, at most 1023 bytes,
//! cut before its first `/input` and at a `.` after its last `-`. A device
//! whose identifiers do not read is grouped by its `PRODUCT` made safe as
//! its `phys` is: libinput writes it as it stands, which the kernel always
//! writes in hexadecimal, and a value it never writes is still no line.
//!
//! The decision is a function of what [`Devices`] answers, so that every
//! path of it is tested and fuzzed without a device; [`Sysfs`] answers it
//! from sysfs and udev's database, as libudev does, and the program
//! `atomos-tablet-group`, which udev starts as root for every event device
//! with a `phys` above it, is the shell that prints the answer
//! ([`told`]). `phys` is the one value of it a device's own driver or a
//! program writing a `uhid` or `uinput` device chooses: nothing of it
//! leaves but as bytes of the value, never a line of its own.

use std::path::{Path, PathBuf};

use crate::database::Database;
use crate::identity::WACOM;

/// Wacom's Express Key Remote, which has no `phys` of a tablet's own and is
/// grouped with the nearest other Wacom device (libinput's
/// `PRODUCT_ID_WACOM_EKR`).
pub const EXPRESS_KEY_REMOTE: u32 = 0x0331;

/// The most bytes of `phys` read, as `str_sanitize` reads them.
const PHYS_MOST: usize = 512;

/// The most bytes of a group, as libinput's `char group[1024]` holds them.
const GROUP_MOST: usize = 1023;

/// What the program prints before the group: udev's property.
pub const PROPERTY: &str = "LIBINPUT_DEVICE_GROUP";

/// The kernel's `PRODUCT` where a device gives none, as libinput takes it.
const NO_PRODUCT: &str = "00/00/00/00";

/// What the helper asks of the devices.
pub trait Devices {
    /// The attribute `name` of `device`, without its trailing newlines;
    /// none where it has no such attribute.
    fn attribute(&self, device: &Path, name: &str) -> Option<Vec<u8>>;
    /// The device `device` sits beneath; none at the top.
    fn parent(&self, device: &Path) -> Option<PathBuf>;
    /// The property `name` of `device`: the kernel's, of its `uevent`, else
    /// udev's, of its database.
    fn property(&self, device: &Path, name: &str) -> Option<String>;
    /// Every input device (`input*` of the `input` subsystem).
    fn inputs(&self) -> Vec<PathBuf>;
}

/// The group of the event device `device`, as libinput's
/// `libinput-device-group` writes it; none where no device at or above it
/// has a `phys`.
#[must_use]
pub fn group(devices: &impl Devices, database: &Database, device: &Path) -> Option<Vec<u8>> {
    let mut current = Some(device.to_owned());
    let (holder, phys) = loop {
        let each = current?;
        if let Some(phys) = devices.attribute(&each, "phys") {
            break (each, made_safe(&phys));
        }
        current = devices.parent(&each);
    };
    let product = devices
        .property(&holder, "PRODUCT")
        .unwrap_or_else(|| NO_PRODUCT.to_owned());
    let mut written = match identifiers(&product) {
        None => [made_safe(product.as_bytes()).as_slice(), b":", &phys].concat(),
        Some((bus, mut vendor, mut product)) => {
            let mut matched = None;
            if vendor == u32::from(WACOM) {
                if product == EXPRESS_KEY_REMOTE
                    && let Some((nearest_vendor, nearest_product, nearest_phys)) =
                        nearest_wacom(devices, &holder)
                {
                    (vendor, product) = (nearest_vendor, nearest_product);
                    matched = Some(nearest_phys);
                }
                if let Some((paired_vendor, paired_product)) = paired(database, vendor, product) {
                    (vendor, product) = (paired_vendor, paired_product);
                }
            }
            [
                format!("{bus:x}/{vendor:x}/{product:x}:").as_bytes(),
                matched.as_deref().unwrap_or(&phys),
            ]
            .concat()
        }
    };
    written.truncate(GROUP_MOST);
    if let Some(at) = find(&written, b"/input") {
        written.truncate(at);
    }
    let dot = written.iter().rposition(|byte| *byte == b'.');
    let dash = written.iter().rposition(|byte| *byte == b'-');
    if let Some(dot) = dot
        && dash.is_none_or(|dash| dot > dash)
    {
        written.truncate(dot);
    }
    Some(written)
}

/// What the program prints for `group`: udev's property, a line of its
/// own.
#[must_use]
pub fn told(group: &[u8]) -> Vec<u8> {
    [PROPERTY.as_bytes(), b"=", group, b"\n"].concat()
}

/// `group` said on `out` as [`told`] writes it, and flushed: the status the
/// program ends with, 0 where it was written whole and 1 where it was not,
/// since a group udev never reads is no success.
#[must_use]
pub fn say(out: &mut impl std::io::Write, group: &[u8]) -> u8 {
    let written = out.write_all(&told(group)).and_then(|()| out.flush());
    u8::from(written.is_err())
}

/// `phys` as `str_sanitize` makes it: its first 512 bytes before a NUL,
/// `%` doubled and each control byte and DEL `?`.
#[must_use]
pub fn made_safe(phys: &[u8]) -> Vec<u8> {
    let end = phys
        .iter()
        .position(|byte| *byte == 0)
        .unwrap_or(phys.len())
        .min(PHYS_MOST);
    let mut made = Vec::with_capacity(end * 2);
    for byte in &phys[..end] {
        match byte {
            b'%' => made.extend_from_slice(b"%%"),
            0..0x20 | 0x7f => made.push(b'?'),
            _ => made.push(*byte),
        }
    }
    made
}

/// The bus, vendor and product of a `PRODUCT` (`bus/vendor/product/
/// version`, each hexadecimal); none where it is not four such.
fn identifiers(product: &str) -> Option<(u32, u32, u32)> {
    let parts: Vec<&str> = product.splitn(4, '/').collect();
    let [bus, vendor, product, version] = parts.as_slice() else {
        return None;
    };
    let hexadecimal = |text: &str| u32::from_str_radix(text, 16).ok();
    if !version
        .bytes()
        .next()
        .is_some_and(|byte| byte.is_ascii_hexdigit())
    {
        return None;
    }
    Some((
        hexadecimal(bus)?,
        hexadecimal(vendor)?,
        hexadecimal(product)?,
    ))
}

/// The vendor and product of the device the database pairs Wacom's
/// `vendor` and `product` with (`libwacom_new_from_usbid`, then
/// `libwacom_get_paired_device`).
fn paired(database: &Database, vendor: u32, product: u32) -> Option<(u32, u32)> {
    let tablet =
        database.by_identifiers(u16::try_from(vendor).ok()?, u16::try_from(product).ok()?)?;
    let paired = tablet.paired()?;
    Some((u32::from(paired.vendor()), u32::from(paired.product())))
}

/// A Wacom device found beside a remote: its vendor, its product and its
/// `phys`, made safe.
type Found = (u32, u32, Vec<u8>);

/// The Wacom input device but a remote nearest `device` in the tree, with
/// its `phys`, as libinput's `wacom_handle_ekr` finds it: by udev's
/// `ID_VENDOR_ID` and `ID_MODEL_ID`, the first of the nearest.
fn nearest_wacom(devices: &impl Devices, device: &Path) -> Option<Found> {
    let mut best: Option<(usize, Found)> = None;
    for input in devices.inputs() {
        let identifier = |name| {
            let text = devices.property(&input, name)?;
            let digits = text.strip_prefix("0x").unwrap_or(&text);
            u32::from_str_radix(digits, 16).ok()
        };
        let (Some(vendor), Some(product), Some(phys)) = (
            identifier("ID_VENDOR_ID"),
            identifier("ID_MODEL_ID"),
            devices.attribute(&input, "phys"),
        ) else {
            continue;
        };
        if vendor != u32::from(WACOM) || product == EXPRESS_KEY_REMOTE {
            continue;
        }
        let Some(distance) = distance(devices, device, &input) else {
            continue;
        };
        if distance > 0 && best.as_ref().is_none_or(|(nearest, _)| distance < *nearest) {
            best = Some((distance, (vendor, product, made_safe(&phys))));
        }
    }
    best.map(|(_, found)| found)
}

/// How many steps up from `one` and from `other` their nearest common
/// device is, as libinput's `find_tree_distance` counts them.
fn distance(devices: &impl Devices, one: &Path, other: &Path) -> Option<usize> {
    let above = |start: &Path| {
        let mut chain = vec![start.to_owned()];
        while let Some(parent) = chain.last().and_then(|last| devices.parent(last)) {
            chain.push(parent);
        }
        chain
    };
    let others = above(other);
    above(one).iter().enumerate().find_map(|(up, ancestor)| {
        others
            .iter()
            .position(|each| each == ancestor)
            .map(|across| up + across)
    })
}

/// Where `needle` first stands in `haystack`.
fn find(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|window| window == needle)
}

/// The devices as sysfs and udev's database hold them, as libudev reads
/// them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sysfs {
    /// The input class's directory, `/sys/class/input`.
    pub class: PathBuf,
    /// udev's database, `/run/udev/data`.
    pub database: PathBuf,
}

impl Sysfs {
    /// The system's.
    #[must_use]
    pub fn system() -> Self {
        Self {
            class: PathBuf::from("/sys/class/input"),
            database: PathBuf::from("/run/udev/data"),
        }
    }

    /// The lines of the file `path`; none where it reads not.
    fn lines(path: &Path) -> Vec<String> {
        std::fs::read(path).map_or_default(|bytes| {
            String::from_utf8_lossy(&bytes)
                .lines()
                .map(str::to_owned)
                .collect()
        })
    }

    /// `device`'s name in udev's database: `c<major>:<minor>` for a
    /// character device, else `+<subsystem>:<name>`.
    fn database_name(device: &Path) -> Option<String> {
        let kernel = Self::lines(&device.join("uevent"));
        let value = |key: &str| {
            kernel
                .iter()
                .find_map(|line| line.strip_prefix(key)?.strip_prefix('='))
                .map(str::to_owned)
        };
        if let (Some(major), Some(minor)) = (value("MAJOR"), value("MINOR")) {
            return Some(format!("c{major}:{minor}"));
        }
        let subsystem = std::fs::read_link(device.join("subsystem")).ok()?;
        Some(format!(
            "+{}:{}",
            subsystem.file_name()?.to_string_lossy(),
            device.file_name()?.to_string_lossy()
        ))
    }
}

impl Devices for Sysfs {
    fn attribute(&self, device: &Path, name: &str) -> Option<Vec<u8>> {
        let mut value = std::fs::read(device.join(name)).ok()?;
        while value
            .last()
            .is_some_and(|byte| matches!(byte, b'\n' | b'\r'))
        {
            value.pop();
        }
        Some(value)
    }

    fn parent(&self, device: &Path) -> Option<PathBuf> {
        device
            .ancestors()
            .skip(1)
            .find(|each| each.join("uevent").is_file())
            .map(Path::to_owned)
    }

    fn property(&self, device: &Path, name: &str) -> Option<String> {
        let found = |lines: Vec<String>, prefix: &str| {
            lines.into_iter().find_map(|line| {
                line.strip_prefix(prefix)?
                    .strip_prefix(name)?
                    .strip_prefix('=')
                    .map(str::to_owned)
            })
        };
        found(Self::lines(&device.join("uevent")), "").or_else(|| {
            let named = Self::database_name(device)?;
            found(Self::lines(&self.database.join(named)), "E:")
        })
    }

    fn inputs(&self) -> Vec<PathBuf> {
        let Ok(entries) = std::fs::read_dir(&self.class) else {
            return Vec::new();
        };
        let mut inputs: Vec<PathBuf> = entries
            .filter_map(Result::ok)
            .filter(|entry| entry.file_name().to_string_lossy().starts_with("input"))
            .filter_map(|entry| std::fs::canonicalize(entry.path()).ok())
            .collect();
        inputs.sort();
        inputs
    }
}

#[cfg(test)]
mod tests;
