// SPDX-License-Identifier: Apache-2.0

//! `capture kms`: what each DRM device's mode setting is made of -- the
//! decemberplan's #5, for a device described without the hardware: the
//! compositor's KMS model planned against the laptop's i915 (roadmap
//! M22.9: its cursor plane and modifiers) and the scanout tranches the
//! compositor will offer its clients (linux-dmabuf), which need each
//! plane's formats with their modifiers.
//!
//! Each card node (`/dev/dri/card*`) is opened to read and told that the
//! program understands universal planes and the atomic interface -- so
//! that every plane is listed, the cursor's among them, and every
//! property, the atomic ones among them -- and is then only asked: nothing
//! is set, nothing committed. Where a session's compositor holds the
//! card's master, the open is not master; where nobody does, the kernel makes
//! the first open master (`drm_master_open`) until it is closed, and
//! nothing is done with it. Per card it keeps:
//!
//! - `objects.tsv`: every CRTC's, connector's and plane's every property,
//!   its kind, whether only the kernel or only an atomic commit sets it,
//!   its value now, the values that bound it and its enumeration;
//! - `planes.tsv`: each plane's CRTC, the CRTCs it can be on, and the
//!   formats it scans out, each a fourcc;
//! - each blob a property holds now, its bytes -- a CRTC's mode, a plane's
//!   `IN_FORMATS` and `SIZE_HINTS` -- but never a connector's `EDID`,
//!   which holds the panel's serial and which `capture display` keeps with
//!   the serial taken out;
//! - each plane's `IN_FORMATS` read ([`FormatModifiers`]), a format and a
//!   modifier a line.

use std::collections::BTreeMap;
use std::collections::btree_map::Entry;
use std::fmt::Write as _;
use std::os::fd::OwnedFd;
use std::path::Path;

use atomos_syscall::drm::{
    self, BlobId, ClientCapability, CrtcId, FormatModifiers, Object, Plane, PlaneId, Property,
    PropertyId, PropertyKind, Resources,
};
use atomos_syscall::fs::{Mode, OFlags};
use atomos_syscall_process::Errno;

use super::Captured;
use super::archive::Archive;
use crate::machine::Machine;

/// Where the card nodes are.
pub const NODES: &str = "/dev/dri";

/// The property whose blob is never kept: a monitor's EDID, which holds
/// its serial.
pub const EDID: &str = "EDID";

/// The property whose blob is a plane's formats with their modifiers.
pub const IN_FORMATS: &str = "IN_FORMATS";

/// What a card is asked: the requests of [`drm`] the capture makes, and
/// nothing that changes the device.
pub trait Device {
    /// Told that the program understands universal planes and the atomic
    /// interface (`DRM_IOCTL_SET_CLIENT_CAP`), so that every plane and
    /// every property is listed.
    ///
    /// # Errors
    ///
    /// What the device answered to the first it refused.
    fn told(&self) -> Result<(), Errno>;

    /// Its CRTCs and connectors (`DRM_IOCTL_MODE_GETRESOURCES`).
    ///
    /// # Errors
    ///
    /// What the device answered.
    fn objects(&self) -> Result<Resources, Errno>;

    /// Its planes (`DRM_IOCTL_MODE_GETPLANERESOURCES`).
    ///
    /// # Errors
    ///
    /// What the device answered.
    fn planes(&self) -> Result<Vec<PlaneId>, Errno>;

    /// `plane` (`DRM_IOCTL_MODE_GETPLANE`).
    ///
    /// # Errors
    ///
    /// What the device answered.
    fn plane(&self, plane: PlaneId) -> Result<Plane, Errno>;

    /// `object`'s properties and their values now
    /// (`DRM_IOCTL_MODE_OBJ_GETPROPERTIES`).
    ///
    /// # Errors
    ///
    /// What the device answered.
    fn properties(&self, object: Object) -> Result<Vec<(PropertyId, u64)>, Errno>;

    /// `property` described (`DRM_IOCTL_MODE_GETPROPERTY`).
    ///
    /// # Errors
    ///
    /// What the device answered.
    fn property(&self, property: PropertyId) -> Result<Property, Errno>;

    /// `blob`'s bytes (`DRM_IOCTL_MODE_GETPROPBLOB`).
    ///
    /// # Errors
    ///
    /// What the device answered.
    fn blob(&self, blob: BlobId) -> Result<Vec<u8>, Errno>;
}

/// A card node opened to read.
#[derive(Debug)]
pub struct Card(OwnedFd);

impl Card {
    /// The card node at `node` opened to read; what it is, its first
    /// request finds ([`Device::told`]).
    ///
    /// # Errors
    ///
    /// Where the node cannot be opened.
    pub fn opened(node: &Path) -> Result<Self, Errno> {
        atomos_syscall::fs::open(node, OFlags::RDONLY | OFlags::CLOEXEC, Mode::empty()).map(Self)
    }
}

impl Device for Card {
    fn told(&self) -> Result<(), Errno> {
        [ClientCapability::UniversalPlanes, ClientCapability::Atomic]
            .into_iter()
            .try_for_each(|capability| drm::set_client_capability(&self.0, capability))
    }

    fn objects(&self) -> Result<Resources, Errno> {
        drm::get_resources(&self.0)
    }

    fn planes(&self) -> Result<Vec<PlaneId>, Errno> {
        drm::get_plane_resources(&self.0)
    }

    fn plane(&self, plane: PlaneId) -> Result<Plane, Errno> {
        drm::get_plane(&self.0, plane)
    }

    fn properties(&self, object: Object) -> Result<Vec<(PropertyId, u64)>, Errno> {
        drm::get_properties(&self.0, object)
    }

    fn property(&self, property: PropertyId) -> Result<Property, Errno> {
        drm::get_property(&self.0, property)
    }

    fn blob(&self, blob: BlobId) -> Result<Vec<u8>, Errno> {
        drm::get_blob(&self.0, blob)
    }
}

/// What opens a card node: [`Card::opened`] on a machine, a test's device
/// in a test.
pub type Opener = dyn Fn(&Path) -> Result<Box<dyn Device>, Errno>;

/// The cards' mode setting captured.
#[must_use]
pub fn captured(machine: &Machine) -> Captured {
    captured_through(machine, &|node| {
        Card::opened(node).map(|card| Box::new(card) as Box<dyn Device>)
    })
}

/// The cards' mode setting captured, each card opened by `open`.
#[must_use]
pub fn captured_through(machine: &Machine, open: &Opener) -> Captured {
    let mut archive = Archive::default();
    let mut evidence = Vec::new();
    let cards: Vec<String> = machine
        .names(NODES)
        .into_iter()
        .filter(|name| name.starts_with("card"))
        .collect();
    for card in &cards {
        let node = machine.path(&format!("{NODES}/{card}"));
        let said =
            open(&node).and_then(|device| captured_card(card, device.as_ref(), &mut archive));
        evidence.push(match said {
            Ok(said) => said,
            Err(error) => format!("{card} was not described: {}", atomos_error::said(&error)),
        });
    }
    let unmet = cards
        .is_empty()
        .then(|| "the machine has no DRM card".to_owned());
    Captured {
        archive,
        evidence,
        unmet,
    }
}

/// One object of a card: its word, its ID and what its properties are
/// asked by.
struct Asked {
    word: &'static str,
    id: u32,
    object: Object,
}

/// What was found of a card's objects: its properties described once
/// each, the table of every value, the blobs and the planes' kinds.
#[derive(Default)]
struct Found {
    described: BTreeMap<u32, Property>,
    table: String,
    values: usize,
    blobs: usize,
    gone: usize,
    kinds: BTreeMap<String, usize>,
}

/// `device`, the card `card`, captured into `archive`: what was found of
/// it, a sentence.
///
/// # Errors
///
/// The first request the device refused but for a blob's.
fn captured_card(card: &str, device: &dyn Device, archive: &mut Archive) -> Result<String, Errno> {
    device.told()?;
    let resources = device.objects()?;
    let (crtcs, connectors) = (resources.crtcs(), resources.connectors());
    let planes = device.planes()?;
    let mut objects: Vec<Asked> = crtcs
        .iter()
        .map(|crtc| Asked {
            word: "crtc",
            id: crtc.id(),
            object: (*crtc).into(),
        })
        .collect();
    objects.extend(connectors.iter().map(|connector| Asked {
        word: "connector",
        id: connector.id(),
        object: (*connector).into(),
    }));
    objects.extend(planes.iter().map(|plane| Asked {
        word: "plane",
        id: plane.id(),
        object: (*plane).into(),
    }));
    let mut found = Found {
        table: "object\tid\tproperty\tproperty-id\tkind\tset-by\tvalue\tbounds\tenumeration\n"
            .to_owned(),
        ..Found::default()
    };
    for asked in &objects {
        object(card, device, asked, &mut found, archive)?;
    }
    let mut table = String::from("plane\tcrtc\tpossible-crtcs\tformats\n");
    for plane in &planes {
        let described = device.plane(*plane)?;
        let _ = writeln!(
            table,
            "{}\t{}\t{:#x}\t{}",
            plane.id(),
            described.crtc().map_or(0, CrtcId::id),
            described.possible_crtcs().bits(),
            described
                .formats()
                .iter()
                .map(|format| fourcc(*format))
                .collect::<Vec<_>>()
                .join(",")
        );
    }
    archive.put(
        format!("capture/kms/{card}/objects.tsv"),
        found.table.into_bytes(),
    );
    archive.put(format!("capture/kms/{card}/planes.tsv"), table.into_bytes());
    let kinds: Vec<String> = found
        .kinds
        .iter()
        .map(|(kind, count)| format!("{count} {kind}"))
        .collect();
    Ok(format!(
        "{card}: {} CRTCs, {} connectors, {} planes ({}), {} property values, {} blobs, {} gone before they were read",
        crtcs.len(),
        connectors.len(),
        planes.len(),
        if kinds.is_empty() {
            "of no type".to_owned()
        } else {
            kinds.join(", ")
        },
        found.values,
        found.blobs,
        found.gone
    ))
}

/// The object `asked` of `card`: each of its properties a line of the
/// table, each blob it holds kept.
///
/// # Errors
///
/// The first request the device refused.
fn object(
    card: &str,
    device: &dyn Device,
    asked: &Asked,
    found: &mut Found,
    archive: &mut Archive,
) -> Result<(), Errno> {
    for (id, value) in device.properties(asked.object)? {
        let property = match found.described.entry(id.id()) {
            Entry::Occupied(described) => described.into_mut(),
            Entry::Vacant(room) => room.insert(device.property(id)?),
        };
        found.values += 1;
        let _ = writeln!(
            found.table,
            "{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            asked.word,
            asked.id,
            property.name(),
            id.id(),
            property.kind().word(),
            set_by(property),
            decimal(property.kind(), value),
            bounds(property),
            enumeration(property)
        );
        if asked.word == "plane" && property.name() == "type" {
            let kind = property
                .enumeration()
                .iter()
                .find(|(_, entry)| *entry == value)
                .map_or_else(
                    || format!("type {value}"),
                    |(name, _)| name.to_ascii_lowercase(),
                );
            *found.kinds.entry(kind).or_default() += 1;
        }
        if property.kind() != PropertyKind::Blob || property.name() == EDID {
            continue;
        }
        let Some(blob) = BlobId::of(value) else {
            continue;
        };
        let bytes = match device.blob(blob) {
            Ok(bytes) => bytes,
            // A blob the compositor replaced since its value was read -- a
            // mode, damage clips -- is gone: counted, and the card read on.
            Err(Errno::NOENT) => {
                found.gone += 1;
                continue;
            }
            Err(error) => return Err(error),
        };
        let stem = format!(
            "capture/kms/{card}/{}-{}-{}",
            asked.word,
            asked.id,
            property.name()
        );
        if property.name() == IN_FORMATS {
            archive.put(format!("{stem}.tsv"), modifiers(&bytes));
        }
        archive.put(format!("{stem}.blob"), bytes);
        found.blobs += 1;
    }
    Ok(())
}

/// Who may set `property`: the kernel alone, an atomic commit alone, or
/// any request.
const fn set_by(property: &Property) -> &'static str {
    if property.is_immutable() {
        "kernel"
    } else if property.is_atomic() {
        "atomic"
    } else {
        "any"
    }
}

/// `value` in decimal digits, as `kind` holds it: a signed range's with
/// its sign.
fn decimal(kind: PropertyKind, value: u64) -> String {
    if kind == PropertyKind::SignedRange {
        i64::from_ne_bytes(value.to_ne_bytes()).to_string()
    } else {
        value.to_string()
    }
}

/// The values that bound `property`, apart by commas; `-` for none.
fn bounds(property: &Property) -> String {
    if property.values().is_empty() {
        return "-".to_owned();
    }
    property
        .values()
        .iter()
        .map(|value| decimal(property.kind(), *value))
        .collect::<Vec<_>>()
        .join(",")
}

/// `property`'s enumeration, each `name=value`, apart by commas; `-` for
/// none.
fn enumeration(property: &Property) -> String {
    if property.enumeration().is_empty() {
        return "-".to_owned();
    }
    property
        .enumeration()
        .iter()
        .map(|(name, value)| format!("{name}={value}"))
        .collect::<Vec<_>>()
        .join(",")
}

/// A DRM fourcc as its four letters, where they are printable ASCII; its
/// number in hexadecimal otherwise.
#[must_use]
pub fn fourcc(format: u32) -> String {
    let bytes = format.to_le_bytes();
    if bytes
        .iter()
        .all(|byte| byte.is_ascii_graphic() || *byte == b' ')
    {
        String::from_utf8_lossy(&bytes).trim_end().to_owned()
    } else {
        format!("{format:#010x}")
    }
}

/// An `IN_FORMATS` blob read: a format and a modifier a line, or why it
/// does not read.
fn modifiers(bytes: &[u8]) -> Vec<u8> {
    let mut table = String::from("format\tmodifier\n");
    match FormatModifiers::read(bytes) {
        Ok(read) => {
            for (format, modifiers) in read.formats() {
                for modifier in modifiers {
                    let _ = writeln!(table, "{}\t{modifier:#018x}", fourcc(*format));
                }
            }
        }
        Err(error) => {
            let _ = writeln!(
                table,
                "# the blob does not read: {}",
                atomos_error::said(&error)
            );
        }
    }
    table.into_bytes()
}

#[cfg(test)]
mod tests {
    use std::collections::HashMap;
    use std::path::Path;

    use atomos_syscall::drm::{
        BlobId, ConnectorId, CrtcId, CrtcMask, Object, Plane, PlaneId, Property, PropertyId,
        Resources,
    };
    use atomos_syscall_process::Errno;

    use super::{Card, Device, captured_through, fourcc};
    use crate::capture::archive::Archive;
    use crate::machine::Machine;

    /// `DRM_FORMAT_XRGB8888`.
    const XRGB8888: u32 = u32::from_le_bytes(*b"XR24");

    /// `DRM_FORMAT_ARGB8888`.
    const ARGB8888: u32 = u32::from_le_bytes(*b"AR24");

    /// `I915_FORMAT_MOD_4_TILED`.
    const TILE_4: u64 = 0x0100_0000_0000_0009;

    /// A device of a test's own: one CRTC, one connector with an EDID, a
    /// primary and a cursor plane.
    struct Laid {
        properties: HashMap<u32, Vec<(u32, u64)>>,
        refuse_blob: Option<Errno>,
    }

    /// An `IN_FORMATS` blob of XRGB8888 and ARGB8888, both linear and the
    /// first 4-tiled too.
    fn in_formats() -> Vec<u8> {
        let mut bytes = Vec::new();
        for word in [1_u32, 0, 2, 24, 2, 32] {
            bytes.extend(word.to_ne_bytes());
        }
        bytes.extend(XRGB8888.to_ne_bytes());
        bytes.extend(ARGB8888.to_ne_bytes());
        for (mask, modifier) in [(0b11_u64, 0_u64), (0b01, TILE_4)] {
            bytes.extend(mask.to_ne_bytes());
            bytes.extend(0_u64.to_ne_bytes());
            bytes.extend(modifier.to_ne_bytes());
        }
        bytes
    }

    impl Laid {
        fn new() -> Self {
            Self {
                properties: HashMap::from([
                    // The CRTC: ACTIVE and MODE_ID.
                    (40, vec![(1, 1), (2, 70)]),
                    // The connector: CRTC_ID and EDID.
                    (50, vec![(3, 40), (4, 71)]),
                    // The planes: type, IN_FORMATS, and a signed range.
                    (31, vec![(5, 1), (6, 72), (7, u64::MAX)]),
                    (32, vec![(5, 2), (6, 0)]),
                ]),
                refuse_blob: None,
            }
        }
    }

    impl Device for Laid {
        fn told(&self) -> Result<(), Errno> {
            Ok(())
        }

        fn objects(&self) -> Result<Resources, Errno> {
            Ok(Resources::new(
                vec![CrtcId::new(40)],
                vec![ConnectorId::new(50)],
            ))
        }

        fn planes(&self) -> Result<Vec<PlaneId>, Errno> {
            Ok(vec![PlaneId::new(31), PlaneId::new(32)])
        }

        fn plane(&self, plane: PlaneId) -> Result<Plane, Errno> {
            Ok(if plane.id() == 31 {
                Plane::new(
                    Some(CrtcId::new(40)),
                    CrtcMask::new(1),
                    vec![XRGB8888, ARGB8888, 0x0102_0304],
                )
            } else {
                Plane::new(None, CrtcMask::new(1), vec![ARGB8888])
            })
        }

        fn properties(&self, object: Object) -> Result<Vec<(PropertyId, u64)>, Errno> {
            let id = [40, 50, 31, 32]
                .into_iter()
                .find(|id| {
                    [
                        Object::from(CrtcId::new(*id)),
                        Object::from(ConnectorId::new(*id)),
                        Object::from(PlaneId::new(*id)),
                    ]
                    .contains(&object)
                })
                .ok_or(Errno::NOENT)?;
            Ok(self.properties[&id]
                .iter()
                .map(|&(property, value)| (PropertyId::new(property), value))
                .collect())
        }

        fn property(&self, property: PropertyId) -> Result<Property, Errno> {
            let enumeration = |entries: &[(&str, u64)]| {
                entries
                    .iter()
                    .map(|(name, value)| ((*name).to_owned(), *value))
                    .collect()
            };
            Ok(match property.id() {
                1 => Property::new("ACTIVE".to_owned(), 0x8000_0002, vec![0, 1], Vec::new()),
                2 => Property::new("MODE_ID".to_owned(), 0x8000_0010, Vec::new(), Vec::new()),
                3 => Property::new(
                    "CRTC_ID".to_owned(),
                    0x8000_0040,
                    vec![0xcccc_cccc],
                    Vec::new(),
                ),
                4 => Property::new("EDID".to_owned(), 0x14, Vec::new(), Vec::new()),
                5 => Property::new(
                    "type".to_owned(),
                    0x0c,
                    vec![0, 1, 2],
                    enumeration(&[("Overlay", 0), ("Primary", 1), ("Cursor", 2)]),
                ),
                6 => Property::new("IN_FORMATS".to_owned(), 0x14, Vec::new(), Vec::new()),
                _ => Property::new("CRTC_X".to_owned(), 0x80, vec![u64::MAX, 7], Vec::new()),
            })
        }

        fn blob(&self, blob: BlobId) -> Result<Vec<u8>, Errno> {
            if let Some(refused) = self.refuse_blob {
                return Err(refused);
            }
            Ok(match blob.value() {
                70 => b"a mode".to_vec(),
                72 => in_formats(),
                _ => b"an EDID with a serial".to_vec(),
            })
        }
    }

    /// A machine with the card nodes `cards`.
    fn machine(directory: &Path, cards: &[&str]) -> Machine {
        let machine = Machine::under(directory);
        std::fs::create_dir_all(machine.path("/dev/dri")).expect("laid out");
        for card in cards {
            std::fs::write(machine.path(&format!("/dev/dri/{card}")), b"").expect("laid out");
        }
        machine
    }

    /// The member `name` of `archive`, as text.
    fn member(archive: &Archive, name: &str) -> String {
        archive
            .members()
            .find(|(each, _)| *each == name)
            .map(|(_, bytes)| String::from_utf8_lossy(bytes).into_owned())
            .expect("the member")
    }

    #[test]
    fn a_card_is_described_by_every_property_of_every_object_and_never_by_its_edid() {
        // The device holds an EDID with a serial; no member of the capture
        // holds it.
        let edid = Laid::new().blob(BlobId::of(71).expect("a blob"));
        assert_eq!(edid.as_deref(), Ok(&b"an EDID with a serial"[..]));
        let directory = tempfile::tempdir().expect("a directory");
        let machine = machine(directory.path(), &["card1", "renderD128"]);
        let captured = captured_through(&machine, &|_| Ok(Box::new(Laid::new())));
        assert_eq!(captured.unmet, None);
        assert_eq!(
            captured.evidence,
            [
                "card1: 1 CRTCs, 1 connectors, 2 planes (1 cursor, 1 primary), 9 property values, 2 blobs, 0 gone before they were read"
            ]
        );
        let names: Vec<&str> = captured.archive.members().map(|(name, _)| name).collect();
        assert_eq!(
            names,
            [
                "capture/kms/card1/crtc-40-MODE_ID.blob",
                "capture/kms/card1/objects.tsv",
                "capture/kms/card1/plane-31-IN_FORMATS.blob",
                "capture/kms/card1/plane-31-IN_FORMATS.tsv",
                "capture/kms/card1/planes.tsv",
            ]
        );
        assert_eq!(
            member(&captured.archive, "capture/kms/card1/objects.tsv"),
            "object\tid\tproperty\tproperty-id\tkind\tset-by\tvalue\tbounds\tenumeration\n\
             crtc\t40\tACTIVE\t1\trange\tatomic\t1\t0,1\t-\n\
             crtc\t40\tMODE_ID\t2\tblob\tatomic\t70\t-\t-\n\
             connector\t50\tCRTC_ID\t3\tobject\tatomic\t40\t3435973836\t-\n\
             connector\t50\tEDID\t4\tblob\tkernel\t71\t-\t-\n\
             plane\t31\ttype\t5\tenum\tkernel\t1\t0,1,2\tOverlay=0,Primary=1,Cursor=2\n\
             plane\t31\tIN_FORMATS\t6\tblob\tkernel\t72\t-\t-\n\
             plane\t31\tCRTC_X\t7\tsigned-range\tany\t-1\t-1,7\t-\n\
             plane\t32\ttype\t5\tenum\tkernel\t2\t0,1,2\tOverlay=0,Primary=1,Cursor=2\n\
             plane\t32\tIN_FORMATS\t6\tblob\tkernel\t0\t-\t-\n"
        );
        assert_eq!(
            member(&captured.archive, "capture/kms/card1/planes.tsv"),
            "plane\tcrtc\tpossible-crtcs\tformats\n\
             31\t40\t0x1\tXR24,AR24,0x01020304\n\
             32\t0\t0x1\tAR24\n"
        );
        assert_eq!(
            member(
                &captured.archive,
                "capture/kms/card1/plane-31-IN_FORMATS.tsv"
            ),
            "format\tmodifier\n\
             XR24\t0x0000000000000000\n\
             XR24\t0x0100000000000009\n\
             AR24\t0x0000000000000000\n"
        );
        assert!(
            captured
                .archive
                .members()
                .all(|(_, bytes)| !bytes.windows(6).any(|window| window == b"serial")),
        );
    }

    #[test]
    fn a_card_that_refuses_is_said_and_a_machine_without_one_is_unmet() {
        let directory = tempfile::tempdir().expect("a directory");
        let machine = machine(directory.path(), &["card0", "card1", "card2", "card3"]);
        let captured = captured_through(&machine, &|node| {
            if node.ends_with("card0") {
                return Err(Errno::NOTTY);
            }
            let mut laid = Laid::new();
            if node.ends_with("card1") {
                laid.refuse_blob = Some(Errno::NOENT);
            }
            if node.ends_with("card3") {
                // A blob refused but for being gone: the card is not read on.
                laid.refuse_blob = Some(Errno::ACCESS);
            }
            if node.ends_with("card2") {
                // A plane's type the enumeration does not name, and an
                // IN_FORMATS blob that does not read.
                laid.properties.insert(31, vec![(5, 9), (6, 70)]);
            }
            Ok(Box::new(laid))
        });
        assert!(
            captured.evidence[0].starts_with("card0 was not described: "),
            "{:?}",
            captured.evidence
        );
        assert_eq!(
            captured.evidence[1],
            "card1: 1 CRTCs, 1 connectors, 2 planes (1 cursor, 1 primary), 9 property values, 0 blobs, 2 gone before they were read"
        );
        assert_eq!(
            captured.evidence[2],
            "card2: 1 CRTCs, 1 connectors, 2 planes (1 cursor, 1 type 9), 8 property values, 2 blobs, 0 gone before they were read"
        );
        assert!(
            member(
                &captured.archive,
                "capture/kms/card2/plane-31-IN_FORMATS.tsv"
            )
            .starts_with("format\tmodifier\n# the blob does not read: "),
        );
        assert!(
            captured.evidence[3].starts_with("card3 was not described: "),
            "{:?}",
            captured.evidence
        );
        let empty = tempfile::tempdir().expect("a directory");
        let captured = captured_through(&Machine::under(empty.path()), &|_| Err(Errno::NOENT));
        assert_eq!(
            captured.unmet.as_deref(),
            Some("the machine has no DRM card")
        );
    }

    #[test]
    fn a_card_without_planes_says_their_types_are_none() {
        struct Bare;
        impl Device for Bare {
            fn told(&self) -> Result<(), Errno> {
                Ok(())
            }
            fn objects(&self) -> Result<Resources, Errno> {
                Ok(Resources::new(Vec::new(), Vec::new()))
            }
            fn planes(&self) -> Result<Vec<PlaneId>, Errno> {
                Ok(Vec::new())
            }
            fn plane(&self, _: PlaneId) -> Result<Plane, Errno> {
                Err(Errno::NOENT)
            }
            fn properties(&self, _: Object) -> Result<Vec<(PropertyId, u64)>, Errno> {
                Err(Errno::NOENT)
            }
            fn property(&self, _: PropertyId) -> Result<Property, Errno> {
                Err(Errno::NOENT)
            }
            fn blob(&self, _: BlobId) -> Result<Vec<u8>, Errno> {
                Err(Errno::NOENT)
            }
        }
        let directory = tempfile::tempdir().expect("a directory");
        let machine = machine(directory.path(), &["card0"]);
        let captured = captured_through(&machine, &|_| Ok(Box::new(Bare)));
        assert_eq!(
            captured.evidence,
            [
                "card0: 0 CRTCs, 0 connectors, 0 planes (of no type), 0 property values, 0 blobs, 0 gone before they were read"
            ]
        );
        // The trait's every refusal, asked of a device of the test's own.
        assert_eq!(Bare.plane(PlaneId::new(1)), Err(Errno::NOENT));
        assert_eq!(Bare.properties(PlaneId::new(1).into()), Err(Errno::NOENT));
        assert_eq!(Bare.property(PropertyId::new(1)), Err(Errno::NOENT));
        assert_eq!(Bare.blob(BlobId::of(1).expect("a blob")), Err(Errno::NOENT));
    }

    #[test]
    fn a_file_that_is_no_card_is_refused_at_its_first_request() {
        let directory = tempfile::tempdir().expect("a directory");
        let file = directory.path().join("card0");
        std::fs::write(&file, b"").expect("written");
        assert_eq!(
            Card::opened(&directory.path().join("card9")).map(|_| ()),
            Err(Errno::NOENT)
        );
        // Each request of the card, made of a file that is none.
        let card = Card::opened(&file).expect("opened");
        assert_eq!(card.told(), Err(Errno::NOTTY));
        assert_eq!(card.objects(), Err(Errno::NOTTY));
        assert_eq!(card.planes(), Err(Errno::NOTTY));
        assert_eq!(card.plane(PlaneId::new(1)), Err(Errno::NOTTY));
        assert_eq!(card.properties(PlaneId::new(1).into()), Err(Errno::NOTTY));
        assert_eq!(card.property(PropertyId::new(1)), Err(Errno::NOTTY));
        assert_eq!(card.blob(BlobId::of(1).expect("a blob")), Err(Errno::NOTTY));
        // A machine whose card node is no card says so of it.
        let machine = machine(directory.path(), &["card3"]);
        let captured = super::captured(&machine);
        assert_eq!(captured.unmet, None);
        assert!(
            captured.evidence[0].starts_with("card3 was not described: "),
            "{:?}",
            captured.evidence
        );
    }

    #[test]
    fn a_fourcc_is_its_letters_or_its_number() {
        assert_eq!(fourcc(XRGB8888), "XR24");
        assert_eq!(fourcc(u32::from_le_bytes(*b"R8  ")), "R8");
        assert_eq!(fourcc(0x0102_0304), "0x01020304");
    }
}
