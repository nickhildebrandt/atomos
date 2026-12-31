// SPDX-License-Identifier: Apache-2.0

//! A disk's serial, read once from what the kernel shows of it and spelled
//! as udev spells it on the disk's own way into its link in
//! `/dev/disk/by-id`: the one string the machine's hardware record writes
//! ([`crate::disk::Identity`]), atomos Setup's description of a disk shows,
//! the installer holds a disk to and finds it by in udev's links, and a
//! settings file names the disk by (the coordinator's ruling of 2026-12-27
//! on the disk identity, option B; roadmap M19.67).
//!
//! **Where the kernel shows it** ([`shown`]): a disk's own -- a virtio
//! disk's `serial` -- else, for a disk the kernel names a SCSI disk's
//! (`sd`, `sr`, `cciss`, as udev asks only them), what its SCSI device
//! answers in its pages of vital product data: a SATA disk's unit serial
//! number of page 0x80, as libata answers for it from IDENTIFY; any
//! other's identifier as
//! `scsi_id` chooses it, page 0x83's first in its order -- a SAS disk's
//! world-wide name -- before page 0x80's ([`scsi_identifier`]), its
//! label's serial said beside it ([`label`]) -- else the nearest
//! device above it that says one and that udev reads it of -- an `NVMe`
//! controller's or subsystem's, an MMC or SD card's -- up to the USB device
//! it is: a stick's own, or the bridge's above a disk that does not come
//! out ([`Shown::Bridge`]), which is no serial of the disk's. An `NVMe`
//! namespace shares its controller's serial; what tells namespaces apart is
//! their own identifier ([`namespace`]), never the serial.
//!
//! **How udev spells it** ([`spelled`]): by the rule that names the disk's
//! link, which where the serial is shown says ([`Rule`]): each a
//! composition of `udev_replace_whitespace` and `udev_replace_chars`
//! (systemd 257.13, `src/shared/udev-util.c` lines 300 to 384, its
//! allow-list `allow_listed_char_for_devnode` of `src/shared/device-nodes.c`
//! line 14, its UTF-8 `utf8_encoded_valid_unichar` of `src/basic/utf8.c`
//! line 529), as `ata_id`, `scsi_id`, `usb_id` and the rules of
//! `rules.d/60-persistent-storage.rules` apply them -- the version atomos
//! ships, Debian 13's `257.13-1~deb13u1`. Where udev names the disk by no
//! serial -- none shown, a USB serial `usb_id` refuses, a virtio serial
//! whose slash nests its link below `/dev/disk/by-id` -- none is written,
//! and the disk is named by its kernel's name.

use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;

use crate::inventory::Unread;

/// What the kernel shows as a disk's serial, spelled ([`spelled`]), and
/// whose it is.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Shown {
    /// The disk's own: a virtio disk's, the unit serial number its SCSI
    /// device answers, its `NVMe` controller's, its MMC card's, or the USB
    /// device's a disk that comes out is -- a stick's, which udev names it
    /// by (`usb_id`).
    Disk(String),
    /// The USB bridge's above a disk that does not come out -- an
    /// enclosure's -- which udev asks for the serial of the disk behind it
    /// (`ata_id` before `usb_id`, for `removable` nought): no serial of the
    /// disk's.
    Bridge(String),
}

/// The rule by which udev writes a disk's serial into the name of its link
/// in `/dev/disk/by-id` (systemd 257.13, `rules.d/60-persistent-storage.rules`
/// and the programs it runs): what [`spelled`] spells a serial by. Which
/// one names a disk is told by where the kernel shows its serial
/// ([`shown`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rule {
    /// `ata_id`'s `ID_SERIAL_SHORT`, the end of the link
    /// `ata-<model>_<serial>` (rules line 61, `ata_id.c` lines 466 and
    /// 467): a disk libata drives, its SCSI device's vendor `ATA`, and a
    /// disk behind a USB bridge that does not come out (rules line 69).
    /// Leading `" \t\n\r"` passed over (`strspn`), each run of C's
    /// `isspace` within one `_`, a run at the end none; then every byte
    /// `udev_replace_chars` does not keep a `_`.
    Ata,
    /// `scsi_id`'s `ID_SERIAL` after the digit of its kind, the end of the
    /// link `scsi-<digit><identifier>` (rules line 75, `scsi_id.c` lines
    /// 437 and 438): the identifier [`scsi_identifier`] reads -- page
    /// 0x83's first designator in `scsi_id`'s order, an NAA's among them,
    /// else page 0x80's unit serial number after the vendor and model --
    /// each run of C's `isspace` within one `_` and a run at the end none,
    /// one at its start a `_` too, since the digit precedes it; then every
    /// byte `udev_replace_chars` does not keep a `_`. The unit serial
    /// number a disk's label shows is said beside it ([`label`]).
    Scsi,
    /// `usb_id`'s serial of the USB device, the end of the link
    /// `usb-<vendor>_<model>_<serial>-<instance>` (rules lines 72, 78 and
    /// 83, `udev-builtin-usb_id.c` lines 403 to 417): none where any byte
    /// is below `0x20`, above `0x7f` or a comma -- the link then names no
    /// serial -- else as [`Rule::Ata`].
    Usb,
    /// `$attr{serial}` in the link's name -- `virtio-<serial>` (rules line
    /// 58), `mmc-<name>_<serial>` (line 96): the attribute read without
    /// the line ends and the `" \t\n\r"` at its end and every byte but
    /// those `/ $%?,` add to the allow-list replaced, each white space a
    /// space (`udev-format.c` lines 289 and 290); then in the link's name
    /// its white space replaced as [`Rule::Scsi`] replaces it and `$%?,`
    /// a `_` (`udev-rules.c` lines 2667 to 2678). A slash stays: the
    /// link's path is simplified as systemd simplifies it, and a slash
    /// within it makes the link a path below `/dev/disk/by-id` rather than
    /// a name in it.
    Attribute,
    /// `$attr{serial}` under `string_escape=replace`, the link
    /// `nvme-<model>_<serial>_<nsid>` of every namespace (rules lines 38,
    /// 52 and 53, `udev-rules.c` lines 2576 and 2577): the attribute read
    /// as [`Rule::Attribute`] reads it, then every byte
    /// `udev_replace_chars` does not keep a `_`, each on its own -- a white
    /// space at the start, within or at the end among them.
    Nvme,
}

impl Rule {
    /// Every rule, in the order of the rules that name a disk's links.
    pub const ALL: [Self; 5] = [
        Self::Nvme,
        Self::Attribute,
        Self::Ata,
        Self::Usb,
        Self::Scsi,
    ];
}

impl std::fmt::Display for Rule {
    /// The disks udev names by the rule, as a person reads them.
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(match self {
            Self::Ata => "SATA",
            Self::Scsi => "SAS/SCSI",
            Self::Usb => "USB",
            Self::Attribute => "virtio/MMC/Memory Stick",
            Self::Nvme => "NVMe",
        })
    }
}

/// How many devices above a disk a serial is looked for in: more than any
/// nesting of a disk below its USB device.
const ABOVE: usize = 8;

/// The bytes C's `isspace` names in the C locale, which udev runs in.
const ISSPACE: &[u8] = b" \t\n\x0b\x0c\r";

/// systemd's `WHITESPACE`, which `strspn` passes over at a serial's start
/// and `delete_trailing_chars` takes off an attribute's end.
const WHITESPACE: &[u8] = b" \t\n\r";

/// The serial the kernel shows of the disk at `at` -- its directory under
/// `/sys/class/block`, `/sys/block` or `/sys/dev/block` -- spelled by the
/// rule that names the disk's link ([`Rule`]), and whose it is: none where
/// it shows none, or one udev names the disk by no serial for.
///
/// # Errors
///
/// A file of the serial's that cannot be read, or a page 0x80 that is not
/// one.
pub fn shown(at: &Path) -> Result<Option<Shown>, Unread> {
    let spelled_at = |path: &Path, rule: Rule| -> Result<Option<String>, Unread> {
        Ok(crate::inventory::bytes(path)?.and_then(|read| spelled(&read, rule)))
    };
    // virtio's own, the one driver that shows a disk's serial on its disk.
    if let Some(own) = spelled_at(&at.join("serial"), Rule::Attribute)? {
        return Ok(Some(Shown::Disk(own)));
    }
    let device = std::fs::canonicalize(at.join("device")).ok();
    let on_usb = device.as_deref().is_some_and(below_usb);
    // A USB disk that comes out is named by `usb_id` alone: `ata_id` is
    // asked only of one that does not (rules line 69), `scsi_id` of none
    // (line 75: `usb_id`, line 72, always sets `ID_SERIAL`). Neither is
    // asked of a disk the kernel names otherwise than a SCSI disk: a
    // virtio disk's device shows its bus's `vendor`, no answer to INQUIRY.
    if asked_as_scsi(at) && !(on_usb && comes_out(at)?) {
        if on_usb || answers_ata(at)? {
            if let Some(serial) = unit_serial(at)? {
                // `ata_id` reads the 20 bytes of IDENTIFY's serial
                // (`ata_id.c` line 466), which libata's page holds and a
                // bridge's begins with.
                if let Some(serial) = spelled(&serial[..serial.len().min(ATA_SERIAL)], Rule::Ata) {
                    return Ok(Some(Shown::Disk(serial)));
                }
            }
        } else if let Some(identifier) = scsi_identifier(at)?
            && let Some(serial) = spelled(&identifier, Rule::Scsi)
        {
            return Ok(Some(Shown::Disk(serial)));
        }
    }
    let Some(device) = device else {
        return Ok(None);
    };
    for above in device.ancestors().take(ABOVE) {
        // A USB device ends the search, with its serial or without: what
        // is above it, its hub's, is no serial of the disk's.
        if above.join("idVendor").exists() {
            let serial = spelled_at(&above.join("serial"), Rule::Usb)?;
            let comes_out = comes_out(at)?;
            return Ok(serial.map(|serial| {
                if comes_out {
                    Shown::Disk(serial)
                } else {
                    Shown::Bridge(serial)
                }
            }));
        }
        let Some(rule) = rule_of(above) else {
            continue;
        };
        if let Some(serial) = spelled_at(&above.join("serial"), rule)? {
            return Ok(Some(Shown::Disk(serial)));
        }
    }
    Ok(None)
}

/// Whether the serial [`shown`] reads of the disk at `at` names its link
/// only where its USB bridge passes ATA's IDENTIFY through: a disk behind
/// a bridge that does not come out, named by its page 0x80 as `ata_id`
/// names it -- which, where the bridge does not pass it (a UAS enclosure
/// of an `NVMe` disk), udev names by the bridge's serial alone (rules
/// lines 69 and 72), and no file of the kernel's tells which (roadmap
/// M19.70): a disk atomos may not find again by the serial it writes,
/// which a person choosing it is told.
#[must_use]
pub fn named_only_where_ata_answers(at: &Path) -> bool {
    let on_usb = std::fs::canonicalize(at.join("device")).is_ok_and(|device| below_usb(&device));
    on_usb
        && !comes_out(at).unwrap_or(true)
        && unit_serial(at).ok().flatten().is_some_and(|serial| {
            spelled(&serial[..serial.len().min(ATA_SERIAL)], Rule::Ata).is_some()
        })
}

/// The unit serial number the SCSI device of the disk at `at` answers on
/// its page 0x80, as the kernel shows the page (`vpd_pg80`): none where it
/// shows none.
///
/// # Errors
///
/// A page that cannot be read, or is no page 0x80.
fn unit_serial(at: &Path) -> Result<Option<Vec<u8>>, Unread> {
    let page_at = at.join("device/vpd_pg80");
    let Some(page) = crate::inventory::bytes(&page_at)? else {
        return Ok(None);
    };
    crate::sysfs::unit_serial(&page)
        .map(|serial| Some(serial.to_vec()))
        .ok_or_else(|| crate::inventory::malformed(&page_at, &format!("{page:?}")))
}

/// The bytes of an answer to INQUIRY `scsi_id` reads (`scsi.h`,
/// `SCSI_INQ_BUFF_LEN`): what lies beyond is not seen, what is shorter
/// is followed by noughts.
const INQUIRY: usize = 254;

/// `scsi_id`'s search of page 0x83's designators, in its order
/// (`scsi_serial.c` lines 38 to 61): each designator type, the NAA's kind
/// where it matters, and the code set -- binary `1`, ASCII `2`. The target
/// port group, first in the list, names no disk and is passed over.
const DESIGNATORS: [(u8, Option<u8>, u8); 12] = [
    (3, Some(6), 1),
    (3, Some(6), 2),
    (3, Some(5), 1),
    (3, Some(5), 2),
    (3, None, 1),
    (3, None, 2),
    (2, None, 1),
    (2, None, 2),
    (1, None, 1),
    (1, None, 2),
    (0, None, 1),
    (0, None, 2),
];

/// What `scsi_id` writes of the SCSI disk at `at` after the digit of its
/// kind, the end of its link `scsi-<digit><identifier>` (rules line 75,
/// `scsi_id.c` lines 405 to 443, `scsi_serial.c` lines 426 to 523 and 701
/// to 945), unspelled: from page 0x83 where the kernel shows it -- the
/// first designator `scsi_id` searches for, an NAA, an EUI-64 or a T10
/// identifier in hex or as written, a vendor's own after the device's
/// vendor and model; a SCSI-2 page's world-wide name in hex -- else page
/// 0x80's unit serial number after the vendor and model; none where
/// neither answers. The kernel shows a page where the device lists it
/// among those it answers (page 0), which `scsi_id` asks first too.
///
/// # Errors
///
/// A file that cannot be read, or a page 0x80 that is no page 0x80.
pub fn scsi_identifier(at: &Path) -> Result<Option<Vec<u8>>, Unread> {
    // `append_vendor_model`: both whole, the inquiry's 8 and 16 bytes, as
    // the kernel shows them (`%.8s`, `%.16s`), else no name of the two.
    let field = |name: &str, length: usize| -> Result<Option<Vec<u8>>, Unread> {
        Ok(crate::inventory::bytes(&at.join("device").join(name))?
            .map(|mut read| {
                if read.last() == Some(&b'\n') {
                    read.pop();
                }
                read
            })
            .filter(|read| read.len() == length))
    };
    let vendor_model = match (field("vendor", 8)?, field("model", 16)?) {
        (Some(vendor), Some(model)) => Some([vendor, model].concat()),
        _ => None,
    };
    if let Some(page) = crate::inventory::bytes(&at.join("device/vpd_pg83"))?
        && let Some(identifier) = page_83(&page, vendor_model.as_deref())
    {
        return Ok(Some(identifier));
    }
    Ok(unit_serial(at)?
        .and_then(|serial| vendor_model.map(|vendor_model| [vendor_model, serial].concat())))
}

/// `do_scsi_page83_inquiry`'s identifier of `page`, after the digit of its
/// kind, the device's `vendor_model` before a vendor's own: none where
/// `scsi_id` finds none and asks page 0x80.
fn page_83(page: &[u8], vendor_model: Option<&[u8]>) -> Option<Vec<u8>> {
    let mut buffer = [0_u8; INQUIRY];
    let seen = page.len().min(INQUIRY);
    buffer[..seen].copy_from_slice(&page[..seen]);
    if buffer[1] != 0x83 {
        return None;
    }
    // A SCSI-2 page (EMC's Symmetrix): its world-wide name in hex after
    // the header (`check_fill_0x83_prespc3`).
    if buffer[6] != 0 {
        let end = (4 + usize::from(buffer[3])).min(INQUIRY);
        return Some(hex(&buffer[4..end]));
    }
    let last = (usize::from(buffer[2]) << 8) + usize::from(buffer[3]) + 3;
    for search in DESIGNATORS {
        let mut at = 4;
        // What lies beyond the answer `scsi_id` reads is no designator.
        while at <= last && at < INQUIRY {
            if let Some(identifier) = designator(&buffer[at..], search, vendor_model) {
                return Some(identifier);
            }
            at += usize::from(buffer.get(at + 3).copied().unwrap_or(0)) + 4;
        }
    }
    None
}

/// `check_fill_0x83_id` of the designator at the start of `at`, searched
/// for as `(kind, naa, code_set)`: its identifier, or none where it is not
/// the one searched for.
fn designator(
    at: &[u8],
    (kind, naa, code_set): (u8, Option<u8>, u8),
    vendor_model: Option<&[u8]>,
) -> Option<Vec<u8>> {
    let byte = |index: usize| at.get(index).copied().unwrap_or(0);
    // Associated with the device, its kind, its NAA's kind, its code set.
    if byte(1) & 0x30 != 0
        || byte(1) & 0x0f != kind
        || naa.is_some_and(|naa| naa != byte(4) >> 4)
        || byte(0) & 0x0f != code_set
    {
        return None;
    }
    let length = usize::from(byte(3));
    let identifier: Vec<u8> = (4..4 + length).map(byte).collect();
    let identifier = if code_set == 2 {
        identifier
    } else {
        hex(&identifier)
    };
    if kind == 0 {
        Some([vendor_model?, &identifier].concat())
    } else {
        Some(identifier)
    }
}

/// `bytes` written two lowercase hex digits each, as `scsi_id` writes them.
fn hex(bytes: &[u8]) -> Vec<u8> {
    atomos_hexadecimal::encode(bytes).into_bytes()
}

/// The unit serial number of the SCSI disk at `at`, its label's, as a
/// person reads it -- page 0x80's, white space at either end taken off --
/// where the kernel shows one and it is text, no control character in it
/// -- none of a USB disk that comes out, which its USB device names --
/// as udev's `ID_SCSI_SERIAL` (`scsi_id.c` line 452): what a message to a
/// person says beside the serial a disk is named by where the two differ
/// (an NAA's, `scsi_id`'s choice).
#[must_use]
pub fn label(at: &Path) -> Option<String> {
    // A USB disk that comes out is named by its USB device's serial alone,
    // whatever page its bridge answers: no label of the disk's.
    let on_usb = std::fs::canonicalize(at.join("device")).is_ok_and(|device| below_usb(&device));
    if on_usb && comes_out(at).unwrap_or(true) {
        return None;
    }
    let serial = unit_serial(at).ok().flatten()?;
    let text = String::from_utf8(serial).ok()?;
    let text = text.trim_matches(|character: char| character.is_ascii_whitespace());
    (!text.is_empty() && !text.chars().any(char::is_control)).then(|| text.to_owned())
}

/// The rule udev names a disk's link by from the serial of the device at
/// `above`, by its class or bus: an `NVMe` controller's or subsystem's,
/// an MMC or SD card's, a Memory Stick's; none for any other device, whose
/// serial no rule of udev's reads.
fn rule_of(above: &Path) -> Option<Rule> {
    match crate::transport::class(above)?.to_str()? {
        "nvme" | "nvme-subsystem" => Some(Rule::Nvme),
        "mmc" | "memstick" => Some(Rule::Attribute),
        _ => None,
    }
}

/// The bytes of an ATA disk's serial in IDENTIFY DEVICE's answer, its words
/// 10 to 19: all `ata_id` reads.
const ATA_SERIAL: usize = 20;

/// Whether the disk at `at`, a SCSI disk on no USB device, is one udev
/// asks `ata_id` of: its vendor `ATA`, as libata answers for every disk it
/// drives (rules line 61, the attribute's padding not compared). One behind
/// a USB bridge that does not come out is asked too (line 69), which
/// [`shown`] tells by the bridge.
fn answers_ata(at: &Path) -> Result<bool, Unread> {
    Ok(crate::inventory::said(&at.join("device/vendor"))?.as_deref() == Some(b"ATA"))
}

/// The kernel names of the disks udev asks `ata_id` or `scsi_id` of, by
/// their beginning (rules lines 61, 69, 75 and 76: `sd*`, `sr*`,
/// `cciss*`).
const SCSI_NAMES: [&[u8]; 3] = [b"sd", b"sr", b"cciss"];

/// Whether the disk at `at` is one udev asks `ata_id` or `scsi_id` of: its
/// kernel's name, the last step of its directory's real path, one of
/// [`SCSI_NAMES`]. A virtio, `NVMe` or MMC disk is asked neither, and its
/// device's `vendor`, where it has one, is never read as an answer to
/// INQUIRY.
fn asked_as_scsi(at: &Path) -> bool {
    std::fs::canonicalize(at)
        .ok()
        .and_then(|real| real.file_name().map(std::ffi::OsStr::to_owned))
        .is_some_and(|name| {
            SCSI_NAMES
                .iter()
                .any(|scsi| name.as_encoded_bytes().starts_with(scsi))
        })
}

/// Whether the SCSI device at `device` is below a USB device.
fn below_usb(device: &Path) -> bool {
    device
        .ancestors()
        .take(ABOVE)
        .any(|above| above.join("idVendor").exists())
}

/// Whether the disk at `at` comes out: its `removable` says `1`.
fn comes_out(at: &Path) -> Result<bool, Unread> {
    Ok(crate::inventory::said(&at.join("removable"))?.as_deref() == Some(b"1"))
}

/// The disk's own serial the kernel shows of the disk at `at`
/// ([`shown`]), none for a bridge's: what names the disk.
///
/// # Errors
///
/// As [`shown`].
pub fn of_the_disk(at: &Path) -> Result<Option<String>, Unread> {
    Ok(match shown(at)? {
        Some(Shown::Disk(serial)) => Some(serial),
        Some(Shown::Bridge(_)) | None => None,
    })
}

/// What tells an `NVMe` namespace at `at` apart from the others of its
/// controller, whose serial they share: its NGUID, else its EUI-64, else
/// its number -- as the kernel writes the first two
/// (`drivers/nvme/host/sysfs.c`, `%pU` and `%8ph`), the EUI-64 as sixteen
/// hexadecimal digits; none for a disk that is no namespace.
///
/// # Errors
///
/// A file of the namespace's that cannot be read, or says what its driver
/// never writes.
pub fn namespace(at: &Path) -> Result<Option<String>, Unread> {
    let nguid_at = at.join("nguid");
    if let Some(nguid) = crate::inventory::bytes(&nguid_at)? {
        let said = String::from_utf8_lossy(&nguid);
        return crate::sysfs::guid(&said)
            .map(|guid| Some(guid.to_owned()))
            .ok_or_else(|| crate::inventory::malformed(&nguid_at, &said));
    }
    let eui_at = at.join("eui");
    if let Some(eui) = crate::inventory::bytes(&eui_at)? {
        let said = String::from_utf8_lossy(&eui);
        return crate::sysfs::eui64(&said)
            .map(|eui| Some(atomos_hexadecimal::encode(eui)))
            .ok_or_else(|| crate::inventory::malformed(&eui_at, &said));
    }
    Ok(crate::inventory::said(&at.join("nsid"))?
        .map(|nsid| crate::inventory::escaped(std::ffi::OsStr::from_bytes(&nsid))))
}

/// The bytes `read` -- a serial as a disk's driver gives it -- as udev
/// writes them into a disk's link by `rule` ([`Rule`]), up to the first
/// NUL, as C reads a string: none where it writes no serial -- nothing is
/// left, `usb_id` refuses the serial, or a slash of `$attr{serial}` makes
/// the link a path below `/dev/disk/by-id` or none at all; a slash that
/// only ends it, alone or before `.`, is dropped with what follows, as
/// systemd simplifies the link's path.
///
/// Each byte `udev_replace_chars` does not keep is a `_`: it keeps a letter
/// or digit of ASCII, one of `#+-.:=@_`, a `\` that begins an escape `\x`
/// with its `x`, and a character of UTF-8 beyond ASCII that systemd's
/// `utf8_encoded_valid_unichar` counts valid -- never a surrogate, a value
/// past `U+10FFFF`, `U+FDD0` to `U+FDEF`, or one ending in `FFFE` or
/// `FFFF`, each byte of which is a `_`.
#[must_use]
pub fn spelled(read: &[u8], rule: Rule) -> Option<String> {
    // An attribute as sd-device reads it, its line ends -- and the NULs
    // `strchr` finds among them -- taken off its end (`sd-device.c` line
    // 2433): before `usb_id` tests its bytes.
    let read = match rule {
        Rule::Ata | Rule::Scsi => read,
        Rule::Usb | Rule::Attribute | Rule::Nvme => {
            let end = read
                .iter()
                .rposition(|byte| !b"\n\r\0".contains(byte))
                .map_or(0, |last| last + 1);
            &read[..end]
        }
    };
    let read = read.split(|byte| *byte == 0).next().unwrap_or_default();
    let written = match rule {
        Rule::Ata => replaced(&joined(read, WHITESPACE), b""),
        // After `scsi_id`'s digit, which no white space precedes: white
        // space at the identifier's start is a `_`.
        Rule::Scsi => replaced(&joined(read, b""), b""),
        Rule::Usb => {
            if read
                .iter()
                .any(|byte| *byte < 0x20 || *byte > 0x7f || *byte == b',')
            {
                return None;
            }
            replaced(&joined(read, WHITESPACE), b"")
        }
        Rule::Attribute => {
            // The link's path below `/dev/disk/by-id`, as `mangle_devname`
            // simplifies it (`sd-device.c` line 618): an empty component or
            // `.` dropped, a `..` no link at all; a name in it only where
            // one component is left.
            let written = replaced(&joined(read, ISSPACE), b"/");
            let mut components = written.split('/');
            let name = components.next().unwrap_or_default().to_owned();
            if !components.all(|component| component.is_empty() || component == ".") {
                return None;
            }
            name
        }
        Rule::Nvme => {
            let end = read
                .iter()
                .rposition(|byte| !WHITESPACE.contains(byte))
                .map_or(0, |last| last + 1);
            replaced(&read[..end], b"")
        }
    };
    (!written.is_empty()).then_some(written)
}

/// `read` as `udev_replace_whitespace` copies it: what `leading` names
/// passed over at its start, each run of [`ISSPACE`] within it one `_`,
/// and a run at its end none.
fn joined(read: &[u8], leading: &[u8]) -> Vec<u8> {
    let start = read
        .iter()
        .position(|byte| !leading.contains(byte))
        .unwrap_or(read.len());
    let mut joined = Vec::with_capacity(read.len());
    let mut in_space = false;
    for byte in &read[start..] {
        if ISSPACE.contains(byte) {
            in_space = true;
            continue;
        }
        if in_space {
            joined.push(b'_');
            in_space = false;
        }
        joined.push(*byte);
    }
    joined
}

/// `read` as `udev_replace_chars` leaves it, `allowed` added to its
/// allow-list: each byte it does not keep a `_` ([`spelled`]).
fn replaced(read: &[u8], allowed: &[u8]) -> String {
    let mut written = String::with_capacity(read.len());
    for chunk in read.utf8_chunks() {
        let mut characters = chunk.valid().chars().peekable();
        while let Some(character) = characters.next() {
            if character == '\\' && characters.next_if_eq(&'x').is_some() {
                written.push_str("\\x");
                continue;
            }
            if character.is_ascii() {
                let byte = u8::try_from(character).unwrap_or(b'_');
                let kept = byte.is_ascii_alphanumeric()
                    || b"#+-.:=@_".contains(&byte)
                    || allowed.contains(&byte);
                written.push(if kept { character } else { '_' });
            } else if valid_to_systemd(character) {
                written.push(character);
            } else {
                written.extend(std::iter::repeat_n('_', character.len_utf8()));
            }
        }
        written.extend(std::iter::repeat_n('_', chunk.invalid().len()));
    }
    written
}

/// Whether systemd's `unichar_is_valid` counts `character` valid
/// (`src/basic/utf8.c` line 21): none of the non-characters `U+FDD0` to
/// `U+FDEF` or those ending in `FFFE` or `FFFF`, which Rust counts valid.
fn valid_to_systemd(character: char) -> bool {
    let value = u32::from(character);
    !(0xfdd0..=0xfdef).contains(&value) && value & 0xfffe != 0xfffe
}

/// Whether `text` is a serial as udev spells one ([`spelled`]) by any
/// [`Rule`]: not empty, and every character one `udev_replace_chars` keeps
/// -- what a settings file may name a disk by, and what a record's
/// identity of a disk with a serial is. Each rule's spelling is such a
/// text, and [`Rule::Ata`]'s leaves one as it is.
#[must_use]
pub fn is_spelled(text: &str) -> bool {
    spelled(text.as_bytes(), Rule::Ata).as_deref() == Some(text)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{Rule, Shown, is_spelled, label, namespace, shown, spelled};

    /// The file `path` under `at`, written with `contents`.
    fn put(at: &Path, path: &str, contents: &[u8]) {
        let path = at.join(path);
        std::fs::create_dir_all(path.parent().expect("a parent")).expect("made");
        std::fs::write(path, contents).expect("written");
    }

    /// The device at `device` under `at` made one of the class or bus
    /// `class`, as sysfs links a device to its subsystem.
    fn of_class(at: &Path, device: &Path, class: &str) {
        let named = at.join("class").join(class);
        std::fs::create_dir_all(&named).expect("made");
        std::fs::create_dir_all(device).expect("made");
        std::os::unix::fs::symlink(&named, device.join("subsystem")).expect("a link");
    }

    /// The serials of [`a_serial_is_spelled_as_udev_writes_it_by_each_rule`]
    /// and their spellings, by [`Rule::ALL`] in turn.
    const SPELLINGS: [(&[u8], [Option<&str>; 5]); 20] = [
        // read: Nvme, Attribute, Ata, Usb, Scsi.
        (b"hogehoge", [Some("hogehoge"); 5]),
        (
            b"hoge  hoge",
            [
                Some("hoge__hoge"),
                Some("hoge_hoge"),
                Some("hoge_hoge"),
                Some("hoge_hoge"),
                Some("hoge_hoge"),
            ],
        ),
        (
            b"  hoge  hoge  ",
            [
                Some("__hoge__hoge"),
                Some("hoge_hoge"),
                Some("hoge_hoge"),
                Some("hoge_hoge"),
                Some("_hoge_hoge"),
            ],
        ),
        (b"     ", [None, None, None, None, None]),
        (b"hoge ", [Some("hoge"); 5]),
        (
            b"WD-WCC4 E1",
            [
                Some("WD-WCC4_E1"),
                Some("WD-WCC4_E1"),
                Some("WD-WCC4_E1"),
                Some("WD-WCC4_E1"),
                Some("WD-WCC4_E1"),
            ],
        ),
        (
            b"   S5GXNJ0XA07678R     \n",
            [
                Some("___S5GXNJ0XA07678R"),
                Some("S5GXNJ0XA07678R"),
                Some("S5GXNJ0XA07678R"),
                Some("S5GXNJ0XA07678R"),
                Some("_S5GXNJ0XA07678R"),
            ],
        ),
        // A tab: within, `usb_id` refuses it.
        (
            b"SP\tN4",
            [
                Some("SP_N4"),
                Some("SP_N4"),
                Some("SP_N4"),
                None,
                Some("SP_N4"),
            ],
        ),
        // `\v` at the start: `strspn` passes over " \t\n\r" alone.
        (
            b"\x0bA",
            [Some("_A"), Some("A"), Some("_A"), None, Some("_A")],
        ),
        (
            b"\x0c \tA \x0b",
            [Some("___A__"), Some("A"), Some("_A"), None, Some("_A")],
        ),
        // A slash: within, `$attr{serial}` nests the link; at the end,
        // alone or before `.`, systemd's simplified path drops it; `..`
        // is no link.
        (
            b"a/b",
            [Some("a_b"), None, Some("a_b"), Some("a_b"), Some("a_b")],
        ),
        (
            b"a/./",
            [
                Some("a_._"),
                Some("a"),
                Some("a_._"),
                Some("a_._"),
                Some("a_._"),
            ],
        ),
        (
            b"a/..",
            [Some("a_.."), None, Some("a_.."), Some("a_.."), Some("a_..")],
        ),
        // What else no device's name holds; `$%?,`, which the attribute
        // keeps and the link's name does not; a comma `usb_id` refuses.
        (
            b"a*c\x07d$%?,",
            [
                Some("a_c_d____"),
                Some("a_c_d____"),
                Some("a_c_d____"),
                None,
                Some("a_c_d____"),
            ],
        ),
        (b"#+-.:=@_", [Some("#+-.:=@_"); 5]),
        (b"a\\x41\\b", [Some("a\\x41_b"); 5]),
        // Beyond ASCII: UTF-8 kept, but where `usb_id` refuses it; a
        // byte of none one `_` each, and each byte of a non-character.
        (
            "Gr\u{fc}\u{df}e \u{fffd}".as_bytes(),
            [
                Some("Gr\u{fc}\u{df}e_\u{fffd}"),
                Some("Gr\u{fc}\u{df}e_\u{fffd}"),
                Some("Gr\u{fc}\u{df}e_\u{fffd}"),
                None,
                Some("Gr\u{fc}\u{df}e_\u{fffd}"),
            ],
        ),
        (
            b"A\xff\xfeB\xe2\x82",
            [
                Some("A__B__"),
                Some("A__B__"),
                Some("A__B__"),
                None,
                Some("A__B__"),
            ],
        ),
        (
            "A\u{fffe}\u{fdd0}\u{1ffff}".as_bytes(),
            [
                Some("A__________"),
                Some("A__________"),
                Some("A__________"),
                None,
                Some("A__________"),
            ],
        ),
        // Empty, and the C string's end.
        (b"AB\0CD", [Some("AB"); 5]),
    ];

    /// Verifies: M19.67. Technique: partition. Oracle: specification.
    #[test]
    fn a_rule_is_said_by_the_disks_udev_names_by_it() {
        // Each rule, as a refusal names it to a person: by the disks whose
        // links it names (docs/modules/storage.md, "Which disk"), in the
        // order of udev's rules.
        let said: Vec<String> = Rule::ALL.iter().map(ToString::to_string).collect();
        assert_eq!(
            said,
            ["NVMe", "virtio/MMC/Memory Stick", "SATA", "USB", "SAS/SCSI"]
        );
    }

    /// Verifies: M19.67, REQ-STORAGE-348. Technique: partition, boundary. Oracle: reference (systemd 257.13's source; test-udev-util.c's cases).
    #[test]
    fn a_serial_is_spelled_as_udev_writes_it_by_each_rule() {
        // Partition over what a serial holds, each class on every rule: a
        // space inside, two, leading and trailing spaces, a tab, a slash,
        // a character beyond ASCII and a byte of no UTF-8, `\v` at the
        // start, a non-character systemd refuses, an empty serial, a
        // comma; and systemd's own cases of `udev_replace_whitespace`
        // (src/test/test-udev-util.c) on `ata_id`'s rule. Oracle: systemd
        // 257.13 (the Debian archive's `systemd_257.13.orig.tar.gz`,
        // SHA-256 1eb7d5f9ff8a426f...), each rule's lines as its doc
        // names them.
        for (read, written) in SPELLINGS {
            for (rule, written) in Rule::ALL.into_iter().zip(written) {
                assert_eq!(
                    spelled(read, rule).as_deref(),
                    written,
                    "{read:?} by {rule:?}"
                );
            }
        }
        for rule in Rule::ALL {
            assert_eq!(spelled(b"", rule), None, "{rule:?}");
        }
        // A byte of 0x7f passes `usb_id`'s test and is no device's name.
        assert_eq!(spelled(b"A\x7fB", Rule::Usb).as_deref(), Some("A_B"));
        assert!(is_spelled("S5GXNJ0XA07678R") && is_spelled("Gr\u{fc}\u{df}e_\u{fffd}"));
        assert!(is_spelled("__hoge__hoge") && is_spelled("a\\x41_b"));
        for unspelled in ["", "a b", "a/b", "[vda]", " S1", "a\\b", "\u{fffe}"] {
            assert!(!is_spelled(unspelled), "{unspelled:?}");
        }
    }

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: M19.67, REQ-STORAGE-348. Technique: property. Oracle: invariant.
        #[test]
        fn what_any_rule_spells_is_a_spelled_serial_and_spelled_again_the_same(
            read in atomos_testkit_machines::disks::a_serial(),
        ) {
            // Whatever bytes a disk answers with, each rule's spelling is
            // what a record and a settings file write (`is_spelled`), which
            // `ata_id`'s rule leaves as it is -- so one test of a settings
            // file's serial admits what every rule writes.
            for rule in Rule::ALL {
                if let Some(written) = spelled(&read, rule) {
                    proptest::prop_assert!(
                        is_spelled(&written),
                        "{:?} by {:?}: {:?}", read, rule, written
                    );
                    proptest::prop_assert_eq!(
                        spelled(written.as_bytes(), rule),
                        Some(written.clone())
                    );
                }
            }
        }
    }

    /// Verifies: M19.67, REQ-STORAGE-348. Technique: partition. Oracle: specification.
    #[test]
    fn a_disk_s_serial_is_the_kernel_s_nearest_one_by_the_rule_that_names_its_link() {
        // Partition over where the kernel shows a disk's serial and the
        // rule udev names its link by: its own (virtio, `$attr{serial}`),
        // its SCSI device's unit serial number page (SATA by `ata_id`, any
        // other by `scsi_id`), its controller's (`NVMe`, under
        // `string_escape=replace`), a device above it no rule reads, none
        // -- blank, nothing above it -- and nothing at all; a page that is
        // none is refused. The oracle is the kernel's sysfs layout of each
        // and the rules of systemd 257.13's 60-persistent-storage.rules.
        let disk = |serial: &str| Some(Shown::Disk(serial.to_owned()));
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        let controller = at.join("pci/nvme/nvme0");
        std::fs::create_dir_all(&controller).expect("made");
        let sys = at.join("sda");
        std::fs::create_dir_all(&sys).expect("made");
        assert_eq!(shown(&sys).expect("read"), None, "nothing shown");
        std::os::unix::fs::symlink(&controller, sys.join("device")).expect("a link");
        assert_eq!(shown(&sys).expect("read"), None, "nothing above it");
        // A serial above it of a device no rule of udev's reads.
        put(at, "pci/nvme/nvme0/serial", b"S5GX NJ0XA07678R     \n");
        put(at, "pci/serial", b"S0\n");
        assert_eq!(shown(&sys).expect("read"), None, "no rule reads it");
        // An `NVMe` controller's, each white space within a `_`.
        of_class(at, &controller, "nvme");
        assert_eq!(shown(&sys).expect("read"), disk("S5GX_NJ0XA07678R"));
        // The unit serial number its SCSI device answers before what is
        // above it -- by `ata_id`'s rule where its vendor is `ATA`, as
        // libata answers, else `scsi_id`'s after the vendor and model --
        // and a page that holds blanks alone is no serial.
        for (page, vendor, serial) in [
            (
                &b"\x00\x80\x00\x14\x0b   1904E1E50870    "[..],
                &b"ATA     \n"[..],
                "_1904E1E50870",
            ),
            (
                b"\x00\x80\x00\x14\x0b   1904E1E50870    ",
                b"SEAGATE \n",
                "SEAGATE_ST4000NM0035_1904E1E50870",
            ),
            (b"\x00\x80\x00\x02  ", b"ATA     \n", "S5GX_NJ0XA07678R"),
        ] {
            put(at, "pci/nvme/nvme0/vpd_pg80", page);
            put(at, "pci/nvme/nvme0/vendor", vendor);
            put(at, "pci/nvme/nvme0/model", b"ST4000NM0035    \n");
            assert_eq!(shown(&sys).expect("read"), disk(serial), "{page:?}");
        }
        // A page that is none is refused, naming it.
        put(at, "pci/nvme/nvme0/vpd_pg80", b"\x00\x83\x00\x02S1");
        let refused = shown(&sys).expect_err("no page 0x80");
        assert!(refused.path().ends_with("vpd_pg80"), "{refused:?}");
        std::fs::remove_file(controller.join("vpd_pg80")).expect("removed");
        // Its own before anything else, by `$attr{serial}`, and a blank
        // one, or one whose slash nests its link, is none.
        std::fs::write(sys.join("serial"), b"AB\xffC  D\n").expect("written");
        assert_eq!(shown(&sys).expect("read"), disk("AB_C_D"));
        for none in [&b"   \n"[..], b"A/B"] {
            std::fs::write(sys.join("serial"), none).expect("written");
            assert_eq!(
                shown(&sys).expect("read"),
                disk("S5GX_NJ0XA07678R"),
                "{none:?}"
            );
        }
    }

    /// Verifies: M19.67, REQ-STORAGE-348. Technique: partition. Oracle: specification.
    #[test]
    fn a_card_s_and_a_namespace_head_s_serial_are_read_by_their_rules() {
        // Partition over the devices above a disk whose serial udev reads
        // besides a controller: an MMC card's, by `$attr{serial}` (rules
        // line 96), and an `NVMe` subsystem's above the namespace native
        // multipath makes (line 38). Oracle: the kernel's layouts
        // (`drivers/mmc/core/bus.c`, `drivers/nvme/host/multipath.c`) and
        // the rules.
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        for (class, device, serial, written) in [
            ("mmc", "mmc0/mmc0:0001", &b"0x0123abcd\n"[..], "0x0123abcd"),
            ("nvme-subsystem", "nvme-subsys0", b"S1  2\n", "S1__2"),
        ] {
            let card = at.join(device);
            of_class(at, &card, class);
            put(&card, "serial", serial);
            let sys = at.join(format!("{class}-disk"));
            std::fs::create_dir_all(&sys).expect("made");
            std::os::unix::fs::symlink(&card, sys.join("device")).expect("a link");
            assert_eq!(
                shown(&sys).expect("read"),
                Some(Shown::Disk(written.to_owned())),
                "{class}"
            );
        }
    }

    /// Verifies: M19.67, REQ-STORAGE-348. Technique: partition. Oracle: specification.
    #[test]
    fn a_usb_disk_s_serial_is_its_usb_device_s_and_never_its_hub_s() {
        // Partition over a disk on USB: its USB device without a serial --
        // the root hub above it shows its host controller's bus name as
        // `serial`, which is none of the disk's -- with one, the disk's
        // own where the disk comes out (a stick, `usb_id`), its bridge's
        // where it does not (an enclosure, whose disk udev asks itself),
        // one `usb_id` refuses, and a unit serial number its bridge
        // answers, by `ata_id`'s rule where it does not come out. The
        // oracle is udev's 60-persistent-storage.rules (systemd 257.13)
        // and the kernel's USB layout.
        let directory = tempfile::tempdir().expect("a directory");
        let hub = directory.path().join("usb1");
        let stick = hub.join("1-2");
        let scsi = stick.join("1-2:1.0/host0/target0:0:0/0:0:0:0");
        std::fs::create_dir_all(&scsi).expect("made");
        for device in [&hub, &stick] {
            std::fs::write(device.join("idVendor"), "0781\n").expect("written");
        }
        std::fs::write(hub.join("serial"), "0000:00:14.0\n").expect("written");
        let sys = directory.path().join("sda");
        std::fs::create_dir_all(&sys).expect("made");
        std::os::unix::fs::symlink(&scsi, sys.join("device")).expect("a link");
        assert_eq!(shown(&sys).expect("read"), None, "the hub's is no disk's");
        std::fs::write(stick.join("serial"), "4C53 0001\n").expect("written");
        assert_eq!(
            shown(&sys).expect("read"),
            Some(Shown::Bridge("4C53_0001".to_owned())),
            "a disk that does not come out: its bridge's"
        );
        assert_eq!(super::of_the_disk(&sys).expect("read"), None);
        std::fs::write(sys.join("removable"), "1\n").expect("written");
        assert_eq!(
            shown(&sys).expect("read"),
            Some(Shown::Disk("4C53_0001".to_owned())),
            "a disk that comes out: its own"
        );
        std::fs::write(stick.join("serial"), "4C53\u{e9}0001\n").expect("written");
        assert_eq!(shown(&sys).expect("read"), None, "usb_id refuses it");
        // A page its bridge answers: `ata_id`'s rule behind a bridge, where
        // the disk does not come out.
        std::fs::write(scsi.join("vpd_pg80"), b"\x00\x80\x00\x03\x0bS9").expect("written");
        std::fs::write(sys.join("removable"), "0\n").expect("written");
        assert_eq!(
            shown(&sys).expect("read"),
            Some(Shown::Disk("_S9".to_owned()))
        );
        // A longer page: IDENTIFY's 20 bytes, all `ata_id` reads.
        std::fs::write(
            scsi.join("vpd_pg80"),
            b"\x00\x80\x00\x16ABCDEFGHIJKLMNOPQRSTUV",
        )
        .expect("written");
        assert_eq!(
            shown(&sys).expect("read"),
            Some(Shown::Disk("ABCDEFGHIJKLMNOPQRST".to_owned()))
        );
        // Named so only where the bridge passes IDENTIFY through (roadmap
        // M19.70), its label the page's.
        assert!(super::named_only_where_ata_answers(&sys));
        assert_eq!(label(&sys).as_deref(), Some("ABCDEFGHIJKLMNOPQRSTUV"));
        // One that comes out is named by `usb_id` alone, which refuses its
        // serial: no page read, no serial.
        std::fs::write(sys.join("removable"), "1\n").expect("written");
        assert_eq!(shown(&sys).expect("read"), None, "usb_id alone names it");
        assert!(!super::named_only_where_ata_answers(&sys));
        assert_eq!(label(&sys), None, "its USB device names it");
        std::fs::write(stick.join("serial"), "4C53 0002\n").expect("written");
        assert_eq!(
            shown(&sys).expect("read"),
            Some(Shown::Disk("4C53_0002".to_owned())),
            "its USB device's, never the page's"
        );
    }

    /// Verifies: M19.67, REQ-STORAGE-348. Technique: partition over the
    /// kernel's name of a disk without a serial of its own: a SCSI disk's
    /// (`sd`, `sr`, `cciss`), reached by its name or by its numbers' link,
    /// and a virtio, an `NVMe` and an MMC disk's. Oracle: specification
    /// (systemd 257.13's 60-persistent-storage.rules, lines 61, 75 and 76:
    /// `ata_id` and `scsi_id` are asked of `sd*`, `sr*` and `cciss*`
    /// alone).
    ///
    /// The device of a disk udev asks neither is never read as a SCSI
    /// device's: a virtio disk's `vendor` is its bus's, no answer to
    /// INQUIRY -- here one that would read as libata's, with a page 0x80
    /// beside it, names no disk that is no SCSI disk.
    #[test]
    fn only_a_disk_the_kernel_names_a_scsi_disk_is_asked_as_one() {
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        let device = at.join("devices/answering");
        put(&device, "vendor", b"ATA     \n");
        put(&device, "vpd_pg80", b"\x00\x80\x00\x14     WD-WCC6Y0000001");
        for (name, named) in [
            ("sda", true),
            ("sr0", true),
            ("cciss!c0d0", true),
            ("vda", false),
            ("nvme0n1", false),
            ("mmcblk0", false),
        ] {
            let sys = at.join("block").join(name);
            std::fs::create_dir_all(&sys).expect("made");
            std::os::unix::fs::symlink(&device, sys.join("device")).expect("a link");
            let read = shown(&sys).expect("read");
            assert_eq!(read.is_some(), named, "{name}: {read:?}");
            // The same disk reached by its numbers, as /sys/dev/block
            // links it.
            let numbers = at.join(format!("{name}-numbers"));
            std::os::unix::fs::symlink(&sys, &numbers).expect("a link");
            assert_eq!(shown(&numbers).expect("read"), read, "{name}");
        }
    }

    /// Verifies: M19.67, REQ-STORAGE-348. Technique: partition, boundary. Oracle: reference (systemd 257.13's own SCSI identifier program, its source).
    #[test]
    fn a_scsi_disk_is_named_as_scsi_id_names_it_by_page_0x83_before_page_0x80() {
        // Partition over what a SCSI disk answers, in `scsi_id`'s order of
        // designators (`scsi_serial.c` lines 38 to 61, 426 to 523, 613 to
        // 630, 701 to 945): no page; page 0x80 alone, after the vendor and
        // model; a vendor's own designator of page 0x83, after them; an
        // NAA before it; a designator of the target port passed over; an
        // EUI-64 before a T10 identifier; a SCSI-2 page; a page 0x83 that
        // is none; a vendor or model not whole, which names no vendor's
        // own and no page 0x80. Oracle: systemd 257.13's `scsi_id`,
        // `ID_SERIAL` after the digit of its kind.
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        let scsi = at.join("host0/target0:0:0/0:0:0:0");
        std::fs::create_dir_all(&scsi).expect("made");
        let sys = at.join("sda");
        std::fs::create_dir_all(&sys).expect("made");
        std::os::unix::fs::symlink(&scsi, sys.join("device")).expect("a link");
        put(&scsi, "vendor", b"QEMU    \n");
        put(&scsi, "model", b"QEMU HARDDISK   \n");
        let named = |sys: &Path| match shown(sys).expect("read") {
            Some(Shown::Disk(serial)) => Some(serial),
            other => panic!("{other:?}"),
        };
        assert_eq!(shown(&sys).expect("read"), None, "no page");
        put(&scsi, "vpd_pg80", b"\x00\x80\x00\x05  SP1");
        assert_eq!(named(&sys).as_deref(), Some("QEMU_QEMU_HARDDISK_SP1"));
        assert_eq!(label(&sys).as_deref(), Some("SP1"));
        // A page 0x83 that is none: page 0x80's.
        put(&scsi, "vpd_pg83", b"\x00\x80\x00\x00");
        assert_eq!(named(&sys).as_deref(), Some("QEMU_QEMU_HARDDISK_SP1"));
        let vendors_own = b"\x02\x00\x00\x03SP2";
        let naa = b"\x01\x03\x00\x08\x50\x00\xc5\x00\x15\xea\x71\xac";
        let port_naa = b"\x01\x13\x00\x08\x50\x00\xc5\x00\x15\xea\x71\xad";
        let eui = b"\x01\x02\x00\x08\x00\x25\x38\x5b\x21\x40\x12\x35";
        let t10 = b"\x02\x01\x00\x0cATA     S7X1";
        let page = |designators: &[&[u8]]| {
            let body = designators.concat();
            let length = u8::try_from(body.len()).expect("short");
            [&[0, 0x83, 0, length][..], &body].concat()
        };
        for (designators, serial) in [
            (&[&vendors_own[..]][..], "QEMU_QEMU_HARDDISK_SP2"),
            (&[&vendors_own[..], &naa[..]], "5000c50015ea71ac"),
            (&[&port_naa[..], &vendors_own[..]], "QEMU_QEMU_HARDDISK_SP2"),
            (&[&t10[..], &eui[..]], "0025385b21401235"),
            (&[&t10[..], &vendors_own[..]], "ATA_S7X1"),
        ] {
            put(&scsi, "vpd_pg83", &page(designators));
            assert_eq!(named(&sys).as_deref(), Some(serial), "{designators:?}");
        }
        // The serial the disk is named by differs from its label's.
        assert_eq!(label(&sys).as_deref(), Some("SP1"));
        // A SCSI-2 page: its world-wide name in hex after the header.
        put(&scsi, "vpd_pg83", b"\x00\x83\x00\x04\x60\x06\x04\x8a");
        assert_eq!(named(&sys).as_deref(), Some("6006048a"));
        // A vendor not whole: no vendor's own, no page 0x80 -- an NAA still.
        put(&scsi, "vendor", b"QEMU\n");
        put(&scsi, "vpd_pg83", &page(&[&vendors_own[..]]));
        assert_eq!(shown(&sys).expect("read"), None);
        put(&scsi, "vpd_pg83", &page(&[&vendors_own[..], &naa[..]]));
        assert_eq!(named(&sys).as_deref(), Some("5000c50015ea71ac"));
        // A label of control characters, or none, is said by none.
        put(&scsi, "vpd_pg80", b"\x00\x80\x00\x02\x01\x02");
        assert_eq!(label(&sys), None);
        std::fs::remove_file(scsi.join("vpd_pg80")).expect("removed");
        assert_eq!(label(&sys), None);
    }

    /// Verifies: REQ-STORAGE-348. Technique: partition. Oracle: specification.
    #[test]
    fn a_namespace_is_told_by_its_nguid_its_eui_64_or_its_number() {
        // Partition over what a namespace says: an NGUID, an EUI-64 alone,
        // its number alone, nothing (no namespace), and each identifier as
        // the kernel never writes it, refused naming the file. Oracle:
        // `drivers/nvme/host/sysfs.c` (`%pU`, `%8ph`).
        let directory = tempfile::tempdir().expect("a directory");
        let at = directory.path();
        assert_eq!(namespace(at).expect("read"), None);
        put(at, "nsid", b"2\n");
        assert_eq!(namespace(at).expect("read").as_deref(), Some("2"));
        put(at, "eui", b"00 25 38 5b 21 40 12 35\n");
        assert_eq!(
            namespace(at).expect("read").as_deref(),
            Some("0025385b21401235")
        );
        put(at, "nguid", b"0025385b-2140-1234-0000-000000000001\n");
        assert_eq!(
            namespace(at).expect("read").as_deref(),
            Some("0025385b-2140-1234-0000-000000000001")
        );
        for (file, contents) in [("nguid", &b"0025385b\n"[..]), ("eui", b"00 25\n")] {
            let directory = tempfile::tempdir().expect("a directory");
            put(directory.path(), file, contents);
            let refused = namespace(directory.path()).expect_err("refused");
            assert!(refused.path().ends_with(file), "{refused:?}");
        }
    }
}
