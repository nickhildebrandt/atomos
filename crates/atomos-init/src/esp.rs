// SPDX-License-Identifier: Apache-2.0

//! The machine's ID, kept on the ESP it booted from (Q-130): everything PID 1
//! decides about it, without a syscall.
//!
//! The firmware loaded the UKI from a partition, and systemd-stub names it in
//! an EFI variable, `LoaderDevicePartUUID`, by the partition's GUID in the
//! GPT. There is no udev in the initramfs to say which disk that is, so PID 1
//! loads the drivers for whatever stores data on this machine -- the image's
//! own, matched by the aliases its kernel's modules declare -- reads each
//! disk's GPT itself, and finds the partition. The ID lives there in a file of
//! its own: read at every boot, made where there is none.
//!
//! The ID is no secret -- it is in the journal's own file names -- so a FAT
//! file costs nothing, and it is open on a machine whose pool is encrypted.

/// The variable systemd-stub sets, as efivarfs names it: the GUID of the
/// partition the UKI was loaded from, under systemd's vendor GUID.
pub const LOADER_DEVICE_PART_UUID: &str =
    "LoaderDevicePartUUID-4a67b082-0a4c-41cf-b6c7-440b29bb8c4f";

/// Where efivarfs is mounted.
pub const EFIVARS: &str = "/sys/firmware/efi/efivars";

/// Where the ESP is mounted while the ID is read or written.
pub const MOUNTED_AT: &str = "/mnt/esp";

/// Where the running machine finds the ESP it booted from, mounted again
/// once the ID is kept: root's alone, nothing on it to execute. What the
/// machine keeps of itself before a pool is imported is there, beside the
/// ID -- the GUID of each pool it created, `atomos-pools`' record (Q-370) --
/// and the UKIs an update writes and `systemd-bless-boot` marks good, at the
/// path the Boot Loader Specification names for the ESP (decision 0061).
pub const RUNNING_AT: &str = "/efi";

/// Where an image that creates pools carries `atomos-pools`, under its
/// root.
pub const POOLS_PROGRAM: &str = "usr/lib/atomos/atomos-pools";

/// The options the running machine's ESP is mounted with: its files root's
/// alone.
pub const RUNNING_OPTIONS: &str = "umask=0077";

/// Where on the ESP the ID is kept: beside the boot loader's directory, under
/// one of atomos's own, which the installer writes the same file to -- an
/// eight-and-three name, as atomos's own FAT writer writes only those
/// (Q-130, V4).
pub const ID_FILE: &str = "EFI/atomos/machine.id";

/// Where it was kept before: a machine whose ID is there keeps it, moved to
/// [`ID_FILE`] the first time it boots after.
pub const EARLIER_ID_FILE: &str = "EFI/atomos/machine-id";

/// The drivers that read the ESP once its disk is there: FAT, its long names,
/// and the two character sets Debian's kernel mounts it with by default.
pub const FAT_MODULES: &[&str] = &["nls_cp437", "nls_ascii", "fat", "vfat"];

/// The driver that shows EFI variables as files, which Debian builds as a
/// module.
pub const EFIVARS_MODULE: &str = "efivarfs";

/// The partition GUID the variable holds, in the order a GPT stores it; or
/// nothing for a variable that is not one.
///
/// efivarfs gives the variable's four attribute bytes first, then its value:
/// the GUID as text, in UTF-16, ended by a nought.
#[must_use]
pub fn partition_guid(variable: &[u8]) -> Option<[u8; 16]> {
    let value = variable.get(4..)?;
    let units: Vec<u16> = value
        .as_chunks::<2>()
        .0
        .iter()
        .map(|pair| u16::from_le_bytes(*pair))
        .take_while(|unit| *unit != 0)
        .collect();
    guid(&String::from_utf16(&units).ok()?)
}

/// A GUID written as text, `C12A7328-F81F-11D2-BA4B-00A0C93EC93B` in either
/// case, in the order a GPT stores it: the first three groups little-endian,
/// the last two as written.
#[must_use]
pub fn guid(text: &str) -> Option<[u8; 16]> {
    let groups: Vec<&str> = text.trim().split('-').collect();
    let [time_low, time_mid, time_high, sequence, node] = groups[..] else {
        return None;
    };
    let lengths = [time_low, time_mid, time_high, sequence, node].map(str::len);
    if lengths != [8, 4, 4, 4, 12] {
        return None;
    }
    let mut out = [0u8; 16];
    out[..4].copy_from_slice(&u32::from_str_radix(time_low, 16).ok()?.to_le_bytes());
    out[4..6].copy_from_slice(&u16::from_str_radix(time_mid, 16).ok()?.to_le_bytes());
    out[6..8].copy_from_slice(&u16::from_str_radix(time_high, 16).ok()?.to_le_bytes());
    let tail = format!("{sequence}{node}");
    for (index, byte) in out[8..].iter_mut().enumerate() {
        *byte = u8::from_str_radix(tail.get(index * 2..index * 2 + 2)?, 16).ok()?;
    }
    Some(out)
}

/// Where a GPT's partition entries are, as its header says.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entries {
    /// The first byte of the first entry, on the disk.
    pub at: u64,
    /// How many there are.
    pub count: u32,
    /// How long each is.
    pub size: u32,
}

impl Entries {
    /// How many bytes they take together.
    #[must_use]
    pub fn length(self) -> u64 {
        u64::from(self.count) * u64::from(self.size)
    }
}

/// The entries' place, from the GPT header -- the second block of the disk,
/// `block` bytes long -- or nothing for a disk without a GPT, or a header no
/// GPT has.
#[must_use]
pub fn entries(header: &[u8], block: u64) -> Option<Entries> {
    if header.get(..8)? != b"EFI PART" {
        return None;
    }
    let lba = u64::from_le_bytes(header.get(72..80)?.try_into().ok()?);
    let count = u32::from_le_bytes(header.get(80..84)?.try_into().ok()?);
    let size = u32::from_le_bytes(header.get(84..88)?.try_into().ok()?);
    // 128 bytes times a power of two, and a table of the size anything
    // writes: what is past that is a header to refuse, not to allocate for.
    if size < 128 || !size.is_power_of_two() || size > 4096 || count == 0 || count > 1024 {
        return None;
    }
    Some(Entries {
        at: lba.checked_mul(block)?,
        count,
        size,
    })
}

/// The number of the partition whose unique GUID is `wanted`, counted from
/// one as the kernel counts them, among `entries` of `size` bytes each.
#[must_use]
pub fn partition_number(entries: &[u8], size: u32, wanted: [u8; 16]) -> Option<u32> {
    let size = usize::try_from(size).ok()?;
    entries
        .chunks_exact(size)
        .position(|entry| entry.get(16..32) == Some(&wanted[..]))
        .and_then(|index| u32::try_from(index + 1).ok())
}

/// A machine ID as `machine-id(5)` writes one -- 32 lowercase hexadecimal
/// characters and a newline -- read out of what the ESP holds, or nothing for
/// a file that is not one. All noughts is not an ID.
#[must_use]
pub fn machine_id(content: &[u8]) -> Option<String> {
    let text = std::str::from_utf8(content).ok()?;
    let id = text.strip_suffix('\n').unwrap_or(text);
    let valid = id.len() == 32
        && id
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
        && id.bytes().any(|byte| byte != b'0');
    valid.then(|| id.to_owned())
}

/// A new machine ID out of sixteen random bytes, as systemd makes one: a
/// version 4, variant 1 UUID, written without its dashes.
#[must_use]
pub fn fresh_machine_id(mut random: [u8; 16]) -> String {
    random[6] = (random[6] & 0x0F) | 0x40;
    random[8] = (random[8] & 0x3F) | 0x80;
    // In lower case, as `machine-id(5)` writes one.
    hex::encode(random)
}

/// Whether a device, by its modalias, is one the ESP can be behind: what
/// stores data, and what such a thing hangs off.
///
/// By class rather than by driver, so that a controller nobody listed is
/// still found: on PCI a mass-storage controller (class `01`), a USB
/// controller (`0c03`) and an SD host (`0805`); a virtio block or SCSI
/// device; a USB interface of the mass-storage class (`08`); a SCSI disk; an
/// MMC card. Nothing else is loaded before the root is entered -- a graphics
/// card's driver wants firmware the initramfs does not have.
#[must_use]
pub fn holds_storage(modalias: &str) -> bool {
    if let Some(pci) = modalias.strip_prefix("pci:") {
        let class = pci.find("bc").and_then(|at| pci.get(at + 2..at + 4));
        let subclass = pci.find("sc").and_then(|at| pci.get(at + 2..at + 4));
        return match (class, subclass) {
            (Some("01"), _) => true,
            (Some(class), Some(subclass)) => {
                matches!((class, subclass), ("0C" | "0c", "03") | ("08", "05"))
            }
            _ => false,
        };
    }
    if let Some(virtio) = modalias.strip_prefix("virtio:d") {
        return matches!(virtio.get(..8), Some("00000002" | "00000008"));
    }
    if let Some(usb) = modalias.strip_prefix("usb:") {
        return usb
            .find("ic")
            .and_then(|at| usb.get(at + 2..at + 4))
            .is_some_and(|class| class == "08");
    }
    modalias == "scsi:t-0x00" || modalias.starts_with("mmc:block")
}

/// The aliases a kernel's modules declare, out of `modules.alias`: each a
/// pattern a modalias is matched against, and the module it names.
#[must_use]
pub fn aliases(text: &str) -> Vec<(String, String)> {
    text.lines()
        .filter_map(|line| {
            let mut words = line.split_whitespace();
            (words.next()? == "alias").then_some(())?;
            Some((words.next()?.to_owned(), words.next()?.to_owned()))
        })
        .collect()
}

/// Whether `text` matches a pattern of `modules.alias`: `*` any run of
/// characters, `?` any one, `[...]` one of a set or range, `[!...]` one not in
/// it, and everything else itself.
#[must_use]
pub fn matches(pattern: &str, text: &str) -> bool {
    let (pattern, text): (Vec<char>, Vec<char>) =
        (pattern.chars().collect(), text.chars().collect());
    // The classic two-pointer match, with the last star to go back to: no
    // recursion, so a pattern of many stars costs nothing extra.
    let (mut p, mut t) = (0, 0);
    let mut star: Option<(usize, usize)> = None;
    while t < text.len() {
        match pattern.get(p) {
            Some('*') => {
                star = Some((p, t));
                p += 1;
            }
            Some('?') => {
                p += 1;
                t += 1;
            }
            Some('[') => match set(&pattern[p..], text[t]) {
                Some((true, length)) => {
                    p += length;
                    t += 1;
                }
                _ => match star {
                    Some((at, from)) => {
                        p = at + 1;
                        t = from + 1;
                        star = Some((at, from + 1));
                    }
                    None => return false,
                },
            },
            Some(&literal) if literal == text[t] => {
                p += 1;
                t += 1;
            }
            _ => match star {
                Some((at, from)) => {
                    p = at + 1;
                    t = from + 1;
                    star = Some((at, from + 1));
                }
                None => return false,
            },
        }
    }
    pattern[p..].iter().all(|character| *character == '*')
}

/// A bracketed set at the start of `pattern`: whether `character` is in it,
/// and how long the set is; nothing for a set that never closes.
fn set(pattern: &[char], character: char) -> Option<(bool, usize)> {
    let mut index = 1;
    let negated = matches!(pattern.get(index), Some('!' | '^'));
    if negated {
        index += 1;
    }
    let mut found = false;
    let mut first = true;
    loop {
        let current = *pattern.get(index)?;
        if current == ']' && !first {
            return Some((found != negated, index + 1));
        }
        first = false;
        if pattern.get(index + 1) == Some(&'-')
            && pattern.get(index + 2).is_some_and(|end| *end != ']')
        {
            let end = *pattern.get(index + 2)?;
            found |= (current..=end).contains(&character);
            index += 3;
        } else {
            found |= current == character;
            index += 1;
        }
    }
}

/// The module files to load for `module`, as `modules.dep` names them --
/// relative to the kernel's module directory -- in the order they load: what
/// it depends on first, each once. Nothing for a module the file does not
/// know.
#[must_use]
pub fn load_order(dependencies: &str, module: &str) -> Option<Vec<String>> {
    let table: Vec<(String, Vec<String>)> = dependencies
        .lines()
        .filter_map(|line| {
            let (path, needs) = line.split_once(':')?;
            Some((
                path.trim().to_owned(),
                needs.split_whitespace().map(str::to_owned).collect(),
            ))
        })
        .collect();
    let wanted = name(module);
    let (path, needs) = table
        .iter()
        .find(|(path, _)| name_of_file(path) == wanted)?;
    // `modules.dep` lists every module a module needs, its needs' needs
    // among them, the deepest last: loaded from the end, each finds what it
    // needs already there.
    let mut order: Vec<String> = Vec::new();
    for need in needs.iter().rev().chain(std::iter::once(path)) {
        if !order.contains(need) {
            order.push(need.clone());
        }
    }
    Some(order)
}

/// A module's name as the kernel compares them: a dash and an underscore are
/// the same character.
fn name(module: &str) -> String {
    module.replace('-', "_")
}

/// The module a file is, by its name without its directory and its endings.
fn name_of_file(path: &str) -> String {
    let file = path.rsplit('/').next().unwrap_or(path);
    name(file.split(".ko").next().unwrap_or(file))
}

#[cfg(test)]
mod tests {
    use super::{
        Entries, aliases, entries, fresh_machine_id, guid, holds_storage, load_order, machine_id,
        matches, partition_guid, partition_number,
    };

    proptest::proptest! {
        #[test]
        fn whatever_the_firmware_or_a_disk_holds_is_read_without_a_panic(
            bytes in proptest::collection::vec(proptest::num::u8::ANY, 0..2048),
        ) {
            // A variable, a header, a table, a file: a reading ends in an
            // answer or in nothing. A panic in PID 1 is a machine that stops.
            let _ = partition_guid(&bytes);
            let _ = entries(&bytes, 512);
            let _ = partition_number(&bytes, 128, [0; 16]);
            let _ = machine_id(&bytes);
        }

        #[test]
        fn a_guid_written_as_text_reads_back_as_the_bytes_it_was_made_of(
            bytes in proptest::array::uniform16(proptest::num::u8::ANY),
            upper in proptest::bool::ANY,
        ) {
            // Written the way the specification writes one: the first three
            // groups as numbers, which a GPT stores backwards.
            let number = |range: std::ops::Range<usize>| {
                hex::encode(bytes[range].iter().rev().copied().collect::<Vec<u8>>())
            };
            let rest = hex::encode(&bytes[8..]);
            let text = format!(
                "{}-{}-{}-{}-{}",
                number(0..4),
                number(4..6),
                number(6..8),
                &rest[..4],
                &rest[4..]
            );
            let text = if upper { text.to_ascii_uppercase() } else { text };
            proptest::prop_assert_eq!(guid(&text), Some(bytes));
        }

        #[test]
        fn every_fresh_id_is_one_a_later_boot_reads_back(
            random in proptest::array::uniform16(proptest::num::u8::ANY),
        ) {
            let made = fresh_machine_id(random);
            proptest::prop_assert_eq!(machine_id(format!("{made}\n").as_bytes()), Some(made));
        }

        #[test]
        fn a_text_without_wildcards_matches_itself_and_a_star_matches_anything(
            text in "[a-zA-Z0-9:-]{0,40}",
            other in "[a-zA-Z0-9:-]{0,40}",
        ) {
            proptest::prop_assert!(matches(&text, &text));
            proptest::prop_assert!(matches("*", &text));
            let (prefix, longer) = (format!("{text}*"), format!("{text}{other}"));
            proptest::prop_assert!(matches(&prefix, &longer));
            proptest::prop_assert_eq!(matches(&text, &other), text == other);
        }
    }

    /// The ESP's type GUID, which every document writes the same way.
    const ESP: &str = "C12A7328-F81F-11D2-BA4B-00A0C93EC93B";
    const ESP_BYTES: [u8; 16] = [
        0x28, 0x73, 0x2A, 0xC1, 0x1F, 0xF8, 0xD2, 0x11, 0xBA, 0x4B, 0x00, 0xA0, 0xC9, 0x3E, 0xC9,
        0x3B,
    ];

    /// The variable as efivarfs gives it: attributes, then UTF-16 text.
    fn variable(text: &str) -> Vec<u8> {
        let mut bytes = 7u32.to_le_bytes().to_vec();
        for unit in text.encode_utf16().chain(std::iter::once(0)) {
            bytes.extend_from_slice(&unit.to_le_bytes());
        }
        bytes
    }

    #[test]
    fn a_guid_is_stored_with_its_first_three_groups_backwards() {
        assert_eq!(guid(ESP), Some(ESP_BYTES));
        assert_eq!(guid(&ESP.to_ascii_lowercase()), Some(ESP_BYTES));
        for wrong in [
            "",
            "C12A7328F81F11D2BA4B00A0C93EC93B",
            "C12A7328-F81F-11D2-BA4B-00A0C93EC93",
            "G12A7328-F81F-11D2-BA4B-00A0C93EC93B",
        ] {
            assert_eq!(guid(wrong), None, "{wrong:?}");
        }
    }

    #[test]
    fn the_variable_systemd_stub_sets_is_read_as_the_partition_s_guid() {
        assert_eq!(partition_guid(&variable(ESP)), Some(ESP_BYTES));
        assert_eq!(partition_guid(&variable("not a guid")), None);
        assert_eq!(
            partition_guid(&[7, 0, 0]),
            None,
            "shorter than its attributes"
        );
        // An odd byte at the end, or a text with no nought: what is there is
        // still read.
        let mut odd = variable(ESP);
        odd.push(0x41);
        assert_eq!(partition_guid(&odd), Some(ESP_BYTES));
    }

    /// A GPT header saying where `count` entries of `size` bytes are.
    fn header(lba: u64, count: u32, size: u32) -> Vec<u8> {
        let mut header = vec![0u8; 512];
        header[..8].copy_from_slice(b"EFI PART");
        header[72..80].copy_from_slice(&lba.to_le_bytes());
        header[80..84].copy_from_slice(&count.to_le_bytes());
        header[84..88].copy_from_slice(&size.to_le_bytes());
        header
    }

    #[test]
    fn the_entries_are_where_the_header_says_in_the_disk_s_own_blocks() {
        assert_eq!(
            entries(&header(2, 128, 128), 512),
            Some(Entries {
                at: 1024,
                count: 128,
                size: 128
            })
        );
        assert_eq!(
            entries(&header(2, 128, 128), 4096).map(|entry| entry.at),
            Some(8192)
        );
        assert_eq!(
            entries(&header(2, 128, 128), 512).map(Entries::length),
            Some(16_384)
        );
        for refused in [
            header(2, 128, 64),
            header(2, 128, 200),
            header(2, 0, 128),
            header(2, 5000, 128),
            header(u64::MAX, 128, 128),
            vec![0u8; 512],
            b"EFI PART".to_vec(),
        ] {
            assert_eq!(entries(&refused, 512), None);
        }
        // The largest table and entries that are read, and one past each.
        assert!(entries(&header(2, 1024, 4096), 512).is_some());
        assert_eq!(entries(&header(2, 1025, 128), 512), None);
        assert_eq!(entries(&header(2, 128, 8192), 512), None);
    }

    #[test]
    fn a_partition_is_found_by_its_own_guid_and_counted_from_one() {
        let mut table = vec![0u8; 4 * 128];
        table[128 + 16..128 + 32].copy_from_slice(&[9; 16]);
        table[3 * 128 + 16..3 * 128 + 32].copy_from_slice(&ESP_BYTES);
        assert_eq!(partition_number(&table, 128, ESP_BYTES), Some(4));
        assert_eq!(partition_number(&table, 128, [9; 16]), Some(2));
        assert_eq!(partition_number(&table, 128, [1; 16]), None);
        // The type GUID is the first sixteen bytes, and is not what is asked.
        let mut typed = vec![0u8; 128];
        typed[..16].copy_from_slice(&ESP_BYTES);
        assert_eq!(partition_number(&typed, 128, ESP_BYTES), None);
    }

    #[test]
    fn a_machine_id_is_thirty_two_lowercase_hex_digits_and_not_all_noughts() {
        let id = "4f2a9c1e7b3d4e5f8a6b0c1d2e3f4a5b";
        assert_eq!(
            machine_id(format!("{id}\n").as_bytes()),
            Some(id.to_owned())
        );
        assert_eq!(machine_id(id.as_bytes()), Some(id.to_owned()));
        for refused in [
            "4F2A9C1E7B3D4E5F8A6B0C1D2E3F4A5B\n",
            "4f2a9c1e7b3d4e5f8a6b0c1d2e3f4a5\n",
            "4f2a9c1e7b3d4e5f8a6b0c1d2e3f4a5bb\n",
            "00000000000000000000000000000000\n",
            "uninitialized\n",
            "",
            "4f2a9c1e-7b3d-4e5f-8a6b-0c1d2e3f\n",
        ] {
            assert_eq!(machine_id(refused.as_bytes()), None, "{refused:?}");
        }
        assert_eq!(machine_id(&[0xff; 32]), None);
    }

    #[test]
    fn a_fresh_machine_id_is_a_version_four_uuid_of_its_random_bytes() {
        let made = fresh_machine_id([0xff; 16]);
        assert_eq!(made, "ffffffffffff4fffbfffffffffffffff");
        assert_eq!(machine_id(made.as_bytes()), Some(made.clone()));
        let nought = fresh_machine_id([0; 16]);
        assert_eq!(nought, "00000000000040008000000000000000");
        assert!(machine_id(nought.as_bytes()).is_some(), "never all noughts");
    }

    #[test]
    fn what_stores_data_is_told_apart_from_what_does_not_by_its_class() {
        for storage in [
            "pci:v00001AF4d00001001sv00001AF4sd00000002bc01sc00i00",
            "pci:v0000144Dd0000A808sv0000144Dsd0000A801bc01sc08i02",
            "pci:v00008086d00002922sv00001AF4sd00001100bc01sc06i01",
            "pci:v00001B36d0000000Dsv00001AF4sd00001100bc0Csc03i30",
            "pci:v00001180d00000822sv0000103Csd00003088bc08sc05i01",
            "virtio:d00000002v00001AF4",
            "virtio:d00000008v00001AF4",
            "usb:v0781p5567d0100dc00dsc00dp00ic08isc06ip50in00",
            "scsi:t-0x00",
            "mmc:block",
        ] {
            assert!(holds_storage(storage), "{storage}");
        }
        for other in [
            "pci:v00001AF4d00001000sv00001AF4sd00000001bc02sc00i00",
            "pci:v00001234d00001111sv00001AF4sd00001100bc03sc00i00",
            "pci:v00008086d00007000sv00001AF4sd00001100bc06sc01i00",
            "virtio:d00000001v00001AF4",
            "usb:v0627p0001d0000dc00dsc00dp00ic03isc01ip02in00",
            "scsi:t-0x05",
            "acpi:PNP0303:",
            // No class at all, which no kernel writes: nothing to load for.
            "pci:v00001AF4d00001001sv00001AF4sd00000002",
        ] {
            assert!(!holds_storage(other), "{other}");
        }
    }

    #[test]
    fn the_aliases_are_read_as_patterns_and_the_module_each_names() {
        let read = aliases(
            "# Aliases extracted from modules themselves.\n\
             alias virtio:d00000002v* virtio_blk\n\
             alias pci:v*d*sv*sd*bc01sc08i02* nvme\n\
             alias symbol:nothing_we_load nothing\n\
             not an alias line\n",
        );
        assert_eq!(
            read[0],
            ("virtio:d00000002v*".to_owned(), "virtio_blk".to_owned())
        );
        assert_eq!(read[1].1, "nvme");
        assert_eq!(read.len(), 3);
    }

    #[test]
    fn a_modalias_matches_the_patterns_its_drivers_declare() {
        let nvme = "pci:v0000144Dd0000A808sv0000144Dsd0000A801bc01sc08i02";
        assert!(matches("pci:v*d*sv*sd*bc01sc08i02*", nvme));
        assert!(!matches("pci:v*d*sv*sd*bc01sc06i01*", nvme));
        assert!(matches("virtio:d00000002v*", "virtio:d00000002v00001AF4"));
        assert!(!matches("virtio:d00000002v*", "virtio:d00000001v00001AF4"));
        assert!(matches(
            "usb:v*p*d*dc*dsc*dp*ic08isc06ip50in*",
            "usb:v0781p5567d0100dc00dsc00dp00ic08isc06ip50in00"
        ));
        assert!(matches("scsi:t-0x00*", "scsi:t-0x00"));
        assert!(matches(
            "pci:v00008086d00002922sv*sd*bc*sc*i*",
            "pci:v00008086d00002922sv00001AF4sd00001100bc01sc06i01"
        ));
        // Sets, ranges, and the one character a question mark stands for.
        assert!(matches("usb:v0BC2p[2-3]*", "usb:v0BC2p2120"));
        assert!(!matches("usb:v0BC2p[2-3]*", "usb:v0BC2p5120"));
        assert!(matches("usb:v0BC2p[!2-3]*", "usb:v0BC2p5120"));
        assert!(matches("a?c", "abc"));
        assert!(!matches("a?c", "ac"));
        assert!(matches("*", ""));
        assert!(
            !matches("a[", "a["),
            "a set that never closes matches nothing"
        );
        assert!(matches("***x", "aaax"));
        assert!(!matches("x", "xy"));
        // A set of single characters, and one that fails after a star: the
        // star takes one more and the set is tried again.
        assert!(matches("usb:v0BC2p[25]*", "usb:v0BC2p5120"));
        assert!(!matches("usb:v0BC2p[25]*", "usb:v0BC2p3120"));
        assert!(matches("*[0-9]x", "ab1x"));
        assert!(!matches("*[0-9]x", "abx"));
        // The mark that negates a set is not one of its members; a dash
        // before the set closes is one, and begins no range.
        assert!(matches("[!a]", "!"));
        assert!(matches("[a-]", "-"));
    }

    #[test]
    fn a_module_loads_after_everything_it_needs_and_each_once() {
        let dependencies = "kernel/drivers/block/virtio_blk.ko.xz: kernel/drivers/virtio/virtio_ring.ko.xz kernel/drivers/virtio/virtio.ko.xz\n\
            kernel/fs/fat/vfat.ko.xz: kernel/fs/fat/fat.ko.xz\n\
            kernel/fs/fat/fat.ko.xz:\n\
            kernel/drivers/usb/storage/usb-storage.ko.xz: kernel/drivers/scsi/scsi_mod.ko.xz kernel/drivers/usb/core/usbcore.ko.xz kernel/drivers/usb/common/usb-common.ko.xz\n";
        assert_eq!(
            load_order(dependencies, "virtio_blk"),
            Some(vec![
                "kernel/drivers/virtio/virtio.ko.xz".to_owned(),
                "kernel/drivers/virtio/virtio_ring.ko.xz".to_owned(),
                "kernel/drivers/block/virtio_blk.ko.xz".to_owned(),
            ])
        );
        assert_eq!(
            load_order(dependencies, "vfat"),
            Some(vec![
                "kernel/fs/fat/fat.ko.xz".to_owned(),
                "kernel/fs/fat/vfat.ko.xz".to_owned()
            ])
        );
        assert_eq!(
            load_order(dependencies, "fat"),
            Some(vec!["kernel/fs/fat/fat.ko.xz".to_owned()])
        );
        // A dash and an underscore are one character to the kernel.
        assert_eq!(
            load_order(dependencies, "usb_storage").map(|order| order.len()),
            Some(4)
        );
        assert_eq!(load_order(dependencies, "nothing"), None);
        // A need named twice is loaded once.
        assert_eq!(
            load_order("kernel/a.ko: kernel/b.ko kernel/b.ko\n", "a"),
            Some(vec!["kernel/b.ko".to_owned(), "kernel/a.ko".to_owned()])
        );
    }
}
