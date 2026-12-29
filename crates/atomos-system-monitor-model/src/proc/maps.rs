// SPDX-License-Identifier: GPL-3.0-or-later

//! Follows `gnome-system-monitor`: `src/mem-map.c`, `src/memmaps.cpp`; ported to Rust, read
//! from `smaps` by the model's parser in place of libgtop.
//!
//! `/proc/<pid>/smaps` (`proc_pid_smaps(5)`): a process's memory maps, each
//! its range of addresses, permissions, offset, device, inode and file,
//! followed by what of it is resident, private or shared, clean or dirty --
//! upstream's Memory Maps window (`src/memmaps.cpp`), which libgtop reads
//! from the same file. `/proc/<pid>/maps` is the same lines without the
//! fields, and `smaps_rollup` one line for all the maps with their fields
//! summed: one parser reads all three.
//!
//! A map's file is whatever path a process mapped, written by the kernel
//! after the fields and some spaces; it is read to the line's end and made
//! text lossily (a path may hold any byte but a newline, which the kernel
//! writes as `\012`). A field this does not use is passed over, and so is a
//! line of the kernel's that has no number (`VmFlags:`).

use super::{Error, hexadecimal, kilobytes, leading, lines, number};

/// The file, as an error names it.
const FILE: &str = "/proc/<pid>/smaps";

/// One memory map.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Map {
    /// Its first address.
    pub start: u64,
    /// The address after its last.
    pub end: u64,
    /// Its permissions as the kernel writes them: read, write, execute and
    /// whether it is shared or private (`rw-p`).
    pub permissions: String,
    /// Where in its file it begins.
    pub offset: u64,
    /// The device of its file, `major:minor` in hexadecimal, as the kernel
    /// writes it (`fd:01`).
    pub device: String,
    /// The inode of its file; nought for none.
    pub inode: u64,
    /// Its file, or what the kernel calls it (`[heap]`, `[stack]`); empty
    /// for an anonymous map.
    pub path: String,
    /// Its pages that are private and unchanged since they were read, in
    /// bytes.
    pub private_clean: u64,
    /// Its pages that are private and changed, in bytes.
    pub private_dirty: u64,
    /// Its pages that other processes map too and that are unchanged, in
    /// bytes.
    pub shared_clean: u64,
    /// Its pages that other processes map too and that are changed, in
    /// bytes.
    pub shared_dirty: u64,
}

impl Map {
    /// Its size, in bytes.
    #[must_use]
    pub const fn size(&self) -> u64 {
        self.end.saturating_sub(self.start)
    }
}

/// The memory a process can write that is its own: the private pages it
/// changed, summed over `maps` -- upstream's Writable Memory, which libgtop
/// counts so where `smaps` is read.
#[must_use]
pub(crate) fn writable(maps: &[Map]) -> u64 {
    maps.iter()
        .map(|map| map.private_dirty)
        .fold(0, u64::saturating_add)
}

/// Reads the file.
///
/// # Errors
///
/// [`Error::Malformed`] where a map's line is not one the kernel writes, or
/// a field comes before any map.
pub fn read(written: &[u8]) -> Result<Vec<Map>, Error> {
    let malformed = |why| Error::Malformed { file: FILE, why };
    let mut maps: Vec<Map> = Vec::new();
    for line in lines(written) {
        let keyed = leading(line, 1).and_then(|(first, rest)| {
            let key = first.first()?.strip_suffix(b":")?;
            Some((key, rest))
        });
        if let Some((key, rest)) = keyed {
            let map = maps
                .last_mut()
                .ok_or_else(|| malformed("a field comes before any map"))?;
            field(map, key, rest);
        } else {
            maps.push(
                header(line).ok_or_else(|| malformed("a map's line is not its range and file"))?,
            );
        }
    }
    Ok(maps)
}

/// A field's value taken into `map`, where it is one this keeps and says
/// kibibytes.
fn field(map: &mut Map, key: &[u8], rest: &[u8]) {
    let Some(bytes) = kilobytes(rest) else {
        return;
    };
    match key {
        b"Private_Clean" => map.private_clean = bytes,
        b"Private_Dirty" => map.private_dirty = bytes,
        b"Shared_Clean" => map.shared_clean = bytes,
        b"Shared_Dirty" => map.shared_dirty = bytes,
        _ => {}
    }
}

/// A map's own line: `start-end perms offset major:minor inode   path`.
fn header(line: &[u8]) -> Option<Map> {
    let (parts, path) = leading(line, 5)?;
    let (range, permissions, offset, device, inode) =
        (parts[0], parts[1], parts[2], parts[3], parts[4]);
    let (start, end) = range.split_at(range.iter().position(|byte| *byte == b'-')?);
    let start = hexadecimal(start)?;
    let end = hexadecimal(&end[1..]).filter(|end| *end >= start)?;
    let valid_permissions = permissions.len() == 4
        && b"rwx"
            .iter()
            .zip(permissions)
            .all(|(letter, written)| written == letter || *written == b'-')
        && matches!(permissions[3], b'p' | b's');
    let (major, minor) = device.split_at(device.iter().position(|byte| *byte == b':')?);
    if !valid_permissions || hexadecimal(major).is_none() || hexadecimal(&minor[1..]).is_none() {
        return None;
    }
    Some(Map {
        start,
        end,
        permissions: String::from_utf8_lossy(permissions).into_owned(),
        offset: hexadecimal(offset)?,
        device: String::from_utf8_lossy(device).into_owned(),
        inode: number(inode)?,
        path: String::from_utf8_lossy(path).into_owned(),
        private_clean: 0,
        private_dirty: 0,
        shared_clean: 0,
        shared_dirty: 0,
    })
}

#[cfg(test)]
mod tests {
    use proptest::collection::vec;
    use proptest::prelude::{any, prop_assert_eq, proptest};

    use super::{Error, Map, read, writable};

    /// Two maps as Linux 6.12 writes them, a file's and the heap.
    const WRITTEN: &[u8] =
        b"55d4c8a00000-55d4c8a28000 r--p 00000000 fd:01 1310766                    /usr/bin/bash\n\
Size:                160 kB\n\
KernelPageSize:        4 kB\n\
Rss:                 160 kB\n\
Shared_Clean:        156 kB\n\
Shared_Dirty:          0 kB\n\
Private_Clean:         4 kB\n\
Private_Dirty:         0 kB\n\
THPeligible:    0\n\
VmFlags: rd mr mw me sd \n\
55d4c9b1e000-55d4c9c9f000 rw-p 00000000 00:00 0                          [heap]\n\
Private_Dirty:      1540 kB\n";

    #[test]
    fn each_map_is_read_with_its_fields() {
        let maps = read(WRITTEN).expect("a file");
        assert_eq!(
            maps[0],
            Map {
                start: 0x55d4_c8a0_0000,
                end: 0x55d4_c8a2_8000,
                permissions: "r--p".to_owned(),
                offset: 0,
                device: "fd:01".to_owned(),
                inode: 1_310_766,
                path: "/usr/bin/bash".to_owned(),
                private_clean: 4 * 1024,
                private_dirty: 0,
                shared_clean: 156 * 1024,
                shared_dirty: 0,
            }
        );
        assert_eq!(maps[0].size(), 0x28000);
        assert_eq!(maps[1].path, "[heap]");
        assert_eq!(maps[1].permissions, "rw-p");
        assert_eq!(writable(&maps), 1540 * 1024);
    }

    #[test]
    fn a_plain_maps_file_and_an_anonymous_map_are_read_too() {
        let maps = read(b"7f00-7f10 rw-s 0000a000 00:05 9 /dev/shm/a b (deleted)\n7f10-7f20 ---p 00000000 00:00 0 \n")
            .expect("a file");
        assert_eq!(maps[0].path, "/dev/shm/a b (deleted)");
        assert_eq!(maps[0].offset, 0xa000);
        assert_eq!(maps[0].private_dirty, 0);
        assert_eq!(maps[1].path, "");
        assert_eq!(read(b"").expect("no maps"), Vec::<Map>::new());
    }

    #[test]
    fn a_line_the_kernel_would_not_write_is_refused_with_why() {
        let header = "a map's line is not its range and file";
        for (written, why) in [
            (&b"Rss: 4 kB\n"[..], "a field comes before any map"),
            (b"zz-10 r--p 0 00:00 0\n", header),
            (b"10-zz r--p 0 00:00 0\n", header),
            (b"20-10 r--p 0 00:00 0\n", header),
            (b"1010 r--p 0 00:00 0\n", header),
            (b"10-20 r--q 0 00:00 0\n", header),
            (b"10-20 rw-pp 0 00:00 0\n", header),
            (b"10-20 a--p 0 00:00 0\n", header),
            (b"10-20 r--p x 00:00 0\n", header),
            (b"10-20 r--p 0 0000 0\n", header),
            (b"10-20 r--p 0 zz:00 0\n", header),
            (b"10-20 r--p 0 00:zz 0\n", header),
            (b"10-20 r--p 0 00:00 x\n", header),
            (b"10-20 r--p 0 00:00\n", header),
        ] {
            assert_eq!(
                read(written),
                Err(Error::Malformed {
                    file: "/proc/<pid>/smaps",
                    why
                }),
                "{}",
                String::from_utf8_lossy(written)
            );
        }
    }

    #[test]
    fn a_field_without_kibibytes_is_passed_over() {
        let maps = read(b"10-20 r--p 0 00:00 0\nPrivate_Dirty: x kB\n  Shared_Dirty: 8 kB\n")
            .expect("a file");
        assert_eq!((maps[0].private_dirty, maps[0].shared_dirty), (0, 8192));
    }

    #[test]
    fn a_field_after_a_carriage_return_is_a_field_of_its_own() {
        // Only spaces and tabs part a field from its key: a key that
        // starts with another blank is not one this keeps, and its value
        // is taken from where the key ends.
        let maps = read(b"10-20 r--p 0 00:00 0\n\rA:\n\x0cPrivate_Dirty: 4 kB\n").expect("a file");
        assert_eq!(maps.len(), 1);
        assert_eq!(maps[0].private_dirty, 0);
    }

    /// The cases the first property below draws since its class holds a
    /// tab and Unicode's white space, pinned: the tabs and spaces before a
    /// path are the kernel's blanks and taken off, a no-break space at
    /// either end of it is the path's own and kept, as is a trailing tab.
    /// Technique: equivalence partition (the kernel's blanks and a path's
    /// own white space). Oracle: specification -- the reader takes off the
    /// blanks before the path, a space and a tab, and nothing else.
    #[test]
    fn a_path_keeps_its_own_white_space_and_loses_the_kernel_s_blanks() {
        for (written, path) in [
            ("\t \u{a0}/run/a\u{a0}", "\u{a0}/run/a\u{a0}"),
            (" \t/a b\t", "/a b\t"),
        ] {
            let line = format!("10-20 r-xp 0 08:02 9    {written}\n");
            let maps = read(line.as_bytes()).expect("a file");
            assert_eq!(maps[0].path, path, "{written:?}");
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn a_map_written_is_read_back(
            start in 0_u64..1 << 47,
            length in 0_u64..1 << 30,
            inode in any::<u64>(),
            // The kernel's blanks, a space and a tab, and a white space of
            // Unicode's, which is a path's own.
            path in "[a-z/ \t\u{a0}]{0,20}",
            dirty in 0_u64..1 << 40,
        ) {
            let line = format!(
                "{start:x}-{:x} r-xp {length:08x} 08:02 {inode}    {path}\nPrivate_Dirty: {dirty} kB\n",
                start + length,
            );
            let maps = read(line.as_bytes()).expect("a file");
            prop_assert_eq!(maps.len(), 1);
            prop_assert_eq!(maps[0].size(), length);
            prop_assert_eq!(maps[0].offset, length);
            prop_assert_eq!(maps[0].inode, inode);
            prop_assert_eq!(&maps[0].path, path.trim_start_matches([' ', '\t']));
            prop_assert_eq!(maps[0].private_dirty, dirty * 1024);
        }

        #[test]
        fn any_maps_bytes_are_read_or_refused(bytes in vec(any::<u8>(), 0..256)) {
            let _ = read(&bytes);
        }
    }
}
