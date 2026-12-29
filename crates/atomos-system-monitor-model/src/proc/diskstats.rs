// SPDX-License-Identifier: GPL-3.0-or-later

//! atomos's own.
//!
//! `/proc/diskstats` (the kernel's `Documentation/admin-guide/iostats.rst`):
//! each block device's sectors read and written since boot. A sector here
//! is always 512 bytes, whatever the device's own.

use super::{Error, fields, number};

/// The bytes of a sector in this file.
pub(crate) const SECTOR: u64 = 512;

/// One block device's line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Disk {
    /// Its major number.
    pub major: u32,
    /// Its minor number.
    pub minor: u32,
    /// Its name: `nvme0n1`, `sda1`, `dm-0`.
    pub name: String,
    /// The sectors read from it.
    pub sectors_read: u64,
    /// The sectors written to it.
    pub sectors_written: u64,
}

/// Reads the file: one device a line, in the order of their names.
///
/// # Errors
///
/// [`Error::Malformed`] where a line is not a device's numbers, its name
/// and at least the eleven counts every kernel since 2.6 writes.
pub fn read(written: &[u8]) -> Result<Vec<Disk>, Error> {
    let malformed = || Error::Malformed {
        file: "/proc/diskstats",
        why: "a line is not a device's numbers, name and counts",
    };
    let mut disks = super::lines(written)
        .map(|line| {
            let parts: Vec<&[u8]> = fields(line).collect();
            if parts.len() < 14 {
                return Err(malformed());
            }
            let counts = parts[3..]
                .iter()
                .map(|part| number::<u64>(part))
                .collect::<Option<Vec<u64>>>()
                .ok_or_else(malformed)?;
            Ok(Disk {
                major: number(parts[0]).ok_or_else(malformed)?,
                minor: number(parts[1]).ok_or_else(malformed)?,
                name: String::from_utf8_lossy(parts[2]).into_owned(),
                sectors_read: counts[2],
                sectors_written: counts[6],
            })
        })
        .collect::<Result<Vec<_>, Error>>()?;
    disks.sort_by(|one, other| one.name.cmp(&other.name));
    Ok(disks)
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{prop_assert_eq, proptest};
    use proptest::sample::subsequence;
    use proptest::strategy::Strategy as _;

    use super::{Disk, Error, read};

    #[test]
    fn each_device_s_sectors_are_read_in_the_order_of_names() {
        let written = b" 259       0 nvme0n1 1000 10 20000 300 2000 20 40000 600 0 700 900 0 0 0 0 0 0\n   7       0 loop0 5 0 10 0 0 0 0 0 0 1 0 0 0 0 0 0 0\n";
        assert_eq!(
            read(written).expect("a file"),
            [
                Disk {
                    major: 7,
                    minor: 0,
                    name: "loop0".to_owned(),
                    sectors_read: 10,
                    sectors_written: 0,
                },
                Disk {
                    major: 259,
                    minor: 0,
                    name: "nvme0n1".to_owned(),
                    sectors_read: 20_000,
                    sectors_written: 40_000,
                },
            ]
        );
    }

    #[test]
    fn a_line_that_is_no_device_s_is_refused() {
        for line in [
            &b"8 0 sda 1 2 3"[..],
            b"8 0 sda 1 2 x 4 5 6 7 8 9 10 11",
            b"x 0 sda 1 2 3 4 5 6 7 8 9 10 11",
            b"8 x sda 1 2 3 4 5 6 7 8 9 10 11",
        ] {
            assert_eq!(
                read(line),
                Err(Error::Malformed {
                    file: "/proc/diskstats",
                    why: "a line is not a device's numbers, name and counts",
                })
            );
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn the_order_is_the_names_whatever_the_file_s(
            names in subsequence(vec!["sda", "sdb", "nvme0n1", "dm-0", "zram0"], 0..=5).prop_shuffle(),
        ) {
            let written = names
                .iter()
                .map(|name| format!("8 0 {name} 0 0 1 0 0 0 2 0 0 0 0\n"))
                .collect::<Vec<String>>()
                .concat();
            let mut sorted: Vec<String> = names.iter().map(|name| (*name).to_owned()).collect();
            sorted.sort();
            let read: Vec<String> = read(written.as_bytes()).expect("a file").into_iter().map(|disk| disk.name).collect();
            prop_assert_eq!(read, sorted);
        }
    }
}
