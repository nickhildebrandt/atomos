// SPDX-License-Identifier: GPL-3.0-or-later

//! `/proc/meminfo` (`proc_meminfo(5)`): the machine's memory and swap.

use super::{Error, kilobytes, lines};

/// What the file says of memory and swap, in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Memory {
    /// The memory the kernel manages (`MemTotal`).
    pub total: u64,
    /// The memory that could be given to programs without swapping, the
    /// kernel's own estimate (`MemAvailable`): what `free(1)` counts used
    /// against.
    pub available: u64,
    /// Block devices' buffers (`Buffers`).
    pub buffers: u64,
    /// The page cache (`Cached`).
    pub cached: u64,
    /// The kernel's caches it can take back (`SReclaimable`).
    pub reclaimable: u64,
    /// The swap there is (`SwapTotal`).
    pub swap_total: u64,
    /// The swap unused (`SwapFree`).
    pub swap_free: u64,
}

/// Reads the file's lines this needs; the others are passed over.
///
/// # Errors
///
/// [`Error::Malformed`] where one of them is missing or not a size, among
/// them `MemAvailable`, which every kernel since 3.14 writes.
pub fn read(written: &[u8]) -> Result<Memory, Error> {
    let size = |key: &[u8], why| {
        lines(written)
            .find_map(|line| {
                let (name, rest) = line.split_at(line.iter().position(|byte| *byte == b':')?);
                (name == key).then(|| kilobytes(&rest[1..]))
            })
            .flatten()
            .ok_or(Error::Malformed {
                file: "/proc/meminfo",
                why,
            })
    };
    Ok(Memory {
        total: size(b"MemTotal", "it has no MemTotal")?,
        available: size(b"MemAvailable", "it has no MemAvailable")?,
        buffers: size(b"Buffers", "it has no Buffers")?,
        cached: size(b"Cached", "it has no Cached")?,
        reclaimable: size(b"SReclaimable", "it has no SReclaimable")?,
        swap_total: size(b"SwapTotal", "it has no SwapTotal")?,
        swap_free: size(b"SwapFree", "it has no SwapFree")?,
    })
}

#[cfg(test)]
mod tests {
    use super::{Error, Memory, read};

    const WRITTEN: &[u8] = b"MemTotal:       16303512 kB\n\
MemFree:         1234567 kB\n\
MemAvailable:    9876543 kB\n\
Buffers:          123456 kB\n\
Cached:          4567890 kB\n\
SwapCached:            0 kB\n\
Active:          1 kB\n\
SReclaimable:     345678 kB\n\
SwapTotal:       8388604 kB\n\
SwapFree:        8000000 kB\n\
HugePages_Total:       0\n";

    #[test]
    fn the_sizes_are_read_in_bytes() {
        assert_eq!(
            read(WRITTEN).expect("a file"),
            Memory {
                total: 16_303_512 * 1024,
                available: 9_876_543 * 1024,
                buffers: 123_456 * 1024,
                cached: 4_567_890 * 1024,
                reclaimable: 345_678 * 1024,
                swap_total: 8_388_604 * 1024,
                swap_free: 8_000_000 * 1024,
            }
        );
    }

    #[test]
    fn a_missing_or_wrong_line_is_refused_with_which() {
        let text = String::from_utf8_lossy(WRITTEN);
        for (written, why) in [
            (text.replace("MemTotal", "Total"), "it has no MemTotal"),
            (
                text.replace("MemAvailable:    9876543 kB\n", ""),
                "it has no MemAvailable",
            ),
            (text.replace("Buffers", "Buffer"), "it has no Buffers"),
            (
                text.replace("Cached:          4567890 kB", "Cached: 1 MB"),
                "it has no Cached",
            ),
            (
                text.replace("SReclaimable", "SUnreclaim"),
                "it has no SReclaimable",
            ),
            (text.replace("SwapTotal", "Swap"), "it has no SwapTotal"),
            (
                text.replace("SwapFree:        8000000", "SwapFree: 18446744073709551615"),
                "it has no SwapFree",
            ),
        ] {
            assert_eq!(
                read(written.as_bytes()),
                Err(Error::Malformed {
                    file: "/proc/meminfo",
                    why
                })
            );
        }
    }
}
