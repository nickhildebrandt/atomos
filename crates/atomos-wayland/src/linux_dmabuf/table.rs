// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! The format table: every format and modifier the compositor imports, in
//! the file `zwp_linux_dmabuf_feedback_v1.format_table` hands its clients.

use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt as _;

use atomos_syscall::fs::{MemfdFlags, SealFlags};

/// A DRM format and the modifier of its layout, as one row of the table
/// names them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Format {
    /// The DRM fourcc code (`drm_fourcc.h`).
    pub fourcc: u32,
    /// The DRM format modifier; `DRM_FORMAT_MOD_INVALID` where the driver
    /// reads the layout from the buffer itself.
    pub modifier: u64,
}

/// Bytes of one row of the table, as the protocol lays it out: the
/// format, four bytes unused, the modifier, each in the machine's order.
const ROW_BYTES: usize = 16;

/// The most rows a table may have: a tranche names its rows by 16-bit
/// indices.
pub const MOST_FORMATS: usize = 1 << 16;

/// Why no table was made.
#[derive(Debug, thiserror::Error)]
pub enum Untabled {
    /// No format was named: a table of nothing serves no buffer.
    #[error("no format and modifier is imported, so no DMA-BUF can be served")]
    Empty,
    /// More formats than 16-bit indices name.
    #[error("{0} formats and modifiers, where a table holds at most 65536")]
    TooMany(usize),
    /// The table's file could not be made, written or sealed.
    #[error("the format table's file could not be made")]
    File(#[source] io::Error),
}

/// The table: its rows, each once and in order, and the memfd that holds
/// them as the protocol lays them out, sealed against every change, so that
/// one descriptor of it is handed to every client and none can change it
/// under the others.
#[derive(Debug)]
pub struct FormatTable {
    formats: Vec<Format>,
    file: File,
}

impl FormatTable {
    /// The table of `formats`, each kept once.
    ///
    /// # Errors
    ///
    /// [`Untabled`]: no format, more than [`MOST_FORMATS`], or a file that
    /// could not be made.
    pub fn new(formats: impl IntoIterator<Item = Format>) -> Result<Self, Untabled> {
        let mut formats: Vec<Format> = formats.into_iter().collect();
        formats.sort_unstable();
        formats.dedup();
        if formats.is_empty() {
            return Err(Untabled::Empty);
        }
        if formats.len() > MOST_FORMATS {
            return Err(Untabled::TooMany(formats.len()));
        }
        let rows: Vec<u8> = formats
            .iter()
            .flat_map(|format| {
                let mut row = [0; ROW_BYTES];
                row[..4].copy_from_slice(&format.fourcc.to_ne_bytes());
                row[8..].copy_from_slice(&format.modifier.to_ne_bytes());
                row
            })
            .collect();
        let file = sealed(&rows).map_err(Untabled::File)?;
        Ok(Self { formats, file })
    }

    /// Every row, each once, in order.
    #[must_use]
    pub fn formats(&self) -> &[Format] {
        &self.formats
    }

    /// Whether `format` is a row of the table.
    #[must_use]
    pub fn contains(&self, format: Format) -> bool {
        self.formats.binary_search(&format).is_ok()
    }

    /// The file that holds the rows.
    #[must_use]
    pub const fn file(&self) -> &File {
        &self.file
    }

    /// The file's size in bytes: at most 16 times 65536, which fits.
    #[must_use]
    pub fn size(&self) -> u32 {
        u32::try_from(self.formats.len() * ROW_BYTES).unwrap_or(u32::MAX)
    }

    /// Every row's index, as a tranche names its rows: 16 bits each, in the
    /// machine's order.
    pub(crate) fn indices(&self) -> Vec<u8> {
        (0..self.formats.len())
            .flat_map(|index| u16::try_from(index).unwrap_or(u16::MAX).to_ne_bytes())
            .collect()
    }
}

/// A memfd holding `rows`, sealed against every change: what each client
/// maps read-only.
fn sealed(rows: &[u8]) -> Result<File, std::io::Error> {
    let file = File::from(atomos_syscall::fs::memfd_create(
        "atomos-dmabuf-formats",
        MemfdFlags::CLOEXEC | MemfdFlags::ALLOW_SEALING,
    )?);
    // Written at its place, so that the file's offset, which every
    // client's descriptor shares, stays at its start.
    file.write_all_at(rows, 0)?;
    atomos_syscall::fs::fcntl_add_seals(
        &file,
        SealFlags::SHRINK | SealFlags::GROW | SealFlags::WRITE | SealFlags::SEAL,
    )?;
    Ok(file)
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::FileExt as _;

    use atomos_syscall::fs::SealFlags;

    use super::{Format, FormatTable, MOST_FORMATS, Untabled};

    const AR24: u32 = u32::from_le_bytes(*b"AR24");
    const XR24: u32 = u32::from_le_bytes(*b"XR24");

    #[test]
    fn a_table_holds_each_row_once_in_order_as_the_protocol_lays_it_out() {
        let table = FormatTable::new([
            Format {
                fourcc: XR24,
                modifier: 0,
            },
            Format {
                fourcc: AR24,
                modifier: 0x00ff_ffff_ffff_ffff,
            },
            Format {
                fourcc: XR24,
                modifier: 0,
            },
        ])
        .expect("a table");
        assert_eq!(
            table.formats(),
            [
                Format {
                    fourcc: AR24,
                    modifier: 0x00ff_ffff_ffff_ffff,
                },
                Format {
                    fourcc: XR24,
                    modifier: 0,
                },
            ]
        );
        assert_eq!(table.size(), 32);
        let mut rows = [0; 32];
        table.file().read_exact_at(&mut rows, 0).expect("its rows");
        let mut expected = Vec::new();
        expected.extend(AR24.to_ne_bytes());
        expected.extend([0; 4]);
        expected.extend(0x00ff_ffff_ffff_ffff_u64.to_ne_bytes());
        expected.extend(XR24.to_ne_bytes());
        expected.extend([0; 4]);
        expected.extend(0_u64.to_ne_bytes());
        assert_eq!(rows.as_slice(), expected);
        assert_eq!(table.indices(), [0, 1].map(u16::to_ne_bytes).concat());
        assert!(table.contains(Format {
            fourcc: XR24,
            modifier: 0
        }));
        assert!(!table.contains(Format {
            fourcc: XR24,
            modifier: 1
        }));
    }

    #[test]
    fn the_table_s_file_is_sealed_against_every_change() {
        let table = FormatTable::new([Format {
            fourcc: AR24,
            modifier: 0,
        }])
        .expect("a table");
        let seals = atomos_syscall::fs::fcntl_get_seals(table.file()).expect("its seals");
        assert!(
            seals
                .contains(SealFlags::SHRINK | SealFlags::GROW | SealFlags::WRITE | SealFlags::SEAL)
        );
        assert!(table.file().write_at(b"X", 0).is_err());
        assert!(table.file().set_len(0).is_err());
    }

    #[test]
    fn no_format_or_more_than_sixteen_bit_indices_name_makes_no_table() {
        let error = FormatTable::new([]).expect_err("nothing to serve");
        assert!(matches!(error, Untabled::Empty));
        assert_eq!(
            atomos_error::said(&error),
            "no format and modifier is imported, so no DMA-BUF can be served"
        );
        let many = (0..=u64::try_from(MOST_FORMATS).expect("fits")).map(|modifier| Format {
            fourcc: AR24,
            modifier,
        });
        let error = FormatTable::new(many).expect_err("too many");
        assert!(matches!(error, Untabled::TooMany(65537)));
        assert_eq!(
            atomos_error::said(&error),
            "65537 formats and modifiers, where a table holds at most 65536"
        );
        // As many as the indices name is a table, the last index 65535.
        let most = (0..u64::try_from(MOST_FORMATS).expect("fits")).map(|modifier| Format {
            fourcc: AR24,
            modifier,
        });
        let table = FormatTable::new(most).expect("the most");
        assert_eq!(table.size(), 1 << 20);
        assert_eq!(table.indices()[(1 << 17) - 2..], u16::MAX.to_ne_bytes());
    }
}
