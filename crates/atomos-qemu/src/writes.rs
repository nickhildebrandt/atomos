// SPDX-License-Identifier: Apache-2.0

//! The writes QEMU logs of a disk told [`crate::machine::Written::Logged`]:
//! its `blklogwrites` filter's log, in the format of Linux's
//! `dm-log-writes` (`Documentation/admin-guide/device-mapper/log-writes.rst`),
//! read back entry by entry and laid onto a copy of the disk as it was when
//! the machine started, up to any write -- the disk a power cut right
//! before that write would have left (roadmap M0.547).
//!
//! **The log.** Its first sector is the superblock: the magic
//! [`MAGIC`], the version 1, the number of entries, and the sector size
//! everything else is counted in, little-endian. Each entry follows on a
//! sector of its own -- the disk's sector it begins at, how many sectors it
//! holds, its flags -- and the data of a write on the sectors right after
//! it: a write, a write of zeroes (logged as its zeroes), a flush (no data),
//! a discard (no data). QEMU logs an entry before it writes the disk, and
//! is told here to write the superblock after every entry, so that what a
//! log says while its machine runs is every write it was asked so far.
//!
//! What a log says is read within its own length and never past it: an
//! entry that does not fit, a sector size that is no power of two, a flag
//! QEMU does not write (a mark, metadata), or more entries than the log
//! can hold is refused with its place, never taken as far as it goes.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::os::unix::fs::FileExt as _;
use std::path::{Path, PathBuf};

/// The superblock's magic number: `dm-log-writes`' `WRITE_LOG_MAGIC`.
pub const MAGIC: u64 = 0x006a_7366_7773_6872;

/// The one version of the format.
pub const VERSION: u64 = 1;

/// An entry's flag: a flush.
const FLUSH: u64 = 1;

/// An entry's flag: a write that is on the disk once it is answered.
const FORCED: u64 = 1 << 1;

/// An entry's flag: a discard.
const DISCARD: u64 = 1 << 2;

/// The smallest sector a log is counted in.
const SMALLEST_SECTOR: u64 = 512;

/// The largest: QEMU takes no larger.
const LARGEST_SECTOR: u64 = 1 << 16;

/// The log of `disk`, beside it: its name with `.writes` after it.
#[must_use]
pub fn log_of(disk: &Path) -> PathBuf {
    let mut name = disk.as_os_str().to_owned();
    name.push(".writes");
    PathBuf::from(name)
}

/// What an entry did to the disk.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Its data written at its place.
    Written {
        /// Where its data begins in the log, in bytes.
        data: u64,
    },
    /// What was written before put on the disk.
    Flushed,
    /// Its bytes given back: they read as zeroes after it, as a file's
    /// punched hole does.
    Discarded,
}

/// One entry of a log, in its order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Entry {
    /// Where on the disk, in bytes.
    pub at: u64,
    /// How many bytes, none for a flush.
    pub bytes: u64,
    /// What it did.
    pub kind: Kind,
}

impl Entry {
    /// Whether it touches any byte of `range` of the disk.
    #[must_use]
    pub fn touches(&self, range: &std::ops::Range<u64>) -> bool {
        self.bytes > 0 && self.at < range.end && range.start < self.at.saturating_add(self.bytes)
    }
}

/// A log read: its sector size and its entries, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Log {
    /// The sector size it is counted in.
    pub sector: u64,
    /// Its entries.
    pub entries: Vec<Entry>,
}

/// Why a log could not be read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// It could not be read at all.
    #[error("reading the log of a disk's writes")]
    Io(#[from] io::Error),

    /// Its first sector is no superblock of this format.
    #[error(
        "the log begins with the magic {found:#018x} and version {version}, not \
         dm-log-writes' {MAGIC:#018x} and {VERSION}"
    )]
    Foreign {
        /// The magic found.
        found: u64,
        /// The version found.
        version: u64,
    },

    /// Its sector size is none a log is counted in.
    #[error(
        "the log counts in sectors of {sector} bytes, and a log's sector is a power of two \
         from {SMALLEST_SECTOR} to {LARGEST_SECTOR}"
    )]
    Sector {
        /// The size it says.
        sector: u32,
    },

    /// It says more entries than its length holds.
    #[error(
        "the log says {said} entries, and its {bytes} bytes hold at most {held} of sectors \
         of {sector} bytes"
    )]
    Counted {
        /// The entries it says.
        said: u64,
        /// The most it can hold.
        held: u64,
        /// Its length.
        bytes: u64,
        /// Its sector size.
        sector: u64,
    },

    /// An entry runs past the log's end, or past the disk a byte can name.
    #[error("entry {entry} of the log, at byte {offset}, runs past the log's {bytes} bytes")]
    Truncated {
        /// Which, counted from one.
        entry: u64,
        /// Where it begins in the log.
        offset: u64,
        /// The log's length.
        bytes: u64,
    },

    /// An entry says a write of no sectors: none QEMU makes, and what an
    /// entry looks like that was counted and not yet written.
    #[error("entry {entry} of the log, at byte {offset}, writes no sector")]
    Unwritten {
        /// Which, counted from one.
        entry: u64,
        /// Where it begins in the log.
        offset: u64,
    },

    /// Its entries end before its bytes do: a log read while it was
    /// written, or one whose superblock fell behind its entries.
    #[error(
        "the log's {said} entries end at byte {end}, and it holds {bytes}: entries past its \
         count"
    )]
    Uncounted {
        /// The entries it says.
        said: u64,
        /// Where they end.
        end: u64,
        /// Its length.
        bytes: u64,
    },

    /// An entry carries a flag QEMU does not log.
    #[error(
        "entry {entry} of the log has the flags {flags:#x}: QEMU logs a write, a flush and a \
         discard, and never a mark or metadata"
    )]
    Flags {
        /// Which, counted from one.
        entry: u64,
        /// Its flags.
        flags: u64,
    },
}

/// The `n`th little-endian 64-bit word of `bytes`; none past its end.
fn word(bytes: &[u8], n: usize) -> Option<u64> {
    let start = n.checked_mul(8)?;
    let end = start.checked_add(8)?;
    let taken: [u8; 8] = bytes.get(start..end)?.try_into().ok()?;
    Some(u64::from_le_bytes(taken))
}

impl Log {
    /// The log `reader` holds, read entry by entry within its length.
    ///
    /// # Errors
    ///
    /// [`Error`]: a log that cannot be read, or one that is not the
    /// format's, as each variant says.
    pub fn read(reader: &mut (impl Read + Seek)) -> Result<Self, Error> {
        Self::walked(reader).map(|(log, ..)| log)
    }

    /// The log in the file at `path`, every byte of it its entries': as
    /// QEMU leaves a log once it stopped, each entry counted in its
    /// superblock.
    ///
    /// # Errors
    ///
    /// As [`Log::read`], where the file cannot be opened too, and
    /// [`Error::Uncounted`] where its entries end before
    /// it does.
    pub fn whole(path: &Path) -> Result<Self, Error> {
        let (log, end, bytes) = Self::walked(&mut File::open(path)?)?;
        if end != bytes {
            return Err(Error::Uncounted {
                said: u64::try_from(log.entries.len()).unwrap_or(u64::MAX),
                end,
                bytes,
            });
        }
        Ok(log)
    }

    /// How many entries the log in the file at `path` says it holds, its
    /// entries unread: what a log a running machine writes has counted so
    /// far, each entry it counts one QEMU took on, written or about to be.
    ///
    /// # Errors
    ///
    /// As [`Log::read`] of its superblock, where the file cannot be opened
    /// too.
    pub fn counted(path: &Path) -> Result<u64, Error> {
        Self::head(&mut File::open(path)?).map(|(_, said, _)| said)
    }

    /// The superblock `reader` begins with: the sector its log counts in,
    /// the entries it says, and the log's length.
    fn head(reader: &mut (impl Read + Seek)) -> Result<(u64, u64, u64), Error> {
        let bytes = reader.seek(SeekFrom::End(0))?;
        let mut head = [0_u8; 32];
        reader.seek(SeekFrom::Start(0))?;
        reader.read_exact(&mut head)?;
        let (magic, version, said) = (
            word(&head, 0).unwrap_or_default(),
            word(&head, 1).unwrap_or_default(),
            word(&head, 2).unwrap_or_default(),
        );
        if magic != MAGIC || version != VERSION {
            return Err(Error::Foreign {
                found: magic,
                version,
            });
        }
        let stated = u32::from_le_bytes([head[24], head[25], head[26], head[27]]);
        let sector = u64::from(stated);
        if !sector.is_power_of_two() || !(SMALLEST_SECTOR..=LARGEST_SECTOR).contains(&sector) {
            return Err(Error::Sector { sector: stated });
        }
        Ok((sector, said, bytes))
    }

    /// The log `reader` holds, read entry by entry within its length, where
    /// its entries end, and its length.
    fn walked(reader: &mut (impl Read + Seek)) -> Result<(Self, u64, u64), Error> {
        let (sector, said, bytes) = Self::head(reader)?;
        // Every entry takes a sector of its own after the superblock's.
        let room = (bytes / sector).saturating_sub(1);
        if said > room {
            return Err(Error::Counted {
                said,
                held: room,
                bytes,
                sector,
            });
        }
        let mut entries = Vec::with_capacity(usize::try_from(said).unwrap_or(0));
        let mut offset = sector;
        let mut header = [0_u8; 32];
        for entry in 1..=said {
            let truncated = Error::Truncated {
                entry,
                offset,
                bytes,
            };
            reader.seek(SeekFrom::Start(offset))?;
            reader
                .read_exact(&mut header)
                .map_err(|_| Error::Truncated {
                    entry,
                    offset,
                    bytes,
                })?;
            let (first, sectors, flags) = (
                word(&header, 0).unwrap_or_default(),
                word(&header, 1).unwrap_or_default(),
                word(&header, 2).unwrap_or_default(),
            );
            let (Some(at), Some(length)) = (first.checked_mul(sector), sectors.checked_mul(sector))
            else {
                return Err(truncated);
            };
            if at.checked_add(length).is_none() {
                return Err(truncated);
            }
            let data = offset + sector;
            let kind = match flags & !FORCED {
                0 if sectors == 0 => return Err(Error::Unwritten { entry, offset }),
                0 => Kind::Written { data },
                FLUSH => Kind::Flushed,
                DISCARD => Kind::Discarded,
                _ => return Err(Error::Flags { entry, flags }),
            };
            // A discard's length is its own; it brings no data along.
            let carried = match kind {
                Kind::Written { .. } => length,
                Kind::Flushed | Kind::Discarded => 0,
            };
            offset = match data.checked_add(carried) {
                Some(next) if next <= bytes => next,
                _ => return Err(truncated),
            };
            entries.push(Entry {
                at,
                bytes: if matches!(kind, Kind::Flushed) {
                    0
                } else {
                    length
                },
                kind,
            });
        }
        Ok((Self { sector, entries }, offset, bytes))
    }

    /// `disk` -- a copy of the disk as it was when the log began -- given
    /// the entries `entries` of the log at `log` did, in order: what the
    /// disk held once the last of them was made.
    ///
    /// # Errors
    ///
    /// What reading the log or writing the disk answered, and
    /// [`io::ErrorKind::InvalidInput`] where `entries` are not all the
    /// log's.
    pub fn laid(
        &self,
        log: &File,
        entries: std::ops::Range<usize>,
        disk: &File,
    ) -> Result<(), io::Error> {
        let mut buffer = Vec::new();
        let Some(laid) = self.entries.get(entries.clone()) else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "entries {entries:?} of a log of {} entries",
                    self.entries.len()
                ),
            ));
        };
        for entry in laid {
            let length = usize::try_from(entry.bytes).map_err(io::Error::other)?;
            match entry.kind {
                Kind::Written { data } => {
                    buffer.resize(length, 0);
                    log.read_exact_at(&mut buffer, data)?;
                }
                Kind::Discarded => {
                    buffer.clear();
                    buffer.resize(length, 0);
                }
                Kind::Flushed => continue,
            }
            disk.write_all_at(&buffer, entry.at)?;
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::io::Cursor;
    use std::os::unix::fs::FileExt as _;

    use proptest::prelude::{any, prop, proptest};

    use super::{Entry, Error, Kind, Log, MAGIC, VERSION, log_of};

    /// A log of `sector`-byte sectors saying `entries` entries, then
    /// `body`, as QEMU writes one.
    fn logged(sector: u32, entries: u64, body: &[u8]) -> Vec<u8> {
        let mut log = Vec::new();
        for word in [MAGIC, VERSION, entries] {
            log.extend(word.to_le_bytes());
        }
        log.extend(sector.to_le_bytes());
        log.resize(usize::try_from(sector).expect("small").max(512), 0);
        log.extend(body);
        log
    }

    /// An entry's sector: its first sector, its sectors and its flags,
    /// then `data`, each padded to 512-byte sectors.
    fn entry(first: u64, sectors: u64, flags: u64, data: &[u8]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for word in [first, sectors, flags, 0] {
            bytes.extend(word.to_le_bytes());
        }
        bytes.resize(512, 0);
        bytes.extend(data);
        bytes.resize(bytes.len().next_multiple_of(512), 0);
        bytes
    }

    /// The log QEMU 10.0.13's `qemu-io` wrote of a write of 0xab at byte
    /// 4096 for 8 KiB, a flush, a write of zeroes at 64 KiB for 4 KiB, a
    /// discard at 128 KiB for 4 KiB and a write of 0xcd at byte 512, and
    /// the flush of its end (measured on atomos-build16, 2026-12-30).
    fn measured() -> Vec<u8> {
        let body = [
            entry(8, 16, 0, &[0xab; 8192]),
            entry(0, 0, 1, &[]),
            entry(128, 8, 0, &[0; 4096]),
            entry(256, 8, 4, &[]),
            entry(1, 1, 0, &[0xcd; 512]),
            entry(0, 0, 1, &[]),
            entry(0, 0, 1, &[]),
        ]
        .concat();
        logged(512, 7, &body)
    }

    /// Verifies: REQ-TEST-897. Technique: specification-based -- the log
    /// QEMU wrote, byte for byte. Oracle: specification -- dm-log-writes'
    /// format as QEMU 10.0.13 writes it.
    #[test]
    fn a_log_qemu_wrote_reads_as_its_writes_flushes_and_discards_in_order() {
        let log = Log::read(&mut Cursor::new(measured())).expect("read");
        assert_eq!(log.sector, 512);
        let data = |sector: u64| Kind::Written { data: sector * 512 };
        assert_eq!(
            log.entries,
            [
                Entry {
                    at: 4096,
                    bytes: 8192,
                    kind: data(2),
                },
                Entry {
                    at: 0,
                    bytes: 0,
                    kind: Kind::Flushed,
                },
                Entry {
                    at: 65536,
                    bytes: 4096,
                    kind: data(20),
                },
                Entry {
                    at: 131_072,
                    bytes: 4096,
                    kind: Kind::Discarded,
                },
                Entry {
                    at: 512,
                    bytes: 512,
                    kind: data(30),
                },
                Entry {
                    at: 0,
                    bytes: 0,
                    kind: Kind::Flushed,
                },
                Entry {
                    at: 0,
                    bytes: 0,
                    kind: Kind::Flushed,
                },
            ]
        );
        assert!(log.entries[0].touches(&(0..4097)));
        assert!(!log.entries[0].touches(&(12288..20000)));
        assert!(!log.entries[0].touches(&(0..4096)));
        assert!(!log.entries[1].touches(&(0..u64::MAX)));
    }

    /// Verifies: REQ-TEST-897. Technique: state-transition -- a disk laid
    /// up to each entry in turn. Oracle: specification -- a prefix of the
    /// log is the disk a cut before the next entry leaves: each write's
    /// bytes, a discard's zeroes, and nothing of a later entry.
    #[test]
    fn a_disk_laid_up_to_an_entry_holds_every_write_before_it_and_none_after() {
        let directory = tempfile::tempdir().expect("a directory");
        let (log_path, disk_path) = (
            directory.path().join("disk.writes"),
            directory.path().join("disk"),
        );
        std::fs::write(&log_path, measured()).expect("the log");
        let log = Log::whole(&log_path).expect("read");
        let opened = std::fs::File::open(&log_path).expect("the log opened");
        let read = |disk: &std::fs::File, at: u64, bytes: usize| {
            let mut read = vec![0; bytes];
            disk.read_exact_at(&mut read, at).expect("read");
            read
        };
        for (cut, before) in [(0, 0x11), (1, 0xab), (3, 0xab), (4, 0xab), (7, 0xab)] {
            std::fs::write(&disk_path, vec![0x11; 256 * 1024]).expect("the disk as it began");
            let disk = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(&disk_path)
                .expect("the disk opened");
            log.laid(&opened, 0..cut, &disk).expect("laid");
            assert_eq!(read(&disk, 4096, 8192), vec![before; 8192], "cut {cut}");
            let zeroes = if cut >= 3 { 0 } else { 0x11 };
            assert_eq!(read(&disk, 65536, 4096), vec![zeroes; 4096], "cut {cut}");
            let discarded = if cut >= 4 { 0 } else { 0x11 };
            assert_eq!(
                read(&disk, 131_072, 4096),
                vec![discarded; 4096],
                "cut {cut}"
            );
            let last = if cut >= 5 { 0xcd } else { 0x11 };
            assert_eq!(read(&disk, 512, 512), vec![last; 512], "cut {cut}");
        }
        assert_eq!(log_of(&disk_path), log_path);
        assert_eq!(Log::counted(&log_path).expect("counted"), 7);
        assert_eq!(Log::whole(&log_path).expect("whole").entries, log.entries);
        let disk = std::fs::File::open(&disk_path).expect("the disk opened");
        for past in [0..8, std::ops::Range { start: 3, end: 2 }] {
            assert_eq!(
                log.laid(&opened, past.clone(), &disk)
                    .expect_err("refused")
                    .kind(),
                std::io::ErrorKind::InvalidInput,
                "{past:?}"
            );
        }
        // Entries past its count: a superblock behind them.
        let mut behind = measured();
        behind[16] = 6;
        std::fs::write(&log_path, behind).expect("the log");
        assert!(matches!(
            Log::whole(&log_path),
            Err(Error::Uncounted { said: 6, .. })
        ));
        let opened = std::fs::File::open(&log_path).expect("the log opened");
        assert_eq!(Log::read(&mut &opened).expect("read").entries.len(), 6);
    }

    /// Verifies: REQ-TEST-897. Technique: error guessing -- a log each of
    /// whose fields says what the format does not. Oracle: specification
    /// -- each refused with its reason, never read as far as it goes.
    #[test]
    fn a_log_that_says_what_its_format_does_not_is_refused_with_its_reason() {
        let read = |bytes: Vec<u8>| Log::read(&mut Cursor::new(bytes)).expect_err("refused");
        let mut foreign = measured();
        foreign[0] = 0;
        assert!(matches!(read(foreign), Error::Foreign { version: 1, .. }));
        let mut later = measured();
        later[8] = 2;
        assert!(matches!(read(later), Error::Foreign { version: 2, .. }));
        for sector in [0, 256, 768, 1 << 17] {
            assert!(
                matches!(read(logged(sector, 0, &[])), Error::Sector { sector: said } if said == sector),
                "{sector}"
            );
        }
        assert!(matches!(
            read(logged(512, 2, &entry(0, 0, 1, &[]))),
            Error::Counted {
                said: 2,
                held: 1,
                ..
            }
        ));
        let short = [entry(0, 0, 1, &[]), entry(4, 4, 0, &[0x22; 512])].concat();
        assert!(matches!(
            read(logged(512, 2, &short)),
            Error::Truncated { entry: 2, .. }
        ));
        for flags in [8, 16, 5, 9] {
            assert!(
                matches!(
                    read(logged(512, 1, &entry(0, 0, flags, &[]))),
                    Error::Flags { entry: 1, flags: said } if said == flags
                ),
                "{flags}"
            );
        }
        let past = entry(u64::MAX / 256, 1, 0, &[0; 512]);
        assert!(matches!(
            read(logged(512, 1, &past)),
            Error::Truncated { entry: 1, .. }
        ));
        assert!(matches!(read(vec![0; 16]), Error::Io(_)));
        // An entry counted and not yet written reads as nought everywhere.
        let unwritten = [entry(0, 0, 1, &[]), entry(0, 0, 0, &[])].concat();
        assert!(matches!(
            read(logged(512, 2, &unwritten)),
            Error::Unwritten {
                entry: 2,
                offset: 1024
            }
        ));
        // A forced write is a write.
        let forced =
            Log::read(&mut Cursor::new(logged(512, 1, &entry(2, 1, 2, &[7; 512])))).expect("read");
        assert_eq!(forced.entries[0].kind, Kind::Written { data: 1024 });
        assert!(matches!(
            Log::whole(std::path::Path::new("/nonexistent/log")),
            Err(Error::Io(_))
        ));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-TEST-897. Technique: property-based -- any bytes
        /// after a superblock. Oracle: invariant -- read or refused, and
        /// every entry read lies within the log.
        #[test]
        fn any_log_is_read_within_its_length_or_refused(
            entries in 0_u64..8,
            body in prop::collection::vec(any::<u8>(), 0..4096),
        ) {
            let bytes = logged(512, entries, &body);
            let length = u64::try_from(bytes.len()).expect("small");
            if let Ok(log) = Log::read(&mut Cursor::new(bytes)) {
                for entry in log.entries {
                    if let Kind::Written { data } = entry.kind {
                        proptest::prop_assert!(data + entry.bytes <= length);
                    }
                }
            }
        }
    }
}
