// SPDX-License-Identifier: Apache-2.0

//! `zfs`: a dataset's own ZFS properties, for a workload atomos has no word
//! for (zfs-tuning §10.3, adopted by Q-507).
//!
//! ```yaml
//! datasets:
//!   - name: odd
//!     path: /srv/odd
//!     zfs:
//!       recordsize: 64KiB
//! ```
//!
//! An allow-list: a key the block does not take is refused as any unknown
//! key is, with the keys it takes -- `mountpoint`, `canmount`,
//! `encryption` and `keylocation` among those it does not, as they are
//! atomos's own. Within it:
//!
//! - **taken as written**: `recordsize`, `primarycache`, `secondarycache`,
//!   `logbias`, `special_small_blocks`, `quota`, `refquota`, `direct`,
//!   `compression` as LZ4 or a Zstandard level, `copies` raised to two or
//!   three, `sync` raised to `always`;
//! - **weakenings, held until acknowledged**: `compression: off`
//!   ([`crate::warnings::DATASET_UNCOMPRESSED`]), `redundant_metadata:
//!   most` or `some` ([`crate::warnings::DATASET_METADATA_LESS_REDUNDANT`]);
//! - **refused**: `sync: disabled`, which loses what a program was told is
//!   written; `redundant_metadata: none`; ZFS's own values written
//!   (`sync: standard`, `redundant_metadata: all`, `copies: 1`), which say
//!   nothing (decision 0100); and `dedup` with any value -- deduplication
//!   is not offered at all (Q-510).

use std::str::FromStr;

use atomos_yaml::Spanned;
use serde::Deserialize;
use serde::de::{Deserializer, Error as _};

use crate::error::{Error, Invalid};
use crate::schema::at;
use crate::schema::registry::{Absence, Block, Described, Field, Kind, Shape, Shaped, Value, Word};
use crate::schema::removed::{Deduplication, Removed};
use crate::schema::units::Size;
use crate::warnings::{self, Warning};

/// The largest block ZFS writes, and so the largest `recordsize` and
/// `special_small_blocks`: 16 MiB, with the `large_blocks` feature every
/// pool atomos creates has (zfsprops(7)).
pub const LARGEST_BLOCK: u64 = 16 << 20;

/// The smallest `recordsize`: 512 bytes (zfsprops(7)).
pub const SMALLEST_RECORD: u64 = 512;

/// A dataset's `zfs` block.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Properties {
    /// The largest block a file's data is written in: a power of two from
    /// 512 B to 16 MiB.
    #[serde(default)]
    pub recordsize: Option<Spanned<Size>>,
    /// How its blocks are compressed.
    #[serde(default)]
    pub compression: Option<Spanned<Compression>>,
    /// What of it the ARC, the cache in memory, keeps.
    #[serde(default)]
    pub primarycache: Option<Spanned<Cached>>,
    /// What of it the L2ARC, the cache on a disk, keeps.
    #[serde(default)]
    pub secondarycache: Option<Spanned<Cached>>,
    /// How its synchronous writes use a log device.
    #[serde(default)]
    pub logbias: Option<Spanned<LogBias>>,
    /// The largest block that goes to the special vdev, up to 16 MiB.
    #[serde(default)]
    pub special_small_blocks: Option<Spanned<Size>>,
    /// The most it and its descendants may hold.
    #[serde(default)]
    pub quota: Option<Spanned<Size>>,
    /// The most it may hold itself.
    #[serde(default)]
    pub refquota: Option<Spanned<Size>>,
    /// Whether a program's direct I/O passes the ARC by.
    #[serde(default)]
    pub direct: Option<Spanned<Direct>>,
    /// How many copies of each block it keeps beyond the pool's own
    /// redundancy: two or three.
    #[serde(default)]
    pub copies: Option<Spanned<u8>>,
    /// When its writes are committed: `always`, every write as it is made.
    #[serde(default)]
    pub sync: Option<Spanned<Sync>>,
    /// Which of its metadata is kept twice.
    #[serde(default)]
    pub redundant_metadata: Option<Spanned<RedundantMetadata>>,
    /// Deduplication: never holds a value -- written, with one or with
    /// none, it is refused where its value begins (Q-510).
    #[serde(default)]
    pub dedup: Removed<Deduplication>,
}

impl Described for Properties {
    const BLOCK: &'static Block = {
        let (
            recordsize,
            compression,
            primarycache,
            secondarycache,
            logbias,
            special_small_blocks,
            quota,
            refquota,
            direct,
            copies,
            sync,
            redundant_metadata,
            dedup,
        ) = match None::<&Self> {
            Some(Self {
                recordsize,
                compression,
                primarycache,
                secondarycache,
                logbias,
                special_small_blocks,
                quota,
                refquota,
                direct,
                copies,
                sync,
                redundant_metadata,
                dedup,
            }) => (
                Some(recordsize),
                Some(compression),
                Some(primarycache),
                Some(secondarycache),
                Some(logbias),
                Some(special_small_blocks),
                Some(quota),
                Some(refquota),
                Some(direct),
                Some(copies),
                Some(sync),
                Some(redundant_metadata),
                Some(dedup),
            ),
            None => (
                None, None, None, None, None, None, None, None, None, None, None, None, None,
            ),
        };
        &Block {
            name: "Properties",
            help: "A dataset's `zfs` block: ZFS's own properties, an allow-list (zfsprops(7)).",
            closed: true,
            fields: &[
                Field::of(
                    recordsize,
                    "recordsize",
                    Kind::Standard,
                    Absence::Standard("ZFS's own, as the dataset's profile sets it"),
                    "The largest block a file's data is written in: a power of two from 512 B to \
                        16 MiB.",
                ),
                Field::of(
                    compression,
                    "compression",
                    Kind::Standard,
                    Absence::Standard("ZFS's own, as the dataset's profile sets it"),
                    "How its blocks are compressed: lz4, zstd-1 to zstd-19, or off -- off a \
                        weakening, acknowledged.",
                ),
                Field::of(
                    primarycache,
                    "primarycache",
                    Kind::Standard,
                    Absence::Standard("ZFS's own, as the dataset's profile sets it"),
                    "What of it the ARC, the cache in memory, keeps.",
                ),
                Field::of(
                    secondarycache,
                    "secondarycache",
                    Kind::Standard,
                    Absence::Standard("ZFS's own, as the dataset's profile sets it"),
                    "What of it the L2ARC, the cache on a disk, keeps.",
                ),
                Field::of(
                    logbias,
                    "logbias",
                    Kind::Standard,
                    Absence::Standard("ZFS's own, as the dataset's profile sets it"),
                    "How its synchronous writes use a log device.",
                ),
                Field::of(
                    special_small_blocks,
                    "special_small_blocks",
                    Kind::Standard,
                    Absence::Standard("ZFS's own, as the dataset's profile sets it"),
                    "The largest block that goes to the special vdev, up to 16 MiB.",
                ),
                Field::of(
                    quota,
                    "quota",
                    Kind::Narrowing,
                    Absence::Nothing("no limit: the pool's room"),
                    "The most it and its descendants may hold.",
                ),
                Field::of(
                    refquota,
                    "refquota",
                    Kind::Narrowing,
                    Absence::Nothing("no limit: the pool's room"),
                    "The most it may hold itself.",
                ),
                Field::of(
                    direct,
                    "direct",
                    Kind::Standard,
                    Absence::Standard("ZFS's own, as the dataset's profile sets it"),
                    "Whether a program's direct I/O passes the ARC by.",
                ),
                Field::of(
                    copies,
                    "copies",
                    Kind::Standard,
                    Absence::Standard("the pool's own redundancy alone, one copy of each block"),
                    "How many copies of each block it keeps beyond the pool's own redundancy: two \
                        or three.",
                ),
                Field::of(
                    sync,
                    "sync",
                    Kind::Standard,
                    Absence::Standard("when a program asks: ZFS's own"),
                    "When its writes are committed: `always`, every write as it is made.",
                ),
                Field::of(
                    redundant_metadata,
                    "redundant_metadata",
                    Kind::Standard,
                    Absence::Standard("all of it: ZFS's own"),
                    "Which of its metadata is kept twice.",
                ),
                Field::of(
                    dedup,
                    "dedup",
                    Kind::Removed,
                    Absence::Nothing(
                        "none: refused wherever it is written, with any value -- atomos offers no \
                            deduplication at all (Q-510)",
                    ),
                    "Refused: ZFS's deduplication, which atomos does not offer at all.",
                ),
            ],
        }
    };
}

/// A compression is one of a closed set of words, its level in the word:
/// what its reader reads, [`Compression::expected`], of the levels
/// [`Compression::ZSTD_LEVELS`] -- held to them by a test, as a word of a
/// const list cannot be made of a number.
impl Shaped for Compression {
    const SHAPE: Shape = Shape::Value(Value::Word(&[
        Word {
            word: "lz4",
            help: "LZ4, which gives up early on what does not compress.",
        },
        Word {
            word: "zstd-1",
            help: "Zstandard at level 1.",
        },
        Word {
            word: "zstd-2",
            help: "Zstandard at level 2.",
        },
        Word {
            word: "zstd-3",
            help: "Zstandard at level 3.",
        },
        Word {
            word: "zstd-4",
            help: "Zstandard at level 4.",
        },
        Word {
            word: "zstd-5",
            help: "Zstandard at level 5.",
        },
        Word {
            word: "zstd-6",
            help: "Zstandard at level 6.",
        },
        Word {
            word: "zstd-7",
            help: "Zstandard at level 7.",
        },
        Word {
            word: "zstd-8",
            help: "Zstandard at level 8.",
        },
        Word {
            word: "zstd-9",
            help: "Zstandard at level 9.",
        },
        Word {
            word: "zstd-10",
            help: "Zstandard at level 10.",
        },
        Word {
            word: "zstd-11",
            help: "Zstandard at level 11.",
        },
        Word {
            word: "zstd-12",
            help: "Zstandard at level 12.",
        },
        Word {
            word: "zstd-13",
            help: "Zstandard at level 13.",
        },
        Word {
            word: "zstd-14",
            help: "Zstandard at level 14.",
        },
        Word {
            word: "zstd-15",
            help: "Zstandard at level 15.",
        },
        Word {
            word: "zstd-16",
            help: "Zstandard at level 16.",
        },
        Word {
            word: "zstd-17",
            help: "Zstandard at level 17.",
        },
        Word {
            word: "zstd-18",
            help: "Zstandard at level 18.",
        },
        Word {
            word: "zstd-19",
            help: "Zstandard at level 19.",
        },
        Word {
            word: "off",
            help: "Not at all: a weakening, acknowledged.",
        },
    ]));
}

impl Shaped for Cached {
    const SHAPE: Shape = {
        let (Some(Self::All | Self::Metadata | Self::None) | None) = None::<Self>;
        Shape::Value(Value::Word(&[
            Word {
                word: "all",
                help: "Its data and its metadata.",
            },
            Word {
                word: "metadata",
                help: "Its metadata alone.",
            },
            Word {
                word: "none",
                help: "Nothing of it.",
            },
        ]))
    };
}

impl Shaped for LogBias {
    const SHAPE: Shape = {
        let (Some(Self::Latency | Self::Throughput) | None) = None::<Self>;
        Shape::Value(Value::Word(&[
            Word {
                word: "latency",
                help: "On the log, at once.",
            },
            Word {
                word: "throughput",
                help: "Straight to the pool, in larger writes.",
            },
        ]))
    };
}

impl Shaped for Direct {
    const SHAPE: Shape = {
        let (Some(Self::Standard | Self::Always | Self::Disabled) | None) = None::<Self>;
        Shape::Value(Value::Word(&[
            Word {
                word: "standard",
                help: "Where a program asks for it.",
            },
            Word {
                word: "always",
                help: "For every read and write.",
            },
            Word {
                word: "disabled",
                help: "Never.",
            },
        ]))
    };
}

impl Shaped for Sync {
    const SHAPE: Shape = {
        let (Some(Self::Standard | Self::Always | Self::Disabled) | None) = None::<Self>;
        Shape::Value(Value::Word(&[
            Word {
                word: "standard",
                help: "When a program asks: ZFS's own, which needs no line.",
            },
            Word {
                word: "always",
                help: "Every write as it is made.",
            },
            Word {
                word: "disabled",
                help: "Never: refused, as a program told its write is kept loses it.",
            },
        ]))
    };
}

impl Shaped for RedundantMetadata {
    const SHAPE: Shape = {
        let (Some(Self::All | Self::Most | Self::Some | Self::None) | None) = None::<Self>;
        Shape::Value(Value::Word(&[
            Word {
                word: "all",
                help: "All of it: ZFS's own, which needs no line.",
            },
            Word {
                word: "most",
                help: "All but the indirect blocks of files' data.",
            },
            Word {
                word: "some",
                help: "The most critical alone.",
            },
            Word {
                word: "none",
                help: "None: refused, as one bad block loses whatever it describes.",
            },
        ]))
    };
}

/// How a dataset's blocks are compressed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Compression {
    /// LZ4, which gives up early on what does not compress.
    Lz4,
    /// Zstandard at a level from 1 to 19.
    Zstd(u8),
    /// Not at all: a weakening, acknowledged.
    Off,
}

impl Compression {
    /// The levels of Zstandard a dataset may be compressed at, zfsprops(7)'s:
    /// the one source of the reader's bounds and what it expects.
    pub const ZSTD_LEVELS: std::ops::RangeInclusive<u8> = 1..=19;

    /// What a field of it expects.
    #[must_use]
    pub fn expected() -> String {
        format!(
            "lz4, zstd-{} to zstd-{}, or off",
            Self::ZSTD_LEVELS.start(),
            Self::ZSTD_LEVELS.end()
        )
    }
}

/// A compression no dataset has.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{0:?} is no compression: {expected}", expected = Compression::expected())]
pub struct Uncompressible(pub String);

impl FromStr for Compression {
    type Err = Uncompressible;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text {
            "lz4" => Ok(Self::Lz4),
            "off" => Ok(Self::Off),
            _ => text
                .strip_prefix("zstd-")
                .filter(|level| !level.starts_with('0'))
                .and_then(|level| level.parse::<u8>().ok())
                .filter(|level| Self::ZSTD_LEVELS.contains(level))
                .map(Self::Zstd)
                .ok_or_else(|| Uncompressible(text.to_owned())),
        }
    }
}

impl<'de> Deserialize<'de> for Compression {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let text = String::deserialize(deserializer)?;
        text.parse()
            .map_err(|why: Uncompressible| D::Error::custom(why))
    }
}

/// What of a dataset a cache keeps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Cached {
    /// Its data and its metadata.
    All,
    /// Its metadata alone.
    Metadata,
    /// Nothing of it.
    None,
}

/// How a dataset's synchronous writes use a log device.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum LogBias {
    /// On the log, at once.
    Latency,
    /// Straight to the pool, in larger writes.
    Throughput,
}

/// Whether a program's direct I/O passes the ARC by.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Direct {
    /// Where a program asks for it.
    Standard,
    /// For every read and write.
    Always,
    /// Never.
    Disabled,
}

/// When a dataset's writes are committed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Sync {
    /// When a program asks: ZFS's own, which needs no line.
    Standard,
    /// Every write as it is made.
    Always,
    /// Never: refused, as a program told its write is kept loses it.
    Disabled,
}

/// Which of a dataset's metadata ZFS keeps twice.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedundantMetadata {
    /// All of it: ZFS's own, which needs no line.
    All,
    /// All but the indirect blocks of files' data.
    Most,
    /// The most critical alone.
    Some,
    /// None: refused, as one bad block loses whatever it describes.
    None,
}

impl RedundantMetadata {
    /// The word a file writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Most => "most",
            Self::Some => "some",
            Self::None => "none",
        }
    }
}

/// The field each property of the block is said at.
fn field(property: &str) -> String {
    format!("pools.datasets.zfs.{property}")
}

/// Check a dataset's `zfs` block on its own terms.
///
/// # Errors
///
/// [`Error::Invalid`] at an empty block, a size out of its range, a
/// `copies` of one or more than three, ZFS's own `sync` or
/// `redundant_metadata` written, `sync: disabled` and `redundant_metadata:
/// none`.
pub fn validate(path: &str, block: &Spanned<Properties>) -> Result<(), Error> {
    let Some(refused) = refused(block) else {
        return Ok(());
    };
    Err(Invalid {
        path: path.to_owned(),
        location: refused.location,
        field: field(refused.property),
        problem: refused.problem.to_owned(),
        expected: refused.expected.to_owned(),
        found: refused.found,
        remedy: "zfs is for what atomos has no word for: copies, sync and redundant_metadata, \
                 which guard the data, are written only to raise them past ZFS's own, and a size \
                 only as ZFS writes blocks (decision 0100, zfs-tuning §10)"
            .to_owned(),
    }
    .at())
}

/// A property of the block refused: where it is written, which, why, what
/// it takes, and what was written.
struct Refused {
    location: crate::error::Location,
    property: &'static str,
    problem: &'static str,
    expected: &'static str,
    found: String,
}

/// The first property of the block refused, in its order, or the block
/// itself where it says nothing.
fn refused(block: &Spanned<Properties>) -> Option<Refused> {
    let properties = &block.value;
    if properties.is_empty() {
        return Some(Refused {
            location: at(block),
            property: "",
            problem: "an empty zfs block says nothing",
            expected: "at least one property",
            found: "{}".to_owned(),
        });
    }
    sizes(properties)
        .or_else(|| copies(properties))
        .or_else(|| sync(properties))
        .or_else(|| metadata(properties))
}

/// A `recordsize` that is no block size ZFS writes, or a
/// `special_small_blocks` past the largest.
fn sizes(properties: &Properties) -> Option<Refused> {
    if let Some(record) = &properties.recordsize {
        let bytes = record.value.bytes();
        if !bytes.is_power_of_two() || !(SMALLEST_RECORD..=LARGEST_BLOCK).contains(&bytes) {
            return Some(Refused {
                location: at(record),
                property: "recordsize",
                problem: "not a block size ZFS writes",
                expected: "a power of two from 512B to 16MiB",
                found: record.value.to_string(),
            });
        }
    }
    let small = properties
        .special_small_blocks
        .as_ref()
        .filter(|small| small.value.bytes() > LARGEST_BLOCK)?;
    Some(Refused {
        location: at(small),
        property: "special_small_blocks",
        problem: "larger than the largest block ZFS writes",
        expected: "up to 16MiB",
        found: small.value.to_string(),
    })
}

/// A `copies` that lowers or says ZFS's own, or more than ZFS keeps.
fn copies(properties: &Properties) -> Option<Refused> {
    let copies = properties
        .copies
        .as_ref()
        .filter(|copies| !(2..=3).contains(&copies.value))?;
    Some(Refused {
        location: at(copies),
        property: "copies",
        problem: if copies.value == 1 {
            "ZFS's own written: every block is kept once beyond the pool's redundancy without it"
        } else {
            "more copies than ZFS keeps"
        },
        expected: "2 or 3: copies are only ever raised",
        found: copies.value.to_string(),
    })
}

/// A `sync` other than `always`.
fn sync(properties: &Properties) -> Option<Refused> {
    let sync = properties.sync.as_ref()?;
    let (problem, found) = match sync.value {
        Sync::Always => return None,
        Sync::Standard => (
            "ZFS's own written: a write is committed when its program asks without it",
            "standard",
        ),
        Sync::Disabled => (
            "a program told its write is kept would lose it in a power cut: refused, never \
             acknowledged (zfs-tuning §10.3)",
            "disabled",
        ),
    };
    Some(Refused {
        location: at(sync),
        property: "sync",
        problem,
        expected: "always",
        found: found.to_owned(),
    })
}

/// A `redundant_metadata` other than `most` or `some`.
fn metadata(properties: &Properties) -> Option<Refused> {
    let metadata = properties.redundant_metadata.as_ref()?;
    let problem = match metadata.value {
        RedundantMetadata::Most | RedundantMetadata::Some => return None,
        RedundantMetadata::All => "ZFS's own written: all metadata is kept twice without it",
        RedundantMetadata::None => {
            "one bad block of metadata would lose everything it describes: refused, never \
             acknowledged (zfs-tuning §10.3)"
        }
    };
    Some(Refused {
        location: at(metadata),
        property: "redundant_metadata",
        problem,
        expected: "most or some, acknowledged",
        found: metadata.value.word().to_owned(),
    })
}

impl Properties {
    /// Whether it says nothing: no property written.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.recordsize.is_none()
            && self.compression.is_none()
            && self.primarycache.is_none()
            && self.secondarycache.is_none()
            && self.logbias.is_none()
            && self.special_small_blocks.is_none()
            && self.quota.is_none()
            && self.refquota.is_none()
            && self.direct.is_none()
            && self.copies.is_none()
            && self.sync.is_none()
            && self.redundant_metadata.is_none()
    }
}

impl Properties {
    /// Each property written, by OpenZFS's own name and in the spelling
    /// `zfs set` takes (zfsprops(7); the coordinator's C51-b (4): a passed-
    /// through allow-list speaks the tool's language), in the block's order:
    /// a size in bytes, every other value its word.
    #[must_use]
    pub fn written(&self) -> Vec<(&'static str, String)> {
        let size = |size: &Option<Spanned<Size>>| {
            size.as_ref()
                .map(|written| written.value.bytes().to_string())
        };
        let cached = |cached: &Option<Spanned<Cached>>| {
            cached
                .as_ref()
                .map(|written| written.value.word().to_owned())
        };
        [
            ("recordsize", size(&self.recordsize)),
            (
                "compression",
                self.compression
                    .as_ref()
                    .map(|written| written.value.word()),
            ),
            ("primarycache", cached(&self.primarycache)),
            ("secondarycache", cached(&self.secondarycache)),
            (
                "logbias",
                self.logbias
                    .as_ref()
                    .map(|written| written.value.word().to_owned()),
            ),
            ("special_small_blocks", size(&self.special_small_blocks)),
            ("quota", size(&self.quota)),
            ("refquota", size(&self.refquota)),
            (
                "direct",
                self.direct
                    .as_ref()
                    .map(|written| written.value.word().to_owned()),
            ),
            (
                "copies",
                self.copies
                    .as_ref()
                    .map(|written| written.value.to_string()),
            ),
            (
                "sync",
                self.sync
                    .as_ref()
                    .map(|written| written.value.word().to_owned()),
            ),
            (
                "redundant_metadata",
                self.redundant_metadata
                    .as_ref()
                    .map(|written| written.value.word().to_owned()),
            ),
        ]
        .into_iter()
        .filter_map(|(property, value)| Some((property, value?)))
        .collect()
    }
}

impl Compression {
    /// The word ZFS and a file write it with: `lz4`, `zstd-<level>`, `off`.
    #[must_use]
    pub fn word(self) -> String {
        match self {
            Self::Lz4 => "lz4".to_owned(),
            Self::Zstd(level) => format!("zstd-{level}"),
            Self::Off => "off".to_owned(),
        }
    }
}

impl Cached {
    /// The word ZFS and a file write it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Metadata => "metadata",
            Self::None => "none",
        }
    }
}

impl LogBias {
    /// The word ZFS and a file write it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Latency => "latency",
            Self::Throughput => "throughput",
        }
    }
}

impl Direct {
    /// The word ZFS and a file write it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::Always => "always",
            Self::Disabled => "disabled",
        }
    }
}

impl Sync {
    /// The word ZFS and a file write it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Standard => "standard",
            Self::Always => "always",
            Self::Disabled => "disabled",
        }
    }
}

/// The weakenings a dataset's `zfs` block writes, each a finding held until
/// acknowledged (Q-479), of the dataset `<pool>/<name>`: `compression:
/// off`, and `redundant_metadata` lowered.
#[must_use]
pub fn weakenings(dataset: &str, block: &Spanned<Properties>) -> Vec<Warning> {
    let properties = &block.value;
    let mut out = Vec::new();
    if let Some(off) = properties
        .compression
        .as_ref()
        .filter(|compression| compression.value == Compression::Off)
    {
        out.push(
            Warning::held(
                &warnings::DATASET_UNCOMPRESSED,
                format!("{dataset}: compression off"),
                format!(
                    "the dataset {dataset} is written uncompressed (pools.datasets.zfs.compression, \
                     line {}): LZ4 gives up early on what does not compress, so this saves no \
                     time and costs every block that would have",
                    off.defined.line()
                ),
            )
            .at(field("compression"), at(off))
            .of(dataset),
        );
    }
    if let Some(lowered) = properties.redundant_metadata.as_ref().filter(|metadata| {
        matches!(
            metadata.value,
            RedundantMetadata::Most | RedundantMetadata::Some
        )
    }) {
        out.push(
            Warning::held(
                &warnings::DATASET_METADATA_LESS_REDUNDANT,
                format!("{dataset}: redundant_metadata {}", lowered.value.word()),
                format!(
                    "the dataset {dataset} keeps {} of its metadata twice \
                     (pools.datasets.zfs.redundant_metadata, line {}), not all: a bad block of \
                     what is kept once loses the data it describes, for a few per cent of \
                     writes",
                    lowered.value.word(),
                    lowered.defined.line()
                ),
            )
            .at(field("redundant_metadata"), at(lowered))
            .of(dataset),
        );
    }
    out
}

#[cfg(test)]
pub(super) mod tests {
    use atomos_yaml::Spanned;
    use proptest::prelude::{prop_assert, prop_assert_eq, proptest};

    use super::{
        Cached, Compression, Described, Direct, LogBias, Properties, RedundantMetadata, Shape,
        Shaped, Size, Sync, Value, validate, weakenings,
    };
    use crate::schema::removed::{Deduplication, Removal};

    fn block(text: &str) -> Result<Spanned<Properties>, String> {
        atomos_yaml::read(text).map_err(|error| atomos_error::said(&error))
    }

    /// The value written, where it is.
    fn value<T: Copy>(written: Option<&Spanned<T>>) -> Option<T> {
        written.map(|written| written.value)
    }

    fn checked(text: &str) -> Result<Spanned<Properties>, String> {
        let block = block(text)?;
        validate("p", &block).map_err(|error| atomos_error::said(&error))?;
        Ok(block)
    }

    /// The allow-list of zfs-tuning §10.3, column by column: what is
    /// taken, what is refused, what is acknowledged.
    #[test]
    fn the_allow_list_takes_refuses_and_holds_what_the_research_says() {
        // Taken as written (equivalence classes of the "allowed" column).
        let taken = checked(
            "recordsize: 64KiB\ncompression: zstd-3\nprimarycache: metadata\nsecondarycache: \
             none\nlogbias: throughput\nspecial_small_blocks: 32KiB\nquota: 1TiB\nrefquota: \
             512GiB\ndirect: always\ncopies: 2\nsync: always\n",
        )
        .expect("taken");
        let properties = &taken.value;
        let size = |size: &Option<Spanned<Size>>| size.as_ref().map(|size| size.value.bytes());
        assert_eq!(
            (
                size(&properties.recordsize),
                size(&properties.special_small_blocks),
                size(&properties.quota),
                size(&properties.refquota),
            ),
            (
                Some(64 << 10),
                Some(32 << 10),
                Some(1 << 40),
                Some(512 << 30)
            )
        );
        assert_eq!(
            value(properties.compression.as_ref()),
            Some(Compression::Zstd(3))
        );
        assert_eq!(
            value(properties.primarycache.as_ref()),
            Some(Cached::Metadata)
        );
        assert_eq!(
            value(properties.secondarycache.as_ref()),
            Some(Cached::None)
        );
        assert_eq!(
            value(properties.logbias.as_ref()),
            Some(LogBias::Throughput)
        );
        assert_eq!(value(properties.direct.as_ref()), Some(Direct::Always));
        assert_eq!(value(properties.copies.as_ref()), Some(2));
        assert_eq!(value(properties.sync.as_ref()), Some(Sync::Always));
        assert!(!properties.is_empty());
        assert_eq!(weakenings("data/odd", &taken), []);
        // The other value of each choice.
        let others = checked(
            "compression: lz4\nprimarycache: all\nsecondarycache: all\nlogbias: latency\n\
             direct: standard\n",
        )
        .expect("taken")
        .value;
        assert_eq!(
            (
                value(others.compression.as_ref()),
                value(others.primarycache.as_ref()),
                value(others.secondarycache.as_ref()),
                value(others.logbias.as_ref()),
                value(others.direct.as_ref()),
            ),
            (
                Some(Compression::Lz4),
                Some(Cached::All),
                Some(Cached::All),
                Some(LogBias::Latency),
                Some(Direct::Standard),
            )
        );
        let disabled = checked("direct: disabled\n").expect("taken").value;
        assert_eq!(value(disabled.direct.as_ref()), Some(Direct::Disabled));
        // Acknowledged: compression off, metadata kept twice in part.
        let weakened = checked("compression: off\nredundant_metadata: most\n").expect("taken");
        let held: Vec<&str> = weakenings("data/odd", &weakened)
            .iter()
            .map(crate::warnings::Warning::id)
            .collect();
        assert_eq!(
            held,
            ["dataset-uncompressed", "dataset-metadata-less-redundant"]
        );
        let some = checked("redundant_metadata: some\n").expect("taken");
        assert_eq!(
            weakenings("data/odd", &some)[0].subject.as_deref(),
            Some("data/odd")
        );
    }

    /// The allow-list's refusals (zfs-tuning §10.3, the "refused"
    /// column and ZFS's own written): each with its reason and the value as
    /// written.
    #[test]
    fn what_the_allow_list_refuses_is_said_with_why_and_what_was_written() {
        // Refused: each with its reason, at its line.
        for (text, said) in [
            ("sync: disabled\n", "power cut"),
            ("sync: standard\n", "ZFS's own written"),
            ("redundant_metadata: none\n", "one bad block"),
            ("redundant_metadata: all\n", "ZFS's own written"),
            ("copies: 1\n", "ZFS's own written"),
            ("copies: 4\n", "more copies"),
            ("recordsize: 96KiB\n", "not a block size"),
            ("recordsize: 32MiB\n", "not a block size"),
            ("recordsize: 256B\n", "not a block size"),
            ("special_small_blocks: 32MiB\n", "larger than"),
            ("{}\n", "says nothing"),
        ] {
            let why = checked(text).expect_err(text);
            assert!(why.contains(said), "{text}: {why}");
            // And what was written, as it was written.
            let written = text.trim_end().rsplit(": ").next().unwrap_or(text);
            assert!(why.contains(written), "{text}: {why}");
        }
        // Keys the allow-list does not take, atomos's own among them, and
        // deduplication with any value (Q-510).
        for text in ["mountpoint: /x\n", "encryption: off\n", "checksum: off\n"] {
            let why = block(text).expect_err(text);
            assert!(why.contains("recordsize"), "{text}: {why}");
        }
        for text in ["dedup: on\n", "dedup: off\n", "dedup:\n"] {
            let why = block(text).expect_err(text);
            assert!(why.contains(Deduplication::WHY), "{text}: {why}");
        }
    }

    /// The names the pinned OpenZFS lists of a filesystem's properties,
    /// `zfs get -H -o property all` as a machine of the pinned release
    /// printed them (atomos-config tests/fixtures/openzfs).
    pub(crate) fn openzfs_s_names() -> Vec<&'static str> {
        include_str!("../../../tests/fixtures/openzfs/dataset-properties")
            .lines()
            .filter(|line| !line.starts_with('#') && !line.is_empty())
            .collect()
    }

    /// Verifies: acts-r6 and S-WORD-3 (the allow-list's keys are ZFS's own:
    /// each the name of a property of the pinned OpenZFS, as `zfs get`
    /// shows it). Technique: exhaustive over the allow-list, with its
    /// breakers. Oracle: tool output -- `zfs get -H -o property all` of
    /// OpenZFS 2.4.5 on the pooled machine.
    #[test]
    fn every_key_of_the_allow_list_is_a_property_the_pinned_openzfs_names() {
        let names = openzfs_s_names();
        // A block that writes every key the allow-list takes.
        let every = checked(
            "recordsize: 64KiB\ncompression: zstd-3\nprimarycache: metadata\nsecondarycache: \
             none\nlogbias: throughput\nspecial_small_blocks: 32KiB\nquota: 1TiB\nrefquota: \
             512GiB\ndirect: always\ncopies: 2\nsync: always\nredundant_metadata: most\n",
        )
        .expect("taken")
        .value
        .written();
        assert_eq!(
            every.len(),
            12,
            "a key the block takes is left out: {every:?}"
        );
        for (key, _) in every.iter().chain(&[("dedup", String::new())]) {
            assert!(
                names.contains(key),
                "{key} is no property of the pinned OpenZFS"
            );
        }
        // The breakers: a name of atomos's own, a spelling of another tool's,
        // and OpenZFS's own short name, which `zfs get` never lists.
        for invented in ["cache", "record_size", "recsize", "compress"] {
            assert!(!names.contains(&invented), "{invented}");
        }
    }

    #[test]
    fn a_compression_is_lz4_a_zstandard_level_or_off() {
        // Boundaries of the Zstandard levels.
        for (text, read) in [
            ("lz4", Some(Compression::Lz4)),
            ("off", Some(Compression::Off)),
            ("zstd-1", Some(Compression::Zstd(1))),
            ("zstd-19", Some(Compression::Zstd(19))),
            ("zstd-0", None),
            ("zstd-20", None),
            ("zstd-01", None),
            ("zstd", None),
            ("gzip", None),
        ] {
            assert_eq!(text.parse::<Compression>().ok(), read, "{text}");
        }
        assert!(
            block("compression: gzip\n")
                .expect_err("refused")
                .contains(&Compression::expected())
        );
    }

    /// Verifies: S-VALUE-1. Technique: boundary. Oracle: reference.
    ///
    /// The words the schema lists for a compression are those its reader
    /// reads, of the one bounds of the levels: each word is read, the
    /// levels beyond either bound are not, and the help an editor shows
    /// says what the reader expects.
    #[test]
    fn each_word_of_a_compression_is_read_and_no_level_beyond_them() {
        let every: Vec<String> = std::iter::once("lz4".to_owned())
            .chain(Compression::ZSTD_LEVELS.map(|level| format!("zstd-{level}")))
            .chain(std::iter::once("off".to_owned()))
            .collect();
        assert!(matches!(
            <Compression as Shaped>::SHAPE,
            Shape::Value(Value::Word(words))
                if words.iter().map(|word| word.word).eq(every.iter().map(String::as_str))
        ));
        for word in &every {
            assert!(word.parse::<Compression>().is_ok(), "{word}");
        }
        for beyond in [
            Compression::ZSTD_LEVELS.start() - 1,
            Compression::ZSTD_LEVELS.end() + 1,
        ] {
            assert!(
                format!("zstd-{beyond}").parse::<Compression>().is_err(),
                "{beyond}"
            );
        }
        assert!(Properties::BLOCK.fields.iter().any(
            |field| field.key == "compression" && field.help.contains(&Compression::expected())
        ));
    }

    /// Verifies: S-WORD-3. Technique: exhaustive. Oracle: specification.
    ///
    /// The specification is the schema's own list of words for each key,
    /// which are OpenZFS's spellings (the coordinator's C51-b (4)). Each
    /// word a `zfs` block reads is the word it gives ZFS: a key written
    /// with any word of its list is given as the same key and the same
    /// word, never another spelling. Breaker: a `word` that answers
    /// another spelling for one value.
    #[test]
    fn each_word_a_dataset_s_block_reads_is_the_word_it_gives_zfs() {
        fn words(shape: Shape) -> Vec<&'static str> {
            let Shape::Value(Value::Word(words)) = shape else {
                panic!("a closed set of words");
            };
            words.iter().map(|word| word.word).collect()
        }
        let keys = [
            ("compression", words(<Compression as Shaped>::SHAPE)),
            ("primarycache", words(<Cached as Shaped>::SHAPE)),
            ("secondarycache", words(<Cached as Shaped>::SHAPE)),
            ("logbias", words(<LogBias as Shaped>::SHAPE)),
            ("direct", words(<Direct as Shaped>::SHAPE)),
            ("sync", words(<Sync as Shaped>::SHAPE)),
            (
                "redundant_metadata",
                words(<RedundantMetadata as Shaped>::SHAPE),
            ),
        ];
        for (key, words) in keys {
            assert!(words.len() > 1, "{key}: {words:?}");
            for word in words {
                assert_eq!(
                    block(&format!("{key}: {word}\n"))
                        .expect("read")
                        .value
                        .written(),
                    vec![(key, word.to_owned())],
                    "{key}: {word}"
                );
            }
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// A recordsize is taken exactly where it is a power of two from
        /// 512 B to 16 MiB (oracle: zfsprops(7)).
        #[test]
        fn a_recordsize_is_taken_where_zfs_writes_blocks_of_it(bytes in 1u64..(64 << 20)) {
            let taken = checked(&format!("recordsize: {bytes}B\n")).is_ok();
            prop_assert_eq!(
                taken,
                bytes.is_power_of_two() && (512..=(16 << 20)).contains(&bytes)
            );
        }

        /// Every Zstandard level from 1 to 19 is read as that level.
        #[test]
        fn a_zstandard_level_is_read_as_itself(level in 1u8..=19) {
            let written = format!("zstd-{level}");
            prop_assert!(written.parse::<Compression>() == Ok(Compression::Zstd(level)));
        }
    }
}
