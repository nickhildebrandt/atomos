// SPDX-License-Identifier: Apache-2.0

//! Intel's microcode updates, as a file of Intel's release holds them and as
//! the kernel's early loader reads them: one update after another, each a
//! header of [`HEADER`] bytes, its data, and where it serves more processors
//! than its header names, an extended signature table (Intel SDM Vol. 3A,
//! "Microcode Update Facilities"; Linux 7.3.10,
//! `arch/x86/kernel/cpu/microcode/intel.c`).
//!
//! [`read`] takes a file whole or refuses it, by the kernel's own
//! `intel_microcode_sanity_check()` and `scan_microcode()`: a header and a
//! loader version of 1, a data size that fits the total, an extended table
//! of a header and whole signatures whose count is its size, every checksum
//! zero, and nothing left over after the last update. The kernel's early
//! loader loads nothing from a blob with one update it refuses
//! (`scan_microcode()` returns none where its scan stopped short), so a
//! file refused here is one whose every update the machine would go without.
//!
//! What an update serves is a [`Signature`]: the processor's CPUID leaf 1
//! signature, compared whole, and the platforms it is for, a mask of the
//! processor's platform id (`MSR_IA32_PLATFORM_ID` bits 52-50), an empty
//! mask serving every platform (`cpu_signatures_match()`).

use std::fmt;

/// The bytes of an update's header.
pub const HEADER: usize = 48;

/// The bytes of an extended signature table's header: its count, its
/// checksum and three reserved words.
const EXTENDED_HEADER: u64 = 20;

/// The bytes of one extended signature: the signature, its platforms and
/// its checksum.
const EXTENDED_SIGNATURE: u64 = 12;

/// The data an update has where its header says 0 (`DEFAULT_UCODE_DATASIZE`).
const DEFAULT_DATA: u64 = 2000;

/// The header's version the kernel loads as microcode
/// (`MC_HEADER_TYPE_MICROCODE`), and the one loader version it knows.
const VERSION: u32 = 1;

/// The bit of a revision that marks Intel's debug microcode, which the
/// kernel counts as old whatever its number (`cpu_has_old_microcode()`).
pub const DEBUG: u32 = 1 << 31;

/// How many platform ids a processor may have: three bits of
/// `MSR_IA32_PLATFORM_ID`.
pub const PLATFORMS: u8 = 8;

/// A processor as CPUID's leaf 1 names it: its family, model and stepping,
/// each as the kernel works it out of the signature (`x86_family()`,
/// `x86_model()`, `x86_stepping()`, `arch/x86/lib/cpu.c`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Processor {
    /// The family: the base family, with the extended family added where
    /// the base is 15.
    pub family: u16,
    /// The model: the base model, with the extended model above it from
    /// family 6 on.
    pub model: u16,
    /// The stepping, 0 to 15.
    pub stepping: u8,
}

impl Processor {
    /// The processor the signature `cpuid` names.
    #[must_use]
    pub fn of(cpuid: u32) -> Self {
        let base = bits(cpuid, 8, 4);
        let family = if base == 0xf {
            base + bits(cpuid, 20, 8)
        } else {
            base
        };
        let mut model = bits(cpuid, 4, 4);
        if family >= 6 {
            model |= bits(cpuid, 16, 4) << 4;
        }
        Self {
            family,
            model,
            stepping: u8::try_from(bits(cpuid, 0, 4)).unwrap_or_default(),
        }
    }

    /// The signature a processor of the standard type (CPUID's processor
    /// type 0, every processor Intel sells today) reports, where its
    /// family, model and stepping can be written in one: none for a family
    /// above 270, a model above 15 below family 6 or above 255, or a
    /// stepping above 15, which no signature holds.
    #[must_use]
    pub fn cpuid(self) -> Option<u32> {
        let (family, model) = (u32::from(self.family), u32::from(self.model));
        let (base_family, extended_family) = if family < 0xf {
            (family, 0)
        } else {
            (0xf, family - 0xf)
        };
        let (base_model, extended_model) = if family >= 6 {
            (model & 0xf, model >> 4)
        } else {
            (model, 0)
        };
        (extended_family <= 0xff
            && base_model <= 0xf
            && extended_model <= 0xf
            && self.stepping <= 0xf)
            .then_some(
                extended_family << 20
                    | extended_model << 16
                    | base_family << 8
                    | base_model << 4
                    | u32::from(self.stepping),
            )
    }
}

/// As Intel's release names its file: family, model and stepping, each two
/// hexadecimal digits (`06-8e-09`).
impl fmt::Display for Processor {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "{:02x}-{:02x}-{:02x}",
            self.family, self.model, self.stepping
        )
    }
}

/// `width` bits of `word` from bit `from` on.
fn bits(word: u32, from: u32, width: u32) -> u16 {
    u16::try_from((word >> from) & ((1 << width) - 1)).unwrap_or_default()
}

/// What an update serves: a processor's signature and its platforms.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Signature {
    /// CPUID leaf 1's signature, as the header writes it.
    pub cpuid: u32,
    /// The platforms, a bit for each platform id; none: every platform.
    pub platforms: u32,
}

impl Signature {
    /// Whether the kernel loads an update of this signature on `processor`
    /// of the standard type, of the platform id `platform`
    /// (`cpu_signatures_match()`): the same signature, and the platform in
    /// the mask, or no mask at all. A platform id is one of [`PLATFORMS`]:
    /// one beyond them is no processor's, and none serves it.
    #[must_use]
    pub fn serves(&self, processor: Processor, platform: u8) -> bool {
        processor.cpuid() == Some(self.cpuid)
            && platform < PLATFORMS
            && (self.platforms == 0 || self.platforms & (1 << platform) != 0)
    }
}

/// One update of a file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Update {
    /// The revision it brings the processor to.
    pub revision: u32,
    /// Its header's signature first, then each of its extended table.
    pub signatures: Vec<Signature>,
}

/// Whether the revision `revision` is of Intel's debug microcode
/// ([`DEBUG`]).
#[must_use]
pub fn debug(revision: u32) -> bool {
    revision & DEBUG != 0
}

atomos_error::error! {
    /// A file the kernel's loader would refuse: where, and why.
    #[error("the update at byte {at}: {problem}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct Unread {
        /// The byte the update starts at.
        pub at: usize,
        /// What is wrong with it.
        pub problem: Malformed,
    }
}

atomos_error::error! {
    /// What an update is not, each a refusal of the kernel's loader.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Malformed {
        /// No update at all.
        #[error("the file holds no update")]
        Empty,
        /// Bytes left that are no header.
        #[error("{0} bytes are left, fewer than a header's 48")]
        Short(usize),
        /// A data size the total does not hold with the header.
        #[error("its data of {data} bytes and its header do not fit its total of {total}")]
        Sizes {
            /// The data's bytes, as the kernel takes them.
            data: u64,
            /// The update's bytes, as the kernel takes them.
            total: u64,
        },
        /// A header or loader version the kernel does not load as microcode.
        #[error(
            "its header version is {header} and its loader version {loader}, where the kernel loads 1 and 1"
        )]
        Version {
            /// The header's version.
            header: u32,
            /// The loader's version.
            loader: u32,
        },
        /// An update that runs past the file's end.
        #[error("its {total} bytes run past the {left} the file has left")]
        Beyond {
            /// The update's bytes.
            total: u64,
            /// What the file has left.
            left: usize,
        },
        /// An extended signature table that is no header and whole
        /// signatures, or whose count is not its size.
        #[error(
            "its extended signature table of {size} bytes is not a header and the signatures its count names"
        )]
        Extended {
            /// The table's bytes.
            size: u64,
        },
        /// An extended signature table that does not sum to zero.
        #[error("its extended signature table's checksum does not hold")]
        ExtendedChecksum,
        /// A header and data that do not sum to zero.
        #[error("its checksum does not hold")]
        Checksum,
        /// An extended signature whose checksum does not stand for the
        /// header's.
        #[error("its extended signature {0}'s checksum does not hold")]
        SignatureChecksum(usize),
    }
}

/// Every update of the file `bytes`, in its order.
///
/// # Errors
///
/// [`Unread`] for the first update the kernel's loader would refuse, or an
/// empty file.
pub fn read(bytes: &[u8]) -> Result<Vec<Update>, Unread> {
    if bytes.is_empty() {
        return Err(Unread {
            at: 0,
            problem: Malformed::Empty,
        });
    }
    let mut updates = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let rest = &bytes[at..];
        let (update, total) = one(rest).map_err(|problem| Unread { at, problem })?;
        updates.push(update);
        at += total;
    }
    Ok(updates)
}

/// The update `rest` starts with, and its bytes.
fn one(rest: &[u8]) -> Result<(Update, usize), Malformed> {
    if rest.len() < HEADER {
        return Err(Malformed::Short(rest.len()));
    }
    let word = |at: u64| -> u32 {
        usize::try_from(at)
            .ok()
            .and_then(|at| rest.get(at..at.checked_add(4)?))
            .and_then(|four| four.try_into().ok())
            .map_or(0, u32::from_le_bytes)
    };
    let (header, revision, cpuid, checksum) = (word(0), word(4), word(12), word(16));
    let (loader, platforms, data_field, total_field) = (word(20), word(24), word(28), word(32));
    let data = if data_field == 0 {
        DEFAULT_DATA
    } else {
        u64::from(data_field)
    };
    let total = if data_field == 0 {
        DEFAULT_DATA + HEADER as u64
    } else {
        u64::from(total_field)
    };
    if data + HEADER as u64 > total {
        return Err(Malformed::Sizes { data, total });
    }
    if header != VERSION || loader != VERSION {
        return Err(Malformed::Version { header, loader });
    }
    let whole = usize::try_from(total)
        .ok()
        .filter(|&whole| whole <= rest.len())
        .ok_or(Malformed::Beyond {
            total,
            left: rest.len(),
        })?;
    let sum = |from: u64, bytes: u64| {
        (0..bytes / 4).fold(0_u32, |sum, index| sum.wrapping_add(word(from + index * 4)))
    };
    let mut signatures = vec![Signature { cpuid, platforms }];
    let extended = total - HEADER as u64 - data;
    if extended != 0 {
        let table = HEADER as u64 + data;
        let count = u64::from(word(table));
        if extended < EXTENDED_HEADER
            || !(extended - EXTENDED_HEADER).is_multiple_of(EXTENDED_SIGNATURE)
            || extended != EXTENDED_HEADER + count * EXTENDED_SIGNATURE
        {
            return Err(Malformed::Extended { size: extended });
        }
        if sum(table, extended) != 0 {
            return Err(Malformed::ExtendedChecksum);
        }
        for index in 0..count {
            let at = table + EXTENDED_HEADER + index * EXTENDED_SIGNATURE;
            signatures.push(Signature {
                cpuid: word(at),
                platforms: word(at + 4),
            });
        }
    }
    if sum(0, HEADER as u64 + data) != 0 {
        return Err(Malformed::Checksum);
    }
    let own = cpuid.wrapping_add(platforms).wrapping_add(checksum);
    for (index, at) in (0..extended.saturating_sub(EXTENDED_HEADER) / EXTENDED_SIGNATURE)
        .map(|index| HEADER as u64 + data + EXTENDED_HEADER + index * EXTENDED_SIGNATURE)
        .enumerate()
    {
        let theirs = word(at)
            .wrapping_add(word(at + 4))
            .wrapping_add(word(at + 8));
        if own != theirs {
            return Err(Malformed::SignatureChecksum(index));
        }
    }
    Ok((
        Update {
            revision,
            signatures,
        },
        whole,
    ))
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{HEADER, Malformed, PLATFORMS, Processor, Signature, Unread, Update, debug, read};

    /// An update of `data` bytes of data for the signature `cpuid` on
    /// `platforms`, at `revision`, with an extended signature for each of
    /// `more`: every field as Intel's tools write it and every checksum
    /// made to hold, as the kernel's loader sums them.
    fn written(
        (cpuid, platforms, revision): (u32, u32, u32),
        data: u32,
        more: &[(u32, u32)],
    ) -> Vec<u8> {
        let extended = if more.is_empty() {
            0
        } else {
            20 + 12 * u32::try_from(more.len()).expect("a count")
        };
        let mut words = vec![
            1,
            revision,
            0x2026_1110,
            cpuid,
            0,
            1,
            platforms,
            data,
            48 + data + extended,
            0,
            0,
            0,
        ];
        words.extend((0..data / 4).map(|index| index.wrapping_mul(0x9e37_79b9)));
        let sum = words
            .iter()
            .fold(0_u32, |sum, word| sum.wrapping_add(*word));
        words[4] = 0_u32.wrapping_sub(sum);
        if !more.is_empty() {
            let own = cpuid.wrapping_add(platforms).wrapping_add(words[4]);
            let mut table = vec![u32::try_from(more.len()).expect("a count"), 0, 0, 0, 0];
            for (cpuid, platforms) in more {
                table.extend([
                    *cpuid,
                    *platforms,
                    own.wrapping_sub(cpuid.wrapping_add(*platforms)),
                ]);
            }
            let sum = table
                .iter()
                .fold(0_u32, |sum, word| sum.wrapping_add(*word));
            table[1] = 0_u32.wrapping_sub(sum);
            words.extend(table);
        }
        words.iter().flat_map(|word| word.to_le_bytes()).collect()
    }

    /// The problem `bytes` are refused for, at `at`.
    fn refused(bytes: &[u8], at: usize) -> Malformed {
        match read(bytes) {
            Err(Unread { at: there, problem }) if there == at => problem,
            other => panic!("not refused at {at}: {other:?}"),
        }
    }

    /// `bytes` with the word at `at` set to `word`.
    fn with_word(mut bytes: Vec<u8>, at: usize, word: u32) -> Vec<u8> {
        bytes[at..at + 4].copy_from_slice(&word.to_le_bytes());
        bytes
    }

    /// Requirement: M8.45 as decision 0416 is amended, the reader takes
    /// what the kernel's early loader takes -- updates one after another,
    /// a header's signature and each of an extended table, and the default
    /// sizes of a header that gives none. Technique: equivalence
    /// partitioning over a file's forms. Oracle: the kernel's
    /// `get_totalsize()`, `intel_microcode_get_datasize()` and
    /// `intel_find_matching_signature()`, Linux 7.3.10's intel.c:114-172.
    #[test]
    fn a_file_is_read_update_by_update_with_every_signature() {
        let first = written((0x806ec, 0x94, 0x100), 16, &[]);
        let second = written(
            (0x906ea, 0x22, 0xf8),
            8,
            &[(0x906eb, 0x02), (0x906ec, 0x22)],
        );
        let both = [first.as_slice(), second.as_slice()].concat();
        let signature = |cpuid, platforms| Signature { cpuid, platforms };
        assert_eq!(
            read(&both).expect("two updates"),
            vec![
                Update {
                    revision: 0x100,
                    signatures: vec![signature(0x806ec, 0x94)],
                },
                Update {
                    revision: 0xf8,
                    signatures: vec![
                        signature(0x906ea, 0x22),
                        signature(0x906eb, 0x02),
                        signature(0x906ec, 0x22),
                    ],
                },
            ]
        );
        // A header that gives no data size has 2,000 bytes of data and
        // 2,048 in all, whatever its total says.
        let default = with_word(written((0x6a1, 0, 7), 2000, &[]), 28, 0);
        let default = with_word(default, 32, 0);
        let sum = default
            .chunks(4)
            .map(|word| u32::from_le_bytes(word.try_into().expect("a word")))
            .fold(0_u32, u32::wrapping_add);
        let default = with_word(default.clone(), 16, {
            let checksum = u32::from_le_bytes(default[16..20].try_into().expect("a word"));
            checksum.wrapping_sub(sum)
        });
        assert_eq!(default.len(), 2048);
        let read = read(&default).expect("a default update");
        assert_eq!((read.len(), read[0].revision), (1, 7));
    }

    /// Requirement: the reader refuses what the kernel's loader refuses,
    /// each form named. Technique: equivalence partitioning, one breaker a
    /// class. Oracle: `intel_microcode_sanity_check()` and
    /// `scan_microcode()`, Linux 7.3.10's intel.c:189-286 and :333-375.
    #[test]
    fn each_update_the_kernel_refuses_is_refused_by_its_name() {
        let good = written((0x806ec, 0x94, 0x100), 16, &[]);
        let extended = written((0x906ea, 0x22, 0xf8), 8, &[(0x906eb, 0x02)]);
        assert_eq!(refused(&[], 0), Malformed::Empty);
        assert_eq!(
            refused(&[good.as_slice(), &[0; 47]].concat(), good.len()),
            Malformed::Short(47)
        );
        assert_eq!(
            refused(&with_word(good.clone(), 32, 48 + 12), 0),
            Malformed::Sizes {
                data: 16,
                total: 60
            }
        );
        assert_eq!(
            refused(&with_word(good.clone(), 0, 2), 0),
            Malformed::Version {
                header: 2,
                loader: 1
            }
        );
        assert_eq!(
            refused(&with_word(good.clone(), 20, 0), 0),
            Malformed::Version {
                header: 1,
                loader: 0
            }
        );
        assert_eq!(
            refused(&good[..good.len() - 4], 0),
            Malformed::Beyond {
                total: 64,
                left: 60
            }
        );
        assert_eq!(
            refused(&with_word(good.clone(), 44, 1), 0),
            Malformed::Checksum
        );
        // A table that is no header and whole signatures, and one whose
        // count is not its size.
        let total = u32::try_from(good.len()).expect("a size");
        let beside = |total: u32, tail: &[u8]| {
            let mut bytes = with_word(good.clone(), 32, total);
            bytes.extend_from_slice(tail);
            bytes
        };
        assert_eq!(
            refused(&beside(total + 16, &[0; 16]), 0),
            Malformed::Extended { size: 16 }
        );
        assert_eq!(
            refused(&beside(total + 24, &[0; 24]), 0),
            Malformed::Extended { size: 24 }
        );
        assert_eq!(
            refused(&beside(total + 32, &[0; 32]), 0),
            Malformed::Extended { size: 32 }
        );
        let table = 48 + 8;
        assert_eq!(
            refused(&with_word(extended.clone(), table + 12, 1), 0),
            Malformed::ExtendedChecksum
        );
        // The signature's checksum made wrong, the table's sum kept.
        let word = |bytes: &[u8], at: usize| {
            u32::from_le_bytes(bytes[at..at + 4].try_into().expect("a word"))
        };
        let signature = table + 20;
        let broken = with_word(
            extended.clone(),
            signature + 8,
            word(&extended, signature + 8).wrapping_add(1),
        );
        let broken = with_word(
            broken.clone(),
            table + 4,
            word(&broken, table + 4).wrapping_sub(1),
        );
        assert_eq!(refused(&broken, 0), Malformed::SignatureChecksum(0));
        // The second update of a file refused, at its own byte.
        assert_eq!(
            refused(
                &[good.as_slice(), &with_word(good.clone(), 0, 2)].concat(),
                good.len()
            ),
            Malformed::Version {
                header: 2,
                loader: 1
            }
        );
    }

    /// Requirement: a processor is named as the kernel works it out of its
    /// signature, and as Intel's release names its file. Technique: real
    /// signatures, one of each family form. Oracle: `x86_family()`,
    /// `x86_model()` and `x86_stepping()`, Linux 7.3.10's
    /// arch/x86/lib/cpu.c:8-41, and the release's file names.
    #[test]
    fn a_signature_names_its_processor_as_the_kernel_does() {
        for (cpuid, named) in [
            (0x806ec, "06-8e-0c"),
            (0xb06a2, "06-ba-02"),
            (0x652, "06-05-02"),
            (0xf41, "0f-04-01"),
            (0x0040_0f01, "13-00-01"),
            (0x0000_0543, "05-04-03"),
        ] {
            let processor = Processor::of(cpuid);
            assert_eq!(processor.to_string(), named, "{cpuid:#x}");
            assert_eq!(processor.cpuid(), Some(cpuid), "{named}");
        }
        // Processor type 1, an OverDrive: the same processor, and no
        // signature of the standard type.
        assert_eq!(Processor::of(0x1652).cpuid(), Some(0x652));
        for beyond in [
            Processor {
                family: 0xf + 0x100,
                model: 0,
                stepping: 0,
            },
            Processor {
                family: 5,
                model: 0x10,
                stepping: 0,
            },
            Processor {
                family: 6,
                model: 0x100,
                stepping: 0,
            },
            Processor {
                family: 6,
                model: 0,
                stepping: 0x10,
            },
        ] {
            assert_eq!(beyond.cpuid(), None, "{beyond:?}");
        }
    }

    /// Requirement: an update serves a processor as the kernel loads it.
    /// Technique: equivalence partitioning over the signature and the
    /// platform, with its boundary. Oracle: `cpu_signatures_match()`,
    /// Linux 7.3.10's intel.c:132-147, and `MSR_IA32_PLATFORM_ID`'s three
    /// bits.
    #[test]
    fn an_update_serves_its_signature_on_the_platforms_of_its_mask() {
        let processor = Processor::of(0x806ec);
        let signature = |cpuid, platforms| Signature { cpuid, platforms };
        assert!(signature(0x806ec, 0x94).serves(processor, 4));
        assert!(!signature(0x806ec, 0x94).serves(processor, 3));
        assert!(!signature(0x806ec, 0x94).serves(processor, 8));
        assert!(
            signature(0x806ec, 0).serves(processor, 7),
            "no mask: every platform"
        );
        // Found by the fuzz target `read_intel_microcode`: no mask serves
        // no platform id beyond the three bits either.
        assert!(
            !signature(0x806ec, 0).serves(processor, PLATFORMS),
            "no ninth platform"
        );
        assert!(!signature(0x806eb, 0x94).serves(processor, 4));
        assert!(
            !signature(0x0018_06ec, 0x94).serves(processor, 4),
            "another type"
        );
        assert!(debug(0x8000_0001));
        assert!(!debug(0x7fff_ffff));
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Requirement: §7, a reader never panics, and reads back what is
        /// written in the kernel's form. Technique: property over any
        /// bytes, and over updates of any signature, platforms, revision
        /// and extended table. Oracle: it answers, and the updates read are
        /// the ones written.
        #[test]
        fn any_bytes_are_read_or_refused_and_written_updates_read_back(
            bytes in prop::collection::vec(any::<u8>(), 0..256),
            updates in prop::collection::vec(
                (
                    (any::<u32>(), any::<u32>(), any::<u32>()),
                    // A header that gives no data size has 2,000 bytes.
                    1_u32..16,
                    prop::collection::vec((any::<u32>(), any::<u32>()), 0..4),
                ),
                1..4,
            ),
        ) {
            let _ = read(&bytes);
            let file: Vec<u8> = updates
                .iter()
                .flat_map(|(header, words, more)| written(*header, words * 4, more))
                .collect();
            let wanted: Vec<Update> = updates
                .iter()
                .map(|((cpuid, platforms, revision), _, more)| Update {
                    revision: *revision,
                    signatures: std::iter::once((*cpuid, *platforms))
                        .chain(more.iter().copied())
                        .map(|(cpuid, platforms)| Signature { cpuid, platforms })
                        .collect(),
                })
                .collect();
            prop_assert_eq!(read(&file).ok(), Some(wanted));
            prop_assert!(file.len() >= HEADER);
        }

        /// Requirement: a processor and its signature are one.
        /// Technique: property over every signature of the standard type.
        /// Oracle: the signature read back.
        #[test]
        fn a_standard_signature_is_its_processor_s(cpuid in any::<u32>()) {
            let standard = cpuid & 0x0fff_0fff;
            let processor = Processor::of(standard);
            let base_family = (standard >> 8) & 0xf;
            // Below family 6 the extended model is not read, and below
            // family 15 the extended family is not.
            let written = if base_family < 6 {
                standard & 0x0000_0fff
            } else if base_family < 0xf {
                standard & 0x000f_0fff
            } else {
                standard
            };
            prop_assert_eq!(processor.cpuid(), Some(written));
        }
    }
}
