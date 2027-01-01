// SPDX-License-Identifier: Apache-2.0

//! A process's raw profile, as LLVM's runtime writes it: the binary IDs of
//! the programs it counted, its functions' records and their counters, read
//! from the bytes of one file, with where each function's counters lie, so
//! that they can be set to zero in place.
//!
//! The format is LLVM's raw profile of version 11 (`InstrProfData.inc`,
//! `INSTR_PROF_RAW_VERSION`), the one the pinned toolchain's runtime
//! writes, 64-bit and little-endian, with counters of eight bytes -- a
//! front-end instrumentation's, as `-C instrument-coverage` makes it. A
//! file of any other version or variant is refused by name: read with the
//! wrong layout, every count would be another function's.
//!
//! The file is a header of 19 words, the binary IDs -- each its length in
//! a word, its bytes, and padding to the next word -- a record a function
//! (its name's hash, its structural hash, where its counters lie, how many
//! there are), then the counters themselves, then what this reader does
//! not need: bitmaps, names, value profiles. A record says where its
//! counters lie as a distance from the record's own address in the
//! process, so the header's `CountersDelta` -- the distance from the first
//! record to the first counter -- is taken a record's size closer with
//! every record (`RawInstrProfReader::advanceData`).

use std::ops::Range;

/// The magic number of a raw profile of a 64-bit process
/// (`INSTR_PROF_RAW_MAGIC_64`): `\xfflprofr\x81`.
const MAGIC: u64 = 0xff6c_7072_6f66_7281;

/// The one version of the raw format this reader knows.
pub const VERSION: u64 = 11;

/// The variant bits of the version word (`VARIANT_MASKS_ALL`).
const VARIANTS: u64 = 0xffff_ffff_0000_0000;

/// The variants this reader refuses: IR-level and context-sensitive
/// instrumentation, counters correlated by debug information (whose
/// deltas are zero), single-byte counters, entry counts alone, memory and
/// temporal profiles. `-C instrument-coverage` sets none of them.
const REFUSED_VARIANTS: u64 =
    (1 << 56) | (1 << 57) | (1 << 59) | (1 << 60) | (1 << 61) | (1 << 62) | (1 << 63);

/// The words of the header (version 11).
const HEADER_WORDS: usize = 19;

/// The header's length in bytes: a file at least this long whose sections
/// end beyond it is one the runtime's first write was cut off in.
pub const HEADER: usize = HEADER_WORDS * 8;

/// The size of a counter, in bytes.
const COUNTER: usize = 8;

/// The kinds of value profile a record keeps a count of sites for
/// (`IPVK_Last + 1`): indirect calls, memory operations' sizes, virtual
/// tables.
const VALUE_KINDS: usize = 3;

/// The size of a function's record (`__llvm_profile_data`, version 11):
/// seven words -- the name's hash, the structural hash, the counters', the
/// uniform counters' and the bitmap's places, the function's address, its
/// values -- then the number of counters (four bytes), a count of value
/// sites a kind (two bytes each), the offload device's wave size (two) and
/// the number of bitmap bytes (four).
const RECORD: usize = 7 * 8 + 4 + 2 * VALUE_KINDS + 2 + 4;

/// What a raw profile holds that is read.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Profile {
    /// The binary IDs of the program that wrote it: the build IDs of its
    /// notes, as its runtime writes them.
    pub binary_ids: Vec<Vec<u8>>,
    /// Its functions, in the order of their records.
    pub functions: Vec<Function>,
}

/// The size of a virtual table's record (`VTableProfileData`): its name's
/// hash, its address, and its size, padded to a word.
const VTABLE: usize = 24;

/// A function's record in a raw profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Function {
    /// The low 64 bits of the MD5 of the function's name (`NameRef`).
    pub name: u64,
    /// The function's structural hash (`FuncHash`).
    pub hash: u64,
    /// Where its counters lie in the file, in bytes.
    pub counters: Counters,
}

/// Where a function's counters lie in a profile's bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Counters {
    /// The first counter's offset in the file.
    pub start: usize,
    /// How many counters there are.
    pub count: usize,
}

impl Counters {
    /// The bytes of the counters in the file.
    #[must_use]
    pub fn bytes(self) -> Range<usize> {
        self.start..self.start + self.count * COUNTER
    }

    /// The counters' values, read from the profile's `bytes`, which
    /// [`read`] read the record from.
    #[must_use]
    pub fn values(self, bytes: &[u8]) -> Vec<u64> {
        bytes[self.bytes()]
            .as_chunks::<COUNTER>()
            .0
            .iter()
            .map(|counter| u64::from_le_bytes(*counter))
            .collect()
    }
}

atomos_error::error! {
    /// Why a file is not a raw profile this reader can read.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum Malformed {
        /// Shorter than its header, or than what the header says follows it.
        #[error("it ends at byte {length}, where its header has it hold {wanted}")]
        Short {
            /// How long it is.
            length: usize,
            /// How long its header says it is, at least.
            wanted: u128,
        },
        /// No raw profile of a 64-bit process.
        #[error("its magic number is {0:#018x}, not a 64-bit raw profile's")]
        Magic(u64),
        /// Of a version this reader does not know.
        #[error("it is of the raw format's version {0}, where this reader knows version {VERSION}")]
        Version(u64),
        /// Of a variant this reader does not read.
        #[error("its version word {0:#018x} names a variant other than -C instrument-coverage's")]
        Variant(u64),
        /// Of another number of value profile kinds than version 11 has.
        #[error("it keeps {0} kinds of value profile, where version {VERSION} keeps {VALUE_KINDS}")]
        ValueKinds(u128),
        /// Binary IDs LLVM's reader refuses: their section not of whole words,
        /// an ID empty, or one running past the section.
        #[error("its binary IDs are none LLVM reads in the {0} bytes their section holds")]
        BinaryIds(usize),
        /// A function's counters outside the counters' section.
        #[error("function {index}'s counters lie outside the counters written")]
        Counters {
            /// The function's place among the records.
            index: usize,
        },
    }
}

/// The little-endian word at `at` in `bytes`, or none past their end.
fn word_at(bytes: &[u8], at: usize) -> Option<u64> {
    let end = at.checked_add(8)?;
    bytes.get(at..end)?.try_into().ok().map(u64::from_le_bytes)
}

/// The little-endian half word (four bytes) at `at` in `bytes`.
fn half_at(bytes: &[u8], at: usize) -> Option<u32> {
    let end = at.checked_add(4)?;
    bytes.get(at..end)?.try_into().ok().map(u32::from_le_bytes)
}

/// The binary IDs in `section`, the bytes between the header and the first
/// record: each a word of its length, its bytes, and padding to a word, as
/// LLVM's reader reads them (`readBinaryIdsInternal`) -- a section of whole
/// words, no ID empty, none whose padding runs past the section.
fn binary_ids(section: &[u8]) -> Result<Vec<Vec<u8>>, Malformed> {
    let refused = || Malformed::BinaryIds(section.len());
    if !section.len().is_multiple_of(8) {
        return Err(refused());
    }
    let mut ids = Vec::new();
    let mut at = 0;
    while at < section.len() {
        let id = word_at(section, at)
            .and_then(|length| usize::try_from(length).ok())
            .filter(|length| *length > 0)
            .and_then(|length| {
                let start = at + 8;
                let end = start.checked_add(length)?;
                let padded = end.next_multiple_of(8);
                (padded <= section.len()).then(|| (&section[start..end], padded))
            });
        let Some((id, next)) = id else {
            return Err(refused());
        };
        ids.push(id.to_vec());
        at = next;
    }
    Ok(ids)
}

/// The raw profile `bytes`: its binary IDs, and its functions, each with
/// where its counters lie.
///
/// # Errors
///
/// What makes the bytes no raw profile of version 11 of a process
/// measured with `-C instrument-coverage`.
pub fn read(bytes: &[u8]) -> Result<Profile, Malformed> {
    let header = HEADER;
    let short = |wanted: u128| Malformed::Short {
        length: bytes.len(),
        wanted,
    };
    let word = |index: usize| word_at(bytes, index * 8).ok_or_else(|| short(header as u128));
    let magic = word(0)?;
    if magic != MAGIC {
        return Err(Malformed::Magic(magic));
    }
    let version = word(1)?;
    if version & !VARIANTS != VERSION {
        return Err(Malformed::Version(version & !VARIANTS));
    }
    if version & REFUSED_VARIANTS != 0 {
        return Err(Malformed::Variant(version));
    }
    let value_kinds = u128::from(word(18)?) + 1;
    if value_kinds != VALUE_KINDS as u128 {
        return Err(Malformed::ValueKinds(value_kinds));
    }
    let wide = |index: usize| word(index).map(u128::from);
    let (ids, records, before_counters, counters) = (wide(2)?, wide(3)?, wide(4)?, wide(5)?);
    let first_record = header as u128 + ids;
    let first_counter = first_record + records * RECORD as u128 + before_counters;
    let counters_end = first_counter + counters * COUNTER as u128;
    // Every section the header states after the counters, as LLVM's reader
    // wants them whole before the values (`readHeader`'s
    // `ValueDataOffset`): the counters' padding, the bitmap and its
    // padding, the uniform counters and theirs, the names, the virtual
    // tables' records and their names, each of the last three padded to a
    // word. A file that ends short of them is one whose writing was cut
    // off.
    let end = counters_end
        + wide(6)?
        + wide(7)?
        + wide(8)?
        + wide(9)? * COUNTER as u128
        + wide(10)?
        + wide(12)?.next_multiple_of(8)
        + (wide(16)? * VTABLE as u128).next_multiple_of(8)
        + wide(17)?.next_multiple_of(8);
    // Within the file's length, each of them fits a usize.
    let fits = |value: u128| {
        usize::try_from(value)
            .ok()
            .filter(|value| *value <= bytes.len())
    };
    let (Some(first_record), Some(first_counter), Some(counters_end), Some(_), Some(records)) = (
        fits(first_record),
        fits(first_counter),
        fits(counters_end),
        fits(end),
        usize::try_from(records).ok(),
    ) else {
        return Err(short(end));
    };
    let counters_delta = word(13)?;
    let binary_ids = binary_ids(&bytes[header..first_record])?;
    let functions = (0..records)
        .map(|index| {
            let record = first_record + index * RECORD;
            let field = |at: usize| word_at(bytes, record + at).unwrap_or_default();
            let count = half_at(bytes, record + 56).map_or(0, |count| count as usize);
            // The record's counters, as a distance from the record, made a
            // distance from the first counter: the header's delta taken a
            // record closer for each record before it.
            let delta = counters_delta.wrapping_sub((index * RECORD) as u64);
            let offset = field(16).wrapping_sub(delta);
            let start = usize::try_from(offset)
                .ok()
                .filter(|offset| offset % COUNTER == 0)
                .and_then(|offset| first_counter.checked_add(offset));
            match start {
                Some(start)
                    if start
                        .checked_add(count * COUNTER)
                        .is_some_and(|end| end <= counters_end) =>
                {
                    Ok(Function {
                        name: field(0),
                        hash: field(8),
                        counters: Counters { start, count },
                    })
                }
                _ => Err(Malformed::Counters { index }),
            }
        })
        .collect::<Result<_, _>>()?;
    Ok(Profile {
        binary_ids,
        functions,
    })
}

#[cfg(test)]
pub(crate) mod tests {
    use super::{
        COUNTER, Counters, Function, HEADER, HEADER_WORDS, MAGIC, Malformed, RECORD, VERSION,
        VTABLE, read,
    };

    /// The data section's address in the process a profile is written of:
    /// its records' counters lie a distance from each record's own
    /// address, as the runtime writes them.
    const DATA_AT: u64 = 0x5555_0000_1000;

    /// The counters' section's address in that process.
    const COUNTERS_AT: u64 = 0x5555_0002_0000;

    /// The binary ID [`written_as`] writes a profile with.
    pub(crate) const BINARY_ID: [u8; 8] = [1, 2, 3, 4, 5, 6, 7, 8];

    /// A raw profile of version 11 of `functions` -- each its name's hash,
    /// its structural hash and its counters -- with the binary ID
    /// [`BINARY_ID`], the counters' section `padding` bytes after the
    /// records, and the version word `version`.
    pub(crate) fn written_as(
        functions: &[(u64, u64, &[u64])],
        padding: u64,
        version: u64,
    ) -> Vec<u8> {
        let counters: u64 = functions
            .iter()
            .map(|(_, _, counts)| counts.len() as u64)
            .sum();
        let mut header = [0u64; HEADER_WORDS];
        header[0] = MAGIC;
        header[1] = version;
        header[2] = 16;
        header[3] = functions.len() as u64;
        header[4] = padding;
        header[5] = counters;
        header[12] = 7;
        header[13] = COUNTERS_AT - DATA_AT;
        header[18] = 2;
        let mut bytes: Vec<u8> = header.iter().flat_map(|word| word.to_le_bytes()).collect();
        bytes.extend([8, 0, 0, 0, 0, 0, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8]);
        let mut placed = 0u64;
        for (index, (name, hash, counts)) in functions.iter().enumerate() {
            let record_at = DATA_AT + (index * RECORD) as u64;
            let mut record = Vec::with_capacity(RECORD);
            record.extend(name.to_le_bytes());
            record.extend(hash.to_le_bytes());
            record.extend(
                (COUNTERS_AT + placed * 8)
                    .wrapping_sub(record_at)
                    .to_le_bytes(),
            );
            record.extend([0u8; 32]);
            record.extend(u32::try_from(counts.len()).expect("a few").to_le_bytes());
            record.extend([0u8; 12]);
            assert_eq!(record.len(), RECORD);
            bytes.extend(record);
            placed += counts.len() as u64;
        }
        bytes.extend(std::iter::repeat_n(
            0,
            usize::try_from(padding).expect("small"),
        ));
        for (_, _, counts) in functions {
            bytes.extend(counts.iter().flat_map(|count| count.to_le_bytes()));
        }
        bytes.extend(b"names\0\0\0");
        bytes
    }

    /// A raw profile of `functions` as the pinned toolchain's runtime
    /// writes one: version 11, no variant.
    pub(crate) fn written(functions: &[(u64, u64, &[u64])]) -> Vec<u8> {
        written_as(functions, 0, VERSION)
    }

    #[test]
    fn each_function_is_read_with_its_own_counters() {
        let bytes = written_as(
            &[(1, 10, &[3, 0]), (2, 20, &[]), (3, 30, &[4, 5, 6])],
            24,
            VERSION,
        );
        let profile = read(&bytes).expect("read");
        assert_eq!(profile.binary_ids, [BINARY_ID.to_vec()]);
        let found = profile.functions;
        let first = HEADER + 16 + 3 * RECORD + 24;
        assert_eq!(
            found,
            [
                Function {
                    name: 1,
                    hash: 10,
                    counters: Counters {
                        start: first,
                        count: 2
                    },
                },
                Function {
                    name: 2,
                    hash: 20,
                    counters: Counters {
                        start: first + 2 * COUNTER,
                        count: 0,
                    },
                },
                Function {
                    name: 3,
                    hash: 30,
                    counters: Counters {
                        start: first + 2 * COUNTER,
                        count: 3,
                    },
                },
            ]
        );
        assert_eq!(found[0].counters.values(&bytes), [3, 0]);
        assert_eq!(found[2].counters.values(&bytes), [4, 5, 6]);
    }

    #[test]
    fn a_function_s_counters_are_cleared_and_no_other_s() {
        let mut bytes = written(&[(1, 10, &[3, 9]), (2, 20, &[4])]);
        let found = read(&bytes).expect("read").functions;
        bytes[found[0].counters.bytes()].fill(0);
        let again = read(&bytes).expect("read again").functions;
        assert_eq!(again, found);
        assert_eq!(again[0].counters.values(&bytes), [0, 0]);
        assert_eq!(again[1].counters.values(&bytes), [4]);
    }

    #[test]
    fn a_file_of_another_kind_version_or_variant_is_refused_by_what_it_is() {
        let good = written(&[(1, 10, &[3])]);
        assert_eq!(
            read(&good[..40]),
            Err(Malformed::Short {
                length: 40,
                wanted: 152
            })
        );
        let mut magic = good.clone();
        magic[0] = 0;
        assert_eq!(read(&magic), Err(Malformed::Magic(MAGIC & !0xff)));
        assert_eq!(
            read(&written_as(&[(1, 10, &[3])], 0, 10)),
            Err(Malformed::Version(10))
        );
        // Single-byte counters (bit 60).
        let byte_coverage = VERSION | (1 << 60);
        assert_eq!(
            read(&written_as(&[(1, 10, &[3])], 0, byte_coverage)),
            Err(Malformed::Variant(byte_coverage))
        );
        // A front end's own variant bit (55, loop entries) is read.
        assert!(read(&written_as(&[(1, 10, &[3])], 0, VERSION | (1 << 55))).is_ok());
        let mut kinds = good.clone();
        kinds[18 * 8] = 4;
        assert_eq!(read(&kinds), Err(Malformed::ValueKinds(5)));
    }

    #[test]
    fn counters_beyond_the_file_or_outside_their_section_are_refused() {
        let good = written(&[(1, 10, &[3, 4])]);
        let end = HEADER + 16 + RECORD + 2 * COUNTER;
        assert_eq!(
            read(&good[..end - 1]),
            Err(Malformed::Short {
                length: end - 1,
                wanted: good.len() as u128
            })
        );
        let record = HEADER + 16;
        let mut misaligned = good.clone();
        misaligned[record + 16] += 4;
        assert_eq!(read(&misaligned), Err(Malformed::Counters { index: 0 }));
        let mut beyond = good.clone();
        beyond[record + 16] += 8;
        assert_eq!(read(&beyond), Err(Malformed::Counters { index: 0 }));
        let mut before = good;
        before[record + 23] = 0x80;
        assert_eq!(read(&before), Err(Malformed::Counters { index: 0 }));
    }

    #[test]
    fn every_binary_id_is_read_and_one_past_its_section_is_refused() {
        // Two IDs, one of 20 bytes as a GNU build ID is, padded to 24, and
        // one of 8; then, cut off, one that says it is longer than what is
        // left of the section.
        let mut ids = 20u64.to_le_bytes().to_vec();
        ids.extend([0xab; 20]);
        ids.extend([0; 4]);
        ids.extend(8u64.to_le_bytes());
        ids.extend([0xcd; 8]);
        let profile = |ids: &[u8]| {
            let mut bytes = written(&[(1, 10, &[3])]);
            bytes.splice(HEADER..HEADER + 16, ids.iter().copied());
            bytes[2 * 8..3 * 8].copy_from_slice(&(ids.len() as u64).to_le_bytes());
            bytes
        };
        assert_eq!(
            read(&profile(&ids)).expect("read").binary_ids,
            [vec![0xab; 20], vec![0xcd; 8]]
        );
        // One whose padding runs past the section, one empty, a section
        // not of whole words, and a length no machine's word holds: each
        // refused, as LLVM's reader refuses them.
        let mut past = ids.clone();
        past.extend(9u64.to_le_bytes());
        past.extend([0xef; 8]);
        assert_eq!(read(&profile(&past)), Err(Malformed::BinaryIds(64)));
        let mut empty = ids.clone();
        empty.extend(0u64.to_le_bytes());
        assert_eq!(read(&profile(&empty)), Err(Malformed::BinaryIds(56)));
        let mut ragged = ids.clone();
        ragged.extend([0; 4]);
        assert_eq!(read(&profile(&ragged)), Err(Malformed::BinaryIds(52)));
        let mut cut = ids;
        cut[0..8].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(read(&profile(&cut)), Err(Malformed::BinaryIds(48)));
    }

    #[test]
    fn a_profile_cut_off_after_its_counters_is_short_of_every_section_its_header_states() {
        // Cut in its names, the last write of a profile without value data:
        // the counters whole, the file short.
        let good = written(&[(1, 10, &[3, 4])]);
        assert_eq!(
            read(&good[..good.len() - 1]),
            Err(Malformed::Short {
                length: good.len() - 1,
                wanted: good.len() as u128
            })
        );
        // Each section after the counters counted: the padding after them,
        // the bitmap and its padding, one uniform counter and its padding,
        // the names (7 bytes said 15, a word more once padded), one virtual
        // table's record and its names, each beyond the file by what it
        // adds.
        for (word, said, more) in [
            (6, 8u64, 8),
            (7, 8, 8),
            (8, 8, 8),
            (9, 1, COUNTER),
            (10, 8, 8),
            (12, 15, 8),
            (16, 1, VTABLE),
            (17, 8, 8),
        ] {
            let mut longer = good.clone();
            longer[word * 8..word * 8 + 8].copy_from_slice(&said.to_le_bytes());
            assert_eq!(
                read(&longer),
                Err(Malformed::Short {
                    length: good.len(),
                    wanted: (good.len() + more) as u128
                }),
                "word {word}"
            );
        }
    }

    #[test]
    fn a_header_that_says_more_records_than_a_machine_counts_is_short() {
        let mut huge = written(&[(1, 10, &[3])]);
        huge[3 * 8..4 * 8].copy_from_slice(&u64::MAX.to_le_bytes());
        assert!(matches!(read(&huge), Err(Malformed::Short { .. })));
    }
}
