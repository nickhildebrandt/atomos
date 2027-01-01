// SPDX-License-Identifier: Apache-2.0

//! A program's coverage mapping, and the build ID a profile names it by:
//! for each function it was built with, how
//! the count of each of its regions is had from its counters -- a counter
//! itself, or an expression of counters -- as `rustc -C
//! instrument-coverage` writes it into the program's `__llvm_covfun`
//! section (LLVM's coverage mapping format, version 7: covmap version 6).
//!
//! Only the counts are read: which counter or expression each region
//! takes, and the expressions. The source ranges are passed over, the file
//! names (`__llvm_covmap`) are not read at all, and no count is put on a
//! line: that stays llvm-cov's, which reports the profiles this module's
//! reader settles (`crate::conservation`).
//!
//! A section's records each start on an eight-byte boundary: the hash of
//! the function's name, the length of its mapping, its structural hash,
//! the hash of its file names, and the mapping, which is LEB128 numbers --
//! the files it names, its expressions as pairs of terms, then each file's
//! regions, each its term (or its kind, where its term is zero) and its
//! source range (`RawCoverageMappingReader::read`).

use std::fs::File;
use std::os::unix::fs::FileExt as _;
use std::path::Path;

use atomos_leb128::Form;

/// The section a program's functions' mappings are in.
const SECTION: &[u8] = b"__llvm_covfun";

/// The section a program's GNU build ID is in, the binary ID LLVM's runtime
/// writes into each profile of it.
const BUILD_ID: &[u8] = b".note.gnu.build-id";

/// The kind of an ELF note that holds a build ID (`NT_GNU_BUILD_ID`).
const NOTE_BUILD_ID: u64 = 3;

/// What is read of a program: its GNU build ID, and its functions'
/// mappings, each where it has the section.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Program {
    /// The build ID of its `.note.gnu.build-id`.
    pub build_id: Option<Vec<u8>>,
    /// Its `__llvm_covfun` section: none where it was built without
    /// instrumentation.
    pub mapping: Option<Vec<u8>>,
}

/// The bytes of a function record's head: the name's hash (8), the
/// mapping's length (4), the structural hash (8), the file names' hash
/// (8).
const RECORD_HEAD: usize = 28;

/// A count's term: none, a counter, or an expression, by their index.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Term {
    /// Zero.
    Zero,
    /// A counter's value.
    Counter(u32),
    /// An expression's value.
    Expression(u32),
}

/// An expression: two terms, added or the second taken from the first.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Expression {
    /// Whether the right term is added; taken away where not.
    pub adds: bool,
    /// The left term.
    pub left: Term,
    /// The right term.
    pub right: Term,
}

/// How a function's regions' counts are had from its counters.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Mapping {
    /// Its expressions, by their index.
    pub expressions: Vec<Expression>,
    /// The term of each region that counts -- a code region, a gap, each
    /// side of a branch -- with the line the region starts on, in the file
    /// of the mapping's own numbering it lies in.
    pub regions: Vec<Region>,
}

/// A region that counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Region {
    /// Its count's term.
    pub term: Term,
    /// The mapping's own number of the file it lies in.
    pub file: u32,
    /// The line it starts on.
    pub line: u32,
}

/// A function's mapping, with what names it in a profile.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Function {
    /// The low 64 bits of the MD5 of its name.
    pub name: u64,
    /// Its structural hash.
    pub hash: u64,
    /// How its regions are counted.
    pub mapping: Mapping,
}

/// Why a program's coverage mapping could not be read.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The program could not be read.
    #[error("{} could not be read", path.display())]
    Read {
        /// It.
        path: std::path::PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// It is no ELF file of a 64-bit little-endian program.
    #[error("{} is no 64-bit little-endian ELF program", path.display())]
    Elf {
        /// It.
        path: std::path::PathBuf,
    },
    /// Its mapping section is compressed, which rustc never makes it.
    #[error("{}'s __llvm_covfun section is compressed", path.display())]
    Compressed {
        /// It.
        path: std::path::PathBuf,
    },
    /// Its mapping is malformed.
    #[error("{}'s __llvm_covfun section is malformed", path.display())]
    Malformed {
        /// It.
        path: std::path::PathBuf,
        /// Where.
        #[source]
        source: Malformed,
    },
}

/// Where a `__llvm_covfun` section is not what LLVM's reader reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a record or its mapping is malformed at byte {at}")]
pub struct Malformed {
    /// The byte, from the section's start: the record's, or its mapping's.
    pub at: usize,
}

/// The little-endian number of `N` bytes at `at` in `bytes`.
fn number<const N: usize>(bytes: &[u8], at: usize) -> Option<u64> {
    let end = at.checked_add(N)?;
    let read: [u8; N] = bytes.get(at..end)?.try_into().ok()?;
    let mut value = [0u8; 8];
    value[..N].copy_from_slice(&read);
    Some(u64::from_le_bytes(value))
}

/// The build ID and the `__llvm_covfun` section of the program at `path`.
///
/// # Errors
///
/// The program could not be read, is no 64-bit little-endian ELF file --
/// its headers saying a place beyond its end among it --, or has its
/// mappings' section compressed.
pub fn program(path: &Path) -> Result<Program, Error> {
    let read = |source| Error::Read {
        path: path.to_owned(),
        source,
    };
    let elf = || Error::Elf {
        path: path.to_owned(),
    };
    let file = File::open(path).map_err(read)?;
    let size = file.metadata().map_err(read)?.len();
    let at = |offset: u64, length: usize| -> Result<Vec<u8>, Error> {
        // What the file does not hold, a header that says it does is no
        // program's: refused before anything is set aside for it.
        let end = u64::try_from(length)
            .ok()
            .and_then(|length| offset.checked_add(length));
        if end.is_none_or(|end| end > size) {
            return Err(elf());
        }
        let mut bytes = vec![0; length];
        file.read_exact_at(&mut bytes, offset).map_err(read)?;
        Ok(bytes)
    };
    let head = at(0, 64)?;
    // ELF, 64-bit (2), little-endian (1).
    if head[..6] != [0x7f, b'E', b'L', b'F', 2, 1] {
        return Err(elf());
    }
    // The section headers' place, their size, their number, and which of
    // them names the others: within the 64 bytes read.
    let half = |at: usize| usize::from(u16::from_le_bytes([head[at], head[at + 1]]));
    let table = u64::from_le_bytes([
        head[0x28], head[0x29], head[0x2a], head[0x2b], head[0x2c], head[0x2d], head[0x2e],
        head[0x2f],
    ]);
    let (entry, entries, names) = (half(0x3a), half(0x3c), half(0x3e));
    if entry < 64 || names >= entries {
        return Err(elf());
    }
    let headers = at(table, entry * entries)?;
    let header = |index: usize| {
        let base = index * entry;
        // Its name's offset, flags, place in the file and size.
        Some((
            number::<4>(&headers, base)?,
            number::<8>(&headers, base + 8)?,
            number::<8>(&headers, base + 24)?,
            usize::try_from(number::<8>(&headers, base + 32)?).ok()?,
        ))
    };
    let (_, _, names_at, names_size) = header(names).ok_or_else(elf)?;
    let strings = at(names_at, names_size)?;
    let mut found = Program::default();
    for index in 0..entries {
        let (name, flags, offset, size) = header(index).ok_or_else(elf)?;
        let name = usize::try_from(name)
            .ok()
            .and_then(|name| strings.get(name..))
            .ok_or_else(elf)?;
        match name.split(|byte| *byte == 0).next() {
            Some(SECTION) => {
                // SHF_COMPRESSED.
                if flags & 0x800 != 0 {
                    return Err(Error::Compressed {
                        path: path.to_owned(),
                    });
                }
                found.mapping = Some(at(offset, size)?);
            }
            Some(BUILD_ID) => found.build_id = build_id(&at(offset, size)?),
            _ => {}
        }
    }
    Ok(found)
}

/// The build ID the ELF note `note` holds: its name's length, its
/// descriptor's, its kind, its name padded to four bytes, then the
/// descriptor, the ID; none in a note of another kind or name.
fn build_id(note: &[u8]) -> Option<Vec<u8>> {
    let name = usize::try_from(number::<4>(note, 0)?).ok()?;
    let descriptor = usize::try_from(number::<4>(note, 4)?).ok()?;
    let gnu = number::<4>(note, 8)? == NOTE_BUILD_ID && note.get(12..12 + name)? == b"GNU\0";
    let start = 12 + name.next_multiple_of(4);
    gnu.then(|| note.get(start..start + descriptor).map(<[u8]>::to_vec))?
}

/// A reader of LEB128 numbers over a mapping's bytes, each read by the one
/// LEB128 of the workspace in any form within 64 bits, as LLVM's
/// `decodeULEB128` reads them.
struct Cursor<'a> {
    /// The bytes.
    bytes: &'a [u8],
    /// Where the next number starts.
    at: usize,
}

impl Cursor<'_> {
    /// The next unsigned LEB128 number; none where the bytes end inside it
    /// or it is past 64 bits.
    fn number(&mut self) -> Option<u64> {
        let rest = self.bytes.get(self.at..)?;
        let (value, length) =
            atomos_leb128::read_unsigned(rest, atomos_leb128::WIDEST, Form::Any).ok()?;
        self.at += length;
        Some(value)
    }

    /// The next number, which must fit 32 bits.
    fn small(&mut self) -> Option<u32> {
        u32::try_from(self.number()?).ok()
    }

    /// The next term (`RawCoverageMappingReader::decodeCounter`).
    fn term(&mut self, expressions: usize) -> Option<(Term, bool)> {
        let encoded = self.small()?;
        decoded(encoded, expressions)
    }
}

/// A term from its encoding: two bits of kind -- zero, a counter, an
/// expression that takes away, one that adds -- and its index above them;
/// with whether an expression adds.
fn decoded(encoded: u32, expressions: usize) -> Option<(Term, bool)> {
    let index = encoded >> 2;
    match encoded & 3 {
        0 => Some((Term::Zero, false)),
        1 => Some((Term::Counter(index), false)),
        kind => (usize::try_from(index).ok()? < expressions)
            .then_some((Term::Expression(index), kind == 3)),
    }
}

/// A function's mapping from its encoded `bytes`.
fn mapping(bytes: &[u8]) -> Option<Mapping> {
    let mut cursor = Cursor { bytes, at: 0 };
    let files = cursor.number()?;
    for _ in 0..files {
        cursor.number()?;
    }
    let count = usize::try_from(cursor.number()?).ok()?;
    if count > bytes.len() {
        return None;
    }
    let mut expressions = vec![
        Expression {
            adds: false,
            left: Term::Zero,
            right: Term::Zero,
        };
        count
    ];
    // An expression's kind is said where it is referred to, as the
    // reader learns it (decodeCounter): first the terms, then the kinds.
    let mut adds = vec![None; count];
    let mut note = |term: Term, add: bool| {
        if let Term::Expression(index) = term {
            adds[index as usize] = Some(add);
        }
    };
    for expression in &mut expressions {
        let (left, left_adds) = cursor.term(count)?;
        let (right, right_adds) = cursor.term(count)?;
        expression.left = left;
        expression.right = right;
        note(left, left_adds);
        note(right, right_adds);
    }
    let mut regions = Vec::new();
    for file in 0..u32::try_from(files).ok()? {
        let mut line = 0u32;
        for _ in 0..cursor.number()? {
            let encoded = cursor.small()?;
            let tag = encoded & 3;
            let mut terms = Vec::with_capacity(2);
            if tag == 0 {
                if encoded & 4 == 0 {
                    // The region's kind, above the three bits: a code
                    // region of zero (0), skipped (2), a branch (4), a
                    // condition of a decision (6), with its two counters
                    // and three IDs, or a decision (5), with a bitmap's
                    // index and its conditions' number.
                    match encoded >> 3 {
                        0 => terms.push(Term::Zero),
                        2 => {}
                        4 | 6 => {
                            for _ in 0..2 {
                                let (term, add) = cursor.term(count)?;
                                note(term, add);
                                terms.push(term);
                            }
                            if encoded >> 3 == 6 {
                                for _ in 0..3 {
                                    cursor.number()?;
                                }
                            }
                        }
                        5 => {
                            cursor.number()?;
                            cursor.number()?;
                        }
                        _ => return None,
                    }
                }
                // An expansion (the bit of four): counted by its file's own
                // regions.
            } else {
                let (term, add) = decoded(encoded, count)?;
                note(term, add);
                terms.push(term);
            }
            // The range: the line's delta, the first column, the lines'
            // number, the last column.
            line = line.checked_add(cursor.small()?)?;
            for _ in 0..3 {
                cursor.number()?;
            }
            regions.extend(terms.into_iter().map(|term| Region { term, file, line }));
        }
    }
    for (expression, adds) in expressions.iter_mut().zip(adds) {
        expression.adds = adds.unwrap_or(false);
    }
    (cursor.at == bytes.len()).then_some(Mapping {
        expressions,
        regions,
    })
}

/// Every function's mapping in a program's `__llvm_covfun` section
/// `bytes`.
///
/// # Errors
///
/// Where the section is malformed: a record runs past its end, or its
/// mapping is not what LLVM's reader reads.
pub fn read(bytes: &[u8]) -> Result<Vec<Function>, Malformed> {
    let malformed = |at: usize| Malformed { at };
    let mut functions = Vec::new();
    let mut at = 0;
    while at < bytes.len() {
        let (Some(name), Some(length), Some(hash)) = (
            number::<8>(bytes, at),
            number::<4>(bytes, at + 8).and_then(|length| usize::try_from(length).ok()),
            number::<8>(bytes, at + 12),
        ) else {
            return Err(malformed(at));
        };
        let start = at + RECORD_HEAD;
        let encoded = bytes
            .get(start..start + length)
            .ok_or_else(|| malformed(at))?;
        let mapping = mapping(encoded).ok_or_else(|| malformed(start))?;
        functions.push(Function {
            name,
            hash,
            mapping,
        });
        at = (start + length).next_multiple_of(8);
    }
    Ok(functions)
}

impl Mapping {
    /// The number of counters its terms name: the highest counter's index
    /// and one.
    #[must_use]
    pub fn counters(&self) -> usize {
        let counter = |term: &Term| match term {
            Term::Counter(index) => Some(*index as usize + 1),
            _ => None,
        };
        self.expressions
            .iter()
            .flat_map(|expression| [expression.left, expression.right])
            .chain(self.regions.iter().map(|region| region.term))
            .filter_map(|term| counter(&term))
            .max()
            .unwrap_or(0)
    }

    /// Each region's count from the function's `counters`, in the order of
    /// [`Mapping::regions`]; none where an expression refers to itself or
    /// counts beyond what an `i128` holds.
    #[must_use]
    pub fn counts(&self, counters: &[u64]) -> Option<Vec<i128>> {
        let mut values: Vec<Option<i128>> = vec![None; self.expressions.len()];
        let mut regions = Vec::with_capacity(self.regions.len());
        for region in &self.regions {
            regions.push(self.value(region.term, counters, &mut values)?);
        }
        Some(regions)
    }

    /// A term's value: zero, a counter's -- zero where the function's
    /// counters are fewer -- or an expression's ([`Mapping::evaluated`]).
    fn value(&self, term: Term, counters: &[u64], values: &mut [Option<i128>]) -> Option<i128> {
        match term {
            Term::Zero => Some(0),
            Term::Counter(index) => Some(i128::from(
                counters.get(index as usize).copied().unwrap_or(0),
            )),
            Term::Expression(index) => self.evaluated(index as usize, counters, values),
        }
    }

    /// The value of the expression `root`, the expressions it needs
    /// evaluated first, each kept in `values`; by a stack of its own, as
    /// LLVM's `CounterMappingContext::evaluate` does, so that no nesting is
    /// too deep for it. None where an expression needs itself, or its value
    /// is beyond an `i128`.
    fn evaluated(
        &self,
        root: usize,
        counters: &[u64],
        values: &mut [Option<i128>],
    ) -> Option<i128> {
        // A term's value where it is known: an expression's once evaluated.
        let known = |term: Term, values: &[Option<i128>]| match term {
            Term::Zero => Some(0),
            Term::Counter(index) => Some(i128::from(
                counters.get(index as usize).copied().unwrap_or(0),
            )),
            Term::Expression(index) => values[index as usize],
        };
        let mut stack = vec![root];
        // Each expression is looked at at most twice before its value is
        // known -- once to ask for its terms, once to add them; more is a
        // cycle.
        let mut budget = 2 * self.expressions.len();
        while let Some(&index) = stack.last() {
            // Asked for twice before it was evaluated: evaluated since.
            if values[index].is_some() {
                stack.pop();
                continue;
            }
            budget = budget.checked_sub(1)?;
            let expression = self.expressions[index];
            match (
                known(expression.left, values),
                known(expression.right, values),
            ) {
                (Some(left), Some(right)) => {
                    values[index] = Some(if expression.adds {
                        left.checked_add(right)?
                    } else {
                        left.checked_sub(right)?
                    });
                    stack.pop();
                }
                (left, right) => {
                    for (term, value) in [(expression.left, left), (expression.right, right)] {
                        if let (Term::Expression(next), None) = (term, value) {
                            stack.push(next as usize);
                        }
                    }
                }
            }
        }
        values[root]
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::{
        Cursor, Error, Expression, Function, Malformed, Mapping, Program, Region, Term, program,
        read,
    };

    /// `numbers` as unsigned LEB128.
    pub(crate) fn leb(numbers: &[u64]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for &number in numbers {
            atomos_leb128::write_unsigned(&mut bytes, number);
        }
        bytes
    }

    /// Verifies: REQ-VARINT-2, REQ-VARINT-3. Technique: boundary. Oracle:
    /// specification (LLVM's `decodeULEB128`: a padded number reads, one
    /// cut short or past 64 bits does not).
    #[test]
    fn a_mapping_s_numbers_are_read_in_any_form_within_64_bits() {
        let numbers = |bytes: &[u8]| {
            let mut cursor = Cursor { bytes, at: 0 };
            let first = cursor.number();
            (first, cursor.at)
        };
        assert_eq!(numbers(&leb(&[u64::MAX])), (Some(u64::MAX), 10));
        assert_eq!(numbers(&[0x80, 0x00, 0x05]), (Some(0), 2));
        assert_eq!(numbers(&[0x80]), (None, 0));
        let mut past = vec![0xff; 9];
        past.push(0x7f);
        assert_eq!(numbers(&past), (None, 0));
        assert_eq!(numbers(&[]), (None, 0));
    }

    /// A counter's encoding.
    pub(crate) const fn counter(index: u64) -> u64 {
        (index << 2) | 1
    }

    /// An expression's encoding, where it takes away.
    pub(crate) const fn minus(index: u64) -> u64 {
        (index << 2) | 2
    }

    /// An expression's encoding, where it adds.
    pub(crate) const fn plus(index: u64) -> u64 {
        (index << 2) | 3
    }

    /// A section of records, each a function's name's hash, its structural
    /// hash and its encoded mapping, every record on an eight-byte
    /// boundary.
    pub(crate) fn section_of(records: &[(u64, u64, Vec<u8>)]) -> Vec<u8> {
        let mut bytes = Vec::new();
        for (name, hash, mapping) in records {
            bytes.extend(name.to_le_bytes());
            bytes.extend(u32::try_from(mapping.len()).expect("short").to_le_bytes());
            bytes.extend(hash.to_le_bytes());
            bytes.extend(0x1234_u64.to_le_bytes());
            bytes.extend(mapping);
            bytes.resize(bytes.len().next_multiple_of(8), 0);
        }
        bytes
    }

    /// The mapping of a function of one file and two counters, as rustc
    /// writes an `if` and its `else`: the condition counted (counter 0), the
    /// `then` counted (counter 1), the `else` the condition less the
    /// `then` (expression 0), the code after both their sum (expression 1).
    pub(crate) fn branching() -> Vec<u8> {
        let mut bytes = leb(&[1, 0]);
        bytes.extend(leb(&[2, counter(0), counter(1), minus(0), counter(1)]));
        bytes.extend(leb(&[4]));
        bytes.extend(leb(&[counter(0), 10, 1, 0, 9]));
        bytes.extend(leb(&[counter(1), 1, 5, 0, 9]));
        bytes.extend(leb(&[minus(0), 2, 5, 0, 9]));
        bytes.extend(leb(&[plus(1), 2, 1, 0, 2]));
        bytes
    }

    #[test]
    fn a_branch_s_regions_are_counted_by_their_counters_and_expressions() {
        let found = read(&section_of(&[(7, 70, branching())])).expect("read");
        let mapping = Mapping {
            expressions: vec![
                Expression {
                    adds: false,
                    left: Term::Counter(0),
                    right: Term::Counter(1),
                },
                Expression {
                    adds: true,
                    left: Term::Expression(0),
                    right: Term::Counter(1),
                },
            ],
            regions: [
                (Term::Counter(0), 10),
                (Term::Counter(1), 11),
                (Term::Expression(0), 13),
                (Term::Expression(1), 15),
            ]
            .map(|(term, line)| Region {
                term,
                file: 0,
                line,
            })
            .to_vec(),
        };
        assert_eq!(
            found,
            [Function {
                name: 7,
                hash: 70,
                mapping: mapping.clone()
            }]
        );
        assert_eq!(mapping.counters(), 2);
        // Ended: twice through the condition, once through each arm.
        assert_eq!(mapping.counts(&[2, 1]), Some(vec![2, 1, 1, 2]));
        // Ended inside the `then`, never inside the condition: the code
        // after both reads as reached once more than it was.
        assert_eq!(mapping.counts(&[1, 1]), Some(vec![1, 1, 0, 1]));
        // Counted with a counter short: what is missing is zero.
        assert_eq!(mapping.counts(&[2]), Some(vec![2, 0, 2, 2]));
    }

    #[test]
    fn every_kind_of_region_is_read_and_those_that_count_kept() {
        let mut bytes = leb(&[2, 0, 1]);
        bytes.extend(leb(&[1, counter(0), counter(1)]));
        // The first file: an expansion into the second, a code region of
        // zero, a skipped region, a branch, a condition of a decision and
        // the decision, and a gap (the last column's high bit).
        bytes.extend(leb(&[7]));
        bytes.extend(leb(&[4 | (1 << 3), 1, 1, 0, 5]));
        bytes.extend(leb(&[0, 1, 1, 0, 5]));
        bytes.extend(leb(&[2 << 3, 1, 1, 0, 5]));
        bytes.extend(leb(&[4 << 3, counter(0), minus(0), 1, 1, 0, 5]));
        bytes.extend(leb(&[6 << 3, counter(1), 0, 1, 2, 0, 1, 1, 0, 5]));
        bytes.extend(leb(&[5 << 3, 0, 2, 1, 1, 0, 5]));
        bytes.extend(leb(&[counter(1), 1, 1, 0, (1 << 31) | 5]));
        // The second file: one region.
        bytes.extend(leb(&[1, counter(0), 3, 1, 0, 4]));
        let found = read(&section_of(&[(1, 2, bytes)])).expect("read");
        let regions: Vec<(Term, u32, u32)> = found[0]
            .mapping
            .regions
            .iter()
            .map(|region| (region.term, region.file, region.line))
            .collect();
        assert_eq!(
            regions,
            [
                (Term::Zero, 0, 2),
                (Term::Counter(0), 0, 4),
                (Term::Expression(0), 0, 4),
                (Term::Counter(1), 0, 5),
                (Term::Zero, 0, 5),
                (Term::Counter(1), 0, 7),
                (Term::Counter(0), 1, 3),
            ]
        );
        assert_eq!(
            found[0].mapping.counts(&[3, 1]),
            Some(vec![0, 3, 2, 1, 0, 1, 3])
        );
    }

    #[test]
    fn records_follow_one_another_on_eight_byte_boundaries() {
        let mut short = leb(&[1, 0, 0, 1]);
        short.extend(leb(&[counter(0), 1, 1, 0, 2]));
        assert_eq!(short.len() % 8, 1);
        let found = read(&section_of(&[
            (1, 10, short.clone()),
            (2, 20, branching()),
            (3, 30, short),
        ]))
        .expect("read");
        assert_eq!(
            found
                .iter()
                .map(|function| (function.name, function.hash, function.mapping.regions.len()))
                .collect::<Vec<_>>(),
            [(1, 10, 1), (2, 20, 4), (3, 30, 1)]
        );
    }

    #[test]
    fn an_expression_that_refers_to_itself_is_counted_as_none() {
        let mut bytes = leb(&[1, 0, 2, plus(1), counter(0), minus(0), counter(0)]);
        bytes.extend(leb(&[1, plus(0), 1, 1, 0, 2]));
        let found = read(&section_of(&[(1, 2, bytes)])).expect("read");
        assert_eq!(found[0].mapping.counts(&[1]), None);
    }

    #[test]
    fn an_expression_two_others_share_is_evaluated_once_for_both() {
        // Expression i is expression i + 1 added to itself, `depth` deep,
        // the last counter 0 alone: a value of 2^(depth - 1) times the
        // counter, reached by as many paths and evaluated once a level.
        let doubled = |depth: u64| {
            let mut bytes = leb(&[1, 0, depth]);
            for index in 0..depth - 1 {
                bytes.extend(leb(&[plus(index + 1), plus(index + 1)]));
            }
            bytes.extend(leb(&[counter(0), 0]));
            bytes.extend(leb(&[1, plus(0), 1, 1, 0, 2]));
            let found = read(&section_of(&[(1, 2, bytes)])).expect("read");
            found[0].mapping.clone()
        };
        assert_eq!(doubled(61).counts(&[3]), Some(vec![3 << 60]));
        // 2^64 times a counter near 2^64 is beyond an i128: no count, where
        // a sum that wrapped could read as any.
        assert_eq!(doubled(65).counts(&[u64::MAX]), None);
    }

    #[test]
    fn deep_expressions_are_counted_without_recursion() {
        // Expression i is expression i + 1 plus counter 0, the last
        // counter 0 alone: a chain of 5,000.
        let depth = 5_000u64;
        let mut bytes = leb(&[1, 0, depth]);
        for index in 0..depth - 1 {
            bytes.extend(leb(&[plus(index + 1), counter(0)]));
        }
        bytes.extend(leb(&[counter(0), 0]));
        bytes.extend(leb(&[1, plus(0), 1, 1, 0, 2]));
        let found = read(&section_of(&[(1, 2, bytes)])).expect("read");
        assert_eq!(
            found[0].mapping.counts(&[2]),
            Some(vec![2 * i128::from(depth)])
        );
    }

    #[test]
    fn a_mapping_that_is_not_llvm_s_is_malformed_where_it_starts() {
        let refused = |mapping: Vec<u8>| {
            let section = section_of(&[(1, 2, branching()), (3, 4, mapping)]);
            match read(&section) {
                Err(Malformed { at }) => at,
                other => panic!("{other:?}"),
            }
        };
        let second = section_of(&[(1, 2, branching())]).len() + 28;
        // A region of a kind LLVM has none of (7).
        assert_eq!(refused(leb(&[1, 0, 0, 1, 7 << 3, 1, 1, 0, 2])), second);
        // An expression's index past the expressions.
        assert_eq!(refused(leb(&[1, 0, 0, 1, minus(0), 1, 1, 0, 2])), second);
        // Bytes past the last region.
        assert_eq!(refused(leb(&[1, 0, 0, 0, 9])), second);
        // A number cut short, and one longer than 64 bits.
        assert_eq!(refused(vec![1, 0, 0x80]), second);
        assert_eq!(
            refused([vec![1, 0], vec![0xff; 10], vec![0]].concat()),
            second
        );
        // More expressions than the mapping has bytes.
        assert_eq!(refused(leb(&[1, 0, 100])), second);
        // A region's line past 32 bits.
        assert_eq!(
            refused(leb(&[1, 0, 0, 1, counter(0), 1 << 33, 1, 0, 2])),
            second
        );
        assert_eq!(
            refused(leb(&[
                1,
                0,
                0,
                2,
                counter(0),
                u64::from(u32::MAX),
                1,
                0,
                2,
                counter(0),
                1,
                1,
                0,
                2
            ])),
            second
        );
        // A record cut in its head, and one whose mapping runs past the
        // section.
        let whole = section_of(&[(1, 2, branching())]);
        let mut cut = whole.clone();
        cut.extend([1, 2, 3]);
        assert!(matches!(
            read(&cut),
            Err(Malformed { at }) if at == whole.len()
        ));
        assert!(matches!(read(&whole[..40]), Err(Malformed { at: 0 })));
    }

    /// An ELF file of a 64-bit little-endian program whose sections are
    /// `sections`, each its name, its flags and its bytes.
    pub(crate) fn elf(sections: &[(&str, u64, &[u8])]) -> Vec<u8> {
        let mut names = vec![0u8];
        let mut offsets = Vec::new();
        for (name, _, _) in std::iter::once(&(".shstrtab", 0, &[][..])).chain(sections) {
            offsets.push(u32::try_from(names.len()).expect("short"));
            names.extend(name.as_bytes());
            names.push(0);
        }
        let mut bytes = vec![0u8; 64];
        bytes[..7].copy_from_slice(&[0x7f, b'E', b'L', b'F', 2, 1, 1]);
        let mut places = vec![(64u64, names.len() as u64)];
        bytes.extend(&names);
        for (_, _, contents) in sections {
            places.push((bytes.len() as u64, contents.len() as u64));
            bytes.extend(*contents);
        }
        bytes.resize(bytes.len().next_multiple_of(8), 0);
        let table = bytes.len() as u64;
        bytes.extend([0u8; 64]);
        let flags = std::iter::once(0).chain(sections.iter().map(|(_, flags, _)| *flags));
        for ((name, (offset, size)), flags) in offsets.iter().zip(&places).zip(flags) {
            let mut header = [0u8; 64];
            header[..4].copy_from_slice(&name.to_le_bytes());
            header[4..8].copy_from_slice(&1u32.to_le_bytes());
            header[8..16].copy_from_slice(&flags.to_le_bytes());
            header[24..32].copy_from_slice(&offset.to_le_bytes());
            header[32..40].copy_from_slice(&size.to_le_bytes());
            bytes.extend(header);
        }
        bytes[0x28..0x30].copy_from_slice(&table.to_le_bytes());
        bytes[0x3a..0x3c].copy_from_slice(&64u16.to_le_bytes());
        bytes[0x3c..0x3e].copy_from_slice(
            &u16::try_from(sections.len() + 2)
                .expect("few")
                .to_le_bytes(),
        );
        bytes[0x3e..0x40].copy_from_slice(&1u16.to_le_bytes());
        bytes
    }

    #[test]
    fn a_program_s_mapping_section_is_found_by_its_name_or_is_none() {
        let directory = tempfile::tempdir().expect("a directory");
        let file = directory.path().join("file");
        std::fs::write(
            &file,
            elf(&[(".text", 6, b"code"), ("__llvm_covfun", 0, b"mapping!")]),
        )
        .expect("written");
        assert_eq!(
            program(&file).expect("read"),
            Program {
                build_id: None,
                mapping: Some(b"mapping!".to_vec()),
            }
        );
        std::fs::write(&file, elf(&[(".text", 6, b"code")])).expect("written");
        assert_eq!(program(&file).expect("read"), Program::default());
        std::fs::write(&file, elf(&[("__llvm_covfun", 0x800, b"zlib")])).expect("written");
        assert!(matches!(program(&file), Err(Error::Compressed { .. })));
    }

    #[test]
    fn a_file_that_is_no_elf_program_is_refused() {
        let directory = tempfile::tempdir().expect("a directory");
        let file = directory.path().join("file");
        assert!(matches!(program(&file), Err(Error::Read { .. })));
        std::fs::write(&file, [b"#!/bin/sh\n".as_slice(), &[0; 64]].concat()).expect("written");
        assert!(matches!(program(&file), Err(Error::Elf { .. })));
        let good = elf(&[("__llvm_covfun", 0, b"mapping!")]);
        // Section headers smaller than ELF's, a names' section past their
        // number, a name past the names, and headers past the file.
        for (at, value) in [(0x3a, 32u8), (0x3e, 9), (0x28, 0xff)] {
            let mut broken = good.clone();
            broken[at] = value;
            std::fs::write(&file, &broken).expect("written");
            assert!(program(&file).is_err(), "{at:#x}");
        }
        let mut nameless = good.clone();
        let table = usize::try_from(u64::from_le_bytes(
            good[0x28..0x30].try_into().expect("eight"),
        ))
        .expect("small");
        nameless[table + 2 * 64] = 0xff;
        std::fs::write(&file, &nameless).expect("written");
        assert!(matches!(program(&file), Err(Error::Elf { .. })));
        // A section that says it is larger than the file, or ends beyond
        // what a number holds: refused, nothing set aside for it.
        for size in [1u64 << 40, u64::MAX] {
            let mut large = good.clone();
            large[table + 2 * 64 + 32..table + 2 * 64 + 40].copy_from_slice(&size.to_le_bytes());
            std::fs::write(&file, &large).expect("written");
            assert!(matches!(program(&file), Err(Error::Elf { .. })), "{size}");
        }
    }

    /// An ELF note of `kind` and `name`, holding `descriptor`.
    pub(crate) fn note(kind: u32, name: &[u8], descriptor: &[u8]) -> Vec<u8> {
        let mut note = Vec::new();
        note.extend(u32::try_from(name.len()).expect("short").to_le_bytes());
        note.extend(
            u32::try_from(descriptor.len())
                .expect("short")
                .to_le_bytes(),
        );
        note.extend(kind.to_le_bytes());
        note.extend(name);
        note.resize(note.len().next_multiple_of(4), 0);
        note.extend(descriptor);
        note
    }

    #[test]
    fn a_program_s_build_id_is_its_gnu_note_s_and_no_other_note_s() {
        let directory = tempfile::tempdir().expect("a directory");
        let file = directory.path().join("program");
        let id = [0x5a; 20];
        let read = |note: &[u8]| {
            std::fs::write(
                &file,
                elf(&[
                    (".note.gnu.build-id", 2, note),
                    ("__llvm_covfun", 0, b"mapping!"),
                ]),
            )
            .expect("written");
            program(&file).expect("read").build_id
        };
        assert_eq!(read(&note(3, b"GNU\0", &id)), Some(id.to_vec()));
        // Another kind of note, another vendor's, one cut off in its
        // descriptor, or in its head: no build ID.
        assert_eq!(read(&note(1, b"GNU\0", &id)), None);
        assert_eq!(read(&note(3, b"Go\0\0", &id)), None);
        assert_eq!(read(&note(3, b"GNU\0", &id)[..30]), None);
        assert_eq!(read(&[3, 0, 0, 0, 20]), None);
    }
}
