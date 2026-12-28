// SPDX-License-Identifier: Apache-2.0

//! A set of literals found in one pass: thousands of byte strings, each
//! matched in its own case or in either ASCII case, as an inspector's
//! prefilter has them (a rule's fast pattern, `@pm`'s phrases). The
//! automaton runs over the text with ASCII's case folded, and a literal
//! sensitive to case is confirmed against its own bytes where the
//! automaton finds it; a filter passes over the stretches where no literal
//! can begin. A scan goes on across a stream's segments, its state a
//! state number, a count and the last bytes a literal sensitive to case
//! may need ([`Scan`]).

use std::ops::ControlFlow;

use crate::error::Error;
use crate::literals::automaton::{Automaton, NONE, ROOT};
use crate::literals::filter::Filter;

mod automaton;
mod filter;

/// How a literal matches the case of ASCII letters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Case {
    /// Byte for byte.
    Sensitive,
    /// An ASCII letter in either case; every other byte as it is.
    AsciiInsensitive,
}

/// A literal of a set: its bytes and how it matches their case.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Literal<'a> {
    /// The bytes.
    pub bytes: &'a [u8],
    /// How they match the case of ASCII letters.
    pub case: Case,
}

/// A literal found: its place in the set and the offset where it ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Occurrence {
    /// The literal's place in the set, counted from 0.
    pub literal: usize,
    /// The offset just past its last byte, in the text or the stream.
    pub end: usize,
}

/// What a set holds of each literal for its confirmation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Entry {
    /// Where its bytes begin in the set's `bytes`.
    start: u32,
    /// How many bytes it has.
    length: u32,
    /// Whether its case is confirmed.
    sensitive: bool,
}

/// A set of literals, found in one pass over a text.
#[derive(Debug, Clone)]
pub struct Literals {
    /// The automaton over the folded literals.
    automaton: Automaton,
    /// The filter in front of it.
    filter: Filter,
    /// Each literal's entry.
    entries: Vec<Entry>,
    /// The bytes of the literals sensitive to case, one after another.
    bytes: Vec<u8>,
    /// The length of the longest literal sensitive to case.
    longest_sensitive: usize,
}

impl Literals {
    /// The set of `literals`, each found at its place in the order given.
    ///
    /// # Errors
    ///
    /// [`Error::EmptyLiteral`] for a literal of no bytes, and
    /// [`Error::TooManyLiterals`] where the set's numbers do not hold them.
    pub fn new<'a>(literals: impl IntoIterator<Item = Literal<'a>>) -> Result<Self, Error> {
        let mut keys = Vec::new();
        let mut entries = Vec::new();
        let mut bytes = Vec::new();
        let mut longest_sensitive = 0;
        for (index, literal) in literals.into_iter().enumerate() {
            if literal.bytes.is_empty() {
                return Err(Error::EmptyLiteral { index });
            }
            let sensitive = literal.case == Case::Sensitive
                && literal.bytes.iter().any(u8::is_ascii_alphabetic);
            let start = u32::try_from(bytes.len()).map_err(|_| Error::TooManyLiterals)?;
            let length = u32::try_from(literal.bytes.len()).map_err(|_| Error::TooManyLiterals)?;
            if sensitive {
                bytes.extend_from_slice(literal.bytes);
                longest_sensitive = longest_sensitive.max(literal.bytes.len());
            }
            entries.push(Entry {
                start,
                length,
                sensitive,
            });
            keys.push(literal.bytes.to_ascii_lowercase());
        }
        let automaton = Automaton::new(&keys).ok_or(Error::TooManyLiterals)?;
        let filter = Filter::new(&keys);
        Ok(Self {
            automaton,
            filter,
            entries,
            bytes,
            longest_sensitive,
        })
    }

    /// How many literals the set holds.
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// Whether the set holds no literal.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// The bytes the set's tables take.
    #[must_use]
    pub fn memory(&self) -> usize {
        self.automaton.memory()
            + self.filter.memory()
            + self.entries.len() * size_of::<Entry>()
            + self.bytes.len()
    }

    /// Hands `each` every occurrence of every literal in `haystack`, in the
    /// order of their ends -- those ending at one offset in the order of
    /// their length, the longest first -- until `each` breaks.
    pub fn find(&self, haystack: &[u8], mut each: impl FnMut(Occurrence) -> ControlFlow<()>) {
        let mut state = ROOT;
        let _ = self.run(&mut state, haystack, 0, &[], &mut each);
    }

    /// Marks in `seen` each literal that occurs in `haystack`, once.
    pub fn occurring(&self, haystack: &[u8], seen: &mut Seen) {
        seen.prepare(self.len());
        let mut state = ROOT;
        let _ = self.run(&mut state, haystack, 0, &[], &mut |occurrence| {
            seen.insert(occurrence.literal);
            ControlFlow::Continue(())
        });
    }

    /// A scan of a stream, at its start.
    #[must_use]
    pub fn scan(&self) -> Scan {
        Scan {
            state: ROOT,
            consumed: 0,
            tail: Vec::new(),
            ended: false,
        }
    }

    /// Goes on with `scan` over its next `segment`, handing `each` every
    /// occurrence that ends in it, its end counted from the stream's start,
    /// until `each` breaks; a literal that began in an earlier segment is
    /// found too. A break ends the scan where it was broken off: a later
    /// call hands nothing and breaks at once.
    pub fn resume(
        &self,
        scan: &mut Scan,
        segment: &[u8],
        mut each: impl FnMut(Occurrence) -> ControlFlow<()>,
    ) -> ControlFlow<()> {
        if scan.ended {
            return ControlFlow::Break(());
        }
        let mut end = scan.consumed;
        let flow = self.run(
            &mut scan.state,
            segment,
            scan.consumed,
            &scan.tail,
            &mut |occurrence| {
                end = occurrence.end;
                each(occurrence)
            },
        );
        if flow.is_break() {
            scan.ended = true;
            scan.consumed = end;
            return flow;
        }
        scan.consumed += segment.len();
        let keep = self.longest_sensitive.saturating_sub(1);
        if segment.len() >= keep {
            scan.tail.clear();
            scan.tail
                .extend_from_slice(segment.get(segment.len() - keep..).unwrap_or(&[]));
        } else {
            scan.tail.extend_from_slice(segment);
            let surplus = scan.tail.len().saturating_sub(keep);
            scan.tail.drain(..surplus);
        }
        flow
    }

    /// The automaton's run over `segment` from `state`, the segment's first
    /// byte at offset `base` of the stream and `tail` the bytes before it.
    fn run(
        &self,
        state: &mut u32,
        segment: &[u8],
        base: usize,
        tail: &[u8],
        each: &mut impl FnMut(Occurrence) -> ControlFlow<()>,
    ) -> ControlFlow<()> {
        let mut current = *state;
        let mut at = 0;
        while at < segment.len() {
            if current == ROOT {
                at = self.filter.skip(segment, at);
            }
            let Some(&byte) = segment.get(at) else {
                break;
            };
            current = self.automaton.next(current, byte.to_ascii_lowercase());
            at += 1;
            let mut output = self.automaton.output(current);
            while output != NONE {
                // An output's place is one the automaton made.
                let found = self.automaton.outputs[output as usize];
                output = found.next;
                let literal = found.literal as usize;
                if self.confirmed(literal, segment, at, tail) {
                    let flow = each(Occurrence {
                        literal,
                        end: base + at,
                    });
                    if flow.is_break() {
                        *state = current;
                        return flow;
                    }
                }
            }
        }
        *state = current;
        ControlFlow::Continue(())
    }

    /// Whether literal `literal`, found by the automaton to end at `end` of
    /// `segment`, has its own case there; `tail` holds the bytes before the
    /// segment.
    fn confirmed(&self, literal: usize, segment: &[u8], end: usize, tail: &[u8]) -> bool {
        // A literal the automaton reports is one of the set's.
        let entry = &self.entries[literal];
        if !entry.sensitive {
            return true;
        }
        let length = entry.length as usize;
        let start = entry.start as usize;
        let expected = &self.bytes[start..start + length];
        if let Some(found) = end
            .checked_sub(length)
            .and_then(|from| segment.get(from..end))
        {
            return found == expected;
        }
        let in_tail = length - end;
        let (before, within) = expected.split_at(in_tail);
        tail.len() >= in_tail
            && tail.get(tail.len() - in_tail..) == Some(before)
            && segment.get(..end) == Some(within)
    }
}

/// The literals found in a scan, each once: a caller's own, made once and
/// handed to each scan, which empties it first.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Seen {
    /// One bit a literal.
    marks: Vec<u64>,
    /// The literals found, in the order they were first found.
    found: Vec<usize>,
}

impl Seen {
    /// An empty record.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// The literals found, in the order they were first found.
    #[must_use]
    pub fn found(&self) -> &[usize] {
        &self.found
    }

    /// Whether literal `literal` was found.
    #[must_use]
    pub fn contains(&self, literal: usize) -> bool {
        self.marks
            .get(literal / 64)
            .is_some_and(|word| word & (1 << (literal % 64)) != 0)
    }

    /// Empties the record for a set of `literals` literals.
    fn prepare(&mut self, literals: usize) {
        for &literal in &self.found {
            // A literal found was marked in the record's own words.
            self.marks[literal / 64] = 0;
        }
        self.found.clear();
        self.marks.resize(literals.div_ceil(64), 0);
    }

    /// Records literal `literal` as found.
    fn insert(&mut self, literal: usize) {
        // The record was prepared for every literal of the set.
        let word = &mut self.marks[literal / 64];
        let bit = 1 << (literal % 64);
        if *word & bit == 0 {
            *word |= bit;
            self.found.push(literal);
        }
    }
}

/// The state of a scan of a stream between its segments: the automaton's
/// state, how many bytes it consumed, and the last bytes a literal
/// sensitive to case may need to be confirmed. It belongs to its caller.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Scan {
    /// The automaton's state.
    state: u32,
    /// How many bytes the scan consumed.
    consumed: usize,
    /// The last bytes consumed, as many as the longest literal sensitive
    /// to case has, less one.
    tail: Vec<u8>,
    /// Whether a caller broke the scan off, which ends it.
    ended: bool,
}

impl Scan {
    /// How many bytes the scan consumed: of a scan broken off, up to the
    /// end of the occurrence it was broken off at.
    #[must_use]
    pub fn consumed(&self) -> usize {
        self.consumed
    }

    /// Whether the scan was broken off, and so ended.
    #[must_use]
    pub fn is_ended(&self) -> bool {
        self.ended
    }
}

#[cfg(test)]
mod tests {
    use std::ops::ControlFlow;

    use proptest::prelude::{Just, Strategy, any, prop_oneof, proptest};

    use super::{Case, Literal, Literals, Occurrence, Seen};
    use crate::error::Error;

    /// Every occurrence of every literal of `literals` in `haystack`, found
    /// by comparing at every offset: the reference the set is held to.
    fn naive(literals: &[(Vec<u8>, Case)], haystack: &[u8]) -> Vec<Occurrence> {
        let mut found = Vec::new();
        for end in 1..=haystack.len() {
            for (literal, (bytes, case)) in literals.iter().enumerate() {
                let Some(start) = end.checked_sub(bytes.len()) else {
                    continue;
                };
                let window = &haystack[start..end];
                let equal = match case {
                    Case::Sensitive => window == bytes.as_slice(),
                    Case::AsciiInsensitive => window.eq_ignore_ascii_case(bytes),
                };
                if equal {
                    found.push(Occurrence { literal, end });
                }
            }
        }
        found.sort_by_key(|occurrence| (occurrence.end, occurrence.literal));
        found
    }

    /// The set of `literals`.
    fn set(literals: &[(Vec<u8>, Case)]) -> Literals {
        Literals::new(
            literals
                .iter()
                .map(|(bytes, case)| Literal { bytes, case: *case }),
        )
        .expect("a set")
    }

    /// Every occurrence the set finds in `haystack`, in the reference's order.
    fn found(literals: &Literals, haystack: &[u8]) -> Vec<Occurrence> {
        let mut found = Vec::new();
        literals.find(haystack, |occurrence| {
            found.push(occurrence);
            ControlFlow::Continue(())
        });
        found.sort_by_key(|occurrence| (occurrence.end, occurrence.literal));
        found
    }

    /// Bytes from a small alphabet, both cases of two letters among them.
    fn bytes(most: usize) -> impl Strategy<Value = Vec<u8>> {
        proptest::collection::vec(
            prop_oneof![
                Just(b'a'),
                Just(b'A'),
                Just(b'b'),
                Just(b'B'),
                Just(b'-'),
                Just(0xC1),
                Just(0xE1)
            ],
            1..most,
        )
    }

    /// A literal set drawn over that alphabet.
    fn literal_sets() -> impl Strategy<Value = Vec<(Vec<u8>, Case)>> {
        proptest::collection::vec(
            (bytes(7), any::<bool>()).prop_map(|(bytes, sensitive)| {
                (
                    bytes,
                    if sensitive {
                        Case::Sensitive
                    } else {
                        Case::AsciiInsensitive
                    },
                )
            }),
            1..12,
        )
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-PATTERN-1. Technique: property. Oracle: reference.
        #[test]
        fn the_set_finds_exactly_what_a_naive_search_finds(
            literals in literal_sets(),
            haystack in bytes(48),
        ) {
            let set = set(&literals);
            assert_eq!(found(&set, &haystack), naive(&literals, &haystack));
        }

        /// Verifies: REQ-PATTERN-2. Technique: property, metamorphic. Oracle: reference.
        #[test]
        fn a_scan_resumed_over_any_split_finds_what_the_whole_scan_finds(
            literals in literal_sets(),
            haystack in bytes(48),
            cuts in proptest::collection::vec(any::<usize>(), 0..5),
        ) {
            let set = set(&literals);
            let mut cuts: Vec<usize> = cuts.iter().map(|cut| cut % (haystack.len() + 1)).collect();
            cuts.sort_unstable();
            let mut scan = set.scan();
            let mut resumed = Vec::new();
            let mut from = 0;
            for cut in cuts.into_iter().chain([haystack.len()]) {
                let flow = set.resume(&mut scan, &haystack[from..cut], |occurrence| {
                    resumed.push(occurrence);
                    ControlFlow::Continue(())
                });
                assert!(flow.is_continue());
                from = cut;
            }
            assert_eq!(scan.consumed(), haystack.len());
            resumed.sort_by_key(|occurrence| (occurrence.end, occurrence.literal));
            assert_eq!(resumed, naive(&literals, &haystack));
        }

        /// Verifies: REQ-PATTERN-1. Technique: property. Oracle: reference.
        #[test]
        fn each_literal_found_is_marked_once(
            literals in literal_sets(),
            haystack in bytes(48),
        ) {
            let set = set(&literals);
            let mut seen = Seen::new();
            set.occurring(b"", &mut seen);
            set.occurring(&haystack, &mut seen);
            let mut expected: Vec<usize> = naive(&literals, &haystack).iter().map(|occurrence| occurrence.literal).collect();
            expected.sort_unstable();
            expected.dedup();
            let mut marked = seen.found().to_vec();
            marked.sort_unstable();
            assert_eq!(marked, expected);
            for literal in 0..literals.len() {
                assert_eq!(seen.contains(literal), expected.contains(&literal));
            }
        }
    }

    /// Verifies: REQ-PATTERN-1. Technique: partition. Oracle: specification.
    #[test]
    fn a_literal_sensitive_to_case_is_found_only_in_its_case() {
        let literals = [
            (b"Admin".to_vec(), Case::Sensitive),
            (b"admin".to_vec(), Case::AsciiInsensitive),
        ];
        let set = set(&literals);
        assert_eq!(
            found(&set, b"ADMIN Admin"),
            [
                Occurrence { literal: 1, end: 5 },
                Occurrence {
                    literal: 0,
                    end: 11
                },
                Occurrence {
                    literal: 1,
                    end: 11
                }
            ]
        );
        assert_eq!(set.len(), 2);
        assert!(!set.is_empty());
        assert!(set.memory() > 0);
    }

    /// Verifies: REQ-PATTERN-2. Technique: boundary. Oracle: specification.
    #[test]
    fn a_literal_sensitive_to_case_across_two_segments_is_confirmed_by_the_tail() {
        let literals = [(b"GetObject".to_vec(), Case::Sensitive)];
        let set = set(&literals);
        let mut scan = set.scan();
        let mut found = Vec::new();
        for segment in [&b"xxGet"[..], b"Obj", b"ectgetobject"] {
            let _ = set.resume(&mut scan, segment, |occurrence| {
                found.push(occurrence);
                ControlFlow::Continue(())
            });
        }
        assert_eq!(
            found,
            [Occurrence {
                literal: 0,
                end: 11
            }]
        );
    }

    /// Verifies: REQ-PATTERN-1. Technique: partition. Oracle: specification.
    #[test]
    fn a_scan_stops_where_its_caller_breaks() {
        let literals = [(b"a".to_vec(), Case::Sensitive)];
        let set = set(&literals);
        let mut count = 0;
        set.find(b"aaaa", |_| {
            count += 1;
            if count == 2 {
                ControlFlow::Break(())
            } else {
                ControlFlow::Continue(())
            }
        });
        assert_eq!(count, 2);
        let mut scan = set.scan();
        let flow = set.resume(&mut scan, b"aa", |_| ControlFlow::Break(()));
        assert!(flow.is_break());
    }

    /// Verifies: REQ-PATTERN-1. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_record_of_literals_found_is_emptied_for_each_scan() {
        let literals = [
            (b"ab".to_vec(), Case::Sensitive),
            (b"cd".to_vec(), Case::AsciiInsensitive),
        ];
        let set = set(&literals);
        let mut seen = Seen::new();
        set.occurring(b"ab ab CD", &mut seen);
        assert_eq!(seen.found(), [0, 1]);
        assert!(seen.contains(0) && seen.contains(1));
        set.occurring(b"xcdx", &mut seen);
        assert_eq!(seen.found(), [1]);
        assert!(!seen.contains(0));
        assert!(!seen.contains(1_000));
    }

    /// Verifies: REQ-PATTERN-2. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_scan_broken_off_is_ended_where_it_was_broken_off() {
        let literals = [
            (b"a".to_vec(), Case::Sensitive),
            (b"abc".to_vec(), Case::Sensitive),
        ];
        let set = set(&literals);
        let mut scan = set.scan();
        let flow = set.resume(&mut scan, b"xab", |_| ControlFlow::Break(()));
        assert!(flow.is_break());
        assert!(scan.is_ended());
        assert_eq!(scan.consumed(), 2);
        let mut later = Vec::new();
        let flow = set.resume(&mut scan, b"bc", |occurrence| {
            later.push(occurrence);
            ControlFlow::Continue(())
        });
        assert!(flow.is_break());
        assert_eq!(later, []);
        assert_eq!(scan.consumed(), 2);
    }

    /// Verifies: REQ-PATTERN-1. Technique: partition. Oracle: specification.
    #[test]
    fn an_empty_literal_is_refused() {
        let refused = Literals::new([
            Literal {
                bytes: b"a",
                case: Case::Sensitive,
            },
            Literal {
                bytes: b"",
                case: Case::Sensitive,
            },
        ]);
        assert!(
            matches!(refused, Err(Error::EmptyLiteral { index: 1 })),
            "{refused:?}"
        );
    }

    /// Verifies: REQ-PATTERN-1. Technique: boundary. Oracle: specification.
    #[test]
    fn an_empty_set_finds_nothing() {
        let set = Literals::new([]).expect("an empty set");
        assert!(set.is_empty());
        assert_eq!(found(&set, b"anything"), []);
    }
}
