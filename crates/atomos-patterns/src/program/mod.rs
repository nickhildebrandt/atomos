// SPDX-License-Identifier: Apache-2.0

//! The one program form: a regular expression read from its dialect into
//! regex-syntax's high-level representation ([`Expression`]), compiled to
//! one Thompson automaton of regex-automata ([`Program`]), and run by two
//! runners over that same automaton -- the lazy automaton with a cache of a
//! fixed size ([`Cache`]), and the Pike machine it hands a run to where the
//! cache would not pay. Neither backtracks: a search takes time in
//! proportion to the text's length at most times the automaton's size, and
//! every step it takes is granted by its caller ([`Steps`]). A search over
//! a stream goes on from segment to segment ([`Stream`]), its state a set
//! of automaton states the caller keeps.

use std::sync::atomic::{AtomicU64, Ordering};

use regex_automata::nfa::thompson::{self, NFA, WhichCaptures};
use regex_automata::util::primitives::{PatternID, StateID};
use regex_syntax::hir::Hir;

use crate::error::Error;
use crate::program::look::Side;
use crate::steps::Steps;

pub use crate::program::captures::Captures;
pub use crate::program::lazy::Cache;

mod captures;
mod lazy;
mod look;
mod pike;
mod transition;

/// The identity the next program is given, so that a cache knows the
/// program it belongs to.
static IDENTITIES: AtomicU64 = AtomicU64::new(1);

/// The size of each state's record in a cache beside its transitions and
/// its automaton states: its entry, its identity's header in the index and
/// the index's own share, in bytes.
pub(crate) const STATE_OVERHEAD: usize = 96;

/// The fewest states a cache holds, whatever its bound in bytes.
pub(crate) const FEWEST_STATES: usize = 16;

/// A regular expression read from its dialect: the program form before it
/// is compiled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Expression {
    /// The expression in the one program form.
    hir: Hir,
    /// Whether a match must begin where a search begins.
    anchored: bool,
}

impl Expression {
    /// The expression of `hir`, anchored where a search begins if
    /// `anchored`.
    pub(crate) fn new(hir: Hir, anchored: bool) -> Self {
        Self { hir, anchored }
    }

    /// The expression in the one program form.
    #[must_use]
    pub fn hir(&self) -> &Hir {
        &self.hir
    }

    /// Whether a match must begin where a search begins.
    #[must_use]
    pub fn is_anchored(&self) -> bool {
        self.anchored
    }
}

/// The bounds of a program: what its compiled automaton and each cache of
/// its lazy automaton may take, in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    /// The most bytes the compiled automaton may take; a larger program is
    /// refused (a counted repetition is written out, so `[^\n]{5000}` is
    /// five thousand states).
    pub program: usize,
    /// The most bytes each cache of the lazy automaton may take, as
    /// [`Cache::size`] counts them: its states' transitions, their
    /// automaton states and their records by their lengths, and the space
    /// of a run by its capacity. A cache holds sixteen states whatever the
    /// bound, so the least it takes is theirs and the run's. The vectors
    /// and the index its states are held in grow by doubling, so the heap
    /// may hold up to as much again beyond the states' lengths.
    pub cache: usize,
}

impl Default for Limits {
    /// One mebibyte for the automaton, two for each cache.
    fn default() -> Self {
        Self {
            program: 1 << 20,
            cache: 2 << 20,
        }
    }
}

/// What a search found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Searched {
    /// A match ends at this offset.
    Matched(usize),
    /// No match: the text decides it.
    Unmatched,
    /// A step was refused at this offset: the search stopped there,
    /// undecided.
    Unfinished(usize),
}

/// How a run ended, a suspension at a segment's end among them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Ran {
    /// A match ends at this offset.
    Matched(usize),
    /// No match.
    Unmatched,
    /// A step was refused at this offset.
    Unfinished(usize),
    /// The segment ended before anything was decided.
    Suspended,
}

/// A compiled regular expression: one Thompson automaton, and what its
/// runners need of it.
#[derive(Debug, Clone)]
pub struct Program {
    /// The automaton.
    nfa: NFA,
    /// The class of each byte: bytes no transition and no assertion tells
    /// apart share one.
    classes: [u8; 256],
    /// How many classes there are: the width of a cache's table.
    stride: usize,
    /// Whether the automaton holds an assertion, so that the side of a
    /// position counts.
    looks: bool,
    /// Whether a match must begin where a search begins.
    anchored: bool,
    /// The program's identity, which its caches carry.
    identity: u64,
    /// How many bytes the states of each cache may take.
    cache_bytes: usize,
}

impl Program {
    /// Compiles `expression` within `limits`.
    ///
    /// # Errors
    ///
    /// [`Error::Larger`] where the automaton is larger than
    /// `limits.program`, [`Error::Unbuilt`] where regex-automata refuses it
    /// for another reason.
    pub fn new(expression: &Expression, limits: &Limits) -> Result<Self, Error> {
        let configuration = thompson::Config::new()
            .utf8(false)
            .shrink(false)
            .which_captures(WhichCaptures::All)
            .nfa_size_limit(Some(limits.program));
        let nfa = thompson::Compiler::new()
            .configure(configuration)
            .build_from_hir(&expression.hir)
            .map_err(|error| match error.size_limit() {
                Some(limit) => Error::Larger { limit },
                None => Error::Unbuilt(Box::new(error)),
            })?;
        let assertions = nfa.look_set_any();
        // Only the crate's readers make an expression, and none writes an
        // assertion the runners do not decide, such as Unicode's word
        // boundaries.
        debug_assert!(
            assertions.subtract(look::decided()).is_empty(),
            "an assertion no runner decides"
        );
        let looks = !assertions.is_empty();
        let mut classes = [0_u8; 256];
        let mut seen: Vec<(u8, u8)> = Vec::new();
        for byte in 0..=u8::MAX {
            let side = if looks { Side::of(byte).number() } else { 0 };
            let signature = (nfa.byte_classes().get(byte), side);
            let class = if let Some(class) = seen.iter().position(|&held| held == signature) {
                class
            } else {
                seen.push(signature);
                seen.len() - 1
            };
            classes[usize::from(byte)] = u8::try_from(class).unwrap_or(u8::MAX);
        }
        let stride = seen.len();
        // A program every match of which begins where a search does -- `^`
        // outside multiline mode, `\A` -- is run anchored, so that a search
        // ends at the first byte no match can begin with.
        let anchored = expression.anchored || nfa.is_always_start_anchored();
        Ok(Self {
            nfa,
            classes,
            stride,
            looks,
            anchored,
            identity: IDENTITIES.fetch_add(1, Ordering::Relaxed),
            cache_bytes: limits.cache,
        })
    }

    /// A cache of the lazy automaton for this program, empty.
    #[must_use]
    pub fn cache(&self) -> Cache {
        Cache::new(self)
    }

    /// The class of `byte`.
    fn class(&self, byte: u8) -> usize {
        usize::from(self.classes[usize::from(byte)])
    }

    /// `side` as a state of the lazy automaton records it: every side is
    /// one where no assertion reads it.
    fn normalised(&self, side: Side) -> Side {
        if self.looks { side } else { Side::Other }
    }

    /// The state a search begins in.
    fn start(&self) -> StateID {
        if self.anchored {
            self.nfa.start_anchored()
        } else {
            self.nfa.start_unanchored()
        }
    }

    /// The side of the position `from` of `haystack`, from the byte before
    /// it.
    fn side_before(haystack: &[u8], from: usize) -> Side {
        from.checked_sub(1)
            .and_then(|before| haystack.get(before))
            .map_or(Side::Edge, |&byte| Side::of(byte))
    }

    /// Searches `haystack` from `from` for the leftmost-first match, the
    /// one a backtracking engine of the dialect finds first, and says where
    /// it ends. The bytes before `from` are read only as the context of
    /// assertions.
    pub fn leftmost(
        &self,
        cache: &mut Cache,
        haystack: &[u8],
        from: usize,
        steps: &mut impl Steps,
    ) -> Searched {
        self.search(cache, haystack, from, false, steps)
    }

    /// Searches `haystack` from `from` for any match, and says where the
    /// first match to be known ends: the least end of every match. The
    /// bytes before `from` are read only as the context of assertions.
    pub fn earliest(
        &self,
        cache: &mut Cache,
        haystack: &[u8],
        from: usize,
        steps: &mut impl Steps,
    ) -> Searched {
        self.search(cache, haystack, from, true, steps)
    }

    /// A search over the whole of `haystack` from `from`.
    fn search(
        &self,
        cache: &mut Cache,
        haystack: &[u8],
        from: usize,
        earliest: bool,
        steps: &mut impl Steps,
    ) -> Searched {
        let from = from.min(haystack.len());
        let before = Self::side_before(haystack, from);
        match cache.run(
            self,
            haystack,
            from,
            &[self.start()],
            before,
            earliest,
            true,
            steps,
        ) {
            Ran::Matched(end) => Searched::Matched(end),
            Ran::Unmatched | Ran::Suspended => Searched::Unmatched,
            Ran::Unfinished(at) => Searched::Unfinished(at),
        }
    }

    /// The leftmost-first match in `haystack` from `from` and where each of
    /// its groups matched, or `None` where there is none; `Err` with the
    /// offset where a step was refused.
    ///
    /// Each state visited is a step, and each copy of a run's slots -- two
    /// for each group, the whole match counted -- one step for each slot,
    /// so that a step takes a time no number of groups makes longer, and
    /// the slots a search holds are no more than the steps granted to it.
    /// [`groups_bound`](Self::groups_bound) says the most it takes.
    ///
    /// # Errors
    ///
    /// The offset where a step was refused, the search undecided.
    pub fn captures(
        &self,
        haystack: &[u8],
        from: usize,
        steps: &mut impl Steps,
    ) -> Result<Option<Captures>, usize> {
        captures::run(
            &self.nfa,
            haystack,
            from.min(haystack.len()),
            self.anchored,
            steps,
        )
    }

    /// The most steps a search for a match's end over `length` bytes
    /// takes, by whichever runner, and the most a stream's segment of
    /// `length` bytes takes: a constant of the compiled program per byte,
    /// known before any search. A search for the groups has its own bound
    /// ([`groups_bound`](Self::groups_bound)).
    ///
    /// A step of either runner visits each state of the automaton at most
    /// once per position; the lazy automaton charges a byte once more, and
    /// at a byte where its cache is full it may visit the states again, once
    /// after emptying it or once in the Pike machine it hands over to. So a
    /// position costs at most twice the automaton's states and one, and the
    /// end of the text one position more. A caller that builds a budget from
    /// the lengths of what it will search -- a request's values, a flow's
    /// segments -- builds it from this.
    #[must_use]
    pub fn bound(&self, length: usize) -> u64 {
        let states = u64::try_from(self.nfa.states().len()).unwrap_or(u64::MAX);
        let per_position = states.saturating_mul(2).saturating_add(1);
        u64::try_from(length)
            .unwrap_or(u64::MAX)
            .saturating_add(1)
            .saturating_mul(per_position)
    }

    /// The most steps a search for the groups of a match
    /// ([`captures`](Self::captures)) over `length` bytes takes: a constant
    /// of the compiled program per byte, known before any search.
    ///
    /// At each position the groups machine visits each state of the
    /// automaton at most once, copies the slots of each state that consumes
    /// a byte, and copies them once more where a match ends. So a position
    /// costs at most the states times one more than the slots, and the
    /// slots once more; the end of the text is one position more.
    #[must_use]
    pub fn groups_bound(&self, length: usize) -> u64 {
        let states = u64::try_from(self.nfa.states().len()).unwrap_or(u64::MAX);
        let slots = u64::try_from(self.nfa.group_info().slot_len()).unwrap_or(u64::MAX);
        let per_position = states
            .saturating_mul(slots.saturating_add(1))
            .saturating_add(slots);
        u64::try_from(length)
            .unwrap_or(u64::MAX)
            .saturating_add(1)
            .saturating_mul(per_position)
    }

    /// The number of the group named `name`, if the expression names one.
    #[must_use]
    pub fn group(&self, name: &str) -> Option<usize> {
        self.nfa.group_info().to_index(PatternID::ZERO, name)
    }

    /// A search over a stream, at its start.
    #[must_use]
    pub fn stream(&self) -> Stream {
        Stream {
            program: self.identity,
            threads: vec![self.start()],
            before: Side::Edge,
            consumed: 0,
            decided: None,
        }
    }

    /// Goes on with `stream` over its next `segment`; the first match to be
    /// known, as [`earliest`](Self::earliest) finds it, with its end
    /// counted from the stream's start. `None` while the stream so far
    /// decides nothing; once decided, the same answer is given again. A
    /// stream another program began is not gone on with: it is unfinished
    /// where it stands.
    pub fn resume(
        &self,
        cache: &mut Cache,
        stream: &mut Stream,
        segment: &[u8],
        steps: &mut impl Steps,
    ) -> Option<Searched> {
        self.go_on(cache, stream, segment, false, steps)
    }

    /// Ends `stream`: whether a match ends where it ends.
    pub fn finish(
        &self,
        cache: &mut Cache,
        stream: &mut Stream,
        steps: &mut impl Steps,
    ) -> Searched {
        self.go_on(cache, stream, &[], true, steps)
            .unwrap_or(Searched::Unmatched)
    }

    /// Goes on with `stream` over `segment`, at whose end the stream ends
    /// if `ends`.
    fn go_on(
        &self,
        cache: &mut Cache,
        stream: &mut Stream,
        segment: &[u8],
        ends: bool,
        steps: &mut impl Steps,
    ) -> Option<Searched> {
        if stream.decided.is_some() {
            return stream.decided;
        }
        if stream.program != self.identity {
            return Some(Searched::Unfinished(stream.consumed));
        }
        let ran = cache.run(
            self,
            segment,
            0,
            &stream.threads,
            stream.before,
            true,
            ends,
            steps,
        );
        let decided = match ran {
            Ran::Matched(end) => Searched::Matched(stream.consumed + end),
            Ran::Unmatched => Searched::Unmatched,
            Ran::Unfinished(at) => Searched::Unfinished(stream.consumed + at),
            Ran::Suspended => {
                stream.threads.clear();
                stream.threads.extend_from_slice(cache.threads());
                stream.before = cache.before();
                stream.consumed += segment.len();
                return None;
            }
        };
        stream.decided = Some(decided);
        stream.decided
    }
}

/// The state of a search over a stream between its segments: the set of
/// automaton states it is in, the side of the last byte, and how many bytes
/// it consumed. It belongs to its caller -- a flow and its direction, a
/// request's body -- and is handed to the program with each segment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Stream {
    /// The identity of the program that began it, whose automaton states
    /// it holds.
    program: u64,
    /// The automaton states the search is in, in priority order.
    threads: Vec<StateID>,
    /// The side of the last byte consumed.
    before: Side,
    /// How many bytes the stream consumed before its next segment.
    consumed: usize,
    /// What the stream decided, once decided.
    decided: Option<Searched>,
}

impl Stream {
    /// How many bytes the stream consumed.
    #[must_use]
    pub fn consumed(&self) -> usize {
        self.consumed
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::{Just, Strategy, any, prop_oneof, proptest};
    use regex_automata::Input;
    use regex_automata::nfa::thompson::pikevm::PikeVM;
    use regex_automata::util::syntax;
    use regex_syntax::ParserBuilder;
    use regex_syntax::hir::{Capture, Hir};

    use super::{Expression, Limits, Program, Searched};
    use crate::error::Error;
    use crate::steps::Steps;

    /// Limits whose cache holds the fewest states, so that a run empties
    /// it and hands over to the Pike machine on any text of length.
    const TINY: Limits = Limits {
        program: 1 << 20,
        cache: 0,
    };

    /// The expression of `pattern` in the regex stack's own syntax, read
    /// in byte mode.
    fn expression(pattern: &str, anchored: bool) -> Expression {
        let hir = ParserBuilder::new()
            .unicode(false)
            .utf8(false)
            .build()
            .parse(pattern)
            .expect("a pattern of the regex stack's syntax");
        Expression::new(hir, anchored)
    }

    /// The program of `pattern` within `limits`.
    fn program(pattern: &str, limits: &Limits) -> Program {
        Program::new(&expression(pattern, false), limits).expect("a program")
    }

    /// The regex stack's own Pike machine of `pattern`, in byte mode.
    fn reference(pattern: &str) -> PikeVM {
        PikeVM::builder()
            .syntax(syntax::Config::new().unicode(false).utf8(false))
            .thompson(regex_automata::nfa::thompson::Config::new().utf8(false))
            .build(pattern)
            .expect("a pattern the reference reads")
    }

    /// The reference's answer: the end of the leftmost-first match, or
    /// of the first match known if `earliest`.
    fn referenced(pattern: &str, haystack: &[u8], from: usize, earliest: bool) -> Searched {
        let reference = reference(pattern);
        let mut cache = reference.create_cache();
        let input = Input::new(haystack).range(from..).earliest(earliest);
        reference
            .find(&mut cache, input)
            .map_or(Searched::Unmatched, |found| Searched::Matched(found.end()))
    }

    /// A pattern of the regex stack's syntax over a small alphabet, with
    /// every construct the runners decide.
    fn patterns() -> impl Strategy<Value = String> {
        let atom = prop_oneof![
            Just("a".to_owned()),
            Just("b".to_owned()),
            Just("\\n".to_owned()),
            Just(".".to_owned()),
            Just("(?s:.)".to_owned()),
            Just("[ab]".to_owned()),
            Just("[^a]".to_owned()),
            Just("\\b".to_owned()),
            Just("\\B".to_owned()),
            Just("^".to_owned()),
            Just("$".to_owned()),
            Just("(?m:^)".to_owned()),
            Just("(?m:$)".to_owned()),
            Just("(?Rm:^)".to_owned()),
            Just("(?Rm:$)".to_owned()),
            Just("\\x{FF}".to_owned()),
        ];
        atom.prop_recursive(4, 24, 3, |inner| {
            prop_oneof![
                (inner.clone(), inner.clone()).prop_map(|(left, right)| format!("{left}{right}")),
                (inner.clone(), inner.clone())
                    .prop_map(|(left, right)| format!("(?:{left}|{right})")),
                inner.clone().prop_map(|inner| format!("({inner})")),
                inner.clone().prop_map(|inner| format!("(?:{inner})*")),
                inner.clone().prop_map(|inner| format!("(?:{inner})*?")),
                inner.clone().prop_map(|inner| format!("(?:{inner})+")),
                inner.clone().prop_map(|inner| format!("(?:{inner})??")),
                inner.prop_map(|inner| format!("(?:{inner}){{1,3}}")),
            ]
        })
    }

    /// A text over the same alphabet, with a carriage return, a capital and
    /// a byte above ASCII.
    fn texts() -> impl Strategy<Value = Vec<u8>> {
        proptest::collection::vec(
            prop_oneof![
                Just(b'a'),
                Just(b'b'),
                Just(b'\n'),
                Just(b'\r'),
                Just(b' '),
                Just(b'A'),
                Just(0xFF),
            ],
            0..24,
        )
    }

    /// A grant no search here spends.
    fn plenty() -> u64 {
        u64::MAX
    }

    /// A count of the steps taken, against a grant.
    #[derive(Debug)]
    struct Counted {
        /// The steps left of the grant.
        left: u64,
        /// The steps taken.
        taken: u64,
    }

    impl Steps for Counted {
        fn take(&mut self, count: u64) -> bool {
            if count > self.left {
                self.left = 0;
                return false;
            }
            self.left -= count;
            self.taken += count;
            true
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-PATTERN-3. Technique: property, differential. Oracle: reference.
        #[test]
        fn the_lazy_automaton_finds_the_leftmost_first_match_the_reference_finds(
            pattern in patterns(),
            haystack in texts(),
            from in 0_usize..4,
        ) {
            let from = from.min(haystack.len());
            let expected = referenced(&pattern, &haystack, from, false);
            for limits in [Limits::default(), TINY] {
                let program = program(&pattern, &limits);
                let mut cache = program.cache();
                let found = program.leftmost(&mut cache, &haystack, from, &mut plenty());
                assert_eq!(found, expected, "{pattern:?} on {haystack:?} from {from}");
            }
        }

        /// Verifies: REQ-PATTERN-3. Technique: property, differential. Oracle: reference.
        #[test]
        fn the_lazy_automaton_finds_the_first_end_the_reference_finds(
            pattern in patterns(),
            haystack in texts(),
        ) {
            let expected = referenced(&pattern, &haystack, 0, true);
            for limits in [Limits::default(), TINY] {
                let program = program(&pattern, &limits);
                let mut cache = program.cache();
                let found = program.earliest(&mut cache, &haystack, 0, &mut plenty());
                assert_eq!(found, expected, "{pattern:?} on {haystack:?}");
            }
        }

        /// Verifies: REQ-PATTERN-5. Technique: property, metamorphic. Oracle: relation.
        #[test]
        fn a_search_resumed_over_any_split_equals_the_whole_search(
            pattern in patterns(),
            haystack in texts(),
            cuts in proptest::collection::vec(any::<usize>(), 0..4),
        ) {
            for limits in [Limits::default(), TINY] {
                let program = program(&pattern, &limits);
                let mut cache = program.cache();
                let whole = program.earliest(&mut cache, &haystack, 0, &mut plenty());
                let mut cuts: Vec<usize> = cuts.iter().map(|cut| cut % (haystack.len() + 1)).collect();
                cuts.sort_unstable();
                let mut stream = program.stream();
                let mut other = program.cache();
                let mut decided = None;
                let mut from = 0;
                for cut in cuts.into_iter().chain([haystack.len()]) {
                    let segment = &haystack[from..cut];
                    from = cut;
                    if let Some(found) = program.resume(&mut other, &mut stream, segment, &mut plenty()) {
                        decided = Some(found);
                        break;
                    }
                    std::mem::swap(&mut cache, &mut other);
                }
                let decided = decided.unwrap_or_else(|| program.finish(&mut other, &mut stream, &mut plenty()));
                assert_eq!(decided, whole, "{pattern:?} on {haystack:?}");
            }
        }

        /// Verifies: REQ-PATTERN-4. Technique: property. Oracle: invariant.
        #[test]
        fn a_search_takes_no_step_beyond_its_grant_and_decides_alike_within_it(
            pattern in patterns(),
            haystack in texts(),
            grant in 0_u64..400,
        ) {
            for limits in [Limits::default(), TINY] {
                let program = program(&pattern, &limits);
                let whole = program.leftmost(&mut program.cache(), &haystack, 0, &mut plenty());
                let mut counted = Counted { left: grant, taken: 0 };
                let found = program.leftmost(&mut program.cache(), &haystack, 0, &mut counted);
                assert!(counted.taken <= grant, "{} of {grant}", counted.taken);
                match found {
                    Searched::Unfinished(at) => assert!(at <= haystack.len()),
                    decided => assert_eq!(decided, whole, "{pattern:?} on {haystack:?}"),
                }
            }
        }

        /// Verifies: REQ-PATTERN-8. Technique: property. Oracle: invariant.
        #[test]
        fn a_search_takes_no_more_steps_than_its_bound_says(
            pattern in patterns(),
            haystack in texts(),
            cuts in proptest::collection::vec(any::<usize>(), 0..4),
        ) {
            for limits in [Limits::default(), TINY] {
                let program = program(&pattern, &limits);
                let bound = program.bound(haystack.len());
                for earliest in [false, true] {
                    let mut counted = Counted { left: u64::MAX, taken: 0 };
                    let mut cache = program.cache();
                    if earliest {
                        program.earliest(&mut cache, &haystack, 0, &mut counted);
                    } else {
                        program.leftmost(&mut cache, &haystack, 0, &mut counted);
                    }
                    assert!(counted.taken <= bound, "{} of {bound}: {pattern:?} on {haystack:?}", counted.taken);
                }
                let mut counted = Counted { left: u64::MAX, taken: 0 };
                program.captures(&haystack, 0, &mut counted).expect("granted");
                let groups = program.groups_bound(haystack.len());
                assert!(counted.taken <= groups, "{} of {groups}: groups of {pattern:?}", counted.taken);
                let mut cuts: Vec<usize> = cuts.iter().map(|cut| cut % (haystack.len() + 1)).collect();
                cuts.sort_unstable();
                let mut stream = program.stream();
                let mut cache = program.cache();
                let mut from = 0;
                for cut in cuts.into_iter().chain([haystack.len()]) {
                    let segment = &haystack[from..cut];
                    from = cut;
                    let mut counted = Counted { left: u64::MAX, taken: 0 };
                    let decided = program.resume(&mut cache, &mut stream, segment, &mut counted);
                    let bound = program.bound(segment.len());
                    assert!(counted.taken <= bound, "{} of {bound}: a segment of {pattern:?}", counted.taken);
                    if decided.is_some() {
                        break;
                    }
                }
                let mut counted = Counted { left: u64::MAX, taken: 0 };
                program.finish(&mut cache, &mut stream, &mut counted);
                assert!(counted.taken <= program.bound(0), "{} at the end of {pattern:?}", counted.taken);
            }
        }

        /// Verifies: REQ-PATTERN-3. Technique: property, differential. Oracle: reference.
        #[test]
        fn the_groups_are_where_the_reference_puts_them(
            pattern in patterns(),
            haystack in texts(),
        ) {
            let reference = reference(&pattern);
            let mut cache = reference.create_cache();
            let mut expected = reference.create_captures();
            reference.captures(&mut cache, &haystack[..], &mut expected);
            let program = program(&pattern, &Limits::default());
            let found = program.captures(&haystack, 0, &mut plenty()).expect("granted");
            match found {
                None => assert!(!expected.is_match(), "{pattern:?} on {haystack:?}"),
                Some(found) => {
                    assert_eq!(found.len(), expected.group_len());
                    for group in 0..found.len() {
                        assert_eq!(
                            found.get(group),
                            expected.get_group(group).map(|span| span.range()),
                            "group {group} of {pattern:?} on {haystack:?}"
                        );
                    }
                }
            }
        }
    }

    /// Verifies: REQ-PATTERN-3. Technique: partition. Oracle: specification.
    #[test]
    fn an_anchored_program_matches_only_where_its_search_begins() {
        let program = Program::new(&expression("ab", true), &Limits::default()).expect("a program");
        let mut cache = program.cache();
        assert_eq!(
            program.leftmost(&mut cache, b"xab", 0, &mut plenty()),
            Searched::Unmatched
        );
        assert_eq!(
            program.leftmost(&mut cache, b"xab", 1, &mut plenty()),
            Searched::Matched(3)
        );
        let captures = program
            .captures(b"xab", 1, &mut plenty())
            .expect("granted")
            .expect("a match");
        assert_eq!(captures.get(0), Some(1..3));
        assert!(
            program
                .captures(b"xab", 0, &mut plenty())
                .expect("granted")
                .is_none()
        );
    }

    /// Verifies: REQ-PATTERN-3. Technique: partition. Oracle: specification.
    #[test]
    fn a_group_is_found_by_its_name() {
        let program = program("(?P<host>[a-z]+)\\.(?P<zone>[a-z]+)", &Limits::default());
        assert_eq!(program.group("host"), Some(1));
        assert_eq!(program.group("zone"), Some(2));
        assert_eq!(program.group("port"), None);
        let captures = program
            .captures(b"at example.org", 0, &mut plenty())
            .expect("granted")
            .expect("a match");
        assert_eq!(captures.get(2), Some(11..14));
        assert!(!captures.is_empty());
    }

    /// Verifies: REQ-PATTERN-4. Technique: boundary. Oracle: specification.
    #[test]
    fn a_program_larger_than_its_bound_is_refused() {
        let refused = Program::new(&expression("(?:a{1000}){1000}", false), &Limits::default());
        assert!(matches!(refused, Err(Error::Larger { .. })), "{refused:?}");
    }

    /// Verifies: REQ-PATTERN-3. Technique: partition. Oracle: specification.
    #[test]
    fn groups_of_one_name_twice_are_not_built() {
        let group = |index: u32| {
            Hir::capture(Capture {
                index,
                name: Some("x".into()),
                sub: Box::new(Hir::literal(*b"a")),
            })
        };
        let hir = Hir::concat(vec![group(1), group(2)]);
        let refused = Program::new(&Expression::new(hir, false), &Limits::default());
        assert!(matches!(refused, Err(Error::Unbuilt(_))), "{refused:?}");
    }

    /// Verifies: REQ-PATTERN-8. Technique: boundary. Oracle: specification.
    #[test]
    fn a_program_s_bound_grows_with_its_states_and_the_length() {
        let small = program("a", &Limits::default());
        let large = program("a{50}", &Limits::default());
        assert!(small.bound(0) >= 1);
        assert!(large.bound(10) > small.bound(10));
        assert_eq!(small.bound(9) * 2, small.bound(19));
        assert_eq!(small.bound(usize::MAX), u64::MAX);
    }

    /// Verifies: REQ-PATTERN-8. Technique: boundary. Oracle: specification.
    #[test]
    fn a_groups_search_is_charged_for_every_slot_it_copies() {
        // Three hundred groups in a row: few states are visited at each
        // position, but each consuming state copies all 602 slots.
        let pattern = "(x)".repeat(300);
        let program = program(&pattern, &Limits::default());
        let haystack = vec![b'x'; 300];
        let mut counted = Counted {
            left: u64::MAX,
            taken: 0,
        };
        let found = program
            .captures(&haystack, 0, &mut counted)
            .expect("granted")
            .expect("a match");
        assert_eq!(found.len(), 301);
        assert_eq!(found.get(300), Some(299..300));
        assert!(counted.taken >= 300 * 602, "{}", counted.taken);
        assert!(counted.taken <= program.groups_bound(haystack.len()));
        assert!(program.groups_bound(10) > program.bound(10));
        assert_eq!(program.groups_bound(usize::MAX), u64::MAX);
    }

    /// A grant of single steps alone: every visit, never a copy of groups.
    struct Visits;

    impl Steps for Visits {
        fn take(&mut self, count: u64) -> bool {
            count <= 1
        }
    }

    /// Verifies: REQ-PATTERN-4. Technique: boundary. Oracle: specification.
    #[test]
    fn a_groups_search_refused_a_copy_is_unfinished_where_it_stands() {
        let consuming = program("a(b)", &Limits::default());
        assert_eq!(consuming.captures(b"xab", 0, &mut Visits), Err(0));
        let empty = program("", &Limits::default());
        assert_eq!(empty.captures(b"", 0, &mut Visits), Err(0));
    }

    /// Verifies: REQ-PATTERN-4. Technique: boundary. Oracle: specification.
    #[test]
    fn a_run_handed_over_is_refused_its_last_step_at_the_text_s_end() {
        // No `x` in the text, so no match: the unanchored run lives to the
        // end, in the Pike machine once the fewest states no longer pay.
        let haystack = letters(600, b"abcdefghijklmnopqrstuvw", 0x2F6B_3A91);
        let program = program("[a-q][^u-z]{13}x", &TINY);
        let mut counted = Counted {
            left: u64::MAX,
            taken: 0,
        };
        let mut cache = program.cache();
        assert_eq!(
            program.leftmost(&mut cache, &haystack, 0, &mut counted),
            Searched::Unmatched
        );
        assert!(cache.emptied() >= 1);
        let mut short = Counted {
            left: counted.taken - 1,
            taken: 0,
        };
        assert_eq!(
            program.leftmost(&mut program.cache(), &haystack, 0, &mut short),
            Searched::Unfinished(600)
        );
    }

    /// A text of `length` letters drawn from `letters`, the same each run.
    fn letters(length: usize, letters: &[u8], mut seed: u32) -> Vec<u8> {
        (0..length)
            .map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 17;
                seed ^= seed << 5;
                letters[seed as usize % letters.len()]
            })
            .collect()
    }

    /// Verifies: REQ-PATTERN-4. Technique: boundary. Oracle: reference.
    #[test]
    fn every_grant_short_of_a_search_leaves_it_unfinished_or_decided_alike() {
        let pattern = "[a-q][^u-z]{13}x";
        let texts = [
            letters(600, b"abcdefghijklmnopq", 0x2545_F491),
            letters(600, b"abcdefghijklmnopqrstuvwxyz", 0x9E37_79B9),
            letters(600, b"abcdefghijklmnopqrstuvw", 0x2F6B_3A91),
        ];
        for haystack in &texts {
            for limits in [Limits::default(), TINY] {
                let program = program(pattern, &limits);
                for earliest in [false, true] {
                    let search = |steps: &mut Counted| {
                        let mut cache = program.cache();
                        if earliest {
                            program.earliest(&mut cache, haystack, 0, steps)
                        } else {
                            program.leftmost(&mut cache, haystack, 0, steps)
                        }
                    };
                    let mut counted = Counted {
                        left: u64::MAX,
                        taken: 0,
                    };
                    let whole = search(&mut counted);
                    assert_eq!(whole, referenced(pattern, haystack, 0, earliest));
                    let total = counted.taken;
                    let stride = usize::try_from(total / 300).unwrap_or(1).max(1);
                    for grant in (0..total)
                        .step_by(stride)
                        .chain(total.saturating_sub(80)..=total)
                    {
                        let mut counted = Counted {
                            left: grant,
                            taken: 0,
                        };
                        match search(&mut counted) {
                            Searched::Unfinished(at) => assert!(at <= haystack.len()),
                            decided => assert_eq!(decided, whole, "a grant of {grant}"),
                        }
                        assert!(counted.taken <= grant);
                    }
                }
                let mut counted = Counted {
                    left: u64::MAX,
                    taken: 0,
                };
                let groups = program
                    .captures(haystack, 0, &mut counted)
                    .expect("granted");
                for grant in [0, 1, counted.taken / 2, counted.taken.saturating_sub(1)] {
                    let mut short = Counted {
                        left: grant,
                        taken: 0,
                    };
                    match program.captures(haystack, 0, &mut short) {
                        Err(at) => assert!(at <= haystack.len()),
                        Ok(found) => assert_eq!(found, groups),
                    }
                }
            }
        }
    }

    /// Verifies: REQ-PATTERN-5. Technique: partition. Oracle: reference.
    #[test]
    fn a_stream_handed_to_the_pike_machine_goes_on_there() {
        let pattern = "[a-q][^u-z]{13}x";
        for (text, seed) in [
            (&b"abcdefghijklmnopq"[..], 0x2545_F491),
            (b"abcdefghijklmnopqrstuvwxyz", 0x9E37_79B9),
        ] {
            let haystack = letters(900, text, seed);
            let program = program(pattern, &TINY);
            let whole = referenced(pattern, &haystack, 0, true);
            let mut cache = program.cache();
            let mut stream = program.stream();
            let mut decided = None;
            for segment in haystack.chunks(50) {
                decided = program.resume(&mut cache, &mut stream, segment, &mut plenty());
                if decided.is_some() {
                    break;
                }
            }
            let decided =
                decided.unwrap_or_else(|| program.finish(&mut cache, &mut stream, &mut plenty()));
            assert_eq!(decided, whole);
        }
    }

    /// Verifies: REQ-PATTERN-3. Technique: partition. Oracle: specification.
    #[test]
    fn the_groups_machine_follows_assertions_unions_and_failures() {
        let program = program("\\b(a+|b+|c+)(?:[^\\x00-\\xFF])?", &Limits::default());
        let found = program
            .captures(b"x ccc", 0, &mut plenty())
            .expect("granted")
            .expect("a match");
        assert_eq!(found.get(1), Some(2..5));
        let mut counted = Counted { left: 3, taken: 0 };
        assert!(program.captures(b"x ccc", 0, &mut counted).is_err());
        let inner =
            Program::new(&expression("\\bb", false), &Limits::default()).expect("a program");
        assert_eq!(inner.captures(b"ab", 0, &mut plenty()), Ok(None));
    }

    /// Verifies: REQ-PATTERN-3. Technique: partition. Oracle: specification.
    #[test]
    #[cfg(debug_assertions)]
    #[should_panic(expected = "an assertion no runner decides")]
    fn a_unicode_word_boundary_is_no_expression_of_a_reader() {
        let hir = ParserBuilder::new()
            .build()
            .parse("\\b")
            .expect("a pattern");
        drop(Program::new(
            &Expression::new(hir, false),
            &Limits::default(),
        ));
    }

    /// Verifies: REQ-PATTERN-3. Technique: boundary. Oracle: reference.
    #[test]
    fn a_cache_that_fills_is_emptied_and_the_run_goes_on() {
        let program = program("[a-q][^u-z]{13}x", &TINY);
        let mut cache = program.cache();
        let mut seed = 0x2545_F491_u32;
        let haystack: Vec<u8> = (0..4000)
            .map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 17;
                seed ^= seed << 5;
                b"abcdefghijklmnopqrstuvwxyz"[(seed % 26) as usize]
            })
            .collect();
        let found = program.leftmost(&mut cache, &haystack, 0, &mut plenty());
        assert_eq!(found, referenced("[a-q][^u-z]{13}x", &haystack, 0, false));
        assert!(cache.emptied() >= 1);
        assert!(cache.states() >= 1);
    }

    /// Verifies: REQ-PATTERN-9. Technique: boundary. Oracle: invariant.
    #[test]
    fn a_cache_takes_no_more_bytes_than_its_bound_whatever_its_states_hold() {
        let limits = Limits {
            cache: 64 << 10,
            ..Limits::default()
        };
        let program = program("x[^\\n]{200}y", &limits);
        let mut cache = program.cache();
        let mut seed = 0x9E37_79B9_u32;
        let haystack: Vec<u8> = (0..20_000)
            .map(|_| {
                seed ^= seed << 13;
                seed ^= seed >> 17;
                seed ^= seed << 5;
                if seed % 2 == 0 { b'x' } else { b'z' }
            })
            .collect();
        let found = program.leftmost(&mut cache, &haystack, 0, &mut plenty());
        assert_eq!(found, Searched::Unmatched);
        assert!(cache.emptied() >= 1);
        assert!(
            cache.size() <= limits.cache,
            "{} of {}",
            cache.size(),
            limits.cache
        );
    }

    /// Verifies: REQ-PATTERN-9. Technique: boundary. Oracle: specification.
    #[test]
    fn a_cache_counts_the_space_of_a_run_beside_its_states() {
        let program = program("[^\\n]{2000}", &Limits::default());
        let states = program.nfa.states().len();
        assert!(states > 2000, "{states}");
        let cache = program.cache();
        assert_eq!(cache.states(), 1);
        // A step's two sets of automaton states hold each state twice.
        assert!(cache.size() >= 16 * states, "{} for {states}", cache.size());
    }

    /// Verifies: REQ-PATTERN-4. Technique: boundary. Oracle: specification.
    #[test]
    fn a_search_that_ends_early_is_granted_little_more_than_it_read() {
        let haystack = vec![b'x'; 65_536];
        for (pattern, anchored) in [("GET", true), ("^GET", false), ("\\AGET", false)] {
            let program = Program::new(&expression(pattern, anchored), &Limits::default())
                .expect("a program");
            let mut counted = Counted {
                left: 1_000,
                taken: 0,
            };
            let found = program.leftmost(&mut program.cache(), &haystack, 0, &mut counted);
            assert_eq!(found, Searched::Unmatched, "{pattern}");
            assert!(counted.taken < 1_000, "{pattern}: {}", counted.taken);
        }
    }

    /// Verifies: REQ-PATTERN-4. Technique: boundary. Oracle: specification.
    #[test]
    fn a_run_is_granted_at_most_twice_the_bytes_it_read() {
        // Anchored, the run ends after its 66th byte, which no match can
        // take; with every state cached, the bytes asked for are all it
        // takes: 64 and 64, where doubling asks took 64 and 128.
        let program =
            Program::new(&expression("x{65}y", true), &Limits::default()).expect("a program");
        let mut haystack = vec![b'x'; 66];
        haystack.extend_from_slice(&[b'z'; 4096]);
        let mut cache = program.cache();
        assert_eq!(
            program.leftmost(&mut cache, &haystack, 0, &mut plenty()),
            Searched::Unmatched
        );
        for read in [66, 67, 300, 2000] {
            let mut text = vec![b'x'; read - 1];
            text.push(b'z');
            text.extend_from_slice(&[b'x'; 4096]);
            let program =
                Program::new(&expression("x*y", true), &Limits::default()).expect("a program");
            let mut cache = program.cache();
            program.leftmost(&mut cache, &text, 0, &mut plenty());
            let mut counted = Counted {
                left: u64::MAX,
                taken: 0,
            };
            assert_eq!(
                program.leftmost(&mut cache, &text, 0, &mut counted),
                Searched::Unmatched
            );
            assert!(
                counted.taken <= 2 * read as u64,
                "{} granted for {read} bytes read",
                counted.taken
            );
        }
        let mut counted = Counted {
            left: u64::MAX,
            taken: 0,
        };
        program.leftmost(&mut cache, &haystack, 0, &mut counted);
        assert!(counted.taken <= 2 * 66, "{}", counted.taken);
    }

    /// Verifies: REQ-PATTERN-5. Technique: partition. Oracle: specification.
    #[test]
    fn a_stream_another_program_began_is_not_gone_on_with() {
        let first = program("a+", &Limits::default());
        let second = program("(?:b|c)+d", &Limits::default());
        let mut stream = first.stream();
        assert_eq!(
            first.resume(&mut first.cache(), &mut stream, b"xa", &mut plenty()),
            None
        );
        assert_eq!(
            second.resume(&mut second.cache(), &mut stream, b"bbd", &mut plenty()),
            Some(Searched::Unfinished(2))
        );
    }

    /// Verifies: REQ-PATTERN-5. Technique: partition. Oracle: specification.
    #[test]
    fn a_cache_handed_to_another_program_is_taken_over() {
        let first = program("a+", &Limits::default());
        let second = program("b+", &Limits::default());
        let mut cache = first.cache();
        assert_eq!(
            first.leftmost(&mut cache, b"xaa", 0, &mut plenty()),
            Searched::Matched(3)
        );
        assert_eq!(
            second.leftmost(&mut cache, b"xbb", 0, &mut plenty()),
            Searched::Matched(3)
        );
        assert_eq!(
            first.leftmost(&mut cache, b"bb", 0, &mut plenty()),
            Searched::Unmatched
        );
    }

    /// Verifies: REQ-PATTERN-5. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_decided_stream_says_the_same_again() {
        let program = program("ab", &Limits::default());
        let mut cache = program.cache();
        let mut stream = program.stream();
        assert_eq!(
            program.resume(&mut cache, &mut stream, b"xa", &mut plenty()),
            None
        );
        assert_eq!(stream.consumed(), 2);
        assert_eq!(
            program.resume(&mut cache, &mut stream, b"by", &mut plenty()),
            Some(Searched::Matched(3))
        );
        assert_eq!(
            program.resume(&mut cache, &mut stream, b"ab", &mut plenty()),
            Some(Searched::Matched(3))
        );
        assert_eq!(
            program.finish(&mut cache, &mut stream, &mut plenty()),
            Searched::Matched(3)
        );
    }

    /// Verifies: REQ-PATTERN-4. Technique: boundary. Oracle: specification.
    #[test]
    fn a_stream_whose_grant_is_spent_ends_unfinished() {
        let program = program("ab", &Limits::default());
        let mut cache = program.cache();
        let mut stream = program.stream();
        let mut steps = 0_u64;
        assert_eq!(
            program.resume(&mut cache, &mut stream, b"xxab", &mut steps),
            Some(Searched::Unfinished(0))
        );
    }

    /// Verifies: REQ-PATTERN-6. Technique: partition. Oracle: specification.
    #[test]
    fn the_expression_says_its_form_and_its_anchoring() {
        let expression = expression("a", true);
        assert!(expression.is_anchored());
        assert_eq!(expression.hir().properties().minimum_len(), Some(1));
    }
}
