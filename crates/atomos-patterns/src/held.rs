// SPDX-License-Identifier: Apache-2.0

//! The fast runner, for a person's own text held in memory alone (decision
//! 0425 as amended 2026-12-31, the coordinator's ruling): regex-automata's
//! hybrid lazy DFAs of a [`Query`], one forwards, leftmost-first, one
//! backwards, every match -- what find walks a document's or a history's
//! chunks with, a byte at a time, where the caller holds them.
//!
//! Its steps are no one's to grant and it never resumes across a stream's
//! segments: it is built from a person's own query alone, never from a
//! foreign pattern -- a rule, a request, a schema -- and runs over a text
//! of their own, never over a stream. Those are the stepped runner's
//! ([`Program`](crate::Program)). It is here beside it because it read a
//! person's own text faster than the stepped runner where a person waits
//! for it (measurement 0587): one reading of a pattern, one set of
//! dialects and errors, two runners, each for its own texts.
//!
//! A search drives it: [`Held::start`] in a direction with the byte behind
//! the place it starts at, [`Held::next`] for each byte read in that
//! direction, [`Held::end`] where the text ends. A [`State`] says whether a
//! match ended a byte before, as regex-automata's lazy DFA says it.

use regex_automata::hybrid::LazyStateID;
use regex_automata::hybrid::dfa::{self, Cache, DFA};
use regex_automata::nfa::thompson;
use regex_automata::util::start;
use regex_automata::{Anchored, MatchKind};

use crate::query::{CACHE_BYTES, Error, PROGRAM_BYTES, Query};

/// The way a text is read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// From a place on, leftmost-first: where a match ends.
    Forward,
    /// From a place back, every match: where a match begins.
    Backward,
}

/// The states each direction may make, and whether a search gives up.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Room {
    /// The bytes the states each direction makes may take; past them the
    /// states are dropped together and the search goes on. None holds the
    /// least the automaton must, dropped at every state made.
    pub cache: usize,
    /// After how many drops in one search it gives up; none: never.
    pub drops: Option<usize>,
}

impl Default for Room {
    /// [`CACHE_BYTES`] each direction, and never given up: there is no other
    /// runner to fall back on, and a search too slow is cancelled by the
    /// next query.
    fn default() -> Self {
        Self {
            cache: CACHE_BYTES,
            drops: None,
        }
    }
}

atomos_error::error! {
    /// A runner that gave up, as [`Room::drops`] lets it: said, never taken as
    /// no match.
    #[error("the search's automaton gave up")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct GaveUp;
}

/// A query's two lazy DFAs.
#[derive(Debug, Clone)]
pub struct Held {
    /// Forwards, leftmost-first.
    forward: DFA,
    /// Backwards, every match.
    backward: DFA,
}

/// The states each direction has made so far: a search's own.
#[derive(Debug, Clone)]
pub struct Caches {
    /// The forward DFA's states.
    forward: Cache,
    /// The backward DFA's states.
    backward: Cache,
}

/// Where a search stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct State(LazyStateID);

impl State {
    /// Whether the state is one of the few a search looks at: a match, the
    /// dead state, or one made on the way. A search reads past every other
    /// at once.
    #[must_use]
    pub fn is_marked(self) -> bool {
        self.0.is_tagged()
    }

    /// Whether no match can follow.
    #[must_use]
    pub fn is_dead(self) -> bool {
        self.0.is_dead()
    }

    /// Whether a match ended before the byte last read: a byte late, as a
    /// lazy DFA knows it.
    #[must_use]
    pub fn is_match(self) -> bool {
        self.0.is_match()
    }
}

impl Held {
    /// The runner of `query`, its states in `room`.
    ///
    /// # Errors
    ///
    /// [`Error::TooLarge`] where an automaton is larger than
    /// [`PROGRAM_BYTES`], or the room holds too few states.
    pub fn new(query: &Query, room: Room) -> Result<Self, Error> {
        let lazy = DFA::config()
            .cache_capacity(room.cache)
            .skip_cache_capacity_check(room.cache == 0)
            .minimum_cache_clear_count(room.drops);
        Ok(Self {
            forward: automaton(
                query,
                false,
                lazy.clone().match_kind(MatchKind::LeftmostFirst),
            )?,
            backward: automaton(query, true, lazy.match_kind(MatchKind::All))?,
        })
    }

    /// The states of a search, none made yet.
    #[must_use]
    pub fn caches(&self) -> Caches {
        Caches {
            forward: self.forward.create_cache(),
            backward: self.backward.create_cache(),
        }
    }

    /// The state a search in `direction` starts in, `anchored` at its place
    /// or not, with `behind` the byte before that place in the direction
    /// read -- the one after it, backwards --, none at the text's edge.
    ///
    /// # Errors
    ///
    /// [`GaveUp`].
    pub fn start(
        &self,
        caches: &mut Caches,
        direction: Direction,
        anchored: bool,
        behind: Option<u8>,
    ) -> Result<State, GaveUp> {
        let configuration = start::Config::new()
            .anchored(if anchored {
                Anchored::Yes
            } else {
                Anchored::No
            })
            .look_behind(behind);
        let (automaton, cache) = self.of(caches, direction);
        automaton
            .start_state(cache, &configuration)
            .map(State)
            .map_err(|_| GaveUp)
    }

    /// The state after `byte`, read in `direction` from `state`.
    ///
    /// # Errors
    ///
    /// [`GaveUp`].
    #[inline]
    pub fn next(
        &self,
        caches: &mut Caches,
        direction: Direction,
        state: State,
        byte: u8,
    ) -> Result<State, GaveUp> {
        let (automaton, cache) = self.of(caches, direction);
        automaton
            .next_state(cache, state.0, byte)
            .map(State)
            .map_err(|_| GaveUp)
    }

    /// The state after the text's edge, read in `direction` from `state`.
    ///
    /// # Errors
    ///
    /// [`GaveUp`].
    pub fn end(
        &self,
        caches: &mut Caches,
        direction: Direction,
        state: State,
    ) -> Result<State, GaveUp> {
        let (automaton, cache) = self.of(caches, direction);
        automaton
            .next_eoi_state(cache, state.0)
            .map(State)
            .map_err(|_| GaveUp)
    }

    /// The automaton of `direction`, and its cache.
    #[inline]
    fn of<'a>(&'a self, caches: &'a mut Caches, direction: Direction) -> (&'a DFA, &'a mut Cache) {
        match direction {
            Direction::Forward => (&self.forward, &mut caches.forward),
            Direction::Backward => (&self.backward, &mut caches.backward),
        }
    }
}

/// The lazy DFA of `query`, `reverse` or not, configured as `lazy`.
fn automaton(query: &Query, reverse: bool, lazy: dfa::Config) -> Result<DFA, Error> {
    let nfa = thompson::Compiler::new()
        .configure(
            thompson::Config::new()
                .reverse(reverse)
                .nfa_size_limit(Some(PROGRAM_BYTES))
                .which_captures(thompson::WhichCaptures::None),
        )
        .build_from_hir(query.expression().hir())
        .map_err(|_| Error::TooLarge)?;
    DFA::builder()
        .configure(lazy)
        .build_from_nfa(nfa)
        .map_err(|_| Error::TooLarge)
}

#[cfg(test)]
mod tests {
    use super::{Direction, GaveUp, Held, Room, State};
    use crate::query::{self, Case, Error, Syntax};

    /// The runner of `text` read as `syntax`, in `room`.
    fn held(text: &str, syntax: Syntax, room: Room) -> Result<Held, Error> {
        Held::new(
            &query::read(text, syntax, Case::Sensitive).expect("a query"),
            room,
        )
    }

    /// Where the leftmost-first match from 0 ends in `haystack`, read
    /// forwards to the end.
    fn end(held: &Held, haystack: &[u8]) -> Result<Option<usize>, GaveUp> {
        let mut caches = held.caches();
        let mut state = held.start(&mut caches, Direction::Forward, false, None)?;
        let mut found = None;
        for (place, &byte) in haystack.iter().enumerate() {
            state = held.next(&mut caches, Direction::Forward, state, byte)?;
            if state.is_marked() {
                if state.is_dead() {
                    return Ok(found);
                }
                found = state.is_match().then_some(place).or(found);
            }
        }
        state = held.end(&mut caches, Direction::Forward, state)?;
        Ok(if state.is_match() {
            Some(haystack.len())
        } else {
            found
        })
    }

    /// Where the match that ends at `end` begins, read back anchored.
    fn start(held: &Held, haystack: &[u8], end: usize) -> Result<Option<usize>, GaveUp> {
        let mut caches = held.caches();
        let ahead = haystack.get(end).copied();
        let mut state: State = held.start(&mut caches, Direction::Backward, true, ahead)?;
        let mut found = None;
        for place in (0..end).rev() {
            state = held.next(&mut caches, Direction::Backward, state, haystack[place])?;
            if state.is_dead() {
                return Ok(found);
            }
            found = state.is_match().then_some(place + 1).or(found);
        }
        state = held.end(&mut caches, Direction::Backward, state)?;
        Ok(if state.is_match() { Some(0) } else { found })
    }

    /// Verifies: R23.19. Technique: partition. Oracle: specification.
    #[test]
    fn a_match_s_end_is_read_forwards_and_its_start_backwards() {
        let needle = held("needle", Syntax::Literal, Room::default()).expect("a runner");
        let haystack = b"hay, a needle, hay";
        assert_eq!(end(&needle, haystack), Ok(Some(13)));
        assert_eq!(start(&needle, haystack, 13), Ok(Some(7)));
        assert_eq!(end(&needle, b"hay"), Ok(None));
        // Leftmost-first: the alternative written first, where both begin.
        let both = held("ab|abc", Syntax::Expression, Room::default()).expect("a runner");
        assert_eq!(end(&both, b"xabc"), Ok(Some(3)));
        // A line's end read at the text's own.
        let line = held("e$", Syntax::Expression, Room::default()).expect("a runner");
        assert_eq!(end(&line, b"ab\nde"), Ok(Some(5)));
        assert_eq!(start(&line, b"ab\nde", 5), Ok(Some(4)));
    }

    /// Verifies: R23.19. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_runner_with_no_room_finds_the_same_or_gives_up_when_told_to() {
        let dropping = Room {
            cache: 0,
            drops: None,
        };
        let giving_up = Room {
            cache: 0,
            drops: Some(0),
        };
        let haystack = b"the needle, THE NEEDLE";
        let kept = held(r"n\w+e", Syntax::Expression, Room::default()).expect("a runner");
        let dropped = held(r"n\w+e", Syntax::Expression, dropping).expect("a runner");
        assert_eq!(end(&dropped, haystack), end(&kept, haystack));
        assert_eq!(end(&kept, haystack), Ok(Some(10)));
        let gives_up = held("ab", Syntax::Literal, giving_up).expect("a runner");
        assert_eq!(end(&gives_up, b"xab"), Err(GaveUp));
        assert_eq!(GaveUp.to_string(), "the search's automaton gave up");
    }

    /// Verifies: R23.19. Technique: boundary. Oracle: specification.
    #[test]
    fn a_query_too_large_to_hold_is_refused() {
        assert!(matches!(
            held(r"(?:\w{100}){100}", Syntax::Expression, Room::default()),
            Err(Error::TooLarge)
        ));
    }
}
