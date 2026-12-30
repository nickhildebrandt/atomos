// SPDX-License-Identifier: Apache-2.0

//! The search over the caller's chunks: the next match from an offset and
//! the one before it, each wrapping round the text or not, every match in
//! a span, and the count with the shown match's ordinal, capped.
//!
//! A match is found as regex-automata's own regular expressions find one,
//! here over chunks: the forward DFA reads bytes from where the search
//! begins until it can match no longer, which gives the end of the
//! leftmost match, preferring what the expression writes first; the
//! reverse DFA reads back from that end to the match's start. Matches
//! follow each other as a search of the flattened text gives them, but
//! for one rule: a match is never empty -- a search that finds an empty
//! one begins again a byte on, as regex's iterator does after an empty
//! match -- since a person is shown and moved to what a match covers.
//!
//! The match before an offset is the one that begins nearest before it
//! and ends by it: the reverse DFA, unanchored, reads back from the offset
//! and stops at each place a match may begin, where the forward DFA,
//! anchored, says which match begins there.

use std::ops::{ControlFlow, Range};

use regex_automata::Anchored;
use regex_automata::hybrid::LazyStateID;
use regex_automata::hybrid::dfa::{Cache, DFA};
use regex_automata::util::start;

use crate::chunks::{Chunks, Walker, index, widened};
use crate::literal::{Literal, Rare};
use crate::pattern::{self, Case, Compiled, Error, Syntax};
use crate::queries::Ticket;

/// The most matches counted: past it the count says "1000+" and no
/// ordinal past it is given.
pub const CAP: usize = 1000;

/// Why a search stopped before its end.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Stopped {
    /// A newer query began, or the bar cancelled.
    #[error("the search was cancelled by a newer query")]
    Cancelled,
    /// The lazy DFA gave up, which the search never configures it to:
    /// said rather than taken as no match.
    #[error("the search's automaton gave up")]
    GaveUp,
}

/// Whether a search goes on from the text's other end once it reaches
/// one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Wrap {
    /// Round the text: past the end to the start, or before the start to
    /// the end.
    Around,
    /// Not past the end, or before the start.
    Stop,
}

/// How many matches a text holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Count {
    /// This many.
    Exactly(usize),
    /// More than this many: [`CAP`], said as "1000+".
    MoreThan(usize),
}

/// A text's count of matches, and the place of the match shown among
/// them: the "n of m" of a search bar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Tally {
    /// How many.
    pub count: Count,
    /// The shown match's place, from 1: how many matches begin at or
    /// before its start. None where none does, or past the cap.
    pub ordinal: Option<usize>,
}

/// A query compiled and ready to search with: the two lazy DFAs and the
/// states each has made so far.
#[derive(Debug, Clone)]
pub struct Finder {
    /// Forwards, leftmost-first.
    forward: DFA,
    /// Backwards, every match.
    reverse: DFA,
    /// The forward DFA's states.
    forward_cache: Cache,
    /// The reverse DFA's states.
    reverse_cache: Cache,
    /// A literal's characters, until its first search chooses the one to
    /// wait for.
    literal: Option<Literal>,
    /// The character a literal's search waits for.
    rare: Option<Rare>,
    /// Whether the query looks at the bytes around a place -- a line's
    /// start or end, a word's border --, so that a search reads the byte
    /// before its start and the one after its end.
    looks: bool,
}

impl Finder {
    /// A finder for `text`, read as `syntax` with `case`.
    ///
    /// # Errors
    ///
    /// Why `text` cannot be searched for: nothing typed, an expression
    /// malformed, a word boundary of Unicode's words, or more than a search
    /// may hold ([`Error`]).
    pub fn new(text: &str, syntax: Syntax, case: Case) -> Result<Self, Error> {
        pattern::compiled(text, syntax, case, &pattern::configuration()).map(Self::of)
    }

    /// The finder of `compiled`.
    fn of(compiled: Compiled) -> Self {
        let forward_cache = compiled.forward.create_cache();
        let reverse_cache = compiled.reverse.create_cache();
        Self {
            forward: compiled.forward,
            reverse: compiled.reverse,
            forward_cache,
            reverse_cache,
            literal: compiled.literal,
            rare: None,
            looks: compiled.looks,
        }
    }

    /// The first match that begins at or after `from`; with
    /// [`Wrap::Around`], where there is none, the text's first.
    ///
    /// # Errors
    ///
    /// Why the search stopped ([`Stopped`]).
    pub fn next<C: Chunks + ?Sized>(
        &mut self,
        chunks: &mut C,
        from: u64,
        wrap: Wrap,
        ticket: &Ticket,
    ) -> Result<Option<Range<u64>>, Stopped> {
        let mut walker = Walker::new(chunks, ticket);
        let mut found = self.first(&mut walker, from, u64::MAX)?;
        if found.is_none() && wrap == Wrap::Around {
            let start = walker.rewind()?;
            if start < from {
                found = self.first(&mut walker, start, u64::MAX)?;
            }
        }
        // A query replaced while its last chunk was read gives nothing.
        walker.current()?;
        Ok(found)
    }

    /// The match that begins nearest before `before` and ends by it; with
    /// [`Wrap::Around`], where there is none, the one nearest before the
    /// text's end.
    ///
    /// # Errors
    ///
    /// Why the search stopped ([`Stopped`]).
    pub fn previous<C: Chunks + ?Sized>(
        &mut self,
        chunks: &mut C,
        before: u64,
        wrap: Wrap,
        ticket: &Ticket,
    ) -> Result<Option<Range<u64>>, Stopped> {
        let mut walker = Walker::new(chunks, ticket);
        let mut found = self.last(&mut walker, before)?;
        if found.is_none() && wrap == Wrap::Around {
            let end = walker.seek(u64::MAX)?;
            if end > before {
                found = self.last(&mut walker, end)?;
            }
        }
        walker.current()?;
        Ok(found)
    }

    /// Each match within `span`, in order, handed to `each` as it is
    /// found, until `each` breaks -- a view's visible lines, every match
    /// there highlighted. The search is the span's, as regex-automata
    /// searches a span of its input: a match begins and ends within it,
    /// so one the whole text would carry past the span's end is cut there
    /// or not found, and its line's start and end, and a word's border,
    /// are still read from the text around it.
    ///
    /// # Errors
    ///
    /// Why the search stopped ([`Stopped`]).
    pub fn matches<C: Chunks + ?Sized>(
        &mut self,
        chunks: &mut C,
        span: Range<u64>,
        ticket: &Ticket,
        mut each: impl FnMut(Range<u64>) -> ControlFlow<()>,
    ) -> Result<(), Stopped> {
        let mut walker = Walker::new(chunks, ticket);
        let mut at = span.start;
        while let Some(found) = self.first(&mut walker, at, span.end)? {
            walker.current()?;
            at = found.end;
            if each(found).is_break() {
                break;
            }
        }
        Ok(())
    }

    /// The text's count of matches, up to [`CAP`], and the ordinal of the
    /// match shown that begins at `shown`.
    ///
    /// # Errors
    ///
    /// Why the search stopped ([`Stopped`]).
    pub fn tally<C: Chunks + ?Sized>(
        &mut self,
        chunks: &mut C,
        shown: Option<u64>,
        ticket: &Ticket,
    ) -> Result<Tally, Stopped> {
        let mut walker = Walker::new(chunks, ticket);
        let mut at = walker.rewind()?;
        let (mut count, mut ordinal) = (0, None);
        while count <= CAP
            && let Some(found) = self.first(&mut walker, at, u64::MAX)?
        {
            walker.current()?;
            count += 1;
            if shown.is_some_and(|shown| found.start <= shown) {
                ordinal = Some(count);
            }
            at = found.end;
        }
        walker.current()?;
        Ok(Tally {
            count: if count > CAP {
                Count::MoreThan(CAP)
            } else {
                Count::Exactly(count)
            },
            ordinal: ordinal.filter(|ordinal| *ordinal <= CAP),
        })
    }

    /// The first match that begins at or after `from` and ends by `until`.
    fn first<C: Chunks + ?Sized>(
        &mut self,
        walker: &mut Walker<'_, C>,
        from: u64,
        until: u64,
    ) -> Result<Option<Range<u64>>, Stopped> {
        if let Some(rare) = self.rare(walker, from)? {
            return self.first_literal(walker, rare, from, until);
        }
        let mut at = from;
        loop {
            let start = walker.seek(at)?;
            if start < at || start >= until {
                return Ok(None);
            }
            let Some(end) = self.forward_end(walker, start, until, Anchored::No)? else {
                return Ok(None);
            };
            let begin = self.reverse_start(walker, start, end)?;
            if begin < end {
                return Ok(Some(begin..end));
            }
            // An empty match: the next search begins a byte on.
            at = end.saturating_add(1);
        }
    }

    /// The character a literal's search waits for, chosen at its first
    /// search from the chunk at `at`; none for an expression, or a literal
    /// none of whose characters can be waited for.
    fn rare<C: Chunks + ?Sized>(
        &mut self,
        walker: &mut Walker<'_, C>,
        at: u64,
    ) -> Result<Option<Rare>, Stopped> {
        if self.literal.is_some() {
            // Sought first: a search cancelled on its way keeps the literal
            // for the next to choose from.
            walker.seek(at)?;
            self.rare = self
                .literal
                .take()
                .and_then(|literal| literal.rarest(walker.bytes()));
        }
        Ok(self.rare)
    }

    /// A literal's first match that begins at or after `from` and ends by
    /// `until`: at each place its `rare` character stands, the places a
    /// match holding it there may begin at, each tried by the anchored DFA
    /// once, the earliest first. A place between two of the character's
    /// is no match's start: its match would hold the character between.
    fn first_literal<C: Chunks + ?Sized>(
        &mut self,
        walker: &mut Walker<'_, C>,
        rare: Rare,
        from: u64,
        until: u64,
    ) -> Result<Option<Range<u64>>, Stopped> {
        // Every start below `low` is tried.
        let mut low = walker.seek(from)?;
        if low < from {
            return Ok(None);
        }
        while let Some(place) = rare_after(walker, rare, low + rare.shortest, until)? {
            let high = place - rare.shortest;
            for start in place.saturating_sub(rare.longest).max(low)..=high {
                if rare.opens(walker.byte(start)?)
                    && let Some(found) = self.anchored(walker, start, until)?
                {
                    return Ok(Some(found));
                }
            }
            low = high + 1;
        }
        Ok(None)
    }

    /// A literal's match that begins nearest before `before` and ends by
    /// it: at each place its `rare` character stands, read back from
    /// `before`, the places a match holding it there may begin at, the
    /// latest first.
    fn last_literal<C: Chunks + ?Sized>(
        &mut self,
        walker: &mut Walker<'_, C>,
        rare: Rare,
        before: u64,
    ) -> Result<Option<Range<u64>>, Stopped> {
        let end = walker.seek(before)?;
        // Every start at or above `top` is tried.
        let mut top = end;
        let mut below = end;
        while let Some(place) = rare_before(walker, rare, below)? {
            below = place;
            let low = place.saturating_sub(rare.longest);
            let Some(high) = place.checked_sub(rare.shortest) else {
                continue;
            };
            for start in (low..top.min(high + 1)).rev() {
                if walker.seek(start)? == start
                    && rare.opens(walker.byte(start)?)
                    && let Some(found) = self.anchored(walker, start, end)?
                {
                    return Ok(Some(found));
                }
            }
            top = top.min(low);
        }
        Ok(None)
    }

    /// The end of the match the forward DFA finds from `start` by
    /// `until`: leftmost-first, `anchored` at `start` or not.
    fn forward_end<C: Chunks + ?Sized>(
        &mut self,
        walker: &mut Walker<'_, C>,
        start: u64,
        until: u64,
        anchored: Anchored,
    ) -> Result<Option<u64>, Stopped> {
        // Each read of the text asks the ticket first: a search that begins
        // again after an empty match, or tries a start at every byte, may
        // read one chunk many times without stepping to another.
        walker.current()?;
        let behind = if self.looks {
            walker.byte_before(start)?
        } else {
            None
        };
        let configuration = start::Config::new().anchored(anchored).look_behind(behind);
        let mut state = self.forward_start(&configuration)?;
        walker.seek(start)?;
        let mut at = start;
        let mut found = None;
        loop {
            let offset = walker.offset();
            let bytes = walker.bytes();
            let from = index(at, offset, bytes.len());
            let to = index(until, offset, bytes.len());
            let read = bytes.get(from..to).unwrap_or_default();
            for (place, &byte) in (offset + widened(from)..).zip(read) {
                state = self
                    .forward
                    .next_state(&mut self.forward_cache, state, byte)
                    .map_err(gave_up)?;
                if state.is_tagged() {
                    if state.is_dead() {
                        return Ok(found);
                    }
                    // A match state is a byte late: the match ended
                    // before this byte.
                    found = state.is_match().then_some(place).or(found);
                }
            }
            at = offset + widened(to);
            if at >= until || !walker.forward()? {
                break;
            }
        }
        // The last byte's match is known by the byte after the end, or by
        // the text's end where it ends first.
        let after = if at < until {
            None
        } else {
            walker.byte(until)?
        };
        state = match after {
            Some(byte) => self
                .forward
                .next_state(&mut self.forward_cache, state, byte),
            None => self.forward.next_eoi_state(&mut self.forward_cache, state),
        }
        .map_err(gave_up)?;
        if state.is_match() {
            found = Some(at);
        }
        Ok(found)
    }

    /// The forward DFA's state at a search's start.
    fn forward_start(&mut self, configuration: &start::Config) -> Result<LazyStateID, Stopped> {
        self.forward
            .start_state(&mut self.forward_cache, configuration)
            .map_err(gave_up)
    }

    /// The start of the match that ends at `end`, read back no further
    /// than `start`: the earliest the reverse DFA, anchored at `end`,
    /// matches at.
    fn reverse_start<C: Chunks + ?Sized>(
        &mut self,
        walker: &mut Walker<'_, C>,
        start: u64,
        end: u64,
    ) -> Result<u64, Stopped> {
        if end == start {
            return Ok(start);
        }
        let ahead = walker.byte(end)?;
        let configuration = start::Config::new()
            .anchored(Anchored::Yes)
            .look_behind(ahead);
        let mut state = self
            .reverse
            .start_state(&mut self.reverse_cache, &configuration)
            .map_err(gave_up)?;
        walker.seek(end - 1)?;
        let mut at = end;
        let mut found = None;
        loop {
            let offset = walker.offset();
            let bytes = walker.bytes();
            let from = index(start, offset, bytes.len());
            let to = index(at, offset, bytes.len());
            let read = bytes.get(from..to).unwrap_or_default();
            let places = (offset + widened(from)..offset + widened(to)).rev();
            for (place, &byte) in places.zip(read.iter().rev()) {
                state = self
                    .reverse
                    .next_state(&mut self.reverse_cache, state, byte)
                    .map_err(gave_up)?;
                if state.is_tagged() {
                    if state.is_dead() {
                        return Ok(found.unwrap_or(start));
                    }
                    // A byte late, backwards: the match began after it.
                    found = state.is_match().then_some(place + 1).or(found);
                }
            }
            at = offset + widened(from);
            if at <= start || !walker.backward()? {
                break;
            }
        }
        // The walk ends at `start`: the text's start or a byte before it.
        state = match walker.byte_before(start)? {
            Some(byte) => self
                .reverse
                .next_state(&mut self.reverse_cache, state, byte),
            None => self.reverse.next_eoi_state(&mut self.reverse_cache, state),
        }
        .map_err(gave_up)?;
        if state.is_match() {
            found = Some(at);
        }
        // The forward DFA found a match ending at `end`, so the reverse one
        // finds its start: `start` itself is never taken.
        Ok(found.unwrap_or(start))
    }

    /// The match that begins nearest before `before` and ends by it.
    fn last<C: Chunks + ?Sized>(
        &mut self,
        walker: &mut Walker<'_, C>,
        before: u64,
    ) -> Result<Option<Range<u64>>, Stopped> {
        if let Some(rare) = self.rare(walker, before)? {
            return self.last_literal(walker, rare, before);
        }
        let end = walker.seek(before)?;
        let ahead = walker.byte(end)?;
        let configuration = start::Config::new()
            .anchored(Anchored::No)
            .look_behind(ahead);
        let mut state = self
            .reverse
            .start_state(&mut self.reverse_cache, &configuration)
            .map_err(gave_up)?;
        // Bytes before `at` are still to be read back.
        let mut at = end;
        while let Some(below) = at.checked_sub(1) {
            if walker.seek(below)? != below {
                break;
            }
            let offset = walker.offset();
            let bytes = walker.bytes();
            let to = index(at, offset, bytes.len());
            let mut begin = None;
            for (place, &byte) in (offset..offset + widened(to))
                .rev()
                .zip(bytes.get(..to).unwrap_or_default().iter().rev())
            {
                state = self
                    .reverse
                    .next_state(&mut self.reverse_cache, state, byte)
                    .map_err(gave_up)?;
                at = place;
                // A match may begin after this byte.
                if state.is_match() && place + 1 < end {
                    begin = Some(place + 1);
                    break;
                }
            }
            if let Some(begin) = begin
                && let Some(found) = self.anchored(walker, begin, end)?
            {
                return Ok(Some(found));
            }
        }
        state = self
            .reverse
            .next_eoi_state(&mut self.reverse_cache, state)
            .map_err(gave_up)?;
        if state.is_match() && at < end {
            return self.anchored(walker, at, end);
        }
        Ok(None)
    }

    /// The match that begins at `begin` and ends by `end`, where it is not
    /// empty.
    fn anchored<C: Chunks + ?Sized>(
        &mut self,
        walker: &mut Walker<'_, C>,
        begin: u64,
        end: u64,
    ) -> Result<Option<Range<u64>>, Stopped> {
        let stop = self.forward_end(walker, begin, end, Anchored::Yes)?;
        Ok(stop.filter(|stop| *stop > begin).map(|stop| begin..stop))
    }
}

/// The first place at or after `at`, and before `until`, of a byte
/// `rare` waits for.
fn rare_after<C: Chunks + ?Sized>(
    walker: &mut Walker<'_, C>,
    rare: Rare,
    at: u64,
    until: u64,
) -> Result<Option<u64>, Stopped> {
    let mut at = at;
    if walker.seek(at)? < at {
        return Ok(None);
    }
    loop {
        let offset = walker.offset();
        let bytes = walker.bytes();
        let from = index(at, offset, bytes.len());
        let to = index(until, offset, bytes.len());
        if let Some(place) = rare.find(bytes.get(from..to).unwrap_or_default()) {
            return Ok(Some(offset + widened(from + place)));
        }
        at = offset + widened(to);
        if at >= until || !walker.forward()? {
            return Ok(None);
        }
    }
}

/// The last place before `below` of a byte `rare` waits for.
fn rare_before<C: Chunks + ?Sized>(
    walker: &mut Walker<'_, C>,
    rare: Rare,
    below: u64,
) -> Result<Option<u64>, Stopped> {
    let Some(last) = below.checked_sub(1) else {
        return Ok(None);
    };
    if walker.seek(last)? != last {
        return Ok(None);
    }
    loop {
        let offset = walker.offset();
        let bytes = walker.bytes();
        let to = index(below, offset, bytes.len());
        if let Some(place) = rare.find_last(bytes.get(..to).unwrap_or_default()) {
            return Ok(Some(offset + widened(place)));
        }
        if !walker.backward()? {
            return Ok(None);
        }
    }
}

/// The lazy DFA's refusal to go on, which the search's configuration never
/// asks of it, said as [`Stopped::GaveUp`].
fn gave_up<E: std::error::Error>(_: E) -> Stopped {
    Stopped::GaveUp
}

#[cfg(test)]
mod tests {
    use std::ops::{ControlFlow, Range};

    use super::{CAP, Count, Finder, Stopped, Tally, Wrap};
    use crate::chunks::{Chunks, Pieces};
    use crate::pattern::{self, Case, Syntax};
    use crate::queries::{Queries, Ticket};

    /// A ticket no query replaces.
    fn ticket() -> Ticket {
        Queries::new().begin()
    }

    /// The finder of `text`.
    fn finder(text: &str, syntax: Syntax, case: Case) -> Finder {
        Finder::new(text, syntax, case).expect("a query")
    }

    /// Every match of `pieces`, each its start and end.
    fn all(finder: &mut Finder, pieces: &[&[u8]]) -> Vec<(u64, u64)> {
        let mut found = Vec::new();
        finder
            .matches(&mut Pieces::new(pieces), 0..u64::MAX, &ticket(), |each| {
                found.push((each.start, each.end));
                ControlFlow::Continue(())
            })
            .expect("a search");
        found
    }

    /// A text whose first chunk begins at `base`, as a terminal's ring
    /// does once its oldest blocks are gone.
    struct Shifted<'t> {
        /// The chunks.
        pieces: Pieces<'t>,
        /// The first chunk's offset.
        base: u64,
    }

    impl Chunks for Shifted<'_> {
        fn bytes(&self) -> &[u8] {
            self.pieces.bytes()
        }

        fn offset(&self) -> u64 {
            self.base + self.pieces.offset()
        }

        fn forward(&mut self) -> bool {
            self.pieces.forward()
        }

        fn backward(&mut self) -> bool {
            self.pieces.backward()
        }
    }

    /// A cursor that counts its steps and begins a new query at its
    /// `cancelling`th.
    struct Counted<'t> {
        /// The chunks.
        pieces: Pieces<'t>,
        /// The steps taken.
        steps: usize,
        /// The step that begins a new query.
        cancelling: usize,
        /// The bar whose query it begins.
        queries: Queries,
    }

    impl Counted<'_> {
        /// Counts a step, and begins a new query at the `cancelling`th.
        fn step(&mut self) {
            self.steps += 1;
            if self.steps == self.cancelling {
                drop(self.queries.begin());
            }
        }
    }

    /// A cursor over one chunk that counts its reads of the chunk's bytes
    /// and begins a new query at its `cancelling`th.
    struct Reading<'t> {
        /// The one chunk.
        bytes: &'t [u8],
        /// The reads made.
        reads: std::cell::Cell<usize>,
        /// The read that begins a new query.
        cancelling: usize,
        /// The bar whose query it begins.
        queries: Queries,
    }

    impl Chunks for Reading<'_> {
        fn bytes(&self) -> &[u8] {
            self.reads.set(self.reads.get() + 1);
            if self.reads.get() == self.cancelling {
                drop(self.queries.begin());
            }
            self.bytes
        }

        fn offset(&self) -> u64 {
            0
        }

        fn forward(&mut self) -> bool {
            false
        }

        fn backward(&mut self) -> bool {
            false
        }
    }

    impl Chunks for Counted<'_> {
        fn bytes(&self) -> &[u8] {
            self.pieces.bytes()
        }

        fn offset(&self) -> u64 {
            self.pieces.offset()
        }

        fn forward(&mut self) -> bool {
            self.step();
            self.pieces.forward()
        }

        fn backward(&mut self) -> bool {
            self.step();
            self.pieces.backward()
        }
    }

    /// Verifies: R23.19. Technique: partition. Oracle: specification.
    #[test]
    fn a_match_across_chunk_borders_is_found_as_one_within_a_chunk() {
        let pieces: [&[u8]; 3] = [b"$ ma", b"ke ins", b"tall\n"];
        let mut make = finder("make install", Syntax::Literal, Case::Sensitive);
        assert_eq!(all(&mut make, &pieces), [(2, 14)]);
        // A character split by a border, two bytes of U+00C4 apart, and
        // empty chunks between.
        let split: [&[u8]; 5] = [b"", b"x\xC3", b"", b"\x84y", b""];
        let mut capital = finder("\u{C4}y", Syntax::Literal, Case::Sensitive);
        assert_eq!(all(&mut capital, &split), [(1, 4)]);
        let mut small = finder("\u{E4}Y", Syntax::Literal, Case::Insensitive);
        assert_eq!(all(&mut small, &split), [(1, 4)]);
        // Nothing to search: no chunk at all.
        assert_eq!(all(&mut make, &[]), Vec::<(u64, u64)>::new());
    }

    /// Verifies: R23.19. Technique: partition. Oracle: specification.
    #[test]
    fn smart_case_finds_any_case_until_a_capital_is_typed() {
        let pieces: [&[u8]; 2] = [b"make MAKE M", b"ake"];
        let mut small = finder("make", Syntax::Literal, Case::Smart);
        assert_eq!(all(&mut small, &pieces), [(0, 4), (5, 9), (10, 14)]);
        let mut capital = finder("Make", Syntax::Literal, Case::Smart);
        assert_eq!(all(&mut capital, &pieces), [(10, 14)]);
        let mut sensitive = finder("make", Syntax::Literal, Case::Sensitive);
        assert_eq!(all(&mut sensitive, &pieces), [(0, 4)]);
        // In an expression a class's name is no capital typed.
        let mut class = finder(r"m\S+", Syntax::Expression, Case::Smart);
        assert_eq!(all(&mut class, &pieces), [(0, 4), (5, 9), (10, 14)]);
    }

    /// Verifies: R23.19. Technique: partition. Oracle: specification.
    #[test]
    fn a_line_s_start_and_end_and_a_word_s_border_are_seen_across_chunks() {
        let lines: [&[u8]; 4] = [b"ab\r", b"\nb", b"a\n", b"ba"];
        let mut start = finder("^b", Syntax::Expression, Case::Sensitive);
        assert_eq!(all(&mut start, &lines), [(4, 5), (7, 8)]);
        let mut end = finder("b$", Syntax::Expression, Case::Sensitive);
        assert_eq!(all(&mut end, &lines), [(1, 2)]);
        let mut text_end = finder("a$", Syntax::Expression, Case::Sensitive);
        assert_eq!(all(&mut text_end, &lines), [(5, 6), (8, 9)]);
        let words: [&[u8]; 3] = [b"c", b"ab a", b"b"];
        let mut word = finder(r"(?-u:\b)ab(?-u:\b)", Syntax::Expression, Case::Sensitive);
        assert_eq!(all(&mut word, &words), [(4, 6)]);
        // A text past its oldest block begins a line at its first byte and
        // ends one at its last, both ways.
        let shifted: [&[u8]; 2] = [b"b", b"\nb"];
        let mut cursor = Shifted {
            pieces: Pieces::new(&shifted),
            base: 1_000_000,
        };
        let mut both = |expression: &mut Finder| {
            let next = expression.next(&mut cursor, 0, Wrap::Stop, &ticket());
            let previous = expression.previous(&mut cursor, u64::MAX, Wrap::Stop, &ticket());
            (next, previous)
        };
        assert_eq!(
            both(&mut start),
            (
                Ok(Some(1_000_000..1_000_001)),
                Ok(Some(1_000_002..1_000_003))
            )
        );
        assert_eq!(
            both(&mut end),
            (
                Ok(Some(1_000_000..1_000_001)),
                Ok(Some(1_000_002..1_000_003))
            )
        );
        let mut whole = finder(r"\Ab\n|b\z", Syntax::Expression, Case::Sensitive);
        assert_eq!(
            both(&mut whole),
            (
                Ok(Some(1_000_000..1_000_002)),
                Ok(Some(1_000_002..1_000_003))
            )
        );
    }

    /// Verifies: R23.19. Technique: boundary. Oracle: specification.
    #[test]
    fn empty_matches_are_passed_over_and_none_is_given() {
        let pieces: [&[u8]; 2] = [b"ba", b"ab"];
        let mut repeated = finder("a*", Syntax::Expression, Case::Sensitive);
        assert_eq!(all(&mut repeated, &pieces), [(1, 3)]);
        let mut start = finder("^", Syntax::Expression, Case::Sensitive);
        assert_eq!(all(&mut start, &pieces), Vec::<(u64, u64)>::new());
        let mut lazy = finder("a*?", Syntax::Expression, Case::Sensitive);
        assert_eq!(all(&mut lazy, &pieces), Vec::<(u64, u64)>::new());
        let mut pieces = Pieces::new(&pieces);
        let (next, previous) = (
            lazy.next(&mut pieces, 0, Wrap::Around, &ticket()),
            lazy.previous(&mut pieces, 4, Wrap::Around, &ticket()),
        );
        assert_eq!((next, previous), (Ok(None), Ok(None)));
    }

    /// Verifies: R23.19. Technique: state-transition. Oracle: specification.
    #[test]
    fn the_next_match_wraps_round_the_text_or_stops_at_its_end() {
        let text: [&[u8]; 3] = [b"ab a", b"b a", b"b"];
        let mut ab = finder("ab", Syntax::Literal, Case::Sensitive);
        let mut next = |from: u64, wrap: Wrap| {
            ab.next(&mut Pieces::new(&text), from, wrap, &ticket())
                .expect("a search")
        };
        assert_eq!(next(0, Wrap::Stop), Some(0..2));
        assert_eq!(next(1, Wrap::Stop), Some(3..5));
        assert_eq!(next(7, Wrap::Stop), None);
        assert_eq!(next(7, Wrap::Around), Some(0..2));
        assert_eq!(next(99, Wrap::Around), Some(0..2));
        let mut none = finder("zz", Syntax::Literal, Case::Sensitive);
        let mut pieces = Pieces::new(&text);
        assert_eq!(none.next(&mut pieces, 3, Wrap::Around, &ticket()), Ok(None));
        assert_eq!(none.next(&mut pieces, 0, Wrap::Around, &ticket()), Ok(None));
    }

    /// Verifies: R23.19. Technique: state-transition. Oracle: specification.
    #[test]
    fn the_previous_match_begins_nearest_before_the_offset_and_ends_by_it() {
        let text: [&[u8]; 3] = [b"ab a", b"b a", b"b"];
        let mut ab = finder("ab", Syntax::Literal, Case::Sensitive);
        let mut previous = |before: u64, wrap: Wrap| {
            ab.previous(&mut Pieces::new(&text), before, wrap, &ticket())
                .expect("a search")
        };
        assert_eq!(previous(8, Wrap::Stop), Some(6..8));
        assert_eq!(previous(7, Wrap::Stop), Some(3..5));
        assert_eq!(previous(2, Wrap::Stop), Some(0..2));
        assert_eq!(previous(1, Wrap::Stop), None);
        assert_eq!(previous(1, Wrap::Around), Some(6..8));
        assert_eq!(previous(99, Wrap::Stop), Some(6..8));
        // Overlapping matches: the nearest start, though a search from the
        // text's start passes over it.
        let three: [&[u8]; 2] = [b"a", b"aa"];
        let mut aa = finder("aa", Syntax::Literal, Case::Sensitive);
        let mut pieces = Pieces::new(&three);
        assert_eq!(
            aa.previous(&mut pieces, 3, Wrap::Stop, &ticket()),
            Ok(Some(1..3))
        );
        assert_eq!(all(&mut aa, &three), [(0, 2)]);
        // A match at the text's very start, read back to its end of text.
        assert_eq!(
            aa.previous(&mut pieces, 2, Wrap::Stop, &ticket()),
            Ok(Some(0..2))
        );
        // Where the nearest start's own match is empty, one further back.
        let mut either = finder("a|", Syntax::Expression, Case::Sensitive);
        let text: [&[u8]; 2] = [b"xa", b"b"];
        assert_eq!(
            either.previous(&mut Pieces::new(&text), 3, Wrap::Stop, &ticket()),
            Ok(Some(1..2))
        );
        // A literal's rarest character at the text's first byte, with a
        // character before it in the literal: no match begins before it.
        let mut late = finder("xb", Syntax::Literal, Case::Sensitive);
        assert_eq!(
            late.previous(&mut Pieces::new(&[b"bxxxx"]), 5, Wrap::Stop, &ticket()),
            Ok(None)
        );
        // No match at all, wrapping or not, and a text that ends at once.
        let mut none = finder("zz", Syntax::Literal, Case::Sensitive);
        let mut pieces = Pieces::new(&three);
        assert_eq!(
            none.previous(&mut pieces, 3, Wrap::Around, &ticket()),
            Ok(None)
        );
        assert_eq!(
            none.previous(&mut pieces, 1, Wrap::Around, &ticket()),
            Ok(None)
        );
        assert_eq!(
            none.previous(&mut Pieces::new(&[]), 0, Wrap::Around, &ticket()),
            Ok(None)
        );
    }

    /// Verifies: R23.19. Technique: partition. Oracle: specification.
    #[test]
    fn every_match_of_a_span_is_handed_on_until_the_caller_breaks() {
        let text: [&[u8]; 2] = [b"ab ab ", b"ab ab"];
        let mut ab = finder("ab", Syntax::Literal, Case::Sensitive);
        let mut within = |span: Range<u64>, most: usize| {
            let mut found = Vec::new();
            ab.matches(&mut Pieces::new(&text), span, &ticket(), |each| {
                found.push((each.start, each.end));
                if found.len() == most {
                    ControlFlow::Break(())
                } else {
                    ControlFlow::Continue(())
                }
            })
            .expect("a search");
            found
        };
        assert_eq!(within(2..10, 9), [(3, 5), (6, 8)]);
        assert_eq!(within(0..11, 2), [(0, 2), (3, 5)]);
        assert_eq!(within(4..5, 9), Vec::<(u64, u64)>::new());
        assert_eq!(within(20..30, 9), Vec::<(u64, u64)>::new());
        // The search is the span's: a match the whole text carries past
        // its end is cut there, or not found, and the text around it is
        // still read for a line's end.
        let text: [&[u8]; 2] = [b"aaa", b"a\nab"];
        let spanned = |query: &str, span: Range<u64>| {
            let mut found = Vec::new();
            finder(query, Syntax::Expression, Case::Sensitive)
                .matches(&mut Pieces::new(&text), span, &ticket(), |each| {
                    found.push((each.start, each.end));
                    ControlFlow::Continue(())
                })
                .expect("a search");
            found
        };
        assert_eq!(spanned("a+", 0..2), [(0, 2)]);
        assert_eq!(spanned("ab|a", 5..6), [(5, 6)]);
        assert_eq!(spanned("ab", 5..6), Vec::<(u64, u64)>::new());
        assert_eq!(spanned("a$", 0..4), [(3, 4)]);
        assert_eq!(spanned("a$", 0..3), Vec::<(u64, u64)>::new());
    }

    /// Verifies: R23.19. Technique: boundary. Oracle: specification.
    #[test]
    fn the_tally_counts_to_the_cap_and_says_more_past_it() {
        let mut a = finder("a", Syntax::Literal, Case::Sensitive);
        for (length, count) in [
            (0, Count::Exactly(0)),
            (CAP - 1, Count::Exactly(CAP - 1)),
            (CAP, Count::Exactly(CAP)),
            (CAP + 1, Count::MoreThan(CAP)),
        ] {
            let text = vec![b'a'; length];
            let pieces: Vec<&[u8]> = text.chunks(7).collect();
            let mut tally = |shown: Option<u64>| {
                a.tally(&mut Pieces::new(&pieces), shown, &ticket())
                    .expect("a search")
            };
            let last = u64::try_from(length).expect("a length");
            let first = (length > 0).then_some(1);
            assert_eq!(
                tally(None),
                Tally {
                    count,
                    ordinal: None
                }
            );
            assert_eq!(tally(Some(0)).ordinal, first);
            let ordinal = (1..=CAP).contains(&length).then_some(length);
            assert_eq!(tally(Some(last.saturating_sub(1))).ordinal, ordinal);
        }
        // Offsets the caller's own: the text begins past its oldest block,
        // and the tally reads back to it.
        let text: [&[u8]; 3] = [b"xa", b"a", b"x"];
        let mut shifted = Shifted {
            pieces: Pieces::new(&text),
            base: 1_000_000,
        };
        while shifted.forward() {}
        assert_eq!(
            a.tally(&mut shifted, Some(1_000_002), &ticket()),
            Ok(Tally {
                count: Count::Exactly(2),
                ordinal: Some(2)
            })
        );
        assert_eq!(
            a.previous(&mut shifted, 1_000_002, Wrap::Stop, &ticket()),
            Ok(Some(1_000_001..1_000_002))
        );
        assert_eq!(
            a.next(&mut shifted, 0, Wrap::Stop, &ticket()),
            Ok(Some(1_000_001..1_000_002))
        );
        // Nothing before the text's first byte, by either path.
        let mut expression = finder("a", Syntax::Expression, Case::Sensitive);
        for searching in [&mut a, &mut expression] {
            assert_eq!(
                searching.previous(&mut shifted, 1_000_000, Wrap::Stop, &ticket()),
                Ok(None)
            );
            assert_eq!(
                searching.previous(&mut shifted, 1_000_000, Wrap::Around, &ticket()),
                Ok(Some(1_000_002..1_000_003))
            );
        }
    }

    /// Verifies: R23.19, R12.3. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_new_query_stops_the_last_before_the_next_chunk_it_would_visit() {
        let text = vec![b'x'; 1000];
        let pieces: Vec<&[u8]> = text.chunks(10).collect();
        let mut none = finder("needle", Syntax::Literal, Case::Smart);
        for cancelling in [1, 2, 37] {
            // A cursor over the text, standing at its end or its start, its
            // own query's ticket beside it.
            let counted = |at_end: bool| {
                let queries = Queries::new();
                let ticket = queries.begin();
                let mut counted = Counted {
                    pieces: Pieces::new(&pieces),
                    steps: 0,
                    cancelling,
                    queries,
                };
                while at_end && counted.pieces.forward() {}
                (counted, ticket)
            };
            let (mut ahead, ticket) = counted(false);
            assert_eq!(
                none.next(&mut ahead, 0, Wrap::Around, &ticket),
                Err(Stopped::Cancelled)
            );
            assert_eq!(ahead.steps, cancelling);
            let (mut back, ticket) = counted(true);
            assert_eq!(
                none.previous(&mut back, 1000, Wrap::Around, &ticket),
                Err(Stopped::Cancelled)
            );
            assert_eq!(back.steps, cancelling);
            let (mut counting, ticket) = counted(true);
            assert_eq!(
                none.tally(&mut counting, None, &ticket),
                Err(Stopped::Cancelled)
            );
            assert_eq!(counting.steps, cancelling);
        }
        // A query replaced between two matches of one chunk hands on no
        // match more.
        let queries = Queries::new();
        let ticket = queries.begin();
        let mut x = finder("x", Syntax::Literal, Case::Sensitive);
        let mut handed = 0;
        let stopped = x.matches(&mut Pieces::new(&[b"xxx"]), 0..3, &ticket, |_| {
            handed += 1;
            drop(queries.begin());
            ControlFlow::Continue(())
        });
        assert_eq!((stopped, handed), (Err(Stopped::Cancelled), 1));
        let counted = x.tally(&mut Pieces::new(&[b"xxx"]), None, &queries.begin());
        assert!(counted.is_ok());
        queries.cancel();
        assert_eq!(
            x.tally(&mut Pieces::new(&[b"xxx"]), None, &ticket),
            Err(Stopped::Cancelled)
        );
        // A query replaced while its one chunk is read gives no match it
        // found there, by any search.
        let mut y = finder("y", Syntax::Literal, Case::Sensitive);
        let gone = queries.begin();
        queries.cancel();
        for searching in [&mut x, &mut y] {
            let mut one = Pieces::new(&[b"xxx"]);
            assert_eq!(
                searching.next(&mut one, 0, Wrap::Around, &gone),
                Err(Stopped::Cancelled)
            );
            assert_eq!(
                searching.previous(&mut one, 3, Wrap::Around, &gone),
                Err(Stopped::Cancelled)
            );
            assert_eq!(
                searching.tally(&mut one, None, &gone),
                Err(Stopped::Cancelled)
            );
        }
    }

    /// Verifies: R23.19, R12.3. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_new_query_stops_the_last_within_one_chunk_it_reads_again_and_again() {
        // One chunk of 4000 bytes: an expression whose match is empty at
        // every place begins again at each, and one whose every start is a
        // candidate that verifies to nothing tries each -- thousands of
        // reads of the chunk, no step to another. A query begun at the
        // fifth read ends the search within a read or two of it.
        let text = vec![b'x'; 4000];
        for (query, backwards) in [("a*", false), ("|x", true), ("(?:.*y)?", false)] {
            let queries = Queries::new();
            let ticket = queries.begin();
            let mut reading = Reading {
                bytes: &text,
                reads: std::cell::Cell::new(0),
                cancelling: 5,
                queries,
            };
            let mut searching = finder(query, Syntax::Expression, Case::Sensitive);
            let found = if backwards {
                searching.previous(&mut reading, 4000, Wrap::Stop, &ticket)
            } else {
                searching.next(&mut reading, 0, Wrap::Stop, &ticket)
            };
            assert_eq!(found, Err(Stopped::Cancelled), "{query}");
            assert!(
                reading.reads.get() <= 10,
                "{query}: {}",
                reading.reads.get()
            );
        }
        // Left alone, the same cursor is read back to its start, where
        // there is no chunk before.
        let mut alone = Reading {
            bytes: &text,
            reads: std::cell::Cell::new(0),
            cancelling: 0,
            queries: Queries::new(),
        };
        let mut y = finder("y", Syntax::Literal, Case::Sensitive);
        assert_eq!(
            y.previous(&mut alone, 4000, Wrap::Stop, &ticket()),
            Ok(None)
        );
        assert_eq!(y.next(&mut alone, 0, Wrap::Stop, &ticket()), Ok(None));
    }

    /// Verifies: R23.19. Technique: state-transition. Oracle: specification.
    #[test]
    fn a_literal_s_first_search_cancelled_on_its_way_leaves_its_rare_character_to_the_next() {
        let text = vec![b'x'; 1000];
        let pieces: Vec<&[u8]> = text.chunks(10).collect();
        let mut needle = finder("needle", Syntax::Literal, Case::Sensitive);
        let queries = Queries::new();
        let ticket = queries.begin();
        let mut counted = Counted {
            pieces: Pieces::new(&pieces),
            steps: 0,
            cancelling: 1,
            queries,
        };
        // Cancelled at its first step towards the far offset, before it
        // stood on the chunk the character is chosen from.
        assert_eq!(
            needle.previous(&mut counted, 1000, Wrap::Stop, &ticket),
            Err(Stopped::Cancelled)
        );
        assert!(needle.literal.is_some() && needle.rare.is_none());
        // The next search chooses it.
        assert_eq!(
            needle.previous(&mut Pieces::new(&pieces), 1000, Wrap::Stop, &self::ticket()),
            Ok(None)
        );
        assert!(needle.literal.is_none() && needle.rare.is_some());
    }

    /// Verifies: R23.19. Technique: fault-injection. Oracle: relation.
    #[test]
    fn a_search_whose_states_are_dropped_at_every_step_finds_what_any_finds() {
        // No room for a state: the lazy DFA drops every state it made each
        // time it makes one, in the middle of a search and of reading a
        // state's transitions, and the search goes on with the identifier
        // the DFA gives it.
        let dropping = pattern::configuration()
            .cache_capacity(0)
            .skip_cache_capacity_check(true);
        let text: [&[u8]; 4] = [b"the needle, ", b"THE NEE", b"DLE and", b" the needle"];
        for (query, syntax) in [
            ("the needle", Syntax::Literal),
            (r"n\w+e", Syntax::Expression),
        ] {
            let compiled =
                pattern::compiled(query, syntax, Case::Smart, &dropping).expect("a query");
            let mut kept = finder(query, syntax, Case::Smart);
            let mut dropped = Finder::of(compiled);
            assert_eq!(all(&mut dropped, &text), all(&mut kept, &text));
            for at in [0, 5, 13, 30, 40] {
                let mut pieces = Pieces::new(&text);
                assert_eq!(
                    dropped.next(&mut pieces, at, Wrap::Around, &ticket()),
                    kept.next(&mut pieces, at, Wrap::Around, &ticket())
                );
                assert_eq!(
                    dropped.previous(&mut pieces, at, Wrap::Around, &ticket()),
                    kept.previous(&mut pieces, at, Wrap::Around, &ticket())
                );
            }
        }
    }

    /// Verifies: R23.19. Technique: fault-injection. Oracle: specification.
    #[test]
    fn a_lazy_dfa_that_gives_up_is_said_and_never_taken_as_no_match() {
        let giving_up = pattern::configuration()
            .cache_capacity(0)
            .skip_cache_capacity_check(true)
            .minimum_cache_clear_count(Some(0));
        let compiled =
            pattern::compiled("ab", Syntax::Literal, Case::Sensitive, &giving_up).expect("a query");
        let mut finder = Finder::of(compiled);
        assert_eq!(
            finder.next(&mut Pieces::new(&[b"xab"]), 0, Wrap::Stop, &ticket()),
            Err(Stopped::GaveUp)
        );
        let said =
            [Stopped::Cancelled, Stopped::GaveUp].map(|stopped| atomos_error::said(&stopped));
        assert_eq!(
            said,
            [
                "the search was cancelled by a newer query",
                "the search's automaton gave up"
            ]
        );
    }
}
