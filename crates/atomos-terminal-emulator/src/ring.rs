// SPDX-License-Identifier: GPL-3.0-or-later
//
// From VTE 0.80.1 (src/cell.hh, src/ring.cc, src/ring.hh, src/vtedefines.hh),
// by Behdad Esfahbod, Egmont Koblinger and Christian Persch, under the
// LGPL-3.0-or-later, conveyed under the GPL-3.0-or-later as section 2 of the
// LGPL lets; the notice is in this crate's ATTRIBUTION.md; changed for atomos
// as docs/desktop/ports/terminal.md records.

//! Follows `vte`: `src/cell.hh`, `src/ring.cc`, `src/ring.hh`,
//! `src/vtedefines.hh`; translated into Rust with the history's streams in
//! memory, the writable rows shrunk back to a screenful on a resize, a
//! known hyperlink found by a hash map, each hyperlink's text held once and
//! its memory given back when it is collected, and the frozen rows'
//! records and attributes written in a fixed byte order.
//!
//! The rows of a screen, numbered from the start of its history, and the
//! pool of the hyperlinks its cells name.
//!
//! VTE's ring keeps its newest rows writable and freezes the older ones
//! into three streams: the rows' text in UTF-8, each row that does not wrap
//! softly ended by a line feed; their attributes, run-length encoded -- a
//! change written where they change, with the `id;uri` of the hyperlink its
//! cells name; and a record of each row, where its text and its attributes
//! begin. A frozen row is thawed from them whole: to be read, it is kept as
//! the row read last; to be written, it leaves the streams again. Rows keep
//! their absolute numbers, and the writable part always holds a screenful
//! and one row more, as VTE's does, so that every function of the screen
//! works on writable rows; a resize to fewer rows shrinks it back to that,
//! the oldest rows frozen into the streams.
//!
//! The streams stay in the memory of the daemon that holds the terminal,
//! with no file and no cipher (the study rustterminal, section 3.4); they
//! hold at most 255 rows more than the ring does, whose bytes they let go
//! of once every 256 rows dropped (`TAIL_PERIOD`), and none once the ring's
//! bound is lowered.

use std::cmp::{Ordering, Reverse};
use std::collections::{BinaryHeap, VecDeque};
use std::mem;
use std::sync::Arc;

use atomos_lookup::Lookup;

use crate::cell::{Attributes, Cell};
use crate::cluster::Clusters;
use crate::row::Row;
use crate::shown::HyperlinkId;
use crate::stream::Stream;

/// The most hyperlinks a screen's pool holds at once (VTE's
/// `VTE_HYPERLINK_COUNT_MAX`).
pub const HYPERLINK_COUNT_MAX: u32 = (1 << 20) - 2;

/// The index a hyperlink of a row read from the history takes, the pool
/// not holding it (VTE's `VTE_HYPERLINK_IDX_TARGET_IN_STREAM`):
/// [`Ring::hyperlink_at`] gives its `id;uri`.
pub const HYPERLINK_IN_HISTORY: u32 = HYPERLINK_COUNT_MAX + 1;

/// The longest id of a hyperlink, in bytes (VTE's
/// `VTE_HYPERLINK_ID_LENGTH_MAX`).
pub(crate) const HYPERLINK_ID_LENGTH_MAX: usize = 250;

/// The longest URI of a hyperlink, in bytes (VTE's
/// `VTE_HYPERLINK_URI_LENGTH_MAX`, the length Internet Explorer took).
pub(crate) const HYPERLINK_URI_LENGTH_MAX: usize = 2083;

/// The longest `id;uri` of a hyperlink, in bytes (VTE's
/// `VTE_HYPERLINK_TOTAL_LENGTH_MAX`).
const HYPERLINK_TOTAL_LENGTH_MAX: usize = HYPERLINK_ID_LENGTH_MAX + 1 + HYPERLINK_URI_LENGTH_MAX;

/// How many rows' worth of changes are counted before the pool of
/// hyperlinks is collected (VTE's 65536).
const HYPERLINK_GC_PERIOD: u64 = 65_536;

/// The changes a row frozen with hyperlinks counts towards the next
/// collection (VTE's 1024 in `freeze_row`).
const HYPERLINK_FROZEN_INCREMENT: u64 = 1024;

/// The fewest rows a ring keeps, VTE's floor.
const MAX_ROWS_FLOOR: u64 = 3;

/// The rows a writable part holds at first: VTE's mask of 31, plus one.
const WRITABLE_START: u64 = 32;

/// The bytes of a shared text's header beside its bytes: its two counts of
/// sharers (`Arc`'s strong and weak counts).
const ARC_HEADER: usize = 2 * size_of::<usize>();

/// How often, in rows dropped, the streams let go of the bytes of the rows
/// dropped (VTE's 256 in `discard_one_row`).
const TAIL_PERIOD: u64 = 256;

/// The bytes of a row's record (VTE's `RowRecord`): where its text begins
/// (8 bytes), where its attributes begin (8), its length in cells (2) and
/// its flags (2), each little-endian.
const RECORD_SIZE: u64 = 20;

/// A record's flag: the row's text is printable ASCII alone.
const RECORD_ASCII: u16 = 1;

/// A record's flag: the row wraps softly into the next.
const RECORD_SOFT_WRAPPED: u16 = 1 << 1;

/// Where a record's flags keep the row's four bidirectional flags.
const RECORD_BIDI_SHIFT: u16 = 2;

/// The bytes of an attribute change, before its hyperlink (VTE's
/// `CellAttrChange`): where its run's text ends (8 bytes), the packed
/// attributes (4), the colour triple (8) and the hyperlink's length (2),
/// each little-endian. The hyperlink's `id;uri` follows, and its length
/// again (2), so that the stream can be read backwards.
const CHANGE_SIZE: u64 = 22;

/// The bytes after a change's hyperlink that repeat its length.
const LENGTH_SIZE: u64 = 2;

/// The record of a frozen row (VTE's `RowRecord`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Record {
    /// Where the row's text begins in the text stream.
    text_start_offset: u64,
    /// Where the change of the row's first attributes is, or will be,
    /// in the attribute stream.
    attr_start_offset: u64,
    /// How many cells the row holds, for the rewrap.
    width: u16,
    /// Whether the row's text is printable ASCII alone, for the rewrap;
    /// false may hold ASCII alone too.
    is_ascii: bool,
    /// Whether the row wraps softly into the next.
    soft_wrapped: bool,
    /// The row's bidirectional flags.
    bidi_flags: u8,
}

/// Writes `field` into `bytes` from `at`.
fn put(bytes: &mut [u8], at: usize, field: &[u8]) {
    bytes[at..at + field.len()].copy_from_slice(field);
}

/// The `N` bytes of `bytes` from `at`, which a record's or a change's
/// fixed size holds.
fn field<const N: usize>(bytes: &[u8], at: usize) -> [u8; N] {
    let mut field = [0; N];
    field.copy_from_slice(&bytes[at..at + N]);
    field
}

impl Record {
    /// The record as the row stream keeps it.
    fn encode(&self) -> [u8; 20] {
        let mut flags = u16::from(self.bidi_flags & 0x0f) << RECORD_BIDI_SHIFT;
        if self.is_ascii {
            flags |= RECORD_ASCII;
        }
        if self.soft_wrapped {
            flags |= RECORD_SOFT_WRAPPED;
        }
        let mut bytes = [0; 20];
        put(&mut bytes, 0, &self.text_start_offset.to_le_bytes());
        put(&mut bytes, 8, &self.attr_start_offset.to_le_bytes());
        put(&mut bytes, 16, &self.width.to_le_bytes());
        put(&mut bytes, 18, &flags.to_le_bytes());
        bytes
    }

    /// The record the row stream keeps as `bytes`.
    fn decode(bytes: &[u8; 20]) -> Self {
        let flags = u16::from_le_bytes(field(bytes, 18));
        Self {
            text_start_offset: u64::from_le_bytes(field(bytes, 0)),
            attr_start_offset: u64::from_le_bytes(field(bytes, 8)),
            width: u16::from_le_bytes(field(bytes, 16)),
            is_ascii: flags & RECORD_ASCII != 0,
            soft_wrapped: flags & RECORD_SOFT_WRAPPED != 0,
            bidi_flags: u8::try_from((flags >> RECORD_BIDI_SHIFT) & 0x0f).unwrap_or(0),
        }
    }
}

/// An attribute change of the attribute stream, before its hyperlink
/// (VTE's `CellAttrChange`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Change {
    /// Where the text of the attributes' run ends: the first byte of text
    /// that no longer takes them.
    text_end_offset: u64,
    /// The packed attributes.
    bits: u32,
    /// The colour triple.
    colours: u64,
    /// The length of the hyperlink's `id;uri` that follows.
    hyperlink_length: u16,
}

impl Change {
    /// The change as the attribute stream keeps it.
    fn encode(&self) -> [u8; 22] {
        let mut bytes = [0; 22];
        put(&mut bytes, 0, &self.text_end_offset.to_le_bytes());
        put(&mut bytes, 8, &self.bits.to_le_bytes());
        put(&mut bytes, 12, &self.colours.to_le_bytes());
        put(&mut bytes, 20, &self.hyperlink_length.to_le_bytes());
        bytes
    }

    /// The change the attribute stream keeps as `bytes`.
    fn decode(bytes: &[u8; 22]) -> Self {
        Self {
            text_end_offset: u64::from_le_bytes(field(bytes, 0)),
            bits: u32::from_le_bytes(field(bytes, 8)),
            colours: u64::from_le_bytes(field(bytes, 12)),
            hyperlink_length: u16::from_le_bytes(field(bytes, 20)),
        }
    }

    /// The attributes of the run, with no hyperlink (VTE's `_attrcpy`).
    const fn attributes(&self) -> Attributes {
        Attributes::from_stored(self.bits, self.colours)
    }
}

/// What a frozen row is thawed for (VTE's `do_truncate`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Thaw {
    /// To be read: its hyperlinks take [`HYPERLINK_IN_HISTORY`], all but
    /// the hovered one, and the streams keep the row.
    Read,
    /// To be written: each hyperlink is found in the pool or given an
    /// index, and the row leaves the streams.
    Writable,
    /// To be shown: each hyperlink is found in the pool or given an index,
    /// as to be written, so that a view names it by its id as it names a
    /// screen's; the streams keep the row.
    Shown,
}

/// A frozen row its streams cannot give back: bytes that no freezing
/// wrote.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Unreadable;

/// The `id;uri` of the hyperlink of index `index` in the pool
/// `hyperlinks`; empty for none.
fn pool_text(hyperlinks: &[Option<Arc<str>>], index: u32) -> &str {
    usize::try_from(index)
        .ok()
        .and_then(|index| hyperlinks.get(index))
        .and_then(Option::as_deref)
        .unwrap_or_default()
}

/// A screen's rows (VTE's `vte::base::Ring`).
#[derive(Debug, Clone)]
pub struct Ring {
    /// The most rows the ring holds, history included.
    max: u64,
    /// The number of the oldest row held.
    start: u64,
    /// The number of the oldest writable row.
    writable: u64,
    /// The number of the row after the newest.
    end: u64,
    /// How many rows the writable part holds before it freezes its oldest:
    /// a power of two, VTE's mask plus one.
    capacity: u64,
    /// The writable rows, from `writable` to `end`.
    rows: VecDeque<Row>,
    /// The screen's visible rows, of which the writable part holds one
    /// more.
    visible_rows: u64,
    /// The rows beyond a screenful the last shrink kept writable, for the
    /// cursor standing above the screen's top.
    kept_beyond: u64,
    /// A record for each frozen row, the row `n`'s at `n` times
    /// [`RECORD_SIZE`] (VTE's `m_row_stream`).
    row_stream: Stream,
    /// The frozen rows' text (VTE's `m_text_stream`).
    text_stream: Stream,
    /// The frozen rows' attribute changes (VTE's `m_attr_stream`).
    attr_stream: Stream,
    /// Where the text of the run of `last_attr` begins: the run whose
    /// change the attribute stream does not hold yet (VTE's
    /// `m_last_attr_text_start_offset`).
    last_attr_text_start_offset: u64,
    /// The attributes of the last cell frozen (VTE's `m_last_attr`).
    last_attr: Attributes,
    /// The text of the row being frozen or thawed (VTE's
    /// `m_utf8_buffer`).
    utf8_buffer: String,
    /// The row being thawed, whose cells a collection of the pool counts
    /// with the writable ones (VTE thaws into the writable array).
    thawing: Row,
    /// The frozen row read last (VTE's `m_cached_row`).
    cached_row: Row,
    /// The number of the row `cached_row` holds; none while it holds none
    /// (VTE's `m_cached_row_num`).
    cached_row_number: Option<u64>,
    /// The pool: each hyperlink's `id;uri`, by index, the one copy of its
    /// text, which the index below shares; index 0 is no hyperlink, and
    /// `None` a free index. It ends at the highest index in use.
    hyperlinks: Vec<Option<Arc<str>>>,
    /// The serial number each index of the pool was last given with, so
    /// that a hyperlink shown keeps an id no other hyperlink gets
    /// ([`crate::shown::HyperlinkId`]); 0 for index 0. As long as the pool:
    /// an index given again past its end is given a new serial number.
    hyperlink_serials: Vec<u64>,
    /// The serial number last given; 0 before the first.
    hyperlink_serial: u64,
    /// The index of each hyperlink of the pool.
    hyperlink_indices: Lookup<Arc<str>, u32>,
    /// The highest index in use; 0 when none is.
    hyperlink_highest_used: u32,
    /// The index new cells are written with, never collected.
    hyperlink_current: u32,
    /// The index of the hyperlink under the pointer, never collected.
    hyperlink_hover: u32,
    /// The changes counted towards the next collection.
    hyperlink_gc_counter: u64,
    /// The free indices of the pool below the highest in use, lowest
    /// first.
    hyperlink_free: BinaryHeap<Reverse<u32>>,
    /// The bytes of the hyperlinks given an index since the last
    /// collection.
    hyperlink_given: u64,
    /// The cells the last collection swept.
    hyperlink_swept: u64,
    /// The collections so far.
    hyperlink_collections: u64,
    /// The bytes of the texts the pool holds.
    hyperlink_text_bytes: usize,
    /// The new hyperlinks given no index because the pool was full.
    hyperlinks_refused: u64,
}

impl Ring {
    /// A ring of at most `max_rows` rows, three at least.
    #[must_use]
    pub fn new(max_rows: u64) -> Self {
        Self {
            max: max_rows.max(MAX_ROWS_FLOOR),
            start: 0,
            writable: 0,
            end: 0,
            capacity: WRITABLE_START,
            rows: VecDeque::new(),
            visible_rows: 0,
            kept_beyond: 0,
            row_stream: Stream::new(),
            text_stream: Stream::new(),
            attr_stream: Stream::new(),
            last_attr_text_start_offset: 0,
            last_attr: Attributes::DEFAULT,
            utf8_buffer: String::new(),
            thawing: Row::new(),
            cached_row: Row::new(),
            cached_row_number: None,
            hyperlinks: vec![None],
            hyperlink_serials: vec![0],
            hyperlink_serial: 0,
            hyperlink_indices: Lookup::new(),
            hyperlink_highest_used: 0,
            hyperlink_current: 0,
            hyperlink_hover: 0,
            hyperlink_gc_counter: 0,
            hyperlink_free: BinaryHeap::new(),
            hyperlink_given: 0,
            hyperlink_swept: 0,
            hyperlink_collections: 0,
            hyperlink_text_bytes: 0,
            hyperlinks_refused: 0,
        }
    }

    /// A ring whose history is the streams `records`, `text` and
    /// `attributes` as a ring freezes its rows into them -- `records` a
    /// record of 20 bytes (`RECORD_SIZE`) for each row from the first, every
    /// attribute change of `text` in `attributes` -- each row frozen and
    /// none writable: a history read back from bytes, which the fuzz target
    /// `read_terminal_history` holds to a row or none for any bytes.
    #[must_use]
    pub fn from_history(records: &[u8], text: &[u8], attributes: &[u8]) -> Self {
        let mut ring = Self::new(0);
        ring.row_stream.append(records);
        ring.text_stream.append(text);
        ring.attr_stream.append(attributes);
        ring.end = ring.row_stream.head() / RECORD_SIZE;
        ring.writable = ring.end;
        ring.max = ring.end.max(MAX_ROWS_FLOOR);
        ring.last_attr_text_start_offset = ring.text_stream.head();
        ring
    }

    /// Whether the ring holds the row `position`.
    #[must_use]
    pub const fn contains(&self, position: u64) -> bool {
        position >= self.start && position < self.end
    }

    /// The number of the oldest row held.
    #[must_use]
    pub const fn delta(&self) -> u64 {
        self.start
    }

    /// How many rows the ring holds.
    #[must_use]
    pub const fn length(&self) -> u64 {
        self.end - self.start
    }

    /// The number of the row after the newest.
    #[must_use]
    pub const fn next(&self) -> u64 {
        self.end
    }

    /// The number of the oldest writable row; the rows before it are
    /// frozen.
    #[must_use]
    pub const fn writable(&self) -> u64 {
        self.writable
    }

    /// The most rows the ring holds.
    #[must_use]
    pub const fn max_rows(&self) -> u64 {
        self.max
    }

    /// Where the writable row `position` stands among the writable rows.
    fn slot(&self, position: u64) -> Option<usize> {
        usize::try_from(position.checked_sub(self.writable)?).ok()
    }

    /// The writable row `position` as it is; none for a frozen row or one
    /// beyond the ring (VTE's `get_writable_index`). Every row of the
    /// screen and the row above it are writable, as
    /// [`Ring::set_visible_rows`] keeps them.
    #[must_use]
    pub fn writable_index(&self, position: u64) -> Option<&Row> {
        self.rows.get(self.slot(position)?)
    }

    /// The row `position`: a writable row as it is, a frozen row thawed
    /// from the history, to be read; none beyond the ring, or for a frozen
    /// row its streams cannot give back (VTE's `index`). A cell of a
    /// frozen row whose hyperlink the pool does not hold, the hovered one
    /// but, takes [`HYPERLINK_IN_HISTORY`]; a cluster it holds is made in
    /// `clusters`, the cells' table of clusters.
    pub fn index(&mut self, position: u64, clusters: &mut Clusters) -> Option<&Row> {
        if !self.contains(position) {
            return None;
        }
        if position >= self.writable {
            return self.writable_index(position);
        }
        if self.cached_row_number != Some(position) {
            self.cached_row_number = None;
            self.thaw_row(position, Thaw::Read, None, clusters).ok()?;
            mem::swap(&mut self.thawing, &mut self.cached_row);
            self.thawing.clear();
            self.cached_row_number = Some(position);
        }
        Some(&self.cached_row)
    }

    /// The row `position` as a view shows it: a writable row as it is, a
    /// frozen one thawed with each hyperlink found in the pool or given an
    /// index there, as a writable row's are, so that its cells name their
    /// hyperlinks by the pool's indices and their serial numbers
    /// ([`crate::shown::HyperlinkId`]); the streams keep the row. None
    /// beyond the ring's rows, or for a row its streams cannot give back.
    pub(crate) fn shown(&mut self, position: u64, clusters: &mut Clusters) -> Option<Row> {
        if !self.contains(position) {
            return None;
        }
        if position >= self.writable {
            return self.writable_index(position).cloned();
        }
        let thawed = self.thaw_row(position, Thaw::Shown, None, clusters);
        let row = thawed.is_ok().then(|| self.thawing.clone());
        self.thawing.clear();
        row
    }

    /// The row `position` to change, made writable first, the frozen rows
    /// from it on thawed (VTE's `index_writable`); none beyond the newest
    /// row.
    pub fn index_writable(&mut self, position: u64, clusters: &mut Clusters) -> Option<&mut Row> {
        self.ensure_writable(position, clusters);
        let slot = self.slot(position)?;
        self.rows.get_mut(slot)
    }

    /// Whether the row `position` wraps softly into the next, a frozen
    /// row's read from its record (VTE's `is_soft_wrapped`).
    pub fn is_soft_wrapped(&mut self, position: u64) -> bool {
        if !self.contains(position) {
            return false;
        }
        if position >= self.writable {
            return self
                .writable_index(position)
                .is_some_and(|row| row.soft_wrapped);
        }
        self.read_record(position)
            .is_some_and(|record| record.soft_wrapped)
    }

    /// The `id;uri` of the hyperlink of the cell at `column` of the row
    /// `position`; none where it has none (VTE's
    /// `get_hyperlink_at_position`, the hovered index left to
    /// [`Ring::set_hyperlink_hover`]).
    pub fn hyperlink_at(
        &mut self,
        position: u64,
        column: usize,
        clusters: &mut Clusters,
    ) -> Option<String> {
        if !self.contains(position) {
            return None;
        }
        let hyperlink = if position >= self.writable {
            let index = self.writable_index(position)?.get(column)?.attr.hyperlink;
            self.hyperlink(index).to_owned()
        } else {
            let thawed = self.thaw_row(position, Thaw::Read, Some(column), clusters);
            self.thawing.clear();
            thawed.ok().flatten()?
        };
        (!hyperlink.is_empty()).then_some(hyperlink)
    }

    /// Makes the rows from `position` writable, thawing the frozen ones
    /// (VTE's `ensure_writable`).
    fn ensure_writable(&mut self, position: u64, clusters: &mut Clusters) {
        while position < self.writable && self.writable > self.start {
            self.thaw_one_row(clusters);
        }
    }

    /// Grows the writable part so that it holds a screenful and one row
    /// more, and room for one more row (VTE's `ensure_writable_room`).
    fn ensure_writable_room(&mut self) {
        let held = self.end - self.writable;
        while self.capacity < self.visible_rows + 2 || held >= self.capacity {
            self.capacity *= 2;
        }
    }

    /// Freezes the oldest writable row (VTE's `freeze_one_row`), the
    /// streams begun anew where it is the oldest row held.
    fn freeze_one_row(&mut self, clusters: &Clusters) {
        if self.writable == self.start {
            self.reset_streams(self.writable);
        }
        // The writable part is full, so it holds a row to freeze.
        let row = self.rows.pop_front().unwrap_or_default();
        self.freeze_row(&row, clusters);
        self.writable += 1;
    }

    /// Thaws the newest frozen row into the writable part (VTE's
    /// `thaw_one_row`). A row its streams cannot give back is made
    /// writable as far as they can, so that the rows keep their numbers.
    fn thaw_one_row(&mut self, clusters: &mut Clusters) {
        self.ensure_writable_room();
        self.writable -= 1;
        if self.cached_row_number == Some(self.writable) {
            self.cached_row_number = None;
        }
        // An unreadable row leaves what could be read of it.
        let _unreadable = self.thaw_row(self.writable, Thaw::Writable, None, clusters);
        let row = mem::take(&mut self.thawing);
        self.rows.push_front(row);
    }

    /// Freezes the oldest writable row if the writable part is full (VTE's
    /// `maybe_freeze_one_row`).
    fn maybe_freeze_one_row(&mut self, clusters: &Clusters) {
        if self.capacity >= self.visible_rows + 2 && self.end - self.writable >= self.capacity {
            self.freeze_one_row(clusters);
        } else {
            self.ensure_writable_room();
        }
    }

    /// Drops the oldest row (VTE's `discard_one_row`): a frozen one's
    /// bytes are let go every [`TAIL_PERIOD`] rows, and the streams begun
    /// anew once no frozen row is left.
    fn discard_one_row(&mut self) {
        self.start += 1;
        match self.start.cmp(&self.writable) {
            Ordering::Equal => self.reset_streams(self.writable),
            Ordering::Less => {
                if self.start.is_multiple_of(TAIL_PERIOD) {
                    self.let_go_before_start();
                }
            }
            Ordering::Greater => {
                self.writable = self.start;
                self.rows.pop_front();
            }
        }
    }

    /// Lets the streams go of the bytes of the frozen rows before the
    /// oldest row held (the tails' advance of VTE's `discard_one_row`).
    fn let_go_before_start(&mut self) {
        self.row_stream
            .advance_tail(self.start.saturating_mul(RECORD_SIZE));
        // The row stream holds the start's record; were it unreadable,
        // the tails would stay where they are.
        let (text, attributes) = self.read_record(self.start).map_or((0, 0), |record| {
            (record.text_start_offset, record.attr_start_offset)
        });
        self.text_stream.advance_tail(text);
        self.attr_stream.advance_tail(attributes);
    }

    /// Drops the oldest row if the ring is full (VTE's
    /// `maybe_discard_one_row`).
    fn maybe_discard_one_row(&mut self) {
        if self.length() >= self.max {
            self.discard_one_row();
        }
    }

    /// Empties the streams, the rows from `position` to be frozen into
    /// them anew (VTE's `reset_streams`).
    fn reset_streams(&mut self, position: u64) {
        self.row_stream.reset(position.saturating_mul(RECORD_SIZE));
        self.text_stream.reset(self.text_stream.head());
        self.attr_stream.reset(self.attr_stream.head());
        self.last_attr_text_start_offset = 0;
        self.last_attr = Attributes::DEFAULT;
        self.cached_row_number = None;
    }

    /// Empties the ring, its numbers going on from its end; the number of
    /// its next row (VTE's `reset`).
    pub fn reset(&mut self) -> u64 {
        self.reset_streams(self.end);
        self.start = self.end;
        self.writable = self.end;
        self.rows.clear();
        self.end
    }

    /// Holds at most `max_rows` rows from now on, the oldest dropped (VTE's
    /// `resize`), the streams letting go of the dropped rows' bytes at
    /// once.
    pub fn resize(&mut self, max_rows: u64) {
        if self.length() > max_rows {
            self.start = self.end - max_rows;
            if self.start >= self.writable {
                self.reset_streams(self.writable);
                while self.writable < self.start {
                    self.writable += 1;
                    self.rows.pop_front();
                }
            } else {
                // VTE keeps the dropped rows' bytes until the next advance
                // of the tails; they are let go of at once.
                self.let_go_before_start();
            }
        }
        self.max = max_rows;
    }

    /// Holds at most `max_length` rows, the newest dropped (VTE's
    /// `shrink`): frozen rows past the bound are thawed, which takes them
    /// off the streams, and dropped.
    pub fn shrink(&mut self, max_length: u64, clusters: &mut Clusters) {
        if self.length() <= max_length {
            return;
        }
        if self.writable - self.start <= max_length {
            self.end = self.start + max_length;
        } else {
            // Each row thawed is the only writable one and dropped at once,
            // as VTE's writable array keeps one slot for it.
            while self.writable - self.start > max_length {
                self.ensure_writable(self.writable - 1, clusters);
                self.end = self.writable;
                self.rows.clear();
            }
        }
        let kept = self.end - self.writable;
        self.rows
            .truncate(usize::try_from(kept).unwrap_or(usize::MAX));
    }

    /// Inserts an empty row at `position`, the rows from it moving down;
    /// the row inserted, unless it was frozen at once (VTE's `insert`).
    pub fn insert(
        &mut self,
        position: u64,
        bidi_flags: u8,
        clusters: &mut Clusters,
    ) -> Option<&mut Row> {
        self.maybe_discard_one_row();
        let position = position.clamp(self.start, self.end);
        self.ensure_writable(position, clusters);
        self.ensure_writable_room();
        let slot = self.slot(position)?.min(self.rows.len());
        let mut row = Row::new();
        row.bidi_flags = bidi_flags;
        self.rows.insert(slot, row);
        self.end += 1;
        self.maybe_freeze_one_row(clusters);
        let slot = self.slot(position)?;
        self.rows.get_mut(slot)
    }

    /// Appends an empty row; the row appended (VTE's `append`).
    pub fn append(&mut self, bidi_flags: u8, clusters: &mut Clusters) -> Option<&mut Row> {
        self.insert(self.end, bidi_flags, clusters)
    }

    /// Removes the row `position`, the rows after it moving up (VTE's
    /// `remove`).
    pub fn remove(&mut self, position: u64, clusters: &mut Clusters) {
        if !self.contains(position) {
            return;
        }
        self.ensure_writable(position, clusters);
        // The row held is writable now, so its slot is found; without one
        // nothing would be removed.
        self.rows.remove(self.slot(position).unwrap_or(usize::MAX));
        // VTE's `if (m_end > m_writable) m_end--`: the row removed was
        // writable, so the end always moves.
        self.end = self.end.saturating_sub(1).max(self.writable);
    }

    /// Drops the history before `position`, which is to be writable (VTE's
    /// `drop_scrollback`).
    pub fn drop_scrollback(&mut self, position: u64, clusters: &mut Clusters) {
        self.ensure_writable(position, clusters);
        while self.writable < position && !self.rows.is_empty() {
            self.rows.pop_front();
            self.writable += 1;
        }
        self.start = position;
        self.writable = position;
        self.reset_streams(position);
    }

    /// Sets the number of visible rows, of which the writable part holds
    /// one more (VTE's `set_visible_rows`). More rows than before, the
    /// frozen rows they take in are thawed, so that a screenful and the
    /// row above it stay writable.
    pub fn set_visible_rows(&mut self, rows: u64, clusters: &mut Clusters) {
        self.visible_rows = rows;
        self.ensure_writable(self.end.saturating_sub(rows.saturating_add(1)), clusters);
    }

    /// Shrinks the writable part back to the least room the visible rows
    /// and the rows from `keep_from` on ask, its oldest rows frozen into
    /// the streams and its memory given back, where VTE's only ever grows:
    /// a screen once tall holds no more writable rows than it needs now.
    /// The caller has fitted the screen to its rows first, so that the rows
    /// frozen are the history's, and keeps the rows from its cursor's on
    /// where the cursor stands above the screen's top, which writing there
    /// would otherwise thaw.
    pub fn shrink_writable(&mut self, keep_from: u64, clusters: &Clusters) {
        let kept = self.end.saturating_sub(keep_from);
        self.kept_beyond = kept.saturating_sub(self.visible_rows);
        let floor = Self::writable_floor(self.visible_rows.max(kept));
        if self.capacity <= floor {
            return;
        }
        self.capacity = floor;
        while self.end - self.writable >= self.capacity {
            self.freeze_one_row(clusters);
        }
        self.rows
            .shrink_to(usize::try_from(self.capacity).unwrap_or(usize::MAX));
    }

    /// The least room of a writable part for `rows` visible rows: a
    /// screenful and two rows more, a power of two, at least VTE's first.
    fn writable_floor(rows: u64) -> u64 {
        rows.saturating_add(2)
            .checked_next_power_of_two()
            .unwrap_or(u64::MAX)
            .max(WRITABLE_START)
    }

    /// The rows beyond a screenful the last shrink kept writable, for the
    /// cursor standing above the screen's top.
    #[must_use]
    pub const fn kept_beyond(&self) -> u64 {
        self.kept_beyond
    }

    /// The writable rows, oldest first, to change.
    pub(crate) fn writable_rows_mut(&mut self) -> impl Iterator<Item = &mut Row> {
        self.rows.iter_mut()
    }

    /// The bytes the writable rows hold, each row's cells among them. The
    /// history's streams, and the row read from them last, are not counted
    /// (the brief of 06-termhistory counts them).
    #[must_use]
    pub fn rows_held_bytes(&self) -> usize {
        self.rows.iter().map(Row::held_bytes).fold(
            self.rows.capacity().saturating_mul(size_of::<Row>()),
            usize::saturating_add,
        )
    }

    /// The writable rows, oldest first.
    pub fn writable_rows(&self) -> impl Iterator<Item = &Row> {
        self.rows.iter()
    }

    /// Every row whose cells the ring holds: the writable rows, the row
    /// read from the history last while it stands for its row, and the row
    /// being thawed -- each cell of which may name a cluster of the
    /// terminal's table, which a collection of the table keeps.
    pub(crate) fn rows_held(&self) -> impl Iterator<Item = &Row> {
        let cached = self.cached_row_number.map(|_| &self.cached_row);
        self.rows.iter().chain(cached).chain([&self.thawing])
    }

    /// The record of the frozen row `position` (VTE's `read_row_record`).
    fn read_record(&mut self, position: u64) -> Option<Record> {
        let mut bytes = [0; 20];
        self.row_stream
            .read(position.checked_mul(RECORD_SIZE)?, &mut bytes)
            .then(|| Record::decode(&bytes))
    }

    /// The attribute change at `offset` of the attribute stream.
    fn read_change(&mut self, offset: u64) -> Option<Change> {
        let mut bytes = [0; 22];
        self.attr_stream
            .read(offset, &mut bytes)
            .then(|| Change::decode(&bytes))
    }

    /// The hyperlink's `id;uri` of `length` bytes at `offset` of the
    /// attribute stream; none past VTE's bound or where it is no text.
    fn read_hyperlink(&mut self, offset: u64, length: u16) -> Option<String> {
        let length = usize::from(length);
        if length > HYPERLINK_TOTAL_LENGTH_MAX {
            return None;
        }
        let mut bytes = vec![0; length];
        if !self.attr_stream.read(offset, &mut bytes) {
            return None;
        }
        String::from_utf8(bytes).ok()
    }

    /// The change that ends before `offset` of the attribute stream, read
    /// backwards from the length that ends it; with where it begins.
    fn read_change_before(&mut self, offset: u64) -> Option<(u64, Change)> {
        let mut length = [0; 2];
        if !self
            .attr_stream
            .read(offset.checked_sub(LENGTH_SIZE)?, &mut length)
        {
            return None;
        }
        let length = u16::from_le_bytes(length);
        if usize::from(length) > HYPERLINK_TOTAL_LENGTH_MAX {
            return None;
        }
        let begins = offset.checked_sub(LENGTH_SIZE + u64::from(length) + CHANGE_SIZE)?;
        Some((begins, self.read_change(begins)?))
    }

    /// Writes the change that ends the run of `last_attr` at
    /// `last_attr_text_start_offset`: the change, the hyperlink's `id;uri`
    /// and its length again; the bytes written, and whether a hyperlink
    /// was among them.
    fn append_change(&mut self) -> (u64, bool) {
        let hyperlink = pool_text(&self.hyperlinks, self.last_attr.hyperlink).as_bytes();
        // The pool holds no longer hyperlink: OSC 8 takes none.
        let hyperlink = hyperlink
            .get(..HYPERLINK_TOTAL_LENGTH_MAX)
            .unwrap_or(hyperlink);
        let length = u16::try_from(hyperlink.len()).unwrap_or(u16::MAX);
        let change = Change {
            text_end_offset: self.last_attr_text_start_offset,
            bits: self.last_attr.bits(),
            colours: self.last_attr.colours(),
            hyperlink_length: length,
        };
        self.attr_stream.append(&change.encode());
        self.attr_stream.append(hyperlink);
        self.attr_stream.append(&length.to_le_bytes());
        (CHANGE_SIZE + u64::from(length) + LENGTH_SIZE, length != 0)
    }

    /// Freezes `row` after the frozen rows (VTE's `freeze_row`): its text
    /// to the text stream, its attributes where they change to the
    /// attribute stream, and its record. No change is written for a
    /// fragment, whose attributes its wide character's give back; a
    /// cluster's characters after the first take a change of their own, of
    /// no columns, so that the text is UTF-8 and the cells come back.
    fn freeze_row(&mut self, row: &Row, clusters: &Clusters) {
        let mut record = Record {
            text_start_offset: self.text_stream.head(),
            attr_start_offset: self.attr_stream.head(),
            width: u16::try_from(row.len()).unwrap_or(u16::MAX),
            is_ascii: true,
            soft_wrapped: row.soft_wrapped,
            bidi_flags: row.bidi_flags,
        };
        let mut buffer = mem::take(&mut self.utf8_buffer);
        buffer.clear();
        let mut froze_hyperlink = false;
        for cell in row.cells() {
            let mut attr = cell.attr;
            if attr.fragment() {
                continue;
            }
            let text_offset = record.text_start_offset + u64::try_from(buffer.len()).unwrap_or(0);
            if self.last_attr != attr {
                self.last_attr_text_start_offset = text_offset;
                let (written, hyperlink) = self.append_change();
                froze_hyperlink |= hyperlink;
                if buffer.is_empty() {
                    // The row does not take the run before it.
                    record.attr_start_offset += written;
                }
                self.last_attr = attr;
            }
            if clusters.length(cell.c) > 1 {
                attr.set_columns(0);
                let base = clusters.base(cell.c).len_utf8();
                self.last_attr_text_start_offset = text_offset + u64::try_from(base).unwrap_or(0);
                froze_hyperlink |= self.append_change().1;
                self.last_attr = attr;
            }
            if !(32..=126).contains(&cell.c) {
                record.is_ascii = false;
            }
            clusters.push_str(cell.c, &mut buffer);
        }
        if !row.soft_wrapped {
            buffer.push('\n');
        }
        self.text_stream.append(buffer.as_bytes());
        self.row_stream.append(&record.encode());
        self.utf8_buffer = buffer;
        if froze_hyperlink {
            self.hyperlink_maybe_gc(HYPERLINK_FROZEN_INCREMENT);
        }
    }

    /// Thaws the frozen row `position` into `thawing` (VTE's `thaw_row`);
    /// with `column`, the `id;uri` of the hyperlink of the cell there,
    /// empty for none. Thawed to be written, the row leaves the streams,
    /// and the run it began at is read back as the last attributes.
    fn thaw_row(
        &mut self,
        position: u64,
        how: Thaw,
        column: Option<usize>,
        clusters: &mut Clusters,
    ) -> Result<Option<String>, Unreadable> {
        self.thawing.clear();
        let record = self.read_record(position);
        let read = record
            .ok_or(Unreadable)
            .and_then(|record| self.thaw_cells(position, record, how, column, clusters));
        if how == Thaw::Writable {
            self.row_stream
                .truncate(position.saturating_mul(RECORD_SIZE));
            if let Some(record) = record {
                self.truncate_at(record);
            }
        }
        read
    }

    /// The cells of the frozen row `position` of record `record`, thawed
    /// into `thawing`, as [`Ring::thaw_row`] says.
    fn thaw_cells(
        &mut self,
        position: u64,
        record: Record,
        how: Thaw,
        column: Option<usize>,
        clusters: &mut Clusters,
    ) -> Result<Option<String>, Unreadable> {
        let next = position.saturating_add(1);
        let text_end = if next.saturating_mul(RECORD_SIZE) < self.row_stream.head() {
            self.read_record(next).ok_or(Unreadable)?.text_start_offset
        } else {
            self.text_stream.head()
        };
        let length = text_end
            .checked_sub(record.text_start_offset)
            .filter(|&length| length <= self.text_stream.head() - self.text_stream.tail())
            .ok_or(Unreadable)?;
        // The buffer's room is kept from row to row; an unreadable row
        // leaves it empty.
        let mut bytes = mem::take(&mut self.utf8_buffer).into_bytes();
        bytes.clear();
        bytes.resize(usize::try_from(length).unwrap_or(0), 0);
        if !self.text_stream.read(record.text_start_offset, &mut bytes) {
            return Err(Unreadable);
        }
        let text = String::from_utf8(bytes).map_err(|_| Unreadable)?;
        let body = text.strip_suffix('\n');
        self.thawing.soft_wrapped = body.is_none();
        self.thawing.bidi_flags = record.bidi_flags;
        let read = self.thaw_text(body.unwrap_or(&text), record, how, column, clusters);
        self.utf8_buffer = text;
        read
    }

    /// The cells of the text `text` of a frozen row of record `record`,
    /// appended to `thawing`, as [`Ring::thaw_row`] says.
    fn thaw_text(
        &mut self,
        text: &str,
        record: Record,
        how: Thaw,
        column: Option<usize>,
        clusters: &mut Clusters,
    ) -> Result<Option<String>, Unreadable> {
        let mut text_offset = record.text_start_offset;
        let mut attr_offset = record.attr_start_offset;
        let mut run_end = 0;
        let mut attr = Attributes::DEFAULT;
        let mut hyperlink = String::new();
        let mut found = column.map(|_| String::new());
        for character in text.chars() {
            if text_offset >= self.last_attr_text_start_offset {
                attr = self.last_attr;
                hyperlink.clear();
                hyperlink.push_str(self.hyperlink(attr.hyperlink));
            } else if text_offset >= run_end {
                let change = self.read_change(attr_offset).ok_or(Unreadable)?;
                attr_offset += CHANGE_SIZE;
                hyperlink = self
                    .read_hyperlink(attr_offset, change.hyperlink_length)
                    .ok_or(Unreadable)?;
                attr_offset += u64::from(change.hyperlink_length) + LENGTH_SIZE;
                run_end = change.text_end_offset;
                attr = change.attributes();
                if !hyperlink.is_empty() {
                    attr.hyperlink = match how {
                        Thaw::Writable | Thaw::Shown => self.hyperlink_index_of(&hyperlink),
                        Thaw::Read
                            if self.hyperlink_hover != 0
                                && self.hyperlink(self.hyperlink_hover) == hyperlink =>
                        {
                            self.hyperlink_index_of(&hyperlink)
                        }
                        Thaw::Read => HYPERLINK_IN_HISTORY,
                    };
                }
            }
            let mut cell = Cell {
                c: u32::from(character),
                attr,
            };
            text_offset += u64::try_from(character.len_utf8()).unwrap_or(0);
            let mut cells = 1;
            if cell.attr.columns() == 0 {
                if self.combine(character, clusters) {
                    continue;
                }
                cell.attr.set_columns(1);
            } else if cell.attr.columns() > 1 {
                cells = cell.attr.columns();
            }
            for fragment in 0..cells {
                if fragment == 1 {
                    cell.attr.set_fragment(true);
                    cell.attr.set_columns(1);
                }
                if let Some(found) = found.as_mut()
                    && column == Some(self.thawing.len())
                {
                    found.clone_from(&hyperlink);
                }
                self.thawing.append(cell);
            }
        }
        Ok(found)
    }

    /// Joins `character` to the last cell thawed and the cells of its wide
    /// character, as a mark of no columns is joined; false where no cell is
    /// thawed yet.
    fn combine(&mut self, character: char, clusters: &mut Clusters) -> bool {
        let cells = self.thawing.cells_mut();
        let Some(last) = cells.last_mut() else {
            return false;
        };
        last.c = clusters.append(last.c, character);
        // Spread to every cell of a wide character.
        for index in (1..cells.len()).rev() {
            if !cells[index].attr.fragment() {
                break;
            }
            cells[index - 1].c = cells[index].c;
        }
        true
    }

    /// Takes the row of record `record` off the streams, the row just
    /// thawed to be written, and reads back the run it began in as the
    /// last attributes (the end of VTE's `thaw_row`). A change whose text
    /// ends where the row's begins goes too.
    fn truncate_at(&mut self, record: Record) {
        let mut attr_truncate_at = record.attr_start_offset;
        if record.text_start_offset <= self.last_attr_text_start_offset {
            if let Some((begins, change)) = self.read_change_before(attr_truncate_at)
                && change.text_end_offset == record.text_start_offset
            {
                attr_truncate_at = begins;
            }
            // The last attributes from the first change cut off, where
            // their run begins from the last change kept.
            if let Some(change) = self.read_change(attr_truncate_at) {
                self.last_attr = change.attributes();
                if let Some(hyperlink) =
                    self.read_hyperlink(attr_truncate_at + CHANGE_SIZE, change.hyperlink_length)
                    && !hyperlink.is_empty()
                {
                    self.last_attr.hyperlink = self.hyperlink_index_of(&hyperlink);
                }
                self.last_attr_text_start_offset = self
                    .read_change_before(attr_truncate_at)
                    .map_or(0, |(_, change)| change.text_end_offset);
            } else {
                self.last_attr_text_start_offset = 0;
                self.last_attr = Attributes::DEFAULT;
            }
        }
        self.attr_stream.truncate(attr_truncate_at);
        self.text_stream.truncate(record.text_start_offset);
    }

    /// The hyperlink of index `index`, its `id;uri`; empty for none.
    #[must_use]
    pub(crate) fn hyperlink(&self, index: u32) -> &str {
        pool_text(&self.hyperlinks, index)
    }

    /// The bytes of the texts of the hyperlinks the pool holds.
    #[must_use]
    pub const fn hyperlink_text_bytes(&self) -> usize {
        self.hyperlink_text_bytes
    }

    /// How many new hyperlinks were given no index because the pool was
    /// full.
    #[must_use]
    pub const fn hyperlinks_refused(&self) -> u64 {
        self.hyperlinks_refused
    }

    /// The bytes the pool holds: its slots and their serial numbers, its
    /// index, its free indices and each hyperlink's one text with its count
    /// of sharers.
    #[must_use]
    pub fn hyperlinks_held_bytes(&self) -> usize {
        let held = self.hyperlink_indices.len();
        [
            self.hyperlinks
                .capacity()
                .saturating_mul(size_of::<Option<Arc<str>>>()),
            self.hyperlink_serials
                .capacity()
                .saturating_mul(size_of::<u64>()),
            self.hyperlink_indices.held_bytes(),
            self.hyperlink_free
                .capacity()
                .saturating_mul(size_of::<Reverse<u32>>()),
            held.saturating_mul(ARC_HEADER),
            self.hyperlink_text_bytes,
        ]
        .into_iter()
        .fold(0, usize::saturating_add)
    }

    /// Counts `increment` changes, and collects the pool once they reach
    /// VTE's period (VTE's `hyperlink_maybe_gc`).
    pub fn hyperlink_maybe_gc(&mut self, increment: u64) {
        self.hyperlink_gc_counter += increment;
        if self.hyperlink_gc_counter >= HYPERLINK_GC_PERIOD {
            self.hyperlink_gc();
        }
    }

    /// How many times the pool has been collected: each collection sweeps
    /// every writable cell.
    #[must_use]
    pub const fn hyperlink_collections(&self) -> u64 {
        self.hyperlink_collections
    }

    /// Frees each hyperlink no writable cell names but the current, the
    /// hovered one and the last frozen cell's (VTE's `hyperlink_gc`), each
    /// freed index kept for the next new hyperlink; the cells of a row
    /// being thawed count as writable, as VTE thaws into its writable
    /// array. VTE overwrites a freed text so that it does not linger in
    /// memory, and keeps its room; the daemon that holds the emulator can
    /// be read by no other process (study rustterminal, section 3.4), and
    /// the text's memory is given back, as the pool's and its index's room
    /// beyond twice what they hold. The row read from the history is read
    /// again after it: its last run names a hyperlink by its index, which
    /// may be given anew.
    fn hyperlink_gc(&mut self) {
        self.cached_row_number = None;
        self.hyperlink_gc_counter = 0;
        self.hyperlink_given = 0;
        self.hyperlink_collections += 1;
        if self.hyperlink_highest_used == 0 {
            self.hyperlink_swept = 0;
            return;
        }
        let highest = usize::try_from(self.hyperlink_highest_used).unwrap_or(usize::MAX);
        let mut used = vec![false; highest.saturating_add(1)];
        let mut mark = |index: u32| {
            if let Some(slot) = usize::try_from(index)
                .ok()
                .and_then(|index| used.get_mut(index))
            {
                *slot = true;
            }
        };
        mark(self.hyperlink_current);
        mark(self.hyperlink_hover);
        mark(self.last_attr.hyperlink);
        let mut swept = 0_u64;
        for row in self.rows.iter().chain([&self.thawing]) {
            for cell in row.cells() {
                mark(cell.attr.hyperlink);
                swept += 1;
            }
        }
        self.hyperlink_swept = swept;
        // The pool holds at most HYPERLINK_COUNT_MAX + 1 texts, so each
        // index is a u32; those past the highest used are free already.
        for ((slot, index), used) in self.hyperlinks.iter_mut().zip(0_u32..).zip(used).skip(1) {
            if !used && let Some(link) = slot.take() {
                self.hyperlink_indices.remove(&*link);
                self.hyperlink_text_bytes -= link.len();
                self.hyperlink_free.push(Reverse(index));
            }
        }
        while self.hyperlink_highest_used >= 1
            && self.hyperlink(self.hyperlink_highest_used).is_empty()
        {
            self.hyperlink_highest_used -= 1;
        }
        let highest = self.hyperlink_highest_used;
        self.hyperlink_free
            .retain(|&Reverse(index)| index < highest);
        // The serial numbers end with the pool: an index past its end is
        // given a new one when it is given again.
        let slots = usize::try_from(highest).map_or(usize::MAX, |highest| highest + 1);
        self.hyperlinks.truncate(slots);
        self.hyperlink_serials.truncate(slots);
        if self.hyperlinks.capacity() > slots.saturating_mul(2) {
            self.hyperlinks.shrink_to(slots);
            self.hyperlink_serials.shrink_to(slots);
            self.hyperlink_free.shrink_to_fit();
        }
        let held = self.hyperlink_indices.len();
        if self.hyperlink_indices.capacity() > held.saturating_mul(2) {
            self.hyperlink_indices.shrink_to(held);
        }
    }

    /// The index of `hyperlink`, found or newly given; 0 for none or an
    /// empty one, or when the pool is full (VTE's
    /// `get_hyperlink_idx_no_update_current`). A map finds a known one,
    /// where VTE searches the pool in order. VTE collects the pool before
    /// each new hyperlink, a sweep of every writable cell; here the pool is
    /// collected once the bytes of the hyperlinks given since the last
    /// collection reach the cells it swept -- so once their count does at
    /// the latest, a text being a byte at least -- so that a sweep costs at
    /// most a cell for each byte of new hyperlinks read since the last one
    /// (REQ-TERMINAL-2), and the texts of hyperlinks no cell names stay
    /// within a byte a cell. A new hyperlink takes the lowest free index, as
    /// in VTE, and a serial number of its own.
    fn hyperlink_index_of(&mut self, hyperlink: &str) -> u32 {
        if hyperlink.is_empty() {
            return 0;
        }
        if let Some(&index) = self.hyperlink_indices.get(hyperlink) {
            return index;
        }
        if self.hyperlink_given >= self.hyperlink_swept.max(1) {
            self.hyperlink_gc();
        }
        let text: Arc<str> = Arc::from(hyperlink);
        let index = if let Some(Reverse(index)) = self.hyperlink_free.pop() {
            let serial = self.next_hyperlink_serial();
            // A free index is below the highest in use, so its slots are
            // found.
            let slot = usize::try_from(index).unwrap_or(usize::MAX);
            if let Some(link) = self.hyperlinks.get_mut(slot) {
                *link = Some(Arc::clone(&text));
            }
            self.hyperlink_serials
                .get_mut(slot..=slot)
                .unwrap_or_default()
                .fill(serial);
            index
        } else {
            if self.hyperlink_highest_used >= HYPERLINK_COUNT_MAX {
                self.hyperlinks_refused = self.hyperlinks_refused.saturating_add(1);
                return 0;
            }
            self.hyperlink_highest_used += 1;
            self.hyperlinks.push(Some(Arc::clone(&text)));
            let serial = self.next_hyperlink_serial();
            self.hyperlink_serials.push(serial);
            self.hyperlink_highest_used
        };
        let bytes = u64::try_from(text.len()).unwrap_or(u64::MAX);
        self.hyperlink_given = self.hyperlink_given.saturating_add(bytes);
        self.hyperlink_text_bytes += text.len();
        self.hyperlink_indices.insert(text, index);
        index
    }

    /// The index of `hyperlink`, found or newly given, made the current one
    /// that new cells are written with, the previous current one released
    /// (VTE's `get_hyperlink_idx`). VTE collects the pool first, sweeping
    /// every writable cell; here the pool is collected only once the bytes
    /// of the hyperlinks given since the last collection reach the cells it
    /// swept, or on VTE's period ([`Ring::hyperlink_maybe_gc`]).
    pub(crate) fn hyperlink_index(&mut self, hyperlink: &str) -> u32 {
        self.hyperlink_current = 0;
        self.hyperlink_current = self.hyperlink_index_of(hyperlink);
        self.hyperlink_current
    }

    /// The serial number the hyperlink of index `index` was given with;
    /// `None` for no hyperlink or a free index.
    pub(crate) fn hyperlink_serial(&self, index: u32) -> Option<u64> {
        let slot = usize::try_from(index).ok()?;
        self.hyperlinks.get(slot)?.as_ref()?;
        self.hyperlink_serials.get(slot).copied()
    }

    /// The next serial number: from 1 up to the most an id of a shown
    /// hyperlink holds, then from 1 again (after 2^43 hyperlinks given,
    /// each of more than a byte read).
    fn next_hyperlink_serial(&mut self) -> u64 {
        let most = u64::MAX >> HyperlinkId::SERIAL_SHIFT;
        self.hyperlink_serial = if self.hyperlink_serial >= most {
            1
        } else {
            self.hyperlink_serial + 1
        };
        self.hyperlink_serial
    }

    /// Marks the hyperlink of index `index` as hovered, which keeps it; a
    /// row read from the history gives its cells of that hyperlink the
    /// index.
    pub(crate) fn set_hyperlink_hover(&mut self, index: u32) {
        if index != self.hyperlink_hover {
            self.cached_row_number = None;
        }
        self.hyperlink_hover = index;
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use proptest::prelude::{Strategy, any, prop_oneof, proptest};
    use proptest::{collection, option, prop_assert, prop_assert_eq};

    use super::{
        Change, HYPERLINK_COUNT_MAX, HYPERLINK_GC_PERIOD, HYPERLINK_IN_HISTORY,
        HYPERLINK_TOTAL_LENGTH_MAX, RECORD_SIZE, Record, Ring, TAIL_PERIOD,
    };
    use crate::cell::{Attributes, Cell, ShellIntegration, rgb_colour, rgb_colour_8};
    use crate::cluster::Clusters;
    use crate::row::Row;
    use crate::shown::HyperlinkId;
    use crate::stream::BLOCK_SIZE;

    /// A cell holding `character` of one column.
    fn cell(character: char) -> Cell {
        Cell {
            c: u32::from(character),
            ..Cell::BASIC
        }
    }

    /// What a cell says, its hyperlink by its `id;uri`: its characters,
    /// its attributes with no hyperlink, and the hyperlink.
    type Said = (String, Attributes, String);

    /// What a row says: what each cell says, whether the row wraps softly,
    /// and its bidirectional flags.
    type RowSaid = (Vec<Said>, bool, u8);

    /// A cell a property draws: its kind (a character, a cluster, a wide
    /// character, a tab or an empty cell), its character, its packed
    /// attributes, its colours and its hyperlink of [`LINKS`].
    type Glyph = (u8, char, u32, u64, u8);

    /// A row a property draws: its cells, whether it wraps softly, and its
    /// bidirectional flags.
    type Drawn = (Vec<Glyph>, bool, u8);

    /// What each cell of `row` says, its hyperlinks those of `ring`'s pool
    /// or, for a row of the history, those [`Ring::hyperlink_at`] gives
    /// for the row `position`.
    fn said(ring: &mut Ring, clusters: &mut Clusters, position: u64) -> Option<RowSaid> {
        let row = ring.index(position, clusters)?.clone();
        let mut cells = Vec::new();
        for (column, cell) in row.cells().iter().enumerate() {
            let mut text = String::new();
            clusters.push_str(cell.c, &mut text);
            let mut attr = cell.attr;
            attr.hyperlink = 0;
            let hyperlink = if cell.attr.hyperlink == HYPERLINK_IN_HISTORY {
                ring.hyperlink_at(position, column, clusters)
                    .unwrap_or_default()
            } else {
                assert_eq!(
                    ring.hyperlink_at(position, column, clusters)
                        .unwrap_or_default(),
                    ring.hyperlink(cell.attr.hyperlink)
                );
                ring.hyperlink(cell.attr.hyperlink).to_owned()
            };
            cells.push((text, attr, hyperlink));
        }
        Some((cells, row.soft_wrapped, row.bidi_flags))
    }

    /// A row's cells as written, their hyperlinks by `id;uri`.
    #[derive(Debug, Clone, PartialEq, Eq)]
    struct Written {
        /// Each cell and its hyperlink.
        cells: Vec<(Cell, String)>,
        /// Whether the row wraps softly.
        soft_wrapped: bool,
        /// The row's bidirectional flags.
        bidi_flags: u8,
    }

    /// Writes the row `written` over the row `position` of `ring`, made
    /// writable, its hyperlinks given indices of `ring`'s pool one cell
    /// after the other, as OSC 8 gives them, so that each is named by a
    /// cell before the next is given.
    fn write(ring: &mut Ring, clusters: &mut Clusters, position: u64, written: &Written) {
        if let Some(row) = ring.index_writable(position, clusters) {
            row.clear();
            row.soft_wrapped = written.soft_wrapped;
            row.bidi_flags = written.bidi_flags;
        }
        for (cell, hyperlink) in &written.cells {
            let mut cell = *cell;
            cell.attr.hyperlink = ring.hyperlink_index_of(hyperlink);
            if let Some(row) = ring.index_writable(position, clusters) {
                row.append(cell);
            }
        }
    }

    /// Appends the row `written` to `ring`, as [`write`] writes it.
    fn append_written(ring: &mut Ring, clusters: &mut Clusters, written: &Written) {
        assert!(
            ring.append(0, clusters).is_some(),
            "the row appended is writable"
        );
        write(ring, clusters, ring.next() - 1, written);
    }

    /// What the row `written` says, as [`said`] reads a row.
    fn said_of(written: &Written, clusters: &Clusters) -> RowSaid {
        let cells = written
            .cells
            .iter()
            .map(|(cell, hyperlink)| {
                let mut text = String::new();
                clusters.push_str(cell.c, &mut text);
                let mut attr = cell.attr;
                attr.hyperlink = 0;
                (text, attr, hyperlink.clone())
            })
            .collect();
        (cells, written.soft_wrapped, written.bidi_flags)
    }

    /// Freezes `rows` in a ring of one visible row, reads each back from
    /// the history, then thaws them all and reads each again: what the
    /// rows say read back, then thawed.
    fn round_trip(rows: &[Written], clusters: &mut Clusters) -> (Vec<RowSaid>, Vec<RowSaid>) {
        let mut ring = Ring::new(10_000);
        ring.set_visible_rows(1, clusters);
        for written in rows {
            append_written(&mut ring, clusters, written);
        }
        for _ in 0..40 {
            ring.append(0, clusters);
        }
        let count = u64::try_from(rows.len()).unwrap_or(u64::MAX);
        assert!(ring.writable() >= count, "every row written is frozen");
        let read: Vec<_> = (0..count)
            .map(|position| said(&mut ring, clusters, position).unwrap_or_default())
            .collect();
        assert!(ring.index_writable(0, clusters).is_some());
        assert_eq!(ring.writable(), 0);
        let thawed: Vec<_> = (0..count)
            .map(|position| said(&mut ring, clusters, position).unwrap_or_default())
            .collect();
        (read, thawed)
    }

    /// Asserts that `rows`, frozen, read back and thawed as written.
    #[track_caller]
    fn assert_round_trip(rows: &[Written], clusters: &mut Clusters) {
        let expected: Vec<_> = rows
            .iter()
            .map(|written| said_of(written, clusters))
            .collect();
        let (read, thawed) = round_trip(rows, clusters);
        assert_eq!(read, expected, "read from the history");
        assert_eq!(thawed, expected, "thawed");
    }

    /// A row of `cells`, no hyperlink, ended by a line feed.
    fn plain(cells: &[Cell]) -> Written {
        Written {
            cells: cells.iter().map(|&cell| (cell, String::new())).collect(),
            soft_wrapped: false,
            bidi_flags: 0,
        }
    }

    /// Verifies: REQ-TERMINAL-4. Technique: state-transition. Oracle: VTE
    /// 0.80.1's ring.cc.
    #[test]
    fn rows_keep_their_numbers_as_rows_are_appended_inserted_and_removed() {
        let mut clusters = Clusters::new();
        let mut ring = Ring::new(100);
        ring.set_visible_rows(3, &mut clusters);
        for _ in 0..3 {
            ring.append(0, &mut clusters);
        }
        assert_eq!((ring.delta(), ring.next(), ring.length()), (0, 3, 3));
        assert!(
            ring.insert(1, 2, &mut clusters)
                .map(|row| row.append(Cell::BASIC))
                .is_some()
        );
        assert_eq!(
            ring.writable_index(1)
                .map(|row| (row.len(), row.bidi_flags)),
            Some((1, 2))
        );
        assert_eq!(ring.next(), 4);
        ring.remove(1, &mut clusters);
        assert_eq!(ring.writable_index(1).map(Row::len), Some(0));
        ring.remove(99, &mut clusters);
        assert_eq!(ring.next(), 3);
        assert!(ring.contains(2) && !ring.contains(3));
        assert!(ring.index_writable(2, &mut clusters).is_some());
        assert!(ring.index_writable(9, &mut clusters).is_none());
        assert!(!ring.is_soft_wrapped(0));
        assert!(!ring.is_soft_wrapped(9));
        assert!(ring.index(9, &mut clusters).is_none());
        assert_eq!(ring.reset(), 3);
        assert_eq!((ring.delta(), ring.length()), (3, 0));
        assert_eq!(ring.max_rows(), 100);
    }

    /// Verifies: REQ-TERMINAL-18. Technique: boundary. Oracle: VTE 0.80.1's
    /// ring.cc (`maybe_discard_one_row`, `maybe_freeze_one_row`,
    /// `thaw_one_row`, `resize`, `shrink`, `drop_scrollback`).
    #[test]
    fn a_full_ring_drops_its_oldest_row_and_freezes_beyond_its_writable_part() {
        let mut clusters = Clusters::new();
        let mut ring = Ring::new(1000);
        ring.set_visible_rows(10, &mut clusters);
        for number in 0..40 {
            if let Some(row) = ring.append(0, &mut clusters) {
                row.append(cell(char::from(b'a' + number % 26)));
            }
        }
        assert_eq!(ring.length(), 40);
        assert_eq!(ring.writable(), 40 - 31);
        assert!(
            ring.writable_index(0).is_none(),
            "a frozen row is not writable"
        );
        assert_eq!(
            ring.index(0, &mut clusters).map(Row::cells),
            Some(&[cell('a')][..]),
            "a frozen row reads back"
        );
        assert!(
            ring.index_writable(0, &mut clusters)
                .is_some_and(|row| row.cells() == [cell('a')]),
            "a frozen row is thawed whole"
        );
        assert_eq!(ring.writable(), 0);
        let mut small = Ring::new(1);
        for _ in 0..5 {
            small.append(0, &mut clusters);
        }
        assert_eq!((small.length(), small.delta()), (3, 2));
        small.resize(2);
        assert_eq!((small.length(), small.delta()), (2, 3));
        small.shrink(1, &mut clusters);
        assert_eq!((small.length(), small.next()), (1, 4));
        small.shrink(5, &mut clusters);
        small.drop_scrollback(4, &mut clusters);
        assert_eq!(small.length(), 0);
    }

    /// A ring of one writable row of `cells` empty cells, two rows shown.
    fn one_row(cells: usize, clusters: &mut Clusters) -> Ring {
        let mut ring = Ring::new(10);
        ring.set_visible_rows(2, clusters);
        assert!(
            ring.append(0, clusters)
                .map(|row| row.fill(Cell::BASIC, cells))
                .is_some()
        );
        ring
    }

    /// Writes into the cell `column` of the ring's first row the hyperlink
    /// `index`.
    fn name(ring: &mut Ring, clusters: &mut Clusters, column: usize, index: u32) {
        let cell = ring
            .index_writable(0, clusters)
            .and_then(|row| row.get_mut(column));
        assert!(cell.map(|cell| cell.attr.hyperlink = index).is_some());
    }

    /// Verifies: REQ-TERMINAL-4. Technique: state-transition. Oracle: VTE
    /// 0.80.1's ring.cc (`get_hyperlink_idx`, `hyperlink_gc`,
    /// `get_hyperlink_at_position`), collected as departure 4 of the port
    /// page says: once the bytes of the hyperlinks given reach the cells
    /// last swept, or on VTE's period; a freed index given again, the
    /// lowest first.
    #[test]
    fn a_hyperlink_keeps_its_index_while_a_cell_names_it_and_is_freed_after() {
        let mut clusters = Clusters::new();
        let mut ring = one_row(4, &mut clusters);
        assert_eq!(ring.hyperlink_index(""), 0);
        let first = ring.hyperlink_index("1;u");
        assert_eq!((first, ring.hyperlink(first)), (1, "1;u"));
        name(&mut ring, &mut clusters, 0, first);
        assert_eq!(
            ring.hyperlink_at(0, 0, &mut clusters).as_deref(),
            Some("1;u")
        );
        assert_eq!(ring.hyperlink_at(0, 1, &mut clusters), None);
        assert_eq!(ring.hyperlink_at(0, 4, &mut clusters), None);
        // Three bytes given reach the none swept: collected, the first kept.
        let second = ring.hyperlink_index("2;u");
        assert_eq!(ring.hyperlink_collections(), 1);
        name(&mut ring, &mut clusters, 1, second);
        // Three bytes do not reach the four cells swept: not collected.
        let third = ring.hyperlink_index("3;u");
        assert_eq!(ring.hyperlink_collections(), 1);
        name(&mut ring, &mut clusters, 2, third);
        assert_eq!((second, third), (2, 3));
        assert_eq!(ring.hyperlink_index("2;u"), second, "a known one is found");
        name(&mut ring, &mut clusters, 0, 0);
        name(&mut ring, &mut clusters, 1, 0);
        // The current one is kept, released, collected on VTE's period.
        ring.hyperlink_maybe_gc(1);
        ring.hyperlink_maybe_gc(HYPERLINK_GC_PERIOD);
        assert_eq!(
            [ring.hyperlink(1), ring.hyperlink(2), ring.hyperlink(3)],
            ["", "2;u", "3;u"]
        );
        assert_eq!(ring.hyperlink_index(""), 0);
        ring.set_hyperlink_hover(50);
        ring.hyperlink_maybe_gc(HYPERLINK_GC_PERIOD);
        assert_eq!(
            [ring.hyperlink(1), ring.hyperlink(2), ring.hyperlink(3)],
            ["", "", "3;u"],
            "a hovered index past the pool keeps nothing"
        );
        assert_eq!(ring.hyperlink_index("4;u"), 1, "the lowest free index");
        assert_eq!(ring.hyperlink_index("5;u"), 2);
        assert_eq!(ring.hyperlink(9), "");
    }

    /// Verifies: REQ-TERMINAL-14. Technique: boundary. Oracle: specification
    /// -- serial numbers go from 1 up to the most a shown hyperlink's id
    /// holds, then from 1 again; no hyperlink and a free index have none.
    #[test]
    fn serial_numbers_go_round_at_the_most_an_id_holds() {
        let most = u64::MAX >> HyperlinkId::SERIAL_SHIFT;
        let mut ring = Ring::new(10);
        assert_eq!(ring.hyperlink_serial(0), None);
        ring.hyperlink_serial = most - 1;
        let first = ring.hyperlink_index("a;https://example.org/");
        assert_eq!(ring.hyperlink_serial(first), Some(most));
        let second = ring.hyperlink_index("b;https://example.org/");
        assert_eq!(ring.hyperlink_serial(second), Some(1));
        assert_eq!(ring.hyperlink_serial(99), None);
    }

    /// Verifies: REQ-TERMINAL-2. Technique: boundary. Oracle: specification
    /// -- each byte's time is bounded: closing a hyperlink sweeps no cell,
    /// and new hyperlinks sweep the cells at most once for as many bytes of
    /// them as there are cells (review of termemulator1, finding 2;
    /// departure 4).
    #[test]
    fn hyperlinks_sweep_the_cells_at_most_once_for_as_many_bytes_of_new_ones_as_cells() {
        let mut clusters = Clusters::new();
        let mut empty = Ring::new(3);
        empty.hyperlink_maybe_gc(HYPERLINK_GC_PERIOD);
        assert_eq!(
            empty.hyperlink_collections(),
            1,
            "the period collects an empty pool too"
        );
        let mut ring = one_row(1000, &mut clusters);
        let alive = ring.hyperlink_index("alive;https://example.org/");
        for column in 0..1000 {
            name(&mut ring, &mut clusters, column, alive);
        }
        let before = ring.hyperlink_collections();
        for _ in 0..10_000 {
            assert_eq!(ring.hyperlink_index(""), 0);
        }
        assert_eq!(
            ring.hyperlink_collections(),
            before,
            "a closing sweeps nothing"
        );
        let mut bytes = 0;
        for number in 0..5_000 {
            let link = format!("{number};https://example.org/");
            bytes += link.len();
            assert_ne!(ring.hyperlink_index(&link), 0);
            assert_eq!(ring.hyperlink(alive), "alive;https://example.org/");
        }
        let collections = usize::try_from(ring.hyperlink_collections() - before).unwrap();
        assert!(
            collections >= 1 && (collections - 1) * 1000 <= bytes,
            "{collections} collections for {bytes} bytes of hyperlinks over 1000 cells"
        );
    }

    /// Verifies: REQ-TERMINAL-21. Technique: boundary. Oracle: specification
    /// (departures 4 and 6 of the port's page): each hyperlink's text is
    /// held once, shared by its slot and its index; however many distinct
    /// hyperlinks of the greatest length come, the texts held stay within
    /// those the cells name, the current one and one more a cell's byte
    /// beyond; and once no cell names them, their bytes are given back, the
    /// pool and its serial numbers ending at the highest index in use.
    #[test]
    fn the_pool_holds_each_text_once_and_gives_back_what_no_cell_names() {
        const LONGEST: usize = 250 + 1 + 2083;
        let mut clusters = Clusters::new();
        let mut ring = one_row(10, &mut clusters);
        let link = |number: usize| format!("{number:0>250};{}", "u".repeat(2083));
        for number in 0..1_000_usize {
            assert_eq!(link(number).len(), LONGEST);
            let index = ring.hyperlink_index(&link(number));
            name(&mut ring, &mut clusters, number % 10, index);
            let texts = ring.hyperlink_text_bytes();
            assert!(texts <= (10 + 1 + 1) * LONGEST + 10, "{texts} bytes");
            let slots = ring.hyperlinks.capacity();
            assert!(
                ring.hyperlinks_held_bytes() <= texts + slots * 100 + 1024,
                "one copy of each text"
            );
        }
        assert!(
            !ring.hyperlink_indices.contains(link(0).as_str()),
            "the first is long collected"
        );
        for column in 0..10 {
            name(&mut ring, &mut clusters, column, 0);
        }
        assert_eq!(ring.hyperlink_index(""), 0);
        let before = ring.hyperlinks_held_bytes();
        ring.hyperlink_maybe_gc(HYPERLINK_GC_PERIOD);
        assert_eq!(ring.hyperlink_text_bytes(), 0, "every text given back");
        assert!(ring.hyperlinks_held_bytes() < before);
        assert_eq!(ring.hyperlinks.len(), 1, "the pool ends at its highest");
        assert_eq!(ring.hyperlink_serials.len(), 1, "and its serial numbers");
    }

    /// Verifies: REQ-TERMINAL-14, REQ-TERMINAL-21. Technique: state
    /// transition. Oracle: specification -- an index the pool gave back at
    /// its end, given again, takes a serial number of its own, so that the
    /// id of the hyperlink it named names nothing.
    #[test]
    fn an_index_given_back_at_the_pool_s_end_takes_a_new_serial_number() {
        let mut clusters = Clusters::new();
        let mut ring = one_row(1, &mut clusters);
        let first = ring.hyperlink_index("a;u");
        let serial = ring.hyperlink_serial(first);
        assert!(serial.is_some());
        assert_eq!(ring.hyperlink_index(""), 0);
        ring.hyperlink_maybe_gc(HYPERLINK_GC_PERIOD);
        assert_eq!(ring.hyperlink_serial(first), None, "given back");
        let again = ring.hyperlink_index("b;u");
        assert_eq!(again, first, "the same index");
        assert!(ring.hyperlink_serial(again) > serial);
    }

    /// Verifies: REQ-TERMINAL-18, REQ-TERMINAL-21. Technique: boundary.
    /// Oracle: specification (departure 52 of the port's page): a writable
    /// part grown for a tall screen shrinks back to a screenful and two
    /// rows more, a power of two, its oldest rows frozen into the history,
    /// which reads them back; one no larger than that is left as it is.
    #[test]
    fn the_writable_part_shrinks_back_to_a_smaller_screen() {
        let mut clusters = Clusters::new();
        let mut ring = Ring::new(10_000);
        ring.set_visible_rows(500, &mut clusters);
        for number in 0..600_u32 {
            let written = char::from_u32(u32::from('a') + number % 26).unwrap_or('a');
            if let Some(row) = ring.append(0, &mut clusters) {
                row.append(cell(written));
            }
        }
        assert_eq!(ring.writable_rows().count(), 511);
        let grown = ring.rows_held_bytes();
        ring.set_visible_rows(20, &mut clusters);
        ring.shrink_writable(580, &clusters);
        assert_eq!(ring.writable_rows().count(), 31);
        assert_eq!(ring.writable(), 600 - 31);
        assert_eq!(ring.length(), 600, "the frozen rows are still counted");
        assert_eq!(ring.kept_beyond(), 0);
        assert!(ring.rows_held_bytes() * 10 < grown);
        // 568 % 26 is 22: the row frozen last reads back from the history.
        assert_eq!(
            ring.index(568, &mut clusters).map(Row::cells),
            Some(&[cell('w')][..])
        );
        // A taller screen thaws the rows it takes in; a shrink to it leaves
        // them.
        ring.set_visible_rows(100, &mut clusters);
        assert_eq!(ring.writable_rows().count(), 101);
        ring.shrink_writable(500, &clusters);
        assert_eq!(ring.writable_rows().count(), 101, "nothing to shrink");
        for _ in 0..200 {
            ring.append(0, &mut clusters);
        }
        assert_eq!(ring.writable_rows().count(), 127);
    }

    /// Verifies: REQ-TERMINAL-21. Technique: boundary. Oracle: specification
    /// (departure 52 of the port's page, review termheld finding 1): the
    /// rows from a cursor above the screen's top on stay writable through a
    /// shrink, the room for them and two rows more a power of two, and are
    /// counted beyond the screenful; none beyond is kept once the cursor is
    /// on the screen.
    #[test]
    fn a_shrink_keeps_the_rows_from_a_cursor_above_the_screen() {
        let mut clusters = Clusters::new();
        let mut ring = Ring::new(10_000);
        ring.set_visible_rows(500, &mut clusters);
        for _ in 0..600 {
            ring.append(0, &mut clusters);
        }
        ring.set_visible_rows(20, &mut clusters);
        ring.shrink_writable(500, &clusters);
        assert_eq!(ring.writable_rows().count(), 127, "room of 128");
        assert!(ring.writable() <= 500, "the rows from 500 on kept");
        assert_eq!(ring.kept_beyond(), 80);
        // The cursor back on the screen: the rows beyond it given back.
        ring.shrink_writable(580, &clusters);
        assert_eq!(ring.writable_rows().count(), 31);
        assert_eq!(ring.kept_beyond(), 0);
    }

    /// Verifies: REQ-TERMINAL-18. Technique: boundary. Oracle: VTE 0.80.1's
    /// ring.cc (`maybe_discard_one_row`, `discard_one_row`): a full ring
    /// whose oldest rows are frozen drops its oldest row, leaves the
    /// writable rows as they are, and lets go of the streams' bytes every
    /// 256 rows.
    #[test]
    fn a_full_ring_with_frozen_rows_drops_only_its_oldest() {
        let mut clusters = Clusters::new();
        let mut ring = Ring::new(40);
        ring.set_visible_rows(10, &mut clusters);
        for _ in 0..45 {
            ring.append(0, &mut clusters);
        }
        assert_eq!((ring.length(), ring.delta(), ring.next()), (40, 5, 45));
        assert_eq!(ring.writable(), 45 - 31);
        assert_eq!(ring.writable_rows().count(), 31);
        let mut long = Ring::new(300);
        long.set_visible_rows(1, &mut clusters);
        for number in 0..(TAIL_PERIOD + 340) {
            let text = format!("{number}");
            let row = long.append(0, &mut clusters);
            if let Some(row) = row {
                for character in text.chars() {
                    row.append(cell(character));
                }
            }
        }
        assert_eq!(long.delta(), TAIL_PERIOD + 40);
        assert_eq!(long.row_stream.tail(), TAIL_PERIOD * RECORD_SIZE);
        assert!(long.text_stream.tail() > 0);
        for position in long.delta()..long.next() {
            let mut text = String::new();
            for found in long
                .index(position, &mut clusters)
                .map_or(&[][..], Row::cells)
            {
                clusters.push_str(found.c, &mut text);
            }
            assert_eq!(text, position.to_string());
        }
    }

    /// Verifies: REQ-TERMINAL-2. Technique: boundary. Oracle: VTE 0.80.1's
    /// ring.cc (`get_hyperlink_idx_no_update_current`,
    /// `VTE_HYPERLINK_COUNT_MAX`): with every index of the pool named by a
    /// writable cell, a new hyperlink gets none.
    #[test]
    fn a_full_pool_of_hyperlinks_gives_a_new_one_no_index() {
        let mut clusters = Clusters::new();
        let mut ring = Ring::new(100);
        ring.set_visible_rows(1, &mut clusters);
        let per_row = 0xfff0_u32;
        let mut named = 1;
        let mut position = 0;
        while named <= HYPERLINK_COUNT_MAX {
            ring.append(0, &mut clusters);
            let filled = ring.index_writable(position, &mut clusters).map(|row| {
                let mut linked = Cell::BASIC;
                for _ in 0..per_row.min(HYPERLINK_COUNT_MAX + 1 - named) {
                    linked.attr.hyperlink = named;
                    row.append(linked);
                    named += 1;
                }
            });
            assert!(filled.is_some());
            position += 1;
        }
        ring.hyperlinks = (0..=HYPERLINK_COUNT_MAX)
            .map(|index| (index != 0).then(|| Arc::from(index.to_string())))
            .collect();
        ring.hyperlink_highest_used = HYPERLINK_COUNT_MAX;
        assert_eq!(ring.hyperlink_index("new;https://example.org/"), 0);
        assert_eq!(ring.hyperlinks_refused(), 1);
        assert_eq!(
            ring.hyperlink(HYPERLINK_COUNT_MAX),
            HYPERLINK_COUNT_MAX.to_string()
        );
    }

    /// Verifies: REQ-TERMINAL-18. Technique: partition. Oracle: the row
    /// before freezing -- each attribute SGR sets, alone and together,
    /// comes back from the history.
    #[test]
    fn each_attribute_comes_back_from_the_history() {
        let mut clusters = Clusters::new();
        let setters: [fn(&mut Attributes); 9] = [
            |attr| attr.set_bold(true),
            |attr| attr.set_italic(true),
            |attr| attr.set_strikethrough(true),
            |attr| attr.set_overline(true),
            |attr| attr.set_reverse(true),
            |attr| attr.set_blink(true),
            |attr| attr.set_dim(true),
            |attr| attr.set_invisible(true),
            |attr| attr.set_shell_integration(ShellIntegration::Prompt),
        ];
        let mut rows = Vec::new();
        let mut all = cell('z');
        for set in setters {
            let mut one = cell('x');
            set(&mut one.attr);
            set(&mut all.attr);
            rows.push(plain(&[cell('a'), one, cell('b')]));
        }
        for underline in 0..=5 {
            let mut underlined = cell('u');
            underlined.attr.set_underline(underline);
            rows.push(plain(&[underlined]));
        }
        let mut command = cell('c');
        command
            .attr
            .set_shell_integration(ShellIntegration::Command);
        rows.push(plain(&[all, command, all]));
        assert_round_trip(&rows, &mut clusters);
    }

    /// Verifies: REQ-TERMINAL-18. Technique: partition. Oracle: the row
    /// before freezing -- each kind of colour: indexed, legacy, special,
    /// direct, and the decoration's four, five and four bits.
    #[test]
    fn each_kind_of_colour_comes_back_from_the_history() {
        let mut clusters = Clusters::new();
        let mut rows = Vec::new();
        for colour in [
            0,
            7,
            255,
            256,
            257,
            262,
            512 + 3,
            512 + 15,
            rgb_colour_8(1, 2, 3),
        ] {
            let mut fore = cell('f');
            fore.attr.set_fore(colour);
            let mut back = cell('b');
            back.attr.set_back(colour);
            rows.push(plain(&[fore, back, fore]));
        }
        let mut decorated = cell('d');
        decorated.attr.set_underline(3);
        decorated
            .attr
            .set_deco(rgb_colour(4, 5, 4, 0xff, 0x80, 0x01));
        rows.push(plain(&[decorated]));
        assert_round_trip(&rows, &mut clusters);
    }

    /// Verifies: REQ-TERMINAL-18. Technique: partition. Oracle: the row
    /// before freezing -- a wide character and its fragment, a tab of
    /// many columns, clusters of two and of eleven characters, a cluster
    /// on a wide character, and empty cells.
    #[test]
    fn wide_characters_tabs_clusters_and_empty_cells_come_back_from_the_history() {
        let mut clusters = Clusters::new();
        let mut wide = cell('\u{4e00}');
        wide.attr.set_columns(2);
        let mut fragment = wide;
        fragment.attr.set_fragment(true);
        fragment.attr.set_columns(1);
        let mut tab = cell('\t');
        tab.attr.set_columns(8);
        let mut tab_fragment = tab;
        tab_fragment.attr.set_fragment(true);
        tab_fragment.attr.set_columns(1);
        let mut tab_cells = vec![tab];
        tab_cells.extend([tab_fragment; 7]);
        let accented = Cell {
            c: clusters.append(u32::from('e'), '\u{301}'),
            ..Cell::BASIC
        };
        let mut long = u32::from('o');
        for _ in 0..12 {
            long = clusters.append(long, '\u{323}');
        }
        assert_eq!(clusters.length(long), 11);
        let mut wide_accented = wide;
        wide_accented.c = clusters.append(wide.c, '\u{302}');
        let mut wide_accented_fragment = fragment;
        wide_accented_fragment.c = wide_accented.c;
        let rows = [
            plain(&[cell('a'), wide, fragment, cell('b')]),
            plain(&tab_cells),
            plain(&[accented, cell('x'), accented]),
            plain(&[Cell {
                c: long,
                ..Cell::BASIC
            }]),
            plain(&[wide_accented, wide_accented_fragment, cell('.')]),
            plain(&[Cell::BASIC, cell('q'), Cell::BASIC, Cell::BASIC]),
            plain(&[]),
        ];
        assert_round_trip(&rows, &mut clusters);
    }

    /// Verifies: REQ-TERMINAL-18. Technique: partition. Oracle: the row
    /// before freezing -- hyperlinks, the same one across rows and runs, a
    /// cell of none between, and the longest one OSC 8 takes.
    #[test]
    fn hyperlinks_come_back_from_the_history() {
        let mut clusters = Clusters::new();
        let longest = format!("{};{}", "i".repeat(250), "u".repeat(2083));
        assert_eq!(longest.len(), HYPERLINK_TOTAL_LENGTH_MAX);
        let linked = |character, hyperlink: &str| (cell(character), hyperlink.to_owned());
        let rows = [
            Written {
                cells: vec![
                    linked('a', "1;https://example.org/"),
                    linked('b', "1;https://example.org/"),
                    linked('c', ""),
                    linked('d', "2;https://example.net/"),
                ],
                soft_wrapped: false,
                bidi_flags: 0,
            },
            Written {
                cells: vec![linked('e', "2;https://example.net/"), linked('f', &longest)],
                soft_wrapped: false,
                bidi_flags: 0,
            },
        ];
        assert_round_trip(&rows, &mut clusters);
    }

    /// Verifies: REQ-TERMINAL-18. Technique: partition. Oracle: the row
    /// before freezing -- a soft wrap, a hard one, and each of the four
    /// bidirectional flags.
    #[test]
    fn wraps_and_bidirectional_flags_come_back_from_the_history() {
        let mut clusters = Clusters::new();
        let mut rows = Vec::new();
        for bidi_flags in 0..16 {
            let mut written = plain(&[cell('w')]);
            written.soft_wrapped = bidi_flags % 2 == 1;
            written.bidi_flags = bidi_flags;
            rows.push(written);
        }
        assert_round_trip(&rows, &mut clusters);
        let mut ring = Ring::new(100);
        ring.set_visible_rows(1, &mut clusters);
        for written in &rows {
            append_written(&mut ring, &mut clusters, written);
        }
        for _ in 0..40 {
            ring.append(0, &mut clusters);
        }
        for (position, written) in (0..).zip(&rows) {
            assert_eq!(ring.is_soft_wrapped(position), written.soft_wrapped);
        }
        let mut record = Record::decode(&[0xff; 20]);
        assert_eq!(record.bidi_flags, 0x0f);
        record.bidi_flags = 0xff;
        assert_eq!(Record::decode(&record.encode()).bidi_flags, 0x0f);
    }

    /// Verifies: REQ-TERMINAL-18. Technique: state-transition. Oracle: the
    /// rows written -- a row thawed to be written leaves the streams, and
    /// the attributes' run it began in is read back, so that rows frozen
    /// after it read as written: a run of attributes across the rows
    /// thawed, a change of attributes at the first cell of the row thawed,
    /// and a hyperlink in the run read back.
    #[test]
    fn a_row_thawed_leaves_the_streams_and_rows_frozen_after_it_read_as_written() {
        let mut clusters = Clusters::new();
        let mut bold = cell('b');
        bold.attr.set_bold(true);
        let link = "l;https://example.org/".to_owned();
        let cases = [
            vec![plain(&[bold, bold]), plain(&[bold]), plain(&[cell('p')])],
            vec![
                plain(&[cell('p')]),
                plain(&[bold]),
                plain(&[cell('q'), bold]),
            ],
            vec![
                Written {
                    cells: vec![(bold, link.clone()), (bold, link.clone())],
                    soft_wrapped: false,
                    bidi_flags: 0,
                },
                Written {
                    cells: vec![(bold, link.clone())],
                    soft_wrapped: false,
                    bidi_flags: 0,
                },
                plain(&[cell('r')]),
            ],
        ];
        for rows in cases {
            let mut ring = Ring::new(100);
            ring.set_visible_rows(1, &mut clusters);
            for written in &rows {
                append_written(&mut ring, &mut clusters, written);
            }
            for _ in 0..31 {
                ring.append(0, &mut clusters);
            }
            assert_eq!(ring.writable(), 3);
            // The newest frozen rows thawed, then frozen again with other
            // rows after them.
            assert!(ring.index_writable(1, &mut clusters).is_some());
            assert_eq!(ring.writable(), 1);
            while ring.writable() < 3 {
                ring.append(0, &mut clusters);
            }
            for (position, written) in (0..).zip(&rows) {
                assert_eq!(
                    said(&mut ring, &mut clusters, position),
                    Some(said_of(written, &clusters)),
                    "row {position}"
                );
            }
            assert!(ring.index_writable(0, &mut clusters).is_some());
            for (position, written) in (0..).zip(&rows) {
                assert_eq!(
                    said(&mut ring, &mut clusters, position),
                    Some(said_of(written, &clusters)),
                    "row {position}, thawed"
                );
            }
        }
    }

    /// Verifies: REQ-TERMINAL-18. Technique: state-transition. Oracle: VTE
    /// 0.80.1's ring.cc (`thaw_row`, `get_hyperlink_at_position`,
    /// `hyperlink_gc`) -- a row read from the history gives its hyperlinks
    /// the index of the history, the hovered one its own; the row read last
    /// is kept until the hovered hyperlink changes.
    #[test]
    fn a_row_read_from_the_history_gives_the_hovered_hyperlink_its_index() {
        let mut clusters = Clusters::new();
        let mut ring = Ring::new(100);
        ring.set_visible_rows(1, &mut clusters);
        let written = Written {
            cells: vec![
                (cell('h'), "h;https://example.org/".to_owned()),
                (cell('o'), "o;https://example.net/".to_owned()),
            ],
            soft_wrapped: false,
            bidi_flags: 0,
        };
        append_written(&mut ring, &mut clusters, &written);
        // A row after it, so that the run of its last cell is written.
        append_written(&mut ring, &mut clusters, &plain(&[cell('x')]));
        for _ in 0..40 {
            ring.append(0, &mut clusters);
        }
        let links = |ring: &mut Ring, clusters: &mut Clusters| -> Vec<u32> {
            ring.index(0, clusters).map_or_else(Vec::new, |row| {
                row.cells().iter().map(|cell| cell.attr.hyperlink).collect()
            })
        };
        assert_eq!(links(&mut ring, &mut clusters), [HYPERLINK_IN_HISTORY; 2]);
        let hovered = ring.hyperlink_index_of("h;https://example.org/");
        ring.set_hyperlink_hover(hovered);
        ring.set_hyperlink_hover(hovered);
        assert_eq!(
            links(&mut ring, &mut clusters),
            [hovered, HYPERLINK_IN_HISTORY]
        );
        assert_eq!(ring.cached_row_number, Some(0), "the row read last is kept");
        assert_eq!(
            links(&mut ring, &mut clusters),
            [hovered, HYPERLINK_IN_HISTORY]
        );
        assert_eq!(ring.hyperlink_at(0, 5, &mut clusters), None);
        assert_eq!(ring.hyperlink_at(900, 0, &mut clusters), None);
        // The pool kept the hovered one, the current and the last frozen
        // cell's through a collection.
        ring.hyperlink_maybe_gc(HYPERLINK_GC_PERIOD);
        assert_eq!(ring.hyperlink(hovered), "h;https://example.org/");
    }

    /// A row of the text `text`, each cell bold if `bold`.
    fn text_row(text: &str, bold: bool) -> Written {
        let cells: Vec<Cell> = text
            .chars()
            .map(|character| {
                let mut cell = cell(character);
                cell.attr.set_bold(bold);
                cell
            })
            .collect();
        plain(&cells)
    }

    /// The text of `row`'s cells, and whether each is bold.
    fn text_of(row: &Row, clusters: &Clusters) -> (String, Vec<bool>) {
        let mut text = String::new();
        for cell in row.cells() {
            clusters.push_str(cell.c, &mut text);
        }
        let bold = row.cells().iter().map(|cell| cell.attr.bold()).collect();
        (text, bold)
    }

    /// The text of the row `position` of `ring`, read from the history or
    /// writable.
    fn text_at(ring: &mut Ring, clusters: &mut Clusters, position: u64) -> Option<String> {
        let row = ring.index(position, clusters)?.clone();
        Some(text_of(&row, clusters).0)
    }

    /// Verifies: REQ-TERMINAL-18. Technique: boundary. Oracle: the rows
    /// written -- a history whose three streams each hold more than one
    /// block reads back row by row, then thaws row by row, as written.
    #[test]
    fn a_history_of_many_blocks_reads_back_and_thaws_as_written() {
        let mut clusters = Clusters::new();
        let mut ring = Ring::new(10_000);
        ring.set_visible_rows(1, &mut clusters);
        let rows: Vec<(String, bool)> = (0..4_000)
            .map(|number| {
                (
                    format!("row {number:04} of a history past a block"),
                    number % 2 == 0,
                )
            })
            .collect();
        for (text, bold) in &rows {
            append_written(&mut ring, &mut clusters, &text_row(text, *bold));
        }
        let block = u64::try_from(BLOCK_SIZE).unwrap_or(u64::MAX);
        assert!(ring.row_stream.head() > block, "records past a block");
        assert!(ring.text_stream.head() > block, "text past a block");
        assert!(ring.attr_stream.head() > block, "changes past a block");
        let frozen = ring.writable();
        assert!(frozen > 3_900, "{frozen} rows frozen");
        let expected = |position: u64| {
            let (text, bold) = &rows[usize::try_from(position).unwrap_or(usize::MAX)];
            (text.clone(), vec![*bold; text.len()])
        };
        for position in 0..frozen {
            let read = ring
                .index(position, &mut clusters)
                .map(|row| text_of(row, &clusters));
            assert_eq!(read, Some(expected(position)), "row {position} read");
        }
        for position in (0..frozen).rev() {
            let thawed = ring
                .index_writable(position, &mut clusters)
                .map(|row| text_of(row, &clusters));
            assert_eq!(thawed, Some(expected(position)), "row {position} thawed");
        }
        assert_eq!(
            (
                ring.row_stream.head(),
                ring.text_stream.head(),
                ring.attr_stream.head()
            ),
            (0, 0, 0)
        );
    }

    /// Verifies: REQ-TERMINAL-18. Technique: state-transition. Oracle: VTE
    /// 0.80.1's ring.cc (`ensure_writable_room`, a screenful and one row
    /// writable) -- more visible rows thaw the rows the screen takes in and
    /// the row above them; fewer freeze none.
    #[test]
    fn more_visible_rows_thaw_the_rows_the_screen_takes_in() {
        let mut clusters = Clusters::new();
        let mut ring = Ring::new(1_000);
        ring.set_visible_rows(1, &mut clusters);
        for number in 0..100 {
            append_written(
                &mut ring,
                &mut clusters,
                &text_row(&number.to_string(), false),
            );
        }
        assert!(ring.writable() > 60);
        ring.set_visible_rows(40, &mut clusters);
        assert!(ring.writable() <= 59);
        for position in 59..100 {
            let text = ring
                .writable_index(position)
                .map(|row| text_of(row, &clusters).0);
            assert_eq!(text, Some(position.to_string()));
        }
        let writable = ring.writable();
        ring.set_visible_rows(2, &mut clusters);
        assert_eq!(ring.writable(), writable, "fewer rows freeze none");
        ring.set_visible_rows(1_000, &mut clusters);
        assert_eq!(ring.writable(), 0);
        assert_eq!(text_at(&mut ring, &mut clusters, 0).as_deref(), Some("0"));
    }

    /// Verifies: REQ-TERMINAL-18. Technique: partition. Oracle: VTE 0.80.1's
    /// ring.cc (`resize`) -- a smaller bound that cuts within the frozen
    /// rows keeps the newer ones readable; one that cuts within the
    /// writable rows empties the streams, and the rows frozen next are
    /// read back.
    #[test]
    fn a_smaller_bound_cuts_the_history_within_its_frozen_or_its_writable_rows() {
        let mut clusters = Clusters::new();
        let mut ring = Ring::new(1_000);
        ring.set_visible_rows(1, &mut clusters);
        for number in 0..100 {
            append_written(
                &mut ring,
                &mut clusters,
                &text_row(&number.to_string(), number % 2 == 0),
            );
        }
        let writable = ring.writable();
        assert!((50..90).contains(&writable), "{writable} rows frozen");
        let Some(kept) = ring.read_record(50) else {
            panic!("row 50 is frozen");
        };
        assert!(kept.text_start_offset > 0 && kept.attr_start_offset > 0);
        ring.resize(50);
        assert_eq!((ring.delta(), ring.writable()), (50, writable));
        // The streams let go of the dropped rows' bytes at once.
        assert_eq!(
            (
                ring.row_stream.tail(),
                ring.text_stream.tail(),
                ring.attr_stream.tail()
            ),
            (
                50 * RECORD_SIZE,
                kept.text_start_offset,
                kept.attr_start_offset
            )
        );
        for position in 50..100 {
            assert_eq!(
                text_at(&mut ring, &mut clusters, position),
                Some(position.to_string())
            );
        }
        ring.resize(10);
        assert_eq!((ring.delta(), ring.writable()), (90, 90));
        assert_eq!(ring.text_stream.head(), ring.text_stream.tail());
        // The rows frozen next begin the streams anew where they are.
        ring.resize(1_000);
        for number in 100..200 {
            append_written(
                &mut ring,
                &mut clusters,
                &text_row(&number.to_string(), false),
            );
        }
        assert!(ring.writable() > 150);
        for position in 90..200 {
            assert_eq!(
                text_at(&mut ring, &mut clusters, position),
                Some(position.to_string())
            );
        }
    }

    /// Verifies: REQ-TERMINAL-4, REQ-TERMINAL-18. Technique:
    /// state-transition. Oracle: VTE 0.80.1's ring.cc (`shrink`) -- shrunk
    /// to fewer rows than it holds frozen, the ring keeps its oldest rows
    /// frozen, takes the newest off the streams, and goes on after them.
    #[test]
    fn a_ring_shrunk_into_its_history_keeps_its_oldest_rows() {
        let mut clusters = Clusters::new();
        let mut ring = Ring::new(1_000);
        ring.set_visible_rows(1, &mut clusters);
        for number in 0..50 {
            append_written(
                &mut ring,
                &mut clusters,
                &text_row(&number.to_string(), false),
            );
        }
        assert!(ring.writable() > 10);
        let text_head = ring.read_record(10).map(|record| record.text_start_offset);
        ring.shrink(10, &mut clusters);
        assert_eq!((ring.delta(), ring.next(), ring.writable()), (0, 10, 10));
        assert!(ring.rows.is_empty(), "no row thawed is kept");
        assert_eq!(Some(ring.text_stream.head()), text_head);
        assert_eq!(ring.row_stream.head(), 10 * RECORD_SIZE);
        for position in 0..10 {
            assert_eq!(
                text_at(&mut ring, &mut clusters, position),
                Some(position.to_string())
            );
        }
        append_written(&mut ring, &mut clusters, &text_row("again", false));
        assert_eq!(
            text_at(&mut ring, &mut clusters, 10).as_deref(),
            Some("again")
        );
        assert_eq!(text_at(&mut ring, &mut clusters, 9).as_deref(), Some("9"));
    }

    /// Verifies: REQ-TERMINAL-18. Technique: boundary. Oracle: VTE 0.80.1's
    /// ring.cc (`discard_one_row`) -- a ring holding as many rows as its
    /// writable part drops its only frozen row again and again, begins its
    /// streams anew each time, and reads every row it holds as written.
    #[test]
    fn a_ring_dropping_its_only_frozen_row_begins_its_streams_anew() {
        let mut clusters = Clusters::new();
        let mut ring = Ring::new(super::WRITABLE_START);
        ring.set_visible_rows(1, &mut clusters);
        for number in 0..100_u64 {
            append_written(
                &mut ring,
                &mut clusters,
                &text_row(&number.to_string(), false),
            );
            for position in ring.delta()..ring.next() {
                assert_eq!(
                    text_at(&mut ring, &mut clusters, position),
                    Some(position.to_string())
                );
            }
        }
        assert_eq!(ring.writable() - ring.delta(), 1, "one row frozen");
        // The streams hold that row alone: they began anew before it.
        let text = format!("{}\n", ring.delta());
        assert_eq!(
            ring.text_stream.head() - ring.text_stream.tail(),
            u64::try_from(text.len()).unwrap_or(0)
        );
        assert_eq!(ring.row_stream.head() - ring.row_stream.tail(), RECORD_SIZE);
    }

    /// Verifies: REQ-TERMINAL-18. Technique: state-transition. Oracle: VTE
    /// 0.80.1's ring.cc (`hyperlink_gc` marks the writable rows) -- a
    /// hyperlink asked of a frozen row leaves no row being thawed to mark,
    /// and a collection has the row read last from the history read again,
    /// as the index its last run names may be given anew.
    #[test]
    fn a_collection_has_the_row_read_last_read_again() {
        let mut clusters = Clusters::new();
        let mut ring = Ring::new(100);
        ring.set_visible_rows(1, &mut clusters);
        let link = "a;https://example.org/".to_owned();
        let linked = Written {
            cells: vec![(cell('a'), link.clone())],
            soft_wrapped: false,
            bidi_flags: 0,
        };
        append_written(&mut ring, &mut clusters, &linked);
        for _ in 0..40 {
            ring.append(0, &mut clusters);
        }
        assert!(ring.writable() > 0);
        assert_eq!(ring.hyperlink_at(0, 0, &mut clusters), Some(link.clone()));
        assert!(ring.thawing.cells().is_empty(), "no row left thawing");
        assert!(ring.index(0, &mut clusters).is_some());
        assert_eq!(ring.cached_row_number, Some(0));
        ring.hyperlink_gc();
        assert_eq!(ring.cached_row_number, None);
        let cells = said(&mut ring, &mut clusters, 0).map(|(cells, _, _)| cells);
        assert_eq!(cells.map(|cells| cells[0].2.clone()), Some(link.clone()));
        // A hovered index past the highest the pool gave marks nothing.
        ring.set_hyperlink_hover(HYPERLINK_COUNT_MAX);
        ring.hyperlink_gc();
        assert_eq!(ring.hyperlink_at(0, 0, &mut clusters), Some(link));
    }

    /// Verifies: REQ-TERMINAL-2, REQ-TERMINAL-18. Technique:
    /// fault-injection. Oracle: VTE 0.80.1's ring.cc (`freeze_row` writes
    /// no fragment; `thaw_row` gives a mark of no width the cell before)
    /// -- a history whose change has the fragment bit reads as cells of no
    /// fragment, marks of no width joining the last, and a mark of no
    /// width that begins a row takes a column of its own.
    #[test]
    fn a_history_s_fragments_and_a_mark_beginning_a_row_read_as_cells_of_their_own() {
        let mut clusters = Clusters::new();
        let stored = |attributes: Attributes, text_end_offset| Change {
            text_end_offset,
            bits: attributes.bits(),
            colours: attributes.colours(),
            hyperlink_length: 0,
        };
        let mut fragment = Attributes::DEFAULT;
        fragment.set_fragment(true);
        let mut no_width = Attributes::DEFAULT;
        no_width.set_columns(0);
        let bytes = history(&[(stored(fragment, 3), b""), (stored(no_width, 8), b"")]);
        let mut ring = Ring::from_history(&bytes.0, "abc\u{301}\u{301}\n".as_bytes(), &bytes.1);
        let row = ring.index(0, &mut clusters).cloned().unwrap_or_default();
        assert!(row.cells().iter().all(|cell| !cell.attr.fragment()));
        assert_eq!(text_of(&row, &clusters).0, "abc\u{301}\u{301}");
        assert_eq!(row.len(), 3);
        let bytes = history(&[(stored(no_width, 3), b"")]);
        let mut ring = Ring::from_history(&bytes.0, "\u{301}\n".as_bytes(), &bytes.1);
        let row = ring.index(0, &mut clusters).cloned().unwrap_or_default();
        assert_eq!(text_of(&row, &clusters).0, "\u{301}");
        assert_eq!(
            row.cells()
                .iter()
                .map(|cell| cell.attr.columns())
                .collect::<Vec<_>>(),
            [1]
        );
    }

    /// The record and the attribute stream of a history of one row whose
    /// text begins at 0, its attributes those of `changes`, each with its
    /// hyperlink.
    fn history(changes: &[(Change, &[u8])]) -> (Vec<u8>, Vec<u8>) {
        let record = Record {
            text_start_offset: 0,
            attr_start_offset: 0,
            width: 0,
            is_ascii: false,
            soft_wrapped: false,
            bidi_flags: 0,
        };
        let mut attributes = Vec::new();
        for (change, hyperlink) in changes {
            attributes.extend_from_slice(&change.encode());
            attributes.extend_from_slice(hyperlink);
            attributes.extend_from_slice(&change.hyperlink_length.to_le_bytes());
        }
        (record.encode().to_vec(), attributes)
    }

    /// An attribute change of the default attributes ending at
    /// `text_end_offset`, with a hyperlink of `hyperlink_length` bytes.
    fn change(text_end_offset: u64, hyperlink_length: u16) -> Change {
        Change {
            text_end_offset,
            bits: Attributes::DEFAULT.bits(),
            colours: Attributes::DEFAULT.colours(),
            hyperlink_length,
        }
    }

    /// Verifies: REQ-TERMINAL-2, REQ-TERMINAL-18. Technique:
    /// fault-injection. Oracle: specification -- a history no freezing
    /// wrote reads as no row, each
    /// way it can fail: a record missing, the next record missing, text
    /// past the stream, text that is no UTF-8, an attribute change
    /// missing, a hyperlink past VTE's bound, missing or no UTF-8; made
    /// writable, each such row is what could be read, and the rows keep
    /// their numbers.
    #[test]
    fn a_history_no_freezing_wrote_reads_as_no_row() {
        let mut clusters = Clusters::new();
        let good = history(&[(change(5, 1), b"x")]);
        let mut ring = Ring::from_history(&good.0, b"ab\n", &good.1);
        let row = said(&mut ring, &mut clusters, 0).map(|(cells, _, _)| cells);
        assert_eq!(
            row.map(|cells| cells
                .into_iter()
                .map(|(text, _, link)| text + &link)
                .collect::<Vec<_>>()),
            Some(vec!["ax".to_owned(), "bx".to_owned()])
        );
        let too_long = u16::try_from(HYPERLINK_TOTAL_LENGTH_MAX + 1).unwrap_or(u16::MAX);
        let mut second_record = good.0.clone();
        second_record.extend_from_slice(&[0xff; 20]);
        let record_at = |text_start_offset| Record {
            text_start_offset,
            attr_start_offset: 0,
            width: 0,
            is_ascii: false,
            soft_wrapped: false,
            bidi_flags: 0,
        };
        let mut past_the_text = record_at(5).encode().to_vec();
        past_the_text.extend_from_slice(&record_at(8).encode());
        let unreadable = [
            // The next row's record says its text begins before this one's.
            (second_record, b"ab\n".to_vec(), good.1.clone()),
            // The row's text, no longer than the stream, runs past its end.
            (past_the_text, b"abcdef".to_vec(), good.1.clone()),
            // The text is no UTF-8.
            (good.0.clone(), b"a\xff\n".to_vec(), good.1.clone()),
            // No attribute change.
            (good.0.clone(), b"ab\n".to_vec(), Vec::new()),
            // A hyperlink past VTE's bound.
            {
                let bytes = history(&[(change(5, too_long), b"")]);
                (bytes.0, b"ab\n".to_vec(), bytes.1)
            },
            // A hyperlink that is no UTF-8.
            {
                let bytes = history(&[(change(5, 1), b"\xff")]);
                (bytes.0, b"ab\n".to_vec(), bytes.1)
            },
            // A hyperlink past the stream's end.
            (
                good.0.clone(),
                b"ab\n".to_vec(),
                change(5, 4).encode().to_vec(),
            ),
        ];
        for (records, text, attributes) in unreadable {
            let mut ring = Ring::from_history(&records, &text, &attributes);
            assert!(ring.index(0, &mut clusters).is_none());
            assert!(ring.hyperlink_at(0, 0, &mut clusters).is_none());
            let next = ring.next();
            assert!(ring.index_writable(0, &mut clusters).is_some());
            assert_eq!((ring.writable(), ring.next()), (0, next));
        }
        // A text past the stream's end: the text stream let go of it.
        let mut ring = Ring::from_history(&good.0, b"ab\n", &good.1);
        ring.text_stream.advance_tail(1);
        assert!(ring.index(0, &mut clusters).is_none());
        // A record the row stream no longer holds.
        let mut ring = Ring::from_history(&good.0, b"ab\n", &good.1);
        ring.row_stream.advance_tail(RECORD_SIZE);
        assert!(!ring.is_soft_wrapped(0));
        assert!(ring.index(0, &mut clusters).is_none());
        assert!(ring.index_writable(0, &mut clusters).is_some());
        // A row at the last number a record can have.
        let mut ring = Ring::from_history(&good.0, b"ab\n", &good.1);
        ring.start = u64::MAX - 1;
        ring.writable = u64::MAX;
        ring.end = u64::MAX;
        assert!(ring.index(u64::MAX - 1, &mut clusters).is_none());
    }

    /// Verifies: REQ-TERMINAL-18. Technique: boundary. Oracle: VTE 0.80.1's
    /// ring.cc (`thaw_row`, its truncation) -- a row thawed to be written
    /// whose attribute stream holds no change before it, or none to read
    /// back, leaves the last attributes the defaults, from the start of
    /// the text.
    #[test]
    fn a_row_thawed_with_no_change_to_read_back_leaves_the_default_attributes() {
        let mut clusters = Clusters::new();
        // The run begins at the row: no change before it to read back.
        let bytes = history(&[(change(0, 0), b""), (change(5, 0), b"")]);
        let mut ring = Ring::from_history(&bytes.0, b"ab\n", &bytes.1);
        ring.last_attr.set_bold(true);
        assert!(ring.index_writable(0, &mut clusters).is_some());
        assert_eq!(
            (ring.last_attr, ring.last_attr_text_start_offset),
            (Attributes::DEFAULT, 0)
        );
        assert_eq!((ring.attr_stream.head(), ring.text_stream.head()), (0, 0));
        // No change at all to read back.
        let mut ring = Ring::from_history(&history(&[]).0, b"\n", &[]);
        ring.last_attr.set_bold(true);
        ring.last_attr_text_start_offset = 5;
        assert!(ring.index_writable(0, &mut clusters).is_some());
        assert_eq!(
            (ring.last_attr, ring.last_attr_text_start_offset),
            (Attributes::DEFAULT, 0)
        );
        // Before the row: a length past VTE's bound, a change that would
        // begin before the stream, and no bytes at all.
        let at = |attr_start_offset| Record {
            text_start_offset: 0,
            attr_start_offset,
            width: 0,
            is_ascii: false,
            soft_wrapped: false,
            bidi_flags: 0,
        };
        let mut past_bound = change(0, 0).encode().to_vec();
        past_bound.extend_from_slice(&[0xff, 0xff]);
        let cases: [(Vec<u8>, u64); 3] = [(past_bound, 24), (vec![5, 0], 2), (Vec::new(), 10)];
        for (attributes, attr_start_offset) in cases {
            let mut ring = Ring::from_history(&[], b"", &attributes);
            ring.last_attr.set_bold(true);
            ring.truncate_at(at(attr_start_offset));
            assert_eq!(ring.last_attr, Attributes::DEFAULT);
            assert!(ring.read_change_before(attr_start_offset).is_none());
        }
    }

    /// Verifies: REQ-TERMINAL-18. Technique: partition. Oracle: VTE
    /// 0.80.1's `freeze_row`, followed by hand -- a row of a wide character,
    /// a tab of four columns, a cluster and a character is frozen as its
    /// text in UTF-8 and a line feed, an attribute change where the
    /// attributes change -- the run before the row's first, which its
    /// record passes over, the wide character's, the tab's, the cluster's
    /// base's and its mark's of no columns -- and its record; the run of
    /// the last cell is not written until the attributes change again.
    /// The fuzz target `read_terminal_history`'s seed `wide.bin` is this
    /// history, that run written.
    #[test]
    fn a_row_is_frozen_into_the_streams_as_vte_freezes_it() {
        let mut clusters = Clusters::new();
        let mut ring = Ring::new(100);
        ring.set_visible_rows(1, &mut clusters);
        let columns = |character, columns| {
            let mut cell = cell(character);
            cell.attr.set_columns(columns);
            cell
        };
        let mut fragment = Cell::BASIC;
        fragment.attr.set_fragment(true);
        let accented = Cell {
            c: clusters.append(u32::from('e'), '\u{301}'),
            ..Cell::BASIC
        };
        let cells = [
            columns('\u{4e00}', 2),
            fragment,
            columns('\t', 4),
            fragment,
            fragment,
            fragment,
            accented,
            cell('x'),
        ];
        append_written(&mut ring, &mut clusters, &plain(&cells));
        for _ in 0..31 {
            ring.append(0, &mut clusters);
        }
        assert_eq!(ring.writable(), 1);
        let change = |text_end_offset, bits| Change {
            text_end_offset,
            bits,
            colours: Attributes::DEFAULT.colours(),
            hyperlink_length: 0,
        };
        let mut attributes = Vec::new();
        for (text_end_offset, bits) in [(0, 1), (3, 2), (4, 4), (5, 1), (7, 0)] {
            attributes.extend_from_slice(&change(text_end_offset, bits).encode());
            attributes.extend_from_slice(&[0, 0]);
        }
        let mut read = vec![0; attributes.len()];
        assert!(ring.attr_stream.read(0, &mut read));
        assert_eq!(ring.attr_stream.head(), 120);
        assert_eq!(read, attributes);
        let text = "\u{4e00}\te\u{301}x\n";
        let mut read = vec![0; text.len()];
        assert!(ring.text_stream.read(0, &mut read));
        assert_eq!(read, text.as_bytes());
        assert_eq!(
            ring.read_record(0),
            Some(Record {
                text_start_offset: 0,
                attr_start_offset: 24,
                width: 8,
                is_ascii: false,
                soft_wrapped: false,
                bidi_flags: 0,
            })
        );
        assert_eq!(
            (ring.last_attr_text_start_offset, ring.last_attr),
            (7, Attributes::DEFAULT)
        );
    }

    /// A row of the properties: each cell a character, a cluster, a wide
    /// character or a tab, with attributes and a hyperlink drawn.
    fn written() -> impl Strategy<Value = Drawn> {
        let glyph = (
            0_u8..5,
            prop_oneof![
                proptest::char::range(' ', '~'),
                proptest::char::range('\u{a0}', '\u{24f}'),
                proptest::char::range('\u{4e00}', '\u{4e40}'),
            ],
            any::<u32>(),
            any::<u64>(),
            0_u8..4,
        );
        (collection::vec(glyph, 0..24), any::<bool>(), 0_u8..16)
    }

    /// The hyperlinks a property's cells name, by the index drawn; the
    /// first is none.
    const LINKS: [&str; 4] = [
        "",
        "a;https://example.org/",
        "b;https://example.net/",
        "c;file:///",
    ];

    /// The row a property drew, its clusters made in `clusters`.
    fn build(drawn: &Drawn, clusters: &mut Clusters) -> Written {
        let (glyphs, soft_wrapped, bidi_flags) = drawn;
        let mut cells = Vec::new();
        for &(kind, character, bits, colours, link) in glyphs {
            let mut attr = Attributes::from_stored(bits, colours);
            attr.set_fragment(false);
            let link = LINKS[usize::from(link)].to_owned();
            let (c, columns) = match kind {
                0 => (u32::from(character), 1),
                1 => (clusters.append(u32::from(character), '\u{301}'), 1),
                2 => (u32::from(character), 2),
                3 => (u32::from('\t'), 1 + bits % 15),
                _ => (0, 1),
            };
            attr.set_columns(columns);
            cells.push((Cell { c, attr }, link.clone()));
            let mut fragment = attr;
            fragment.set_fragment(true);
            fragment.set_columns(1);
            for _ in 1..columns {
                cells.push((Cell { c, attr: fragment }, link.clone()));
            }
        }
        Written {
            cells,
            soft_wrapped: *soft_wrapped,
            bidi_flags: *bidi_flags,
        }
    }

    /// An operation of the property over two rings: appending a row,
    /// writing one, inserting, removing, shrinking, resizing, dropping the
    /// history.
    #[derive(Debug, Clone)]
    enum Operation {
        /// Appends the row drawn.
        Append(Drawn),
        /// Writes the row drawn over the row at the fraction drawn.
        Write(u16, Drawn),
        /// Inserts an empty row at the fraction drawn.
        Insert(u16),
        /// Removes the row at the fraction drawn.
        Remove(u16),
        /// Shrinks the ring to the fraction drawn of its rows.
        Shrink(u16),
        /// Holds at most the rows drawn.
        Resize(u8),
        /// Drops the history before the fraction drawn.
        DropScrollback(u16),
    }

    /// The operations of the property.
    fn operation() -> impl Strategy<Value = Operation> {
        prop_oneof![
            8 => written().prop_map(Operation::Append),
            2 => (any::<u16>(), written()).prop_map(|(at, row)| Operation::Write(at, row)),
            1 => any::<u16>().prop_map(Operation::Insert),
            1 => any::<u16>().prop_map(Operation::Remove),
            1 => any::<u16>().prop_map(Operation::Shrink),
            1 => (40_u8..200).prop_map(Operation::Resize),
            1 => any::<u16>().prop_map(Operation::DropScrollback),
        ]
    }

    /// The row the fraction `at` of 65536 of `ring`'s rows points at.
    fn at(ring: &Ring, fraction: u16) -> u64 {
        ring.delta() + ring.length() * u64::from(fraction) / 65_536
    }

    /// Carries out `operation` on `ring`.
    fn carry_out(ring: &mut Ring, clusters: &mut Clusters, operation: &Operation) {
        match operation {
            Operation::Append(drawn) => {
                let written = build(drawn, clusters);
                append_written(ring, clusters, &written);
            }
            Operation::Write(fraction, drawn) => {
                let written = build(drawn, clusters);
                let position = at(ring, *fraction);
                if ring.contains(position) {
                    write(ring, clusters, position, &written);
                }
            }
            Operation::Insert(fraction) => {
                ring.insert(at(ring, *fraction), 0, clusters);
            }
            Operation::Remove(fraction) => ring.remove(at(ring, *fraction), clusters),
            Operation::Shrink(fraction) => {
                ring.shrink(ring.length() * u64::from(*fraction) / 65_536, clusters);
            }
            Operation::Resize(rows) => ring.resize(u64::from(*rows)),
            Operation::DropScrollback(fraction) => {
                ring.drop_scrollback(at(ring, *fraction), clusters);
            }
        }
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-TERMINAL-18. Technique: property. Oracle: the row
        /// before freezing -- any rows, frozen, read back from the history
        /// and thawed as written, their hyperlinks by their `id;uri`.
        #[test]
        fn any_row_frozen_reads_back_and_thaws_as_written(
            drawn in collection::vec(written(), 1..40),
        ) {
            let mut clusters = Clusters::new();
            let rows: Vec<Written> = drawn.iter().map(|row| build(row, &mut clusters)).collect();
            let expected: Vec<_> = rows.iter().map(|written| said_of(written, &clusters)).collect();
            let (read, thawed) = round_trip(&rows, &mut clusters);
            prop_assert_eq!(&read, &expected);
            prop_assert_eq!(&thawed, &expected);
        }

        /// Verifies: REQ-TERMINAL-18. Technique: property. Oracle: a ring
        /// large enough to keep every row writable -- the same operations on
        /// a ring that freezes all but a screenful and one row leave rows
        /// that read the same, frozen or writable, read between the
        /// operations and after them; a screen grown over the history
        /// leaves a screenful and one row writable.
        #[test]
        fn a_ring_s_rows_read_the_same_frozen_or_writable(
            steps in collection::vec(
                (operation(), any::<u16>(), option::of(1_u64..24)),
                1..120,
            ),
        ) {
            let (mut freezing, mut freezing_clusters) = (Ring::new(150), Clusters::new());
            freezing.set_visible_rows(1, &mut freezing_clusters);
            let (mut writable, mut writable_clusters) = (Ring::new(150), Clusters::new());
            writable.set_visible_rows(100_000, &mut writable_clusters);
            for (operation, read, visible) in &steps {
                carry_out(&mut freezing, &mut freezing_clusters, operation);
                carry_out(&mut writable, &mut writable_clusters, operation);
                prop_assert_eq!(
                    (freezing.delta(), freezing.next()),
                    (writable.delta(), writable.next())
                );
                if let Some(rows) = visible {
                    freezing.set_visible_rows(*rows, &mut freezing_clusters);
                    let screen = freezing.next().saturating_sub(rows + 1).max(freezing.delta());
                    prop_assert!(freezing.writable() <= screen);
                }
                let position = at(&freezing, *read);
                prop_assert_eq!(
                    said(&mut freezing, &mut freezing_clusters, position),
                    said(&mut writable, &mut writable_clusters, position),
                    "row {} between the operations", position
                );
            }
            prop_assert_eq!(writable.writable(), writable.delta());
            for position in freezing.delta()..freezing.next() {
                prop_assert_eq!(
                    freezing.is_soft_wrapped(position),
                    writable.is_soft_wrapped(position)
                );
                prop_assert_eq!(
                    said(&mut freezing, &mut freezing_clusters, position),
                    said(&mut writable, &mut writable_clusters, position),
                    "row {}", position
                );
            }
        }
    }
}
