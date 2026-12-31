// SPDX-License-Identifier: Apache-2.0
//
// The headers of the libarchive files this module follows read:
//
//   Ppmd7.c -- PPMdH codec
//   2010-03-12 : Igor Pavlov : Public domain
//   This code is based on PPMd var.H (2001): Dmitry Shkarin : Public domain
//
// rar-reader's port is under its 2-clause BSD licence, Copyright (c) 2026
// Josh Lambert; the notice is in this crate's ATTRIBUTION.md.

//! Follows `rar-reader`: `src/ppmd7.rs`; `libarchive`:
//! `libarchive/archive_ppmd7.c`, `libarchive/archive_ppmd7_private.h`,
//! `libarchive/archive_ppmd_private.h`; a module of the crate rather than of
//! `rar`, since 7z's PPMd is the same model, and every access to the model's
//! memory checked.
//!
//! PPMd variant H with the range decoder RAR uses.
//!
//! The model lives in one byte array, as in the C code built for 64-bit targets: contexts,
//! states and free-list nodes are addressed by 32-bit offsets into it. Every access is bounds
//! checked; an access outside the array, a loop that does not end where a sound model would, or
//! a division by zero marks the model broken instead of panicking, and the decoder then reports
//! the data as corrupt. A sound model never trips these checks, so valid data decodes exactly as
//! libarchive decodes it.

use std::cell::Cell;

/// `PPMD_INT_BITS`: the integer bits of a binary context's probability.
const INT_BITS: u8 = 7;
/// `PPMD_PERIOD_BITS`: the bits of the period a probability or an escape
/// estimate adapts over.
const PERIOD_BITS: u8 = 7;
/// `PPMD_BIN_SCALE`: the whole a binary context's probability is a share
/// of, 2^14.
const BIN_SCALE: u16 = 1 << (INT_BITS + PERIOD_BITS);
/// `PPMD_NUM_INDEXES`: the sizes of block the allocator keeps a free list
/// for -- one to four units, then 6 to 12 by two, 15 to 24 by three and 28
/// to 128 by four.
const INDEXES: usize = 4 + 4 + 4 + 26;
/// `PPMD7_MAX_ORDER`: the longest context a model may keep.
pub(crate) const PPMD7_MAX_ORDER: usize = 64;
/// 7-Zip's `PPMD7_MIN_MEM_SIZE`: the smallest memory a model takes, room
/// for its root context and the root's 256 states.
const MIN_MEMORY: u32 = 1 << 11;
/// 7-Zip's `PPMD7_MAX_MEM_SIZE`: the largest, which leaves room below 2^32
/// for the alignment and for the sentinel unit after the memory, so that
/// every offset into it fits in 32 bits.
const MAX_MEMORY: u32 = u32::MAX - 12 * 3;
/// `kTopValue`: a range coder emits the top byte of its interval's start
/// once the interval no longer straddles a multiple of 2^24.
const TOP: u32 = 1 << 24;
/// RAR's `Bottom`: the smallest range a renormalisation leaves; a smaller
/// one is cut back to end at the next multiple of it.
const BOTTOM: u32 = 0x8000;
/// `MAX_FREQ`: the frequency past which a context's frequencies are halved.
const MAX_FREQUENCY: u32 = 124;
/// `UNIT_SIZE`: the allocator's unit, the size of a context and of two
/// states.
const UNIT_SIZE: u32 = 12;
/// A state's size: its symbol, its frequency and its successor's offset.
const STATE_SIZE: u32 = 6;
/// `kInitBinEsc`: the escape estimates binary probabilities start from.
const INITIAL_BINARY_ESCAPES: [u16; 8] = [
    0x3CDD, 0x1F3F, 0x59BF, 0x48F3, 0x64A1, 0x5ABC, 0x6632, 0x6051,
];
/// `PPMD7_kExpEscape`: `InitEsc` after an escape from a binary context, by
/// the top four bits of the probability it left.
const ESCAPE_OF_PROBABILITY: [u8; 16] = [25, 14, 9, 7, 5, 5, 4, 4, 4, 3, 3, 3, 2, 2, 2, 2];

/// A free block's link to the next one of its free list, over its first
/// four bytes (`CPpmd_Void_Ref`).
const LINK: usize = 0;
/// `CPpmd7_Node::Stamp`: 0 marks a free block while `GlueFreeBlocks` runs.
/// It lies over a context's `NumStats` and over a state's symbol and
/// frequency, which are never both 0, so a block in use is never taken for
/// a free one.
const STAMP: usize = 0;
/// `CPpmd7_Node::NU`: a free block's units while `GlueFreeBlocks` runs.
const NODE_UNITS: usize = 2;
/// `CPpmd7_Node::Next`: the next free block of that list.
const NEXT: usize = 4;
/// `CPpmd7_Node::Prev`: the one before it.
const PREVIOUS: usize = 8;

/// `PPMD_GET_MEAN`: the share of a binary probability its update moves it
/// by. A probability stays within 0 to 16,352 -- [`raised`] never passes
/// that point, which it keeps, and [`lowered`] never goes below 0 -- so no
/// sum here comes near 2^16.
fn mean(probability: u16) -> u16 {
    (probability + (1 << (PERIOD_BITS - 2))) >> PERIOD_BITS
}

/// `PPMD_UPDATE_PROB_0`: a binary probability after its symbol came.
fn raised(probability: u16) -> u16 {
    probability + (1 << INT_BITS) - mean(probability)
}

/// `PPMD_UPDATE_PROB_1`: a binary probability after an escape.
fn lowered(probability: u16) -> u16 {
    probability - mean(probability)
}

/// The low 16 bits of `value`, which a C `UInt16` keeps of it.
fn low_half(value: u32) -> u16 {
    let [low, high, ..] = value.to_le_bytes();
    u16::from_le_bytes([low, high])
}

/// `Ppmd7Context_OneState`: where a binary context keeps its one state,
/// over its `SummFreq` and its `Stats`.
fn one_state(context: u32) -> u32 {
    context.saturating_add(2)
}

/// A state's six bytes: its symbol, the low byte of `frequency` (a C
/// `Byte` keeps no more), and its successor, little-endian.
fn state_bytes(symbol: u8, frequency: u32, successor: u32) -> [u8; 6] {
    let [frequency, ..] = frequency.to_le_bytes();
    let successor = successor.to_le_bytes();
    [
        symbol,
        frequency,
        successor[0],
        successor[1],
        successor[2],
        successor[3],
    ]
}

/// `Indx2Units` and `Units2Indx`, as `Ppmd7_Construct` builds them: the
/// units of a block of each size index, and the size index of the smallest
/// block of 1 to 128 units, at units - 1.
fn unit_tables() -> ([u8; INDEXES], [u8; 128]) {
    let mut units_of_index = [0; INDEXES];
    let mut index_of_units = [0; 128];
    let mut units = 0;
    for (index, slot) in (0u8..).zip(&mut units_of_index) {
        let step = if index < 12 { (index >> 2) + 1 } else { 4 };
        for _ in 0..step {
            // The steps add up to 128: 4 * 1 + 4 * 2 + 4 * 3 + 26 * 4.
            index_of_units[usize::from(units)] = index;
            units += 1;
        }
        *slot = units;
    }
    (units_of_index, index_of_units)
}

/// `NS2Indx`, as `Ppmd7_Construct` builds it: the row of escape estimates
/// for a count of states, at count - 1 -- 0 to 2 for the first three, then
/// each row for one more count than the row before.
fn see_rows() -> [u8; 256] {
    let mut table = [0; 256];
    let (mut row, mut left) = (3u8, 1u8);
    for (count, slot) in (0u8..=u8::MAX).zip(&mut table) {
        if count < 3 {
            *slot = count;
        } else {
            *slot = row;
            left -= 1;
            if left == 0 {
                row += 1;
                left = row - 2;
            }
        }
    }
    table
}

/// `CPpmd_See`: an adaptive estimate of the escape frequency of contexts
/// alike in their counts of states and in how their escapes went
/// (secondary escape estimation).
#[derive(Clone, Copy, Default)]
struct See {
    /// `Summ`: the estimate, scaled up by `shift` bits.
    sum: u16,
    /// `Shift`: the bits the estimate is scaled by, which grow to
    /// `PERIOD_BITS` as the estimate settles.
    shift: u8,
    /// `Count`: the uses left before the scale grows.
    count: u8,
}

impl See {
    /// `Ppmd_See_Update`: one more symbol coded under the estimate.
    fn update(&mut self) {
        if self.shift < PERIOD_BITS {
            self.count = self.count.wrapping_sub(1);
            if self.count == 0 {
                // A C `UInt16` drops the top bit alike.
                self.sum <<= 1;
                // The shift is below 7 here, so 3 << 6 = 192 at most.
                self.count = 3 << self.shift;
                self.shift += 1;
            }
        }
    }
}

/// Where the bytes a range decoder reads come from.
pub(crate) trait ByteIn {
    /// The next byte, or 0 past the end of the input (the caller notices
    /// the truncation).
    fn read_byte(&mut self) -> u8;
}

/// RAR's range decoder, `PpmdRAR_RangeDec` in libarchive: Dmitry
/// Subbotin's coder without carries, whose range is cut back to end at a
/// multiple of `BOTTOM` where it is too small and still straddles a byte.
#[derive(Default)]
pub(crate) struct RarRangeDecoder {
    /// `Range`: the width of the interval the code lies in.
    range: u32,
    /// `Code`: the stream's bits at the interval.
    code: u32,
    /// `Low`: where the interval begins.
    low: u32,
    /// `Bottom`: the smallest range a renormalisation leaves; 0 before the
    /// stream begins.
    bottom: u32,
    /// Set when the decoder met a state no sound stream leads to.
    broken: bool,
}

impl RarRangeDecoder {
    /// A decoder before its stream.
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// `PpmdRAR_RangeDec_Init`: begins a stream, reading its first four
    /// bytes; `false` where they are all 0xFF, which no stream begins with.
    pub(crate) fn init(&mut self, input: &mut dyn ByteIn) -> bool {
        self.low = 0;
        self.bottom = 0;
        self.range = u32::MAX;
        for _ in 0..4 {
            self.code = (self.code << 8) | u32::from(input.read_byte());
        }
        if self.code == u32::MAX {
            return false;
        }
        self.bottom = BOTTOM;
        self.broken = false;
        true
    }

    /// `Range_Normalize`: reads bytes until the interval straddles a
    /// multiple of 2^24 again and is at least `bottom` wide.
    fn normalise(&mut self, input: &mut dyn ByteIn) {
        // libarchive's loop never ends on a range of 0, which no shift
        // lifts. The model never takes a symbol of size 0, so no stream
        // leads to one; a decoder that meets one is broken.
        if self.range == 0 {
            self.broken = true;
            return;
        }
        // Any other range ends the loop within seven bytes. A range cut
        // back is not 0: a `low` that is a multiple of `BOTTOM`, plus a
        // range below it, straddles no multiple of 2^24, so the cut is not
        // made. A shift drops none of a range's bits but where the range
        // is 2^32 - 2^24 or more and still straddles nothing, which only a
        // carry from its low 24 bits allows, so those bits are not all 0.
        // Four shifts empty `low`; the range then straddles 2^24 once it
        // reaches it, which three more shifts lift any range of at least
        // 1 to.
        loop {
            if (self.low ^ self.low.wrapping_add(self.range)) >= TOP {
                if self.range >= self.bottom {
                    break;
                }
                self.range = self.low.wrapping_neg() & self.bottom.wrapping_sub(1);
            }
            self.code = (self.code << 8) | u32::from(input.read_byte());
            self.range <<= 8;
            self.low <<= 8;
        }
    }
}

/// What the model asks of a range decoder (libarchive's
/// `IPpmd7_RangeDec`): RAR's ([`RarRangeDecoder`]) and 7z's
/// ([`SevenZipRangeDecoder`]), which differ in how they take a symbol out
/// of their range.
pub(crate) trait RangeDecoding {
    /// `Range_GetThreshold`: the range is divided into `total` parts, and
    /// the code's place counted in them.
    fn threshold(&mut self, total: u32) -> u32;

    /// `Range_Decode`: the interval moves up by `start` parts and keeps
    /// `size` of them.
    fn decode(&mut self, start: u32, size: u32, input: &mut dyn ByteIn);

    /// `Range_DecodeBit`: a symbol of two, the first `zero` parts of
    /// `BIN_SCALE` wide.
    fn decode_bit(&mut self, zero: u32, input: &mut dyn ByteIn) -> u32;

    /// Whether the decoder met a state no sound stream leads to.
    fn is_broken(&self) -> bool;
}

impl RangeDecoding for RarRangeDecoder {
    /// `Range_GetThreshold`: the range is divided into `total` parts, and
    /// the code's distance from `low` counted in them.
    fn threshold(&mut self, total: u32) -> u32 {
        // libarchive divides by `Range / total` unchecked: a total above the
        // range, which no sound stream reaches, would divide by zero.
        match self.range.checked_div(total) {
            Some(unit) if unit != 0 => {
                self.range = unit;
                self.code.wrapping_sub(self.low) / unit
            }
            _ => {
                self.broken = true;
                self.range = 1;
                0
            }
        }
    }

    /// `Range_Decode_RAR`: the interval moves up by `start` parts and keeps
    /// `size` of them. libarchive computes in 32 bits, wrapping.
    fn decode(&mut self, start: u32, size: u32, input: &mut dyn ByteIn) {
        self.low = self.low.wrapping_add(start.wrapping_mul(self.range));
        self.range = self.range.wrapping_mul(size);
        self.normalise(input);
    }

    /// `Range_DecodeBit_RAR`: a symbol of two, the first `zero` parts of
    /// `BIN_SCALE` wide.
    fn decode_bit(&mut self, zero: u32, input: &mut dyn ByteIn) -> u32 {
        let scale = u32::from(BIN_SCALE);
        if self.threshold(scale) < zero {
            self.decode(0, zero, input);
            0
        } else {
            self.decode(zero, scale.wrapping_sub(zero), input);
            1
        }
    }

    /// Whether the decoder met a state no sound stream leads to.
    fn is_broken(&self) -> bool {
        self.broken
    }
}

/// 7z's range decoder, `Ppmd7z_RangeDec` in 7-Zip's `Ppmd7Dec.c` (the
/// LZMA SDK 9.20, public domain) and libarchive's `Ppmd7z_RangeDec_*`:
/// the coder of LZMA's kind, whose code is kept relative to the interval's
/// start and whose range is renormalised by at most two bytes at a time.
#[derive(Default)]
pub(crate) struct SevenZipRangeDecoder {
    /// `Range`: the width of the interval the code lies in.
    range: u32,
    /// `Code`: the stream's bits, less the interval's start.
    code: u32,
    /// Set when the decoder met a state no sound stream leads to.
    broken: bool,
}

impl SevenZipRangeDecoder {
    /// A decoder before its stream.
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// `Ppmd7z_RangeDec_Init`: begins a stream, reading its first five
    /// bytes; `false` where the first is not 0 or the code is all ones,
    /// which no encoder writes.
    pub(crate) fn init(&mut self, input: &mut dyn ByteIn) -> bool {
        self.code = 0;
        self.range = u32::MAX;
        self.broken = false;
        if input.read_byte() != 0 {
            return false;
        }
        for _ in 0..4 {
            self.code = (self.code << 8) | u32::from(input.read_byte());
        }
        self.code != u32::MAX
    }

    /// `Range_Normalize`: one byte, or two, while the range is below 2^24.
    fn normalise(&mut self, input: &mut dyn ByteIn) {
        for _ in 0..2 {
            if self.range >= TOP {
                return;
            }
            self.code = (self.code << 8) | u32::from(input.read_byte());
            self.range <<= 8;
        }
    }
}

impl RangeDecoding for SevenZipRangeDecoder {
    /// `Range_GetThreshold`: `Code / (Range /= total)`; a total above the
    /// range, which no sound stream reaches, would divide by zero in 7-Zip
    /// and breaks the decoder here.
    fn threshold(&mut self, total: u32) -> u32 {
        match self.range.checked_div(total) {
            Some(unit) if unit != 0 => {
                self.range = unit;
                self.code / unit
            }
            _ => {
                self.broken = true;
                self.range = 1;
                0
            }
        }
    }

    /// `Range_Decode`: in 32 bits, wrapping, as 7-Zip computes.
    fn decode(&mut self, start: u32, size: u32, input: &mut dyn ByteIn) {
        self.code = self.code.wrapping_sub(start.wrapping_mul(self.range));
        self.range = self.range.wrapping_mul(size);
        self.normalise(input);
    }

    /// `Range_DecodeBit`: the first `zero` parts of `BIN_SCALE`, its bound
    /// `(Range / BIN_SCALE) * zero`.
    fn decode_bit(&mut self, zero: u32, input: &mut dyn ByteIn) -> u32 {
        let bound = (self.range / u32::from(BIN_SCALE)).wrapping_mul(zero);
        let symbol = if self.code < bound {
            self.range = bound;
            0
        } else {
            self.code = self.code.wrapping_sub(bound);
            self.range = self.range.wrapping_sub(bound);
            1
        };
        self.normalise(input);
        symbol
    }

    fn is_broken(&self) -> bool {
        self.broken
    }
}

/// A model of variant H: libarchive's `CPpmd7`.
///
/// The offsets of the allocator's own -- `text`, `units_start`,
/// `low_unit`, `high_unit` -- are set by the allocator alone and stay
/// within the memory, in multiples of a unit apart; the offsets the model
/// reads from its memory are held to nothing and checked at every access.
pub(crate) struct Ppmd7 {
    /// `Base`: the model's memory -- the text of the symbols seen, then the
    /// units of contexts, states and free blocks, then one unit for the
    /// sentinel node of `GlueFreeBlocks`.
    memory: Vec<u8>,
    /// `Size`: the bytes of memory asked for.
    size: u32,
    /// `AlignOffset`: where the text begins, 1 to 4 bytes in, as libarchive
    /// lays it out on 64-bit targets.
    align_offset: u32,
    /// `MinContext`: the context the next symbol is looked for in first.
    min_context: u32,
    /// `MaxContext`: the longest context of the last symbol.
    max_context: u32,
    /// `FoundState`: the state of the last symbol.
    found_state: u32,
    /// `OrderFall`: how many escapes the model is below its longest
    /// contexts; 0 where it stands at them.
    order_fall: u32,
    /// `InitEsc`: the escape frequency a binary context starts from when it
    /// gains its second state.
    init_esc: u32,
    /// `PrevSuccess`: 1 where the last symbol was the likeliest of its
    /// context.
    prev_success: u32,
    /// `MaxOrder`: the longest context the model keeps.
    max_order: u32,
    /// `HiBitsFlag`: 8 where the symbol before an escape was 0x40 or above.
    hi_bits_flag: u32,
    /// `RunLength`: a run of symbols that were the likeliest of binary
    /// contexts, counted up from a negative start; C's signed sum, which
    /// wraps.
    run_length: i32,
    /// `InitRL`: where a run starts again.
    initial_run_length: i32,
    /// `GlueCount`: the allocations from the units' start left before the
    /// free blocks are glued again.
    glue_count: u32,
    /// `LoUnit`: the start of the units not handed out yet.
    low_unit: u32,
    /// `HiUnit`: their end, from which contexts are taken going down.
    high_unit: u32,
    /// `Text`: where the next symbol of the text goes.
    text: u32,
    /// `UnitsStart`: where the units begin, after the text.
    units_start: u32,
    /// `Indx2Units`: the units of a block of each size index.
    units_of_index: [u8; INDEXES],
    /// `Units2Indx`: the size index of the smallest block of 1 to 128
    /// units, at units - 1.
    index_of_units: [u8; 128],
    /// `FreeList`: the first free block of each size index, 0 for none.
    free_lists: [u32; INDEXES],
    /// `NS2Indx`: the row of escape estimates for a count of states, at
    /// count - 1.
    see_rows: [u8; 256],
    /// `NS2BSIndx`: the column offset of binary probabilities for the count
    /// of states of a binary context's suffix, at count - 1.
    binary_columns: [u8; 256],
    /// `HB2Flag`: 8 for a symbol of 0x40 and above, 0 below.
    high_bit_flags: [u8; 256],
    /// `DummySee`: the estimate of the contexts that hold every symbol,
    /// which never adapts.
    dummy_see: See,
    /// `See`: the escape estimates, by row and column.
    see: [[See; 16]; 25],
    /// `BinSumm`: the probabilities of binary contexts' symbols, by their
    /// frequency and by column.
    binary: Box<[[u16; 64]; 128]>,
    /// Set when the model met a state no sound stream leads to.
    broken: Cell<bool>,
}

impl Ppmd7 {
    /// `Ppmd7_Construct` and `Ppmd7_Alloc`: a model of `size` bytes of
    /// memory, to be started by [`Self::init`]; `None` for a size outside
    /// 7-Zip's bounds, 2 KiB to 4 GiB less 36 bytes. The caller has held the
    /// size to its memory limit. The memory is taken zeroed, so that its
    /// pages are touched only as the model grows; the model never reads a
    /// byte it has not written, so a model kept and started again by
    /// [`Self::init`] serves as a new one of its size, as libarchive's
    /// `Ppmd7_Alloc` keeps its memory where the size stays.
    pub(crate) fn new(size: u32) -> Option<Self> {
        if !(MIN_MEMORY..=MAX_MEMORY).contains(&size) {
            return None;
        }
        let align_offset = 4 - (size & 3);
        // At most MAX_MEMORY + 4 + UNIT_SIZE, below 2^32.
        let length = align_offset + size + UNIT_SIZE;
        let (units_of_index, index_of_units) = unit_tables();
        Some(Self {
            memory: vec![0; length as usize],
            size,
            align_offset,
            min_context: 0,
            max_context: 0,
            found_state: 0,
            order_fall: 0,
            init_esc: 0,
            prev_success: 0,
            max_order: 0,
            hi_bits_flag: 0,
            run_length: 0,
            initial_run_length: 0,
            glue_count: 0,
            low_unit: 0,
            high_unit: 0,
            text: 0,
            units_start: 0,
            units_of_index,
            index_of_units,
            free_lists: [0; INDEXES],
            see_rows: see_rows(),
            binary_columns: std::array::from_fn(|count| match count {
                0 => 0,
                1 => 2,
                2..=10 => 4,
                _ => 6,
            }),
            high_bit_flags: std::array::from_fn(|symbol| if symbol < 0x40 { 0 } else { 8 }),
            dummy_see: See::default(),
            see: [[See::default(); 16]; 25],
            binary: Box::new([[0; 64]; 128]),
            broken: Cell::new(false),
        })
    }

    /// The bytes of memory the model was made with.
    pub(crate) fn size(&self) -> u32 {
        self.size
    }

    /// `InitEsc`, the escape frequency a binary context starts from when it
    /// gains its second state.
    pub(crate) fn init_esc(&self) -> u32 {
        self.init_esc
    }

    /// Sets `InitEsc`, as RAR's block flags may.
    pub(crate) fn set_init_esc(&mut self, escape: u32) {
        self.init_esc = escape;
    }

    /// `Ppmd7_Init`: starts the model afresh with contexts of up to
    /// `max_order` symbols, 2 to [`PPMD7_MAX_ORDER`] as the formats allow (a
    /// longer one breaks the model once its contexts grow past the bound).
    /// `InitEsc` stays, as libarchive's does.
    pub(crate) fn init(&mut self, max_order: u32) {
        self.max_order = max_order;
        self.broken.set(false);
        self.restart_model();
        self.dummy_see = See {
            sum: 0,
            shift: PERIOD_BITS,
            count: 64,
        };
    }

    /// `Ppmd7_DecodeSymbol` with RAR's range decoder or 7z's: the next
    /// byte, -1 at the end of the model's data, -2 for data no encoder
    /// writes.
    pub(crate) fn decode_symbol(
        &mut self,
        rc: &mut impl RangeDecoding,
        input: &mut dyn ByteIn,
    ) -> i32 {
        let symbol = self.decode_with(rc, input);
        if self.broken.get() || rc.is_broken() {
            -2
        } else {
            symbol
        }
    }

    // ---- checked access to the memory ----

    /// Marks the model broken, answering `value` in place of what a sound
    /// model would hold.
    fn failed<T>(&self, value: T) -> T {
        self.broken.set(true);
        value
    }

    /// `condition`, which a sound model always meets; the model is marked
    /// broken where it does not.
    fn sound(&self, condition: bool) -> bool {
        self.broken.set(self.broken.get() || !condition);
        condition
    }

    /// The `N` bytes `field` bytes into the unit or state at `at`; zeros,
    /// and the model broken, where they lie outside the memory.
    fn bytes<const N: usize>(&self, at: u32, field: usize) -> [u8; N] {
        let start = (at as usize).saturating_add(field);
        self.memory
            .get(start..start.saturating_add(N))
            .and_then(|bytes| <[u8; N]>::try_from(bytes).ok())
            .unwrap_or_else(|| self.failed([0; N]))
    }

    /// Writes `value` `field` bytes into the unit or state at `at`; nothing,
    /// and the model broken, where it lies outside the memory.
    fn put<const N: usize>(&mut self, at: u32, field: usize, value: [u8; N]) {
        let start = (at as usize).saturating_add(field);
        let end = start.saturating_add(N);
        self.memory.get_mut(start..end).map_or_else(
            || self.broken.set(true),
            |bytes| bytes.copy_from_slice(&value),
        );
    }

    /// The 16-bit field `field` bytes into `at`.
    fn half(&self, at: u32, field: usize) -> u32 {
        u32::from(u16::from_le_bytes(self.bytes(at, field)))
    }

    /// Sets the 16-bit field `field` bytes into `at` to the low 16 bits of
    /// `value`, as a C `UInt16` keeps them.
    fn set_half(&mut self, at: u32, field: usize, value: u32) {
        self.put(at, field, low_half(value).to_le_bytes());
    }

    /// The 32-bit field `field` bytes into `at`.
    fn word(&self, at: u32, field: usize) -> u32 {
        u32::from_le_bytes(self.bytes(at, field))
    }

    /// Sets the 32-bit field `field` bytes into `at`.
    fn set_word(&mut self, at: u32, field: usize, value: u32) {
        self.put(at, field, value.to_le_bytes());
    }

    // ---- states (`CPpmd_State`) and contexts (`CPpmd7_Context`) ----

    /// A state's `Symbol`.
    fn symbol(&self, state: u32) -> u8 {
        let [symbol] = self.bytes(state, 0);
        symbol
    }

    /// A state's `Freq`.
    fn frequency(&self, state: u32) -> u32 {
        let [frequency] = self.bytes(state, 1);
        u32::from(frequency)
    }

    /// Sets a state's `Freq` to the low byte of `frequency`, as a C `Byte`
    /// keeps it.
    fn set_frequency(&mut self, state: u32, frequency: u32) {
        let [low, ..] = frequency.to_le_bytes();
        self.put(state, 1, [low]);
    }

    /// A state's `SuccessorLow` and `SuccessorHigh`: the context after its
    /// symbol, or the text after it while there is none.
    fn successor(&self, state: u32) -> u32 {
        self.word(state, 2)
    }

    /// Sets a state's successor (`SetSuccessor`).
    fn set_successor(&mut self, state: u32, successor: u32) {
        self.set_word(state, 2, successor);
    }

    /// The six bytes of the state at `at`.
    fn state(&self, at: u32) -> [u8; 6] {
        self.bytes(at, 0)
    }

    /// Writes the six bytes of the state at `at`.
    fn set_state(&mut self, at: u32, state: [u8; 6]) {
        self.put(at, 0, state);
    }

    /// `SwapStates`: the states at `first` and `second` change places.
    fn swap_states(&mut self, first: u32, second: u32) {
        let (one, other) = (self.state(first), self.state(second));
        self.set_state(first, other);
        self.set_state(second, one);
    }

    /// A context's `NumStats`: its count of states.
    fn num_stats(&self, context: u32) -> u32 {
        self.half(context, 0)
    }

    /// Sets a context's count of states.
    fn set_num_stats(&mut self, context: u32, count: u32) {
        self.set_half(context, 0, count);
    }

    /// A context's `SummFreq`: its states' frequencies and its escape's.
    fn summ_freq(&self, context: u32) -> u32 {
        self.half(context, 2)
    }

    /// Sets a context's `SummFreq`.
    fn set_summ_freq(&mut self, context: u32, summ: u32) {
        self.set_half(context, 2, summ);
    }

    /// A context's `Stats`: where its states lie.
    fn stats(&self, context: u32) -> u32 {
        self.word(context, 4)
    }

    /// Sets a context's `Stats`.
    fn set_stats(&mut self, context: u32, stats: u32) {
        self.set_word(context, 4, stats);
    }

    /// A context's `Suffix`: the context one symbol shorter, 0 for the
    /// root's.
    fn suffix(&self, context: u32) -> u32 {
        self.word(context, 8)
    }

    /// Sets a context's `Suffix`.
    fn set_suffix(&mut self, context: u32, suffix: u32) {
        self.set_word(context, 8, suffix);
    }

    /// The state of `symbol` among a context's states, as C's
    /// `for (s = STATS(c); s->Symbol != symbol; s++);` finds it. A sound
    /// model has it there: a symbol of a context is a symbol of its
    /// suffix, and only the longest contexts, which are no one's suffix,
    /// drop states.
    fn find_state(&self, context: u32, symbol: u8) -> u32 {
        let first = self.stats(context);
        // A sound context has at most 256 states.
        (0..self.num_stats(context).min(256))
            .map(|index| first.saturating_add(index * STATE_SIZE))
            .find(|&state| self.symbol(state) == symbol)
            .unwrap_or_else(|| self.failed(first))
    }

    // ---- the allocator ----

    /// `I2U`: the units of a block of size index `index`.
    fn units_of(&self, index: usize) -> u32 {
        self.units_of_index
            .get(index)
            .map_or_else(|| self.failed(1), |&units| u32::from(units))
    }

    /// `U2I`: the size index of the smallest block of `units` units or
    /// more.
    fn index_of(&self, units: u32) -> usize {
        (units as usize)
            .checked_sub(1)
            .and_then(|slot| self.index_of_units.get(slot))
            .map_or_else(|| self.failed(0), |&index| usize::from(index))
    }

    /// `FreeList[index]`: the first free block of size index `index`, 0
    /// for none.
    fn free_list(&self, index: usize) -> u32 {
        self.free_lists
            .get(index)
            .copied()
            .unwrap_or_else(|| self.failed(0))
    }

    /// `InsertNode`: puts the block at `node` first on the free list of
    /// size index `index`.
    fn insert_node(&mut self, node: u32, index: usize) {
        let first = self.free_list(index);
        self.set_word(node, LINK, first);
        if let Some(slot) = self.free_lists.get_mut(index) {
            *slot = node;
        }
    }

    /// `RemoveNode`: takes the first block off the free list of size index
    /// `index`.
    fn remove_node(&mut self, index: usize) -> u32 {
        let node = self.free_list(index);
        let next = self.word(node, LINK);
        if let Some(slot) = self.free_lists.get_mut(index) {
            *slot = next;
        }
        node
    }

    /// `SplitBlock`: the units of the block at `block`, of size index `old`,
    /// beyond the first block of size index `new` go back to the free
    /// lists.
    fn split_block(&mut self, block: u32, old: usize, new: usize) {
        let units = self.units_of(old).wrapping_sub(self.units_of(new));
        let rest = block.saturating_add(self.units_of(new) * UNIT_SIZE);
        self.free_units(rest, units);
    }

    /// `units` free units at `block` onto the free lists: as one block where
    /// a size index has that many units, and otherwise as the largest block
    /// below them and the rest, which the gaps between the sizes keep at
    /// four units or fewer (the end of `SplitBlock` and of
    /// `GlueFreeBlocks`).
    fn free_units(&mut self, block: u32, units: u32) {
        let mut index = self.index_of(units);
        if self.units_of(index) != units {
            index = index.wrapping_sub(1);
            let head = self.units_of(index);
            let rest = units.wrapping_sub(head).wrapping_sub(1) as usize;
            self.insert_node(block.saturating_add(head * UNIT_SIZE), rest);
        }
        self.insert_node(block, index);
    }

    /// The most nodes a list of free blocks may hold: one per unit of the
    /// memory. A list longer than that has looped, which no sound model's
    /// does.
    fn node_budget(&self) -> usize {
        self.memory.len() / UNIT_SIZE as usize
    }

    /// `GlueFreeBlocks`: neighbouring free blocks become one, and the free
    /// lists are filled again from them.
    fn glue_free_blocks(&mut self) {
        // The sentinel node in the unit after the memory, which stays
        // stamped as in use.
        let head = self.align_offset + self.size;
        self.glue_count = 255;
        let last = self.link_free_blocks(head);
        self.set_half(head, STAMP, 1);
        self.set_word(head, NEXT, last);
        self.set_word(last, PREVIOUS, head);
        if self.low_unit != self.high_unit {
            self.set_half(self.low_unit, STAMP, 1);
        }
        self.glue_neighbours(head);
        self.refill_free_lists(head);
    }

    /// The first part of `GlueFreeBlocks`: every free block onto one list,
    /// linked both ways from `head`, stamped free with its units; the last
    /// one linked.
    fn link_free_blocks(&mut self, head: u32) -> u32 {
        let mut last = head;
        let mut budget = self.node_budget();
        for index in 0..INDEXES {
            let units = self.units_of(index);
            let mut next = self.free_lists.get_mut(index).map_or(0, std::mem::take);
            while next != 0 && self.sound(budget > 0) {
                budget -= 1;
                let node = next;
                self.set_word(node, NEXT, last);
                self.set_word(last, PREVIOUS, node);
                last = node;
                next = self.word(node, LINK);
                self.set_half(node, STAMP, 0);
                self.set_half(node, NODE_UNITS, units);
            }
        }
        last
    }

    /// The second part: each free block takes in the free blocks right
    /// after it, while its units stay below 2^16.
    fn glue_neighbours(&mut self, head: u32) {
        let mut budget = self.node_budget();
        let mut node = self.word(head, NEXT);
        while node != head && self.sound(budget > 0) {
            budget -= 1;
            let mut units = self.half(node, NODE_UNITS);
            // Each turn takes in a block of at least one unit; a block of
            // none, which no sound model has, ends it.
            loop {
                let neighbour = node.saturating_add(units.wrapping_mul(UNIT_SIZE));
                let neighbour_units = self.half(neighbour, NODE_UNITS);
                units += neighbour_units;
                if self.half(neighbour, STAMP) != 0
                    || units >= 0x1_0000
                    || !self.sound(neighbour_units != 0)
                {
                    break;
                }
                let previous = self.word(neighbour, PREVIOUS);
                let next = self.word(neighbour, NEXT);
                self.set_word(previous, NEXT, next);
                self.set_word(next, PREVIOUS, previous);
                self.set_half(node, NODE_UNITS, units);
            }
            node = self.word(node, NEXT);
        }
    }

    /// The third part: every glued block back onto the free list of its
    /// size, in blocks of 128 units first where it is larger.
    fn refill_free_lists(&mut self, head: u32) {
        let mut budget = self.node_budget();
        let mut node = self.word(head, NEXT);
        while node != head && self.sound(budget > 0) {
            budget -= 1;
            let next = self.word(node, NEXT);
            let mut block = node;
            let mut units = self.half(node, NODE_UNITS);
            while units > 128 {
                self.insert_node(block, INDEXES - 1);
                units -= 128;
                block = block.saturating_add(128 * UNIT_SIZE);
            }
            self.free_units(block, units);
            node = next;
        }
    }

    /// `AllocUnitsRare`: a block of size index `index` where its free list
    /// is empty -- from the free lists once glued, by splitting the
    /// smallest larger free block, or from below the units' start; 0 where
    /// the memory has none.
    fn alloc_units_rare(&mut self, index: usize) -> u32 {
        if self.glue_count == 0 {
            self.glue_free_blocks();
            if self.free_list(index) != 0 {
                return self.remove_node(index);
            }
        }
        if let Some(larger) = (index + 1..INDEXES).find(|&larger| self.free_list(larger) != 0) {
            let block = self.remove_node(larger);
            self.split_block(block, larger, index);
            return block;
        }
        let bytes = self.units_of(index) * UNIT_SIZE;
        self.glue_count = self.glue_count.wrapping_sub(1);
        // The text never reaches the units' start: a symbol written there
        // restarts the model.
        if self.units_start.wrapping_sub(self.text) > bytes {
            self.units_start = self.units_start.wrapping_sub(bytes);
            self.units_start
        } else {
            0
        }
    }

    /// `AllocUnits`: a block of size index `index`, first from its free
    /// list, then from the units not handed out yet; 0 where the memory has
    /// none.
    fn alloc_units(&mut self, index: usize) -> u32 {
        if self.free_list(index) != 0 {
            return self.remove_node(index);
        }
        let bytes = self.units_of(index) * UNIT_SIZE;
        if bytes <= self.high_unit - self.low_unit {
            let block = self.low_unit;
            self.low_unit += bytes;
            return block;
        }
        self.alloc_units_rare(index)
    }

    /// `AllocContext`, which libarchive writes out where it is used: a unit
    /// for a context, from the top of the units not handed out yet first;
    /// 0 where the memory has none.
    fn alloc_context(&mut self) -> u32 {
        if self.high_unit != self.low_unit {
            self.high_unit -= UNIT_SIZE;
            self.high_unit
        } else if self.free_list(0) != 0 {
            self.remove_node(0)
        } else {
            self.alloc_units_rare(0)
        }
    }

    /// `ShrinkUnits`: the block at `block` of `old_units` units holding no
    /// more than `new_units` now: kept, moved to a free block of the
    /// smaller size, or split.
    fn shrink_units(&mut self, block: u32, old_units: u32, new_units: u32) -> u32 {
        let old = self.index_of(old_units);
        let new = self.index_of(new_units);
        if old == new {
            return block;
        }
        if self.free_list(new) != 0 {
            let moved = self.remove_node(new);
            self.copy_units(moved, block, new_units);
            self.insert_node(block, old);
            return moved;
        }
        self.split_block(block, old, new);
        block
    }

    /// `MyMem12Cpy`: copies `units` units from `from` to `to`, which are two
    /// blocks apart.
    fn copy_units(&mut self, to: u32, from: u32, units: u32) {
        let length = units as usize * UNIT_SIZE as usize;
        let source = from as usize..(from as usize).saturating_add(length);
        let fits = source.end <= self.memory.len()
            && (to as usize).saturating_add(length) <= self.memory.len();
        if self.sound(fits) {
            self.memory.copy_within(source, to as usize);
        }
    }

    // ---- the model ----

    /// `RestartModel`: the memory emptied, the root context holding all 256
    /// symbols at frequency 1, the binary probabilities and the escape
    /// estimates at their starts.
    fn restart_model(&mut self) {
        self.free_lists = [0; INDEXES];
        self.text = self.align_offset;
        self.high_unit = self.text + self.size;
        self.low_unit = self.high_unit - self.size / 8 / UNIT_SIZE * 7 * UNIT_SIZE;
        self.units_start = self.low_unit;
        self.glue_count = 0;

        self.order_fall = self.max_order;
        self.initial_run_length = -i32::try_from(self.max_order.min(12)).unwrap_or(12) - 1;
        self.run_length = self.initial_run_length;
        self.prev_success = 0;

        self.high_unit -= UNIT_SIZE;
        let root = self.high_unit;
        self.min_context = root;
        self.max_context = root;
        self.set_suffix(root, 0);
        self.set_num_stats(root, 256);
        self.set_summ_freq(root, 256 + 1);
        self.found_state = self.low_unit;
        self.set_stats(root, self.found_state);
        self.low_unit += 256 / 2 * UNIT_SIZE;
        for symbol in 0..=u8::MAX {
            let state = self.found_state + u32::from(symbol) * STATE_SIZE;
            self.set_state(state, state_bytes(symbol, 1, 0));
        }

        for (row, probabilities) in (0u16..).zip(self.binary.iter_mut()) {
            for (column, probability) in probabilities.iter_mut().enumerate() {
                *probability = BIN_SCALE - INITIAL_BINARY_ESCAPES[column % 8] / (row + 2);
            }
        }
        for (row, contexts) in (0u16..).zip(&mut self.see) {
            for estimate in contexts {
                *estimate = See {
                    sum: (5 * row + 10) << (PERIOD_BITS - 4),
                    shift: PERIOD_BITS - 4,
                    count: 4,
                };
            }
        }
    }

    /// `CreateSuccessors`: the contexts one symbol longer than the found
    /// state's contexts, up from the shortest whose state has a context
    /// after it; their one state is the symbol the text had next. `skip`
    /// leaves the found state's own context out. 0 where the memory has no
    /// room for them.
    fn create_successors(&mut self, skip: bool) -> u32 {
        let found = self.found_state;
        let up_branch = self.successor(found);
        let symbol = self.symbol(found);
        // `ps`: one slot more than a sound model fills, so that a longer
        // chain of suffixes is noticed before it overflows.
        let mut pending = [0u32; PPMD7_MAX_ORDER + 1];
        let mut count = 0;
        if !skip {
            pending[0] = found;
            count = 1;
        }
        let mut context = self.min_context;
        // Each turn records a state or ends.
        while self.suffix(context) != 0 && self.sound(count < pending.len()) {
            context = self.suffix(context);
            let state = if self.num_stats(context) == 1 {
                one_state(context)
            } else {
                self.find_state(context, symbol)
            };
            let successor = self.successor(state);
            if successor != up_branch {
                context = successor;
                if count == 0 {
                    return context;
                }
                break;
            }
            // `count` is below the slots by the loop's condition.
            pending[count] = state;
            count += 1;
        }

        let up_symbol = self.symbol(up_branch);
        let up_frequency = if self.num_stats(context) == 1 {
            self.frequency(one_state(context))
        } else {
            self.inherited_frequency(context, up_symbol)
        };
        let up_state = state_bytes(up_symbol, up_frequency, up_branch.wrapping_add(1));
        for &state in pending.get(..count).unwrap_or_default().iter().rev() {
            let child = self.alloc_context();
            if child == 0 {
                return 0;
            }
            self.set_num_stats(child, 1);
            self.set_state(one_state(child), up_state);
            self.set_suffix(child, context);
            self.set_successor(state, child);
            context = child;
        }
        context
    }

    /// The frequency a new binary context's state starts from, after the
    /// state of `symbol` in `context` (`upState.Freq` in
    /// `CreateSuccessors`): its share of the context, compared with the
    /// rest's. C's unsigned arithmetic, wrapping.
    fn inherited_frequency(&self, context: u32, symbol: u8) -> u32 {
        let state = self.find_state(context, symbol);
        let frequency = self.frequency(state).wrapping_sub(1);
        let rest = self
            .summ_freq(context)
            .wrapping_sub(self.num_stats(context))
            .wrapping_sub(frequency);
        let gain = if frequency.wrapping_mul(2) <= rest {
            u32::from(frequency.wrapping_mul(5) > rest)
        } else {
            // A rest of 0 here, which C would divide by, no sound model has.
            frequency
                .wrapping_mul(2)
                .wrapping_add(rest.wrapping_mul(3))
                .wrapping_sub(1)
                .checked_div(rest.wrapping_mul(2))
                .unwrap_or_else(|| self.failed(0))
        };
        gain.wrapping_add(1)
    }

    /// `UpdateModel`: the found symbol recorded in the text and in every
    /// context from the longest down to the one it was found in, and the
    /// contexts after it made; the model restarts where the memory is full.
    fn update_model(&mut self) {
        let found = self.found_state;
        let symbol = self.symbol(found);
        let mut found_successor = self.successor(found);
        if self.frequency(found) < MAX_FREQUENCY / 4 && self.suffix(self.min_context) != 0 {
            self.reinforce_suffix(symbol);
        }
        if self.order_fall == 0 {
            let context = self.create_successors(true);
            self.min_context = context;
            self.max_context = context;
            if context == 0 {
                self.restart_model();
                return;
            }
            self.set_successor(self.found_state, context);
            return;
        }
        self.put(self.text, 0, [symbol]);
        self.text += 1;
        let mut successor = self.text;
        if self.text >= self.units_start {
            self.restart_model();
            return;
        }
        if found_successor == 0 {
            self.set_successor(self.found_state, successor);
            found_successor = self.min_context;
        } else {
            if found_successor <= successor {
                let context = self.create_successors(false);
                if context == 0 {
                    self.restart_model();
                    return;
                }
                found_successor = context;
            }
            self.order_fall -= 1;
            if self.order_fall == 0 {
                successor = found_successor;
                self.text -= u32::from(self.max_context != self.min_context);
            }
        }
        if self.add_symbol_to_contexts(successor) {
            self.max_context = found_successor;
            self.min_context = found_successor;
        } else {
            self.restart_model();
        }
    }

    /// The first step of `UpdateModel`: the found symbol's state in the
    /// suffix of the context it was found in gains frequency -- up to 32 in
    /// a binary context, two below `MAX_FREQ - 9` otherwise, ahead of the
    /// state before it where it reaches it.
    fn reinforce_suffix(&mut self, symbol: u8) {
        let context = self.suffix(self.min_context);
        if self.num_stats(context) == 1 {
            let state = one_state(context);
            if self.frequency(state) < 32 {
                self.set_frequency(state, self.frequency(state) + 1);
            }
            return;
        }
        let first = self.stats(context);
        let mut state = self.find_state(context, symbol);
        let before = state.wrapping_sub(STATE_SIZE);
        if state != first && self.frequency(state) >= self.frequency(before) {
            self.swap_states(state, before);
            state = before;
        }
        if self.frequency(state) < MAX_FREQUENCY - 9 {
            self.set_frequency(state, self.frequency(state) + 2);
            self.set_summ_freq(context, self.summ_freq(context) + 2);
        }
    }

    /// The loop of `UpdateModel`: every context from the longest down to
    /// the one the symbol was found in gains a state for it, its successor
    /// `successor`. `false` where the memory has no room.
    fn add_symbol_to_contexts(&mut self, successor: u32) -> bool {
        let found_context = self.min_context;
        let symbol = self.symbol(self.found_state);
        let found_frequency = self.frequency(self.found_state);
        let found_count = self.num_stats(found_context);
        // `s0`: the frequencies of the found context's other states and its
        // escape; C's unsigned arithmetic, wrapping.
        let others = self
            .summ_freq(found_context)
            .wrapping_sub(found_count)
            .wrapping_sub(found_frequency.wrapping_sub(1));
        let mut context = self.max_context;
        let mut steps = 0;
        // The contexts are a chain of suffixes, of one symbol fewer each: a
        // sound model's is at most PPMD7_MAX_ORDER long.
        while context != found_context && self.sound(steps <= PPMD7_MAX_ORDER) {
            steps += 1;
            let count = self.num_stats(context);
            let room = if count == 1 {
                self.spread_binary(context, found_count)
            } else {
                self.grow_stats(context, count, found_count)
            };
            if !room {
                return false;
            }
            let frequency = self.new_state_frequency(context, found_frequency, others);
            let state = self.stats(context).saturating_add(count * STATE_SIZE);
            self.set_state(state, state_bytes(symbol, frequency, successor));
            self.set_num_stats(context, count + 1);
            context = self.suffix(context);
        }
        true
    }

    /// A binary context's one state moved to a block of its own, ahead of
    /// the state to come: its frequency doubled up to `MAX_FREQ - 4`, the
    /// context's summed frequency started from it and `InitEsc`. `false`
    /// where the memory has no room.
    fn spread_binary(&mut self, context: u32, found_count: u32) -> bool {
        let block = self.alloc_units(0);
        if block == 0 {
            return false;
        }
        let state = self.state(one_state(context));
        self.set_state(block, state);
        self.set_stats(context, block);
        let frequency = self.frequency(block);
        let frequency = if frequency < MAX_FREQUENCY / 4 - 1 {
            frequency << 1
        } else {
            MAX_FREQUENCY - 4
        };
        self.set_frequency(block, frequency);
        let summ = self
            .frequency(block)
            .wrapping_add(self.init_esc)
            .wrapping_add(u32::from(found_count > 3));
        self.set_summ_freq(context, summ);
        true
    }

    /// Room in a context of `count` states for one more: an even count fills
    /// its block, which moves to one a unit larger where the size index
    /// changes; the summed frequency gains a little where the context has
    /// few states beside the found one's `found_count`. `false` where the
    /// memory has no room.
    fn grow_stats(&mut self, context: u32, count: u32, found_count: u32) -> bool {
        if count & 1 == 0 {
            let units = count >> 1;
            let index = self.index_of(units);
            if index != self.index_of(units + 1) {
                let block = self.alloc_units(index + 1);
                if block == 0 {
                    return false;
                }
                let first = self.stats(context);
                self.copy_units(block, first, units);
                self.insert_node(first, index);
                self.set_stats(context, block);
            }
        }
        let summ = self.summ_freq(context);
        let gain = u32::from(2 * count < found_count)
            + 2 * u32::from(4 * count <= found_count && summ <= 8 * count);
        self.set_summ_freq(context, summ + gain);
        true
    }

    /// The frequency of the found symbol's new state in `context`, from its
    /// frequency in the found context against the rest there, `others`;
    /// the context's escape gains with it.
    fn new_state_frequency(&mut self, context: u32, found_frequency: u32, others: u32) -> u32 {
        let summ = self.summ_freq(context);
        // At most 2 * 255 * (65,535 + 6), below 2^32.
        let weight = 2 * found_frequency * (summ + 6);
        let total = others.wrapping_add(summ);
        if weight < total.wrapping_mul(6) {
            self.set_summ_freq(context, summ + 3);
            1 + u32::from(weight > total) + u32::from(weight >= total.wrapping_mul(4))
        } else {
            let frequency = 4
                + u32::from(weight >= total.wrapping_mul(9))
                + u32::from(weight >= total.wrapping_mul(12))
                + u32::from(weight >= total.wrapping_mul(15));
            self.set_summ_freq(context, summ + frequency);
            frequency
        }
    }

    /// `Rescale`: the frequencies of the current context halved once its
    /// found state passes `MAX_FREQ`, the found state first and the others
    /// kept in falling order. At the longest contexts, where the halves
    /// round down, the states left at 0 are dropped, and a context left
    /// with one becomes binary.
    fn rescale(&mut self) {
        let context = self.min_context;
        let first = self.stats(context);
        let count = self.num_stats(context);
        let at = |index: u32| first.saturating_add(index * STATE_SIZE);
        // The found state is one of the 2 to 256 states of a sound model's
        // context.
        let offset = self.found_state.wrapping_sub(first);
        self.sound(
            (2..=256).contains(&count)
                && offset.is_multiple_of(STATE_SIZE)
                && offset / STATE_SIZE < count,
        );
        let count = count.min(256);
        let found = (offset / STATE_SIZE).min(count);
        let moved = self.state(at(found));
        for index in (1..=found).rev() {
            let before = self.state(at(index - 1));
            self.set_state(at(index), before);
        }
        self.set_state(first, moved);

        let adder = u32::from(self.order_fall != 0);
        let mut escape = self.summ_freq(context).wrapping_sub(self.frequency(first));
        // C adds 4 to the `Byte` and halves what it keeps.
        let halved = u32::midpoint((self.frequency(first) + 4) & 0xFF, adder);
        self.set_frequency(first, halved);
        let mut sum = halved;
        for index in 1..count {
            let state = at(index);
            let frequency = self.frequency(state);
            escape = escape.wrapping_sub(frequency);
            let halved = u32::midpoint(frequency, adder);
            self.set_frequency(state, halved);
            sum += halved;
            // The state sinks past those before it of a lower frequency.
            let moving = self.state(state);
            let mut slot = index;
            while slot > 0 && halved > self.frequency(at(slot - 1)) {
                let before = self.state(at(slot - 1));
                self.set_state(at(slot), before);
                slot -= 1;
            }
            self.set_state(at(slot), moving);
        }

        let mut kept = count;
        while kept > 1 && self.frequency(at(kept - 1)) == 0 {
            kept -= 1;
        }
        if kept < count {
            escape = escape.wrapping_add(count - kept);
            self.set_num_stats(context, kept);
            if kept == 1 {
                self.keep_one_state(first, count, escape);
                return;
            }
            let (old_units, new_units) = ((count + 1) >> 1, (kept + 1) >> 1);
            if old_units != new_units {
                let block = self.shrink_units(first, old_units, new_units);
                self.set_stats(context, block);
            }
        }
        self.set_summ_freq(context, sum.wrapping_add(escape).wrapping_sub(escape >> 1));
        self.found_state = self.stats(context);
    }

    /// The end of `Rescale` where one state is left of `count`: its
    /// frequency halved as often as the escape's halves stay above 1, its
    /// block freed, and the state the binary context's own.
    fn keep_one_state(&mut self, first: u32, count: u32, mut escape: u32) {
        let mut state = self.state(first);
        loop {
            state[1] -= state[1] >> 1;
            escape >>= 1;
            if escape <= 1 {
                break;
            }
        }
        let index = self.index_of((count + 1) >> 1);
        self.insert_node(first, index);
        self.found_state = one_state(self.min_context);
        self.set_state(self.found_state, state);
    }

    /// `Ppmd7_MakeEscFreq`: the escape frequency of the current context
    /// after `masked` of its states were masked, from the estimate of its
    /// row and column -- `None` for the dummy estimate of a context of all
    /// 256 symbols, whose escape is 1.
    fn escape_frequency(&mut self, masked: u32) -> (Option<(usize, usize)>, u32) {
        let context = self.min_context;
        let count = self.num_stats(context);
        if count == 256 {
            return (None, 1);
        }
        let unmasked = count.wrapping_sub(masked);
        let row = (unmasked as usize)
            .checked_sub(1)
            .and_then(|index| self.see_rows.get(index))
            .map_or_else(|| self.failed(0), |&row| usize::from(row));
        let column =
            usize::from(unmasked < self.num_stats(self.suffix(context)).wrapping_sub(count))
                + 2 * usize::from(self.summ_freq(context) < 11 * count)
                + 4 * usize::from(masked > unmasked)
                + self.hi_bits_flag as usize;
        // The row is a value of `see_rows`, at most 24, and the column at
        // most 1 + 2 + 4 + 8.
        let estimate = &mut self.see[row][column];
        let share = estimate.sum >> estimate.shift;
        estimate.sum -= share;
        (
            Some((row, column)),
            u32::from(share) + u32::from(share == 0),
        )
    }

    /// The escape estimate `escape_frequency` chose.
    fn see_mut(&mut self, estimate: Option<(usize, usize)>) -> &mut See {
        match estimate {
            Some((row, column)) => &mut self.see[row][column],
            None => &mut self.dummy_see,
        }
    }

    /// `NextContext`: the found state's successor becomes the current
    /// context where the model stands at its longest contexts and the
    /// successor is a context already, and the model is updated otherwise.
    fn next_context(&mut self) {
        let context = self.successor(self.found_state);
        if self.order_fall == 0 && context > self.text {
            self.min_context = context;
            self.max_context = context;
        } else {
            self.update_model();
        }
    }

    /// `Ppmd7_Update1`: a symbol found after the first state of its context
    /// gains frequency, and moves ahead of the state before it where it
    /// passes it.
    fn update1(&mut self) {
        let state = self.found_state;
        let context = self.min_context;
        self.set_frequency(state, self.frequency(state) + 4);
        self.set_summ_freq(context, self.summ_freq(context) + 4);
        let before = state.wrapping_sub(STATE_SIZE);
        if self.frequency(state) > self.frequency(before) {
            self.swap_states(state, before);
            self.found_state = before;
            if self.frequency(before) > MAX_FREQUENCY {
                self.rescale();
            }
        }
        self.next_context();
    }

    /// `Ppmd7_Update1_0`: a symbol found as the first state of its context.
    fn update1_0(&mut self) {
        let state = self.found_state;
        let context = self.min_context;
        self.prev_success = u32::from(2 * self.frequency(state) > self.summ_freq(context));
        self.run_length = self.run_length.wrapping_add_unsigned(self.prev_success);
        self.set_summ_freq(context, self.summ_freq(context) + 4);
        self.set_frequency(state, self.frequency(state) + 4);
        if self.frequency(state) > MAX_FREQUENCY {
            self.rescale();
        }
        self.next_context();
    }

    /// `Ppmd7_UpdateBin`: a binary context's symbol came. The run grows by
    /// one, wrapping as C's signed sum does on the machines libarchive runs
    /// on: some 2^31 symbols of one long run reach it.
    fn update_bin(&mut self) {
        let state = self.found_state;
        let frequency = self.frequency(state);
        self.set_frequency(state, frequency + u32::from(frequency < 128));
        self.prev_success = 1;
        self.run_length = self.run_length.wrapping_add(1);
        self.next_context();
    }

    /// `Ppmd7_Update2`: a symbol found after an escape.
    fn update2(&mut self) {
        let state = self.found_state;
        let context = self.min_context;
        self.set_summ_freq(context, self.summ_freq(context) + 4);
        self.set_frequency(state, self.frequency(state) + 4);
        if self.frequency(state) > MAX_FREQUENCY {
            self.rescale();
        }
        self.run_length = self.initial_run_length;
        self.update_model();
    }

    // ---- decoding ----

    /// `Ppmd7_DecodeSymbol` with any range decoder: the next byte, -1 at
    /// the end, -2 for a code past the symbols' total.
    fn decode_with(&mut self, rc: &mut impl RangeDecoding, input: &mut dyn ByteIn) -> i32 {
        // `charMask`: the symbols an escape has ruled out.
        let mut masked = [false; 256];
        let first_step = if self.num_stats(self.min_context) == 1 {
            self.decode_binary(rc, input, &mut masked)
        } else {
            self.decode_in_context(rc, input, &mut masked)
        };
        first_step.unwrap_or_else(|| self.decode_after_escape(rc, input, &mut masked))
    }

    /// The first step in a context of several states: its symbol or -2,
    /// or `None` for an escape, every state of the context masked.
    fn decode_in_context(
        &mut self,
        rc: &mut impl RangeDecoding,
        input: &mut dyn ByteIn,
        masked: &mut [bool; 256],
    ) -> Option<i32> {
        let context = self.min_context;
        // A sound context has 2 to 256 states.
        let count = self.num_stats(context).min(256);
        let first = self.stats(context);
        let summ = self.summ_freq(context);
        let threshold = rc.threshold(summ);
        let first_frequency = self.frequency(first);
        if threshold < first_frequency {
            rc.decode(0, first_frequency, input);
            self.found_state = first;
            let symbol = self.symbol(first);
            self.update1_0();
            return Some(i32::from(symbol));
        }
        self.prev_success = 0;
        let mut high = first_frequency;
        for index in 1..count {
            let state = first.saturating_add(index * STATE_SIZE);
            let frequency = self.frequency(state);
            high += frequency;
            if high > threshold {
                rc.decode(high - frequency, frequency, input);
                self.found_state = state;
                let symbol = self.symbol(state);
                self.update1();
                return Some(i32::from(symbol));
            }
        }
        if threshold >= summ {
            return Some(-2);
        }
        self.hi_bits_flag =
            u32::from(self.high_bit_flags[usize::from(self.symbol(self.found_state))]);
        rc.decode(high, summ - high, input);
        for index in 0..count {
            masked[usize::from(self.symbol(first.saturating_add(index * STATE_SIZE)))] = true;
        }
        None
    }

    /// `Ppmd7_GetBinSumm`: the row and column of the current binary
    /// context's probability -- by its state's frequency, and by the last
    /// symbol's success, its suffix's count of states, the high bits of the
    /// symbol before and of its own, and the run -- setting `HiBitsFlag` on
    /// the way.
    fn binary_slot(&mut self) -> (usize, usize) {
        let context = self.min_context;
        let state = one_state(context);
        // `Freq - 1`: a frequency of 0, which no sound model has, is no row.
        let row = (self.frequency(state) as usize).wrapping_sub(1);
        let suffix_count = self.num_stats(self.suffix(context));
        let suffix_column = (suffix_count as usize)
            .checked_sub(1)
            .and_then(|index| self.binary_columns.get(index))
            .map_or_else(|| self.failed(0), |&column| usize::from(column));
        self.hi_bits_flag =
            u32::from(self.high_bit_flags[usize::from(self.symbol(self.found_state))]);
        // `(RunLength >> 26) & 0x20` is the sign bit of the run, moved.
        let column = self.prev_success as usize
            + suffix_column
            + self.hi_bits_flag as usize
            + 2 * usize::from(self.high_bit_flags[usize::from(self.symbol(state))])
            + 0x20 * usize::from(self.run_length < 0);
        (row, column)
    }

    /// The binary probability at `slot`; 0, and the model broken, where the
    /// row is none.
    fn probability(&self, (row, column): (usize, usize)) -> u16 {
        self.binary
            .get(row)
            .and_then(|probabilities| probabilities.get(column))
            .copied()
            .unwrap_or_else(|| self.failed(0))
    }

    /// Sets the binary probability at `slot`, where there is one.
    fn set_probability(&mut self, (row, column): (usize, usize), probability: u16) {
        if let Some(slot) = self
            .binary
            .get_mut(row)
            .and_then(|probabilities| probabilities.get_mut(column))
        {
            *slot = probability;
        }
    }

    /// The first step in a binary context: its one symbol, or `None` for an
    /// escape, the symbol masked.
    fn decode_binary(
        &mut self,
        rc: &mut impl RangeDecoding,
        input: &mut dyn ByteIn,
        masked: &mut [bool; 256],
    ) -> Option<i32> {
        let slot = self.binary_slot();
        let probability = self.probability(slot);
        let state = one_state(self.min_context);
        if rc.decode_bit(u32::from(probability), input) == 0 {
            self.set_probability(slot, raised(probability));
            self.found_state = state;
            let symbol = self.symbol(state);
            self.update_bin();
            return Some(i32::from(symbol));
        }
        let probability = lowered(probability);
        self.set_probability(slot, probability);
        // A probability is below 2^14, so its top four bits are all there is.
        self.init_esc = u32::from(ESCAPE_OF_PROBABILITY[usize::from(probability >> 10) & 15]);
        masked[usize::from(self.symbol(state))] = true;
        self.prev_success = 0;
        None
    }

    /// The steps after an escape: down the suffixes to the first context
    /// with states the escapes left, and its symbol among them, or a
    /// further escape; -1 past the root, -2 for a code past the total.
    fn decode_after_escape(
        &mut self,
        rc: &mut impl RangeDecoding,
        input: &mut dyn ByteIn,
        masked: &mut [bool; 256],
    ) -> i32 {
        // `ps`: the states of a context the escapes left.
        let mut candidates = [0u32; 256];
        let mut steps = 0;
        loop {
            // `numMasked`: the states of the context escaped from.
            let masked_count = self.num_stats(self.min_context);
            let context = loop {
                self.order_fall = self.order_fall.wrapping_add(1);
                let suffix = self.suffix(self.min_context);
                steps += 1;
                // Each step goes one symbol shorter: a sound model reaches
                // the root, whose suffix is none, within PPMD7_MAX_ORDER + 1.
                if suffix == 0 || !self.sound(steps <= PPMD7_MAX_ORDER + 1) {
                    return -1;
                }
                self.min_context = suffix;
                if self.num_stats(suffix) != masked_count {
                    break suffix;
                }
            };
            let (found, high) =
                self.unmasked_states(context, masked_count, masked, &mut candidates);
            let (estimate, escape) = self.escape_frequency(masked_count);
            let total = escape.wrapping_add(high);
            let threshold = rc.threshold(total);
            let candidates = candidates.get(..found).unwrap_or_default();
            if threshold < high {
                return self.decode_candidate(rc, input, candidates, threshold, estimate);
            }
            if threshold >= total {
                return -2;
            }
            rc.decode(high, total - high, input);
            let estimate = self.see_mut(estimate);
            estimate.sum = estimate.sum.wrapping_add(low_half(total));
            for &state in candidates {
                masked[usize::from(self.symbol(state))] = true;
            }
        }
    }

    /// The states of `context` no escape masked, into `candidates`: how
    /// many, and their summed frequency. A sound context holds every
    /// symbol of the `masked_count` states escaped from, so that exactly
    /// the rest are left.
    fn unmasked_states(
        &self,
        context: u32,
        masked_count: u32,
        masked: &[bool; 256],
        candidates: &mut [u32; 256],
    ) -> (usize, u32) {
        let first = self.stats(context);
        let count = self.num_stats(context);
        let wanted = count.wrapping_sub(masked_count) as usize;
        let mut found = 0;
        let mut high = 0;
        for index in 0..count.min(256) {
            if found == wanted {
                break;
            }
            let state = first.saturating_add(index * STATE_SIZE);
            if !masked[usize::from(self.symbol(state))] {
                high += self.frequency(state);
                // `found` is at most `index`, below 256.
                candidates[found] = state;
                found += 1;
            }
        }
        self.sound(found == wanted);
        (found, high)
    }

    /// The candidate whose share of the total `threshold` falls in, decoded:
    /// its symbol.
    fn decode_candidate(
        &mut self,
        rc: &mut impl RangeDecoding,
        input: &mut dyn ByteIn,
        candidates: &[u32],
        threshold: u32,
        estimate: Option<(usize, usize)>,
    ) -> i32 {
        // The threshold lies below the candidates' sum, so one is found.
        let mut high = 0;
        let state = candidates
            .iter()
            .copied()
            .find(|&state| {
                high += self.frequency(state);
                high > threshold
            })
            .unwrap_or_default();
        let frequency = self.frequency(state);
        rc.decode(high.wrapping_sub(frequency), frequency, input);
        self.see_mut(estimate).update();
        self.found_state = state;
        let symbol = self.symbol(state);
        self.update2();
        i32::from(symbol)
    }
}

#[cfg(test)]
mod tests {
    use atomos_syscall_process::random::Seeded;
    use proptest::prelude::*;

    use super::{
        BIN_SCALE, BOTTOM, ByteIn, ESCAPE_OF_PROBABILITY, INDEXES, MAX_MEMORY, MIN_MEMORY, Ppmd7,
        RangeDecoding, RarRangeDecoder, STATE_SIZE, SevenZipRangeDecoder, TOP, UNIT_SIZE, low_half,
        lowered, one_state, raised, state_bytes,
    };

    /// A byte string read as a range decoder's input, 0 past its end.
    struct Bytes<'a> {
        /// The bytes.
        bytes: &'a [u8],
        /// The bytes read, those past the end among them.
        read: usize,
    }

    impl<'a> Bytes<'a> {
        /// The input of `bytes`, none read.
        fn new(bytes: &'a [u8]) -> Self {
            Self { bytes, read: 0 }
        }
    }

    impl ByteIn for Bytes<'_> {
        fn read_byte(&mut self) -> u8 {
            let byte = self.bytes.get(self.read).copied().unwrap_or(0);
            self.read += 1;
            byte
        }
    }

    /// A model of `memory` bytes started with contexts of up to `order`
    /// symbols, and its root context.
    fn started(memory: u32, order: u32) -> (Ppmd7, u32) {
        let mut model = Ppmd7::new(memory).expect("a memory within the bounds");
        model.init(order);
        let root = model.min_context;
        (model, root)
    }

    /// A decoder in the middle of a stream: its interval all of 32 bits,
    /// its code `code`.
    fn decoder_at(code: u32) -> RarRangeDecoder {
        RarRangeDecoder {
            range: u32::MAX,
            code,
            low: 0,
            bottom: BOTTOM,
            broken: false,
        }
    }

    /// A context under `root` of `states`, symbols with their frequencies,
    /// summed with its escape to `summ`, made the current and longest one:
    /// its offset and its states'.
    fn context_of(model: &mut Ppmd7, root: u32, states: &[(u8, u32)], summ: u32) -> (u32, u32) {
        let count = u32::try_from(states.len()).expect("a handful of states");
        let context = model.alloc_context();
        let first = model.alloc_units(model.index_of(count.div_ceil(2)));
        for (index, &(symbol, frequency)) in (0..).zip(states) {
            model.set_state(
                first + index * STATE_SIZE,
                state_bytes(symbol, frequency, 0),
            );
        }
        model.set_num_stats(context, count);
        model.set_summ_freq(context, summ);
        model.set_stats(context, first);
        model.set_suffix(context, root);
        model.min_context = context;
        model.max_context = context;
        (context, first)
    }

    /// A binary context under `root` of `symbol` at frequency 1, its
    /// successor `successor`, made the current and longest one.
    fn binary_of(model: &mut Ppmd7, root: u32, symbol: u8, successor: u32) -> u32 {
        let context = model.alloc_context();
        model.set_num_stats(context, 1);
        model.set_state(one_state(context), state_bytes(symbol, 1, successor));
        model.set_suffix(context, root);
        model.min_context = context;
        model.max_context = context;
        context
    }

    /// No unit left to hand out: none between the low and the high unit,
    /// no free block, and a unit's room below the units' start.
    fn fill_memory(model: &mut Ppmd7) {
        model.low_unit = model.high_unit;
        model.free_lists = [0; INDEXES];
        model.units_start = model.text + UNIT_SIZE;
    }

    /// Whether the model stands as `RestartModel` leaves it.
    fn restarted(model: &Ppmd7, root: u32) -> bool {
        model.text == model.align_offset
            && model.min_context == root
            && model.max_context == root
            && model.summ_freq(root) == 257
            && model.symbol(model.stats(root) + 0x41 * STATE_SIZE) == 0x41
    }

    /// RAR's range encoder, which the decoder mirrors: the top byte of the
    /// interval's start goes out where the decoder reads one.
    struct Encoder {
        /// The interval's start.
        low: u32,
        /// Its width.
        range: u32,
        /// The bytes written.
        bytes: Vec<u8>,
    }

    impl Encoder {
        /// An encoder before its first symbol.
        fn new() -> Self {
            Self {
                low: 0,
                range: u32::MAX,
                bytes: Vec::new(),
            }
        }

        /// The symbol from `start` to `start + size` of `total`.
        fn encode(&mut self, start: u32, size: u32, total: u32) {
            self.range /= total;
            assert_ne!(self.range, 0, "the range holds the total");
            self.low = self.low.wrapping_add(start * self.range);
            self.range *= size;
            loop {
                if (self.low ^ self.low.wrapping_add(self.range)) >= TOP {
                    if self.range >= BOTTOM {
                        break;
                    }
                    self.range = self.low.wrapping_neg() & (BOTTOM - 1);
                }
                self.bytes.push(self.low.to_be_bytes()[0]);
                self.range <<= 8;
                self.low <<= 8;
            }
        }

        /// The stream, the interval's start written out.
        fn finish(mut self) -> Vec<u8> {
            for _ in 0..4 {
                self.bytes.push(self.low.to_be_bytes()[0]);
                self.low <<= 8;
            }
            self.bytes
        }
    }

    /// `Ppmd7_EncodeSymbol` with RAR's range encoder: `symbol`, or the end
    /// for `None`, coded under the model, which learns it as the decoder's
    /// does.
    fn encode_symbol(model: &mut Ppmd7, encoder: &mut Encoder, symbol: Option<u8>) {
        let mut masked = [false; 256];
        let context = model.min_context;
        if model.num_stats(context) == 1 {
            let slot = model.binary_slot();
            let probability = model.probability(slot);
            let state = one_state(context);
            let scale = u32::from(BIN_SCALE);
            if Some(model.symbol(state)) == symbol {
                encoder.encode(0, u32::from(probability), scale);
                model.set_probability(slot, raised(probability));
                model.found_state = state;
                model.update_bin();
                return;
            }
            encoder.encode(
                u32::from(probability),
                scale - u32::from(probability),
                scale,
            );
            let probability = lowered(probability);
            model.set_probability(slot, probability);
            model.init_esc = u32::from(ESCAPE_OF_PROBABILITY[usize::from(probability >> 10)]);
            masked[usize::from(model.symbol(state))] = true;
            model.prev_success = 0;
        } else {
            let first = model.stats(context);
            let summ = model.summ_freq(context);
            let mut low = 0;
            for index in 0..model.num_stats(context) {
                let state = first + index * STATE_SIZE;
                if Some(model.symbol(state)) == symbol {
                    encoder.encode(low, model.frequency(state), summ);
                    model.found_state = state;
                    if index == 0 {
                        model.update1_0();
                    } else {
                        model.update1();
                    }
                    return;
                }
                model.prev_success = 0;
                low += model.frequency(state);
                masked[usize::from(model.symbol(state))] = true;
            }
            model.hi_bits_flag =
                u32::from(model.high_bit_flags[usize::from(model.symbol(model.found_state))]);
            encoder.encode(low, summ - low, summ);
        }
        loop {
            let masked_count = model.num_stats(model.min_context);
            loop {
                model.order_fall += 1;
                let suffix = model.suffix(model.min_context);
                if suffix == 0 {
                    return;
                }
                model.min_context = suffix;
                if model.num_stats(suffix) != masked_count {
                    break;
                }
            }
            let (estimate, escape) = model.escape_frequency(masked_count);
            let first = model.stats(model.min_context);
            let unmasked: Vec<u32> = (0..model.num_stats(model.min_context))
                .map(|index| first + index * STATE_SIZE)
                .filter(|&state| !masked[usize::from(model.symbol(state))])
                .collect();
            let total = escape
                + unmasked
                    .iter()
                    .map(|&state| model.frequency(state))
                    .sum::<u32>();
            let mut low = 0;
            for &state in &unmasked {
                if Some(model.symbol(state)) == symbol {
                    encoder.encode(low, model.frequency(state), total);
                    model.see_mut(estimate).update();
                    model.found_state = state;
                    model.update2();
                    return;
                }
                low += model.frequency(state);
            }
            encoder.encode(low, escape, total);
            let estimate = model.see_mut(estimate);
            estimate.sum = estimate.sum.wrapping_add(low_half(total));
            for &state in &unmasked {
                masked[usize::from(model.symbol(state))] = true;
            }
        }
    }

    /// `data` coded under a model of `memory` bytes and `order`, and its
    /// end: the stream.
    fn encoded(data: &[u8], memory: u32, order: u32) -> Vec<u8> {
        let (mut model, _) = started(memory, order);
        let mut encoder = Encoder::new();
        for &byte in data {
            encode_symbol(&mut model, &mut encoder, Some(byte));
        }
        encode_symbol(&mut model, &mut encoder, None);
        encoder.finish()
    }

    /// `stream` decoded by `model` up to its end, or one symbol past
    /// `most`: the symbols, the end's -1 among them, and the bytes read.
    fn decoded(model: &mut Ppmd7, stream: &[u8], most: usize) -> (Vec<i32>, usize) {
        let mut decoder = RarRangeDecoder::new();
        let mut input = Bytes::new(stream);
        assert!(decoder.init(&mut input), "an encoder's stream starts");
        let mut results = Vec::new();
        loop {
            let symbol = model.decode_symbol(&mut decoder, &mut input);
            results.push(symbol);
            if symbol < 0 || results.len() > most {
                return (results, input.read);
            }
        }
    }

    /// Whether `data` comes back whole through a model of `memory` bytes
    /// and `order`, its end where the encoder put it and every byte of the
    /// stream read, none past it.
    fn comes_back(data: &[u8], memory: u32, order: u32) -> bool {
        let stream = encoded(data, memory, order);
        let (mut model, _) = started(memory, order);
        let (symbols, read) = decoded(&mut model, &stream, data.len());
        let expected: Vec<i32> = data
            .iter()
            .map(|&byte| i32::from(byte))
            .chain([-1])
            .collect();
        symbols == expected && read == stream.len()
    }

    /// Text of a few words in an order drawn from the workspace's seeded
    /// stream: data with long contexts, binary contexts and rescales.
    fn text(length: usize) -> Vec<u8> {
        let words: [&[u8]; 6] = [
            b"the ",
            b"model ",
            b"predicts ",
            b"each ",
            b"symbol ",
            b"again. ",
        ];
        let mut stream = Seeded::new(0x2545_f491);
        let mut text = Vec::with_capacity(length);
        while text.len() < length {
            text.extend_from_slice(words[usize::try_from(stream.up_to(5)).expect("below six")]);
        }
        text.truncate(length);
        text
    }

    #[test]
    fn the_tables_are_built_as_ppmd7_construct_builds_them() {
        let (model, _) = started(1 << 20, 6);
        assert_eq!(
            &model.units_of_index[..12],
            &[1, 2, 3, 4, 6, 8, 10, 12, 15, 18, 21, 24]
        );
        assert_eq!(model.units_of_index[12], 28);
        assert_eq!(model.units_of_index[INDEXES - 1], 128);
        assert_eq!(
            model.index_of_units[4], 4,
            "five units are taken from a block of six"
        );
        assert_eq!(usize::from(model.index_of_units[127]), INDEXES - 1);
        assert_eq!(&model.see_rows[..8], &[0, 1, 2, 3, 4, 4, 5, 5]);
        assert_eq!(model.see_rows[255], 24);
        assert_eq!(&model.binary_columns[..3], &[0, 2, 4]);
        assert_eq!((model.binary_columns[10], model.binary_columns[11]), (4, 6));
        assert_eq!(
            (model.high_bit_flags[0x3f], model.high_bit_flags[0x40]),
            (0, 8)
        );
        assert_eq!(model.binary[0][0], 16384 - 0x3CDD / 2);
        assert_eq!(model.binary[127][15], 16384 - 0x6051 / 129);
        assert_eq!(
            (model.see[24][15].sum, model.see[24][15].shift),
            (130 << 3, 3)
        );
    }

    #[test]
    fn a_memory_outside_7_zips_bounds_is_refused() {
        assert!(Ppmd7::new(MIN_MEMORY - 1).is_none());
        assert!(Ppmd7::new(MAX_MEMORY + 1).is_none());
        assert!(Ppmd7::new(u32::MAX).is_none());
        let model = Ppmd7::new(MIN_MEMORY).expect("the smallest memory");
        assert_eq!(model.size(), MIN_MEMORY);
        // The text starts aligned, and the sentinel unit follows the memory.
        assert_eq!(model.align_offset, 4);
        assert_eq!(model.memory.len(), 4 + 2048 + 12);
    }

    #[test]
    fn init_esc_is_set_and_kept_across_a_restart() {
        let (mut model, _) = started(MIN_MEMORY, 2);
        model.set_init_esc(77);
        model.init(4);
        assert_eq!(
            model.init_esc(),
            77,
            "libarchive's Ppmd7_Init leaves InitEsc"
        );
    }

    #[test]
    fn a_stream_of_four_0xff_bytes_does_not_start() {
        let mut decoder = RarRangeDecoder::new();
        assert!(!decoder.init(&mut Bytes::new(&[0xFF; 4])));
        assert!(decoder.init(&mut Bytes::new(&[0xFF, 0xFF, 0xFF, 0xFE])));
        assert_eq!(
            (decoder.code, decoder.range, decoder.bottom),
            (0xFFFF_FFFE, u32::MAX, BOTTOM)
        );
    }

    #[test]
    fn a_code_within_a_symbols_share_of_the_root_decodes_that_symbol() {
        // The root's 257 parts are 16,711,935 wide: 'A' is the 65th.
        let (mut model, root) = started(1 << 16, 6);
        let mut decoder = RarRangeDecoder::new();
        let mut input = Bytes::new(&[0x40, 0xBF, 0x40, 0xBF]);
        assert!(decoder.init(&mut input));
        assert_eq!(model.decode_symbol(&mut decoder, &mut input), 0x41);
        // Update1: four more, ahead of the state before it.
        let first = model.stats(root);
        assert_eq!(model.symbol(first + 0x40 * STATE_SIZE), 0x41);
        assert_eq!(model.frequency(first + 0x40 * STATE_SIZE), 5);
        assert_eq!(model.summ_freq(root), 261);
        assert_eq!(
            model.symbol(model.align_offset),
            0x41,
            "the symbol is in the text"
        );
    }

    #[test]
    fn a_code_past_the_roots_symbols_is_the_end_of_the_data() {
        // The 257th part of the root is its escape, and the root has no
        // suffix to escape to.
        let (mut model, _) = started(1 << 16, 6);
        let mut decoder = RarRangeDecoder::new();
        let mut input = Bytes::new(&[0xFF, 0x00, 0xFF, 0x00]);
        assert!(decoder.init(&mut input));
        assert_eq!(model.decode_symbol(&mut decoder, &mut input), -1);
        assert!(!model.broken.get() && !decoder.broken);
    }

    #[test]
    fn a_code_past_the_contexts_total_is_refused() {
        // 0xFFFFFFFF is 257 parts of the root: past its total, which no
        // encoder writes, as a corrupt stream's code can be.
        let (mut model, _) = started(1 << 16, 6);
        let mut decoder = decoder_at(u32::MAX);
        assert_eq!(model.decode_symbol(&mut decoder, &mut Bytes::new(&[])), -2);
        assert!(
            !model.broken.get() && !decoder.broken,
            "the data is wrong, not the model"
        );
    }

    #[test]
    fn a_binary_contexts_symbol_raises_its_probability() {
        let (mut model, root) = started(1 << 16, 6);
        let context = binary_of(&mut model, root, b'a', 0);
        // Row 0 (frequency 1); column 6 (a suffix of 256) + 16 ('a' is
        // 0x40 or above) + 32 (the run is negative) = 54, whose start is
        // 16384 - 0x6632 / 2.
        assert_eq!(model.binary[0][54], 3303);
        let mut decoder = decoder_at(0);
        assert_eq!(
            model.decode_symbol(&mut decoder, &mut Bytes::new(&[])),
            i32::from(b'a')
        );
        assert_eq!(model.binary[0][54], 3303 + 128 - 26, "PPMD_UPDATE_PROB_0");
        assert_eq!(model.frequency(one_state(context)), 2, "UpdateBin adds one");
        assert_eq!((model.prev_success, model.run_length), (1, -6));
        // UpdateModel's first step: 'a' in the root gains two and moves
        // ahead of the state before it.
        assert_eq!(model.symbol(model.stats(root) + 0x60 * STATE_SIZE), b'a');
        assert_eq!(model.summ_freq(root), 259);
    }

    #[test]
    fn an_escape_from_a_binary_context_lowers_its_probability_and_sets_init_esc() {
        // The bit is 1: an escape to the root, 'a' masked. 255 symbols and
        // the escape share the range left, and the code is past them all.
        let (mut model, root) = started(1 << 16, 6);
        binary_of(&mut model, root, b'a', 0);
        let mut decoder = decoder_at(u32::MAX);
        assert_eq!(model.decode_symbol(&mut decoder, &mut Bytes::new(&[])), -2);
        assert_eq!(model.binary[0][54], 3303 - 26, "PPMD_UPDATE_PROB_1");
        assert_eq!(model.init_esc(), 7, "kExpEscape of 3277 >> 10");
        assert_eq!((model.min_context, model.order_fall), (root, 7));
        assert!(!model.broken.get() && !decoder.broken);
    }

    #[test]
    fn a_symbol_after_an_escape_is_one_the_escape_left() {
        // The bit is 1 exactly at the probability's border, and the code
        // then stands in the first part of 256: symbol 0, 'a' being masked.
        let (mut model, root) = started(1 << 16, 6);
        binary_of(&mut model, root, b'a', 0);
        let mut decoder = decoder_at(3303 * 262_143);
        assert_eq!(model.decode_symbol(&mut decoder, &mut Bytes::new(&[])), 0);
        assert_eq!(model.frequency(model.stats(root)), 5, "Update2 adds four");
        assert_eq!(model.run_length, model.initial_run_length);
    }

    #[test]
    fn a_total_above_the_range_breaks_the_stream() {
        let mut decoder = decoder_at(0);
        decoder.range = 0x100;
        assert_eq!(decoder.threshold(257), 0);
        assert!(decoder.broken);
        let mut decoder = decoder_at(0);
        assert_eq!(decoder.threshold(0), 0, "a total of 0 is no total");
        assert!(decoder.broken);
        // Met while decoding, it is an error.
        let (mut model, _) = started(1 << 16, 6);
        let mut decoder = decoder_at(0);
        decoder.range = 0x100;
        assert_eq!(model.decode_symbol(&mut decoder, &mut Bytes::new(&[])), -2);
        assert!(!model.broken.get());
    }

    #[test]
    fn an_empty_range_breaks_the_stream_without_reading() {
        let mut decoder = decoder_at(0);
        let mut input = Bytes::new(&[1, 2, 3]);
        decoder.decode(0, 0, &mut input);
        assert!(decoder.broken);
        assert_eq!(input.read, 0, "libarchive's loop would read for ever");
    }

    #[test]
    fn an_access_outside_the_memory_breaks_the_model_and_changes_nothing() {
        let (mut model, root) = started(MIN_MEMORY, 6);
        let end = model.align_offset + model.size + UNIT_SIZE;
        assert_eq!(model.word(end - 4, 0), 0);
        assert!(!model.broken.get(), "the sentinel unit is inside");
        assert_eq!(model.word(end - 2, 0), 0);
        assert!(model.broken.get());
        let before = model.memory.clone();
        model.set_word(u32::MAX, 8, 7);
        model.set_word(end - 3, 0, 7);
        assert_eq!(model.memory, before);
        // Started again, the model is sound; a context whose states lie
        // outside the memory breaks it, and the symbol is an error.
        model.init(6);
        assert!(!model.broken.get());
        model.set_stats(root, end);
        let mut decoder = decoder_at(0);
        assert_eq!(model.decode_symbol(&mut decoder, &mut Bytes::new(&[])), -2);
        assert!(model.broken.get());
    }

    #[test]
    fn a_suffix_that_loops_is_left_after_the_longest_order() {
        // A binary context that is its own suffix: the escape would climb
        // it for ever.
        let (mut model, root) = started(1 << 16, 6);
        let context = binary_of(&mut model, root, b'a', 0);
        model.set_suffix(context, context);
        let mut decoder = decoder_at(u32::MAX);
        assert_eq!(model.decode_symbol(&mut decoder, &mut Bytes::new(&[])), -2);
        assert!(model.broken.get());
        assert_eq!(model.order_fall, 6 + 66, "65 steps, then the one refused");
    }

    #[test]
    fn a_run_that_passes_2_to_the_31_wraps_as_cs_does() {
        let (mut model, root) = started(1 << 16, 6);
        binary_of(&mut model, root, b'a', 0);
        model.run_length = i32::MAX;
        let mut decoder = decoder_at(0);
        assert_eq!(
            model.decode_symbol(&mut decoder, &mut Bytes::new(&[])),
            i32::from(b'a')
        );
        assert_eq!(model.run_length, i32::MIN);
        // The first state of a context, the likeliest: the run grows too.
        let (mut model, root) = started(1 << 16, 6);
        model.set_summ_freq(root, 1);
        model.run_length = i32::MAX;
        let mut decoder = decoder_at(0);
        assert_eq!(model.decode_symbol(&mut decoder, &mut Bytes::new(&[])), 0);
        assert_eq!((model.prev_success, model.run_length), (1, i32::MIN));
    }

    #[test]
    fn a_freed_block_is_handed_out_first() {
        let (mut model, _) = started(1 << 16, 6);
        let low = model.low_unit;
        let block = model.alloc_units(3);
        assert_eq!((block, model.low_unit), (low, low + 4 * UNIT_SIZE));
        model.insert_node(block, 3);
        assert_eq!(model.free_list(3), block);
        assert_eq!(model.alloc_units(3), block);
        assert_eq!(model.free_list(3), 0);
        // A context is taken from the top, then from the free list of one
        // unit once the top meets the bottom.
        let top = model.high_unit;
        assert_eq!(model.alloc_context(), top - UNIT_SIZE);
        model.low_unit = model.high_unit;
        model.insert_node(block, 0);
        assert_eq!(model.alloc_context(), block);
    }

    #[test]
    fn a_split_block_frees_the_rest_in_the_sizes_there_are() {
        let (mut model, _) = started(1 << 16, 6);
        // 128 units less 6 is 122, which no size is: 120 and 2.
        let long = model.alloc_units(INDEXES - 1);
        model.split_block(long, INDEXES - 1, 4);
        assert_eq!(model.free_list(35), long + 6 * UNIT_SIZE);
        assert_eq!(model.free_list(1), long + 126 * UNIT_SIZE);
        // 6 units less 4 is 2, which is a size.
        let block = model.alloc_units(4);
        model.split_block(block, 4, 3);
        assert_eq!(model.free_list(1), block + 4 * UNIT_SIZE);
        assert_eq!(
            model.word(block + 4 * UNIT_SIZE, 0),
            long + 126 * UNIT_SIZE,
            "linked to the first"
        );
    }

    #[test]
    fn gluing_joins_neighbouring_free_blocks() {
        let (mut model, _) = started(1 << 16, 6);
        let block = model.alloc_units(0);
        let second = model.alloc_units(0);
        let third = model.alloc_units(0);
        assert_eq!((second, third), (block + UNIT_SIZE, block + 2 * UNIT_SIZE));
        for node in [block, second, third] {
            model.insert_node(node, 0);
        }
        // A restarted model glues at its first rare allocation: the three
        // units are one block of three.
        assert_eq!(model.glue_count, 0);
        assert_eq!(model.alloc_units_rare(2), block);
        assert_eq!(
            (model.free_list(0), model.free_list(2), model.glue_count),
            (0, 0, 255)
        );
    }

    #[test]
    fn gluing_frees_a_long_block_in_blocks_of_128_units() {
        let (mut model, _) = started(1 << 16, 6);
        let block = model.alloc_units(INDEXES - 1);
        let second = model.alloc_units(INDEXES - 1);
        model.insert_node(block, INDEXES - 1);
        model.insert_node(second, INDEXES - 1);
        // Glued to 256 units, then freed as two of 128.
        assert_eq!(model.alloc_units_rare(INDEXES - 1), second);
        assert_eq!(model.free_list(INDEXES - 1), block);
    }

    #[test]
    fn a_block_is_split_from_the_smallest_larger_free_block() {
        let (mut model, _) = started(1 << 16, 6);
        model.glue_count = 1;
        let block = model.alloc_units(INDEXES - 1);
        model.insert_node(block, INDEXES - 1);
        // One unit of 128: the 127 left are 124 and 3.
        assert_eq!(model.alloc_units_rare(0), block);
        assert_eq!(model.free_list(36), block + UNIT_SIZE);
        assert_eq!(model.free_list(2), block + 125 * UNIT_SIZE);
    }

    #[test]
    fn without_a_free_block_units_are_taken_below_their_start_while_the_text_leaves_room() {
        let (mut model, _) = started(1 << 16, 6);
        model.glue_count = 2;
        let start = model.units_start;
        assert_eq!(model.alloc_units_rare(1), start - 2 * UNIT_SIZE);
        assert_eq!(
            (model.units_start, model.glue_count),
            (start - 2 * UNIT_SIZE, 1)
        );
        model.units_start = model.text + UNIT_SIZE;
        assert_eq!(model.alloc_units_rare(0), 0, "a unit would meet the text");
        // AllocUnits falls back on it once the units not handed out run
        // short.
        model.low_unit = model.high_unit;
        model.glue_count = 1;
        assert_eq!(model.alloc_units(0), 0);
    }

    #[test]
    fn shrinking_keeps_moves_or_splits_a_block() {
        let (mut model, _) = started(1 << 16, 6);
        let block = model.alloc_units(4);
        assert_eq!(
            model.shrink_units(block, 6, 5),
            block,
            "five units take a block of six"
        );
        // With a free block of the smaller size, the units move there.
        let free = model.alloc_units(1);
        let block = model.alloc_units(3);
        model.set_word(block, 0, 0x1234_5678);
        model.set_word(block + 20, 0, 0x9ABC_DEF0);
        model.insert_node(free, 1);
        assert_eq!(model.shrink_units(block, 4, 2), free);
        assert_eq!(
            (model.word(free, 0), model.word(free + 20, 0)),
            (0x1234_5678, 0x9ABC_DEF0)
        );
        assert_eq!(model.free_list(3), block);
        // Without one, the block is split.
        let block = model.alloc_units(3);
        assert_eq!(model.shrink_units(block, 4, 2), block);
        assert_eq!(model.free_list(1), block + 2 * UNIT_SIZE);
    }

    #[test]
    fn rescaling_halves_and_sorts_the_frequencies_with_the_found_state_first() {
        let (mut model, root) = started(1 << 16, 6);
        let (context, first) =
            context_of(&mut model, root, &[(b'x', 3), (b'y', 10), (b'z', 130)], 148);
        model.found_state = first + 2 * STATE_SIZE;
        model.rescale();
        let halved: Vec<(u8, u32)> = (0..3)
            .map(|index| first + index * STATE_SIZE)
            .map(|state| (model.symbol(state), model.frequency(state)))
            .collect();
        // (130 + 4 + 1) / 2, then (10 + 1) / 2 ahead of (3 + 1) / 2; the
        // escape, 148 - 143 = 5, keeps 3.
        assert_eq!(halved, [(b'z', 67), (b'y', 5), (b'x', 2)]);
        assert_eq!(
            (model.summ_freq(context), model.found_state),
            (74 + 3, first)
        );
    }

    #[test]
    fn rescaling_at_the_longest_order_drops_states_left_at_zero() {
        let (mut model, root) = started(1 << 16, 6);
        let (context, first) = context_of(
            &mut model,
            root,
            &[(b'w', 130), (b'x', 10), (b'y', 1), (b'z', 1)],
            148,
        );
        model.found_state = first;
        model.order_fall = 0;
        model.rescale();
        assert_eq!(model.num_stats(context), 2);
        assert_eq!(
            (model.frequency(first), model.frequency(first + STATE_SIZE)),
            (67, 5)
        );
        // The escape, 6, gains the two dropped: 8, of which 4 stay.
        assert_eq!(model.summ_freq(context), 72 + 4);
        // Two units shrink to one; the other is free.
        assert_eq!(
            (model.stats(context), model.free_list(0)),
            (first, first + UNIT_SIZE)
        );
    }

    #[test]
    fn rescaling_that_leaves_one_state_makes_the_context_binary() {
        let (mut model, root) = started(1 << 16, 6);
        let (context, first) =
            context_of(&mut model, root, &[(b'w', 130), (b'x', 1), (b'y', 1)], 136);
        model.found_state = first;
        model.order_fall = 0;
        model.rescale();
        assert_eq!(model.num_stats(context), 1);
        assert_eq!(model.found_state, one_state(context));
        // 67 halved up while the escape of 6 halves down to 1: 34, 17.
        assert_eq!(
            (
                model.symbol(one_state(context)),
                model.frequency(one_state(context))
            ),
            (b'w', 17)
        );
        assert_eq!(model.free_list(1), first);
    }

    #[test]
    fn each_update_rescales_a_frequency_past_max_freq() {
        // Update1: the second state passes the first and 124.
        let (mut model, root) = started(1 << 16, 6);
        let (context, first) = context_of(&mut model, root, &[(b'x', 122), (b'y', 121)], 250);
        model.found_state = first + STATE_SIZE;
        model.update1();
        assert_eq!((model.symbol(first), model.frequency(first)), (b'y', 65));
        assert_eq!(
            (
                model.frequency(first + STATE_SIZE),
                model.summ_freq(context)
            ),
            (61, 130)
        );
        // Update1_0 and Update2: the found state passes 124.
        let (mut model, root) = started(1 << 16, 6);
        let (_, first) = context_of(&mut model, root, &[(b'x', 122), (b'y', 1)], 130);
        model.found_state = first;
        model.update1_0();
        assert_eq!(model.frequency(first), (126 + 4 + 1) >> 1);
        let (mut model, root) = started(1 << 16, 6);
        let (_, first) = context_of(&mut model, root, &[(b'x', 122), (b'y', 1)], 130);
        model.found_state = first;
        model.update2();
        assert_eq!(model.frequency(first), (126 + 4 + 1) >> 1);
    }

    #[test]
    fn a_text_reaching_the_units_restarts_the_model() {
        let (mut model, root) = started(1 << 16, 6);
        model.units_start = model.text + 1;
        let mut decoder = decoder_at(0x41 * 16_711_935);
        assert_eq!(
            model.decode_symbol(&mut decoder, &mut Bytes::new(&[])),
            0x41
        );
        assert!(restarted(&model, root));
    }

    #[test]
    fn a_full_memory_restarts_the_model_where_a_binary_context_grows() {
        let (mut model, root) = started(1 << 16, 6);
        binary_of(&mut model, root, b'a', 0);
        fill_memory(&mut model);
        let mut decoder = decoder_at(3303 * 262_143);
        assert_eq!(model.decode_symbol(&mut decoder, &mut Bytes::new(&[])), 0);
        assert!(restarted(&model, root));
    }

    #[test]
    fn a_full_memory_restarts_the_model_where_a_context_grows() {
        // Two states and an escape of 3: the code is at part 2 of 5, the
        // escape; then at part 0 of the root's 254 left and its escape.
        let (mut model, root) = started(1 << 16, 6);
        context_of(&mut model, root, &[(b'a', 1), (b'b', 1)], 5);
        fill_memory(&mut model);
        let mut decoder = decoder_at(2 * 858_993_459);
        assert_eq!(model.decode_symbol(&mut decoder, &mut Bytes::new(&[])), 0);
        assert!(restarted(&model, root));
    }

    #[test]
    fn a_full_memory_restarts_the_model_where_successors_are_made() {
        // At the longest order, and below it: the symbol's state in the
        // root leads to the same text, so a context is due under the root.
        for order_fall in [0, 3] {
            let (mut model, root) = started(1 << 16, 6);
            let branch = model.align_offset;
            model.text = branch + 1;
            let in_root = model.find_state(root, b'a');
            model.set_successor(in_root, branch);
            binary_of(&mut model, root, b'a', branch);
            model.order_fall = order_fall;
            fill_memory(&mut model);
            let mut decoder = decoder_at(0);
            assert_eq!(
                model.decode_symbol(&mut decoder, &mut Bytes::new(&[])),
                i32::from(b'a')
            );
            assert!(restarted(&model, root), "order fall {order_fall}");
        }
    }

    #[test]
    fn a_long_text_comes_back_through_a_small_model_across_restarts() {
        let data = text(6000);
        for (memory, order) in [(MIN_MEMORY, 64), (MIN_MEMORY * 2, 4), (1 << 16, 16)] {
            assert!(
                comes_back(&data, memory, order),
                "{memory} bytes, order {order}"
            );
        }
    }

    #[test]
    fn a_model_started_again_decodes_as_a_new_one() {
        // The caller may keep a model of the size it needs and start it
        // again, as libarchive's Ppmd7_Alloc keeps its memory.
        let first = text(3000);
        let second: Vec<u8> = text(3500).into_iter().rev().collect();
        let stream = encoded(&second, MIN_MEMORY * 4, 8);
        let (mut model, _) = started(MIN_MEMORY * 4, 8);
        let (earlier, _) = decoded(&mut model, &encoded(&first, MIN_MEMORY * 4, 8), first.len());
        assert_eq!(earlier.len(), first.len() + 1);
        model.init(8);
        let (symbols, _) = decoded(&mut model, &stream, second.len());
        let (mut fresh, _) = started(MIN_MEMORY * 4, 8);
        assert_eq!(symbols, decoded(&mut fresh, &stream, second.len()).0);
        assert_eq!(symbols.len(), second.len() + 1);
    }

    #[test]
    fn a_symbol_missing_from_its_suffix_breaks_the_model() {
        // A sound model holds every symbol of a context in its suffix too:
        // here the binary context's 'a' is not in the context below it,
        // which UpdateModel's first step looks it up in.
        let (mut model, root) = started(1 << 16, 6);
        let (suffix, first) = context_of(&mut model, root, &[(b'x', 1), (b'y', 1)], 4);
        assert_eq!(model.find_state(suffix, b'y'), first + STATE_SIZE);
        assert!(!model.broken.get(), "a symbol of the context is found");
        binary_of(&mut model, suffix, b'a', 0);
        let mut decoder = decoder_at(0);
        assert_eq!(model.decode_symbol(&mut decoder, &mut Bytes::new(&[])), -2);
        assert!(model.broken.get());
        // The first state stood in for the one missing: 'x' gained two.
        assert_eq!((model.symbol(first), model.frequency(first)), (b'x', 3));
    }

    #[test]
    fn a_size_index_past_the_free_lists_breaks_the_model_and_changes_no_list() {
        // An index the allocator computes from a broken model's units may
        // lie past the lists: there is no block there to take or to put.
        let (mut model, _) = started(1 << 16, 6);
        let block = model.alloc_units(0);
        model.insert_node(block, 0);
        assert_eq!(model.free_list(INDEXES), 0, "no list, so no block");
        assert!(model.broken.get());

        let (mut model, _) = started(1 << 16, 6);
        let block = model.alloc_units(0);
        let lists = model.free_lists;
        model.insert_node(block, INDEXES);
        assert!(model.broken.get());
        assert_eq!(model.free_lists, lists, "the block is on no list");

        let (mut model, _) = started(1 << 16, 6);
        let block = model.alloc_units(0);
        model.insert_node(block, 0);
        let lists = model.free_lists;
        assert_eq!(model.remove_node(INDEXES), 0);
        assert!(model.broken.get());
        assert_eq!(model.free_lists, lists, "the block stays on its list");
    }

    #[test]
    fn a_copy_outside_the_memory_breaks_the_model_and_changes_nothing() {
        let (mut model, _) = started(1 << 16, 6);
        let block = model.alloc_units(0);
        let second = model.alloc_units(0);
        model.set_word(block, 0, 0x1234_5678);
        model.copy_units(second, block, 1);
        assert_eq!(model.word(second, 0), 0x1234_5678);
        assert!(!model.broken.get(), "a copy within the memory");
        // Two units from the last, the sentinel's, end past the memory; so
        // do two units copied to it.
        let last = model.align_offset + model.size;
        let before = model.memory.clone();
        model.copy_units(block, last, 2);
        assert!(model.broken.get());
        model.copy_units(last, block, 2);
        assert_eq!(model.memory, before);
    }

    #[test]
    fn an_inherited_frequency_without_a_rest_breaks_the_model() {
        let (mut model, root) = started(1 << 16, 6);
        let (context, _) = context_of(&mut model, root, &[(b'x', 3), (b'y', 1)], 6);
        // 'x' less one is 2, the rest 6 - 2 - 2 = 2: (4 + 6 - 1) / 4 + 1.
        assert_eq!(model.inherited_frequency(context, b'x'), 3);
        assert!(!model.broken.get());
        // A summed frequency of 4 leaves a rest of 0, which C would divide
        // by: the gain is 0.
        model.set_summ_freq(context, 4);
        assert_eq!(model.inherited_frequency(context, b'x'), 1);
        assert!(model.broken.get());
    }

    #[test]
    fn a_binary_context_of_frequency_0_has_no_probability_and_breaks_the_model() {
        // A binary probability's row is its state's frequency less one:
        // none for 0, which no sound model has. The probability reads as 0,
        // the bit as an escape, and the lowered one is set nowhere.
        let (mut model, root) = started(1 << 16, 6);
        let context = binary_of(&mut model, root, b'a', 0);
        model.set_frequency(one_state(context), 0);
        let before = model.binary.clone();
        let mut decoder = decoder_at(0);
        assert_eq!(model.decode_symbol(&mut decoder, &mut Bytes::new(&[])), -2);
        assert!(model.broken.get());
        assert!(model.binary == before, "no probability is set");
        assert_eq!(model.init_esc(), 25, "kExpEscape of a probability of 0");
    }

    proptest! {
        // Fewer than the tier's count: each case builds a model of up to
        // 16 KiB and codes and decodes up to 1200 symbols through it.
        #![proptest_config(atomos_testkit::properties::with_cases(64))]

        #[test]
        fn renormalisation_ends_within_seven_bytes(low in any::<u32>(), range in 1u32.., code in any::<u32>()) {
            let mut decoder = RarRangeDecoder { range, code, low, bottom: BOTTOM, broken: false };
            let mut input = Bytes::new(&[0x5A; 16]);
            decoder.normalise(&mut input);
            prop_assert!(input.read <= 7);
            prop_assert!(decoder.range >= BOTTOM);
            prop_assert!((decoder.low ^ decoder.low.wrapping_add(decoder.range)) >= TOP);
            prop_assert!(!decoder.broken);
        }

        #[test]
        fn every_byte_string_comes_back_through_the_model(
            data in proptest::collection::vec(any::<u8>(), 0..600),
            order in 2u32..=64,
            kibibytes in 2u32..=16,
        ) {
            prop_assert!(comes_back(&data, kibibytes << 10, order));
        }

        #[test]
        fn a_string_of_few_symbols_comes_back_through_the_model(
            data in proptest::collection::vec(0u8..4, 0..1200),
            order in 2u32..=64,
            kibibytes in 2u32..=8,
        ) {
            let data: Vec<u8> = data.into_iter().map(|symbol| b"ab\x80 "[usize::from(symbol)]).collect();
            prop_assert!(comes_back(&data, kibibytes << 10, order));
        }

        #[test]
        fn any_stream_decodes_to_bytes_its_end_or_an_error(
            stream in proptest::collection::vec(any::<u8>(), 4..400),
            order in 2u32..=64,
            kibibytes in 2u32..=8,
        ) {
            let (mut model, _) = started(kibibytes << 10, order);
            let mut decoder = RarRangeDecoder::new();
            let mut input = Bytes::new(&stream);
            if decoder.init(&mut input) {
                for _ in 0..1000 {
                    let symbol = model.decode_symbol(&mut decoder, &mut input);
                    prop_assert!((-2..=255).contains(&symbol));
                    if symbol < 0 {
                        break;
                    }
                }
            }
        }

        #[test]
        fn a_model_of_any_bytes_decodes_without_panicking(seed in any::<u64>(), code in any::<u32>()) {
            // Every offset, count and frequency the model reads is then
            // hostile: the checks hold, the loops end, and a broken model's
            // symbol is -2.
            let (mut model, _) = started(MIN_MEMORY * 2, 8);
            let mut noise = Seeded::new(seed);
            for byte in &mut model.memory {
                *byte = noise.draw().to_le_bytes()[0];
            }
            let mut decoder = decoder_at(code);
            let mut input = Bytes::new(&[0x33; 64]);
            for _ in 0..32 {
                let symbol = model.decode_symbol(&mut decoder, &mut input);
                prop_assert!((-2..=255).contains(&symbol));
                if symbol < 0 {
                    break;
                }
            }
        }
    }

    /// Verifies: REQ-SEC-12. Technique: boundary (a total above the
    /// range, and none). Oracle: specification (7-Zip's
    /// `Range_GetThreshold` divides by it; no sound stream asks so).
    #[test]
    fn a_threshold_beyond_7z_s_range_breaks_its_decoder_rather_than_divide() {
        for total in [0, 6] {
            let mut range = SevenZipRangeDecoder {
                range: 5,
                code: 3,
                broken: false,
            };
            assert_eq!(range.threshold(total), 0);
            assert!(range.is_broken());
        }
        let mut sound = SevenZipRangeDecoder {
            range: 600,
            code: 30,
            broken: false,
        };
        assert_eq!(sound.threshold(6), 0);
        assert!(!sound.is_broken());
    }
}
