// SPDX-License-Identifier: Apache-2.0
//
// From hayro-syntax's `filter::brotli` at upstream commit abc33a272 by
// Laurenz Stampfl and the hayro authors, under Apache-2.0 OR MIT
// (ATTRIBUTION.md); the streaming decode into the budgeted output, the
// budgeted allocator and the refusal of large windows are atomos's own.

//! `BrotliDecode`, the PDF Association's extension of ISO 32000-2 (2026):
//! Brotli data as RFC 7932 defines it, with the same `/DecodeParms` and
//! predictors as `FlateDecode` (section 7.4.4.4), on `brotli-decompressor`.
//!
//! The decoder writes straight into the budgeted [`Output`]: each step
//! makes room first and lends the decoder the room as a slice, so a stream
//! whose output would pass its budget stops at the budget with what it
//! decoded, said as [`Code::BudgetExhausted`]. The decoder's own memory --
//! its ring buffer, the sliding window of RFC 7932 section 9.2 of up to
//! 16 MiB less 16 bytes, and its Huffman tables and context maps -- is
//! allocated through [`Budgeted`], which reserves every cell of the
//! stream's budget before it allocates it; a refusal hands the decoder an
//! empty cell, which it reports as a failed allocation, said as
//! [`Code::DecoderMemoryRefused`]. The decoder sizes its ring buffer to
//! hold what it has decoded and what the next meta-block declares, up to
//! the window (brotli-decompressor 6.4.2's
//! `BrotliCalculateRingBufferSize`): a meta-block declares up to 16 MiB,
//! so a stream whose first meta-block declares more than its budget holds
//! -- 16 MiB of zeros in one block, where the stream may decode to 1 MiB
//! -- is refused that buffer before it writes its first byte, and decodes
//! to nothing: what it decoded before the refusal, none, stands.
//!
//! [`Code::BudgetExhausted`]: crate::diagnostic::Code::BudgetExhausted
//! [`Code::DecoderMemoryRefused`]: crate::diagnostic::Code::DecoderMemoryRefused
//!
//! The decoder is the strict one of RFC 7932: the "large window" variant,
//! whose window reaches 1 GiB, is not Brotli as RFC 7932 defines it and
//! breaks the data. Data that ends before its last meta-block breaks the
//! data too; what was decoded stands.

use atomos_budget::{Budget, Exhausted, Reservation};
use brotli_decompressor::{
    Allocator, BrotliDecompressStream, BrotliResult, BrotliState, SliceWrapper, SliceWrapperMut,
};

use super::{Fault, Output};

/// Decodes `data` into `output`, the decoder's memory drawn from `budget`.
pub(super) fn decode(data: &[u8], budget: &Budget, output: &mut Output) -> Result<(), Fault> {
    let mut state = BrotliState::new_strict(
        Budgeted::new(budget),
        Budgeted::new(budget),
        Budgeted::new(budget),
    );
    let mut available_in = data.len();
    let mut input_offset = 0;
    let mut total_out = 0;
    loop {
        // A refused room still lends the decoder an empty slice: a stream
        // that ends exactly at its budget ends here.
        let room = output.make_room(1);
        let start = output.len();
        let spare = output.spare_zeroed();
        let mut available_out = spare.len();
        let mut written = 0;
        let result = BrotliDecompressStream(
            &mut available_in,
            &mut input_offset,
            data,
            &mut available_out,
            &mut written,
            spare,
            &mut total_out,
            &mut state,
        );
        output.truncate(start.saturating_add(written));
        match result {
            BrotliResult::ResultSuccess => return Ok(()),
            BrotliResult::NeedsMoreOutput => room?,
            BrotliResult::NeedsMoreInput => return Err(Fault::Broken),
            BrotliResult::ResultFailure => {
                return Err(refusal(&state).map_or(Fault::Broken, Fault::MemoryRefused));
            }
        }
    }
}

/// The decoder's state, its memory drawn from a budget.
type State = BrotliState<Budgeted, Budgeted, Budgeted>;

/// The budget's refusal of the decoder's memory, if one stopped it.
fn refusal(state: &State) -> Option<Exhausted> {
    state
        .alloc_u8
        .refused
        .or(state.alloc_u32.refused)
        .or(state.alloc_hc.refused)
}

/// An allocator of the decoder's cells that reserves each of a budget
/// first, and remembers the budget's refusal.
struct Budgeted {
    budget: Budget,
    refused: Option<Exhausted>,
}

impl Budgeted {
    fn new(budget: &Budget) -> Self {
        Self {
            budget: budget.clone(),
            refused: None,
        }
    }
}

impl<T: Clone + Default> Allocator<T> for Budgeted {
    type AllocatedMemory = Cell<T>;

    fn alloc_cell(&mut self, length: usize) -> Cell<T> {
        let bytes = length
            .checked_mul(size_of::<T>())
            .and_then(|bytes| u64::try_from(bytes).ok())
            .unwrap_or(u64::MAX);
        match self.budget.reserve(bytes) {
            Ok(reservation) => Cell {
                memory: vec![T::default(); length],
                _reservation: Some(reservation),
            },
            Err(refusal) => {
                self.refused = Some(refusal);
                Cell::default()
            }
        }
    }

    fn free_cell(&mut self, _cell: Cell<T>) {}
}

/// One allocation of the decoder, and the reservation that holds it.
struct Cell<T> {
    memory: Vec<T>,
    _reservation: Option<Reservation>,
}

impl<T> Default for Cell<T> {
    fn default() -> Self {
        Self {
            memory: Vec::new(),
            _reservation: None,
        }
    }
}

impl<T> SliceWrapper<T> for Cell<T> {
    fn slice(&self) -> &[T] {
        &self.memory
    }
}

impl<T> SliceWrapperMut<T> for Cell<T> {
    fn slice_mut(&mut self) -> &mut [T] {
        &mut self.memory
    }
}
