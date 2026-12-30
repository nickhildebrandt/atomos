// SPDX-License-Identifier: Apache-2.0

//! Follows `hayro-jpeg2000`: `hayro-jpeg2000/src/j2c/bitplane.rs`; the buffers
//! held of the budget, the scalar reconstruction in place of the SIMD one, the
//! decoding without a strict mode and the segments walked as a code-block's
//! linked list are atomos's own; the refusal of a code-block using more than 31
//! bit-planes is hayro-jpeg2000 pull request 2209, taken after the commit
//! followed.
//!
//! The coefficient bit modelling of T.800 Annex D: a code-block's
//! bit-planes decoded pass by pass -- significance propagation, magnitude
//! refinement and clean-up (D.3) -- with the contexts of Tables D.1 to
//! D.4, the arithmetic decoder or the raw bypass of D.6, and the
//! reconstruction of E.1.1.2.
//!
//! The buffers are sized from the code-block's rectangle, with a padding
//! of one coefficient around it, so that a neighbour of any coefficient
//! decoded is inside them: every index below is within them by that
//! construction, not by what the codestream says.
//!
//! Its fast path, as upstream's, borrows `OpenJPEG`'s idea of packing a stripe
//! column's state into one word.

use atomos_budget::{Budget, HeldVec};

use super::arithmetic::{ArithmeticDecoder, Context};
use super::header::CodeBlockStyle;
use super::structure::{CodeBlock, Segment, SubBandType};
use crate::Error;
use crate::reader::CodestreamReader;

const SIGNIFICANCE_SHIFT: u8 = 7;
const HAS_MAGNITUDE_REFINEMENT_SHIFT: u8 = 6;
const HAS_ZERO_CODING_SHIFT: u8 = 5;
const DECODED_BIT_POSITION_MASK: u8 = 0x1F;
const CLEANUP_SKIP_MASK: u8 = (1 << SIGNIFICANCE_SHIFT) | (1 << HAS_ZERO_CODING_SHIFT);
const REFINEMENT_PASS_MASK: u8 = (1 << SIGNIFICANCE_SHIFT) | (1 << HAS_ZERO_CODING_SHIFT);

/// The most bit-planes a code-block may use: a coefficient holds 31 bits
/// of magnitude beside its sign (T.800 Annex E, equation E-2, as
/// hayro-jpeg2000 pull request 2209 cites it), so a 32nd would land in the
/// sign.
const MAX_BITPLANES: u16 = 31;

/// The padding around the code-block in the buffers.
const PADDING: u32 = 1;

/// The contexts of T.800 Table D.7: nine of zero coding, five of sign
/// coding, three of magnitude refinement, run length and uniform.
const CONTEXTS: usize = 19;

/// The run-length context.
const RUN_LENGTH: usize = 17;

/// The uniform context.
const UNIFORM: usize = 18;

/// The state of the code-block being decoded, its buffers kept from
/// code-block to code-block.
#[derive(Debug)]
pub(crate) struct BitPlaneDecoder {
    coefficient_states: HeldVec<CoefficientState>,
    stripe_flags: HeldVec<u32>,
    neighbour_significances: HeldVec<NeighbourSignificances>,
    coefficients: HeldVec<Coefficient>,
    width: u32,
    padded_width: u32,
    height: u32,
    style: CodeBlockStyle,
    bitplanes: u8,
    max_coding_passes: u8,
    sub_band_type: SubBandType,
    contexts: [Context; CONTEXTS],
    current_bit_position: u8,
    combined_layers: HeldVec<u8>,
    segment_ranges: HeldVec<usize>,
    segment_coding_passes: HeldVec<u8>,
}

impl BitPlaneDecoder {
    /// A decoder whose buffers draw on `budget`.
    pub(crate) fn new(budget: &Budget) -> Self {
        Self {
            coefficient_states: HeldVec::new(budget),
            stripe_flags: HeldVec::new(budget),
            neighbour_significances: HeldVec::new(budget),
            coefficients: HeldVec::new(budget),
            width: 0,
            padded_width: PADDING * 2,
            height: 0,
            style: CodeBlockStyle::default(),
            bitplanes: 0,
            max_coding_passes: 0,
            sub_band_type: SubBandType::LowLow,
            contexts: [Context::default(); CONTEXTS],
            current_bit_position: 0,
            combined_layers: HeldVec::new(budget),
            segment_ranges: HeldVec::new(budget),
            segment_coding_passes: HeldVec::new(budget),
        }
    }

    /// Decodes `code_block`'s passes from its segments, `bitplanes` the
    /// sub-band's (T.800 equation E-2).
    ///
    /// # Errors
    ///
    /// [`Error::TooManyBitplanes`] where the code-block uses more than
    /// [`MAX_BITPLANES`] -- the sub-band's less its zero bit-planes; one
    /// whose sub-band states more but which uses fewer decodes.
    /// [`Error::Stopped`] where the budget refuses its buffers.
    pub(crate) fn decode(
        &mut self,
        code_block: &CodeBlock,
        sub_band_type: SubBandType,
        bitplanes: u16,
        style: CodeBlockStyle,
        segments: &[Segment<'_>],
    ) -> Result<(), Error> {
        self.reset(code_block, sub_band_type, style, bitplanes)?;
        self.gather(code_block, segments)?;
        self.decode_passes(code_block);
        Ok(())
    }

    /// Each row of the decoded code-block: its coefficients and states.
    pub(crate) fn coefficient_rows(
        &self,
    ) -> impl Iterator<Item = (&[Coefficient], &[CoefficientState])> {
        let width = self.width as usize;
        let padded = self.padded_width as usize;
        let padding = PADDING as usize;
        self.coefficients
            .chunks_exact(padded)
            .zip(self.coefficient_states.chunks_exact(padded))
            .skip(padding)
            .take(self.height as usize)
            .map(move |(coefficients, states)| {
                (
                    &coefficients[padding..padding + width],
                    &states[padding..padding + width],
                )
            })
    }

    fn reset(
        &mut self,
        code_block: &CodeBlock,
        sub_band_type: SubBandType,
        style: CodeBlockStyle,
        bitplanes: u16,
    ) -> Result<(), Error> {
        // Missing bit-planes beyond the total leave none, as in the file of
        // OpenJPEG issue 399 (<https://github.com/uclouvain/openjpeg/issues/399>).
        let used = bitplanes.saturating_sub(u16::from(code_block.missing_bitplanes));
        let used = u8::try_from(used)
            .ok()
            .filter(|_| used <= MAX_BITPLANES)
            .ok_or(Error::TooManyBitplanes)?;
        let (width, height) = (code_block.rectangle.width(), code_block.rectangle.height());
        let padded_width = width + PADDING * 2;
        let padded_height = height + PADDING * 2;
        let count = padded_width as usize * padded_height as usize;
        self.coefficients.clear();
        self.coefficients.resize(count, Coefficient::default())?;
        self.neighbour_significances.clear();
        self.neighbour_significances
            .resize(count, NeighbourSignificances::default())?;
        self.coefficient_states.clear();
        self.coefficient_states
            .resize(count, CoefficientState::default())?;
        self.stripe_flags.clear();
        self.stripe_flags
            .resize((height.div_ceil(4) + 2) as usize * padded_width as usize, 0)?;
        self.width = width;
        self.padded_width = padded_width;
        self.height = height;
        self.sub_band_type = sub_band_type;
        self.style = style;
        self.reset_contexts();
        self.bitplanes = used;
        self.max_coding_passes = if self.bitplanes == 0 {
            0
        } else {
            1 + 3 * (self.bitplanes - 1)
        };
        Ok(())
    }

    /// Joins the code-block's segments of every layer into one run of
    /// bytes, noting where each codeword segment starts and the passes
    /// before it.
    fn gather(&mut self, code_block: &CodeBlock, segments: &[Segment<'_>]) -> Result<(), Error> {
        self.combined_layers.clear();
        self.segment_ranges.clear();
        self.segment_coding_passes.clear();
        // Fenceposts: segment `i` spans entries `i..i + 1`.
        self.segment_ranges.push(0)?;
        self.segment_coding_passes.push(0)?;
        let mut last_segment = 0;
        let mut coding_passes: u8 = 0;
        // The code-block's segments, layer by layer, each linked to a
        // later one.
        let mut next = code_block.segments.map(|(first, _)| first);
        while let Some(segment) = next.and_then(|index| segments.get(index)) {
            if segment.index != last_segment {
                self.segment_ranges.push(self.combined_layers.len())?;
                self.segment_coding_passes.push(coding_passes)?;
                last_segment = segment.index;
            }
            self.combined_layers.extend_from_slice(segment.data)?;
            coding_passes = coding_passes.saturating_add(segment.coding_passes);
            next = segment.next.filter(|later| Some(*later) > next);
        }
        self.segment_ranges.push(self.combined_layers.len())?;
        self.segment_coding_passes.push(coding_passes)?;
        Ok(())
    }

    /// Decodes the passes: in one arithmetic codeword where every pass
    /// continues the last, else segment by segment, each arithmetic or
    /// raw (T.800 D.6).
    fn decode_passes(&mut self, code_block: &CodeBlock) {
        // The bytes are taken out while the passes borrow the decoder, and
        // put back, still held, after.
        let combined = std::mem::replace(&mut self.combined_layers, HeldVec::unheld());
        let normal =
            !self.style.selective_arithmetic_coding_bypass && !self.style.termination_on_each_pass;
        if normal {
            let mut decoder = ArithmeticDecoder::new(&combined);
            let end = code_block.coding_passes.min(self.max_coding_passes);
            if self.can_use_fast_path() {
                fast_path::handle_coding_passes(0, end, self, &mut decoder);
            } else {
                handle_coding_passes(0, end, self, &mut decoder);
            }
        } else {
            let fences = self
                .segment_ranges
                .windows(2)
                .zip(self.segment_coding_passes.windows(2))
                .map(|(range, passes)| (range[0]..range[1], passes[0], passes[1]))
                .collect::<Vec<_>>();
            for (range, start, end) in fences {
                let end = end.min(self.max_coding_passes);
                let data = combined.get(range).unwrap_or_default();
                // T.800 Table D.9: with bypass, the passes after the tenth
                // are raw but every third, the clean-up pass.
                let arithmetic =
                    !self.style.selective_arithmetic_coding_bypass || start <= 9 || start % 3 == 0;
                if arithmetic {
                    handle_coding_passes(start, end, self, &mut ArithmeticDecoder::new(data));
                } else {
                    handle_coding_passes(
                        start,
                        end,
                        self,
                        &mut BypassDecoder(CodestreamReader::new(data)),
                    );
                }
            }
        }
        self.combined_layers = combined;
    }

    fn can_use_fast_path(&self) -> bool {
        self.height.is_multiple_of(4) && !self.style.vertically_causal_context
    }

    fn set_sign(&mut self, position: Position, sign: u8) {
        self.coefficients[position.index(self.padded_width)].set_sign(sign);
    }

    fn reset_contexts(&mut self) {
        // T.800 Table D.7: all at state 0 but three.
        for context in &mut self.contexts {
            context.reset_to(0);
        }
        self.contexts[0].reset_to(4);
        self.contexts[RUN_LENGTH].reset_to(3);
        self.contexts[UNIFORM].reset_to(46);
    }

    fn reset_for_next_bitplane(&mut self) {
        for state in self.coefficient_states.iter_mut() {
            state.set_zero_coded(0);
        }
    }

    fn is_significant(&self, position: Position) -> bool {
        self.coefficient_states[position.index(self.padded_width)].is_significant()
    }

    fn set_significant(&mut self, position: Position) {
        let width = self.padded_width;
        let state = &mut self.coefficient_states[position.index(width)];
        state.set_significant();
        state.set_decoded_bit_position(self.current_bit_position);
        let neighbours = &mut self.neighbour_significances;
        neighbours[position.top_left().index(width)].0 |= BOTTOM_RIGHT;
        neighbours[position.top().index(width)].0 |= BOTTOM;
        neighbours[position.top_right().index(width)].0 |= BOTTOM_LEFT;
        neighbours[position.left().index(width)].0 |= RIGHT;
        neighbours[position.right().index(width)].0 |= LEFT;
        neighbours[position.bottom_left().index(width)].0 |= TOP_RIGHT;
        neighbours[position.bottom().index(width)].0 |= TOP;
        neighbours[position.bottom_right().index(width)].0 |= TOP_LEFT;
    }

    fn set_zero_coded(&mut self, position: Position) {
        self.coefficient_states[position.index(self.padded_width)].set_zero_coded(1);
    }

    fn set_magnitude_refined(&mut self, position: Position) {
        let state = &mut self.coefficient_states[position.index(self.padded_width)];
        state.set_magnitude_refined();
        state.set_decoded_bit_position(self.current_bit_position);
    }

    fn magnitude_refinement(&self, position: Position) -> u8 {
        self.coefficient_states[position.index(self.padded_width)].magnitude_refinement()
    }

    fn should_decode_cleanup(&self, position: Position) -> bool {
        self.coefficient_states[position.index(self.padded_width)].should_decode_cleanup()
    }

    fn should_decode_refinement(&self, position: Position) -> bool {
        self.coefficient_states[position.index(self.padded_width)].should_decode_refinement()
    }

    fn push_magnitude_bit(&mut self, position: Position, bit: u32) {
        let index = position.index(self.padded_width);
        self.coefficients[index].push_bit_at(bit, self.current_bit_position);
    }

    fn sign(&self, position: Position) -> u8 {
        u8::from(self.coefficients[position.index(self.padded_width)].sign() == 1)
    }

    /// Whether the coefficient below `position` is in the next stripe.
    fn neighbour_in_next_stripe(&self, position: Position) -> bool {
        let below = position.bottom();
        below.real_y() < self.height && (below.real_y() >> 2) > (position.real_y() >> 2)
    }

    /// The significance of the eight neighbours; with the vertically
    /// causal context, those of the next stripe count as insignificant
    /// (T.800 D.7).
    fn neighbourhood_significances(&self, position: Position) -> u8 {
        let neighbours = self.neighbour_significances[position.index(self.padded_width)];
        if self.style.vertically_causal_context && self.neighbour_in_next_stripe(position) {
            neighbours.0 & 0b1111_0100
        } else {
            neighbours.0
        }
    }

    /// Starts pass `coding_pass`'s bit-plane: the first pass is a
    /// clean-up of the most significant bit-plane, then three passes a
    /// bit-plane.
    fn start_pass(&mut self, coding_pass: u8) {
        let bitplane = coding_pass.div_ceil(3);
        self.current_bit_position = self.bitplanes.saturating_sub(1 + bitplane);
    }
}

/// A coefficient: its magnitude's bits and, in the top bit, its sign.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct Coefficient(u32);

impl Coefficient {
    /// The coefficient's value before dequantisation (T.800 E.1.1.2): the
    /// bits decoded with a half of the first bit not decoded, where any
    /// is decoded or the wavelet is irreversible; shifted down by the
    /// region's shift where its magnitude was scaled up (H.1).
    pub(crate) fn reconstructed(
        self,
        state: CoefficientState,
        irreversible: bool,
        roi_shift: u8,
    ) -> f32 {
        let mut magnitude = self.0 & !0x8000_0000;
        let mut bit_position = state.decoded_bit_position();
        let roi_magnitude = magnitude.checked_shr(u32::from(roi_shift)).unwrap_or(0);
        if roi_shift != 0 && roi_magnitude != 0 {
            magnitude = roi_magnitude;
            bit_position = bit_position.saturating_sub(roi_shift);
        }
        let signed = i64::from(magnitude) * if self.sign() == 1 { -1 } else { 1 };
        #[expect(
            clippy::cast_precision_loss,
            reason = "a magnitude of 31 bits, rounded to the f32 the planes hold"
        )]
        let value = signed as f32;
        if signed != 0 && (irreversible || bit_position != 0) {
            // A half of 2 to the bit position, which is at most 31: the
            // exponent field of an f32 holds it exactly.
            let offset = 0.5 * f32::from_bits((u32::from(bit_position) + 127) << 23);
            return value + if signed > 0 { offset } else { -offset };
        }
        value
    }

    fn set_sign(&mut self, sign: u8) {
        self.0 |= u32::from(sign) << 31;
    }

    fn sign(self) -> u32 {
        self.0 >> 31
    }

    fn push_bit_at(&mut self, bit: u32, position: u8) {
        self.0 |= bit << position;
    }
}

/// A coefficient's state: significant, refined, coded in this
/// bit-plane's significance pass, and the bit-plane it was last decoded
/// in.
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct CoefficientState(u8);

impl CoefficientState {
    fn set_significant(&mut self) {
        self.0 |= 1 << SIGNIFICANCE_SHIFT;
    }

    fn set_zero_coded(&mut self, value: u8) {
        self.0 &= !(1 << HAS_ZERO_CODING_SHIFT);
        self.0 |= value << HAS_ZERO_CODING_SHIFT;
    }

    fn set_magnitude_refined(&mut self) {
        self.0 |= 1 << HAS_MAGNITUDE_REFINEMENT_SHIFT;
    }

    fn set_decoded_bit_position(&mut self, position: u8) {
        self.0 = (self.0 & !DECODED_BIT_POSITION_MASK) | (position & DECODED_BIT_POSITION_MASK);
    }

    fn decoded_bit_position(self) -> u8 {
        self.0 & DECODED_BIT_POSITION_MASK
    }

    fn is_significant(self) -> bool {
        (self.0 >> SIGNIFICANCE_SHIFT) & 1 == 1
    }

    fn magnitude_refinement(self) -> u8 {
        (self.0 >> HAS_MAGNITUDE_REFINEMENT_SHIFT) & 1
    }

    fn should_decode_cleanup(self) -> bool {
        self.0 & CLEANUP_SKIP_MASK == 0
    }

    fn should_decode_refinement(self) -> bool {
        self.0 & REFINEMENT_PASS_MASK == 1 << SIGNIFICANCE_SHIFT
    }
}

/// Writes a row of reconstructed, dequantised coefficients (T.800
/// E.1.1.2) to `output`.
pub(crate) fn reconstruct_row<'a>(
    output: impl Iterator<Item = &'a mut f32>,
    coefficients: &[Coefficient],
    states: &[CoefficientState],
    irreversible: bool,
    roi_shift: u8,
    step: f32,
) {
    for ((output, coefficient), state) in output.zip(coefficients).zip(states) {
        *output = coefficient.reconstructed(*state, irreversible, roi_shift) * step;
    }
}

fn handle_coding_passes(
    start: u8,
    end: u8,
    block: &mut BitPlaneDecoder,
    decoder: &mut impl BitDecoder,
) {
    for coding_pass in start..end {
        block.start_pass(coding_pass);
        match coding_pass % 3 {
            0 => {
                cleanup_pass(block, decoder);
                if block.style.segmentation_symbols {
                    // The segmentation symbol 1010 (T.800 D.5) is read and,
                    // as PDF readers do, not held to its value.
                    for _ in 0..4 {
                        decoder.read_bit(&mut block.contexts[UNIFORM]);
                    }
                }
                block.reset_for_next_bitplane();
            }
            1 => significance_propagation_pass(block, decoder),
            _ => magnitude_refinement_pass(block, decoder),
        }
        if block.style.reset_context_probabilities {
            block.reset_contexts();
        }
    }
}

// The neighbours' bits; the direct neighbours on the even bits, so that
// one mask takes them (sign coding, T.800 Table D.3).
const TOP_LEFT: u8 = 1 << 7;
const TOP: u8 = 1 << 6;
const TOP_RIGHT: u8 = 1 << 5;
const LEFT: u8 = 1 << 4;
const BOTTOM_LEFT: u8 = 1 << 3;
const RIGHT: u8 = 1 << 2;
const BOTTOM_RIGHT: u8 = 1 << 1;
const BOTTOM: u8 = 1;

/// The significance of a coefficient's eight neighbours.
#[derive(Debug, Clone, Copy, Default)]
struct NeighbourSignificances(u8);

/// The clean-up pass (T.800 D.3.4), with its run-length coding of four
/// insignificant coefficients of a stripe column.
fn cleanup_pass(block: &mut BitPlaneDecoder, decoder: &mut impl BitDecoder) {
    for_each_position(block.width, block.height, |position| {
        if !block.should_decode_cleanup(*position) {
            return;
        }
        let run_length = position.real_y() % 4 == 0
            && block.height - position.real_y() >= 4
            && (0..4).all(|below| {
                block.neighbourhood_significances(Position {
                    x: position.x,
                    y: position.y + below,
                }) == 0
            });
        let bit = if run_length {
            if decoder.read_bit(&mut block.contexts[RUN_LENGTH]) == 0 {
                position.y += 3;
                return;
            }
            let high = decoder.read_bit(&mut block.contexts[UNIFORM]);
            let low = decoder.read_bit(&mut block.contexts[UNIFORM]);
            position.y += (high << 1) | low;
            1
        } else {
            let label = zero_coding_label(*position, block);
            decoder.read_bit(&mut block.contexts[usize::from(label)])
        };
        if bit == 1 {
            block.push_magnitude_bit(*position, bit);
            decode_sign_bit(*position, block, decoder);
            block.set_significant(*position);
        }
    });
}

/// The significance propagation pass (T.800 D.3.1).
fn significance_propagation_pass(block: &mut BitPlaneDecoder, decoder: &mut impl BitDecoder) {
    for_each_position(block.width, block.height, |position| {
        let position = *position;
        if !block.is_significant(position) && block.neighbourhood_significances(position) != 0 {
            let label = zero_coding_label(position, block);
            let bit = decoder.read_bit(&mut block.contexts[usize::from(label)]);
            block.set_zero_coded(position);
            if bit == 1 {
                block.push_magnitude_bit(position, bit);
                decode_sign_bit(position, block, decoder);
                block.set_significant(position);
            }
        }
    });
}

/// The magnitude refinement pass (T.800 D.3.3).
fn magnitude_refinement_pass(block: &mut BitPlaneDecoder, decoder: &mut impl BitDecoder) {
    for_each_position(block.width, block.height, |position| {
        let position = *position;
        if block.should_decode_refinement(position) {
            let label = magnitude_refinement_label(position, block);
            let bit = decoder.read_bit(&mut block.contexts[usize::from(label)]);
            if bit == 1 {
                block.push_magnitude_bit(position, bit);
            }
            block.set_magnitude_refined(position);
        }
    });
}

/// Visits the code-block in stripes of four rows, column by column
/// (T.800 D.1); the action may move the position down within its stripe.
fn for_each_position(width: u32, height: u32, mut action: impl FnMut(&mut Position)) {
    for base_row in (0..height).step_by(4) {
        for x in 0..width {
            let mut position = Position::new(x, base_row);
            while position.real_y() < (base_row + 4).min(height) {
                action(&mut position);
                position.y += 1;
            }
        }
    }
}

/// The sign coding contexts and XOR bits of T.800 Tables D.2 and D.3,
/// by the significances and signs of the four direct neighbours.
#[rustfmt::skip]
const SIGN_CONTEXT_LOOKUP: [(u8, u8); 256] = [
    (9,0), (10,0), (10,1), (0,0), (12,0), (13,0), (11,0), (0,0), (12,1), (11,1),
    (13,1), (0,0), (0,0), (0,0), (0,0), (0,0), (12,0), (13,0), (11,0), (0,0),
    (12,0), (13,0), (11,0), (0,0), (9,0), (10,0), (10,1), (0,0), (0,0), (0,0),
    (0,0), (0,0), (12,1), (11,1), (13,1), (0,0), (9,0), (10,0), (10,1), (0,0),
    (12,1), (11,1), (13,1), (0,0), (0,0), (0,0), (0,0), (0,0), (0,0), (0,0),
    (0,0), (0,0), (0,0), (0,0), (0,0), (0,0), (0,0), (0,0), (0,0), (0,0), (0,0),
    (0,0), (0,0), (0,0), (10,0), (10,0), (9,0), (0,0), (13,0), (13,0), (12,0),
    (0,0), (11,1), (11,1), (12,1), (0,0), (0,0), (0,0), (0,0), (0,0), (13,0),
    (13,0), (12,0), (0,0), (13,0), (13,0), (12,0), (0,0), (10,0), (10,0), (9,0),
    (0,0), (0,0), (0,0), (0,0), (0,0), (11,1), (11,1), (12,1), (0,0), (10,0),
    (10,0), (9,0), (0,0), (11,1), (11,1), (12,1), (0,0), (0,0), (0,0), (0,0),
    (0,0), (0,0), (0,0), (0,0), (0,0), (0,0), (0,0), (0,0), (0,0), (0,0), (0,0),
    (0,0), (0,0), (0,0), (0,0), (0,0), (0,0), (10,1), (9,0), (10,1), (0,0),
    (11,0), (12,0), (11,0), (0,0), (13,1), (12,1), (13,1), (0,0), (0,0), (0,0),
    (0,0), (0,0), (11,0), (12,0), (11,0), (0,0), (11,0), (12,0), (11,0), (0,0),
    (10,1), (9,0), (10,1), (0,0), (0,0), (0,0), (0,0), (0,0), (13,1), (12,1),
    (13,1), (0,0), (10,1), (9,0), (10,1), (0,0), (13,1), (12,1), (13,1), (0,0),
    (0,0), (0,0), (0,0), (0,0), (0,0), (0,0), (0,0), (0,0), (0,0), (0,0), (0,0),
    (0,0), (0,0), (0,0), (0,0), (0,0), (0,0), (0,0), (0,0), (0,0), (0,0), (0,0),
    (0,0), (0,0), (0,0), (0,0), (0,0), (0,0), (0,0), (0,0), (0,0), (0,0), (0,0),
    (0,0), (0,0), (0,0), (0,0), (0,0), (0,0), (0,0), (0,0), (0,0), (0,0), (0,0),
    (0,0), (0,0), (0,0), (0,0), (0,0), (0,0), (0,0), (0,0), (0,0), (0,0), (0,0),
    (0,0), (0,0), (0,0), (0,0), (0,0), (0,0), (0,0), (0,0), (0,0), (0,0), (0,0),
    (0,0), (0,0), (0,0), (0,0), (0,0), (0,0), (0,0), (0,0), (0,0), (0,0), (0,0),
    (0,0), (0,0), (0,0), (0,0), (0,0), (0,0), (0,0),
];

/// The zero coding contexts of T.800 Table D.1 for the LL and LH bands,
/// by the neighbours' significance byte.
#[rustfmt::skip]
const ZERO_CONTEXT_LL_LH: [u8; 256] = [
    0, 3, 1, 3, 5, 7, 6, 7, 1, 3, 2, 3, 6, 7, 6, 7, 5, 7, 6, 7, 8, 8, 8, 8, 6,
    7, 6, 7, 8, 8, 8, 8, 1, 3, 2, 3, 6, 7, 6, 7, 2, 3, 2, 3, 6, 7, 6, 7, 6, 7,
    6, 7, 8, 8, 8, 8, 6, 7, 6, 7, 8, 8, 8, 8, 3, 4, 3, 4, 7, 7, 7, 7, 3, 4, 3,
    4, 7, 7, 7, 7, 7, 7, 7, 7, 8, 8, 8, 8, 7, 7, 7, 7, 8, 8, 8, 8, 3, 4, 3, 4,
    7, 7, 7, 7, 3, 4, 3, 4, 7, 7, 7, 7, 7, 7, 7, 7, 8, 8, 8, 8, 7, 7, 7, 7, 8,
    8, 8, 8, 1, 3, 2, 3, 6, 7, 6, 7, 2, 3, 2, 3, 6, 7, 6, 7, 6, 7, 6, 7, 8, 8,
    8, 8, 6, 7, 6, 7, 8, 8, 8, 8, 2, 3, 2, 3, 6, 7, 6, 7, 2, 3, 2, 3, 6, 7, 6,
    7, 6, 7, 6, 7, 8, 8, 8, 8, 6, 7, 6, 7, 8, 8, 8, 8, 3, 4, 3, 4, 7, 7, 7, 7,
    3, 4, 3, 4, 7, 7, 7, 7, 7, 7, 7, 7, 8, 8, 8, 8, 7, 7, 7, 7, 8, 8, 8, 8, 3,
    4, 3, 4, 7, 7, 7, 7, 3, 4, 3, 4, 7, 7, 7, 7, 7, 7, 7, 7, 8, 8, 8, 8, 7, 7,
    7, 7, 8, 8, 8, 8,
];

/// The zero coding contexts of T.800 Table D.1 for the HL band.
#[rustfmt::skip]
const ZERO_CONTEXT_HL: [u8; 256] = [
    0, 5, 1, 6, 3, 7, 3, 7, 1, 6, 2, 6, 3, 7, 3, 7, 3, 7, 3, 7, 4, 7, 4, 7, 3,
    7, 3, 7, 4, 7, 4, 7, 1, 6, 2, 6, 3, 7, 3, 7, 2, 6, 2, 6, 3, 7, 3, 7, 3, 7,
    3, 7, 4, 7, 4, 7, 3, 7, 3, 7, 4, 7, 4, 7, 5, 8, 6, 8, 7, 8, 7, 8, 6, 8, 6,
    8, 7, 8, 7, 8, 7, 8, 7, 8, 7, 8, 7, 8, 7, 8, 7, 8, 7, 8, 7, 8, 6, 8, 6, 8,
    7, 8, 7, 8, 6, 8, 6, 8, 7, 8, 7, 8, 7, 8, 7, 8, 7, 8, 7, 8, 7, 8, 7, 8, 7,
    8, 7, 8, 1, 6, 2, 6, 3, 7, 3, 7, 2, 6, 2, 6, 3, 7, 3, 7, 3, 7, 3, 7, 4, 7,
    4, 7, 3, 7, 3, 7, 4, 7, 4, 7, 2, 6, 2, 6, 3, 7, 3, 7, 2, 6, 2, 6, 3, 7, 3,
    7, 3, 7, 3, 7, 4, 7, 4, 7, 3, 7, 3, 7, 4, 7, 4, 7, 6, 8, 6, 8, 7, 8, 7, 8,
    6, 8, 6, 8, 7, 8, 7, 8, 7, 8, 7, 8, 7, 8, 7, 8, 7, 8, 7, 8, 7, 8, 7, 8, 6,
    8, 6, 8, 7, 8, 7, 8, 6, 8, 6, 8, 7, 8, 7, 8, 7, 8, 7, 8, 7, 8, 7, 8, 7, 8,
    7, 8, 7, 8, 7, 8,
];

/// The zero coding contexts of T.800 Table D.1 for the HH band.
#[rustfmt::skip]
const ZERO_CONTEXT_HH: [u8; 256] = [
    0, 1, 3, 4, 1, 2, 4, 5, 3, 4, 6, 7, 4, 5, 7, 7, 1, 2, 4, 5, 2, 2, 5, 5, 4,
    5, 7, 7, 5, 5, 7, 7, 3, 4, 6, 7, 4, 5, 7, 7, 6, 7, 8, 8, 7, 7, 8, 8, 4, 5,
    7, 7, 5, 5, 7, 7, 7, 7, 8, 8, 7, 7, 8, 8, 1, 2, 4, 5, 2, 2, 5, 5, 4, 5, 7,
    7, 5, 5, 7, 7, 2, 2, 5, 5, 2, 2, 5, 5, 5, 5, 7, 7, 5, 5, 7, 7, 4, 5, 7, 7,
    5, 5, 7, 7, 7, 7, 8, 8, 7, 7, 8, 8, 5, 5, 7, 7, 5, 5, 7, 7, 7, 7, 8, 8, 7,
    7, 8, 8, 3, 4, 6, 7, 4, 5, 7, 7, 6, 7, 8, 8, 7, 7, 8, 8, 4, 5, 7, 7, 5, 5,
    7, 7, 7, 7, 8, 8, 7, 7, 8, 8, 6, 7, 8, 8, 7, 7, 8, 8, 8, 8, 8, 8, 8, 8, 8,
    8, 7, 7, 8, 8, 7, 7, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 4, 5, 7, 7, 5, 5, 7, 7,
    7, 7, 8, 8, 7, 7, 8, 8, 5, 5, 7, 7, 5, 5, 7, 7, 7, 7, 8, 8, 7, 7, 8, 8, 7,
    7, 8, 8, 7, 7, 8, 8, 8, 8, 8, 8, 8, 8, 8, 8, 7, 7, 8, 8, 7, 7, 8, 8, 8, 8,
    8, 8, 8, 8, 8, 8,
];

/// Decodes the sign of the coefficient at `position` (T.800 D.3.2): its
/// context and XOR bit from the direct neighbours, no XOR where raw.
fn decode_sign_bit<T: BitDecoder>(
    position: Position,
    block: &mut BitPlaneDecoder,
    decoder: &mut T,
) {
    let significances = block.neighbourhood_significances(position) & 0b0101_0101;
    let left = block.sign(position.left());
    let right = block.sign(position.right());
    let top = block.sign(position.top());
    let bottom =
        if block.style.vertically_causal_context && block.neighbour_in_next_stripe(position) {
            0
        } else {
            block.sign(position.bottom())
        };
    let signs = (top << 6) | (left << 4) | (right << 2) | bottom;
    let merged = ((significances & signs) << 1) | (significances & !signs);
    let (label, xor) = SIGN_CONTEXT_LOOKUP[usize::from(merged)];
    let bit = decoder.read_bit(&mut block.contexts[usize::from(label)]);
    let sign = if T::IS_BYPASS {
        bit
    } else {
        bit ^ u32::from(xor)
    };
    block.set_sign(position, u8::from(sign == 1));
}

/// The zero coding context of `position` (T.800 Table D.1).
fn zero_coding_label(position: Position, block: &BitPlaneDecoder) -> u8 {
    let neighbours = usize::from(block.neighbourhood_significances(position));
    match block.sub_band_type {
        SubBandType::LowLow | SubBandType::LowHigh => ZERO_CONTEXT_LL_LH[neighbours],
        SubBandType::HighLow => ZERO_CONTEXT_HL[neighbours],
        SubBandType::HighHigh => ZERO_CONTEXT_HH[neighbours],
    }
}

/// The magnitude refinement context of `position` (T.800 Table D.4).
fn magnitude_refinement_label(position: Position, block: &BitPlaneDecoder) -> u8 {
    let refined = block.magnitude_refinement(position) * 16;
    let first = 14 + block.neighbourhood_significances(position).min(1);
    refined.max(first)
}

/// A place in the padded buffers.
#[derive(Debug, Clone, Copy)]
struct Position {
    x: u32,
    y: u32,
}

impl Position {
    /// The coefficient at (`x`, `y`) of the code-block.
    fn new(x: u32, y: u32) -> Self {
        Self {
            x: x + PADDING,
            y: y + PADDING,
        }
    }

    fn left(self) -> Self {
        Self {
            x: self.x - 1,
            y: self.y,
        }
    }

    fn right(self) -> Self {
        Self {
            x: self.x + 1,
            y: self.y,
        }
    }

    fn top(self) -> Self {
        Self {
            x: self.x,
            y: self.y - 1,
        }
    }

    fn bottom(self) -> Self {
        Self {
            x: self.x,
            y: self.y + 1,
        }
    }

    fn top_left(self) -> Self {
        self.top().left()
    }

    fn top_right(self) -> Self {
        self.top().right()
    }

    fn bottom_left(self) -> Self {
        self.bottom().left()
    }

    fn bottom_right(self) -> Self {
        self.bottom().right()
    }

    /// The row in the code-block.
    fn real_y(self) -> u32 {
        self.y - PADDING
    }

    fn index(self, padded_width: u32) -> usize {
        self.x as usize + self.y as usize * padded_width as usize
    }
}

/// A source of decisions: the arithmetic decoder, or the raw bits of the
/// bypass.
trait BitDecoder {
    const IS_BYPASS: bool;

    fn read_bit(&mut self, context: &mut Context) -> u32;
}

impl BitDecoder for ArithmeticDecoder<'_> {
    const IS_BYPASS: bool = false;

    fn read_bit(&mut self, context: &mut Context) -> u32 {
        Self::read_bit(self, context)
    }
}

/// The raw bits of a bypassed pass (T.800 D.6), padded with ones where
/// they end, as the arithmetic decoder pads with 0xFF.
struct BypassDecoder<'a>(CodestreamReader<'a>);

impl BitDecoder for BypassDecoder<'_> {
    const IS_BYPASS: bool = true;

    fn read_bit(&mut self, _: &mut Context) -> u32 {
        self.0.read_bits_with_stuffing(1).unwrap_or(1)
    }
}

/// The passes of a code-block whose height is a multiple of four and
/// whose context is not vertically causal, a stripe column's state packed
/// into one word, as `OpenJPEG` packs it.
mod fast_path {
    use super::{
        ArithmeticDecoder, BitPlaneDecoder, PADDING, RUN_LENGTH, SIGN_CONTEXT_LOOKUP, SubBandType,
        UNIFORM, ZERO_CONTEXT_HH, ZERO_CONTEXT_HL, ZERO_CONTEXT_LL_LH,
    };

    /// Decodes passes `start` to `end` as [`super::handle_coding_passes`]
    /// does.
    pub(super) fn handle_coding_passes(
        start: u8,
        end: u8,
        block: &mut BitPlaneDecoder,
        decoder: &mut ArithmeticDecoder<'_>,
    ) {
        for coding_pass in start..end {
            block.start_pass(coding_pass);
            match coding_pass % 3 {
                0 => {
                    cleanup_pass(block, decoder);
                    if block.style.segmentation_symbols {
                        for _ in 0..4 {
                            decoder.read_bit(&mut block.contexts[UNIFORM]);
                        }
                    }
                    for flags in block.stripe_flags.iter_mut() {
                        *flags &= !FLAG_ZERO_CODED_ALL;
                    }
                }
                1 => significance_propagation_pass(block, decoder),
                _ => magnitude_refinement_pass(block, decoder),
            }
            if block.style.reset_context_probabilities {
                block.reset_contexts();
            }
        }
    }

    // Lane n's flags are the ones below shifted by 3n; bits 18 and 31:
    // the signs above and below the stripe.
    const FLAGS_PER_COEFFICIENT: u32 = 3;
    const LAST_COEFFICIENT_SHIFT: u32 = 3 * FLAGS_PER_COEFFICIENT;

    const FLAG_SIGNIFICANT_TOP_LEFT: u32 = 1 << 0;
    const FLAG_SIGNIFICANT_TOP: u32 = 1 << 1;
    const FLAG_SIGNIFICANT_TOP_RIGHT: u32 = 1 << 2;
    const FLAG_SIGNIFICANT_LEFT: u32 = 1 << 3;
    const FLAG_SIGNIFICANT_THIS: u32 = 1 << 4;
    const FLAG_SIGNIFICANT_RIGHT: u32 = 1 << 5;
    const FLAG_SIGNIFICANT_BOTTOM_LEFT: u32 = 1 << 6;
    const FLAG_SIGNIFICANT_BOTTOM: u32 = 1 << 7;
    const FLAG_SIGNIFICANT_BOTTOM_RIGHT: u32 = 1 << 8;
    const FLAG_SIGNIFICANT_NEIGHBOURS: u32 = FLAG_SIGNIFICANT_TOP_LEFT
        | FLAG_SIGNIFICANT_TOP
        | FLAG_SIGNIFICANT_TOP_RIGHT
        | FLAG_SIGNIFICANT_LEFT
        | FLAG_SIGNIFICANT_RIGHT
        | FLAG_SIGNIFICANT_BOTTOM_LEFT
        | FLAG_SIGNIFICANT_BOTTOM
        | FLAG_SIGNIFICANT_BOTTOM_RIGHT;

    const FLAG_SIGN_TOP_STRIPE_SHIFT: u32 = 18;
    const FLAG_SIGN_THIS_SHIFT: u32 = 19;
    const FLAG_MAGNITUDE_REFINED_THIS: u32 = 1 << 20;
    const FLAG_ZERO_CODED_THIS: u32 = 1 << 21;
    const FLAG_SIGN_BOTTOM_THIS_SHIFT: u32 = 22;
    const FLAG_SIGN_BOTTOM_STRIPE_SHIFT: u32 = 31;
    const FLAG_ZERO_CODED_ALL: u32 = (1 << 21) | (1 << 24) | (1 << 27) | (1 << 30);

    const SIGN_CONTEXT_STRIPE_LOOKUP: [(u8, u8); 256] = build_sign_context_lookup();
    const ZERO_CONTEXT_LL_LH_STRIPE: [u8; 512] = build_zero_context_lookup(ZERO_CONTEXT_LL_LH);
    const ZERO_CONTEXT_HL_STRIPE: [u8; 512] = build_zero_context_lookup(ZERO_CONTEXT_HL);
    const ZERO_CONTEXT_HH_STRIPE: [u8; 512] = build_zero_context_lookup(ZERO_CONTEXT_HH);

    /// A stripe column: where its flags and first coefficient are, its
    /// flags, and the step from one row to the next.
    #[derive(Clone, Copy)]
    struct StripeColumn {
        flag_index: usize,
        coefficient_index: usize,
        flags: u32,
        stride: usize,
    }

    impl StripeColumn {
        fn coefficient(self, in_stripe: u32) -> usize {
            self.coefficient_index + in_stripe as usize * self.stride
        }
    }

    fn cleanup_pass(block: &mut BitPlaneDecoder, decoder: &mut ArithmeticDecoder<'_>) {
        let zero_contexts = zero_context_lookup(block.sub_band_type);
        for_each_stripe_column(block, |block, column| {
            let mut flags = column.flags;
            if flags == 0 {
                // All four insignificant, with insignificant neighbours:
                // run-length coding (T.800 D.3.4).
                if decoder.read_bit(&mut block.contexts[RUN_LENGTH]) == 1 {
                    let high = decoder.read_bit(&mut block.contexts[UNIFORM]);
                    let low = decoder.read_bit(&mut block.contexts[UNIFORM]);
                    let first = (high << 1) | low;
                    for in_stripe in first..4 {
                        cleanup_coefficient(
                            block,
                            decoder,
                            zero_contexts,
                            column,
                            &mut flags,
                            in_stripe,
                            false,
                            in_stripe == first,
                        );
                    }
                }
            } else {
                for in_stripe in 0..4 {
                    cleanup_coefficient(
                        block,
                        decoder,
                        zero_contexts,
                        column,
                        &mut flags,
                        in_stripe,
                        true,
                        false,
                    );
                }
            }
            flags & !FLAG_ZERO_CODED_ALL
        });
    }

    #[expect(
        clippy::too_many_arguments,
        reason = "the coefficient's place, its column's state and how it is reached, as upstream passes them"
    )]
    fn cleanup_coefficient(
        block: &mut BitPlaneDecoder,
        decoder: &mut ArithmeticDecoder<'_>,
        zero_contexts: &[u8; 512],
        column: StripeColumn,
        flags: &mut u32,
        in_stripe: u32,
        check_flags: bool,
        known_significant: bool,
    ) {
        let shift = in_stripe * FLAGS_PER_COEFFICIENT;
        if check_flags && *flags & ((FLAG_SIGNIFICANT_THIS | FLAG_ZERO_CODED_THIS) << shift) != 0 {
            return;
        }
        if !known_significant {
            let label = zero_contexts[((*flags >> shift) & FLAG_SIGNIFICANT_NEIGHBOURS) as usize];
            if decoder.read_bit(&mut block.contexts[usize::from(label)]) == 0 {
                return;
            }
        }
        let index = column.coefficient(in_stripe);
        block.coefficients[index].push_bit_at(1, block.current_bit_position);
        let sign = decode_sign_bit(block, decoder, column, *flags, in_stripe);
        block.coefficients[index].set_sign(u8::from(sign == 1));
        set_significant(block, column, flags, in_stripe, sign);
    }

    fn significance_propagation_pass(
        block: &mut BitPlaneDecoder,
        decoder: &mut ArithmeticDecoder<'_>,
    ) {
        let zero_contexts = zero_context_lookup(block.sub_band_type);
        for_each_stripe_column(block, |block, column| {
            let mut flags = column.flags;
            if flags != 0 {
                for in_stripe in 0..4 {
                    let shift = in_stripe * FLAGS_PER_COEFFICIENT;
                    let shifted = flags >> shift;
                    if shifted & (FLAG_SIGNIFICANT_THIS | FLAG_ZERO_CODED_THIS) != 0
                        || shifted & FLAG_SIGNIFICANT_NEIGHBOURS == 0
                    {
                        continue;
                    }
                    let label = zero_contexts[(shifted & FLAG_SIGNIFICANT_NEIGHBOURS) as usize];
                    let bit = decoder.read_bit(&mut block.contexts[usize::from(label)]);
                    flags |= FLAG_ZERO_CODED_THIS << shift;
                    if bit == 1 {
                        let index = column.coefficient(in_stripe);
                        block.coefficients[index].push_bit_at(1, block.current_bit_position);
                        let sign = decode_sign_bit(block, decoder, column, flags, in_stripe);
                        block.coefficients[index].set_sign(u8::from(sign == 1));
                        set_significant(block, column, &mut flags, in_stripe, sign);
                    }
                }
            }
            flags
        });
    }

    fn magnitude_refinement_pass(block: &mut BitPlaneDecoder, decoder: &mut ArithmeticDecoder<'_>) {
        for_each_stripe_column(block, |block, column| {
            let mut flags = column.flags;
            if flags != 0 {
                for in_stripe in 0..4 {
                    let shift = in_stripe * FLAGS_PER_COEFFICIENT;
                    let shifted = flags >> shift;
                    if shifted & (FLAG_SIGNIFICANT_THIS | FLAG_ZERO_CODED_THIS)
                        != FLAG_SIGNIFICANT_THIS
                    {
                        continue;
                    }
                    let label = if shifted & FLAG_MAGNITUDE_REFINED_THIS != 0 {
                        16
                    } else {
                        14 + usize::from(shifted & FLAG_SIGNIFICANT_NEIGHBOURS != 0)
                    };
                    let bit = decoder.read_bit(&mut block.contexts[label]);
                    let index = column.coefficient(in_stripe);
                    if bit == 1 {
                        block.coefficients[index].push_bit_at(1, block.current_bit_position);
                    }
                    block.coefficient_states[index]
                        .set_decoded_bit_position(block.current_bit_position);
                    flags |= FLAG_MAGNITUDE_REFINED_THIS << shift;
                }
            }
            flags
        });
    }

    fn decode_sign_bit(
        block: &mut BitPlaneDecoder,
        decoder: &mut ArithmeticDecoder<'_>,
        column: StripeColumn,
        flags: u32,
        in_stripe: u32,
    ) -> u32 {
        let shift = in_stripe * FLAGS_PER_COEFFICIENT;
        let shifted = flags >> shift;
        let left_flags = block.stripe_flags[column.flag_index - 1];
        let right_flags = block.stripe_flags[column.flag_index + 1];
        let top_sign = if in_stripe == 0 {
            (flags >> FLAG_SIGN_TOP_STRIPE_SHIFT) & 1
        } else {
            (flags >> (FLAG_SIGN_THIS_SHIFT + (in_stripe - 1) * 3)) & 1
        };
        let bottom_sign = (flags >> (FLAG_SIGN_BOTTOM_THIS_SHIFT + shift)) & 1;
        let left_sign = (left_flags >> (FLAG_SIGN_THIS_SHIFT + shift)) & 1;
        let right_sign = (right_flags >> (FLAG_SIGN_THIS_SHIFT + shift)) & 1;
        let lookup = left_sign
            | u32::from(shifted & FLAG_SIGNIFICANT_TOP != 0) << 1
            | (right_sign << 2)
            | u32::from(shifted & FLAG_SIGNIFICANT_LEFT != 0) << 3
            | (top_sign << 4)
            | u32::from(shifted & FLAG_SIGNIFICANT_RIGHT != 0) << 5
            | (bottom_sign << 6)
            | u32::from(shifted & FLAG_SIGNIFICANT_BOTTOM != 0) << 7;
        let (label, xor) = SIGN_CONTEXT_STRIPE_LOOKUP[(lookup & 0xFF) as usize];
        decoder.read_bit(&mut block.contexts[usize::from(label)]) ^ u32::from(xor)
    }

    fn zero_context_lookup(sub_band_type: SubBandType) -> &'static [u8; 512] {
        match sub_band_type {
            SubBandType::LowLow | SubBandType::LowHigh => &ZERO_CONTEXT_LL_LH_STRIPE,
            SubBandType::HighLow => &ZERO_CONTEXT_HL_STRIPE,
            SubBandType::HighHigh => &ZERO_CONTEXT_HH_STRIPE,
        }
    }

    fn for_each_stripe_column(
        block: &mut BitPlaneDecoder,
        mut action: impl FnMut(&mut BitPlaneDecoder, StripeColumn) -> u32,
    ) {
        let width = block.width as usize;
        let stride = block.padded_width as usize;
        let stripes = (block.height / 4) as usize;
        let padding = PADDING as usize;
        let mut flag_base = padding * stride + padding;
        let mut coefficient_base = padding * stride + padding;
        for _ in 0..stripes {
            for x in 0..width {
                let flag_index = flag_base + x;
                let column = StripeColumn {
                    flag_index,
                    coefficient_index: coefficient_base + x,
                    flags: block.stripe_flags[flag_index],
                    stride,
                };
                block.stripe_flags[flag_index] = action(block, column);
            }
            flag_base += stride;
            coefficient_base += 4 * stride;
        }
    }

    fn set_significant(
        block: &mut BitPlaneDecoder,
        column: StripeColumn,
        flags: &mut u32,
        in_stripe: u32,
        sign: u32,
    ) {
        let shift = in_stripe * FLAGS_PER_COEFFICIENT;
        block.coefficient_states[column.coefficient(in_stripe)]
            .set_decoded_bit_position(block.current_bit_position);
        block.stripe_flags[column.flag_index - 1] |= FLAG_SIGNIFICANT_RIGHT << shift;
        *flags |= ((sign << FLAG_SIGN_THIS_SHIFT) | FLAG_SIGNIFICANT_THIS) << shift;
        block.stripe_flags[column.flag_index + 1] |= FLAG_SIGNIFICANT_LEFT << shift;
        if in_stripe == 0 {
            let top = column.flag_index - column.stride;
            block.stripe_flags[top] |= (sign << FLAG_SIGN_BOTTOM_STRIPE_SHIFT)
                | (FLAG_SIGNIFICANT_BOTTOM << LAST_COEFFICIENT_SHIFT);
            block.stripe_flags[top - 1] |= FLAG_SIGNIFICANT_BOTTOM_RIGHT << LAST_COEFFICIENT_SHIFT;
            block.stripe_flags[top + 1] |= FLAG_SIGNIFICANT_BOTTOM_LEFT << LAST_COEFFICIENT_SHIFT;
        }
        if in_stripe == 3 {
            let bottom = column.flag_index + column.stride;
            block.stripe_flags[bottom] |=
                (sign << FLAG_SIGN_TOP_STRIPE_SHIFT) | FLAG_SIGNIFICANT_TOP;
            block.stripe_flags[bottom - 1] |= FLAG_SIGNIFICANT_TOP_RIGHT;
            block.stripe_flags[bottom + 1] |= FLAG_SIGNIFICANT_TOP_LEFT;
        }
    }

    /// The sign contexts of the stripe flags' 256 neighbourhoods, built
    /// at compile time from the slow path's table; visible to the
    /// module's tests, which check it against T.800 Tables D.2 and D.3.
    pub(super) const fn build_sign_context_lookup() -> [(u8, u8); 256] {
        let mut out = [(0, 0); 256];
        let mut lookup = 0;
        while lookup < 256 {
            let left_sign = lookup & 1;
            let top_significance = (lookup >> 1) & 1;
            let right_sign = (lookup >> 2) & 1;
            let left_significance = (lookup >> 3) & 1;
            let top_sign = (lookup >> 4) & 1;
            let right_significance = (lookup >> 5) & 1;
            let bottom_sign = (lookup >> 6) & 1;
            let bottom_significance = (lookup >> 7) & 1;
            let significances = (top_significance << 6)
                | (left_significance << 4)
                | (right_significance << 2)
                | bottom_significance;
            let signs = (top_sign << 6) | (left_sign << 4) | (right_sign << 2) | bottom_sign;
            let merged = ((significances & signs) << 1) | (significances & !signs);
            out[lookup] = SIGN_CONTEXT_LOOKUP[merged];
            lookup += 1;
        }
        out
    }

    /// The zero coding contexts of the stripe flags' 512 neighbourhoods,
    /// built at compile time from the slow path's table `source`; visible
    /// to the module's tests, which check it against T.800 Table D.1.
    pub(super) const fn build_zero_context_lookup(source: [u8; 256]) -> [u8; 512] {
        let mut out = [0; 512];
        let mut flags = 0;
        while flags < 512 {
            out[flags] = source[neighbour_byte(flags)];
            flags += 1;
        }
        out
    }

    /// The significance byte of the slow path, from a lane's flags.
    pub(super) const fn neighbour_byte(flags: usize) -> usize {
        bit(flags, FLAG_SIGNIFICANT_TOP_LEFT, 7)
            | bit(flags, FLAG_SIGNIFICANT_TOP, 6)
            | bit(flags, FLAG_SIGNIFICANT_TOP_RIGHT, 5)
            | bit(flags, FLAG_SIGNIFICANT_LEFT, 4)
            | bit(flags, FLAG_SIGNIFICANT_BOTTOM_LEFT, 3)
            | bit(flags, FLAG_SIGNIFICANT_RIGHT, 2)
            | bit(flags, FLAG_SIGNIFICANT_BOTTOM_RIGHT, 1)
            | bit(flags, FLAG_SIGNIFICANT_BOTTOM, 0)
    }

    /// 1 at bit `at` where `flags` has `mask`'s bit.
    const fn bit(flags: usize, mask: u32, at: usize) -> usize {
        if flags & mask as usize != 0 {
            1 << at
        } else {
            0
        }
    }
}

#[cfg(test)]
mod tests {
    use super::fast_path::{build_sign_context_lookup, build_zero_context_lookup, neighbour_byte};
    use super::{ZERO_CONTEXT_HH, ZERO_CONTEXT_HL, ZERO_CONTEXT_LL_LH};

    /// The zero coding context of T.800 Table D.1 for `kind` 0 (LL and
    /// LH), 1 (HL) or 2 (HH), from the significance byte (top left,
    /// top, top right, left, bottom left, right, bottom right, bottom
    /// from its highest bit down).
    fn zero_context(kind: u8, byte: usize) -> u8 {
        let set = |at: usize| u8::from(byte >> at & 1 == 1);
        let horizontal = set(4) + set(2);
        let vertical = set(6) + set(0);
        let diagonal = set(7) + set(5) + set(3) + set(1);
        let (horizontal, vertical) = if kind == 1 {
            (vertical, horizontal)
        } else {
            (horizontal, vertical)
        };
        if kind == 2 {
            return match (diagonal, horizontal + vertical) {
                (3.., _) => 8,
                (2, 1..) => 7,
                (2, _) => 6,
                (1, 2..) => 5,
                (1, 1) => 4,
                (1, _) => 3,
                (_, 2..) => 2,
                (_, 1) => 1,
                _ => 0,
            };
        }
        match (horizontal, vertical, diagonal) {
            (2, _, _) => 8,
            (1, 1.., _) => 7,
            (1, 0, 1..) => 6,
            (1, _, _) => 5,
            (0, 2, _) => 4,
            (0, 1, _) => 3,
            (_, _, 2..) => 2,
            (_, _, 1) => 1,
            _ => 0,
        }
    }

    /// Verifies: REQ-PDF-19. Technique: exhaustive. Oracle: specification.
    /// (Every significance of the eight neighbours, in the slow path's
    /// byte and in the fast path's flags of a stripe, gives Table
    /// D.1's context for each kind of sub-band.)
    #[test]
    fn every_neighbourhood_gives_the_zero_context_of_table_d1() {
        for (kind, table) in [ZERO_CONTEXT_LL_LH, ZERO_CONTEXT_HL, ZERO_CONTEXT_HH]
            .into_iter()
            .enumerate()
        {
            let kind = u8::try_from(kind).unwrap_or(u8::MAX);
            for (byte, context) in table.iter().enumerate() {
                assert_eq!(*context, zero_context(kind, byte), "{kind} {byte:08b}");
            }
            let stripe = build_zero_context_lookup(table);
            for (flags, context) in stripe.iter().enumerate() {
                let byte = neighbour_byte(flags);
                assert_eq!(*context, zero_context(kind, byte), "{kind} {flags:09b}");
            }
        }
    }

    /// Verifies: REQ-PDF-19. Technique: exhaustive. Oracle: specification.
    /// (Every significance and sign of the four direct neighbours gives
    /// Tables D.2 and D.3's context and XOR bit: a contribution of 1
    /// for a positive significant neighbour, -1 for a negative, the
    /// sums held to -1 to 1.)
    #[test]
    fn every_neighbourhood_gives_the_sign_context_of_table_d3() {
        let lookup = build_sign_context_lookup();
        for (index, entry) in lookup.iter().enumerate() {
            let set = |at: usize| index >> at & 1 == 1;
            let contribution = |significant: bool, negative: bool| match (significant, negative) {
                (false, _) => 0_i8,
                (true, false) => 1,
                (true, true) => -1,
            };
            let horizontal =
                (contribution(set(3), set(0)) + contribution(set(5), set(2))).clamp(-1, 1);
            let vertical =
                (contribution(set(1), set(4)) + contribution(set(7), set(6))).clamp(-1, 1);
            let expected = match (horizontal, vertical) {
                (1, 1) => (13, 0),
                (1, 0) => (12, 0),
                (1, _) => (11, 0),
                (0, 1) => (10, 0),
                (0, 0) => (9, 0),
                (0, _) => (10, 1),
                (_, 1) => (11, 1),
                (_, 0) => (12, 1),
                _ => (13, 1),
            };
            assert_eq!(*entry, expected, "{index:08b}");
        }
    }
}
