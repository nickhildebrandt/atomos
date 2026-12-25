// SPDX-License-Identifier: Apache-2.0

//! The exclusive ors a matrix of coefficients costs, in an order that
//! reuses what it has computed, and their application to shards.
//!
//! **Packets.** A shard is cut into blocks of [`BLOCK`] bytes, and a block
//! into eight packets of [`PACKET`] bytes; packet `b` of a block holds bit
//! `b` of the block's GF(2^8) symbols, the symbol at bit `q` of the packets
//! being the byte whose bit `b` is bit `q` of packet `b`. Multiplying a
//! block by an element is then the element's bit matrix applied to its
//! packets (`field::bit_matrix`): output packet `r` is the exclusive or of
//! the input packets whose bits row `r` sets. A row of a matrix of
//! coefficients is so a row of bits over every input packet, and its output
//! packet the exclusive or of the packets its bits name.
//!
//! **The schedule.** Each output packet is computed either from nothing,
//! at one exclusive or per bit of its row, or from an output packet
//! already computed, at one per bit in which the two rows differ and one
//! for the packet it starts from. Plank's "smart" schedule (Plank, FAST
//! 2005; Jerasure's `jerasure_smart_bitmatrix_to_schedule`) computes next
//! the output whose cheapest way is cheapest and takes it as a start for
//! those it makes cheaper: the parity rows of a Cauchy matrix share many
//! bits, so a second parity shard costs fewer exclusive ors than its ones.
//!
//! **The work.** Block by block, each output packet is gathered in a
//! packet held apart and stored once, so that a block's inputs and outputs
//! stay in the processor's first caches (at 8+2, 40 KiB) while
//! its rows are worked through, and the compiler turns each packet's
//! exclusive or into the vector instructions of the build's baseline.

use std::ops::Range;

/// The bytes of a packet: a block of eight is the unit of a shard's
/// length, and changing it changes every parity byte the code computes.
pub(crate) const PACKET: usize = 512;

/// The bytes of a block: eight packets, one for each bit of the field's
/// symbols. Every shard's length is a multiple of it.
pub const BLOCK: usize = 8 * PACKET;

/// A packet of a block: the shard it is in, and the bit of the symbols it
/// holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Place {
    shard: usize,
    bit: usize,
}

/// One output packet's computation: the output packet it starts from, or
/// none, and the input packets it adds, a range of the schedule's sources.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Step {
    target: Place,
    start: Option<Place>,
    sources: Range<usize>,
}

/// The exclusive ors that turn input shards into output shards, as a
/// matrix of coefficients over GF(2^8) asks.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Schedule {
    steps: Vec<Step>,
    sources: Vec<Place>,
}

impl Schedule {
    /// The schedule of `matrix`, `outputs` rows of `inputs` coefficients
    /// each: output shard `o` is the sum over `i` of `matrix[o * inputs +
    /// i]` times input shard `i`. There are at most 256 of each, as a code
    /// has shards and a reconstruction wants each once; the making costs
    /// the square of the outputs' packets, eight a shard, times the input
    /// packets over 64.
    pub(crate) fn new(matrix: &[u8], inputs: usize, outputs: usize) -> Self {
        // Each output packet's row of bits over the input packets, packet
        // `b` of input shard `i` at bit `8 i + b`, in words of 64 bits.
        let words = inputs.div_ceil(8);
        let mut rows = vec![vec![0_u64; words]; 8 * outputs];
        for (place, &coefficient) in matrix.iter().enumerate() {
            let (output, input) = (place / inputs, place % inputs);
            for (bit, bits) in crate::field::bit_matrix(coefficient).iter().enumerate() {
                rows[8 * output + bit][input / 8] |= u64::from(*bits) << (8 * (input % 8));
            }
        }
        let ones =
            |row: &[u64]| -> usize { row.iter().map(|word| word.count_ones() as usize).sum() };
        let mut cost: Vec<usize> = rows.iter().map(|row| ones(row)).collect();
        let mut start: Vec<Option<usize>> = vec![None; rows.len()];
        let mut done = vec![false; rows.len()];
        let mut steps = Vec::with_capacity(rows.len());
        let mut sources = Vec::new();
        while let Some(next) = (0..rows.len())
            .filter(|&row| !done[row])
            .min_by_key(|&row| (cost[row], row))
        {
            done[next] = true;
            let first = sources.len();
            let base = start[next].map_or(&[][..], |from| rows[from].as_slice());
            for (word, &own) in rows[next].iter().enumerate() {
                let mut added = own ^ base.get(word).copied().unwrap_or(0);
                while added != 0 {
                    let index = 64 * word + added.trailing_zeros() as usize;
                    sources.push(Place {
                        shard: index / 8,
                        bit: index % 8,
                    });
                    added &= added - 1;
                }
            }
            steps.push(Step {
                target: Place {
                    shard: next / 8,
                    bit: next % 8,
                },
                start: start[next].map(|from| Place {
                    shard: from / 8,
                    bit: from % 8,
                }),
                sources: first..sources.len(),
            });
            for row in (0..rows.len()).filter(|&row| !done[row]) {
                let difference = 1 + rows[row]
                    .iter()
                    .zip(&rows[next])
                    .map(|(own, theirs)| (own ^ theirs).count_ones() as usize)
                    .sum::<usize>();
                if difference < cost[row] {
                    cost[row] = difference;
                    start[row] = Some(next);
                }
            }
        }
        Self { steps, sources }
    }

    /// The exclusive ors of packets the schedule costs a block.
    #[cfg(test)]
    pub(crate) fn exclusive_ors(&self) -> usize {
        self.sources.len()
            + self
                .steps
                .iter()
                .filter(|step| step.start.is_some())
                .count()
    }

    /// The output shards computed from the input shards. Every shard is
    /// as long as the first input, a multiple of [`BLOCK`] bytes, and
    /// there are as many of each as the schedule was made for: the
    /// caller holds the framing.
    pub(crate) fn apply(&self, inputs: &[&[u8]], outputs: &mut [&mut [u8]]) {
        let inputs: Vec<&[[u8; PACKET]]> = inputs.iter().map(|shard| shard.as_chunks().0).collect();
        let mut outputs: Vec<&mut [[u8; PACKET]]> = outputs
            .iter_mut()
            .map(|shard| shard.as_chunks_mut().0)
            .collect();
        let packets = inputs.first().map_or(0, |shard| shard.len());
        for block in (0..packets).step_by(8) {
            for step in &self.steps {
                let mut gathered = match step.start {
                    Some(from) => outputs[from.shard][block + from.bit],
                    None => [0; PACKET],
                };
                for source in &self.sources[step.sources.clone()] {
                    let packet = &inputs[source.shard][block + source.bit];
                    for (byte, added) in gathered.iter_mut().zip(packet) {
                        *byte ^= added;
                    }
                }
                outputs[step.target.shard][block + step.target.bit] = gathered;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{BLOCK, PACKET, Schedule};
    use crate::{field, matrix};

    /// Verifies: REQ-ERASURE-21. Technique: partition (every shape of the
    /// scheme table and its wider ones). Oracle: invariant -- a schedule
    /// costs no more exclusive ors than its bit matrices have ones, and,
    /// for every shape of two parity shards or more, fewer: what the
    /// smart schedule is for.
    #[test]
    fn a_schedule_costs_no_more_than_its_ones_and_fewer_from_two_parity_shards() {
        for data_shards in 1..=12_u8 {
            for parity_shards in 1..=4_u8 {
                let parity = matrix::generator(data_shards, parity_shards);
                let ones: usize = parity
                    .iter()
                    .map(|&entry| field::weight(entry) as usize)
                    .sum();
                let schedule = Schedule::new(&parity, data_shards.into(), parity_shards.into());
                let cost = schedule.exclusive_ors();
                assert!(
                    cost <= ones,
                    "({data_shards}, {parity_shards}): {cost} of {ones}"
                );
                if parity_shards >= 2 && data_shards >= 2 {
                    assert!(
                        cost < ones,
                        "({data_shards}, {parity_shards}): {cost} of {ones}"
                    );
                }
            }
        }
    }

    /// Verifies: REQ-ERASURE-14. Technique: partition. Oracle: specification
    /// -- the identity's schedule copies each packet of each block, and a
    /// row of noughts writes noughts over what the output held.
    #[test]
    fn the_identity_copies_and_a_row_of_noughts_writes_noughts() {
        let input: Vec<u8> = (0..2 * BLOCK)
            .map(|place| u8::try_from(place % 251).expect("below 251"))
            .collect();
        let mut copied = vec![0xff; 2 * BLOCK];
        let mut cleared = vec![0xff; 2 * BLOCK];
        Schedule::new(&[1, 0], 1, 2).apply(&[&input], &mut [&mut copied, &mut cleared]);
        assert_eq!(copied, input);
        assert!(cleared.iter().all(|&byte| byte == 0));
        assert_eq!(BLOCK, 8 * PACKET);
    }
}
