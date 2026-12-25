// SPDX-License-Identifier: Apache-2.0

//! The reference the codec is held to: the code by its definition, written
//! apart from the crate and sharing none of its code.
//!
//! Where the crate multiplies by logarithms and applies bit matrices to
//! packets, the reference multiplies one symbol at a time, by shift and
//! add or from a table of every product made by shift and add, takes the
//! symbols out of the packets by their definition --
//! the symbol at bit `q` of a block's packets is the byte whose bit `b` is
//! bit `q` of packet `b` -- and solves for lost shards by a Gaussian
//! elimination of its own over the symbols, every pivot looked for and a
//! singular system a panic. What it shares with the crate is the
//! definition alone: the field's polynomial, the generator's formula and
//! the packet's size.

#![allow(
    dead_code,
    reason = "each test target uses a part of the reference, and none all of it"
)]

use std::sync::LazyLock;

use atomos_erasure::BLOCK;

/// The bytes of a packet: a block is eight.
pub(crate) const PACKET: usize = BLOCK / 8;

/// The product of two elements of GF(2^8) modulo 0x11d, by shift and add.
pub(crate) fn multiply(factor: u8, other: u8) -> u8 {
    let mut result: u16 = 0;
    let mut factor = u16::from(factor);
    let mut other = other;
    while other != 0 {
        if other & 1 == 1 {
            result ^= factor;
        }
        factor <<= 1;
        if factor & 0x100 != 0 {
            factor ^= 0x11d;
        }
        other >>= 1;
    }
    result.to_le_bytes()[0]
}

/// The inverse of a nonzero element: its 254th power, the group having
/// order 255.
pub(crate) fn invert(element: u8) -> u8 {
    assert_ne!(element, 0, "nought has no inverse");
    (0..254).fold(1, |power, _| multiply(power, element))
}

/// The reference's tables, each made from [`multiply`] once: every product,
/// every inverse found by search, and the ones of each element's bit
/// matrix -- the ones of its products with the eight powers of two.
struct Tables {
    products: Vec<u8>,
    inverses: [u8; 256],
    ones: [u32; 256],
}

static TABLES: LazyLock<Tables> = LazyLock::new(|| {
    let products: Vec<u8> = (0..=u8::MAX)
        .flat_map(|factor| (0..=u8::MAX).map(move |other| multiply(factor, other)))
        .collect();
    let mut inverses = [0; 256];
    let mut ones = [0; 256];
    for element in 0..=u8::MAX {
        let place = usize::from(element);
        if element != 0 {
            inverses[place] = (1..=u8::MAX)
                .find(|&other| products[place * 256 + usize::from(other)] == 1)
                .expect("a nonzero element has an inverse");
        }
        ones[place] = (0..8)
            .map(|bit| products[place * 256 + (1 << bit)].count_ones())
            .sum();
    }
    Tables {
        products,
        inverses,
        ones,
    }
});

/// The product of `factor` and `other` from the table.
fn product(factor: u8, other: u8) -> u8 {
    TABLES.products[usize::from(factor) * 256 + usize::from(other)]
}

/// The parity rows of the generator of `k` data and `m` parity shards, by
/// the codec's definition: `(k xor i) / ((k + j) xor i)` in the field,
/// `k + j` an integer sum (at most 255) and `xor` the field's sum, each
/// row multiplied by the nonzero element that gives it the fewest ones,
/// the smallest of several.
pub(crate) fn generator(k: usize, m: usize) -> Vec<Vec<u8>> {
    let byte = |value: usize| u8::try_from(value).expect("a shape of at most 256 shards");
    let tables = &*TABLES;
    (0..m)
        .map(|j| {
            let row: Vec<u8> = (0..k)
                .map(|i| {
                    product(
                        byte(k) ^ byte(i),
                        tables.inverses[usize::from(byte(k + j) ^ byte(i))],
                    )
                })
                .collect();
            let weight = |scale: u8| -> u32 {
                row.iter()
                    .map(|&entry| tables.ones[usize::from(product(scale, entry))])
                    .sum()
            };
            let scale = (1..=u8::MAX)
                .min_by_key(|&scale| (weight(scale), scale))
                .expect("the field has nonzero elements");
            row.iter().map(|&entry| product(scale, entry)).collect()
        })
        .collect()
}

/// Row `shard` of the whole generator: a unit row for a data shard.
pub(crate) fn row(parity: &[Vec<u8>], k: usize, shard: usize) -> Vec<u8> {
    if shard < k {
        (0..k).map(|place| u8::from(place == shard)).collect()
    } else {
        parity[shard - k].clone()
    }
}

/// The symbols of `shard`: for each block, for each byte `t` of a packet
/// and bit `u` of it, the byte whose bit `b` is bit `u` of byte `t` of
/// packet `b`.
pub(crate) fn symbols(shard: &[u8]) -> Vec<u8> {
    let mut symbols = Vec::with_capacity(shard.len());
    for block in shard.chunks(BLOCK) {
        for byte in 0..PACKET {
            for bit in 0..8 {
                let mut symbol = 0;
                for packet in 0..8 {
                    symbol |= ((block[packet * PACKET + byte] >> bit) & 1) << packet;
                }
                symbols.push(symbol);
            }
        }
    }
    symbols
}

/// The shard of `symbols`, the inverse of [`symbols`].
pub(crate) fn shard(symbols: &[u8]) -> Vec<u8> {
    let mut shard = vec![0; symbols.len()];
    for (block, symbols) in shard.chunks_mut(BLOCK).zip(symbols.chunks(BLOCK)) {
        for byte in 0..PACKET {
            for bit in 0..8 {
                let symbol = symbols[byte * 8 + bit];
                for packet in 0..8 {
                    block[packet * PACKET + byte] |= ((symbol >> packet) & 1) << bit;
                }
            }
        }
    }
    shard
}

/// The parity shards of `data` by the definition: each symbol of parity
/// `j` the sum of the data's symbols times row `j`'s coefficients.
pub(crate) fn encode(data: &[Vec<u8>], m: usize) -> Vec<Vec<u8>> {
    let k = data.len();
    let parity = generator(k, m);
    let data: Vec<Vec<u8>> = data.iter().map(|shard| symbols(shard)).collect();
    parity
        .iter()
        .map(|coefficients| {
            let combined: Vec<u8> = (0..data[0].len())
                .map(|place| {
                    coefficients
                        .iter()
                        .zip(&data)
                        .fold(0, |sum, (&coefficient, shard)| {
                            sum ^ product(coefficient, shard[place])
                        })
                })
                .collect();
            shard(&combined)
        })
        .collect()
}

/// The shards `wanted` of a code of `k` data and `m` parity shards, from
/// the `k` shards `present` with their indices: the data's symbols solved
/// for by Gaussian elimination of the present rows, then each wanted
/// shard's row applied to them.
pub(crate) fn decode(
    k: usize,
    m: usize,
    present: &[(usize, Vec<u8>)],
    wanted: &[usize],
) -> Vec<Vec<u8>> {
    assert_eq!(present.len(), k);
    let parity = generator(k, m);
    let mut system: Vec<Vec<u8>> = present
        .iter()
        .map(|(index, _)| row(&parity, k, *index))
        .collect();
    let mut values: Vec<Vec<u8>> = present.iter().map(|(_, bytes)| symbols(bytes)).collect();
    // Elimination to the identity, the same row operations done to the
    // present shards' symbols, which become the data's.
    for column in 0..k {
        let pivot = (column..k)
            .find(|&candidate| system[candidate][column] != 0)
            .expect("the present rows of an MDS code are independent");
        system.swap(column, pivot);
        values.swap(column, pivot);
        let scale = invert(system[column][column]);
        system[column] = system[column]
            .iter()
            .map(|&entry| multiply(scale, entry))
            .collect();
        values[column] = values[column]
            .iter()
            .map(|&entry| multiply(scale, entry))
            .collect();
        for other in 0..k {
            let factor = system[other][column];
            if other == column || factor == 0 {
                continue;
            }
            for place in 0..k {
                let term = multiply(factor, system[column][place]);
                system[other][place] ^= term;
            }
            for place in 0..values[other].len() {
                let term = product(factor, values[column][place]);
                values[other][place] ^= term;
            }
        }
    }
    wanted
        .iter()
        .map(|&shard_index| {
            let coefficients = row(&parity, k, shard_index);
            let combined: Vec<u8> = (0..values[0].len())
                .map(|place| {
                    coefficients
                        .iter()
                        .zip(&values)
                        .fold(0, |sum, (&coefficient, data)| {
                            sum ^ product(coefficient, data[place])
                        })
                })
                .collect();
            shard(&combined)
        })
        .collect()
}

/// `length` bytes of shard `shard` of a test's data from `seed`: a
/// `SplitMix64` stream, so that every byte differs from its neighbours'.
pub(crate) fn bytes(seed: u64, shard: usize, length: usize) -> Vec<u8> {
    let mut state = seed ^ (u64::try_from(shard).expect("a shard index") << 32);
    (0..length)
        .map(|_| {
            state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
            let mut mixed = state;
            mixed = (mixed ^ (mixed >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
            mixed = (mixed ^ (mixed >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
            (mixed ^ (mixed >> 31)).to_le_bytes()[0]
        })
        .collect()
}
