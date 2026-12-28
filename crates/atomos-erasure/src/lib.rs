// SPDX-License-Identifier: Apache-2.0

//! The erasure code of atomos's S3: a Cauchy Reed-Solomon code over
//! GF(2^8) in its XOR form (roadmap M23.9; s3-placement §8.2).
//!
//! A blob's stripe is cut into `k` data shards, and the code adds `m`
//! parity shards, so that any `k` of the `k + m` give back the others: the
//! gateway reads the data shards directly, the code being systematic, and
//! reads a parity shard more for each data shard missing, damaged or slow;
//! a rebuild makes a lost shard again from any `k`.
//!
//! - **Systematic, and parity 0 plain XOR:** the data shards are the data,
//!   and the first parity shard is their exclusive or.
//! - **Prefix-stable in `m`:** parity shard `j` depends on `k` and `j`
//!   alone, so the parity shards of `(k, m)` are the first `m` of
//!   `(k, m + 1)`'s, and protection is raised by adding a shard.
//! - **Recorded per blob:** a [`Codec`] has an identifier the blob's
//!   record keeps, so that another codec can be added beside this one and
//!   no stored blob is coded again.
//! - **No fixed cost:** a reconstruction inverts a `k` x `k` matrix, which
//!   takes microseconds, and costs exclusive ors in proportion to the bytes
//!   it makes.
//!
//! What the codec computes is a format kept as long as data coded by it
//! exists: its golden vectors (`tests/golden/codec/`) keep every
//! coefficient up to sixteen data and four parity shards, the CRC-32 of the
//! generator of the widest shape of every count of data shards, which
//! holds every narrower one's, and the parity bytes of the S3's schemes;
//! a change of the field, the matrix, the bit matrices or the packet is a
//! new [`Codec`], never a change of this one.
//!
//! The work is safe Rust, of the libraries on thiserror alone: each coefficient is an 8 x 8
//! matrix of bits, and each multiplication the exclusive or of packets of
//! 512 bytes, which the compiler vectorises for the build's baseline.
//!
//! ```
//! use atomos_erasure::{BLOCK, Code, Codec};
//!
//! # fn main() -> Result<(), atomos_erasure::Error> {
//! // 2+1: two data shards and their exclusive or.
//! let code = Code::new(Codec::CauchyReedSolomon, 2, 1)?;
//! let first = vec![0x5a_u8; BLOCK];
//! let second = vec![0x0f_u8; BLOCK];
//! let mut parity = vec![0_u8; BLOCK];
//! code.encode(&[&first, &second], &mut [&mut parity])?;
//! assert!(parity.iter().all(|&byte| byte == 0x55));
//!
//! // The first data shard lost: made again from the second and the parity.
//! let decoder = code.decoder(&[1, 2], &[0])?;
//! let mut made = vec![0_u8; BLOCK];
//! decoder.decode(&[&second, &parity], &mut [&mut made])?;
//! assert_eq!(made, first);
//! # Ok(())
//! # }
//! ```

#![forbid(unsafe_code)]

mod error;
mod field;
mod matrix;
mod schedule;

use schedule::Schedule;

pub use error::{Error, Role};
pub use schedule::BLOCK;

/// The most shards a code has: the field's 256 elements, each of the
/// Cauchy matrix's `x_j` and `y_i` a distinct one.
const MOST_SHARDS: usize = 256;

/// The erasure codecs, each a format kept for as long as data coded by it
/// exists, recorded with each blob by its [`Codec::identifier`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Codec {
    /// A Cauchy Reed-Solomon code over GF(2^8), the field of the
    /// polynomial 0x11d, in its XOR form: its parity rows the Cauchy matrix
    /// `1 / (x_j xor y_i)` of `x_j = k + j`, an integer sum, and `y_i = i`,
    /// the field's sum being the exclusive or; each column scaled so that
    /// parity 0 is the exclusive or and each further row by the element
    /// that gives its bit matrices the fewest ones (`matrix`), its blocks
    /// eight packets of 512 bytes, packet `b` bit `b` of the symbols
    /// (`schedule`).
    CauchyReedSolomon,
}

impl Codec {
    /// The codec's identifier, which a blob's record keeps: never reused
    /// for another codec.
    #[must_use]
    pub const fn identifier(self) -> u8 {
        match self {
            Self::CauchyReedSolomon => 1,
        }
    }
}

impl TryFrom<u8> for Codec {
    type Error = Error;

    /// The codec of `identifier`, as a blob's record keeps it.
    fn try_from(identifier: u8) -> Result<Self, Self::Error> {
        match identifier {
            1 => Ok(Self::CauchyReedSolomon),
            _ => Err(Error::Codec { identifier }),
        }
    }
}

/// An erasure code of a shape: its codec, its data shards and its parity
/// shards, and the schedule its encoding follows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Code {
    codec: Codec,
    data_shards: usize,
    parity_shards: usize,
    /// The parity rows of the generator, `parity_shards` rows of
    /// `data_shards` coefficients each.
    parity: Vec<u8>,
    encoding: Schedule,
}

impl Code {
    /// The code of `codec` with `data_shards` data and `parity_shards`
    /// parity shards.
    ///
    /// # Errors
    ///
    /// [`Error::Shape`] where either count is nought or both together are
    /// more than 256.
    pub fn new(codec: Codec, data_shards: usize, parity_shards: usize) -> Result<Self, Error> {
        let shape = Error::Shape {
            data_shards,
            parity_shards,
        };
        let (Ok(data), Ok(parities)) = (u8::try_from(data_shards), u8::try_from(parity_shards))
        else {
            return Err(shape);
        };
        if data == 0 || parities == 0 || data_shards + parity_shards > MOST_SHARDS {
            return Err(shape);
        }
        let Codec::CauchyReedSolomon = codec;
        let parity = matrix::generator(data, parities);
        let encoding = Schedule::new(&parity, data_shards, parity_shards);
        Ok(Self {
            codec,
            data_shards,
            parity_shards,
            parity,
            encoding,
        })
    }

    /// The code's codec.
    #[must_use]
    pub const fn codec(&self) -> Codec {
        self.codec
    }

    /// The code's data shards, `k`.
    #[must_use]
    pub const fn data_shards(&self) -> usize {
        self.data_shards
    }

    /// The code's parity shards, `m`.
    #[must_use]
    pub const fn parity_shards(&self) -> usize {
        self.parity_shards
    }

    /// The parity shards of `data`, written into `parity`.
    ///
    /// # Errors
    ///
    /// [`Error::Shards`] where there are not `k` data or `m` parity
    /// shards; [`Error::Alignment`] where the first data shard's length is
    /// no multiple of [`BLOCK`]; [`Error::Length`] where another shard's
    /// differs from it. Nothing is written then.
    pub fn encode(&self, data: &[&[u8]], parity: &mut [&mut [u8]]) -> Result<(), Error> {
        count(Role::Data, data.len(), self.data_shards)?;
        count(Role::Parity, parity.len(), self.parity_shards)?;
        let lengths = data
            .iter()
            .map(|shard| shard.len())
            .chain(parity.iter().map(|shard| shard.len()));
        framed(data[0].len(), lengths.enumerate())?;
        self.encoding.apply(data, parity);
        Ok(())
    }

    /// The reconstruction of the shards `wanted` from the shards
    /// `present`, each named by its index in the code -- the data shards
    /// first, from nought, then the parity shards. `present` names `k`
    /// shards in increasing order; `wanted` names any once each, a present
    /// one included, in the order its caller hands their shards to write.
    ///
    /// # Errors
    ///
    /// [`Error::Shards`] where `present` names other than `k` shards;
    /// [`Error::Index`] where an index is beyond the code's shards;
    /// [`Error::Order`] where `present` is out of increasing order or
    /// names a shard twice; [`Error::Repeated`] where `wanted` names a
    /// shard twice.
    pub fn decoder(&self, present: &[usize], wanted: &[usize]) -> Result<Decoder, Error> {
        let order = self.data_shards;
        let shards = order + self.parity_shards;
        count(Role::Present, present.len(), order)?;
        if let Some(&index) = present.iter().chain(wanted).find(|&&index| index >= shards) {
            return Err(Error::Index { index, shards });
        }
        if let Some(pair) = present.windows(2).find(|pair| pair[0] >= pair[1]) {
            return Err(Error::Order { index: pair[1] });
        }
        let mut named = [false; MOST_SHARDS];
        if let Some(&index) = wanted
            .iter()
            .find(|&&index| std::mem::replace(&mut named[index], true))
        {
            return Err(Error::Repeated { index });
        }
        let rows: Vec<u8> = present.iter().flat_map(|&shard| self.row(shard)).collect();
        let inverse = matrix::inverse(&rows, order);
        let coefficients: Vec<u8> = wanted
            .iter()
            .flat_map(|&shard| matrix::row_product(&self.row(shard), &inverse, order))
            .collect();
        Ok(Decoder {
            present: present.to_vec(),
            wanted: wanted.to_vec(),
            reconstruction: Schedule::new(&coefficients, order, wanted.len()),
        })
    }

    /// Row `shard` of the code's generator: a unit row for a data shard,
    /// the parity row for a parity shard.
    fn row(&self, shard: usize) -> Vec<u8> {
        let width = self.data_shards;
        match shard.checked_sub(width) {
            Some(parity) => self.parity[parity * width..(parity + 1) * width].to_vec(),
            None => (0..width).map(|data| u8::from(data == shard)).collect(),
        }
    }
}

/// A reconstruction of some of a code's shards from `k` others, made once
/// for a pattern of shards present and applied to as many stripes as have
/// it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Decoder {
    present: Vec<usize>,
    wanted: Vec<usize>,
    reconstruction: Schedule,
}

impl Decoder {
    /// The wanted shards made from the present ones, each handed in the
    /// order the decoder named it.
    ///
    /// # Errors
    ///
    /// [`Error::Shards`] where there are not as many present or wanted
    /// shards as the decoder named; [`Error::Alignment`] where the first
    /// present shard's length is no multiple of [`BLOCK`];
    /// [`Error::Length`] where another shard's differs from it. Nothing is
    /// written then.
    pub fn decode(&self, present: &[&[u8]], wanted: &mut [&mut [u8]]) -> Result<(), Error> {
        count(Role::Present, present.len(), self.present.len())?;
        count(Role::Wanted, wanted.len(), self.wanted.len())?;
        let lengths = present
            .iter()
            .map(|shard| shard.len())
            .chain(wanted.iter().map(|shard| shard.len()));
        let shards = self.present.iter().chain(&self.wanted).copied();
        framed(present[0].len(), shards.zip(lengths))?;
        self.reconstruction.apply(present, wanted);
        Ok(())
    }
}

/// `given` shards of `role` held to the `expected` count.
fn count(role: Role, given: usize, expected: usize) -> Result<(), Error> {
    if given == expected {
        Ok(())
    } else {
        Err(Error::Shards {
            role,
            given,
            expected,
        })
    }
}

/// Shards' lengths, each with the shard's index, held to `expected`, the
/// first's, which is to be a multiple of [`BLOCK`].
fn framed(expected: usize, mut lengths: impl Iterator<Item = (usize, usize)>) -> Result<(), Error> {
    if !expected.is_multiple_of(BLOCK) {
        return Err(Error::Alignment { length: expected });
    }
    match lengths.find(|&(_, length)| length != expected) {
        Some((shard, length)) => Err(Error::Length {
            shard,
            length,
            expected,
        }),
        None => Ok(()),
    }
}
