// SPDX-License-Identifier: Apache-2.0

//! What the codec refuses: a codec it does not know, a shape it cannot
//! build, and shards it is handed in a framing other than its own.
//!
//! The crate depends on nothing (roadmap M23.9), so its error implements
//! `std::error::Error` by hand, as `atomos-jinja`'s does (CONTRIBUTING §5d
//! rule 22).

use std::fmt;

/// A refusal of the codec, each naming what it refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Error {
    /// The identifier of a codec this build does not know.
    Codec {
        /// The identifier read.
        identifier: u8,
    },
    /// A shape no code has: no data shard, no parity shard, or more than
    /// 256 shards in all.
    Shape {
        /// The data shards asked for.
        data_shards: usize,
        /// The parity shards asked for.
        parity_shards: usize,
    },
    /// More or fewer shards handed than the code or the reconstruction
    /// takes in that place.
    Shards {
        /// What the shards handed are: data, parity, present or wanted.
        role: Role,
        /// The shards handed.
        given: usize,
        /// The shards the place takes.
        expected: usize,
    },
    /// A shard whose length differs from the first one handed.
    Length {
        /// The shard's index in the code.
        shard: usize,
        /// Its length in bytes.
        length: usize,
        /// The first shard's length.
        expected: usize,
    },
    /// Shards whose length is no multiple of a block.
    Alignment {
        /// Their length in bytes.
        length: usize,
    },
    /// An index of a shard the code does not have.
    Index {
        /// The index named.
        index: usize,
        /// The code's shards, data and parity.
        shards: usize,
    },
    /// Present shards named out of increasing order, or one twice.
    Order {
        /// The index that follows one no smaller than it.
        index: usize,
    },
    /// A wanted shard named twice.
    Repeated {
        /// The index named again.
        index: usize,
    },
}

/// What a group of shards handed to the codec is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    /// The data shards an encoding reads.
    Data,
    /// The parity shards an encoding writes.
    Parity,
    /// The shards a reconstruction reads.
    Present,
    /// The shards a reconstruction writes.
    Wanted,
}

impl fmt::Display for Role {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(match self {
            Self::Data => "data",
            Self::Parity => "parity",
            Self::Present => "present",
            Self::Wanted => "wanted",
        })
    }
}

impl fmt::Display for Error {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Codec { identifier } => {
                write!(
                    formatter,
                    "erasure codec {identifier} is not known to this build"
                )
            }
            Self::Shape {
                data_shards,
                parity_shards,
            } => write!(
                formatter,
                "no erasure code has {data_shards} data and {parity_shards} parity shards: \
                 each needs at least one, and at most 256 in all"
            ),
            Self::Shards {
                role,
                given,
                expected,
            } => write!(
                formatter,
                "{given} {role} shards were handed where the code takes {expected}"
            ),
            Self::Length {
                shard,
                length,
                expected,
            } => write!(
                formatter,
                "shard {shard} is {length} bytes long where the first one handed is {expected}"
            ),
            Self::Alignment { length } => write!(
                formatter,
                "shards of {length} bytes are no multiple of the codec's block of {} bytes",
                crate::BLOCK
            ),
            Self::Index { index, shards } => write!(
                formatter,
                "shard {index} is beyond the code's {shards} shards"
            ),
            Self::Order { index } => write!(
                formatter,
                "the present shards are to be named once each, in increasing order, \
                 and shard {index} follows one no smaller"
            ),
            Self::Repeated { index } => write!(formatter, "shard {index} is wanted twice"),
        }
    }
}

impl std::error::Error for Error {}
