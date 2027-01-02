// SPDX-License-Identifier: Apache-2.0

//! What the codec refuses: a codec it does not know, a shape it cannot
//! build, and shards it is handed in a framing other than its own.
//!
//! Its error is declared in `atomos_error::error!`, as every library's
//! is (CONTRIBUTING §5d rule 22).

use std::fmt;

atomos_error::error! {
    /// A refusal of the codec, each naming what it refused.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Error {
        /// The identifier of a codec this build does not know.
        #[error("erasure codec {identifier} is not known to this build")]
        Codec {
            /// The identifier read.
            identifier: u8,
        },
        /// A shape no code has: no data shard, no parity shard, or more than
        /// 256 shards in all.
        #[error(
            "no erasure code has {data_shards} data and {parity_shards} parity shards: each needs \
             at least one, and at most 256 in all"
        )]
        Shape {
            /// The data shards asked for.
            data_shards: usize,
            /// The parity shards asked for.
            parity_shards: usize,
        },
        /// More or fewer shards handed than the code or the reconstruction
        /// takes in that place.
        #[error("{given} {role} shards were handed where the code takes {expected}")]
        Shards {
            /// What the shards handed are: data, parity, present or wanted.
            role: Role,
            /// The shards handed.
            given: usize,
            /// The shards the place takes.
            expected: usize,
        },
        /// A shard whose length differs from the first one handed.
        #[error("shard {shard} is {length} bytes long where the first one handed is {expected}")]
        Length {
            /// The shard's index in the code.
            shard: usize,
            /// Its length in bytes.
            length: usize,
            /// The first shard's length.
            expected: usize,
        },
        /// Shards whose length is no multiple of a block.
        #[error(
            "shards of {length} bytes are no multiple of the codec's block of {} bytes",
            crate::BLOCK
        )]
        Alignment {
            /// Their length in bytes.
            length: usize,
        },
        /// An index of a shard the code does not have.
        #[error("shard {index} is beyond the code's {shards} shards")]
        Index {
            /// The index named.
            index: usize,
            /// The code's shards, data and parity.
            shards: usize,
        },
        /// Present shards named out of increasing order, or one twice.
        #[error(
            "the present shards are to be named once each, in increasing order, and shard {index} \
             follows one no smaller"
        )]
        Order {
            /// The index that follows one no smaller than it.
            index: usize,
        },
        /// A wanted shard named twice.
        #[error("shard {index} is wanted twice")]
        Repeated {
            /// The index named again.
            index: usize,
        },
    }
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
