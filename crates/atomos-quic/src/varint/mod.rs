// SPDX-License-Identifier: Apache-2.0
//
// From quinn-proto 0.11.19 (src/varint.rs), under the MIT licence or the
// Apache License 2.0; its notice is in this crate's ATTRIBUTION.md. Adopted
// and changed for atomos as decision 0382 records.

//! QUIC's variable-length integer (RFC 9000 section 16): a value below
//! 2^62, written in one, two, four or eight bytes, the two high bits of the
//! first byte saying which.

use std::fmt;

use bytes::{Buf, BufMut};
use thiserror::Error;

use crate::coding::{Codec, UnexpectedEnd};

/// An integer less than 2^62, which RFC 9000 section 16 can write.
// It would be neat if we could express to Rust that the top two bits are
// available for use as enum discriminants.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct VarInt(pub(crate) u64);

impl VarInt {
    /// The largest value, 2^62 - 1.
    pub const MAX: Self = Self((1 << 62) - 1);
    /// The most bytes a value's encoding takes.
    pub const MAX_SIZE: usize = 8;

    /// The value `x`, which every `u32` can be.
    #[must_use]
    pub const fn from_u32(x: u32) -> Self {
        Self(x as u64)
    }

    /// The value `x`, where it is below 2^62.
    ///
    /// # Errors
    ///
    /// [`VarIntBoundsExceeded`] where `x` is 2^62 or more.
    pub fn from_u64(x: u64) -> Result<Self, VarIntBoundsExceeded> {
        if x <= Self::MAX.0 {
            Ok(Self(x))
        } else {
            Err(VarIntBoundsExceeded)
        }
    }

    /// The integer it holds.
    #[must_use]
    pub const fn into_inner(self) -> u64 {
        self.0
    }

    /// The number of bytes its encoding takes.
    pub(crate) const fn size(self) -> usize {
        Self::encoded_size(self.0)
    }

    /// The number of bytes the encoding of `value` takes, where it is
    /// below 2^62, as every `VarInt` is: 8 for every value of 2^30 and
    /// more.
    pub(crate) const fn encoded_size(value: u64) -> usize {
        if value < 1 << 6 {
            1
        } else if value < 1 << 14 {
            2
        } else if value < 1 << 30 {
            4
        } else {
            8
        }
    }
}

impl From<VarInt> for u64 {
    fn from(x: VarInt) -> Self {
        x.0
    }
}

impl From<u16> for VarInt {
    fn from(x: u16) -> Self {
        Self(x.into())
    }
}

impl From<u32> for VarInt {
    fn from(x: u32) -> Self {
        Self(x.into())
    }
}

impl TryFrom<u64> for VarInt {
    type Error = VarIntBoundsExceeded;
    /// Succeeds where `x` is below 2^62.
    fn try_from(x: u64) -> Result<Self, VarIntBoundsExceeded> {
        Self::from_u64(x)
    }
}

impl TryFrom<u128> for VarInt {
    type Error = VarIntBoundsExceeded;
    /// Succeeds where `x` is below 2^62.
    fn try_from(x: u128) -> Result<Self, VarIntBoundsExceeded> {
        Self::from_u64(u64::try_from(x).map_err(|_| VarIntBoundsExceeded)?)
    }
}

impl TryFrom<usize> for VarInt {
    type Error = VarIntBoundsExceeded;
    /// Succeeds where `x` is below 2^62.
    fn try_from(x: usize) -> Result<Self, VarIntBoundsExceeded> {
        Self::from_u64(u64::try_from(x).map_err(|_| VarIntBoundsExceeded)?)
    }
}

impl fmt::Debug for VarInt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl fmt::Display for VarInt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

/// A value of 2^62 or more, which no variable-length integer can hold.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("the value is 2^62 or more, beyond what a QUIC variable-length integer holds")]
pub struct VarIntBoundsExceeded;

impl Codec for VarInt {
    /// Reads one variable-length integer: the first byte's two high bits
    /// give its length, 1, 2, 4 or 8 bytes, and the rest of the bits its
    /// value, big-endian.
    fn decode<B: Buf>(buffer: &mut B) -> Result<Self, UnexpectedEnd> {
        let first = u8::decode(buffer)?;
        let length = 1_usize << (first >> 6);
        if buffer.remaining() < length - 1 {
            return Err(UnexpectedEnd);
        }
        let mut value = u64::from(first & 0b0011_1111);
        for _ in 1..length {
            value = (value << 8) | u64::from(buffer.get_u8());
        }
        Ok(Self(value))
    }

    /// Writes it in the fewest bytes that hold it, which RFC 9000 section
    /// 16 asks of a frame's type alone and allows of every value.
    fn encode<B: BufMut>(&self, buffer: &mut B) {
        let length = self.size();
        // The tag of 1, 2, 4 and 8 bytes is the length's binary logarithm.
        let tag = u64::from(length.trailing_zeros());
        buffer.put_uint(self.0 | (tag << (8 * length - 2)), length);
    }
}

#[cfg(test)]
mod tests;
