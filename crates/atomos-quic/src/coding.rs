// SPDX-License-Identifier: Apache-2.0

//! Follows `quinn-proto`: `src/coding.rs`; `BufExt` and `BufMutExt` named
//! `ReadCoded` and `WriteCoded`, the `Result` alias written out, and a
//! variable-length integer out of bounds a panic that says so.
//!
//! The wire's primitives: the fixed-width big-endian integers and the
//! addresses QUIC writes ([`Codec`]), each read from a buffer that may end
//! early ([`UnexpectedEnd`]), and the methods every reader and writer of the
//! crate takes them by.

use std::net::{Ipv4Addr, Ipv6Addr};

use bytes::{Buf, BufMut};

use crate::{VarInt, VarIntBoundsExceeded};

atomos_error::error! {
    /// A buffer that ended before the value read from it did.
    #[error("the bytes end before the value read from them does")]
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub struct UnexpectedEnd;
}

/// A value QUIC writes in a form of its own: read from the front of a
/// buffer, written at the end of one.
pub trait Codec: Sized {
    /// Reads a value from the front of `buffer`, taking its bytes.
    ///
    /// # Errors
    ///
    /// [`UnexpectedEnd`] where `buffer` ends before the value does; what it
    /// took of `buffer` then is unspecified.
    fn decode<B: Buf>(buffer: &mut B) -> Result<Self, UnexpectedEnd>;
    /// Writes the value at the end of `buffer`.
    fn encode<B: BufMut>(&self, buffer: &mut B);
}

impl Codec for u8 {
    fn decode<B: Buf>(buffer: &mut B) -> Result<Self, UnexpectedEnd> {
        if buffer.remaining() < 1 {
            return Err(UnexpectedEnd);
        }
        Ok(buffer.get_u8())
    }
    fn encode<B: BufMut>(&self, buffer: &mut B) {
        buffer.put_u8(*self);
    }
}

impl Codec for u16 {
    fn decode<B: Buf>(buffer: &mut B) -> Result<Self, UnexpectedEnd> {
        if buffer.remaining() < 2 {
            return Err(UnexpectedEnd);
        }
        Ok(buffer.get_u16())
    }
    fn encode<B: BufMut>(&self, buffer: &mut B) {
        buffer.put_u16(*self);
    }
}

impl Codec for u32 {
    fn decode<B: Buf>(buffer: &mut B) -> Result<Self, UnexpectedEnd> {
        if buffer.remaining() < 4 {
            return Err(UnexpectedEnd);
        }
        Ok(buffer.get_u32())
    }
    fn encode<B: BufMut>(&self, buffer: &mut B) {
        buffer.put_u32(*self);
    }
}

impl Codec for u64 {
    fn decode<B: Buf>(buffer: &mut B) -> Result<Self, UnexpectedEnd> {
        if buffer.remaining() < 8 {
            return Err(UnexpectedEnd);
        }
        Ok(buffer.get_u64())
    }
    fn encode<B: BufMut>(&self, buffer: &mut B) {
        buffer.put_u64(*self);
    }
}

impl Codec for Ipv4Addr {
    fn decode<B: Buf>(buffer: &mut B) -> Result<Self, UnexpectedEnd> {
        if buffer.remaining() < 4 {
            return Err(UnexpectedEnd);
        }
        let mut octets = [0; 4];
        buffer.copy_to_slice(&mut octets);
        Ok(octets.into())
    }
    fn encode<B: BufMut>(&self, buffer: &mut B) {
        buffer.put_slice(&self.octets());
    }
}

impl Codec for Ipv6Addr {
    fn decode<B: Buf>(buffer: &mut B) -> Result<Self, UnexpectedEnd> {
        if buffer.remaining() < 16 {
            return Err(UnexpectedEnd);
        }
        let mut octets = [0; 16];
        buffer.copy_to_slice(&mut octets);
        Ok(octets.into())
    }
    fn encode<B: BufMut>(&self, buffer: &mut B) {
        buffer.put_slice(&self.octets());
    }
}

/// A buffer read by [`Codec`]: what every reader of the crate takes its
/// values by.
pub(crate) trait ReadCoded {
    /// Reads a `T` from the front.
    fn get<T: Codec>(&mut self) -> Result<T, UnexpectedEnd>;
    /// Reads a variable-length integer (RFC 9000 section 16) from the
    /// front.
    fn get_var(&mut self) -> Result<u64, UnexpectedEnd>;
}

impl<T: Buf> ReadCoded for T {
    fn get<U: Codec>(&mut self) -> Result<U, UnexpectedEnd> {
        U::decode(self)
    }

    fn get_var(&mut self) -> Result<u64, UnexpectedEnd> {
        Ok(VarInt::decode(self)?.into_inner())
    }
}

/// A buffer written by [`Codec`]: what every writer of the crate puts its
/// values by.
pub(crate) trait WriteCoded {
    /// Writes `x` at the end.
    fn write<T: Codec>(&mut self, x: T);
    /// Writes `x`, below 2^62, as a variable-length integer (RFC 9000
    /// section 16) at the end.
    fn write_var(&mut self, x: u64);
}

impl<T: BufMut> WriteCoded for T {
    fn write<U: Codec>(&mut self, x: U) {
        x.encode(self);
    }

    fn write_var(&mut self, x: u64) {
        match VarInt::from_u64(x) {
            Ok(value) => value.encode(self),
            Err(VarIntBoundsExceeded) => panic!(
                "a value written as a variable-length integer is below 2^62: every caller writes a length, an identifier or a limit the transport holds below it"
            ),
        }
    }
}
