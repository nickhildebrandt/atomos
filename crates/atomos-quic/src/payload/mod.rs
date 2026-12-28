// SPDX-License-Identifier: Apache-2.0

//! atomos's own.
//!
//! A packet's payload read as the frames it holds (RFC 9000 section 12.4),
//! with the reader every connection reads its packets with: the entry a
//! fuzz target feeds a peer's frames through, since the frames themselves
//! are the connection's own.

use bytes::Bytes;

use crate::frame;
use crate::transport_error::Error;

/// How many frames the payload `bytes` holds, read whole.
///
/// # Errors
///
/// The transport error RFC 9000 names for the first frame that does not
/// read -- `FRAME_ENCODING_ERROR`, `PROTOCOL_VIOLATION` --, as a connection
/// that received it would close with.
pub fn read(bytes: &[u8]) -> Result<usize, Error> {
    let mut count = 0;
    for frame in frame::Iter::new(Bytes::copy_from_slice(bytes))? {
        frame?;
        count += 1;
    }
    Ok(count)
}

#[cfg(test)]
mod tests;
