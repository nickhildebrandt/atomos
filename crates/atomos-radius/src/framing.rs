// SPDX-License-Identifier: Apache-2.0

//! Where a packet ends in a TLS stream: RADIUS/TLS carries packets back to
//! back, with nothing before, between or after them, and each says its own
//! Length (RFC 6614 section 2.5; draft-ietf-radext-radiusdtls-bis-18
//! section 4.1, the revision this crate is written against). A packet may
//! arrive in pieces, so a part of one is no fault: more is read. A Length
//! below the header or above [`LONGEST`] is (bis-18 section 3.12), and the
//! connection it came over is closed, as no later packet can be told apart.
//!
//! [`next`] reads one packet's bytes from the stream it is handed and
//! nothing more, so that the next call starts at the next packet; what it
//! reads it never holds longer than [`LONGEST`] bytes.

use std::io::{ErrorKind, Read};

use crate::{Error, Fault, HEADER, LONGEST};

/// The bytes before and of the Length: Code, Reserved-1 and Length.
const LENGTH_ENDS: usize = 4;

/// Why no packet came from a stream.
#[derive(Debug, thiserror::Error)]
pub enum Unframed {
    /// Its Length is no packet's.
    #[error("no packet's length")]
    Malformed(#[from] Error),
    /// The stream ended inside a packet, after `held` of its bytes.
    #[error("the stream ended after {held} bytes of a packet")]
    CutShort {
        /// The bytes of the packet read.
        held: usize,
    },
    /// The stream failed.
    #[error("the stream failed")]
    Carried(#[source] std::io::Error),
}

/// How many bytes the packet whose first bytes are `bytes` takes: its
/// Length, from its third and fourth byte, held to [`HEADER`] and
/// [`LONGEST`].
///
/// # Errors
///
/// [`Fault::HeaderCutShort`] where `bytes` hold no Length,
/// [`Fault::LengthBelowHeader`] or [`Fault::LengthAboveLongest`].
pub fn length(bytes: &[u8]) -> Result<usize, Error> {
    let Some(&[_, _, high, low]) = bytes.get(..LENGTH_ENDS) else {
        return Err(Error::new(bytes.len(), Fault::HeaderCutShort));
    };
    let said = u16::from_be_bytes([high, low]);
    let length = usize::from(said);
    if length < HEADER {
        return Err(Error::new(2, Fault::LengthBelowHeader(said)));
    }
    if length > LONGEST {
        return Err(Error::new(2, Fault::LengthAboveLongest(said)));
    }
    Ok(length)
}

/// The bytes of the next packet `source` carries, whole -- as many as its
/// Length says, and no byte more read -- or none where `source` ended
/// before a packet's first byte: the peer closed between packets.
///
/// # Errors
///
/// [`Unframed::Malformed`] for a Length no packet has,
/// [`Unframed::CutShort`] where `source` ended inside a packet, and
/// [`Unframed::Carried`] where reading it failed.
pub fn next(source: &mut impl Read) -> Result<Option<Vec<u8>>, Unframed> {
    let mut start = [0; LENGTH_ENDS];
    match filled(source, &mut start)? {
        0 => return Ok(None),
        LENGTH_ENDS => {}
        held => return Err(Unframed::CutShort { held }),
    }
    let length = length(&start)?;
    let mut packet = vec![0; length];
    packet[..LENGTH_ENDS].copy_from_slice(&start);
    let held = LENGTH_ENDS + filled(source, &mut packet[LENGTH_ENDS..])?;
    if held < length {
        return Err(Unframed::CutShort { held });
    }
    Ok(Some(packet))
}

/// How many bytes of `into` `source` filled, from its start, before it was
/// full or `source` ended: a read interrupted is made again.
///
/// # Errors
///
/// [`Unframed::Carried`] for any other failure.
fn filled(source: &mut impl Read, into: &mut [u8]) -> Result<usize, Unframed> {
    let mut held = 0;
    while held < into.len() {
        match source.read(&mut into[held..]) {
            Ok(0) => break,
            Ok(read) => held += read,
            Err(error) if error.kind() == ErrorKind::Interrupted => {}
            Err(error) => return Err(Unframed::Carried(error)),
        }
    }
    Ok(held)
}
