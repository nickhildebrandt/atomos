// SPDX-License-Identifier: Apache-2.0

//! OpenPGP's framing: packets, and the integers inside them.
//!
//! What a key file and a signature are made of. Nothing here knows what a
//! packet means; it knows where one ends, and refuses one that does not end
//! where it says. Partial lengths and the old indeterminate length are refused:
//! they are for streamed data, and neither a key nor a signature is that.

use super::Error;

/// One packet: what it is, and what it holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Packet<'a> {
    pub(super) tag: u8,
    pub(super) body: &'a [u8],
}

/// Every packet in a run of them, in order.
pub(super) fn packets(mut bytes: &[u8]) -> Result<Vec<Packet<'_>>, Error> {
    let mut out = Vec::new();
    while !bytes.is_empty() {
        let mut reader = Reader::new(bytes);
        let packet = framed(&mut reader).map_err(Error::framing_of)?;
        out.push(packet);
        bytes = reader.rest();
    }
    Ok(out)
}

/// The next packet: where it ends is all a read here says, so each of its
/// refusals is one of framing.
fn framed<'a>(reader: &mut Reader<'a>) -> Result<Packet<'a>, Error> {
    let first = reader.u8()?;
    if first & 0x80 == 0 {
        return Err(Error::packet(
            "a packet whose first byte does not say it is one".to_owned(),
        ));
    }
    let (tag, length) = if first & 0x40 == 0 {
        // The old format: the tag in four bits, and two bits for how long
        // the length is.
        let tag = (first >> 2) & 0x0f;
        let length = match first & 0x03 {
            0 => usize::from(reader.u8()?),
            1 => usize::from(reader.u16()?),
            2 => to_usize(reader.u32()?),
            _ => {
                return Err(Error::packet("a packet of indeterminate length".to_owned()));
            }
        };
        (tag, length)
    } else {
        (first & 0x3f, new_length(reader)?)
    };
    let body = reader.take(length)?;
    Ok(Packet { tag, body })
}

/// A packet's length in the new format: one, two or five octets. The
/// partial form, a power of two followed by more -- a first octet from 224
/// to 254 -- is refused.
fn new_length(reader: &mut Reader<'_>) -> Result<usize, Error> {
    let first = reader.u8()?;
    match first {
        224..=254 => Err(Error::packet(
            "a packet in parts, which no key or signature is".to_owned(),
        )),
        _ => length_from(first, reader),
    }
}

/// A subpacket's length (RFC 9580, 5.2.3.7): one, two or five octets,
/// every first octet from 192 to 254 the first of two -- a subpacket has no
/// partial form.
pub(super) fn subpacket_length(reader: &mut Reader<'_>) -> Result<usize, Error> {
    let first = reader.u8()?;
    length_from(first, reader)
}

/// The length whose first octet is `first`, read on from `reader`: below
/// 192 that octet alone, 255 four more, anything else one more.
fn length_from(first: u8, reader: &mut Reader<'_>) -> Result<usize, Error> {
    match first {
        0..=191 => Ok(usize::from(first)),
        255 => Ok(to_usize(reader.u32()?)),
        _ => {
            let second = reader.u8()?;
            Ok(((usize::from(first) - 192) << 8) + usize::from(second) + 192)
        }
    }
}

/// Every target atomos builds for addresses at least 32 bits, which the
/// build holds it to: a four-octet length is an index as it stands.
const _: () = assert!(usize::BITS >= u32::BITS);

/// A four-octet length as the index it is: a widening.
const fn to_usize(value: u32) -> usize {
    value as usize
}

/// Reading a packet's body from the front, every read checked against what
/// is left.
#[derive(Debug, Clone)]
pub(super) struct Reader<'a> {
    bytes: &'a [u8],
}

impl<'a> Reader<'a> {
    /// A reader at the front of `bytes`.
    pub(super) fn new(bytes: &'a [u8]) -> Self {
        Self { bytes }
    }

    /// The next `count` bytes.
    pub(super) fn take(&mut self, count: usize) -> Result<&'a [u8], Error> {
        if count > self.bytes.len() {
            return Err(Error::packet(format!(
                "{count} bytes wanted where {} are left",
                self.bytes.len()
            )));
        }
        let (taken, rest) = self.bytes.split_at(count);
        self.bytes = rest;
        Ok(taken)
    }

    /// The next `N` bytes, as the array they are.
    pub(super) fn array<const N: usize>(&mut self) -> Result<[u8; N], Error> {
        let mut out = [0; N];
        out.copy_from_slice(self.take(N)?);
        Ok(out)
    }

    /// The next byte.
    pub(super) fn u8(&mut self) -> Result<u8, Error> {
        Ok(self.take(1)?[0])
    }

    /// The next two bytes, as the big-endian number OpenPGP writes.
    pub(super) fn u16(&mut self) -> Result<u16, Error> {
        Ok(u16::from_be_bytes(self.array()?))
    }

    /// The next four bytes, as the big-endian number OpenPGP writes.
    pub(super) fn u32(&mut self) -> Result<u32, Error> {
        Ok(u32::from_be_bytes(self.array()?))
    }

    /// A multiprecision integer: its length in bits, then its bytes, most
    /// significant first. Held to the form an encoder writes -- no leading
    /// zero byte, and exactly as many bits as it says -- so that one value
    /// has one encoding.
    pub(super) fn mpi(&mut self) -> Result<&'a [u8], Error> {
        let bits = usize::from(self.u16()?);
        let bytes = self.take(bits.div_ceil(8))?;
        let exact = match bytes.first() {
            None => bits == 0,
            Some(&top) => top != 0 && 8 * bytes.len() - bits == top.leading_zeros() as usize,
        };
        if !exact {
            return Err(Error::packet(
                "an integer whose length in bits is not its length".to_owned(),
            ));
        }
        Ok(bytes)
    }

    /// Whatever is left.
    pub(super) fn rest(&self) -> &'a [u8] {
        self.bytes
    }

    /// Whether everything has been read.
    pub(super) fn done(&self) -> bool {
        self.bytes.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::super::{Error, Malformed};
    use super::{Packet, Reader, packets};

    #[test]
    fn a_packet_ends_where_its_length_says_in_every_form() {
        // New format: one, two and five octets of length.
        let short = [0xc2, 2, 7, 8];
        assert_eq!(
            packets(&short).expect("one octet"),
            [Packet {
                tag: 2,
                body: &[7, 8]
            }]
        );
        let mut two = vec![0xc2, 192, 8];
        two.extend(vec![1; 200]);
        assert_eq!(packets(&two).expect("two octets")[0].body.len(), 200);
        let five = [0xc2, 255, 0, 0, 0, 1, 9];
        assert_eq!(packets(&five).expect("five octets")[0].body, [9]);
        // Old format: tag 2 with one, two and four octets of length.
        assert_eq!(packets(&[0x88, 1, 5]).expect("old, one")[0].body, [5]);
        assert_eq!(packets(&[0x89, 0, 1, 5]).expect("old, two")[0].tag, 2);
        assert_eq!(
            packets(&[0x8a, 0, 0, 0, 1, 5]).expect("old, four")[0].body,
            [5]
        );
        // Two in a row.
        assert_eq!(packets(&[0xc2, 0, 0xcd, 1, 4]).expect("two").len(), 2);

        for broken in [
            &[0x42, 0][..],         // not a packet
            &[0x8b, 5][..],         // old, indeterminate
            &[0xc2, 224, 1][..],    // new, partial
            &[0xc2, 3, 1][..],      // longer than what is there
            &[0xc2, 192][..],       // a two-octet length cut short
            &[0xc2, 255, 0, 0][..], // a five-octet length cut short
        ] {
            assert!(
                matches!(
                    packets(broken),
                    Err(Error::Malformed(Malformed::Framing(_)))
                ),
                "{broken:?}"
            );
        }
    }

    #[test]
    fn an_integer_has_one_encoding() {
        let read = |bytes: &[u8]| Reader::new(bytes).mpi().map(<[u8]>::to_vec);
        assert_eq!(read(&[0, 0]).expect("zero"), b"");
        assert_eq!(read(&[0, 1, 1]).expect("one"), [1]);
        assert_eq!(read(&[0, 9, 1, 0xff]).expect("nine bits"), [1, 0xff]);
        assert_eq!(read(&[0, 16, 0x80, 0]).expect("sixteen bits"), [0x80, 0]);
        for broken in [
            &[0, 8, 1][..],    // says eight bits, holds one
            &[0, 9, 0, 1][..], // a leading zero byte
            &[0, 2, 1][..],    // says two bits, holds one
            &[0, 16, 1][..],   // cut short
        ] {
            assert!(read(broken).is_err(), "{broken:?}");
        }
    }
}
