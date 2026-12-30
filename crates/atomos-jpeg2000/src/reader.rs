// SPDX-License-Identifier: Apache-2.0
//
// From hayro-jpeg2000's `reader` at upstream commit abc33a272 by Laurenz
// Stampfl and the hayro authors, under Apache-2.0 OR MIT (ATTRIBUTION.md);
// the reads without indexing and the reduction to what the decoder reads
// are atomos's own.

//! The reader of a JPEG 2000 codestream: its big-endian fields, its markers
//! and the bits of its packet headers, most significant bit first, with
//! the bit stuffing of T.800 B.10.1 -- after a byte of 0xFF the next byte
//! carries seven bits, its first bit a stuffed 0. The boxes of a JP2 file
//! around a codestream, and a code-block's raw passes (D.6), are read with
//! it too.

use crate::Error;

/// A reader of a codestream's fields, markers and stuffed packet-header
/// bits: named for what it reads, apart from the plain bit readers of the
/// other codecs, which know no markers and no stuffing.
#[derive(Debug, Clone)]
pub(crate) struct CodestreamReader<'a> {
    data: &'a [u8],
    /// The position of the next bit, in bits from the start.
    position: usize,
}

impl<'a> CodestreamReader<'a> {
    /// A reader at the first bit of `data`.
    pub(crate) fn new(data: &'a [u8]) -> Self {
        Self { data, position: 0 }
    }

    /// Moves to the start of the next byte, unless at the start of one.
    pub(crate) fn align(&mut self) {
        let bit = self.position % 8;
        if bit != 0 {
            self.position += 8 - bit;
        }
    }

    /// Whether every byte has been read.
    pub(crate) fn at_end(&self) -> bool {
        self.byte_position() >= self.data.len()
    }

    /// Moves past the last byte.
    pub(crate) fn jump_to_end(&mut self) {
        self.position = self.data.len().saturating_mul(8);
    }

    /// The bytes left from the current one on.
    pub(crate) fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.byte_position())
    }

    /// The bytes from the current one on.
    pub(crate) fn tail(&self) -> Option<&'a [u8]> {
        self.data.get(self.byte_position()..)
    }

    /// The offset of the current byte.
    pub(crate) fn offset(&self) -> usize {
        self.byte_position()
    }

    /// The next `length` bytes, from a byte boundary.
    pub(crate) fn read_bytes(&mut self, length: usize) -> Option<&'a [u8]> {
        let start = self.byte_position();
        let bytes = self.data.get(start..start.checked_add(length)?)?;
        self.position = (start + length).checked_mul(8)?;
        Some(bytes)
    }

    /// The next byte.
    pub(crate) fn read_byte(&mut self) -> Option<u8> {
        self.read_bytes(1)?.first().copied()
    }

    /// Moves past `length` bytes.
    pub(crate) fn skip_bytes(&mut self, length: usize) -> Option<()> {
        self.read_bytes(length).map(|_| ())
    }

    /// The next two bytes, big-endian.
    pub(crate) fn read_u16(&mut self) -> Option<u16> {
        Some(u16::from_be_bytes(self.read_bytes(2)?.try_into().ok()?))
    }

    /// The next four bytes, big-endian.
    pub(crate) fn read_u32(&mut self) -> Option<u32> {
        Some(u32::from_be_bytes(self.read_bytes(4)?.try_into().ok()?))
    }

    /// The next eight bytes, big-endian.
    pub(crate) fn read_u64(&mut self) -> Option<u64> {
        Some(u64::from_be_bytes(self.read_bytes(8)?.try_into().ok()?))
    }

    /// The next bit.
    fn read_bit(&mut self) -> Option<u32> {
        let byte = u32::from(*self.data.get(self.byte_position())?);
        let shift = 7 - self.position % 8;
        self.position += 1;
        Some((byte >> shift) & 1)
    }

    /// The next `width` bits, from 0 to 32, as a number, skipping each
    /// stuffed bit (T.800 B.10.1).
    pub(crate) fn read_bits_with_stuffing(&mut self, width: u8) -> Option<u32> {
        let mut value: u32 = 0;
        for _ in 0..width {
            let needs_stuff_bit = self.needs_stuff_bit();
            value = (value << 1) | self.read_bit()?;
            if needs_stuff_bit && self.read_bit()? != 0 {
                return None;
            }
        }
        Some(value)
    }

    /// The next `width` bits as [`Self::read_bits_with_stuffing`] reads
    /// them, the reader left where it is.
    pub(crate) fn peek_bits_with_stuffing(&self, width: u8) -> Option<u32> {
        self.clone().read_bits_with_stuffing(width)
    }

    /// The next marker's code, the byte after its 0xFF.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] when the data end before the marker does;
    /// [`Error::NoMarker`] when the next bytes are no marker.
    pub(crate) fn read_marker(&mut self) -> Result<u8, Error> {
        const CUT: Error = Error::Truncated("inside a marker");
        match self.data.get(self.byte_position()) {
            Some(0xFF) => {
                self.position += 8;
                self.read_byte().ok_or(CUT)
            }
            Some(_) => Err(Error::NoMarker),
            None => Err(CUT),
        }
    }

    /// The next marker's code, the reader left where it is.
    ///
    /// # Errors
    ///
    /// As [`Self::read_marker`].
    pub(crate) fn next_marker(&self) -> Result<u8, Error> {
        self.clone().read_marker()
    }

    /// The next marker's code, the reader left where it is; none where
    /// the bytes are no marker or the data end.
    pub(crate) fn peek_marker(&self) -> Option<u8> {
        self.next_marker().ok()
    }

    /// Whether the marker segment about to be read, its length `Lmar`
    /// first (T.800 A.1.3), lies within the data.
    ///
    /// # Errors
    ///
    /// [`Error::Truncated`] naming `segment` where the data end inside it.
    pub(crate) fn segment_fits(&self, segment: &'static str) -> Result<(), Error> {
        let length = self.clone().read_u16().ok_or(Error::Truncated(segment))?;
        if usize::from(length) > self.remaining() {
            return Err(Error::Truncated(segment));
        }
        Ok(())
    }

    fn byte_position(&self) -> usize {
        self.position / 8
    }

    /// Whether the bit about to be read is the last of a byte of 0xFF, so
    /// that the next is stuffed.
    fn needs_stuff_bit(&self) -> bool {
        self.position % 8 == 7 && self.data.get(self.byte_position()) == Some(&0xFF)
    }
}

#[cfg(test)]
mod tests {
    use super::CodestreamReader;
    use crate::Error;

    /// Verifies: REQ-PDF-19. Technique: partition. Oracle: specification.
    /// (T.800 B.10.1: after 0xFF, the next byte's first bit is a stuffed 0,
    /// skipped; a stuffed 1 is an error.)
    #[test]
    fn a_stuffed_bit_after_0xff_is_skipped_and_a_stuffed_one_refused() {
        let mut reader = CodestreamReader::new(&[0xFF, 0x7F]);
        assert_eq!(reader.read_bits_with_stuffing(15), Some(0x7FFF));
        assert!(reader.at_end());
        let mut reader = CodestreamReader::new(&[0xFF, 0x80]);
        assert_eq!(reader.read_bits_with_stuffing(9), None);
        let reader = CodestreamReader::new(&[0xA0]);
        assert_eq!(reader.peek_bits_with_stuffing(3), Some(0b101));
        assert_eq!(reader.offset(), 0);
    }

    /// Verifies: REQ-PDF-19. Technique: boundary. Oracle: specification.
    /// (A read past the end gives nothing and moves nowhere.)
    #[test]
    fn reads_past_the_end_give_nothing() {
        let mut reader = CodestreamReader::new(&[0x12, 0x34, 0x56]);
        assert_eq!(reader.read_u32(), None);
        assert_eq!(reader.read_u16(), Some(0x1234));
        assert_eq!(reader.read_u64(), None);
        assert_eq!(reader.read_byte(), Some(0x56));
        assert_eq!(reader.read_byte(), None);
        assert_eq!(reader.read_bits_with_stuffing(1), None);
        let cut = Err(Error::Truncated("inside a marker"));
        assert_eq!(reader.read_marker(), cut);
        let mut reader = CodestreamReader::new(&[0xFF]);
        assert_eq!(reader.read_marker(), cut);
        let mut reader = CodestreamReader::new(&[0x01, 0xFF, 0x90]);
        assert_eq!(reader.next_marker(), Err(Error::NoMarker));
        reader.read_bits_with_stuffing(1);
        reader.align();
        assert_eq!(reader.peek_marker(), Some(0x90));
        reader.align();
        assert_eq!(reader.read_marker(), Ok(0x90));
        let mut reader = CodestreamReader::new(&[0x01, 0x02]);
        reader.jump_to_end();
        assert_eq!(reader.tail(), Some(&[][..]));
    }

    /// Verifies: REQ-PDF-19. Technique: boundary. Oracle: specification.
    /// (T.800 A.1.3: a marker segment's length counts itself and what
    /// follows; one that fits the data exactly is read, one a byte longer,
    /// or a length cut in two, ends the data inside it.)
    #[test]
    fn a_marker_segment_past_the_data_s_end_is_cut() {
        let cut = Err(Error::Truncated("inside the COM marker segment"));
        let fits = CodestreamReader::new(&[0x00, 0x04, 0xAB, 0xCD]);
        assert_eq!(fits.segment_fits("inside the COM marker segment"), Ok(()));
        assert_eq!(fits.remaining(), 4);
        let long = CodestreamReader::new(&[0x00, 0x05, 0xAB, 0xCD]);
        assert_eq!(long.segment_fits("inside the COM marker segment"), cut);
        let half = CodestreamReader::new(&[0x00]);
        assert_eq!(half.segment_fits("inside the COM marker segment"), cut);
    }
}
