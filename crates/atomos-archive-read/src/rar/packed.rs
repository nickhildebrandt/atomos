// SPDX-License-Identifier: Apache-2.0
//
// From rar-reader 0.1.0 by Josh Lambert, under the 2-clause BSD licence
// (its notice is in this crate's ATTRIBUTION.md). Adopted and changed for
// atomos as decision 0339 records.

//! An entry's stored bytes as one stream, across the volumes they are
//! split over.

use std::io::{self, Read, Seek, SeekFrom};

use super::entry::Segment;

/// The stretches of one entry's stored bytes, read in order, each volume
/// sought to where its stretch begins. It ends after the last byte of the
/// last stretch; a volume that ends before its stretch does is an error.
pub(crate) struct Packed<'a, R> {
    /// The archive's volumes.
    volumes: &'a mut [R],
    /// The entry's stretches.
    segments: &'a [Segment],
    /// The stretch to read after the one being read.
    next: usize,
    /// The volume of the stretch being read.
    current: usize,
    /// What is left of the stretch being read.
    left: u64,
    /// What is left of every stretch.
    remaining: u64,
}

impl<'a, R: Read + Seek> Packed<'a, R> {
    /// The stream of `segments` in `volumes`.
    pub(crate) fn new(volumes: &'a mut [R], segments: &'a [Segment]) -> Self {
        Self {
            volumes,
            segments,
            next: 0,
            current: 0,
            left: 0,
            remaining: segments
                .iter()
                .fold(0, |sum, segment| sum.saturating_add(segment.length)),
        }
    }

    /// How many stored bytes are left to read.
    pub(crate) fn remaining(&self) -> u64 {
        self.remaining
    }
}

impl<R: Read + Seek> Read for Packed<'_, R> {
    fn read(&mut self, into: &mut [u8]) -> io::Result<usize> {
        while self.left == 0 {
            let Some(segment) = self.segments.get(self.next) else {
                return Ok(0);
            };
            self.next += 1;
            // Every stretch lies in a volume the archive holds: the reader
            // made it while it read that volume.
            let volume = usize::try_from(segment.volume).unwrap_or(usize::MAX);
            self.volumes
                .get_mut(volume)
                .ok_or_else(|| io::Error::other("a stretch of data lies in no volume"))?
                .seek(SeekFrom::Start(segment.offset))?;
            self.current = volume;
            self.left = segment.length;
        }
        let wanted = into
            .len()
            .min(usize::try_from(self.left).unwrap_or(usize::MAX));
        let read = self.volumes[self.current].read(&mut into[..wanted])?;
        if read == 0 && wanted > 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "a volume ends inside an entry's stored bytes",
            ));
        }
        self.left -= read as u64;
        self.remaining = self.remaining.saturating_sub(read as u64);
        Ok(read)
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Cursor, ErrorKind, Read};

    use super::{Packed, Segment};

    #[test]
    fn the_stretches_are_read_in_their_order_across_volumes() {
        let mut volumes = [
            Cursor::new(b"..abc..".to_vec()),
            Cursor::new(b"defg".to_vec()),
        ];
        let segments = [
            Segment {
                volume: 0,
                offset: 2,
                length: 3,
            },
            Segment {
                volume: 1,
                offset: 0,
                length: 0,
            },
            Segment {
                volume: 1,
                offset: 1,
                length: 3,
            },
        ];
        let mut packed = Packed::new(&mut volumes, &segments);
        assert_eq!(packed.remaining(), 6);
        let mut read = Vec::new();
        packed
            .read_to_end(&mut read)
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(read, b"abcefg");
        assert_eq!(packed.remaining(), 0);
    }

    #[test]
    fn a_volume_that_ends_inside_its_stretch_is_cut_short() {
        let mut volumes = [Cursor::new(b"ab".to_vec())];
        let segments = [Segment {
            volume: 0,
            offset: 1,
            length: 5,
        }];
        let mut read = Vec::new();
        let error = Packed::new(&mut volumes, &segments)
            .read_to_end(&mut read)
            .expect_err("a stretch past its volume's end");
        assert_eq!(error.kind(), ErrorKind::UnexpectedEof);
        assert_eq!(read, b"b");
    }

    #[test]
    fn a_stretch_in_no_volume_is_refused_and_never_read() {
        let mut volumes = [Cursor::new(b"ab".to_vec())];
        let segments = [Segment {
            volume: 4,
            offset: 0,
            length: 1,
        }];
        let error = Packed::new(&mut volumes, &segments)
            .read(&mut [0; 1])
            .expect_err("no volume 4");
        assert_eq!(error.kind(), ErrorKind::Other);
    }
}
