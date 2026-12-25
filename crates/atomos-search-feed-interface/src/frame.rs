// SPDX-License-Identifier: Apache-2.0

//! A frame of the feed, as the service writes it and the person's service
//! reads it: its length in four bytes, little-endian, then that many bytes
//! -- one read of the group, at most a [`BATCH`], or none, which ends the
//! answer to a `?`.

use std::io::Write;

use crate::{BATCH, Error};

/// `bytes` written to `to` as one frame: their length, then them.
///
/// # Errors
///
/// What writing to `to` failed with.
pub fn write(mut to: impl Write, bytes: &[u8]) -> Result<(), std::io::Error> {
    // A frame is a read of a group: at most a batch, far below what four
    // bytes say.
    let length = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
    to.write_all(&length.to_le_bytes())?;
    to.write_all(bytes)
}

/// The first whole frame of the bytes `pending`, taken from them; none
/// where it has not come whole.
///
/// # Errors
///
/// [`Error::Frame`] for a frame that says more than a batch.
pub fn read(pending: &mut Vec<u8>) -> Result<Option<Vec<u8>>, Error> {
    let Some(&[a, b, c, d]) = pending.get(..4) else {
        return Ok(None);
    };
    let length = u32::from_le_bytes([a, b, c, d]) as usize;
    if length > BATCH {
        return Err(Error::Frame { length });
    }
    if pending.len() < 4 + length {
        return Ok(None);
    }
    let frame = pending[4..4 + length].to_vec();
    pending.drain(..4 + length);
    Ok(Some(frame))
}

#[cfg(test)]
mod tests {
    use proptest::collection::vec;
    use proptest::prelude::{any, proptest};

    use super::{read, write};
    use crate::{BATCH, Error};

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-PERM-75. Technique: property, frames
        /// of any bytes cut at any place. Oracle: invariant, what the
        /// writer wrote the reader reads back whole and in order.
        #[test]
        fn frames_written_are_read_back_however_the_bytes_come(
            frames in vec(vec(any::<u8>(), 0..64), 0..8),
            cut in 1_usize..16,
        ) {
            let mut written = Vec::new();
            for bytes in &frames {
                write(&mut written, bytes).expect("written to memory");
            }
            let mut pending = Vec::new();
            let mut taken = Vec::new();
            for part in written.chunks(cut) {
                pending.extend_from_slice(part);
                while let Some(one) = read(&mut pending).expect("a frame") {
                    taken.push(one);
                }
            }
            assert_eq!(pending, Vec::<u8>::new());
            assert_eq!(taken, frames);
        }

        /// Verifies: REQ-PERM-75. Technique: property, any bytes. Oracle: invariant, a frame
        /// taken shortens what is pending by its length and four, and a
        /// length past a batch is refused.
        #[test]
        fn any_bytes_are_frames_or_a_length_refused_without_a_panic(
            bytes in vec(any::<u8>(), 0..256),
        ) {
            let mut pending = bytes;
            loop {
                let before = pending.len();
                match read(&mut pending) {
                    Ok(Some(one)) => assert_eq!(pending.len(), before - 4 - one.len()),
                    Ok(None) => break,
                    Err(Error::Frame { length }) => {
                        assert!(length > BATCH);
                        break;
                    }
                    Err(other) => panic!("{other:?}"),
                }
            }
        }
    }

    /// Verifies: REQ-PERM-75. Technique: example, the vector of the
    /// interface's description: a frame's length is four bytes,
    /// little-endian. Oracle:
    /// specification, `data/de.ts13.atomos.SearchFeed.varlink`.
    #[test]
    fn a_frame_is_its_length_little_endian_then_its_bytes() {
        let mut written = Vec::new();
        write(&mut written, b"ab").expect("written to memory");
        write(&mut written, b"").expect("written to memory");
        assert_eq!(written, [2, 0, 0, 0, b'a', b'b', 0, 0, 0, 0]);
    }

    /// Verifies: REQ-PERM-75. Technique: boundary, a frame of a batch and
    /// one byte more. Oracle: specification, a frame is
    /// at most one read of the group.
    #[test]
    fn a_frame_of_a_batch_is_read_and_one_byte_more_is_refused() {
        let mut whole = Vec::new();
        write(&mut whole, &vec![7; BATCH]).expect("written to memory");
        assert_eq!(
            read(&mut whole).expect("a batch").map(|one| one.len()),
            Some(BATCH)
        );
        let mut over = u32::try_from(BATCH + 1)
            .expect("small")
            .to_le_bytes()
            .to_vec();
        let refused = read(&mut over).expect_err("too long");
        assert!(
            matches!(refused, Error::Frame { length } if length == BATCH + 1),
            "{refused:?}"
        );
    }
}
