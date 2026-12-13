// SPDX-License-Identifier: Apache-2.0

//! A pack's delta, applied (`gitformat-pack(5)`, "Deltified
//! representation"): the length of the base and of the result, each a
//! little-endian number of seven bits a byte, then instructions -- copy
//! a stretch of the base, or insert the bytes that follow.

/// What is wrong with a delta.
#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    /// A length runs past the delta's end, or past what 64 bits hold.
    #[error("a length in the delta is cut short or too long")]
    Length,
    /// The delta is of a base of another length.
    #[error("the delta is of a base of {said} bytes, and its base has {has}")]
    Base {
        /// What the delta says.
        said: u64,
        /// What the base has.
        has: usize,
    },
    /// An instruction copies from outside the base, or inserts more than
    /// follows it.
    #[error("an instruction of the delta reaches past what it is given")]
    Reach,
    /// The instruction Git reserves.
    #[error("the delta holds the instruction nought, which Git reserves")]
    Reserved,
    /// The delta says a result longer than its reader takes.
    #[error("the delta says it makes {said} bytes, more than the {most} taken")]
    Long {
        /// What it says.
        said: u64,
        /// The most taken.
        most: usize,
    },
    /// The result is not the length the delta says.
    #[error("the delta makes {made} bytes, and says {said}")]
    Result {
        /// What it made, or at least.
        made: usize,
        /// What it says.
        said: u64,
    },
}

/// The size a copy of nought means: 64 KiB, as Git writes it.
const WHOLE: usize = 0x1_0000;

/// The result `delta` makes of `base`, where it says one of no more than
/// `most` bytes.
///
/// # Errors
///
/// [`Error`]: a length cut short, a delta of another base, a result longer
/// than `most`, an instruction that reaches past what it is given or that
/// Git reserves, or a result that is not the length the delta says.
pub fn apply(base: &[u8], delta: &[u8], most: usize) -> Result<Vec<u8>, Error> {
    let mut rest = delta;
    let of = length(&mut rest)?;
    if usize::try_from(of).ok() != Some(base.len()) {
        return Err(Error::Base {
            said: of,
            has: base.len(),
        });
    }
    let said = length(&mut rest)?;
    let expected = usize::try_from(said)
        .ok()
        .filter(|expected| *expected <= most)
        .ok_or(Error::Long { said, most })?;
    // Not all of it at once: a delta can say any length, and is believed
    // only as far as its instructions bear it out.
    let mut made = Vec::with_capacity(expected.min(delta.len().saturating_mul(4)));
    while let Some((&instruction, after)) = rest.split_first() {
        rest = after;
        if instruction & 0x80 != 0 {
            let mut offset = 0usize;
            for (bit, shift) in [(0x01, 0), (0x02, 8), (0x04, 16), (0x08, 24)] {
                if instruction & bit != 0 {
                    offset |= usize::from(take(&mut rest)?) << shift;
                }
            }
            let mut size = 0usize;
            for (bit, shift) in [(0x10, 0), (0x20, 8), (0x40, 16)] {
                if instruction & bit != 0 {
                    size |= usize::from(take(&mut rest)?) << shift;
                }
            }
            if size == 0 {
                size = WHOLE;
            }
            let copied = offset
                .checked_add(size)
                .and_then(|end| base.get(offset..end))
                .ok_or(Error::Reach)?;
            made.extend_from_slice(copied);
        } else if instruction == 0 {
            return Err(Error::Reserved);
        } else {
            let count = usize::from(instruction);
            let inserted = rest.get(..count).ok_or(Error::Reach)?;
            made.extend_from_slice(inserted);
            rest = &rest[count..];
        }
        if made.len() > expected {
            return Err(Error::Result {
                made: made.len(),
                said,
            });
        }
    }
    if made.len() != expected {
        return Err(Error::Result {
            made: made.len(),
            said,
        });
    }
    Ok(made)
}

/// One byte of the instructions.
fn take(rest: &mut &[u8]) -> Result<u8, Error> {
    let (&byte, after) = rest.split_first().ok_or(Error::Reach)?;
    *rest = after;
    Ok(byte)
}

/// A length at the head of a delta: seven bits a byte, the least
/// significant first, the high bit saying another follows.
fn length(rest: &mut &[u8]) -> Result<u64, Error> {
    let mut value = 0u64;
    let mut shift = 0u32;
    loop {
        let (&byte, after) = rest.split_first().ok_or(Error::Length)?;
        *rest = after;
        let bits = u64::from(byte & 0x7f);
        if shift > 63 || (shift > 0 && bits >> (64 - shift) != 0) {
            return Err(Error::Length);
        }
        value |= bits << shift;
        if byte & 0x80 == 0 {
            return Ok(value);
        }
        shift += 7;
    }
}

#[cfg(test)]
mod tests {
    use super::Error;

    /// The result `delta` makes of `base`, of a mebibyte at most.
    fn apply(base: &[u8], delta: &[u8]) -> Result<Vec<u8>, Error> {
        super::apply(base, delta, 1 << 20)
    }

    #[test]
    fn a_result_longer_than_is_taken_is_refused_before_it_is_made() {
        // A base of four bytes, a result said to be 300: 0xac 0x02.
        let delta = [4, 0xac, 0x02, 0x80];
        assert_eq!(
            super::apply(b"abcd", &delta, 299),
            Err(Error::Long {
                said: 300,
                most: 299
            })
        );
        assert_eq!(
            super::apply(b"abcd", &delta, 300),
            Err(Error::Reach),
            "taken, and then made as far as it goes"
        );
    }

    #[test]
    fn a_delta_copies_from_its_base_and_inserts_what_follows() {
        let base = b"the quick brown fox";
        // From 19 bytes to 21: copy 4 at 0, insert "slow ", copy 9 at 10,
        // insert "es" -- every offset and size byte present where needed.
        let delta = [
            19, 21, 0x90, 4, 5, b's', b'l', b'o', b'w', b' ', 0x91, 10, 9, 3, b'!', b'?', b'.',
        ];
        assert_eq!(
            apply(base, &delta[..delta.len() - 1]),
            Err(Error::Reach),
            "an insertion cut short"
        );
        assert_eq!(
            apply(base, &delta).as_deref(),
            Ok(&b"the slow brown fox!?."[..])
        );
    }

    #[test]
    fn a_copy_of_nought_is_sixty_four_kibibytes() {
        let base = vec![7u8; 0x1_0000 + 3];
        // 65539 and 65536, little-endian sevens: 0x83 0x80 0x04, 0x80 0x80 0x04.
        let delta = [0x83, 0x80, 0x04, 0x80, 0x80, 0x04, 0x80];
        assert_eq!(apply(&base, &delta).map(|made| made.len()), Ok(0x1_0000));
    }

    #[test]
    fn every_byte_of_a_copy_s_offset_and_size_is_read() {
        let mut base = vec![0u8; 0x0102_0304 + 0x10];
        base[0x0102_0304..0x0102_0304 + 3].copy_from_slice(b"abc");
        // The base's length, 0x01020314 in sevens; the result's, 3; then one
        // copy with all seven of its bytes: offset 0x01020304, size 3.
        let delta = [
            0x94, 0x86, 0x88, 0x08, 3, 0xff, 0x04, 0x03, 0x02, 0x01, 0x03, 0x00, 0x00,
        ];
        assert_eq!(apply(&base, &delta).as_deref(), Ok(&b"abc"[..]));
    }

    #[test]
    fn a_delta_that_reaches_past_what_it_is_given_is_refused() {
        let base = b"abcd";
        for (delta, refused) in [
            (&[][..], Error::Length),
            (&[4][..], Error::Length),
            (&[0x84][..], Error::Length),
            (&[5, 1][..], Error::Base { said: 5, has: 4 }),
            (&[4, 2, 0x91, 3, 2][..], Error::Reach),
            (&[4, 2, 0x91][..], Error::Reach),
            (&[4, 2, 0x90][..], Error::Reach),
            (&[4, 2, 0][..], Error::Reserved),
            (
                &[4, 2, 3, b'x', b'y', b'z'][..],
                Error::Result { made: 3, said: 2 },
            ),
            (&[4, 2, 1, b'x'][..], Error::Result { made: 1, said: 2 }),
            (
                &[
                    4, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x7f,
                ][..],
                Error::Length,
            ),
            (
                &[
                    4, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x80, 0x01,
                ][..],
                Error::Length,
            ),
        ] {
            assert_eq!(apply(base, delta), Err(refused), "{delta:?}");
        }
    }

    proptest::proptest! {
        #[test]
        fn a_delta_of_copies_and_insertions_makes_what_it_was_written_for(
            base in proptest::collection::vec(proptest::num::u8::ANY, 0..300),
            tail in proptest::collection::vec(proptest::num::u8::ANY, 0..300),
            kept in 0usize..300,
        ) {
            let kept = kept.min(base.len());
            let mut made = base[..kept].to_vec();
            made.extend_from_slice(&tail);
            let mut delta = Vec::new();
            for mut length in [base.len(), made.len()] {
                loop {
                    let byte = u8::try_from(length & 0x7f).expect("seven bits");
                    length >>= 7;
                    if length == 0 {
                        delta.push(byte);
                        break;
                    }
                    delta.push(byte | 0x80);
                }
            }
            if kept > 0 {
                delta.extend_from_slice(&[0x90, u8::try_from(kept).unwrap_or(0)]);
                if kept > 0xff {
                    delta.truncate(delta.len() - 2);
                    delta.extend_from_slice(&[
                        0xb0,
                        u8::try_from(kept & 0xff).expect("a byte"),
                        u8::try_from(kept >> 8).expect("a byte"),
                    ]);
                }
            }
            for chunk in tail.chunks(0x7f) {
                delta.push(u8::try_from(chunk.len()).expect("short"));
                delta.extend_from_slice(chunk);
            }
            proptest::prop_assert_eq!(apply(&base, &delta), Ok(made));
        }
    }
}
