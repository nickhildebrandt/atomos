// SPDX-License-Identifier: Apache-2.0

//! The one bounded cursor every reader of this crate reads with: each
//! field taken from the bytes that remain, a field longer than what
//! remains refused at its place, never read past. The bytes lie where
//! they lie -- in memory, or in the machine's list file read by position
//! ([`Place`]) -- and are copied out a window at a time, so that reading a
//! list of many megabytes holds no more of it than one window.

use atomos_clubcard::Place;

use crate::Unread;

/// The bytes a cursor copies out of its place at once, where a field
/// needs fewer: few reads for a list's whole length, one window held.
const WINDOW: usize = 64 << 10;

/// Bytes read from the front, the place of the next field kept.
pub(crate) struct Cursor<'a> {
    /// Where the bytes lie.
    place: &'a dyn Place,
    /// Where in the place the cursor's first byte lies: places count from
    /// it.
    base: u64,
    /// How many bytes the cursor reads.
    length: usize,
    /// The place of the next field.
    at: usize,
    /// Where the window held begins.
    held: usize,
    /// The bytes last copied out.
    window: Vec<u8>,
}

impl<'a> Cursor<'a> {
    /// A cursor at `base` of `place`, reading `length` bytes.
    pub(crate) fn on(place: &'a dyn Place, base: u64, length: usize) -> Self {
        Self {
            place,
            base,
            length,
            at: 0,
            held: 0,
            window: Vec::new(),
        }
    }

    /// The place of the next field.
    pub(crate) fn at(&self) -> usize {
        self.at
    }

    /// How many bytes remain.
    pub(crate) fn remaining(&self) -> usize {
        self.length - self.at
    }

    /// The next `length` bytes, refused as `field` where fewer remain or
    /// where they could not be read: copied out of the place with what
    /// follows them, up to a window, where the window held does not hold
    /// them.
    pub(crate) fn take(&mut self, length: usize, field: &'static str) -> Result<&[u8], Unread> {
        let at = self.at;
        if length > self.remaining() {
            return Err(Unread::Short { at, field });
        }
        let end = at + length;
        if at < self.held || end > self.held + self.window.len() {
            let copied = length.max(WINDOW).min(self.remaining());
            self.window.resize(copied, 0);
            let from = self
                .base
                .saturating_add(u64::try_from(at).unwrap_or(u64::MAX));
            self.place
                .copy_at(from, &mut self.window)
                .map_err(|error| Unread::Failed {
                    at,
                    field,
                    kind: error.kind(),
                })?;
            self.held = at;
        }
        self.at = end;
        Ok(&self.window[at - self.held..end - self.held])
    }

    /// The next `length` bytes passed over, refused as `field` where fewer
    /// remain: nothing of them is read.
    pub(crate) fn skip(&mut self, length: usize, field: &'static str) -> Result<(), Unread> {
        let at = self.at;
        if length > self.remaining() {
            return Err(Unread::Short { at, field });
        }
        self.at += length;
        Ok(())
    }

    /// The next `N` bytes as an array.
    pub(crate) fn array<const N: usize>(&mut self, field: &'static str) -> Result<[u8; N], Unread> {
        let at = self.at;
        let (array, _) = self.take(N, field)?.as_chunks::<N>();
        array.first().copied().ok_or(Unread::Short { at, field })
    }

    /// The next byte.
    pub(crate) fn byte(&mut self, field: &'static str) -> Result<u8, Unread> {
        self.array::<1>(field).map(|[byte]| byte)
    }

    /// The next eight bytes, a little-endian `u64`.
    pub(crate) fn u64(&mut self, field: &'static str) -> Result<u64, Unread> {
        self.array(field).map(u64::from_le_bytes)
    }

    /// The next four bytes, a little-endian `u32`.
    pub(crate) fn u32(&mut self, field: &'static str) -> Result<u32, Unread> {
        self.array(field).map(u32::from_le_bytes)
    }

    /// A count of items of at least `least` bytes each, as `read` takes
    /// it, refused where more are counted than the bytes that remain could
    /// hold: a hostile count reserves nothing.
    pub(crate) fn count(
        &mut self,
        read: fn(&mut Self, &'static str) -> Result<u64, Unread>,
        least: usize,
        field: &'static str,
    ) -> Result<usize, Unread> {
        let at = self.at;
        let counted = read(self, field)?;
        usize::try_from(counted)
            .ok()
            .filter(|count| count.saturating_mul(least) <= self.remaining())
            .ok_or(Unread::Counted {
                at,
                field,
                count: counted,
            })
    }

    /// The next four bytes, a little-endian `u32`, widened.
    pub(crate) fn u32_wide(&mut self, field: &'static str) -> Result<u64, Unread> {
        self.u32(field).map(u64::from)
    }

    /// Whether every byte was read; refused as trailing where not.
    pub(crate) fn end(&self) -> Result<(), Unread> {
        if self.remaining() == 0 {
            Ok(())
        } else {
            Err(Unread::Trailing { at: self.at })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Cursor, WINDOW};
    use crate::Unread;

    /// A cursor at the start of `bytes`.
    fn of<'a>(bytes: &'a &'a [u8]) -> Cursor<'a> {
        Cursor::on(bytes, 0, bytes.len())
    }

    /// Verifies: REQ-REVOCATION-12. Technique: boundary. Oracle:
    /// specification (a field is taken from what remains, never past it).
    /// A field of exactly what remains is taken, one byte longer refused at
    /// its start, and the cursor stays where it was.
    #[test]
    fn a_field_is_taken_from_what_remains_and_never_past_it() {
        let bytes: &[u8] = &[1, 2, 3, 4, 5, 6, 7, 8, 9];
        let mut cursor = of(&bytes);
        assert_eq!(cursor.byte("a byte"), Ok(1));
        assert_eq!(
            cursor.u64("a long").map(u64::to_le_bytes),
            Ok([2, 3, 4, 5, 6, 7, 8, 9])
        );
        assert_eq!(cursor.end(), Ok(()));
        let bytes: &[u8] = &[1, 0, 0];
        let mut cursor = of(&bytes);
        assert_eq!(
            cursor.u32("a word"),
            Err(Unread::Short {
                at: 0,
                field: "a word"
            })
        );
        assert_eq!(cursor.at(), 0);
        assert_eq!(cursor.end(), Err(Unread::Trailing { at: 0 }));
    }

    /// Verifies: REQ-REVOCATION-12. Technique: boundary. Oracle:
    /// specification (a count no larger than what remains could hold).
    /// A count is taken where its items fit in what remains, and refused
    /// one item beyond, before anything is reserved.
    ///
    /// Verifies: REQ-REVOCATION-12. Technique: boundary. Oracle:
    /// specification (the window held, and a place read anew past it).
    /// Fields are read from a place laid at a base, through the window and
    /// past it; a field passed over is not read, and one past the bytes is
    /// refused; a place shorter than the bytes it is said to hold fails
    /// the read with the field's place.
    #[test]
    fn fields_are_read_through_a_window_of_a_place_at_its_base() {
        let place: Vec<u8> = (0..=255).cycle().take(3 * WINDOW).collect();
        let mut cursor = Cursor::on(&place, 7, 2 * WINDOW);
        assert_eq!(cursor.byte("a byte"), Ok(7));
        cursor.skip(WINDOW - 2, "a span").unwrap();
        assert_eq!(cursor.at(), WINDOW - 1);
        // The field straddles the window first read: read anew.
        let read = cursor.array::<4>("a word").unwrap();
        let expected: Vec<u8> = (0..4)
            .map(|offset| u8::try_from((7 + WINDOW - 1 + offset) % 256).unwrap())
            .collect();
        assert_eq!(read[..], expected[..]);
        assert_eq!(
            cursor.skip(2 * WINDOW, "too far"),
            Err(Unread::Short {
                at: WINDOW + 3,
                field: "too far"
            })
        );
        let shortened: &[u8] = &place[..16];
        let mut short = Cursor::on(&shortened, 8, 16);
        assert_eq!(
            short.u64("a long"),
            Err(Unread::Failed {
                at: 0,
                field: "a long",
                kind: std::io::ErrorKind::UnexpectedEof
            })
        );
    }

    #[test]
    fn a_count_is_refused_one_item_beyond_what_remains_holds() {
        let fits = [2, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(of(&&fits[..]).count(Cursor::u32_wide, 3, "items"), Ok(2));
        assert_eq!(
            of(&&fits[..]).count(Cursor::u32_wide, 4, "items"),
            Err(Unread::Counted {
                at: 0,
                field: "items",
                count: 2
            })
        );
        assert_eq!(of(&&[0; 8][..]).count(Cursor::u64, 1, "items"), Ok(0));
    }
}
