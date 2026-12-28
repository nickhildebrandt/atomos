// SPDX-License-Identifier: Apache-2.0

//! The one bounded cursor every reader of this crate reads with: each
//! field taken from the bytes that remain, a field longer than what
//! remains refused at its place, never read past.

use crate::Unread;

/// Bytes read from the front, the place of the next field kept.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Cursor<'a> {
    /// Every byte of what is read; places count from its start.
    bytes: &'a [u8],
    /// The place of the next field.
    at: usize,
}

impl<'a> Cursor<'a> {
    /// A cursor at the start of `bytes`.
    pub(crate) fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, at: 0 }
    }

    /// The place of the next field.
    pub(crate) fn at(&self) -> usize {
        self.at
    }

    /// How many bytes remain.
    pub(crate) fn remaining(&self) -> usize {
        self.bytes.len() - self.at
    }

    /// The next `length` bytes, refused as `field` where fewer remain.
    pub(crate) fn take(&mut self, length: usize, field: &'static str) -> Result<&'a [u8], Unread> {
        let at = self.at;
        let taken = self
            .bytes
            .get(at..)
            .and_then(|rest| rest.get(..length))
            .ok_or(Unread::Short { at, field })?;
        self.at += length;
        Ok(taken)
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
    use super::Cursor;
    use crate::Unread;

    /// Verifies: REQ-REVOCATION-12. Technique: boundary. Oracle:
    /// specification (a field is taken from what remains, never past it).
    /// A field of exactly what remains is taken, one byte longer refused at
    /// its start, and the cursor stays where it was.
    #[test]
    fn a_field_is_taken_from_what_remains_and_never_past_it() {
        let mut cursor = Cursor::new(&[1, 2, 3, 4, 5, 6, 7, 8, 9]);
        assert_eq!(cursor.byte("a byte"), Ok(1));
        assert_eq!(
            cursor.u64("a long").map(u64::to_le_bytes),
            Ok([2, 3, 4, 5, 6, 7, 8, 9])
        );
        assert_eq!(cursor.end(), Ok(()));
        let mut cursor = Cursor::new(&[1, 0, 0]);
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
    #[test]
    fn a_count_is_refused_one_item_beyond_what_remains_holds() {
        let fits = [2, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(
            Cursor::new(&fits).count(Cursor::u32_wide, 3, "items"),
            Ok(2)
        );
        assert_eq!(
            Cursor::new(&fits).count(Cursor::u32_wide, 4, "items"),
            Err(Unread::Counted {
                at: 0,
                field: "items",
                count: 2
            })
        );
        assert_eq!(Cursor::new(&[0; 8]).count(Cursor::u64, 1, "items"), Ok(0));
    }
}
