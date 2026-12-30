// SPDX-License-Identifier: Apache-2.0

//! Bytes read from a terminal and held for a while, overwritten wherever
//! they are let go of, since what is typed or pasted may be a passphrase.

use std::fmt;

use atomos_secret::Zeroize as _;

/// Bytes that are overwritten wherever they are let go of: the room they
/// outgrow when they are copied into a larger one, and all of it when they
/// go. Its `Debug` shows their length alone.
#[derive(Default)]
pub(crate) struct Wiped(Vec<u8>);

impl Wiped {
    /// No bytes, and no room.
    pub(crate) const fn new() -> Self {
        Self(Vec::new())
    }

    /// The bytes.
    pub(crate) fn bytes(&self) -> &[u8] {
        &self.0
    }

    /// How many bytes it holds.
    pub(crate) fn len(&self) -> usize {
        self.0.len()
    }

    /// Whether it holds no byte.
    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// `bytes`, written after the bytes held: where there is no room for
    /// them, everything is copied into room of twice the size, or of what
    /// it needs where that is more, and the old room is overwritten before
    /// it is freed.
    pub(crate) fn extend(&mut self, bytes: &[u8]) {
        let needed = self.0.len().saturating_add(bytes.len());
        if needed > self.0.capacity() {
            let mut larger = Vec::with_capacity(needed.max(self.0.capacity().saturating_mul(2)));
            larger.extend_from_slice(&self.0);
            self.0.zeroize();
            self.0 = larger;
        }
        self.0.extend_from_slice(bytes);
    }

    /// The bytes from `at` on moved to the front, and every byte behind
    /// them overwritten.
    pub(crate) fn drain_to(&mut self, at: usize) {
        self.0.copy_within(at.., 0);
        let left = self.0.len() - at;
        self.0[left..].zeroize();
        self.0.truncate(left);
    }

    /// Every byte overwritten, the room kept.
    pub(crate) fn clear(&mut self) {
        self.0.zeroize();
    }

    /// The bytes, handed on whole without a copy; nothing is left.
    pub(crate) fn take(&mut self) -> Vec<u8> {
        std::mem::take(&mut self.0)
    }
}

impl From<&[u8]> for Wiped {
    /// The bytes, copied into room for them alone.
    fn from(bytes: &[u8]) -> Self {
        Self(bytes.to_vec())
    }
}

impl Drop for Wiped {
    fn drop(&mut self) {
        self.0.zeroize();
    }
}

impl fmt::Debug for Wiped {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Wiped")
            .field("length", &self.0.len())
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::Wiped;

    /// Verifies: REQ-CLI-288. Technique: boundary. Oracle: specification
    /// (bytes written past the room and within it are all kept, in order).
    #[test]
    fn bytes_written_past_their_room_are_kept_in_order() {
        let mut wiped = Wiped::new();
        wiped.extend(b"ab");
        let room = wiped.0.capacity();
        wiped.extend(&vec![b'c'; room]);
        wiped.extend(b"");
        assert_eq!(wiped.len(), room + 2);
        assert_eq!(&wiped.bytes()[..3], b"abc");
    }

    /// Verifies: REQ-CLI-288. Technique: partition. Oracle: specification
    /// (what is drained is gone and the rest moves to the front; what is
    /// cleared is gone).
    #[test]
    fn what_is_drained_or_cleared_is_gone() {
        let mut wiped = Wiped::new();
        wiped.extend(b"secret");
        wiped.drain_to(3);
        assert_eq!(wiped.bytes(), b"ret");
        wiped.clear();
        assert_eq!(wiped.bytes(), b"");
        wiped.extend(b"kept");
        assert_eq!(wiped.take(), b"kept");
        assert_eq!(wiped.len(), 0);
    }

    /// Verifies: REQ-CLI-288. Technique: partition. Oracle: specification
    /// (its `Debug` shows the length and no byte).
    #[test]
    fn its_debug_shows_the_length_alone() {
        let mut wiped = Wiped::default();
        wiped.extend(b"hunter2");
        assert_eq!(format!("{wiped:?}"), "Wiped { length: 7 }");
    }
}
