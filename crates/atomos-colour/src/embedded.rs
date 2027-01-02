// SPDX-License-Identifier: Apache-2.0

//! The one door by which a profile a picture's container carries becomes
//! bytes a profile is read from (attack-r74-1): a PNG's `iCCP`, a JPEG's
//! `APP2` pieces, and every container after them -- WebP's `ICCP`, a
//! TIFF's tag, JPEG XL's coded profile, a media file's side data.
//!
//! A container carries its profile in pieces, or in a stream coded as its
//! format codes it, which a reader of the format hands over: pieces as they
//! lie in the file ([`Embedded::joined`]), a coded stream as it decodes
//! ([`Embedded::gathered`]). Either is taken up to [`MOST_PROFILE_BYTES`]
//! and no further: pieces longer together are refused before a byte is
//! copied, a stream is read to one byte past the bound and no more is
//! decoded. The bytes are held once and handed on by move; what reads
//! them as a profile is [`Profile::read`], the same bound on its table as
//! every profile's.

use std::fmt;
use std::io::{self, Read};

use crate::{MOST_PROFILE_BYTES, Profile, Unusable};

/// A profile a picture's container carries, gathered within
/// [`MOST_PROFILE_BYTES`]: its bytes, not yet read as a profile.
#[derive(Clone, PartialEq, Eq)]
pub struct Embedded(Vec<u8>);

impl fmt::Debug for Embedded {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("Embedded")
            .field("bytes", &self.0.len())
            .finish()
    }
}

atomos_error::error! {
    /// Why a container's profile was not gathered.
    #[derive(Debug)]
    pub enum Ungathered {
        /// It is longer than [`MOST_PROFILE_BYTES`]: nothing past them was
        /// decoded or copied.
        #[error(
            "the picture's ICC profile is longer than the {MOST_PROFILE_BYTES} bytes a profile may \
             be"
        )]
        Past,
        /// Its stream failed as it was read: its coding is damaged, or its
        /// input failed.
        #[error("the picture's ICC profile could not be read from its container")]
        Unread(#[source] io::Error),
    }
}

impl Embedded {
    /// The profile `stream` decodes to, read to one byte past
    /// [`MOST_PROFILE_BYTES`] at the most: the decoder of a coded profile
    /// -- a PNG's inflated `iCCP` -- is asked for no byte beyond. The bytes
    /// are read into room for all of them reserved at once, which memory
    /// holds only as they are written: a vector grown as it fills would
    /// hold its old bytes beside their copy at each growth, half as much
    /// again at the bound.
    ///
    /// # Errors
    ///
    /// [`Ungathered::Past`] where the stream holds more; what the stream
    /// answered, as [`Ungathered::Unread`].
    pub fn gathered(stream: impl Read) -> Result<Self, Ungathered> {
        let mut bytes = Vec::with_capacity(MOST_PROFILE_BYTES + 1);
        stream
            .take(MOST_PROFILE_BYTES as u64 + 1)
            .read_to_end(&mut bytes)
            .map_err(Ungathered::Unread)?;
        if bytes.len() > MOST_PROFILE_BYTES {
            return Err(Ungathered::Past);
        }
        bytes.shrink_to_fit();
        Ok(Self(bytes))
    }

    /// The profile `pieces` hold, in their order -- a JPEG's `APP2`
    /// pieces, ordered by their numbers --, joined into one copy only where
    /// together they are within [`MOST_PROFILE_BYTES`].
    ///
    /// # Errors
    ///
    /// [`Ungathered::Past`] for pieces longer together, before a byte of
    /// them is copied.
    pub fn joined(pieces: &[&[u8]]) -> Result<Self, Ungathered> {
        let length = pieces
            .iter()
            .try_fold(0_usize, |length, piece| length.checked_add(piece.len()))
            .filter(|&length| length <= MOST_PROFILE_BYTES)
            .ok_or(Ungathered::Past)?;
        let mut bytes = Vec::with_capacity(length);
        for piece in pieces {
            bytes.extend_from_slice(piece);
        }
        Ok(Self(bytes))
    }

    /// Its bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.0
    }

    /// The profile its bytes hold ([`Profile::read`]).
    ///
    /// # Errors
    ///
    /// [`Profile::read`]'s.
    pub fn profile(&self) -> Result<Profile, Unusable> {
        Profile::read(&self.0)
    }
}
