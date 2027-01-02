// SPDX-License-Identifier: GPL-3.0-or-later

//! The document's reads counted as they come (the desktop's rule R12.7):
//! what a read hands the document is counted against [`LARGEST`] as it is
//! read, and a read past it is stopped and refused with what it had read.
//! The bytes the document reads itself through GIO -- a file's, and their
//! conversion -- are read here, a step at a time.

use atomos_quantity_notation::{Rounding, Stored};
use gio::prelude::*;

use super::{LARGEST, READ_PRIORITY};
use crate::messages;

/// The error a read is stopped with once it has handed the document
/// `read` bytes of text, more than [`LARGEST`]: GtkSourceView's "too big",
/// naming what was read, rounded up so that it reads larger than the
/// largest it exceeds, and the largest (CONTRIBUTING §5d rule 55). The
/// text read is all there is to name: a stream and a file system that
/// tells no size have none, and a file may grow while it is read.
#[must_use]
pub fn stopped(read: u64) -> glib::Error {
    let notation = atomos_desktop_kit::numbers::notation();
    glib::Error::new(
        sourceview5::FileLoaderError::TooBig,
        &messages::filled(
            messages::READ_TOO_LARGE,
            &[
                &Stored(read).written_rounded(Rounding::Up, &notation),
                &Stored(LARGEST).written(&notation),
            ],
        ),
    )
}

/// `Ok` where a read that has handed the document `read` bytes of text may
/// go on: [`LARGEST`] or fewer.
///
/// # Errors
///
/// [`stopped`]'s, past [`LARGEST`].
pub(super) fn within(read: u64) -> Result<(), glib::Error> {
    if read > LARGEST {
        Err(stopped(read))
    } else {
        Ok(())
    }
}

/// How many bytes a read through GIO -- of a file's bytes, and of their
/// conversion -- takes at a step ([`read_within`]).
const CHUNK: usize = 256 * 1024;

/// `bytes` converted from `charset` into UTF-8 by GIO's converter, on
/// GIO's threads, a step at a time at [`READ_PRIORITY`], the text counted
/// against [`LARGEST`] as it is converted ([`read_within`];
/// [`Document::read_converted`](super::Document::read_converted)): a
/// conversion makes a text up to three times the bytes it reads.
///
/// # Errors
///
/// GIO's: the set not known; a byte that is no character of it, invalid
/// data; the bytes ending inside a character, partial input -- each a
/// conversion, unlike `glib::convert`, which leaves such a tail out
/// without a word where its count of bytes read is asked. [`stopped`]'s,
/// where the text passes [`LARGEST`].
pub(super) async fn converted(bytes: &glib::Bytes, charset: &str) -> Result<Vec<u8>, glib::Error> {
    let converter = gio::CharsetConverter::new("UTF-8", charset)?;
    let read = gio::MemoryInputStream::from_bytes(bytes);
    let decoded = gio::ConverterInputStream::new(&read, &converter);
    read_within(decoded.upcast_ref()).await
}

/// The bytes of `file`, read whole through GIO, counted against
/// [`LARGEST`] as they are read ([`read_within`]): the one way the
/// document reads a file's bytes itself.
///
/// # Errors
///
/// The error of opening or reading the file; [`stopped`]'s, past
/// [`LARGEST`].
pub(super) async fn read_whole(file: &gio::File) -> Result<glib::Bytes, glib::Error> {
    let stream = file
        .read_future(glib::Priority::from(READ_PRIORITY))
        .await?;
    read_within(stream.upcast_ref())
        .await
        .map(glib::Bytes::from_owned)
}

/// What `stream` gives until its end, [`CHUNK`] bytes a step at
/// [`READ_PRIORITY`] -- GIO reads each on its threads --, counted as they
/// come: past [`LARGEST`] the read is stopped and refused, nothing more
/// read or kept.
///
/// # Errors
///
/// The stream's error; [`stopped`]'s, past [`LARGEST`].
async fn read_within(stream: &gio::InputStream) -> Result<Vec<u8>, glib::Error> {
    let priority = glib::Priority::from(READ_PRIORITY);
    let mut read = Vec::new();
    loop {
        let chunk = stream.read_bytes_future(CHUNK, priority).await?;
        if chunk.is_empty() {
            break;
        }
        within(u64::try_from(read.len().saturating_add(chunk.len())).unwrap_or(u64::MAX))?;
        read.extend_from_slice(&chunk);
    }
    Ok(read)
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    use gio::prelude::*;

    use super::super::LARGEST;
    use super::{CHUNK, read_within};

    /// A stream's reader of `total` bytes of text, made as they are
    /// read, counting what it gave.
    struct Made {
        /// The bytes it gives in all.
        total: u64,
        /// The bytes it gave.
        given: Arc<AtomicU64>,
    }

    impl std::io::Read for Made {
        fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
            let given = self.given.load(Ordering::SeqCst);
            let left = usize::try_from(self.total.saturating_sub(given)).unwrap_or(usize::MAX);
            let count = left.min(buffer.len());
            buffer.iter_mut().take(count).for_each(|byte| *byte = b'a');
            self.given
                .fetch_add(u64::try_from(count).unwrap_or(u64::MAX), Ordering::SeqCst);
            Ok(count)
        }
    }

    /// What [`read_within`] makes of a stream of `total` bytes: whether
    /// it read them whole, refused them as "too big", and how many the
    /// stream gave.
    fn read_of(total: u64) -> (Option<usize>, bool, u64) {
        let given = Arc::new(AtomicU64::new(0));
        let stream = gio::ReadInputStream::new(Made {
            total,
            given: Arc::clone(&given),
        });
        let read = glib::MainContext::new().block_on(read_within(stream.upcast_ref()));
        let refused = read
            .as_ref()
            .is_err_and(|error| error.matches(sourceview5::FileLoaderError::TooBig));
        (
            read.ok().map(|read| read.len()),
            refused,
            given.load(Ordering::SeqCst),
        )
    }

    /// Verifies: R12.7. Technique: boundary. Oracle: specification.
    ///
    /// A read of a file's bytes through GIO counts them as they come
    /// against [`LARGEST`], in C-DEPTH-1's form: a stream of the largest
    /// is read whole; one of a byte more is refused as "too big"; and
    /// one of two of its steps more is stopped once its count passes
    /// the largest, not read on to its end -- counted by the bytes it
    /// gave, never by a size, which a stream has none of.
    #[test]
    fn a_read_of_the_largest_is_whole_and_one_of_a_byte_more_is_stopped() {
        let largest = usize::try_from(LARGEST).ok();
        assert_eq!(read_of(LARGEST), (largest, false, LARGEST));
        assert_eq!(read_of(LARGEST + 1), (None, true, LARGEST + 1));
        let total = LARGEST + u64::try_from(2 * CHUNK).unwrap_or(u64::MAX);
        let (read, refused, stopped) = read_of(total);
        assert_eq!((read, refused), (None, true));
        assert!(
            stopped > LARGEST && stopped < total,
            "the read stopped at {stopped} bytes of {total}"
        );
    }
}
