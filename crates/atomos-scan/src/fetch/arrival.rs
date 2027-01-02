// SPDX-License-Identifier: Apache-2.0

//! A publisher's answer, received into the store as it arrives: never held
//! whole, its digest taken on the way, bounded. Nothing of it is read for
//! what it means: a gzip file is kept as it came, and what it unpacks to
//! is the feeds' reader's to say ([`crate::confined`], decision 0139 as
//! amended 2027-01-01).

use std::io::{Read, Write};

use atomos_archive_encoder::{Encoder, Encoding};
use atomos_archive_methods::Gzip;

use crate::digesting::{Digesting, Passing};
use crate::feeds::Form;

/// What each read of a body asks for: 64 KiB, so that a feed of hundreds of
/// mebibytes is read and stored in a few thousand pieces.
const PIECE: usize = 64 << 10;

/// Where an answer goes in the store: as it came, or gzip-packed -- what
/// the packing writes hashed on its way into the store.
enum Stored<W: Write> {
    /// As it came: a compressed file, or JSON its publisher sent packed.
    As(W),
    /// Packed: JSON its publisher sent as it is.
    Packing(Encoder<Passing<W>>),
}

impl<W: Write> Stored<W> {
    fn write_all(&mut self, bytes: &[u8]) -> Result<(), std::io::Error> {
        match self {
            Self::As(writing) => writing.write_all(bytes),
            Self::Packing(packing) => packing.write_all(bytes),
        }
    }

    /// The store's writer, and the digest and size of what was packed into
    /// it, where it was.
    fn finish(self) -> Result<(W, Option<(String, u64)>), std::io::Error> {
        match self {
            Self::As(writing) => Ok((writing, None)),
            Self::Packing(packing) => {
                let (writing, packed) = packing.finish()?.finish();
                Ok((writing, Some(packed)))
            }
        }
    }
}

/// An answer received: in the store, not yet kept under any key.
pub(super) struct Received<W> {
    /// The answer, written as the store keeps it.
    pub(super) writing: W,
    /// The digest and size of its body, as it came: what it is kept under.
    pub(super) body: (String, u64),
    /// The digest and size of what the store holds of it, where that is
    /// not its body -- JSON its publisher sent as it is, packed here --:
    /// what the scan holds the store's bytes to before they are read.
    pub(super) packed: Option<(String, u64)>,
}

/// Why an answer could not be received.
#[derive(Debug)]
pub(super) enum Unreceived {
    /// Its body could not be read to its end: cut short, or larger than an
    /// answer may be.
    Body(std::io::Error),
    /// Its body is gzip that does not unpack, or unpacks past its bound,
    /// as the feeds' reader said.
    Unpacked,
    /// The store could not take it.
    Store(std::io::Error),
}

/// `body`, received into `writing` as it arrives -- gzip-packed where it
/// is JSON its publisher sent as it is (`packing`) -- and digested as it
/// came; of at most `most` bytes, [`crate::feeds::ARRIVING`] for an answer.
pub(super) fn received<W: Write>(
    body: &mut impl Read,
    writing: W,
    packing: bool,
    most: u64,
) -> Result<Received<W>, Unreceived> {
    let mut stored = if packing {
        // gzip's fastest level, 1, which every build of the encoder takes:
        // a refusal of it would be the store's writer's, the one it wraps.
        Stored::Packing(
            Encoder::new(Encoding::Gzip(Gzip(1)), Passing::new(writing))
                .map_err(Unreceived::Store)?,
        )
    } else {
        Stored::As(writing)
    };
    let mut whole = Digesting::new(most);
    let mut piece = vec![0; PIECE];
    loop {
        let read = match body.read(&mut piece) {
            Ok(0) => break,
            Ok(read) => read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(Unreceived::Body(error)),
        };
        let piece = &piece[..read];
        whole.write_all(piece).map_err(Unreceived::Body)?;
        stored.write_all(piece).map_err(Unreceived::Store)?;
    }
    let (writing, packed) = stored.finish().map_err(Unreceived::Store)?;
    Ok(Received {
        writing,
        body: whole.finish(),
        packed,
    })
}

/// Whether a feed's answer is packed by the scan before it is kept, and
/// whether what it unpacks to is asked of the feeds' reader before it is
/// kept: JSON sent as it is is packed; gzip -- JSON sent packed, of which
/// the reader's word of what it unpacks to is kept beside it, and NVD's
/// feed, whose `.meta` holds that word -- is asked.
pub(super) fn handled(form: Form, encoded: bool, nvd: bool) -> (bool, bool) {
    match form {
        Form::Json => (!encoded, encoded),
        Form::Gzip => (false, nvd),
        Form::Zip => (false, false),
    }
}

#[cfg(test)]
mod tests {
    use atomos_archive_decoder::{Bounds, PRESET_MEMORY, decode};
    use atomos_archive_methods::Gzip;
    use atomos_cache::Store;

    use super::{Unreceived, handled, received};
    use crate::feeds::{ARRIVING, Form};

    #[test]
    fn what_is_packed_and_asked_follows_the_form_and_the_encoding() {
        assert_eq!(handled(Form::Json, false, false), (true, false));
        assert_eq!(handled(Form::Json, true, false), (false, true));
        assert_eq!(handled(Form::Gzip, false, true), (false, true));
        assert_eq!(handled(Form::Gzip, false, false), (false, false));
        assert_eq!(handled(Form::Zip, false, false), (false, false));
    }

    #[test]
    fn an_answer_is_received_as_it_came_and_digested_on_the_way() {
        let directory = tempfile::tempdir().expect("a directory");
        let store = Store::open(directory.path()).expect("a store");
        // Bytes that are no gzip are kept as they came: nothing of them is
        // unpacked here.
        let got = received(
            &mut &b"not gzip"[..],
            store.writing().expect("a file"),
            false,
            ARRIVING,
        )
        .unwrap_or_else(|_| panic!("received"));
        assert_eq!(
            got.body,
            (
                "3b8f5bf20f566bdf49deca1673231f1fee18efd371451863d186d8d2be69f5e7".to_owned(),
                8
            )
        );
        assert_eq!(got.packed, None, "the store holds the body");
        got.writing.keep("abcd").expect("kept");
        assert_eq!(store.get("abcd").expect("read"), Some(b"not gzip".to_vec()));

        // JSON as it came is packed before it is kept.
        let packed = received(
            &mut &b"{\"a\": 1}"[..],
            store.writing().expect("a file"),
            true,
            ARRIVING,
        )
        .unwrap_or_else(|_| panic!("received"));
        let held = packed.packed.clone();
        packed.writing.keep("abce").expect("kept");
        let kept = store.get("abce").expect("read").expect("there");
        // What the store holds, hashed as it was packed into it.
        assert_eq!(
            held,
            Some((
                atomos_hexadecimal::encode(atomos_cryptography::digest::content(&kept)),
                kept.len() as u64
            ))
        );
        let everything = Bounds {
            expanded_bytes: u64::MAX,
            memory_bytes: PRESET_MEMORY,
        };
        let unpacked = decode(Gzip::default(), &kept, everything).expect("gzip");
        assert_eq!(unpacked, b"{\"a\": 1}");

        // A body that breaks off is said so, and one interrupted is read on.
        let broken = received(
            &mut Breaking(2),
            store.writing().expect("a file"),
            false,
            ARRIVING,
        );
        assert!(matches!(broken, Err(Unreceived::Body(_))));
        let interrupted = received(
            &mut Breaking(1),
            store.writing().expect("a file"),
            false,
            ARRIVING,
        );
        assert!(matches!(interrupted, Err(Unreceived::Body(_))));
        // A body longer than it may be is cut off there.
        let long = received(
            &mut &b"not gzip"[..],
            store.writing().expect("a file"),
            false,
            7,
        );
        assert!(matches!(long, Err(Unreceived::Body(_))));
        // A store that cannot take it, as it is written and as it is packed.
        for packing in [false, true] {
            let full = received(&mut &[0u8; 100][..], Full, packing, ARRIVING);
            assert!(matches!(full, Err(Unreceived::Store(_))), "{packing}");
        }
    }

    /// A store with no room.
    struct Full;

    impl std::io::Write for Full {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            Err(std::io::ErrorKind::StorageFull.into())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Err(std::io::ErrorKind::StorageFull.into())
        }
    }

    /// A body that is interrupted once and then breaks off (`1`), or
    /// breaks off at once (`2`).
    struct Breaking(u8);

    impl std::io::Read for Breaking {
        fn read(&mut self, _: &mut [u8]) -> std::io::Result<usize> {
            if self.0 == 1 {
                self.0 = 2;
                return Err(std::io::ErrorKind::Interrupted.into());
            }
            Err(std::io::Error::other("the connection broke off"))
        }
    }
}
