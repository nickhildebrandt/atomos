// SPDX-License-Identifier: Apache-2.0

//! A publisher's answer, received into the store as it arrives: never held
//! whole, its digest -- and, where it is gzip, its unpacked digest -- taken
//! on the way, each bounded.

use std::io::{Read, Write};

use atomos_archive_decoder::{Bounds, Decoder, PRESET_MEMORY};
use atomos_archive_encoder::{Encoder, Encoding};
use atomos_archive_methods::Gzip;

use crate::feeds::Form;

/// The most a feed's answer may be, as it arrives.
pub(super) const ARRIVING: u64 = 512 << 20;

/// What each read of a body asks for: 64 KiB, so that a feed of hundreds of
/// mebibytes is read and stored in a few thousand pieces.
const PIECE: usize = 64 << 10;

/// The most a feed's document may unpack to: NVD's largest year is some
/// six hundred megabytes of JSON.
pub(super) const UNPACKED: u64 = 2 << 30;

/// A running SHA-256 and count of what passed, refused past `most`.
pub(super) struct Digesting {
    sha: atomos_cryptography::digest::Hashing,
    count: u64,
    most: u64,
}

impl Digesting {
    /// A digest of nothing yet, taking no more than `most` bytes.
    pub(super) fn new(most: u64) -> Self {
        Self {
            sha: atomos_cryptography::digest::Hashing::content(),
            count: 0,
            most,
        }
    }

    /// What passed: its SHA-256 in lowercase hexadecimal, and how many
    /// bytes it was.
    pub(super) fn finish(self) -> (String, u64) {
        (atomos_hexadecimal::encode(self.sha.finish()), self.count)
    }
}

impl Write for Digesting {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.count += bytes.len() as u64;
        if self.count > self.most {
            return Err(std::io::Error::other(format!(
                "it is larger than the {} bytes a feed may be",
                self.most
            )));
        }
        self.sha.update(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Where an answer goes in the store: as it came, or gzip-packed.
enum Stored<W: Write> {
    /// As it came: a compressed file, or JSON its publisher sent packed.
    As(W),
    /// Packed: JSON its publisher sent as it is.
    Packing(Encoder<W>),
}

impl<W: Write> Stored<W> {
    fn write_all(&mut self, bytes: &[u8]) -> Result<(), std::io::Error> {
        match self {
            Self::As(writing) => writing.write_all(bytes),
            Self::Packing(packing) => packing.write_all(bytes),
        }
    }

    fn finish(self) -> Result<W, std::io::Error> {
        match self {
            Self::As(writing) => Ok(writing),
            Self::Packing(packing) => packing.finish(),
        }
    }
}

/// An answer received: in the store, not yet kept under any key.
pub(super) struct Received<W> {
    /// The answer, written as the store keeps it.
    pub(super) writing: W,
    /// The digest and size of its body, as it came.
    pub(super) body: (String, u64),
    /// The digest and size of its body unpacked, where it is gzip.
    pub(super) unpacked: Option<(String, u64)>,
}

/// Why an answer could not be received.
#[derive(Debug)]
pub(super) enum Unreceived {
    /// Its body could not be read to its end: cut short, or larger than an
    /// answer may be.
    Body(std::io::Error),
    /// Its body is gzip that does not unpack, or unpacks past its bound.
    Unpacked,
    /// The store could not take it.
    Store(std::io::Error),
}

/// A body as it arrives: each piece read from it is digested and written
/// to the store on its way to whoever reads it -- the decoder, where it is
/// unpacked on the way.
struct Arriving<'a, R, W: Write> {
    /// The body.
    body: &'a mut R,
    /// The digest of the body as it came.
    whole: Digesting,
    /// Where it is written.
    stored: Stored<W>,
    /// Why it stopped arriving, where the body or the store failed.
    failed: Option<Unreceived>,
}

impl<R: Read, W: Write> Read for Arriving<'_, R, W> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let read = match self.body.read(buffer) {
            Ok(read) => read,
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => return Err(error),
            Err(error) => return Err(self.stopped(Unreceived::Body(error))),
        };
        let piece = &buffer[..read];
        if let Err(error) = self.whole.write_all(piece) {
            return Err(self.stopped(Unreceived::Body(error)));
        }
        if let Err(error) = self.stored.write_all(piece) {
            return Err(self.stopped(Unreceived::Store(error)));
        }
        Ok(read)
    }
}

impl<R, W: Write> Arriving<'_, R, W> {
    /// The body stopped arriving, for `why`: kept for [`received`] to say,
    /// and a failure for the reader of it.
    fn stopped(&mut self, why: Unreceived) -> std::io::Error {
        self.failed = Some(why);
        std::io::Error::other("the answer stopped arriving")
    }
}

/// `body`, received into `writing` -- gzip-packed where it is JSON its
/// publisher sent as it is (`packing`) -- and unpacked on the way where it
/// is gzip (`unpacking`), by the one bounded decoder, as it arrives; of at
/// most `most` bytes, [`ARRIVING`] for an answer.
pub(super) fn received<W: Write>(
    body: &mut impl Read,
    writing: W,
    (packing, unpacking): (bool, bool),
    most: u64,
) -> Result<Received<W>, Unreceived> {
    let stored = if packing {
        // gzip's fastest level, 1, which every build of the encoder takes:
        // a refusal of it would be the store's writer's, the one it wraps.
        Stored::Packing(Encoder::new(Encoding::Gzip(Gzip(1)), writing).map_err(Unreceived::Store)?)
    } else {
        Stored::As(writing)
    };
    let mut arriving = Arriving {
        body,
        whole: Digesting::new(most),
        stored,
        failed: None,
    };
    let unpacked = unpacking
        .then(|| {
            let bounds = Bounds {
                expanded_bytes: UNPACKED,
                memory_bytes: PRESET_MEMORY,
            };
            let mut unpacked = Digesting::new(UNPACKED);
            let mut decoder = Decoder::new(Gzip::default(), &mut arriving, bounds);
            std::io::copy(&mut decoder, &mut unpacked).map(|_| unpacked.finish())
        })
        .transpose();
    if let Some(failed) = arriving.failed.take() {
        return Err(failed);
    }
    let unpacked = unpacked.map_err(|_| Unreceived::Unpacked)?;
    // What the decoder left of the body -- all of it, where nothing is
    // unpacked -- arrives too. Its reading fails only where the body or the
    // store did, which `failed` keeps and says.
    let _ = std::io::copy(
        &mut std::io::BufReader::with_capacity(PIECE, &mut arriving),
        &mut std::io::sink(),
    );
    if let Some(failed) = arriving.failed {
        return Err(failed);
    }
    Ok(Received {
        writing: arriving.stored.finish().map_err(Unreceived::Store)?,
        body: arriving.whole.finish(),
        unpacked,
    })
}

/// Whether a feed's answer is packed by the scan before it is kept, and
/// unpacked as it arrives: JSON sent as it is is packed; gzip -- JSON sent
/// packed, and NVD's feed, whose `.meta` names it unpacked -- is unpacked.
pub(super) fn handled(form: Form, encoded: bool, nvd: bool) -> (bool, bool) {
    match form {
        Form::Json => (!encoded, encoded),
        Form::Gzip => (false, nvd),
        Form::Zip => (false, false),
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use atomos_archive_decoder::{Bounds, PRESET_MEMORY, decode};
    use atomos_archive_encoder::{Encoder, Encoding};
    use atomos_archive_methods::Gzip;
    use atomos_cache::Store;

    use super::{ARRIVING, Digesting, Unreceived, handled, received};
    use crate::feeds::Form;

    fn gzipped(bytes: &[u8]) -> Vec<u8> {
        let mut encoder = Encoder::new(Encoding::Gzip(Gzip(1)), Vec::new()).expect("an encoder");
        encoder.write_all(bytes).expect("packed");
        encoder.finish().expect("packed")
    }

    #[test]
    fn a_digest_is_of_what_passed_and_refuses_past_its_bound() {
        let mut digest = Digesting::new(3);
        digest.write_all(b"abc").expect("within");
        digest.flush().expect("flushed");
        assert_eq!(
            digest.finish(),
            (
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad".to_owned(),
                3
            )
        );
        let refused = Digesting::new(2).write_all(b"abc").expect_err("past");
        assert_eq!(
            refused.to_string(),
            "it is larger than the 2 bytes a feed may be"
        );
    }

    #[test]
    fn what_is_packed_and_unpacked_follows_the_form_and_the_encoding() {
        assert_eq!(handled(Form::Json, false, false), (true, false));
        assert_eq!(handled(Form::Json, true, false), (false, true));
        assert_eq!(handled(Form::Gzip, false, true), (false, true));
        assert_eq!(handled(Form::Gzip, false, false), (false, false));
        assert_eq!(handled(Form::Zip, false, false), (false, false));
    }

    #[test]
    fn an_answer_is_received_digested_and_unpacked_on_the_way() {
        let directory = tempfile::tempdir().expect("a directory");
        let store = Store::open(directory.path()).expect("a store");
        let body = gzipped(b"{\"a\": 1}");
        let got = received(
            &mut body.as_slice(),
            store.writing().expect("a file"),
            (false, true),
            ARRIVING,
        )
        .unwrap_or_else(|_| panic!("received"));
        assert_eq!(got.body.1, body.len() as u64);
        assert_eq!(got.unpacked.as_ref().map(|unpacked| unpacked.1), Some(8));
        got.writing.keep("abcd").expect("kept");
        assert_eq!(store.get("abcd").expect("read"), Some(body.clone()));

        // JSON as it came is packed before it is kept.
        let packed = received(
            &mut &b"{\"a\": 1}"[..],
            store.writing().expect("a file"),
            (true, false),
            ARRIVING,
        )
        .unwrap_or_else(|_| panic!("received"));
        assert_eq!(packed.unpacked, None);
        packed.writing.keep("abce").expect("kept");
        let kept = store.get("abce").expect("read").expect("there");
        let everything = Bounds {
            expanded_bytes: u64::MAX,
            memory_bytes: PRESET_MEMORY,
        };
        let unpacked = decode(Gzip::default(), &kept, everything).expect("gzip");
        assert_eq!(unpacked, b"{\"a\": 1}");

        // Gzip that does not unpack, or is cut short, is said so.
        // Gzip refused as it arrives, from its header on, or only at its end.
        for broken in [
            b"not gzip".to_vec(),
            b"no gzip header is anything like this".to_vec(),
            body_cut(&gzipped(b"{\"a\": 1}")),
        ] {
            let refused = received(
                &mut broken.as_slice(),
                store.writing().expect("a file"),
                (false, true),
                ARRIVING,
            );
            assert!(matches!(refused, Err(Unreceived::Unpacked)));
        }
        // A body that breaks off is said so, and one interrupted is read on.
        let broken = received(
            &mut Breaking(2),
            store.writing().expect("a file"),
            (false, false),
            ARRIVING,
        );
        assert!(matches!(broken, Err(Unreceived::Body(_))));
        // As it is unpacked on the way, too: the body's failure, not the
        // gzip's that it cut short.
        let broken = received(
            &mut Breaking(2),
            store.writing().expect("a file"),
            (false, true),
            ARRIVING,
        );
        assert!(matches!(broken, Err(Unreceived::Body(_))));
        let interrupted = received(
            &mut Breaking(1),
            store.writing().expect("a file"),
            (false, false),
            ARRIVING,
        );
        assert!(matches!(interrupted, Err(Unreceived::Body(_))));
        // A body longer than it may be is cut off there, as it is kept and
        // as it is unpacked on the way: the body's failure, not the gzip's.
        for unpacking in [false, true] {
            let long = received(
                &mut body.as_slice(),
                store.writing().expect("a file"),
                (false, unpacking),
                body.len() as u64 - 1,
            );
            assert!(matches!(long, Err(Unreceived::Body(_))), "{unpacking}");
        }
        // A store that cannot take it, as it is written and as it is packed.
        for packing in [false, true] {
            let full = received(&mut &[0u8; 100][..], Full, (packing, false), ARRIVING);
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

    /// `bytes` without their last four.
    fn body_cut(bytes: &[u8]) -> Vec<u8> {
        bytes[..bytes.len() - 4].to_vec()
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
