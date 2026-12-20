// SPDX-License-Identifier: Apache-2.0

//! A kept feed's document, read from the store as it is parsed -- never
//! held whole -- and held to the digest it is kept under: a document whose
//! bytes are not what its digest says is no feed, however well it parses.

use std::io::{BufRead, BufReader, Read};

use atomos_cache::{Payload, Store};

use super::Error;
use super::arrival::{ARRIVING, Digesting, UNPACKED};
use crate::feeds::{Form, Kept, osv};

/// A reader that digests what it reads, bounded.
struct Hashing<R> {
    inner: R,
    digest: Digesting,
}

impl<R: Read> Read for Hashing<R> {
    fn read(&mut self, buffer: &mut [u8]) -> std::io::Result<usize> {
        let read = self.inner.read(buffer)?;
        std::io::Write::write_all(&mut self.digest, &buffer[..read])?;
        Ok(read)
    }
}

impl<R: Read> Hashing<R> {
    fn new(inner: R, most: u64) -> Self {
        Self {
            inner,
            digest: Digesting::new(most),
        }
    }

    /// The digest and the size of everything it reads, read to its end.
    fn finished(mut self) -> std::io::Result<(String, u64)> {
        std::io::copy(&mut self, &mut std::io::sink())?;
        Ok(self.digest.finish())
    }
}

/// `kept`'s document, from the store: none where it is not kept, or is
/// named by no digest a store keeps anything under.
fn payload(store: &Store, kept: &Kept) -> Result<Payload, Error> {
    let digest = kept.sha256.len() == 64
        && kept
            .sha256
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte));
    if !digest {
        return Err(unkept(kept));
    }
    store.reader(&kept.sha256)?.ok_or_else(|| unkept(kept))
}

/// That `kept` is not kept as its digest says.
fn unkept(kept: &Kept) -> Error {
    Error::Unkept {
        feed: kept.feed.clone(),
        sha256: kept.sha256.clone(),
    }
}

/// Whether what was read is `kept`'s document: its digest and its size.
fn held(read: std::io::Result<(String, u64)>, kept: &Kept) -> bool {
    read.is_ok_and(|(sha256, size)| sha256 == kept.sha256 && size == kept.size)
}

/// `kept`'s document -- JSON, kept gzip-packed, or a gzip file kept as it
/// came, as its `form` says -- parsed by `parse` as it is read, and held to
/// its digest.
///
/// # Errors
///
/// [`Error::Unkept`], for a document not kept or not as its digest says;
/// [`Error::Unread`], for one `parse` refuses, or a gzip file that does not
/// unpack.
pub(super) fn parsed<T, E: std::error::Error>(
    store: &Store,
    kept: &Kept,
    form: Form,
    parse: impl FnOnce(&mut dyn BufRead) -> Result<T, E>,
) -> Result<T, Error> {
    let unread = |why: String| Error::Unread {
        feed: kept.feed.clone(),
        why,
    };
    let payload = BufReader::new(payload(store, kept)?);
    let (parsed, read) = if form == Form::Json {
        let mut document = Hashing::new(flate2::read::MultiGzDecoder::new(payload), UNPACKED);
        let parsed = parse(&mut BufReader::new(&mut document));
        (parsed, document.finished())
    } else {
        let mut document = Hashing::new(payload, ARRIVING);
        let parsed = parse(&mut BufReader::new(
            flate2::read::MultiGzDecoder::new(&mut document).take(UNPACKED),
        ));
        (parsed, document.finished())
    };
    if !held(read, kept) {
        return Err(unkept(kept));
    }
    parsed.map_err(|error| {
        if form == Form::Json || unpacks(store, kept) {
            unread(atomos_journal::said(&error))
        } else {
            unread("it does not unpack".to_owned())
        }
    })
}

/// Whether `kept`'s gzip file unpacks, to its end and within its bound.
fn unpacks(store: &Store, kept: &Kept) -> bool {
    payload(store, kept).is_ok_and(|payload| {
        let mut unpacked = flate2::read::MultiGzDecoder::new(BufReader::new(payload));
        Hashing::new(&mut unpacked, UNPACKED).finished().is_ok()
    })
}

/// Every record of OSV's archive `kept` -- held to its digest, then read
/// where it is kept, an entry at a time -- that affects a package of
/// `ecosystem` named in `wanted`.
///
/// # Errors
///
/// [`Error::Unkept`], for an archive not kept or not as its digest says;
/// [`Error::Unread`], for one that does not read, or an entry that is no
/// record.
pub(super) fn records(
    store: &Store,
    kept: &Kept,
    ecosystem: &str,
    wanted: &std::collections::BTreeSet<String>,
) -> Result<Vec<osv::Record>, Error> {
    let unread = |why: String| Error::Unread {
        feed: kept.feed.clone(),
        why,
    };
    let mut payload = payload(store, kept)?;
    if !held(
        Hashing::new(BufReader::new(&mut payload), ARRIVING).finished(),
        kept,
    ) {
        return Err(unkept(kept));
    }
    // Read again from its start, by a reader of its own.
    let mut archive = BufReader::new(self::payload(store, kept)?);
    let read = atomos_archive::zip::read(&mut archive, &osv::bounds())
        .map_err(|error| unread(atomos_journal::said(&error)))?;
    let mut records = Vec::new();
    for entry in &read.entries {
        let contents = entry
            .contents(&mut archive)
            .map_err(|error| unread(atomos_journal::said(&error)))?;
        let record = osv::read(&contents)
            .map_err(|error| unread(format!("{}: {}", entry.name, atomos_journal::said(&error))))?;
        if record.affected.iter().any(|affected| {
            affected.package.ecosystem == ecosystem && wanted.contains(&affected.package.name)
        }) {
            records.push(record);
        }
    }
    Ok(records)
}

#[cfg(test)]
mod tests {
    use std::io::Read as _;

    use super::Hashing;

    #[test]
    fn a_reader_that_digests_refuses_past_its_bound() {
        let mut hashing = Hashing::new(&b"abcd"[..], 3);
        let mut read = Vec::new();
        let refused = hashing.read_to_end(&mut read).expect_err("past");
        assert!(refused.to_string().contains("larger than the 3 bytes"));
        assert!(Hashing::new(&b"abc"[..], 3).finished().is_ok());
    }
}
