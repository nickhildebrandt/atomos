// SPDX-License-Identifier: Apache-2.0

//! A kept feed's document, handed to the feeds' reader where it lies in
//! the store -- never read here for meaning -- and held to the digest it is
//! kept under: hashed here where it is kept as it came, and by what the
//! reader says it read in any case. A document whose bytes are not what its
//! digest says is no feed, however well it parses.

use atomos_cache::{Payload, Store};

use super::Error;
use crate::confined::answer::{Answer, Answered, Held};
use crate::confined::request::Work;
use crate::confined::{Document, Reader};
use crate::digesting::Hashing;
use crate::feeds::{ARRIVING, Kept};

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

/// `payload` as the reader is handed it.
pub(super) fn document(payload: &Payload) -> Document<'_> {
    let (file, at) = payload.file();
    Document {
        file,
        at,
        length: payload.length(),
    }
}

atomos_error::error! {
    /// Why the feeds' reader refused a document: what the feed's reader said.
    #[error("{why}")]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub(super) struct Refusal {
        /// What it said.
        pub(super) why: String,
    }
}

/// What `answer` says, where the reader held the document to `sha256` of
/// `size` bytes: its value, or why its reader refused it; none where it
/// held the document to anything else, or could not read it to its end.
pub(super) fn held_to<T>(answer: Answer<T>, sha256: &str, size: u64) -> Option<Result<T, Refusal>> {
    let (held, outcome) = match answer {
        Answer::Read { held, value } => (Some(held), Ok(value)),
        Answer::Refused { held, why } => (held, Err(Refusal { why })),
    };
    held.filter(|held: &Held| held.sha256 == sha256 && held.size == size)
        .map(|_| outcome)
}

/// Whether `payload`, read to its end, is what `kept` names: its bytes as
/// they came, hashed here -- nothing of them read for meaning --, so that a
/// document altered where it is kept is never handed to the reader as the
/// one its digest names, nor taken on the word of a reader it took over.
fn as_kept(payload: &mut Payload, kept: &Kept) -> bool {
    Hashing::new(payload, ARRIVING)
        .finished()
        .is_ok_and(|(sha256, size)| sha256 == kept.sha256 && size == kept.size)
}

/// `kept`'s document read by `reader` as `work` says, and held to its
/// digest: by the scan itself where it is kept as it came
/// ([`Work::as_it_came`]), and by what the reader says it held it to.
///
/// # Errors
///
/// [`Error::Unkept`], for a document not kept or not as its digest says;
/// [`Error::Unread`], for one its feed's reader refuses -- a gzip file that
/// does not unpack among them --; [`Error::Reader`], where the reader did
/// not answer, or [`Error::Request`], where it could not be asked.
pub(super) fn read<T: Answered>(
    store: &Store,
    reader: &Reader,
    kept: &Kept,
    work: Work,
) -> Result<T, Error> {
    let mut payload = payload(store, kept)?;
    if work.as_it_came() && !as_kept(&mut payload, kept) {
        return Err(unkept(kept));
    }
    let answer = reader
        .read::<T>(document(&payload), work)
        .map_err(|failure| super::not_read(&kept.feed, failure))?;
    held_to(answer, &kept.sha256, kept.size)
        .ok_or_else(|| unkept(kept))?
        .map_err(|Refusal { why }| Error::Unread {
            feed: kept.feed.clone(),
            why,
        })
}

#[cfg(test)]
mod tests {
    //! What a reader's answer is taken for. Technique: a partition of
    //! answers -- read or refused, held to the digest or to another, or
    //! unheld. Oracle: the digest the document is kept under.

    use super::{Refusal, held_to};
    use crate::confined::answer::{Answer, Held};

    #[test]
    fn an_answer_counts_only_where_the_document_was_held_to_its_digest() {
        let held = |sha256: &str, size| Held {
            sha256: sha256.to_owned(),
            size,
        };
        let read = |held| Answer::Read { held, value: 1_u8 };
        let refused = |held| Answer::<u8>::Refused {
            held,
            why: "no".to_owned(),
        };
        assert_eq!(held_to(read(held("ab", 2)), "ab", 2), Some(Ok(1)));
        assert_eq!(
            held_to(refused(Some(held("ab", 2))), "ab", 2),
            Some(Err(Refusal {
                why: "no".to_owned()
            }))
        );
        for unheld in [
            read(held("ab", 3)),
            read(held("cd", 2)),
            refused(Some(held("cd", 2))),
            refused(None),
        ] {
            assert_eq!(held_to(unheld, "ab", 2), None);
        }
    }
}
