// SPDX-License-Identifier: Apache-2.0

//! A kept feed's document, handed to the feeds' reader where it lies in
//! the store -- never read here for meaning -- and held, before the reader
//! is handed it, to what the scan itself took of it: its bytes in the
//! store hashed here, against the digest of the document as its publisher
//! sent it, under which it is kept, or against what the scan packed of it
//! ([`Stored`]). What the reader then says it read is held to what the
//! scan hashed itself, or, of JSON its publisher sent gzip-packed, to what
//! a reader said it unpacks to when it was fetched. A document whose bytes
//! are not what the scan took is no feed, however well it parses; a reader
//! that says it read another is refused by the feed's name.

use atomos_cache::{Payload, Store};
use serde::{Deserialize, Serialize};

use super::Error;
use crate::confined::answer::{Answer, Answered, Held};
use crate::confined::request::Work;
use crate::confined::{Document, Reader};
use crate::digesting::Hashing;
use crate::feeds::{ARRIVING, Kept};

/// What the scan keeps beside each document it fetched, sealed, under the
/// digest of the document as its publisher sent it ([`super::stored`]):
/// what the store's bytes, and what a reader says it read of them, are held
/// to. A JSON feed is read only where it is kept: of one, the scan knows
/// what it packed, or the reader's word.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub(super) struct Stored {
    /// What the store holds, where it is not the document as its publisher
    /// sent it -- JSON sent as it is, packed by the scan --: the digest and
    /// size of the packing, as the scan hashed it on its way into the
    /// store.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) packed: Option<Digested>,
    /// What the document unpacks to, as the feeds' reader said it when it
    /// was fetched -- a gzip file its publisher sent --: the reader's word,
    /// which names nothing in the store. It is held to NVD's `.meta`, and
    /// what a reader says of the same document later is held to it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) unpacked: Option<Digested>,
}

/// A SHA-256 in lowercase hexadecimal, and how many bytes it is of.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct Digested {
    /// The digest.
    pub(super) sha256: String,
    /// The bytes it is of.
    pub(super) size: u64,
}

impl From<(String, u64)> for Digested {
    fn from((sha256, size): (String, u64)) -> Self {
        Self { sha256, size }
    }
}

/// What the scan holds a kept document to as a work reads it: the bytes
/// the store holds, hashed here before the reader is handed them, and what
/// the reader must say it read of them -- and whose word that is.
struct Holding<'a> {
    /// The digest and size of the store's bytes.
    bytes: (&'a str, u64),
    /// The digest and size the reader must say it read.
    read: (&'a str, u64),
    /// Whose word [`Holding::read`] is, as the scan says it.
    by: &'static str,
}

/// What `kept`, kept as `stored` says, is held to as `work` reads it. A
/// document read as it came: the store's bytes and what the reader reads,
/// to its digest as it came. A JSON feed the scan packed: the store's
/// bytes to the packing, what the reader reads to the document's digest as
/// it came. One its publisher packed: the store's bytes to its digest as
/// they came, what the reader reads to the reader's word. None for a JSON
/// feed of which the scan knows neither: not kept as the scan keeps one.
fn holding<'a>(kept: &'a Kept, stored: Option<&'a Stored>, work: &Work) -> Option<Holding<'a>> {
    let sent = (kept.sha256.as_str(), kept.size);
    if work.as_it_came() {
        return Some(Holding {
            bytes: sent,
            read: sent,
            by: "the scan hashed",
        });
    }
    match stored? {
        Stored {
            packed: Some(packed),
            ..
        } => Some(Holding {
            bytes: (&packed.sha256, packed.size),
            read: sent,
            by: "the scan hashed as its publisher sent it",
        }),
        Stored {
            unpacked: Some(unpacked),
            ..
        } => Some(Holding {
            bytes: sent,
            read: (&unpacked.sha256, unpacked.size),
            by: "a reader said the document unpacks to when it was fetched",
        }),
        Stored { .. } => None,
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

/// `payload` as the reader is handed it.
pub(super) fn document(payload: &Payload) -> Document<'_> {
    let (file, at) = payload.file();
    Document {
        file,
        at,
        length: payload.length(),
    }
}

/// Why the feeds' reader refused a document: what the feed's reader said.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{why}")]
pub(super) struct Refusal {
    /// What it said.
    pub(super) why: String,
}

/// What a reader's answer comes to, held to the digest and size the scan
/// holds the document to: the one reading of an answer, of NVD's `.meta`
/// and of every kept document alike.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum HeldTo<T> {
    /// Held to the document handed: its value, or why its reader refused
    /// it -- a refusal held to nothing among them, where the reader could
    /// not read the document to its end, which takes nothing either way.
    Handed(Result<T, Refusal>),
    /// Held to another document: what the reader said it read. Nothing it
    /// said of the document is taken.
    Another(Held),
}

/// What `answer` comes to, held to `sha256` of `size` bytes.
pub(super) fn held_to<T>(answer: Answer<T>, sha256: &str, size: u64) -> HeldTo<T> {
    let (held, outcome) = match answer {
        Answer::Read { held, value } => (Some(held), Ok(value)),
        Answer::Refused { held, why } => (held, Err(Refusal { why })),
    };
    match held {
        Some(held) if held.sha256 != sha256 || held.size != size => HeldTo::Another(held),
        _ => HeldTo::Handed(outcome),
    }
}

/// Whether `payload`, read to its end, is of the digest and size `bytes`
/// say: hashed here -- nothing of it read for meaning --, so that a
/// document altered where it is kept is never handed to the reader, nor
/// taken on the word of a reader it took over.
fn hashed_as(payload: &mut Payload, (sha256, size): (&str, u64)) -> bool {
    Hashing::new(payload, ARRIVING)
        .finished()
        .is_ok_and(|hashed| hashed.0 == sha256 && hashed.1 == size)
}

/// `kept`'s document, kept as `stored` says, read by `reader` as `work`
/// says: its bytes in the store held first to what the scan took of them
/// ([`holding`]), and what the reader says it read to what the scan hashed
/// itself or to the reader's word when it was fetched.
///
/// # Errors
///
/// [`Error::Unkept`], for a document not kept, not as the scan keeps one,
/// or whose bytes are not what the scan took; [`Error::Misread`], where the
/// reader says it read another document; [`Error::Unread`], for one its
/// feed's reader refuses -- a gzip file that does not unpack among them,
/// and one it could not read to its end, held to nothing: its bytes are
/// what the scan took, so fetching it again mends nothing --;
/// [`Error::Reader`], where the reader did not answer, or
/// [`Error::Request`], where it could not be asked.
pub(super) fn read<T: Answered>(
    store: &Store,
    reader: &Reader,
    kept: &Kept,
    stored: Option<&Stored>,
    work: Work,
) -> Result<T, Error> {
    let holding = holding(kept, stored, &work).ok_or_else(|| unkept(kept))?;
    let mut payload = payload(store, kept)?;
    if !hashed_as(&mut payload, holding.bytes) {
        return Err(unkept(kept));
    }
    let answer = reader
        .read::<T>(document(&payload), work)
        .map_err(|failure| super::not_read(&kept.feed, failure))?;
    match held_to(answer, holding.read.0, holding.read.1) {
        HeldTo::Handed(outcome) => outcome.map_err(|Refusal { why }| Error::Unread {
            feed: kept.feed.clone(),
            why,
        }),
        HeldTo::Another(said) => Err(Error::Misread {
            feed: kept.feed.clone(),
            why: format!(
                "the reader said it read the {} bytes of SHA-256 {}, not the {} bytes of SHA-256 \
                 {} {}",
                said.size, said.sha256, holding.read.1, holding.read.0, holding.by
            ),
        }),
    }
}

#[cfg(test)]
mod tests {
    //! What a kept document, and a reader's answer of it, is held to.

    use std::collections::BTreeSet;

    use atomos_cache::Store;

    use super::{Digested, HeldTo, Refusal, Stored, held_to, holding, read};
    use crate::confined::Reader;
    use crate::confined::answer::{Answer, Held};
    use crate::confined::request::Work;
    use crate::feeds::Kept;
    use crate::fetch::Error;

    /// The SHA-256 of `bytes`, as the store is keyed by it.
    fn sha256(bytes: &[u8]) -> String {
        atomos_hexadecimal::encode(atomos_cryptography::digest::content(bytes))
    }

    /// A feed's document of `bytes` as the scan names it.
    fn kept(bytes: &[u8]) -> Kept {
        Kept {
            feed: "cisa-kev".to_owned(),
            url: "https://example.invalid/kev.json".to_owned(),
            sha256: sha256(bytes),
            size: bytes.len() as u64,
            fetched: "2027-01-02T03:00:00Z".to_owned(),
            modified: None,
            entity_tag: None,
            dated: None,
        }
    }

    /// What a holding holds: the store's bytes, what the reader must say
    /// it read, and whose word that is.
    type Said<'a> = ((&'a str, u64), (&'a str, u64), &'static str);

    /// What `holding` holds, as a tuple the test compares.
    fn of(holding: Option<super::Holding<'_>>) -> Option<Said<'_>> {
        holding.map(|holding| (holding.bytes, holding.read, holding.by))
    }

    /// `bytes` digested, as a record says it.
    fn digested(bytes: &[u8]) -> Digested {
        Digested {
            sha256: sha256(bytes),
            size: bytes.len() as u64,
        }
    }

    /// Verifies: M4.361. Technique: fault-injection, partition. Oracle: specification.
    ///
    /// The scan hashes the store's bytes itself before each read, for
    /// every work: the bytes altered where they lie, with its control (as
    /// the scan kept them), over each way a document is kept -- as it came,
    /// packed by the scan, packed by its publisher -- and a JSON feed the
    /// scan keeps no record of. Refused as not kept before any reader is
    /// handed it: the reader here cannot start, so a read that asks it
    /// fails by the reader.
    #[test]
    fn a_kept_document_altered_where_it_lies_is_refused_before_any_reader_is_handed_it() {
        let directory = tempfile::tempdir().expect("a directory");
        let store = Store::open(directory.path()).expect("a store");
        let reader = Reader::at("/nonexistent/atomos");
        let outcome = |kept: &Kept, stored: Option<&Stored>, work: Work| match read::<()>(
            &store, &reader, kept, stored, work,
        ) {
            Err(Error::Unkept { feed, sha256 }) => {
                assert_eq!((feed, sha256), (kept.feed.clone(), kept.sha256.clone()));
                "refused"
            }
            Err(Error::Reader { .. }) => "handed",
            other => panic!("{other:?}"),
        };
        let tracker = Work::Tracker {
            wanted: BTreeSet::new(),
        };
        // JSON sent as it is, packed by the scan: its packing is hashed.
        let text = kept(b"{\"catalogVersion\": \"1\"}");
        let packing = Stored {
            packed: Some(digested(b"the scan's packing")),
            unpacked: None,
        };
        // A gzip file sent: its bytes as they came are hashed; the reader's
        // word is what it unpacks to.
        let sent = kept(b"the publisher's gzip");
        let word = Stored {
            packed: None,
            unpacked: Some(digested(b"what it unpacks to")),
        };
        // A compressed file read as it came, of no record.
        let scores = kept(b"the scores as they came");
        for (kept, held, stored, work) in [
            (&text, &b"the scan's packing"[..], Some(&packing), Work::Kev),
            (&sent, b"the publisher's gzip", Some(&word), tracker.clone()),
            (&scores, b"the scores as they came", None, Work::Epss),
        ] {
            store.put(&kept.sha256, held).expect("kept");
            assert_eq!(outcome(kept, stored, work.clone()), "handed", "{work:?}");
            store.put(&kept.sha256, b"altered").expect("altered");
            assert_eq!(outcome(kept, stored, work.clone()), "refused", "{work:?}");
        }
        // The document as it came, where the scan packed it, or of a JSON
        // feed whose record says neither, or of no record: not kept as the
        // scan keeps it, its bytes as they came though they are.
        store
            .put(&text.sha256, b"{\"catalogVersion\": \"1\"}")
            .expect("kept");
        assert_eq!(outcome(&text, Some(&packing), Work::Kev), "refused");
        assert_eq!(outcome(&text, None, Work::Kev), "refused");
        assert_eq!(
            outcome(&text, Some(&Stored::default()), Work::Chromium),
            "refused"
        );
    }

    /// Verifies: M4.361. Technique: partition. Oracle: specification.
    ///
    /// No digest the store's bytes are held to is the reader's word: each
    /// way a document is kept, by the work reading it, holds them to the
    /// digest the scan took of what it wrote, or of the document as it
    /// came; the reader's word only to what it reads of JSON its publisher
    /// packed.
    #[test]
    fn what_a_document_is_held_to_is_the_scan_s_own_digest_but_what_a_reader_unpacks() {
        let text = kept(b"text");
        let packed = digested(b"packed");
        let word = digested(b"word");
        let packing = Stored {
            packed: Some(packed.clone()),
            unpacked: None,
        };
        let said = Stored {
            packed: None,
            unpacked: Some(word.clone()),
        };
        let sent = (text.sha256.as_str(), text.size);
        assert_eq!(
            of(holding(&text, Some(&packing), &Work::Kev)),
            Some((
                (packed.sha256.as_str(), packed.size),
                sent,
                "the scan hashed as its publisher sent it"
            ))
        );
        assert_eq!(
            of(holding(&text, Some(&said), &Work::Chromium)),
            Some((
                sent,
                (word.sha256.as_str(), word.size),
                "a reader said the document unpacks to when it was fetched"
            ))
        );
        // Read as it came, whatever a record says: the scan's digest alone.
        for stored in [None, Some(&packing), Some(&said)] {
            assert_eq!(
                of(holding(&text, stored, &Work::Nvd)),
                Some((sent, sent, "the scan hashed"))
            );
        }
        assert_eq!(of(holding(&text, None, &Work::Kev)), None);
    }

    /// Verifies: M4.341, M4.361. Technique: partition. Oracle: specification.
    ///
    /// Answers read or refused, held to the digest handed or to another, or
    /// unheld: the one reading of an answer, of NVD's `.meta` and of every
    /// kept document alike. A refusal held to nothing is a refusal, which
    /// takes nothing; an answer held to another says what it was held to.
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
        let no = || {
            HeldTo::Handed(Err(Refusal {
                why: "no".to_owned(),
            }))
        };
        assert_eq!(held_to(read(held("ab", 2)), "ab", 2), HeldTo::Handed(Ok(1)));
        assert_eq!(held_to(refused(Some(held("ab", 2))), "ab", 2), no());
        assert_eq!(held_to(refused(None), "ab", 2), no());
        for (another, said) in [
            (read(held("ab", 3)), held("ab", 3)),
            (read(held("cd", 2)), held("cd", 2)),
            (refused(Some(held("cd", 2))), held("cd", 2)),
        ] {
            assert_eq!(held_to(another, "ab", 2), HeldTo::Another(said));
        }
    }
}
