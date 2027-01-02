// SPDX-License-Identifier: GPL-3.0-or-later

//! The draft kept on disk (rulebook R22.13), in the one store of unsaved
//! work (`atomos-drafts`): the document as one draft, [`DOCUMENT`], whose
//! parts are its record ([`draft::RECORD`], the model's
//! [`atomos_document_scanner_model::draft`]) and its pages
//! ([`draft::PAGE`]) in the document's order, written a moment after each
//! change, read back when the window opens again, without a question, and
//! ended once the document is saved, or discarded after the person was
//! asked.
//!
//! Each page's bytes are written once, as a part of their own, the first
//! time the page is kept; a page kept before is kept as the part it is,
//! never written again; a version -- the record, the new pages and the
//! index that names them -- is written whole, the index last, so that a
//! crash at any point leaves the document's last version whole, or the
//! one before (the store's guarantee). What a stopped write left is swept when the
//! draft is opened, and the rest runs on one worker thread of its own, so
//! that what is asked of the draft is done in the order it was asked.
//!
//! A draft whose reading back met a failed decode helper is held: its
//! pages in the store may be whole. Before each keep that follows, the
//! worker reads it back again; once the helper answers, its pages go
//! before the document's own and the draft holds them all; refused then,
//! the document's pages replace it ([`Kept`]).

use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::thread;

use atomos_document_scanner_model::draft::{self, Entry};
use atomos_document_scanner_model::page::{self, Page};
use atomos_document_scanner_model::pixels::{Decoder, Pixels, Undecodable};
use atomos_drafts::{Content, DraftName, Ending, Label, Part, Store, Version};
use atomos_journal::Priority;
use atomos_journal::message::document_scanner::{
    DOCUMENT_SCANNER_DRAFT_NOT_KEPT, DOCUMENT_SCANNER_DRAFT_NOT_RESTORED,
};
use atomos_scanner_interface::service::MAXIMUM_PAGE_BYTES;

use crate::page_item::PREVIEW_PIXELS;

/// The name of the document's draft in the app's store: it keeps one.
pub const DOCUMENT: &str = "document";

atomos_error::error! {
    /// What keeping or reading a draft failed with: never by the draft's
    /// path, which is below the person's home and so their content, which no
    /// journal entry holds (CONTRIBUTING §12d); a file of the draft is said
    /// by its name in the draft, which the app gives it.
    #[derive(Debug)]
    pub enum Error {
        /// The store refused.
        #[error("the draft could not be kept or read")]
        Store(#[from] atomos_drafts::Error),
        /// The document has more pages than a draft's record holds.
        #[error(
            "the document has {count} pages, more than the {} a draft keeps",
            draft::MOST_PAGES
        )]
        TooManyPages {
            /// How many pages it has.
            count: usize,
        },
        /// The record is no draft's.
        #[error("the draft's record could not be read")]
        Record(#[source] draft::Error),
        /// The draft holds pages but no record of them.
        #[error("the draft holds no record of its pages")]
        NoRecord,
        /// The record says another number of pages than the draft holds.
        #[error("the draft's record names {record} pages, and it holds {pages}")]
        Pages {
            /// The pages the record names.
            record: usize,
            /// The pages the draft holds.
            pages: usize,
        },
        /// A page could not be decoded.
        #[error("the draft's page {part} could not be taken")]
        Page {
            /// Its part.
            part: Part,
            /// Why.
            #[source]
            source: Undecodable,
        },
    }
}

impl Error {
    /// Whether the draft is whole as far as is known: a page's decode
    /// helper failed -- past its time, or unable to start -- rather than
    /// judged the page, so the draft is read back again at a later start.
    #[must_use]
    pub fn helper_failed(&self) -> bool {
        matches!(self, Self::Page { source, .. } if source.helper_failed())
    }
}

/// A page of the draft: the page, and the part its bytes are kept in.
pub type Drafted = (Page, Part);

/// The name of the document's draft, the label of its record and of a page.
fn names() -> Result<(DraftName, Label, Label), atomos_drafts::Unnamed> {
    Ok((
        DOCUMENT.parse()?,
        draft::RECORD.parse()?,
        draft::PAGE.parse()?,
    ))
}

/// Keeps `pages` as the document's draft in `store`: a page of `written`
/// -- the version on the disk -- kept as its part, any other written as a
/// new one; `written` is the new version after.
///
/// # Errors
///
/// [`Error::TooManyPages`] past the pages a record holds, which no draft
/// could be read back from; [`Error::Store`] where the store refused. The
/// draft stays as it was, and `written` is emptied: what the disk holds is
/// not known for certain, so the next version writes every page anew.
pub fn keep(store: &Store, pages: &[Page], written: &mut Vec<Drafted>) -> Result<(), Error> {
    if pages.len() > draft::MOST_PAGES {
        written.clear();
        return Err(Error::TooManyPages { count: pages.len() });
    }
    let (document, record_label, page_label) = names().map_err(atomos_drafts::Error::from)?;
    let entries: Vec<Entry> = pages.iter().map(Entry::of).collect();
    let record = draft::write(&entries);
    let mut version = Version::new().with(record_label, Content::New(record.as_bytes()));
    for page in pages {
        let kept = written
            .iter()
            .find(|(before, _)| std::ptr::eq(before.scan(), page.scan()))
            .map(|(_, part)| *part);
        version.push(
            page_label.clone(),
            kept.map_or_else(|| Content::New(page.scan().bytes()), Content::Kept),
        );
    }
    let done = store
        .write(&document, &version)
        .inspect_err(|_| written.clear())?;
    *written = pages
        .iter()
        .cloned()
        .zip(done.parts.into_iter().skip(1))
        .collect();
    Ok(())
}

/// The pages of the document's draft in `store`, each with its part and
/// its picture for the screen -- each page decoded once, by `decoder`,
/// reduced to [`PREVIEW_PIXELS`] --; none where there is no draft.
///
/// # Errors
///
/// [`Error`] as named: a draft is taken whole or not at all.
pub fn restored(store: &Store, decoder: &dyn Decoder) -> Result<Vec<(Drafted, Pixels)>, Error> {
    let (document, record_label, page_label) = names().map_err(atomos_drafts::Error::from)?;
    let Some(kept) = store.read(&document, MAXIMUM_PAGE_BYTES)? else {
        return Ok(Vec::new());
    };
    let entries =
        draft::read(kept.first(&record_label).ok_or(Error::NoRecord)?).map_err(Error::Record)?;
    let pages: Vec<_> = kept
        .parts
        .into_iter()
        .filter(|held| held.label == page_label)
        .collect();
    if entries.len() != pages.len() {
        return Err(Error::Pages {
            record: entries.len(),
            pages: pages.len(),
        });
    }
    entries
        .into_iter()
        .zip(pages)
        .map(|(entry, held)| {
            let (scan, pixels) =
                page::Scan::taken(decoder, &entry.media, held.bytes, entry.resolution).map_err(
                    |source| Error::Page {
                        part: held.part,
                        source,
                    },
                )?;
            Ok((
                (entry.applied(Page::new(scan)), held.part),
                pixels.reduced(PREVIEW_PIXELS),
            ))
        })
        .collect()
}

/// Ends the document's draft in `store` for `ending`.
///
/// # Errors
///
/// [`Error::Store`] where the store could not take it away.
pub fn ended(store: &Store, ending: Ending) -> Result<(), Error> {
    let (document, _, _) = names().map_err(atomos_drafts::Error::from)?;
    Ok(store.end(&document, ending)?)
}

/// What became of a keep ([`Drafts::kept`]).
#[derive(Debug)]
pub enum Kept {
    /// The pages were kept as asked; a store that refused them is said in
    /// the journal.
    Asked,
    /// The draft held for a later start was read back first, the decode
    /// helper answering now: its pages, each with its picture for the
    /// screen, go before the document's own, and the draft holds them and
    /// the pages asked.
    Joined(Vec<(Page, Pixels)>),
    /// The draft held for a later start met a failed decode helper again:
    /// it stays as the store holds it, and the pages asked are kept in no
    /// draft.
    Held,
    /// The draft held for a later start was read back first and refused
    /// -- a page the helper judged, or the draft itself --: it is no
    /// document's, and the pages asked replace it; its pages are lost.
    Replaced,
}

/// A decoder of the pages, shared with the worker.
type Shared = Arc<dyn Decoder + Send + Sync>;

/// What the worker is asked.
enum Job {
    /// Keep these pages as the draft, and answer what became of it.
    Keep(Vec<Page>, mpsc::Sender<Kept>),
    /// End the draft.
    End(Ending),
    /// Read the draft back, its pages decoded by the decoder -- the decode
    /// helper, in the program --, and answer with its pages, each with its
    /// picture for the screen.
    Restore(Shared, mpsc::Sender<Result<Vec<(Page, Pixels)>, Error>>),
    /// End, once everything asked before is done.
    Finish,
}

/// The document's draft in a store, kept by a worker thread of its own.
#[derive(Debug, Clone)]
pub struct Drafts {
    /// Where the worker is asked.
    jobs: mpsc::Sender<Job>,
    /// Why the store keeps nothing, where it has no place.
    unkept: Option<String>,
    /// The worker, joined once by [`Drafts::finish`].
    worker: Arc<Mutex<Option<thread::JoinHandle<()>>>>,
}

impl Drafts {
    /// The draft in `store`, what a stopped write left in it swept first,
    /// and its worker started.
    ///
    /// # Panics
    ///
    /// Where the system starts no thread, as GLib's own threads end the
    /// program then.
    #[must_use]
    pub fn in_store(store: Store) -> Self {
        let unkept = store.placed().err().map(|error| atomos_error::said(&error));
        if let Err(error) = store.swept() {
            not_kept(format_args!(
                "the drafts could not be swept: {}",
                atomos_desktop_kit::journal::said(&error)
            ));
        }
        let (jobs, asked) = mpsc::channel();
        let worker = thread::spawn(move || work(&store, &asked));
        Self {
            jobs,
            unkept,
            worker: Arc::new(Mutex::new(Some(worker))),
        }
    }

    /// Why the document is kept in no draft, where its store has no place:
    /// what the window says.
    #[must_use]
    pub fn unkept(&self) -> Option<&str> {
        self.unkept.as_deref()
    }

    /// Keeps `pages` as the draft on a worker thread: what became of it;
    /// `None` where the draft's worker is gone, or the wait for it
    /// panicked.
    pub async fn kept(&self, pages: Vec<Page>) -> Option<Kept> {
        let (answer, answered) = mpsc::channel();
        self.jobs.send(Job::Keep(pages, answer)).ok()?;
        // A panic of the wait, said by `joined`, reads no answer.
        crate::scanning::joined(gio::spawn_blocking(move || answered.recv().ok()).await)
            .ok()
            .flatten()
    }

    /// Ends the draft for `ending`.
    pub fn end(&self, ending: Ending) {
        let _ = self.jobs.send(Job::End(ending));
    }

    /// The draft's pages read back on a worker thread, each decoded by
    /// `decoder` -- the decode helper, in the program -- with its picture
    /// for the screen; `None` where the draft's worker is gone, or the wait
    /// for it panicked.
    pub async fn restored(&self, decoder: Shared) -> Option<Result<Vec<(Page, Pixels)>, Error>> {
        let (answer, answered) = mpsc::channel();
        self.jobs.send(Job::Restore(decoder, answer)).ok()?;
        // A panic of the wait, said by `joined`, reads no draft.
        crate::scanning::joined(gio::spawn_blocking(move || answered.recv().ok()).await)
            .ok()
            .flatten()
    }

    /// Waits until everything asked is done, and ends the worker.
    pub fn finish(&self) {
        let _ = self.jobs.send(Job::Finish);
        let worker = self
            .worker
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .take();
        if let Some(worker) = worker {
            let _ = worker.join();
        }
    }
}

/// The worker: does what is `asked` of the draft in `store`, in order,
/// and says in the journal what failed.
///
/// A draft whose reading back met a failed decode helper is held for a
/// later start: its pages in the store may be whole, so its endings leave
/// it there, and each keep reads it back again first ([`keeping`]).
fn work(store: &Store, asked: &mpsc::Receiver<Job>) {
    // The version on the disk, page by page.
    let mut written: Vec<Drafted> = Vec::new();
    // The decoder of the reading back that met a failed helper, where the
    // draft in the store is held for a later start.
    let mut held: Option<Shared> = None;
    for job in asked {
        let done = match job {
            Job::Keep(pages, answer) => {
                let (done, kept) = keeping(store, &mut held, pages, &mut written);
                let _ = answer.send(kept);
                done
            }
            Job::End(_) if held.is_some() => Ok(()),
            Job::End(ending) => {
                written.clear();
                ended(store, ending)
            }
            Job::Restore(decoder, answer) => {
                let read = restored(store, decoder.as_ref());
                held = read
                    .as_ref()
                    .is_err_and(Error::helper_failed)
                    .then_some(decoder);
                let pages = read.map(|pages| {
                    written = pages.iter().map(|(drafted, _)| drafted.clone()).collect();
                    pages
                        .into_iter()
                        .map(|((page, _), pixels)| (page, pixels))
                        .collect()
                });
                let _ = answer.send(pages);
                Ok(())
            }
            Job::Finish => break,
        };
        if let Err(error) = done {
            // Never where: the draft lies below the person's home
            // (CONTRIBUTING §12d).
            not_kept(format_args!(
                "the draft could not be kept: {}",
                atomos_desktop_kit::journal::said(&error)
            ));
        }
    }
}

/// Keeps `pages` as the draft in `store`, `written` the version on the
/// disk; a draft `held` for a later start is read back first by its
/// decoder. What became of the pages, and what failed.
///
/// Read back whole, the held draft's pages go before `pages`, and the
/// draft holds them all; met by a failed helper again, it stays held and
/// `pages` are kept in no draft; refused otherwise, it is no document's,
/// and `pages` replace it, as the next change replaces a draft refused at
/// the start -- answered [`Kept::Replaced`], so that a window that told
/// the person the draft's pages are kept says that they are not.
fn keeping(
    store: &Store,
    held: &mut Option<Shared>,
    pages: Vec<Page>,
    written: &mut Vec<Drafted>,
) -> (Result<(), Error>, Kept) {
    let Some(decoder) = held.take() else {
        return (keep(store, &pages, written), Kept::Asked);
    };
    match restored(store, decoder.as_ref()) {
        Ok(earlier) => {
            *written = earlier.iter().map(|(drafted, _)| drafted.clone()).collect();
            let document: Vec<Page> = written
                .iter()
                .map(|(page, _)| page.clone())
                .chain(pages)
                .collect();
            let done = keep(store, &document, written);
            let joined = earlier
                .into_iter()
                .map(|((page, _), pixels)| (page, pixels))
                .collect();
            (done, Kept::Joined(joined))
        }
        Err(error) if error.helper_failed() => {
            *held = Some(decoder);
            (Err(error), Kept::Held)
        }
        Err(error) => {
            not_restored(&error);
            (keep(store, &pages, written), Kept::Replaced)
        }
    }
}

/// Says `document-scanner-draft-not-restored`, a warning, that the draft
/// could not be read back and why: the one place the message is said
/// (C-WARNINGS-2).
#[track_caller]
pub(crate) fn not_restored(error: &Error) {
    atomos_journal::say(
        Priority::Warning,
        &DOCUMENT_SCANNER_DRAFT_NOT_RESTORED,
        format_args!(
            "the draft could not be read back: {}",
            atomos_desktop_kit::journal::said(error)
        ),
    );
}

/// Says `document-scanner-draft-not-kept`, a warning, `text` what of the
/// drafts was not kept: the one place the message is said (C-WARNINGS-2).
#[track_caller]
fn not_kept(text: impl std::fmt::Display) {
    atomos_journal::say(Priority::Warning, &DOCUMENT_SCANNER_DRAFT_NOT_KEPT, text);
}
