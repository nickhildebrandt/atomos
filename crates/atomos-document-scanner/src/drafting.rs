// SPDX-License-Identifier: GPL-3.0-or-later

//! The draft kept on disk (rulebook R22.13; the model's
//! [`atomos_document_scanner_model::draft`]): the document's pages written
//! into the draft's directory a moment after each change, read back when
//! the window opens again, without a question, and removed once the
//! document is saved or a new one begun.
//!
//! Each page's bytes are written once, into a file of their own, the first
//! time the page is kept; the index is replaced whole, durable before it
//! takes its name ([`atomos_syscall_process::replacement::replace`]), so that a draft is
//! always one that was kept.
//! The directory is the person's alone (mode 0700). A page file the index
//! no longer names is removed, and nothing else in the directory is
//! touched. All of it runs on one worker thread of its own, so that what
//! is asked of the draft is done in the order it was asked.

use std::collections::BTreeSet;
use std::fs;
use std::io::{self, Read as _, Write as _};
use std::os::unix::fs::{DirBuilderExt as _, OpenOptionsExt as _};
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::thread;

use atomos_document_scanner_model::draft::{self, Entry};
use atomos_document_scanner_model::page::{self, Page};
use atomos_document_scanner_model::pixels::Undecodable;
use atomos_journal::Priority;
use atomos_journal::message::document_scanner::DOCUMENT_SCANNER_DRAFT_NOT_KEPT;
use atomos_scanner_interface::service::MAXIMUM_PAGE_BYTES;
use atomos_syscall_process::replacement::{Attributes, Existing, replace};

/// What keeping or reading a draft failed with: never by the draft's
/// path, which is below the person's home and so their content, which no
/// journal entry holds (CONTRIBUTING §12d); a file of the draft is said
/// by its name in the draft, which the app gives it.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The directory or a file could not be read or written.
    #[error("the draft could not be read or written")]
    File {
        /// The path, for the person.
        path: PathBuf,
        /// Why.
        #[source]
        source: io::Error,
    },
    /// The index is no draft's.
    #[error("the draft's index could not be read")]
    Index(#[source] draft::Error),
    /// The index's or a page's file is longer than it may be.
    #[error("the draft's file {file} is longer than it may be")]
    TooLong {
        /// The file's name in the draft.
        file: String,
    },
    /// A page's file could not be decoded.
    #[error("the draft's page {file} could not be taken")]
    Page {
        /// The file's name.
        file: String,
        /// Why.
        #[source]
        source: Undecodable,
    },
}

/// `source` at `path` as an [`Error::File`].
fn at(path: &Path) -> impl FnOnce(io::Error) -> Error + '_ {
    move |source| Error::File {
        path: path.to_owned(),
        source,
    }
}

/// A page of the draft: the page, and the name of the file its bytes are
/// kept in.
pub type Drafted = (Page, String);

/// What the worker is asked.
enum Job {
    /// Keep these pages as the draft.
    Keep(Vec<Drafted>),
    /// Remove the draft.
    Remove,
    /// Read the draft back, and answer with it.
    Restore(mpsc::Sender<Result<Vec<Drafted>, Error>>),
    /// End, once everything asked before is done.
    Finish,
}

/// The draft in a directory, kept by a worker thread of its own.
#[derive(Debug, Clone)]
pub struct Drafts {
    /// Where the worker is asked.
    jobs: mpsc::Sender<Job>,
    /// The worker, joined once by [`Drafts::finish`].
    worker: Arc<Mutex<Option<thread::JoinHandle<()>>>>,
}

impl Drafts {
    /// The draft in `directory`, its worker started.
    ///
    /// # Panics
    ///
    /// Where the system starts no thread, as GLib's own threads end the
    /// program then.
    #[must_use]
    pub fn in_directory(directory: PathBuf) -> Self {
        let (jobs, asked) = mpsc::channel();
        let worker = thread::spawn(move || work(&directory, &asked));
        Self {
            jobs,
            worker: Arc::new(Mutex::new(Some(worker))),
        }
    }

    /// Keeps `pages` as the draft.
    pub fn keep(&self, pages: Vec<Drafted>) {
        let _ = self.jobs.send(Job::Keep(pages));
    }

    /// Removes the draft.
    pub fn remove(&self) {
        let _ = self.jobs.send(Job::Remove);
    }

    /// The draft's pages read back, on a worker thread; `None` where the
    /// worker is gone.
    pub async fn restored(&self) -> Option<Result<Vec<Drafted>, Error>> {
        let (answer, answered) = mpsc::channel();
        self.jobs.send(Job::Restore(answer)).ok()?;
        crate::scanning::joined(gio::spawn_blocking(move || answered.recv().ok()).await)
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

/// The worker: does what is `asked` of the draft in `directory`, in order,
/// and says in the journal what failed.
fn work(directory: &Path, asked: &mpsc::Receiver<Job>) {
    // The page files written, which are never written again.
    let mut written = BTreeSet::new();
    for job in asked {
        let done = match job {
            Job::Keep(pages) => keep(directory, &pages, &mut written),
            Job::Remove => {
                written.clear();
                removed(directory)
            }
            Job::Restore(answer) => {
                let read = restored(directory);
                if let Ok(pages) = &read {
                    written.extend(pages.iter().map(|(_, file)| file.clone()));
                }
                let _ = answer.send(read);
                Ok(())
            }
            Job::Finish => break,
        };
        if let Err(error) = done {
            atomos_journal::say(
                Priority::Warning,
                &DOCUMENT_SCANNER_DRAFT_NOT_KEPT,
                // Never where: the draft lies below the person's home
                // (CONTRIBUTING §12d).
                format_args!(
                    "the draft could not be kept: {}",
                    atomos_desktop_kit::journal::said(&error)
                ),
            );
        }
    }
}

/// Keeps `pages` as the draft in `directory`; the page files in `written`
/// are there already.
///
/// # Errors
///
/// [`Error::File`] where the directory or a file cannot be written.
pub fn keep(
    directory: &Path,
    pages: &[Drafted],
    written: &mut BTreeSet<String>,
) -> Result<(), Error> {
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(directory)
        .map_err(at(directory))?;
    for (page, file) in pages {
        if written.contains(file) {
            continue;
        }
        let path = directory.join(file);
        let mut out = fs::OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&path)
            .map_err(at(&path))?;
        out.write_all(page.scan().bytes()).map_err(at(&path))?;
        out.sync_all().map_err(at(&path))?;
        written.insert(file.clone());
    }
    let entries: Vec<Entry> = pages
        .iter()
        .map(|(page, file)| Entry::of(page, file))
        .collect();
    let index = directory.join(draft::INDEX);
    replace(
        &index,
        Attributes::mode(0o600),
        Existing::Replaced,
        |mut file| file.write_all(draft::write(&entries).as_bytes()),
    )
    .map_err(at(&index))?;
    for listed in fs::read_dir(directory).map_err(at(directory))? {
        let name = listed.map_err(at(directory))?.file_name();
        let name = name.to_string_lossy();
        if draft::is_page_file(&name) && !pages.iter().any(|(_, file)| *file == name) {
            let path = directory.join(name.as_ref());
            fs::remove_file(&path).map_err(at(&path))?;
            written.remove(name.as_ref());
        }
    }
    Ok(())
}

/// The pages of the draft in `directory`, each with its file's name; none
/// where there is no draft.
///
/// # Errors
///
/// [`Error`] as named: a draft is taken whole or not at all.
pub fn restored(directory: &Path) -> Result<Vec<Drafted>, Error> {
    let index = directory.join(draft::INDEX);
    let bytes = match bounded(&index, u64::try_from(draft::LONGEST).unwrap_or(u64::MAX)) {
        Ok(bytes) => bytes,
        Err(Error::File { source, .. }) if source.kind() == io::ErrorKind::NotFound => {
            return Ok(Vec::new());
        }
        Err(error) => return Err(error),
    };
    draft::read(&bytes)
        .map_err(Error::Index)?
        .into_iter()
        .map(|entry| {
            let path = directory.join(&entry.file);
            let bytes = bounded(&path, MAXIMUM_PAGE_BYTES)?;
            let scan =
                page::Scan::new(&entry.media, bytes, entry.resolution).map_err(|source| {
                    Error::Page {
                        file: entry.file.clone(),
                        source,
                    }
                })?;
            Ok((entry.applied(Page::new(scan)), entry.file))
        })
        .collect()
}

/// The bytes of the file at `path`, at most `limit` of them.
fn bounded(path: &Path, limit: u64) -> Result<Vec<u8>, Error> {
    let file = fs::File::open(path).map_err(at(path))?;
    let mut bytes = Vec::new();
    file.take(limit + 1)
        .read_to_end(&mut bytes)
        .map_err(at(path))?;
    if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > limit {
        return Err(Error::TooLong {
            file: path
                .file_name()
                .map_or_else(String::new, |name| name.to_string_lossy().into_owned()),
        });
    }
    Ok(bytes)
}

/// Removes the draft in `directory`: its index and its pages' files, and
/// the directory where nothing else is left in it.
///
/// # Errors
///
/// [`Error::File`] where a file of the draft cannot be removed.
pub fn removed(directory: &Path) -> Result<(), Error> {
    let listed = match fs::read_dir(directory) {
        Ok(listed) => listed,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(at(directory)(error)),
    };
    for listed in listed {
        let name = listed.map_err(at(directory))?.file_name();
        let name = name.to_string_lossy();
        if name == draft::INDEX || draft::is_page_file(&name) {
            let path = directory.join(name.as_ref());
            fs::remove_file(&path).map_err(at(&path))?;
        }
    }
    // A directory something else was put in is left to it.
    let _ = fs::remove_dir(directory);
    Ok(())
}
