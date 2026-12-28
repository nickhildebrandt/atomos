// SPDX-License-Identifier: Apache-2.0

//! The tasks every corpus lab has, one for all of them (decision 0254
//! section 8): `survey` writes a lab's corpus table from its sources, every
//! source listed at its pinned version and every file fetched for its
//! digest, and writes it only once it reads with them; `fill` fetches every
//! file the table pins into a store on this machine -- the PDF lab's store,
//! each file kept only where it is that file. A lab says what is its own
//! through [`Tables`]: how its tables read, how its survey lists its
//! sources and what its corpus pins.

use std::path::{Path, PathBuf};

use atomos_oci::fetch::Scheduler;
use atomos_output::Output;
use atomos_pdf_lab::store::{self, Pinned, Store};
use atomos_pdf_lab::survey::Hosts;

/// What a lab's own tables give the tasks.
pub(crate) trait Tables {
    /// A file its corpus table pins.
    type Entry: Pinned + Sync;
    /// Why its tables do not read.
    type Unread: std::error::Error + 'static;
    /// Why one of its sources could not be listed, or its table not
    /// written.
    type Unlisted: std::error::Error + 'static;

    /// The corpus table made again from the sources, fetched through
    /// `scheduler` from `hosts`, a file the store at `laid` holds as the
    /// former table pinned it taken over where the lab keeps such files.
    ///
    /// # Errors
    ///
    /// [`Error::Manifest`] where the sources do not read, [`Error::Survey`]
    /// where a source cannot be listed or the table not written.
    fn survey(
        &self,
        scheduler: &Scheduler,
        hosts: &Hosts,
        laid: &Path,
    ) -> Result<Surveyed, Error<Self::Unread, Self::Unlisted>>;

    /// Whether the corpus table `table` reads with the sources.
    ///
    /// # Errors
    ///
    /// Why it does not.
    fn reads(&self, table: &str) -> Result<(), Self::Unread>;

    /// Every file the lab's corpus table pins.
    ///
    /// # Errors
    ///
    /// Why the tables do not read.
    fn entries(&self) -> Result<Vec<Self::Entry>, Self::Unread>;
}

/// A corpus table a survey made, and what it said on the way.
pub(crate) struct Surveyed {
    /// The table.
    pub(crate) table: String,
    /// How many files it pins.
    pub(crate) files: usize,
    /// Each file that could not be had or that the table cannot hold, and
    /// each source's files given already, said in a line.
    pub(crate) said: Vec<String>,
}

/// A lab: its tables, the scheduler every file is fetched through and the
/// hosts its survey asks -- the lab's own in a run, a test's own in a
/// test.
pub(crate) struct Lab<T> {
    /// Its tables.
    pub(crate) tables: T,
    /// The workspace's one fetch scheduler.
    pub(crate) scheduler: Scheduler,
    /// The hosts the survey asks.
    pub(crate) hosts: Hosts,
}

/// Why a task on a lab's corpus failed.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Error<U: std::error::Error + 'static, L: std::error::Error + 'static> {
    /// The tables do not read.
    #[error("the lab's tables")]
    Manifest(#[source] U),
    /// A source could not be listed.
    #[error("the survey")]
    Survey(#[source] L),
    /// The table the survey made does not read with the sources: it is
    /// not written. A source none of whose files could be had leaves the
    /// table as it was, as the corpus holds every source it names.
    #[error("the corpus table the survey made, which is not written")]
    Unread(#[source] U),
    /// The seeds a former table made could not be listed or removed: the
    /// set is not written.
    #[error("the seeds in {} could not be replaced", path.display())]
    Replace {
        /// The directory, or the file that could not be removed.
        path: PathBuf,
        /// What the system said.
        #[source]
        source: std::io::Error,
    },
    /// A file could not be written.
    #[error("{} could not be written", path.display())]
    Write {
        /// Its path.
        path: PathBuf,
        /// What the system said.
        #[source]
        source: std::io::Error,
    },
    /// The files a gate reads were not laid within the lay's bound.
    #[error("the gate's files were not laid")]
    Lay(#[source] store::Error),
    /// Files could not be had: every one, each said with why.
    #[error("{} of the corpus's files could not be had: {}", .0.len(), .0.join("; "))]
    Unfilled(Vec<String>),
}

/// Each of `failed`, a file's path and why it could not be had, said as
/// [`Error::Unfilled`] names it.
pub(crate) fn unfilled<'a>(
    failed: impl IntoIterator<Item = &'a (String, store::Error)>,
) -> Vec<String> {
    failed
        .into_iter()
        .map(|(path, error)| format!("{path}: {}", atomos_error::said(error)))
        .collect()
}

/// The corpus table made again from `lab`'s sources and written to `into`
/// once it reads with them, the files the store at `laid` holds taken over
/// where the lab keeps them, what the survey said on the way said.
///
/// # Errors
///
/// As [`Tables::survey`]; [`Error::Unread`] where the table does not read
/// with the sources, [`Error::Write`] where it cannot be written.
pub(crate) fn surveyed<T: Tables>(
    lab: &Lab<T>,
    (into, laid): (&Path, &Path),
    output: &Output,
) -> Result<(), Error<T::Unread, T::Unlisted>> {
    let surveyed = lab.tables.survey(&lab.scheduler, &lab.hosts, laid)?;
    for said in &surveyed.said {
        output.note(said);
    }
    lab.tables.reads(&surveyed.table).map_err(Error::Unread)?;
    std::fs::write(into, &surveyed.table).map_err(|source| Error::Write {
        path: into.to_owned(),
        source,
    })?;
    output.note(&format!("{} pins {} files", into.display(), surveyed.files));
    Ok(())
}

/// `files` fetched into `store` through `lab`'s scheduler, what was there
/// and what was fetched said.
///
/// # Errors
///
/// [`Error::Unfilled`] where a file could not be had.
pub(crate) fn filled<T: Tables>(
    lab: &Lab<T>,
    store: &Store,
    files: &[&T::Entry],
    output: &Output,
) -> Result<(), Error<T::Unread, T::Unlisted>> {
    let filled = store.fill(files, &lab.scheduler, &|_| ());
    output.note(&format!(
        "{} files there already, {} fetched",
        filled.present, filled.fetched
    ));
    if filled.failed.is_empty() {
        Ok(())
    } else {
        Err(Error::Unfilled(unfilled(&filled.failed)))
    }
}

/// Every file `lab`'s corpus table pins fetched into the store at `into`.
///
/// # Errors
///
/// [`Error::Manifest`] where the tables do not read; as [`filled`].
pub(crate) fn filled_all<T: Tables>(
    lab: &Lab<T>,
    into: &Path,
    output: &Output,
) -> Result<(), Error<T::Unread, T::Unlisted>> {
    let entries = lab.tables.entries().map_err(Error::Manifest)?;
    let files: Vec<&T::Entry> = entries.iter().collect();
    filled(lab, &Store::at(into), &files, output)
}
