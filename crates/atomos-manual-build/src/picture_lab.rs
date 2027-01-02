// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask picture-corpus update` and `build picture-corpus`: the
//! picture library's corpus (roadmap M22.685), by the labs' one pair of
//! tasks ([`crate::lab`]). `picture-corpus update` writes the corpus table
//! from the sources and the files named one by one; `build picture-corpus`
//! fetches every file the table pins into the one store of the pinned
//! corpora a host keeps (`atomos_corpora::store`, decision 0442), where it
//! is not told otherwise, as the PDF lab's are.

use std::path::Path;
use std::time::Duration;

use atomos_corpora::store::Pinned;
use atomos_cryptography::tls::revocation::Checked;
use atomos_oci::fetch::{Scheduler, Settings};
use atomos_output::Output;
use atomos_pdf_lab::survey::Hosts;
use atomos_picture_lab::manifest::{self, Manifest};
use atomos_picture_lab::survey;

use crate::PictureLabTask;
use crate::lab::{self, Surveyed, filled_all, surveyed};

/// The corpus table, beneath the workspace.
pub(crate) const CORPUS: &str = "crates/atomos-picture-lab/data/corpus.tsv";

/// Wikimedia's file host, which the photos of Commons are fetched from:
/// it answers a client asking for several originals by `429 Too Many
/// Requests` often enough that a survey loses files to it (two of five in
/// each of three surveys, 2026-12-28), so it is asked one file at a time,
/// as Wikimedia's robot policy asks, and a refusal waited out for longer
/// ([`PAUSE`], [`ATTEMPTS`]).
const RESTRAINED: &str = "upload.wikimedia.org";

/// How long the lab waits before asking a file again, twice that before
/// each later attempt: Wikimedia's limit of a client's rate is borne in
/// seconds, not in the scheduler's one.
const PAUSE: Duration = Duration::from_secs(5);

/// How many times the lab asks for a file: with [`PAUSE`], a refusal is
/// waited out for 155 seconds in all before the file is said lost.
const ATTEMPTS: u32 = 6;

/// The picture lab's four tables.
pub(crate) struct Tables {
    /// The terms table.
    pub(crate) terms: String,
    /// The sources table.
    pub(crate) sources: String,
    /// The files named one by one.
    pub(crate) files: String,
    /// The corpus table.
    pub(crate) corpus: String,
}

/// The picture lab: its tables, and where they reach.
pub(crate) type Lab = lab::Lab<Tables>;

/// Why a task on the picture corpus failed.
pub(crate) type Error = lab::Error<manifest::Error, survey::Error>;

impl Lab {
    /// The tables the lab carries, fetched from where they are published,
    /// Wikimedia's file host asked one file at a time, every host's chain
    /// judged as `checked` says: the program's revocation source, made once
    /// in its `main`.
    pub(crate) fn pinned(checked: Checked) -> Self {
        let mut settings = Settings {
            attempts: ATTEMPTS,
            pause: PAUSE,
            ..Settings::default()
        };
        settings.restrained.insert(RESTRAINED.to_owned(), 1);
        Self {
            tables: Tables {
                terms: manifest::TERMS.to_owned(),
                sources: manifest::SOURCES.to_owned(),
                files: manifest::FILES.to_owned(),
                corpus: manifest::CORPUS.to_owned(),
            },
            scheduler: Scheduler::new(settings, checked),
            hosts: Hosts::published(),
        }
    }
}

impl lab::Tables for Tables {
    type Unread = manifest::Error;
    type Unlisted = survey::Error;

    /// The picture lab keeps no file of a former table: every file is
    /// fetched again, `_laid` asked nothing.
    fn survey(
        &self,
        scheduler: &Scheduler,
        hosts: &Hosts,
        _laid: &Path,
    ) -> Result<Surveyed, Error> {
        let sources = Manifest::read_sources(&self.terms, &self.sources, &self.files)
            .map_err(lab::Error::Manifest)?;
        let surveyed = survey::survey(&sources, scheduler, hosts).map_err(lab::Error::Survey)?;
        Ok(Surveyed {
            table: survey::written(&surveyed.entries).map_err(lab::Error::Survey)?,
            files: surveyed.entries.len(),
            said: surveyed.said(),
        })
    }

    fn reads(&self, table: &str) -> Result<(), manifest::Error> {
        Manifest::read(&self.terms, &self.sources, &self.files, table).map(drop)
    }

    fn pinned(&self) -> Result<Vec<Pinned>, manifest::Error> {
        Ok(
            Manifest::read(&self.terms, &self.sources, &self.files, &self.corpus)?
                .entries()
                .iter()
                .map(manifest::Entry::pinned)
                .collect(),
        )
    }
}

/// `what` done with the corpus of `lab`: a table written into the
/// `workspace`, the files kept in the host's one store beneath `cache` --
/// atomos's own directory of this user's cache, where one is known --
/// where no store is named.
pub(crate) fn task(
    what: &PictureLabTask,
    lab: &Lab,
    (workspace, cache): (&Path, Option<&Path>),
    output: &Output,
) -> Result<(), Error> {
    match what {
        PictureLabTask::Survey { into } => surveyed(
            lab,
            (
                &into.clone().unwrap_or_else(|| workspace.join(CORPUS)),
                &lab::store(None, cache)?,
            ),
            output,
        ),
        PictureLabTask::Fill { into } => {
            filled_all(lab, &lab::store(into.as_deref(), cache)?, output)
        }
    }
}

#[cfg(test)]
mod tests {
    use atomos_cryptography::tls::revocation::{Checked, Unchecked};
    use atomos_oci::fetch::{Scheduler, Settings};
    use atomos_output::Output;
    use atomos_pdf_lab::manifest::Digest;
    use atomos_pdf_lab::survey::Hosts;
    use atomos_testkit::hosted::{Fault, Hosted};

    use super::{Error, Lab, Tables, task};
    use crate::PictureLabTask;

    /// A lab of one source of files named one by one on `host`, `a.png`
    /// there and `gone.png` not, with `corpus` as its corpus table.
    fn lab(host: &Hosted, corpus: &str) -> Lab {
        Lab {
            tables: Tables {
                terms: "open\tyes\t-\tfree to share\n".to_owned(),
                sources: "photos\topen\t2026-12-28\thttps://e.org/photos\tfiles\tspeed\tx\n"
                    .to_owned(),
                files: format!(
                    "photos\ta.png\t{}\nphotos\tgone.png\t{}\n",
                    host.url("/a.png"),
                    host.url("/gone.png")
                ),
                corpus: corpus.to_owned(),
            },
            scheduler: Scheduler::new(
                Settings {
                    attempts: 1,
                    ..Settings::default()
                },
                Checked::Not(Unchecked::TestAuthority),
            ),
            hosts: Hosts {
                codeload: host.url("/codeload"),
                raw: host.url("/raw"),
                hayro: host.url("/assets"),
            },
        }
    }

    /// Verifies: REQ-FORMAT-263, REQ-FORMAT-264. Technique: scenario. Oracle: specification.
    /// The tasks' definitions -- the survey writes the table that
    /// reads with the sources, a file not there left out; fill keeps the
    /// files by their digests in the host's one store beneath its cache.
    #[test]
    fn a_survey_and_a_fill_run_through_on_a_lab_of_its_own() {
        let host = Hosted::start();
        host.host("/a.png", b"\x89PNG-a".to_vec(), Fault::default());
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let output = Output::new(false);
        let places = (directory.path(), Some(directory.path()));
        let table = directory.path().join("corpus.tsv");
        task(
            &PictureLabTask::Survey {
                into: Some(table.clone()),
            },
            &lab(&host, ""),
            places,
            &output,
        )
        .expect("surveyed");
        let corpus = std::fs::read_to_string(&table).expect("written");
        assert!(
            corpus.ends_with(&format!(
                "photos/a.png\t{}\t6\t{}\t-\tspeed\n",
                Digest::of(b"\x89PNG-a"),
                host.url("/a.png")
            )),
            "{corpus}"
        );
        task(
            &PictureLabTask::Fill { into: None },
            &lab(&host, &corpus),
            places,
            &output,
        )
        .expect("filled");
        let place = directory
            .path()
            .join(atomos_suites::STORE)
            .join("sha256")
            .join(&Digest::of(b"\x89PNG-a").to_string()[..2]);
        assert!(place.is_dir(), "{}", place.display());
    }

    /// Verifies: REQ-FORMAT-263, REQ-FORMAT-264. Technique: fault-injection. Oracle: specification.
    /// The tasks' definitions -- tables that do not read, a table
    /// that cannot be written, a file that cannot be had and a store
    /// neither named nor known are each an error that says so, and
    /// nothing is written over a table.
    #[test]
    fn a_task_that_cannot_run_through_says_why() {
        let host = Hosted::start();
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let output = Output::new(false);
        let places = (directory.path(), Some(directory.path()));
        let mut broken = lab(&host, "");
        broken.tables.sources = "not a row\n".to_owned();
        let refused = task(
            &PictureLabTask::Survey { into: None },
            &broken,
            places,
            &output,
        );
        assert!(matches!(refused, Err(Error::Manifest(_))), "{refused:?}");
        // A table into a directory that is not there.
        host.host("/a.png", b"\x89PNG-a".to_vec(), Fault::default());
        let unwritten = task(
            &PictureLabTask::Survey {
                into: Some(directory.path().join("none/corpus.tsv")),
            },
            &lab(&host, ""),
            places,
            &output,
        );
        assert!(
            matches!(unwritten, Err(Error::Write { .. })),
            "{unwritten:?}"
        );
        // A pinned file the host no longer has.
        let corpus = format!(
            "photos/gone.png\t{}\t6\t{}\t-\tspeed\n",
            Digest::of(b"\x89PNG-b"),
            host.url("/gone.png")
        );
        let unfilled = task(
            &PictureLabTask::Fill { into: None },
            &lab(&host, &corpus),
            places,
            &output,
        );
        assert!(
            matches!(&unfilled, Err(Error::Unfilled(files)) if files.len() == 1 && files[0].starts_with("photos/gone.png")),
            "{unfilled:?}"
        );
        // No store named, and no cache known to keep the host's in.
        let homeless = task(
            &PictureLabTask::Fill { into: None },
            &lab(&host, &corpus),
            (directory.path(), None),
            &output,
        );
        assert!(matches!(homeless, Err(Error::Homeless)), "{homeless:?}");
    }

    /// Verifies: REQ-FORMAT-264. Technique: fault-injection. Oracle: specification.
    /// The survey's definition: a source that cannot be listed fails the
    /// survey, and a source none of whose files could be had leaves the
    /// table as it was -- a table without the source would not read with
    /// the sources -- and each is an error that says so.
    #[test]
    fn a_source_unlisted_or_lost_whole_writes_no_table() {
        let host = Hosted::start();
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let output = Output::new(false);
        let places = (directory.path(), Some(directory.path()));
        let table = directory.path().join("corpus.tsv");
        std::fs::write(&table, "as it was\n").expect("a table");
        let survey = PictureLabTask::Survey {
            into: Some(table.clone()),
        };
        let mut unlisted = lab(&host, "");
        unlisted.tables.sources =
            "tree\topen\tv1\thttps://github.com/e/tree\ttree .\tspeed\tx\n".to_owned();
        unlisted.tables.files = String::new();
        let refused = task(&survey, &unlisted, places, &output);
        assert!(matches!(refused, Err(Error::Survey(_))), "{refused:?}");
        let lost = task(&survey, &lab(&host, ""), places, &output);
        assert!(matches!(lost, Err(Error::Unread(_))), "{lost:?}");
        assert_eq!(
            std::fs::read_to_string(&table).expect("the table"),
            "as it was\n"
        );
    }
}
