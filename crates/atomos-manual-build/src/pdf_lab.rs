// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask corpus update`, `build corpus` and `build seeds`: the PDF
//! engine's corpus (decision 0254 section 8, roadmap M22.193). `corpus
//! update` writes the corpus table from the sources table, every source
//! listed at its pinned version and every file fetched for its digest;
//! `build corpus` fetches every file the table pins into the store, each
//! kept only where it is that file; `build seeds` writes the files the
//! table makes seeds into the corpus of the fuzz target that reads a whole
//! file. Both keep the files in the one store of the pinned corpora a host
//! keeps (`atomos_corpora::store`, decision 0442) where they are not told
//! otherwise, which `cargo xtask setup corpora` lays the files the
//! parse-level gate reads into before the gate runs ([`crate::corpora`]).

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use atomos_corpora::store::{self, Pinned, Store};
use atomos_cryptography::tls::revocation::Checked;
use atomos_oci::fetch::{Scheduler, Settings};
use atomos_output::Output;
use atomos_pdf_lab::manifest::{self, Entry, Gate, Manifest};
use atomos_pdf_lab::survey::{self, Hosts};

use crate::PdfLabTask;

/// The corpus table, beneath the workspace.
pub(crate) const CORPUS: &str = "crates/atomos-pdf-lab/data/corpus.tsv";

/// What the tasks read and where they reach: the three tables, the
/// scheduler every file is fetched through and the hosts the survey asks
/// -- the lab's own in a run, a test's own in a test.
pub(crate) struct Lab {
    /// The terms table.
    pub(crate) terms: String,
    /// The sources table.
    pub(crate) sources: String,
    /// The corpus table.
    pub(crate) corpus: String,
    /// The workspace's one fetch scheduler.
    pub(crate) scheduler: Scheduler,
    /// The hosts the survey asks.
    pub(crate) hosts: Hosts,
}

impl Lab {
    /// The tables the lab carries, fetched from where they are published,
    /// every host's chain judged as `checked` says: the program's
    /// revocation source, made once in its `main`.
    pub(crate) fn pinned(checked: Checked) -> Self {
        Self {
            terms: manifest::TERMS.to_owned(),
            sources: manifest::SOURCES.to_owned(),
            corpus: manifest::CORPUS.to_owned(),
            scheduler: Scheduler::new(Settings::default(), checked),
            hosts: Hosts::published(),
        }
    }

    /// The terms and sources tables, read.
    fn sources(&self) -> Result<Manifest, Error> {
        Ok(Manifest::read_sources(&self.terms, &self.sources)?)
    }

    /// The three tables, read.
    fn manifest(&self) -> Result<Manifest, Error> {
        Ok(Manifest::read(&self.terms, &self.sources, &self.corpus)?)
    }
}

atomos_error::error! {
    /// Why a task on the corpus failed.
    #[derive(Debug)]
    pub(crate) enum Error {
        /// The tables do not read.
        #[error("the corpus's tables")]
        Manifest(#[from] manifest::Error),
        /// A source could not be listed.
        #[error("the survey")]
        Survey(#[from] survey::Error),
        /// The table the survey made does not read with the sources: it is
        /// not written.
        #[error("the corpus table the survey made, which is not written")]
        Unread(#[source] manifest::Error),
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
        /// Where this user's cache is, nothing says, and no store is named.
        #[error(
            "neither XDG_CACHE_HOME nor HOME says where this user's cache is, and no store is named"
        )]
        Homeless,
        /// Files could not be had: every one, each said with why.
        #[error("{} of the corpus's files could not be had: {}", .0.len(), .0.join("; "))]
        Unfilled(Vec<String>),
    }
}

/// Each of `failed` said as [`Error::Unfilled`] names it: every error of
/// the store names its file, or the place it is kept.
fn unfilled<'a>(failed: impl IntoIterator<Item = &'a (String, store::Error)>) -> Vec<String> {
    failed
        .into_iter()
        .map(|(_, error)| atomos_error::said(error))
        .collect()
}

/// `what` done with the corpus of `lab`: a table written into the
/// `workspace`, the files kept in the host's one store beneath `cache` --
/// atomos's own directory of this user's cache, where one is known --
/// where no store is named.
pub(crate) fn task(
    what: &PdfLabTask,
    lab: &Lab,
    (workspace, cache): (&Path, Option<&Path>),
    output: &Output,
) -> Result<(), Error> {
    let store = |named: &Option<PathBuf>| {
        named
            .clone()
            .or_else(|| cache.map(|cache| cache.join(atomos_suites::STORE)))
            .ok_or(Error::Homeless)
    };
    match what {
        PdfLabTask::Survey { into } => surveyed(
            lab,
            (
                &into.clone().unwrap_or_else(|| workspace.join(CORPUS)),
                &store(&None)?,
            ),
            output,
        ),
        PdfLabTask::Fill { into } => filled_all(lab, &store(into)?, output),
        PdfLabTask::Seeds { store: named } => seeds(lab, workspace, &store(named)?, output),
    }
}

/// The corpus table made again from `lab`'s sources and written to `into`
/// once it reads with them, every row of `lab`'s table whose file the
/// store at `laid` holds taken over as it stands where the survey keeps
/// one ([`survey::Kept`]): the rows of the former table that do not read
/// with the sources, how many files were taken over, each laid file that
/// is not the table's, each file that could not be had or that the table
/// cannot hold, and each source's files given already, said.
fn surveyed(lab: &Lab, (into, laid): (&Path, &Path), output: &Output) -> Result<(), Error> {
    let sources = lab.sources()?;
    let (former, unread) = sources.rows_reading(&lab.corpus);
    if unread > 0 {
        output.note(&format!(
            "{unread} rows of the former table do not read with the sources: their files are asked again"
        ));
    }
    let store = Store::at(laid);
    let surveyed = survey::survey(
        &sources,
        &lab.scheduler,
        &lab.hosts,
        &survey::Kept::of(&former, &store),
    )?;
    output.note(&format!(
        "{} files taken over as the former table pinned them, from the store at {}",
        surveyed.kept,
        laid.display()
    ));
    for (path, why) in &surveyed.damaged {
        output.note(&format!(
            "asked again, as its laid file is not the table's: {path}: {why}"
        ));
    }
    for (url, why) in &surveyed.unfetched {
        output.note(&format!("left out, as it could not be had: {url}: {why}"));
    }
    for (path, why) in &surveyed.refused {
        output.note(&format!(
            "left out, as the table cannot hold it: {path}: {why}"
        ));
    }
    for (source, count) in &surveyed.repeated {
        output.note(&format!("{source}: {count} files given already, held once"));
    }
    let table = survey::written(&surveyed.entries);
    Manifest::read(&lab.terms, &lab.sources, &table).map_err(Error::Unread)?;
    std::fs::write(into, &table).map_err(|source| Error::Write {
        path: into.to_owned(),
        source,
    })?;
    output.note(&format!(
        "{} pins {} files",
        into.display(),
        surveyed.entries.len()
    ));
    Ok(())
}

/// `files` fetched into `store` through `lab`'s scheduler, what was there
/// and what was fetched said.
fn filled(lab: &Lab, store: &Store, files: &[&Entry], output: &Output) -> Result<(), Error> {
    let pinned: Vec<Pinned> = files.iter().map(|entry| entry.pinned()).collect();
    let filled = store.fill(&pinned, &lab.scheduler, &|_| ());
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
fn filled_all(lab: &Lab, into: &Path, output: &Output) -> Result<(), Error> {
    let manifest = lab.manifest()?;
    let files: Vec<&Entry> = manifest.entries().iter().collect();
    filled(lab, &Store::at(into), &files, output)
}

/// Every seed `lab`'s corpus table names fetched into the store at
/// `store` and written into the fuzz target's corpus in the `workspace`
/// ([`manifest::SEED_CORPUS`]) as the whole set: a file there whose name
/// is a seed's ([`manifest::SEED_PREFIX`]) and that the table no longer
/// makes a seed is removed, so that every seed committed is a row's file.
/// Every seed is read before anything there is touched.
fn seeds(lab: &Lab, workspace: &Path, store: &Path, output: &Output) -> Result<(), Error> {
    let manifest = lab.manifest()?;
    let files: Vec<&Entry> = manifest.used_by(Gate::Seed).collect();
    let store = Store::at(store);
    filled(lab, &store, &files, output)?;
    let mut read = BTreeMap::new();
    for entry in files {
        // Filled a moment ago, and held to its digest again as it is read.
        let bytes = store
            .read(&entry.pinned())
            .map_err(|error| Error::Unfilled(vec![atomos_error::said(&error)]))?;
        read.insert(entry.seed_name(), bytes);
    }
    let directory = workspace.join(manifest::SEED_CORPUS);
    let unreplaced = |path: &Path| {
        let path = path.to_owned();
        move |source| Error::Replace { path, source }
    };
    for listed in std::fs::read_dir(&directory).map_err(unreplaced(&directory))? {
        let listed = listed.map_err(unreplaced(&directory))?;
        let (path, name) = (
            listed.path(),
            listed.file_name().to_string_lossy().into_owned(),
        );
        if name.starts_with(manifest::SEED_PREFIX) && !read.contains_key(&name) {
            std::fs::remove_file(&path).map_err(unreplaced(&path))?;
            output.note(&format!("{} removed: no longer a seed", path.display()));
        }
    }
    for (name, bytes) in read {
        let path = directory.join(name);
        std::fs::write(&path, bytes).map_err(|source| Error::Write {
            path: path.clone(),
            source,
        })?;
        output.note(&format!("{} written", path.display()));
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests {
    use atomos_cryptography::tls::revocation::{Checked, Unchecked};
    use atomos_oci::fetch::{Scheduler, Settings};
    use atomos_output::Output;
    use atomos_pdf_lab::manifest::{Digest, SEED_CORPUS};
    use atomos_pdf_lab::survey::Hosts;
    use atomos_testkit::hosted::{Fault, Hosted};

    use super::{Error, Lab, task};
    use crate::PdfLabTask;

    /// The terms of the tests' tables.
    const TERMS: &str = "open\tyes\t-\tfree to share\n";

    /// A scheduler that asks each file once, of hosts of the test's own
    /// world, which no revocation list names.
    fn asking_once() -> Scheduler {
        Scheduler::new(
            Settings {
                attempts: 1,
                ..Settings::default()
            },
            Checked::Not(Unchecked::TestAuthority),
        )
    }

    /// A lab of two sources on `host` -- the archive `archive`, and hayro's
    /// custom manifest ([`hayro`]) -- with `corpus` as its corpus table.
    fn lab(host: &Hosted, archive: &str, corpus: &str) -> Lab {
        Lab {
            terms: TERMS.to_owned(),
            sources: format!(
                "one\topen\tv1\thttps://e.org/one\tarchive {}\tparse\tx\n\
                 two\topen\tv2\thttps://github.com/o/hayro\thayro custom\tparse\tx\n",
                host.url(archive)
            ),
            corpus: corpus.to_owned(),
            scheduler: asking_once(),
            hosts: Hosts {
                codeload: host.url("/codeload"),
                raw: host.url("/raw"),
                hayro: host.url("/assets"),
            },
        }
    }

    /// On `host`, hayro's custom manifest of two files, `h1`, there, and
    /// `gone`, which is not.
    fn hayro(host: &Hosted) {
        host.host(
            "/raw/o/hayro/v2/tests/manifest_custom.json",
            br#"["gone", "h1"]"#.to_vec(),
            Fault::default(),
        );
        host.host(
            "/raw/o/hayro/v2/tests/pdfs/custom/h1.pdf",
            b"%PDF-h1".to_vec(),
            Fault::default(),
        );
    }

    /// A ZIP archive of the files `a.pdf` and `b.pdf`, both `bytes`.
    pub(crate) fn zip(bytes: &[u8]) -> Vec<u8> {
        let mut writer =
            atomos_archive::zip::Writer::new(std::io::Cursor::new(Vec::new())).expect("a writer");
        for name in ["a.pdf", "b.pdf"] {
            writer
                .put(
                    &atomos_archive::zip::Header::file(name),
                    &mut &bytes[..],
                    u64::try_from(bytes.len()).expect("a size"),
                )
                .expect("a member");
        }
        writer.finish().expect("an archive").into_inner()
    }

    /// The corpus rows of `a.pdf`, `%PDF-small`, in the archive on `host`,
    /// and of hayro's `h1`.
    fn rows(host: &Hosted) -> String {
        format!(
            "one/a.pdf\t{}\t10\t{}\ta.pdf\tparse,seed\n\
             two/h1.pdf\t{}\t7\t{}\t-\tparse,seed\n",
            Digest::of(b"%PDF-small"),
            host.url("/one.zip"),
            Digest::of(b"%PDF-h1"),
            host.url("/raw/o/hayro/v2/tests/pdfs/custom/h1.pdf"),
        )
    }

    /// Verifies: REQ-PDF-49, REQ-PDF-28. Technique: scenario.
    /// Oracle: the tasks' definitions -- the survey writes the table that
    /// reads with the sources, a file given twice held once and a file
    /// not there left out; fill keeps the files by their digests; seeds
    /// writes each seed under its flattened path, the file's own bytes.
    #[test]
    fn a_survey_fill_and_seeds_run_through_on_a_lab_of_its_own() {
        let host = Hosted::start();
        host.host("/one.zip", zip(b"%PDF-small"), Fault::default());
        hayro(&host);
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let output = Output::new(false);
        let places = (directory.path(), Some(directory.path()));
        let table = directory.path().join("corpus.tsv");
        task(
            &PdfLabTask::Survey {
                into: Some(table.clone()),
            },
            &lab(&host, "/one.zip", ""),
            places,
            &output,
        )
        .expect("surveyed");
        let corpus = std::fs::read_to_string(&table).expect("written");
        assert!(corpus.ends_with(&rows(&host)), "{corpus}");
        let lab = lab(&host, "/one.zip", &corpus);
        task(&PdfLabTask::Fill { into: None }, &lab, places, &output).expect("filled");
        assert!(
            directory
                .path()
                .join(atomos_suites::STORE)
                .join("sha256")
                .is_dir()
        );
        // A seed of a former table, and a seed of the fuzz target's own.
        let seeds = directory.path().join(SEED_CORPUS);
        std::fs::create_dir_all(&seeds).expect("made");
        std::fs::write(seeds.join("corpus-old.pdf"), b"%PDF-old").expect("a former seed");
        std::fs::write(seeds.join("own.pdf"), b"%PDF-own").expect("the target's own");
        task(&PdfLabTask::Seeds { store: None }, &lab, places, &output).expect("seeds written");
        let mut names: Vec<String> = std::fs::read_dir(&seeds)
            .expect("the seeds")
            .map(|listed| {
                listed
                    .expect("listed")
                    .file_name()
                    .to_string_lossy()
                    .into_owned()
            })
            .collect();
        names.sort();
        assert_eq!(names, ["corpus-one-a.pdf", "corpus-two-h1.pdf", "own.pdf"]);
        assert_eq!(
            std::fs::read(seeds.join("corpus-one-a.pdf")).expect("a seed"),
            b"%PDF-small"
        );
        assert_eq!(
            std::fs::read(seeds.join("corpus-two-h1.pdf")).expect("a seed"),
            b"%PDF-h1"
        );
    }

    /// Verifies: REQ-PDF-49. Technique: state transition. Oracle: the
    /// survey's definition -- a row of the former table whose file the
    /// store holds is taken over as it stands, its server not asked though
    /// its file changed there, and said; a row that does not read with the
    /// sources keeps nothing, the changed file had, and that is said; a
    /// laid file that is not the table's is said and asked for again.
    #[test]
    fn a_survey_takes_over_the_rows_whose_files_the_store_holds() {
        let host = Hosted::start();
        host.host("/one.zip", zip(b"%PDF-small"), Fault::default());
        hayro(&host);
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let (output, kept) = Output::kept(false);
        let places = (directory.path(), Some(directory.path()));
        let table = directory.path().join("corpus.tsv");
        let survey = |lab: &Lab| {
            task(
                &PdfLabTask::Survey {
                    into: Some(table.clone()),
                },
                lab,
                places,
                &output,
            )
            .expect("surveyed");
            std::fs::read_to_string(&table).expect("written")
        };
        let filled = lab(&host, "/one.zip", &rows(&host));
        task(&PdfLabTask::Fill { into: None }, &filled, places, &output).expect("filled");
        host.host(
            "/raw/o/hayro/v2/tests/pdfs/custom/h1.pdf",
            b"%PDF-h1 changed".to_vec(),
            Fault::default(),
        );
        assert!(survey(&filled).ends_with(&rows(&host)));
        assert!(
            kept.status().contains(&format!(
                "1 files taken over as the former table pinned them, from the store at {}",
                directory.path().join(atomos_suites::STORE).display()
            )),
            "{}",
            kept.status()
        );
        // A row that does not read with the sources keeps nothing: the
        // changed file is asked for, and had.
        let asked = survey(&lab(&host, "/one.zip", "nothing"));
        assert!(
            asked.contains(&Digest::of(b"%PDF-h1 changed").to_string()),
            "{asked}"
        );
        assert!(
            kept.status().contains(
                "1 rows of the former table do not read with the sources: their files are asked again"
            ),
            "{}",
            kept.status()
        );
        // A laid file that is not the table's is said, and its file asked
        // for again.
        let h1 = atomos_corpora::store::Store::at(&directory.path().join(atomos_suites::STORE))
            .place(&Digest::of(b"%PDF-h1").0);
        std::fs::write(&h1, b"%PDF-H1").expect("damaged in its place");
        survey(&filled);
        assert!(
            kept.status()
                .contains("asked again, as its laid file is not the table's: two/h1.pdf: "),
            "{}",
            kept.status()
        );
    }

    /// Verifies: REQ-PDF-28, REQ-PDF-27. Technique: error guessing.
    /// Oracle: the seeds task's definition -- no fuzz corpus to list, a
    /// former seed that cannot be removed, a seed that cannot be written
    /// and a seed changed in the store are each an error that says so, and
    /// a seed is never written before every seed was read.
    #[test]
    fn a_seed_set_that_cannot_be_replaced_or_written_is_said() {
        let host = Hosted::start();
        host.host("/one.zip", zip(b"%PDF-small"), Fault::default());
        hayro(&host);
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let output = Output::new(false);
        let places = (directory.path(), Some(directory.path()));
        let seeds_of = || {
            task(
                &PdfLabTask::Seeds { store: None },
                &lab(&host, "/one.zip", &rows(&host)),
                places,
                &output,
            )
        };
        let seeds = directory.path().join(SEED_CORPUS);
        // No fuzz corpus in this workspace: nothing to replace.
        let unlisted = seeds_of();
        assert!(
            matches!(&unlisted, Err(Error::Replace { path, .. }) if *path == seeds),
            "{unlisted:?}"
        );
        // A former seed's name on a directory, which cannot be removed.
        std::fs::create_dir_all(seeds.join("corpus-gone/inside")).expect("made");
        let unremoved = seeds_of();
        assert!(
            matches!(&unremoved, Err(Error::Replace { path, .. }) if path.ends_with("corpus-gone")),
            "{unremoved:?}"
        );
        std::fs::remove_dir_all(seeds.join("corpus-gone")).expect("removed");
        // A seed's own name on a directory, which cannot be written over.
        std::fs::create_dir_all(seeds.join("corpus-one-a.pdf/inside")).expect("made");
        let unwritten = seeds_of();
        assert!(
            matches!(&unwritten, Err(Error::Write { path, .. }) if path.ends_with("corpus-one-a.pdf")),
            "{unwritten:?}"
        );
        // A file of the seed's size but other bytes in its place: the store
        // trusts it when filling, and the seed is refused as it is read,
        // before the seed of a former table there is touched.
        std::fs::write(seeds.join("corpus-old.pdf"), b"%PDF-old").expect("a former seed");
        let place = atomos_corpora::store::Store::at(&directory.path().join(atomos_suites::STORE))
            .place(&Digest::of(b"%PDF-small").0);
        std::fs::write(&place, b"%PDF-SMALL").expect("changed in its place");
        let unread_seed = seeds_of();
        assert!(
            matches!(&unread_seed, Err(Error::Unfilled(files)) if files.len() == 1 && files[0].starts_with("one/a.pdf: ")),
            "{unread_seed:?}"
        );
        assert!(seeds.join("corpus-old.pdf").exists());
    }

    /// Verifies: REQ-PDF-49, REQ-PDF-27. Technique: error guessing.
    /// Oracle: the tasks' definitions -- a table that would not read is not
    /// written; tables that do not read, a source that cannot be listed, a
    /// file that cannot be had and a table that cannot be written are each
    /// an error that says so.
    #[test]
    fn what_cannot_be_done_is_said_and_nothing_wrong_is_written() {
        let host = Hosted::start();
        host.host("/empty.zip", zip(b""), Fault::default());
        hayro(&host);
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let output = Output::new(false);
        let places = (directory.path(), Some(directory.path()));
        let table = directory.path().join("corpus.tsv");
        // The archive's one file is empty, which the table cannot hold: the
        // source gives no file, and the table is not written.
        let unread = task(
            &PdfLabTask::Survey {
                into: Some(table.clone()),
            },
            &lab(&host, "/empty.zip", ""),
            places,
            &output,
        );
        assert!(matches!(unread, Err(Error::Unread(_))), "{unread:?}");
        assert!(!table.exists());
        let unlisted = task(
            &PdfLabTask::Survey { into: None },
            &lab(&host, "/gone.zip", ""),
            places,
            &output,
        );
        assert!(matches!(unlisted, Err(Error::Survey(_))), "{unlisted:?}");
        let unread_tables = task(
            &PdfLabTask::Fill { into: None },
            &lab(&host, "/one.zip", "nothing"),
            places,
            &output,
        );
        assert!(
            matches!(unread_tables, Err(Error::Manifest(_))),
            "{unread_tables:?}"
        );
        let unfilled = task(
            &PdfLabTask::Fill { into: None },
            &lab(&host, "/one.zip", &rows(&host)),
            places,
            &output,
        );
        assert!(
            matches!(&unfilled, Err(Error::Unfilled(files)) if files.len() == 1 && files[0].starts_with("one/a.pdf")),
            "{unfilled:?}"
        );
        host.host("/one.zip", zip(b"%PDF-small"), Fault::default());
        let unwritable = task(
            &PdfLabTask::Survey {
                into: Some(directory.path().join("no/such/directory/corpus.tsv")),
            },
            &lab(&host, "/one.zip", ""),
            places,
            &output,
        );
        assert!(
            matches!(unwritable, Err(Error::Write { .. })),
            "{unwritable:?}"
        );
        // No store named, and no cache known to keep the host's in.
        let homeless = task(
            &PdfLabTask::Seeds { store: None },
            &lab(&host, "/one.zip", &rows(&host)),
            (directory.path(), None),
            &output,
        );
        assert!(matches!(homeless, Err(Error::Homeless)), "{homeless:?}");
    }

    /// Verifies: REQ-PDF-28. Technique: equivalence partitioning.
    /// Oracle: the lab a run uses -- the tables the crate carries.
    #[test]
    fn a_run_uses_the_pinned_tables() {
        let pinned = Lab::pinned(Checked::Not(Unchecked::TestAuthority));
        assert_eq!(pinned.sources, atomos_pdf_lab::manifest::SOURCES);
        assert_eq!(pinned.hosts, Hosts::published());
    }
}
