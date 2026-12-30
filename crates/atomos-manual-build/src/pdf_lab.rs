// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask pdf-lab ...`: the PDF engine's corpus (decision 0254
//! section 8, roadmap M22.193). `survey` writes the corpus table from the
//! sources table, every source listed at its pinned version and every file
//! fetched for its digest; `fill` fetches every file the table pins, or a
//! gate's alone, into a store on this machine, each kept only where it is
//! that file, and says how far it is while it fetches -- the release tier
//! lays the parse-level gate's files so, as a step of its own before the
//! gate reads them (`atomos_ci::steps`); `seeds`
//! writes the files the table makes seeds into the corpus of the fuzz
//! target that reads a whole file.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Instant;

use atomos_oci::fetch::Scheduler;
use atomos_output::Output;
use atomos_pdf_lab::manifest::{self, Gate, Manifest};
use atomos_pdf_lab::store::Store;
use atomos_pdf_lab::survey::{self, Hosts};

use crate::PdfLabTask;

/// The corpus table, beneath the workspace.
pub(crate) const CORPUS: &str = "crates/atomos-pdf-lab/data/corpus.tsv";

/// Where `fill` and `seeds` keep the files beneath the target directory
/// where they are not told otherwise. The parse gate's test keeps its own
/// beneath its test directory (`CARGO_TARGET_TMPDIR`).
pub(crate) const STORE: &str = "pdf-corpus";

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
    /// How many files a fill has between two lines that say how far it is
    /// ([`SAID_EVERY`] in a run).
    pub(crate) said_every: usize,
}

impl Lab {
    /// The tables the lab carries, fetched from where they are published.
    pub(crate) fn pinned() -> Self {
        Self {
            terms: manifest::TERMS.to_owned(),
            sources: manifest::SOURCES.to_owned(),
            corpus: manifest::CORPUS.to_owned(),
            scheduler: Scheduler::default(),
            hosts: Hosts::published(),
            said_every: SAID_EVERY,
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

/// Why a task on the corpus failed.
#[derive(Debug, thiserror::Error)]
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
    /// A gate was named that no row can name.
    #[error("{0:?} is no gate of the corpus: parse, render, signature or seed")]
    Gate(String),
    /// Files could not be had.
    #[error("{count} of the corpus's files could not be had, the first {first}")]
    Unfilled {
        /// How many.
        count: usize,
        /// The first, said with why.
        first: String,
    },
}

/// `what` done with the corpus of `lab`: a table written into the
/// `workspace`, a store beneath `target`, where none is named.
pub(crate) fn task(
    what: &PdfLabTask,
    lab: &Lab,
    (workspace, target): (&Path, &Path),
    output: &Output,
) -> Result<(), Error> {
    match what {
        PdfLabTask::Survey { into } => surveyed(
            lab,
            &into.clone().unwrap_or_else(|| workspace.join(CORPUS)),
            output,
        ),
        PdfLabTask::Fill { into, gate } => filled_all(
            lab,
            (
                &into.clone().unwrap_or_else(|| target.join(STORE)),
                gate.as_deref(),
            ),
            output,
        ),
        PdfLabTask::Seeds { store } => seeds(
            lab,
            workspace,
            &store.clone().unwrap_or_else(|| target.join(STORE)),
            output,
        ),
    }
}

/// The corpus table made again from `lab`'s sources and written to `into`
/// once it reads with them: each file that could not be had or that the
/// table cannot hold, and each source's files given already, said.
fn surveyed(lab: &Lab, into: &Path, output: &Output) -> Result<(), Error> {
    let sources = lab.sources()?;
    let surveyed = survey::survey(&sources, &lab.scheduler, &lab.hosts)?;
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

/// How many files a fill has had between two lines that say how far it
/// is, in a run: some seventy lines for the seven thousand files of the
/// release tier's gate, a line every few seconds while the files come
/// quickly.
const SAID_EVERY: usize = 100;

/// `files` of `manifest` fetched into `store` through `lab`'s scheduler:
/// how far it is said every [`SAID_EVERY`] files and at each failure as
/// it comes, and at its end what was there, what was fetched, and each
/// file a `.link` names that could not be had -- its third party's
/// server may be gone ([`manifest::Manifest::linked`]); every other file
/// is had, or the fill fails.
fn filled(
    lab: &Lab,
    (manifest, store): (&Manifest, &Store),
    files: &[&manifest::Entry],
    output: &Output,
) -> Result<(), Error> {
    let lacked = files.iter().filter(|entry| !store.holds(entry)).count();
    let (had, failed, started) = (AtomicUsize::new(0), AtomicUsize::new(0), Instant::now());
    let filled = store.fill_saying(files, &lab.scheduler, &|entry, why| {
        if let Some(why) = why {
            failed.fetch_add(1, Ordering::Relaxed);
            output.note(&format!(
                "not had: {}: {}",
                entry.path,
                atomos_error::said(why)
            ));
        }
        let had = had.fetch_add(1, Ordering::Relaxed) + 1;
        if had % lab.said_every.max(1) == 0 {
            let failed = failed.load(Ordering::Relaxed);
            output.note(&format!(
                "{had} of the {lacked} files the store lacked had, {failed} of them not, after {}",
                atomos_output::duration(started.elapsed())
            ));
        }
    });
    output.note(&format!(
        "{} files there already, {} fetched, after {}",
        filled.present,
        filled.fetched,
        atomos_output::duration(started.elapsed())
    ));
    let (linked, unhad): (Vec<_>, Vec<_>) = filled
        .failed
        .iter()
        .partition(|(path, _)| manifest.linked(path));
    for (path, _) in &linked {
        output.note(&format!(
            "not had, from a third party's server a link names: {path}"
        ));
    }
    match unhad.first() {
        None => Ok(()),
        Some((path, error)) => Err(Error::Unfilled {
            count: unhad.len(),
            first: format!("{path}: {}", atomos_error::said(error)),
        }),
    }
}

/// Every file `lab`'s corpus table pins, or `gate`'s alone where one is
/// named, fetched into the store at `into`.
fn filled_all(
    lab: &Lab,
    (into, gate): (&Path, Option<&str>),
    output: &Output,
) -> Result<(), Error> {
    let manifest = lab.manifest()?;
    let files: Vec<&manifest::Entry> = match gate {
        None => manifest.entries().iter().collect(),
        Some(word) => {
            let gate = Gate::named(word).ok_or_else(|| Error::Gate(word.to_owned()))?;
            manifest.used_by(gate).collect()
        }
    };
    filled(lab, (&manifest, &Store::at(into)), &files, output)
}

/// Every seed `lab`'s corpus table names fetched into the store at
/// `store` and written into the fuzz target's corpus in the `workspace`
/// ([`manifest::SEED_CORPUS`]) as the whole set: a file there whose name
/// is a seed's ([`manifest::SEED_PREFIX`]) and that the table no longer
/// makes a seed is removed, so that every seed committed is a row's file.
/// Every seed is read before anything there is touched.
fn seeds(lab: &Lab, workspace: &Path, store: &Path, output: &Output) -> Result<(), Error> {
    let manifest = lab.manifest()?;
    let files: Vec<&manifest::Entry> = manifest.used_by(Gate::Seed).collect();
    let store = Store::at(store);
    filled(lab, (&manifest, &store), &files, output)?;
    let mut read = BTreeMap::new();
    for entry in files {
        // Filled a moment ago, and held to its digest again as it is read.
        let bytes = store.read(entry).map_err(|error| Error::Unfilled {
            count: 1,
            first: format!("{}: {}", entry.path, atomos_error::said(&error)),
        })?;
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
mod tests {
    use atomos_oci::fetch::{Scheduler, Settings};
    use atomos_output::Output;
    use atomos_pdf_lab::manifest::{Digest, SEED_CORPUS};
    use atomos_pdf_lab::survey::Hosts;
    use atomos_testkit::hosted::{Fault, Hosted};

    use super::{Error, Lab, task};
    use crate::PdfLabTask;

    /// The terms of the tests' tables.
    const TERMS: &str = "open\tyes\t-\tfree to share\n";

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
            scheduler: Scheduler::new(Settings {
                attempts: 1,
                ..Settings::default()
            }),
            hosts: Hosts {
                codeload: host.url("/codeload"),
                raw: host.url("/raw"),
                hayro: host.url("/assets"),
            },
            said_every: 1,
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
    fn zip(bytes: &[u8]) -> Vec<u8> {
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
        let places = (directory.path(), directory.path());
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
        task(
            &PdfLabTask::Fill {
                into: None,
                gate: None,
            },
            &lab,
            places,
            &output,
        )
        .expect("filled");
        assert!(directory.path().join("pdf-corpus/sha256").is_dir());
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
        let places = (directory.path(), directory.path());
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
        let place = atomos_pdf_lab::store::Store::at(&directory.path().join(super::STORE))
            .place(&Digest::of(b"%PDF-small"));
        std::fs::write(&place, b"%PDF-SMALL").expect("changed in its place");
        let unread_seed = seeds_of();
        assert!(
            matches!(&unread_seed, Err(Error::Unfilled { count: 1, first }) if first.starts_with("one/a.pdf: ")),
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
        let places = (directory.path(), directory.path());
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
            &PdfLabTask::Fill {
                into: None,
                gate: None,
            },
            &lab(&host, "/one.zip", "nothing"),
            places,
            &output,
        );
        assert!(
            matches!(unread_tables, Err(Error::Manifest(_))),
            "{unread_tables:?}"
        );
        let unfilled = task(
            &PdfLabTask::Fill {
                into: None,
                gate: None,
            },
            &lab(&host, "/one.zip", &rows(&host)),
            places,
            &output,
        );
        assert!(
            matches!(&unfilled, Err(Error::Unfilled { count: 1, first }) if first.starts_with("one/a.pdf")),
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
    }

    /// Verifies: REQ-PDF-248, REQ-PDF-27. Technique: equivalence
    /// partitioning by gate (one no file uses, the parse gate, a word no
    /// gate has) and by origin (an archive, a repository, a `.link`'s gone
    /// server). Oracle: the fill's definition -- a gate's files alone are
    /// laid, how far it is said as files come and each failure as it comes,
    /// a file a `.link` names that cannot be had said and the rest had, and
    /// a gate no row can name refused, naming it.
    #[test]
    fn a_gate_s_files_are_laid_saying_how_far_and_a_gone_link_is_said() {
        let host = Hosted::start();
        host.host("/one.zip", zip(b"%PDF-small"), Fault::default());
        hayro(&host);
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let places = (directory.path(), directory.path());
        let mut lab = lab(&host, "/one.zip", "");
        // How far it is said at every third file: of the parse gate's
        // three, at the last.
        lab.said_every = 3;
        lab.sources
            .push_str("three\topen\tv3\thttps://e.org/three\tlinks test\tparse\tx\n");
        lab.corpus = format!(
            "{}three/gone.pdf\t{}\t9\t{}\t-\tparse\n",
            rows(&host),
            Digest::of(b"%PDF-gone"),
            host.url("/gone.pdf"),
        );
        let fill = |gate: &str| {
            let (output, kept) = Output::kept(false);
            let into = Some(directory.path().join(gate));
            let gate = Some(gate.to_owned());
            let done = task(&PdfLabTask::Fill { into, gate }, &lab, places, &output);
            (done, kept.status())
        };
        let (nothing, said) = fill("render");
        assert!(nothing.is_ok(), "{nothing:?}");
        assert!(said.contains("0 files there already, 0 fetched"), "{said}");
        let (laid, said) = fill("parse");
        assert!(laid.is_ok(), "{laid:?}");
        assert!(said.contains("not had: three/gone.pdf: "), "{said}");
        assert!(
            said.contains("3 of the 3 files the store lacked had, 1 of them not, after "),
            "{said}"
        );
        assert!(said.contains("0 files there already, 2 fetched"), "{said}");
        assert!(
            said.contains("not had, from a third party's server a link names: three/gone.pdf"),
            "{said}"
        );
        let (unknown, _) = fill("draw");
        assert!(
            matches!(&unknown, Err(Error::Gate(word)) if word == "draw"),
            "{unknown:?}"
        );
    }

    /// Verifies: REQ-PDF-28. Technique: equivalence partitioning.
    /// Oracle: the lab a run uses -- the tables the crate carries.
    #[test]
    fn a_run_uses_the_pinned_tables() {
        let pinned = Lab::pinned();
        assert_eq!(pinned.sources, atomos_pdf_lab::manifest::SOURCES);
        assert_eq!(pinned.said_every, super::SAID_EVERY);
        assert_eq!(pinned.hosts, Hosts::published());
    }
}
