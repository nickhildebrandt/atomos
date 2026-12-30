// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask corpus update`, `setup corpus`, `build corpus` and `build
//! seeds`: the PDF engine's corpus (decision 0254 section 8, roadmap
//! M22.193). `corpus update` writes the corpus table from the sources
//! table, every source listed at its pinned version and every file fetched
//! for its digest; `setup corpus` lays the files the parse-level gate reads
//! in the run's tier into the store before the gate runs, which reads them
//! offline; `build corpus` fetches every file the table pins into the
//! store, each kept only where it is that file; `build seeds` writes the
//! files the table makes seeds into the corpus of the fuzz target that
//! reads a whole file. The three keep the files in one store,
//! `target/pdf-corpus` where they are not told otherwise.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_oci::fetch::Scheduler;
use atomos_output::Output;
use atomos_pdf_lab::manifest::{self, Gate, Manifest, Reach};
use atomos_pdf_lab::store::{self, Store};
use atomos_pdf_lab::survey::{self, Hosts};

use crate::PdfLabTask;

/// The corpus table, beneath the workspace.
pub(crate) const CORPUS: &str = "crates/atomos-pdf-lab/data/corpus.tsv";

/// Where `lay`, `fill` and `seeds` keep the files beneath the target
/// directory where they are not told otherwise: the one store, which the
/// parse gate reads where `lay` says it is.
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
    /// The lay did not end within its bound.
    #[error("the parse gate's files were not laid")]
    Lay(#[source] store::Error),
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
        PdfLabTask::Lay { into, tier, within } => laid(
            lab,
            &into.clone().unwrap_or_else(|| target.join(STORE)),
            Reach::of_tier(tier.map(|tier| std::ffi::OsStr::new(tier.word()))),
            (
                within.map_or(Duration::MAX, Duration::from_secs),
                store::SAID_EVERY,
            ),
            output,
        ),
        PdfLabTask::Fill { into } => filled_all(
            lab,
            &into.clone().unwrap_or_else(|| target.join(STORE)),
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

/// The files the parse-level gate reads at `reach` laid into the store at
/// `into` ([`Store::lay`]) within the bound of the bytes it fetches or
/// `most`, whichever is the shorter: what it lacks and that bound said
/// first, where it stands said each `every` it runs on -- each minute, by
/// the task ([`store::SAID_EVERY`]) -- and once it is laid the store's
/// place answered on standard output, which the gate is named in
/// [`store::VARIABLE`]. A file of a source a `.link` names that could not
/// be had is said and left out: it lies on a third party's server, which
/// may be gone, and the gate reads such a source's files as they were
/// laid. Every other file is laid, or the task fails.
fn laid(
    lab: &Lab,
    into: &Path,
    reach: Reach,
    (most, every): (Duration, Duration),
    output: &Output,
) -> Result<(), Error> {
    let manifest = lab.manifest()?;
    let files = manifest.parse_gate(reach);
    let store = Store::at(into);
    let lacking = store.lacking(&files);
    output.note(&format!(
        "laying the parse gate's {} files in {}: {} lacking, {} bytes, within {} s",
        files.len(),
        into.display(),
        lacking.files,
        lacking.bytes,
        lacking.bound(lab.scheduler.settings()).min(most).as_secs()
    ));
    let filled = store
        .lay(&files, &lab.scheduler, (most, every), &mut |progress| {
            output.note(&format!("laying the parse gate's files: {progress}"));
        })
        .map_err(Error::Lay)?;
    let (linked, unhad): (Vec<_>, Vec<_>) = filled.failed.iter().partition(|(path, _)| {
        files
            .iter()
            .any(|entry| &entry.path == path && manifest.linked(entry))
    });
    for (path, error) in &linked {
        output.note(&format!(
            "left out, as the server its link names did not give it: {path}: {}",
            atomos_error::said(error)
        ));
    }
    if let Some((path, error)) = unhad.first() {
        return Err(Error::Unfilled {
            count: unhad.len(),
            first: format!("{path}: {}", atomos_error::said(error)),
        });
    }
    output.note(&format!(
        "{} files there already, {} fetched",
        filled.present, filled.fetched
    ));
    output.answer(&format!("{}\n", into.display()));
    Ok(())
}

/// `files` fetched into `store` through `lab`'s scheduler, what was there
/// and what was fetched said.
fn filled(
    lab: &Lab,
    store: &Store,
    files: &[&manifest::Entry],
    output: &Output,
) -> Result<(), Error> {
    let filled = store.fill(files, &lab.scheduler, &|_| ());
    output.note(&format!(
        "{} files there already, {} fetched",
        filled.present, filled.fetched
    ));
    match filled.failed.first() {
        None => Ok(()),
        Some((path, error)) => Err(Error::Unfilled {
            count: filled.failed.len(),
            first: format!("{path}: {}", atomos_error::said(error)),
        }),
    }
}

/// Every file `lab`'s corpus table pins fetched into the store at `into`.
fn filled_all(lab: &Lab, into: &Path, output: &Output) -> Result<(), Error> {
    let manifest = lab.manifest()?;
    let files: Vec<&manifest::Entry> = manifest.entries().iter().collect();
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
    let files: Vec<&manifest::Entry> = manifest.used_by(Gate::Seed).collect();
    let store = Store::at(store);
    filled(lab, &store, &files, output)?;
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
    use std::time::Duration;

    use atomos_oci::fetch::{Scheduler, Settings};
    use atomos_output::Output;
    use atomos_pdf_lab::manifest::{Digest, Reach, SEED_CORPUS};
    use atomos_pdf_lab::store::{SAID_EVERY, Store};
    use atomos_pdf_lab::survey::Hosts;
    use atomos_testkit::hosted::{Fault, Hosted};

    use super::{Error, Lab, laid, task};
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

    /// Verifies: REQ-PDF-247, REQ-PDF-27. Technique: scenario.
    /// Oracle: the lay's definition -- the parse gate's files laid in the
    /// store, one of a server a link names that is gone said and left
    /// out; one of a source's own host that cannot be had fails the task,
    /// and so do tables that do not read.
    #[test]
    fn a_lay_lays_the_gate_s_files_and_leaves_out_only_a_gone_link_s() {
        let host = Hosted::start();
        host.host("/one.zip", zip(b"%PDF-small"), Fault::default());
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let (output, kept) = Output::kept(false);
        let store = directory.path().join("store");
        let lab = |corpus: String| Lab {
            terms: TERMS.to_owned(),
            sources: format!(
                "gone\topen\tv1\thttps://e.org/gone\tlinks .\tparse\tx\n\
                 one\topen\tv1\thttps://e.org/one\tarchive {}\tparse\tx\n",
                host.url("/one.zip")
            ),
            corpus,
            scheduler: Scheduler::new(Settings {
                attempts: 1,
                ..Settings::default()
            }),
            hosts: Hosts::published(),
        };
        let row = |path: &str, bytes: &[u8], origin: &str, member: &str| {
            format!(
                "{path}\t{}\t{}\t{origin}\t{member}\tparse\n",
                Digest::of(bytes),
                bytes.len()
            )
        };
        let gone = row("gone/g.pdf", b"%PDF-gone", &host.url("/gone.pdf"), "-");
        let one = row("one/a.pdf", b"%PDF-small", &host.url("/one.zip"), "a.pdf");
        laid(
            &lab(format!("{gone}{one}")),
            &store,
            Reach::Whole,
            (Duration::MAX, SAID_EVERY),
            &output,
        )
        .expect("laid");
        // The store's place alone answered, for the gate to be named it;
        // the file of the gone server said, and left out.
        assert_eq!(kept.answered(), format!("{}\n", store.display()));
        assert!(
            kept.status()
                .contains("left out, as the server its link names did not give it: gone/g.pdf: "),
            "{}",
            kept.status()
        );
        let held =
            |bytes: &[u8]| std::fs::metadata(Store::at(&store).place(&Digest::of(bytes))).is_ok();
        assert!(held(b"%PDF-small"));
        assert!(!held(b"%PDF-gone"));
        // Laid in the run's tier, by the task: what is laid stays laid,
        // nothing of it fetched again.
        task(
            &PdfLabTask::Lay {
                into: Some(store.clone()),
                tier: Some(atomos_ci::model::Tier::Release),
                within: None,
            },
            &lab(format!("{gone}{one}")),
            (directory.path(), directory.path()),
            &output,
        )
        .expect("laid in the run's tier");
        assert!(
            kept.status().contains("1 files there already, 0 fetched"),
            "{}",
            kept.status()
        );
        let lost = row("one/c.pdf", b"%PDF-lost", &host.url("/one.zip"), "c.pdf");
        // Within no time at all, as its job may bound it: it ends at once,
        // where it stood said.
        let cut = task(
            &PdfLabTask::Lay {
                into: Some(store.clone()),
                tier: Some(atomos_ci::model::Tier::Release),
                within: Some(0),
            },
            &lab(format!("{gone}{one}{lost}")),
            (directory.path(), directory.path()),
            &output,
        );
        assert!(
            matches!(
                &cut,
                Err(Error::Lay(atomos_pdf_lab::store::Error::Overran(stood))) if stood.bound == Duration::ZERO
            ),
            "{cut:?}"
        );
        let unfilled = laid(
            &lab(format!("{gone}{one}{lost}")),
            &store,
            Reach::Whole,
            (Duration::MAX, SAID_EVERY),
            &output,
        );
        assert!(
            matches!(&unfilled, Err(Error::Unfilled { count: 1, first }) if first.starts_with("one/c.pdf: ")),
            "{unfilled:?}"
        );
        let unread = laid(
            &lab("nothing".to_owned()),
            &store,
            Reach::Whole,
            (Duration::MAX, SAID_EVERY),
            &output,
        );
        assert!(matches!(unread, Err(Error::Manifest(_))), "{unread:?}");
    }

    /// Verifies: REQ-PDF-247. Technique: fault injection. Oracle: the
    /// task's definition -- a lay slower than its period says where it
    /// stands while it runs, before the file it waits for is whole.
    #[test]
    fn a_slow_lay_says_where_it_stands_while_it_runs() {
        let host = Hosted::start();
        let bytes = vec![b'%'; 64];
        // Two seconds a file: past the period below, within the bound.
        host.host(
            "/slow.pdf",
            bytes.clone(),
            Fault {
                slow: Some(32),
                ..Fault::default()
            },
        );
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let (output, kept) = Output::kept(false);
        let lab = Lab {
            terms: TERMS.to_owned(),
            sources: "slow\topen\tv1\thttps://e.org/slow\tlinks .\tparse\tx\n".to_owned(),
            corpus: format!(
                "slow/s.pdf\t{}\t64\t{}\t-\tparse\n",
                Digest::of(&bytes),
                host.url("/slow.pdf")
            ),
            scheduler: Scheduler::new(Settings {
                attempts: 1,
                ..Settings::default()
            }),
            hosts: Hosts::published(),
        };
        let store = directory.path().join("store");
        laid(
            &lab,
            &store,
            Reach::Whole,
            (Duration::MAX, Duration::from_millis(400)),
            &output,
        )
        .expect("laid");
        assert!(
            kept.status()
                .contains("laying the parse gate's files: 0 of 1 files, 0 of 64 bytes, after "),
            "{}",
            kept.status()
        );
        assert!(kept.status().contains("0 files there already, 1 fetched"));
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
        task(&PdfLabTask::Fill { into: None }, &lab, places, &output).expect("filled");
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

    /// Verifies: REQ-PDF-28. Technique: equivalence partitioning.
    /// Oracle: the lab a run uses -- the tables the crate carries.
    #[test]
    fn a_run_uses_the_pinned_tables() {
        let pinned = Lab::pinned();
        assert_eq!(pinned.sources, atomos_pdf_lab::manifest::SOURCES);
        assert_eq!(pinned.hosts, Hosts::published());
    }
}
