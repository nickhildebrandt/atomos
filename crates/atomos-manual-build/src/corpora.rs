// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask setup corpora`: the pinned corpora laid before the tests
//! (decision 0442; CONTRIBUTING §5d rule 33) into the one store of them --
//! every public test collection atomos-suites' table pins, and the PDF
//! engine's corpus files the parse-level gate reads in the run's tier
//! (`--tier`, decision 0254 section 8: every file of the gate in the
//! release tier, the sample stage 2 reads in every other) -- each fetched
//! by its SHA-256 into the store, within the bound its bytes give or
//! `--within`, whichever is the shorter, where it stands said each minute
//! while it runs on. The store is one a host keeps across checkouts --
//! `corpora` in atomos's own directory of this user's cache
//! (`atomos_suites::STORE`), or where `--into` names -- so that a file once
//! had is read from it, held to its hash, and an outage of a publisher
//! reaches only a file the store lacks, said as the source's. A PDF file of
//! a server a `.link` names that could not be had is said and left out: it
//! lies on a third party's server, which may be gone, and the gate reads
//! such a source's files as they were laid. A file fetched already
//! (`--taken`) is kept in its place first. The store's place is the
//! answer, which the stage hands the tests as `ATOMOS_CORPORA`. Which
//! crates' tests read it the CI's driver asks Cargo -- those whose tests
//! take `atomos-corpora` -- and runs this task to lay it before their
//! steps (`atomos_ci::corpora`, the tests job of the affected and the
//! mechanism stages).

use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_corpora::store::{self, Pinned, SAID_EVERY, Store};
use atomos_oci::fetch::Scheduler;
use atomos_output::Output;
use atomos_pdf_lab::manifest::{self, Entry, Manifest, Reach};
use atomos_suites::Suites;

use crate::CorporaTask;

/// The longest a lay takes where the task is not told: an hour, the share
/// of a stage's preparation the corpora are given.
pub(crate) const WITHIN: Duration = Duration::from_hours(1);

/// What the task lays and through what: the table of collections, the PDF
/// engine's corpus and the scheduler every file is fetched through -- the
/// crates' own in a run, a test's own in a test.
pub(crate) struct Corpora {
    /// The collections.
    pub(crate) suites: Suites,
    /// The PDF engine's corpus.
    pub(crate) pdf: Manifest,
    /// The workspace's one fetch scheduler.
    pub(crate) scheduler: Scheduler,
}

atomos_error::error! {
    /// Why the corpora could not be laid.
    #[derive(Debug)]
    pub(crate) enum Error {
        /// The table of collections does not read.
        #[error("atomos-suites' table")]
        Table(#[from] atomos_suites::Error),
        /// The PDF engine's corpus tables do not read.
        #[error("the PDF corpus's tables")]
        Manifest(#[from] manifest::Error),
        /// The lay did not end within its bound.
        #[error("the lay")]
        Lay(#[from] store::Error),
        /// Where this user's cache is, nothing says, and no store is named.
        #[error(
            "neither XDG_CACHE_HOME nor HOME says where this user's cache is, and `--into` names no store"
        )]
        Homeless,
        /// A file fetched already could not be kept.
        #[error("the file taken")]
        Taken(#[source] store::Error),
        /// Files could not be had from their publishers: every one, each said
        /// with why.
        #[error(
            "{} of the corpora's files could not be had from their publishers -- the sources' outage, not the tree's: {}",
            .0.len(),
            .0.join("; ")
        )]
        Unlaid(Vec<String>),
    }
}

impl Corpora {
    /// The collections atomos-suites pins and the corpus atomos-pdf-lab
    /// pins, fetched from where they are published through `scheduler`,
    /// the invocation's one, which judges every host's chain by the
    /// program's revocation source.
    pub(crate) fn pinned(scheduler: Scheduler) -> Result<Self, Error> {
        Ok(Self {
            suites: Suites::pinned()?,
            pdf: Manifest::pinned()?,
            scheduler,
        })
    }

    /// The PDF corpus's files the parse-level gate reads at `reach`.
    fn gated(&self, reach: Reach) -> Vec<&Entry> {
        self.pdf.parse_gate(reach)
    }
}

/// The store a task is told of, or else the host's own beneath `cache` --
/// atomos's own directory of this user's cache, where one is known.
fn place(into: Option<&Path>, cache: Option<&Path>) -> Result<PathBuf, Error> {
    match (into, cache) {
        (Some(into), _) => Ok(into.to_owned()),
        (None, Some(cache)) => Ok(cache.join(atomos_suites::STORE)),
        (None, None) => Err(Error::Homeless),
    }
}

/// `what` done with `corpora`, its store beneath `cache` -- atomos's own
/// directory of this user's cache, where one is known -- where none is
/// named.
pub(crate) fn task(
    what: &CorporaTask,
    corpora: &Corpora,
    cache: Option<&Path>,
    output: &Output,
) -> Result<(), Error> {
    match what {
        CorporaTask::Lay {
            into,
            tier,
            within,
            taken,
        } => {
            let into = place(into.as_deref(), cache)?;
            let reach = Reach::of_tier(tier.map(|tier| std::ffi::OsStr::new(tier.word())));
            if let Some(taken) = taken {
                let name = Store::at(&into)
                    .take(taken, &pins(corpora, reach))
                    .map_err(Error::Taken)?;
                output.note(&format!("{name} taken from {}", taken.display()));
            }
            laid(
                corpora,
                &into,
                reach,
                within.map_or(WITHIN, Duration::from_secs),
                (SAID_EVERY, output),
            )
        }
    }
}

/// Every file a lay of `corpora` at `reach` lays: each collection's
/// archive, and each PDF corpus file the gate reads at that reach.
fn pins(corpora: &Corpora, reach: Reach) -> Vec<Pinned> {
    corpora
        .suites
        .all()
        .iter()
        .map(Pinned::from)
        .chain(corpora.gated(reach).into_iter().map(Entry::pinned))
        .collect()
}

/// Every file `corpora` pins at `reach` laid in the store at `into` within
/// `within`, what it lacks and that bound said first, where it stands said
/// each `every`, what was there and what was fetched said, and the store's
/// place answered. A PDF file of a server a `.link` names that could not
/// be had is said and left out; every other file is laid, or the task
/// fails.
fn laid(
    corpora: &Corpora,
    into: &Path,
    reach: Reach,
    within: Duration,
    (every, output): (Duration, &Output),
) -> Result<(), Error> {
    let pinned = pins(corpora, reach);
    let store = Store::at(into);
    let lacking = store.lacking(&pinned);
    output.note(&format!(
        "laying the corpora's {} files in {}: {} lacking, {} bytes, within {} s",
        pinned.len(),
        into.display(),
        lacking.files,
        lacking.bytes,
        lacking
            .bound(corpora.scheduler.settings())
            .min(within)
            .as_secs()
    ));
    let filled = store.lay(
        &pinned,
        &corpora.scheduler,
        (within, every),
        &mut |progress| output.note(&format!("laying the corpora: {progress}")),
    )?;
    output.note(&format!(
        "{} files there already, {} fetched",
        filled.present, filled.fetched
    ));
    let gated = corpora.gated(reach);
    let (linked, unhad): (Vec<_>, Vec<_>) = filled.failed.iter().partition(|(name, _)| {
        gated
            .iter()
            .any(|entry| &entry.path == name && corpora.pdf.linked(entry))
    });
    for (_, error) in &linked {
        output.note(&format!(
            "left out, as the server its link names did not give it: {}",
            atomos_error::said(error)
        ));
    }
    if !unhad.is_empty() {
        return Err(Error::Unlaid(
            unhad
                .iter()
                .map(|(_, error)| atomos_error::said(error))
                .collect(),
        ));
    }
    output.answer(&format!("{}\n", PathBuf::from(into).display()));
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_cryptography::tls::revocation::{Checked, Unchecked};
    use atomos_oci::fetch::{Scheduler, Settings};
    use atomos_output::Output;
    use atomos_pdf_lab::manifest::{Digest, Manifest, Reach};
    use atomos_suites::{STORE, Suites};
    use atomos_testkit::hosted::{Fault, Hosted};
    use atomos_testkit::timeout::Timeout;

    use super::{Corpora, Error, laid, task};
    use crate::CorporaTask;

    /// The tables' head, with `rows` beneath it: a table of collections.
    fn table(rows: &str) -> Suites {
        Suites::read(&format!(
            "# kind: data\n# columns:\t{}\n{rows}",
            atomos_suites::FORM.names().join("\t")
        ))
        .expect("the test's table")
    }

    /// A scheduler that asks once: a file a test hosts wrongly is wrong at
    /// every attempt.
    fn scheduler() -> Scheduler {
        Scheduler::new(
            Settings {
                attempts: 1,
                ..Settings::default()
            },
            Checked::Not(Unchecked::TestAuthority),
        )
    }

    /// A table of one collection, `bytes` at `host`'s `/one-1.tar.gz`, and
    /// no PDF corpus file.
    fn corpora(host: &Hosted, bytes: &[u8]) -> Corpora {
        Corpora {
            suites: table(&format!(
                "one\tp\tfree\tyes\t1\t{}\t{}\t{}\tlisted https://example.org/\tatomos-xml/w3c_suite\tx\n",
                host.url("/one-{version}.tar.gz"),
                atomos_hexadecimal::encode(atomos_cryptography::digest::content(bytes)),
                bytes.len()
            )),
            pdf: Manifest::read_sources(
                atomos_pdf_lab::manifest::TERMS,
                atomos_pdf_lab::manifest::SOURCES,
            )
            .expect("the lab's sources"),
            scheduler: scheduler(),
        }
    }

    /// Verifies: REQ-CI-6180. Technique: equivalence partitioning. Oracle:
    /// the task's definition -- every pinned file laid beneath this user's
    /// cache where no store is named, its place answered, a warm lay
    /// fetching nothing; a file that cannot be had fails the lay by its
    /// name, as its source's outage.
    #[test]
    fn a_lay_answers_its_store_and_a_file_not_had_fails_it() {
        let host = Hosted::start();
        host.host("/one-1.tar.gz", b"one's cases".to_vec(), Fault::default());
        let target = tempfile::tempdir().expect("a cache");
        let (output, kept) = Output::kept(false);
        let lay = CorporaTask::Lay {
            into: None,
            tier: None,
            within: Some(300),
            taken: None,
        };
        task(
            &lay,
            &corpora(&host, b"one's cases"),
            Some(target.path()),
            &output,
        )
        .expect("laid");
        assert_eq!(
            kept.answered(),
            format!("{}\n", target.path().join(STORE).display())
        );
        assert!(kept.status().contains("0 files there already, 1 fetched"));
        let (warm, warmed) = Output::kept(false);
        task(
            &lay,
            &corpora(&host, b"one's cases"),
            Some(target.path()),
            &warm,
        )
        .expect("laid warm");
        assert!(warmed.status().contains("1 files there already, 0 fetched"));
        let (failing, _) = Output::kept(false);
        let unlaid = laid(
            &corpora(&host, b"other cases"),
            &target.path().join("other"),
            Reach::Sample,
            Timeout::Answer.duration(),
            (Duration::from_mins(1), &failing),
        )
        .expect_err("the file served is not the one pinned");
        assert!(
            matches!(&unlaid, Error::Unlaid(files) if files.len() == 1 && files[0].starts_with("one: ")),
            "{unlaid:?}"
        );
        assert!(
            atomos_error::said(&unlaid).contains("the sources' outage, not the tree's"),
            "{unlaid:?}"
        );
        let (bounded, _) = Output::kept(false);
        let overran = laid(
            &corpora(&host, b"never had"),
            &target.path().join("bounded"),
            Reach::Sample,
            Duration::ZERO,
            (Duration::from_mins(1), &bounded),
        )
        .expect_err("no time at all");
        assert!(matches!(overran, Error::Lay(_)), "{overran:?}");
        // Ten bytes at five a second: two seconds, said where they stand
        // each half second.
        let slow = Hosted::start();
        slow.host(
            "/one-1.tar.gz",
            b"slow cases".to_vec(),
            Fault {
                slow: Some(5),
                ..Fault::default()
            },
        );
        let (noting, noted) = Output::kept(false);
        laid(
            &corpora(&slow, b"slow cases"),
            &target.path().join("slow"),
            Reach::Sample,
            Timeout::Answer.duration(),
            (Duration::from_millis(500), &noting),
        )
        .expect("laid in two seconds");
        assert!(
            noted
                .status()
                .contains("laying the corpora: 0 of 1 files, 0 of 10 bytes, after "),
            "{}",
            noted.status()
        );
        assert!(Corpora::pinned(scheduler()).is_ok());
    }

    /// Verifies: REQ-CI-6180. Technique: partition, fault-injection.
    /// Oracle: the task's definition -- a file fetched already is kept in
    /// its place before the lay, which then asks nobody (no host serves
    /// it); a file that is no pin's fails the task by the store's words;
    /// no store named and no cache known is refused.
    #[test]
    fn a_file_taken_is_not_fetched_and_a_homeless_lay_is_refused() {
        let nobody = Hosted::start();
        let place = tempfile::tempdir().expect("a directory");
        let fetched = place.path().join("one-1.tar.gz");
        std::fs::write(&fetched, b"one's cases").expect("written");
        let store = place.path().join("store");
        let lay = |taken: &std::path::Path| CorporaTask::Lay {
            into: Some(store.clone()),
            tier: None,
            within: Some(300),
            taken: Some(taken.to_owned()),
        };
        let (output, kept) = Output::kept(false);
        task(
            &lay(&fetched),
            &corpora(&nobody, b"one's cases"),
            None,
            &output,
        )
        .expect("laid from what was taken");
        assert!(
            kept.status().contains("one taken from "),
            "{}",
            kept.status()
        );
        assert!(kept.status().contains("1 files there already, 0 fetched"));
        assert_eq!(kept.answered(), format!("{}\n", store.display()));
        let (other, _) = Output::kept(false);
        let refused = task(
            &lay(&place.path().join("absent")),
            &corpora(&nobody, b"one's cases"),
            None,
            &other,
        )
        .expect_err("nothing to take");
        assert!(matches!(refused, Error::Taken(_)), "{refused:?}");
        let homeless = CorporaTask::Lay {
            into: None,
            tier: None,
            within: None,
            taken: None,
        };
        let (none, _) = Output::kept(false);
        let refused =
            task(&homeless, &corpora(&nobody, b"one's cases"), None, &none).expect_err("no store");
        assert!(matches!(refused, Error::Homeless), "{refused:?}");
    }

    /// Verifies: REQ-PDF-247, REQ-PDF-27. Technique: scenario. Oracle: the
    /// lay's definition -- the PDF parse gate's files of the run's tier
    /// laid in the one store beside the collections, one of a server a
    /// link names that is gone said and left out; one of a source's own
    /// host that cannot be had fails the task, and a lay within no time at
    /// all ends at once, where it stood said.
    #[test]
    fn a_lay_lays_the_pdf_gate_s_files_and_leaves_out_only_a_gone_link_s() {
        let host = Hosted::start();
        host.host(
            "/one.zip",
            crate::pdf_lab::tests::zip(b"%PDF-small"),
            Fault::default(),
        );
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let (output, kept) = Output::kept(false);
        let store = directory.path().join("store");
        let corpora = |corpus: String| Corpora {
            suites: table(""),
            pdf: Manifest::read(
                "open\tyes\t-\tfree to share\n",
                &format!(
                    "gone\topen\tv1\thttps://e.org/gone\tlinks .\tparse\tx\n\
                     one\topen\tv1\thttps://e.org/one\tarchive {}\tparse\tx\n",
                    host.url("/one.zip")
                ),
                &corpus,
            )
            .expect("the test's corpus"),
            scheduler: scheduler(),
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
            &corpora(format!("{gone}{one}")),
            &store,
            Reach::Whole,
            Timeout::Answer.duration(),
            (Duration::from_mins(1), &output),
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
        let held = |bytes: &[u8]| {
            std::fs::metadata(atomos_corpora::store::Store::at(&store).place(&Digest::of(bytes).0))
                .is_ok()
        };
        assert!(held(b"%PDF-small"));
        assert!(!held(b"%PDF-gone"));
        // Laid in the run's tier, by the task: what is laid stays laid,
        // nothing of it fetched again.
        let lay = |within| CorporaTask::Lay {
            into: Some(store.clone()),
            tier: Some(atomos_task_grammar::model::Tier::Release),
            within,
            taken: None,
        };
        task(&lay(None), &corpora(format!("{gone}{one}")), None, &output)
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
            &lay(Some(0)),
            &corpora(format!("{gone}{one}{lost}")),
            None,
            &output,
        );
        assert!(
            matches!(
                &cut,
                Err(Error::Lay(atomos_corpora::store::Error::Overran(stood))) if stood.bound == Duration::ZERO
            ),
            "{cut:?}"
        );
        let unfilled = laid(
            &corpora(format!("{gone}{one}{lost}")),
            &store,
            Reach::Whole,
            Timeout::Answer.duration(),
            (Duration::from_mins(1), &output),
        );
        assert!(
            matches!(&unfilled, Err(Error::Unlaid(files)) if files.len() == 1 && files[0].starts_with("one/c.pdf: ")),
            "{unfilled:?}"
        );
    }

    /// Verifies: REQ-PDF-247. Technique: error guessing. Oracle: the lay's
    /// definition -- every file of a source's own host that cannot be had
    /// is named with why, not the first alone, in the order the store
    /// fills.
    #[test]
    fn a_lay_names_every_file_it_could_not_have() {
        let host = Hosted::start();
        host.host(
            "/one.zip",
            crate::pdf_lab::tests::zip(b"%PDF-small"),
            Fault::default(),
        );
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let output = Output::new(false);
        let row = |path: &str, bytes: &[u8], member: &str| {
            format!(
                "{path}\t{}\t{}\t{}\t{member}\tparse\n",
                Digest::of(bytes),
                bytes.len(),
                host.url("/one.zip")
            )
        };
        let corpora = Corpora {
            suites: table(""),
            pdf: Manifest::read(
                "open\tyes\t-\tfree to share\n",
                &format!(
                    "one\topen\tv1\thttps://e.org/one\tarchive {}\tparse\tx\n",
                    host.url("/one.zip")
                ),
                &format!(
                    "{}{}{}",
                    row("one/a.pdf", b"%PDF-small", "a.pdf"),
                    row("one/c.pdf", b"%PDF-lost", "c.pdf"),
                    row("one/d.pdf", b"%PDF-lost-too", "d.pdf")
                ),
            )
            .expect("the test's corpus"),
            scheduler: scheduler(),
        };
        let unfilled = laid(
            &corpora,
            &directory.path().join("store"),
            Reach::Whole,
            Timeout::Answer.duration(),
            (Duration::from_mins(1), &output),
        );
        assert!(
            matches!(
                &unfilled,
                Err(Error::Unlaid(files)) if files.len() == 2
                    && files[0].starts_with("one/c.pdf: ")
                    && files[1].starts_with("one/d.pdf: ")
            ),
            "{unfilled:?}"
        );
        let said = unfilled.map_err(|error| atomos_error::said(&error)).err();
        assert!(
            said.as_deref().is_some_and(|said| said.starts_with(
                "2 of the corpora's files could not be had from their publishers -- the sources' outage, not the tree's: one/c.pdf: "
            ) && said.contains("; one/d.pdf: ")),
            "{said:?}"
        );
    }
}
