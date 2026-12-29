// SPDX-License-Identifier: Apache-2.0

//! `cargo xtask corpora lay`: the pinned corpora laid before the tests
//! (decision 0442; CONTRIBUTING §5d rule 33) -- every public test
//! collection atomos-suites' table pins, fetched by its SHA-256 into the
//! store, within the bound its bytes give or `--within`, whichever is the
//! shorter, where it stands said each minute while it runs on. The store
//! is one a host keeps across checkouts -- `corpora` in atomos's own
//! directory of this user's cache, or where `--into` names -- so that a
//! file once had is read from it, held to its hash, and an outage of a
//! publisher reaches only a file the store lacks, said as the source's. A
//! file fetched already (`--taken`) is kept in its place first. The
//! store's place is the answer, which the stage hands the tests as
//! `ATOMOS_CORPORA`. Which crates' tests read it the CI's driver says
//! (`cargo xtask corpora readers`), from the same table, with no build of
//! the product.

use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_corpora::store::{self, Pinned, SAID_EVERY, Store};
use atomos_oci::fetch::Scheduler;
use atomos_output::Output;
use atomos_suites::Suites;

use crate::CorporaTask;

/// Where the store is laid beneath atomos's own directory of this user's
/// cache where the task is not told otherwise.
pub(crate) const STORE: &str = "corpora";

/// The longest a lay takes where the task is not told: an hour, the share
/// of a stage's preparation the corpora are given.
pub(crate) const WITHIN: Duration = Duration::from_hours(1);

/// What the task lays and through what: the table of collections and the
/// scheduler every file is fetched through -- the crate's own in a run, a
/// test's own in a test.
pub(crate) struct Corpora {
    /// The collections.
    pub(crate) suites: Suites,
    /// The workspace's one fetch scheduler.
    pub(crate) scheduler: Scheduler,
}

/// Why the corpora could not be laid.
#[derive(Debug, thiserror::Error)]
pub(crate) enum Error {
    /// The table of collections does not read.
    #[error("atomos-suites' table")]
    Table(#[from] atomos_suites::Error),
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
    /// Files could not be had from their publishers.
    #[error(
        "{count} of the corpora's files could not be had from their publishers -- the sources' outage, not the tree's -- the first {first}"
    )]
    Unlaid {
        /// How many.
        count: usize,
        /// The first, said with why.
        first: String,
    },
}

impl Corpora {
    /// The collections atomos-suites pins, fetched from where they are
    /// published.
    pub(crate) fn pinned() -> Result<Self, Error> {
        Ok(Self {
            suites: Suites::pinned()?,
            scheduler: Scheduler::default(),
        })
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
            within,
            taken,
        } => {
            let into = match (into, cache) {
                (Some(into), _) => into.clone(),
                (None, Some(cache)) => cache.join(STORE),
                (None, None) => return Err(Error::Homeless),
            };
            if let Some(taken) = taken {
                let pinned: Vec<Pinned> = corpora.suites.all().iter().map(Pinned::from).collect();
                let name = Store::at(&into)
                    .take(taken, &pinned)
                    .map_err(Error::Taken)?;
                output.note(&format!("{name} taken from {}", taken.display()));
            }
            laid(
                corpora,
                &into,
                within.map_or(WITHIN, Duration::from_secs),
                (SAID_EVERY, output),
            )
        }
    }
}

/// Every file `corpora` pins laid in the store at `into` within `within`,
/// where it stands said each `every`, what was there and what was fetched
/// said, and the store's place answered.
fn laid(
    corpora: &Corpora,
    into: &Path,
    within: Duration,
    (every, output): (Duration, &Output),
) -> Result<(), Error> {
    let pinned: Vec<Pinned> = corpora.suites.all().iter().map(Pinned::from).collect();
    let filled = Store::at(into).lay(
        &pinned,
        &corpora.scheduler,
        (within, every),
        &mut |progress| output.note(&format!("laying the corpora: {progress}")),
    )?;
    output.note(&format!(
        "{} files there already, {} fetched",
        filled.present, filled.fetched
    ));
    if let Some(first) = filled.failed.first() {
        return Err(Error::Unlaid {
            count: filled.failed.len(),
            first: atomos_error::said(first),
        });
    }
    output.answer(&format!("{}\n", PathBuf::from(into).display()));
    Ok(())
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use atomos_oci::fetch::{Scheduler, Settings};
    use atomos_output::Output;
    use atomos_suites::Suites;
    use atomos_testkit::hosted::{Fault, Hosted};
    use atomos_testkit::timeout::Timeout;

    use super::{Corpora, Error, STORE, laid, task};
    use crate::CorporaTask;

    /// A table of one collection, `bytes` at `host`'s `/one-1.tar.gz`.
    fn corpora(host: &Hosted, bytes: &[u8]) -> Corpora {
        let table = format!(
            "# kind: data\n# columns:\t{}\none\tp\tfree\tyes\t1\t{}\t{}\t{}\tlisted https://example.org/\tatomos-xml/w3c_suite\tx\n",
            atomos_suites::FORM.names().join("\t"),
            host.url("/one-{version}.tar.gz"),
            hex::encode(atomos_cryptography::digest::content(bytes)),
            bytes.len()
        );
        Corpora {
            suites: Suites::read(&table).expect("the test's table"),
            scheduler: Scheduler::new(Settings {
                attempts: 1,
                ..Settings::default()
            }),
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
            Timeout::Answer.duration(),
            (Duration::from_mins(1), &failing),
        )
        .expect_err("the file served is not the one pinned");
        assert!(
            matches!(&unlaid, Error::Unlaid { count: 1, first } if first.starts_with("one: ")),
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
        assert!(Corpora::pinned().is_ok());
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
            within: None,
            taken: None,
        };
        let (none, _) = Output::kept(false);
        let refused =
            task(&homeless, &corpora(&nobody, b"one's cases"), None, &none).expect_err("no store");
        assert!(matches!(refused, Error::Homeless), "{refused:?}");
    }
}
