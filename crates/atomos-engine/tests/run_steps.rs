// SPDX-License-Identifier: Apache-2.0

//! The steps of a run of tests, shared or compared (D-20261229-1656), and
//! the index tables and compressed blocks with them (D-20261230-1927-17): a
//! test's cache that links the run's directory as [`STEPS_SHARED`] is
//! served what another test of the run kept under the same key, and keeps
//! there; one that links it as [`STEPS_COMPARED`] serves nothing of the
//! run's and holds each result it keeps to the first the run kept under
//! its key. A cache that links neither is its own, as every build's.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};

use atomos_archive_encoder::{Encoder, Encoding};
use atomos_archive_methods::Xz;
use atomos_engine::index::{self, Index};
use atomos_engine::plan::{self, Plan};
use atomos_engine::run::{self, Report};
use atomos_engine::store::{
    ALIKE, BLOCK, BLOCK_AWAITED, BLOCK_NAME, BLOCK_NOT_HELD, Cache, DIFFERENCES, FIRSTS, RAN,
    RECORDS_COMPARED, Remembered, SERVED, STEPS_COMPARED, STEPS_NOTED_AS, STEPS_SHARED, TABLE,
    TALLY,
};
use atomos_image::squashfs::{Compressor, Uncompressed};
use atomos_journal::message::build::{
    RECORD_AWAITED, RECORD_NOT_HELD, STEP_AWAITED, STEP_NOT_HELD,
};
use atomos_modulekit::build::Build;
use atomos_modulekit::limit::Limit;
use atomos_modulekit::module::{Error, Legacy, Module, ModuleId};
use atomos_modulekit::registry::{Derived, Registry};
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::sources::Sources;
use atomos_modulekit::step::Step;

use common::modules::Writes;

/// The directory of a test of its own, and a run's directory in it.
struct Run {
    directory: tempfile::TempDir,
}

impl Run {
    fn new(name: &str) -> Self {
        Self {
            directory: common::directory(name),
        }
    }

    /// The run's directory, where its steps are shared or compared.
    fn steps(&self) -> PathBuf {
        self.directory.path().join("run")
    }

    /// The cache of the test `test` of the run, linking the run's steps as
    /// `link` says -- [`STEPS_SHARED`], [`STEPS_COMPARED`] -- or none, and
    /// naming the test for the run's notes.
    fn cache(&self, test: &str, link: Option<&str>) -> Cache {
        let root = self.directory.path().join(test);
        std::fs::create_dir_all(&root).expect("a cache's directory");
        if let Some(link) = link {
            std::fs::create_dir_all(self.steps()).expect("the run's directory");
            std::os::unix::fs::symlink(self.steps(), root.join(link)).expect("linked");
            std::fs::write(root.join(STEPS_NOTED_AS), test).expect("named");
        }
        Cache::at(&root).expect("a cache")
    }

    /// The names in the run's folder `folder`.
    fn noted(&self, folder: &str) -> Vec<String> {
        // A folder no note was written to is not there.
        let mut names: Vec<String> = std::fs::read_dir(self.steps().join(folder)).map_or_else(
            |_| Vec::new(),
            |entries| {
                entries
                    .map(|entry| {
                        entry
                            .expect("an entry")
                            .file_name()
                            .to_string_lossy()
                            .into_owned()
                    })
                    .collect()
            },
        );
        names.sort();
        names
    }

    /// What the run's notes in `folder` say: each note's text, by the
    /// step's address it names.
    fn notes(&self, folder: &str) -> BTreeMap<String, Vec<String>> {
        let mut notes: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for name in self.noted(folder) {
            let address = name.split('.').next().unwrap_or_default().to_owned();
            let text =
                std::fs::read_to_string(self.steps().join(folder).join(&name)).expect("a note");
            notes.entry(address).or_default().push(text);
        }
        notes
    }
}

/// A plan of the modules `ids`, each writing a file of its own, in a
/// registry of them alone; the steps of those of `installing` install
/// packages, so that once one has run every later step of its build runs.
fn writers_planned(ids: &[&'static str], installing: &[&str]) -> (Registry, Plan) {
    let registry = Registry::new(
        ids.iter()
            .map(|&id| Box::new(Writes { id, after: &[] }) as Box<dyn Module>)
            .collect(),
        |module| Derived::new([1; 32], installing.contains(&module.word())),
    )
    .expect("registers");
    let plan =
        plan::derive(&common::config(""), &registry, &plan::Auxiliary::new()).expect("a plan");
    (registry, plan)
}

/// `plan` built into `cache`: its report, and the image.
fn built_into(registry: &Registry, plan: &Plan, cache: &Cache) -> (Report, Rootfs) {
    let mut image = Rootfs::new();
    let report = run::run(
        plan,
        registry,
        &mut image,
        &Sources::new("/nonexistent"),
        &atomos_modulekit::sandbox::Refusing,
        cache,
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    (report, image)
}

/// Whether each step of `report` came from the cache.
fn each_from_the_cache(report: &Report) -> Vec<bool> {
    report
        .outcomes
        .iter()
        .map(atomos_engine::miss::Outcome::from_the_cache)
        .collect()
}

/// The entries of the step store of the cache of `test` in `run`: none
/// where it keeps its steps' results elsewhere.
fn kept_by(run: &Run, test: &str) -> usize {
    fn files(directory: &Path) -> usize {
        std::fs::read_dir(directory).map_or(0, |entries| {
            entries
                .flatten()
                .filter(|entry| entry.file_name() != "staging")
                .map(|entry| {
                    let path = entry.path();
                    if path.is_dir() { files(&path) } else { 1 }
                })
                .sum()
        })
    }
    files(&run.directory.path().join(test).join("steps"))
}

/// Verifies: REQ-TEST-225. Technique: scenario -- the run's notes that a
/// step ran and was served cannot be written, a file standing where each
/// folder is; then a cache that holds a step of its own links the run.
/// Oracle: docs/build/cache.md: a note that cannot be written is among the
/// build's warnings, never fatal, as every write to a cache; a step a
/// test's own store serves is no step the run served it.
#[test]
fn a_note_the_run_cannot_take_is_said_and_a_test_s_own_step_is_not_the_run_s() {
    let (registry, plan) = writers_planned(&["alpha"], &[]);
    let run = Run::new("unnoted-run");
    std::fs::create_dir_all(run.steps()).expect("the run's directory");
    for folder in [RAN, SERVED] {
        std::fs::write(run.steps().join(folder), "").expect("a file in the way");
    }
    let unstored = |report: &Report| -> Vec<String> {
        report
            .unstored
            .iter()
            .map(|unstored| unstored.summary.clone())
            .collect()
    };
    let (first, _) = built_into(&registry, &plan, &run.cache("first", Some(STEPS_SHARED)));
    assert_eq!(each_from_the_cache(&first), [false], "it ran");
    assert_eq!(
        unstored(&first).len(),
        1,
        "its note said: {:?}",
        first.unstored
    );
    let (second, _) = built_into(&registry, &plan, &run.cache("second", Some(STEPS_SHARED)));
    assert_eq!(each_from_the_cache(&second), [true], "served all the same");
    assert_eq!(unstored(&second), unstored(&first), "its note said too");
    for folder in [RAN, SERVED] {
        std::fs::remove_file(run.steps().join(folder)).expect("out of the way");
    }

    // A test whose own store holds the step, then linked to the run: what
    // its own store serves is not noted as served by the run.
    let own = run.directory.path().join("own");
    std::fs::create_dir_all(&own).expect("a cache's directory");
    let (alone, _) = built_into(&registry, &plan, &Cache::at(&own).expect("a cache"));
    assert_eq!(each_from_the_cache(&alone), [false]);
    std::os::unix::fs::symlink(run.steps(), own.join(STEPS_SHARED)).expect("linked");
    let (linked, _) = built_into(&registry, &plan, &Cache::at(&own).expect("a cache"));
    assert_eq!(
        (each_from_the_cache(&linked), linked.unstored.len()),
        (vec![true], 0)
    );
    assert!(run.noted(SERVED).is_empty(), "{:?}", run.noted(SERVED));
}

/// Verifies: REQ-TEST-225. Technique: scenario -- one test of a run builds,
/// a second builds the same plan, a third of another run builds it, a
/// fourth names no run. Oracle: D-20261229-1656: within a run a step with
/// the same key runs once and is served to every other test; a new run
/// starts empty; no link, no share.
#[test]
fn a_step_one_test_of_the_run_ran_is_served_to_the_next_and_a_new_run_starts_empty() {
    let (registry, plan) = writers_planned(&["alpha", "beta"], &[]);
    let run = Run::new("shared-run");
    let (first, image) = built_into(&registry, &plan, &run.cache("first", Some(STEPS_SHARED)));
    assert_eq!(
        each_from_the_cache(&first),
        [false, false],
        "each step ran once"
    );
    assert_eq!(image.read("/etc/alpha"), Some(&b"alpha"[..]));
    let (second, served) = built_into(&registry, &plan, &run.cache("second", Some(STEPS_SHARED)));
    assert_eq!(
        each_from_the_cache(&second),
        [true, true],
        "served from the run's share"
    );
    assert_eq!(served.entries(), image.entries(), "the same image");
    // Kept in the share alone: the tests' own stores keep no step's result.
    assert_eq!((kept_by(&run, "first"), kept_by(&run, "second")), (0, 0));
    let ran = run.notes(RAN);
    assert_eq!(ran.len(), 2, "two distinct steps: {ran:?}");
    assert!(ran.values().all(|by| by == &["first"]), "{ran:?}");
    let served = run.notes(SERVED);
    assert_eq!(
        served.keys().collect::<Vec<_>>(),
        ran.keys().collect::<Vec<_>>()
    );
    assert!(served.values().all(|by| by == &["second"]), "{served:?}");

    // Another run: a directory of its own, empty, so its steps run.
    let next = Run::new("the-next-run");
    let (again, _) = built_into(&registry, &plan, &next.cache("first", Some(STEPS_SHARED)));
    assert_eq!(
        each_from_the_cache(&again),
        [false, false],
        "a new run starts empty"
    );
    // A cache that names no run keeps and serves its own, as a person's.
    let alone = run.cache("alone", None);
    let (own, _) = built_into(&registry, &plan, &alone);
    assert_eq!(
        each_from_the_cache(&own),
        [false, false],
        "no link, no share"
    );
    assert_eq!(kept_by(&run, "alone"), 2, "kept in its own store");
    let (own_again, _) = built_into(&registry, &plan, &alone);
    assert_eq!(each_from_the_cache(&own_again), [true, true]);
    assert_eq!(run.notes(RAN).len(), 2, "nothing of it noted in the run");
}

/// Verifies: REQ-TEST-225. Technique: partition of the step store's
/// records -- the answers kept under an outside's name: the archive's last
/// answer, a registry's token source; and an index's table, kept by what
/// it holds. Oracle: D-20261229-1656 as D-20261230-1927-17 extends it: a
/// step's results and the records kept by their content are shared, the
/// answers never.
#[test]
fn the_answers_about_an_outside_stay_each_test_s_own() {
    let run = Run::new("answers");
    let first = run.cache("first", Some(STEPS_SHARED));
    let answer = Remembered {
        state: [3; 32],
        releases: Vec::new(),
        since: std::time::UNIX_EPOCH,
        indexes: Vec::new(),
    };
    first.remember("the archive", &answer).expect("kept");
    first
        .remember_token_source("registry.example", "atomos", "https://auth.example/token")
        .expect("kept");
    first
        .keep_index_table(&"e".repeat(64), b"a table")
        .expect("kept");
    assert_eq!(first.remembered("the archive"), Some(answer.clone()));
    let second = run.cache("second", Some(STEPS_SHARED));
    assert_eq!(
        second.remembered("the archive"),
        None,
        "its own answers alone"
    );
    assert_eq!(second.token_source("registry.example", "atomos"), None);
    assert_eq!(
        second.index_table(&"e".repeat(64)),
        Some(b"a table".to_vec()),
        "a table, kept by its index's SHA-256, served"
    );
    assert_eq!(
        kept_by(&run, "first"),
        2,
        "the answers kept in the test's own store, the table in the run's"
    );
    assert_eq!(run.noted(RAN), Vec::<String>::new());
}

/// Verifies: REQ-TEST-225. Technique: decision table of a cache's links.
/// Oracle: D-20261229-1656: a run shares or compares.
#[test]
fn a_cache_that_names_a_share_and_a_comparison_is_refused_saying_why() {
    let run = Run::new("both");
    let root = run.directory.path().join("both");
    std::fs::create_dir_all(run.steps()).expect("the run's directory");
    std::fs::create_dir_all(&root).expect("a cache's directory");
    for link in [STEPS_SHARED, STEPS_COMPARED] {
        std::os::unix::fs::symlink(run.steps(), root.join(link)).expect("linked");
    }
    let refused = Cache::at(&root).expect_err("refused");
    let said = atomos_error::said(&refused);
    assert!(said.contains("names both a run's share of steps"), "{said}");
    assert!(said.contains("D-20261229-1656"), "{said}");
}

/// A module whose one step writes the time it ran, and how many times it
/// ran in this process, into `/etc/clock`: a step whose result is not
/// repeatable, as the comparison is to find.
struct Clocked;

impl Module for Clocked {
    fn id(&self) -> ModuleId {
        ModuleId::new("clocked")
    }

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

impl Legacy for Clocked {
    fn steps(
        &self,
        _: &atomos_config::schema::Config,
        _: &atomos_modulekit::material::Generated,
    ) -> Result<Vec<Step>, Error> {
        Ok(vec![
            Step::new(
                ModuleId::new("clocked"),
                "write the time",
                Limit::minutes(1),
            )
            .reads_nothing()
            .writes(atomos_modulekit::effects::Place::path("/etc/clock")),
        ])
    }

    fn run(&self, _: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        static RUNS: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        // Ordering: Relaxed -- a count apart from every earlier run's is all it
        // gives; it publishes no data.
        let runs = RUNS.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |since| since.as_nanos());
        build
            .image
            .write("/etc/clock", format!("{now} {runs}").as_bytes(), 0o644)
            .map_err(|source| Error::tree(ModuleId::new("clocked"), "writing", source))
    }
}

/// Verifies: REQ-TEST-225. Technique: the guard's breaker -- a step that
/// writes the time into its layer, built by two tests of a run that
/// compares and by two of a run that shares; and a step that writes the
/// same bytes each time, compared. Oracle: D-20261229-1656: the nightly
/// comparison names the step that is not repeatable, its tests and both
/// digests, where a shared run of it stays green; two equal digests pass.
#[test]
fn a_step_that_writes_the_time_is_found_by_the_comparison_and_never_by_a_shared_run() {
    let registry = Registry::new(
        vec![
            Box::new(Writes {
                id: "alpha",
                after: &[],
            }),
            Box::new(Clocked),
        ],
        |_| Derived::new([1; 32], false),
    )
    .expect("registers");
    let plan =
        plan::derive(&common::config(""), &registry, &plan::Auxiliary::new()).expect("a plan");
    let compared = Run::new("compared");
    let (one, _) = built_into(
        &registry,
        &plan,
        &compared.cache("one test", Some(STEPS_COMPARED)),
    );
    let (other, _) = built_into(
        &registry,
        &plan,
        &compared.cache("another", Some(STEPS_COMPARED)),
    );
    // A comparison serves nothing of the run's: every step ran in both.
    assert_eq!(each_from_the_cache(&one), [false, false]);
    assert_eq!(each_from_the_cache(&other), [false, false]);
    assert_eq!(kept_by(&compared, "one test"), 2, "kept as the test's own");
    let ran = compared.notes(RAN);
    assert_eq!(ran.len(), 2, "{ran:?}");
    assert!(
        ran.values()
            .all(|by| by == &["another", "one test"] || by == &["one test", "another"]),
        "{ran:?}"
    );
    let firsts = compared.noted(FIRSTS);
    assert_eq!(firsts.len(), 2, "the first of each kept: {firsts:?}");
    // The step that writes the same bytes compared equal; the clock's not.
    let differences = compared.notes(DIFFERENCES);
    let [(address, texts)] = differences.iter().collect::<Vec<_>>()[..] else {
        panic!("one step differs: {differences:?}");
    };
    let [text] = texts.as_slice() else {
        panic!("one difference: {texts:?}");
    };
    assert!(
        text.starts_with(&format!(
            "the step \"write the time\" of the module clocked, its result kept under {address}, \
             differs between two builds of the run:\n  one test: "
        )),
        "{text}"
    );
    assert!(text.contains("\n  another: "), "{text}");
    // Every later run noted alike or differing: the step that writes the
    // same bytes alike, by the second test.
    let alike: Vec<(String, Vec<String>)> = compared.notes(ALIKE).into_iter().collect();
    let expected: Vec<(String, Vec<String>)> = ran
        .keys()
        .filter(|step| *step != address)
        .map(|step| (step.clone(), vec!["another".to_owned()]))
        .collect();
    assert_eq!((alike.len(), &alike), (1, &expected));
    assert!(
        text.ends_with("what differs:\n  /etc/clock: what is at it\n"),
        "{text}"
    );
    let digests: Vec<&str> = text
        .lines()
        .skip(1)
        .take(2)
        .filter_map(|line| line.rsplit_once(": ").map(|(_, digest)| digest))
        .collect();
    assert!(
        digests.len() == 2 && digests[0] != digests[1] && digests.iter().all(|d| d.len() == 64),
        "both digests, each its own: {digests:?}"
    );

    // Shared, the second test is served the first's result: green.
    let shared = Run::new("shared-clock");
    built_into(
        &registry,
        &plan,
        &shared.cache("one test", Some(STEPS_SHARED)),
    );
    let (served, _) = built_into(
        &registry,
        &plan,
        &shared.cache("another", Some(STEPS_SHARED)),
    );
    assert_eq!(each_from_the_cache(&served), [true, true]);
    assert_eq!(shared.noted(DIFFERENCES), Vec::<String>::new());
}

/// Every folder below `directory`, `directory` too, given `mode`.
#[expect(
    clippy::disallowed_methods,
    reason = "made here: the test's own scratch files, given the modes the case needs"
)]
fn folders_given(directory: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(directory, std::fs::Permissions::from_mode(mode)).expect("its mode");
    for entry in std::fs::read_dir(directory).expect("read").flatten() {
        if entry.file_type().expect("its type").is_dir() {
            folders_given(&entry.path(), mode);
        }
    }
}

/// Verifies: REQ-TEST-225. Technique: error guessing -- a run's store of
/// steps its tests may not write to, shared and compared, and a first
/// result that is no result and unnamed. Oracle: D-20261229-1656 and
/// docs/build/cache.md: a share that cannot hold a key or take a result
/// costs the step a run, said, never the build; a comparison names a first
/// it cannot read as such.
#[test]
fn a_run_s_store_that_takes_nothing_is_said_and_a_damaged_first_named() {
    let (registry, plan) = writers_planned(&["alpha"], &[]);
    let readonly = Run::new("readonly-share");
    let cache = readonly.cache("first", Some(STEPS_SHARED));
    let store = readonly.steps().join(atomos_cache::places::STEPS);
    let log = atomos_testkit::heard::listen();
    folders_given(&store, 0o500);
    let (shared, _) = built_into(&registry, &plan, &cache);
    folders_given(&store, 0o700);
    assert_eq!(each_from_the_cache(&shared), [false], "it ran");
    assert!(
        log.of(&STEP_NOT_HELD)
            .iter()
            .any(|line| line.contains(": not held, so another test of the run may run it too: ")),
        "the key not held, said: {log}"
    );
    assert_eq!(
        shared.unstored.len(),
        1,
        "not kept, said: {:?}",
        shared.unstored
    );

    let damaged = Run::new("damaged-first");
    built_into(
        &registry,
        &plan,
        &damaged.cache("one test", Some(STEPS_COMPARED)),
    );
    // An entry of the store's, whole, whose bytes are no result's.
    let kept = atomos_cache::Store::open(damaged.steps().join(atomos_cache::places::STEPS))
        .expect("the run's store");
    for address in damaged.notes(RAN).keys() {
        kept.put(address, b"damaged").expect("put over");
    }
    std::fs::remove_dir_all(damaged.steps().join(FIRSTS)).expect("its name gone");
    let (another, _) = built_into(
        &registry,
        &plan,
        &damaged.cache("another", Some(STEPS_COMPARED)),
    );
    assert_eq!(another.unstored.len(), 0, "{:?}", another.unstored);
    let differences = damaged.notes(DIFFERENCES);
    let texts: Vec<&String> = differences.values().flatten().collect();
    let [text] = texts[..] else {
        panic!("one difference: {differences:?}");
    };
    assert!(
        text.contains("\n  a build of the run that has not said its name yet: ")
            && text
                .ends_with("what differs:\n  an entry that does not match the hash noted for it\n"),
        "{text}"
    );

    let store = damaged.steps().join(atomos_cache::places::STEPS);
    folders_given(&store, 0o500);
    let (third, _) = built_into(
        &registry,
        &plan,
        &damaged.cache("third", Some(STEPS_COMPARED)),
    );
    folders_given(&store, 0o700);
    assert_eq!(
        third.unstored.len(),
        1,
        "not compared, said: {:?}",
        third.unstored
    );
}

/// Where a leading build stands in its steps: those it entered, and those
/// the test let it go on from.
#[derive(Default)]
struct Gate {
    /// The steps entered and let go of, by their module.
    state: std::sync::Mutex<(Vec<&'static str>, Vec<&'static str>)>,
    /// Told at every change.
    changed: std::sync::Condvar,
}

impl Gate {
    /// Whether `holds` holds of what the gate knows, by `until`: at once
    /// where it does, and otherwise as soon as a change makes it.
    fn awaited(
        &self,
        holds: impl Fn(&(Vec<&'static str>, Vec<&'static str>)) -> bool,
        until: std::time::Instant,
    ) -> bool {
        let state = self.state.lock().expect("the gate");
        let (state, _) = self
            .changed
            .wait_timeout_while(
                state,
                until.saturating_duration_since(std::time::Instant::now()),
                |state| !holds(state),
            )
            .expect("the gate");
        holds(&state)
    }

    /// `change` made, and told.
    fn change(&self, change: impl FnOnce(&mut (Vec<&'static str>, Vec<&'static str>))) {
        change(&mut self.state.lock().expect("the gate"));
        self.changed.notify_all();
    }
}

/// A module whose one step writes `/etc/<id>`; on the thread named
/// `leader` it says so to `gate` as it enters, and goes on once the test
/// lets it.
struct Gated {
    /// Its name.
    id: &'static str,
    /// Where the leading build stands.
    gate: std::sync::Arc<Gate>,
}

impl Module for Gated {
    fn id(&self) -> ModuleId {
        ModuleId::new(self.id)
    }

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

impl Legacy for Gated {
    fn steps(
        &self,
        _: &atomos_config::schema::Config,
        _: &atomos_modulekit::material::Generated,
    ) -> Result<Vec<Step>, Error> {
        Ok(vec![
            Step::new(ModuleId::new(self.id), "a gated step", Limit::minutes(1))
                .reads_nothing()
                .writes(atomos_modulekit::effects::Place::path(format!(
                    "/etc/{}",
                    self.id
                ))),
        ])
    }

    fn run(&self, _: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        if std::thread::current().name() == Some("leader") {
            self.gate.change(|(entered, _)| entered.push(self.id));
            let until =
                std::time::Instant::now() + atomos_testkit::timeout::Timeout::Start.duration();
            let _let_go = self
                .gate
                .awaited(|(_, let_go)| let_go.contains(&self.id), until);
        }
        build
            .image
            .write(&format!("/etc/{}", self.id), self.id.as_bytes(), 0o644)
            .map_err(|source| Error::tree(ModuleId::new(self.id), "writing", source))
    }
}

/// A plan of two [`Gated`] modules, `fetched` and `later`, telling `gate`;
/// the steps of those of `installing` install packages.
fn gated_planned(gate: &std::sync::Arc<Gate>, installing: &[&str]) -> (Registry, Plan) {
    let registry = Registry::new(
        ["fetched", "later"]
            .into_iter()
            .map(|id| {
                Box::new(Gated {
                    id,
                    gate: std::sync::Arc::clone(gate),
                }) as Box<dyn Module>
            })
            .collect(),
        |module| Derived::new([1; 32], installing.contains(&module.word())),
    )
    .expect("registers");
    let plan =
        plan::derive(&common::config(""), &registry, &plan::Auxiliary::new()).expect("a plan");
    (registry, plan)
}

/// The staging folder of the run's share, where each step's key is held.
fn staging_of(run: &Run) -> PathBuf {
    run.steps().join("steps").join("staging")
}

/// The steps' addresses whose keys are held in the run's share now, by the
/// names of their locks.
fn held_now(run: &Run) -> Vec<String> {
    let mut held: Vec<String> = std::fs::read_dir(staging_of(run))
        .expect("the share's staging")
        .flatten()
        .filter_map(|entry| {
            let name = entry.file_name().to_string_lossy().into_owned();
            name.strip_prefix(".making-")
                .and_then(|name| name.strip_suffix(".lock"))
                .map(str::to_owned)
        })
        .collect();
    held.sort();
    held
}

/// Verifies: REQ-TEST-225. Technique: state transitions -- a probe build
/// gated in each of its two steps names the key it holds there; then the
/// test holds the second step's key before a build of the same plan
/// reaches it, and lets the build finish its first step. Oracle:
/// D-20261229-1656 and stepshare-review finding 6: a build holds a step's
/// key until it holds the next -- hand over hand -- so while it waits for
/// the next, the one before is still held, and a test behind it can never
/// take that one for free and run it again; once it holds the next, the
/// one before is let go of.
#[test]
fn a_build_holds_its_step_until_it_holds_the_next() {
    let until = || std::time::Instant::now() + atomos_testkit::timeout::Timeout::Start.duration();
    let leader = |gate: &std::sync::Arc<Gate>, cache: Cache| {
        let gate = std::sync::Arc::clone(gate);
        atomos_journal::event::inherited(move || {
            let (registry, plan) = gated_planned(&gate, &[]);
            built_into(&registry, &plan, &cache).0
        })
    };
    // The probe: which key the build holds in each step.
    let probe = Run::new("hand-probe");
    let gate = std::sync::Arc::new(Gate::default());
    let (step, next) = std::thread::scope(|scope| {
        let build = std::thread::Builder::new()
            .name("leader".to_owned())
            .spawn_scoped(
                scope,
                leader(&gate, probe.cache("leader", Some(STEPS_SHARED))),
            )
            .expect("started");
        assert!(gate.awaited(|(entered, _)| entered == &["fetched"], until()));
        let step = held_now(&probe);
        gate.change(|(_, let_go)| let_go.push("fetched"));
        assert!(gate.awaited(|(entered, _)| entered == &["fetched", "later"], until()));
        let next = held_now(&probe);
        gate.change(|(_, let_go)| let_go.push("later"));
        build.join().expect("built");
        (step, next)
    });
    assert!(
        step.len() == 1 && next.len() == 1 && step != next,
        "{step:?} {next:?}"
    );
    let (step, next) = (step[0].clone(), next[0].clone());

    let run = Run::new("hand-over-hand");
    let gate = std::sync::Arc::new(Gate::default());
    let log = atomos_testkit::heard::listen();
    let report = std::thread::scope(|scope| {
        let build = std::thread::Builder::new()
            .name("leader".to_owned())
            .spawn_scoped(
                scope,
                leader(&gate, run.cache("leader", Some(STEPS_SHARED))),
            )
            .expect("started");
        assert!(gate.awaited(|(entered, _)| entered == &["fetched"], until()));
        assert_eq!(
            held_now(&run),
            std::slice::from_ref(&step),
            "the same steps as the probe's"
        );
        let share = atomos_cache::Store::open(run.steps().join("steps")).expect("the share");
        let next_held = share
            .making(&next, || {})
            .expect("the next step's key, free");
        gate.change(|(_, let_go)| let_go.push("fetched"));
        assert!(log.awaited(&STEP_AWAITED, |_| true, until()));
        let before = staging_of(&run).join(format!(".making-{step}.lock"));
        assert!(
            atomos_cache::arriving::Lock::taken(&before)
                .expect("asked")
                .is_none(),
            "while the build waits for the next step's key, it still holds the step's before"
        );
        drop(next_held);
        assert!(gate.awaited(|(entered, _)| entered == &["fetched", "later"], until()));
        assert!(
            atomos_cache::arriving::Lock::taken(&before)
                .expect("asked")
                .is_some(),
            "once it holds the next, the one before is let go of"
        );
        gate.change(|(_, let_go)| let_go.push("later"));
        build.join().expect("built")
    });
    assert_eq!(each_from_the_cache(&report), [false, false], "it ran both");
}

/// Verifies: REQ-TEST-225. Technique: state transitions -- a leading
/// build of a step that installs packages and a later one, held inside
/// each; a following build started while the leader is in the first.
/// Oracle: D-20261229-1656: a build that ran a package step runs every
/// later step itself (Q-082) and holds each key before it lets go of the
/// one before, so the follower waits at the package step and again at the
/// later one, and is served both; each runs once.
#[test]
fn a_build_behind_one_that_ran_a_package_step_waits_at_each_step_and_is_served_it() {
    let gate = std::sync::Arc::new(Gate::default());
    let gated = || gated_planned(&gate, &["fetched"]);
    let run = Run::new("gated-run");
    let until = || std::time::Instant::now() + atomos_testkit::timeout::Timeout::Start.duration();
    let log = atomos_testkit::heard::listen();
    let (leader, follower) = std::thread::scope(|scope| {
        // Each build's modules made on its own thread, as a build's are.
        let gated = &gated;
        let cache = run.cache("leader", Some(STEPS_SHARED));
        let leader = std::thread::Builder::new()
            .name("leader".to_owned())
            .spawn_scoped(scope, move || {
                let (registry, plan) = gated();
                built_into(&registry, &plan, &cache).0
            })
            .expect("started");
        assert!(gate.awaited(|(entered, _)| entered == &["fetched"], until()));
        let cache = run.cache("follower", Some(STEPS_SHARED));
        let follower = scope.spawn(atomos_journal::event::inherited(move || {
            let (registry, plan) = gated();
            built_into(&registry, &plan, &cache).0
        }));
        // The follower waits for the package step the leader runs.
        assert!(log.awaited(&STEP_AWAITED, |_| true, until()));
        let first = log.of(&STEP_AWAITED);
        gate.change(|(_, let_go)| let_go.push("fetched"));
        assert!(gate.awaited(|(entered, _)| entered == &["fetched", "later"], until()));
        // And for the later step, which the leader holds though it runs it
        // whatever the share holds -- or, held by nobody, runs it too.
        assert!(
            log.awaited(
                &STEP_AWAITED,
                |line| !first.iter().any(|said| said == line),
                until()
            ),
            "it waited at the later step too: {log}"
        );
        let waited = log.of(&STEP_AWAITED);
        assert_eq!(waited.len(), 2, "it waited at both steps: {waited:?}");
        gate.change(|(_, let_go)| let_go.push("later"));
        (
            leader.join().expect("the leader built"),
            follower.join().expect("the follower built"),
        )
    });
    assert_eq!(
        each_from_the_cache(&leader),
        [false, false],
        "the leader ran both"
    );
    assert_eq!(
        each_from_the_cache(&follower),
        [true, true],
        "the follower was served both"
    );
    let ran = run.notes(RAN);
    assert!(
        ran.len() == 2 && ran.values().all(|by| by == &["leader"]),
        "each ran once: {ran:?}"
    );
}

proptest::proptest! {
    // Fewer than the tier's count: each case builds two to five plans on
    // threads of their own, every step a store's write and its lock.
    #![proptest_config(atomos_testkit::properties::with_cases(24))]

    /// Verifies: REQ-TEST-225. Technique: property -- random plans of a
    /// run's tests, each a random set of four modules, the first of which
    /// installs packages or not, built at once on threads of their own
    /// into caches that share the run's steps. Oracle: D-20261229-1656:
    /// every distinct step of the run runs, and exactly once, each key
    /// held hand over hand -- after a package step it ran, a build runs
    /// every later step, and the tests behind it are served each; every
    /// other build of a step is served.
    #[test]
    fn every_distinct_step_of_a_run_runs_exactly_once(
        tests in proptest::collection::vec(
            proptest::sample::subsequence(vec!["alpha", "beta", "gamma", "delta"], 1..=4),
            2..6,
        ),
        installs in proptest::bool::ANY,
    ) {
        let run = Run::new("exactly-once");
        let installing: &[&str] = if installs { &["alpha"] } else { &[] };
        let plans: Vec<(Registry, Plan)> =
            tests.iter().map(|ids| writers_planned(ids, installing)).collect();
        let reports: Vec<Report> = std::thread::scope(|scope| {
            let started: Vec<_> = plans
                .iter()
                .enumerate()
                .map(|(index, (registry, plan))| {
                    let cache = run.cache(&format!("test {index}"), Some(STEPS_SHARED));
                    scope.spawn(move || built_into(registry, plan, &cache).0)
                })
                .collect();
            started.into_iter().map(|test| test.join().expect("built")).collect()
        });
        let ran = run.notes(RAN);
        let steps: usize = reports.iter().map(|report| report.outcomes.len()).sum();
        let distinct: BTreeSet<String> = ran.keys().cloned().collect();
        proptest::prop_assert!(ran.values().all(|by| by.len() == 1), "each ran once: {:?}", ran);
        proptest::prop_assert_eq!(
            reports.iter().map(|report| report.ran.len()).sum::<usize>(),
            distinct.len(),
            "as many steps ran as the run has distinct ones"
        );
        let served: usize = reports.iter().map(|report| report.reused.len()).sum();
        proptest::prop_assert_eq!(served + distinct.len(), steps, "every other one served");
        proptest::prop_assert!(run.notes(SERVED).keys().all(|address| distinct.contains(address)));
    }
}

// --- the records kept by their content (D-20261230-1927-17) ---------------

/// A package index of one package, in its xz form as the archive publishes
/// it, and named as its release file names it.
fn an_index() -> (Index, Vec<u8>) {
    let unpacked = b"Package: c\nVersion: 1\nArchitecture: amd64\nFilename: c.deb\nSize: 400\n\
                     Installed-Size: 40\n\
                     SHA256: 0000000000000000000000000000000000000000000000000000000000000003\n";
    let mut xz = Encoder::new(Encoding::Xz(Xz::preset(6)), Vec::new()).expect("an encoder");
    std::io::Write::write_all(&mut xz, unpacked).expect("compressed");
    let xz = xz.finish().expect("compressed");
    let hexadecimal =
        |bytes: &[u8]| atomos_hexadecimal::encode(atomos_cryptography::digest::content(bytes));
    let index = Index {
        archive: "http://x".to_owned(),
        dists: "http://x/dists/trixie".to_owned(),
        path: "main/binary-amd64/Packages".to_owned(),
        sha256: hexadecimal(unpacked),
        size: unpacked.len() as u64,
        xz_sha256: hexadecimal(&xz),
        xz_size: xz.len() as u64,
    };
    (index, xz)
}

/// The index `index`, its xz form `xz`, read into `cache`: whether the
/// read fetched it -- derived its table, rather than being served one.
fn derived_into(cache: &Cache, (index, xz): &(Index, Vec<u8>)) -> bool {
    let fetched = std::sync::atomic::AtomicBool::new(false);
    let fetch = |_: &str| {
        // Ordering: Relaxed -- read once the read that sets it has returned; no other
        // data is published through it.
        fetched.store(true, std::sync::atomic::Ordering::Relaxed);
        Ok(xz.clone())
    };
    let (catalogue, unkept) =
        index::read(std::slice::from_ref(index), cache, &fetch).expect("read");
    assert!(catalogue.names("c"), "the package read");
    assert_eq!(unkept.len(), 0, "{unkept:?}");
    // Ordering: Relaxed -- as above.
    fetched.load(std::sync::atomic::Ordering::Relaxed)
}

/// A compressor that counts how often it is asked, so that a test can tell
/// a block it was served from one it compressed; what it makes is the
/// block reversed, and `planted` bytes after it -- a compressor whose
/// output depends on the test that runs it, where they are not empty.
#[derive(Default)]
struct Reversing {
    /// How often it was asked.
    asked: std::sync::atomic::AtomicUsize,
    /// What it adds to every block it makes.
    planted: &'static [u8],
}

impl Compressor for Reversing {
    fn compress(&self, data: &[u8]) -> Result<Vec<u8>, Uncompressed> {
        // Ordering: Relaxed -- a count whose own value is all that is read (`asked`);
        // no other data is published through it.
        self.asked
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        Ok(data.iter().rev().chain(self.planted).copied().collect())
    }

    fn id(&self) -> u16 {
        6
    }
}

impl Reversing {
    /// How often it was asked.
    fn asked(&self) -> usize {
        // Ordering: Relaxed -- read once the compressing that counts has returned; no
        // other data is published through it.
        self.asked.load(std::sync::atomic::Ordering::Relaxed)
    }
}

/// The blocks `blocks` packed through `cache` by `compressor`: what each
/// was made, and what the pack's end said.
fn packed(cache: &Cache, compressor: &Reversing, blocks: &[&[u8]]) -> (Vec<Vec<u8>>, Vec<String>) {
    let remembering = cache.remembering(compressor, "the tests' compressor".to_owned());
    let made = blocks
        .iter()
        .map(|block| remembering.compress(block).expect("made"))
        .collect();
    let said = remembering
        .finish()
        .iter()
        .map(|error| atomos_error::said(error))
        .collect();
    (made, said)
}

/// Verifies: REQ-TEST-225. Technique: scenario -- one test of a run reads
/// an index and packs two blocks, a second test the same; the run's
/// directory taken away and made again under the second's link; a test of
/// another run; one that names no run though its cache lies in the run's
/// directory. Oracle: D-20261230-1927-17: within a run an index's table
/// and a compressed block are made once and served to every other test,
/// kept in the run's share alone; a run's directory gone, or another run's,
/// makes them anew; a cache that names no run -- a double build's, an
/// example's first build's -- makes its own.
#[test]
fn a_table_and_a_block_one_test_of_the_run_made_are_served_to_the_next_and_a_new_run_makes_them() {
    let index = an_index();
    let blocks: [&[u8]; 2] = [b"a block of a file", b"a block of another"];
    let run = Run::new("content-run");
    let first = run.cache("first", Some(STEPS_SHARED));
    let compressor = Reversing::default();
    assert!(derived_into(&first, &index), "the first derives the table");
    let (made, said) = packed(&first, &compressor, &blocks);
    assert_eq!((compressor.asked(), said.len()), (2, 0), "{said:?}");

    let second = run.cache("second", Some(STEPS_SHARED));
    assert!(!derived_into(&second, &index), "the second is served it");
    let (served, said) = packed(&second, &compressor, &blocks);
    assert_eq!((compressor.asked(), said.len()), (2, 0), "served, not made");
    assert_eq!(served, made, "the same bytes");
    assert_eq!(
        (kept_by(&run, "first"), kept_by(&run, "second")),
        (0, 0),
        "kept in the run's share alone"
    );
    assert_eq!(run.noted(DIFFERENCES), Vec::<String>::new());

    // The run's directory gone and made again empty, as the next run's
    // runner makes it under the same link: made anew.
    std::fs::remove_dir_all(run.steps()).expect("the run's directory gone");
    std::fs::create_dir_all(run.steps()).expect("made again");
    let anew = Cache::at(run.directory.path().join("second")).expect("the same cache");
    assert!(derived_into(&anew, &index), "derived anew");
    packed(&anew, &compressor, &blocks);
    assert_eq!(compressor.asked(), 4, "compressed anew");

    // Another run: a directory of its own, empty, so they are made anew.
    let next = Run::new("the-next-content-run");
    let again = next.cache("first", Some(STEPS_SHARED));
    assert!(derived_into(&again, &index), "a new run derives it");
    packed(&again, &compressor, &blocks);
    assert_eq!(compressor.asked(), 6, "a new run compresses them");

    // A cache that names no run makes its own, whatever the run holds.
    let alone = run.cache("alone", None);
    assert!(derived_into(&alone, &index), "no link, no share");
    packed(&alone, &compressor, &blocks);
    assert_eq!(compressor.asked(), 8);
    assert_eq!(
        kept_by(&run, "alone"),
        3,
        "the table and two blocks its own"
    );
    assert!(!derived_into(&alone, &index), "served from its own store");
}

/// A compressor that, on the thread named `leader`, says to `gate` that it
/// entered and goes on only once the test lets it, compressing as
/// [`Reversing`] does.
struct HeldOpen {
    /// Where the leading pack stands.
    gate: std::sync::Arc<Gate>,
    /// What it compresses by.
    counting: Reversing,
}

impl Compressor for HeldOpen {
    fn compress(&self, data: &[u8]) -> Result<Vec<u8>, Uncompressed> {
        if std::thread::current().name() == Some("leader") {
            self.gate.change(|(entered, _)| entered.push("block"));
            let until =
                std::time::Instant::now() + atomos_testkit::timeout::Timeout::Start.duration();
            let _let_go = self
                .gate
                .awaited(|(_, let_go)| let_go.contains(&"block"), until);
        }
        self.counting.compress(data)
    }

    fn id(&self) -> u16 {
        6
    }
}

/// Verifies: REQ-TEST-225. Technique: state transitions -- a leading pack
/// held inside the compression of a block while a second test of the run
/// packs the same block; then the test holds an index's table itself while
/// a test of the run reads the index, keeps the table and lets it go.
/// Oracle: D-20261230-1927-17 and runsharecount's count (the run's packs
/// overlap): a block's and a table's names are held in the run's share
/// while they are made, as a step's key is, so a test that needs one
/// another holds waits -- said -- and is served what that one kept: each is
/// made once a run.
#[test]
fn a_table_or_a_block_another_test_of_the_run_holds_is_waited_for_and_served() {
    let until = || std::time::Instant::now() + atomos_testkit::timeout::Timeout::Start.duration();
    let run = Run::new("content-held");
    let gate = std::sync::Arc::new(Gate::default());
    let leading = HeldOpen {
        gate: std::sync::Arc::clone(&gate),
        counting: Reversing::default(),
    };
    let following = Reversing::default();
    let log = atomos_testkit::heard::listen();
    let block: &[u8] = b"a block two packs of the run need at once";
    let (made, served) = std::thread::scope(|scope| {
        let cache = run.cache("leader", Some(STEPS_SHARED));
        let leading = &leading;
        let leader = std::thread::Builder::new()
            .name("leader".to_owned())
            .spawn_scoped(
                scope,
                atomos_journal::event::inherited(move || {
                    let remembering = cache.remembering(leading, "the tests' compressor".into());
                    let made = remembering.compress(block).expect("made");
                    assert!(remembering.finish().is_empty());
                    made
                }),
            )
            .expect("started");
        assert!(gate.awaited(|(entered, _)| entered == &["block"], until()));
        let cache = run.cache("follower", Some(STEPS_SHARED));
        let following = &following;
        let follower = scope.spawn(atomos_journal::event::inherited(move || {
            let remembering = cache.remembering(following, "the tests' compressor".into());
            let served = remembering.compress(block).expect("served");
            assert!(remembering.finish().is_empty());
            served
        }));
        assert!(log.awaited_debug(BLOCK_AWAITED, |_| true, until()), "{log}");
        gate.change(|(_, let_go)| let_go.push("block"));
        (
            leader.join().expect("the leader packed"),
            follower.join().expect("the follower packed"),
        )
    });
    assert_eq!(served, made, "the leader's block");
    assert_eq!(
        (leading.counting.asked(), following.asked()),
        (1, 0),
        "compressed once, by the leader"
    );
    assert!(
        log.debug(BLOCK_AWAITED)
            .iter()
            .any(|fields| fields.iter().any(|(name, _)| name == BLOCK_NAME.word())),
        "{log}"
    );

    // A table, held by the test itself while another test reads it.
    let index = an_index();
    let holder = run.cache("holder", Some(STEPS_SHARED));
    let held = holder
        .index_table_making(&index.0.sha256)
        .expect("held in the run's share");
    let reader = run.cache("reader", Some(STEPS_SHARED));
    let read = std::thread::scope(|scope| {
        let (reader, index) = (&reader, &index);
        let reading = scope.spawn(atomos_journal::event::inherited(move || {
            index::read(std::slice::from_ref(&index.0), reader, &|url: &str| {
                panic!("{url} fetched: the table was kept while it waited")
            })
        }));
        assert!(
            log.awaited(
                &RECORD_AWAITED,
                |line| line.contains("the table of the package index "),
                until()
            ),
            "{log}"
        );
        assert!(derived_into(&run.cache("third", None), index));
        let table = run
            .cache("third", None)
            .index_table(&index.0.sha256)
            .expect("its own");
        holder
            .keep_index_table(&index.0.sha256, &table)
            .expect("kept in the run's share");
        drop(held);
        reading.join().expect("read")
    });
    let (catalogue, _) = read.expect("served once it was let go of");
    assert!(catalogue.names("c"));
}

/// A run of `name` that compares: one test reads `index` and packs
/// `blocks` by [`Reversing`], a second by a compressor that adds `planted`
/// to what it makes and keeps `table` for the index where one is given --
/// each under the unchanged name -- and a third as the first.
fn compared_with_a_planted_test(
    name: &str,
    link: &str,
    (index, blocks): (&(Index, Vec<u8>), &[&[u8]]),
    (planted, table): (&'static [u8], Option<&[u8]>),
) -> Run {
    let run = Run::new(name);
    for test in ["one test", "planted", "a third"] {
        let cache = run.cache(test, Some(link));
        match table.filter(|_| test == "planted") {
            Some(table) => cache
                .keep_index_table(&index.0.sha256, table)
                .expect("kept"),
            None => {
                derived_into(&cache, index);
            }
        }
        let compressor = Reversing {
            planted: if test == "planted" { planted } else { b"" },
            ..Reversing::default()
        };
        let (_, said) = packed(&cache, &compressor, blocks);
        assert_eq!(said, Vec::<String>::new());
    }
    run
}

/// Verifies: REQ-TEST-225. Technique: the guard's breakers -- planted
/// faults, each in one test of a run that compares and under the
/// unchanged name: a table derived for that test alone, and a block whose
/// bytes the test's compressor makes otherwise; the same tests in a run
/// that shares. Oracle: D-20261230-1927-17: the nightly comparison holds
/// every index's table and compressed block more than one test made to the
/// first the run kept, writes each that differs down -- naming the record,
/// both tests and both digests -- and tallies what it compared, each test
/// its own; a shared run serves the first and stays green.
#[test]
fn a_table_or_a_block_that_depends_on_its_test_is_found_by_the_comparison_and_never_shared() {
    let index = an_index();
    let blocks: [&[u8]; 2] = [b"a block of a file", b"a block of another"];
    let compared = compared_with_a_planted_test(
        "content-compared",
        STEPS_COMPARED,
        (&index, &blocks),
        (b"planted", Some(b"a table derived for this test alone")),
    );
    // Each test keeps its own, and the run the first of each.
    for test in ["one test", "planted", "a third"] {
        assert_eq!(kept_by(&compared, test), 3, "{test}");
    }
    assert_eq!(compared.noted(FIRSTS).len(), 3, "a table and two blocks");
    let differences = compared.noted(DIFFERENCES);
    let of = |kind: &str| -> Vec<String> {
        differences
            .iter()
            .filter(|name| name.starts_with(&format!("{kind}.")))
            .map(|name| {
                std::fs::read_to_string(compared.steps().join(DIFFERENCES).join(name))
                    .expect("written down")
            })
            .collect()
    };
    let tables = of(TABLE);
    let [table] = &tables[..] else {
        panic!("one table differs: {differences:?}");
    };
    assert!(
        table.starts_with(&format!(
            "the table of the package index whose SHA-256 is {}, kept under ",
            index.0.sha256
        )) && table.contains("\n  one test: ")
            && table.contains("\n  planted: ")
            && table.contains("what differs:\n  its bytes, from byte 0 on: "),
        "{table}"
    );
    let blocks_written = of(BLOCK);
    assert_eq!(blocks_written.len(), 2, "{differences:?}");
    assert!(
        blocks_written.iter().all(|text| text
            .starts_with("the compressed block of 17 bytes by the tests' compressor, kept under ")
            || text.starts_with(
                "the compressed block of 18 bytes by the tests' compressor, kept under "
            )),
        "{blocks_written:?}"
    );
    assert!(
        blocks_written.iter().all(|text| text
            .contains("what differs:\n  its bytes, from byte 17 on: ")
            || text.contains("what differs:\n  its bytes, from byte 18 on: ")),
        "the planted bytes past the block's own: {blocks_written:?}"
    );
    // Each test's tally: the planted one's differ, the third's are alike.
    let tallies = compared.notes(RECORDS_COMPARED);
    let rows: BTreeMap<String, Vec<[String; 4]>> = compared
        .noted(RECORDS_COMPARED)
        .into_iter()
        .map(|name| {
            let text = std::fs::read_to_string(compared.steps().join(RECORDS_COMPARED).join(&name))
                .expect("a tally");
            let row = TALLY
                .row(text.trim_end())
                .expect("a row of its form")
                .map(str::to_owned);
            (name.split('.').next().unwrap_or_default().to_owned(), row)
        })
        .fold(BTreeMap::new(), |mut rows, (kind, row)| {
            rows.entry(kind).or_default().push(row);
            rows
        });
    let sorted = |kind: &str| {
        let mut rows = rows.get(kind).cloned().unwrap_or_default();
        rows.sort();
        rows
    };
    let row = |numbers: [&str; 4]| numbers.map(str::to_owned);
    assert_eq!(
        sorted(TABLE),
        [row(["1", "0", "1", "0"]), row(["1", "1", "0", "0"])],
        "{tallies:?}"
    );
    assert_eq!(
        sorted(BLOCK),
        [
            row(["0", "0", "0", "0"]),
            row(["2", "0", "2", "0"]),
            row(["2", "2", "0", "0"])
        ],
        "every pack's, the first's too: {tallies:?}"
    );

    // Shared, the later tests are served the first's: nothing differs.
    let shared = compared_with_a_planted_test(
        "content-shared",
        STEPS_SHARED,
        (&index, &blocks),
        (b"planted", None),
    );
    assert_eq!(shared.noted(DIFFERENCES), Vec::<String>::new());
    assert_eq!(shared.noted(RECORDS_COMPARED), Vec::<String>::new());
}

/// Verifies: REQ-TEST-225. Technique: error guessing -- a run that
/// compares whose folders for its notes are files, so that no note can be
/// written; and a pack whose blocks differ past what one pack writes down.
/// Oracle: docs/build/cache.md: a note that cannot be written is among the
/// build's warnings, never fatal, said with how many; a pack writes down
/// the first forty blocks that differ and tallies every one.
#[test]
fn notes_of_a_comparison_that_cannot_be_written_are_said_and_a_pack_writes_down_forty() {
    let index = an_index();
    let run = Run::new("content-unnoted");
    let one = run.cache("one test", Some(STEPS_COMPARED));
    derived_into(&one, &index);
    let many: Vec<Vec<u8>> = (0..45u8).map(|byte| vec![byte; 3]).collect();
    let many: Vec<&[u8]> = many.iter().map(Vec::as_slice).collect();
    packed(&one, &Reversing::default(), &many);
    std::fs::remove_dir_all(run.steps().join(RECORDS_COMPARED)).expect("the first's tally gone");
    for folder in [DIFFERENCES, RECORDS_COMPARED] {
        std::fs::write(run.steps().join(folder), "").expect("a file in the way");
    }
    let planted = Reversing {
        planted: b"planted",
        ..Reversing::default()
    };
    let another = run.cache("another", Some(STEPS_COMPARED));
    let (_, said) = packed(&another, &planted, &many);
    let [said] = &said[..] else {
        panic!("one warning: {said:?}");
    };
    assert!(
        said.starts_with(
            "42 note(s) of the run's comparison of compressed blocks could not be written"
        ),
        "that it began, forty texts and the tally: {said}"
    );
    let unkept = another
        .keep_index_table(&index.0.sha256, b"a table of its own")
        .expect_err("its note said");
    assert!(
        atomos_error::said(&unkept).contains("could not be written"),
        "{unkept:?}"
    );
    for folder in [DIFFERENCES, RECORDS_COMPARED] {
        std::fs::remove_file(run.steps().join(folder)).expect("out of the way");
    }
    let third = run.cache("a third", Some(STEPS_COMPARED));
    packed(&third, &planted, &many);
    assert_eq!(
        run.noted(DIFFERENCES).len(),
        WRITTEN,
        "the first forty written down"
    );
    let [tally] = &run.noted(RECORDS_COMPARED)[..] else {
        panic!("one tally");
    };
    let text =
        std::fs::read_to_string(run.steps().join(RECORDS_COMPARED).join(tally)).expect("read");
    assert_eq!(text, "45\t0\t45\t0\n", "every one tallied");
}

/// Verifies: REQ-TEST-225. Technique: error guessing -- a run's share its
/// tests may not write to, so that no table's or block's name can be held
/// there and nothing kept. Oracle: D-20261230-1927-17 and
/// docs/build/cache.md: a name that cannot be held is said, and costs the
/// record a second making, never the build; what cannot be kept is among
/// the build's warnings.
#[test]
fn a_share_that_takes_nothing_makes_its_tables_and_blocks_all_the_same_and_says_so() {
    let index = an_index();
    let run = Run::new("content-readonly");
    let cache = run.cache("first", Some(STEPS_SHARED));
    let store = run.steps().join(atomos_cache::places::STEPS);
    let log = atomos_testkit::heard::listen();
    folders_given(&store, 0o500);
    let fetched = std::sync::atomic::AtomicBool::new(false);
    let fetch = |_: &str| {
        // Ordering: Relaxed -- read once the read that sets it has returned; no other
        // data is published through it.
        fetched.store(true, std::sync::atomic::Ordering::Relaxed);
        Ok(index.1.clone())
    };
    let read = index::read(std::slice::from_ref(&index.0), &cache, &fetch);
    let compressor = Reversing::default();
    let (_, said) = packed(&cache, &compressor, &[b"a block"]);
    folders_given(&store, 0o700);
    let (catalogue, unkept) = read.expect("read all the same");
    assert!(catalogue.names("c"));
    // Ordering: Relaxed -- as above.
    assert!(
        fetched.load(std::sync::atomic::Ordering::Relaxed),
        "derived"
    );
    assert_eq!(unkept.len(), 1, "the table not kept, said: {unkept:?}");
    assert_eq!(compressor.asked(), 1, "compressed all the same");
    assert!(
        matches!(&said[..], [one] if one.starts_with("1 compressed block could not be kept")),
        "{said:?}"
    );
    let unheld = log.of(&RECORD_NOT_HELD);
    assert!(
        unheld
            .iter()
            .any(|line| line.contains("the table of the package index ")),
        "{unheld:?}"
    );
    let unheld = log.debug(BLOCK_NOT_HELD);
    assert!(
        unheld.iter().any(|fields| {
            [BLOCK_NAME, atomos_engine::recorded::WHY]
                .iter()
                .all(|wanted| fields.iter().any(|(name, _)| name == wanted.word()))
        }),
        "{unheld:?}"
    );
}

/// Verifies: REQ-TEST-225. Technique: error guessing -- the first table a
/// run that compares kept, damaged in the run's store and its build's name
/// gone, then a second test's table under the same name. Oracle:
/// D-20261230-1927-17: a first that is no table is written down as such,
/// and its build said not to have named itself, never taken as alike.
#[test]
fn a_damaged_first_table_is_written_down_as_no_table() {
    let run = Run::new("content-damaged");
    let sha256 = "e".repeat(64);
    run.cache("one test", Some(STEPS_COMPARED))
        .keep_index_table(&sha256, b"a table")
        .expect("kept");
    let [address] = &run.noted(FIRSTS)[..] else {
        panic!("one first: {:?}", run.noted(FIRSTS));
    };
    atomos_cache::Store::open(run.steps().join(atomos_cache::places::STEPS))
        .expect("the run's store")
        .put(address, b"damaged")
        .expect("put over");
    std::fs::remove_dir_all(run.steps().join(FIRSTS)).expect("its name gone");
    run.cache("another", Some(STEPS_COMPARED))
        .keep_index_table(&sha256, b"a table")
        .expect("kept and compared");
    let [name] = &run.noted(DIFFERENCES)[..] else {
        panic!("one difference: {:?}", run.noted(DIFFERENCES));
    };
    let text = std::fs::read_to_string(run.steps().join(DIFFERENCES).join(name)).expect("read");
    assert!(
        name.starts_with(&format!("{TABLE}.{address}."))
            && text.contains("\n  a build of the run that has not said its name yet: ")
            && text
                .ends_with("what differs:\n  an entry that does not match the hash noted for it\n"),
        "{name}: {text}"
    );
}

/// Verifies: REQ-TEST-225. Technique: error guessing -- a run that
/// compares whose folder for the firsts' names is a file, so that the
/// first test's table and blocks are kept in the run's store but their
/// build's name cannot be noted. Oracle: D-20261230-1927-17 and
/// docs/build/cache.md: what the run's store took is the first, with
/// nothing to compare -- the notes that could not be written said among
/// the build's warnings, and no record tallied as one the store did not
/// take.
#[test]
fn a_first_whose_name_cannot_be_noted_is_kept_and_not_tallied_as_uncompared() {
    let index = an_index();
    let run = Run::new("content-first-unnoted");
    std::fs::create_dir_all(run.steps()).expect("the run's directory");
    std::fs::write(run.steps().join(FIRSTS), "").expect("a file in the way");
    let first = run.cache("one test", Some(STEPS_COMPARED));
    let unnoted = first
        .keep_index_table(&index.0.sha256, b"a table")
        .expect_err("its note said");
    assert!(
        atomos_error::said(&unnoted).contains("could not be written"),
        "{unnoted:?}"
    );
    let (_, said) = packed(&first, &Reversing::default(), &[b"a block", b"another"]);
    let [said] = &said[..] else {
        panic!("one warning: {said:?}");
    };
    assert!(
        said.starts_with(
            "2 note(s) of the run's comparison of compressed blocks could not be written"
        ),
        "the two firsts' names: {said}"
    );
    let tallies = run.noted(RECORDS_COMPARED);
    let [tally] = &tallies[..] else {
        panic!("the pack's tally alone, none of the table: {tallies:?}");
    };
    assert!(tally.starts_with(&format!("{BLOCK}.")), "{tally}");
    let text =
        std::fs::read_to_string(run.steps().join(RECORDS_COMPARED).join(tally)).expect("read");
    assert_eq!(
        text, "0\t0\t0\t0\n",
        "firsts: none compared, none uncompared"
    );
    // The run's store took the first table: the next test's is held to it.
    run.cache("another", Some(STEPS_COMPARED))
        .keep_index_table(&index.0.sha256, b"a table")
        .expect("kept and compared");
    let table = format!("{TABLE}.");
    let tables: Vec<String> = run
        .noted(RECORDS_COMPARED)
        .into_iter()
        .filter(|name| name.starts_with(&table))
        .map(|name| {
            std::fs::read_to_string(run.steps().join(RECORDS_COMPARED).join(name)).expect("read")
        })
        .collect();
    assert_eq!(tables, ["1\t1\t0\t0\n"], "alike to the first the run kept");
}

/// Verifies: REQ-TEST-225. Technique: error guessing -- a run that
/// compares whose store its tests may not write to, so that a table cannot
/// be kept as the run's first nor held to one. Oracle: D-20261230-1927-17
/// and docs/build/cache.md: the table is the test's own all the same; what
/// could not be held to the run's first is said, and tallied as
/// uncompared -- which fails the guard -- never as alike.
#[test]
fn a_table_the_run_s_store_cannot_take_is_tallied_as_uncompared() {
    let run = Run::new("content-uncompared");
    let cache = run.cache("one test", Some(STEPS_COMPARED));
    let store = run.steps().join(atomos_cache::places::STEPS);
    let sha256 = "f".repeat(64);
    folders_given(&store, 0o500);
    let unkept = cache.keep_index_table(&sha256, b"a table");
    folders_given(&store, 0o700);
    let unkept = unkept.expect_err("not taken, said");
    assert!(
        matches!(unkept, atomos_engine::store::Error::Unkept { .. }),
        "the run's store refused it: {unkept:?}"
    );
    assert_eq!(
        cache.index_table(&sha256).as_deref(),
        Some(&b"a table"[..]),
        "kept as the test's own"
    );
    let tallies = run.noted(RECORDS_COMPARED);
    let [tally] = &tallies[..] else {
        panic!("one tally: {tallies:?}");
    };
    let text =
        std::fs::read_to_string(run.steps().join(RECORDS_COMPARED).join(tally)).expect("read");
    assert_eq!(
        (tally.starts_with(&format!("{TABLE}.")), text.as_str()),
        (true, "0\t0\t0\t1\n"),
        "{tally}"
    );
}

/// How many texts of a block that differs one pack writes down.
const WRITTEN: usize = 40;
