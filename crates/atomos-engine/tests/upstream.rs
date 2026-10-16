// SPDX-License-Identifier: Apache-2.0

//! The state of the archive a build installs from (Q-079, Q-082).
//!
//! What has to hold, in the order a person would ask about it: a security
//! update re-runs the first step that installs packages and everything after
//! it, and nothing before it; a build that cannot ask uses the last answer and
//! says so; a build that never got an answer neither serves nor keeps what
//! depends on one; and a build that installs nothing asks nothing.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use atomos_engine::keys::Key;
use atomos_engine::store::{Cache, Remembered, Unstored};
use atomos_engine::upstream::{self, Asked};
use atomos_engine::{plan, run};
use atomos_modulekit::upstream::{Archive, Release};
use atomos_modulekit::{Build, Module, Registry, Rootfs, Sources, Step, Upstream};

/// A cache directory of its own per test.
struct Workspace(std::path::PathBuf);

impl Workspace {
    fn new(name: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "atomos-upstream-{name}-{}-{:?}",
            std::process::id(),
            std::thread::current().id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        Self(dir)
    }

    fn cache(&self) -> Cache {
        Cache::at(&self.0)
            .expect("a usable cache")
            .on("sha256:the-stand-in-base")
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// A module that writes one file, after the modules named, and says whether
/// it installs packages.
struct Writes {
    id: &'static str,
    after: &'static [&'static str],
    installs: bool,
}

impl Module for Writes {
    fn id(&self) -> &'static str {
        self.id
    }
    fn cache_epoch(&self) -> u64 {
        1
    }
    fn installs_packages(&self) -> bool {
        self.installs
    }
    fn after(&self) -> &'static [&'static str] {
        self.after
    }
    fn steps(
        &self,
        _: &atomos_config::Config,
        _: &atomos_modulekit::Generated,
    ) -> Result<Vec<Step>, atomos_modulekit::Error> {
        Ok(vec![
            Step::new(self.id, format!("write {}", self.id))
                .reads_nothing()
                .writes(atomos_modulekit::Place::path(format!("/etc/{}", self.id))),
        ])
    }
    fn run(&self, _: &Step, build: &mut Build<'_>) -> Result<(), atomos_modulekit::Error> {
        build
            .image
            .write(&format!("/etc/{}", self.id), self.id.as_bytes(), 0o644)
            .map_err(|source| atomos_modulekit::Error::tree("writes", "writing", source))
    }
}

/// Three steps, the middle one installing packages: what a security update
/// should re-run is the middle one and the last, and not the first.
fn three() -> Registry {
    let mut registry = Registry::new();
    for module in [
        Writes {
            id: "before",
            after: &[],
            installs: false,
        },
        Writes {
            id: "installs",
            after: &["before"],
            installs: true,
        },
        Writes {
            id: "after",
            after: &["installs"],
            installs: false,
        },
    ] {
        registry.add(Box::new(module)).expect("registers");
    }
    registry
}

fn build(registry: &Registry, cache: &Cache) -> run::Report {
    let config = atomos_config::parse("gw.yaml", "name: gw\n").expect("it parses");
    let plan = plan::derive(&config, registry, &plan::Auxiliary::new()).expect("a plan");
    let mut image = Rootfs::new();
    run::run(
        &plan,
        registry,
        &mut image,
        &Sources::new("/nonexistent"),
        &atomos_modulekit::sandbox::Refusing,
        cache,
    )
    .unwrap_or_else(|error| panic!("{error}"))
}

const MORNING: [u8; 32] = [1; 32];
const AFTER_AN_UPDATE: [u8; 32] = [2; 32];

// --- what is kept where -------------------------------------------------

#[test]
fn a_security_update_reruns_the_first_step_that_installs_and_everything_after() {
    let workspace = Workspace::new("update");
    let registry = three();
    build(&registry, &workspace.cache().beyond(Some(MORNING)));

    let same = build(&registry, &workspace.cache().beyond(Some(MORNING)));
    assert_eq!(same.ran, Vec::<String>::new(), "nothing changed: {same:?}");

    let updated = build(&registry, &workspace.cache().beyond(Some(AFTER_AN_UPDATE)));
    assert_eq!(updated.reused, ["write before"], "before it, nothing moves");
    assert_eq!(
        updated.ran,
        ["write installs", "write after"],
        "the step that installs and everything built on it"
    );
}

#[test]
fn an_unknown_state_neither_serves_nor_keeps_what_depends_on_it() {
    let workspace = Workspace::new("unknown");
    let registry = three();
    build(&registry, &workspace.cache().beyond(Some(MORNING)));

    let unknown = build(&registry, &workspace.cache().beyond(None));
    assert_eq!(unknown.reused, ["write before"]);
    assert_eq!(unknown.ran, ["write installs", "write after"]);
    let unkept: Vec<&str> = unknown
        .unstored
        .iter()
        .map(|unstored| unstored.summary.as_str())
        .collect();
    assert_eq!(unkept, ["write installs", "write after"]);
    assert!(
        unknown.unstored[0].why.contains("state of the archive"),
        "{unknown:?}"
    );

    // And nothing it ran was kept under a state it did not have.
    let again = build(&registry, &workspace.cache().beyond(Some(MORNING)));
    assert_eq!(again.ran, Vec::<String>::new());
}

#[test]
fn a_build_that_asked_nothing_keeps_everything_under_its_key_alone() {
    let cache = Cache::none().on("sha256:any");
    let key = Key::root();
    assert_eq!(cache.stored_under(&key, true), Some(key));
    assert_eq!(cache.stored_under(&key, false), Some(key));
    let known = cache.beyond(Some(MORNING));
    assert_eq!(known.stored_under(&key, false), Some(key));
    assert_eq!(known.stored_under(&key, true), Some(key.beyond(&MORNING)));
    assert_ne!(key.beyond(&MORNING), key.beyond(&AFTER_AN_UPDATE));
    assert_eq!(cache.beyond(None).stored_under(&key, true), None);
}

#[test]
fn after_a_package_step_that_ran_again_nothing_comes_from_the_cache() {
    // The step that installs lost its result -- the cache made room, say --
    // and runs again, against the archive as it is now. The step after it was
    // kept, but as a change to the tree the old run left; laid over the new
    // one it would mix the two (an old dpkg database over new files), so it
    // runs as well.
    let workspace = Workspace::new("evicted");
    let registry = three();
    build(&registry, &workspace.cache());

    let installs = entries_of(&workspace)
        .into_iter()
        .find(|entry| {
            let bytes = std::fs::read(entry).expect("readable");
            let says = |what: &[u8]| bytes.windows(what.len()).any(|window| window == what);
            says(b"etc/installs") && !says(b"etc/after")
        })
        .expect("the installing step's result was kept");
    std::fs::remove_file(installs).expect("evicted");

    let again = build(&registry, &workspace.cache());
    assert_eq!(again.reused, ["write before"], "before it, nothing moves");
    assert_eq!(again.ran, ["write installs", "write after"]);
}

/// Every entry in a workspace's step store.
fn entries_of(workspace: &Workspace) -> Vec<std::path::PathBuf> {
    let mut found = Vec::new();
    let mut pending = vec![workspace.0.join("steps")];
    while let Some(directory) = pending.pop() {
        for entry in std::fs::read_dir(&directory).expect("readable").flatten() {
            let path = entry.path();
            if path.is_dir() {
                pending.push(path);
            } else {
                found.push(path);
            }
        }
    }
    found
}

// --- asking -------------------------------------------------------------

/// A module that installs from an archive whose one release file the test
/// serves, counting how often it was asked.
struct TestArchive {
    asked: AtomicUsize,
    /// Why it cannot say what to ask, when it cannot.
    unable: Option<&'static str>,
}

impl Module for &'static TestArchive {
    fn id(&self) -> &'static str {
        "archive"
    }
    fn cache_epoch(&self) -> u64 {
        1
    }
    fn installs_packages(&self) -> bool {
        true
    }
    fn steps(
        &self,
        _: &atomos_config::Config,
        _: &atomos_modulekit::Generated,
    ) -> Result<Vec<Step>, atomos_modulekit::Error> {
        Ok(Vec::new())
    }
    fn run(&self, _: &Step, _: &mut Build<'_>) -> Result<(), atomos_modulekit::Error> {
        Ok(())
    }
    fn upstream(&self, _: &Rootfs) -> Option<Upstream> {
        self.asked.fetch_add(1, Ordering::Relaxed);
        Some(Upstream {
            source: "the test archive".to_owned(),
            asking: match self.unable {
                Some(why) => Err(why.to_owned()),
                None => Ok(Archive {
                    keyring: openpgp("debian-archive-keyring.pgp"),
                    releases: vec![Release {
                        url: "test://archive/dists/trixie/InRelease".to_owned(),
                        indexes: vec!["main/binary-amd64/Packages".to_owned()],
                    }],
                }),
            },
        })
    }
}

/// One of the verifier's fixtures: Debian's keyring, and its signed release
/// files.
fn openpgp(name: &str) -> Vec<u8> {
    std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/openpgp")
            .join(name),
    )
    .expect("a fixture")
}

fn registry_of(archive: &'static TestArchive) -> Registry {
    let mut registry = Registry::new();
    registry.add(Box::new(archive)).expect("registers");
    registry
}

fn archive() -> &'static TestArchive {
    Box::leak(Box::new(TestArchive {
        asked: AtomicUsize::new(0),
        unable: None,
    }))
}

/// What the test archive serves when it is asked.
enum Served {
    /// One of Debian's release files, as published.
    File(&'static str),
    /// Something else.
    Bytes(Vec<u8>),
    /// No answer, and why.
    Nothing(&'static str),
}

/// A moment Debian's release files in the fixtures were current at.
fn then() -> SystemTime {
    moment(1_791_450_000)
}

/// Ask, with the archive serving this: what was found out, and an answer the
/// cache could not keep.
fn ask(registry: &Registry, cache: &Cache, served: &Served) -> (Asked, Option<Unstored>) {
    ask_at(registry, cache, served, then())
}

fn ask_at(
    registry: &Registry,
    cache: &Cache,
    served: &Served,
    now: SystemTime,
) -> (Asked, Option<Unstored>) {
    let fetch = |url: &str| -> Result<Vec<u8>, String> {
        assert!(url.starts_with("test://archive/"), "{url}");
        match served {
            Served::File(name) => Ok(openpgp(name)),
            Served::Bytes(bytes) => Ok(bytes.clone()),
            Served::Nothing(why) => Err((*why).to_owned()),
        }
    };
    let heard = upstream::ask(registry, &Rootfs::new(), cache, true, &fetch, now);
    (heard.asked, heard.unkept)
}

/// The morning's archive, and the archive after a security update: two
/// release files that say different things.
const MORNING_FILE: Served = Served::File("trixie-updates.InRelease");
const UPDATED_FILE: Served = Served::File("trixie-security.InRelease");

#[test]
fn a_build_that_installs_nothing_asks_nothing() {
    let answering = archive();
    let fetch = |_: &str| -> Result<Vec<u8>, String> { panic!("not one request") };
    let asked = upstream::ask(
        &registry_of(answering),
        &Rootfs::new(),
        &Cache::none(),
        false,
        &fetch,
        then(),
    )
    .asked;
    assert_eq!(asked, Asked::Nothing);
    assert_eq!(
        answering.asked.load(Ordering::Relaxed),
        0,
        "not one question"
    );
}

#[test]
fn a_registry_where_nobody_installs_from_anywhere_has_nothing_to_say() {
    let asked = ask(&three(), &Cache::none(), &MORNING_FILE).0;
    assert_eq!(asked, Asked::Nothing);
    assert_eq!(asked.warning(), None);
    assert_eq!(asked.state(), None);
}

#[test]
fn an_answer_is_used_and_remembered_and_stands_in_when_the_next_one_does_not_come() {
    let workspace = Workspace::new("remembered");
    let registry = registry_of(archive());

    let first = ask(&registry, &workspace.cache(), &MORNING_FILE).0;
    let Asked::Answered { source, state } = &first else {
        panic!("answered: {first:?}");
    };
    assert_eq!(source, "the test archive");
    assert_eq!(first.warning(), None, "an answer is not news");
    assert_eq!(first.state(), Some(*state));

    // The same answer is the same state; a different one is not.
    let again = ask(&registry, &workspace.cache(), &MORNING_FILE).0;
    assert_eq!(again.state(), first.state());
    let moved = ask(&registry, &workspace.cache(), &UPDATED_FILE).0;
    assert_ne!(moved.state(), first.state());

    // And when the archive cannot be asked, the last answer stands in -- loudly.
    let offline = ask(
        &registry,
        &workspace.cache(),
        &Served::Nothing("the mirror did not answer"),
    )
    .0;
    let Asked::Remembered { state, why, .. } = &offline else {
        panic!("remembered: {offline:?}");
    };
    assert_eq!(
        Some(*state),
        moved.state(),
        "the last answer, not the first"
    );
    assert_eq!(why, "the mirror did not answer");
    let warning = offline.warning().expect("said");
    assert!(
        warning.contains("the test archive could not be asked"),
        "{warning}"
    );
    assert!(warning.contains("the mirror did not answer"), "{warning}");
    assert!(warning.contains("security updates"), "{warning}");
}

#[test]
fn an_answer_that_does_not_verify_is_no_answer() {
    // A byte of what was signed changed: a forgery, whatever else it says.
    let forged = String::from_utf8(openpgp("trixie-updates.InRelease"))
        .expect("text")
        .replacen("Suite: stable-updates", "Suite: stable-updatez", 1)
        .into_bytes();
    let asked = ask(
        &registry_of(archive()),
        &Cache::none(),
        &Served::Bytes(forged),
    )
    .0;
    assert_eq!(asked.state(), None);
    let warning = asked.warning().expect("said");
    assert!(warning.contains("not made by it"), "{warning}");
    assert!(warning.contains("never been answered"), "{warning}");
}

#[test]
fn a_release_file_past_its_valid_until_is_no_answer() {
    // Signed, and served by a mirror after the archive said it no longer
    // stood: how an update is kept from a machine without a signature being
    // touched.
    let a_week_on = moment(1_792_000_000);
    let asked = ask_at(
        &registry_of(archive()),
        &Cache::none(),
        &MORNING_FILE,
        a_week_on,
    )
    .0;
    assert_eq!(asked.state(), None);
    let warning = asked.warning().expect("said");
    assert!(warning.contains("was good until 2026-10-14"), "{warning}");
    assert!(warning.contains("served still"), "{warning}");
}

#[test]
fn an_archive_that_cannot_say_what_to_ask_is_unknown_and_says_what_that_costs() {
    let unable = Box::leak(Box::new(TestArchive {
        asked: AtomicUsize::new(0),
        unable: Some("the base image has no keyring"),
    }));
    let asked = ask(&registry_of(unable), &Cache::none(), &MORNING_FILE).0;
    assert_eq!(asked.state(), None);
    let warning = asked.warning().expect("said");
    assert!(
        warning.contains("the base image has no keyring"),
        "{warning}"
    );
    assert!(warning.contains("never been answered"), "{warning}");
}

// --- what is remembered -------------------------------------------------

/// An index as a remembered answer names it.
fn remembered_index() -> atomos_engine::index::Index {
    atomos_engine::index::Index {
        archive: "http://deb.debian.org/debian".to_owned(),
        dists: "http://deb.debian.org/debian/dists/trixie".to_owned(),
        path: "main/binary-amd64/Packages".to_owned(),
        sha256: "ab".repeat(32),
        size: 56_620_099,
        xz_sha256: "cd".repeat(32),
        xz_size: 9_678_380,
    }
}

#[test]
fn a_build_that_cannot_ask_reads_the_indexes_the_last_answer_named() {
    // So that what was kept of them -- each package's checksum, the names a
    // step installs, the rescue shell -- is there without the network
    // (Q-084, Q-090, Q-094).
    let workspace = Workspace::new("indexes");
    let registry = registry_of(archive());
    let fetch = |served: &'static Served| {
        move |url: &str| -> Result<Vec<u8>, String> {
            match served {
                Served::File(name) => Ok(openpgp(name)),
                Served::Bytes(bytes) => Ok(bytes.clone()),
                Served::Nothing(why) => Err(format!("{url}: {why}")),
            }
        }
    };
    let heard = |served: &'static Served| {
        upstream::ask(
            &registry,
            &Rootfs::new(),
            &workspace.cache(),
            true,
            &fetch(served),
            then(),
        )
    };
    let answered = heard(&MORNING_FILE);
    assert_eq!(answered.indexes.len(), 1, "{:?}", answered.indexes);
    let offline = heard(&Served::Nothing("offline"));
    assert!(
        matches!(offline.asked, Asked::Remembered { .. }),
        "{offline:?}"
    );
    assert_eq!(offline.indexes, answered.indexes);
}

#[test]
fn a_remembered_answer_comes_back_with_its_moment() {
    let workspace = Workspace::new("moment");
    let cache = workspace.cache();
    // 2024-02-29 12:00 UTC.
    let since = UNIX_EPOCH + Duration::from_hours(474_780);
    cache
        .remember(
            "the test archive",
            &Remembered {
                state: MORNING,
                since,
                indexes: vec![remembered_index()],
            },
        )
        .expect("kept");
    assert_eq!(
        cache.remembered("the test archive"),
        Some(Remembered {
            state: MORNING,
            since,
            indexes: vec![remembered_index()],
        })
    );
    assert_eq!(cache.remembered("another archive"), None);
    assert_eq!(Cache::none().remembered("the test archive"), None);
    Cache::none()
        .remember(
            "the test archive",
            &Remembered {
                state: MORNING,
                since,
                indexes: Vec::new(),
            },
        )
        .expect("nowhere to keep it");
}

#[test]
fn the_moment_in_a_warning_is_a_date_a_person_reads() {
    let workspace = Workspace::new("date");
    let registry = registry_of(archive());
    for (seconds, expected) in [
        (1_700_000_000, "2023-11-14 22:13 UTC"),
        (1_709_208_000, "2024-02-29 12:00 UTC"),
        (0, "1970-01-01 00:00 UTC"),
    ] {
        workspace
            .cache()
            .remember(
                "the test archive",
                &Remembered {
                    state: MORNING,
                    since: UNIX_EPOCH + Duration::from_secs(seconds),
                    indexes: Vec::new(),
                },
            )
            .expect("kept");
        let warning = ask(&registry, &workspace.cache(), &Served::Nothing("offline"))
            .0
            .warning()
            .expect("said");
        assert!(warning.contains(expected), "{expected}: {warning}");
    }
}

#[test]
fn a_plan_knows_whether_any_of_its_steps_installs() {
    let config = atomos_config::parse("gw.yaml", "name: gw\n").expect("it parses");
    let installing = plan::derive(&config, &three(), &plan::Auxiliary::new()).expect("a plan");
    assert!(installing.installs());
    assert_eq!(
        installing
            .steps
            .iter()
            .map(|step| step.installs)
            .collect::<Vec<_>>(),
        [false, true, false]
    );

    let mut quiet = Registry::new();
    quiet
        .add(Box::new(Writes {
            id: "before",
            after: &[],
            installs: false,
        }))
        .expect("registers");
    let writing = plan::derive(&config, &quiet, &plan::Auxiliary::new()).expect("a plan");
    assert!(
        !writing.installs(),
        "a build that installs nothing asks nothing"
    );
}

#[test]
fn a_build_that_cannot_install_says_so_before_it_downloads_anything() {
    // §13, both paths: the first package step is where a missing sandbox used
    // to be found -- after the base image was fetched and the steps before it
    // ran. Asked first now, so this test needs no network: it never gets as far
    // as asking a registry.
    let config = atomos_config::parse("gw.yaml", "name: gw\n").expect("it parses");
    let started = std::time::Instant::now();
    let Err(error) = atomos_engine::build::assemble(
        &config,
        &three(),
        &Sources::new("/nonexistent"),
        &atomos_modulekit::sandbox::Refusing,
        &Cache::none(),
        &atomos_engine::material::Given::new(),
        &atomos_engine::progress::Silent,
    ) else {
        panic!("a build that installs packages with no sandbox cannot succeed");
    };
    let said = atomos_modulekit::said(&error);
    assert!(said.contains("sandbox"), "{said}");
    assert!(said.contains("installs packages"), "{said}");
    assert!(
        started.elapsed() < std::time::Duration::from_secs(5),
        "and it took no registry's time to say so"
    );
}

#[test]
fn an_answer_the_cache_cannot_keep_is_said() {
    // A later build that cannot ask would have nothing to fall back on, and
    // that has a reason somebody should see (§6a).
    use std::os::unix::fs::PermissionsExt as _;

    let workspace = Workspace::new("unkept-answer");
    let cache = workspace.cache();
    let steps = workspace.0.join("steps");
    std::fs::set_permissions(&steps, std::fs::Permissions::from_mode(0o500))
        .expect("a directory the cache cannot write into");
    let registry = registry_of(archive());

    let (asked, unkept) = ask(&registry, &cache, &MORNING_FILE);
    std::fs::set_permissions(&steps, std::fs::Permissions::from_mode(0o700))
        .expect("and back, so the workspace can go");
    assert!(matches!(asked, Asked::Answered { .. }), "{asked:?}");
    let unkept = unkept.expect("said");
    assert!(
        unkept.summary.contains("for a build that cannot ask"),
        "{unkept:?}"
    );
}

/// A moment, as the seconds since 1970 that OpenPGP and Debian count in.
fn moment(seconds: u64) -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(seconds)
}

#[test]
fn indexes_apt_kept_hold_the_state_established_only_while_they_say_it() {
    // Q-117: what a step installs from without refreshing is apt's kept
    // release files, held to the state this build verified from the archive.
    let workspace = Workspace::new("established");
    let registry = registry_of(archive());
    let fetch = |_: &str| -> Result<Vec<u8>, String> { Ok(openpgp("trixie-updates.InRelease")) };
    let heard = upstream::ask(
        &registry,
        &Rootfs::new(),
        &workspace.cache(),
        true,
        &fetch,
        then(),
    );
    let established = heard.established.expect("an answer establishes a state");

    let lists = workspace.0.join("lists");
    std::fs::create_dir_all(&lists).expect("a directory");
    assert!(!established.held_by(&lists), "nothing kept, nothing held");
    // Kept as apt keeps it: the address without its scheme, the slashes made
    // underscores.
    let kept = lists.join("archive_dists_trixie_InRelease");
    std::fs::write(&kept, openpgp("trixie-updates.InRelease")).expect("written");
    assert!(established.held_by(&lists), "the same release file");
    std::fs::write(&kept, openpgp("trixie-security.InRelease")).expect("written");
    assert!(
        !established.held_by(&lists),
        "a release file of another state"
    );
    std::fs::write(&kept, b"not signed").expect("written");
    assert!(!established.held_by(&lists), "one that does not verify");

    // An archive that could not be asked establishes nothing, even where an
    // earlier answer stands in for it.
    let silent = |_: &str| -> Result<Vec<u8>, String> { Err("down".to_owned()) };
    let remembered = upstream::ask(
        &registry,
        &Rootfs::new(),
        &workspace.cache(),
        true,
        &silent,
        then(),
    );
    assert!(matches!(remembered.asked, Asked::Remembered { .. }));
    assert!(remembered.established.is_none());
}

/// A module whose step asks whether the package indexes are this build's --
/// what the apt module does before it decides whether to refresh them.
struct Refreshes {
    id: &'static str,
    after: &'static [&'static str],
    answers: &'static std::sync::Mutex<Vec<bool>>,
}

impl Module for Refreshes {
    fn id(&self) -> &'static str {
        self.id
    }
    fn cache_epoch(&self) -> u64 {
        1
    }
    fn installs_packages(&self) -> bool {
        true
    }
    fn after(&self) -> &'static [&'static str] {
        self.after
    }
    fn steps(
        &self,
        _: &atomos_config::Config,
        _: &atomos_modulekit::Generated,
    ) -> Result<Vec<Step>, atomos_modulekit::Error> {
        Ok(vec![
            Step::new(self.id, format!("install for {}", self.id))
                .writes_anything()
                .installs(vec![self.id.to_owned()]),
        ])
    }
    fn run(&self, _: &Step, build: &mut Build<'_>) -> Result<(), atomos_modulekit::Error> {
        let current = build.sandbox.indexes_current();
        self.answers.lock().expect("held by nobody").push(current);
        let _ = build
            .sandbox
            .run(build.image, &[], &std::collections::BTreeMap::new());
        Ok(())
    }
}

/// A sandbox that runs nothing, and keeps its indexes in a directory.
struct Keeping(std::path::PathBuf);

impl atomos_modulekit::Sandbox for Keeping {
    fn run(
        &self,
        _: &mut Rootfs,
        _: &[Vec<String>],
        _: &std::collections::BTreeMap<String, String>,
    ) -> Result<(), atomos_modulekit::sandbox::Refusal> {
        Ok(())
    }
    fn kept_indexes(&self) -> Option<std::path::PathBuf> {
        Some(self.0.clone())
    }
}

#[test]
fn every_step_finds_the_indexes_current_while_they_say_the_state_the_build_verified() {
    let workspace = Workspace::new("refreshed");
    let fetch = |_: &str| -> Result<Vec<u8>, String> { Ok(openpgp("trixie-updates.InRelease")) };
    let established = upstream::ask(
        &registry_of(archive()),
        &Rootfs::new(),
        &workspace.cache(),
        true,
        &fetch,
        then(),
    )
    .established
    .expect("established");
    let lists = workspace.0.join("lists");
    std::fs::create_dir_all(&lists).expect("a directory");
    let kept = lists.join("archive_dists_trixie_InRelease");

    // The build put the ones it verified where apt reads them before any
    // step ran (§15.5): every step finds them current while they hold that
    // state, the first as much as the second, and none while they do not.
    for holds in [true, false] {
        let answers: &'static std::sync::Mutex<Vec<bool>> =
            Box::leak(Box::new(std::sync::Mutex::new(Vec::new())));
        let mut registry = Registry::new();
        for (id, after) in [("first", &[][..]), ("second", &["first"][..])] {
            registry
                .add(Box::new(Refreshes {
                    id,
                    after: Box::leak(after.to_vec().into_boxed_slice()),
                    answers,
                }))
                .expect("registers");
        }
        std::fs::write(
            &kept,
            openpgp(if holds {
                "trixie-updates.InRelease"
            } else {
                "trixie-security.InRelease"
            }),
        )
        .expect("written");
        let config = atomos_config::parse("gw.yaml", "name: gw\n").expect("it parses");
        let plan = plan::derive(&config, &registry, &plan::Auxiliary::new()).expect("a plan");
        run::watched(
            &plan,
            &registry,
            &mut Rootfs::new(),
            &Sources::new("/nonexistent"),
            (&Keeping(lists.clone()), Some(&established)),
            &Cache::none(),
            &atomos_engine::progress::Silent,
        )
        .expect("it runs");
        let answered = answers.lock().expect("held by nobody").clone();
        assert_eq!(answered, [holds, holds], "holds: {holds}");
    }
}

/// The SHA-256 of `bytes`, in hex.
fn sha256(bytes: &[u8]) -> String {
    use sha2::Digest as _;
    use std::fmt::Write as _;
    sha2::Sha256::digest(bytes)
        .iter()
        .fold(String::with_capacity(64), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        })
}

#[test]
fn the_build_puts_what_it_verified_where_apt_reads_it() {
    // §15.5: apt does not ask the archive. The release file the build
    // verified, and each index it names in its xz form, go where apt reads
    // them, under the names it gives them; another form of an index goes, so
    // that apt reads this one; an index there already is not fetched again.
    let workspace = Workspace::new("kept-lists");
    let release = openpgp("trixie-updates.InRelease");
    let served = release.clone();
    let established = upstream::ask(
        &registry_of(archive()),
        &Rootfs::new(),
        &workspace.cache(),
        true,
        &move |_: &str| -> Result<Vec<u8>, String> { Ok(served.clone()) },
        then(),
    )
    .established
    .expect("established");
    let packed = b"an index, compressed".to_vec();
    let index = atomos_engine::index::Index {
        archive: "test://archive".to_owned(),
        dists: "test://archive/dists/trixie".to_owned(),
        path: "main/binary-amd64/Packages".to_owned(),
        sha256: sha256(b"an index"),
        size: 8,
        xz_sha256: sha256(&packed),
        xz_size: packed.len() as u64,
    };
    let lists = workspace.0.join("lists");
    std::fs::create_dir_all(&lists).expect("a directory");
    let stem = lists.join("archive_dists_trixie_main_binary-amd64_Packages");
    for other in ["", ".lz4"] {
        std::fs::write(format!("{}{other}", stem.display()), b"apt's own").expect("written");
    }

    let asked = std::sync::Mutex::new(Vec::new());
    let fetch = |url: &str| -> Result<Vec<u8>, String> {
        asked.lock().expect("held by nobody").push(url.to_owned());
        Ok(packed.clone())
    };
    established
        .keep(&lists, std::slice::from_ref(&index), &fetch)
        .expect("kept");
    assert_eq!(
        std::fs::read(lists.join("archive_dists_trixie_InRelease")).expect("the release file"),
        release
    );
    assert_eq!(
        std::fs::read(format!("{}.xz", stem.display())).expect("the index"),
        packed
    );
    for other in ["", ".lz4"] {
        assert!(
            !std::path::Path::new(&format!("{}{other}", stem.display())).exists(),
            "{other:?} is gone"
        );
    }
    assert!(established.held_by(&lists), "and they are the state");
    assert_eq!(
        asked.lock().expect("held by nobody").as_slice(),
        [format!(
            "test://archive/dists/trixie/main/binary-amd64/by-hash/SHA256/{}",
            index.xz_sha256
        )]
    );

    // Again: the index is there with the bytes named, and nothing is fetched.
    established
        .keep(&lists, std::slice::from_ref(&index), &fetch)
        .expect("kept");
    assert_eq!(asked.lock().expect("held by nobody").len(), 1);

    // An index that comes back as other bytes than the ones named is not
    // kept, and says so.
    std::fs::remove_file(format!("{}.xz", stem.display())).expect("removed");
    let refused = established
        .keep(&lists, std::slice::from_ref(&index), &|_: &str| {
            Ok(b"something else".to_vec())
        })
        .expect_err("refused");
    assert!(
        refused.contains("is not the file its release file names"),
        "{refused}"
    );
    assert!(!std::path::Path::new(&format!("{}.xz", stem.display())).exists());
}
