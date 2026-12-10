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
            Step::new(
                self.id,
                format!("write {}", self.id),
                atomos_modulekit::Limit::minutes(1),
            )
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
    /// The fixture of the keys it is signed with.
    keyring: &'static str,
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
                    keyring: openpgp(self.keyring),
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
        keyring: "debian-archive-keyring.pgp",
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
    let fetch = |url: &str| -> Result<Vec<u8>, upstream::Unfetched> {
        assert!(url.starts_with("test://archive/"), "{url}");
        match served {
            Served::File(name) => Ok(openpgp(name)),
            Served::Bytes(bytes) => Ok(bytes.clone()),
            Served::Nothing(why) => Err(unfetched(url, why)),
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
fn the_moment_is_the_date_of_the_release_s_own_suite() {
    // Q-277, as the owner confirmed on 2026-12-09: the date of the release
    // file of the one Debian release atomos builds on -- here the test
    // archive's `dists/trixie` -- whatever it says of its validity. Served
    // trixie's own file, 2026-09-12 07:55:41; served one signed to stay
    // valid in its place, that one's date, as it is the suite's file then.
    let main = ask(
        &registry_of(archive()),
        &Cache::none(),
        &Served::File("trixie.InRelease"),
    )
    .0;
    assert_eq!(main.epoch(), Some(1_789_199_741));
    let resigned = ask(&registry_of(archive()), &Cache::none(), &UPDATED_FILE).0;
    assert_eq!(resigned.epoch(), Some(1_791_360_153));
    assert_ne!(main.state(), resigned.state(), "the date is in the state");
}

#[test]
fn a_build_that_installs_nothing_asks_nothing() {
    let answering = archive();
    let fetch = |_: &str| -> Result<Vec<u8>, upstream::Unfetched> { panic!("not one request") };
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
    let Asked::Answered { source, state, .. } = &first else {
        panic!("answered: {first:?}");
    };
    assert_eq!(source, "the test archive");
    // Its moment, the release file's own date (Q-277): 2026-10-07 08:09:22.
    assert_eq!(first.epoch(), Some(1_791_360_562));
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
    // With the moment it carried: the remembered state is stamped as the
    // answered one was, 2026-10-07 08:02:33, never as of today.
    assert_eq!(offline.epoch(), Some(1_791_360_153));
    assert_eq!(offline.epoch(), moved.epoch());
    assert_eq!(
        why,
        "test://archive/dists/trixie/InRelease: the mirror did not answer"
    );
    let warning = offline.warning().expect("said");
    assert_eq!(warning.id(), "archive-not-asked");
    let warning = warning.text;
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
    assert_eq!(warning.id(), "archive-never-answered");
    let warning = warning.text;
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
    let warning = asked.warning().expect("said").text;
    assert!(warning.contains("was good until 2026-10-14"), "{warning}");
    assert!(warning.contains("served still"), "{warning}");
}

#[test]
fn a_release_file_signed_well_and_dated_wrong_is_no_answer() {
    // Signed by the crafted test key at its making, read a minute after:
    // dated a day on, not dated, and good until a date that does not read.
    let signer = Box::leak(Box::new(TestArchive {
        asked: AtomicUsize::new(0),
        unable: None,
        keyring: "test-signer.pgp",
    }));
    let a_minute_on = moment(1_767_225_660);
    for (file, said) in [
        (
            "test-release-ahead.txt",
            "is dated 2026-01-02 00:00 UTC, which has not come yet",
        ),
        ("test-release-undated.txt", "has no date that reads as one"),
        (
            "test-release-unread.txt",
            "says it is good until a date that does not read",
        ),
    ] {
        let asked = ask_at(
            &registry_of(signer),
            &Cache::none(),
            &Served::File(file),
            a_minute_on,
        )
        .0;
        assert_eq!(asked.state(), None, "{file}");
        let warning = asked.warning().expect("said").text;
        assert!(warning.contains(said), "{file}: {warning}");
    }
}

#[test]
fn a_release_file_past_what_one_is_is_no_answer_and_not_read() {
    let large = vec![b'x'; usize::try_from(upstream::LARGEST_RELEASE).expect("small") + 1];
    let asked = ask(
        &registry_of(archive()),
        &Cache::none(),
        &Served::Bytes(large),
    )
    .0;
    assert_eq!(asked.state(), None);
    let warning = asked.warning().expect("said").text;
    assert!(
        warning.contains("bytes, past what a release file is"),
        "{warning}"
    );
}

#[test]
fn an_archive_that_cannot_say_what_to_ask_is_unknown_and_says_what_that_costs() {
    let unable = Box::leak(Box::new(TestArchive {
        asked: AtomicUsize::new(0),
        unable: Some("the base image has no keyring"),
        keyring: "debian-archive-keyring.pgp",
    }));
    let asked = ask(&registry_of(unable), &Cache::none(), &MORNING_FILE).0;
    assert_eq!(asked.state(), None);
    let warning = asked.warning().expect("said").text;
    assert!(
        warning.contains("the base image has no keyring"),
        "{warning}"
    );
    assert!(warning.contains("never been answered"), "{warning}");
}

#[test]
fn keys_that_do_not_read_are_no_answer_and_are_said() {
    let unreadable = Box::leak(Box::new(TestArchive {
        asked: AtomicUsize::new(0),
        unable: None,
        keyring: "test-release-undated.txt",
    }));
    let asked = ask(&registry_of(unreadable), &Cache::none(), &MORNING_FILE).0;
    assert_eq!(asked.state(), None);
    let warning = asked.warning().expect("said").text;
    assert!(
        warning.contains("the keys the base image trusts could not be read: "),
        "{warning}"
    );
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

/// trixie's release file as a remembered answer names it, verified.
fn trixie_verified() -> Vec<upstream::ReleaseFile> {
    vec![upstream::ReleaseFile {
        url: "http://deb.debian.org/debian/dists/trixie/InRelease".to_owned(),
        date: 1_791_360_562,
        indexes: vec![upstream::Named {
            path: "main/binary-amd64/Packages".to_owned(),
            sha256: Some("ab".repeat(32)),
            size: Some(56_620_099),
        }],
        snapshot: None,
    }]
}

#[test]
fn a_build_that_cannot_ask_reads_the_indexes_the_last_answer_named() {
    // So that what was kept of them -- each package's checksum, the names a
    // step installs, the rescue shell -- is there without the network
    // (Q-084, Q-090, Q-094).
    let workspace = Workspace::new("indexes");
    let registry = registry_of(archive());
    let fetch = |served: &'static Served| {
        move |url: &str| -> Result<Vec<u8>, upstream::Unfetched> {
            match served {
                Served::File(name) => Ok(openpgp(name)),
                Served::Bytes(bytes) => Ok(bytes.clone()),
                Served::Nothing(why) => Err(unfetched(url, why)),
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
                releases: trixie_verified(),
                since,
                indexes: vec![remembered_index()],
            },
        )
        .expect("kept");
    assert_eq!(
        cache.remembered("the test archive"),
        Some(Remembered {
            state: MORNING,
            releases: trixie_verified(),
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
                releases: trixie_verified(),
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
                    releases: Vec::new(),
                    since: UNIX_EPOCH + Duration::from_secs(seconds),
                    indexes: Vec::new(),
                },
            )
            .expect("kept");
        let warning = ask(&registry, &workspace.cache(), &Served::Nothing("offline"))
            .0
            .warning()
            .expect("said")
            .text;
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
    let fetch = |_: &str| -> Result<Vec<u8>, upstream::Unfetched> {
        Ok(openpgp("trixie-updates.InRelease"))
    };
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
    let silent =
        |url: &str| -> Result<Vec<u8>, upstream::Unfetched> { Err(unfetched(url, "down")) };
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

/// What fetching `url` says when it gets nothing, in `words`.
fn unfetched(url: &str, words: &str) -> upstream::Unfetched {
    atomos_oci::archive::Error::Unfetched {
        url: url.to_owned(),
        why: words.to_owned(),
    }
    .into()
}

/// The SHA-256 of `bytes`, in hex.
fn sha256(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    openssl::sha::sha256(bytes)
        .iter()
        .fold(String::with_capacity(64), |mut out, byte| {
            let _ = write!(out, "{byte:02x}");
            out
        })
}

/// What a build established of the test archive serving `release`, with
/// `workspace`'s cache, and an index of it whose xz form is `packed`.
fn established(
    workspace: &Workspace,
    release: &[u8],
    packed: &[u8],
) -> (upstream::Established, atomos_engine::index::Index) {
    let served = release.to_vec();
    let established = upstream::ask(
        &registry_of(archive()),
        &Rootfs::new(),
        &workspace.cache(),
        true,
        &move |_: &str| -> Result<Vec<u8>, upstream::Unfetched> { Ok(served.clone()) },
        then(),
    )
    .established
    .expect("established");
    let index = atomos_engine::index::Index {
        archive: "test://archive".to_owned(),
        dists: "test://archive/dists/trixie".to_owned(),
        path: "main/binary-amd64/Packages".to_owned(),
        sha256: sha256(b"an index"),
        size: 8,
        xz_sha256: sha256(packed),
        xz_size: packed.len() as u64,
    };
    (established, index)
}

#[test]
fn the_build_puts_what_it_verified_where_apt_reads_it() {
    // §15.5: apt does not ask the archive. The release file the build
    // verified, and each index it names in its xz form, go where apt reads
    // them, under the names it gives them; another form of an index goes, so
    // that apt reads this one; an index there already is not fetched again.
    let workspace = Workspace::new("kept-lists");
    let release = openpgp("trixie-updates.InRelease");
    let packed = b"an index, compressed".to_vec();
    let (established, index) = established(&workspace, &release, &packed);
    let lists = workspace.0.join("lists");
    std::fs::create_dir_all(&lists).expect("a directory");
    let stem = lists.join("archive_dists_trixie_main_binary-amd64_Packages");
    for other in ["", ".lz4"] {
        std::fs::write(format!("{}{other}", stem.display()), b"apt's own").expect("written");
    }

    let asked = std::sync::Mutex::new(Vec::new());
    let fetch = |url: &str| -> Result<Vec<u8>, upstream::Unfetched> {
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
        .expect_err("refused")
        .to_string();
    assert!(
        refused.contains("is not the file its release file names"),
        "{refused}"
    );
    assert!(!std::path::Path::new(&format!("{}.xz", stem.display())).exists());
}

#[test]
fn what_cannot_be_put_where_apt_reads_it_is_refused_naming_its_path() {
    // Another form of the index that cannot be taken away, lists that cannot
    // be made, and a release file that cannot be written.
    let workspace = Workspace::new("unkept-lists");
    let packed = b"an index, compressed".to_vec();
    let (established, index) =
        established(&workspace, &openpgp("trixie-updates.InRelease"), &packed);
    let fetch = |_: &str| -> Result<Vec<u8>, upstream::Unfetched> { Ok(packed.clone()) };
    let lists = workspace.0.join("lists");
    let stem = lists.join("archive_dists_trixie_main_binary-amd64_Packages");
    let gz = format!("{}.gz", stem.display());
    std::fs::create_dir_all(format!("{gz}/inside")).expect("a directory");
    let unremoved = established
        .keep(&lists, std::slice::from_ref(&index), &fetch)
        .expect_err("not taken away")
        .to_string();
    assert!(unremoved.starts_with(&gz), "{unremoved}");
    let file = workspace.0.join("a-file");
    std::fs::write(&file, b"").expect("written");
    let unmade = established
        .keep(&file.join("lists"), &[], &fetch)
        .expect_err("no directory")
        .to_string();
    assert!(
        unmade.starts_with(&file.join("lists").display().to_string()),
        "{unmade}"
    );
    let blocked = workspace.0.join("blocked");
    let taken = blocked.join("archive_dists_trixie_InRelease");
    std::fs::create_dir_all(taken.join("inside")).expect("a directory");
    let unwritten = established
        .keep(&blocked, &[], &fetch)
        .expect_err("not written")
        .to_string();
    assert!(
        unwritten.starts_with(&taken.display().to_string()),
        "{unwritten}"
    );
}
