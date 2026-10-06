// SPDX-License-Identifier: Apache-2.0

//! The state of the archive a build installs from (Q-079, Q-082).
//!
//! What has to hold, in the order a person would ask about it: a security
//! update re-runs the first step that installs packages and everything after
//! it, and nothing before it; a build that cannot ask uses the last answer and
//! says so; a build that never got an answer neither serves nor keeps what
//! depends on one; and a build that installs nothing asks nothing.

use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, UNIX_EPOCH};

use atomos_engine::keys::Key;
use atomos_engine::store::{Cache, Remembered};
use atomos_engine::upstream::{self, Asked};
use atomos_engine::{plan, run};
use atomos_modulekit::upstream::State;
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
    let config = atomos_config::parse("gw.yaml", "schema: 2\nname: gw\n").expect("it parses");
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

/// A module that installs from an outside and answers as it is told to,
/// counting how often it was asked.
struct Archive {
    answer: Mutex<State>,
    asked: AtomicUsize,
}

impl Archive {
    fn answering(state: State) -> Self {
        Self {
            answer: Mutex::new(state),
            asked: AtomicUsize::new(0),
        }
    }
}

impl Module for &'static Archive {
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
            state: self.answer.lock().expect("not poisoned").clone(),
        })
    }
}

fn registry_of(archive: &'static Archive) -> Registry {
    let mut registry = Registry::new();
    registry.add(Box::new(archive)).expect("registers");
    registry
}

fn archive(state: State) -> &'static Archive {
    Box::leak(Box::new(Archive::answering(state)))
}

#[test]
fn a_build_that_installs_nothing_asks_nothing() {
    let answering = archive(State::Known(MORNING));
    let asked = upstream::ask(
        &registry_of(answering),
        &Rootfs::new(),
        &Cache::none(),
        false,
    )
    .0;
    assert_eq!(asked, Asked::Nothing);
    assert_eq!(
        answering.asked.load(Ordering::Relaxed),
        0,
        "not one request"
    );
}

#[test]
fn a_registry_where_nobody_installs_from_anywhere_has_nothing_to_say() {
    let asked = upstream::ask(&three(), &Rootfs::new(), &Cache::none(), true).0;
    assert_eq!(asked, Asked::Nothing);
    assert_eq!(asked.warning(), None);
    assert_eq!(asked.state(), None);
}

#[test]
fn an_answer_is_used_and_remembered_and_stands_in_when_the_next_one_does_not_come() {
    let workspace = Workspace::new("remembered");
    let answering = archive(State::Known(MORNING));
    let registry = registry_of(answering);

    let first = upstream::ask(&registry, &Rootfs::new(), &workspace.cache(), true).0;
    let Asked::Answered { source, state } = &first else {
        panic!("answered: {first:?}");
    };
    assert_eq!(source, "the test archive");
    assert_eq!(first.warning(), None, "an answer is not news");
    assert_eq!(first.state(), Some(*state));

    // The same answer is the same state; a different one is not.
    let again = upstream::ask(&registry, &Rootfs::new(), &workspace.cache(), true).0;
    assert_eq!(again.state(), first.state());
    *answering.answer.lock().expect("not poisoned") = State::Known(AFTER_AN_UPDATE);
    let moved = upstream::ask(&registry, &Rootfs::new(), &workspace.cache(), true).0;
    assert_ne!(moved.state(), first.state());

    // And when the archive cannot be asked, the last answer stands in -- loudly.
    *answering.answer.lock().expect("not poisoned") =
        State::Unknown("the mirror did not answer".to_owned());
    let offline = upstream::ask(&registry, &Rootfs::new(), &workspace.cache(), true).0;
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
fn an_archive_never_answered_is_unknown_and_says_what_that_costs() {
    let registry = registry_of(archive(State::Unknown(
        "the signature does not verify".to_owned(),
    )));
    let asked = upstream::ask(&registry, &Rootfs::new(), &Cache::none(), true).0;
    assert_eq!(asked.state(), None);
    let warning = asked.warning().expect("said");
    assert!(
        warning.contains("the signature does not verify"),
        "{warning}"
    );
    assert!(warning.contains("never been answered"), "{warning}");
}

// --- what is remembered -------------------------------------------------

#[test]
fn a_remembered_answer_comes_back_with_its_moment() {
    let workspace = Workspace::new("moment");
    let cache = workspace.cache();
    // 2024-02-29 12:00 UTC.
    let since = UNIX_EPOCH + Duration::from_hours(474_780);
    cache
        .remember(
            "the test archive",
            Remembered {
                state: MORNING,
                since,
            },
        )
        .expect("kept");
    assert_eq!(
        cache.remembered("the test archive"),
        Some(Remembered {
            state: MORNING,
            since
        })
    );
    assert_eq!(cache.remembered("another archive"), None);
    assert_eq!(Cache::none().remembered("the test archive"), None);
    Cache::none()
        .remember(
            "the test archive",
            Remembered {
                state: MORNING,
                since,
            },
        )
        .expect("nowhere to keep it");
}

#[test]
fn the_moment_in_a_warning_is_a_date_a_person_reads() {
    let workspace = Workspace::new("date");
    let registry = registry_of(archive(State::Unknown("offline".to_owned())));
    for (seconds, expected) in [
        (1_700_000_000, "2023-11-14 22:13 UTC"),
        (1_709_208_000, "2024-02-29 12:00 UTC"),
        (0, "1970-01-01 00:00 UTC"),
    ] {
        workspace
            .cache()
            .remember(
                "the test archive",
                Remembered {
                    state: MORNING,
                    since: UNIX_EPOCH + Duration::from_secs(seconds),
                },
            )
            .expect("kept");
        let warning = upstream::ask(&registry, &Rootfs::new(), &workspace.cache(), true)
            .0
            .warning()
            .expect("said");
        assert!(warning.contains(expected), "{expected}: {warning}");
    }
}

#[test]
fn a_plan_knows_whether_any_of_its_steps_installs() {
    let config = atomos_config::parse("gw.yaml", "schema: 2\nname: gw\n").expect("it parses");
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
    let config = atomos_config::parse("gw.yaml", "schema: 2\nname: gw\n").expect("it parses");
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
    let registry = registry_of(archive(State::Known(MORNING)));

    let (asked, unkept) = upstream::ask(&registry, &Rootfs::new(), &cache, true);
    std::fs::set_permissions(&steps, std::fs::Permissions::from_mode(0o700))
        .expect("and back, so the workspace can go");
    assert!(matches!(asked, Asked::Answered { .. }), "{asked:?}");
    let unkept = unkept.expect("said");
    assert!(
        unkept.summary.contains("for a build that cannot ask"),
        "{unkept:?}"
    );
}
