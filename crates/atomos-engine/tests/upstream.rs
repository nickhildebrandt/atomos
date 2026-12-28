// SPDX-License-Identifier: Apache-2.0

//! The state of the archive a build installs from (Q-079, Q-082).
//!
//! What has to hold, in the order a person would ask about it: a security
//! update re-runs the first step that installs packages and everything after
//! it, and nothing before it; a build that cannot ask uses the last answer and
//! says so; a build that never got an answer neither serves nor keeps what
//! depends on one; and a build that installs nothing asks nothing.

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use atomos_engine::keys::Key;
use atomos_engine::mirror::Mirrors;
use atomos_engine::miss::{Miss, Outcome};
use atomos_engine::store::{Cache, Remembered, Unstored};
use atomos_engine::upstream::{self, Asked};
use atomos_engine::{plan, run};
use atomos_modulekit::module::Module;
use atomos_modulekit::registry::Registry;
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::sources::Sources;
use atomos_modulekit::upstream::{Archive, Release, Upstream};
use tempfile::TempDir;

use common::modules::Writes;

/// Three steps, the middle one installing packages: what a security update
/// should re-run is the middle one and the last, and not the first.
fn three() -> Registry {
    Registry::new(
        vec![
            Box::new(Writes {
                id: "before",
                after: &[],
            }),
            Box::new(Writes {
                id: "installs",
                after: &["before"],
            }),
            Box::new(Writes {
                id: "after",
                after: &["installs"],
            }),
        ],
        |id| atomos_modulekit::registry::Derived::new([1; 32], id.word() == "installs"),
    )
    .expect("registers")
}

fn build(registry: &Registry, cache: &Cache) -> run::Report {
    let config = common::config("");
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
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

const MORNING: [u8; 32] = [1; 32];
const AFTER_AN_UPDATE: [u8; 32] = [2; 32];

// --- what is kept where -------------------------------------------------

#[test]
fn a_security_update_reruns_the_first_step_that_installs_and_everything_after() {
    let workspace = common::directory("update");
    let registry = three();
    build(
        &registry,
        &common::cache(workspace.path()).beyond(Some(MORNING)),
    );

    let same = build(
        &registry,
        &common::cache(workspace.path()).beyond(Some(MORNING)),
    );
    assert_eq!(same.ran, Vec::<String>::new(), "nothing changed: {same:?}");

    let updated = build(
        &registry,
        &common::cache(workspace.path()).beyond(Some(AFTER_AN_UPDATE)),
    );
    assert_eq!(updated.reused, ["write before"], "before it, nothing moves");
    assert_eq!(
        updated.ran,
        ["write installs", "write after"],
        "the step that installs and everything built on it"
    );
    // The run knows no more than that the cache held no result: the record
    // of the build before says the archive moved (Q-312).
    assert_eq!(
        updated.outcomes,
        [
            Outcome::FromTheCache,
            Outcome::Ran(Miss::Absent),
            Outcome::Ran(Miss::AfterPackages)
        ]
    );
}

#[test]
fn an_unknown_state_neither_serves_nor_keeps_what_depends_on_it() {
    let workspace = common::directory("unknown");
    let registry = three();
    build(
        &registry,
        &common::cache(workspace.path()).beyond(Some(MORNING)),
    );

    let unknown = build(&registry, &common::cache(workspace.path()).beyond(None));
    assert_eq!(unknown.reused, ["write before"]);
    assert_eq!(unknown.ran, ["write installs", "write after"]);
    let unkept: Vec<&str> = unknown
        .unstored
        .iter()
        .map(|unstored| unstored.summary.as_str())
        .collect();
    assert_eq!(unkept, ["write installs", "write after"]);
    assert_eq!(
        unknown.outcomes,
        [
            Outcome::FromTheCache,
            Outcome::Ran(Miss::ArchiveUnknown),
            Outcome::Ran(Miss::AfterPackages)
        ],
        "the step past the packages is kept under a state nobody knows"
    );
    assert!(
        unknown.unstored[0].why.contains("state of the archive"),
        "{unknown:?}"
    );

    // And nothing it ran was kept under a state it did not have.
    let again = build(
        &registry,
        &common::cache(workspace.path()).beyond(Some(MORNING)),
    );
    assert_eq!(again.ran, Vec::<String>::new());
}

#[test]
fn a_build_that_asked_nothing_keeps_everything_under_its_key_alone() {
    let cache = Cache::none();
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
    let workspace = common::directory("evicted");
    let registry = three();
    build(&registry, &common::cache(workspace.path()));

    let installs = stored(&workspace)
        .into_iter()
        .find(|entry| {
            let bytes = std::fs::read(entry).expect("readable");
            let says = |what: &[u8]| bytes.windows(what.len()).any(|window| window == what);
            says(b"etc/installs") && !says(b"etc/after")
        })
        .expect("the installing step's result was kept");
    std::fs::remove_file(installs).expect("evicted");

    let again = build(&registry, &common::cache(workspace.path()));
    assert_eq!(again.reused, ["write before"], "before it, nothing moves");
    assert_eq!(again.ran, ["write installs", "write after"]);
    assert_eq!(
        again.outcomes,
        [
            Outcome::FromTheCache,
            Outcome::Ran(Miss::Absent),
            Outcome::Ran(Miss::AfterPackages)
        ]
    );

    // Told to be fresh, the cache is not asked at all.
    let fresh = build(
        &registry,
        &Cache::at(workspace.path())
            .map(Cache::fresh)
            .expect("a usable cache"),
    );
    assert_eq!(fresh.outcomes, [const { Outcome::Ran(Miss::Unasked) }; 3]);
}

/// Every entry in a directory's step store.
fn stored(workspace: &TempDir) -> Vec<std::path::PathBuf> {
    let mut found = Vec::new();
    let mut pending = vec![workspace.path().join("steps")];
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
    /// The suite whose release file it asks for: `trixie`, or what a
    /// fixture of another suite is signed as.
    suite: &'static str,
}

impl Module for &'static TestArchive {
    fn id(&self) -> atomos_modulekit::module::ModuleId {
        atomos_modulekit::module::ModuleId::new("archive")
    }
    fn upstream(&self) -> Option<Upstream> {
        // Ordering: Relaxed -- a count whose own value is all that is read; no other data is
        // published through it.
        self.asked.fetch_add(1, Ordering::Relaxed);
        Some(Upstream {
            source: "the test archive".to_owned(),
            asking: match self.unable {
                Some(why) => Err(why.to_owned()),
                None => Ok(Archive {
                    keyring: openpgp(self.keyring),
                    releases: vec![Release {
                        path: format!("debian/dists/{}/InRelease", self.suite),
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
    if name == "debian-archive-keyring.pgp" {
        return common::debian_keyring();
    }
    std::fs::read(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("tests/fixtures/openpgp")
            .join(name),
    )
    .expect("a fixture")
}

fn registry_of(archive: &'static TestArchive) -> Registry {
    Registry::new(vec![Box::new(archive)], |_| {
        atomos_modulekit::registry::Derived::new([1; 32], true)
    })
    .expect("registers")
}

fn archive() -> &'static TestArchive {
    of_suite("trixie")
}

/// The test archive, asking for the release file of `suite`.
fn of_suite(suite: &'static str) -> &'static TestArchive {
    Box::leak(Box::new(TestArchive {
        asked: AtomicUsize::new(0),
        unable: None,
        keyring: "debian-archive-keyring.pgp",
        suite,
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

/// Ask, with the archive serving this: what was found out, and an answer the
/// cache could not keep.
fn ask(registry: &Registry, cache: &Cache, served: &Served) -> (Asked, Option<Unstored>) {
    ask_at(registry, cache, served, common::then())
}

fn ask_at(
    registry: &Registry,
    cache: &Cache,
    served: &Served,
    now: SystemTime,
) -> (Asked, Option<Unstored>) {
    let fetch = |url: &str| -> Result<Vec<u8>, upstream::Unfetched> {
        assert!(
            url.starts_with("http://deb.debian.org/debian/dists/"),
            "{url}"
        );
        serving(served, url)
    };
    let heard = upstream::ask(
        (registry, cache),
        true,
        (&Mirrors::network(), &[]),
        &fetch,
        now,
    );
    (heard.asked, heard.unkept)
}

/// What `served` answers for `url`.
fn serving(served: &Served, url: &str) -> Result<Vec<u8>, upstream::Unfetched> {
    match served {
        Served::File(name) => Ok(openpgp(name)),
        Served::Bytes(bytes) => Ok(bytes.clone()),
        Served::Nothing(why) => Err(unfetched(url, why)),
    }
}

/// The morning's archive, and the archive after a point release: two
/// release files of trixie that say different things, the second newer.
const MORNING_FILE: Served = Served::File("trixie-2026-07-11.InRelease");
const UPDATED_FILE: Served = Served::File("trixie.InRelease");

#[test]
fn the_moment_is_the_date_of_the_release_s_own_suite() {
    // Q-277, as the owner confirmed on 2026-12-09: the date of the release
    // file of the one Debian release atomos builds on -- here the test
    // archive's `dists/trixie`. Served trixie's file of 2026-09-12
    // 07:55:41, that date; served the one of the point release before,
    // 2026-07-11 09:02:23, that one's.
    let main = ask(&registry_of(archive()), &Cache::none(), &UPDATED_FILE).0;
    assert_eq!(main.epoch(), Some(1_789_199_741));
    let before = ask(&registry_of(archive()), &Cache::none(), &MORNING_FILE).0;
    assert_eq!(before.epoch(), Some(1_783_760_543));
    assert_ne!(main.state(), before.state(), "the date is in the state");
}

#[test]
fn a_fetch_that_panics_on_its_thread_is_the_asks_own_panic() {
    // Each release file is asked on a thread of its own; the thread's
    // panic is carried to the caller as it was, never lost as no answer.
    let panicking =
        |_: &str| -> Result<Vec<u8>, upstream::Unfetched> { panic!("the fetch broke down") };
    let registry = registry_of(archive());
    let panic = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        upstream::ask(
            (&registry, &Cache::none()),
            true,
            (&Mirrors::network(), &[]),
            &panicking,
            common::then(),
        )
    }))
    .expect_err("the ask panics");
    assert_eq!(panic.downcast_ref::<&str>(), Some(&"the fetch broke down"));
}

#[test]
fn a_build_that_installs_nothing_asks_nothing() {
    let answering = archive();
    let fetch = |_: &str| -> Result<Vec<u8>, upstream::Unfetched> { panic!("not one request") };
    let asked = upstream::ask(
        (&registry_of(answering), &Cache::none()),
        false,
        (&Mirrors::network(), &[]),
        &fetch,
        common::then(),
    )
    .asked;
    assert_eq!(asked, Asked::Nothing);
    // Ordering: Relaxed -- the count is read once `ask` has returned; no other data is
    // published through it.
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
    let workspace = common::directory("remembered");
    let registry = registry_of(archive());

    let first = ask(&registry, &common::cache(workspace.path()), &MORNING_FILE).0;
    let Asked::Answered { source, state, .. } = &first else {
        panic!("answered: {first:?}");
    };
    assert_eq!(source, "the test archive");
    // Its moment, the release file's own date (Q-277): 2026-07-11 09:02:23.
    assert_eq!(first.epoch(), Some(1_783_760_543));
    assert_eq!(first.warning(), None, "an answer is not news");
    assert_eq!(first.state(), Some(*state));

    // The same answer is the same state; a different one is not.
    let again = ask(&registry, &common::cache(workspace.path()), &MORNING_FILE).0;
    assert_eq!(again.state(), first.state());
    let moved = ask(&registry, &common::cache(workspace.path()), &UPDATED_FILE).0;
    assert_ne!(moved.state(), first.state());

    // And when the archive cannot be asked, the last answer stands in -- loudly.
    let offline = ask(
        &registry,
        &common::cache(workspace.path()),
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
    // answered one was, 2026-09-12 07:55:41, never as of today.
    assert_eq!(offline.epoch(), Some(1_789_199_741));
    assert_eq!(offline.epoch(), moved.epoch());
    assert_eq!(
        why,
        "http://deb.debian.org/debian/dists/trixie/InRelease: the mirror did not answer"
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

/// Verifies: REQ-SIGN-1, REQ-SIGN-6. Technique: fault-injection. Oracle: specification.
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

/// Verifies: REQ-SIGN-3. Technique: fault-injection. Oracle: specification.
#[test]
fn a_release_file_past_its_valid_until_is_no_answer() {
    // Signed, and served by a mirror after the archive said it no longer
    // stood: how an update is kept from a machine without a signature being
    // touched.
    let a_week_on = common::moment(1_792_000_000);
    let asked = ask_at(
        &registry_of(of_suite("trixie-updates")),
        &Cache::none(),
        &Served::File("trixie-updates.InRelease"),
        a_week_on,
    )
    .0;
    assert_eq!(asked.state(), None);
    let warning = asked.warning().expect("said").text;
    assert!(warning.contains("was good until 2026-10-14"), "{warning}");
    assert!(warning.contains("served still"), "{warning}");
}

/// Verifies: REQ-SIGN-4. Technique: partition, fault-injection. Oracle: specification.
#[test]
fn a_release_file_signed_well_and_dated_wrong_is_no_answer() {
    // Signed by the crafted test key at its making, read a minute after:
    // dated a day on, not dated, good until a date that does not read, and
    // no release file.
    let signer = Box::leak(Box::new(TestArchive {
        asked: AtomicUsize::new(0),
        unable: None,
        keyring: "test-signer.pgp",
        suite: "test",
    }));
    let a_minute_on = common::moment(1_767_225_660);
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
        // Signed well, and no release file at all: a line that is neither
        // a field nor a continuation (Debian Policy 5.1).
        ("test-signed.txt", "does not read as a release file"),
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

/// Verifies: REQ-SIGN-5. Technique: boundary. Oracle: specification.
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
        unable: Some("the module carries no keyring"),
        keyring: "debian-archive-keyring.pgp",
        suite: "trixie",
    }));
    let asked = ask(&registry_of(unable), &Cache::none(), &MORNING_FILE).0;
    assert_eq!(asked.state(), None);
    let warning = asked.warning().expect("said").text;
    assert!(
        warning.contains("the module carries no keyring"),
        "{warning}"
    );
    assert!(warning.contains("never been answered"), "{warning}");
}

/// Verifies: REQ-SIGN-1. Technique: fault-injection. Oracle: specification.
#[test]
fn keys_that_do_not_read_are_no_answer_and_are_said() {
    let unreadable = Box::leak(Box::new(TestArchive {
        asked: AtomicUsize::new(0),
        unable: None,
        keyring: "test-release-undated.txt",
        suite: "trixie",
    }));
    let asked = ask(&registry_of(unreadable), &Cache::none(), &MORNING_FILE).0;
    assert_eq!(asked.state(), None);
    let warning = asked.warning().expect("said").text;
    assert!(
        warning.contains("the keys the archive is checked against could not be read: "),
        "{warning}"
    );
}

// --- a mirror that withholds, freezes or substitutes ---------------------

/// What `served` holds, by address: the rest refused as a server that has
/// no such file refuses it.
fn served_at<'a>(
    served: &'a [(&'a str, &'a Served)],
) -> impl Fn(&str) -> Result<Vec<u8>, upstream::Unfetched> + Sync + 'a {
    move |url: &str| match served.iter().find(|(at, _)| *at == url) {
        Some((_, served)) => serving(served, url),
        None => Err(unfetched(url, "no such file")),
    }
}

/// trixie's release file at a mirror, and at Debian's network.
const AT_THE_MIRROR: &str = "http://mirror.test/debian/dists/trixie/InRelease";
const AT_THE_NETWORK: &str = "http://deb.debian.org/debian/dists/trixie/InRelease";

// Requirement (decision 0357, and apt's own rule): a release file is taken
// only of the suite its path names -- Debian's keys sign every suite, and
// another suite's file served in a suite's place verifies. Technique:
// equivalence class (a well-signed file of another suite); oracle: the
// path's suite. Breaker: the same file at its own suite's path is taken.
#[test]
fn another_suite_s_release_file_served_in_a_suite_s_place_is_refused() {
    let substituted = ask(
        &registry_of(archive()),
        &Cache::none(),
        &Served::File("trixie-security.InRelease"),
    )
    .0;
    assert_eq!(substituted.state(), None);
    let warning = substituted.warning().expect("said").text;
    assert!(
        warning.contains(
            "debian/dists/trixie/InRelease says it is of the suite \
             `stable-security/trixie-security`, not `trixie`"
        ),
        "{warning}"
    );
    let at_its_own = ask(
        &registry_of(of_suite("trixie-security")),
        &Cache::none(),
        &Served::File("trixie-security.InRelease"),
    )
    .0;
    assert!(
        matches!(at_its_own, Asked::Answered { .. }),
        "{at_its_own:?}"
    );
}

// Requirement (Q-635, the owner's 2026-12-21 07:50, decision 0357): a
// release file older than one of its path this build machine verified, or
// than the lock list names, is refused -- a frozen or withholding mirror, or
// a rollback (TUF's freeze and rollback attacks). Technique: state
// transition (verified newer -> served older), boundary (the same date is
// taken); oracle: the dates Debian signed.
#[test]
fn a_release_file_older_than_this_machine_verified_or_the_lock_names_is_refused() {
    let workspace = common::directory("older");
    let registry = registry_of(archive());
    let newer = ask(&registry, &common::cache(workspace.path()), &UPDATED_FILE).0;
    assert!(matches!(newer, Asked::Answered { .. }), "{newer:?}");
    // The same date again is no rollback.
    let again = ask(&registry, &common::cache(workspace.path()), &UPDATED_FILE).0;
    assert_eq!(again.state(), newer.state());
    let rolled_back = ask(&registry, &common::cache(workspace.path()), &MORNING_FILE).0;
    let Asked::Remembered { state, why, .. } = &rolled_back else {
        panic!("the newer answer stands in: {rolled_back:?}");
    };
    assert_eq!(Some(*state), newer.state());
    assert!(
        why.contains(
            "debian/dists/trixie/InRelease is dated 2026-07-11 09:02 UTC, older than the \
             2026-09-12 07:55 UTC this build machine verified before"
        ),
        "{why}"
    );

    // A machine that verified nothing, held to a lock list's newer file.
    let Asked::Answered { releases, .. } = &newer else {
        panic!("answered: {newer:?}");
    };
    let fetch = served_at(&[(AT_THE_NETWORK, &MORNING_FILE)]);
    let heard = upstream::ask(
        (&registry, &Cache::none()),
        true,
        (&Mirrors::network(), releases),
        &fetch,
        common::then(),
    );
    let Asked::Unknown { why, .. } = &heard.asked else {
        panic!("refused: {:?}", heard.asked);
    };
    assert!(
        why.contains("older than the 2026-09-12 07:55 UTC the lock list names"),
        "{why}"
    );

    // A lock list older than what the machine verified lowers nothing: the
    // machine's newer file is the floor still.
    let older = ask(&registry, &Cache::none(), &MORNING_FILE).0;
    let Asked::Answered {
        releases: older, ..
    } = &older
    else {
        panic!("answered: {older:?}");
    };
    let heard = upstream::ask(
        (&registry, &common::cache(workspace.path())),
        true,
        (&Mirrors::network(), older),
        &fetch,
        common::then(),
    );
    let Asked::Remembered { why, .. } = &heard.asked else {
        panic!("the newer answer stands in: {:?}", heard.asked);
    };
    assert!(
        why.contains("older than the 2026-09-12 07:55 UTC this build machine verified before"),
        "{why}"
    );
}

// Requirement (Q-635 Q2, the brief): a raced mirror that serves a frozen
// release file, one of another suite, or none, is passed over for Debian's
// network and named; one that serves what holds is taken. Technique:
// decision table over the mirror's answer; oracle: decision 0357. Breaker:
// a mirror that answers as new as the network is never passed over.
#[test]
fn a_raced_mirror_that_froze_or_substitutes_is_passed_over_for_debian_s_network_and_named() {
    let workspace = common::directory("passed-over");
    let registry = registry_of(archive());
    // This machine verified September's file before.
    let first = ask(&registry, &common::cache(workspace.path()), &UPDATED_FILE).0;
    assert!(matches!(first, Asked::Answered { .. }), "{first:?}");
    let mirrors = Mirrors::network().raced("debian", "http://mirror.test/debian");
    let substituted = Served::File("trixie-security.InRelease");
    let refused = Served::Nothing("connection refused");
    for (mirror, said) in [
        (&MORNING_FILE, "older than the 2026-09-12 07:55 UTC"),
        (&substituted, "not `trixie`"),
        (&refused, "connection refused"),
    ] {
        let places = [(AT_THE_MIRROR, mirror), (AT_THE_NETWORK, &UPDATED_FILE)];
        let fetch = served_at(&places);
        let heard = upstream::ask(
            (&registry, &common::cache(workspace.path())),
            true,
            (&mirrors, &[]),
            &fetch,
            common::then(),
        );
        assert_eq!(heard.asked.state(), first.state(), "{said}");
        assert_eq!(heard.passed_over.len(), 1, "{said}");
        assert_eq!(heard.passed_over[0].place, AT_THE_MIRROR);
        assert!(
            heard.passed_over[0].why.contains(said),
            "{:?}",
            heard.passed_over
        );
        let warning = atomos_engine::mirror::passed_over_warning(&heard.passed_over).expect("said");
        assert_eq!(warning.id(), "mirror-passed-over");
        assert!(warning.text.contains(AT_THE_MIRROR), "{}", warning.text);
    }
    // A mirror as new as the network: taken, and the network never asked.
    let fetch = served_at(&[(AT_THE_MIRROR, &UPDATED_FILE)]);
    let heard = upstream::ask(
        (&registry, &common::cache(workspace.path())),
        true,
        (&mirrors, &[]),
        &fetch,
        common::then(),
    );
    assert_eq!(heard.asked.state(), first.state());
    assert_eq!(heard.passed_over, Vec::new());
    assert_eq!(atomos_engine::mirror::passed_over_warning(&[]), None);
    // A mirror the machine names stands alone: its frozen file is no
    // answer, and the network is never asked behind it.
    let named = Mirrors::network().named("debian", "http://mirror.test/debian");
    let fetch = served_at(&[(AT_THE_MIRROR, &MORNING_FILE)]);
    let heard = upstream::ask(
        (&registry, &common::cache(workspace.path())),
        true,
        (&named, &[]),
        &fetch,
        common::then(),
    );
    assert!(
        matches!(heard.asked, Asked::Remembered { .. }),
        "{:?}",
        heard.asked
    );
    assert_eq!(heard.passed_over, Vec::new());
}

// Requirement: a race is run on the release file Debian signs most often,
// held as `ask` holds it. Technique: one taken and one refused answer;
// oracle: the date Debian signed and this machine's floor.
#[test]
fn a_race_takes_an_answer_as_ask_would_take_it() {
    let workspace = common::directory("raced");
    let registry = registry_of(archive());
    let (rest, accept) =
        upstream::raced(&registry, &common::cache(workspace.path()), common::then())
            .expect("trixie is asked");
    assert_eq!(rest, "dists/trixie/InRelease");
    assert_eq!(accept(&openpgp("trixie.InRelease")), Ok(1_789_199_741));
    let verified = ask(&registry, &common::cache(workspace.path()), &UPDATED_FILE).0;
    assert!(matches!(verified, Asked::Answered { .. }), "{verified:?}");
    let (_, accept) = upstream::raced(&registry, &common::cache(workspace.path()), common::then())
        .expect("trixie is asked");
    let why = accept(&openpgp("trixie-2026-07-11.InRelease")).expect_err("frozen");
    assert!(why.contains("older than"), "{why}");
    assert!(
        upstream::raced(
            &registry_of(of_suite("bookworm")),
            &Cache::none(),
            common::then()
        )
        .is_none(),
        "a registry that asks no trixie races nothing"
    );
    // A registry that asks for the updates suite races on it: Debian signs
    // it again every week at least, so that a mirror that stopped following
    // shows it by its date.
    let (rest, accept) = upstream::raced(
        &registry_of(of_suite("trixie-updates")),
        &Cache::none(),
        common::then(),
    )
    .expect("trixie-updates is asked");
    assert_eq!(rest, "dists/trixie-updates/InRelease");
    assert_eq!(
        accept(&openpgp("trixie-updates.InRelease")),
        Ok(1_791_360_562)
    );
}

// --- what is remembered -------------------------------------------------

/// An index as a remembered answer names it.
fn remembered_index() -> atomos_engine::index::Index {
    atomos_engine::index::Index {
        archive: "debian".to_owned(),
        dists: "debian/dists/trixie".to_owned(),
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
        path: "debian/dists/trixie/InRelease".to_owned(),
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
    // So that what was kept of them -- each package's checksum and the
    // names a step installs -- is there without the network (Q-084,
    // Q-090).
    let workspace = common::directory("indexes");
    let registry = registry_of(archive());
    let fetch = |served: &'static Served| move |url: &str| serving(served, url);
    let heard = |served: &'static Served| {
        upstream::ask(
            (&registry, &common::cache(workspace.path())),
            true,
            (&Mirrors::network(), &[]),
            &fetch(served),
            common::then(),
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
    let workspace = common::directory("moment");
    let cache = common::cache(workspace.path());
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

/// Verifies: REQ-CI-6087. Technique: partition over an index's path -- a
/// row's column, and one holding a tab, which parts a row's columns.
/// Oracle: specification (IANA's `text/tab-separated-values`: a field holds
/// no tab; what is remembered reads back as it was, or is not kept).
#[test]
fn an_index_no_row_can_hold_is_never_remembered() {
    let workspace = common::directory("unwritable");
    let cache = common::cache(workspace.path());
    let index = atomos_engine::index::Index {
        path: "main/binary-amd64\tPackages".to_owned(),
        ..remembered_index()
    };
    let refused = cache
        .remember(
            "the test archive",
            &Remembered {
                state: MORNING,
                releases: trixie_verified(),
                since: UNIX_EPOCH,
                indexes: vec![remembered_index(), index],
            },
        )
        .expect_err("a tab in a column");
    assert_eq!(
        atomos_error::said(&refused),
        "the index main/binary-amd64\tPackages is no row of a remembered answer: the column \
         `path` holds a tab or a line's end, which part columns and rows"
    );
    assert_eq!(cache.remembered("the test archive"), None);
}

#[test]
fn the_moment_in_a_warning_is_a_date_a_person_reads() {
    let workspace = common::directory("date");
    let registry = registry_of(archive());
    for (seconds, expected) in [
        (1_700_000_000, "2023-11-14 22:13 UTC"),
        (1_709_208_000, "2024-02-29 12:00 UTC"),
        (0, "1970-01-01 00:00 UTC"),
    ] {
        common::cache(workspace.path())
            .remember(
                "the test archive",
                &Remembered {
                    state: MORNING,
                    releases: Vec::new(),
                    since: common::moment(seconds),
                    indexes: Vec::new(),
                },
            )
            .expect("kept");
        let warning = ask(
            &registry,
            &common::cache(workspace.path()),
            &Served::Nothing("offline"),
        )
        .0
        .warning()
        .expect("said")
        .text;
        assert!(warning.contains(expected), "{expected}: {warning}");
    }
}

#[test]
fn a_plan_knows_whether_any_of_its_steps_installs() {
    let config = common::config("");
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

    let quiet = Registry::new(
        vec![Box::new(Writes {
            id: "before",
            after: &[],
        })],
        |_| atomos_modulekit::registry::Derived::new([1; 32], false),
    )
    .expect("registers");
    let writing = plan::derive(&config, &quiet, &plan::Auxiliary::new()).expect("a plan");
    assert!(
        !writing.installs(),
        "a build that installs nothing asks nothing"
    );
}

/// What a build says it began and ended, in order: a stage's place, and
/// whether it began.
struct Stages(std::sync::Mutex<Vec<(usize, bool)>>);

impl atomos_engine::progress::Progress for Stages {
    fn began(&self, stage: usize) {
        self.0.lock().unwrap().push((stage, true));
    }

    fn ended(&self, stage: usize, _: atomos_engine::progress::Ended) {
        self.0.lock().unwrap().push((stage, false));
    }
}

/// State transition of a build: the archive's indexes read before the
/// sandbox is asked for, and refused there. Oracle: §13, both paths, and
/// decision 0055 -- a build whose package step cannot run says so before
/// anything is downloaded. Counted in the stages the build says it began
/// (§5d rule 45), never on the clock: the archive's release file and its
/// indexes, the sandbox's question, the steps and everything after are
/// stages of their own, so a refusal in the second stage begun -- the
/// indexes, never ended, the release file's ended before it -- is one said
/// before the sandbox was asked or anything fetched.
#[test]
fn a_build_that_cannot_install_says_so_before_it_downloads_anything() {
    // §13, both paths: a build whose sandbox cannot be made is not refused
    // before the archive is read, since the cache may hold every step that
    // installs (decision 0055; tests/offline.rs holds it to its first step
    // the cache does not hold). Where no module names an archive, it stops
    // at the indexes -- so this test needs no network: it never gets as far
    // as asking a registry, or the sandbox.
    let config = common::config("");
    let stages = Stages(std::sync::Mutex::new(Vec::new()));
    let refused = atomos_engine::build::assemble(
        (&config, &three(), &Sources::new("/nonexistent")),
        (&atomos_modulekit::sandbox::Refusing, common::db_signer()),
        &Cache::none(),
        &atomos_engine::material::Given::new(),
        &stages,
    )
    .err();
    let Some(error) = refused else {
        panic!("a build that installs packages with no archive cannot succeed");
    };
    let said = atomos_error::said(&error);
    assert!(said.contains("no module names an archive"), "{said}");
    assert!(said.contains("a step installs packages"), "{said}");
    assert!(!said.contains("sandbox"), "{said}");
    let heard = stages.0.into_inner().unwrap();
    assert!(
        matches!(
            heard.as_slice(),
            [(release, true), (ended, false), (_, true)] if release == ended
        ),
        "the release file's stage ended and the indexes' began, and the build failed in it -- \
         no sandbox asked, no step run: {heard:?}"
    );
}

#[test]
fn an_answer_the_cache_cannot_keep_is_said() {
    // A later build that cannot ask would have nothing to fall back on, and
    // that has a reason somebody should see (§6a).

    let workspace = common::directory("unkept-answer");
    let cache = common::cache(workspace.path());
    let steps = workspace.path().join("steps");
    atomos_testkit::mode::set(&steps, 0o500).expect("a directory the cache cannot write into");
    let registry = registry_of(archive());

    let (asked, unkept) = ask(&registry, &cache, &MORNING_FILE);
    atomos_testkit::mode::set(&steps, 0o700).expect("and back, so the workspace can go");
    assert!(matches!(asked, Asked::Answered { .. }), "{asked:?}");
    let unkept = unkept.expect("said");
    assert!(
        unkept.summary.contains("for a build that cannot ask"),
        "{unkept:?}"
    );
}

/// What fetching `url` says when it gets nothing, in `words`.
fn unfetched(url: &str, words: &str) -> upstream::Unfetched {
    atomos_oci::fetch::Error::Unfetched {
        url: url.to_owned(),
        why: words.to_owned(),
    }
    .into()
}

// --- what a lock list's state was resolved for ---------------------------

/// A module whose outside is `asking`, as a lock list's state is resolved
/// for it.
struct Outside(Result<Archive, String>);

impl Module for Outside {
    fn id(&self) -> atomos_modulekit::module::ModuleId {
        atomos_modulekit::module::ModuleId::new("archive")
    }
    fn upstream(&self) -> Option<Upstream> {
        Some(Upstream {
            source: "the test archive".to_owned(),
            asking: self.0.clone(),
        })
    }
}

/// An archive of the keys `keyring` with the release files `releases`, each
/// its path below the archives' root and its counted indexes.
fn archive_asked(keyring: &[u8], releases: &[(&str, &[&str])]) -> Archive {
    Archive {
        keyring: keyring.to_vec(),
        releases: releases
            .iter()
            .map(|(path, indexes)| Release {
                path: (*path).to_owned(),
                indexes: indexes.iter().map(|index| (*index).to_owned()).collect(),
            })
            .collect(),
    }
}

fn registry_asking(asking: Result<Archive, String>) -> Registry {
    Registry::new(vec![Box::new(Outside(asking))], |_| {
        atomos_modulekit::registry::Derived::new([1; 32], true)
    })
    .expect("registers")
}

/// Requirement: what a lock list's archive state is resolved for is one
/// digest of the modules' outsides, the same for the same modules, and
/// another wherever `upstream::recall` would hold a lock list to something
/// else: a release file asked for or no longer asked for, an index that
/// counts, the keys, or a module that cannot say what to ask (the prober's
/// own lock list is resolved anew by it, `atomos_cli`'s testing).
/// Technique: equivalence partitioning -- each part of an outside changed
/// alone. Oracle: the parts `recall` reads.
#[test]
fn the_archive_a_lock_list_is_resolved_for_is_one_digest_of_every_part_recall_reads() {
    const SECURITY: &str = "debian/dists/trixie-security/InRelease";
    const TRIXIE: &str = "debian/dists/trixie/InRelease";
    const PACKAGES: &[&str] = &["main/binary-amd64/Packages"];
    let as_built = || registry_asking(Ok(archive_asked(b"keys", &[(TRIXIE, PACKAGES)])));
    let digest = upstream::asked_of(&as_built());
    assert_eq!(upstream::asked_of(&as_built()), digest, "the same modules");
    let others = [
        (
            "a suite asked besides",
            Ok(archive_asked(
                b"keys",
                &[(TRIXIE, PACKAGES), (SECURITY, PACKAGES)],
            )),
        ),
        (
            "another suite asked",
            Ok(archive_asked(b"keys", &[(SECURITY, PACKAGES)])),
        ),
        ("no suite asked", Ok(archive_asked(b"keys", &[]))),
        (
            "another index counted",
            Ok(archive_asked(
                b"keys",
                &[(TRIXIE, &["main/binary-arm64/Packages"])],
            )),
        ),
        (
            "an index besides",
            Ok(archive_asked(
                b"keys",
                &[(TRIXIE, &[PACKAGES[0], "contrib"])],
            )),
        ),
        (
            "other keys",
            Ok(archive_asked(b"other keys", &[(TRIXIE, PACKAGES)])),
        ),
        ("nothing to ask", Err("no suite configured".to_owned())),
    ];
    let mut seen = vec![digest];
    for (what, asking) in others {
        let other = upstream::asked_of(&registry_asking(asking));
        assert!(!seen.contains(&other), "{what}: a digest of its own");
        seen.push(other);
    }
    // Modules with no outside at all ask nothing, one digest whatever they
    // build.
    assert_eq!(upstream::asked_of(&three()), upstream::asked_of(&three()));
    assert!(
        !seen.contains(&upstream::asked_of(&three())),
        "nothing asked"
    );
}
