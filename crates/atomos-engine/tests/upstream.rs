// SPDX-License-Identifier: Apache-2.0

//! The state of the archive a build installs from (Q-079, Q-082).
//!
//! What has to hold, in the order a person would ask about it: a security
//! update to a package an image installs re-runs the first step that installs
//! packages and everything after it, nothing before it, and an update to
//! anything else nothing (decision 0208); a build that cannot ask uses the last answer and
//! says so; a build that never got an answer neither serves nor keeps what
//! depends on one; and a build that installs nothing asks nothing.

mod common;

use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use atomos_engine::index::{self, Catalogue};
use atomos_engine::installed::Installed;
use atomos_engine::miss::Miss;
use atomos_engine::resolve::Universe;
use atomos_engine::store::{Cache, Remembered, Unstored};
use atomos_engine::upstream::{self, Asked};
use atomos_engine::{plan, run};
use atomos_modulekit::build::Build;
use atomos_modulekit::module::Module;
use atomos_modulekit::registry::Registry;
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::sources::Sources;
use atomos_modulekit::step::Step;
use atomos_modulekit::upstream::{Archive, Release, Upstream};
use tempfile::TempDir;

use common::modules::Writes;

/// Three steps, the middle one installing packages: what a security update
/// should re-run is the middle one and the last, and not the first.
fn three() -> Registry {
    Registry::new(vec![
        Box::new(Writes {
            id: "before",
            after: &[],
            installs: false,
        }),
        Box::new(Writes {
            id: "installs",
            after: &["before"],
            installs: true,
        }),
        Box::new(Writes {
            id: "after",
            after: &["installs"],
            installs: false,
        }),
    ])
    .expect("registers")
}

fn build(registry: &Registry, cache: &Cache) -> run::Report {
    let plan = plan_of(registry);
    let mut image = Rootfs::new();
    run::run(
        &plan,
        registry,
        &mut image,
        &Sources::new("/nonexistent"),
        &atomos_modulekit::sandbox::Refusing,
        cache,
    )
    .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)))
}

fn plan_of(registry: &Registry) -> plan::Plan {
    plan::derive(&common::config(""), registry, &plan::Auxiliary::new()).expect("a plan")
}

/// What `registry`'s steps install from an archive of two packages: libc6,
/// which every image installs (`Priority: required`), its SHA-256 the digit
/// `libc6` written 64 times, and vim, which no step asks for, the same with
/// `vim` -- each at the version that digit is -- stamped at the moment
/// `epoch`.
fn installing(registry: &Registry, (libc6, vim): (char, char), epoch: u64) -> Installed {
    let stanza = |name: &str, priority: &str, digit: char| {
        format!(
            "Package: {name}\nVersion: {digit}\nArchitecture: amd64\nPriority: {priority}\n\
             Filename: pool/main/{name}_{digit}.deb\nSize: 1\nSHA256: {}\n\n",
            digit.to_string().repeat(64)
        )
    };
    let index = stanza("libc6", "required", libc6) + &stanza("vim", "optional", vim);
    let table = index::derived(index.as_bytes()).expect("an index");
    let catalogue = Catalogue::of(
        std::str::from_utf8(&table).expect("text"),
        "debian",
        Some(index::Component::Main),
    )
    .expect("a catalogue");
    let universe = Universe::of(&catalogue);
    Installed::of(&plan_of(registry), (&catalogue, &universe), Some(epoch))
}

/// The morning's archive: libc6 and vim at version 1.
const MORNING: (char, char) = ('1', '1');
/// After a security update to vim, which nothing installs.
const VIM_UPDATED: (char, char) = ('1', '2');
/// After a security update to libc6, which every image installs.
const LIBC6_UPDATED: (char, char) = ('2', '1');
/// A state of the archive as a remembered answer names it.
const KEPT_STATE: [u8; 32] = [1; 32];
/// The moment trixie's release file of the morning was signed.
const EPOCH: u64 = 1_757_669_400;

// --- what is kept where -------------------------------------------------

#[test]
fn a_security_update_to_an_installed_package_reruns_the_first_step_that_installs_and_everything_after()
 {
    let workspace = common::directory("update");
    let registry = three();
    let cache = |archive| {
        common::cache(workspace.path()).installing(Some(installing(&registry, archive, EPOCH)))
    };
    build(&registry, &cache(MORNING));

    let same = build(&registry, &cache(MORNING));
    assert_eq!(same.ran, Vec::<String>::new(), "nothing changed: {same:?}");

    // An update to a package no step installs moves the archive, and nothing
    // of this image (decision 0208).
    let elsewhere = build(&registry, &cache(VIM_UPDATED));
    assert_eq!(
        elsewhere.ran,
        Vec::<String>::new(),
        "nothing installed changed: {elsewhere:?}"
    );

    let updated = build(&registry, &cache(LIBC6_UPDATED));
    assert_eq!(updated.reused, ["write before"], "before it, nothing moves");
    assert_eq!(
        updated.ran,
        ["write installs", "write after"],
        "the step that installs and everything built on it"
    );
    // The run knows no more than that the cache held no result: the record
    // of the build before says the archive moved (Q-312).
    assert_eq!(updated.missed, [Miss::Absent, Miss::AfterPackages]);

    // Another moment the programs stamp is another image as well (Q-277).
    let later = build(
        &registry,
        &common::cache(workspace.path()).installing(Some(installing(
            &registry,
            LIBC6_UPDATED,
            EPOCH + 1,
        ))),
    );
    assert_eq!(later.ran, ["write installs", "write after"]);
}

#[test]
fn an_unknown_state_neither_serves_nor_keeps_what_depends_on_it() {
    let workspace = common::directory("unknown");
    let registry = three();
    let known =
        || common::cache(workspace.path()).installing(Some(installing(&registry, MORNING, EPOCH)));
    build(&registry, &known());

    let unknown = build(&registry, &common::cache(workspace.path()).installing(None));
    assert_eq!(unknown.reused, ["write before"]);
    assert_eq!(unknown.ran, ["write installs", "write after"]);
    let unkept: Vec<&str> = unknown
        .unstored
        .iter()
        .map(|unstored| unstored.summary.as_str())
        .collect();
    assert_eq!(unkept, ["write installs", "write after"]);
    assert_eq!(
        unknown.missed,
        [Miss::ArchiveUnknown, Miss::AfterPackages],
        "the step past the packages is kept under a state nobody knows"
    );
    assert!(
        unknown.unstored[0].why.contains("state of the archive"),
        "{unknown:?}"
    );

    // And nothing it ran was kept under a state it did not have.
    let again = build(&registry, &known());
    assert_eq!(again.ran, Vec::<String>::new());
}

#[test]
fn a_build_that_asked_nothing_keeps_everything_under_its_key_alone() {
    let registry = three();
    let plan = plan_of(&registry);
    let [before, installs, after] = [0, 1, 2].map(|index| plan.steps[index].key);
    let cache = Cache::none();
    assert_eq!(cache.stored_under(&installs, true), Some(installs));
    assert_eq!(cache.stored_under(&installs, false), Some(installs));

    let installed = installing(&registry, MORNING, EPOCH);
    let known = cache.installing(Some(installed.clone()));
    assert_eq!(known.stored_under(&before, false), Some(before));
    for key in [installs, after] {
        let digest = installed.digest(&key).expect("in the chain");
        assert_eq!(known.stored_under(&key, true), Some(key.beyond(&digest)));
    }
    assert_eq!(installed.digest(&before), None, "before the packages");
    assert_eq!(
        installed.digest(&installs),
        installing(&registry, VIM_UPDATED, EPOCH).digest(&installs)
    );
    assert_ne!(
        installed.digest(&installs),
        installing(&registry, LIBC6_UPDATED, EPOCH).digest(&installs)
    );
    assert_eq!(
        known
            .chosen_for(&installs)
            .map(|own| own.iter().cloned().collect::<Vec<_>>()),
        Some(vec!["1".repeat(64)]),
        "libc6, the one package the first installing step is chosen to install"
    );
    assert_eq!(cache.installing(None).stored_under(&installs, true), None);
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
    assert_eq!(again.missed, [Miss::Absent, Miss::AfterPackages]);

    // Told to be fresh, the cache is not asked at all.
    let fresh = build(
        &registry,
        &Cache::at(workspace.path())
            .map(Cache::fresh)
            .expect("a usable cache"),
    );
    assert_eq!(fresh.missed, [Miss::Unasked, Miss::Unasked, Miss::Unasked]);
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
        _: &atomos_config::schema::Config,
        _: &atomos_modulekit::material::Generated,
    ) -> Result<Vec<Step>, atomos_modulekit::module::Error> {
        Ok(Vec::new())
    }
    fn run(&self, _: &Step, _: &mut Build<'_>) -> Result<(), atomos_modulekit::module::Error> {
        Ok(())
    }
    fn upstream(&self) -> Option<Upstream> {
        self.asked.fetch_add(1, Ordering::Relaxed);
        Some(Upstream {
            source: "the test archive".to_owned(),
            asking: match self.unable {
                Some(why) => Err(why.to_owned()),
                None => Ok(Archive {
                    keyring: openpgp(self.keyring),
                    releases: vec![Release {
                        path: "archive/dists/trixie/InRelease".to_owned(),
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
    Registry::new(vec![Box::new(archive)]).expect("registers")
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
    let fetch = |path: &str| -> Result<Vec<u8>, upstream::Unfetched> {
        assert!(path.starts_with("archive/"), "{path}");
        match served {
            Served::File(name) => Ok(openpgp(name)),
            Served::Bytes(bytes) => Ok(bytes.clone()),
            Served::Nothing(why) => Err(unfetched(path, why)),
        }
    };
    let heard = upstream::ask(registry, cache, true, &fetch, now);
    (heard.asked, heard.unkept)
}

/// The archive before a point release, and after it: two release files of
/// trixie's that say different things.
const MORNING_FILE: Served = Served::File("trixie-2026-07-11.InRelease");
const UPDATED_FILE: Served = Served::File("trixie.InRelease");

#[test]
fn the_moment_is_the_date_of_the_release_s_own_suite() {
    // Q-277, as the owner confirmed on 2026-12-09: the date of the release
    // file of the one Debian release atomos builds on -- here the test
    // archive's `dists/trixie` -- whatever it says of its validity. Served
    // trixie's own file, 2026-09-12 07:55:41; served the one before its
    // point release, that one's date, 2026-07-11 09:02:23.
    let main = ask(
        &registry_of(archive()),
        &Cache::none(),
        &Served::File("trixie.InRelease"),
    )
    .0;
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
        upstream::ask(&registry, &Cache::none(), true, &panicking, common::then())
    }))
    .expect_err("the ask panics");
    assert_eq!(panic.downcast_ref::<&str>(), Some(&"the fetch broke down"));
}

#[test]
fn a_build_that_installs_nothing_asks_nothing() {
    let answering = archive();
    let fetch = |_: &str| -> Result<Vec<u8>, upstream::Unfetched> { panic!("not one request") };
    let asked = upstream::ask(
        &registry_of(answering),
        &Cache::none(),
        false,
        &fetch,
        common::then(),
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
    let workspace = common::directory("remembered");
    let registry = registry_of(archive());

    // The earlier of the two files first: an answer older than the last
    // one verified is never taken (decision 0155), as below.
    let (earlier, later) = (&MORNING_FILE, &UPDATED_FILE);
    let first = ask(&registry, &common::cache(workspace.path()), earlier).0;
    let Asked::Answered { source, state, .. } = &first else {
        panic!("answered: {first:?}");
    };
    assert_eq!(source, "the test archive");
    // Its moment, the release file's own date (Q-277): 2026-07-11 09:02:23.
    assert_eq!(first.epoch(), Some(1_783_760_543));
    assert_eq!(first.warning(), None, "an answer is not news");
    assert_eq!(first.state(), Some(*state));

    // The same answer is the same state; a different one is not.
    let again = ask(&registry, &common::cache(workspace.path()), earlier).0;
    assert_eq!(again.state(), first.state());
    let moved = ask(&registry, &common::cache(workspace.path()), later).0;
    assert_ne!(moved.state(), first.state());

    // The earlier file again, after the later: a mirror behind the archive,
    // or one rolling it back -- refused, and the later answer stands in.
    let behind = ask(&registry, &common::cache(workspace.path()), earlier).0;
    let Asked::Remembered { state, why, .. } = &behind else {
        panic!("remembered: {behind:?}");
    };
    assert_eq!(Some(*state), moved.state());
    assert_eq!(
        why,
        "archive/dists/trixie/InRelease is dated 2026-07-11 09:02 UTC, older than the one this \
         build machine verified before, dated 2026-09-12 07:55 UTC: a mirror behind the archive, \
         or one rolling it back"
    );
    // A fresh build as well, which takes no remembered answer: refused,
    // nothing stands in, and the floor stays where it was.
    let fresh = ask(&registry, &common::cache(workspace.path()).fresh(), earlier).0;
    let Asked::Unknown { why: fresh_why, .. } = &fresh else {
        panic!("refused: {fresh:?}");
    };
    assert_eq!(fresh_why, why);
    let after = ask(&registry, &common::cache(workspace.path()), earlier).0;
    assert!(matches!(after, Asked::Remembered { .. }), "{after:?}");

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
        "archive/dists/trixie/InRelease: the mirror did not answer"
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
fn another_suite_s_release_file_at_the_suite_s_path_is_refused_and_raises_no_floor() {
    // Debian's keys sign every suite: trixie-updates' file, newer than
    // trixie's, verifies at trixie's path. Taken, it would be the newest
    // this machine verified, and trixie's own refused as older until its
    // next point release.
    let workspace = common::directory("other-suite");
    let registry = registry_of(archive());
    let fetch = |served: &'static str| {
        move |path: &str| -> Result<Vec<u8>, upstream::Unfetched> {
            assert_eq!(path, "archive/dists/trixie/InRelease");
            Ok(openpgp(served))
        }
    };
    let heard = |served| {
        upstream::ask(
            &registry,
            &common::cache(workspace.path()),
            true,
            &fetch(served),
            common::then(),
        )
    };
    let substituted = heard("trixie-updates.InRelease");
    let Asked::Unknown { why, .. } = &substituted.asked else {
        panic!("refused: {:?}", substituted.asked);
    };
    assert_eq!(
        why,
        "archive/dists/trixie/InRelease is the release file of trixie-updates, not of trixie: \
         another suite's, served in its place"
    );
    assert_eq!(substituted.refused, ["archive/dists/trixie/InRelease"]);
    // trixie's own file after it: answered, nothing raised past it.
    let own = heard("trixie.InRelease");
    assert!(
        matches!(own.asked, Asked::Answered { .. }),
        "{:?}",
        own.asked
    );
    assert_eq!(own.refused, Vec::<String>::new());
    // A file that could not be fetched is refused nothing: no answer came.
    let offline = upstream::ask(
        &registry,
        &Cache::none(),
        true,
        &|path: &str| Err(unfetched(path, "offline")),
        common::then(),
    );
    assert!(matches!(offline.asked, Asked::Unknown { .. }));
    assert_eq!(offline.refused, Vec::<String>::new());
}

#[test]
fn every_release_file_that_gave_no_answer_is_said_and_each_refused_one_named() {
    // trixie's file answered with another suite's, the security suite's
    // not fetched at all: both said, and only the answer refused named --
    // what tells a mirror's doing from the line's.
    use common::archive::{SECURITY, TRIXIE, with_debian};
    let fetch = |path: &str| -> Result<Vec<u8>, upstream::Unfetched> {
        if path == TRIXIE {
            Ok(openpgp("trixie-updates.InRelease"))
        } else {
            Err(unfetched(path, "the line is down"))
        }
    };
    let heard = upstream::ask(&with_debian(), &Cache::none(), true, &fetch, common::then());
    let Asked::Unknown { why, .. } = &heard.asked else {
        panic!("refused: {:?}", heard.asked);
    };
    assert_eq!(
        why,
        &format!(
            "{TRIXIE} is the release file of trixie-updates, not of trixie: another suite's, \
             served in its place; {SECURITY}: the line is down"
        )
    );
    assert_eq!(heard.refused, [TRIXIE]);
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
    // touched. trixie-updates' file, which says how long it stands -- at
    // trixie's path, refused for its date before its suite is looked at.
    let a_week_on = common::moment(1_792_000_000);
    let asked = ask_at(
        &registry_of(archive()),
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

#[test]
fn a_release_file_signed_well_and_dated_wrong_is_no_answer() {
    // Signed by the crafted test key at its making, read a minute after:
    // dated a day on, not dated, and good until a date that does not read.
    let signer = Box::leak(Box::new(TestArchive {
        asked: AtomicUsize::new(0),
        unable: None,
        keyring: "test-signer.pgp",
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
        unable: Some("the module carries no keyring"),
        keyring: "debian-archive-keyring.pgp",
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
        warning.contains("the keys the archive is checked against could not be read: "),
        "{warning}"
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
    // So that what was kept of them -- each package's checksum, the names a
    // step installs, the rescue shell -- is there without the network
    // (Q-084, Q-090, Q-094).
    let workspace = common::directory("indexes");
    let registry = registry_of(archive());
    let fetch = |served: &'static Served| {
        move |path: &str| -> Result<Vec<u8>, upstream::Unfetched> {
            match served {
                Served::File(name) => Ok(openpgp(name)),
                Served::Bytes(bytes) => Ok(bytes.clone()),
                Served::Nothing(why) => Err(unfetched(path, why)),
            }
        }
    };
    let heard = |served: &'static Served| {
        upstream::ask(
            &registry,
            &common::cache(workspace.path()),
            true,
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
                state: KEPT_STATE,
                releases: trixie_verified(),
                since,
                indexes: vec![remembered_index()],
            },
        )
        .expect("kept");
    assert_eq!(
        cache.remembered("the test archive"),
        Some(Remembered {
            state: KEPT_STATE,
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
                state: KEPT_STATE,
                releases: trixie_verified(),
                since,
                indexes: Vec::new(),
            },
        )
        .expect("nowhere to keep it");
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
                    state: KEPT_STATE,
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

    let quiet = Registry::new(vec![Box::new(Writes {
        id: "before",
        after: &[],
        installs: false,
    })])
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
    // to be found -- after the steps before it ran. Asked first now, so this test needs no network: it never gets as far
    // as asking a registry.
    let config = common::config("");
    let started = std::time::Instant::now();
    let Err(error) = atomos_engine::build::assemble(
        (&config, &three(), &Sources::new("/nonexistent")),
        (&atomos_modulekit::sandbox::Refusing, common::db_signer()),
        &Cache::none(),
        &atomos_engine::material::Given::new(),
        &atomos_engine::progress::Silent,
    ) else {
        panic!("a build that installs packages with no sandbox cannot succeed");
    };
    let said = atomos_journal::said(&error);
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

    let workspace = common::directory("unkept-answer");
    let cache = common::cache(workspace.path());
    let steps = workspace.path().join("steps");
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

/// What fetching `path` says when it gets nothing, in `words`.
fn unfetched(path: &str, words: &str) -> upstream::Unfetched {
    atomos_oci::fetch::Error::Unfetched {
        url: path.to_owned(),
        why: words.to_owned(),
    }
    .into()
}
