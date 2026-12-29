// SPDX-License-Identifier: Apache-2.0

//! A cache kept in bounds, on its own terms: what no root reaches goes, what
//! one reaches stays, a running build is never robbed -- not even by a
//! collection that began before it -- a cap takes what has gone longest
//! unused, a project's only what its own roots alone reach, a record moved
//! or touched keeps its root, and nothing that is not an entry is ever
//! touched -- not even by a collection killed halfway.

use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use atomos_cache::Store;
use atomos_cache::arriving::Lock;
use atomos_cache::collection::{
    Amount, Bound, Domain, GRACE, Keeping, Layout, Place, Policy, RootStanding, Standing,
};
use atomos_cache::lease::Lease;
use atomos_cache::roots::{Anchor, Project, Registration, Root, Roots};
use atomos_cache::usage::Reference;
use atomos_syscall_process::replacement::{Existing, Name, moved};

/// The places of the caches these tests collect: a store, and two
/// directories of files.
const PLACES: [Place; 3] = [
    Place {
        name: "steps",
        layout: Layout::Store,
        retained: false,
    },
    Place {
        name: "packages/pool",
        layout: Layout::Files { ending: ".deb" },
        retained: false,
    },
    Place {
        name: "tests",
        layout: Layout::Files { ending: ".efi" },
        retained: false,
    },
];

/// The variable that makes this test binary the child the crash test kills.
const CHILD: &str = "ATOMOS_CACHE_COLLECTION_CHILD";

/// The cache in the test's directory `at`, of the places [`PLACES`].
fn domain(at: &Path) -> Domain {
    Domain::new(at, &PLACES)
}

/// The store of the steps' results in the cache at `at`.
fn steps(at: &Path) -> Store {
    Store::open(at.join("steps")).expect("a store")
}

/// An entry of the steps under `key`, last used `used`.
fn aged_step(at: &Path, key: &str, bytes: usize, used: SystemTime) -> PathBuf {
    steps(at).put(key, &vec![b's'; bytes]).expect("kept");
    let path = at.join("steps").join(&key[..2]).join(&key[2..]);
    aged(&path, used);
    path
}

/// A file `name` of the place `place`, last used `used`.
fn used_file(at: &Path, place: &str, name: &str, bytes: usize, used: SystemTime) -> PathBuf {
    let directory = at.join(place);
    fs::create_dir_all(&directory).expect("a place");
    let path = directory.join(name);
    fs::write(&path, vec![b'f'; bytes]).expect("written");
    aged(&path, used);
    path
}

/// A record a build left, for a root to be anchored at.
fn left_record(at: &Path, name: &str) -> PathBuf {
    let path = at.join(name);
    fs::write(&path, format!("the record of {name}")).expect("written");
    path
}

/// The root of `anchor` registered in the cache at `at`, reaching `references`.
fn register(at: &Path, anchor: &Anchor, references: &[(&str, &str)], how: Registration) {
    register_for(at, anchor, None, references, how);
}

/// The same, as the root of the project whose file is `project`.
fn register_for(
    at: &Path,
    anchor: &Anchor,
    project: Option<&Path>,
    references: &[(&str, &str)],
    how: Registration,
) {
    Roots::of(at)
        .register(&root(anchor, project, references), how)
        .expect("registered");
}

/// A root of `anchor` -- its file's bytes read as it is registered -- of
/// the project whose file is `project`, named as its directory is, reaching
/// `references`.
fn root(anchor: &Anchor, project: Option<&Path>, references: &[(&str, &str)]) -> Root {
    Root {
        anchor: anchor.clone(),
        identity: None,
        project: project.map(|file| Project {
            file: file.to_owned(),
            name: named(file),
        }),
        references: set(references),
    }
}

/// The name of the project whose file is `file`: its directory's.
fn named(file: &Path) -> String {
    file.parent()
        .and_then(Path::file_name)
        .map(|name| name.to_string_lossy().into_owned())
        .expect("a project's file in a directory of its name")
}

/// A set of references, each a place and a name.
fn set(references: &[(&str, &str)]) -> BTreeSet<Reference> {
    references
        .iter()
        .map(|(place, name)| Reference::new(place, name))
        .collect()
}

/// `path`, marked last used `used`, and on the disk: its blocks allocated,
/// so that what a test weighs it at is what a collection reads of it later.
/// XFS counts a fresh file's delayed allocation and its blocks both for an
/// instant while it allocates them (measurement 0334).
fn aged(path: &Path, used: SystemTime) {
    fs::File::options()
        .write(true)
        .open(path)
        .and_then(|file| file.set_modified(used).and_then(|()| file.sync_all()))
        .expect("aged");
}

/// Two days ago, and a further `seconds` before: long past the grace.
fn long_ago(seconds: u64) -> SystemTime {
    SystemTime::now() - Duration::from_hours(48) - Duration::from_secs(seconds)
}

/// A key of the store, distinct for each `number`.
fn key(number: u32) -> String {
    format!("{number:064x}")
}

/// What the files at `paths` take of the disk: the blocks the filesystem
/// gave them, as a collection weighs an entry.
fn weighed(paths: &[&Path]) -> u64 {
    paths
        .iter()
        .map(|path| {
            std::os::unix::fs::MetadataExt::blocks(&fs::metadata(path).expect("there")) * 512
        })
        .sum()
}

#[test]
fn what_no_root_reaches_goes_and_what_one_reaches_stays() {
    let cache = atomos_testkit::directory!();
    let record = left_record(cache.path(), "gw.manifest.json");
    let (kept, gone) = (key(1), key(2));
    let kept_step = aged_step(cache.path(), &kept, 100, long_ago(0));
    let gone_step = aged_step(cache.path(), &gone, 100, long_ago(0));
    let kept_package = used_file(cache.path(), "packages/pool", "aa.deb", 300, long_ago(0));
    let gone_package = used_file(cache.path(), "packages/pool", "bb.deb", 300, long_ago(0));
    let gone_test = used_file(cache.path(), "tests", "cc-dd.efi", 500, long_ago(0));
    register(
        cache.path(),
        &Anchor::File(record),
        &[("steps", &kept), ("packages/pool", "aa.deb")],
        Registration::Replacing,
    );
    let collected = domain(cache.path())
        .collect(&Policy::reached(None))
        .expect("collected");
    assert!(kept_step.exists() && kept_package.exists(), "reached");
    for gone in [&gone_step, &gone_package, &gone_test] {
        assert!(!gone.exists(), "{} is reached by nothing", gone.display());
    }
    assert_eq!(collected.unreached.entries, 3);
    assert!(
        collected.unreached.bytes >= 100 + 300 + 500,
        "{collected:?}"
    );
    assert_eq!(
        collected.kept,
        Amount {
            entries: 2,
            bytes: weighed(&[&kept_step, &kept_package])
        }
    );
    assert_eq!(
        (collected.over_cap, collected.roots, collected.cap),
        (Amount::default(), 0, None)
    );
}

#[test]
fn a_root_dies_with_its_record_and_what_only_it_reached_goes() {
    let cache = atomos_testkit::directory!();
    let (gw, ap) = (
        left_record(cache.path(), "gw.manifest.json"),
        left_record(cache.path(), "ap.manifest.json"),
    );
    let shared = key(1);
    let (only_gw, only_ap) = (key(2), key(3));
    for one in [&shared, &only_gw, &only_ap] {
        aged_step(cache.path(), one, 10, long_ago(0));
    }
    register(
        cache.path(),
        &Anchor::File(gw.clone()),
        &[("steps", &shared), ("steps", &only_gw)],
        Registration::Replacing,
    );
    register(
        cache.path(),
        &Anchor::File(ap.clone()),
        &[("steps", &shared), ("steps", &only_ap)],
        Registration::Replacing,
    );
    // The one record taken away; the other written again by a build that
    // keeps its results elsewhere -- another file in its place.
    fs::remove_file(&gw).expect("taken away");
    let again = cache.path().join(".ap.partial");
    fs::write(&again, "another build's record").expect("written");
    moved(Name::path(&again), Name::path(&ap), Existing::Replaced).expect("in its place");
    let collected = domain(cache.path())
        .collect(&Policy::reached(None))
        .expect("collected");
    assert_eq!(collected.roots, 2, "both roots are dead");
    assert_eq!(collected.unreached.entries, 3, "and nothing is reached");
    assert!(Roots::of(cache.path()).all().is_empty(), "no root is left");
}

#[test]
fn a_build_replaces_its_root_and_a_test_extends_it() {
    let cache = atomos_testkit::directory!();
    let record = left_record(cache.path(), "gw.manifest.json");
    let anchor = Anchor::File(record.clone());
    let (old, new) = (key(1), key(2));
    aged_step(cache.path(), &old, 10, long_ago(0));
    aged_step(cache.path(), &new, 10, long_ago(0));
    let image = used_file(cache.path(), "tests", "ab-cd.efi", 10, long_ago(0));
    register(
        cache.path(),
        &anchor,
        &[("steps", &old)],
        Registration::Replacing,
    );
    // The next build of the same record: its root in place of the last.
    register(
        cache.path(),
        &anchor,
        &[("steps", &new)],
        Registration::Replacing,
    );
    // A test of the image it left: beside it.
    register(
        cache.path(),
        &anchor,
        &[("tests", "ab-cd.efi")],
        Registration::Extending,
    );
    let roots = Roots::of(cache.path()).all();
    assert_eq!(roots.len(), 1, "one root an anchor and its bytes");
    let found = roots[0].root.as_ref().expect("reads");
    assert_eq!(
        found.references,
        set(&[("steps", &new), ("tests", "ab-cd.efi")])
    );
    // The record written anew: the root of the new bytes beside the old,
    // which dies with them.
    let again = cache.path().join(".gw.partial");
    fs::write(&again, "the next build's record").expect("written");
    moved(Name::path(&again), Name::path(&record), Existing::Replaced).expect("in its place");
    register(
        cache.path(),
        &anchor,
        &[("steps", &old)],
        Registration::Extending,
    );
    assert_eq!(
        Roots::of(cache.path()).all().len(),
        2,
        "the old and the new"
    );
    let collected = domain(cache.path())
        .collect(&Policy::reached(None))
        .expect("collected");
    assert_eq!(collected.roots, 1, "the root of the bytes no longer there");
    let roots = Roots::of(cache.path()).all();
    assert_eq!(
        roots[0].root.as_ref().expect("reads").references,
        set(&[("steps", &old)])
    );
    assert!(!image.exists(), "the test of the image before");
    // A record that is not there anchors nothing.
    let error = Roots::of(cache.path())
        .register(
            &root(
                &Anchor::File(cache.path().join("never.manifest.json")),
                None,
                &[],
            ),
            Registration::Replacing,
        )
        .expect_err("no record there");
    assert!(
        error.to_string().ends_with("never.manifest.json"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_root_registered_before_its_record_is_placed_lives_once_it_is() {
    // A build registers the root of its record's bytes before it puts the
    // record in place: once placed, the new one lives and the old dies;
    // killed between the two, the record that is there keeps its root.
    let cache = atomos_testkit::directory!();
    let record = left_record(cache.path(), "gw.manifest.json");
    let anchor = Anchor::File(record.clone());
    let (before, after, never) = (key(1), key(2), key(3));
    let before_step = aged_step(cache.path(), &before, 10, long_ago(0));
    let after_step = aged_step(cache.path(), &after, 10, long_ago(0));
    let never_step = aged_step(cache.path(), &never, 10, long_ago(0));
    register(
        cache.path(),
        &anchor,
        &[("steps", &before)],
        Registration::Replacing,
    );
    let ahead = |bytes: &[u8], reached: &str| {
        Roots::of(cache.path())
            .register(
                &Root {
                    identity: Some(atomos_cache::roots::Identity::of_bytes(bytes)),
                    ..root(&anchor, None, &[("steps", reached)])
                },
                Registration::Replacing,
            )
            .expect("registered");
    };
    let placed = b"the record of the next build";
    ahead(placed, &after);
    let survey = domain(cache.path()).survey(&Policy::reached(None));
    let mut live: Vec<bool> = survey.roots.iter().map(|root| root.live).collect();
    live.sort_unstable();
    assert_eq!(
        live,
        [false, true],
        "the new one not yet, the old one still"
    );
    fs::write(&record, placed).expect("placed");
    let collected = domain(cache.path())
        .collect(&Policy::reached(None))
        .expect("collected");
    assert!(after_step.exists() && !before_step.exists());
    assert_eq!(collected.roots, 1, "the root of the record replaced");
    // The next build killed before it placed its record: the record there
    // keeps its root, and the one never placed reaches nothing.
    ahead(b"a record never placed", &never);
    let collected = domain(cache.path())
        .collect(&Policy::reached(None))
        .expect("collected");
    assert!(after_step.exists() && !never_step.exists());
    assert_eq!(collected.roots, 1);
}

#[test]
fn a_record_touched_copied_back_or_kept_elsewhere_keeps_its_root() {
    let cache = atomos_testkit::directory!();
    let record = left_record(cache.path(), "gw.manifest.json");
    let step = aged_step(cache.path(), &key(1), 10, long_ago(0));
    let project = cache.path().join("atomos.project.yaml");
    register_for(
        cache.path(),
        &Anchor::File(record.clone()),
        Some(&project),
        &[("steps", &key(1))],
        Registration::Replacing,
    );
    let collect = || {
        domain(cache.path())
            .collect(&Policy::reached(None))
            .expect("collected")
    };
    // Touched, as a checkout or `touch` does: the same bytes.
    let touched = long_ago(0);
    aged(&record, touched);
    assert_eq!(collect().roots, 0);
    assert!(step.exists(), "touched");
    // Seen again, and not read again until it changes.
    let seen = Roots::of(cache.path()).all()[0]
        .root
        .as_ref()
        .expect("reads")
        .identity
        .and_then(|identity| identity.seen)
        .expect("seen");
    let since_epoch = touched
        .duration_since(SystemTime::UNIX_EPOCH)
        .expect("after the epoch");
    assert_eq!(
        (seen.seconds, seen.nanoseconds),
        (
            i64::try_from(since_epoch.as_secs()).expect("in range"),
            i64::from(since_epoch.subsec_nanos())
        )
    );
    // Copied back from a backup: another file, the same bytes.
    let bytes = fs::read(&record).expect("read");
    fs::remove_file(&record).expect("lost");
    fs::write(&record, &bytes).expect("restored");
    assert_eq!(collect().roots, 0);
    assert!(step.exists(), "restored");
    // Archived, and kept there: the root of the same bytes found, and the
    // copy registered with what it reaches and whose it is.
    let archive = cache.path().join("archive");
    fs::create_dir(&archive).expect("made");
    let archived = archive.join("gw.manifest.json");
    moved(
        Name::path(&record),
        Name::path(&archived),
        Existing::Refused,
    )
    .expect("moved");
    assert_eq!(
        Roots::of(cache.path()).kept(&archived).expect("kept"),
        Some(1)
    );
    let collected = collect();
    assert_eq!(collected.roots, 1, "the root where it was");
    assert!(step.exists(), "kept where it is now");
    let roots = Roots::of(cache.path()).all();
    let kept = roots[0].root.as_ref().expect("reads");
    assert_eq!(kept.anchor, Anchor::File(archived));
    assert_eq!(
        kept.project.as_ref().map(|kept| kept.file.as_path()),
        Some(project.as_path())
    );
    // A file no root has the bytes of keeps nothing; one that is not there
    // is said.
    let stranger = left_record(cache.path(), "stranger.manifest.json");
    assert_eq!(Roots::of(cache.path()).kept(&stranger).expect("read"), None);
    let error = Roots::of(cache.path())
        .kept(&cache.path().join("nowhere.json"))
        .expect_err("no file");
    assert!(
        error.to_string().ends_with("nowhere.json"),
        "{}",
        atomos_error::said(&error)
    );
}

#[test]
fn a_rehearsal_says_what_the_collection_after_it_takes_and_takes_nothing() {
    // Technique: metamorphic -- the same cache rehearsed, then collected by
    // the same policy. Oracle: CLI-060 (a rehearsal checks everything,
    // changes nothing, and says what would be done): what the rehearsal
    // says is what the collection after it does, and every entry and root
    // it names is still there between the two. The cache holds every case
    // a collection weighs apart: a dead root, an entry only it reached, one
    // a live root reaches, a file under two names nothing reaches -- freed
    // once, with its last -- one linked outside the cache, which frees
    // nothing, and a cap that takes what is reached, longest unused first.
    // What a collection tidies as it reads stays as it is too: a record
    // touched since its root was written, and a lease nobody holds.
    let cache = atomos_testkit::directory!();
    let (gone, kept) = (
        left_record(cache.path(), "gone.manifest.json"),
        left_record(cache.path(), "kept.manifest.json"),
    );
    let reached: Vec<String> = (1..=3).map(key).collect();
    let only_gone = key(9);
    let mut paths: Vec<PathBuf> = reached
        .iter()
        .zip([30, 20, 10])
        .map(|(key, older)| aged_step(cache.path(), key, 1_000, long_ago(older)))
        .collect();
    paths.push(aged_step(cache.path(), &only_gone, 1_000, long_ago(40)));
    let twin = used_file(cache.path(), "packages/pool", "aa.deb", 8_192, long_ago(5));
    let second = cache.path().join("packages/pool/bb.deb");
    atomos_testkit::links::hard(&twin, &second).expect("linked");
    let linked = used_file(cache.path(), "packages/pool", "cc.deb", 8_192, long_ago(5));
    let outside = cache.path().join("kept-elsewhere.deb");
    atomos_testkit::links::hard(&linked, &outside).expect("linked");
    paths.extend([twin, second, linked]);
    let references: Vec<(&str, &str)> = reached.iter().map(|key| ("steps", key.as_str())).collect();
    register(
        cache.path(),
        &Anchor::File(kept.clone()),
        &references,
        Registration::Replacing,
    );
    register(
        cache.path(),
        &Anchor::File(gone.clone()),
        &[("steps", only_gone.as_str())],
        Registration::Replacing,
    );
    fs::remove_file(&gone).expect("its record taken away");
    let cap = weighed(&[&paths[0]]) * 3 / 2;
    let policy = Policy::reached(Some(cap));
    aged(&kept, long_ago(0));
    let leases = cache.path().join(atomos_cache::lease::DIRECTORY);
    fs::create_dir_all(&leases).expect("made");
    let unheld = leases.join("killed");
    fs::write(&unheld, "").expect("a lease nobody holds");
    let written = || -> Vec<(PathBuf, Vec<u8>)> {
        Roots::of(cache.path())
            .all()
            .into_iter()
            .map(|found| {
                let bytes = fs::read(&found.path).expect("a root");
                (found.path, bytes)
            })
            .collect()
    };
    let before = written();

    let rehearsed = domain(cache.path()).rehearsed(&policy);
    assert!(
        paths.iter().all(|path| path.exists()),
        "a rehearsal takes no entry"
    );
    assert_eq!(written(), before, "nor any root, nor writes one again");
    assert!(unheld.exists(), "nor any lease");
    let collected = domain(cache.path()).collect(&policy).expect("collected");
    assert!(!unheld.exists(), "a collection tidies");
    assert_eq!(rehearsed, collected, "what it said is what was done");
    assert_eq!(rehearsed.roots, 1, "the dead root");
    assert_eq!(
        (rehearsed.unreached.entries, rehearsed.over_cap.entries),
        (4, 2),
        "the dead root's entry and the pool's three names; the two longest unused of three"
    );
    assert!(outside.exists(), "not the cache's");
}

#[test]
fn what_was_used_within_the_grace_stays_though_nothing_reaches_it() {
    let cache = atomos_testkit::directory!();
    let recent = aged_step(cache.path(), &key(1), 10, SystemTime::now() - GRACE / 2);
    let old = aged_step(
        cache.path(),
        &key(2),
        10,
        SystemTime::now() - GRACE - GRACE / 2,
    );
    let collected = domain(cache.path())
        .collect(&Policy::reached(None))
        .expect("collected");
    assert!(recent.exists(), "used within the grace");
    assert!(!old.exists(), "used before it");
    assert_eq!(collected.kept.entries, 1);
}

#[test]
fn a_running_build_holds_what_it_used_and_what_its_root_reaches_even_under_a_cap() {
    let cache = atomos_testkit::directory!();
    let record = left_record(cache.path(), "gw.manifest.json");
    let anchor = Anchor::File(record.clone());
    let (planned, other) = (key(1), key(2));
    let planned_step = aged_step(cache.path(), &planned, 1_000, long_ago(0));
    let other_step = aged_step(cache.path(), &other, 1_000, long_ago(0));
    register(
        cache.path(),
        &anchor,
        &[("steps", &planned)],
        Registration::Replacing,
    );
    // A build of the image under way: its record already replaced, its new
    // root not yet registered.
    let lease = Lease::taken(cache.path(), Some(&anchor), None).expect("taken");
    fs::remove_file(&record).expect("replaced");
    let used = aged_step(cache.path(), &key(3), 1_000, SystemTime::now());
    let collected = domain(cache.path())
        .collect(&Policy {
            keeping: Keeping::Reached,
            cap: Some(10),
            project: None,
            grace: Duration::ZERO,
        })
        .expect("collected");
    assert!(used.exists(), "used by the running build");
    assert!(
        planned_step.exists(),
        "reached by the root of what it builds, dead or not"
    );
    assert!(!other_step.exists(), "nobody's");
    assert_eq!(collected.roots, 0, "a running build's root stays");
    assert_eq!(
        collected.kept.entries, 2,
        "over the cap: what is held stays"
    );
    drop(lease);
    let collected = domain(cache.path())
        .collect(&Policy::reached(None))
        .expect("collected");
    assert_eq!(collected.roots, 1, "once the build is gone, so is the root");
    assert!(!planned_step.exists());
}

#[test]
fn a_command_s_project_holds_what_its_earlier_checkouts_reached_wherever_they_were() {
    // Technique: state transition of a project's roots across checkouts --
    // built in one, the checkout gone, built again from another -- with and
    // without the command's lease. Oracle: crate::lease, a command's
    // project wants every root of that project, dead or not, while it runs
    // (measurement 0204); a collection without it takes what no live root
    // reaches.
    let cache = atomos_testkit::directory!();
    let earlier = cache.path().join("earlier").join("office");
    fs::create_dir_all(&earlier).expect("a checkout");
    let (record, project) = (
        earlier.join("files.manifest.json"),
        earlier.join("atomos.project.yaml"),
    );
    fs::write(&record, "the record of files").expect("written");
    let (files, others) = (key(1), key(2));
    let files_step = aged_step(cache.path(), &files, 1_000, long_ago(0));
    let others_step = aged_step(cache.path(), &others, 1_000, long_ago(0));
    register_for(
        cache.path(),
        &Anchor::File(record.clone()),
        Some(&project),
        &[("steps", &files)],
        Registration::Replacing,
    );
    let another = cache.path().join("another").join("lobby");
    fs::create_dir_all(&another).expect("a checkout");
    let lobby = another.join("kiosk01.manifest.json");
    fs::write(&lobby, "the record of kiosk01").expect("written");
    register_for(
        cache.path(),
        &Anchor::File(lobby.clone()),
        Some(&another.join("atomos.project.yaml")),
        &[("steps", &others)],
        Registration::Replacing,
    );
    // Both checkouts gone; the office checked out again elsewhere, and its
    // command under way, under a cap.
    fs::remove_dir_all(cache.path().join("earlier")).expect("gone");
    fs::remove_file(&lobby).expect("gone");
    let command = Lease::taken(cache.path(), None, Some("office")).expect("taken");
    let under_a_cap = Policy {
        keeping: Keeping::Reached,
        cap: Some(10),
        project: None,
        grace: Duration::ZERO,
    };
    let collected = domain(cache.path())
        .collect(&under_a_cap)
        .expect("collected");
    assert!(
        files_step.exists(),
        "reached by the root an earlier checkout of the project left"
    );
    assert!(!others_step.exists(), "another project's, its root dead");
    assert_eq!(collected.roots, 1, "the other project's root alone goes");
    assert_eq!(
        collected.kept.entries, 1,
        "over the cap: what is held stays"
    );
    // The command done: its project's dead root is nobody's any more.
    drop(command);
    let collected = domain(cache.path())
        .collect(&Policy::reached(None))
        .expect("collected");
    assert_eq!(collected.roots, 1, "the earlier checkout's root goes");
    assert!(!files_step.exists());
}

#[test]
fn under_a_cap_unreached_goes_first_then_what_has_gone_longest_unused() {
    let cache = atomos_testkit::directory!();
    let record = left_record(cache.path(), "gw.manifest.json");
    // Four reached entries of a thousand bytes, the first the oldest; one
    // unreached, used lately; the cap fits two and a half of them.
    let keys: Vec<String> = (1..=4).map(key).collect();
    let paths: Vec<PathBuf> = keys
        .iter()
        .zip([40, 30, 20, 10])
        .map(|(key, older)| aged_step(cache.path(), key, 1_000, long_ago(older)))
        .collect();
    // Used within the grace -- not within the last minute, which no
    // collection takes from.
    let lately = used_file(
        cache.path(),
        "tests",
        "ee-ff.efi",
        1_000,
        SystemTime::now() - GRACE / 4,
    );
    let references: Vec<(&str, &str)> = keys.iter().map(|key| ("steps", key.as_str())).collect();
    register(
        cache.path(),
        &Anchor::File(record),
        &references,
        Registration::Replacing,
    );
    let each = weighed(&[&paths[0]]);
    let cap = 2 * each + each / 2;
    let unreached = weighed(&[&lately]);
    let collected = domain(cache.path())
        .collect(&Policy::reached(Some(cap)))
        .expect("collected");
    assert!(!lately.exists(), "the unreached goes first, grace or not");
    let left: Vec<bool> = paths.iter().map(|path| path.exists()).collect();
    assert_eq!(left, [false, false, true, true], "the longest unused next");
    assert_eq!(
        collected.over_cap,
        Amount {
            entries: 3,
            bytes: 2 * each + unreached
        }
    );
    assert_eq!(collected.kept.bytes, 2 * each);
    assert!(collected.kept.bytes <= cap);
    assert_eq!(collected.cap, Some(cap));
}

#[test]
fn an_emptied_cache_keeps_only_what_running_builds_hold() {
    let cache = atomos_testkit::directory!();
    let record = left_record(cache.path(), "gw.manifest.json");
    let reached = aged_step(cache.path(), &key(1), 10, SystemTime::now());
    register(
        cache.path(),
        &Anchor::File(record),
        &[("steps", &key(1))],
        Registration::Replacing,
    );
    let package = used_file(cache.path(), "packages/pool", "aa.deb", 10, long_ago(0));
    let lease = Lease::taken(cache.path(), None, None).expect("taken");
    let held = aged_step(cache.path(), &key(2), 10, SystemTime::now());
    aged(&reached, long_ago(0));
    let collected = domain(cache.path())
        .collect(&Policy::emptied())
        .expect("collected");
    assert!(held.exists(), "a running build's");
    assert!(!reached.exists() && !package.exists(), "everything else");
    assert_eq!(collected.unreached.entries, 2);
    drop(lease);
}

#[test]
fn a_collection_takes_nothing_that_is_not_an_entry_nor_through_a_link() {
    use std::os::unix::fs::symlink;
    let cache = atomos_testkit::directory!();
    let elsewhere = atomos_testkit::directory!();
    // Somebody else's downloads, linked in as the prober's are.
    let theirs = used_file(elsewhere.path(), "pool", "aa.deb", 10, long_ago(0));
    fs::create_dir_all(cache.path().join("packages")).expect("made");
    symlink(
        elsewhere.path().join("pool"),
        cache.path().join("packages/pool"),
    )
    .expect("linked");
    // A folder of entries that is a link, and in the store's own folders
    // what is named like an entry and is not one.
    fs::create_dir_all(elsewhere.path().join("ab")).expect("made");
    let linked = elsewhere.path().join("ab/cdef");
    fs::write(&linked, b"theirs").expect("written");
    aged(&linked, long_ago(0));
    fs::create_dir_all(cache.path().join("steps")).expect("made");
    symlink(elsewhere.path().join("ab"), cache.path().join("steps/ab")).expect("linked");
    let mut untouched = vec![theirs, linked];
    for (path, bytes) in [
        ("steps/cd/0123", b"no header".as_slice()),
        ("steps/cd/notes.txt", b"not named so"),
        ("steps/README", b"at the top"),
        ("steps/zz/0123", b"not a folder of entries"),
        ("tests/notes.txt", b"of another ending"),
    ] {
        let path = cache.path().join(path);
        fs::create_dir_all(path.parent().expect("a folder")).expect("made");
        fs::write(&path, bytes).expect("written");
        aged(&path, long_ago(0));
        untouched.push(path);
    }
    // Being written, and not a day old.
    let writing = cache.path().join("tests/.half.efi");
    fs::write(&writing, b"being written").expect("written");
    untouched.push(writing);
    let file = cache.path().join("tests/a.efi");
    symlink(cache.path().join("steps/README"), &file).expect("linked");
    untouched.push(file);
    let collected = domain(cache.path())
        .collect(&Policy::emptied())
        .expect("collected");
    for path in &untouched {
        assert!(path.exists(), "{} is not the cache's", path.display());
    }
    assert_eq!(collected.unreached, Amount::default());
    assert_eq!(collected.kept.entries, 1, "named like an entry, not one");
}

#[test]
fn what_a_crash_left_half_written_goes_once_it_is_a_day_old() {
    let cache = atomos_testkit::directory!();
    let _ = steps(cache.path());
    let staging = cache.path().join("steps/staging");
    let (abandoned, writing) = (staging.join("4242-0"), staging.join("4242-1"));
    for path in [&abandoned, &writing] {
        fs::write(path, b"half a layer").expect("written");
    }
    aged(&abandoned, long_ago(0));
    let fetched = used_file(
        cache.path(),
        "packages/pool",
        ".4242.0.aa.deb.atomos",
        10,
        long_ago(0),
    );
    let fetching = used_file(
        cache.path(),
        "packages/pool",
        ".4242.1.bb.deb.atomos",
        10,
        SystemTime::now(),
    );
    // A file arriving in staging -- a pinned download -- a day old, whose
    // lock a build holds: going on with it.
    let resumed = staging.join(".4343.0.partial");
    fs::write(&resumed, b"half a download").expect("written");
    aged(&resumed, long_ago(0));
    let holder = Lock::taken(&staging.join(".4343.lock"))
        .expect("looked")
        .expect("free");
    let _ = domain(cache.path())
        .collect(&Policy::reached(None))
        .expect("collected");
    assert!(
        !abandoned.exists() && !fetched.exists(),
        "a crash's leftovers"
    );
    assert!(writing.exists() && fetching.exists(), "writes in progress");
    assert!(resumed.exists() && holder.held(), "held by a build");
}

#[test]
fn a_root_that_does_not_read_is_taken_away_and_reaches_nothing() {
    let cache = atomos_testkit::directory!();
    let step = aged_step(cache.path(), &key(1), 10, long_ago(0));
    let roots = cache.path().join("roots");
    fs::create_dir_all(&roots).expect("made");
    let unreadable = roots.join("0123456789abcdef0123456789abcdef");
    fs::write(
        &unreadable,
        format!(
            "named scan\nproject none\nsteps {}\nsteps {}\n",
            key(1),
            key(1)
        ),
    )
    .expect("written");
    let binary = roots.join("fedcba9876543210fedcba9876543210");
    fs::write(&binary, [0xff, 0xfe]).expect("written");
    let other = roots.join("notes.txt");
    fs::write(&other, "not a root").expect("written");
    let survey = domain(cache.path()).survey(&Policy::reached(None));
    assert_eq!(survey.unreadable, 2);
    let collected = domain(cache.path())
        .collect(&Policy::reached(None))
        .expect("collected");
    assert_eq!(collected.roots, 2);
    assert!(!unreadable.exists() && !binary.exists() && !step.exists());
    assert!(other.exists(), "not named as a root is");
}

#[test]
fn one_collection_runs_at_a_time() {
    let cache = atomos_testkit::directory!();
    let step = aged_step(cache.path(), &key(1), 10, long_ago(0));
    let roots = cache.path().join("roots");
    fs::create_dir_all(&roots).expect("made");
    let lock = atomos_syscall_process::locked::Locked::exclusive(
        fs::File::create(roots.join("collecting")).expect("made"),
    )
    .expect("locked");
    assert_eq!(domain(cache.path()).collect(&Policy::reached(None)), None);
    assert!(step.exists(), "left to the collection running");
    drop(lock);
    assert!(
        domain(cache.path())
            .collect(&Policy::reached(None))
            .is_some()
    );
    assert!(!step.exists());
}

#[test]
fn a_survey_says_what_a_collection_would_take_and_takes_nothing() {
    let cache = atomos_testkit::directory!();
    let record = left_record(cache.path(), "gw.manifest.json");
    let first = aged_step(cache.path(), &key(1), 100, long_ago(0));
    aged_step(cache.path(), &key(2), 100, long_ago(0));
    aged_step(cache.path(), &key(3), 100, SystemTime::now());
    let package = used_file(cache.path(), "packages/pool", "aa.deb", 300, long_ago(0));
    register(
        cache.path(),
        &Anchor::File(record.clone()),
        &[("steps", &key(1))],
        Registration::Replacing,
    );
    register(
        cache.path(),
        &Anchor::Named("scan".to_owned()),
        &[],
        Registration::Replacing,
    );
    let _lease = Lease::taken(cache.path(), None, None).expect("taken");
    let survey = domain(cache.path()).survey(&Policy::reached(None));
    assert_eq!(survey.running, 1);
    let (steps, pool, tests) = (survey.places[0], survey.places[1], survey.places[2]);
    assert_eq!(steps.0, "steps");
    let one = weighed(&[&first]);
    assert_eq!(
        (steps.1.kept, steps.1.recent, steps.1.unreached),
        (
            Amount {
                entries: 2,
                bytes: 2 * one
            },
            Amount::default(),
            Amount {
                entries: 1,
                bytes: one
            }
        ),
        "the third is held by the running build"
    );
    assert_eq!(
        (pool.0, pool.1.unreached.bytes, tests.1),
        ("packages/pool", weighed(&[&package]), Standing::default())
    );
    let mut roots = survey.roots.clone();
    roots.sort();
    assert_eq!(
        roots,
        [
            RootStanding {
                anchor: Anchor::File(record),
                live: true,
                project: None,
                references: 1,
                exclusive: Amount {
                    entries: 1,
                    bytes: one
                },
            },
            RootStanding {
                anchor: Anchor::Named("scan".to_owned()),
                live: true,
                project: None,
                references: 0,
                exclusive: Amount::default(),
            }
        ]
    );
    assert_eq!(
        domain(cache.path()).survey(&Policy::reached(None)),
        survey,
        "nothing was taken"
    );
}

#[test]
fn two_collections_at_once_take_each_entry_once_and_nothing_reached() {
    // Two collections begun together: the first to lock the cache collects
    // it, the other leaves it to that one and takes nothing -- never half
    // each, nor an entry twice. Repeated, so that some of the rounds start
    // them while the other is still at work.
    for _ in 0..8 {
        let cache = atomos_testkit::directory!();
        let record = left_record(cache.path(), "gw.manifest.json");
        let keys: Vec<String> = (1..=400).map(key).collect();
        for key in &keys {
            aged_step(cache.path(), key, 10, long_ago(0));
        }
        let reached: Vec<(&str, &str)> = keys
            .iter()
            .step_by(2)
            .map(|key| ("steps", key.as_str()))
            .collect();
        register(
            cache.path(),
            &Anchor::File(record),
            &reached,
            Registration::Replacing,
        );
        let domain = domain(cache.path());
        let start = std::sync::Barrier::new(2);
        let collected: Vec<Option<atomos_cache::collection::Collected>> =
            std::thread::scope(|scope| {
                let both = [
                    scope.spawn(|| {
                        start.wait();
                        domain.collect(&Policy::reached(None))
                    }),
                    scope.spawn(|| {
                        start.wait();
                        domain.collect(&Policy::reached(None))
                    }),
                ];
                both.map(|one| one.join().expect("collected"))
                    .into_iter()
                    .collect()
            });
        let mut taken: Vec<u64> = collected
            .iter()
            .map(|collected| collected.map_or(0, |collected| collected.unreached.entries))
            .collect();
        taken.sort_unstable();
        assert_eq!(taken, [0, 200], "one took them all, once: {collected:?}");
        // The one that took none either found the other at work or found
        // nothing left: never a cache it took part of.
        for collected in collected.iter().flatten() {
            assert_eq!(collected.kept.entries, 200, "{collected:?}");
        }
        let store = steps(cache.path());
        for (index, key) in keys.iter().enumerate() {
            assert_eq!(
                store.get(key).expect("asked").is_some(),
                index % 2 == 0,
                "{key}"
            );
        }
    }
}

#[test]
fn a_build_that_begins_during_a_collection_is_robbed_of_nothing_it_uses() {
    // The collection reads the leases, then takes what nothing reaches,
    // oldest first. A build that takes its lease after the leases were
    // read and uses an entry the collection is about to take keeps it: the
    // entry is looked at again right before it is taken.
    let cache = atomos_testkit::directory!();
    let keys: Vec<String> = (1..=12_000).map(key).collect();
    let store = steps(cache.path());
    let path = |key: &str| cache.path().join("steps").join(&key[..2]).join(&key[2..]);
    for (index, key) in keys.iter().enumerate() {
        store.put(key, b"unreached").expect("kept");
        aged(
            &path(key),
            long_ago(u64::try_from(keys.len() - index).expect("small")),
        );
    }
    let (first, last) = (path(&keys[0]), keys[keys.len() - 1].clone());
    let domain = domain(cache.path());
    let collected = std::thread::scope(|scope| {
        let collecting = scope.spawn(|| domain.collect(&Policy::reached(None)));
        // Once the collection is taking entries, the build begins and uses
        // the one it takes last.
        let deadline =
            std::time::Instant::now() + atomos_testkit::timeout::Timeout::Start.duration();
        while first.exists() {
            assert!(std::time::Instant::now() < deadline, "nothing was taken");
            std::thread::yield_now();
        }
        let lease = Lease::taken(cache.path(), None, None).expect("taken");
        let used = store.get(&last).expect("asked");
        let collected = collecting.join().expect("collected").expect("not left");
        drop(lease);
        (collected, used)
    });
    let (collected, used) = collected;
    assert!(used.is_some(), "it was there when the build asked");
    assert!(path(&last).exists(), "and is there still");
    assert_eq!(collected.unreached.entries, 11_999, "{collected:?}");
    assert_eq!(collected.kept.entries, 1);
}

/// A cache two projects and a configuration of no project share, as
/// [`two_projects`] lays it out.
struct Shared {
    cache: atomos_syscall_process::temporary::TemporaryDirectory,
    office: PathBuf,
    lab: PathBuf,
    /// The office's own entries, the longest unused first.
    office_own: Vec<PathBuf>,
    /// The others: one the office shares with the lab, one with the
    /// configuration, and the lab's own.
    others: [PathBuf; 3],
}

/// The office's records reach four entries of their own -- the last by two
/// of its roots -- one it shares with the lab and one with a configuration
/// of no project; the lab reaches one of its own besides.
fn two_projects() -> Shared {
    let cache = atomos_testkit::directory!();
    let (office, lab) = (
        cache.path().join("office/atomos.project.yaml"),
        cache.path().join("lab/atomos.project.yaml"),
    );
    let office_own: Vec<PathBuf> = (1..=4)
        .map(|number| {
            aged_step(
                cache.path(),
                &key(number),
                1_000,
                long_ago(u64::from(100 - number)),
            )
        })
        .collect();
    let others = [
        aged_step(cache.path(), &key(10), 1_000, long_ago(200)),
        aged_step(cache.path(), &key(11), 1_000, long_ago(200)),
        aged_step(cache.path(), &key(20), 1_000, long_ago(300)),
    ];
    let office_keys: Vec<String> = (1..=4).map(key).chain([key(10), key(11)]).collect();
    let references: Vec<(&str, &str)> = office_keys
        .iter()
        .map(|key| ("steps", key.as_str()))
        .collect();
    let record = |name| Anchor::File(left_record(cache.path(), name));
    let how = Registration::Replacing;
    register_for(
        cache.path(),
        &record("gw.manifest.json"),
        Some(&office),
        &references,
        how,
    );
    register_for(
        cache.path(),
        &record("ap.manifest.json"),
        Some(&lab),
        &[("steps", &key(10)), ("steps", &key(20))],
        how,
    );
    register(
        cache.path(),
        &record("lone.manifest.json"),
        &[("steps", &key(11))],
        how,
    );
    register_for(
        cache.path(),
        &record("ap2.manifest.json"),
        Some(&office),
        &[("steps", &key(4))],
        how,
    );
    Shared {
        cache,
        office,
        lab,
        office_own,
        others,
    }
}

#[test]
fn a_project_s_cap_takes_only_what_its_own_roots_alone_reach() {
    let Shared {
        cache,
        office,
        lab,
        office_own,
        others,
    } = two_projects();
    let each = weighed(&[&office_own[0]]);
    let survey = domain(cache.path()).survey(&Policy::reached(None));
    let mut exclusive: Vec<(Option<PathBuf>, u64)> = survey
        .roots
        .iter()
        .map(|root| (root.project.clone(), root.exclusive.entries))
        .collect();
    exclusive.sort();
    assert_eq!(
        exclusive,
        [
            (None, 0),
            (Some(lab), 1),
            (Some(office.clone()), 0),
            (Some(office.clone()), 3)
        ],
        "what each root alone reaches"
    );
    let bound = Bound {
        project: office,
        bytes: 2 * each,
    };
    let collected = domain(cache.path())
        .collect(&Policy::reached(None).bounding(Some(bound)))
        .expect("collected");
    let left: Vec<bool> = office_own.iter().map(|path| path.exists()).collect();
    assert_eq!(
        left,
        [false, false, true, true],
        "the office's, longest unused first -- the last reached by two of its roots"
    );
    assert!(others.iter().all(|path| path.exists()), "nobody else's");
    assert_eq!(
        (collected.over_project.entries, collected.over_cap.entries),
        (2, 0)
    );
    assert_eq!(
        collected.project,
        Some(Amount {
            entries: 2,
            bytes: 2 * each
        })
    );
    assert_eq!(collected.project_cap, Some(2 * each));
}

#[test]
fn a_project_of_no_root_takes_nothing_and_the_machine_s_cap_takes_from_everybody() {
    let Shared {
        cache, office_own, ..
    } = two_projects();
    let each = weighed(&[&office_own[0]]);
    let collected = domain(cache.path())
        .collect(&Policy::reached(None).bounding(Some(Bound {
            project: cache.path().join("elsewhere/atomos.project.yaml"),
            bytes: 0,
        })))
        .expect("collected");
    assert_eq!(collected.project, Some(Amount::default()));
    assert_eq!(collected.over_project, Amount::default());
    let collected = domain(cache.path())
        .collect(&Policy::reached(Some(each)))
        .expect("collected");
    assert_eq!(collected.kept.entries, 1);
    assert_eq!(collected.over_cap.entries, 6, "{collected:?}");
    assert!(office_own[3].exists(), "the most lately used");
}

#[test]
fn entries_used_at_one_moment_are_taken_by_a_cap_in_the_order_of_their_names() {
    // Two reached entries of one folder, last used at the same moment, made
    // last by name first, and a cap that keeps one: the first by name goes
    // -- the order a cap takes in is the collection's own, the same in
    // every order a listing may give (its property tests).
    let cache = atomos_testkit::directory!();
    let record = left_record(cache.path(), "gw.manifest.json");
    let moment = long_ago(10);
    for key in ["aa02", "aa01"] {
        aged_step(cache.path(), key, 1_000, moment);
    }
    register(
        cache.path(),
        &Anchor::File(record),
        &[("steps", "aa01"), ("steps", "aa02")],
        Registration::Replacing,
    );
    let (first, second) = (
        cache.path().join("steps/aa/01"),
        cache.path().join("steps/aa/02"),
    );
    let each = weighed(&[&first]);
    let collected = domain(cache.path())
        .collect(&Policy::reached(Some(each)))
        .expect("collected");
    assert!(!first.exists() && second.exists());
    assert_eq!(collected.over_cap.entries, 1);
}

#[test]
fn an_entry_linked_twice_is_weighed_once_and_freed_with_its_last_name() {
    let cache = atomos_testkit::directory!();
    let package = used_file(cache.path(), "packages/pool", "aa.deb", 8_192, long_ago(10));
    let twin = cache.path().join("packages/pool/bb.deb");
    atomos_testkit::links::hard(&package, &twin).expect("linked");
    let outside = cache.path().join("kept-elsewhere.deb");
    let other = used_file(cache.path(), "packages/pool", "cc.deb", 8_192, long_ago(5));
    atomos_testkit::links::hard(&other, &outside).expect("linked");
    let each = weighed(&[&package]);
    let survey = domain(cache.path()).survey(&Policy::reached(None));
    assert_eq!(
        survey.places[1].1.unreached,
        Amount {
            entries: 3,
            bytes: 2 * each
        },
        "three names, two files"
    );
    let collected = domain(cache.path())
        .collect(&Policy::reached(None))
        .expect("collected");
    assert!(!package.exists() && !twin.exists() && !other.exists());
    assert!(outside.exists(), "not the cache's");
    assert_eq!(
        collected.unreached,
        Amount {
            entries: 3,
            bytes: each
        },
        "freed: the twins' one file; the one linked outside frees nothing"
    );
}

/// A cache with one file of the pool under two names, `aa.deb` and
/// `bb.deb`, both long unused, a root reaching `reached` of them: the cache,
/// the two names, and what the file weighs.
fn linked_pair(
    reached: &[&str],
) -> (
    atomos_syscall_process::temporary::TemporaryDirectory,
    PathBuf,
    PathBuf,
    u64,
) {
    let cache = atomos_testkit::directory!();
    let record = left_record(cache.path(), "gw.manifest.json");
    let first = used_file(cache.path(), "packages/pool", "aa.deb", 8_192, long_ago(10));
    let second = cache.path().join("packages/pool/bb.deb");
    atomos_testkit::links::hard(&first, &second).expect("linked");
    let references: Vec<(&str, &str)> = reached
        .iter()
        .map(|name| ("packages/pool", *name))
        .collect();
    register(
        cache.path(),
        &Anchor::File(record),
        &references,
        Registration::Replacing,
    );
    let each = weighed(&[&first]);
    (cache, first, second, each)
}

#[test]
fn a_file_linked_under_a_name_that_goes_and_one_that_stays_is_weighed_under_the_one_that_stays() {
    // `aa.deb`, which nothing reaches, goes; `bb.deb`, which a root reaches,
    // stays, and the file is weighed under it from the listing on -- the
    // survey beforehand, the collection and a cap all say so. (A weight
    // passed on to the name left when a weighed name goes is held by
    // `a_cap_takes_every_name_of_a_file_and_frees_it_once` and
    // `a_project_s_cap_counts_a_file_gone_once_its_other_name_is_another_project_s`.)
    let (cache, first, second, each) = linked_pair(&["bb.deb"]);
    let survey = domain(cache.path()).survey(&Policy::reached(None));
    assert_eq!(
        (survey.places[1].1.kept, survey.places[1].1.unreached),
        (
            Amount {
                entries: 1,
                bytes: each
            },
            Amount {
                entries: 1,
                bytes: 0
            }
        ),
        "the file kept under bb.deb, aa.deb taken and freeing nothing"
    );
    let collected = domain(cache.path())
        .collect(&Policy::reached(None))
        .expect("collected");
    assert!(!first.exists() && second.exists());
    assert_eq!(
        (collected.unreached, collected.kept),
        (
            Amount {
                entries: 1,
                bytes: 0
            },
            Amount {
                entries: 1,
                bytes: each
            }
        ),
        "a name taken, nothing freed, and the file kept under its other name"
    );

    // And a cap takes it under the name it is weighed under: no file is
    // left in a cache weighing nothing.
    let (cache, first, second, each) = linked_pair(&["bb.deb"]);
    let collected = domain(cache.path())
        .collect(&Policy::reached(Some(0)))
        .expect("collected");
    assert!(!first.exists() && !second.exists());
    assert_eq!(
        (collected.unreached, collected.over_cap, collected.kept),
        (
            Amount {
                entries: 1,
                bytes: 0
            },
            Amount {
                entries: 1,
                bytes: each
            },
            Amount::default()
        )
    );
}

#[test]
fn a_cap_takes_every_name_of_a_file_and_frees_it_once() {
    let (cache, first, second, each) = linked_pair(&["aa.deb", "bb.deb"]);
    let collected = domain(cache.path())
        .collect(&Policy::reached(Some(0)))
        .expect("collected");
    assert!(!first.exists() && !second.exists());
    assert_eq!(
        (collected.over_cap, collected.kept),
        (
            Amount {
                entries: 2,
                bytes: each
            },
            Amount::default()
        ),
        "two names taken, the file freed with the last"
    );
}

#[test]
fn a_project_s_cap_counts_a_file_gone_once_its_other_name_is_another_project_s() {
    // `aa.deb`, the office's alone and its longest unused, is one file with
    // `bb.deb`, the lab's: taking `aa.deb` takes the file out of what the
    // office alone reaches, which is then under its cap -- `cc.deb` stays.
    let cache = atomos_testkit::directory!();
    let (office, lab) = (
        cache.path().join("office/atomos.project.yaml"),
        cache.path().join("lab/atomos.project.yaml"),
    );
    let first = used_file(cache.path(), "packages/pool", "aa.deb", 8_192, long_ago(20));
    let second = cache.path().join("packages/pool/bb.deb");
    atomos_testkit::links::hard(&first, &second).expect("linked");
    let other = used_file(cache.path(), "packages/pool", "cc.deb", 8_192, long_ago(10));
    let how = Registration::Replacing;
    register_for(
        cache.path(),
        &Anchor::File(left_record(cache.path(), "gw.manifest.json")),
        Some(&office),
        &[("packages/pool", "aa.deb"), ("packages/pool", "cc.deb")],
        how,
    );
    register_for(
        cache.path(),
        &Anchor::File(left_record(cache.path(), "ap.manifest.json")),
        Some(&lab),
        &[("packages/pool", "bb.deb")],
        how,
    );
    let each = weighed(&[&first]);
    let collected = domain(cache.path())
        .collect(&Policy::reached(None).bounding(Some(Bound {
            project: office,
            bytes: each,
        })))
        .expect("collected");
    assert!(!first.exists() && second.exists() && other.exists());
    assert_eq!(
        (collected.over_project, collected.project, collected.kept),
        (
            Amount {
                entries: 1,
                bytes: 0
            },
            Some(Amount {
                entries: 1,
                bytes: each
            }),
            Amount {
                entries: 2,
                bytes: 2 * each
            }
        ),
        "one name taken, nothing freed, the file kept under the lab's name"
    );
}

#[test]
fn a_root_s_file_a_crash_left_half_written_goes_once_it_is_a_day_old() {
    let cache = atomos_testkit::directory!();
    let roots = cache.path().join("roots");
    fs::create_dir_all(&roots).expect("made");
    let (left, writing) = (roots.join(".4242-0"), roots.join(".4242-1"));
    for path in [&left, &writing] {
        fs::write(path, b"anchor").expect("written");
    }
    aged(&left, long_ago(0));
    let _ = domain(cache.path())
        .collect(&Policy::reached(None))
        .expect("collected");
    assert!(!left.exists() && writing.exists());
}

/// `path`'s permissions set to `mode`.
fn permitted(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt as _;
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).expect("permitted");
}

#[test]
fn a_root_that_cannot_be_written_is_refused_and_one_that_cannot_be_taken_is_left() {
    let cache = atomos_testkit::directory!();
    let record = left_record(cache.path(), "gw.manifest.json");
    register(
        cache.path(),
        &Anchor::File(record.clone()),
        &[],
        Registration::Replacing,
    );
    // The lock a collection takes is there before the directory is closed.
    domain(cache.path())
        .collect(&Policy::reached(None))
        .expect("collected");
    fs::remove_file(&record).expect("the record gone");
    let roots = cache.path().join("roots");
    permitted(&roots, 0o555);
    let other = left_record(cache.path(), "ap.manifest.json");
    let refused = Roots::of(cache.path()).register(
        &root(&Anchor::File(other), None, &[("steps", &key(1))]),
        Registration::Replacing,
    );
    assert!(
        matches!(refused, Err(atomos_cache::Error::Unusable { .. })),
        "{refused:?}"
    );
    // A root whose record is gone, which cannot be taken away: left where
    // it is, and not counted as taken.
    let collected = domain(cache.path())
        .collect(&Policy::reached(None))
        .expect("collected");
    assert_eq!(collected.roots, 0);
    let left: Vec<_> = fs::read_dir(&roots)
        .expect("the roots")
        .map(|entry| entry.expect("an entry").file_name())
        .collect();
    assert!(
        left.iter()
            .all(|name| !name.to_string_lossy().starts_with('.')),
        "nothing half written left: {left:?}"
    );
    assert_eq!(Roots::of(cache.path()).all().len(), 1);
    permitted(&roots, 0o755);
    let collected = domain(cache.path())
        .collect(&Policy::reached(None))
        .expect("collected");
    assert_eq!(collected.roots, 1);
    assert!(Roots::of(cache.path()).all().is_empty());
}

#[test]
fn a_lease_that_cannot_be_made_leaves_nothing_and_what_is_no_lease_holds_nothing() {
    let cache = atomos_testkit::directory!();
    // An anchor no path can be made absolute from: refused, and its
    // half-made lease taken away again.
    let refused = Lease::taken(cache.path(), Some(&Anchor::File(PathBuf::new())), None);
    assert!(
        matches!(refused, Err(atomos_cache::Error::Unusable { .. })),
        "{:?}",
        refused.map(drop)
    );
    let leases = cache.path().join("leases");
    assert_eq!(fs::read_dir(&leases).expect("the leases").count(), 0);
    // A folder there is no lease, nor a file nobody may open: nobody is
    // running, and both are left.
    fs::create_dir(leases.join("not-a-lease")).expect("a folder");
    let unopened = leases.join("1-1");
    fs::write(&unopened, b"").expect("a file");
    permitted(&unopened, 0o000);
    let old = aged_step(cache.path(), &key(1), 10, long_ago(0));
    let survey = domain(cache.path()).survey(&Policy::reached(None));
    assert_eq!(survey.running, 0);
    domain(cache.path())
        .collect(&Policy::reached(None))
        .expect("collected");
    assert!(!old.exists());
    assert!(leases.join("not-a-lease").is_dir());
    assert!(unopened.exists());
}

/// Whether `path` is gone within `within`: looked at each time the kernel
/// says a name was taken from its directory or moved out of it (inotify),
/// never after a pause. The directory is watched before the first look, so
/// that nothing taken after it goes unsaid; a directory taken away whole
/// takes the name with it (`atomos_testkit::watched`).
fn taken(path: &Path, within: atomos_testkit::timeout::Timeout) -> bool {
    use atomos_syscall::fs::inotify::WatchFlags;
    use atomos_testkit::watched::until;
    let directory = path.parent().expect("a directory");
    until(
        directory,
        WatchFlags::DELETE | WatchFlags::MOVED_FROM,
        within.duration(),
        || !path.exists(),
    )
}

#[test]
fn a_collection_killed_midway_leaves_every_entry_whole_or_gone() {
    // The child: collect, saying first that it has begun.
    if let Some(cache) = std::env::var_os(CHILD) {
        let cache = PathBuf::from(cache);
        fs::write(cache.join("begun"), b"").expect("said");
        let _ = Domain::new(&cache, &PLACES).collect(&Policy::reached(None));
        return;
    }
    let cache = atomos_testkit::directory!();
    let record = left_record(cache.path(), "gw.manifest.json");
    let keys: Vec<String> = (1..=12_000).map(key).collect();
    let payload = |key: &str| key.as_bytes().repeat(4);
    let path = |key: &str| cache.path().join("steps").join(&key[..2]).join(&key[2..]);
    let store = steps(cache.path());
    for key in &keys {
        store.put(key, &payload(key)).expect("kept");
        aged(&path(key), long_ago(0));
    }
    let reached: Vec<(&str, &str)> = keys
        .iter()
        .step_by(3)
        .map(|key| ("steps", key.as_str()))
        .collect();
    register(
        cache.path(),
        &Anchor::File(record),
        &reached,
        Registration::Replacing,
    );
    let mut child = atomos_testkit::run::command(std::env::current_exe().expect("this test"))
        .args([
            "--exact",
            "a_collection_killed_midway_leaves_every_entry_whole_or_gone",
            "--test-threads=1",
        ])
        .env(CHILD, cache.path())
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .spawn()
        .expect("started");
    // Killed once it has taken the first entry it takes: the one unreached
    // and used longest ago.
    let first = path(&keys[1]);
    assert!(
        taken(&first, atomos_testkit::timeout::Timeout::Start),
        "the child took nothing"
    );
    child.kill().expect("killed");
    let _ = child.wait().expect("ended");
    // Every entry is there whole, or gone; every reached one is there. Read
    // as the files they are: a read through the store would use them.
    let mut left = 0;
    for (index, key) in keys.iter().enumerate() {
        match fs::read(path(key)) {
            Ok(read) => {
                assert_eq!(&read[..13], b"atomos-cache\n", "{key} begins as an entry");
                assert_eq!(read[21..], payload(key), "{key} whole");
                left += 1;
            }
            Err(error) => {
                assert_eq!(error.kind(), std::io::ErrorKind::NotFound, "{key}");
                assert!(index % 3 != 0, "{key} is reached");
            }
        }
    }
    assert!(
        (4_001..12_000).contains(&left),
        "killed midway, not before or after: {left} left"
    );
    // And the next collection finishes what this one began.
    let collected = domain(cache.path())
        .collect(&Policy::reached(None))
        .expect("collected");
    assert_eq!(collected.unreached.entries, left - 4_000);
    assert_eq!(collected.kept.entries, 4_000);
}

#[test]
fn a_dead_root_registered_again_before_it_is_taken_away_stays() {
    // A collection finds a root dead, and before it takes it away the root
    // is alive again -- its record copied back -- or its anchor's build has
    // begun: looked at again under the roots' lock, it stays.
    let cache = atomos_testkit::directory!();
    let record = left_record(cache.path(), "gw.manifest.json");
    let anchor = Anchor::File(record.clone());
    register(
        cache.path(),
        &anchor,
        &[("steps", &key(1))],
        Registration::Replacing,
    );
    let bytes = fs::read(&record).expect("read");
    fs::remove_file(&record).expect("gone");
    let roots = Roots::of(cache.path());
    let dead: Vec<PathBuf> = roots.all().into_iter().map(|found| found.path).collect();
    assert!(!roots.all()[0].root.as_ref().expect("reads").live());
    fs::write(&record, &bytes).expect("copied back");
    assert_eq!(
        roots.taken_away(&dead, |root| !root.live()),
        0,
        "alive again"
    );
    fs::remove_file(&record).expect("gone again");
    let running = std::collections::BTreeSet::from([anchor]);
    assert_eq!(
        roots.taken_away(&dead, |root| !root.live()
            && !running.contains(&root.anchor)),
        0,
        "its build has begun"
    );
    assert_eq!(
        roots.taken_away(&dead, |root| !root.live()),
        1,
        "dead still"
    );
    assert!(roots.all().is_empty());
    // A root's file gone already, or one that does not read: the one is
    // not counted, the other taken.
    let unreadable = cache.path().join("roots/0123456789abcdef0123456789abcdef");
    fs::write(&unreadable, "not a root").expect("written");
    assert_eq!(
        roots.taken_away(&[dead[0].clone(), unreadable], |_| true),
        1
    );
}

#[test]
fn an_image_seen_as_it_was_is_not_read_again_when_a_test_extends_its_root() {
    // A test's image is gigabytes: registered again while the system says
    // of it what it said, its bytes are the ones read before.
    let cache = atomos_testkit::directory!();
    let image = used_file(cache.path(), "images", "gw.raw", 4096, long_ago(0));
    let anchor = Anchor::File(image.clone());
    register(
        cache.path(),
        &anchor,
        &[("tests", "aa-bb.efi")],
        Registration::Extending,
    );
    permitted(&image, 0o000);
    register(
        cache.path(),
        &anchor,
        &[("tests", "aa-cc.efi")],
        Registration::Extending,
    );
    permitted(&image, 0o644);
    let roots = Roots::of(cache.path()).all();
    assert_eq!(roots.len(), 1, "one root, extended");
    assert_eq!(
        roots[0].root.as_ref().expect("reads").references,
        set(&[("tests", "aa-bb.efi"), ("tests", "aa-cc.efi")])
    );
    // Changed as the system sees it: read again, and refused where it
    // cannot be.
    aged(&image, long_ago(10));
    permitted(&image, 0o000);
    let refused = Roots::of(cache.path()).register(
        &root(&anchor, None, &[("tests", "aa-dd.efi")]),
        Registration::Extending,
    );
    permitted(&image, 0o644);
    assert!(
        matches!(refused, Err(atomos_cache::Error::Unusable { .. })),
        "{refused:?}"
    );
}

#[test]
fn a_build_s_own_collection_takes_what_only_the_record_it_replaced_reached() {
    // At the end of a build its lease is still held. The root of the record
    // it replaced is superseded by the root of the record it put in place:
    // what only the old one reached goes now, not at the next build.
    let cache = atomos_testkit::directory!();
    let record = left_record(cache.path(), "gw.manifest.json");
    let anchor = Anchor::File(record.clone());
    let (old, kept) = (key(1), key(2));
    let old_step = aged_step(cache.path(), &old, 10, long_ago(0));
    let kept_step = aged_step(cache.path(), &kept, 10, long_ago(0));
    register(
        cache.path(),
        &anchor,
        &[("steps", &old), ("steps", &kept)],
        Registration::Replacing,
    );
    let lease = Lease::taken(cache.path(), Some(&anchor), None).expect("taken");
    // Mid-build: the record before is there, and all it reaches is held.
    let survey = domain(cache.path()).survey(&Policy::reached(None));
    assert_eq!(survey.places[0].1.kept.entries, 2);
    fs::write(&record, "the record of this build").expect("placed");
    register(
        cache.path(),
        &anchor,
        &[("steps", &kept)],
        Registration::Replacing,
    );
    let collected = domain(cache.path())
        .collect(&Policy::reached(None))
        .expect("collected");
    assert!(!old_step.exists() && kept_step.exists());
    assert_eq!((collected.roots, collected.unreached.entries), (1, 1));
    drop(lease);
}

#[test]
fn an_entry_a_cap_cannot_take_is_kept_and_the_next_taken_in_its_place() {
    let cache = atomos_testkit::directory!();
    let record = left_record(cache.path(), "gw.manifest.json");
    // Three reached entries in folders of their own; the oldest in a folder
    // nothing can be taken from.
    let (oldest, older, newest) = (
        aged_step(cache.path(), "aa01", 1_000, long_ago(30)),
        aged_step(cache.path(), "bb01", 1_000, long_ago(20)),
        aged_step(cache.path(), "cc01", 1_000, long_ago(10)),
    );
    register(
        cache.path(),
        &Anchor::File(record),
        &[("steps", "aa01"), ("steps", "bb01"), ("steps", "cc01")],
        Registration::Replacing,
    );
    let each = weighed(&[&oldest]);
    let folder = oldest.parent().expect("a folder").to_owned();
    permitted(&folder, 0o555);
    let collected = domain(cache.path())
        .collect(&Policy::reached(Some(2 * each)))
        .expect("collected");
    permitted(&folder, 0o755);
    assert!(oldest.exists() && !older.exists() && newest.exists());
    assert_eq!(collected.over_cap.entries, 1);
    assert_eq!(collected.kept.bytes, 2 * each);
}

/// Requirement: a retained place is kept whole -- whatever reaches it, under
/// any cap -- and emptied only deliberately (Q-307; roadmap M24.2, the
/// recipes' sources). Technique: decision table over the three policies.
/// Oracle: the entry still there, or gone.
#[test]
fn a_retained_place_goes_only_when_the_cache_is_emptied() {
    let cache = atomos_testkit::directory!();
    let places = [
        Place {
            name: "steps",
            layout: Layout::Store,
            retained: false,
        },
        Place {
            name: "sources",
            layout: Layout::Store,
            retained: true,
        },
    ];
    let domain = Domain::new(cache.path(), &places);
    let (source, step) = (key(1), key(2));
    Store::open(cache.path().join("sources"))
        .expect("a store")
        .put(&source, b"a release")
        .expect("kept");
    let source_path = cache
        .path()
        .join("sources")
        .join(&source[..2])
        .join(&source[2..]);
    aged(&source_path, long_ago(0));
    let step_path = aged_step(cache.path(), &step, 100, long_ago(0));
    for policy in [Policy::reached(None), Policy::reached(Some(0))] {
        let collected = domain.collect(&policy).expect("collected");
        assert!(source_path.exists(), "{policy:?} keeps what is retained");
        // Outside the cap: counted apart, and nothing taken over it.
        assert_eq!(collected.retained.entries, 1, "{collected:?}");
        assert_eq!(collected.kept, Amount::default(), "{collected:?}");
        assert_eq!(collected.over_cap, Amount::default(), "{collected:?}");
    }
    assert!(!step_path.exists(), "what nothing reaches goes");
    let emptied = domain.collect(&Policy::emptied()).expect("emptied");
    assert!(!source_path.exists(), "emptied deliberately");
    assert_eq!(emptied.unreached.entries, 1);
}
