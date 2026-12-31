// SPDX-License-Identifier: Apache-2.0

//! The same bytes twice (§13; the owner's D-20261225-0413-5, "the same
//! image built twice on the same machine and compared"): the flagship
//! example built, built again from its record (Q-328: a second build uses
//! that list alone) and built a third time from its lock list, each time in
//! a cache of its own -- the first and the third each with a store of
//! recipe results of its own too, so that every recipe is compiled again,
//! OpenZFS's module among them -- is one image, compared file by file by
//! the comparer `release compare` holds two releases to, its first
//! difference named with the step that wrote it and the key its result is
//! kept under; and the first two records say the same thing but when and
//! where the second took its release files from; and the record with one
//! package's SHA-256 changed is refused,
//! naming the package, before any step runs. The first is built on a state
//! of the archive snapshot.debian.org holds already, which its lock list
//! names: a build from a record takes its state from there, and a test that
//! waited for an import of Debian's would test the import.

use atomos_testkit::qemu::workspace;

use crate::acceptance::atomos_test::its_steps_are_its_own;
use crate::acceptance::building::{
    atomos_build_answered, build_alone, built_alone, built_from_record, flagship_in,
    recipes_of_its_own, recipes_taken_from, signing_keys, the_flagship_is_as_checked_out,
    the_keys_of,
};
use crate::acceptance::desktop::a_desktop_project;
use crate::acceptance::reproducible::{
    archive_state, every_account_was_made_on_the_archive_s_day, record_of,
    the_same_build_again_is_its_cache_s, the_same_file_by_file, what_was_built, what_was_listed,
};

/// The warning a build from the record of a dirty atomos raises.
const DIRTY: &str = "record-of-a-dirty-build";

/// The warning a build of a lock list the archive has moved on from raises.
const BEHIND: &str = "lock-behind-archive";

/// The release files of a state of Debian's archive that
/// snapshot.debian.org holds since 2026-12-22 -- trixie of 2026-11-21, its
/// updates and its security suite of 2026-12-22 -- as a build's record
/// names them (`archive.releases`): what the first build is built on, so
/// that the build from its record takes an import that is there, never one
/// that waits on snapshot.debian.org (REQ-BUILD-710).
/// Raised from a later record where its packages have long left the
/// mirror's pool, which a build then takes from snapshot.debian.org.
const HELD: &str = include_str!("../fixtures/held-state/releases.json");

/// The project's lock list of the flagship copied at `project`, written to
/// name the state [`HELD`] and nothing else: its first build takes that
/// state, from snapshot.debian.org where the archive moved on, and its
/// packages beside it. The state's digest.
fn held_by_the_lock_list(project: &std::path::Path) -> String {
    let releases: Vec<atomos_engine::upstream::ReleaseFile> =
        atomos_json::from_str(HELD).expect("release files");
    let state = atomos_hexadecimal::encode(atomos_engine::upstream::state_of(&releases));
    std::fs::write(
        project.join("atomos.project.lock"),
        atomos_engine::lock::Lock::of(releases, Vec::new()).text(),
    )
    .expect("the lock list");
    state
}

/// The record of the build at `at` as [`what_was_built`] reads it, and
/// without where each release file was taken from: a build from a record
/// takes them from snapshot.debian.org and says the import (Q-328), which
/// is where it ran, not what went into it -- nor the warning a build from
/// the record of a dirty atomos raises ([`DIRTY`]), which says who ran it,
/// nor the one a build of a lock list behind the archive raises
/// ([`BEHIND`]), which says when it ran: a build from a record takes no
/// lock list.
fn what_was_built_wherever(at: &std::path::Path) -> atomos_json::Value {
    let mut record = what_was_built(at);
    if let Some(releases) = record["archive"]["releases"].as_array_mut() {
        for release in releases {
            if let Some(release) = release.as_object_mut() {
                release.remove("snapshot");
            }
        }
    }
    if let Some(warnings) = record["warnings"].as_array_mut() {
        warnings.retain(|warning| warning["id"] != DIRTY && warning["id"] != BEHIND);
    }
    record
}

/// The compiler `rustc -vV` says it is, in the checkout, as a record names
/// one: what the release's flags state for every program they build
/// (ci/release-flags.sh).
fn the_compiler() -> atomos_json::Value {
    let out = atomos_testkit::run::command("rustc")
        .arg("-vV")
        .current_dir(env!("CARGO_MANIFEST_DIR"))
        .output()
        .expect("rustc runs");
    assert!(out.status.success(), "rustc -vV");
    let said = String::from_utf8_lossy(&out.stdout).into_owned();
    let field = |name: &str| {
        said.lines()
            .find_map(|line| line.strip_prefix(name))
            .unwrap_or_else(|| panic!("rustc -vV says no {name}: {said}"))
            .to_owned()
    };
    atomos_json::json!({"release": field("release: "), "commit": field("commit-hash: ")})
}

/// Whether the record of the build at `at` warns that it was built from
/// the record of a dirty atomos.
fn warned_dirty(at: &std::path::Path) -> bool {
    record_of(at)["warnings"]
        .as_array()
        .is_some_and(|warnings| warnings.iter().any(|warning| warning["id"] == DIRTY))
}

/// Verifies: REQ-BUILD-710, REQ-BUILD-709. Technique: scenario -- a build,
/// a build from its record into a cache of its own, a build from its lock
/// list into a cache and a store of recipe results of its own, and a build
/// from the record changed in one package's SHA-256. Oracle: Q-328 as
/// narrowed by D-20261225-0413-5 -- the same inputs give the same result,
/// file by file and byte for byte; a record changed after it was written
/// is refused, naming the input.
#[test]
fn the_same_configuration_built_twice_is_the_same_image() {
    // §13 as a standing check rather than a measurement: the flagship example,
    // built, and built again from its record, each time in a cache of its own
    // so that every step runs again, is one file byte for byte -- and two
    // records that say the same thing but when. Here rather than in a test
    // of its own because it needs what the acceptance tests need: the
    // archive, snapshot.debian.org, and a merge run's time.
    // One configuration is one machine of one project, signed with its keys
    // and carrying its own vault: the second build takes the first's keys
    // directory, since what a build signs -- the UKI, the loader and the
    // OpenZFS modules it builds -- is part of its bytes; and both builds read
    // one project's vault, whose compartment of the machine keeps the vault
    // the image carries (Q-489). A vault the second build sealed again for
    // nothing would be another image.
    // Each its own version (Q-325): no version is in the image's bytes.
    // The first with a store of recipe results of its own, which the
    // second takes: a build from a record compiles no recipe, as its record
    // names none of the packages a recipe's build installs, and refuses
    // them -- a workaround for the defect findings.tsv imagerepeat-r1-7
    // names (high; dispatch/queue/03-recordrecipes.brief), gone with it,
    // and roadmap M24.72's waits. The third, from the lock list the
    // first wrote, with a store of its own: it compiles OpenZFS's module
    // and the XDP program again (D-20261225-0413-5: "perhaps without the
    // cache"). None takes what the effect stage's recipes job built.
    // All from one copy of the project, outside the source tree. The
    // second takes the first's record and nothing else: the archive's state
    // it names from snapshot.debian.org whatever Debian published since, and
    // every package it names, from the downloads every test shares.
    let at = workspace();
    let (first, second) = (at.directory("first"), at.directory("second"));
    let flagship = flagship_in(&first);
    let held = held_by_the_lock_list(flagship.parent().expect("the project's directory"));
    let flagship = flagship.display().to_string();
    recipes_of_its_own(&first);
    recipes_taken_from(&second, &first);
    let one = built_alone(&first, &flagship, false);
    assert_eq!(
        archive_state(&record_of(&first)),
        &atomos_json::json!(held),
        "the first build is built on the state its lock list names"
    );
    the_keys_of(&first, &second);
    let record = first.join("image.manifest.json");
    let other = built_from_record(&second, &flagship, &record);
    assert_eq!(
        archive_state(&record_of(&first)),
        archive_state(&record_of(&second)),
        "one record, one state"
    );
    // The compiler the atomos that built both was built with, as its
    // tooling stated it: `rustc -vV`'s where the release's flags built it,
    // and none stated where they did not (REQ-BUILD-707).
    let compiler = match atomos_version::TOOLCHAIN {
        Some(_) => the_compiler(),
        None => atomos_json::Value::Null,
    };
    assert_eq!(record_of(&first)["toolchain"], compiler);

    // When each was built is the one thing the two may say differently,
    // and where the second took its release files from.
    assert_eq!(
        what_was_built_wherever(&first),
        what_was_built_wherever(&second)
    );
    // The second warns where the atomos that built both is of a dirty
    // tree, and the first never (decision 0068).
    let dirty = record_of(&first)["commit"]
        .as_str()
        .is_some_and(|commit| commit.ends_with("-dirty"));
    assert_eq!(
        (warned_dirty(&first), warned_dirty(&second)),
        (false, dirty)
    );
    assert_eq!(what_was_listed(&first), what_was_listed(&second));
    // Compared after the records, which say what went into each, and file
    // by file: a byte of the UKI says nothing, its first difference is the
    // checksum in its header, whatever changed below it.
    the_same_file_by_file(&first, &second);
    assert!(
        one == other,
        "a build and the build from its record, recorded alike, differ: {} and {} bytes, \
         first at byte {:?}, last at byte {:?}",
        one.len(),
        other.len(),
        one.iter().zip(&other).position(|(a, b)| a != b),
        one.iter().zip(&other).rposition(|(a, b)| a != b)
    );
    // And built a third time, every recipe compiled again: one image.
    let third = at.directory("third");
    recipes_of_its_own(&third);
    the_keys_of(&first, &third);
    let again = built_alone(&third, &flagship, false);
    assert_eq!(
        archive_state(&record_of(&first)),
        archive_state(&record_of(&third)),
        "one lock list, one state"
    );
    the_same_file_by_file(&first, &third);
    assert!(
        one == again,
        "a build and the build of its lock list with every recipe compiled again differ"
    );
    every_account_was_made_on_the_archive_s_day(&first);
    a_record_changed_in_one_package_is_refused_naming_it(
        &at.directory("changed"),
        &first,
        &flagship,
    );
    the_same_build_again_is_its_cache_s(&first, &flagship, &one);
    the_flagship_is_as_checked_out();
    each_in_a_cache_of_its_own(&[&first, &second, &third]);
}

/// Each build of `built`, compared with another, was built into a cache of
/// its own alone, whatever the run shares (D-20261229-1656): every step
/// ran in it -- its record says so, [`built_alone`] holds -- and none came
/// from another test's run of it.
fn each_in_a_cache_of_its_own(built: &[&std::path::Path]) {
    for at in built {
        assert!(
            its_steps_are_its_own(&at.join("cache")),
            "{} was built into a cache of its own alone",
            at.display()
        );
    }
}

#[test]
fn the_desktop_built_twice_is_the_same_image() {
    // The image's caches are built last, over the finished tree at the
    // times it ships with (CONTRIBUTING §15.18): fontconfig's, the icon
    // themes', the schemas', GIO's, the MIME database's, gdk-pixbuf's and
    // the linker's -- each a program's output, which records what it read.
    // The desktop holds every one of them, so its image built twice, each
    // time in a cache of its own and from one project and one set of keys,
    // is one file byte for byte, as the flagship's is -- each with a store of
    // recipe results of its own too, so that nothing one built is the
    // other's.
    let at = workspace();
    let (first, second) = (at.directory("first"), at.directory("second"));
    recipes_of_its_own(&first);
    recipes_of_its_own(&second);
    let public = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHCqk2kP4xB2tfuL6WwqnMvFtPKy6WkZf0iZ4Jr0lXl3 \
                  desktop@test";
    let (machine, its_copy) = (
        a_desktop_project(&first, public, ""),
        a_desktop_project(&second, public, ""),
    );
    signing_keys(&first.join("keys"));
    let mut image = build_alone(&first, &machine.display().to_string());
    // The keys the first build made -- root's SSH key among them, which
    // the configuration has generated -- are the second's too.
    the_keys_of(&first, &second);
    let rebuilt = build_alone(&second, &its_copy.display().to_string());
    if record_of(&first)["archive"] != record_of(&second)["archive"] {
        // Debian published between the two builds (Q-079): the first is
        // built once more, in the world the second was built in -- and in
        // a cache of its own again, as every build here is: a release file
        // signed again over the same indexes moves the archive's state and
        // no step's key, and the first build's own cache answered all 41
        // steps of it (part 1 of QA's look at d13bb87ea43).
        std::fs::remove_dir_all(first.join("cache")).expect("the first build's cache removed");
        recipes_of_its_own(&first);
        image = build_alone(&first, &machine.display().to_string());
    }
    assert_eq!(
        archive_state(&record_of(&first)),
        archive_state(&record_of(&second)),
        "one lock list, one state"
    );
    assert_eq!(what_was_built(&first), what_was_built(&second));
    each_in_a_cache_of_its_own(&[&first, &second]);
    the_same_file_by_file(&first, &second);
    assert!(
        image == rebuilt,
        "the desktop built twice, recorded alike, differs: {} and {} bytes, first at byte \
         {:?}, last at byte {:?}",
        image.len(),
        rebuilt.len(),
        image.iter().zip(&rebuilt).position(|(a, b)| a != b),
        image.iter().zip(&rebuilt).rposition(|(a, b)| a != b)
    );
}

/// The record of the build at `first` of `flagship`, one package's SHA-256
/// changed, built from at `at`: refused before any step runs, naming the
/// package and both SHA-256s (Q-328; REQ-BUILD-709).
fn a_record_changed_in_one_package_is_refused_naming_it(
    at: &std::path::Path,
    first: &std::path::Path,
    flagship: &str,
) {
    the_keys_of(first, at);
    let mut record = record_of(first);
    let package = record["packages"]
        .as_array_mut()
        .and_then(|packages| {
            packages
                .iter_mut()
                .find(|package| package["path"].is_string())
        })
        .expect("a package from the archive");
    let (name, sha256) = (
        package["name"].as_str().expect("a name").to_owned(),
        package["sha256"].as_str().expect("a SHA-256").to_owned(),
    );
    let changed = "0".repeat(64);
    package["sha256"] = changed.clone().into();
    let path = at.join("changed.manifest.json");
    std::fs::write(&path, record.to_string()).expect("written");
    let out = atomos_build_answered(at, flagship)
        .args(["--from-record".as_ref(), path.as_os_str()])
        .output()
        .expect("atomos runs");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(!out.status.success(), "{said}");
    assert!(
        said.contains(&format!("not as recorded: the record names {name} "))
            && said.contains(&format!(
                "its .deb {changed}, and the recorded state's index names its .deb {sha256}"
            )),
        "{said}"
    );
    assert!(
        !at.join("image.manifest.json").exists(),
        "nothing was built: {said}"
    );
}
