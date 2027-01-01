// SPDX-License-Identifier: Apache-2.0

//! One build in every image (decision 0318): two machines of one project,
//! built as they ship, each in a cache of its own and with a store of
//! recipe results of its own, carry one build of every program and package
//! they share.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

use atomos_concordance::{Carried, Concordance, Identity};
use atomos_testkit::qemu::workspace;

use crate::acceptance::building::{built, db_certificate, the_project_keys_of};
use crate::acceptance::projects::{BACKED_UP, with_its_vault};

/// What the image built into `at` carries, as its record says it, signed
/// under the db key in `at/keys`.
fn carried_by(at: &Path) -> Carried {
    let record = std::fs::read_to_string(at.join("image.manifest.json"))
        .expect("the record is beside the image");
    let key = atomos_engine::carried::project_key(&db_certificate(&at.join("keys")));
    atomos_engine::carried::read(&record, &key)
        .unwrap_or_else(|unread| panic!("{}", atomos_error::said(&unread)))
}

/// A store of recipe results of the build into `at`'s own, made before the
/// build: the acceptance tests otherwise share one across a run, where the
/// first build of a pool compiles OpenZFS for every other.
fn recipes_of_its_own(at: &Path) -> PathBuf {
    let recipes = at.join("cache").join(atomos_cache::places::RECIPES);
    std::fs::create_dir_all(&recipes).expect("a store of recipe results");
    recipes
}

/// Every file under `directory`, by its place below it.
fn kept_in(directory: &Path) -> BTreeSet<PathBuf> {
    let mut kept = BTreeSet::new();
    let mut pending = vec![directory.to_owned()];
    while let Some(next) = pending.pop() {
        for entry in std::fs::read_dir(&next).expect("a directory of the store") {
            let path = entry.expect("an entry").path();
            if path.is_dir() {
                pending.push(path);
            } else {
                kept.insert(
                    path.strip_prefix(directory)
                        .expect("below the store")
                        .to_owned(),
                );
            }
        }
    }
    kept
}

/// Verifies: REQ-BUILD-1, REQ-BUILD-3, C-BUILD-1. Technique: scenario. Oracle: specification.
#[test]
fn two_machines_of_one_project_carry_one_build_of_everything_they_share() {
    // A site's backup hub and a file server it pulls: two machines of one
    // project, each with a pool, so that each carries the OpenZFS modules
    // the build compiles and signs as well as the programs atomos lays and
    // Debian's packages. Each is built as it ships into a cache of its own
    // with a store of recipe results of its own, so that every step runs
    // and OpenZFS is compiled twice; from one copy of the project, so that
    // both take its one lock list; and the second with the first's db key.
    let at = workspace();
    let project = with_its_vault(
        BACKED_UP,
        &[
            "atomos.project.yaml",
            "keeper.atomos.yaml",
            "files.atomos.yaml",
        ],
        &at.join("backed-up"),
    );
    let (hub, server) = (at.directory("keeper"), at.directory("files"));
    let compiled = [recipes_of_its_own(&hub), recipes_of_its_own(&server)];
    built(
        &hub,
        &project.join("keeper.atomos.yaml").display().to_string(),
        false,
        None,
    );
    // Every machine of a project signs with the project's db key (Q-405),
    // each with a PCR policy key of its own (decision 0065).
    the_project_keys_of(&hub, &server);
    built(
        &server,
        &project.join("files.atomos.yaml").display().to_string(),
        false,
        None,
    );

    // Each build compiled what its recipes make, into its own store, under
    // the same keys: a recipe's key holds nothing of the machine.
    let [first, second] = compiled.map(|recipes| kept_in(&recipes));
    assert!(!first.is_empty(), "the first build kept no recipe's result");
    assert_eq!(
        first, second,
        "the two builds kept their recipes' results under other keys"
    );

    let carried = [carried_by(&hub), carried_by(&server)];
    let concordance = Concordance::of(&carried)
        .unwrap_or_else(|diverged| panic!("{}", atomos_error::said(&diverged)));
    assert_eq!(
        concordance.unverified().count(),
        0,
        "every package a build installs is named by its checksum"
    );
    // What each kind of thing both carry is one build, carried by both: the
    // package the build compiled and signed, Debian's C library, and a
    // program atomos laid into the system and one into the initramfs.
    let shared: Vec<&Identity> = concordance
        .iter()
        .filter(|(_, entry)| entry.images.len() == 2)
        .map(|(identity, _)| identity)
        .collect();
    for wanted in ["atomos-openzfs", "libc6"] {
        assert!(
            shared.iter().any(|identity| matches!(
                identity,
                Identity::Package { name, .. } if name == wanted
            )),
            "both machines carry the package {wanted}, as one build"
        );
    }
    for wanted in ["atomos-pools", "atomos-init"] {
        assert!(
            shared.iter().any(|identity| matches!(
                identity,
                Identity::Laid { thing, .. } if thing == wanted
            )),
            "both machines carry {wanted}, as one build"
        );
    }
}
