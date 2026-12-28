// SPDX-License-Identifier: Apache-2.0

//! The record a build writes beside its image (§13), as atomos reads it
//! back (§7: every parser boundary): `atomos build --from-record` takes it
//! as the lock list of a build to make again (Q-328), the inputs read only
//! from a record of this atomos, of a known commit and of the compiler it
//! names, whose release files make the archive's state it names; and
//! `atomos install --image` reads whose build it is and the files it names.
//! Whoever hands an image over hands
//! its record with it. And what it says the image carries is read with the
//! records of the project's other images, each thing held to one build
//! (decision 0318) -- and entered, as a summary of it, into the directory of
//! the run that built it, which every later build of the run reads back.
//! And every other reader of a record -- `atomos publish`, `atomos
//! install`, `atomos test`, `atomos doctor` -- reads its head
//! (`Head::read`): its version, the configuration it names its image by
//! and what that says the hardware's rules apply by, its declaration, the
//! packages it keeps, what it needs of a machine and what it acknowledges,
//! and the generation of each stateful component it carries, from the
//! versions of its packages (roadmap M16.2): the same whatever the order
//! the components are named in, and only of the components named. And
//! `atomos scan` reads from it which bill of materials its build wrote
//! (roadmap M4.105): only a bill of those digests is read as atomos's.
//!
//! Every reader answers or refuses, never panics, and the readers of one
//! record agree: a record the strict reader takes, by an atomos of the
//! seeds' commit or of a tree that was not that commit, the lenient reader
//! of the build before takes as the same record; the head's reader reads
//! exactly the texts the lenient reader reads, names its image as the
//! lenient reader does, its generations those of the lenient reader's
//! packages and every package it keeps one of them; and where both the
//! build's reader and the installer's take it, they say it is the build of
//! one configuration, as does the reader of what the image carries; and an
//! image beside a copy of itself is judged as the image alone is; a
//! variable's value a build from it would take reads back as the JSON it
//! was written as (`variables::recalled`, `variables::recorded`); and what
//! an image carries, as a summary, reads back as it was, whether it was read
//! from a record or from a summary. Its seeds
//! are a record of a build that installed packages and wrote two files, one
//! that installed nothing, one by another atomos, one by a tree that was not
//! its commit, one whose release files do not make its state, one by
//! another compiler, one that laid a program in each part of its image
//! and a tree (`laid.json`), one that laid a download, a Go program
//! (`downloaded.json`), a summary of an image (`summary.json`), and one
//! that copied a file with its supplier's documents and a tree and names
//! the bill it wrote (`copied.json`).
//!
//! Checksums: the SHA-256 over the release's files a record carries, which
//! `Recorded::read` holds after the version and the commit; the readers of a
//! finished and a carried record check none.

use atomos_concordance::{Carried, Concordance};
use atomos_engine::manifest::{Builder, Finished, Toolchain};
use atomos_engine::recorded::{Head, Recorded};
use atomos_modulekit::migration::Component;
use atomos_modulekit::migration::names::Name;
use atomos_modulekit::migration::rules::Compatibility;
use atomos_modulekit::migration::vector::{Carrier, Granularity, Vector};

/// The commit of the atomos the seeds' records were written by.
const COMMIT: &str = "0123456789abcdef0123456789abcdef01234567";

fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let earlier = Recorded::earlier(text);
    let mut recorded = None;
    let dirty = format!("{COMMIT}-dirty");
    for commit in [COMMIT, dirty.as_str()] {
        let builder = Builder {
            commit: Some(commit.to_owned()),
            toolchain: Some(Toolchain {
                release: "1.101.0".to_owned(),
                commit: "fedcba9876543210fedcba9876543210fedcba98".to_owned(),
            }),
        };
        if let Ok(read) = Recorded::read(text, &builder) {
            assert_eq!(
                Some(&read),
                earlier.as_ref(),
                "a record the build's reader takes that the build before reads otherwise"
            );
            recorded = Some(read);
        }
    }
    // Each variable's value as a build from the record takes it: a value
    // read back is written again as the very JSON it was read from.
    for variable in recorded.iter().flat_map(|recorded| &recorded.variables) {
        if let Some(value) = atomos_engine::variables::recalled(&variable.value) {
            assert_eq!(
                atomos_engine::variables::recorded(&value),
                variable.value,
                "a recorded value read back as another"
            );
        }
    }
    let components = [
        Component::new(Name::new("release"), Compatibility::OWN).carried_by(Carrier::Package {
            name: "base-files",
            granularity: Granularity::Major,
        }),
        Component::new(Name::new("pools"), Compatibility::OWN).carried_by(Carrier::Package {
            name: "atomos-openzfs",
            granularity: Granularity::Minor,
        }),
    ];
    let head = Head::read(text).ok();
    assert_eq!(
        head.is_some(),
        earlier.is_some(),
        "a text the head's reader and the build before's reader read otherwise"
    );
    if let (Some(head), Some(earlier)) = (&head, &earlier) {
        assert_eq!(
            head.configuration(),
            Some(earlier.configuration.as_str()).filter(|name| !name.is_empty()),
            "a record's image named otherwise by its head and by the build before's reader"
        );
        let generations = head.generations(&components);
        assert_eq!(
            generations,
            head.generations(components.iter().rev()),
            "a record's generations read otherwise for its components named in another order"
        );
        let installed: std::collections::BTreeMap<&str, &str> = earlier
            .packages
            .iter()
            .map(|package| (package.name.as_str(), package.version.as_str()))
            .collect();
        assert_eq!(
            generations,
            Vector::carried(&components, |name| installed.get(name).copied()),
            "a record's generations read otherwise than of the packages the build before's \
             reader reads"
        );
        if let Ok(vector) = &generations {
            assert!(
                vector
                    .iter()
                    .all(|(name, _)| components.iter().any(|component| component.name() == name)),
                "a generation read of a component not named"
            );
        }
        assert!(
            head.kept()
                .iter()
                .all(|name| installed.contains_key(name.as_str())),
            "a package kept that the record does not name"
        );
    }
    // The bills it names are read of what the record says, not of how
    // its text spells it: the same of the record written again.
    if let (Ok(bills), Ok(value)) = (
        atomos_engine::manifest::bills_written(data),
        atomos_json::from_slice::<atomos_json::Value>(data),
    ) {
        assert_eq!(
            atomos_engine::manifest::bills_written(value.to_string().as_bytes()).ok(),
            Some(bills),
            "a record's bills read otherwise of the same record written again"
        );
    }
    let finished = Finished::read(text).ok();
    if let (Some(finished), Some(recorded)) = (&finished, recorded) {
        assert_eq!(
            recorded.configuration, finished.configuration,
            "one record read as the builds of two configurations"
        );
    }
    let key = atomos_engine::carried::project_key(b"the project's db certificate");
    if let Ok(summary) = Carried::read_summary(text) {
        assert_eq!(
            Carried::read_summary(&summary.summary()),
            Ok(summary),
            "a summary read back as another image"
        );
    }
    if let Ok(carried) = atomos_engine::carried::read(text, &key) {
        assert_eq!(
            Carried::read_summary(&carried.summary()).as_ref(),
            Ok(&carried),
            "what a record says an image carries, as a summary, read back as another image"
        );
        if let Some(finished) = &finished {
            assert_eq!(
                carried.image, finished.configuration,
                "one record read as the images of two configurations"
            );
        }
        // An image beside a copy of itself under another name: judged as
        // the image alone is, and each thing it carries, carried by both --
        // and so when it is joined to a run of its copy.
        let mut copy = carried.clone();
        copy.image.push_str("-copy");
        let alone = Concordance::of(std::slice::from_ref(&carried));
        let joined = Concordance::joined(&carried, std::slice::from_ref(&copy));
        assert_eq!(
            alone.is_ok(),
            joined.is_ok(),
            "an image joined to a run of its copy judged apart"
        );
        let both = Concordance::of(&[carried, copy]);
        assert_eq!(
            joined.ok(),
            both.clone().ok(),
            "a run of the image's copy joined as both"
        );
        assert_eq!(
            alone.is_ok(),
            both.is_ok(),
            "an image and its copy judged apart"
        );
        if let Ok(both) = both {
            assert!(
                both.iter().all(|(_, entry)| entry.images.len() == 2),
                "a thing of an image not carried by its copy"
            );
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
