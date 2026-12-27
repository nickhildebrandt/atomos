// SPDX-License-Identifier: Apache-2.0

//! The record a build writes beside its image (§13), as atomos reads it
//! back (§7: every parser boundary): `atomos build --from-record` takes it
//! as the lock list of a build to make again (Q-328), the inputs read only
//! from a record of this atomos, of a known commit, whose release files make
//! the archive's state it names; and `atomos install --image` reads whose
//! build it is and the files it names. Whoever hands an image over hands
//! its record with it. And what it says the image carries is read with the
//! records of the project's other images, each thing held to one build
//! (decision 0318). The generation of each stateful component it carries
//! is read from the versions of its packages (roadmap M16.2): the same
//! whatever the order the components are named in, and only of the
//! components named. And `atomos scan` reads from it which bill of
//! materials its build wrote (roadmap M4.105): only a bill of those digests
//! is read as atomos's.
//!
//! Every reader answers or refuses, never panics, and the readers of one
//! record agree: a record the strict reader takes, by an atomos of the
//! seeds' commit or of a tree that was not that commit, the lenient reader
//! of the build before takes as the same record; and where both the
//! build's reader and the installer's take it, they say it is the build of
//! one configuration, as does the reader of what the image carries; and an
//! image beside a copy of itself is judged as the image alone is. Its seeds
//! are a record of a build that installed packages and wrote two files, one
//! that installed nothing, one by another atomos, one by a tree that was not
//! its commit, one whose release files do not make its state, one that
//! laid a program in each part of its image and a tree (`laid.json`), and
//! one that copied a file with its supplier's documents and a tree and
//! names the bill it wrote (`copied.json`).

use atomos_engine::carried::{Carried, Catalogue};
use atomos_engine::manifest::Finished;
use atomos_engine::recorded::Recorded;
use atomos_modulekit::migration::Component;
use atomos_modulekit::migration::names::Name;
use atomos_modulekit::migration::rules::Compatibility;
use atomos_modulekit::migration::vector::{Carrier, Granularity};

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
        if let Ok(read) = Recorded::read(text, Some(commit)) {
            assert_eq!(
                Some(&read),
                earlier.as_ref(),
                "a record the build's reader takes that the build before reads otherwise"
            );
            recorded = Some(read);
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
    let generations = atomos_engine::manifest::generations(text, &components);
    assert_eq!(
        generations,
        atomos_engine::manifest::generations(text, components.iter().rev()),
        "a record's generations read otherwise for its components named in another order"
    );
    if let Some(Ok(vector)) = &generations {
        assert!(
            vector
                .iter()
                .all(|(name, _)| components.iter().any(|component| component.name() == name)),
            "a generation read of a component not named"
        );
    }
    // The bills it names are read of what the record says, not of how
    // its text spells it: the same of the record written again.
    if let (Ok(bills), Ok(value)) = (
        atomos_engine::manifest::bills_written(data),
        serde_json::from_slice::<serde_json::Value>(data),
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
    if let Ok(carried) = Carried::read(text) {
        if let Some(finished) = &finished {
            assert_eq!(
                carried.image, finished.configuration,
                "one record read as the images of two configurations"
            );
        }
        // An image beside a copy of itself under another name: judged as
        // the image alone is, and each thing it carries, carried by both.
        let mut copy = carried.clone();
        copy.image.push_str("-copy");
        let alone = Catalogue::of(std::slice::from_ref(&carried));
        let both = Catalogue::of(&[carried, copy]);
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

/// Under AFL -- `cargo afl build` sets this -- the loop is AFL's.
#[cfg(fuzzing)]
fn main() {
    afl::fuzz!(|data: &[u8]| {
        exercise(data);
    });
}

/// Without it, one input from stdin: how a crash gets reproduced.
#[cfg(not(fuzzing))]
fn main() {
    use std::io::Read as _;
    let mut data = Vec::new();
    if std::io::stdin().read_to_end(&mut data).is_err() {
        eprintln!("read_build_record: could not read the input from stdin");
        std::process::exit(3);
    }
    exercise(&data);
}
