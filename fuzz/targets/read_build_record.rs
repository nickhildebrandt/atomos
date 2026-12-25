// SPDX-License-Identifier: Apache-2.0

//! The record a build writes beside its image (§13), as atomos reads it
//! back (§7: every parser boundary): `atomos build --from-record` takes it
//! as the lock list of a build to make again (Q-328), the inputs read only
//! from a record of this atomos, of a known commit, whose release files make
//! the archive's state it names; and `atomos install --image` reads whose
//! build it is and the files it names. Whoever hands an image over hands
//! its record with it. And what it says the image carries is read with the
//! records of the project's other images, each thing held to one build
//! (decision 0318) -- and entered, as a summary of it, into the directory of
//! the run that built it, which every later build of the run reads back.
//!
//! Every reader answers or refuses, never panics, and the readers of one
//! record agree: a record the strict reader takes, by an atomos of the
//! seeds' commit or of a tree that was not that commit, the lenient reader
//! of the build before takes as the same record; and where both the
//! build's reader and the installer's take it, they say it is the build of
//! one configuration, as does the reader of what the image carries; and an
//! image beside a copy of itself is judged as the image alone is; and what
//! an image carries, as a summary, reads back as it was, whether it was read
//! from a record or from a summary. Its seeds
//! are a record of a build that installed packages and wrote two files, one
//! that installed nothing, one by another atomos, one by a tree that was not
//! its commit, one whose release files do not make its state, and one that
//! laid a program in each part of its image and a tree (`laid.json`), and a
//! summary of an image (`summary.json`).

use atomos_engine::carried::{Carried, Concordance, ProjectKey};
use atomos_engine::manifest::Finished;
use atomos_engine::recorded::Recorded;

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
    let finished = Finished::read(text).ok();
    if let (Some(finished), Some(recorded)) = (&finished, recorded) {
        assert_eq!(
            recorded.configuration, finished.configuration,
            "one record read as the builds of two configurations"
        );
    }
    let key = ProjectKey::of_certificate(b"the project's db certificate");
    if let Ok(summary) = Carried::read_summary(text) {
        assert_eq!(
            Carried::read_summary(&summary.summary()),
            Ok(summary),
            "a summary read back as another image"
        );
    }
    if let Ok(carried) = Carried::read(text, &key) {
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
