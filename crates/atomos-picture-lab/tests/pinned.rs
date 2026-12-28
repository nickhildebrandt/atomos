// SPDX-License-Identifier: Apache-2.0

//! The tables the crate carries: each declares the columns its reader
//! reads, reads and holds to the others, the run's readings to the corpus
//! and the engines, atomos's own engines to the workspace's lock, and
//! every target holds on the run.

use atomos_picture_lab::engines::{self, Engines, Kind};
use atomos_picture_lab::manifest::{Manifest, Purpose};
use atomos_picture_lab::readings::{self, Readings};
use atomos_picture_lab::{deviation, targets};

/// The workspace's lock, read beside the crate by the workspace's one
/// reader of it.
fn lock() -> atomos_cargo_workspace::lock::Lock {
    let path = concat!(env!("CARGO_MANIFEST_DIR"), "/../../Cargo.lock");
    let text = std::fs::read_to_string(path).expect("the workspace's lock");
    atomos_cargo_workspace::lock::read(&text).expect("the workspace's lock reads")
}

/// Verifies: REQ-FORMAT-262, REQ-FORMAT-264, REQ-FORMAT-265, REQ-FORMAT-266, REQ-FORMAT-267, REQ-FORMAT-268. Technique: scenario. Oracle: specification.
/// Every table the crate carries declares in its header the columns its
/// reader's form reads, and none other.
#[test]
fn every_pinned_table_declares_its_reader_s_columns() {
    engines::FORM
        .declared(engines::ENGINES)
        .expect("engines.tsv");
    readings::READINGS_FORM
        .declared(readings::READINGS)
        .expect("readings.tsv");
    readings::DERIVED_FORM
        .declared(readings::DERIVED)
        .expect("derived.tsv");
    deviation::FORM
        .declared(deviation::DEVIATIONS)
        .expect("deviations.tsv");
    targets::FORM
        .declared(targets::TARGETS)
        .expect("targets.tsv");
}

/// Verifies: REQ-FORMAT-262, REQ-FORMAT-264. Technique: scenario. Oracle: specification.
/// The manifest's definition: the tables the crate carries read and hold
/// to each other, every purpose has its files, and every file comes under
/// its source's terms.
#[test]
fn the_pinned_manifest_reads() {
    let manifest = Manifest::pinned().expect("the pinned manifest");
    for purpose in Purpose::ALL {
        assert!(
            manifest.used_for(purpose).next().is_some(),
            "{purpose:?} has no file"
        );
    }
    for entry in manifest.entries() {
        assert!(manifest.terms_of(entry).is_some(), "{}", entry.path);
    }
}

/// Verifies: REQ-FORMAT-265. Technique: scenario. Oracle: reference.
/// The workspace's lock: every engine of atomos's own is the crate the
/// lock pins, at its version and with its checksum, so that a reading
/// names the code atomos runs.
#[test]
fn atomos_s_engines_are_the_locked_crates() {
    let engines = Engines::pinned().expect("the pinned engines");
    let lock = lock();
    let mut ours = 0;
    for engine in engines
        .engines()
        .filter(|engine| engine.kind == Kind::Atomos)
    {
        ours += 1;
        let package = lock
            .packages
            .iter()
            .find(|package| package.name == engine.name && package.version == engine.version)
            .unwrap_or_else(|| panic!("{} {} is not in the lock", engine.name, engine.version));
        assert_eq!(
            package.checksum.as_deref(),
            Some(engine.digest.to_string().as_str()),
            "{}",
            engine.name
        );
        assert!(
            engine
                .release
                .ends_with(&format!("/{}/{}/download", engine.name, engine.version)),
            "{}",
            engine.release
        );
    }
    assert!(ours > 0, "no engine of atomos's own");
}

/// Verifies: REQ-FORMAT-266, REQ-FORMAT-267, REQ-FORMAT-268. Technique: scenario. Oracle: specification.
/// The targets' definition: the run the crate carries reads, held to the
/// corpus and the engines, and says its machine and its load; its
/// deviations read; no target of time or memory allows more than the
/// fastest reference's figure; and every target holds on it -- met, its
/// gap named within its ceiling, or not measured yet and said why.
#[test]
fn every_target_holds_on_the_pinned_run() {
    let manifest = Manifest::pinned().expect("the pinned manifest");
    let engines = Engines::pinned().expect("the pinned engines");
    let readings = Readings::pinned(&manifest, &engines).expect("the pinned run");
    assert!(readings.fact("machine").is_some());
    assert!(readings.fact("load").is_some());
    let deviations = deviation::read(deviation::DEVIATIONS, &engines, &manifest, &readings)
        .expect("the pinned deviations");
    let targets = targets::pinned(&engines).expect("the pinned targets");
    assert_ne!(targets.len(), 0);
    for target in &targets {
        // The brief's targets: at least as fast as the fastest known
        // engine, never a margin above it.
        if target.measure != targets::Measure::Deviation {
            assert!(target.bound <= 1.0, "{}: {}", target.name, target.bound);
        }
        let judged = targets::judge(target, &readings, &deviations);
        assert!(
            judged.verdict.holds(),
            "{}: {:?} at {:?} against {}",
            target.name,
            judged.verdict,
            judged.figure,
            target.bound
        );
    }
}
