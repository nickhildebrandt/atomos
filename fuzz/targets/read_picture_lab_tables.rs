// SPDX-License-Identifier: Apache-2.0

//! Verifies: REQ-FORMAT-262, REQ-FORMAT-264, REQ-FORMAT-265, REQ-FORMAT-266, REQ-FORMAT-267, REQ-FORMAT-268. Technique: syntax. Oracle: invariant.
//!
//! The picture lab's tables as atomos-picture-lab reads them (roadmap
//! M22.685): the input is nine tables -- terms, sources, named files,
//! corpus, engines, derived pictures, readings, targets and deviations --
//! separated by NUL bytes. Where the manifest reads, no path is there
//! twice and the corpus table the survey writes of its files reads back as
//! the same files; where the readings read, every reading's engine is
//! pinned at the version it reported and every reading has the runs it
//! must; every target that reads is judged on them and the deviations,
//! its verdict one the table defines -- a gap only within its ceiling --
//! and its engines are of their kinds; every deviation that
//! reads lies within its depth; what does not read is refused, never by a
//! panic.
//!
//! Checksums: none.

use atomos_picture_lab::deviation;
use atomos_picture_lab::engines::{Engines, Kind};
use atomos_picture_lab::manifest::Manifest;
use atomos_picture_lab::readings::{LEAST_RUNS, Readings};
use atomos_picture_lab::survey::written;
use atomos_picture_lab::targets::{Verdict, judge, read};

/// One run: the input as the nine tables.
fn exercise(data: &[u8]) {
    let Ok(text) = std::str::from_utf8(data) else {
        return;
    };
    let mut tables = text.splitn(9, '\0');
    let mut next = || tables.next().unwrap_or_default();
    let (terms, sources, files, corpus) = (next(), next(), next(), next());
    let (engines, derived, readings, targets) = (next(), next(), next(), next());
    let deviations = next();
    let Ok(manifest) = Manifest::read(terms, sources, files, corpus) else {
        return;
    };
    let mut paths = std::collections::BTreeSet::new();
    for entry in manifest.entries() {
        assert!(paths.insert(&entry.path), "{} twice", entry.path);
        assert!(manifest.source(entry.source()).is_some(), "{}", entry.path);
    }
    let table = written(manifest.entries()).expect("a table read is written");
    let again = Manifest::read(terms, sources, files, &table).expect("the table written reads");
    assert_eq!(again.entries(), manifest.entries());
    let Ok(engines) = Engines::read(engines) else {
        return;
    };
    let Ok(readings) = Readings::read(readings, derived, &manifest, &engines) else {
        return;
    };
    for reading in readings.readings() {
        assert!(engines.admits(&reading.engine, &reading.version).is_ok());
        assert!(reading.cpu.len() >= LEAST_RUNS);
        assert_eq!(reading.cpu.len(), reading.wall.len());
    }
    let deviated = deviation::read(deviations, &engines, &manifest, &readings).unwrap_or_default();
    for one in &deviated {
        assert!(one.deviation.max < 1 << one.depth);
        assert!(one.deviation.over_one <= one.deviation.differing);
        assert!(one.deviation.differing <= one.deviation.samples);
    }
    let Ok(targets) = read(targets, &engines) else {
        return;
    };
    for target in &targets {
        if let Some(engine) = &target.engine {
            assert_eq!(
                engines.engine(engine).map(|engine| engine.kind),
                Some(Kind::Atomos)
            );
            assert!(!target.references.is_empty(), "{}", target.name);
        }
        for reference in &target.references {
            assert_eq!(
                engines.engine(reference).map(|engine| engine.kind),
                Some(Kind::Reference)
            );
        }
        let judged = judge(target, &readings, &deviated);
        assert_eq!(judged.figure.is_some(), !judged.pictures.is_empty());
        if let (Some(figure), Some(ceiling)) = (judged.figure, target.ceiling) {
            assert_eq!(
                judged.verdict == Verdict::Gap,
                figure > target.bound && figure <= ceiling
            );
        }
    }
}

/// Each input on the fuzz workspace's one fixed stack (C-FUZZ-1).
fn main() {
    atomos_fuzz::run(exercise);
}
