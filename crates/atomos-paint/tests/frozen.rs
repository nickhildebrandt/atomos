// SPDX-License-Identifier: Apache-2.0

//! The scenes the tests draw, frozen as `vello_cpu` drew them before the
//! processor's rasteriser was removed (decision 0423): the set whole and
//! readable, each record with its picture.

mod common;

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use common::frozen::{DRAWER, blessable, directory, read_picture, recorded};

/// The entries of `directory`, each a path, in the order of their names.
fn entries(directory: &Path) -> Vec<PathBuf> {
    let mut entries: Vec<PathBuf> = std::fs::read_dir(directory)
        .and_then(|entries| {
            entries
                .map(|entry| entry.map(|entry| entry.path()))
                .collect()
        })
        .unwrap_or_else(|error| {
            panic!(
                "{} could not be read: {}",
                directory.display(),
                atomos_error::said(&error)
            )
        });
    entries.sort();
    entries
}

/// Verifies: REQ-PAINT-16. Technique: exhaustive (every record and every picture of the frozen set). Oracle: invariant (each record has its picture and each picture its record, the picture of its request's size, and the record's first line names the drawer that froze it).
#[test]
fn every_frozen_scene_has_its_picture_of_its_request_s_size_and_names_its_drawer() {
    let mut scenes = 0_usize;
    for target in entries(&directory()) {
        assert!(target.is_dir(), "{} is no test target's", target.display());
        for file in entries(&target) {
            let name = file
                .file_name()
                .and_then(|name| name.to_str())
                .unwrap_or_else(|| panic!("{} has no name of text", file.display()));
            let (scene, other) = if let Some(scene) = name.strip_suffix(".txt") {
                (scene, ".pam.gz")
            } else if let Some(scene) = name.strip_suffix(".pam.gz") {
                (scene, ".txt")
            } else {
                panic!("{} is neither a record nor a picture", file.display())
            };
            let twin = target.join(format!("{scene}{other}"));
            assert!(
                twin.is_file(),
                "{} has no {}",
                file.display(),
                twin.display()
            );
            if other == ".txt" {
                continue;
            }
            let text = std::fs::read_to_string(&file).unwrap_or_else(|error| {
                panic!(
                    "{} could not be read: {}",
                    file.display(),
                    atomos_error::said(&error)
                )
            });
            let record = recorded(&text, &file);
            assert_eq!(record.drawer, DRAWER, "{}", file.display());
            assert!(record.drawer.contains("vello_cpu 0.5.0"));
            let bytes = std::fs::read(&twin).unwrap_or_else(|error| {
                panic!(
                    "{} could not be read: {}",
                    twin.display(),
                    atomos_error::said(&error)
                )
            });
            let map = read_picture(&bytes, &twin);
            assert_eq!(
                (map.width, map.height),
                (record.width, record.height),
                "{}",
                twin.display()
            );
            scenes += 1;
        }
    }
    assert!(scenes > 0, "no frozen scene");
}

/// A record as `tile_of` writes it, of a request of `width`, the
/// departures `departures` and a list of `items`, each item's text
/// `item`.
fn a_record(width: u32, departures: &str, items: usize, item: &str) -> String {
    let mut list = String::from("DisplayList {\n    items: [\n");
    for _ in 0..items {
        let _ = writeln!(
            list,
            "        Item {{\n            kind: {item},\n        }},"
        );
    }
    list.push_str("    ],\n}");
    format!(
        "{DRAWER}\nrequest: Request {{\n    region: Region {{\n        width: {width},\n    }},\n}}\n\
         departures:\n{departures}list: {list}\n"
    )
}

/// Verifies: REQ-PAINT-16. Technique: example (a record whose list's text alone changed, and one each whose request, departures, count of items or form changed). Oracle: specification (the coordinator's decision of 2026-12-30 02:50: a bless rewrites the list's part alone and refuses a changed request or count of items).
#[test]
fn a_bless_takes_a_list_s_text_alone_never_its_request_departures_or_count_of_items() {
    let frozen = a_record(4, "", 2, "Fill { join: Miter }");
    assert_eq!(blessable(&frozen, &frozen), Ok(()));
    assert_eq!(
        blessable(&frozen, &a_record(4, "", 2, "Fill { join: Bevel }")),
        Ok(()),
        "the list's text alone changed"
    );
    let refused = |made: &str, why: &str| {
        let said = blessable(&frozen, made).expect_err(why);
        assert!(said.contains(why), "{said:?} says not {why:?}");
    };
    refused(
        &a_record(5, "", 2, "Fill { join: Miter }"),
        "its drawer, its request or its departures changed",
    );
    refused(
        &a_record(
            4,
            "- TooDeep: source 1, bytes 1..2, tag 0\n",
            2,
            "Fill { join: Miter }",
        ),
        "its drawer, its request or its departures changed",
    );
    refused(
        &a_record(4, "", 3, "Fill { join: Miter }"),
        "its list holds 3 items at its top, where 2 were frozen",
    );
    refused(
        &a_record(4, "", 1, "Fill { join: Miter }"),
        "its list holds 1 items at its top, where 2 were frozen",
    );
    refused(
        &frozen.replacen(DRAWER, "drawn by another", 1),
        "its drawer, its request or its departures changed",
    );
    refused("no record", "a record of no list");
}
