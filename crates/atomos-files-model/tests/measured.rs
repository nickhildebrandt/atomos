// SPDX-License-Identifier: GPL-3.0-or-later

//! The time a folder of 10,000 entries takes to be listed: its names read,
//! each entry's information read and a link's target followed, its
//! `.hidden` list read (archreview-r101 P101-3). A sample is the own time
//! of the thread (`atomos_testkit::own_time`) over as many listings as fill
//! it, the median of the samples the figure. The test is ignored, a
//! measurement (§5d rule 33), run alone in a release build; its rows are
//! the lines that begin with `measured`. The same file, run in a tree of
//! the listing before it -- each entry read by its path,
//! `fs::symlink_metadata` -- is the comparison the measurement records.

use std::hint::black_box;
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::time::Duration;

use atomos_files_model::hidden::{Said, Saying};
use atomos_files_model::listing::{Bounds, read};
use atomos_testkit::own_time::own_time;

/// The samples the listing is timed over.
const SAMPLES: usize = 41;

/// The own time a sample holds at least, in nanoseconds.
const SAMPLE_NANOS: u128 = 200_000_000;

/// The entries of the folder listed.
const ENTRIES: usize = 10_000;

/// A folder of [`ENTRIES`] entries as a person's download or photo folder
/// holds them: files of a few sizes, one in ten a folder, one in a hundred
/// a link to a file of the folder, one in a hundred hidden by a dot, and a
/// `.hidden` list of fifty more (the list is an entry too).
fn laid(folder: &Path) {
    let mut hidden = String::new();
    for number in 0..ENTRIES - 1 {
        let name = match number % 100 {
            0 => format!(".dot-{number:05}"),
            1 => format!("link-{number:05}"),
            _ if number % 10 == 2 => format!("folder-{number:05}"),
            _ => format!("photo-{number:05}.jpg"),
        };
        let path = folder.join(&name);
        let made = match number % 100 {
            1 => std::os::unix::fs::symlink(format!("photo-{:05}.jpg", number + 2), &path),
            _ if number % 10 == 2 => std::fs::create_dir(&path),
            _ => std::fs::write(&path, vec![0_u8; number % 7 * 512]),
        };
        made.expect("an entry laid");
        if number % 200 == 3 {
            hidden.push_str(&name);
            hidden.push('\n');
        }
    }
    std::fs::write(folder.join(".hidden"), hidden).expect("the list laid");
}

/// Verifies: R4.6. Technique: boundary. Oracle: observation.
///
/// A listing of [`ENTRIES`] entries, timed before and after its entries
/// were read against the folder's descriptor (archreview-r101 P101-3).
#[test]
#[ignore = "a measurement: run it with --ignored when the listing's speed is measured again, alone, in a release build, beside a tree of the listing before it"]
fn a_folder_of_ten_thousand_entries_is_listed() {
    let folder = tempfile::Builder::new()
        .prefix("measured-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a folder");
    laid(folder.path());
    let cancel = AtomicBool::new(false);
    let said = Said::new();
    let pass = || {
        read(
            black_box(folder.path()),
            Saying::new(Path::new("/"), &said),
            &Bounds::DEFAULT,
            &cancel,
        )
        .expect("listed")
        .entries
        .len()
    };
    let entries = pass();
    assert_eq!(entries, ENTRIES);
    for _ in 0..3 {
        black_box(pass());
    }
    let ((), once) = own_time(|| {
        black_box(pass());
    });
    let passes =
        u32::try_from((SAMPLE_NANOS / once.as_nanos().max(1)).clamp(1, 1_000)).unwrap_or(1);
    let mut samples: Vec<Duration> = (0..SAMPLES)
        .map(|_| {
            let ((), took) = own_time(|| {
                for _ in 0..passes {
                    black_box(pass());
                }
            });
            took / passes
        })
        .collect();
    samples.sort_unstable();
    println!(
        "measured\t{entries} entries\t{passes} listings a sample\tmedian {} ns\tfastest {} ns\tslowest {} ns",
        samples[SAMPLES / 2].as_nanos(),
        samples[0].as_nanos(),
        samples[SAMPLES - 1].as_nanos(),
    );
}
