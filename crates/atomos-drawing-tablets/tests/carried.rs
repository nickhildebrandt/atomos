// SPDX-License-Identifier: Apache-2.0

//! The database atomos carries is libwacom's release, every file of it:
//! this test is its generator. It reads every file of `data/libwacom/` by
//! the crate's own reader, assembles them, and writes the database as
//! constants into `src/carried/tablets.rs` and `src/carried/styli.rs`
//! under `ATOMOS_BLESS=1` (`cargo xtask bless atomos-drawing-tablets
//! carried`), holding them to what it writes in every other run; a file
//! that does not read fails it at its line. Beside it, the database
//! compiled in is the files' as the reader assembles them, value for
//! value, and every file of the directory is the release's by the
//! SHA-256 its record keeps.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use atomos_drawing_tablets::database::{self, Database};
use atomos_drawing_tablets::files;
use atomos_drawing_tablets::identity::{Match, StylusId};
use atomos_drawing_tablets::pad;
use atomos_drawing_tablets::stylus::{self, Stylus};
use atomos_drawing_tablets::tablet::{self, Control, Key, Tablet};

/// The crate's directory.
const CRATE: &str = env!("CARGO_MANIFEST_DIR");

/// The release the files are of, as `data/libwacom.release` names it.
const RELEASE: &str = "2.20.1";

/// The directory of the release's files.
fn directory() -> PathBuf {
    Path::new(CRATE).join("data/libwacom")
}

/// Every file of the directory whose name ends in `suffix`, by name, with
/// its text.
fn files(suffix: &str) -> Vec<(String, String)> {
    let mut files: Vec<(String, String)> = std::fs::read_dir(directory())
        .expect("the directory")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .filter(|name| name.ends_with(suffix))
        .map(|name| {
            let text = std::fs::read_to_string(directory().join(&name)).expect("a text");
            (name, text)
        })
        .collect();
    files.sort();
    files
}

/// The database the files make.
fn assembled() -> Database {
    let styli = files(".stylus");
    let tablets = files(".tablet");
    database::assemble(&views(&styli), &views(&tablets))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// Each of `files` as its name and its text.
fn views(files: &[(String, String)]) -> Vec<(&str, &str)> {
    files
        .iter()
        .map(|(name, text)| (name.as_str(), text.as_str()))
        .collect()
}

/// `text` as a Rust string literal of ASCII alone: every character but a
/// printable ASCII one escaped.
fn literal(text: &str) -> String {
    let mut written = String::from("\"");
    for character in text.chars() {
        match character {
            '"' => written.push_str("\\\""),
            '\\' => written.push_str("\\\\"),
            ' '..='~' => written.push(character),
            _ => {
                let _ = write!(written, "\\u{{{:x}}}", u32::from(character));
            }
        }
    }
    written.push('"');
    written
}

/// `text` as a borrowed text.
fn borrowed(text: &str) -> String {
    format!("Cow::Borrowed({})", literal(text))
}

/// `value` as an optional borrowed text.
fn optional(value: Option<&str>) -> String {
    value.map_or_else(
        || "None".to_owned(),
        |text| format!("Some({})", borrowed(text)),
    )
}

/// `id` as a constant.
fn stylus_id(id: StylusId) -> String {
    format!(
        "StylusId {{ vendor: {:#06x}, tool: {} }}",
        id.vendor(),
        tool(id.tool())
    )
}

/// The tool's identifier `value` in hexadecimal, as Clippy reads a long
/// literal: past five digits, eight in two groups of four.
fn tool(value: u32) -> String {
    if value <= 0xf_ffff {
        format!("{value:#x}")
    } else {
        let digits = format!("{value:08x}");
        format!("0x{}_{}", &digits[..4], &digits[4..])
    }
}

/// `ids` as a borrowed slice.
fn stylus_ids(ids: &[StylusId]) -> String {
    let ids: Vec<String> = ids.iter().copied().map(stylus_id).collect();
    format!("Cow::Borrowed(&[{}])", ids.join(", "))
}

/// `each` as a constant.
fn matched(each: &Match) -> String {
    format!(
        "Match {{ bus: {}, vendor: {:#06x}, product: {:#06x}, name: {}, uniq: {} }}",
        each.bus()
            .map_or_else(|| "None".to_owned(), |bus| format!("Some(Bus::{bus:?})")),
        each.vendor(),
        each.product(),
        optional(each.name()),
        optional(each.uniq()),
    )
}

/// `stylus` as a line of the table.
fn stylus_line(stylus: &Stylus) -> String {
    let axes = stylus.axes();
    format!(
        "    Stylus {{ id: {}, name: {}, group: {}, paired: {}, has_eraser: {}, eraser: Eraser::{:?}, \
         lens: {}, wheel: {}, generic: {}, buttons: {}, axes: Axes {{ tilt: {}, rotation: {}, \
         distance: {}, pressure: {}, slider: {} }}, kind: Kind::{:?} }},\n",
        stylus_id(stylus.id()),
        borrowed(stylus.name()),
        optional(stylus.group()),
        stylus_ids(stylus.paired()),
        stylus.has_eraser(),
        stylus.eraser(),
        stylus.lens(),
        stylus.wheel(),
        stylus.generic(),
        stylus.buttons(),
        axes.tilt(),
        axes.rotation(),
        axes.distance(),
        axes.pressure(),
        axes.slider(),
        stylus.kind(),
    )
}

/// `tablet` as a line of the table.
fn tablet_line(tablet: &Tablet) -> String {
    let matches: Vec<String> = tablet.matches().iter().map(matched).collect();
    let integration = tablet.described_integration().map_or_else(
        || "None".to_owned(),
        |integration| {
            format!(
                "Some(Integration {{ display: {}, system: {}, remote: {} }})",
                integration.display(),
                integration.system(),
                integration.remote()
            )
        },
    );
    let features = tablet.features();
    let leds: Vec<String> = tablet
        .status_leds()
        .iter()
        .map(|led| format!("Control::{led:?}"))
        .collect();
    let buttons: Vec<String> = tablet
        .buttons()
        .iter()
        .map(|button| {
            format!(
                "Button {{ position: {}, switches: {}, target: Target::{:?}, oled: {}, code: {:#x} }}",
                button
                    .position()
                    .map_or_else(|| "None".to_owned(), |position| format!("Some(Position::{position:?})")),
                button
                    .switches()
                    .map_or_else(|| "None".to_owned(), |control| format!("Some(Control::{control:?})")),
                button.target(),
                button.oled(),
                button.code(),
            )
        })
        .collect();
    let keys: Vec<String> = tablet
        .keys()
        .iter()
        .map(|key| match key {
            Key::Key(code) => format!("Key::Key({code:#x})"),
            Key::Switch(code) => format!("Key::Switch({code:#x})"),
        })
        .collect();
    let modes = tablet.modes();
    let size =
        |size: Option<u16>| size.map_or_else(|| "None".to_owned(), |size| format!("Some({size})"));
    format!(
        "    Tablet {{ file: {}, name: {}, model: {}, matches: Cow::Borrowed(&[{}]), paired: {}, \
         class: Class::{:?}, width: {}, height: {}, integration: {}, styli: {}, features: Features \
         {{ stylus: {}, touch: {}, reversible: {}, touch_switch: {} }}, rings: {}, strips: {}, \
         dials: {}, status_leds: Cow::Borrowed(&[{}]), pad: {}, buttons: Cow::Borrowed(&[{}]), \
         modes: Modes {{ ring: {}, ring2: {}, strips: {}, dial: {}, dial2: {} }}, keys: \
         Cow::Borrowed(&[{}]) }},\n",
        borrowed(tablet.file()),
        borrowed(tablet.name()),
        optional(tablet.model()),
        matches.join(", "),
        tablet.paired().map_or_else(
            || "None".to_owned(),
            |paired| format!("Some({})", matched(paired))
        ),
        tablet.class(),
        size(tablet.width()),
        size(tablet.height()),
        integration,
        stylus_ids(tablet.styli()),
        features.stylus(),
        features.touch(),
        features.reversible(),
        features.touch_switch(),
        tablet.rings(),
        tablet.strips(),
        tablet.dials(),
        leds.join(", "),
        tablet.pad(),
        buttons.join(", "),
        modes.of(Control::Ring),
        modes.of(Control::Ring2),
        modes.of(Control::Strip),
        modes.of(Control::Dial),
        modes.of(Control::Dial2),
        keys.join(", "),
    )
}

/// The head of a generated file: its licence, what it is and its uses,
/// the standard library's apart from the crate's.
fn head(what: &str, uses: &[&str]) -> String {
    let mut head = format!(
        "// SPDX-License-Identifier: Apache-2.0\n\n//! The {what} of libwacom {RELEASE}, @generated by \
         `tests/carried.rs` from\n//! `data/libwacom/`; written again by it under `ATOMOS_BLESS=1`, \
         never\n//! edited by hand.\n\n"
    );
    let (standard, own): (Vec<&str>, Vec<&str>) =
        uses.iter().partition(|each| each.starts_with("std::"));
    for group in [standard, own] {
        for each in group {
            let _ = writeln!(head, "use {each};");
        }
        head.push('\n');
    }
    head
}

/// Verifies: REQ-COMPOSITOR-12. Technique: exhaustive (every file of the
/// release). Oracle: reference (libwacom 2.20.1's files, as its release
/// publishes them, read by the crate's reader).
///
/// The constants compiled in are what the release's files make, every
/// tablet and every stylus.
#[test]
fn the_carried_tables_are_every_tablet_and_stylus_of_the_release() {
    let database = assembled();
    let mut styli = head(
        "styli",
        &[
            "std::borrow::Cow",
            "crate::identity::StylusId",
            "crate::stylus::{Axes, Eraser, Kind, Stylus}",
        ],
    );
    styli
        .push_str("/// Every stylus, by its identifier.\npub(super) const STYLI: &[Stylus] = &[\n");
    for stylus in database.styli() {
        styli.push_str(&stylus_line(stylus));
    }
    styli.push_str("];\n");
    let mut tablets = head(
        "tablets",
        &[
            "std::borrow::Cow",
            "crate::identity::{Bus, Match, StylusId}",
            "crate::tablet::{Button, Class, Control, Features, Integration, Key, Modes, Position, Tablet, Target}",
        ],
    );
    tablets.push_str(
        "/// Every tablet, by its file's name.\npub(super) const TABLETS: &[Tablet] = &[\n",
    );
    for tablet in database.tablets() {
        tablets.push_str(&tablet_line(tablet));
    }
    tablets.push_str("];\n");
    atomos_testkit::golden::held(format!("{CRATE}/src/carried/styli.rs"), styli);
    atomos_testkit::golden::held(format!("{CRATE}/src/carried/tablets.rs"), tablets);
}

/// Verifies: REQ-COMPOSITOR-18. Technique: exhaustive (every tablet of the
/// release). Oracle: reference (libwacom 2.20.1's files, read by the
/// crate's reader; the files' writers held to libwacom's build and
/// libinput's quirks in `files`' tests and the oracle test).
///
/// The files an image installs beside libinput are what the release's
/// files make: libwacom's hardware database, and libinput's quirks of the
/// tablets taking an AES pen.
#[test]
fn the_installed_files_are_the_release_s() {
    let database = assembled();
    atomos_testkit::golden::held(
        format!("{CRATE}/installed/65-libwacom.hwdb"),
        format!(
            "# @generated by atomos-drawing-tablets' tests/carried.rs of libwacom \
             {RELEASE}'s files; after this line, as libwacom's build writes it.\n{}",
            files::hwdb(&database)
        ),
    );
    atomos_testkit::golden::held(
        format!("{CRATE}/installed/40-libwacom-aes.quirks"),
        files::quirks(&database).expect("the quirks tell every tablet apart"),
    );
}

/// Verifies: REQ-COMPOSITOR-12. Technique: exhaustive (every tablet and
/// every stylus). Oracle: reference (the database the reader assembles of
/// the release's files).
///
/// The database compiled in is, value for value, what the reader makes of
/// the files: no constant written otherwise than read, and every file of
/// the release in it -- 636 tablets and the styli of its two stylus files,
/// as the release's `data/` holds them.
#[test]
fn the_carried_database_is_what_the_reader_makes_of_the_release() {
    let database = assembled();
    assert_eq!(database::carried(), &database);
    assert_eq!(
        files(".tablet").len(),
        636,
        "libwacom 2.20.1's data/*.tablet"
    );
    assert_eq!(files(".stylus").len(), 2, "libwacom 2.20.1's data/*.stylus");
    assert_eq!(database.tablets().len(), 636);
    let entries: usize = files(".stylus")
        .iter()
        .map(|(_, text)| text.lines().filter(|line| line.starts_with('[')).count())
        .sum();
    assert_eq!(database.styli().len(), entries, "every stylus of the files");
}

/// Verifies: REQ-COMPOSITOR-12. Technique: exhaustive (every file of the
/// release, each read alone). Oracle: reference (libwacom 2.20.1's files,
/// which libwacom reads).
///
/// Every file reads, each refusal of every file named at once, where the
/// database stops at the first.
#[test]
fn every_file_of_the_release_reads_by_itself() {
    let mut refused: Vec<String> = files(".stylus")
        .iter()
        .filter_map(|(name, text)| {
            stylus::read(text)
                .err()
                .map(|error| format!("{name}: {}", atomos_error::said(&error)))
        })
        .collect();
    refused.extend(files(".tablet").iter().filter_map(|(name, text)| {
        tablet::read(name, text)
            .err()
            .map(|error| format!("{name}: {}", atomos_error::said(&error)))
    }));
    assert_eq!(refused, [] as [String; 0], "every file reads");
}

/// Verifies: REQ-COMPOSITOR-15. Technique: exhaustive (every pad of the
/// release). Oracle: reference (libinput 1.33.1's
/// `pad_init_buttons_from_kernel`, which maps a pad's codes where it
/// holds no description, and `pad_process_button_state`, which drops a
/// code it has not mapped).
///
/// Built without libwacom, libinput numbers a pad's buttons by the
/// kernel's order alone and drops every other code: the four pads of
/// Huion's below report `BTN_TL` to `BTN_TR2`, which none but libwacom's
/// description gives libinput, and lose those buttons until libinput maps
/// them (M22.705's rest). Every other pad's codes are in that order.
#[test]
fn the_pads_whose_buttons_libinput_loses_without_libwacom_are_these_four() {
    let order = pad::kernel_order(|_| true);
    let lost: Vec<(&str, Vec<u16>)> = database::carried()
        .tablets()
        .iter()
        .filter_map(|each| {
            let codes: Vec<u16> = each
                .buttons()
                .iter()
                .map(|button| button.code())
                .filter(|code| !order.contains(code))
                .collect();
            (!codes.is_empty()).then_some((each.file(), codes))
        })
        .collect();
    assert_eq!(
        lost,
        [
            (
                "huion-kamvas-pro-22-gt-221.tablet",
                vec![0x136, 0x137, 0x138, 0x139]
            ),
            (
                "huion-kamvas-pro-24.tablet",
                vec![0x136, 0x137, 0x138, 0x139]
            ),
            ("huion-keydial-k20.tablet", vec![0x136, 0x137, 0x138]),
            ("huion-mini-keydial-kd100.tablet", vec![0x136, 0x137, 0x138]),
        ]
    );
}

/// Verifies: REQ-COMPOSITOR-17. Technique: exhaustive (every file of the
/// directory). Oracle: reference (the SHA-256 of each file of libwacom
/// 2.20.1's archive, as `sha256sum` wrote them when it was taken in).
///
/// Every file of the directory is the release's, byte for byte, and the
/// record names every file of the directory and nothing else.
#[test]
fn every_file_carried_is_the_release_s_by_its_digest() {
    let record =
        std::fs::read_to_string(Path::new(CRATE).join("data/libwacom.sha256")).expect("the record");
    let mut named: Vec<String> = Vec::new();
    for line in record.lines() {
        let (digest, file) = line.split_once("  ").expect("a digest and a file");
        let held = std::fs::read(directory().join(file)).expect("the file");
        assert_eq!(
            hex::encode(atomos_cryptography::digest::content(&held)),
            digest,
            "{file} is the release's"
        );
        named.push(file.to_owned());
    }
    let mut present: Vec<String> = std::fs::read_dir(directory())
        .expect("the directory")
        .map(|entry| {
            entry
                .expect("an entry")
                .file_name()
                .to_string_lossy()
                .into_owned()
        })
        .collect();
    present.sort();
    named.sort();
    assert_eq!(present, named, "the record names every file and only them");
    let release = std::fs::read_to_string(Path::new(CRATE).join("data/libwacom.release"))
        .expect("the release");
    assert!(
        release.contains(&format!("libwacom-{RELEASE}.tar.xz")),
        "{release}"
    );
}

/// Verifies: REQ-COMPOSITOR-17. Technique: scenario (the archive the
/// crate carries for the oracle test). Oracle: reference (the SHA-256
/// libwacom published beside its release, which `data/libwacom.release`
/// records).
///
/// The archive carried is the one libwacom published.
#[test]
fn the_archive_carried_is_the_one_libwacom_published() {
    let release = std::fs::read_to_string(Path::new(CRATE).join("data/libwacom.release"))
        .expect("the release");
    let published = release
        .lines()
        .find(|line| line.starts_with(RELEASE))
        .and_then(|line| line.rsplit('\t').next())
        .expect("the release's row");
    let archive =
        std::fs::read(Path::new(CRATE).join("data/libwacom.tar.xz")).expect("the archive");
    assert_eq!(
        hex::encode(atomos_cryptography::digest::content(&archive)),
        published
    );
}
