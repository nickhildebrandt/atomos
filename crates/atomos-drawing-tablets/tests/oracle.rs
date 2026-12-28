// SPDX-License-Identifier: Apache-2.0

//! libwacom itself, the oracle: libwacom 2.20.1 built from the archive the
//! crate carries, for this test alone and never shipped (the
//! coordinator's ruling of 2026-12-28), its description of every tablet
//! held to the database's, and its build's hardware database to the one
//! the crate writes.
//!
//! libwacom's `list-devices --format=datafile` is asked, not its YAML: the
//! YAML says a tablet's bus, identifiers, name and unique identifier, the
//! data file every fact libwacom holds of it -- its name, model, matches,
//! pairing, class, size, integration, styli, features, status LEDs, and
//! its pad's buttons with their positions, mode switches, OLEDs, codes and
//! modes -- and is the more. Of it, a layout's name alone is set aside: a
//! picture of the pad that libinput never asks for and the crate does not
//! hold; and a button's code is compared by its number, which the kernel
//! reports, not by the name libevdev gives it. The hardware database is
//! compared byte for byte, an entry that repeats the one before it once
//! ([`once`]), as udev reads it.

use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use atomos_drawing_tablets::code;
use atomos_drawing_tablets::database;
use atomos_drawing_tablets::files;
use atomos_drawing_tablets::identity::{Bus, Match, StylusId, WACOM};
use atomos_drawing_tablets::tablet::{Class, Control, Position, Tablet};
use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;

/// The crate's directory.
const CRATE: &str = env!("CARGO_MANIFEST_DIR");

/// The release the archive is of.
const RELEASE: &str = "2.20.1";

/// The line libwacom's `list-devices` writes after each description.
const SEPARATOR: &str = "---------------------------------------------------------------";

/// `program` run with `arguments` in `directory` within `within`, which
/// must succeed; what it wrote.
fn run(directory: &Path, program: &str, arguments: &[&str], within: Timeout) -> String {
    let said = Run::new(program)
        .args(arguments)
        .current_dir(directory)
        .timeout(within)
        .stderr_to_stdout()
        .output()
        .unwrap_or_else(|error| panic!("{program}: {}", atomos_error::said(&error)));
    let output = String::from_utf8_lossy(&said.stdout).into_owned();
    assert!(said.status.success(), "{program} {arguments:?}: {output}");
    output
}

/// libwacom built from the carried archive in a directory of the test's
/// own, and the directory its build is in.
fn built(scratch: &Path) -> PathBuf {
    let archive = Path::new(CRATE).join("data/libwacom.tar.xz");
    let archive = archive.to_str().expect("a path of UTF-8");
    run(
        scratch,
        "tar",
        &["--extract", "--no-same-owner", "--file", archive],
        Timeout::Start,
    );
    let source = format!("libwacom-{RELEASE}");
    run(
        scratch,
        "meson",
        &[
            "setup",
            "--buildtype=plain",
            "-Dtests=disabled",
            "-Ddocumentation=disabled",
            "build",
            &source,
        ],
        Timeout::Start,
    );
    run(
        scratch,
        "ninja",
        &["-C", "build", "list-devices", "65-libwacom.hwdb"],
        Timeout::Build,
    );
    scratch.join("build")
}

/// A match as libwacom's `print_match` writes it.
fn print_match(each: &Match) -> String {
    if each.is_generic() {
        return "generic;".to_owned();
    }
    let bus = each.bus().map_or("unknown", Bus::word);
    let mut written = format!("{bus}|{:04x}|{:04x}", each.vendor(), each.product());
    if let Some(name) = each.name() {
        let _ = write!(written, "|{name}");
    }
    if let Some(uniq) = each.uniq() {
        let _ = write!(written, "|{uniq}");
    }
    written.push(';');
    written
}

/// A class's word, as libwacom writes it.
const fn class(class: Class) -> &'static str {
    match class {
        Class::Unknown => "Unknown",
        Class::Intuos3 => "Intuos3",
        Class::Intuos4 => "Intuos4",
        Class::Intuos5 => "Intuos5",
        Class::Cintiq => "Cintiq",
        Class::Bamboo => "Bamboo",
        Class::Graphire => "Graphire",
        Class::Isdv4 => "ISDV4",
        Class::Intuos => "Intuos",
        Class::Intuos2 => "Intuos2",
        Class::PenDisplay => "PenDisplay",
        Class::Remote => "Remote",
    }
}

/// A stylus's identifier, as libwacom's `print_styli_for_device` writes
/// it: C's `%#x`, which writes 0 without its `0x`.
fn stylus(id: StylusId) -> String {
    let tool = if id.tool() == 0 {
        "0".to_owned()
    } else {
        format!("{:#x}", id.tool())
    };
    if id.vendor() == WACOM {
        tool
    } else {
        format!("0x{:04x}:{tool}", id.vendor())
    }
}

/// A line of the buttons that have `has`, as libwacom's
/// `print_button_flag_if` writes it: commented out where none has it.
fn flagged(
    tablet: &Tablet,
    label: &str,
    has: impl Fn(&atomos_drawing_tablets::tablet::Button) -> bool,
) -> String {
    let mut letters = String::new();
    for (_, letter) in tablet
        .buttons()
        .iter()
        .zip('A'..='Z')
        .filter(|(button, _)| has(button))
    {
        letters.push(letter);
        letters.push(';');
    }
    let commented = if letters.is_empty() { "# " } else { "" };
    format!("{commented}{label}={letters}\n")
}

/// The tablet's description, as libwacom's
/// `libwacom_print_device_description` writes it, but its layout, and its
/// buttons' codes by their numbers.
fn data_file(tablet: &Tablet) -> String {
    let features = tablet.features();
    let mut written = format!(
        "[Device]\nName={}\nModelName={}\nDeviceMatch={}\n",
        tablet.name(),
        tablet.model().unwrap_or_default(),
        tablet.matches().iter().map(print_match).collect::<String>()
    );
    if let Some(paired) = tablet.paired() {
        let _ = writeln!(written, "PairedID={}", print_match(paired));
    }
    let _ = write!(
        written,
        "Class={}\nWidth={}\nHeight={}\n",
        class(tablet.class()),
        tablet.width().unwrap_or_default(),
        tablet.height().unwrap_or_default()
    );
    if let Some(integration) = tablet.described_integration() {
        written.push_str("IntegratedIn=");
        for (has, word) in [
            (integration.display(), "Display;"),
            (integration.system(), "System;"),
            (integration.remote(), "Remote;"),
        ] {
            if has {
                written.push_str(word);
            }
        }
        written.push('\n');
    }
    if features.stylus() {
        let styli: Vec<String> = tablet.styli().iter().copied().map(stylus).collect();
        let _ = writeln!(written, "Styli={}", styli.join(";"));
    }
    let leds: Vec<&str> = tablet.status_leds().iter().map(|led| led.word()).collect();
    let _ = write!(
        written,
        "\n[Features]\nReversible={}\nStylus={}\nNumRings={}\nTouch={}\nTouchSwitch={}\n\
         {}StatusLEDs={}\nNumStrips={}\n\nNumDials={}\n\n",
        features.reversible(),
        features.stylus(),
        tablet.rings(),
        features.touch(),
        features.touch_switch(),
        if leds.is_empty() { "# " } else { "" },
        leds.join(";"),
        tablet.strips(),
        tablet.dials()
    );
    if tablet.buttons().is_empty() {
        return written;
    }
    written.push_str("[Buttons]\n");
    for (label, position) in [
        ("Left", Position::Left),
        ("Right", Position::Right),
        ("Top", Position::Top),
        ("Bottom", Position::Bottom),
    ] {
        written.push_str(&flagged(tablet, label, |button| {
            button.position() == Some(position)
        }));
    }
    for (label, control) in [
        ("Strip", Some(Control::Strip)),
        ("Strip2", Some(Control::Strip2)),
        ("Dial", Some(Control::Dial)),
        ("OLEDs", None),
        ("Ring", Some(Control::Ring)),
        ("Ring2", Some(Control::Ring2)),
        ("Dial", Some(Control::Dial)),
        ("Dial2", Some(Control::Dial2)),
    ] {
        written.push_str(&flagged(tablet, label, |button| match control {
            Some(control) => button.switches() == Some(control),
            None => button.oled(),
        }));
    }
    let codes: Vec<String> = tablet
        .buttons()
        .iter()
        .map(|button| format!("{:#x}", button.code()))
        .collect();
    let modes = tablet.modes();
    let _ = write!(
        written,
        "EvdevCodes={}\nRingNumModes={}\nRing2NumModes={}\nStripsNumModes={}\nDialNumModes={}\n\
         Dial2NumModes={}\n\n",
        codes.join(";"),
        modes.of(Control::Ring),
        modes.of(Control::Ring2),
        modes.of(Control::Strip),
        modes.of(Control::Dial),
        modes.of(Control::Dial2)
    );
    written
}

/// libwacom's description `block` as [`data_file`] writes it: its layout
/// set aside, its buttons' codes by their numbers.
fn comparable(block: &str) -> String {
    let mut written = String::new();
    for line in block.split_inclusive('\n') {
        if line.starts_with("Layout=") {
            continue;
        }
        if let Some(names) = line.trim_end().strip_prefix("EvdevCodes=") {
            let codes: Vec<String> = names
                .split(';')
                .map(|name| {
                    code::button(name)
                        .map(u32::from)
                        .or_else(|| code::hexadecimal(name))
                        .map_or_else(|| format!("unknown {name}"), |code| format!("{code:#x}"))
                })
                .collect();
            let _ = writeln!(written, "EvdevCodes={}", codes.join(";"));
            continue;
        }
        written.push_str(line);
    }
    written
}

/// Verifies: REQ-COMPOSITOR-12, REQ-COMPOSITOR-13, REQ-COMPOSITOR-18.
/// Technique: exhaustive (every tablet of the release, once for each of
/// its matches, and every entry of the hardware database). Oracle:
/// reference (libwacom 2.20.1 built from its release's archive: its
/// `list-devices --format=datafile` and its build's `65-libwacom.hwdb`).
#[test]
#[ignore = "an oracle: needs tar meson ninja cc python3, and the mechanism stage runs it"]
fn libwacom_describes_every_tablet_as_the_database_holds_it() {
    let scratch = tempfile::Builder::new()
        .prefix("libwacom-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let build = built(scratch.path());
    let listed = run(
        &build,
        "./list-devices",
        &["--format=datafile"],
        Timeout::Start,
    );
    let mut theirs: Vec<String> = listed
        .split(&format!("{SEPARATOR}\n"))
        .filter(|block| !block.is_empty())
        .map(comparable)
        .collect();
    let mut ours: Vec<String> = database::carried()
        .tablets()
        .iter()
        .flat_map(|tablet| tablet.matches().iter().map(|_| data_file(tablet)))
        .collect();
    theirs.sort();
    ours.sort();
    let differing: Vec<(&String, &String)> = theirs
        .iter()
        .zip(&ours)
        .filter(|(theirs, ours)| theirs != ours)
        .take(3)
        .collect();
    assert_eq!(differing, [], "libwacom's description, then the database's");
    assert_eq!(theirs.len(), ours.len(), "a description for every match");
    let hwdb = std::fs::read_to_string(build.join("65-libwacom.hwdb"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // libwacom's, kept beside the build's own outputs for a look at a
    // difference.
    std::fs::write(
        Path::new(env!("CARGO_TARGET_TMPDIR")).join("libwacom-65-libwacom.hwdb"),
        &hwdb,
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(once(&files::hwdb(database::carried())), once(&hwdb));
}

/// The hardware database `text` with each entry that repeats the one
/// before it left out, which udev's hardware database reads as once: the
/// script writes an entry for each match a file gives, and the release's
/// `xp-pen-artist12.tablet` gives one twice, which the database holds
/// once.
fn once(text: &str) -> String {
    let mut entries: Vec<&str> = Vec::new();
    for entry in text.split("\n# ") {
        if entries.last() != Some(&entry) {
            entries.push(entry);
        }
    }
    entries.join("\n# ")
}
