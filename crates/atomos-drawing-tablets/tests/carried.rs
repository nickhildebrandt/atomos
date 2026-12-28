// SPDX-License-Identifier: Apache-2.0

//! The database atomos carries is libwacom's release, every tablet and
//! stylus file of it: this test is its generator. It reads the release's
//! archive the crate carries, `data/libwacom.tar.xz`, once its SHA-256 is
//! the one `data/libwacom.release` records as libwacom published it; takes
//! every `.tablet` and `.stylus` file of the release's `data/` out of it
//! by atomos's own readers of xz and tar; reads each by the crate's own
//! reader, assembles them, and writes the database as constants into
//! `src/carried/tablets.rs` and `src/carried/styli.rs` under
//! `ATOMOS_BLESS=1` (`cargo xtask build golden --package
//! atomos-drawing-tablets --test carried`),
//! holding them to what it writes in every other run; a file that does
//! not read fails it at its line. Beside it, the database compiled in is
//! the archive's as the reader assembles it, value for value.
//!
//! The tables are written compactly (`src/carried/mod.rs`): a tablet and
//! a stylus a line each, by the constructor of its fields in their order,
//! and each list and structure they take named once, in the order they
//! first take it, so that a value they share is written once.

use std::fmt::Write as _;
use std::path::Path;

use atomos_archive_decoder::{Bounds, PRESET_MEMORY};
use atomos_archive_methods::Xz;
use atomos_archive_read::tar::Reader;
use atomos_drawing_tablets::code;
use atomos_drawing_tablets::database::{self, Database};
use atomos_drawing_tablets::files;
use atomos_drawing_tablets::identity::{Match, StylusId};
use atomos_drawing_tablets::pad;
use atomos_drawing_tablets::stylus::{self, Stylus};
use atomos_drawing_tablets::tablet::{self, Control, Key, Tablet};

/// The crate's directory.
const CRATE: &str = env!("CARGO_MANIFEST_DIR");

/// The release the tables are of, as `data/libwacom.release` names it.
const RELEASE: &str = "2.20.1";

/// The most the release's tar may expand to: 2.20.1's is 3.2 MiB, and a
/// release to come may grow.
const EXPANDED: u64 = 16 << 20;

/// The release's record, `data/libwacom.release`.
struct Record {
    /// The release's version.
    version: String,
    /// Where libwacom publishes its archive.
    place: String,
    /// The archive's SHA-256, as published beside it.
    published: String,
}

/// The release's files the database is made of, by name, each with its
/// text, in the order of their names.
struct Release {
    /// Every `.tablet` file of its `data/`.
    tablets: Vec<(String, String)>,
    /// Every `.stylus` file of its `data/`.
    styli: Vec<(String, String)>,
}

/// The record's one row.
fn record() -> Record {
    let text = std::fs::read_to_string(Path::new(CRATE).join("data/libwacom.release"))
        .expect("the release's record");
    let rows: Vec<Vec<&str>> = text
        .lines()
        .filter(|line| !line.is_empty() && !line.starts_with('#'))
        .map(|line| line.split('\t').collect())
        .collect();
    let [row] = rows.as_slice() else {
        panic!("data/libwacom.release names one release: {text}");
    };
    let [version, place, published] = row.as_slice() else {
        panic!("a release, its place and its SHA-256: {row:?}");
    };
    Record {
        version: (*version).to_owned(),
        place: (*place).to_owned(),
        published: (*published).to_owned(),
    }
}

/// The bytes the 64 hexadecimal digits `written` spell, as libwacom
/// publishes an archive's SHA-256: read eight digits at a time by the
/// crate's one reader of hexadecimal ([`code::hexadecimal`]), each a word
/// of four bytes, the most significant first; none where they spell none.
fn spelled(written: &str) -> Option<Vec<u8>> {
    if written.len() != 64 || !written.is_ascii() {
        return None;
    }
    written
        .as_bytes()
        .chunks(8)
        .map(|digits| {
            let digits = std::str::from_utf8(digits).ok()?;
            code::hexadecimal(&format!("0x{digits}")).map(u32::to_be_bytes)
        })
        .collect::<Option<Vec<_>>>()
        .map(|words| words.concat())
}

/// The archive's bytes, once their SHA-256 is the one `record` holds as
/// published.
fn archive(record: &Record) -> Vec<u8> {
    let bytes = std::fs::read(Path::new(CRATE).join("data/libwacom.tar.xz")).expect("the archive");
    assert_eq!(
        Some(atomos_cryptography::digest::content(&bytes).to_vec()),
        spelled(&record.published),
        "data/libwacom.tar.xz is not the archive libwacom published: fetch it again from {} \
         and take it in by `cargo xtask build tablets`",
        record.place
    );
    bytes
}

/// The release's files, out of its archive checked against its record:
/// every `.tablet` and `.stylus` file of its `data/`, each a file of its
/// own and a text.
fn release() -> Release {
    let record = record();
    assert_eq!(record.version, RELEASE, "the release the tables are of");
    let bounds = Bounds {
        expanded_bytes: EXPANDED,
        memory_bytes: PRESET_MEMORY,
    };
    let tar = atomos_archive_decoder::decode(Xz::default(), &archive(&record), bounds)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let data = format!("libwacom-{}/data/", record.version);
    let mut release = Release {
        tablets: Vec::new(),
        styli: Vec::new(),
    };
    let mut reader = Reader::new(tar.as_slice());
    while let Some(member) = reader
        .next_member()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    {
        let name = String::from_utf8_lossy(&member.name).into_owned();
        let Some(file) = name.strip_prefix(&data).filter(|file| !file.contains('/')) else {
            continue;
        };
        let kept = if file.ends_with(".tablet") {
            &mut release.tablets
        } else if file.ends_with(".stylus") {
            &mut release.styli
        } else {
            continue;
        };
        assert!(
            member.kind.has_data() && member.link.is_empty(),
            "{name} is a file of its own"
        );
        let bytes = reader
            .contents(member.size)
            .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)));
        let text = String::from_utf8(bytes).unwrap_or_else(|_| panic!("{name} is UTF-8"));
        kept.push((file.to_owned(), text));
    }
    release.tablets.sort();
    release.styli.sort();
    release
}

/// The database the release's files make.
fn assembled(release: &Release) -> Database {
    database::assemble(&views(&release.styli), &views(&release.tablets))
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

/// `value` as an optional text, which a constructor borrows.
fn plain(value: Option<&str>) -> String {
    value.map_or_else(
        || "None".to_owned(),
        |text| format!("Some({})", literal(text)),
    )
}

/// `value` as an optional borrowed text, a field of a structure.
fn borrowed(value: Option<&str>) -> String {
    value.map_or_else(
        || "None".to_owned(),
        |text| format!("Some(Cow::Borrowed({}))", literal(text)),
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

/// `ids` as a slice.
fn stylus_ids(ids: &[StylusId]) -> String {
    let ids: Vec<String> = ids.iter().copied().map(stylus_id).collect();
    format!("&[{}]", ids.join(", "))
}

/// `each` as a constant.
fn matched(each: &Match) -> String {
    format!(
        "Match {{ bus: {}, vendor: {:#06x}, product: {:#06x}, name: {}, uniq: {} }}",
        each.bus()
            .map_or_else(|| "None".to_owned(), |bus| format!("Some(Bus::{bus:?})")),
        each.vendor(),
        each.product(),
        borrowed(each.name()),
        borrowed(each.uniq()),
    )
}

/// The values of one kind a table names, each once, in the order the
/// table first takes it.
struct Named {
    /// The beginning of their names, which their number ends.
    prefix: &'static str,
    /// Their type.
    kind: &'static str,
    /// Each value, as written.
    values: Vec<String>,
}

impl Named {
    /// None yet, of `kind`, named `prefix` and a number.
    const fn new(prefix: &'static str, kind: &'static str) -> Self {
        Self {
            prefix,
            kind,
            values: Vec::new(),
        }
    }

    /// The name of `value`, named now where it was not yet.
    fn name(&mut self, value: String) -> String {
        let found = self.values.iter().position(|each| *each == value);
        let index = found.unwrap_or_else(|| {
            self.values.push(value);
            self.values.len() - 1
        });
        format!("{}_{}", self.prefix, index + 1)
    }

    /// The list of `items`: `&[]` where it is empty, its name otherwise.
    fn listed(&mut self, items: &[String]) -> String {
        if items.is_empty() {
            "&[]".to_owned()
        } else {
            self.name(format!("&[{}]", items.join(", ")))
        }
    }

    /// The constants, a line each, and a line between them and what
    /// follows.
    fn written(&self) -> String {
        let mut written = String::new();
        for (index, value) in self.values.iter().enumerate() {
            let _ = writeln!(
                written,
                "const {}_{}: {} = {value};",
                self.prefix,
                index + 1,
                self.kind
            );
        }
        if !written.is_empty() {
            written.push('\n');
        }
        written
    }
}

/// What the tablets' table names, a kind each.
struct Names {
    /// Where a tablet is integrated.
    integration: Named,
    /// The styli a tablet takes.
    styli: Named,
    /// A tablet's features.
    features: Named,
    /// The controls whose modes a tablet's status LEDs show.
    leds: Named,
    /// A pad's buttons.
    buttons: Named,
    /// The modes of a tablet's controls.
    modes: Named,
    /// The keys and switches a pad reports.
    keys: Named,
}

impl Names {
    /// Each kind, in the order the table writes them.
    const fn each(&self) -> [&Named; 7] {
        [
            &self.integration,
            &self.styli,
            &self.features,
            &self.leds,
            &self.buttons,
            &self.modes,
            &self.keys,
        ]
    }
}

/// `tablet` as a line of the table, what it takes named in `names`.
fn tablet_line(tablet: &Tablet, names: &mut Names) -> String {
    let matches: Vec<String> = tablet.matches().iter().map(matched).collect();
    let integration = tablet.described_integration().map_or_else(
        || "None".to_owned(),
        |integration| {
            let name = names.integration.name(format!(
                "Integration {{ display: {}, system: {}, remote: {} }}",
                integration.display(),
                integration.system(),
                integration.remote()
            ));
            format!("Some({name})")
        },
    );
    let features = tablet.features();
    let features = names.features.name(format!(
        "Features {{ stylus: {}, touch: {}, reversible: {}, touch_switch: {} }}",
        features.stylus(),
        features.touch(),
        features.reversible(),
        features.touch_switch()
    ));
    let modes = tablet.modes();
    let modes = names.modes.name(format!(
        "Modes {{ ring: {}, ring2: {}, strips: {}, dial: {}, dial2: {} }}",
        modes.of(Control::Ring),
        modes.of(Control::Ring2),
        modes.of(Control::Strip),
        modes.of(Control::Dial),
        modes.of(Control::Dial2)
    ));
    let styli: Vec<String> = tablet.styli().iter().copied().map(stylus_id).collect();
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
    let size =
        |size: Option<u16>| size.map_or_else(|| "None".to_owned(), |size| format!("Some({size})"));
    format!(
        "    tablet({}, {}, {}, &[{}], {}, Class::{:?}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, {}, \
         {}, {}),\n",
        literal(tablet.file()),
        literal(tablet.name()),
        plain(tablet.model()),
        matches.join(", "),
        tablet.paired().map_or_else(
            || "None".to_owned(),
            |paired| format!("Some({})", matched(paired))
        ),
        tablet.class(),
        size(tablet.width()),
        size(tablet.height()),
        integration,
        names.styli.listed(&styli),
        features,
        tablet.rings(),
        tablet.strips(),
        tablet.dials(),
        names.leds.listed(&leds),
        tablet.pad(),
        names.buttons.listed(&buttons),
        modes,
        names.keys.listed(&keys),
    )
}

/// `stylus` as a line of the table, its axes named in `axes`.
fn stylus_line(stylus: &Stylus, axes: &mut Named) -> String {
    let taken = stylus.axes();
    let axes = axes.name(format!(
        "Axes {{ tilt: {}, rotation: {}, distance: {}, pressure: {}, slider: {} }}",
        taken.tilt(),
        taken.rotation(),
        taken.distance(),
        taken.pressure(),
        taken.slider()
    ));
    format!(
        "    stylus({}, {}, {}, {}, {}, Eraser::{:?}, {}, {}, {}, {}, {axes}, Kind::{:?}),\n",
        stylus_id(stylus.id()),
        literal(stylus.name()),
        plain(stylus.group()),
        stylus_ids(stylus.paired()),
        stylus.has_eraser(),
        stylus.eraser(),
        stylus.lens(),
        stylus.wheel(),
        stylus.generic(),
        stylus.buttons(),
        stylus.kind(),
    )
}

/// The head of a generated file: its licence, what it is and where from,
/// and its uses -- the standard library's, the crate's and the
/// constructor's, a group each.
fn head(what: &str, published: &str, uses: &[&str]) -> String {
    let mut head = String::from("// SPDX-License-Identifier: Apache-2.0\n\n");
    let _ = writeln!(
        head,
        "//! The {what} of libwacom {RELEASE}, @generated by `tests/carried.rs` from"
    );
    let _ = writeln!(
        head,
        "//! the release's archive, `data/libwacom.tar.xz`, SHA-256"
    );
    let _ = writeln!(head, "//! `{published}`;");
    let _ = writeln!(
        head,
        "//! written again by it under `ATOMOS_BLESS=1`, never edited by hand."
    );
    let _ = writeln!(
        head,
        "//! Their lists and structures are named, each once, in the order the"
    );
    let _ = writeln!(head, "//! {what} first take them.\n");
    // Two groups, as C-FORM-4 has them: std's, then the crate's own with
    // what the module declares.
    for prefixes in [&["std::"][..], &["crate::", "super::"][..]] {
        let group: Vec<&str> = uses
            .iter()
            .copied()
            .filter(|each| prefixes.iter().any(|prefix| each.starts_with(prefix)))
            .collect();
        for each in &group {
            let _ = writeln!(head, "use {each};");
        }
        if !group.is_empty() {
            head.push('\n');
        }
    }
    head
}

/// The styli's table of `database`, whose archive's SHA-256 is
/// `published`.
fn styli_table(database: &Database, published: &str) -> String {
    let mut axes = Named::new("AXES", "Axes");
    let lines: String = database
        .styli()
        .iter()
        .map(|stylus| stylus_line(stylus, &mut axes))
        .collect();
    let mut table = head(
        "styli",
        published,
        &[
            "crate::identity::StylusId",
            "crate::stylus::{Axes, Eraser, Kind, Stylus}",
            "super::stylus",
        ],
    );
    table.push_str(&axes.written());
    table
        .push_str("/// Every stylus, by its identifier.\npub(super) const STYLI: &[Stylus] = &[\n");
    table.push_str(&lines);
    table.push_str("];\n");
    table
}

/// The tablets' table of `database`, whose archive's SHA-256 is
/// `published`.
fn tablets_table(database: &Database, published: &str) -> String {
    let mut names = Names {
        integration: Named::new("INTEGRATION", "Integration"),
        styli: Named::new("STYLI", "&[StylusId]"),
        features: Named::new("FEATURES", "Features"),
        leds: Named::new("LEDS", "&[Control]"),
        buttons: Named::new("BUTTONS", "&[Button]"),
        modes: Named::new("MODES", "Modes"),
        keys: Named::new("KEYS", "&[Key]"),
    };
    let lines: String = database
        .tablets()
        .iter()
        .map(|tablet| tablet_line(tablet, &mut names))
        .collect();
    let mut table = head(
        "tablets",
        published,
        &[
            "std::borrow::Cow",
            "crate::identity::{Bus, Match, StylusId}",
            "crate::tablet::{Button, Class, Control, Features, Integration, Key, Modes, Position, Tablet, Target}",
            "super::tablet",
        ],
    );
    for named in names.each() {
        table.push_str(&named.written());
    }
    table.push_str(
        "/// Every tablet, by its file's name.\npub(super) const TABLETS: &[Tablet] = &[\n",
    );
    table.push_str(&lines);
    table.push_str("];\n");
    table
}

/// Verifies: REQ-COMPOSITOR-12. Technique: exhaustive (every file of the
/// release). Oracle: reference (libwacom 2.20.1's files, as its release's
/// archive holds them, read by the crate's reader).
///
/// The constants compiled in are what the release's files make, every
/// tablet and every stylus.
#[test]
fn the_carried_tables_are_every_tablet_and_stylus_of_the_release() {
    let database = assembled(&release());
    let published = record().published;
    atomos_testkit::golden::held(
        format!("{CRATE}/src/carried/styli.rs"),
        styli_table(&database, &published),
    );
    atomos_testkit::golden::held(
        format!("{CRATE}/src/carried/tablets.rs"),
        tablets_table(&database, &published),
    );
}

/// Verifies: REQ-COMPOSITOR-18. Technique: exhaustive (every tablet of the
/// release). Oracle: reference (libwacom 2.20.1's files, read by the
/// crate's reader; the quirks' writer held to libinput's quirks in
/// `files`' tests).
///
/// libinput's quirks of the tablets taking an AES pen, which an image
/// installs beside libinput, are what the release's files make. The
/// hardware database is written of the database where an image installs
/// it (`files::hwdb`), and held to libwacom's own build by the oracle
/// test.
#[test]
fn the_installed_quirks_are_the_release_s() {
    let database = assembled(&release());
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
    let release = release();
    let database = assembled(&release);
    assert_eq!(database::carried(), &database);
    assert_eq!(
        release.tablets.len(),
        636,
        "libwacom 2.20.1's data/*.tablet"
    );
    assert_eq!(release.styli.len(), 2, "libwacom 2.20.1's data/*.stylus");
    assert_eq!(database.tablets().len(), 636);
    let entries: usize = release
        .styli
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
    let release = release();
    let mut refused: Vec<String> = release
        .styli
        .iter()
        .filter_map(|(name, text)| {
            stylus::read(text)
                .err()
                .map(|error| format!("{name}: {}", atomos_error::said(&error)))
        })
        .collect();
    refused.extend(release.tablets.iter().filter_map(|(name, text)| {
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

/// Verifies: REQ-COMPOSITOR-17. Technique: scenario (the archive the
/// crate carries, which the tables are read out of and the oracle test
/// builds libwacom of). Oracle: reference (the SHA-256 libwacom published
/// beside its release, which `data/libwacom.release` records).
///
/// The archive carried is the one libwacom published, of the release the
/// tables name.
#[test]
fn the_archive_carried_is_the_one_libwacom_published() {
    let record = record();
    assert_eq!(record.version, RELEASE);
    assert!(
        record
            .place
            .ends_with(&format!("/libwacom-{RELEASE}.tar.xz")),
        "{}",
        record.place
    );
    let archive =
        std::fs::read(Path::new(CRATE).join("data/libwacom.tar.xz")).expect("the archive");
    assert_eq!(
        Some(atomos_cryptography::digest::content(&archive).to_vec()),
        spelled(&record.published)
    );
}
