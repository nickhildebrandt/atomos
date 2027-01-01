// SPDX-License-Identifier: Apache-2.0

//! The faces of a booted desktop (the owner, 2026-12-26 17:02; the fonts
//! module): every catalogue of the image and every language of the web
//! ([`SAMPLES`]) drawn with no glyph missing, by the image's own
//! fontconfig; Han in each region's own forms; the
//! interface's and the monospace face first for what they hold; Urdu,
//! Pashto and Sindhi in one face for the whole run; and a page of every
//! script, right-to-left and emoji among them, drawn by Chromium and by the
//! Text Editor in her session, kept as pictures beside the same page drawn
//! without the faces.
//!
//! What fontconfig answers is what GTK's Pango and Chromium draw by: each
//! asks it for the faces of a text's language in order and draws every
//! character with the first that has it. Everything read is printed under
//! lines that start [`READ`].

#![expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md \u{a7}6b)"
)]

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::path::{Path, PathBuf};

use atomos_font_index::order::{ARABIC, HAN, INTERFACE, MONOSPACE};
use atomos_font_index::{FaceView, Generic, Request, Script, Style};
use atomos_modules::fonts::{DIRECTORY, DOCUMENT_FACES, EMOJI, FACES, Face, ORDER};
use atomos_statistics::{BudgetSequence, Level, QuantileSequence, Sample, Standing};
use atomos_testkit::qemu::PoweredOn;
use atomos_testkit::screen::{Picture, Region};

use super::desktop::{
    DesktopMachine, SCREEN, Setting, a_desktop_built_in, a_desktop_started, as_ada,
    every_app_stopped, first_screen_that, her_setting, kept_picture, settled,
};
use super::pooled::as_root;

/// A desktop machine speaking `locale`: the machine's locale -- every
/// service's and her session's, as a person of a region builds it -- in
/// place of the fixture's, built in `at`, made for it.
pub(crate) fn a_desktop_machine_speaking(at: &Path, locale: &str) -> PoweredOn<DesktopMachine> {
    std::fs::create_dir_all(at).expect("a directory for the machine");
    let key = a_desktop_built_in(at, locale);
    a_desktop_started(at, at, &key, super::desktop::PROCESSORS)
}

/// The prefix of every line this module prints of what it read.
const READ: &str = "READ faces";

/// A face as fontconfig lists it: its file and index, its family, and the
/// characters it has, as ranges.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Listed {
    /// Its file and its index in it, `<file>:<index>`, as fontconfig names
    /// a face.
    pub(crate) face: String,
    /// Its family, the first name fontconfig gives.
    pub(crate) family: String,
    /// The characters it has, as fontconfig's character set says them: each
    /// a range, first and last.
    pub(crate) ranges: Vec<(u32, u32)>,
}

impl Listed {
    /// Whether it has `character`.
    pub(crate) fn has(&self, character: char) -> bool {
        let point = u32::from(character);
        self.ranges
            .iter()
            .any(|&(first, last)| first <= point && point <= last)
    }
}

/// The format `fc-list` and `fc-match` are asked to say each face in: its
/// file and index, its family and its character set, apart by tabs.
const LISTED: &str = "%{file}:%{index}\\t%{family[0]}\\t%{charset}\\n";

/// fontconfig's character set as it says it, `20-7e a0 e01-e3a`: each
/// word a code point or a range of them, in hexadecimal.
pub(crate) fn ranges(said: &str) -> Vec<(u32, u32)> {
    said.split_whitespace()
        .map(|word| {
            let (first, last) = word.split_once('-').unwrap_or((word, word));
            let read = |hexadecimal: &str| {
                u32::from_str_radix(hexadecimal, 16)
                    .unwrap_or_else(|error| panic!("{word}: {}", atomos_error::said(&error)))
            };
            (read(first), read(last))
        })
        .collect()
}

/// The faces of a readout of [`LISTED`]'s lines, one for each.
pub(crate) fn faces_listed(readout: &str) -> Vec<Listed> {
    readout
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            let mut parts = line.splitn(3, '\t');
            let face = parts.next().unwrap_or_default().to_owned();
            let family = parts.next().unwrap_or_default().to_owned();
            let ranges = ranges(parts.next().unwrap_or_default());
            Listed {
                face,
                family,
                ranges,
            }
        })
        .collect()
}

/// The language a catalogue's file is named for, `zh_CN`, `sr@latin`, as
/// GTK hands it to fontconfig from a locale of that language: lower-case,
/// its territory after a hyphen, without its modifier -- `zh-cn`, `sr`.
pub(crate) fn language_of(catalogue: &str) -> String {
    let language = catalogue.split('@').next().unwrap_or(catalogue);
    language.replace('_', "-").to_ascii_lowercase()
}

/// Whether a character needs a glyph to be drawn: no control and no
/// default-ignorable code point, which a text engine draws as nothing
/// (the bidirectional isolates, the joiners, the soft hyphen).
pub(crate) fn has_ink(character: char) -> bool {
    !character.is_control() && !atomos_matching::is_default_ignorable(character)
}

/// The repository's `crates/`, which the repository's move rewrites as it
/// rewrites every path of the tree (roadmap M3.82).
const WORKSPACE_CRATES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../crates");

/// The directory of the catalogues of each package whose programs the
/// image carries them for ([`atomos_programs::Datum::Catalogue`]), in the
/// order of the packages' names. Each crate is found by the testkit's one
/// walk ([`atomos_testkit::workspace::crate_directories`]), and its
/// catalogues by [`catalogue_directory`].
fn catalogue_directories() -> Vec<PathBuf> {
    let mut packages: Vec<&str> = atomos_programs::PROGRAMS
        .iter()
        .filter(|program| program.carries(atomos_programs::Datum::Catalogue))
        .map(|program| program.package)
        .collect();
    packages.sort_unstable();
    packages.dedup();
    assert!(!packages.is_empty(), "no program carries a catalogue");
    let crates = atomos_testkit::workspace::crate_directories(Path::new(WORKSPACE_CRATES))
        .unwrap_or_else(|error| panic!("{WORKSPACE_CRATES}: {}", atomos_error::said(&error)));
    packages
        .into_iter()
        .map(|package| {
            catalogue_directory(&crates, package)
                .unwrap_or_else(|| panic!("{package} has no catalogues in {WORKSPACE_CRATES}"))
        })
        .collect()
}

/// The directory of `package`'s catalogues, of the crates' folders
/// `crates`. Before the repository's move it is the crate's own `po/`.
/// After the move it is its component's `po/`, beside the crate in the
/// component's folder, where the move lifts a desktop component's `po/`
/// (roadmap M3.82). None where the package has no crate, or the crate has
/// no catalogues either way.
fn catalogue_directory(crates: &[PathBuf], package: &str) -> Option<PathBuf> {
    let found = crates
        .iter()
        .find(|directory| directory.file_name().is_some_and(|name| name == package))?;
    [found.join("po"), found.parent()?.join("po")]
        .into_iter()
        .find(|po| po.is_dir())
}

/// Every catalogue of the Desktop's programs ([`catalogue_directories`]),
/// by the language fontconfig is handed for it: the characters of every
/// translation that ships -- not fuzzy, said -- and, under `en`, of every
/// original.
pub(crate) fn catalogues() -> BTreeMap<String, BTreeSet<char>> {
    let mut characters: BTreeMap<String, BTreeSet<char>> = BTreeMap::new();
    let mut files: Vec<PathBuf> = catalogue_directories()
        .into_iter()
        .flat_map(|po| {
            std::fs::read_dir(&po)
                .unwrap_or_else(|error| panic!("{}: {}", po.display(), atomos_error::said(&error)))
                .filter_map(|entry| Some(entry.ok()?.path()))
                .filter(|file| file.extension().is_some_and(|extension| extension == "po"))
                .collect::<Vec<_>>()
        })
        .collect();
    files.sort();
    assert!(!files.is_empty(), "no catalogue of the Desktop's programs");
    for file in &files {
        let stem = file
            .file_stem()
            .and_then(|stem| stem.to_str())
            .unwrap_or_else(|| panic!("{}", file.display()));
        let written = std::fs::read(file)
            .unwrap_or_else(|error| panic!("{}: {}", file.display(), atomos_error::said(&error)));
        let catalogue = atomos_gettext::read(&written)
            .unwrap_or_else(|error| panic!("{}: {}", file.display(), atomos_error::said(&error)));
        for entry in catalogue
            .entries
            .iter()
            .filter(|entry| !entry.identifier.is_empty())
        {
            characters.entry("en".to_owned()).or_default().extend(
                entry
                    .identifier
                    .chars()
                    .chain(entry.plural.iter().flat_map(|plural| plural.chars()))
                    .filter(|character| has_ink(*character)),
            );
            if !entry.fuzzy {
                characters.entry(language_of(stem)).or_default().extend(
                    entry
                        .translations
                        .iter()
                        .flat_map(|form| form.chars())
                        .filter(|character| has_ink(*character)),
                );
            }
        }
    }
    characters
}

/// The languages of the web whose scripts the image's faces draw (R9.7:
/// "every script the catalogues and the web need"), each by its own name
/// and its weekdays as the Unicode Common Locale Data Repository 49.0.0
/// writes them -- the table's head says where each row is from and how it
/// was read. The desktop's catalogues are in its 25 languages alone
/// (D-20261227-2016), so the other scripts' text comes from here.
const SAMPLES: &str = include_str!("../fixtures/cldr/samples.tsv");

/// A row of [`SAMPLES`]: a language's text.
struct CldrSample {
    /// The language, as the page tags it: `bn-IN`.
    language: &'static str,
    /// Its own name.
    name: String,
    /// Its weekdays, apart by spaces.
    days: String,
    /// The letters the row adds, which neither its name nor its weekdays
    /// hold: empty for most.
    letters: String,
}

/// A cell of [`SAMPLES`] as it reads: each character beyond ASCII is
/// written there as its escape, `\u{...}` with its code point in hex, so
/// that the table's text is ASCII and no invisible character (a joiner of
/// the scripts of India) is in it unseen (C-LANGUAGE-1).
fn cldr_cell(cell: &str) -> String {
    let mut read = String::new();
    let mut rest = cell;
    while let Some((before, after)) = rest.split_once("\\u{") {
        read.push_str(before);
        let (code, next) = after
            .split_once('}')
            .unwrap_or_else(|| panic!("{cell}: an escape without its end"));
        let character = u32::from_str_radix(code, 16)
            .ok()
            .and_then(char::from_u32)
            .unwrap_or_else(|| panic!("{cell}: {code} is no character"));
        read.push(character);
        rest = next;
    }
    read.push_str(rest);
    read
}

/// The rows of [`SAMPLES`], in its order.
fn cldr_samples() -> Vec<CldrSample> {
    SAMPLES
        .lines()
        .filter(|line| !line.starts_with('#') && !line.trim().is_empty())
        .map(|line| match line.split('\t').collect::<Vec<_>>()[..] {
            [language, _, _, name, days, letters] => CldrSample {
                language,
                name: cldr_cell(name),
                days: cldr_cell(days),
                letters: cldr_cell(letters),
            },
            _ => panic!("{line}: not six cells"),
        })
        .collect()
}

/// The sentence of `language`'s row of [`SAMPLES`] that a line of the page
/// holds whole: its name, its letters, then as many of its weekdays as
/// keep it to sixty characters, apart by spaces.
fn sentence_of(language: &str) -> String {
    let samples = cldr_samples();
    let sample = samples
        .iter()
        .find(|sample| sample.language == language)
        .unwrap_or_else(|| panic!("no sample of {language}"));
    let mut sentence = [sample.name.as_str(), sample.letters.as_str()]
        .into_iter()
        .filter(|part| !part.is_empty())
        .collect::<Vec<_>>()
        .join(" ");
    for day in sample.days.split(' ') {
        if sentence.chars().count() + 1 + day.chars().count() > 60 {
            break;
        }
        sentence.push(' ');
        sentence.push_str(day);
    }
    sentence
}

/// The text every face is held to: the catalogues' characters
/// ([`catalogues`]) and, under the language [`language_of`] names, every
/// character of each row of [`SAMPLES`].
pub(crate) fn cldr_texts() -> BTreeMap<String, BTreeSet<char>> {
    let mut characters = catalogues();
    for sample in cldr_samples() {
        characters
            .entry(language_of(sample.language))
            .or_default()
            .extend(
                [
                    sample.name.as_str(),
                    sample.days.as_str(),
                    sample.letters.as_str(),
                ]
                .into_iter()
                .flat_map(str::chars)
                .filter(|character| has_ink(*character)),
            );
    }
    characters
}

/// Each language's characters that none of `faces` has: what would be
/// drawn as a box.
pub(crate) fn undrawn(
    texts: &BTreeMap<String, BTreeSet<char>>,
    faces: &[Listed],
) -> BTreeMap<String, BTreeSet<char>> {
    texts
        .iter()
        .filter_map(|(language, characters)| {
            let missing: BTreeSet<char> = characters
                .iter()
                .copied()
                .filter(|character| !faces.iter().any(|face| face.has(*character)))
                .collect();
            (!missing.is_empty()).then(|| (language.clone(), missing))
        })
        .collect()
}

/// The faces the image's fontconfig lists, under `configuration` -- the
/// image's own where it is empty, else a file of fontconfig's form that
/// `FONTCONFIG_FILE` names.
fn listed_under(port: u16, root: &Path, configuration: &str) -> Vec<Listed> {
    faces_listed(&as_root(
        port,
        root,
        &format!("{configuration} fc-list --format '{LISTED}' 2>/dev/null"),
    ))
}

/// Where a test writes configurations of fontconfig's as root: the root's
/// overlay in memory, which every process of the machine reads -- a
/// login's `/tmp` is its own.
const SCRATCH: &str = "/etc/fonts/atomos-test";

/// The script that links into `directory` every file of the image's
/// configuration but the order ([`ORDER`]): its configuration as it was
/// before the fonts library.
fn linked_but_the_order(directory: &str) -> String {
    let (configuration, order) = ORDER
        .rsplit_once('/')
        .unwrap_or_else(|| panic!("{ORDER} is a path"));
    format!(
        "mkdir -p {directory} && for file in {configuration}/*.conf; do \
         case $file in */{order}) ;; *) ln -sf \"$file\" {directory}/ ;; esac; done"
    )
}

/// The files of the faces the fonts library lays, all in its own
/// directory, colour emoji's among them ([`EMOJI`]) -- the image without
/// them is the image as it was before the library.
fn the_faces() -> [String; 1] {
    [format!("{DIRECTORY}/*")]
}

/// A configuration of fontconfig's that is the image's but for the faces
/// whose files one of `rejected` matches: written as root under
/// [`SCRATCH`], and named by the variable fontconfig reads before a
/// command. Each of `rejected` is a whole path, or one ending in `*`:
/// fontconfig 2.15 rejects nothing by a glob that begins with `*` (measured
/// 2026-12-26: `*/NotoSansThai*` left the face listed, its path rejected
/// it).
fn rejecting(port: u16, root: &Path, name: &str, rejected: &[String]) -> String {
    let file = format!("{SCRATCH}/{name}.conf");
    let globs: String = rejected
        .iter()
        .map(|path| format!("<glob>{path}</glob>"))
        .collect::<Vec<_>>()
        .concat();
    as_root(
        port,
        root,
        &format!(
            "mkdir -p {SCRATCH} && printf '%s\\n' '<?xml version=\"1.0\"?>' '<fontconfig>' \
             '<include>/etc/fonts/fonts.conf</include>' \
             '<selectfont><rejectfont>{globs}</rejectfont></selectfont>' \
             '</fontconfig>' > {file} && chmod 644 {file}"
        ),
    );
    format!("FONTCONFIG_FILE={file}")
}

/// Verifies: R9.7. Technique: exhaustive. Oracle: observation.
///
/// Every character of every catalogue and of every language of the web
/// ([`cldr_texts`]) against every face the image's fontconfig lists, by
/// fontconfig's own character sets of the faces it draws with.
///
/// Every character of every catalogue that ships and of every row of
/// [`SAMPLES`] is had by a face of the image's fontconfig: none is drawn as
/// a box. A breaker first: the same image without its faces of Thai --
/// Noto Sans Thai, and the documents' Noto Serif Thai -- has none for
/// Thai's text, and only for it.
///
/// Returned: the languages the image without any of the set's faces --
/// as it was before them -- leaves a character of undrawn, each as
/// [`language_of`] names it, for the page of every script to hold a line
/// of each ([`no_line_of`]).
pub(crate) fn every_text_is_drawn_without_a_missing_glyph(
    port: u16,
    root: &Path,
) -> BTreeSet<String> {
    let texts = cldr_texts();
    println!(
        "{READ} {} languages' texts, {} characters",
        texts.len(),
        texts.values().map(BTreeSet::len).sum::<usize>()
    );
    let without_noto = rejecting(port, root, "without-noto", &[format!("{DIRECTORY}/*")]);
    let before: BTreeSet<String> = undrawn(&texts, &listed_under(port, root, &without_noto))
        .into_keys()
        .collect();
    println!("{READ} the languages the image without its faces leaves undrawn: {before:?}");
    let thai: Vec<String> = FACES
        .iter()
        .chain(&DOCUMENT_FACES)
        .filter(|face| face.scripts.contains(&"Thai"))
        .map(Face::path)
        .collect();
    assert_eq!(
        thai.len(),
        2,
        "Noto Sans Thai and Noto Serif Thai: {thai:?}"
    );
    let without_thai = rejecting(port, root, "without-thai", &thai);
    let broken = undrawn(&texts, &listed_under(port, root, &without_thai));
    assert_eq!(
        broken.keys().collect::<Vec<_>>(),
        ["th"],
        "the breaker, the image without its faces of Thai: {broken:?}"
    );
    let faces = listed_under(port, root, "");
    let families: BTreeSet<&str> = faces.iter().map(|face| face.family.as_str()).collect();
    println!("{READ} {} faces, of the families {families:?}", faces.len());
    for face in FACES {
        assert!(
            families.contains(face.family),
            "fontconfig lists no {}: {families:?}",
            face.family
        );
    }
    let missing = undrawn(&texts, &faces);
    assert!(
        missing.is_empty(),
        "characters of the texts no face of the image has: {missing:?}"
    );
    before
}

/// Thai's 46 consonants, U+0E01 KO KAI to U+0E2E HO NOKHUK: a text no
/// face of the image drew before the fonts library's.
const THAI_LETTERS: std::ops::RangeInclusive<char> = '\u{e01}'..='\u{e2e}';

/// Verifies: REQ-FONTINDEX-1, REQ-FONTINDEX-7. Technique: exhaustive.
/// Oracle: observation (the font index the image builder wrote, read on the
/// booted machine as atomos's programs read it).
///
/// Every character of every catalogue that ships, asked of the machine's
/// font index in its language under each generic family, is drawn by a
/// face that covers it -- through the language's chain of the one table of
/// the faces' order, else by coverage -- so that none is drawn as a box by
/// a program of atomos's; Han in each region's face for every tag of its
/// languages; and Thai's letters, which the image could not draw before
/// its faces, by a face of the fonts library's -- asked by themselves, as
/// no catalogue that ships is Thai's -- a sans face for `sans-serif` and a
/// serif one for `serif`; Hebrew in a sans face for `sans-serif` though the
/// documents' serif comes first in the index's order. A breaker first: the
/// same index asked for a character no face of the image has answers none.
pub(crate) fn every_catalogue_is_drawn_by_the_font_index(port: u16, root: &Path) {
    let written = as_root(
        port,
        root,
        &format!("od -An -v -tx1 {} | tr -d ' \\n'", atomos_font_index::PATH),
    );
    let bytes: Vec<u8> = atomos_hexadecimal::decode(written.trim())
        .unwrap_or_else(|error| panic!("the index's bytes: {}", atomos_error::said(&error)));
    let index = atomos_font_index::read(&bytes)
        .unwrap_or_else(|error| panic!("the index: {}", atomos_error::said(&error)));
    println!(
        "{READ} the font index: {} bytes, {} faces",
        bytes.len(),
        index.faces().len()
    );
    let drawn = |character: char, generic: Generic, language: &str| {
        let request = Request {
            generic,
            script: Script::ANY,
            language,
            style: Style::NORMAL,
        };
        index.fallback(character, &request)
    };
    assert!(
        drawn('\u{10ffff}', Generic::SansSerif, "en").is_none(),
        "the breaker: a character no face has"
    );
    let catalogues = catalogues();
    let mut asked = 0_usize;
    for (language, characters) in &catalogues {
        for generic in Generic::ALL {
            let undrawn: Vec<char> = characters
                .iter()
                .copied()
                .filter(|character| {
                    drawn(*character, generic, language).is_none_or(|face| !face.covers(*character))
                })
                .collect();
            assert!(
                undrawn.is_empty(),
                "{language} under {}: {undrawn:?}",
                generic.word()
            );
            asked += characters.len();
        }
    }
    println!(
        "{READ} {asked} characters of {} languages drawn by the font index",
        catalogues.len()
    );
    for region in HAN {
        for language in region.languages {
            assert_eq!(
                drawn('\u{9aa8}', Generic::SansSerif, language).map(FaceView::family),
                Some(region.family),
                "{language}"
            );
        }
    }
    for character in THAI_LETTERS {
        let face = drawn(character, Generic::SansSerif, "th").expect("drawn");
        assert!(
            face.path().starts_with(&format!("{DIRECTORY}/")),
            "{character:?}: {}",
            face.path()
        );
        assert!(!face.serif() && !face.fixed_pitch(), "{}", face.family());
        let serif = drawn(character, Generic::Serif, "th").expect("drawn");
        assert!(serif.serif() && !serif.fixed_pitch(), "{}", serif.family());
    }
    // Hebrew: the documents' Noto Serif Hebrew comes first in the index's
    // order, and a sans-serif text is drawn in a sans face all the same.
    let alef = drawn('\u{05D0}', Generic::SansSerif, "he").expect("drawn");
    println!("{READ} sans-serif Hebrew in {}", alef.family());
    assert!(!alef.serif() && !alef.fixed_pitch(), "{}", alef.family());
    let alef = drawn('\u{05D0}', Generic::Serif, "he").expect("drawn");
    assert!(alef.serif(), "{}", alef.family());
    for face in index.faces() {
        println!(
            "{READ} {} {}: {}, fixed pitch {}, serif {}, PANOSE {:?}, class {:#06x}",
            face.path(),
            face.index(),
            face.family(),
            face.fixed_pitch(),
            face.serif(),
            face.panose(),
            face.family_class()
        );
    }
    every_face_of_the_library_is_of_its_families(&index);
}

/// Verifies: R9.7. Technique: exhaustive. Oracle: specification (each
/// face's `families`, written once in `atomos_modules::fonts`;
/// coretech-r59).
///
/// The families of every face of every file the fonts library lays, as the
/// image builder read them through atomos-font into the index -- every
/// face of a collection, in its order -- are the families its table
/// declares. A breaker first: a collection's faces after its first left
/// out are seen.
fn every_face_of_the_library_is_of_its_families(index: &atomos_font_index::View<'_>) {
    let families_of = |path: &str, whole: bool| -> Vec<&str> {
        index
            .faces()
            .iter()
            .filter(|face| face.path() == path && (whole || face.index() == 0))
            .map(FaceView::family)
            .collect()
    };
    let collection = FACES
        .iter()
        .find(|face| face.families.len() > 1)
        .expect("a collection among the library's faces");
    assert_ne!(
        families_of(&collection.path(), false),
        collection.families,
        "the breaker: {} without its faces after the first",
        collection.path()
    );
    for face in FACES.iter().chain(&DOCUMENT_FACES) {
        assert_eq!(
            families_of(&face.path(), true),
            face.families,
            "{}",
            face.path()
        );
    }
    println!(
        "{READ} the families of the library's {} files as declared",
        FACES.len() + DOCUMENT_FACES.len()
    );
}

/// The languages of `undrawn` -- as [`language_of`] names them -- that no
/// line of `lines` is of.
fn no_line_of(undrawn: &BTreeSet<String>, lines: &[ScriptLine]) -> Vec<String> {
    let of: BTreeSet<&str> = lines.iter().map(|line| line.named.as_str()).collect();
    undrawn
        .iter()
        .filter(|language| !of.contains(language.as_str()))
        .cloned()
        .collect()
}

/// The faces fontconfig hands a text in `language` that asked for
/// `family`, in the order it draws with them -- under `configuration`, as
/// [`listed_under`] reads it.
fn sorted(
    port: u16,
    root: &Path,
    configuration: &str,
    (family, language): (&str, &str),
) -> Vec<String> {
    as_root(
        port,
        root,
        &format!(
            "{configuration} fc-match --sort --format '%{{family[0]}}\\n' '{family}:lang={language}' \
             2>/dev/null"
        ),
    )
    .lines()
    .map(str::to_owned)
    .collect()
}

/// The family of the first face of `order` that has `character`: the face
/// it is drawn with.
fn first_drawing(order: &[String], faces: &[Listed], character: char) -> Option<String> {
    order
        .iter()
        .find(|family| {
            faces
                .iter()
                .any(|face| &face.family == *family && face.has(character))
        })
        .cloned()
}

/// Verifies: R9.7. Technique: scenario. Oracle: reference.
///
/// Each language tag the order names, by fontconfig's own sorting of the
/// image's faces.
///
/// `sans-serif`, which a web page asks for, begins with the interface's
/// face. For every tag of each region's languages, as GTK and Chromium hand
/// them, Han is drawn with the region's face -- U+9AA8, whose forms differ
/// between the regions -- and Latin with the interface's face; under
/// monospace, Latin with the monospace face and Han with the region's.
/// For every tag of Urdu, Pashto and Sindhi, every Arabic letter of their
/// texts ([`cldr_texts`]) is drawn with Noto Sans Arabic, so that no word
/// changes face.
/// A breaker first: without
/// the order the image writes, a Chinese text is drawn with the Japanese
/// face.
pub(crate) fn each_language_takes_its_faces_in_its_order(port: u16, root: &Path) {
    const HAN_CHARACTER: char = '\u{9aa8}';
    let faces = listed_under(port, root, "");
    let unordered = format!("{SCRATCH}/unordered");
    let without_order = as_root(
        port,
        root,
        &format!(
            "{} && \
             sed 's|<include ignore_missing=\"yes\">conf.d</include>|<include>{unordered}/conf.d</include>|' \
             /etc/fonts/fonts.conf > {unordered}/fonts.conf && \
             grep -c '<include>{unordered}/conf.d</include>' {unordered}/fonts.conf",
            linked_but_the_order(&format!("{unordered}/conf.d"))
        ),
    );
    assert_eq!(without_order.trim(), "1", "the breaker's configuration");
    let unordered = sorted(
        port,
        root,
        &format!("FONTCONFIG_FILE={unordered}/fonts.conf"),
        (INTERFACE, "zh-cn"),
    );
    assert_eq!(
        first_drawing(&unordered, &faces, HAN_CHARACTER).as_deref(),
        Some("Noto Sans CJK JP"),
        "the breaker, the image without its order: {unordered:?}"
    );
    // What a web page asks for: the interface's face first, so that
    // Chromium asks by the page's language for every other script.
    let pages = sorted(port, root, "", ("sans-serif", "en"));
    assert_eq!(
        pages.first().map(String::as_str),
        Some(INTERFACE),
        "sans-serif: {pages:?}"
    );
    for region in HAN {
        for language in region.languages {
            let order = sorted(port, root, "", (INTERFACE, language));
            println!("{READ} {INTERFACE}, {language}: {order:?}");
            assert_eq!(
                order.first().map(String::as_str),
                Some(INTERFACE),
                "{language}"
            );
            assert_eq!(
                first_drawing(&order, &faces, HAN_CHARACTER).as_deref(),
                Some(region.family),
                "{language}: {order:?}"
            );
            let monospace = sorted(port, root, "", ("monospace", language));
            assert_eq!(
                first_drawing(&monospace, &faces, 'a').as_deref(),
                Some(MONOSPACE),
                "{language}: {monospace:?}"
            );
            assert_eq!(
                first_drawing(&monospace, &faces, HAN_CHARACTER).as_deref(),
                Some(region.family),
                "{language}: {monospace:?}"
            );
        }
    }
    let texts = cldr_texts();
    for tag in ARABIC.languages {
        let language = tag.split('-').next().unwrap_or(tag);
        let letters: BTreeSet<char> = texts
            .get(language)
            .unwrap_or_else(|| panic!("no text in {language}"))
            .iter()
            .copied()
            .filter(|character| ('\u{600}'..='\u{6ff}').contains(character))
            .collect();
        let order = sorted(port, root, "", (INTERFACE, tag));
        let by: BTreeSet<Option<String>> = letters
            .iter()
            .map(|letter| first_drawing(&order, &faces, *letter))
            .collect();
        println!(
            "{READ} {tag}'s {} Arabic letters, drawn with {by:?}",
            letters.len()
        );
        assert_eq!(
            by,
            BTreeSet::from([Some(ARABIC.family.to_owned())]),
            "{tag}: {order:?}"
        );
    }
}

/// One line of the page every script is shown on: its language, as the
/// page tags it, and as [`language_of`] names it, whether it is written
/// right to left, whether the image drew it whole before its faces, and its
/// text.
struct ScriptLine {
    language: &'static str,
    named: String,
    rtl: bool,
    drawn_before: bool,
    text: String,
}

/// The height of a line of the page, in pixels: every line is one, so that
/// line `n` is drawn between `n` and `n + 1` times it, from the top.
const LINE: usize = 21;

/// Han whose forms differ between the regions: bone, straight, angle,
/// return and yellow.
const HAN_TEXT: &str = "\u{9aa8}\u{76f4}\u{89d2}\u{8fd4}\u{9ec4}";

/// The languages of the page after Han, as the page tags each and as its
/// row of [`SAMPLES`] is named, whether it is written right to left,
/// whether the image drew it whole before its faces, and the letter its
/// sentence holds, if one: each script the image could not draw, Arabic's
/// three that lost letters, each by a sentence with a letter `DejaVu` Sans
/// lacks, and Hebrew, which it drew. Shavian has no line: no catalogue
/// that ships holds it, and CLDR has no locale of it ([`SAMPLES`]' head).
const SCRIPTS: &[(&str, bool, bool, Option<char>)] = &[
    ("hi", false, false, None),
    ("mai", false, false, None),
    ("mr", false, false, None),
    ("ne", false, false, None),
    ("bn", false, false, None),
    ("bn-IN", false, false, None),
    ("as", false, false, None),
    ("pa", false, false, None),
    ("gu", false, false, None),
    ("or", false, false, None),
    ("ta", false, false, None),
    ("te", false, false, None),
    ("kn", false, false, None),
    ("ml", false, false, None),
    ("si", false, false, None),
    ("th", false, false, None),
    ("my", false, false, None),
    ("km", false, false, None),
    ("bo", false, false, None),
    ("dz", false, false, None),
    ("am", false, false, None),
    ("sat", false, false, None),
    ("ur", true, false, Some('\u{6d2}')),
    ("ps", true, false, Some('\u{6cd}')),
    ("sd", true, false, Some('\u{6fe}')),
    ("he", true, true, None),
];

/// The page's lines: Han in each region's forms, a line of each of
/// [`SCRIPTS`], Georgian's capital Mtavruli the image lacked, and emoji --
/// one that asks for colour by itself, one that does not, and the same one
/// asking for colour by its selector.
fn script_lines() -> Vec<ScriptLine> {
    let mut lines: Vec<ScriptLine> = ["ja", "zh-CN", "zh-TW", "zh-HK", "ko"]
        .into_iter()
        .map(|language| ScriptLine {
            language,
            named: language_of(language),
            rtl: false,
            drawn_before: false,
            text: HAN_TEXT.to_owned(),
        })
        .collect();
    for &(language, rtl, drawn_before, holding) in SCRIPTS {
        let sentence = sentence_of(language);
        assert!(
            holding.is_none_or(|letter| sentence.contains(letter)),
            "{language}: {sentence} holds no {holding:?}"
        );
        lines.push(ScriptLine {
            language,
            named: language_of(language),
            rtl,
            drawn_before,
            // A right-to-left line is its sentence alone: a tag in Latin
            // would stand at its right edge whatever the faces drew.
            text: if rtl {
                sentence
            } else {
                format!("{language}: {sentence}")
            },
        });
    }
    lines.push(ScriptLine {
        language: "ka",
        named: "ka".to_owned(),
        rtl: false,
        drawn_before: false,
        text: "ka: \u{1c91}\u{10dd}\u{10da}\u{10dd}".to_owned(),
    });
    lines.push(ScriptLine {
        language: "en",
        named: "en".to_owned(),
        rtl: false,
        drawn_before: false,
        text: "emoji: \u{1f600} \u{263a} \u{263a}\u{fe0f}".to_owned(),
    });
    lines
}

/// The page of [`script_lines`] as HTML, each its language and its direction:
/// first a black bar [`MARK`] pixels high across the page, by which a
/// picture of the screen finds where the page is, then each line [`LINE`]
/// pixels high.
fn page(lines: &[ScriptLine]) -> String {
    let body = lines.iter().fold(String::new(), |mut body, line| {
        let _ = write!(
            body,
            "<p lang=\"{}\" dir=\"{}\">{}</p>",
            line.language,
            if line.rtl { "rtl" } else { "ltr" },
            line.text
        );
        body
    });
    format!(
        "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><style>\
         html,body{{margin:0;padding:0;background:#fff;color:#000}}\
         p{{margin:0;padding:0 8px;height:{LINE}px;line-height:{LINE}px;font-size:15px;\
         font-family:sans-serif;white-space:nowrap;overflow:hidden}}\
         div{{height:{MARK}px;background:#000}}</style></head><body><div></div>\
         {body}</body></html>\n"
    )
}

/// The height of the black bar the page begins with, in pixels.
const MARK: usize = 4;

/// Where the page is in a picture of the screen: the left column, the top
/// row and the width of the black bar it begins with -- the first row with
/// a run of black at least a third of the screen wide that begins a band of
/// black [`MARK`] rows high at the run's left end. The top bar, black on
/// the desktop since 2026-12-30 and higher, is not the page's.
fn page_in(picture: &Picture) -> Option<(usize, usize, usize)> {
    let black = |x: usize, y: usize| y < picture.height && colour_at(picture, x, y) == [0, 0, 0];
    let band = |x: usize, y: usize| {
        (y == 0 || !black(x, y - 1))
            && (y..y + MARK).all(|row| black(x, row))
            && !black(x, y + MARK)
    };
    (0..picture.height).find_map(|y| {
        let mut longest = (0, 0);
        let mut run: Option<usize> = None;
        for x in 0..=picture.width {
            let black = x < picture.width && colour_at(picture, x, y) == [0, 0, 0];
            match (black, run) {
                (true, None) => run = Some(x),
                (false, Some(first)) => {
                    if x - first > longest.1 {
                        longest = (first, x - first);
                    }
                    run = None;
                }
                _ => {}
            }
        }
        (longest.1 * 3 >= picture.width && band(longest.0, y)).then_some((longest.0, y, longest.1))
    })
}

/// Line `n` of the page in `picture`, which begins at `at` ([`page_in`]).
fn page_line(picture: &Picture, (left, top, width): (usize, usize, usize), n: usize) -> Picture {
    let first = top + MARK + n * LINE;
    picture.part(Region {
        left,
        top: first,
        right: left + width - 1,
        bottom: first + LINE - 1,
    })
}

/// The pixel of `picture` at column `x` and row `y`.
fn colour_at(picture: &Picture, x: usize, y: usize) -> [u8; 3] {
    picture.pixels[y * picture.width + x]
}

/// Where the pointer is put once Chromium's page has the keyboard: near the
/// screen's lower right corner, below the page's lines.
const BELOW_THE_PAGE: (u32, u32) = (SCREEN.0 - 40, SCREEN.1 - 40);

/// Where the pointer is put once the Text Editor has the keyboard: on the
/// top bar, away from its clock and its buttons, above the text.
const ON_THE_TOP_BAR: (u32, u32) = (SCREEN.0 * 3 / 4, 8);

/// The person's click at `at`, then the pointer put `away`, the same in
/// every picture held against another: a window a program opened has the
/// keyboard from her act alone (R22.88).
fn clicked_then_away(machine: &atomos_testkit::qemu::Machine, at: (u32, u32), away: (u32, u32)) {
    let mut monitor = machine
        .monitor()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    atomos_testkit::screen::click(
        &mut monitor,
        at,
        SCREEN,
        atomos_testkit::screen::Button::Left,
        1,
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    atomos_testkit::screen::point(&mut monitor, away, SCREEN)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
}

/// How far below a window's first changed row its header bar is clicked:
/// past the shadow its edge casts, within the bar.
const INTO_THE_HEADER: usize = 30;

/// Where a person clicks the header bar of the window `shown` opened over
/// `before` to give it the keyboard: in the screen's middle column -- where
/// a window opened in the middle lies -- the first row below the top bar
/// (the first of `before`'s commonest colour there) at which the two
/// differ, [`INTO_THE_HEADER`] lower.
fn header_bar_of(before: &Picture, shown: &Picture) -> (u32, u32) {
    let middle = before.width / 2;
    let (desktop, _) = before.commonest();
    let height = before.height.min(shown.height);
    let below_the_bar = (0..height)
        .find(|&y| colour_at(before, middle, y) == desktop)
        .unwrap_or_else(|| panic!("no desktop in the screen's middle column"));
    let edge = (below_the_bar..height)
        .find(|&y| colour_at(shown, middle, y) != colour_at(before, middle, y))
        .unwrap_or_else(|| panic!("no window in the screen's middle column"));
    let at = |value: usize| u32::try_from(value).unwrap_or_else(|_| panic!("{value} pixels"));
    (at(middle), at((edge + INTO_THE_HEADER).min(height - 1)))
}

/// Verifies: R9.7. Technique: scenario. Oracle: observation.
///
/// A page of every script in Chromium in her session, drawn with the
/// image's faces and without them, the pictures held line by line against
/// each other: web pages show such text too (the owner, 2026-12-26 17:02).
///
/// The page is drawn twice, full screen: first with fontconfig told to
/// reject every face of the set -- the image as it was, each line of the
/// scripts a row of boxes -- then as the image is. Every line differs
/// between the two; the Han of every region differs from the Japanese,
/// and the Simplified from every other, each its region's forms; each
/// right-to-left sentence is laid from the right; and of the emoji line, the face
/// that asks for colour by itself and the one asked for colour by its
/// selector are drawn in colour. Both pictures are kept for the reader.
///
/// The page holds a line of every language of `undrawn`, those the image
/// left a character of undrawn before its faces
/// ([`every_text_is_drawn_without_a_missing_glyph`]).
pub(crate) fn a_page_of_every_script_is_drawn_by_chromium(
    machine: &atomos_testkit::qemu::Machine,
    port: u16,
    (key, root): (&Path, &Path),
    undrawn: &BTreeSet<String>,
) -> (PathBuf, PathBuf) {
    let lines = script_lines();
    let lacking = no_line_of(undrawn, &lines);
    assert!(
        lacking.is_empty(),
        "the page has no line of {lacking:?}, which the image left undrawn before its faces"
    );
    let written = page(&lines);
    let _ = every_app_stopped(machine, port, key);
    as_ada(
        port,
        key,
        &format!("cat > \"$HOME/faces.html\" <<'PAGE'\n{written}PAGE\n"),
        "the page could not be written",
    );
    let without = rejecting(port, root, "without-faces", &the_faces());
    let mut pictures = Vec::new();
    for (what, configuration) in [("faces-before", without.as_str()), ("faces-after", "")] {
        pictures.push(drawn_by_chromium(
            machine,
            (port, key),
            (what, configuration),
            "faces.html",
        ));
    }
    let [(before, before_kept), (after, after_kept)] =
        <[_; 2]>::try_from(pictures).unwrap_or_else(|_| panic!("two pictures"));
    let found = |picture: &Picture, kept: &Path| {
        page_in(picture)
            .unwrap_or_else(|| panic!("the page is not on the screen: look at {}", kept.display()))
    };
    let (was_at, is_at) = (found(&before, &before_kept), found(&after, &after_kept));
    println!("{READ} the page without the faces at {was_at:?}, with them at {is_at:?}");
    for (n, line) in lines
        .iter()
        .enumerate()
        .filter(|(_, line)| !line.drawn_before)
    {
        let (was, is) = (page_line(&before, was_at, n), page_line(&after, is_at, n));
        assert!(
            was.differing(&is, 0).is_some_and(|differing| differing > 0),
            "line {n}, {}, is drawn the same with the faces and without: look at {} and {}",
            line.language,
            before_kept.display(),
            after_kept.display()
        );
    }
    // Han: the regions' lines, the same characters, differ from each
    // other, each its region's forms -- every region's from the Japanese,
    // and the Simplified from every other.
    let han = |n: usize| page_line(&after, is_at, n);
    for (one, other) in [(0, 1), (0, 2), (0, 3), (0, 4), (1, 2), (1, 3), (1, 4)] {
        assert!(
            han(one)
                .differing(&han(other), 0)
                .is_some_and(|differing| differing > 0),
            "{} and {} draw Han alike: look at {}",
            lines[one].language,
            lines[other].language,
            after_kept.display()
        );
    }
    // Right to left: the sentence's ink ends at the screen's right, its
    // padding's width from the edge, and begins well inside the line: it
    // is laid from the right, and not as wide as the line.
    for (n, line) in lines.iter().enumerate().filter(|(_, line)| line.rtl) {
        let drawn = page_line(&after, is_at, n);
        let (leftmost, rightmost) = (leftmost_ink(&drawn), rightmost_ink(&drawn));
        let width = drawn.width;
        assert!(
            rightmost.is_some_and(|x| x + 32 >= width) && leftmost.is_some_and(|x| x > 32),
            "{} is not drawn from the right: its ink spans {leftmost:?} to {rightmost:?} of \
             {width}; look at {}",
            line.language,
            after_kept.display()
        );
    }
    // Emoji: colour where the text asks for it.
    let emoji = page_line(&after, is_at, lines.len() - 1);
    let coloured = coloured_columns(&emoji);
    println!("{READ} the emoji line's coloured columns: {coloured:?}");
    assert_eq!(
        coloured.len(),
        2,
        "two emoji in colour -- U+1F600, and U+263A with its selector -- and U+263A alone \
         in black: {coloured:?}; look at {}",
        after_kept.display()
    );
    (before_kept, after_kept)
}

/// The page `$HOME/<file>` drawn by Chromium in her session, with
/// fontconfig's `configuration` where one is named: Chromium started for
/// Ada, the page clicked over the top bar, the screen once the page is
/// shown, by its bar, and then still -- every face loaded --, kept as
/// `what`, and Chromium stopped again.
fn drawn_by_chromium(
    machine: &atomos_testkit::qemu::Machine,
    (port, key): (u16, &Path),
    (what, configuration): (&str, &str),
    file: &str,
) -> (Picture, PathBuf) {
    let unit = atomos_app_id::app_unit("org.chromium.Chromium");
    let empty = settled(machine, &format!("{what}, Chromium not yet started"));
    as_ada(
        port,
        key,
        &format!(
            "rm -rf \"$HOME/chromium-faces\" && systemd-run --user --quiet --unit='{unit}' \
             --slice=app.slice {} /usr/lib/chromium/chromium --no-first-run \
             --user-data-dir=/home/ada/chromium-faces --kiosk file:///home/ada/{file}",
            if configuration.is_empty() {
                String::new()
            } else {
                format!("--setenv={configuration}")
            }
        ),
        "Chromium could not be started",
    );
    // The window shown and still; a program's window is shown without
    // the keyboard, and full screen beneath the top bar, until the
    // person's act (R22.88): she clicks the page, and the page is over
    // the top bar. Then the page shown, by its bar, and still: every
    // face loaded.
    let _ = first_screen_that(machine, what, |picture| picture != &empty);
    let _ = settled(machine, &format!("{what}, the window shown"));
    clicked_then_away(machine, (SCREEN.0 / 2, SCREEN.1 / 2), BELOW_THE_PAGE);
    let _ = first_screen_that(machine, what, |picture| page_in(picture).is_some());
    let picture = settled(machine, what);
    let kept = kept_picture(what, &picture);
    println!("{READ} the page {what}, kept at {}", kept.display());
    as_ada(
        port,
        key,
        &format!(
            "systemctl --user stop '{unit}' 'app-org.chromium.Chromium-*.scope'; \
             rm -rf \"$HOME/chromium-faces\""
        ),
        "Chromium could not be stopped",
    );
    let _ = settled(machine, "Chromium gone");
    (picture, kept)
}

/// One emoji of each version of Unicode from 6.0 to 17.0 -- 15.1 added
/// sequences alone -- and a sequence of each kind: a skin tone, a flag, and
/// last a woman and a rocket joined by ZWJ, the woman astronaut, one glyph
/// in colour where the face joins them. Each is in noto-emoji's vector
/// face of Unicode 18.0 (its character map, read 2026-12-31). Its family
/// of three people joined by ZWJ is drawn in grey by design (seen
/// 2026-12-31), and so is no sequence a test of colour can hold.
const EMOJI_OF_EACH_VERSION: [&str; 16] = [
    "\u{1f604}",
    "\u{1f600}",
    "\u{1f596}",
    "\u{1f917}",
    "\u{1f923}",
    "\u{1f92a}",
    "\u{1f970}",
    "\u{1f971}",
    "\u{1f972}",
    "\u{1fae0}",
    "\u{1fae8}",
    "\u{1fae9}",
    "\u{1faea}",
    "\u{1f44d}\u{1f3fd}",
    "\u{1f1e9}\u{1f1ea}",
    "\u{1f469}\u{200d}\u{1f680}",
];

/// The 19 emoji Unicode 18.0 added: U+1FAEB cracking face; U+1FAF9 and
/// U+1FAFA, the left- and rightwards thumb signs, each alone and with its
/// five skin tones; U+1FACC monarch butterfly, U+1FADD pickle, U+1F6D9
/// lighthouse, U+1FA8B meteor, U+1FA8C eraser and U+1FA8D net with handle.
const UNICODE_18: [&str; 19] = [
    "\u{1faeb}",
    "\u{1faf9}",
    "\u{1faf9}\u{1f3fb}",
    "\u{1faf9}\u{1f3fc}",
    "\u{1faf9}\u{1f3fd}",
    "\u{1faf9}\u{1f3fe}",
    "\u{1faf9}\u{1f3ff}",
    "\u{1fafa}",
    "\u{1fafa}\u{1f3fb}",
    "\u{1fafa}\u{1f3fc}",
    "\u{1fafa}\u{1f3fd}",
    "\u{1fafa}\u{1f3fe}",
    "\u{1fafa}\u{1f3ff}",
    "\u{1facc}",
    "\u{1fadd}",
    "\u{1f6d9}",
    "\u{1fa8b}",
    "\u{1fa8c}",
    "\u{1fa8d}",
];

/// Every emoji of the test, in its order: [`EMOJI_OF_EACH_VERSION`], then
/// [`UNICODE_18`].
fn every_emoji() -> Vec<&'static str> {
    EMOJI_OF_EACH_VERSION
        .iter()
        .chain(UNICODE_18.iter())
        .copied()
        .collect()
}

/// Debian's bitmap build of Noto Color Emoji, 2.051, where its package
/// `fonts-noto-color-emoji` lays it: the image's emoji until 2026-12-31,
/// the breaker's face on the machine of
/// [`a_desktop_machine_with_the_bitmap_emoji`].
const BITMAP: &str = "/usr/share/fonts/truetype/noto/NotoColorEmoji.ttf";

/// A desktop machine built in `at` whose image installs Debian's bitmap
/// build of the emoji, [`BITMAP`], beside the library's vector face: the
/// emoji test's machine, each of whose drawings chooses one of the two by
/// fontconfig's configuration ([`rejecting`]) -- the image as it ships,
/// its bitmap face rejected, and the breaker, its vector face rejected.
pub(crate) fn a_desktop_machine_with_the_bitmap_emoji(at: &Path) -> PoweredOn<DesktopMachine> {
    std::fs::create_dir_all(at).expect("a directory for the machine");
    let key = super::desktop::a_desktop_built_with(at, &["socat", "fonts-noto-color-emoji"]);
    a_desktop_started(at, at, &key, super::desktop::PROCESSORS)
}

/// The width of each emoji's cell at 16 pixels a character, in pixels:
/// room for the widest, a gap of white between two.
const CELL: usize = 30;

/// The height of a row of emoji at 16 pixels, in pixels.
const SMALL: usize = 32;

/// The width and the height of each emoji's cell at 256 pixels, in pixels:
/// room for the widest, a gap of white between two.
const LARGE: usize = 300;

/// The emoji a row and a page of emoji at 256 pixels hold: two rows of
/// four fill the screen below the shell's bar.
const LARGE_ROW: usize = 4;

/// The emoji a page at 256 pixels holds.
const LARGE_PAGE: usize = 8;

/// The white a page of emoji begins with, in pixels: room for the shell's
/// bar, which is drawn over a window shown full screen.
const BELOW: usize = 48;

/// Where a page of emoji is in a picture of the screen: as [`page_in`]
/// finds it below the shell's bar -- black too -- which the first row that
/// is nine tenths white ends.
fn emoji_page_in(picture: &Picture) -> Option<(usize, usize, usize)> {
    let white = |y: usize| {
        (0..picture.width)
            .filter(|&x| colour_at(picture, x, y) == [255, 255, 255])
            .count()
            * 10
            >= picture.width * 9
    };
    let first = (0..picture.height).find(|&y| white(y))?;
    let (left, top, width) = page_in(&picture.part(Region {
        left: 0,
        top: first,
        right: picture.width - 1,
        bottom: picture.height - 1,
    }))?;
    Some((left, first + top, width))
}

/// A page of emoji as HTML: white for the shell's bar, the black bar
/// [`emoji_page_in`] finds it by, then `rows` at `size` pixels, each row
/// `height` pixels high and each emoji in a cell of its own `cell` pixels
/// wide.
fn emoji_page(rows: &[&[&str]], (size, cell, height): (usize, usize, usize)) -> String {
    let lines = rows.iter().fold(String::new(), |mut lines, row| {
        lines.push_str("<p>");
        for each in *row {
            let _ = write!(lines, "<span>{each}</span>");
        }
        lines.push_str("</p>");
        lines
    });
    format!(
        "<!DOCTYPE html><html><head><meta charset=\"utf-8\"><style>\
         html,body{{margin:0;padding:0;background:#fff;color:#000}}\
         body{{padding-top:{BELOW}px}}\
         p{{margin:0;padding:0 8px;white-space:nowrap;overflow:hidden;font-family:sans-serif;\
         height:{height}px;line-height:{height}px;font-size:{size}px}}\
         span{{display:inline-block;width:{cell}px}}\
         div{{height:{MARK}px;background:#000}}</style></head><body><div></div>{lines}\
         </body></html>\n"
    )
}

/// Row `n`, `height` pixels high, of a page of emoji in `picture`, which
/// begins at `at`.
fn emoji_row(
    picture: &Picture,
    (left, top, width): (usize, usize, usize),
    (n, height): (usize, usize),
) -> Picture {
    let first = top + MARK + n * height;
    picture.part(Region {
        left,
        top: first,
        right: left + width - 1,
        bottom: first + height - 1,
    })
}

/// Cell `n`, `width` pixels wide, of `row`, after the line's padding of 8.
fn emoji_cell(row: &Picture, (n, width): (usize, usize)) -> Picture {
    let left = 8 + n * width;
    row.part(Region {
        left,
        top: 0,
        right: (left + width).min(row.width) - 1,
        bottom: row.height - 1,
    })
}

/// Whether `cell` is in colour: at least 8 of its pixels are ([`hued`]).
fn in_colour(cell: &Picture) -> bool {
    (0..cell.width)
        .flat_map(|x| (0..cell.height).map(move |y| (x, y)))
        .filter(|&(x, y)| hued(cell, x, y))
        .count()
        >= 8
}

/// How sharp the edges of what `picture` shows are: of every row, the
/// pixels from the first that is not the background -- the colour of the
/// row's first pixel: a window's border above the glyph has its own -- to
/// the first of the run of colour it begins, two neighbours alike within 8
/// a channel; the median over the rows that show anything, in pixels.
/// Held to [`OUTLINES_EDGE`] ([`as_sharp_as_the_outlines`]).
fn edge_width(picture: &Picture) -> Option<usize> {
    let alike =
        |one: [u8; 3], other: [u8; 3]| one.iter().zip(other).all(|(a, b)| a.abs_diff(b) <= 8);
    let mut widths: Vec<usize> = (0..picture.height)
        .filter_map(|y| {
            let background = colour_at(picture, 0, y);
            let first = (0..picture.width).find(|&x| colour_at(picture, x, y) != background)?;
            (first..picture.width.saturating_sub(1))
                .find(|&x| alike(colour_at(picture, x, y), colour_at(picture, x + 1, y)))
                .map(|still| still - first)
        })
        .collect();
    widths.sort_unstable();
    widths.get(widths.len() / 2).copied()
}

/// The widest edge ([`edge_width`]) of the reference painting of the
/// face's outlines at 256 pixels: every emoji of the test's line -- all
/// 35, each sequence the one glyph the face's GSUB ligatures make of it --
/// painted outside the programs under test, by FreeType 2.13.3 alone from
/// noto-emoji's `Noto-COLRv1.ttf` (the blob the image lays): every glyph
/// its `COLRv1` paint graph places, under the graph's transforms, rendered
/// antialiased and unhinted at 256 pixels to the em, black on white,
/// cropped as [`around_the_colour`] crops, and measured by
/// [`edge_width`]. 1 for 31 of them, 2 for U+1FADD, U+1FA8B, U+1FA8C and
/// U+1FA8D (atomos-build5, 2026-12-31; the method in
/// docs/desktop/faces.md, the painting's script and every emoji's figures
/// in the block emojivector's report, "The reference painting of the
/// outlines").
const OUTLINES_EDGE: usize = 2;

/// How much wider than [`OUTLINES_EDGE`] a program may draw an emoji's
/// edge at 256 pixels: none -- an edge no wider than the outlines' own
/// painting has at its widest.
const EDGE_TOLERANCE: usize = 0;

/// Whether an emoji's edges at 256 pixels, as [`edge_width`] measures
/// them, are as sharp as the reference painting of the face's outlines:
/// at most [`OUTLINES_EDGE`] with [`EDGE_TOLERANCE`]. None -- nothing
/// drawn -- is not.
fn as_sharp_as_the_outlines(edge: Option<usize>) -> bool {
    edge.is_some_and(|edge| edge <= OUTLINES_EDGE + EDGE_TOLERANCE)
}

/// Whether the pixel of `picture` at `x`, `y` is in colour: its channels
/// more than 24 apart -- grey antialiasing has none, and the darkest skin
/// tone's thumb, U+1FAF9 U+1F3FF, is 45 apart at most (measured
/// 2026-12-31).
fn hued(picture: &Picture, x: usize, y: usize) -> bool {
    let [red, green, blue] = colour_at(picture, x, y);
    red.max(green).max(blue) - red.min(green).min(blue) > 24
}

/// How many emoji `picture` shows in colour: of each band of rows with a
/// pixel in colour -- a line of text, its rows at most [`WITHIN_A_LINE`]
/// apart --, the runs of columns in colour, two runs at most 4 pixels
/// apart one emoji. An emoji of the vector face has gaps of 2 pixels
/// within it at most at 16 pixels, and a space parts two by 11 at least
/// (the Text Editor, 2026-12-31); grey and white have no colour.
fn emoji_in_colour(picture: &Picture) -> usize {
    let rows: Vec<usize> = (0..picture.height)
        .filter(|&y| (0..picture.width).any(|x| hued(picture, x, y)))
        .collect();
    let mut bands: Vec<(usize, usize)> = Vec::new();
    for y in rows {
        match bands.last_mut() {
            Some((_, last)) if y - *last <= WITHIN_A_LINE => *last = y,
            _ => bands.push((y, y)),
        }
    }
    bands
        .into_iter()
        .map(|(top, bottom)| {
            let mut runs = 0;
            let mut last: Option<usize> = None;
            for x in (0..picture.width).filter(|&x| (top..=bottom).any(|y| hued(picture, x, y))) {
                if last.is_none_or(|before| x - before > 4) {
                    runs += 1;
                }
                last = Some(x);
            }
            runs
        })
        .sum()
}

/// What of `picture` is in colour, with a margin of 6 pixels around it: the
/// one emoji a document of the Text Editor shows.
fn around_the_colour(picture: &Picture) -> Option<Picture> {
    let hued_at: Vec<(usize, usize)> = (0..picture.height)
        .flat_map(|y| (0..picture.width).map(move |x| (x, y)))
        .filter(|&(x, y)| hued(picture, x, y))
        .collect();
    let left = hued_at.iter().map(|&(x, _)| x).min()?;
    let right = hued_at.iter().map(|&(x, _)| x).max()?;
    let top = hued_at.iter().map(|&(_, y)| y).min()?;
    let bottom = hued_at.iter().map(|&(_, y)| y).max()?;
    Some(picture.part(Region {
        left: left.saturating_sub(6),
        top: top.saturating_sub(6),
        right: (right + 6).min(picture.width - 1),
        bottom: (bottom + 6).min(picture.height - 1),
    }))
}

/// The page `$HOME/<file>` drawn by Chromium under fontconfig's
/// `configuration`, kept as `what`, and where the page is in it.
fn emoji_drawn(
    machine: &atomos_testkit::qemu::Machine,
    (port, key): (u16, &Path),
    (what, configuration): (&str, &str),
    file: &str,
) -> (Picture, PathBuf, (usize, usize, usize)) {
    let (picture, kept) = drawn_by_chromium(machine, (port, key), (what, configuration), file);
    let at = emoji_page_in(&picture)
        .unwrap_or_else(|| panic!("the page is not on the screen: look at {}", kept.display()));
    (picture, kept, at)
}

/// The emoji at 16 pixels in Chromium: with the vector face every cell of
/// both rows in colour, and the ZWJ sequence, the first row's last, one
/// glyph within its cell; with the bitmap face, the breaker, an emoji of
/// Unicode 18.0 not in colour. Both pictures kept.
fn emoji_at_16_pixels_in_chromium(
    machine: &atomos_testkit::qemu::Machine,
    (port, key): (u16, &Path),
    (vector, bitmap): (&str, &str),
) -> [PathBuf; 2] {
    let page = emoji_page(
        &[&EMOJI_OF_EACH_VERSION[..], &UNICODE_18[..]],
        (16, CELL, SMALL),
    );
    as_ada(
        port,
        key,
        &format!("cat > \"$HOME/emoji.html\" <<'PAGE'\n{page}PAGE\n"),
        "the page of emoji could not be written",
    );
    let coloured = |picture: &Picture, at, (row, count): (usize, usize)| -> Vec<bool> {
        let row = emoji_row(picture, at, (row, SMALL));
        (0..count)
            .map(|cell| in_colour(&emoji_cell(&row, (cell, CELL))))
            .collect()
    };
    let (broken, broken_kept, broken_at) =
        emoji_drawn(machine, (port, key), ("emoji-bitmap", bitmap), "emoji.html");
    let without = coloured(&broken, broken_at, (1, UNICODE_18.len()));
    println!("{READ} Unicode 18.0's emoji in colour with the bitmap face: {without:?}");
    assert!(
        !without.iter().all(|coloured| *coloured),
        "with Debian's bitmap face every emoji of Unicode 18.0 is drawn in colour all the same: \
         look at {}",
        broken_kept.display()
    );
    let (drawn, kept, at) =
        emoji_drawn(machine, (port, key), ("emoji-vector", vector), "emoji.html");
    for (row, emoji) in [&EMOJI_OF_EACH_VERSION[..], &UNICODE_18[..]]
        .into_iter()
        .enumerate()
    {
        let colours = coloured(&drawn, at, (row, emoji.len()));
        println!("{READ} row {row}'s emoji in colour: {colours:?}");
        let uncoloured: Vec<&str> = emoji
            .iter()
            .zip(&colours)
            .filter(|(_, coloured)| !**coloured)
            .map(|(each, _)| *each)
            .collect();
        assert!(
            uncoloured.is_empty(),
            "{uncoloured:?} not drawn in colour at 16 pixels: look at {}",
            kept.display()
        );
    }
    let ends = rightmost_ink(&emoji_row(&drawn, at, (0, SMALL)));
    let cells_end = 8 + EMOJI_OF_EACH_VERSION.len() * CELL;
    println!("{READ} row 0's ink ends at {ends:?}, its cells at {cells_end}");
    assert!(
        ends.is_some_and(|x| x < cells_end),
        "the woman astronaut, joined by ZWJ, is drawn past its cell, as two glyphs: look at {}",
        kept.display()
    );
    [broken_kept, kept]
}

/// The cells of the page of emoji at 256 pixels in `picture`, which begins
/// at `at`, `count` of them: each whether it is in colour, and its edges'
/// width ([`edge_width`]).
fn large_cells(
    picture: &Picture,
    at: (usize, usize, usize),
    count: usize,
) -> Vec<(bool, Option<usize>)> {
    (0..count)
        .map(|n| {
            let row = emoji_row(picture, at, (n / LARGE_ROW, LARGE));
            let cell = emoji_cell(&row, (n % LARGE_ROW, LARGE));
            (in_colour(&cell), edge_width(&cell))
        })
        .collect()
}

/// Every emoji at 256 pixels in Chromium, [`LARGE_PAGE`] a page: with the
/// vector face each in colour, its edges as sharp as the outlines'
/// painting ([`as_sharp_as_the_outlines`]); with the
/// bitmap face, the breaker, the first page -- emoji of Unicode 6.0 to
/// 13.0, which the bitmap face has -- not so: smoothed wider. Every
/// picture kept.
fn emoji_at_256_pixels_in_chromium(
    machine: &atomos_testkit::qemu::Machine,
    (port, key): (u16, &Path),
    (vector, bitmap): (&str, &str),
) -> Vec<PathBuf> {
    let every = every_emoji();
    let mut kept_all = Vec::new();
    for (page, emoji) in every.chunks(LARGE_PAGE).enumerate() {
        let rows: Vec<&[&str]> = emoji.chunks(LARGE_ROW).collect();
        let written = emoji_page(&rows, (256, LARGE, LARGE));
        as_ada(
            port,
            key,
            &format!("cat > \"$HOME/large-{page}.html\" <<'PAGE'\n{written}PAGE\n"),
            "a page of large emoji could not be written",
        );
        let file = format!("large-{page}.html");
        if page == 0 {
            let (broken, broken_kept, at) =
                emoji_drawn(machine, (port, key), ("emoji-256-bitmap-0", bitmap), &file);
            let cells = large_cells(&broken, at, emoji.len());
            println!("{READ} the first page at 256 pixels with the bitmap face: {cells:?}");
            assert!(
                !cells
                    .iter()
                    .all(|(coloured, edge)| *coloured && as_sharp_as_the_outlines(*edge)),
                "Debian's bitmap face at 256 pixels passes for one drawn from its outlines: \
                 look at {}",
                broken_kept.display()
            );
            kept_all.push(broken_kept);
        }
        let (drawn, kept, at) = emoji_drawn(
            machine,
            (port, key),
            (&format!("emoji-256-vector-{page}"), vector),
            &file,
        );
        let cells = large_cells(&drawn, at, emoji.len());
        println!("{READ} page {page} at 256 pixels: {cells:?}");
        let failing: Vec<&str> = emoji
            .iter()
            .zip(&cells)
            .filter(|(_, (coloured, edge))| !*coloured || !as_sharp_as_the_outlines(*edge))
            .map(|(each, _)| *each)
            .collect();
        assert!(
            failing.is_empty(),
            "{failing:?} at 256 pixels not in colour, or their edges wider than 2 pixels: \
             look at {}",
            kept.display()
        );
        kept_all.push(kept);
    }
    kept_all
}

/// The emoji of [`EMOJI_OF_EACH_VERSION`] and of [`UNICODE_18`], a line
/// each parted by spaces, shown by the Text Editor -- GTK's Pango and
/// cairo -- at the session's size: with the vector face every emoji is
/// drawn in colour, one each -- the ZWJ sequence one glyph --
/// ([`emoji_in_colour`]); with the bitmap face, the breaker, not every
/// one. Both pictures kept.
fn emoji_in_the_text_editor(
    machine: &atomos_testkit::qemu::Machine,
    (port, key): (u16, &Path),
    (vector, bitmap): (&str, &str),
) -> [PathBuf; 2] {
    let text = format!(
        "\n{}\n\n{}\n",
        EMOJI_OF_EACH_VERSION.join(" "),
        UNICODE_18.join(" ")
    );
    let (broken, broken_kept) = in_the_text_editor(
        machine,
        port,
        key,
        "emoji-editor-bitmap",
        (&[bitmap], &text),
    );
    let (drawn, kept) = in_the_text_editor(
        machine,
        port,
        key,
        "emoji-editor-vector",
        (&[vector], &text),
    );
    let (is, was) = (emoji_in_colour(&drawn), emoji_in_colour(&broken));
    let all = every_emoji().len();
    println!("{READ} the Text Editor's emoji in colour: {is} of {all}, {was} with the bitmap face");
    assert!(
        is == all && was < all,
        "the Text Editor draws {is} of {all} emoji in colour, and {was} with the bitmap face: \
         look at {} and {}",
        broken_kept.display(),
        kept.display()
    );
    [broken_kept, kept]
}

/// The Text Editor's font, a monospace face at 256 pixels: its custom
/// font, which a Pango description of an absolute size gives in pixels.
const LARGE_FONT: &str = "Monospace 256px";

/// Every emoji at 256 pixels in the Text Editor, each a document of its
/// own after a space -- the cursor apart from it -- in her settings' font
/// [`LARGE_FONT`]: each one glyph in colour, its edges as sharp as the
/// outlines' painting ([`large_in_the_text_editor`]); the first with the bitmap face, the
/// breaker, not so. Her font set back after. Every picture kept.
fn emoji_at_256_pixels_in_the_text_editor(
    machine: &atomos_testkit::qemu::Machine,
    (port, key): (u16, &Path),
    (vector, bitmap): (&str, &str),
) -> Vec<PathBuf> {
    let font = "/de/ts13/atomos/TextEditor";
    her_setting(
        port,
        key,
        &format!("{font}/custom-font"),
        Setting::String(LARGE_FONT),
    );
    her_setting(
        port,
        key,
        &format!("{font}/use-system-font"),
        Setting::Boolean(false),
    );
    let every = every_emoji();
    let (broken, broken_kept) = large_in_the_text_editor(
        machine,
        (port, key),
        ("emoji-editor-256-bitmap", bitmap),
        every[0],
    );
    assert!(
        !broken,
        "Debian's bitmap face at 256 pixels in the Text Editor passes for one drawn from its \
         outlines: look at {}",
        broken_kept.display()
    );
    let mut kept_all = vec![broken_kept];
    let mut failing = Vec::new();
    for (n, each) in every.into_iter().enumerate() {
        let (sharp, kept) = large_in_the_text_editor(
            machine,
            (port, key),
            (&format!("emoji-editor-256-{n}"), vector),
            each,
        );
        if !sharp {
            failing.push((each, kept.clone()));
        }
        kept_all.push(kept);
    }
    her_setting(
        port,
        key,
        &format!("{font}/use-system-font"),
        Setting::Boolean(true),
    );
    assert!(
        failing.is_empty(),
        "at 256 pixels in the Text Editor not one glyph in colour with edges as sharp as the \
         outlines' painting: {failing:?}"
    );
    kept_all
}

/// `each` shown by the Text Editor in a document of its own, drawn with
/// `face`'s fontconfig file and kept as `name`: whether it is one glyph in
/// colour -- two glyphs, the ZWJ sequence's apart, would be wider than 420
/// pixels -- with edges as sharp as the outlines' painting
/// ([`as_sharp_as_the_outlines`]), and the picture kept.
fn large_in_the_text_editor(
    machine: &atomos_testkit::qemu::Machine,
    (port, key): (u16, &Path),
    (name, face): (&str, &str),
    each: &str,
) -> (bool, PathBuf) {
    let (drawn, kept) =
        in_the_text_editor(machine, port, key, name, (&[face], &format!(" {each}\n")));
    let (width, edge) =
        around_the_colour(&drawn).map_or((0, None), |around| (around.width, edge_width(&around)));
    println!(
        "{READ} {each} at 256 pixels in the Text Editor ({name}): {width} pixels wide in \
         colour with its margin, its edges {edge:?}"
    );
    (
        (150..=420).contains(&width) && as_sharp_as_the_outlines(edge),
        kept,
    )
}

/// Verifies: R9.7, REQ-BUILD-796. Technique: partition. Oracle: observation.
///
/// The colour emoji of the desktop's image, noto-emoji's vector face of
/// Unicode 18.0 (D-20261226-1702, D-20261230-2239), drawn in her session by
/// each of the image's two ways of drawing text -- Chromium's Skia, and
/// GTK's Pango and cairo in the Text Editor --: an emoji of each version
/// of Unicode from 6.0 to 17.0, a skin tone, a flag and a ZWJ sequence, and
/// the 19 emoji Unicode 18.0 added, at 16 pixels each in colour and at 256
/// pixels each in colour with sharp edges. On the machine of
/// [`a_desktop_machine_with_the_bitmap_emoji`]: every drawing of the image
/// rejects the bitmap face, and the breaker, Debian's bitmap face in the
/// vector face's place, fails it -- at 16 pixels an emoji of Unicode 18.0
/// not in colour, at 256 pixels edges smoothed wider. Every
/// picture is kept for the reader, and named in what it says.
pub(crate) fn the_emoji_of_every_unicode_version_are_drawn_in_colour(
    machine: &atomos_testkit::qemu::Machine,
    port: u16,
    (key, root): (&Path, &Path),
) -> Vec<PathBuf> {
    let _ = every_app_stopped(machine, port, key);
    let vector = rejecting(port, root, "vector-alone", &[BITMAP.to_owned()]);
    let bitmap = rejecting(port, root, "bitmap-alone", &[EMOJI.path()]);
    let faces = (vector.as_str(), bitmap.as_str());
    let mut kept = Vec::new();
    kept.extend(emoji_at_16_pixels_in_chromium(machine, (port, key), faces));
    kept.extend(emoji_at_256_pixels_in_chromium(machine, (port, key), faces));
    kept.extend(emoji_in_the_text_editor(machine, (port, key), faces));
    kept.extend(emoji_at_256_pixels_in_the_text_editor(
        machine,
        (port, key),
        faces,
    ));
    kept
}

/// Whether column `x` of `picture` has a pixel that is not white.
fn inked(picture: &Picture, x: usize) -> bool {
    (0..picture.height).any(|y| colour_at(picture, x, y) != [255, 255, 255])
}

/// The first column of `picture` with a pixel that is not white.
fn leftmost_ink(picture: &Picture) -> Option<usize> {
    (0..picture.width).find(|&x| inked(picture, x))
}

/// The last column of `picture` with a pixel that is not white.
fn rightmost_ink(picture: &Picture) -> Option<usize> {
    (0..picture.width).rev().find(|&x| inked(picture, x))
}

/// The runs of columns of `picture` that hold a coloured pixel -- one
/// whose channels differ by more than a grey's antialiasing -- each its
/// first and last column.
fn coloured_columns(picture: &Picture) -> Vec<(usize, usize)> {
    let coloured = |x: usize| {
        (0..picture.height).any(|y| {
            let [red, green, blue] = colour_at(picture, x, y);
            red.max(green).max(blue) - red.min(green).min(blue) > 48
        })
    };
    let mut runs: Vec<(usize, usize)> = Vec::new();
    for x in 0..picture.width {
        if coloured(x) {
            match runs.last_mut() {
                Some((_, last)) if *last + 1 == x => *last = x,
                _ => runs.push((x, x)),
            }
        }
    }
    runs
}

/// The Text Editor's application ID, the name it is asked by on the
/// session's bus and its unit's.
const EDITOR_ID: &str = "de.ts13.atomos.TextEditor";

/// How many of the page's lines one document of the Text Editor holds,
/// each followed by an empty line: as many as its maximised window shows
/// whole, at the tallest line any face makes.
const LINES_A_DOCUMENT: usize = 10;

/// The locales of the machines Han is shown in by the Text Editor, in the
/// order of [`script_lines`]' Han: a text file names no language, and Pango
/// takes the one it asks fontconfig for from the locale its program runs
/// in -- its `LC_CTYPE`, the machine's locale in a person's session. In
/// `C.UTF-8` it asks for `c` whatever `LANGUAGE` or `PANGO_LANGUAGE` say
/// (Pango 1.56, fontconfig's debug output), so a region's forms are seen
/// only on a machine of the region's locale.
pub(crate) const HAN_LOCALES: [&str; 5] = [
    "ja_JP.UTF-8",
    "zh_CN.UTF-8",
    "zh_TW.UTF-8",
    "zh_HK.UTF-8",
    "ko_KR.UTF-8",
];

/// What the Text Editor shows of `text`, opened as `$HOME/faces.txt` in her
/// session with each of `environment` set in her service manager --
/// [`rejecting`]'s configuration --, its window
/// maximised and still, the picture kept as `what`. The Text Editor is
/// started for it with nothing of an earlier start kept, asked by its bus
/// name as Files asks it, and stopped after.
fn in_the_text_editor(
    machine: &atomos_testkit::qemu::Machine,
    port: u16,
    key: &Path,
    what: &str,
    (environment, text): (&[&str], &str),
) -> (Picture, PathBuf) {
    let unit = atomos_app_id::app_unit(EDITOR_ID);
    as_ada(
        port,
        key,
        &format!(
            "rm -rf \"$HOME/.local/share/{EDITOR_ID}\"{} && \
             cat > \"$HOME/faces.txt\" <<'TEXT'\n{text}TEXT\n",
            environment.iter().fold(String::new(), |mut set, variable| {
                let _ = write!(set, " && systemctl --user set-environment '{variable}'");
                set
            })
        ),
        "the Text Editor's text could not be written",
    );
    let before = settled(machine, &format!("{what}, the Text Editor not yet started"));
    as_ada(
        port,
        key,
        &format!(
            "busctl --user --timeout={} call {EDITOR_ID} {} org.freedesktop.Application \
             Open 'asa{{sv}}' 1 file:///home/ada/faces.txt 0",
            atomos_testkit::timeout::Timeout::Start.duration().as_secs(),
            atomos_activation::object_path(EDITOR_ID)
        ),
        "the Text Editor was not asked to open the text",
    );
    // The window shown and still before it is maximised: a press while it
    // is still coming up goes to no window (run qemu6, 2026-12-27), and the
    // window is maximised once the screen changes from its picture
    // unmaximised. A window opened by a program is shown without the
    // keyboard, which only the person's act gives it (R22.88): she clicks
    // its header bar first ([`header_bar_of`]), the pointer then put away from
    // the text.
    let _ = first_screen_that(machine, what, |picture| picture != &before);
    let shown = settled(machine, &format!("{what}, the window shown"));
    clicked_then_away(machine, header_bar_of(&before, &shown), ON_THE_TOP_BAR);
    machine
        .press_together(&["meta_l", "up"])
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let _ = first_screen_that(machine, &format!("{what}, maximised"), |picture| {
        picture != &shown
    });
    let picture = settled(machine, what);
    let kept = kept_picture(what, &picture);
    println!(
        "{READ} the Text Editor's {what}, kept at {}",
        kept.display()
    );
    as_ada(
        port,
        key,
        &format!(
            "systemctl --user stop '{unit}'{}",
            environment
                .iter()
                .fold(String::new(), |mut unset, variable| {
                    let name = variable.split('=').next().unwrap_or(variable);
                    let _ = write!(unset, " && systemctl --user unset-environment {name}");
                    unset
                })
        ),
        "the Text Editor could not be stopped",
    );
    let _ = settled(machine, &format!("{what}, the Text Editor gone"));
    (picture, kept)
}

/// The documents the Text Editor is shown the page's `lines` in: at most
/// [`LINES_A_DOCUMENT`] lines each, each line followed by an empty one, so
/// that no line's ink touches the next's, and the first an empty line too,
/// where the cursor stands as it stands in the window with no text --
/// at the start of a right-to-left line it would stand at its right end.
fn documents(lines: &[ScriptLine]) -> Vec<String> {
    lines
        .chunks(LINES_A_DOCUMENT)
        .map(|chunk| {
            chunk.iter().fold("\n".to_owned(), |mut text, line| {
                let _ = write!(text, "{}\n\n", line.text);
                text
            })
        })
        .collect()
}

/// The most rows without ink a line of text holds between its own inked
/// rows -- a mark above its letters apart from them --, far fewer than the
/// empty line between two lines of a document ([`documents`]) is high.
const WITHIN_A_LINE: usize = 4;

/// The text's lines in `document`, a picture of a window that shows
/// `empty` where it shows no text: each run of rows in which the two
/// differ where `empty` shows the text's view -- its commonest colour, the
/// maximised view's background -- from the view's top, the first row that
/// is wholly its colour, so that the top bar's clock and whatever else
/// changes above the view or beside it is no line; at most
/// [`WITHIN_A_LINE`] rows apart, its first and its last row.
fn text_rows(document: &Picture, empty: &Picture) -> Vec<(usize, usize)> {
    let (view, _) = empty.commonest();
    let height = document.height.min(empty.height);
    let top = (0..height)
        .find(|&y| (0..empty.width).all(|x| colour_at(empty, x, y) == view))
        .unwrap_or(height);
    let differs = |y: usize| {
        (0..document.width)
            .any(|x| colour_at(empty, x, y) == view && colour_at(document, x, y) != view)
    };
    let mut rows: Vec<(usize, usize)> = Vec::new();
    for y in top..height {
        if differs(y) {
            match rows.last_mut() {
                Some((_, last)) if y - *last <= WITHIN_A_LINE + 1 => *last = y,
                _ => rows.push((y, y)),
            }
        }
    }
    rows
}

/// The rows `rows` of `picture`, across its width.
fn rows_of(picture: &Picture, (top, bottom): (usize, usize)) -> Picture {
    picture.part(Region {
        left: 0,
        top,
        right: picture.width - 1,
        bottom,
    })
}

/// Whether two pictures are the same, pixel for pixel: of one size, and
/// no pixel of one differs from the other's.
fn drawn_alike(one: &Picture, other: &Picture) -> bool {
    one.differing(other, 0) == Some(0)
}

/// The first and the last column in which `drawn` differs from `empty`,
/// the same rows of a picture without the text: the ink of its text.
fn ink_between(drawn: &Picture, empty: &Picture) -> Option<(usize, usize)> {
    let inked =
        |x: usize| (0..drawn.height).any(|y| colour_at(drawn, x, y) != colour_at(empty, x, y));
    let first = (0..drawn.width).find(|&x| inked(x))?;
    let last = (0..drawn.width).rev().find(|&x| inked(x))?;
    Some((first, last))
}

/// The last column of the text's view in `empty`, a picture of it with no
/// text, on row `y`, from column `from` within it: the last of the run of
/// the view's own colour that `from` begins.
fn view_ends(empty: &Picture, y: usize, from: usize) -> usize {
    let own = colour_at(empty, from, y);
    (from..empty.width)
        .take_while(|&x| colour_at(empty, x, y) == own)
        .last()
        .unwrap_or(from)
}

/// The runs of columns in which `drawn` holds a coloured pixel where it
/// differs from `empty`, the same rows without the text
/// ([`coloured_columns`]' measure of colour): the text's coloured ink.
fn coloured_ink(drawn: &Picture, empty: &Picture) -> Vec<(usize, usize)> {
    let coloured = |x: usize| {
        (0..drawn.height).any(|y| {
            let [red, green, blue] = colour_at(drawn, x, y);
            colour_at(empty, x, y) != [red, green, blue]
                && red.max(green).max(blue) - red.min(green).min(blue) > 48
        })
    };
    let mut runs: Vec<(usize, usize)> = Vec::new();
    for x in 0..drawn.width {
        if coloured(x) {
            match runs.last_mut() {
                Some((_, last)) if *last + 1 == x => *last = x,
                _ => runs.push((x, x)),
            }
        }
    }
    runs
}

/// Verifies: R9.7. Technique: scenario. Oracle: observation.
///
/// The page of every script in the Text Editor in her session, as GTK and
/// Pango draw it -- each app's own text engine, which passes its own
/// language and itemises emoji by itself, where Chromium's asks fontconfig
/// as a page tags its text. Each document of the page's lines
/// ([`documents`]) is shown without the image's faces and with them, each
/// beside a picture of the same window with no text, by which its lines are
/// found ([`text_rows`]): every line differs between the two ways; each
/// right-to-left sentence is laid from the view's right; and of the emoji
/// line, the face that asks for colour by itself and the one asked for
/// colour by its selector are drawn in colour, `U+263A` alone in black.
/// Han by region is a machine's locale's, and seen on machines of each
/// ([`han_is_drawn_in_each_region_s_forms`]). Every picture is kept; the
/// pictures without the faces and with them of the first document are
/// returned for the reader.
pub(crate) fn a_page_of_every_script_is_drawn_by_the_text_editor(
    machine: &atomos_testkit::qemu::Machine,
    port: u16,
    (key, root): (&Path, &Path),
) -> (PathBuf, PathBuf) {
    let lines = script_lines();
    let without = rejecting(port, root, "without-faces", &the_faces());
    let _ = every_app_stopped(machine, port, key);
    let mut pictures: BTreeMap<(usize, &str), (Picture, PathBuf, Picture)> = BTreeMap::new();
    for (way, environment) in [("before", vec![without.as_str()]), ("after", vec![])] {
        let (empty, _) = in_the_text_editor(
            machine,
            port,
            key,
            &format!("editor-{way}-empty"),
            (&environment, ""),
        );
        for (n, text) in documents(&lines).iter().enumerate() {
            let (picture, kept) = in_the_text_editor(
                machine,
                port,
                key,
                &format!("editor-{way}-{n}"),
                (&environment, text),
            );
            pictures.insert((n, way), (picture, kept, empty.clone()));
        }
    }
    let found = |n: usize, way: &str| {
        let (picture, kept, empty) = &pictures[&(n, way)];
        let rows = text_rows(picture, empty);
        let lines_here = lines
            .chunks(LINES_A_DOCUMENT)
            .nth(n)
            .map_or(0, <[ScriptLine]>::len);
        assert_eq!(
            rows.len(),
            lines_here,
            "document {n} {way} its faces: {lines_here} lines shown as {} runs of rows \
             {rows:?}; look at {}",
            rows.len(),
            kept.display()
        );
        rows
    };
    for (n, chunk) in lines.chunks(LINES_A_DOCUMENT).enumerate() {
        let (was_rows, is_rows) = (found(n, "before"), found(n, "after"));
        let (was, was_kept, _) = &pictures[&(n, "before")];
        let (is, is_kept, is_empty) = &pictures[&(n, "after")];
        for (line, (&was_at, &is_at)) in chunk.iter().zip(was_rows.iter().zip(&is_rows)) {
            if !line.drawn_before {
                assert!(
                    !drawn_alike(&rows_of(was, was_at), &rows_of(is, is_at)),
                    "{} is drawn the same in the Text Editor with the faces and without: \
                     look at {} and {}",
                    line.language,
                    was_kept.display(),
                    is_kept.display()
                );
            }
        }
        // Right to left: of the view, its text laid from the right edge,
        // and beginning well right of where every left-to-right line does.
        let starts = chunk
            .iter()
            .zip(&is_rows)
            .filter(|(line, _)| !line.rtl)
            .filter_map(|(_, &at)| ink_between(&rows_of(is, at), &rows_of(is_empty, at)))
            .map(|(left, _)| left)
            .min();
        for (line, &at) in chunk.iter().zip(&is_rows).filter(|(line, _)| line.rtl) {
            let ink = ink_between(&rows_of(is, at), &rows_of(is_empty, at));
            let start = starts.unwrap_or_else(|| panic!("no left-to-right line in document {n}"));
            let edge = view_ends(is_empty, at.0, start);
            assert!(
                ink.is_some_and(|(left, right)| right + 40 >= edge && left > start + 32),
                "{} is not laid from the Text Editor's right: its ink {ink:?}, the view's text \
                 from column {start} to {edge}; look at {}",
                line.language,
                is_kept.display()
            );
        }
        // Emoji: colour where the text asks for it.
        if let Some((_, &at)) = chunk
            .iter()
            .zip(&is_rows)
            .find(|(line, _)| line.text.starts_with("emoji"))
        {
            let coloured = coloured_ink(&rows_of(is, at), &rows_of(is_empty, at));
            println!("{READ} the Text Editor's emoji line's coloured columns: {coloured:?}");
            assert_eq!(
                coloured.len(),
                2,
                "two emoji in colour in the Text Editor -- U+1F600, and U+263A with its \
                 selector -- and U+263A alone in black: {coloured:?}; look at {}",
                is_kept.display()
            );
        }
    }
    let kept = |way: &str| pictures[&(0, way)].1.clone();
    (kept("before"), kept("after"))
}

/// The part of `drawn` that holds its text's ink, against `empty`, the same
/// window with no text: the rows `rows` of each, cut to the columns in which
/// they differ. A picture of the glyphs alone, wherever the window lays them
/// out, so that what a locale changes of the window itself -- its title, the
/// height of its bar -- is no difference between two of them.
fn ink_of(drawn: &Picture, empty: &Picture, rows: (usize, usize)) -> Option<Picture> {
    let (line, without) = (rows_of(drawn, rows), rows_of(empty, rows));
    let (left, right) = ink_between(&line, &without)?;
    Some(line.part(Region {
        left,
        top: 0,
        right,
        bottom: line.height - 1,
    }))
}

/// Verifies: R9.7. Technique: scenario. Oracle: observation.
///
/// Han as the Text Editor draws it on a machine of `locale`
/// ([`HAN_LOCALES`]): [`HAN_TEXT`] opened in her session, beside the same
/// window with no text, its one line of ink cut out ([`ink_of`]). Answers
/// the ink and the kept picture, for
/// [`han_is_drawn_in_each_region_s_forms`].
pub(crate) fn han_drawn_by_the_text_editor(
    machine: &atomos_testkit::qemu::Machine,
    port: u16,
    key: &Path,
    locale: &str,
) -> (Picture, PathBuf) {
    let _ = every_app_stopped(machine, port, key);
    let (empty, _) = in_the_text_editor(
        machine,
        port,
        key,
        &format!("editor-han-{locale}-empty"),
        (&[], ""),
    );
    let (picture, kept) = in_the_text_editor(
        machine,
        port,
        key,
        &format!("editor-han-{locale}"),
        (&[], &format!("\n{HAN_TEXT}\n")),
    );
    let rows = text_rows(&picture, &empty);
    let [at] = <[(usize, usize); 1]>::try_from(rows.clone()).unwrap_or_else(|_| {
        panic!(
            "Han in {locale} shown as {rows:?}; look at {}",
            kept.display()
        )
    });
    let ink = ink_of(&picture, &empty, at)
        .unwrap_or_else(|| panic!("no ink of Han in {locale}; look at {}", kept.display()));
    (ink, kept)
}

/// The pairs of [`HAN_LOCALES`] whose Han differs: every region's from the
/// Japanese, and the Simplified from every other.
const HAN_PAIRS: [(usize, usize); 7] = [(0, 1), (0, 2), (0, 3), (0, 4), (1, 2), (1, 3), (1, 4)];

/// Verifies: R9.7. Technique: scenario. Oracle: observation.
///
/// Han in the Text Editor in its region's forms on a machine of each of
/// [`HAN_LOCALES`] (`drawn`, each [`han_drawn_by_the_text_editor`]'s, in
/// that order): no two of [`HAN_PAIRS`] drawn alike. Pango hands fontconfig
/// the locale's language, and the image's order its region's face.
pub(crate) fn han_is_drawn_in_each_region_s_forms(drawn: &[(Picture, PathBuf)]) {
    assert_eq!(drawn.len(), HAN_LOCALES.len(), "Han drawn in every locale");
    for (one, other) in HAN_PAIRS {
        assert!(
            !drawn_alike(&drawn[one].0, &drawn[other].0),
            "the Text Editor draws Han alike on machines of {} and {}: look at {} and {}",
            HAN_LOCALES[one],
            HAN_LOCALES[other],
            drawn[one].1.display(),
            drawn[other].1.display()
        );
    }
}

/// The prefix of each line the measurement of the starts says.
const MEASURED: &str = "MEASURED faces";

/// How often each program is started each way on each machine: twenty,
/// each way's starts taken in turn, so that both meet the machine's same
/// moments, and each pair of them one difference
/// ([`paired_differences`]).
const STARTS: u32 = 20;

/// The locales of the machines the starts are measured on, each the
/// machine's -- every service's and her session's, as [`HAN_LOCALES`] says
/// why: atomos's own, whose text is English, which the image drew before its
/// faces; Simplified Chinese, whose text opens the CJK collection, the
/// largest face; and Hindi, an Indic script's face.
pub(crate) const MEASURED_LOCALES: [&str; 3] = ["C.UTF-8", "zh_CN.UTF-8", "hi_IN.UTF-8"];

/// What the faces may add to a start, in microseconds of the processor
/// (the brief fontfaces: a start slower by more than 20 ms is a red).
const START_BOUND: i64 = 20_000;

/// The configuration of fontconfig the image had before its faces: the
/// image's own, every font directory but [`atomos_modules::fonts::DIRECTORY`]
/// and every file of its configuration but the order -- written as root
/// into the root's overlay, where every unit reads it, and named by the
/// variable fontconfig reads, set in both service managers' environments
/// for the starts it is measured by.
const BEFORE: &str = "/etc/fonts/atomos-test/before/fonts.conf";

/// The script that writes [`BEFORE`].
fn before_written() -> String {
    format!(
        "{} && \
         {{ echo '<?xml version=\"1.0\"?>'; echo '<fontconfig>'; \
           for directory in /usr/share/fonts/*/; do \
             case $directory in {}/) ;; *) echo \"<dir>${{directory%/}}</dir>\" ;; esac; done; \
           echo '<cachedir>/var/cache/fontconfig</cachedir>'; \
           echo '<include>{SCRATCH}/before/conf.d</include>'; echo '</fontconfig>'; }} > {BEFORE} && \
         cat {BEFORE}",
        linked_but_the_order(&format!("{SCRATCH}/before/conf.d")),
        DIRECTORY
    )
}

/// The script that starts `unit` of the service manager `systemctl`
/// [`STARTS`] times each way on a machine of `locale`, each start by
/// `start` -- a part's unit started again, an app's unit stopped and the
/// app opened -- with the faces, and with the configuration [`BEFORE`] set
/// in the manager's environment, and says, for each, the processor time its
/// control group spent in the five seconds from the start, and the memory
/// of its main process then: its resident and proportional sizes, and what
/// of the faces' files it maps and holds.
fn starts_each_way(systemctl: &str, (unit, start): (&str, &str), locale: &str) -> String {
    format!(
        "for run in $(seq {STARTS}); do for way in after before; do \
           if [ $way = before ]; then {systemctl} set-environment FONTCONFIG_FILE={BEFORE}; \
           else {systemctl} unset-environment FONTCONFIG_FILE; fi; \
           {start} || exit 1; \
           group=/sys/fs/cgroup$({systemctl} show --property=ControlGroup --value {unit}); \
           begun=$(sed -n 's/^usage_usec //p' \"$group/cpu.stat\"); \
           sleep 5; \
           spent=$(sed -n 's/^usage_usec //p' \"$group/cpu.stat\"); \
           pid=$({systemctl} show --property=MainPID --value {unit}); \
           rss=$(sed -n 's/^Rss: *\\([0-9]*\\).*/\\1/p' /proc/$pid/smaps_rollup); \
           pss=$(sed -n 's/^Pss: *\\([0-9]*\\).*/\\1/p' /proc/$pid/smaps_rollup); \
           faces=$(awk '/ {}\\// {{f=1; next}} /^[0-9a-f]+-/ {{f=0}} \
             f && /^Size:/ {{size+=$2}} f && /^Rss:/ {{rss+=$2}} END {{print size+0, rss+0}}' /proc/$pid/smaps); \
           echo \"{MEASURED} {locale} $way {unit} $run $((spent - begun)) $rss $pss $faces\"; \
         done; done; {systemctl} unset-environment FONTCONFIG_FILE",
        DIRECTORY.replace('/', "\\/"),
    )
}

/// One start of [`starts_each_way`]: the machine's locale, which way,
/// the unit, which of the runs, the processor time in microseconds, the
/// main process's resident and proportional sizes and the faces' files it
/// maps and holds resident, in KiB.
#[derive(Debug, Clone, PartialEq, Eq)]
struct TimedStart {
    locale: String,
    way: String,
    unit: String,
    run: u32,
    spent: i64,
    resident: i64,
    proportional: i64,
    faces_mapped: i64,
    faces_resident: i64,
}

/// The starts of a readout of [`starts_each_way`]' lines.
fn timed_starts(said: &str) -> Vec<TimedStart> {
    said.lines()
        .filter_map(|line| {
            let mut fields = line.strip_prefix(MEASURED)?.split_whitespace();
            let locale = fields.next()?.to_owned();
            let way = fields.next()?.to_owned();
            let unit = fields.next()?.to_owned();
            let run = fields.next()?.parse::<u32>().ok()?;
            let spent = fields.next()?.parse::<i64>().ok()?;
            let mut number = || fields.next()?.parse::<i64>().ok();
            Some(TimedStart {
                locale,
                way,
                unit,
                run,
                spent,
                resident: number()?,
                proportional: number()?,
                faces_mapped: number()?,
                faces_resident: number()?,
            })
        })
        .collect()
}

/// What the faces added to each start of `unit` on a machine of `locale`, of
/// `starts`: for each run, the processor time with the faces less the time
/// without them, the two taken one after the other -- a pair that meets
/// the machine's same moment, so that the machine's drift between runs is
/// no part of a difference.
fn paired_differences(starts: &[TimedStart], locale: &str, unit: &str) -> Vec<i64> {
    let of = |way: &str| -> BTreeMap<u32, i64> {
        starts
            .iter()
            .filter(|start| start.locale == locale && start.unit == unit && start.way == way)
            .map(|start| (start.run, start.spent))
            .collect()
    };
    let (after, before) = (of("after"), of("before"));
    after
        .iter()
        .filter_map(|(run, spent)| Some(spent - before.get(run)?))
        .collect()
}

/// `microseconds` as milliseconds with their sign and a tenth, for the
/// lines said: `+12.3`, `-0.4`.
fn signed_milliseconds(microseconds: i64) -> String {
    let tenths = microseconds / 100;
    format!(
        "{}{}.{}",
        if microseconds < 0 { '-' } else { '+' },
        (tenths / 10).unsigned_abs(),
        (tenths % 10).unsigned_abs()
    )
}

/// The median of `differences` ([`paired_differences`]) judged against
/// [`START_BOUND`] as a fixed set of runs is judged (decision 0343): by
/// its confidence sequence at 99 % over the pairs, which holds its median
/// between its bounds, and how it stands -- decided, or by its point
/// alone; none of no difference.
fn against_the_bound(differences: &[i64]) -> Option<(QuantileSequence, Standing)> {
    let judged = BudgetSequence::of_integer_set(Level::MEDIAN, START_BOUND, differences);
    let standing = judged.standing()?;
    Some((judged.sequence().clone(), standing))
}

/// The script that starts `fc-match` as `ada` where it can write no cache,
/// [`STARTS`] times each way on a machine of `locale`, and says the wall's
/// clock each took: one face for `sans`, and every face sorted for the
/// interface's in the locale's language, as Pango sorts them for a fontset.
fn fontconfig_started(locale: &str) -> String {
    format!(
        "for run in $(seq {STARTS}); do for way in after before; do \
           cache=$(mktemp -d); \
           if [ $way = before ]; then export FONTCONFIG_FILE={BEFORE}; else unset FONTCONFIG_FILE; fi; \
           begun=$(date +%s%N); XDG_CACHE_HOME=$cache fc-match sans > /dev/null; ended=$(date +%s%N); \
           echo \"{MEASURED} {locale} $way fc-match $run $(( (ended - begun) / 1000 )) 0 0 0 0\"; \
           begun=$(date +%s%N); XDG_CACHE_HOME=$cache fc-match --sort '{INTERFACE}' > /dev/null; \
           ended=$(date +%s%N); \
           echo \"{MEASURED} {locale} $way fc-match-sorted $run $(( (ended - begun) / 1000 )) 0 0 0 0\"; \
           rm -rf \"$cache\"; done; done"
    )
}

/// Each program of `starts` on each machine said against the bound
/// ([`against_the_bound`]) on a line of its own, with the medians of its
/// memory and of what of the faces' files it maps and holds; returned,
/// each as its locale and unit, those above the bound.
fn said_against_the_bound(starts: &[TimedStart]) -> Vec<String> {
    let measured: BTreeSet<(&str, &str)> = starts
        .iter()
        .map(|start| (start.locale.as_str(), start.unit.as_str()))
        .collect();
    let mut above = Vec::new();
    for (locale, unit) in measured {
        // In KiB, the median by the one definition of a median, to the
        // nearest KiB: a measurement said, which no gate judges.
        let of = |way: &str, value: fn(&TimedStart) -> i64| {
            let values: Vec<i64> = starts
                .iter()
                .filter(|start| start.locale == locale && start.unit == unit && start.way == way)
                .map(value)
                .collect();
            Sample::of_integers(&values).map_or(0, |sample| sample.median_rounded())
        };
        let differences = paired_differences(starts, locale, unit);
        let Some((estimate, standing)) = against_the_bound(&differences) else {
            above.push(format!("{locale} {unit}: no start measured each way"));
            continue;
        };
        let bound = |value: Option<i64>| value.map_or_else(|| "-".to_owned(), signed_milliseconds);
        println!(
            "{MEASURED} {locale} {unit}: the faces add {} ms to a start (the median of \
             {} pairs, 99 % between {} and {} ms), {} the bound of {} ms; resident {} KiB and \
             {} KiB, proportional {} KiB and {} KiB; the faces' files mapped {} KiB, resident \
             {} KiB",
            bound(estimate.point_rounded()),
            differences.len(),
            bound(estimate.lower_rounded()),
            bound(estimate.upper_rounded()),
            standing.word(),
            START_BOUND / 1000,
            of("after", |start| start.resident),
            of("before", |start| start.resident),
            of("after", |start| start.proportional),
            of("before", |start| start.proportional),
            of("after", |start| start.faces_mapped),
            of("after", |start| start.faces_resident),
        );
        if !standing.holds() {
            above.push(format!("{locale} {unit}"));
        }
    }
    above
}

/// Verifies: R9.7. Technique: scenario. Oracle: observation.
///
/// The measurement of the faces' cost at a start on a machine of `locale`
/// (one of [`MEASURED_LOCALES`]): each of the shell's parts and of
/// [`super::caches::MEASURED_APPS`] started [`STARTS`] times each way --
/// with the faces, and with fontconfig's configuration as the image had it
/// before them ([`BEFORE`]) -- in turn, on one machine at one time; and
/// `fc-match` as `ada` where it can write no cache, as the parts start, by
/// the wall's clock, each way: one face for `sans`, and every face sorted
/// for the interface's, as Pango sorts them for a fontset -- the work the
/// faces add to a program's start. Each start is said on a line of its own
/// that begins [`MEASURED`], and after them, for each program, the median of
/// the paired differences with its confidence sequence at 99 % against the
/// brief's bound of 20 ms ([`against_the_bound`]), and the medians of memory
/// and of what of the faces' files its process maps and holds. Answers the
/// programs whose median difference is above the bound, each as its locale
/// and unit, for the test to fail on once every machine is measured.
pub(crate) fn the_starts_with_the_faces_and_without_measured(
    port: u16,
    (key, root): (&Path, &Path),
    locale: &str,
) -> Vec<String> {
    println!(
        "{READ} the configuration before the faces:\n{}",
        as_root(port, root, &before_written())
    );
    let mut said = String::new();
    for part in atomos_programs::SHELL_PARTS {
        let unit = format!("{}-{part}.service", atomos_programs::SHELL.name);
        let start = format!("systemctl restart {unit}");
        said.push_str(&as_root(
            port,
            root,
            &starts_each_way("systemctl", (&unit, &start), locale),
        ));
        said.push('\n');
    }
    for app in super::caches::MEASURED_APPS {
        let unit = atomos_app_id::app_unit(app);
        let start = format!(
            "systemctl --user stop {unit} && {}",
            super::desktop_apps::activations(&[app])
        );
        said.push_str(&as_ada(
            port,
            key,
            &starts_each_way("systemctl --user", (&unit, &start), locale),
            "her apps could not be started again",
        ));
        said.push('\n');
    }
    said.push_str(&as_ada(
        port,
        key,
        &fontconfig_started(locale),
        "fontconfig could not be started as ada",
    ));
    println!("{said}");
    let starts = timed_starts(&said);
    let programs: BTreeSet<&str> = starts
        .iter()
        .filter(|start| start.locale == locale)
        .map(|start| start.unit.as_str())
        .collect();
    assert_eq!(
        programs.len(),
        atomos_programs::SHELL_PARTS.len() + super::caches::MEASURED_APPS.len() + 2,
        "not every program measured on the machine of {locale}:\n{said}"
    );
    said_against_the_bound(&starts)
}

/// What `ada` measures of the faces the session draws with, a line each:
/// first the interface's font as GTK reads it where no Settings portal
/// runs -- `org.gnome.desktop.interface`'s `font-name` through GSettings,
/// else the schema's default, else GTK's own -- and where from; then for
/// each generic family and the interface's family, the face fontconfig
/// answers as the image is, with the PDF engine's Noto faces rejected --
/// what it answers where the image carries none of them -- and without the
/// image's one order of the faces (`ORDER_FILE`, [`ORDER`]), each after a
/// tab.
const FACES_MEASURED: &str = r#"set -eu
schema=/usr/share/glib-2.0/schemas/org.gnome.desktop.interface.gschema.xml
if command -v gsettings > /dev/null; then
    font=$(gsettings get org.gnome.desktop.interface font-name); from=gsettings
elif [ -r "$schema" ]; then
    font=$(sed -n '/name="font-name"/{n;p}' "$schema"); from=schema
else
    font="'Sans 10'"; from=gtk
fi
font=${font#*\'}; font=${font%\'*}
printf 'interface\t%s\t%s\n' "$font" "$from"
dir=$(mktemp -d)
printf '<fontconfig><include>/etc/fonts/fonts.conf</include><selectfont><rejectfont>REJECTED</rejectfont></selectfont></fontconfig>\n' \
    > "$dir/rejected.conf"
mkdir "$dir/conf.d"
for rule in /etc/fonts/conf.d/*.conf; do
    [ "${rule##*/}" = ORDER_FILE ] || ln -s "$rule" "$dir/conf.d/"
done
sed "s#>conf.d<#>$dir/conf.d<#" /etc/fonts/fonts.conf > "$dir/unordered.conf"
for family in sans-serif serif monospace "${font% *}"; do
    printf '%s\t%s\t%s\t%s\n' "$family" \
        "$(fc-match --format='%{family[0]}' "$family")" \
        "$(FONTCONFIG_FILE="$dir/rejected.conf" fc-match --format='%{family[0]}' "$family")" \
        "$(FONTCONFIG_FILE="$dir/unordered.conf" fc-match --format='%{family[0]}' "$family")"
done
rm -r "$dir""#;

/// No face the image carries for the PDF engine's documents alone
/// ([`DOCUMENT_FACES`], decision 0254 section 5) is one the session draws
/// with: each generic family, and the interface's font as GTK reads it, is
/// answered by the face fontconfig answers with the documents' faces
/// rejected, by the image's one order of the faces ([`ORDER`],
/// D-20261226-2153). What the faces would be without that order is said
/// beside, for the record.
pub(crate) fn no_face_of_the_pdf_engine_is_one_of_the_session_s(port: u16, key: &Path) {
    let order = ORDER
        .rsplit('/')
        .next()
        .expect("the order's file has a name");
    let rejected = DOCUMENT_FACES
        .iter()
        .map(|face| format!("<glob>{}</glob>", face.path()))
        .collect::<Vec<_>>()
        .concat();
    let measured = as_ada(
        port,
        key,
        &FACES_MEASURED
            .replace("ORDER_FILE", order)
            .replace("REJECTED", &rejected),
        "the session's faces, measured",
    );
    println!("{measured}");
    let rows: Vec<Vec<&str>> = measured
        .lines()
        .map(|line| line.split('\t').collect())
        .filter(|fields: &Vec<&str>| fields.len() == 4)
        .collect();
    assert_eq!(rows.len(), 4, "a face of each family:\n{measured}");
    for row in &rows {
        assert_eq!(
            row[1], row[2],
            "{}'s face is the image's without the documents' faces:\n{measured}",
            row[0]
        );
    }
}

#[cfg(test)]
mod tests {
    use std::collections::{BTreeMap, BTreeSet};

    use atomos_statistics::Standing;
    use atomos_testkit::screen::Picture;

    use super::{
        Listed, MARK, SCRIPTS, against_the_bound, as_sharp_as_the_outlines, catalogue_directory,
        cldr_samples, cldr_texts, coloured_ink, edge_width, faces_listed, header_bar_of,
        ink_between, ink_of, language_of, no_line_of, page_in, paired_differences, ranges,
        script_lines, sentence_of, signed_milliseconds, text_rows, timed_starts, undrawn,
        view_ends,
    };

    /// A white picture `width` by `height` with the pixels `inked` of
    /// their colours.
    fn white_with(width: usize, height: usize, inked: &[(usize, usize, [u8; 3])]) -> Picture {
        let mut pixels = vec![[255, 255, 255]; width * height];
        for &(x, y, colour) in inked {
            pixels[y * width + x] = colour;
        }
        Picture {
            width,
            height,
            pixels,
        }
    }

    /// Verifies: R9.7. Technique: partition -- the languages the study
    /// uifontcoverage found drawn in part or not at all, and one of none.
    /// Oracle: specification.
    ///
    /// The page holds a line of every language the image drew a character
    /// of as a box before its faces: the 28 with no face for their script,
    /// Urdu, Pashto and Sindhi, which lost letters, and Georgian's capital.
    /// Of the 28, Shavian's catalogue (`en@shaw`, named `en`) no longer
    /// ships, and `en` is the emoji line's.
    #[test]
    fn the_page_holds_a_line_of_every_language_the_image_could_not_draw() {
        let undrawn: BTreeSet<String> = [
            "ja", "ko", "zh-cn", "zh-tw", "zh-hk", "hi", "mai", "mr", "ne", "bn", "bn-in", "as",
            "pa", "gu", "or", "ta", "te", "kn", "ml", "si", "th", "my", "km", "bo", "dz", "am",
            "sat", "en", "ur", "ps", "sd", "ka",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect();
        assert_eq!(undrawn.len(), 32);
        assert_eq!(no_line_of(&undrawn, &script_lines()), Vec::<String>::new());
        let fewer = BTreeSet::from(["hi".to_owned(), "xx".to_owned()]);
        assert_eq!(no_line_of(&fewer, &script_lines()), ["xx"]);
    }

    /// Verifies: R9.7. Technique: partition -- a row whose weekdays all
    /// fit, one cut at sixty characters, and the two that add a letter.
    /// Oracle: specification (CLDR 49's text, as [`SAMPLES`] quotes it).
    ///
    /// Every line of [`SCRIPTS`] has its row of [`SAMPLES`], and its
    /// sentence is the row's name, its letters and the weekdays that keep it
    /// to sixty characters.
    #[test]
    fn each_script_s_sentence_is_its_cldr_name_and_the_weekdays_a_line_holds() {
        let named: Vec<&str> = cldr_samples()
            .iter()
            .map(|sample| sample.language)
            .collect();
        for &(language, ..) in SCRIPTS {
            assert!(named.contains(&language), "{language}: no row");
            assert!(sentence_of(language).chars().count() <= 60, "{language}");
        }
        // Amharic's name and all seven of its weekdays fit.
        assert_eq!(
            sentence_of("am"),
            "\u{12a0}\u{121b}\u{122d}\u{129b} \u{12a5}\u{1211}\u{12f5} \u{1230}\u{129e} \
             \u{121b}\u{12ad}\u{1230}\u{129e} \u{1228}\u{1261}\u{12d5} \u{1210}\u{1219}\u{1235} \
             \u{12d3}\u{122d}\u{1265} \u{1245}\u{12f3}\u{121c}"
        );
        // Malayalam's weekdays end at Thursday: Friday would pass sixty.
        let malayalam = sentence_of("ml");
        assert!(
            malayalam.ends_with(
                " \u{d35}\u{d4d}\u{d2f}\u{d3e}\u{d34}\u{d3e}\u{d34}\u{d4d}\u{200c}\u{d1a}"
            )
        );
        assert_eq!(malayalam.split(' ').count(), 6);
        // Urdu's and Sindhi's letters stand after their names.
        assert!(sentence_of("ur").starts_with("\u{627}\u{631}\u{62f}\u{648} \u{6d2} "));
        assert!(
            sentence_of("sd")
                .starts_with("\u{633}\u{646}\u{68c}\u{64a} \u{633}\u{627}\u{644} \u{6fe} ")
        );
    }

    /// Verifies: R9.7. Technique: partition -- a language of a catalogue
    /// that ships and one of the web alone. Oracle: specification.
    ///
    /// The text the faces are held to is the catalogues' and every row of
    /// [`SAMPLES`]: Thai, which no catalogue holds, by its name and
    /// weekdays, under the language [`language_of`] names.
    #[test]
    fn the_faces_are_held_to_the_catalogues_and_the_web_s_languages() {
        let texts = cldr_texts();
        let thai = texts.get("th").expect("Thai's text");
        assert!(thai.contains(&'\u{e44}') && thai.contains(&'\u{e2a}'));
        assert!(texts.contains_key("bn-in") && texts.contains_key("zh-hk"));
        assert!(
            texts
                .get("de")
                .is_some_and(|german| german.contains(&'\u{fc}'))
        );
    }

    /// Verifies: R9.7. Technique: partition -- a top bar whose clock
    /// changed between the two pictures, and a window below it. Oracle:
    /// specification.
    ///
    /// The header bar is clicked in the middle column, at the window's top
    /// edge below the top bar and [`INTO_THE_HEADER`] lower, never at the
    /// top bar's clock.
    #[test]
    fn a_window_is_given_the_keyboard_at_its_header_bar_below_the_top_bar() {
        let (bar, desktop, window) = ([0, 0, 0], [35, 31, 50], [250, 250, 250]);
        let picture = |clock: [u8; 3], top: Option<usize>| {
            let (width, height) = (9, 60);
            let mut pixels = vec![desktop; width * height];
            for (place, pixel) in pixels.iter_mut().enumerate() {
                let (x, y) = (place % width, place / width);
                if y < 3 {
                    *pixel = if x == 4 && y == 1 { clock } else { bar };
                } else if top.is_some_and(|top| y >= top && (2..7).contains(&x)) {
                    *pixel = window;
                }
            }
            Picture {
                width,
                height,
                pixels,
            }
        };
        let before = picture([255, 255, 255], None);
        let shown = picture([200, 200, 200], Some(12));
        assert_eq!(header_bar_of(&before, &shown), (4, 42));
    }

    /// Verifies: R9.7. Technique: partition -- the page's black band of
    /// [`MARK`] rows below the black top bar is the page, the top bar
    /// alone none, nor its last rows.
    ///
    /// The top bar is black on the desktop since 2026-12-30; a page a
    /// program shows full screen without the keyboard lies beneath it
    /// (R22.88), its band hidden.
    #[test]
    fn the_page_is_found_by_its_band_never_by_the_top_bar() {
        let (width, height) = (12, 40);
        let picture = |band: Option<usize>| {
            let mut pixels = vec![[255, 255, 255]; width * height];
            for (place, pixel) in pixels.iter_mut().enumerate() {
                let y = place / width;
                if y < 10 || band.is_some_and(|top| (top..top + MARK).contains(&y)) {
                    *pixel = [0, 0, 0];
                }
            }
            Picture {
                width,
                height,
                pixels,
            }
        };
        assert_eq!(page_in(&picture(None)), None);
        assert_eq!(page_in(&picture(Some(15))), Some((0, 15, width)));
        assert_eq!(page_in(&picture(Some(10))), None);
    }

    /// Verifies: R9.7. Technique: partition -- a line whose mark stands
    /// rows above its letters, a line after an empty one, and a change
    /// above the view, where the view's colour is too (the top bar's
    /// clock, its digits white). Oracle: specification.
    #[test]
    fn a_document_s_lines_are_its_runs_of_inked_rows_a_mark_kept_with_its_letters() {
        let ink = [0, 0, 0];
        let empty = white_with(8, 30, &[(0, 0, ink), (1, 0, ink)]);
        let document = white_with(
            8,
            30,
            &[
                (0, 0, [255, 255, 0]),
                (1, 0, ink),
                (5, 0, ink),
                (1, 2, ink),
                (1, 3, ink),
                (2, 7, ink),
                (3, 20, ink),
                (3, 22, ink),
            ],
        );
        assert_eq!(text_rows(&document, &empty), [(2, 7), (20, 22)]);
        assert_eq!(text_rows(&empty, &empty), []);
    }

    /// Verifies: R9.7. Technique: partition -- ink and none, colour and
    /// grey, the view's colour ending. Oracle: specification.
    #[test]
    fn the_ink_its_colour_and_the_view_s_edge_are_read_against_the_empty_view() {
        let frame = [40, 40, 40];
        let empty = white_with(12, 3, &[(10, 1, frame), (11, 1, frame)]);
        let text = white_with(
            12,
            3,
            &[
                (2, 1, [0, 0, 0]),
                (5, 1, [250, 200, 0]),
                (6, 1, [250, 200, 0]),
                (8, 0, [255, 0, 0]),
                (10, 1, frame),
                (11, 1, frame),
            ],
        );
        assert_eq!(ink_between(&text, &empty), Some((2, 8)));
        assert_eq!(ink_between(&empty, &empty), None);
        assert_eq!(coloured_ink(&text, &empty), [(5, 6), (8, 8)]);
        assert_eq!(view_ends(&empty, 1, 2), 9);
    }

    /// Verifies: R9.7. Technique: partition -- one glyph laid out at two
    /// places in two windows, and another glyph. Oracle: specification.
    ///
    /// A line's ink is its glyphs alone: the same glyph drawn at another
    /// column, in a window whose bar differs, is the same ink; another glyph
    /// is other ink.
    #[test]
    fn a_line_s_ink_is_its_glyphs_wherever_its_window_lays_them() {
        let (ink, bar) = ([0, 0, 0], [90, 90, 90]);
        let empty = white_with(10, 4, &[]);
        let other_empty = white_with(10, 4, &[(0, 0, bar), (1, 0, bar)]);
        let glyph = white_with(10, 4, &[(2, 2, ink), (3, 3, ink)]);
        let moved = white_with(10, 4, &[(0, 0, bar), (1, 0, bar), (6, 2, ink), (7, 3, ink)]);
        let other = white_with(10, 4, &[(2, 3, ink), (3, 2, ink)]);
        let cut = ink_of(&glyph, &empty, (2, 3)).expect("ink");
        assert_eq!((cut.width, cut.height), (2, 2));
        assert_eq!(ink_of(&moved, &other_empty, (2, 3)), Some(cut.clone()));
        assert_ne!(ink_of(&other, &empty, (2, 3)), Some(cut));
        assert_eq!(ink_of(&empty, &empty, (2, 3)), None);
    }

    /// Verifies: R9.7. Technique: boundary -- a cost far above the bound in
    /// every pair, one at none, and pairs whose runs are said out of order.
    /// Oracle: specification (the brief fontfaces' 20 ms).
    #[test]
    fn a_start_s_cost_is_the_median_of_its_pairs_against_the_bound_of_20_ms() {
        let said = |cost: i64| {
            (1..=20u32)
                .rev()
                .flat_map(|run| {
                    let base = 600_000 + i64::from(run) * 1_000;
                    [
                        format!(
                            "MEASURED faces zh_CN.UTF-8 after app.service {run} {} 1 1 0 0",
                            base + cost
                        ),
                        format!(
                            "MEASURED faces zh_CN.UTF-8 before app.service {run} {base} 1 1 0 0"
                        ),
                    ]
                })
                .collect::<Vec<_>>()
                .join("\n")
        };
        let slower = timed_starts(&said(30_000));
        let differences = paired_differences(&slower, "zh_CN.UTF-8", "app.service");
        assert_eq!(differences, vec![30_000; 20]);
        let (estimate, standing) = against_the_bound(&differences).expect("judged");
        assert_eq!(
            (estimate.point_rounded(), standing),
            (Some(30_000), Standing::Above)
        );
        let level = timed_starts(&said(0));
        let (_, standing) =
            against_the_bound(&paired_differences(&level, "zh_CN.UTF-8", "app.service"))
                .expect("judged");
        assert_eq!(standing, Standing::Within);
        assert_eq!(
            paired_differences(&level, "hi_IN.UTF-8", "app.service"),
            Vec::<i64>::new()
        );
        assert!(against_the_bound(&[]).is_none());
    }

    /// Verifies: R9.7. Technique: partition. Oracle: specification.
    #[test]
    fn microseconds_are_said_as_signed_milliseconds_to_a_tenth() {
        assert_eq!(signed_milliseconds(12_345), "+12.3");
        assert_eq!(signed_milliseconds(-400), "-0.4");
        assert_eq!(signed_milliseconds(0), "+0.0");
    }

    /// Verifies: R9.7; roadmap M3.82 (a crate's folder read wherever it
    /// lies). Technique: partition -- a flat crate holding its `po/`, a
    /// crate beneath its component after the move with the component's
    /// `po/` beside it, a crate with neither, and a package with no crate.
    /// Oracle: the layout written.
    #[test]
    fn a_package_s_catalogues_are_its_crate_s_or_its_component_s_after_the_move() {
        let root = tempfile::Builder::new()
            .prefix("faces-catalogues-")
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("a folder");
        for folder in [
            "atomos-flat/po",
            "desktop/apps/files/atomos-files",
            "desktop/apps/files/po",
            "atomos-bare",
        ] {
            std::fs::create_dir_all(root.path().join(folder)).expect("made");
        }
        let crates = [
            "atomos-flat",
            "desktop/apps/files/atomos-files",
            "atomos-bare",
        ]
        .map(|folder| root.path().join(folder));
        assert_eq!(
            catalogue_directory(&crates, "atomos-flat"),
            Some(root.path().join("atomos-flat/po"))
        );
        assert_eq!(
            catalogue_directory(&crates, "atomos-files"),
            Some(root.path().join("desktop/apps/files/po"))
        );
        assert_eq!(catalogue_directory(&crates, "atomos-bare"), None);
        assert_eq!(catalogue_directory(&crates, "atomos-gone"), None);
    }

    /// Verifies: R9.7. Technique: partition. Oracle: specification.
    ///
    /// fontconfig's `%{charset}` form: a range, a single character, and a
    /// face's line of path, family and set.
    #[test]
    fn fontconfig_s_character_set_is_read_as_ranges() {
        assert_eq!(
            ranges("20-7e a0 e01-e3a"),
            [(0x20, 0x7e), (0xa0, 0xa0), (0xe01, 0xe3a)]
        );
        let [face] =
            <[Listed; 1]>::try_from(faces_listed("/a.ttf:0\tA Sans\t20-7e a0\n")).expect("one");
        assert_eq!(face.face, "/a.ttf:0");
        assert!(face.has('a') && face.has('\u{a0}') && !face.has('\u{e01}'));
    }

    /// Verifies: R9.7. Technique: partition. Oracle: specification.
    ///
    /// A catalogue's name with a territory, with a modifier, and bare.
    #[test]
    fn a_catalogue_s_language_is_what_a_locale_of_it_hands_fontconfig() {
        assert_eq!(language_of("zh_CN"), "zh-cn");
        assert_eq!(language_of("sr@latin"), "sr");
        assert_eq!(language_of("th"), "th");
    }

    /// Verifies: R9.7. Technique: partition. Oracle: specification.
    ///
    /// A character a face has, and one none has, in two languages.
    #[test]
    fn a_character_no_face_has_is_undrawn_in_its_language_alone() {
        let catalogues = BTreeMap::from([
            ("en".to_owned(), BTreeSet::from(['a'])),
            ("th".to_owned(), BTreeSet::from(['a', '\u{e01}'])),
        ]);
        let faces = faces_listed("/a.ttf:0\tA Sans\t20-7e\n");
        assert_eq!(
            undrawn(&catalogues, &faces),
            BTreeMap::from([("th".to_owned(), BTreeSet::from(['\u{e01}']))])
        );
    }

    /// Verifies: R9.7. Technique: boundary. Oracle: specification.
    ///
    /// The edges are measured against each row's own background: a grey
    /// border along the picture's top -- a window's, as the Text Editor's
    /// picture of one emoji has -- is no edge of the glyph, whose
    /// antialiased pixel is one wide on a white row and three wide where
    /// scaled up.
    #[test]
    fn an_edge_is_measured_against_its_row_s_own_background() {
        let orange = [244, 162, 35];
        let grey = [250, 250, 251];
        let mut inked: Vec<(usize, usize, [u8; 3])> = (0..12).map(|x| (x, 0, grey)).collect();
        for y in 1..6 {
            inked.push((3, y, [252, 226, 186]));
            inked.extend((4..12).map(|x| (x, y, orange)));
        }
        assert_eq!(edge_width(&white_with(12, 6, &inked)), Some(1));
        let mut smoothed: Vec<(usize, usize, [u8; 3])> = (0..12).map(|x| (x, 0, grey)).collect();
        for y in 1..6 {
            smoothed.push((2, y, [252, 240, 220]));
            smoothed.push((3, y, [250, 210, 150]));
            smoothed.push((4, y, [247, 185, 90]));
            smoothed.extend((5..12).map(|x| (x, y, orange)));
        }
        assert_eq!(edge_width(&white_with(12, 6, &smoothed)), Some(3));
    }

    /// Verifies: R9.7. Technique: boundary. Oracle: reference.
    ///
    /// An emoji is as sharp as the outlines' painting where its edges are
    /// at most as wide as that painting's widest, 2 pixels: the vector
    /// face's, 0 to 2 in both programs, are; Debian's bitmap face scaled
    /// up, 4 or 5, is not; nothing drawn is not.
    #[test]
    fn an_edge_is_held_to_the_painting_of_the_outlines() {
        for sharp in [0, 1, 2] {
            assert!(as_sharp_as_the_outlines(Some(sharp)), "{sharp}");
        }
        for smoothed in [3, 4, 5] {
            assert!(!as_sharp_as_the_outlines(Some(smoothed)), "{smoothed}");
        }
        assert!(!as_sharp_as_the_outlines(None));
    }
}
