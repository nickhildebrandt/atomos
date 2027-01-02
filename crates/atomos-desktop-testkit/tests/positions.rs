// SPDX-License-Identifier: Apache-2.0

//! Pango's glyph positions of the desktop's strings, frozen as goldens
//! while GTK is still in the tree (the UI library that replaces GTK;
//! roadmap M22.462), so that the library's own paragraph layout is held to today's
//! text without Pango (uiparagraph2): a fixed corpus of their own, every
//! message and translation of the 15 apps' catalogues and the strings the
//! window tests show as they stood when the goldens were made
//! (`positions/corpus.rs`, `tests/fixtures/positions/`), each laid out as
//! a `GtkLabel` lays it out --
//! in a label's own Pango context, as GTK 4.18 makes it in its automatic
//! font rendering, with the font the desktop's session asks for and the
//! desktop image's faces and configuration of fontconfig, from the image's
//! own packages, pinned and laid out as every oracle's are, and never the
//! machine's (`positions/fonts.rs`; what they are, `tests/faces.rs`
//! records) -- and written in the form `positions/record.rs`
//! describes: each glyph's index, cluster and position, each line's start,
//! height and baseline, and where each string breaks when wrapped at the
//! rulebook's smallest width and at its app's default width. Thai's break
//! opportunities, which Debian's Pango takes from libthai, are a set of
//! their own. A golden a language: `tests/golden/positions/<language>.txt`,
//! blessed with `ATOMOS_BLESS=1`. What lays a string out in the image's
//! faces is an oracle, which the mechanism stage runs with the packages
//! laid out (decision 0077, `ci/oracles.tsv`); what does not -- the break
//! opportunities, the base direction, the escapes and the corpus -- runs
//! in every run.
//!
//! The target goes with GTK (uiremovekits): the goldens stay as the data
//! the library is compared with.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use atomos_desktop_testkit::harness::{Harness, Test};
use atomos_testkit::golden::{self, Judged};
use gtk::pango;
use gtk::prelude::*;

#[path = "positions/corpus.rs"]
mod corpus;
#[path = "positions/fonts.rs"]
mod fonts;
#[path = "positions/record.rs"]
mod record;
#[path = "positions/recorded.rs"]
mod recorded;

/// The size GTK gives the interface's font in a label's context: 11 pt
/// at GTK's 96 dots an inch.
const ELEVEN_POINTS_IN_PIXELS: &str = "14.667px";

/// The generic families Pango's fontconfig map adds to every list of
/// families, beside the image's faces' own.
const GENERIC: [&str; 4] = ["Monospace", "Sans", "Serif", "System-ui"];

/// The scripts written right to left among those the catalogues hold: a
/// language of one of them is laid out with a right-to-left base
/// direction, as GTK lays out its widgets in a locale whose GTK catalogue
/// says `default:RTL` (Arabic, Persian, Uyghur, Urdu, Kurdish, Pashto,
/// Sindhi; Hebrew, Yiddish).
const RIGHT_TO_LEFT: [pango::Script; 2] = [pango::Script::Arabic, pango::Script::Hebrew];

/// The language whose break opportunities are frozen besides its glyphs:
/// Thai, which Pango breaks by libthai's dictionary (A15 of the design).
const BROKEN_BY_DICTIONARY: &str = "th";

fn main() -> ExitCode {
    // The configuration and its cache in a directory of the run's own,
    // which the tests' process the harness starts reads (§5d rule 31).
    let directory = tempfile::Builder::new()
        .prefix("positions-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let tests = vec![
        Test::ignored(
            "the_interface_s_font_and_faces_are_the_desktop_s",
            "an oracle: needs pinned fc-match fc-list unshare, and the mechanism stage runs it",
            interface_font,
        ),
        Test::ignored(
            "every_language_is_laid_out_as_its_golden_says",
            "an oracle: needs pinned fc-match fc-list unshare, and the mechanism stage runs it",
            laid_out_as_golden,
        ),
        Test::ignored(
            "a_second_layout_is_the_first",
            "an oracle: needs pinned fc-match fc-list unshare, and the mechanism stage runs it",
            laid_out_again,
        ),
        Test::ignored(
            "a_size_one_unit_larger_changes_the_golden",
            "an oracle: needs pinned fc-match fc-list unshare, and the mechanism stage runs it",
            one_unit_larger,
        ),
        Test::new(
            "the_break_opportunities_are_where_words_begin",
            opportunities,
        ),
        Test::new(
            "thai_breaks_between_its_words_as_libthai_finds_them",
            thai_opportunities,
        ),
        Test::new(
            "a_line_wrapped_at_a_soft_hyphen_ends_with_a_hyphen",
            soft_hyphen,
        ),
        Test::new(
            "a_language_of_a_script_written_right_to_left_is_laid_out_so",
            directions,
        ),
        Test::new("a_string_is_escaped_whole_on_its_line", escapes),
        Test::new(
            "a_string_of_the_corpus_is_read_back_whole_with_its_widths",
            corpus_read,
        ),
        Test::new(
            "a_face_the_image_gains_is_a_family_its_context_lists",
            a_face_gained_is_listed,
        ),
        Test::new(
            "every_crate_with_a_catalogue_is_an_app_laid_out_or_shared",
            every_app_listed,
        ),
        Test::new(
            "a_crate_with_a_catalogue_the_list_lacks_is_found",
            an_app_unlisted,
        ),
    ];
    let mut harness = Harness::new(tests);
    // An oracle's run: the image's packages laid out, their faces and their
    // configuration the layout's (`positions/fonts.rs`). Another run lays
    // out nothing the image's faces decide.
    if let Some(root) = recorded::pinned_environment() {
        let configuration = directory.path().join("fonts.conf");
        std::fs::write(
            &configuration,
            fonts::configuration(&root, &directory.path().join("cache"), &[]),
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        harness = harness.environment("FONTCONFIG_FILE", &configuration);
    }
    harness
        .run()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// A golden of this target's.
fn golden_of(language: &str) -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/golden/positions")
        .join(format!("{language}.txt"))
}

/// A label's own Pango context, as GTK makes it for a label of the
/// desktop's: the interface's font set as the session's setting, the
/// label in a window, never shown, so that the theme's style reaches it.
fn label_context() -> pango::Context {
    let settings = gtk::Settings::default().unwrap_or_else(|| panic!("no settings"));
    settings.set_gtk_font_name(Some(&recorded::image().font));
    let label = gtk::Label::new(None);
    let window = gtk::Window::builder().child(&label).build();
    let context = label.create_pango_context();
    window.destroy();
    context
}

/// [`label_context`] for the strings frozen under `name`: their language,
/// and its direction, right to left where the language is written in a
/// script of [`RIGHT_TO_LEFT`] ([`pango::Language::scripts`]), as GTK sets
/// a context's direction from the locale's.
fn context_for(name: &str) -> pango::Context {
    let context = label_context();
    let named = pango::Language::from_string(corpus::language(name));
    if named
        .scripts()
        .iter()
        .any(|script| RIGHT_TO_LEFT.contains(script))
    {
        context.set_base_dir(pango::Direction::Rtl);
    }
    context.set_language(Some(&named));
    context
}

/// Every language's golden, as the corpus's strings are laid out now:
/// the catalogues', and the window tests' own under their own name.
fn goldens() -> BTreeMap<String, String> {
    corpus::fixed()
        .iter()
        .map(|(language, strings)| {
            let text = record::frozen(
                &context_for(language),
                language,
                strings,
                language == BROKEN_BY_DICTIONARY,
            );
            (language.clone(), text)
        })
        .collect()
}

/// The lines of `one` that `other` has not at the same place, counted.
fn differing(one: &str, other: &str) -> usize {
    let lines: Vec<&str> = other.lines().collect();
    one.lines()
        .enumerate()
        .filter(|(at, line)| lines.get(*at) != Some(line))
        .count()
        + lines.len().saturating_sub(one.lines().count())
}

/// The families a label's font map lists with `image`'s faces alone:
/// theirs and Pango's [`GENERIC`] ones.
fn expected_families(image: &recorded::Image) -> BTreeSet<String> {
    recorded::face_families(image)
        .into_iter()
        .chain(GENERIC.iter().map(|family| (*family).to_owned()))
        .collect()
}

/// A record as the data file writes it, of one face of `family`, for the
/// tests of what is read from it.
fn answers_of_one_face(family: &str) -> recorded::Image {
    let written = format!(
        "== asked\nschema 'Adwaita Sans 11'\n== resolved\n\
         Cantarell\t{family}\tRegular\t/usr/share/fonts/f.otf\n\
         == faces\n/usr/share/fonts/f.otf\t{family}\t{}\n\
         == configuration\n10-hinting-slight.conf\t{}\n\
         == packages\nlibharfbuzz0b\t10.2.0-1+b1\nlibpango-1.0-0\t1.56.3-1\n",
        "a".repeat(64),
        "b".repeat(64),
    );
    recorded::image_from(&written, "a test's record")
}

fn a_face_gained_is_listed() {
    assert_eq!(
        expected_families(&answers_of_one_face("Noto Color Emoji")),
        BTreeSet::from(
            [
                "Monospace",
                "Noto Color Emoji",
                "Sans",
                "Serif",
                "System-ui"
            ]
            .map(str::to_owned)
        )
    );
}

fn interface_font() {
    let image = recorded::image();
    let context = label_context();
    let font = context
        .font_description()
        .unwrap_or_else(|| panic!("the label's context has no font"));
    let (family, _) = image
        .font
        .rsplit_once(' ')
        .unwrap_or_else(|| panic!("a font without its size: {}", image.font));
    assert_eq!(
        font.to_string(),
        format!("{family} {ELEVEN_POINTS_IN_PIXELS}")
    );
    // GTK's automatic font rendering: positions left unrounded.
    assert!(!context.is_round_glyph_positions());
    // The image's faces alone: a configuration fontconfig dropped for its
    // fallback would list the machine's every face.
    let map = context
        .font_map()
        .unwrap_or_else(|| panic!("the label's context has no font map"));
    let listed: BTreeSet<String> = map
        .list_families()
        .iter()
        .map(|family| family.name().to_string())
        .collect();
    assert_eq!(listed, expected_families(&image));
    assert_eq!(image.resolved.len(), 3, "{image:?}");
    for (asked, face) in &image.resolved {
        let described = pango::FontDescription::from_string(&format!("{asked} 11"));
        let loaded = context
            .load_font(&described)
            .unwrap_or_else(|| panic!("no face for {asked}"));
        assert_eq!(
            loaded.describe().family().map(|named| named.to_string()),
            Some(face.clone()),
            "{asked} resolves to another face than on the desktop"
        );
    }
}

fn laid_out_as_golden() {
    let goldens = goldens();
    for (language, text) in &goldens {
        // A language's golden is thousands of lines: what differs is said
        // as a count, its lines read in the blessed file's difference.
        golden::held_by(golden_of(language), text, |kept| {
            Some(Judged::Differs(format!(
                "{language}: laid out other than its golden says, {} lines differ",
                differing(text, &String::from_utf8_lossy(kept))
            )))
        });
    }
    // Every golden the directory holds is a language laid out.
    let kept: BTreeSet<String> = std::fs::read_dir(
        golden_of(corpus::ORIGINAL)
            .parent()
            .unwrap_or_else(|| panic!("no directory")),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
    .map(|entry| {
        entry
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
            .file_name()
            .to_string_lossy()
            .trim_end_matches(".txt")
            .to_owned()
    })
    .collect();
    let laid: BTreeSet<String> = goldens.keys().cloned().collect();
    assert_eq!(
        kept, laid,
        "the goldens are of other languages than laid out"
    );
}

fn laid_out_again() {
    let corpus = corpus::fixed();
    let strings = corpus
        .get(corpus::ORIGINAL)
        .unwrap_or_else(|| panic!("no original messages"));
    let first = record::frozen(
        &context_for(corpus::ORIGINAL),
        corpus::ORIGINAL,
        strings,
        true,
    );
    let second = record::frozen(
        &context_for(corpus::ORIGINAL),
        corpus::ORIGINAL,
        strings,
        true,
    );
    assert_eq!(first, second);
}

#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn one_unit_larger() {
    let corpus = corpus::fixed();
    let strings = corpus
        .get(corpus::ORIGINAL)
        .unwrap_or_else(|| panic!("no original messages"));
    let context = context_for(corpus::ORIGINAL);
    let mut font = context
        .font_description()
        .unwrap_or_else(|| panic!("the label's context has no font"));
    font.set_absolute_size(f64::from(font.size() + 1));
    context.set_font_description(&font);
    let larger = record::frozen(&context, corpus::ORIGINAL, strings, false);
    let kept = std::fs::read_to_string(golden_of(corpus::ORIGINAL))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    // The widths of the glyphs change with the size, and with them the
    // positions of every glyph after the first of a string.
    let changed = differing(&larger, &kept);
    println!("one Pango unit larger: {changed} lines of the original's golden differ");
    assert!(
        changed > strings.len() / 2,
        "only {changed} lines of {} strings changed",
        strings.len()
    );
}

fn opportunities() {
    let strings = BTreeMap::from([("Open the file".to_owned(), BTreeSet::new())]);
    let written = record::frozen(&context_for(corpus::ORIGINAL), "test", &strings, true);
    assert!(
        written.lines().any(|line| line == "b 0 5 9"),
        "the words' starts are not the opportunities:\n{written}"
    );
}

fn thai_opportunities() {
    let strings = BTreeMap::from([(
        "\u{e01}\u{e32}\u{e23}\u{e15}\u{e31}\u{e49}\u{e07}\u{e04}\u{e48}\u{e32}".to_owned(),
        BTreeSet::new(),
    )]);
    let written = record::frozen(&context_for("th"), "test", &strings, true);
    // Three words, each of three bytes a character: kan, tang, kha.
    assert!(
        written.lines().any(|line| line == "b 0 9 21"),
        "Thai's words are not its opportunities:\n{written}"
    );
}

fn soft_hyphen() {
    let strings = BTreeMap::from([(
        "Donau\u{ad}dampf\u{ad}schiff\u{ad}fahrt".to_owned(),
        BTreeSet::from([60]),
    )]);
    let written = record::frozen(&context_for("de"), "test", &strings, false);
    let wrapped = written
        .lines()
        .find(|line| line.starts_with("P 60 "))
        .unwrap_or_else(|| panic!("not wrapped at 60 px:\n{written}"));
    assert!(
        wrapped
            .split(' ')
            .skip(2)
            .filter(|line| line.ends_with('-'))
            .count()
            >= 2,
        "no hyphen at the soft hyphens: {wrapped}"
    );
}

fn directions() {
    for (language, direction) in [
        ("ar", pango::Direction::Rtl),
        ("fa", pango::Direction::Rtl),
        ("he", pango::Direction::Rtl),
        ("ug", pango::Direction::Rtl),
        ("de", pango::Direction::Ltr),
        ("th", pango::Direction::Ltr),
    ] {
        assert_eq!(context_for(language).base_dir(), direction, "{language}");
    }
}

fn escapes() {
    let text = " a\\b\tc\u{200f}\n ";
    assert_eq!(
        record::escaped(text),
        "\\u{20}a\\\\b\\tc\\u{200f}\\n\\u{20}"
    );
    assert_eq!(record::unescaped(&record::escaped(text)), text);
}

fn corpus_read() {
    let written = "# a comment\n360,600\t\\u{20}Open\\tthe\\u{ad}file\\\\\n360\tSave\n";
    assert_eq!(
        corpus::strings_in(written, "test"),
        BTreeMap::from([
            (
                " Open\tthe\u{ad}file\\".to_owned(),
                BTreeSet::from([360, 600])
            ),
            ("Save".to_owned(), BTreeSet::from([360])),
        ])
    );
}

fn every_app_listed() {
    let (unlisted, catalogued) = corpus::unlisted();
    assert_eq!(unlisted, Vec::<String>::new());
    assert_eq!(
        catalogued,
        corpus::LISTED,
        "a listed crate has no catalogue"
    );
}

/// The crates directly beneath `crates/` and in places deeper, as the
/// repository's move lays them.
fn an_app_unlisted() {
    for place in ["", "desktop/apps/"] {
        let root = tempfile::tempdir().expect("a directory");
        for (name, catalogue) in [
            ("atomos-calculator", true),
            ("atomos-maps", true),
            ("atomos-quantity-notation", true),
            ("atomos-xml", false),
        ] {
            let directory = root.path().join(format!("{place}{name}"));
            let made = if catalogue { "po" } else { "src" };
            std::fs::create_dir_all(directory.join(made)).expect("a crate's directory");
            std::fs::write(directory.join("Cargo.toml"), "").expect("its manifest");
        }
        assert_eq!(
            corpus::unlisted_in(root.path()),
            (vec!["atomos-maps".to_owned()], 3),
            "beneath crates/{place}"
        );
    }
}
