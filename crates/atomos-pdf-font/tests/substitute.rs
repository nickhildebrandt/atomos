// SPDX-License-Identifier: Apache-2.0

//! The choice of a substitute face among the machine's fonts (decision 0254
//! section 5), through the crate's public interface, on faces the tests
//! write into a directory of their own: never the machine's
//! `/usr/share/fonts`, whose faces differ from machine to machine.
//!
//! A face here is a font file written by the tests' one SFNT writer
//! (`common/sfnt.rs`), laid out as ISO/IEC 14496-22 sections 4.5 and 4.6
//! lay out a font and a collection.

mod common;

use atomos_pdf_font::substitute::{EMBOLDENING_PER_300, Request, Script, Synthesis, SystemFonts};
use proptest::prelude::*;
use skrifa::MetadataProvider;
use skrifa::raw::FontRef;

use common::sfnt::{Design, collection_file, font_file};
use common::{directory, write};

/// A request for `script` in a regular sans-serif style.
fn request(script: Script) -> Request {
    Request {
        script,
        serif: false,
        monospace: false,
        weight: 400,
        italic: false,
        names: Vec::new(),
    }
}

/// The characters of every script's samples: a face of the Han scripts
/// covers kana, hangul and both forms of the ideographs alike, so that
/// only its region tells it apart.
fn han() -> Vec<char> {
    [
        Script::Japanese,
        Script::Korean,
        Script::ChineseSimplified,
        Script::ChineseTraditional,
    ]
    .iter()
    .flat_map(|script| script.samples().iter().copied())
    .collect()
}

/// Verifies: REQ-PDF-42. Technique: partition. Oracle: specification (a face
/// is chosen only among those that cover the request's script, so each
/// script's request finds the one face of it).
#[test]
fn each_script_finds_the_face_made_for_it() {
    let fonts = directory();
    let alphabetic = [
        (Script::Latin, "Test Latin"),
        (Script::Greek, "Test Greek"),
        (Script::Cyrillic, "Test Cyrillic"),
        (Script::Hebrew, "Test Hebrew"),
        (Script::Arabic, "Test Arabic"),
        (Script::Devanagari, "Test Devanagari"),
        (Script::Thai, "Test Thai"),
    ];
    for (script, family) in alphabetic {
        let design = Design::new(family, script.samples());
        write(fonts.path(), &format!("{family}.ttf"), &font_file(&design));
    }
    let system = SystemFonts::read(fonts.path());
    assert_eq!(system.faces(), alphabetic.len());
    assert_eq!(system.unreadable(), 0);
    for (script, family) in alphabetic {
        let face = system.find(&request(script)).unwrap();
        assert_eq!(face.family, family, "{script:?}");
        assert_eq!(face.index, 0);
        assert_eq!(face.weight, 400);
        assert!(!face.italic);
    }
    for script in [Script::Japanese, Script::Korean] {
        assert!(system.find(&request(script)).is_none(), "{script:?}");
    }
}

/// Verifies: REQ-PDF-42. Technique: partition. Oracle: specification (a Han
/// text is drawn in its region's forms: a face whose family names the region,
/// else whose one CJK code page does, is taken before the others that cover
/// the same characters).
#[test]
fn a_han_text_is_drawn_by_the_face_of_its_region() {
    let fonts = directory();
    let regions = [
        (Script::Japanese, "Test Sans CJK JP"),
        (Script::Korean, "Test Sans CJK KR"),
        (Script::ChineseSimplified, "Test Sans CJK SC"),
        (Script::ChineseTraditional, "Test Sans CJK TC"),
    ];
    let designs: Vec<Design> = regions
        .iter()
        .map(|(_, family)| Design::new(family, &han()))
        .collect();
    write(fonts.path(), "cjk.ttc", &collection_file(&designs));
    let system = SystemFonts::read(fonts.path());
    assert_eq!(system.faces(), 4);
    for (place, (script, family)) in regions.iter().enumerate() {
        let face = system.find(&request(*script)).unwrap();
        assert_eq!(face.family, *family);
        assert_eq!(face.index, u32::try_from(place).unwrap());
        let data = std::fs::read(&face.path).unwrap();
        let font = FontRef::from_index(&data, face.index).unwrap();
        assert!(font.charmap().map(script.sample()).is_some());
    }
    let unnamed = directory();
    let mut traditional = Design::new("Fallback A", &han());
    traditional.code_pages = 1 << 20;
    let mut japanese = Design::new("Fallback B", &han());
    japanese.code_pages = 1 << 17;
    write(unnamed.path(), "a.ttf", &font_file(&traditional));
    write(unnamed.path(), "b.ttf", &font_file(&japanese));
    let system = SystemFonts::read(unnamed.path());
    let face = system.find(&request(Script::Japanese)).unwrap();
    assert_eq!(face.family, "Fallback B");
    let face = system.find(&request(Script::ChineseTraditional)).unwrap();
    assert_eq!(face.family, "Fallback A");
}

/// Verifies: REQ-PDF-42, REQ-PDF-43. Technique: partition. Oracle: specification
/// (a style the machine has is taken as it is; one it lacks is taken from the
/// nearest face, and the display list adds what that face lacks).
#[test]
fn a_style_present_is_taken_and_one_absent_is_synthesised() {
    let latin = Script::Latin.samples();
    let styles = [(400, false), (700, false), (400, true), (700, true)];
    let all = directory();
    for (weight, italic) in styles {
        let design = Design::new("Test Sans", latin).styled(weight, italic);
        write(
            all.path(),
            &format!("{weight}-{italic}.ttf"),
            &font_file(&design),
        );
    }
    let system = SystemFonts::read(all.path());
    for (weight, italic) in styles {
        let wanted = Request {
            weight,
            italic,
            ..request(Script::Latin)
        };
        let face = system.find(&wanted).unwrap();
        assert_eq!((face.weight, face.italic), (weight, italic));
        assert!(Synthesis::for_face(&wanted, &face).is_none());
    }
    let upright = directory();
    let design = Design::new("Test Sans", latin);
    write(upright.path(), "regular.ttf", &font_file(&design));
    write(
        upright.path(),
        "light.ttf",
        &font_file(&design.clone().styled(300, false)),
    );
    let system = SystemFonts::read(upright.path());
    let bold_italic = Request {
        weight: 700,
        italic: true,
        ..request(Script::Latin)
    };
    let face = system.find(&bold_italic).unwrap();
    assert_eq!((face.weight, face.italic), (400, false));
    let synthesis = Synthesis::for_face(&bold_italic, &face);
    assert!((synthesis.embolden - EMBOLDENING_PER_300).abs() < 1e-3);
    assert!(synthesis.shear > 0.0);
}

/// Verifies: REQ-PDF-42. Technique: decision-table. Oracle: specification (a
/// face one of the document's names names is taken before any other; without
/// one, the face of the font's class).
#[test]
fn a_face_the_document_names_is_taken_before_its_class() {
    let fonts = directory();
    let latin = Script::Latin.samples();
    write(
        fonts.path(),
        "alpha.ttf",
        &font_file(&Design::new("Alpha Sans", latin)),
    );
    write(
        fonts.path(),
        "beta.ttf",
        &font_file(
            &Design::new("Beta Serif", latin)
                .serifed()
                .named("BetaSerif-Regular"),
        ),
    );
    let system = SystemFonts::read(fonts.path());
    let named = |names: &[&str]| Request {
        names: names.iter().map(|name| (*name).to_owned()).collect(),
        ..request(Script::Latin)
    };
    for names in [
        &["Beta Serif"][..],
        &["BetaSerif-Bold"],
        &["BetaSerif,Bold"],
        &["Gamma", "BetaSerif-Regular"],
    ] {
        assert_eq!(
            system.find(&named(names)).unwrap().family,
            "Beta Serif",
            "{names:?}"
        );
    }
    for names in [&["Gamma"][..], &[], &["-"]] {
        assert_eq!(
            system.find(&named(names)).unwrap().family,
            "Alpha Sans",
            "{names:?}"
        );
    }
    let serif = Request {
        serif: true,
        ..request(Script::Latin)
    };
    assert_eq!(system.find(&serif).unwrap().family, "Beta Serif");
}

/// Verifies: REQ-PDF-42. Technique: partition. Oracle: specification (the
/// characters a text shows beyond its script's samples decide among the faces
/// of the script: one that maps them all is taken first).
#[test]
fn a_face_that_maps_every_character_of_the_text_is_taken_first() {
    let fonts = directory();
    let latin = Script::Latin.samples();
    let mut wide = latin.to_vec();
    wide.push('\u{142}');
    write(
        fonts.path(),
        "a.ttf",
        &font_file(&Design::new("Basic", latin)),
    );
    write(
        fonts.path(),
        "b.ttf",
        &font_file(&Design::new("Wide", &wide)),
    );
    let system = SystemFonts::read(fonts.path());
    let latin = request(Script::Latin);
    assert_eq!(system.find(&latin).unwrap().family, "Basic");
    assert_eq!(
        system.find_covering(&latin, &['\u{142}']).unwrap().family,
        "Wide"
    );
    assert_eq!(
        system.find_covering(&latin, &['\u{E9}']).unwrap().family,
        "Basic"
    );
    assert_eq!(
        system.find_covering(&latin, &['\u{4E2D}']).unwrap().family,
        "Basic"
    );
}

/// Verifies: REQ-PDF-42. Technique: partition. Oracle: specification (faces
/// alike in every respect are taken in the order of their paths; the same
/// directory gives the same face every time).
#[test]
fn faces_alike_are_taken_in_the_order_of_their_paths() {
    let fonts = directory();
    let latin = Script::Latin.samples();
    write(
        fonts.path(),
        "b/z.ttf",
        &font_file(&Design::new("Second", latin)),
    );
    write(
        fonts.path(),
        "a.ttf",
        &font_file(&Design::new("First", latin)),
    );
    for _ in 0..3 {
        let system = SystemFonts::read(fonts.path());
        assert_eq!(
            system.find(&request(Script::Latin)).unwrap().family,
            "First"
        );
    }
}

/// Verifies: REQ-PDF-42. Technique: partition. Oracle: specification (a file
/// that holds no readable face is counted and passed over; a file without a
/// font's extension is not read; with no directory there is no face).
#[test]
fn a_file_without_a_readable_face_is_counted_and_passed_over() {
    let fonts = directory();
    let latin = Script::Latin.samples();
    write(
        fonts.path(),
        "good.otf",
        &font_file(&Design::new("Good", latin)),
    );
    write(
        fonts.path(),
        "broken.ttf",
        b"\x00\x01\x00\x00 not a font at all",
    );
    write(
        fonts.path(),
        "collection.TTC",
        b"ttcf\x00\x01\x00\x00\x00\x00\x00\x00",
    );
    write(
        fonts.path(),
        "notes.txt",
        &font_file(&Design::new("Notes", latin)),
    );
    let system = SystemFonts::read(fonts.path());
    assert_eq!(system.faces(), 1);
    assert_eq!(system.unreadable(), 2);
    assert_eq!(system.find(&request(Script::Latin)).unwrap().family, "Good");
    let empty = SystemFonts::empty();
    assert_eq!((empty.faces(), empty.unreadable()), (0, 0));
    assert!(empty.find(&request(Script::Latin)).is_none());
    let missing = SystemFonts::read(&fonts.path().join("missing"));
    assert_eq!(missing.faces(), 0);
}

/// Verifies: REQ-IMAGE-360. Technique: partition. Oracle: specification (a
/// project's font laid in `project/` below the machine's fonts is in the
/// index beside a package's and found by its family; the index takes a file
/// for a font by the font reader's one list of endings, in any case, which a
/// project's font is named by too, and by nothing else).
#[test]
fn a_project_s_font_below_the_machine_s_fonts_is_found_by_its_family() {
    let fonts = directory();
    let latin = Script::Latin.samples();
    write(
        fonts.path(),
        "truetype/dejavu/Package.ttf",
        &font_file(&Design::new("Package Sans", latin)),
    );
    let families = ["Acme Ttf", "Acme Otf", "Acme Ttc", "Acme Otc"];
    for (extension, family) in atomos_font::EXTENSIONS.iter().zip(families) {
        let design = Design::new(family, latin);
        let bytes = if extension.ends_with('c') {
            collection_file(&[design])
        } else {
            font_file(&design)
        };
        let name = format!("project/Acme.{}", extension.to_ascii_uppercase());
        write(fonts.path(), &name, &bytes);
    }
    write(
        fonts.path(),
        "project/Acme.woff2",
        &font_file(&Design::new("Acme Woff", latin)),
    );
    let system = SystemFonts::read(fonts.path());
    // The package's face and one of each ending; the WOFF file not read.
    assert_eq!(
        (system.faces(), system.unreadable()),
        (1 + atomos_font::EXTENSIONS.len(), 0)
    );
    let named = |name: &str| Request {
        names: vec![name.to_owned()],
        ..request(Script::Latin)
    };
    for family in families {
        assert_eq!(system.find(&named(family)).unwrap().family, family);
    }
}

/// Verifies: REQ-PDF-42. Technique: partition. Oracle: specification
/// (decision 0254 section 4: the helper reads the fonts' directory alone, so
/// a link out of it is never followed; one within it is).
#[test]
fn a_link_is_followed_only_within_the_directory() {
    let outside = directory();
    let fonts = directory();
    let latin = Script::Latin.samples();
    let foreign = write(
        outside.path(),
        "foreign.ttf",
        &font_file(&Design::new("Foreign", latin)),
    );
    let own = write(
        fonts.path(),
        "own.ttf",
        &font_file(&Design::new("Own", latin)),
    );
    std::os::unix::fs::symlink(&foreign, fonts.path().join("foreign.ttf")).unwrap();
    std::os::unix::fs::symlink(&own, fonts.path().join("again.ttf")).unwrap();
    std::os::unix::fs::symlink(outside.path(), fonts.path().join("elsewhere")).unwrap();
    std::os::unix::fs::symlink(
        fonts.path().join("missing.ttf"),
        fonts.path().join("dangling.ttf"),
    )
    .unwrap();
    let system = SystemFonts::read(fonts.path());
    assert_eq!(system.faces(), 2);
    assert_eq!(system.unreadable(), 0);
    assert_eq!(system.find(&request(Script::Latin)).unwrap().family, "Own");
}

/// Verifies: REQ-PDF-42. Technique: boundary. Oracle: specification (the
/// walk reads eight directories deep, as `SystemFonts::read` states, and
/// no deeper).
#[test]
fn a_face_deeper_than_eight_directories_is_not_read() {
    let fonts = directory();
    let latin = Script::Latin.samples();
    write(
        fonts.path(),
        "1/2/3/4/5/6/7/8/deep.ttf",
        &font_file(&Design::new("Deep", latin)),
    );
    write(
        fonts.path(),
        "1/2/3/4/5/6/7/8/9/deeper.ttf",
        &font_file(&Design::new("Deeper", latin)),
    );
    let system = SystemFonts::read(fonts.path());
    assert_eq!(system.faces(), 1);
    assert_eq!(system.find(&request(Script::Latin)).unwrap().family, "Deep");
}

/// Verifies: REQ-PDF-46. Technique: boundary. Oracle: specification (the
/// walk reads at most 16,384 font files, as `SystemFonts::read` states).
#[test]
fn the_walk_reads_at_most_sixteen_thousand_three_hundred_and_eighty_four_files() {
    const MOST_FILES: usize = 16_384;
    let fonts = directory();
    for place in 0..=MOST_FILES {
        std::fs::write(fonts.path().join(format!("{place:05}.ttf")), b"").unwrap();
    }
    let system = SystemFonts::read(fonts.path());
    assert_eq!(system.faces(), 0);
    assert_eq!(system.unreadable(), MOST_FILES);
}

/// Verifies: REQ-PDF-42, REQ-PDF-46. Technique: partition. Oracle:
/// specification (decision 0254 section 1: the choice among the
/// candidates weighs the coverage the index read and reads no file, so
/// files gone or changed since the index read them are chosen as the
/// index knows them; the one that covers the text is taken, wherever it
/// lies among the candidates).
#[test]
fn the_choice_weighs_the_index_s_coverage_and_reads_no_file() {
    let fonts = directory();
    let latin = Script::Latin.samples();
    let mut wide = latin.to_vec();
    wide.push('\u{142}');
    let gone = write(
        fonts.path(),
        "a.ttf",
        &font_file(&Design::new("Gone", latin)),
    );
    let changed = write(
        fonts.path(),
        "b.ttf",
        &font_file(&Design::new("Changed", latin)),
    );
    let covering = write(
        fonts.path(),
        "c.ttf",
        &font_file(&Design::new("Covering", &wide)),
    );
    let system = SystemFonts::read(fonts.path());
    assert_eq!(system.faces(), 3);
    std::fs::remove_file(&gone).unwrap();
    std::fs::write(&changed, b"no font any more").unwrap();
    std::fs::remove_file(&covering).unwrap();
    let latin = request(Script::Latin);
    let face = system.find_covering(&latin, &['A']).unwrap();
    assert_eq!((face.family.as_str(), face.path), ("Gone", gone));
    let face = system.find_covering(&latin, &['A', '\u{142}']).unwrap();
    assert_eq!((face.family.as_str(), face.path), ("Covering", covering));
    let face = system.find_covering(&latin, &['\u{4E2D}']).unwrap();
    assert_eq!(face.family, "Gone");
}

/// Verifies: REQ-PDF-46. Technique: partition. Oracle: specification (a
/// font file that cannot be opened holds no readable face: it is counted
/// and passed over).
#[test]
fn a_font_file_that_cannot_be_opened_is_counted_and_passed_over() {
    use std::os::unix::fs::PermissionsExt;
    let fonts = directory();
    let latin = Script::Latin.samples();
    write(
        fonts.path(),
        "good.ttf",
        &font_file(&Design::new("Good", latin)),
    );
    let closed = write(fonts.path(), "closed.ttf", b"no font");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the font file this test wrote, closed to provoke"
    )]
    std::fs::set_permissions(&closed, std::fs::Permissions::from_mode(0o000)).unwrap();
    let system = SystemFonts::read(fonts.path());
    assert_eq!((system.faces(), system.unreadable()), (1, 1));
    assert_eq!(system.find(&request(Script::Latin)).unwrap().family, "Good");
}

/// Verifies: REQ-PDF-42. Technique: partition. Oracle: specification (a Han
/// face whose region nothing tells may be of the request's region, so it
/// comes before a face of another region, and after one of its own).
#[test]
fn a_han_face_of_no_region_comes_before_one_of_another_region() {
    let fonts = directory();
    write(
        fonts.path(),
        "a.ttf",
        &font_file(&Design::new("Test Sans CJK JP", &han())),
    );
    write(
        fonts.path(),
        "b.ttf",
        &font_file(&Design::new("Plain Han", &han())),
    );
    let system = SystemFonts::read(fonts.path());
    assert_eq!(
        system.find(&request(Script::Korean)).unwrap().family,
        "Plain Han"
    );
    assert_eq!(
        system.find(&request(Script::Japanese)).unwrap().family,
        "Test Sans CJK JP"
    );
}

/// Verifies: REQ-PDF-46. Technique: partition. Oracle: specification (the
/// machine's fonts show their directory, and their index once it is read).
#[test]
fn the_machine_s_fonts_show_their_directory_and_their_index_once_read() {
    let fonts = directory();
    let system = SystemFonts::read(fonts.path());
    let unread = format!("{system:?}");
    assert!(unread.starts_with("SystemFonts {"), "{unread}");
    assert!(unread.contains(&format!("{:?}", fonts.path())), "{unread}");
    assert!(unread.contains("index: None"), "{unread}");
    assert_eq!(system.faces(), 0);
    let read = format!("{system:?}");
    assert!(read.contains("index: Some(Index"), "{read}");
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-PDF-46. Technique: property. Oracle: invariant (any
    /// bytes as a font file -- after a font's or a collection's first bytes,
    /// or none -- are read without a panic, and a file that yields no face is
    /// counted).
    #[test]
    fn any_bytes_as_a_font_file_are_read_without_a_panic(
        prefix in prop_oneof![
            Just(Vec::new()),
            Just(b"\x00\x01\x00\x00".to_vec()),
            Just(b"OTTO".to_vec()),
            Just(b"ttcf\x00\x01\x00\x00\x00\x00\x00\x01".to_vec()),
        ],
        rest in proptest::collection::vec(any::<u8>(), 0..512),
    ) {
        let fonts = directory();
        write(fonts.path(), "any.ttf", &[prefix, rest].concat());
        let system = SystemFonts::read(fonts.path());
        prop_assert!(system.faces() + system.unreadable() >= 1);
        let _ = system.find(&request(Script::Latin));
    }
}
