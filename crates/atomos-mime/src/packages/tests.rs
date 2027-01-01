// SPDX-License-Identifier: Apache-2.0

//! The database compiled from the packages' definitions.

use super::{Flaw, Undefined, compiled, number, string_mask, unescaped};
use crate::cache::read;
use crate::comment::comment;
use crate::database::{Database, Matchlet};

/// A package of `types`, the definitions of its `mime-type` elements.
fn package(types: &str) -> Vec<u8> {
    format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
         <!DOCTYPE mime-info [\n<!ELEMENT mime-info (mime-type)+>\n\
         <!ATTLIST glob weight CDATA \"50\">\n]>\n\
         <mime-info xmlns=\"http://www.freedesktop.org/standards/shared-mime-info\">\n\
         {types}\n</mime-info>\n"
    )
    .into_bytes()
}

/// The database and files compiled from `packages`.
fn compile(packages: &[(&str, &[u8])]) -> (Database, std::collections::BTreeMap<String, Vec<u8>>) {
    let files = compiled(packages).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let database = read(&files["mime.cache"]).expect("its cache reads");
    (database, files)
}

/// The flaw `types` is refused for.
fn flaw(types: &str) -> Flaw {
    match compiled(&[("a.xml", &package(types))]) {
        Err(Undefined::Package { why, .. }) => why,
        other => panic!("{types}: {other:?}"),
    }
}

/// Verifies: each element of a definition is taken in as
/// update-mime-database takes it: globs in lower case unless case-sensitive,
/// weighted, `glob-deleteall` and `magic-deleteall` as their markers,
/// magic, aliases, parents, root elements, icons, treemagic into its own
/// file; elements the specification does not name passed over. Technique:
/// one definition of every element. Oracle: `process_freedesktop_node` in
/// update-mime-database.cpp.
#[test]
fn every_element_of_a_definition_is_taken_in() {
    let (database, files) = compile(&[(
        "a.xml",
        &package(
            "<mime-type type=\"image/svg+xml\">\
               <comment xmlns:f=\"urn:f\" f:note=\"1\">SVG image</comment>\
               <glob pattern=\"*.SVG\" weight=\"60\"/>\
               <glob pattern=\"*.Z\" case-sensitive=\"true\"/>\
               <glob-deleteall/>\
               <magic priority=\"80\"><match type=\"string\" offset=\"0:256\" value=\"&lt;svg\"/></magic>\
               <magic-deleteall/>\
               <treemagic><treematch path=\"x\"/></treemagic>\
               <alias type=\"image/svg\"/>\
               <sub-class-of type=\"application/xml\"/>\
               <root-XML namespaceURI=\"http://www.w3.org/2000/svg\" localName=\"svg\"/>\
               <icon name=\"image-svg\"/>\
               <generic-icon name=\"image-x-generic\"/>\
               <icon/>\
               <unknown/>\
               <other xmlns=\"urn:x\"/>\
             </mime-type>",
        ),
    )]);
    let globs: Vec<(&str, u8, bool)> = database
        .globs()
        .iter()
        .map(|glob| (glob.pattern.as_str(), glob.weight, glob.case_sensitive))
        .collect();
    assert_eq!(
        globs,
        [
            ("*.Z", 50, true),
            ("*.svg", 60, false),
            ("__NOGLOBS__", 0, false)
        ]
    );
    assert_eq!(database.magic().len(), 2);
    assert!(database.magic()[0].deletes());
    assert_eq!(
        database.magic()[1].matchlets,
        [Matchlet {
            offset: 0,
            range: 257,
            word_size: 1,
            value: b"<svg".to_vec(),
            mask: None,
            children: Vec::new(),
        }]
    );
    assert_eq!(database.unaliased("image/svg"), "image/svg+xml");
    assert_eq!(database.parents("image/svg+xml"), ["application/xml"]);
    assert_eq!(
        database.root_type("http://www.w3.org/2000/svg", "svg"),
        Some("image/svg+xml")
    );
    assert_eq!(database.icon("image/svg+xml"), Some("image-svg"));
    assert_eq!(database.generic_icon("image/svg+xml"), "image-x-generic");
    let document = String::from_utf8(files["image/svg+xml.xml"].clone()).expect("UTF-8");
    assert_eq!(
        document,
        "<?xml version=\"1.0\" encoding=\"utf-8\"?>\n\
         <mime-type xmlns=\"http://www.freedesktop.org/standards/shared-mime-info\" type=\"image/svg+xml\">\n  \
         <!--Written by atomos from the packages' definitions. DO NOT EDIT!-->\n  \
         <comment>SVG image</comment>\n  \
         <glob pattern=\"*.SVG\" weight=\"60\"/>\n  \
         <glob pattern=\"*.Z\" case-sensitive=\"true\"/>\n  \
         <glob-deleteall/>\n  \
         <alias type=\"image/svg\"/>\n  \
         <sub-class-of type=\"application/xml\"/>\n  \
         <icon name=\"image-svg\"/>\n  \
         <generic-icon name=\"image-x-generic\"/>\n\
         </mime-type>\n"
    );
    assert_eq!(
        files["treemagic"],
        b"MIME-TreeMagic\0\n[50:image/svg+xml]\n>\"x\"=any\n"
    );
    assert_eq!(files["types"], b"image/svg+xml\n");
}

/// Verifies: every cache compiled reads back: a suffix of 256 characters,
/// the deepest the reader follows the tree down, compiled and read; one
/// longer refused at compiling (each wrong definition's test). Technique:
/// boundary of the suffix's length. Oracle: the cache read back.
#[test]
fn a_suffix_as_long_as_the_reader_follows_reads_back() {
    let suffix = "a".repeat(256);
    let (database, _) = compile(&[(
        "a.xml",
        &package(&format!(
            "<mime-type type=\"application/x-long\"><glob pattern=\"*{suffix}\"/></mime-type>"
        )),
    )]);
    assert_eq!(
        database.guess(Some(&format!("b{suffix}")), None),
        "application/x-long"
    );
}

/// Verifies: the volumes' tree magic is written as update-mime-database
/// writes its `treemagic` file: the header, the rules by priority, highest
/// first, then by media and subtype, each match's depth, path, kind, flags
/// and type, nested matches below their parent; and with no rule, the header
/// alone. Technique: rules of each priority order and every attribute of a
/// match. Oracle: `write_tree_magic` and `cmp_tree_magic` in
/// update-mime-database.cpp.
#[test]
fn tree_magic_is_written_as_update_mime_database_writes_it() {
    let (_, files) = compile(&[(
        "a.xml",
        &package(
            "<mime-type type=\"x-content/video-dvd\">\
               <treemagic priority=\"60\">\
                 <treematch path=\"VIDEO_TS\" type=\"directory\" non-empty=\"true\">\
                   <treematch path=\"VIDEO_TS/VIDEO_TS.IFO\" type=\"file\" match-case=\"true\"/>\
                 </treematch>\
                 <treematch path=\"autorun\" type=\"file\" executable=\"true\" mimetype=\"application/x-executable\"/>\
                 <treematch path=\"x\" type=\"link\"/>\
               </treemagic>\
             </mime-type>\
             <mime-type type=\"x-content/audio-cdda\"><treemagic priority=\"60\"><treematch path=\"a\"/></treemagic></mime-type>\
             <mime-type type=\"x-content/blank-cd\"><treemagic priority=\"80\"/></mime-type>",
        ),
    )]);
    assert_eq!(
        String::from_utf8_lossy(&files["treemagic"]),
        "MIME-TreeMagic\0\n\
         [80:x-content/blank-cd]\n\
         [60:x-content/audio-cdda]\n\
         >\"a\"=any\n\
         [60:x-content/video-dvd]\n\
         >\"VIDEO_TS\"=directory,non-empty\n\
         1>\"VIDEO_TS/VIDEO_TS.IFO\"=file,match-case\n\
         >\"autorun\"=file,executable,application/x-executable\n\
         >\"x\"=link\n"
    );
    let (_, none) = compile(&[("a.xml", &package("<mime-type type=\"application/b\"/>"))]);
    assert_eq!(none["treemagic"], b"MIME-TreeMagic\0\n");
}

/// Verifies: packages are read in their names' order, `Override.xml`
/// last, a later one's comment of a language replacing an earlier one's, an
/// alias and an icon the later one's, globs and parents added; files not
/// ending `.xml` passed over. Technique: three packages that give one type
/// differently. Oracle: `scan_source_dir` and `remove_old`.
#[test]
fn packages_are_read_in_order_and_the_later_replaces_what_it_gives_once() {
    let first = package(
        "<mime-type type=\"text/x-note\"><comment>Note</comment>\
         <comment xml:lang=\"de\">Notiz</comment><glob pattern=\"*.note\"/>\
         <icon name=\"one\"/><alias type=\"text/x-old\"/></mime-type>",
    );
    let second = package(
        "<mime-type type=\"text/x-note\"><comment xml:lang=\"de\">Vermerk &amp; Notiz</comment>\
         <glob pattern=\"*.nt\"/><icon name=\"two\"/></mime-type>\
         <mime-type type=\"text/x-other\"><alias type=\"text/x-old\"/></mime-type>",
    );
    let last = package("<mime-type type=\"text/x-note\"><comment>A note</comment></mime-type>");
    let (database, files) = compile(&[
        ("Override.xml", &last),
        ("b.xml", &second),
        ("a.xml", &first),
        ("README", b"not a package"),
    ]);
    assert_eq!(database.icon("text/x-note"), Some("two"));
    assert_eq!(database.unaliased("text/x-old"), "text/x-other");
    assert_eq!(database.guess(Some("x.nt"), None), "text/x-note");
    assert_eq!(database.guess(Some("x.note"), None), "text/x-note");
    let document = &files["text/x-note.xml"];
    assert_eq!(
        comment(document, &["de"]).expect("read").as_deref(),
        Some("Vermerk & Notiz")
    );
    assert_eq!(
        comment(document, &[]).expect("read").as_deref(),
        Some("A note")
    );
    assert!(String::from_utf8_lossy(document).contains("Vermerk &amp; Notiz"));
    assert_eq!(
        database.types().collect::<Vec<_>>(),
        ["text/x-note", "text/x-other"]
    );
}

/// Verifies: a match's value and mask are read as update-mime-database
/// reads them: a string's escapes, a number of base 16, 8 or 10 at its
/// type's width and byte order, a string's mask of hexadecimal digits from
/// its first byte; nested matches as children. Technique: one of each type
/// and the boundaries of width. Oracle: `parse_value`, `getstr` and
/// `parse_string_mask`.
#[test]
fn a_match_s_value_and_mask_are_read_as_update_mime_database_reads_them() {
    assert_eq!(number("0x1f8b", 2, true), Some(vec![0x1f, 0x8b]));
    assert_eq!(number("0X1F8B", 2, false), Some(vec![0x8b, 0x1f]));
    assert_eq!(number("0777", 2, true), Some(vec![0x01, 0xff]));
    assert_eq!(number("4294967295", 4, true), Some(vec![0xff; 4]));
    assert_eq!(number("0", 1, true), Some(vec![0]));
    for refused in ["256", "0x", "08", "-1", "1e3", "", "+5"] {
        assert_eq!(number(refused, 1, true), None, "{refused}");
    }
    assert_eq!(number("4294967296", 4, true), None);
    assert_eq!(
        unescaped("a\\n\\r\\b\\t\\f\\v\\0\\101\\1234\\x41\\x4g\\xz\\q\\"),
        b"a\n\r\x08\t\x0c\x0b\0A\x534A\x04gxzq".to_vec()
    );
    assert_eq!(string_mask("0xff0f", 3), Some(vec![0xff, 0x0f, 0]));
    assert_eq!(string_mask("0xf", 2), Some(vec![0xf0, 0]));
    assert_eq!(string_mask("0xfff", 1), None);
    assert_eq!(string_mask("ff", 1), None);
    assert_eq!(string_mask("0xg", 1), None);
    let (database, _) = compile(&[(
        "a.xml",
        &package(
            "<mime-type type=\"application/x-a\"><magic><match type=\"host16\" offset=\"2\" value=\"0x0107\" mask=\"0xff00\">\
               <match type=\"little32\" offset=\"4\" value=\"1\"/>\
               <match type=\"byte\" offset=\"8\" value=\"7\"/></match>\
               <match type=\"big32\" offset=\"0\" value=\"0\"/>\
               <match type=\"string\" offset=\"0\" value=\"ab\" mask=\"0xff\"/>\
               <match type=\"big16\" offset=\"0\" value=\"0x0102\"/>\
               <match type=\"little16\" offset=\"0\" value=\"0x0102\"/>\
               <match type=\"host32\" offset=\"0\" value=\"0x01020304\"/></magic></mime-type>",
        ),
    )]);
    let matchlets = &database.magic()[0].matchlets;
    assert_eq!(matchlets[0].word_size, 2);
    assert_eq!(matchlets[0].value, [1, 7]);
    assert_eq!(matchlets[0].mask.as_deref(), Some(&[0xff, 0][..]));
    assert_eq!(matchlets[0].children[0].value, [1, 0, 0, 0]);
    assert_eq!(matchlets[0].children[1].value, [7]);
    assert_eq!(matchlets[1].value, [0; 4]);
    assert_eq!(matchlets[2].mask.as_deref(), Some(&[0xff, 0][..]));
    assert_eq!(
        (matchlets[3].value.as_slice(), matchlets[3].word_size),
        (&[1, 2][..], 1)
    );
    assert_eq!(
        (matchlets[4].value.as_slice(), matchlets[4].word_size),
        (&[2, 1][..], 1)
    );
    assert_eq!(
        (matchlets[5].value.as_slice(), matchlets[5].word_size),
        (&[1, 2, 3, 4][..], 4)
    );
}

/// Verifies: a definition update-mime-database refuses or passes over
/// stops the compilation, naming its package and its place. Technique: error
/// guessing, one class per flaw. Oracle: update-mime-database's errors and
/// warnings.
#[test]
fn a_definition_that_is_wrong_is_refused_at_its_place() {
    let refused = compiled(&[("broken.xml", b"<mime-info")]).expect_err("refused");
    let said = atomos_error::said(&refused);
    assert_eq!(
        said,
        "the MIME package broken.xml, at line 1, column 1: a start tag is not closed before the \
         document ends"
    );
    assert!(matches!(
        compiled(&[("broken.xml", b"<mime-info")]),
        Err(Undefined::Package {
            why: Flaw::Unread(_),
            ..
        })
    ));
    assert!(matches!(
        compiled(&[("a.xml", b"<other/>")]),
        Err(Undefined::Package { why: Flaw::Rooted(name), .. }) if name == "other"
    ));
    assert_eq!(
        Undefined::Large.to_string(),
        "the MIME cache would be larger than the 4 GiB its offsets reach"
    );
}

/// Whether a flaw is the one a case wants.
type Wanted = fn(&Flaw) -> bool;

/// The wrong definitions, each the types of a package, and the flaw each
/// is refused by.
const WRONG: [(&str, Wanted); 28] = [
    ("<comment/>", |why| {
        matches!(
            why,
            Flaw::Unexpected {
                wanted: "a mime-type",
                ..
            }
        )
    }),
    ("<mime-type/>", |why| {
        matches!(
            why,
            Flaw::Missing {
                attribute: "type",
                ..
            }
        )
    }),
    (
        "<mime-type type=\"plain\"/>",
        |why| matches!(why, Flaw::Named(name) if name == "plain"),
    ),
    ("<mime-type type=\"application/b/c\"/>", |why| {
        matches!(why, Flaw::Named(_))
    }),
    (
        "<mime-type type=\"application/b\"><glob/></mime-type>",
        |why| {
            matches!(
                why,
                Flaw::Missing {
                    attribute: "pattern",
                    ..
                }
            )
        },
    ),
    (
        "<mime-type type=\"application/b\"><glob pattern=\"*\"/></mime-type>",
        |why| matches!(why, Flaw::Everything),
    ),
    (
        "<mime-type type=\"application/b\"><glob pattern=\"*.a\" weight=\"101\"/></mime-type>",
        |why| matches!(why, Flaw::Weighed { what: "weight", .. }),
    ),
    (
        "<mime-type type=\"application/b\"><glob pattern=\"*.a\" weight=\"+5\"/></mime-type>",
        |why| matches!(why, Flaw::Weighed { .. }),
    ),
    (
        "<mime-type type=\"application/b\"><magic priority=\"x\"/></mime-type>",
        |why| {
            matches!(
                why,
                Flaw::Weighed {
                    what: "priority",
                    ..
                }
            )
        },
    ),
    (
        "<mime-type type=\"application/b\"><magic/></mime-type>",
        |why| matches!(why, Flaw::Incomplete),
    ),
    (
        "<mime-type type=\"application/b\"><magic><glob/></magic></mime-type>",
        |why| {
            matches!(
                why,
                Flaw::Unexpected {
                    wanted: "a match",
                    ..
                }
            )
        },
    ),
    (
        "<mime-type type=\"application/b\"><magic><match type=\"string\" offset=\"5:4\" value=\"a\"/></magic></mime-type>",
        |why| matches!(why, Flaw::Offset(_)),
    ),
    (
        "<mime-type type=\"application/b\"><magic><match type=\"string\" offset=\"x\" value=\"a\"/></magic></mime-type>",
        |why| matches!(why, Flaw::Offset(_)),
    ),
    (
        "<mime-type type=\"application/b\"><magic><match type=\"word\" offset=\"0\" value=\"a\"/></magic></mime-type>",
        |why| matches!(why, Flaw::Kind(kind) if kind == "word"),
    ),
    (
        "<mime-type type=\"application/b\"><magic><match type=\"byte\" offset=\"0\" value=\"256\"/></magic></mime-type>",
        |why| matches!(why, Flaw::Number { what: "value", .. }),
    ),
    (
        "<mime-type type=\"application/b\"><magic><match type=\"byte\" offset=\"0\" value=\"1\" mask=\"0x100\"/></magic></mime-type>",
        |why| matches!(why, Flaw::Number { what: "mask", .. }),
    ),
    (
        "<mime-type type=\"application/b\"><magic><match type=\"string\" offset=\"0\" value=\"a\" mask=\"0xfff\"/></magic></mime-type>",
        |why| matches!(why, Flaw::Mask(_)),
    ),
    (
        "<mime-type type=\"application/b\"><alias type=\"plain\"/></mime-type>",
        |why| matches!(why, Flaw::Named(_)),
    ),
    (
        "<mime-type type=\"application/b\"><root-XML namespaceURI=\"\" localName=\"\"/></mime-type>",
        |why| matches!(why, Flaw::RootElement { .. }),
    ),
    (
        "<mime-type type=\"application/b\"><treemagic><match/></treemagic></mime-type>",
        |why| {
            matches!(
                why,
                Flaw::Unexpected {
                    wanted: "a treematch",
                    ..
                }
            )
        },
    ),
    (
        "<mime-type type=\"application/b\"><treemagic><treematch/></treemagic></mime-type>",
        |why| {
            matches!(
                why,
                Flaw::Missing {
                    attribute: "path",
                    ..
                }
            )
        },
    ),
    (
        "<mime-type type=\"application/b\"><treemagic><treematch path=\"a\" type=\"any\"/></treemagic></mime-type>",
        |why| matches!(why, Flaw::Volume { what: "type", .. }),
    ),
    (
        "<mime-type type=\"application/b\"><treemagic><treematch path=\"a&#10;[1:x/y]\"/></treemagic></mime-type>",
        |why| matches!(why, Flaw::Volume { what: "path", .. }),
    ),
    (
        "<mime-type type=\"packages/b\"/>",
        |why| matches!(why, Flaw::Media(name) if name == "packages/b"),
    ),
    (
        "<mime-type type=\"application/b\"><treemagic><treematch path=\"a\" mimetype=\"x/y,x/z\"/></treemagic></mime-type>",
        |why| {
            matches!(
                why,
                Flaw::Volume {
                    what: "mimetype",
                    ..
                }
            )
        },
    ),
    ("<mime-type type=\"../b\"/>", |why| {
        matches!(why, Flaw::Named(_))
    }),
    (
        concat!(
            "<mime-type type=\"application/b\"><glob pattern=\"*.",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "\"/></mime-type>"
        ),
        |why| matches!(why, Flaw::Long(_)),
    ),
    (
        "<mime-type type=\"application/b\"><treemagic priority=\"101\"/></mime-type>",
        |why| {
            matches!(
                why,
                Flaw::Weighed {
                    what: "priority",
                    ..
                }
            )
        },
    ),
];

/// Verifies: each wrong definition is refused by the flaw that names what
/// is wrong with it. Technique: error guessing, one class per flaw. Oracle:
/// update-mime-database's errors and warnings.
#[test]
fn each_wrong_definition_is_refused_by_its_own_flaw() {
    for (types, wanted) in WRONG {
        let why = flaw(types);
        assert!(wanted(&why), "{types}: {why:?}");
        assert_ne!(why.to_string(), "");
    }
    assert!(matches!(
        flaw(
            "<mime-type type=\"application/b\"><root-XML namespaceURI=\"a b\" localName=\"x\"/></mime-type>"
        ),
        Flaw::RootElement { .. }
    ));
    assert!(matches!(
        flaw("<mime-type type=\"application/b\"><root-XML localName=\"x\"/></mime-type>"),
        Flaw::Missing {
            attribute: "namespaceURI",
            ..
        }
    ));
}
