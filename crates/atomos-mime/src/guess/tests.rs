// SPDX-License-Identifier: Apache-2.0

//! A file's type guessed by its name, then its content, in the
//! specification's order.

use proptest::prelude::*;

use super::{bracket, fnmatch, is_text, swapped};
use crate::database::{Database, Glob, Magic, Matchlet, NO_GLOBS, NO_MAGIC};

/// `text` in characters.
fn chars(text: &str) -> Vec<char> {
    text.chars().collect()
}

/// A glob.
fn glob(pattern: &str, mime_type: &str, weight: u8, case_sensitive: bool) -> Glob {
    Glob {
        pattern: pattern.to_owned(),
        mime_type: mime_type.to_owned(),
        weight,
        case_sensitive,
    }
}

/// A rule of magic of one matchlet of `value` at `offset`.
fn rule(priority: u32, mime_type: &str, offset: u32, value: &[u8]) -> Magic {
    Magic {
        priority,
        mime_type: mime_type.to_owned(),
        matchlets: vec![Matchlet {
            offset,
            range: 1,
            word_size: 1,
            value: value.to_vec(),
            mask: None,
            children: Vec::new(),
        }],
    }
}

/// A database of names and content as freedesktop.org.xml defines a few.
fn database() -> Database {
    Database {
        globs: vec![
            glob("makefile", "text/x-makefile", 50, false),
            glob("*.txt", "text/plain", 50, false),
            glob("*.gz", "application/gzip", 50, false),
            glob("*.tar.gz", "application/x-compressed-tar", 50, false),
            glob("*.c", "text/x-csrc", 50, false),
            glob("*.C", "text/x-c++src", 50, true),
            // Of one weight, defined in this order: the first, the
            // linguist's, is the name's type where the content decides
            // nothing.
            glob("*.ts", "text/vnd.trolltech.linguist", 50, false),
            glob("*.ts", "video/mp2t", 50, false),
            glob("*.doc", "application/msword", 50, false),
            glob("*.doc", "text/x-doc", 30, false),
            glob("*.[1-9]", "text/troff", 10, false),
            glob("[0-9][0-9][0-9].vdr", "video/x-vdr", 50, false),
            glob("*.desktop", "application/x-desktop", 50, false),
            glob(NO_GLOBS, "text/x-gone", 0, false),
        ],
        magic: vec![
            rule(50, "application/gzip", 0, b"\x1f\x8b"),
            rule(80, "application/x-desktop", 0, b"[Desktop Entry]"),
            rule(50, "video/mp2t", 0, b"G"),
            rule(
                80,
                "application/pgp-signature",
                0,
                b"-----BEGIN PGP SIGNATURE",
            ),
            rule(0, "text/x-gone", 0, NO_MAGIC),
            rule(0, "x/zero", 0, b"ZERO"),
        ],
        ..Database::default()
    }
    .ordered()
}

/// Verifies: a name's type is that of the globs of the biggest weight that
/// match it and, of them, of the longest pattern -- the literal names
/// before all others, else a suffix or a full pattern alike, one that is
/// not case-sensitive in lower case, a case-sensitive one in the name's own
/// case -- and of those the
/// case-sensitive ones where any is. Technique: equivalence classes of each
/// kind of glob and their precedence; a heavier short suffix against a
/// lighter long one. Oracle: the specification's "Recommended checking
/// order" ("Keep only globs with the biggest weight. If the patterns are
/// different, keep only globs with the longest pattern") and its glob
/// files ("Literal patterns (eg, 'Makefile') must be matched before all
/// others"; `main.C`).
#[test]
fn a_name_s_type_is_its_heaviest_then_longest_glob_s() {
    let database = database();
    for (name, wanted) in [
        ("Makefile", "text/x-makefile"),
        ("makefile", "text/x-makefile"),
        ("notes.TXT", "text/plain"),
        ("data.tar.gz", "application/x-compressed-tar"),
        ("data.gz", "application/gzip"),
        ("main.c", "text/x-csrc"),
        ("letter.doc", "application/msword"),
        ("man.8", "text/troff"),
        ("001.vdr", "video/x-vdr"),
        ("__NOGLOBS__", "application/octet-stream"),
        ("unknown.zzz", "application/octet-stream"),
    ] {
        assert_eq!(database.guess(Some(name), None), wanted, "{name}");
    }
    // `main.C` matches `*.c` in lower case and `*.C` in its own: two types
    // of one weight and length, the case-sensitive one kept, as the
    // specification reads `main.C`.
    assert_eq!(database.named_types("main.C"), ["text/x-c++src"]);
    assert_eq!(database.guess(None, None), "application/octet-stream");
    // The weight before the length: a heavier `*.gz` over a lighter
    // `*.tar.gz`.
    let heavier = Database {
        globs: vec![
            glob("*.gz", "application/gzip", 60, false),
            glob("*.tar.gz", "application/x-compressed-tar", 50, false),
        ],
        ..Database::default()
    }
    .ordered();
    assert_eq!(heavier.guess(Some("data.tar.gz"), None), "application/gzip");
    // A literal name before all others, though a pattern is longer; else
    // the longest of a suffix and a pattern of one weight.
    let kinds = Database {
        globs: vec![
            glob("read.me", "x/literal", 50, false),
            glob("*.me", "x/suffix", 50, false),
            glob("r?ad.m*e", "x/full", 50, false),
        ],
        ..Database::default()
    }
    .ordered();
    assert_eq!(kinds.named_types("read.me"), ["x/literal"]);
    assert_eq!(kinds.named_types("rxad.me"), ["x/full"]);
    assert_eq!(kinds.named_types("bread.me"), ["x/suffix"]);
    // Two globs of one type, one weight and one length that both match:
    // the type is named once.
    let twice = Database {
        globs: vec![
            glob("*.tgz", "x/tar", 50, false),
            glob("d*tgz", "x/tar", 50, false),
        ],
        ..Database::default()
    }
    .ordered();
    assert_eq!(twice.by_name("d.tgz").len(), 2);
    assert_eq!(twice.named_types("d.tgz"), ["x/tar"]);
}

/// Verifies: where a name's globs name several types, the content decides
/// as the specification orders it: the glob's type that the content's
/// magic is or is a subclass of, else the first glob's -- whatever the
/// rule's priority; empty content is sniffed like any other. Technique: a
/// conflict of two suffixes resolved by magic of each priority, by text,
/// by empty content and by neither. Oracle: the specification's
/// "Recommended checking order" ("Otherwise use the result of the glob
/// match that has the highest weight").
#[test]
fn where_the_name_names_several_types_the_content_decides() {
    let database = database();
    assert_eq!(
        database.guess(Some("clip.ts"), Some(b"G\x40\x11")),
        "video/mp2t"
    );
    assert_eq!(
        database.guess(Some("strings.ts"), Some(b"<?xml version=\"1.0\"?>")),
        "text/vnd.trolltech.linguist"
    );
    assert_eq!(
        database.guess(Some("blob.ts"), Some(b"\x00\x01\x02")),
        "text/vnd.trolltech.linguist"
    );
    // Empty content is textual data: the glob's text type.
    assert_eq!(
        database.guess(Some("empty.ts"), Some(b"")),
        "text/vnd.trolltech.linguist"
    );
    // Magic of priority 80 decides no more than any other: neither glob's
    // type is a PGP signature, so the first glob's.
    assert_eq!(
        database.guess(Some("x.ts"), Some(b"-----BEGIN PGP SIGNATURE-----")),
        "text/vnd.trolltech.linguist"
    );
    assert_eq!(
        database.guess(Some("entry.ts"), Some(b"[Desktop Entry]\n")),
        "text/vnd.trolltech.linguist"
    );
    assert_eq!(
        database.guess(Some("form.ts"), Some(b"page\x0cbreak\x08")),
        "text/vnd.trolltech.linguist"
    );
}

/// Verifies: with no name matched, the content's magic names the type, in
/// priority order -- a rule of priority 0 too -- else text is `text/plain`
/// and binary data `application/octet-stream`, empty content text; but a
/// named file whose content is a desktop entry's is text, so no content
/// makes a picture's name start a program. Technique: equivalence classes
/// of content; a desktop entry with no name, a foreign name and its own.
/// Oracle: the specification's default types ("use the default type of
/// application/octet-stream for binary data, or text/plain for textual
/// data. If there was no glob match, use the magic match as the result"),
/// and GIO's `g_content_type_guess` for the desktop entry ("For security
/// reasons we don't ever want to sniff desktop files where we know the
/// filename and it doesn't have a .desktop extension").
#[test]
fn with_no_name_the_content_names_the_type() {
    let database = database();
    assert_eq!(
        database.guess(None, Some(b"\x1f\x8b\x08")),
        "application/gzip"
    );
    assert_eq!(
        database.guess(Some("blob"), Some(b"\x1f\x8b\x08")),
        "application/gzip"
    );
    assert_eq!(database.guess(None, Some(b"plain\ttext\r\n")), "text/plain");
    assert_eq!(
        database.guess(None, Some(b"\x00binary")),
        "application/octet-stream"
    );
    assert_eq!(database.guess(None, Some(b"")), "text/plain");
    assert_eq!(database.guess(None, Some(b"__NOMAGIC__")), "text/plain");
    assert_eq!(database.guess(None, Some(b"ZERO")), "x/zero");
    assert_eq!(
        database.guess(None, Some(b"[Desktop Entry]\nExec=x\n")),
        "application/x-desktop"
    );
    assert_eq!(
        database.guess(Some("photo.jpg"), Some(b"[Desktop Entry]\nExec=x\n")),
        "text/plain"
    );
    assert_eq!(
        database.guess(Some("start.desktop"), Some(b"[Desktop Entry]\n")),
        "application/x-desktop"
    );
}

/// Verifies: a guess looks at the content's first `sniff_length` bytes
/// alone, of which the text test takes the first 128: a control character
/// later makes no text binary, and one in them does. Technique: the
/// boundary of the 128th byte; a form feed, an escape and a delete.
/// Oracle: the specification's note ("Checking the first 128 bytes of the
/// file for ASCII control characters").
#[test]
fn a_guess_looks_at_the_content_s_first_bytes_alone() {
    let database = database();
    let mut page = b"page\x0cbreak".to_vec();
    page.resize(200, b'a');
    page.push(0x01);
    assert_eq!(database.guess(None, Some(&page)), "text/plain");
    assert_eq!(
        database.guess(None, Some(b"\x1b[1mbold\x1b[0m")),
        "text/plain"
    );
    assert_eq!(
        database.guess(None, Some(b"\x7fdel")),
        "application/octet-stream"
    );
    assert!(database.sniff_length() >= 128);
}

/// Verifies: a matchlet matches its value at any offset of its range,
/// through its mask, swapped on a little-endian machine for a host value, and
/// then one of its children; never past the content's end. Technique:
/// boundaries of the range and of the content; a mask; children that match
/// and do not. Oracle: the specification's "The magic files"; GIO's
/// `cache_magic_matchlet_compare`.
#[test]
fn a_matchlet_matches_in_its_range_through_its_mask_and_one_child() {
    let child = |offset, value: &[u8]| Matchlet {
        offset,
        range: 1,
        word_size: 1,
        value: value.to_vec(),
        mask: None,
        children: Vec::new(),
    };
    let database = Database {
        magic: vec![
            Magic {
                priority: 60,
                mime_type: "x/ranged".to_owned(),
                matchlets: vec![Matchlet {
                    offset: 2,
                    range: 3,
                    word_size: 1,
                    value: b"AB".to_vec(),
                    mask: Some(b"\xff\xdf".to_vec()),
                    children: vec![child(10, b"no"), child(0, b"--")],
                }],
            },
            Magic {
                priority: 50,
                mime_type: "x/host".to_owned(),
                matchlets: vec![Matchlet {
                    offset: 0,
                    range: 1,
                    word_size: 2,
                    value: b"\x01\x07".to_vec(),
                    mask: None,
                    children: Vec::new(),
                }],
            },
        ],
        ..Database::default()
    }
    .ordered();
    assert_eq!(database.guess(None, Some(b"--xxAb")), "x/ranged");
    assert_eq!(database.guess(None, Some(b"--xxAB")), "x/ranged");
    assert_eq!(
        database.guess(None, Some(b"--xxxAB")),
        "text/plain",
        "past its range"
    );
    assert_eq!(
        database.guess(None, Some(b"++AB")),
        "text/plain",
        "no child matches"
    );
    assert_eq!(
        database.guess(None, Some(b"--A")),
        "text/plain",
        "past the content"
    );
    let host = if cfg!(target_endian = "little") {
        b"\x07\x01"
    } else {
        b"\x01\x07"
    };
    assert_eq!(database.guess(None, Some(host)), "x/host");
    let four: &[u8] = if cfg!(target_endian = "little") {
        b"\x04\x03\x02\x01"
    } else {
        b"\x01\x02\x03\x04"
    };
    assert_eq!(swapped(b"\x01\x02\x03\x04", 4), four);
    assert_eq!(swapped(b"\x01\x02\x03", 2), &b"\x01\x02\x03"[..]);
    assert_eq!(swapped(b"\x01\x02", 1), &b"\x01\x02"[..]);
}

/// Verifies: text is content whose first 128 bytes hold no ASCII control
/// character -- a delete is one -- but a backspace, the white space ones
/// from a tab to a carriage return, and an escape; a byte above ASCII is
/// text. Technique: boundaries of the 128th byte, of the white space and of
/// the controls. Oracle: the specification's note on the first 128 bytes,
/// and the crate's named choice of which controls text holds.
#[test]
fn text_is_content_with_no_control_character_but_those_text_holds() {
    assert!(is_text(b"a\tb\nc\r"));
    assert!(is_text(b"a\tb\nc\rd\x0be\x0cf\x08\x1b"));
    assert!(is_text("Gr\u{fc}\u{df}e".as_bytes()));
    assert!(!is_text(b"\x7fdel"));
    assert!(is_text(b""));
    for control in [0x00, 0x07, 0x0e, 0x1a, 0x1c, 0x1f, 0x7f] {
        assert!(!is_text(&[b'a', control]), "{control:#x}");
    }
    let mut late = vec![b'a'; 128];
    late.push(0);
    assert!(is_text(&late), "past the 128 bytes");
    late[127] = 0;
    assert!(!is_text(&late));
}

/// Verifies: a full pattern matches as fnmatch(3) with no flags: `*` any
/// run, `?` one character, a bracket a set, a range or outside them, `\` the
/// next character itself, an unclosed `[` itself. Technique: equivalence
/// classes of each wildcard and their boundaries. Oracle: POSIX fnmatch,
/// glibc's behaviour without flags.
#[test]
fn a_pattern_matches_as_fnmatch_without_flags() {
    for (pattern, name) in [
        ("*", ""),
        ("*", "a/b"),
        ("a*c", "abbc"),
        ("a*c*", "acxc"),
        ("?.c", "x.c"),
        ("*.[ch]", "x.h"),
        ("*.[!ch]", "x.o"),
        ("*.[^ch]", "x.o"),
        ("[]a]", "]"),
        ("[a-c]x", "bx"),
        ("[\\]]", "]"),
        ("\\*", "*"),
        ("a[", "a["),
        ("x\\", "x\\"),
        ("\u{e4}?", "\u{e4}\u{f6}"),
    ] {
        assert!(
            fnmatch(&chars(pattern), &chars(name)),
            "{pattern} matches {name}"
        );
    }
    for (pattern, name) in [
        ("a*c", "abcd"),
        ("?", ""),
        ("*.[ch]", "x.o"),
        ("*.[!ch]", "x.c"),
        ("[a-c]x", "dx"),
        ("\\*", "a"),
        ("a[", "ab"),
        ("abc", "ab"),
    ] {
        assert!(
            !fnmatch(&chars(pattern), &chars(name)),
            "{pattern} does not match {name}"
        );
    }
    let chars: Vec<char> = "[a-".chars().collect();
    assert!(bracket(&chars, 0).is_none());
    let chars: Vec<char> = "[\\".chars().collect();
    assert!(bracket(&chars, 0).is_none());
}

/// A matchlet of any offset, range, value and mask, of a word size its
/// value is a multiple of, with up to two children of the same kind.
fn matchlet_tree() -> impl Strategy<Value = Matchlet> {
    let leaf = (
        0..40u32,
        1..8u32,
        prop_oneof![Just(1u32), Just(2), Just(4)],
        prop::collection::vec(any::<u8>(), 1..3),
        any::<bool>(),
    )
        .prop_map(|(offset, range, word_size, value, masked)| {
            let size = word_size as usize;
            let value: Vec<u8> = value
                .iter()
                .copied()
                .cycle()
                .take(size * value.len())
                .collect();
            let mask = masked.then(|| value.iter().map(|byte| byte | 0x0f).collect());
            Matchlet {
                offset,
                range,
                word_size,
                value,
                mask,
                children: Vec::new(),
            }
        });
    leaf.prop_recursive(2, 6, 2, |inner| {
        (inner.clone(), prop::collection::vec(inner, 0..3)).prop_map(|(mut parent, children)| {
            parent.children = children;
            parent
        })
    })
}

/// `content` with `matchlet`'s value, and its first child's and so on,
/// written at their offsets as this machine reads them.
fn planted(matchlet: &Matchlet, content: &mut Vec<u8>) {
    let value = swapped(&matchlet.value, matchlet.word_size);
    let at = matchlet.offset as usize;
    if content.len() < at + value.len() {
        content.resize(at + value.len(), b' ');
    }
    content[at..at + value.len()].copy_from_slice(&value);
    if let Some(child) = matchlet.children.first() {
        planted(child, content);
    }
}

/// A database of any few globs, each of any weight.
fn globs() -> impl Strategy<Value = Vec<Glob>> {
    let pattern = prop_oneof!["[a-c]{1,3}", "\\*\\.[a-c]{1,2}", "\\*[a-c]\\*"];
    prop::collection::vec(
        (pattern, "x/[a-d]", 0..=100u8, any::<bool>()).prop_map(
            |(pattern, mime_type, weight, case_sensitive)| {
                glob(&pattern, &mime_type, weight, case_sensitive)
            },
        ),
        0..10,
    )
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: the order the database keeps its globs in -- by pattern,
    /// and of one pattern as they were defined, a suffix's of one type
    /// merged at its heaviest where it first came -- is the one rule a tie
    /// is broken by: ordered twice it is the same, and of one pattern the
    /// types stand as their globs first came. Technique: generated globs.
    /// Oracle: the definitions' own order.
    #[test]
    fn of_one_pattern_the_globs_stay_as_they_were_defined(globs in globs()) {
        let ordered = Database { globs: globs.clone(), ..Database::default() }.ordered();
        let again = Database { globs: ordered.globs().to_vec(), ..Database::default() }.ordered();
        prop_assert_eq!(ordered.globs(), again.globs());
        prop_assert!(ordered.globs().windows(2).all(|pair| pair[0].pattern <= pair[1].pattern));
        for pattern in ordered.globs().iter().map(|glob| glob.pattern.as_str()) {
            let kept: Vec<&str> = ordered
                .globs()
                .iter()
                .filter(|glob| glob.pattern == pattern)
                .map(|glob| glob.mime_type.as_str())
                .collect();
            let suffix = crate::database::Kind::of(pattern) == crate::database::Kind::Suffix;
            let mut defined: Vec<&str> = Vec::new();
            for glob in globs.iter().filter(|glob| glob.pattern == pattern) {
                if !suffix || !defined.contains(&glob.mime_type.as_str()) {
                    defined.push(&glob.mime_type);
                }
            }
            prop_assert_eq!(kept, defined);
        }
    }

    /// Verifies: magic never reads beyond its bound -- the rule that
    /// matches a file's first `MAX_EXTENT` bytes is the rule that matches
    /// all of it, and a guess is the same of the first `sniff_length`
    /// bytes. Technique: generated magic -- offsets, ranges, masks, host
    /// values and nested children -- and content with its values planted.
    /// Oracle: the match and the guess of the content cut at the bound.
    #[test]
    fn magic_never_reads_beyond_its_bound(
        rules in prop::collection::vec((0..100u32, matchlet_tree()), 1..4),
        noise in prop::collection::vec(any::<u8>(), 0..300),
    ) {
        let database = Database {
            magic: rules
                .into_iter()
                .enumerate()
                .map(|(index, (priority, matchlet))| Magic {
                    priority,
                    mime_type: format!("x/rule{index}"),
                    matchlets: vec![matchlet],
                })
                .collect(),
            ..Database::default()
        }
        .ordered();
        let mut content = noise;
        for magic in database.magic() {
            planted(&magic.matchlets[0], &mut content);
        }
        let bound = usize::try_from(database.max_extent()).unwrap_or(usize::MAX);
        let cut = &content[..content.len().min(bound)];
        prop_assert_eq!(database.by_content(&content), database.by_content(cut));
        let sniffed = &content[..content.len().min(database.sniff_length())];
        prop_assert_eq!(database.guess(None, Some(&content)), database.guess(None, Some(sniffed)));
    }

    /// Verifies: a pattern without a wildcard matches only itself.
    /// Technique: generated names. Oracle: string equality.
    #[test]
    fn a_pattern_without_wildcards_matches_only_itself(pattern in "[a-z\u{e4}.]{0,6}", name in "[a-z\u{e4}.]{0,6}") {
        prop_assert_eq!(fnmatch(&chars(&pattern), &chars(&name)), pattern == name);
    }
}

/// Verifies: a tie of two types' suffix globs of one weight goes to the
/// type defined first, whichever its name, as GIO answers over
/// update-mime-database's cache (finding norms-r27-1: `x.pm` is
/// `application/x-perl` where its glob came first, not
/// `application/x-pagemaker`). Technique: decision table, both
/// orders. Oracle: the measurement of 2026-12-31 (80 pairs of types, each
/// defined both ways round, the first defined named every time).
#[test]
fn a_tie_goes_to_the_type_defined_first() {
    for (first, second) in [
        ("application/x-perl", "application/x-pagemaker"),
        ("application/x-pagemaker", "application/x-perl"),
    ] {
        let database = Database {
            globs: vec![
                glob("*.pm", first, 50, false),
                glob("*.pm", second, 50, false),
            ],
            ..Database::default()
        }
        .ordered();
        assert_eq!(database.guess(Some("x.pm"), None), first);
        assert_eq!(database.named_types("x.pm"), [first, second]);
    }
}
