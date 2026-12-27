// SPDX-License-Identifier: Apache-2.0

//! The database's questions beside a guess: a type's own name, whether it
//! is another, its parents, its icons, the type of an XML document, and
//! the order its lists are kept in.

use std::collections::BTreeMap;

use super::{Database, Glob, Kind, Magic, Matchlet, NO_MAGIC};

/// A database of a few types: `image/svg+xml` a child of
/// `application/xml`, itself a child of `text/plain` by its parent and
/// named `text/xml` by an alias; a cycle of two parents; icons.
fn database() -> Database {
    let mut database = Database::default();
    database
        .aliases
        .insert("text/xml".to_owned(), "application/xml".to_owned());
    database.parents = BTreeMap::from([
        ("image/svg+xml".to_owned(), vec!["text/xml".to_owned()]),
        ("application/xml".to_owned(), vec!["text/plain".to_owned()]),
        ("x/one".to_owned(), vec!["x/two".to_owned()]),
        ("x/two".to_owned(), vec!["x/one".to_owned()]),
    ]);
    database
        .icons
        .insert("image/svg+xml".to_owned(), "image-svg".to_owned());
    database
        .generic_icons
        .insert("application/xml".to_owned(), "text-html".to_owned());
    database.namespaces.insert(
        ("http://www.w3.org/2000/svg".to_owned(), "svg".to_owned()),
        "image/svg+xml".to_owned(),
    );
    database
        .types
        .extend(["application/xml", "image/svg+xml", "text/plain"].map(str::to_owned));
    database
}

/// A matchlet of `value` at `offset`, with `children`.
fn matchlet(offset: u32, range: u32, value: &[u8], children: Vec<Matchlet>) -> Matchlet {
    Matchlet {
        offset,
        range,
        word_size: 1,
        value: value.to_vec(),
        mask: None,
        children,
    }
}

/// Verifies: a type is another where it is that type by its own name, its
/// parents name it, or the implicit rules make it so. Technique: equivalence
/// classes -- itself, an alias, a parent's parent, the two implicit
/// ancestors, a media's `*`, a cycle, none. Oracle: the specification's
/// "Subclassing"; GIO's `g_content_type_is_a` for the media's `*`.
#[test]
fn a_type_is_another_by_its_name_its_parents_and_the_implicit_rules() {
    let database = database();
    assert_eq!(database.unaliased("text/xml"), "application/xml");
    assert_eq!(database.unaliased("text/x-other"), "text/x-other");
    for (mime_type, ancestor) in [
        ("image/svg+xml", "image/svg+xml"),
        ("text/xml", "application/xml"),
        ("image/svg+xml", "text/xml"),
        ("image/svg+xml", "text/plain"),
        ("text/x-anything", "text/plain"),
        ("image/png", "application/octet-stream"),
        ("image/png", "image/*"),
        ("image/svg+xml", "application/*"),
    ] {
        assert!(
            database.is_a(mime_type, ancestor),
            "{mime_type} is {ancestor}"
        );
    }
    for (mime_type, ancestor) in [
        ("inode/directory", "application/octet-stream"),
        ("application/xml", "image/svg+xml"),
        ("image/png", "text/plain"),
        ("x/one", "x/three"),
        ("image/png", "video/*"),
        ("nomedia", "nomedia/*"),
    ] {
        assert!(
            !database.is_a(mime_type, ancestor),
            "{mime_type} is no {ancestor}"
        );
    }
    assert!(database.is_a("x/one", "x/two"));
    assert_eq!(database.parents("image/svg+xml"), ["text/xml"]);
    assert_eq!(database.parents("text/xml"), ["text/plain"]);
    assert_eq!(database.parents("image/png"), &[] as &[String]);
}

/// Verifies: a type's icons are named its definition's icon first, then the
/// type with its `/` a `-`, then its generic icon, its media's where none is
/// named, each name once. Technique: equivalence classes of a type with an
/// icon, a generic icon, neither, one the same as its name, and no media.
/// Oracle: the specification's `icon` and
/// `generic-icon`; GIO's `g_content_type_get_icon`.
#[test]
fn a_type_s_icons_are_its_own_its_name_s_and_its_generic_one() {
    let database = database();
    assert_eq!(database.icon("image/svg+xml"), Some("image-svg"));
    assert_eq!(database.icon("image/png"), None);
    assert_eq!(
        database.icon_names("image/svg+xml"),
        ["image-svg", "image-svg+xml", "image-x-generic"]
    );
    assert_eq!(
        database.icon_names("application/xml"),
        ["application-xml", "text-html"]
    );
    assert_eq!(database.generic_icon("nomedia"), "nomedia-x-generic");
    // freedesktop.org.xml's application/x-executable names its own name as
    // its generic icon: named once, as GIO names it.
    let mut database = database;
    database.generic_icons.insert(
        "application/x-executable".to_owned(),
        "application-x-executable".to_owned(),
    );
    assert_eq!(
        database.icon_names("application/x-executable"),
        ["application-x-executable"]
    );
}

/// Verifies: the database names the type of an XML document by its root
/// element, and lists its types, aliases and root elements in order.
/// Technique: one named, one not. Oracle: the specification's `root-XML`.
#[test]
fn an_xml_document_s_type_is_named_by_its_root_and_the_types_listed() {
    let database = database();
    assert_eq!(
        database.root_type("http://www.w3.org/2000/svg", "svg"),
        Some("image/svg+xml")
    );
    assert_eq!(database.root_type("http://www.w3.org/2000/svg", "g"), None);
    assert_eq!(
        database.types().collect::<Vec<_>>(),
        ["application/xml", "image/svg+xml", "text/plain"]
    );
    assert_eq!(
        database.aliases().collect::<Vec<_>>(),
        [("text/xml", "application/xml")]
    );
    assert_eq!(
        database.root_types().collect::<Vec<_>>(),
        [("http://www.w3.org/2000/svg", "svg", "image/svg+xml")]
    );
}

/// Verifies: a glob's kind is read from its pattern as update-mime-database
/// reads it. Technique: one pattern of each kind and the boundaries -- a `*`
/// not first, two of them, a bracket, an escape. Oracle: `glob_type` in
/// update-mime-database.cpp.
#[test]
fn a_glob_s_kind_is_its_pattern_s() {
    for (pattern, kind) in [
        ("makefile", Kind::Literal),
        ("*.txt", Kind::Suffix),
        ("*", Kind::Suffix),
        ("a*", Kind::Full),
        ("*.*", Kind::Full),
        ("*.[ch]", Kind::Full),
        ("?.c", Kind::Full),
        ("\\*", Kind::Full),
    ] {
        assert_eq!(Kind::of(pattern), kind, "{pattern}");
    }
}

/// Verifies: the database's lists are kept in the order of their meaning,
/// so that two caches of the same definitions are equal: globs by pattern,
/// one suffix glob of a pattern and type at its heaviest weight; magic with a
/// magic-deleteall first, then by priority, then by type, then by its
/// matchlets. Technique: a
/// database built out of order. Oracle: update-mime-database's tree
/// (`insert_suffix`) and `cmp_magic`.
#[test]
fn the_lists_are_kept_in_the_order_of_their_meaning() {
    let glob = |pattern: &str, mime_type: &str, weight| Glob {
        pattern: pattern.to_owned(),
        mime_type: mime_type.to_owned(),
        weight,
        case_sensitive: false,
    };
    let rule = |priority, mime_type: &str, value: &[u8]| Magic {
        priority,
        mime_type: mime_type.to_owned(),
        matchlets: vec![matchlet(0, 1, value, Vec::new())],
    };
    let database = Database {
        globs: vec![
            glob("*.b", "x/b", 40),
            glob("a", "x/a", 50),
            glob("a", "x/a", 60),
            glob("*.b", "x/b", 70),
            glob("*.b", "x/c", 10),
        ],
        magic: vec![
            rule(50, "x/b", b"c"),
            rule(80, "x/z", b"z"),
            rule(50, "x/b", b"b"),
            rule(50, "x/a", b"a"),
            rule(0, "x/d", NO_MAGIC),
        ],
        ..Database::default()
    }
    .ordered();
    assert_eq!(
        database.globs(),
        [
            glob("*.b", "x/b", 70),
            glob("*.b", "x/c", 10),
            glob("a", "x/a", 50),
            glob("a", "x/a", 60),
        ]
    );
    let order: Vec<(u32, &str)> = database
        .magic()
        .iter()
        .map(|magic| (magic.priority, magic.mime_type.as_str()))
        .collect();
    assert_eq!(
        order,
        [
            (0, "x/d"),
            (80, "x/z"),
            (50, "x/a"),
            (50, "x/b"),
            (50, "x/b")
        ]
    );
    assert_eq!(database.magic()[3].matchlets[0].value, b"b");
    assert!(database.magic()[0].deletes());
    assert!(!database.magic()[1].deletes());
}

/// Verifies: the database names how many of a file's first bytes a guess
/// looks at: the farthest any matchlet reaches, its children's included, as
/// update-mime-database computes the cache's `MAX_EXTENT`, at least the 128
/// bytes text is told by and at most 1 MiB. Technique: a child reaching
/// farther than its parent; none; one at the four-byte offsets' end.
/// Oracle: `write_magic_cache`'s `max_extent`; the specification's 128
/// bytes.
#[test]
fn the_sniff_length_is_the_farthest_a_matchlet_reaches() {
    assert_eq!(Database::default().sniff_length(), 128);
    assert_eq!(Database::default().max_extent(), 0);
    let database = Database {
        magic: vec![Magic {
            priority: 50,
            mime_type: "x/a".to_owned(),
            matchlets: vec![matchlet(
                4,
                1,
                b"ab",
                vec![matchlet(200, 10, b"abcd", Vec::new())],
            )],
        }],
        ..Database::default()
    };
    assert_eq!(database.sniff_length(), 214);
    let far = Database {
        magic: vec![Magic {
            priority: 50,
            mime_type: "x/far".to_owned(),
            matchlets: vec![matchlet(u32::MAX, u32::MAX, b"ab", Vec::new())],
        }],
        ..Database::default()
    };
    assert_eq!(far.max_extent(), 2 * u64::from(u32::MAX) + 2);
    assert_eq!(far.sniff_length(), 1024 * 1024);
}
