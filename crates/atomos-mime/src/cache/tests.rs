// SPDX-License-Identifier: Apache-2.0

//! The cache read and written: every list of a database written reads back
//! as itself, in update-mime-database's layout, and a file that is no cache
//! is refused at its byte.

use std::collections::{BTreeMap, BTreeSet};

use proptest::prelude::*;

use super::{Unread, read, written};
use crate::database::{Database, Glob, Magic, Matchlet};

/// A database with something in every list: aliases, parents, a literal,
/// suffix and full globs -- two suffixes sharing their last characters, a
/// case-sensitive one, a non-ASCII one --, magic with masks and nested
/// matchlets, a namespace, icons and types.
fn database() -> Database {
    let glob = |pattern: &str, mime_type: &str, weight, case_sensitive| Glob {
        pattern: pattern.to_owned(),
        mime_type: mime_type.to_owned(),
        weight,
        case_sensitive,
    };
    let leaf = |offset, value: &[u8], mask: Option<&[u8]>| Matchlet {
        offset,
        range: 1,
        word_size: 1,
        value: value.to_vec(),
        mask: mask.map(<[u8]>::to_vec),
        children: Vec::new(),
    };
    Database {
        aliases: BTreeMap::from([("text/xml".to_owned(), "application/xml".to_owned())]),
        parents: BTreeMap::from([
            ("application/xml".to_owned(), vec!["text/plain".to_owned()]),
            (
                "image/svg+xml".to_owned(),
                vec!["application/xml".to_owned(), "text/plain".to_owned()],
            ),
        ]),
        globs: vec![
            glob("makefile", "text/x-makefile", 50, false),
            glob("*.gz", "application/gzip", 50, false),
            glob("*.tar.gz", "application/x-compressed-tar", 50, false),
            glob("*.C", "text/x-c++src", 50, true),
            glob("*.\u{e4}", "x/umlaut", 30, false),
            glob("*.[ch]", "text/x-c", 40, false),
        ],
        magic: vec![
            Magic {
                priority: 50,
                mime_type: "application/gzip".to_owned(),
                matchlets: vec![leaf(0, b"\x1f\x8b", None)],
            },
            Magic {
                priority: 80,
                mime_type: "image/png".to_owned(),
                matchlets: vec![Matchlet {
                    offset: 0,
                    range: 4,
                    word_size: 2,
                    value: b"\x89PNG".to_vec(),
                    mask: Some(b"\xff\xff\x00\xff".to_vec()),
                    children: vec![leaf(8, b"IHDR", None), leaf(12, b"x", Some(b"\x0f"))],
                }],
            },
        ],
        namespaces: BTreeMap::from([(
            ("http://www.w3.org/2000/svg".to_owned(), "svg".to_owned()),
            "image/svg+xml".to_owned(),
        )]),
        icons: BTreeMap::from([("image/png".to_owned(), "image-png".to_owned())]),
        generic_icons: BTreeMap::from([("image/svg+xml".to_owned(), "image-x-generic".to_owned())]),
        types: [
            "application/gzip",
            "image/png",
            "image/svg+xml",
            "x/nothing-but-its-name",
        ]
        .map(str::to_owned)
        .into(),
        ..Database::default()
    }
    .ordered()
}

/// The four bytes at `at`.
fn card32(bytes: &[u8], at: usize) -> u32 {
    u32::from_be_bytes(bytes[at..at + 4].try_into().expect("four bytes"))
}

/// Verifies: a database written as a cache reads back as itself.
/// Technique: one database with something in every list. Oracle: the
/// database itself.
#[test]
fn a_database_written_reads_back_as_itself() {
    let database = database();
    let bytes = written(&database).expect("written");
    assert_eq!(read(&bytes), Ok(database.clone()));
    assert_eq!(written(&read(&bytes).expect("read")), Ok(bytes));
}

/// Verifies: the cache is laid out as update-mime-database lays it: its
/// version, its lists in the header's order, the suffix tree's roots by
/// character with each node's leaves first, every string ended and aligned,
/// and the magic's extent its farthest matchlet's. Technique: the bytes of
/// the database above at their offsets. Oracle: the specification's "The
/// mime.cache files" and `write_cache`.
#[test]
fn the_cache_is_laid_out_as_update_mime_database_lays_it() {
    let bytes = written(&database()).expect("written");
    assert_eq!(&bytes[..4], &[0, 1, 0, 2]);
    let offsets: Vec<u32> = (1..=10).map(|index| card32(&bytes, index * 4)).collect();
    assert!(offsets.is_sorted(), "{offsets:?}");
    assert_eq!(usize::try_from(offsets[0]).expect("an offset") % 4, 0);
    // The suffix tree: three roots, by character.
    let tree = card32(&bytes, 16) as usize;
    assert_eq!(card32(&bytes, tree), 3, "roots: C, z, \u{e4}");
    let first = card32(&bytes, tree + 4) as usize;
    let roots: Vec<u32> = (0..3)
        .map(|index| card32(&bytes, first + index * 12))
        .collect();
    assert_eq!(roots, [u32::from('C'), u32::from('z'), u32::from('\u{e4}')]);
    // The magic's head: two rules and the farthest extent, 12 + 1 + 1.
    let magic = card32(&bytes, 24) as usize;
    assert_eq!(card32(&bytes, magic), 2);
    assert_eq!(card32(&bytes, magic + 4), 14);
    // Every string ends in its zero, the pool aligned.
    let pool = &bytes[44..card32(&bytes, 4) as usize];
    assert_eq!(pool.len() % 4, 0);
    assert_eq!(pool.last(), Some(&0));
}

/// Verifies: a string four bytes long is ended by four zeros, as a
/// string's zero is part of it. Technique: boundary of the alignment.
/// Oracle: `write_string`, `ALIGN_VALUE (strlen + 1, 4)`.
#[test]
fn a_string_of_four_bytes_is_ended_by_its_own_four_zeros() {
    let database = Database {
        types: BTreeSet::from(["a/bc".to_owned()]),
        ..Database::default()
    };
    let bytes = written(&database).expect("written");
    assert_eq!(&bytes[44..52], b"a/bc\0\0\0\0");
    assert_eq!(read(&bytes), Ok(database));
}

/// Verifies: a file that is no cache of version 1.2 is refused at the byte
/// where it is not, never read past its end, never followed without end.
/// Technique: error guessing over each list -- short, another version, a
/// count past the end, an offset past it, a string not ended, a string that
/// is no UTF-8, a suffix character that is no scalar value, a tree and
/// matchlets that point at themselves. Oracle: the specification's format
/// and GLib's `OUT_OF_BOUNDS` checks.
#[test]
fn a_file_that_is_no_cache_is_refused_at_its_byte() {
    assert_eq!(read(&[0; 10]), Err(Unread::Short { length: 10 }));
    let good = written(&database()).expect("written");
    let with = |at: usize, value: u32| {
        let mut bytes = good.clone();
        bytes[at..at + 4].copy_from_slice(&value.to_be_bytes());
        bytes
    };
    assert_eq!(
        read(&with(0, 0x0001_0001)),
        Err(Unread::Version { major: 1, minor: 1 })
    );
    let aliases = card32(&good, 4) as usize;
    assert_eq!(
        read(&with(aliases, 0xffff_ffff)),
        Err(Unread::Outside {
            what: "list",
            at: aliases + 4
        })
    );
    assert_eq!(
        read(&with(4, 0xffff_fff0)),
        Err(Unread::Outside {
            what: "number",
            at: 0xffff_fff0
        })
    );
    let alias = card32(&good, aliases + 4) as usize;
    let mut unterminated = with(aliases + 4, u32::try_from(good.len()).expect("small"));
    unterminated.extend_from_slice(b"abc");
    assert_eq!(
        read(&unterminated),
        Err(Unread::Unterminated { at: good.len() })
    );
    let mut unencoded = good.clone();
    unencoded[alias] = 0xff;
    assert_eq!(read(&unencoded), Err(Unread::Unencoded { at: alias }));
    let tree = card32(&good, 16) as usize;
    let root = card32(&good, tree + 4) as usize;
    assert_eq!(
        read(&with(root, 0xd800)),
        Err(Unread::Character {
            at: root,
            value: 0xd800
        })
    );
    // A node whose children are its own siblings, from the first: read
    // round and round until the file's nodes are counted out.
    let looped = with(root + 8, u32::try_from(root).expect("small"));
    assert!(matches!(
        read(&looped),
        Err(Unread::Nested {
            what: "suffix tree",
            ..
        })
    ));
    let magic = card32(&good, 24) as usize;
    let rules = card32(&good, magic + 8) as usize;
    let matchlets = card32(&good, rules + 12) as usize;
    // The first matchlet's children: one, itself.
    let mut cycle = with(matchlets + 24, 1);
    cycle[matchlets + 28..matchlets + 32]
        .copy_from_slice(&u32::try_from(matchlets).expect("small").to_be_bytes());
    assert!(matches!(
        read(&cycle),
        Err(Unread::Nested {
            what: "matchlets",
            ..
        })
    ));
    assert_eq!(
        read(&with(matchlets + 16, 0xffff_fff0)),
        Err(Unread::Outside {
            what: "value",
            at: 0xffff_fff0
        })
    );
    // A type's parent named by a string past the end.
    let parents = card32(&good, 8) as usize;
    let named = card32(&good, parents + 8) as usize;
    assert!(read(&with(named + 4, 0xffff_fff0)).is_err());
    let said = Unread::Outside {
        what: "list",
        at: 7,
    }
    .to_string();
    assert_eq!(said, "the MIME cache's list at byte 7 reaches past its end");
}

/// Verifies: a glob of `*` alone, a suffix of nothing, is written at the
/// suffix tree's root and read back, matching every name. Technique: the
/// boundary of the suffixes. Oracle: the specification's tree, whose leaves
/// come first at every node.
#[test]
fn a_suffix_of_nothing_is_a_leaf_of_the_root() {
    let database = Database {
        globs: vec![Glob {
            pattern: "*".to_owned(),
            mime_type: "x/any".to_owned(),
            weight: 50,
            case_sensitive: false,
        }],
        ..Database::default()
    };
    let read_back = read(&written(&database).expect("written")).expect("read");
    assert_eq!(read_back.globs(), database.globs());
    assert_eq!(read_back.guess(Some("whatever"), None), "x/any");
}

/// Verifies: a cache whose entries name one long string over and over is
/// refused before its reader copies it without end, and a cache's copies
/// are bounded by its own length. Technique: error guessing, an alias list
/// of a thousand entries naming one string of 64 KiB. Oracle: the refusal,
/// where a reader without the bound would copy 128 MiB out of 73 KiB.
#[test]
fn a_cache_naming_one_long_string_over_and_over_is_refused() {
    const ENTRIES: usize = 1000;
    let mut bytes = vec![0; 56];
    bytes[..4].copy_from_slice(&[0, 1, 0, 2]);
    for header in (4..44).step_by(4) {
        bytes[header..header + 4].copy_from_slice(&44_u32.to_be_bytes());
    }
    bytes[4..8].copy_from_slice(&56_u32.to_be_bytes());
    let string = u32::try_from(56 + 4 + 8 * ENTRIES).expect("small");
    bytes.extend_from_slice(&u32::try_from(ENTRIES).expect("small").to_be_bytes());
    for _ in 0..ENTRIES {
        bytes.extend_from_slice(&string.to_be_bytes());
        bytes.extend_from_slice(&string.to_be_bytes());
    }
    bytes.extend(std::iter::repeat_n(b'a', 64 * 1024));
    bytes.push(0);
    assert!(matches!(read(&bytes), Err(Unread::Copied { .. })));
    // The same list of ten entries reads.
    let mut few = bytes[..56].to_vec();
    let string = u32::try_from(56 + 4 + 8 * 10).expect("small");
    few.extend_from_slice(&10_u32.to_be_bytes());
    for _ in 0..10 {
        few.extend_from_slice(&string.to_be_bytes());
        few.extend_from_slice(&string.to_be_bytes());
    }
    few.extend_from_slice(b"x/a\0");
    assert_eq!(
        read(&few).map(|database| database.unaliased("x/a").to_owned()),
        Ok("x/a".to_owned())
    );
}

/// A database of up to a few entries in each list, its strings short and
/// sometimes non-ASCII.
fn databases() -> impl Strategy<Value = Database> {
    let name = || "[a-z]{1,3}/[a-z\u{e4}.+]{1,6}";
    let pattern = prop_oneof![
        "[a-z]{1,6}",
        "\\*\\.[a-z\u{e4}]{1,4}",
        "\\*\\.\\[[a-c]\\][a-z]{0,2}",
    ];
    let glob = (pattern, name(), 0..=100u8, any::<bool>()).prop_map(
        |(pattern, mime_type, weight, case_sensitive)| Glob {
            pattern,
            mime_type,
            weight,
            case_sensitive,
        },
    );
    let leaf = (
        0..64u32,
        1..8u32,
        prop::sample::select(vec![1u32, 2, 4]),
        prop::collection::vec(any::<u8>(), 0..6),
        any::<bool>(),
    )
        .prop_map(|(offset, range, word_size, value, masked)| Matchlet {
            offset,
            range,
            word_size,
            mask: masked.then(|| value.iter().map(|byte| byte ^ 0x5a).collect()),
            value,
            children: Vec::new(),
        });
    let matchlet = leaf.prop_recursive(3, 12, 3, |inner| {
        (inner.clone(), prop::collection::vec(inner, 0..3)).prop_map(|(mut parent, children)| {
            parent.children = children;
            parent
        })
    });
    let magic = (0..=100u32, name(), prop::collection::vec(matchlet, 1..3)).prop_map(
        |(priority, mime_type, matchlets)| Magic {
            priority,
            mime_type,
            matchlets,
        },
    );
    (
        prop::collection::btree_map(name(), name(), 0..4),
        prop::collection::btree_map(name(), prop::collection::vec(name(), 0..3), 0..4),
        prop::collection::vec(glob, 0..12),
        prop::collection::vec(magic, 0..4),
        prop::collection::btree_map(("[a-z:/.]{0,8}", "[a-z]{0,4}"), name(), 0..3),
        prop::collection::btree_map(name(), "[a-z-]{1,8}", 0..3),
        prop::collection::btree_set(name(), 0..6),
    )
        .prop_map(
            |(aliases, parents, globs, magic, namespaces, icons, types)| {
                Database {
                    aliases,
                    parents,
                    globs,
                    magic,
                    namespaces,
                    icons: icons.clone(),
                    generic_icons: icons,
                    types,
                    ..Database::default()
                }
                .ordered()
            },
        )
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: every database written reads back as itself, and is
    /// written again as the same bytes. Technique: generated databases.
    /// Oracle: the database itself.
    #[test]
    fn every_database_written_reads_back_as_itself(database in databases()) {
        let bytes = written(&database).expect("written");
        prop_assert_eq!(read(&bytes), Ok(database));
        prop_assert_eq!(written(&read(&bytes).expect("read")), Ok(bytes));
    }

    /// Verifies: any bytes are read or refused, never a panic.
    /// Technique: arbitrary bytes after a valid header. Oracle: the absence
    /// of a panic, and a database read written again reads as itself.
    #[test]
    fn any_bytes_are_read_or_refused(tail in prop::collection::vec(any::<u8>(), 0..512)) {
        let mut bytes = vec![0, 1, 0, 2];
        bytes.extend(tail);
        if let Ok(database) = read(&bytes) {
            let again = written(&database).expect("written");
            prop_assert_eq!(read(&again), Ok(database));
        }
    }
}
