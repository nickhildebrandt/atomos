// SPDX-License-Identifier: Apache-2.0

//! A tree's digest held to its specification: the canonical form written
//! out by hand, every kind told apart, hard links as facts of the tree,
//! and every listing that names no tree refused.

use atomos_cryptography::digest::{Framed, content};
use atomos_tree_digest::{Body, Entry, Time, Tree};

/// A directory of mode 0755 holding `entries`.
fn directory(entries: Vec<(&str, Entry)>) -> Tree {
    let mut tree = Tree::new(Entry::new(Body::Directory, 0o755));
    for (name, entry) in entries {
        tree.insert(name, entry);
    }
    tree
}

/// Verifies: REQ-BUILD-726. Technique: example. Oracle: specification (the
/// module's canonical form -- the top under the empty path, then each
/// entry in its path's byte order, each part a field -- written out by
/// hand with the one framed digest).
#[test]
fn a_tree_s_digest_is_its_entries_framed_in_the_order_of_their_paths() {
    let tree = directory(vec![
        (
            "bin/tool",
            Entry::new(Body::bytes(b"#!"), 0o755)
                .owned(7, 8)
                .at(Time {
                    seconds: 1_700_000_000,
                    nanoseconds: 5,
                })
                .attribute("security.capability", vec![1, 2]),
        ),
        ("bin", Entry::new(Body::Directory, 0o755)),
        (
            "lib",
            Entry::new(
                Body::Link {
                    target: b"usr/lib".to_vec(),
                },
                0o777,
            ),
        ),
    ]);

    let mut written = Framed::new("atomos tree");
    let common = |written: &mut Framed, mode: u32, owner: (u32, u32), time: (i64, u32)| {
        written
            .field(&mode.to_le_bytes())
            .field(&owner.0.to_le_bytes())
            .field(&owner.1.to_le_bytes())
            .field(&time.0.to_le_bytes())
            .field(&time.1.to_le_bytes());
    };
    written.field(b"").field(b"directory");
    common(&mut written, 0o755, (0, 0), (0, 0));
    written.field(&0_u64.to_le_bytes());
    written.field(b"bin").field(b"directory");
    common(&mut written, 0o755, (0, 0), (0, 0));
    written.field(&0_u64.to_le_bytes());
    written
        .field(b"bin/tool")
        .field(b"file")
        .field(&content(b"#!"))
        .field(&2_u64.to_le_bytes());
    common(&mut written, 0o755, (7, 8), (1_700_000_000, 5));
    written
        .field(&1_u64.to_le_bytes())
        .field(b"security.capability")
        .field(&[1, 2]);
    written.field(b"lib").field(b"link").field(b"usr/lib");
    common(&mut written, 0o777, (0, 0), (0, 0));
    written.field(&0_u64.to_le_bytes());

    assert_eq!(tree.digest(), written.finish());
}

/// Verifies: REQ-BUILD-726. Technique: partition, one representative of
/// every kind of entry. Oracle: specification (every kind is a word of
/// its own, so that no two kinds with the same other parts share a name).
#[test]
fn every_kind_of_entry_names_another_tree() {
    let kinds = [
        Body::bytes(b""),
        Body::Summarised {
            of: "library interface",
            digest: content(b""),
        },
        Body::Directory,
        Body::Link {
            target: b"x".to_vec(),
        },
        Body::Fifo,
        Body::Socket,
        Body::CharacterDevice { device: 0 },
        Body::BlockDevice { device: 0 },
    ];
    let digests: std::collections::BTreeSet<[u8; 32]> = kinds
        .iter()
        .map(|body| directory(vec![("x", Entry::new(body.clone(), 0o644))]).digest())
        .collect();
    assert_eq!(digests.len(), kinds.len());
}

/// Verifies: REQ-BUILD-726. Technique: example. Oracle: specification (a
/// tree of a single file is that file at the top, under the empty path:
/// what a step that reads one file is keyed by).
#[test]
fn a_tree_of_one_file_is_the_file_at_its_top() {
    let file = Tree::new(Entry::new(Body::bytes(b"motd"), 0o644));
    let mut written = Framed::new("atomos tree");
    written
        .field(b"")
        .field(b"file")
        .field(&content(b"motd"))
        .field(&4_u64.to_le_bytes())
        .field(&0o644_u32.to_le_bytes())
        .field(&0_u32.to_le_bytes())
        .field(&0_u32.to_le_bytes())
        .field(&0_i64.to_le_bytes())
        .field(&0_u32.to_le_bytes())
        .field(&0_u64.to_le_bytes());
    assert_eq!(file.digest(), written.finish());
}

/// Verifies: REQ-BUILD-726. Technique: metamorphic -- the same tree's nodes
/// numbered by two readers, and two names of one file against two files
/// of the same bytes. Oracle: specification (the first name in path order
/// holds a hard-linked file; the numbers never reach the name; a link is a
/// fact of the tree, with the content it reads).
#[test]
fn a_hard_link_is_named_by_its_first_name_and_never_by_its_node_s_number() {
    let linked = |node: u64| {
        let body = Body::File {
            content: content(b"same"),
            length: 4,
            node: Some(node),
        };
        directory(vec![
            ("b", Entry::new(body.clone(), 0o644)),
            ("a", Entry::new(body, 0o644)),
        ])
    };
    assert_eq!(linked(17).digest(), linked(4_242).digest());

    let apart = directory(vec![
        ("a", Entry::new(Body::bytes(b"same"), 0o644)),
        ("b", Entry::new(Body::bytes(b"same"), 0o644)),
    ]);
    assert_ne!(linked(17).digest(), apart.digest());

    // Two files a reader wrongly gave one number: what the second holds
    // still names the tree, so the mistake is a miss and never a wrong hit.
    let numbered = |second: &[u8]| {
        let file = |bytes: &[u8]| Body::File {
            content: content(bytes),
            length: bytes.len() as u64,
            node: Some(1),
        };
        directory(vec![
            ("a", Entry::new(file(b"same"), 0o644)),
            ("b", Entry::new(file(second), 0o644)),
        ])
        .digest()
    };
    assert_ne!(numbered(b"same"), numbered(b"other"));

    let mut written = Framed::new("atomos tree");
    for (name, kind, held) in [
        (&b""[..], &b"directory"[..], &[][..]),
        (
            b"a",
            b"file",
            &[&content(b"same")[..], &4_u64.to_le_bytes()][..],
        ),
        (
            b"b",
            b"hardlink",
            &[&b"a"[..], &content(b"same")[..], &4_u64.to_le_bytes()][..],
        ),
    ] {
        written.field(name).field(kind);
        for part in held {
            written.field(part);
        }
        let mode: u32 = if name.is_empty() { 0o755 } else { 0o644 };
        written
            .field(&mode.to_le_bytes())
            .field(&0_u32.to_le_bytes())
            .field(&0_u32.to_le_bytes())
            .field(&0_i64.to_le_bytes())
            .field(&0_u32.to_le_bytes())
            .field(&0_u64.to_le_bytes());
    }
    assert_eq!(linked(17).digest(), written.finish());
}

/// Verifies: REQ-BUILD-726. Technique: state-transition -- an entry
/// listed at a path where one is. Oracle: specification (one entry a path:
/// the later listing stands, as a reader that read the path again found
/// it).
#[test]
fn an_entry_listed_again_at_its_path_takes_the_earlier_one_s_place() {
    let mut again = directory(vec![("a", Entry::new(Body::Fifo, 0o600))]);
    again.insert("a", Entry::new(Body::Directory, 0o755));
    let once = directory(vec![("a", Entry::new(Body::Directory, 0o755))]);
    assert_eq!(again.digest(), once.digest());
    assert_eq!(again, once);
}

/// Verifies: REQ-BUILD-726. Technique: example. Oracle: definition (the
/// epoch is the time zero; a time on the second has no nanoseconds).
#[test]
fn a_time_on_the_second_has_no_nanoseconds() {
    assert_eq!(Time::EPOCH, Time::at(0));
    assert_eq!(
        Time::at(-1),
        Time {
            seconds: -1,
            nanoseconds: 0
        }
    );
}
