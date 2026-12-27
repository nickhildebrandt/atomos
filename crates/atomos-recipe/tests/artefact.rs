// SPDX-License-Identifier: Apache-2.0

//! A recipe's artefact and its two digests: the output digest of all it
//! holds, and the interface digest of all of it but its shared libraries'
//! code (02-recipekeys; basebuildplan §3.2).

use atomos_recipe::artefact::{Artefact, Content, Unread};

/// A minimal ELF64 object for x86-64 of the second kind (`ET_DYN`): the
/// file header, one loaded segment over it all and at 0x200, for a program, its
/// loader's name (`PT_INTERP`), for a library an empty dynamic section
/// (`PT_DYNAMIC`); `code` after it, read by nothing a linker reads.
fn elf(program: bool, code: &[u8]) -> Vec<u8> {
    let mut out = vec![0u8; 0x200];
    out[..4].copy_from_slice(b"\x7fELF");
    out[4] = 2;
    out[5] = 1;
    out[0x10..0x12].copy_from_slice(&3u16.to_le_bytes());
    out[0x12..0x14].copy_from_slice(&62u16.to_le_bytes());
    out[0x20..0x28].copy_from_slice(&0x40u64.to_le_bytes());
    out[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
    let loader = b"/lib64/ld-linux-x86-64.so.2\0";
    let empty = [0u8; 16];
    let mut headers = vec![(1u32, 0u64, 0x1000u64)];
    if program {
        headers.push((3, 0x200, loader.len() as u64));
    } else {
        headers.push((2, 0x200, empty.len() as u64));
    }
    out[0x38..0x3a].copy_from_slice(&u16::try_from(headers.len()).unwrap_or(0).to_le_bytes());
    for (index, (kind, offset, size)) in headers.iter().enumerate() {
        let at = 0x40 + index * 56;
        out[at..at + 4].copy_from_slice(&kind.to_le_bytes());
        out[at + 8..at + 16].copy_from_slice(&offset.to_le_bytes());
        out[at + 16..at + 24].copy_from_slice(&offset.to_le_bytes());
        out[at + 32..at + 40].copy_from_slice(&size.to_le_bytes());
    }
    out.extend_from_slice(if program { &loader[..] } else { &empty[..] });
    out.extend_from_slice(code);
    out
}

/// A file of `bytes`, readable by all.
fn file(bytes: &[u8]) -> Content {
    Content::File {
        mode: 0o644,
        bytes: bytes.to_vec(),
    }
}

/// An artefact of a library, its header, a link to the library and the
/// directory they are in, the library's code `code`.
fn library(code: &[u8]) -> Artefact {
    let mut artefact = Artefact::new();
    artefact.insert("usr/lib", Content::Directory { mode: 0o755 });
    artefact.insert("usr/lib/libz.so.1.3", file(&elf(false, code)));
    artefact.insert(
        "usr/lib/libz.so.1",
        Content::Link {
            target: "libz.so.1.3".to_owned(),
        },
    );
    artefact.insert(
        "usr/include/zlib.h",
        file(b"#define ZLIB_VERSION \"1.3\"\n"),
    );
    artefact
}

/// Verifies: REQ-BUILD-703. Technique: metamorphic -- each path's kind,
/// mode, bytes or target changed alone, and the paths given in another
/// order. Oracle: the invariant that the output digest is of every path
/// and what is there, and of nothing else.
#[test]
fn an_artefact_s_output_digest_is_every_path_and_what_is_there() {
    let base = library(b"code");
    let output = base.output();
    let mut reversed = Artefact::new();
    let entries: Vec<(String, Content)> = base
        .entries()
        .map(|(path, content)| (path.to_owned(), content.clone()))
        .collect();
    for (path, content) in entries.into_iter().rev() {
        reversed.insert(path, content);
    }
    assert_eq!(reversed.output(), output, "the order paths are given in");
    let changes: [(&str, Content); 5] = [
        ("usr/lib", Content::Directory { mode: 0o700 }),
        (
            "usr/lib/libz.so.1",
            Content::Link {
                target: "libz.so.1.4".to_owned(),
            },
        ),
        (
            "usr/include/zlib.h",
            Content::File {
                mode: 0o600,
                bytes: b"#define ZLIB_VERSION \"1.3\"\n".to_vec(),
            },
        ),
        (
            "usr/include/zlib.h",
            file(b"#define ZLIB_VERSION \"1.4\"\n"),
        ),
        ("usr/include/zconf.h", file(b"")),
    ];
    for (path, content) in changes {
        let mut other = base.clone();
        other.insert(path, content);
        assert_ne!(other.output(), output, "{path}");
        assert_ne!(other.interface(), base.interface(), "{path}");
    }
    // A file and a link of one target, or a directory, are not one another.
    let mut as_file = Artefact::new();
    as_file.insert("x", file(b"y"));
    let mut as_link = Artefact::new();
    as_link.insert(
        "x",
        Content::Link {
            target: "y".to_owned(),
        },
    );
    assert_ne!(as_file.output(), as_link.output());
}

/// Verifies: REQ-BUILD-703. Technique: metamorphic -- a library's code
/// changed under the same interface, and a program's. Oracle:
/// basebuildplan §3.2 -- the interface digest holds a shared library's
/// interface to a linker in place of its code, and everything else whole.
#[test]
fn a_library_s_code_is_no_part_of_the_interface_digest() {
    let base = library(b"one body");
    let other = library(b"another body, longer");
    assert_ne!(base.output(), other.output());
    assert_eq!(base.interface(), other.interface());
    let digests = base.digests();
    assert_eq!(
        (digests.output, digests.interface),
        (base.output(), base.interface())
    );
    // The interface of a library holds its mode and its path.
    let mut moved = base.clone();
    moved.insert(
        "usr/lib/libz.so.1.3",
        Content::File {
            mode: 0o755,
            bytes: elf(false, b"one body"),
        },
    );
    assert_ne!(moved.interface(), base.interface());
    // A program is held whole, and so is a file that is no ELF.
    let program = |code: &[u8]| {
        let mut artefact = Artefact::new();
        artefact.insert("usr/bin/xz", file(&elf(true, code)));
        artefact
    };
    assert_ne!(program(b"one").interface(), program(b"two").interface());
    let mut cut = Artefact::new();
    cut.insert("usr/lib/libz.so.1.3", file(&elf(false, b"")[..0x30]));
    let mut cut_otherwise = Artefact::new();
    cut_otherwise.insert("usr/lib/libz.so.1.3", file(&elf(false, b"")[..0x31]));
    assert_ne!(cut.interface(), cut_otherwise.interface());
}

/// Verifies: REQ-BUILD-703. Technique: partition -- a tree of each kind of
/// path, and each kind of path no artefact holds. Oracle: the tree as it
/// was written, and each refusal naming its path.
#[test]
fn a_tree_is_read_as_the_artefact_it_is() {
    use std::os::unix::fs::PermissionsExt as _;
    // The kit's directory (§5d rule 31), whose path is short wherever it
    // lies: a socket is bound in the tree.
    let top = atomos_testkit::shallow::directory("recipe-artefact")
        .expect("a directory of the test's own");
    let at = |path: &str| top.path().join(path);
    std::fs::create_dir_all(at("usr/lib")).expect("its directories");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test gives the tree it just wrote its modes"
    )]
    std::fs::set_permissions(at("usr/lib"), std::fs::Permissions::from_mode(0o750))
        .expect("its mode");
    std::fs::write(at("usr/lib/libz.so.1.3"), b"bytes").expect("a file");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test gives the tree it just wrote its modes"
    )]
    std::fs::set_permissions(
        at("usr/lib/libz.so.1.3"),
        std::fs::Permissions::from_mode(0o640),
    )
    .expect("its mode");
    std::os::unix::fs::symlink("libz.so.1.3", at("usr/lib/libz.so.1")).expect("a link");
    let read = Artefact::read(top.path()).expect("read");
    let mode = |path: &str| {
        std::fs::symlink_metadata(at(path))
            .expect("there")
            .permissions()
            .mode()
            & 0o7777
    };
    let mut expected = Artefact::new();
    expected.insert("usr", Content::Directory { mode: mode("usr") });
    expected.insert("usr/lib", Content::Directory { mode: 0o750 });
    expected.insert(
        "usr/lib/libz.so.1.3",
        Content::File {
            mode: 0o640,
            bytes: b"bytes".to_vec(),
        },
    );
    expected.insert(
        "usr/lib/libz.so.1",
        Content::Link {
            target: "libz.so.1.3".to_owned(),
        },
    );
    assert_eq!(read, expected);
    // A socket is no path an install leaves.
    let socket = at("usr/lib/socket");
    let _listener = std::os::unix::net::UnixListener::bind(&socket).expect("a socket");
    let refused = Artefact::read(top.path()).expect_err("a socket");
    assert!(matches!(&refused, Unread::Special { path } if *path == socket));
    assert!(
        refused
            .to_string()
            .contains("neither a file, a link nor a directory")
    );
    std::fs::remove_file(&socket).expect("removed");
    // A name, or a link's target, that is no UTF-8.
    let unnamed = top
        .path()
        .join(<std::ffi::OsStr as std::os::unix::ffi::OsStrExt>::from_bytes(b"\xff"));
    std::fs::write(&unnamed, b"").expect("a file");
    let refused = Artefact::read(top.path()).expect_err("unnamed");
    assert!(matches!(&refused, Unread::Unnamed { path } if *path == unnamed));
    assert!(
        refused
            .to_string()
            .contains("is named otherwise than in UTF-8")
    );
    std::fs::remove_file(&unnamed).expect("removed");
    std::os::unix::fs::symlink(&unnamed, at("usr/lib/pointing")).expect("a link");
    let refused = Artefact::read(top.path()).expect_err("untargeted");
    assert!(matches!(&refused, Unread::Untargeted { path } if *path == at("usr/lib/pointing")));
    assert!(
        refused
            .to_string()
            .contains("a link to a target not named in UTF-8")
    );
    // A top that is not there.
    let missing = at("missing");
    let refused = Artefact::read(&missing).expect_err("missing");
    assert!(matches!(&refused, Unread::Io { path, .. } if *path == missing));
    assert!(refused.to_string().contains("cannot be read"));
}
