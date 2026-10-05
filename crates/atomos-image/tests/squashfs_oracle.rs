// SPDX-License-Identifier: Apache-2.0

//! Our image, read by somebody else's implementation.
//!
//! [Decision 0005] keeps `mksquashfs` as the oracle long after it stops being
//! a build dependency: it is the reference implementation of the format, and
//! agreeing with the reader in `squashfs_reader/` only proves that two things
//! written from the same description read it the same way. This proves that
//! the image is a squashfs rather than a private format that resembles one.
//!
//! **These tests are `#[ignore]`d.** They need `unsquashfs` installed, and a
//! test that fails on a machine without it would make the tool a dependency of
//! the test suite — which is what §3 moved it out of. The pipeline runs them
//! when the tool is there and reports a skip when it is not
//! (`ci/run-all.sh integration`), so the absence is visible rather than
//! silent.
//!
//! §3 permits this: a test runs on our machines and may consult a reference
//! implementation. A build runs on the operator's and may not.
//!
//! [Decision 0005]: ../../../docs/decisions/0005-own-squashfs-writer.md

use std::collections::BTreeMap;
use std::io::Cursor;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::process::Command;

use atomos_image::squashfs::{Attribute, BLOCK_SIZE, Content, Node, Tree, Zstd, write};

/// A directory of our own under the system's temporary one, named after the
/// test so that two of them cannot collide.
/// A directory of one test's own, gone when the test is, and named by the
/// process as well, so that two runs at once do not empty each other's.
struct Workspace(PathBuf);

impl std::ops::Deref for Workspace {
    type Target = Path;

    fn deref(&self) -> &Path {
        &self.0
    }
}

impl Drop for Workspace {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn workspace(name: &str) -> Workspace {
    let path = std::env::temp_dir().join(format!(
        "atomos-squashfs-oracle-{name}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).expect("a writable temporary directory");
    Workspace(path)
}

fn image_of(tree: &Tree<'_>, at: &Path) -> PathBuf {
    let mut buffer = Cursor::new(Vec::new());
    write(tree, &mut buffer, &Zstd::default()).expect("a writable tree");
    let path = at.join("image.squashfs");
    std::fs::write(&path, buffer.into_inner()).expect("a writable file");
    path
}

/// Run `unsquashfs`, returning its output and refusing to pass on failure.
fn unsquashfs(arguments: &[&str]) -> String {
    let output = Command::new("unsquashfs")
        .args(arguments)
        .output()
        .expect("unsquashfs is installed; this test is ignored unless the pipeline says so");
    assert!(
        output.status.success(),
        "unsquashfs {arguments:?} failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8_lossy(&output.stdout).into_owned()
}

fn file(mode: u16, data: &[u8]) -> Node<'_> {
    Node {
        mode,
        uid: 0,
        gid: 0,
        mtime: 0,
        xattrs: Vec::new(),
        content: Content::File(data),
    }
}

fn noise(len: usize) -> Vec<u8> {
    (0..len)
        .map(|index| {
            let scrambled = (index as u64).wrapping_mul(2_654_435_761) >> 11;
            u8::try_from(scrambled & 0xFF).unwrap()
        })
        .collect()
}

/// A tree with one of everything the writer can produce.
fn populated<'a>(big: &'a [u8], tree: &mut Tree<'a>) {
    tree.add("etc/hostname", file(0o644, b"atomos\n")).unwrap();
    tree.add("etc/os-release", file(0o600, b"ID=atomos\n"))
        .unwrap();
    tree.add("usr/lib/big", file(0o644, big)).unwrap();
    tree.add("usr/lib/tiny", file(0o444, b"x")).unwrap();
    tree.add("srv/data", Node::directory(0o750)).unwrap();
    tree.add(
        "bin",
        Node {
            mode: 0o777,
            uid: 0,
            gid: 0,
            mtime: 0,
            xattrs: Vec::new(),
            content: Content::Symlink(b"usr/bin".to_vec()),
        },
    )
    .unwrap();
    tree.add(
        "etc/hostname.bak",
        Node {
            mode: 0o644,
            uid: 0,
            gid: 0,
            mtime: 0,
            xattrs: Vec::new(),
            content: Content::HardLink("etc/hostname".to_owned()),
        },
    )
    .unwrap();
    tree.add(
        "home/nick/note",
        Node {
            mode: 0o600,
            uid: 1000,
            gid: 1000,
            mtime: 0,
            xattrs: Vec::new(),
            content: Content::File(b"private"),
        },
    )
    .unwrap();
    tree.add(
        "usr/bin/marked",
        Node {
            mode: 0o755,
            uid: 0,
            gid: 0,
            mtime: 0,
            xattrs: vec![Attribute {
                name: b"user.origin".to_vec(),
                value: b"atomos".to_vec(),
            }],
            content: Content::File(b"ELF"),
        },
    )
    .unwrap();
}

#[test]
#[ignore = "needs unsquashfs; the mechanism stage runs it or reports a skip"]
fn the_reference_implementation_accepts_the_superblock() {
    let at = workspace("superblock");
    let mut tree = Tree::new();
    let big = noise(BLOCK_SIZE as usize + 999);
    populated(&big, &mut tree);
    let image = image_of(&tree, &at);

    let report = unsquashfs(&["-s", image.to_str().unwrap()]);
    assert!(report.contains("valid SQUASHFS 4:0 superblock"), "{report}");
    assert!(report.contains("Compression zstd"), "{report}");
    assert!(report.contains("Block size 131072"), "{report}");
    assert!(
        report.contains("not exportable"),
        "the export table is absent and the flag must say so: {report}"
    );
}

#[test]
#[ignore = "needs unsquashfs; the mechanism stage runs it or reports a skip"]
fn the_reference_implementation_reads_the_longest_name_and_link_target_allowed() {
    // The limits the writer refuses past are the ones a reader holds to: a
    // 256-byte name and a 4095-byte target come back whole.
    let at = workspace("longest");
    let name = "n".repeat(256);
    let target = "t".repeat(4095);
    let mut tree = Tree::new();
    tree.add(&format!("srv/{name}"), file(0o644, b"x")).unwrap();
    tree.add(
        "srv/far",
        Node {
            mode: 0o777,
            uid: 0,
            gid: 0,
            mtime: 0,
            xattrs: Vec::new(),
            content: Content::Symlink(target.as_bytes().to_vec()),
        },
    )
    .unwrap();
    let image = image_of(&tree, &at);
    let listing = unsquashfs(&["-lls", image.to_str().unwrap()]);
    assert!(
        listing.contains(&format!("squashfs-root/srv/{name}")),
        "{listing}"
    );
    assert!(
        listing.contains(&format!("squashfs-root/srv/far -> {target}")),
        "{listing}"
    );
}

#[test]
#[ignore = "needs unsquashfs; the mechanism stage runs it or reports a skip"]
fn the_reference_implementation_lists_the_tree_we_wrote() {
    let at = workspace("listing");
    let mut tree = Tree::new();
    let big = noise(BLOCK_SIZE as usize + 999);
    populated(&big, &mut tree);
    let image = image_of(&tree, &at);

    let listing = unsquashfs(&["-lls", image.to_str().unwrap()]);
    // Keyed by the path column rather than by the last word: a symlink row
    // ends with its target, so `last()` would file it under the wrong name.
    let rows: BTreeMap<&str, &str> = listing
        .lines()
        .filter_map(|line| {
            let path = line
                .split_whitespace()
                .find(|word| word.starts_with("squashfs-root"))?;
            Some((path, line))
        })
        .collect();

    for (path, expected) in [
        ("squashfs-root/etc/hostname", "-rw-r--r-- root/root"),
        ("squashfs-root/etc/os-release", "-rw------- root/root"),
        ("squashfs-root/usr/lib/tiny", "-r--r--r-- root/root"),
        ("squashfs-root/srv/data", "drwxr-x--- root/root"),
        ("squashfs-root/home/nick/note", "-rw------- nick/nick"),
    ] {
        let row = rows
            .get(path)
            .unwrap_or_else(|| panic!("{path} is not in the listing:\n{listing}"));
        assert!(
            row.starts_with(expected),
            "for {path} expected {expected:?}, got {row:?}"
        );
    }
    let link = rows["squashfs-root/bin"];
    assert!(
        link.starts_with("lrwxrwxrwx"),
        "not listed as a link: {link}"
    );
    assert!(
        link.ends_with("-> usr/bin"),
        "the target is not the one written: {link}"
    );
}

#[test]
#[ignore = "needs unsquashfs; the mechanism stage runs it or reports a skip"]
fn the_reference_implementation_extracts_what_went_in() {
    // The round trip, across an implementation boundary: contents, modes,
    // symlink targets, hard-link identity and attributes, as somebody else's
    // reader sees them.
    let at = workspace("extract");
    let mut tree = Tree::new();
    let big = noise(BLOCK_SIZE as usize * 2 + 4321);
    populated(&big, &mut tree);
    let image = image_of(&tree, &at);

    let out = at.join("extracted");
    unsquashfs(&[
        "-d",
        out.to_str().unwrap(),
        "-xattrs",
        image.to_str().unwrap(),
    ]);

    assert_eq!(std::fs::read(out.join("usr/lib/big")).unwrap(), big);
    assert_eq!(
        std::fs::read(out.join("etc/hostname")).unwrap(),
        b"atomos\n"
    );
    assert_eq!(
        std::fs::read_link(out.join("bin")).unwrap(),
        Path::new("usr/bin")
    );

    // Modes: the ones unsquashfs can set without privilege.
    let mode = |path: &str| {
        std::fs::metadata(out.join(path))
            .unwrap()
            .permissions()
            .mode()
            & 0o7777
    };
    assert_eq!(mode("etc/os-release"), 0o600);
    assert_eq!(mode("srv/data"), 0o750);
    assert_eq!(mode("usr/lib/tiny"), 0o444);

    // Hard link: one inode, two names. The whole point of the construct.
    let one = std::fs::metadata(out.join("etc/hostname")).unwrap();
    let other = std::fs::metadata(out.join("etc/hostname.bak")).unwrap();
    assert_eq!(one.ino(), other.ino(), "two inodes is two files");
    assert_eq!(one.nlink(), 2);

    // An attribute a test can set without privilege. The capability in the
    // other tests needs root and is checked by our own reader instead.
    let value = std::fs::read(out.join("usr/bin/marked"))
        .map(|_| ())
        .and_then(|()| {
            let mut buffer = vec![0u8; 64];
            let read = read_xattr(&out.join("usr/bin/marked"), "user.origin", &mut buffer)?;
            buffer.truncate(read);
            Ok(buffer)
        });
    assert_eq!(value.expect("the attribute survived"), b"atomos");
}

/// Read one extended attribute, through the same interface `getfattr` uses.
///
/// Written here rather than pulled in as a dependency: one call, in one test.
fn read_xattr(path: &Path, name: &str, buffer: &mut [u8]) -> std::io::Result<usize> {
    let output = Command::new("python3")
        .arg("-c")
        .arg("import os,sys; sys.stdout.buffer.write(os.getxattr(sys.argv[1], sys.argv[2]))")
        .arg(path)
        .arg(name)
        .output()?;
    if !output.status.success() {
        return Err(std::io::Error::other(
            String::from_utf8_lossy(&output.stderr).into_owned(),
        ));
    }
    let len = output.stdout.len().min(buffer.len());
    buffer[..len].copy_from_slice(&output.stdout[..len]);
    Ok(len)
}
