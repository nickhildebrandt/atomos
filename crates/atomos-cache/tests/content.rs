// SPDX-License-Identifier: Apache-2.0

//! The base's one store (roadmap M15.123, D-20261224-0138-5), held to its
//! specification: a tree is kept in its normal form, one manifest whoever
//! keeps it; a file is kept once however many trees or downloads hold it;
//! what is laid again is what was read; the output index is written once,
//! a second output under a key a finding; what follows an action is keyed
//! by its output, so that an output made again unchanged moves nothing
//! after it; a namespace reads only what it may trust; and a collection
//! keeps every root's closure.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::Write as _;
use std::os::unix::fs::{MetadataExt as _, PermissionsExt as _};
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use atomos_cache::Store;
use atomos_cache::collection::{Domain, Layout, Place, Policy};
use atomos_cache::content::manifest::{Manifest, Part};
use atomos_cache::content::outputs::{
    Action, BaseLine, Found, Key, Namespace, Output, Plan, Recorded, Standing, Unordered, key,
};
use atomos_cache::content::tree::{
    self, CAPABILITY, Malformed, Reading, Refused, RelativePath, Times, normal, top,
};
use atomos_cache::content::{BLOBS, Contents, Digest, MANIFESTS, OUTPUTS, Unkept};
use atomos_cache::roots::{Anchor, Registration, Root, Roots};
use atomos_cache::usage::Usage;
use atomos_tree_digest::{Body, Entry, Time, Tree};

/// A directory of the test's own, removed when it ends.
fn scratch(name: &str) -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix(&format!("atomos-content-{name}-"))
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own")
}

/// `bytes` as a Zstandard frame at `level`, made by the workspace's one
/// encoder, as the store makes its own.
fn frame_of(bytes: &[u8], level: i32) -> Vec<u8> {
    let mut encoder = atomos_archive_encoder::Encoder::new(
        atomos_archive_encoder::Encoding::Zstd(level),
        Vec::new(),
    )
    .expect("an encoder");
    encoder.write_all(bytes).expect("encoded");
    encoder.finish().expect("a frame")
}

/// A path inside a tree.
fn path(text: &str) -> RelativePath {
    RelativePath::new(text.as_bytes().to_vec()).expect("a path")
}

/// A built tree of one file at `name`, of mode 0644, holding `length`
/// bytes named `content`.
fn one_file(name: &str, content: Digest, length: u64) -> Tree {
    let mut tree = Tree::new(top(Times::Epoch(EPOCH)));
    tree.insert(
        name,
        Entry::new(
            Body::File {
                content: content.0,
                length,
                node: None,
            },
            0o644,
        )
        .at(EPOCH),
    );
    normal(&tree).expect("a tree in the normal form");
    tree
}

/// The time every entry of a built tree has: a recipe's
/// `SOURCE_DATE_EPOCH`.
const EPOCH: Time = Time::at(1_766_534_400);

/// What an entry of a store starts with, as the store writes it: its
/// format's name, then the payload's length.
const MAGIC: &[u8] = b"atomos-cache\n";

/// How long an entry's header is.
const HEADER: usize = MAGIC.len() + 8;

/// What an entry kept compressed starts with: its format's name, then the
/// length of its frame and of the bytes it holds.
const COMPRESSED: &[u8] = b"atomos-cache-zstd\n";

/// How long a compressed entry's header is.
const COMPRESSED_HEADER: usize = COMPRESSED.len() + 16;

/// A reading of a built tree, with no capability declared.
fn built() -> Reading<'static> {
    static NONE: std::sync::OnceLock<BTreeMap<RelativePath, Vec<u8>>> = std::sync::OnceLock::new();
    Reading {
        times: Times::Epoch(EPOCH),
        capabilities: NONE.get_or_init(BTreeMap::new),
    }
}

/// A file at `at`, holding `bytes`, with `mode`, last changed `when`.
fn file(at: &Path, bytes: &[u8], mode: u32, when: SystemTime) {
    if let Some(parent) = at.parent() {
        fs::create_dir_all(parent).expect("its directory");
    }
    fs::write(at, bytes).expect("written");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test gives the file it just wrote its mode"
    )]
    fs::set_permissions(at, fs::Permissions::from_mode(mode)).expect("its mode");
    fs::File::options()
        .write(true)
        .open(at)
        .and_then(|opened| opened.set_modified(when))
        .expect("its time");
}

/// An artefact as a recipe might install it: a library, its link, a
/// program, a file under two names, and a sparse file.
fn artefact(root: &Path, when: SystemTime) {
    file(&root.join("usr/lib/libz.so.1.3"), &[7; 5000], 0o644, when);
    std::os::unix::fs::symlink("libz.so.1.3", root.join("usr/lib/libz.so.1")).expect("a link");
    file(
        &root.join("usr/bin/minigzip"),
        b"\x7fELF program",
        0o755,
        when,
    );
    // `a/x` is walked before `a-b`, and `a-b` comes first in the tree's
    // order: the file is kept under `a-b`.
    file(&root.join("a/x"), b"one file, two names", 0o600, when);
    fs::hard_link(root.join("a/x"), root.join("a-b")).expect("a second name");
    let sparse = fs::File::create(root.join("usr/sparse")).expect("made");
    sparse.set_len(1 << 20).expect("a hole of a mebibyte");
    std::os::unix::fs::FileExt::write_all_at(&sparse, b"data in the middle", 1 << 19)
        .expect("written");
}

/// The tree read at `root` as it was built.
fn read(root: &Path) -> Tree {
    tree::read(root, &built()).expect("read").tree
}

/// Verifies: REQ-BUILD-7, REQ-BUILD-6. Technique: metamorphic. Oracle: relation.
#[test]
fn two_stores_of_one_tree_at_two_times_are_one_manifest_and_what_is_laid_reads_back_the_same() {
    // Technique: metamorphic -- the same tree made at two times, and laid
    // again. Oracle: the normal form (the brief): the time is the recipe's
    // epoch, the mode kept, no owner, hard links and holes kept.
    let first = scratch("first");
    let second = scratch("second");
    artefact(
        first.path(),
        SystemTime::UNIX_EPOCH + Duration::from_secs(1_000),
    );
    artefact(second.path(), SystemTime::now());
    let tree = read(first.path());
    assert_eq!(tree, read(second.path()), "one tree, whenever it was made");
    let node = |name: &str| match tree.below().get(name.as_bytes()).map(|entry| &entry.body) {
        Some(Body::File { node, .. }) => *node,
        _ => None,
    };
    assert_eq!(
        (node("a-b"), node("a/x")),
        (Some(0), Some(0)),
        "one file of two names"
    );
    assert!(matches!(
        tree.below()
            .get(&b"usr/bin/minigzip"[..])
            .map(|entry| (&entry.body, entry.mode)),
        Some((Body::File { .. }, 0o755))
    ));
    assert!(matches!(
        tree.below()
            .get(&b"usr/sparse"[..])
            .map(|entry| &entry.body),
        Some(Body::File {
            length: 1_048_576,
            ..
        })
    ));

    let cache = scratch("cache");
    let contents = Contents::open(cache.path(), None).expect("opened");
    let found = tree::read(first.path(), &built()).expect("read");
    let manifest = Manifest {
        parts: BTreeMap::from([(Part::Runtime, found.tree)]),
    };
    let digest = contents.keep(&manifest, &found.files).expect("kept");
    assert_eq!(digest, manifest.digest());
    assert_eq!(
        contents.manifest(&digest).expect("read"),
        Some(manifest.clone())
    );

    let laid = scratch("laid");
    let into = laid.path().join("tree");
    contents.lay(&tree, &into).expect("laid");
    assert_eq!(
        read(&into),
        tree,
        "what is laid reads back as the same tree"
    );
    let minigzip = fs::metadata(into.join("usr/bin/minigzip")).expect("there");
    assert_eq!(minigzip.mode() & 0o7777, 0o755);
    assert_eq!(minigzip.mtime(), EPOCH.seconds);
    let link = fs::symlink_metadata(into.join("usr/lib/libz.so.1")).expect("there");
    assert_eq!(
        link.mtime(),
        EPOCH.seconds,
        "a link's own time, not its target's"
    );
    assert_eq!(
        fs::metadata(into.join("a/x")).expect("there").ino(),
        fs::metadata(into.join("a-b")).expect("there").ino(),
        "one file under two names"
    );
    let sparse = fs::metadata(into.join("usr/sparse")).expect("there");
    assert!(
        sparse.blocks() * 512 < 1 << 20,
        "{} blocks",
        sparse.blocks()
    );
    assert_eq!(fs::metadata(&into).expect("there").mtime(), EPOCH.seconds);
}

/// Verifies: REQ-BUILD-7. Technique: partition. Oracle: specification.
#[test]
fn a_source_keeps_its_own_times_and_a_tree_of_one_time_has_none_of_its_own() {
    // Technique: equivalence partitions of `Times`. Oracle: the normal
    // form: sources keep their archive's times exactly (automake's rules).
    let source = scratch("source");
    let when = SystemTime::UNIX_EPOCH + Duration::from_nanos(1_700_000_000_123_456_789);
    file(
        &source.path().join("configure"),
        b"#!/bin/sh\n",
        0o755,
        when,
    );
    file(
        &source.path().join("configure.ac"),
        b"AC_INIT\n",
        0o644,
        SystemTime::UNIX_EPOCH,
    );
    let none = BTreeMap::new();
    let tree = tree::read(
        source.path(),
        &Reading {
            times: Times::Own,
            capabilities: &none,
        },
    )
    .expect("read")
    .tree;
    assert_eq!(
        tree.below().get(&b"configure"[..]).map(|entry| entry.time),
        Some(Time {
            seconds: 1_700_000_000,
            nanoseconds: 123_456_789
        })
    );
    let cache = scratch("cache");
    let contents = Contents::open(cache.path(), None).expect("opened");
    let found = tree::read(
        source.path(),
        &Reading {
            times: Times::Own,
            capabilities: &none,
        },
    )
    .expect("read");
    // Kept, a manifest of a source's tree names each entry's own time, and
    // reads back as it was.
    let manifest = Manifest {
        parts: BTreeMap::from([(Part::Runtime, found.tree.clone())]),
    };
    let digest = contents.keep(&manifest, &found.files).expect("kept");
    assert_eq!(contents.manifest(&digest).expect("read"), Some(manifest));
    let laid = scratch("laid");
    contents
        .lay(&found.tree, &laid.path().join("source"))
        .expect("laid");
    let configure = fs::metadata(laid.path().join("source/configure")).expect("there");
    assert_eq!(
        (configure.mtime(), configure.mtime_nsec()),
        (1_700_000_000, 123_456_789)
    );
    let mut late = Tree::new(top(Times::Epoch(EPOCH)));
    late.insert(
        "a",
        Entry::new(Body::Directory, 0o755).at(Time::at(EPOCH.seconds + 1)),
    );
    assert_eq!(
        normal(&late),
        Err(Malformed(
            "an entry whose time is not the one the tree has for all"
        ))
    );
}

/// Verifies: REQ-BUILD-7. Technique: example -- files with an owner and an
/// extended attribute of their own. Oracle: specification (`content::tree`:
/// every entry root's, and no attribute but a declared capability).
#[test]
fn a_tree_read_holds_root_s_and_the_declared_capability_alone() {
    // What the disk says beyond the normal form never widens it: the
    // test's account owns every file, one carries an attribute of its own,
    // and the part read holds neither.
    let root = scratch("owned");
    file(
        &root.path().join("bin/tool"),
        b"tool",
        0o755,
        SystemTime::now(),
    );
    file(
        &root.path().join("bin/ping"),
        b"ping",
        0o755,
        SystemTime::now(),
    );
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test marks the file it just wrote"
    )]
    atomos_syscall::fs::setxattr(
        root.path().join("bin/tool").as_path(),
        "user.atomos-note",
        b"kept nowhere",
    )
    .expect("an attribute of the file's own");
    let declared = BTreeMap::from([(path("bin/ping"), b"\x01\x00\x00\x02cap".to_vec())]);
    let tree = tree::read(
        root.path(),
        &Reading {
            times: Times::Epoch(EPOCH),
            capabilities: &declared,
        },
    )
    .expect("read")
    .tree;
    for (name, entry) in tree.below() {
        assert_eq!((entry.uid, entry.gid), (0, 0), "{name:?}: root's");
    }
    assert_eq!(
        tree.below()
            .get(&b"bin/tool"[..])
            .map(|entry| entry.attributes.len()),
        Some(0),
        "no attribute of the disk's own"
    );
    assert_eq!(
        tree.below().get(&b"bin/ping"[..]).map(|entry| entry
            .attributes
            .keys()
            .cloned()
            .collect::<Vec<_>>()),
        Some(vec![CAPABILITY.to_vec()]),
        "the declared capability alone"
    );
    assert_eq!(normal(&tree), Ok(()));
}

/// Verifies: REQ-BUILD-7. Technique: example -- a tree handed to the store
/// that no reading of it makes. Oracle: specification (`content::tree`:
/// nothing but directories, files and links is a tree's).
#[test]
fn a_tree_of_a_kind_no_kept_tree_holds_is_never_laid() {
    let cache = scratch("unlayable");
    let contents = Contents::open(cache.path(), None).expect("opened");
    let mut pipe = Tree::new(top(Times::Epoch(EPOCH)));
    pipe.insert("pipe", Entry::new(Body::Fifo, 0o644).at(EPOCH));
    let laid = scratch("unlayable-laid");
    let into = laid.path().join("tree");
    let refused = contents.lay(&pipe, &into);
    assert!(
        matches!(&refused, Err(Refused::Malformed { source, .. })
        if *source == Malformed(
            "a summarised file, a device, a FIFO or a socket, which no kept tree holds"
        )),
        "{refused:?}"
    );
    assert!(!into.exists(), "what was laid is taken away");
}

/// Verifies: REQ-BUILD-7. Technique: decision-table. Oracle: specification.
#[test]
fn a_capability_is_carried_only_where_declared_and_on_a_file() {
    // Technique: decision table -- declared on a file, on a directory, on
    // a second name of a file. Oracle: the normal form: no extended
    // attribute but `security.capability`, where a recipe declares it.
    let root = scratch("capability");
    file(
        &root.path().join("usr/bin/ping"),
        b"ping",
        0o755,
        SystemTime::now(),
    );
    fs::hard_link(
        root.path().join("usr/bin/ping"),
        root.path().join("usr/bin/ping6"),
    )
    .expect("a second name");
    let declared = BTreeMap::from([(path("usr/bin/ping"), b"\x01\x00\x00\x02cap".to_vec())]);
    let tree = tree::read(
        root.path(),
        &Reading {
            times: Times::Epoch(EPOCH),
            capabilities: &declared,
        },
    )
    .expect("read")
    .tree;
    // The file's capability, under both its names.
    for name in [&b"usr/bin/ping"[..], b"usr/bin/ping6"] {
        assert_eq!(
            tree.below().get(name).map(|entry| entry.attributes.clone()),
            Some(BTreeMap::from([(
                CAPABILITY.to_vec(),
                b"\x01\x00\x00\x02cap".to_vec()
            )])),
            "{name:?}"
        );
    }
    for undeclarable in ["usr/bin", "usr/bin/ping6", "usr/bin/nothing"] {
        let declared = BTreeMap::from([(path(undeclarable), b"cap".to_vec())]);
        let refused = tree::read(
            root.path(),
            &Reading {
                times: Times::Epoch(EPOCH),
                capabilities: &declared,
            },
        );
        assert!(
            matches!(&refused, Err(Refused::Unkeepable { why, .. }) if why.contains("capability declared")),
            "{undeclarable}: {refused:?}"
        );
    }
}

/// Verifies: REQ-BUILD-7. Technique: partition, fault-injection. Oracle: specification.
#[test]
fn what_no_tree_holds_is_refused_naming_it() {
    // Technique: error guessing -- a FIFO in the directory, a root that is
    // a file, a laying over something there, a content not kept.
    let root = scratch("fifo");
    atomos_syscall::fs::mknodat(
        atomos_syscall::fs::CWD,
        root.path().join("pipe").as_path(),
        atomos_syscall::fs::FileType::Fifo,
        atomos_syscall::fs::Mode::from_raw_mode(0o600),
        0,
    )
    .expect("a FIFO");
    let refused = tree::read(root.path(), &built());
    assert!(
        matches!(&refused, Err(Refused::Unkeepable { path, why }) if path.ends_with("pipe") && why.contains("FIFO")),
        "{refused:?}"
    );
    let not_a_directory = root.path().join("file");
    fs::write(&not_a_directory, b"x").expect("written");
    assert!(matches!(
        tree::read(&not_a_directory, &built()),
        Err(Refused::Unkeepable { .. })
    ));
    assert!(matches!(
        tree::read(&root.path().join("nothing"), &built()),
        Err(Refused::Io { .. })
    ));

    let source = scratch("source");
    file(
        &source.path().join("d/x"),
        b"bytes",
        0o644,
        SystemTime::now(),
    );
    let tree = read(source.path());
    let empty = scratch("empty");
    let contents = Contents::open(empty.path(), None).expect("opened");
    let unlaid = contents.lay(&tree, &empty.path().join("tree"));
    assert!(
        matches!(&unlaid, Err(Refused::Unlaid { path, .. }) if path.ends_with("d/x")),
        "{unlaid:?}"
    );
    assert!(
        !empty.path().join("tree").exists(),
        "a laying that fails leaves nothing behind"
    );
    assert!(matches!(
        contents.lay(&tree, source.path()),
        Err(Refused::Io { .. })
    ));
}

/// Verifies: REQ-BUILD-6. Technique: scenario. Oracle: specification.
#[test]
fn a_file_held_by_two_trees_or_fetched_twice_is_kept_once_and_a_changed_one_is_refused() {
    // Technique: scenario, two versions of an artefact -- the property
    // over generated ones is tests/content_properties.rs'. Oracle: "a
    // file unchanged between versions stored once"; "a source fetched
    // twice is stored once".
    let cache = scratch("cache");
    let contents = Contents::open(cache.path(), None).expect("opened");
    let mut digests = Vec::new();
    for version in ["1.3", "1.3.1"] {
        let root = scratch("version");
        file(
            &root.path().join("include/zlib.h"),
            b"unchanged header",
            0o644,
            SystemTime::now(),
        );
        file(
            &root.path().join(format!("lib/libz.so.{version}")),
            version.as_bytes(),
            0o644,
            SystemTime::now(),
        );
        let found = tree::read(root.path(), &built()).expect("read");
        digests.push(
            contents
                .keep(
                    &Manifest {
                        parts: BTreeMap::from([(Part::Development, found.tree)]),
                    },
                    &found.files,
                )
                .expect("kept"),
        );
    }
    assert_ne!(digests[0], digests[1]);
    let entries = |place: &str| {
        walkdir(&cache.path().join(place))
            .into_iter()
            .filter(|entry| !entry.starts_with(cache.path().join(place).join("staging")))
            .count()
    };
    assert_eq!(entries(BLOBS), 3, "the header once, each library once");
    assert_eq!(entries(MANIFESTS), 2);

    // A download is kept in the same place under the same name.
    let blobs = Store::open(cache.path().join(BLOBS)).expect("the blobs");
    blobs
        .put(&Digest::of(b"unchanged header").hex(), b"unchanged header")
        .expect("fetched again");
    assert_eq!(entries(BLOBS), 3);
    assert_eq!(
        contents
            .content(&Digest::of(b"unchanged header"), 16)
            .expect("read"),
        Some(b"unchanged header".to_vec())
    );

    let root = scratch("changed");
    file(
        &root.path().join("x"),
        b"as it was read",
        0o644,
        SystemTime::now(),
    );
    let found = tree::read(root.path(), &built()).expect("read");
    fs::write(root.path().join("x"), b"changed since").expect("changed");
    let unkept = contents.keep(
        &Manifest {
            parts: BTreeMap::from([(Part::Runtime, found.tree.clone())]),
        },
        &found.files,
    );
    assert!(matches!(&unkept, Err(Unkept::Changed { .. })), "{unkept:?}");
    let unfound = contents.keep(
        &Manifest {
            parts: BTreeMap::from([(Part::Runtime, found.tree)]),
        },
        &BTreeMap::new(),
    );
    let named = Digest::of(b"as it was read");
    assert_eq!(
        unfound.map_err(|unkept| unkept.to_string()),
        Err(format!(
            "the content {} is named by the tree, and no file of it was given",
            named.hex()
        ))
    );
}

/// Every file below `root`.
fn walkdir(root: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut directories = vec![root.to_path_buf()];
    while let Some(directory) = directories.pop() {
        for child in fs::read_dir(&directory).into_iter().flatten().flatten() {
            let path = child.path();
            if path.is_dir() {
                directories.push(path);
            } else {
                found.push(path);
            }
        }
    }
    found
}

/// Verifies: REQ-BUILD-6, REQ-BUILD-8. Technique: fault-injection. Oracle: specification.
#[test]
fn a_damaged_manifest_or_file_is_taken_away_and_never_served() {
    // Technique: fault injection -- a byte of each changed on the disk.
    // Oracle: Q-307, held to its digest on every read.
    let cache = scratch("cache");
    let contents = Contents::open(cache.path(), None).expect("opened");
    let root = scratch("tree");
    file(
        &root.path().join("x"),
        &[b'z'; 4096],
        0o644,
        SystemTime::now(),
    );
    let found = tree::read(root.path(), &built()).expect("read");
    let manifest = Manifest {
        parts: BTreeMap::from([(Part::Runtime, found.tree)]),
    };
    let digest = contents.keep(&manifest, &found.files).expect("kept");
    let content = Digest::of(&[b'z'; 4096]);
    for (place, name) in [(MANIFESTS, digest.hex()), (BLOBS, content.hex())] {
        let at = cache.path().join(place).join(&name[..2]).join(&name[2..]);
        let mut bytes = fs::read(&at).expect("kept");
        let last = bytes.len() - 1;
        bytes[last] ^= 0xff;
        fs::write(&at, bytes).expect("damaged");
    }
    assert_eq!(contents.manifest(&digest).expect("read"), None);
    assert_eq!(contents.content(&content, 4096).expect("read"), None);
    for (place, name) in [(MANIFESTS, digest.hex()), (BLOBS, content.hex())] {
        assert!(
            !cache
                .path()
                .join(place)
                .join(&name[..2])
                .join(&name[2..])
                .exists(),
            "{place} {name} taken away"
        );
    }
}

/// Verifies: REQ-BUILD-9. Technique: state-transition. Oracle: specification.
#[test]
fn an_output_is_recorded_once_and_a_second_different_one_is_a_finding() {
    // Technique: state transition -- unseen -> recorded -> repeated, and
    // recorded -> irreproducible with the index unchanged. Oracle:
    // primitivesplan §4.3 and roadmap M15.45, each key written once.
    let cache = scratch("cache");
    let contents = Contents::open(cache.path(), None).expect("opened");
    let index = contents.outputs();
    let action = Key([1; 32]);
    let made = Output {
        digest: Digest([2; 32]),
        took: Duration::from_secs(190),
    };
    let other = Output {
        digest: Digest([3; 32]),
        took: Duration::from_secs(1),
    };
    let namespace = Namespace::Local;
    assert_eq!(
        index.found(namespace, &action, None).expect("read"),
        Found::Unrecorded
    );
    assert_eq!(
        index.record(namespace, &action, &made).expect("recorded"),
        Recorded::First
    );
    let again = Output {
        took: Duration::from_secs(185),
        ..made
    };
    assert_eq!(
        index.record(namespace, &action, &again).expect("read"),
        Recorded::Repeated
    );
    assert_eq!(
        index.record(namespace, &action, &other).expect("read"),
        Recorded::Irreproducible {
            recorded: made,
            offered: other
        }
    );
    assert_eq!(
        index.found(namespace, &action, None).expect("read"),
        Found::Recorded(made, namespace),
        "the first stays, with the time it took"
    );
}

/// Verifies: REQ-BUILD-11. Technique: state-transition, decision-table. Oracle: specification.
#[test]
fn a_namespace_reads_only_what_it_may_trust_and_the_release_only_what_the_base_line_names() {
    // Technique: state transitions over the three namespaces, with a
    // breaker: a release entry the base line index does not name. Oracle:
    // basebuildplan §3.4, a pull request's artefact never reaches the
    // release, nothing is promoted.
    let cache = scratch("cache");
    let contents = Contents::open(cache.path(), None).expect("opened");
    let index = contents.outputs();
    let action = Key([9; 32]);
    let built_in_ci = Output {
        digest: Digest([4; 32]),
        took: Duration::from_secs(3),
    };
    index
        .record(Namespace::PullRequest(17), &action, &built_in_ci)
        .expect("recorded");
    assert_eq!(
        index
            .found(Namespace::PullRequest(17), &action, None)
            .expect("read"),
        Found::Recorded(built_in_ci, Namespace::PullRequest(17))
    );
    for elsewhere in [
        Namespace::Release,
        Namespace::Local,
        Namespace::PullRequest(18),
    ] {
        assert_eq!(
            index.found(elsewhere, &action, None).expect("read"),
            Found::Unrecorded,
            "{elsewhere:?}"
        );
    }

    let released = Output {
        digest: Digest([5; 32]),
        took: Duration::from_secs(3),
    };
    index
        .record(Namespace::Release, &action, &released)
        .expect("recorded");
    let vouching = BaseLine::new(BTreeMap::from([(action, released.digest)]));
    let not_vouching = BaseLine::new(BTreeMap::from([(action, Digest([6; 32]))]));
    assert_eq!(
        index.found(Namespace::Local, &action, None).expect("read"),
        Found::Unvouched(released),
        "no base line index, no release read"
    );
    assert_eq!(
        index
            .found(Namespace::Local, &action, Some(&not_vouching))
            .expect("read"),
        Found::Unvouched(released)
    );
    assert_eq!(
        index
            .found(Namespace::Local, &action, Some(&vouching))
            .expect("read"),
        Found::Recorded(released, Namespace::Release)
    );
    assert_eq!(
        index
            .found(Namespace::PullRequest(17), &action, Some(&not_vouching))
            .expect("read"),
        Found::Recorded(built_in_ci, Namespace::PullRequest(17)),
        "an unvouched release entry is passed over for the pull request's own"
    );
    assert_eq!(Namespace::Release.reads(), vec![Namespace::Release]);
}

/// Verifies: REQ-BUILD-9, REQ-BUILD-11. Technique: fault-injection. Oracle: specification.
#[test]
fn an_entry_that_is_no_record_of_its_key_is_neither_served_nor_written_over() {
    // Technique: error guessing -- an entry copied under another key's
    // name. Oracle: the record names its namespace and key.
    let cache = scratch("cache");
    let contents = Contents::open(cache.path(), None).expect("opened");
    let index = contents.outputs();
    let (first, second) = (Key([1; 32]), Key([2; 32]));
    let output = Output {
        digest: Digest([3; 32]),
        took: Duration::ZERO,
    };
    index
        .record(Namespace::Local, &first, &output)
        .expect("recorded");
    index
        .record(Namespace::Local, &second, &output)
        .expect("recorded");
    let named = |key: &Key| {
        walkdir(&cache.path().join(OUTPUTS))
            .into_iter()
            .find(|path| {
                atomos_cache::content::outputs::decode(&fs::read(path).expect("kept")[HEADER..])
                    .is_some_and(|(_, keyed, _)| keyed == *key)
            })
            .expect("its entry")
    };
    let (at_first, at_second) = (named(&first), named(&second));
    fs::copy(&at_first, &at_second).expect("copied over");
    assert_eq!(
        index.found(Namespace::Local, &second, None).expect("read"),
        Found::Unrecorded
    );
    assert!(index.record(Namespace::Local, &second, &output).is_err());
}

/// A plan of three actions in a chain: a library, a program linked
/// against it, an image holding the program.
fn chain(library: [u8; 32]) -> Plan {
    Plan::new(vec![
        Action {
            own: library,
            inputs: vec![],
        },
        Action {
            own: [20; 32],
            inputs: vec![0],
        },
        Action {
            own: [30; 32],
            inputs: vec![1],
        },
    ])
    .expect("each action after what it reads")
}

/// Verifies: REQ-BUILD-10. Technique: scenario. Oracle: specification.
#[test]
fn a_rerun_that_makes_the_same_bytes_reruns_nothing_after_it() {
    // Technique: scenario of early cutoff and the shallow lookup on a
    // chain -- the property over generated plans is
    // tests/content_properties.rs'. Oracle:
    // primitivesplan §4.3: what follows a result is keyed on its output
    // digest; a rerun that yields the same bytes stops there.
    let cache = scratch("cache");
    let contents = Contents::open(cache.path(), None).expect("opened");
    let index = contents.outputs();
    let namespace = Namespace::Local;
    let plan = chain([10; 32]);
    let standings = index.shallow(namespace, None, &plan).expect("looked up");
    assert!(matches!(standings[0], Standing::Runs { .. }));
    assert_eq!(&standings[1..], &[Standing::Waits, Standing::Waits]);

    // A build runs the chain and records each output.
    let mut outputs = Vec::new();
    for (place_in_plan, action) in plan.actions().iter().enumerate() {
        let inputs: Vec<Digest> = action.inputs.iter().map(|input| outputs[*input]).collect();
        let output = Digest([u8::try_from(place_in_plan).expect("small") + 100; 32]);
        index
            .record(
                namespace,
                &key(&action.own, &inputs),
                &Output {
                    digest: output,
                    took: Duration::from_secs(1),
                },
            )
            .expect("recorded");
        outputs.push(output);
    }
    let all_recorded = index.shallow(namespace, None, &plan).expect("looked up");
    assert!(
        all_recorded
            .iter()
            .all(|standing| matches!(standing, Standing::Recorded { .. })),
        "{all_recorded:?}"
    );

    // The library's own input changes -- a comment in its source -- and
    // it is made again into the same bytes.
    let edited = chain([11; 32]);
    let after_edit = index.shallow(namespace, None, &edited).expect("looked up");
    let Standing::Runs { key: library } = after_edit[0] else {
        panic!("{after_edit:?}");
    };
    assert_eq!(&after_edit[1..], &[Standing::Waits, Standing::Waits]);
    index
        .record(
            namespace,
            &library,
            &Output {
                digest: outputs[0],
                took: Duration::from_secs(1),
            },
        )
        .expect("recorded");
    let cut_off = index.shallow(namespace, None, &edited).expect("looked up");
    assert_eq!(cut_off[1..], all_recorded[1..], "nothing after it moves");
}

/// Verifies: REQ-BUILD-12. Technique: scenario. Oracle: specification.
#[test]
fn a_collection_keeps_every_root_s_closure_and_takes_what_none_reaches() {
    // Technique: scenario of reachability, two artefacts, one rooted --
    // the property over generated ones is tests/content_properties.rs'.
    // Oracle: decision 0091 -- what a root reaches stays, what nothing
    // reaches goes once its grace is over.
    const PLACES: [Place; 3] = [
        Place {
            name: BLOBS,
            layout: Layout::Store,
            retained: false,
        },
        Place {
            name: MANIFESTS,
            layout: Layout::Store,
            retained: false,
        },
        Place {
            name: OUTPUTS,
            layout: Layout::Store,
            retained: false,
        },
    ];
    let cache = scratch("cache");
    let usage = Usage::new();
    let unnoted = Contents::open(cache.path(), None).expect("opened");
    let mut digests = Vec::new();
    for name in ["kept", "gone"] {
        let root = scratch(name);
        file(
            &root.path().join(name),
            name.as_bytes(),
            0o644,
            SystemTime::now(),
        );
        let found = tree::read(root.path(), &built()).expect("read");
        digests.push(
            unnoted
                .keep(
                    &Manifest {
                        parts: BTreeMap::from([(Part::Runtime, found.tree)]),
                    },
                    &found.files,
                )
                .expect("kept"),
        );
    }
    // A build found the first artefact recorded and restored nothing of
    // it: it reaches the manifest and its file all the same.
    let noted = Contents::open(cache.path(), Some(&usage)).expect("opened");
    noted.reaches(&digests[0]).expect("noted");
    let record = cache.path().join("gw.manifest.json");
    fs::write(&record, b"the record").expect("written");
    Roots::of(cache.path())
        .register(
            &Root {
                anchor: Anchor::File(record),
                identity: None,
                project: None,
                references: usage.used(),
            },
            Registration::Replacing,
        )
        .expect("registered");
    let long_ago = SystemTime::now() - Duration::from_hours(48);
    for place in PLACES {
        for path in walkdir(&cache.path().join(place.name)) {
            fs::File::options()
                .write(true)
                .open(&path)
                .and_then(|opened| opened.set_modified(long_ago))
                .expect("aged");
        }
    }
    Domain::new(cache.path(), &PLACES)
        .collect(&Policy::reached(None))
        .expect("collected");
    let contents = Contents::open(cache.path(), None).expect("opened");
    let kept = contents
        .manifest(&digests[0])
        .expect("read")
        .expect("reached");
    let laid = scratch("laid");
    contents
        .lay(&kept.parts[&Part::Runtime], &laid.path().join("tree"))
        .expect("its file reached too");
    assert_eq!(contents.manifest(&digests[1]).expect("read"), None);
    assert_eq!(
        contents.content(&Digest::of(b"gone"), 4).expect("read"),
        None
    );
    let reached: BTreeSet<_> = usage
        .used()
        .into_iter()
        .map(|reference| reference.place)
        .collect();
    assert_eq!(
        reached,
        BTreeSet::from([BLOBS.to_owned(), MANIFESTS.to_owned()])
    );
}

/// Verifies: REQ-BUILD-6. Technique: partition, fault-injection. Oracle: specification.
#[test]
fn a_compressed_entry_reads_back_as_it_was_put_and_one_that_gains_nothing_is_kept_as_it_is() {
    // Technique: equivalence partitions of a payload -- compressible,
    // incompressible, itself a Zstandard frame -- and fault injection.
    // Oracle: `Store::put_compressed`'s documentation.
    let root = scratch("store");
    let store = Store::open(root.path()).expect("a store");
    let kept = |key: &str| root.path().join(&key[..2]).join(&key[2..]);
    let compressible = vec![b'a'; 1 << 16];
    store
        .put_compressed("aaaa", &compressible, 9)
        .expect("kept");
    assert!(
        fs::read(kept("aaaa"))
            .expect("kept")
            .starts_with(COMPRESSED)
    );
    assert!(fs::metadata(kept("aaaa")).expect("kept").len() < 1 << 12);
    // Every reader is handed the bytes that were put: one that knows the
    // length, and one that does not -- a download's.
    assert_eq!(
        store.held_of("aaaa", 1 << 16, |_| true).expect("read"),
        Some(compressible.clone())
    );
    assert_eq!(store.get("aaaa").expect("read"), Some(compressible.clone()));
    assert_eq!(
        store.held("aaaa", |_| true).expect("read"),
        Some(compressible.clone())
    );
    assert!(
        store.reader("aaaa").expect("read").is_none(),
        "read whole only"
    );

    let frame = frame_of(&compressible, 3);
    store.put_compressed("bbbb", &frame, 9).expect("kept");
    assert!(fs::read(kept("bbbb")).expect("kept").starts_with(MAGIC));
    assert_eq!(
        store.get("bbbb").expect("read"),
        Some(frame),
        "a .zst stays a .zst"
    );

    let mut damaged = fs::read(kept("aaaa")).expect("kept");
    let last = damaged.len() - 1;
    damaged[last] ^= 0xff;
    fs::write(kept("aaaa"), &damaged).expect("damaged");
    assert_eq!(
        store.held_of("aaaa", 1 << 16, |_| true).expect("read"),
        None
    );
    assert!(!kept("aaaa").exists(), "a broken entry is taken away");

    // A header that claims more than it holds is a miss, never an abort.
    store
        .put_compressed("cccc", &compressible, 9)
        .expect("kept");
    let mut claimed = fs::read(kept("cccc")).expect("kept");
    claimed[COMPRESSED.len() + 8..COMPRESSED_HEADER].copy_from_slice(&u64::MAX.to_le_bytes());
    fs::write(kept("cccc"), &claimed).expect("written");
    assert_eq!(
        store.held_of("cccc", 1 << 16, |_| true).expect("read"),
        None
    );
    claimed[COMPRESSED.len() + 8..COMPRESSED_HEADER].copy_from_slice(&(1_u64 << 16).to_le_bytes());
    claimed[COMPRESSED.len()..COMPRESSED.len() + 8].copy_from_slice(&u64::MAX.to_le_bytes());
    fs::write(kept("cccc"), &claimed).expect("written");
    assert_eq!(
        store.held_of("cccc", 1 << 16, |_| true).expect("read"),
        None
    );

    // A level whose window the store's readers would refuse is refused
    // before anything is written; the highest one is kept and read back.
    let highest = atomos_cache::content::HIGHEST_LEVEL;
    match store.put_compressed("dddd", &compressible, highest + 1) {
        Err(atomos_cache::Error::Unusable { source, .. }) => {
            assert_eq!(source.kind(), std::io::ErrorKind::InvalidInput);
        }
        other => panic!("{other:?}"),
    }
    assert!(!kept("dddd").exists());
    store
        .put_compressed("dddd", &compressible, highest)
        .expect("kept");
    assert_eq!(
        store.held_of("dddd", 1 << 16, |_| true).expect("read"),
        Some(compressible.clone())
    );
}

/// Verifies: REQ-BUILD-9. Technique: state-transition. Oracle: specification.
#[test]
fn an_entry_put_once_stays_the_first_and_one_a_crash_cut_short_is_replaced() {
    // Technique: state transition. Oracle: `Store::put_once`'s
    // documentation.
    let root = scratch("once");
    let store = Store::open(root.path()).expect("a store");
    assert_eq!(store.put_once("abcd", b"first").expect("kept"), None);
    assert_eq!(
        store.put_once("abcd", b"second").expect("read"),
        Some(b"first".to_vec())
    );
    assert_eq!(store.get("abcd").expect("read"), Some(b"first".to_vec()));
    let at = root.path().join("ab/cd");
    let whole = fs::read(&at).expect("kept");
    fs::write(&at, &whole[..whole.len() - 2]).expect("cut short");
    assert_eq!(store.put_once("abcd", b"third").expect("kept"), None);
    assert_eq!(store.get("abcd").expect("read"), Some(b"third".to_vec()));
    assert!(store.put_once("../x", b"bad").is_err());
}

/// Verifies: REQ-BUILD-9. Technique: fault-injection. Oracle: specification.
#[test]
fn a_key_whose_place_takes_no_entry_is_said_and_never_taken_for_written() {
    // Technique: error guessing -- a directory where the entry goes, and a
    // folder of entries that refuses a new name. Oracle: `Store::put_once`
    // says it could not keep what it was given; it never answers as if it
    // had.
    let root = scratch("taken");
    let store = Store::open(root.path()).expect("a store");
    fs::create_dir_all(root.path().join("ab/cd")).expect("a directory in the entry's place");
    let said = store
        .put_once("abcd", b"payload")
        .expect_err("no entry there");
    assert!(
        atomos_error::said(&said).contains("no whole entry of this store"),
        "{}",
        atomos_error::said(&said)
    );
    fs::create_dir_all(root.path().join("ef")).expect("a folder of entries");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test closes the folder of entries it just made"
    )]
    fs::set_permissions(root.path().join("ef"), fs::Permissions::from_mode(0o555))
        .expect("read-only");
    let refused = store.put_once("ef01", b"payload");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test opens its own folder of entries again"
    )]
    fs::set_permissions(root.path().join("ef"), fs::Permissions::from_mode(0o755))
        .expect("writable again");
    assert!(
        matches!(&refused, Err(atomos_cache::Error::Unusable { .. })),
        "{refused:?}"
    );
}

/// Verifies: REQ-BUILD-7. Technique: boundary. Oracle: specification.
#[test]
fn a_file_of_nothing_but_a_hole_is_laid_a_hole_and_reads_back_as_the_same_tree() {
    // Technique: boundary values of a file's data -- none, all of it.
    // Oracle: the normal form, holes kept.
    let root = scratch("holes");
    let hole = fs::File::create(root.path().join("hole")).expect("made");
    hole.set_len(1 << 20).expect("a hole of a mebibyte");
    file(
        &root.path().join("dense"),
        &[1; 10_000],
        0o644,
        SystemTime::now(),
    );
    file(&root.path().join("empty"), b"", 0o644, SystemTime::now());
    let tree = read(root.path());
    let cache = scratch("cache");
    let contents = Contents::open(cache.path(), None).expect("opened");
    let found = tree::read(root.path(), &built()).expect("read");
    contents
        .keep(
            &Manifest {
                parts: BTreeMap::from([(Part::Runtime, found.tree.clone())]),
            },
            &found.files,
        )
        .expect("kept");
    let laid = scratch("laid");
    contents
        .lay(&found.tree, &laid.path().join("tree"))
        .expect("laid");
    let hole = fs::metadata(laid.path().join("tree/hole")).expect("there");
    assert_eq!((hole.len(), hole.blocks()), (1 << 20, 0));
    assert_eq!(read(&laid.path().join("tree")), tree);
}

/// Verifies: REQ-BUILD-6, REQ-BUILD-12. Technique: fault-injection. Oracle: specification.
#[test]
fn a_file_gone_before_it_is_kept_is_said_and_an_artefact_not_kept_reaches_nothing() {
    // Technique: error guessing -- the file taken away between the tree's
    // reading and its keeping. Oracle: `Contents::keep` and
    // `Contents::reaches`.
    let root = scratch("gone");
    file(
        &root.path().join("x"),
        b"there when read",
        0o644,
        SystemTime::now(),
    );
    let found = tree::read(root.path(), &built()).expect("read");
    fs::remove_file(root.path().join("x")).expect("taken away");
    let cache = scratch("cache");
    let usage = Usage::new();
    let contents = Contents::open(cache.path(), Some(&usage)).expect("opened");
    let manifest = Manifest {
        parts: BTreeMap::from([(Part::Runtime, found.tree)]),
    };
    let unkept = contents.keep(&manifest, &found.files);
    assert!(
        matches!(&unkept, Err(Unkept::Unread { path, .. }) if path.ends_with("x")),
        "{unkept:?}"
    );
    contents
        .reaches(&manifest.digest())
        .expect("nothing to note, and nothing kept");
    assert_eq!(usage.used(), BTreeSet::new(), "nothing reached is noted");
}

/// Verifies: REQ-BUILD-7. Technique: partition. Oracle: specification.
#[test]
fn a_tree_laid_as_a_build_s_input_carries_no_powers() {
    // A setuid program, a setgid one and a declared capability: the tree
    // keeps each as data, and laying it gives none of them.
    let root = scratch("powers");
    file(&root.path().join("su"), b"su", 0o4755, SystemTime::now());
    file(
        &root.path().join("wall"),
        b"wall",
        0o2755,
        SystemTime::now(),
    );
    file(&root.path().join("ping"), b"ping", 0o755, SystemTime::now());
    let declared = BTreeMap::from([(path("ping"), b"\x01\x00\x00\x02cap".to_vec())]);
    let found = tree::read(
        root.path(),
        &Reading {
            times: Times::Epoch(EPOCH),
            capabilities: &declared,
        },
    )
    .expect("read");
    assert!(matches!(
        found
            .tree
            .below()
            .get(&b"su"[..])
            .map(|entry| (&entry.body, entry.mode)),
        Some((Body::File { .. }, 0o4755))
    ));
    let cache = scratch("cache");
    let contents = Contents::open(cache.path(), None).expect("opened");
    contents
        .keep(
            &Manifest {
                parts: BTreeMap::from([(Part::Runtime, found.tree.clone())]),
            },
            &found.files,
        )
        .expect("kept");
    let laid = scratch("laid");
    let into = laid.path().join("tree");
    contents.lay(&found.tree, &into).expect("laid");
    for (name, mode) in [("su", 0o755), ("wall", 0o755), ("ping", 0o755)] {
        let metadata = fs::metadata(into.join(name)).expect("there");
        assert_eq!(metadata.mode() & 0o7777, mode, "{name}");
    }
    assert_eq!(
        atomos_syscall::fs::lgetxattr(into.join("ping").as_path(), "security.capability"),
        Err(atomos_syscall_process::Errno::NODATA)
    );
}

/// Verifies: REQ-BUILD-7. Technique: fault-injection. Oracle: specification.
#[test]
fn a_file_that_is_not_as_long_as_it_was_when_looked_at_is_refused() {
    // procfs says each of these files is empty, and reads something: a
    // file that changed between the look and the read, as the walk sees it.
    let refused = tree::read(Path::new("/proc/sys/kernel/random"), &built());
    assert!(
        matches!(&refused, Err(Refused::Unkeepable { why, .. }) if why == "changed while it was read"),
        "{refused:?}"
    );
}

/// Verifies: REQ-BUILD-7. Technique: fault-injection. Oracle: observation.
#[test]
fn a_directory_or_a_file_its_reader_may_not_open_is_refused_naming_it() {
    // What the system refuses the reader is said of the path it refused:
    // the tree's own directory, then a file in it.
    let root = scratch("unopened");
    let tree = root.path().join("tree");
    fs::create_dir(&tree).expect("made");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test closes the tree it just made"
    )]
    fs::set_permissions(&tree, fs::Permissions::from_mode(0o000)).expect("closed");
    let refused = tree::read(&tree, &built());
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test opens its own tree again"
    )]
    fs::set_permissions(&tree, fs::Permissions::from_mode(0o755)).expect("opened");
    assert!(
        matches!(&refused, Err(Refused::Io { path, source })
            if *path == tree && source.kind() == std::io::ErrorKind::PermissionDenied),
        "{refused:?}"
    );
    fs::write(tree.join("closed"), b"not for this reader").expect("written");
    #[expect(
        clippy::disallowed_methods,
        reason = "made here: the test closes the file it just wrote"
    )]
    fs::set_permissions(tree.join("closed"), fs::Permissions::from_mode(0o000)).expect("closed");
    let refused = tree::read(&tree, &built());
    assert!(
        matches!(&refused, Err(Refused::Io { path, source })
            if *path == tree.join("closed") && source.kind() == std::io::ErrorKind::PermissionDenied),
        "{refused:?}"
    );
}

/// Verifies: REQ-BUILD-10. Technique: partition. Oracle: specification.
#[test]
fn a_plan_whose_action_reads_one_not_before_it_is_refused() {
    let action = |inputs: Vec<usize>| Action {
        own: [0; 32],
        inputs,
    };
    assert_eq!(
        Plan::new(vec![action(vec![]), action(vec![1])]),
        Err(Unordered {
            action: 1,
            input: 1
        })
    );
    assert_eq!(
        Plan::new(vec![action(vec![1]), action(vec![])]),
        Err(Unordered {
            action: 0,
            input: 1
        })
    );
    assert_eq!(
        Plan::new(vec![action(vec![]), action(vec![0])]).map(|plan| plan.actions().len()),
        Ok(2)
    );
}

/// Verifies: REQ-BUILD-11. Technique: state-transition. Oracle: specification.
#[test]
fn a_release_entry_the_base_line_does_not_vouch_for_makes_its_action_run_and_is_said() {
    let cache = scratch("cache");
    let contents = Contents::open(cache.path(), None).expect("opened");
    let index = contents.outputs();
    let plan = Plan::new(vec![Action {
        own: [1; 32],
        inputs: vec![],
    }])
    .expect("ordered");
    let action = key(&[1; 32], &[]);
    let released = Output {
        digest: Digest([7; 32]),
        took: Duration::from_secs(3),
    };
    index
        .record(Namespace::Release, &action, &released)
        .expect("recorded");
    assert_eq!(
        index
            .shallow(Namespace::Local, None, &plan)
            .expect("looked up"),
        vec![Standing::Unvouched {
            key: action,
            output: released
        }]
    );
    let vouching = BaseLine::new(BTreeMap::from([(action, released.digest)]));
    assert_eq!(
        index
            .shallow(Namespace::Local, Some(&vouching), &plan)
            .expect("looked up"),
        vec![Standing::Recorded {
            key: action,
            output: released
        }]
    );
}

/// Verifies: REQ-BUILD-6. Technique: boundary. Oracle: specification.
#[test]
fn a_file_read_as_of_a_length_is_held_to_it_and_one_of_another_length_stays() {
    // A content kept compressed, asked for at its length, one byte less
    // and one more; and kept as it is, asked for at another length: a
    // whole entry asked for wrongly is a miss, and stays -- what asked is
    // what is wrong.
    let root = scratch("lengths");
    let store = Store::open(root.path()).expect("a store");
    let bytes = vec![b'a'; 1 << 16];
    let digest = Digest::of(&bytes);
    let intact = |held: &[u8]| Digest::of(held) == digest;
    store
        .put_compressed(&digest.hex(), &bytes, 9)
        .expect("kept");
    assert_eq!(
        store.held_of(&digest.hex(), 1 << 16, intact).expect("read"),
        Some(bytes.clone())
    );
    for wrong in [(1 << 16) - 1, (1 << 16) + 1] {
        assert_eq!(
            store.held_of(&digest.hex(), wrong, intact).expect("read"),
            None
        );
        assert!(store.holds(&digest.hex()), "a whole entry stays");
        assert!(!store.mark_held(&digest.hex(), wrong).expect("looked"));
    }
    assert!(store.mark_held(&digest.hex(), 1 << 16).expect("marked"));
    store.put(&digest.hex(), &bytes).expect("kept as it is");
    assert_eq!(
        store.held_of(&digest.hex(), 10, intact).expect("read"),
        None
    );
    assert!(store.holds(&digest.hex()), "a whole entry stays");
    assert_eq!(
        store.held_of(&digest.hex(), 1 << 16, intact).expect("read"),
        Some(bytes)
    );
}

/// Verifies: REQ-BUILD-6. Technique: boundary. Oracle: specification.
#[test]
fn a_frame_is_inflated_only_to_exactly_what_it_holds() {
    let bytes = b"what the frame holds".repeat(100);
    let frame = frame_of(&bytes, 9);
    let holds = bytes.len() as u64;
    // A frame that names a window past the store's bound -- level 22's
    // 128 MiB, written as the store writes, its length not said ahead --
    // is none, however little it holds; the highest level's is read.
    assert_eq!(
        atomos_cache::content::inflated(&frame_of(&bytes, 22), holds),
        None
    );
    assert_eq!(
        atomos_cache::content::inflated(
            &frame_of(&bytes, atomos_cache::content::HIGHEST_LEVEL),
            holds
        ),
        Some(bytes.clone())
    );
    assert_eq!(atomos_cache::content::inflated(&frame, holds), Some(bytes));
    assert_eq!(atomos_cache::content::inflated(&frame, holds - 1), None);
    assert_eq!(atomos_cache::content::inflated(&frame, holds + 1), None);
    assert_eq!(
        atomos_cache::content::inflated(&frame[..frame.len() / 2], holds),
        None
    );
    assert_eq!(atomos_cache::content::inflated(b"no frame", 0), None);
    assert_eq!(atomos_cache::content::inflated(&frame, u64::MAX), None);
}

/// Verifies: REQ-BUILD-9. Technique: fault-injection. Oracle: specification.
#[test]
fn a_file_of_nobody_s_under_a_key_put_once_is_said_and_left() {
    let root = scratch("nobody");
    let store = Store::open(root.path()).expect("a store");
    fs::create_dir_all(root.path().join("ab")).expect("a folder of entries");
    fs::write(root.path().join("ab/cd"), b"not an entry").expect("somebody's file");
    let said = store
        .put_once("abcd", b"payload")
        .expect_err("no entry there");
    assert!(
        atomos_error::said(&said).contains("no whole entry of this store"),
        "{}",
        atomos_error::said(&said)
    );
    assert_eq!(
        fs::read(root.path().join("ab/cd")).expect("left"),
        b"not an entry"
    );
}

/// Verifies: REQ-BUILD-6. Technique: fault-injection. Oracle: specification.
#[test]
fn a_file_of_nobody_s_where_a_content_goes_is_kept_over_and_a_device_is_never_read_whole() {
    // What stands under a content's name and is no entry of the store's is
    // no keeping of it: the content is put over it. And a file to keep is
    // read no further than its length and one byte: a device that never
    // ends, where the tree had a file, is a changed file.
    let root = scratch("tree");
    file(
        &root.path().join("x"),
        b"the content",
        0o644,
        SystemTime::now(),
    );
    let found = tree::read(root.path(), &built()).expect("read");
    let cache = scratch("cache");
    let contents = Contents::open(cache.path(), None).expect("opened");
    let content = Digest::of(b"the content");
    let at = cache
        .path()
        .join(BLOBS)
        .join(&content.hex()[..2])
        .join(&content.hex()[2..]);
    fs::create_dir_all(at.parent().expect("its folder")).expect("made");
    fs::write(&at, b"not an entry").expect("somebody's file");
    let manifest = Manifest {
        parts: BTreeMap::from([(Part::Runtime, found.tree.clone())]),
    };
    contents.keep(&manifest, &found.files).expect("kept");
    assert_eq!(
        contents.content(&content, 11).expect("read"),
        Some(b"the content".to_vec())
    );

    let endless = BTreeMap::from([(Digest::of(b"other"), PathBuf::from("/dev/zero"))]);
    let other = one_file("other", Digest::of(b"other"), 5);
    let unkept = contents.keep(
        &Manifest {
            parts: BTreeMap::from([(Part::Runtime, other)]),
        },
        &endless,
    );
    assert!(
        matches!(&unkept, Err(Unkept::Changed { now, .. }) if *now == Digest::of(&[0; 6])),
        "{unkept:?}"
    );
}

/// Verifies: REQ-BUILD-7, REQ-BUILD-8. Technique: boundary. Oracle: specification.
#[test]
fn a_tree_read_with_a_time_or_a_capability_past_its_bounds_is_refused() {
    // What a reading brings into a tree is held to the rules every tree
    // is held to: a moment of a second's worth of nanoseconds, and a
    // capability longer than an attribute, are no tree to keep.
    let root = scratch("bounds");
    file(&root.path().join("x"), b"x", 0o755, SystemTime::now());
    let none = BTreeMap::new();
    let late = tree::read(
        root.path(),
        &Reading {
            times: Times::Epoch(Time {
                seconds: 0,
                nanoseconds: 1_000_000_000,
            }),
            capabilities: &none,
        },
    );
    assert!(
        matches!(&late, Err(Refused::Malformed { source, .. })
            if *source == Malformed("a time with a second's worth of nanoseconds or more")),
        "{late:?}"
    );
    let long = BTreeMap::from([(path("x"), vec![0; 65_537])]);
    let capability = tree::read(
        root.path(),
        &Reading {
            times: Times::Epoch(EPOCH),
            capabilities: &long,
        },
    );
    assert!(
        matches!(&capability, Err(Refused::Malformed { source, .. })
        if *source == Malformed(
            "an attribute but a capability, or a capability longer than an attribute can be"
        )),
        "{capability:?}"
    );
}

/// Verifies: REQ-BUILD-6. Technique: scenario. Oracle: specification.
#[test]
fn a_file_kept_compressed_is_handed_whole_to_a_reader_of_downloads() {
    // A recipe installs a pinned download as it is: the tree's file is kept
    // compressed first, and the download's reader -- which knows no length
    // (the engine's `Cache::blob`) -- is handed the bytes, never a miss
    // that fetches them again.
    let root = scratch("tree");
    let bytes = b"a font, a firmware file, installed as it was fetched\n".repeat(400);
    file(&root.path().join("font"), &bytes, 0o644, SystemTime::now());
    let found = tree::read(root.path(), &built()).expect("read");
    let cache = scratch("cache");
    let contents = Contents::open(cache.path(), None).expect("opened");
    contents
        .keep(
            &Manifest {
                parts: BTreeMap::from([(Part::Runtime, found.tree)]),
            },
            &found.files,
        )
        .expect("kept");
    let digest = Digest::of(&bytes);
    let at = cache
        .path()
        .join(BLOBS)
        .join(&digest.hex()[..2])
        .join(&digest.hex()[2..]);
    assert!(fs::read(&at).expect("kept").starts_with(COMPRESSED));
    let downloads = Store::open(cache.path().join(BLOBS)).expect("the blobs");
    assert_eq!(
        downloads
            .held(&digest.hex(), |held| Digest::of(held) == digest)
            .expect("read"),
        Some(bytes.clone())
    );
    assert_eq!(downloads.get(&digest.hex()).expect("read"), Some(bytes));
}

/// Verifies: REQ-BUILD-11, REQ-BUILD-12. Technique: decision-table. Oracle: specification.
#[test]
fn a_release_entry_the_base_line_refuses_is_noted_by_no_build_and_one_taken_is() {
    // A release's record refused by the base line is read unmarked, so
    // that no build that refuses it keeps it alive; one it vouches for is
    // marked and noted as it is taken.
    let cache = scratch("cache");
    let action = key(&[1; 32], &[]);
    let output = Output {
        digest: Digest([2; 32]),
        took: Duration::from_secs(1),
    };
    Contents::open(cache.path(), None)
        .expect("opened")
        .outputs()
        .record(Namespace::Release, &action, &output)
        .expect("recorded");
    let usage = Usage::new();
    let reader = Contents::open(cache.path(), Some(&usage)).expect("opened");
    assert_eq!(
        reader
            .outputs()
            .found(
                Namespace::Local,
                &action,
                Some(&BaseLine::new(BTreeMap::new()))
            )
            .expect("read"),
        Found::Unvouched(output)
    );
    assert_eq!(
        usage.used(),
        BTreeSet::new(),
        "a refused entry is noted by none"
    );
    let vouching = BaseLine::new(BTreeMap::from([(action, output.digest)]));
    assert_eq!(
        reader
            .outputs()
            .found(Namespace::Local, &action, Some(&vouching))
            .expect("read"),
        Found::Recorded(output, Namespace::Release)
    );
    let noted: BTreeSet<String> = usage
        .used()
        .into_iter()
        .map(|reference| reference.place)
        .collect();
    assert_eq!(noted, BTreeSet::from([OUTPUTS.to_owned()]));
}

/// Verifies: REQ-BUILD-6, REQ-BUILD-7. Technique: scenario, fault-injection. Oracle: specification.
#[test]
fn files_of_megabytes_are_kept_and_laid_as_they_come_and_a_damaged_one_is_taken_away() {
    // A file of several chunks with a hole of a mebibyte, kept compressed,
    // and one that does not compress, kept as it is after a second
    // reading: laid again as the tree they were read as, the hole a hole.
    // Then each damaged on the disk -- a frame that is no frame, a byte of
    // a plain one changed: neither laid, each taken away.
    let root = scratch("big");
    let mut big = b"a library's text, over and over; ".repeat(40_000);
    big.resize(3 << 20, b'x');
    big[1 << 20..2 << 20].fill(0);
    file(&root.path().join("big"), &big, 0o644, SystemTime::now());
    let mut state = 0x2545_f491_4f6c_dd1d_u64;
    let noise: Vec<u8> = (0..(2 << 20) + 7)
        .map(|_| {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state.to_le_bytes()[0]
        })
        .collect();
    file(&root.path().join("noise"), &noise, 0o644, SystemTime::now());
    let tree = read(root.path());
    let found = tree::read(root.path(), &built()).expect("read");
    let cache = scratch("cache");
    let contents = Contents::open(cache.path(), None).expect("opened");
    contents
        .keep(
            &Manifest {
                parts: BTreeMap::from([(Part::Runtime, found.tree.clone())]),
            },
            &found.files,
        )
        .expect("kept");
    let kept = |bytes: &[u8]| {
        let digest = Digest::of(bytes);
        cache
            .path()
            .join(BLOBS)
            .join(&digest.hex()[..2])
            .join(&digest.hex()[2..])
    };
    assert!(fs::read(kept(&big)).expect("kept").starts_with(COMPRESSED));
    assert!(fs::read(kept(&noise)).expect("kept").starts_with(MAGIC));
    let laid = scratch("laid");
    contents
        .lay(&found.tree, &laid.path().join("tree"))
        .expect("laid");
    assert_eq!(read(&laid.path().join("tree")), tree);
    let laid_big = fs::metadata(laid.path().join("tree/big")).expect("there");
    assert!(
        laid_big.blocks() * 512 < laid_big.len(),
        "the hole left a hole"
    );

    let manifest = Manifest {
        parts: BTreeMap::from([(Part::Runtime, found.tree.clone())]),
    };
    for (bytes, at) in [(&big, COMPRESSED_HEADER), (&noise, HEADER + 1000)] {
        // Kept whole again first: what an earlier round took away.
        contents.keep(&manifest, &found.files).expect("kept");
        let mut damaged = fs::read(kept(bytes)).expect("kept");
        damaged[at..at + 4].fill(0);
        fs::write(kept(bytes), &damaged).expect("damaged");
        let unlaid = contents.lay(&found.tree, &laid.path().join("again"));
        assert!(matches!(&unlaid, Err(Refused::Unlaid { .. })), "{unlaid:?}");
        assert!(!kept(bytes).exists(), "a broken entry is taken away");
        assert!(!laid.path().join("again").exists());
    }
}

/// Verifies: REQ-BUILD-6. Technique: partition, fault-injection. Oracle: specification.
#[test]
fn a_file_asked_for_at_another_length_is_unlaid_and_stays_and_one_cut_short_goes() {
    // A tree that names a kept content at a length it does not have: not
    // laid, and the whole entry stays -- what asked is wrong. The entry cut
    // within its header: not laid, and taken away.
    let root = scratch("tree");
    file(&root.path().join("x"), b"seven b", 0o644, SystemTime::now());
    let found = tree::read(root.path(), &built()).expect("read");
    let cache = scratch("cache");
    let contents = Contents::open(cache.path(), None).expect("opened");
    contents
        .keep(
            &Manifest {
                parts: BTreeMap::from([(Part::Runtime, found.tree.clone())]),
            },
            &found.files,
        )
        .expect("kept");
    let content = Digest::of(b"seven b");
    let at = cache
        .path()
        .join(BLOBS)
        .join(&content.hex()[..2])
        .join(&content.hex()[2..]);
    let longer = one_file("x", content, 8);
    let laid = scratch("laid");
    let unlaid = contents.lay(&longer, &laid.path().join("longer"));
    assert!(matches!(&unlaid, Err(Refused::Unlaid { .. })), "{unlaid:?}");
    assert!(at.exists(), "a whole entry asked for wrongly stays");
    let whole = fs::read(&at).expect("kept");
    fs::write(&at, &whole[..20]).expect("cut within its header, past its name");
    let unlaid = contents.lay(&found.tree, &laid.path().join("cut"));
    assert!(matches!(&unlaid, Err(Refused::Unlaid { .. })), "{unlaid:?}");
    assert!(!at.exists(), "a broken entry is taken away");
}
