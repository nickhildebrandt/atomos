// SPDX-License-Identifier: Apache-2.0

//! The tree's content digest and the image's actions kept.

use atomos_cache::content::Digest;
use atomos_cache::content::outputs::Key;
use atomos_catalogue::Entry as Message;
use atomos_modulekit::rootfs::{Entry, Owner, Rootfs};

use super::{Tree, found, hashed, made};
use crate::manifest::{Action, Was};
use crate::store::Cache;

/// A finished tree of every kind of entry: a directory, files -- one
/// under two names -- a link and an extended attribute.
fn finished() -> Rootfs {
    let mut tree = Rootfs::new();
    tree.directory("/var/lib", 0o755, Owner::ROOT)
        .expect("made");
    tree.write("/usr/bin/ping", b"a program", 0o755)
        .expect("written");
    tree.put(
        "/usr/bin/ping",
        Entry::file(b"a program".to_vec(), 0o755)
            .with_xattr("security.capability", b"net".to_vec()),
    )
    .expect("put");
    tree.write("/usr/lib/first", b"one file", 0o644)
        .expect("written");
    tree.put(
        "/usr/lib/second",
        Entry {
            content: atomos_modulekit::rootfs::Content::HardLink("usr/lib/first".to_owned()),
            ..Entry::file(Vec::new(), 0o644)
        },
    )
    .expect("put");
    tree.link("/usr/lib/named", "first").expect("linked");
    tree
}

/// A change made to a tree.
type Change = fn(&mut Rootfs);

/// The digest of `tree` taken afresh.
fn digest(tree: &Rootfs) -> [u8; 32] {
    Tree::default().digest(tree)
}

/// Verifies: REQ-BUILD-810. Technique: metamorphic -- each part of one
/// entry changed alone: a file's bytes, its mode, its owner, an extended
/// attribute, a link's target, a second name made a copy, a path added or
/// taken away. Oracle: `atomos_tree_digest` (every part a program reading
/// the tree sees is in its name; the same tree is one name).
#[test]
fn each_part_of_the_tree_moves_its_digest_and_the_same_tree_is_one() {
    let before = digest(&finished());
    assert_eq!(before, digest(&finished()));
    let changes: [(&str, Change); 8] = [
        ("a file's bytes", |tree| {
            tree.write("/usr/lib/first", b"one File", 0o644)
                .expect("written");
        }),
        ("a mode bit", |tree| {
            tree.write("/usr/lib/first", b"one file", 0o645)
                .expect("written");
        }),
        ("an owner", |tree| {
            tree.put(
                "/usr/lib/first",
                Entry::file(b"one file".to_vec(), 0o644).owned_by(Owner::user(0, 1)),
            )
            .expect("put");
        }),
        ("an extended attribute", |tree| {
            tree.put("/usr/bin/ping", Entry::file(b"a program".to_vec(), 0o755))
                .expect("put");
        }),
        ("a link's target", |tree| {
            tree.remove("/usr/lib/named").expect("removed");
            tree.link("/usr/lib/named", "second").expect("linked");
        }),
        ("a second name made a copy", |tree| {
            tree.remove("/usr/lib/second").expect("removed");
            tree.write("/usr/lib/second", b"one file", 0o644)
                .expect("written");
        }),
        ("a path added", |tree| {
            tree.directory("/var/lib/more", 0o755, Owner::ROOT)
                .expect("made");
        }),
        ("a path taken away", |tree| {
            tree.remove("/var/lib").expect("removed");
        }),
    ];
    for (what, change) in changes {
        let mut tree = finished();
        change(&mut tree);
        assert_ne!(digest(&tree), before, "{what}");
    }
    // A second name whose file was taken away since is named by the name
    // it links to.
    let to = |target: &str| {
        let mut tree = finished();
        let path = format!("/{target}");
        tree.write(&path, b"gone", 0o644).expect("written");
        tree.put(
            "/usr/lib/second",
            Entry {
                content: atomos_modulekit::rootfs::Content::HardLink(target.to_owned()),
                ..Entry::file(Vec::new(), 0o644)
            },
        )
        .expect("put");
        tree.remove(&path).expect("removed");
        digest(&tree)
    };
    assert_eq!(to("usr/lib/absent"), to("usr/lib/absent"));
    assert_ne!(to("usr/lib/absent"), to("usr/lib/gone"));
}

/// Verifies: REQ-BUILD-810. Technique: differential -- a tree described
/// with no file's digest taken before. Oracle: the same tree described
/// with every file's digest taken first, as [`Tree::digest`] does.
#[test]
fn a_file_whose_digest_was_not_taken_is_described_by_its_bytes() {
    let tree = finished();
    assert_eq!(
        super::described(&tree, &std::collections::BTreeMap::new()).digest(),
        digest(&tree)
    );
}

/// Verifies: REQ-BUILD-810. Technique: metamorphic -- one digest asked
/// again after the tree changed, as the pack's key is asked after the
/// caches'. Oracle: the digest of the changed tree taken afresh.
#[test]
fn a_digest_asked_again_reads_what_changed_as_a_fresh_one_does() {
    let mut tree = finished();
    let mut kept = Tree::default();
    let first = kept.digest(&tree);
    assert_eq!(kept.digest(&tree), first, "nothing changed");
    tree.write("/usr/lib/first", b"changed", 0o644)
        .expect("written");
    tree.remove("/usr/bin/ping").expect("removed");
    tree.write("/etc/new", b"new", 0o644).expect("written");
    let again = kept.digest(&tree);
    assert_ne!(again, first);
    assert_eq!(again, digest(&tree));
    // A tree it has not seen: read whole.
    assert_eq!(kept.digest(&finished()), first);
}

/// Verifies: REQ-BUILD-810. Technique: differential -- files hashed on
/// every core at once. Oracle: each file's SHA-256 taken alone, in order.
#[test]
fn files_hashed_at_once_are_each_its_own_digest_in_order() {
    let bodies: Vec<Vec<u8>> = (0..100_u8)
        .map(|size| vec![size; usize::from(size) * 97])
        .collect();
    let files: Vec<(&str, &[u8])> = bodies
        .iter()
        .map(|body| ("a path", body.as_slice()))
        .collect();
    let alone: Vec<[u8; 32]> = bodies
        .iter()
        .map(|body| atomos_cryptography::digest::content(body))
        .collect();
    assert_eq!(hashed(&files), alone);
    assert_eq!(hashed(&[]), Vec::<[u8; 32]>::new());
}

/// `bytes` as a part of an action's output, under their SHA-256.
fn parts(bytes: &[u8]) -> (Digest, &[u8]) {
    (Digest::of(bytes), bytes)
}

/// A cache of the test's own, in a directory it removes.
fn cache() -> (tempfile::TempDir, Cache) {
    let directory = tempfile::Builder::new()
        .prefix("atomos-kept-")
        .tempdir()
        .expect("a directory of the test's own");
    let cache = Cache::at(directory.path()).expect("a cache");
    (directory, cache)
}

/// What the action `what` made of `parts` in `cache`: every part kept.
fn made_of(cache: &Cache, what: (&str, &Key), parts: &[(Digest, &[u8])]) -> Action {
    let mut unstored = Vec::new();
    let action = made(cache, what, parts, std::time::Duration::ZERO, &mut unstored);
    assert!(unstored.is_empty(), "{unstored:?}");
    action
}

/// That `log` heard one line of `message`, and that it names each of
/// `named`.
fn heard_once(log: &atomos_testkit::heard::Heard, message: &Message, named: &[&str]) {
    let said = log.of(message);
    assert!(
        matches!(said.as_slice(), [line] if named.iter().all(|name| line.contains(name))),
        "{said:?}"
    );
}

/// Verifies: REQ-BUILD-810. Technique: scenario -- an action made, found,
/// its bytes damaged, made again, then made into other bytes under its
/// key. Oracle: docs/build/cache.md ("Each key is written once", "A cache
/// never fails a build"): what is found is what was made, held to its
/// digest; bytes that do not hold are no hit and are kept again; another
/// output under a key keeps the first, and is the irreproducibility
/// finding, named in what the record and the summary say of it.
#[test]
fn an_action_made_is_found_damaged_made_again_and_recorded_once() {
    use atomos_journal::message::build::{
        IMAGE_ACTION_FOUND, IMAGE_ACTION_IRREPRODUCIBLE, IMAGE_ACTION_UNKEPT,
    };
    let log = atomos_testkit::heard::listen();
    let (directory, cache) = cache();
    let key = Key([5; 32]);
    let what = ("an action", &key);
    let bytes =
        |output: &atomos_cache::content::outputs::Output| cache.output_bytes(&output.digest, None);
    assert!(found(&cache, what, bytes).is_none(), "nothing yet");
    let first = made_of(&cache, what, &[parts(b"part"), parts(b"made")]);
    assert_eq!((first.was, first.irreproducible), (Was::Made, None));
    let digest = Digest::of(b"made");
    assert_eq!(first.output, digest.hex(), "the output is the last part");
    let (laid, output) = found(&cache, what, bytes).expect("found");
    assert_eq!(
        (laid.as_slice(), output.digest),
        (b"made".as_slice(), digest)
    );
    assert_eq!(
        cache.output_bytes(&Digest::of(b"part"), Some(4)),
        Some(b"part".to_vec()),
        "every part is kept"
    );
    // Damaged on the disk: no hit, taken away, and kept again once made.
    let kept = directory
        .path()
        .join(atomos_cache::places::BLOBS)
        .join(&digest.hex()[..2])
        .join(&digest.hex()[2..]);
    let mut damaged = std::fs::read(&kept).expect("kept");
    let last = damaged.len() - 1;
    damaged[last] ^= 1;
    std::fs::write(&kept, damaged).expect("damaged");
    assert!(
        found(&cache, what, bytes).is_none(),
        "damaged bytes are no hit"
    );
    let again = made_of(&cache, what, &[parts(b"made")]);
    assert!(found(&cache, what, bytes).is_some(), "kept again");
    assert_eq!(again.irreproducible, None, "the same bytes again");
    // Other bytes under the same key: the index keeps what it had, and the
    // finding is named.
    let other_bytes = made_of(&cache, what, &[parts(b"other")]);
    let (_, output) = found(&cache, what, bytes).expect("found");
    assert_eq!(output.digest, digest);
    assert_eq!(
        (
            other_bytes.output.as_str(),
            other_bytes.irreproducible.as_deref()
        ),
        (
            Digest::of(b"other").hex().as_str(),
            Some(digest.hex().as_str())
        )
    );
    let said = crate::manifest::Actions {
        pack: Some(other_bytes),
        ..crate::manifest::Actions::default()
    }
    .said();
    assert!(
        said.ends_with(&format!(
            "; irreproducible: the pack, made {} where the output index holds {}",
            Digest::of(b"other").hex(),
            digest.hex()
        )),
        "{said}"
    );
    // A build told to be fresh finds nothing, and still records.
    let fresh = cache.clone().fresh();
    assert!(found(&fresh, what, bytes).is_none());
    let other = Key([6; 32]);
    made_of(&fresh, ("another", &other), &[parts(b"fresh")]);
    assert!(found(&cache, ("another", &other), bytes).is_some());
    assert_eq!(
        super::action(&key, &digest, Was::Found).output,
        digest.hex()
    );
    // Said as it came: each find, the damaged bytes, the other bytes.
    assert_eq!(log.of(&IMAGE_ACTION_FOUND).len(), 4);
    heard_once(&log, &IMAGE_ACTION_UNKEPT, &[&digest.hex()]);
    heard_once(
        &log,
        &IMAGE_ACTION_IRREPRODUCIBLE,
        &[&Digest::of(b"other").hex(), &digest.hex()],
    );
}

/// Verifies: REQ-BUILD-810. Technique: scenario -- an output recorded in
/// the release's namespace under a key, which no base line index vouches
/// for. Oracle: docs/build/cache.md ("Namespaces, and whom a reader
/// trusts"): a release's entry is taken only where a base line vouches for
/// it, so the action is made, and the build says why.
#[test]
fn a_release_s_output_no_base_line_vouches_for_is_no_hit_and_is_said() {
    use atomos_cache::content::outputs::{Namespace, Output, Outputs};
    let log = atomos_testkit::heard::listen();
    let (directory, cache) = cache();
    let key = Key([7; 32]);
    let digest = Digest::of(b"the release's");
    Outputs::new(
        atomos_cache::Store::open(directory.path().join(atomos_cache::places::OUTPUTS))
            .expect("the index"),
    )
    .record(
        Namespace::Release,
        &key,
        &Output {
            digest,
            took: std::time::Duration::ZERO,
        },
    )
    .expect("recorded");
    let bytes =
        |output: &atomos_cache::content::outputs::Output| cache.output_bytes(&output.digest, None);
    assert!(found(&cache, ("an action", &key), bytes).is_none());
    heard_once(
        &log,
        &atomos_journal::message::build::IMAGE_ACTION_UNVOUCHED,
        &[&digest.hex()],
    );
}

/// Verifies: REQ-BUILD-810. Technique: scenario -- two builds make one
/// action at once: one holds its key, the other asks for it. Oracle:
/// docs/build/cache.md (two machines of one key make it once): the second
/// waits, saying so, until the first lets the key go.
#[test]
fn a_build_that_asks_for_a_key_another_holds_waits_and_says_so() {
    use atomos_journal::message::build::IMAGE_ACTION_AWAITED;
    let log = atomos_testkit::heard::listen();
    let (_directory, cache) = cache();
    let key = Key([8; 32]);
    let (holding, held) = std::sync::mpsc::channel();
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let first = super::held(&cache, &key).expect("held");
            holding.send(()).expect("told");
            let until =
                std::time::Instant::now() + atomos_testkit::timeout::Timeout::Answer.duration();
            assert!(log.awaited(&IMAGE_ACTION_AWAITED, |_| true, until));
            drop(first);
        });
        held.recv().expect("the first holds the key");
        assert!(super::held(&cache, &key).is_some(), "the second, after it");
    });
    heard_once(
        &log,
        &IMAGE_ACTION_AWAITED,
        &[&atomos_hexadecimal::encode(key.0)],
    );
}
