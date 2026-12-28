// SPDX-License-Identifier: Apache-2.0

//! The base's one store held to its properties over generated plans, trees
//! and artefacts (roadmap M15.123): a rerun that makes the same bytes
//! reruns nothing after it, whatever the plan's shape; one tree is one
//! manifest, whenever and in whatever order it was made; a collection
//! keeps every root's closure and nothing else; and a content is kept once,
//! however often and by whomever it was fetched or built.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use atomos_cache::Store;
use atomos_cache::collection::{Domain, Layout, Place, Policy};
use atomos_cache::content::manifest::{Manifest, Part};
use atomos_cache::content::outputs::{Action, Namespace, Output, Outputs, Plan, Standing, key};
use atomos_cache::content::tree::{self, Reading, Times};
use atomos_cache::content::{BLOBS, Contents, Digest, MANIFESTS};
use atomos_cache::roots::{Anchor, Registration, Root, Roots};
use atomos_cache::usage::Usage;
use atomos_tree_digest::Tree;
use proptest::collection::{btree_map, vec};
use proptest::prelude::*;

/// A directory of the case's own, removed when the case ends.
fn case_directory(name: &str) -> tempfile::TempDir {
    tempfile::Builder::new()
        .prefix(&format!("atomos-content-properties-{name}-"))
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the case's own")
}

/// A tree read as a recipe's result is: every entry the recipe's moment.
fn read_built(root: &Path) -> atomos_cache::content::tree::Inventory {
    static NONE: std::sync::OnceLock<BTreeMap<atomos_cache::content::tree::RelativePath, Vec<u8>>> =
        std::sync::OnceLock::new();
    tree::read(
        root,
        &Reading {
            times: Times::Epoch(atomos_tree_digest::Time::at(1_766_534_400)),
            capabilities: NONE.get_or_init(BTreeMap::new),
        },
    )
    .expect("read")
}

/// Every file below `root`, its staging folder left out.
fn files_below(root: &Path) -> Vec<PathBuf> {
    let mut found = Vec::new();
    let mut directories = vec![root.to_path_buf()];
    while let Some(directory) = directories.pop() {
        for entry in fs::read_dir(&directory).into_iter().flatten().flatten() {
            let path = entry.path();
            if path.is_dir() {
                if path.file_name() != Some("staging".as_ref()) {
                    directories.push(path);
                }
            } else {
                found.push(path);
            }
        }
    }
    found
}

/// An action of a generated plan: its own part, and the actions it reads.
type Generated = ([u8; 32], Vec<usize>);

/// A plan of up to eight actions, each reading up to three before it: its
/// actions' own parts and inputs, and the digest each makes.
fn plans() -> impl Strategy<Value = (Vec<Generated>, Vec<[u8; 32]>)> {
    (1..9_usize).prop_flat_map(|count| {
        (
            vec(
                (any::<[u8; 32]>(), vec(any::<prop::sample::Index>(), 0..4)),
                count,
            ),
            vec(any::<[u8; 32]>(), count),
        )
            .prop_map(|(actions, made)| {
                let actions = actions
                    .into_iter()
                    .enumerate()
                    .map(|(at, (own, inputs))| {
                        let inputs: BTreeSet<usize> = if at == 0 {
                            BTreeSet::new()
                        } else {
                            inputs.iter().map(|input| input.index(at)).collect()
                        };
                        (own, inputs.into_iter().collect())
                    })
                    .collect();
                (actions, made)
            })
    })
}

/// The keys of `actions` where each makes `made`: each keyed by its own part
/// and the digests its inputs made.
fn keys(actions: &[Generated], made: &[[u8; 32]]) -> Vec<[u8; 32]> {
    actions
        .iter()
        .map(|(own, inputs)| {
            let digests: Vec<Digest> = inputs.iter().map(|input| Digest(made[*input])).collect();
            key(own, &digests).0
        })
        .collect()
}

/// The plan of `actions`.
fn plan_of(actions: &[Generated]) -> Plan {
    Plan::new(
        actions
            .iter()
            .map(|(own, inputs)| Action {
                own: *own,
                inputs: inputs.clone(),
            })
            .collect(),
    )
    .expect("every action after what it reads")
}

/// What a file of a generated tree is: its bytes and its mode.
fn files() -> impl Strategy<Value = BTreeMap<&'static str, (Vec<u8>, u32)>> {
    btree_map(
        prop::sample::select(vec!["a", "b", "c", "d/x", "d/y", "d/e/z"]),
        (
            vec(any::<u8>(), 0..96),
            prop::sample::select(vec![0o644_u32, 0o755, 0o600, 0o444, 0o750]),
        ),
        1..6,
    )
}

/// `files` written below `root` in `order` -- with a second name of the
/// first and a link to it -- every one last changed `when`.
fn written(
    root: &Path,
    files: &BTreeMap<&'static str, (Vec<u8>, u32)>,
    reversed: bool,
    when: SystemTime,
) {
    let mut order: Vec<_> = files.iter().collect();
    if reversed {
        order.reverse();
    }
    for (name, (bytes, mode)) in order {
        let at = root.join(name);
        fs::create_dir_all(at.parent().expect("a directory")).expect("made");
        // A mode with an execute bit is written by a process of its own
        // (§5d rule 36); its owner may still write it, to give its time.
        let executable = mode & 0o111 != 0;
        if executable {
            atomos_testkit::executable::write(&at, bytes, *mode);
        } else {
            fs::write(&at, bytes).expect("written");
        }
        fs::File::options()
            .write(true)
            .open(&at)
            .and_then(|opened| opened.set_modified(when))
            .expect("its time");
        if !executable {
            atomos_testkit::mode::set(&at, *mode).expect("its mode");
        }
    }
    let (first, _) = files.iter().next().expect("one file at least");
    fs::hard_link(root.join(first), root.join("second-name")).expect("linked");
    std::os::unix::fs::symlink(first, root.join("link")).expect("a link");
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-BUILD-10. Technique: property, metamorphic. Oracle: invariant.
    #[test]
    fn a_rerun_that_makes_the_same_bytes_reruns_nothing_after_it_in_any_plan(
        (actions, made) in plans(),
        edited in any::<prop::sample::Index>(),
        same in any::<bool>(),
        other in any::<[u8; 32]>(),
    ) {
        // Any plan's shape -- a chain, a diamond, an action of several
        // inputs -- and any action edited into the same or other bytes:
        // after the edited one is made again, an action is recorded
        // exactly where nothing it depends on made other bytes, runs where
        // it reads only recorded outputs, and waits otherwise (primitivesplan
        // §4.3).
        let directory = case_directory("plan");
        let index = Outputs::new(Store::open(directory.path()).expect("a store"));
        let took = Duration::from_secs(1);
        let first = keys(&actions, &made);
        for (at, digest) in made.iter().enumerate() {
            index
                .record(Namespace::Local, &atomos_cache::content::outputs::Key(first[at]), &Output { digest: Digest(*digest), took })
                .expect("recorded");
        }
        let all_recorded = index.shallow(Namespace::Local, None, &plan_of(&actions)).expect("looked up");
        let recorded = all_recorded
            .iter()
            .all(|standing| matches!(standing, Standing::Recorded { .. }));
        prop_assert!(recorded, "a plan recorded whole restores nothing");

        let edited = edited.index(actions.len());
        let mut changed = actions.clone();
        changed[edited].0[0] ^= 0xff;
        let mut remade = made.clone();
        if !same {
            remade[edited] = other;
            prop_assume!(other != made[edited]);
        }
        let again = keys(&changed, &remade);
        index
            .record(Namespace::Local, &atomos_cache::content::outputs::Key(again[edited]), &Output { digest: Digest(remade[edited]), took })
            .expect("recorded");
        let standings = index.shallow(Namespace::Local, None, &plan_of(&changed)).expect("looked up");
        // What depends on the edited action through other bytes: nothing
        // where it made the same.
        let mut affected = vec![false; actions.len()];
        for at in 0..actions.len() {
            affected[at] = !same
                && changed[at].1.iter().any(|input| *input == edited || affected[*input]);
        }
        for (at, standing) in standings.iter().enumerate() {
            let reads_affected = changed[at].1.iter().any(|input| affected[*input]);
            match standing {
                Standing::Recorded { key, output } => {
                    prop_assert!(!affected[at] || at == edited);
                    prop_assert_eq!(output.digest, Digest(remade[at]));
                    if at != edited {
                        prop_assert_eq!(key.0, first[at], "a key after an equal output unchanged");
                    }
                }
                Standing::Runs { .. } => prop_assert!(affected[at] && !reads_affected),
                Standing::Waits => prop_assert!(affected[at] && reads_affected),
                Standing::Unvouched { .. } => prop_assert!(false, "no release read"),
            }
        }
    }

    /// Verifies: REQ-BUILD-7. Technique: property, metamorphic. Oracle: invariant.
    #[test]
    fn one_tree_written_at_any_time_in_any_order_is_one_manifest_and_lays_as_itself(
        files in files(),
        seconds in (0_u64..2_000_000_000, 0_u64..2_000_000_000),
    ) {
        // The same files written twice -- at two times, in two orders --
        // read as one tree, kept as one manifest, and laid again as the
        // tree they were read as.
        let one = case_directory("one");
        let other = case_directory("other");
        written(one.path(), &files, false, SystemTime::UNIX_EPOCH + Duration::from_secs(seconds.0));
        written(other.path(), &files, true, SystemTime::UNIX_EPOCH + Duration::from_secs(seconds.1));
        let first = read_built(one.path());
        let second = read_built(other.path());
        prop_assert_eq!(&first.tree, &second.tree);
        let manifest = |tree: &Tree| Manifest { parts: BTreeMap::from([(Part::Runtime, tree.clone())]) };
        prop_assert_eq!(manifest(&first.tree).digest(), manifest(&second.tree).digest());
        let cache = case_directory("cache");
        let contents = Contents::open(cache.path(), None).expect("opened");
        contents.keep(&manifest(&first.tree), &first.files).expect("kept");
        let laid = case_directory("laid");
        contents.lay(&first.tree, &laid.path().join("tree")).expect("laid");
        prop_assert_eq!(read_built(&laid.path().join("tree")).tree, first.tree);
    }

    /// Verifies: REQ-BUILD-12. Technique: property. Oracle: specification.
    #[test]
    fn a_collection_keeps_every_root_s_closure_and_nothing_else(
        artefacts in vec(btree_map(0_u8..6, any::<bool>(), 1..4), 1..5),
        rooted in vec(any::<bool>(), 5),
    ) {
        // Artefacts sharing contents from a small pool, some reached by a
        // root: after a collection, every rooted manifest and each of its
        // files is there, and nothing that no root reaches (decision 0091).
        const PLACES: [Place; 2] = [
            Place { name: BLOBS, layout: Layout::Store, retained: false },
            Place { name: MANIFESTS, layout: Layout::Store, retained: false },
        ];
        let cache = case_directory("cache");
        let unnoted = Contents::open(cache.path(), None).expect("opened");
        let usage = Usage::new();
        let noted = Contents::open(cache.path(), Some(&usage)).expect("opened");
        let mut kept = Vec::new();
        for (at, contents) in artefacts.iter().enumerate() {
            let root = case_directory("artefact");
            for content in contents.keys() {
                fs::write(root.path().join(format!("file-{content}")), format!("content {content}"))
                    .expect("written");
            }
            let found = read_built(root.path());
            let digest = unnoted
                .keep(&Manifest { parts: BTreeMap::from([(Part::Runtime, found.tree)]) }, &found.files)
                .expect("kept");
            if rooted[at] {
                noted.reaches(&digest).expect("noted");
            }
            kept.push((digest, contents.keys().copied().collect::<BTreeSet<u8>>(), rooted[at]));
        }
        let record = cache.path().join("build.manifest.json");
        fs::write(&record, b"the record").expect("written");
        Roots::of(cache.path())
            .register(
                &Root { anchor: Anchor::File(record), identity: None, project: None, references: usage.used() },
                Registration::Replacing,
            )
            .expect("registered");
        let long_ago = SystemTime::now() - Duration::from_hours(48);
        for place in PLACES {
            for path in files_below(&cache.path().join(place.name)) {
                fs::File::options()
                    .write(true)
                    .open(&path)
                    .and_then(|opened| opened.set_modified(long_ago))
                    .expect("aged");
            }
        }
        Domain::new(cache.path(), &PLACES).collect(&Policy::reached(None)).expect("collected");
        let contents = Contents::open(cache.path(), None).expect("opened");
        let reached: BTreeSet<u8> = kept
            .iter()
            .filter(|(_, _, rooted)| *rooted)
            .flat_map(|(_, contents, _)| contents.iter().copied())
            .collect();
        let rooted_manifests: BTreeSet<Digest> = kept
            .iter()
            .filter(|(_, _, rooted)| *rooted)
            .map(|(digest, _, _)| *digest)
            .collect();
        for (digest, _, _) in &kept {
            prop_assert_eq!(
                contents.manifest(digest).expect("read").is_some(),
                rooted_manifests.contains(digest)
            );
        }
        for content in 0_u8..6 {
            let bytes = format!("content {content}");
            let there = contents
                .content(&Digest::of(bytes.as_bytes()), bytes.len() as u64)
                .expect("read")
                .is_some();
            prop_assert_eq!(there, reached.contains(&content), "content {}", content);
        }
    }

    /// Verifies: REQ-BUILD-6. Technique: property. Oracle: invariant.
    #[test]
    fn a_content_fetched_or_built_any_number_of_times_is_kept_once(
        arrivals in vec((0_u8..5, any::<bool>()), 1..12),
    ) {
        // Each arrival a download put under its digest, or a file of a
        // tree kept: one entry for each content, whoever brought it.
        let cache = case_directory("cache");
        let contents = Contents::open(cache.path(), None).expect("opened");
        let downloads = Store::open(cache.path().join(BLOBS)).expect("the blobs");
        for (content, fetched) in &arrivals {
            let bytes = format!("a content of its own, number {content}").repeat(40);
            let digest = Digest::of(bytes.as_bytes());
            if *fetched {
                downloads.put(&digest.hex(), bytes.as_bytes()).expect("fetched");
            } else {
                let root = case_directory("tree");
                fs::write(root.path().join("file"), &bytes).expect("written");
                let found = read_built(root.path());
                contents
                    .keep(&Manifest { parts: BTreeMap::from([(Part::Runtime, found.tree)]) }, &found.files)
                    .expect("kept");
            }
            prop_assert_eq!(
                downloads.held(&digest.hex(), |held| Digest::of(held) == digest).expect("read"),
                Some(bytes.into_bytes())
            );
        }
        let distinct: BTreeSet<u8> = arrivals.iter().map(|(content, _)| *content).collect();
        prop_assert_eq!(files_below(&cache.path().join(BLOBS)).len(), distinct.len());
    }
}
