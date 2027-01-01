// SPDX-License-Identifier: Apache-2.0

//! The store as its apps use it: where it lies, what any sequence of
//! versions reads back as, and that two apps' drafts never mix.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::os::unix::fs::MetadataExt as _;
use std::path::{Path, PathBuf};

use atomos_directories::{Directories, Variable};
use atomos_drafts::{App, Content, DraftName, Ending, Label, Listed, Newer, Part, Store, Version};
use proptest::prelude::{Just, Strategy, prop, prop_assert, prop_assert_eq, prop_oneof, proptest};

/// The directories of a person whose state lies beneath `state`.
fn directories(state: &Path) -> Directories {
    let state = OsString::from(state);
    Directories::of(move |variable| match variable {
        Variable::Home => Some(OsString::from("/home/ada")),
        Variable::StateHome => Some(state.clone()),
        _ => None,
    })
}

/// The app `word`.
fn app(word: &str) -> App {
    word.parse().expect("an app")
}

/// The draft `word`.
fn draft(word: &str) -> DraftName {
    word.parse().expect("a draft")
}

/// The label `word`.
fn label(word: &str) -> Label {
    word.parse().expect("a label")
}

/// Verifies: R22.13. Technique: example. Oracle: specification -- the
/// store of an app lies at `$XDG_STATE_HOME/atomos/<app>/drafts`, and a
/// person without a state directory has none.
#[test]
fn an_app_s_store_lies_in_its_own_directory_of_the_person_s_state() {
    let store = Store::of(
        &app("text-editor"),
        &directories(Path::new("/home/ada/.state")),
    )
    .expect("a store");
    assert_eq!(
        store.directory(),
        Path::new("/home/ada/.state/atomos/text-editor/drafts")
    );
    let homeless = Directories::of(|_| None);
    assert!(Store::of(&app("text-editor"), &homeless).is_err());
}

/// Verifies: R22.13. Technique: scenario -- drafts written at known
/// moments. Oracle: specification -- the listing holds each draft with an
/// index once, in the order of their names, with its index's time.
#[test]
fn the_listing_names_each_draft_with_its_last_change() {
    let home = tempfile::tempdir().expect("a directory of the test's own");
    let store = Store::in_directory(home.path().join("drafts"));
    for word in ["b-notes", "a-list"] {
        store
            .write(
                &draft(word),
                &Version::new().with(label("text"), Content::New(word.as_bytes())),
            )
            .expect("written");
    }
    let listed = store.listed().expect("listed");
    let names: Vec<&str> = listed.iter().map(|listed| listed.draft.word()).collect();
    assert_eq!(names, ["a-list", "b-notes"]);
    for Listed { draft, changed } in &listed {
        let index = store
            .directory()
            .join(draft.word())
            .join(atomos_drafts::INDEX);
        let modified = std::fs::metadata(index)
            .expect("an index")
            .modified()
            .expect("a time");
        assert_eq!(*changed, modified);
        let kept = store.read(draft, 64).expect("read").expect("kept");
        assert_eq!(kept.changed, modified);
    }
}

/// What a step of a sequence does to a draft.
#[derive(Debug, Clone)]
enum Act {
    /// Writes a version: each part new with these bytes, or the part at
    /// this place of the version before kept.
    Write(Vec<Result<Vec<u8>, usize>>),
    /// Ends the draft.
    End,
}

/// Any act, writes five times as often as endings.
fn act() -> impl Strategy<Value = Act> {
    prop_oneof![
        5 => prop::collection::vec(
            prop::result::maybe_ok(prop::collection::vec(prop::num::u8::ANY, 0..16), 0_usize..6),
            0..6,
        )
        .prop_map(Act::Write),
        1 => Just(Act::End),
    ]
}

/// A part of a version the sequence writes, as the model expects it.
#[derive(Debug, Clone)]
enum Planned {
    /// Written new with these bytes.
    New(Vec<u8>),
    /// Kept: this part, with its bytes and its file's inode.
    Kept(Part, Vec<u8>, u64),
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: R22.13, REQ-FILE-1. . Technique: property -- any sequence
    /// of versions and endings of one draft. Oracle: a reference model, the
    /// last version's parts: every read is the last version written, a
    /// part kept is the same file it was, and no number is ever given to a
    /// second part.
    #[test]
    fn any_sequence_of_versions_reads_back_as_the_last(acts in prop::collection::vec(act(), 1..12)) {
        let home = tempfile::tempdir().expect("a directory of the test's own");
        let store = Store::in_directory(home.path().join("drafts"));
        let name = draft("document");
        // The last version: each part, its bytes and its file's inode.
        let mut model: Option<Vec<(Part, Vec<u8>, u64)>> = None;
        let mut given: Vec<Part> = Vec::new();
        for act in acts {
            match act {
                Act::End => {
                    store.end(&name, Ending::Superseded(Newer::Emptied)).expect("ended");
                    model = None;
                    // A draft begun again gives its numbers anew.
                    given.clear();
                }
                Act::Write(contents) => {
                    let before = model.take().unwrap_or_default();
                    let mut plan = Vec::new();
                    for content in &contents {
                        let kept = content.as_ref().err().and_then(|place| before.get(*place)).filter(
                            |(part, _, _)| !plan.iter().any(|planned| matches!(planned, Planned::Kept(kept, _, _) if kept == part)),
                        );
                        plan.push(match (content, kept) {
                            (_, Some((part, bytes, inode))) => Planned::Kept(*part, bytes.clone(), *inode),
                            (Ok(bytes), None) => Planned::New(bytes.clone()),
                            (Err(_), None) => Planned::New(Vec::new()),
                        });
                    }
                    let mut version = Version::new();
                    for planned in &plan {
                        version.push(label("part"), match planned {
                            Planned::New(bytes) => Content::New(bytes),
                            Planned::Kept(part, _, _) => Content::Kept(*part),
                        });
                    }
                    let written = store.write(&name, &version).expect("written");
                    let mut now = Vec::new();
                    for (planned, part) in plan.into_iter().zip(written.parts) {
                        let inode = std::fs::metadata(store.directory().join("document").join(part.to_string()))
                            .expect("a part")
                            .ino();
                        match planned {
                            Planned::Kept(kept, bytes, was) => {
                                prop_assert_eq!(kept, part);
                                prop_assert_eq!(was, inode, "a part kept is the same file");
                                now.push((part, bytes, inode));
                            }
                            Planned::New(bytes) => {
                                prop_assert!(!given.contains(&part), "number {} given twice", part);
                                given.push(part);
                                now.push((part, bytes, inode));
                            }
                        }
                    }
                    model = Some(now);
                }
            }
            let read: Option<Vec<Vec<u8>>> = store
                .read(&name, 64)
                .expect("read")
                .map(|kept| kept.parts.into_iter().map(|held| held.bytes).collect());
            let expected: Option<Vec<Vec<u8>>> = model
                .as_ref()
                .map(|parts| parts.iter().map(|(_, bytes, _)| bytes.clone()).collect());
            prop_assert_eq!(read, expected);
        }
    }

    /// Verifies: R22.13. (drafts of two apps never mix). Technique:
    /// property -- two apps writing drafts of the same names, interleaved
    /// in any order. Oracle: a reference model, a map of each app's last
    /// bytes per draft: each app reads and lists its own drafts alone, in
    /// a directory of its own.
    #[test]
    fn the_drafts_of_two_apps_never_mix(
        writes in prop::collection::vec((prop::bool::ANY, 0_usize..3, prop::collection::vec(prop::num::u8::ANY, 0..8)), 1..20)
    ) {
        let home = tempfile::tempdir().expect("a directory of the test's own");
        let directories = directories(home.path());
        let apps = [app("text-editor"), app("document-scanner")];
        let stores: Vec<Store> = apps
            .iter()
            .map(|app| Store::of(app, &directories).expect("a store"))
            .collect();
        prop_assert!(stores.first().map(Store::directory) != stores.last().map(Store::directory));
        let names = [draft("notes"), draft("document"), draft("list")];
        let mut model: [BTreeMap<String, Vec<u8>>; 2] = [BTreeMap::new(), BTreeMap::new()];
        for (second, which, bytes) in writes {
            let app = usize::from(second);
            let name = names.get(which).expect("a name");
            stores
                .get(app)
                .expect("a store")
                .write(name, &Version::new().with(label("text"), Content::New(&bytes)))
                .expect("written");
            model.get_mut(app).expect("a model").insert(name.word().to_owned(), bytes);
        }
        for (store, expected) in stores.iter().zip(&model) {
            let listed: Vec<String> = store
                .listed()
                .expect("listed")
                .into_iter()
                .map(|listed| listed.draft.word().to_owned())
                .collect();
            prop_assert_eq!(listed, expected.keys().cloned().collect::<Vec<_>>());
            for (name, bytes) in expected {
                let kept = store.read(&draft(name), 64).expect("read").expect("kept");
                prop_assert_eq!(kept.first(&label("text")), Some(bytes.as_slice()));
            }
            let place: PathBuf = store.directory().to_owned();
            prop_assert!(place.starts_with(home.path()));
        }
    }
}
