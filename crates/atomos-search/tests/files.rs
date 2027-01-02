// SPDX-License-Identifier: Apache-2.0

//! Files' search through the index, end to end (roadmap M22.54): the
//! service served on a session bus of the test's own -- atomos's own broker,
//! as the images run it -- asked as Files asks it, by the interface crate's
//! client (`atomos_search_interface::find::asked`), and its answer read as
//! Files reads it (`atomos_files_model::search::indexed`), held to Files'
//! walk of the same folder (`atomos_files_model::search::walked`), the
//! search Files makes where the index does not hold a folder; and Files'
//! search as Files makes it (`atomos_files_model::engine::searched`) --
//! the home, the folder's spelling, the bus -- held with its walk to the
//! deleted walk's recorded results on a seeded tree. Files' model is this
//! program's consumer, a development dependency of its own tests (§5d rule
//! 4).

mod common;

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::PoisonError;
use std::sync::atomic::AtomicBool;

use atomos_dbus::connection::Connection;
use atomos_dbus::specified::INVALID_ARGS;
use atomos_files_model::engine;
use atomos_files_model::hidden::{Said, Saying};
use atomos_files_model::search::{Indexed, Outcome, Query, SearchBounds, indexed, walked};
use atomos_search::serving;
use atomos_search_interface::find::{self, FOUND, Find, Found};
use atomos_testkit::bus::Bus;
use atomos_testkit::timeout::Timeout;
use proptest::collection::vec;
use proptest::prelude::*;
use proptest::test_runner::TestRunner;

use common::{serving_on, walked_index};

/// What the service answers Files for `folder`, `text` and `hidden`.
fn asked_as_files(files: &mut Connection, folder: &Path, text: &str, hidden: bool) -> Found {
    let question = Find {
        folder: atomos_uri::file::write(folder).expect("an absolute folder"),
        text: text.to_owned(),
        hidden,
    };
    find::asked(files, &question, Timeout::Answer.duration()).expect("answered")
}

/// The paths of what Files lists for `text` in `folder` through the
/// index, and whether every name was answered; none where the index does
/// not hold the folder.
fn through_index(
    files: &mut Connection,
    folder: &Path,
    text: &str,
    hidden: bool,
) -> Option<BTreeSet<PathBuf>> {
    let Found::Held {
        found,
        complete,
        closed,
    } = asked_as_files(files, folder, text, hidden)
    else {
        return None;
    };
    let bounds = SearchBounds {
        hidden,
        ..SearchBounds::DEFAULT
    };
    let answer = Indexed {
        found: &found,
        complete,
        closed: &closed,
    };
    let query = Query::new(text).expect("a query");
    let mut listed = BTreeSet::new();
    let said = Said::new();
    let outcome = indexed(
        folder,
        Saying::new(folder, &said),
        &answer,
        &query,
        &bounds,
        &AtomicBool::new(false),
        &mut |hit| {
            listed.insert(hit.path);
        },
    );
    assert_eq!(
        outcome,
        Outcome::Complete,
        "{text:?} in {}",
        folder.display()
    );
    Some(listed)
}

/// The paths of what Files lists for `text` in `folder` where it walks it.
fn through_walk(folder: &Path, text: &str, hidden: bool) -> BTreeSet<PathBuf> {
    let Some(query) = Query::new(text) else {
        return BTreeSet::new();
    };
    let bounds = SearchBounds {
        hidden,
        ..SearchBounds::DEFAULT
    };
    let mut listed = BTreeSet::new();
    let said = Said::new();
    let outcome = walked(
        folder,
        Saying::new(folder, &said),
        &query,
        &bounds,
        &AtomicBool::new(false),
        &mut |hit| {
            listed.insert(hit.path);
        },
    )
    .expect("walked");
    assert_eq!(outcome, Outcome::Complete);
    listed
}

/// What a generated tree's entry is.
#[derive(Debug, Clone, Copy)]
enum Made {
    /// A folder.
    Folder,
    /// An empty file.
    File,
    /// A link to the tree's first folder.
    Link,
    /// A `.hidden` file in the entry's folder naming the entry's name.
    Listed,
    /// A folder tagged as a cache, which the index holds closed.
    Tagged,
}

/// A generated tree: each entry's path of names, and what it is. Its
/// names tell apart what Files' search tells apart -- case and accents,
/// typed and decomposed, a word of two, a dot, a backup's `~` -- and what
/// the index leaves out, held closed, for Files to walk (decision 0205,
/// point 4): a repository's metadata, `node_modules` and a tagged
/// cache.
fn a_tree() -> impl Strategy<Value = Vec<(Vec<String>, Made)>> {
    let made = prop_oneof![
        4 => Just(Made::Folder),
        4 => Just(Made::File),
        1 => Just(Made::Link),
        1 => Just(Made::Listed),
        1 => Just(Made::Tagged),
    ];
    let name = prop::sample::select(vec![
        "a",
        "B",
        "\u{e9}",
        "e\u{301}",
        ".d",
        "x~",
        "a b",
        "Caf\u{e9}",
        "node_modules",
        ".git",
    ]);
    vec((vec(name.prop_map(str::to_owned), 1..4), made), 0..30)
}

/// `tree` laid in `root`, made empty first.
fn laid(root: &Path, tree: &[(Vec<String>, Made)]) {
    let _ = fs::remove_dir_all(root);
    fs::create_dir_all(root).expect("the tree's root");
    for (names, made) in tree {
        let at = root.join(names.join("/"));
        let Some(parent) = at.parent() else {
            continue;
        };
        if !parent.is_dir() || fs::symlink_metadata(&at).is_ok() {
            continue;
        }
        match made {
            Made::Folder => fs::create_dir(&at).expect("a folder"),
            Made::File => fs::write(&at, b"").expect("a file"),
            Made::Link => std::os::unix::fs::symlink(root, &at).expect("a link"),
            Made::Tagged => {
                fs::create_dir(&at).expect("a folder");
                fs::write(
                    at.join("CACHEDIR.TAG"),
                    atomos_search::exclusion::CACHE_SIGNATURE,
                )
                .expect("tagged");
            }
            Made::Listed => {
                let name = names.last().map_or("", String::as_str);
                let mut list = fs::read(parent.join(".hidden")).unwrap_or_default();
                list.extend_from_slice(format!("{name}\n").as_bytes());
                fs::write(parent.join(".hidden"), list).expect("a hidden list");
            }
        }
    }
}

/// Verifies: R18.2. Technique: differential, property. Oracle: reference.
///
/// Files' search finds through the index -- its names, and the folders it
/// holds closed walked -- what it finds where it walks a folder (roadmap
/// M22.54), so that the deleted walk's results, which the walk is held
/// to, hold for the index too: over generated trees, the folder searched
/// the tree and each folder at its top, texts of each kind of name,
/// hidden entries searched and not, against Files' walk of the same
/// folder.
#[test]
fn files_finds_through_the_index_what_it_finds_by_walking() {
    let home = tempfile::tempdir().expect("a home");
    let index = walked_index(home.path());
    let bus = Bus::start("search-files");
    let (stop, serving) = serving_on(&bus, &index, home.path());
    let files = RefCell::new(bus.connect());
    let root = home.path().join("tree");
    let texts = vec(
        prop::sample::select(vec!["a", "e", "\u{e9}", "caf", "a b", "x", "d"]),
        1..4,
    );
    let mut runner = TestRunner::new(atomos_testkit::properties::configuration());
    let ran = runner.run(&(a_tree(), texts), |(tree, texts)| {
        laid(&root, &tree);
        index
            .write()
            .unwrap_or_else(PoisonError::into_inner)
            .rescan();
        let tops = tree
            .iter()
            .filter(|(names, _)| names.len() == 1)
            .map(|(names, _)| root.join(&names[0]))
            .filter(|folder| fs::symlink_metadata(folder).is_ok_and(|status| status.is_dir()));
        for folder in std::iter::once(root.clone()).chain(tops) {
            for text in &texts {
                for hidden in [false, true] {
                    let walk = through_walk(&folder, text, hidden);
                    let through = through_index(&mut files.borrow_mut(), &folder, text, hidden);
                    // The tree's root is held; a folder at its top the
                    // index holds closed is not, and Files walks it.
                    let listed = match through {
                        Some(listed) => listed,
                        None if folder != root => walk.clone(),
                        None => BTreeSet::new(),
                    };
                    prop_assert_eq!(listed, walk);
                }
            }
        }
        Ok(())
    });
    serving::stopped(&stop).expect("stopped");
    serving.join().expect("served").expect("ended as asked");
    if let Err(failed) = ran {
        panic!("{}", atomos_error::said(&failed));
    }
}

/// The deleted walk's results on the seeded tree.
const WALKED: &str = include_str!("fixtures/files/walked.tsv");

/// What a row of the seeded tree is.
#[derive(Debug, Clone, Copy)]
enum Seeded {
    /// A folder, with every folder above it.
    Folder,
    /// A file holding the row's third field.
    File,
    /// A link to the row's third field.
    Link,
}

/// The seeded tree: folders, files of every name the queries tell apart --
/// case, accents typed and decomposed, several words, hidden by a dot, by
/// a folder's `.hidden` file and within a hidden folder -- and links to a
/// file, a folder and a place outside it. Its results were recorded from
/// the deleted walk (`fixtures/files/walked.tsv`).
const SEEDED: &[(Seeded, &str, &str)] = &[
    (Seeded::Folder, "Documents", ""),
    (Seeded::File, "Documents/Report 2026.odt", ""),
    (Seeded::File, "Documents/report-draft.txt", ""),
    (Seeded::File, "Documents/Caf\u{e9} menu.pdf", ""),
    (Seeded::File, "Documents/cafe notes.md", ""),
    (Seeded::Folder, "Documents/Archive", ""),
    (Seeded::File, "Documents/Archive/old report.doc", ""),
    (Seeded::Folder, "Documents/Archive/2025", ""),
    (Seeded::File, "Documents/Archive/2025/REPORT final.pdf", ""),
    (Seeded::Folder, "Documents/Archive/2025/deep/deeper", ""),
    (
        Seeded::File,
        "Documents/Archive/2025/deep/deeper/report deep.txt",
        "",
    ),
    (Seeded::Folder, "Music", ""),
    (Seeded::File, "Music/Caf\u{e9} del mar.flac", ""),
    (Seeded::File, "Music/caff\u{e8}.ogg", ""),
    (Seeded::File, "Music/e\u{301}clair.txt", ""),
    (Seeded::File, "Music/R\u{e9}sum\u{e9}.txt", ""),
    (Seeded::Folder, "Pictures/.thumbnails", ""),
    (Seeded::File, "Pictures/photo-001.jpg", ""),
    (Seeded::File, "Pictures/Photo Report.png", ""),
    (Seeded::File, "Pictures/.thumbnails/report.png", ""),
    (Seeded::File, ".report-hidden.txt", ""),
    (Seeded::Folder, ".config/app", ""),
    (Seeded::File, ".config/report.conf", ""),
    (Seeded::File, ".config/app/cafe.ini", ""),
    (Seeded::File, ".config/app/.cafe-hidden.ini", ""),
    (Seeded::Folder, "Projects/shadow", ""),
    (
        Seeded::File,
        "Projects/.hidden",
        "secret report.txt\nshadow\n",
    ),
    (Seeded::File, "Projects/secret report.txt", ""),
    (Seeded::File, "Projects/shadow/report inside shadow.txt", ""),
    (Seeded::File, "Projects/visible report.txt", ""),
    (Seeded::Folder, "Links", ""),
    (
        Seeded::Link,
        "Links/report link",
        "../Documents/Report 2026.odt",
    ),
    (Seeded::Link, "Links/docs report", "../Documents"),
    (Seeded::Link, "Links/outside report", "/etc"),
    (Seeded::File, "notes 2026 report.txt", ""),
    (Seeded::File, "2026 notes.txt", ""),
    (Seeded::Folder, "Empty report folder", ""),
    (Seeded::File, "ascii e.txt", ""),
];

/// The folders of the seeded tree searched: the tree itself, folders of
/// it, one hidden and one of links.
const SEEDED_FOLDERS: &[&str] = &["", "Documents", "Projects", ".config", "Links"];

/// The texts searched for in each.
const SEEDED_TEXTS: &[&str] = &[
    "report",
    "caf\u{e9}",
    "cafe",
    "e",
    "\u{e9}",
    "2026 report",
    "R\u{c9}SUM\u{c9}",
    "photo",
    "conf",
    "nothing-is-called-so",
];

/// The seeded tree laid below `root`.
fn seeded(root: &Path) {
    for (made, path, extra) in SEEDED {
        let at = root.join(path);
        if let Some(parent) = at.parent() {
            fs::create_dir_all(parent).expect("the seeded tree laid");
        }
        let laid = match made {
            Seeded::Folder => fs::create_dir_all(&at),
            Seeded::File => fs::write(&at, extra.as_bytes()),
            Seeded::Link => std::os::unix::fs::symlink(extra, &at),
        };
        laid.expect("the seeded tree laid");
    }
}

/// The rows Files lists for `text` in the seeded tree's `folder` beneath
/// `home`, as Files searches -- [`engine::searched`], the home given as
/// `home_given` and the session bus at `bus` -- written as the record
/// writes them, and how the search ended.
fn as_files_searches(
    home: &Path,
    home_given: &Path,
    bus: Option<&str>,
    (folder, text, hidden): (&str, &str, bool),
) -> (Vec<String>, Outcome) {
    let bounds = SearchBounds {
        hidden,
        ..SearchBounds::DEFAULT
    };
    let query = Query::new(text).expect("a query");
    let mut rows = Vec::new();
    let said = Said::new();
    let outcome = engine::searched(
        &home.join(folder),
        Saying::new(home_given, &said),
        bus.ok_or(atomos_dbus::address::Unnamed::Session),
        &query,
        &bounds,
        &AtomicBool::new(false),
        &mut |hit| {
            let path = hit.path.strip_prefix(home).expect("beneath the home");
            rows.push(recorded_row(folder, text, hidden, path));
        },
    )
    .expect("searched");
    (rows, outcome)
}

/// A row of the record: the folder searched, the text, whether hidden
/// entries were searched, and a hit's path beneath the tree, each escaped
/// as the record writes it.
fn recorded_row(folder: &str, text: &str, hidden: bool, path: &Path) -> String {
    format!(
        "{}\t{}\t{hidden}\t{}",
        folder.escape_default(),
        text.escape_default(),
        path.to_string_lossy().escape_default()
    )
}

/// Verifies: R18.2. Technique: differential. Oracle: reference.
///
/// Files' search, as Files makes it (`engine::searched`), finds through
/// the index what the deleted walk found on the seeded tree, and so does
/// its walk (the brief's differential; clarity round 36, A36-3; the
/// independent review of filesonsearch, finding 1, and the coordinator's
/// ruling on its finding 2): the home given with the slash its variable may
/// end in and the home itself searched spelt with one, Files' own question
/// asked on a session bus of the test's own with the service served behind
/// it, and a folder outside the home walked with no bus asked. Inputs:
/// differential testing over the seeded tree -- five folders, a hidden one
/// among them, ten texts, Show Hidden Files off and on. Judged by: the
/// deleted walk's own results, recorded from it before it was deleted
/// (`fixtures/files/walked.tsv`).
#[test]
fn files_finds_through_the_index_what_the_deleted_walk_found_on_the_seeded_tree() {
    let home = tempfile::tempdir().expect("a home");
    seeded(home.path());
    let index = walked_index(home.path());
    let bus = Bus::start("search-files-seeded");
    let (stop, serving) = serving_on(&bus, &index, home.path());
    let given = PathBuf::from(format!("{}/", home.path().display()));
    let mut recorded: Vec<String> = WALKED
        .lines()
        .filter(|line| !line.starts_with('#'))
        .map(str::to_owned)
        .collect();
    recorded.sort();
    let (mut through, mut walking) = (Vec::new(), Vec::new());
    for folder in SEEDED_FOLDERS {
        for text in SEEDED_TEXTS {
            for hidden in [false, true] {
                let asked = (*folder, *text, hidden);
                let (rows, outcome) =
                    as_files_searches(home.path(), &given, Some(bus.address()), asked);
                assert_eq!(outcome, Outcome::Complete, "{asked:?}");
                through.extend(rows);
                let walked = through_walk(&home.path().join(folder), text, hidden);
                walking.extend(walked.iter().map(|path| {
                    let path = path.strip_prefix(home.path()).expect("beneath the home");
                    recorded_row(folder, text, hidden, path)
                }));
            }
        }
    }
    through.sort();
    walking.sort();
    assert_eq!(through, recorded, "through the index");
    assert_eq!(walking, recorded, "by the walk");
    // Outside the home: walked, with no bus to ask -- one asked would end
    // the search cut short with nothing found.
    let elsewhere = Path::new("/elsewhere-of-atomos");
    let (rows, outcome) = as_files_searches(home.path(), elsewhere, None, ("", "report", false));
    assert_eq!(outcome, Outcome::Complete);
    let mut expected: Vec<String> = recorded
        .iter()
        .filter(|row| row.starts_with("\treport\tfalse\t"))
        .cloned()
        .collect();
    expected.sort();
    let mut rows = rows;
    rows.sort();
    assert_eq!(rows, expected, "walked outside the home");
    serving::stopped(&stop).expect("stopped");
    serving.join().expect("served").expect("ended as asked");
}

/// Verifies: R18.2. Technique: partition. Oracle: specification.
///
/// A folder the index does not hold is answered so, and Files walks it (roadmap
/// M22.54; decision 0205, point 4: what the index leaves out, held closed).
/// Inputs: equivalence partitioning -- a folder outside the home, one left
/// out (`.git`), one held closed (tagged as a cache), the home and a folder of
/// it, hidden names wanted and not. Judged by: the decision's exclusions, and
/// the index's claim to the home.
#[test]
fn a_folder_the_index_does_not_hold_is_answered_so() {
    let home = tempfile::tempdir().expect("a home");
    let elsewhere = tempfile::tempdir().expect("a folder outside the home");
    for folder in ["Documents", ".git/objects", "build"] {
        fs::create_dir_all(home.path().join(folder)).expect("a folder");
    }
    fs::write(
        home.path().join("build/CACHEDIR.TAG"),
        atomos_search::exclusion::CACHE_SIGNATURE,
    )
    .expect("tagged");
    fs::write(home.path().join("Documents/report.odt"), b"").expect("a file");
    let index = walked_index(home.path());
    let bus = Bus::start("search-files-held");
    let (stop, serving) = serving_on(&bus, &index, home.path());
    let mut files = bus.connect();
    for unheld in [
        elsewhere.path().to_path_buf(),
        home.path().join(".git"),
        home.path().join(".git/objects"),
        home.path().join("build"),
        home.path().join("Documents/missing"),
    ] {
        assert_eq!(
            asked_as_files(&mut files, &unheld, "report", false),
            Found::Unheld,
            "{}",
            unheld.display()
        );
    }
    for held in [home.path().to_path_buf(), home.path().join("Documents")] {
        assert_eq!(
            through_index(&mut files, &held, "report", false),
            Some(BTreeSet::from([home.path().join("Documents/report.odt")])),
            "{}",
            held.display()
        );
    }
    // A text with no word finds nothing in a folder held.
    assert_eq!(
        asked_as_files(&mut files, home.path(), " ", false),
        Found::Held {
            found: Vec::new(),
            complete: true,
            closed: vec![atomos_uri::file::write(&home.path().join("build")).expect("a URI")],
        }
    );
    // A name left out is named closed where hidden names are wanted, for
    // Files to walk it; and its search shows it, as the walk would.
    assert_eq!(
        asked_as_files(&mut files, home.path(), "git", true),
        Found::Held {
            found: vec![atomos_uri::file::write(&home.path().join(".git")).expect("a URI")],
            complete: true,
            closed: [".git", "build"]
                .map(|name| atomos_uri::file::write(&home.path().join(name)).expect("a URI"))
                .to_vec(),
        }
    );
    serving::stopped(&stop).expect("stopped");
    serving.join().expect("served").expect("ended as asked");
}

/// Verifies: R18.2. Technique: boundary. Oracle: specification.
///
/// The answer is bounded and says where it left names out (roadmap M22.54;
/// rulebook R18.2), and a folder spelt otherwise than an identifier is refused
/// (decision 0366: one spelling of each file). Inputs: boundary values -- one
/// name past the most an answer holds -- and a folder's URI with an escape the
/// codec does not write. Judged by: `FOUND`, and the D-Bus specification's
/// `InvalidArgs`, which names no folder.
#[test]
fn an_answer_is_bounded_and_a_folder_spelt_otherwise_refused() {
    let home = tempfile::tempdir().expect("a home");
    let many = home.path().join("many");
    fs::create_dir(&many).expect("a folder");
    for number in 0..=FOUND {
        fs::write(many.join(format!("n{number}")), b"").expect("a file");
    }
    let index = walked_index(home.path());
    let bus = Bus::start("search-files-bounded");
    let (stop, serving) = serving_on(&bus, &index, home.path());
    let mut files = bus.connect();
    let Found::Held {
        found, complete, ..
    } = asked_as_files(&mut files, &many, "n", false)
    else {
        panic!("the home's folder is held");
    };
    assert_eq!((found.len(), complete), (FOUND, false));
    let spelt = format!(
        "{}/%6Dany",
        atomos_uri::file::write(home.path()).expect("a URI")
    );
    let question = Find {
        folder: spelt,
        text: "n".to_owned(),
        hidden: false,
    };
    let refused =
        find::asked(&mut files, &question, Timeout::Answer.duration()).expect_err("refused");
    let said = atomos_error::said(&refused);
    assert!(said.contains(&INVALID_ARGS.to_string()), "{said}");
    // The refusal says why, never the folder: Files says it to the journal.
    assert!(
        !said.contains("%6Dany") && !said.contains(&home.path().display().to_string()),
        "{said}"
    );
    // A question of another signature is the arguments of no method.
    let askew = find::call(&question)
        .expect("a question")
        .with_body(vec![atomos_dbus::value::Value::from("file:///")])
        .expect("a body");
    let refused = files
        .call(&askew, Timeout::Answer.duration())
        .expect_err("refused");
    let said = atomos_error::said(&refused);
    assert!(said.contains(&INVALID_ARGS.to_string()), "{said}");
    serving::stopped(&stop).expect("stopped");
    serving.join().expect("served").expect("ended as asked");
}
