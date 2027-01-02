// SPDX-License-Identifier: Apache-2.0

//! A checkout's index, through the crate's public surface: every index Git
//! 2.47.3 wrote on a build VM (`tests/fixtures/index`, its README) read to
//! the entries `git ls-files --stage` printed of it, the reference oracle;
//! those Git writes that are not read -- a split index, a sparse one, one of
//! SHA-256 names -- refused, naming why; an index cut short or changed
//! anywhere refused; each entry the format does not allow refused by a
//! decision table of its own; version 4's paths read to the bytes they may
//! hold together; and, for any set of paths and modes, what the
//! test kit's writer writes in versions 2 and 4 read back, the lookups
//! agreeing with the set.

use std::collections::BTreeMap;

use atomos_cryptography::digest::GitHashing;
use atomos_git_object::Error;
use atomos_git_object::index::{self, Index, Stage};
use atomos_git_object::object::Mode;
use atomos_testkit::git_index;
use proptest::collection;
use proptest::prelude::{Just, Strategy, prop_assert_eq, prop_oneof, proptest};
use proptest::sample::select;

/// The indexes Git wrote that are read, by their names beneath
/// `tests/fixtures/index`, each with what `git ls-files --stage` printed.
const READ: [(&str, &[u8], &str); 12] = [
    (
        "v2",
        include_bytes!("fixtures/index/v2.index"),
        include_str!("fixtures/index/v2.stage"),
    ),
    (
        "v3",
        include_bytes!("fixtures/index/v3.index"),
        include_str!("fixtures/index/v3.stage"),
    ),
    (
        "v4",
        include_bytes!("fixtures/index/v4.index"),
        include_str!("fixtures/index/v4.stage"),
    ),
    (
        "tree",
        include_bytes!("fixtures/index/tree.index"),
        include_str!("fixtures/index/tree.stage"),
    ),
    (
        "unmerged",
        include_bytes!("fixtures/index/unmerged.index"),
        include_str!("fixtures/index/unmerged.stage"),
    ),
    (
        "resolved",
        include_bytes!("fixtures/index/resolved.index"),
        include_str!("fixtures/index/resolved.stage"),
    ),
    (
        "longname",
        include_bytes!("fixtures/index/longname.index"),
        include_str!("fixtures/index/longname.stage"),
    ),
    (
        "longname-v4",
        include_bytes!("fixtures/index/longname-v4.index"),
        include_str!("fixtures/index/longname-v4.stage"),
    ),
    (
        "skiphash",
        include_bytes!("fixtures/index/skiphash.index"),
        include_str!("fixtures/index/skiphash.stage"),
    ),
    (
        "worktree",
        include_bytes!("fixtures/index/worktree.index"),
        include_str!("fixtures/index/worktree.stage"),
    ),
    (
        "submodule",
        include_bytes!("fixtures/index/submodule.index"),
        include_str!("fixtures/index/submodule.stage"),
    ),
    (
        "with-submodule",
        include_bytes!("fixtures/index/with-submodule.index"),
        include_str!("fixtures/index/with-submodule.stage"),
    ),
];

/// The index of version 2 Git wrote of the checkout every fixture begins
/// with: `greeting`, `hook`, `motd`, `site/index.html`, `site/keys/host`.
const V2: &[u8] = include_bytes!("fixtures/index/v2.index");

/// Each entry of `index` as `git ls-files --stage` prints it:
/// `<mode> <object> <stage>\t<path>`.
fn as_git_lists(index: &Index) -> String {
    use std::fmt::Write as _;

    index
        .entries()
        .iter()
        .fold(String::new(), |mut listed, entry| {
            writeln!(
                listed,
                "{} {} {}\t{}",
                String::from_utf8_lossy(entry.mode.octal()),
                entry.object,
                entry.stage.number(),
                String::from_utf8_lossy(&entry.path)
            )
            .expect("a String takes every line");
            listed
        })
}

/// Verifies: REQ-BUILD-811. Technique: differential. Oracle: reference.
///
/// What `git ls-files --stage` printed of each index Git wrote, kept
/// beside it.
#[test]
fn every_index_git_wrote_is_read_to_the_entries_git_lists() {
    for (name, bytes, printed) in READ {
        let index = Index::read(bytes)
            .unwrap_or_else(|error| panic!("{name}: {}", atomos_error::said(&error)));
        assert_eq!(as_git_lists(&index), printed, "{name}");
    }
}

/// Verifies: REQ-BUILD-811. Technique: partition. Oracle: reference.
///
/// The fixtures' listings as Git printed them: one version of a path
/// recorded by its mode, a path whose merge stopped by none, a directory by
/// the paths below it.
#[test]
fn a_path_is_looked_up_by_the_one_version_git_records_of_it() {
    let index = Index::read(V2).expect("Git's index");
    assert_eq!(index.recorded(b"hook"), Some(Mode::Executable));
    assert_eq!(index.recorded(b"motd"), Some(Mode::File));
    assert_eq!(index.recorded(b"greeting"), Some(Mode::Link));
    assert_eq!(index.recorded(b"site/keys/host"), Some(Mode::File));
    for unrecorded in [
        &b"site"[..],
        b"site/keys",
        b"mot",
        b"motd/x",
        b"keys/host",
        b"",
    ] {
        assert_eq!(index.recorded(unrecorded), None, "{unrecorded:?}");
    }
    for directory in [&b""[..], b"site", b"site/keys"] {
        assert!(index.holds_below(directory), "{directory:?}");
    }
    for nothing_below in [&b"sit"[..], b"site/key", b"motd", b"site/keys/host"] {
        assert!(!index.holds_below(nothing_below), "{nothing_below:?}");
    }

    // A merge that stopped records three versions of `motd` and none of
    // them as the one; a directory below which only such a path lies holds
    // no path Git records.
    let (_, unmerged, _) = READ[4];
    let unmerged = Index::read(unmerged).expect("Git's index");
    assert_eq!(unmerged.recorded(b"motd"), None);
    assert_eq!(
        unmerged
            .entries()
            .iter()
            .filter(|entry| entry.path == b"motd")
            .map(|entry| entry.stage)
            .collect::<Vec<_>>(),
        [Stage::Base, Stage::Ours, Stage::Theirs]
    );
    assert_eq!(unmerged.recorded(b"hook"), Some(Mode::Executable));

    // A submodule is recorded by its commit, and nothing below it is.
    let (_, with_submodule, _) = READ[11];
    let with_submodule = Index::read(with_submodule).expect("Git's index");
    assert_eq!(with_submodule.recorded(b"sub"), Some(Mode::Submodule));
    assert!(!with_submodule.holds_below(b"sub"));
}

/// Verifies: REQ-BUILD-811. Technique: partition. Oracle: specification.
///
/// The format (`gitformat-index(5)`): what an index needs read that is not
/// read.
#[test]
fn an_index_git_writes_that_is_not_read_is_refused_naming_why() {
    // A split index's entries stand for entries of another file, nameless
    // where they replace one: the extension says why, not the entry.
    let split = Index::read(include_bytes!("fixtures/index/split.index"));
    assert!(
        matches!(
            &split,
            Err(Error::IndexExtension { signature, stands })
                if signature == "link" && stands.contains("a split index")
        ),
        "{split:?}"
    );
    // A sparse index's directory stands for what it holds: the extension
    // says why, before the entry.
    let sparse = Index::read(include_bytes!("fixtures/index/sparse.index"));
    assert!(
        matches!(
            &sparse,
            Err(Error::IndexExtension { signature, stands })
                if signature == "sdir" && stands.contains("a sparse index")
        ),
        "{sparse:?}"
    );
    // A repository of SHA-256 names closes its index with a SHA-256, which
    // is no SHA-1 of what it closes.
    let sha256 = Index::read(include_bytes!("fixtures/index/sha256.index"));
    assert!(
        matches!(&sha256, Err(Error::IndexChecksum { .. })),
        "{sha256:?}"
    );
}

/// Verifies: REQ-BUILD-811. Technique: fault-injection, exhaustive. Oracle: specification.
///
/// The trailer: every index cut short, and every one with any byte
/// changed, is refused.
#[test]
fn an_index_cut_short_or_changed_anywhere_is_refused() {
    for end in 0..V2.len() {
        let cut = Index::read(&V2[..end]);
        assert!(cut.is_err(), "cut at {end}: {cut:?}");
    }
    for at in 0..V2.len() {
        let mut changed = V2.to_vec();
        changed[at] ^= 0x01;
        let read = Index::read(&changed);
        assert!(read.is_err(), "byte {at} changed: {read:?}");
    }
    let mut changed = V2.to_vec();
    changed[100] ^= 0x01;
    let read = Index::read(&changed);
    assert!(
        matches!(&read, Err(Error::IndexChecksum { .. })),
        "{read:?}"
    );
}

/// Verifies: REQ-BUILD-811. Technique: differential, partition. Oracle: reference.
///
/// The `.git` files Git wrote, and Git's reader of one
/// (`read_gitfile_gently`).
#[test]
fn a_git_file_names_the_git_directory_git_wrote_into_it() {
    assert_eq!(
        index::gitdir(include_bytes!("fixtures/index/worktree.gitfile")).expect("Git's file"),
        b"/srv/work/runs/.tRD-K8GJV/tmp.25bXS7Soix/project/.git/worktrees/worktree"
    );
    assert_eq!(
        index::gitdir(include_bytes!("fixtures/index/submodule.gitfile")).expect("Git's file"),
        b"../.git/modules/sub"
    );
    assert_eq!(
        index::gitdir(b"gitdir: ../main/.git\r\n").expect("a carriage return"),
        b"../main/.git"
    );
    assert_eq!(
        index::gitdir(b"gitdir: ../main/.git").expect("no newline"),
        b"../main/.git"
    );
    for named_none in [
        &b""[..],
        b"gitdir:",
        b"gitdir: ",
        b"gitdir: \n",
        b"gitdir:../main/.git\n",
        b"GITDIR: ../main/.git\n",
        b"gitdir: ../main/.git\nsecond\n",
        b"gitdir: ../ma\0in/.git\n",
        b"ref: refs/heads/main\n",
    ] {
        let read = index::gitdir(named_none);
        assert!(
            matches!(read, Err(Error::Gitfile { .. })),
            "{named_none:?}: {read:?}"
        );
    }
}

/// An index of `version` whose entries are `entries`, as written, closed
/// by its trailer.
fn index_of(version: u32, count: u32, entries: &[u8]) -> Vec<u8> {
    let mut written = b"DIRC".to_vec();
    written.extend_from_slice(&version.to_be_bytes());
    written.extend_from_slice(&count.to_be_bytes());
    written.extend_from_slice(entries);
    let mut trailer = GitHashing::index();
    trailer.update(&written);
    written.extend_from_slice(&trailer.finish());
    written
}

/// One entry of version 2 or 3 as written: its fixed part with `mode` and
/// `flags`, then `second` -- its second word of flags, or nothing -- then
/// its path and `padding`.
fn entry_written(mode: u32, flags: u16, second: &[u8], path: &[u8], padding: &[u8]) -> Vec<u8> {
    let mut written = vec![0; 24];
    written.extend_from_slice(&mode.to_be_bytes());
    written.extend_from_slice(&[0; 12]);
    written.extend_from_slice(&[0x11; 20]);
    written.extend_from_slice(&flags.to_be_bytes());
    written.extend_from_slice(second);
    written.extend_from_slice(path);
    written.extend_from_slice(padding);
    written
}

/// An entry of version 2 of a file at `path`, its flags the path's length,
/// padded as Git pads it.
fn file_entry(path: &[u8]) -> Vec<u8> {
    let length = u16::try_from(path.len()).expect("a short path");
    let padding = (62 + path.len() + 8) / 8 * 8 - 62 - path.len();
    entry_written(0o100_644, length, &[], path, &vec![0; padding])
}

/// Verifies: REQ-BUILD-811. Technique: decision-table. Oracle: specification.
///
/// The format (`gitformat-index(5)`): each way an index is no index, or an
/// entry no entry, refused by what it is.
#[test]
fn each_way_an_index_s_frame_breaks_the_format_is_refused_by_what_it_breaks() {
    assert!(matches!(refusal_of(b"DIRC"), Error::IndexCut { inside } if inside == "its header"));
    assert!(matches!(
        refusal_of(&[b"DIRC".as_slice(), &[0, 0, 0, 2], &[0; 4], &[0; 19]].concat()),
        Error::IndexCut { inside } if inside == "its trailer"
    ));
    let mut lower = index_of(2, 0, &[]);
    lower[0] = b'd';
    assert!(matches!(refusal_of(&lower), Error::NotAnIndex));
    for version in [0, 1, 5, u32::MAX] {
        assert!(matches!(
            refusal_of(&index_of(version, 0, &[])),
            Error::IndexVersion { version: read } if read == version
        ));
    }
    // More entries said than written.
    assert!(matches!(
        refusal_of(&index_of(2, 2, &file_entry(b"motd"))),
        Error::IndexCut { inside } if inside == "an entry"
    ));
    assert!(matches!(
        refusal_of(&index_of(2, 1, &file_entry(b"motd")[..60])),
        Error::IndexCut { inside } if inside == "an entry"
    ));
}

/// The refusal of `bytes`, an index, which a test expects.
fn refusal_of(bytes: &[u8]) -> Error {
    Index::read(bytes).expect_err("refused")
}

/// Why `bytes`, an index, is refused by an entry, which a test expects.
fn entry_refused_for(bytes: &[u8]) -> &'static str {
    match refusal_of(bytes) {
        Error::IndexEntry { why, .. } => why,
        other => panic!("{}", atomos_error::said(&other)),
    }
}

/// An index of version 2 of the one entry `body`.
fn index_of_one(body: &[u8]) -> Vec<u8> {
    index_of(2, 1, body)
}

/// Verifies: REQ-BUILD-811. Technique: decision-table. Oracle: specification.
///
/// The format (`gitformat-index(5)`): each way an entry of version 2 or 3
/// is none Git writes, or records nothing Git records, refused by what it
/// is.
#[test]
fn each_way_an_entry_breaks_the_format_is_refused_by_what_it_breaks() {
    // Each entry below is padded as Git pads it: to a multiple of eight
    // bytes, a NUL at least -- 62 bytes before the path, 64 with a second
    // word of flags.
    assert!(
        entry_refused_for(&index_of_one(&entry_written(
            0o100_664,
            4,
            &[],
            b"motd",
            &[0; 6]
        )))
        .contains("a mode no entry")
    );
    assert!(
        entry_refused_for(&index_of_one(&entry_written(
            0o100_644,
            0x4004,
            &[0, 0],
            b"motd",
            &[0; 4]
        )))
        .contains("second word")
    );
    assert!(
        entry_refused_for(&index_of(
            3,
            1,
            &entry_written(0o040_000, 0x4005, &[0x40, 0], b"site/", &[0; 3])
        ))
        .contains("a sparse index")
    );
    assert!(
        entry_refused_for(&index_of(
            3,
            1,
            &entry_written(0o100_644, 0x4004, &[0x10, 0], b"motd", &[0; 4])
        ))
        .contains("flags Git does not define")
    );
    let intended = Index::read(&index_of(
        3,
        1,
        &entry_written(0o100_644, 0x4004, &[0x20, 0], b"motd", &[0; 4]),
    ))
    .expect("an entry of intent-to-add");
    assert_eq!(intended.recorded(b"motd"), Some(Mode::File));
    assert!(
        entry_refused_for(&index_of_one(&entry_written(
            0o100_644,
            3,
            &[],
            b"motd",
            &[0; 6]
        )))
        .contains("another length")
    );
    assert!(
        entry_refused_for(&index_of_one(&entry_written(
            0o100_644,
            4,
            &[],
            b"motd",
            &[0, 0, 0, 0, 0, 1]
        )))
        .contains("other bytes than NUL")
    );
    for unrecorded in [
        &b"/motd"[..],
        b"site//motd",
        b"site/./motd",
        b"../motd",
        b"site/",
    ] {
        assert!(
            entry_refused_for(&index_of_one(&file_entry(unrecorded)))
                .contains("a path Git never records"),
            "{unrecorded:?}"
        );
    }
    let twice = [file_entry(b"motd"), file_entry(b"motd")].concat();
    assert!(entry_refused_for(&index_of(2, 2, &twice)).contains("Git's order"));
    let backwards = [file_entry(b"motd"), file_entry(b"hook")].concat();
    assert!(entry_refused_for(&index_of(2, 2, &backwards)).contains("Git's order"));
    // Stages of one path in order are read; the same stage twice is not.
    let mut ours = file_entry(b"motd");
    ours[60] |= 0x20;
    let mut theirs = file_entry(b"motd");
    theirs[60] |= 0x30;
    let index =
        Index::read(&index_of(2, 2, &[ours.clone(), theirs.clone()].concat())).expect("read");
    assert_eq!(index.recorded(b"motd"), None);
    // A path Git records as merged, then a stage of a merge of it: Git's
    // own reader refuses it (`check_ce_order`).
    let merged = [file_entry(b"motd"), ours.clone()].concat();
    assert!(entry_refused_for(&index_of(2, 2, &merged)).contains("records as merged"));
    assert!(entry_refused_for(&index_of(2, 2, &[theirs, ours].concat())).contains("Git's order"));
}

/// Verifies: REQ-BUILD-811. Technique: decision-table. Oracle: specification.
///
/// The format (`gitformat-index(5)`): version 4's paths, each written as
/// what it keeps of the path before it and what follows, and the
/// extensions after the entries.
#[test]
fn version_four_s_paths_and_the_extensions_are_read_as_the_format_says() {
    // Version 4: a path takes away no more of the one before than it holds,
    // by a number that fits.
    let v4 = |strip: &[u8], suffix: &[u8]| {
        let mut written = entry_written(0o100_644, 4, &[], &[], &[]);
        written.extend_from_slice(strip);
        written.extend_from_slice(suffix);
        written.push(0);
        written
    };
    assert!(
        entry_refused_for(&index_of(4, 1, &v4(&[1], b"motd")))
            .contains("more of the path before it")
    );
    assert!(
        entry_refused_for(&index_of(4, 1, &v4(&[0xff; 10], b"motd")))
            .contains("past what a number holds")
    );
    let mut continued = entry_written(0o100_644, 4, &[], &[], &[]);
    continued.push(0x80);
    assert!(matches!(
        refusal_of(&index_of(4, 1, &continued)),
        Error::IndexCut { inside } if inside == "an entry"
    ));
    let mut two = v4(&[0], b"motd");
    two.extend_from_slice(&v4(&[2], b"xy"));
    let index = Index::read(&index_of(4, 2, &two)).expect("`motd`, then `moxy`");
    assert_eq!(index.recorded(b"moxy"), Some(Mode::File));
    // A path that takes away more than seven bits say of the one before it:
    // the number written in two bytes.
    let long = [vec![b'a'; 200].as_slice(), b"/motd"].concat();
    let index = Index::read(&git_index::written(
        &[(&long, git_index::FILE), (b"b", git_index::EXECUTABLE)],
        4,
    ))
    .expect("the writer's");
    assert_eq!(index.recorded(&long), Some(Mode::File));
    assert_eq!(index.recorded(b"b"), Some(Mode::Executable));

    // Extensions: an optional one passed over by its length; one Git
    // requires refused; one cut short refused.
    let extension = |signature: &[u8; 4], data: &[u8]| {
        let mut written = file_entry(b"motd");
        written.extend_from_slice(signature);
        written.extend_from_slice(&u32::try_from(data.len()).expect("short").to_be_bytes());
        written.extend_from_slice(data);
        written
    };
    let optional =
        Index::read(&index_of_one(&extension(b"ABCD", b"anything"))).expect("passed over");
    assert_eq!(optional.recorded(b"motd"), Some(Mode::File));
    assert!(matches!(
        refusal_of(&index_of_one(&extension(b"abcd", b""))),
        Error::IndexExtension { signature, stands: "" } if signature == "abcd"
    ));
    assert!(matches!(
        refusal_of(&index_of_one(&extension(b"sdir", b""))),
        Error::IndexExtension { stands, .. } if stands.contains("a sparse index")
    ));
    let cut = extension(b"TREE", b"four");
    assert!(matches!(
        refusal_of(&index_of_one(&cut[..cut.len() - 1])),
        Error::IndexCut { inside } if inside == "an extension"
    ));
    assert!(matches!(
        refusal_of(&index_of_one(&cut[..cut.len() - 6])),
        Error::IndexCut { inside } if inside == "an extension's header"
    ));
}

/// Verifies: REQ-BUILD-811. Technique: boundary. Oracle: specification.
///
/// Version 4's paths, each of 64 KiB and written in a few bytes as the one
/// before it and four more: as many as hold [`index::PATHS`] bytes
/// together read, one more refused by the entry that takes them past it.
#[test]
fn version_four_s_paths_are_read_to_the_bytes_they_may_hold_together() {
    const LONG: usize = 64 << 10;
    let most = index::PATHS / LONG;
    let written = |count: usize| {
        let mut entries = Vec::new();
        for number in 0..count {
            let mut entry = entry_written(0o100_644, 0x0fff, &[], &[], &[]);
            if number == 0 {
                entry.push(0);
                entry.extend_from_slice(&vec![b'a'; LONG - 5]);
                entry.push(b'/');
            } else {
                entry.push(4);
            }
            entry.extend_from_slice(format!("{number:04}").as_bytes());
            entry.push(0);
            entries.extend_from_slice(&entry);
        }
        index_of(4, u32::try_from(count).expect("a count"), &entries)
    };
    let held = Index::read(&written(most)).expect("as many as may be held");
    assert_eq!(held.entries().len(), most);
    assert!(held.entries().iter().all(|entry| entry.path.len() == LONG));
    assert!(matches!(
        refusal_of(&written(most + 1)),
        Error::IndexEntry { number, why }
            if usize::try_from(number).expect("a number") == most && why.contains("64 MiB")
    ));
}

/// A path of a checkout: one to three parts of a small alphabet, so that
/// paths share directories and prefixes.
fn checkout_path() -> impl Strategy<Value = Vec<u8>> {
    collection::vec(
        select(["a", "a-b", "ab", "b", "site", "site.d"].as_slice()),
        1..=3,
    )
    .prop_map(|parts| parts.join("/").into_bytes())
}

/// A mode an index records of a path that is no directory.
fn recorded_mode() -> impl Strategy<Value = (u32, Mode)> {
    prop_oneof![
        Just((git_index::FILE, Mode::File)),
        Just((git_index::EXECUTABLE, Mode::Executable)),
        Just((git_index::LINK, Mode::Link)),
        Just((0o160_000, Mode::Submodule)),
    ]
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: REQ-BUILD-811. Technique: property. Oracle: relation.
    ///
    /// The set of paths and modes the test kit's writer was given, as a
    /// model: what it writes, in version 2 or 4, is read back to it, and
    /// each path, and each directory above one, looked up as the set says.
    #[test]
    fn what_the_writer_writes_is_read_back_to_the_paths_and_modes_it_was_given(
        drawn in collection::btree_map(checkout_path(), recorded_mode(), 0..24),
        probes in collection::vec(checkout_path(), 0..8),
        version in prop_oneof![Just(2_u32), Just(4)],
    ) {
        let entries: Vec<(&[u8], u32)> = drawn
            .iter()
            .map(|(path, (bits, _))| (path.as_slice(), *bits))
            .collect();
        let index = Index::read(&git_index::written(&entries, version)).expect("the writer's");
        let model: BTreeMap<Vec<u8>, Mode> =
            drawn.iter().map(|(path, (_, mode))| (path.clone(), *mode)).collect();
        prop_assert_eq!(
            index
                .entries()
                .iter()
                .map(|entry| (entry.path.clone(), entry.mode))
                .collect::<BTreeMap<_, _>>(),
            model.clone()
        );
        for probe in drawn.keys().chain(&probes) {
            prop_assert_eq!(index.recorded(probe), model.get(probe).copied());
            let below = [probe.as_slice(), b"/"].concat();
            prop_assert_eq!(
                index.holds_below(probe),
                model.keys().any(|path| path.starts_with(&below))
            );
        }
        prop_assert_eq!(index.holds_below(b""), !model.is_empty());
    }
}
