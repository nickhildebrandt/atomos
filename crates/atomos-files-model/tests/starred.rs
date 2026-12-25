// SPDX-License-Identifier: GPL-3.0-or-later

//! The starred files: the list read and written back the same, its bounds,
//! its file kept whole across a save, stars that follow a move, and which
//! files may be starred.

use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use atomos_files_model::location::{self, PATH_MAX};
use atomos_files_model::starred::{
    Error, LONGEST_LINE, LONGEST_TEXT, MOST_STARRED, Starred, starrable,
};
use proptest::prelude::*;
use tempfile::TempDir;

/// A directory for one test, under Cargo's temporary directory.
fn starred_directory() -> TempDir {
    tempfile::Builder::new()
        .prefix("starred-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// The list `text` holds, which must read.
fn starred_of(text: &str) -> Starred {
    Starred::read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// The starred paths of `list`.
fn paths_of(list: &Starred) -> Vec<&Path> {
    list.iter().collect()
}

#[test]
fn a_list_is_read_a_uri_a_line_and_written_in_order() {
    let list = starred_of(
        "file:///home/ann/b%20c\n\nfile:///home/ann/a\nfile://localhost/home/ann/a/./\n",
    );
    assert_eq!(
        paths_of(&list),
        [Path::new("/home/ann/a"), Path::new("/home/ann/b c")]
    );
    assert_eq!(
        list.text().as_deref(),
        Ok("file:///home/ann/a\nfile:///home/ann/b%20c\n")
    );
    assert_eq!((list.len(), list.is_empty()), (2, false));
    assert_eq!(starred_of("file:///x"), starred_of("file:///x\n"));
    assert!(starred_of("").is_empty());
}

#[test]
fn a_line_that_names_no_file_is_refused_with_its_number() {
    let Err(error) = Starred::read("file:///a\nhttp://example.org/x\n") else {
        panic!("a web address is no starred file");
    };
    assert!(matches!(error, Error::Line { line: 2, .. }));
    assert!(std::error::Error::source(&error).is_some());
    assert!(atomos_error::said(&error).contains("line 2"));
    let long = format!("file:///{}", "a".repeat(LONGEST_LINE));
    assert!(matches!(
        Starred::read(&format!("file:///a\n{long}")),
        Err(Error::LongLine { line: 2 })
    ));
}

#[test]
fn a_list_past_its_bounds_is_refused() {
    let many = (0..=MOST_STARRED).fold(String::new(), |mut text, index| {
        let _ = writeln!(text, "file:///{index}");
        text
    });
    assert!(matches!(Starred::read(&many), Err(Error::TooLong)));
    let mut full = Starred::default();
    for index in 0..MOST_STARRED {
        assert!(full.star(&PathBuf::from(format!("/{index}"))));
    }
    assert!(
        !full.star(Path::new("/one-more")),
        "a full list stars no more"
    );
    let huge = "\n".repeat(LONGEST_TEXT + 1);
    assert!(matches!(Starred::read(&huge), Err(Error::TooLong)));
}

/// Whether `read` refused its text at `line` for the zero byte that line
/// holds: as itself, `Zero`, whatever it stands beside; escaped as `%00`,
/// the file URI's own `Zero` -- an escape that stands for a zero byte is
/// refused as the byte it stands for -- or its `Escape`, where the `%00`
/// cuts another escape in two.
fn refused_at(read: &Result<Starred, Error>, line: usize, escaped: bool) -> bool {
    match read {
        Err(Error::Line {
            line: found,
            source: location::Error::Zero,
        }) => *found == line && !escaped,
        Err(Error::Line {
            line: found,
            source:
                location::Error::File(
                    atomos_uri::file::Error::Zero { .. } | atomos_uri::file::Error::Escape { .. },
                ),
        }) => *found == line && escaped,
        _ => false,
    }
}

/// The property's regression seeds: the crashes the fuzz target
/// `read_starred` found, made small, one for each way the reader reached the
/// byte -- `file:/` or `file://`, with no host or `localhost`, on the first
/// line or a later one, past `.` and `..`, beside escapes, in a query --
/// where a list read once held a path whose text then read back as no list.
const FOUND_BY_THE_FUZZER: [(&str, usize); 11] = [
    ("file:/-/a\u{7f}\0\n", 1),
    ("file:///\u{0}2Fb\n", 1),
    ("file:///a\nfile:/st/\0b%20c\n", 2),
    ("file:///a\nfile://localhost/s\0v/b%20c\n", 2),
    ("file:/./a\t\0@", 1),
    ("file:///home/ann/\0%20c", 1),
    ("file:///a/..//b/./\0c", 1),
    ("file:///a\nfile:/2\u{15}\u{10}\0/e\n", 2),
    ("file:/me/\nfile:///\u{15}\0\n", 2),
    ("file:///a?\0", 1),
    ("file:///a%00", 1),
];

/// Verifies: R18.2. Technique: property, partition. Oracle: specification
/// (the line's number, and the byte refused as itself or as the escape that
/// stands for it).
///
/// A zero byte, as itself or escaped as `%00`, put anywhere in the path of
/// any line of a list, is refused with that line's number: no path holds
/// one, and the list read from the person's file is input the app bounds.
/// The list is any the writer writes; the byte goes at any character
/// boundary after the line's `file:///`. The inputs the fuzzer found
/// ([`FOUND_BY_THE_FUZZER`]) run first, as the property's regression seeds
/// (CONTRIBUTING §7a rule 8).
#[test]
fn a_line_with_a_zero_byte_is_refused_with_its_number() {
    for (text, line) in FOUND_BY_THE_FUZZER {
        let read = Starred::read(text);
        assert!(
            refused_at(&read, line, !text.contains('\0')),
            "{text:?}: {read:?}"
        );
    }
    let lines = (
        a_starred_list(),
        any::<proptest::sample::Index>(),
        any::<proptest::sample::Index>(),
        any::<bool>(),
    );
    let mut runner = proptest::test_runner::TestRunner::new(ProptestConfig::default());
    let held = runner.run(&lines, |(paths, which, at, escaped)| {
        let mut list = Starred::default();
        for path in &paths {
            list.star(path);
        }
        let text = list.text().expect("absolute paths");
        let mut lines: Vec<String> = text.lines().map(str::to_owned).collect();
        if lines.is_empty() {
            return Err(proptest::test_runner::TestCaseError::reject(
                "an empty list has no line to put the byte in",
            ));
        }
        let index = which.index(lines.len());
        let chosen = &mut lines[index];
        let boundaries: Vec<usize> = (b"file:///".len()..=chosen.len())
            .filter(|boundary| chosen.is_char_boundary(*boundary))
            .collect();
        let boundary = boundaries[at.index(boundaries.len())];
        chosen.insert_str(boundary, if escaped { "%00" } else { "\0" });
        let zeroed = lines.join("\n");
        let read = Starred::read(&zeroed);
        prop_assert!(
            refused_at(&read, index + 1, escaped),
            "{:?}: {:?}",
            zeroed,
            read
        );
        Ok(())
    });
    assert!(held.is_ok(), "{held:?}");
}

/// The list never holds what it cannot read back: a path with a zero byte
/// or as long as a path cannot be is not starred, nor kept where a move
/// would take it; the text of what is kept reads back the same.
#[test]
fn the_list_never_holds_what_its_reader_refuses() {
    let mut list = Starred::default();
    assert!(!list.star(Path::new("/home/ann/a\0b")));
    let longest = format!("/{}", "a".repeat(PATH_MAX - 2));
    assert!(!list.star(Path::new(&format!("{longest}a"))));
    assert!(list.star(Path::new(&longest)));
    assert!(list.star(Path::new("/home/ann/Music/song.ogg")));
    list.moved(
        Path::new("/home/ann/Music"),
        Path::new(&format!("/{}", "b".repeat(PATH_MAX - 8))),
    );
    list.moved(Path::new("/home/ann/x"), Path::new("/home/ann/\0"));
    assert_eq!(paths_of(&list), [Path::new(&longest)]);
    assert_eq!(starred_of(&list.text().expect("absolute paths")), list);
}

#[test]
fn stars_are_given_and_taken_by_lexical_paths() {
    let mut list = Starred::default();
    assert!(list.star(Path::new("/home/ann/./x/")));
    assert!(!list.star(Path::new("/home/ann/x")), "starred once");
    assert!(list.contains(Path::new("/home/ann/y/../x")));
    assert!(
        !list.star(Path::new("relative")),
        "a relative path is no file"
    );
    assert!(list.unstar(Path::new("/home/ann/x/")));
    assert!(!list.unstar(Path::new("/home/ann/x")));
    assert!(!list.contains(Path::new("/home/ann/x")));
}

#[test]
fn a_moved_file_and_everything_below_a_moved_folder_keep_their_stars() {
    let mut list = starred_of(
        "file:///home/ann/Music\nfile:///home/ann/Music/song.ogg\nfile:///home/ann/Musical\nfile:///home/ann/notes\n",
    );
    list.moved(Path::new("/home/ann/Music"), Path::new("/home/ann/Audio/"));
    list.moved(
        Path::new("/home/ann/notes"),
        Path::new("/home/ann/notes.txt"),
    );
    list.moved(Path::new("/home/ann/missing"), Path::new("/home/ann/other"));
    assert_eq!(
        paths_of(&list),
        [
            Path::new("/home/ann/Audio"),
            Path::new("/home/ann/Audio/song.ogg"),
            Path::new("/home/ann/Musical"),
            Path::new("/home/ann/notes.txt"),
        ]
    );
}

#[test]
fn only_a_file_below_the_home_folder_may_be_starred() {
    let home = Path::new("/home/ann/");
    assert!(starrable(Path::new("/home/ann/a"), home));
    assert!(starrable(Path::new("/home/ann/a/b/../c"), home));
    assert!(!starrable(Path::new("/home/ann"), home));
    assert!(!starrable(Path::new("/home/anna/a"), home));
    assert!(!starrable(Path::new("/etc/passwd"), home));
}

#[test]
fn a_saved_list_loads_back_and_a_missing_one_is_empty() {
    let directory = starred_directory();
    let file = directory.path().join("starred");
    let loaded =
        Starred::load(&file).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(loaded.is_empty());
    let list = starred_of("file:///home/ann/a\nfile:///home/ann/%C3%A9\n");
    list.save(&file)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    starred_of("file:///other\n")
        .save(&file)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    list.save(&file)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let back =
        Starred::load(&file).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(back, list);
    let left: Vec<_> = fs::read_dir(directory.path())
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
        .collect();
    assert_eq!(left.len(), 1, "no file is left beside the list");
}

#[test]
fn a_list_that_cannot_be_loaded_says_why() {
    let directory = starred_directory();
    let root = directory.path();
    assert!(
        matches!(Starred::load(root), Err(Error::Io { .. })),
        "a folder"
    );
    fs::write(root.join("file"), b"")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(matches!(
        Starred::load(&root.join("file/below")),
        Err(Error::Io { .. })
    ));
    fs::write(root.join("binary"), b"file:///\xff\n")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(matches!(
        Starred::load(&root.join("binary")),
        Err(Error::NotText)
    ));
    fs::write(root.join("wrong"), b"nothing\n")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(matches!(
        Starred::load(&root.join("wrong")),
        Err(Error::Line { line: 1, .. })
    ));
    let huge = fs::File::create(root.join("huge"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    huge.set_len(u64::try_from(LONGEST_TEXT).unwrap_or(u64::MAX) + 1)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(matches!(
        Starred::load(&root.join("huge")),
        Err(Error::TooLong)
    ));
}

#[test]
fn a_list_that_cannot_be_saved_says_why() {
    let directory = starred_directory();
    let list = starred_of("file:///a\n");
    // A folder not there yet is made, the person's alone.
    let into_missing = directory.path().join("missing/starred");
    list.save(&into_missing)
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        Starred::load(&into_missing).ok().map(|kept| kept.len()),
        Some(1)
    );
    let made = fs::metadata(directory.path().join("missing"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        std::os::unix::fs::PermissionsExt::mode(&made.permissions()) & 0o777,
        0o700
    );
    // One that cannot be made, below a file, is said.
    fs::write(directory.path().join("plain"), b"")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let below_a_file = list.save(&directory.path().join("plain/starred"));
    assert!(matches!(below_a_file, Err(Error::Io { .. })));
    fs::create_dir(directory.path().join("taken"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let over_a_folder = list.save(&directory.path().join("taken"));
    let Err(error @ Error::Io { .. }) = over_a_folder else {
        panic!("a list is not saved over a folder");
    };
    assert!(atomos_error::said(&error).contains("could not be read or written"));
    for nowhere in ["/", "relative", ""] {
        assert!(
            matches!(list.save(Path::new(nowhere)), Err(Error::NoFolder { .. })),
            "{nowhere:?}"
        );
    }
}

#[test]
fn changes_at_once_are_each_kept_and_an_unchanged_list_is_not_written() {
    let directory = starred_directory();
    let kept = directory.path().join("starred");
    // Many changes at once, as a star while a move carries others: each
    // reads, changes and writes the list, and none is lost.
    std::thread::scope(|scope| {
        for index in 0..32 {
            let kept = &kept;
            scope.spawn(move || {
                Starred::change(kept, |list| {
                    list.star(&PathBuf::from(format!("/home/ann/{index:02}")));
                })
                .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
            });
        }
    });
    let all = Starred::load(&kept).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(all.len(), 32);
    // A change that changes nothing writes nothing: a list in a folder
    // that cannot be written, read as empty, is left without a word.
    let closed = directory.path().join("closed");
    fs::create_dir(&closed).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    fs::set_permissions(&closed, std::os::unix::fs::PermissionsExt::from_mode(0o500))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let unwritable = closed.join("starred");
    assert!(
        Starred::change(&unwritable, |list| {
            list.unstar(Path::new("/home/ann/absent"));
        })
        .is_ok()
    );
    // One that does change it says the write that failed.
    assert!(matches!(
        Starred::change(&unwritable, |list| {
            list.star(Path::new("/home/ann/new"));
        }),
        Err(Error::Io { .. })
    ));
    // One whose list cannot be read says so, and changes nothing.
    fs::write(&kept, b"not a uri\n")
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(matches!(
        Starred::change(&kept, |list| {
            list.star(Path::new("/home/ann/new"));
        }),
        Err(Error::Line { .. })
    ));
}

/// A list of a few lexical, absolute paths.
fn a_starred_list() -> impl Strategy<Value = Vec<PathBuf>> {
    proptest::collection::vec(
        proptest::collection::vec("[^/]{1,6}", 1..4).prop_filter_map("lexical", |components| {
            components
                .iter()
                .all(|component| component != "." && component != "..")
                .then(|| {
                    let mut path = PathBuf::from("/");
                    path.extend(components);
                    path
                })
        }),
        0..6,
    )
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn a_list_reads_back_from_its_text(paths in a_starred_list()) {
        let mut list = Starred::default();
        for path in &paths {
            list.star(path);
        }
        prop_assert_eq!(starred_of(&list.text().expect("absolute paths")), list.clone());
        // Starred, but for a path no `file:` URI names: one with a zero
        // byte.
        for path in &paths {
            prop_assert_eq!(list.contains(path), location::nameable(path));
        }
    }

    #[test]
    fn any_text_reads_or_is_refused(text in "(?s)(file:/{0,3}.{0,24}\n?){0,3}") {
        if let Ok(list) = Starred::read(&text) {
            prop_assert!(list.iter().all(Path::is_absolute));
            prop_assert_eq!(starred_of(&list.text().expect("absolute paths")), list);
        }
    }
}
