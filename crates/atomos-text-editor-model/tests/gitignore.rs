// SPDX-License-Identifier: GPL-3.0-or-later

//! Which entries of a folder its `.gitignore` files ignore: gitignore(5) of
//! Git 2.47 held to a table of hard cases, to Git's own `git check-ignore`
//! as a differential oracle -- of the table and of generated files -- and
//! to metamorphic relations of its rules; and the bounds this reader adds.

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt as _;
use std::path::Path;
use std::time::{Duration, Instant};

use atomos_testkit::run::Run;
use atomos_text_editor_model::gitignore::{
    Error, FILE_NAME, Ignores, MAXIMUM_FILE_LENGTH, MAXIMUM_PATTERN_LENGTH, MAXIMUM_PATTERNS,
    Rules, read,
};
use proptest::prelude::*;

/// A file read from its bytes, failing the test where it is none.
fn rules(text: impl AsRef<[u8]>) -> Rules {
    read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// The rules in force in the directory of the entry at `path` from a
/// folder whose `.gitignore` files are given -- each by its directory's
/// path from the folder, `""` the folder's own, and its bytes -- made for
/// each directory on the way from its parent's, as the folder pane makes
/// them; the entry's name, and whether it is a directory: it ends in `/`;
/// and whether a directory on the way is excluded, ignored by the rules of
/// its parent (gitignore(5)). Paths and names are bytes, as on the disk.
fn located<'path>(
    files: &[(&str, impl AsRef<[u8]>)],
    path: &'path (impl AsRef<[u8]> + ?Sized),
) -> (Ignores, &'path [u8], bool, bool) {
    let own = |directory: &[u8]| {
        files
            .iter()
            .find(|(at, _)| at.as_bytes() == directory)
            .map(|(_, text)| rules(text))
    };
    let path = path.as_ref();
    let is_directory = path.ends_with(b"/");
    let path = path.strip_suffix(b"/").unwrap_or(path);
    let (directories, name) = path
        .iter()
        .rposition(|byte| *byte == b'/')
        .map_or((&b""[..], path), |slash| {
            (&path[..slash], &path[slash + 1..])
        });
    let mut ignores = Ignores::root(own(b""));
    let mut at = Vec::new();
    let mut excluded = false;
    for directory in directories
        .split(|byte| *byte == b'/')
        .filter(|part| !part.is_empty())
    {
        if !at.is_empty() {
            at.push(b'/');
        }
        at.extend_from_slice(directory);
        excluded = excluded || ignores.is_ignored(directory, true);
        ignores = ignores.descend(directory, own(&at));
    }
    (ignores, name, is_directory, excluded)
}

/// Whether a folder's `.gitignore` files ignore the entry at `path`, as
/// `located` finds it.
fn decided(files: &[(&str, impl AsRef<[u8]>)], path: &(impl AsRef<[u8]> + ?Sized)) -> bool {
    let (ignores, name, is_directory, _) = located(files, path);
    ignores.is_ignored(name, is_directory)
}

/// `git <arguments>` in `at`, handed `input`, kept from every configuration
/// and repository but the tree's own: what it wrote on its standard
/// output, where it ended with 0 or 1 -- `check-ignore`'s "ignored" and
/// "not ignored".
fn git(at: &Path, arguments: &[&str], input: &[u8]) -> Vec<u8> {
    let output = Run::new("git")
        .args(arguments)
        .current_dir(at)
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("HOME", at)
        .env("XDG_CONFIG_HOME", at)
        .env_remove("GIT_DIR")
        .env_remove("GIT_WORK_TREE")
        .env_remove("GIT_INDEX_FILE")
        .env_remove("GIT_COMMON_DIR")
        .stdin(input)
        .output()
        .unwrap_or_else(|error| panic!("git answers: {}", atomos_error::said(&error)));
    assert!(
        matches!(output.status.code(), Some(0 | 1)),
        "git {arguments:?} ends well: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    output.stdout
}

/// Git's answer for each entry, a directory where it ends in `/`: whether
/// `git check-ignore -v -n` names a pattern that ignores it -- one without
/// a `!` -- in a tree made on disk below a directory of the test's own,
/// each entry a file or a directory and each `.gitignore` in its own.
/// Entries and files are bytes, as on the disk.
fn git_decided(files: &[(&str, impl AsRef<[u8]>)], entries: &[impl AsRef<[u8]>]) -> Vec<bool> {
    let root = tempfile::Builder::new()
        .prefix("gitignore-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap_or_else(|error| panic!("a directory: {}", atomos_error::said(&error)));
    let at = root.path();
    let made = |result: std::io::Result<()>| {
        result.unwrap_or_else(|error| panic!("the tree is made: {}", atomos_error::said(&error)));
    };
    for entry in entries {
        let entry = entry.as_ref();
        let path = at.join(OsStr::from_bytes(entry));
        if entry.ends_with(b"/") {
            made(std::fs::create_dir_all(&path));
        } else {
            made(std::fs::create_dir_all(path.parent().unwrap_or(at)));
            made(std::fs::write(&path, ""));
        }
    }
    for (directory, text) in files {
        let directory = at.join(directory);
        made(std::fs::create_dir_all(&directory));
        made(std::fs::write(directory.join(FILE_NAME), text.as_ref()));
    }
    atomos_testkit::repository::made(at, &["--template="]);
    // Each path after `./`: a path that begins with `:` is otherwise read
    // as a pathspec's magic, and `:s` asked as `s`.
    let paths: Vec<Vec<u8>> = entries
        .iter()
        .map(|entry| {
            let entry = entry.as_ref();
            [b"./", entry.strip_suffix(b"/").unwrap_or(entry)].concat()
        })
        .collect();
    let mut input = paths.join(&0);
    input.push(0);
    let output = git(
        at,
        &[
            "check-ignore",
            "--no-index",
            "--stdin",
            "-z",
            "--verbose",
            "--non-matching",
        ],
        &input,
    );
    let fields: Vec<&[u8]> = output.split(|byte| *byte == 0).collect();
    let records: Vec<&[&[u8]]> = fields[..fields.len() - 1].chunks(4).collect();
    assert_eq!(records.len(), paths.len(), "an answer for every path");
    records
        .iter()
        .zip(&paths)
        .map(|(record, path)| {
            assert_eq!(record[3], path.as_slice(), "the answers in order");
            !record[2].is_empty() && !record[2].starts_with(b"!")
        })
        .collect()
}

/// A case of the table: what it shows, a folder's files, and its entries,
/// a directory where it ends in `/`, each with whether it is ignored.
struct Verdict {
    /// The rule of gitignore(5), wildmatch.c or dir.c it shows.
    shows: &'static str,
    /// The `.gitignore` files, by their directories.
    files: &'static [(&'static str, &'static str)],
    /// The entries, and whether each is ignored.
    entries: &'static [(&'static str, bool)],
}

/// The hard cases, each written as Git 2.47 decides it: the oracle test
/// holds every row to `git check-ignore`.
const CASES: &[Verdict] = &[
    Verdict {
        shows: "a line starting with # is a comment, \\# begins a pattern with #",
        files: &[("", "# x\n\n#a\n\\#b\n")],
        entries: &[("# x", false), ("#a", false), ("#b", true)],
    },
    Verdict {
        shows: "! negates, \\! begins a pattern with !, the last matching pattern decides",
        files: &[("", "\\!a\n!b\nb\nc\n!c\n")],
        entries: &[("!a", true), ("a", false), ("b", true), ("c", false)],
    },
    Verdict {
        shows: "trailing spaces are ignored unless quoted with a backslash; a tab is no space",
        files: &[("", "a  \nb\\ \nc\\  \nd\t\n")],
        entries: &[
            ("a", true),
            ("b ", true),
            ("b", false),
            ("c ", true),
            ("d\t", true),
            ("d", false),
        ],
    },
    Verdict {
        shows: "a slash at the end matches directories alone, at any depth",
        files: &[("", "build/\n")],
        entries: &[("build/", true), ("x/build/", true), ("y/build", false)],
    },
    Verdict {
        shows: "a slash at the beginning or middle anchors the pattern to its file's directory",
        files: &[("", "/top\nmid/dle\nany\n")],
        entries: &[
            ("top", true),
            ("x/top", false),
            ("mid/dle", true),
            ("x/mid/dle", false),
            ("any", true),
            ("x/any", true),
            ("x/y/any", true),
        ],
    },
    Verdict {
        shows: "a leading **/ matches in all directories, a trailing /** everything inside, a middle /**/ none or more directories",
        files: &[("", "**/foo\nabc/**\na/**/b\n")],
        entries: &[
            ("foo", true),
            ("x/y/foo", true),
            ("abc/", false),
            ("abc/x", true),
            ("a/b", true),
            ("a/x/y/b", true),
            ("a/xb", false),
        ],
    },
    Verdict {
        shows: "other consecutive asterisks are one asterisk, which matches no slash",
        files: &[("", "x**y\nq/z**y\na/*/c\n")],
        entries: &[
            ("xzzy", true),
            ("q/zay", true),
            ("q/za/y", false),
            ("a/b/c", true),
            ("a/b/x/c", false),
        ],
    },
    Verdict {
        shows: "dir.c compares the pattern's leading bytes before wildmatch.c is asked: ab**/c is **",
        files: &[("", "ab**/c\nx***/y\n/***/top\n")],
        entries: &[
            ("abc", true),
            ("abx/y/c", true),
            ("xx/k/y", true),
            ("top", true),
        ],
    },
    Verdict {
        shows: "**\\/ is any bytes and a slash, never no directory",
        files: &[("", "**\\/x\n")],
        entries: &[("x", false), ("d/x", true), ("d/e/x", true)],
    },
    Verdict {
        shows: "bracket expressions: classes, negation by ! and ^, ] first, - last, ranges",
        files: &[(
            "",
            "[[:digit:]]x\n[!a-c]y\n[^d]z\n[]]w\n[a-]v\n[z-a]u\n[\\]]t\n[[:]s\n",
        )],
        entries: &[
            ("1x", true),
            ("ax", false),
            ("dy", true),
            ("by", false),
            ("ez", true),
            ("dz", false),
            ("]w", true),
            ("-v", true),
            ("av", true),
            ("bv", false),
            ("zu", true),
            ("mu", false),
            ("]t", true),
            ("[s", true),
            (":s", true),
        ],
    },
    Verdict {
        shows: "every class of a bracket is ASCII's, as Git's character table has it, and an escaped byte may end a range",
        files: &[(
            "",
            "[[:alnum:]]A\n[[:alpha:]]Y\n[[:blank:]]B\n[[:cntrl:]]C\n[[:graph:]]G\n[[:lower:]]L\n[[:print:]]P\n[[:punct:]]Q\n[[:upper:]]U\n[[:xdigit:]]X\n[a-\\c]R\n",
        )],
        entries: &[
            ("zA", true),
            ("_A", false),
            ("bY", true),
            ("\u{e9}Y", false),
            ("\tB", true),
            ("xB", false),
            ("\u{1}C", true),
            ("aC", false),
            ("~G", true),
            (" G", false),
            ("aL", true),
            ("AL", false),
            (" P", true),
            ("\u{7f}P", false),
            ("!Q", true),
            ("aQ", false),
            ("AU", true),
            ("aU", false),
            ("fX", true),
            ("gX", false),
            ("bR", true),
            ("dR", false),
        ],
    },
    Verdict {
        shows: "[:space:] is Git's character table's: no vertical tab, no form feed",
        files: &[("", "[[:space:]]s\n")],
        entries: &[
            (" s", true),
            ("\ts", true),
            ("\u{b}s", false),
            ("\u{c}s", false),
        ],
    },
    Verdict {
        shows: "a bracket without its ], or of a class of no name, matches nothing",
        files: &[("", "a[b\n[[:nope:]]n\n[[::]]m\n")],
        entries: &[("a[b", false), ("ab", false), ("nn", false), ("mm", false)],
    },
    Verdict {
        shows: "a backslash at the end escapes nothing, and the pattern matches nothing",
        files: &[("", "foo\\\nbar\\ \\\n")],
        entries: &[("foo", false), ("foo\\", false), ("bar ", false)],
    },
    Verdict {
        shows: "wildcards match bytes, not characters",
        files: &[("", "x?\ny??\n[\u{e9}]\n")],
        entries: &[
            ("x\u{e9}", false),
            ("y\u{e9}", true),
            ("\u{e9}", false),
            ("xa", true),
        ],
    },
    Verdict {
        shows: "a byte order mark is passed over, and one carriage return before a line feed",
        files: &[("", "\u{feff}a\r\nb\r\r\nc\r")],
        entries: &[
            ("a", true),
            ("b", false),
            ("b\r", true),
            ("c", true),
            ("\u{feff}a", false),
        ],
    },
    Verdict {
        shows: "a nought byte ends a line's pattern",
        files: &[("", "n\0ul\n")],
        entries: &[("n", true), ("null", false)],
    },
    Verdict {
        shows: "the nearer file's matching pattern overrides the farther's",
        files: &[("", "*.log\n!x\n"), ("keep", "!*.log\n"), ("sub", "x\n")],
        entries: &[
            ("a.log", true),
            ("keep/a.log", false),
            ("x", false),
            ("sub/x", true),
            ("keep/x", false),
        ],
    },
    Verdict {
        shows: "it is not possible to re-include a file if a parent directory of that file is excluded",
        files: &[("", "out/\n!out/keep\n"), ("out", "!keep\n")],
        entries: &[("out/", true), ("out/keep", true), ("out/in/deep", true)],
    },
    Verdict {
        shows: "a file in a directory that is not excluded may be re-included",
        files: &[("", "out/*\n!out/keep\n")],
        entries: &[("out/", false), ("out/keep", false), ("out/other", true)],
    },
    Verdict {
        shows: "a pattern of a slash alone, or of a ! alone, or of two slashes, matches nothing",
        files: &[("", "/\n!\nfoo//\n")],
        entries: &[("a", false), ("foo/", false), ("foo/x", false)],
    },
    Verdict {
        shows: "a pattern of a subdirectory's file is matched from that directory",
        files: &[("sub", "/a\nb/c\n")],
        entries: &[
            ("sub/a", true),
            ("a", false),
            ("sub/b/c", true),
            ("sub/x/b/c", false),
        ],
    },
    Verdict {
        shows: "* and !*/ ignore every file and no directory",
        files: &[("", "*\n!*/\n")],
        entries: &[("f", true), ("d/", false), ("d/f", true), ("d/e/", false)],
    },
];

/// Every hard case, each entry decided by the reader against what the
/// table says.
fn failures_of_the_table() -> Vec<String> {
    let mut failures = Vec::new();
    for case in CASES {
        for (entry, expected) in case.entries {
            let found = decided(case.files, entry);
            if found != *expected {
                failures.push(format!(
                    "{}: {entry:?} is {found}, not {expected}",
                    case.shows
                ));
            }
        }
    }
    failures
}

/// gitignore(5)'s rules and the behaviour of wildmatch.c and dir.c where
/// the page is silent, each a case of the table. The technique is
/// example-based, at each rule's edges; the oracle is the table, which
/// `git_decides_every_hard_case_as_the_reader_does` holds to Git.
#[test]
fn every_hard_case_is_decided_as_the_table_says() {
    let failures = failures_of_the_table();
    assert!(
        failures.is_empty(),
        "{} entries differ:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// Every hard case decided by Git 2.47 itself. The technique is a
/// differential test; the oracle `git check-ignore --no-index` in a tree
/// on disk, kept from every configuration but the tree's.
#[test]
#[ignore = "an oracle: needs git, and the mechanism stage runs it"]
fn git_decides_every_hard_case_as_the_reader_does() {
    let mut failures = Vec::new();
    for case in CASES {
        let entries: Vec<&str> = case.entries.iter().map(|(entry, _)| *entry).collect();
        let git = git_decided(case.files, &entries);
        for ((entry, expected), git) in case.entries.iter().zip(git) {
            let found = decided(case.files, entry);
            if found != git || *expected != git {
                failures.push(format!(
                    "{}: {entry:?} is {found} here, {git} for Git, {expected} in the table",
                    case.shows
                ));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "{} entries differ:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// The tree generated files are asked of: directories end in `/`; names
/// of the characters patterns treat specially, beyond ASCII, with blanks
/// at either end, and never `.git`.
const TREE: &[&str] = &[
    "a/",
    "a/b/",
    "a/b/c/",
    "b/",
    "b/a/",
    "[x]/",
    "a b/",
    "x",
    "a/x",
    "a/b/x",
    "a/b/c/x",
    "b/x",
    "b/a/x",
    "a.c",
    "a/b.c",
    "a/b/c/a.c",
    "[x]/a",
    "a b/c",
    "*",
    "\\a",
    "!a",
    "#a",
    " a",
    "a ",
    "\u{e9}",
    "a/\u{e9}x",
    "ab",
    "b/ab",
    "-",
    "]",
    "c",
];

/// The directories a generated file may stand in.
const FILE_DIRECTORIES: &[&str] = &["", "a", "a/b", "b"];

/// A line of a generated file: a prefix, a start, names of a few pieces
/// of patterns divided by `/`, and a suffix -- shaped as the tree's paths
/// are, so that many lines match some entry.
fn line() -> impl Strategy<Value = String> {
    let prefix = prop::sample::select(vec!["", "", "", "!", "\\!", "#", "\\#"]);
    let start = prop::sample::select(vec!["", "", "/", "**/", "*/"]);
    let piece = prop::sample::select(vec![
        "a",
        "b",
        "c",
        "x",
        "a.c",
        "ab",
        ".",
        "*",
        "*",
        "**",
        "***",
        "?",
        "[a-c]",
        "[!a]",
        "[^b]",
        "[]a]",
        "[[:alpha:]]",
        "[[:space:]]",
        "[[:nope:]]",
        "[[:]",
        "\\",
        "\\*",
        "\\a",
        "\\ ",
        " ",
        "\u{e9}",
        "-",
        "[",
        "]",
        "!",
        "#",
    ]);
    let name = prop::collection::vec(piece, 1..4).prop_map(|pieces| pieces.concat());
    let suffix = prop::sample::select(vec!["", "", "", "/", " ", "\\ ", "\r", "/**", "/*"]);
    (prefix, start, prop::collection::vec(name, 1..4), suffix).prop_map(
        |(prefix, start, names, suffix)| format!("{prefix}{start}{}{suffix}", names.join("/")),
    )
}

/// A generated file: a few lines, ended by line feeds or by carriage
/// returns and line feeds, after a byte order mark or none.
fn file() -> impl Strategy<Value = String> {
    (
        prop::collection::vec(line(), 0..8),
        any::<bool>(),
        any::<bool>(),
    )
        .prop_map(|(lines, mark, carriage)| {
            let end = if carriage { "\r\n" } else { "\n" };
            let text = lines.iter().fold(String::new(), |mut text, line| {
                text.push_str(line);
                text.push_str(end);
                text
            });
            if mark {
                format!("\u{feff}{text}")
            } else {
                text
            }
        })
}

/// A generated folder's files, one or none in each directory a file may
/// stand in.
fn folder() -> impl Strategy<Value = Vec<(&'static str, String)>> {
    prop::collection::vec(prop::option::of(file()), FILE_DIRECTORIES.len()).prop_map(|files| {
        FILE_DIRECTORIES
            .iter()
            .zip(files)
            .filter_map(|(directory, file)| file.map(|file| (*directory, file)))
            .collect()
    })
}

/// A name of the characters patterns treat specially and of others, never
/// `.` or `..`, and in no capital: the tests' own directories are named
/// in capitals, which no generated pattern names.
fn name() -> impl Strategy<Value = String> {
    "[a-z0-9 ._*?\\[\\]!#\\\\\u{e9}-]{1,8}"
        .prop_filter("a name", |name| name != "." && name != "..")
}

/// A name written as a pattern that matches it alone: every character but
/// a letter or a digit escaped.
fn escaped_whole(name: &str) -> String {
    let mut pattern = String::new();
    for character in name.chars() {
        if !character.is_ascii_alphanumeric() {
            pattern.push('\\');
        }
        pattern.push(character);
    }
    pattern
}

/// The files of a generated folder, as `decided` takes them.
fn borrowed<'files>(files: &'files [(&'static str, String)]) -> Vec<(&'static str, &'files str)> {
    files
        .iter()
        .map(|(directory, text)| (*directory, text.as_str()))
        .collect()
}

proptest! {
    // Each case runs Git twice, a few milliseconds: a count of its own, not
    // the tier's, keeps the oracle's run within seconds.
    #![proptest_config(atomos_testkit::properties::with_cases(512))]

    /// Generated files of every construct of gitignore(5), at several
    /// levels, decided by Git 2.47 itself for every entry of a tree. The
    /// technique is a differential, property-based test; the oracle `git
    /// check-ignore --no-index`, kept from every configuration but the
    /// tree's.
    #[test]
    #[ignore = "an oracle: needs git, and the mechanism stage runs it"]
    fn git_decides_generated_files_as_the_reader_does(files in folder()) {
        let files = borrowed(&files);
        let git = git_decided(&files, TREE);
        for (entry, git) in TREE.iter().zip(git) {
            prop_assert_eq!(decided(&files, entry), git, "{:?} in {:?}", entry, files);
        }
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// gitignore(5): a pattern without a wildcard matches the name itself.
    /// The technique is metamorphic: a name escaped whole is a pattern
    /// that ignores that name, a file or a directory, at any depth below
    /// its file, and no other name; the oracle is the name itself.
    #[test]
    fn a_literal_name_ignores_that_name_and_nothing_else(name in name(), other in name()) {
        let ignores = Ignores::root(Some(rules(escaped_whole(&name))));
        prop_assert!(ignores.is_ignored(&name, false));
        prop_assert!(ignores.is_ignored(&name, true));
        prop_assert!(ignores.descend("D", None).descend("E", None).is_ignored(&name, false));
        prop_assert_eq!(ignores.is_ignored(&other, false), other == name);
    }

    /// gitignore(5): "any matching file excluded by a previous pattern will
    /// become included again", and within one file the last matching
    /// pattern decides. The technique is metamorphic: a pattern and its
    /// negation, in either order; the oracle is the order.
    #[test]
    fn the_last_of_a_pattern_and_its_negation_decides(name in name()) {
        let pattern = escaped_whole(&name);
        let included = Ignores::root(Some(rules(format!("{pattern}\n!{pattern}\n"))));
        prop_assert!(!included.is_ignored(&name, false));
        let excluded = Ignores::root(Some(rules(format!("!{pattern}\n{pattern}\n"))));
        prop_assert!(excluded.is_ignored(&name, false));
    }

    /// gitignore(5): "If there is a separator at the end of the pattern
    /// then the pattern will only match directories". The technique is
    /// metamorphic: any line made directory-only ignores no file of the
    /// tree but through a directory above it that it excludes; the oracle
    /// is the entry's kind.
    #[test]
    fn a_directory_only_pattern_never_ignores_a_file(line in line()) {
        let text = format!("{}/\n", line.replace('\r', ""));
        let files = [("", text.as_str())];
        for entry in TREE.iter().filter(|entry| !entry.ends_with('/')) {
            let (ignores, name, _, excluded) = located(&files, entry);
            prop_assert!(excluded || !ignores.is_ignored(name, false), "{:?} by {:?}", entry, text);
            prop_assert!(!excluded || ignores.is_ignored(name, false));
        }
    }

    /// gitignore(5): a slash at the beginning anchors a pattern to its
    /// file's directory; without one it may match at any level below. The
    /// technique is metamorphic: the same name with and without `/` before
    /// it; the oracle is the entry's depth.
    #[test]
    fn a_leading_slash_restricts_a_pattern_to_its_files_directory(name in name()) {
        let pattern = escaped_whole(&name);
        let anchored = Ignores::root(Some(rules(format!("/{pattern}"))));
        prop_assert!(anchored.is_ignored(&name, false));
        prop_assert!(!anchored.descend("D", None).is_ignored(&name, false));
        let anywhere = Ignores::root(Some(rules(&pattern)));
        prop_assert!(anywhere.descend("D", None).is_ignored(&name, false));
    }

    /// gitignore(5): a pattern of a file in a lower directory overrides one
    /// of a file in a higher one. The technique is metamorphic: a name
    /// ignored or negated in the files of a chain of directories, each
    /// level with or without a file; the oracle is the nearest file's word.
    #[test]
    fn the_nearer_files_pattern_wins(words in prop::collection::vec(prop::option::of(any::<bool>()), 1..6)) {
        let file = |word: &Option<bool>| word.map(|negated| rules(if negated { "!n" } else { "n" }));
        let mut ignores = Ignores::root(file(&words[0]));
        for word in &words[1..] {
            ignores = ignores.descend("d", file(word));
        }
        let nearest = words.iter().rev().flatten().next();
        prop_assert_eq!(ignores.is_ignored("n", false), nearest == Some(&false));
    }

    /// gitignore(5): "It is not possible to re-include a file if a parent
    /// directory of that file is excluded". The technique is metamorphic:
    /// generated rules, and below each directory a file that re-includes
    /// everything, taken only where they do not ignore the directory; the
    /// oracle is the directory's own verdict.
    #[test]
    fn nothing_below_an_excluded_directory_is_ever_not_ignored(
        lines in prop::collection::vec(line(), 0..6),
        names in prop::collection::vec(name(), 1..4),
    ) {
        let root = Ignores::root(Some(rules(lines.join("\n"))));
        let everything = rules("!*\n!*/\n!**\n!/**/\n");
        for directory in ["a", "b", "[x]", "a b"] {
            let below = root.descend(directory, Some(everything.clone()));
            let excluded = root.is_ignored(directory, true);
            for name in &names {
                prop_assert_eq!(below.is_ignored(name, false), excluded);
                prop_assert_eq!(below.is_ignored(name, true), excluded);
                let further = below.descend(name, Some(everything.clone()));
                prop_assert_eq!(further.is_ignored(name, false), excluded);
            }
        }
    }

    /// dir.c reads a carriage return before a line feed, and a byte order
    /// mark at the start, as nothing. The technique is metamorphic: the
    /// same lines ended by line feeds, by carriage returns and line feeds,
    /// and after a mark; the oracle is the first of them.
    #[test]
    fn line_ends_and_a_byte_order_mark_change_nothing(lines in prop::collection::vec(line(), 0..6)) {
        let lines: Vec<String> = lines.iter().map(|line| line.replace('\r', "")).collect();
        let plain = format!("{}\n", lines.join("\n"));
        let carriage = format!("{}\r\n", lines.join("\r\n"));
        let marked = format!("\u{feff}{plain}");
        for entry in TREE {
            let expected = decided(&[("", &plain)], entry);
            prop_assert_eq!(decided(&[("", &carriage)], entry), expected);
            prop_assert_eq!(decided(&[("", &marked)], entry), expected);
        }
    }

    /// Whatever the text, it is read into rules within the bounds or
    /// refused with an error that says itself, never a panic; and rules
    /// read answer for any name. The technique is property-based over any
    /// characters; the oracle is the bounds.
    #[test]
    fn any_text_is_read_or_refused_as_a_whole(text in any::<String>(), name in any::<String>()) {
        match read(&text) {
            Ok(rules) => {
                prop_assert!(rules.len() <= MAXIMUM_PATTERNS);
                let ignores = Ignores::root(Some(rules));
                let _ = ignores.is_ignored(&name, false);
                let _ = ignores.descend(&name, None).is_ignored(&text, true);
            }
            Err(error) => prop_assert!(!error.to_string().is_empty()),
        }
    }
}

/// The bounds of a file, each refused with its line where it has one, and
/// a file at each bound read. The technique is boundary-value analysis;
/// the oracle is the bound.
#[test]
fn a_rules_file_beyond_a_bound_is_refused_with_the_bound() {
    let long = "a".repeat(MAXIMUM_FILE_LENGTH + 1);
    let error = read(&long).expect_err("too long a file");
    assert_eq!(
        error,
        Error::TooLong {
            length: MAXIMUM_FILE_LENGTH + 1,
            maximum: MAXIMUM_FILE_LENGTH
        }
    );
    assert_eq!(
        atomos_error::said(&error),
        format!(
            "the file is {} bytes long, longer than the {MAXIMUM_FILE_LENGTH} a .gitignore file may be",
            MAXIMUM_FILE_LENGTH + 1
        )
    );
    assert!(read(" ".repeat(MAXIMUM_FILE_LENGTH)).is_ok());

    let pattern = "p".repeat(MAXIMUM_PATTERN_LENGTH);
    assert_eq!(rules(format!("# x\n{pattern}\n")).len(), 1);
    let error = read(format!("# x\n{pattern}p   \n")).expect_err("too long a pattern");
    assert_eq!(
        error,
        Error::PatternTooLong {
            line: 2,
            length: MAXIMUM_PATTERN_LENGTH + 1,
            maximum: MAXIMUM_PATTERN_LENGTH
        }
    );
    assert_eq!(
        atomos_error::said(&error),
        format!(
            "line 2 holds a pattern of {} bytes, longer than the {MAXIMUM_PATTERN_LENGTH} a pattern may be",
            MAXIMUM_PATTERN_LENGTH + 1
        )
    );

    let patterns = "p\n".repeat(MAXIMUM_PATTERNS);
    assert_eq!(rules(&patterns).len(), MAXIMUM_PATTERNS);
    let error = read(format!("{patterns}\n# x\np\n")).expect_err("too many patterns");
    assert_eq!(
        error,
        Error::TooManyPatterns {
            line: MAXIMUM_PATTERNS + 3,
            maximum: MAXIMUM_PATTERNS
        }
    );
    assert_eq!(
        atomos_error::said(&error),
        format!(
            "line {} holds a pattern beyond the {MAXIMUM_PATTERNS} a file may hold",
            MAXIMUM_PATTERNS + 3
        )
    );
}

/// gitignore(5): blank lines and comments are no patterns. The technique
/// is example-based; the oracle is the count of the other lines.
#[test]
fn blank_lines_and_comments_are_no_patterns() {
    let empty = rules("\n# a comment\n\n#\n");
    assert!(empty.is_empty());
    assert_eq!(empty.len(), 0);
    assert_eq!(empty, Rules::default());
    let some = rules("a\n\n# b\n!c\n  \n");
    assert!(!some.is_empty());
    assert_eq!(some.len(), 3, "a, !c, and a line of spaces alone");
    assert_eq!(some.clone(), some, "a copy holds the same patterns");
}

/// The opened folder's rules before any file is read exclude nothing, and
/// its own file applies to its entries. The technique is example-based;
/// the oracle is gitignore(5)'s "relative to the location of the
/// .gitignore file".
#[test]
fn the_opened_folder_starts_with_its_own_file_alone() {
    for nothing in [Ignores::new(), Ignores::default(), Ignores::root(None)] {
        assert!(!nothing.is_ignored("target", true));
        assert!(!nothing.descend("target", None).is_ignored("kept", false));
    }
    let own = Ignores::root(Some(rules("/target/\n")));
    assert!(!own.is_ignored("kept", false));
    assert!(own.is_ignored("target", true));
    assert!(!own.is_ignored("target", false));
    let target = own.descend("target", Some(rules("!*\n")));
    assert!(
        target.is_ignored("kept", false),
        "excluded: its `!*` not taken"
    );
    let source = own.descend("src", None);
    assert!(!source.is_ignored("kept", false));
    assert!(!source.is_ignored("target", true), "anchored to the folder");
}

/// A file and names beyond UTF-8, each entry with whether Git 2.47
/// ignores it: the comment of Latin-1 passed over, a literal name of
/// Latin-1 bytes, `?` one byte -- of a name of Latin-1 and not of the two
/// bytes UTF-8 writes U+00E9 in -- and a range of bytes beyond ASCII.
const FOREIGN_FILE: &[u8] = b"# \xfcber\n\xe9t\xe9\na?b\n[\xe0-\xef]x\n";

/// The entries of `FOREIGN_FILE`'s folder, each with whether it is ignored.
const FOREIGN_ENTRIES: &[(&[u8], bool)] = &[
    (b"\xe9t\xe9", true),
    (b"\xc3\xa9t\xc3\xa9", false),
    (b"a\xffb", true),
    (b"a\xc3\xa9b", false),
    (b"\xe9x", true),
    (b"\xf0x", false),
    (b"d/\xe9x", true),
    (b"\xfcber", false),
];

/// gitignore(5) reads a file's bytes and matches a name's: neither need be
/// UTF-8. The technique is equivalence partitioning by encoding -- Latin-1
/// against UTF-8, one byte against two -- at the wildcards that count
/// bytes; the oracle is the table, which
/// `git_decides_names_and_files_beyond_utf_8_as_the_reader_does` holds to
/// Git.
#[test]
fn names_and_files_beyond_utf_8_are_matched_by_their_bytes() {
    let files = [("", FOREIGN_FILE)];
    for (entry, expected) in FOREIGN_ENTRIES {
        assert_eq!(decided(&files, entry), *expected, "{entry:?}");
    }
    let marked = [b"\xef\xbb\xbf" as &[u8], FOREIGN_FILE].concat();
    assert_eq!(
        rules(&marked),
        rules(FOREIGN_FILE),
        "the byte order mark passed over"
    );
}

/// Names and files beyond UTF-8 decided by Git 2.47 itself. The technique
/// is a differential test; the oracle `git check-ignore --no-index -z` in a
/// tree on disk whose names are the bytes asked.
#[test]
#[ignore = "an oracle: needs git, and the mechanism stage runs it"]
fn git_decides_names_and_files_beyond_utf_8_as_the_reader_does() {
    let files = [("", FOREIGN_FILE)];
    let entries: Vec<&[u8]> = FOREIGN_ENTRIES.iter().map(|(entry, _)| *entry).collect();
    let git = git_decided(&files, &entries);
    for ((entry, expected), git) in FOREIGN_ENTRIES.iter().zip(git) {
        assert_eq!(decided(&files, entry), git, "{entry:?}");
        assert_eq!(*expected, git, "{entry:?} in the table");
    }
}

/// A file's length is the bytes of its patterns: each line as a pattern
/// reads it, without its end, its trailing blanks or the comments and
/// blank lines passed over. The technique is example-based; the oracle is
/// dir.c's reading of lines.
#[test]
fn a_file_s_length_is_the_bytes_of_its_patterns() {
    let read = rules("a  \n# comment\n\n\\ b\r\n");
    assert_eq!(read.len(), 2);
    assert_eq!(read.length(), "a".len() + "\\ b".len());
    assert_eq!(rules("").length(), 0);
}

/// The rules in force for a directory -- every file's from the opened
/// folder down -- are bounded as one file is, so that an entry is answered
/// within the measured bound however deep the folder nests: a file that
/// would take them past `MAXIMUM_PATTERNS` patterns or `MAXIMUM_FILE_LENGTH`
/// bytes of patterns is not taken, the rules above stand, and the refusal
/// says by how much; at the bound it is taken. The technique is boundary
/// value analysis at both bounds, and the partition of an excluded
/// directory, whose file is never taken; the oracle is the bounds, and
/// gitignore(5) for the rules that stand.
#[test]
fn the_rules_in_force_are_bounded_as_a_file_is() {
    let half = "a\n".repeat(MAXIMUM_PATTERNS / 2);
    let root = Ignores::root(Some(rules(format!("{half}top\n"))));
    // At the bound of patterns: taken.
    let full = root.descend("d", Some(rules(&half[2..])));
    assert_eq!(full.refusal(), None);
    // Past it: refused, the rules above kept.
    let past = root.descend("d", Some(rules(format!("{half}below\n"))));
    assert_eq!(
        past.refusal(),
        Some(&Error::InForceTooManyPatterns {
            patterns: MAXIMUM_PATTERNS + 2,
            maximum: MAXIMUM_PATTERNS,
        })
    );
    assert!(!past.is_ignored("below", false), "the file refused");
    assert!(past.is_ignored("top", false), "the rules above stand");
    // The refused file takes no room: below it, a small file is taken
    // beside the rules above.
    let below = past.descend("e", Some(rules("x\n")));
    assert_eq!(below.refusal(), None);
    assert!(below.is_ignored("x", false) && below.is_ignored("top", false));
    assert!(!below.is_ignored("below", false));

    let long = format!("{}\n", "x".repeat(MAXIMUM_PATTERN_LENGTH - 1));
    let lines = MAXIMUM_FILE_LENGTH / long.len();
    let longest = Ignores::root(Some(rules(long.repeat(lines))));
    let space = MAXIMUM_FILE_LENGTH - lines * (long.len() - 1);
    let filled = longest.descend("d", Some(rules("y".repeat(space))));
    assert_eq!(filled.refusal(), None, "at the bound of bytes: taken");
    assert!(filled.is_ignored("y".repeat(space), false));
    let beyond = longest.descend("d", Some(rules("y".repeat(space + 1))));
    let refusal = Error::InForceTooLong {
        length: MAXIMUM_FILE_LENGTH + 1,
        maximum: MAXIMUM_FILE_LENGTH,
    };
    assert_eq!(beyond.refusal(), Some(&refusal));
    assert_eq!(
        atomos_error::said(&refusal),
        "the rules in force would hold 65537 bytes of patterns, more than the 65536 they may hold"
    );

    // An excluded directory's file is never taken, and so never refused.
    let excluding = Ignores::root(Some(rules(format!("{half}d/\n"))));
    let excluded = excluding.descend("d", Some(rules(format!("{half}x\n"))));
    assert!(excluded.is_ignored("kept", false));
    assert_eq!(excluded.refusal(), None);
}

/// The bound of the module's documentation, measured: the slowest file
/// the bounds admit -- patterns of `*a` repeated to the longest pattern,
/// to the longest file -- answered for a name of 255 bytes that each
/// almost matches, and the most patterns of a few bytes each. The
/// technique is a worst case made to be slow; the oracle is the time the
/// documentation states, on the clock, which a quiet machine measures.
#[test]
#[ignore = "a measurement: run it with --ignored when the matcher changes, alone, in a release build"]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn the_worst_file_is_answered_within_its_measured_time() {
    let fill =
        |pattern: &str| format!("{pattern}\n").repeat(MAXIMUM_FILE_LENGTH / (pattern.len() + 1));
    let name = format!("{}b", "a".repeat(254));
    let by_name = Ignores::root(Some(rules(fill(&"*a".repeat(127)))));
    let began = Instant::now();
    assert!(!by_name.is_ignored(&name, false));
    let took = began.elapsed();
    eprintln!("patterns by name against a name of 255 bytes: {took:?}");
    assert!(took < Duration::from_millis(100), "{took:?}");

    // Patterns no longer than the path, so that none is refused by its
    // length before it is weighed.
    let directories = format!("{}c", "**/a/".repeat(204));
    let by_path = Ignores::root(Some(rules(fill(&directories))));
    let mut deep = by_path;
    for _ in 0..511 {
        deep = deep.descend("a", None);
    }
    let began = Instant::now();
    assert!(!deep.is_ignored("b", false));
    let took = began.elapsed();
    eprintln!("patterns by path against a path of 1023 bytes: {took:?}");
    assert!(took < Duration::from_millis(200), "{took:?}");

    // Patterns of the entry's length, so that each is weighed.
    let letters = ('a'..='p').collect::<Vec<_>>();
    let many = (0..MAXIMUM_PATTERNS)
        .map(|index| format!("{}{}", letters[index / 16 % 16], letters[index % 16]))
        .collect::<Vec<_>>()
        .join("\n");
    let many = Ignores::root(Some(rules(&many)));
    let began = Instant::now();
    assert!(!many.is_ignored("zz", false));
    let took = began.elapsed();
    eprintln!("the most literal patterns: {took:?}");
    assert!(took < Duration::from_millis(1), "{took:?}");
}
