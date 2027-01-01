// SPDX-License-Identifier: GPL-3.0-or-later

//! The settings a document's `.editorconfig` files give: the `EditorConfig`
//! core test suite's cases (tests/fixtures/editorconfig/core.tsv, its files
//! under core/), the specification's globs beyond them (glob.tsv), and what
//! GNOME Text Editor 51.0's src/editorconfig/editor-page-editorconfig.c and
//! editorconfig-glib.c take of the properties (layer.tsv); and the bounds
//! this reader adds.

mod common;

use std::path::{Path, PathBuf};
use std::sync::atomic::AtomicBool;

use atomos_text_editor_model::editorconfig::{
    CharacterSet, EndOfLine, Error, FILE_NAME, File, IndentSize, IndentStyle, MAXIMUM_DIRECTORIES,
    MAXIMUM_FILE_LENGTH, MAXIMUM_GLOBS_LENGTH, MAXIMUM_KEY_LENGTH, MAXIMUM_PAIRS,
    MAXIMUM_PATH_LENGTH, MAXIMUM_SECTIONS, MAXIMUM_VALUE_LENGTH, MaximumLineLength, Properties,
    candidates, glob, properties, read,
};
use atomos_text_editor_model::settings::Layer;
use proptest::prelude::*;

use common::layers::answered;

/// The core test suite's cases.
const CORE_ROWS: &str = include_str!("fixtures/editorconfig/core.tsv");

/// The globs beyond them.
const GLOB_ROWS: &str = include_str!("fixtures/editorconfig/glob.tsv");

/// What upstream takes of the properties.
const LAYER_ROWS: &str = include_str!("fixtures/editorconfig/layer.tsv");

/// The suite's parser/bom.in, written here with its byte order mark as an
/// escape, since no text of the tree carries an invisible character.
const BOM_FILE: &str =
    "\u{feff}; test EditorConfig files with BOM\n\nroot = true\n\n[*]\nkey = value\n";

/// The suite's glob/utf8char.in, written here with its letters as escapes,
/// since the tree's text is English throughout.
const UTF8_FILE: &str = "; test EditorConfig files with UTF-8 characters larger than 127\n\nroot = true\n\n[\u{4e2d}\u{6587}.txt]\nkey = value\n";

/// The suite's parser/crlf.in, written here with its carriage returns as
/// escapes, since the tree keeps its text files with line feeds alone.
const CRLF_FILE: &str = "; test EditorConfig files with CRLF line separators\r\n\r\nroot = true\r\n\r\n[*]\r\nkey = value\r\n";

/// The core test suite's files, by their paths below its root.
const CORE_FILES: &[(&str, &str)] = &[
    (
        "glob/braces.in",
        include_str!("fixtures/editorconfig/core/glob/braces.in"),
    ),
    (
        "glob/brackets.in",
        include_str!("fixtures/editorconfig/core/glob/brackets.in"),
    ),
    (
        "glob/question.in",
        include_str!("fixtures/editorconfig/core/glob/question.in"),
    ),
    (
        "glob/star.in",
        include_str!("fixtures/editorconfig/core/glob/star.in"),
    ),
    (
        "glob/star_star.in",
        include_str!("fixtures/editorconfig/core/glob/star_star.in"),
    ),
    (
        "parser/basic.in",
        include_str!("fixtures/editorconfig/core/parser/basic.in"),
    ),
    ("parser/bom.in", BOM_FILE),
    (
        "parser/comments_and_newlines.in",
        include_str!("fixtures/editorconfig/core/parser/comments_and_newlines.in"),
    ),
    (
        "parser/comments.in",
        include_str!("fixtures/editorconfig/core/parser/comments.in"),
    ),
    (
        "parser/comments_only.in",
        include_str!("fixtures/editorconfig/core/parser/comments_only.in"),
    ),
    ("parser/crlf.in", CRLF_FILE),
    (
        "parser/empty.in",
        include_str!("fixtures/editorconfig/core/parser/empty.in"),
    ),
    (
        "parser/empty_values.in",
        include_str!("fixtures/editorconfig/core/parser/empty_values.in"),
    ),
    (
        "parser/leading_slash.in",
        include_str!("fixtures/editorconfig/core/parser/leading_slash.in"),
    ),
    (
        "parser/limits.in",
        include_str!("fixtures/editorconfig/core/parser/limits.in"),
    ),
    (
        "parser/newlines_only.in",
        include_str!("fixtures/editorconfig/core/parser/newlines_only.in"),
    ),
    (
        "parser/whitespace.in",
        include_str!("fixtures/editorconfig/core/parser/whitespace.in"),
    ),
    (
        "properties/indent_size_default.in",
        include_str!("fixtures/editorconfig/core/properties/indent_size_default.in"),
    ),
    (
        "properties/lowercase_names.in",
        include_str!("fixtures/editorconfig/core/properties/lowercase_names.in"),
    ),
    (
        "properties/lowercase_values.in",
        include_str!("fixtures/editorconfig/core/properties/lowercase_values.in"),
    ),
    (
        "properties/tab_width_default.in",
        include_str!("fixtures/editorconfig/core/properties/tab_width_default.in"),
    ),
    (
        "filetree/parent_directory.in",
        include_str!("fixtures/editorconfig/core/filetree/parent_directory.in"),
    ),
    (
        "filetree/parent_directory/parent_directory.in",
        include_str!("fixtures/editorconfig/core/filetree/parent_directory/parent_directory.in"),
    ),
    (
        "filetree/path_separator.in",
        include_str!("fixtures/editorconfig/core/filetree/path_separator.in"),
    ),
    (
        "filetree/path_with_special_[chars/path_with_special_chars.in",
        include_str!(
            "fixtures/editorconfig/core/filetree/path_with_special_chars/path_with_special_chars.in"
        ),
    ),
    (
        "filetree/root_file.in",
        include_str!("fixtures/editorconfig/core/filetree/root_file.in"),
    ),
    (
        "filetree/root_file/root_file.in",
        include_str!("fixtures/editorconfig/core/filetree/root_file/root_file.in"),
    ),
    (
        "filetree/root_mixed/root_file.in",
        include_str!("fixtures/editorconfig/core/filetree/root_mixed/root_file.in"),
    ),
    (
        "filetree/unset.in",
        include_str!("fixtures/editorconfig/core/filetree/unset.in"),
    ),
    (
        "filetree/unset/unset.in",
        include_str!("fixtures/editorconfig/core/filetree/unset/unset.in"),
    ),
    (
        "meta/meta.in",
        include_str!("fixtures/editorconfig/core/meta/meta.in"),
    ),
];

/// Where the suite's root is taken to stand.
const SUITE: &str = "/suite";

/// A file read, failing the test where it is none.
fn read_file(text: &str) -> File {
    read(text).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// The pairs that apply, as the core prints them: sorted, `key=value`,
/// divided by ` | `, or `-`. Each key a section of `files` names, and the
/// two the indentation's defaults fill in, is asked of `properties` as the
/// program asks, by [`Properties::get`].
fn printed(properties: &Properties, files: &[&File]) -> String {
    let mut keys = vec!["indent_size", "tab_width"];
    for section in files.iter().flat_map(|file| file.sections()) {
        keys.extend(section.pairs().iter().map(|pair| pair.key.as_str()));
    }
    keys.sort_unstable();
    keys.dedup();
    let mut pairs: Vec<String> = keys
        .into_iter()
        .filter_map(|key| Some(format!("{key}={}", properties.get(key)?)))
        .collect();
    pairs.sort();
    if pairs.is_empty() {
        "-".to_owned()
    } else {
        pairs.join(" | ")
    }
}

/// What applies to a document of the suite whose files are named `config`
/// in every directory, as the suite's `-f` names them.
fn suite_properties(config: &str, document: &str) -> Result<Properties, Error> {
    let root = Path::new(SUITE);
    let document = root.join(document);
    let mut found: Vec<(PathBuf, File)> = Vec::new();
    for candidate in candidates(&document)? {
        assert_eq!(
            candidate.file_name().and_then(|name| name.to_str()),
            Some(FILE_NAME)
        );
        let directory = candidate
            .parent()
            .unwrap_or_else(|| panic!("{} stands in a directory", candidate.display()));
        let Ok(below) = directory.strip_prefix(root) else {
            continue;
        };
        let key = below.join(config);
        let key = key.to_string_lossy();
        if let Some((_, text)) = CORE_FILES.iter().find(|(path, _)| *path == key) {
            found.push((directory.join(config), read(text)?));
        }
    }
    let files: Vec<(&Path, &File)> = found
        .iter()
        .map(|(path, file)| (path.as_path(), file))
        .collect();
    properties(&document, &files, &AtomicBool::new(false))
}

/// The fields of a row, failing the test where there are not `count`.
fn fields(line: &str, count: usize) -> Vec<&str> {
    let fields: Vec<&str> = line.split('\t').collect();
    assert_eq!(fields.len(), count, "a row of {count} fields: {line}");
    fields
}

#[test]
fn every_case_of_the_core_test_suite_passes() {
    let core: Vec<File> = CORE_FILES
        .iter()
        .filter_map(|(_, text)| read(text).ok())
        .collect();
    let files: Vec<&File> = core.iter().collect();
    let mut failures = Vec::new();
    let mut rows = 0;
    for line in CORE_ROWS.lines().filter(|line| !line.starts_with('#')) {
        let fields = fields(line, 4);
        let said = match suite_properties(fields[0], fields[1]) {
            Ok(found) => printed(&found, &files),
            Err(error) => atomos_error::said(&error),
        };
        if said != fields[2] {
            failures.push(format!(
                "{}\t{}\t{said}\t{}",
                fields[0], fields[1], fields[3]
            ));
        }
        rows += 1;
    }
    assert!(rows > 190, "the rows are read: {rows}");
    assert!(
        failures.is_empty(),
        "{} cases differ:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

#[test]
fn a_name_of_letters_beyond_ascii_is_matched_as_written() {
    // glob/CMakeLists.txt:244 utf_8_char, its file and its document written
    // with escapes (UTF8_FILE).
    let file = read_file(UTF8_FILE);
    let found = properties(
        Path::new("/suite/glob/\u{4e2d}\u{6587}.txt"),
        &[(Path::new("/suite/glob/utf8char.in"), &file)],
        &AtomicBool::new(false),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(printed(&found, &[&file]), "key=value");
}

#[test]
fn every_glob_matches_what_the_specification_says() {
    let mut failures = Vec::new();
    for line in GLOB_ROWS.lines().filter(|line| !line.starts_with('#')) {
        let fields = fields(line, 4);
        let glob = glob::read(fields[0])
            .unwrap_or_else(|error| panic!("{}: {}", fields[0], atomos_error::said(&error)));
        let matches = if glob.matches(fields[1]) { "yes" } else { "no" };
        if matches != fields[2] {
            failures.push(format!(
                "{}\t{}\t{matches}\t{}",
                fields[0], fields[1], fields[3]
            ));
        }
    }
    assert!(
        failures.is_empty(),
        "{} globs differ:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

/// What applies to `/project/file.txt` of one root file of `[*]` and the
/// pairs.
fn properties_of_pairs(pairs: &[&str]) -> Properties {
    let text = format!("root = true\n[*]\n{}\n", pairs.join("\n"));
    let file = read_file(&text);
    properties(
        Path::new("/project/file.txt"),
        &[(Path::new("/project/.editorconfig"), &file)],
        &AtomicBool::new(false),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

#[test]
fn every_property_gives_the_setting_upstream_meant() {
    let mut failures = Vec::new();
    for line in LAYER_ROWS.lines().filter(|line| !line.starts_with('#')) {
        let fields = fields(line, 3);
        let pairs: Vec<&str> = fields[0].split(" | ").collect();
        let said = answered(&properties_of_pairs(&pairs).layer());
        if said != fields[1] {
            failures.push(format!("{}\t{said}\t{}", fields[0], fields[2]));
        }
    }
    assert!(
        failures.is_empty(),
        "{} rows differ:\n{}",
        failures.len(),
        failures.join("\n")
    );
}

#[test]
fn the_properties_upstream_ignores_are_answered_typed() {
    let found = properties_of_pairs(&[
        "end_of_line = CRLF",
        "charset = UTF-8-BOM",
        "trim_trailing_whitespace = true",
        "max_line_length = off",
        "indent_style = tab",
        "spelling_language = en-GB",
    ]);
    assert_eq!(found.end_of_line(), Some(EndOfLine::CarriageReturnLineFeed));
    assert_eq!(
        found.character_set(),
        Some(CharacterSet::Utf8WithByteOrderMark)
    );
    assert_eq!(found.trim_trailing_whitespace(), Some(true));
    assert_eq!(found.maximum_line_length(), Some(MaximumLineLength::Off));
    assert_eq!(found.indent_style(), Some(IndentStyle::Tab));
    assert_eq!(found.indent_size(), Some(IndentSize::Tab));
    assert_eq!(found.tab_width(), None);
    assert_eq!(found.get("SPELLING_LANGUAGE"), Some("en-GB"));
    assert_eq!(found.get("absent"), None);
    let found = properties_of_pairs(&[
        "end_of_line = cr",
        "charset = latin1",
        "trim_trailing_whitespace = false",
        "max_line_length = 72",
        "indent_size = 3",
    ]);
    assert_eq!(found.end_of_line(), Some(EndOfLine::CarriageReturn));
    assert_eq!(found.character_set(), Some(CharacterSet::Latin1));
    assert_eq!(found.trim_trailing_whitespace(), Some(false));
    assert_eq!(
        found.maximum_line_length(),
        Some(MaximumLineLength::Columns(72))
    );
    assert_eq!(found.indent_size(), Some(IndentSize::Columns(3)));
    assert_eq!(found.tab_width(), Some(3));
    let words = [
        EndOfLine::LineFeed,
        EndOfLine::CarriageReturn,
        EndOfLine::CarriageReturnLineFeed,
    ]
    .map(EndOfLine::word);
    assert_eq!(words, ["lf", "cr", "crlf"]);
    for (word, set) in [
        ("latin1", CharacterSet::Latin1),
        ("utf-8", CharacterSet::Utf8),
        ("utf-8-bom", CharacterSet::Utf8WithByteOrderMark),
        ("utf-16be", CharacterSet::Utf16BigEndian),
        ("utf-16le", CharacterSet::Utf16LittleEndian),
    ] {
        assert_eq!(set.word(), word);
        let found = properties_of_pairs(&[&format!("charset = {word}")]);
        assert_eq!(found.character_set(), Some(set));
    }
    let none = Properties::default();
    assert_eq!(
        (
            none.end_of_line(),
            none.character_set(),
            none.trim_trailing_whitespace(),
            none.insert_final_newline(),
            none.tab_width(),
            none.indent_size(),
        ),
        (None, None, None, None, None, None)
    );
    assert_eq!(none.layer(), Layer::default());
    let found = properties_of_pairs(&["end_of_line = lf", "charset = ebcdic", "indent_style = x"]);
    assert_eq!(found.end_of_line(), Some(EndOfLine::LineFeed));
    assert_eq!(found.character_set(), None);
    assert_eq!(found.indent_style(), None);
    assert_eq!(found.maximum_line_length(), None);
}

#[test]
fn a_file_is_read_into_its_root_and_sections() {
    // The specification's "File Format" (index.rst:76-117).
    let file = read_file(
        "\u{feff}; a comment\r\n# another\r\nroot = TRUE\r\nindent_style = tab\r\n\r\n[*.c]\r\nKey = Value ; kept\r\nroot = false\r\n[]\r\n",
    );
    assert!(file.is_root());
    assert_eq!(file.sections().len(), 2);
    let section = &file.sections()[0];
    assert_eq!(section.name(), "*.c");
    let pairs: Vec<(&str, &str)> = section
        .pairs()
        .iter()
        .map(|pair| (pair.key.as_str(), pair.value.as_str()))
        .collect();
    assert_eq!(pairs, [("key", "Value ; kept"), ("root", "false")]);
    assert_eq!(file.sections()[1].name(), "");
    // A section of no name applies to no file: the later `[]` would
    // otherwise override `[*]`'s value.
    let unnamed = read_file("root = true\n[*]\nkey = every\n[]\nkey = none\n");
    let found = properties(
        Path::new("/p/a"),
        &[(Path::new("/p/.editorconfig"), &unnamed)],
        &AtomicBool::new(false),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(found.get("key"), Some("every"));
    assert!(!read_file("root = yes\n").is_root());
    assert!(!read_file("").is_root());
    assert!(read_file("ROOT=true").is_root());
}

#[test]
fn a_line_of_no_kind_makes_no_file() {
    for (text, line) in [
        ("[*]\nindent_style\n", 2),
        ("[unclosed\n", 1),
        ("= value\n", 1),
        ("\n\n  ]\n", 3),
    ] {
        let error = read(text).expect_err("a line of no kind");
        assert_eq!(error, Error::Malformed { line }, "{text:?}");
        assert_eq!(
            error.to_string(),
            format!(
                "line {line} is neither blank, a comment, a section's header nor a key and a value"
            )
        );
    }
}

#[test]
fn a_file_beyond_a_bound_is_refused_with_the_bound() {
    let long = " ".repeat(MAXIMUM_FILE_LENGTH + 1);
    assert_eq!(
        read(&long),
        Err(Error::TooLong {
            length: MAXIMUM_FILE_LENGTH + 1,
            maximum: MAXIMUM_FILE_LENGTH
        })
    );
    assert!(read(&" ".repeat(MAXIMUM_FILE_LENGTH)).is_ok());

    let key = "k".repeat(MAXIMUM_KEY_LENGTH);
    assert!(read(&format!("[*]\n{key}=v\n")).is_ok());
    assert_eq!(
        read(&format!("[*]\n{key}k=v\n")),
        Err(Error::KeyTooLong {
            line: 2,
            length: MAXIMUM_KEY_LENGTH + 1,
            maximum: MAXIMUM_KEY_LENGTH
        })
    );

    let value = "v".repeat(MAXIMUM_VALUE_LENGTH);
    assert!(read(&format!("[*]\nk={value}\n")).is_ok());
    assert_eq!(
        read(&format!("[*]\nk={value}v\n")),
        Err(Error::ValueTooLong {
            line: 2,
            length: MAXIMUM_VALUE_LENGTH + 1,
            maximum: MAXIMUM_VALUE_LENGTH
        })
    );

    let sections = "[a]\n".repeat(MAXIMUM_SECTIONS);
    assert!(read(&sections).is_ok());
    assert_eq!(
        read(&format!("{sections}[a]\n")),
        Err(Error::TooManySections {
            line: MAXIMUM_SECTIONS + 1,
            maximum: MAXIMUM_SECTIONS
        })
    );

    let pairs = "k=v\n".repeat(MAXIMUM_PAIRS);
    assert!(read(&pairs).is_ok());
    assert_eq!(
        read(&format!("{pairs}k=v\n")),
        Err(Error::TooManyPairs {
            line: MAXIMUM_PAIRS + 1,
            maximum: MAXIMUM_PAIRS
        })
    );

    let name = "n".repeat(glob::MAXIMUM_LENGTH);
    let names = MAXIMUM_GLOBS_LENGTH / glob::MAXIMUM_LENGTH;
    let globs = format!("[{name}]\n").repeat(names);
    assert!(read(&globs).is_ok());
    assert_eq!(
        read(&format!("{globs}[n]\n")),
        Err(Error::GlobsTooLong {
            line: names + 1,
            maximum: MAXIMUM_GLOBS_LENGTH
        })
    );
}

#[test]
fn a_section_name_that_is_no_glob_is_refused_with_its_line() {
    let long = "x".repeat(glob::MAXIMUM_LENGTH + 1);
    let error = read(&format!("root=true\n[{long}]\n")).expect_err("too long a glob");
    assert_eq!(
        error,
        Error::Glob {
            line: 2,
            source: glob::Error::TooLong {
                length: glob::MAXIMUM_LENGTH + 1,
                maximum: glob::MAXIMUM_LENGTH
            }
        }
    );
    assert_eq!(
        atomos_error::said(&error),
        format!(
            "line 2 begins a section whose name is no glob this reader takes: the glob is {} characters long, longer than the {} a glob may be",
            glob::MAXIMUM_LENGTH + 1,
            glob::MAXIMUM_LENGTH
        )
    );
}

#[test]
fn braces_may_nest_to_the_bound_and_no_deeper() {
    let nested = |depth: usize| format!("{}x{}", "{a,".repeat(depth), "}".repeat(depth));
    let deepest = glob::read(&nested(glob::MAXIMUM_NESTING))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(deepest.matches("x"));
    assert!(deepest.matches("a"));
    let error = glob::read(&nested(glob::MAXIMUM_NESTING + 1)).expect_err("too deep");
    assert_eq!(
        error,
        glob::Error::TooDeep {
            maximum: glob::MAXIMUM_NESTING
        }
    );
    assert_eq!(error.to_string(), "the glob's braces nest deeper than 32");
    let literal = format!("{}x{}", "{".repeat(40), "}".repeat(40));
    assert!(matches!(
        glob::read(&literal),
        Err(glob::Error::TooDeep { .. })
    ));
}

#[test]
fn a_glob_is_a_program_a_few_instructions_per_character_long() {
    let name = "{a,b}*[c-d]?**{1..99}/x";
    let glob = glob::read(name).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(
        glob.instructions() <= 8 * name.len(),
        "{}",
        glob.instructions()
    );
    let widest = glob::read(&"*".repeat(glob::MAXIMUM_LENGTH))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(widest.instructions() <= 4 * glob::MAXIMUM_LENGTH);
    assert!(widest.matches(&"a".repeat(512)));
}

#[test]
fn the_candidates_are_one_in_each_directory_nearest_first() {
    let found = candidates(Path::new("/home/person/project/src/main.rs"))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let expected: Vec<PathBuf> = [
        "/home/person/project/src/.editorconfig",
        "/home/person/project/.editorconfig",
        "/home/person/.editorconfig",
        "/home/.editorconfig",
        "/.editorconfig",
    ]
    .iter()
    .map(PathBuf::from)
    .collect();
    assert_eq!(found, expected);
    let deep = format!("/{}file", "d/".repeat(MAXIMUM_DIRECTORIES + 10));
    let found = candidates(Path::new(&deep))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(found.len(), MAXIMUM_DIRECTORIES);
    assert_eq!(
        found[0],
        PathBuf::from(format!(
            "/{}.editorconfig",
            "d/".repeat(MAXIMUM_DIRECTORIES + 10)
        ))
    );
}

#[test]
fn a_document_path_must_be_absolute_plain_and_bounded() {
    assert_eq!(
        candidates(Path::new("relative/file")),
        Err(Error::NotAbsolute)
    );
    assert_eq!(
        candidates(Path::new("/a/../b/file")),
        Err(Error::ParentDirectory)
    );
    let long = format!("/{}", "a".repeat(MAXIMUM_PATH_LENGTH));
    assert_eq!(
        candidates(Path::new(&long)),
        Err(Error::PathTooLong {
            length: MAXIMUM_PATH_LENGTH + 1,
            maximum: MAXIMUM_PATH_LENGTH
        })
    );
    assert_eq!(
        properties(Path::new("relative"), &[], &AtomicBool::new(false)),
        Err(Error::NotAbsolute)
    );
}

#[test]
fn a_file_handed_in_must_stand_above_the_document() {
    let file = read_file("[*]\nk=v\n");
    let document = Path::new("/project/file.txt");
    for path in [
        "/elsewhere/.editorconfig",
        "/",
        "/project/file.txt/.editorconfig",
    ] {
        let error = properties(
            document,
            &[(Path::new(path), &file)],
            &AtomicBool::new(false),
        )
        .expect_err("unrelated");
        assert_eq!(error, Error::Unrelated { position: 1 });
    }
    // Counted among the files handed in, the related ones too.
    let error = properties(
        document,
        &[
            (Path::new("/project/.editorconfig"), &file),
            (Path::new("/elsewhere/.editorconfig"), &file),
        ],
        &AtomicBool::new(false),
    )
    .expect_err("unrelated");
    assert_eq!(error, Error::Unrelated { position: 2 });
}

/// Verifies: REQ-SEC-250. Technique: partition -- a document's path not
/// absolute, one naming a parent directory, and a file handed in above no
/// directory of the document. Oracle: the journal's content rule
/// (CONTRIBUTING §12d): each refusal says what the path is not, never the
/// document's path or the file's, which are below the person's home.
#[test]
fn a_refusal_of_a_path_never_names_it() {
    assert_eq!(
        Error::NotAbsolute.to_string(),
        "the document's path is not absolute"
    );
    assert_eq!(
        Error::ParentDirectory.to_string(),
        "the document's path names a parent directory"
    );
    assert_eq!(
        Error::Unrelated { position: 2 }.to_string(),
        "EditorConfig file 2 of those handed in is in no directory above the document"
    );
}

#[test]
fn the_program_may_cancel_the_matching() {
    let file = read_file("[*]\nk=v\n");
    let handed = [(Path::new("/p/.editorconfig"), &file)];
    let document = Path::new("/p/a");
    assert_eq!(
        properties(document, &handed, &AtomicBool::new(true)),
        Err(Error::Cancelled)
    );
    assert_eq!(
        Error::Cancelled.to_string(),
        "the matching of the document against its EditorConfig files was cancelled"
    );
    let empty = File::default();
    assert!(
        properties(
            document,
            &[(Path::new("/p/.editorconfig"), &empty)],
            &AtomicBool::new(true)
        )
        .is_ok()
    );
}

#[test]
fn no_more_files_than_directories_are_taken() {
    let file = File::default();
    let path = Path::new("/.editorconfig");
    let document = Path::new("/file");
    assert!(
        properties(
            document,
            &vec![(path, &file); MAXIMUM_DIRECTORIES],
            &AtomicBool::new(false)
        )
        .is_ok()
    );
    assert_eq!(
        properties(
            document,
            &vec![(path, &file); MAXIMUM_DIRECTORIES + 1],
            &AtomicBool::new(false)
        ),
        Err(Error::TooManyFiles {
            maximum: MAXIMUM_DIRECTORIES
        })
    );
}

#[test]
fn the_nearer_file_wins_and_a_root_ends_the_search() {
    // The specification's "File Processing" (index.rst:209-228).
    let near = read_file("[*.rs]\nindent_size = 4\n[*]\nend_of_line = lf\n");
    let middle = read_file("root = true\n[*]\nindent_size = 2\ncharset = utf-8\n");
    let far = read_file("[*]\nmax_line_length = 80\n");
    let document = Path::new("/a/b/c/main.rs");
    let found = properties(
        document,
        &[
            (Path::new("/a/b/c/.editorconfig"), &near),
            (Path::new("/a/b/.editorconfig"), &middle),
            (Path::new("/a/.editorconfig"), &far),
        ],
        &AtomicBool::new(false),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(
        printed(&found, &[&near, &middle, &far]),
        "charset=utf-8 | end_of_line=lf | indent_size=4 | tab_width=4"
    );
    let unset = read_file("[*]\nindent_size = UNSET\n");
    let found = properties(
        document,
        &[
            (Path::new("/a/b/c/.editorconfig"), &unset),
            (Path::new("/a/b/.editorconfig"), &middle),
        ],
        &AtomicBool::new(false),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(found.get("indent_size"), Some("unset"));
    assert_eq!(found.indent_size(), None);
    assert_eq!(found.layer().indent_width, None);
}

#[test]
fn a_glob_with_a_slash_is_matched_from_its_files_directory() {
    // index.rst:190-199, read against the path below each file.
    let file = read_file("[src/*.c]\nanchored = yes\n[*.c]\nanywhere = yes\n");
    let found = properties(
        Path::new("/p/src/a.c"),
        &[(Path::new("/p/.editorconfig"), &file)],
        &AtomicBool::new(false),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(printed(&found, &[&file]), "anchored=yes | anywhere=yes");
    let found = properties(
        Path::new("/p/src/a.c"),
        &[(Path::new("/p/src/.editorconfig"), &file)],
        &AtomicBool::new(false),
    )
    .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(printed(&found, &[&file]), "anywhere=yes");
}

/// A path's characters, each a glob's special one escaped.
fn escaped(path: &str) -> String {
    let mut glob = String::new();
    for character in path.chars() {
        if "*?[]{},\\!-".contains(character) {
            glob.push('\\');
        }
        glob.push(character);
    }
    glob
}

/// Paths of a few parts, of characters a glob treats specially among
/// others.
fn paths() -> impl Strategy<Value = String> {
    prop::collection::vec("[a-c*?\\[\\]{},.!\\\\0-9-]{1,6}", 1..4).prop_map(|parts| parts.join("/"))
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Whatever the text, it is read into a file or refused with an
    /// error, never a panic, and what is read holds to the bounds.
    #[test]
    fn an_editorconfig_text_is_read_or_refused_as_a_whole(text in "(\\[[^\\]\\n]{0,12}\\]|[a-z_ ]{0,6}=[^\\n]{0,8}|[;#][^\\n]{0,4}|[{},*?\\[\\]!/\\\\0-9.-]{0,10})(\\n(\\[[^\\]\\n]{0,12}\\]|[a-z_ ]{0,6}=[^\\n]{0,8}|[;#][^\\n]{0,4}|[{},*?\\[\\]!/\\\\0-9.-]{0,10})){0,12}") {
        if let Ok(file) = read(&text) {
            prop_assert!(file.sections().len() <= MAXIMUM_SECTIONS);
            for section in file.sections() {
                for pair in section.pairs() {
                    prop_assert_eq!(pair.key.to_ascii_lowercase(), pair.key.clone());
                }
            }
            let found = properties(Path::new("/p/a/b.c"), &[(Path::new("/p/.editorconfig"), &file)], &AtomicBool::new(false));
            prop_assert!(found.is_ok());
        }
    }

    /// Any characters at all are read or refused, never a panic.
    #[test]
    fn any_characters_are_read_or_refused(text in any::<String>()) {
        let _ = read(&text);
        let _ = glob::read(&text).map(|glob| glob.matches(&text));
    }

    /// A path whose special characters are escaped is a glob that matches
    /// it, and at any level below where it holds no `/`.
    #[test]
    fn an_escaped_path_matches_itself(path in paths(), above in "[a-z]{1,4}") {
        let glob = glob::read(&escaped(&path))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        prop_assert!(glob.matches(&path));
        prop_assert_eq!(glob.matches(&format!("{above}/{path}")), !path.contains('/'));
        let longer = format!("{path}x");
        prop_assert!(!glob.matches(&longer));
    }

    /// A star stands for any part of a name, a double star for any part
    /// of a path, a question mark for one character but `/`.
    #[test]
    fn wildcards_stand_for_what_they_match(path in paths()) {
        let last = path.rsplit('/').next().unwrap_or_default();
        let parts = path.split('/').count();
        let stars = vec!["*"; parts].join("/");
        let glob = glob::read(&stars).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        prop_assert!(glob.matches(&path));
        let double = glob::read("**").unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        prop_assert!(double.matches(&path));
        let questions = "?".repeat(last.chars().count());
        let glob = glob::read(&questions).unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        prop_assert!(glob.matches(&path));
        let longer = format!("{path}x");
        prop_assert!(!glob.matches(&longer));
    }

    /// A number matches a numeric range exactly where it is within it,
    /// written as an integer is.
    #[test]
    fn a_number_matches_a_range_exactly_within_it(
        low in -1000_i64..1000,
        span in 0_i64..1000,
        number in -3000_i64..3000,
    ) {
        let high = low + span;
        let glob = glob::read(&format!("{{{low}..{high}}}"))
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        prop_assert_eq!(glob.matches(&number.to_string()), (low..=high).contains(&number));
        let padded = format!("0{}", number.abs());
        prop_assert!(!glob.matches(&padded));
    }

    /// Of the files above a document, the nearest's value of a key stands.
    #[test]
    fn the_nearest_files_value_stands(values in prop::collection::vec(prop::option::of(0_u8..10), 1..6)) {
        let depth = values.len();
        let files: Vec<File> = values
            .iter()
            .map(|value| {
                value.map_or_else(File::default, |value| read_file(&format!("[*]\nk = {value}\n")))
            })
            .collect();
        let directories: Vec<PathBuf> = (0..depth)
            .map(|level| PathBuf::from(format!("/{}.editorconfig", "d/".repeat(depth - level))))
            .collect();
        let document = PathBuf::from(format!("/{}file", "d/".repeat(depth)));
        let handed: Vec<(&Path, &File)> =
            directories.iter().map(PathBuf::as_path).zip(&files).collect();
        let found = properties(&document, &handed, &AtomicBool::new(false))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        let nearest = values.iter().flatten().next().map(ToString::to_string);
        prop_assert_eq!(found.get("k").map(ToOwned::to_owned), nearest);
    }
}
