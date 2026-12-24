// SPDX-License-Identifier: GPL-3.0-or-later

//! A name a person types for a rename or a new folder: upstream's
//! validator's rules in their order, its exact messages, the part a rename
//! selects, and upstream's own extension rows in
//! tests/fixtures/naming/extensions.tsv.

use atomos_files_model::messages;
use atomos_files_model::naming::{LONGEST, Subject, Verdict, extension_start, judge, stem};
use proptest::prelude::*;

/// Upstream's extension rows, and the port's.
const EXTENSIONS: &str = include_str!("fixtures/naming/extensions.tsv");

/// No entry of the folder has any name.
fn nothing_taken(_: &str) -> Option<Subject> {
    None
}

/// The verdict on `typed` for a file, nothing taken.
fn on_a_file(typed: &str) -> Verdict {
    judge(typed, Subject::File, &nothing_taken)
}

/// The verdict on `typed` for a folder, nothing taken.
fn on_a_folder(typed: &str) -> Verdict {
    judge(typed, Subject::Folder, &nothing_taken)
}

#[test]
fn every_extension_row_starts_where_recorded() {
    let mut rows = 0;
    for (index, line) in EXTENSIONS.lines().enumerate() {
        if line.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = line.split('\t').collect();
        let [name, extension, source] = fields[..] else {
            panic!("line {} has three fields", index + 1);
        };
        assert_eq!(
            &name[extension_start(name)..],
            extension,
            "line {} ({source}): {name:?}",
            index + 1
        );
        rows += 1;
    }
    assert!(rows >= 20, "the table holds its rows");
}

#[test]
fn an_empty_name_is_refused_without_a_word() {
    for typed in ["", "   ", "\t\u{3000}\n", "\0abc"] {
        let verdict = on_a_file(typed);
        assert_eq!(verdict.name, "", "{typed:?}");
        assert_eq!((verdict.error, verdict.warning), (None, None));
        assert!(!verdict.acceptable());
    }
}

#[test]
fn white_space_around_a_name_is_stripped_as_glib_counts_it() {
    assert_eq!(on_a_file("  notes.txt \t").name, "notes.txt");
    assert_eq!(on_a_file("\u{3000}a\u{2029}").name, "a");
    // GLib's g_unichar_isspace counts neither a vertical tab nor U+0085.
    assert_eq!(on_a_file("\u{b}a\u{85}").name, "\u{b}a\u{85}");
    // A zero character ends the name, as it ends a C string.
    assert_eq!(on_a_file("a b\0c").name, "a b");
}

#[test]
fn a_slash_is_refused_in_the_subjects_words() {
    assert_eq!(on_a_file("a/b").error, Some(messages::FILE_SLASH));
    assert_eq!(on_a_folder("/").error, Some(messages::FOLDER_SLASH));
    assert!(!on_a_folder("a/b").acceptable());
}

#[test]
fn dots_alone_are_refused_before_any_other_check() {
    let taken = |_: &str| Some(Subject::Folder);
    for typed in [".", "..", " .. "] {
        let verdict = judge(typed, Subject::File, &taken);
        assert_eq!(verdict.error, Some(messages::FILE_DOTS), "{typed:?}");
        assert_eq!(verdict.warning, None, "no hidden warning for {typed:?}");
        assert_eq!(on_a_folder(typed).error, Some(messages::FOLDER_DOTS));
    }
    assert_eq!(on_a_file("...").error, None);
}

#[test]
fn a_name_longer_than_name_max_bytes_is_refused() {
    assert_eq!(on_a_file(&"a".repeat(LONGEST)).error, None);
    assert_eq!(
        on_a_file(&"a".repeat(LONGEST + 1)).error,
        Some(messages::FILE_TOO_LONG)
    );
    // Bytes, not characters: 128 two-byte letters are 256 bytes.
    assert_eq!(
        on_a_folder(&"\u{e9}".repeat(128)).error,
        Some(messages::FOLDER_TOO_LONG)
    );
    assert_eq!(on_a_folder(&"\u{e9}".repeat(127)).error, None);
}

#[test]
fn a_leading_dot_is_taken_with_a_warning() {
    let verdict = on_a_file(".profile");
    assert_eq!(verdict.error, None);
    assert_eq!(verdict.warning, Some(messages::FILE_HIDDEN));
    assert!(verdict.acceptable());
    assert_eq!(on_a_folder(".cache").warning, Some(messages::FOLDER_HIDDEN));
    assert_eq!(on_a_file("a.profile").warning, None);
}

#[test]
fn a_taken_name_is_refused_in_the_existing_entrys_words() {
    let folder_there = |name: &str| (name == "Music").then_some(Subject::Folder);
    let file_there = |name: &str| (name == "Music").then_some(Subject::File);
    // A folder named as an existing folder, and a file named as one.
    assert_eq!(
        judge("Music", Subject::Folder, &folder_there).error,
        Some(messages::FOLDER_EXISTS)
    );
    assert_eq!(
        judge(" Music ", Subject::File, &folder_there).error,
        Some(messages::FOLDER_EXISTS)
    );
    assert_eq!(
        judge("Music", Subject::Folder, &file_there).error,
        Some(messages::FILE_EXISTS)
    );
    assert!(!judge("Music", Subject::File, &file_there).acceptable());
    assert!(judge("music", Subject::File, &file_there).acceptable());
}

#[test]
fn a_taken_hidden_name_carries_both_messages() {
    let taken = |_: &str| Some(Subject::File);
    let verdict = judge(".x", Subject::File, &taken);
    assert_eq!(verdict.error, Some(messages::FILE_EXISTS));
    assert_eq!(verdict.warning, Some(messages::FILE_HIDDEN));
}

#[test]
fn an_invalid_name_is_never_asked_after() {
    let asked = std::cell::Cell::new(false);
    let taken = |_: &str| {
        asked.set(true);
        None
    };
    for typed in ["", "a/b", ".", &"x".repeat(300)] {
        let _ = judge(typed, Subject::File, &taken);
    }
    assert!(!asked.get(), "the folder is asked only of a valid name");
    let _ = judge("ok", Subject::File, &taken);
    assert!(asked.get());
}

#[test]
fn a_rename_selects_a_files_stem_and_a_folders_whole_name() {
    assert_eq!(stem("photo.jpeg", Subject::File), 0..5);
    assert_eq!(stem("backup.tar.xz", Subject::File), 0..6);
    assert_eq!(stem(".bashrc", Subject::File), 0..7);
    assert_eq!(stem("notes", Subject::File), 0..5);
    assert_eq!(stem("photos.2026", Subject::Folder), 0..11);
    assert_eq!(stem("\u{e9}t\u{e9}.txt", Subject::File), 0..5);
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn judging_any_text_keeps_the_verdict_coherent(typed in any::<String>(), folder in any::<bool>()) {
        let subject = if folder { Subject::Folder } else { Subject::File };
        let verdict = judge(&typed, subject, &|name: &str| name.len().is_multiple_of(2).then_some(Subject::File));
        prop_assert!(typed.contains(verdict.name.as_str()));
        prop_assert!(!verdict.name.contains('\0'));
        prop_assert_eq!(verdict.acceptable(), !verdict.name.is_empty() && verdict.error.is_none());
        if let Some(error) = verdict.error {
            prop_assert!(messages::all().contains(&error));
        }
        if let Some(warning) = verdict.warning {
            prop_assert!(verdict.name.starts_with('.'));
            prop_assert!(messages::all().contains(&warning));
        }
    }

    #[test]
    fn a_stem_is_a_character_range_from_the_start(name in any::<String>(), folder in any::<bool>()) {
        let subject = if folder { Subject::Folder } else { Subject::File };
        let range = stem(&name, subject);
        prop_assert_eq!(range.start, 0);
        prop_assert!(range.end <= name.len());
        prop_assert!(name.is_char_boundary(range.end));
        if !name.is_empty() {
            prop_assert!(range.end > 0, "a name's first character is always selected");
        }
    }
}
