// SPDX-License-Identifier: GPL-3.0-or-later

//! An app started with files: the command lines an `Exec` key makes, each
//! row the arguments GLib 2.84 handed a program for the same key and files
//! (`g_desktop_app_info_launch_uris`, read through python-gi on Debian 13,
//! 2026-12-21), the key's checks and bounds, and the unit's name.

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

use atomos_files_model::launch::{
    Error, LONGEST_COMMAND_LINE, LONGEST_EXEC, MOST_ARGUMENTS, Target, command_line, read,
    unit_name,
};
use proptest::prelude::*;

/// The program of every row.
const PROGRAM: &str = "/usr/bin/app";

/// The targets of `paths`, each with its `file:` URI.
fn targets_of(paths: &[(PathBuf, String)]) -> Vec<Target<'_>> {
    paths
        .iter()
        .map(|(path, uri)| Target { path, uri })
        .collect()
}

/// The paths and URIs of `paths`.
fn files(paths: &[&str]) -> Vec<(PathBuf, String)> {
    paths
        .iter()
        .map(|path| {
            let path = PathBuf::from(path);
            let uri = atomos_files_model::location::file_uri(&path);
            (path, uri)
        })
        .collect()
}

/// The command lines `exec` (after the program) makes for `paths`, for the
/// app "App" with the icon "ic", its desktop file unknown, each line
/// without the program.
fn lines(exec: &str, paths: &[&str]) -> Vec<Vec<String>> {
    let files = files(paths);
    command_line(
        &format!("{PROGRAM}{exec}"),
        &targets_of(&files),
        "App",
        Some("ic"),
        None,
    )
    .unwrap_or_else(|error| panic!("{exec:?}: {}", atomos_journal::said(&error)))
    .into_iter()
    .map(|line| {
        assert_eq!(line[0], PROGRAM);
        line[1..].to_vec()
    })
    .collect()
}

/// A key after the program, the files, and the lines GLib made.
type Row = (
    &'static str,
    &'static [&'static str],
    &'static [&'static [&'static str]],
);

#[test]
fn every_row_makes_the_lines_glib_makes() {
    let rows: [Row; 21] = [
        ("", &["/a/b c", "/d"], &[&["/a/b c"], &["/d"]]),
        (" %f", &["/a/b c", "/d"], &[&["/a/b c"], &["/d"]]),
        (" %F", &["/a/b c", "/d"], &[&["/a/b c", "/d"]]),
        (" %f %f", &["/a", "/b", "/c"], &[&["/a", "/b"], &["/c"]]),
        (" --x=%f", &["/a"], &[&["--x=/a"]]),
        (" --x=%F", &["/a", "/b"], &[&["--x=/a", "/b"]]),
        (" \"q %f\"", &["/it's"], &[&["q '/it'\\''s'"]]),
        (
            " %u %c %k %i %% %d %z",
            &["/a"],
            &[&["/a", "App", "--icon", "ic", "%"]],
        ),
        (" %f", &[], &[&[]]),
        (
            " 'a b' \"c\\$d\" e\\ f #g h",
            &["/p"],
            &[&["a b", "c$d", "e f"]],
        ),
        (
            " \"a\\\"b\" a\"b\"c '' \"\" x",
            &["/p"],
            &[&["a\"b", "abc", "", "", "x", "/p"]],
        ),
        (" \"a\\zb\"", &["/p"], &[&["a\\zb", "/p"]]),
        (" a#b", &["/p"], &[&["a#b", "/p"]]),
        (" %", &["/p"], &[&["%", "/p"]]),
        (" a%", &["/p"], &[&["a%", "/p"]]),
        (" %F%F", &["/p"], &[&["/p"]]),
        (" \"%%\"", &["/p"], &[&["%", "/p"]]),
        (" '%f'", &["/p"], &[&["/p"]]),
        (" # c", &["/p"], &[&[]]),
        (" a\tb", &["/p"], &[&["a", "b", "/p"]]),
        (" $x `y` *", &["/p"], &[&["$x", "`y`", "*", "/p"]]),
    ];
    for (exec, paths, expected) in rows {
        let expected: Vec<Vec<String>> = expected
            .iter()
            .map(|line| line.iter().map(|word| (*word).to_owned()).collect())
            .collect();
        assert_eq!(lines(exec, paths), expected, "{exec:?} with {paths:?}");
    }
}

#[test]
fn a_uri_is_handed_on_only_where_it_has_a_fragment() {
    let path = PathBuf::from("/a#b");
    let targets = [Target {
        path: &path,
        uri: "file:///a#b",
    }];
    let made = command_line("app %u %U", &targets, "App", None, None)
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    assert_eq!(made, [["app", "file:///a#b"]]);
    let made = command_line("app %f", &targets, "App", None, None)
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    assert_eq!(made, [["app", "/a#b"]]);
}

#[test]
fn the_icon_and_the_desktop_file_are_handed_where_known() {
    let desktop = Path::new("/usr/share/applications/app's.desktop");
    let made = command_line("app %i %k %c", &[], "", None, Some(desktop))
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    assert_eq!(made, [["app", "/usr/share/applications/app's.desktop", ""]]);
    let made = command_line("app %i", &[], "App", Some(""), None)
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    assert_eq!(made, [["app", "--icon", ""]]);
}

#[test]
fn a_backslash_and_a_newline_join_and_a_newline_separates() {
    let made = command_line("app a\\\nb \"c\\\nd\" e\nf", &[], "App", None, None)
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    assert_eq!(made, [["app", "ab", "c\nd", "e", "f"]]);
    let made = command_line("app\n#comment\nnext", &[], "App", None, None)
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    assert_eq!(made, [["app", "next"]]);
}

#[test]
fn a_key_that_does_not_split_into_words_is_refused() {
    for (exec, error) in [
        ("app \"unterminated", "inside quotes"),
        ("app 'open", "inside quotes"),
        ("app \"end\\", "inside quotes"),
        ("app \\", "after a backslash"),
    ] {
        let Err(Error::Quoting { why }) = read(exec) else {
            panic!("{exec:?} is refused");
        };
        assert!(why.contains(error), "{exec:?}: {why}");
    }
    for exec in ["", "   ", "# only a comment", "''x"] {
        let result = read(exec);
        assert_eq!(result.is_err(), exec != "''x", "{exec:?}");
    }
    assert_eq!(read(""), Err(Error::Empty));
    assert_eq!(read(&"a".repeat(LONGEST_EXEC + 1)), Err(Error::TooLong));
    let exec = read("%f").unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    assert_eq!(
        exec.command_lines(&[], "App", None, None),
        Err(Error::Empty)
    );
}

#[test]
fn a_value_that_breaks_its_quotes_open_is_refused() {
    let path = PathBuf::from("/a\"b");
    let targets = [Target {
        path: &path,
        uri: "file:///a%22b",
    }];
    assert!(matches!(
        command_line("app \"%f\"", &targets, "App", None, None),
        Err(Error::Quoting { .. })
    ));
}

#[test]
fn a_path_that_is_not_text_cannot_be_handed_on() {
    let path = PathBuf::from(OsStr::from_bytes(b"/caf\xe9"));
    let targets = [Target {
        path: &path,
        uri: "file:///caf%E9",
    }];
    let Err(Error::NotText { path: shown }) = command_line("app %f", &targets, "App", None, None)
    else {
        panic!("a path of other bytes is refused");
    };
    assert_eq!(shown, "/caf\u{fffd}");
    assert!(matches!(
        command_line("app %k", &[], "App", None, Some(&path)),
        Err(Error::NotText { .. })
    ));
}

#[test]
fn a_line_past_its_bounds_is_refused() {
    let long = PathBuf::from(format!("/{}", "a".repeat(LONGEST_COMMAND_LINE)));
    let targets = [Target {
        path: &long,
        uri: "file:///",
    }];
    assert_eq!(
        command_line("app %f", &targets, "App", None, None),
        Err(Error::TooLong)
    );
    let half = PathBuf::from(format!("/{}", "a".repeat(LONGEST_COMMAND_LINE / 2)));
    let targets = [
        Target {
            path: &half,
            uri: "file:///",
        },
        Target {
            path: &half,
            uri: "file:///",
        },
    ];
    assert_eq!(
        command_line("app %F", &targets, "App", None, None),
        Err(Error::TooLong)
    );
    let many = PathBuf::from("/x");
    let targets: Vec<Target<'_>> = (0..MOST_ARGUMENTS)
        .map(|_| Target {
            path: &many,
            uri: "file:///x",
        })
        .collect();
    assert_eq!(
        command_line("app %F", &targets, "App", None, None),
        Err(Error::TooLong)
    );
    let fitting = &targets[..MOST_ARGUMENTS - 1];
    let made = command_line("app %F", fitting, "App", None, None)
        .unwrap_or_else(|error| panic!("{}", atomos_journal::said(&error)));
    assert_eq!(made[0].len(), MOST_ARGUMENTS);
    let words = "a ".repeat(LONGEST_EXEC / 2);
    assert_eq!(
        command_line(&words, &[], "App", None, None).map(|made| made[0].len()),
        Ok(LONGEST_EXEC / 2)
    );
    assert_ne!(Error::TooLong.to_string(), "");
}

#[test]
fn a_unit_is_named_as_systemd_names_an_apps_service() {
    assert_eq!(
        unit_name("de.ts13.atomos.TextEditor", 0x1f),
        "app-atomos-de.ts13.atomos.TextEditor@1f.service"
    );
    assert_eq!(
        unit_name("firefox-esr", 7),
        "app-atomos-firefox\\x2desr@7.service"
    );
    assert_eq!(
        unit_name(".x/y z\u{e9}:_", u64::MAX),
        "app-atomos-\\x2ex-y\\x20z\\xc3\\xa9:_@ffffffffffffffff.service"
    );
    assert_eq!(unit_name("a.b", 1), "app-atomos-a.b@1.service");
    let long = unit_name(&"-".repeat(100), u64::MAX);
    assert!(long.len() <= 255, "{}", long.len());
    assert!(long.ends_with("\\x2d@ffffffffffffffff.service"), "{long}");
    assert_eq!(unit_name(&"a".repeat(300), 1).len(), 255);
}

proptest! {
    #[test]
    fn any_key_makes_bounded_lines_or_a_refusal(
        exec in "[a-z %fFuUick'\"\\\\#\n\t$]{0,40}",
        count in 0usize..4,
    ) {
        let paths: Vec<(PathBuf, String)> = (0..count)
            .map(|index| (PathBuf::from(format!("/f{index}")), format!("file:///f{index}")))
            .collect();
        let targets = targets_of(&paths);
        if let Ok(made) = command_line(&exec, &targets, "App", Some("ic"), None) {
            prop_assert!(!made.is_empty());
            prop_assert!(made.len() <= count.max(1));
            for line in &made {
                prop_assert!(!line.is_empty());
                prop_assert!(line.len() <= MOST_ARGUMENTS);
            }
        }
    }

    #[test]
    fn a_unit_name_is_never_longer_than_systemd_takes(application in "\\PC{0,300}", instance in any::<u64>()) {
        let name = unit_name(&application, instance);
        prop_assert!(name.len() <= 255);
        prop_assert!(name.starts_with("app-atomos-"));
        prop_assert!(name.is_ascii());
    }
}
