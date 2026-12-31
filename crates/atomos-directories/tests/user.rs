// SPDX-License-Identifier: Apache-2.0

//! The user directories: `user-dirs.dirs` files as xdg-user-dirs-update
//! writes them and as a person edits them, laid out by hand; every way a
//! line is refused; files drawn at random, written as the format writes
//! them and read back; and the shell, which the format is made for, as
//! the reference every line read is held to.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::os::unix::ffi::{OsStrExt as _, OsStringExt as _};
use std::path::{Path, PathBuf};

use atomos_directories::user::{self, BOUND, Directory, Malformed, Paths, Refusal};
use atomos_directories::{Base, Directories, Error, Variable};
use proptest::prelude::*;

/// The home every test reads `$HOME` as.
const HOME: &str = "/home/ada";

/// The fixture `name`, laid out by hand.
fn fixture(name: &str) -> Vec<u8> {
    let path = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/user-directories")
        .join(name);
    std::fs::read(&path)
        .unwrap_or_else(|error| panic!("{}: {}", path.display(), atomos_error::said(&error)))
}

/// `text` read with [`HOME`] as the home.
fn read(text: &[u8]) -> Paths {
    user::read(text, Path::new(HOME))
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// Every directory's path in `paths`, in [`Directory::ALL`]'s order.
fn all(paths: &Paths) -> Vec<Option<PathBuf>> {
    Directory::ALL
        .map(|directory| paths.get(directory).map(Path::to_path_buf))
        .to_vec()
}

/// The paths `expected` names in [`Directory::ALL`]'s order.
fn named(expected: [Option<&str>; 8]) -> Vec<Option<PathBuf>> {
    expected.map(|path| path.map(PathBuf::from)).to_vec()
}

/// The file xdg-user-dirs-update writes, in English and in German, names
/// each of the eight directories beneath the home.
///
/// Verifies: REQ-DIRECTORIES-5. Technique: partition. Oracle: specification.
#[test]
fn the_file_xdg_user_dirs_update_writes_names_every_directory_beneath_the_home() {
    let english = read(&fixture("english"));
    assert_eq!(
        all(&english),
        named([
            Some("/home/ada/Desktop"),
            Some("/home/ada/Downloads"),
            Some("/home/ada/Templates"),
            Some("/home/ada/Public"),
            Some("/home/ada/Documents"),
            Some("/home/ada/Music"),
            Some("/home/ada/Pictures"),
            Some("/home/ada/Videos"),
        ])
    );
    assert_eq!(english.refusals(), []);
    let german = read(&fixture("german"));
    assert_eq!(
        all(&german),
        named([
            Some("/home/ada/Schreibtisch"),
            Some("/home/ada/Downloads"),
            Some("/home/ada/Vorlagen"),
            Some("/home/ada/Oeffentlich"),
            Some("/home/ada/Dokumente"),
            Some("/home/ada/Musik"),
            Some("/home/ada/Bilder"),
            Some("/home/ada/Videos"),
        ])
    );
    assert_eq!(german.refusals(), []);
}

/// A file edited by hand is read as the shell sources it: an absolute
/// directory, the shell's escapes in double quotes, a directory set to
/// the home, the later of two lines, indentation and comments after a
/// value, slashes at either end of a path.
///
/// Verifies: REQ-DIRECTORIES-5. Technique: partition. Oracle: specification.
#[test]
fn a_file_edited_by_hand_is_read_as_the_shell_sources_it() {
    let edited = read(&fixture("edited"));
    assert_eq!(
        all(&edited),
        named([
            Some("/home/ada/Desktop"),
            Some("/srv/downloads of ada"),
            Some("/home/ada"),
            Some("/home/ada"),
            Some("/home/ada/Papers \"2026\""),
            Some("/home/ada/Music $ `tracks` \\ back\\slash"),
            Some("/home/ada/Pictures"),
            Some("/"),
        ])
    );
    assert_eq!(edited.refusals(), []);
}

/// Every line the format does not hold is refused by its number and the
/// reason, and the lines around it are read.
///
/// Verifies: REQ-DIRECTORIES-6. Technique: partition, syntax. Oracle: specification.
#[test]
fn every_line_the_format_does_not_hold_is_refused_by_its_number_and_why() {
    let malformed = read(&fixture("malformed"));
    assert_eq!(
        all(&malformed),
        named([
            Some("/home/ada/Desktop"),
            None,
            None,
            None,
            None,
            Some("/home/ada/Music"),
            None,
            // Named before its two refused lines, and kept through them.
            Some("/home/ada/Videos"),
        ])
    );
    let refused = |line, fault| Refusal { line, fault };
    assert_eq!(
        malformed.refusals(),
        [
            refused(5, Malformed::Statement),
            refused(7, Malformed::Statement),
            refused(9, Malformed::Unknown("PROJECTS".to_owned())),
            refused(11, Malformed::Statement),
            refused(13, Malformed::Unquoted),
            refused(15, Malformed::Unquoted),
            refused(17, Malformed::Unterminated),
            refused(19, Malformed::Expansion),
            refused(21, Malformed::Expansion),
            refused(23, Malformed::Expansion),
            refused(25, Malformed::Expansion),
            refused(27, Malformed::Relative),
            refused(29, Malformed::Relative),
            refused(34, Malformed::Trailing),
            refused(36, Malformed::Trailing),
        ]
    );
    // A NUL, which no path holds, and an escape at the line's end, which
    // the shell would join to the next line.
    let other = read(b"XDG_MUSIC_DIR=\"/a\0b\"\nXDG_VIDEOS_DIR=\"/a\\\nXDG__DIR=\"/a\"\n");
    assert_eq!(
        other.refusals(),
        [
            refused(1, Malformed::Nul),
            refused(2, Malformed::Unterminated),
            refused(3, Malformed::Statement),
        ]
    );
    assert_eq!(all(&other), named([None; 8]));
}

/// A refusal says its line and why, each once.
///
/// Verifies: REQ-DIRECTORIES-6. Technique: partition. Oracle: specification.
#[test]
fn a_refusal_says_its_line_and_why() {
    let said = |fault| atomos_error::said(&Refusal { line: 9, fault });
    assert_eq!(
        said(Malformed::Unknown("PROJECTS".to_owned())),
        "line 9 of user-dirs.dirs is refused: it names XDG_PROJECTS_DIR, a directory xdg-user-dirs does not know"
    );
    assert_eq!(
        said(Malformed::Statement),
        "line 9 of user-dirs.dirs is refused: it is no assignment XDG_<NAME>_DIR=\"<value>\""
    );
    assert_eq!(
        said(Malformed::Unquoted),
        "line 9 of user-dirs.dirs is refused: its value is not in double quotes"
    );
    assert_eq!(
        said(Malformed::Unterminated),
        "line 9 of user-dirs.dirs is refused: its value's double quotes are not closed on the line"
    );
    assert_eq!(
        said(Malformed::Expansion),
        "line 9 of user-dirs.dirs is refused: its value asks the shell for an expansion other than a leading $HOME"
    );
    assert_eq!(
        said(Malformed::Relative),
        "line 9 of user-dirs.dirs is refused: its value is neither $HOME, $HOME/<path> nor an absolute path"
    );
    assert_eq!(
        said(Malformed::Trailing),
        "line 9 of user-dirs.dirs is refused: text other than a comment follows its value"
    );
    assert_eq!(
        said(Malformed::Nul),
        "line 9 of user-dirs.dirs is refused: its value holds a NUL byte, which no path holds"
    );
    assert_eq!(
        Directory::ALL.map(Directory::word),
        [
            "DESKTOP",
            "DOWNLOAD",
            "TEMPLATES",
            "PUBLICSHARE",
            "DOCUMENTS",
            "MUSIC",
            "PICTURES",
            "VIDEOS"
        ]
    );
}

/// A file of the bound's length is read, and one a byte longer is refused
/// whole.
///
/// Verifies: REQ-DIRECTORIES-7. Technique: boundary. Oracle: specification.
#[test]
fn a_file_is_read_up_to_its_bound_and_refused_past_it() {
    let line = b"XDG_MUSIC_DIR=\"$HOME/Music\"\n";
    let mut text = vec![b'#'; BOUND - line.len()];
    text[BOUND - line.len() - 1] = b'\n';
    text.extend_from_slice(line);
    assert_eq!(text.len(), BOUND);
    assert_eq!(
        read(&text).get(Directory::Music),
        Some(Path::new("/home/ada/Music"))
    );
    text.push(b'\n');
    let refused = user::read(&text, Path::new(HOME));
    assert_eq!(refused, Err(user::Error::Large));
    assert_eq!(
        atomos_error::said(&user::Error::Large),
        "it is larger than 65536 bytes"
    );
}

/// The person's file is read from their configuration home: none where
/// it is not there, refused where it cannot be read, is no regular file or
/// is too large, and not looked for without a home.
///
/// Verifies: REQ-DIRECTORIES-7. Technique: partition, fault-injection. Oracle: specification.
#[test]
fn the_person_s_file_is_read_from_the_configuration_home() {
    let root = tempfile::TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    let config = root.path().join("config");
    std::fs::create_dir(&config).expect("the configuration home");
    let directories = Directories::of(|variable| match variable {
        Variable::Home => Some(OsString::from(HOME)),
        Variable::ConfigHome => Some(config.clone().into_os_string()),
        _ => None,
    });
    // Not there: no directory is named.
    let none = directories
        .user()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(none, Paths::default());
    // There: read, each $HOME the home.
    let file = config.join("user-dirs.dirs");
    std::fs::write(&file, fixture("german")).expect("the file");
    let german = directories
        .user()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(german, read(&fixture("german")));
    // Past the bound: refused whole, naming the file.
    std::fs::write(&file, vec![b'#'; BOUND + 1]).expect("a large file");
    let large = directories.user();
    assert!(
        matches!(&large, Err(Error::Refused { path, source: user::Error::Large }) if *path == file),
        "{large:?}"
    );
    // A directory in its place is no regular file, and is not opened:
    // refused, naming the file.
    std::fs::remove_file(&file).expect("the file removed");
    std::fs::create_dir(&file).expect("a directory in its place");
    let irregular = directories.user();
    assert!(
        matches!(&irregular, Err(Error::Irregular { path }) if *path == file),
        "{irregular:?}"
    );
    assert_eq!(
        irregular
            .map(|_| ())
            .map_err(|error| atomos_error::said(&error)),
        Err(format!("{file:?} is no regular file"))
    );
    // A configuration home that is a file: the file below it cannot be
    // looked at, and that is said.
    let blocked = Directories::of(|variable| match variable {
        Variable::Home => Some(OsString::from(HOME)),
        Variable::ConfigHome => Some(file.join("user-dirs.dirs").into_os_string()),
        _ => None,
    });
    std::fs::remove_dir(&file).expect("the directory removed");
    std::fs::write(&file, b"").expect("a file in the configuration home's place");
    let opened = blocked.user();
    assert_eq!(
        opened
            .map(|_| ())
            .map_err(|error| atomos_error::said(&error)),
        Err(format!(
            "{:?} could not be read: Not a directory (os error 20)",
            file.join("user-dirs.dirs").join("user-dirs.dirs")
        ))
    );
    // No home to expand $HOME to: nothing is looked for.
    let homeless = Directories::of(|variable| match variable {
        Variable::ConfigHome => Some(config.clone().into_os_string()),
        _ => None,
    });
    assert!(matches!(
        homeless.user(),
        Err(Error::NotAbsolute(Variable::Home))
    ));
    // Neither: no configuration home is known.
    assert!(matches!(
        Directories::of(|_| None).user(),
        Err(Error::Homeless(Base::Config))
    ));
}

/// What xdg-user-dirs-update writes for `paths`: each beneath `home` as
/// `$HOME/<path>`, any other as itself, with the shell's escapes in double
/// quotes (xdg-user-dirs-update.c's `shell_escape`).
fn written(paths: &BTreeMap<Directory, PathBuf>, home: &Path) -> Vec<u8> {
    let mut text = b"# This file is written by xdg-user-dirs-update\n".to_vec();
    for (directory, path) in paths {
        let (prefix, rest) = match path.strip_prefix(home) {
            Ok(beneath) if beneath.as_os_str().is_empty() => ("$HOME", PathBuf::new()),
            Ok(beneath) => ("$HOME/", beneath.to_path_buf()),
            Err(_) => ("", path.clone()),
        };
        text.extend_from_slice(format!("XDG_{}_DIR=\"{prefix}", directory.word()).as_bytes());
        for byte in rest.as_os_str().as_bytes() {
            if matches!(byte, b'$' | b'`' | b'"' | b'\\') {
                text.push(b'\\');
            }
            text.push(*byte);
        }
        text.extend_from_slice(b"\"\n");
    }
    text
}

/// A path's segment: any byte but the NUL, the slash and the newline,
/// which ends a line of the file.
fn segment() -> impl Strategy<Value = Vec<u8>> {
    proptest::collection::vec(
        any::<u8>().prop_filter("a byte a segment holds", |byte| {
            !matches!(byte, 0 | b'/' | b'\n')
        }),
        1..12,
    )
}

/// An absolute path, without a slash at its end.
fn absolute() -> impl Strategy<Value = PathBuf> {
    proptest::collection::vec(segment(), 0..4).prop_map(|segments| {
        let mut bytes = Vec::new();
        for segment in segments {
            bytes.push(b'/');
            bytes.extend(segment);
        }
        if bytes.is_empty() {
            bytes.push(b'/');
        }
        PathBuf::from(OsString::from_vec(bytes))
    })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Any directories, written as xdg-user-dirs-update writes them, read
    /// back as themselves, whatever bytes their paths hold.
    ///
    /// Verifies: REQ-DIRECTORIES-5. Technique: property. Oracle: relation.
    #[test]
    fn any_directories_written_as_the_format_writes_them_read_back(
        paths in proptest::collection::btree_map(
            proptest::sample::select(Directory::ALL.to_vec()),
            prop_oneof![
                absolute(),
                absolute().prop_map(|path| Path::new(HOME).join(path.strip_prefix("/").unwrap_or(&path))),
            ],
            0..9,
        ),
    ) {
        let read = read(&written(&paths, Path::new(HOME)));
        prop_assert_eq!(read.refusals(), []);
        for directory in Directory::ALL {
            prop_assert_eq!(read.get(directory), paths.get(&directory).map(PathBuf::as_path));
        }
    }

    /// Whatever bytes a file holds, it is read, every path read is
    /// absolute and every refusal names a line of the file, in order; a
    /// line put before it moves every refusal one line on and changes no
    /// path.
    ///
    /// Verifies: REQ-DIRECTORIES-6. Technique: property, metamorphic. Oracle: invariant, relation.
    #[test]
    fn any_file_is_read_line_by_line_and_a_line_before_it_moves_only_its_refusals(
        text in proptest::collection::vec(
            prop_oneof![
                any::<u8>(),
                proptest::sample::select(b"\"$\\`# =\n/_XDGIRHOME".to_vec()),
            ],
            0..256,
        ),
        before in proptest::sample::select(vec![&b"\n"[..], b"# a comment\n", b"XDG_DESKTOP_DIR=x\n"]),
    ) {
        let read = read(&text);
        let lines = text.split(|byte| *byte == b'\n').count();
        for directory in Directory::ALL {
            prop_assert!(read.get(directory).is_none_or(Path::is_absolute));
        }
        prop_assert!(read.refusals().windows(2).all(|pair| pair[0].line < pair[1].line));
        prop_assert!(read.refusals().iter().all(|refusal| (1..=lines).contains(&refusal.line)));
        let moved = self::read(&[before, &text].concat());
        prop_assert_eq!(all(&moved), all(&read));
        let refusals: Vec<Refusal> = read
            .refusals()
            .iter()
            .map(|refusal| Refusal { line: refusal.line + 1, fault: refusal.fault.clone() })
            .collect();
        prop_assert_eq!(
            moved.refusals().iter().filter(|refusal| refusal.line > 1).cloned().collect::<Vec<_>>(),
            refusals
        );
    }
}

/// The home the shell is given beside the oracle's files: a path no
/// program is at, so that a line the shell takes for a command starts
/// nothing.
const NOWHERE: &str = "/nonexistent/ada";

/// What the shell does with a file: with no program on its `PATH`, it
/// sources the file with the eight directories unset, ends 3 where the
/// sourcing fails, and says each
/// directory, `s` and its value where set, `u` where not, each ended by a
/// NUL.
const SOURCED: &str = r#"PATH=/nonexistent
unset XDG_DESKTOP_DIR XDG_DOWNLOAD_DIR XDG_TEMPLATES_DIR XDG_PUBLICSHARE_DIR XDG_DOCUMENTS_DIR XDG_MUSIC_DIR XDG_PICTURES_DIR XDG_VIDEOS_DIR
. "$1" || exit 3
for name in DESKTOP DOWNLOAD TEMPLATES PUBLICSHARE DOCUMENTS MUSIC PICTURES VIDEOS; do
  eval "set=\${XDG_${name}_DIR+set} value=\${XDG_${name}_DIR-}"
  if [ "$set" = set ]; then printf 's%s\0' "$value"; else printf 'u\0'; fi
done"#;

/// A line drawn from the pieces of the format and of its mistakes, of
/// characters that make no command the shell could find: letters that
/// name no program, no parenthesis, no back quote, no semicolon, no pipe.
fn lines() -> impl Strategy<Value = Vec<u8>> {
    let names = proptest::sample::select(vec![
        "DESKTOP",
        "DOWNLOAD",
        "TEMPLATES",
        "PUBLICSHARE",
        "DOCUMENTS",
        "MUSIC",
        "PICTURES",
        "VIDEOS",
        "PROJECTS",
        "music",
        "",
    ]);
    let pieces = proptest::collection::vec(
        proptest::sample::select(vec![
            "$HOME", "/", "a", "B", " ", "\t", "\\", "\"", "$", "$a", "#", "'", "\r", "\\\"",
            "\\$", "\\\\",
        ]),
        0..10,
    );
    (
        proptest::sample::select(vec!["", " ", "\t", "export "]),
        names,
        proptest::sample::select(vec!["=", " =", "= "]),
        proptest::sample::select(vec!["\"", "", "'"]),
        pieces,
        proptest::sample::select(vec!["\"", "", "\" # a", "\"#a", "\" B", "\"\r"]),
    )
        .prop_map(|(blank, name, equals, opening, pieces, closing)| {
            format!(
                "{blank}XDG_{name}_DIR{equals}{opening}{}{closing}\n",
                pieces.concat()
            )
            .into_bytes()
        })
}

/// What the shell sources from `line`: each directory's value, in
/// [`Directory::ALL`]'s order, where it set one; none where the sourcing
/// failed.
fn sourced(line: &[u8]) -> Option<Vec<Option<PathBuf>>> {
    let root = tempfile::TempDir::new_in(env!("CARGO_TARGET_TMPDIR")).expect("a directory");
    let file = root.path().join("user-dirs.dirs");
    std::fs::write(&file, line).expect("the file");
    let shell = atomos_testkit_oracles::oracle::pinned("sh")
        .args([
            OsString::from("-c"),
            OsString::from(SOURCED),
            OsString::from("sh"),
            file.into_os_string(),
        ])
        .env("HOME", NOWHERE)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    if !shell.status.success() {
        return None;
    }
    let values: Vec<&[u8]> = shell.stdout.split(|byte| *byte == 0).collect();
    assert_eq!(values.len(), 9, "{shell:?}");
    Some(
        values[..8]
            .iter()
            .map(|value| match value.split_first() {
                Some((b's', path)) => Some(PathBuf::from(std::ffi::OsStr::from_bytes(path))),
                Some((b'u', [])) => None,
                _ => panic!("the shell said {value:?} of a directory"),
            })
            .collect(),
    )
}

/// The oracle itself: the shell sources a line of the format, with its
/// escapes and `$HOME`, refuses a line it cannot parse, and takes a line
/// of another variable without setting a directory.
///
/// Verifies: REQ-DIRECTORIES-5. Technique: partition. Oracle: reference.
#[test]
#[ignore = "an oracle: needs the pinned sh, and the mechanism stage runs it"]
fn the_shell_sources_the_format_and_fails_on_a_broken_line() {
    let mut music = vec![None; 8];
    music[5] = Some(PathBuf::from("/nonexistent/ada/a \"b\" $"));
    assert_eq!(
        sourced(
            br#"XDG_MUSIC_DIR="$HOME/a \"b\" \$"
"#
        ),
        Some(music)
    );
    assert_eq!(sourced(b"XDG_MUSIC_DIR=\"/a\n"), None);
    assert_eq!(sourced(b"XDG_MUSIC_DIR =\"/a\"\n"), None);
    assert_eq!(sourced(b"XDG_PROJECTS_DIR=\"/a\"\n"), Some(vec![None; 8]));
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// A line the shell cannot source is refused, and every directory
    /// read from a line is the value the shell sources from it: what
    /// atomos reads is never wider than the format's own reference.
    ///
    /// Verifies: REQ-DIRECTORIES-5, REQ-DIRECTORIES-6. Technique: differential, syntax. Oracle: reference.
    #[test]
    #[ignore = "an oracle: needs the pinned sh, and the mechanism stage runs it"]
    fn every_line_read_is_what_the_shell_sources_and_none_it_cannot_is_taken(line in lines()) {
        let read = user::read(&line, Path::new(NOWHERE)).expect("a line within the bound");
        let shown = String::from_utf8_lossy(&line).into_owned();
        let Some(sourced) = sourced(&line) else {
            prop_assert!(!read.refusals().is_empty(), "{:?}: the shell failed on it", shown);
            prop_assert_eq!(all(&read), named([None; 8]), "{:?}", shown);
            return Ok(());
        };
        for (directory, value) in Directory::ALL.into_iter().zip(sourced) {
            if let Some(path) = read.get(directory) {
                prop_assert_eq!(Some(path), value.as_deref(), "{:?}", shown);
            }
        }
    }
}
