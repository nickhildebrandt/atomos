// SPDX-License-Identifier: GPL-3.0-or-later

//! What the path bar's entry and the command line name: every form upstream's
//! entry and GIO take, each answer of GLib 2.84 (`g_file_parse_name`,
//! `g_filename_from_uri`, `g_filename_to_uri`, read through python-gi) where
//! the port agrees, the port's departures said, and the round trip of a
//! folder through its URI.

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};

use atomos_files_model::location::{
    Error, LONGEST_TEXT, Location, PATH_MAX, lexical, path_of_uri, read, typed, uri,
};
use atomos_files_model::messages;
use atomos_uri::file;
use proptest::prelude::*;

/// The folder a person is in, for the rows.
const CURRENT: &str = "/home/ann/Documents";

/// The person's home folder, for the rows.
const HOME: &str = "/home/ann";

/// What `text` names, read in [`CURRENT`] at [`HOME`].
fn location_of(text: &str) -> Result<Location, Error> {
    read(text, Path::new(CURRENT), Path::new(HOME))
}

/// The folder at `path`.
fn folder_at(path: &str) -> Location {
    Location::Folder(PathBuf::from(path))
}

#[test]
fn paths_are_read_as_upstreams_entry_reads_them() {
    let rows = [
        ("/", folder_at("/")),
        ("/usr/", folder_at("/usr")),
        ("  /usr/share \n", folder_at("/usr/share")),
        ("/a/./b/../c", folder_at("/a/c")),
        ("/a//b/", folder_at("/a/b")),
        ("/..", folder_at("/")),
        ("///x", folder_at("/x")),
        ("Notes", folder_at("/home/ann/Documents/Notes")),
        ("../Music/", folder_at("/home/ann/Music")),
        ("./a b", folder_at("/home/ann/Documents/a b")),
        ("~/", folder_at("/home/ann")),
        ("~/Music/../Videos", folder_at("/home/ann/Videos")),
        ("~//etc", folder_at("/etc")),
        ("~ann/x", folder_at("/home/ann/Documents/~ann/x")),
        ("\u{b}~/x\u{c}", folder_at("/home/ann/x")),
    ];
    for (text, location) in rows {
        assert_eq!(location_of(text), Ok(location), "{text:?}");
    }
}

#[test]
fn a_lone_tilde_is_the_home_folder() {
    // F: upstream's entry resolves "~" against the current folder.
    assert_eq!(location_of("~"), Ok(folder_at("/home/ann")));
}

#[test]
fn two_leading_slashes_are_the_root() {
    // F: GLib keeps "//x" as it is; on Linux it is "/x".
    assert_eq!(location_of("//x"), Ok(folder_at("/x")));
    assert_eq!(location_of("file:////x"), Ok(folder_at("/x")));
}

#[test]
fn the_three_views_are_named_by_their_uris() {
    for (text, location) in [
        ("recent:///", Location::Recent),
        ("recent:", Location::Recent),
        ("Starred://", Location::Starred),
        ("starred:/", Location::Starred),
        ("TRASH:///", Location::Trash),
        ("trash:", Location::Trash),
    ] {
        assert_eq!(location_of(text), Ok(location.clone()), "{text:?}");
        let written = uri(&location).expect("a view's own URI");
        assert_eq!(typed(&location), written);
        assert_eq!(location_of(&written), Ok(location));
    }
    // A folder is typed as its path, a relative one too, which has no URI.
    for path in ["/home/ann/a=b c", "relative"] {
        assert_eq!(typed(&folder_at(path)), path);
    }
    assert!(matches!(
        location_of("trash:///old"),
        Err(Error::Malformed { .. })
    ));
}

#[test]
fn file_uris_are_decoded_as_glib_decodes_them() {
    let rows = [
        ("file:///", folder_at("/")),
        ("file:///a%20b/%C3%A9", folder_at("/a b/\u{e9}")),
        ("FILE:///x", folder_at("/x")),
        ("file://localhost/a", folder_at("/a")),
        ("File://LOCALHOST/x", folder_at("/x")),
        ("file:/a", folder_at("/a")),
        ("file:///a#x", folder_at("/a")),
        ("file:///a?b", folder_at("/a")),
        ("file:///a b", folder_at("/a b")),
        ("file:///a%25", folder_at("/a%")),
        ("file:///a/../b", folder_at("/b")),
    ];
    for (text, location) in rows {
        assert_eq!(location_of(text), Ok(location), "{text:?}");
    }
    let bytes = path_of_uri("file:///a%C3").unwrap_or_else(|error| {
        panic!("{}", atomos_error::said(&error));
    });
    assert_eq!(bytes.as_os_str(), OsStr::from_bytes(b"/a\xc3"));
}

#[test]
fn malformed_file_uris_are_refused() {
    for text in [
        "file:///a%2Fb",
        "file:///a%2fb",
        "file:///a%00b",
        "file:///a%zz",
        "file:///a%4",
        "file:///a%+1",
        "file://",
        "file://localhost",
        "file:a",
    ] {
        assert!(
            matches!(location_of(text), Err(Error::File(_))),
            "{text:?} is refused"
        );
    }
    assert_eq!(
        path_of_uri("http://x/"),
        Err(Error::File(file::Error::Scheme { offset: 0 }))
    );
    // A zero byte, which no C string holds, unescaped or in a query: the
    // fuzz target read_starred's crashes (2026-12-21).
    for uri in [
        "file:///a\0b",
        "file:/a\0",
        "file://localhost/\0",
        "file:///a?\0",
    ] {
        assert_eq!(path_of_uri(uri), Err(Error::Zero), "{uri:?}");
    }
    assert_eq!(
        path_of_uri("fil\u{e9}:/x"),
        Err(Error::File(file::Error::Scheme { offset: 3 }))
    );
    assert_eq!(
        location_of("file://server/share"),
        Err(Error::Host {
            host: "server".to_owned()
        })
    );
}

#[test]
fn other_schemes_name_nothing_files_opens() {
    assert_eq!(
        location_of("sftp://host/x"),
        Err(Error::Scheme {
            scheme: "sftp".to_owned()
        })
    );
    // GLib's g_uri_peek_scheme takes "notes:2026" for a URI, as here.
    assert_eq!(
        location_of("Notes+1.2-3:x"),
        Err(Error::Scheme {
            scheme: "notes+1.2-3".to_owned()
        })
    );
    // Neither is a scheme: one starts with a digit, one holds an underscore.
    assert_eq!(
        location_of("2026:x"),
        Ok(folder_at("/home/ann/Documents/2026:x"))
    );
    assert_eq!(
        location_of("a_b:x"),
        Ok(folder_at("/home/ann/Documents/a_b:x"))
    );
    assert_eq!(location_of(":x"), Ok(folder_at("/home/ann/Documents/:x")));
}

#[test]
fn empty_overlong_and_zero_texts_are_refused() {
    assert_eq!(location_of(""), Err(Error::Empty));
    assert_eq!(location_of(" \t\r\n"), Err(Error::Empty));
    assert_eq!(location_of("/a\0b"), Err(Error::Zero));
    assert_eq!(
        location_of(&"a".repeat(LONGEST_TEXT + 1)),
        Err(Error::TooLong)
    );
    let long = format!("/{}", "a".repeat(PATH_MAX - 1));
    assert_eq!(location_of(&long), Err(Error::TooLong));
    assert_eq!(
        location_of(&long[..PATH_MAX - 1]),
        Ok(folder_at(&long[..PATH_MAX - 1]))
    );
    let escaped = format!("file:///{}", "%41".repeat(PATH_MAX));
    assert_eq!(location_of(&escaped), Err(Error::TooLong));
}

#[test]
fn each_refusal_says_upstreams_words() {
    assert_eq!(Error::Empty.text(), None);
    let scheme = Error::Scheme {
        scheme: "smb".to_owned(),
    };
    let said = scheme.text().unwrap_or_else(|| panic!("a scheme is said"));
    assert_eq!(said.message, messages::UNSUPPORTED_SCHEME);
    assert_eq!(
        said.to_string(),
        "\u{201c}smb\u{201d} locations are not supported."
    );
    for error in [
        Error::Zero,
        Error::TooLong,
        Error::Host {
            host: "h".to_owned(),
        },
        Error::Malformed { why: "x" },
        Error::File(file::Error::Scheme { offset: 0 }),
    ] {
        assert_eq!(
            error.text().map(|text| text.message),
            Some(messages::UNHANDLED_LOCATION),
            "{}",
            atomos_error::said(&error)
        );
        assert_ne!(error.to_string(), "");
    }
}

#[test]
fn a_folder_is_written_as_glib_escapes_it() {
    // GLib 2.84's g_filename_to_uri of every printable ASCII character.
    let printable: String = (32u8..127)
        .filter(|byte| *byte != b'/')
        .map(char::from)
        .collect();
    let folder = |path: PathBuf| uri(&Location::Folder(path)).expect("an absolute folder");
    assert_eq!(
        folder(Path::new("/").join(&printable)),
        "file:///%20!%22%23$%25&'()*+,-.0123456789:%3B%3C=%3E%3F@ABCDEFGHIJKLMNOPQRSTUVWXYZ%5B%5C%5D%5E_%60abcdefghijklmnopqrstuvwxyz%7B%7C%7D~"
    );
    assert_eq!(folder(PathBuf::from("/a/\u{e9} b")), "file:///a/%C3%A9%20b");
    assert_eq!(
        folder(PathBuf::from(OsStr::from_bytes(b"/\xff"))),
        "file:///%FF"
    );
    // g_filename_to_uri refuses a relative path: it names no folder of
    // its own.
    assert_eq!(
        uri(&Location::Folder(PathBuf::from("relative"))),
        Err(file::NotAbsolute)
    );
}

#[test]
fn lexical_paths_never_rise_above_the_root() {
    assert_eq!(lexical(Path::new("")), Path::new("/"));
    assert_eq!(lexical(Path::new("../../x/./y/")), Path::new("/x/y"));
    assert_eq!(lexical(Path::new("a/b/..")), Path::new("/a"));
}

/// A lexical, absolute path of a few components, any bytes but a slash and
/// a zero in them.
fn a_folder_path() -> impl Strategy<Value = PathBuf> {
    proptest::collection::vec(
        proptest::collection::vec(1u8..=255, 1..6).prop_filter_map("a component", |bytes| {
            let bytes: Vec<u8> = bytes.into_iter().filter(|byte| *byte != b'/').collect();
            (!bytes.is_empty() && bytes != b"." && bytes != b"..").then_some(bytes)
        }),
        0..5,
    )
    .prop_map(|components| {
        let mut path = PathBuf::from("/");
        for component in components {
            path.push(OsStr::from_bytes(&component));
        }
        path
    })
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn a_folders_uri_reads_back_as_the_folder(path in a_folder_path()) {
        let location = Location::Folder(path);
        let written = uri(&location).expect("an absolute folder");
        prop_assert_eq!(location_of(&written), Ok(location));
    }

    #[test]
    fn any_text_reads_to_an_absolute_lexical_folder_or_a_refusal(text in any::<String>()) {
        if let Ok(Location::Folder(path)) = location_of(&text) {
            prop_assert!(path.is_absolute());
            prop_assert_eq!(lexical(&path), path.clone());
            prop_assert!(path.as_os_str().len() < PATH_MAX);
        }
    }
}
