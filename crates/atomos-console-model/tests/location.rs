// SPDX-License-Identifier: GPL-3.0-or-later

//! The working directory a shell reports (OSC 7): read as one absolute,
//! normalised `file` URI, or refused.

use std::os::unix::ffi::OsStrExt as _;
use std::path::{Component, Path};

use atomos_console_model::location::{Location, MAX_HOST, MAX_LENGTH, Refusal};
use proptest::prelude::*;

#[test]
fn a_shell_s_report_is_its_host_and_its_directory() {
    let location = Location::read("file://laptop/home/anna/Projekte").expect("a location");
    assert_eq!(location.host(), "laptop");
    assert_eq!(location.path(), Path::new("/home/anna/Projekte"));
    // The scheme in any case; the host compared in lower case.
    let shouted = Location::read("FILE://Laptop/tmp").expect("a location");
    assert_eq!(shouted.host(), "laptop");
    assert_eq!(shouted.path(), Path::new("/tmp"));
    // No host at all, as `file:///` writes it.
    let bare = Location::read("file:///").expect("the root");
    assert_eq!(bare.host(), "");
    assert_eq!(bare.path(), Path::new("/"));
    // `localhost`, in any case, is this machine as no host is (RFC 8089
    // section 2): no host is named.
    for local in ["file://localhost/x", "file://LocalHost/x"] {
        let location = Location::read(local).expect("a location");
        assert_eq!(location.host(), "", "{local}");
        assert_eq!(location.path(), Path::new("/x"), "{local}");
    }
}

#[test]
fn escapes_are_decoded_to_the_bytes_of_the_path() {
    let location =
        Location::read("file://host/home/anna/Meine%20Dateien/%C3%84rger").expect("decoded");
    assert_eq!(
        location.path(),
        Path::new("/home/anna/Meine Dateien/\u{c4}rger")
    );
    // A byte that is no UTF-8 is a byte of the path all the same.
    let raw = Location::read("file:///tmp/%FF").expect("decoded");
    assert_eq!(raw.path().as_os_str().as_bytes(), b"/tmp/\xff");
    assert_eq!(raw.abbreviated(Path::new("/home/anna")), "/tmp/\u{fffd}");
}

#[test]
fn the_path_is_normalised_as_a_working_directory_must_be() {
    let location = Location::read("file://host//home/./anna//").expect("normalised");
    assert_eq!(location.path(), Path::new("/home/anna"));
    assert_eq!(
        Location::read("file://host/home/../etc"),
        Err(Refusal::Climbs),
        "a directory that climbs is refused rather than resolved"
    );
    // An escaped slash would join two segments into one name: refused
    // before it could climb (decision 0366).
    assert_eq!(
        Location::read("file://host/a%2F..%2Fb"),
        Err(Refusal::Character)
    );
    // Escaped dots are the same segments once decoded.
    assert_eq!(
        Location::read("file://host/a/%2E%2E/b"),
        Err(Refusal::Climbs)
    );
}

#[test]
fn what_no_directory_is_is_refused() {
    assert_eq!(Location::read("http://host/home"), Err(Refusal::NotFile));
    assert_eq!(
        Location::read("file:/home"),
        Err(Refusal::NotFile),
        "no authority"
    );
    assert_eq!(Location::read("/home/anna"), Err(Refusal::NotFile));
    assert_eq!(Location::read("file://host"), Err(Refusal::Relative));
    assert_eq!(Location::read("file://ho st/home"), Err(Refusal::Host));
    assert_eq!(Location::read("file://h\u{e4}st/home"), Err(Refusal::Host));
    // No user and no port: a host is a name or an address alone (RFC
    // 8089 section 2).
    assert_eq!(Location::read("file://host:22/x"), Err(Refusal::Host));
    assert_eq!(Location::read("file://anna@host/x"), Err(Refusal::Host));
    // A registered name RFC 3986 allows but no host name holds (RFC 1123:
    // letters, digits, `-` and `.`; `_` as DNS names carry it): refused by
    // the Console's own rule on top of the one reader.
    for name in ["a~b", "a!b", "a=b", "a,b"] {
        assert_eq!(
            Location::read(&format!("file://{name}/x")),
            Err(Refusal::Host),
            "{name}"
        );
    }
    assert_eq!(
        Location::read(&format!("file://{}/", "a".repeat(MAX_HOST + 1))),
        Err(Refusal::Host)
    );
    assert!(Location::read(&format!("file://{}/", "a".repeat(MAX_HOST))).is_ok());
    assert_eq!(Location::read("file:///home?x"), Err(Refusal::Character));
    assert_eq!(Location::read("file:///home#x"), Err(Refusal::Character));
    assert_eq!(
        Location::read("file:///home/\u{1b}[2J"),
        Err(Refusal::Character)
    );
    assert_eq!(Location::read("file:///home/%00"), Err(Refusal::Character));
    assert_eq!(Location::read("file:///home/%4"), Err(Refusal::Character));
    assert_eq!(Location::read("file:///home/%zz"), Err(Refusal::Character));
    assert_eq!(
        Location::read("file:///home/%\u{e4}"),
        Err(Refusal::Character)
    );
    let long = format!("file:///{}", "a".repeat(MAX_LENGTH));
    assert_eq!(Location::read(&long), Err(Refusal::TooLong));
    // Each refusal says what it is.
    assert_eq!(
        Refusal::Climbs.to_string(),
        "the location's path climbs out of a directory"
    );
}

#[test]
fn a_directory_is_local_where_the_host_is_this_machine_s_or_none() {
    let here = |text: &str| Location::read(text).expect("a location").is_local("Laptop");
    assert!(here("file:///home"));
    assert!(here("file://localhost/home"));
    assert!(here("file://laptop/home"));
    assert!(!here("file://server/home"));
}

#[test]
fn the_subtitle_shows_the_home_directory_as_a_tilde() {
    let home = Path::new("/home/anna");
    let shown = |text: &str| Location::read(text).expect("a location").abbreviated(home);
    assert_eq!(shown("file:///home/anna"), "~");
    assert_eq!(
        shown("file:///home/anna/Projekte/atomos"),
        "~/Projekte/atomos"
    );
    assert_eq!(
        shown("file:///home/annabel"),
        "/home/annabel",
        "a sibling is not below it"
    );
    assert_eq!(shown("file:///srv"), "/srv");
    // A home that is no absolute path abbreviates nothing.
    assert_eq!(
        Location::read("file:///home/anna")
            .expect("a location")
            .abbreviated(Path::new("")),
        "/home/anna"
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Whatever a program writes, reading it either refuses it or gives an
    /// absolute path with no `.` or `..` segment and no empty one.
    #[test]
    fn any_text_is_a_normalised_directory_or_refused(text in "file://[a-z.]{0,4}/[a-z%./0-9]{0,24}") {
        if let Ok(location) = Location::read(&text) {
            prop_assert!(location.path().is_absolute());
            prop_assert!(location.path().components().all(|component| matches!(component, Component::RootDir | Component::Normal(_))));
        }
    }

    /// A path written out escaped is read back as itself.
    #[test]
    fn an_escaped_path_is_read_back(segments in proptest::collection::vec("[^/\u{0}]{1,8}", 1..4)) {
        let segments: Vec<String> = segments.into_iter().filter(|segment| segment != "." && segment != "..").collect();
        prop_assume!(!segments.is_empty());
        let escaped: Vec<String> = segments.iter().map(|segment| segment.bytes().map(|byte| format!("%{byte:02X}")).collect::<Vec<_>>().concat()).collect();
        let location = Location::read(&format!("file:///{}", escaped.join("/"))).expect("read back");
        let expected = format!("/{}", segments.join("/"));
        prop_assert_eq!(location.path(), Path::new(&expected));
    }
}
