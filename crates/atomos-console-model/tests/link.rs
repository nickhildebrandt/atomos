// SPDX-License-Identifier: GPL-3.0-or-later

//! The links a terminal shows -- marked by a program (OSC 8) or found by a
//! pattern -- and what opening one opens.

use std::path::PathBuf;

use atomos_console_model::link::{self, Flavour, Link, MAX_LENGTH, PATTERNS, Refusal};
use atomos_console_model::location::Location;
use proptest::prelude::*;

const HOST: &str = "laptop";

fn directory(text: &str) -> Location {
    Location::read(text).expect("a directory")
}

#[test]
fn an_address_with_a_scheme_is_opened_as_it_is() {
    assert_eq!(
        Link::read("https://gnome.org/a?b=c#d", None, None, HOST),
        Ok(Link::Address("https://gnome.org/a?b=c#d".to_owned()))
    );
    // The scheme and the host are read in lower case, the rest as
    // written; an IPv6 address in its brackets, as RFC 5952 writes it.
    assert_eq!(
        Link::read("HTTPS://GNOME.org/A", Some(Flavour::AsIs), None, HOST),
        Ok(Link::Address("https://gnome.org/A".to_owned()))
    );
    assert_eq!(
        Link::read("https://[2001:DB8::1]:8443/a", None, None, HOST),
        Ok(Link::Address("https://[2001:db8::1]:8443/a".to_owned()))
    );
    assert_eq!(
        Link::read("sip:anna@example.org", Some(Flavour::Call), None, HOST)
            .map(|link| link.address()),
        Ok(Ok("sip:anna@example.org".to_owned()))
    );
    assert_eq!(
        Link::read("man:bash", Some(Flavour::Name), None, HOST),
        Ok(Link::Address("man:bash".to_owned()))
    );
}

#[test]
fn a_hyperlink_opens_only_a_scheme_a_pattern_finds() {
    for scheme in link::SCHEMES {
        let text = format!("{}x", scheme.to_ascii_uppercase());
        assert!(
            !matches!(Link::read(&text, None, None, HOST), Err(Refusal::Scheme(_))),
            "{scheme}"
        );
    }
    // A handler an app registered, which no pattern finds in text.
    for (text, scheme) in [
        ("x-github-client://openRepo/x", "x-github-client:"),
        ("Search-MS:query=x", "search-ms:"),
        ("javascript:alert(1)", "javascript:"),
    ] {
        assert_eq!(
            Link::read(text, None, None, HOST),
            Err(Refusal::Scheme(scheme.to_owned())),
            "{text}"
        );
    }
    assert_eq!(
        Refusal::Scheme("vscode:".to_owned()).to_string(),
        "the link's scheme \"vscode:\" is not one the Console opens"
    );
}

#[test]
fn a_found_name_becomes_the_address_it_stands_for() {
    // Upstream resolved these against the directory, as files (F1).
    let home = directory("file:///home/anna");
    assert_eq!(
        Link::read(
            "www.gnome.org",
            Some(Flavour::DefaultToWeb),
            Some(&home),
            HOST
        ),
        Ok(Link::Address("http://www.gnome.org".to_owned()))
    );
    assert_eq!(
        Link::read(
            "ftp.debian.org/debian",
            Some(Flavour::DefaultToWeb),
            Some(&home),
            HOST
        ),
        Ok(Link::Address("http://ftp.debian.org/debian".to_owned()))
    );
    assert_eq!(
        Link::read("anna@example.org", Some(Flavour::Mail), Some(&home), HOST),
        Ok(Link::Address("mailto:anna@example.org".to_owned()))
    );
    assert_eq!(
        Link::read("mailto:anna@example.org", Some(Flavour::Mail), None, HOST),
        Ok(Link::Address("mailto:anna@example.org".to_owned()))
    );
}

#[test]
fn a_file_link_opens_on_this_machine_only() {
    assert_eq!(
        Link::read("file:///home/anna/Bericht.pdf", None, None, HOST),
        Ok(Link::File(PathBuf::from("/home/anna/Bericht.pdf")))
    );
    assert_eq!(
        Link::read("file://LAPTOP/etc/hosts", None, None, HOST),
        Ok(Link::File(PathBuf::from("/etc/hosts")))
    );
    // RFC 8089's form without an authority.
    assert_eq!(
        Link::read("file:/etc/hosts", None, None, HOST),
        Ok(Link::File(PathBuf::from("/etc/hosts")))
    );
    assert_eq!(
        Link::read("file://server/etc/hosts", None, None, HOST),
        Err(Refusal::OtherHost("server".to_owned()))
    );
    assert_eq!(
        Link::read("file://[::1]/etc/hosts", None, None, HOST),
        Err(Refusal::OtherHost("[::1]".to_owned()))
    );
    // A query or a fragment, which no file has.
    for link in ["file:///etc/hosts?x", "file:/etc/hosts#x"] {
        assert_eq!(
            Link::read(link, None, None, HOST),
            Err(Refusal::Malformed),
            "{link}"
        );
    }
    assert_eq!(
        Refusal::OtherHost("server".to_owned()).to_string(),
        "the link names a file on server"
    );
    assert_eq!(
        Link::read("file://host/../x", None, None, HOST),
        Err(Refusal::Malformed)
    );
}

#[test]
fn a_hyperlink_without_a_scheme_is_a_file_in_the_shell_s_directory() {
    let projects = directory("file:///home/anna/Projekte%20(alt)");
    assert_eq!(
        Link::read("src/main.rs", None, Some(&projects), HOST),
        Ok(Link::File(PathBuf::from(
            "/home/anna/Projekte (alt)/src/main.rs"
        )))
    );
    assert_eq!(
        Link::read("../neu/./README.md", None, Some(&projects), HOST),
        Ok(Link::File(PathBuf::from("/home/anna/neu/README.md")))
    );
    assert_eq!(
        Link::read("/etc/../../../srv", None, Some(&projects), HOST),
        Ok(Link::File(PathBuf::from("/srv"))),
        "never above the root"
    );
    assert_eq!(
        Link::read("etc/hosts", None, Some(&directory("file:///")), HOST),
        Ok(Link::File(PathBuf::from("/etc/hosts"))),
        "in the root"
    );
    // A reference that names a host names a file there (RFC 3986 section
    // 4.2's network-path reference).
    assert_eq!(
        Link::read("//server/x", None, Some(&projects), HOST),
        Err(Refusal::OtherHost("server".to_owned()))
    );
    // Without a directory, or found by a pattern, it is no link.
    assert_eq!(
        Link::read("src/main.rs", None, None, HOST),
        Err(Refusal::Malformed)
    );
    assert_eq!(
        Link::read("src", Some(Flavour::AsIs), Some(&projects), HOST),
        Err(Refusal::Malformed)
    );
    // In a directory on another machine, it names a file there.
    let remote = directory("file://server/srv");
    assert_eq!(
        Link::read("x", None, Some(&remote), HOST),
        Err(Refusal::OtherHost("server".to_owned()))
    );
    // What decodes to no path is no link.
    assert_eq!(
        Link::read("a%00", None, Some(&projects), HOST),
        Err(Refusal::Malformed)
    );
}

#[test]
fn what_is_no_address_is_refused() {
    assert_eq!(Link::read("", None, None, HOST), Err(Refusal::Malformed));
    assert_eq!(
        Link::read("https://a b", None, None, HOST),
        Err(Refusal::Malformed)
    );
    assert_eq!(
        Link::read("https://a\u{7}b", None, None, HOST),
        Err(Refusal::Malformed)
    );
    assert_eq!(
        Link::read(
            &format!("https://{}", "a".repeat(MAX_LENGTH)),
            None,
            None,
            HOST
        ),
        Err(Refusal::Malformed)
    );
    // What RFC 3986 does not read: a character no part of an address
    // holds, a malformed escape.
    for link in ["https://example.org/{a}", "https://example.org/%zz"] {
        assert_eq!(
            Link::read(link, None, None, HOST),
            Err(Refusal::Malformed),
            "{link}"
        );
    }
    // A colon after something that is no scheme makes no scheme.
    assert_eq!(
        Link::read("1http:x", None, None, HOST),
        Err(Refusal::Malformed)
    );
    assert_eq!(
        Link::read("ht_tp:x", None, None, HOST),
        Err(Refusal::Malformed)
    );
    assert_eq!(Link::read(":x", None, None, HOST), Err(Refusal::Malformed));
    assert_eq!(Refusal::Malformed.to_string(), "the link is malformed");
}

#[test]
fn a_file_s_address_escapes_what_a_path_may_not_hold() {
    let link = Link::File(PathBuf::from("/home/anna/50% Rabatt/\u{e4}"));
    let address = link.address().expect("an absolute path");
    assert_eq!(address, "file:///home/anna/50%25%20Rabatt/%C3%A4");
    assert_eq!(Link::read(&address, None, None, HOST), Ok(link));
    // A relative path, which no link read holds, has no `file` URI.
    assert_eq!(
        Link::File(PathBuf::from("anna/x")).address(),
        Err(atomos_uri::file::NotAbsolute)
    );
}

#[test]
fn the_patterns_are_upstream_s_with_their_line_breaks_removed() {
    assert_eq!(PATTERNS.len(), 5);
    assert_eq!(
        PATTERNS.map(|(_, flavour)| flavour),
        [
            Flavour::AsIs,
            Flavour::DefaultToWeb,
            Flavour::Call,
            Flavour::Mail,
            Flavour::Name
        ]
    );
    // Upstream's scheme list carried two line breaks into the pattern (F2).
    assert!(PATTERNS[0].0.contains("|webcal:|irc:"));
    assert!(PATTERNS[0].0.contains("|git:|git\\+ssh:"));
    assert!(
        PATTERNS
            .iter()
            .all(|(pattern, _)| !pattern.contains('\n') || pattern.contains("\t\r\n,"))
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// A file link written as an address is read back as the same file.
    #[test]
    fn a_file_s_address_reads_back(segments in proptest::collection::vec("[^/\u{0}]{1,6}", 1..4)) {
        let segments: Vec<String> = segments.into_iter().filter(|segment| segment != "." && segment != "..").collect();
        prop_assume!(!segments.is_empty());
        let link = Link::File(PathBuf::from(format!("/{}", segments.join("/"))));
        let address = link.address().expect("an absolute path");
        prop_assert_eq!(Link::read(&address, None, None, HOST), Ok(link));
    }
}
