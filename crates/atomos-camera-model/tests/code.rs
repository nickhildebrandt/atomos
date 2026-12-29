// SPDX-License-Identifier: GPL-3.0-or-later

//! A QR code the viewfinder read: a link offered to open only where it is
//! `http` or `https` in printable ASCII, every other text to copy, and the
//! text kept as it is for the copy.

use atomos_camera_model::code::{Content, SCHEMES, content};
use proptest::prelude::*;

/// Verifies: R18.2. Technique: partition. Oracle: specification.
///
/// A web address -- either scheme, of either case, with a path, a query,
/// a fragment or a port, or to an address, an IPv6 one in brackets among
/// them -- is a link to open, and its text is copied as it is.
#[test]
fn a_web_address_is_a_link_to_open() {
    for link in [
        "https://www.gnome.org",
        "http://example.org/path?query=1#part",
        "HTTPS://EXAMPLE.ORG",
        "https://192.0.2.1:8443/",
        "https://[2001:db8::1]:8443/",
    ] {
        let read = content(link);
        assert_eq!(read, Content::Link(link.to_owned()), "{link}");
        assert!(read.opens(), "{link}");
        assert_eq!(read.text(), link);
    }
    assert_eq!(SCHEMES, ["http", "https"]);
}

/// Verifies: R18.2. Technique: partition. Oracle: specification.
///
/// Every other class of text -- another scheme, no authority, a space,
/// letters beyond ASCII that may imitate others, a control that reorders,
/// no scheme, nothing -- is text to copy, never opened, copied as it is.
#[test]
fn every_other_text_is_only_copied() {
    for text in [
        "WIFI:T:WPA;S:home;P:secret;;",
        "file:///etc/passwd",
        "javascript://example.org/%0aalert(1)",
        "mailto:someone@example.org",
        "https://",
        "https:///path",
        "https://example.org/a b",
        "https://\u{0435}xample.org",
        "https://example.org\u{202e}gro.elpmaxe",
        "https://example.org/\u{203e}x",
        "example.org",
        "",
    ] {
        let read = content(text);
        assert_eq!(read, Content::Text(text.to_owned()), "{text:?}");
        assert!(!read.opens(), "{text:?}");
        assert_eq!(
            read.text(),
            text,
            "what is copied is the code's text as it is"
        );
    }
}

/// Verifies: R18.2. Technique: partition. Oracle: specification, RFC
/// 3986's grammar (appendix A) and its host (section 3.2.2).
///
/// A web address RFC 3986 does not read -- a malformed escape, a character
/// no part of an address holds, a host with an empty label, an IPv6
/// literal left open, user information before no host -- is text to copy,
/// never opened.
#[test]
fn a_web_address_rfc_3986_does_not_read_is_only_copied() {
    for text in [
        "https://example.org/%zz",
        "https://example.org/{a}",
        "https://example..org/",
        "https://[2001:db8::1/",
        "https://user@/",
    ] {
        assert_eq!(content(text), Content::Text(text.to_owned()), "{text}");
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: R18.2. Technique: property. Oracle: invariant.
    ///
    /// Whatever the text, a link offered is printable ASCII with a web
    /// scheme.
    #[test]
    fn a_link_offered_is_printable_ascii_with_a_web_scheme(text in ".{0,80}") {
        if let Content::Link(link) = content(&text) {
            prop_assert!(link.bytes().all(|byte| byte.is_ascii_graphic()));
            let lower = link.to_ascii_lowercase();
            prop_assert!(lower.starts_with("http://") || lower.starts_with("https://"));
        }
    }

    /// Verifies: R18.2. Technique: property. Oracle: specification.
    ///
    /// Codes built as links are: a scheme of any case, an authority -- a
    /// host's name, or letters beyond ASCII -- and a path of RFC 3986's
    /// characters, or of ones beyond printable ASCII. A link is offered
    /// exactly where the scheme is a web one, the authority is not empty
    /// and every character is printable ASCII.
    #[test]
    fn a_code_shaped_as_a_link_is_offered_exactly_where_it_is_one(
        scheme in "(?i)(https?|ftp|javascript|file|data)",
        authority in "(([a-z][a-z0-9\\-]{0,4}\\.){0,2}[a-z][a-z0-9\\-]{0,4})?|[a-z\u{430}-\u{44f}]{1,8}",
        path in "(/[A-Za-z0-9\\-._~!$&'()*+,;=:@/?]{0,12})?|/[a-z \u{202e}]{1,6}",
    ) {
        let text = format!("{scheme}://{authority}{path}");
        let web = matches!(scheme.to_ascii_lowercase().as_str(), "http" | "https");
        let printable = text.bytes().all(|byte| byte.is_ascii_graphic());
        let expected = web && !authority.is_empty() && printable;
        let read = content(&text);
        prop_assert_eq!(read.opens(), expected, "{:?} read as {:?}", text, read);
        prop_assert_eq!(read.text(), text.as_str());
    }
}
