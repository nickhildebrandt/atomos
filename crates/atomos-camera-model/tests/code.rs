// SPDX-License-Identifier: GPL-3.0-or-later

//! A QR code the viewfinder read: a link offered to open only where it is
//! `http` or `https` in printable ASCII, every other text to copy, the
//! text kept as it is for the copy, and copied as a secret where its format
//! carries one.

use atomos_camera_model::code::{Content, SCHEMES, SECRET_FORMATS, content};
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

/// Verifies: R22.37. Technique: partition. Oracle: specification.
///
/// A code whose format carries a secret -- a Wi-Fi network's, with its
/// password or without, a one-time password's key, an authenticator's
/// export, a `WireGuard` tunnel's configuration, a Matter or `HomeKit` pairing
/// code -- in any case of its prefix, is copied as a secret.
#[test]
fn a_code_that_carries_a_secret_is_copied_as_one() {
    for text in [
        "WIFI:T:WPA;S:home;P:secret;;",
        "WIFI:S:open-cafe;T:nopass;;",
        "wifi:t:wpa;s:home;p:secret;;",
        "otpauth://totp/Example:ada?secret=JBSWY3DPEHPK3PXP&issuer=Example",
        "OTPAUTH://hotp/ada?secret=JBSWY3DPEHPK3PXP&counter=1",
        "otpauth-migration://offline?data=CjEKCkhlbGxvId6tvu8SBGFkYQ",
        "[Interface]\nPrivateKey = yAnz5TF+lXXJte14tji3zlMNq+hd2rYUIgJBgB3fBmk=\n",
        "MT:Y.K9042C00KA0648G00",
        "X-HM://0023ISYWYABCD",
    ] {
        let read = content(text);
        assert_eq!(read, Content::Text(text.to_owned()), "{text}");
        assert!(read.holds_secret(), "{text}");
        assert_eq!(
            read.text(),
            text,
            "what is copied is the code's text as it is"
        );
    }
    assert_eq!(
        SECRET_FORMATS,
        [
            "WIFI:",
            "otpauth:",
            "otpauth-migration:",
            "[Interface]",
            "MT:",
            "X-HM://"
        ]
    );
}

/// Verifies: R22.37. Technique: partition. Oracle: specification.
///
/// Every other code -- a link, text, a scheme that only begins like one
/// of the formats, a format's name later in the text, a prefix cut short,
/// letters beyond ASCII where the prefix would end, nothing -- is copied
/// as ordinary text.
#[test]
fn every_other_code_is_copied_as_ordinary_text() {
    for text in [
        "https://example.org/wifi",
        "mailto:someone@example.org",
        "WIF",
        "WIFIS:home",
        "otpauthx://totp/ada",
        "the code says WIFI:S:home;;",
        "WIF\u{c4}:S:home;;",
        "\u{1f511}",
        "",
    ] {
        assert!(!content(text).holds_secret(), "{text:?}");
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

    /// Verifies: R22.37. Technique: property. Oracle: specification.
    ///
    /// A prefix of [`SECRET_FORMATS`], each of its letters in either case
    /// as `upper` draws them, followed by any text, beyond ASCII too: the
    /// code is copied as a secret, its text as it is.
    #[test]
    fn a_secret_format_s_prefix_in_any_case_before_any_text_is_a_secret(
        format in 0..SECRET_FORMATS.len(),
        upper in proptest::collection::vec(any::<bool>(), 20),
        rest in ".{0,40}",
    ) {
        let prefix: String = SECRET_FORMATS[format]
            .chars()
            .zip(upper.iter().cycle())
            .map(|(letter, &up)| {
                if up {
                    letter.to_ascii_uppercase()
                } else {
                    letter.to_ascii_lowercase()
                }
            })
            .collect();
        let text = format!("{prefix}{rest}");
        let read = content(&text);
        prop_assert!(read.holds_secret(), "{:?} read as {:?}", text, read);
        prop_assert_eq!(read.text(), text.as_str());
    }

    /// Verifies: R22.37. Technique: property. Oracle: specification.
    ///
    /// Any text, drawn so that many begin like one of the formats, a
    /// letter short or beyond ASCII: copied as a secret exactly where it
    /// begins with a prefix of [`SECRET_FORMATS`] in some case -- the
    /// specification's oracle, ASCII case folded over the whole text.
    #[test]
    fn a_code_is_a_secret_exactly_where_it_begins_with_a_secret_format(
        text in "(?i)(wifi|otpauth|otpauth-migration|\\[interface\\]|mt|x-hm|wif\u{c4})?[:/]{0,3}.{0,30}",
    ) {
        let folded = text.to_ascii_lowercase();
        let expected = SECRET_FORMATS
            .iter()
            .any(|prefix| folded.starts_with(&prefix.to_ascii_lowercase()));
        prop_assert_eq!(content(&text).holds_secret(), expected, "{:?}", text);
    }
}
