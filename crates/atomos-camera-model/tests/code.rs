// SPDX-License-Identifier: GPL-3.0-or-later

//! A QR code the viewfinder read: a link offered to open only where it is
//! `http` or `https` in printable ASCII, every other text to copy, what is
//! shown cleared of what hides or reorders text, and a code that is not
//! UTF-8 not shown at all.

use atomos_camera_model::code::{Content, SCHEMES, content};
use proptest::prelude::*;

#[test]
fn a_web_address_is_a_link_to_open() {
    for link in [
        "https://www.gnome.org",
        "http://example.org/path?query=1#part",
        "HTTPS://EXAMPLE.ORG",
        "https://192.0.2.1:8443/",
    ] {
        let read = content(link.as_bytes());
        assert_eq!(read, Some(Content::Link(link.to_owned())), "{link}");
        assert!(read.is_some_and(|content| content.opens()), "{link}");
    }
    assert_eq!(SCHEMES, ["http", "https"]);
}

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
        "example.org",
        "",
    ] {
        let read = content(text.as_bytes());
        assert_eq!(read, Some(Content::Text(text.to_owned())), "{text:?}");
        assert!(read.is_some_and(|content| !content.opens()), "{text:?}");
    }
}

#[test]
fn a_code_that_is_not_utf8_is_not_shown() {
    assert_eq!(content(&[0xff, 0xfe, 0x00]), None);
}

#[test]
fn what_is_shown_hides_no_control_and_reorders_nothing_and_what_is_copied_is_the_code() {
    let code = Content::Text("pay\u{202e}321\u{0007} to\nAlice\tnow\u{200f}\u{2066}".to_owned());
    assert_eq!(
        code.to_string(),
        "pay\u{fffd}321\u{fffd} to\nAlice\tnow\u{fffd}\u{fffd}"
    );
    assert_eq!(
        code.text(),
        "pay\u{202e}321\u{0007} to\nAlice\tnow\u{200f}\u{2066}"
    );
    let link = Content::Link("https://example.org".to_owned());
    assert_eq!(link.to_string(), "https://example.org");
    assert_eq!(link.text(), "https://example.org");
    assert_eq!(
        Content::Text("\u{061c}\u{200e}\u{202a}\u{2069}".to_owned()).to_string(),
        "\u{fffd}".repeat(4)
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn a_link_offered_is_printable_ascii_with_a_web_scheme(text in ".{0,80}") {
        if let Some(Content::Link(link)) = content(text.as_bytes()) {
            prop_assert!(link.bytes().all(|byte| byte.is_ascii_graphic()));
            let lower = link.to_ascii_lowercase();
            prop_assert!(lower.starts_with("http://") || lower.starts_with("https://"));
        }
    }

    /// Codes built as links are: a scheme of any case, an authority and a
    /// path, each drawn from printable ASCII or beyond it. A link is
    /// offered exactly where the scheme is a web one, the authority is not
    /// empty and every character is printable ASCII.
    #[test]
    fn a_code_shaped_as_a_link_is_offered_exactly_where_it_is_one(
        scheme in "(?i)(https?|ftp|javascript|file|data)",
        authority in "[a-z0-9.\\-]{0,12}|[a-z\u{430}-\u{44f}]{1,8}",
        path in "(/[!-~]{0,12})?|/[a-z \u{202e}]{1,6}",
    ) {
        let text = format!("{scheme}://{authority}{path}");
        let web = matches!(scheme.to_ascii_lowercase().as_str(), "http" | "https");
        let printable = text.bytes().all(|byte| byte.is_ascii_graphic());
        let expected = web && !authority.is_empty() && printable;
        let read = content(text.as_bytes());
        prop_assert_eq!(
            read.as_ref().is_some_and(Content::opens),
            expected,
            "{:?} read as {:?}", text, read
        );
    }

    #[test]
    fn whatever_is_shown_keeps_no_control_but_line_breaks_and_tabs_and_no_reordering(text in "\\PC{0,40}[\\x00-\\x1f\\u{202a}-\\u{202e}]{0,5}") {
        let Some(read) = content(text.as_bytes()) else {
            return Err(TestCaseError::fail("UTF-8 text is always read"));
        };
        prop_assert_eq!(read.text(), text.as_str());
        prop_assert!(read.to_string().chars().all(|character| !character.is_control() || matches!(character, '\n' | '\t')));
        // Nor a character that reorders the text around it.
        let reorders = |character: char| {
            matches!(character, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}' | '\u{061c}')
        };
        prop_assert!(!read.to_string().chars().any(reorders), "{:?} shown as {:?}", text, read.to_string());
        prop_assert_eq!(read.to_string().chars().count(), text.chars().count());
    }
}
