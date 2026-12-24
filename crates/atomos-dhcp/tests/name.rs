// SPDX-License-Identifier: Apache-2.0

//! A domain's name as a network may hand one to a machine: letters, digits
//! and hyphens, in lower case, held to DNS's lengths.

use atomos_dhcp::name::{DomainName, Error};
use proptest::prelude::*;

/// `text` as a name, which it must be.
fn named(text: &str) -> DomainName {
    text.parse()
        .unwrap_or_else(|error: Error| panic!("{text:?}: {}", atomos_error::said(&error)))
}

#[test]
fn a_name_is_read_from_text_in_lower_case_its_final_dot_or_none() {
    let name = named("Lan.Example.COM.");
    assert_eq!(name.to_string(), "lan.example.com");
    assert_eq!(name.labels().collect::<Vec<_>>(), ["lan", "example", "com"]);
    assert_eq!(name, named("lan.example.com"));
    assert_eq!(
        named("xn--bcher-kva.example").labels().next(),
        Some("xn--bcher-kva")
    );
    assert_eq!(named("1-2.3").to_string(), "1-2.3");
}

#[test]
fn what_is_no_name_is_refused_and_said() {
    let refused = |text: &str, expected: Error, said: &str| {
        let error = text.parse::<DomainName>().expect_err("no name");
        assert_eq!(error, expected, "{text:?}");
        assert_eq!(error.to_string(), said);
    };
    for empty in ["", "."] {
        refused(empty, Error::Empty, "a name of no label");
    }
    let label = "a label that is not one to 63 letters, digits and hyphens, beginning and ending \
                 with no hyphen";
    for bad in [
        "a..b",
        "-lan",
        "lan-",
        "l_an",
        "lan example",
        "b\u{fc}cher",
        "lan;reboot",
        &"a".repeat(64),
    ] {
        refused(bad, Error::Label, label);
    }
    let long = vec!["a".repeat(63); 4].join(".");
    assert_eq!(long.len(), 255);
    refused(&long, Error::Long, "a name longer than 253 bytes");
    // 253 bytes is a name.
    let longest = format!("{}.{}", vec!["a".repeat(63); 3].join("."), "a".repeat(61));
    assert_eq!(longest.len(), 253);
    assert_eq!(named(&longest).labels().count(), 4);
    assert_eq!(
        DomainName::of_labels(Vec::<&str>::new()),
        Err(Error::Empty),
        "no labels"
    );
}

#[test]
fn a_name_is_written_on_the_wire_and_made_of_labels() {
    assert_eq!(
        named("lan.example").wire(),
        [
            3, b'l', b'a', b'n', 7, b'e', b'x', b'a', b'm', b'p', b'l', b'e', 0
        ]
    );
    assert_eq!(
        DomainName::of_labels([b"Desk".as_slice(), b"LAN".as_slice()]).map(|name| name.to_string()),
        Ok("desk.lan".to_owned())
    );
}

#[test]
fn a_label_is_one_to_63_letters_digits_and_hyphens() {
    let is_label = |label: &[u8]| DomainName::of_labels([label]).is_ok();
    assert!(is_label(b"a"));
    assert!(is_label(b"a-1"));
    assert!(is_label("b".repeat(63).as_bytes()));
    assert!(!is_label(b""));
    assert!(!is_label("b".repeat(64).as_bytes()));
    assert!(!is_label(b"-a"));
    assert!(!is_label(b"a-"));
    assert!(!is_label(b"a.b"));
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn any_text_is_a_domain_name_or_refused(text in "\\PC{0,80}") {
        if let Ok(name) = text.parse::<DomainName>() {
            let written = name.to_string();
            prop_assert!(written.len() <= 253);
            prop_assert_eq!(written.to_ascii_lowercase(), written.clone());
            prop_assert_eq!(written.parse::<DomainName>(), Ok(name));
        }
    }
}
