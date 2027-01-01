// SPDX-License-Identifier: Apache-2.0

//! A domain name (decision 0271): its bounds (RFC 1035 section 2.3.4), its
//! text (section 5.1), its comparison without regard to case (RFC 4343)
//! and its canonical order and form (RFC 4034 sections 6.1 and 6.2).
//!
//! Boundary values at each bound, equivalence classes for the text, and
//! the RFCs' own examples as the oracle; the properties of the text and the
//! order are in `properties.rs`.

mod common;

use atomos_dns::name::{self, LONGEST, LONGEST_LABEL, Name};
use atomos_dns::{Error, Fault};
use proptest::prelude::*;

use common::{hashed, name};

/// The labels of `name`, each its bytes.
fn labels(name: &Name) -> Vec<Vec<u8>> {
    name.labels().map(<[u8]>::to_vec).collect()
}

#[test]
fn rfc_4034_s_example_names_are_in_its_canonical_order() {
    // RFC 4034 section 6.1, the example list, in the order it gives.
    let ordered = [
        "example",
        "a.example",
        "yljkjljk.a.example",
        "Z.a.example",
        "zABC.a.EXAMPLE",
        "z.example",
        "\\001.z.example",
        "*.z.example",
        "\\200.z.example",
    ];
    for pair in ordered.windows(2) {
        assert!(name(pair[0]) < name(pair[1]), "{pair:?}");
    }
    assert!(Name::root() < name("example"), "the root first");
    assert_eq!(
        name("A.example").cmp(&name("a.EXAMPLE")),
        std::cmp::Ordering::Equal
    );
}

#[test]
fn names_equal_without_regard_to_case_are_equal_and_hash_alike() {
    // RFC 4343 section 3: ASCII letters alone fold; other bytes do not.
    let upper = name("Printer.LOCAL");
    let lower = name("printer.local");
    assert_eq!(upper, lower);
    assert_eq!(hashed(&upper), hashed(&lower));
    assert_ne!(name("\\195\\137.local"), name("\\195\\169.local"));
    assert_ne!(name("a.b"), name("ab"), "a dot is no byte of a label");
    assert_ne!(hashed(&name("a.b")), hashed(&name("ab")));
    assert_eq!(labels(&upper), [b"Printer".to_vec(), b"LOCAL".to_vec()]);
    assert_eq!(
        labels(&upper.lowercased()),
        [b"printer".to_vec(), b"local".to_vec()],
        "the case kept until asked otherwise"
    );
}

#[test]
fn the_canonical_form_is_the_name_in_lower_case_on_the_wire() {
    // RFC 4034 section 6.2.
    assert_eq!(
        name("Office.Example.COM.").canonical_wire(),
        b"\x06office\x07example\x03com\x00"
    );
    assert_eq!(
        name("Office.Example.COM").wire(),
        b"\x06Office\x07Example\x03COM\x00"
    );
    assert_eq!(Name::root().wire(), [0]);
    assert_eq!(name("a.bc").wire_length(), 6);
}

#[test]
fn a_label_of_63_bytes_is_taken_and_one_of_64_refused() {
    let longest = "x".repeat(LONGEST_LABEL);
    assert_eq!(name(&longest).wire_length(), 1 + LONGEST_LABEL + 1);
    let longer = "x".repeat(LONGEST_LABEL + 1);
    assert_eq!(
        longer.parse::<Name>(),
        Err(Error::new(0, Fault::LabelTooLong))
    );
    assert_eq!(
        Name::from_labels([b"a".as_slice(), longer.as_bytes()]),
        Err(Error::new(2, Fault::LabelTooLong)),
        "where the label would begin on the wire"
    );
}

#[test]
fn a_name_of_255_bytes_on_the_wire_is_taken_and_one_of_256_refused() {
    // Three labels of 63 and one of 61: 3 * 64 + 62 + 1 = 255.
    let label = "x".repeat(63);
    let longest = format!("{label}.{label}.{label}.{}", "y".repeat(61));
    assert_eq!(name(&longest).wire_length(), LONGEST);
    let longer = format!("{label}.{label}.{label}.{}", "y".repeat(62));
    assert_eq!(
        longer.parse::<Name>(),
        Err(Error::new(192, Fault::NameTooLong)),
        "refused at the label that makes it so, by its place in the text"
    );
    assert_eq!(
        Name::from_labels(vec![label.as_bytes(); 4]),
        Err(Error::new(192, Fault::NameTooLong))
    );
    // 127 labels of one byte are 255 bytes: the most labels a name has.
    let most = vec!["a"; 127].join(".");
    assert_eq!(name(&most).label_count(), 127);
    assert!(format!("{most}.a").parse::<Name>().is_err());
}

#[test]
fn a_text_is_read_as_rfc_1035_writes_a_name() {
    // Section 5.1: a final dot or none; `\DDD` a byte; `\X` the character X.
    assert_eq!(name("a.b."), name("a.b"));
    assert_eq!(labels(&name("a.b.")), [b"a".to_vec(), b"b".to_vec()]);
    for root in ["", "."] {
        assert!(name(root).is_root(), "{root:?}");
    }
    assert_eq!(
        labels(&name(r"a\.b\\c\032d\X.local")),
        [b"a.b\\c dX".to_vec(), b"local".to_vec()]
    );
    assert_eq!(
        labels(&name(r"a\.")),
        [b"a.".to_vec()],
        "an escaped final dot is the label's own"
    );
    assert_eq!(labels(&name(r"\255\000")), [vec![255, 0]]);
    assert_eq!(
        labels(&name("B\u{fc}ro.local")),
        ["B\u{fc}ro".as_bytes().to_vec(), b"local".to_vec()],
        "other characters as their UTF-8 bytes"
    );
}

#[test]
fn a_text_that_is_no_name_is_refused_where_it_breaks_a_rule() {
    for (text, at, fault) in [
        ("a..b", 2, Fault::EmptyLabel),
        (".a", 0, Fault::EmptyLabel),
        ("a.b..", 4, Fault::EmptyLabel),
        (r"a\", 1, Fault::EscapeOfNothing),
        (r"a\25", 1, Fault::EscapeCutShort),
        (r"a\2x5", 1, Fault::EscapeCutShort),
        (r"a\256", 1, Fault::EscapeAboveByte),
    ] {
        assert_eq!(text.parse::<Name>(), Err(Error::new(at, fault)), "{text:?}");
    }
    assert_eq!(
        Name::from_labels([b"a".as_slice(), b""]),
        Err(Error::new(2, Fault::EmptyLabel))
    );
    assert_eq!(
        Error::new(2, Fault::EmptyLabel).to_string(),
        "an empty label at byte 2"
    );
}

#[test]
fn a_name_is_shown_dotted_with_what_would_mislead_escaped() {
    let shown = Name::from_labels(vec![
        b"a.b\\c\x1b[2J".to_vec(),
        vec![b'x', 0xC3],
        "\u{9b}B\u{fc}ro (2)".as_bytes().to_vec(),
        b"local".to_vec(),
    ])
    .expect("a name")
    .to_string();
    assert_eq!(
        shown, "a\\.b\\\\c\\027[2J.x\\195.\\194\\155B\u{fc}ro (2).local",
        "C0 and C1 controls and bytes that are no UTF-8 as \\DDD"
    );
    assert_eq!(Name::root().to_string(), ".");
    assert_eq!(format!("{:?}", name("a.b")), "Name(\"a.b\")");
}

#[test]
fn a_name_knows_the_names_it_is_within_and_its_parent() {
    let instance = name("Scanner._uscan._tcp.LOCAL");
    let service = name("_USCAN._tcp.local");
    assert!(instance.is_within(&service));
    assert!(instance.is_within(&instance));
    assert!(
        instance.is_within(&Name::root()),
        "every name is in the root"
    );
    assert!(!service.is_within(&instance));
    assert!(!instance.is_within(&name("_uscans._tcp.local")));
    assert!(!name("badexample.com").is_within(&name("example.com")));
    assert_eq!(instance.parent(), Some(service.clone()));
    assert_eq!(name("local").parent(), Some(Name::root()));
    assert_eq!(Name::root().parent(), None);
    assert_eq!(instance.label_count(), 4);
    assert_eq!(Name::root().label_count(), 0);
}

#[test]
fn a_label_put_before_a_name_is_one_label_whatever_it_holds() {
    // RFC 6763 section 4.1: an instance's label keeps its dots whole.
    let service = name("_uscan._tcp.local");
    let instance = Name::below(b"Canon v1.2 (Office)", &service).expect("a name");
    assert_eq!(instance.label_count(), 4);
    assert_eq!(
        instance.to_string(),
        r"Canon v1\.2 (Office)._uscan._tcp.local"
    );
    assert_eq!(
        Name::below(b"", &service),
        Err(Error::new(0, Fault::EmptyLabel))
    );
    assert_eq!(
        Name::below(&[b'i'; 64], &service),
        Err(Error::new(0, Fault::LabelTooLong))
    );
    assert_eq!(
        Name::below(b"*", &name("z.example")).expect("a wildcard"),
        name("*.z.example")
    );
}

/// A host name's text (RFC 1123 section 2.1; RFC 1034 section 3.5's
/// preferred syntax): equivalence classes of the characters and the labels,
/// the RFCs' grammar as the oracle -- each refusal at the character that
/// breaks it.
#[test]
fn a_host_name_is_letters_digits_and_inner_hyphens_apart_by_dots() {
    for taken in [
        "localhost",
        "printer-2.lan",
        "9printer",
        "Office.Example.COM",
        "a.b",
    ] {
        let read = name::host(taken).expect(taken);
        assert_eq!(read.to_string(), taken, "its text kept, case and all");
        assert_eq!(read, name(taken), "the name the master file's text names");
    }
    for (refused, at, fault) in [
        ("", 0, Fault::EmptyLabel),
        (".", 0, Fault::EmptyLabel),
        ("example.com.", 12, Fault::EmptyLabel),
        ("a..b", 2, Fault::EmptyLabel),
        ("-a.example", 0, Fault::HyphenAtLabelEdge),
        ("a.example-", 9, Fault::HyphenAtLabelEdge),
        ("under_score.example", 5, Fault::HostCharacter),
        ("sp ace", 2, Fault::HostCharacter),
        ("a\\.b", 1, Fault::HostCharacter),
        ("caf\u{e9}.example", 3, Fault::HostCharacter),
        ("[::1]", 0, Fault::HostCharacter),
        // A number last, as inet_aton(3) reads one: an address's text.
        ("127.1", 4, Fault::NumberAsTopLabel),
        ("192.0.2.1", 8, Fault::NumberAsTopLabel),
        ("printer.0x7f", 8, Fault::NumberAsTopLabel),
        ("4711", 0, Fault::NumberAsTopLabel),
    ] {
        assert_eq!(
            name::host(refused),
            Err(Error::new(at, fault)),
            "{refused:?}"
        );
    }
}

/// Boundary values of a host name's bounds: a label of 63 characters and a
/// name of 253 taken, one more of either refused where it begins to break.
#[test]
fn a_host_name_s_label_ends_at_63_characters_and_the_name_at_253() {
    let label = "a".repeat(LONGEST_LABEL);
    assert!(name::host(&label).is_ok());
    assert_eq!(
        name::host(&format!("{label}a.example")),
        Err(Error::new(LONGEST_LABEL, Fault::LabelTooLong))
    );
    // Three labels of 63 and one of 61, apart by dots: 253 characters, the
    // 255 bytes of the wire.
    let longest = format!("{label}.{label}.{label}.{}", "b".repeat(61));
    assert_eq!(longest.len(), name::LONGEST_HOST);
    assert_eq!(
        name::host(&longest).expect("the longest").wire_length(),
        LONGEST
    );
    assert_eq!(
        name::host(&format!("{longest}a")),
        Err(Error::new(name::LONGEST_HOST, Fault::NameTooLong))
    );
}

/// An LDH name's last label may be a number, a host name's may not: the
/// table of [`name::is_ldh_name`]'s and [`name::is_host_name`]'s rules,
/// where cases from other crates' copies of them are added. Technique:
/// equivalence classes -- a host name, a last label of decimal digits, of
/// `0x` and hexadecimal digits, of `0x` and a letter no digit, a final dot,
/// empty labels, a character no host name has, a hyphen at a label's edge
/// -- and boundary values: a label of 63 characters and 64, a name of 253
/// and 254. Oracle: RFC 1123 section 2.1 (the
/// highest-level label alphabetic) and RFC 3696 section 2 (a top-level
/// domain never all-numeric), with `inet_aton(3)`'s forms of a number.
#[test]
fn an_ldh_name_may_end_in_a_number_where_a_host_name_may_not() {
    let label = "a".repeat(LONGEST_LABEL);
    let longest = format!("{label}.{label}.{label}.{}", "a".repeat(61));
    assert_eq!(longest.len(), name::LONGEST_HOST);
    let longer = format!("{longest}x");
    let long_label = format!("{label}.com");
    let longer_label = format!("{label}a.com");
    for (text, ldh, host) in [
        ("printer.lan", true, true),
        ("9printer", true, true),
        ("4chan.example.org", true, true),
        ("1.example.2a", true, true),
        (long_label.as_str(), true, true),
        (longest.as_str(), true, true),
        ("localhost.123", true, false),
        ("127.1", true, false),
        ("0x7f", true, false),
        ("printer.0x7f", true, false),
        ("a.0X7F", true, false),
        ("a.0x7g", true, true),
        ("printer.", false, false),
        ("example.org..", false, false),
        ("..", false, false),
        ("two..dots", false, false),
        ("a_b.lan", false, false),
        ("under_score", false, false),
        ("space d", false, false),
        ("a b.com", false, false),
        ("\u{e9}t\u{e9}", false, false),
        ("example.o\u{e4}", false, false),
        ("-lead", false, false),
        ("trail-", false, false),
        ("-a.com", false, false),
        ("a-.com", false, false),
        ("a.b-.org", false, false),
        (longer_label.as_str(), false, false),
        (longer.as_str(), false, false),
    ] {
        assert_eq!(name::is_ldh_name(text), ldh, "{text:?}");
        assert_eq!(name::is_host_name(text), host, "{text:?}");
    }
}

/// A host name as a configuration gives it, in lower case: a host name by
/// the one rule ([`name::is_host_name`]) and no upper-case letter, read as
/// it is written -- never lowered, so that one name has one spelling.
/// Technique: equivalence classes -- lower case, an upper-case letter
/// first, last and in a later label, each of the host-name rule's
/// refusals, and a last label that reads as a number, which the one rule
/// refuses. Oracle: RFC 1123
/// section 2.1 and RFC 3696 section 2, and the crate's own rule that a
/// configuration's name has one spelling.
#[test]
fn a_lower_case_host_name_is_a_host_name_with_no_upper_case_letter() {
    for (taken, labels) in [
        ("printer", 1),
        ("printer-2.lan", 2),
        ("9printer.example", 2),
        ("a.b", 2),
    ] {
        assert_eq!(name::lower_case_host_labels(taken), Some(labels), "{taken}");
        assert_eq!(
            name::host(taken).expect(taken).label_count(),
            labels,
            "{taken}"
        );
    }
    let label = "a".repeat(LONGEST_LABEL);
    let longer = format!("{label}.{label}.{label}.{}", "b".repeat(62));
    for refused in [
        "Printer.lan",
        "printer.LAN",
        "printer-2.laN",
        "",
        "printer..lan",
        "printer_2",
        "printer-",
        "printer.lan.",
        longer.as_str(),
        // A number in the last label: what a resolver or the C library
        // reads as an address is no host's name.
        "127.1",
        "0x7f.1",
        "printer.0x7f",
    ] {
        assert_eq!(name::lower_case_host_labels(refused), None, "{refused:?}");
    }
}

/// A name of the project's ([`name::is_name`]): one lower-case host label
/// whose first character is a letter, at most `longest` characters and
/// never more than 63. The table where cases from other crates' copies of
/// the rule are added. Technique: boundary values -- `longest` characters
/// taken and one more refused, for several `longest`; 63 and 64 under a
/// `longest` above 63 -- and equivalence classes of the first and the last
/// character: a letter, a digit, a hyphen. Oracle: RFC 1123 section 2.1's
/// label (a hyphen never at its edge), RFC 1035 section 2.3.4's 63 octets,
/// and the rule's own text: a letter first.
///
/// Verifies: S-NAME-1.
#[test]
fn a_project_name_is_one_lower_case_host_label_that_begins_with_a_letter() {
    for longest in [1, 8, 32, LONGEST_LABEL] {
        let at = "a".repeat(longest);
        assert!(name::is_name(&at, longest), "{longest}");
        assert!(!name::is_name(&format!("{at}a"), longest), "{longest}");
    }
    for longest in [LONGEST_LABEL + 1, 100, usize::MAX] {
        assert!(name::is_name(&"a".repeat(LONGEST_LABEL), longest));
        assert!(!name::is_name(&"a".repeat(LONGEST_LABEL + 1), longest));
    }
    assert!(!name::is_name("a", 0));
    let longest = "a".repeat(LONGEST_LABEL);
    for taken in [
        "a",
        "ab",
        "a1",
        "a-b",
        "a-1",
        "printer-2",
        "z9",
        "lan",
        "gw-berlin",
        "app2",
        "x-1-y",
        "wan",
        "wan-1",
        "nick-2",
        longest.as_str(),
    ] {
        assert!(name::is_name(taken, LONGEST_LABEL), "{taken:?}");
    }
    let longer = "a".repeat(LONGEST_LABEL + 1);
    for refused in [
        "",
        "1a",
        "-a",
        "a-",
        "Aa",
        "aB",
        "a_b",
        "a.b",
        "a b",
        "\u{e4}b",
        "Lan",
        "Wan",
        "Nick",
        "1lan",
        "1wan",
        "-lan",
        "_wan",
        "lan-",
        "wan-",
        "lan_2",
        "guest_2",
        "l.an",
        "wan.1",
        "l\u{e4}den",
        "w\u{e4}n",
        "wan 1",
        "anna,ben",
        longer.as_str(),
    ] {
        assert!(!name::is_name(refused, LONGEST_LABEL), "{refused:?}");
    }
    assert!(!name::is_name("sixteen-letters1", 15));
}

/// A name normalised is its text in lower case without a final dot, one
/// spelling for every case it is written in; the root `.`. Technique:
/// equivalence classes -- mixed case with and without a final dot, a host
/// name's text, an escaped dot, the root. Oracle: RFC 4343 section 3 (ASCII
/// letters alone fold) and RFC 1035 section 5.1's text, which the crate's
/// `Display` writes.
#[test]
fn a_name_normalised_is_its_text_in_lower_case_without_a_final_dot() {
    assert_eq!(name("Printer.LAN.").normalised(), "printer.lan");
    assert_eq!(name("Printer.LAN").normalised(), "printer.lan");
    assert_eq!(
        name::host("Printer.LAN").expect("a host name").normalised(),
        "printer.lan"
    );
    assert_eq!(Name::root().normalised(), ".");
    assert_eq!(name(r"A\.B.Example").normalised(), r"a\.b.example");
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]

    /// Verifies: decision 0271's one name rule -- a name of the project's,
    /// defined over the host-name rule, takes exactly what the one-label
    /// grammar took before: a label of lower-case letters, digits and
    /// hyphens, one to 63 of them, a letter first, no hyphen last, at most
    /// `longest`. Technique: differential, against that grammar written out
    /// here, over texts of the characters a host name's text may hold and
    /// some it may not. Oracle: the grammar as it stood.
    #[test]
    fn a_name_of_the_project_s_takes_what_its_grammar_took(
        text in "[a-zA-Z0-9._-]{0,70}",
        longest in 0_usize..80,
    ) {
        let label = text.as_bytes();
        let before = text.len() <= longest
            && text.starts_with(|first: char| first.is_ascii_lowercase())
            && label.len() <= LONGEST_LABEL
            && label.last() != Some(&b'-')
            && label
                .iter()
                .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || *byte == b'-');
        prop_assert_eq!(name::is_name(&text, longest), before, "{:?}", text);
    }
}
