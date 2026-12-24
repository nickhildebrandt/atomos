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
