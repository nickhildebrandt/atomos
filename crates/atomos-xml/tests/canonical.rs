// SPDX-License-Identifier: Apache-2.0

//! Exclusive XML Canonicalization 1.0 held to libxml2's (the canonicaliser
//! xmlsec1 signs and verifies with) and to the Recommendation's own
//! examples and rules; the document as written held to what was written.
//!
//! The lab: `tests/fixtures/canonical/<case>.xml` and its canonical form
//! `<case>.c14n`, made by libxml2 2.9.14 through lxml 5.4.0
//! (`etree.tostring(target, method="c14n", exclusive=True,
//! with_comments=False, inclusive_ns_prefixes=...)`, the element left out
//! removed from the tree first with the text after it kept), and
//! `cases.tsv`, each case's input, apex, left-out element and
//! `InclusiveNamespaces` `PrefixList`. The two `w3c-section-2-2` cases are
//! the Recommendation's section 2.2 examples; the three `w3c-merlin` cases
//! are W3C's exclusive canonicalisation interoperability case
//! `merlin-exc-c14n-one` (the XML Signature working group's archive,
//! 14 January 2002: its `exc-signature.xml` and its outputs `c14n-0`,
//! `c14n-1` -- the `PrefixList` `bar #default` -- and `c14n-4`, as
//! published; its two outputs with comments are of a form atomos does not
//! render).

use std::fmt::Write as _;

use atomos_xml::canonical::{Inclusive, Subset, exclusive};
use atomos_xml::document::{Content, Document, read};
use atomos_xml::{Bounds, Error};
use proptest::prelude::*;

/// Bounds no lab case comes near.
const BOUNDS: Bounds = Bounds {
    bytes: 1 << 20,
    depth: 32,
    elements: 1024,
    attributes: 32,
    declarations: 32,
    text: 1 << 16,
    namespaces: 32,
    definitions: 0,
};

/// The lab's directory.
const LAB: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/canonical");

fn document(text: &str) -> Document {
    read(text.as_bytes(), &BOUNDS)
        .unwrap_or_else(|error| panic!("{text}: {}", atomos_error::said(&error)))
}

fn canonical(text: &str, subset: Subset, inclusive: &Inclusive) -> String {
    let bytes = exclusive(&document(text), subset, inclusive).expect("an apex of the document");
    String::from_utf8(bytes).expect("UTF-8")
}

/// The `PrefixList` `text` writes, within the lab's bounds.
fn list(text: &str) -> Inclusive {
    Inclusive::parsed(text, &BOUNDS)
        .unwrap_or_else(|overlong| panic!("{text}: {}", atomos_error::said(&overlong)))
}

const WHOLE: Subset = Subset {
    apex: None,
    omitted: None,
};

/// Verifies: REQ-SIGN-157. Technique: differential testing against a
/// reference implementation, over the equivalence classes of the
/// Recommendation's rules (a namespace used visibly or not, redeclared,
/// the default undeclared, an attribute's order and escaping, text's
/// escaping, processing instructions inside and outside the root, the
/// subset's apex, an element left out, the `PrefixList`, XML's own
/// attributes, characters beyond the Basic Multilingual Plane). Oracle:
/// libxml2's canonical form of each case, recorded in the lab, and W3C's
/// interoperability outputs for its own case.
#[test]
fn every_lab_case_is_rendered_as_its_oracle_renders_it() {
    let cases = std::fs::read_to_string(format!("{LAB}/cases.tsv")).expect("the lab's cases");
    let mut ran = 0;
    for line in cases.lines().filter(|line| !line.starts_with('#')) {
        let fields: Vec<&str> = line.split('\t').collect();
        let [name, input, apex, omitted, inclusive] = fields[..] else {
            panic!("a case of five fields: {line}");
        };
        let input = std::fs::read_to_string(format!("{LAB}/{input}.xml")).expect("the input");
        let wanted = std::fs::read(format!("{LAB}/{name}.c14n")).expect("the canonical form");
        let ordinal = |field: &str| field.parse::<usize>().ok();
        let subset = Subset {
            apex: ordinal(apex),
            omitted: ordinal(omitted),
        };
        let made = exclusive(&document(&input), subset, &list(inclusive))
            .expect("an apex of the document");
        assert_eq!(
            String::from_utf8_lossy(&made),
            String::from_utf8_lossy(&wanted),
            "{name}"
        );
        ran += 1;
    }
    assert_eq!(ran, 16, "every case of the lab ran");
}

/// Verifies: REQ-SIGN-157. Technique: example-based testing of the rule
/// on the `InclusiveNamespaces` `PrefixList`'s `#default`. Oracle: the
/// Recommendation, section 3: a prefix of the list is rendered as
/// Canonical XML renders it, used visibly or not, so the default namespace
/// in scope at the apex is declared there, and not again below it.
#[test]
fn the_default_namespace_listed_is_rendered_at_the_apex_whether_used_or_not() {
    let text = "<a xmlns=\"urn:d\" xmlns:p=\"urn:p\"><p:b><p:c/></p:b></a>";
    let apex = Subset {
        apex: Some(1),
        omitted: None,
    };
    assert_eq!(
        canonical(text, apex, &list(" #default\t")),
        "<p:b xmlns=\"urn:d\" xmlns:p=\"urn:p\"><p:c></p:c></p:b>"
    );
    assert_eq!(
        canonical(text, apex, &Inclusive::default()),
        "<p:b xmlns:p=\"urn:p\"><p:c></p:c></p:b>"
    );
    // A prefix listed that is not in scope declares nothing.
    assert_eq!(
        canonical(text, apex, &list("q")),
        "<p:b xmlns:p=\"urn:p\"><p:c></p:c></p:b>"
    );
    // The default namespace undeclared below one rendered is rendered
    // empty where listed, and not where it was never rendered.
    assert_eq!(
        canonical(
            "<a xmlns=\"urn:d\"><p:b xmlns:p=\"urn:p\" xmlns=\"\"/></a>",
            WHOLE,
            &list("#default")
        ),
        "<a xmlns=\"urn:d\"><p:b xmlns=\"\" xmlns:p=\"urn:p\"></p:b></a>"
    );
    assert_eq!(
        canonical(
            "<p:b xmlns:p=\"urn:p\" xmlns=\"\"/>",
            WHOLE,
            &list("#default")
        ),
        "<p:b xmlns:p=\"urn:p\"></p:b>"
    );
}

/// Verifies: REQ-SIGN-157. Technique: example-based testing of the
/// subset's bounds. Oracle: the subset's definition -- an apex that is no
/// element of the document is none to render, and an apex left out renders
/// nothing.
#[test]
fn an_apex_beyond_the_document_is_none_and_an_apex_left_out_is_nothing() {
    let document = document("<a><b/><c><d/></c></a>");
    let none = Inclusive::default();
    for apex in [4, 99] {
        let subset = Subset {
            apex: Some(apex),
            omitted: None,
        };
        assert_eq!(exclusive(&document, subset, &none), None, "{apex}");
    }
    let subset = Subset {
        apex: Some(3),
        omitted: None,
    };
    assert_eq!(
        exclusive(&document, subset, &none).as_deref(),
        Some(&b"<d></d>"[..])
    );
    let subset = Subset {
        apex: Some(2),
        omitted: Some(2),
    };
    assert_eq!(
        exclusive(&document, subset, &none).as_deref(),
        Some(&b""[..])
    );
}

/// Verifies: REQ-SIGN-157. Technique: example-based testing of the
/// document as written. Oracle: the input's own text -- prefixes,
/// declarations, attributes in the order written, text between elements,
/// processing instructions where they stand, comments passed over.
#[test]
fn the_document_holds_what_was_written_in_the_order_written() {
    let document = document(
        "<?first one?><p:a xmlns:p=\"urn:p\" xmlns=\"\" z=\"1\" p:y=\"2\">x<!-- c -->y<b/>&amp;<?pi?></p:a><?last?>",
    );
    assert_eq!(document.before.len(), 1);
    assert_eq!(document.before[0].target, "first");
    assert_eq!(document.before[0].data, "one");
    assert_eq!(document.after[0].target, "last");
    assert_eq!(document.after[0].data, "");
    let root = &document.root;
    assert_eq!(root.ordinal, 0);
    assert_eq!(root.prefix.as_deref(), Some("p"));
    assert_eq!(document.uri_of(root.namespace), "urn:p");
    let declared: Vec<_> = root
        .declarations
        .iter()
        .map(|declaration| {
            (
                declaration.prefix.as_deref(),
                document.uri_of(declaration.namespace),
            )
        })
        .collect();
    assert_eq!(declared, [(Some("p"), "urn:p"), (None, "")]);
    let attributes: Vec<_> = root
        .attributes
        .iter()
        .map(|attribute| {
            (
                attribute.prefix.as_deref(),
                attribute.name.as_str(),
                attribute.value.as_str(),
            )
        })
        .collect();
    assert_eq!(attributes, [(None, "z", "1"), (Some("p"), "y", "2")]);
    assert_eq!(root.attribute("z"), Some("1"));
    assert_eq!(root.attribute("y"), None);
    assert!(matches!(&root.content[0], Content::Text(text) if text == "xy"));
    assert!(matches!(&root.content[1], Content::Element(b) if b.name == "b" && b.ordinal == 1));
    assert!(matches!(&root.content[2], Content::Text(text) if text == "&"));
    assert!(matches!(&root.content[3], Content::Instruction(pi) if pi.target == "pi"));
    assert_eq!(root.text(), "xy&");
    assert_eq!(document.element(1).map(|b| b.name.as_str()), Some("b"));
    assert_eq!(document.element(2), None);
    assert_eq!(
        root.find(&|node| node.name == "b").map(|b| b.ordinal),
        Some(1)
    );
    let lines = read(b"<a><?p one\r\ntwo\rthree\nfour?></a>", &BOUNDS).expect("read");
    assert!(
        matches!(&lines.root.content[0], Content::Instruction(pi) if pi.data == "one\ntwo\nthree\nfour"),
        "an instruction's line ends normalised as XML normalises a document's: {:?}",
        lines.root.content
    );
}

/// Verifies: REQ-SIGN-157. Technique: equivalence partitioning of where
/// the prefix `xml` stands -- an element's, an attribute's, listed in the
/// `PrefixList` and declared. Oracle: the Recommendation, which never
/// renders a declaration of `xml`, and libxml2's form of the listed case
/// (it refuses an element in XML's namespace outright).
#[test]
fn the_prefix_xml_is_never_declared() {
    let element = canonical(
        "<t:R xmlns:t=\"T\"><xml:a/></t:R>",
        WHOLE,
        &Inclusive::default(),
    );
    assert_eq!(element, "<t:R xmlns:t=\"T\"><xml:a></xml:a></t:R>");
    let listed = canonical(
        "<R xmlns:xml=\"http://www.w3.org/XML/1998/namespace\"><a xml:lang=\"en\"/></R>",
        WHOLE,
        &list("xml"),
    );
    assert_eq!(listed, "<R><a xml:lang=\"en\"></a></R>");
}

/// Verifies: REQ-SIGN-157. Technique: example-based testing of the
/// refusals the document shares with the reader. Oracle: the reader's
/// stated refusals (`tests/read.rs`).
#[test]
fn the_document_is_refused_where_the_reader_refuses() {
    for (input, refused) in [
        (&b"<!DOCTYPE a><a/>"[..], "declares a document type"),
        (b"<a>&x;</a>", "the entity \"x\""),
        (b"<p:a/>", "the prefix \"p\""),
        (b"<?pi \xff?><a/>", "no part of a UTF-8 character"),
        (b"<?pi \x01?><a/>", "a character"),
        (b"<a/><b/>", "a second root"),
        (b"<a>", "no root element"),
        (b"<a v/>", "a start tag is not written as XML writes one"),
        (b"<\xff/>", "no part of a UTF-8 character"),
        (b"<\xff:a/>", "no part of a UTF-8 character"),
        (b"<a><!-- a -- b --></a>", "`--`"),
    ] {
        let error: Error = read(input, &BOUNDS).expect_err("refused");
        let said = atomos_error::said(&error);
        assert!(said.contains(refused), "{said}");
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: REQ-SIGN-157. Technique: property-based testing over
    /// arbitrary elements of text, attributes and nesting. Oracle: the
    /// Recommendation's idempotence -- the canonical form, read and
    /// canonicalised again, is itself.
    #[test]
    fn a_canonical_form_is_its_own_canonical_form(
        names in proptest::collection::vec("[a-c]{1,3}", 1..6),
        values in proptest::collection::vec("\\PC{0,12}", 1..6),
        texts in proptest::collection::vec("\\PC{0,12}", 1..6),
    ) {
        let mut text = String::from("<r xmlns:p=\"urn:p\" xmlns=\"urn:d\">");
        for ((name, value), body) in names.iter().zip(&values).zip(&texts) {
            let _ = write!(
                text,
                "<p:{name} {name}=\"{}\" p:at=\"1\">{}</p:{name}>",
                atomos_xml::escaped(value),
                atomos_xml::escaped(body),
            );
        }
        text.push_str("</r>");
        let Ok(read) = read(text.as_bytes(), &BOUNDS) else {
            // A character XML cannot hold; refused, as it must be.
            return Ok(());
        };
        let once = exclusive(&read, WHOLE, &Inclusive::default()).expect("the document");
        let again = exclusive(&document(std::str::from_utf8(&once).expect("UTF-8")), WHOLE, &Inclusive::default())
            .expect("the document");
        prop_assert_eq!(once, again);
    }
}

/// Verifies: REQ-SIGN-157. Technique: equivalence partitioning of a
/// `PrefixList`: each prefix named once, named again, and `#default`
/// named twice. Oracle: the Recommendation, whose list is a set: a
/// prefix named twice renders as one named once.
#[test]
fn a_prefix_named_twice_in_the_list_renders_as_one_named_once() {
    let text = "<a:R xmlns:a=\"A\" xmlns:b=\"B\" xmlns=\"D\"><a:x><b:y/></a:x></a:R>";
    let apex = Subset {
        apex: Some(1),
        omitted: None,
    };
    for subset in [WHOLE, apex] {
        assert_eq!(
            canonical(text, subset, &list("b b #default b #default")),
            canonical(text, subset, &list("b #default")),
        );
    }
    assert_eq!(list("b b b"), list("b"));
}

/// Verifies: REQ-SIGN-157. Technique: boundary value analysis of the
/// `PrefixList`'s distinct prefixes at the most declarations in scope the
/// bounds allow, duplicates beyond them. Oracle: the bounds: as many as
/// they allow read, one more refused, naming the bound.
#[test]
fn a_list_of_more_distinct_prefixes_than_the_bounds_hold_in_scope_is_refused() {
    let names: Vec<String> = (0..=BOUNDS.declarations).map(|n| format!("p{n}")).collect();
    let most = names[..BOUNDS.declarations].join(" ");
    assert!(Inclusive::parsed(&most, &BOUNDS).is_ok());
    assert!(Inclusive::parsed(&format!("{most} {most} p0"), &BOUNDS).is_ok());
    let refused = Inclusive::parsed(&names.join(" "), &BOUNDS).expect_err("one more");
    assert_eq!(refused.most, BOUNDS.declarations);
    assert_eq!(
        refused.to_string(),
        format!(
            "the InclusiveNamespaces PrefixList names more prefixes than the {} namespace \
             declarations a document may hold in scope",
            BOUNDS.declarations
        )
    );
}
