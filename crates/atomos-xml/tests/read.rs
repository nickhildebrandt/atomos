// SPDX-License-Identifier: Apache-2.0

//! The reader held to its bounds, to the refusals it states, and to what
//! it reads; escaping held to reading back as itself.

use atomos_xml::{Bounds, Element, Error, LONGEST_NAMESPACE, Spaces, escaped, holds, read};
use proptest::prelude::*;

/// The namespaces these tests tell apart.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Space {
    /// `urn:one`.
    One,
    /// `urn:default`.
    Default,
    /// XML's own, of `xml:space`.
    Xml,
    /// Any other.
    Other,
    /// None.
    None,
}

impl Spaces for Space {
    fn named(namespace: Option<&[u8]>) -> Self {
        match namespace {
            None => Self::None,
            Some(b"urn:one") => Self::One,
            Some(b"urn:default") => Self::Default,
            Some(b"http://www.w3.org/XML/1998/namespace") => Self::Xml,
            Some(_) => Self::Other,
        }
    }
}

const BOUNDS: Bounds = Bounds {
    bytes: 1024,
    depth: 4,
    elements: 8,
    attributes: 4,
    declarations: 3,
    text: 16,
};

fn root(text: &str) -> Element<Space> {
    read(text.as_bytes(), &BOUNDS)
        .unwrap_or_else(|error| panic!("{text}: {}", atomos_error::said(&error)))
}

fn refused(text: &[u8]) -> Error {
    read::<Space>(text, &BOUNDS).expect_err("refused")
}

#[test]
fn names_are_resolved_by_their_namespace_not_their_prefix() {
    let read = root(
        "<i xmlns:a=\"urn:one\" xmlns=\"urn:default\" a:x=\"1\" y=\"2\"><a:b/><c \
         xmlns:z=\"urn:one\" z:x=\"3\"/><d xmlns=\"\" xml:space=\"preserve\"/></i>",
    );
    assert!(read.is(Space::Default, "i"));
    assert_eq!(read.attribute("y"), Some("2"));
    assert_eq!(read.attribute("x"), None);
    assert_eq!(read.attributes[0].space, Space::One);
    assert!(read.children[0].is(Space::One, "b"));
    assert!(read.children[1].is(Space::Default, "c"));
    assert_eq!(read.children[1].attributes.len(), 1);
    assert_eq!(read.children[1].attributes[0].value, "3");
    assert!(read.children[2].is(Space::None, "d"));
    assert_eq!(read.children[2].attributes[0].space, Space::Xml);
    assert!(!read.is(Space::None, "i"));
    let other = root("<o:a xmlns:o=\"urn:another\"/>");
    assert!(other.is(Space::Other, "a"));
}

#[test]
fn children_are_found_by_namespace_and_name() {
    let read = root("<a xmlns:o=\"urn:one\"><o:v> 2.63 </o:v><o:v>9</o:v><v>1</v></a>");
    assert_eq!(read.text_of(Space::One, "v"), Some("2.63"));
    assert_eq!(read.text_of(Space::None, "v"), Some("1"));
    assert_eq!(read.all(Space::One, "v").count(), 2);
    assert!(read.child(Space::Default, "v").is_none());
    assert_eq!(read.text_of(Space::One, "absent"), None);
}

#[test]
fn text_and_values_are_put_together_with_their_references() {
    let read = root(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><a v=\"x&amp;y&#65;&#10;z\"> \
         a&amp;b&lt;c<![CDATA[<g>]]><!-- c --><?p d?></a>",
    );
    assert_eq!(read.attribute("v"), Some("x&yA\nz"));
    assert_eq!(read.text, " a&b<c<g>");
    assert_eq!(root("<a v=\"1\n2\t3\"/>").attribute("v"), Some("1 2 3"));
    assert_eq!(root("<a>&gt;&apos;&quot;&#x42;</a>").text, ">'\"B");
}

#[test]
fn a_document_beyond_its_bounds_is_refused_by_the_bound() {
    assert!(matches!(
        refused(&vec![b' '; 1025]),
        Error::Large { limit: 1024 }
    ));
    assert!(matches!(
        refused(b"<a><a><a><a><a/></a></a></a></a>"),
        Error::Deep { limit: 4 }
    ));
    assert_eq!(root("<a><a><a><a/></a></a></a>").name, "a");
    let crowded = format!("<a>{}</a>", "<b/>".repeat(8));
    assert!(matches!(
        refused(crowded.as_bytes()),
        Error::Crowded { limit: 8 }
    ));
    assert_eq!(
        root(&format!("<a>{}</a>", "<b/>".repeat(7))).children.len(),
        7
    );
    assert!(matches!(
        refused(b"<a v=\"1\" w=\"2\" x=\"3\" y=\"4\" z=\"5\"/>"),
        Error::Attributes { limit: 4 }
    ));
    assert_eq!(
        root("<a v=\"1\" w=\"2\" x=\"3\" xmlns:y=\"urn:one\"/>")
            .attributes
            .len(),
        3
    );
    assert!(matches!(
        refused(b"<a>01234567890123456</a>"),
        Error::Long { limit: 16 }
    ));
    assert!(matches!(
        refused(b"<a>0123456789012345&amp;</a>"),
        Error::Long { limit: 16 }
    ));
    assert_eq!(root("<a>012345678901234&amp;</a>").text.len(), 16);
    assert!(matches!(
        refused(b"<!--01234567890123456--><a/>"),
        Error::Long { limit: 16 }
    ));
    assert_eq!(
        root("<!--0123456789012345--><a/>").comment.as_deref(),
        Some("0123456789012345")
    );
}

#[test]
fn a_comment_is_the_comment_of_the_element_it_stands_before_alone() {
    // Whitespace between keeps it; text, an element's start or end, or a
    // later comment does not; the root's may stand before it.
    let read = root(
        "<!-- root --> <r><!-- first\n second --> <a/><!-- left -->x<b/>\
         <!-- ended --><c></c><d/><!-- one --><!-- two --><e/><f><!-- in --></f><g/></r>",
    );
    assert_eq!(read.comment.as_deref(), Some(" root "));
    let comments: Vec<(&str, Option<&str>)> = read
        .children
        .iter()
        .map(|child| (child.name.as_str(), child.comment.as_deref()))
        .collect();
    assert_eq!(
        comments,
        [
            ("a", Some(" first\n second ")),
            ("b", None),
            ("c", Some(" ended ")),
            ("d", None),
            ("e", Some(" two ")),
            ("f", None),
            ("g", None),
        ]
    );
    assert_eq!(
        root("<a><!-- x --><![CDATA[y]]><b/></a>").children[0].comment,
        None
    );
    assert_eq!(root("<a><!-- x -->&amp;<b/></a>").children[0].comment, None);
    assert_eq!(
        root("<a><!-- x -->&#32;<b/></a>").children[0]
            .comment
            .as_deref(),
        Some(" x ")
    );
}

#[test]
fn namespace_declarations_are_bounded_in_scope_and_in_length() {
    let declared = "<a xmlns:p=\"urn:1\" xmlns:q=\"urn:2\"><b xmlns:r=\"urn:3\"/><c \
                    xmlns:s=\"urn:4\"/></a>";
    assert_eq!(
        root(declared).children.len(),
        2,
        "each child's goes out of scope"
    );
    assert!(matches!(
        refused(b"<a xmlns:p=\"urn:1\" xmlns:q=\"urn:2\"><b xmlns:r=\"urn:3\"><c xmlns:s=\"urn:4\"/></b></a>"),
        Error::Declarations { limit: 3 }
    ));
    let at_most = format!("<a xmlns:p=\"{}\"/>", "u".repeat(LONGEST_NAMESPACE));
    assert_eq!(root(&at_most).name, "a");
    let longer = format!("<a xmlns:p=\"{}\"/>", "u".repeat(LONGEST_NAMESPACE + 1));
    assert!(matches!(
        refused(longer.as_bytes()),
        Error::Namespace { limit: 256 }
    ));
    let one_element = format!(
        "<a {}/>",
        (0..4)
            .map(|declaration| format!("xmlns:p{declaration}=\"urn:{declaration}\""))
            .collect::<Vec<_>>()
            .join(" ")
    );
    assert!(
        matches!(
            refused(one_element.as_bytes()),
            Error::Declarations { limit: 3 }
        ),
        "the tokeniser refuses more on one element before it hands it over, by the same bound"
    );
}

#[test]
fn an_attribute_given_twice_under_one_expanded_name_is_refused() {
    let twice = refused(b"<a xmlns:p=\"urn:one\" xmlns:q=\"urn:one\" p:v=\"1\" q:v=\"2\"/>");
    assert!(
        matches!(&twice, Error::Repeated(name) if name == "v"),
        "{twice:?}"
    );
    assert!(matches!(refused(b"<a v=\"1\" v=\"2\"/>"), Error::Repeated(name) if name == "v"));
    assert!(matches!(
        refused(b"<a xmlns:p=\"urn:1\" xmlns:p=\"urn:2\"/>"),
        Error::Repeated(name) if name == "xmlns:p"
    ));
    let apart = root("<a xmlns:p=\"urn:one\" xmlns:q=\"urn:two\" p:v=\"1\" q:v=\"2\"/>");
    assert_eq!(apart.attributes.len(), 2);
}

#[test]
fn declarations_entities_encodings_and_prefixes_of_its_own_are_refused() {
    let declared = refused(b"<!DOCTYPE a [<!ENTITY x \"y\">]><a>&x;</a>");
    assert!(matches!(declared, Error::Declared));
    assert!(matches!(refused(b"<a>&x;</a>"), Error::Entity(name) if name == "x"));
    assert!(matches!(refused(b"<a v=\"&x;\"/>"), Error::Entity(name) if name == "x"));
    assert!(matches!(
        refused(b"<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><a/>"),
        Error::Encoding(encoding) if encoding == "ISO-8859-1"
    ));
    assert!(matches!(refused(b"<p:a/>"), Error::Unbound(prefix) if prefix == "p"));
    assert!(matches!(refused(b"<a p:v=\"1\"/>"), Error::Unbound(prefix) if prefix == "p"));
    assert_eq!(
        root("<?xml version=\"1.0\" encoding=\"utf-8\"?><a/>").name,
        "a"
    );
    assert_eq!(root("<?xml version=\"1.0\"?><a/>").name, "a");
}

#[test]
fn what_is_no_single_well_formed_element_is_refused_and_said() {
    let unclosed = refused(b"<a><b></a>");
    assert!(
        atomos_error::said(&unclosed).starts_with("the document is no well-formed XML at byte "),
        "{}",
        atomos_error::said(&unclosed)
    );
    assert!(matches!(refused(b"<a><b>"), Error::Unended));
    assert!(matches!(refused(b""), Error::Unended));
    assert!(matches!(refused(b"<a/><b/>"), Error::Roots));
    assert!(matches!(refused(b"<a>\xff</a>"), Error::Syntax { .. }));
    assert!(matches!(
        refused(b"<a><![CDATA[\xff]]></a>"),
        Error::Syntax { .. }
    ));
    assert!(matches!(refused(b"<a>&#0;</a>"), Error::Syntax { .. }));
    assert!(matches!(refused(b"<a v/>"), Error::Syntax { .. }));
    assert!(matches!(
        refused(b"<?xml version=\"1.0\" encoding=\"\xff\"?><a/>"),
        Error::Encoding(encoding) if encoding == "\u{fffd}"
    ));
    assert_eq!(root(" <a/> ").name, "a");
}

#[test]
fn a_character_xml_cannot_hold_is_refused_wherever_it_stands() {
    for document in [
        b"<a>\x01</a>" as &[u8],
        "<a>\u{fffe}</a>".as_bytes(),
        b"<a>&#xFFFE;</a>",
        b"<a v=\"&#1;\"/>",
        b"<a><![CDATA[\x02]]></a>",
        b"<!-- \x03 --><a/>",
    ] {
        assert!(
            matches!(refused(document), Error::Character { .. }),
            "{}",
            String::from_utf8_lossy(document)
        );
    }
}

#[test]
fn a_name_of_what_xml_cannot_hold_is_refused() {
    for document in [
        b"<a\xff/>" as &[u8],
        b"<a\x01/>",
        b"<a b\x01=\"1\"/>",
        b"<a b\xfe=\"1\"/>",
    ] {
        let error = refused(document);
        assert!(
            matches!(error, Error::Character { .. }),
            "{}: {}",
            String::from_utf8_lossy(document),
            atomos_error::said(&error)
        );
    }
}

#[test]
fn text_outside_the_root_element_is_refused() {
    for document in [
        b"x<a/>" as &[u8],
        b"<a/>x",
        b"<a/>&amp;",
        b"&#32;<a/>",
        b"<a/><![CDATA[ ]]>",
    ] {
        assert!(
            matches!(refused(document), Error::Outside { .. }),
            "{}",
            String::from_utf8_lossy(document)
        );
    }
    assert_eq!(root("\r\n\t <a/> \n").name, "a");
}

#[test]
fn every_refusal_says_what_it_refuses() {
    let said = [
        (
            Error::Large { limit: 1 },
            "the document is larger than the 1 bytes it may be",
        ),
        (
            Error::Attributes { limit: 2 },
            "the document gives an element more than the 2 attributes it may have",
        ),
        (
            Error::Declarations { limit: 3 },
            "the document has more than the 3 namespace declarations in scope it may",
        ),
        (
            Error::Namespace { limit: 4 },
            "the document declares a namespace longer than the 4 bytes one may be",
        ),
        (
            Error::Long { limit: 5 },
            "the document gives an element more than the 5 bytes of text it may have",
        ),
        (
            Error::Repeated("v".to_owned()),
            "the document gives an element its attribute `v` twice",
        ),
        (
            Error::Outside { at: 6 },
            "the document holds text outside its root element, near byte 6",
        ),
    ];
    for (error, text) in said {
        assert_eq!(error.to_string(), text);
    }
}

#[test]
fn text_is_escaped_so_that_it_reads_back_as_itself() {
    assert_eq!(escaped("plain"), "plain");
    let awkward = "a<b>&\"c'\td\ne\rf";
    let escaped = escaped(awkward);
    assert_eq!(escaped, "a&lt;b&gt;&amp;&quot;c&apos;&#9;d&#10;e&#13;f");
    let document = format!("<a v=\"{escaped}\">{escaped}</a>");
    let read = read::<Space>(document.as_bytes(), &Bounds { text: 64, ..BOUNDS }).expect("read");
    assert_eq!(read.attribute("v"), Some(awkward));
    assert_eq!(read.text, awkward);
}

#[test]
fn xml_holds_what_its_production_allows_and_nothing_else() {
    for held in [
        '\t',
        '\n',
        '\r',
        ' ',
        'a',
        '\u{d7ff}',
        '\u{e000}',
        '\u{fffd}',
        '\u{10000}',
    ] {
        assert!(holds(held), "{held:?}");
    }
    for unheld in ['\0', '\u{1}', '\u{1f}', '\u{fffe}', '\u{ffff}'] {
        assert!(!holds(unheld), "{unheld:?}");
    }
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    #[test]
    fn reading_any_bytes_ends_in_a_tree_or_a_refusal(
        bytes in proptest::collection::vec(any::<u8>(), 0..512),
    ) {
        if let Ok(element) = read::<Space>(&bytes, &BOUNDS) {
            prop_assert!(element.text.len() <= BOUNDS.text);
            prop_assert!(element.comment.as_ref().is_none_or(|comment| comment.len() <= BOUNDS.text));
            prop_assert!(element.attributes.len() <= BOUNDS.attributes);
        }
    }

    #[test]
    fn any_text_xml_holds_reads_back_escaped_as_itself(text in "\\PC{0,40}") {
        let text: String = text.chars().filter(|character| holds(*character)).collect();
        let document = format!("<a v=\"{0}\">{0}</a>", escaped(&text));
        let read = read::<Space>(document.as_bytes(), &Bounds {
            text: 1024,
            ..BOUNDS
        })
        .expect("read");
        prop_assert_eq!(read.attribute("v"), Some(text.as_str()));
        prop_assert_eq!(read.text, text);
    }
}

/// polkit's DTD, as its actions' files declare it.
const POLKIT: &str = "<!DOCTYPE policyconfig PUBLIC \"-//freedesktop//DTD PolicyKit Policy \
                      Configuration 1.0//EN\" \
                      \"http://www.freedesktop.org/standards/PolicyKit/1/policyconfig.dtd\">";

fn declared(text: &str, taken: &str) -> Result<Element<Space>, Error> {
    atomos_xml::read_declared(text.as_bytes(), &LARGE, taken)
}

/// Room for a declaration's external identifier.
const LARGE: Bounds = Bounds {
    bytes: 4096,
    ..BOUNDS
};

// Requirement: a format whose files declare their type by convention is read
// with no entity of its own reaching the reader. Technique: partition of the
// declarations -- none, the type taken by an external identifier (PUBLIC,
// SYSTEM, none), another type, an internal subset, a second one, one after the
// root -- against the root element's name. Oracle: XML 1.0 section 2.8 (the
// document type declaration, the root element type) and the reader's rule
// that no entity of the document's own is read.
#[test]
fn a_document_type_is_read_by_its_external_identifier_alone_and_only_the_one_taken() {
    let taken =
        |declaration: &str| declared(&format!("{declaration}<policyconfig/>"), "policyconfig");
    for declaration in [
        POLKIT,
        "<!DOCTYPE policyconfig SYSTEM \"policyconfig.dtd\">",
        "<!DOCTYPE policyconfig>",
        "<!DOCTYPE\tpolicyconfig\nPUBLIC \"a\" \"b\">",
        "",
    ] {
        let root = taken(declaration)
            .unwrap_or_else(|error| panic!("{declaration}: {}", atomos_error::said(&error)));
        assert!(root.is(Space::None, "policyconfig"), "{declaration}");
    }
    let with_xml = format!("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n{POLKIT}\n<policyconfig/>");
    assert!(declared(&with_xml, "policyconfig").is_ok());
    // An internal subset declares entities: refused whatever its type.
    for subset in [
        "<!DOCTYPE policyconfig [<!ENTITY x \"y\">]>",
        "<!DOCTYPE policyconfig PUBLIC \"a\" \"b\" []>",
    ] {
        assert!(matches!(taken(subset), Err(Error::Declared)), "{subset}");
    }
    // Another type.
    assert!(matches!(
        taken("<!DOCTYPE busconfig PUBLIC \"a\" \"b\">"),
        Err(Error::Typed { taken, found }) if taken == "policyconfig" && found == "busconfig"
    ));
    // The type declared, and another root element.
    assert!(matches!(
        declared(&format!("{POLKIT}<busconfig/>"), "policyconfig"),
        Err(Error::Rooted { declared, found }) if declared == "policyconfig" && found == "busconfig"
    ));
    // No declaration names no type: any root element reads.
    assert!(declared("<busconfig/>", "policyconfig").is_ok());
    // Twice, and after the root element.
    assert!(matches!(
        declared(&format!("{POLKIT}{POLKIT}<policyconfig/>"), "policyconfig"),
        Err(Error::Declared | Error::Syntax { .. })
    ));
    assert!(matches!(
        declared(
            &format!("<policyconfig>{POLKIT}</policyconfig>"),
            "policyconfig"
        ),
        Err(Error::Declared | Error::Syntax { .. })
    ));
    assert!(matches!(
        declared(&format!("<policyconfig/>{POLKIT}"), "policyconfig"),
        Err(Error::Declared | Error::Syntax { .. })
    ));
    // The reader that takes none refuses the declaration it would take.
    assert!(matches!(
        read::<Space>(format!("{POLKIT}<policyconfig/>").as_bytes(), &LARGE),
        Err(Error::Declared)
    ));
    // An entity of its own is still refused below a declaration taken.
    assert!(matches!(
        declared(&format!("{POLKIT}<policyconfig>&x;</policyconfig>"), "policyconfig"),
        Err(Error::Entity(name)) if name == "x"
    ));
    assert_eq!(
        Error::Typed {
            taken: "a".to_owned(),
            found: "b".to_owned()
        }
        .to_string(),
        "the document declares the document type `b`, where `a` is read"
    );
    assert_eq!(
        Error::Rooted {
            declared: "a".to_owned(),
            found: "b".to_owned()
        }
        .to_string(),
        "the document declares the document type `a` and its root element is `b`"
    );
}
