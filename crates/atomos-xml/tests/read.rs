// SPDX-License-Identifier: Apache-2.0

//! The reader held to its bounds, to the refusals it states, and to what
//! it reads; escaping held to reading back as itself.

use atomos_text_location::Location;
use atomos_xml::{
    Bounds, Construct, Element, Error, Invalid, LONGEST_NAMESPACE, Malformed, Spaces, document,
    escaped, holds, read,
};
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

/// The refusal of `text`, its place and what it refuses.
fn refusal(text: &[u8]) -> Error {
    read::<Space>(text, &BOUNDS).expect_err("refused")
}

/// What `text` is refused for, held to the place the refusal names, `at`
/// -- the line and the column of where the refused construct starts: the
/// start tag of an element refused for its name, its attributes or their
/// values, the text, the reference, the declaration, or the `--` of a
/// comment; the document's end where it ends too soon -- and to the line
/// it renders.
fn refused(text: &[u8], at: (u64, u64)) -> Invalid {
    let error = refusal(text);
    let document = String::from_utf8_lossy(text);
    assert_eq!(
        (error.at.line(), error.at.column()),
        at,
        "{document}: {}",
        atomos_error::said(&error)
    );
    let said = atomos_error::said(&error);
    assert!(
        said.starts_with(&format!(
            "the XML document, at line {}, column {}: ",
            at.0, at.1
        )),
        "{document}: {said}"
    );
    error.why
}

/// The line and the column a refusal of `text` names.
fn place(text: &[u8]) -> (u64, u64) {
    let at = refusal(text).at;
    (at.line(), at.column())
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
        refused(&vec![b' '; 1025], (1, 1)),
        Invalid::Large { limit: 1024 }
    ));
    assert!(matches!(
        // The fifth <a>, one too deep.
        refused(b"<a><a><a><a><a/></a></a></a></a>", (1, 13)),
        Invalid::Deep { limit: 4 }
    ));
    assert_eq!(root("<a><a><a><a/></a></a></a>").name, "a");
    let crowded = format!("<a>{}</a>", "<b/>".repeat(8));
    assert!(matches!(
        // The ninth element, the eighth <b/>.
        refused(crowded.as_bytes(), (1, 32)),
        Invalid::Crowded { limit: 8 }
    ));
    assert_eq!(
        root(&format!("<a>{}</a>", "<b/>".repeat(7))).children.len(),
        7
    );
    assert!(matches!(
        refused(b"<a v=\"1\" w=\"2\" x=\"3\" y=\"4\" z=\"5\"/>", (1, 1)),
        Invalid::Attributes { limit: 4 }
    ));
    assert_eq!(
        root("<a v=\"1\" w=\"2\" x=\"3\" xmlns:y=\"urn:one\"/>")
            .attributes
            .len(),
        3
    );
    assert!(matches!(
        refused(b"<a>01234567890123456</a>", (1, 4)),
        Invalid::Long { limit: 16 }
    ));
    assert!(matches!(
        // The reference that takes the text past its bound.
        refused(b"<a>0123456789012345&amp;</a>", (1, 20)),
        Invalid::Long { limit: 16 }
    ));
    assert_eq!(root("<a>012345678901234&amp;</a>").text.len(), 16);
    assert!(matches!(
        refused(b"<!--01234567890123456--><a/>", (1, 1)),
        Invalid::Long { limit: 16 }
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
        // <c>, whose declaration is the fourth in scope.
        refused(
            b"<a xmlns:p=\"urn:1\" xmlns:q=\"urn:2\"><b xmlns:r=\"urn:3\"><c xmlns:s=\"urn:4\"/></b></a>",
            (1, 55)
        ),
        Invalid::Declarations { limit: 3 }
    ));
    let at_most = format!("<a xmlns:p=\"{}\"/>", "u".repeat(LONGEST_NAMESPACE));
    assert_eq!(root(&at_most).name, "a");
    let longer = format!("<a xmlns:p=\"{}\"/>", "u".repeat(LONGEST_NAMESPACE + 1));
    assert!(matches!(
        refused(longer.as_bytes(), (1, 1)),
        Invalid::Namespace { limit: 256 }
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
            refused(one_element.as_bytes(), (1, 1)),
            Invalid::Declarations { limit: 3 }
        ),
        "the tokeniser refuses more on one element before it hands it over, by the same bound"
    );
}

#[test]
fn an_attribute_given_twice_under_one_expanded_name_is_refused() {
    let twice = refused(
        b"<a xmlns:p=\"urn:one\" xmlns:q=\"urn:one\" p:v=\"1\" q:v=\"2\"/>",
        (1, 1),
    );
    assert!(
        matches!(&twice, Invalid::Repeated(name) if name == "v"),
        "{twice:?}"
    );
    assert!(
        matches!(refused(b"<a v=\"1\" v=\"2\"/>", (1, 1)), Invalid::Repeated(name) if name == "v")
    );
    assert!(matches!(
        refused(b"<a xmlns:p=\"urn:1\" xmlns:p=\"urn:2\"/>", (1, 1)),
        Invalid::Repeated(name) if name == "xmlns:p"
    ));
    let apart = root("<a xmlns:p=\"urn:one\" xmlns:q=\"urn:two\" p:v=\"1\" q:v=\"2\"/>");
    assert_eq!(apart.attributes.len(), 2);
    let respelled = refused(
        b"<a xmlns:p=\"urn:one\" xmlns:q=\"urn:&#111;ne\" p:v=\"1\" q:v=\"2\"/>",
        (1, 1),
    );
    assert!(
        matches!(&respelled, Invalid::Repeated(name) if name == "v"),
        "one namespace however spelled: {respelled:?}"
    );
}

/// Verifies: REQ-SIGN-157. Technique: partition. Oracle: specification.
///
/// A namespace's spellings -- literal, by a character reference, by a
/// predefined entity -- are held to the URI they resolve to (Namespaces in
/// XML 1.0, section 3), which is what canonicalisation renders. A reader
/// that took the declaration as written would put a respelled default
/// namespace's elements out of the document's namespace, where a signature
/// over the canonical form would not see the difference; and a reserved
/// namespace respelled is refused as the one written plainly is.
#[test]
fn a_namespace_is_its_uri_however_its_declaration_spells_it() {
    let read = root(
        "<a xmlns=\"urn:one\"><b xmlns=\"urn:&#111;ne\"/><c xmlns:p=\"urn:o&#x6e;e\"><p:d/></c></a>",
    );
    assert!(read.is(Space::One, "a"));
    assert!(read.children[0].is(Space::One, "b"), "{read:?}");
    assert!(read.children[1].children[0].is(Space::One, "d"), "{read:?}");
    let amp = root("<a xmlns=\"urn:x?a&amp;b\"/>");
    assert_eq!(amp.space, Space::Other);
    let undeclared = root("<a xmlns=\"urn:one\"><b xmlns=\"\"/></a>");
    assert!(undeclared.children[0].is(Space::None, "b"));
    assert!(matches!(
        refused(b"<a xmlns:p=\"urn:one\"><b xmlns:p=\"\"><p:c/></b></a>", (1, 22)),
        Invalid::Reserved(name) if name == "xmlns:p"
    ));
    assert!(matches!(
        refused(b"<a><b:c/></a>", (1, 4)),
        Invalid::Unbound(prefix) if prefix == "b"
    ));
    for (text, name) in [
        (
            &b"<a xmlns:p=\"http&#58;//www.w3.org/XML/1998/namespace\"/>"[..],
            "xmlns:p",
        ),
        (
            b"<a xmlns:p=\"http&#x3a;//www.w3.org/2000/xmlns/\"/>",
            "xmlns:p",
        ),
        (
            b"<a xmlns=\"http&#58;//www.w3.org/XML/1998/namespace\"/>",
            "xmlns",
        ),
        (b"<a xmlns=\"http&#58;//www.w3.org/2000/xmlns/\"/>", "xmlns"),
    ] {
        assert!(
            matches!(refused(text, (1, 1)), Invalid::Reserved(said) if said == name),
            "{}",
            String::from_utf8_lossy(text)
        );
    }
    assert!(matches!(
        refused(b"<a xmlns:p=\"&x;\"/>", (1, 1)),
        Invalid::Entity(name) if name == "x"
    ));
}

/// Verifies: REQ-SIGN-157. Technique: boundary. Oracle: specification.
///
/// A document as written keeps its processing instructions, and counts
/// them against the bound of elements as elements, so that a document of
/// many short instructions holds no more than its bound; the resolved tree
/// passes over them, and holds them to nothing but the bytes.
#[test]
fn processing_instructions_count_against_the_bound_of_elements_where_kept() {
    let read_whole = |text: &str| document::read(text.as_bytes(), &BOUNDS);
    let seven = format!("<a>{}</a>", "<?p?>".repeat(7));
    assert_eq!(
        read_whole(&seven).map(|read| read.root.content.len()).ok(),
        Some(7)
    );
    for (text, at) in [
        (format!("<a>{}</a>", "<?p?>".repeat(8)), (1, 39)),
        (format!("{}<a/>", "<?p?>".repeat(8)), (1, 41)),
    ] {
        let error = read_whole(&text).expect_err("crowded");
        assert_eq!((error.at.line(), error.at.column()), at, "{text}");
        assert!(matches!(error.why, Invalid::Crowded { limit: 8 }), "{text}");
        assert_eq!(root(&text).name, "a");
    }
    assert!(matches!(
        refused(b"<a><?p \xff?></a>", (1, 8)),
        Invalid::Unicode
    ));
    assert!(matches!(
        refused(b"<a><?p \x01?></a>", (1, 4)),
        Invalid::Character
    ));
}

#[test]
fn declarations_entities_encodings_and_prefixes_of_its_own_are_refused() {
    let declared = refused(b"<!DOCTYPE a [<!ENTITY x \"y\">]><a>&x;</a>", (1, 1));
    assert!(matches!(declared, Invalid::Declared));
    assert!(matches!(refused(b"<a>&x;</a>", (1, 4)), Invalid::Entity(name) if name == "x"));
    // In a value: the start tag the value is of.
    assert!(matches!(refused(b"<a v=\"&x;\"/>", (1, 1)), Invalid::Entity(name) if name == "x"));
    assert!(matches!(
        refused(b"<?xml version=\"1.0\" encoding=\"ISO-8859-1\"?><a/>", (1, 1)),
        Invalid::Encoding(encoding) if encoding == "ISO-8859-1"
    ));
    assert!(matches!(refused(b"<p:a/>", (1, 1)), Invalid::Unbound(prefix) if prefix == "p"));
    assert!(
        matches!(refused(b"<a>\n <a p:v=\"1\"/></a>", (2, 2)), Invalid::Unbound(prefix) if prefix == "p")
    );
    assert_eq!(
        root("<?xml version=\"1.0\" encoding=\"utf-8\"?><a/>").name,
        "a"
    );
    assert_eq!(root("<?xml version=\"1.0\"?><a/>").name, "a");
}

#[test]
fn what_is_no_single_well_formed_element_is_refused_and_said() {
    let unclosed = refusal(b"<a><b></a>");
    assert!(
        atomos_error::said(&unclosed).starts_with(
            "the XML document, at line 1, column 7: the document is no well-formed XML: "
        ),
        "{}",
        atomos_error::said(&unclosed)
    );
    // Ended too soon: the document's end.
    assert!(matches!(refused(b"<a><b>", (1, 7)), Invalid::Unended));
    assert!(matches!(refused(b"", (1, 1)), Invalid::Unended));
    // The second root.
    assert!(matches!(refused(b"<a/>\n<b/>", (2, 1)), Invalid::Roots));
    assert!(matches!(
        refused(b"<a>&#0;</a>", (1, 4)),
        Invalid::Character
    ));
    // An attribute that is no attribute: its start tag.
    assert!(matches!(refused(b"<a v/>", (1, 1)), Invalid::Syntax(_)));
    assert_eq!(root(" <a/> ").name, "a");
}

#[test]
fn a_character_xml_cannot_hold_is_refused_wherever_it_stands() {
    // The text, the reference, the start tag of a value, the section,
    // the comment.
    for (document, at) in [
        (b"<a>\x01</a>" as &[u8], (1, 4)),
        ("<a>\u{fffe}</a>".as_bytes(), (1, 4)),
        (b"<a>&#xFFFE;</a>", (1, 4)),
        (b"<a v=\"&#1;\"/>", (1, 1)),
        (b"<a>\n<![CDATA[\x02]]></a>", (2, 1)),
        (b"<!-- \x03 --><a/>", (1, 1)),
    ] {
        assert!(
            matches!(refused(document, at), Invalid::Character),
            "{}",
            String::from_utf8_lossy(document)
        );
    }
}

/// Verifies: a byte that is no UTF-8 is refused wherever it stands, at
/// its own place -- in a comment and a processing instruction too, which
/// the tokeniser passes over unread. Technique: equivalence partitioning
/// over the places a byte can stand. Oracle: XML 1.0, section 4.3.3 (an
/// entity not in its encoding is a fatal error); the place counted by
/// hand.
#[test]
fn a_byte_that_is_no_utf_8_is_refused_at_its_place_wherever_it_stands() {
    for (document, column) in [
        (b"<a>\xff</a>" as &[u8], 4),
        (b"<a><![CDATA[\xff]]></a>", 13),
        (b"<?xml version=\"1.0\" encoding=\"\xff\"?><a/>", 31),
        (b"<a\xff/>", 3),
        (b"<a b\xfe=\"1\"/>", 5),
        (b"<a><!--\xff--><b/></a>", 8),
        (b"<?p \xff?><a/>", 5),
        (b"<a>\xc3</a>", 4),
    ] {
        let error = atomos_xml::read::<Space>(document, &BOUNDS).expect_err("refused");
        assert!(
            matches!(error.why, Invalid::Unicode),
            "{}: {}",
            String::from_utf8_lossy(document),
            atomos_error::said(&error)
        );
        assert_eq!(
            (
                error.at.line(),
                error.at.column(),
                u64::try_from(error.at.offset()).expect("an offset")
            ),
            (1, column, column - 1),
            "{}",
            String::from_utf8_lossy(document)
        );
    }
}

#[test]
fn a_name_of_what_xml_cannot_hold_is_refused() {
    for (document, at) in [
        (b"<a\x01/>" as &[u8], (1, 1)),
        (b"<a>\n  <a b\x01=\"1\"/></a>", (2, 3)),
        (b"<p\x01:a/>", (1, 1)),
    ] {
        let error = refused(document, at);
        assert!(
            matches!(error, Invalid::Character),
            "{}: {}",
            String::from_utf8_lossy(document),
            atomos_error::said(&error)
        );
    }
}

#[test]
fn text_outside_the_root_element_is_refused() {
    for (document, at) in [
        (b"x<a/>" as &[u8], (1, 1)),
        (b"<a/>x", (1, 5)),
        (b"<a/>\n&amp;", (2, 1)),
        (b"&#32;<a/>", (1, 1)),
        (b"<a/><![CDATA[ ]]>", (1, 5)),
    ] {
        assert!(
            matches!(refused(document, at), Invalid::Outside),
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
            Invalid::Large { limit: 1 },
            "the document is larger than the 1 bytes it may be",
        ),
        (
            Invalid::Attributes { limit: 2 },
            "the document gives an element more than the 2 attributes it may have",
        ),
        (
            Invalid::Declarations { limit: 3 },
            "the document has more than the 3 namespace declarations in scope it may",
        ),
        (
            Invalid::Namespace { limit: 4 },
            "the document declares a namespace longer than the 4 bytes one may be",
        ),
        (
            Invalid::Long { limit: 5 },
            "the document gives an element more than the 5 bytes of text it may have",
        ),
        (
            Invalid::Repeated("v".to_owned()),
            "the document gives an element its attribute `v` twice",
        ),
        (
            Invalid::Outside,
            "the document holds text outside its root element",
        ),
        (
            Invalid::Comment,
            "the document holds a comment with `--` inside it, which XML forbids",
        ),
        (
            Invalid::Placed,
            "the document declares itself XML other than at its start",
        ),
        (
            Invalid::Version("2.0".to_owned()),
            "the document declares XML version `2.0`, which is no version 1.x",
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

/// Verifies: XML 1.0 section 2.5 (a comment's grammar). Technique:
/// partition. Oracle: the specification -- the string `--` must not occur
/// within a comment, a fatal error.
#[test]
fn a_comment_holding_two_hyphens_is_refused_where_it_stands() {
    assert!(matches!(
        refused(b"<a><!-- x -- y --></a>", (1, 11)),
        Invalid::Comment
    ));
    // The first two of the four hyphens after the x.
    assert!(matches!(
        refused(b"<a/>\n<!-- x---->", (2, 7)),
        Invalid::Comment
    ));
    // The place is the two hyphens', where the comment breaks its grammar.
    assert_eq!(place(b"<a>\n  <!-- x -- y --></a>"), (2, 10));
    assert_eq!(root("<a><!-- x - y --><!----></a>").name, "a");
}

/// Verifies: XML 1.0 section 2.8 (production 23, the prolog: an XML
/// declaration is the first thing a document holds, of a version 1.x,
/// read as 1.0) and section 4.3.3 (a byte order mark may begin a UTF-8
/// entity). Technique: partition and boundary. Oracle: the specification.
#[test]
fn an_xml_declaration_stands_first_and_declares_a_version_1_x() {
    // Each the late declaration's place.
    for (late, at) in [
        (b" <?xml version=\"1.0\"?><a/>" as &[u8], (1, 2)),
        (b"\n<?xml version=\"1.0\"?><a/>", (2, 1)),
        (b"<!-- c --><?xml version=\"1.0\"?><a/>", (1, 11)),
        (
            b"<?xml version=\"1.0\"?><?xml version=\"1.0\"?><a/>",
            (1, 22),
        ),
        (b"<a/><?xml version=\"1.0\"?>", (1, 5)),
    ] {
        assert!(
            matches!(refused(late, at), Invalid::Placed),
            "{}",
            String::from_utf8_lossy(late)
        );
    }
    assert_eq!(place(b"<!-- c -->\n<?xml version=\"1.0\"?><a/>"), (2, 1));
    // A document of a version 1.x is read as one of 1.0 (section 2.8).
    assert_eq!(root("<?xml version=\"1.1\"?><a/>").name, "a");
    for version in ["2.0", "1.0 ", "1."] {
        let document = format!("<?xml version=\"{version}\"?><a/>");
        assert!(
            matches!(refused(document.as_bytes(), (1, 1)), Invalid::Version(found) if found == version),
            "{document}"
        );
    }
    assert!(matches!(
        refused(b"<?xml encoding=\"UTF-8\"?><a/>", (1, 1)),
        Invalid::Syntax(_)
    ));
    assert_eq!(root("\u{feff}<?xml version=\"1.0\"?><a/>").name, "a");
    assert_eq!(
        root("<?xml version='1.0' encoding='UTF-8'?>\n<a/>").name,
        "a"
    );
}

/// Verifies: every refusal and every element is placed by its line and
/// column (CONTRIBUTING's rule for a text input's refusals). Technique:
/// boundary -- the first byte, after a line feed, after a carriage return
/// and line feed and after a carriage return alone (XML 1.0, section
/// 2.11), after characters of more than one byte. Oracle: the place
/// counted by hand in each document.
#[test]
fn an_element_and_a_refusal_are_placed_by_line_and_column() {
    let read = root("<a>\r\n  <b>\u{e9}\u{e9}<c/></b>\n<d/></a>");
    assert_eq!(read.at, Location::new(1, 1, 0));
    assert_eq!(
        (read.children[0].at.line(), read.children[0].at.column()),
        (2, 3)
    );
    let c = &read.children[0].children[0];
    assert_eq!((c.at.line(), c.at.column()), (2, 8));
    assert_eq!(c.at.offset(), 14);
    assert_eq!(
        (read.children[1].at.line(), read.children[1].at.column()),
        (3, 1)
    );
    assert_eq!(place(b"<a>\n<b>\n<c>x</c>\n<d>"), (4, 4));
    assert_eq!(place(b"<a>\n  <p:b/></a>"), (2, 3));
    let returned = root("<a>\r<b/>\r\r<c/></a>");
    assert_eq!(
        (
            returned.children[0].at.line(),
            returned.children[0].at.column()
        ),
        (2, 1)
    );
    assert_eq!(
        (
            returned.children[1].at.line(),
            returned.children[1].at.column()
        ),
        (4, 1)
    );
    assert_eq!(place(b"<a/>\n<b/>"), (2, 1));
    assert_eq!(place(b"<a>\n&x;</a>"), (2, 1));
    assert_eq!(place(&vec![b' '; 1025]), (1, 1));
    assert_eq!(place(b"<a>\n\xc3\xa9<b>\xff</b></a>"), (2, 5));
    let said = atomos_error::said(&refusal(b"<a>\n  <!DOCTYPE a></a>"));
    assert!(
        said.starts_with("the XML document, at line 2, column 3: the document declares"),
        "{said}"
    );
}

proptest! {
    #![proptest_config(atomos_testkit::properties::configuration())]
    /// Verifies: each element's place is its start tag. Technique:
    /// property over generated trees. Oracle: the byte at the place is the
    /// `<` of a tag that names the element.
    #[test]
    fn every_element_s_place_is_its_start_tag(
        names in proptest::collection::vec("[a-z]{1,3}", 1..7),
        gaps in proptest::collection::vec("[ \t\r\n\u{e9}x]{0,3}", 7),
    ) {
        let mut document = String::new();
        for (name, gap) in names.iter().zip(&gaps) {
            document.extend(["<", name, ">", gap]);
        }
        for name in names.iter().rev() {
            document.extend(["</", name, ">"]);
        }
        let read = read::<Space>(document.as_bytes(), &Bounds {
            depth: 8,
            text: 64,
            ..BOUNDS
        })
        .expect("read");
        let mut element = Some(&read);
        let mut depth = 0;
        while let Some(at) = element {
            let tag = format!("<{}>", at.name);
            prop_assert_eq!(&document[at.at.offset()..at.at.offset() + tag.len()], tag.as_str());
            prop_assert!(at.at.line() >= 1 && at.at.column() >= 1);
            element = at.children.first();
            depth += 1;
        }
        prop_assert_eq!(depth, names.len());
    }

    /// Verifies: any refusal's place lies within the document. Technique:
    /// property over arbitrary bytes. Oracle: a place is a line from one
    /// and an offset no further than the document's end.
    #[test]
    fn every_refusal_is_placed_within_the_document(
        bytes in proptest::collection::vec(any::<u8>(), 0..512),
    ) {
        if let Err(error) = read::<Space>(&bytes, &BOUNDS) {
            prop_assert!(error.at.line() >= 1 && error.at.column() >= 1);
            prop_assert!(error.at.offset() <= bytes.len());
        }
    }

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

/// Verifies: XML 1.0 section 3.3.3 and Namespaces in XML 1.0 section
/// 6.3: a value whose attribute the internal subset declares of a type
/// other than CDATA is normalised further, a namespace's among them,
/// so that two prefixes bound to one namespace after it make one
/// attribute given twice (the W3C suite's rmt-ns10-012). Technique:
/// equivalence classes of the declared type. Oracle: the
/// specifications' rules.
#[test]
fn a_value_declared_of_a_token_type_is_normalised_further() {
    let subset = "<!DOCTYPE a [<!ATTLIST a xmlns:p NMTOKEN #IMPLIED \
                  xmlns:q CDATA #IMPLIED t NMTOKENS #IMPLIED u CDATA #IMPLIED>]>";
    let twice = format!("{subset}<a xmlns:p=' urn:x ' xmlns:q='urn:x'><b p:c='1' q:c='2'/></a>");
    let error = declared(&twice, "a").expect_err("refused");
    assert!(matches!(error.why, Invalid::Repeated(ref name) if name == "c"));
    let apart = format!("{subset}<a xmlns:p='urn:x' xmlns:q=' urn:x '><b p:c='1' q:c='2'/></a>");
    declared(&apart, "a").expect("a CDATA value keeps its spaces");
    let values = format!("{subset}<a t='  x   y ' u=' x  y '/>");
    let root = declared(&values, "a").expect("read");
    let values: Vec<_> = root
        .attributes
        .iter()
        .map(|attribute| attribute.value.as_str())
        .collect();
    assert_eq!(values, ["x y", " x  y "]);
}

/// What [`declared`] refuses `text` for, where it names the place `at`.
fn refused_declared(text: &str, taken: &str, at: (u64, u64)) -> Invalid {
    let error = declared(text, taken)
        .err()
        .unwrap_or_else(|| panic!("{text} was read"));
    assert_eq!(
        (error.at.line(), error.at.column()),
        at,
        "{text}: {}",
        atomos_error::said(&error)
    );
    error.why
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
    // An internal subset of element types and attribute lists, with
    // comments between them, as shared-mime-info's definitions carry it:
    // read, its defaults not applied.
    for subset in [
        "<!DOCTYPE policyconfig PUBLIC \"a\" \"b\" []>",
        "<!DOCTYPE policyconfig[]>",
        "<!DOCTYPE policyconfig [\n<!ELEMENT policyconfig (action)*>\n<!-- a > b -->\
         <!ATTLIST policyconfig v CDATA \"a > b ]\" w CDATA '50%'>\n] >",
    ] {
        let root = taken(subset)
            .unwrap_or_else(|error| panic!("{subset}: {}", atomos_error::said(&error)));
        assert!(root.attributes.is_empty(), "{subset}");
    }
    // An internal subset that declares an entity or a notation, refers to
    // a parameter entity, holds a processing instruction, or is not ended:
    // refused whatever its type, at the declaration.
    for subset in [
        "<!DOCTYPE policyconfig [<!ENTITY x \"y\">]>",
        "<!DOCTYPE policyconfig [<!NOTATION n SYSTEM \"n\">]>",
        "<!DOCTYPE policyconfig [<!ELEMENT policyconfig %content;>]>",
        "<!DOCTYPE policyconfig [<?p i?>]>",
    ] {
        let text = format!("{subset}<policyconfig/>");
        assert!(
            matches!(
                refused_declared(&text, "policyconfig", (1, 1)),
                Invalid::Declared
            ),
            "{subset}"
        );
    }
    // Another type, at the declaration.
    assert!(matches!(
        refused_declared("<!DOCTYPE busconfig PUBLIC \"a\" \"b\"><policyconfig/>", "policyconfig", (1, 1)),
        Invalid::Typed { taken, found } if taken == "policyconfig" && found == "busconfig"
    ));
    // The type declared, and another root element: at the root element.
    let after = u64::try_from(POLKIT.len()).unwrap_or(u64::MAX) + 1;
    assert!(matches!(
        refused_declared(&format!("{POLKIT}<busconfig/>"), "policyconfig", (1, after)),
        Invalid::Rooted { declared, found } if declared == "policyconfig" && found == "busconfig"
    ));
    assert!(matches!(
        refused_declared(&format!("{POLKIT}\n  <busconfig/>"), "policyconfig", (2, 3)),
        Invalid::Rooted { .. }
    ));
    // The type names the root element as written, its prefix too.
    assert!(declared("<!DOCTYPE p:a><p:a xmlns:p='urn:p'/>", "p:a").is_ok());
    assert!(matches!(
        refused_declared("<!DOCTYPE a><p:a xmlns:p='urn:p'/>", "a", (1, 13)),
        Invalid::Rooted { declared, found } if declared == "a" && found == "p:a"
    ));
    // No declaration names no type: any root element reads.
    assert!(declared("<busconfig/>", "policyconfig").is_ok());
    // Twice, inside and after the root element: no XML (production 22, the
    // prolog), though the type is the one taken, at the second declaration.
    let second = u64::try_from(POLKIT.len()).unwrap_or(u64::MAX) + 1;
    let inside = u64::try_from("<policyconfig>".len()).unwrap_or(u64::MAX) + 1;
    let after_root = u64::try_from("<policyconfig/>".len()).unwrap_or(u64::MAX) + 1;
    for (text, column) in [
        (format!("{POLKIT}{POLKIT}<policyconfig/>"), second),
        (format!("<policyconfig>{POLKIT}</policyconfig>"), inside),
        (format!("<policyconfig/>{POLKIT}"), after_root),
    ] {
        assert!(
            matches!(
                refused_declared(&text, "policyconfig", (1, column)),
                Invalid::Syntax(Malformed::Written(Construct::DocumentType))
            ),
            "{text}"
        );
    }
    // The reader that takes none refuses the declaration it would take.
    assert!(matches!(
        refused(format!("{POLKIT}<policyconfig/>").as_bytes(), (1, 1)),
        Invalid::Declared
    ));
    // An entity of its own is still refused below a declaration taken.
    let reference = after + u64::try_from("<policyconfig>".len()).unwrap_or(u64::MAX);
    assert!(matches!(
        refused_declared(&format!("{POLKIT}<policyconfig>&x;</policyconfig>"), "policyconfig", (1, reference)),
        Invalid::Entity(name) if name == "x"
    ));
    assert_eq!(
        Invalid::Typed {
            taken: "a".to_owned(),
            found: "b".to_owned()
        }
        .to_string(),
        "the document declares the document type `b`, where `a` is read"
    );
    assert_eq!(
        Invalid::Rooted {
            declared: "a".to_owned(),
            found: "b".to_owned()
        }
        .to_string(),
        "the document declares the document type `a` and its root element is `b`"
    );
}

/// Verifies: every refusal of XML's productions says what it refuses, by
/// the construct it breaks. Technique: one case per kind and construct.
/// Oracle: the sentences written here.
#[test]
fn every_malformation_says_its_construct_and_what_breaks_it() {
    let constructs = [
        (Construct::StartTag, "a start tag"),
        (Construct::EndTag, "an end tag"),
        (Construct::Comment, "a comment"),
        (Construct::Section, "a CDATA section"),
        (Construct::Instruction, "a processing instruction"),
        (Construct::Declaration, "the XML declaration"),
        (Construct::DocumentType, "a document type declaration"),
        (Construct::Reference, "a reference"),
    ];
    for (construct, named) in constructs {
        assert_eq!(
            Malformed::Unclosed(construct).to_string(),
            format!("{named} is not closed before the document ends")
        );
        assert_eq!(
            Malformed::Written(construct).to_string(),
            format!("{named} is not written as XML writes one")
        );
    }
    let said = [
        (
            Malformed::Mismatched {
                expected: "b".to_owned(),
                found: "a".to_owned(),
            },
            "the end tag `</a>` stands where `</b>` is expected",
        ),
        (
            Malformed::Unopened("a".to_owned()),
            "the end tag `</a>` closes no element",
        ),
        (Malformed::Angle, "an attribute's value holds a `<`"),
        (
            Malformed::Section,
            "the text holds `]]>`, which only ends a CDATA section",
        ),
        (
            Malformed::Markup,
            "a `<!` begins no comment, CDATA section or document type declaration",
        ),
        (
            Malformed::Target("XML".to_owned()),
            "a processing instruction's target is `XML`, which XML reserves or forbids",
        ),
        (
            Malformed::Qualified("a:b:c".to_owned()),
            "`a:b:c` is no qualified name: a prefix and a local name, each a name without a colon, joined by one colon",
        ),
    ];
    for (malformed, text) in said {
        assert_eq!(malformed.to_string(), text);
    }
    assert_eq!(
        Invalid::Reserved("xmlns:xml".to_owned()).to_string(),
        "the document uses `xmlns:xml` as Namespaces in XML forbids"
    );
}

/// Verifies: XML 1.0's productions and Namespaces in XML 1.0's
/// constraints, each refused at its place by the whole reader. Technique:
/// one document per rule. Oracle: the specifications' productions and
/// constraints, the place counted by hand.
#[test]
fn what_xml_and_its_namespaces_forbid_is_refused_where_it_stands() {
    let syntax = |document: &[u8], at| matches!(refused(document, at), Invalid::Syntax(_));
    for (document, at) in [
        (b"<a b='1'c='2'/>" as &[u8], (1, 1)),
        (b"<a b='<'/>", (1, 1)),
        (b"<a>]]></a>", (1, 4)),
        (b"<a></a b='1'>", (1, 4)),
        (b"<1a/>", (1, 1)),
        (b"<a><?XmL x?></a>", (1, 4)),
        (b"<:a/>", (1, 1)),
        (b"<a:b:c xmlns:a='urn:a'/>", (1, 1)),
        (b"<a b:='1'/>", (1, 1)),
        (b"<!ELEMENT a ANY><a/>", (1, 1)),
        (b"<a>&#xD800;</a>", (1, 4)),
        (b"</a>", (1, 1)),
        (b"<a/>\n</a>", (2, 1)),
    ] {
        let refusal = refused(document, at);
        assert!(
            matches!(refusal, Invalid::Syntax(_) | Invalid::Character),
            "{}: {refusal:?}",
            String::from_utf8_lossy(document)
        );
    }
    assert!(syntax(b"<a><!-- x", (1, 4)));
    for (document, name) in [
        (&b"<a xmlns:xmlns='urn:a'/>"[..], "xmlns:xmlns"),
        (b"<a xmlns:xml='urn:a'/>", "xmlns:xml"),
        (
            b"<a xmlns:p='http://www.w3.org/XML/1998/namespace'/>",
            "xmlns:p",
        ),
        (b"<a xmlns='http://www.w3.org/2000/xmlns/'/>", "xmlns"),
        (b"<a xmlns:p=''/>", "xmlns:p"),
        (b"<xmlns:a/>", "xmlns:"),
    ] {
        assert!(
            matches!(refused(document, (1, 1)), Invalid::Reserved(found) if found == name),
            "{}",
            String::from_utf8_lossy(document)
        );
    }
    // A declaration's namespace is its value, references resolved; the
    // default one taken away is no namespace.
    let read = root("<a xmlns='urn:&#100;efault'><b xmlns=''/></a>");
    assert!(read.is(Space::Default, "a"));
    assert!(read.children[0].is(Space::None, "b"));
    assert!(matches!(
        refused(b"<a xmlns:p='&x;'/>", (1, 1)),
        Invalid::Entity(name) if name == "x"
    ));
    assert!(matches!(
        refused(b"<a xmlns:p='\x01'/>", (1, 1)),
        Invalid::Character
    ));
    // The prefix `xml` needs no declaration, and may be declared as itself.
    let xml = root("<a xmlns:xml='http://www.w3.org/XML/1998/namespace' xml:lang='en'/>");
    assert_eq!(xml.attributes[0].space, Space::Xml);
}

/// Verifies: a document type declared and read by its name, with the
/// characters XML holds and a version of XML's declaration in its order.
/// Technique: partition. Oracle: XML 1.0 section 2.8.
#[test]
fn a_declared_document_holds_only_what_xml_holds_and_declares_in_order() {
    assert!(matches!(
        refused_declared("<!DOCTYPE a SYSTEM '\u{1}'><a/>", "a", (1, 1)),
        Invalid::Character
    ));
    assert!(matches!(
        refused_declared("<!DOCTYPE a SYSTEM><a/>", "a", (1, 1)),
        Invalid::Syntax(_)
    ));
    assert!(matches!(
        refused(
            b"<?xml version='1.0' standalone='yes' encoding='UTF-8'?><a/>",
            (1, 1)
        ),
        Invalid::Syntax(_)
    ));
    assert_eq!(
        root("<?xml version='1.0' encoding='UTF-8' standalone='no'?><a/>").name,
        "a"
    );
    assert!(matches!(
        refused(b"<a><?p \x01?></a>", (1, 4)),
        Invalid::Character
    ));
    assert!(matches!(
        refused(b"<a>\n<![CDATA[x</a>", (2, 1)),
        Invalid::Syntax(_)
    ));
}
