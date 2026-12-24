// SPDX-License-Identifier: Apache-2.0

//! The reader of a protocol's XML: what `wayland.dtd` allows read whole,
//! and each thing it does not refused, with the byte it was found at --
//! never passed over and never a panic, whatever the text.

use atomos_wayland_scanner::protocol::Kind;
use atomos_wayland_scanner::{Invalid, MOST_BYTES, read};

/// `interfaces` in a protocol of its own.
fn protocol(interfaces: &str) -> String {
    format!("<?xml version=\"1.0\"?>\n<protocol name=\"p\">\n{interfaces}\n</protocol>\n")
}

/// `body` in an interface of its own, in a protocol of its own.
fn interface(body: &str) -> String {
    protocol(&format!(
        "<interface name=\"i\" version=\"1\">{body}</interface>"
    ))
}

/// What reading `text` was refused for.
fn refused(text: &str) -> Invalid {
    match read(text) {
        Ok(protocol) => panic!("read: {protocol:?}"),
        Err(refused) => refused.why,
    }
}

#[test]
fn every_construct_of_the_dtd_is_read_as_written() {
    let text = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
        <!DOCTYPE protocol SYSTEM \"wayland.dtd\">\n\
        <!-- before -->\n\
        <protocol name=\"every\">\n\
          <copyright>  Copyright &#169; the authors &amp; others  </copyright>\n\
          <description summary=\"the   protocol\">Its <!-- a remark --><![CDATA[<text>]]></description>\n\
          <interface name=\"thing\" version=\"3\" frozen=\"true\">\n\
            <description summary=\"a thing\">What it is.</description>\n\
            <request name=\"destroy\" type=\"destructor\" since=\"2\" deprecated-since=\"3\"/>\n\
            <request name=\"make\">\n\
              <description summary=\"make one\"/>\n\
              <arg name=\"id\" type=\"new_id\" interface=\"thing\" summary=\"the new\n  one\"/>\n\
              <arg name=\"name\" type=\"string\" allow-null=\"true\">\n\
                <description summary=\"its name\">A name.</description>\n\
              </arg>\n\
              <arg name=\"kind\" type=\"uint\" enum=\"other.kind\"/>\n\
              <arg name=\"size\" type=\"int\" enum=\"size\" allow-null=\"false\"/>\n\
              <arg name=\"f\" type=\"fixed\"/><arg name=\"a\" type=\"array\"/>\n\
              <arg name=\"fd\" type=\"fd\"/><arg name=\"o\" type=\"object\"/>\n\
            </request>\n\
            <event name=\"done\" since=\"3\"/>\n\
            <enum name=\"size\" since=\"2\" bitfield=\"false\">\n\
              <description summary=\"sizes\">How large.</description>\n\
              <entry name=\"90\" value=\"0x1F\" summary=\"a\" since=\"2\" deprecated-since=\"3\"/>\n\
              <entry name=\"small\" value=\"7\">\n\
                <description summary=\"small\">Not large.</description>\n\
              </entry>\n\
            </enum>\n\
            <enum name=\"flags\" bitfield=\"true\"><entry name=\"a\" value=\"1\"/></enum>\n\
          </interface>\n\
        </protocol>\n\
        <!-- after -->\n";
    let protocol = read(text).expect("read");
    assert_eq!(protocol.name, "every");
    assert_eq!(
        protocol.copyright.as_deref(),
        Some("  Copyright \u{a9} the authors & others  ")
    );
    let description = protocol.description.expect("described");
    assert_eq!(description.summary, "the protocol");
    assert_eq!(description.text, "Its <text>");
    let thing = &protocol.interfaces[0];
    assert_eq!(
        (thing.name.as_str(), thing.version, thing.frozen),
        ("thing", 3, true)
    );
    let destroy = &thing.requests[0];
    assert!(destroy.destructor);
    assert_eq!((destroy.since, destroy.deprecated_since), (2, Some(3)));
    let make = &thing.requests[1];
    assert_eq!(
        (make.since, make.deprecated_since, make.destructor),
        (1, None, false)
    );
    let kinds: Vec<Kind> = make
        .arguments
        .iter()
        .map(|argument| argument.kind)
        .collect();
    assert_eq!(
        kinds,
        [
            Kind::NewId,
            Kind::String,
            Kind::Uint,
            Kind::Int,
            Kind::Fixed,
            Kind::Array,
            Kind::Fd,
            Kind::Object
        ]
    );
    assert_eq!(make.arguments[0].summary.as_deref(), Some("the new one"));
    assert_eq!(make.arguments[0].interface.as_deref(), Some("thing"));
    assert!(make.arguments[1].nullable && !make.arguments[3].nullable);
    assert_eq!(make.arguments[2].enumeration.as_deref(), Some("other.kind"));
    let size = &thing.enumerations[0];
    assert_eq!((size.since, size.bitfield), (2, false));
    let ninety = &size.entries[0];
    assert_eq!((ninety.value, ninety.hexadecimal), (31, true));
    assert_eq!((ninety.since, ninety.deprecated_since), (2, Some(3)));
    assert_eq!(size.entries[1].value, 7);
    assert!(thing.enumerations[1].bitfield);
    assert_eq!(thing.events[0].since, 3);
}

#[test]
fn a_text_past_the_bound_is_refused_unread() {
    let large = " ".repeat(MOST_BYTES + 1);
    assert!(matches!(refused(&large), Invalid::Large(bytes) if bytes == MOST_BYTES + 1));
}

#[test]
fn what_is_no_protocol_is_refused() {
    for text in ["", "<other/>", "text", "<?xml version=\"1.0\"?><!-- --> x"] {
        assert!(matches!(refused(text), Invalid::NoProtocol), "{text:?}");
    }
    assert!(matches!(
        refused("<protocol name=\"p\"></protocol>"),
        Invalid::Lacking {
            element: "interface",
            within: "protocol"
        }
    ));
    assert!(matches!(
        refused(&format!("{}<more/>", interface(""))),
        Invalid::Text { within: "protocol" }
    ));
}

#[test]
fn xml_that_is_not_well_formed_or_ends_early_is_refused() {
    assert!(matches!(
        refused("<protocol name=\"p\"><interface name=\"i\" version=\"1\"></protocol>"),
        Invalid::Malformed(_)
    ));
    assert!(matches!(
        refused("<protocol name=\"p\" name=\"q\">"),
        Invalid::Malformed(_)
    ));
    assert!(matches!(
        refused("<protocol name=\"p\">"),
        Invalid::Unclosed { within: "protocol" }
    ));
    assert!(matches!(
        refused("<protocol name=\"p\"><copyright>text"),
        Invalid::Unclosed {
            within: "copyright"
        }
    ));
    assert!(matches!(
        refused("<protocol name=\"p\"><copyright>&unknown;</copyright></protocol>"),
        Invalid::Reference(name) if name == "unknown"
    ));
    assert!(matches!(
        refused("<protocol name=\"p\"><copyright><?pi?></copyright></protocol>"),
        Invalid::Text {
            within: "copyright"
        }
    ));
}

#[test]
fn an_element_or_text_where_the_dtd_has_none_is_refused() {
    let element = |text: &str, found: &str, inside: &str| {
        let why = refused(text);
        assert!(
            matches!(&why, Invalid::Element { element, within } if element == found && *within == inside),
            "{text}: {why:?}"
        );
    };
    element(&protocol("<other/>"), "other", "protocol");
    element(&interface("<other/>"), "other", "interface");
    element(
        &interface("<request name=\"r\"><other/></request>"),
        "other",
        "request",
    );
    element(
        &interface("<event name=\"e\"><other/></event>"),
        "other",
        "event",
    );
    element(
        &interface("<request name=\"r\"><arg name=\"a\" type=\"int\"><other/></arg></request>"),
        "other",
        "arg",
    );
    element(
        &interface("<enum name=\"e\"><other/></enum>"),
        "other",
        "enum",
    );
    element(
        &interface("<enum name=\"e\"><entry name=\"a\" value=\"1\"><other/></entry></enum>"),
        "other",
        "entry",
    );
    element(
        &protocol("<copyright><b>bold</b></copyright><interface name=\"i\" version=\"1\"/>"),
        "b",
        "copyright",
    );
    assert!(matches!(
        refused(&interface("text")),
        Invalid::Text {
            within: "interface"
        }
    ));
}

#[test]
fn an_element_the_dtd_allows_once_is_refused_twice() {
    let twice = |text: &str, element: &str, inside: &str| {
        let why = refused(text);
        assert!(
            matches!(&why, Invalid::Twice { element: found, within } if found == &element && within == &inside),
            "{text}: {why:?}"
        );
    };
    let description = "<description summary=\"s\">t</description>";
    twice(
        &protocol("<copyright/><copyright/>"),
        "copyright",
        "protocol",
    );
    twice(
        &protocol(&format!("{description}{description}")),
        "description",
        "protocol",
    );
    twice(
        &interface(&format!("{description}{description}")),
        "description",
        "interface",
    );
    twice(
        &interface(&format!(
            "<request name=\"r\">{description}{description}</request>"
        )),
        "description",
        "request",
    );
    twice(
        &interface(&format!(
            "<request name=\"r\"><arg name=\"a\" type=\"int\">{description}{description}</arg></request>"
        )),
        "description",
        "arg",
    );
    twice(
        &interface(&format!(
            "<enum name=\"e\">{description}{description}</enum>"
        )),
        "description",
        "enum",
    );
    twice(
        &interface(&format!(
            "<enum name=\"e\"><entry name=\"a\" value=\"1\">{description}{description}</entry></enum>"
        )),
        "description",
        "entry",
    );
}

#[test]
fn an_attribute_the_dtd_does_not_give_or_asks_for_is_refused() {
    assert!(matches!(
        refused("<protocol name=\"p\" version=\"1\"/>"),
        Invalid::Attribute { attribute, element: "protocol" } if attribute == "version"
    ));
    assert!(matches!(
        refused(&protocol("<copyright year=\"1\"/>")),
        Invalid::Attribute {
            element: "copyright",
            ..
        }
    ));
    assert!(matches!(
        refused("<protocol/>"),
        Invalid::Missing {
            attribute: "name",
            element: "protocol"
        }
    ));
    assert!(matches!(
        refused(&protocol("<interface name=\"i\"/>")),
        Invalid::Missing {
            attribute: "version",
            element: "interface"
        }
    ));
    assert!(matches!(
        refused(&interface("<description/>")),
        Invalid::Missing {
            attribute: "summary",
            element: "description"
        }
    ));
    assert!(matches!(
        refused(&interface(
            "<request name=\"r\"><arg name=\"a\"/></request>"
        )),
        Invalid::Missing {
            attribute: "type",
            element: "arg"
        }
    ));
    assert!(matches!(
        refused(&interface("<enum name=\"e\"><entry value=\"1\"/></enum>")),
        Invalid::Missing {
            attribute: "name",
            element: "entry"
        }
    ));
    assert!(matches!(
        refused(&interface("<enum name=\"e\"><entry name=\"a\"/></enum>")),
        Invalid::Missing {
            attribute: "value",
            element: "entry"
        }
    ));
}

/// An argument of `attributes`, in a request of its own.
fn argument(attributes: &str) -> String {
    interface(&format!(
        "<request name=\"r\"><arg name=\"a\" {attributes}/></request>"
    ))
}

#[test]
fn a_value_an_attribute_does_not_take_is_refused() {
    let mut cases: Vec<(String, &str, &str)> = vec![
        (
            "<protocol name=\"two words\"/>".to_owned(),
            "name",
            "protocol",
        ),
        ("<protocol name=\"\"/>".to_owned(), "name", "protocol"),
        ("<protocol name=\"1st\"/>".to_owned(), "name", "protocol"),
        ("<protocol name=\"_\"/>".to_owned(), "name", "protocol"),
        ("<protocol name=\"_1\"/>".to_owned(), "name", "protocol"),
        (
            protocol("<interface name=\"_i\" version=\"1\"/>"),
            "name",
            "interface",
        ),
        (
            protocol("<interface name=\"fn\" version=\"1\"/>"),
            "name",
            "interface",
        ),
        (
            protocol("<interface name=\"i\" version=\"1\" frozen=\"yes\"/>"),
            "frozen",
            "interface",
        ),
        (
            interface("<request name=\"r\" type=\"constructor\"/>"),
            "type",
            "request",
        ),
        (
            interface("<event name=\"e\" since=\"0\"/>"),
            "since",
            "event",
        ),
        (argument("type=\"float\""), "type", "arg"),
        (argument("type=\"int\" interface=\"i\""), "interface", "arg"),
        (
            argument("type=\"object\" interface=\"a-b\""),
            "interface",
            "arg",
        ),
        (
            argument("type=\"int\" allow-null=\"true\""),
            "allow-null",
            "arg",
        ),
        (argument("type=\"string\" enum=\"e\""), "enum", "arg"),
        (
            interface("<enum name=\"e\" bitfield=\"1\"/>"),
            "bitfield",
            "enum",
        ),
    ];
    for version in ["0", "-1", "+1", "01", "x", "4294967296"] {
        let text = protocol(&format!("<interface name=\"i\" version=\"{version}\"/>"));
        cases.push((text, "version", "interface"));
    }
    for reference in ["a.b.c", ".e", "e.", "a-b"] {
        cases.push((
            argument(&format!("type=\"uint\" enum=\"{reference}\"")),
            "enum",
            "arg",
        ));
    }
    for name in ["", "_", "__", "_a", "a-b", "a b"] {
        let text = interface(&format!(
            "<enum name=\"e\"><entry name=\"{name}\" value=\"1\"/></enum>"
        ));
        cases.push((text, "name", "entry"));
    }
    for number in [
        "",
        "0x",
        "x1",
        "1a",
        "0xg",
        "4294967296",
        "0x100000000",
        "-1",
    ] {
        let text = interface(&format!(
            "<enum name=\"e\"><entry name=\"a\" value=\"{number}\"/></enum>"
        ));
        cases.push((text, "value", "entry"));
    }
    assert_each_is_refused_for(cases);
}

#[test]
fn a_version_the_interface_does_not_reach_is_refused() {
    let cases: Vec<(String, &str, &str)> = vec![
        (
            interface("<request name=\"r\" since=\"2\"/>"),
            "since",
            "request",
        ),
        (
            interface("<event name=\"e\" since=\"1\" deprecated-since=\"1\"/>"),
            "deprecated-since",
            "event",
        ),
        (
            interface("<event name=\"e\" deprecated-since=\"2\"/>"),
            "deprecated-since",
            "event",
        ),
        (interface("<enum name=\"e\" since=\"2\"/>"), "since", "enum"),
        (
            interface("<enum name=\"e\"><entry name=\"a\" value=\"1\" since=\"2\"/></enum>"),
            "since",
            "entry",
        ),
    ];
    assert_each_is_refused_for(cases);
}

/// That reading each text is refused for a value of the attribute on the
/// element named with it.
fn assert_each_is_refused_for(cases: Vec<(String, &str, &str)>) {
    for (text, attribute, on) in cases {
        let why = refused(&text);
        assert!(
            matches!(&why, Invalid::Value { attribute: found, element, .. } if *found == attribute && *element == on),
            "{text}: {why:?}"
        );
    }
}

#[test]
fn a_character_generated_rust_cannot_carry_is_refused_in_text_and_attributes() {
    let cases = [
        // A lone carriage return in a description's text, by reference.
        (
            interface("<description summary=\"s\">a&#13;b</description>"),
            0x0d,
            "description",
        ),
        // A control character in a summary.
        (
            interface(
                "<request name=\"r\"><arg name=\"a\" type=\"int\" summary=\"a&#1;b\"/></request>",
            ),
            0x01,
            "arg",
        ),
        // A turn of the text's direction in a copyright.
        (
            "<protocol name=\"p\"><copyright>a\u{202e}b</copyright></protocol>".to_owned(),
            0x202e,
            "copyright",
        ),
    ];
    for (text, refused_code, on) in cases {
        let why = refused(&text);
        assert!(
            matches!(&why, Invalid::Character { code, within } if *code == refused_code && *within == on),
            "{text}: {why:?}"
        );
    }
    // A tab and a line feed are carried.
    assert!(
        read(&interface(
            "<description summary=\"s\">a&#9;b&#10;c</description>"
        ))
        .is_ok()
    );
}

#[test]
fn a_second_item_of_one_name_is_refused() {
    let named = |text: &str, element: &str, given: &str| {
        let why = refused(text);
        assert!(
            matches!(&why, Invalid::Named { element: found, name } if found == &element && name == given),
            "{text}: {why:?}"
        );
    };
    let one = "<interface name=\"i\" version=\"1\"/>";
    named(&protocol(&format!("{one}{one}")), "interface", "i");
    named(
        &interface("<request name=\"r\"/><request name=\"r\"/>"),
        "request",
        "r",
    );
    named(
        &interface("<event name=\"e\"/><event name=\"e\"/>"),
        "event",
        "e",
    );
    named(
        &interface("<enum name=\"e\"/><enum name=\"e\"/>"),
        "enum",
        "e",
    );
    named(
        &interface(
            "<request name=\"r\"><arg name=\"a\" type=\"int\"/><arg name=\"a\" type=\"uint\"/></request>",
        ),
        "arg",
        "a",
    );
    named(
        &interface(
            "<enum name=\"e\"><entry name=\"a\" value=\"1\"/><entry name=\"a\" value=\"2\"/></enum>",
        ),
        "entry",
        "a",
    );
    // A request and an event, and two interfaces' requests, of one name
    // are not one item.
    read(&interface("<request name=\"x\"/><event name=\"x\"/>")).expect("read");
}

#[test]
fn a_refusal_says_the_byte_it_was_found_at() {
    let text = interface("<other/>");
    let refusal = read(&text).expect_err("refused");
    let at = usize::try_from(refusal.offset).expect("an offset");
    assert!(
        text[..at].ends_with("<other>") || text[..at].ends_with("<other/>"),
        "{at}: {text}"
    );
    assert_eq!(
        refusal.to_string(),
        format!("the protocol's XML at byte {at}")
    );
    assert_eq!(
        atomos_error::said(&refusal),
        format!(
            "the protocol's XML at byte {at}: a <other> inside <interface>, which the DTD does \
             not allow"
        )
    );
}

mod arbitrary {
    use atomos_wayland_scanner::read;
    use proptest::prelude::*;

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_text_is_read_or_refused_and_never_panics(text in ".{0,400}") {
            let _ = read(&text);
        }

        #[test]
        fn any_arrangement_of_the_dtd_s_words_is_read_or_refused(
            words in proptest::collection::vec(prop_oneof![
                Just("<protocol name=\"p\">"), Just("</protocol>"),
                Just("<interface name=\"i\" version=\"1\">"), Just("</interface>"),
                Just("<request name=\"r\">"), Just("</request>"),
                Just("<event name=\"e\">"), Just("</event>"),
                Just("<arg name=\"a\" type=\"int\"/>"), Just("<enum name=\"e\">"), Just("</enum>"),
                Just("<entry name=\"a\" value=\"1\"/>"), Just("<description summary=\"s\">"),
                Just("</description>"), Just("text"), Just("&amp;"), Just("<!-- c -->"),
            ], 0..24),
        ) {
            let _ = read(&words.concat());
        }
    }
}
