// SPDX-License-Identifier: Apache-2.0

//! The reader of a protocol's XML: what `wayland.dtd` allows read whole,
//! and each thing it does not -- and each thing libwayland's own scanner
//! refuses -- refused at its file, line and column, never passed over and
//! never a panic, whatever the text.
//!
//! Requirement: M22.74 (the XML read strictly) and CONTRIBUTING's rule of
//! adopted readers of published grammars, which holds the reader to its
//! grammar owner's reference tool: wayland 1.26.0's `src/scanner.c` and
//! `protocol/wayland.dtd`, inside the release tarball `pins.yaml` pins.
//! [`the_reference_tool_s_rules`] is the table of those rules, one row a
//! rule, each a probe the reader must refuse with its rendered line.

use std::fmt::Write as _;

use atomos_wayland_scanner::protocol::Kind;
use atomos_wayland_scanner::{Invalid, MOST_BYTES, Refused, read};

/// The file every text of these tests is read as.
const FILE: &str = "probe.xml";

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

/// An interface of its own that the DTD allows: one request.
const ONE: &str = "<interface name=\"i\" version=\"1\"><request name=\"r\"/></interface>";

/// The line and the column of the byte at `offset` of `text`, counted here
/// apart from the reader: a line ends with a line feed, a carriage return
/// and a line feed, or a carriage return alone (XML 1.0, section 2.11); a
/// column counts characters from one.
fn counted(text: &str, offset: usize) -> (u64, u64) {
    let before = &text[..offset];
    let ends = before
        .match_indices(['\n', '\r'])
        .filter(|&(at, end)| end == "\n" || before.as_bytes().get(at + 1) != Some(&b'\n'));
    let start = ends.clone().next_back().map_or(0, |(at, _)| at + 1);
    let line = u64::try_from(ends.count()).expect("a count") + 1;
    let column = u64::try_from(before[start..].chars().count()).expect("a count") + 1;
    (line, column)
}

/// What reading `text` was refused with, its place held to what the
/// reader says of it: rendered first as `file:line:column: in path`, the
/// line and the column those of the byte it stands at, counted apart; and
/// that byte, where the reader refused what the XML says, the `<` of the
/// element the path names last. A refusal of XML that is not well-formed
/// stands where atomos-xml placed it; the tests of such refusals name
/// that place themselves.
fn refusal(text: &str) -> Refused {
    let refused = match read(text, FILE) {
        Ok(protocol) => panic!("read: {protocol:?}"),
        Err(refused) => refused,
    };
    let offset = refused.at.offset();
    let (line, column) = counted(text, offset);
    assert_eq!(
        (refused.at.line(), refused.at.column()),
        (line, column),
        "{text}"
    );
    let said = atomos_error::said(&refused);
    assert!(
        said.starts_with(&format!("{FILE}:{line}:{column}: in {}", refused.within)),
        "{said}"
    );
    if !matches!(*refused.why, Invalid::Malformed(_)) {
        let named = refused
            .within
            .rsplit('/')
            .next()
            .and_then(|last| last.split('[').next())
            .unwrap_or_default();
        // The element as written: its name, after a prefix where it has
        // one (`<xml:request`), which the path leaves out.
        let tag = text[offset + 1..]
            .split([' ', '/', '>'])
            .next()
            .unwrap_or_default();
        assert!(
            text[offset..].starts_with('<')
                && (tag == named || tag.ends_with(&format!(":{named}"))),
            "{said}: the place is {:?}",
            &text[offset..text.len().min(offset + 24)]
        );
    }
    refused
}

/// What reading `text` was refused for.
fn refused(text: &str) -> Invalid {
    *refusal(text).why
}

#[test]
fn every_construct_of_the_dtd_is_read_as_written() {
    // Partition: every element and attribute of wayland.dtd, once each,
    // in the DTD's order. Oracle: the DTD and the text as written.
    let text = "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n\
        <!-- before -->\n\
        <protocol name=\"every\">\n\
          <copyright>  Copyright &#169; the authors &amp; others  </copyright>\n\
          <description summary=\"the   protocol\">Its <!-- a remark --><![CDATA[<text>]]></description>\n\
          <interface name=\"thing\" version=\"3\">\n\
            <description summary=\"a thing\">What it is.</description>\n\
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
            <request name=\"destroy\" type=\"destructor\" since=\"2\" deprecated-since=\"3\"/>\n\
            <event name=\"done\" since=\"3\"/>\n\
            <enum name=\"size\" since=\"2\" bitfield=\"false\">\n\
              <description summary=\"sizes\">How large.</description>\n\
              <entry name=\"small\" value=\"7\">\n\
                <description summary=\"small\">Not large.</description>\n\
              </entry>\n\
              <entry name=\"90\" value=\"0x1F\" summary=\"a\" since=\"2\" deprecated-since=\"3\"/>\n\
            </enum>\n\
            <enum name=\"flags\" bitfield=\"true\"><entry name=\"a\" value=\"1\"/></enum>\n\
          </interface>\n\
          <interface name=\"other\" version=\"1\" frozen=\"true\">\n\
            <enum name=\"kind\"><entry name=\"zero\" value=\"0\"/></enum>\n\
          </interface>\n\
        </protocol>\n\
        <!-- after -->\n";
    let protocol = read(text, FILE).expect("read");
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
        ("thing", 3, false)
    );
    let other = &protocol.interfaces[1];
    assert_eq!((other.version, other.frozen), (1, true));
    let make = &thing.requests[0];
    assert_eq!(
        (make.since, make.deprecated_since, make.destructor),
        (1, None, false)
    );
    let destroy = &thing.requests[1];
    assert!(destroy.destructor);
    assert_eq!((destroy.since, destroy.deprecated_since), (2, Some(3)));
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
    assert_eq!(size.entries[0].value, 7);
    let ninety = &size.entries[1];
    assert_eq!((ninety.value, ninety.hexadecimal), (31, true));
    assert_eq!((ninety.since, ninety.deprecated_since), (2, Some(3)));
    assert!(thing.enumerations[1].bitfield);
    assert_eq!(thing.events[0].since, 3);
}

/// One rule of the reference tool's: where it is written, the probe that
/// breaks it, and the line the reader says, as `said` renders a refusal.
struct Rule {
    /// Where the rule is: libwayland 1.26.0's `src/scanner.c` and its
    /// function or line, or `wayland.dtd` and its content model.
    source: &'static str,
    /// A protocol that breaks it and nothing else.
    probe: &'static str,
    /// The refusal said whole: file, line, column, the element's path,
    /// and why.
    said: &'static str,
    /// Whether the refusal is the rule's own kind.
    kind: fn(&Invalid) -> bool,
}

/// The rules of the grammar's owner: every `fail` of libwayland's scanner
/// a protocol's XML can reach, each `warn` that atomos refuses, and the
/// content models of `wayland.dtd` that libxml2's validation holds a
/// protocol to (`wayland-scanner --strict`, which wayland-protocols' CI
/// runs on every XML).
const RULES: &[Rule] = &[
    Rule {
        source: "wayland.dtd: protocol (copyright?, description?, interface+): copyright first",
        probe: "<protocol name=\"p\">\n  <interface name=\"a\" version=\"1\">\n    <request name=\"r\"/>\n  </interface>\n  <copyright>c</copyright>\n</protocol>\n",
        said: "probe.xml:5:3: in /protocol[@name='p']/copyright: a <copyright> after <interface> inside <protocol>, where the DTD puts it before",
        kind: |why| {
            matches!(
                why,
                Invalid::Order {
                    element: "copyright",
                    within: "protocol",
                    ..
                }
            )
        },
    },
    Rule {
        source: "wayland.dtd: protocol (copyright?, description?, interface+): description before the interfaces",
        probe: "<protocol name=\"p\">\n  <interface name=\"a\" version=\"1\">\n    <request name=\"r\"/>\n  </interface>\n  <description summary=\"s\">d</description>\n</protocol>\n",
        said: "probe.xml:5:3: in /protocol[@name='p']/description: a <description> after <interface> inside <protocol>, where the DTD puts it before",
        kind: |why| {
            matches!(
                why,
                Invalid::Order {
                    element: "description",
                    within: "protocol",
                    ..
                }
            )
        },
    },
    Rule {
        source: "wayland.dtd: protocol (copyright?, description?, interface+): copyright before description",
        probe: "<protocol name=\"p\">\n  <description summary=\"s\">d</description>\n  <copyright>c</copyright>\n  <interface name=\"a\" version=\"1\">\n    <request name=\"r\"/>\n  </interface>\n</protocol>\n",
        said: "probe.xml:3:3: in /protocol[@name='p']/copyright: a <copyright> after <description> inside <protocol>, where the DTD puts it before",
        kind: |why| {
            matches!(
                why,
                Invalid::Order {
                    element: "copyright",
                    ..
                }
            )
        },
    },
    Rule {
        source: "wayland.dtd: protocol (..., interface+): one interface or more",
        probe: "<protocol name=\"p\">\n  <copyright>c</copyright>\n</protocol>\n",
        said: "probe.xml:1:1: in /protocol[@name='p']: <protocol> has no <interface>",
        kind: |why| {
            matches!(
                why,
                Invalid::Lacking {
                    within: "protocol",
                    ..
                }
            )
        },
    },
    Rule {
        source: "wayland.dtd: interface (description?, (request|event|enum)+): description first",
        probe: "<protocol name=\"p\">\n  <interface name=\"a\" version=\"1\">\n    <request name=\"r\"/>\n    <description summary=\"s\">d</description>\n  </interface>\n</protocol>\n",
        said: "probe.xml:4:5: in /protocol[@name='p']/interface[@name='a']/description: a <description> after <request> inside <interface>, where the DTD puts it before",
        kind: |why| {
            matches!(
                why,
                Invalid::Order {
                    element: "description",
                    within: "interface",
                    ..
                }
            )
        },
    },
    Rule {
        source: "wayland.dtd: interface (description?, (request|event|enum)+): a request, an event or an enumeration",
        probe: "<protocol name=\"p\">\n  <interface name=\"a\" version=\"1\">\n    <description summary=\"s\">d</description>\n  </interface>\n</protocol>\n",
        said: "probe.xml:2:3: in /protocol[@name='p']/interface[@name='a']: <interface> has no <request>, <event> or <enum>",
        kind: |why| {
            matches!(
                why,
                Invalid::Lacking {
                    within: "interface",
                    ..
                }
            )
        },
    },
    Rule {
        source: "wayland.dtd: request (description?, arg*): description first",
        probe: "<protocol name=\"p\">\n  <interface name=\"a\" version=\"1\">\n    <request name=\"r\">\n      <arg name=\"x\" type=\"int\"/>\n      <description summary=\"s\">d</description>\n    </request>\n  </interface>\n</protocol>\n",
        said: "probe.xml:5:7: in /protocol[@name='p']/interface[@name='a']/request[@name='r']/description: a <description> after <arg> inside <request>, where the DTD puts it before",
        kind: |why| {
            matches!(
                why,
                Invalid::Order {
                    within: "request",
                    ..
                }
            )
        },
    },
    Rule {
        source: "wayland.dtd: event (description?, arg*): description first",
        probe: "<protocol name=\"p\">\n  <interface name=\"a\" version=\"1\">\n    <event name=\"e\">\n      <arg name=\"x\" type=\"int\"/>\n      <description summary=\"s\">d</description>\n    </event>\n  </interface>\n</protocol>\n",
        said: "probe.xml:5:7: in /protocol[@name='p']/interface[@name='a']/event[@name='e']/description: a <description> after <arg> inside <event>, where the DTD puts it before",
        kind: |why| {
            matches!(
                why,
                Invalid::Order {
                    within: "event",
                    ..
                }
            )
        },
    },
    Rule {
        source: "wayland.dtd: enum (description?, entry*): description first",
        probe: "<protocol name=\"p\">\n  <interface name=\"a\" version=\"1\">\n    <enum name=\"e\">\n      <entry name=\"x\" value=\"1\"/>\n      <description summary=\"s\">d</description>\n    </enum>\n  </interface>\n</protocol>\n",
        said: "probe.xml:5:7: in /protocol[@name='p']/interface[@name='a']/enum[@name='e']/description: a <description> after <entry> inside <enum>, where the DTD puts it before",
        kind: |why| matches!(why, Invalid::Order { within: "enum", .. }),
    },
    Rule {
        source: "wayland.dtd: arg (description?): one description at most",
        probe: "<protocol name=\"p\">\n  <interface name=\"a\" version=\"1\">\n    <request name=\"r\">\n      <arg name=\"x\" type=\"int\">\n        <description summary=\"s\">d</description>\n        <description summary=\"s\">d</description>\n      </arg>\n    </request>\n  </interface>\n</protocol>\n",
        said: "probe.xml:6:9: in /protocol[@name='p']/interface[@name='a']/request[@name='r']/arg[@name='x']/description: a second <description> inside <arg>",
        kind: |why| {
            matches!(
                why,
                Invalid::Twice {
                    element: "description",
                    within: "arg"
                }
            )
        },
    },
    Rule {
        source: "wayland.dtd: description (#PCDATA): text alone",
        probe: "<protocol name=\"p\">\n  <description summary=\"s\">a <b>bold</b> word</description>\n  <interface name=\"a\" version=\"1\">\n    <request name=\"r\"/>\n  </interface>\n</protocol>\n",
        said: "probe.xml:2:30: in /protocol[@name='p']/description/b: a <b> inside <description>, which the DTD does not allow",
        kind: |why| {
            matches!(
                why,
                Invalid::Element {
                    within: "description",
                    ..
                }
            )
        },
    },
    Rule {
        source: "scanner.c end_element: fail \"enumeration %s was empty\"",
        probe: "<protocol name=\"p\">\n  <interface name=\"a\" version=\"1\">\n    <enum name=\"e\"></enum>\n  </interface>\n</protocol>\n",
        said: "probe.xml:3:5: in /protocol[@name='p']/interface[@name='a']/enum[@name='e']: the enumeration e has no <entry>",
        kind: |why| matches!(why, Invalid::Empty { name } if name == "e"),
    },
    Rule {
        source: "scanner.c start_element: fail \"destroy request should be destructor type\"",
        probe: "<protocol name=\"p\">\n  <interface name=\"a\" version=\"1\">\n    <request name=\"destroy\"/>\n  </interface>\n</protocol>\n",
        said: "probe.xml:3:5: in /protocol[@name='p']/interface[@name='a']/request[@name='destroy']: the request destroy is no destructor (type=\"destructor\")",
        kind: |why| matches!(why, Invalid::Destroy { element: "request" }),
    },
    Rule {
        source: "scanner.c verify_arguments: fail \"bitfield-style enum must only be referenced by uint\"",
        probe: "<protocol name=\"p\">\n  <interface name=\"a\" version=\"1\">\n    <enum name=\"e\" bitfield=\"true\">\n      <entry name=\"x\" value=\"1\"/>\n    </enum>\n    <request name=\"r\">\n      <arg name=\"v\" type=\"int\" enum=\"e\"/>\n    </request>\n  </interface>\n</protocol>\n",
        said: "probe.xml:7:7: in /protocol[@name='p']/interface[@name='a']/request[@name='r']/arg[@name='v']: the int argument v takes the set of flags e, which a uint takes",
        kind: |why| matches!(why, Invalid::Signed { .. }),
    },
    Rule {
        source: "scanner.c verify_arguments: an enumeration of another interface of the protocol, by its dotted name",
        probe: "<protocol name=\"p\">\n  <interface name=\"a\" version=\"1\">\n    <request name=\"r\">\n      <arg name=\"v\" type=\"int\" enum=\"b.e\"/>\n    </request>\n  </interface>\n  <interface name=\"b\" version=\"1\">\n    <enum name=\"e\" bitfield=\"true\">\n      <entry name=\"x\" value=\"1\"/>\n    </enum>\n  </interface>\n</protocol>\n",
        said: "probe.xml:4:7: in /protocol[@name='p']/interface[@name='a']/request[@name='r']/arg[@name='v']: the int argument v takes the set of flags b.e, which a uint takes",
        kind: |why| matches!(why, Invalid::Signed { enumeration, .. } if enumeration == "b.e"),
    },
    Rule {
        source: "scanner.c verify_arguments: fail \"enumeration-style argument has wrong type\"",
        probe: "<protocol name=\"p\">\n  <interface name=\"a\" version=\"1\">\n    <request name=\"r\">\n      <arg name=\"v\" type=\"string\" enum=\"e\"/>\n    </request>\n  </interface>\n</protocol>\n",
        said: "probe.xml:4:7: in /protocol[@name='p']/interface[@name='a']/request[@name='r']/arg[@name='v']: enum=\"e\" on <arg> is not said of an int or a uint alone",
        kind: |why| {
            matches!(
                why,
                Invalid::Value {
                    attribute: "enum",
                    ..
                }
            )
        },
    },
    Rule {
        source: "scanner.c start_element: fail \"frozen interface must have version 1\"",
        probe: "<protocol name=\"p\">\n  <interface name=\"a\" version=\"2\" frozen=\"true\">\n    <request name=\"r\"/>\n  </interface>\n</protocol>\n",
        said: "probe.xml:2:3: in /protocol[@name='p']/interface[@name='a']: the interface is frozen at version 2, and a frozen interface is at version 1",
        kind: |why| matches!(why, Invalid::Frozen { version: 2 }),
    },
    Rule {
        source: "scanner.c start_element: fail \"invalid value (%s) frozen attribute\"",
        probe: "<protocol name=\"p\">\n  <interface name=\"a\" version=\"1\" frozen=\"yes\">\n    <request name=\"r\"/>\n  </interface>\n</protocol>\n",
        said: "probe.xml:2:3: in /protocol[@name='p']/interface[@name='a']: frozen=\"yes\" on <interface> is not true or false",
        kind: |why| {
            matches!(
                why,
                Invalid::Value {
                    attribute: "frozen",
                    ..
                }
            )
        },
    },
    Rule {
        source: "scanner.c start_element: warn \"since version not increasing\" (messages), refused by atomos",
        probe: "<protocol name=\"p\">\n  <interface name=\"a\" version=\"2\">\n    <request name=\"r\" since=\"2\"/>\n    <event name=\"e\"/>\n  </interface>\n</protocol>\n",
        said: "probe.xml:4:5: in /protocol[@name='p']/interface[@name='a']/event[@name='e']: <event> since 1 comes after one since 2",
        kind: |why| {
            matches!(
                why,
                Invalid::Since {
                    element: "event",
                    since: 1,
                    before: 2
                }
            )
        },
    },
    Rule {
        source: "scanner.c start_element: warn \"since version not increasing\" (entries), refused by atomos",
        probe: "<protocol name=\"p\">\n  <interface name=\"a\" version=\"2\">\n    <enum name=\"e\">\n      <entry name=\"x\" value=\"1\" since=\"2\"/>\n      <entry name=\"y\" value=\"2\"/>\n    </enum>\n  </interface>\n</protocol>\n",
        said: "probe.xml:5:7: in /protocol[@name='p']/interface[@name='a']/enum[@name='e']/entry[@name='y']: <entry> since 1 comes after one since 2",
        kind: |why| {
            matches!(
                why,
                Invalid::Since {
                    element: "entry",
                    ..
                }
            )
        },
    },
    Rule {
        source: "scanner.c emit_stubs: warn \"has more than one new_id arg, not emitting stub\", refused by atomos",
        probe: "<protocol name=\"p\">\n  <interface name=\"a\" version=\"1\">\n    <request name=\"r\">\n      <arg name=\"x\" type=\"new_id\" interface=\"a\"/>\n      <arg name=\"y\" type=\"new_id\" interface=\"a\"/>\n    </request>\n  </interface>\n</protocol>\n",
        said: "probe.xml:5:7: in /protocol[@name='p']/interface[@name='a']/request[@name='r']/arg[@name='y']: the request makes a second object, y; a message makes one at most",
        kind: |why| matches!(why, Invalid::Makes { argument, .. } if argument == "y"),
    },
    Rule {
        source: "scanner.c emit_enumerations: the value copied into C, where 010 is octal: refused as a version is",
        probe: "<protocol name=\"p\">\n  <interface name=\"a\" version=\"1\">\n    <enum name=\"e\">\n      <entry name=\"x\" value=\"010\"/>\n    </enum>\n  </interface>\n</protocol>\n",
        said: "probe.xml:4:7: in /protocol[@name='p']/interface[@name='a']/enum[@name='e']/entry[@name='x']: value=\"010\" on <entry> is not a 32-bit number, in decimal with no leading zero or after 0x in hexadecimal",
        kind: |why| {
            matches!(
                why,
                Invalid::Value {
                    attribute: "value",
                    ..
                }
            )
        },
    },
    Rule {
        source: "scanner.c strtouint: a version past INT_MAX is -1, fail \"wrong version\"",
        probe: "<protocol name=\"p\">\n  <interface name=\"a\" version=\"2147483648\">\n    <request name=\"r\"/>\n  </interface>\n</protocol>\n",
        said: "probe.xml:2:3: in /protocol[@name='p']/interface[@name='a']: version=\"2147483648\" on <interface> is not a version, a decimal number from 1 to 2147483647",
        kind: |why| {
            matches!(
                why,
                Invalid::Value {
                    attribute: "version",
                    ..
                }
            )
        },
    },
    Rule {
        source: "scanner.c start_element: fail \"no interface version given\"",
        probe: "<protocol name=\"p\">\n  <interface name=\"a\">\n    <request name=\"r\"/>\n  </interface>\n</protocol>\n",
        said: "probe.xml:2:3: in /protocol[@name='p']/interface[@name='a']: <interface> has no version",
        kind: |why| {
            matches!(
                why,
                Invalid::Missing {
                    attribute: "version",
                    ..
                }
            )
        },
    },
    Rule {
        source: "scanner.c version_from_since: fail \"since (%u) larger than version (%u)\"",
        probe: "<protocol name=\"p\">\n  <interface name=\"a\" version=\"1\">\n    <request name=\"r\" since=\"2\"/>\n  </interface>\n</protocol>\n",
        said: "probe.xml:3:5: in /protocol[@name='p']/interface[@name='a']/request[@name='r']: since=\"2\" on <request> is not a version no higher than the interface's",
        kind: |why| {
            matches!(
                why,
                Invalid::Value {
                    attribute: "since",
                    ..
                }
            )
        },
    },
    Rule {
        source: "scanner.c version_from_since: fail \"invalid integer\"",
        probe: "<protocol name=\"p\">\n  <interface name=\"a\" version=\"1\">\n    <event name=\"e\" since=\"one\"/>\n  </interface>\n</protocol>\n",
        said: "probe.xml:3:5: in /protocol[@name='p']/interface[@name='a']/event[@name='e']: since=\"one\" on <event> is not a version, a decimal number from 1 to 2147483647",
        kind: |why| {
            matches!(
                why,
                Invalid::Value {
                    attribute: "since",
                    ..
                }
            )
        },
    },
    Rule {
        source: "scanner.c start_element: fail \"deprecated-since version (%d) smaller or equal to since version\"",
        probe: "<protocol name=\"p\">\n  <interface name=\"a\" version=\"2\">\n    <request name=\"r\" since=\"2\" deprecated-since=\"2\"/>\n  </interface>\n</protocol>\n",
        said: "probe.xml:3:5: in /protocol[@name='p']/interface[@name='a']/request[@name='r']: deprecated-since=\"2\" on <request> is not a version above since and no higher than the interface's",
        kind: |why| {
            matches!(
                why,
                Invalid::Value {
                    attribute: "deprecated-since",
                    ..
                }
            )
        },
    },
    Rule {
        source: "scanner.c version_from_deprecated_since: fail \"deprecated-since (%u) larger than version (%u)\"",
        probe: "<protocol name=\"p\">\n  <interface name=\"a\" version=\"1\">\n    <enum name=\"e\">\n      <entry name=\"x\" value=\"1\" deprecated-since=\"2\"/>\n    </enum>\n  </interface>\n</protocol>\n",
        said: "probe.xml:4:7: in /protocol[@name='p']/interface[@name='a']/enum[@name='e']/entry[@name='x']: deprecated-since=\"2\" on <entry> is not a version above since and no higher than the interface's",
        kind: |why| {
            matches!(
                why,
                Invalid::Value {
                    attribute: "deprecated-since",
                    element: "entry",
                    ..
                }
            )
        },
    },
    Rule {
        source: "scanner.c validate_identifier: fail \"'%s' is not a valid standalone identifier\"",
        probe: "<protocol name=\"p\">\n  <interface name=\"a-b\" version=\"1\">\n    <request name=\"r\"/>\n  </interface>\n</protocol>\n",
        said: "probe.xml:2:3: in /protocol[@name='p']/interface: name=\"a-b\" on <interface> is not an identifier of ASCII letters, digits and underscores, beginning with a letter",
        kind: |why| {
            matches!(
                why,
                Invalid::Value {
                    attribute: "name",
                    element: "interface",
                    ..
                }
            )
        },
    },
    Rule {
        source: "scanner.c validate_identifier: fail \"element name is empty\"",
        probe: "<protocol name=\"\">\n  <interface name=\"a\" version=\"1\">\n    <request name=\"r\"/>\n  </interface>\n</protocol>\n",
        said: "probe.xml:1:1: in /protocol: name=\"\" on <protocol> is not an identifier of ASCII letters, digits and underscores, beginning with a letter",
        kind: |why| {
            matches!(
                why,
                Invalid::Value {
                    attribute: "name",
                    element: "protocol",
                    ..
                }
            )
        },
    },
    Rule {
        source: "scanner.c validate_identifier (TRAILING_IDENT): fail \"'%s' is not a valid trailing identifier part\"",
        probe: "<protocol name=\"p\">\n  <interface name=\"a\" version=\"1\">\n    <enum name=\"e\">\n      <entry name=\"x.y\" value=\"1\"/>\n    </enum>\n  </interface>\n</protocol>\n",
        said: "probe.xml:4:7: in /protocol[@name='p']/interface[@name='a']/enum[@name='e']/entry: name=\"x.y\" on <entry> is not a name of ASCII letters, digits and underscores, beginning with a letter or digit",
        kind: |why| {
            matches!(
                why,
                Invalid::Value {
                    attribute: "name",
                    element: "entry",
                    ..
                }
            )
        },
    },
    Rule {
        source: "scanner.c start_element: fail \"no protocol name given\"",
        probe: "<protocol>\n  <interface name=\"a\" version=\"1\">\n    <request name=\"r\"/>\n  </interface>\n</protocol>\n",
        said: "probe.xml:1:1: in /protocol: <protocol> has no name",
        kind: |why| {
            matches!(
                why,
                Invalid::Missing {
                    attribute: "name",
                    element: "protocol"
                }
            )
        },
    },
    Rule {
        source: "scanner.c start_element: fail \"no request name given\"",
        probe: "<protocol name=\"p\">\n  <interface name=\"a\" version=\"1\">\n    <request/>\n  </interface>\n</protocol>\n",
        said: "probe.xml:3:5: in /protocol[@name='p']/interface[@name='a']/request: <request> has no name",
        kind: |why| {
            matches!(
                why,
                Invalid::Missing {
                    attribute: "name",
                    element: "request"
                }
            )
        },
    },
    Rule {
        source: "scanner.c start_element: fail \"no argument name given\"",
        probe: "<protocol name=\"p\">\n  <interface name=\"a\" version=\"1\">\n    <request name=\"r\">\n      <arg type=\"int\"/>\n    </request>\n  </interface>\n</protocol>\n",
        said: "probe.xml:4:7: in /protocol[@name='p']/interface[@name='a']/request[@name='r']/arg: <arg> has no name",
        kind: |why| {
            matches!(
                why,
                Invalid::Missing {
                    attribute: "name",
                    element: "arg"
                }
            )
        },
    },
    Rule {
        source: "scanner.c start_element: fail \"unknown type (%s)\"",
        probe: "<protocol name=\"p\">\n  <interface name=\"a\" version=\"1\">\n    <request name=\"r\">\n      <arg name=\"x\" type=\"float\"/>\n    </request>\n  </interface>\n</protocol>\n",
        said: "probe.xml:4:7: in /protocol[@name='p']/interface[@name='a']/request[@name='r']/arg[@name='x']: type=\"float\" on <arg> is not int, uint, fixed, string, object, new_id, array or fd",
        kind: |why| {
            matches!(
                why,
                Invalid::Value {
                    attribute: "type",
                    element: "arg",
                    ..
                }
            )
        },
    },
    Rule {
        source: "scanner.c start_element: fail \"interface attribute not allowed for type %s\"",
        probe: "<protocol name=\"p\">\n  <interface name=\"a\" version=\"1\">\n    <request name=\"r\">\n      <arg name=\"x\" type=\"uint\" interface=\"a\"/>\n    </request>\n  </interface>\n</protocol>\n",
        said: "probe.xml:4:7: in /protocol[@name='p']/interface[@name='a']/request[@name='r']/arg[@name='x']: interface=\"a\" on <arg> is not said of an object or a new_id alone",
        kind: |why| {
            matches!(
                why,
                Invalid::Value {
                    attribute: "interface",
                    ..
                }
            )
        },
    },
    Rule {
        source: "scanner.c start_element: fail \"invalid value for allow-null attribute (%s)\"",
        probe: "<protocol name=\"p\">\n  <interface name=\"a\" version=\"1\">\n    <request name=\"r\">\n      <arg name=\"x\" type=\"string\" allow-null=\"maybe\"/>\n    </request>\n  </interface>\n</protocol>\n",
        said: "probe.xml:4:7: in /protocol[@name='p']/interface[@name='a']/request[@name='r']/arg[@name='x']: allow-null=\"maybe\" on <arg> is not true or false",
        kind: |why| {
            matches!(
                why,
                Invalid::Value {
                    attribute: "allow-null",
                    ..
                }
            )
        },
    },
    Rule {
        source: "scanner.c start_element: fail \"allow-null is only valid for objects, strings, and arrays\" (is_nullable_type: strings and objects)",
        probe: "<protocol name=\"p\">\n  <interface name=\"a\" version=\"1\">\n    <request name=\"r\">\n      <arg name=\"x\" type=\"array\" allow-null=\"true\"/>\n    </request>\n  </interface>\n</protocol>\n",
        said: "probe.xml:4:7: in /protocol[@name='p']/interface[@name='a']/request[@name='r']/arg[@name='x']: allow-null=\"true\" on <arg> is not said of a string or an object alone",
        kind: |why| {
            matches!(
                why,
                Invalid::Value {
                    attribute: "allow-null",
                    ..
                }
            )
        },
    },
    Rule {
        source: "scanner.c start_element: fail \"no enum name given\"",
        probe: "<protocol name=\"p\">\n  <interface name=\"a\" version=\"1\">\n    <enum>\n      <entry name=\"x\" value=\"1\"/>\n    </enum>\n  </interface>\n</protocol>\n",
        said: "probe.xml:3:5: in /protocol[@name='p']/interface[@name='a']/enum: <enum> has no name",
        kind: |why| {
            matches!(
                why,
                Invalid::Missing {
                    attribute: "name",
                    element: "enum"
                }
            )
        },
    },
    Rule {
        source: "scanner.c start_element: fail \"invalid value (%s) for bitfield attribute\"",
        probe: "<protocol name=\"p\">\n  <interface name=\"a\" version=\"1\">\n    <enum name=\"e\" bitfield=\"1\">\n      <entry name=\"x\" value=\"1\"/>\n    </enum>\n  </interface>\n</protocol>\n",
        said: "probe.xml:3:5: in /protocol[@name='p']/interface[@name='a']/enum[@name='e']: bitfield=\"1\" on <enum> is not true or false",
        kind: |why| {
            matches!(
                why,
                Invalid::Value {
                    attribute: "bitfield",
                    ..
                }
            )
        },
    },
    Rule {
        source: "scanner.c start_element: fail \"no entry name given\"",
        probe: "<protocol name=\"p\">\n  <interface name=\"a\" version=\"1\">\n    <enum name=\"e\">\n      <entry value=\"1\"/>\n    </enum>\n  </interface>\n</protocol>\n",
        said: "probe.xml:4:7: in /protocol[@name='p']/interface[@name='a']/enum[@name='e']/entry: <entry> has no name",
        kind: |why| {
            matches!(
                why,
                Invalid::Missing {
                    attribute: "name",
                    element: "entry"
                }
            )
        },
    },
    Rule {
        source: "wayland.dtd: entry value CDATA #REQUIRED (libwayland copies a missing one as a null)",
        probe: "<protocol name=\"p\">\n  <interface name=\"a\" version=\"1\">\n    <enum name=\"e\">\n      <entry name=\"x\"/>\n    </enum>\n  </interface>\n</protocol>\n",
        said: "probe.xml:4:7: in /protocol[@name='p']/interface[@name='a']/enum[@name='e']/entry[@name='x']: <entry> has no value",
        kind: |why| {
            matches!(
                why,
                Invalid::Missing {
                    attribute: "value",
                    ..
                }
            )
        },
    },
    Rule {
        source: "scanner.c start_element: fail \"description without summary\"",
        probe: "<protocol name=\"p\">\n  <interface name=\"a\" version=\"1\">\n    <description>d</description>\n    <request name=\"r\"/>\n  </interface>\n</protocol>\n",
        said: "probe.xml:3:5: in /protocol[@name='p']/interface[@name='a']/description: <description> has no summary",
        kind: |why| {
            matches!(
                why,
                Invalid::Missing {
                    attribute: "summary",
                    ..
                }
            )
        },
    },
    Rule {
        source: "wayland.dtd: the elements it declares, and no other (libxml2's validation)",
        probe: "<protocol name=\"p\">\n  <interface name=\"a\" version=\"1\">\n    <request name=\"r\"/>\n    <signal name=\"s\"/>\n  </interface>\n</protocol>\n",
        said: "probe.xml:4:5: in /protocol[@name='p']/interface[@name='a']/signal[@name='s']: a <signal> inside <interface>, which the DTD does not allow",
        kind: |why| matches!(why, Invalid::Element { element, .. } if element == "signal"),
    },
    Rule {
        source: "wayland.dtd: the attributes it declares, and no other (libxml2's validation)",
        probe: "<protocol name=\"p\">\n  <interface name=\"a\" version=\"1\" kind=\"x\">\n    <request name=\"r\"/>\n  </interface>\n</protocol>\n",
        said: "probe.xml:2:3: in /protocol[@name='p']/interface[@name='a']: an attribute kind on <interface>, which the DTD does not give it",
        kind: |why| matches!(why, Invalid::Attribute { attribute, .. } if attribute == "kind"),
    },
    Rule {
        source: "a repeated value of one enumeration (an alias of no meaning, and a match rustc refuses), refused by atomos",
        probe: "<protocol name=\"p\">\n  <interface name=\"a\" version=\"1\">\n    <enum name=\"e\" bitfield=\"true\">\n      <entry name=\"x\" value=\"1\"/>\n      <entry name=\"y\" value=\"0x1\"/>\n    </enum>\n  </interface>\n</protocol>\n",
        said: "probe.xml:5:7: in /protocol[@name='p']/interface[@name='a']/enum[@name='e']/entry[@name='y']: the value 1 of y is x's already",
        kind: |why| matches!(why, Invalid::Valued { value: 1, .. }),
    },
];

/// Verifies: M22.74 (the XML read strictly), CONTRIBUTING's rule of
/// readers of published grammars. Technique: specification-based, one
/// case per rule of the reference tool (as libwayland's own
/// tests/scanner-test.sh asserts each bad input's line). Oracle: the
/// reference tool's rules and the place of the element that breaks each.
#[test]
fn the_reference_tool_s_rules() {
    for rule in RULES {
        let refused = refusal(rule.probe);
        assert_eq!(atomos_error::said(&refused), rule.said, "{}", rule.source);
        assert!(
            (rule.kind)(&refused.why),
            "{}: {:?}",
            rule.source,
            refused.why
        );
        // The place is the element's: its `<`, at its line and column.
        let offset = refused.at.offset();
        assert_eq!(
            rule.probe.as_bytes().get(offset),
            Some(&b'<'),
            "{}",
            rule.source
        );
    }
}

#[test]
fn a_text_past_the_bound_is_refused_unread() {
    let large = " ".repeat(MOST_BYTES + 1);
    let refused = refusal(&large);
    assert!(
        matches!(
            *refused.why,
            Invalid::Malformed(atomos_xml::Refused::Unread(atomos_xml::Unread::Bytes { limit }))
                if limit == MOST_BYTES
        ),
        "{refused:?}"
    );
    assert_eq!((refused.at.line(), refused.at.column()), (1, 1));
}

#[test]
fn what_is_no_protocol_is_refused() {
    for text in [
        "<other/>",
        "<?xml version=\"1.0\"?><!-- --><protocols/>",
        "<xml:protocol name=\"p\"/>",
    ] {
        assert!(matches!(refused(text), Invalid::NoProtocol), "{text:?}");
    }
    // An element named protocol in a namespace is no protocol: its
    // declaration is refused at the start tag that makes it. A document of
    // nothing is refused at its end, where the root element was still
    // owed; text outside the root element where it starts; a second root
    // at its own start tag.
    for (text, place) in [
        ("<x:protocol xmlns:x=\"urn:x\" name=\"p\"/>", (1, 1)),
        ("", (1, 1)),
        ("text", (1, 1)),
        (
            &format!("{}<more/>", interface("<request name=\"r\"/>")),
            (5, 1),
        ),
    ] {
        let found = refusal(text);
        assert!(matches!(*found.why, Invalid::Malformed(_)), "{text:?}");
        assert_eq!((found.at.line(), found.at.column()), place, "{text:?}");
    }
    assert!(matches!(
        refused(&interface("<request name=\"r\"/>text")),
        Invalid::Text {
            within: "interface"
        }
    ));
}

/// Whether a refusal of atomos-xml's is of the kind a case asks for.
type Malformation = fn(&atomos_xml::Refused) -> bool;

#[test]
fn xml_that_is_not_well_formed_is_refused_at_its_place_by_the_one_xml_reader() {
    // Partition: the XML reader's own refusals, each the scanner's
    // Malformed with atomos-xml's reason and place. Oracle: XML 1.0.
    let cases: [(&str, Malformation, (u64, u64)); 6] = [
        (
            "<protocol name=\"p\">\n<interface name=\"i\" version=\"1\"></protocol>",
            |why| {
                matches!(
                    why,
                    atomos_xml::Refused::Malformed(atomos_xml::Malformed::Mismatched { .. })
                )
            },
            (2, 33),
        ),
        (
            "<protocol name=\"p\" name=\"q\">",
            |why| {
                matches!(
                    why,
                    atomos_xml::Refused::Malformed(atomos_xml::Malformed::Repeated(_))
                )
            },
            (1, 1),
        ),
        (
            "<protocol name=\"p\"><copyright>&unknown;</copyright></protocol>",
            |why| {
                matches!(
                    why,
                    atomos_xml::Refused::Unread(atomos_xml::Unread::Entity(_))
                )
            },
            (1, 31),
        ),
        (
            "<!DOCTYPE protocol SYSTEM \"wayland.dtd\">\n<protocol name=\"p\"/>",
            |why| {
                matches!(
                    why,
                    atomos_xml::Refused::Unread(atomos_xml::Unread::DocumentType)
                )
            },
            (1, 1),
        ),
        (
            "<protocol name=\"p\"><!-- a -- b --></protocol>",
            |why| {
                matches!(
                    why,
                    atomos_xml::Refused::Malformed(atomos_xml::Malformed::DoubleHyphen)
                )
            },
            (1, 27),
        ),
        (
            "\n<?xml version=\"1.0\"?><protocol name=\"p\"/>",
            |why| {
                matches!(
                    why,
                    atomos_xml::Refused::Malformed(atomos_xml::Malformed::Placed)
                )
            },
            (2, 1),
        ),
    ];
    for (text, kind, (line, column)) in cases {
        let refused = refusal(text);
        let Invalid::Malformed(why) = &*refused.why else {
            panic!("{text}: {refused:?}");
        };
        assert!(kind(why), "{text}: {why:?}");
        assert_eq!(
            (refused.at.line(), refused.at.column()),
            (line, column),
            "{text}"
        );
        assert_eq!(refused.within, "/");
    }
    // The place is said once, the scanner's, and the reader's reason after
    // it, the name it quotes as another's text.
    assert_eq!(
        atomos_error::said(&refusal("<protocol name=\"p\" name=\"q\">")),
        "probe.xml:1:1: in /: an element is given its attribute \"name\" twice"
    );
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
        &protocol(&format!("<copyright><b>bold</b></copyright>{ONE}")),
        "b",
        "copyright",
    );
    // An element in a namespace -- `xml:`, the one bound without a
    // declaration -- is none of the DTD's, whatever its local name.
    element(
        &interface("<xml:request name=\"r\"/>"),
        "request",
        "interface",
    );
    assert!(matches!(
        refused(&interface("text<request name=\"r\"/>")),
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
    // An attribute of the DTD's name in a namespace is none of the DTD's.
    assert!(matches!(
        refused(&protocol(
            "<interface name=\"i\" version=\"1\" xml:lang=\"en\"><request name=\"r\"/></interface>"
        )),
        Invalid::Attribute { attribute, element: "interface" } if attribute == "lang"
    ));
    assert!(matches!(
        refused(&protocol("<interface name=\"i\"/>")),
        Invalid::Missing {
            attribute: "version",
            element: "interface"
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
}

/// An argument of `attributes`, in a request of its own.
fn argument(attributes: &str) -> String {
    interface(&format!(
        "<request name=\"r\"><arg name=\"a\" {attributes}/></request>"
    ))
}

#[test]
fn a_value_an_attribute_does_not_take_is_refused() {
    // Partition and boundary: each attribute's values that are none of
    // what it takes. Oracle: wayland.dtd's meaning and scanner.c's.
    let mut cases: Vec<(String, &str, &str)> = vec![
        (
            "<protocol name=\"two words\"/>".to_owned(),
            "name",
            "protocol",
        ),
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
            interface("<request name=\"r\" type=\"constructor\"/>"),
            "type",
            "request",
        ),
        (
            interface("<event name=\"e\" since=\"0\"/>"),
            "since",
            "event",
        ),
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
    ];
    for version in ["0", "-1", "+1", "01", "x", "4294967296", "2147483648"] {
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
        "00",
        "010",
        "0X1",
    ] {
        let text = interface(&format!(
            "<enum name=\"e\"><entry name=\"a\" value=\"{number}\"/></enum>"
        ));
        cases.push((text, "value", "entry"));
    }
    assert_each_is_refused_for(cases);
    // The boundaries that are taken: the highest version, a value of
    // nought and a value of all 32 bits.
    let taken = protocol(
        "<interface name=\"i\" version=\"2147483647\"><enum name=\"e\">\
         <entry name=\"z\" value=\"0\"/><entry name=\"m\" value=\"4294967295\"/>\
         <entry name=\"h\" value=\"0x0f\"/></enum></interface>",
    );
    let read = read(&taken, FILE).expect("read");
    let values: Vec<u32> = read.interfaces[0].enumerations[0]
        .entries
        .iter()
        .map(|entry| entry.value)
        .collect();
    assert_eq!(read.interfaces[0].version, 2_147_483_647);
    assert_eq!(values, [0, u32::MAX, 15]);
}

#[test]
fn a_version_the_interface_does_not_reach_is_refused() {
    let cases: Vec<(String, &str, &str)> = vec![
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
fn a_since_that_rises_and_a_destroy_that_destroys_are_read() {
    // The other side of the reference tool's rules, each a boundary: a
    // since equal to the one before, requests and events of one order
    // between them, an event named destroy that is a destructor, and an
    // int that takes an enumeration of values.
    let text = protocol(
        "<interface name=\"i\" version=\"3\">\
         <request name=\"a\"/><event name=\"b\"/><request name=\"c\" since=\"2\"/>\
         <event name=\"d\" since=\"2\"/><event name=\"destroy\" type=\"destructor\" since=\"3\"/>\
         <enum name=\"e\"><entry name=\"x\" value=\"1\" since=\"2\"/><entry name=\"y\" value=\"2\" since=\"2\"/></enum>\
         <request name=\"set\" since=\"3\"><arg name=\"v\" type=\"int\" enum=\"e\"/></request>\
         </interface>",
    );
    let read = read(&text, FILE).expect("read");
    let interface = &read.interfaces[0];
    let since: Vec<u32> = interface
        .requests
        .iter()
        .chain(&interface.events)
        .map(|message| message.since)
        .collect();
    assert_eq!(since, [1, 2, 3, 1, 2, 3]);
    assert!(interface.events[2].destructor);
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
        // A control character XML holds, in a summary: U+0085, the next
        // line of C1 (XML 1.0 refuses U+0001 itself, as atomos-xml does).
        (
            interface(
                "<request name=\"r\"><arg name=\"a\" type=\"int\" summary=\"a&#133;b\"/></request>",
            ),
            0x85,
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
        read(
            &interface(
                "<description summary=\"s\">a&#9;b&#10;c</description><request name=\"r\"/>"
            ),
            FILE
        )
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
    named(&protocol(&format!("{ONE}{ONE}")), "interface", "i");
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
    let entry = "<entry name=\"a\" value=\"1\"/>";
    named(
        &interface(&format!(
            "<enum name=\"e\">{entry}</enum><enum name=\"e\">{entry}</enum>"
        )),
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
    read(&interface("<request name=\"x\"/><event name=\"x\"/>"), FILE).expect("read");
}

/// Verifies: a description is held to the DTD wherever it stands -- in a
/// request, an event, an argument, an enumeration and an entry, as in the
/// protocol and an interface: its summary is required. Technique:
/// equivalence partitioning over the elements that hold one. Oracle:
/// wayland.dtd (`<!ATTLIST description summary CDATA #REQUIRED>`).
#[test]
fn a_description_without_its_summary_is_refused_wherever_it_stands() {
    let bare = "<description>text</description>";
    for (text, within) in [
        (
            interface(&format!("<request name=\"r\">{bare}</request>")),
            "/request[@name='r']/description",
        ),
        (
            interface(&format!("<event name=\"e\">{bare}</event>")),
            "/event[@name='e']/description",
        ),
        (
            interface(&format!(
                "<request name=\"r\"><arg name=\"a\" type=\"int\">{bare}</arg></request>"
            )),
            "/arg[@name='a']/description",
        ),
        (
            interface(&format!(
                "<enum name=\"e\">{bare}<entry name=\"a\" value=\"1\"/></enum>"
            )),
            "/enum[@name='e']/description",
        ),
        (
            interface(&format!(
                "<enum name=\"e\"><entry name=\"a\" value=\"1\">{bare}</entry></enum>"
            )),
            "/entry[@name='a']/description",
        ),
    ] {
        let found = refusal(&text);
        assert!(found.within.ends_with(within), "{text}: {}", found.within);
        assert!(
            matches!(
                *found.why,
                Invalid::Missing {
                    attribute: "summary",
                    element: "description"
                }
            ),
            "{text}: {:?}",
            found.why
        );
    }
}

/// Verifies: two names of one scope that the generated code writes as one
/// identifier -- by its case rules, a keyword's underscore or an entry's
/// enumeration prefix -- are refused, and so is a name an item of the
/// module or an import already takes; names that stay apart are read.
/// Technique: equivalence partitioning over each way names become
/// identifiers. Oracle: the identifiers the generator writes
/// (`naming.rs`, `enumerations.rs`) and Rust's rule of one item a name.
#[test]
fn names_the_generated_code_writes_as_one_are_refused() {
    let clash = |text: &str, element: &str, given: &str, as_written: &str, earlier: &str| {
        let why = refused(text);
        assert!(
            matches!(
                &why,
                Invalid::Clash { element: found, name, written, other }
                    if found == &element && name == given && written == as_written && other == earlier
            ),
            "{text}: {why:?}"
        );
    };
    let request = |name: &str| format!("<request name=\"{name}\"/>");
    clash(
        &protocol(&format!(
            "<interface name=\"ab\" version=\"1\">{}</interface>\
             <interface name=\"AB\" version=\"1\">{}</interface>",
            request("r"),
            request("r")
        )),
        "interface",
        "AB",
        "AB_INTERFACE",
        "ab",
    );
    clash(
        &protocol(&format!(
            "<interface name=\"anonymous\" version=\"1\">{}</interface>",
            request("r")
        )),
        "interface",
        "anonymous",
        "ANONYMOUS_INTERFACE",
        "wayland_backend's anonymous interface",
    );
    clash(
        &interface(&format!("{}{}", request("set_size"), request("setSize"))),
        "request",
        "setSize",
        "SetSize",
        "set_size",
    );
    clash(
        &interface(
            "<request name=\"r\"><arg name=\"move\" type=\"int\"/><arg name=\"move_\" type=\"int\"/></request>",
        ),
        "arg",
        "move_",
        "move_",
        "move",
    );
    clash(
        &interface(
            "<enum name=\"transform\"><entry name=\"90\" value=\"1\"/><entry name=\"transform_90\" value=\"2\"/></enum>",
        ),
        "entry",
        "transform_90",
        "Transform90",
        "90",
    );
    let entry = "<entry name=\"a\" value=\"1\"/>";
    clash(
        &interface(&format!("<enum name=\"request\">{entry}</enum>")),
        "enum",
        "request",
        "Request",
        "the module's Request",
    );
    clash(
        &interface(&format!("<enum name=\"argument\">{entry}</enum>")),
        "enum",
        "argument",
        "Argument",
        "the module's Argument",
    );
    // Every name the generated code imports, the received and the sent
    // string's type as well as the backend's.
    for (name, written) in [("object_id", "ObjectId"), ("wire_string", "WireString")] {
        clash(
            &interface(&format!("<enum name=\"{name}\">{entry}</enum>")),
            "enum",
            name,
            written,
            &format!("the module's {written}"),
        );
    }
    clash(
        &interface(&format!("<enum name=\"i\">{entry}</enum>")),
        "enum",
        "i",
        "I",
        "interface i's type",
    );
    // Names apart in every form are read.
    read(
        &interface(&format!(
            "{}{}<enum name=\"transform\"><entry name=\"90\" value=\"1\"/>\
             <entry name=\"flipped_90\" value=\"2\"/></enum>",
            request("set_size"),
            request("setsize")
        )),
        FILE,
    )
    .expect("read");
}

/// `count` requests, each named by its index, in an interface of its own.
fn requests(count: usize) -> String {
    let mut requests = String::new();
    for at in 0..count {
        let _ = write!(requests, "<request name=\"r{at}\"/>");
    }
    interface(&requests)
}

#[test]
fn names_are_told_apart_in_time_linear_in_their_number() {
    // Boundary of the bound the reader keeps: 65,536 requests, as many as
    // the sixteen bits of an opcode number -- each name looked up once in
    // a set of the names before it. Oracle: the count read back, and a
    // time no quadratic lookup reaches (65,540 took 20.2 s in a debug
    // build, measured by archreview-r33, against well under one here).
    let text = requests(65_536);
    let started = std::time::Instant::now();
    let read = read(&text, FILE).expect("read");
    assert_eq!(read.interfaces[0].requests.len(), 65_536);
    assert!(
        started.elapsed() < std::time::Duration::from_secs(10),
        "{:?}",
        started.elapsed()
    );
}

/// Verifies: what is read is what compiles -- an interface numbers its
/// requests, and its events apart from them, in an opcode of 16 bits, which
/// the generated code holds as a `u16`. Technique: boundary value. Oracle:
/// the wire format (an opcode is the low 16 bits of a message's second
/// word), and rustc, which refuses `65536` as a `u16`.
#[test]
fn an_interface_past_the_messages_an_opcode_numbers_is_refused() {
    let text = requests(65_537);
    let found = refusal(&text);
    assert!(
        matches!(*found.why, Invalid::Opcodes { element: "request" }),
        "{:?}",
        found.why
    );
    assert!(
        found.within.ends_with("/request[@name='r65536']"),
        "{}",
        found.within
    );
    assert_eq!(
        (found.at.line(), found.at.offset()),
        (3, text.rfind("<request").expect("the last"))
    );
    let mut events = String::new();
    for at in 0..65_537 {
        let _ = write!(events, "<event name=\"e{at}\"/>");
    }
    let found = refusal(&interface(&format!("<request name=\"r\"/>{events}")));
    assert!(
        matches!(*found.why, Invalid::Opcodes { element: "event" }),
        "{:?}",
        found.why
    );
    assert!(
        atomos_error::said(&found)
            .ends_with("a <event> past the 65,536 an interface numbers: an opcode is 16 bits"),
        "{}",
        atomos_error::said(&found)
    );
}

mod arbitrary {
    use atomos_wayland_scanner::read;
    use proptest::prelude::*;

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        #[test]
        fn any_text_is_read_or_refused_at_a_place_within_it(text in ".{0,400}") {
            if let Err(refused) = read(&text, "any.xml") {
                prop_assert!(refused.at.line() >= 1);
                prop_assert!(refused.at.offset() <= text.len());
            }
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
            let text = words.concat();
            if let Err(refused) = read(&text, "any.xml") {
                prop_assert!(refused.at.offset() <= text.len());
            }
        }
    }
}
