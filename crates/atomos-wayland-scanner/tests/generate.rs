// SPDX-License-Identifier: Apache-2.0

//! Generation's refusals: protocols that cannot be generated together --
//! one interface defined twice, a name that refers to nothing, a side that
//! refers to another protocol's side that is not generated -- each said
//! with what names what. And the tree it lays out for what it generates.

use std::collections::BTreeMap;
use std::path::Path;

use atomos_wayland_scanner::{Error, Side, Source, generate, read};

/// The module of the core protocol, whose client side is wayland-client's.
const CORE: &str = "wayland";

/// The protocol `module` of `interfaces`, for `sides`.
fn source(module: &str, interfaces: &str, sides: &[Side]) -> Source {
    let text = format!("<protocol name=\"{module}\">{interfaces}</protocol>");
    let file = format!("protocols/{module}.xml");
    Source {
        module: module.to_owned(),
        protocol: read(&text, &file)
            .unwrap_or_else(|refused| panic!("{}", atomos_error::said(&refused))),
        file,
        sides: sides.to_vec(),
        interfaces: BTreeMap::new(),
    }
}

/// An interface of `name` and one request, `r`.
fn plain(name: &str) -> String {
    format!("<interface name=\"{name}\" version=\"1\"><request name=\"r\"/></interface>")
}

const BOTH: &[Side] = &[Side::Server, Side::Client];

/// An interface whose one request names `reference` in an argument of
/// `kind` and `attribute`.
fn naming(name: &str, kind: &str, attribute: &str, reference: &str) -> String {
    format!(
        "<interface name=\"{name}\" version=\"1\"><request name=\"r\">\
         <arg name=\"a\" type=\"{kind}\" {attribute}=\"{reference}\"/></request></interface>"
    )
}

#[test]
fn an_interface_two_protocols_define_is_refused() {
    let one = plain("same");
    let sources = [source("first", &one, BOTH), source("second", &one, BOTH)];
    assert!(matches!(
        generate(&sources),
        Err(Error::Defined { interface }) if interface == "same"
    ));
}

#[test]
fn a_name_that_refers_to_nothing_is_refused_with_what_names_it() {
    let cases = [
        naming("a", "object", "interface", "nowhere"),
        naming("a", "new_id", "interface", "nowhere"),
        naming("a", "uint", "enum", "nothing"),
        naming("a", "uint", "enum", "nowhere.kind"),
        format!("{}{}", naming("a", "uint", "enum", "b.kind"), plain("b")),
    ];
    for interfaces in cases {
        let error = generate(&[source("one", &interfaces, BOTH)]).expect_err("refused");
        assert!(
            matches!(&error, Error::Unresolved { by, .. } if by.contains("a.r")),
            "{interfaces}: {}",
            atomos_error::said(&error)
        );
    }
}

#[test]
fn a_side_that_names_a_side_not_generated_is_refused() {
    let other = source("other", &plain("elsewhere"), &[Side::Server]);
    let one = source(
        "one",
        &naming("a", "object", "interface", "elsewhere"),
        BOTH,
    );
    assert!(matches!(
        generate(&[other.clone(), one]),
        Err(Error::Ungenerated { interface, side: Side::Client, .. }) if interface == "elsewhere"
    ));
    // The core protocol's client side is wayland-client's own: named there.
    let core = source(CORE, &plain("wl_thing"), &[Side::Server]);
    let one = source("one", &naming("a", "object", "interface", "wl_thing"), BOTH);
    let tree = generate(&[core, one]).expect("generated");
    let client = &tree[Path::new("one/client/a.rs")];
    assert!(
        client.contains("use wayland_client::protocol::wl_thing;"),
        "{client}"
    );
    assert!(tree[Path::new("one/server/a.rs")].contains("use crate::wayland::server::wl_thing;"));
    assert!(!tree.keys().any(|path| path.starts_with("wayland/client")));
}

#[test]
fn the_tree_has_a_module_a_protocol_a_side_and_a_file_an_interface_and_side() {
    let tree = generate(&[source(
        "one",
        &format!("{}{}", plain("a"), plain("b")),
        &[Side::Client],
    )])
    .expect("generated");
    let paths: Vec<&str> = tree
        .keys()
        .map(|path| path.to_str().expect("text"))
        .collect();
    assert_eq!(
        paths,
        [
            "mod.rs",
            "one/client/a.rs",
            "one/client/b.rs",
            "one/client/mod.rs",
            "one/interfaces.rs",
            "one/mod.rs"
        ]
    );
    for (path, text) in &tree {
        assert!(
            text.starts_with("// SPDX-License-Identifier: Apache-2.0\n"),
            "{path:?}"
        );
        assert!(text.contains("Never edited by hand"), "{path:?}");
        assert!(
            text.is_ascii() || path.ends_with("interfaces.rs"),
            "{path:?}"
        );
    }
    assert!(tree[Path::new("one/mod.rs")].contains("(feature = \"client\")]\npub mod client;"));
    assert!(!tree[Path::new("one/mod.rs")].contains("feature = \"server\""));
}

#[test]
fn a_side_s_list_chooses_its_interfaces_and_names_only_ones_its_protocol_defines() {
    // Partition: no list (every interface), a list of some, a list that
    // names an interface the protocol lacks. Oracle: the pins' meaning of
    // `interfaces`.
    let mut one = source(
        "one",
        &format!(
            "{}{}{}",
            plain("a"),
            plain("b"),
            naming("c", "object", "interface", "b")
        ),
        BOTH,
    );
    one.interfaces.insert(Side::Server, vec!["a".to_owned()]);
    let tree = generate(std::slice::from_ref(&one)).expect("generated");
    let servers: Vec<&Path> = tree
        .keys()
        .map(std::path::PathBuf::as_path)
        .filter(|path| path.starts_with("one/server"))
        .collect();
    assert_eq!(
        servers,
        [Path::new("one/server/a.rs"), Path::new("one/server/mod.rs")]
    );
    assert!(tree.contains_key(Path::new("one/client/c.rs")));
    // Every table stays: the backend reads a message by its table whether
    // or not a side of its interface is generated.
    assert!(tree[Path::new("one/interfaces.rs")].contains("C_INTERFACE"));
    // A listed interface that names one the side leaves out.
    one.interfaces.insert(Side::Server, vec!["c".to_owned()]);
    assert!(matches!(
        generate(std::slice::from_ref(&one)),
        Err(Error::Ungenerated { interface, side: Side::Server, .. }) if interface == "b"
    ));
    one.interfaces
        .insert(Side::Client, vec!["nowhere".to_owned()]);
    let error = generate(&[one]).expect_err("refused");
    assert_eq!(
        atomos_error::said(&error),
        "the client side of one lists nowhere, which its protocol does not define"
    );
}

#[test]
fn a_message_that_makes_an_object_of_any_interface_is_generated_on_no_side() {
    // Partition: the registry's bind as a request and as an event, on
    // either side. Oracle: wayland-backend panics on one a server
    // receives (client.rs:653-655 of 0.3.17), and the Wayland libraries
    // serve and send the registry themselves.
    for (body, side) in [
        (
            "<request name=\"bind\"><arg name=\"id\" type=\"new_id\"/></request>",
            Side::Server,
        ),
        (
            "<request name=\"bind\"><arg name=\"id\" type=\"new_id\"/></request>",
            Side::Client,
        ),
        (
            "<event name=\"bind\"><arg name=\"id\" type=\"new_id\"/></event>",
            Side::Server,
        ),
        (
            "<event name=\"bind\"><arg name=\"id\" type=\"new_id\"/></event>",
            Side::Client,
        ),
    ] {
        let one = source(
            "one",
            &format!("<interface name=\"registry\" version=\"1\">{body}</interface>"),
            &[side],
        );
        let error = generate(&[one]).expect_err("refused");
        assert_eq!(
            atomos_error::said(&error),
            "registry.bind makes an object of any interface, whose code no side generates",
            "{body} {side:?}"
        );
    }
}

#[test]
fn a_string_received_or_sent_is_a_wire_string_and_one_received_is_held_to_utf_8() {
    // Oracle: the Wayland wire format (a string is UTF-8, NUL-terminated)
    // and CONTRIBUTING 6a (no repair of what is received).
    let one = source(
        "one",
        "<interface name=\"a\" version=\"1\">\
         <request name=\"set\"><arg name=\"title\" type=\"string\"/>\
         <arg name=\"label\" type=\"string\" allow-null=\"true\"/></request>\
         <event name=\"told\"><arg name=\"title\" type=\"string\"/>\
         <arg name=\"label\" type=\"string\" allow-null=\"true\"/></event></interface>",
        BOTH,
    );
    let tree = generate(&[one]).expect("generated");
    for (side, received, sent) in [
        ("server", "read_set", "Event"),
        ("client", "read_told", "Request"),
    ] {
        let code = &tree[Path::new(&format!("one/{side}/a.rs"))];
        assert!(code.contains("use crate::WireString;"), "{code}");
        assert!(
            code.contains("let title = WireString::try_from(*title).ok()?;"),
            "{received}: {code}"
        );
        assert!(
            code.contains("Some(text) => Some(WireString::try_from(*text).ok()?),"),
            "{code}"
        );
        assert!(
            code.contains("Argument::Str(Some(Box::new(CString::from(title))))"),
            "{sent}: {code}"
        );
        assert!(
            code.contains("Argument::Str(label.map(|text| Box::new(CString::from(text))))"),
            "{code}"
        );
        assert!(code.contains("title: WireString"), "{code}");
        assert!(code.contains("label: Option<WireString>"), "{code}");
        assert!(!code.contains("String::from_utf8"), "{code}");
        assert!(!code.contains("title: String"), "{code}");
    }
}

#[test]
fn an_enumeration_s_versions_are_data_of_its_type() {
    // Oracle: libwayland's generated *_is_valid -- a value valid at a
    // version where it came in at or before it -- and the XML's since.
    let one = source(
        "one",
        "<interface name=\"a\" version=\"3\">\
         <enum name=\"state\"><entry name=\"one\" value=\"1\"/><entry name=\"two\" value=\"2\"/>\
         <entry name=\"three\" value=\"3\" since=\"3\"/></enum>\
         <enum name=\"flags\" bitfield=\"true\"><entry name=\"low\" value=\"0x1\"/>\
         <entry name=\"high\" value=\"0x4\" since=\"2\"/></enum></interface>",
        &[Side::Server],
    );
    let tree = generate(&[one]).expect("generated");
    let code = &tree[Path::new("one/server/a.rs")];
    for expected in [
        "Self::One => 1,\n            Self::Two => 1,\n            Self::Three => 3,",
        "clippy::match_same_arms",
        "Self::try_from(value).is_ok_and(|known| known.since() <= version)",
        "Self(if version >= 2 { 0x5 } else if version >= 1 { 0x1 } else { 0 })",
        "value & !Self::available(version).0 == 0",
    ] {
        assert!(code.contains(expected), "{expected} in:\n{code}");
    }
}

#[test]
fn an_entry_comes_in_no_earlier_than_its_enumeration() {
    // Boundary: an enumeration of a version above 1, its entries saying
    // none of their own or a lower one -- `wl_data_device_manager`'s
    // `dnd_action`, of `since="3"`. Oracle: the XML, where an entry is
    // part of the enumeration it stands in, which came in at 3.
    let one = source(
        "one",
        "<interface name=\"a\" version=\"4\">\
         <enum name=\"state\" since=\"3\"><entry name=\"one\" value=\"1\"/>\
         <entry name=\"two\" value=\"2\" since=\"4\"/></enum>\
         <enum name=\"flags\" bitfield=\"true\" since=\"3\"><entry name=\"low\" value=\"1\"/>\
         <entry name=\"high\" value=\"2\" since=\"2\"/></enum></interface>",
        &[Side::Server],
    );
    let tree = generate(&[one]).expect("generated");
    let code = &tree[Path::new("one/server/a.rs")];
    for expected in [
        "Self::One => 3,\n            Self::Two => 4,",
        "Self(if version >= 3 { 3 } else { 0 })",
    ] {
        assert!(code.contains(expected), "{expected} in:\n{code}");
    }
}

#[test]
fn a_frozen_interface_says_so_in_its_documentation() {
    let one = source(
        "one",
        "<interface name=\"a\" version=\"1\" frozen=\"true\"><request name=\"r\"/></interface>",
        BOTH,
    );
    let tree = generate(&[one]).expect("generated");
    for side in ["server", "client"] {
        assert!(
            tree[Path::new(&format!("one/{side}/a.rs"))]
                .contains("/// Frozen: no version of the interface after this one is made."),
            "{side}"
        );
    }
}
