// SPDX-License-Identifier: Apache-2.0

//! Generation's refusals: protocols that cannot be generated together --
//! one interface defined twice, a name that refers to nothing, a side that
//! refers to another protocol's side that is not generated -- each said
//! with what names what. And the tree it lays out for what it generates.

use std::path::Path;

use atomos_wayland_scanner::{CORE, Error, Side, Source, generate, read};

/// The protocol `module` of `interfaces`, for `sides`.
fn source(module: &str, interfaces: &str, sides: &[Side]) -> Source {
    let text = format!("<protocol name=\"{module}\">{interfaces}</protocol>");
    Source {
        module: module.to_owned(),
        file: format!("protocols/{module}.xml"),
        protocol: read(&text)
            .unwrap_or_else(|refused| panic!("{}", atomos_journal::said(&refused))),
        sides: sides.to_vec(),
    }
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
    let one = "<interface name=\"same\" version=\"1\"/>";
    let sources = [source("first", one, BOTH), source("second", one, BOTH)];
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
        format!(
            "{}<interface name=\"b\" version=\"1\"/>",
            naming("a", "uint", "enum", "b.kind")
        ),
    ];
    for interfaces in cases {
        let error = generate(&[source("one", &interfaces, BOTH)]).expect_err("refused");
        assert!(
            matches!(&error, Error::Unresolved { by, .. } if by.contains("a.r")),
            "{interfaces}: {}",
            atomos_journal::said(&error)
        );
    }
}

#[test]
fn a_side_that_names_a_side_not_generated_is_refused() {
    let other = source(
        "other",
        "<interface name=\"elsewhere\" version=\"1\"/>",
        &[Side::Server],
    );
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
    let core = source(
        CORE,
        "<interface name=\"wl_thing\" version=\"1\"/>",
        &[Side::Server],
    );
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
        "<interface name=\"a\" version=\"1\"/><interface name=\"b\" version=\"2\"/>",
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
