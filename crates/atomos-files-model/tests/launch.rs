// SPDX-License-Identifier: GPL-3.0-or-later

//! An app asked to open files by D-Bus activation: the bus name a desktop
//! file ID makes, refused where the ID is no well-known name, and the
//! object path the name makes, each as the Desktop Entry Specification
//! and the D-Bus Specification have them.

use atomos_files_model::launch::{LONGEST_NAME, bus_name, object_path};
use proptest::prelude::*;

#[test]
fn an_activatable_app_s_id_is_its_bus_name() {
    for (id, name) in [
        (
            "de.ts13.atomos.TextEditor.desktop",
            "de.ts13.atomos.TextEditor",
        ),
        ("org.gnome.Text-Editor.desktop", "org.gnome.Text-Editor"),
        ("a.b.desktop", "a.b"),
        ("_a.-b9.desktop", "_a.-b9"),
    ] {
        assert_eq!(bus_name(id), Some(name), "{id}");
    }
}

#[test]
fn an_id_that_is_no_well_known_name_names_no_app() {
    for id in [
        // No `.desktop`.
        "de.ts13.atomos.TextEditor",
        // One element.
        "firefox-esr.desktop",
        ".desktop",
        // An element empty, or beginning with a digit.
        "a..b.desktop",
        ".a.b.desktop",
        "a.b..desktop",
        "a.9b.desktop",
        "9a.b.desktop",
        // A character no element holds.
        "a.b c.desktop",
        "a.b:c.desktop",
        "a.b\u{e9}.desktop",
        "a/b.c.desktop",
    ] {
        assert_eq!(bus_name(id), None, "{id}");
    }
    let longest = format!("a.{}", "b".repeat(LONGEST_NAME - 2));
    assert_eq!(
        bus_name(&format!("{longest}.desktop")),
        Some(longest.as_str())
    );
    assert_eq!(bus_name(&format!("{longest}b.desktop")), None);
}

#[test]
fn an_app_s_object_path_is_made_of_its_name() {
    for (name, path) in [
        ("de.ts13.atomos.TextEditor", "/de/ts13/atomos/TextEditor"),
        ("org.gnome.Text-Editor", "/org/gnome/Text_Editor"),
        ("_a.-b9", "/_a/_b9"),
    ] {
        assert_eq!(object_path(name), path, "{name}");
    }
}

proptest! {
    #[test]
    fn a_bus_name_is_well_known_and_its_path_valid(id in "[a-zA-Z0-9_.\\- ]{0,40}(\\.desktop)?") {
        if let Some(name) = bus_name(&id) {
            prop_assert_eq!(format!("{name}.desktop"), id.clone());
            prop_assert!(name.len() <= LONGEST_NAME);
            prop_assert!(name.split('.').count() >= 2);
            let path = object_path(name);
            // An object path's elements: ASCII letters, digits and `_`,
            // none empty (the D-Bus Specification, "Valid Object Paths").
            for element in path[1..].split('/') {
                prop_assert!(!element.is_empty());
                prop_assert!(element.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'_'));
            }
        }
    }
}
