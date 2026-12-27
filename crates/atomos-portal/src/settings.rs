// SPDX-License-Identifier: Apache-2.0

//! The Settings portal, `org.freedesktop.portal.Settings` version 2: what
//! an app reads of the person's desktop settings to look and behave as the
//! rest of the desktop does -- the colour scheme, the accent colour, the
//! fonts, the cursor, the buttons of a title bar.
//!
//! **What is served.** The namespaces xdg-desktop-portal-gnome serves, no
//! more: ten GSettings schemas an app needs to draw and behave as the
//! desktop does ([`SCHEMAS`]), and `org.freedesktop.appearance`, the
//! desktop-neutral namespace the specification defines, derived from them
//! as GNOME derives it (`appearance`). An app reads nothing else of the
//! person's settings -- not their search providers, their background or
//! their recent searches -- through this portal: a setting is served
//! because an app needs it to fit the desktop, not because the person has
//! it. GTK reads exactly these (`gdk/wayland/gdksettings-wayland.c`, its
//! table of translations), and where a namespace is missing GTK falls back
//! to its own built-in defaults, not to GSettings: once the portal runs,
//! every GTK 4 app of the session reads its settings from here, confined
//! or not (GTK 4.18 uses a portal whose interface answers a `version`), so
//! the answer must be whole.
//!
//! **Where it comes from.** The person's GSettings as dconf holds them
//! ([`crate::dconf`]), over the compiled schemas' defaults
//! ([`crate::schemas`]) -- what an unconfined program of the person reads
//! through GSettings, read here without GLib.
//!
//! **What changes.** A change is seen as a new [`Snapshot`] taken when
//! dconf's service says it wrote, compared with the last one: each value
//! that differs is a `SettingChanged` signal, the derived ones of
//! `org.freedesktop.appearance` among them -- one comparison, so that a
//! value derived from two keys is said once and a write that changed
//! nothing says nothing.
//!
//! **Departures from GNOME's.** `enable-animations` is the person's
//! setting: GNOME's back end asks the shell whether it animates now, and
//! the desktop shell has no such state yet. The fontconfig serial
//! (`org.gnome.fontconfig`), which GNOME's back end counts up when a font
//! directory changes, is not served: an image's fonts change with the
//! image, and GTK then keeps its own. `event-sounds` of
//! `org.gnome.desktop.sound` is served false, whatever the person's
//! setting or the schema's default says ([`SILENT`]): no program of the
//! session plays an alert sound yet -- the compositor offers no system
//! bell (`xdg-system-bell-v1`), and the Settings no chooser of the alert
//! sound -- so an app told that they play would count on a sound the
//! person never hears. It says so to the apps that ask the portal alone:
//! an app outside a sandbox reads the key through GSettings itself (GTK
//! asks the portal only inside one) and sees the schema's default. The
//! bell, the chooser and the person's setting served again are roadmap
//! M22.437. The window's controls are the
//! desktop's ([`controls`]): `button-layout` and the `button-placement`
//! derived from it say the close button alone at the window's top right, in
//! the session's language whichever way it is written, whatever the
//! person, a site or a vendor's default for a desktop set, and never
//! change.

use std::collections::BTreeMap;

use atomos_dbus::signature::Type;
use atomos_dbus::value::{self, Array, Value};
use atomos_namespace::{ReverseDomainName, Standard};
use atomos_palette::Accent;
use atomos_portal_interface::{Controls, Direction, controls};

use crate::dconf::Databases;
use crate::schemas::{self, Schema};

/// The interface.
pub const INTERFACE: ReverseDomainName =
    ReverseDomainName::standard(Standard::FreeDesktop, "org.freedesktop.portal.Settings");

/// Its version.
pub const VERSION: u32 = 2;

/// The error of a namespace or a key that is not served.
pub const NOT_FOUND: ReverseDomainName = ReverseDomainName::standard(
    Standard::FreeDesktop,
    "org.freedesktop.portal.Error.NotFound",
);

/// The schemas served, as GNOME's back end serves them
/// (`xdg-desktop-portal-gnome`, `src/settings.c`).
pub const SCHEMAS: [&str; 10] = [
    "org.gnome.desktop.a11y",
    "org.gnome.desktop.a11y.interface",
    "org.gnome.desktop.calendar",
    "org.gnome.desktop.input-sources",
    "org.gnome.desktop.interface",
    "org.gnome.desktop.peripherals.mouse",
    "org.gnome.desktop.privacy",
    "org.gnome.desktop.sound",
    "org.gnome.desktop.wm.preferences",
    "org.gnome.settings-daemon.plugins.xsettings",
];

/// The desktop-neutral namespace.
pub const APPEARANCE: &str = "org.freedesktop.appearance";

/// The schema of the interface's settings.
const INTERFACE_SCHEMA: &str = "org.gnome.desktop.interface";

/// The schema of accessibility's interface settings.
const ACCESSIBILITY: &str = "org.gnome.desktop.a11y.interface";

/// The schema of the window manager's settings.
const WINDOWS: &str = "org.gnome.desktop.wm.preferences";

/// The settings served false whatever they hold, each its schema and key:
/// what the session does not do yet.
pub const SILENT: [(&str, &str); 1] = [("org.gnome.desktop.sound", "event-sounds")];

/// The key of a title bar's buttons in [`WINDOWS`], GNOME's.
const BUTTON_LAYOUT: &str = "button-layout";

/// The window's controls `controls` as `org.freedesktop.appearance` says
/// them, `button-placement`, `(asas)`: the leading buttons, then the
/// trailing ones.
fn button_placement(controls: Controls) -> Value {
    Value::Struct(vec![
        Value::Array(Array::of_strings(controls.leading.iter().copied())),
        Value::Array(Array::of_strings(controls.trailing.iter().copied())),
    ])
}

/// Every setting served, at one moment: each namespace's keys and values.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Snapshot {
    namespaces: BTreeMap<String, BTreeMap<String, Value>>,
}

impl Snapshot {
    /// The settings `schemas` give a person of `databases` on `desktops`,
    /// in a session whose language is written in `direction`, and the
    /// appearance derived from them.
    #[must_use]
    pub fn of(
        schemas: &[Schema],
        databases: &Databases,
        desktops: &[&str],
        direction: Direction,
    ) -> Self {
        let mut namespaces: BTreeMap<String, BTreeMap<String, Value>> = schemas
            .iter()
            .map(|schema| {
                (
                    schema.id.clone(),
                    schemas::values(schema, databases, desktops),
                )
            })
            .collect();
        for (schema, key) in SILENT {
            if let Some(value) = namespaces
                .get_mut(schema)
                .and_then(|keys| keys.get_mut(key))
            {
                *value = Value::Boolean(false);
            }
        }
        // The window's controls are the desktop's, whatever was set, and
        // whether the image's schemas have the key or not.
        let controls = controls(direction);
        namespaces
            .entry(WINDOWS.to_owned())
            .or_default()
            .insert(BUTTON_LAYOUT.to_owned(), Value::from(controls.layout()));
        let appearance = appearance(schemas, &namespaces, controls);
        // GNOME's back end says the high-contrast theme's name where the
        // person asked for high contrast, so that a toolkit that knows
        // themes by name draws it.
        if appearance.get("contrast") == Some(&Value::Uint32(1))
            && let Some(interface) = namespaces.get_mut(INTERFACE_SCHEMA)
            && interface.contains_key("gtk-theme")
        {
            interface.insert("gtk-theme".to_owned(), Value::from("HighContrast"));
        }
        namespaces.insert(APPEARANCE.to_owned(), appearance);
        Self { namespaces }
    }

    /// `ReadAll`'s answer, `a{sa{sv}}`: every namespace that one of
    /// `patterns` matches -- each the whole name, or a prefix before a
    /// trailing `*`, and an empty one or none at all every namespace.
    ///
    /// # Errors
    ///
    /// Where the values make no dictionary, which values of D-Bus types
    /// always do.
    pub fn read_all(&self, patterns: &[&str]) -> Result<Value, value::Error> {
        let mut entries = Vec::new();
        for (namespace, keys) in &self.namespaces {
            if matches(namespace, patterns) {
                entries.push((Value::from(namespace.as_str()), dictionary(keys)?));
            }
        }
        Ok(Value::Array(Array::dictionary(
            Type::String,
            dictionary_type(),
            entries,
        )?))
    }

    /// The value of `key` in `namespace`, where it is served.
    #[must_use]
    pub fn read_one(&self, namespace: &str, key: &str) -> Option<&Value> {
        self.namespaces.get(namespace)?.get(key)
    }

    /// What differs in `newer`: each namespace, key and new value, in
    /// order.
    #[must_use]
    pub fn changes(&self, newer: &Self) -> Vec<(String, String, Value)> {
        let mut changed = Vec::new();
        for (namespace, keys) in &newer.namespaces {
            let older = self.namespaces.get(namespace);
            for (key, value) in keys {
                if older.and_then(|older| older.get(key)) != Some(value) {
                    changed.push((namespace.clone(), key.clone(), value.clone()));
                }
            }
        }
        changed
    }
}

/// Whether `namespace` is one `patterns` ask for, as the specification
/// says and GNOME's back end does.
fn matches(namespace: &str, patterns: &[&str]) -> bool {
    patterns.is_empty()
        || patterns.iter().any(|pattern| {
            pattern.is_empty()
                || *pattern == namespace
                || pattern
                    .strip_suffix('*')
                    .is_some_and(|prefix| namespace.starts_with(prefix))
        })
}

/// The type `a{sv}`.
fn dictionary_type() -> Type {
    Type::Array(Box::new(Type::DictEntry(
        Box::new(Type::String),
        Box::new(Type::Variant),
    )))
}

/// `keys` as an `a{sv}`.
fn dictionary(keys: &BTreeMap<String, Value>) -> Result<Value, value::Error> {
    let entries = keys
        .iter()
        .map(|(key, value)| {
            (
                Value::from(key.as_str()),
                Value::Variant(Box::new(value.clone())),
            )
        })
        .collect();
    Ok(Value::Array(Array::dictionary(
        Type::String,
        Type::Variant,
        entries,
    )?))
}

/// `org.freedesktop.appearance`, derived from the person's settings of
/// `namespaces` as GNOME's back end derives it, each key the schemas it is
/// derived from have; the buttons' placement is the desktop's
/// `controls` ([`controls`]).
fn appearance(
    schemas: &[Schema],
    namespaces: &BTreeMap<String, BTreeMap<String, Value>>,
    controls: Controls,
) -> BTreeMap<String, Value> {
    let setting = |schema: &str, key: &str| {
        namespaces
            .get(schema)
            .and_then(|keys| keys.get(key))
            .and_then(Value::string)
    };
    let mut appearance = BTreeMap::new();
    // The colour scheme's number is the enumeration's: 0 no preference, 1
    // dark, 2 light.
    let scheme = schemas
        .iter()
        .find(|schema| schema.id == INTERFACE_SCHEMA)
        .and_then(|schema| schema.keys.get("color-scheme"))
        .zip(setting(INTERFACE_SCHEMA, "color-scheme"))
        .and_then(|(key, scheme)| key.number(scheme));
    appearance.insert(
        "color-scheme".to_owned(),
        Value::Uint32(scheme.unwrap_or(0)),
    );
    if let Some(accent) = setting(INTERFACE_SCHEMA, "accent-color") {
        let [red, green, blue] = Accent::of_word(accent).unwrap_or(Accent::DEFAULT).srgb();
        appearance.insert(
            "accent-color".to_owned(),
            Value::Struct(vec![
                Value::Double(f64::from(red) / 255.0),
                Value::Double(f64::from(green) / 255.0),
                Value::Double(f64::from(blue) / 255.0),
            ]),
        );
    }
    let contrast = namespaces
        .get(ACCESSIBILITY)
        .and_then(|keys| keys.get("high-contrast"))
        == Some(&Value::Boolean(true));
    appearance.insert("contrast".to_owned(), Value::Uint32(u32::from(contrast)));
    let reduced = setting(ACCESSIBILITY, "reduced-motion") == Some("reduce");
    appearance.insert(
        "reduced-motion".to_owned(),
        Value::Uint32(u32::from(reduced)),
    );
    appearance.insert("button-placement".to_owned(), button_placement(controls));
    appearance
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use atomos_dbus::value::{Array, Value};

    use super::{APPEARANCE, Direction, Snapshot, button_placement, controls, matches};
    use crate::dconf::Databases;
    use crate::gvariant::Kind;
    use crate::schemas::{Key, Schema};

    /// A schema `id` of string and boolean keys and their defaults.
    fn schema(id: &str, keys: &[(&str, Value)]) -> Schema {
        Schema {
            id: id.to_owned(),
            path: format!("/{}/", id.replace('.', "/")),
            keys: keys
                .iter()
                .map(|(name, default)| {
                    let kind = match default {
                        Value::Boolean(_) => "b",
                        _ => "s",
                    };
                    (
                        (*name).to_owned(),
                        Key {
                            kind: Kind::read(kind).expect("a type"),
                            default: default.clone(),
                            desktops: Vec::new(),
                            range: None,
                            strings: None,
                        },
                    )
                })
                .collect::<BTreeMap<_, _>>(),
        }
    }

    #[test]
    fn patterns_match_whole_names_and_trailing_wildcards() {
        assert!(matches("org.gnome.desktop.interface", &[]));
        assert!(matches("org.gnome.desktop.interface", &[""]));
        assert!(matches("org.gnome.desktop.interface", &["org.gnome.*"]));
        assert!(matches(
            "org.gnome.desktop.interface",
            &["x", "org.gnome.desktop.interface"]
        ));
        assert!(!matches(
            "org.gnome.desktop.interface",
            &["org.gnome.desktop"]
        ));
        assert!(!matches("org.freedesktop.appearance", &["org.gnome.*"]));
    }

    /// The placement `(asas)` of `leading` and `trailing` buttons.
    fn placed(leading: &[&str], trailing: &[&str]) -> Value {
        Value::Struct(vec![
            Value::Array(Array::of_strings(leading.iter().copied())),
            Value::Array(Array::of_strings(trailing.iter().copied())),
        ])
    }

    /// Verifies: R21.7, R23.1 (the window's controls, the close button
    /// alone at the top right whatever is set, in a language written either
    /// way; D-20261223-0742). Technique: partition (a schema that sets
    /// another layout, a desktop's default, no schema at all; each
    /// direction). Oracle: specification.
    #[test]
    fn every_app_is_told_the_desktop_s_controls_whatever_is_set() {
        // A layout of every button, the close button leading: a vendor's
        // default, and one for the desktop named.
        let mut windows = schema(
            "org.gnome.desktop.wm.preferences",
            &[("button-layout", Value::from("close,minimize:maximize"))],
        );
        windows
            .keys
            .get_mut("button-layout")
            .expect("the key")
            .desktops = vec![("atomos".to_owned(), Value::from(":close"))];
        // GTK lays a header bar's start at the right in a language written
        // right to left: there the close button leads.
        for (direction, layout, placement) in [
            (Direction::LeftToRight, ":close", placed(&[], &["close"])),
            (Direction::RightToLeft, "close:", placed(&["close"], &[])),
        ] {
            assert_eq!(controls(direction).layout(), layout);
            assert_eq!(button_placement(controls(direction)), placement);
            for desktops in [&[][..], &["atomos"][..]] {
                let snapshot = Snapshot::of(
                    std::slice::from_ref(&windows),
                    &Databases::default(),
                    desktops,
                    direction,
                );
                assert_eq!(
                    snapshot.read_one("org.gnome.desktop.wm.preferences", "button-layout"),
                    Some(&Value::from(layout))
                );
                assert_eq!(
                    snapshot.read_one(APPEARANCE, "button-placement"),
                    Some(&placement)
                );
            }
            // An image whose schemas lack the key tells the apps all the
            // same.
            let bare = Snapshot::of(&[], &Databases::default(), &[], direction);
            assert_eq!(
                bare.read_one("org.gnome.desktop.wm.preferences", "button-layout"),
                Some(&Value::from(layout))
            );
            assert_eq!(
                bare.read_one(APPEARANCE, "button-placement"),
                Some(&placement)
            );
        }
    }

    #[test]
    fn the_appearance_is_derived_from_the_person_s_settings() {
        let interface = schema(
            "org.gnome.desktop.interface",
            &[
                ("color-scheme", Value::from("prefer-dark")),
                ("accent-color", Value::from("purple")),
                ("gtk-theme", Value::from("Adwaita")),
            ],
        );
        let accessibility = schema(
            "org.gnome.desktop.a11y.interface",
            &[
                ("high-contrast", Value::Boolean(true)),
                ("reduced-motion", Value::from("reduce")),
            ],
        );
        let snapshot = Snapshot::of(
            &[interface, accessibility],
            &Databases::default(),
            &[],
            Direction::LeftToRight,
        );
        // The schema says no numbers for the scheme: no preference.
        assert_eq!(
            snapshot.read_one(APPEARANCE, "color-scheme"),
            Some(&Value::Uint32(0))
        );
        assert_eq!(
            snapshot.read_one(APPEARANCE, "contrast"),
            Some(&Value::Uint32(1))
        );
        assert_eq!(
            snapshot.read_one(APPEARANCE, "reduced-motion"),
            Some(&Value::Uint32(1))
        );
        assert_eq!(
            snapshot.read_one(APPEARANCE, "accent-color"),
            Some(&Value::Struct(vec![
                Value::Double(f64::from(0x91_u8) / 255.0),
                Value::Double(f64::from(0x41_u8) / 255.0),
                Value::Double(f64::from(0xac_u8) / 255.0),
            ]))
        );
        assert_eq!(
            snapshot.read_one("org.gnome.desktop.interface", "gtk-theme"),
            Some(&Value::from("HighContrast"))
        );
        assert_eq!(snapshot.read_one(APPEARANCE, "nothing"), None);
        assert_eq!(snapshot.read_one("nothing", "color-scheme"), None);
    }

    #[test]
    fn an_unknown_accent_is_blue_and_missing_schemas_say_no_preference() {
        let interface = schema(
            "org.gnome.desktop.interface",
            &[("accent-color", Value::from("ochre"))],
        );
        let snapshot = Snapshot::of(
            &[interface],
            &Databases::default(),
            &[],
            Direction::LeftToRight,
        );
        assert_eq!(
            snapshot.read_one(APPEARANCE, "accent-color"),
            Some(&Value::Struct(vec![
                Value::Double(f64::from(0x35_u8) / 255.0),
                Value::Double(f64::from(0x84_u8) / 255.0),
                Value::Double(f64::from(0xe4_u8) / 255.0),
            ]))
        );
        let empty = Snapshot::of(&[], &Databases::default(), &[], Direction::LeftToRight);
        assert_eq!(
            empty.read_one(APPEARANCE, "color-scheme"),
            Some(&Value::Uint32(0))
        );
        assert_eq!(
            empty.read_one(APPEARANCE, "contrast"),
            Some(&Value::Uint32(0))
        );
        assert_eq!(empty.read_one(APPEARANCE, "accent-color"), None);
        // High contrast without a theme key says no theme.
        let accessibility = schema(
            "org.gnome.desktop.a11y.interface",
            &[("high-contrast", Value::Boolean(true))],
        );
        let interface = schema("org.gnome.desktop.interface", &[]);
        let snapshot = Snapshot::of(
            &[interface, accessibility],
            &Databases::default(),
            &[],
            Direction::LeftToRight,
        );
        assert_eq!(
            snapshot.read_one("org.gnome.desktop.interface", "gtk-theme"),
            None
        );
    }

    #[test]
    fn read_all_answers_the_namespaces_asked_for() {
        let interface = schema(
            "org.gnome.desktop.interface",
            &[("font-name", Value::from("Sans 11"))],
        );
        let snapshot = Snapshot::of(
            &[interface],
            &Databases::default(),
            &[],
            Direction::LeftToRight,
        );
        let Value::Array(all) = snapshot.read_all(&["org.gnome.*"]).expect("answered") else {
            panic!("an array")
        };
        // The interface's, and the window manager's with the controls.
        assert_eq!(all.items().len(), 2);
        let Some(Value::Array(keys)) = all.entry("org.gnome.desktop.interface") else {
            panic!("the interface's keys")
        };
        assert_eq!(
            keys.entry("font-name"),
            Some(&Value::Variant(Box::new(Value::from("Sans 11"))))
        );
        let Value::Array(every) = snapshot.read_all(&[]).expect("answered") else {
            panic!("an array")
        };
        // The interface's, the appearance and the window's controls.
        assert_eq!(every.items().len(), 3);
    }

    #[test]
    fn changes_are_each_value_that_differs() {
        let older = Snapshot::of(
            &[schema(
                "org.gnome.desktop.interface",
                &[("font-name", Value::from("Sans 11"))],
            )],
            &Databases::default(),
            &[],
            Direction::LeftToRight,
        );
        let newer = Snapshot::of(
            &[
                schema(
                    "org.gnome.desktop.interface",
                    &[("font-name", Value::from("Sans 12"))],
                ),
                schema(
                    "org.gnome.desktop.sound",
                    &[("theme-name", Value::from("freedesktop"))],
                ),
            ],
            &Databases::default(),
            &[],
            Direction::LeftToRight,
        );
        assert_eq!(
            older.changes(&newer),
            [
                (
                    "org.gnome.desktop.interface".to_owned(),
                    "font-name".to_owned(),
                    Value::from("Sans 12")
                ),
                (
                    "org.gnome.desktop.sound".to_owned(),
                    "theme-name".to_owned(),
                    Value::from("freedesktop")
                ),
            ]
        );
        assert_eq!(newer.changes(&newer).len(), 0);
    }

    #[test]
    fn alert_sounds_are_said_not_to_play_whatever_the_setting_says() {
        // Requirement: M22.137, the alert sounds' setting true only once
        // they play. Technique: the schema's default and the person's
        // value both true. Oracle: SILENT.
        let sound = schema(
            "org.gnome.desktop.sound",
            &[
                ("event-sounds", Value::Boolean(true)),
                ("input-feedback-sounds", Value::Boolean(true)),
            ],
        );
        let served = Snapshot::of(&[sound], &Databases::default(), &[], Direction::LeftToRight);
        let keys = served
            .namespaces
            .get("org.gnome.desktop.sound")
            .unwrap_or_else(|| panic!("no sound namespace"));
        assert_eq!(keys.get("event-sounds"), Some(&Value::Boolean(false)));
        assert_eq!(
            keys.get("input-feedback-sounds"),
            Some(&Value::Boolean(true)),
            "only what SILENT names"
        );
        // A schema without the key gains none.
        let bare = Snapshot::of(
            &[schema("org.gnome.desktop.sound", &[])],
            &Databases::default(),
            &[],
            Direction::LeftToRight,
        );
        assert_eq!(
            bare.namespaces
                .get("org.gnome.desktop.sound")
                .map(BTreeMap::len),
            Some(0)
        );
    }
}
