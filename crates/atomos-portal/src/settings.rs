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
//! the atomos Desktop's shell has no such state yet. The fontconfig serial
//! (`org.gnome.fontconfig`), which GNOME's back end counts up when a font
//! directory changes, is not served: an image's fonts change with the
//! image, and GTK then keeps its own. The window's controls are the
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

/// The key of a title bar's buttons in [`WINDOWS`], GNOME's.
const BUTTON_LAYOUT: &str = "button-layout";

/// The buttons of a window's title bar: those at its start, and those at
/// its end.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Controls {
    /// The buttons at the title bar's start.
    pub leading: &'static [&'static str],
    /// The buttons at the title bar's end.
    pub trailing: &'static [&'static str],
}

/// The way a language is written: the way GTK mirrors a window's parts,
/// the header bar's among them, and with them its controls.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Direction {
    /// Left to right: a header bar's start is at its left.
    LeftToRight,
    /// Right to left: a header bar's start is at its right.
    RightToLeft,
}

/// The languages written right to left, as Pango 1.56 tells GTK 4 (the
/// first script `pango_language_get_scripts` names for each language of
/// `pango-script-lang-table.h` runs right to left, which
/// `gtk_get_locale_direction` reads): each a tag as the table writes it,
/// a language alone or a language and its territory -- those of the Arabic,
/// Hebrew, Thaana, Syriac and N'Ko scripts.
const RIGHT_TO_LEFT: [&str; 19] = [
    "ar", "az-ir", "dv", "fa", "he", "ks", "ku-iq", "ku-ir", "lah", "nqo", "ota", "pa-pk", "ps-af",
    "ps-pk", "sd", "syr", "ug", "ur", "yi",
];

impl Direction {
    /// The direction of the language a locale `name` names -- `ar_EG.UTF-8`,
    /// `he_IL`, `az_IR.UTF-8@euro` --, as GTK 4 finds it: the language and
    /// its territory where Pango's table has the pair, else the language
    /// alone; left to right for any other, `C` and `POSIX` among them.
    #[must_use]
    pub fn of_locale(name: &str) -> Self {
        let tag = name
            .split(['.', '@'])
            .next()
            .unwrap_or_default()
            .to_ascii_lowercase()
            .replace('_', "-");
        let language = tag.split('-').next().unwrap_or_default();
        if RIGHT_TO_LEFT.contains(&tag.as_str()) || RIGHT_TO_LEFT.contains(&language) {
            Self::RightToLeft
        } else {
            Self::LeftToRight
        }
    }

    /// The direction of the session's language as GTK 4 reads it from the
    /// environment: the locale of `LC_ALL`, else of `LC_CTYPE`, else of
    /// `LANG`, the first of them set and not empty (`setlocale`'s order
    /// for the category Pango reads its language from).
    #[must_use]
    pub fn of_environment(variable: impl Fn(&str) -> Option<String>) -> Self {
        ["LC_ALL", "LC_CTYPE", "LANG"]
            .into_iter()
            .find_map(|name| variable(name).filter(|value| !value.is_empty()))
            .map_or(Self::LeftToRight, |locale| Self::of_locale(&locale))
    }
}

/// The window's controls, the desktop's alone (D-20261223-0742, "the
/// close button always top right"; roadmap M22.317): the close button by
/// itself at the window's top right corner, in a language written either
/// way. GTK lays a header bar's start at its left in a language written
/// left to right and at its right in one written right to left, so the
/// close button trails, `:close` as GNOME's `button-layout` says it, in the
/// one and leads, `close:`, in the other. Every app that reads the Settings
/// portal is told them in place of the person's `button-layout`: no setting
/// moves them, neither the person's nor a site's nor a vendor's default for
/// a desktop. GTK reads them as its `gtk-decoration-layout`.
#[must_use]
pub fn controls(direction: Direction) -> Controls {
    match direction {
        Direction::LeftToRight => Controls {
            leading: &[],
            trailing: &["close"],
        },
        Direction::RightToLeft => Controls {
            leading: &["close"],
            trailing: &[],
        },
    }
}

impl Controls {
    /// As GNOME's `button-layout` says them: the leading buttons, a `:`,
    /// the trailing ones, each list joined by `,`.
    #[must_use]
    pub fn layout(&self) -> String {
        format!("{}:{}", self.leading.join(","), self.trailing.join(","))
    }

    /// As `org.freedesktop.appearance` says them, `button-placement`,
    /// `(asas)`: the leading buttons, then the trailing ones.
    #[must_use]
    pub fn placement(&self) -> Value {
        Value::Struct(vec![
            Value::Array(Array::of_strings(self.leading.iter().copied())),
            Value::Array(Array::of_strings(self.trailing.iter().copied())),
        ])
    }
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
    appearance.insert("button-placement".to_owned(), controls.placement());
    appearance
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use atomos_dbus::value::{Array, Value};

    use super::{APPEARANCE, Direction, Snapshot, controls, matches};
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
            assert_eq!(controls(direction).placement(), placement);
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

    /// Verifies: R21.7, R23.1 (the session's language decides which side
    /// of a header bar is its right; D-20261223-0742). Technique: partition
    /// (Arabic, Hebrew, a pair of language and territory Pango's table
    /// names, the same language elsewhere, languages written left to right,
    /// `C`, an empty and a malformed name), boundary (the precedence of the
    /// three variables). Oracle: specification (Pango 1.56's table, GTK
    /// 4's `gtk_get_locale_direction`).
    #[test]
    fn a_session_in_arabic_or_hebrew_is_written_right_to_left() {
        for name in [
            "ar_EG.UTF-8",
            "ar",
            "he_IL.UTF-8",
            "HE_il",
            "fa_IR.UTF-8@x",
            "ur_PK",
            "yi",
            "az_IR.UTF-8",
        ] {
            assert_eq!(Direction::of_locale(name), Direction::RightToLeft, "{name}");
        }
        for name in [
            "de_DE.UTF-8",
            "en_US",
            "az_AZ.UTF-8",
            "C.UTF-8",
            "POSIX",
            "",
            ".@",
            "arabic",
        ] {
            assert_eq!(Direction::of_locale(name), Direction::LeftToRight, "{name}");
        }
        let environment = |pairs: &'static [(&'static str, &'static str)]| {
            move |name: &str| {
                pairs
                    .iter()
                    .find(|(variable, _)| *variable == name)
                    .map(|(_, value)| (*value).to_owned())
            }
        };
        assert_eq!(
            Direction::of_environment(environment(&[("LANG", "he_IL.UTF-8")])),
            Direction::RightToLeft
        );
        assert_eq!(
            Direction::of_environment(environment(&[
                ("LANG", "de_DE.UTF-8"),
                ("LC_CTYPE", "ar_EG.UTF-8")
            ])),
            Direction::RightToLeft
        );
        assert_eq!(
            Direction::of_environment(environment(&[
                ("LC_ALL", "de_DE.UTF-8"),
                ("LC_CTYPE", "ar_EG.UTF-8")
            ])),
            Direction::LeftToRight
        );
        // An empty variable is passed over, as `setlocale` passes it over.
        assert_eq!(
            Direction::of_environment(environment(&[("LC_ALL", ""), ("LANG", "ar_SA")])),
            Direction::RightToLeft
        );
        assert_eq!(
            Direction::of_environment(environment(&[])),
            Direction::LeftToRight
        );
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
                    &[("event-sounds", Value::Boolean(true))],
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
                    "event-sounds".to_owned(),
                    Value::Boolean(true)
                ),
            ]
        );
        assert_eq!(newer.changes(&newer).len(), 0);
    }
}
