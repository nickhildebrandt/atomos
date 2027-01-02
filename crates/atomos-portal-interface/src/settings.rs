// SPDX-License-Identifier: Apache-2.0

//! The Settings portal, `org.freedesktop.portal.Settings` version 2, as
//! both sides speak it: its names, its answers read -- every namespace
//! asked (`ReadAll`), one setting (`ReadOne`), a setting changed
//! (`SettingChanged`) -- and the desktop-neutral namespace the
//! specification defines, `org.freedesktop.appearance`, read by its types
//! ([`Appearance`]), with the two keys of GNOME's interface namespace an
//! atomos program draws by beside it ([`DesktopInterface`]).
//!
//! The deprecated `Read`, which answers a variant in a variant, is
//! `atomos-portal`'s to serve for programs from outside atomos; atomos's
//! own client asks `ReadOne` alone.

use std::collections::BTreeMap;

use atomos_dbus::message::Message;
use atomos_dbus::value::{Array, Value};
use atomos_namespace::{ReverseDomainName, Standard};

use crate::results::{self, Error, Results};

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

/// The desktop-neutral namespace.
pub const APPEARANCE: &str = "org.freedesktop.appearance";

/// GNOME's namespace of the desktop's interface, which the portal serves
/// from the person's settings as xdg-desktop-portal-gnome does
/// ([`DesktopInterface`]).
pub const DESKTOP_INTERFACE: &str = "org.gnome.desktop.interface";

/// The method of every setting of the namespaces asked.
pub const READ_ALL: &str = "ReadAll";

/// The method of one setting.
pub const READ_ONE: &str = "ReadOne";

/// The signal of a setting changed.
pub const CHANGED: &str = "SettingChanged";

/// `ReadAll`'s answer: each namespace asked with its settings.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Namespaces {
    namespaces: BTreeMap<String, Results>,
}

impl Namespaces {
    /// The answer `reply`, `ReadAll`'s, says.
    ///
    /// # Errors
    ///
    /// Where its body is not `(a{sa{sv}})`, or holds a namespace or a key
    /// twice ([`Error::Twice`]).
    pub fn read(reply: &Message) -> Result<Self, Error> {
        let [all] = results::shaped(reply, "a{sa{sv}}")?;
        let mut namespaces = BTreeMap::new();
        let entries = all.array().map(Array::entries).into_iter().flatten();
        for (name, settings) in
            entries.filter_map(|(name, settings)| Some((name.string()?, settings)))
        {
            if namespaces
                .insert(name.to_owned(), Results::read(settings)?)
                .is_some()
            {
                return Err(Error::Twice(name.to_owned()));
            }
        }
        Ok(Self { namespaces })
    }

    /// The settings of `namespace`, where it was answered.
    #[must_use]
    pub fn namespace(&self, namespace: &str) -> Option<&Results> {
        self.namespaces.get(namespace)
    }

    /// The namespaces answered, in order.
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.namespaces.keys().map(String::as_str)
    }
}

/// `ReadOne`'s answer: the setting's value, out of its variant.
///
/// # Errors
///
/// Where its body is not `(v)`.
pub fn read_one(reply: &Message) -> Result<Value, Error> {
    let [value] = results::shaped(reply, "v")?;
    results::typed(value.variant().cloned(), reply, "v")
}

/// A setting changed: its `SettingChanged` signal read.
#[derive(Debug, Clone, PartialEq)]
pub struct Changed {
    /// The setting's namespace.
    pub namespace: String,
    /// Its key.
    pub key: String,
    /// Its new value, out of its variant.
    pub value: Value,
}

impl Changed {
    /// The change `signal`, a `SettingChanged`, says.
    ///
    /// # Errors
    ///
    /// Where its body is not `(ssv)`.
    pub fn read(signal: &Message) -> Result<Self, Error> {
        const SHAPE: &str = "ssv";
        let [namespace, key, value] = results::shaped(signal, SHAPE)?;
        Ok(Self {
            namespace: results::typed(namespace.string(), signal, SHAPE)?.to_owned(),
            key: results::typed(key.string(), signal, SHAPE)?.to_owned(),
            value: results::typed(value.variant().cloned(), signal, SHAPE)?,
        })
    }
}

/// The colour scheme the person prefers (`color-scheme`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum ColorScheme {
    /// No preference: `0`, and every number the specification does not
    /// name, as it asks.
    #[default]
    NoPreference,
    /// Dark: `1`.
    Dark,
    /// Light: `2`.
    Light,
}

/// The contrast the person prefers (`contrast`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Contrast {
    /// No preference: `0`, and every number the specification does not
    /// name.
    #[default]
    NoPreference,
    /// Higher contrast: `1`.
    Higher,
}

/// The desktop-neutral appearance, `org.freedesktop.appearance`, read by
/// its keys' types: what a program looks by, whatever desktop serves it.
/// A key not answered is the specification's "no preference".
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct Appearance {
    /// The colour scheme.
    pub color_scheme: ColorScheme,
    /// The accent colour, red, green and blue in sRGB from 0 to 1: none
    /// where it is not set, or a component lies outside that range, as the
    /// specification asks.
    pub accent: Option<[f64; 3]>,
    /// The contrast.
    pub contrast: Contrast,
    /// Whether the person asks for reduced motion (`reduced-motion` 1).
    pub reduced_motion: bool,
}

impl Appearance {
    /// The appearance `namespace`, the settings of
    /// [`APPEARANCE`], says.
    ///
    /// # Errors
    ///
    /// [`Error::Kind`] for a key of another type than the specification
    /// gives it.
    pub fn read(namespace: &Results) -> Result<Self, Error> {
        let color_scheme = match namespace.uint32("color-scheme")? {
            Some(1) => ColorScheme::Dark,
            Some(2) => ColorScheme::Light,
            _ => ColorScheme::NoPreference,
        };
        let contrast = match namespace.uint32("contrast")? {
            Some(1) => Contrast::Higher,
            _ => Contrast::NoPreference,
        };
        let reduced_motion = namespace.uint32("reduced-motion")? == Some(1);
        let accent = match namespace.get("accent-color") {
            None => None,
            Some(value) => Some(accent(value).ok_or_else(|| Error::Kind {
                key: "accent-color".to_owned(),
                expected: "(ddd)",
                found: value.type_of().to_string(),
            })?),
        };
        Ok(Self {
            color_scheme,
            accent: accent.filter(|rgb| rgb.iter().all(|part| (0.0..=1.0).contains(part))),
            contrast,
            reduced_motion,
        })
    }
}

/// The largest pointer size read, in logical pixels: GNOME's Settings
/// offers 24 to 96, and a cursor theme draws none larger than 256.
pub const LARGEST_CURSOR: u32 = 256;

/// What of GNOME's interface namespace ([`DESKTOP_INTERFACE`]) an atomos
/// program draws by beyond the desktop-neutral appearance: the pointer's
/// size and whether scroll bars show over the content only while it
/// scrolls -- each a person's setting of GNOME's Settings, for sight and
/// for the hand (its Accessibility page), read where GTK reads them. A key
/// not answered is no preference, and the look's default holds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DesktopInterface {
    /// The pointer's size in logical pixels (`cursor-size`): none where it
    /// is not said, or lies outside 1 to [`LARGEST_CURSOR`].
    pub cursor_size: Option<u32>,
    /// Whether scroll bars show over the content only while it scrolls
    /// (`overlay-scrolling`), else always, beside it: none where it is not
    /// said.
    pub overlay_scrolling: Option<bool>,
}

impl DesktopInterface {
    /// What `namespace`, the settings of [`DESKTOP_INTERFACE`], says.
    ///
    /// # Errors
    ///
    /// [`Error::Kind`] for a key of another type than GNOME's schema
    /// gives it.
    pub fn read(namespace: &Results) -> Result<Self, Error> {
        Ok(Self {
            cursor_size: namespace
                .int32("cursor-size")?
                .and_then(|size| u32::try_from(size).ok())
                .filter(|size| (1..=LARGEST_CURSOR).contains(size)),
            overlay_scrolling: namespace.boolean("overlay-scrolling")?,
        })
    }
}

/// The colour `value`, a `(ddd)`, holds.
fn accent(value: &Value) -> Option<[f64; 3]> {
    match value.fields()? {
        [
            Value::Double(red),
            Value::Double(green),
            Value::Double(blue),
        ] => Some([*red, *green, *blue]),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use atomos_dbus::message::Message;
    use atomos_dbus::signature::Type;
    use atomos_dbus::value::{Array, Value};

    use super::{
        APPEARANCE, Appearance, CHANGED, Changed, ColorScheme, Contrast, DesktopInterface,
        INTERFACE, LARGEST_CURSOR, Namespaces, read_one,
    };
    use crate::results::{Error, Results};

    /// A reply of `body`.
    fn reply(body: Vec<Value>) -> Message {
        // A call that was sent: one with its serial.
        let call = Message::method_call("/c", "M")
            .and_then(|call| call.encode(std::num::NonZeroU32::MIN))
            .and_then(|bytes| Message::read(&bytes))
            .expect("a call");
        Message::method_return(&call)
            .and_then(|reply| reply.with_body(body))
            .expect("a reply")
    }

    /// `entries` as an `a{sv}`.
    fn dictionary(entries: Vec<(&str, Value)>) -> Value {
        Value::Array(Array::variant_dictionary(
            entries
                .into_iter()
                .map(|(key, value)| (key.to_owned(), value)),
        ))
    }

    /// `namespaces` as an `a{sa{sv}}`.
    fn all(namespaces: Vec<(&str, Value)>) -> Value {
        let element = Type::Array(Box::new(Type::DictEntry(
            Box::new(Type::String),
            Box::new(Type::Variant),
        )));
        Value::Array(
            Array::dictionary(
                Type::String,
                element,
                namespaces
                    .into_iter()
                    .map(|(name, settings)| (Value::from(name), settings))
                    .collect(),
            )
            .expect("a dictionary"),
        )
    }

    /// Requirement: `ReadAll`'s answer is read whole. Technique: partition
    /// (two namespaces, a namespace twice, another shape). Oracle:
    /// specification -- `a{sa{sv}}`.
    #[test]
    fn every_namespace_answered_is_read_and_one_answered_twice_refused() {
        let read = Namespaces::read(&reply(vec![all(vec![
            (
                APPEARANCE,
                dictionary(vec![("color-scheme", Value::Uint32(1))]),
            ),
            ("org.x", dictionary(Vec::new())),
        ])]))
        .expect("read");
        assert_eq!(read.names().collect::<Vec<_>>(), [APPEARANCE, "org.x"]);
        assert_eq!(
            read.namespace(APPEARANCE)
                .map(|settings| settings.uint32("color-scheme")),
            Some(Ok(Some(1)))
        );
        assert_eq!(read.namespace("org.y"), None);
        assert_eq!(
            Namespaces::read(&reply(vec![all(vec![
                ("org.x", dictionary(Vec::new())),
                ("org.x", dictionary(Vec::new())),
            ])])),
            Err(Error::Twice("org.x".to_owned()))
        );
        assert!(matches!(
            Namespaces::read(&reply(vec![dictionary(Vec::new())])),
            Err(Error::Signature {
                expected: "a{sa{sv}}",
                ..
            })
        ));
    }

    /// Requirement: `ReadOne`'s answer and `SettingChanged` are read by
    /// their types. Technique: partition (each, and another shape).
    /// Oracle: specification -- `v` and `(ssv)`.
    #[test]
    fn one_setting_and_a_change_are_read_and_another_shape_refused() {
        let value = Value::Variant(Box::new(Value::Uint32(2)));
        assert_eq!(read_one(&reply(vec![value.clone()])), Ok(Value::Uint32(2)));
        assert!(matches!(
            read_one(&reply(vec![Value::Uint32(2)])),
            Err(Error::Signature { expected: "v", .. })
        ));
        let changed = |body: Vec<Value>| {
            Message::signal("/org/freedesktop/portal/desktop", INTERFACE, CHANGED)
                .and_then(|signal| signal.with_body(body))
                .expect("a signal")
        };
        assert_eq!(
            Changed::read(&changed(vec![
                APPEARANCE.into(),
                "color-scheme".into(),
                value
            ])),
            Ok(Changed {
                namespace: APPEARANCE.to_owned(),
                key: "color-scheme".to_owned(),
                value: Value::Uint32(2)
            })
        );
        assert!(matches!(
            Changed::read(&changed(vec![APPEARANCE.into(), "color-scheme".into()])),
            Err(Error::Signature {
                expected: "ssv",
                ..
            })
        ));
    }

    /// Requirement: `org.freedesktop.appearance` is read by the
    /// specification's types and its "no preference". Technique: partition
    /// (each value named, one it does not name, none, an accent out of
    /// range, a key of another type), boundary (the accent's 0 and 1).
    /// Oracle: specification -- the Settings portal's appearance keys.
    #[test]
    fn the_appearance_is_read_by_its_keys_types_and_no_preference_where_unsaid() {
        let rgb = |red: f64, green: f64, blue: f64| {
            Value::Struct(vec![
                Value::Double(red),
                Value::Double(green),
                Value::Double(blue),
            ])
        };
        let read = |entries: Vec<(&str, Value)>| {
            Appearance::read(&Results::read(&dictionary(entries)).expect("results"))
        };
        assert_eq!(read(Vec::new()), Ok(Appearance::default()));
        assert_eq!(
            read(vec![
                ("color-scheme", Value::Uint32(1)),
                ("accent-color", rgb(0.0, 0.5, 1.0)),
                ("contrast", Value::Uint32(1)),
                ("reduced-motion", Value::Uint32(1)),
            ]),
            Ok(Appearance {
                color_scheme: ColorScheme::Dark,
                accent: Some([0.0, 0.5, 1.0]),
                contrast: Contrast::Higher,
                reduced_motion: true
            })
        );
        assert_eq!(
            read(vec![
                ("color-scheme", Value::Uint32(2)),
                ("accent-color", rgb(0.0, 1.5, 0.0)),
                ("contrast", Value::Uint32(9)),
                ("reduced-motion", Value::Uint32(9)),
            ]),
            Ok(Appearance {
                color_scheme: ColorScheme::Light,
                ..Appearance::default()
            })
        );
        assert_eq!(
            read(vec![("color-scheme", Value::Uint32(7))]),
            Ok(Appearance::default())
        );
        assert_eq!(
            read(vec![("accent-color", Value::from("blue"))]),
            Err(Error::Kind {
                key: "accent-color".to_owned(),
                expected: "(ddd)",
                found: "s".to_owned()
            })
        );
        assert!(matches!(
            read(vec![(
                "accent-color",
                Value::Struct(vec![Value::Double(1.0)])
            )]),
            Err(Error::Kind { .. })
        ));
        assert!(matches!(
            read(vec![("contrast", Value::from("high"))]),
            Err(Error::Kind { .. })
        ));
    }

    /// Requirement: the pointer's size and the scroll bars of GNOME's
    /// interface namespace are read by its schema's types, GNOME's defaults
    /// where unsaid. Technique: boundary (a size of 0, 1, the largest, one
    /// past it, a negative one), partition (each said, none, another
    /// type). Oracle: GNOME's schema `org.gnome.desktop.interface`.
    #[test]
    fn the_interface_s_pointer_and_scroll_bars_are_read_by_the_schema_s_types() {
        let read = |entries: Vec<(&str, Value)>| {
            DesktopInterface::read(&Results::read(&dictionary(entries)).expect("results"))
        };
        assert_eq!(
            read(Vec::new()),
            Ok(DesktopInterface {
                cursor_size: None,
                overlay_scrolling: None
            })
        );
        assert_eq!(
            read(vec![
                ("cursor-size", Value::Int32(48)),
                ("overlay-scrolling", Value::Boolean(false)),
            ]),
            Ok(DesktopInterface {
                cursor_size: Some(48),
                overlay_scrolling: Some(false)
            })
        );
        let largest = i32::try_from(LARGEST_CURSOR).expect("small");
        for (said, read_as) in [
            (0, None),
            (1, Some(1)),
            (largest, Some(LARGEST_CURSOR)),
            (largest + 1, None),
            (-24, None),
        ] {
            assert_eq!(
                read(vec![("cursor-size", Value::Int32(said))]).map(|read| read.cursor_size),
                Ok(read_as),
                "{said}"
            );
        }
        assert!(matches!(
            read(vec![("cursor-size", Value::Uint32(48))]),
            Err(Error::Kind { expected: "i", .. })
        ));
        assert!(matches!(
            read(vec![("overlay-scrolling", Value::Uint32(1))]),
            Err(Error::Kind { expected: "b", .. })
        ));
    }
}
