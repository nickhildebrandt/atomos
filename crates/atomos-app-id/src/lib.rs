// SPDX-License-Identifier: Apache-2.0

//! An app's ID and its unit's name (decision 0239): the one type every
//! service tells an app by -- its desktop file ID without `.desktop`, its
//! well-known name on the bus, the name of its unit and the app its
//! profile is of -- and the names of its unit by systemd's convention,
//! written and read back. A leaf on nothing of this project, so that
//! whatever reads an app's ID -- a reader of an app's profile, the firewall
//! among them -- links no more than the ID's grammar.
//!
//! **An app's unit is named by systemd's convention.** systemd's "XDG Unit
//! Naming Convention for Apps" (`docs/DESKTOP_ENVIRONMENTS.md`, systemd
//! v263) names an app's unit `app-<AppID>[@<RANDOM>].service` or
//! `app-<AppID>-<RANDOM>.scope`; a `<launcher>-` after `app-` is allowed
//! for older launchers, which new code sets none of and a parser reads
//! past; the app ID holds no raw `-`, escaped as a unit name escapes it
//! (`\x2d`). One function names an app's unit ([`app_unit`]): the image
//! writes each app's unit by it, and its D-Bus activation names it so
//! (decision 0239); one names a person's instance of it ([`app_unit_for`],
//! `app-<AppID>@<uid>.service`, D-20261223-0822). One function reads a
//! unit's name back to the app it names ([`app_named`]): systemd v263's own
//! reading (`unit_name_to_app_id`, by which its user manager slices an
//! app's units), every name it takes and refuses alike.
//!
//! ```
//! use atomos_app_id::{AppId, app_named, app_unit, app_unit_for};
//!
//! let clocks: AppId = "de.ts13.atomos.Clocks".parse().expect("an app's ID");
//! assert_eq!(app_unit(clocks.as_str()), "app-de.ts13.atomos.Clocks.service");
//! let unit = app_unit_for("org.example.Sound-Recorder", 1000);
//! assert_eq!(unit, "app-org.example.Sound\\x2dRecorder@1000.service");
//! assert_eq!(app_named(&unit).as_deref(), Some("org.example.Sound-Recorder"));
//! assert!("Clocks".parse::<AppId>().is_err());
//! ```

#![forbid(unsafe_code)]

use std::fmt::{self, Write as _};
use std::str::FromStr;

/// Bytes of a unit's name at most, and of an app ID (systemd's
/// `UNIT_NAME_MAX`, less its terminating zero).
pub const UNIT_NAME: usize = 255;

/// What every app's unit's name begins with, by systemd's convention.
const APP: &str = "app-";

/// An app's ID, as every service tells the app by it
/// (`atomos_peer::unit::Placement::app`), the image names the app's unit
/// by it ([`app_unit`]) and its profile is of it (`atomos-app-profile`): its desktop
/// file ID without `.desktop`, a D-Bus well-known name (decision 0239) --
/// two elements or more, separated by `.`, each of ASCII letters, digits,
/// `_` and `-` and none beginning with a digit (the D-Bus Specification,
/// "Valid Names"), an app ID systemd takes too -- and short enough that
/// every name of its unit -- its own ([`app_unit`]) and a person's
/// instance of it, of the longest user ID ([`app_unit_for`]) -- is a
/// unit's name, 255 bytes at most, so that [`app_named`] reads each back
/// to the app. Made
/// only by [`FromStr`], so that no service tells an app by what is none.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AppId(String);

impl FromStr for AppId {
    type Err = NoAppId;

    /// The app ID `id` is.
    ///
    /// # Errors
    ///
    /// [`NoAppId`] where `id` is no D-Bus well-known name, or a name of
    /// its unit would be longer than a unit's name may be.
    fn from_str(id: &str) -> Result<Self, NoAppId> {
        if id.contains('.') && is_xdg_app_id(id) && app_unit_for(id, u32::MAX).len() <= UNIT_NAME {
            Ok(Self(id.to_owned()))
        } else {
            Err(NoAppId(id.to_owned()))
        }
    }
}

impl AppId {
    /// The ID itself.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Display for AppId {
    /// The ID.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// The name of the own unit of the app `id`, the one the image installs
/// and D-Bus activation starts (decision 0239): `app-<AppID>.service`, by
/// systemd's convention for an app's unit that is no template's instance
/// and no transient one, with no launcher, the ID escaped as systemd
/// escapes a part of a unit's name (`unit_name_escape`): a leading `.`
/// and every byte none of a unit's name's (ASCII letters, digits, `:`,
/// `_`, `.`) -- each `-` of an app's ID -- as `\x` and two lowercase
/// hexadecimal digits, a `/` as `-`. [`app_named`] reads it
/// back to `id` where `id` is an app's ID ([`AppId`]), which every app of
/// the image's is. Total over every text, so that the image's static table
/// of apps names its units with no error path nothing can take; its tests
/// hold it to the round trip.
#[must_use]
pub fn app_unit(id: &str) -> String {
    format!("{APP}{}.service", escaped(id))
}

/// The name of the app `id`'s unit for the person of user ID `uid`, an
/// instance of the app's template: `app-<AppID>@<uid>.service`, by
/// systemd's convention for an instance (`app-<AppID>@<RANDOM>.service`),
/// its instance the person's user ID, the ID escaped as [`app_unit`]
/// escapes it. The form a person's app runs in as a unit of the system's
/// manager (`User=`) in the person's own root-owned slice, in place of a
/// person's manager (the owner, 2026-12-23 08:22, D-20261223-0822; the
/// brief 12-appunits, whose row is claimed and not yet written, calls
/// it). [`app_named`] reads it back to `id` as it reads [`app_unit`]'s.
#[must_use]
pub fn app_unit_for(id: &str, uid: u32) -> String {
    instance(&format!("{APP}{}", escaped(id)), uid)
}

/// The instance of the service template `<stem>@.service` for user ID
/// `uid`, `<stem>@<uid>.service`: the one writer of a person's instance's
/// name, by which [`app_unit_for`] names an app's and
/// `atomos_peer::unit::person_instance` a session service's.
#[must_use]
pub fn instance(stem: &str, uid: u32) -> String {
    format!("{}.service", instance_stem(stem, uid))
}

/// The instance of the template `<stem>@` for user ID `uid` without
/// `.service`, `<stem>@<uid>`: the one writer of a person's instance's
/// name, which a program's manifest gives its unit
/// (`atomos_peer::unit::SessionService::instance_stem`).
#[must_use]
pub fn instance_stem(stem: &str, uid: u32) -> String {
    format!("{stem}@{uid}")
}

/// `part` escaped as systemd escapes a part of a unit's name
/// (`unit_name_escape`): a leading `.` and every byte that is a `-`, a `\`
/// or none of a unit's name's (ASCII letters, digits, `:`, `_`, `.`) as
/// `\x` and two lowercase hexadecimal digits, a `/` as `-` -- of an app's
/// ID, each `-` as `\x2d`, as the convention asks.
#[must_use]
pub fn escaped(part: &str) -> String {
    let mut name = String::with_capacity(part.len());
    for (index, byte) in part.bytes().enumerate() {
        if byte == b'/' {
            name.push('-');
        } else if (index == 0 && byte == b'.')
            || !(byte.is_ascii_alphanumeric() || b":_.".contains(&byte))
        {
            let _ = write!(name, "\\x{byte:02x}");
        } else {
            name.push(char::from(byte));
        }
    }
    name
}

/// Whether `id` is an app ID as systemd v263 takes one
/// (`xdg_app_id_is_valid`, after the Desktop Entry Specification's "File
/// naming"): not empty, of ASCII letters, digits, `.`, `-` and `_`, and,
/// where it holds a `.`, elements none empty and none beginning with a
/// digit; an executable's name, with no `.`, may begin with one.
fn is_xdg_app_id(id: &str) -> bool {
    !id.is_empty()
        && id.len() <= UNIT_NAME
        && id
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b".-_".contains(&byte))
        && (!id.contains('.')
            || id.split('.').all(|element| {
                element
                    .bytes()
                    .next()
                    .is_some_and(|first| !first.is_ascii_digit())
            }))
}

/// The app a unit's name `unit` names by systemd's convention, as systemd
/// v263 reads it (`unit_name_to_app_id`): its app ID, unescaped; `None` for
/// a name the convention does not read as an app's.
///
/// - A service `app-[<launcher>-]<AppID>[@<RANDOM>].service`, or a scope
///   `app-[<launcher>-]<AppID>-<RANDOM>.scope`, whose `<RANDOM>` is not
///   empty: no other kind of unit, no template (`@` with nothing after
///   it), no `@` in a scope.
/// - The name a valid unit's: 255 bytes at most, of ASCII letters, digits
///   and `:-_.\@`, the `@` not first.
/// - A launcher, where one is, neither empty nor holding a `-`, and read
///   past; the app ID holding no raw `-` and not empty.
/// - The app ID, its `\xNN` escapes undone (none of a zero byte), one
///   systemd takes (`xdg_app_id_is_valid`).
#[must_use]
pub fn app_named(unit: &str) -> Option<String> {
    let (stem, kind) = unit.rsplit_once('.')?;
    let scope = match kind {
        "service" => false,
        "scope" => true,
        _ => return None,
    };
    if unit.len() > UNIT_NAME
        || stem.is_empty()
        || !stem
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b":-_.\\@".contains(&byte))
    {
        return None;
    }
    let prefix = match stem.split_once('@') {
        None => stem,
        Some((prefix, instance)) if !scope && !prefix.is_empty() && !instance.is_empty() => prefix,
        Some(_) => return None,
    };
    let mut escaped = prefix.strip_prefix(APP)?;
    if scope {
        let (named, random) = escaped.rsplit_once('-')?;
        if random.is_empty() {
            return None;
        }
        escaped = named;
    }
    if let Some((launcher, rest)) = escaped.split_once('-') {
        if launcher.is_empty() {
            return None;
        }
        escaped = rest;
    }
    if escaped.is_empty() || escaped.contains('-') {
        return None;
    }
    unescaped(escaped).filter(|id| is_xdg_app_id(id))
}

/// `escaped`, a part of a unit's name, with its `\xNN` escapes undone, as
/// systemd undoes them (`unit_name_unescape`); `None` where an escape is
/// cut short, not hexadecimal, or of the zero byte, or the bytes undone
/// are no text.
fn unescaped(escaped: &str) -> Option<String> {
    let mut bytes = Vec::with_capacity(escaped.len());
    let mut rest = escaped.as_bytes();
    while let Some((&byte, after)) = rest.split_first() {
        if byte == b'\\' {
            let (digits, beyond) = after.strip_prefix(b"x")?.split_at_checked(2)?;
            let value = digits.iter().try_fold(0_u32, |value, digit| {
                Some(value * 16 + char::from(*digit).to_digit(16)?)
            })?;
            bytes.push(u8::try_from(value).ok().filter(|decoded| *decoded != 0)?);
            rest = beyond;
        } else {
            bytes.push(byte);
            rest = after;
        }
    }
    String::from_utf8(bytes).ok()
}

atomos_error::error! {
    /// A text that is no app's ID ([`AppId`]): it is said as the text it is,
    /// with what an app's ID is.
    #[error(
        "{0:?} is no app's ID: two or more elements of ASCII letters, digits, `_` and `-`, \
         separated by `.`, none empty and none beginning with a digit, and every name of its unit \
         255 bytes at most"
    )]
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct NoAppId(String);
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{AppId, NoAppId, app_named, app_unit, app_unit_for, is_xdg_app_id};

    /// The app ID `text`, which the test holds to be one.
    fn id(text: &str) -> AppId {
        text.parse().expect("an app's ID")
    }

    /// Verifies: R22.35. Technique: syntax. Oracle: specification --
    /// systemd's convention (`docs/DESKTOP_ENVIRONMENTS.md`),
    /// systemd.unit(5)'s unit names and systemd-escape(1): each form of an
    /// app's service and scope, with and without a launcher, an instance
    /// and escapes, and each mutated once.
    #[test]
    fn an_app_s_unit_s_name_names_the_app_by_the_convention() {
        for (unit, app) in [
            // A service, without and with a launcher, and with an
            // instance.
            ("app-org.example.Editor.service", "org.example.Editor"),
            ("app-dock-org.example.Editor.service", "org.example.Editor"),
            (
                "app-net.example.Viewer@3f2a9c.service",
                "net.example.Viewer",
            ),
            (
                "app-runner-net.example.Viewer@1.service",
                "net.example.Viewer",
            ),
            // A scope, without and with a launcher.
            ("app-com.example.Tracker-8812.scope", "com.example.Tracker"),
            (
                "app-dock-com.example.Tracker-ab12.scope",
                "com.example.Tracker",
            ),
            // A `-` of the app ID escaped, as the convention asks, once
            // and twice.
            (
                "app-org.example.Note\\x2dpad.service",
                "org.example.Note-pad",
            ),
            (
                "app-dock-org.example.Note\\x2dpad-77.scope",
                "org.example.Note-pad",
            ),
            (
                "app-net.example.my\\x2dnote\\x2dpad@x.service",
                "net.example.my-note-pad",
            ),
            // Escapes no escaping writes, of characters an app ID holds
            // anyway, undone all the same.
            ("app-org\\x2eexample.Editor.service", "org.example.Editor"),
            ("app-org.example.Edit\\x5for.service", "org.example.Edit_or"),
            // An executable's name, with no `.`, is an app ID too.
            ("app-editor.service", "editor"),
            ("app-dock-editor-9.scope", "editor"),
        ] {
            assert_eq!(app_named(unit).as_deref(), Some(app), "{unit}");
        }
        for unit in [
            // No `app-` prefix.
            "org.example.Editor.service",
            "apps-org.example.Editor.service",
            "App-org.example.Editor.service",
            // Another kind of unit.
            "app-org.example.Editor.slice",
            "app-org.example.Editor.socket",
            "app-org.example.Editor-5.timer",
            // An empty launcher.
            "app--org.example.Editor.service",
            "app--org.example.Editor-5.scope",
            // An empty app ID.
            "app-.service",
            "app-dock-.service",
            "app--5.scope",
            "app-dock--5.scope",
            // A scope with an empty random part, or none.
            "app-org.example.Editor-.scope",
            "app-org.example.Editor.scope",
            // A raw `-` in the app ID.
            "app-dock-org.example.Note-pad.service",
            "app-dock-org.example.Note-pad-5.scope",
            // An `@` in a scope.
            "app-org.example.Editor@a-5.scope",
            // An app ID that is none: an empty element, an element
            // beginning with a digit, a trailing `.`.
            "app-org.example..Editor.service",
            "app-dock-org.2example.Editor-5.scope",
            "app-org.example.Editor..service",
            // An escape of the zero byte or of a control byte.
            "app-org.example.Edit\\x00or.service",
            "app-org.example.Edit\\x0aor.service",
            "app-org.example.Edit\\x7for.service",
            // Escapes as systemd-escape writes them of characters no app
            // ID holds: a space, a `+`, a leading `.`.
            "app-org.example.Edit\\x20or.service",
            "app-org.example.Edit\\x2bor.service",
            "app-\\x2eorg.example.Editor.service",
            // A template, without and with a launcher.
            "app-org.example.Editor@.service",
            "app-dock-org.example.Editor@.service",
        ] {
            assert_eq!(app_named(unit), None, "{unit}");
        }
    }

    /// Verifies: R22.35. Technique: partition. Oracle: specification --
    /// the Desktop Entry Specification's "File naming", as systemd's
    /// convention (`docs/DESKTOP_ENVIRONMENTS.md`) applies it to an app ID:
    /// one representative of each valid and each invalid class.
    #[test]
    fn an_app_id_is_dotted_elements_of_letters_digits_and_few_marks() {
        for id in [
            // Two elements, and more.
            "example.Tool",
            "org.example.Editor",
            "org.example.suite.part.Tool",
            // `_` and `-` in an element, also at its start.
            "net.example.Image_Viewer",
            "com.example.note-pad",
            "org._example.Tool",
            "org.example.-Editor",
            // Digits in an element, not at its start.
            "org.example2.Editor3",
            // A name with no `.`: an executable's, which may begin with a
            // digit.
            "editor",
            "3quill",
            "my-editor_2",
        ] {
            assert!(is_xdg_app_id(id), "{id:?}");
        }
        for id in [
            // Empty, and only a `.`.
            "",
            ".",
            // An empty element, at the start, between, at the end.
            ".org.example.Editor",
            "org.example..Editor",
            "org.example.Editor.",
            // An element beginning with a digit, first, between, last.
            "2org.example.Editor",
            "org.2example.Editor",
            "org.example.9",
            // A character no app ID holds: a space, a `/`, an `@`, a `:`,
            // a `+`, a `\`, a control byte, a letter beyond ASCII.
            "org.example.Edi tor",
            "org.example/Editor",
            "org.example.Editor@1",
            "org.example.Ed:itor",
            "org.example.Editor+",
            "org.example.Ed\\itor",
            "org.example.Ed\titor",
            "org.example.\u{c9}diteur",
        ] {
            assert!(!is_xdg_app_id(id), "{id:?}");
        }
    }

    /// Verifies: R22.35. Technique: syntax. Oracle: specification --
    /// systemd's convention (`docs/DESKTOP_ENVIRONMENTS.md`, v263) and
    /// systemd.unit(5)'s unit names: the boundaries of a name's length,
    /// of its kind and of its escapes.
    #[test]
    fn a_name_outside_the_convention_or_a_unit_s_names_no_app() {
        let longest = format!("app-o.{}.service", "x".repeat(255 - "app-o..service".len()));
        assert_eq!(longest.len(), 255);
        assert!(app_named(&longest).is_some());
        let longer = format!(
            "app-o.x{}.service",
            "x".repeat(255 - "app-o.x.service".len() + 1)
        );
        for unit in [
            longer.as_str(),
            // No kind, another kind, and no stem.
            "app-org.x",
            "app-org.x.socket",
            ".service",
            // A template, which nothing runs in, and an empty prefix.
            "app-org.x@.service",
            "@app-org.x.service",
            // A character no unit's name has, and an escape cut short or
            // of no hexadecimal digits.
            "app-org.x y.service",
            "app-org.x\\x2.service",
            "app-org.x\\xg0.service",
            "app-org.x\\y20.service",
            // An escape of a byte that is no text, or no app ID's.
            "app-org.x\\xff.service",
            "app-org.x\\x2f.service",
        ] {
            assert_eq!(app_named(unit), None, "{unit}");
        }
        // An instance may hold a second `@`; an escape of a letter is the
        // letter, as systemd undoes it.
        assert_eq!(app_named("app-org.x@a@b.service").as_deref(), Some("org.x"));
        assert_eq!(
            app_named("app-org.\\x41pp.service").as_deref(),
            Some("org.App")
        );
        assert_eq!(
            app_named("app-org.\\x2Dx.service").as_deref(),
            Some("org.-x")
        );
        // An escaped `-` is the app ID's, never a separator.
        assert_eq!(
            app_named("app-gnome\\x2dorg.x-12.scope").as_deref(),
            Some("gnome-org.x")
        );
    }

    /// Verifies: R22.35. Technique: partition, boundary. Oracle:
    /// specification -- the D-Bus Specification's well-known names ("Valid
    /// Names"), which an app's desktop file ID is (decision 0239), and
    /// systemd.unit(5)'s 255 bytes of a unit's name, which its unit's is.
    #[test]
    fn an_app_s_id_is_a_well_known_name_its_unit_can_be_named_by() {
        for valid in ["org.x", "de.ts13.atomos.Text-Editor", "org._x.y_2"] {
            assert_eq!(id(valid).as_str(), valid);
            assert_eq!(id(valid).to_string(), valid);
        }
        // `app-` and `@4294967295.service` around it, each `-` four bytes.
        let longest = format!("o.{}", "x".repeat(255 - 23 - 2));
        assert_eq!(app_unit_for(&longest, u32::MAX).len(), 255);
        assert_eq!(id(&longest).as_str(), longest);
        let dashed = format!("a.b{}", "-".repeat(57));
        assert_eq!(app_unit_for(&dashed, u32::MAX).len(), 254);
        assert_eq!(id(&dashed).as_str(), dashed);
        let longer = format!("{longest}x");
        let more_dashed = format!("{dashed}-");
        for invalid in [
            "",
            "x",
            ".x",
            "org.",
            "org..x",
            "org.1x",
            "org.x@1",
            "org\\x2dx.y",
            "org.x y",
            longer.as_str(),
            more_dashed.as_str(),
        ] {
            assert_eq!(
                invalid.parse::<AppId>(),
                Err(NoAppId(invalid.to_owned())),
                "{invalid}"
            );
        }
        assert_eq!(
            NoAppId("x".to_owned()).to_string(),
            "\"x\" is no app's ID: two or more elements of ASCII letters, digits, `_` and `-`, \
             separated by `.`, none empty and none beginning with a digit, and every name of its \
             unit 255 bytes at most"
        );
    }

    /// Verifies: R22.35. Technique: partition. Oracle: specification --
    /// systemd's convention: the unit of an app that is no template's
    /// instance and no transient one is `app-<AppID>.service`, with no
    /// launcher, the app ID's `-` escaped.
    #[test]
    fn an_app_s_own_unit_is_named_by_the_convention() {
        assert_eq!(
            app_unit("de.ts13.atomos.Clocks"),
            "app-de.ts13.atomos.Clocks.service"
        );
        assert_eq!(
            app_unit("org.example.Sound-Recorder"),
            "app-org.example.Sound\\x2dRecorder.service"
        );
        // What is no app's ID is escaped as systemd escapes it, and read
        // back as no app's.
        assert_eq!(app_unit(".x/y z\\"), "app-\\x2ex-y\\x20z\\x5c.service");
        assert_eq!(app_named(&app_unit(".x/y z\\")), None);
    }

    /// Verifies: R22.35. Technique: boundary. Oracle: specification --
    /// systemd's convention for an instance, `app-<AppID>@<RANDOM>.service`,
    /// its instance the person's user ID (D-20261223-0822), the app ID
    /// escaped as in the app's own unit, read back to the app.
    #[test]
    fn a_person_s_instance_of_an_app_s_unit_is_named_by_the_convention() {
        assert_eq!(
            app_unit_for("de.ts13.atomos.Clocks", 1000),
            "app-de.ts13.atomos.Clocks@1000.service"
        );
        assert_eq!(
            app_unit_for("org.example.Sound-Recorder", 0),
            "app-org.example.Sound\\x2dRecorder@0.service"
        );
        assert_eq!(
            app_unit_for("org.x", u32::MAX),
            "app-org.x@4294967295.service"
        );
        for uid in [0, 1000, u32::MAX] {
            assert_eq!(
                app_named(&app_unit_for("org.example.Sound-Recorder", uid)).as_deref(),
                Some("org.example.Sound-Recorder")
            );
        }
        // What is no app's ID is escaped as in the app's own unit, and read
        // back as no app's.
        assert_eq!(app_unit_for("x y", 7), "app-x\\x20y@7.service");
        assert_eq!(app_named(&app_unit_for("x y", 7)), None);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: R22.35. Technique: property. Oracle: relation -- the
        /// round trip: the unit the image names an app's by, and a person's
        /// instance of it, are read back to that app, whatever `-` its ID
        /// holds.
        #[test]
        fn an_app_s_own_unit_is_read_back_to_the_app(
            elements in proptest::collection::vec("[A-Za-z_][A-Za-z0-9_-]{0,80}", 2..5),
            uid in proptest::num::u32::ANY,
        ) {
            let text = elements.join(".");
            // Every app's ID is read back from its units; an ID too long
            // for a name of its unit is none.
            match text.parse::<AppId>() {
                Ok(app) => {
                    let instance = app_unit_for(app.as_str(), uid);
                    prop_assert_eq!(app_named(&instance), Some(app.to_string()));
                    let unit = app_unit(app.as_str());
                    prop_assert_eq!(app_named(&unit), Some(app.to_string()));
                }
                Err(error) => {
                    prop_assert!(
                        app_unit_for(&text, u32::MAX).len() > 255,
                        "{}",
                        atomos_error::said(&error)
                    );
                }
            }
        }

        /// Verifies: R22.35. Technique: property. Oracle: specification --
        /// systemd's convention: a launcher is read past, an instance and a
        /// scope's `<RANDOM>` are no part of the app.
        #[test]
        fn every_form_of_the_convention_names_its_app(
            elements in proptest::collection::vec("[A-Za-z_][A-Za-z0-9_]{0,12}", 2..5),
            launcher in proptest::option::of("[A-Za-z0-9_.]{1,8}"),
            random in "[A-Za-z0-9_.:@-]{1,12}",
        ) {
            let app = elements.join(".");
            let launcher = launcher.map_or_else(String::new, |launcher| format!("{launcher}-"));
            let instance = format!("app-{launcher}{app}@{random}.service");
            prop_assert_eq!(app_named(&instance), Some(app.clone()));
            let random = random.replace(['@', '-'], "_");
            let scope = format!("app-{launcher}{app}-{random}.scope");
            prop_assert_eq!(app_named(&scope), Some(app));
        }
    }
}
