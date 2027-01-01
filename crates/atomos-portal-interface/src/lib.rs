// SPDX-License-Identifier: Apache-2.0

//! What the portal front end (`atomos-portal`, decision 0227) and every
//! program that calls it share: the desktop portal's protocol, its one
//! client, and what the front end tells every app of a window.
//!
//! **The protocol** (the XDG Desktop Portal specification), each side of
//! it written once for both (the coordinator's ruling C3 of 2026-12-26,
//! D-20261226-2153; §5d rule 4: what another needs of a program moves into
//! its interface crate): the portal's name, its object and its errors
//! ([`desktop`]); the path of a caller's request or session, made from its
//! unique name and the token it names, and read back ([`handle`]); a
//! request's `Response` and its codes, which code a refusal answers
//! ([`request`]); a session's `Closed`, the signals of its interface for
//! its holder alone, and its lifetime ([`session`]); the results and
//! details a portal answers in ([`results`]); and the typed answers of the
//! interfaces the front end serves, the Settings ([`settings`]) and the
//! Trash ([`trash`]).
//!
//! **The one client** ([`client`]), on atomos-dbus's connection driven by
//! atomos's event loop (decisions 0150 and 0393): a request followed
//! before its call is sent, so that no answer is lost, taken back by its
//! `Close` as its handle is dropped, and bounded by a deadline; a session
//! with its `Closed` and its interface's signals; each heard from the
//! portal alone, and ended when the portal leaves the bus. Every library
//! program calls the portal through it, and none writes a client of its
//! own.
//!
//! **The window's controls**, the desktop's alone (D-20261223-0742, "the
//! close button always top right"; roadmap M22.317), and the way the
//! session's language is written, which decides the side GTK lays a header
//! bar's start at: the portal says the controls through its Settings
//! portal, `button-layout` and the `button-placement` derived from it, and
//! a test of the desktop's harness draws a header bar by the same controls,
//! so that both hold the one definition and neither links the other.
//!
//! A caller's request lives at the path its unique name and its token
//! make, which the caller knows before it asks:
//!
//! ```
//! use atomos_portal_interface::handle::{self, HandleToken, Kind};
//! use atomos_portal_interface::{Direction, controls};
//!
//! let token = HandleToken::read("gtk1")?;
//! let path = handle::path(Kind::Request, ":1.42", &token)?;
//! assert_eq!(&*path, "/org/freedesktop/portal/desktop/request/1_42/gtk1");
//! assert_eq!(handle::read(Kind::Request, &path)?, (":1.42".to_owned(), token));
//!
//! assert_eq!(controls(Direction::of_locale("de_DE.UTF-8")).layout(), ":close");
//! assert_eq!(controls(Direction::of_locale("ar_EG.UTF-8")).layout(), "close:");
//! # Ok::<(), atomos_portal_interface::handle::Error>(())
//! ```

#![forbid(unsafe_code)]

pub mod client;
pub mod desktop;
pub mod handle;
pub mod request;
pub mod results;
pub mod session;
pub mod settings;
pub mod trash;

use atomos_textdomain::Category;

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
    /// environment: the locale of the character type, the category Pango
    /// reads its language from, by the desktop's one resolver
    /// ([`atomos_textdomain::locale_of`]: `LC_ALL`, else `LC_CTYPE`, else
    /// `LANG`, the first of them set and not empty).
    #[must_use]
    pub fn of_environment(variable: impl Fn(&str) -> Option<String>) -> Self {
        atomos_textdomain::locale_of(Category::CharacterType, variable)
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
}

#[cfg(test)]
mod tests {
    use super::{Controls, Direction, controls};

    /// Verifies: R21.7, R23.1 (the window's controls, the close button
    /// alone at the top right; D-20261223-0742). Technique: partition (each
    /// direction, a title bar with buttons at both ends). Oracle:
    /// specification (GNOME's `button-layout`).
    #[test]
    fn the_close_button_trails_left_to_right_and_leads_right_to_left() {
        assert_eq!(controls(Direction::LeftToRight).layout(), ":close");
        assert_eq!(controls(Direction::RightToLeft).layout(), "close:");
        let both = Controls {
            leading: &["menu", "minimize"],
            trailing: &["close"],
        };
        assert_eq!(both.layout(), "menu,minimize:close");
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
}
