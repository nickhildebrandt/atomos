// SPDX-License-Identifier: Apache-2.0

//! What an app of the atomos Desktop says of the project it ports, without a
//! toolkit (the desktop's rulebook, R23.12; decision 0103): the
//! [`Upstream`] -- its own name and the [`Point`] it is followed at -- as
//! the app's manifest declares it, its copyright and its authors, and each
//! [`Licence`] by its SPDX identifier with its text on the machine.
//!
//! The upstream is never typed a second time: the build script of the
//! app's model states it from the manifest's
//! `[[package.metadata.atomos.origin.upstream]]` through
//! `atomos-cargo-workspace`'s one reader of the declaration
//! (`atomos_cargo_workspace::origin::stated`), and the model makes it a
//! constant with [`declared!`] (`ORIGIN`, beside the
//! copyright and authors upstream's own about dialog gives, which no
//! manifest holds):
//!
//! ```text
//! pub const ORIGIN: Origin = Origin {
//!     upstream: atomos_attribution::declared!(),
//!     copyright: "Copyright 2013-2015 The Weather Developers",
//!     authors: &UPSTREAM_AUTHORS,
//! };
//! ```
//!
//! What a statement makes: the release or the day, and the licence by its
//! SPDX identifier, each refused as the constant is evaluated where it is
//! out of its form; the title and the day's digits are the reader's to
//! hold (`atomos-cargo-workspace`'s `origin`), which the build script
//! states them from:
//!
//! ```
//! use atomos_attribution::{Licence, Point};
//!
//! assert_eq!(
//!     Point::stated("", "2026-12-03"),
//!     Some(Point::Development("2026-12-03"))
//! );
//! assert_eq!(Licence::declared("GPL-2.0-or-later"), Some(Licence::Gpl2OrLater));
//! assert_eq!(Licence::declared("GPL-2.0"), None);
//! ```
//!
//! A point is a release, by the tag followed, or a development version, by
//! the day the commit followed was committed: a person is never shown a
//! commit's digits, as the app's own version is the release alone (R23.12;
//! the owner's word of 2026-12-21 on that version, which the brief
//! aboutorigin extends to the upstream's point).
//!
//! The about dialog of the GTK kit (`atomos-desktop-kit`) shows it, and the
//! own UI library's will read the same constant. It depends on nothing, so
//! that a model without a screen may hold it.

#![forbid(unsafe_code)]

/// Where Debian's `base-files` installs the common licences' texts.
pub const COMMON_LICENCES: &str = "/usr/share/common-licenses";

/// A licence a program, its upstream or a library it links is conveyed
/// under, by its SPDX identifier, with the text Debian's `base-files`
/// installs on every machine: a person reads it offline (GPL-3.0 §0's
/// "Appropriate Legal Notices").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Licence {
    /// `GPL-2.0-or-later`.
    Gpl2OrLater,
    /// `GPL-3.0-or-later`.
    Gpl3OrLater,
    /// `LGPL-2.0-or-later`, the GNU Library General Public License.
    Lgpl2OrLater,
    /// `LGPL-2.1-or-later`.
    Lgpl21OrLater,
    /// `LGPL-3.0-or-later`.
    Lgpl3OrLater,
    /// `Apache-2.0`.
    Apache20,
}

impl Licence {
    /// Every licence, in the order of their declaration.
    pub const ALL: [Self; 6] = [
        Self::Gpl2OrLater,
        Self::Gpl3OrLater,
        Self::Lgpl2OrLater,
        Self::Lgpl21OrLater,
        Self::Lgpl3OrLater,
        Self::Apache20,
    ];

    /// Its SPDX identifier.
    #[must_use]
    pub const fn spdx(self) -> &'static str {
        match self {
            Self::Gpl2OrLater => "GPL-2.0-or-later",
            Self::Gpl3OrLater => "GPL-3.0-or-later",
            Self::Lgpl2OrLater => "LGPL-2.0-or-later",
            Self::Lgpl21OrLater => "LGPL-2.1-or-later",
            Self::Lgpl3OrLater => "LGPL-3.0-or-later",
            Self::Apache20 => "Apache-2.0",
        }
    }

    /// The licence whose SPDX identifier is `spdx`, as a manifest declares
    /// an upstream's; none for an identifier of no licence here.
    #[must_use]
    pub const fn declared(spdx: &str) -> Option<Self> {
        let mut at = 0;
        while at < Self::ALL.len() {
            if same(Self::ALL[at].spdx(), spdx) {
                return Some(Self::ALL[at]);
            }
            at += 1;
        }
        None
    }

    /// The name of its text's file under [`COMMON_LICENCES`].
    #[must_use]
    pub const fn file(self) -> &'static str {
        match self {
            Self::Gpl2OrLater => "GPL-2",
            Self::Gpl3OrLater => "GPL-3",
            Self::Lgpl2OrLater => "LGPL-2",
            Self::Lgpl21OrLater => "LGPL-2.1",
            Self::Lgpl3OrLater => "LGPL-3",
            Self::Apache20 => "Apache-2.0",
        }
    }

    /// The `file://` URI of its text on the machine.
    #[must_use]
    pub fn uri(self) -> String {
        format!("file://{COMMON_LICENCES}/{}", self.file())
    }
}

/// Whether `one` and `other` are the same text, in a constant's
/// evaluation.
const fn same(one: &str, other: &str) -> bool {
    let (one, other) = (one.as_bytes(), other.as_bytes());
    if one.len() != other.len() {
        return false;
    }
    let mut at = 0;
    while at < one.len() {
        if one[at] != other[at] {
            return false;
        }
        at += 1;
    }
    true
}

/// The point an upstream is followed at, as a person reads it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Point {
    /// A release, by the tag followed: `50.0`.
    Release(&'static str),
    /// A development version, by the day the commit followed was committed,
    /// `YYYY-MM-DD` in UTC: `2026-12-03`.
    Development(&'static str),
}

impl Point {
    /// The point a build script states: `release` where the upstream is
    /// followed at a release, `day` where it is followed at a commit, the
    /// other empty; none where both or neither are said.
    #[must_use]
    pub const fn stated(release: &'static str, day: &'static str) -> Option<Self> {
        match (release.is_empty(), day.is_empty()) {
            (false, true) => Some(Self::Release(release)),
            (true, false) => Some(Self::Development(day)),
            (true, true) | (false, false) => None,
        }
    }
}

/// The project an app ports, as its manifest declares it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Upstream {
    /// The project's own name at the point followed: `GNOME Weather`.
    pub title: &'static str,
    /// The point followed.
    pub point: Point,
    /// The licence upstream conveys it under; the port takes it under its
    /// "or later" where it is an older GPL (`ATTRIBUTION.md`).
    pub licence: Licence,
}

/// What an app's about dialog says of the project it ports (decision 0103;
/// the desktop's rulebook, R23.12).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Origin {
    /// The project, as the app's manifest declares it: [`declared!`].
    pub upstream: Upstream,
    /// Its copyright line, as upstream writes it, as text.
    pub copyright: &'static str,
    /// Its authors, as upstream's own about dialog lists them.
    pub authors: &'static [&'static str],
}

/// The [`Upstream`] the build script of the crate it is written in states
/// from the app's manifest (`atomos_cargo_workspace::origin::stated`): a
/// constant's, evaluated as the crate compiles, so that a statement this
/// crate cannot take -- a licence it does not know, a point both or
/// neither -- stops the build.
#[macro_export]
macro_rules! declared {
    () => {
        $crate::Upstream {
            title: env!("ATOMOS_ORIGIN_TITLE"),
            point: match $crate::Point::stated(
                env!("ATOMOS_ORIGIN_RELEASE"),
                env!("ATOMOS_ORIGIN_DAY"),
            ) {
                Some(point) => point,
                None => panic!("the build script states a release or a day, one of them"),
            },
            licence: match $crate::Licence::declared(env!("ATOMOS_ORIGIN_LICENCE")) {
                Some(licence) => licence,
                None => panic!("the upstream's licence is none an about dialog names"),
            },
        }
    };
}

#[cfg(test)]
mod tests {
    use super::{COMMON_LICENCES, Licence, Point};

    /// Verifies: R23.12 (each licence named by its SPDX
    /// identifier, its text where Debian's base-files installs it).
    /// Technique: partition, every licence and an identifier of none.
    /// Oracle: specification (SPDX's licence list; base-files' file
    /// names).
    #[test]
    fn a_licence_is_declared_by_its_spdx_identifier_and_read_from_base_files() {
        let all = [
            (Licence::Gpl2OrLater, "GPL-2.0-or-later", "GPL-2"),
            (Licence::Gpl3OrLater, "GPL-3.0-or-later", "GPL-3"),
            (Licence::Lgpl2OrLater, "LGPL-2.0-or-later", "LGPL-2"),
            (Licence::Lgpl21OrLater, "LGPL-2.1-or-later", "LGPL-2.1"),
            (Licence::Lgpl3OrLater, "LGPL-3.0-or-later", "LGPL-3"),
            (Licence::Apache20, "Apache-2.0", "Apache-2.0"),
        ];
        assert_eq!(all.map(|(licence, _, _)| licence), Licence::ALL);
        for (licence, spdx, file) in all {
            assert_eq!(
                (
                    licence.spdx(),
                    Licence::declared(spdx),
                    licence.file(),
                    licence.uri()
                ),
                (
                    spdx,
                    Some(licence),
                    file,
                    format!("file://{COMMON_LICENCES}/{file}")
                )
            );
        }
        for unknown in ["GPL-2.0", "GPL-2.0-or-late", "MIT", "", "gpl-3.0-or-later"] {
            assert_eq!(Licence::declared(unknown), None, "{unknown:?}");
        }
    }

    /// Verifies: R23.12 (the point an upstream is followed at, a
    /// release or a development version, one of them). Technique:
    /// partition, each of the four statements. Oracle: specification.
    #[test]
    fn a_point_is_a_release_or_a_development_version_and_never_both() {
        assert_eq!(
            [
                Point::stated("50.0", ""),
                Point::stated("", "2026-12-03"),
                Point::stated("50.0", "2026-12-03"),
                Point::stated("", ""),
            ],
            [
                Some(Point::Release("50.0")),
                Some(Point::Development("2026-12-03")),
                None,
                None
            ]
        );
    }
}
