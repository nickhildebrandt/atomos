// SPDX-License-Identifier: Apache-2.0

//! A GN build ([`super::Build::Gn`]): `gn gen` of a build directory with the
//! recipe's arguments, then `ninja` of its targets -- each by the release's
//! own program of that name, with the compilers its project fetched into
//! the release before packing it -- and GN's record of every argument held
//! to the recipe's.
//!
//! GN takes its compiler and every flag from its build files and its
//! arguments, never from the environment (`gn help buildargs`); only the
//! libraries' places reach it from there, through the `pkg-config` its
//! build files run. So the profile's flags do not reach it, and its
//! project's release configuration is the one its own build files make of
//! the arguments -- Chromium's `is_official_build`, which turns on
//! `ThinLTO`, PGO and CFI by itself. What follows from a switch that way and must hold
//! is written as such ([`Implied`]), held as the switches are.

use serde::Deserialize;

use super::{ReleasePath, Switch, Targets, Unbuildable, Written};
use crate::value::{Citations, Word};

/// Where a GN build's directory is, below the release's top: two levels
/// down, so that every path the build writes relative to it climbs by
/// `../../` alone -- what Chromium's own build asks of a build that is the
/// same in another place (`build/config/compiler/BUILD.gn:1390-1393@159.0.8154.112`).
pub const OUT: &str = "out/Release";

/// A GN build: the release's `gn` and `ninja`, the targets built, and
/// what of GN's record the release derives from the switches.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gn {
    pub(super) generator: Tool,
    pub(super) ninja: Tool,
    pub(super) targets: Targets,
    pub(super) implied: Vec<Implied>,
    pub(super) linked: Option<Linked>,
    pub(super) switches: Vec<Switch>,
}

impl Gn {
    /// The release's own `gn`, which generates the build.
    #[must_use]
    pub fn gn(&self) -> &Tool {
        &self.generator
    }

    /// The release's own `ninja`, which runs it.
    #[must_use]
    pub fn ninja(&self) -> &Tool {
        &self.ninja
    }

    /// The targets built, in the order given to ninja.
    #[must_use]
    pub fn targets(&self) -> &Targets {
        &self.targets
    }

    /// What of GN's record the release's build files derive from the
    /// switches and the build is held to.
    #[must_use]
    pub fn implied(&self) -> &[Implied] {
        &self.implied
    }

    /// The flags a target's link is held to, where the recipe names them.
    #[must_use]
    pub fn linked(&self) -> Option<&Linked> {
        self.linked.as_ref()
    }
}

/// Flags a target's link must take, which GN's record of the arguments
/// does not show: an argument that holds can stop reaching the link when
/// a build file changes -- Chromium's `thin_lto_enable_optimizations` gives
/// `chrome` `-Wl,--lto-O2` only through a configuration its `BUILD.gn`
/// names (`chrome/BUILD.gn:165-166@159.0.8154.112`). The plan captures what
/// GN gives the target's link (`gn desc <directory> <label> ldflags`) and
/// holds each flag to it ([`crate::linked::held`]).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Linked {
    /// The target, by its GN label.
    pub label: Label,
    /// Each flag, as GN gives it the link.
    pub flags: Vec<LinkFlag>,
    /// Where the release's build files give the target's link each flag.
    pub verified_in: Citations,
}

/// A target as GN labels it: `//`, its directory in the release, `:` and
/// its name (`//chrome:chrome_initial`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct Label(String);

impl Label {
    /// The label as GN writes it.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for Label {
    type Error = Unbuildable;

    fn try_from(text: String) -> Result<Self, Unbuildable> {
        let part = |part: &str, slash: bool| {
            !part.is_empty()
                && part.bytes().all(|byte| {
                    byte.is_ascii_alphanumeric()
                        || matches!(byte, b'_' | b'-' | b'.')
                        || (slash && byte == b'/')
                })
        };
        let labelled = text
            .strip_prefix("//")
            .and_then(|rest| rest.split_once(':'))
            .is_some_and(|(directory, name)| {
                part(directory, true)
                    && !directory.starts_with('/')
                    && !directory.ends_with('/')
                    && part(name, false)
            });
        if labelled {
            Ok(Self(text))
        } else {
            Err(Unbuildable::NotAGnLabel(text))
        }
    }
}

/// A flag GN gives a link: one word of printable ASCII, beginning with `-`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct LinkFlag(String);

impl LinkFlag {
    /// The flag as GN gives it.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for LinkFlag {
    type Error = Unbuildable;

    fn try_from(text: String) -> Result<Self, Unbuildable> {
        if text.len() > 1
            && text.starts_with('-')
            && text.bytes().all(|byte| byte.is_ascii_graphic())
        {
            Ok(Self(text))
        } else {
            Err(Unbuildable::NotALinkFlag(text))
        }
    }
}

/// A program of the release the build runs, at its path in the release,
/// and where its project says it is the one.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tool {
    /// Its path, in the release.
    pub path: ReleasePath,
    /// Where the release says so.
    pub verified_in: Citations,
}

/// An argument whose value the release's build files derive from the
/// switches -- `is_cfi` from `is_official_build` -- held in GN's record to
/// the value said, as GN writes it (`true`, `2`, `"thin"`), so that what the
/// release configuration is made of is held as much as what is asked.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Implied {
    /// The argument.
    pub argument: Word,
    /// Its value in the record: GN's own text of it.
    pub value: GnValue,
    /// Where the release's build files derive it.
    pub verified_in: Citations,
}

/// A value as GN writes an argument's in its record: `true` or `false`, an
/// integer, or a string in double quotes whose text is a [`Word`].
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct GnValue(String);

impl GnValue {
    /// The value as GN writes it.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Whether `text` is an integer as GN writes one: `0`, or digits not
/// beginning with `0`, with a `-` before them where it is below zero.
pub(crate) fn integer(text: &str) -> bool {
    let digits = text.strip_prefix('-').unwrap_or(text);
    text == "0"
        || (!digits.starts_with('0')
            && !digits.is_empty()
            && digits.bytes().all(|byte| byte.is_ascii_digit()))
}

/// A set's value as GN reads it in an argument and writes it in its record:
/// an integer bare, anything else a string in its double quotes.
pub(crate) fn literal(value: &str) -> String {
    if integer(value) {
        value.to_owned()
    } else {
        format!("\"{value}\"")
    }
}

impl TryFrom<String> for GnValue {
    type Error = Unbuildable;

    fn try_from(text: String) -> Result<Self, Unbuildable> {
        let integer = integer(&text);
        let string = text
            .strip_prefix('"')
            .and_then(|rest| rest.strip_suffix('"'))
            .is_some_and(|inner| Word::try_from(inner.to_owned()).is_ok());
        if text == "true" || text == "false" || integer || string {
            Ok(Self(text))
        } else {
            Err(Unbuildable::NotAGnValue(text))
        }
    }
}

impl std::fmt::Display for GnValue {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// A GN build as its recipe writes it, before it is checked.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawGn {
    pub(super) gn: Tool,
    pub(super) ninja: Tool,
    pub(super) targets: Targets,
    #[serde(default)]
    pub(super) implied: Vec<Implied>,
    #[serde(default)]
    pub(super) linked: Option<Linked>,
    #[serde(default)]
    pub(super) switches: Vec<Written>,
}

impl RawGn {
    /// The build, its switches not yet checked, and its switches as
    /// written.
    pub(super) fn split(self) -> (super::Build, Vec<Written>) {
        let gn = Gn {
            generator: self.gn,
            ninja: self.ninja,
            targets: self.targets,
            implied: self.implied,
            linked: self.linked,
            switches: Vec::new(),
        };
        (super::Build::Gn(gn), self.switches)
    }
}

impl Gn {
    /// Whether it is a build: each argument said once -- by the plan, by a
    /// switch or as implied, never twice --, each implied an identifier, as
    /// GN names an argument, and a link it holds held to a flag at least.
    pub(super) fn sound(&self) -> Result<(), Unbuildable> {
        // The plan's own arguments ([`crate::profile::GN_PLANNED`]), which
        // a switch cannot name either.
        let mut named: std::collections::BTreeSet<&str> = (crate::profile::GN_PLANNED.iter())
            .filter_map(|argument| argument.split_once('='))
            .map(|(name, _)| name)
            .collect();
        let arguments = (self.switches.iter())
            .map(|switch| switch.toggle().name())
            .chain(self.implied.iter().map(|implied| &implied.argument));
        for argument in arguments {
            if !named.insert(argument.as_str()) {
                return Err(Unbuildable::Twice(argument.to_string()));
            }
        }
        for implied in &self.implied {
            if !crate::effective::identifier(implied.argument.as_str()) {
                return Err(Unbuildable::NotAGnArgument(implied.argument.to_string()));
            }
        }
        if self
            .linked
            .as_ref()
            .is_some_and(|linked| linked.flags.is_empty())
        {
            return Err(Unbuildable::NoLinkFlags);
        }
        Ok(())
    }
}
