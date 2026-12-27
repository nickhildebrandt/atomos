// SPDX-License-Identifier: Apache-2.0

//! The base directories of the XDG Base Directory Specification (0.8) a
//! user's program keeps its cache and its state under: `$XDG_CACHE_HOME`
//! and `$XDG_STATE_HOME` where set to an absolute path, else `$HOME/.cache`
//! and `$HOME/.local/state` where `HOME` is an absolute path, else none,
//! refused by name ([`Homeless`]). The specification: "All paths set in
//! these environment variables must be absolute. If an implementation
//! encounters a relative path in any of these variables it should consider
//! the path invalid and ignore it" -- and an empty one is unset, so that a
//! place is never found relative to the directory a program happens to
//! run in.
//!
//! The one reading of the two places for the CI's driver and the product
//! alike (decision 0200, roadmap M0.296). Its core, [`Base::of`], is a
//! function of the two values handed in, which reads neither the
//! environment nor a file; [`cache_home`] and [`state_home`] hand it the
//! process's own. Each caller keeps its own directory beneath the base --
//! `atomos/`, `atomos-ci/` -- and says what a refusal leaves it without.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};

/// The variable that names the user's home.
const HOME: &str = "HOME";

/// A base directory of the specification's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Base {
    /// What a user's programs keep and can make again: `$XDG_CACHE_HOME`,
    /// `$HOME/.cache`.
    Cache,
    /// What they keep between runs that is not worth carrying to another
    /// machine -- a history, a key of the machine's own: `$XDG_STATE_HOME`,
    /// `$HOME/.local/state`.
    State,
}

impl Base {
    /// The variable that names it.
    #[must_use]
    pub const fn variable(self) -> &'static str {
        match self {
            Self::Cache => "XDG_CACHE_HOME",
            Self::State => "XDG_STATE_HOME",
        }
    }

    /// Where it is beneath the home where its variable names none, as the
    /// specification says.
    #[must_use]
    pub const fn beneath_home(self) -> &'static str {
        match self {
            Self::Cache => ".cache",
            Self::State => ".local/state",
        }
    }

    /// The directory `variable`, the value of its [`variable`](Self::variable),
    /// and `home`, the value of `HOME`, say: the first where it is an
    /// absolute path, else [`beneath_home`](Self::beneath_home) in the
    /// second where that is one. Unset, empty and relative are alike: none.
    ///
    /// # Errors
    ///
    /// [`Homeless`] where neither names an absolute path.
    pub fn of(self, variable: Option<&OsStr>, home: Option<&OsStr>) -> Result<PathBuf, Homeless> {
        let absolute = |value: Option<&OsStr>| {
            value
                .map(Path::new)
                .filter(|path| path.is_absolute())
                .map(Path::to_path_buf)
        };
        absolute(variable)
            .or_else(|| absolute(home).map(|home| home.join(self.beneath_home())))
            .ok_or(Homeless { base: self })
    }

    /// The directory the process's environment names ([`Base::of`]).
    ///
    /// # Errors
    ///
    /// [`Homeless`] where neither variable names an absolute path.
    pub fn from_environment(self) -> Result<PathBuf, Homeless> {
        self.of(
            std::env::var_os(self.variable()).as_deref(),
            std::env::var_os(HOME).as_deref(),
        )
    }
}

/// Why no base directory is known: neither its variable nor `HOME` names
/// an absolute path.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("neither {} nor HOME names an absolute path", .base.variable())]
pub struct Homeless {
    /// The base directory asked for.
    pub base: Base,
}

/// The user's cache directory, as the process's environment names it
/// ([`Base::Cache`]).
///
/// # Errors
///
/// [`Homeless`] where neither `XDG_CACHE_HOME` nor `HOME` names an absolute
/// path.
pub fn cache_home() -> Result<PathBuf, Homeless> {
    Base::Cache.from_environment()
}

/// The user's state directory, as the process's environment names it
/// ([`Base::State`]).
///
/// # Errors
///
/// [`Homeless`] where neither `XDG_STATE_HOME` nor `HOME` names an absolute
/// path.
pub fn state_home() -> Result<PathBuf, Homeless> {
    Base::State.from_environment()
}

#[cfg(test)]
mod tests {
    use std::ffi::OsStr;
    use std::path::PathBuf;

    use super::{Base, Homeless};

    /// The values that name no place: unset, empty, relative.
    const NO_PLACE: [Option<&str>; 3] = [None, Some(""), Some("relative/place")];

    /// Each base directory is its variable where that is an absolute path,
    /// else its default beneath an absolute home, else refused.
    ///
    /// Verifies: REQ-CI-6088
    /// Technique: partition over each variable's values -- unset, empty,
    /// relative, absolute -- for both base directories, each value of the
    /// one with each of the other.
    /// Oracle: the XDG Base Directory Specification 0.8: "If
    /// `$XDG_CACHE_HOME` is either not set or empty, a default equal to
    /// `$HOME/.cache` should be used", `$HOME/.local/state` for
    /// `$XDG_STATE_HOME`, and a relative path "invalid", ignored.
    #[test]
    fn a_base_directory_is_its_absolute_variable_else_beneath_an_absolute_home() {
        for (base, beneath) in [
            (Base::Cache, "/home/ada/.cache"),
            (Base::State, "/home/ada/.local/state"),
        ] {
            // An absolute variable is the place, whatever HOME says.
            for home in NO_PLACE.into_iter().chain([Some("/home/ada")]) {
                assert_eq!(
                    base.of(Some(OsStr::new("/var/place")), home.map(OsStr::new)),
                    Ok(PathBuf::from("/var/place")),
                    "{base:?} {home:?}"
                );
            }
            for variable in NO_PLACE {
                let variable = variable.map(OsStr::new);
                // Else beneath an absolute home.
                assert_eq!(
                    base.of(variable, Some(OsStr::new("/home/ada"))),
                    Ok(PathBuf::from(beneath)),
                    "{base:?} {variable:?}"
                );
                // Else none.
                for home in NO_PLACE {
                    assert_eq!(
                        base.of(variable, home.map(OsStr::new)),
                        Err(Homeless { base }),
                        "{base:?} {variable:?} {home:?}"
                    );
                }
            }
        }
    }

    /// A refusal names the variables that would have said the place.
    ///
    /// Verifies: REQ-CI-6088
    /// Technique: partition over the two base directories.
    /// Oracle: the specification's names of the variables.
    #[test]
    fn a_refusal_names_the_variables_it_read() {
        assert_eq!(
            Homeless { base: Base::Cache }.to_string(),
            "neither XDG_CACHE_HOME nor HOME names an absolute path"
        );
        assert_eq!(
            Homeless { base: Base::State }.to_string(),
            "neither XDG_STATE_HOME nor HOME names an absolute path"
        );
    }
}
