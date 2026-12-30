// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `tests/test_driver.py`; the home its `makeenv`
//! lays, written in Rust for the Shell's test kit, with `CI` unset as well
//! so that every check runs.
//!
//! A check's home: the directories and the environment fish's checks are
//! written for, laid anew for each check as fish's own test driver lays
//! them (its `tests/test_driver.py`, `makeenv`) -- a home, the XDG base
//! directories within it, a temporary directory, the checks' functions in
//! the Shell's configuration and its prompt for interactive checks in its
//! `conf.d` -- so that no check reads the person's or another check's.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

/// The variables of the environment a check runs without: a terminal's,
/// a language's, a session's that would change what the Shell prints, and
/// `CI`, by which fish's checks pass over themselves where a CI sets it --
/// atomos runs every check it keeps, in every run.
pub const UNSET: [&str; 9] = [
    "XDG_DATA_DIRS",
    "LANGUAGE",
    "MC_SID",
    "COLORTERM",
    "KONSOLE_VERSION",
    "STY",
    "TERM",
    "TERM_PROGRAM",
    "CI",
];

/// What every variable of the locale's categories begins with: each is
/// unset, and `LANG` is `C`.
pub const LOCALE_CATEGORIES: &str = "LC_";

/// The name of the socket a check's own tmux server listens on, in the
/// directory fish's `isolated-tmux-start` makes for it within the home:
/// the server is ended through it, never by a name or a pattern.
pub const TMUX_SOCKET: &str = ".tmux-socket";

/// A check's home, laid beneath a directory of its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Home {
    /// The home itself, `HOME`, where the check runs.
    root: PathBuf,
    /// The Shell's configuration within `XDG_CONFIG_HOME`.
    configuration: PathBuf,
}

impl Home {
    /// The home beneath `root`: its XDG directories, its temporary
    /// directory, the Shell's configuration `configuration` -- its name
    /// within `XDG_CONFIG_HOME`, as the Shell says it -- with each file of
    /// `functions` copied into its `functions` and `interactive`, where
    /// given, as `conf.d/interactive.fish`.
    ///
    /// # Errors
    ///
    /// A directory that could not be made, or a file that could not be
    /// copied.
    pub fn lay(
        root: &Path,
        configuration: &str,
        functions: &[PathBuf],
        interactive: Option<&Path>,
    ) -> Result<Self, std::io::Error> {
        let home = Self {
            root: root.to_path_buf(),
            configuration: root.join("xdg_config_home").join(configuration),
        };
        for directory in [
            home.functions(),
            home.configuration.join("conf.d"),
            root.join("xdg_data_home"),
            root.join("xdg_runtime_home"),
            root.join("xdg_cache_home"),
            root.join("temp"),
        ] {
            std::fs::create_dir_all(directory)?;
        }
        for function in functions {
            if let Some(name) = function.file_name() {
                std::fs::copy(function, home.functions().join(name))?;
            }
        }
        if let Some(interactive) = interactive {
            std::fs::copy(
                interactive,
                home.configuration.join("conf.d").join("interactive.fish"),
            )?;
        }
        Ok(home)
    }

    /// The home, where the check runs.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// The Shell's directory of the person's functions within it.
    #[must_use]
    pub fn functions(&self) -> PathBuf {
        self.configuration.join("functions")
    }

    /// The sockets of the tmux servers the check started within the home,
    /// each a file named [`TMUX_SOCKET`], found beneath it without following
    /// a symbolic link, in order: what ends each server once the check has
    /// ended, at its deadline too, when its `fish_exit` handler never ran.
    #[must_use]
    pub fn tmux_sockets(&self) -> Vec<PathBuf> {
        let mut found = Vec::new();
        let mut directories = vec![self.root.clone()];
        while let Some(directory) = directories.pop() {
            let Ok(entries) = std::fs::read_dir(&directory) else {
                continue;
            };
            for entry in entries.flatten() {
                let Ok(kind) = entry.file_type() else {
                    continue;
                };
                if kind.is_dir() {
                    directories.push(entry.path());
                } else if entry.file_name() == TMUX_SOCKET {
                    found.push(entry.path());
                }
            }
        }
        found.sort();
        found
    }

    /// The variables the check runs with, beside those it inherits less
    /// [`UNSET`] and the locale's: the home and its XDG directories, the
    /// temporary directory, `LANG=C`, fish's switches for its tests -- a
    /// failure ends the Shell at once, and it is under test -- and the test
    /// helper's path, `helper`.
    #[must_use]
    pub fn environment(&self, helper: &Path) -> Vec<(&'static str, OsString)> {
        let at = |name: &str| self.root.join(name).into_os_string();
        vec![
            ("HOME", self.root.clone().into_os_string()),
            ("TMPDIR", at("temp")),
            ("FISH_FAST_FAIL", "1".into()),
            ("FISH_UNIT_TESTS_RUNNING", "1".into()),
            ("XDG_CONFIG_HOME", at("xdg_config_home")),
            ("XDG_DATA_HOME", at("xdg_data_home")),
            ("XDG_RUNTIME_DIR", at("xdg_runtime_home")),
            ("XDG_CACHE_HOME", at("xdg_cache_home")),
            ("fish_test_helper", helper.as_os_str().to_owned()),
            ("LANG", "C".into()),
        ]
    }
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{Home, TMUX_SOCKET};

    /// Verifies: REQ-SHELL-446. Technique: scenario -- a home laid with a
    /// function and the interactive configuration. Oracle: fish's test
    /// driver's `makeenv`, the layout the checks are written for.
    #[test]
    fn a_home_holds_the_xdg_directories_and_the_checks_functions_where_the_shell_reads_them() {
        let sources = tempfile::tempdir().expect("a directory");
        let function = sources.path().join("r2l.fish");
        let interactive = sources.path().join("interactive.config");
        std::fs::write(&function, "function r2l\nend\n").expect("written");
        std::fs::write(&interactive, "set -g fish_greeting ''\n").expect("written");
        let root = tempfile::tempdir().expect("a directory");
        let home =
            Home::lay(root.path(), "aosh", &[function], Some(&interactive)).expect("the home laid");
        let configuration = root.path().join("xdg_config_home/aosh");
        assert_eq!(
            std::fs::read_to_string(configuration.join("functions/r2l.fish")).expect("copied"),
            "function r2l\nend\n"
        );
        assert_eq!(
            std::fs::read_to_string(configuration.join("conf.d/interactive.fish")).expect("copied"),
            "set -g fish_greeting ''\n"
        );
        let environment = home.environment(Path::new("/h/fish_test_helper"));
        for (name, value) in &environment {
            if let Ok(directory) = Path::new(value).strip_prefix(root.path()) {
                assert!(
                    root.path().join(directory).is_dir(),
                    "{name} names a directory laid: {value:?}"
                );
            }
        }
        let value = |wanted: &str| {
            environment
                .iter()
                .find(|(name, _)| *name == wanted)
                .map(|(_, value)| value.clone())
        };
        assert_eq!(value("HOME"), Some(root.path().as_os_str().to_owned()));
        assert_eq!(value("LANG"), Some("C".into()));
        assert_eq!(
            value("fish_test_helper"),
            Some("/h/fish_test_helper".into())
        );
        assert_eq!(home.root(), root.path());
    }

    /// Verifies: REQ-SHELL-446. Technique: partition -- a socket in the
    /// temporary directory, one deeper, a file of another name, a socket
    /// behind a symbolic link and a home with none. Oracle: fish's
    /// `isolated-tmux-start`, which names its server's socket `.tmux-socket`
    /// in a directory `mktemp -d` made.
    #[test]
    fn the_tmux_servers_a_check_started_are_found_by_their_sockets_in_its_home() {
        let root = tempfile::tempdir().expect("a directory");
        let home = Home::lay(root.path(), "aosh", &[], None).expect("the home laid");
        assert_eq!(home.tmux_sockets(), Vec::<std::path::PathBuf>::new());
        let first = root.path().join("temp/tmp.a");
        let second = root.path().join("temp/tmp.b/deeper");
        let elsewhere = tempfile::tempdir().expect("a directory");
        for directory in [&first, &second] {
            std::fs::create_dir_all(directory).expect("made");
            std::fs::write(directory.join(TMUX_SOCKET), "").expect("written");
        }
        std::fs::write(first.join(".tmux.conf"), "").expect("written");
        std::fs::write(elsewhere.path().join(TMUX_SOCKET), "").expect("written");
        std::os::unix::fs::symlink(elsewhere.path(), root.path().join("temp/linked"))
            .expect("linked");
        assert_eq!(
            home.tmux_sockets(),
            [first.join(TMUX_SOCKET), second.join(TMUX_SOCKET)],
            "a server's socket wherever the check made it, and none behind a link"
        );
    }

    /// Verifies: REQ-SHELL-446. Technique: error guessing -- a function's
    /// file that is not there. Oracle: the file system's answer.
    #[test]
    fn a_function_that_cannot_be_copied_is_said() {
        let root = tempfile::tempdir().expect("a directory");
        let missing = root.path().join("absent.fish");
        let refused = Home::lay(&root.path().join("home"), "aosh", &[missing], None)
            .expect_err("nothing to copy");
        assert_eq!(refused.kind(), std::io::ErrorKind::NotFound);
    }
}
