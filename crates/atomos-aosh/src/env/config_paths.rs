// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
//! Follows `fish-shell`: `src/env/config_paths.rs`; one installed layout under
//! the Shell's own name, the relocatable tree and other platforms' code cut,
//! and its items documented and tested.
//!
//! The places the Shell reads its system-wide files from: the system's
//! configuration (`/etc/aosh`), the language's data (`/usr/share/aosh`:
//! its functions, completions, themes and its own `config.fish`) and the
//! directory of its program, found once at the start from where the
//! running program lies. A module of its own because the start, the
//! environment's `__fish_*_dir` variables, autoloading and `status` all
//! read the same answer (the coordinator's ruling 7 of 2026-12-29: the
//! places a person sees are the Shell's own, and none of fish's is read).

use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, OnceLock};

use crate::common::{BUILD_DIR, get_program_name};
use crate::flog::{flog, flogf};

/// The places the Shell's system-wide files lie in, found once at the start
/// (from the running program's own path) and handed to the environment's
/// start, which states them as the `__fish_*_dir` variables scripts read.
#[derive(Debug, PartialEq, Eq)]
pub struct ConfigPaths {
    /// The system's configuration directory (`/etc/aosh`), whose
    /// `config.fish` and `conf.d` the start reads after the language's own.
    pub sysconf: PathBuf,
    /// The directory of the Shell's program (`/usr/bin`), where it is known.
    pub bin: Option<PathBuf>,
    /// The language's data directory (`/usr/share/aosh`): functions,
    /// completions, themes and the language's own `config.fish`.
    pub data: Option<PathBuf>,
    /// The manual pages' directory beneath the data directory.
    pub man: Option<PathBuf>,
    /// The directory of the HTML manual: none on atomos, which ships no
    /// such manual beside the Shell.
    pub doc: Option<PathBuf>,
}

/// The directory the Shell's sources are in, whose `share` and `etc` a
/// Shell run from its build directory reads (its tests).
pub(crate) fn workspace_root() -> &'static Path {
    Path::new(env!("AOSH_SOURCE_DIR"))
}

/// The language's data directory this process reads its shipped functions,
/// completions and themes from, as the start found it: where upstream
/// read the files it embedded, never a variable a script can change.
static LANGUAGE_DATA: OnceLock<Option<PathBuf>> = OnceLock::new();

/// The language's data directory (`/usr/share/aosh`, or the sources'
/// `share` for a Shell run from its build directory), or none where none is
/// known: autoloading, `functions` and `status get-file` read the shipped
/// files there.
pub fn language_data() -> Option<&'static Path> {
    LANGUAGE_DATA
        .get_or_init(|| ConfigPaths::from_exec_path(get_fish_path(), Path::new(BUILD_DIR)).data)
        .as_deref()
}

/// The system's configuration directory atomos lays out (`/etc`).
const SYSCONF_DIR: &str = env!("SYSCONFDIR");

/// The directory of shared data atomos lays out (`/usr/share`).
const DATADIR: &str = env!("DATADIR");

/// The directory of programs atomos lays out (`/usr/bin`).
const BINDIR: &str = env!("BINDIR");

/// The Shell's own name for its directories beneath the system's and the
/// person's (ruling 7).
const OWN_DIRECTORY: &str = "aosh";

impl ConfigPaths {
    /// The places for the running program, each logged in the `config`
    /// debug category, and the language's data directory remembered for
    /// [`language_data`].
    #[must_use]
    pub fn new() -> Self {
        let exec_path = get_fish_path();
        flog!(config, "executable path:", said_program(exec_path));
        let paths = Self::from_exec_path(exec_path, Path::new(BUILD_DIR));
        flogf!(
            config,
            "paths.sysconf: %s",
            paths.sysconf.display().to_string()
        );
        for (name, path) in [
            ("bin", &paths.bin),
            ("data", &paths.data),
            ("man", &paths.man),
            ("doc", &paths.doc),
        ] {
            flogf!(config, "paths.%s: %s", name, said(path.as_deref()));
        }
        // The first answer stands: a later one would be the same.
        let _ = LANGUAGE_DATA.set(paths.data.clone());
        paths
    }

    /// The layout atomos installs: `/etc/aosh`, `/usr/share/aosh` and its
    /// `man`, the program in `/usr/bin`.
    fn installed() -> Self {
        let data = PathBuf::from(DATADIR).join(OWN_DIRECTORY);
        Self {
            sysconf: PathBuf::from(SYSCONF_DIR).join(OWN_DIRECTORY),
            bin: Some(PathBuf::from(BINDIR)),
            man: Some(data.join("man")),
            data: Some(data),
            doc: None,
        }
    }

    /// The places for a program at `unresolved_exec_path`: the sources'
    /// `etc` and `share` for a program inside `build_directory` (the
    /// Shell's own tests), else the installed layout.
    fn from_exec_path(unresolved_exec_path: &FishPath, build_directory: &Path) -> Self {
        let exec_path = match unresolved_exec_path {
            FishPath::Absolute(path) => {
                let Ok(exec_path) = path.canonicalize() else {
                    let shown = path.display();
                    flog!(config, "Default paths: no canonical form of", shown);
                    return Self::installed();
                };
                exec_path
            }
            FishPath::LookUpInPath => {
                flog!(config, "Default paths: no absolute executable path");
                return Self::installed();
            }
        };

        match exec_path.parent() {
            Some(exec_path_parent) if exec_path.starts_with(build_directory) => {
                let workspace_root = workspace_root();
                flog!(
                    config,
                    format!(
                        "Running out of build directory, using paths relative to $CARGO_MANIFEST_DIR ({})",
                        workspace_root.display()
                    ),
                );
                Self {
                    sysconf: workspace_root.join("etc"),
                    bin: Some(exec_path_parent.to_owned()),
                    data: Some(workspace_root.join("share")),
                    man: None,
                    doc: None,
                }
            }
            _ => {
                flog!(config, "Not in the build directory, using default paths");
                Self::installed()
            }
        }
    }
}

impl Default for ConfigPaths {
    fn default() -> Self {
        Self::new()
    }
}

/// A place as the debug log says it, `|not found|` where there is none.
fn said(path: Option<&Path>) -> String {
    path.map_or_else(
        || "|not found|".to_owned(),
        |path| path.display().to_string(),
    )
}

/// The running program as the debug log says it: its path, or its name
/// where it has no path.
fn said_program(exec_path: &FishPath) -> String {
    match exec_path {
        FishPath::Absolute(path) => path.display().to_string(),
        FishPath::LookUpInPath => get_program_name().to_string(),
    }
}

/// Where the running Shell's program is: an absolute path, or none, so
/// that it is looked up by its name on `$PATH` (`status fish-path`).
#[derive(Debug, PartialEq, Eq)]
pub enum FishPath {
    /// The program's absolute path, as the kernel names it.
    Absolute(PathBuf),
    /// No path is known: the program is found by its name.
    LookUpInPath,
}

/// The running program's path, read once.
static FISH_PATH: LazyLock<FishPath> =
    LazyLock::new(|| std::env::current_exe().map_or(FishPath::LookUpInPath, existing_program));

/// The absolute path to the Shell's own program, as `status fish-path`
/// reports it and the start finds its places from.
#[must_use]
pub fn get_fish_path() -> &'static FishPath {
    &FISH_PATH
}

/// The program at `path` as the kernel names it: where the file was
/// deleted or replaced while the Shell ran (an update), Linux names it
/// with ` (deleted)` after it, which is taken off where that names no file.
fn existing_program(path: PathBuf) -> FishPath {
    if path.exists() {
        return FishPath::Absolute(path);
    }
    let corrected = path.file_name().and_then(|name| {
        name.as_bytes()
            .strip_suffix(b" (deleted)")
            .map(OsStr::from_bytes)
    });
    match (corrected, path.parent()) {
        (Some(name), Some(parent)) => FishPath::Absolute(parent.join(name)),
        _ => FishPath::Absolute(path),
    }
}

#[cfg(test)]
mod tests {
    mod places {
        use std::path::{Path, PathBuf};

        use crate::common::BUILD_DIR;
        use crate::env::config_paths::{ConfigPaths, FishPath, language_data, workspace_root};

        /// Verifies: REQ-SHELL-291. Technique: partition. Oracle: the
        /// coordinator's ruling 7 of 2026-12-29 (the places are the Shell's own).
        #[test]
        fn an_installed_program_reads_the_shells_own_system_places() {
            let directory = PathBuf::from(BUILD_DIR);
            let paths = ConfigPaths::from_exec_path(
                &FishPath::Absolute(directory.clone()),
                Path::new("/nonexistent-build-directory"),
            );
            assert_eq!(
                paths,
                ConfigPaths {
                    sysconf: PathBuf::from("/etc/aosh"),
                    bin: Some(PathBuf::from("/usr/bin")),
                    data: Some(PathBuf::from("/usr/share/aosh")),
                    man: Some(PathBuf::from("/usr/share/aosh/man")),
                    doc: None,
                }
            );
        }

        /// Verifies: REQ-SHELL-291. Technique: partition. Oracle: the
        /// coordinator's ruling 7 of 2026-12-29.
        #[test]
        fn a_program_without_a_known_or_existing_path_reads_the_installed_places() {
            for program in [
                FishPath::LookUpInPath,
                FishPath::Absolute(PathBuf::from("/nonexistent/aosh")),
                FishPath::Absolute(PathBuf::from("/")),
            ] {
                assert_eq!(
                    ConfigPaths::from_exec_path(&program, Path::new("/nonexistent")),
                    ConfigPaths::installed(),
                    "{program:?}"
                );
            }
        }

        /// Verifies: REQ-SHELL-292. Technique: partition. Oracle: fish's
        /// `doc_src/cmds/status.rst` (`status list-files` reads the sources'
        /// data where the Shell runs from its build directory).
        #[test]
        fn a_program_in_the_build_directory_reads_the_sources_places() {
            let build = PathBuf::from(BUILD_DIR).canonicalize().unwrap();
            let program = build.join("aosh-config-paths-test-program");
            std::fs::write(&program, b"").unwrap();
            let paths = ConfigPaths::from_exec_path(&FishPath::Absolute(program.clone()), &build);
            std::fs::remove_file(&program).unwrap();
            assert_eq!(
                paths,
                ConfigPaths {
                    sysconf: workspace_root().join("etc"),
                    bin: Some(build),
                    data: Some(workspace_root().join("share")),
                    man: None,
                    doc: None,
                }
            );
        }

        /// Verifies: REQ-SHELL-292. Technique: partition. Oracle: the
        /// test build's layout (its program runs in the build directory).
        #[test]
        fn the_test_program_reads_the_language_data_of_the_sources() {
            assert_eq!(
                language_data(),
                Some(workspace_root().join("share").as_path())
            );
            let paths = ConfigPaths::new();
            assert_eq!(paths.data, Some(workspace_root().join("share")));
            assert_eq!(ConfigPaths::default(), paths);
        }
    }

    mod program {
        use std::path::PathBuf;

        use crate::env::config_paths::{
            FishPath, existing_program, get_fish_path, said, said_program,
        };

        /// Verifies: REQ-SHELL-293. Technique: partition. Oracle: Linux's
        /// proc(5) (`/proc/self/exe` of a deleted file ends in ` (deleted)`).
        #[test]
        fn a_deleted_program_s_suffix_is_taken_off_and_any_other_path_kept() {
            let existing = PathBuf::from(crate::common::BUILD_DIR);
            assert_eq!(
                existing_program(existing.clone()),
                FishPath::Absolute(existing)
            );
            assert_eq!(
                existing_program(PathBuf::from("/nonexistent/aosh (deleted)")),
                FishPath::Absolute(PathBuf::from("/nonexistent/aosh"))
            );
            assert_eq!(
                existing_program(PathBuf::from("/nonexistent/aosh")),
                FishPath::Absolute(PathBuf::from("/nonexistent/aosh"))
            );
            assert_eq!(
                existing_program(PathBuf::from("/")),
                FishPath::Absolute(PathBuf::from("/"))
            );
        }

        /// Verifies: REQ-SHELL-293. Technique: partition. Oracle: Linux's
        /// proc(5) (`/proc/self/exe` names the running program by an
        /// absolute path, which exists while it runs).
        #[test]
        fn the_running_program_is_found_at_its_absolute_path() {
            let found = matches!(
                get_fish_path(),
                FishPath::Absolute(path) if path.is_absolute() && path.exists()
            );
            assert!(found, "{:?}", get_fish_path());
        }

        /// Verifies: REQ-SHELL-293. Technique: partition. Oracle: fish
        /// 4.10.0's `config` debug category, the upstream kept, which writes
        /// `|not found|` for a place it has none of.
        #[test]
        fn a_missing_place_is_logged_as_not_found() {
            assert_eq!(said(None), "|not found|");
            assert_eq!(
                said(Some(PathBuf::from("/etc/aosh").as_path())),
                "/etc/aosh"
            );
        }

        /// Verifies: REQ-SHELL-293. Technique: partition. Oracle: fish's
        /// `doc_src/cmds/status.rst` (`status fish-path`: the program's path,
        /// or its name where none is known) and REQ-SHELL-333 (the Shell's
        /// name is `aosh`).
        #[test]
        fn the_program_is_logged_by_its_path_or_else_its_name() {
            assert_eq!(
                said_program(&FishPath::Absolute(PathBuf::from("/usr/bin/aosh"))),
                "/usr/bin/aosh"
            );
            assert_eq!(said_program(&FishPath::LookUpInPath), "aosh");
        }
    }
}
