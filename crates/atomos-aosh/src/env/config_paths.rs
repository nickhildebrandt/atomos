// SPDX-License-Identifier: GPL-2.0-only
// Modified for atomos (the atomos Shell, aosh) on 2026-12-29 (GPLv2 2(a) notice).
use crate::common::{BUILD_DIR, get_program_name};
use crate::{flog, flogf};
use std::ffi::OsStr;
use std::os::unix::ffi::OsStrExt as _;
use std::path::{Path, PathBuf};
use std::sync::{LazyLock, OnceLock};

/// A struct of configuration directories, determined in main() that fish will optionally pass to
/// env_init.
pub struct ConfigPaths {
    pub sysconf: PathBuf,      // e.g., /usr/local/etc
    pub bin: Option<PathBuf>,  // e.g., /usr/local/bin
    pub data: Option<PathBuf>, // e.g., /usr/local/share
    pub man: Option<PathBuf>,  // e.g., /usr/local/share/fish/man
    pub doc: Option<PathBuf>,  // e.g., /usr/local/share/doc/fish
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

/// The language's data directory (`/usr/share/fish`, or the sources' `share`
/// for a Shell run from its build directory), or none where none is known.
pub fn language_data() -> Option<&'static Path> {
    LANGUAGE_DATA
        .get_or_init(|| ConfigPaths::from_exec_path(get_fish_path()).data)
        .as_deref()
}

pub const PREFIX: &str = env!("PREFIX");
const SYSCONF_DIR: &str = env!("SYSCONFDIR");
const DATADIR: Option<&str> = option_env!("DATADIR");

impl ConfigPaths {
    pub fn new() -> Self {
        let exec_path = get_fish_path();
        flog!(
            config,
            match exec_path {
                FishPath::Absolute(path) => format!("executable path: {}", path.display()),
                FishPath::LookUpInPath => format!("executable path: {}", get_program_name()),
            }
        );
        let paths = Self::from_exec_path(exec_path);
        flogf!(
            config,
            "paths.sysconf: %s",
            paths.sysconf.display().to_string()
        );
        macro_rules! log_optional_path {
            ($field:ident) => {
                flogf!(
                    config,
                    "paths.%s: %s",
                    stringify!($field),
                    paths
                        .$field
                        .as_ref()
                        .map(|x| x.display().to_string())
                        .unwrap_or("|not found|".to_string()),
                );
            };
        }
        log_optional_path!(bin);
        log_optional_path!(data);
        log_optional_path!(man);
        log_optional_path!(doc);
        // The first answer stands: a later one would be the same.
        let _ = LANGUAGE_DATA.set(paths.data.clone());
        paths
    }

    fn from_exec_path(unresolved_exec_path: &'static FishPath) -> Self {
        let default_layout = |exec_path_parent: Option<&Path>| {
            let data = DATADIR.map(|p| PathBuf::from(p).join("fish"));
            Self {
                sysconf: PathBuf::from(SYSCONF_DIR).join("fish"),
                bin: option_env!("BINDIR")
                    .map(PathBuf::from)
                    // N.B. the argument may be non-canonical here.
                    .or_else(|| exec_path_parent.map(|p| p.to_owned())),
                data: data.clone(),
                man: data.map(|data| data.join("man")),
                doc: option_env!("DOCDIR").map(PathBuf::from),
            }
        };

        let exec_path = {
            use FishPath::*;
            match unresolved_exec_path {
                Absolute(p) => {
                    let Ok(exec_path) = p.canonicalize() else {
                        flog!(
                            config,
                            format!(
                                "Failed to canonicalize executable path '{}'. Using default paths",
                                p.display()
                            )
                        );
                        return default_layout(p.parent());
                    };
                    exec_path
                }
                LookUpInPath => {
                    flog!(
                        config,
                        "No absolute executable path available. Using default paths",
                    );
                    return default_layout(None);
                }
            }
        };

        let Some(exec_path_parent) = exec_path.parent() else {
            flog!(
                config,
                "Executable path reported to be the root directory?! Using default paths.",
            );
            return default_layout(None);
        };

        let workspace_root = workspace_root();
        if exec_path.starts_with(BUILD_DIR) {
            flog!(
                config,
                format!(
                    "Running out of build directory, using paths relative to $CARGO_MANIFEST_DIR ({})",
                    workspace_root.display()
                ),
            );
            // If we're in Cargo's target directory, use the source files.
            Self {
                sysconf: workspace_root.join("etc"),
                bin: Some(exec_path_parent.to_owned()),
                data: Some(workspace_root.join("share")),
                man: None,
                doc: None,
            }
        } else {
            flog!(
                config,
                "Not in a relocatable tree or build directory, using default paths"
            );
            default_layout(Some(exec_path_parent))
        }
    }
}

pub enum FishPath {
    Absolute(PathBuf),
    LookUpInPath,
}

static FISH_PATH: LazyLock<FishPath> = LazyLock::new(compute_fish_path);

/// Get the absolute path to the fish executable itself
pub fn get_fish_path() -> &'static FishPath {
    &FISH_PATH
}

fn compute_fish_path() -> FishPath {
    use FishPath::*;

    let Ok(mut path) = std::env::current_exe() else {
        return LookUpInPath;
    };

    assert!(path.is_absolute());

    // When /proc/self/exe points to a file that was deleted (or overwritten on update!)
    // then linux adds a " (deleted)" suffix.
    // If that's not a valid path, let's remove that awkward suffix.
    if !path.exists() {
        if let (Some(filename), Some(parent)) = (path.file_name(), path.parent()) {
            if let Some(corrected_filename) = filename
                .as_bytes()
                .strip_suffix(b" (deleted)")
                .map(OsStr::from_bytes)
            {
                path = parent.join(corrected_filename);
            }
        }
    }

    Absolute(path)
}
