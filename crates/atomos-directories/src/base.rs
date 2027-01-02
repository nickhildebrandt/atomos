// SPDX-License-Identifier: Apache-2.0

//! The base directories of the XDG Base Directory Specification 0.8, as
//! the values of the process's environment variables name them.

use std::ffi::OsString;
use std::path::{Path, PathBuf};

use atomos_syscall_process::bounded;

use crate::user;

/// The data directories searched after the data home where
/// `XDG_DATA_DIRS` names none, in their order: the specification's
/// `/usr/local/share/:/usr/share/`.
pub const DATA_DIRECTORIES: [&str; 2] = ["/usr/local/share", "/usr/share"];

/// The configuration directories searched after the configuration home
/// where `XDG_CONFIG_DIRS` names none: the specification's `/etc/xdg`.
pub const CONFIG_DIRECTORIES: [&str; 1] = ["/etc/xdg"];

/// A variable of the process's environment the specification reads.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Variable {
    /// `HOME`, the person's home.
    Home,
    /// `XDG_CONFIG_HOME`.
    ConfigHome,
    /// `XDG_DATA_HOME`.
    DataHome,
    /// `XDG_STATE_HOME`.
    StateHome,
    /// `XDG_CACHE_HOME`.
    CacheHome,
    /// `XDG_RUNTIME_DIR`.
    RuntimeDirectory,
    /// `XDG_DATA_DIRS`, a list separated by colons.
    DataDirectories,
    /// `XDG_CONFIG_DIRS`, a list separated by colons.
    ConfigDirectories,
}

impl Variable {
    /// Every variable, in the order of the specification's text.
    pub const ALL: [Self; 8] = [
        Self::Home,
        Self::ConfigHome,
        Self::DataHome,
        Self::StateHome,
        Self::CacheHome,
        Self::RuntimeDirectory,
        Self::DataDirectories,
        Self::ConfigDirectories,
    ];

    /// The variable's name in the environment.
    #[must_use]
    pub const fn word(self) -> &'static str {
        match self {
            Self::Home => "HOME",
            Self::ConfigHome => "XDG_CONFIG_HOME",
            Self::DataHome => "XDG_DATA_HOME",
            Self::StateHome => "XDG_STATE_HOME",
            Self::CacheHome => "XDG_CACHE_HOME",
            Self::RuntimeDirectory => "XDG_RUNTIME_DIR",
            Self::DataDirectories => "XDG_DATA_DIRS",
            Self::ConfigDirectories => "XDG_CONFIG_DIRS",
        }
    }
}

/// One of the four base directories beneath the home in which a program
/// keeps a person's files, each named by a variable of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Base {
    /// What configures a program: `$XDG_CONFIG_HOME`, `$HOME/.config`.
    Config,
    /// A person's data a program keeps: `$XDG_DATA_HOME`,
    /// `$HOME/.local/share`.
    Data,
    /// What a program keeps between its runs that is not worth carrying to
    /// another machine -- a history, a key of the machine's own:
    /// `$XDG_STATE_HOME`, `$HOME/.local/state`.
    State,
    /// What a program can make again: `$XDG_CACHE_HOME`, `$HOME/.cache`.
    Cache,
}

impl Base {
    /// Every base directory, in the order of the specification's text.
    pub const ALL: [Self; 4] = [Self::Config, Self::Data, Self::State, Self::Cache];

    /// The variable that names it.
    #[must_use]
    pub const fn variable(self) -> Variable {
        match self {
            Self::Config => Variable::ConfigHome,
            Self::Data => Variable::DataHome,
            Self::State => Variable::StateHome,
            Self::Cache => Variable::CacheHome,
        }
    }

    /// Where it is beneath the home where its variable names none, as the
    /// specification says.
    #[must_use]
    pub const fn beneath_home(self) -> &'static str {
        match self {
            Self::Config => ".config",
            Self::Data => ".local/share",
            Self::State => ".local/state",
            Self::Cache => ".cache",
        }
    }

    /// Its place in [`Base::ALL`].
    const fn index(self) -> usize {
        match self {
            Self::Config => 0,
            Self::Data => 1,
            Self::State => 2,
            Self::Cache => 3,
        }
    }
}

atomos_error::error! {
    /// Why a directory is not known, or `user-dirs.dirs` could not be read.
    #[derive(Debug)]
    pub enum Error {
        /// The variable names no absolute path -- it is absent from the
        /// environment, empty or relative: `HOME` or `XDG_RUNTIME_DIR`, which
        /// have no default.
        #[error("{} names no absolute path", .0.word())]
        NotAbsolute(Variable),
        /// Neither the base directory's variable nor `HOME` names an absolute
        /// path.
        #[error("neither {} nor HOME names an absolute path", .0.variable().word())]
        Homeless(Base),
        /// `user-dirs.dirs` is there and could not be read.
        #[error("{path:?} could not be read")]
        Read {
            /// The file.
            path: PathBuf,
            /// What the system said.
            #[source]
            source: std::io::Error,
        },
        /// `user-dirs.dirs` is there and is no regular file: a directory, a
        /// socket, or a pipe, whose reading would wait for a writer.
        #[error("{path:?} is no regular file")]
        Irregular {
            /// The file.
            path: PathBuf,
        },
        /// `user-dirs.dirs` was refused whole.
        #[error("{path:?} is no list of user directories")]
        Refused {
            /// The file.
            path: PathBuf,
            /// Why.
            #[source]
            source: user::Error,
        },
    }
}

/// A person's base directories, as the values of the environment variables
/// a process was started with name them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Directories {
    /// `HOME`, where absolute.
    home: Option<PathBuf>,
    /// Each of [`Base::ALL`]: its variable where absolute, else its place
    /// beneath the home, else none.
    bases: [Option<PathBuf>; 4],
    /// `XDG_RUNTIME_DIR`, where absolute.
    runtime: Option<PathBuf>,
    /// `XDG_DATA_DIRS`' absolute entries, else [`DATA_DIRECTORIES`].
    data: Vec<PathBuf>,
    /// `XDG_CONFIG_DIRS`' absolute entries, else [`CONFIG_DIRECTORIES`].
    config: Vec<PathBuf>,
}

impl Directories {
    /// The directories that `variable`, each variable's value, names: a
    /// variable is read where it names an absolute path; unset, empty and
    /// relative are alike, none. A search list is its absolute entries in
    /// their order, and its default where it has none. `variable` is asked
    /// once for each of [`Variable::ALL`].
    pub fn of(mut variable: impl FnMut(Variable) -> Option<OsString>) -> Self {
        let mut absolute = |name| {
            variable(name)
                .map(PathBuf::from)
                .filter(|path| path.is_absolute())
        };
        let home = absolute(Variable::Home);
        let bases = Base::ALL.map(|base| {
            absolute(base.variable())
                .or_else(|| home.as_ref().map(|home| home.join(base.beneath_home())))
        });
        let runtime = absolute(Variable::RuntimeDirectory);
        let mut list = |name, default: &[&str]| {
            let entries: Vec<PathBuf> = variable(name)
                .iter()
                .flat_map(std::env::split_paths)
                .filter(|entry| entry.is_absolute())
                .collect();
            if entries.is_empty() {
                default.iter().map(PathBuf::from).collect()
            } else {
                entries
            }
        };
        let data = list(Variable::DataDirectories, &DATA_DIRECTORIES);
        let config = list(Variable::ConfigDirectories, &CONFIG_DIRECTORIES);
        Self {
            home,
            bases,
            runtime,
            data,
            config,
        }
    }

    /// The directories the process's own environment names
    /// ([`Directories::of`]).
    #[must_use]
    pub fn of_this_process() -> Self {
        Self::of(|variable| std::env::var_os(variable.word()))
    }

    /// The home.
    ///
    /// # Errors
    ///
    /// [`Error::NotAbsolute`] where `HOME` names no absolute path.
    pub fn home(&self) -> Result<&Path, Error> {
        self.home
            .as_deref()
            .ok_or(Error::NotAbsolute(Variable::Home))
    }

    /// The base directory `base`.
    ///
    /// # Errors
    ///
    /// [`Error::Homeless`] where neither its variable nor `HOME` names an
    /// absolute path.
    pub fn base(&self, base: Base) -> Result<&Path, Error> {
        self.bases[base.index()]
            .as_deref()
            .ok_or(Error::Homeless(base))
    }

    /// atomos's own directory of `base`'s kind, `atomos` beneath the base
    /// directory `base`, joined in this one place: beneath the cache, the
    /// store `atomos build` keeps its results in, which the command line and
    /// the workspace's tasks share.
    ///
    /// # Errors
    ///
    /// [`Error::Homeless`] where the base directory is not known
    /// ([`Directories::base`]).
    pub fn atomos(&self, base: Base) -> Result<PathBuf, Error> {
        Ok(self.base(base)?.join("atomos"))
    }

    /// The runtime directory, which the specification gives no default.
    ///
    /// # Errors
    ///
    /// [`Error::NotAbsolute`] where `XDG_RUNTIME_DIR` names no absolute path.
    pub fn runtime(&self) -> Result<&Path, Error> {
        self.runtime
            .as_deref()
            .ok_or(Error::NotAbsolute(Variable::RuntimeDirectory))
    }

    /// The system's data directories, `XDG_DATA_DIRS`' absolute entries in
    /// their order, else [`DATA_DIRECTORIES`]: what a reader of the system's
    /// files alone searches, without the person's data directory.
    #[must_use]
    pub fn data_directories(&self) -> &[PathBuf] {
        &self.data
    }

    /// The system's configuration directories, `XDG_CONFIG_DIRS`' absolute
    /// entries in their order, else [`CONFIG_DIRECTORIES`].
    #[must_use]
    pub fn config_directories(&self) -> &[PathBuf] {
        &self.config
    }

    /// The directories a file of `base`'s kind is searched in, the most
    /// important first: the base directory, where it is known, then for
    /// [`Base::Data`] and [`Base::Config`] the system's
    /// ([`Directories::data_directories`],
    /// [`Directories::config_directories`]). The state and the cache have
    /// none.
    #[must_use]
    pub fn search(&self, base: Base) -> Vec<&Path> {
        let list: &[PathBuf] = match base {
            Base::Data => self.data_directories(),
            Base::Config => self.config_directories(),
            Base::State | Base::Cache => &[],
        };
        self.bases[base.index()]
            .as_deref()
            .into_iter()
            .chain(list.iter().map(PathBuf::as_path))
            .collect()
    }

    /// The user directories `$XDG_CONFIG_HOME/user-dirs.dirs` names
    /// ([`user::read`]), each `$HOME` in it the home; none where the file
    /// is not there.
    ///
    /// # Errors
    ///
    /// [`Error::Homeless`] where no configuration directory is known,
    /// [`Error::NotAbsolute`] where it is but there is no home to expand `$HOME`
    /// to, [`Error::Read`] where the file is there and cannot be read,
    /// [`Error::Irregular`] where it is no regular file, and
    /// [`Error::Refused`] where it is refused whole: larger than
    /// [`user::BOUND`].
    pub fn user(&self) -> Result<user::Paths, Error> {
        let path = self.base(Base::Config)?.join(user::FILE);
        let home = self.home()?;
        let text = match contents(&path) {
            Ok(Some(text)) => text,
            Ok(None) => return Err(Error::Irregular { path }),
            Err(bounded::Error::Longer { .. }) => {
                return Err(Error::Refused {
                    path,
                    source: user::Error::Large,
                });
            }
            Err(error) if error.kind() == Some(std::io::ErrorKind::NotFound) => {
                return Ok(user::Paths::default());
            }
            Err(error) => {
                return Err(Error::Read {
                    path,
                    source: error.into(),
                });
            }
        };
        user::read(&text, home).map_err(|source| Error::Refused { path, source })
    }
}

/// The bytes of the regular file `path`, read through the one bounded read
/// (`atomos_syscall_process::bounded`) to [`user::BOUND`], a larger file
/// refused; none where it is no regular file. It is looked at before it is
/// opened: opening a pipe waits for a writer.
fn contents(path: &Path) -> Result<Option<Vec<u8>>, bounded::Error> {
    match std::fs::metadata(path) {
        Ok(kind) if !kind.is_file() => Ok(None),
        Ok(_) => bounded::read_file(path, user::BOUND as u64).map(Some),
        Err(source) => Err(bounded::Error::Unread {
            place: Some(path.to_path_buf()),
            source,
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::{Base, Directories, Variable};

    /// The process's own directories are those its environment's values
    /// name.
    ///
    /// Verifies: REQ-DIRECTORIES-1. Technique: partition. Oracle: observation.
    #[test]
    fn this_process_s_directories_are_what_its_own_variables_name() {
        let named = |name: &str| std::env::var_os(name);
        assert_eq!(
            Directories::of_this_process(),
            Directories::of(|variable| named(variable.word()))
        );
        assert_eq!(Variable::ALL.len(), 8);
        assert_eq!(Base::ALL.map(Base::index), [0, 1, 2, 3]);
    }
}
