// SPDX-License-Identifier: Apache-2.0

//! A Makefile configured by the variables on make's command line alone
//! (the `makefile` kind): the variables it reads the line's directories
//! from, those it takes the line's flags by where it sets its own
//! ([`MakeFlags`]), and the words of its own value it keeps.

use serde::Deserialize;

use super::{Directory, Grammar, ReleasePath, Switch, Targets, Unbuildable, Written};
use crate::value::{Citations, Word};

/// A Makefile configured by the variables on make's command line alone
/// (GNU make's manual, 9.5 "Overriding Variables"): zstd's, lz4's and
/// libcap's, which no script configures and which write no record of their
/// own. Each switch is a variable, given on every make line of the build
/// and held to make's own data base of the variables it read
/// ([`crate::effective::Format::MakeDatabase`]), where one the Makefile
/// overrides shows; so is each variable it reads one of the line's
/// directories from, whose value is the line's layout's. Its switches, in
/// the order passed, are [`super::Build::switches`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Makefile {
    pub(super) directory: Option<ReleasePath>,
    pub(super) directories: Vec<DirectoryVariable>,
    pub(super) targets: Option<Targets>,
    pub(super) install: Option<Targets>,
    // Boxed: a build of every other kind would carry its size.
    pub(super) flags: Option<Box<MakeFlags>>,
    pub(super) switches: Vec<Switch>,
}

impl Makefile {
    /// The directory of the release whose Makefile builds what is shipped
    /// (`make --directory`: zstd's and lz4's `lib`); none for the
    /// release's top.
    #[must_use]
    pub fn directory(&self) -> Option<&ReleasePath> {
        self.directory.as_ref()
    }

    /// The variables it reads the line's directories from, in the order
    /// passed: the prefix's and the libraries' among them.
    #[must_use]
    pub fn directories(&self) -> &[DirectoryVariable] {
        &self.directories
    }

    /// The targets that build what is shipped; none for the Makefile's
    /// default goal.
    #[must_use]
    pub fn targets(&self) -> Option<&Targets> {
        self.targets.as_ref()
    }

    /// The targets that install what is shipped; none for a Makefile that
    /// installs nothing itself (NSS's coreconf, which leaves what it builds
    /// in its `dist` tree), whose outputs the plan lays from where the build
    /// leaves them (`from`).
    #[must_use]
    pub fn install(&self) -> Option<&Targets> {
        self.install.as_ref()
    }

    /// The Makefile's own variables the line's flags and its C++ compiler
    /// are given by, where it sets its own `CFLAGS` and links its libraries
    /// without `LDFLAGS` (NSS's coreconf); none where the environment's
    /// flags reach it.
    #[must_use]
    pub fn flags(&self) -> Option<&MakeFlags> {
        self.flags.as_deref()
    }

    /// Whether what it says besides its switches holds together: a Makefile
    /// that installs names the variables it reads the line's prefix and
    /// libdir from, each once, none relative to the prefix that is the
    /// prefix; one that installs nothing itself names none.
    pub(super) fn sound(&self) -> Result<(), Unbuildable> {
        let directories = &self.directories;
        if self.install.is_none() {
            return if directories.is_empty() {
                Ok(())
            } else {
                Err(Unbuildable::UninstalledDirectories)
            };
        }
        let again = directories.iter().enumerate().any(|(at, directory)| {
            directories[..at]
                .iter()
                .any(|before| before.variable == directory.variable)
        });
        let names = |which: Directory| directories.iter().any(|named| named.directory == which);
        if !again && names(Directory::Prefix) && names(Directory::Libdir) {
            Ok(())
        } else {
            Err(Unbuildable::MakefileDirectories)
        }
    }
}

/// A `makefile` build as its recipe writes it: the system module's
/// reader of a recipe's build deserializes it here and makes it a
/// [`Makefile`], whose soundness is then held as a whole.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawMakefile {
    #[serde(default)]
    pub(super) directory: Option<ReleasePath>,
    #[serde(default)]
    pub(super) directories: Vec<DirectoryVariable>,
    #[serde(default)]
    pub(super) targets: Option<Targets>,
    #[serde(default)]
    pub(super) install: Option<Targets>,
    #[serde(default)]
    pub(super) flags: Option<MakeFlags>,
    #[serde(default)]
    pub(super) switches: Vec<Written>,
}

/// The variables by which a Makefile that sets its own flags takes the
/// line's. NSS's coreconf assigns `CFLAGS` itself and appends `XCFLAGS` to
/// it last (`coreconf/command.mk:15-16@NSS_3_135_RTM`), and links a shared
/// library by `$(CC) $(DSO_LDOPTS)`, without `LDFLAGS`
/// (`coreconf/Linux.mk:154-161,204`), so that neither the environment's
/// `CFLAGS` nor its `LDFLAGS` reaches what it ships. The plan gives the
/// compile line as `compile`, for C and C++ alike (coreconf compiles C++ by
/// its own `CFLAGS` and the environment's `CXXFLAGS`, `rules.mk:317`), and
/// gives neither `CFLAGS` nor `CXXFLAGS` in the environment, which the
/// Makefile would replace or add a second time; it gives the link line as
/// `link`, after the words the Makefile's own value of it holds (`kept`),
/// which a value on the command line takes the place of; and the C++
/// compiler as `cxx`, where the Makefile reads it from a variable other
/// than `CXX` (NSS's `CCC`, `coreconf/Linux.mk:6-7`). The environment's
/// `LDFLAGS`, which such a Makefile still appends to for its programs
/// (`Linux.mk:162`), stays. The compile and link variables are held to
/// make's data base, as a switch is.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "RawMakeFlags")]
pub struct MakeFlags {
    /// The variable it appends to its own compile line last.
    pub compile: Word,
    /// The variable its shared libraries are linked by.
    pub link: Word,
    /// The Makefile's own value of `link`, as make's data base prints it
    /// (`-shared $(ARCHFLAG) -Wl,--gc-sections $(if ...)`): kept before the
    /// line's flags, and held to the Makefile's own value by a data base
    /// printed without the line's ([`crate::effective::Format::MakeOwn`]),
    /// so that a word a release adds to it is never dropped unseen.
    pub kept: Kept,
    /// The directory below its libraries' own where it lays a library of
    /// its own that no other recipe may provide under its name (NSS's
    /// private SQLite, `nss`): each library it links searches there first,
    /// `-Wl,-rpath,'$$ORIGIN/<dir>'` after `kept` -- the one place it
    /// gives every shared library a flag, coreconf's `MKSHLIB`
    /// (`coreconf/Linux.mk:204`).
    pub runpath: Option<Word>,
    /// The variable it reads its C++ compiler from, where it is not `CXX`.
    pub cxx: Option<Word>,
    /// Where the Makefile reads each, and where it sets `link`'s own value.
    pub verified_in: Citations,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMakeFlags {
    compile: Word,
    link: Word,
    kept: Kept,
    #[serde(default)]
    runpath: Option<Word>,
    #[serde(default)]
    cxx: Option<Word>,
    verified_in: Citations,
}

impl TryFrom<RawMakeFlags> for MakeFlags {
    type Error = Unbuildable;

    fn try_from(raw: RawMakeFlags) -> Result<Self, Unbuildable> {
        let names: Vec<&Word> = [&raw.compile, &raw.link]
            .into_iter()
            .chain(raw.cxx.as_ref())
            .collect();
        for (at, name) in names.iter().enumerate() {
            Grammar::Variable.held(name.as_str(), "a Makefile's flags variable")?;
            if COMPILER_OWNED.contains(&name.as_str()) || names[..at].contains(name) {
                return Err(Unbuildable::FlagVariable(name.to_string()));
            }
        }
        if let Some(runpath) = &raw.runpath {
            let below = runpath.as_str().split('/').all(|part| {
                !part.is_empty()
                    && part != "."
                    && part != ".."
                    && part
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte))
            });
            if !below {
                return Err(Unbuildable::RunPath(runpath.to_string()));
            }
        }
        Ok(Self {
            compile: raw.compile,
            link: raw.link,
            kept: raw.kept,
            runpath: raw.runpath,
            cxx: raw.cxx,
            verified_in: raw.verified_in,
        })
    }
}

impl MakeFlags {
    /// Whether `name` is one of the variables it names, which no switch
    /// sets.
    pub(super) fn names(&self, name: &str) -> bool {
        self.compile.as_str() == name
            || self.link.as_str() == name
            || self.cxx.as_ref().is_some_and(|cxx| cxx.as_str() == name)
    }

    /// The value its link variable is given: the Makefile's own, its run
    /// path where it has one -- `$$` for make, which hands the shell
    /// `'$ORIGIN/<dir>'` -- then `line`, the line's link flags.
    #[must_use]
    pub fn linked(&self, line: &str) -> String {
        let runpath =
            (self.runpath.as_ref()).map(|directory| format!("-Wl,-rpath,'$$ORIGIN/{directory}'"));
        [Some(self.kept.as_str()), runpath.as_deref(), Some(line)]
            .into_iter()
            .flatten()
            .filter(|part| !part.is_empty())
            .collect::<Vec<_>>()
            .join(" ")
    }
}

/// A Makefile's own value of a variable, as make's data base prints it: one
/// line of printable ASCII, its words apart by spaces -- make's references
/// and functions among them (`$(ARCHFLAG)`, coreconf's `$(if
/// $(findstring ...),,$(ZDEFS_FLAG))`), which make expands where it uses
/// the value -- none a word that chooses a processor (`-m...`), which is
/// the line's alone (decision 0301). A reference may still expand to one
/// the Makefile sets for the line's own processor: coreconf's `$(ARCHFLAG)`
/// is `-m64` where `USE_64` is given (`coreconf/Linux.mk:69-71`), which
/// the plan's `-march` follows.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct Kept(String);

impl Kept {
    /// The value as written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for Kept {
    type Error = Unbuildable;

    fn try_from(text: String) -> Result<Self, Unbuildable> {
        let line = text.len() <= 1024
            && text
                .bytes()
                .all(|byte| byte == b' ' || byte.is_ascii_graphic())
            && !text.split(' ').any(|word| word.starts_with("-m"));
        if line {
            Ok(Self(text))
        } else {
            Err(Unbuildable::KeptWord(text))
        }
    }
}

/// A variable a Makefile reads one of the line's directories from, which
/// directory, and where the Makefile reads it: so that the line's layout
/// is the one source of where a Makefile installs, as it is of where
/// `configure` does -- zstd's `PREFIX` the prefix, libcap's `lib` the
/// libraries' directory relative to its `prefix` (`Make.Rules`:
/// `LIBDIR=$(lib_prefix)/$(lib)`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "RawDirectoryVariable")]
pub struct DirectoryVariable {
    /// The variable: a make variable's name, not the compiler's.
    pub variable: Word,
    /// The line's directory it is given.
    pub directory: Directory,
    /// Whether it is given relative to the prefix, as the Makefile joins
    /// it to its prefix's variable, rather than absolute: never the prefix
    /// itself.
    pub relative: bool,
    /// Where the Makefile reads it.
    pub verified_in: Citations,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDirectoryVariable {
    variable: Word,
    directory: Directory,
    #[serde(default)]
    relative: bool,
    verified_in: Citations,
}

impl TryFrom<RawDirectoryVariable> for DirectoryVariable {
    type Error = Unbuildable;

    fn try_from(raw: RawDirectoryVariable) -> Result<Self, Unbuildable> {
        let variable = raw.variable.as_str();
        Grammar::Variable.held(variable, "a Makefile's directory variable")?;
        if COMPILER_OWNED.contains(&variable) {
            return Err(Unbuildable::CompilerOwned(variable.to_owned()));
        }
        if raw.relative && raw.directory == Directory::Prefix {
            return Err(Unbuildable::MakefileDirectories);
        }
        Ok(Self {
            variable: raw.variable,
            directory: raw.directory,
            relative: raw.relative,
            verified_in: raw.verified_in,
        })
    }
}

impl DirectoryVariable {
    /// Its value in `layout`: the directory, or its path below the prefix.
    #[must_use]
    pub fn value(&self, layout: &crate::Layout) -> String {
        if self.relative {
            layout.relative(self.directory)
        } else {
            layout.place(self.directory).to_owned()
        }
    }

    /// As make takes it on its command line: `PREFIX=/usr`.
    #[must_use]
    pub fn spelled(&self, layout: &crate::Layout) -> String {
        format!("{}={}", self.variable, self.value(layout))
    }
}

/// A Makefile's variables of the compiler and its flags, which its plan
/// gives (the compiler on every make line, the flags in the environment).
pub(super) const COMPILER_OWNED: [&str; 6] =
    ["CC", "CXX", "CFLAGS", "CXXFLAGS", "CPPFLAGS", "LDFLAGS"];
