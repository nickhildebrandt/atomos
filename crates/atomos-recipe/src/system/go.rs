// SPDX-License-Identifier: Apache-2.0

//! A Go build ([`super::Build::Go`]) and its tests ([`super::Check::Go`]):
//! the programs of its main module, what its release's build lays in for
//! them to embed, the C definitions it gives its cgo, and the packages its
//! tests leave out -- each held, as it is read, to what `go build` and
//! `go test` take.

use serde::Deserialize;

use super::{ReleasePath, Switch, Toggle, Unbuildable, Written};
use crate::value::{Citations, Word};

/// A Go build: `go build` of each of its programs in its main module, with
/// the modules the release's own `go.sum` pins -- each held to its hash
/// there by the go command itself as it takes it, never fetched by the
/// build -- and Go's own record of what each program was built with
/// ([`crate::effective::Format::Go`]). Its switches -- the build tags, the
/// strings its link sets (`-X`), and whether it builds with cgo -- are
/// [`super::Build::switches`]; like them, what it is made of is read, never set
/// apart from its reading.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Go {
    pub(super) directory: Option<ReleasePath>,
    pub(super) programs: Vec<Program>,
    pub(super) embedded: Vec<Embedded>,
    pub(super) definitions: Option<Definitions>,
    pub(super) switches: Vec<Switch>,
}

impl Go {
    /// The main module's directory in the release, where its `go.mod` and
    /// `go.sum` are; none where it is the release's top.
    #[must_use]
    pub fn directory(&self) -> Option<&ReleasePath> {
        self.directory.as_ref()
    }

    /// The programs it builds, in the order built.
    #[must_use]
    pub fn programs(&self) -> &[Program] {
        &self.programs
    }

    /// What the release's own build lays into its tree for its programs to
    /// embed, in the order laid.
    #[must_use]
    pub fn embedded(&self) -> &[Embedded] {
        &self.embedded
    }

    /// The C definitions the project's own build gives its cgo's C
    /// compile, after the profile's flags; none where it gives none.
    #[must_use]
    pub fn definitions(&self) -> Option<&Definitions> {
        self.definitions.as_ref()
    }

    /// Whether it builds with cgo: its `cgo` switch, which every Go build
    /// has.
    #[must_use]
    pub fn cgo(&self) -> bool {
        self.switches.iter().any(
            |switch| matches!(switch.toggle(), Toggle::Enable(name, None) if name.as_str() == CGO),
        )
    }
}

/// The build constraint Go satisfies exactly where `CGO_ENABLED=1`.
pub(crate) const CGO: &str = "cgo";

/// One program a Go build makes: its main package, the name the build
/// gives the file, and where the release's own build says so.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Program {
    /// The main package, as `go build` takes it: `./cmd/server` -- a
    /// directory of the release after `./`, so never one of its options
    /// (the reading checks it).
    pub package: Word,
    /// The file the build makes, in the build directory's `bin`.
    pub name: Word,
    /// Where the release's build makes it so.
    pub verified_in: Citations,
}

/// Files of the release its own build lays into the directory a program
/// embeds (`//go:embed`) before it builds: a directory's contents copied
/// into another, as the release's build copies them, and where it does.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Embedded {
    /// The directory whose contents are laid, in the main module.
    pub from: ReleasePath,
    /// The directory the program embeds, in the main module.
    pub into: ReleasePath,
    /// Where the release's build lays them.
    pub verified_in: Citations,
}

/// The C definitions a project's own build gives its cgo's C compile --
/// `-DNAME` or `-DNAME=VALUE` alone, so that no flag of the profile's is
/// written in a recipe -- and where its build says them.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, try_from = "RawDefinitions")]
pub struct Definitions {
    /// The definitions, in the order given.
    pub definitions: Vec<Word>,
    /// Where the release's build gives them.
    pub verified_in: Citations,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDefinitions {
    definitions: Vec<Word>,
    verified_in: Citations,
}

impl TryFrom<RawDefinitions> for Definitions {
    type Error = Unbuildable;

    fn try_from(raw: RawDefinitions) -> Result<Self, Unbuildable> {
        for definition in &raw.definitions {
            let name = definition
                .as_str()
                .strip_prefix("-D")
                .map(|defined| defined.split_once('=').map_or(defined, |(name, _)| name));
            if !name.is_some_and(crate::effective::identifier) {
                return Err(Unbuildable::NotADefinition(definition.to_string()));
            }
        }
        if raw.definitions.is_empty() {
            return Err(Unbuildable::NotADefinition(String::new()));
        }
        Ok(Self {
            definitions: raw.definitions,
            verified_in: raw.verified_in,
        })
    }
}

/// A Go build as its recipe writes it, before it is checked: what
/// the system module reads a build's `go:` table into, and turns into a [`Go`]
/// only once every field holds.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RawGo {
    #[serde(default)]
    pub(super) directory: Option<ReleasePath>,
    pub(super) programs: Vec<Program>,
    #[serde(default)]
    pub(super) embedded: Vec<Embedded>,
    #[serde(default)]
    pub(super) definitions: Option<Definitions>,
    #[serde(default)]
    pub(super) switches: Vec<Written>,
}

impl Go {
    /// Whether it is a build: a program at least, its cgo said once, each
    /// tag and variable once, and C definitions only where it compiles C.
    pub(super) fn sound(&self) -> Result<(), Unbuildable> {
        if self.programs.is_empty() {
            return Err(Unbuildable::NoProgram);
        }
        let mut made = std::collections::BTreeSet::new();
        for program in &self.programs {
            let package = program.package.as_str();
            if !package_directory(package) || package.contains("...") {
                return Err(Unbuildable::Package(package.to_owned()));
            }
            let name = program.name.as_str();
            if name.contains('/') || name == "." || name == ".." || !made.insert(name) {
                return Err(Unbuildable::ProgramName(name.to_owned()));
            }
        }
        let said = self
            .switches
            .iter()
            .filter(|switch| {
                matches!(switch.toggle(), Toggle::Enable(name, _) | Toggle::Disable(name)
                    if name.as_str() == CGO)
            })
            .count();
        if said != 1 {
            return Err(Unbuildable::CgoUnsaid);
        }
        let mut named = std::collections::BTreeSet::new();
        for switch in &self.switches {
            let name = switch.toggle().name().as_str();
            if matches!(switch.toggle(), Toggle::Set(..))
                && !name.rsplit_once('.').is_some_and(|(path, variable)| {
                    !path.is_empty()
                        && !path.contains('=')
                        && crate::effective::identifier(variable)
                })
            {
                return Err(Unbuildable::NotAPackageVariable(name.to_owned()));
            }
            if !named.insert((switch.toggle().kind(), name)) {
                return Err(Unbuildable::Twice(name.to_owned()));
            }
        }
        if self.definitions.is_some() && !self.cgo() {
            return Err(Unbuildable::DefinitionsWithoutCgo);
        }
        Ok(())
    }
}

/// A Go build's tests, `go test` of every package a pattern of its
/// directory names -- as `go list` lists them, with the build's tags -- but
/// those excepted: written so, a package the release adds later is tested
/// by itself, and the plan fails where an excepted one is no longer listed
/// ([`crate::plan::Step::GoTests`]), so that no exception outlives its
/// package. Only a pattern of every package below a directory (`/...`)
/// excepts any: one that names a single package has none to leave out.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, try_from = "RawGoTests")]
pub struct GoTests {
    /// The pattern, as `go list` takes it in the build's directory: `.`,
    /// `./<directory>`, or either with `/...` for every package below.
    pub packages: Word,
    /// The packages not tested, each named once.
    pub except: Vec<ExceptedPackage>,
}

/// A package a Go build's tests leave out, by its import path as `go list`
/// prints it, with the measured reason its tests cannot run where a build
/// runs.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExceptedPackage {
    /// Its import path.
    pub package: Word,
    /// Why it is not tested.
    pub reason: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawGoTests {
    packages: Word,
    #[serde(default)]
    except: Vec<ExceptedPackage>,
}

impl TryFrom<RawGoTests> for GoTests {
    type Error = Unbuildable;

    fn try_from(raw: RawGoTests) -> Result<Self, Unbuildable> {
        let pattern = raw.packages.as_str();
        let directory = pattern.strip_suffix("/...").unwrap_or(pattern);
        if !package_directory(directory) || directory.contains("...") {
            return Err(Unbuildable::TestPattern(pattern.to_owned()));
        }
        let mut named = std::collections::BTreeSet::new();
        for exception in &raw.except {
            let package = exception.package.as_str();
            if !pattern.ends_with("/...")
                || package.starts_with('.')
                || package.contains("...")
                || exception.reason.trim().is_empty()
                || !named.insert(package)
            {
                return Err(Unbuildable::ExceptedPackage(package.to_owned()));
            }
        }
        Ok(Self {
            packages: raw.packages,
            except: raw.except,
        })
    }
}

/// Whether `path` is a package of the main module as the go command takes
/// a directory of the release: `.`, or `./` and a [`ReleasePath`] -- so
/// that it neither leaves the release nor is read as an option, and is
/// never taken for an import path, which go would fetch.
fn package_directory(path: &str) -> bool {
    path == "."
        || path.strip_prefix("./").is_some_and(|directory| {
            Word::try_from(directory.to_owned())
                .is_ok_and(|word| ReleasePath::try_from(word).is_ok())
        })
}
