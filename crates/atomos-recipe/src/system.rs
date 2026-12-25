// SPDX-License-Identifier: Apache-2.0

//! How a recipe builds: its build system's kind, the kind the key (decision
//! 0282, S3), with the switches it sets -- each a typed value with where
//! the release's own build file says what it does -- and how the release's
//! own tests are run.
//!
//! The seven kinds, and how each spells a switch:
//!
//! | Kind | `enable` | `disable` | `with` / `without` | `set` |
//! |---|---|---|---|---|
//! | `autotools` | `--enable-N` | `--disable-N` | `--with-N[=V]` / `--without-N` | `--N=V` |
//! | `meson` | `-DN=enabled` | `-DN=disabled` | -- | `-DN=V` |
//! | `cmake` | `-DN=ON` | `-DN=OFF` | -- | `-DN=V` |
//! | `make` | `enable-N` | `no-N` | -- | `--N=V` |
//! | `cargo` | the feature `N` | `default` only: `--no-default-features` | -- | -- |
//! | `kernel` | `CONFIG_N=y` | `# CONFIG_N is not set` | -- | `CONFIG_N=V` |
//! | `go` | the build tag `N`; `cgo`: `CGO_ENABLED=1` | `cgo` only: `CGO_ENABLED=0` | -- | `-X N=V`, a string the link sets |
//!
//! `make` is a Makefile configured by the project's own script in
//! OpenSSL's grammar (`Configure`: `enable-N`, `no-N`, `--N=V`). A switch a
//! kind does not spell is refused where it is written.
//!
//! A `set` writes its `value`, or takes it from the release
//! (`release: tag`, `commit` -- the first `digits` of it, where it says --
//! or `date`; [`Derived`]): what a release's own build reads from its git
//! checkout -- k3s's version, commit and date its link sets -- is then
//! the recipe's own tag and its source's commit and date, said once, and a
//! bump of the pin (M24.12) changes every string of it. A Go `set` whose
//! value is the version of a module the release pins, or the module that
//! replaces it, says which (`module: {version: <path>}`, `{replacement:
//! <path>}`; [`Module`]): it is held to what the build took of it, as Go's
//! own record of the build says, so that a bump whose `go.mod` moves the
//! module fails where the string was not moved with it.
//!
//! `cgo` is the build constraint Go itself satisfies exactly where
//! `CGO_ENABLED=1` (the `go/build` package's documentation, "Build
//! Constraints"), so it is the one tag a Go recipe turns off as well as on:
//! and every Go recipe says which, since Go's own default is whether the
//! build host happens to have a C compiler.

use std::fmt;

use serde::Deserialize;

use super::effective::{self, Named, Requested, Unheld};
use super::profile::Language;
use super::reason::Reason;
use super::value::{Citations, GitObject, ReleasePath, Sha256, Timestamp, Word};

/// One switch a recipe sets, where its release's build file says what it
/// does, why it is set, and -- worked out as its build is read, so that no
/// switch exists that its build system does not spell or whose record
/// cannot be named -- how the build system spells it and what of the
/// build's record it is held to. A switch is made by reading its build
/// alone ([`Build`]); its fields are its own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Switch {
    toggle: Toggle,
    verified_in: Citations,
    reason: Reason,
    spelled: String,
    held: Result<Requested, Unheld>,
    derived: Option<Derived>,
    module: Option<Requested>,
}

impl Switch {
    /// What it sets.
    #[must_use]
    pub fn toggle(&self) -> &Toggle {
        &self.toggle
    }

    /// Where the release's build file says it, at least one place.
    #[must_use]
    pub fn verified_in(&self) -> &Citations {
        &self.verified_in
    }

    /// Why it is set: a switch without one does not parse.
    #[must_use]
    pub fn reason(&self) -> &Reason {
        &self.reason
    }

    /// As its build system spells it on its command line or in its
    /// configuration ([`Build`]'s table).
    #[must_use]
    pub fn spelled(&self) -> &str {
        &self.spelled
    }

    /// The entry of its build's record it is held to, with the value it
    /// must have there; or why the record holds no form of it -- a value
    /// OpenSSL's features do not record.
    ///
    /// # Errors
    ///
    /// [`Unheld`]: why the record holds no form of it.
    pub fn held(&self) -> Result<&Requested, &Unheld> {
        self.held.as_ref()
    }

    /// Whether it turns something on -- `enable`, `with` -- rather than
    /// off: what a symbol it decides is then (true, defined).
    #[must_use]
    pub fn turns_on(&self) -> bool {
        self.toggle.turns_on()
    }

    /// What of the release its value is, where it takes it from there
    /// rather than writing it. A build read alone, outside its recipe,
    /// holds the part's word as the value until the recipe gives it.
    #[must_use]
    pub fn derived(&self) -> Option<Derived> {
        self.derived
    }

    /// The entry of Go's record of the build its value is held to as well,
    /// where it is a module's version or its replacement ([`Module`]).
    #[must_use]
    pub fn module(&self) -> Option<&Requested> {
        self.module.as_ref()
    }
}

/// What of its release a switch's value is, where it is taken from there:
/// the release's tag, its commit -- the first `digits` of it, where they
/// are said -- or its date.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Derived {
    /// The part of the release.
    pub part: Part,
    /// How many of the commit's hexadecimal digits, from its first.
    pub digits: Option<u8>,
}

/// A part of a release a switch's value is taken from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Part {
    /// The recipe's `tag`.
    Tag,
    /// The release's commit ([`crate::source::Source::commit`]).
    Commit,
    /// The date of the release's commit ([`crate::source::Source::date`]).
    Date,
}

impl Part {
    /// Its word, as the recipe writes it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Tag => "tag",
            Self::Commit => "commit",
            Self::Date => "date",
        }
    }
}

impl fmt::Display for Derived {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.digits {
            Some(digits) => write!(
                formatter,
                "the first {digits} digits of the release's commit"
            ),
            None => write!(formatter, "the release's {}", self.part.word()),
        }
    }
}

/// What a recipe says of its release that a switch's value is taken from.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Release<'a> {
    /// The release's tag.
    pub(crate) tag: &'a Word,
    /// Its commit, where the recipe says it.
    pub(crate) commit: Option<&'a GitObject>,
    /// Its commit's date, where the recipe says it.
    pub(crate) date: Option<&'a Timestamp>,
}

impl Release<'_> {
    /// The value `derived` is of this release; none where the recipe does
    /// not say that part.
    fn value(&self, derived: Derived) -> Option<Word> {
        let text = match derived.part {
            Part::Tag => self.tag.to_string(),
            Part::Commit => {
                let commit = self.commit?.to_string();
                let digits = derived.digits.map_or(commit.len(), usize::from);
                commit.get(..digits)?.to_owned()
            }
            Part::Date => self.date?.to_string(),
        };
        Word::try_from(text).ok()
    }
}

/// A module whose version, or whose replacement, a Go `set`'s value is:
/// held to what the build took of it, as Go's own record says
/// ([`crate::effective::Format::Go`]).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, rename_all = "lowercase")]
pub enum Module {
    /// The version the build takes the module at: its replacement's, where
    /// `go.mod` replaces it.
    Version(Word),
    /// The module that replaces it.
    Replacement(Word),
}

impl Module {
    /// The entry of Go's record of the build it is.
    fn key(&self) -> String {
        match self {
            Self::Version(path) => format!("module {path}"),
            Self::Replacement(path) => format!("replacement {path}"),
        }
    }
}

/// A switch as a recipe writes it, before its build's kind spells it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, try_from = "RawSwitch")]
struct Written {
    /// What it sets: where its value is taken from the release, the
    /// part's word until its recipe gives the value ([`Build::derive`]).
    toggle: Toggle,
    verified_in: Citations,
    reason: Reason,
    /// For an autotools build, what of `config.log` it decides; none for
    /// every other kind, whose record names the switch itself.
    symbol: Option<Symbol>,
    derived: Option<Derived>,
    module: Option<Module>,
}

/// What of autoconf's `config.log` an autotools switch decides: the
/// record of what `configure` took, as the package records it. Every
/// autotools switch names one, so that none the build ignores passes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Symbol {
    /// An automake conditional (`AM_CONDITIONAL`), true where the switch
    /// enables or uses something and false where it disables it: its
    /// `<name>_TRUE` output variable, empty or `#`.
    Conditional(Word),
    /// A preprocessor definition of `config.h` (`AC_DEFINE`), defined as
    /// `1` where the switch enables or uses something -- autoconf's value
    /// where it is given none, so that `#define X 0` is not taken for on --
    /// and not defined where it disables it.
    Define(Word),
    /// A line of the summary `configure` logs last as its result
    /// (util-linux's `Python:`), by its label: `yes` where the switch
    /// enables or uses something and `no` where it disables it, as the
    /// summary is read ([`crate::effective`]) -- for a switch whose result
    /// the package keeps in no conditional or definition of its own.
    Summary(Label),
}

/// The label of a line of `configure`'s summary, before its colon:
/// printable ASCII, spaces inside it, no colon -- `Systemd support`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(try_from = "String")]
pub struct Label(String);

impl TryFrom<String> for Label {
    type Error = Unbuildable;

    fn try_from(text: String) -> Result<Self, Unbuildable> {
        let printable = text
            .bytes()
            .all(|byte| (byte.is_ascii_graphic() && byte != b':') || byte == b' ');
        if printable && !text.is_empty() && text.trim() == text {
            Ok(Self(text))
        } else {
            Err(Unbuildable::Label(text))
        }
    }
}

impl fmt::Display for Label {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// What a switch sets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Toggle {
    /// A feature on.
    Enable(Word),
    /// A feature off.
    Disable(Word),
    /// A package used, with a value or none.
    With(Word, Option<Word>),
    /// A package not used.
    Without(Word),
    /// An option set to a value.
    Set(Word, Word),
}

impl Toggle {
    /// Its kind's word, as the recipe writes it.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Enable(_) => "enable",
            Self::Disable(_) => "disable",
            Self::With(..) => "with",
            Self::Without(_) => "without",
            Self::Set(..) => "set",
        }
    }

    /// Whether it turns something on -- `enable`, `with` -- rather than
    /// off.
    #[must_use]
    pub fn turns_on(&self) -> bool {
        matches!(self, Self::Enable(_) | Self::With(..))
    }

    /// The name it switches.
    #[must_use]
    pub fn name(&self) -> &Word {
        match self {
            Self::Enable(name)
            | Self::Disable(name)
            | Self::With(name, _)
            | Self::Without(name)
            | Self::Set(name, _) => name,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSwitch {
    #[serde(default)]
    enable: Option<Word>,
    #[serde(default)]
    disable: Option<Word>,
    #[serde(default)]
    with: Option<Word>,
    #[serde(default)]
    without: Option<Word>,
    #[serde(default)]
    set: Option<Word>,
    #[serde(default)]
    value: Option<Word>,
    #[serde(default)]
    release: Option<Word>,
    #[serde(default)]
    digits: Option<u8>,
    #[serde(default)]
    module: Option<Module>,
    verified_in: Citations,
    reason: Reason,
    #[serde(default)]
    conditional: Option<Word>,
    #[serde(default)]
    define: Option<Word>,
    #[serde(default)]
    summary: Option<Label>,
}

/// Why a build, a switch or a check as written is not one.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unbuildable {
    /// A `set` without its value.
    #[error("set: {0} names no value")]
    Valueless(String),
    /// None, or more than one, of the switch's kinds.
    #[error("a switch is one of enable, disable, with, without or set -- exactly one")]
    NotOneToggle,
    /// A value given to a switch that takes none.
    #[error("{kind}: {name} takes no value")]
    TakesNoValue {
        /// The switch's kind, `enable`.
        kind: &'static str,
        /// What it switches.
        name: String,
    },
    /// None, or more than one, build system.
    #[error("a build is one of autotools, meson, cmake, make, cargo, kernel or go -- exactly one")]
    NotOneKind,
    /// A switch the build system does not spell.
    #[error("{toggle}: {name} is no switch a {build} build spells{why}")]
    Unspelled {
        /// The switch's kind.
        toggle: &'static str,
        /// What it switches.
        name: String,
        /// The build system's kind.
        build: &'static str,
        /// What the kind takes instead, where that is not plain.
        why: &'static str,
    },
    /// None, or more than one, of a check's command, Go's tests and the
    /// reason none is run.
    #[error(
        "a check is a command, go's tests, or none with the reason no test is run -- exactly one"
    )]
    NotOneCheck,
    /// A pattern of Go's tests that is not one of the build's directory.
    #[error(
        "{0}: go's tests are of the packages a pattern of the build's directory names: . or \
         ./<directory>, with /... for every package below it"
    )]
    TestPattern(String),
    /// A package excepted from Go's tests that is not one, is named twice,
    /// has no reason, or is excepted from a pattern of one package.
    #[error(
        "{0}: a package go's tests leave out is one of those a pattern with /... names, named \
         once, by its import path as go list prints it, with the reason it is not tested"
    )]
    ExceptedPackage(String),
    /// More than one of a switch's symbols.
    #[error("{0}: a switch names one of conditional, define or summary -- at most one")]
    NotOneSymbol(String),
    /// A summary's label that is not one.
    #[error(
        "{0:?} is no label of configure's summary: printable ASCII and spaces, no colon, \
         nothing around it"
    )]
    Label(String),
    /// An autotools switch without its symbol, or another kind's with one.
    #[error(
        "{name}: {}",
        if *autotools {
            "an autotools switch names what of config.log it decides -- a conditional, a define \
             or a line of configure's summary"
        } else {
            "only an autotools switch names a symbol of config.log: every other build's record \
             names the switch itself"
        }
    )]
    Symbol {
        /// What the switch switches.
        name: String,
        /// Whether the build is an autotools one.
        autotools: bool,
    },
    /// An autotools switch that sets a value, which none of its symbols
    /// holds.
    #[error(
        "{0}: a conditional, a define and a summary line each record whether something is \
         built, not a value: config.log holds no form of an autotools switch that sets one"
    )]
    ValuedSymbol(String),
    /// A meson switch on `auto_features`, which every meson plan sets
    /// itself.
    #[error(
        "{0}: every meson build is configured with -Dauto_features=disabled, which its plan \
         sets and holds; a feature the build takes is a switch of its own"
    )]
    PlanOwned(String),
    /// A Go build that does not say whether it builds with cgo, or says
    /// it twice.
    #[error(
        "a go build says once whether it builds with cgo -- enable: cgo or disable: cgo -- since \
         Go's own default is whether the build host has a C compiler"
    )]
    CgoUnsaid,
    /// A Go build whose tag or variable is given twice.
    #[error("{0}: a go build gives each tag and each variable once")]
    Twice(String),
    /// A Go program's name that is no file of `bin`, or one said twice.
    #[error(
        "{0}: a go build's program is a file its build makes in bin, named once: no slash, \
         not . or .."
    )]
    ProgramName(String),
    /// A Go program's package that is no directory of the main module.
    #[error(
        "{0}: a go build's program is a main package of its own module, as go build takes a \
         directory: . or ./<directory>"
    )]
    Package(String),
    /// A Go build that builds no program.
    #[error("a go build builds one program at least: its programs are empty")]
    NoProgram,
    /// A C definition for a Go build's cgo that is not one.
    #[error(
        "{0}: what a go build adds to its cgo's C compile is a definition, -DNAME or -DNAME=VALUE, \
         and nothing else -- every other flag is the profile's"
    )]
    NotADefinition(String),
    /// A string the link sets that does not name a variable.
    #[error(
        "{0}: a string a go build's link sets names its variable as importpath.name -- the \
         import path of its package, a dot, and the variable's identifier"
    )]
    NotAVariable(String),
    /// C definitions where the build does not compile C.
    #[error("a go build without cgo compiles no C: its definitions reach nothing")]
    DefinitionsWithoutCgo,
    /// A value written and taken from the release, or taken from it by
    /// another switch than a `set`, or digits of what is not a commit.
    #[error(
        "{0}: a set takes its value one way -- value, or release: tag, commit or date, with \
         digits, 1 to 40, of a commit alone -- and only a set takes one"
    )]
    NotOneValue(String),
    /// A part of the release its recipe does not say.
    #[error("set: {name} takes the release's {part}, which its recipe's source does not name")]
    Underived {
        /// What the switch sets.
        name: String,
        /// The part: `commit` or `date`.
        part: &'static str,
    },
    /// A module named by what is no Go `set` with its value written.
    #[error(
        "{0}: a module's version or replacement is held of a go build's set alone, its value \
         written"
    )]
    Module(String),
}

impl TryFrom<RawSwitch> for Written {
    type Error = Unbuildable;

    fn try_from(raw: RawSwitch) -> Result<Self, Unbuildable> {
        let named = || {
            [&raw.enable, &raw.disable, &raw.with, &raw.without, &raw.set]
                .into_iter()
                .flatten()
                .next()
                .map_or_else(String::new, ToString::to_string)
        };
        let part = match raw.release.as_ref().map(Word::as_str) {
            None => None,
            Some("tag") => Some(Part::Tag),
            Some("commit") => Some(Part::Commit),
            Some("date") => Some(Part::Date),
            Some(_) => return Err(Unbuildable::NotOneValue(named())),
        };
        let derived = match (part, raw.digits) {
            (None, None) => None,
            (Some(part), digits)
                if raw.value.is_none()
                    && raw.set.is_some()
                    && digits.is_none_or(|digits| {
                        part == Part::Commit && (1..=40).contains(&digits)
                    }) =>
            {
                Some(Derived { part, digits })
            }
            _ => return Err(Unbuildable::NotOneValue(named())),
        };
        if raw.module.is_some() && (raw.set.is_none() || derived.is_some()) {
            return Err(Unbuildable::Module(named()));
        }
        // A value from the release is its part's word until its recipe
        // gives it ([`Build::derive`]).
        let value = if derived.is_some() {
            raw.release
        } else {
            raw.value
        };
        let valued = value.is_some();
        let mut toggles = Vec::new();
        if let Some(name) = raw.enable {
            toggles.push((Toggle::Enable(name), false));
        }
        if let Some(name) = raw.disable {
            toggles.push((Toggle::Disable(name), false));
        }
        if let Some(name) = raw.without {
            toggles.push((Toggle::Without(name), false));
        }
        if let Some(name) = raw.with {
            toggles.push((Toggle::With(name, value.clone()), true));
        }
        if let Some(name) = raw.set {
            let Some(value) = value.clone() else {
                return Err(Unbuildable::Valueless(name.to_string()));
            };
            toggles.push((Toggle::Set(name, value), true));
        }
        let Some((toggle, takes_value)) = toggles.pop().filter(|_| toggles.is_empty()) else {
            return Err(Unbuildable::NotOneToggle);
        };
        if valued && !takes_value {
            return Err(Unbuildable::TakesNoValue {
                kind: toggle.kind(),
                name: toggle.name().to_string(),
            });
        }
        let name = toggle.name().to_string();
        let symbols: Vec<Symbol> = [
            raw.conditional.map(Symbol::Conditional),
            raw.define.map(Symbol::Define),
            raw.summary.map(Symbol::Summary),
        ]
        .into_iter()
        .flatten()
        .collect();
        let symbol = match <[Symbol; 1]>::try_from(symbols) {
            Ok([symbol]) => Some(symbol),
            Err(symbols) if symbols.is_empty() => None,
            Err(_) => return Err(Unbuildable::NotOneSymbol(name)),
        };
        if valued && symbol.is_some() {
            return Err(Unbuildable::ValuedSymbol(name));
        }
        Ok(Self {
            toggle,
            verified_in: raw.verified_in,
            reason: raw.reason,
            symbol,
            derived,
            module: raw.module,
        })
    }
}

/// A recipe's build system, the kind the key.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, try_from = "RawBuild")]
pub enum Build {
    /// `./configure`, `make`, `make install`.
    Autotools(Switches),
    /// `meson setup`, `meson compile`, `meson install`.
    Meson(Switches),
    /// `cmake`, `cmake --build`, `cmake --install`.
    Cmake(Switches),
    /// A Makefile configured by the project's own script.
    Make(Make),
    /// `cargo build`, with the crates its lock pins and a C library linked
    /// from its archive.
    Cargo(Cargo),
    /// The Linux kernel's Kconfig and Makefile.
    Kernel(Switches),
    /// `go build` of each program, with the modules the release's `go.sum`
    /// pins.
    Go(Go),
}

/// The switches of a kind that needs nothing else, in the order passed
/// ([`Build::switches`]).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Switches {
    switches: Vec<Switch>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSwitches {
    #[serde(default)]
    switches: Vec<Written>,
}

/// A Makefile configured by the project's own script (OpenSSL's
/// `Configure`). OpenSSL is the one project of this kind, and its plan
/// reads what the build took the way OpenSSL records it (`perl
/// configdata.pm --options`, [`crate::effective::Format::Openssl`]): a
/// second project built so brings the record of its own script with it.
/// Its switches, in the order passed, are [`Build::switches`]; like them,
/// what it is made of is read, never set apart from its reading.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Make {
    configure: Word,
    platform: Cited,
    install: Targets,
    switches: Vec<Switch>,
}

impl Make {
    /// The configuring script, in the release's top directory.
    #[must_use]
    pub fn configure(&self) -> &Word {
        &self.configure
    }

    /// The platform it is configured for, as the script names it.
    #[must_use]
    pub fn platform(&self) -> &Cited {
        &self.platform
    }

    /// The Makefile's targets that install what is shipped.
    #[must_use]
    pub fn install(&self) -> &Targets {
        &self.install
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMake {
    configure: Word,
    platform: Cited,
    install: Targets,
    #[serde(default)]
    switches: Vec<Written>,
}

/// One word, and where the release's build file says it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cited {
    /// The word.
    pub name: Word,
    /// Where the release's build file says it.
    pub verified_in: Citations,
}

/// Targets of a Makefile, and where the release's build file says them.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Targets {
    /// The targets, in the order made.
    pub targets: Vec<Word>,
    /// Where the release's build file says them.
    pub verified_in: Citations,
}

/// A cargo build. Its switches -- features enabled, and `default`
/// disabled -- are [`Build::switches`]; like them, what it is made of is
/// read, never set apart from its reading.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cargo {
    directory: ReleasePath,
    switches: Vec<Switch>,
    crates: Vec<Crate>,
    library: Option<Library>,
}

impl Cargo {
    /// The package's directory in the release, where its `Cargo.toml` and
    /// `Cargo.lock` are.
    #[must_use]
    pub fn directory(&self) -> &ReleasePath {
        &self.directory
    }

    /// The crates its `Cargo.lock` pins that the build compiles, each by
    /// the checksum that lock records: built offline from them.
    #[must_use]
    pub fn crates(&self) -> &[Crate] {
        &self.crates
    }

    /// The C library linked from the static archive cargo builds, where the
    /// project's documentation says so -- the soname and the symbol
    /// versions a `cdylib` cannot carry.
    #[must_use]
    pub fn library(&self) -> Option<&Library> {
        self.library.as_ref()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCargo {
    directory: ReleasePath,
    #[serde(default)]
    switches: Vec<Written>,
    #[serde(default)]
    crates: Vec<Crate>,
    #[serde(default)]
    library: Option<Library>,
}

/// A crate of crates.io a cargo build compiles.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Crate {
    /// Its name.
    pub name: Word,
    /// Its version.
    pub version: Word,
    /// The checksum the release's `Cargo.lock` records for it: the SHA-256
    /// of its `.crate`.
    pub sha256: Sha256,
}

impl Crate {
    /// Where crates.io serves it.
    #[must_use]
    pub fn url(&self) -> String {
        format!(
            "https://static.crates.io/crates/{0}/{0}-{1}.crate",
            self.name, self.version
        )
    }
}

/// A shared C library linked from a static archive.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Library {
    /// The archive cargo builds, in the release profile's directory.
    pub archive: Word,
    /// The library's soname.
    pub soname: Word,
    /// The symbol versions' script, in the release.
    pub version_script: Word,
    /// Where the project's documentation says to link it so.
    pub verified_in: Citations,
}

/// A Go build: `go build` of each of its programs in its main module, with
/// the modules the release's own `go.sum` pins -- each held to its hash
/// there by the go command itself as it takes it, never fetched by the
/// build -- and Go's own record of what each program was built with
/// ([`crate::effective::Format::Go`]). Its switches -- the build tags, the
/// strings its link sets (`-X`), and whether it builds with cgo -- are
/// [`Build::switches`]; like them, what it is made of is read, never set
/// apart from its reading.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Go {
    directory: Option<ReleasePath>,
    programs: Vec<Program>,
    embedded: Vec<Embedded>,
    definitions: Option<Definitions>,
    switches: Vec<Switch>,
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
        self.switches
            .iter()
            .any(|switch| matches!(switch.toggle(), Toggle::Enable(name) if name.as_str() == CGO))
    }
}

/// The build constraint Go satisfies exactly where `CGO_ENABLED=1`.
pub(crate) const CGO: &str = "cgo";

/// One program a Go build makes: its main package, the name the build
/// gives the file, and where the release's own build says so.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Program {
    /// The main package, as `go build` takes it: `./cmd/server` -- a path
    /// inside the release, so never one of its options.
    pub package: ReleasePath,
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
            if !name.is_some_and(super::effective::identifier) {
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawGo {
    #[serde(default)]
    directory: Option<ReleasePath>,
    programs: Vec<Program>,
    #[serde(default)]
    embedded: Vec<Embedded>,
    #[serde(default)]
    definitions: Option<Definitions>,
    #[serde(default)]
    switches: Vec<Written>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawBuild {
    #[serde(default)]
    autotools: Option<RawSwitches>,
    #[serde(default)]
    meson: Option<RawSwitches>,
    #[serde(default)]
    cmake: Option<RawSwitches>,
    #[serde(default)]
    make: Option<RawMake>,
    #[serde(default)]
    cargo: Option<RawCargo>,
    #[serde(default)]
    kernel: Option<RawSwitches>,
    #[serde(default)]
    go: Option<RawGo>,
}

impl TryFrom<RawBuild> for Build {
    type Error = Unbuildable;

    /// The one kind written, each of its switches spelled by it and held to
    /// what of its record it decides: a switch the kind does not spell, an
    /// autotools switch without its symbol, another kind's with one, or a
    /// meson switch on what the plan sets itself is refused here, so that
    /// no build holds one.
    fn try_from(raw: RawBuild) -> Result<Self, Unbuildable> {
        let empty = || Switches::default();
        let kinds: Vec<(Self, Vec<Written>)> = [
            raw.autotools
                .map(|raw| (Self::Autotools(empty()), raw.switches)),
            raw.meson.map(|raw| (Self::Meson(empty()), raw.switches)),
            raw.cmake.map(|raw| (Self::Cmake(empty()), raw.switches)),
            raw.make.map(|raw| {
                let make = Make {
                    configure: raw.configure,
                    platform: raw.platform,
                    install: raw.install,
                    switches: Vec::new(),
                };
                (Self::Make(make), raw.switches)
            }),
            raw.cargo.map(|raw| {
                let cargo = Cargo {
                    directory: raw.directory,
                    switches: Vec::new(),
                    crates: raw.crates,
                    library: raw.library,
                };
                (Self::Cargo(cargo), raw.switches)
            }),
            raw.kernel.map(|raw| (Self::Kernel(empty()), raw.switches)),
            raw.go.map(|raw| {
                let go = Go {
                    directory: raw.directory,
                    programs: raw.programs,
                    embedded: raw.embedded,
                    definitions: raw.definitions,
                    switches: Vec::new(),
                };
                (Self::Go(go), raw.switches)
            }),
        ]
        .into_iter()
        .flatten()
        .collect();
        let [(mut build, written)] =
            <[(Self, Vec<Written>); 1]>::try_from(kinds).map_err(|_| Unbuildable::NotOneKind)?;
        let mut switches = Vec::with_capacity(written.len());
        for switch in written {
            switches.push(build.planned(switch)?);
        }
        *build.switches_mut() = switches;
        if let Self::Go(go) = &build {
            go.sound()?;
        }
        Ok(build)
    }
}

impl Go {
    /// Whether it is a build: a program at least, its cgo said once, each
    /// tag and variable once, and C definitions only where it compiles C.
    fn sound(&self) -> Result<(), Unbuildable> {
        if self.programs.is_empty() {
            return Err(Unbuildable::NoProgram);
        }
        let mut made = std::collections::BTreeSet::new();
        for program in &self.programs {
            let package = program.package.as_str();
            if (package != "." && !package.starts_with("./")) || package.contains("...") {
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
                matches!(switch.toggle(), Toggle::Enable(name) | Toggle::Disable(name)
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
                        && super::effective::identifier(variable)
                })
            {
                return Err(Unbuildable::NotAVariable(name.to_owned()));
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

impl Build {
    /// Its kind's word, as the recipe writes it.
    #[must_use]
    pub fn kind(&self) -> &'static str {
        match self {
            Self::Autotools(_) => "autotools",
            Self::Meson(_) => "meson",
            Self::Cmake(_) => "cmake",
            Self::Make(_) => "make",
            Self::Cargo(_) => "cargo",
            Self::Kernel(_) => "kernel",
            Self::Go(_) => "go",
        }
    }

    /// The language whose half of the profile it builds with.
    #[must_use]
    pub fn language(&self) -> Language {
        match self {
            Self::Cargo(_) => Language::Rust,
            Self::Go(_) => Language::Go,
            _ => Language::C,
        }
    }

    /// Its switches, in the order passed.
    #[must_use]
    pub fn switches(&self) -> &[Switch] {
        match self {
            Self::Autotools(switches)
            | Self::Meson(switches)
            | Self::Cmake(switches)
            | Self::Kernel(switches) => &switches.switches,
            Self::Make(make) => &make.switches,
            Self::Cargo(cargo) => &cargo.switches,
            Self::Go(go) => &go.switches,
        }
    }

    fn switches_mut(&mut self) -> &mut Vec<Switch> {
        match self {
            Self::Autotools(switches)
            | Self::Meson(switches)
            | Self::Cmake(switches)
            | Self::Kernel(switches) => &mut switches.switches,
            Self::Make(make) => &mut make.switches,
            Self::Cargo(cargo) => &mut cargo.switches,
            Self::Go(go) => &mut go.switches,
        }
    }

    /// `written` as this kind takes it: spelled, and held to the entry of
    /// its record it decides.
    fn planned(&self, written: Written) -> Result<Switch, Unbuildable> {
        let spelled = self.spelled(&written.toggle)?;
        let name = || written.toggle.name().to_string();
        let named = match self {
            Self::Autotools(_) => None,
            Self::Meson(_) => Some(Named::Meson),
            Self::Cmake(_) => Some(Named::Cmake),
            Self::Make(_) => Some(Named::Make),
            Self::Cargo(_) => Some(Named::Cargo),
            Self::Kernel(_) => Some(Named::Kernel),
            Self::Go(_) => Some(Named::Go),
        };
        if named == Some(Named::Meson) && written.toggle.name().as_str() == "auto_features" {
            return Err(Unbuildable::PlanOwned(name()));
        }
        let module = match (&written.module, self, &written.toggle) {
            (None, ..) => None,
            (Some(module), Self::Go(_), Toggle::Set(_, value)) => Some(Requested {
                switch: format!("{spelled}, {}", module.key()),
                key: module.key(),
                value: Some(value.to_string()),
            }),
            (Some(_), ..) => return Err(Unbuildable::Module(name())),
        };
        let held = match (named, written.symbol) {
            (None, Some(symbol)) => Ok(effective::autotools(&spelled, &written.toggle, symbol)),
            (Some(named), None) => effective::named(named, &spelled, &written.toggle),
            (named, _) => {
                return Err(Unbuildable::Symbol {
                    name: name(),
                    autotools: named.is_none(),
                });
            }
        };
        Ok(Switch {
            toggle: written.toggle,
            verified_in: written.verified_in,
            reason: written.reason,
            spelled,
            held,
            derived: written.derived,
            module,
        })
    }

    /// Each switch that takes its value from the release, given it from
    /// `release` and spelled and held again with it.
    ///
    /// # Errors
    ///
    /// [`Unbuildable::Underived`]: a part the recipe does not say.
    pub(crate) fn derive(&mut self, release: &Release<'_>) -> Result<(), Unbuildable> {
        let switches = std::mem::take(self.switches_mut());
        let mut given = Vec::with_capacity(switches.len());
        for switch in switches {
            let Some(derived) = switch.derived else {
                given.push(switch);
                continue;
            };
            let name = switch.toggle.name().clone();
            let value = release
                .value(derived)
                .ok_or_else(|| Unbuildable::Underived {
                    name: name.to_string(),
                    part: derived.part.word(),
                })?;
            given.push(self.planned(Written {
                toggle: Toggle::Set(name, value),
                verified_in: switch.verified_in,
                reason: switch.reason,
                symbol: None,
                derived: Some(derived),
                module: None,
            })?);
        }
        *self.switches_mut() = given;
        Ok(())
    }

    /// `toggle` as this kind spells it on its command line or in its
    /// configuration.
    fn spelled(&self, toggle: &Toggle) -> Result<String, Unbuildable> {
        let spelled = match (self, toggle) {
            (Self::Autotools(_), Toggle::Enable(name)) => Some(format!("--enable-{name}")),
            (Self::Autotools(_), Toggle::Disable(name)) => Some(format!("--disable-{name}")),
            (Self::Autotools(_), Toggle::With(name, None)) => Some(format!("--with-{name}")),
            (Self::Autotools(_), Toggle::With(name, Some(value))) => {
                Some(format!("--with-{name}={value}"))
            }
            (Self::Autotools(_), Toggle::Without(name)) => Some(format!("--without-{name}")),
            (Self::Autotools(_) | Self::Make(_), Toggle::Set(name, value)) => {
                Some(format!("--{name}={value}"))
            }
            (Self::Meson(_), Toggle::Enable(name)) => Some(format!("-D{name}=enabled")),
            (Self::Meson(_), Toggle::Disable(name)) => Some(format!("-D{name}=disabled")),
            (Self::Meson(_) | Self::Cmake(_), Toggle::Set(name, value)) => {
                Some(format!("-D{name}={value}"))
            }
            (Self::Cmake(_), Toggle::Enable(name)) => Some(format!("-D{name}=ON")),
            (Self::Cmake(_), Toggle::Disable(name)) => Some(format!("-D{name}=OFF")),
            (Self::Make(_), Toggle::Enable(name)) => Some(format!("enable-{name}")),
            (Self::Make(_), Toggle::Disable(name)) => Some(format!("no-{name}")),
            (Self::Cargo(_), Toggle::Disable(name)) if name.as_str() == "default" => {
                Some("--no-default-features".to_owned())
            }
            (Self::Kernel(_), Toggle::Enable(name)) => Some(format!("CONFIG_{name}=y")),
            (Self::Kernel(_), Toggle::Disable(name)) => Some(format!("# CONFIG_{name} is not set")),
            (Self::Kernel(_), Toggle::Set(name, value)) => Some(format!("CONFIG_{name}={value}")),
            (Self::Go(_), Toggle::Enable(name)) if name.as_str() == CGO => {
                Some("CGO_ENABLED=1".to_owned())
            }
            (Self::Go(_), Toggle::Disable(name)) if name.as_str() == CGO => {
                Some("CGO_ENABLED=0".to_owned())
            }
            (Self::Cargo(_) | Self::Go(_), Toggle::Enable(name)) => Some(name.to_string()),
            (Self::Go(_), Toggle::Set(name, value)) => Some(format!("-X {name}={value}")),
            _ => None,
        };
        spelled.ok_or_else(|| Unbuildable::Unspelled {
            toggle: toggle.kind(),
            name: toggle.name().to_string(),
            build: self.kind(),
            why: match self {
                Self::Cargo(_) => ": cargo enables features, and disables only the default ones",
                Self::Go(_) => {
                    ": go is given the tags it builds with, and turns off only cgo, a constraint \
                     Go itself decides"
                }
                _ => "",
            },
        })
    }
}

/// How the release's own tests are run, or why they are not (debianexit's
/// addendum, item 2).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, try_from = "RawCheck")]
pub enum Check {
    /// The command, in the release's build directory, after the build.
    Command(Vec<Word>),
    /// A Go build's tests: of every package a pattern names, but those
    /// excepted, each with its reason.
    Go(GoTests),
    /// Why no test is run.
    None(String),
}

/// A Go build's tests, `go test` of every package a pattern of its
/// directory names -- as `go list` lists them, with the build's tags -- but
/// those excepted: written so, a package the release adds later is tested
/// by itself, and the plan fails where an excepted one is no longer listed
/// ([`super::plan::Step::GoTests`]), so that no exception outlives its
/// package. Only a pattern of every package below a directory (`/...`)
/// excepts any: one that names a single package has none to leave out.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, try_from = "RawGoTests")]
pub struct GoTests {
    /// The pattern, as `go list` takes it in the build's directory: `.`,
    /// `./<directory>`, or either with `/...` for every package below.
    pub packages: ReleasePath,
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
    packages: ReleasePath,
    #[serde(default)]
    except: Vec<ExceptedPackage>,
}

impl TryFrom<RawGoTests> for GoTests {
    type Error = Unbuildable;

    fn try_from(raw: RawGoTests) -> Result<Self, Unbuildable> {
        let pattern = raw.packages.as_str();
        let directory = pattern.strip_suffix("/...").unwrap_or(pattern);
        if (directory != "." && !directory.starts_with("./")) || directory.contains("...") {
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCheck {
    #[serde(default)]
    command: Option<Vec<Word>>,
    #[serde(default)]
    go: Option<GoTests>,
    #[serde(default)]
    none: Option<String>,
}

impl TryFrom<RawCheck> for Check {
    type Error = Unbuildable;

    fn try_from(raw: RawCheck) -> Result<Self, Unbuildable> {
        match (raw.command, raw.go, raw.none) {
            (Some(command), None, None) if !command.is_empty() => Ok(Self::Command(command)),
            (None, Some(tests), None) => Ok(Self::Go(tests)),
            (None, None, Some(reason)) if !reason.trim().is_empty() => Ok(Self::None(reason)),
            _ => Err(Unbuildable::NotOneCheck),
        }
    }
}

impl fmt::Display for Check {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Command(command) => {
                let words: Vec<&str> = command.iter().map(Word::as_str).collect();
                formatter.write_str(&words.join(" "))
            }
            Self::Go(tests) => {
                write!(formatter, "go test {}", tests.packages)?;
                for (index, exception) in tests.except.iter().enumerate() {
                    let joint = if index == 0 { ", but" } else { "," };
                    let excepted = format!("{joint} {} {:?}", exception.package, exception.reason);
                    formatter.write_str(&excepted)?;
                }
                Ok(())
            }
            Self::None(reason) => write!(formatter, "none: {reason}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Build, Check, Switch, Toggle, Written};
    use crate::effective::Format;

    fn build(text: &str) -> Result<Build, atomos_yaml::Error> {
        atomos_yaml::read(text)
    }

    /// A Go build of one program, built without cgo.
    const GO: &str = "go:\n  programs:\n    - package: ./cmd/a\n      name: a\n      verified_in: \
                      [Makefile:1]\n  switches:\n    - disable: cgo\n      verified_in: [Makefile:1]\n      \
                      reason: {upstream: [Makefile:1]}\n";

    /// A Go build's one program, as a test of its parts writes it.
    const GO_PROGRAM: &str =
        "  programs:\n    - package: ./cmd/a\n      name: a\n      verified_in: [Makefile:1]\n";

    /// A Go build's one C definition, as a test of its parts writes it.
    const GO_DEFINITIONS: &str =
        "  definitions:\n    definitions: [-DA=1]\n    verified_in: [Makefile:3]\n";

    /// A Go build of `programs`, `more` and the switches `switches`.
    fn go_with(programs: &str, more: &str, switches: &[&str]) -> Result<Build, atomos_yaml::Error> {
        let mut listed = String::new();
        for toggle in switches {
            listed.push_str("    - ");
            listed.push_str(toggle);
            listed.push_str("\n      verified_in: [Makefile:2]\n      reason: {row: M24.74}\n");
        }
        build(&format!("go:\n{programs}{more}  switches:\n{listed}"))
    }

    fn word(text: &str) -> super::Word {
        super::Word::try_from(text.to_owned()).expect("a word")
    }

    /// Requirement: each kind spells a switch as its build system takes it
    /// (the module's table). Technique: decision table over kind and
    /// toggle. Oracle: autoconf's, meson's, `CMake`'s, OpenSSL's `Configure`,
    /// cargo's and Kconfig's documented spellings.
    #[test]
    fn each_kind_spells_each_switch_as_its_build_system_takes_it() {
        let kinds = [
            (
                "autotools: {}\n",
                [
                    "--enable-a",
                    "--disable-a",
                    "--with-a",
                    "--without-a",
                    "--a=v",
                ],
            ),
            (
                "meson: {}\n",
                ["-Da=enabled", "-Da=disabled", "", "", "-Da=v"],
            ),
            ("cmake: {}\n", ["-Da=ON", "-Da=OFF", "", "", "-Da=v"]),
            (
                "kernel: {}\n",
                ["CONFIG_a=y", "# CONFIG_a is not set", "", "", "CONFIG_a=v"],
            ),
            ("cargo:\n  directory: x\n", ["a", "", "", "", ""]),
            (GO, ["a", "", "", "", "-X a=v"]),
        ];
        let toggles = [
            Toggle::Enable(word("a")),
            Toggle::Disable(word("a")),
            Toggle::With(word("a"), None),
            Toggle::Without(word("a")),
            Toggle::Set(word("a"), word("v")),
        ];
        for (text, spellings) in kinds {
            let build = build(text).expect("a build");
            for (toggle, spelled) in toggles.iter().zip(spellings) {
                let said = build.spelled(toggle);
                if spelled.is_empty() {
                    assert!(said.is_err(), "{text} {toggle:?}");
                } else {
                    assert_eq!(said.as_deref(), Ok(spelled), "{text} {toggle:?}");
                }
            }
        }
        let autotools = build("autotools: {}\n").expect("autotools");
        assert_eq!(
            autotools.spelled(&Toggle::With(word("a"), Some(word("v")))),
            Ok("--with-a=v".to_owned())
        );
        let cargo = build("cargo:\n  directory: x\n").expect("cargo");
        assert_eq!(
            cargo.spelled(&Toggle::Disable(word("default"))),
            Ok("--no-default-features".to_owned())
        );
        let go = build(GO).expect("go");
        assert_eq!(
            go.spelled(&Toggle::Enable(word("cgo"))),
            Ok("CGO_ENABLED=1".to_owned())
        );
        assert_eq!(
            go.spelled(&Toggle::Disable(word("cgo"))),
            Ok("CGO_ENABLED=0".to_owned())
        );
        let refused = go
            .spelled(&Toggle::Disable(word("netgo")))
            .expect_err("a tag taken away");
        assert!(
            refused.to_string().contains("turns off only cgo"),
            "{}",
            atomos_error::said(&refused)
        );
        let make = "make:\n  configure: Configure\n  platform:\n    name: linux-x86_64\n    \
                    verified_in: [a:1]\n  install:\n    targets: [install_sw]\n    \
                    verified_in: [a:2]\n";
        let make = build(make).expect("make");
        assert_eq!(make.spelled(&toggles[0]), Ok("enable-a".to_owned()));
        assert_eq!(make.spelled(&toggles[1]), Ok("no-a".to_owned()));
        assert_eq!(make.spelled(&toggles[4]), Ok("--a=v".to_owned()));
        assert!(make.spelled(&toggles[2]).is_err());
    }

    /// Requirement: a build is exactly one kind, and its switches are each
    /// one toggle its kind spells, cited (decision 0282, S3; decision
    /// 0300). Technique: equivalence partitioning of malformed input.
    /// Oracle: the shapes' rules.
    #[test]
    fn a_build_is_one_kind_whose_switches_are_each_one_cited_toggle_it_spells() {
        for (text, says) in [
            ("{}\n", "exactly one"),
            ("autotools: {}\nmeson: {}\n", "exactly one"),
            (
                "cargo:\n  directory: x\n  switches:\n    - disable: gz\n      verified_in: [a:1]\n      \
                 reason: {row: M24.2}\n",
                "disables only",
            ),
            (
                "meson:\n  switches:\n    - with: a\n      verified_in: [a:1]\n      reason: {row: \
                 M24.2}\n",
                "no switch a meson build",
            ),
        ] {
            let refused = build(text).expect_err(text);
            assert!(
                refused.to_string().contains(says),
                "{text}: {}",
                atomos_error::said(&refused)
            );
        }
        let switch = |text: &str| atomos_yaml::read::<Written>(text);
        for (text, says) in [
            ("enable: a\ndisable: b\nverified_in: [a:1]\n", "exactly one"),
            ("verified_in: [a:1]\n", "exactly one"),
            ("enable: a\nverified_in: []\n", "says nowhere"),
            (
                "enable: a\nvalue: b\nverified_in: [a:1]\n",
                "takes no value",
            ),
            ("set: a\nverified_in: [a:1]\n", "names no value"),
        ] {
            let text = format!("{text}reason: {{row: M24.2}}\n");
            let refused = switch(&text).expect_err(&text);
            assert!(
                refused.to_string().contains(says),
                "{text}: {}",
                atomos_error::said(&refused)
            );
        }
        let read = switch(
            "with: a\nvalue: b\nverified_in: [configure.ac:1]\nreason: {decision: \"0261\"}\n",
        )
        .expect("with");
        assert_eq!(read.toggle, Toggle::With(word("a"), Some(word("b"))));
    }

    /// Requirement: every switch states its reason, so that a builder's
    /// choice is told from a decision; a switch without one does not parse
    /// (brief recipeeffective, item 1). Technique: construction -- the
    /// switch's one constructor -- shown by the missing field and by each
    /// kind of reason. Oracle: item 1's rule.
    #[test]
    fn a_switch_without_its_reason_is_refused() {
        let switch = |text: &str| atomos_yaml::read::<Written>(text);
        let refused = switch("enable: a\nverified_in: [a:1]\n").expect_err("no reason");
        assert!(
            atomos_error::said(&refused).contains("line 1, column 1: missing field `reason`"),
            "{}",
            atomos_error::said(&refused)
        );
        let read =
            switch("enable: a\nverified_in: [a:1]\nreason: {upstream: [b:2]}\n").expect("a reason");
        assert_eq!(read.reason.at("v1"), "upstream b:2@v1");
        assert!(read.toggle.turns_on() && read.symbol.is_none());
        let off = switch("without: a\nverified_in: [a:1]\nreason: {row: M24.2}\n").expect("off");
        assert!(!off.toggle.turns_on());
        // Read with its build, a switch is what it was written as, spelled
        // by its kind.
        let built = build(
            "cmake:\n  switches:\n    - disable: a\n      verified_in: [a:1]\n      reason: {row: \
             M24.2}\n",
        )
        .expect("a build");
        let switch = &built.switches()[0];
        assert_eq!(switch.toggle(), &Toggle::Disable(word("a")));
        assert_eq!(switch.spelled(), "-Da=OFF");
        assert_eq!(switch.reason().at("v1"), "row M24.2");
        assert_eq!(switch.verified_in().iter().count(), 1);
        assert!(!switch.turns_on());
    }

    /// Requirement: an autotools switch names what of `config.log` it
    /// decides -- an automake conditional or a `config.h` definition -- or
    /// why its package records none, and no other kind's switch names one
    /// (brief recipeeffective, item 2: "the define each switch decides
    /// named and read back"). Technique: decision table over the build's
    /// kind and the symbol's presence and form. Oracle: item 2's rule.
    #[test]
    fn an_autotools_switch_names_what_of_config_log_it_decides() {
        let reason = "      reason: {row: M24.2}\n";
        let autotools = |symbol: &str| {
            build(&format!(
                "autotools:\n  switches:\n    - enable: a\n      verified_in: [a:1]\n{reason}{symbol}"
            ))
        };
        let held = |symbol: &str| {
            autotools(symbol).expect("a build").switches()[0]
                .held()
                .map(|requested| requested.said(Format::Autoconf))
                .map_err(Clone::clone)
        };
        assert_eq!(
            held("      conditional: BUILD_A\n"),
            Ok("conditional BUILD_A true".to_owned())
        );
        assert_eq!(
            held("      define: HAVE_A\n"),
            Ok("define HAVE_A 1".to_owned())
        );
        assert_eq!(
            held("      summary: Systemd support\n"),
            Ok("summary Systemd support yes".to_owned())
        );
        for (symbol, says) in [
            ("", "an autotools switch names what of config.log"),
            ("      summary: \" a\"\n", "no label"),
            ("      summary: \"a: b\"\n", "no label"),
            ("      summary: \"\"\n", "no label"),
            ("      summary: a\n      define: HAVE_A\n", "at most one"),
            (
                "      conditional: BUILD_A\n      define: HAVE_A\n",
                "at most one",
            ),
        ] {
            let refused = autotools(symbol).expect_err(symbol);
            assert!(
                atomos_error::said(&refused).contains(says),
                "{symbol}: {}",
                atomos_error::said(&refused)
            );
        }
        let refused = build(&format!(
            "meson:\n  switches:\n    - enable: a\n      verified_in: [a:1]\n{reason}      \
             conditional: BUILD_A\n"
        ))
        .expect_err("a meson switch with a symbol");
        assert!(
            atomos_error::said(&refused).contains("only an autotools switch"),
            "{}",
            atomos_error::said(&refused)
        );
        let refused = build(&format!(
            "autotools:\n  switches:\n    - set: a\n      value: b\n      verified_in: [a:1]\n\
             {reason}      define: HAVE_A\n"
        ))
        .expect_err("a valued switch with a define");
        assert!(
            atomos_error::said(&refused).contains("not a value"),
            "{}",
            atomos_error::said(&refused)
        );
        // A summary line says on or off, never the value a switch gives.
        let refused = build(&format!(
            "autotools:\n  switches:\n    - with: a\n      value: /b\n      verified_in: [a:1]\n\
             {reason}      summary: A\n"
        ))
        .expect_err("a valued switch held to a summary line");
        assert!(
            atomos_error::said(&refused).contains("holds no form of an autotools switch that sets"),
            "{}",
            atomos_error::said(&refused)
        );
    }

    /// Requirement: a meson recipe sets no `auto_features` of its own:
    /// every meson plan sets `-Dauto_features=disabled` itself and holds
    /// it, so that no feature is the build host's and one a recipe wants
    /// is a switch of its own (brief recipeeffective, item 2; review of
    /// fix round 1, finding 7). Technique: construction -- a meson switch
    /// on it refused where it is read, whichever value it asks. Oracle:
    /// meson's built-in option, "override value of all 'auto' features".
    #[test]
    fn a_meson_recipe_sets_no_auto_features_of_its_own() {
        let reason = "      verified_in: [meson_options.txt:1]\n      reason: {row: M24.2}\n";
        for toggle in [
            "enable: auto_features",
            "disable: auto_features",
            "set: auto_features\n      value: enabled",
        ] {
            let refused =
                build(&format!("meson:\n  switches:\n    - {toggle}\n{reason}")).expect_err(toggle);
            assert!(
                atomos_error::said(&refused).contains(
                    "auto_features: every meson build is configured with -Dauto_features=disabled"
                ),
                "{toggle}: {}",
                atomos_error::said(&refused)
            );
        }
        // Another kind's option of that name is its own.
        build(&format!(
            "cmake:\n  switches:\n    - enable: auto_features\n{reason}"
        ))
        .expect("a cmake option of that name");
    }

    /// Requirement: a Go build says once whether it builds with cgo -- Go's
    /// own default is whether the build host has a C compiler -- builds a
    /// program at least, gives each tag and each variable once, names each
    /// variable as `importpath.name`, and adds to its cgo's C compile only
    /// definitions, and only where it compiles C (the profile's flags are
    /// the plan's, docs/build/recipes.md, "The build profile"). Technique:
    /// equivalence partitioning of malformed builds, by the one
    /// constructor. Oracle: the `go/build` package's documentation
    /// ("Build Constraints": `cgo` is satisfied where `CGO_ENABLED=1`) and
    /// the module's rules.
    #[test]
    fn a_go_build_says_its_cgo_once_and_each_of_its_parts_once() {
        for (programs, more, switches, says) in [
            (
                GO_PROGRAM,
                "",
                &["enable: netgo"][..],
                "says once whether it builds with cgo",
            ),
            (
                GO_PROGRAM,
                "",
                &["enable: cgo", "disable: cgo"][..],
                "says once whether it builds with cgo",
            ),
            (
                GO_PROGRAM,
                "",
                &["enable: cgo", "enable: a", "enable: a"][..],
                "a: a go build gives",
            ),
            (
                GO_PROGRAM,
                "",
                &[
                    "disable: cgo",
                    "set: a.b\n      value: c",
                    "set: a.b\n      value: d",
                ][..],
                "a.b: a go build gives",
            ),
            (
                GO_PROGRAM,
                "",
                &["set: cgo\n      value: \"1\""][..],
                "says once whether it builds with cgo",
            ),
            (
                GO_PROGRAM,
                "",
                &["disable: cgo", "set: a\n      value: c"][..],
                "a: a string a go build's link sets",
            ),
            (
                GO_PROGRAM,
                "",
                &["disable: cgo", "set: .b\n      value: c"][..],
                ".b: a string",
            ),
            (
                GO_PROGRAM,
                "",
                &["disable: cgo", "set: a=b.c\n      value: c"][..],
                "a=b.c: a string",
            ),
            (
                GO_PROGRAM,
                "",
                &["disable: cgo", "set: a.1b\n      value: c"][..],
                "a.1b: a string",
            ),
            (
                "  programs: []\n",
                "",
                &["enable: cgo"][..],
                "builds one program at least",
            ),
            (
                GO_PROGRAM,
                GO_DEFINITIONS,
                &["disable: cgo"][..],
                "without cgo compiles no C",
            ),
            (
                GO_PROGRAM,
                "  definitions:\n    definitions: [-O3]\n    verified_in: [Makefile:3]\n",
                &["enable: cgo"][..],
                "-O3: what a go build adds",
            ),
            (
                GO_PROGRAM,
                "  definitions:\n    definitions: [-D1A]\n    verified_in: [Makefile:3]\n",
                &["enable: cgo"][..],
                "-D1A: what a go build adds",
            ),
            (
                GO_PROGRAM,
                "  definitions:\n    definitions: []\n    verified_in: [Makefile:3]\n",
                &["enable: cgo"][..],
                "what a go build adds",
            ),
        ] {
            let refused = go_with(programs, more, switches).expect_err(says);
            assert!(
                atomos_error::said(&refused).contains(says),
                "{says}: {}",
                atomos_error::said(&refused)
            );
        }
    }

    /// Requirement: a Go build names each program once, as the file its
    /// build makes in `bin` -- no slash, not `.` or `..` -- since the plan
    /// builds, captures and installs each by that name (second
    /// self-review, finding 6). Technique: equivalence partitioning of
    /// names. Oracle: the plan's `bin/<name>` and `go-symbols-<name>`.
    #[test]
    fn a_go_build_names_each_program_once_as_a_file_of_bin() {
        for (programs, says) in [
            (
                "  programs:\n    - package: ./a\n      name: bin/a\n      verified_in: [Makefile:1]\n",
                "bin/a: a go build's program",
            ),
            (
                "  programs:\n    - package: ./a\n      name: ..\n      verified_in: [Makefile:1]\n",
                "..: a go build's program",
            ),
            (
                "  programs:\n    - package: ./a\n      name: a\n      verified_in: [Makefile:1]\n    \
                 - package: ./b\n      name: a\n      verified_in: [Makefile:1]\n",
                "a: a go build's program",
            ),
        ] {
            let refused = go_with(programs, "", &["enable: cgo"]).expect_err(says);
            assert!(
                atomos_error::said(&refused).contains(says),
                "{says}: {}",
                atomos_error::said(&refused)
            );
        }
    }

    /// Requirement: what a build is given as a path inside the release --
    /// a Go program's package, an embedded directory's `from` and `into`,
    /// a Go or cargo build's directory -- neither leaves the release nor is
    /// read as an option of the build: `go build` reads a package
    /// `-toolexec=/x` after `-o` as its flag, past the profile's `GO_FLAGS`,
    /// and `cp -R` writes an `into` of `../../destination` outside the module
    /// (k3srecipe review, finding 4). Technique: a breaker row for each
    /// field. Oracle: [`ReleasePath`]'s grammar.
    #[test]
    fn every_path_a_build_is_given_stays_inside_the_release() {
        let program = |package: &str| {
            format!(
                "  programs:\n    - package: {package}\n      name: a\n      verified_in: [Makefile:1]\n"
            )
        };
        let embedded = |from: &str, into: &str| {
            format!(
                "  embedded:\n    - from: {from}\n      into: {into}\n      verified_in: [Makefile:1]\n"
            )
        };
        for (programs, more, says) in [
            (
                program("-toolexec=/x"),
                String::new(),
                "\"-toolexec=/x\" is no path inside",
            ),
            (program("../a"), String::new(), "\"../a\" is no path inside"),
            (program("/a"), String::new(), "\"/a\" is no path inside"),
            // A package of another module, or named as one, is no
            // directory of the main module.
            (
                program("k8s.io/kubernetes/cmd/kubelet"),
                String::new(),
                "k8s.io/kubernetes/cmd/kubelet: a go build's program is a main package of its own",
            ),
            (
                program("cmd/a"),
                String::new(),
                "cmd/a: a go build's program",
            ),
            // A pattern of packages is no one directory.
            (
                program("./cmd/..."),
                String::new(),
                "./cmd/...: a go build's program",
            ),
            (
                program("./a"),
                embedded("manifests", "../../destination"),
                "\"../../destination\" is no path inside",
            ),
            (
                program("./a"),
                embedded("/etc", "pkg/embed"),
                "\"/etc\" is no path inside",
            ),
            (
                program("./a"),
                "  directory: ../src\n".to_owned(),
                "\"../src\" is no path inside",
            ),
        ] {
            let refused = go_with(&programs, &more, &["enable: cgo"]).expect_err(says);
            assert!(
                atomos_error::said(&refused).contains(says),
                "{says}: {}",
                atomos_error::said(&refused)
            );
        }
        let built = go_with(
            &program("./a"),
            &embedded("manifests", "pkg/embed"),
            &["enable: cgo"],
        )
        .expect("a go build");
        let Build::Go(go) = &built else {
            panic!("a go build");
        };
        assert_eq!(
            (
                go.embedded()[0].from.as_str(),
                go.embedded()[0].into.as_str()
            ),
            ("manifests", "pkg/embed")
        );
        let cargo = build("cargo:\n  directory: ../x\n").expect_err("a cargo directory outside");
        assert!(
            atomos_error::said(&cargo).contains("\"../x\" is no path inside"),
            "{}",
            atomos_error::said(&cargo)
        );
    }

    /// Requirement: a `set` writes its value, or takes it from the release
    /// -- its tag, its commit or the first digits of it, its date -- one
    /// way, and a Go `set` that is a module's version or replacement says
    /// which, held to that module in Go's record of the build as well
    /// (k3srecipe review, finding 2). Technique: equivalence partitioning
    /// of the ways a value is given, with boundary values of `digits`.
    /// Oracle: the module's rules.
    #[test]
    fn a_set_writes_its_value_or_takes_it_from_the_release_one_way() {
        for (switches, says) in [
            (
                &[
                    "disable: cgo",
                    "set: a.b\n      value: c\n      release: tag",
                ][..],
                "a.b: a set takes its value one way",
            ),
            (
                &[
                    "disable: cgo",
                    "set: a.b\n      release: tag\n      digits: 8",
                ][..],
                "a.b: a set takes its value one way",
            ),
            (
                &[
                    "disable: cgo",
                    "set: a.b\n      release: commit\n      digits: 0",
                ][..],
                "a.b: a set takes its value one way",
            ),
            (
                &[
                    "disable: cgo",
                    "set: a.b\n      release: commit\n      digits: 41",
                ][..],
                "a.b: a set takes its value one way",
            ),
            (
                &["disable: cgo", "set: a.b\n      value: c\n      digits: 8"][..],
                "a.b: a set takes its value one way",
            ),
            (
                &["disable: cgo", "enable: a\n      release: tag"][..],
                "a: a set takes its value one way",
            ),
            (
                &["disable: cgo", "set: a.b\n      release: version"][..],
                "a.b: a set takes its value one way",
            ),
            (
                &[
                    "disable: cgo",
                    "set: a.b\n      release: tag\n      module: {version: m}",
                ][..],
                "a.b: a module's version or replacement",
            ),
            (
                &["disable: cgo", "enable: a\n      module: {version: m}"][..],
                "a: a module's version or replacement",
            ),
        ] {
            let refused = go_with(GO_PROGRAM, "", switches).expect_err(says);
            assert!(
                atomos_error::said(&refused).contains(says),
                "{says}: {}",
                atomos_error::said(&refused)
            );
        }
    }

    /// Requirement: a value taken from the release is the recipe's tag, or
    /// its source's commit -- whole, or its first digits -- or date, and a
    /// part the recipe does not say is refused; a Go string that is a
    /// module's version or replacement is held to that module as well
    /// (k3srecipe review, finding 2). Technique: example of each part,
    /// derived from a release given. Oracle: k3s's `scripts/build:23-35`
    /// (`${COMMIT:0:8}`) and the module's rules.
    #[test]
    fn a_value_from_the_release_is_its_tag_commit_or_date() {
        // Only a Go build's record holds the modules it took.
        let meson = build(
            "meson:\n  switches:\n    - set: a\n      value: b\n      module: {version: m}\n      \
             verified_in: [meson.build:1]\n      reason: {row: M24.74}\n",
        )
        .expect_err("a module of a meson build");
        assert!(
            atomos_error::said(&meson).contains("a: a module's version or replacement"),
            "{}",
            atomos_error::said(&meson)
        );
        let mut built = go_with(
            GO_PROGRAM,
            "",
            &[
                "disable: cgo",
                "set: a.Version\n      release: tag",
                "set: a.Commit\n      release: commit\n      digits: 8",
                "set: a.Full\n      release: commit",
                "set: a.Date\n      release: date",
                "set: a.Module\n      value: v1.2.0-a1\n      module: {version: ex.com/m}",
                "set: a.Package\n      value: ex.com/n\n      module: {replacement: ex.com/m}",
            ],
        )
        .expect("a go build");
        let derived: Vec<Option<String>> = built
            .switches()
            .iter()
            .map(|switch| switch.derived().map(|derived| derived.to_string()))
            .collect();
        assert_eq!(
            derived,
            [
                None,
                Some("the release's tag".to_owned()),
                Some("the first 8 digits of the release's commit".to_owned()),
                Some("the release's commit".to_owned()),
                Some("the release's date".to_owned()),
                None,
                None,
            ]
        );
        let tag = word("v1.37.4+k3s1");
        let commit = crate::value::GitObject::try_from(
            "7543011913203918f19d4049d8cc58ab42d67605".to_owned(),
        )
        .expect("a commit");
        let date =
            crate::value::Timestamp::try_from("2026-12-10T20:42:59Z".to_owned()).expect("a date");
        // A part the recipe does not say is refused, naming it.
        let mut without = built.clone();
        let underived = without
            .derive(&super::Release {
                tag: &tag,
                commit: None,
                date: Some(&date),
            })
            .expect_err("no commit");
        assert_eq!(
            underived.to_string(),
            "set: a.Commit takes the release's commit, which its recipe's source does not name"
        );
        built
            .derive(&super::Release {
                tag: &tag,
                commit: Some(&commit),
                date: Some(&date),
            })
            .expect("every part said");
        let spelled: Vec<&str> = built.switches().iter().map(Switch::spelled).collect();
        assert_eq!(
            spelled,
            [
                "CGO_ENABLED=0",
                "-X a.Version=v1.37.4+k3s1",
                "-X a.Commit=75430119",
                "-X a.Full=7543011913203918f19d4049d8cc58ab42d67605",
                "-X a.Date=2026-12-10T20:42:59Z",
                "-X a.Module=v1.2.0-a1",
                "-X a.Package=ex.com/n",
            ]
        );
        let modules: Vec<String> = built
            .switches()
            .iter()
            .filter_map(|switch| switch.module().map(|requested| requested.said(Format::Go)))
            .collect();
        assert_eq!(
            modules,
            ["module ex.com/m v1.2.0-a1", "replacement ex.com/m ex.com/n"]
        );
    }

    /// Requirement: a Go build said well holds its parts as said -- its
    /// directory, programs, definitions and whether it builds with cgo --
    /// and its switches are held by Go's record under the names Go writes
    /// there (brief k3srecipe, item 2). Technique: example, with cgo and
    /// without. Oracle: the go command's record (`go version -m`).
    #[test]
    fn a_go_build_said_well_holds_its_parts() {
        let built = go_with(
            GO_PROGRAM,
            &format!("  directory: src\n{GO_DEFINITIONS}"),
            &["enable: cgo", "enable: a", "set: a.b\n      value: c"],
        )
        .expect("a go build");
        let super::Build::Go(go) = &built else {
            panic!("a go build");
        };
        assert!(go.cgo());
        assert_eq!(go.directory().map(super::ReleasePath::as_str), Some("src"));
        assert_eq!(go.programs()[0].name.as_str(), "a");
        assert_eq!(go.embedded(), []);
        assert_eq!(
            go.definitions()
                .map(|definitions| definitions.definitions.len()),
            Some(1)
        );
        assert_eq!(built.kind(), "go");
        assert_eq!(built.language(), crate::profile::Language::Go);
        let held: Vec<String> = built
            .switches()
            .iter()
            .map(|switch| {
                switch
                    .held()
                    .map(|requested| requested.said(Format::Go))
                    .expect("held")
            })
            .collect();
        assert_eq!(held, ["CGO_ENABLED 1", "tag a enabled", "-X a.b c"]);
        let without = build(GO).expect("a go build");
        let super::Build::Go(go) = &without else {
            panic!("a go build");
        };
        assert!(!go.cgo() && go.directory().is_none());
        assert_eq!(
            without.switches()[0]
                .held()
                .map(|requested| requested.said(Format::Go)),
            Ok("CGO_ENABLED 0".to_owned())
        );
    }

    /// Requirement: a recipe declares its check, or none with a reason;
    /// neither does not parse (debianexit's addendum, item 2). Technique:
    /// construction. Oracle: the addendum's rule.
    #[test]
    fn a_check_is_a_command_or_none_with_its_reason() {
        let check = |text: &str| atomos_yaml::read::<Check>(text);
        assert_eq!(
            check("command: [make, test]\n")
                .expect("a command")
                .to_string(),
            "make test"
        );
        assert_eq!(
            check("none: \"its suite needs the network\"\n")
                .expect("none")
                .to_string(),
            "none: its suite needs the network"
        );
        for refused in [
            "{}\n",
            "command: []\n",
            "none: \" \"\n",
            "command: [make]\nnone: x\n",
            "command: [make]\ngo: {packages: ./...}\n",
            "go: {packages: ./...}\nnone: x\n",
        ] {
            assert!(check(refused).is_err(), "{refused}");
        }
    }

    /// Requirement: a Go build's tests are of every package a pattern of
    /// its directory names but those excepted, each excepted once, by its
    /// import path, with its reason -- so that a package the release adds
    /// later is tested by itself (the coordinator's ruling on M24.74, item
    /// 5) -- and said so that each reason reads back whole, whatever it
    /// holds. Technique: equivalence partitioning of the pattern (its
    /// directory, below it, outside it, absolute, a pattern inside it) and of
    /// an exception (well-formed, relative, a pattern, twice, without a
    /// reason, of a pattern of one package). Oracle: `go help packages` -- a
    /// relative pattern begins with `.`, and `...` is its wildcard; `go test`
    /// given no package tests its directory's own -- and the ruling.
    #[test]
    fn go_s_tests_are_of_every_package_a_pattern_names_but_those_excepted() {
        let check = |text: &str| atomos_yaml::read::<Check>(text);
        for (text, said) in [
            ("go: {packages: .}\n", "go test ."),
            ("go: {packages: ./...}\n", "go test ./..."),
            ("go: {packages: ./pkg}\n", "go test ./pkg"),
            (
                "go:\n  packages: ./pkg/...\n  except:\n    - {package: example.org/m/pkg/a, \
                 reason: \"needs a network; and b: root\"}\n    - {package: \
                 example.org/m/pkg/b, reason: \"needs \\\"root\\\"\"}\n",
                "go test ./pkg/..., but example.org/m/pkg/a \"needs a network; and b: root\", \
                 example.org/m/pkg/b \"needs \\\"root\\\"\"",
            ),
        ] {
            let read = check(text).expect(text);
            assert_eq!(read.to_string(), said);
        }
        let Ok(Check::Go(tests)) = check(
            "go:\n  packages: ./pkg/...\n  except:\n    - {package: example.org/m/pkg/a, \
             reason: r}\n",
        ) else {
            panic!("go's tests");
        };
        assert_eq!(tests.packages.as_str(), "./pkg/...");
        assert_eq!(tests.except[0].package.as_str(), "example.org/m/pkg/a");
        assert_eq!(tests.except[0].reason, "r");
        for (text, named) in [
            ("go: {packages: pkg/...}\n", "pkg/..."),
            ("go: {packages: ./pkg/.../a}\n", "./pkg/.../a"),
            ("go: {packages: ...}\n", "..."),
            ("go: {packages: ./...a}\n", "./...a"),
        ] {
            let refused = atomos_error::said(&check(text).expect_err(text));
            assert!(
                refused.contains(&format!("{named}: go's tests are of the packages")),
                "{refused}"
            );
        }
        for (except, named) in [
            ("[{package: ./pkg/a, reason: r}]", "./pkg/a"),
            (
                "[{package: example.org/m/..., reason: r}]",
                "example.org/m/...",
            ),
            (
                "[{package: example.org/m/a, reason: \" \"}]",
                "example.org/m/a",
            ),
            (
                "[{package: example.org/m/a, reason: r}, {package: example.org/m/a, reason: s}]",
                "example.org/m/a",
            ),
        ] {
            let text = format!("go:\n  packages: ./...\n  except: {except}\n");
            let refused = atomos_error::said(&check(&text).expect_err(&text));
            assert!(
                refused.contains(&format!("{named}: a package go's tests leave out")),
                "{refused}"
            );
        }
        // A pattern of one package has none to leave out: were it left
        // out, go test would be given no package and test its directory's.
        for packages in [".", "./pkg"] {
            let text = format!(
                "go:\n  packages: {packages}\n  except: [{{package: example.org/m/pkg, reason: r}}]\n"
            );
            let refused = atomos_error::said(&check(&text).expect_err(&text));
            assert!(
                refused.contains(
                    "example.org/m/pkg: a package go's tests leave out is one of \
                                  those a pattern with /... names"
                ),
                "{refused}"
            );
        }
        for refused in [
            "go: {packages: /pkg}\n",
            "go: {packages: ../pkg}\n",
            "go: {except: []}\n",
            "go: {packages: ./..., except: [{package: a}]}\n",
        ] {
            assert!(check(refused).is_err(), "{refused}");
        }
    }
}
