// SPDX-License-Identifier: Apache-2.0

//! How a recipe builds: its build system's kind, the kind the key (decision
//! 0282, S3), with the switches it sets -- each a typed value with where
//! the release's own build file says what it does -- and how the release's
//! own tests are run.
//!
//! The six kinds, and how each spells a switch:
//!
//! | Kind | `enable` | `disable` | `with` / `without` | `set` | `clear` |
//! |---|---|---|---|---|---|
//! | `autotools` | `--enable-N` | `--disable-N` | `--with-N[=V]` / `--without-N` | `--N=V` | -- |
//! | `meson` | `-DN=enabled` | `-DN=disabled` | -- | `-DN=V` | `-DN=` |
//! | `cmake` | `-DN=ON` | `-DN=OFF` | -- | `-DN=V` | `-DN=` |
//! | `make` | `enable-N` | `no-N` | -- | `--N=V` | -- |
//! | `cargo` | the feature `N` | `default` only: `--no-default-features` | -- | -- | -- |
//! | `kernel` | `CONFIG_N=y` | `# CONFIG_N is not set` | -- | `CONFIG_N=V` | -- |
//!
//! `make` is a Makefile configured by the project's own script in
//! OpenSSL's grammar (`Configure`: `enable-N`, `no-N`, `--N=V`). `clear`
//! sets a string option to nothing, where the empty string is a value the
//! project gives a meaning of its own (systemd's `dns-servers`: no
//! fallback server at all) -- a [`Word`] is never empty, so it is a kind of
//! switch, not a value. A switch a kind does not spell is refused where it
//! is written.

use std::fmt;

use serde::Deserialize;

use super::effective::{self, Named, Requested, Unheld};
use super::profile::Language;
use super::reason::Reason;
use super::value::{Citations, Sha256, Word};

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
}

/// A switch as a recipe writes it, before its build's kind spells it.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, try_from = "RawSwitch")]
struct Written {
    toggle: Toggle,
    verified_in: Citations,
    reason: Reason,
    /// For an autotools build, what of `config.log` it decides; none for
    /// every other kind, whose record names the switch itself.
    symbol: Option<Symbol>,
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
    /// A string option set to nothing.
    Clear(Word),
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
            Self::Clear(_) => "clear",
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
            | Self::Set(name, _)
            | Self::Clear(name) => name,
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
    clear: Option<Word>,
    #[serde(default)]
    value: Option<Word>,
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
    #[error("a switch is one of enable, disable, with, without, set or clear -- exactly one")]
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
    #[error("a build is one of autotools, meson, cmake, make, cargo or kernel -- exactly one")]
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
    /// None, or both, of a check's command and its reason.
    #[error("a check is a command, or none with the reason no test is run -- exactly one")]
    NotOneCheck,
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
}

impl TryFrom<RawSwitch> for Written {
    type Error = Unbuildable;

    fn try_from(raw: RawSwitch) -> Result<Self, Unbuildable> {
        let value = raw.value;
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
        if let Some(name) = raw.clear {
            toggles.push((Toggle::Clear(name), false));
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
    /// `cargo build`, with the crates its lock pins -- or, for a C library,
    /// `cargo rustc --lib --crate-type staticlib` and the library linked
    /// from that archive.
    Cargo(Cargo),
    /// The Linux kernel's Kconfig and Makefile.
    Kernel(Switches),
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
    directory: Word,
    switches: Vec<Switch>,
    crates: Vec<Crate>,
    library: Option<Library>,
}

impl Cargo {
    /// The package's directory in the release, where its `Cargo.toml` and
    /// `Cargo.lock` are.
    #[must_use]
    pub fn directory(&self) -> &Word {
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
    directory: Word,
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

/// A shared C library linked from the static archive cargo makes of the
/// package's library.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Library {
    /// The archive cargo builds, in the release profile's directory.
    pub archive: Word,
    /// The library's soname.
    pub soname: Word,
    /// The symbols' version script, in the release, where the project has
    /// one: zlib's interface versions its symbols, bzip2's does not.
    #[serde(default)]
    pub version_script: Option<Word>,
    /// Where the project's documentation says to link it so.
    pub verified_in: Citations,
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
        Ok(build)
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
        }
    }

    /// The language whose half of the profile it builds with.
    #[must_use]
    pub fn language(&self) -> Language {
        match self {
            Self::Cargo(_) => Language::Rust,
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
        };
        if named == Some(Named::Meson) && written.toggle.name().as_str() == "auto_features" {
            return Err(Unbuildable::PlanOwned(name()));
        }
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
        })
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
            (Self::Meson(_) | Self::Cmake(_), Toggle::Clear(name)) => Some(format!("-D{name}=")),
            (Self::Cmake(_), Toggle::Enable(name)) => Some(format!("-D{name}=ON")),
            (Self::Cmake(_), Toggle::Disable(name)) => Some(format!("-D{name}=OFF")),
            (Self::Make(_), Toggle::Enable(name)) => Some(format!("enable-{name}")),
            (Self::Make(_), Toggle::Disable(name)) => Some(format!("no-{name}")),
            (Self::Cargo(_), Toggle::Enable(name)) => Some(name.to_string()),
            (Self::Cargo(_), Toggle::Disable(name)) if name.as_str() == "default" => {
                Some("--no-default-features".to_owned())
            }
            (Self::Kernel(_), Toggle::Enable(name)) => Some(format!("CONFIG_{name}=y")),
            (Self::Kernel(_), Toggle::Disable(name)) => Some(format!("# CONFIG_{name} is not set")),
            (Self::Kernel(_), Toggle::Set(name, value)) => Some(format!("CONFIG_{name}={value}")),
            _ => None,
        };
        spelled.ok_or_else(|| Unbuildable::Unspelled {
            toggle: toggle.kind(),
            name: toggle.name().to_string(),
            build: self.kind(),
            why: if matches!(self, Self::Cargo(_)) {
                ": cargo enables features, and disables only the default ones"
            } else {
                ""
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
    /// Why no test is run.
    None(String),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCheck {
    #[serde(default)]
    command: Option<Vec<Word>>,
    #[serde(default)]
    none: Option<String>,
}

impl TryFrom<RawCheck> for Check {
    type Error = Unbuildable;

    fn try_from(raw: RawCheck) -> Result<Self, Unbuildable> {
        match (raw.command, raw.none) {
            (Some(command), None) if !command.is_empty() => Ok(Self::Command(command)),
            (None, Some(reason)) if !reason.trim().is_empty() => Ok(Self::None(reason)),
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
            Self::None(reason) => write!(formatter, "none: {reason}"),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{Build, Check, Toggle, Written};
    use crate::effective::Format;

    fn build(text: &str) -> Result<Build, atomos_yaml::Error> {
        atomos_yaml::read(text)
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
                    "",
                ],
            ),
            (
                "meson: {}\n",
                ["-Da=enabled", "-Da=disabled", "", "", "-Da=v", "-Da="],
            ),
            (
                "cmake: {}\n",
                ["-Da=ON", "-Da=OFF", "", "", "-Da=v", "-Da="],
            ),
            (
                "kernel: {}\n",
                [
                    "CONFIG_a=y",
                    "# CONFIG_a is not set",
                    "",
                    "",
                    "CONFIG_a=v",
                    "",
                ],
            ),
            ("cargo:\n  directory: x\n", ["a", "", "", "", "", ""]),
        ];
        let toggles = [
            Toggle::Enable(word("a")),
            Toggle::Disable(word("a")),
            Toggle::With(word("a"), None),
            Toggle::Without(word("a")),
            Toggle::Set(word("a"), word("v")),
            Toggle::Clear(word("a")),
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
        let make = "make:\n  configure: Configure\n  platform:\n    name: linux-x86_64\n    \
                    verified_in: [a:1]\n  install:\n    targets: [install_sw]\n    \
                    verified_in: [a:2]\n";
        let make = build(make).expect("make");
        assert_eq!(make.spelled(&toggles[0]), Ok("enable-a".to_owned()));
        assert_eq!(make.spelled(&toggles[1]), Ok("no-a".to_owned()));
        assert_eq!(make.spelled(&toggles[4]), Ok("--a=v".to_owned()));
        assert!(make.spelled(&toggles[2]).is_err());
        assert!(make.spelled(&toggles[5]).is_err());
    }

    /// Requirement: a string option is set to nothing by a switch of its
    /// own, `clear`, which takes no value -- a [`Word`] is never empty -- and
    /// is held to the empty value in its build's record (systemd's
    /// `dns-servers` and `sbat-distro`: no fallback DNS server, no SBAT
    /// entry read from the build host's `/etc/os-release`). Technique:
    /// equivalence partitioning -- cleared, cleared with a value, cleared
    /// beside another kind. Oracle: meson's `-DN=` (an empty string option)
    /// and the switch grammar's rule of exactly one kind.
    #[test]
    fn a_cleared_option_is_set_to_nothing_and_held_to_the_empty_value() {
        let reason = "      verified_in: [meson_options.txt:1]\n      reason: {row: M24.2}\n";
        let cleared = build(&format!("meson:\n  switches:\n    - clear: a\n{reason}"))
            .expect("a cleared option");
        let [switch] = cleared.switches() else {
            panic!("one switch")
        };
        assert_eq!(switch.toggle(), &Toggle::Clear(word("a")));
        assert_eq!(switch.toggle().kind(), "clear");
        assert!(!switch.turns_on());
        assert_eq!(switch.spelled(), "-Da=");
        let held = switch.held().expect("held");
        assert_eq!((held.key.as_str(), held.value.as_deref()), ("a", Some("")));
        assert_eq!(held.said(Format::Meson), "a ''");
        for (text, says) in [
            (
                format!("meson:\n  switches:\n    - clear: a\n      value: v\n{reason}"),
                "clear: a takes no value",
            ),
            (
                format!(
                    "meson:\n  switches:\n    - clear: a\n      set: a\n      value: v\n{reason}"
                ),
                "exactly one",
            ),
            (
                format!("autotools:\n  switches:\n    - clear: a\n      conditional: A\n{reason}"),
                "clear: a is no switch a autotools build spells",
            ),
        ] {
            let refused = build(&text).expect_err(&text);
            assert!(
                refused.to_string().contains(says),
                "{text}: {}",
                atomos_error::said(&refused)
            );
        }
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
        ] {
            assert!(check(refused).is_err(), "{refused}");
        }
    }
}
