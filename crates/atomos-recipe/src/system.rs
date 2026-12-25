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
//! | `autotools` | `--enable-N[=V]` | `--disable-N` | `--with-N[=V]` / `--without-N` | `--N=V` |
//! | `meson` | `-DN=enabled` | `-DN=disabled` | -- | `-DN=V` |
//! | `cmake` | `-DN=ON` | `-DN=OFF` | -- | `-DN=V` |
//! | `make` | `enable-N` | `no-N` | -- | `--N=V` |
//! | `makefile` | -- | -- | -- | `N=V` |
//! | `cargo` | the feature `N` | `default` only: `--no-default-features` | -- | -- |
//! | `kernel` | `CONFIG_N=y` | `# CONFIG_N is not set` | -- | `CONFIG_N=V` |
//!
//! `make` is a Makefile configured by the project's own script in
//! OpenSSL's grammar (`Configure`: `enable-N`, `no-N`, `--N=V`); `makefile`
//! is a Makefile configured by nothing but the variables given on make's
//! command line (zstd's, lz4's, libcap's: GNU make's own "overriding
//! variables", section 9.5 of its manual), each of its switches one
//! variable. A switch a kind does not spell is refused where it is
//! written.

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
    /// A preprocessor definition of `config.h` (`AC_DEFINE`): with the
    /// value the recipe says it is recorded with where it says one (curl's
    /// `CURL_CA_PATH` holds a quoted path; jemalloc defines its features as
    /// a space); else defined as `1` where the switch enables or uses
    /// something -- autoconf's value where it is given none, so that
    /// `#define X 0` is not taken for on -- and not defined where it
    /// disables it.
    Define(Word, Option<Recorded>),
    /// A preprocessor definition the package makes where the switch turns
    /// something off, and leaves undefined where it is on (curl's
    /// `CURL_DISABLE_FTP` for `--disable-ftp`, `configure.ac`'s
    /// `AC_DEFINE(CURL_DISABLE_FTP, 1, ...)`): defined as `1` where the
    /// switch disables or does without something -- or as the value the
    /// recipe says it is recorded with -- and not defined where it enables
    /// or uses it.
    InverseDefine(Word, Option<Recorded>),
    /// An output variable of `configure` (`AC_SUBST`) and the value the
    /// recipe says it is recorded with -- for a package that keeps a
    /// switch's result in a variable of its own and nowhere else (NSPR's
    /// `USE_64='1'`, libxcrypt's `hashes_enabled=',yescrypt,'`), and for a
    /// switch that sets a value, which a conditional or a summary line
    /// cannot hold.
    Variable(Word, Recorded),
    /// The result `configure` logged for one of its checks, by what it
    /// checks (`AC_MSG_CHECKING`, `AC_MSG_RESULT`), and the value the recipe
    /// says it is recorded with -- for what a package keeps in neither a
    /// definition nor a variable: libtool's `whether to build static
    /// libraries`, `no` for `--disable-static` (libtool.m4's
    /// `_LT_ENABLE_STATIC` result), which libtool writes into its own
    /// script and no output variable.
    Checked(Label, Recorded),
    /// A line of the summary `configure` logs last as its result
    /// (util-linux's `Python:`), by its label: `yes` where the switch
    /// enables or uses something and `no` where it disables it, as the
    /// summary is read ([`crate::effective`]) -- for a switch whose result
    /// the package keeps in no conditional or definition of its own.
    Summary(Label),
}

impl Symbol {
    /// Whether it can hold a switch that sets a value: a definition or a
    /// variable, whose value the record keeps -- not a conditional or a
    /// summary line, which say on or off, nor a definition that only says
    /// something is off.
    fn holds_a_value(&self) -> bool {
        matches!(
            self,
            Self::Define(..) | Self::Variable(..) | Self::Checked(..)
        )
    }
}

/// The value a record keeps for a switch, as the recipe says it: printable
/// ASCII and spaces, at most 256 characters, empty where the record keeps
/// an empty value -- `,yescrypt,`, `"/etc/ssl/certs"`, a space.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(try_from = "String")]
pub struct Recorded(String);

impl Recorded {
    /// The value as written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for Recorded {
    type Error = Unbuildable;

    fn try_from(text: String) -> Result<Self, Unbuildable> {
        let printable = text
            .bytes()
            .all(|byte| byte.is_ascii_graphic() || byte == b' ');
        if printable && text.len() <= 256 {
            Ok(Self(text))
        } else {
            Err(Unbuildable::Recorded(text))
        }
    }
}

/// A path within the release, relative to its top: parts apart by `/`,
/// none empty, `.` or `..`, so that a build run there, or a file written
/// there, never leaves the release -- zstd's `lib`, libcap-ng's `NEWS`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "Word")]
pub struct Subdirectory(Word);

impl TryFrom<Word> for Subdirectory {
    type Error = Unbuildable;

    fn try_from(word: Word) -> Result<Self, Unbuildable> {
        if word
            .as_str()
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
        {
            Ok(Self(word))
        } else {
            Err(Unbuildable::Subdirectory(word.to_string()))
        }
    }
}

impl fmt::Display for Subdirectory {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(formatter)
    }
}

/// What a name a recipe gives may be made of, where the name reaches a
/// command line inside an argument of the plan's (`--enable-N`, `-DN=V`,
/// `N=V`, `-Wl,-soname,N`) or as one of its own: the name its tool takes
/// there and nothing more -- so that none becomes another option (`-f`,
/// `--file`), another value (`=`), another type (`:`, `CMake`'s) or another
/// linker option (`,`, the compiler's `-Wl,`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Grammar {
    /// GNU Autoconf's feature and package names, as its option parser
    /// takes them (`[^-+._$as_cr_alnum]` is an invalid name): a letter or
    /// digit, then letters, digits, `+`, `.`, `_` and `-`.
    Autoconf,
    /// Meson's option names (its `[a-zA-Z0-9_-]`), `CMake`'s cache variables
    /// and OpenSSL's `Configure` features: a letter, digit or `_`, then
    /// letters, digits, `_` and `-`.
    Option,
    /// A Makefile's variable, as GNU make's identifiers are written: a
    /// letter or `_`, then letters, digits and `_`.
    Variable,
    /// Any switch's name, as every kind's grammar allows it -- and cargo's
    /// feature names, which are this: a letter, digit or `_`, then
    /// letters, digits, `_`, `+`, `.` and `-`. A switch is held to it at
    /// its own line, before its build's kind holds it to its own.
    Name,
    /// Kconfig's symbols: letters, digits and `_`.
    Symbol,
    /// A file's name: a letter or digit, then letters, digits, `_`, `+`,
    /// `.` and `-` (OpenSSL's `Configure` and its platform, a library's
    /// archive and soname, each part of its version script's path).
    File,
}

/// Whether a byte may stand at one place of a name.
type Byte = fn(u8) -> bool;

impl Grammar {
    /// Whether `name` is one.
    fn holds(self, name: &str) -> bool {
        let (first, rest): (Byte, Byte) = match self {
            Self::Autoconf => (
                |byte| byte.is_ascii_alphanumeric(),
                |byte| byte.is_ascii_alphanumeric() || b"+._-".contains(&byte),
            ),
            Self::Option => (
                |byte| byte.is_ascii_alphanumeric() || byte == b'_',
                |byte| byte.is_ascii_alphanumeric() || b"_-".contains(&byte),
            ),
            Self::Variable => (
                |byte| byte.is_ascii_alphabetic() || byte == b'_',
                |byte| byte.is_ascii_alphanumeric() || byte == b'_',
            ),
            Self::Name => (
                |byte| byte.is_ascii_alphanumeric() || byte == b'_',
                |byte| byte.is_ascii_alphanumeric() || b"_+.-".contains(&byte),
            ),
            Self::Symbol => (
                |byte| byte.is_ascii_alphanumeric() || byte == b'_',
                |byte| byte.is_ascii_alphanumeric() || byte == b'_',
            ),
            Self::File => (
                |byte| byte.is_ascii_alphanumeric(),
                |byte| byte.is_ascii_alphanumeric() || b"_+.-".contains(&byte),
            ),
        };
        let mut bytes = name.bytes();
        bytes.next().is_some_and(first) && bytes.all(rest)
    }

    /// The grammar, as a refusal says it.
    fn said(self) -> &'static str {
        match self {
            Self::Autoconf => "a letter or digit, then letters, digits, +, ., _ and - (autoconf's)",
            Self::Option => "a letter, digit or _, then letters, digits, _ and -",
            Self::Variable => "a letter or _, then letters, digits and _ (a make variable's)",
            Self::Name => "a letter, digit or _, then letters, digits, _, +, . and -",
            Self::Symbol => "letters, digits and _ (a Kconfig symbol's)",
            Self::File => "a letter or digit, then letters, digits, _, +, . and - (a file's)",
        }
    }

    /// `name`, held to it as `what`.
    fn held(self, name: &str, what: &'static str) -> Result<(), Unbuildable> {
        if self.holds(name) {
            Ok(())
        } else {
            Err(Unbuildable::Name {
                name: name.to_owned(),
                what,
                grammar: self.said(),
            })
        }
    }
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
    /// A feature on, with a value or none (libxcrypt's
    /// `--enable-hashes=yescrypt`).
    Enable(Word, Option<Word>),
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
            Self::Enable(..) => "enable",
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
        matches!(self, Self::Enable(..) | Self::With(..))
    }

    /// The name it switches.
    #[must_use]
    pub fn name(&self) -> &Word {
        match self {
            Self::Enable(name, _)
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
    verified_in: Citations,
    reason: Reason,
    #[serde(default)]
    conditional: Option<Word>,
    #[serde(default)]
    define: Option<Word>,
    #[serde(default)]
    inverse_define: Option<Word>,
    #[serde(default)]
    variable: Option<Word>,
    #[serde(default)]
    summary: Option<Label>,
    #[serde(default)]
    checked: Option<Label>,
    #[serde(default)]
    recorded: Option<Recorded>,
}

/// Why a build, a switch or a check as written is not one.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unbuildable {
    /// A switch of a Dickey configure held where its log keeps nothing.
    #[error(
        "{0}: Thomas Dickey's configure logs no output variables, conditionals or summary: its \
         switch is held to a define, an inverse_define or a check's result (checked)"
    )]
    DickeySymbol(String),
    /// A path of the build that is not one within the release.
    #[error(
        "{0}: a build's directory or file is one within the release, relative to its top: parts \
         apart by /, none empty, . or .."
    )]
    Subdirectory(String),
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
    #[error(
        "a build is one of autotools, meson, cmake, make, makefile, cargo or kernel -- exactly one"
    )]
    NotOneKind,
    /// A list of `configure`'s directories that is not one.
    #[error(
        "directories: configure takes prefix and libdir at least, each of prefix, libdir, \
         sysconfdir, localstatedir and runstatedir at most once"
    )]
    Directories,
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
    #[error(
        "a check is a command, a Makefile's targets with where its build file says them \
         (verified_in) and the directory they are made in where it is not the build's, or none \
         with the reason no test is run -- exactly one"
    )]
    NotOneCheck,
    /// More than one of a switch's symbols.
    #[error(
        "{0}: a switch names one of conditional, define, inverse_define, variable, checked or \
         summary -- at most one"
    )]
    NotOneSymbol(String),
    /// A value a record keeps that is not one.
    #[error("{0:?} is no value a record keeps: printable ASCII and spaces, at most 256 characters")]
    Recorded(String),
    /// A recorded value where the symbol has none, or none where it needs
    /// one.
    #[error(
        "{name}: {}",
        if *needed {
            "a variable and a check's result are held to the value the recipe says they are \
             recorded with: recorded names it"
        } else {
            "recorded is the value a define, an inverse_define, a variable or a check's result \
             keeps: a conditional and a summary line say on or off, and a switch without a symbol \
             keeps none"
        }
    )]
    RecordedSymbol {
        /// What the switch switches.
        name: String,
        /// Whether its symbol needs one.
        needed: bool,
    },
    /// A recorded value of a definition its switch does not make.
    #[error(
        "{name}: recorded is the value a definition keeps where it is made, and {}",
        if *inverse {
            "an inverse_define is not made where its switch turns something on"
        } else {
            "a define is not made where its switch turns something off"
        }
    )]
    RecordedUnmade {
        /// What the switch switches.
        name: String,
        /// Whether the symbol is an inverse define.
        inverse: bool,
    },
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
            "an autotools switch names what of config.log it decides -- a conditional, a define, \
             an inverse_define, a variable, a check's result or a line of configure's summary"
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
    /// An autotools switch that sets a value, held to a symbol that says
    /// only on or off.
    #[error(
        "{0}: a conditional, an inverse_define and a summary line each record whether something \
         is built, not a value: a switch that sets one is held to a define, a variable or a \
         check's result"
    )]
    ValuedSymbol(String),
    /// A meson switch on `auto_features`, which every meson plan sets
    /// itself.
    #[error(
        "{0}: every meson build is configured with -Dauto_features=disabled, which its plan \
         sets and holds; a feature the build takes is a switch of its own"
    )]
    PlanOwned(String),
    /// A Makefile's variable of the compiler or its flags, which the plan
    /// gives.
    #[error(
        "{0}: a Makefile is given the recipe's compiler on every make line and the profile's \
         flags in the environment by its plan -- a command-line CFLAGS would take the place of \
         what the Makefile adds -- so no switch sets them"
    )]
    CompilerOwned(String),
    /// A name of the recipe's that is not one its tool takes there.
    #[error(
        "{name}: {what} is {grammar}, so that it reaches its command line as the one name it is"
    )]
    Name {
        /// The name.
        name: String,
        /// What it names: `a makefile switch's variable`.
        what: &'static str,
        /// What it may be made of.
        grammar: &'static str,
    },
    /// A Makefile's target that make would take as something else.
    #[error(
        "{0}: a Makefile's target begins with no - and holds no =, which make would take as an \
         option or a variable"
    )]
    Target(String),
    /// A Makefile's directories that are not the line's.
    #[error(
        "directories: a Makefile names the variables it reads the line's prefix and libdir from, \
         at least, each variable once, and none relative to the prefix that is the prefix"
    )]
    MakefileDirectories,
    /// A Makefile's switch on a variable its directories name.
    #[error(
        "{0}: the Makefile reads one of the line's directories from it, which the plan gives \
         from the line's layout (directories), so no switch sets it"
    )]
    LayoutOwned(String),
    /// A list of a Makefile's targets that names none.
    #[error(
        "a list of a Makefile's targets names at least one: none would make its default goal \
         instead"
    )]
    NoTargets,
}

impl TryFrom<RawSwitch> for Written {
    type Error = Unbuildable;

    fn try_from(raw: RawSwitch) -> Result<Self, Unbuildable> {
        let value = raw.value;
        let valued = value.is_some();
        let mut toggles = Vec::new();
        if let Some(name) = raw.enable {
            toggles.push((Toggle::Enable(name, value.clone()), true));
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
        Grammar::Name.held(&name, "a switch's name")?;
        let recorded = raw.recorded;
        let unrecorded = |needed: bool| Unbuildable::RecordedSymbol {
            name: name.clone(),
            needed,
        };
        let symbols: Vec<Symbol> = [
            raw.conditional.map(Symbol::Conditional),
            raw.define
                .map(|define| Symbol::Define(define, recorded.clone())),
            raw.inverse_define
                .map(|define| Symbol::InverseDefine(define, recorded.clone())),
            raw.variable
                .map(|variable| {
                    recorded
                        .clone()
                        .map(|value| Symbol::Variable(variable, value))
                        .ok_or_else(|| unrecorded(true))
                })
                .transpose()?,
            raw.summary.map(Symbol::Summary),
            raw.checked
                .map(|checked| {
                    recorded
                        .clone()
                        .map(|value| Symbol::Checked(checked, value))
                        .ok_or_else(|| unrecorded(true))
                })
                .transpose()?,
        ]
        .into_iter()
        .flatten()
        .collect();
        let symbol = match <[Symbol; 1]>::try_from(symbols) {
            Ok([symbol]) => Some(symbol),
            Err(symbols) if symbols.is_empty() => None,
            Err(_) => return Err(Unbuildable::NotOneSymbol(name.clone())),
        };
        let keeps_a_value = matches!(
            symbol,
            Some(
                Symbol::Define(..)
                    | Symbol::InverseDefine(..)
                    | Symbol::Variable(..)
                    | Symbol::Checked(..)
            )
        );
        if recorded.is_some() && !keeps_a_value {
            return Err(unrecorded(false));
        }
        if valued
            && symbol
                .as_ref()
                .is_some_and(|symbol| !symbol.holds_a_value())
        {
            return Err(Unbuildable::ValuedSymbol(name));
        }
        unmade(&toggle, symbol.as_ref(), &name)?;
        Ok(Self {
            toggle,
            verified_in: raw.verified_in,
            reason: raw.reason,
            symbol,
        })
    }
}

/// A value recorded for a definition the switch leaves unmade -- a define
/// where it turns something off, an inverse define where it turns
/// something on -- which would be asked of nothing.
fn unmade(toggle: &Toggle, symbol: Option<&Symbol>, name: &str) -> Result<(), Unbuildable> {
    let off = matches!(toggle, Toggle::Disable(_) | Toggle::Without(_));
    let inverse = match symbol {
        Some(Symbol::Define(_, Some(_))) if off => false,
        Some(Symbol::InverseDefine(_, Some(_))) if !off => true,
        _ => return Ok(()),
    };
    Err(Unbuildable::RecordedUnmade {
        name: name.to_owned(),
        inverse,
    })
}

/// A recipe's build system, the kind the key.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, try_from = "RawBuild")]
pub enum Build {
    /// `./configure`, `make`, `make install` -- or the install targets the
    /// recipe names.
    Autotools(Autotools),
    /// `meson setup`, `meson compile`, `meson install`.
    Meson(Switches),
    /// `cmake`, `cmake --build`, `cmake --install`.
    Cmake(Switches),
    /// A Makefile configured by the project's own script.
    Make(Make),
    /// A Makefile configured by the variables on make's command line
    /// alone: `make` with its targets, `make` with its install targets.
    Makefile(Makefile),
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

/// An autotools build: which of the line's directories its `configure`
/// takes, the targets that install it, and its switches, in the order
/// passed ([`Build::switches`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Autotools {
    directories: Directories,
    builddir: Option<Builddir>,
    bootstrap: Option<Bootstrap>,
    dickey: Option<Dickey>,
    install: Option<Targets>,
    switches: Vec<Switch>,
}

impl Autotools {
    /// Where the release's `configure` says it runs itself again in a
    /// directory of its own (autoconf-archive's `AX_ENABLE_BUILDDIR`:
    /// libffi's), which the plan configures in place
    /// (`--disable-builddir`): the second run's log hides the first's.
    #[must_use]
    pub fn builddir(&self) -> Option<&Builddir> {
        self.builddir.as_ref()
    }

    /// How a release whose tag carries no `configure` makes it (libcap-ng's):
    /// by `autoreconf`, which its own bootstrap script runs.
    #[must_use]
    pub fn bootstrap(&self) -> Option<&Bootstrap> {
        self.bootstrap.as_ref()
    }

    /// Where the release says its `configure` is made by Thomas Dickey's
    /// autoconf (ncurses's), which refuses no unknown `--enable-` or
    /// `--with-` option and writes a log of its own: the plan holds the
    /// script to taking every switch asked before it runs it, and reads
    /// that log ([`crate::effective::Format::Dickey`]).
    #[must_use]
    pub fn dickey(&self) -> Option<&Dickey> {
        self.dickey.as_ref()
    }

    /// The line's directories its `configure` takes, in the order passed.
    #[must_use]
    pub fn directories(&self) -> &[Directory] {
        &self.directories.options
    }

    /// Where its script says which of them it takes; none where the recipe
    /// says nothing, and the script takes all five, as GNU Autoconf 2.70's
    /// does.
    #[must_use]
    pub fn directories_cited(&self) -> Option<&Citations> {
        self.directories.verified_in.as_ref()
    }

    /// The Makefile's targets that install what is shipped, where the
    /// recipe names them rather than `install` (jemalloc's, which leave its
    /// scripts out).
    #[must_use]
    pub fn install(&self) -> Option<&Targets> {
        self.install.as_ref()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAutotools {
    #[serde(default)]
    builddir: Option<Builddir>,
    #[serde(default)]
    bootstrap: Option<Bootstrap>,
    #[serde(default)]
    dickey: Option<Dickey>,
    #[serde(default)]
    directories: Option<Directories>,
    #[serde(default)]
    install: Option<Targets>,
    #[serde(default)]
    switches: Vec<Written>,
}

/// A `configure` that runs itself again in a directory of its own, and
/// where the release says so (`configure.ac`'s `AX_ENABLE_BUILDDIR` and the
/// macro's file).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Builddir {
    /// Where the release says it.
    pub verified_in: Citations,
}

/// How a `configure` the release's tag lacks is made: by `autoreconf
/// --force --install`, as the release's bootstrap script runs it, after
/// the files GNU automake requires and the tag lacks are written empty.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bootstrap {
    /// Where the release says it is bootstrapped so.
    pub verified_in: Citations,
    /// Files automake requires that the tag lacks (libcap-ng's `NEWS`),
    /// each written empty in the release before.
    #[serde(default)]
    pub empty: Vec<Subdirectory>,
}

/// A `configure` made by Thomas Dickey's autoconf, and where the release
/// says so.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Dickey {
    /// Where the release says it: the script's own first lines.
    pub verified_in: Citations,
}

/// One of the line's directories, as `configure` takes it
/// (`--<option>=<directory>`, [`crate::Layout`]'s).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Directory {
    /// `--prefix`: the line's prefix.
    Prefix,
    /// `--libdir`: the line's libraries.
    Libdir,
    /// `--sysconfdir`: the system's configuration.
    Sysconfdir,
    /// `--localstatedir`: the variable state.
    Localstatedir,
    /// `--runstatedir`: the runtime state, which GNU Autoconf's scripts
    /// take since 2.70 and a script made by 2.69 refuses (GMP 6.3.0's).
    Runstatedir,
}

impl Directory {
    /// Every one, in the order a plan passes them.
    pub const ALL: [Self; 5] = [
        Self::Prefix,
        Self::Libdir,
        Self::Sysconfdir,
        Self::Localstatedir,
        Self::Runstatedir,
    ];

    /// Its option's name, `libdir`.
    #[must_use]
    pub fn option(self) -> &'static str {
        match self {
            Self::Prefix => "prefix",
            Self::Libdir => "libdir",
            Self::Sysconfdir => "sysconfdir",
            Self::Localstatedir => "localstatedir",
            Self::Runstatedir => "runstatedir",
        }
    }
}

/// The line's directories a `configure` takes: all five where the recipe
/// says nothing; else those it names, where its script says them -- its
/// option parser's list of directory variables -- so that a plan passes
/// only what the script takes, read from the script and never found by
/// trying.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, try_from = "RawDirectories")]
struct Directories {
    options: Vec<Directory>,
    verified_in: Option<Citations>,
}

impl Default for Directories {
    fn default() -> Self {
        Self {
            options: Directory::ALL.to_vec(),
            verified_in: None,
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDirectories {
    takes: Vec<Directory>,
    verified_in: Citations,
}

impl TryFrom<RawDirectories> for Directories {
    type Error = Unbuildable;

    /// The directories named, each once, the prefix and the libraries'
    /// among them -- without which nothing lands in the line's layout --
    /// in the order a plan passes them.
    fn try_from(raw: RawDirectories) -> Result<Self, Unbuildable> {
        let options: Vec<Directory> = Directory::ALL
            .into_iter()
            .filter(|directory| raw.takes.contains(directory))
            .collect();
        if options.len() != raw.takes.len()
            || !options.contains(&Directory::Prefix)
            || !options.contains(&Directory::Libdir)
        {
            return Err(Unbuildable::Directories);
        }
        Ok(Self {
            options,
            verified_in: Some(raw.verified_in),
        })
    }
}

/// A Makefile configured by the variables on make's command line alone
/// (GNU make's manual, 9.5 "Overriding Variables"): zstd's, lz4's and
/// libcap's, which no script configures and which write no record of their
/// own. Each switch is a variable, given on every make line of the build
/// and held to make's own data base of the variables it read
/// ([`crate::effective::Format::MakeDatabase`]), where one the Makefile
/// overrides shows; so is each variable it reads one of the line's
/// directories from, whose value is the line's layout's. Its switches, in
/// the order passed, are [`Build::switches`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Makefile {
    directory: Option<Subdirectory>,
    directories: Vec<DirectoryVariable>,
    targets: Option<Targets>,
    install: Targets,
    switches: Vec<Switch>,
}

impl Makefile {
    /// The directory of the release whose Makefile builds what is shipped
    /// (`make --directory`: zstd's and lz4's `lib`); none for the
    /// release's top.
    #[must_use]
    pub fn directory(&self) -> Option<&Subdirectory> {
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

    /// The targets that install what is shipped.
    #[must_use]
    pub fn install(&self) -> &Targets {
        &self.install
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMakefile {
    #[serde(default)]
    directory: Option<Subdirectory>,
    directories: MakefileDirectories,
    #[serde(default)]
    targets: Option<Targets>,
    install: Targets,
    #[serde(default)]
    switches: Vec<Written>,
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

/// A Makefile's directory variables: the prefix's and the libraries'
/// among them, each variable once, a make variable's name and not the
/// compiler's, none the prefix relative to itself.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "Vec<DirectoryVariable>")]
struct MakefileDirectories(Vec<DirectoryVariable>);

impl TryFrom<Vec<DirectoryVariable>> for MakefileDirectories {
    type Error = Unbuildable;

    fn try_from(directories: Vec<DirectoryVariable>) -> Result<Self, Unbuildable> {
        let again = directories.iter().enumerate().any(|(at, directory)| {
            directories[..at]
                .iter()
                .any(|before| before.variable == directory.variable)
        });
        let names = |which: Directory| directories.iter().any(|named| named.directory == which);
        if !again && names(Directory::Prefix) && names(Directory::Libdir) {
            Ok(Self(directories))
        } else {
            Err(Unbuildable::MakefileDirectories)
        }
    }
}

/// A Makefile's variables of the compiler and its flags, which its plan
/// gives (the compiler on every make line, the flags in the environment).
const COMPILER_OWNED: [&str; 6] = ["CC", "CXX", "CFLAGS", "CXXFLAGS", "CPPFLAGS", "LDFLAGS"];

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

/// Targets of a Makefile, at least one, and where the release's build file
/// says them: an empty list would make the Makefile's default goal.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "RawTargets")]
pub struct Targets {
    /// The targets, in the order made.
    pub targets: Vec<Word>,
    /// Where the release's build file says them.
    pub verified_in: Citations,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawTargets {
    targets: Vec<Word>,
    verified_in: Citations,
}

impl TryFrom<RawTargets> for Targets {
    type Error = Unbuildable;

    fn try_from(raw: RawTargets) -> Result<Self, Unbuildable> {
        if raw.targets.is_empty() {
            return Err(Unbuildable::NoTargets);
        }
        if let Some(target) = raw
            .targets
            .iter()
            .find(|target| target.as_str().starts_with('-') || target.as_str().contains('='))
        {
            return Err(Unbuildable::Target(target.to_string()));
        }
        Ok(Self {
            targets: raw.targets,
            verified_in: raw.verified_in,
        })
    }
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
#[serde(try_from = "RawLibrary")]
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
struct RawLibrary {
    archive: Word,
    soname: Word,
    #[serde(default)]
    version_script: Option<Word>,
    verified_in: Citations,
}

impl TryFrom<RawLibrary> for Library {
    type Error = Unbuildable;

    /// Its names, each a file's -- the version script's each part of its
    /// path -- as the link takes them (`-Wl,-soname,N`,
    /// `-Wl,--version-script=P`), where a comma is another option of the
    /// linker's.
    fn try_from(raw: RawLibrary) -> Result<Self, Unbuildable> {
        Grammar::File.held(raw.archive.as_str(), "a library's archive")?;
        Grammar::File.held(raw.soname.as_str(), "a library's soname")?;
        if let Some(script) = &raw.version_script {
            for part in script.as_str().split('/') {
                Grammar::File.held(part, "a part of a library's version script")?;
            }
        }
        Ok(Self {
            archive: raw.archive,
            soname: raw.soname,
            version_script: raw.version_script,
            verified_in: raw.verified_in,
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawBuild {
    #[serde(default)]
    autotools: Option<RawAutotools>,
    #[serde(default)]
    meson: Option<RawSwitches>,
    #[serde(default)]
    cmake: Option<RawSwitches>,
    #[serde(default)]
    make: Option<RawMake>,
    #[serde(default)]
    makefile: Option<RawMakefile>,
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
            raw.autotools.map(|raw| {
                let autotools = Autotools {
                    builddir: raw.builddir,
                    bootstrap: raw.bootstrap,
                    dickey: raw.dickey,
                    directories: raw.directories.unwrap_or_default(),
                    install: raw.install,
                    switches: Vec::new(),
                };
                (Self::Autotools(autotools), raw.switches)
            }),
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
            raw.makefile.map(|raw| {
                let makefile = Makefile {
                    directory: raw.directory,
                    directories: raw.directories.0,
                    targets: raw.targets,
                    install: raw.install,
                    switches: Vec::new(),
                };
                (Self::Makefile(makefile), raw.switches)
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
        build.names()?;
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
            Self::Makefile(_) => "makefile",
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
            Self::Meson(switches) | Self::Cmake(switches) | Self::Kernel(switches) => {
                &switches.switches
            }
            Self::Autotools(autotools) => &autotools.switches,
            Self::Make(make) => &make.switches,
            Self::Makefile(makefile) => &makefile.switches,
            Self::Cargo(cargo) => &cargo.switches,
        }
    }

    fn switches_mut(&mut self) -> &mut Vec<Switch> {
        match self {
            Self::Meson(switches) | Self::Cmake(switches) | Self::Kernel(switches) => {
                &mut switches.switches
            }
            Self::Autotools(autotools) => &mut autotools.switches,
            Self::Make(make) => &mut make.switches,
            Self::Makefile(makefile) => &mut makefile.switches,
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
            Self::Makefile(_) => Some(Named::Makefile),
            Self::Cargo(_) => Some(Named::Cargo),
            Self::Kernel(_) => Some(Named::Kernel),
        };
        if named == Some(Named::Meson) && written.toggle.name().as_str() == "auto_features" {
            return Err(Unbuildable::PlanOwned(name()));
        }
        let (grammar, what) = self.grammar();
        grammar.held(written.toggle.name().as_str(), what)?;
        if named == Some(Named::Makefile)
            && COMPILER_OWNED.contains(&written.toggle.name().as_str())
        {
            return Err(Unbuildable::CompilerOwned(name()));
        }
        if let Self::Makefile(makefile) = self
            && makefile
                .directories
                .iter()
                .any(|directory| directory.variable == *written.toggle.name())
        {
            return Err(Unbuildable::LayoutOwned(name()));
        }
        if let Self::Autotools(autotools) = self
            && autotools.dickey.is_some()
            && matches!(
                written.symbol,
                Some(Symbol::Conditional(_) | Symbol::Variable(..) | Symbol::Summary(_))
            )
        {
            return Err(Unbuildable::DickeySymbol(name()));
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

    /// What a switch's name of this kind is made of, and what the name is,
    /// as a refusal says it.
    fn grammar(&self) -> (Grammar, &'static str) {
        match self {
            Self::Autotools(_) => (Grammar::Autoconf, "an autotools switch's name"),
            Self::Meson(_) => (Grammar::Option, "a meson switch's option"),
            Self::Cmake(_) => (Grammar::Option, "a cmake switch's variable"),
            Self::Make(_) => (Grammar::Option, "a make switch's feature"),
            Self::Makefile(_) => (Grammar::Variable, "a makefile switch's variable"),
            Self::Cargo(_) => (Grammar::Name, "a cargo switch's feature"),
            Self::Kernel(_) => (Grammar::Symbol, "a kernel switch's symbol"),
        }
    }

    /// The names of the build that reach a command line besides its
    /// switches' and its library's: OpenSSL's script, run from the
    /// release's top, and its platform, an argument of its own.
    fn names(&self) -> Result<(), Unbuildable> {
        if let Self::Make(make) = self {
            Grammar::File.held(make.configure.as_str(), "OpenSSL's configuring script")?;
            Grammar::File.held(make.platform.name.as_str(), "OpenSSL's platform")?;
        }
        Ok(())
    }

    /// `toggle` as this kind spells it on its command line or in its
    /// configuration.
    fn spelled(&self, toggle: &Toggle) -> Result<String, Unbuildable> {
        let spelled = match (self, toggle) {
            (Self::Autotools(_), Toggle::Enable(name, None)) => Some(format!("--enable-{name}")),
            (Self::Autotools(_), Toggle::Enable(name, Some(value))) => {
                Some(format!("--enable-{name}={value}"))
            }
            (Self::Autotools(_), Toggle::Disable(name)) => Some(format!("--disable-{name}")),
            (Self::Autotools(_), Toggle::With(name, None)) => Some(format!("--with-{name}")),
            (Self::Autotools(_), Toggle::With(name, Some(value))) => {
                Some(format!("--with-{name}={value}"))
            }
            (Self::Autotools(_), Toggle::Without(name)) => Some(format!("--without-{name}")),
            (Self::Autotools(_) | Self::Make(_), Toggle::Set(name, value)) => {
                Some(format!("--{name}={value}"))
            }
            (Self::Meson(_), Toggle::Enable(name, None)) => Some(format!("-D{name}=enabled")),
            (Self::Meson(_), Toggle::Disable(name)) => Some(format!("-D{name}=disabled")),
            (Self::Meson(_) | Self::Cmake(_), Toggle::Set(name, value)) => {
                Some(format!("-D{name}={value}"))
            }
            (Self::Cmake(_), Toggle::Enable(name, None)) => Some(format!("-D{name}=ON")),
            (Self::Cmake(_), Toggle::Disable(name)) => Some(format!("-D{name}=OFF")),
            (Self::Make(_), Toggle::Enable(name, None)) => Some(format!("enable-{name}")),
            (Self::Make(_), Toggle::Disable(name)) => Some(format!("no-{name}")),
            (Self::Cargo(_), Toggle::Enable(name, None)) => Some(name.to_string()),
            (Self::Cargo(_), Toggle::Disable(name)) if name.as_str() == "default" => {
                Some("--no-default-features".to_owned())
            }
            (Self::Kernel(_), Toggle::Enable(name, None)) => Some(format!("CONFIG_{name}=y")),
            (Self::Makefile(_), Toggle::Set(name, value)) => Some(format!("{name}={value}")),
            (Self::Kernel(_), Toggle::Disable(name)) => Some(format!("# CONFIG_{name} is not set")),
            (Self::Kernel(_), Toggle::Set(name, value)) => Some(format!("CONFIG_{name}={value}")),
            _ => None,
        };
        spelled.ok_or_else(|| Unbuildable::Unspelled {
            toggle: toggle.kind(),
            name: toggle.name().to_string(),
            build: self.kind(),
            why: match self {
                Self::Cargo(_) => ": cargo enables features, and disables only the default ones",
                Self::Makefile(_) => ": a Makefile takes variables, each a set with its value",
                _ if matches!(toggle, Toggle::Enable(_, Some(_))) => {
                    ": only configure enables a feature with a value"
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
    /// Targets of a Makefile, made after the build with the build's own
    /// compiler and variables -- a test built with other variables than
    /// the library's tests another library -- in the build's directory, or
    /// in the one of the release the recipe names (zstd's and lz4's
    /// `tests`, whose Makefiles build the library's sources again for
    /// their programs).
    Targets {
        /// Where they are made; none for the build's own directory.
        directory: Option<Subdirectory>,
        /// The targets.
        targets: Targets,
    },
    /// Why no test is run.
    None(String),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCheck {
    #[serde(default)]
    command: Option<Vec<Word>>,
    #[serde(default)]
    directory: Option<Subdirectory>,
    #[serde(default)]
    targets: Option<Vec<Word>>,
    #[serde(default)]
    verified_in: Option<Citations>,
    #[serde(default)]
    none: Option<String>,
}

impl TryFrom<RawCheck> for Check {
    type Error = Unbuildable;

    fn try_from(raw: RawCheck) -> Result<Self, Unbuildable> {
        let targets = raw.directory.is_some() || raw.targets.is_some();
        match (raw.command, raw.targets, raw.verified_in, raw.none) {
            (Some(command), None, None, None) if !command.is_empty() && !targets => {
                Ok(Self::Command(command))
            }
            (None, Some(targets), Some(verified_in), None) if !targets.is_empty() => {
                Ok(Self::Targets {
                    directory: raw.directory,
                    targets: Targets::try_from(RawTargets {
                        targets,
                        verified_in,
                    })?,
                })
            }
            (None, None, None, Some(reason)) if !reason.trim().is_empty() && !targets => {
                Ok(Self::None(reason))
            }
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
            Self::Targets { directory, targets } => {
                let words: Vec<&str> = targets.targets.iter().map(Word::as_str).collect();
                formatter.write_str("make ")?;
                if let Some(directory) = directory {
                    write!(formatter, "in {directory} ")?;
                }
                write!(formatter, "{}, with the build's variables", words.join(" "))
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
        ];
        let toggles = [
            Toggle::Enable(word("a"), None),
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
                "disable: a\nvalue: b\nverified_in: [a:1]\n",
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
             {reason}      conditional: HAVE_A\n"
        ))
        .expect_err("a valued switch with a conditional");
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
            atomos_error::said(&refused)
                .contains("a switch that sets one is held to a define, a variable"),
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

    /// A feature is enabled with a value only where its build system takes one
    /// -- configure's `--enable-N=V`, libxcrypt's `--enable-hashes=yescrypt`
    /// (D-20261213-0000-9) -- and is refused where it is written for every
    /// other kind (decision 0300; brief recipekinds, item 1: "valued
    /// switches"). Its inputs: decision table over the kind; what decides:
    /// autoconf's `AC_ARG_ENABLE` (`--enable-feature[=arg]`); meson, `CMake`,
    /// OpenSSL's `Configure`, cargo and Kconfig enable without a value.
    ///
    /// Verifies: 0300, D-20261224-0025. Technique: partition. Oracle:
    /// specification.
    #[test]
    fn a_feature_is_enabled_with_a_value_by_configure_alone() {
        let switch = "    - enable: hashes\n      value: yescrypt\n      verified_in: \
                      [configure.ac:413-439]\n      reason: {decision: D-20261213-0000-9}\n";
        let autotools = build(&format!(
            "autotools:\n  switches:\n{switch}      variable: hashes_enabled\n      recorded: \
             \",yescrypt,\"\n"
        ))
        .expect("autotools");
        assert_eq!(
            autotools.switches()[0].spelled(),
            "--enable-hashes=yescrypt"
        );
        assert!(autotools.switches()[0].turns_on());
        for kind in [
            "meson:\n",
            "cmake:\n",
            "kernel:\n",
            "cargo:\n  directory: x\n",
            "make:\n  configure: Configure\n  platform:\n    name: linux-x86_64\n    verified_in: \
             [a:1]\n  install:\n    targets: [install_sw]\n    verified_in: [a:2]\n",
        ] {
            let refused = build(&format!("{kind}  switches:\n{switch}")).expect_err(kind);
            assert!(
                atomos_error::said(&refused).contains("is no switch a"),
                "{kind}: {}",
                atomos_error::said(&refused)
            );
            // As the build is read, at its first line.
            assert_eq!(refused.location().line(), 1, "{kind}");
        }
        let refused = build(&format!("meson:\n  switches:\n{switch}")).expect_err("meson");
        assert!(
            atomos_error::said(&refused).contains("only configure enables a feature with a value"),
            "{}",
            atomos_error::said(&refused)
        );
    }

    /// An autotools switch is held to the value its record keeps -- a
    /// definition by the value the recipe says (curl's quoted path, jemalloc's
    /// space) or `1`; a definition the package makes where the switch turns
    /// something off (curl's `CURL_DISABLE_X`); an output variable by its value
    /// (NSPR's, jemalloc's, libxcrypt's) -- and a switch that sets a value is
    /// held to a definition or a variable, never to what says only on or off
    /// (brief recipekinds, item 1: "a setting recorded only as an output
    /// variable", "a define that records a disabled feature", "valued
    /// switches"). Its inputs: equivalence partitioning over the symbol, its
    /// recorded value and the switch's value; what decides: autoconf's
    /// `AC_DEFINE` (`1` where no value is given) and `AC_SUBST`, as
    /// `config.log` keeps them.
    ///
    /// Verifies: 0300, D-20261224-0025. Technique: partition. Oracle:
    /// specification.
    #[test]
    fn an_autotools_switch_is_held_to_the_value_its_record_keeps() {
        let held = |toggle: &str, symbol: &str| {
            let text = format!(
                "autotools:\n  switches:\n    - {toggle}\n      verified_in: [a:1]\n      \
                 reason: {{row: M24.2}}\n{symbol}"
            );
            build(&text).map(|built| {
                built.switches()[0]
                    .held()
                    .map(|requested| requested.said(Format::Autoconf))
                    .map_err(Clone::clone)
            })
        };
        for (toggle, symbol, said) in [
            (
                "without: ca-path",
                "      define: CURL_CA_PATH\n",
                "define CURL_CA_PATH not defined",
            ),
            (
                "with: ca-path\n      value: /etc/ssl/certs",
                "      define: CURL_CA_PATH\n      recorded: \"\\\"/etc/ssl/certs\\\"\"\n",
                "define CURL_CA_PATH \"/etc/ssl/certs\"",
            ),
            (
                "enable: stats",
                "      define: JEMALLOC_STATS\n      recorded: \" \"\n",
                "define JEMALLOC_STATS  ",
            ),
            (
                "set: build\n      value: haswell-pc-linux-gnu",
                "      define: HAVE_HOST_CPU_haswell\n",
                "define HAVE_HOST_CPU_haswell 1",
            ),
            (
                "disable: ftp",
                "      inverse_define: CURL_DISABLE_FTP\n",
                "define CURL_DISABLE_FTP 1",
            ),
            (
                "enable: ftp",
                "      inverse_define: CURL_DISABLE_FTP\n",
                "define CURL_DISABLE_FTP not defined",
            ),
            (
                "without: thing",
                "      inverse_define: NO_THING\n      recorded: \"yes\"\n",
                "define NO_THING yes",
            ),
            (
                "enable: 64bit",
                "      variable: USE_64\n      recorded: \"1\"\n",
                "variable USE_64 1",
            ),
            (
                "disable: static",
                "      variable: enable_static\n      recorded: \"no\"\n",
                "variable enable_static no",
            ),
            (
                "disable: static",
                "      checked: whether to build static libraries\n      recorded: \"no\"\n",
                "checked whether to build static libraries no",
            ),
            (
                "with: lg-page\n      value: \"12\"",
                "      variable: LG_PAGE\n      recorded: \"12\"\n",
                "variable LG_PAGE 12",
            ),
        ] {
            assert_eq!(
                held(toggle, symbol).expect(toggle),
                Ok(said.to_owned()),
                "{toggle} {symbol}"
            );
        }
    }

    /// An autotools switch's recorded value is refused where its symbol keeps
    /// none, required where it is the symbol's whole meaning, and a switch that
    /// sets a value is refused where its symbol says only on or off (brief
    /// recipekinds, item 1). Its inputs: equivalence partitioning of malformed
    /// switches; what decides: the symbols' rules, as above.
    ///
    /// Verifies: 0300, D-20261224-0025. Technique: partition. Oracle:
    /// specification.
    #[test]
    fn an_autotools_switch_s_recorded_value_is_refused_where_its_symbol_keeps_none() {
        let held = |toggle: &str, symbol: &str| {
            build(&format!(
                "autotools:\n  switches:\n    - {toggle}\n      verified_in: [a:1]\n      \
                 reason: {{row: M24.2}}\n{symbol}"
            ))
        };
        for (toggle, symbol, says) in [
            (
                "enable: a",
                "      variable: A\n",
                "a variable and a check's result are held to the value",
            ),
            (
                "enable: a",
                "      checked: whether a works\n",
                "a variable and a check's result are held to the value",
            ),
            (
                "enable: a",
                "      conditional: A\n      recorded: \"1\"\n",
                "recorded is the value a define",
            ),
            (
                "enable: a",
                "      summary: A\n      recorded: \"1\"\n",
                "recorded is the value a define",
            ),
            (
                "enable: a\n      value: b",
                "      inverse_define: A\n",
                "a switch that sets one is held to a define, a variable",
            ),
            (
                "enable: a\n      value: b",
                "      conditional: A\n",
                "a switch that sets one is held to a define, a variable",
            ),
            (
                "enable: a",
                "      variable: A\n      define: B\n      recorded: \"1\"\n",
                "at most one",
            ),
            (
                "enable: a",
                "      define: A\n      recorded: \"tab\\there\"\n",
                "no value a record keeps",
            ),
        ] {
            let refused = held(toggle, symbol).expect_err(symbol);
            assert!(
                atomos_error::said(&refused).contains(says),
                "{toggle} {symbol}: {}",
                atomos_error::said(&refused)
            );
            // At the switch's line; a value that is none, at its own.
            let line = if says == "no value a record keeps" {
                7
            } else {
                3
            };
            assert_eq!(refused.location().line(), line, "{toggle} {symbol}");
        }
        // A value recorded where no symbol keeps one: another kind's switch.
        let refused = build(
            "cmake:\n  switches:\n    - enable: a\n      verified_in: [a:1]\n      reason: {row: \
             M24.2}\n      recorded: \"1\"\n",
        )
        .expect_err("a recorded value without its symbol");
        assert!(
            atomos_error::said(&refused).contains("recorded is the value a define"),
            "{}",
            atomos_error::said(&refused)
        );
    }

    /// A plan passes `configure` only the line's directories its script takes,
    /// read from the script -- all five where the recipe says nothing, else
    /// those it names with where the script says them, the prefix and the
    /// libraries' always -- never found by trying (brief recipekinds, item 1:
    /// "GMP's refusal of `--runstatedir`"). Its inputs: equivalence
    /// partitioning of the list, and its boundary: the two it cannot lack; what
    /// decides: gNU Autoconf's option parser (2.70 added `runstatedir`) and the
    /// line's layout.
    ///
    /// Verifies: 0300, D-20261224-0025. Technique: partition, boundary. Oracle:
    /// specification.
    #[test]
    fn configure_is_given_the_directories_its_script_takes() {
        use super::Directory;
        let directories = |text: &str| {
            build(&format!("autotools:\n  directories:\n{text}")).map(|built| match built {
                Build::Autotools(autotools) => (
                    autotools.directories().to_vec(),
                    autotools.directories_cited().is_some(),
                ),
                _ => unreachable!("an autotools build"),
            })
        };
        assert_eq!(
            build("autotools: {}\n").map(|built| match built {
                Build::Autotools(autotools) => (
                    autotools.directories().to_vec(),
                    autotools.directories_cited().is_some()
                ),
                _ => unreachable!("an autotools build"),
            }),
            Ok((Directory::ALL.to_vec(), false))
        );
        assert_eq!(
            directories(
                "    takes: [localstatedir, libdir, prefix, sysconfdir]\n    verified_in: \
                 [configure:812]\n"
            ),
            Ok((
                vec![
                    Directory::Prefix,
                    Directory::Libdir,
                    Directory::Sysconfdir,
                    Directory::Localstatedir
                ],
                true
            ))
        );
        for (takes, says) in [
            ("[prefix]", "takes prefix and libdir at least"),
            ("[libdir, sysconfdir]", "takes prefix and libdir at least"),
            ("[prefix, libdir, libdir]", "at most once"),
            ("[prefix, libdir, bindir]", "expected one of prefix, libdir"),
        ] {
            let refused = directories(&format!(
                "    takes: {takes}\n    verified_in: [configure:812]\n"
            ))
            .expect_err(takes);
            assert!(
                atomos_error::said(&refused).contains(says),
                "{takes}: {}",
                atomos_error::said(&refused)
            );
            assert_eq!(refused.location().line(), 3, "{takes}");
        }
        let uncited = directories("    takes: [prefix, libdir]\n").expect_err("uncited");
        assert!(
            atomos_error::said(&uncited).contains("missing field `verified_in`"),
            "{}",
            atomos_error::said(&uncited)
        );
        assert_eq!(
            Directory::ALL.map(Directory::option),
            [
                "prefix",
                "libdir",
                "sysconfdir",
                "localstatedir",
                "runstatedir"
            ]
        );
    }

    /// A Makefile of lz4's shape -- built in `lib`, its prefix and libraries
    /// read from `PREFIX` and `LIBDIR`, a target that builds and one that
    /// installs -- with `switch` as its one switch, written at line 17.
    fn makefile(switch: &str) -> Result<Build, atomos_yaml::Error> {
        build(&format!(
            "makefile:\n  directory: lib\n  directories:\n    - variable: PREFIX\n      \
             directory: prefix\n      verified_in: [lib/Makefile:264]\n    - variable: LIBDIR\n      \
             directory: libdir\n      verified_in: [lib/Makefile:274]\n  targets:\n    targets: \
             [lib-release]\n    verified_in: [lib/Makefile:149-151]\n  install:\n    targets: \
             [install]\n    verified_in: [lib/Makefile:296-330]\n  switches:\n    - {switch}\n      \
             verified_in: [lib/Makefile:47]\n      reason: {{row: M24.18}}\n"
        ))
    }

    /// A Makefile's directory variables, `PREFIX` and `LIBDIR`: seven lines.
    const DIRECTORIES: &str = "  directories:\n    - variable: PREFIX\n      directory: prefix\n      \
                               verified_in: [a:1]\n    - variable: LIBDIR\n      directory: \
                               libdir\n      verified_in: [a:2]\n";

    /// A cargo build, without its switches.
    const CARGO: &str = "cargo:\n  directory: x\n";

    /// OpenSSL's kind of build, without its switches.
    const MAKE: &str = "make:\n  configure: Configure\n  platform:\n    name: linux-x86_64\n    \
                        verified_in: [a:1]\n  install:\n    targets: [install_sw]\n    \
                        verified_in: [a:2]\n";

    /// The line `refused` is reported at, after it says `says`.
    fn at(refused: &atomos_yaml::Error, says: &str) -> u64 {
        assert!(
            atomos_error::said(refused).contains(says),
            "{says}: {}",
            atomos_error::said(refused)
        );
        refused.location().line()
    }

    /// A Makefile configured by its variables is a kind of its own whose
    /// switches are each one variable set to its value, `N=V`, held to that
    /// variable of make's data base, and whose other toggles are refused where
    /// they are written (brief recipekinds, item 1: "a Makefile driven by
    /// variables ... with named variables, never a variable list passed as one
    /// string"). Its inputs: decision table over the toggle; what decides: gNU
    /// make's manual, 9.5 "Overriding Variables" (`make CFLAGS='-g -O'`): a
    /// variable on the command line is `N=V`.
    ///
    /// Verifies: 0300, D-20261224-0025. Technique: partition. Oracle:
    /// specification.
    #[test]
    fn a_makefile_s_switch_is_one_variable_and_its_value() {
        let built = makefile("set: BUILD_STATIC\n      value: \"no\"").expect("a variable");
        let Build::Makefile(ref inner) = built else {
            panic!("a makefile build");
        };
        assert_eq!(
            inner.directory().map(ToString::to_string).as_deref(),
            Some("lib")
        );
        assert_eq!(
            inner.targets().map(|targets| targets.targets.len()),
            Some(1)
        );
        assert_eq!(inner.install().targets.len(), 1);
        assert_eq!(built.kind(), "makefile");
        let switch = &built.switches()[0];
        assert_eq!(switch.spelled(), "BUILD_STATIC=no");
        assert_eq!(
            switch
                .held()
                .map(|requested| requested.said(Format::MakeDatabase)),
            Ok("BUILD_STATIC no".to_owned())
        );
        // What the kind does not spell, refused as the build is read: at
        // its first line.
        for toggle in ["enable: a", "disable: a", "with: a", "without: a"] {
            let refused = makefile(toggle).expect_err(toggle);
            assert_eq!(
                at(
                    &refused,
                    "a Makefile takes variables, each a set with its value"
                ),
                1,
                "{toggle}"
            );
        }
        // The compiler and its flags are the plan's, never a switch's.
        for owned in ["CC", "CXX", "CFLAGS", "CXXFLAGS", "CPPFLAGS", "LDFLAGS"] {
            let refused = makefile(&format!("set: {owned}\n      value: x")).expect_err(owned);
            assert_eq!(at(&refused, "so no switch sets them"), 1, "{owned}");
        }
        // An empty list of targets, which would make the default goal: at
        // its line.
        let refused = build(&format!(
            "makefile:\n{DIRECTORIES}  install:\n    targets: []\n    verified_in: [Makefile:1]\n"
        ))
        .expect_err("no install target");
        assert_eq!(at(&refused, "names at least one"), 10);
        // A directory leaving the release, at its line.
        for outside in ["../lib", "/lib", "lib/", "./lib", "a//b"] {
            let refused = build(&format!(
                "makefile:\n  directory: {outside}\n{DIRECTORIES}  install:\n    targets: \
                 [install]\n    verified_in: [Makefile:1]\n"
            ))
            .expect_err(outside);
            assert_eq!(at(&refused, "one within the release"), 2, "{outside}");
        }
        let refused =
            build("makefile:\n  install:\n    targets: [install]\n    verified_in: [Makefile:1]\n")
                .expect_err("no directories");
        assert!(
            atomos_error::said(&refused).contains("missing field `directories`"),
            "{}",
            atomos_error::said(&refused)
        );
    }

    /// A Makefile reads the line's directories from variables the recipe
    /// names -- absolute, or relative to the prefix as libcap's `lib` -- whose
    /// values the plan gives from the line's layout, the one source of where
    /// every build installs; a switch that sets one is refused as one of the
    /// compiler is, and so is a list without the prefix's or the libraries'
    /// variable, a variable named twice, and the prefix relative to itself,
    /// each at its line (the review of recipekinds, finding 2: "one source, as
    /// for configure"). Its inputs: equivalence partitioning of the list and
    /// of the layouts a relative directory is given in, its boundary the
    /// prefix itself; what decides: the layout, and a Makefile that joins the
    /// prefix and the relative directory (`$(lib_prefix)/$(lib)`, libcap's
    /// `Make.Rules:50`).
    ///
    /// Verifies: 0300, D-20261224-0025. Technique: partition, boundary.
    /// Oracle: specification.
    #[test]
    fn a_makefile_reads_the_line_s_directories_from_the_variables_it_names() {
        use super::Directory;
        use crate::Layout;
        use crate::line::BASE;
        let built = makefile("set: BUILD_STATIC\n      value: \"no\"").expect("a makefile");
        let Build::Makefile(ref inner) = built else {
            panic!("a makefile build");
        };
        let spelled: Vec<String> = inner
            .directories()
            .iter()
            .map(|directory| directory.spelled(&BASE.layout))
            .collect();
        assert_eq!(spelled, ["PREFIX=/usr", "LIBDIR=/usr/lib"]);
        let libcap = build(
            "makefile:\n  directories:\n    - variable: prefix\n      directory: prefix\n      \
             verified_in: [Make.Rules:32]\n    - variable: lib\n      directory: libdir\n      \
             relative: true\n      verified_in: [Make.Rules:50]\n  install:\n    targets: \
             [install-shared-cap]\n    verified_in: [libcap/Makefile:196]\n",
        )
        .expect("libcap's");
        let Build::Makefile(libcap) = libcap else {
            panic!("a makefile build");
        };
        let given: Vec<String> = libcap
            .directories()
            .iter()
            .map(|directory| directory.spelled(&BASE.layout))
            .collect();
        assert_eq!(given, ["prefix=/usr", "lib=lib"]);
        // Relative to the prefix in any layout: below it, beside it, the
        // prefix itself.
        assert_eq!(BASE.layout.relative(Directory::Libdir), "lib");
        assert_eq!(BASE.layout.relative(Directory::Sysconfdir), "../etc");
        assert_eq!(BASE.layout.relative(Directory::Prefix), ".");
        let elsewhere = Layout {
            prefix: "/opt/atomos",
            libraries: "/usr/lib",
            ..BASE.layout
        };
        assert_eq!(elsewhere.relative(Directory::Libdir), "../../usr/lib");
        let root = Layout {
            prefix: "/",
            ..BASE.layout
        };
        assert_eq!(root.relative(Directory::Libdir), "usr/lib");
        assert_eq!(
            Directory::ALL.map(|directory| BASE.layout.place(directory)),
            ["/usr", "/usr/lib", "/etc", "/var", "/run"]
        );
        // A switch on a directory variable, as the build is read.
        let refused = makefile("set: LIBDIR\n      value: /usr/lib64").expect_err("layout's");
        assert_eq!(at(&refused, "so no switch sets it"), 1);
        // Each variable at its own line; the list at its first.
        let directories = |list: &str| {
            build(&format!(
                "makefile:\n  directories:\n{list}  install:\n    targets: [install]\n    \
                 verified_in: [Makefile:1]\n"
            ))
        };
        let entry = |variable: &str, directory: &str, relative: bool| {
            format!(
                "    - variable: {variable}\n      directory: {directory}\n      relative: \
                 {relative}\n      verified_in: [Makefile:2]\n"
            )
        };
        let prefix = entry("PREFIX", "prefix", false);
        let libdir = entry("LIBDIR", "libdir", false);
        for (list, says, line) in [
            (
                format!("{prefix}{}", entry("CC", "libdir", false)),
                "so no switch sets them",
                7,
            ),
            (
                format!("{prefix}{}", entry("LIB-DIR", "libdir", false)),
                "a Makefile's directory variable is a letter or _",
                7,
            ),
            (
                format!("{}{libdir}", entry("PREFIX", "prefix", true)),
                "none relative to the prefix that is the prefix",
                3,
            ),
            (
                prefix.clone(),
                "the line's prefix and libdir from, at least",
                3,
            ),
            (
                format!("{prefix}{libdir}{}", entry("PREFIX", "sysconfdir", false)),
                "each variable once",
                3,
            ),
        ] {
            let refused = directories(&list).expect_err(&list);
            assert_eq!(at(&refused, says), line, "{list}");
        }
        directories(&format!("{prefix}{libdir}")).expect("the two");
    }

    /// A switch's name reaches its command line as the one name it is: held
    /// at its line to what any build system takes -- no option's `-`, no
    /// value's `=`, no `CMake` type's `:`, no linker option's `,` -- and then
    /// to its own kind's grammar, refused at its line, and what each tool
    /// takes passes
    /// (the review of recipekinds, finding 5: "a recipe's word must never
    /// become an option of make", and the same shape in every kind). Its
    /// inputs: equivalence partitioning by kind and by the character that
    /// would turn the name into another argument; what decides: GNU make's
    /// command line (an argument beginning with `-` an option),
    /// autoconf's option parser (`[^-+._$as_cr_alnum]`), meson's option
    /// names, `CMake`'s `-D<var>:<type>=<value>`, cargo's `--features` list
    /// and Kconfig's symbols.
    ///
    /// Verifies: 0300, D-20261224-0025. Technique: partition. Oracle:
    /// specification.
    #[test]
    fn a_switch_s_name_reaches_its_command_line_as_the_one_name_it_is() {
        let switch = |kind: &str, written: &str| {
            build(&format!(
                "{kind}  switches:\n    - {written}\n      verified_in: [a:1]\n      reason: {{row: \
                 M24.18}}\n"
            ))
        };
        // At the switch's own line: what no kind takes.
        let variables = format!(
            "makefile:\n{DIRECTORIES}  install:\n    targets: [install]\n    verified_in: [a:1]\n"
        );
        for (kind, written, line) in [
            (variables.as_str(), "set: --file\n      value: x.mk", 13),
            ("autotools:\n", "enable: x=y", 3),
            ("autotools:\n", "enable: -x", 3),
            ("meson:\n", "enable: sub:opt", 3),
            ("cmake:\n", "set: X:BOOL\n      value: ON", 3),
            (CARGO, "enable: a,b", 4),
            ("kernel:\n", "enable: A/B", 3),
        ] {
            let refused = switch(kind, written).expect_err(written);
            assert_eq!(
                at(&refused, "a switch's name is a letter, digit or _"),
                line,
                "{written}"
            );
        }
        // As the build is read: what its own kind does not take.
        for (kind, written, says) in [
            (
                "autotools:\n",
                "enable: _x",
                "an autotools switch's name is a letter or digit",
            ),
            (
                "meson:\n",
                "enable: a.b",
                "a meson switch's option is a letter, digit or _",
            ),
            (
                "cmake:\n",
                "set: A+B\n      value: ON",
                "a cmake switch's variable is a letter, digit or _",
            ),
            (
                MAKE,
                "enable: a.b",
                "a make switch's feature is a letter, digit or _",
            ),
            (
                "kernel:\n",
                "enable: A-B",
                "a kernel switch's symbol is letters, digits and _",
            ),
        ] {
            let refused = switch(kind, written).expect_err(written);
            assert_eq!(at(&refused, says), 1, "{written}");
        }
        let refused = makefile("set: A-B\n      value: x").expect_err("a make variable");
        assert_eq!(
            at(&refused, "a makefile switch's variable is a letter or _"),
            1
        );
        // What each takes passes.
        for (kind, written) in [
            ("autotools:\n", "enable: c++\n      conditional: CXX"),
            (
                "autotools:\n",
                "with: lg-page\n      value: \"12\"\n      define: LG_PAGE",
            ),
            ("meson:\n", "enable: b_lto"),
            ("cmake:\n", "set: BUILD_SHARED_LIBS\n      value: ON"),
            (MAKE, "enable: ssl3-method"),
            (CARGO, "enable: c-allocator"),
            ("kernel:\n", "enable: DEBUG_INFO_BTF"),
        ] {
            switch(kind, written).expect(written);
        }
        makefile("set: _ZSTD1\n      value: x").expect("a make variable");
    }

    /// The names of a build that reach a command line besides its switches'
    /// -- OpenSSL's script and platform, a library's archive, soname and
    /// version script, each a file's name; a Makefile's targets, in every
    /// list, beginning with no `-` and holding no `=` -- are refused at their
    /// line where they are not, and what each tool takes passes (the review
    /// of recipekinds, finding 5). Its inputs: equivalence partitioning by
    /// field and by the character that would turn the name into another
    /// argument; what decides: GNU make's command line (an argument beginning
    /// with `-` an option, one holding `=` a variable) and the compiler's
    /// `-Wl,`.
    ///
    /// Verifies: 0300, D-20261224-0025. Technique: partition. Oracle:
    /// specification.
    #[test]
    fn a_build_s_other_names_reach_their_command_line_as_the_one_name_each_is() {
        // OpenSSL's script and platform, as the build is read.
        for (from, to, says) in [
            (
                "configure: Configure",
                "configure: ../Configure",
                "OpenSSL's configuring script is a letter or digit",
            ),
            (
                "name: linux-x86_64",
                "name: -linux",
                "OpenSSL's platform is a letter or digit",
            ),
        ] {
            let refused = build(&MAKE.replace(from, to)).expect_err(to);
            assert_eq!(at(&refused, says), 1, "{to}");
        }
        // A library's names, at the library's line.
        let library = |archive: &str, soname: &str, script: &str| {
            build(&format!(
                "{CARGO}  library:\n    archive: {archive}\n    soname: {soname}\n    \
                 version_script: {script}\n    verified_in: [a:1]\n"
            ))
        };
        library("libz_rs.a", "libz.so.1", "include/zlib.map").expect("zlib-rs's");
        for (archive, soname, script, says) in [
            ("libz_rs.a", "libz.so.1,--x", "z.map", "a library's soname"),
            (
                "libz_rs.a",
                "libz.so.1",
                "a,b/z.map",
                "a library's version script",
            ),
            (
                "libz_rs.a",
                "libz.so.1",
                "../z.map",
                "a library's version script",
            ),
            ("-libz_rs.a", "libz.so.1", "z.map", "a library's archive"),
        ] {
            let refused = library(archive, soname, script).expect_err(soname);
            assert_eq!(at(&refused, says), 4, "{archive} {soname} {script}");
        }
        // A Makefile's targets, at their line, of every list: to build, to
        // install, configure's install, the check's.
        for target in ["-fx.mk", "--file=x.mk", "CC=gcc", "a=b"] {
            let refused = build(&format!(
                "makefile:\n{DIRECTORIES}  targets:\n    targets: [all, {target}]\n    \
                 verified_in: [a:1]\n  install:\n    targets: [install]\n    verified_in: [a:2]\n"
            ))
            .expect_err(target);
            assert_eq!(at(&refused, "a Makefile's target begins with no -"), 10);
            let refused = build(&format!(
                "autotools:\n  install:\n    targets: [{target}]\n    verified_in: [a:1]\n"
            ))
            .expect_err(target);
            assert_eq!(at(&refused, "a Makefile's target begins with no -"), 3);
            let refused =
                atomos_yaml::read::<Check>(&format!("targets: [{target}]\nverified_in: [a:1]\n"))
                    .expect_err(target);
            assert_eq!(at(&refused, "a Makefile's target begins with no -"), 1);
        }
    }

    /// A value recorded for a definition is the value the definition keeps
    /// where its switch makes it: refused, at the switch's line, for a define
    /// whose switch turns something off and for an inverse define whose
    /// switch turns something on, where no definition is made (the review of
    /// recipekinds, finding 6: `disable: stats`, `define: JEMALLOC_STATS`,
    /// `recorded: " "`). Its inputs: decision table over the symbol and the
    /// way the switch turns; what decides: autoconf's `AC_DEFINE` (made
    /// where the switch's branch runs) and curl's `CURL_DISABLE_X`.
    ///
    /// Verifies: 0300, D-20261224-0025. Technique: partition. Oracle:
    /// specification.
    #[test]
    fn a_recorded_value_of_a_definition_its_switch_does_not_make_is_refused() {
        let held = |toggle: &str, symbol: &str| {
            build(&format!(
                "autotools:\n  switches:\n    - {toggle}\n      verified_in: [a:1]\n      \
                 reason: {{row: M24.2}}\n{symbol}      recorded: \" \"\n"
            ))
        };
        for (toggle, symbol, says) in [
            (
                "disable: stats",
                "      define: JEMALLOC_STATS\n",
                "a define is not made where its switch turns something off",
            ),
            (
                "without: stats",
                "      define: JEMALLOC_STATS\n",
                "a define is not made where its switch turns something off",
            ),
            (
                "enable: ftp",
                "      inverse_define: CURL_DISABLE_FTP\n",
                "an inverse_define is not made where its switch turns something on",
            ),
            (
                "with: ftp",
                "      inverse_define: CURL_DISABLE_FTP\n",
                "an inverse_define is not made where its switch turns something on",
            ),
        ] {
            let refused = held(toggle, symbol).expect_err(toggle);
            assert_eq!(at(&refused, says), 3, "{toggle} {symbol}");
        }
        for (toggle, symbol) in [
            ("enable: stats", "      define: JEMALLOC_STATS\n"),
            ("set: page\n      value: \"12\"", "      define: LG_PAGE\n"),
            ("disable: ftp", "      inverse_define: CURL_DISABLE_FTP\n"),
            ("without: ftp", "      inverse_define: CURL_DISABLE_FTP\n"),
        ] {
            held(toggle, symbol).expect(toggle);
        }
    }
}
