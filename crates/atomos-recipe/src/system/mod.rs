// SPDX-License-Identifier: Apache-2.0

//! How a recipe builds: its build system's kind, the kind the key (decision
//! 0282, S3), with the switches it sets -- each a typed value with where
//! the release's own build file says what it does -- and how the release's
//! own tests are run.
//!
//! The eight kinds, and how each spells a switch:
//!
//! | Kind | `enable` | `disable` | `with` / `without` | `set` | `clear` |
//! |---|---|---|---|---|---|
//! | `autotools` | `--enable-N[=V]` | `--disable-N` | `--with-N[=V]` / `--without-N` | `--N=V` | -- |
//! | `meson` | `-DN=enabled` | `-DN=disabled` | -- | `-DN=V` | `-DN=` |
//! | `cmake` | `-DN=ON` | `-DN=OFF` | -- | `-DN=V` | `-DN=` |
//! | `make` | `enable-N` | `no-N` | -- | `--N=V` | -- |
//! | `makefile` | -- | -- | -- | -- | -- |
//! | `cargo` | the feature `N` | `default` only: `--no-default-features` | -- | -- | -- |
//! | `kernel` | `CONFIG_N=y` | `# CONFIG_N is not set` | -- | `CONFIG_N=V` | `CONFIG_N=""` |
//! | `headers` | -- | -- | -- | -- | -- |
//!
//! A kernel's `set` writes its value as Kconfig writes it: `m` (a module)
//! and a number as they stand, every other value a string in double quotes
//! (`kconfig_value`). Its `clear` is the empty string -- the module
//! signing key's, which the kernel's documented reproducible signing asks
//! (`Documentation/kbuild/reproducible-builds.rst@v7.3.10`). A kernel build
//! also names the configuration it starts from ([`Kernel`]).
//!
//! `make` is a Makefile configured by the project's own script in
//! OpenSSL's grammar (`Configure`: `enable-N`, `no-N`, `--N=V`); `makefile`
//! is a Makefile configured by nothing but the variables given on make's
//! command line (zstd's, lz4's, libcap's: GNU make's own "overriding
//! variables", section 9.5 of its manual), each of its switches a
//! `variable`, spelled `N=V` on every make line of its build. `clear`
//! sets a string option to nothing, where the empty string is a value the
//! project gives a meaning of its own (systemd's `dns-servers`: no
//! fallback server at all; the kernel's module signing key: none made by
//! the build) -- a [`Word`] is never empty, so it is a kind of
//! switch, not a value. `headers` is the Linux kernel's own installation of
//! its user-space interface (`make headers_install`), which takes no
//! switch. A switch a kind does not spell is refused where it is written.
//!
//! An `autotools` build also takes, besides its switches:
//!
//! - **a `variable`**, spelled `N=V`: a value of configure's cache given on
//!   its command line, autoconf's documented way to settle a test the
//!   project leaves to the builder (glibc's `libc_cv_slibdir`, where x86-64
//!   would otherwise put the C library in `/lib64`);
//! - **`apart`**: that it is configured and built in a directory apart from
//!   its source, where its project demands it (glibc's `INSTALL`, GCC's
//!   installation manual), with where it says so;
//! - **its `baseline`**: the option by which the build takes the line's
//!   processor level as its own default (GCC's `--with-arch`), so that what
//!   a compiler of the toolchain makes is for the line's level without any
//!   recipe naming it -- the value is the line's, never the recipe's;
//! - **releases `beside` it**: a further release unpacked into a directory
//!   of the source tree, where the project's own documentation builds it as
//!   part of its own (GCC's GMP, MPFR and MPC), each pinned and
//!   authenticated as a source is;
//! - **the autoconf** its `configure` was made by, where it is older than
//!   2.70, which added `--runstatedir` (binutils', GCC's, GMP's);
//! - **`unread`**: why its configuration's record is not read and held,
//!   where it is no one `config.log` -- GCC's and binutils' configure write
//!   one per directory and target library, and their valued switches decide
//!   no conditional, definition or summary line
//!   ([`super::effective::Unheld`]). Such a build's switches name no symbol
//!   and are held by nothing; the field says so in the recipe, and the
//!   golden of its plans shows it;
//! - **`for_target`**: that it builds libraries for its target, linked by
//!   `LDFLAGS_FOR_TARGET`, which the plan gives the line's link line (GCC's
//!   runtime libraries);
//! - **`dickey`**: that its `configure` is made by Thomas Dickey's autoconf
//!   (ncurses's), which refuses no unknown option and logs no output
//!   variables: the plan holds the script to taking every switch before it
//!   runs it, and reads Dickey's own log;
//! - **`builddir`**: that its `configure` runs itself again in a directory
//!   of its own (libffi's `AX_ENABLE_BUILDDIR`), which the plan turns off;
//! - **`bootstrap`**: that its release carries no `configure`, which
//!   `autoreconf` makes (libcap-ng's), with the files automake requires
//!   and the release lacks;
//! - **`install`**: the Makefile's targets that install what is shipped,
//!   where they are not `install` (jemalloc's).

use std::fmt;

use serde::Deserialize;

use super::effective::{self, Named, Requested, Unheld};
use super::profile::{CMAKE_RELEASE, Language, MESON_RELEASE, Release};
use super::reason::Reason;
use super::source::Source;
use super::value::{Citations, Https, Sha256, Word};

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

/// A switch as a recipe writes it, before its build's kind spells it: read
/// whole, and opened only by the build that spells it ([`Switch`]).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, try_from = "RawSwitch")]
pub struct Written {
    toggle: Toggle,
    verified_in: Citations,
    reason: Reason,
    /// For an autotools build, what of `config.log` it decides, with what
    /// it `records` where the recipe says it; none for every other kind,
    /// whose record names the switch itself.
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
    /// A preprocessor definition of `config.h` (`AC_DEFINE`): defined as
    /// the value the recipe says it `records` where it says one (glibc's
    /// `STACK_PROTECTOR_LEVEL` 3 for `--enable-stack-protector=strong`,
    /// its `__LINUX_KERNEL_VERSION` `(6 * 65536 + 12 * 256 + 0)` for
    /// `--enable-kernel=6.12`, jemalloc's features a space);
    /// else as `1` where the switch enables or uses something --
    /// autoconf's value where it is given none, so that `#define X 0` is not
    /// taken for on -- and not defined where it disables it.
    Define(Word, Option<Recorded>),
    /// A preprocessor definition the package makes where the switch turns
    /// something off, and leaves undefined where it is on (curl's
    /// `CURL_DISABLE_FTP` for `--disable-ftp`, `configure.ac`'s
    /// `AC_DEFINE(CURL_DISABLE_FTP, 1, ...)`): defined as `1` where the
    /// switch disables or does without something -- or as the value the
    /// recipe says it `records` -- and not defined where it enables or uses
    /// it.
    InverseDefine(Word, Option<Recorded>),
    /// A line of the summary `configure` logs last as its result
    /// (util-linux's `Python:`), by its label: `yes` where the switch
    /// enables or uses something and `no` where it disables it, as the
    /// summary is read ([`crate::effective`]) -- for a switch whose result
    /// the package keeps in no conditional or definition of its own.
    Summary(Label),
    /// An output variable of `configure` (`AC_SUBST`), as `config.log`
    /// lists it: the value a switch sets, `yes` where it enables or uses
    /// something and `no` where it disables it -- or the value the recipe
    /// says it `records` (glibc's `libc_cv_fortify_source`, libxcrypt's
    /// `hashes_enabled` `,yescrypt,`). For a package whose `configure`
    /// writes its choices into its own files rather than conditionals or
    /// definitions (glibc's `config.make`).
    Output(Word, Option<Recorded>),
    /// The result `configure` logged for one of its checks, by what it
    /// checks (`AC_MSG_CHECKING`, `AC_MSG_RESULT`), and the value the recipe
    /// says it `records` -- for what a package keeps in neither a
    /// definition nor an output variable: libtool's `whether to build
    /// static libraries`, `no` for `--disable-static` (libtool.m4's
    /// `_LT_ENABLE_STATIC` result), which libtool writes into its own
    /// script and no output variable.
    Checked(Label, Recorded),
}

impl Symbol {
    /// Whether it holds a switch that sets a value: an output variable,
    /// whose value the record keeps; a definition or a check's result by
    /// the value the recipe says it records -- not a conditional or a
    /// summary line, which say on or off, nor a definition said only as
    /// made or not.
    fn holds_a_value(&self) -> bool {
        matches!(
            self,
            Self::Output(..) | Self::Define(_, Some(_)) | Self::Checked(..)
        )
    }
}

/// The value a switch's symbol `records`, as the recipe says it: printable
/// ASCII and spaces, at most 256 characters, empty where the record keeps
/// an empty value -- `,yescrypt,`, `(6 * 65536 + 12 * 256 + 0)`, a space.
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
            Err(Unbuildable::RecordedValue(text))
        }
    }
}

/// A path within the release, relative to its top: parts apart by `/`,
/// none empty, `.` or `..`, so that a build run there, or a file written
/// there, never leaves the release -- zstd's `lib`, libcap-ng's `NEWS`.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "Word")]
pub struct ReleasePath(Word);

impl TryFrom<Word> for ReleasePath {
    type Error = Unbuildable;

    fn try_from(word: Word) -> Result<Self, Unbuildable> {
        if word
            .as_str()
            .split('/')
            .all(|part| !part.is_empty() && part != "." && part != "..")
        {
            Ok(Self(word))
        } else {
            Err(Unbuildable::ReleasePath(word.to_string()))
        }
    }
}

impl fmt::Display for ReleasePath {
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
            Self::Variable => {
                "a letter or _, then letters, digits and _ (a shell's or make's variable)"
            }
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
    /// A string option set to nothing.
    Clear(Word),
    /// A variable given on the command line: a value of configure's
    /// cache, a Makefile's variable on every make line, or a plain
    /// variable a `CMake` project reads without declaring it an option or a
    /// cache entry (`if(DEFINED ...)`, SPIRV-Tools'
    /// `SPIRV-Headers_SOURCE_DIR`).
    Variable(Word, Word),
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
            Self::Clear(_) => "clear",
            Self::Variable(..) => "variable",
        }
    }

    /// Whether it turns something on -- `enable`, `with` -- rather than
    /// off.
    #[must_use]
    pub fn turns_on(&self) -> bool {
        matches!(self, Self::Enable(..) | Self::With(..))
    }

    /// The value it sets, where it sets one: `enable` and `with` given
    /// one, `set`, `variable`, and `clear` its empty one.
    #[must_use]
    pub fn value(&self) -> Option<&str> {
        match self {
            Self::Enable(_, Some(value))
            | Self::With(_, Some(value))
            | Self::Set(_, value)
            | Self::Variable(_, value) => Some(value.as_str()),
            Self::Clear(_) => Some(""),
            Self::Enable(_, None) | Self::Disable(_) | Self::With(_, None) | Self::Without(_) => {
                None
            }
        }
    }

    /// The name it switches.
    #[must_use]
    pub fn name(&self) -> &Word {
        match self {
            Self::Enable(name, _)
            | Self::Disable(name)
            | Self::With(name, _)
            | Self::Without(name)
            | Self::Set(name, _)
            | Self::Clear(name)
            | Self::Variable(name, _) => name,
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
    variable: Option<Word>,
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
    summary: Option<Label>,
    #[serde(default)]
    output: Option<Word>,
    #[serde(default)]
    checked: Option<Label>,
    #[serde(default)]
    records: Option<Recorded>,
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
    ReleasePath(String),
    /// A `set` or a `variable` without its value.
    #[error("{0} names no value")]
    Valueless(String),
    /// None, or more than one, of the switch's kinds.
    #[error(
        "a switch is one of enable, disable, with, without, set, clear or variable -- exactly one"
    )]
    NotOneToggle,
    /// An autoconf named that is no older one: a current one is said by
    /// naming none.
    #[error(
        "autoconf {0} is named, but only a configure older than autoconf 2.70 is: a current one \
         is said by naming none"
    )]
    CurrentAutoconf(String),
    /// An unread build's switch that names a symbol of a record nothing
    /// reads.
    #[error(
        "{0}: the build's record is unread, so a switch of it names no symbol: the build says \
         why it is unread, or every switch names its symbol"
    )]
    UnreadSymbol(String),
    /// An unread build that does not say why.
    #[error("an autotools build whose record is unread says why")]
    UnreadUnexplained,
    /// A value given to a switch that takes none.
    #[error("{kind}: {name} takes no value")]
    TakesNoValue {
        /// The switch's kind, `enable`.
        kind: &'static str,
        /// What it switches.
        name: String,
    },
    /// A feature's or a package's switch given `yes` or `no`, which
    /// configure takes as the switch alone or as its opposite.
    #[error(
        "{kind}: {name} with value {value} is {kind}: {name} alone or its opposite (disable, \
         without) written otherwise -- one spelling each"
    )]
    Respelled {
        /// The switch's kind, `enable` or `with`.
        kind: &'static str,
        /// What it switches.
        name: String,
        /// `yes` or `no`.
        value: String,
    },
    /// None, or more than one, build system.
    #[error(
        "a build is one of autotools, meson, cmake, make, makefile, cargo, kernel or headers -- \
         exactly one"
    )]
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
    #[error(
        "a check is a command, with the tests it sets apart or none; a Makefile's targets with \
         where its build file says them (verified_in) and the directory they are made in where \
         it is not the build's; or none with the reason no test is run -- exactly one"
    )]
    NotOneCheck,
    /// Tests set apart without a test, or one without its directory or its
    /// reason.
    #[error(
        "the tests a check sets apart are named, each as its suite names it (directory/name), \
         each with the reason the sandbox cannot run it"
    )]
    ApartUnexplained,
    /// More than one of a switch's symbols.
    #[error(
        "{0}: a switch names one of conditional, define, inverse_define, summary, output or \
         checked -- at most one"
    )]
    NotOneSymbol(String),
    /// A value a symbol records that is not one.
    #[error(
        "records: {0:?} is no value a record keeps -- printable ASCII and spaces, at most 256 \
         characters"
    )]
    RecordedValue(String),
    /// A recorded value where the symbol holds none, or none where it
    /// needs one.
    #[error(
        "{name}: {}",
        if *needed {
            "a check's result is held to the value the recipe says it records: records names it"
        } else {
            "records names the value a define, an inverse_define, an output variable or a \
             check's result keeps: a conditional and a summary line say on or off, and a switch \
             without a symbol keeps none"
        }
    )]
    Records {
        /// What the switch switches.
        name: String,
        /// Whether its symbol needs one.
        needed: bool,
    },
    /// A recorded value of a definition its switch does not make.
    #[error(
        "{name}: records names the value a definition keeps where it is made, and {}",
        if *inverse {
            "an inverse_define is not made where its switch turns something on"
        } else {
            "a define is not made where its switch turns something off"
        }
    )]
    RecordsUnmade {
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
             an inverse_define, an output variable, a check's result or a line of configure's \
             summary"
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
    /// An autotools switch that sets a value, held to a symbol that does
    /// not hold one.
    #[error(
        "{0}: a conditional, an inverse_define, a summary line and a define without records each \
         say whether something is built, not a value: a switch that sets one names an output \
         variable, a define with the value it records, or a check's result"
    )]
    ValuedSymbol(String),
    /// A switch on an option the plan sets and holds itself.
    #[error(
        "{name}: every {kind} build is configured with {passed}, which its plan sets and holds; \
         {instead}"
    )]
    PlanOwned {
        /// What the switch switches.
        name: String,
        /// The kind of build.
        kind: &'static str,
        /// What the plan passes.
        passed: &'static str,
        /// What a recipe does instead.
        instead: &'static str,
    },
    /// A meson build that names one wrap's file twice.
    #[error("{0}: a meson build lays each wrap's file once in its packagecache")]
    WrapTwice(String),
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
        /// What it names: `an autotools switch's name`.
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
    /// A switch on a setting of the build system's own, not its project's.
    #[error(
        "{0}: a setting of the build system's own, not its project's -- the compiler, the \
         compile and link flags, instrumentation, what the build system includes -- which the \
         plan and the build profile decide: a recipe switches its project's options, and changes \
         the flags in its profile, by a departure or a constraint"
    )]
    BuildSystemOwned(String),
    /// A switch on an option of the build's release configuration whose
    /// reason is no measurement.
    #[error(
        "{0}: an option of the build's release configuration -- its optimisation level, LTO, \
         PGO or assertions -- departs from its project's release only by a measurement: the \
         switch's reason is the measurement"
    )]
    ReleaseUnmeasured(String),
}

/// Who decides a build system's option, where no recipe's switch decides it
/// freely.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Owner {
    /// The plan, which passes the option and holds it: no switch sets it.
    Plan {
        /// What the plan passes.
        passed: &'static str,
        /// What a recipe does instead.
        instead: &'static str,
    },
    /// The build system itself, not its project: the compiler, the compile
    /// and link flags, instrumentation, what it includes -- which the plan
    /// and the build profile decide. No switch sets it.
    BuildSystem,
    /// The project's release configuration, which a switch departs from
    /// only by a measurement (M24.55).
    Release,
}

/// Who decides the option `option` of `build`: none for an option that is
/// its project's own. By name where a build system marks its own --
/// `CMake`'s variables begin `CMAKE_`, meson's base options `b_`, its
/// compiler arguments end `_args`, its build machine's begin `build.` --
/// so that one the list does not name is refused, not passed; the few a
/// switch may change with a measurement are named.
fn owner(build: &Build, option: &str) -> Option<Owner> {
    const RELEASE: &str = "the release configuration is the project's, and a departure from it \
                           is a switch of its level, LTO or PGO whose reason is the measurement";
    match build {
        Build::Meson(_) => match option {
            "auto_features" => Some(Owner::Plan {
                passed: "-Dauto_features=disabled",
                instead: "a feature the build takes is a switch of its own",
            }),
            "buildtype" => Some(Owner::Plan {
                passed: MESON_RELEASE,
                instead: RELEASE,
            }),
            "optimization" | "debug" | "b_lto" | "b_lto_mode" | "b_lto_threads" | "b_ndebug"
            | "b_pgo" => Some(Owner::Release),
            _ if option.starts_with("b_")
                || option.starts_with("build.")
                || option.ends_with("_args") =>
            {
                Some(Owner::BuildSystem)
            }
            _ => None,
        },
        Build::Cmake(_) => match option {
            "CMAKE_BUILD_TYPE" => Some(Owner::Plan {
                passed: CMAKE_RELEASE,
                instead: RELEASE,
            }),
            "CMAKE_C_FLAGS_RELEASE"
            | "CMAKE_CXX_FLAGS_RELEASE"
            | "CMAKE_EXE_LINKER_FLAGS_RELEASE"
            | "CMAKE_SHARED_LINKER_FLAGS_RELEASE"
            | "CMAKE_MODULE_LINKER_FLAGS_RELEASE"
            | "CMAKE_STATIC_LINKER_FLAGS_RELEASE"
            | "CMAKE_INTERPROCEDURAL_OPTIMIZATION"
            | "CMAKE_INTERPROCEDURAL_OPTIMIZATION_RELEASE" => Some(Owner::Release),
            _ if option.starts_with("CMAKE_") => Some(Owner::BuildSystem),
            _ => None,
        },
        // Autoconf's precious variables of the compiler and its flags, which
        // configure's command line would set over the environment's.
        Build::Autotools(_) => matches!(
            option,
            "CC" | "CXX"
                | "CPP"
                | "CXXCPP"
                | "CFLAGS"
                | "CXXFLAGS"
                | "CPPFLAGS"
                | "LDFLAGS"
                | "LIBS"
        )
        .then_some(Owner::BuildSystem),
        // A Makefile's compiler and flags are the plan's (`COMPILER_OWNED`),
        // its directories the line's layout: refused where it is planned.
        Build::Make(_)
        | Build::Makefile(_)
        | Build::Cargo(_)
        | Build::Kernel(_)
        | Build::Headers(_) => None,
    }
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
        if let Some(name) = raw.clear {
            toggles.push((Toggle::Clear(name), false));
        }
        if let Some(name) = raw.with {
            toggles.push((Toggle::With(name, value.clone()), true));
        }
        if let Some(name) = raw.set {
            let Some(value) = value.clone() else {
                return Err(Unbuildable::Valueless(format!("set: {name}")));
            };
            toggles.push((Toggle::Set(name, value), true));
        }
        if let Some(name) = raw.variable {
            let Some(value) = value.clone() else {
                return Err(Unbuildable::Valueless(format!("variable: {name}")));
            };
            toggles.push((Toggle::Variable(name, value), true));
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
        respelled(&toggle)?;
        let name = toggle.name().to_string();
        Grammar::Name.held(&name, "a switch's name")?;
        let records = raw.records;
        let unrecorded = |needed: bool| Unbuildable::Records {
            name: name.clone(),
            needed,
        };
        let symbols: Vec<Symbol> = [
            raw.conditional.map(Symbol::Conditional),
            raw.define
                .map(|define| Symbol::Define(define, records.clone())),
            raw.inverse_define
                .map(|define| Symbol::InverseDefine(define, records.clone())),
            raw.summary.map(Symbol::Summary),
            raw.output
                .map(|output| Symbol::Output(output, records.clone())),
            raw.checked
                .map(|checked| {
                    records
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
                    | Symbol::Output(..)
                    | Symbol::Checked(..)
            )
        );
        if records.is_some() && !keeps_a_value {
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

/// A feature's or a package's switch given `yes` or `no`: the switch
/// alone or its opposite, written otherwise.
fn respelled(toggle: &Toggle) -> Result<(), Unbuildable> {
    if let Toggle::Enable(name, Some(value)) | Toggle::With(name, Some(value)) = toggle
        && matches!(value.as_str(), "yes" | "no")
    {
        return Err(Unbuildable::Respelled {
            kind: toggle.kind(),
            name: name.to_string(),
            value: value.to_string(),
        });
    }
    Ok(())
}

/// Whether `name`, given to configure as `--name=value`, is one of its
/// feature or package options (`AC_ARG_ENABLE`, `AC_ARG_WITH`): those are
/// written `enable`, `disable`, `with` or `without` with their value, so
/// that each option has one spelling and its switch says whether it turns
/// something on.
fn feature_or_package(name: &Word) -> bool {
    ["enable-", "disable-", "with-", "without-"]
        .iter()
        .any(|kind| name.as_str().starts_with(kind))
}

/// Whether a kernel symbol's value is `y` or `n`: a symbol on or off, which
/// is an `enable` or a `disable`, the one way of each, and never a string.
fn on_or_off(value: &Word) -> bool {
    matches!(value.as_str(), "y" | "n")
}

/// A kernel symbol's value as its `.config` writes it: a module (`m`), a
/// decimal or hexadecimal number as they stand, every other value a string,
/// in double quotes with a double quote and a backslash escaped by a
/// backslash -- as Kconfig writes one (`escape_string_value` of
/// `scripts/kconfig/confdata.c@v7.3.10`), and as it must read one: a
/// string not in quotes is not taken, and a backslash keeps the character
/// after it (`confdata.c:336-352`). A string symbol given a number is written as a
/// number and so not taken, which the hold of the build's record refuses
/// naming it.
fn kconfig_value(value: &str) -> String {
    let number = |digits: &str, radix: u32| {
        !digits.is_empty() && digits.chars().all(|digit| digit.is_digit(radix))
    };
    let unquoted = value == "m"
        || number(value.strip_prefix('-').unwrap_or(value), 10)
        || value
            .strip_prefix("0x")
            .or_else(|| value.strip_prefix("0X"))
            .is_some_and(|digits| number(digits, 16));
    if unquoted {
        return value.to_owned();
    }
    let mut quoted = String::with_capacity(value.len() + 2);
    quoted.push('"');
    for character in value.chars() {
        if matches!(character, '"' | '\\') {
            quoted.push('\\');
        }
        quoted.push(character);
    }
    quoted.push('"');
    quoted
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
    Err(Unbuildable::RecordsUnmade {
        name: name.to_owned(),
        inverse,
    })
}

/// A recipe's build system, the kind the key.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, try_from = "RawBuild")]
pub enum Build {
    /// `configure`, `make`, `make install` -- or the install targets the
    /// recipe names: in the source, or apart from it where the project
    /// demands it ([`Autotools::apart`]).
    Autotools(Autotools),
    /// `meson setup`, `meson compile`, `meson install`: its switches, the
    /// subprojects' releases its wraps name, laid where meson takes them
    /// offline, and whether it compiles Rust ([`Meson`]).
    Meson(Meson),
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
    /// The Linux kernel's Kconfig and Makefile, from a configuration the
    /// line carries.
    Kernel(Kernel),
    /// The Linux kernel's user-space interface, installed by its own
    /// Makefile: what the C library is built against.
    Headers(Headers),
}

/// An autotools build: its switches, in the order passed
/// ([`Build::switches`]), and what of it is not a switch.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Autotools {
    switches: Vec<Switch>,
    apart: Option<Citations>,
    baseline: Option<LevelOption>,
    beside: Vec<Beside>,
    autoconf: Option<Autoconf>,
    unread: Option<String>,
    for_target: Option<Citations>,
    dickey: Option<Citations>,
    builddir: Option<Citations>,
    bootstrap: Option<Bootstrap>,
    install: Option<Targets>,
}

impl Autotools {
    /// Where its project says it builds libraries for its target too,
    /// linked by `LDFLAGS_FOR_TARGET`, which its `configure` takes from
    /// nothing of `LDFLAGS` (GCC's `configure.ac:3040`, `Makefile.tpl:332`):
    /// the plan gives it the line's link line as well; none for a build of
    /// no such libraries.
    #[must_use]
    pub fn for_target(&self) -> Option<&Citations> {
        self.for_target.as_ref()
    }

    /// Where its project demands it be built apart from its source; none
    /// where it is built in it.
    #[must_use]
    pub fn apart(&self) -> Option<&Citations> {
        self.apart.as_ref()
    }

    /// The option by which it takes the line's processor level as its own
    /// default, if it has one.
    #[must_use]
    pub fn baseline(&self) -> Option<&LevelOption> {
        self.baseline.as_ref()
    }

    /// Whether its `configure` takes `--runstatedir`, which autoconf 2.70
    /// added: a `configure` of 2.69 refuses it (binutils', GCC's, GMP's).
    #[must_use]
    pub fn takes_runstatedir(&self) -> bool {
        self.autoconf.is_none()
    }

    /// Why its configuration's record is not read, where it is not.
    #[must_use]
    pub fn unread(&self) -> Option<&str> {
        self.unread.as_deref()
    }

    /// Where the release says its `configure` is made by Thomas Dickey's
    /// autoconf (ncurses's), which refuses no unknown `--enable-` or
    /// `--with-` option and writes a log of its own: the plan holds the
    /// script to taking every switch asked before it runs it, and reads
    /// that log ([`crate::effective::Format::Dickey`]).
    #[must_use]
    pub fn dickey(&self) -> Option<&Citations> {
        self.dickey.as_ref()
    }

    /// Where the release's `configure` says it runs itself again in a
    /// directory of its own (autoconf-archive's `AX_ENABLE_BUILDDIR`:
    /// libffi's), which the plan configures in place
    /// (`--disable-builddir`): the second run's log hides the first's.
    #[must_use]
    pub fn builddir(&self) -> Option<&Citations> {
        self.builddir.as_ref()
    }

    /// How a release that carries no `configure` makes it (libcap-ng's):
    /// by `autoreconf`, which its own bootstrap script runs.
    #[must_use]
    pub fn bootstrap(&self) -> Option<&Bootstrap> {
        self.bootstrap.as_ref()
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
    switches: Vec<Written>,
    #[serde(default)]
    apart: Option<Said>,
    #[serde(default)]
    baseline: Option<LevelOption>,
    #[serde(default)]
    beside: Vec<Beside>,
    #[serde(default)]
    autoconf: Option<Autoconf>,
    #[serde(default)]
    unread: Option<String>,
    #[serde(default)]
    for_target: Option<Said>,
    #[serde(default)]
    dickey: Option<Said>,
    #[serde(default)]
    builddir: Option<Said>,
    #[serde(default)]
    bootstrap: Option<Bootstrap>,
    #[serde(default)]
    install: Option<Targets>,
}

/// Where a project says a thing of its build that is no switch: that it
/// demands its build apart from its source, builds libraries for its
/// target too, has its `configure` made by Dickey's autoconf, or has it run
/// itself again in a directory of its own.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Said {
    verified_in: Citations,
}

/// The autoconf an older `configure` was generated by, and where it says
/// so.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, try_from = "RawAutoconf")]
pub struct Autoconf {
    /// Its version, older than 2.70.
    pub version: Word,
    /// Where the `configure` says it.
    pub verified_in: Citations,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAutoconf {
    version: Word,
    verified_in: Citations,
}

impl TryFrom<RawAutoconf> for Autoconf {
    type Error = Unbuildable;

    fn try_from(raw: RawAutoconf) -> Result<Self, Unbuildable> {
        let older = raw
            .version
            .as_str()
            .split_once('.')
            .and_then(|(major, minor)| {
                Some((major.parse::<u32>().ok()?, minor.parse::<u32>().ok()?))
            })
            .is_some_and(|version| version < (2, 70));
        if older {
            Ok(Self {
                version: raw.version,
                verified_in: raw.verified_in,
            })
        } else {
            Err(Unbuildable::CurrentAutoconf(raw.version.to_string()))
        }
    }
}

/// The option a build takes the line's processor level by.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LevelOption {
    /// The `--with-` option's name.
    pub with: Word,
    /// Where the release's build files say it.
    pub verified_in: Citations,
}

/// A further release unpacked into a directory of the source tree, where
/// the project's documentation says it builds it as part of its own.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Beside {
    /// The directory, in the source tree.
    pub directory: Word,
    /// Its release's own licence, and where its files say it: what is
    /// built from it into the recipe's programs is under it too.
    pub licence: super::Licensed,
    /// Its release, pinned and authenticated.
    pub source: Source,
    /// Where the project's documentation says so.
    pub verified_in: Citations,
}

/// The kernel's build: the configuration it starts from, which the line
/// carries, and the switches set after it.
///
/// A distribution's kernel is configured for the hardware people plug in
/// -- thousands of drivers as modules -- which no list of switches written
/// by hand covers (Q-064: a device that silently does nothing is not
/// acceptable). So a kernel recipe names one such configuration, taken
/// once as data, carried in the line's data and read from it when the
/// kernel is built (`atomos_base_line::configuration`), pinned by its
/// SHA-256; and its switches are what atomos changes of it: each written
/// after it, which Kconfig reads last and so takes
/// (`scripts/kconfig/confdata.c:538@v7.3.10`, "override: reassigning to
/// symbol"), the kernel's own `make olddefconfig` filling in every symbol
/// neither names by its default, and the result held to every switch.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Kernel {
    configuration: Configuration,
    test_modules: Vec<ReleasePath>,
    switches: Vec<Switch>,
}

impl Kernel {
    /// The configuration it starts from.
    #[must_use]
    pub fn configuration(&self) -> &Configuration {
        &self.configuration
    }

    /// The directories of its module tree, below `kernel/`, whose modules
    /// only the tests load (roadmap M24.16): built in the one tree, then
    /// moved out of the tree an image lays, before its indexes are made
    /// ([`crate::plan::TEST_MODULES`]).
    #[must_use]
    pub fn test_modules(&self) -> &[ReleasePath] {
        &self.test_modules
    }
}

/// A kernel configuration the line carries: its file beside the recipes,
/// pinned by its SHA-256, and where it was taken from -- in a plan, handed
/// to the runner as it was read.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Configuration {
    /// Its file in the line's configurations.
    pub file: Word,
    /// That file's SHA-256: what the build trusts it by.
    pub sha256: Sha256,
    /// Where it was taken from, as the reviewer reads it: the
    /// distribution's package and version.
    pub from: String,
}

/// The kernel's headers' build, which takes nothing but the release.
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Headers {}

/// A meson build: its switches, in the order passed ([`Build::switches`]);
/// the releases of the subprojects it builds, each named by a wrap file of
/// its release (meson's `[wrap-file]`: `source_url`, `source_filename`,
/// `source_hash`) and laid in its `subprojects/packagecache`, where meson
/// takes them with `--wrap-mode=nodownload` -- checking each against its
/// wrap's `source_hash` itself -- rather than fetching them; and where its
/// release compiles Rust (meson's `add_languages('rust')`), so that the
/// plan gives rustc the line's level and profile and the key the Rust
/// release.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Meson {
    switches: Vec<Switch>,
    wraps: Vec<Wrap>,
    rust: Option<Citations>,
}

impl Meson {
    /// The subprojects' releases its wraps name that the build takes.
    #[must_use]
    pub fn wraps(&self) -> &[Wrap] {
        &self.wraps
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawMeson {
    #[serde(default)]
    switches: Vec<Written>,
    #[serde(default)]
    wraps: Vec<Wrap>,
    #[serde(default)]
    rust: Option<Said>,
}

/// A subproject's release a meson build takes, as its release's wrap file
/// names it: the file meson looks for in `subprojects/packagecache`
/// (`source_filename`), where it is served (`source_url`) and its SHA-256
/// (`source_hash`) -- the release's own pin, which its signature covers.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "RawWrap")]
pub struct Wrap {
    /// The file's name, as the wrap's `source_filename` says it.
    pub file: Word,
    /// Where it is served, as the wrap's `source_url` says it.
    pub url: Https,
    /// Its SHA-256, as the wrap's `source_hash` says it.
    pub sha256: Sha256,
    /// The wrap file that names it.
    pub verified_in: Citations,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawWrap {
    file: Word,
    url: Https,
    sha256: Sha256,
    verified_in: Citations,
}

impl TryFrom<RawWrap> for Wrap {
    type Error = Unbuildable;

    /// A wrap's file is a file's name: meson joins it to its
    /// `packagecache`, so it names no other place.
    fn try_from(raw: RawWrap) -> Result<Self, Unbuildable> {
        Grammar::File.held(raw.file.as_str(), "a wrap's file")?;
        Ok(Self {
            file: raw.file,
            url: raw.url,
            sha256: raw.sha256,
            verified_in: raw.verified_in,
        })
    }
}

/// The switches of a kind that needs nothing else, in the order passed
/// ([`Build::switches`]).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Switches {
    switches: Vec<Switch>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawKernel {
    configuration: Configuration,
    #[serde(default)]
    test_modules: Vec<ReleasePath>,
    #[serde(default)]
    switches: Vec<Written>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawSwitches {
    #[serde(default)]
    switches: Vec<Written>,
}

/// How a `configure` the release lacks is made: by `autoreconf --force
/// --install`, as the release's bootstrap script runs it, after the files
/// GNU automake requires and the release lacks are written empty.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Bootstrap {
    /// Where the release says it is bootstrapped so.
    pub verified_in: Citations,
    /// Files automake requires that the release lacks (libcap-ng's
    /// `NEWS`), each written empty in the release before.
    #[serde(default)]
    pub empty: Vec<ReleasePath>,
}

/// One of the line's directories ([`crate::Layout`]'s), as a Makefile's
/// directory variable names it ([`DirectoryVariable`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Directory {
    /// The line's prefix.
    Prefix,
    /// The line's libraries.
    Libdir,
    /// The system's configuration.
    Sysconfdir,
    /// The variable state.
    Localstatedir,
    /// The runtime state.
    Runstatedir,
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
    directory: Option<ReleasePath>,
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
    directory: Option<ReleasePath>,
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
    meson: Option<RawMeson>,
    #[serde(default)]
    cmake: Option<RawSwitches>,
    #[serde(default)]
    make: Option<RawMake>,
    #[serde(default)]
    makefile: Option<RawMakefile>,
    #[serde(default)]
    cargo: Option<RawCargo>,
    #[serde(default)]
    kernel: Option<RawKernel>,
    #[serde(default)]
    headers: Option<Headers>,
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
                    switches: Vec::new(),
                    apart: raw.apart.map(|said| said.verified_in),
                    baseline: raw.baseline,
                    beside: raw.beside,
                    autoconf: raw.autoconf,
                    unread: raw.unread,
                    for_target: raw.for_target.map(|said| said.verified_in),
                    dickey: raw.dickey.map(|said| said.verified_in),
                    builddir: raw.builddir.map(|said| said.verified_in),
                    bootstrap: raw.bootstrap,
                    install: raw.install,
                };
                (Self::Autotools(autotools), raw.switches)
            }),
            raw.meson
                .map(|raw| {
                    let mut files: Vec<&str> =
                        raw.wraps.iter().map(|wrap| wrap.file.as_str()).collect();
                    files.sort_unstable();
                    if let Some(twice) = files.windows(2).find(|pair| pair[0] == pair[1]) {
                        return Err(Unbuildable::WrapTwice(twice[0].to_owned()));
                    }
                    let meson = Meson {
                        switches: Vec::new(),
                        wraps: raw.wraps,
                        rust: raw.rust.map(|said| said.verified_in),
                    };
                    Ok((Self::Meson(meson), raw.switches))
                })
                .transpose()?,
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
            raw.kernel.map(|raw| {
                let kernel = Kernel {
                    configuration: raw.configuration,
                    test_modules: raw.test_modules,
                    switches: Vec::new(),
                };
                (Self::Kernel(kernel), raw.switches)
            }),
            raw.headers
                .map(|headers| (Self::Headers(headers), Vec::new())),
        ]
        .into_iter()
        .flatten()
        .collect();
        let [(mut build, written)] =
            <[(Self, Vec<Written>); 1]>::try_from(kinds).map_err(|_| Unbuildable::NotOneKind)?;
        if let Self::Autotools(autotools) = &build
            && autotools.unread().is_some_and(|why| why.trim().is_empty())
        {
            return Err(Unbuildable::UnreadUnexplained);
        }
        build.names()?;
        let mut switches = Vec::with_capacity(written.len());
        for switch in written {
            switches.push(build.planned(switch)?);
        }
        if let Some(place) = build.switches_mut() {
            *place = switches;
        }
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
            Self::Headers(_) => "headers",
        }
    }

    /// Whether it is built by the kernel's own Makefile and configuration,
    /// which no setting of the profile reaches.
    #[must_use]
    pub fn kernel_s_own(&self) -> bool {
        matches!(self, Self::Kernel(_) | Self::Headers(_))
    }

    /// The releases unpacked beside its own.
    #[must_use]
    pub fn beside(&self) -> &[Beside] {
        match self {
            Self::Autotools(autotools) => &autotools.beside,
            _ => &[],
        }
    }

    /// The subprojects' releases a meson build lays in its packagecache.
    #[must_use]
    pub fn wraps(&self) -> &[Wrap] {
        match self {
            Self::Meson(meson) => meson.wraps(),
            _ => &[],
        }
    }

    /// Whether it compiles Rust: a cargo build, and a meson build whose
    /// release adds the language.
    #[must_use]
    pub fn compiles_rust(&self) -> bool {
        match self {
            Self::Cargo(_) => true,
            Self::Meson(meson) => meson.rust.is_some(),
            _ => false,
        }
    }

    /// Whether the plan reads and holds its configuration's record: every
    /// kind but the kernel's headers, which take no switch, and an
    /// autotools build that says why its record is unread.
    #[must_use]
    pub fn read(&self) -> bool {
        match self {
            Self::Headers(_) => false,
            Self::Autotools(autotools) => autotools.unread.is_none(),
            _ => true,
        }
    }

    /// How it asks for its project's own release configuration.
    #[must_use]
    pub fn release(&self) -> Release {
        match self {
            Self::Autotools(_) | Self::Make(_) | Self::Makefile(_) => Release::Flags,
            // Meson passes its `optimization` before the environment's
            // flags, where a CFLAGS level would take effect: a second way to
            // the one choice.
            Self::Meson(_) => Release::Option {
                level: "its optimization option, the one way to that choice, which a CFLAGS \
                        level would take a second way",
            },
            Self::Cmake(_) => Release::Option {
                level: "CMake passes its build type's flags after the environment's, so a \
                        CFLAGS level changes nothing",
            },
            Self::Cargo(_) => Release::Profile,
            Self::Kernel(_) | Self::Headers(_) => Release::Own,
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
            Self::Autotools(autotools) => &autotools.switches,
            Self::Meson(meson) => &meson.switches,
            Self::Cmake(switches) => &switches.switches,
            Self::Kernel(kernel) => &kernel.switches,
            Self::Make(make) => &make.switches,
            Self::Makefile(makefile) => &makefile.switches,
            Self::Cargo(cargo) => &cargo.switches,
            Self::Headers(_) => &[],
        }
    }

    fn switches_mut(&mut self) -> Option<&mut Vec<Switch>> {
        match self {
            Self::Autotools(autotools) => Some(&mut autotools.switches),
            Self::Meson(meson) => Some(&mut meson.switches),
            Self::Cmake(switches) => Some(&mut switches.switches),
            Self::Kernel(kernel) => Some(&mut kernel.switches),
            Self::Make(make) => Some(&mut make.switches),
            Self::Makefile(makefile) => Some(&mut makefile.switches),
            Self::Cargo(cargo) => Some(&mut cargo.switches),
            Self::Headers(_) => None,
        }
    }

    /// `written` as this kind takes it: spelled, and held to the entry of
    /// its record it decides.
    pub(crate) fn planned(&self, written: Written) -> Result<Switch, Unbuildable> {
        let spelled = self.spelled(&written.toggle)?;
        let name = || written.toggle.name().to_string();
        // Whose option it is comes first: one the plan, the build system or
        // the release owns is refused by that, whatever its spelling.
        match owner(self, written.toggle.name().as_str()) {
            Some(Owner::Plan { passed, instead }) => {
                return Err(Unbuildable::PlanOwned {
                    name: name(),
                    kind: self.kind(),
                    passed,
                    instead,
                });
            }
            Some(Owner::BuildSystem) => return Err(Unbuildable::BuildSystemOwned(name())),
            Some(Owner::Release) if !matches!(written.reason, Reason::Measurement(_)) => {
                return Err(Unbuildable::ReleaseUnmeasured(name()));
            }
            Some(Owner::Release) | None => {}
        }
        let (grammar, what) = self.grammar(&written.toggle);
        grammar.held(written.toggle.name().as_str(), what)?;
        let named = match self {
            Self::Autotools(autotools) if autotools.unread.is_some() => {
                // A record nothing reads: no switch of it names a symbol,
                // and each says why it is held by nothing.
                if written.symbol.is_some() {
                    return Err(Unbuildable::UnreadSymbol(name()));
                }
                return Ok(Switch {
                    toggle: written.toggle,
                    verified_in: written.verified_in,
                    reason: written.reason,
                    spelled,
                    held: Err(Unheld::Unread),
                });
            }
            Self::Autotools(_) | Self::Headers(_) => None,
            Self::Meson(_) => Some(Named::Meson),
            Self::Cmake(_) => Some(Named::Cmake),
            Self::Make(_) => Some(Named::Make),
            Self::Makefile(_) => Some(Named::Makefile),
            Self::Cargo(_) => Some(Named::Cargo),
            Self::Kernel(_) => Some(Named::Kernel),
        };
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
                Some(Symbol::Conditional(_) | Symbol::Output(..) | Symbol::Summary(_))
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

    /// What the name of `toggle`, a switch of this kind, is made of, and
    /// what the name is, as a refusal says it: the kernel's headers, which
    /// take no switch of their own, the kernel's.
    fn grammar(&self, toggle: &Toggle) -> (Grammar, &'static str) {
        match self {
            Self::Autotools(_) if matches!(toggle, Toggle::Variable(..)) => {
                (Grammar::Variable, "a configure variable's name")
            }
            Self::Autotools(_) => (Grammar::Autoconf, "an autotools switch's name"),
            Self::Meson(_) => (Grammar::Option, "a meson switch's option"),
            Self::Cmake(_) if matches!(toggle, Toggle::Variable(..)) => {
                (Grammar::Option, "a cmake variable's name")
            }
            Self::Cmake(_) => (Grammar::Option, "a cmake switch's variable"),
            Self::Make(_) => (Grammar::Option, "a make switch's feature"),
            Self::Makefile(_) => (Grammar::Variable, "a makefile switch's variable"),
            Self::Cargo(_) => (Grammar::Name, "a cargo switch's feature"),
            Self::Kernel(_) | Self::Headers(_) => (Grammar::Symbol, "a kernel switch's symbol"),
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
            (Self::Autotools(_), Toggle::Set(name, value)) if !feature_or_package(name) => {
                Some(format!("--{name}={value}"))
            }
            (Self::Make(_), Toggle::Set(name, value)) => Some(format!("--{name}={value}")),
            (Self::Autotools(_) | Self::Makefile(_), Toggle::Variable(name, value)) => {
                Some(format!("{name}={value}"))
            }
            (Self::Meson(_), Toggle::Enable(name, None)) => Some(format!("-D{name}=enabled")),
            (Self::Meson(_), Toggle::Disable(name)) => Some(format!("-D{name}=disabled")),
            (Self::Meson(_) | Self::Cmake(_), Toggle::Set(name, value)) => {
                Some(format!("-D{name}={value}"))
            }
            (Self::Meson(_) | Self::Cmake(_), Toggle::Clear(name)) => Some(format!("-D{name}=")),
            (Self::Cmake(_), Toggle::Variable(name, value)) => Some(format!("-D{name}={value}")),
            (Self::Cmake(_), Toggle::Enable(name, None)) => Some(format!("-D{name}=ON")),
            (Self::Cmake(_), Toggle::Disable(name)) => Some(format!("-D{name}=OFF")),
            (Self::Make(_), Toggle::Enable(name, None)) => Some(format!("enable-{name}")),
            (Self::Make(_), Toggle::Disable(name)) => Some(format!("no-{name}")),
            (Self::Cargo(_), Toggle::Enable(name, None)) => Some(name.to_string()),
            (Self::Cargo(_), Toggle::Disable(name)) if name.as_str() == "default" => {
                Some("--no-default-features".to_owned())
            }
            (Self::Kernel(_), Toggle::Enable(name, None)) => Some(format!("CONFIG_{name}=y")),
            (Self::Kernel(_), Toggle::Disable(name)) => Some(format!("# CONFIG_{name} is not set")),
            (Self::Kernel(_), Toggle::Set(name, value)) if !on_or_off(value) => {
                Some(format!("CONFIG_{name}={}", kconfig_value(value.as_str())))
            }
            (Self::Kernel(_), Toggle::Clear(name)) => Some(format!("CONFIG_{name}=\"\"")),
            _ => None,
        };
        spelled.ok_or_else(|| Unbuildable::Unspelled {
            toggle: toggle.kind(),
            name: toggle.name().to_string(),
            build: self.kind(),
            why: match self {
                Self::Cargo(_) => ": cargo enables features, and disables only the default ones",
                Self::Makefile(_) => ": a Makefile takes variables, each a variable with its value",
                Self::Autotools(_) if matches!(toggle, Toggle::Set(..)) => {
                    ": configure's --enable-, --disable-, --with- and --without- options are \
                     switches of those kinds, each with its value"
                }
                _ if matches!(toggle, Toggle::Enable(_, Some(_))) => {
                    ": only configure enables a feature with a value"
                }
                Self::Kernel(_) if matches!(toggle, Toggle::Set(..)) => {
                    ": a kernel symbol is turned on by an enable and off by a disable"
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
    /// The command, in the release's build directory, after the build;
    /// and the tests set apart from it, where the recipe names any.
    Command(Vec<Word>, Option<SetApart>),
    /// Targets of a Makefile, made after the build with the build's own
    /// compiler and variables -- a test built with other variables than
    /// the library's tests another library -- in the build's directory, or
    /// in the one of the release the recipe names (zstd's and lz4's
    /// `tests`, whose Makefiles build the library's sources again for
    /// their programs).
    Targets {
        /// Where they are made; none for the build's own directory.
        directory: Option<ReleasePath>,
        /// The targets.
        targets: Targets,
    },
    /// Why no test is run.
    None(String),
}

/// Tests of a release's suite that the build's sandbox cannot run as they
/// ask -- as root, at niceness 0 -- set apart from the suite there by the
/// project's own way of leaving a test out, and each run alone in a guest
/// against the very build, through the project's own way of running a
/// built program elsewhere: glibc's `configparms` and `tests-unsupported`,
/// and its `test-wrapper` (`INSTALL`). Nothing is waived: each is run, and
/// its result held as the suite's are.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetApart {
    /// The file of make variables the project's make reads from its build
    /// directory.
    pub file: Word,
    /// The make variable, in it, whose tests are left out of the suite.
    pub variable: Word,
    /// The make variable that names the program each built test is run
    /// through, which runs it in the guest.
    pub wrapper: Word,
    /// The command that builds and runs one test, failing where it fails:
    /// glibc's `make test stop-on-test-failure=y`.
    pub run: Vec<Word>,
    /// The make variable that names the one test it runs (`t`).
    pub named: Word,
    /// Where the release says each of them.
    pub verified_in: Citations,
    /// The tests, each as the suite names it (`nptl/tst-setuid3`).
    pub tests: Vec<SetApartTest>,
}

/// One test set apart, and why.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SetApartTest {
    /// The test, as the suite names it: its directory and its name.
    pub test: Word,
    /// Why the sandbox cannot run it as it asks.
    pub reason: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCheck {
    #[serde(default)]
    command: Option<Vec<Word>>,
    #[serde(default)]
    apart: Option<SetApart>,
    #[serde(default)]
    directory: Option<ReleasePath>,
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
        if let Some(apart) = &raw.apart {
            let explained = !apart.tests.is_empty()
                && apart.tests.iter().all(|each| {
                    !each.reason.trim().is_empty() && each.test.as_str().split_once('/').is_some()
                });
            if !explained {
                return Err(Unbuildable::ApartUnexplained);
            }
        }
        let targets = raw.directory.is_some() || raw.targets.is_some();
        match (
            raw.command,
            raw.apart,
            raw.targets,
            raw.verified_in,
            raw.none,
        ) {
            (Some(command), apart, None, None, None) if !command.is_empty() && !targets => {
                Ok(Self::Command(command, apart))
            }
            (None, None, Some(targets), Some(verified_in), None) if !targets.is_empty() => {
                Ok(Self::Targets {
                    directory: raw.directory,
                    targets: Targets::try_from(RawTargets {
                        targets,
                        verified_in,
                    })?,
                })
            }
            (None, None, None, None, Some(reason)) if !reason.trim().is_empty() && !targets => {
                Ok(Self::None(reason))
            }
            _ => Err(Unbuildable::NotOneCheck),
        }
    }
}

impl fmt::Display for Check {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Command(command, apart) => {
                let words: Vec<&str> = command.iter().map(Word::as_str).collect();
                formatter.write_str(&words.join(" "))?;
                if let Some(apart) = apart {
                    let tests: Vec<&str> =
                        apart.tests.iter().map(|each| each.test.as_str()).collect();
                    write!(formatter, ", apart and in a guest: {}", tests.join(" "))?;
                }
                Ok(())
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
mod tests;
