// SPDX-License-Identifier: Apache-2.0

//! How a recipe builds: its build system's kind, the kind the key (decision
//! 0282, S3), with the switches it sets -- each a typed value with where
//! the release's own build file says what it does. A release's own test
//! suite has no place here: a foreign project's suite is not run for what
//! atomos only builds (D-20261225-0414-8).
//!
//! The ten kinds, and how each spells a switch:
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
//! | `go` | the build tag `N`; `cgo`: `CGO_ENABLED=1` | `cgo` only: `CGO_ENABLED=0` | -- | `-X N=V`, a string the link sets | -- |
//! | `gn` | `N=true` | `N=false` | -- | `N="V"`, a string argument | -- |
//! | `configure` | `--enable-N[=V]` | `--disable-N` | -- | `--N=V` | -- |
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
//! `variable`, spelled `N=V` on every make line of its build. A `makefile`
//! without install targets installs nothing itself (NSS's coreconf): it
//! names none of the line's directories, and the plan lays its outputs
//! from where it leaves them. One that sets its own flags names the
//! variables it takes the line's by ([`MakeFlags`]). `clear`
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
//!   where they are not `install` (jemalloc's);
//! - **its `directory`**: the directory of the release its `configure` is
//!   in, where it is not the release's top (NSPR's `nspr`, beside NSS);
//! - **its `moment`**: the variables its Makefiles stamp the build's moment
//!   into from the clock rather than from `SOURCE_DATE_EPOCH` (NSPR's
//!   `SH_DATE`, `SH_NOW`), which the plan gives the release's ([`Stamped`]).
//!
//! A `cmake` build also takes:
//!
//! - **a `variable`**, spelled `-DN=V`: a plain variable of the project's
//!   `CMakeLists.txt`, no option or cache entry of it, which the project's
//!   own documentation names to be given on the command line (llvm-libgcc's
//!   `LLVM_LIBGCC_EXPLICIT_OPT_IN`); `CMake`'s cache records it `UNINITIALIZED`,
//!   which the record holds as given and never declared;
//! - **its `directory`**: the directory of the release its project is
//!   configured in, where it is not the release's top (LLVM's runtimes,
//!   `runtimes`: libcxx/docs/VendorDocumentation.rst:27-37@llvmorg-23.1.8).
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
//! A `configure` build is a configure script of FFmpeg's design, not
//! GNU's (FFmpeg's, libvpx's; [`Configure`]): every switch is held to the
//! definition its header writes for the option, `CONFIG_N` 1 or 0, or to
//! the definition or make variable it names (`define`, `output`) with the
//! value it `records` -- a `set`'s always.
//!
//! `cgo` is the build constraint Go itself satisfies exactly where
//! `CGO_ENABLED=1` (the `go/build` package's documentation, "Build
//! Constraints"), so it is the one tag a Go recipe turns off as well as on:
//! and every Go recipe says which, since Go's own default is whether the
//! build host happens to have a C compiler.

use std::fmt;

use serde::Deserialize;

use super::effective::{self, Named, Requested, Unheld};
use super::profile::{
    CMAKE_RELEASE, GN_EXECUTOR, GN_RELEASE, GN_REPEATABLE, Language, MESON_RELEASE, Release,
};
use super::reason::Reason;
use super::source::Source;
use super::value::{Citations, GitObject, Moment, Sha256, Word};
use gn::RawGn;
use go::RawGo;
use makefile::{COMPILER_OWNED, RawMakefile};

pub use configure::{COMPONENTS, Configure, EVERYTHING, Licence, Listed};
pub(crate) use gn::literal as gn_literal;
pub use gn::{Gn, GnValue, Implied, Label as GnLabel, LinkFlag, Linked, OUT as GN_OUT, Tool};
pub(crate) use go::CGO;
pub use go::{Definitions, Embedded, Go, Program};
pub use makefile::{DirectoryVariable, Kept, MakeFlags, Makefile};

mod configure;
mod gn;
mod go;
mod makefile;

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
pub(crate) struct ReleaseIdentity<'a> {
    /// The release's tag.
    pub(crate) tag: &'a Word,
    /// Its commit, where the recipe says it.
    pub(crate) commit: Option<&'a GitObject>,
    /// Its commit's date, where the recipe says it.
    pub(crate) date: Option<&'a Moment>,
}

impl ReleaseIdentity<'_> {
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

/// A switch as a recipe writes it, before its build's kind spells it: read
/// whole, and opened only by the build that spells it ([`Switch`]).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, try_from = "RawSwitch")]
pub struct Written {
    /// What it sets: where its value is taken from the release, the
    /// part's word until its recipe gives the value ([`Build::derive`]).
    toggle: Toggle,
    verified_in: Citations,
    reason: Reason,
    /// For an autotools build, what of `config.log` it decides, with what
    /// it `records` where the recipe says it; none for every other kind,
    /// whose record names the switch itself.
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
/// none empty, `.` or `..`, and not beginning with `-` -- so that a build
/// run there, or a file written there, never leaves the release, and no
/// path a build is given is read as one of its options (`-toolexec=/x`,
/// `cp -R`'s `-o`; k3srecipe review, finding 4) -- zstd's `lib`,
/// libcap-ng's `NEWS`, a Go build's embedded `pkg/deploy/embed`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(try_from = "Word")]
pub struct ReleasePath(Word);

impl ReleasePath {
    /// The path as written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

impl TryFrom<Word> for ReleasePath {
    type Error = Unbuildable;

    fn try_from(word: Word) -> Result<Self, Unbuildable> {
        if !word.as_str().starts_with('-')
            && word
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
    /// Any switch's name, as every kind's grammar allows it: a letter,
    /// digit or `_`, then letters, digits, `_`, `+`, `.`, `-` and `/` --
    /// the slash a Go import path's, which a string its link sets is named
    /// by. A switch is held to it at its own line, before its build's kind
    /// holds it to its own.
    Name,
    /// Cargo's feature names: a letter, digit or `_`, then letters,
    /// digits, `_`, `+`, `.` and `-`.
    Feature,
    /// Go's build tags and the strings its link sets, `importpath.name`
    /// (`go help buildconstraint`, `go help importpath`): a letter, digit
    /// or `_`, then letters, digits, `_`, `.`, `-` and `/`.
    Go,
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
                |byte| byte.is_ascii_alphanumeric() || b"_+.-/".contains(&byte),
            ),
            Self::Feature => (
                |byte| byte.is_ascii_alphanumeric() || byte == b'_',
                |byte| byte.is_ascii_alphanumeric() || b"_+.-".contains(&byte),
            ),
            Self::Go => (
                |byte| byte.is_ascii_alphanumeric() || byte == b'_',
                |byte| byte.is_ascii_alphanumeric() || b"_.-/".contains(&byte),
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
            Self::Name => "a letter, digit or _, then letters, digits, _, +, ., - and /",
            Self::Feature => "a letter, digit or _, then letters, digits, _, +, . and - (cargo's)",
            Self::Go => "a letter, digit or _, then letters, digits, _, ., - and / (Go's)",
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

/// Why a build or a switch as written is not one.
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
         apart by /, none empty, . or .., and not beginning with -"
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
        "a build is one of autotools, meson, cmake, make, makefile, cargo, kernel, headers, go, gn \
         or configure -- exactly one"
    )]
    NotOneKind,
    /// A configure build that names no record.
    #[error(
        "a configure build names the files of its build directory its script records what it \
         took in (records): at least one"
    )]
    Unrecorded,
    /// A configure build's record that is neither a header nor a make
    /// fragment.
    #[error("{0}: a configure's record is a C header (.h) or a make fragment (.mak, .mk)")]
    RecordKind(String),
    /// Components without `disable: everything`, or it without them.
    #[error(
        "a configure build names its components (components) exactly where it turns every other \
         one off, once (disable: everything): the list is then the build's whole"
    )]
    Everything,
    /// A build of components that holds no licence.
    #[error(
        "a configure build of components holds the licence its header records (licence): a \
         component of another licence changes the whole library's"
    )]
    Unlicensed,
    /// A build's components resolved a second time.
    #[error("{0}: the build's components are its switches already")]
    Resolved(String),
    /// A build the component list does not name.
    #[error("{0}: no build of the component list the recipe names")]
    ComponentBuild(String),
    /// A configure switch whose name makes no definition, or that names a
    /// symbol its record has none of.
    #[error(
        "{0}: a configure switch is held to the definition CONFIG_<NAME> of its header, or names \
         the define or make fragment's output that records it -- a conditional, a summary line \
         or a check's result is autoconf's"
    )]
    ConfigureSymbol(String),
    /// A configure switch with a value, held to no value.
    #[error(
        "{0}: a configure switch that sets a value names the define or the make fragment's \
         output that records it, with the value it keeps there (records)"
    )]
    ConfigureValue(String),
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
    /// A Makefile that installs nothing itself, naming directories it
    /// would install into.
    #[error(
        "directories: a Makefile without install targets installs nothing itself -- the plan \
         lays its outputs from where the build leaves them (from) -- so it is given none of the \
         line's directories"
    )]
    UninstalledDirectories,
    /// The variables a Makefile takes the line's flags by, one of them the
    /// compiler's or the flags' own, or two the same.
    #[error(
        "{0}: the variables a Makefile takes the line's flags and its C++ compiler by are its own \
         (NSS's XCFLAGS, DSO_LDOPTS, CCC), each once -- never the compiler's or the flags' own \
         variables, which the plan gives"
    )]
    FlagVariable(String),
    /// A Makefile's own value of its link variable, kept, that is not one
    /// line of printable text or chooses a processor.
    #[error(
        "{0}: the Makefile's own value of its link variable is kept as make's data base prints \
         it, one line of printable ASCII of at most 1024 bytes, and chooses no processor (-m...)"
    )]
    KeptWord(String),
    /// A run path that is not a directory below the libraries' own.
    #[error(
        "{0}: a Makefile's run path is a directory below its libraries' own, its parts letters, \
         digits, dots, dashes and underscores, none . or .."
    )]
    RunPath(String),
    /// The variables an autotools build's Makefiles stamp the moment into
    /// (`moment`), one of them the compiler's or the flags' own, or two
    /// the same.
    #[error(
        "{0}: the variables a build's Makefiles stamp the release's moment into are their own \
         (NSPR's SH_DATE, SH_NOW), each once -- never the compiler's or the flags' own variables, \
         which the plan gives in the environment and the build's record holds"
    )]
    StampVariable(String),
    /// A `moment` that names no variable.
    #[error(
        "moment: names the variables the build's Makefiles stamp the moment into, at least one"
    )]
    NoStamp,
    /// A Makefile's switch on a variable its flags are given by.
    #[error(
        "{0}: the Makefile takes the line's flags or its C++ compiler by it, which the plan gives \
         (flags), so no switch sets it"
    )]
    FlagsOwned(String),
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
    /// A switch on a security measure of the release configuration.
    #[error(
        "{0}: a security measure of the release configuration -- control flow integrity, \
         MiraclePtr and its allocator, the hardened libc++, initialised stack variables -- which \
         no switch turns off (decision 0300: the release unpatched, its protections kept)"
    )]
    HardeningOwned(String),
    /// A switch on an option of the build's release configuration whose
    /// reason is no measurement.
    #[error(
        "{0}: an option of the build's release configuration -- its optimisation level, LTO, \
         PGO or assertions -- departs from its project's release only by a measurement: the \
         switch's reason is the measurement"
    )]
    ReleaseUnmeasured(String),
    /// A Go build that does not say whether it builds with cgo, or says
    /// it twice.
    #[error(
        "a go build says once whether it builds with cgo -- enable: cgo or disable: cgo -- since \
         Go's own default is whether the build host has a C compiler"
    )]
    CgoUnsaid,
    /// A Go build whose tag or variable is given twice, or a GN build's
    /// argument said twice.
    #[error(
        "{0}: a go build gives each tag and each variable once, a gn build each argument -- by \
         the plan, by a switch or as implied"
    )]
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
    /// A C definition for a Go build's cgo, or an autotools build's
    /// `CPPFLAGS`, that is not one.
    #[error(
        "{0}: what a go build adds to its cgo's C compile, or an autotools build to its CPPFLAGS, \
         is a definition, -DNAME or -DNAME=VALUE, and nothing else -- every other flag is the \
         profile's"
    )]
    NotADefinition(String),
    /// A definition given an autotools build that the value it is held to
    /// does not hold.
    #[error(
        "{0}: each definition given in CPPFLAGS is a word of the value configure's log keeps of \
         CPPFLAGS (records), which the build is held to"
    )]
    DefinitionUnrecorded(String),
    /// A string the link sets that does not name a variable.
    #[error(
        "{0}: a string a go build's link sets names its variable as importpath.name -- the \
         import path of its package, a dot, and the variable's identifier"
    )]
    NotAPackageVariable(String),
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
    /// A value GN's record would not write so.
    #[error(
        "{0}: a gn argument's value is written as GN's record writes it -- true, false, an \
         integer, or a string in double quotes"
    )]
    NotAGnValue(String),
    /// An argument implied that GN would not name so.
    #[error("{0}: a gn argument is an identifier -- a letter or _, then letters, digits and _")]
    NotAGnArgument(String),
    /// A target named otherwise than GN labels one.
    #[error(
        "{0}: a gn target is named by its label -- //, its directory in the release, : and its \
         name, of letters, digits, _, -, . and / alone"
    )]
    NotAGnLabel(String),
    /// A flag of a link that GN would not give it as one.
    #[error("{0}: a flag of a link is one word of printable ASCII, beginning with -")]
    NotALinkFlag(String),
    /// A link held to no flag.
    #[error("a target's link is held to one flag at least: none would hold nothing")]
    NoLinkFlags,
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
    /// A security measure of the project's release configuration, which no
    /// switch turns off, whatever its reason (decision 0300: the release
    /// unpatched, its protections kept).
    Hardening,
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
        Build::Gn(_) => match option {
            "is_official_build" => Some(Owner::Plan {
                passed: GN_RELEASE,
                instead: RELEASE,
            }),
            "is_debug"
            | "use_thin_lto"
            | "thin_lto_enable_optimizations"
            | "chrome_pgo_phase"
            | "pgo_data_path"
            | "optimize_for_size" => Some(Owner::Release),
            "use_siso" => Some(Owner::Plan {
                passed: GN_EXECUTOR,
                instead: "the plan runs ninja, the release's own",
            }),
            "thin_lto_enable_cache" => Some(Owner::Plan {
                passed: GN_REPEATABLE,
                instead: "two builds of one release are the same bit for bit (D-20261224-0010)",
            }),
            // The protections the official configuration turns on: control
            // flow integrity, MiraclePtr and its allocator, the hardened
            // libc++, initialised stack variables.
            "is_cfi"
            | "use_cfi_icall"
            | "enable_backup_ref_ptr_support"
            | "use_raw_ptr_backup_ref_impl"
            | "use_partition_alloc_as_malloc"
            | "use_custom_libcxx"
            | "init_stack_vars" => Some(Owner::Hardening),
            // What GN is told the compiler is and where it lies -- its
            // project's toolchain, inside the release -- and what runs its
            // steps elsewhere.
            "clang_base_path"
            | "clang_use_chrome_plugins"
            | "rust_sysroot_absolute"
            | "use_remoteexec"
            | "use_reclient" => Some(Owner::BuildSystem),
            _ => None,
        },
        Build::Configure(_) => configure::owner(option),
        // A Makefile's compiler and flags are the plan's (`COMPILER_OWNED`),
        // its directories the line's layout: refused where it is planned.
        Build::Make(_)
        | Build::Makefile(_)
        | Build::Cargo(_)
        | Build::Kernel(_)
        | Build::Headers(_)
        | Build::Go(_) => None,
    }
}

impl TryFrom<RawSwitch> for Written {
    type Error = Unbuildable;

    fn try_from(mut raw: RawSwitch) -> Result<Self, Unbuildable> {
        let named = || {
            [
                &raw.enable,
                &raw.disable,
                &raw.with,
                &raw.without,
                &raw.set,
                &raw.clear,
                &raw.variable,
            ]
            .into_iter()
            .flatten()
            .next()
            .map_or_else(String::new, ToString::to_string)
        };
        let derived = raw.derived(&named)?;
        if raw.module.is_some() && (raw.set.is_none() || derived.is_some()) {
            return Err(Unbuildable::Module(named()));
        }
        // A value from the release is its part's word until its recipe
        // gives it ([`Build::derive`]).
        let value = if derived.is_some() {
            raw.release.take()
        } else {
            raw.value.take()
        };
        let valued = value.is_some();
        let (toggle, takes_value) = raw.toggle(value.as_ref())?;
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
            derived,
            module: raw.module,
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

impl RawSwitch {
    /// The one toggle the switch names, taken out of it, with `value`, the
    /// value it is given, and whether the toggle takes one: refused where it
    /// names none or more than one, and where a `set` or a variable is
    /// given no value.
    fn toggle(&mut self, value: Option<&Word>) -> Result<(Toggle, bool), Unbuildable> {
        let mut toggles = Vec::new();
        if let Some(name) = self.enable.take() {
            toggles.push((Toggle::Enable(name, value.cloned()), true));
        }
        if let Some(name) = self.disable.take() {
            toggles.push((Toggle::Disable(name), false));
        }
        if let Some(name) = self.without.take() {
            toggles.push((Toggle::Without(name), false));
        }
        if let Some(name) = self.clear.take() {
            toggles.push((Toggle::Clear(name), false));
        }
        if let Some(name) = self.with.take() {
            toggles.push((Toggle::With(name, value.cloned()), true));
        }
        if let Some(name) = self.set.take() {
            let Some(value) = value.cloned() else {
                return Err(Unbuildable::Valueless(format!("set: {name}")));
            };
            toggles.push((Toggle::Set(name, value), true));
        }
        if let Some(name) = self.variable.take() {
            let Some(value) = value.cloned() else {
                return Err(Unbuildable::Valueless(format!("variable: {name}")));
            };
            toggles.push((Toggle::Variable(name, value), true));
        }
        toggles
            .pop()
            .filter(|_| toggles.is_empty())
            .ok_or(Unbuildable::NotOneToggle)
    }

    /// The part of its release the switch's value is taken from, and how
    /// many of a commit's digits: none where no part is named, and refused
    /// where a part is not one, where the switch is no `set` or writes its
    /// value too, and where digits are asked of what is no commit or are
    /// not 1 to 40.
    fn derived(&self, named: &impl Fn() -> String) -> Result<Option<Derived>, Unbuildable> {
        let part = match self.release.as_ref().map(Word::as_str) {
            None => None,
            Some("tag") => Some(Part::Tag),
            Some("commit") => Some(Part::Commit),
            Some("date") => Some(Part::Date),
            Some(_) => return Err(Unbuildable::NotOneValue(named())),
        };
        match (part, self.digits) {
            (None, None) => Ok(None),
            (Some(part), digits)
                if self.value.is_none()
                    && self.set.is_some()
                    && digits.is_none_or(|digits| {
                        part == Part::Commit && (1..=40).contains(&digits)
                    }) =>
            {
                Ok(Some(Derived { part, digits }))
            }
            _ => Err(Unbuildable::NotOneValue(named())),
        }
    }
}

/// A recipe's build system, the kind the key.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, try_from = "RawBuild")]
pub enum Build {
    /// `configure`, `make`, `make install` -- or the install targets the
    /// recipe names: in the source, or apart from it where the project
    /// demands it ([`Autotools::apart`]).
    Autotools(Autotools),
    /// `meson setup`, `meson compile`, `meson install`.
    Meson(Switches),
    /// `cmake`, `cmake --build`, `cmake --install`: of the release's top,
    /// or of the directory of it its project configures ([`Cmake`]).
    Cmake(Cmake),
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
    /// `go build` of each program, with the modules the release's `go.sum`
    /// pins.
    Go(Go),
    /// `gn gen` with the recipe's arguments and `ninja` of its targets, by
    /// the release's own programs, with the toolchain its project fetched
    /// into it.
    Gn(Gn),
    /// A configure script of FFmpeg's design, run in the build directory,
    /// its records held, `make`, and `make install`.
    Configure(Configure),
}

/// An autotools build: its switches, in the order passed
/// ([`Build::switches`]), and what of it is not a switch.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Autotools {
    switches: Vec<Switch>,
    directory: Option<ReleasePath>,
    apart: Option<Citations>,
    baseline: Option<LevelOption>,
    beside: Vec<Beside>,
    autoconf: Option<Autoconf>,
    unread: Option<String>,
    dickey: Option<Citations>,
    builddir: Option<Citations>,
    bootstrap: Option<Bootstrap>,
    install: Option<Targets>,
    // Boxed: a build of every other kind would carry its size.
    definitions: Option<Box<Preprocessor>>,
    moment: Option<Box<Stamped>>,
}

impl Autotools {
    /// The directory of the release whose `configure` builds what is
    /// shipped (NSPR's `nspr`, beside NSS in their one release): where the
    /// plan bootstraps, configures, makes and installs, and where its
    /// `config.log` is -- or, for a build apart, whose `configure` is run
    /// in the build directory; none for the release's top.
    #[must_use]
    pub fn directory(&self) -> Option<&ReleasePath> {
        self.directory.as_ref()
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

    /// The C definitions it is given in `CPPFLAGS`, where its release takes
    /// a setting by a definition alone.
    #[must_use]
    pub fn definitions(&self) -> Option<&Preprocessor> {
        self.definitions.as_deref()
    }

    /// The variables its Makefiles stamp the build's moment from, where
    /// they take it from the clock rather than from `SOURCE_DATE_EPOCH`
    /// (NSPR's); none where nothing of the build stamps the clock's.
    #[must_use]
    pub fn moment(&self) -> Option<&Stamped> {
        self.moment.as_deref()
    }
}

/// The make variables a release's Makefiles stamp its build's moment from
/// by the clock -- NSPR's `SH_DATE`, `date "+%Y-%m-%d %T"`, and `SH_NOW`,
/// the microseconds its `config/now.c` reads from `time()`
/// (`pr/src/Makefile.in:215-233@NSPR_4_41_RTM`), neither of which reads
/// `SOURCE_DATE_EPOCH` -- each with the form it is written in, and where
/// the release says them: the plan gives each the release's moment
/// (`released`) in that form on every make line, a value on make's command
/// line taking the place of the Makefile's own, so that two builds of the
/// release are the same bit for bit (D-20261224-0010).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "RawStamped")]
pub struct Stamped {
    /// Each variable and its form: at least one, each a make variable's
    /// name of the Makefiles' own, once.
    pub variables: Vec<Stamp>,
    /// Where the release's Makefiles read the clock into them.
    pub verified_in: Citations,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawStamped {
    variables: Vec<Stamp>,
    verified_in: Citations,
}

impl TryFrom<RawStamped> for Stamped {
    type Error = Unbuildable;

    /// Each variable held to make's grammar of a variable's name, so that
    /// it reaches make's command line as an assignment and never as an
    /// option (`-B`, `--eval=...`), none the compiler's or the flags' own
    /// (a command-line `CFLAGS` would take the place of the profile's),
    /// none twice.
    fn try_from(raw: RawStamped) -> Result<Self, Unbuildable> {
        if raw.variables.is_empty() {
            return Err(Unbuildable::NoStamp);
        }
        for (at, stamp) in raw.variables.iter().enumerate() {
            let name = stamp.variable.as_str();
            Grammar::Variable.held(name, "a stamped variable")?;
            if COMPILER_OWNED.contains(&name)
                || raw.variables[..at]
                    .iter()
                    .any(|earlier| earlier.variable == stamp.variable)
            {
                return Err(Unbuildable::StampVariable(name.to_owned()));
            }
        }
        Ok(Self {
            variables: raw.variables,
            verified_in: raw.verified_in,
        })
    }
}

/// One make variable a Makefile stamps the build's moment into, and its
/// form.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Stamp {
    /// The variable.
    pub variable: Word,
    /// The form it is written in.
    pub form: StampForm,
}

/// How a Makefile writes the build's moment into a variable.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum StampForm {
    /// The date and time in UTC as `date "+%Y-%m-%d %T"` prints them:
    /// `2026-12-04 18:42:30`.
    Date,
    /// The microseconds since 1970 began, as a decimal number.
    Microseconds,
}

impl Stamp {
    /// As make takes it on its command line, for a release of the moment
    /// `released`: `SH_NOW=1796409750000000`.
    #[must_use]
    pub fn given(&self, released: &Moment) -> String {
        let value = match self.form {
            StampForm::Date => released
                .to_string()
                .trim_end_matches('Z')
                .replacen('T', " ", 1),
            StampForm::Microseconds => format!("{}000000", released.seconds()),
        };
        format!("{}={value}", self.variable)
    }
}

/// The C definitions an autotools build is given in `CPPFLAGS`, where its
/// release takes a setting by a definition alone and by no option of its
/// `configure` (Kvazaar's bit depth, `KVZ_BIT_DEPTH`): each `-DNAME` or
/// `-DNAME=VALUE`, so that no flag of the profile's is written in a recipe;
/// the value configure's log keeps of `CPPFLAGS` -- to which a project's
/// own `configure.ac` may add its own -- which the build is held to, each
/// definition a word of it; and where the release reads them.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, try_from = "RawPreprocessor")]
pub struct Preprocessor {
    /// The definitions, in the order given.
    pub definitions: Vec<Word>,
    /// The value configure's log keeps of `CPPFLAGS`.
    pub records: Recorded,
    /// Where the release reads them, and where its `configure` adds to them.
    pub verified_in: Citations,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPreprocessor {
    definitions: Vec<Word>,
    records: Recorded,
    verified_in: Citations,
}

impl TryFrom<RawPreprocessor> for Preprocessor {
    type Error = Unbuildable;

    fn try_from(raw: RawPreprocessor) -> Result<Self, Unbuildable> {
        go::defined(&raw.definitions)?;
        if let Some(unrecorded) = raw.definitions.iter().find(|definition| {
            !(raw.records.as_str().split(' ')).any(|word| word == definition.as_str())
        }) {
            return Err(Unbuildable::DefinitionUnrecorded(unrecorded.to_string()));
        }
        Ok(Self {
            definitions: raw.definitions,
            records: raw.records,
            verified_in: raw.verified_in,
        })
    }
}

impl Preprocessor {
    /// The `CPPFLAGS` the plan gives the build: the definitions, in order,
    /// a space apart.
    #[must_use]
    pub fn flags(&self) -> String {
        (self.definitions.iter())
            .map(Word::as_str)
            .collect::<Vec<_>>()
            .join(" ")
    }

    /// The entry of configure's log it is held to, as a plan's hold asks
    /// it: `output CPPFLAGS`, with the value the recipe says it keeps.
    #[must_use]
    pub fn requested(&self) -> Requested {
        Requested {
            switch: format!("CPPFLAGS={}", self.flags()),
            key: "output CPPFLAGS".to_owned(),
            value: Some(self.records.as_str().to_owned()),
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAutotools {
    #[serde(default)]
    switches: Vec<Written>,
    #[serde(default)]
    directory: Option<ReleasePath>,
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
    dickey: Option<Said>,
    #[serde(default)]
    builddir: Option<Said>,
    #[serde(default)]
    bootstrap: Option<Bootstrap>,
    #[serde(default)]
    install: Option<Targets>,
    #[serde(default)]
    definitions: Option<Preprocessor>,
    #[serde(default)]
    moment: Option<Stamped>,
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
    /// The tree its tag names, which its file is held to, as the recipe's
    /// own release's is ([`crate::tag_tree`]): for every source that is a
    /// release's file. It regenerates and removes nothing: the release is
    /// unpacked beside the recipe's own as it is.
    #[serde(default)]
    pub tag_tree: Option<crate::tag_tree::TagTree>,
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

/// The switches of a kind that needs nothing else, in the order passed
/// ([`Build::switches`]).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Switches {
    switches: Vec<Switch>,
}

/// A `CMake` build: its switches, in the order passed
/// ([`Build::switches`]), and the directory of the release whose
/// `CMakeLists.txt` its project configures, where that is not the
/// release's top -- LLVM's runtimes, `runtimes` of llvm-project's tree,
/// which has none at its top (`libcxx/docs/VendorDocumentation.rst:27-37@llvmorg-23.1.8`).
///
/// Beside a switch's `enable`, `disable`, `set` and `clear`, which are
/// held to the entry of the project's cache they decide, a `CMake` build
/// takes a **`variable`**, spelled `-DN=V`: a variable the project reads
/// but declares no cache entry for (llvm-libgcc's
/// `LLVM_LIBGCC_EXPLICIT_OPT_IN`, read by `if(NOT ...)`), which `CMake`
/// keeps in its cache as given, of type `UNINITIALIZED`; it is held to
/// that entry ([`super::effective`]). A `set` on such a name is refused
/// by its record as ever, so that no option the project does not declare
/// passes for one it does.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Cmake {
    switches: Vec<Switch>,
    directory: Option<ReleasePath>,
}

impl Cmake {
    /// The directory of the release `CMake` configures; none for its top.
    #[must_use]
    pub fn directory(&self) -> Option<&ReleasePath> {
        self.directory.as_ref()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawCmake {
    #[serde(default)]
    directory: Option<ReleasePath>,
    #[serde(default)]
    switches: Vec<Written>,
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
    cmake: Option<RawCmake>,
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
    #[serde(default)]
    go: Option<RawGo>,
    #[serde(default)]
    gn: Option<RawGn>,
    #[serde(default)]
    configure: Option<configure::RawConfigure>,
}

/// Each build kind `raw` writes, with the switches written under it: one
/// for a sound recipe, which [`Build`]'s `try_from` requires.
fn written_kinds(raw: RawBuild) -> Vec<(Build, Vec<Written>)> {
    let empty = || Switches::default();
    [
        raw.autotools.map(|raw| {
            let autotools = Autotools {
                switches: Vec::new(),
                directory: raw.directory,
                apart: raw.apart.map(|said| said.verified_in),
                baseline: raw.baseline,
                beside: raw.beside,
                autoconf: raw.autoconf,
                unread: raw.unread,
                dickey: raw.dickey.map(|said| said.verified_in),
                builddir: raw.builddir.map(|said| said.verified_in),
                bootstrap: raw.bootstrap,
                install: raw.install,
                definitions: raw.definitions.map(Box::new),
                moment: raw.moment.map(Box::new),
            };
            (Build::Autotools(autotools), raw.switches)
        }),
        raw.meson.map(|raw| (Build::Meson(empty()), raw.switches)),
        raw.cmake.map(|raw| {
            let cmake = Cmake {
                switches: Vec::new(),
                directory: raw.directory,
            };
            (Build::Cmake(cmake), raw.switches)
        }),
        raw.make.map(|raw| {
            let make = Make {
                configure: raw.configure,
                platform: raw.platform,
                install: raw.install,
                switches: Vec::new(),
            };
            (Build::Make(make), raw.switches)
        }),
        raw.makefile.map(|raw| {
            let makefile = Makefile {
                directory: raw.directory,
                directories: raw.directories,
                targets: raw.targets,
                install: raw.install,
                flags: raw.flags.map(Box::new),
                switches: Vec::new(),
            };
            (Build::Makefile(makefile), raw.switches)
        }),
        raw.cargo.map(|raw| {
            let cargo = Cargo {
                directory: raw.directory,
                switches: Vec::new(),
                crates: raw.crates,
                library: raw.library,
            };
            (Build::Cargo(cargo), raw.switches)
        }),
        raw.kernel.map(|raw| {
            let kernel = Kernel {
                configuration: raw.configuration,
                test_modules: raw.test_modules,
                switches: Vec::new(),
            };
            (Build::Kernel(kernel), raw.switches)
        }),
        raw.headers
            .map(|headers| (Build::Headers(headers), Vec::new())),
        raw.go.map(|raw| {
            let go = Go {
                directory: raw.directory,
                programs: raw.programs,
                embedded: raw.embedded,
                definitions: raw.definitions,
                switches: Vec::new(),
            };
            (Build::Go(go), raw.switches)
        }),
        raw.gn.map(RawGn::split),
        raw.configure.map(|raw| {
            let configure = Configure {
                records: raw.records,
                compiler: raw.compiler.map(|said| said.verified_in),
                licence: raw.licence,
                components: raw.components,
                switches: Vec::new(),
            };
            (Build::Configure(configure), raw.switches)
        }),
    ]
    .into_iter()
    .flatten()
    .collect()
}

impl TryFrom<RawBuild> for Build {
    type Error = Unbuildable;

    /// The one kind written, each of its switches spelled by it and held to
    /// what of its record it decides: a switch the kind does not spell, an
    /// autotools switch without its symbol, another kind's with one, or a
    /// meson switch on what the plan sets itself is refused here, so that
    /// no build holds one.
    fn try_from(raw: RawBuild) -> Result<Self, Unbuildable> {
        let kinds = written_kinds(raw);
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
        build.sound()?;
        Ok(build)
    }
}

impl Build {
    /// Whether what a Go, a GN or a configure build says besides its switches holds
    /// together with them.
    fn sound(&self) -> Result<(), Unbuildable> {
        match self {
            Self::Go(go) => go.sound(),
            Self::Gn(gn) => gn.sound(),
            Self::Configure(configure) => configure.sound(),
            Self::Makefile(makefile) => makefile.sound(),
            _ => Ok(()),
        }
    }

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
            Self::Go(_) => "go",
            Self::Gn(_) => "gn",
            Self::Configure(_) => "configure",
        }
    }

    /// Whether it is built by the kernel's own Makefile and configuration,
    /// which no setting of the profile reaches.
    #[must_use]
    pub fn kernel_s_own(&self) -> bool {
        matches!(self, Self::Kernel(_) | Self::Headers(_))
    }

    /// Whether it installs nothing itself, so that the plan lays each output
    /// from where the build leaves it: cargo's, Go's, GN's, and a Makefile's
    /// without install targets (NSS's).
    #[must_use]
    pub fn installs_nothing(&self) -> bool {
        match self {
            Self::Cargo(_) | Self::Go(_) | Self::Gn(_) => true,
            Self::Makefile(makefile) => makefile.install.is_none(),
            _ => false,
        }
    }

    /// Whether its compiler and every flag of it come from its own build
    /// files, which no variable of the environment reaches: the kernel's
    /// Makefile, and GN's, which reads no variable at all.
    #[must_use]
    pub fn own_compiler(&self) -> bool {
        self.kernel_s_own() || matches!(self, Self::Gn(_))
    }

    /// The releases unpacked beside its own.
    #[must_use]
    pub fn beside(&self) -> &[Beside] {
        match self {
            Self::Autotools(autotools) => &autotools.beside,
            _ => &[],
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
            // A Makefile that sets its own flags keeps its own optimisation
            // in them, before the variable the line's are given by (NSS's
            // `OPTIMIZER`, by `BUILD_OPT`).
            Self::Makefile(makefile) if makefile.flags.is_some() => Release::Option {
                level: "its Makefile's own compile line, which keeps its optimisation level before \
                        the variable the line's flags are given by, so that a level there would be \
                        a second way to the one choice",
            },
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
            Self::Configure(_) => Release::Option {
                level: "its configure adds its own optimisation flags after the environment's \
                        (FFmpeg's optflags, libvpx's optimizations), so a CFLAGS level changes \
                        nothing",
            },
            Self::Cargo(_) => Release::Profile,
            // The go command builds one way, optimised: it has no release
            // configuration to ask for, and no setting of the profile
            // changes its optimisation. GN takes no flag of the
            // environment: its release configuration is its argument, which
            // the plan passes (`GN_RELEASE`).
            Self::Kernel(_) | Self::Headers(_) | Self::Go(_) | Self::Gn(_) => Release::Own,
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
            Self::Autotools(autotools) => &autotools.switches,
            Self::Meson(switches) => &switches.switches,
            Self::Cmake(cmake) => &cmake.switches,
            Self::Kernel(kernel) => &kernel.switches,
            Self::Make(make) => &make.switches,
            Self::Makefile(makefile) => &makefile.switches,
            Self::Cargo(cargo) => &cargo.switches,
            Self::Headers(_) => &[],
            Self::Go(go) => &go.switches,
            Self::Gn(gn) => &gn.switches,
            Self::Configure(configure) => &configure.switches,
        }
    }

    fn switches_mut(&mut self) -> Option<&mut Vec<Switch>> {
        match self {
            Self::Autotools(autotools) => Some(&mut autotools.switches),
            Self::Meson(switches) => Some(&mut switches.switches),
            Self::Cmake(cmake) => Some(&mut cmake.switches),
            Self::Kernel(kernel) => Some(&mut kernel.switches),
            Self::Make(make) => Some(&mut make.switches),
            Self::Makefile(makefile) => Some(&mut makefile.switches),
            Self::Cargo(cargo) => Some(&mut cargo.switches),
            Self::Headers(_) => None,
            Self::Go(go) => Some(&mut go.switches),
            Self::Gn(gn) => Some(&mut gn.switches),
            Self::Configure(configure) => Some(&mut configure.switches),
        }
    }

    /// Whether `written` sets an option this kind leaves to another: the
    /// plan's, the build system's or the hardening's refused whatever its
    /// reason, the release's own unless a measurement departs from it.
    fn owned(&self, written: &Written) -> Result<(), Unbuildable> {
        let name = || written.toggle.name().to_string();
        match owner(self, written.toggle.name().as_str()) {
            Some(Owner::Plan { passed, instead }) => Err(Unbuildable::PlanOwned {
                name: name(),
                kind: self.kind(),
                passed,
                instead,
            }),
            Some(Owner::BuildSystem) => Err(Unbuildable::BuildSystemOwned(name())),
            Some(Owner::Hardening) => Err(Unbuildable::HardeningOwned(name())),
            Some(Owner::Release) if !matches!(written.reason, Reason::Measurement(_)) => {
                Err(Unbuildable::ReleaseUnmeasured(name()))
            }
            Some(Owner::Release) | None => Ok(()),
        }
    }

    /// `written` as this kind takes it: spelled, and held to the entry of
    /// its record it decides.
    pub(crate) fn planned(&self, written: Written) -> Result<Switch, Unbuildable> {
        let spelled = self.spelled(&written.toggle)?;
        let name = || written.toggle.name().to_string();
        // Whose option it is comes first: one the plan, the build system or
        // the release owns is refused by that, whatever its spelling.
        self.owned(&written)?;
        let (grammar, what) = self.grammar(&written.toggle);
        grammar.held(written.toggle.name().as_str(), what)?;
        if let Self::Configure(_) = self {
            return configure::planned(written, spelled);
        }
        let named = match self {
            Self::Autotools(autotools) if autotools.unread.is_some() => {
                // A record nothing reads: no switch of it names a symbol,
                // and each says why it is held by nothing.
                if written.symbol.is_some() {
                    return Err(Unbuildable::UnreadSymbol(name()));
                }
                if written.module.is_some() {
                    return Err(Unbuildable::Module(name()));
                }
                return Ok(Switch {
                    toggle: written.toggle,
                    verified_in: written.verified_in,
                    reason: written.reason,
                    spelled,
                    held: Err(Unheld::Unread),
                    derived: written.derived,
                    module: None,
                });
            }
            Self::Autotools(_) | Self::Headers(_) | Self::Configure(_) => None,
            Self::Meson(_) => Some(Named::Meson),
            Self::Cmake(_) => Some(Named::Cmake),
            Self::Make(_) => Some(Named::Make),
            Self::Makefile(_) => Some(Named::Makefile),
            Self::Cargo(_) => Some(Named::Cargo),
            Self::Kernel(_) => Some(Named::Kernel),
            Self::Go(_) => Some(Named::Go),
            Self::Gn(_) => Some(Named::Gn),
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
        if let Self::Makefile(makefile) = self
            && (makefile.flags()).is_some_and(|flags| flags.names(written.toggle.name().as_str()))
        {
            return Err(Unbuildable::FlagsOwned(name()));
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
            Self::Cargo(_) => (Grammar::Feature, "a cargo switch's feature"),
            Self::Kernel(_) | Self::Headers(_) => (Grammar::Symbol, "a kernel switch's symbol"),
            Self::Go(_) => (Grammar::Go, "a go switch's tag or variable"),
            Self::Gn(_) => (Grammar::Variable, "a gn argument's name"),
            Self::Configure(_) => (Grammar::Autoconf, "a configure switch's name"),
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

    /// Each switch that takes its value from the release, given it from
    /// `release` and spelled and held again with it.
    ///
    /// # Errors
    ///
    /// [`Unbuildable::Underived`]: a part the recipe does not say.
    pub(crate) fn derive(&mut self, release: &ReleaseIdentity<'_>) -> Result<(), Unbuildable> {
        let Some(place) = self.switches_mut() else {
            return Ok(());
        };
        let switches = std::mem::take(place);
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
        // Put back in the place taken from: found again, as `planned` read
        // the build.
        self.switches_mut()
            .into_iter()
            .for_each(|place| std::mem::swap(place, &mut given));
        Ok(())
    }

    /// The component list its components are of, where its recipe is read
    /// without it yet: none for every build that names none, and for one
    /// whose components are its switches already.
    #[must_use]
    pub fn unlisted(&self) -> Option<&Listed> {
        match self {
            Self::Configure(configure) => configure
                .components
                .as_ref()
                .filter(|listed| !listed.resolved),
            _ => None,
        }
    }

    /// Its components of `list`, made switches after its own, and its
    /// `disable: everything` held to the set its build of `list` carries.
    ///
    /// # Errors
    ///
    /// [`Unbuildable::ComponentBuild`]: a build `list` does not name;
    /// [`Unbuildable::Resolved`]: components resolved before.
    pub(crate) fn listed(
        &mut self,
        list: &crate::components::ComponentList,
    ) -> Result<(), Unbuildable> {
        match self {
            Self::Configure(configure) => configure.resolve(list),
            _ => Ok(()),
        }
    }

    /// `toggle` as this kind spells it on its command line or in its
    /// configuration.
    fn spelled(&self, toggle: &Toggle) -> Result<String, Unbuildable> {
        let spelled = match (self, toggle) {
            (Self::Autotools(_) | Self::Configure(_), Toggle::Enable(name, None)) => {
                Some(format!("--enable-{name}"))
            }
            (Self::Autotools(_) | Self::Configure(_), Toggle::Enable(name, Some(value))) => {
                Some(format!("--enable-{name}={value}"))
            }
            (Self::Autotools(_) | Self::Configure(_), Toggle::Disable(name)) => {
                Some(format!("--disable-{name}"))
            }
            (Self::Autotools(_), Toggle::With(name, None)) => Some(format!("--with-{name}")),
            (Self::Autotools(_), Toggle::With(name, Some(value))) => {
                Some(format!("--with-{name}={value}"))
            }
            (Self::Autotools(_), Toggle::Without(name)) => Some(format!("--without-{name}")),
            (Self::Autotools(_) | Self::Configure(_), Toggle::Set(name, value))
                if !feature_or_package(name) =>
            {
                Some(format!("--{name}={value}"))
            }
            (Self::Make(_), Toggle::Set(name, value)) => Some(format!("--{name}={value}")),
            (Self::Cmake(_), Toggle::Variable(name, value)) => Some(format!("-D{name}={value}")),
            (Self::Autotools(_) | Self::Makefile(_), Toggle::Variable(name, value)) => {
                Some(format!("{name}={value}"))
            }
            (Self::Meson(_), Toggle::Enable(name, None)) => Some(format!("-D{name}=enabled")),
            (Self::Meson(_), Toggle::Disable(name)) => Some(format!("-D{name}=disabled")),
            (Self::Meson(_) | Self::Cmake(_), Toggle::Set(name, value)) => {
                Some(format!("-D{name}={value}"))
            }
            (Self::Meson(_) | Self::Cmake(_), Toggle::Clear(name)) => Some(format!("-D{name}=")),
            (Self::Cmake(_), Toggle::Enable(name, None)) => Some(format!("-D{name}=ON")),
            (Self::Cmake(_), Toggle::Disable(name)) => Some(format!("-D{name}=OFF")),
            (Self::Make(_), Toggle::Enable(name, None)) => Some(format!("enable-{name}")),
            (Self::Make(_), Toggle::Disable(name)) => Some(format!("no-{name}")),
            (Self::Cargo(_), Toggle::Disable(name)) if name.as_str() == "default" => {
                Some("--no-default-features".to_owned())
            }
            (Self::Kernel(_), Toggle::Enable(name, None)) => Some(format!("CONFIG_{name}=y")),
            (Self::Kernel(_), Toggle::Disable(name)) => Some(format!("# CONFIG_{name} is not set")),
            (Self::Kernel(_), Toggle::Set(name, value)) if !on_or_off(value) => {
                Some(format!("CONFIG_{name}={}", kconfig_value(value.as_str())))
            }
            (Self::Kernel(_), Toggle::Clear(name)) => Some(format!("CONFIG_{name}=\"\"")),
            (Self::Go(_), Toggle::Enable(name, None)) if name.as_str() == CGO => {
                Some("CGO_ENABLED=1".to_owned())
            }
            (Self::Go(_), Toggle::Disable(name)) if name.as_str() == CGO => {
                Some("CGO_ENABLED=0".to_owned())
            }
            (Self::Cargo(_) | Self::Go(_), Toggle::Enable(name, None)) => Some(name.to_string()),
            (Self::Go(_), Toggle::Set(name, value)) => Some(format!("-X {name}={value}")),
            (Self::Gn(_), Toggle::Enable(name, None)) => Some(format!("{name}=true")),
            (Self::Gn(_), Toggle::Disable(name)) => Some(format!("{name}=false")),
            (Self::Gn(_), Toggle::Set(name, value))
                if !matches!(value.as_str(), "true" | "false") =>
            {
                Some(format!("{name}={}", gn::literal(value.as_str())))
            }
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
                Self::Configure(_) if matches!(toggle, Toggle::Set(..)) => {
                    ": configure's --enable- and --disable- options are switches of those \
                     kinds, each with its value"
                }
                _ if matches!(toggle, Toggle::Enable(_, Some(_))) => {
                    ": only configure enables a feature with a value"
                }
                Self::Kernel(_) if matches!(toggle, Toggle::Set(..)) => {
                    ": a kernel symbol is turned on by an enable and off by a disable"
                }
                Self::Go(_) => {
                    ": go is given the tags it builds with, and turns off only cgo, a constraint \
                     Go itself decides"
                }
                Self::Gn(_) if matches!(toggle, Toggle::Set(..)) => {
                    ": a gn argument is set to true by an enable and to false by a disable; a set \
                     gives an integer or a string"
                }
                _ => "",
            },
        })
    }
}

#[cfg(test)]
mod tests;
