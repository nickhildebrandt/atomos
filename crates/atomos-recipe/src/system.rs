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
//! | `headers` | -- | -- | -- | -- | -- |
//!
//! `make` is a Makefile configured by the project's own script in
//! OpenSSL's grammar (`Configure`: `enable-N`, `no-N`, `--N=V`). `clear`
//! sets a string option to nothing, where the empty string is a value the
//! project gives a meaning of its own (systemd's `dns-servers`: no
//! fallback server at all) -- a [`Word`] is never empty, so it is a kind of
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
//!   2.70, which added `--runstatedir`;
//! - **`unread`**: why its configuration's record is not read and held,
//!   where it is no one `config.log` -- GCC's and binutils' configure write
//!   one per directory and target library, and their valued switches decide
//!   no conditional, definition or summary line
//!   ([`super::effective::Unheld`]). Such a build's switches name no symbol
//!   and are held by nothing; the field says so in the recipe, and the
//!   golden of its plans shows it;
//! - **`for_target`**: that it builds libraries for its target, linked by
//!   `LDFLAGS_FOR_TARGET`, which the plan gives the line's link line (GCC's
//!   runtime libraries).

use std::fmt;

use serde::Deserialize;

use super::effective::{self, Named, Requested, Unheld};
use super::profile::{CMAKE_RELEASE, Language, MESON_RELEASE, Release};
use super::reason::Reason;
use super::source::Source;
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

/// A switch as a recipe writes it, before its build's kind spells it: read
/// whole, and opened only by the build that spells it ([`Switch`]).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, try_from = "RawSwitch")]
pub struct Written {
    toggle: Toggle,
    verified_in: Citations,
    reason: Reason,
    /// For an autotools build, what of `config.log` it decides; none for
    /// every other kind, whose record names the switch itself.
    symbol: Option<Symbol>,
    /// What its symbol records where the package records it otherwise than
    /// the switch's own value: a definition or an output variable only.
    records: Option<String>,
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
    /// and not defined where it disables it; or defined as the value the
    /// recipe says it `records` (glibc's `STACK_PROTECTOR_LEVEL` 3 for
    /// `--enable-stack-protector=strong`).
    Define(Word),
    /// A line of the summary `configure` logs last as its result
    /// (util-linux's `Python:`), by its label: `yes` where the switch
    /// enables or uses something and `no` where it disables it, as the
    /// summary is read ([`crate::effective`]) -- for a switch whose result
    /// the package keeps in no conditional or definition of its own.
    Summary(Label),
    /// An output variable of `configure` (`AC_SUBST`), as `config.log`
    /// lists it: the value a switch sets, `yes` where it enables or uses
    /// something and `no` where it disables it -- or the value the recipe
    /// says it `records` (glibc's `libc_cv_fortify_source`). For a package
    /// whose `configure` writes its choices into its own files rather than
    /// conditionals or definitions (glibc's `config.make`).
    Output(Word),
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
    /// A value of configure's cache, given on its command line.
    Variable(Word, Word),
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
            Self::Variable(..) => "variable",
        }
    }

    /// Whether it turns something on -- `enable`, `with` -- rather than
    /// off.
    #[must_use]
    pub fn turns_on(&self) -> bool {
        matches!(self, Self::Enable(_) | Self::With(..))
    }

    /// The value it sets, where it sets one: `with` given one, `set`,
    /// `variable`, and `clear` its empty one.
    #[must_use]
    pub fn value(&self) -> Option<&str> {
        match self {
            Self::With(_, Some(value)) | Self::Set(_, value) | Self::Variable(_, value) => {
                Some(value.as_str())
            }
            Self::Clear(_) => Some(""),
            Self::Enable(_) | Self::Disable(_) | Self::With(_, None) | Self::Without(_) => None,
        }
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
    summary: Option<Label>,
    #[serde(default)]
    output: Option<Word>,
    #[serde(default)]
    records: Option<String>,
}

/// Why a build, a switch or a check as written is not one.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unbuildable {
    /// A `set` or a `variable` without its value.
    #[error("{0} names no value")]
    Valueless(String),
    /// None, or more than one, of the switch's kinds.
    #[error(
        "a switch is one of enable, disable, with, without, set, clear or variable -- exactly one"
    )]
    NotOneToggle,
    /// A configure variable whose name is no shell variable's, which
    /// configure would take for an option or refuse.
    #[error("variable: {0} is no variable's name (a letter or _, then letters, digits or _)")]
    NotAVariable(String),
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
    /// None, or more than one, build system.
    #[error(
        "a build is one of autotools, meson, cmake, make, cargo, kernel or headers -- exactly one"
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
        "a check is a command, with the tests it sets apart or none, or none with the reason no \
         test is run -- exactly one"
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
    #[error("{0}: a switch names one of conditional, define, summary or output -- at most one")]
    NotOneSymbol(String),
    /// A recorded value that is none, or that a symbol of its kind holds
    /// no value for.
    #[error(
        "{0}: records names the value a define or an output variable holds -- printable ASCII, \
         nothing around it -- and no conditional or summary line holds one"
    )]
    Records(String),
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
             a line of configure's summary or an output variable"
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
    /// An autotools switch that sets a value, which its symbol does not
    /// hold.
    #[error(
        "{0}: a conditional, a summary line and a define without records each say whether \
         something is built, not a value: a switch that sets one names an output variable, or \
         a define with the value it records"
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
        Build::Make(_) | Build::Cargo(_) | Build::Kernel(_) | Build::Headers(_) => None,
    }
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
                return Err(Unbuildable::Valueless(format!("set: {name}")));
            };
            toggles.push((Toggle::Set(name, value), true));
        }
        if let Some(name) = raw.variable {
            let Some(value) = value.clone() else {
                return Err(Unbuildable::Valueless(format!("variable: {name}")));
            };
            if !is_variable_name(name.as_str()) {
                return Err(Unbuildable::NotAVariable(name.to_string()));
            }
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
        let name = toggle.name().to_string();
        let symbols: Vec<Symbol> = [
            raw.conditional.map(Symbol::Conditional),
            raw.define.map(Symbol::Define),
            raw.summary.map(Symbol::Summary),
            raw.output.map(Symbol::Output),
        ]
        .into_iter()
        .flatten()
        .collect();
        let symbol = match <[Symbol; 1]>::try_from(symbols) {
            Ok([symbol]) => Some(symbol),
            Err(symbols) if symbols.is_empty() => None,
            Err(_) => return Err(Unbuildable::NotOneSymbol(name)),
        };
        let records = raw.records;
        let recordable = matches!(symbol, Some(Symbol::Define(_) | Symbol::Output(_)));
        let printable = |value: &str| {
            !value.is_empty()
                && value.trim() == value
                && value
                    .bytes()
                    .all(|byte| byte.is_ascii_graphic() || byte == b' ')
        };
        if records
            .as_deref()
            .is_some_and(|value| !recordable || !printable(value))
        {
            return Err(Unbuildable::Records(name));
        }
        // A value set is held by an output variable, or by a definition of
        // the value the recipe says it records.
        let holds_value = matches!(symbol, Some(Symbol::Output(_)))
            || (matches!(symbol, Some(Symbol::Define(_))) && records.is_some());
        if valued && symbol.is_some() && !holds_value {
            return Err(Unbuildable::ValuedSymbol(name));
        }
        Ok(Self {
            toggle,
            verified_in: raw.verified_in,
            reason: raw.reason,
            symbol,
            records,
        })
    }
}

/// Whether `name` is a shell variable's name, as configure takes
/// `NAME=VALUE` among its arguments.
fn is_variable_name(name: &str) -> bool {
    let mut bytes = name.bytes();
    bytes
        .next()
        .is_some_and(|first| first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

/// A recipe's build system, the kind the key.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, try_from = "RawBuild")]
pub enum Build {
    /// `configure`, `make`, `make install`: in the source, or apart from it
    /// where the project demands it ([`Autotools::apart`]).
    Autotools(Autotools),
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
    /// The Linux kernel's user-space interface, installed by its own
    /// Makefile: what the C library is built against.
    Headers(Headers),
}

/// An autotools build: its switches, and what of it is not a switch.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Autotools {
    switches: Vec<Switch>,
    apart: Option<Citations>,
    baseline: Option<LevelOption>,
    beside: Vec<Beside>,
    autoconf: Option<Autoconf>,
    unread: Option<String>,
    for_target: Option<Citations>,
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
    /// added: a `configure` of 2.69 refuses it (binutils', GCC's).
    #[must_use]
    pub fn takes_runstatedir(&self) -> bool {
        self.autoconf.is_none()
    }

    /// Why its configuration's record is not read, where it is not.
    #[must_use]
    pub fn unread(&self) -> Option<&str> {
        self.unread.as_deref()
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawAutotools {
    #[serde(default)]
    switches: Vec<Written>,
    #[serde(default)]
    apart: Option<Apart>,
    #[serde(default)]
    baseline: Option<LevelOption>,
    #[serde(default)]
    beside: Vec<Beside>,
    #[serde(default)]
    autoconf: Option<Autoconf>,
    #[serde(default)]
    unread: Option<String>,
    #[serde(default)]
    for_target: Option<Apart>,
}

/// Where a project says a thing of its build that is no switch: that it
/// demands its build apart from its source, or builds libraries for its
/// target too.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Apart {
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
    autotools: Option<RawAutotools>,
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
                    apart: raw.apart.map(|apart| apart.verified_in),
                    baseline: raw.baseline,
                    beside: raw.beside,
                    autoconf: raw.autoconf,
                    unread: raw.unread,
                    for_target: raw.for_target.map(|apart| apart.verified_in),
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
            Self::Autotools(_) | Self::Make(_) => Release::Flags,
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
            Self::Meson(switches) | Self::Cmake(switches) | Self::Kernel(switches) => {
                &switches.switches
            }
            Self::Make(make) => &make.switches,
            Self::Cargo(cargo) => &cargo.switches,
            Self::Headers(_) => &[],
        }
    }

    fn switches_mut(&mut self) -> Option<&mut Vec<Switch>> {
        match self {
            Self::Autotools(autotools) => Some(&mut autotools.switches),
            Self::Meson(switches) | Self::Cmake(switches) | Self::Kernel(switches) => {
                Some(&mut switches.switches)
            }
            Self::Make(make) => Some(&mut make.switches),
            Self::Cargo(cargo) => Some(&mut cargo.switches),
            Self::Headers(_) => None,
        }
    }

    /// `written` as this kind takes it: spelled, and held to the entry of
    /// its record it decides.
    pub(crate) fn planned(&self, written: Written) -> Result<Switch, Unbuildable> {
        let spelled = self.spelled(&written.toggle)?;
        let name = || written.toggle.name().to_string();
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
            Self::Cargo(_) => Some(Named::Cargo),
            Self::Kernel(_) => Some(Named::Kernel),
        };
        let held = match (named, written.symbol) {
            (None, Some(symbol)) => Ok(effective::autotools(
                &spelled,
                &written.toggle,
                symbol,
                written.records,
            )),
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
            (Self::Autotools(_), Toggle::Variable(name, value)) => Some(format!("{name}={value}")),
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
    /// The command, in the release's build directory, after the build;
    /// and the tests set apart from it, where the recipe names any.
    Command(Vec<Word>, Option<SetApart>),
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
        match (raw.command, raw.apart, raw.none) {
            (Some(command), apart, None) if !command.is_empty() => {
                Ok(Self::Command(command, apart))
            }
            (None, None, Some(reason)) if !reason.trim().is_empty() => Ok(Self::None(reason)),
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
        // Every kind but the headers and an unread autotools build is read.
        assert!(cargo.read());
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
            atomos_error::said(&refused)
                .contains("a switch that sets one names an output variable"),
            "{}",
            atomos_error::said(&refused)
        );
    }

    /// Requirement: a switch is held by the output variable it sets or by
    /// the definition it decides, with the text config.log records of it
    /// where that is not the switch's own -- and a recorded text only where
    /// a symbol holds one (the review of gnupart, finding 5: glibc's one
    /// configure). Technique: decision table over the toggle's kind, the
    /// symbol and `records`. Oracle: autoconf's manual ("Setting Output
    /// Variables", "Defining C Preprocessor Symbols") and glibc's
    /// `configure.ac` at 21db70be, as its recipe cites it.
    #[test]
    fn a_switch_is_held_by_its_output_or_the_definition_it_records() {
        let held = |toggle: &str, symbol: &str| {
            let text = format!(
                "autotools:\n  switches:\n    - {toggle}\n      verified_in: [a:1]\n      \
                 reason: {{row: M24.5}}\n{symbol}"
            );
            build(&text).expect(&text).switches()[0]
                .held()
                .map(|requested| requested.said(Format::Autoconf))
                .map_err(Clone::clone)
        };
        for (toggle, symbol, said) in [
            (
                "set: a\n      value: b",
                "      output: a_b\n",
                "output a_b b",
            ),
            (
                "with: a\n      value: -march=x86-64",
                "      output: a\n",
                "output a -march=x86-64",
            ),
            (
                "variable: a\n      value: /usr/lib",
                "      output: a\n",
                "output a /usr/lib",
            ),
            ("enable: a", "      output: use_a\n", "output use_a yes"),
            ("disable: a", "      output: use_a\n", "output use_a no"),
            ("without: a", "      output: have_a\n", "output have_a no"),
            (
                "enable: a",
                "      output: a\n      records: \"=2\"\n",
                "output a =2",
            ),
            (
                "set: a\n      value: strong",
                "      define: LEVEL\n      records: \"3\"\n",
                "define LEVEL 3",
            ),
            (
                "enable: a",
                "      define: CONTROL\n      records: cet_elf_property\n",
                "define CONTROL cet_elf_property",
            ),
        ] {
            assert_eq!(
                held(toggle, symbol),
                Ok(said.to_owned()),
                "{toggle} {symbol}"
            );
        }
        assert_eq!(
            Toggle::With(word("a"), None).value(),
            None,
            "a with without a value sets none"
        );
        // A clear sets its option to the empty string, the value meson's
        // and CMake's `-D<name>=` give it.
        assert_eq!(
            Toggle::Clear(word("a")).value(),
            Some(""),
            "a clear sets the empty value"
        );
    }

    /// Requirement: a recorded text is said only where a definition or an
    /// output variable holds one, printable and with nothing around it, and
    /// a switch that sets a value names a symbol that holds it (the review
    /// of gnupart, finding 5). Technique: one breaker per refusal. Oracle:
    /// the refusal each names.
    #[test]
    fn a_recorded_text_is_one_a_symbol_holds() {
        let refused = |toggle: &str, symbol: &str| {
            let text = format!(
                "autotools:\n  switches:\n    - {toggle}\n      verified_in: [a:1]\n      \
                 reason: {{row: M24.5}}\n{symbol}"
            );
            atomos_error::said(&build(&text).expect_err(&text))
        };
        for (toggle, symbol, says) in [
            (
                "enable: a",
                "      conditional: A\n      records: \"1\"\n",
                "a: records names the value a define or an output variable holds",
            ),
            (
                "enable: a",
                "      summary: A\n      records: \"1\"\n",
                "records names the value",
            ),
            (
                "enable: a",
                "      define: A\n      records: \"\"\n",
                "printable ASCII",
            ),
            (
                "enable: a",
                "      define: A\n      records: \" 1\"\n",
                "printable ASCII",
            ),
            (
                "enable: a",
                "      define: A\n      records: \"\\t\"\n",
                "printable ASCII",
            ),
            (
                "enable: a",
                "      records: \"1\"\n",
                "records names the value",
            ),
            (
                "set: a\n      value: b",
                "      conditional: A\n",
                "a switch that sets one names an output variable",
            ),
            (
                "enable: a",
                "      define: A\n      output: a\n",
                "one of conditional, define, summary or output",
            ),
        ] {
            let said = refused(toggle, symbol);
            assert!(said.contains(says), "{toggle} {symbol}: {said}");
        }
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

    /// Requirement: no switch sets the build type the plan passes and
    /// holds, nor a setting of the build system's own -- the compiler, the
    /// flags, which are the profile's, instrumentation, what the build
    /// system includes; a switch of the release's level, LTO, PGO or
    /// assertions stands only with a measurement for its reason -- else
    /// pcre2 with `set: CMAKE_BUILD_TYPE, value: MinSizeRel`, systemd with
    /// `set: b_lto` or an autotools recipe with `variable: CFLAGS` departed
    /// with no measurement (M24.55; review of fix round 1, finding 2).
    /// Technique: decision table over the options of each kind and each
    /// kind of reason. Oracle: meson's built-in options (`b_`, `_args`,
    /// `build.`), `CMake`'s variables (`CMAKE_`) and Autoconf's precious
    /// variables of the compiler.
    #[test]
    fn the_build_type_and_the_flags_are_no_switch_s_and_the_release_s_options_are_measured() {
        let reason = |reason: &str| format!("      verified_in: [a:1]\n      reason: {reason}\n");
        let said = |kind: &str, toggle: &str, reason: &str| {
            build(&format!("{kind}:\n  switches:\n    - {toggle}\n{reason}"))
                .map(|_| ())
                .map_err(|refused| atomos_error::said(&refused))
        };
        let row = reason("{row: M24.18}");
        let measured = reason("{measurement: 449}");
        for (kind, toggle, says) in [
            (
                "meson",
                "set: buildtype\n      value: minsize",
                "buildtype: every meson build is configured with --buildtype=release",
            ),
            (
                "cmake",
                "set: CMAKE_BUILD_TYPE\n      value: MinSizeRel",
                "CMAKE_BUILD_TYPE: every cmake build is configured with \
                 -DCMAKE_BUILD_TYPE=Release",
            ),
        ] {
            for reason in [&row, &measured] {
                let why = said(kind, toggle, reason).expect_err(toggle);
                assert!(why.contains(says), "{toggle}: {why}");
            }
        }
        // The build system's own settings, by the mark of its names: none
        // stands, with any reason (the review of fix round 1's own review,
        // items 1 and 3).
        for (kind, toggle) in [
            ("meson", "set: c_args\n      value: -O0"),
            ("meson", "set: objc_args\n      value: -O0"),
            ("meson", "set: build.c_args\n      value: -O0"),
            ("meson", "set: b_sanitize\n      value: address"),
            ("meson", "enable: b_coverage"),
            ("cmake", "set: CMAKE_C_FLAGS\n      value: -O0"),
            ("cmake", "set: CMAKE_ASM_FLAGS\n      value: -O0"),
            (
                "cmake",
                "set: CMAKE_C_COMPILER_LAUNCHER\n      value: ccache",
            ),
            (
                "cmake",
                "set: CMAKE_PROJECT_INCLUDE\n      value: /tmp/x.cmake",
            ),
            ("autotools", "variable: CFLAGS\n      value: -O0"),
            ("autotools", "variable: LDFLAGS\n      value: -Wl,-z,lazy"),
            ("autotools", "variable: CC\n      value: tcc"),
        ] {
            for reason in [&row, &measured] {
                let why = said(kind, toggle, reason).expect_err(toggle);
                assert!(
                    why.contains(": a setting of the build system's own, not its project's"),
                    "{toggle}: {why}"
                );
            }
        }
        for (kind, toggle) in [
            ("meson", "set: optimization\n      value: s"),
            ("meson", "enable: debug"),
            ("meson", "set: b_lto\n      value: \"true\""),
            ("meson", "set: b_pgo\n      value: use"),
            ("meson", "set: b_ndebug\n      value: \"true\""),
            ("cmake", "enable: CMAKE_INTERPROCEDURAL_OPTIMIZATION"),
            ("cmake", "set: CMAKE_C_FLAGS_RELEASE\n      value: -Os"),
            (
                "cmake",
                "set: CMAKE_EXE_LINKER_FLAGS_RELEASE\n      value: -s",
            ),
        ] {
            let why =
                said(kind, toggle, &reason("{decision: D-20261210-0000-2}")).expect_err(toggle);
            assert!(
                why.contains("departs from its project's release only by a measurement"),
                "{toggle}: {why}"
            );
            said(kind, toggle, &measured).unwrap_or_else(|why| panic!("{toggle}, measured: {why}"));
        }
        // An option of the project's own stands with any reason: meson's,
        // `CMake`'s, and a cache variable of configure's (glibc's).
        for (kind, toggle) in [
            ("meson", "set: mode\n      value: release"),
            ("cmake", "enable: BUILD_SHARED_LIBS"),
            (
                "autotools",
                "variable: libc_cv_slibdir\n      value: /usr/lib\n      output: libc_cv_slibdir",
            ),
        ] {
            said(kind, toggle, &row).unwrap_or_else(|why| panic!("{toggle}: {why}"));
        }
    }

    /// Requirement: an autotools build of the toolchain says how its
    /// project builds it -- a cache variable on configure's command line,
    /// a directory apart, the option of the line's level, releases beside
    /// it, the autoconf of an older configure, and why its record is unread
    /// -- and the kernel's headers take no switch (brief gnupart, item 1).
    /// Technique: equivalence partitioning of each field, valid and not.
    /// Oracle: autoconf's manual ("Setting Output Variables"), GCC's
    /// installation manual, glibc's `INSTALL`.
    #[test]
    fn a_toolchain_build_says_how_its_project_builds_it() {
        let reason = "      verified_in: [a:1]\n      reason: {row: M24.5}\n";
        let built = build(&format!(
            "autotools:\n  unread: \"one record per directory\"\n  apart:\n    verified_in: \
             [INSTALL:1]\n  baseline:\n    with: arch\n    verified_in: [install.texi:2]\n  \
             autoconf:\n    version: \"2.69\"\n    verified_in: [configure:3]\n  switches:\n    \
             - variable: libc_cv_slibdir\n      value: /usr/lib\n{reason}"
        ))
        .expect("a toolchain build");
        let Build::Autotools(autotools) = &built else {
            panic!("an autotools build: {built:?}");
        };
        assert_eq!(autotools.unread(), Some("one record per directory"));
        assert_eq!(autotools.apart().map(|cited| cited.iter().count()), Some(1));
        assert_eq!(
            autotools.baseline().map(|option| option.with.as_str()),
            Some("arch")
        );
        assert!(!autotools.takes_runstatedir());
        assert!(!built.read() && built.beside().is_empty() && !built.kernel_s_own());
        let switch = &built.switches()[0];
        assert_eq!(switch.spelled(), "libc_cv_slibdir=/usr/lib");
        assert_eq!(switch.toggle().name().as_str(), "libc_cv_slibdir");
        assert_eq!(switch.toggle().kind(), "variable");
        assert_eq!(
            switch.held().map_err(|unheld| atomos_error::said(unheld)),
            Err("the build's record is unread, as its recipe says why".to_owned())
        );
        // A read autotools build takes runstatedir and is read.
        let read = build("autotools: {}\n").expect("a read build");
        assert!(read.read());
        let Build::Autotools(plain) = &read else {
            panic!("an autotools build: {read:?}");
        };
        assert!(plain.takes_runstatedir() && plain.apart().is_none());
        assert!(plain.baseline().is_none() && plain.unread().is_none());
        // The kernel's headers: its own make, no switch, no record.
        let headers = build("headers: {}\n").expect("headers");
        assert_eq!(headers.kind(), "headers");
        assert!(headers.kernel_s_own() && !headers.read() && headers.switches().is_empty());
        assert!(headers.spelled(&Toggle::Enable(word("a"))).is_err());
        for (text, says) in [
            (
                format!("autotools:\n  switches:\n    - variable: a\n{reason}"),
                "variable: a names no value",
            ),
            (
                format!("autotools:\n  switches:\n    - variable: 1a\n      value: b\n{reason}"),
                "1a is no variable's name",
            ),
            (
                format!(
                    "autotools:\n  unread: x\n  switches:\n    - enable: a\n{reason}      \
                     define: HAVE_A\n"
                ),
                "the build's record is unread",
            ),
            (
                "autotools:\n  autoconf:\n    version: \"2.72\"\n    verified_in: [a:1]\n"
                    .to_owned(),
                "autoconf 2.72 is named",
            ),
            (
                format!("meson:\n  switches:\n    - variable: a\n      value: b\n{reason}"),
                "no switch a meson build",
            ),
            ("headers:\n  switches: []\n".to_owned(), "unknown field"),
            (
                "autotools:\n  unread: \" \"\n".to_owned(),
                "whose record is unread says why",
            ),
        ] {
            let refused = build(&text).expect_err(&text);
            assert!(
                atomos_error::said(&refused).contains(says),
                "{text}: {}",
                atomos_error::said(&refused)
            );
        }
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

    /// Requirement: a test the sandbox cannot run as it asks is set apart
    /// by name, each with its reason, by the project's own means -- never
    /// left to fail, never waived -- and only beside a command (the review
    /// of gnupart, finding 3; the coordinator, 2026-12-24 21:41).
    /// Technique: equivalence partitioning of the tests set apart, valid
    /// and not. Oracle: glibc's `INSTALL` (configparms, test-wrapper) and
    /// `Rules` (tests-unsupported) at 21db70be.
    #[test]
    fn a_test_set_apart_is_named_with_its_reason_beside_a_command() {
        let check = |text: &str| atomos_yaml::read::<Check>(text);
        let apart = |tests: &str| {
            format!(
                "apart:\n  file: configparms\n  variable: tests-unsupported\n  wrapper: \
                 test-wrapper\n  run: [make, test]\n  named: t\n  verified_in: [Rules:438]\n  \
                 tests:\n{tests}"
            )
        };
        let one = "    - test: nptl/tst-setuid3\n      reason: \"its ids\"\n";
        let two = format!("{one}    - test: posix/tst-nice\n      reason: \"niceness 0\"\n");
        let read = check(&format!("command: [make, check]\n{}", apart(&two))).expect("apart");
        assert_eq!(
            read.to_string(),
            "make check, apart and in a guest: nptl/tst-setuid3 posix/tst-nice"
        );
        let super::Check::Command(_, Some(set)) = &read else {
            panic!("a command with tests apart: {read:?}");
        };
        assert_eq!(set.tests[1].reason, "niceness 0");
        for (text, says) in [
            (apart(one), "a check is a command"),
            (format!("none: x\n{}", apart(one)), "a check is a command"),
            (
                format!("command: [make]\n{}", apart("    []\n")),
                "the tests a check sets apart are named",
            ),
            (
                format!(
                    "command: [make]\n{}",
                    apart("    - test: tst-nice\n      reason: \"niceness 0\"\n")
                ),
                "each as its suite names it (directory/name)",
            ),
            (
                format!(
                    "command: [make]\n{}",
                    apart("    - test: posix/tst-nice\n      reason: \" \"\n")
                ),
                "each with the reason",
            ),
        ] {
            let refused = check(&text).expect_err(&text);
            assert!(
                atomos_error::said(&refused).contains(says),
                "{text}: {}",
                atomos_error::said(&refused)
            );
        }
    }
}
