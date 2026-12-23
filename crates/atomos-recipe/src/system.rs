// SPDX-License-Identifier: Apache-2.0

//! How a recipe builds: its build system's kind, the kind the key (decision
//! 0282, S3), with the switches it sets -- each a typed value with where
//! the release's own build file says what it does -- and how the release's
//! own tests are run.
//!
//! The six kinds, and how each spells a switch:
//!
//! | Kind | `enable` | `disable` | `with` / `without` | `set` |
//! |---|---|---|---|---|
//! | `autotools` | `--enable-N` | `--disable-N` | `--with-N[=V]` / `--without-N` | `--N=V` |
//! | `headers` | -- | -- | -- | -- |
//! | `meson` | `-DN=enabled` | `-DN=disabled` | -- | `-DN=V` |
//! | `cmake` | `-DN=ON` | `-DN=OFF` | -- | `-DN=V` |
//! | `make` | `enable-N` | `no-N` | -- | `--N=V` |
//! | `cargo` | the feature `N` | `default` only: `--no-default-features` | -- | -- |
//! | `kernel` | `CONFIG_N=y` | `# CONFIG_N is not set` | -- | `CONFIG_N=V` |
//!
//! `make` is a Makefile configured by the project's own script in
//! OpenSSL's grammar (`Configure`: `enable-N`, `no-N`, `--N=V`). `headers`
//! is the Linux kernel's own installation of its user-space interface
//! (`make headers_install`), which takes no switch. A switch a kind does not
//! spell is refused where it is written.
//!
//! An `autotools` build also takes, besides its switches:
//!
//! - **a `variable`**, spelled `N=V`: a value of configure's cache given on
//!   its command line, autoconf's documented way to settle a test the
//!   project leaves to the builder (glibc's `libc_cv_slibdir`, where x86-64
//!   would otherwise put the C library in `/lib64`);
//! - **its `baseline`**: the option by which the build takes the line's
//!   processor level as its own default (GCC's `--with-arch`), so that what
//!   a compiler of the toolchain makes is for the line's level without any
//!   recipe naming it -- the value is the line's, never the recipe's;
//! - **releases `beside` it**: a further release unpacked into a directory
//!   of the source tree, where the project's own documentation builds it as
//!   part of its own (GCC's GMP, MPFR and MPC), each pinned and
//!   authenticated as a source is.

use std::fmt;

use serde::Deserialize;

use super::profile::Language;
use super::source::Source;
use super::value::{Citations, Sha256, Word};

/// One switch a recipe sets, and where its release's build file says what
/// it does.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, try_from = "RawSwitch")]
pub struct Switch {
    /// What it sets.
    pub toggle: Toggle,
    /// Where the release's build file says it, at least one place.
    pub verified_in: Citations,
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
            Self::Variable(..) => "variable",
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
    variable: Option<Word>,
    #[serde(default)]
    value: Option<Word>,
    verified_in: Citations,
}

/// Why a build, a switch or a check as written is not one.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unbuildable {
    /// A `set` without its value.
    #[error("{0} names no value")]
    Valueless(String),
    /// None, or more than one, of the switch's kinds.
    #[error("a switch is one of enable, disable, with, without, set or variable -- exactly one")]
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
    /// None, or both, of a check's command and its reason.
    #[error("a check is a command, or none with the reason no test is run -- exactly one")]
    NotOneCheck,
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

impl TryFrom<RawSwitch> for Switch {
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
        if let Some(name) = raw.with {
            toggles.push((Toggle::With(name, value.clone()), true));
        }
        for (name, variable) in [(raw.set, false), (raw.variable, true)] {
            let Some(name) = name else { continue };
            let Some(value) = value.clone() else {
                return Err(Unbuildable::Valueless(name.to_string()));
            };
            let toggle = if variable {
                if !is_variable_name(name.as_str()) {
                    return Err(Unbuildable::NotAVariable(name.to_string()));
                }
                Toggle::Variable(name, value)
            } else {
                Toggle::Set(name, value)
            };
            toggles.push((toggle, true));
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
        Ok(Self {
            toggle,
            verified_in: raw.verified_in,
        })
    }
}

/// A recipe's build system, the kind the key.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, try_from = "RawBuild")]
pub enum Build {
    /// `configure` run in the build directory, `make`, `make install`.
    Autotools(Autotools),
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
    /// The Linux kernel's user-space interface, installed by its own
    /// Makefile: what the C library is built against.
    Headers(Headers),
}

/// An autotools build: its switches, the option it takes the line's
/// processor level by, and the releases unpacked beside it.
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Autotools {
    /// The switches, in the order passed.
    #[serde(default)]
    pub switches: Vec<Switch>,
    /// The option by which it takes the line's processor level as its own
    /// default, if it has one: `with: arch` is `--with-arch=<level>`.
    #[serde(default)]
    pub baseline: Option<LevelOption>,
    /// Further releases unpacked into its source tree.
    #[serde(default)]
    pub beside: Vec<Beside>,
    /// The autoconf its `configure` was generated by, where it is older
    /// than 2.70: none says a current one.
    #[serde(default)]
    pub autoconf: Option<Autoconf>,
}

impl Autotools {
    /// Whether its `configure` takes `--runstatedir`, which autoconf 2.70
    /// added: a `configure` of 2.69 refuses it (binutils', GCC's).
    #[must_use]
    pub fn takes_runstatedir(&self) -> bool {
        self.autoconf.is_none()
    }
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

/// The switches of a kind that needs nothing else.
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Switches {
    /// The switches, in the order passed.
    #[serde(default)]
    pub switches: Vec<Switch>,
}

/// A Makefile configured by the project's own script (OpenSSL's
/// `Configure`).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Make {
    /// The configuring script, in the release's top directory.
    pub configure: Word,
    /// The platform it is configured for, as the script names it.
    pub platform: Cited,
    /// The Makefile's targets that install what is shipped.
    pub install: Targets,
    /// The switches, in the order passed.
    #[serde(default)]
    pub switches: Vec<Switch>,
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

/// A cargo build.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Cargo {
    /// The package's directory in the release, where its `Cargo.toml` and
    /// `Cargo.lock` are.
    pub directory: Word,
    /// The switches: features enabled, and `default` disabled.
    #[serde(default)]
    pub switches: Vec<Switch>,
    /// The crates its `Cargo.lock` pins that the build compiles, each by
    /// the checksum that lock records: built offline from them.
    #[serde(default)]
    pub crates: Vec<Crate>,
    /// The C library linked from the static archive cargo builds, where the
    /// project's documentation says so -- the soname and the symbol
    /// versions a `cdylib` cannot carry.
    #[serde(default)]
    pub library: Option<Library>,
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawBuild {
    #[serde(default)]
    autotools: Option<Autotools>,
    #[serde(default)]
    meson: Option<Switches>,
    #[serde(default)]
    cmake: Option<Switches>,
    #[serde(default)]
    make: Option<Make>,
    #[serde(default)]
    cargo: Option<Cargo>,
    #[serde(default)]
    kernel: Option<Switches>,
    #[serde(default)]
    headers: Option<Headers>,
}

impl TryFrom<RawBuild> for Build {
    type Error = Unbuildable;

    fn try_from(raw: RawBuild) -> Result<Self, Unbuildable> {
        let kinds: Vec<Self> = [
            raw.autotools.map(Self::Autotools),
            raw.meson.map(Self::Meson),
            raw.cmake.map(Self::Cmake),
            raw.make.map(Self::Make),
            raw.cargo.map(Self::Cargo),
            raw.kernel.map(Self::Kernel),
            raw.headers.map(Self::Headers),
        ]
        .into_iter()
        .flatten()
        .collect();
        let [build] = <[Self; 1]>::try_from(kinds).map_err(|_| Unbuildable::NotOneKind)?;
        for switch in build.switches() {
            build.spelled(&switch.toggle)?;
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

    /// `toggle` as this kind spells it on its command line or in its
    /// configuration.
    ///
    /// # Errors
    ///
    /// A switch the kind does not spell, said.
    pub fn spelled(&self, toggle: &Toggle) -> Result<String, Unbuildable> {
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
    use super::{Build, Check, Switch, Toggle};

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
                "cargo:\n  directory: x\n  switches:\n    - disable: gz\n      verified_in: [a:1]\n",
                "disables only",
            ),
            (
                "meson:\n  switches:\n    - with: a\n      verified_in: [a:1]\n",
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
        let switch = |text: &str| atomos_yaml::read::<Switch>(text);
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
            let refused = switch(text).expect_err(text);
            assert!(
                refused.to_string().contains(says),
                "{text}: {}",
                atomos_error::said(&refused)
            );
        }
        let read = switch("with: a\nvalue: b\nverified_in: [configure.ac:1]\n").expect("with");
        assert_eq!(read.toggle, Toggle::With(word("a"), Some(word("b"))));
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

    /// Requirement: a configure variable is autotools' alone, spelled
    /// `N=V` with its value; the kernel's headers take no switch, nothing
    /// of the profile and no release beside them (autoconf's `VAR=VALUE`
    /// argument; Linux's `make headers_install`). Technique: decision table
    /// over kind and toggle. Oracle: autoconf's manual, "Defining
    /// Variables".
    #[test]
    fn a_configure_variable_is_autotools_alone_and_headers_take_nothing() {
        let variable = Toggle::Variable(word("libc_cv_slibdir"), word("/usr/lib"));
        let autotools = build("autotools: {}\n").expect("autotools");
        assert_eq!(
            autotools.spelled(&variable),
            Ok("libc_cv_slibdir=/usr/lib".to_owned())
        );
        for other in ["meson: {}\n", "kernel: {}\n", "headers: {}\n"] {
            assert!(
                build(other).expect(other).spelled(&variable).is_err(),
                "{other}"
            );
        }
        let headers = build("headers: {}\n").expect("headers");
        assert_eq!(headers.kind(), "headers");
        assert!(headers.switches().is_empty() && headers.beside().is_empty());
        assert!(headers.kernel_s_own() && build("kernel: {}\n").expect("kernel").kernel_s_own());
        assert!(!autotools.kernel_s_own());
        let valueless = atomos_yaml::read::<Switch>("variable: a\nverified_in: [a:1]\n")
            .expect_err("a variable without its value");
        assert!(
            atomos_error::said(&valueless).contains("a names no value"),
            "{}",
            atomos_error::said(&valueless)
        );
        assert_eq!(variable.kind(), "variable");
        assert_eq!(variable.name().as_str(), "libc_cv_slibdir");
        // Its name is a shell variable's: a letter or an underscore first,
        // then letters, digits and underscores -- never an option.
        for name in ["_x", "CC_FOR_BUILD", "libc_cv_slibdir"] {
            let text = format!("variable: {name}\nvalue: v\nverified_in: [a:1]\n");
            assert!(atomos_yaml::read::<Switch>(&text).is_ok(), "{name}");
        }
        for name in ["--prefix", "9a", "a-b"] {
            let text = format!("variable: {name}\nvalue: v\nverified_in: [a:1]\n");
            let refused = atomos_yaml::read::<Switch>(&text).expect_err(name);
            assert!(
                atomos_error::said(&refused).contains(&format!("{name} is no variable's name")),
                "{}",
                atomos_error::said(&refused)
            );
        }
    }

    /// Requirement: a recipe names the autoconf of its configure only where
    /// it is older than 2.70, and then its plan passes no `--runstatedir`,
    /// which such a configure refuses (binutils 2.47's and GCC 16.2's,
    /// `configure:3`: "Generated by GNU Autoconf 2.69"). Technique:
    /// boundary values around 2.70. Oracle: autoconf 2.70's NEWS, which
    /// added `--runstatedir`.
    #[test]
    fn only_an_older_autoconf_is_named_and_it_takes_no_runstatedir() {
        // An autotools build whose configure takes --runstatedir.
        let autotools = |text: &str| {
            build(text).map(|built| {
                matches!(built, Build::Autotools(ref autotools) if autotools.takes_runstatedir())
            })
        };
        let named = |version: &str| {
            format!(
                "autotools:\n  autoconf:\n    version: \"{version}\"\n    verified_in: [configure:3]\n"
            )
        };
        assert_eq!(autotools("autotools: {}\n"), Ok(true));
        assert_eq!(autotools(&named("2.69")), Ok(false));
        for current in ["2.70", "2.72", "3.0", "2", "x.y"] {
            let refused = autotools(&named(current)).expect_err(current);
            assert!(
                atomos_error::said(&refused).contains("older than autoconf 2.70"),
                "{current}: {}",
                atomos_error::said(&refused)
            );
        }
    }
}
