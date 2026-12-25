// SPDX-License-Identifier: Apache-2.0

//! The build profile: how every recipe of the base line is compiled, one
//! value for all of them (the owner, 2026-12-23 04:01: what atomos builds
//! from outside is optimised to the maximum for its use).
//!
//! - **C and C++** take [`PROFILE`]'s flags: `-O2`; `-g`, separated into a
//!   debug artefact that is never shipped; the OpenSSF compiler-hardening
//!   set (the OpenSSF "Compiler Options Hardening Guide for C and C++");
//!   section garbage collection; no LTO, no PGO.
//! - **Rust** recipes take the workspace's own release profile
//!   (`Cargo.toml`'s `[profile.release]`), as atomos's programs do, set
//!   through cargo's `CARGO_PROFILE_RELEASE_*` variables.
//! - **Go** recipes take [`PROFILE`]'s `go build` flags: a position
//!   independent program (`-buildmode=pie`, which Go's own default for
//!   linux/amd64 is not); their debug information is separated as C's is.
//!   Where a Go recipe builds with cgo, its C takes the C half, through
//!   `CGO_CFLAGS`, `CGO_CXXFLAGS` and `CGO_LDFLAGS`, which reach the
//!   program's external link. A Go recipe departs only in the flags of
//!   [`GO_FLAGS`], each once: one in the profile's place removes it.
//!
//! A recipe changes its profile in exactly two ways, each a typed value:
//!
//! - a [`Departure`], which carries the measurement that justifies it --
//!   M24.55 writes them; a departure without its measurement does not
//!   parse, so none can be written;
//! - a [`Constraint`]: a default the upstream cannot take (glibc's own
//!   fortification switch, the kernel's own configuration), with where its
//!   release's own build file says so.
//!
//! Position independence is not a setting of the profile either, but the
//! toolchain's default: Clang, a recipe's compiler ([`super::compiler`]),
//! links position-independent on Linux by its own default since its
//! release 15, and M24.5's GCC is configured `--enable-default-pie`, as
//! Debian's, Fedora's and Arch Linux's are. One `LDFLAGS` reaches a
//! program's link and a shared library's alike, and the two flags the
//! OpenSSF guide names for programs break libraries: `-pie` beside
//! `-shared` links a library as a program, which then wants a `main`
//! (GCC 14; OpenSSL 3.5.10's provider modules in M24.2's evidence build),
//! and `-fPIE` after a build system's own `-fPIC` -- OpenSSL passes
//! `CFLAGS` last -- compiles a library's objects for a program. The
//! driver's default leaves `-shared` alone, and what every output became is
//! read back by `atomos_image::elf::hardening`.
//!
//! The processor's level is not a setting of the profile: it is atomos's
//! one [`atomos_hardware::level::BASELINE`], and a recipe can name none -- a
//! setting that chooses a processor (`-march`, `-mtune`, `-mcpu`,
//! `target-cpu`) does not parse.

use std::fmt;

use serde::Deserialize;

use super::value::{Citations, Word};

/// One profile's settings, per language.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BuildProfile {
    /// The C and C++ compiler's flags, in the order they are passed.
    pub compile: &'static [&'static str],
    /// The flags of the link, in the order they are passed.
    pub link: &'static [&'static str],
    /// The settings of cargo's release profile, `key=value`, as
    /// `Cargo.toml` writes them.
    pub rust: &'static [&'static str],
    /// The flags of `go build`, in the order they are passed.
    pub go: &'static [&'static str],
}

/// The base line's one build profile.
pub const PROFILE: BuildProfile = BuildProfile {
    compile: &[
        "-O2",
        "-g",
        "-D_FORTIFY_SOURCE=3",
        "-D_GLIBCXX_ASSERTIONS",
        "-fstack-protector-strong",
        "-fstack-clash-protection",
        "-fcf-protection=full",
        "-ftrivial-auto-var-init=zero",
        "-fstrict-flex-arrays=3",
        "-ffunction-sections",
        "-fdata-sections",
    ],
    link: &[
        "-Wl,-z,relro,-z,now,-z,noexecstack",
        "-Wl,--as-needed",
        "-Wl,--gc-sections",
    ],
    rust: &[
        "opt-level=3",
        "lto=fat",
        "codegen-units=1",
        "panic=abort",
        "strip=symbols",
        "overflow-checks=true",
    ],
    go: &["-buildmode=pie"],
};

/// Which half of the profile a recipe takes: its build system's language.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Language {
    /// C and C++: the compiler's and the link's flags.
    C,
    /// Rust through cargo: the release profile's settings.
    Rust,
    /// Go: `go build`'s flags; its cgo's C takes the C half.
    Go,
}

/// Where a setting of the profile goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Phase {
    /// To the compiler: `CFLAGS`, `CXXFLAGS`.
    Compile,
    /// To the link: `LDFLAGS`.
    Link,
    /// To cargo's release profile.
    Cargo,
    /// To `go build`.
    Go,
}

/// The settings a processor or its features are chosen by, which only the
/// line's baseline sets: besides these, every machine option of the
/// compiler (`-m...`: `-mavx512f`, `-mno-avx2`).
const PROCESSOR: [&str; 5] = [
    "-march=",
    "-mtune=",
    "-mcpu=",
    "target-cpu=",
    "target-feature=",
];

/// One setting of the profile: a compiler's or a linker's flag, or a
/// `key=value` of cargo's release profile. Printable ASCII without a space,
/// never one that chooses a processor or its features.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(try_from = "String")]
pub struct Setting(String);

impl Setting {
    /// The setting as written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Where it goes, for a recipe of `language`: a flag beginning `-Wl,`,
    /// and `-pie`, to the link; any other flag to the compiler.
    #[must_use]
    pub fn phase(&self, language: Language) -> Phase {
        match language {
            Language::Rust => Phase::Cargo,
            Language::Go => Phase::Go,
            Language::C if self.0.starts_with("-Wl,") || self.0 == "-pie" => Phase::Link,
            Language::C => Phase::Compile,
        }
    }

    /// Whether it is a setting a recipe of `language` can have: a flag
    /// (`-...`) for C, a `key=value` of a key the release profile sets for
    /// Rust, and for Go a flag of what `go build` makes of the code alone
    /// ([`GO_FLAGS`]) -- never one of the flags the plan gives itself, nor
    /// one of where modules come from (`-mod`, `-modfile`) or of what the
    /// record keeps (`-trimpath`).
    #[must_use]
    pub fn fits(&self, language: Language) -> bool {
        match language {
            Language::C => self.0.starts_with('-'),
            Language::Go => GO_FLAGS.iter().any(|flag| self.0.starts_with(flag)),
            Language::Rust => self.0.split_once('=').is_some_and(|(key, value)| {
                !value.is_empty()
                    && PROFILE
                        .rust
                        .iter()
                        .any(|setting| setting.split_once('=').is_some_and(|(of, _)| of == key))
            }),
        }
    }
}

/// The `go build` flags a Go recipe can change, each with its value: the
/// mode of the program it links, and the flags of its compiler and its
/// assembler.
pub const GO_FLAGS: [&str; 3] = ["-buildmode=", "-gcflags=", "-asmflags="];

/// Why a change of the profile is not one, or does not fit.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unfit {
    /// A setting that chooses the processor or its features.
    #[error(
        "{0:?} chooses a processor or its features, which the base line's baseline alone does: \
         no recipe names one"
    )]
    Processor(String),
    /// No setting at all.
    #[error("{0:?} is no setting: a flag or a key=value of printable ASCII, without a space")]
    Setting(String),
    /// No measurement's number.
    #[error("{0} is no measurement's number: one of 1 to 9999, as docs/measurements numbers them")]
    Measurement(u32),
    /// A departure that neither removes nor adds.
    #[error(
        "a departure justified by measurement {0} departs from nothing: write what it removes, \
         what it adds, or both"
    )]
    Empty(Measurement),
    /// A removal of what the profile does not set.
    #[error("{0} is not a setting of the profile this recipe builds with, so nothing removes it")]
    NotRemovable(Setting),
    /// A setting removed twice.
    #[error("{0} is removed twice")]
    RemovedTwice(Setting),
    /// An addition of another language's, or of what is set already.
    #[error(
        "{0} is not a setting this recipe can add: one of its language, and not one it already \
         has"
    )]
    NotAddable(Setting),
}

impl TryFrom<String> for Setting {
    type Error = Unfit;

    fn try_from(text: String) -> Result<Self, Unfit> {
        if text.starts_with("-m") || PROCESSOR.iter().any(|prefix| text.contains(prefix)) {
            return Err(Unfit::Processor(text));
        }
        if text.is_empty() || !text.bytes().all(|byte| byte.is_ascii_graphic()) {
            return Err(Unfit::Setting(text));
        }
        Ok(Self(text))
    }
}

impl fmt::Display for Setting {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// A measurement of `docs/measurements/`, by its number: what justifies a
/// departure from the profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Deserialize)]
#[serde(try_from = "u32")]
pub struct Measurement(u16);

impl TryFrom<u32> for Measurement {
    type Error = Unfit;

    fn try_from(number: u32) -> Result<Self, Unfit> {
        u16::try_from(number)
            .ok()
            .filter(|number| (1..=9999).contains(number))
            .map(Self)
            .ok_or(Unfit::Measurement(number))
    }
}

impl fmt::Display for Measurement {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{:04}", self.0)
    }
}

/// A recipe's departure from the profile: a setting taken away, one added
/// or one in another's place, and the measurement that justifies it (M24.55).
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, try_from = "RawDeparture")]
pub struct Departure {
    /// The default setting it takes away, if any.
    pub remove: Option<Setting>,
    /// The setting it adds, if any.
    pub add: Option<Setting>,
    /// The measurement that justifies it.
    pub measurement: Measurement,
}

/// A departure as written, before it is held to taking or adding something.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawDeparture {
    #[serde(default)]
    remove: Option<Setting>,
    #[serde(default)]
    add: Option<Setting>,
    measurement: Measurement,
}

impl TryFrom<RawDeparture> for Departure {
    type Error = Unfit;

    fn try_from(raw: RawDeparture) -> Result<Self, Unfit> {
        if raw.remove.is_none() && raw.add.is_none() {
            return Err(Unfit::Empty(raw.measurement));
        }
        Ok(Self {
            remove: raw.remove,
            add: raw.add,
            measurement: raw.measurement,
        })
    }
}

/// A default setting the upstream cannot take, with where its release's own
/// build file says so: not a departure, so no measurement.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Constraint {
    /// The default setting the release cannot take.
    pub remove: Setting,
    /// The build variable the removal is confined to, where only a part of
    /// the build cannot take the setting: the compile line without it is
    /// that variable (GCC's `CFLAGS_FOR_TARGET`, its C runtime libraries'),
    /// and the rest of the build keeps it. None: the whole build.
    #[serde(default)]
    pub only: Option<Word>,
    /// Where its build file says so.
    pub verified_in: Citations,
}

impl Constraint {
    /// Whether it removes its setting from the whole build.
    #[must_use]
    pub fn whole(&self) -> bool {
        self.only.is_none()
    }
}

/// What a recipe changes of the profile: nothing, unless written.
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Changes {
    /// Its departures, each with its measurement.
    #[serde(default)]
    pub departures: Vec<Departure>,
    /// The upstream's constraints, each with its citation.
    #[serde(default)]
    pub constraints: Vec<Constraint>,
}

impl Changes {
    /// Whether every change fits a recipe of `language` and the profile:
    /// a setting removed is the profile's and removed once, one added is
    /// not already there. The first that does not, said.
    ///
    /// # Errors
    ///
    /// What does not fit.
    pub fn fit(&self, language: Language, profile: &BuildProfile) -> Result<(), Unfit> {
        let defaults = profile.settings(language);
        let mut removed: Vec<&str> = Vec::new();
        let removals = self
            .departures
            .iter()
            .filter_map(|departure| departure.remove.as_ref())
            .chain(self.constraints.iter().map(|constraint| &constraint.remove));
        for setting in removals {
            if !setting.fits(language) || !defaults.contains(&setting.as_str()) {
                return Err(Unfit::NotRemovable(setting.clone()));
            }
            if removed.contains(&setting.as_str()) {
                return Err(Unfit::RemovedTwice(setting.clone()));
            }
            removed.push(setting.as_str());
        }
        // Cargo's profile sets each key once, and `go build` takes the last
        // of a flag given twice: a key the profile keeps, or one added
        // already, is not added again under another value.
        let key = |setting: &str| match language {
            Language::Rust | Language::Go => setting
                .split_once('=')
                .map_or(setting, |(key, _)| key)
                .to_owned(),
            Language::C => setting.to_owned(),
        };
        let mut set: Vec<String> = defaults
            .iter()
            .filter(|setting| !removed.contains(setting))
            .map(|setting| key(setting))
            .collect();
        for setting in self
            .departures
            .iter()
            .filter_map(|departure| departure.add.as_ref())
        {
            let named = key(setting.as_str());
            if !setting.fits(language) || set.contains(&named) {
                return Err(Unfit::NotAddable(setting.clone()));
            }
            set.push(named);
        }
        Ok(())
    }
}

impl BuildProfile {
    /// Every setting of `language`'s half, in order.
    #[must_use]
    pub fn settings(&self, language: Language) -> Vec<&'static str> {
        match language {
            Language::C => self.compile.iter().chain(self.link).copied().collect(),
            Language::Rust => self.rust.to_vec(),
            Language::Go => self.go.to_vec(),
        }
    }

    /// The settings a recipe of `language` with `changes` builds with: the
    /// profile's, but those its departures and constraints remove, then
    /// those its departures add, in the order written -- each with where it
    /// goes.
    #[must_use]
    pub fn applied(&self, language: Language, changes: &Changes) -> Vec<(Phase, String)> {
        let removed: Vec<&str> = changes
            .departures
            .iter()
            .filter_map(|departure| departure.remove.as_ref())
            .chain(
                changes
                    .constraints
                    .iter()
                    .filter(|constraint| constraint.whole())
                    .map(|constraint| &constraint.remove),
            )
            .map(Setting::as_str)
            .collect();
        let kept = self
            .settings(language)
            .into_iter()
            .filter(|setting| !removed.contains(setting))
            .map(|setting| Setting(setting.to_owned()));
        let added = changes
            .departures
            .iter()
            .filter_map(|departure| departure.add.clone());
        kept.chain(added)
            .map(|setting| (setting.phase(language), setting.0))
            .collect()
    }

    /// The profile as one text, every setting of each language in order:
    /// what a recipe's key is made of.
    #[must_use]
    pub fn canonical(&self) -> String {
        [
            self.compile.join(" "),
            self.link.join(" "),
            self.rust.join(" "),
            self.go.join(" "),
        ]
        .join("\n")
    }
}

#[cfg(test)]
mod tests {
    use super::{BuildProfile, Changes, Language, Measurement, PROFILE, Phase, Setting};

    fn changes(text: &str) -> Result<Changes, atomos_yaml::Error> {
        atomos_yaml::read(text)
    }

    /// Requirement: a departure carries its measurement (brief: "a
    /// departure without one is unrepresentable"). Technique: construction
    /// -- the reader is the only way to a value. Oracle: the type's
    /// required field.
    #[test]
    fn a_departure_without_its_measurement_does_not_parse() {
        let refused = changes("departures:\n  - remove: -O2\n    add: -O3\n").expect_err("none");
        assert!(
            refused.to_string().contains("measurement"),
            "{}",
            atomos_error::said(&refused)
        );
        let read = changes("departures:\n  - remove: -O2\n    add: -O3\n    measurement: 216\n")
            .expect("one");
        assert_eq!(read.departures[0].measurement.to_string(), "0216");
        let empty =
            changes("departures:\n  - measurement: 216\n").expect_err("departs from nothing");
        assert!(
            empty.to_string().contains("departs from nothing"),
            "{}",
            atomos_error::said(&empty)
        );
        for number in [0, 10_000] {
            assert!(Measurement::try_from(number).is_err(), "{number}");
        }
    }

    /// Requirement: no recipe names a processor (the owner, 04:01: the
    /// baseline is one value). Technique: equivalence partitioning.
    /// Oracle: the four ways GCC, Clang and rustc choose one.
    #[test]
    fn a_setting_that_chooses_a_processor_does_not_parse() {
        for chooses in [
            "-march=x86-64-v3",
            "-mtune=znver5",
            "-mcpu=native",
            "-Ctarget-cpu=native",
        ] {
            let refused = Setting::try_from(chooses.to_owned()).expect_err("a processor");
            assert!(
                refused.to_string().contains("baseline"),
                "{}",
                atomos_error::said(&refused)
            );
        }
        assert!(Setting::try_from("-O3".to_owned()).is_ok());
        assert!(Setting::try_from("a b".to_owned()).is_err());
        assert!(Setting::try_from(String::new()).is_err());
    }

    /// Requirement: a change removes only the profile's own settings, once,
    /// and adds only what the recipe lacks, of its language -- for Go only
    /// a flag of what `go build` makes of the code, never one of the plan's
    /// own, of where modules come from or of what the record keeps.
    /// Technique:
    /// decision table. Oracle: the profile's settings.
    #[test]
    fn a_change_fits_only_the_profile_it_changes() {
        let fit = |text: &str, language| changes(text).expect("read").fit(language, &PROFILE);
        assert_eq!(
            fit(
                "departures:\n  - add: -O3\n    measurement: 1\n",
                Language::C
            ),
            Ok(())
        );
        let swapped = "departures:\n  - remove: -O2\n    add: -O3\n    measurement: 1\n";
        assert_eq!(fit(swapped, Language::C), Ok(()));
        let exe = "departures:\n  - remove: -buildmode=pie\n    add: -buildmode=exe\n    \
                   measurement: 1\n  - add: -gcflags=-B\n    measurement: 1\n";
        assert_eq!(fit(exe, Language::Go), Ok(()));
        for (text, language) in [
            (
                "departures:\n  - add: -overlay=o.json\n    measurement: 1\n",
                Language::Go,
            ),
            (
                "departures:\n  - add: -trimpath\n    measurement: 1\n",
                Language::Go,
            ),
            (
                "departures:\n  - add: -tags=a\n    measurement: 1\n",
                Language::Go,
            ),
            (
                "departures:\n  - add: -buildmode=exe\n    measurement: 1\n",
                Language::Go,
            ),
            (
                "departures:\n  - remove: -O3\n    measurement: 1\n",
                Language::C,
            ),
            (
                "departures:\n  - add: -O2\n    measurement: 1\n",
                Language::C,
            ),
            (
                "departures:\n  - add: lto=thin\n    measurement: 1\n",
                Language::C,
            ),
            (
                "departures:\n  - add: -flto\n    measurement: 1\n",
                Language::Rust,
            ),
            (
                "departures:\n  - add: debug=true\n    measurement: 1\n",
                Language::Rust,
            ),
            (
                "departures:\n  - add: lto=\n    measurement: 1\n",
                Language::Rust,
            ),
            (
                "departures:\n  - add: -O3\n    measurement: 1\n  - add: -O3\n    measurement: 2\n",
                Language::C,
            ),
            (
                "departures:\n  - remove: -g\n    measurement: 1\nconstraints:\n  - remove: -g\n    verified_in: [Makefile:1]\n",
                Language::C,
            ),
        ] {
            assert!(fit(text, language).is_err(), "{text}");
        }
        let rust = "departures:\n  - remove: lto=fat\n    add: lto=thin\n    measurement: 1\n";
        assert_eq!(fit(rust, Language::Rust), Ok(()));
    }

    /// Requirement: a recipe's compile line is the profile less what its
    /// departures and constraints remove, then what its departures add
    /// (brief). Technique: one example of each change, beside the property
    /// test, which the coverage stage does not run. Oracle: the profile.
    #[test]
    fn a_change_removes_its_settings_and_adds_its_own_last() {
        let changed = changes(
            "departures:\n  - remove: -O2\n    add: -O3\n    measurement: 1\nconstraints:\n  - remove: -g\n    verified_in: [Makefile:1]\n",
        )
        .expect("read");
        let applied: Vec<String> = PROFILE
            .applied(Language::C, &changed)
            .into_iter()
            .map(|(_, setting)| setting)
            .collect();
        assert!(
            !applied
                .iter()
                .any(|setting| setting == "-O2" || setting == "-g")
        );
        assert_eq!(applied.last().map(String::as_str), Some("-O3"));
        assert_eq!(
            applied.len(),
            PROFILE.compile.len() + PROFILE.link.len() - 1
        );
    }

    /// Requirement: the C profile sends each flag where it acts.
    /// Technique: specification table. Oracle: GCC's driver: `-Wl,` and
    /// `-pie` are the link's.
    #[test]
    fn each_flag_goes_where_it_acts() {
        let phase = |text: &str, language| Setting(text.to_owned()).phase(language);
        assert_eq!(phase("-pie", Language::C), Phase::Link);
        assert_eq!(phase("-Wl,--as-needed", Language::C), Phase::Link);
        assert_eq!(phase("-fPIE", Language::C), Phase::Compile);
        assert_eq!(phase("lto=fat", Language::Rust), Phase::Cargo);
        assert_eq!(phase("-buildmode=pie", Language::Go), Phase::Go);
        let profile = BuildProfile {
            compile: &["-O2"],
            link: &["-pie"],
            rust: &["lto=fat"],
            go: &["-trimpath"],
        };
        assert_eq!(profile.canonical(), "-O2\n-pie\nlto=fat\n-trimpath");
    }

    /// Requirement: the Rust half is the workspace's own release profile
    /// (brief: "Cargo recipes ... use the workspace's release profile").
    /// Technique: a fact of the repository read back. Oracle: the root
    /// `Cargo.toml`'s `[profile.release]` table.
    #[test]
    fn the_rust_half_is_the_workspace_s_release_profile() {
        let manifest = include_str!("../../../Cargo.toml");
        let table: Vec<String> = manifest
            .split("\n[profile.release]\n")
            .nth(1)
            .expect("the workspace's release profile")
            .lines()
            .take_while(|line| !line.starts_with('['))
            .filter(|line| !line.trim().is_empty() && !line.starts_with('#'))
            .map(|line| {
                let (key, value) = line.split_once('=').expect("key = value");
                format!("{}={}", key.trim(), value.trim().trim_matches('"'))
            })
            .collect();
        let mut written = table.clone();
        written.sort();
        let mut ours: Vec<String> = PROFILE
            .rust
            .iter()
            .map(|setting| (*setting).to_owned())
            .collect();
        ours.sort();
        assert_eq!(ours, written);
    }
}
