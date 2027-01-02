// SPDX-License-Identifier: Apache-2.0

//! The build profile: how every recipe of the base line is compiled -- each
//! project's own release configuration with atomos's common part on top
//! (decision 0300, point 10, as the coordinator ruled on 2026-12-24 on the
//! study basebuildplan's question 4; roadmap M24.55: "built as its project
//! intends", D-20261224-0010).
//!
//! - **The optimisation is the project's.** Several projects switch their
//!   release behaviour on their build type, not on the flags -- Mesa's
//!   `b_ndebug=if-release`, dav1d's `trim_dsp`, GLib's release definitions
//!   -- so one level for every recipe would build what
//!   no upstream releases. Meson is asked for `--buildtype=release`, `CMake`
//!   for `Release`, each build system's own release configuration; where a
//!   project's own configuration sets its flags only when the environment
//!   names none -- Autoconf's `-g -O2`, OpenSSL's `Configure` with its
//!   target's `-O3` -- the line's `CFLAGS` would replace them, so the recipe
//!   names them with where its release sets them ([`ReleaseFlags`]) and the
//!   plan passes them first. Rust recipes take the workspace's own release
//!   profile (`Cargo.toml`'s `[profile.release]`), as atomos's programs do,
//!   set through cargo's `CARGO_PROFILE_RELEASE_*` variables.
//! - **The common part is atomos's** ([`PROFILE`]): `-g`, separated into a
//!   debug artefact that is never shipped; a subset of the OpenSSF
//!   compiler-hardening set (the OpenSSF "Compiler Options Hardening Guide
//!   for C and C++"), with what it leaves of the guide and why said at
//!   [`PROFILE`]; a format-string fault made an error of the build; section
//!   garbage collection; the dynamic symbols' hash table in GNU's form,
//!   whatever the compiler's driver would choose; the relative relocations
//!   packed. Frame pointers are not taken (measurement 0571): they cost the
//!   C measured 4 to 5 % of its instructions, over Q-340's 1 %; whether
//!   the C takes them waits for the coordinator's ruling on those figures,
//!   and whether atomos's own Rust programs do waits for 04-debugtrace.
//!   LTO and PGO as the project's release has them; any other only by a
//!   measured departure. The C a crate of the workspace compiles through
//!   the `cc` crate takes the same compile half, and atomos's own programs
//!   link with the same hash style (`.cargo/config.toml`, which tests hold
//!   to them); in a test build, where cargo compiles that C unoptimised,
//!   `_FORTIFY_SOURCE` does nothing and glibc's headers warn of it, and a
//!   release build takes it.
//! - **Go** recipes take [`PROFILE`]'s `go build` flags: a position
//!   independent program (`-buildmode=pie`, which Go's own default for
//!   linux/amd64 is not); their debug information is separated as C's is.
//!   Where a Go recipe builds with cgo, its C takes its project's release
//!   flag, the go command's own `-O2`, and the C half, through
//!   `CGO_CFLAGS`, `CGO_CXXFLAGS` and `CGO_LDFLAGS`, which reach the
//!   program's external link. A Go recipe departs only in the flags of
//!   [`GO_FLAGS`], each once: one in the profile's place removes it.
//!
//! Every recipe carries its **tuning row** (M24.55; D-20261224-0025: each
//! project tuned on its own): why its project's release stands as it is
//! ([`Changes::kept`]), or its departures, each with its measurement. A
//! recipe changes its profile in exactly two ways, each a typed value:
//!
//! - a [`Departure`], which carries the measurement that justifies it; a
//!   departure without its measurement does not parse, so none can be
//!   written;
//! - a [`Constraint`]: a default the upstream cannot take (glibc's own
//!   fortification switch, the kernel's own configuration), with where its
//!   release's own build file says so.
//!
//! Position independence is not a setting of the profile either, but the
//! toolchain's default: Clang, a recipe's compiler ([`super::compiler`]),
//! links position-independent on Linux by its own default since its
//! release 15, and the build environment's GCC, Debian stable's
//! (D-20261227-0946), is configured `--enable-default-pie`, as Fedora's
//! and Arch Linux's are. One `LDFLAGS` reaches a
//! program's link and a shared library's alike, and the two flags the
//! OpenSSF guide names for programs break libraries: `-pie` beside
//! `-shared` links a library as a program, which then wants a `main`
//! (GCC 14; OpenSSL 3.5.10's provider modules in M24.2's evidence build),
//! and `-fPIE` after a build system's own `-fPIC` -- OpenSSL passes
//! `CFLAGS` last -- compiles a library's objects for a program. The
//! driver's default leaves `-shared` alone, and what every output became is
//! read back by `atomos_elf::hardening`.
//!
//! The processor's level is not a setting of the profile: it is atomos's
//! one [`atomos_hardware::level::BASELINE`], and a recipe can name none -- a
//! setting that chooses a processor (`-march`, `-mtune`, `-mcpu`,
//! `target-cpu`) does not parse.

use std::fmt;

use serde::Deserialize;

use super::value::Citations;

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

/// The profile's control-flow protection: every indirect branch's target
/// marked and every return checked, and so every program and library
/// compiled under it marked for indirect branch tracking and the shadow
/// stack (x86's IBT and SHSTK, as `atomos_elf::hardening` reads them).
pub const CONTROL_FLOW: &str = "-fcf-protection=full";

/// The form of the dynamic symbols' hash table: GNU's alone
/// (`DT_GNU_HASH`), which glibc's loader reads since 2006, said in the
/// profile rather than left to the driver that links -- Clang's chooses it
/// by its own code, Debian's GCC by its specs, and LLD, the line's linker,
/// writes both tables by its own default -- the same form the workspace's
/// own programs are linked with (`.cargo/config.toml`'s rustflags, as
/// `-C link-arg=`, which a test holds to this).
pub const HASH_STYLE: &str = "-Wl,--hash-style=gnu";

/// The relative relocations packed (`DT_RELR`, which glibc's loader reads
/// since its release 2.36; the line's is 2.44): each a bit in a word
/// rather than a 24-byte entry, so that a program or a library is smaller
/// and the loader writes fewer of its pages -- 1.6 to 12.2 % of the C's
/// programs and libraries measured, 5.4 % over the nine, their
/// instructions the same (measurement 0571; the coordinator, 2026-12-31).
pub const PACKED_RELOCATIONS: &str = "-Wl,-z,pack-relative-relocs";

/// The profile's flag of debugging information for C and C++, whose
/// variadic functions the recipe runner reads from what it writes
/// (REQ-BUILD-795).
pub const DEBUGGING: &str = "-g";

/// The base line's one build profile: atomos's common part, on top of each
/// project's own release configuration.
///
/// Its hardening is a subset of the OpenSSF "Compiler Options Hardening
/// Guide for C and C++": `_FORTIFY_SOURCE=3`, the strong stack protector,
/// stack clash protection, the control-flow protection of both kinds,
/// automatic variables zeroed, flexible arrays strict, `-z relro -z now -z
/// noexecstack`, and `-Wformat -Werror=format-security`, which turns a
/// call that prints a string not written in the code, with nothing to
/// print beside it, from a warning into a failed build -- what even
/// Debian's `dpkg-buildflags` passes. Of the guide it does not take, and
/// why:
///
/// - **The flags for production code**, `-fno-delete-null-pointer-checks`,
///   `-fno-strict-overflow` and `-fno-strict-aliasing`: each takes from
///   the optimiser what the C standard lets it assume, which is a
///   project's own choice where its code needs it -- Linux's Makefile
///   passes all three -- and for every recipe a measured departure from
///   its release (decision 0300, point 10; Q-340), not measured.
/// - **`-fzero-call-used-regs=used-gpr`**, the registers cleared at every
///   return against return-oriented programming: a cost on every call,
///   which no measurement has judged under Q-340's rule for userspace; the
///   kernel takes it by its own configuration (`ZERO_CALL_USED_REGS`).
/// - **`-Wl,-z,nodlopen`**: one `LDFLAGS` reaches every library a recipe
///   links, and a library so marked cannot be opened by `dlopen` -- how
///   systemd opens its optional libraries, PAM and NSS their modules, Mesa
///   its drivers and OpenSSL its providers. The guide names it for a
///   library that is never opened so, which is a recipe's to say.
/// - **`-fexceptions`** for C that uses threads: what a project whose C
///   meets C++ exceptions needs, its own release says.
/// - **`-Werror=implicit`, `-Werror=incompatible-pointer-types`,
///   `-Werror=int-conversion`**: errors already by both compilers' own
///   defaults (GCC 14, Clang 16), but for Clang's incompatible data
///   pointers, which a project's own warnings judge.
/// - **The warnings that make no code** (`-Wall`, `-Wextra` and the rest):
///   a project's own; only a defect class that fails the build is atomos's.
/// - **`-D_GLIBCXX_ASSERTIONS`**: libstdc++'s alone, and the line's C++
///   library is libc++, whose hardening mode is built into it.
/// - **`-fPIE` and `-pie`**: the toolchain's default (above).
pub const PROFILE: BuildProfile = BuildProfile {
    compile: &[
        DEBUGGING,
        "-D_FORTIFY_SOURCE=3",
        "-fstack-protector-strong",
        "-fstack-clash-protection",
        CONTROL_FLOW,
        "-ftrivial-auto-var-init=zero",
        "-fstrict-flex-arrays=3",
        "-Wformat",
        "-Werror=format-security",
        "-ffunction-sections",
        "-fdata-sections",
    ],
    link: &[
        "-Wl,-z,relro,-z,now,-z,noexecstack",
        "-Wl,--as-needed",
        "-Wl,--gc-sections",
        HASH_STYLE,
        PACKED_RELOCATIONS,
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

    /// Whether it is a compiler's optimisation level: for C every flag
    /// beginning `-O` -- `-O1` to `-O3`, `-Os`, `-Oz`, `-Og`, `-Ofast` (the
    /// linker's `-Wl,-O1` begins `-Wl,`) -- and for Rust cargo's
    /// `opt-level`.
    #[must_use]
    pub fn is_level(&self) -> bool {
        self.0.starts_with("-O") || self.0.starts_with("opt-level=")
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

atomos_error::error! {
    /// Why a change of the profile is not one, or does not fit.
    #[derive(Debug, Clone, PartialEq, Eq)]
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
        /// A release flag that is not a compiler's flag.
        #[error(
            "{0} is no flag of the compile: a project's release flags are what its configuration \
             passes the compiler where the environment names none"
        )]
        ReleaseFlag(Setting),
        /// Release flags that name none.
        #[error("the release flags name none: a project's release configuration sets at least one")]
        NoReleaseFlags,
        /// Release flags without an optimisation level.
        #[error(
            "the release flags name no optimisation level: a project's release configuration sets \
             one, and the line's CFLAGS name none, so without it the build is unoptimised"
        )]
        NoReleaseLevel,
        /// The setting that turns optimisation off.
        #[error(
            "{0} turns optimisation off: the build is slower and _FORTIFY_SOURCE does nothing \
             without optimisation (glibc's features.h), so no recipe names it"
        )]
        Unoptimised(String),
        /// A tuning row that says nothing.
        #[error("kept is blank: it says why the project's release configuration stands")]
        Unreasoned,
        /// A constraint on the project's own release flags, or on a level.
        #[error(
            "{0} is its project's own release flag or the build's optimisation level, which no \
             constraint removes: a constraint takes away only a setting of the common part the \
             release cannot take, and the release's flags and the level change only by a departure \
             with its measurement"
        )]
        ReleaseConstrained(Setting),
        /// A departure that removes an optimisation level and puts none in its
        /// place.
        #[error(
            "{0} is the build's optimisation level, which a departure removes only to put another \
             in its place: without one the build is unoptimised, and _FORTIFY_SOURCE does nothing \
             there"
        )]
        LevelRemoved(Setting),
        /// A change of a C or C++ build that takes the profile's `-g` away
        /// or puts another debugging level in its place, or a release flag of
        /// debugging information beside it.
        #[error(
            "{0} takes away, replaces or changes the profile's -g: the recipe runner reads a C or C++ \
             build's variadic functions from the debugging information -g writes, whole \
             (REQ-BUILD-795), so no recipe changes it"
        )]
        DebugLowered(Setting),
    }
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
        // `-O` and `-O1` are levels; `-O0` and cargo's `opt-level=0` are
        // none.
        if text == "-O0" || text == "opt-level=0" {
            return Err(Unfit::Unoptimised(text));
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
    /// Where its build file says so.
    pub verified_in: Citations,
}

/// How a build asks for its project's own release configuration (decision
/// 0300, point 10): every kind of build says which way, so that a kind
/// added later decides it where it is added.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Release {
    /// By an option of its build system, which the plan passes
    /// ([`MESON_RELEASE`], [`CMAKE_RELEASE`]).
    Option {
        /// Why that option is the one way to depart from its optimisation
        /// level, and a `CFLAGS` level none: said for the build system.
        level: &'static str,
    },
    /// By the flags its project's configuration sets only where the
    /// environment names none, which the recipe names ([`ReleaseFlags`]).
    Flags,
    /// By cargo's release profile, the workspace's.
    Profile,
    /// By its own configuration, which no setting of the profile reaches:
    /// the kernel's, and the go command's, which builds one way, optimised,
    /// with no release configuration to ask for.
    Own,
}

/// Meson's own release configuration: its `optimization` 3, no debug
/// information of its own, and the release behaviour a project switches on
/// it (`b_ndebug=if-release`).
pub const MESON_RELEASE: &str = "--buildtype=release";

/// `CMake`'s own release configuration: `-O3 -DNDEBUG` after the
/// environment's flags.
pub const CMAKE_RELEASE: &str = "-DCMAKE_BUILD_TYPE=Release";

/// GN's release configuration in Chromium's build files -- the one project
/// the GN kind builds, whose build files every GN recipe is held to: its
/// official build, which turns on `ThinLTO`, PGO and CFI and takes
/// assertions out
/// (`build/config/BUILDCONFIG.gn:136@159.0.8154.112`,
/// `build/config/compiler/compiler.gni`, `build/config/sanitizers/sanitizers.gni`).
pub const GN_RELEASE: &str = "is_official_build=true";

/// The executor GN is told the build is run by: ninja, which the plan runs.
/// Its default reads the build directory's state -- siso where the release
/// carries siso's settings and the directory has no ninja log yet
/// (`build/toolchain/siso.gni:5-21@159.0.8154.112`) -- so the plan says it.
pub const GN_EXECUTOR: &str = "use_siso=false";

/// The cache of thin LTO, which GN is told to keep off, so that two
/// builds of one release are the same bit for bit (D-20261224-0010):
/// Chromium's build files say a cache can make two builds differ
/// (`build/config/compiler/BUILD.gn:129-132@159.0.8154.112`).
pub const GN_REPEATABLE: &str = "thin_lto_enable_cache=false";

/// Every argument the plan passes a GN build, each `name=value`, in the
/// order it passes them: no switch, no implied entry names one.
pub const GN_PLANNED: [&str; 3] = [GN_RELEASE, GN_EXECUTOR, GN_REPEATABLE];

/// The flags a project's own configuration passes the compiler for its
/// release where the environment names none, and which the line's `CFLAGS`
/// would replace. Only those that make code are named: its warnings make
/// none, and what the common part sets already (Autoconf's `-g`) is not
/// named twice. Autoconf's `AC_PROG_CC` sets `-g -O2` only where `CFLAGS`
/// is unset (every autotools release's generated `configure`), and
/// OpenSSL's `Configure` takes its target's `-O3` only where the
/// environment's `CFLAGS` is empty (`Configure:1463-1496@openssl-3.5.10`).
/// So a recipe of such a build names them, with where its release sets
/// them, and the plan passes them first: the project's optimisation, under
/// atomos's common part. Meson and `CMake` are asked for their release
/// configuration by their own option and name none.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields, try_from = "RawReleaseFlags")]
pub struct ReleaseFlags {
    /// The flags, in the order the project passes them.
    pub flags: Vec<Setting>,
    /// Where its release sets them.
    pub verified_in: Citations,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawReleaseFlags {
    flags: Vec<Setting>,
    verified_in: Citations,
}

impl TryFrom<RawReleaseFlags> for ReleaseFlags {
    type Error = Unfit;

    fn try_from(raw: RawReleaseFlags) -> Result<Self, Unfit> {
        if raw.flags.is_empty() {
            return Err(Unfit::NoReleaseFlags);
        }
        if let Some(flag) = raw
            .flags
            .iter()
            .find(|flag| !flag.fits(Language::C) || flag.phase(Language::C) != Phase::Compile)
        {
            return Err(Unfit::ReleaseFlag(flag.clone()));
        }
        if !raw.flags.iter().any(Setting::is_level) {
            return Err(Unfit::NoReleaseLevel);
        }
        Ok(Self {
            flags: raw.flags,
            verified_in: raw.verified_in,
        })
    }
}

/// Why a project's release configuration stands without a departure: a
/// recipe's tuning row where it departs in nothing (M24.55), a sentence that
/// is not blank.
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
#[serde(try_from = "String")]
pub struct Kept(String);

impl Kept {
    /// The reason as written.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl TryFrom<String> for Kept {
    type Error = Unfit;

    fn try_from(text: String) -> Result<Self, Unfit> {
        if text.trim().is_empty() {
            return Err(Unfit::Unreasoned);
        }
        Ok(Self(text))
    }
}

impl fmt::Display for Kept {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

/// What a recipe says of its build profile: its tuning row, the flags of its
/// project's release where its build system has no option for them, and what
/// it changes.
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Changes {
    /// Why its project's release configuration stands without a departure:
    /// the tuning row of a recipe that departs in nothing (M24.55). A
    /// recipe with a departure -- of the profile, or a switch a
    /// measurement chose -- has its departures for its row instead.
    #[serde(default)]
    pub kept: Option<Kept>,
    /// The flags its project's own configuration sets for its release
    /// where the environment names none: an autotools or a make build's.
    #[serde(default)]
    pub release: Option<ReleaseFlags>,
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
        let defaults = self.defaults(language, profile);
        // A constraint needs a citation alone, no measurement: it takes away
        // only what of the common part the release cannot take, never the
        // release's own flags nor a level (Rust's `opt-level`).
        if let Some(constraint) = self.constraints.iter().find(|constraint| {
            constraint.remove.is_level()
                || self
                    .release
                    .as_ref()
                    .is_some_and(|release| release.flags.contains(&constraint.remove))
        }) {
            return Err(Unfit::ReleaseConstrained(constraint.remove.clone()));
        }
        // The recipe runner reads every variadic function of a C or C++
        // build from the debugging information the profile's -g writes
        // (measurement 0584): none is taken away, and no other level or mode
        // of it -- -g0, -g1, -gline-tables-only, a split or compressed form
        // -- is put last on the line, where it would stand for -g, nor named
        // among the project's release flags, where a mode -g does not undo
        // (-gsplit-dwarf) would stay on under it.
        if language == Language::C
            && let Some(setting) = (self.departures.iter())
                .filter_map(|departure| departure.remove.as_ref())
                .chain(self.constraints.iter().map(|constraint| &constraint.remove))
                .find(|setting| setting.as_str() == DEBUGGING)
                .or_else(|| {
                    (self.departures.iter())
                        .filter_map(|departure| departure.add.as_ref())
                        .chain(self.release.iter().flat_map(|release| &release.flags))
                        .find(|setting| setting.as_str().starts_with(DEBUGGING))
                })
        {
            return Err(Unfit::DebugLowered(setting.clone()));
        }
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
        // A level taken away is a level replaced: an unoptimised build is
        // slower and its _FORTIFY_SOURCE inert, which no measurement of
        // speed or size justifies.
        if let Some(level) = self
            .departures
            .iter()
            .filter_map(|departure| departure.remove.as_ref())
            .find(|setting| setting.is_level())
            && !self
                .departures
                .iter()
                .filter_map(|departure| departure.add.as_ref())
                .any(Setting::is_level)
        {
            return Err(Unfit::LevelRemoved(level.clone()));
        }
        Ok(())
    }

    /// Every setting a recipe of `language` builds with before its
    /// departures and constraints, in order: its project's release flags,
    /// then the profile's.
    #[must_use]
    pub fn defaults(&self, language: Language, profile: &BuildProfile) -> Vec<&str> {
        let release = match language {
            Language::C => self
                .release
                .as_ref()
                .map_or(&[][..], |release| &release.flags[..]),
            Language::Rust | Language::Go => &[][..],
        };
        release
            .iter()
            .map(Setting::as_str)
            .chain(profile.settings(language))
            .collect()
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

    /// The settings a recipe of `language` with `changes` builds with: its
    /// project's release flags and the profile's, but those its departures
    /// and constraints remove, then those its departures add, in the order
    /// written -- each with where it goes.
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
                    .map(|constraint| &constraint.remove),
            )
            .map(Setting::as_str)
            .collect();
        let kept = changes
            .defaults(language, self)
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
    use std::path::Path;
    use std::process::Output;

    use atomos_cargo::configuration::{self, Processor};
    use atomos_hardware::level::BASELINE;

    use super::{
        BuildProfile, Changes, DEBUGGING, HASH_STYLE, Kept, Language, Measurement, PROFILE, Phase,
        Setting, Unfit,
    };

    /// The workspace's Cargo configuration, as cargo reads it.
    const CARGO_CONFIGURATION: &str = include_str!("../../../.cargo/config.toml");

    /// A call that prints a string the program was given, with nothing to
    /// print beside it: the format-string fault `-Wformat-security` names
    /// (CWE-134).
    const FORMAT_FAULT: &str = "#include <stdio.h>\n\
                                int main(int count, char **words) {\n\
                                \x20   if (count > 1) printf(words[1]);\n\
                                \x20   return 0;\n\
                                }\n";

    /// A function with a buffer of its own that bytes of a length known
    /// only at run time are copied into: what the stack protector guards
    /// and `_FORTIFY_SOURCE` checks (`__memcpy_chk`, the buffer's size
    /// beside the length).
    const BUFFERED: &str = "#include <string.h>\n\
                            int copied(const char *text, unsigned long length) {\n\
                            \x20   char buffer[64];\n\
                            \x20   memcpy(buffer, text, length);\n\
                            \x20   return buffer[0] + buffer[length / 2];\n\
                            }\n";

    /// What a hardening compiler turns on by itself (Ubuntu's GCC: the
    /// control-flow marks, the stack protector, the fortified calls),
    /// stood in before a breaker's flags so that the breaker does not hang
    /// on the host's compiler.
    const HOST_HARDENING: &str =
        "-fcf-protection=full -fstack-protector-strong -D_FORTIFY_SOURCE=3";

    /// Each protection the `cc`-crate test looks for, turned off by name.
    const UNHARDENED: &str = "-fcf-protection=none -fno-stack-protector -U_FORTIFY_SOURCE";

    /// Of a linked library: its indirect-branch-tracking mark, its shadow
    /// stack mark, and whether it calls the stack protector's and the
    /// fortified `memcpy`'s checks.
    fn protections(library: &[u8]) -> [bool; 4] {
        let marks = atomos_elf::hardening(library).expect("a library");
        let taken = atomos_elf::symbols(library).expect("its symbols").undefined;
        let calls = |wanted: &str| taken.iter().any(|symbol| symbol.name == wanted);
        [
            marks.indirect_branch_tracking,
            marks.shadow_stack,
            calls("__stack_chk_fail"),
            calls("__memcpy_chk"),
        ]
    }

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
        // The project's release flags are defaults a departure removes.
        let swapped = "release:\n  flags: [-O2]\n  verified_in: [configure:1]\ndepartures:\n  - remove: -O2\n    add: -O3\n    measurement: 1\n";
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
                "departures:\n  - remove: -O2\n    measurement: 1\n",
                Language::C,
            ),
            (
                "release:\n  flags: [-O2]\n  verified_in: [configure:1]\ndepartures:\n  - add: -O2\n    measurement: 1\n",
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
                "departures:\n  - remove: -fdata-sections\n    measurement: 1\nconstraints:\n  - remove: -fdata-sections\n    verified_in: [Makefile:1]\n",
                Language::C,
            ),
        ] {
            assert!(fit(text, language).is_err(), "{text}");
        }
        let rust = "departures:\n  - remove: lto=fat\n    add: lto=thin\n    measurement: 1\n";
        assert_eq!(fit(rust, Language::Rust), Ok(()));
    }

    /// Requirement: a constraint, which needs a citation alone, takes away
    /// only the common part's settings, never the project's release flags
    /// or a level; a departure that removes the build's optimisation level
    /// puts another in its place; and no setting turns optimisation off --
    /// else xz with `constraints: [{remove: -O2}]` or `departures: [{add:
    /// -O0}]` built unoptimised, its `_FORTIFY_SOURCE=3` inert (review of
    /// fix round 1, finding 3, and that round's own review, items 2 and 5).
    /// Technique: decision table over who removes the level, what replaces
    /// it, and each language. Oracle: the rule of the tuning row (a
    /// departure only by a measurement) and glibc's `features.h`, which
    /// turns `_FORTIFY_SOURCE` off without optimisation.
    #[test]
    fn the_release_s_flags_are_no_constraint_s_and_a_removed_level_is_replaced() {
        let fit = |text: &str| changes(text).expect("read").fit(Language::C, &PROFILE);
        let release = "release:\n  flags: [-O2, -fno-plt]\n  verified_in: [configure:1]\n";
        for flag in ["-O2", "-fno-plt"] {
            assert_eq!(
                fit(&format!(
                    "{release}constraints:\n  - remove: {flag}\n    verified_in: [configure:2]\n"
                )),
                Err(Unfit::ReleaseConstrained(Setting(flag.to_owned()))),
                "{flag}"
            );
        }
        assert_eq!(
            fit(&format!(
                "{release}departures:\n  - remove: -O2\n    measurement: 1\n"
            )),
            Err(Unfit::LevelRemoved(Setting("-O2".to_owned())))
        );
        // Another level in its place, by the same departure or another, fits;
        // so does a departure that removes a release flag other than the level.
        for departures in [
            "  - remove: -O2\n    add: -Os\n    measurement: 1\n",
            "  - remove: -O2\n    measurement: 1\n  - add: -O3\n    measurement: 2\n",
            "  - remove: -fno-plt\n    measurement: 1\n",
        ] {
            assert_eq!(
                fit(&format!("{release}departures:\n{departures}")),
                Ok(()),
                "{departures}"
            );
        }
        // A constraint on the common part stands -- but on its -g, which
        // no change takes away.
        assert_eq!(
            fit(&format!(
                "{release}constraints:\n  - remove: {}\n    verified_in: [configure:2]\n",
                PROFILE.compile[1]
            )),
            Ok(())
        );
        // No level is -O0, which a departure would put last on the line,
        // nor cargo's opt-level=0 (the review of this round, item 2).
        for (text, says) in [
            (
                format!("{release}departures:\n  - add: -O0\n    measurement: 1\n"),
                "-O0 turns optimisation off",
            ),
            (
                "departures:\n  - remove: opt-level=3\n    add: opt-level=0\n    measurement: 1\n"
                    .to_owned(),
                "opt-level=0 turns optimisation off",
            ),
        ] {
            let why = atomos_error::said(&changes(&text).expect_err(says));
            assert!(why.contains(says), "{says}: {why}");
        }
        // Rust's level likewise: no constraint removes it, and a departure
        // that removes it puts another in its place (item 5).
        let rust = |text: &str| changes(text).expect("read").fit(Language::Rust, &PROFILE);
        assert_eq!(
            rust("constraints:\n  - remove: opt-level=3\n    verified_in: [Cargo.toml:1]\n"),
            Err(Unfit::ReleaseConstrained(Setting("opt-level=3".to_owned())))
        );
        assert_eq!(
            rust("departures:\n  - remove: opt-level=3\n    measurement: 1\n"),
            Err(Unfit::LevelRemoved(Setting("opt-level=3".to_owned())))
        );
        assert_eq!(
            rust(
                "departures:\n  - remove: opt-level=3\n    add: opt-level=s\n    measurement: 1\n"
            ),
            Ok(())
        );
    }

    /// Verifies: REQ-BUILD-795. Technique: partition; breaker. Oracle:
    /// specification -- the recipe runner reads a C or C++ build's
    /// variadic functions from the debugging information the profile's
    /// `-g` writes (measurement 0584).
    ///
    /// A C or C++ recipe's change takes the profile's `-g` away neither by
    /// a departure nor by a constraint, and puts no other level of it last
    /// on the line (`-g1`, `-gline-tables-only`, `-g0`), where it would
    /// stand for `-g`, nor names one among its release flags, where a mode
    /// `-g` does not undo (`-gsplit-dwarf`) would stay on; another
    /// setting's change, and a Go recipe's `-gcflags=`, stand (the review
    /// of clangvariadic's fix round 1, decision 2, and of fix round 2,
    /// finding 1).
    #[test]
    fn a_c_recipe_s_change_keeps_the_profile_s_debugging_information() {
        let fit = |text: &str, language| changes(text).expect("read").fit(language, &PROFILE);
        let debugging = || Setting(DEBUGGING.to_owned());
        for (text, refused) in [
            (
                "departures:\n  - remove: -g\n    measurement: 1\n".to_owned(),
                debugging(),
            ),
            (
                "constraints:\n  - remove: -g\n    verified_in: [Makefile:1]\n".to_owned(),
                debugging(),
            ),
            (
                "departures:\n  - remove: -g\n    add: -g1\n    measurement: 1\n".to_owned(),
                debugging(),
            ),
            (
                "departures:\n  - add: -gline-tables-only\n    measurement: 1\n".to_owned(),
                Setting("-gline-tables-only".to_owned()),
            ),
            (
                "departures:\n  - add: -g0\n    measurement: 1\n".to_owned(),
                Setting("-g0".to_owned()),
            ),
            (
                "release:\n  flags: [-O2, -gsplit-dwarf]\n  verified_in: [configure:1]\n"
                    .to_owned(),
                Setting("-gsplit-dwarf".to_owned()),
            ),
        ] {
            assert_eq!(
                fit(&text, Language::C),
                Err(Unfit::DebugLowered(refused)),
                "{text}"
            );
        }
        assert_eq!(
            fit(
                "constraints:\n  - remove: -fdata-sections\n    verified_in: [Makefile:1]\n",
                Language::C
            ),
            Ok(())
        );
        assert_eq!(
            fit(
                "departures:\n  - add: -gcflags=-B\n    measurement: 1\n",
                Language::Go
            ),
            Ok(())
        );
    }

    /// Requirement: a recipe's compile line is the profile less what its
    /// departures and constraints remove, then what its departures add
    /// (brief). Technique: one example of each change, beside the property
    /// test, which the coverage stage does not run. Oracle: the profile.
    #[test]
    fn a_change_removes_its_settings_and_adds_its_own_last() {
        let changed = changes(
            "release:\n  flags: [-O2]\n  verified_in: [configure:1]\ndepartures:\n  - remove: -O2\n    add: -O3\n    measurement: 1\nconstraints:\n  - remove: -fstrict-flex-arrays=3\n    verified_in: [Makefile:1]\n",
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
                .any(|setting| setting == "-O2" || setting == "-fstrict-flex-arrays=3")
        );
        assert_eq!(applied.last().map(String::as_str), Some("-O3"));
        assert_eq!(applied.len(), PROFILE.compile.len() + PROFILE.link.len());
    }

    /// Requirement: an autotools or a make build is given its project's
    /// release flags before the profile's, and a departure starts from them
    /// (decision 0300, point 10: each project's own release configuration
    /// with atomos's common part on top). Technique: example, with and
    /// without release flags. Oracle: the order the decision states --
    /// the project's, then atomos's.
    #[test]
    fn the_project_s_release_flags_come_first_under_the_common_part() {
        let released =
            changes("release:\n  flags: [-O3, -fno-plt]\n  verified_in: [Configure:1]\n")
                .expect("read");
        let applied: Vec<String> = PROFILE
            .applied(Language::C, &released)
            .into_iter()
            .map(|(_, setting)| setting)
            .collect();
        assert_eq!(&applied[..3], ["-O3", "-fno-plt", PROFILE.compile[0]]);
        assert_eq!(
            applied.len(),
            2 + PROFILE.compile.len() + PROFILE.link.len()
        );
        // The profile itself names no optimisation: that is the project's.
        assert!(
            PROFILE
                .settings(Language::C)
                .iter()
                .all(|setting| !setting.starts_with("-O"))
        );
        // Rust takes none of a C project's release flags.
        assert_eq!(released.defaults(Language::Rust, &PROFILE), PROFILE.rust);
    }

    /// Requirement: release flags are flags of the compile, at least one,
    /// and none chooses the processor (decision 0300, point 10; the
    /// baseline is the line's alone). Technique: equivalence partitioning
    /// over the refusals. Oracle: the module's rules.
    #[test]
    fn release_flags_are_the_compile_s_and_name_one_at_least() {
        for (text, says) in [
            (
                "release:\n  flags: []\n  verified_in: [configure:1]\n",
                "name none",
            ),
            (
                "release:\n  flags: [\"-Wl,-O1\"]\n  verified_in: [configure:1]\n",
                "no flag of the compile",
            ),
            (
                "release:\n  flags: [O2]\n  verified_in: [configure:1]\n",
                "no flag of the compile",
            ),
            (
                "release:\n  flags: [-mtune=k8]\n  verified_in: [configure:1]\n",
                "baseline",
            ),
            (
                "release:\n  flags: [-O2]\n  verified_in: []\n",
                "verified_in",
            ),
            // Without a level the line's CFLAGS, which name none, build it
            // unoptimised.
            (
                "release:\n  flags: [-fno-plt]\n  verified_in: [configure:1]\n",
                "name no optimisation level",
            ),
            (
                "release:\n  flags: [-O0]\n  verified_in: [configure:1]\n",
                "-O0 turns optimisation off",
            ),
        ] {
            let refused = changes(text).expect_err(says);
            let said = atomos_error::said(&refused);
            assert!(said.contains(says), "{says}: {said}");
        }
        let kept = changes("kept: why\n").expect("a tuning row");
        assert_eq!(kept.kept.as_ref().map(Kept::as_str), Some("why"));
        assert_eq!(
            kept.kept.as_ref().map(ToString::to_string).as_deref(),
            Some("why")
        );
        let blank = changes("kept: \" \"\n").expect_err("a blank tuning row");
        assert!(
            atomos_error::said(&blank).contains("kept is blank"),
            "{}",
            atomos_error::said(&blank)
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

    /// `source`, written into `work` as `name.c`, compiled by the C
    /// compiler with `flags`, then `last`: what it said and how it ended.
    fn compiled(work: &Path, name: &str, source: &str, flags: &[&str], last: &[&str]) -> Output {
        let file = work.join(format!("{name}.c"));
        std::fs::write(&file, source).expect("written");
        atomos_testkit::run::command("cc")
            .args(flags)
            .arg(&file)
            .args(last)
            .output()
            .expect("the C compiler runs")
    }

    /// Requirement: a recipe whose C has a format-string fault fails its
    /// build (brief linkdefaults, item 2). Technique: a fixture compiled
    /// with the profile's compile half, as the plan passes it, and its
    /// breaker without `-Werror=format-security`. Oracle: the C compiler's
    /// exit and its words.
    #[test]
    fn a_recipe_s_format_string_fault_fails_its_build() {
        let work = tempfile::tempdir().expect("a directory");
        let flags: Vec<String> = PROFILE
            .applied(Language::C, &Changes::default())
            .into_iter()
            .filter(|(phase, _)| *phase == Phase::Compile)
            .map(|(_, flag)| flag)
            .collect();
        let mut planned: Vec<&str> = vec!["-O2"];
        planned.extend(flags.iter().map(String::as_str));
        let failed = compiled(
            work.path(),
            "fault",
            FORMAT_FAULT,
            &planned,
            &["-c", "-o", "/dev/null"],
        );
        let said = String::from_utf8_lossy(&failed.stderr);
        assert!(!failed.status.success(), "{said}");
        assert!(said.contains("format-security"), "{said}");
        // The breaker: without the one flag, the fault is a warning alone.
        planned.retain(|flag| *flag != "-Werror=format-security");
        let warned = compiled(
            work.path(),
            "fault",
            FORMAT_FAULT,
            &planned,
            &["-c", "-o", "/dev/null"],
        );
        assert!(
            warned.status.success(),
            "{}",
            String::from_utf8_lossy(&warned.stderr)
        );
    }

    /// Requirement: the profile's halves add nothing that changes from one
    /// build to the next (brief linkdefaults, "two builds of one recipe
    /// are byte-identical", in part): a fixture compiled and linked into a
    /// library with them twice, from nothing, in one place, as a plan
    /// builds in its fixed places, is the same bytes. Two builds of a whole
    /// recipe were the same bytes by hand (OpenSSL, measurement 0571); held
    /// by the line's run, that waits for M24.4. Technique: the fixture
    /// built twice by the host's C compiler; its breaker built in another
    /// place, whose path the debug information records. Oracle: the
    /// library's bytes.
    #[test]
    fn a_fixture_built_twice_with_the_profile_s_halves_is_the_same_bytes() {
        let work = tempfile::tempdir().expect("a directory");
        let applied = PROFILE.applied(Language::C, &Changes::default());
        let halves = |wanted: Phase| -> Vec<&str> {
            applied
                .iter()
                .filter(|(phase, _)| *phase == wanted)
                .map(|(_, flag)| flag.as_str())
                .collect()
        };
        let mut compile = vec!["-O2", "-fPIC"];
        compile.extend(halves(Phase::Compile));
        let link = halves(Phase::Link);
        let built = |place: &Path| {
            std::fs::create_dir_all(place).expect("made");
            let object = place.join("buffered.o");
            let object_flag = object.to_string_lossy().into_owned();
            let ran = compiled(
                place,
                "buffered",
                BUFFERED,
                &compile,
                &["-c", "-o", &object_flag],
            );
            assert!(
                ran.status.success(),
                "{}",
                String::from_utf8_lossy(&ran.stderr)
            );
            let shared = place.join("libbuffered.so");
            let linked = atomos_testkit::run::command("cc")
                .args(["-shared", "-nostartfiles"])
                .args(&link)
                .arg("-o")
                .arg(&shared)
                .arg(&object)
                .output()
                .expect("the C compiler links");
            assert!(
                linked.status.success(),
                "{}",
                String::from_utf8_lossy(&linked.stderr)
            );
            let bytes = std::fs::read(&shared).expect("linked");
            std::fs::remove_dir_all(place).expect("removed");
            bytes
        };
        let place = work.path().join("build");
        let first = built(&place);
        assert_eq!(built(&place), first);
        // The breaker: the same build in another place differs.
        assert_ne!(built(&work.path().join("elsewhere")), first);
    }

    /// Requirement: the workspace's crates compile their C with the
    /// profile's compile half, and link with its hash style (brief
    /// linkdefaults, items 1 and 3). Technique: a fact of the repository
    /// read back by its one reader. Oracle: `.cargo/config.toml`'s
    /// `CFLAGS` and rustflags, and the reader's own lists.
    #[test]
    fn the_workspace_s_c_and_its_links_take_the_profile_s_halves() {
        let read = configuration::read(CARGO_CONFIGURATION, Processor::Baseline(BASELINE.word()))
            .expect("the workspace's configuration reads");
        let ours = format!("-march={} {}", BASELINE.word(), PROFILE.compile.join(" "));
        assert_eq!(read.cflags.as_deref(), Some(ours.as_str()));
        assert_eq!(configuration::PROFILE_C_FLAGS, PROFILE.compile);
        let linked = ["-C".to_owned(), format!("link-arg={HASH_STYLE}")];
        assert_eq!(configuration::HASH_STYLE, linked[1]);
        for flags in [&read.rustflags, &read.rustdocflags] {
            assert!(flags.chunks(2).any(|pair| pair == linked), "{flags:?}");
        }
        assert!(PROFILE.link.contains(&HASH_STYLE));
    }

    /// Requirement: the C a crate compiles through the `cc` crate carries
    /// the control-flow marks, the stack protector and the fortified calls
    /// (brief linkdefaults, item 3). Technique: a fixture compiled as the
    /// `cc` crate compiles a crate's C for this target in a release build
    /// -- its own flags, then `CFLAGS_x86_64_unknown_linux_gnu` as
    /// `.cargo/config.toml` gives it, read by its one reader rather than
    /// from this process's environment, which a caller may have set -- and
    /// linked alone into a library, without the C library's start files,
    /// which carry no control-flow marks; its breaker compiled with the
    /// processor's flag and each protection turned off by name, after a
    /// hardening compiler's own defaults stood in first (`HOST_HARDENING`:
    /// Ubuntu's GCC turns them on by itself, Debian's does not), so that
    /// the breaker holds on any host's compiler. Oracle: the library as
    /// `atomos_elf` reads it.
    #[test]
    fn the_c_a_crate_compiles_carries_the_profile_s_hardening() {
        let work = tempfile::tempdir().expect("a directory");
        let given = configuration::read(CARGO_CONFIGURATION, Processor::Baseline(BASELINE.word()))
            .expect("the workspace's configuration reads")
            .cflags
            .expect("the configuration gives C its flags");
        let library = |name: &str, cflags: &str| {
            let object = work.path().join(format!("{name}.o"));
            let mut flags = vec![
                "-O2",
                "-ffunction-sections",
                "-fdata-sections",
                "-fPIC",
                "-m64",
            ];
            flags.extend(cflags.split(' '));
            let object_flag = object.to_string_lossy().into_owned();
            let ran = compiled(
                work.path(),
                name,
                BUFFERED,
                &flags,
                &["-c", "-o", &object_flag],
            );
            assert!(
                ran.status.success(),
                "{}",
                String::from_utf8_lossy(&ran.stderr)
            );
            let shared = work.path().join(format!("lib{name}.so"));
            let linked = atomos_testkit::run::command("cc")
                .args(["-shared", "-nostartfiles", "-o"])
                .arg(&shared)
                .arg(&object)
                .output()
                .expect("the C compiler links");
            assert!(
                linked.status.success(),
                "{}",
                String::from_utf8_lossy(&linked.stderr)
            );
            std::fs::read(&shared).expect("linked")
        };
        assert_eq!(protections(&library("hardened", &given)), [true; 4]);
        // The stand-in for a hardening host's defaults turns every
        // protection on by itself, so a breaker that left them to the
        // host would carry them there.
        let march = format!("-march={}", BASELINE.word());
        let defaults = library("defaults", &format!("{march} {HOST_HARDENING}"));
        assert_eq!(protections(&defaults), [true; 4]);
        // The breaker: the processor's flag, as before this profile, with
        // every protection the oracle looks for turned off by name, after
        // a hardening host's defaults.
        let plain = library("plain", &format!("{march} {HOST_HARDENING} {UNHARDENED}"));
        assert_eq!(protections(&plain), [false; 4]);
    }
}
