// SPDX-License-Identifier: Apache-2.0

//! A recipe's plan: every variable its build sees and every command it
//! runs, in order, worked out from the recipe and its line before anything
//! runs -- a pure function, so that what is built is what a reviewer and a
//! golden file read, and a recipe's key is made of it.
//!
//! The build runs in a sandbox of the facility (decision 0056) whose places
//! are fixed, so that no path of a builder reaches a result: the release
//! unpacked into [`SOURCE`] (its top directory stripped), a build directory
//! [`BUILD`] for the kinds that build apart, the crates a cargo build
//! compiles unpacked into [`CRATES`], what it installs into
//! [`DESTINATION`], and the record of its switches a build system prints
//! rather than writes into [`EFFECTIVE`]. Parallelism is the facility's
//! (`MAKEFLAGS`, cargo's jobs), never the plan's: it makes no other bytes.
//!
//! Once its build is configured, a plan holds the build system's own record
//! of what it took to every switch the recipe asks ([`Step::Hold`],
//! [`super::effective`]), and keeps what it read as the recipe's effective
//! switches ([`SWITCHES`]): a switch taken otherwise fails the build there,
//! naming it. So
//! that the record holds every choice, the plan leaves none to the build
//! host: meson is configured with `-Dauto_features=disabled`, so that no
//! `auto` feature is decided by what the host holds and one a recipe
//! enables fails at configure where its dependency is missing; autotools
//! with `--enable-option-checking=fatal`, so that an option the release
//! does not have fails rather than being ignored; `CMake` with
//! `--warn-uninitialized`.
//!
//! The compile line is the line's: the processor's level (`-march=` for C,
//! `-C target-cpu=` for Rust), then the build profile with the recipe's
//! departures and constraints applied ([`super::profile::BuildProfile::applied`]).
//! The kernel takes neither: it is built by its own configuration, its
//! hardening a matter of its Kconfig switches, and Linux 7.3 compiles
//! x86-64 for the psABI's first level whatever is asked
//! (`arch/x86/Makefile:172@v7.3.10`, `-march=x86-64 -mtune=generic`; its
//! `arch/x86/Kconfig.cpu` has no symbol for a level) -- an upstream
//! constraint, not a choice of the line.

use std::fmt::{self, Write as _};

use super::checks::Log;
use super::effective::{Format, Requested};
use super::key::INPUTS;
use super::outputs::{Kind, Outputs};
use super::profile::{Language, Phase};
use super::system::{Build, Check, Toggle};
use super::value::Word;
use super::{Line, Recipe};

/// Where the release is unpacked.
pub const SOURCE: &str = "/source";

/// Where a kind that builds apart from its source builds.
pub const BUILD: &str = "/build";

/// Where the crates a cargo build compiles are unpacked, one directory each.
pub const CRATES: &str = "/crates";

/// Where the build installs into.
pub const DESTINATION: &str = "/destination";

/// Where a record of the switches a build took that its build system
/// prints rather than writes is kept.
pub const EFFECTIVE: &str = "/effective";

/// Where every plan keeps its effective switches: what its build system's
/// record holds of the values the build took, read, an entry a line
/// ([`super::effective::Effective`]'s lines) -- never shipped, read by the
/// steps after the build and the reviews of a line.
pub const SWITCHES: &str = "/effective/switches";

/// A recipe's plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// The variables every command sees, in order.
    pub environment: Vec<(String, String)>,
    /// The steps, in order.
    pub steps: Vec<Step>,
    /// What it declares it installs: what an action's result is held to.
    pub outputs: Outputs,
    /// Its effective switches: the record its build system writes of what
    /// the build took, which the plan holds and reads, what it read kept in
    /// [`SWITCHES`] -- an output of the build beside what it installs,
    /// never shipped, which the steps after the build read (the kernel's
    /// requirements, the program manifest's compiler).
    pub effective: Record,
    /// The release's own tests, run in its build's tree once the build is
    /// done and installed: none where the recipe runs none. Apart from the
    /// build, so that what is installed never depends on whether they ran,
    /// and under a key of its own ([`super::key::Keyed::check`]), so that
    /// they run again where what they load changed and the build did not.
    pub check: Option<Step>,
}

/// The record a build system writes of the switches a build took: where
/// the build leaves it, and its format.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    /// Where the build leaves it, or where the plan captures what the
    /// build system prints.
    pub path: String,
    /// Its format, which its one reader reads ([`Format::read`]).
    pub format: Format,
    /// The log of the checks its configuration ran, whose run-checks are
    /// held to having run their program ([`super::checks`]); none for a
    /// kind that runs none.
    pub log: Option<Logged>,
}

/// A configuration's log of its checks: where the build leaves it, and
/// its kind.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Logged {
    /// Where the build leaves it.
    pub path: String,
    /// Its kind, which its one reader reads ([`Log::read`]).
    pub log: Log,
}

impl Record {
    /// The record a build of `build`'s kind writes.
    #[must_use]
    pub fn of(build: &Build) -> Self {
        let path = match build {
            Build::Kernel(_) => format!("{SOURCE}/.config"),
            Build::Meson(_) => format!("{BUILD}/meson-info/intro-buildoptions.json"),
            Build::Autotools(_) => format!("{SOURCE}/config.log"),
            Build::Make(_) => format!("{EFFECTIVE}/configdata-options"),
            Build::Cmake(_) => format!("{BUILD}/CMakeCache.txt"),
            Build::Cargo(_) => format!("{EFFECTIVE}/cargo-tree"),
        };
        let log = Log::of(build).map(|log| Logged {
            path: match log {
                Log::Autoconf => format!("{SOURCE}/config.log"),
                Log::Meson => format!("{BUILD}/meson-logs/meson-log.txt"),
            },
            log,
        });
        Self {
            path,
            format: Format::of(build),
            log,
        }
    }
}

/// One step of a plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Step {
    /// A program run in a directory, with its arguments: no shell.
    Run {
        /// The directory it runs in.
        directory: String,
        /// The program and its arguments.
        command: Vec<String>,
    },
    /// A program run in a directory, whose standard output is kept as a
    /// file: a build system's record that it prints rather than writes.
    Capture {
        /// The directory it runs in.
        directory: String,
        /// The program and its arguments.
        command: Vec<String>,
        /// The file its standard output is kept as.
        into: String,
    },
    /// The build system's record of the switches it took, read in its
    /// format and held to every switch the recipe asks
    /// ([`super::effective::held`]): the build fails naming each that
    /// differs, with its requested and its effective value, and what it
    /// read is kept as the recipe's effective switches ([`SWITCHES`]). And
    /// the configuration's log of its checks, where its kind writes one,
    /// held to every run-check having run its program
    /// ([`super::checks::ran`]).
    Hold {
        /// The record, where the build leaves it.
        record: String,
        /// Its format.
        format: Format,
        /// The configuration's log of its checks.
        log: Option<Logged>,
        /// Each entry the record is held to with its value, as the record
        /// says it ([`Requested::said`]) -- in the plan, so that a
        /// recipe's key changes with what its build is held to.
        asked: Vec<String>,
    },
    /// A file written with these lines: the kernel's configuration.
    Write {
        /// The file.
        path: String,
        /// Its lines.
        lines: Vec<String>,
    },
    /// A file the build leaves, installed: for a build that installs
    /// nothing itself.
    Install {
        /// Where the build leaves it.
        from: String,
        /// Where it goes.
        to: String,
        /// Its mode.
        mode: String,
    },
    /// A link installed.
    Link {
        /// Where it goes.
        path: String,
        /// What it points to.
        target: String,
    },
    /// The debug information of every ELF file installed separated into
    /// an artefact of its own, which is never shipped: the profile's `-g`,
    /// and what Rust's standard library carries into a static library.
    SeparateDebug,
}

impl fmt::Display for Step {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Run { directory, command } => {
                let words: Vec<String> = command.iter().map(|word| quoted(word)).collect();
                write!(formatter, "run in {directory}: {}", words.join(" "))
            }
            Self::Capture {
                directory,
                command,
                into,
            } => {
                let words: Vec<String> = command.iter().map(|word| quoted(word)).collect();
                write!(
                    formatter,
                    "capture in {directory}: {} into {into}",
                    words.join(" ")
                )
            }
            Self::Hold {
                record,
                format,
                log,
                asked,
            } => {
                write!(formatter, "hold {record}, {format}, to the switches asked")?;
                if let Some(Logged { path, log }) = log {
                    let checks = "every run-check having run its program";
                    write!(formatter, ", and {path}, {log}, to {checks}")?;
                }
                write!(formatter, ", and keep what it took as {SWITCHES}:")?;
                for entry in asked {
                    write!(formatter, "\n    {entry}")?;
                }
                Ok(())
            }
            Self::Write { path, lines } => {
                write!(formatter, "write {path}:")?;
                for line in lines {
                    write!(formatter, "\n    {line}")?;
                }
                Ok(())
            }
            Self::Install { from, to, mode } => write!(formatter, "install {from} as {to} {mode}"),
            Self::Link { path, target } => write!(formatter, "link {path} -> {target}"),
            Self::SeparateDebug => write!(
                formatter,
                "separate the debug information of every ELF file under {DESTINATION}"
            ),
        }
    }
}

impl Plan {
    /// The plan's build, printed: every variable, every step, every output
    /// as its build installs it ([`Outputs::built`]: not its part, owner or
    /// licence, which no build reads) and where its effective switches are
    /// read from, never its check -- what a recipe's key holds of it
    /// ([`super::key`]).
    #[must_use]
    pub fn build_text(&self) -> String {
        let mut text = String::new();
        for (name, value) in &self.environment {
            let _ = writeln!(text, "environment {name}={value}");
        }
        for step in &self.steps {
            let _ = writeln!(text, "{step}");
        }
        for output in &self.outputs.built() {
            let _ = writeln!(text, "output {output}");
        }
        let _ = writeln!(
            text,
            "effective {SWITCHES} read from {}, {}",
            self.effective.path, self.effective.format
        );
        text
    }
}

impl fmt::Display for Plan {
    /// Every variable, every step, every output with its part, owner and
    /// licence ([`Outputs::lines`]), where its effective switches are read
    /// from, and then its check where it has one.
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (name, value) in &self.environment {
            writeln!(formatter, "environment {name}={value}")?;
        }
        for step in &self.steps {
            writeln!(formatter, "{step}")?;
        }
        for output in &self.outputs.lines() {
            writeln!(formatter, "output {output}")?;
        }
        let (path, format) = (&self.effective.path, &self.effective.format);
        writeln!(formatter, "effective {SWITCHES} read from {path}, {format}")?;
        match &self.check {
            Some(check) => writeln!(formatter, "check: {check}"),
            None => Ok(()),
        }
    }
}

/// `word` as a POSIX shell reads it back as one word: as it is where it
/// holds only characters no shell treats apart, in single quotes otherwise
/// -- cargo's `--config source.crates-io.replace-with="unpacked"` is one
/// word whose quotes are TOML's, which a shell would take away.
fn quoted(word: &str) -> String {
    let plain =
        |character: char| character.is_ascii_alphanumeric() || "_-./=,:+@%".contains(character);
    if !word.is_empty() && word.chars().all(plain) {
        word.to_owned()
    } else {
        format!("'{}'", word.replace('\'', "'\\''"))
    }
}

/// A step that runs `command` in `directory`.
fn run(directory: &str, command: &[&str]) -> Step {
    Step::Run {
        directory: directory.to_owned(),
        command: command.iter().map(|word| (*word).to_owned()).collect(),
    }
}

/// The plan of `recipe` in `line`.
#[must_use]
pub fn plan(recipe: &Recipe, line: &Line) -> Plan {
    let language = recipe.language();
    let applied = line.profile.applied(language, &recipe.profile);
    let given = Given {
        recipe,
        line,
        switches: recipe
            .build
            .switches()
            .iter()
            .map(super::system::Switch::spelled)
            .collect(),
        record: Record::of(&recipe.build),
    };
    // The moment its project signed the release, which every program of
    // the build stamps for now (Q-277 as amended by decision 0300; the
    // reproducible-builds specification's `SOURCE_DATE_EPOCH`): so that
    // the recipe built on any day gives the same bytes, and a recipe's
    // date moves only with its release.
    let mut environment = vec![(
        "SOURCE_DATE_EPOCH".to_owned(),
        recipe.released.seconds().to_string(),
    )];
    // Every C and C++ compile of a recipe -- a cargo build's build scripts
    // and their `cc` crate too -- by its compiler; the kernel's Makefile
    // takes its own on each make line.
    if !matches!(recipe.build, Build::Kernel(_)) {
        environment.push(("CC".to_owned(), recipe.compiler.c().to_owned()));
        environment.push(("CXX".to_owned(), recipe.compiler.cxx().to_owned()));
    }
    // Each input at a place of its own ([`super::key::INPUTS`]), found
    // where every kind of build looks for what it builds against:
    // pkg-config's path, CMake's prefixes, and the compile and link lines.
    let places: Vec<String> = recipe
        .inputs
        .iter()
        .map(|input| format!("{INPUTS}/{}", input.recipe))
        .collect();
    if language == Language::C && !matches!(recipe.build, Build::Kernel(_)) {
        let mut included = String::new();
        let mut linked = String::new();
        for place in &places {
            // Writing into a String does not fail.
            let _ = write!(included, " -I{place}{}/include", line.layout.prefix);
            let _ = write!(linked, " -L{place}{}", line.layout.libraries);
        }
        let compile = format!(
            "-march={} {}{included}",
            line.baseline.word(),
            joined(&applied, Phase::Compile)
        );
        environment.push(("CFLAGS".to_owned(), compile.clone()));
        environment.push(("CXXFLAGS".to_owned(), compile));
        environment.push((
            "LDFLAGS".to_owned(),
            format!("{}{linked}", joined(&applied, Phase::Link)),
        ));
    }
    // pkg-config looks in the inputs' directories and nowhere else -- not
    // in the environment's, which `PKG_CONFIG_PATH` would only add to --
    // so that a library a recipe forgets to declare is not found in the
    // environment and linked in its place: none where it declares none.
    let searched: Vec<String> = places
        .iter()
        .flat_map(|place| {
            [
                format!("{place}{}/pkgconfig", line.layout.libraries),
                format!("{place}{}/share/pkgconfig", line.layout.prefix),
            ]
        })
        .collect();
    environment.push(("PKG_CONFIG_LIBDIR".to_owned(), searched.join(":")));
    if !places.is_empty() {
        let prefixes: Vec<String> = places
            .iter()
            .map(|place| format!("{place}{}", line.layout.prefix))
            .collect();
        environment.push(("CMAKE_PREFIX_PATH".to_owned(), prefixes.join(":")));
    }
    let mut steps = match &recipe.build {
        Build::Autotools(_) => autotools(&given),
        Build::Meson(_) => meson(&given),
        Build::Cmake(_) => {
            environment.push(("DESTDIR".to_owned(), DESTINATION.to_owned()));
            cmake(&given)
        }
        Build::Make(make) => made(&given, make),
        Build::Cargo(cargo) => {
            environment.extend(cargo_environment(&applied, line));
            cargo_steps(&given, cargo)
        }
        Build::Kernel(_) => kernel(&given),
    };
    steps.extend(installed(recipe));
    // Every recipe but the kernel, whose configuration says its own debug
    // information: a Rust library linked from cargo's static archive keeps
    // what the standard library was built with, which cargo's
    // `strip = "symbols"` never reaches (zlib-rs's libz.so.1: 5.5 MB in
    // M24.2's evidence build).
    if !matches!(recipe.build, Build::Kernel(_)) {
        steps.push(Step::SeparateDebug);
    }
    let check = match &recipe.check {
        Check::Command(command) => Some(Step::Run {
            directory: checked_in(&recipe.build),
            command: command.iter().map(ToString::to_string).collect(),
        }),
        Check::None(_) => None,
    };
    Plan {
        environment,
        steps,
        outputs: recipe.outputs.clone(),
        effective: given.record,
        check,
    }
}

/// Where a build of `build`'s kind runs its release's tests: where it was
/// built -- its source for the kinds that build in it, its build directory
/// for those that build apart, and the crate's directory for cargo.
fn checked_in(build: &Build) -> String {
    match build {
        Build::Meson(_) | Build::Cmake(_) => BUILD.to_owned(),
        Build::Cargo(cargo) => format!("{SOURCE}/{}", cargo.directory()),
        Build::Autotools(_) | Build::Make(_) | Build::Kernel(_) => SOURCE.to_owned(),
    }
}

/// What every kind's steps are worked out from: the recipe, its line, its
/// switches as its build system spells them, and the record its build
/// system writes.
struct Given<'a> {
    recipe: &'a Recipe,
    line: &'a Line,
    switches: Vec<&'a str>,
    record: Record,
}

impl Given<'_> {
    /// The step that holds the build's record to every switch the recipe
    /// asks.
    fn hold(&self) -> Step {
        let format = self.record.format;
        Step::Hold {
            record: self.record.path.clone(),
            format,
            log: self.record.log.clone(),
            asked: Requested::all(&self.recipe.build)
                .iter()
                .map(|entry| entry.said(format))
                .collect(),
        }
    }

    /// `first`, then the switches: a configuration's command.
    fn configured(&self, first: &[String]) -> Step {
        let first: Vec<&str> = first.iter().map(String::as_str).collect();
        run(SOURCE, &[first.as_slice(), &self.switches].concat())
    }
}

/// The settings of `applied` that go to `phase`, apart by spaces.
fn joined(applied: &[(Phase, String)], phase: Phase) -> String {
    applied
        .iter()
        .filter(|(of, _)| *of == phase)
        .map(|(_, setting)| setting.as_str())
        .collect::<Vec<_>>()
        .join(" ")
}

/// `DESTDIR=` the destination, as make takes it.
fn destdir() -> String {
    format!("DESTDIR={DESTINATION}")
}

/// GNU's configure -- an option the release lacks fatal -- its record held,
/// make, and make's install.
fn autotools(given: &Given<'_>) -> Vec<Step> {
    let layout = &given.line.layout;
    let mut steps = vec![
        given.configured(&[
            "./configure".to_owned(),
            format!("--prefix={}", layout.prefix),
            format!("--libdir={}", layout.libraries),
            format!("--sysconfdir={}", layout.configuration),
            format!("--localstatedir={}", layout.state),
            format!("--runstatedir={}", layout.runtime),
            "--enable-option-checking=fatal".to_owned(),
        ]),
        given.hold(),
    ];
    steps.push(run(SOURCE, &["make"]));
    steps.push(run(SOURCE, &["make", "install", &destdir()]));
    steps
}

/// Meson's setup into the build directory -- every `auto` feature
/// disabled, so that only a switch enables one -- its record held, its
/// compile, and its install.
fn meson(given: &Given<'_>) -> Vec<Step> {
    let layout = &given.line.layout;
    let mut steps = vec![
        given.configured(&[
            "meson".to_owned(),
            "setup".to_owned(),
            BUILD.to_owned(),
            format!("--prefix={}", layout.prefix),
            format!("--libdir={}", layout.libraries),
            format!("--sysconfdir={}", layout.configuration),
            format!("--localstatedir={}", layout.state),
            "--buildtype=plain".to_owned(),
            "--wrap-mode=nodownload".to_owned(),
            "-Dauto_features=disabled".to_owned(),
        ]),
        given.hold(),
    ];
    steps.push(run(SOURCE, &["meson", "compile", "-C", BUILD]));
    steps.push(run(
        SOURCE,
        &[
            "meson",
            "install",
            "-C",
            BUILD,
            "--no-rebuild",
            "--destdir",
            DESTINATION,
        ],
    ));
    steps
}

/// `CMake`'s configuration into the build directory, its record held, its
/// build, and its install (`DESTDIR` in the environment).
fn cmake(given: &Given<'_>) -> Vec<Step> {
    let layout = &given.line.layout;
    let mut steps = vec![
        given.configured(&[
            "cmake".to_owned(),
            "-S".to_owned(),
            SOURCE.to_owned(),
            "-B".to_owned(),
            BUILD.to_owned(),
            "--warn-uninitialized".to_owned(),
            format!("-DCMAKE_INSTALL_PREFIX={}", layout.prefix),
            format!("-DCMAKE_INSTALL_LIBDIR={}", layout.libraries),
            format!("-DCMAKE_INSTALL_SYSCONFDIR={}", layout.configuration),
            format!("-DCMAKE_INSTALL_LOCALSTATEDIR={}", layout.state),
            "-DCMAKE_BUILD_TYPE=None".to_owned(),
            // Its packages and libraries found under the inputs' prefixes
            // alone (`CMAKE_PREFIX_PATH`), never under the environment's
            // `/usr`, as pkg-config's are.
            "-DCMAKE_FIND_USE_CMAKE_SYSTEM_PATH=OFF".to_owned(),
        ]),
        given.hold(),
    ];
    steps.push(run(SOURCE, &["cmake", "--build", BUILD]));
    steps.push(run(SOURCE, &["cmake", "--install", BUILD]));
    steps
}

/// A project's own configuration program for its platform (OpenSSL's
/// `Configure`), the features it took captured and held, make,
/// and make's install targets.
fn made(given: &Given<'_>, make: &super::system::Make) -> Vec<Step> {
    let layout = &given.line.layout;
    let mut steps = vec![
        given.configured(&[
            format!("./{}", make.configure()),
            make.platform().name.to_string(),
            format!("--prefix={}", layout.prefix),
            format!("--libdir={}", layout.libraries),
        ]),
        Step::Capture {
            directory: SOURCE.to_owned(),
            command: ["perl", "configdata.pm", "--options"]
                .map(str::to_owned)
                .to_vec(),
            into: given.record.path.clone(),
        },
        given.hold(),
    ];
    steps.push(run(SOURCE, &["make"]));
    let targets: Vec<&str> = make.install().targets.iter().map(Word::as_str).collect();
    let destdir = destdir();
    steps.push(run(
        SOURCE,
        &[&["make"], targets.as_slice(), &[destdir.as_str()]].concat(),
    ));
    steps
}

/// Cargo's release profile as its variables, and the line's level as
/// rustc's.
fn cargo_environment(applied: &[(Phase, String)], line: &Line) -> Vec<(String, String)> {
    let mut environment: Vec<(String, String)> = applied
        .iter()
        .filter_map(|(_, setting)| setting.split_once('='))
        .map(|(key, value)| {
            let key = key.replace('-', "_").to_uppercase();
            (format!("CARGO_PROFILE_RELEASE_{key}"), value.to_owned())
        })
        .collect();
    environment.push((
        "RUSTFLAGS".to_owned(),
        format!("-C target-cpu={}", line.baseline.word()),
    ));
    environment
}

/// Cargo's offline build from the unpacked crates, and -- for a
/// C library made of a static archive -- its link with the profile's link
/// flags, its soname and, where the project has one, its symbols' version
/// script.
fn cargo_steps(given: &Given<'_>, cargo: &super::system::Cargo) -> Vec<Step> {
    let directory = format!("{SOURCE}/{}", cargo.directory());
    // What both cargo commands are given: the crates offline from where they
    // are unpacked, and the features the switches ask.
    let mut asked = vec![
        "--offline".to_owned(),
        "--locked".to_owned(),
        "--config".to_owned(),
        "source.crates-io.replace-with=\"unpacked\"".to_owned(),
        "--config".to_owned(),
        format!("source.unpacked.directory=\"{CRATES}\""),
    ];
    let switches = given.recipe.build.switches();
    if switches
        .iter()
        .any(|switch| matches!(switch.toggle(), Toggle::Disable(_)))
    {
        asked.push("--no-default-features".to_owned());
    }
    let features: Vec<&str> = switches
        .iter()
        .filter(|switch| matches!(switch.toggle(), Toggle::Enable(_)))
        .map(|switch| switch.toggle().name().as_str())
        .collect();
    if !features.is_empty() {
        asked.push("--features".to_owned());
        asked.push(features.join(","));
    }
    let tree = [
        "cargo",
        "tree",
        "--prefix",
        "none",
        "--format",
        "{p}\t{f}",
        "--edges",
        "normal,build",
    ];
    // A C library is linked from the static archive cargo makes of the
    // package's library, whatever crate types its manifest names: cargo's
    // own `rustc` command sets the type (`--crate-type`, cargo 1.64), so
    // that a package that declares a `cdylib` alone -- libbz2-rs's -- is
    // linked as zlib-rs's is, with its soname.
    let build: &[&str] = if cargo.library().is_some() {
        &[
            "cargo",
            "rustc",
            "--release",
            "--lib",
            "--crate-type",
            "staticlib",
        ]
    } else {
        &["cargo", "build", "--release"]
    };
    let mut steps = vec![
        Step::Capture {
            directory: directory.clone(),
            command: tree
                .iter()
                .map(|word| (*word).to_owned())
                .chain(asked.iter().cloned())
                .collect(),
            into: given.record.path.clone(),
        },
        given.hold(),
        Step::Run {
            directory: directory.clone(),
            command: build
                .iter()
                .map(|word| (*word).to_owned())
                .chain(asked)
                .collect(),
        },
    ];
    if let Some(library) = cargo.library() {
        steps.push(linked(given, library, directory));
    }
    steps
}

/// The C library `library`, linked in `directory` from the static archive
/// cargo made: with the profile's link flags, its soname and, where the
/// project has one, its symbols' version script.
fn linked(given: &Given<'_>, library: &super::system::Library, directory: String) -> Step {
    let mut command = vec![
        given.recipe.compiler.c().to_owned(),
        "-shared".to_owned(),
        "-Wl,--whole-archive".to_owned(),
        format!("target/release/{}", library.archive),
        "-Wl,--no-whole-archive".to_owned(),
    ];
    // The symbols' versions, where the project gives them a script: a
    // name the script lists and the release does not build is no error
    // (zlib-rs's gzprintf).
    if let Some(script) = &library.version_script {
        command.extend([
            format!("-Wl,--version-script={SOURCE}/{script}"),
            "-Wl,--undefined-version".to_owned(),
        ]);
    }
    command.push(format!("-Wl,-soname,{}", library.soname));
    let flags = given
        .line
        .profile
        .applied(Language::C, &super::profile::Changes::default());
    command.extend(
        flags
            .into_iter()
            .filter(|(phase, _)| *phase == Phase::Link)
            .map(|(_, setting)| setting),
    );
    command.extend([
        "-lc".to_owned(),
        "-o".to_owned(),
        format!("target/release/{}", library.soname),
    ]);
    Step::Run { directory, command }
}

/// The kernel's configuration written from its switches, filled in by its
/// own defaults, held to its switches, built, and its modules
/// installed.
fn kernel(given: &Given<'_>) -> Vec<Step> {
    let compiler = given.recipe.compiler.kernel();
    let mut steps = vec![
        Step::Write {
            path: given.record.path.clone(),
            lines: given
                .switches
                .iter()
                .map(|switch| (*switch).to_owned())
                .collect(),
        },
        run(SOURCE, &["make", compiler, "olddefconfig"]),
        given.hold(),
        run(SOURCE, &["make", compiler]),
    ];
    let path = format!("INSTALL_MOD_PATH={DESTINATION}");
    steps.push(run(SOURCE, &["make", compiler, "modules_install", &path]));
    steps
}

/// What a build that installs nothing itself (cargo's) leaves to the plan:
/// each file it declares taken from where the build left it, then each link
/// made -- to it, as a link's target is there by then.
fn installed(recipe: &Recipe) -> Vec<Step> {
    let Build::Cargo(cargo) = &recipe.build else {
        return Vec::new();
    };
    let directory = format!("{SOURCE}/{}", cargo.directory());
    let files = recipe
        .outputs
        .all()
        .filter_map(|output| match &output.kind {
            Kind::File {
                mode,
                from: Some(from),
            } => Some(Step::Install {
                from: format!("{directory}/{from}"),
                to: format!("{DESTINATION}{}", output.path),
                mode: mode.to_string(),
            }),
            _ => None,
        });
    let links = recipe
        .outputs
        .all()
        .filter_map(|output| match &output.kind {
            Kind::Link { target } => Some(Step::Link {
                path: format!("{DESTINATION}{}", output.path),
                target: target.to_string(),
            }),
            _ => None,
        });
    files.chain(links).collect()
}

#[cfg(test)]
mod tests {
    use super::quoted;

    /// Requirement: a plan's command, as printed, is the command a POSIX
    /// shell runs: each word read back as itself. Technique: equivalence
    /// partitioning -- a plain word, one with a shell's characters, an empty
    /// one, one with a single quote. Oracle: POSIX's quoting rules (XCU
    /// 2.2.2, single quotes).
    #[test]
    fn a_plan_s_word_is_printed_as_a_shell_reads_it_back() {
        assert_eq!(
            quoted("-Wl,--version-script=/source/a.map"),
            "-Wl,--version-script=/source/a.map"
        );
        assert_eq!(
            quoted("source.crates-io.replace-with=\"unpacked\""),
            "'source.crates-io.replace-with=\"unpacked\"'"
        );
        assert_eq!(quoted("a b"), "'a b'");
        assert_eq!(quoted(""), "''");
        assert_eq!(quoted("it's"), "'it'\\''s'");
    }
}
