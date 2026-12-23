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
//! compiles unpacked into [`CRATES`], and what it installs into
//! [`DESTINATION`]. Parallelism is the facility's (`MAKEFLAGS`, cargo's
//! jobs), never the plan's: it makes no other bytes.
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

use std::fmt;

use super::outputs::Kind;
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

/// A recipe's plan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Plan {
    /// The variables every command sees, in order.
    pub environment: Vec<(String, String)>,
    /// The steps, in order.
    pub steps: Vec<Step>,
    /// What it declares it installs, a line each ([`super::outputs::Outputs::lines`]):
    /// what an action's result is held to.
    pub outputs: Vec<String>,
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

impl fmt::Display for Plan {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        for (name, value) in &self.environment {
            writeln!(formatter, "environment {name}={value}")?;
        }
        for step in &self.steps {
            writeln!(formatter, "{step}")?;
        }
        for output in &self.outputs {
            writeln!(formatter, "output {output}")?;
        }
        Ok(())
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
    let switches: Vec<String> = recipe
        .build
        .switches()
        .iter()
        .filter_map(|switch| recipe.build.spelled(&switch.toggle).ok())
        .collect();
    let given = Given {
        recipe,
        line,
        switches: switches.iter().map(String::as_str).collect(),
    };
    let mut environment = Vec::new();
    if language == Language::C && !matches!(recipe.build, Build::Kernel(_)) {
        let compile = format!(
            "-march={} {}",
            line.baseline.word(),
            joined(&applied, Phase::Compile)
        );
        environment.push(("CFLAGS".to_owned(), compile.clone()));
        environment.push(("CXXFLAGS".to_owned(), compile));
        environment.push(("LDFLAGS".to_owned(), joined(&applied, Phase::Link)));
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
    Plan {
        environment,
        steps,
        outputs: recipe.outputs.lines(),
    }
}

/// What every kind's steps are worked out from: the recipe, its line, and
/// its switches as its build system spells them.
struct Given<'a> {
    recipe: &'a Recipe,
    line: &'a Line,
    switches: Vec<&'a str>,
}

impl Given<'_> {
    /// The recipe's check, run in `directory`; none where it declares none.
    fn check(&self, directory: &str) -> Option<Step> {
        match &self.recipe.check {
            Check::Command(command) => Some(Step::Run {
                directory: directory.to_owned(),
                command: command.iter().map(ToString::to_string).collect(),
            }),
            Check::None(_) => None,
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

/// GNU's configure, make, the check, and make's install.
fn autotools(given: &Given<'_>) -> Vec<Step> {
    let layout = &given.line.layout;
    let mut steps = vec![given.configured(&[
        "./configure".to_owned(),
        format!("--prefix={}", layout.prefix),
        format!("--libdir={}", layout.libraries),
        format!("--sysconfdir={}", layout.configuration),
        format!("--localstatedir={}", layout.state),
        format!("--runstatedir={}", layout.runtime),
    ])];
    steps.push(run(SOURCE, &["make"]));
    steps.extend(given.check(SOURCE));
    steps.push(run(SOURCE, &["make", "install", &destdir()]));
    steps
}

/// Meson's setup into the build directory, its compile, the check there,
/// and its install.
fn meson(given: &Given<'_>) -> Vec<Step> {
    let layout = &given.line.layout;
    let mut steps = vec![given.configured(&[
        "meson".to_owned(),
        "setup".to_owned(),
        BUILD.to_owned(),
        format!("--prefix={}", layout.prefix),
        format!("--libdir={}", layout.libraries),
        format!("--sysconfdir={}", layout.configuration),
        format!("--localstatedir={}", layout.state),
        "--buildtype=plain".to_owned(),
        "--wrap-mode=nodownload".to_owned(),
    ])];
    steps.push(run(SOURCE, &["meson", "compile", "-C", BUILD]));
    steps.extend(given.check(BUILD));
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

/// `CMake`'s configuration into the build directory, its build, the check
/// there, and its install (`DESTDIR` in the environment).
fn cmake(given: &Given<'_>) -> Vec<Step> {
    let layout = &given.line.layout;
    let mut steps = vec![given.configured(&[
        "cmake".to_owned(),
        "-S".to_owned(),
        SOURCE.to_owned(),
        "-B".to_owned(),
        BUILD.to_owned(),
        format!("-DCMAKE_INSTALL_PREFIX={}", layout.prefix),
        format!("-DCMAKE_INSTALL_LIBDIR={}", layout.libraries),
        format!("-DCMAKE_INSTALL_SYSCONFDIR={}", layout.configuration),
        format!("-DCMAKE_INSTALL_LOCALSTATEDIR={}", layout.state),
        "-DCMAKE_BUILD_TYPE=None".to_owned(),
    ])];
    steps.push(run(SOURCE, &["cmake", "--build", BUILD]));
    steps.extend(given.check(BUILD));
    steps.push(run(SOURCE, &["cmake", "--install", BUILD]));
    steps
}

/// A project's own configuration program for its platform (OpenSSL's
/// `Configure`), make, the check, and make's install targets.
fn made(given: &Given<'_>, make: &super::system::Make) -> Vec<Step> {
    let layout = &given.line.layout;
    let mut steps = vec![given.configured(&[
        format!("./{}", make.configure),
        make.platform.name.to_string(),
        format!("--prefix={}", layout.prefix),
        format!("--libdir={}", layout.libraries),
    ])];
    steps.push(run(SOURCE, &["make"]));
    steps.extend(given.check(SOURCE));
    let targets: Vec<&str> = make.install.targets.iter().map(Word::as_str).collect();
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

/// Cargo's offline build from the unpacked crates, the check, and -- for a
/// C library made of a static archive -- its link with the profile's link
/// flags.
fn cargo_steps(given: &Given<'_>, cargo: &super::system::Cargo) -> Vec<Step> {
    let directory = format!("{SOURCE}/{}", cargo.directory);
    let mut build = vec![
        "cargo".to_owned(),
        "build".to_owned(),
        "--release".to_owned(),
        "--offline".to_owned(),
        "--locked".to_owned(),
        "--config".to_owned(),
        "source.crates-io.replace-with=\"unpacked\"".to_owned(),
        "--config".to_owned(),
        format!("source.unpacked.directory=\"{CRATES}\""),
    ];
    if cargo
        .switches
        .iter()
        .any(|switch| matches!(switch.toggle, Toggle::Disable(_)))
    {
        build.push("--no-default-features".to_owned());
    }
    let features: Vec<&str> = cargo
        .switches
        .iter()
        .filter(|switch| matches!(switch.toggle, Toggle::Enable(_)))
        .map(|switch| switch.toggle.name().as_str())
        .collect();
    if !features.is_empty() {
        build.push("--features".to_owned());
        build.push(features.join(","));
    }
    let mut steps = vec![Step::Run {
        directory: directory.clone(),
        command: build,
    }];
    steps.extend(given.check(&directory));
    if let Some(library) = &cargo.library {
        let mut command = vec![
            "cc".to_owned(),
            "-shared".to_owned(),
            "-Wl,--whole-archive".to_owned(),
            format!("target/release/{}", library.archive),
            "-Wl,--no-whole-archive".to_owned(),
            format!("-Wl,--version-script={SOURCE}/{}", library.version_script),
            "-Wl,--undefined-version".to_owned(),
            format!("-Wl,-soname,{}", library.soname),
        ];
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
        steps.push(Step::Run { directory, command });
    }
    steps
}

/// The kernel's configuration written from its switches, filled in by its
/// own defaults, built, checked, and its modules installed.
fn kernel(given: &Given<'_>) -> Vec<Step> {
    let mut steps = vec![
        Step::Write {
            path: format!("{SOURCE}/.config"),
            lines: given
                .switches
                .iter()
                .map(|switch| (*switch).to_owned())
                .collect(),
        },
        run(SOURCE, &["make", "olddefconfig"]),
        run(SOURCE, &["make"]),
    ];
    steps.extend(given.check(SOURCE));
    let path = format!("INSTALL_MOD_PATH={DESTINATION}");
    steps.push(run(SOURCE, &["make", "modules_install", &path]));
    steps
}

/// What a build that installs nothing itself (cargo's) leaves to the plan:
/// each file it declares taken from where the build left it, then each link
/// made -- to it, as a link's target is there by then.
fn installed(recipe: &Recipe) -> Vec<Step> {
    let Build::Cargo(cargo) = &recipe.build else {
        return Vec::new();
    };
    let directory = format!("{SOURCE}/{}", cargo.directory);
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
