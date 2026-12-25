// SPDX-License-Identifier: Apache-2.0

//! The workspace's one reader of Cargo's configuration,
//! `.cargo/config.toml`: the keys the repository's configuration may hold,
//! each read strictly, and every other line refused by its number.
//!
//! It reads the file by the one reading of TOML beneath every reader of
//! this crate ([`crate::document::statements`]): what a line means --
//! which table a setting is in, what its value is -- as TOML and Cargo
//! read it, and how it is written held to the one spelling the repository
//! writes it by the place TOML read each header, key and value from. A
//! refusal by meaning and one by spelling each name the line, and a table
//! or a setting said twice is refused as such, by the line that says it
//! again (roadmap M0.369, which put both on the one reading).
//!
//! cargo reads a `.cargo/config.toml` -- or `.cargo/config` -- from the
//! folder it runs in and every folder above it, and such a file can say far
//! more than the processor: a `rustc-wrapper` that runs anything before
//! every compile, a linker, a source or a `[patch]` that replaces crates.io,
//! a `paths` override, an `include` of another file that says any of these,
//! variables for every build script. So the repository's configuration may
//! hold what it uses and nothing else, and its readers read it here: the
//! `deps` stage of the CI's driver holds every configuration of Cargo's the
//! index holds to it, wherever it stands, since any cargo run below it would
//! take it (`atomos-ci`, decision 0149), and the repository's rules hold its
//! processor (`atomos-conformance`). What a build that runs cargo from `/`
//! hands the compile is written into the one file cargo then reads, its
//! home's `config.toml` ([`Settings::written`]); decision 0045's builder of
//! the image programs, its one caller, is gone (2026-12-26), and the recipe
//! form that replaces it (roadmap M2.2) takes it up.
//!
//! What it reads is an allow-list -- every statement one this reader
//! knows, in the one spelling the repository writes it, and every other
//! line empty or a comment -- never a list of keys refused, which a key
//! Cargo learns later would pass:
//!
//! - `[target.x86_64-unknown-linux-gnu] rustflags`, as pairs of `-C` and a
//!   `target-cpu` setting;
//! - `[env] CFLAGS_x86_64_unknown_linux_gnu`, of `-march` and `-mtune`
//!   flags, which the `cc` crate passes to the C it compiles;
//! - `[alias] xtask`, the workspace's own tasks (decision 0045), and as
//!   the repository writes it, read and left out of the compile. An alias
//!   of another name is refused: one named for an external subcommand --
//!   `deny`, `audit`, `machete` -- takes its place, so that `cargo deny`
//!   would run whatever it says; and its words are cargo's command line,
//!   where a `--config` says anything a configuration could.
//!
//! The repository's rules (`atomos-conformance`) hold the processor named
//! to atomos's baseline (`atomos_hardware::level::BASELINE`, decision
//! 0301), which they hand the reader ([`Processor::Baseline`]), for both
//! compilers, and nothing beside it: a `target-cpu` or `-march` of a newer
//! level, or a `target-feature` that adds an instruction set, would build
//! programs that stop with an illegal instruction on a machine the
//! installer admits; an older one, a feature taken away, or no processor
//! named at all -- the oldest x86-64 -- builds programs other than those
//! the tests hold. Such a file is refused before anything is built, saying
//! why, rather than failing on the machine. Only the tuning (`-mtune`) is
//! chosen freely: it adds no instruction and takes none away. The deps stage holds a configuration to
//! the keys and their forms alone ([`Processor::Any`]): which processor is
//! named takes no crate from elsewhere and runs nothing, and the CI's
//! driver links nothing of the product (decision 0200), the baseline's
//! crate among it -- so this reader is told the baseline, never linked to it.
//!
//! `[env] ATOMOS_SYSROOT` is read and left out too, by its one value: the
//! sysroot beneath the workspace, `target/sysroot` whatever target
//! directory cargo builds into (`atomos-sysroot`, roadmap M24.8), which this
//! environment does not hold. A crate that links
//! a library of the sysroot is refused here by its build script, naming
//! what lays it, until the environment carries the sysroot -- never linked
//! against what the environment's packages happen to hold.
//!
//! A setting the workspace needs beyond these is added here, on purpose,
//! with what it may say -- never passed on unread.

use crate::document::{Statement, Value, line_text, statements};

/// The table of the target's settings, as the file heads it.
const TARGET_TABLE: &str = "[target.x86_64-unknown-linux-gnu]";

/// The table of the variables cargo gives what it runs.
const ENV_TABLE: &str = "[env]";

/// The table of the workspace's own commands: read, and left out.
const ALIAS_TABLE: &str = "[alias]";

/// The one alias the repository defines: `cargo xtask`.
const XTASK: &str = "xtask";

/// What `cargo xtask` runs: the task program, built in its own profile
/// (decision 0200), and nothing else.
const XTASK_COMMAND: &str = "run --quiet --profile tooling --package atomos-xtask --";

/// The variable of the flags the `cc` crate compiles C for the target with.
const CFLAGS: &str = "CFLAGS_x86_64_unknown_linux_gnu";

/// The variable that names atomos's sysroot (`atomos_sysroot::VARIABLE`):
/// read, and left out.
const SYSROOT_VARIABLE: &str = "ATOMOS_SYSROOT";

/// The one value [`SYSROOT_VARIABLE`] is read with, a path beneath the
/// workspace: `{ value = "target/sysroot", relative = true }`.
const SYSROOT_PATH: &str = "target/sysroot";

/// The codegen settings a `-C` is read with: those that choose the
/// processor, of which only the baseline's `target-cpu` is passed on.
const CODEGEN: [&str; 2] = ["target-cpu=", "target-feature="];

/// The C compiler's flags `CFLAGS` may carry: those that choose the
/// processor.
const C_FLAGS: [&str; 2] = ["-march=", "-mtune="];

/// The processor no setting may name: the one that compiles, whatever it
/// is -- a build machine's processor would reach the programs, and two
/// machines would build two programs.
const HOST_DEPENDENT: &str = "native";

/// The settings that name the processor the instructions are chosen for,
/// which must name the baseline where a reading holds them to it.
const PROCESSOR: [&str; 2] = ["target-cpu=", "-march="];

/// The setting that adds or takes away instruction sets, or links the C
/// library statically: none is passed on where a reading holds the
/// processor to the baseline, which is the processor whole.
const FEATURES: &str = "target-feature=";

/// What a reading holds the processor a configuration names to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Processor {
    /// Any of its own, in the settings' forms, never the one that
    /// compiles: the deps stage's reading, which holds a configuration to
    /// what Cargo may be made to do, and links nothing of the product to
    /// know the baseline (decision 0200).
    Any,
    /// The baseline, by the word both compilers name it with
    /// (`atomos_hardware::level::Level::word`, decision 0301): named for
    /// both compilers, and nothing beside it but the tuning -- the
    /// repository's rules' reading (`atomos-conformance`).
    Baseline(&'static str),
}

/// What the workspace's `.cargo/config.toml` gives the compile.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Settings {
    /// The flags rustc is given for the target, in their order.
    pub rustflags: Vec<String>,
    /// The flags the `cc` crate compiles C for the target with, where the
    /// file names any.
    pub cflags: Option<String>,
}

/// Why a `.cargo/config.toml` is refused: each says the line, counting
/// from one.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Malformed {
    /// A line that is none of the keys the repository uses.
    #[error(
        "line {line}, {text:?}, is no setting of Cargo's configuration the repository uses: only \
         [target.x86_64-unknown-linux-gnu] rustflags and [env] CFLAGS_x86_64_unknown_linux_gnu, \
         which choose the processor, and [alias] xtask, each as the repository writes it; anything \
         else could take a crate from elsewhere or run a program unread"
    )]
    Unpassed {
        /// The line.
        line: usize,
        /// What it says.
        text: String,
    },
    /// A flag that chooses more than the processor.
    #[error(
        "line {line}: {flag:?} is no flag that chooses the processor -- -C target-cpu= for \
         rustc, -march= or -mtune= for C"
    )]
    Flag {
        /// The line.
        line: usize,
        /// The flag.
        flag: String,
    },
    /// A flag that builds for another processor than the baseline, or adds
    /// to its instructions.
    #[error(
        "line {line}: {flag:?} builds for another processor than atomos's baseline, {level}: a \
         newer one's instructions stop a program on machines atomos supports, and an older one \
         or one with features taken away is not what the programs are tested on -- name \
         target-cpu={level} and -march={level}, and no target feature",
        level = baseline
    )]
    NotTheBaseline {
        /// The line.
        line: usize,
        /// The flag.
        flag: String,
        /// The baseline it was held to.
        baseline: &'static str,
    },
    /// A file that does not name the baseline for both compilers, whose
    /// programs would be built for the oldest x86-64.
    #[error(
        "the file names no processor for {compiler}, so its programs would be built for the \
         oldest x86-64, which is not what they are tested on -- name {flag}{level} (decision \
         0301)",
        level = baseline
    )]
    NoProcessor {
        /// The compiler that is told none.
        compiler: &'static str,
        /// The flag that names it, without its value.
        flag: &'static str,
        /// The baseline it was to name.
        baseline: &'static str,
    },
    /// A table or a setting said a second time.
    #[error("line {0} says again what an earlier line said")]
    Twice(usize),
}

/// What `text`, a `.cargo/config.toml`, gives the compile: the settings
/// that choose the processor, held to `processor`.
///
/// # Errors
///
/// [`Malformed`]: a line that is no comment, no table this reads, and no
/// setting of it; a flag that chooses more than the processor; a table or
/// a setting said twice; and held to [`Processor::Baseline`], a processor
/// other than the baseline, a target feature, or no processor named for
/// one of the compilers.
pub fn read(text: &str, processor: Processor) -> Result<Settings, Malformed> {
    let mut settings = Settings::default();
    for statement in statements(text) {
        let unpassed = |line: usize| Malformed::Unpassed {
            line,
            text: line_text(text, line).to_owned(),
        };
        match statement {
            Statement::Table { names, line } => {
                let header = format!("[{}]", names.join("."));
                if ![TARGET_TABLE, ENV_TABLE, ALIAS_TABLE].contains(&header.as_str()) {
                    return Err(unpassed(line));
                }
            }
            Statement::Setting {
                table,
                key,
                value,
                line,
            } => match (
                format!("[{}]", table.join(".")).as_str(),
                key.as_str(),
                value,
            ) {
                (TARGET_TABLE, "rustflags", Value::Texts(flags)) => {
                    rustflags(&flags, line, processor)?;
                    settings.rustflags = flags;
                }
                (ENV_TABLE, CFLAGS, Value::Text(flags)) => {
                    for flag in flags.split(' ') {
                        held(flag, &C_FLAGS, line, processor)?;
                    }
                    settings.cflags = Some(flags);
                }
                (ALIAS_TABLE, XTASK, Value::Text(command)) if command == XTASK_COMMAND => {}
                (ENV_TABLE, SYSROOT_VARIABLE, Value::Relative(path)) if path == SYSROOT_PATH => {}
                _ => return Err(unpassed(line)),
            },
            Statement::Unspelled(line) => return Err(unpassed(line)),
            Statement::Repeated(line) => return Err(Malformed::Twice(line)),
        }
    }
    let Processor::Baseline(baseline) = processor else {
        return Ok(settings);
    };
    if !settings
        .rustflags
        .iter()
        .any(|flag| flag.starts_with(PROCESSOR[0]))
    {
        return Err(Malformed::NoProcessor {
            compiler: "rustc, in [target.x86_64-unknown-linux-gnu] rustflags",
            flag: "-C target-cpu=",
            baseline,
        });
    }
    if !settings
        .cflags
        .iter()
        .flat_map(|flags| flags.split(' '))
        .any(|flag| flag.starts_with(PROCESSOR[1]))
    {
        return Err(Malformed::NoProcessor {
            compiler: "C, in [env] CFLAGS_x86_64_unknown_linux_gnu",
            flag: "-march=",
            baseline,
        });
    }
    Ok(settings)
}

impl Settings {
    /// cargo's home's `config.toml`: crates.io answered from `crates`, a
    /// directory of them, nothing fetched, and these settings.
    #[must_use]
    pub fn written(&self, crates: &str) -> String {
        use std::fmt::Write as _;
        let mut config = format!(
            "[source.crates-io]\nreplace-with = \"atomos\"\n\n[source.atomos]\ndirectory = \
             \"{crates}\"\n\n[net]\noffline = true\n"
        );
        // Writing into a String cannot fail.
        if !self.rustflags.is_empty() {
            let flags: Vec<String> = self
                .rustflags
                .iter()
                .map(|flag| format!("\"{flag}\""))
                .collect();
            let _ = write!(
                config,
                "\n{TARGET_TABLE}\nrustflags = [{}]\n",
                flags.join(", ")
            );
        }
        if let Some(cflags) = &self.cflags {
            let _ = write!(config, "\n{ENV_TABLE}\n{CFLAGS} = \"{cflags}\"\n");
        }
        config
    }
}

/// The flags of `flags`, rustc's for the target, line `line`: each a `-C`
/// and a setting of [`CODEGEN`], held to `processor`.
fn rustflags(flags: &[String], line: usize, processor: Processor) -> Result<(), Malformed> {
    flags.chunks(2).try_for_each(|pair| match pair {
        [option, setting] if option == "-C" => held(setting, &CODEGEN, line, processor),
        _ => Err(Malformed::Flag {
            line,
            flag: pair.first().cloned().unwrap_or_default(),
        }),
    })
}

/// `flag`, line `line`, if it begins with one of `allowed` and the rest is
/// a word of lower-case letters, digits and `-_.,+` that names a processor
/// of its own rather than the one that compiles ([`HOST_DEPENDENT`]) -- and,
/// held to [`Processor::Baseline`], that processor is the baseline, and no
/// target feature is set beside it.
fn held(flag: &str, allowed: &[&str], line: usize, processor: Processor) -> Result<(), Malformed> {
    let value = allowed
        .iter()
        .find_map(|prefix| flag.strip_prefix(prefix))
        .filter(|value| {
            !value.is_empty()
                && value.bytes().all(|byte| {
                    byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"-_.,+".contains(&byte)
                })
                && *value != HOST_DEPENDENT
        });
    let Some(value) = value else {
        return Err(Malformed::Flag {
            line,
            flag: flag.to_owned(),
        });
    };
    let Processor::Baseline(baseline) = processor else {
        return Ok(());
    };
    let names_the_processor = PROCESSOR.iter().any(|prefix| flag.starts_with(prefix));
    if (names_the_processor && value != baseline) || flag.starts_with(FEATURES) {
        return Err(Malformed::NotTheBaseline {
            line,
            flag: flag.to_owned(),
            baseline,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use atomos_hardware::level::BASELINE;

    use super::{Malformed, Processor, Settings, XTASK_COMMAND};

    /// `text` with each `BASELINE` the baseline's name, so that the tests
    /// hold whichever level it is.
    fn on_the_baseline(text: &str) -> String {
        text.replace("BASELINE", BASELINE.word())
    }

    /// The build's reading: `text` held to the baseline.
    fn read(text: &str) -> Result<Settings, Malformed> {
        super::read(text, Processor::Baseline(BASELINE.word()))
    }

    /// The deps stage's reading: `text` held to the keys and their forms.
    fn keys(text: &str) -> Result<Settings, Malformed> {
        super::read(text, Processor::Any)
    }

    /// The workspace's own, as it is.
    const OURS: &str = include_str!("../../../.cargo/config.toml");

    /// Verifies: REQ-DEP-2. Technique: scenario, the workspace's own file.
    /// Oracle: specification -- read, the processor's flags given, and
    /// written for cargo's home as they are.
    #[test]
    fn the_workspace_s_own_file_gives_the_processor_and_nothing_else() {
        let settings = read(OURS).expect("ours reads");
        assert_eq!(
            settings.rustflags,
            ["-C".to_owned(), on_the_baseline("target-cpu=BASELINE")]
        );
        assert_eq!(settings.cflags, Some(on_the_baseline("-march=BASELINE")));
        assert_eq!(
            settings.written("/cargo/registry/src/index"),
            on_the_baseline(
                "[source.crates-io]\nreplace-with = \"atomos\"\n\n[source.atomos]\ndirectory = \
             \"/cargo/registry/src/index\"\n\n[net]\noffline = true\n\n\
             [target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"target-cpu=BASELINE\"]\n\n\
             [env]\nCFLAGS_x86_64_unknown_linux_gnu = \"-march=BASELINE\"\n"
            )
        );
    }

    /// Verifies: REQ-DEP-2. Technique: boundary value -- settings of
    /// nothing. Oracle: specification -- written with the sources alone.
    #[test]
    fn settings_of_nothing_give_cargo_its_sources_alone() {
        assert_eq!(
            Settings::default().written("/c"),
            "[source.crates-io]\nreplace-with = \"atomos\"\n\n[source.atomos]\ndirectory = \
             \"/c\"\n\n[net]\noffline = true\n"
        );
    }

    /// Verifies: REQ-DEP-2, decision 0301. Technique: equivalence
    /// partitioning -- the tuning, the one flag chosen freely. Oracle:
    /// specification -- passed on as it is written.
    #[test]
    fn a_tuning_beside_the_baseline_is_passed_on_as_it_is() {
        // It adds no instruction and takes none away.
        let tuned = read(&on_the_baseline(
            "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"target-cpu=BASELINE\"]\n\
             [env]\nCFLAGS_x86_64_unknown_linux_gnu = \"-mtune=znver4 -march=BASELINE\"\n",
        ))
        .expect("it reads");
        assert_eq!(
            tuned.rustflags,
            ["-C".to_owned(), on_the_baseline("target-cpu=BASELINE")]
        );
        assert_eq!(
            tuned.cflags,
            Some(on_the_baseline("-mtune=znver4 -march=BASELINE"))
        );
    }

    /// Verifies: REQ-DEP-2, decision 0301. Technique: equivalence
    /// partitioning -- no processor for rustc, for C, a table of none, a
    /// tuning alone. Oracle: specification -- refused naming the compiler.
    #[test]
    fn a_file_that_names_no_processor_for_a_compiler_fails_the_build_naming_it() {
        // Without one, the compiler builds for the oldest x86-64: programs
        // other than those the tests hold.
        for (text, compiler, flag) in [
            (
                "# nothing\n\n",
                "rustc, in [target.x86_64-unknown-linux-gnu] rustflags",
                "-C target-cpu=",
            ),
            (
                "[target.x86_64-unknown-linux-gnu]\nrustflags = []\n\
                 [env]\nCFLAGS_x86_64_unknown_linux_gnu = \"-march=BASELINE\"\n",
                "rustc, in [target.x86_64-unknown-linux-gnu] rustflags",
                "-C target-cpu=",
            ),
            (
                "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"target-cpu=BASELINE\"]\n",
                "C, in [env] CFLAGS_x86_64_unknown_linux_gnu",
                "-march=",
            ),
            (
                "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"target-cpu=BASELINE\"]\n\
                 [env]\nCFLAGS_x86_64_unknown_linux_gnu = \"-mtune=generic\"\n",
                "C, in [env] CFLAGS_x86_64_unknown_linux_gnu",
                "-march=",
            ),
        ] {
            let text = on_the_baseline(text);
            let refused = read(&text).expect_err(&text);
            assert_eq!(
                refused,
                Malformed::NoProcessor {
                    compiler,
                    flag,
                    baseline: BASELINE.word()
                },
                "{text}"
            );
            assert!(
                refused.to_string().contains(&on_the_baseline(&format!(
                    "names no processor for {compiler}, so its programs would be built for the \
                     oldest x86-64, which is not what they are tested on -- name {flag}BASELINE"
                ))),
                "{}",
                atomos_error::said(&refused)
            );
        }
    }

    /// Verifies: REQ-DEP-2, decision 0301. Technique: equivalence
    /// partitioning -- a newer processor, a second one, features added or
    /// taken away, a static C library, a newer or other C processor.
    /// Oracle: specification -- refused naming the line and the flag.
    #[test]
    fn another_processor_than_the_baseline_fails_the_build_naming_its_line_and_flag() {
        // An instruction the baseline lacks would stop the program on a
        // machine the installer admits; the build refuses it instead.
        for (text, line, flag) in [
            (
                "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"target-cpu=x86-64-v4\"]\n",
                2,
                "target-cpu=x86-64-v4",
            ),
            (
                "# a newer one\n[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \
                 \"target-cpu=BASELINE\", \"-C\", \"target-cpu=znver4\"]\n",
                3,
                "target-cpu=znver4",
            ),
            (
                "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"target-feature=-fma,+avx2\"]\n",
                2,
                "target-feature=-fma,+avx2",
            ),
            (
                "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"target-feature=sha\"]\n",
                2,
                "target-feature=sha",
            ),
            // An older processor in all but its name.
            (
                "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"target-cpu=BASELINE\", \
                 \"-C\", \"target-feature=-avx2,-fma\"]\n",
                2,
                "target-feature=-avx2,-fma",
            ),
            // A static C library: not a processor's instructions, and a
            // program whose libraries are checked against the environment
            // would link none.
            (
                "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"target-feature=+crt-static\"]\n",
                2,
                "target-feature=+crt-static",
            ),
            (
                "[env]\nCFLAGS_x86_64_unknown_linux_gnu = \"-mtune=generic -march=x86-64-v4\"\n",
                2,
                "-march=x86-64-v4",
            ),
            (
                "[env]\nCFLAGS_x86_64_unknown_linux_gnu = \"-march=haswell\"\n",
                2,
                "-march=haswell",
            ),
        ] {
            let text = on_the_baseline(text);
            let refused = read(&text).expect_err(&text);
            assert_eq!(
                refused,
                Malformed::NotTheBaseline {
                    line,
                    flag: flag.to_owned(),
                    baseline: BASELINE.word()
                },
                "{text}"
            );
            assert!(
                refused.to_string().contains(&on_the_baseline(
                    "another processor than atomos's baseline, BASELINE"
                )),
                "{}",
                atomos_error::said(&refused)
            );
        }
    }

    /// Verifies: REQ-DEP-2. Technique: equivalence partitioning and syntax
    /// -- each key Cargo knows that no rule allows, the allowed keys in
    /// another table or spelling. Oracle: specification -- refused by the
    /// line that says it.
    #[test]
    fn a_setting_that_would_reach_the_compile_unchecked_is_refused_by_line() {
        for (text, line) in [
            ("[build]\nrustc-wrapper = \"/usr/bin/sccache\"\n", 1),
            (
                "[target.x86_64-unknown-linux-gnu]\nlinker = \"/tmp/ld\"\n",
                2,
            ),
            ("[source.crates-io]\nreplace-with = \"mine\"\n", 1),
            ("[env]\nRUSTC_WRAPPER = \"/tmp/x\"\n", 2),
            (
                "[env]\nCFLAGS_x86_64_unknown_linux_gnu = { value = \"-O2\" }\n",
                2,
            ),
            ("rustflags = [\"-C\", \"target-cpu=BASELINE\"]\n", 1),
            (
                "[target.x86_64-unknown-linux-gnu]\nrustflags = \"-C target-cpu=a\"\n",
                2,
            ),
            (
                "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"a\\\"\"]\n",
                2,
            ),
            ("[target.x86_64-unknown-linux-gnu] # a comment\n", 1),
            (
                "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", ]\n",
                2,
            ),
            (
                "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\" \"a\"]\n",
                2,
            ),
            ("[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C]\n", 2),
            ("[target.x86_64-unknown-linux-gnu]\nrustflags = [-C]\n", 2),
            ("[target.'cfg(unix)']\nrustflags = []\n", 1),
            (
                "[env]\nCFLAGS_x86_64_unknown_linux_gnu=\"-march=BASELINE\"\n",
                2,
            ),
            ("[env]\nATOMOS_SYSROOT = \"/usr\"\n", 2),
            (
                "[env]\nATOMOS_SYSROOT = { value = \"/\", relative = true }\n",
                2,
            ),
        ] {
            let text = on_the_baseline(text);
            let refused = read(&text).expect_err(&text);
            assert!(
                matches!(&refused, Malformed::Unpassed { line: at, .. } if *at == line),
                "{text}: {}",
                atomos_error::said(&refused)
            );
            assert!(
                refused
                    .to_string()
                    .contains("no setting of Cargo's configuration the repository uses"),
                "{}",
                atomos_error::said(&refused)
            );
        }
    }

    /// Verifies: REQ-DEP-2. Technique: equivalence partitioning over the
    /// flags -- one of no processor's, the processor that compiles, a
    /// setting cut short or out of its form. Oracle: specification --
    /// refused naming the flag.
    #[test]
    fn a_flag_that_chooses_more_than_the_processor_is_refused_naming_it() {
        for (text, flag) in [
            (
                "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"linker=/tmp/ld\"]\n",
                "linker=/tmp/ld",
            ),
            (
                "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-L\", \"/tmp\"]\n",
                "-L",
            ),
            (
                "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\"]\n",
                "-C",
            ),
            (
                "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"target-cpu=\"]\n",
                "target-cpu=",
            ),
            (
                "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"target-cpu=A/B\"]\n",
                "target-cpu=A/B",
            ),
            (
                "[env]\nCFLAGS_x86_64_unknown_linux_gnu = \"-march=BASELINE -fplugin=/tmp/p.so\"\n",
                "-fplugin=/tmp/p.so",
            ),
            (
                "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"target-cpu=native\"]\n",
                "target-cpu=native",
            ),
            (
                "[env]\nCFLAGS_x86_64_unknown_linux_gnu = \"-march=native\"\n",
                "-march=native",
            ),
        ] {
            let text = on_the_baseline(text);
            let refused = read(&text).expect_err(&text);
            assert_eq!(
                refused,
                Malformed::Flag {
                    line: 2,
                    flag: flag.to_owned()
                },
                "{text}"
            );
            assert!(
                refused.to_string().contains("chooses the processor"),
                "{}",
                atomos_error::said(&refused)
            );
        }
    }

    /// Verifies: REQ-DEP-2. Technique: equivalence partitioning over the
    /// aliases -- the repository's own; another name, one an external
    /// subcommand has (`deny`), which it would take the place of; the
    /// repository's name running another command, a `--config` in it; and
    /// forms no alias has. Oracle: specification -- the repository's alias
    /// read and left out, every other refused by its line.
    #[test]
    fn the_repository_s_alias_is_left_out_and_any_other_refused() {
        let processor = on_the_baseline(
            "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"target-cpu=BASELINE\"]\n\
             [env]\nCFLAGS_x86_64_unknown_linux_gnu = \"-march=BASELINE\"\n",
        );
        let settings = read(&format!(
            "{processor}[alias]\nxtask = \"{XTASK_COMMAND}\"\n"
        ))
        .expect("ours reads");
        assert_eq!(
            settings,
            read(&processor).expect("it reads"),
            "nothing of it passed on"
        );
        for (text, line) in [
            ("[alias]\nb-2 = \"build\"\n", 2),
            ("[alias]\ndeny = \"run --package atomos-alpha --\"\n", 2),
            (
                "[alias]\nxtask = \"run --config source.crates-io.replace-with='x' --package \
                 atomos-xtask --\"\n",
                2,
            ),
            ("[alias]\nxtask = [\"run\"]\n", 2),
            ("[alias]\nb = \"build\" \"x\"\n", 2),
            ("[alias]\nrustflags = [\"-C\", \"target-cpu=x\"]\n", 2),
            ("[alias]\n[alias]\n", 2),
            (
                &format!("[alias]\nxtask = \"{XTASK_COMMAND}\"\nxtask = \"{XTASK_COMMAND}\"\n"),
                3,
            ),
        ] {
            let text = on_the_baseline(text);
            let refused = read(&text).expect_err(&text);
            assert!(
                matches!(refused, Malformed::Unpassed { line: at, .. } if at == line)
                    || refused == Malformed::Twice(line),
                "{text}: {}",
                atomos_error::said(&refused)
            );
        }
    }

    /// Verifies: REQ-DEP-2, decisions 0149 and 0200. Technique: equivalence
    /// partitioning -- settings of no processor, of another than the
    /// baseline, a target feature, the alias alone; and the keys and forms
    /// no reading allows. Oracle: specification -- the deps stage's
    /// reading reads the first as the build passes them, and refuses the
    /// second by their line, as the build does.
    #[test]
    fn the_deps_stage_s_reading_holds_the_keys_and_their_forms_alone() {
        for (text, rustflags, cflags) in [
            ("# nothing\n\n", vec![], None),
            (
                &format!("[alias]\nxtask = \"{XTASK_COMMAND}\"\n") as &str,
                vec![],
                None,
            ),
            (
                "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"target-cpu=x86-64-v4\", \
                 \"-C\", \"target-feature=+crt-static\"]\n",
                vec![
                    "-C",
                    "target-cpu=x86-64-v4",
                    "-C",
                    "target-feature=+crt-static",
                ],
                None,
            ),
            (
                "[env]\nCFLAGS_x86_64_unknown_linux_gnu = \"-mtune=generic\"\n",
                vec![],
                Some("-mtune=generic"),
            ),
        ] {
            assert_eq!(
                keys(text),
                Ok(Settings {
                    rustflags: rustflags.into_iter().map(str::to_owned).collect(),
                    cflags: cflags.map(str::to_owned),
                }),
                "{text}"
            );
            assert!(read(text).is_err(), "the build refuses {text}");
        }
        for (text, line) in [
            ("include = [\"other.toml\"]\n", 1),
            (
                "[target.x86_64-unknown-linux-gnu]\nlinker = \"/tmp/ld\"\n",
                2,
            ),
            (
                "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"target-cpu=native\"]\n",
                2,
            ),
            (
                "[env]\nCFLAGS_x86_64_unknown_linux_gnu = \"-mtune=generic -fplugin=/tmp/p.so\"\n",
                2,
            ),
            ("[alias]\ndeny = \"run --package atomos-alpha --\"\n", 2),
        ] {
            let refused = keys(text).expect_err(text);
            assert!(
                matches!(
                    refused,
                    Malformed::Unpassed { line: at, .. } | Malformed::Flag { line: at, .. }
                        if at == line
                ),
                "{text}: {}",
                atomos_error::said(&refused)
            );
            assert_eq!(read(text), Err(refused), "{text}");
        }
    }

    /// Verifies: REQ-DEP-2. Technique: equivalence partitioning, a table
    /// and each setting said twice. Oracle: specification -- refused by the
    /// second line.
    #[test]
    fn a_table_or_a_setting_said_twice_is_refused() {
        for (text, line) in [
            ("[env]\n[env]\n", 2),
            (
                "[target.x86_64-unknown-linux-gnu]\nrustflags = []\nrustflags = []\n",
                3,
            ),
            (
                "[env]\nCFLAGS_x86_64_unknown_linux_gnu = \"-march=BASELINE\"\n\
                 CFLAGS_x86_64_unknown_linux_gnu = \"-march=BASELINE\"\n",
                3,
            ),
            (
                "[env]\nATOMOS_SYSROOT = { value = \"target/sysroot\", relative = true }\n\
                 ATOMOS_SYSROOT = { value = \"target/sysroot\", relative = true }\n",
                3,
            ),
        ] {
            let text = on_the_baseline(text);
            let refused = read(&text).expect_err(&text);
            assert_eq!(refused, Malformed::Twice(line), "{text}");
            assert_eq!(
                refused.to_string(),
                format!("line {line} says again what an earlier line said")
            );
        }
        // A line TOML reads past before the one it refuses is named first,
        // as a reader of the lines in their order names it.
        assert_eq!(
            keys(" \n[env]\n[env]\n"),
            Err(Malformed::Unpassed {
                line: 1,
                text: " ".to_owned(),
            })
        );
    }

    /// Verifies: REQ-DEP-2, roadmap M0.369. Technique: equivalence
    /// partitioning over the spellings TOML reads as the repository's own
    /// file -- each table and setting of it written another way: a dotted
    /// key, an inline table, a quoted name, a literal or escaped string,
    /// white space or a comma more, a value over lines, a comment beside a
    /// statement or indented. Oracle: specification -- what TOML reads
    /// alike is still refused by the line that says it otherwise: what a
    /// review reads is the one spelling the reading accepts.
    #[test]
    fn a_spelling_toml_reads_alike_is_refused_by_its_line() {
        let ours = |table: &str, setting: &str| {
            on_the_baseline(&format!(
                "{table}\n{setting}\n[env]\nCFLAGS_x86_64_unknown_linux_gnu = \"-march=BASELINE\"\n"
            ))
        };
        let target = "[target.x86_64-unknown-linux-gnu]";
        let flags = "rustflags = [\"-C\", \"target-cpu=BASELINE\"]";
        assert!(read(&ours(target, flags)).is_ok(), "the spelling itself");
        for (text, line) in [
            (ours("[target.\"x86_64-unknown-linux-gnu\"]", flags), 1),
            (ours("[target . x86_64-unknown-linux-gnu]", flags), 1),
            (ours("[ target.x86_64-unknown-linux-gnu ]", flags), 1),
            (
                ours(
                    "[target]",
                    "x86_64-unknown-linux-gnu.rustflags = [\"-C\", \"target-cpu=BASELINE\"]",
                ),
                1,
            ),
            (
                ours(
                    "",
                    "target.x86_64-unknown-linux-gnu.rustflags = [\"-C\", \"target-cpu=BASELINE\"]",
                ),
                2,
            ),
            (
                ours(
                    "target = { x86_64-unknown-linux-gnu = { rustflags = [\"-C\", \"target-cpu=BASELINE\"] } }",
                    "",
                ),
                1,
            ),
            (
                ours(target, "\"rustflags\" = [\"-C\", \"target-cpu=BASELINE\"]"),
                2,
            ),
            (ours(target, "rustflags = ['-C', 'target-cpu=BASELINE']"), 2),
            (
                ours(
                    target,
                    "rustflags = [\"\\u002dC\", \"target-cpu=BASELINE\"]",
                ),
                2,
            ),
            (
                ours(target, "rustflags = [ \"-C\", \"target-cpu=BASELINE\" ]"),
                2,
            ),
            (
                ours(target, "rustflags = [\"-C\",\"target-cpu=BASELINE\"]"),
                2,
            ),
            (
                ours(target, "rustflags = [\"-C\", \"target-cpu=BASELINE\",]"),
                2,
            ),
            (
                ours(
                    target,
                    "rustflags = [\n  \"-C\",\n  \"target-cpu=BASELINE\",\n]",
                ),
                2,
            ),
            (
                ours(
                    target,
                    "rustflags = [\"-C\", \"target-cpu=BASELINE\"] # the processor",
                ),
                2,
            ),
            (
                ours(target, "  rustflags = [\"-C\", \"target-cpu=BASELINE\"]"),
                2,
            ),
            (ours(target, &format!("{flags}\n  # indented")), 3),
            (ours(target, &format!("{flags}\n\t")), 3),
            (
                on_the_baseline(&format!(
                    "{target}\n{flags}\nenv.CFLAGS_x86_64_unknown_linux_gnu = \"-march=BASELINE\"\n"
                )),
                3,
            ),
            (
                on_the_baseline(&format!(
                    "{target}\n{flags}\n[env]\nCFLAGS_x86_64_unknown_linux_gnu = \"\"\"-march=BASELINE\"\"\"\n"
                )),
                4,
            ),
        ] {
            let refused = read(&text).expect_err(&text);
            assert_eq!(
                refused,
                Malformed::Unpassed {
                    line,
                    text: text.lines().nth(line - 1).unwrap_or_default().to_owned()
                },
                "{text}"
            );
        }
    }

    /// The lines a configuration is drawn from: the repository's own -- its
    /// first [`OURS_LINES`] -- and lines Cargo reads that no rule allows,
    /// each a way to take a crate from elsewhere, to run a program, or to
    /// build for another processor than the baseline.
    const LINES: &[&str] = &[
        "[target.x86_64-unknown-linux-gnu]",
        "rustflags = [\"-C\", \"target-cpu=BASELINE\"]",
        "[env]",
        "CFLAGS_x86_64_unknown_linux_gnu = \"-march=BASELINE\"",
        "[alias]",
        "xtask = \"run --quiet --profile tooling --package atomos-xtask --\"",
        "# a comment",
        "",
        "rustflags = [\"-C\", \"target-feature=+avx2\"]",
        "CFLAGS_x86_64_unknown_linux_gnu = \"-march=x86-64\"",
        "include = [\"other.toml\"]",
        "[[include]]",
        "path = \"/elsewhere/config.toml\"",
        "paths = [\"../serde\"]",
        "[source.crates-io]",
        "replace-with = \"elsewhere\"",
        "[registries.elsewhere]",
        "[build]",
        "rustc-wrapper = \"/usr/bin/sccache\"",
        "[target.x86_64-unknown-linux-gnu.zstd]",
        "linker = \"/tmp/ld\"",
        "runner = \"/tmp/run\"",
        "deny = \"run --package atomos-alpha --\"",
        "RUSTC_BOOTSTRAP = \"1\"",
        "target.x86_64-unknown-linux-gnu.rustflags = [\"-C\", \"target-cpu=a\"]",
        "[unstable]",
    ];

    /// How many of [`LINES`] are the repository's own.
    const OURS_LINES: usize = 8;

    /// [`LINES`], each `BASELINE` the baseline's name.
    fn lines() -> Vec<String> {
        LINES.iter().map(|line| on_the_baseline(line)).collect()
    }

    /// The sections of a configuration the repository may write, each its
    /// table and its setting, in their order: the two that name the
    /// processor, then the alias.
    const SECTIONS: [[usize; 2]; 3] = [[0, 1], [2, 3], [4, 5]];

    proptest::proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-DEP-2. Technique: property, over configurations
        /// drawn line by line from [`LINES`]. Oracle: specification -- a
        /// text is read only where every line of it is the repository's
        /// own, and what is read is what [`Settings::written`] writes back.
        #[test]
        fn a_configuration_is_read_only_of_the_lines_the_repository_uses(
            drawn in proptest::collection::vec(proptest::sample::select(lines()), 0..8)
        ) {
            let text = drawn.join("\n");
            if let Ok(settings) = read(&text) {
                proptest::prop_assert!(
                    drawn.iter().all(|line| lines()[..OURS_LINES].contains(line)),
                    "{text}"
                );
                let tables: String = settings
                    .written("/c")
                    .split("\n\n")
                    .filter(|table| table.starts_with("[target.") || table.starts_with("[env]"))
                    .collect::<Vec<_>>()
                    .join("\n");
                proptest::prop_assert_eq!(read(&tables), Ok(settings));
            }
        }

        /// Verifies: REQ-DEP-2, decision 0301. Technique: property, over
        /// every configuration of the repository's sections, each there or
        /// not, with comments and empty lines between. Oracle:
        /// specification -- read where it names the processor for both
        /// compilers, giving both; refused otherwise, naming the first
        /// compiler told none.
        #[test]
        fn every_configuration_of_the_repository_s_sections_is_read_where_it_names_the_processor(
            held in proptest::collection::vec(proptest::bool::ANY, 3),
            between in proptest::sample::select(lines()[OURS_LINES - 2..OURS_LINES].to_vec()),
        ) {
            let all = lines();
            let text: Vec<&str> = SECTIONS
                .iter()
                .zip(&held)
                .filter(|(_, held)| **held)
                .flat_map(|(section, _)| {
                    [all[section[0]].as_str(), &between, all[section[1]].as_str(), &between]
                })
                .collect();
            let read = read(&text.join("\n"));
            match (held[0], held[1]) {
                (true, true) => {
                    let settings = read.map_err(|refused| atomos_error::said(&refused));
                    proptest::prop_assert!(settings.is_ok(), "{text:?}: {settings:?}");
                    let settings = settings.unwrap_or_default();
                    proptest::prop_assert_eq!(
                        settings.rustflags,
                        ["-C".to_owned(), on_the_baseline("target-cpu=BASELINE")]
                    );
                    proptest::prop_assert_eq!(settings.cflags, Some(on_the_baseline("-march=BASELINE")));
                }
                (rustc, _) => proptest::prop_assert_eq!(
                    read,
                    Err(if rustc {
                        Malformed::NoProcessor {
                            compiler: "C, in [env] CFLAGS_x86_64_unknown_linux_gnu",
                            flag: "-march=",
                            baseline: BASELINE.word(),
                        }
                    } else {
                        Malformed::NoProcessor {
                            compiler: "rustc, in [target.x86_64-unknown-linux-gnu] rustflags",
                            flag: "-C target-cpu=",
                            baseline: BASELINE.word(),
                        }
                    }),
                    "{:?}",
                    text
                ),
            }
        }

        /// Verifies: REQ-DEP-2, decision 0200. Technique: property, over
        /// configurations drawn line by line from [`LINES`]. Oracle: the
        /// build's reading is the deps stage's and more -- what the build
        /// reads, the deps stage reads alike, and what the deps stage
        /// refuses, the build refuses too -- by that line, or by one before
        /// it that names another processor than the baseline.
        #[test]
        fn the_build_s_reading_is_the_deps_stage_s_and_more(
            drawn in proptest::collection::vec(proptest::sample::select(lines()), 0..8)
        ) {
            let text = drawn.join("\n");
            match (read(&text), keys(&text)) {
                (Ok(built), read_by_keys) => proptest::prop_assert_eq!(read_by_keys, Ok(built)),
                (Err(built), Err(refused)) => proptest::prop_assert!(
                    built == refused || matches!(built, Malformed::NotTheBaseline { .. }),
                    "{text:?}: {built:?} for {refused:?}"
                ),
                (Err(_), Ok(_)) => {}
            }
        }

        /// Verifies: REQ-DEP-2. Technique: property, over any text. Oracle:
        /// the reader answers or refuses, never panics, and a refusal names
        /// a line the text has, or the compiler it names no processor for.
        #[test]
        fn any_text_is_read_or_refused_by_a_line_it_has(text in "(?s).{0,200}") {
            if let Err(refused) = read(&text) {
                let line = match &refused {
                    Malformed::Unpassed { line, .. }
                    | Malformed::Flag { line, .. }
                    | Malformed::NotTheBaseline { line, .. }
                    | Malformed::Twice(line) => Some(*line),
                    Malformed::NoProcessor { .. } => None,
                };
                proptest::prop_assert!(
                    line.is_none_or(|line| (1..=text.lines().count()).contains(&line)),
                    "{text:?}: {}",
                    atomos_error::said(&refused)
                );
            }
        }
    }
}
