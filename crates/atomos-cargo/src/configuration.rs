// SPDX-License-Identifier: Apache-2.0

//! The workspace's one reader of Cargo's configuration,
//! `.cargo/config.toml`: the keys the repository's configuration may hold,
//! each read strictly, and every other line refused by its number.
//!
//! It reads the file line by line, in the one spelling the repository
//! writes each line, beside the `toml` crate's document beneath
//! `atomos-cargo-workspace`'s manifest and lock -- the way decided
//! (decision 0200's amendment of 2026-12-28): the image programs' build
//! reads the configuration, a shipped program links no reading of TOML,
//! and every line this reader does not read is refused, so nothing is read
//! past as absent.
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
//! What it reads is an allow-list, line by line -- every line one this
//! reader knows, in the one spelling the repository writes it -- never a
//! list of keys refused, which a key Cargo learns later would pass:
//!
//! - `[target.x86_64-unknown-linux-gnu] rustflags`, as pairs of `-C` and a
//!   `target-cpu` setting, and the one pair that has the linker compress a
//!   program's debug sections with zlib ([`COMPRESSED_DEBUG_SECTIONS`]):
//!   a test program's line tables at a quarter of their size, which the
//!   standard library's backtrace reads as they are (measurement 0495), and
//!   nothing a program does changed by it;
//! - `[target.x86_64-unknown-linux-gnu] rustdocflags`, of the same form:
//!   rustdoc reads its own flags, never rustc's, so that without them
//!   `cargo doc` and every doctest compile for the oldest x86-64;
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
//! `[env] ATOMOS_SYSROOT` is read by its one value: the sysroot beneath
//! the workspace, `target/sysroot` whatever target directory cargo builds
//! into (`atomos-sysroot`, roadmap M24.8). It is left out of what a build
//! that runs cargo from `/` is written ([`Settings::written`]), whose
//! environment does not hold the sysroot: a crate that links a library of
//! the sysroot is refused there by its build script, naming what lays it,
//! until the environment carries the sysroot -- never linked against what
//! the environment's packages happen to hold.
//!
//! What cargo gives every program it runs from the file's `[env]` -- a
//! build script, a test program, what `cargo run` runs -- is said here too,
//! as cargo resolves it ([`Settings::environment`]): for a program of the
//! workspace started otherwise than by cargo, such as the CI's flakes
//! stage's test programs, which are so given what cargo would give them.
//!
//! A setting the workspace needs beyond these is added here, on purpose,
//! with what it may say -- never passed on unread.
//!
//! [`basic_string`] is the line readers' reading of TOML's basic string,
//! and [`strings`] of an array of them: this module's, and those of
//! `atomos-toolchain-file`, the one reader of the toolchain's pin, which
//! takes them from here.

use std::ffi::OsString;
use std::path::Path;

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

/// The setting of rustdoc's flags for the target: `cargo doc` and every
/// doctest, which never read rustc's.
const RUSTDOCFLAGS: &str = "rustdocflags";

/// The codegen setting that has the linker compress every program's debug
/// sections with zlib, as the ELF format allows (`SHF_COMPRESSED`): the
/// line tables a test program keeps at a quarter of their size, read as
/// they are by the standard library's backtrace -- which reads no zstd --
/// and by the debuggers (measurement 0495). A shipped program has none to
/// compress: the release profile strips them.
pub const COMPRESSED_DEBUG_SECTIONS: &str = "link-arg=-Wl,--compress-debug-sections=zlib";

/// The variable of the flags the `cc` crate compiles C for the target with.
const CFLAGS: &str = "CFLAGS_x86_64_unknown_linux_gnu";

/// The variable that names atomos's sysroot (`atomos_sysroot::VARIABLE`),
/// and the one value it is read with: [`SYSROOT_BENEATH`], relative to the
/// workspace.
const SYSROOT: (&str, &str) = (
    "ATOMOS_SYSROOT",
    "{ value = \"target/sysroot\", relative = true }",
);

/// Where [`SYSROOT`]'s value lays the sysroot: beneath the workspace, the
/// directory that holds `.cargo/`, which cargo resolves a value of
/// `relative = true` against.
const SYSROOT_BENEATH: &str = "target/sysroot";

/// Every variable the file's `[env]` may name, which cargo gives every
/// program it runs ([`Settings::environment`]): the C compiler's flags and
/// the sysroot.
pub const ENVIRONMENT: [&str; 2] = [CFLAGS, SYSROOT.0];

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
    /// The flags rustdoc is given for the target, in their order: none
    /// where the file names none.
    pub rustdocflags: Vec<String>,
    /// The flags the `cc` crate compiles C for the target with, where the
    /// file names any.
    pub cflags: Option<String>,
    /// Where the sysroot lies beneath the workspace, where the file names
    /// it (its `[env]` key `ATOMOS_SYSROOT`).
    pub sysroot: Option<&'static str>,
}

/// Why a `.cargo/config.toml` is refused: each says the line, counting
/// from one.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Malformed {
    /// A line that is none of the keys the repository uses.
    #[error(
        "line {line}, {text:?}, is no setting of Cargo's configuration the repository uses: only \
         [target.x86_64-unknown-linux-gnu] rustflags and rustdocflags, which choose the processor \
         and compress the debug sections, and [env] CFLAGS_x86_64_unknown_linux_gnu, which \
         chooses the processor, and [alias] xtask, each as the repository writes it; anything \
         else could take a crate from elsewhere or run a program unread"
    )]
    Unpassed {
        /// The line.
        line: usize,
        /// What it says.
        text: String,
    },
    /// A flag that chooses more than the processor, but for the debug
    /// sections' compression.
    #[error(
        "line {line}: {flag:?} is no flag that chooses the processor -- -C target-cpu= for \
         rustc and rustdoc, -march= or -mtune= for C -- nor the debug sections' compression, -C \
         {COMPRESSED_DEBUG_SECTIONS}"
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

/// The table a line is in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Table {
    /// None yet: the top of the file.
    Top,
    /// The target's.
    Target,
    /// The variables'.
    Env,
    /// The aliases'.
    Alias,
}

/// What `text`, a `.cargo/config.toml`, gives the compile: the settings
/// that choose the processor, held to `processor`.
///
/// # Errors
///
/// [`Malformed`]: a line that is no comment, no table this reads, and no
/// setting of it; a flag that chooses more than the processor; a table or
/// a setting said twice; and held to [`Processor::Baseline`], a processor
/// other than the baseline, a target feature, no processor named for rustc
/// or C, or rustdoc's flags that name none. A file without rustdoc's flags
/// is read: the image programs' build runs no rustdoc, and the workspace's
/// own file is held to name them by its rule (C-PROCESSOR-1).
pub fn read(text: &str, processor: Processor) -> Result<Settings, Malformed> {
    let mut settings = Settings::default();
    let mut table = Table::Top;
    let mut seen: Vec<&str> = Vec::new();
    for (at, line) in text.lines().enumerate() {
        let number = at + 1;
        let unpassed = || Malformed::Unpassed {
            line: number,
            text: line.to_owned(),
        };
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let said = match (table, line.split_once(" = ")) {
            (_, None) if line == TARGET_TABLE => {
                table = Table::Target;
                line
            }
            (_, None) if line == ENV_TABLE => {
                table = Table::Env;
                line
            }
            (_, None) if line == ALIAS_TABLE => {
                table = Table::Alias;
                line
            }
            (Table::Alias, Some((XTASK, value))) if basic_string(value) == Some(XTASK_COMMAND) => {
                XTASK
            }
            (Table::Target, Some(("rustflags", value))) => {
                settings.rustflags = strings(value).ok_or_else(unpassed)?;
                rustflags(&settings.rustflags, number, processor)?;
                "rustflags"
            }
            (Table::Target, Some((RUSTDOCFLAGS, value))) => {
                settings.rustdocflags = strings(value).ok_or_else(unpassed)?;
                rustflags(&settings.rustdocflags, number, processor)?;
                RUSTDOCFLAGS
            }
            (Table::Env, Some((name, value))) if (name, value) == SYSROOT => {
                settings.sysroot = Some(SYSROOT_BENEATH);
                SYSROOT.0
            }
            (Table::Env, Some((CFLAGS, value))) => {
                let flags = basic_string(value).ok_or_else(unpassed)?;
                for flag in flags.split(' ') {
                    held(flag, &C_FLAGS, number, processor)?;
                }
                settings.cflags = Some(flags.to_owned());
                CFLAGS
            }
            _ => return Err(unpassed()),
        };
        if seen.contains(&said) {
            return Err(Malformed::Twice(number));
        }
        seen.push(said);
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
    if seen.contains(&RUSTDOCFLAGS)
        && !settings
            .rustdocflags
            .iter()
            .any(|flag| flag.starts_with(PROCESSOR[0]))
    {
        return Err(Malformed::NoProcessor {
            compiler: "rustdoc, in [target.x86_64-unknown-linux-gnu] rustdocflags",
            flag: "-C target-cpu=",
            baseline,
        });
    }
    Ok(settings)
}

/// This reader's own source, as a program was built from it: the one
/// reader of the pin reads the pin's strings with [`basic_string`], so a
/// program that acts by the pin holds it too, to say whether a checkout's
/// reader is the one it was built from (`atomos_ci::schedule::CODE`).
pub const SOURCE: &[u8] = include_bytes!("configuration.rs");

/// The string `value` is, written as TOML's basic string without an escape
/// -- every string the workspace's Cargo files and a release's manifest are
/// read for -- or none for anything else, an escape among it: nothing is
/// read one way here and another by cargo.
#[must_use]
pub fn basic_string(value: &str) -> Option<&str> {
    value
        .strip_prefix('"')?
        .strip_suffix('"')
        .filter(|inner| !inner.contains(['"', '\\']))
}

impl Settings {
    /// The variables cargo gives every program it runs in the workspace at
    /// `workspace` -- the directory that holds the file's `.cargo/` -- as
    /// the file's `[env]` names them and cargo resolves them: the C
    /// compiler's flags as written, and the sysroot beneath the workspace.
    /// cargo gives each only where the environment it runs in has none of
    /// that name (`[env]`'s `force`, which the file sets for none): which
    /// of them a program is given is so its caller's to say.
    #[must_use]
    pub fn environment(&self, workspace: &Path) -> Vec<(&'static str, OsString)> {
        let mut given = Vec::new();
        if let Some(cflags) = &self.cflags {
            given.push((CFLAGS, OsString::from(cflags)));
        }
        if let Some(beneath) = self.sysroot {
            given.push((SYSROOT.0, workspace.join(beneath).into_os_string()));
        }
        given
    }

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
        let array = |flags: &[String]| {
            flags
                .iter()
                .map(|flag| format!("\"{flag}\""))
                .collect::<Vec<_>>()
                .join(", ")
        };
        if !self.rustflags.is_empty() || !self.rustdocflags.is_empty() {
            let _ = write!(config, "\n{TARGET_TABLE}\n");
        }
        if !self.rustflags.is_empty() {
            let _ = writeln!(config, "rustflags = [{}]", array(&self.rustflags));
        }
        if !self.rustdocflags.is_empty() {
            let _ = writeln!(config, "{RUSTDOCFLAGS} = [{}]", array(&self.rustdocflags));
        }
        if let Some(cflags) = &self.cflags {
            let _ = write!(config, "\n{ENV_TABLE}\n{CFLAGS} = \"{cflags}\"\n");
        }
        config
    }
}

/// The flags of `flags`, rustc's or rustdoc's for the target, line
/// `line`: each a `-C` and a setting of [`CODEGEN`], held to `processor`,
/// or the debug sections' compression.
fn rustflags(flags: &[String], line: usize, processor: Processor) -> Result<(), Malformed> {
    flags.chunks(2).try_for_each(|pair| match pair {
        [option, setting] if option == "-C" && setting == COMPRESSED_DEBUG_SECTIONS => Ok(()),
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

/// The strings `value` is, an array of [`basic_string`]s on one line, a comma
/// between each two: none for anything else.
#[must_use]
pub fn strings(value: &str) -> Option<Vec<String>> {
    let mut rest = value.strip_prefix('[')?.strip_suffix(']')?.trim();
    let mut strings = Vec::new();
    while !rest.is_empty() {
        let inner = rest.strip_prefix('"')?;
        let end = inner.find('"')?;
        strings.push(basic_string(&rest[..end + 2])?.to_owned());
        rest = inner[end + 1..].trim_start();
        if let Some(after) = rest.strip_prefix(',') {
            rest = after.trim_start();
            if rest.is_empty() {
                return None;
            }
        } else if !rest.is_empty() {
            return None;
        }
    }
    Some(strings)
}

#[cfg(test)]
mod tests {
    use atomos_hardware::level::BASELINE;

    use super::{COMPRESSED_DEBUG_SECTIONS, Malformed, Processor, Settings, XTASK_COMMAND};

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
    /// Oracle: specification -- read, the processor's flags and the debug
    /// sections' compression given, and written for cargo's home as they
    /// are.
    #[test]
    fn the_workspace_s_own_file_gives_the_processor_the_compression_and_nothing_else() {
        let settings = read(OURS).expect("ours reads");
        assert_eq!(
            settings.rustflags,
            [
                "-C".to_owned(),
                on_the_baseline("target-cpu=BASELINE"),
                "-C".to_owned(),
                COMPRESSED_DEBUG_SECTIONS.to_owned()
            ]
        );
        assert_eq!(settings.rustdocflags, settings.rustflags);
        assert_eq!(settings.cflags, Some(on_the_baseline("-march=BASELINE")));
        assert_eq!(
            settings.written("/cargo/registry/src/index"),
            on_the_baseline(
                "[source.crates-io]\nreplace-with = \"atomos\"\n\n[source.atomos]\ndirectory = \
             \"/cargo/registry/src/index\"\n\n[net]\noffline = true\n\n\
             [target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"target-cpu=BASELINE\", \
             \"-C\", \"link-arg=-Wl,--compress-debug-sections=zlib\"]\n\
             rustdocflags = [\"-C\", \"target-cpu=BASELINE\", \"-C\", \
             \"link-arg=-Wl,--compress-debug-sections=zlib\"]\n\n\
             [env]\nCFLAGS_x86_64_unknown_linux_gnu = \"-march=BASELINE\"\n"
            )
        );
    }

    /// Verifies: REQ-DEP-2, decision 0301. Technique: equivalence
    /// partitioning -- rustdoc's flags there with the processor, there with
    /// none, there alone, and not there. Oracle: specification -- read and
    /// written back where they name the baseline, refused naming rustdoc
    /// where they name none, and a file without them read.
    #[test]
    fn rustdoc_s_flags_name_the_processor_where_the_file_gives_them() {
        let processor = on_the_baseline(
            "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"target-cpu=BASELINE\"]\n\
             [env]\nCFLAGS_x86_64_unknown_linux_gnu = \"-march=BASELINE\"\n",
        );
        let without = read(&processor).expect("a file without rustdoc's flags reads");
        assert_eq!(without.rustdocflags, Vec::<String>::new());
        let given = read(&format!(
            "{processor}[target.x86_64-unknown-linux-gnu]\n{}",
            on_the_baseline("rustdocflags = [\"-C\", \"target-cpu=BASELINE\"]\n")
        ));
        // The target's table said twice is refused, as any table is.
        assert_eq!(given, Err(Malformed::Twice(5)));
        let text = on_the_baseline(
            "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"target-cpu=BASELINE\"]\n\
             rustdocflags = [\"-C\", \"target-cpu=BASELINE\"]\n\
             [env]\nCFLAGS_x86_64_unknown_linux_gnu = \"-march=BASELINE\"\n",
        );
        let settings = read(&text).expect("it reads");
        assert_eq!(
            settings.rustdocflags,
            ["-C".to_owned(), on_the_baseline("target-cpu=BASELINE")]
        );
        let none = text.replace(
            &on_the_baseline("rustdocflags = [\"-C\", \"target-cpu=BASELINE\"]"),
            "rustdocflags = []",
        );
        let refused = read(&none).expect_err(&none);
        assert_eq!(
            refused,
            Malformed::NoProcessor {
                compiler: "rustdoc, in [target.x86_64-unknown-linux-gnu] rustdocflags",
                flag: "-C target-cpu=",
                baseline: BASELINE.word(),
            }
        );
        assert!(
            refused
                .to_string()
                .contains("names no processor for rustdoc"),
            "{}",
            atomos_error::said(&refused)
        );
        let newer = text.replace(
            &on_the_baseline("rustdocflags = [\"-C\", \"target-cpu=BASELINE\"]"),
            "rustdocflags = [\"-C\", \"target-cpu=x86-64-v4\"]",
        );
        assert_eq!(
            read(&newer),
            Err(Malformed::NotTheBaseline {
                line: 3,
                flag: "target-cpu=x86-64-v4".to_owned(),
                baseline: BASELINE.word(),
            })
        );
        assert_eq!(keys(&none).map(|read| read.rustdocflags), Ok(Vec::new()));
        // rustdoc's flags alone are written in the target's table.
        let alone = Settings {
            rustdocflags: vec!["-C".to_owned(), "target-cpu=x".to_owned()],
            ..Settings::default()
        };
        assert_eq!(
            alone.written("/c"),
            "[source.crates-io]\nreplace-with = \"atomos\"\n\n[source.atomos]\ndirectory = \
             \"/c\"\n\n[net]\noffline = true\n\n[target.x86_64-unknown-linux-gnu]\n\
             rustdocflags = [\"-C\", \"target-cpu=x\"]\n"
        );
    }

    /// Verifies: REQ-CI-6121. Technique: scenario, the workspace's own file,
    /// and settings of nothing. Oracle: specification, cargo's resolution
    /// of `[env]` -- a value as written, and one of `relative = true`
    /// beneath the directory that holds `.cargo/`, whatever target
    /// directory cargo builds into; nothing where the file names nothing.
    #[test]
    fn the_variables_cargo_gives_what_it_runs_are_said_as_cargo_resolves_them() {
        let settings = read(OURS).expect("ours reads");
        let workspace = std::path::Path::new("/w/atomos");
        assert_eq!(
            settings.environment(workspace),
            [
                (
                    "CFLAGS_x86_64_unknown_linux_gnu",
                    std::ffi::OsString::from(on_the_baseline("-march=BASELINE"))
                ),
                (
                    "ATOMOS_SYSROOT",
                    std::ffi::OsString::from("/w/atomos/target/sysroot")
                ),
            ]
        );
        assert_eq!(
            super::SYSROOT.1,
            format!(
                "{{ value = \"{}\", relative = true }}",
                super::SYSROOT_BENEATH
            )
        );
        let names: Vec<&str> = settings
            .environment(workspace)
            .into_iter()
            .map(|(name, _)| name)
            .collect();
        assert_eq!(names, super::ENVIRONMENT);
        assert_eq!(Settings::default().environment(workspace), []);
    }

    /// Verifies: REQ-DEP-2, REQ-CI-6136. Technique: equivalence
    /// partitioning over the linker's arguments -- the one compression, in
    /// either reading, and the compression by zstd, another of its
    /// spellings and another argument of the linker's. Oracle:
    /// specification (measurement 0495) -- the one passed on as it is
    /// written, every other refused naming it.
    #[test]
    fn the_debug_sections_compression_by_zlib_alone_is_passed_on() {
        let compressed = on_the_baseline(
            "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \
             \"link-arg=-Wl,--compress-debug-sections=zlib\", \"-C\", \"target-cpu=BASELINE\"]\n\
             [env]\nCFLAGS_x86_64_unknown_linux_gnu = \"-march=BASELINE\"\n",
        );
        let expected = [
            "-C".to_owned(),
            COMPRESSED_DEBUG_SECTIONS.to_owned(),
            "-C".to_owned(),
            on_the_baseline("target-cpu=BASELINE"),
        ];
        assert_eq!(read(&compressed).expect("it reads").rustflags, expected);
        assert_eq!(keys(&compressed).expect("it reads").rustflags, expected);
        for flag in [
            "link-arg=-Wl,--compress-debug-sections=zstd",
            "link-arg=--compress-debug-sections=zlib",
            "link-arg=-Wl,--strip-debug",
        ] {
            let text = on_the_baseline(&format!(
                "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"target-cpu=BASELINE\", \
                 \"-C\", \"{flag}\"]\n"
            ));
            let refused = keys(&text).expect_err(&text);
            assert_eq!(
                refused,
                Malformed::Flag {
                    line: 2,
                    flag: flag.to_owned()
                }
            );
            assert!(
                refused
                    .to_string()
                    .contains("nor the debug sections' compression, -C link-arg=-Wl,--compress-debug-sections=zlib"),
                "{}",
                atomos_error::said(&refused)
            );
        }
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
                    rustdocflags: Vec::new(),
                    cflags: cflags.map(str::to_owned),
                    sysroot: None,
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

    /// Verifies: REQ-DEP-2, decision 0200 as amended 2026-12-28 (a shipped
    /// program links no reading of TOML). Technique: equivalence
    /// partitioning over the spellings TOML has for a line the repository
    /// writes otherwise -- an inline table for a table, a multi-line
    /// string, a key in double and in single quotes. Oracle: specification
    /// -- this reader is no reading of TOML: each is refused by its line
    /// (the inline table's by the header it is written under, a table the
    /// repository never writes), by the deps stage's reading and the
    /// build's alike.
    #[test]
    fn a_toml_spelling_the_repository_does_not_write_is_refused_by_its_line() {
        for (text, line) in [
            (
                "[target]\nx86_64-unknown-linux-gnu = { rustflags = [\"-C\", \"target-cpu=x86-64-v3\"] }\n",
                1,
            ),
            (
                "[env]\nCFLAGS_x86_64_unknown_linux_gnu = \"\"\"\n-mtune=generic\"\"\"\n",
                2,
            ),
            (
                "[env]\n\"CFLAGS_x86_64_unknown_linux_gnu\" = \"-mtune=generic\"\n",
                2,
            ),
            (
                "[target.x86_64-unknown-linux-gnu]\n'rustflags' = [\"-C\", \"target-cpu=x86-64-v3\"]\n",
                2,
            ),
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
        "rustdocflags = [\"-C\", \"target-cpu=BASELINE\"]",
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
    const OURS_LINES: usize = 9;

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
