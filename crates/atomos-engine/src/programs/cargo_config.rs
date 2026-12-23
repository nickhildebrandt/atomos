// SPDX-License-Identifier: Apache-2.0

//! What of the workspace's `.cargo/config.toml` reaches the compile: the
//! processor the programs are built for (§5), and nothing else.
//!
//! cargo reads a `.cargo/config.toml` from the folder it runs in and every
//! folder above it, and such a file can say far more than the processor: a
//! `rustc-wrapper` that runs anything before every compile, a linker, a
//! source that replaces crates.io, variables for every build script. The
//! compile runs from `/`, so cargo never reads the workspace's file, and it
//! is not laid into the environment at all. What it says is read here
//! instead, strictly -- every line one this reader knows, or the build is
//! refused naming it -- and what is allowed is written into the one file
//! cargo does read, its home's `config.toml`, beside atomos's own settings:
//!
//! - `[target.x86_64-unknown-linux-gnu] rustflags`, as pairs of `-C` and a
//!   `target-cpu` setting;
//! - `[env] CFLAGS_x86_64_unknown_linux_gnu`, of `-march` and `-mtune`
//!   flags, which the `cc` crate passes to the C it compiles.
//!
//! The processor named is atomos's baseline
//! ([`atomos_hardware::level::BASELINE`], decision 0301), for both
//! compilers, and nothing beside it: a `target-cpu` or `-march` of a newer
//! level, or a `target-feature` that adds an instruction set, would build
//! programs that stop with an illegal instruction on a machine the
//! installer admits; an older one, a feature taken away, or no processor
//! named at all -- the oldest x86-64 -- builds programs other than those
//! the tests hold. Such a file fails the build, which says why, rather than
//! the machine. Only the tuning (`-mtune`) is chosen freely: it adds no
//! instruction and takes none away.
//!
//! `[alias]` is read and left out: an alias names a command cargo is run
//! with, and the compile runs `cargo build`, which no alias can name -- a
//! built-in command shadows any alias of its name. Each of its settings is
//! still one name and one string, or the build is refused.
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

use atomos_hardware::level::BASELINE;

/// The table of the target's settings, as the file heads it.
const TARGET_TABLE: &str = "[target.x86_64-unknown-linux-gnu]";

/// The table of the variables cargo gives what it runs.
const ENV_TABLE: &str = "[env]";

/// The table of the workspace's own commands: read, and left out.
const ALIAS_TABLE: &str = "[alias]";

/// The variable of the flags the `cc` crate compiles C for the target with.
const CFLAGS: &str = "CFLAGS_x86_64_unknown_linux_gnu";

/// The variable that names atomos's sysroot (`atomos_sysroot::VARIABLE`),
/// and the one value it is read with: read, and left out.
const SYSROOT: (&str, &str) = (
    "ATOMOS_SYSROOT",
    "{ value = \"target/sysroot\", relative = true }",
);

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
/// which must name the baseline, as both compilers name it
/// ([`atomos_hardware::level::Level::word`]).
const PROCESSOR: [&str; 2] = ["target-cpu=", "-march="];

/// The setting that adds or takes away instruction sets, or links the C
/// library statically: none is passed on, the baseline is the processor
/// whole.
const FEATURES: &str = "target-feature=";

/// What the workspace's `.cargo/config.toml` gives the compile.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Settings {
    /// The flags rustc is given for the target, in their order.
    pub rustflags: Vec<String>,
    /// The flags the `cc` crate compiles C for the target with, where the
    /// file names any.
    pub cflags: Option<String>,
}

/// Why a `.cargo/config.toml` does not reach the compile: each says the
/// line, counting from one.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Malformed {
    /// A line this does not pass on.
    #[error(
        "line {line}, {text:?}, is no setting atomos passes to the compile: only \
         [target.x86_64-unknown-linux-gnu] rustflags and [env] \
         CFLAGS_x86_64_unknown_linux_gnu, which choose the processor the programs are built for"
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
        level = BASELINE.word()
    )]
    NotTheBaseline {
        /// The line.
        line: usize,
        /// The flag.
        flag: String,
    },
    /// A file that does not name the baseline for both compilers, whose
    /// programs would be built for the oldest x86-64.
    #[error(
        "the file names no processor for {compiler}, so its programs would be built for the \
         oldest x86-64, which is not what they are tested on -- name {flag}{level} (decision \
         0301)",
        level = BASELINE.word()
    )]
    NoProcessor {
        /// The compiler that is told none.
        compiler: &'static str,
        /// The flag that names it, without its value.
        flag: &'static str,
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

/// What `text`, a `.cargo/config.toml`, gives the compile.
///
/// # Errors
///
/// [`Malformed`]: a line that is no comment, no table this reads, and no
/// setting of it; a flag that chooses more than the processor, or another
/// one than the baseline; a table or a setting said twice; no processor
/// named for one of the compilers.
pub fn read(text: &str) -> Result<Settings, Malformed> {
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
            (Table::Alias, Some((name, value)))
                if is_alias(name) && super::basic_string(value).is_some() =>
            {
                continue;
            }
            (Table::Target, Some(("rustflags", value))) => {
                settings.rustflags = strings(value).ok_or_else(unpassed)?;
                rustflags(&settings.rustflags, number)?;
                "rustflags"
            }
            (Table::Env, Some((name, value))) if (name, value) == SYSROOT => SYSROOT.0,
            (Table::Env, Some((CFLAGS, value))) => {
                let flags = super::basic_string(value).ok_or_else(unpassed)?;
                for flag in flags.split(' ') {
                    held(flag, &C_FLAGS, number)?;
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
    if !settings
        .rustflags
        .iter()
        .any(|flag| flag.starts_with(PROCESSOR[0]))
    {
        return Err(Malformed::NoProcessor {
            compiler: "rustc, in [target.x86_64-unknown-linux-gnu] rustflags",
            flag: "-C target-cpu=",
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
        });
    }
    Ok(settings)
}

/// Whether `name` is one an alias may have: lower-case letters, digits and
/// hyphens.
fn is_alias(name: &str) -> bool {
    !name.is_empty()
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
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
/// and a setting of [`CODEGEN`].
fn rustflags(flags: &[String], line: usize) -> Result<(), Malformed> {
    flags.chunks(2).try_for_each(|pair| match pair {
        [option, setting] if option == "-C" => held(setting, &CODEGEN, line),
        _ => Err(Malformed::Flag {
            line,
            flag: pair.first().cloned().unwrap_or_default(),
        }),
    })
}

/// `flag`, line `line`, if it begins with one of `allowed` and the rest is
/// a word of lower-case letters, digits and `-_.,+` that names a processor
/// of its own rather than the one that compiles ([`HOST_DEPENDENT`]) -- and
/// that processor is the baseline, and no target feature is set beside it.
fn held(flag: &str, allowed: &[&str], line: usize) -> Result<(), Malformed> {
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
    let names_the_processor = PROCESSOR.iter().any(|prefix| flag.starts_with(prefix));
    if (names_the_processor && value != BASELINE.word()) || flag.starts_with(FEATURES) {
        return Err(Malformed::NotTheBaseline {
            line,
            flag: flag.to_owned(),
        });
    }
    Ok(())
}

/// The strings `value` is, an array of [`super::basic_string`]s on one line, a comma
/// between each two: none for anything else.
pub(super) fn strings(value: &str) -> Option<Vec<String>> {
    let mut rest = value.strip_prefix('[')?.strip_suffix(']')?.trim();
    let mut strings = Vec::new();
    while !rest.is_empty() {
        let inner = rest.strip_prefix('"')?;
        let end = inner.find('"')?;
        strings.push(super::basic_string(&rest[..end + 2])?.to_owned());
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
    use super::{BASELINE, Malformed, Settings, read};

    /// `text` with each `BASELINE` the baseline's name, so that the tests
    /// hold whichever level it is.
    fn on_the_baseline(text: &str) -> String {
        text.replace("BASELINE", BASELINE.word())
    }

    /// The workspace's own, as it is.
    const OURS: &str = include_str!("../../../../.cargo/config.toml");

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

    #[test]
    fn settings_of_nothing_give_cargo_its_sources_alone() {
        assert_eq!(
            Settings::default().written("/c"),
            "[source.crates-io]\nreplace-with = \"atomos\"\n\n[source.atomos]\ndirectory = \
             \"/c\"\n\n[net]\noffline = true\n"
        );
    }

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
            assert_eq!(refused, Malformed::NoProcessor { compiler, flag }, "{text}");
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
                    flag: flag.to_owned()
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
                refused.to_string().contains("no setting atomos passes"),
                "{}",
                atomos_error::said(&refused)
            );
        }
    }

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

    #[test]
    fn an_alias_is_left_out_and_anything_else_in_its_table_refused() {
        let processor = on_the_baseline(
            "[target.x86_64-unknown-linux-gnu]\nrustflags = [\"-C\", \"target-cpu=BASELINE\"]\n\
             [env]\nCFLAGS_x86_64_unknown_linux_gnu = \"-march=BASELINE\"\n",
        );
        let settings = read(&format!(
            "{processor}[alias]\nxtask = \"run --package x --\"\nb-2 = \"build\"\n"
        ))
        .expect("aliases read");
        assert_eq!(
            settings,
            read(&processor).expect("it reads"),
            "nothing of them passed on"
        );
        for (text, line) in [
            ("[alias]\nb = [\"build\"]\n", 2),
            ("[alias]\nB = \"build\"\n", 2),
            ("[alias]\n = \"build\"\n", 2),
            ("[alias]\nb = \"build\" \"x\"\n", 2),
            ("[alias]\nrustflags = [\"-C\", \"target-cpu=x\"]\n", 2),
            ("[alias]\n[alias]\n", 2),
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
}
