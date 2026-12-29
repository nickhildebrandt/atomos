// SPDX-License-Identifier: Apache-2.0

//! What the pinned toolchain can emit: the codegen options the stable
//! `rustc` the repository pins (`rust-toolchain.toml`) offers, as it says
//! them itself (`rustc -C help`), and its version (`rustc --version`).
//!
//! A protection the toolchain cannot emit is no requirement a program
//! fails, and no debt either: it is a fact of the toolchain, asked of it on
//! every run (the coordinator's ruling of 2026-12-27). CET's indirect branch
//! tracking and shadow stack are emitted with `-C cf-protection`, the stack
//! protector with `-C stack-protector`; stable Rust 1.101 offers neither
//! (both are `-Z` options of the nightly compiler, which D-20261224-0010
//! rules out). The day a raise of the pin offers one, its protection is
//! asked of every program, and the job fails until the programs have it.

use std::path::Path;
use std::time::Duration;

use atomos_elf::Protection;
use atomos_syscall_process::supervision;

use crate::process::Program;

/// The codegen option that marks objects for CET's indirect branch
/// tracking and shadow stack.
pub const CONTROL_FLOW: &str = "cf-protection";

/// The codegen option that gives a function the stack protector's canary.
pub const STACK_PROTECTOR: &str = "stack-protector";

/// How long `rustc` may take to say its options: well under a second.
const WITHIN: Duration = Duration::from_secs(60);

/// The toolchain, as it says itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Toolchain {
    /// Its version, as `1.101.0`.
    pub version: String,
    /// The codegen options it offers, by name, in its order.
    pub options: Vec<String>,
}

impl Toolchain {
    /// The codegen option that emits `protection`, where one is needed: the
    /// four the target gives every program need none.
    #[must_use]
    pub const fn option(protection: Protection) -> Option<&'static str> {
        match protection {
            Protection::PositionIndependent
            | Protection::Relro
            | Protection::BindNow
            | Protection::StackNotExecutable => None,
            Protection::IndirectBranchTracking | Protection::ShadowStack => Some(CONTROL_FLOW),
            Protection::StackProtector => Some(STACK_PROTECTOR),
        }
    }

    /// Whether it can emit `protection` into Rust's code: the target gives
    /// it, or it offers the option that does.
    #[must_use]
    pub fn emits(&self, protection: Protection) -> bool {
        Self::option(protection)
            .is_none_or(|option| self.options.iter().any(|offered| offered == option))
    }
}

/// The names of the codegen options `help` -- what `rustc -C help` says --
/// offers, in its order: each line `-C <name>=val -- <what it does>`, or
/// `-C <name> -- ...` for one that takes no value; every other line says
/// none.
#[must_use]
fn options(help: &str) -> Vec<&str> {
    help.lines()
        .filter_map(|line| line.trim_start().strip_prefix("-C "))
        .filter_map(|rest| {
            let name = rest.trim_start().split(['=', ' ']).next()?;
            (!name.is_empty()
                && name
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'))
            .then_some(name)
        })
        .collect()
}

/// The version `said` -- what `rustc --version` says, `rustc 1.101.0
/// (<commit> <date>)` -- names; none where it says none.
#[must_use]
fn version(said: &str) -> Option<&str> {
    let mut words = said.split_whitespace();
    (words.next() == Some("rustc"))
        .then(|| words.next())
        .flatten()
        .filter(|version| {
            // Major and minor whole numbers, then a patch that begins with
            // one: `1.103.0-beta.2` is a version too.
            let mut parts = version.splitn(3, '.');
            let number = |part: Option<&str>| {
                part.is_some_and(|part| {
                    !part.is_empty() && part.bytes().all(|byte| byte.is_ascii_digit())
                })
            };
            number(parts.next())
                && number(parts.next())
                && parts.next().is_some_and(|patch| {
                    patch
                        .bytes()
                        .next()
                        .is_some_and(|byte| byte.is_ascii_digit())
                })
        })
}

/// What rustc's answers lack.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Unread {
    /// `rustc --version` said no version.
    #[error("no version")]
    Version,
    /// `rustc -C help` said no codegen option.
    #[error("no codegen option")]
    Options,
}

/// The toolchain rustc's two answers say: `said` to `--version`, `help` to
/// `-C help`.
///
/// # Errors
///
/// [`Unread`]: an answer that says no version, or no codegen option.
pub fn read(said: &str, help: &str) -> Result<Toolchain, Unread> {
    let version = version(said).ok_or(Unread::Version)?.to_owned();
    let options: Vec<String> = options(help).into_iter().map(str::to_owned).collect();
    if options.is_empty() {
        return Err(Unread::Options);
    }
    Ok(Toolchain { version, options })
}

/// Why the toolchain could not be asked.
#[derive(Debug, thiserror::Error)]
pub enum Unasked {
    /// `rustc` could not be started, or ran past its bound.
    #[error("`{asked}` could not be run")]
    Started {
        /// What was asked.
        asked: String,
        /// Why.
        #[source]
        source: supervision::Error,
    },
    /// `rustc` refused.
    #[error("`{asked}` ended with status {status}")]
    Refused {
        /// What was asked.
        asked: String,
        /// Its status.
        status: i32,
    },
    /// What it said is not its form.
    #[error("`{asked}` said {what}")]
    Unsaid {
        /// What was asked.
        asked: String,
        /// What it did not say.
        what: Unread,
    },
}

/// The toolchain `rustc` is, asked in `root`, where the repository's pin
/// chooses it.
///
/// # Errors
///
/// [`Unasked`]: `rustc` could not be run, refused, or said no version or
/// no codegen option.
pub fn asked(rustc: &Program, root: &Path) -> Result<Toolchain, Unasked> {
    let answer = |arguments: &[&str]| {
        let asked = format!("rustc {}", arguments.join(" "));
        let said = rustc
            .clone()
            .args(arguments)
            .current_dir(root)
            .output(WITHIN)
            .map_err(|source| Unasked::Started {
                asked: asked.clone(),
                source,
            })?;
        if !said.exit.success() {
            return Err(Unasked::Refused {
                asked,
                status: said.exit.status(),
            });
        }
        Ok((asked, String::from_utf8_lossy(&said.output).into_owned()))
    };
    let (asked_version, said) = answer(&["--version"])?;
    let (asked_options, help) = answer(&["-C", "help"])?;
    read(&said, &help).map_err(|what| Unasked::Unsaid {
        asked: match what {
            Unread::Version => asked_version,
            Unread::Options => asked_options,
        },
        what,
    })
}

#[cfg(test)]
mod tests {
    use atomos_elf::Protection;

    use super::{CONTROL_FLOW, STACK_PROTECTOR, Toolchain, asked, options, version};
    use crate::process::Program;

    /// What stable rustc 1.101.0 says to `-C help`, cut: its head, an
    /// option of a value, one whose name holds a digit, the RELRO level,
    /// Windows' Control Flow Guard -- no CET -- and its foot.
    const STABLE: &str = "
Available codegen options:

    -C                        ar=val -- this option has been removed
    -C                code-model=val -- choose the code model to use (`rustc --print code-models` for details)
    -C        control-flow-guard=val -- use Windows Control Flow Guard (default: no)
    -C           force-frame-pointers=val -- force use of the frame pointers
    -C               relro-level=val -- choose which RELRO level to use
    -C                 save-temps=val -- save all temporary output files during compilation (default: no)

    Some codegen options may be followed by a value, which is not shown here.
";

    /// Verifies: REQ-CI-6094. Technique: equivalence partitioning -- an
    /// option line, a line of prose, an empty line, a line of `-Z`'s.
    /// Oracle: rustc's own `-C help`, as stable 1.101.0 writes it.
    #[test]
    fn the_options_are_the_names_rustc_says_them_by() {
        assert_eq!(
            options(STABLE),
            [
                "ar",
                "code-model",
                "control-flow-guard",
                "force-frame-pointers",
                "relro-level",
                "save-temps"
            ]
        );
        assert_eq!(
            options("    -Z cf-protection=val -- instrument\n"),
            [] as [&str; 0]
        );
        assert_eq!(
            options("-C  embed-bitcode -- emit bitcode\n"),
            ["embed-bitcode"]
        );
        assert_eq!(
            options("-C =val -- nothing named\n-C Upper=val -- x\n"),
            [] as [&str; 0]
        );
        assert_eq!(options(""), [] as [&str; 0]);
    }

    /// Verifies: REQ-CI-6094. Technique: equivalence partitioning and
    /// boundary values -- a version with its commit, a bare one, a word
    /// other than rustc's, a version of two parts, a part that is no
    /// number. Oracle: `rustc --version`'s form.
    #[test]
    fn the_version_is_the_one_rustc_says() {
        assert_eq!(
            version("rustc 1.101.0 (4fe83d837 2026-12-22)\n"),
            Some("1.101.0")
        );
        assert_eq!(version("rustc 1.103.0-beta.2"), Some("1.103.0-beta.2"));
        assert_eq!(version("cargo 1.101.0"), None);
        assert_eq!(version("rustc 1.101"), None);
        assert_eq!(version("rustc 1.x.0"), None);
        assert_eq!(version(""), None);
    }

    /// Verifies: REQ-CI-6094. Technique: decision table -- each
    /// protection, with each of the two options offered or not. Oracle:
    /// rustc's codegen options (`-C cf-protection`, `-C stack-protector`)
    /// and the x86-64 Linux target's defaults (PIE, full RELRO, a stack
    /// that is not executable).
    #[test]
    fn a_protection_is_emitted_where_the_target_gives_it_or_an_option_offered_does() {
        let offering = |offered: &[&str]| Toolchain {
            version: "1.101.0".to_owned(),
            options: offered.iter().map(|option| (*option).to_owned()).collect(),
        };
        for offered in [
            &[][..],
            &[CONTROL_FLOW],
            &[STACK_PROTECTOR],
            &[CONTROL_FLOW, STACK_PROTECTOR],
        ] {
            let toolchain = offering(offered);
            for protection in Protection::ALL {
                let expected = match protection {
                    Protection::IndirectBranchTracking | Protection::ShadowStack => {
                        offered.contains(&CONTROL_FLOW)
                    }
                    Protection::StackProtector => offered.contains(&STACK_PROTECTOR),
                    _ => true,
                };
                assert_eq!(
                    toolchain.emits(protection),
                    expected,
                    "{protection} of {offered:?}"
                );
            }
        }
    }

    /// A stand-in for `rustc` in `directory`: it says `version` and the
    /// options `help` holds, or ends with `status` where it is not 0.
    fn stand_in(directory: &std::path::Path, version: &str, help: &str, status: i32) -> Program {
        let path = directory.join("rustc");
        atomos_testkit::executable::write(
            &path,
            format!(
                "#!/bin/bash\n[ {status} -eq 0 ] || exit {status}\n\
                 if [ \"$1\" = --version ]; then echo '{version}'; else printf '%s' '{help}'; fi\n"
            ),
            0o755,
        );
        Program::new(path)
    }

    /// Verifies: REQ-CI-6094. Technique: state transition (the pin raised
    /// to a toolchain that offers control-flow protection) with a stand-in
    /// for rustc. Oracle: specification -- what the toolchain says is what
    /// is asked of the programs; a toolchain that cannot be asked is said,
    /// never taken to offer nothing.
    #[test]
    fn the_toolchain_is_asked_what_it_offers() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        let stable = asked(
            &stand_in(root, "rustc 1.101.0 (4fe83d837 2026-12-22)", STABLE, 0),
            root,
        )
        .expect("asked");
        assert_eq!(stable.version, "1.101.0");
        assert!(!stable.emits(Protection::ShadowStack));
        let raised = format!("{STABLE}    -C             cf-protection=val -- instrument\n");
        let raised = asked(
            &stand_in(root, "rustc 1.110.0 (0 2027-08-01)", &raised, 0),
            root,
        )
        .expect("asked");
        assert_eq!(raised.version, "1.110.0");
        assert!(raised.emits(Protection::IndirectBranchTracking));
        assert!(raised.emits(Protection::ShadowStack));
        assert!(!raised.emits(Protection::StackProtector));
        let said = |result: Result<Toolchain, super::Unasked>| {
            result.map_err(|error| atomos_error::said(&error)).err()
        };
        assert_eq!(
            said(asked(&stand_in(root, "x", STABLE, 0), root)).as_deref(),
            Some("`rustc --version` said no version")
        );
        assert_eq!(
            said(asked(
                &stand_in(root, "rustc 1.101.0", "nothing\n", 0),
                root
            ))
            .as_deref(),
            Some("`rustc -C help` said no codegen option")
        );
        assert_eq!(
            said(asked(&stand_in(root, "rustc 1.101.0", STABLE, 3), root)).as_deref(),
            Some("`rustc --version` ended with status 3")
        );
        let missing = said(asked(&Program::new(root.join("none")), root)).expect("refused");
        assert!(
            missing.starts_with("`rustc --version` could not be run"),
            "{missing}"
        );
    }
}
