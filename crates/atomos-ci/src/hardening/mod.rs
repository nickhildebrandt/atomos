// SPDX-License-Identifier: Apache-2.0

//! The `package` stage's job of the programs a release ships (roadmap
//! M0.298, M15.55): every program an image carries and every command line
//! the release's package installs, as the effect stage built them into
//! cargo's target directory, read by the one reader of ELF
//! ([`atomos_elf`], CONTRIBUTING §3: no `readelf`, no `checksec`) and held
//! to three things.
//!
//! - **As the tree is** ([`fresh`]): a program older than a file its
//!   dep-info names -- one the run's effect stage did not build -- is
//!   refused, naming the file; the run starts the job only after its
//!   effect stage, and not at all where it holds none or the stage failed
//!   (`crate::plan::Job::after`).
//! - **How it was linked** (class S of decision 0279, a security invariant:
//!   the protections the loader and the processor give a program against
//!   the exploitation of a memory error are there, REQ-CI-6094): every
//!   [`Protection`] the toolchain that builds it can emit. Position
//!   independence, full RELRO, `BIND_NOW` and a stack that is not
//!   executable Rust's target for x86-64 Linux gives every program, and
//!   `.cargo/config.toml` may say nothing else (`atomos-cargo-configuration`);
//!   CET's indirect branch tracking and shadow stack, and the stack
//!   protector, where the pinned `rustc` offers the option that emits them
//!   ([`offered`], asked on every run: stable 1.101 offers neither); and the
//!   stack protector of a program into which C is compiled ([`native`],
//!   derived from cargo's resolution), as Debian's C compiler emits it. No
//!   debt and no grant: what cannot be emitted is said as such, and the day
//!   a raise of the pin offers it, the job fails until the programs have it.
//! - **Its size** (class B, a measured quantity held to its bound,
//!   REQ-CI-6095): no larger than the budget its crate declares
//!   (`size_budget`, the one table of programs, [`atomos_programs`]), its
//!   ceiling; and no larger than in the last release unless
//!   `ci/size-accepted.tsv` admits the growth ([`sizes`]): a release build
//!   is repeatable bit for bit (D-20261224-0010), so any growth is a
//!   change's, said with both sizes. A run that passes records each
//!   program's size in the machine's history.
//!
//! One function judges one program's file against what is asked of it
//! ([`judged`]): this job calls it for every program the release ships,
//! and a person's question of one program (`cargo xtask program verify`,
//! 05-devaudit) is to call it too. A program the effect stage did not
//! build is no pass: the job fails, naming it, as the package's check does.

pub mod fresh;
pub mod native;
pub mod offered;
pub mod sizes;

use std::collections::BTreeMap;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

use atomos_elf::Protection;

use crate::deps::metadata::{self, Metadata};
use crate::history::Places;
use crate::machine::Told;
use crate::process::Program;
use crate::repository;
use crate::run::Outcome;
use offered::Toolchain;
use sizes::Recorded;

/// A program a release ships, as the job finds and judges it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Shipped {
    /// Its name, as it is installed: its binary target's.
    pub name: &'static str,
    /// The workspace's package it is built from.
    pub package: &'static str,
    /// The cargo profile the release builds it with: the directory of the
    /// target directory it is in.
    pub profile: &'static str,
    /// The most bytes its file may take.
    pub size_budget: u64,
}

/// Every program a release ships, in the table's order: each program an
/// image carries, then each command line the package installs (built with
/// the `release` profile). A program an image carries declares its budget
/// by its crate's construction (the table's derivation refuses one that
/// does not), so none is passed by here.
#[must_use]
pub fn shipped() -> Vec<Shipped> {
    let carried = atomos_programs::PROGRAMS.iter().filter_map(|program| {
        program.size_budget.map(|size_budget| Shipped {
            name: program.name,
            package: program.package,
            profile: program.profile,
            size_budget,
        })
    });
    let command_lines = atomos_programs::COMMAND_LINES
        .iter()
        .map(|command| Shipped {
            name: command.name,
            package: command.package,
            profile: "release",
            size_budget: command.size_budget,
        });
    carried.chain(command_lines).collect()
}

/// What the job finds wrong.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Finding {
    /// A program's file could not be read, or is no program the reader
    /// reads.
    Unreadable {
        /// The program's name.
        program: String,
        /// Why, said with every cause.
        why: String,
    },
    /// A program not built from the tree as it is.
    Stale {
        /// The program's name.
        program: String,
        /// Why.
        why: fresh::Stale,
    },
    /// A program lacks a protection asked of it.
    Lacking {
        /// The program's name.
        program: String,
        /// What it lacks.
        protection: Protection,
    },
    /// A program is larger than its budget.
    OverBudget {
        /// The program's name.
        program: String,
        /// Its size, in bytes.
        size: u64,
        /// Its budget, in bytes.
        budget: u64,
    },
    /// A program grew against the last release.
    Grown(sizes::Grown),
    /// The accepted growths are refused.
    Accepted(sizes::Refused),
}

impl std::fmt::Display for Finding {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Unreadable { program, why } => write!(formatter, "{program}: {why}"),
            Self::Stale { program, why } => write!(
                formatter,
                "{program} is not as the tree is: {why}, and the run's effect stage did not \
                 build it again"
            ),
            Self::Lacking {
                program,
                protection,
            } => write!(
                formatter,
                "{program} is not {protection}: built without it, which the toolchain that \
                 builds it can emit"
            ),
            Self::OverBudget {
                program,
                size,
                budget,
            } => write!(
                formatter,
                "{program} is {size} bytes, above its budget of {budget} bytes by {}",
                size.saturating_sub(*budget)
            ),
            Self::Grown(grown) => write!(formatter, "{grown}"),
            Self::Accepted(refused) => write!(formatter, "{refused}"),
        }
    }
}

/// The protections asked of a program `toolchain` builds, into which the
/// crates `compiled` compile C: each the toolchain can emit, and the stack
/// protector where C is compiled in, which the C compiler emits.
#[must_use]
pub fn required(toolchain: &Toolchain, compiled: &[native::Compiled]) -> Vec<Protection> {
    Protection::ALL
        .into_iter()
        .filter(|protection| {
            toolchain.emits(*protection)
                || (*protection == Protection::StackProtector && !compiled.is_empty())
        })
        .collect()
}

/// What is wrong with `program`, whose file holds `bytes`, asked for the
/// protections `required`: each it lacks, and its size past its budget;
/// none for a program as it should be.
#[must_use]
pub fn judged(program: &Shipped, bytes: &[u8], required: &[Protection]) -> Vec<Finding> {
    let mut findings = match atomos_elf::protections(bytes) {
        Ok(built) => built
            .lacking(required)
            .into_iter()
            .map(|protection| Finding::Lacking {
                program: program.name.to_owned(),
                protection,
            })
            .collect(),
        Err(error) => vec![Finding::Unreadable {
            program: program.name.to_owned(),
            why: format!(
                "no program the reader of ELF reads: {}",
                atomos_error::said(&error)
            ),
        }],
    };
    let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
    if size > program.size_budget {
        findings.push(Finding::OverBudget {
            program: program.name.to_owned(),
            size,
            budget: program.size_budget,
        });
    }
    findings
}

/// What the job judges by, gathered before it reads a program.
#[derive(Debug, Clone)]
pub struct Facts {
    /// The toolchain, as it says itself.
    pub toolchain: Toolchain,
    /// What cargo resolves for the workspace.
    pub metadata: Metadata,
    /// The machine's record of the releases' sizes.
    pub record: Vec<Recorded>,
    /// The tree judged, by its name.
    pub tree: String,
    /// The accepted growths' list, as the index holds it; empty where it
    /// holds none.
    pub accepted: String,
}

/// Where the job finds what it judges.
#[derive(Debug, Clone)]
pub struct Setting<'a> {
    /// The repository.
    pub root: &'a Path,
    /// Cargo's target directory, which the effect stage built into.
    pub target: &'a Path,
    /// The programs judged.
    pub programs: &'a [Shipped],
    /// The `rustc` the repository's pin chooses.
    pub rustc: &'a Program,
    /// Cargo.
    pub cargo: &'a Program,
    /// The machine's history directory, where the sizes are kept.
    pub history: &'a Path,
}

/// The job as the driver runs it, in the repository at `root`: every
/// program [`shipped`] from cargo's target directory, the toolchain and
/// cargo the environment names, the history of this machine; what was
/// found written to `log`.
#[must_use]
pub fn job(root: &Path, log: File) -> Outcome {
    placed(
        root,
        log,
        &Told::from_environment(),
        &Places::from_environment(),
    )
}

/// The job in the repository at `root`, the machine measured as `told`
/// amends it, its history where `places` say; what was found written to
/// `log`.
fn placed(root: &Path, log: File, told: &Told, places: &Places) -> Outcome {
    let history = crate::machine::measured(told)
        .map_err(Error::Unmeasured)
        .and_then(|machine| places.directory(&machine.key).map_err(Error::Placeless));
    let history = match history {
        Ok(history) => history,
        Err(error) => {
            let why = format!("program hardening: {}", atomos_error::said(&error));
            crate::run::written(log, &[format!("  FAIL  {why}")]);
            return Outcome::Failed(why);
        }
    };
    let rustc = Program::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()));
    run(
        &Setting {
            root,
            target: &repository::target(root),
            programs: &shipped(),
            rustc: &rustc,
            cargo: &Program::cargo(),
            history: &history,
        },
        log,
    )
}

/// Every program of `setting` judged, what was found written to `log`,
/// each program's size recorded in the machine's history where it passed;
/// how the job came out.
#[must_use]
pub fn run(setting: &Setting<'_>, log: File) -> Outcome {
    let (mut lines, mut outcome, recorded) = match gathered(setting) {
        Ok(facts) => held(setting.target, setting.programs, &facts),
        Err(error) => {
            let why = format!("program hardening: {}", atomos_error::said(&error));
            (
                vec![format!("  FAIL  {why}")],
                Outcome::Failed(why),
                Vec::new(),
            )
        }
    };
    if outcome == Outcome::Passed {
        let record = setting.history.join(sizes::RECORD);
        let text: String = recorded.iter().map(Recorded::line).collect();
        if let Err(error) = crate::history::appended(&record, &text) {
            let why = format!(
                "program hardening: the sizes could not be recorded: {}",
                atomos_error::said(&error)
            );
            lines.push(format!("  FAIL  {why}"));
            outcome = Outcome::Failed(why);
        } else {
            lines.push(format!(
                "        {} size(s) recorded in {}",
                recorded.len(),
                record.display()
            ));
        }
    }
    crate::run::written(log, &lines);
    outcome
}

/// Why what the job judges by could not be gathered.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The machine, whose history keeps the sizes, could not be measured.
    #[error("the machine could not be measured")]
    Unmeasured(#[source] crate::machine::Error),
    /// Nothing says where the machine's history is.
    #[error("the machine's history has no place")]
    Placeless(#[source] crate::history::Error),
    /// The tree the programs are judged as could not be named.
    #[error("the tree has no name")]
    Unnamed(#[source] repository::Error),
    /// The pinned toolchain could not be asked what it emits.
    #[error("the toolchain could not be asked")]
    Unasked(#[source] offered::Unasked),
    /// Cargo could not say what the workspace resolves.
    #[error(transparent)]
    Unresolved(metadata::Error),
    /// The machine's record of sizes could not be read.
    #[error("{} could not be read", path.display())]
    Unrecorded {
        /// The record.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// The machine's record of sizes is not in its form.
    #[error("{} is refused", path.display())]
    Misrecorded {
        /// The record.
        path: PathBuf,
        /// Its first line out of form.
        #[source]
        source: sizes::Malformed,
    },
    /// The index, which holds the accepted growths, could not be read.
    #[error("the index could not be read")]
    Unindexed(#[source] repository::Error),
}

/// The facts of `setting`'s repository, toolchain and history.
///
/// # Errors
///
/// [`Error`]: one of them could not be gathered.
fn gathered(setting: &Setting<'_>) -> Result<Facts, Error> {
    let directories = atomos_directories::Directories::of_this_process();
    let tree = repository::scratch(directories.base(atomos_directories::Base::Cache))
        .and_then(|within| repository::tree_name(setting.root, &within))
        .map_err(Error::Unnamed)?;
    let toolchain = offered::asked(setting.rustc, setting.root).map_err(Error::Unasked)?;
    let metadata =
        metadata::asked(setting.root, "the workspace", setting.cargo).map_err(Error::Unresolved)?;
    let path = setting.history.join(sizes::RECORD);
    let record = match std::fs::read_to_string(&path) {
        Ok(text) => sizes::read(&text).map_err(|source| Error::Misrecorded {
            path: path.clone(),
            source,
        })?,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(source) => return Err(Error::Unrecorded { path, source }),
    };
    let accepted = repository::index(setting.root, &[sizes::ACCEPTED])
        .map_err(Error::Unindexed)?
        .file(sizes::ACCEPTED)
        .map_or_default(|bytes| String::from_utf8_lossy(bytes).into_owned());
    Ok(Facts {
        toolchain,
        metadata,
        record,
        tree,
        accepted,
    })
}

/// What the job writes, how it comes out, and the sizes to record where it
/// passed: every program of `programs` in `target`, judged by `facts`.
fn held(
    target: &Path,
    programs: &[Shipped],
    facts: &Facts,
) -> (Vec<String>, Outcome, Vec<Recorded>) {
    let mut lines = said_of(&facts.toolchain);
    let mut findings = Vec::new();
    let last = sizes::last_release(&facts.record, &facts.tree);
    let known = |name: &str| programs.iter().any(|program| program.name == name);
    let accepted = match sizes::accepted(
        &facts.accepted,
        &known,
        last.as_ref().map(|(tree, _)| tree.as_str()),
    ) {
        Ok(accepted) => accepted,
        Err(refused) => {
            findings.push(Finding::Accepted(refused));
            Vec::new()
        }
    };
    lines.push(last.as_ref().map_or_else(
        || {
            "        sizes: no release before this tree is recorded on this machine, so none is \
             compared; this run's are the first"
                .to_owned()
        },
        |(tree, _)| format!("        sizes against the last release, tree {tree}"),
    ));
    let when = SystemTime::now()
        .duration_since(SystemTime::UNIX_EPOCH)
        .map_or(0, |since| since.as_secs());
    let mut recorded = Vec::new();
    for program in programs {
        let path = target.join(program.profile).join(program.name);
        let bytes = match std::fs::read(&path) {
            Ok(bytes) => bytes,
            Err(error) => {
                findings.push(Finding::Unreadable {
                    program: program.name.to_owned(),
                    why: format!(
                        "{} could not be read: {}",
                        path.display(),
                        atomos_error::said(&error)
                    ),
                });
                continue;
            }
        };
        match fresh::stale(&path) {
            Ok(None) => {}
            Ok(Some(why)) => findings.push(Finding::Stale {
                program: program.name.to_owned(),
                why,
            }),
            Err(unread) => findings.push(Finding::Unreadable {
                program: program.name.to_owned(),
                why: format!(
                    "whether it is as the tree is could not be told: {}",
                    atomos_error::said(&unread)
                ),
            }),
        }
        let compiled = native::compiled(&facts.metadata, program.package);
        let required = required(&facts.toolchain, &compiled);
        let size = u64::try_from(bytes.len()).unwrap_or(u64::MAX);
        let before = last
            .as_ref()
            .and_then(|(tree, sizes)| Some((tree, *sizes.get(program.name)?)));
        lines.push(said_of_program(
            program,
            size,
            before.map(|(_, bytes)| bytes),
            &required,
            &compiled,
        ));
        findings.extend(judged(program, &bytes, &required));
        if let Some(grown) = before
            .and_then(|(tree, before)| sizes::grown(program.name, size, before, tree, &accepted))
        {
            findings.push(Finding::Grown(grown));
        }
        recorded.push(Recorded {
            when,
            tree: facts.tree.clone(),
            program: program.name.to_owned(),
            bytes: size,
        });
    }
    if findings.is_empty() {
        lines.push(format!(
            "        {} program(s) as the tree is, as linked as the toolchain can, and as large \
             as their rows and the last release allow",
            programs.len()
        ));
        return (lines, Outcome::Passed, recorded);
    }
    let failed = refused(&mut lines, &findings);
    (lines, failed, Vec::new())
}

/// The outcome of `findings`, none empty, each said in `lines` with what
/// mends it.
fn refused(lines: &mut Vec<String>, findings: &[Finding]) -> Outcome {
    for finding in findings {
        lines.push(format!("  FAIL  {finding}"));
    }
    lines.push(
        "        \u{2192} build it as the effect stage does (ci/release-flags.sh) with the \
         protections the toolchain emits; a program above its budget or grown is made smaller, \
         or its crate's size_budget raised, or its growth accepted in ci/size-accepted.tsv, in \
         a commit of its own"
            .to_owned(),
    );
    let first = findings.first().map_or_default(ToString::to_string);
    Outcome::Failed(format!(
        "program hardening: {} finding(s), the first: {first}",
        findings.len()
    ))
}

/// What the job says of `toolchain`: what it emits, and what it cannot.
fn said_of(toolchain: &Toolchain) -> Vec<String> {
    let mut cannot: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for protection in Protection::ALL {
        if let Some(option) = Toolchain::option(protection).filter(|_| !toolchain.emits(protection))
        {
            cannot.entry(option).or_default().push(protection.word());
        }
    }
    let mut lines = vec![format!(
        "        rustc {} emits: {}",
        toolchain.version,
        Protection::ALL
            .into_iter()
            .filter(|protection| toolchain.emits(*protection))
            .map(Protection::word)
            .collect::<Vec<_>>()
            .join(", ")
    )];
    for (option, protections) in cannot {
        lines.push(format!(
            "        not offered by rustc {}: {} (no -C {option}){}",
            toolchain.version,
            protections.join(", "),
            if option == offered::STACK_PROTECTOR {
                "; asked only of a program into which C is compiled"
            } else {
                ""
            }
        ));
    }
    lines
}

/// The line the job says of `program`, `size` bytes, `before` in the last
/// release, asked for `required`, C compiled into it from `compiled`.
fn said_of_program(
    program: &Shipped,
    size: u64,
    before: Option<u64>,
    required: &[Protection],
    compiled: &[native::Compiled],
) -> String {
    let before = before.map_or_default(|before| format!(", {before} in the last release"));
    let c = compiled
        .iter()
        .map(|crate_of| format!("; C from {}: {}", crate_of.package, crate_of.why))
        .collect::<Vec<_>>()
        .concat();
    format!(
        "        {}: {size} of {} bytes{before}; {} of {} protections asked{c}",
        program.name,
        program.size_budget,
        required.len(),
        Protection::ALL.len()
    )
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_elf::Protection;
    use atomos_testkit::elf::Builder;

    use super::{
        Facts, Finding, Places, Setting, Shipped, Told, held, judged, native, offered, placed,
        required, run, shipped, sizes,
    };
    use crate::process::Program;
    use crate::run::Outcome;

    /// The program headers' types a planted program has.
    const RELRO: u32 = 0x6474_e552;
    const STACK: u32 = 0x6474_e551;
    const PROPERTY: u32 = 0x6474_e553;

    /// How a planted program is linked: each switch takes one protection
    /// away from a program that has every one.
    #[derive(Clone, Copy)]
    #[expect(
        clippy::struct_excessive_bools,
        reason = "one switch for each protection a breaker takes away"
    )]
    struct Linked {
        /// `-pie`: a shared object's type, not a program's at a fixed address.
        position_independent: bool,
        /// `-z relro`.
        relro: bool,
        /// `-z now`.
        bind_now: bool,
        /// `-z noexecstack`.
        stack_not_executable: bool,
        /// The x86 features its property note says (IBT 1, SHSTK 2).
        features: u32,
        /// `-fstack-protector-strong`: it takes `__stack_chk_fail`.
        stack_protector: bool,
    }

    /// A program linked with every protection.
    const HARDENED: Linked = Linked {
        position_independent: true,
        relro: true,
        bind_now: true,
        stack_not_executable: true,
        features: 3,
        stack_protector: true,
    };

    /// A program as the linker would lay one `linked` so, written by the
    /// one writer of a test's ELF files: its dynamic section, its symbol
    /// table counted by GNU's hash table, its program headers and its
    /// property note -- the System V gABI's and the x86-64 psABI's forms,
    /// which the reader is held to.
    fn planted(linked: Linked) -> Vec<u8> {
        let mut fixture = Builder::new();
        fixture.interpreter("/lib64/ld-linux-x86-64.so.2");
        if !linked.position_independent {
            fixture.file_type(2);
        }
        // DT_FLAGS: DF_BIND_NOW, or nothing bound before the start.
        fixture.tag(30, if linked.bind_now { 0x8 } else { 0 });
        let taken = if linked.stack_protector {
            atomos_elf::STACK_GUARD_FAILURE
        } else {
            "memcpy"
        };
        let name = fixture.string(taken);
        let mut symbols = vec![0u8; 24];
        symbols.extend_from_slice(&u32::try_from(name).expect("a short name").to_le_bytes());
        // A global function, taken from another object.
        symbols.extend_from_slice(&[0x12, 0, 0, 0]);
        symbols.extend_from_slice(&[0; 16]);
        let table = fixture.blob(&symbols);
        let mut hash = Vec::new();
        for field in [1u32, 1, 1, 6] {
            hash.extend_from_slice(&field.to_le_bytes());
        }
        hash.extend_from_slice(&u64::MAX.to_le_bytes());
        hash.extend_from_slice(&1u32.to_le_bytes());
        hash.extend_from_slice(&3u32.to_le_bytes());
        let hash = fixture.blob(&hash);
        fixture.tag(6, table).tag(0x6fff_fef5, hash);
        if linked.relro {
            fixture.segment(RELRO, 0, 0, 0);
        }
        if linked.stack_not_executable {
            fixture.segment(STACK, 0, 0, 0);
        }
        // GNU_PROPERTY_X86_FEATURE_1_AND with the features, padded to
        // eight bytes, in a note of GNU's (NT_GNU_PROPERTY_TYPE_0).
        let mut description = Vec::new();
        description.extend_from_slice(&0xc000_0002u32.to_le_bytes());
        description.extend_from_slice(&4u32.to_le_bytes());
        description.extend_from_slice(&linked.features.to_le_bytes());
        description.extend_from_slice(&[0; 4]);
        let note = atomos_testkit::elf::note(b"GNU", 5, &description, 8);
        let at = fixture.blob(&note);
        fixture.segment(PROPERTY, at, note.len() as u64, 8);
        fixture.bytes()
    }

    /// A program a release ships, named `name`, of `budget` bytes at most.
    fn shipping(name: &'static str, budget: u64) -> Shipped {
        Shipped {
            name,
            package: name,
            profile: "release",
            size_budget: budget,
        }
    }

    /// The finding of `name` lacking `protection`.
    fn lacking(name: &str, protection: Protection) -> Finding {
        Finding::Lacking {
            program: name.to_owned(),
            protection,
        }
    }

    /// Verifies: REQ-CI-6094. Technique: equivalence partitioning, one
    /// protection taken away at a time from a program that has them all,
    /// each a breaker the job refuses naming the program and the
    /// protection. Oracle: the System V gABI and its x86-64 supplement --
    /// `ET_DYN`, `PT_GNU_RELRO`, `DF_BIND_NOW`, `PT_GNU_STACK`'s flags, the
    /// psABI's `GNU_PROPERTY_X86_FEATURE_1_AND` bits -- and the LSB's
    /// `__stack_chk_fail`.
    #[test]
    fn a_program_without_a_protection_it_is_held_to_is_refused_naming_both() {
        let program = shipping("atomos-a", 1 << 20);
        assert_eq!(judged(&program, &planted(HARDENED), &Protection::ALL), []);
        let breakers = [
            (
                Linked {
                    position_independent: false,
                    ..HARDENED
                },
                Protection::PositionIndependent,
            ),
            (
                Linked {
                    relro: false,
                    ..HARDENED
                },
                Protection::Relro,
            ),
            // Linked without -z now.
            (
                Linked {
                    bind_now: false,
                    ..HARDENED
                },
                Protection::BindNow,
            ),
            // No stack header: the loader makes the stack executable.
            (
                Linked {
                    stack_not_executable: false,
                    ..HARDENED
                },
                Protection::StackNotExecutable,
            ),
            // Without IBT, which its row requires.
            (
                Linked {
                    features: 2,
                    ..HARDENED
                },
                Protection::IndirectBranchTracking,
            ),
            (
                Linked {
                    features: 1,
                    ..HARDENED
                },
                Protection::ShadowStack,
            ),
            (
                Linked {
                    stack_protector: false,
                    ..HARDENED
                },
                Protection::StackProtector,
            ),
        ];
        for (linked, protection) in breakers {
            let findings = judged(&program, &planted(linked), &Protection::ALL);
            assert_eq!(findings, [lacking("atomos-a", protection)], "{protection}");
            let said = findings[0].to_string();
            assert!(
                said.contains("atomos-a") && said.contains(protection.word()),
                "{said}"
            );
        }
        // A stack header that says executable (PF_X), as `-z execstack`
        // writes it.
        let mut executable = planted(HARDENED);
        let headers = usize::from(u16::from_le_bytes([executable[0x38], executable[0x39]]));
        let stack = (0..headers)
            .map(|index| 0x40 + index * 56)
            .find(|at| executable[*at..*at + 4] == STACK.to_le_bytes())
            .expect("a stack header");
        executable[stack + 4] = 7;
        assert_eq!(
            judged(&program, &executable, &Protection::ALL),
            [lacking("atomos-a", Protection::StackNotExecutable)]
        );
    }

    /// A toolchain of `version` that offers `options`.
    fn toolchain(version: &str, options: &[&str]) -> offered::Toolchain {
        offered::Toolchain {
            version: version.to_owned(),
            options: options.iter().map(|option| (*option).to_owned()).collect(),
        }
    }

    /// Verifies: REQ-CI-6094. Technique: decision table -- the toolchain
    /// offering control-flow protection or not, the stack protector or
    /// not, C compiled into the program or not. Oracle: the coordinator's
    /// ruling of 2026-12-27 -- every protection the pinned toolchain can
    /// emit, and the stack protector where C is compiled in.
    #[test]
    fn what_is_asked_is_what_the_toolchain_can_emit_and_the_stack_protector_where_c_is() {
        let c = [native::Compiled {
            package: "zstd-sys".to_owned(),
            why: "bundled".to_owned(),
        }];
        let linked_alone = [
            Protection::PositionIndependent,
            Protection::Relro,
            Protection::BindNow,
            Protection::StackNotExecutable,
        ];
        let stable = toolchain("1.101.0", &["relro-level"]);
        assert_eq!(required(&stable, &[]), linked_alone);
        let mut with_c = linked_alone.to_vec();
        with_c.push(Protection::StackProtector);
        assert_eq!(required(&stable, &c), with_c);
        let control = toolchain("1.110.0", &[offered::CONTROL_FLOW]);
        let mut with_cet = linked_alone.to_vec();
        with_cet.extend([Protection::IndirectBranchTracking, Protection::ShadowStack]);
        assert_eq!(required(&control, &[]), with_cet);
        let both = toolchain(
            "1.120.0",
            &[offered::CONTROL_FLOW, offered::STACK_PROTECTOR],
        );
        assert_eq!(required(&both, &[]), Protection::ALL);
        assert_eq!(required(&both, &c), Protection::ALL);
        // As stable Rust builds a program today: none of the three, and
        // nothing more asked of it.
        let as_built = planted(Linked {
            features: 0,
            stack_protector: false,
            ..HARDENED
        });
        let program = shipping("atomos-a", 1 << 20);
        assert_eq!(judged(&program, &as_built, &required(&stable, &[])), []);
        assert_eq!(
            judged(&program, &as_built, &required(&stable, &c)),
            [lacking("atomos-a", Protection::StackProtector)]
        );
        assert_eq!(
            judged(&program, &as_built, &required(&control, &[])),
            [
                lacking("atomos-a", Protection::IndirectBranchTracking),
                lacking("atomos-a", Protection::ShadowStack)
            ]
        );
    }

    /// Verifies: REQ-CI-6095. Technique: boundary values -- the budget, one
    /// byte past it, one below. Oracle: the budget the program's row
    /// declares.
    #[test]
    fn a_program_above_its_size_budget_is_refused_with_both_sizes() {
        let bytes = planted(HARDENED);
        let size = bytes.len() as u64;
        assert_eq!(
            judged(&shipping("atomos-a", size), &bytes, &Protection::ALL),
            []
        );
        assert_eq!(
            judged(&shipping("atomos-a", size + 1), &bytes, &Protection::ALL),
            []
        );
        let over = judged(&shipping("atomos-a", size - 1), &bytes, &Protection::ALL);
        assert_eq!(
            over,
            [Finding::OverBudget {
                program: "atomos-a".to_owned(),
                size,
                budget: size - 1,
            }]
        );
        assert_eq!(
            over[0].to_string(),
            format!(
                "atomos-a is {size} bytes, above its budget of {} bytes by 1",
                size - 1
            )
        );
    }

    /// Verifies: REQ-CI-6094. Technique: equivalence partitioning -- no
    /// ELF, a file cut short. Oracle: the reader's refusal, said with its
    /// cause; never a pass.
    #[test]
    fn a_file_that_is_no_program_is_refused_never_passed() {
        let program = shipping("atomos-a", 1 << 20);
        let whole = planted(HARDENED);
        for broken in [&b"#!/bin/sh\n"[..], &whole[..40]] {
            let findings = judged(&program, broken, &Protection::ALL);
            assert!(
                matches!(
                    findings.as_slice(),
                    [Finding::Unreadable { program, why }]
                        if program == "atomos-a" && why.starts_with("no program the reader of ELF reads")
                ),
                "{findings:?}"
            );
        }
    }

    /// Verifies: REQ-CI-6094, REQ-CI-6095. Technique: equivalence of two
    /// forms, each program and its profile. Oracle: what the release lays
    /// down, read apart from the table's library -- each program the
    /// package installs (`atomos-cli`'s `[package.metadata.deb]` assets of
    /// `target/release`) and each the release's desktop gathers (the
    /// shell's form of the table, `programs.tsv`, set `desktop`).
    #[test]
    fn every_program_a_release_ships_is_judged_and_only_those() {
        let manifest: toml::Table = include_str!("../../../atomos-cli/Cargo.toml")
            .parse()
            .expect("TOML");
        let assets = manifest["package"]["metadata"]["deb"]["assets"]
            .as_array()
            .expect("the package's assets");
        let installed = assets.iter().filter_map(|asset| {
            asset
                .get(0)
                .and_then(toml::Value::as_str)
                .and_then(|source| source.strip_prefix("target/release/"))
                .filter(|name| !name.contains(['/', '*']))
                .map(|name| (name.to_owned(), "release".to_owned()))
        });
        let gathered = include_str!("../../../atomos-programs/programs.tsv")
            .lines()
            .filter(|line| !line.starts_with('#'))
            .filter_map(
                |line| match line.split('\t').collect::<Vec<_>>().as_slice() {
                    [program, _, _, profile, "desktop"] => {
                        Some(((*program).to_owned(), (*profile).to_owned()))
                    }
                    _ => None,
                },
            );
        let mut expected: Vec<(String, String)> = installed.chain(gathered).collect();
        let mut judged: Vec<(String, String)> = shipped()
            .iter()
            .map(|program| (program.name.to_owned(), program.profile.to_owned()))
            .collect();
        expected.sort();
        judged.sort();
        assert_eq!(judged, expected);
        assert!(expected.iter().any(|(name, _)| name == "atomos"));
        assert!(shipped().iter().all(|program| program.size_budget > 0));
    }

    /// Git asked in `root`.
    fn git(root: &Path, arguments: &[&str]) {
        let said = atomos_testkit::run::Run::new("git")
            .args(arguments)
            .current_dir(root)
            .env_remove("GIT_DIR")
            .env_remove("GIT_INDEX_FILE")
            .timeout(atomos_testkit::timeout::Timeout::Start)
            .output()
            .expect("asked");
        assert!(
            said.status.success(),
            "{}",
            String::from_utf8_lossy(&said.stderr)
        );
    }

    /// `bytes` laid as the program `name` of the release profile in
    /// `target`, with the dep-info cargo writes beside it naming `sources`.
    fn laid(target: &Path, name: &str, bytes: &[u8], sources: &[&Path]) {
        let path = target.join("release").join(name);
        std::fs::create_dir_all(target.join("release")).expect("made");
        std::fs::write(&path, bytes).expect("written");
        let named: Vec<String> = sources
            .iter()
            .map(|source| source.display().to_string())
            .collect();
        std::fs::write(
            super::fresh::dep_info(&path),
            format!("{}: {}\n", path.display(), named.join(" ")),
        )
        .expect("written");
    }

    /// Cargo's answer of a workspace whose one member `atomos-a` builds on
    /// `zstd-sys` with `features`, which builds with `cc`.
    fn workspace(features: &str) -> String {
        let package = |name: &str| {
            format!(
                r#"{{"id":"{name}","name":"{name}","version":"1","source":null,"manifest_path":"/{name}/Cargo.toml","dependencies":[],"targets":[],"features":{{}}}}"#
            )
        };
        format!(
            r#"{{"packages":[{},{},{}],"workspace_members":["atomos-a"],"resolve":{{"nodes":[{{"id":"atomos-a","deps":[{{"pkg":"zstd-sys","name":"zstd_sys","dep_kinds":[{{"kind":null}}]}}],"features":[]}},{{"id":"zstd-sys","deps":[{{"pkg":"cc","name":"cc","dep_kinds":[{{"kind":"build"}}]}}],"features":[{features}]}},{{"id":"cc","deps":[],"features":[]}}]}}}}"#,
            package("atomos-a"),
            package("zstd-sys"),
            package("cc")
        )
    }

    /// Verifies: REQ-CI-6094. Technique: equivalence partitioning -- C
    /// compiled into a program or not, a program stale, gone, or not
    /// built. Oracle: specification -- the stack protector is asked where
    /// C is compiled in; a program not as the tree is, or not there, is
    /// refused, never passed.
    #[test]
    fn a_program_with_c_or_stale_or_missing_is_refused() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let target = directory.path().join("target");
        let source = directory.path().join("main.rs");
        std::fs::write(&source, "").expect("written");
        let as_built = planted(Linked {
            features: 0,
            stack_protector: false,
            ..HARDENED
        });
        laid(&target, "atomos-a", &as_built, &[&source]);
        let facts = |features: &str| Facts {
            toolchain: toolchain("1.101.0", &["relro-level"]),
            metadata: crate::deps::metadata::read(workspace(features).as_bytes())
                .expect("cargo's form"),
            record: Vec::new(),
            tree: "a".repeat(40),
            accepted: String::new(),
        };
        let programs = [shipping("atomos-a", 1 << 20)];
        let (lines, outcome, recorded) = held(&target, &programs, &facts(r#""pkg-config""#));
        assert_eq!(outcome, Outcome::Passed, "{lines:?}");
        assert_eq!(recorded.len(), 1);
        assert!(
            lines.iter().any(|line| line.contains(
                "not offered by rustc 1.101.0: indirect-branch-tracking, shadow-stack (no -C cf-protection)"
            )),
            "{lines:?}"
        );
        // Its bundled zstd compiled in: the stack protector asked.
        let (lines, outcome, recorded) = held(&target, &programs, &facts(""));
        assert!(
            outcome
                .failure()
                .is_some_and(|why| why.contains("atomos-a is not stack-protector")),
            "{lines:?}"
        );
        assert!(
            lines.iter().any(|line| line.contains("C from zstd-sys")),
            "{lines:?}"
        );
        assert_eq!(recorded, []);
        // A file it was built from changed after it: the program made as
        // old as time can say, the file it was built from left as it is.
        std::fs::File::options()
            .write(true)
            .open(target.join("release").join("atomos-a"))
            .expect("opened")
            .set_modified(std::time::SystemTime::UNIX_EPOCH)
            .expect("timed");
        let (_, outcome, _) = held(&target, &programs, &facts(r#""pkg-config""#));
        let why = outcome.failure().expect("refused");
        assert!(
            why.contains("atomos-a is not as the tree is") && why.contains("main.rs"),
            "{why}"
        );
        // Built, and what it was built from not said: no verdict, refused.
        std::fs::remove_file(super::fresh::dep_info(
            &target.join("release").join("atomos-a"),
        ))
        .expect("removed");
        let (_, outcome, _) = held(&target, &programs, &facts(r#""pkg-config""#));
        let why = outcome.failure().expect("refused");
        assert!(
            why.contains("atomos-a")
                && why.contains("whether it is as the tree is could not be told"),
            "{why}"
        );
        // Not built.
        let (_, outcome, _) = held(
            &target,
            &[shipping("atomos-b", 1 << 20)],
            &facts(r#""pkg-config""#),
        );
        let why = outcome.failure().expect("refused");
        assert!(
            why.contains("atomos-b") && why.contains("could not be read"),
            "{why}"
        );
    }

    /// A stand-in for `name` in `directory`: a script that says `said` to
    /// `asked` -- its first argument -- and to nothing else.
    fn stand_in(directory: &Path, name: &str, answers: &[(&str, &str)]) -> Program {
        let path = directory.join(name);
        let cases = answers
            .iter()
            .map(|(asked, said)| format!("    {asked}) cat <<'SAID'\n{said}\nSAID\n    ;;\n"))
            .collect::<Vec<_>>()
            .concat();
        let script = format!("#!/bin/bash\ncase \"$1\" in\n{cases}    *) exit 9 ;;\nesac\n");
        atomos_testkit::executable::write(&path, script, 0o755);
        Program::new(path)
    }

    /// Verifies: REQ-CI-6094, REQ-CI-6095. Technique: scenario -- a
    /// release passes and is recorded; the next tree grows a program and
    /// is refused with both sizes; a growth accepted against the last
    /// release passes; a raise of the toolchain that offers CET refuses
    /// the programs that lack it. Oracle: specification -- the coordinator's
    /// rulings of 2026-12-27 (3, 4).
    #[test]
    #[expect(
        clippy::too_many_lines,
        reason = "one scenario, each step said beside the state it leaves the next"
    )]
    fn the_job_records_each_release_s_sizes_and_holds_the_next_to_them() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path().join("repository");
        let target = directory.path().join("target");
        let history = directory.path().join("history");
        std::fs::create_dir_all(root.join("ci")).expect("made");
        git(&root, &["init", "-q"]);
        let tools = directory.path().join("tools");
        std::fs::create_dir_all(&tools).expect("made");
        let help = "    -C               relro-level=val -- choose which RELRO level to use";
        let stable = stand_in(
            &tools,
            "rustc",
            &[("--version", "rustc 1.101.0 (0 2026-12-22)"), ("-C", help)],
        );
        let cargo = stand_in(
            &tools,
            "cargo",
            &[("metadata", &workspace(r#""pkg-config""#))],
        );
        let as_built = planted(Linked {
            features: 0,
            stack_protector: false,
            ..HARDENED
        });
        laid(&target, "atomos-a", &as_built, &[]);
        let programs = [shipping("atomos-a", 1 << 20)];
        let log = directory.path().join("log");
        let ran = |rustc: &Program| {
            run(
                &Setting {
                    root: &root,
                    target: &target,
                    programs: &programs,
                    rustc,
                    cargo: &cargo,
                    history: &history,
                },
                std::fs::File::create(&log).expect("a log"),
            )
        };
        // The first release here: nothing to compare, its sizes recorded.
        assert_eq!(
            ran(&stable),
            Outcome::Passed,
            "{}",
            std::fs::read_to_string(&log).unwrap_or_default()
        );
        let said = std::fs::read_to_string(&log).expect("its log");
        assert!(
            said.contains("no release before this tree is recorded"),
            "{said}"
        );
        let record = |history: &Path| {
            sizes::read(&std::fs::read_to_string(history.join(sizes::RECORD)).expect("recorded"))
                .expect("its form")
        };
        let first = record(&history);
        assert_eq!(first.len(), 1);
        assert_eq!(first[0].bytes, as_built.len() as u64);
        let released = first[0].tree.clone();
        // The next tree, its program grown by a page.
        std::fs::write(root.join("README"), "next").expect("written");
        git(&root, &["add", "README"]);
        let mut grown = as_built.clone();
        grown.extend([0u8; 4096]);
        laid(&target, "atomos-a", &grown, &[]);
        let why = ran(&stable).failure().expect("refused");
        assert!(
            why.contains(&format!(
                "atomos-a is {} bytes, 4096 more than the {}",
                grown.len(),
                as_built.len()
            )),
            "{why}"
        );
        assert_eq!(record(&history).len(), 1, "a refused run records nothing");
        // Accepted against the last release, up to five times as large (the
        // planted program is small, so a page more is more than four times).
        std::fs::write(
            root.join(sizes::ACCEPTED),
            format!("atomos-a\t5\t{released}\tthe manual grew\tM0.298\n"),
        )
        .expect("written");
        git(&root, &["add", sizes::ACCEPTED]);
        assert_eq!(
            ran(&stable),
            Outcome::Passed,
            "{}",
            std::fs::read_to_string(&log).unwrap_or_default()
        );
        assert_eq!(record(&history).len(), 2);
        // A toolchain raised to one that offers control-flow protection.
        let raised = stand_in(
            &tools,
            "rustc-raised",
            &[
                ("--version", "rustc 1.110.0 (0 2027-08-01)"),
                (
                    "-C",
                    &format!("{help}\n    -C             cf-protection=val -- instrument"),
                ),
            ],
        );
        let why = ran(&raised).failure().expect("refused");
        assert!(
            why.contains("atomos-a is not indirect-branch-tracking"),
            "{why}"
        );
        // A toolchain that cannot be asked is said, never passed.
        let why = ran(&Program::new(tools.join("none")))
            .failure()
            .expect("refused");
        assert!(
            why.starts_with("program hardening: the toolchain could not be asked"),
            "{why}"
        );
        // The release after: the line written against the first is spent.
        std::fs::write(root.join("README"), "after").expect("written");
        git(&root, &["add", "README"]);
        let why = ran(&stable).failure().expect("refused");
        assert!(
            why.contains(&format!(
                "{}:1 accepts a growth against {released}",
                sizes::ACCEPTED
            )) && why.contains("is spent"),
            "{why}"
        );
    }

    /// Verifies: REQ-CI-6095. Technique: error guessing -- the machine's
    /// record of sizes out of its form, unreadable, or not to be written;
    /// the machine not measured, its history without a place. Oracle:
    /// specification -- a job that cannot read or keep the sizes fails,
    /// saying why, and never passes.
    #[test]
    fn a_record_that_cannot_be_read_or_kept_fails_the_job() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path().join("repository");
        let target = directory.path().join("target");
        let tools = directory.path().join("tools");
        std::fs::create_dir_all(&root).expect("made");
        std::fs::create_dir_all(&tools).expect("made");
        git(&root, &["init", "-q"]);
        let rustc = stand_in(
            &tools,
            "rustc",
            &[
                ("--version", "rustc 1.101.0 (0 2026-12-22)"),
                (
                    "-C",
                    "    -C   relro-level=val -- choose which RELRO level to use",
                ),
            ],
        );
        let cargo = stand_in(
            &tools,
            "cargo",
            &[("metadata", &workspace(r#""pkg-config""#))],
        );
        let built = planted(Linked {
            features: 0,
            stack_protector: false,
            ..HARDENED
        });
        laid(&target, "atomos-a", &built, &[]);
        let programs = [shipping("atomos-a", 1 << 20)];
        let log = directory.path().join("log");
        let ran = |history: &Path| {
            run(
                &Setting {
                    root: &root,
                    target: &target,
                    programs: &programs,
                    rustc: &rustc,
                    cargo: &cargo,
                    history,
                },
                std::fs::File::create(&log).expect("a log"),
            )
            .failure()
            .expect("refused")
        };
        let history = |name: &str| {
            let history = directory.path().join(name);
            std::fs::create_dir_all(&history).expect("made");
            history
        };
        // Out of its form.
        let misrecorded = history("misrecorded");
        std::fs::write(misrecorded.join(sizes::RECORD), "no record\n").expect("written");
        let why = ran(&misrecorded);
        assert!(why.contains("sizes.tsv is refused: line 1"), "{why}");
        // Unreadable: a directory where the record is.
        let unreadable = history("unreadable");
        std::fs::create_dir(unreadable.join(sizes::RECORD)).expect("made");
        let why = ran(&unreadable);
        assert!(why.contains("sizes.tsv could not be read"), "{why}");
        // Not to be written: the record a link into a directory that is
        // not there, read as no record, written nowhere.
        let unkept = history("unkept");
        std::os::unix::fs::symlink(
            unkept.join("nowhere").join(sizes::RECORD),
            unkept.join(sizes::RECORD),
        )
        .expect("linked");
        let why = ran(&unkept);
        assert!(
            why.starts_with("program hardening: the sizes could not be recorded"),
            "{why}"
        );
    }

    /// Verifies: REQ-CI-6095. Technique: error guessing -- the machine not
    /// measured, its history without a place. Oracle: specification -- a
    /// job that cannot find where the sizes are kept fails, saying why in
    /// its log, and never passes.
    #[test]
    fn a_machine_unmeasured_or_without_a_history_fails_the_job() {
        // Nothing named, and no directory of the person's: no place a
        // history is kept in.
        let nowhere = Places {
            named: None,
            directories: atomos_directories::Directories::of(|_| None),
        };
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        let log = directory.path().join("log");
        let told = Told {
            cores: Some("none".to_owned()),
            ..Told::default()
        };
        let why = placed(
            root,
            std::fs::File::create(&log).expect("a log"),
            &told,
            &nowhere,
        )
        .failure()
        .expect("refused");
        assert!(
            why.starts_with("program hardening: the machine could not be measured"),
            "{why}"
        );
        let why = placed(
            root,
            std::fs::File::create(&log).expect("a log"),
            &Told::default(),
            &nowhere,
        )
        .failure()
        .expect("refused");
        assert!(
            why.starts_with("program hardening: the machine's history has no place"),
            "{why}"
        );
        assert!(
            std::fs::read_to_string(&log)
                .expect("its log")
                .contains("  FAIL  program hardening: ")
        );
    }

    /// Verifies: REQ-CI-6094. Technique: equivalence partitioning -- the
    /// job of the shipped set. Oracle: the one table of programs -- every
    /// program a release ships is judged as built from its own package.
    #[test]
    fn each_shipped_program_is_judged_as_built_from_its_package() {
        for program in shipped() {
            let in_table = atomos_programs::PROGRAMS
                .iter()
                .map(|row| (row.name, row.package))
                .chain(
                    atomos_programs::COMMAND_LINES
                        .iter()
                        .map(|row| (row.name, row.package)),
                )
                .any(|(name, package)| name == program.name && package == program.package);
            assert!(in_table, "{program:?}");
        }
    }
}
