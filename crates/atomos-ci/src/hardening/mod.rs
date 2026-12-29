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
//! - **Its size** (a measured quantity held to its bound, decision 0279
//!   section 4, REQ-CI-6095): no larger than the bound of its row of
//!   `ci/budgets.tsv`, the one table of budgets ([`budgets`]), read by its
//!   one reader (`atomos_conformance::budgets`): scope `program:<name>`, a
//!   count gate of bytes held at most to a whole number, set by its
//!   measurement record and loosened only as C-BUDGETS-2 says. A release
//!   build is repeatable bit for bit (D-20261224-0010), so a size is the
//!   same on every machine, a count and no time. A program a release ships
//!   with no such row is refused, naming it.
//!
//! One function judges one program's file against what is asked of it
//! ([`judged`]): this job calls it for every program the release ships,
//! and a person's question of one program (`cargo xtask program verify`,
//! 05-devaudit) is to call it too. A program the effect stage did not
//! build is no pass: the job fails, naming it, as the package's check does.

pub mod fresh;
pub mod native;
pub mod offered;

use std::collections::BTreeMap;
use std::fs::File;
use std::path::{Path, PathBuf};

use atomos_conformance::budgets::{self as table, Bound, Gate, Unit};
use atomos_elf::Protection;

use crate::deps::metadata::{self, Metadata};
use crate::process::Program;
use crate::repository;
use crate::run::Outcome;
use offered::Toolchain;

/// The kind of scope a program's row of the table of budgets is over:
/// `program:<name>`.
pub const SCOPE: &str = "program:";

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
}

/// Every program a release ships, in the table's order: each program an
/// image carries, then each command line the package installs (built with
/// the `release` profile).
#[must_use]
pub fn shipped() -> Vec<Shipped> {
    let carried = atomos_programs::PROGRAMS
        .iter()
        .filter(|program| program.reach == atomos_programs::Reach::Carried)
        .map(|program| Shipped {
            name: program.name,
            package: program.package,
            profile: program.profile,
        });
    let command_lines = atomos_programs::COMMAND_LINES
        .iter()
        .map(|command| Shipped {
            name: command.name,
            package: command.package,
            profile: "release",
        });
    carried.chain(command_lines).collect()
}

/// A program's row of the table of budgets, as the job holds it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Budget {
    /// The most bytes its file may take, and the row's id.
    Bytes {
        /// The row's id.
        row: String,
        /// The bound, in bytes.
        most: u64,
    },
    /// A row of its scope that is no count gate of bytes held at most to a
    /// whole number, by its id.
    Unformed(String),
}

/// Each program's row of the table of budgets `text`, by the program's
/// name: every row of scope `program:<name>`, read by the table's one
/// reader. A row the reader refuses is none -- the lint stage's C-BUDGETS-1
/// names it --, so that a program whose row is out of form has none here.
#[must_use]
pub fn budgets(text: &str) -> BTreeMap<String, Budget> {
    table::read(text)
        .into_iter()
        .flatten()
        .filter_map(|row| {
            let program = row.scope.strip_prefix(SCOPE)?.to_owned();
            let budget = match (row.gate, row.unit, row.bound) {
                (Gate::Count, Unit::Bytes, Bound::AtMost(most))
                    if most.thousandths() % 1000 == 0 =>
                {
                    Budget::Bytes {
                        row: row.id,
                        most: most.thousandths() / 1000,
                    }
                }
                _ => Budget::Unformed(row.id),
            };
            Some((program, budget))
        })
        .collect()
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
    /// A program is larger than its row's bound.
    OverBudget {
        /// The program's name.
        program: String,
        /// Its size, in bytes.
        size: u64,
        /// Its row's bound, in bytes.
        most: u64,
        /// Its row's id.
        row: String,
    },
    /// A program a release ships has no row of its size, or one of another
    /// form.
    Unbudgeted {
        /// The program's name.
        program: String,
        /// Its row's id, where it has one of another form.
        row: Option<String>,
    },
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
                most,
                row,
            } => write!(
                formatter,
                "{program} is {size} bytes, above the {most} its row {row} of {} allows by {}",
                table::LIST,
                size.saturating_sub(*most)
            ),
            Self::Unbudgeted { program, row: None } => write!(
                formatter,
                "{program} has no row of its size in {}: a count gate of bytes, scope \
                 {SCOPE}{program}, its bound set by a measurement record",
                table::LIST
            ),
            Self::Unbudgeted {
                program,
                row: Some(row),
            } => write!(
                formatter,
                "{program}'s row {row} of {} is no count gate of bytes held at most to a whole \
                 number",
                table::LIST
            ),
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
/// protections `required` and held to `budget`, its row of the table of
/// budgets: each protection it lacks, and its size past its row's bound or
/// a row missing or of another form; none for a program as it should be.
#[must_use]
pub fn judged(
    program: &Shipped,
    bytes: &[u8],
    required: &[Protection],
    budget: Option<&Budget>,
) -> Vec<Finding> {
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
    match budget {
        Some(Budget::Bytes { row, most }) if size > *most => {
            findings.push(Finding::OverBudget {
                program: program.name.to_owned(),
                size,
                most: *most,
                row: row.clone(),
            });
        }
        Some(Budget::Bytes { .. }) => {}
        Some(Budget::Unformed(row)) => findings.push(Finding::Unbudgeted {
            program: program.name.to_owned(),
            row: Some(row.clone()),
        }),
        None => findings.push(Finding::Unbudgeted {
            program: program.name.to_owned(),
            row: None,
        }),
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
    /// Each program's row of the table of budgets, by its name.
    pub budgets: BTreeMap<String, Budget>,
}

/// Where the job finds what it judges.
#[derive(Debug, Clone)]
pub struct Setting<'a> {
    /// The repository, whose `ci/budgets.tsv` holds the programs' sizes.
    pub root: &'a Path,
    /// Cargo's target directory, which the effect stage built into.
    pub target: &'a Path,
    /// The programs judged.
    pub programs: &'a [Shipped],
    /// The `rustc` the repository's pin chooses.
    pub rustc: &'a Program,
    /// Cargo.
    pub cargo: &'a Program,
}

/// The job as the driver runs it, in the repository at `root`: every
/// program [`shipped`] from cargo's target directory, the toolchain and
/// cargo the environment names; what was found written to `log`.
#[must_use]
pub fn job(root: &Path, log: File) -> Outcome {
    let rustc = Program::new(std::env::var_os("RUSTC").unwrap_or_else(|| "rustc".into()));
    run(
        &Setting {
            root,
            target: &repository::target(root),
            programs: &shipped(),
            rustc: &rustc,
            cargo: &Program::cargo(),
        },
        log,
    )
}

/// Every program of `setting` judged, what was found written to `log`; how
/// the job came out.
#[must_use]
pub fn run(setting: &Setting<'_>, log: File) -> Outcome {
    let (lines, outcome) = match gathered(setting) {
        Ok(facts) => held(setting.target, setting.programs, &facts),
        Err(error) => {
            let why = format!("program hardening: {}", atomos_error::said(&error));
            (vec![format!("  FAIL  {why}")], Outcome::Failed(why))
        }
    };
    crate::run::written(log, &lines);
    outcome
}

/// Why what the job judges by could not be gathered.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The pinned toolchain could not be asked what it emits.
    #[error("the toolchain could not be asked")]
    Unasked(#[source] offered::Unasked),
    /// Cargo could not say what the workspace resolves.
    #[error(transparent)]
    Unresolved(metadata::Error),
    /// The table of budgets could not be read.
    #[error("{} could not be read", path.display())]
    Untabled {
        /// The table.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
}

/// The facts of `setting`'s repository and toolchain.
///
/// # Errors
///
/// [`Error`]: one of them could not be gathered.
fn gathered(setting: &Setting<'_>) -> Result<Facts, Error> {
    let toolchain = offered::asked(setting.rustc, setting.root).map_err(Error::Unasked)?;
    let metadata = metadata::asked(setting.root, "the workspace", setting.cargo, None)
        .map_err(Error::Unresolved)?;
    let path = setting.root.join(table::LIST);
    let text = std::fs::read_to_string(&path).map_err(|source| Error::Untabled { path, source })?;
    Ok(Facts {
        toolchain,
        metadata,
        budgets: budgets(&text),
    })
}

/// What the job writes and how it comes out: every program of `programs`
/// in `target`, judged by `facts`.
fn held(target: &Path, programs: &[Shipped], facts: &Facts) -> (Vec<String>, Outcome) {
    let mut lines = said_of(&facts.toolchain);
    let mut findings = Vec::new();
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
        let budget = facts.budgets.get(program.name);
        lines.push(said_of_program(
            program, &bytes, budget, &required, &compiled,
        ));
        findings.extend(judged(program, &bytes, &required, budget));
    }
    if findings.is_empty() {
        lines.push(format!(
            "        {} program(s) as the tree is, as linked as the toolchain can, and as large \
             as their rows of {} allow",
            programs.len(),
            table::LIST
        ));
        return (lines, Outcome::Passed);
    }
    let failed = refused(&mut lines, &findings);
    (lines, failed)
}

/// The outcome of `findings`, none empty, each said in `lines` with what
/// mends it.
fn refused(lines: &mut Vec<String>, findings: &[Finding]) -> Outcome {
    for finding in findings {
        lines.push(format!("  FAIL  {finding}"));
    }
    lines.push(format!(
        "        \u{2192} build it as the effect stage does (ci/release-flags.sh) with the \
         protections the toolchain emits; a program above its row is made smaller, or its row of \
         {} loosened as C-BUDGETS-2 says, and a program with no row given one, measured, in a \
         commit of its own",
        table::LIST
    ));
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

/// The line the job says of `program`, whose file holds `bytes`, held to
/// `budget`, asked for `required`, C compiled into it from `compiled`.
fn said_of_program(
    program: &Shipped,
    bytes: &[u8],
    budget: Option<&Budget>,
    required: &[Protection],
    compiled: &[native::Compiled],
) -> String {
    let held = match budget {
        Some(Budget::Bytes { row, most }) => format!("of {most} bytes ({row})"),
        Some(Budget::Unformed(row)) => format!("bytes, its row {row} of another form"),
        None => "bytes, no row".to_owned(),
    };
    let c = compiled
        .iter()
        .map(|crate_of| format!("; C from {}: {}", crate_of.package, crate_of.why))
        .collect::<Vec<_>>()
        .concat();
    format!(
        "        {}: {} {held}; {} of {} protections asked{c}",
        program.name,
        bytes.len(),
        required.len(),
        Protection::ALL.len()
    )
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::path::{Path, PathBuf};

    use atomos_elf::Protection;
    use atomos_testkit::elf::Builder;

    use super::{
        Budget, Facts, Finding, Setting, Shipped, budgets, held, judged, native, offered, required,
        run, shipped,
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

    /// A program a release ships, named `name`.
    fn shipping(name: &'static str) -> Shipped {
        Shipped {
            name,
            package: name,
            profile: "release",
        }
    }

    /// A program's row of `most` bytes, as the job holds it.
    fn bytes(most: u64) -> Budget {
        Budget::Bytes {
            row: "program-size-atomos-a".to_owned(),
            most,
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
        let program = shipping("atomos-a");
        let budget = bytes(1 << 20);
        let held = |file: &[u8]| judged(&program, file, &Protection::ALL, Some(&budget));
        assert_eq!(held(&planted(HARDENED)), []);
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
            let findings = held(&planted(linked));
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
            held(&executable),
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
        let program = shipping("atomos-a");
        let budget = bytes(1 << 20);
        let held = |asked: &[Protection]| judged(&program, &as_built, asked, Some(&budget));
        assert_eq!(held(&required(&stable, &[])), []);
        assert_eq!(
            held(&required(&stable, &c)),
            [lacking("atomos-a", Protection::StackProtector)]
        );
        assert_eq!(
            held(&required(&control, &[])),
            [
                lacking("atomos-a", Protection::IndirectBranchTracking),
                lacking("atomos-a", Protection::ShadowStack)
            ]
        );
    }

    /// Verifies: REQ-CI-6095. Technique: boundary values -- the bound, one
    /// byte past it, one below -- and equivalence partitioning -- no row, a
    /// row of another form. Oracle: the program's row of `ci/budgets.tsv`,
    /// a count gate of bytes held at most to its bound.
    #[test]
    fn a_program_above_its_size_budget_is_refused_with_both_sizes() {
        let program = shipping("atomos-a");
        let file = planted(HARDENED);
        let size = file.len() as u64;
        let held = |budget: Option<&Budget>| judged(&program, &file, &Protection::ALL, budget);
        assert_eq!(held(Some(&bytes(size))), []);
        assert_eq!(held(Some(&bytes(size + 1))), []);
        let over = held(Some(&bytes(size - 1)));
        assert_eq!(
            over,
            [Finding::OverBudget {
                program: "atomos-a".to_owned(),
                size,
                most: size - 1,
                row: "program-size-atomos-a".to_owned(),
            }]
        );
        assert_eq!(
            over[0].to_string(),
            format!(
                "atomos-a is {size} bytes, above the {} its row program-size-atomos-a of \
                 ci/budgets.tsv allows by 1",
                size - 1
            )
        );
        // No row, or one of another form: refused, never passed.
        let none = held(None);
        assert_eq!(
            none,
            [Finding::Unbudgeted {
                program: "atomos-a".to_owned(),
                row: None,
            }]
        );
        assert!(
            none[0]
                .to_string()
                .starts_with("atomos-a has no row of its size in ci/budgets.tsv"),
            "{}",
            none[0]
        );
        let unformed = held(Some(&Budget::Unformed("program-size-atomos-a".to_owned())));
        assert_eq!(
            unformed[0].to_string(),
            "atomos-a's row program-size-atomos-a of ci/budgets.tsv is no count gate of bytes \
             held at most to a whole number"
        );
    }

    /// The table of budgets holding `rows`, its header as the table's
    /// reader asks.
    fn table(rows: &[String]) -> String {
        format!(
            "# kind: data\n# columns:\t{}\n{}",
            atomos_conformance::budgets::COLUMNS.join("\t"),
            rows.iter()
                .flat_map(|row| [row.as_str(), "\n"])
                .collect::<String>()
        )
    }

    /// A row of the table, `id`, of `scope`, `class` and `bound`, its
    /// quantity counted in `unit`.
    fn row(id: &str, scope: &str, unit: &str, class: &str, bound: &str) -> String {
        let breaker = if class == "measurement" {
            "-"
        } else {
            "crates/atomos-ci/src/hardening/mod.rs::a_program_above_its_size_budget_is_refused_with_both_sizes"
        };
        format!(
            "{id}\tthe bytes of a program\t{unit}\t{scope}\t{class}\t{bound}\tnone: a count\t\
             crates/atomos-ci/src/hardening/mod.rs::judged\t0512\tSTD-PERF-03\t{breaker}\twhy"
        )
    }

    /// Verifies: REQ-CI-6095. Technique: equivalence partitioning -- a
    /// program's row a count gate of bytes at most a whole number, held
    /// exactly, at most a fraction, of another unit or class, a row of
    /// another scope, a row the reader refuses. Oracle: decision 0279
    /// section 4 -- a size is a count gate of bytes, held at most.
    #[test]
    fn a_program_s_row_is_a_count_gate_of_bytes_held_at_most_to_a_whole_number() {
        let read = budgets(&table(&[
            row(
                "size-a",
                "program:atomos-a",
                "bytes",
                "count-gate",
                "<= 2048",
            ),
            row(
                "size-b",
                "program:atomos-b",
                "bytes",
                "count-gate",
                "= 2048",
            ),
            row(
                "size-c",
                "program:atomos-c",
                "bytes",
                "count-gate",
                "<= 2048.5",
            ),
            row(
                "size-d",
                "program:atomos-d",
                "files",
                "count-gate",
                "<= 2048",
            ),
            row("size-e", "program:atomos-e", "bytes", "measurement", "-"),
            row("size-f", "image:office", "bytes", "count-gate", "<= 2048"),
            "size-g\tnot a row".to_owned(),
        ]));
        let expected = BTreeMap::from([
            (
                "atomos-a".to_owned(),
                Budget::Bytes {
                    row: "size-a".to_owned(),
                    most: 2048,
                },
            ),
            ("atomos-b".to_owned(), Budget::Unformed("size-b".to_owned())),
            ("atomos-c".to_owned(), Budget::Unformed("size-c".to_owned())),
            ("atomos-d".to_owned(), Budget::Unformed("size-d".to_owned())),
            ("atomos-e".to_owned(), Budget::Unformed("size-e".to_owned())),
        ]);
        assert_eq!(read, expected);
        assert_eq!(budgets("no table\n"), BTreeMap::new());
    }

    /// Verifies: REQ-CI-6094. Technique: equivalence partitioning -- no
    /// ELF, a file cut short. Oracle: the reader's refusal, said with its
    /// cause; never a pass.
    #[test]
    fn a_file_that_is_no_program_is_refused_never_passed() {
        let program = shipping("atomos-a");
        let budget = bytes(1 << 20);
        let whole = planted(HARDENED);
        for broken in [&b"#!/bin/sh\n"[..], &whole[..40]] {
            let findings = judged(&program, broken, &Protection::ALL, Some(&budget));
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

    /// Verifies: REQ-CI-6094. Technique: equivalence of two forms, each
    /// program and its profile. Oracle: what the release lays down, read
    /// apart from the table's library -- each program the package installs
    /// (`atomos-cli`'s `[package.metadata.deb]` assets of `target/release`)
    /// and each an image carries (the shell's form of the table,
    /// `programs.tsv`, sets `desktop` and `beside`).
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
                    [program, _, _, profile, "desktop" | "beside"] => {
                        Some(((*program).to_owned(), (*profile).to_owned()))
                    }
                    _ => None,
                },
            );
        // The package installs the programs beside the command line as
        // well: each is shipped once.
        let expected: Vec<(String, String)> = installed
            .chain(gathered)
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .collect();
        let mut judged: Vec<(String, String)> = shipped()
            .iter()
            .map(|program| (program.name.to_owned(), program.profile.to_owned()))
            .collect();
        judged.sort();
        assert_eq!(judged, expected);
        assert!(expected.iter().any(|(name, _)| name == "atomos"));
    }

    /// Verifies: REQ-CI-6095. Technique: equivalence of two sets -- the
    /// programs a release ships and the programs the table of budgets
    /// holds a size for. Oracle: decision 0279 section 4 -- every measured
    /// quantity held to a bound, one row each: every program a release
    /// ships has one row of its size, a count gate of bytes, and no other
    /// program has one.
    #[test]
    fn every_program_a_release_ships_has_one_row_of_its_size_and_no_other() {
        let held = budgets(include_str!("../../../../ci/budgets.tsv"));
        let mut shipped: Vec<&str> = shipped().iter().map(|program| program.name).collect();
        shipped.sort_unstable();
        assert_eq!(held.keys().map(String::as_str).collect::<Vec<_>>(), shipped);
        for (program, budget) in &held {
            assert!(
                matches!(budget, Budget::Bytes { row, most } if *most > 0 && row.ends_with(program.as_str())),
                "{program}: {budget:?}"
            );
        }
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
            budgets: BTreeMap::from([
                ("atomos-a".to_owned(), bytes(1 << 20)),
                ("atomos-b".to_owned(), bytes(1 << 20)),
            ]),
        };
        let programs = [shipping("atomos-a")];
        let (lines, outcome) = held(&target, &programs, &facts(r#""pkg-config""#));
        assert_eq!(outcome, Outcome::Passed, "{lines:?}");
        assert!(
            lines.iter().any(|line| line.contains(
                "not offered by rustc 1.101.0: indirect-branch-tracking, shadow-stack (no -C cf-protection)"
            )),
            "{lines:?}"
        );
        // Its bundled zstd compiled in: the stack protector asked.
        let (lines, outcome) = held(&target, &programs, &facts(""));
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
        // A file it was built from changed after it: the program made as
        // old as time can say, the file it was built from left as it is.
        std::fs::File::options()
            .write(true)
            .open(target.join("release").join("atomos-a"))
            .expect("opened")
            .set_modified(std::time::SystemTime::UNIX_EPOCH)
            .expect("timed");
        let (_, outcome) = held(&target, &programs, &facts(r#""pkg-config""#));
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
        let (_, outcome) = held(&target, &programs, &facts(r#""pkg-config""#));
        let why = outcome.failure().expect("refused");
        assert!(
            why.contains("atomos-a")
                && why.contains("whether it is as the tree is could not be told"),
            "{why}"
        );
        // Not built.
        let (_, outcome) = held(&target, &[shipping("atomos-b")], &facts(r#""pkg-config""#));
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

    /// What the stand-in for the pinned rustc says of `-C`: no
    /// control-flow protection.
    const STABLE_HELP: &str =
        "    -C               relro-level=val -- choose which RELRO level to use";

    /// A repository whose one program, `atomos-a`, is laid as a release
    /// builds it, with stand-ins of the pinned toolchain beside it.
    struct Scene {
        /// The directory everything is in, removed when the scene is.
        directory: tempfile::TempDir,
        /// The repository, its table of budgets in `ci/`.
        root: PathBuf,
        /// The target directory the program is laid in.
        target: PathBuf,
        /// The directory of the toolchain's stand-ins.
        tools: PathBuf,
        /// The pinned rustc's stand-in.
        stable: Program,
        /// Cargo's stand-in, saying the workspace.
        cargo: Program,
        /// The program as built.
        as_built: Vec<u8>,
    }

    impl Scene {
        /// The scene, the program laid as built and no table yet.
        fn new() -> Self {
            let directory = tempfile::tempdir().expect("a directory of the test's own");
            let root = directory.path().join("repository");
            let target = directory.path().join("target");
            let tools = directory.path().join("tools");
            std::fs::create_dir_all(root.join("ci")).expect("made");
            std::fs::create_dir_all(&tools).expect("made");
            let stable = stand_in(
                &tools,
                "rustc",
                &[
                    ("--version", "rustc 1.101.0 (0 2026-12-22)"),
                    ("-C", STABLE_HELP),
                ],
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
            Self {
                directory,
                root,
                target,
                tools,
                stable,
                cargo,
                as_built,
            }
        }

        /// The table holding `atomos-a` to `most` bytes.
        fn bounded(&self, most: usize) {
            std::fs::write(
                self.root.join("ci/budgets.tsv"),
                table(&[row(
                    "program-size-atomos-a",
                    "program:atomos-a",
                    "bytes",
                    "count-gate",
                    &format!("<= {most}"),
                )]),
            )
            .expect("written");
        }

        /// The job's outcome with `rustc` as the toolchain, its log kept.
        fn ran(&self, rustc: &Program) -> Outcome {
            run(
                &Setting {
                    root: &self.root,
                    target: &self.target,
                    programs: &[shipping("atomos-a")],
                    rustc,
                    cargo: &self.cargo,
                },
                std::fs::File::create(self.log()).expect("a log"),
            )
        }

        /// Where the job's log is written.
        fn log(&self) -> PathBuf {
            self.directory.path().join("log")
        }
    }

    /// Verifies: REQ-CI-6095. Technique: scenario -- a program within its
    /// row passes; grown past it, it is refused with both sizes and the
    /// row; its row gone, it is refused naming it. Oracle: specification
    /// -- the coordinator's ruling of 2026-12-29: the sizes are rows of
    /// `ci/budgets.tsv`.
    #[test]
    fn the_job_holds_each_program_to_its_row() {
        let scene = Scene::new();
        let size = scene.as_built.len();
        scene.bounded(size);
        let outcome = scene.ran(&scene.stable);
        let said = std::fs::read_to_string(scene.log()).expect("its log");
        assert_eq!(outcome, Outcome::Passed, "{said}");
        assert!(
            said.contains(&format!(
                "atomos-a: {size} of {size} bytes (program-size-atomos-a)"
            )),
            "{said}"
        );
        // Grown by a page past it.
        let mut grown = scene.as_built.clone();
        grown.extend([0u8; 4096]);
        laid(&scene.target, "atomos-a", &grown, &[]);
        let why = scene.ran(&scene.stable).failure().expect("refused");
        assert!(
            why.contains(&format!(
                "atomos-a is {} bytes, above the {size} its row program-size-atomos-a of \
                 ci/budgets.tsv allows by 4096",
                grown.len()
            )),
            "{why}"
        );
        // Its row gone.
        std::fs::write(scene.root.join("ci/budgets.tsv"), table(&[])).expect("written");
        let why = scene.ran(&scene.stable).failure().expect("refused");
        assert!(
            why.contains("atomos-a has no row of its size in ci/budgets.tsv"),
            "{why}"
        );
    }

    /// Verifies: REQ-CI-6094, REQ-CI-6095. Technique: scenario -- a raise
    /// of the toolchain that offers CET refuses the programs that lack it;
    /// a toolchain that cannot be asked and a table that cannot be read
    /// are said, never passed. Oracle: specification -- the coordinator's
    /// ruling of 2026-12-27 (3): what the toolchain can emit is asked of
    /// it on every run.
    #[test]
    fn the_job_holds_each_program_to_its_toolchain_and_fails_closed() {
        let scene = Scene::new();
        scene.bounded(scene.as_built.len());
        let raised = stand_in(
            &scene.tools,
            "rustc-raised",
            &[
                ("--version", "rustc 1.110.0 (0 2027-08-01)"),
                (
                    "-C",
                    &format!("{STABLE_HELP}\n    -C             cf-protection=val -- instrument"),
                ),
            ],
        );
        let why = scene.ran(&raised).failure().expect("refused");
        assert!(
            why.contains("atomos-a is not indirect-branch-tracking"),
            "{why}"
        );
        // A toolchain that cannot be asked is said, never passed.
        let why = scene
            .ran(&Program::new(scene.tools.join("none")))
            .failure()
            .expect("refused");
        assert!(
            why.starts_with("program hardening: the toolchain could not be asked"),
            "{why}"
        );
        // A table that cannot be read is said, never passed.
        std::fs::remove_file(scene.root.join("ci/budgets.tsv")).expect("removed");
        let why = scene.ran(&scene.stable).failure().expect("refused");
        assert!(
            why.starts_with("program hardening: ") && why.contains("budgets.tsv could not be read"),
            "{why}"
        );
        assert!(
            std::fs::read_to_string(scene.log())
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

    /// Verifies: REQ-CI-6094. Technique: equivalence partitioning (a
    /// repository that is no workspace of cargo's). Oracle: specification --
    /// the job of the programs' hardening, which the driver's own
    /// `package/hardening` runs in its repository, judges the repository it
    /// is handed, and one whose resolution cargo cannot say is refused,
    /// saying why in its log.
    #[test]
    fn the_hardening_job_judges_the_repository_it_is_handed() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path().join("repository");
        std::fs::create_dir_all(&root).expect("made");
        let log = directory.path().join("log");
        let outcome = super::job(&root, std::fs::File::create(&log).expect("made"));
        let why = outcome.failure().expect("refused");
        assert!(
            why.starts_with(
                "program hardening: cargo metadata could not say what the workspace resolves"
            ),
            "{why}"
        );
        let said = std::fs::read_to_string(&log).expect("its log");
        assert!(said.contains("  FAIL  program hardening: "), "{said}");
    }
}
