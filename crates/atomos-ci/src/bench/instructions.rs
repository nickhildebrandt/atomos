// SPDX-License-Identifier: Apache-2.0

//! The instructions `atomos validate` executes over the schema's reference
//! project, `docs/schema/reference`, counted by Valgrind's callgrind and
//! held to their row of `ci/budgets.tsv`, [`ROW`] (roadmap M15.144,
//! STD-PERF-03, measurement 0492) -- and over the reference grown by
//! desks, held to two rows of their own (below): count gates, as the count
//! is the work itself, where the processor time is the work and the
//! machine's load together. It finds what the reference's other gates
//! cannot -- a fact of the project read again for every machine, a table
//! scanned again for every name -- which changes no answer and only the
//! work.
//!
//! `cargo xtask budget verify validate-instructions-reference --candidate
//! <checkout> --into <directory>` counts the `atomos` of a checkout's
//! `target/release`, built as a release builds it, over a copy of that
//! checkout's reference -- the command writes nothing into the checkout
//! -- and judges the counts by the checkout's own rows, each bound held
//! to follow its figure, no more than twice the bench's margin above it
//! (`holds`) -- or, above its bound, within its cell's number, a decided
//! trade (`atomos_conformance::budgets::Accepted`, rule 45) said with the
//! cell where it was needed: a row's cell bounds that row's figure alone,
//! and every row without one is judged by its bound ([`Accepting`]); the
//! `bench` stage of the release tier asks it of the candidate.
//!
//! Beside the whole count and its verdict, both callers say the count's
//! **own part** in one fixed line, [`Own::said`]: the instructions the
//! `atomos` program's own object executed itself, and the calls of the C
//! library's `memcpy` and of the allocator's `malloc`, `calloc`, `realloc`
//! and `free`. A landing judges what a block costs by that part against
//! its base counted on the same host, and the bound by the whole count
//! alone (the coordinator's ruling of 2026-12-29, "Reading the count"):
//! the instructions of `memcpy` move by millions between two builds of the
//! same calls, as the binary's layout moves its buffers' alignment, and
//! their calls do not. The part is information, never judged: a file that
//! does not say it is said so with its reason, and the verdict is the
//! whole count's as before.
//!
//! Both callers count a second project beside the reference ([`many`]):
//! the reference grown by [`atomos_synthetic::DESKS`] classes of desks,
//! and say in one fixed line, [`Many::said`], its count, its machines and
//! what a machine more costs, with its own part -- the reference's seven
//! machines weigh a machine's cost a seventh, and a change that made each
//! cost twice as much passed the bound there (archreview-r153 R153-3).
//! Two rows of their own judge it, as [`ROW`] judges the reference's
//! count: [`MANY_ROW`] the count, and [`MACHINE_ROW`] what a machine more
//! costs, which a change can raise while the count stays within its bound
//! -- where it makes the project's own work cheaper by more than the
//! machines' grows. Its own part is information, as the reference's is;
//! a grown count not made fails, as a reference's does ([`judged`]).
//!
//! Over the grown reference the bench also asks Valgrind's DHAT for the
//! most bytes of the heap `atomos validate` held at once, its `At t-gmax`
//! line, and says it in one fixed line of its own, [`Many::peak_said`],
//! held by [`PEAK_ROW`]: what validate keeps grows with a project's
//! machines, 0.78 MB a machine, where its instructions fell, and no row
//! saw it (archreview-r181 R181-6 (a)). A count too, the same in every run
//! of a build to within hundreds of bytes in sixty-one million.
//!
//! [`read`] is the one reader of callgrind's file, in the form the bench
//! asks callgrind for -- its default event `Ir` alone, by `line` --,
//! compressed names (`ob=(3) /usr/lib/...`, later `ob=(3)`) and all.
//! A cost line belongs to the object of the `ob=` before it, the
//! instructions it names executed there itself, but for the line that
//! follows a `calls=`: that is the call's inclusive cost, the callee's and
//! everything it called, and belongs to no object's own count. The
//! objects' own instructions together are the run's `summary:`, which the
//! reader holds them to, so that a file read otherwise is refused rather
//! than said; and a line out of the form -- a callee's names (`cob=`,
//! `cfi=`, `cfn=`) not followed by their `calls=`, a `calls=` by its cost
//! -- is refused at its place, the start of the line ([`Refused`]).
//!
//! ```text
//! events: Ir
//! summary: 1100
//! ob=(1) /srv/checkout/target/release/atomos
//! fl=(1) src/main.rs
//! fn=(1) atomos::main
//! 3 100
//! cob=(2) /usr/lib/x86_64-linux-gnu/libc.so.6
//! cfn=(2) __memcpy_avx_unaligned_erms
//! calls=4 0
//! 4 1000
//! ob=(2)
//! fn=(2)
//! 0 1000
//! ```
//!
//! There `atomos` executed 100 instructions itself and called `memcpy`
//! four times, which executed 1,000.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::num::NonZeroU32;
use std::path::{Path, PathBuf};

use atomos_conformance::Day;
use atomos_conformance::budgets::{self, Beyond, Bound, Budget, Gate, Unit};
use atomos_text_location::{Lines, Location};

use super::{Error, copied, file, prepared};
use crate::process::Program;

/// The row of `ci/budgets.tsv` the count is held to.
pub const ROW: &str = "validate-instructions-reference";

/// The row of `ci/budgets.tsv` the count of the grown reference ([`many`])
/// is held to.
pub const MANY_ROW: &str = "validate-instructions-many";

/// The row of `ci/budgets.tsv` what a machine added to the reference costs
/// ([`Many::a_machine`]) is held to.
pub const MACHINE_ROW: &str = "validate-instructions-a-machine";

/// The row of `ci/budgets.tsv` the bytes `atomos validate` holds at once
/// over the grown reference ([`Many::peak`]) are held to (archreview-r181
/// R181-6 (a)).
pub const PEAK_ROW: &str = "validate-peak-many";

/// The command that counts a checkout again, as a verdict beyond a bound
/// names it.
const RECOUNT: &str = "cargo xtask budget verify validate-instructions-reference --candidate";

/// The project counted over, in the checkout.
pub const PROJECT: &str = "docs/schema/reference";

/// The project's file, which lists its machines.
const LISTING: &str = "atomos.project.yaml";

/// Valgrind, as the hosts' tools install it (ci/tools.tsv).
pub const VALGRIND: &str = "/usr/bin/valgrind";

/// The file callgrind writes its count into, in the count's directory.
pub const FILE: &str = "callgrind.out";

/// The copy of the reference counted, in the count's directory.
pub const REFERENCE: &str = "reference";

/// The copy of the reference grown by [`atomos_synthetic::DESKS`] classes
/// of desks, counted beside it ([`many`]), in the count's directory: a
/// name as long as [`REFERENCE`], as the length of the path `atomos
/// validate` is given moves its count (docs/ci.md, "Reading the count").
pub const MANY: &str = "manydesks";

/// The file callgrind writes the count of [`MANY`] into, in the count's
/// directory.
pub const MANY_FILE: &str = "manydesks.callgrind.out";

// The two copies' paths are equally long, or a machine's cost would hold
// the difference the length makes.
const _: () = assert!(MANY.len() == REFERENCE.len());

/// The object of the C library, whose `memcpy` the own part counts the
/// calls of: glibc's, which atomos links as Debian ships it (decision
/// 0039).
pub const LIBRARY: &str = "libc.so.6";

/// The object of the allocator, whose functions the own part counts the
/// calls of: Debian's jemalloc, which atomos links ahead of the C library
/// so that it allocates everything the program does
/// (crates/atomos-cli/build.rs, decision 0020).
pub const ALLOCATOR: &str = "libjemalloc.so.2";

/// The bench's margin, in thousandths of a count: 0.5 %, its noise six
/// times over (measurement 0492) -- what a row's bound lies above the
/// count it was written of.
pub const MARGIN: u64 = 5;

/// A row's cell, where the row has one: the decided trade that accepts its
/// figure above the row's own bound, within the cell's number, until its
/// last day (`atomos_conformance::budgets::Budget::held_by`, rule 45). A
/// cell bounds its own row's figure alone -- each of [`ROW`], [`MANY_ROW`]
/// and [`MACHINE_ROW`] takes its own --, and only above the row's bound:
/// there it stands in place of the bound that follows the figure
/// ([`holds`]), and every figure no cell accepts is judged by its row's
/// bound as a row without a cell judges it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Accepting {
    /// The row, its bound and its cell.
    pub row: Budget,
    /// The day the figure is judged on: past the cell's last day it
    /// accepts nothing.
    pub today: Day,
}

impl Accepting {
    /// The cell's verdict over `figure`, where that is above `bound`, its
    /// row's own: within the cell's number, said with the cell, or beyond
    /// it, or the cell past its day. None where the figure is within its
    /// bound, which the cell does not judge.
    fn over(&self, figure: i128, bound: u64) -> Option<Result<String, Beyond>> {
        (figure > i128::from(bound)).then(|| {
            self.row.held_by(self.today, |most| {
                figure * 1000 <= i128::from(most.thousandths())
            })
        })
    }
}

/// A count, the bound its row holds it to, and the row's cell where it has
/// one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Counted {
    /// The instructions counted.
    pub count: u64,
    /// The most its row allows.
    pub bound: u64,
    /// Its row's cell, which may accept the count above the bound.
    pub accepted: Option<Accepting>,
}

impl Counted {
    /// Whether the count is within its bound, and the bound follows the
    /// count (`holds`) -- or, above the bound, its row's cell accepts it
    /// ([`Accepting`]).
    #[must_use]
    pub fn held(&self) -> bool {
        held_by_row(i128::from(self.count), self.bound, self.accepted.as_ref())
    }

    /// Whether the bound lies more than twice the bench's margin above the
    /// count (`loose`).
    #[must_use]
    pub fn loose(&self) -> bool {
        loose(i128::from(self.count), self.bound)
    }

    /// The bound its row is to hold where it is [`Counted::loose`]: the
    /// count and the bench's margin above it, a whole number (`followed`).
    #[must_use]
    pub fn followed(&self) -> u64 {
        followed(self.count)
    }

    /// The count and its verdict, as the bench says them (`verdict`), or
    /// its row's cell's where it is above the bound.
    #[must_use]
    pub fn said(&self) -> String {
        format!(
            "atomos validate {PROJECT}: {} instructions, {} (ci/budgets.tsv, {ROW})\n",
            self.count,
            said_by_row(i128::from(self.count), self.bound, self.accepted.as_ref())
        )
    }
}

/// Whether the row of the bound `bound` and the cell `cell`, where it has
/// one, holds the figure `figure`: above the bound, where the cell accepts
/// it ([`Accepting`]); else where the bound holds it and follows it
/// ([`holds`]).
fn held_by_row(figure: i128, bound: u64, cell: Option<&Accepting>) -> bool {
    match cell.and_then(|cell| cell.over(figure, bound)) {
        Some(judged) => judged.is_ok(),
        None => holds(figure, bound),
    }
}

/// The verdict of the row of the bound `bound` and the cell `cell`, where
/// it has one, over the figure `figure`: above the bound, the cell's, said
/// with it; else the bound's ([`verdict`]).
fn said_by_row(figure: i128, bound: u64, cell: Option<&Accepting>) -> String {
    match cell.and_then(|cell| cell.over(figure, bound)) {
        Some(Ok(accepted)) => accepted,
        Some(Err(beyond)) => atomos_error::said(&beyond),
        None => verdict(figure, bound),
    }
}

/// Whether the bound `bound` holds the figure `figure` and follows it: the
/// figure within the bound, and the bound no more than twice the bench's
/// margin above it (archreview-r139 R139-12) -- a bound further above lets
/// a regression of the difference pass unseen. Every figure of the count
/// is held so: the reference's count, the grown reference's, and what a
/// machine more costs.
fn holds(figure: i128, bound: u64) -> bool {
    figure <= i128::from(bound) && !loose(figure, bound)
}

/// Whether the bound `bound` lies more than twice the bench's margin above
/// the figure `figure`. A figure below nothing -- a machine that costs less
/// than none -- is followed by a bound of nothing, as a row holds no bound
/// below it.
fn loose(figure: i128, bound: u64) -> bool {
    let (figure, bound) = (figure.max(0), i128::from(bound));
    bound - figure.min(bound) > figure * 2 * i128::from(MARGIN) / 1000
}

/// The bound a row is to hold where its bound is [`loose`] above the
/// figure `figure`: the figure and the bench's margin above it, a whole
/// number.
fn followed(figure: u64) -> u64 {
    figure + (figure * MARGIN).div_ceil(1000)
}

/// A figure's verdict against the bound its row holds it to, in the words
/// the bench says it with: where the bound lies too far above the figure,
/// the bound its row is to hold ([`followed`]).
fn verdict(figure: i128, bound: u64) -> String {
    if figure > i128::from(bound) {
        format!("more than its bound of {bound}")
    } else if loose(figure, bound) {
        format!(
            "its bound of {bound} more than twice the bench's margin of {MARGIN} in a thousand \
             above it: the row is to hold `<= {}`",
            // A figure below nothing -- a machine that costs less than
            // none -- is followed by a bound of nothing.
            followed(u64::try_from(figure).unwrap_or(0))
        )
    } else {
        format!("within its bound of {bound}")
    }
}

/// The `atomos` of `checkout` run under `valgrind`'s callgrind over a copy
/// of its reference project made in `into`, a directory not there yet, where
/// callgrind's file stays: its count, and the bound the checkout's own row
/// gives it, with the row's cell where it has one.
///
/// # Errors
///
/// [`Error`]: `into` there already, the checkout's `atomos` not built, its
/// row not read, the project not copied, or the run failed or said no count.
pub fn counted(valgrind: &Path, checkout: &Path, into: &Path) -> Result<Counted, Error> {
    if into.exists() {
        return Err(Error::Occupied(into.to_owned()));
    }
    let atomos = program(checkout);
    if !atomos.is_file() {
        return Err(Error::Unbuilt {
            arm: "counted",
            path: atomos,
        });
    }
    let (bound, accepted) = held_to(&checkout.join(budgets::LIST), ROW, Unit::Instructions)?;
    let project = into.join(REFERENCE);
    copied(&checkout.join(PROJECT), &project, |_| true)?;
    let count = count(valgrind, &atomos, &project, &into.join(FILE))?;
    Ok(Counted {
        count,
        bound,
        accepted,
    })
}

/// The instructions `atomos validate` executes over `project`, run by
/// the program at `atomos` under `valgrind`'s callgrind in that directory,
/// the count's file written to `out`.
///
/// # Errors
///
/// [`Error`]: the run failed, or its file not read or holding no count.
fn count(valgrind: &Path, atomos: &Path, project: &Path, out: &Path) -> Result<u64, Error> {
    let program = Program::new(valgrind)
        .arg("--tool=callgrind")
        .arg(format!("--callgrind-out-file={}", out.display()))
        .arg(atomos)
        .arg("validate")
        .arg(project)
        .current_dir(project);
    prepared(&program)?;
    let text = std::fs::read_to_string(out).map_err(file(out, "read"))?;
    summary(&text).ok_or_else(|| Error::Prepared {
        said: program.said(),
        why: format!("{} holds no `summary:` line of a count", out.display()),
    })
}

/// The count a callgrind file `text` sums its run to: its `summary:` line,
/// the one event callgrind counts unless asked for more, its instructions.
pub(super) fn summary(text: &str) -> Option<u64> {
    text.lines()
        .find_map(|line| line.strip_prefix("summary: "))
        .and_then(|count| count.trim().parse().ok())
}

/// The bound of the row `row` -- [`ROW`], [`MANY_ROW`], [`MACHINE_ROW`] or
/// one of the engine's ([`super::engine::ROWS`]) -- in the table at
/// `table`: a count gate of instructions, held at most to a whole number.
///
/// # Errors
///
/// [`Error::Prepared`]: the table unread, or `row` not there or not of
/// that form.
pub fn bound(table: &Path, row: &str) -> Result<u64, Error> {
    held_to(table, row, Unit::Instructions).map(|(bound, _)| bound)
}

/// The bound of the row `row` in the table at `table`: a count gate of
/// `unit`, held at most to a whole number; and the row's cell where it has
/// one, judged today (`crate::verdict::today`): none where it has none.
///
/// # Errors
///
/// [`Error::Prepared`]: the table unread, or `row` not there or not of
/// that form.
fn held_to(table: &Path, row: &str, unit: Unit) -> Result<(u64, Option<Accepting>), Error> {
    let text = std::fs::read_to_string(table).map_err(file(table, "read"))?;
    budgets::read(&text)
        .into_iter()
        .flatten()
        .find(|budget| budget.id == row)
        .and_then(|budget| {
            let most = match (budget.gate, budget.bound) {
                (Gate::Count, Bound::AtMost(most))
                    if budget.unit == unit && most.thousandths() % 1000 == 0 =>
                {
                    most.thousandths() / 1000
                }
                _ => return None,
            };
            let accepted = budget.accepted.is_some().then(|| Accepting {
                row: budget,
                today: crate::verdict::today(),
            });
            Some((most, accepted))
        })
        .ok_or_else(|| Error::Prepared {
            said: format!("reading {}", table.display()),
            why: format!(
                "it holds no row {row} of a count gate of {}, `<= <n>` a whole number",
                unit.word()
            ),
        })
}

/// The `atomos` of `checkout` the count runs.
fn program(checkout: &Path) -> PathBuf {
    checkout.join("target/release/atomos")
}

/// The count's own part: what of the whole count a block's own work moves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Own {
    /// The instructions the `atomos` program's own object executed
    /// itself, those of the functions it called in other objects not
    /// among them.
    pub atomos: u64,
    /// The calls of the C library's `memcpy`, by whichever name of its
    /// copy.
    pub memcpy: u64,
    /// The calls of the allocator's `malloc`.
    pub malloc: u64,
    /// The calls of the allocator's `calloc`.
    pub calloc: u64,
    /// The calls of the allocator's `realloc`.
    pub realloc: u64,
    /// The calls of the allocator's `free`.
    pub free: u64,
}

impl Own {
    /// The own part in its one fixed line, which a landing's record
    /// quotes.
    #[must_use]
    pub fn said(self) -> String {
        format!(
            "own: atomos {} instructions; memcpy {} calls; malloc {}, calloc {}, realloc {}, \
             free {} calls\n",
            self.atomos, self.memcpy, self.malloc, self.calloc, self.realloc, self.free
        )
    }
}

/// The own part of a count of `checkout`'s `atomos`, read from the file
/// `out` callgrind wrote it into.
///
/// # Errors
///
/// [`Error`]: the file or the program not there, or the file not saying
/// the part ([`Unread`]).
pub fn own(checkout: &Path, out: &Path) -> Result<Own, Error> {
    let text = std::fs::read_to_string(out).map_err(file(out, "read"))?;
    // Callgrind names an object by the path the kernel resolves its
    // mapping to, links and all.
    let atomos = program(checkout);
    let atomos = std::fs::canonicalize(&atomos).map_err(file(&atomos, "resolved"))?;
    read(&text)
        .and_then(|profile| profile.own(&atomos))
        .map_err(|source| Error::Unowned {
            path: out.to_owned(),
            source,
        })
}

/// The line of the own part ([`own`]) of the count of `checkout`'s
/// `atomos` in the file `out`, or of why that is not said.
fn own_said(checkout: &Path, out: &Path) -> String {
    own(checkout, out).map_or_else(
        |error| format!("own: not said: {}\n", atomos_error::said(&error)),
        Own::said,
    )
}

/// The count `counted` of `checkout`'s `atomos`, made in `into`, as both
/// callers say it: its verdict's line, and beside it the line of its own
/// part ([`own`]) or of why that is not said -- information, which never
/// changes the verdict.
fn report(counted: &Counted, checkout: &Path, into: &Path) -> String {
    counted.said() + &own_said(checkout, &into.join(FILE))
}

/// The count of the reference grown by desks, beside the reference's own:
/// what a machine more costs, and the bounds their rows hold both to, with
/// each row's cell where it has one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Many {
    /// The instructions counted over the grown project.
    pub count: u64,
    /// The machines it lists.
    pub machines: usize,
    /// The instructions counted over the reference.
    pub reference: u64,
    /// The machines added to the reference.
    pub added: NonZeroU32,
    /// The most its row, [`MANY_ROW`], allows the count.
    pub bound: u64,
    /// The most its row, [`MACHINE_ROW`], allows a machine added to cost.
    pub machine_bound: u64,
    /// The most bytes of the heap the grown project's `atomos validate`
    /// held at once, as Valgrind's DHAT counts them (`At t-gmax`).
    pub peak: u64,
    /// The most its row, [`PEAK_ROW`], allows the peak.
    pub peak_bound: u64,
    /// [`MANY_ROW`]'s cell, which may accept the count above its bound.
    pub accepted: Option<Accepting>,
    /// [`MACHINE_ROW`]'s cell, which may accept what a machine costs above
    /// its bound.
    pub machine_accepted: Option<Accepting>,
}

impl Many {
    /// The instructions a machine added costs: the two counts' difference
    /// shared by the machines added, a whole number, the remainder
    /// dropped; below nought where the grown project counted less.
    #[must_use]
    pub fn a_machine(&self) -> i128 {
        (i128::from(self.count) - i128::from(self.reference)) / i128::from(self.added.get())
    }

    /// Whether both rows hold their figures (`holds`): the count
    /// [`MANY_ROW`]'s bound, and what a machine costs [`MACHINE_ROW`]'s,
    /// each within its bound and followed by it -- or, above it, accepted
    /// by that row's own cell ([`Accepting`]).
    #[must_use]
    pub fn held(&self) -> bool {
        held_by_row(i128::from(self.count), self.bound, self.accepted.as_ref())
            && held_by_row(
                self.a_machine(),
                self.machine_bound,
                self.machine_accepted.as_ref(),
            )
            && holds(i128::from(self.peak), self.peak_bound)
    }

    /// The peak with its verdict, in its one fixed line after the count's.
    #[must_use]
    pub fn peak_said(&self) -> String {
        format!(
            "peak: {} bytes held at once at {} machines, {} (ci/budgets.tsv, {PEAK_ROW})\n",
            self.peak,
            self.machines,
            verdict(i128::from(self.peak), self.peak_bound)
        )
    }

    /// The count and what a machine costs, each with its verdict, in its
    /// one fixed line beside the reference's.
    #[must_use]
    pub fn said(&self) -> String {
        format!(
            "many: {} instructions at {} machines, {} (ci/budgets.tsv, {MANY_ROW}); {} a \
             machine, {} (ci/budgets.tsv, {MACHINE_ROW})\n",
            self.count,
            self.machines,
            said_by_row(i128::from(self.count), self.bound, self.accepted.as_ref()),
            self.a_machine(),
            said_by_row(
                self.a_machine(),
                self.machine_bound,
                self.machine_accepted.as_ref()
            )
        )
    }
}

/// The `atomos` of `checkout` counted as [`counted`] counts it, made in
/// `into` beside the reference's count of `reference` instructions, over
/// a copy of the reference grown by [`atomos_synthetic::DESKS`] classes of
/// desks ([`atomos_synthetic::desks_added`]) -- written in [`MANY`], its
/// file [`MANY_FILE`] -- with the bounds the checkout's own rows,
/// [`MANY_ROW`] and [`MACHINE_ROW`], give the count and what a machine
/// more costs (archreview-r153 R153-3 (b); archreview-r170 R170-8).
///
/// # Errors
///
/// [`Error`]: a row not read ([`bound`]), the copy not made or not grown
/// -- its project's file not read, or listing no machine `desk`
/// ([`Error::Ungrown`]) --, or the run failed or said no count.
pub fn many(valgrind: &Path, checkout: &Path, into: &Path, reference: u64) -> Result<Many, Error> {
    let table = checkout.join(budgets::LIST);
    let ((most, accepted), (most_a_machine, machine_accepted)) = (
        held_to(&table, MANY_ROW, Unit::Instructions)?,
        held_to(&table, MACHINE_ROW, Unit::Instructions)?,
    );
    let (most_held, _) = held_to(&table, PEAK_ROW, Unit::Bytes)?;
    let project = into.join(MANY);
    copied(&checkout.join(PROJECT), &project, |_| true)?;
    let listing = project.join(LISTING);
    let text = std::fs::read_to_string(&listing).map_err(file(&listing, "read"))?;
    let grown =
        atomos_synthetic::desks_added(&text, atomos_synthetic::DESKS.get()).map_err(|source| {
            Error::Ungrown {
                path: checkout.join(PROJECT).join(LISTING),
                source,
            }
        })?;
    std::fs::write(&listing, grown.text).map_err(file(&listing, "written"))?;
    let count = count(
        valgrind,
        &program(checkout),
        &project,
        &into.join(MANY_FILE),
    )?;
    let peak = peak(valgrind, &program(checkout), &project)?;
    Ok(Many {
        count,
        machines: grown.machines,
        reference,
        added: atomos_synthetic::DESKS,
        bound: most,
        machine_bound: most_a_machine,
        peak,
        peak_bound: most_held,
        accepted,
        machine_accepted,
    })
}

/// The most bytes of the heap `atomos` held at once validating `project`,
/// run under `valgrind`'s DHAT in the project's directory: its `At t-gmax`
/// line, the same in every run of a build (archreview-r181 R181-6 (a)).
/// DHAT's own file is not kept.
///
/// # Errors
///
/// [`Error`]: the run failed, or said no peak.
fn peak(valgrind: &Path, atomos: &Path, project: &Path) -> Result<u64, Error> {
    let program = Program::new(valgrind)
        .arg("--tool=dhat")
        .arg("--dhat-out-file=/dev/null")
        .arg(atomos)
        .arg("validate")
        .arg(project)
        .current_dir(project);
    let said = program.output(std::time::Duration::from_secs(600))?;
    let errors = String::from_utf8_lossy(&said.errors);
    if !said.exit.success() {
        return Err(Error::Prepared {
            said: program.said(),
            why: errors.trim().to_owned(),
        });
    }
    held_at_most(&errors).ok_or_else(|| Error::Prepared {
        said: program.said(),
        why: "it said no `At t-gmax:` line of the bytes held at once".to_owned(),
    })
}

/// The bytes DHAT's summary `text` says were held at once at the most:
/// `==<pid>== At t-gmax: 61,191,514 bytes in 304,497 blocks`, its commas
/// between the thousands taken out.
fn held_at_most(text: &str) -> Option<u64> {
    text.lines()
        .find_map(|line| line.split_once("At t-gmax:"))
        .and_then(|(_, rest)| rest.split_whitespace().next())
        .and_then(|bytes| bytes.replace(',', "").parse().ok())
}

/// What both counts of a checkout come to against their rows ([`judged`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// Every row holds its figure and follows it (`holds`): [`ROW`] the
    /// reference's count, [`MANY_ROW`] the grown reference's, and
    /// [`MACHINE_ROW`] what a machine more costs.
    Held,
    /// A figure counted is beyond its row's bound, or the bound lies
    /// further above it than twice the bench's margin.
    Beyond,
    /// The grown reference was not counted, the reference's count held by
    /// its row: a count not made, and no verdict of its rows.
    Uncounted,
}

/// Both counts of a checkout, as both callers say and judge them
/// ([`judged`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Judged {
    /// The lines said: the reference's verdict and its own part, the grown
    /// reference's verdicts and its own part or why it was not counted,
    /// and where a row does not hold its figure, the command that counts
    /// again.
    pub said: String,
    /// What the counts come to against their rows.
    pub verdict: Verdict,
}

/// The `atomos` of `checkout` counted over its reference ([`counted`]) and
/// over the reference grown by desks beside it ([`many`]), both made in
/// `into`, as both callers -- `cargo xtask budget verify
/// validate-instructions-reference` and the release tier's `bench` stage
/// -- say and judge them: every figure with its verdict and its row, each
/// count's own part beside it, information ([`own`]), and where a row does
/// not hold its figure (`holds`), the command that counts again. A grown
/// reference not counted is said with its reason and fails, as the
/// reference not counted does.
///
/// # Errors
///
/// [`Error`]: the reference not counted ([`counted`]).
pub fn judged(valgrind: &Path, checkout: &Path, into: &Path) -> Result<Judged, Error> {
    let counted = counted(valgrind, checkout, into)?;
    let many = many(valgrind, checkout, into, counted.count);
    let many_said = match &many {
        Ok(many) => many.said() + &own_said(checkout, &into.join(MANY_FILE)) + &many.peak_said(),
        Err(error) => format!("many: not counted: {}\n", atomos_error::said(error)),
    };
    let verdict = match many {
        _ if !counted.held() => Verdict::Beyond,
        Ok(many) if !many.held() => Verdict::Beyond,
        Ok(_) => Verdict::Held,
        Err(_) => Verdict::Uncounted,
    };
    let recount = if verdict == Verdict::Beyond {
        format!(
            "recount: {RECOUNT} {} --into <a directory not there yet>\n",
            checkout.display()
        )
    } else {
        String::new()
    };
    Ok(Judged {
        said: [report(&counted, checkout, into), many_said, recount].concat(),
        verdict,
    })
}

/// Why a callgrind file's own part was not read.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unread {
    /// No `summary:` line, the count itself.
    #[error("it holds no `summary:` line of a count")]
    Unsummed,
    /// Other events than the count's one.
    #[error("it counts the events `{0}`, where the bench asks callgrind for `Ir` alone")]
    Events(String),
    /// Other positions than lines.
    #[error("its positions are `{0}`, where the bench asks callgrind for `line` alone")]
    Positions(String),
    /// A line refused.
    #[error(transparent)]
    Refused(#[from] Refused),
    /// The objects' own instructions together other than the count.
    #[error("its objects' own instructions add up to {objects}, where its summary says {summary}")]
    Unbalanced {
        /// The objects' own instructions together.
        objects: u64,
        /// The `summary:` line's count.
        summary: u64,
    },
    /// The program counted is no object of the file.
    #[error("it names no object {}, the program counted", .0.display())]
    Unprogrammed(PathBuf),
    /// No call of `memcpy`.
    #[error(
        "it names no call of memcpy: of a function of {LIBRARY} named __memcpy_<variant> or \
         __memmove_<variant>, the copy its ifunc chose"
    )]
    Uncopied,
    /// No call of the allocator.
    #[error("it names no call of malloc, calloc, realloc or free in {ALLOCATOR}")]
    Unallocated,
}

/// A line of a callgrind file refused, at its start.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("its {at}: {why}")]
pub struct Refused {
    /// Where the line begins.
    pub at: Location,
    /// What is wrong with it.
    pub why: Why,
}

/// What is wrong with a line refused.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Why {
    /// Out of the format, or out of its place in it.
    #[error("{0}")]
    Malformed(&'static str),
    /// A compressed name used before it was defined.
    #[error("names ({0}), which no line before it defines")]
    Unnamed(u64),
    /// A compressed name defined again as another.
    #[error("defines ({0}) again as another name")]
    Renamed(u64),
}

/// What a callgrind file says each object and function cost, as [`read`]
/// reads it.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Profile {
    /// The instructions each object executed itself, by its path as
    /// callgrind names it: together the file's `summary:`.
    pub objects: BTreeMap<String, u64>,
    /// How often each function was called, by its object's path and its
    /// name.
    pub calls: BTreeMap<(String, String), u64>,
}

impl Profile {
    /// The own part of the count of the program at `atomos`, its path
    /// resolved as callgrind names it.
    ///
    /// # Errors
    ///
    /// [`Unread`]: no object at exactly `atomos`, no call of the C
    /// library's `memcpy`, or none of the allocator's functions.
    pub fn own(&self, atomos: &Path) -> Result<Own, Unread> {
        let instructions = atomos
            .to_str()
            .and_then(|path| self.objects.get(path))
            .copied()
            .ok_or_else(|| Unread::Unprogrammed(atomos.to_owned()))?;
        // The calls of the functions of the object `library` that `matches`
        // takes, where there are any.
        let called = |library: &str, matches: &dyn Fn(&str) -> bool| {
            self.calls
                .iter()
                .filter(|((object, function), _)| {
                    Path::new(object).file_name() == Some(OsStr::new(library)) && matches(function)
                })
                .map(|(_, calls)| *calls)
                .reduce(u64::saturating_add)
        };
        let memcpy = called(LIBRARY, &copies).ok_or(Unread::Uncopied)?;
        let [malloc, calloc, realloc, free] = ["malloc", "calloc", "realloc", "free"]
            .map(|name| called(ALLOCATOR, &|function| function == name));
        if [malloc, calloc, realloc, free].iter().all(Option::is_none) {
            return Err(Unread::Unallocated);
        }
        Ok(Own {
            atomos: instructions,
            memcpy,
            malloc: malloc.unwrap_or(0),
            calloc: calloc.unwrap_or(0),
            realloc: realloc.unwrap_or(0),
            free: free.unwrap_or(0),
        })
    }
}

/// Whether the C library's function `function` is its `memcpy`, a copy
/// the program asked for: glibc binds `memcpy` and `memmove` to the variant
/// its `ifunc` chose for the processor -- `__memcpy_avx_unaligned_erms`,
/// `__memmove_evex_unaligned_erms` --, one code under both names, which
/// callgrind names by either, and a fortified caller's `__memcpy_chk` to
/// the variant that checks the length first and copies on in the same
/// code (`__memcpy_chk_avx_unaligned_erms`), counted as its own function.
/// The functions named plainly -- `memcpy@@GLIBC_2.14`, `memmove`,
/// `__memcpy_chk`, `__memmove_chk` -- are the `ifunc`s' resolvers, which
/// the dynamic linker calls to choose, and copy nothing (read in a count
/// of the reference on atomos-build13, 2026-12-30: 2,919,075 calls of
/// `__memcpy_avx_unaligned_erms`, 29 of its checking variant, and 7, 8, 3
/// and 1 of the four resolvers). A checked copy is one call: the checking
/// variant falls into the copy's code without a call, and callgrind gives
/// that code to the checking variant, which calls nothing on (read in a
/// count on atomos-build16, 2026-12-31: its 29 calls' lines all its own,
/// no `cfn=` under it).
fn copies(function: &str) -> bool {
    ["__memcpy_", "__memmove_"]
        .iter()
        .filter_map(|copy| function.strip_prefix(copy))
        .any(|variant| variant != "chk")
}

/// The kinds of compressed names, each one table of numbers: a call's
/// names (`cob=`, `cfi=`, `cfn=`) number from the same table as the
/// names of the cost lines.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Kind {
    /// `ob=`, `cob=`.
    Object,
    /// `fl=`, `fi=`, `fe=`, `cfi=`, `cfl=`.
    File,
    /// `fn=`, `cfn=`.
    Function,
}

/// The keys of the lines that name something, each with its kind and
/// whether it names the callee of the `calls=` that follows.
const KEYS: [(&str, Kind, bool); 9] = [
    ("ob=", Kind::Object, false),
    ("fl=", Kind::File, false),
    ("fi=", Kind::File, false),
    ("fe=", Kind::File, false),
    ("fn=", Kind::Function, false),
    ("cob=", Kind::Object, true),
    ("cfi=", Kind::File, true),
    ("cfl=", Kind::File, true),
    ("cfn=", Kind::Function, true),
];

/// `text` as a whole number, where it is decimal digits alone.
fn whole(text: &str) -> Option<u64> {
    let digits = !text.is_empty() && text.bytes().all(|byte| byte.is_ascii_digit());
    digits.then(|| text.parse().ok()).flatten()
}

/// Whether `text` is a position by line: a line, one relative to the last
/// (`+3`, `-2`), or the last again (`*`).
fn position(text: &str) -> bool {
    text == "*" || whole(text.strip_prefix(['+', '-']).unwrap_or(text)).is_some()
}

/// The instructions a cost line `text` says -- a position and at most one
/// count, none being nought -- or none where it is no cost line. Its
/// words are parted by white space, as callgrind ends a `calls=` line
/// with a space.
fn cost(text: &str) -> Option<u64> {
    let mut words = text.split_ascii_whitespace();
    if !words.next().is_some_and(position) {
        return None;
    }
    let count = match words.next() {
        None => 0,
        Some(count) => whole(count)?,
    };
    words.next().is_none().then_some(count)
}

/// The value of the first header line `<key>: <value>` of `text`.
fn header<'text>(text: &'text str, key: &str) -> Option<&'text str> {
    text.lines()
        .find_map(|line| line.strip_prefix(key)?.strip_prefix(": "))
}

/// Whether `text` is a header line, `<key>: <value>`: a key of letters,
/// digits, spaces and brackets, as `timeframe (BB):` is.
fn is_header(text: &str) -> bool {
    text.split_once(": ").is_some_and(|(key, _)| {
        key.starts_with(|first: char| first.is_ascii_alphabetic())
            && key
                .chars()
                .all(|each| each.is_ascii_alphanumeric() || matches!(each, ' ' | '(' | ')'))
    })
}

/// A callgrind file read line by line: what is read so far, and what the
/// next lines are read against.
#[derive(Debug, Default)]
struct Reading {
    /// The file's count, its `summary:`.
    summary: u64,
    /// The names its numbers stand for, by kind.
    names: BTreeMap<(Kind, u64), String>,
    /// What it says so far.
    profile: Profile,
    /// The objects' own instructions together so far.
    own: u64,
    /// The object the next cost line is of.
    object: Option<String>,
    /// Whether a function was named, which every cost line is of.
    function: bool,
    /// The object of the function the next `calls=` calls, where it is
    /// not the caller's.
    callee_object: Option<String>,
    /// The function the next `calls=` calls.
    callee: Option<String>,
    /// Whether a callee's names were read and wait for their `calls=`.
    naming: bool,
    /// Whether the line read last was a `calls=`, whose inclusive cost
    /// the next line is.
    calling: bool,
}

impl Reading {
    /// The name `rest`, the text after a key, gives of `kind`: a number
    /// defined (`(3) name`), a number used (`(3)`), or a name written out.
    fn named(&mut self, kind: Kind, rest: &str) -> Result<String, Why> {
        let malformed = || Why::Malformed("names nothing in callgrind's form of a name");
        let Some(numbered) = rest.strip_prefix('(') else {
            return Some(rest)
                .filter(|name| !name.is_empty())
                .map(str::to_owned)
                .ok_or_else(malformed);
        };
        let (number, after) = numbered.split_once(')').ok_or_else(malformed)?;
        let id = whole(number).ok_or_else(malformed)?;
        if after.is_empty() {
            return self.names.get(&(kind, id)).cloned().ok_or(Why::Unnamed(id));
        }
        let name = after
            .strip_prefix(' ')
            .filter(|name| !name.is_empty())
            .ok_or_else(malformed)?;
        let known = self
            .names
            .entry((kind, id))
            .or_insert_with(|| name.to_owned());
        if known.as_str() == name {
            Ok(known.clone())
        } else {
            Err(Why::Renamed(id))
        }
    }

    /// The line `text` read.
    fn line(&mut self, text: &str) -> Result<(), Why> {
        if text.is_empty() || text.starts_with('#') {
            return Ok(());
        }
        if std::mem::take(&mut self.calling) {
            // The call's inclusive cost, the callee's: no object's own.
            return cost(text).map(drop).ok_or(Why::Malformed(
                "follows a `calls=` and is not its cost line",
            ));
        }
        if let Some(call) = text.strip_prefix("calls=") {
            return self.call(call);
        }
        if let Some(&(key, kind, naming)) = KEYS.iter().find(|(key, ..)| text.starts_with(key)) {
            if self.naming && !naming {
                return Err(Why::Malformed(
                    "follows a callee's names and is not their `calls=`",
                ));
            }
            let name = self.named(kind, &text[key.len()..])?;
            self.naming = naming;
            match key {
                "ob=" => {
                    self.profile.objects.entry(name.clone()).or_default();
                    self.object = Some(name);
                }
                "fn=" => self.function = true,
                "cob=" => self.callee_object = Some(name),
                "cfn=" => self.callee = Some(name),
                _ => {}
            }
            return Ok(());
        }
        if self.naming {
            return Err(Why::Malformed(
                "follows a callee's names and is not their `calls=`",
            ));
        }
        if let Some(instructions) = cost(text) {
            let (Some(object), true) = (&self.object, self.function) else {
                return Err(Why::Malformed("is a cost before an `ob=` and an `fn=`"));
            };
            let summed = self.own.checked_add(instructions);
            let ours = self.profile.objects.entry(object.clone()).or_default();
            (*ours, self.own) = ours
                .checked_add(instructions)
                .zip(summed)
                .ok_or(Why::Malformed("counts more than 2^64 - 1 instructions"))?;
            return Ok(());
        }
        let counted = |value: &str| value.trim().parse().ok() == Some(self.summary);
        match text.split_once(": ") {
            Some(("summary" | "totals", value)) if !counted(value) => Err(Why::Malformed(
                "counts other than the file's first `summary:`",
            )),
            _ if is_header(text) => Ok(()),
            _ => Err(Why::Malformed("is no line of callgrind's format")),
        }
    }

    /// A `calls=` with `call` after its key, read: a call of the function
    /// its `cfn=` named, in its `cob=`'s object or the caller's.
    fn call(&mut self, call: &str) -> Result<(), Why> {
        let mut words = call.split_ascii_whitespace();
        let count = match (words.next(), words.next(), words.next()) {
            (Some(count), Some(target), None) if position(target) => whole(count),
            _ => None,
        }
        .ok_or(Why::Malformed("is no `calls=<count> <line>`"))?;
        let function = self
            .callee
            .take()
            .ok_or(Why::Malformed("is a `calls=` without its `cfn=`"))?;
        let object = match (self.callee_object.take(), &self.object) {
            (Some(named), _) => named,
            (None, Some(calling)) => calling.clone(),
            (None, None) => return Err(Why::Malformed("is a call before any `ob=`")),
        };
        let calls = self.profile.calls.entry((object, function)).or_default();
        *calls = calls
            .checked_add(count)
            .ok_or(Why::Malformed("counts more than 2^64 - 1 calls"))?;
        self.naming = false;
        self.calling = true;
        Ok(())
    }
}

/// A callgrind file `text` read as the bench asks callgrind to write it:
/// each object's own instructions, held together to its `summary:`, and
/// each function's calls.
///
/// # Errors
///
/// [`Unread`]: no `summary:` line; other events than `Ir` or positions
/// than `line`; a line out of the format or its place, a compressed name
/// used undefined or defined twice, at its line's start; the objects' own
/// instructions together other than the summary.
pub fn read(text: &str) -> Result<Profile, Unread> {
    let summary = summary(text).ok_or(Unread::Unsummed)?;
    let events = header(text, "events").unwrap_or_default();
    if events != "Ir" {
        return Err(Unread::Events(events.to_owned()));
    }
    let positions = header(text, "positions").unwrap_or("line");
    if positions != "line" {
        return Err(Unread::Positions(positions.to_owned()));
    }
    let lines = Lines::of(text);
    let mut reading = Reading {
        summary,
        ..Reading::default()
    };
    // Where each line begins, and where the call begins whose names or
    // `calls=` wait for the lines that end it.
    let (mut start, mut call) = (0, None);
    for piece in text.split_inclusive('\n') {
        let line = piece.strip_suffix('\n').unwrap_or(piece);
        let line = line.strip_suffix('\r').unwrap_or(line);
        reading.line(line).map_err(|why| Refused {
            at: lines.location(start),
            why,
        })?;
        call = (reading.naming || reading.calling).then(|| call.unwrap_or(start));
        start += piece.len();
    }
    if let Some(call) = call {
        return Err(Unread::Refused(Refused {
            at: lines.location(call),
            why: Why::Malformed("is a call the file ends before its `calls=` and its cost"),
        }));
    }
    if reading.own != summary {
        return Err(Unread::Unbalanced {
            objects: reading.own,
            summary,
        });
    }
    Ok(reading.profile)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::fmt::Write as _;
    use std::path::{Path, PathBuf};
    use std::process::ExitCode;

    use atomos_text_location::Location;
    use proptest::prelude::*;

    use super::{
        Accepting, Counted, Day, Error, FILE, MACHINE_ROW, MANY, MANY_FILE, MANY_ROW, Many, Own,
        PEAK_ROW, PROJECT, Profile, ROW, Refused, Unread, Why, bound, budgets, counted, followed,
        read, report, summary,
    };
    use crate::bench::tests as bench;

    /// A stand-in for Valgrind in `root`: it writes `said` into the file
    /// `--callgrind-out-file=` names, records the rest of its command line
    /// and its directory beside itself, and exits `status`.
    fn valgrind(root: &Path, said: &str, status: u8) -> PathBuf {
        valgrind_of_two(root, (said, said), status)
    }

    /// [`valgrind`], writing `reference` into a count of the reference
    /// and `many` into one of the reference grown by desks, in [`MANY`],
    /// its peak under DHAT 1,000 bytes.
    fn valgrind_of_two(root: &Path, counts: (&str, &str), status: u8) -> PathBuf {
        valgrind_of_three(root, counts, "1,000", status)
    }

    /// [`valgrind_of_two`], DHAT saying `peak` bytes held at once -- on
    /// its standard error, as DHAT says its summary -- and recording
    /// nothing of its run.
    fn valgrind_of_three(
        root: &Path,
        (reference, many): (&str, &str),
        peak: &str,
        status: u8,
    ) -> PathBuf {
        let path = root.join(format!("valgrind-{status}"));
        atomos_testkit::executable::write(
            &path,
            format!(
                "#!/bin/sh\n\
                 if [ \"$1\" = --tool=dhat ]; then\n\
                 printf '==1== At t-gmax: {peak} bytes in 3 blocks\\n' >&2\n\
                 exit {status}\n\
                 fi\n\
                 out=${{2#--callgrind-out-file=}}\n\
                 printf '%s\\n' \"$1 $3 $4 $5\" \"$(pwd)\" > {asked}\n\
                 case \"$5\" in\n\
                 */{MANY}) printf '{many}' > \"$out\" ;;\n\
                 *) printf '{reference}' > \"$out\" ;;\n\
                 esac\n\
                 exit {status}\n",
                asked = root.join("asked").display()
            ),
            0o755,
        );
        path
    }

    /// The listing of a reference of two machines, one of them the class
    /// of desks the count of many machines grows.
    const LISTED: &str = "name: r\nmachines:\n  - name: gw\n  - name: desk\n    instances: many\n";

    /// A checkout in `root` whose `atomos` is built and whose table holds
    /// `rows` alone, with the reference's one file, [`LISTED`].
    fn checkout(root: &Path, rows: &[String]) -> PathBuf {
        let checkout = root.join("checkout");
        std::fs::create_dir_all(checkout.join("target/release")).expect("made");
        std::fs::create_dir_all(checkout.join(PROJECT)).expect("made");
        std::fs::create_dir_all(checkout.join("ci")).expect("made");
        std::fs::write(checkout.join("target/release/atomos"), "").expect("written");
        std::fs::write(checkout.join(PROJECT).join("atomos.project.yaml"), LISTED)
            .expect("written");
        std::fs::write(
            checkout.join("ci/budgets.tsv"),
            format!(
                "# kind: data\n# columns:\tid\tquantity\tunit\tscope\tclass\tbound\tnoise\t\
                 instrument\tmeasurement\trule\tbreaker\t[accepted:]\t[follows:]\t[inputs:]\twhy\n{}\n",
                rows.join("\n")
            ),
        )
        .expect("written");
        checkout
    }

    /// The row `id` of a count with the bound `bound`.
    fn row_of(id: &str, bound: &str) -> String {
        format!(
            "{id}\tinstructions\tinstructions\tproject:reference\tcount-gate\t{bound}\tnone\t\
             crates/atomos-ci/src/bench/instructions.rs::counted\t0492\tSTD-PERF-03\t\
             crates/atomos-ci/src/bench/instructions.rs::\
             a_validate_counting_more_instructions_than_its_bound_fails_the_gate\tcounted"
        )
    }

    /// The row of the reference's count with the bound `bound`.
    fn row(bound: &str) -> String {
        row_of(ROW, bound)
    }

    /// The three rows of the counts: the reference's count held to
    /// `reference`, the grown reference's to `many`, a machine's cost to
    /// `machine`.
    fn rows(reference: &str, many: &str, machine: &str) -> Vec<String> {
        vec![
            row(reference),
            row_of(MANY_ROW, many),
            row_of(MACHINE_ROW, machine),
            peak_row("<= 1000"),
        ]
    }

    /// The row of the peak, [`PEAK_ROW`], with the bound `bound`.
    fn peak_row(bound: &str) -> String {
        format!(
            "{PEAK_ROW}\tbytes\tbytes\tproject:manydesks\tcount-gate\t{bound}\tnone\t\
             crates/atomos-ci/src/bench/instructions.rs::many\t0602\tSTD-PERF-03\t\
             crates/atomos-ci/src/bench/instructions.rs::\
             a_validate_of_many_machines_holding_more_bytes_at_once_than_its_bound_fails_the_gate\t\
             held"
        )
    }

    /// Verifies: REQ-CI-6285. Technique: boundary -- the peak at its
    /// bound and one byte past it, both counts and what a machine costs
    /// within theirs. Oracle: the row's own `<= <n>`, validate-peak-many:
    /// the bench's status 0 at the bound and 1 one byte above it, the
    /// peak, its machines, the row and the command that counts again said.
    #[test]
    fn a_validate_of_many_machines_holding_more_bytes_at_once_than_its_bound_fails_the_gate() {
        let root = tempfile::tempdir().expect("a directory");
        let mut table = rows("<= 1000", "<= 9000", "<= 125");
        table.pop();
        table.push(peak_row("<= 61000000"));
        let checkout = checkout(root.path(), &table);
        let counts = (
            "events: Ir\\nsummary: 1000\\n",
            "events: Ir\\nsummary: 9000\\n",
        );
        let at = valgrind_of_three(root.path(), counts, "61,000,000", 0);
        let past = root.path().join("past");
        std::fs::create_dir_all(&past).expect("made");
        let past = valgrind_of_three(&past, counts, "61,000,001", 0);
        let (status, answered) = asked(&at, &checkout, &root.path().join("at"));
        assert_eq!(status, ExitCode::SUCCESS, "{answered}");
        assert!(
            answered.contains(&format!(
                "\npeak: 61000000 bytes held at once at 66 machines, within its bound of 61000000 \
                 (ci/budgets.tsv, {PEAK_ROW})\n"
            )),
            "{answered}"
        );
        assert!(!answered.contains("recount:"), "{answered}");
        let (status, answered) = asked(&past, &checkout, &root.path().join("past/into"));
        assert_eq!(status, ExitCode::FAILURE, "{answered}");
        assert!(
            answered.contains(&format!(
                "\npeak: 61000001 bytes held at once at 66 machines, more than its bound of \
                 61000000 (ci/budgets.tsv, {PEAK_ROW})\n"
            )),
            "{answered}"
        );
        assert!(answered.contains("\nrecount: "), "{answered}");
    }

    /// Verifies: REQ-CI-6285. Technique: partition of DHAT's summary --
    /// its line with commas, without, none, and one whose count is no
    /// number. Oracle: DHAT's summary as Valgrind 3.24 writes it.
    #[test]
    fn the_peak_is_read_off_dhat_s_summary_line() {
        let summary = "==7== Total:     886,588,223 bytes in 7,283,948 blocks\n\
                       ==7== At t-gmax: 61,191,514 bytes in 304,497 blocks\n\
                       ==7== At t-end:  0 bytes in 0 blocks\n";
        assert_eq!(super::held_at_most(summary), Some(61_191_514));
        assert_eq!(
            super::held_at_most("==7== At t-gmax: 512 bytes in 1 blocks"),
            Some(512)
        );
        assert_eq!(
            super::held_at_most("==7== Total: 5 bytes in 1 blocks\n"),
            None
        );
        assert_eq!(super::held_at_most("==7== At t-gmax: many bytes"), None);
    }

    /// `cargo xtask budget verify validate-instructions-reference
    /// --candidate <checkout> --into <into>`, run as a person runs it with
    /// the stand-in: its status, and what it answered.
    fn asked(valgrind: &Path, checkout: &Path, into: &Path) -> (ExitCode, String) {
        let words = |path: &Path| path.display().to_string();
        let (output, kept) = atomos_output::Output::kept(false);
        let status = crate::bench::tests::ran_with(
            &[
                "budget".to_owned(),
                "verify".to_owned(),
                ROW.to_owned(),
                "--candidate".to_owned(),
                words(checkout),
                "--into".to_owned(),
                words(into),
            ],
            &output,
            valgrind,
        );
        (status, kept.answered())
    }

    /// Verifies: REQ-CI-6135. Technique: boundary -- the count at its
    /// bound and one past it, the grown reference's count and what a
    /// machine costs within theirs. Oracle: the row's own `<= <n>`: the
    /// bench's status 0 at the bound and 1 one instruction above it, as for
    /// every gate the bench judges, the row, both figures and the command
    /// that counts again said.
    #[test]
    fn a_validate_counting_more_instructions_than_its_bound_fails_the_gate() {
        let root = tempfile::tempdir().expect("a directory");
        let checkout = checkout(root.path(), &rows("<= 1000", "<= 1010", "<= 0"));
        let at = valgrind(root.path(), "events: Ir\\nsummary: 1000\\ntotals: 1000", 0);
        let past = root.path().join("past");
        std::fs::create_dir_all(&past).expect("made");
        let past = valgrind(&past, "events: Ir\\nsummary: 1001\\ntotals: 1001", 0);
        let (status, answered) = asked(&at, &checkout, &root.path().join("at"));
        assert_eq!(status, ExitCode::SUCCESS, "{answered}");
        assert!(!answered.contains("recount:"), "{answered}");
        let (status, answered) = asked(&past, &checkout, &root.path().join("past/into"));
        assert_eq!(status, ExitCode::FAILURE);
        assert!(
            answered.starts_with(&format!(
                "atomos validate {PROJECT}: 1001 instructions, more than its bound of 1000 \
                 (ci/budgets.tsv, {ROW})\n"
            )),
            "{answered}"
        );
        assert!(
            answered.contains(&format!(
                "many: 1001 instructions at 66 machines, within its bound of 1010 \
                 (ci/budgets.tsv, {MANY_ROW}); 0 a machine, within its bound of 0 \
                 (ci/budgets.tsv, {MACHINE_ROW})\n"
            )),
            "{answered}"
        );
        assert!(
            answered.ends_with(&format!(
                "recount: cargo xtask budget verify validate-instructions-reference --candidate \
                 {} --into <a directory not there yet>\n",
                checkout.display()
            )),
            "{answered}"
        );
        let counted = counted(&at, &checkout, &root.path().join("again")).expect("counted again");
        assert_eq!(
            counted,
            Counted {
                count: 1000,
                bound: 1000,
                accepted: None,
            }
        );
        assert_eq!(
            counted.said(),
            format!(
                "atomos validate {PROJECT}: 1000 instructions, within its bound of 1000 (ci/budgets.tsv, {ROW})\n"
            )
        );
        assert!(
            Counted {
                count: 1001,
                bound: 1000,
                accepted: None,
            }
            .said()
            .contains("1001 instructions, more than its bound of 1000")
        );
        // The run asked: callgrind, over the copy, in it.
        let copy = root.path().join("again/reference");
        assert_eq!(
            std::fs::read_to_string(root.path().join("asked")).expect("read"),
            format!(
                "--tool=callgrind {} validate {}\n{}\n",
                checkout.join("target/release/atomos").display(),
                copy.display(),
                copy.display()
            )
        );
        assert!(copy.join("atomos.project.yaml").is_file());
    }

    /// Verifies: REQ-CI-6135. Technique: boundary -- a count above its
    /// row's bound at its cell's number and one past it, and the cell the
    /// day after its last. Oracle: rule 45, the row's cell accepts a
    /// decided trade beside the bound, and the verdict names it where it
    /// was needed.
    #[test]
    fn a_count_above_its_bound_is_held_by_its_row_s_cell_and_names_it() {
        let root = tempfile::tempdir().expect("a directory");
        let cell = "accepted: <= 1100 by Q-900 for M0.1 until 2027-01-12";
        let checkout = checkout(
            root.path(),
            &[row("<= 1000").replace("\tcounted", &format!("\t{cell}\tcounted"))],
        );
        let at = valgrind(root.path(), "summary: 1100", 0);
        let day = |written: &str| Day::written(written).expect("a day");
        // Judged on the cell's last day, whatever day the test runs on.
        let on = |judged: Counted, today: Day| Counted {
            accepted: judged
                .accepted
                .map(|accepting| Accepting { today, ..accepting }),
            ..judged
        };
        let counted = on(
            counted(&at, &checkout, &root.path().join("at")).expect("counted"),
            day("2027-01-12"),
        );
        assert_eq!(counted.bound, 1000);
        assert!(counted.held());
        assert_eq!(
            counted.said(),
            format!(
                "atomos validate {PROJECT}: 1100 instructions, above its bound, <= 1000, and \
                 accepted by its row's cell, {cell} (ci/budgets.tsv, {ROW})\n"
            )
        );
        let past = Counted {
            count: 1101,
            ..counted.clone()
        };
        assert!(!past.held());
        assert!(
            past.said().ends_with(&format!(
                "above its bound, <= 1000, and its row's cell, {cell}, too (ci/budgets.tsv, \
                 {ROW})\n"
            )),
            "{}",
            past.said()
        );
        // Within its bound the cell is not needed and not said: the bound
        // judges, and follows the count.
        let within = Counted {
            count: 1000,
            ..counted.clone()
        };
        assert!(within.held());
        assert!(
            within.said().contains("within its bound of 1000 ("),
            "{}",
            within.said()
        );
        // The day after, the cell accepts nothing.
        let lapsed = on(counted, day("2027-01-13"));
        assert!(!lapsed.held());
        assert!(
            lapsed.said().ends_with(&format!(
                "above its bound, <= 1000, and its row's cell, {cell}, is past its last day, it \
                 is 2027-01-13, and accepts nothing: {} (ci/budgets.tsv, {ROW})\n",
                budgets::RENEWED
            )),
            "{}",
            lapsed.said()
        );
    }

    /// Verifies: REQ-CI-6135, REQ-CI-6273. Technique: scenario, partition
    /// -- the grown reference's count above its row's bound, accepted by
    /// that row's cell until a month from today, beside what a machine
    /// costs within its own row, which has no cell, and one more than it.
    /// Oracle: rule 45 and archreview-r139 R139-12 -- a cell bounds the row
    /// it stands on alone, and the row beside it is judged by its bound
    /// and the count: (1,640 - 1,000) / 64 = 10 a machine.
    #[test]
    fn a_row_s_cell_holds_its_own_figure_and_the_row_beside_it_is_judged_by_its_count() {
        let root = tempfile::tempdir().expect("a directory");
        let cell = format!(
            "accepted: <= 1700 by Q-900 for M0.1 until {}",
            crate::verdict::today().plus(30)
        );
        let valgrind = valgrind_of_two(
            root.path(),
            (
                "events: Ir\\nsummary: 1000\\n",
                "events: Ir\\nsummary: 1640\\n",
            ),
            0,
        );
        let many = format!(
            "many: 1640 instructions at 66 machines, above its bound, <= 1600, and accepted by \
             its row's cell, {cell} (ci/budgets.tsv, {MANY_ROW}); 10 a machine, "
        );
        for (machine, status, verdict) in [
            (10, ExitCode::SUCCESS, "within its bound of 10"),
            (9, ExitCode::FAILURE, "more than its bound of 9"),
        ] {
            let at = root.path().join(machine.to_string());
            let mut table = rows("<= 1000", "<= 1600", &format!("<= {machine}"));
            table[1] = table[1].replace("\tcounted", &format!("\t{cell}\tcounted"));
            let checkout = checkout(&at, &table);
            let (answered_status, answered) = asked(&valgrind, &checkout, &at.join("into"));
            assert_eq!(answered_status, status, "{machine}: {answered}");
            assert!(
                answered.contains(&format!(
                    "{many}{verdict} (ci/budgets.tsv, {MACHINE_ROW})\n"
                )),
                "{machine}: {answered}"
            );
            assert_eq!(
                answered.contains("recount:"),
                status == ExitCode::FAILURE,
                "{answered}"
            );
        }
        // The same cell on the row of a machine's cost leaves the count's
        // row to its bound: 1,640 above 1,600 fails, the cell not said.
        let at = root.path().join("other");
        let mut table = rows("<= 1000", "<= 1600", "<= 10");
        table[2] = table[2].replace(
            "\tcounted",
            &format!("\t{}\tcounted", cell.replace("<= 1700", "<= 11")),
        );
        let checkout = checkout(&at, &table);
        let (status, answered) = asked(&valgrind, &checkout, &at.join("into"));
        assert_eq!(status, ExitCode::FAILURE, "{answered}");
        assert!(
            answered.contains(&format!(
                "many: 1640 instructions at 66 machines, more than its bound of 1600 \
                 (ci/budgets.tsv, {MANY_ROW}); 10 a machine, within its bound of 10 \
                 (ci/budgets.tsv, {MACHINE_ROW})\n"
            )),
            "{answered}"
        );
    }

    /// Technique: fault injection -- a directory there already, an
    /// `atomos` not built, a table without a row or with one out of its
    /// form, a run that fails, one that says no count, a reference with no
    /// class of desks to grow. Oracle: §6a, each an error said, and the
    /// bench's status 1.
    #[test]
    fn a_count_not_made_or_not_judged_is_said_and_fails() {
        let root = tempfile::tempdir().expect("a directory");
        let checkout = checkout(root.path(), &rows("<= 5", "<= 5", "<= 0"));
        let good = valgrind(root.path(), "summary: 5", 0);
        // What a failure says; nothing where it counted.
        let said = |result: Result<Counted, Error>| {
            result
                .err()
                .map_or_else(String::new, |error| atomos_error::said(&error))
        };
        std::fs::create_dir_all(root.path().join("there")).expect("made");
        assert!(
            said(counted(&good, &checkout, &root.path().join("there")))
                .contains("holds something already")
        );
        assert!(
            said(counted(&good, root.path(), &root.path().join("a")))
                .contains("target/release/atomos is not there")
        );
        let failing_root = root.path().join("failing");
        std::fs::create_dir_all(&failing_root).expect("made");
        let failing = valgrind(&failing_root, "summary: 5", 1);
        assert!(said(counted(&failing, &checkout, &root.path().join("b"))).contains("failed"));
        let silent_root = root.path().join("silent");
        std::fs::create_dir_all(&silent_root).expect("made");
        let silent = valgrind(&silent_root, "events: Ir", 0);
        assert!(
            said(counted(&silent, &checkout, &root.path().join("c")))
                .contains("holds no `summary:` line")
        );
        assert_eq!(
            asked(&silent, &checkout, &root.path().join("d")).0,
            ExitCode::FAILURE
        );
        for (name, row) in [
            ("fraction", row("<= 1000.5")),
            ("shift", row("level")),
            ("other", row("<= 1000").replacen(ROW, "another-count", 1)),
        ] {
            let checkout = self::checkout(&root.path().join(name), &[row]);
            assert!(
                said(counted(
                    &good,
                    &checkout,
                    &root.path().join(name).join("into")
                ))
                .contains("holds no row validate-instructions-reference"),
                "{name}"
            );
        }
        assert!(
            said(
                bound(&root.path().join("nothing.tsv"), ROW).map(|bound| Counted {
                    count: 0,
                    bound,
                    accepted: None,
                })
            )
            .contains("could not be read")
        );
        // The grown reference not counted fails the gate, the reference's
        // verdict said before it: a table without either of its rows, and
        // a reference that lists no class of desks.
        for (name, table) in [
            ("many", vec![row("<= 5"), row_of(MACHINE_ROW, "<= 0")]),
            ("machine", vec![row("<= 5"), row_of(MANY_ROW, "<= 5")]),
        ] {
            let checkout = self::checkout(&root.path().join(name), &table);
            let (status, answered) = asked(&good, &checkout, &root.path().join(name).join("into"));
            assert_eq!(status, ExitCode::FAILURE, "{name}");
            let id = if name == "many" {
                MANY_ROW
            } else {
                MACHINE_ROW
            };
            assert!(
                answered.contains(&format!(
                    "many: not counted: reading {} failed: it holds no row {id} of a count gate of \
                     instructions, `<= <n>` a whole number\n",
                    checkout.join("ci/budgets.tsv").display()
                )),
                "{name}: {answered}"
            );
        }
        let desks = root.path().join("desks");
        let checkout = self::checkout(&desks, &rows("<= 5", "<= 5", "<= 0"));
        let listing = checkout.join(PROJECT).join("atomos.project.yaml");
        std::fs::write(&listing, "name: r\nmachines:\n  - name: gw\n").expect("written");
        let (status, answered) = asked(&good, &checkout, &desks.join("into"));
        assert_eq!(status, ExitCode::FAILURE);
        assert!(
            answered.starts_with(&format!(
                "atomos validate {PROJECT}: 5 instructions, within its bound of 5"
            )),
            "{answered}"
        );
        assert!(
            answered.contains(&format!(
                "many: not counted: {} is not grown by the desks the count of many machines \
                 adds: its `machines:` lists no machine `desk`\n",
                listing.display()
            )),
            "{answered}"
        );
        // Counting again mends nothing there: no command to count again.
        assert!(!answered.contains("recount:"), "{answered}");
    }

    /// Verifies: REQ-CI-6273. Technique: boundary -- the count of the
    /// grown reference at its bound and one past it, the reference's count
    /// and what a machine costs within theirs. Oracle: the row's own `<=
    /// <n>`, validate-instructions-many: the bench's status 0 at the bound
    /// and 1 one instruction above it, the row, both figures and the
    /// command that counts again said; and what a machine costs by hand,
    /// (9,000 - 1,000) / 64 = 125, (9,001 - 1,000) / 64 = 125, 1 left.
    #[test]
    fn a_validate_of_many_machines_counting_more_instructions_than_its_bound_fails_the_gate() {
        let root = tempfile::tempdir().expect("a directory");
        let checkout = checkout(root.path(), &rows("<= 1000", "<= 9000", "<= 125"));
        let reference = "events: Ir\\nsummary: 1000\\n";
        let at = valgrind_of_two(root.path(), (reference, "events: Ir\\nsummary: 9000\\n"), 0);
        let past = root.path().join("past");
        std::fs::create_dir_all(&past).expect("made");
        let past = valgrind_of_two(&past, (reference, "events: Ir\\nsummary: 9001\\n"), 0);
        let (status, answered) = asked(&at, &checkout, &root.path().join("at"));
        assert_eq!(status, ExitCode::SUCCESS, "{answered}");
        assert!(
            answered.contains(&format!(
                "many: 9000 instructions at 66 machines, within its bound of 9000 \
                 (ci/budgets.tsv, {MANY_ROW}); 125 a machine, within its bound of 125 \
                 (ci/budgets.tsv, {MACHINE_ROW})\n"
            )),
            "{answered}"
        );
        assert!(!answered.contains("recount:"), "{answered}");
        let (status, answered) = asked(&past, &checkout, &root.path().join("past/into"));
        assert_eq!(status, ExitCode::FAILURE);
        assert!(
            answered.contains(&format!(
                "within its bound of 1000 (ci/budgets.tsv, {ROW})\n"
            )),
            "{answered}"
        );
        assert!(
            answered.contains(&format!(
                "many: 9001 instructions at 66 machines, more than its bound of 9000 \
                 (ci/budgets.tsv, {MANY_ROW}); 125 a machine, within its bound of 125 \
                 (ci/budgets.tsv, {MACHINE_ROW})\n"
            )),
            "{answered}"
        );
        assert!(
            answered.ends_with(&format!(
                "recount: cargo xtask budget verify validate-instructions-reference --candidate \
                 {} --into <a directory not there yet>\n",
                checkout.display()
            )),
            "{answered}"
        );
    }

    /// Verifies: REQ-CI-6273. Technique: boundary -- what a machine
    /// costs at its bound and one past it, both counts within theirs; and
    /// the trade the row is for: the reference made cheaper by 900 and
    /// each machine dearer, both counts held by their rows still. Oracle:
    /// the row's own `<= <n>`, validate-instructions-a-machine, and the
    /// arithmetic by hand: (900,000 - 100,000) / 64 = 12,500; (899,200 -
    /// 99,100) / 64 = 12,501, 36 left -- the reference 900 below its bound
    /// and the grown count 800 below its own, each within twice the
    /// bench's margin (991 and 8,992).
    #[test]
    fn a_machine_costing_more_instructions_than_its_bound_fails_the_gate() {
        let root = tempfile::tempdir().expect("a directory");
        let asked_of = |name: &str, machine: &str, (reference, many): (u64, u64)| {
            let place = root.path().join(name);
            let checkout = checkout(&place, &rows("<= 100000", "<= 900000", machine));
            let valgrind = valgrind_of_two(
                &place,
                (
                    &format!("events: Ir\\nsummary: {reference}\\n"),
                    &format!("events: Ir\\nsummary: {many}\\n"),
                ),
                0,
            );
            asked(&valgrind, &checkout, &place.join("into"))
        };
        let (status, answered) = asked_of("at", "<= 12500", (100_000, 900_000));
        assert_eq!(status, ExitCode::SUCCESS, "{answered}");
        assert!(
            answered.contains(&format!(
                "; 12500 a machine, within its bound of 12500 (ci/budgets.tsv, {MACHINE_ROW})\n"
            )),
            "{answered}"
        );
        let (status, answered) = asked_of("past", "<= 12499", (100_000, 900_000));
        assert_eq!(status, ExitCode::FAILURE, "{answered}");
        assert!(
            answered.contains(&format!(
                "many: 900000 instructions at 66 machines, within its bound of 900000 \
                 (ci/budgets.tsv, {MANY_ROW}); 12500 a machine, more than its bound of 12499 \
                 (ci/budgets.tsv, {MACHINE_ROW})\nown: "
            )),
            "{answered}"
        );
        assert!(answered.contains("\nrecount: "), "{answered}");
        let (status, answered) = asked_of("trade", "<= 12500", (99_100, 899_200));
        assert_eq!(status, ExitCode::FAILURE, "{answered}");
        assert!(
            answered.starts_with(&format!(
                "atomos validate {PROJECT}: 99100 instructions, within its bound of 100000 \
                 (ci/budgets.tsv, {ROW})\n"
            )),
            "{answered}"
        );
        assert!(
            answered.contains(&format!(
                "many: 899200 instructions at 66 machines, within its bound of 900000 \
                 (ci/budgets.tsv, {MANY_ROW}); 12501 a machine, more than its bound of 12500 \
                 (ci/budgets.tsv, {MACHINE_ROW})\n"
            )),
            "{answered}"
        );
    }

    /// Technique: example-based, the repository's own table. Oracle: the
    /// three rows read as the count gates the bench judges, each bound a
    /// whole number of instructions, and the grown reference's bound above
    /// what 64 machines at a machine's bound cost beside the reference.
    #[test]
    fn the_repository_s_rows_are_counts_the_bench_can_judge() {
        let table = Path::new(concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/budgets.tsv"));
        let [reference, many, machine] =
            [ROW, MANY_ROW, MACHINE_ROW].map(|row| bound(table, row).expect(row));
        assert!(reference > 0 && machine > 0, "{reference} {machine}");
        assert!(many > machine * 64, "{many} {machine}");
        assert_eq!(summary("events: Ir\nsummary: 12\n"), Some(12));
        assert_eq!(summary("summary: twelve\n"), None);
    }

    /// A file of callgrind's, as it writes one for the count: its header
    /// with the count `summary`, then `body`.
    fn profiled(summary: u64, body: &str) -> String {
        format!(
            "# callgrind format\nversion: 1\ncreator: callgrind-3.24.0\npid: 4242\n\
             cmd:  /c/target/release/atomos validate /c/reference\npart: 1\n\n\
             desc: I1 cache: \ndesc: D1 cache: \ndesc: LL cache: \n\n\
             desc: Timerange: Basic block 0 - 99\ndesc: Trigger: Program termination\n\n\
             positions: line\nevents: Ir\nsummary: {summary}\n\n{body}\ntotals: {summary}\n"
        )
    }

    /// Objects, functions, calls and inclusive costs, every name
    /// compressed and used again by its number, as callgrind writes them.
    const PROFILE: &str = "\
ob=(1) /c/target/release/atomos
fl=(1) src/main.rs
fn=(1) atomos::main
1 100
+2 20
cob=(2) /usr/lib/x86_64-linux-gnu/libc.so.6
cfi=(2) ???
cfn=(2) __memcpy_avx_unaligned_erms
calls=3 0
* 900
cob=(2)
cfi=(2)
cfn=(3) __memmove_chk_avx_unaligned_erms
calls=1 0
* 310
cob=(3) /usr/lib/x86_64-linux-gnu/libjemalloc.so.2
cfi=(2)
cfn=(4) malloc
calls=2 0
-1 200
fn=(5) atomos::helper
fi=(3) src/inlined.rs
5 6
fe=(1)
+1 4
cfn=(1)
calls=1 1
* 130
cob=(3)
cfn=(6) free
calls=2 0
7 50

ob=(2)
fl=(2)
fn=(2)
0 1200
fn=(3)
0 10
cob=(4) /usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2
cfn=(7) memcpy
calls=5 0
0 40
ob=(3)
fn=(4)
0 150
fn=(6)
0 50
fn=(8) realloc
0 30
cob=(2)
cfn=(9) __memmove_avx_unaligned_erms
calls=1 0
0 20
ob=(4)
fn=(7)
0 40
fn=(10) _dl_relocate_object
0 5
cob=(2)
cfn=(11) memcpy@@GLIBC_2.14
calls=3 0
0 60
ob=(2)
fn=(11)
0 60
";

    /// Verifies: REQ-CI-6223. Technique: example-based, a file of every
    /// kind of line the bench's count holds. Oracle: hand-computed sums --
    /// each object's own instructions the cost lines after its `ob=` but
    /// the inclusive lines after a `calls=` (atomos 100 + 20 + 6 + 4; the
    /// C library 1,200 + 10 + 60; jemalloc 150 + 50 + 30; the loader
    /// 40 + 5), together the summary, 1,675; the calls of each function by
    /// its object, the caller's where no `cob=` names another
    /// (`atomos::main` called from `atomos::helper`).
    #[test]
    fn a_count_s_file_is_read_as_each_object_s_own_instructions_and_each_function_s_calls() {
        let read = read(&profiled(1675, PROFILE)).expect("read");
        let objects: Vec<(&str, u64)> = read
            .objects
            .iter()
            .map(|(object, instructions)| (object.as_str(), *instructions))
            .collect();
        assert_eq!(
            objects,
            [
                ("/c/target/release/atomos", 130),
                ("/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2", 45),
                ("/usr/lib/x86_64-linux-gnu/libc.so.6", 1270),
                ("/usr/lib/x86_64-linux-gnu/libjemalloc.so.2", 230),
            ]
        );
        let calls: Vec<(&str, &str, u64)> = read
            .calls
            .iter()
            .map(|((object, function), calls)| (object.as_str(), function.as_str(), *calls))
            .collect();
        assert_eq!(
            calls,
            [
                ("/c/target/release/atomos", "atomos::main", 1),
                (
                    "/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2",
                    "memcpy",
                    5
                ),
                (
                    "/usr/lib/x86_64-linux-gnu/libc.so.6",
                    "__memcpy_avx_unaligned_erms",
                    3
                ),
                (
                    "/usr/lib/x86_64-linux-gnu/libc.so.6",
                    "__memmove_avx_unaligned_erms",
                    1
                ),
                (
                    "/usr/lib/x86_64-linux-gnu/libc.so.6",
                    "__memmove_chk_avx_unaligned_erms",
                    1
                ),
                (
                    "/usr/lib/x86_64-linux-gnu/libc.so.6",
                    "memcpy@@GLIBC_2.14",
                    3
                ),
                ("/usr/lib/x86_64-linux-gnu/libjemalloc.so.2", "free", 2),
                ("/usr/lib/x86_64-linux-gnu/libjemalloc.so.2", "malloc", 2),
            ]
        );
        // The own part: memcpy's calls those of the C library's copy by
        // either name and of its checking variant, the resolver the loader
        // asks and the loader's own copy not among them; calloc never
        // called.
        let own = read
            .own(Path::new("/c/target/release/atomos"))
            .expect("its own part");
        assert_eq!(
            own,
            Own {
                atomos: 130,
                memcpy: 5,
                malloc: 2,
                calloc: 0,
                realloc: 0,
                free: 2,
            }
        );
        assert_eq!(
            own.said(),
            "own: atomos 130 instructions; memcpy 5 calls; malloc 2, calloc 0, realloc 0, \
             free 2 calls\n"
        );
    }

    /// Verifies: REQ-CI-6223. Technique: fault injection -- the program counted
    /// not among the objects, no call of memcpy, none of the allocator. Oracle:
    /// the brief's rule (countownpart): a part not there is refused with its
    /// reason, never read as nought.
    #[test]
    fn a_file_without_the_program_memcpy_or_the_allocator_is_refused_its_own_part() {
        let read = read(&profiled(1675, PROFILE)).expect("read");
        assert_eq!(
            read.own(Path::new("/other/target/release/atomos")),
            Err(Unread::Unprogrammed(PathBuf::from(
                "/other/target/release/atomos"
            )))
        );
        let atomos = Path::new("/c/target/release/atomos");
        // The resolvers and the loader's copy left: no copy of the C
        // library's.
        let uncopied = PROFILE
            .replace("__memcpy_avx", "__memset_avx")
            .replace("__memmove_avx", "__memset_avx2")
            .replace("__memmove_chk_avx", "__memset_chk_avx2");
        assert_eq!(
            super::read(&profiled(1675, &uncopied)).and_then(|read| read.own(atomos)),
            Err(Unread::Uncopied)
        );
        let unallocated = PROFILE.replace("libjemalloc.so.2", "libtcmalloc.so.4");
        assert_eq!(
            super::read(&profiled(1675, &unallocated)).and_then(|read| read.own(atomos)),
            Err(Unread::Unallocated)
        );
        assert!(
            Unread::Uncopied
                .to_string()
                .contains("a function of libc.so.6 named __memcpy_<variant> or")
        );
        assert_eq!(
            Unread::Unallocated.to_string(),
            "it names no call of malloc, calloc, realloc or free in libjemalloc.so.2"
        );
    }

    /// Verifies: REQ-CI-6223. Technique: fault injection, a line out of the
    /// format or its place each. Oracle: callgrind's format as the bench
    /// asks for it -- one event, `Ir`, by line, a callee's names followed
    /// by its `calls=` and that by its cost -- and CONTRIBUTING section 6,
    /// a refusal names its place: what does not read is refused at its
    /// line's start, a call the file ends inside at the call's first line.
    #[test]
    fn a_file_out_of_the_count_s_form_is_refused_at_its_line() {
        let head = "events: Ir\nsummary: 5\n";
        let named = "names nothing in callgrind's form of a name";
        let pending = "follows a callee's names and is not their `calls=`";
        let unformed = "is no line of callgrind's format";
        for (body, line, why) in [
            ("ob=\n", 3, named),
            ("ob=(x) a\n", 3, named),
            ("ob=(1 a\n", 3, named),
            ("ob=(1)a\n", 3, named),
            ("ob=(1) \n", 3, named),
            ("ob=(1)\n", 3, "names (1), which no line before it defines"),
            (
                "ob=(1) a\nob=(1) b\n",
                4,
                "defines (1) again as another name",
            ),
            (
                "ob=(1) a\n1 5\n",
                4,
                "is a cost before an `ob=` and an `fn=`",
            ),
            ("fn=a\n1 5\n", 4, "is a cost before an `ob=` and an `fn=`"),
            (
                "ob=a\nfn=b\n1 18446744073709551615\n1 1\n",
                6,
                "counts more than 2^64 - 1 instructions",
            ),
            (
                "ob=a\nfn=b\ncfn=c\ncalls=1 0\nfn=d\n",
                7,
                "follows a `calls=` and is not its cost line",
            ),
            ("ob=a\nfn=b\ncfn=c\nfn=d\n", 6, pending),
            ("ob=a\nfn=b\ncob=x\n1 5\n", 6, pending),
            (
                "ob=a\nfn=b\n1 5\ncfn=c\ncalls=1 0\n",
                6,
                "is a call the file ends before its `calls=` and its cost",
            ),
            (
                "ob=a\nfn=b\n1 5\ncob=x\n\n",
                6,
                "is a call the file ends before its `calls=` and its cost",
            ),
            (
                "ob=a\nfn=b\ncalls=1 0\n0 1\n",
                5,
                "is a `calls=` without its `cfn=`",
            ),
            ("cfn=c\ncalls=1 0\n0 1\n", 4, "is a call before any `ob=`"),
            ("ob=a\ncfn=c\ncalls=1\n", 5, "is no `calls=<count> <line>`"),
            (
                "ob=a\ncfn=c\ncalls=x 0\n",
                5,
                "is no `calls=<count> <line>`",
            ),
            (
                "ob=a\ncfn=c\ncalls=1 x\n",
                5,
                "is no `calls=<count> <line>`",
            ),
            (
                "ob=a\ncfn=c\ncalls=1 0 0\n",
                5,
                "is no `calls=<count> <line>`",
            ),
            (
                "ob=a\ncfn=c\ncalls=18446744073709551615 0\n0 1\ncfn=c\ncalls=1 0\n",
                8,
                "counts more than 2^64 - 1 calls",
            ),
            ("ob=a\nfn=b\n1 2 3\n", 5, unformed),
            ("ob=a\nfn=b\n1 +2\n", 5, unformed),
            ("jump=1 2\n", 3, unformed),
            (
                "ob=a\nfn=b\n1 5\nsummary: 6\n",
                6,
                "counts other than the file's first `summary:`",
            ),
            (
                "ob=a\nfn=b\n1 5\ntotals: 6\n",
                6,
                "counts other than the file's first `summary:`",
            ),
        ] {
            assert_eq!(
                read(&format!("{head}{body}")).map_err(|unread| unread.to_string()),
                Err(format!("its line {line}, column 1: {why}")),
                "{body}"
            );
        }
    }

    /// Verifies: REQ-CI-6223. Technique: example-based, a refusal in a
    /// file of lines ended by a carriage return and a line feed, and a
    /// file whose objects' own instructions miss its summary. Oracle:
    /// `atomos-text-location`'s place -- the line, its first column and
    /// the byte it begins at -- and the reader's rule that the objects'
    /// own instructions add up to the summary.
    #[test]
    fn a_refusal_names_its_line_s_first_byte_and_a_file_its_sums() {
        let named = "names nothing in callgrind's form of a name";
        assert_eq!(
            read("events: Ir\r\nsummary: 5\r\nob=\r\n"),
            Err(Unread::Refused(Refused {
                at: Location::new(3, 1, 24),
                why: Why::Malformed(named),
            }))
        );
        assert_eq!(
            read("events: Ir\nsummary: 5\nob=a\nfn=b\n1 4\n"),
            Err(Unread::Unbalanced {
                objects: 4,
                summary: 5,
            })
        );
    }

    /// Verifies: REQ-CI-6223. Technique: fault injection, a file of no
    /// count, of other events or of other positions; and example-based, a
    /// file of the form's other lines. Oracle: callgrind's format as the
    /// bench asks for it -- its summary, one event, `Ir`, by line -- and
    /// its specification: a name written out, a cost line without a count,
    /// a header line of a key in brackets.
    #[test]
    fn a_file_of_no_count_or_of_other_events_or_positions_is_refused() {
        for (text, refused) in [
            ("events: Ir\n", "it holds no `summary:` line of a count"),
            (
                "summary: 5\n",
                "it counts the events ``, where the bench asks callgrind for `Ir` alone",
            ),
            (
                "events: Ir Dr\nsummary: 5 1\n",
                "it holds no `summary:` line of a count",
            ),
            (
                "events: Ir Dr\nsummary: 5\n",
                "it counts the events `Ir Dr`, where the bench asks callgrind for `Ir` alone",
            ),
            (
                "positions: instr line\nevents: Ir\nsummary: 5\n",
                "its positions are `instr line`, where the bench asks callgrind for `line` alone",
            ),
        ] {
            assert_eq!(
                read(text).map_err(|unread| unread.to_string()),
                Err(refused.to_owned()),
                "{text}"
            );
        }
        // Written out, a name needs no number; a cost line of no count
        // counts none; `timeframe (BB):` is a header line; a `calls=`
        // ends with a space, as callgrind writes it.
        let read = read(
            "events: Ir\nsummary: 5\ntimeframe (BB): 9\nob=a\nfn=b\n+1\n-1 5\n\
             cfn=c\ncalls=2 0 \n0 7\n",
        )
        .expect("read");
        assert_eq!(read.objects, [("a".to_owned(), 5)].into());
        assert_eq!(read.calls, [(("a".to_owned(), "c".to_owned()), 2)].into());
    }

    /// A block of a file as the generator draws it: the object and
    /// function its cost lines are of, and its lines -- an own cost, and
    /// where drawn a call of a function of an object with its inclusive
    /// cost, which gives the call its count.
    type Block = (usize, usize, Vec<(u32, Option<(usize, usize, u32)>)>);

    /// A callgrind file of `drawn`, its names numbered where `compressed`
    /// and written out where not: the file, each object's own
    /// instructions and each function's calls, summed as they are written.
    fn written(drawn: &[Block], compressed: bool) -> (String, Profile) {
        let mut said = BTreeSet::new();
        let mut name = |key: &str, kind: &str, id: usize, name: &str| match (
            compressed,
            said.insert(format!("{kind}{id}")),
        ) {
            (false, _) => format!("{key}={name}\n"),
            (true, true) => format!("{key}=({id}) {name}\n"),
            (true, false) => format!("{key}=({id})\n"),
        };
        let object = |object: usize| format!("/lib/o{object}.so");
        let function = |object: usize, function: usize| format!("f{object}_{function}");
        let mut body = String::new();
        let mut expected = Profile::default();
        let mut total = 0_u64;
        let positions = ["1", "+2", "-1", "*"];
        for (block, (of, at, lines)) in drawn.iter().enumerate() {
            body += &name("ob", "o", *of, &object(*of));
            body += &name("fl", "l", block % 3, "src/lib.rs");
            body += &name("fn", "f", of * 4 + at, &function(*of, *at));
            expected.objects.entry(object(*of)).or_default();
            for (step, (own, call)) in lines.iter().enumerate() {
                let position = positions[step % positions.len()];
                // Every third line inlined from another file, and back.
                if step % 3 == 2 {
                    body += &name("fi", "l", 3, "src/inlined.rs");
                    writeln!(body, "{position} {own}").expect("a string takes it");
                    body += &name("fe", "l", block % 3, "src/lib.rs");
                } else {
                    writeln!(body, "{position} {own}").expect("a string takes it");
                }
                *expected.objects.entry(object(*of)).or_default() += u64::from(*own);
                total += u64::from(*own);
                if let Some((callee_of, callee_at, inclusive)) = call {
                    if callee_of != of {
                        body += &name("cob", "o", *callee_of, &object(*callee_of));
                        body += &name("cfi", "l", 4, "???");
                    }
                    let count = u64::from(*inclusive % 7 + 1);
                    body += &name(
                        "cfn",
                        "f",
                        callee_of * 4 + callee_at,
                        &function(*callee_of, *callee_at),
                    );
                    // As callgrind writes it: the target's line, a space,
                    // and the call's own line with its inclusive cost.
                    let target = positions[(step + 1) % positions.len()];
                    writeln!(body, "calls={count} {target} \n{position} {inclusive}")
                        .expect("a string takes it");
                    *expected
                        .calls
                        .entry((object(*callee_of), function(*callee_of, *callee_at)))
                        .or_default() += count;
                }
            }
        }
        (profiled(total, &body), expected)
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]

        /// Verifies: REQ-CI-6223. Technique: property. Oracle: relation.
        #[test]
        fn the_objects_own_instructions_add_up_to_the_count_s_summary(
            drawn in proptest::collection::vec(
                (
                    0..3_usize,
                    0..4_usize,
                    proptest::collection::vec(
                        (
                            any::<u32>(),
                            proptest::option::of((0..3_usize, 0..4_usize, any::<u32>())),
                        ),
                        1..8,
                    ),
                ),
                1..12,
            ),
            compressed in any::<bool>(),
        ) {
            // Technique: property over generated files, calls and their
            // inclusive lines among the costs. Oracle: the relation of
            // callgrind's format -- each cost line not after a `calls=`
            // its object's own, together the summary -- and the sums the
            // generator writes: a reader that took an inclusive line for
            // the caller's would count past the summary and refuse.
            let (text, expected) = written(&drawn, compressed);
            let total: u64 = drawn
                .iter()
                .flat_map(|(_, _, lines)| lines.iter().map(|(own, _)| u64::from(*own)))
                .sum();
            let read = read(&text);
            prop_assert_eq!(read.as_ref(), Ok(&expected));
            let summed = read.map(|read| read.objects.values().sum::<u64>());
            prop_assert_eq!(summed, Ok(total));
        }
    }

    /// Verifies: REQ-CI-6223. Technique: scenario -- the count asked of
    /// a checkout by the command, with a stand-in for Valgrind that writes
    /// a count's file naming the checkout's `atomos` as callgrind does, by
    /// the path its links resolve to; and asked of one whose stand-in
    /// writes a summary alone. Oracle: the brief's one fixed line beside
    /// the verdict, and the verdict the whole count's alone: a part not
    /// said is said so with its reason, and the status the same.
    #[test]
    fn the_count_says_its_own_part_beside_its_verdict() {
        let root = tempfile::tempdir().expect("a directory");
        let checkout = checkout(root.path(), &rows("<= 1680", "<= 1680", "<= 0"));
        let resolved =
            std::fs::canonicalize(checkout.join("target/release/atomos")).expect("resolved");
        let text = profiled(1675, PROFILE)
            .replace("/c/target/release/atomos", &resolved.display().to_string())
            .replace('\n', "\\n");
        let counting = valgrind(root.path(), &text, 0);
        let into = root.path().join("into");
        let (status, answered) = asked(&counting, &checkout, &into);
        assert_eq!(status, ExitCode::SUCCESS);
        assert_eq!(
            answered,
            format!(
                "atomos validate {PROJECT}: 1675 instructions, within its bound of 1680 \
                 (ci/budgets.tsv, {ROW})\n{own}many: 1675 instructions at 66 machines, within \
                 its bound of 1680 (ci/budgets.tsv, {MANY_ROW}); 0 a machine, within its bound \
                 of 0 (ci/budgets.tsv, {MACHINE_ROW})\n{own}peak: 1000 bytes held at once \
                 at 66 machines, within its bound of 1000 (ci/budgets.tsv, {PEAK_ROW})\n",
                own = "own: atomos 130 instructions; memcpy 5 calls; malloc 2, calloc 0, \
                       realloc 0, free 2 calls\n"
            )
        );
        // A file of a summary alone says no own part, and the verdict
        // stands.
        let summed = root.path().join("summed");
        std::fs::create_dir_all(&summed).expect("made");
        let summed = valgrind(&summed, "events: Ir\\nsummary: 1670\\n", 0);
        let alone = root.path().join("alone");
        assert_eq!(asked(&summed, &checkout, &alone).0, ExitCode::SUCCESS);
        let counted = Counted {
            count: 1670,
            bound: 1680,
            accepted: None,
        };
        assert_eq!(
            report(&counted, &checkout, &alone),
            format!(
                "{}own: not said: {} does not say the count's own part: its objects' own \
                 instructions add up to 0, where its summary says 1670\n",
                counted.said(),
                alone.join(FILE).display()
            )
        );
        // No file, and no program; and the other refusals' words.
        assert!(report(&counted, &checkout, root.path()).contains(&format!(
            "own: not said: {} could not be read",
            root.path().join(FILE).display()
        )));
        assert!(
            report(&counted, root.path(), &into)
                .contains("target/release/atomos could not be resolved")
        );
        assert_eq!(
            Unread::Unprogrammed(PathBuf::from("/a")).to_string(),
            "it names no object /a, the program counted"
        );
    }

    /// Verifies: REQ-CI-6228, REQ-CI-6273. Technique: example-based, two
    /// small counts each, and decision-table, every rule of whether both
    /// rows hold -- each figure within its bound and followed by it, no more
    /// than twice the bench's margin above it. Oracle: the arithmetic by
    /// hand -- the grown count less the reference's, shared by the 64 desks
    /// added, the remainder dropped: (9,000 - 1,000) / 64 = 125; (1,255 -
    /// 1,000) / 64 = 3, 63 left; (900 - 1,000) / 64, a machine that costs
    /// less, -1, followed by a bound of nothing; (1,320 - 1,000) / 64 = 5;
    /// (9,100 - 8,990) / 64 = 1, 46 left; (9,100 - 1,000) / 64 = 126, 36
    /// left.
    #[test]
    fn a_machine_costs_the_counts_difference_shared_by_the_machines_added() {
        let many = |count: u64, bound: u64, machine_bound: u64| Many {
            count,
            machines: 71,
            reference: 1000,
            added: atomos_synthetic::DESKS,
            bound,
            machine_bound,
            peak: 1000,
            peak_bound: 1000,
            accepted: None,
            machine_accepted: None,
        };
        assert_eq!(many(9000, 9000, 3).a_machine(), 125);
        assert_eq!(many(1255, 1255, 3).a_machine(), 3);
        assert_eq!(many(900, 900, 0).a_machine(), -1);
        assert_eq!(
            many(9000, 9000, 3).said(),
            format!(
                "many: 9000 instructions at 71 machines, within its bound of 9000 \
                 (ci/budgets.tsv, {MANY_ROW}); 125 a machine, more than its bound of 3 \
                 (ci/budgets.tsv, {MACHINE_ROW})\n"
            )
        );
        // Held where both figures are within their bounds and followed by
        // them, a machine that costs less than nothing among them; not
        // where a machine costs more than its bound, the count within its
        // own: (1,320 - 1,000) / 64 = 5.
        assert!(many(1255, 1255, 3).held() && many(900, 900, 0).held());
        assert!(!many(1320, 1320, 3).held() && !many(9000, 9000, 3).held());
        // A bound further above its figure than twice the margin: the
        // count's, a machine's, and a machine's of less than nothing, whose
        // row is to hold nothing.
        assert!(!many(1255, 1300, 3).held() && !many(1255, 1255, 4).held());
        assert!(!many(900, 900, 1).held());
        assert_eq!(
            many(900, 900, 1).said(),
            format!(
                "many: 900 instructions at 71 machines, within its bound of 900 \
                 (ci/budgets.tsv, {MANY_ROW}); -1 a machine, its bound of 1 more than twice the \
                 bench's margin of 5 in a thousand above it: the row is to hold `<= 0` \
                 (ci/budgets.tsv, {MACHINE_ROW})\n"
            )
        );
        // The count beyond its bound, what a machine costs within its own;
        // and both beyond theirs: (9,100 - 1,000) / 64 = 126, 36 left.
        let beyond = Many {
            reference: 8990,
            ..many(9100, 9000, 1)
        };
        assert_eq!(beyond.a_machine(), 1);
        assert!(!beyond.held());
        assert_eq!(many(9100, 9000, 3).a_machine(), 126);
        assert!(!many(9100, 9000, 3).held());
        // The peak beyond its bound, and its bound too far above it, each
        // fails what else holds; within it, said so.
        let held = many(1255, 1255, 3);
        assert!(held.held());
        assert!(
            !Many {
                peak: 1001,
                ..held.clone()
            }
            .held()
        );
        assert!(
            !Many {
                peak_bound: 1011,
                ..held.clone()
            }
            .held()
        );
        assert_eq!(
            held.peak_said(),
            format!(
                "peak: 1000 bytes held at once at 71 machines, within its bound of 1000 \
                 (ci/budgets.tsv, {PEAK_ROW})\n"
            )
        );
    }

    /// Verifies: REQ-CI-6228. Technique: scenario -- the count asked of a
    /// checkout whose reference lists a class of desks, with a stand-in
    /// for Valgrind that writes one count's file over the reference and
    /// another over the grown copy. Oracle: the brief's fixed lines --
    /// the reference's verdict and own part, then the grown count with
    /// its machines, the reference's two and the 64 desks, and what a
    /// machine costs by hand, (1,675 - 1,000) / 64 = 10, and its own part
    /// -- the copy grown as `atomos_synthetic::desks_added` grows the
    /// reference's file, and each figure's verdict by its own row.
    #[test]
    fn the_count_says_the_reference_grown_by_desks_beside_it() {
        let root = tempfile::tempdir().expect("a directory");
        let checkout = checkout(root.path(), &rows("<= 1000", "<= 1675", "<= 10"));
        let listing = LISTED;
        let file = checkout.join(PROJECT).join("atomos.project.yaml");
        let resolved =
            std::fs::canonicalize(checkout.join("target/release/atomos")).expect("resolved");
        let grown = profiled(1675, PROFILE)
            .replace("/c/target/release/atomos", &resolved.display().to_string())
            .replace('\n', "\\n");
        let valgrind = valgrind_of_two(root.path(), ("events: Ir\\nsummary: 1000\\n", &grown), 0);
        let into = root.path().join("into");
        let (status, answered) = asked(&valgrind, &checkout, &into);
        assert_eq!(status, ExitCode::SUCCESS);
        assert_eq!(
            answered,
            format!(
                "atomos validate {PROJECT}: 1000 instructions, within its bound of 1000 \
                 (ci/budgets.tsv, {ROW})\nown: not said: {} does not say the count's own \
                 part: its objects' own instructions add up to 0, where its summary says \
                 1000\nmany: 1675 instructions at 66 machines, within its bound of 1675 \
                 (ci/budgets.tsv, {MANY_ROW}); 10 a machine, within its bound of 10 \
                 (ci/budgets.tsv, {MACHINE_ROW})\nown: atomos 130 instructions; memcpy 5 \
                 calls; malloc 2, calloc 0, realloc 0, free 2 calls\npeak: 1000 bytes held \
                 at once at 66 machines, within its bound of 1000 (ci/budgets.tsv, \
                 {PEAK_ROW})\n",
                into.join(FILE).display()
            )
        );
        assert_eq!(
            std::fs::read_to_string(into.join(MANY).join("atomos.project.yaml")).ok(),
            atomos_synthetic::desks_added(listing, 64)
                .ok()
                .map(|grown| grown.text)
        );
        assert!(into.join(MANY_FILE).is_file());
        assert_eq!(
            std::fs::read_to_string(&file).expect("read"),
            listing,
            "the checkout's own file as it was"
        );
    }

    /// Verifies: REQ-CI-6135. Technique: partition, boundary -- a row at
    /// the count and twice the bench's margin above it, one instruction
    /// more; and a breaker, the reference's row left at 1,971 M over a
    /// count it lies 20 % above. Oracle: specification -- archreview-r139
    /// R139-12's rule and measurement 0492's margin of 0.5 %: the bound
    /// follows the count, and the bench says the figure the row is to
    /// hold.
    #[test]
    fn a_bound_further_above_its_count_than_twice_the_margin_fails_the_gate() {
        let root = tempfile::tempdir().expect("a directory");
        let counting = valgrind(root.path(), "events: Ir\\nsummary: 1000\\ntotals: 1000", 0);
        for (bound, status) in [(1010, ExitCode::SUCCESS), (1011, ExitCode::FAILURE)] {
            let at = root.path().join(bound.to_string());
            let checkout = checkout(&at, &rows(&format!("<= {bound}"), "<= 1005", "<= 0"));
            assert_eq!(
                asked(&counting, &checkout, &at.join("into")).0,
                status,
                "{bound}"
            );
        }
        let loose = Counted {
            count: 1000,
            bound: 1011,
            accepted: None,
        };
        assert!(!loose.held() && loose.loose());
        assert_eq!(loose.followed(), 1005);
        assert_eq!(
            loose.said(),
            format!(
                "atomos validate {PROJECT}: 1000 instructions, its bound of 1011 more than twice \
                 the bench's margin of 5 in a thousand above it: the row is to hold `<= 1005` \
                 (ci/budgets.tsv, {ROW})\n"
            )
        );
        let tight = Counted {
            count: 1000,
            bound: 1010,
            accepted: None,
        };
        assert!(tight.held() && !tight.loose());
        // The breaker: develop's count under the row as it stood.
        let left = Counted {
            count: 1_640_945_470,
            bound: 1_971_000_000,
            accepted: None,
        };
        assert!(!left.held());
        assert_eq!(left.followed(), 1_649_150_198);
    }

    /// Verifies: REQ-CI-6273. Technique: partition, boundary -- the grown
    /// reference's row and a machine's each at twice the bench's margin
    /// above its figure and one more, the other rows holding theirs; and
    /// the breakers, both rows as they were first written, over the counts
    /// of cut 8's closing tree (archreview-r184 R184-2 (b)). Oracle:
    /// specification -- archreview-r139 R139-12's rule, held by every row
    /// of the count alike: a bound further above its figure than twice the
    /// margin fails the gate, and the bench says the bound the row is to
    /// hold: 900,000 + 4,500 for the count, 12,500 + 63 for a machine.
    #[test]
    fn a_bound_of_many_machines_further_above_its_figure_than_twice_the_margin_fails_the_gate() {
        let root = tempfile::tempdir().expect("a directory");
        let reference = "events: Ir\\nsummary: 100000\\n";
        let cases = [
            ("many-at", ("<= 909000", "<= 12500"), ExitCode::SUCCESS),
            ("many-past", ("<= 909001", "<= 12500"), ExitCode::FAILURE),
            ("machine-at", ("<= 900000", "<= 12625"), ExitCode::SUCCESS),
            ("machine-past", ("<= 900000", "<= 12626"), ExitCode::FAILURE),
        ];
        let mut answers = Vec::new();
        for (name, (many, machine), status) in cases {
            let place = root.path().join(name);
            let checkout = checkout(&place, &rows("<= 100000", many, machine));
            let counting =
                valgrind_of_two(&place, (reference, "events: Ir\\nsummary: 900000\\n"), 0);
            let (came, answered) = asked(&counting, &checkout, &place.join("into"));
            assert_eq!(came, status, "{name}: {answered}");
            answers.push(answered);
        }
        assert!(
            answers[1].contains(&format!(
                "many: 900000 instructions at 66 machines, its bound of 909001 more than twice \
                 the bench's margin of 5 in a thousand above it: the row is to hold `<= 904500` \
                 (ci/budgets.tsv, {MANY_ROW}); 12500 a machine, within its bound of 12500"
            )),
            "{}",
            answers[1]
        );
        assert!(answers[3].contains(&format!(
            "; 12500 a machine, its bound of 12626 more than twice the bench's margin of 5 in a \
             thousand above it: the row is to hold `<= 12563` (ci/budgets.tsv, {MACHINE_ROW})\n"
        )));
        // The breakers: the rows as first written, on cut 7's counts, over
        // what cut 8's closing tree counts -- 3,999,830,269 instructions at
        // 71 machines, 45,276,483 a machine.
        let (count, a_machine) = (3_999_830_269_u64, 45_276_483_u64);
        let first = Many {
            count,
            machines: 71,
            reference: 1_102_135_318,
            added: atomos_synthetic::DESKS,
            bound: 8_365_000_000,
            machine_bound: 105_350_000,
            peak: 61_191_710,
            peak_bound: 61_497_669,
            accepted: None,
            machine_accepted: None,
        };
        assert_eq!(first.a_machine(), i128::from(a_machine));
        assert!(!first.held());
        assert!(
            !Many {
                bound: 4_019_829_421,
                ..first.clone()
            }
            .held()
        );
        assert!(
            Many {
                bound: 4_019_829_421,
                machine_bound: 45_502_866,
                ..first
            }
            .held()
        );
        assert_eq!(
            (followed(count), followed(a_machine)),
            (4_019_829_421, 45_502_866)
        );
    }

    /// Verifies: REQ-CI-6135, REQ-CI-6273. Technique: boundary, scenario.
    /// Oracle: specification.
    #[test]
    fn a_candidate_counting_more_instructions_than_its_row_allows_fails_the_bench() {
        // Technique: boundary value, the candidate's count of `atomos
        // validate`'s instructions at its row's bound and one past it, every
        // scenario asked. Oracle: the row's `<= <n>` -- one past it fails the
        // bench as a scenario slower does, status 1; at it, the status the
        // scenarios give, 4 (decision 0424 point 4), as the examples but the
        // lobby are missing -- and callgrind's file kept in the run's
        // directory; beside the verdict the count's own part, which the
        // stand-in's file of a summary alone does not say, said so with its
        // reason (REQ-CI-6223). And the reference grown by desks counted beside
        // it, its count and what a machine costs held to their own rows as the
        // reference's count is (the bench's tests' `COUNTED`): one past either
        // row's bound fails the bench in turn -- the grown count one past its
        // own, a machine (1,640,001 - 1,000,000) / 64 = 10,000 within its
        // bound; and the trade the machine's row is for, the reference made
        // cheaper by 4,900 and each machine dearer, (1,640,000 - 995,100) / 64
        // = 10,076, both counts held by their rows still (4,900 within 9,951,
        // twice the bench's margin) -- and a grown reference not counted, its
        // reference listing no desk, fails it as a candidate's run that failed.
        let root = tempfile::tempdir().expect("a directory");
        let planted = bench::machine(root.path(), "one", "1000000000", bench::Kept::Once);
        let table = planted.join(atomos_conformance::budgets::LIST);
        let [bound, many, machine_bound] = [super::ROW, super::MANY_ROW, super::MACHINE_ROW]
            .map(|row| super::bound(&table, row).expect("the row's bound"));
        assert_eq!([bound, many, machine_bound], [1_000_000, 1_640_000, 10_000]);
        for (name, counts, expected) in [
            ("at", (bound, many), crate::task::INCOMPLETE),
            ("past", (bound + 1, many), 1),
            ("many", (bound, many + 1), 1),
            ("machine", (995_100, many), 1),
        ] {
            let into = root.path().join(name);
            let (status, _, said) =
                bench::benched_counting(&bench::asked(&into, (&planted, &planted), &[]), counts);
            assert_eq!(status, expected, "{name}");
            let (count, grown) = counts;
            assert!(
                said.contains(&format!(
                    "many: {grown} instructions at 65 machines, {} {many} (ci/budgets.tsv, {})",
                    if grown > many {
                        "more than its bound of"
                    } else {
                        "within its bound of"
                    },
                    super::MANY_ROW
                )),
                "{name}: {said}"
            );
            assert_eq!(
                std::fs::read_to_string(into.join("into/instructions").join(super::MANY_FILE)).ok(),
                Some(format!("summary: {grown}\n")),
                "{name}"
            );
            let kept = into.join("into/instructions/callgrind.out");
            assert_eq!(
                std::fs::read_to_string(&kept).expect("kept"),
                format!("summary: {count}\n"),
                "{name}"
            );
            assert!(
                said.contains(&format!(
                    "own: not said: {} does not say the count's own part: it counts the events \
                     ``, where the bench asks callgrind for `Ir` alone",
                    kept.display()
                )),
                "{name}: {said}"
            );
            assert_eq!(
                said.contains(&format!(
                    "; 10076 a machine, more than its bound of {machine_bound} (ci/budgets.tsv, {})",
                    super::MACHINE_ROW
                )),
                name == "machine",
                "{name}: {said}"
            );
        }
        let listing = planted.join(super::PROJECT).join("atomos.project.yaml");
        std::fs::write(&listing, "name: reference\n").expect("written");
        let into = root.path().join("uncounted");
        let (status, _, said) = bench::benched_counting(
            &bench::asked(&into, (&planted, &planted), &[]),
            (bound, many),
        );
        assert_eq!(status, 1, "{said}");
        assert!(
            said.contains(&format!(
                "many: not counted: {} is not grown by the desks",
                listing.display()
            )),
            "{said}"
        );
    }
}
