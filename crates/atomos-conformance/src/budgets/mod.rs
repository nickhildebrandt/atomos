// SPDX-License-Identifier: Apache-2.0

//! The budgets of atomos: `ci/budgets.tsv`, the one table of them
//! (decision 0279 section 4; CONTRIBUTING §5d rule 45, rules C-BUDGETS-1,
//! C-BUDGETS-2 and C-BUDGETS-3; STD-PERF-03).
//!
//! A budget is a measured quantity held to a bound. Each row of the table
//! says what is measured, in which unit, over what, by which of rule 45's
//! four classes it is judged, its bound, the noise its verdict allows for,
//! the instrument that measures it, the measurement record that set it, the
//! rule it holds, the test that proves its gate can fail, and why it stands:
//!
//! | Class | Admitted units | Bound | What it does |
//! | --- | --- | --- | --- |
//! | `count-gate` | a count: steps, bytes, packages, components, instructions, ... | `= n`, `<= n`, `level`; `+n %` against the base where callgrind counts it | fails |
//! | `cpu-gate` | processor seconds, an exponent of processor time | `<= n`, `level` | fails |
//! | `ab-regression` | processor or wall seconds, the version before against the candidate | `+n %` | fails beyond its shift |
//! | `measurement` | any, the wall clock among them | `-` | recorded, never a gate |
//!
//! The table is read once, here ([`read`]), by this module's rules and by
//! the programs that judge against it: the bench reads each scenario's
//! shifts, its processor time's and its wall time's (`atomos_ci::bench`),
//! the CI's driver stage 1's bound (`atomos_ci::times`), the `budgets`
//! stage of stage 3 the tests of the absolute budgets
//! (`atomos_ci::budgets`): the rows whose instrument is the one judgement
//! of an absolute budget ([`ABSOLUTE`]), each scoped to its test
//! ([`Tested`]), which C-BUDGETS-3 (`crate::testing`) holds to the code --
//! and the `counts` stage the counted scenarios (`atomos_ci::counts`): the
//! count gates callgrind counts ([`Instrument::Callgrind`]), each scoped to
//! the test that is its scenario and held to a shift against the base's
//! count of the same scenario, built and counted in the same run.
//!
//! - **C-BUDGETS-1** (`ROWS`), over the tree: every row of the table's
//!   form, its unit one its class admits -- a wall-clock unit in a gate is
//!   rule 45's breach --, its measurement a record of `docs/measurements/`,
//!   its instrument and its breaker there in the tree, each id once, and
//!   every scenario of the bench with one row of its processor time's
//!   shift and one of its wall time's; a counted scenario's test program
//!   there in the tree, its test defined in it, each file its row names as
//!   its `inputs:` there, and every path its test function names in a
//!   string literal among them ([`test_item`]).
//! - **C-BUDGETS-2** (`BASE`), over a change: a bound looser than the
//!   base's, a gate made a measurement and a budget dropped while what it
//!   measures stands each need their justification -- for a count, the
//!   reason the change cites in the row; for processor time, the owner's
//!   grant, a question settled on the base; for wall time, a measurement
//!   record the change brings. A shift the bench is to accept for one
//!   release beside the row's own is `accepted: +<n> % for <commit>`, the
//!   bench's base named in full -- `main`'s, or the one `ci/bench-base.tsv`
//!   pins ([`crate::bench_base`]) -- and takes the same justification; the
//!   bench uses it for that base alone and refuses it once the base has
//!   moved on. A counted scenario's shift is `accepted: +<n> %`, no commit
//!   named, and takes the same justification: it holds for the change that
//!   writes it, while the base's row lacks it, and the `counts` stage says
//!   it spent once it has landed. A gate is retired by making it a
//!   measurement, with its
//!   justification, before its row goes.
//!
//! The table is data (CONTRIBUTING §10, C-LISTS-1): a row states a bound,
//! no breach; the lists' rules hold its form and its grants as every
//! list's.

mod cases;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use syn::visit::Visit;

use crate::lists::questions::{is_question, questions};
use crate::{Change, ChangeRule, Class, Compared, Finding, Reach, Reads, Rule, Set, Tree, syntax};

/// The id of the rule over the table's rows.
const ROWS_ID: &str = "C-BUDGETS-1";

/// The id of the rule over a change against its base.
const BASE_ID: &str = "C-BUDGETS-2";

/// The table.
pub const LIST: &str = "ci/budgets.tsv";

/// The measurement records, `<nnnn>-<name>.md` each.
const MEASUREMENTS: &str = "docs/measurements/";

/// The bench's scenarios, by their names.
const SCENARIOS: &str = "crates/atomos-ci/src/bench/scenario.rs";

/// Where an instrument and a breaker are: the workspace's crates.
const CRATES: &str = "crates/";

/// The owner's questions, whose settled answers are the owner's grants.
const QUESTIONS: &str = crate::lists::QUESTIONS;

/// The columns of the table, in their order, as its `# columns:` line
/// declares them.
pub const COLUMNS: [&str; 15] = [
    "id",
    "quantity",
    "unit",
    "scope",
    "class",
    "bound",
    "noise",
    "instrument",
    "measurement",
    "rule",
    "breaker",
    "[accepted:]",
    "[follows:]",
    "[inputs:]",
    "why",
];

/// The kinds of thing a budget is over, each the first word of its scope,
/// `<kind>:<name>`.
pub const SCOPES: [&str; 8] = [
    "crate", "program", "app", "image", "project", "scenario", "stage", "test",
];

/// Rule 45's classes: how a budget is judged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Gate {
    /// A count held exactly, at most, or at the judge's moving level: it
    /// fails.
    Count,
    /// Processor time held at most or at the judge's moving level: it
    /// fails.
    Processor,
    /// The version before against the candidate, in turn on one machine:
    /// it fails beyond its shift.
    Regression,
    /// A wait on the wall clock, recorded on a quiet machine, never a gate.
    Measurement,
}

impl Gate {
    /// Every class, in the order rule 45 names them.
    pub const ALL: [Self; 4] = [
        Self::Count,
        Self::Processor,
        Self::Regression,
        Self::Measurement,
    ];

    /// The word the table writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Count => "count-gate",
            Self::Processor => "cpu-gate",
            Self::Regression => "ab-regression",
            Self::Measurement => "measurement",
        }
    }

    /// The class the table's `word` writes, where it is one.
    #[must_use]
    pub fn written(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|gate| gate.word() == word)
    }

    /// Whether a budget of the class fails a gate.
    #[must_use]
    pub fn gates(self) -> bool {
        self != Self::Measurement
    }
}

/// What a budget is counted in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Unit {
    /// Steps of a build's plan.
    Steps,
    /// Bytes.
    Bytes,
    /// Packages.
    Packages,
    /// Components of an image: what it is composed of, as its build's
    /// record names them -- Debian's packages and what atomos laid itself.
    Components,
    /// Frames.
    Frames,
    /// System calls.
    Calls,
    /// Files, as a build fetches them.
    Files,
    /// Entries of a store, as its collection counts them.
    Entries,
    /// Seconds of the processor, user and system.
    ProcessorSeconds,
    /// Seconds of the wall clock.
    WallSeconds,
    /// The exponent of a power law fitted to a quantity over a scale.
    Exponent,
    /// Instructions a program executes, as Valgrind's callgrind counts
    /// them (Ir): the work itself, the same on every machine.
    Instructions,
    /// Allocations a program makes on its heap, as valgrind's dhat counts
    /// them.
    Allocations,
}

impl Unit {
    /// Every unit.
    pub const ALL: [Self; 13] = [
        Self::Steps,
        Self::Bytes,
        Self::Packages,
        Self::Components,
        Self::Frames,
        Self::Calls,
        Self::Files,
        Self::Entries,
        Self::ProcessorSeconds,
        Self::WallSeconds,
        Self::Exponent,
        Self::Instructions,
        Self::Allocations,
    ];

    /// The word the table writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Steps => "steps",
            Self::Bytes => "bytes",
            Self::Packages => "packages",
            Self::Components => "components",
            Self::Frames => "frames",
            Self::Calls => "calls",
            Self::Files => "files",
            Self::Entries => "entries",
            Self::ProcessorSeconds => "processor-seconds",
            Self::WallSeconds => "wall-seconds",
            Self::Exponent => "exponent",
            Self::Instructions => "instructions",
            Self::Allocations => "allocations",
        }
    }

    /// The unit the table's `word` writes, where it is one.
    #[must_use]
    pub fn written(word: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|unit| unit.word() == word)
    }

    /// Whether `gate` admits the unit (rule 45): a count gate counts, a
    /// processor gate reads the processor, an A/B regression compares
    /// times, and a measurement records anything.
    #[must_use]
    pub fn admitted_by(self, gate: Gate) -> bool {
        match gate {
            Gate::Count => !matches!(self, Self::ProcessorSeconds | Self::WallSeconds),
            Gate::Processor => matches!(self, Self::ProcessorSeconds | Self::Exponent),
            Gate::Regression => matches!(self, Self::ProcessorSeconds | Self::WallSeconds),
            Gate::Measurement => true,
        }
    }
}

/// A number as the table writes it, `230` or `0.75`: held in thousandths,
/// so that two bounds compare exactly.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Amount(u64);

impl Amount {
    /// The number `text` writes: digits, and at most three more after a
    /// point.
    #[must_use]
    pub fn written(text: &str) -> Option<Self> {
        let (whole, fraction) = text.split_once('.').unwrap_or((text, ""));
        let digits = |part: &str| part.bytes().all(|byte| byte.is_ascii_digit());
        if whole.is_empty()
            || !digits(whole)
            || !digits(fraction)
            || fraction.len() > 3
            || (text.contains('.') && fraction.is_empty())
        {
            return None;
        }
        let fraction: u64 = format!("{fraction:0<3}").parse().ok()?;
        whole
            .parse::<u64>()
            .ok()?
            .checked_mul(1000)?
            .checked_add(fraction)
            .map(Self)
    }

    /// The number in thousandths of its unit.
    #[must_use]
    pub fn thousandths(self) -> u64 {
        self.0
    }
}

impl fmt::Display for Amount {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let (whole, fraction) = (self.0 / 1000, self.0 % 1000);
        if fraction == 0 {
            write!(formatter, "{whole}")
        } else {
            let fraction = format!("{fraction:03}");
            write!(formatter, "{whole}.{}", fraction.trim_end_matches('0'))
        }
    }
}

/// What a budget's quantity is held to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Bound {
    /// Exactly the number: `= 0`.
    Exactly(Amount),
    /// At most the number: `<= 230`.
    AtMost(Amount),
    /// The judge's moving level of the machine's own history
    /// (`atomos_ci::judge`): `level`.
    Level,
    /// A shift of the candidate against the version before, in per cent:
    /// for a regression, beyond which the whole confidence interval lies,
    /// `+3 %`; for a count callgrind counts, beyond which the candidate's
    /// exact count lies above the base's, `+1 %`, or `+0 %` where none may
    /// grow.
    Shift(Amount),
    /// No bound: a measurement, recorded: `-`.
    Recorded,
}

impl Bound {
    /// The bound `text` writes.
    #[must_use]
    pub fn written(text: &str) -> Option<Self> {
        match text {
            "-" => Some(Self::Recorded),
            "level" => Some(Self::Level),
            _ => {
                if let Some(number) = text.strip_prefix("<= ") {
                    Amount::written(number).map(Self::AtMost)
                } else if let Some(number) = text.strip_prefix("= ") {
                    Amount::written(number).map(Self::Exactly)
                } else {
                    text.strip_prefix('+')
                        .and_then(|rest| rest.strip_suffix(" %"))
                        .and_then(Amount::written)
                        .map(Self::Shift)
                }
            }
        }
    }

    /// Whether `gate` admits the bound: a gate a bound of its kind, a
    /// measurement none. A count's shift against its base, `+0 %` among
    /// them, is callgrind's alone ([`Instrument::Callgrind`]); a
    /// regression's shift is more than nought, as no interval lies wholly
    /// beyond nought.
    #[must_use]
    pub fn admitted_by(self, gate: Gate) -> bool {
        match gate {
            Gate::Count => matches!(
                self,
                Self::Exactly(_) | Self::AtMost(_) | Self::Level | Self::Shift(_)
            ),
            Gate::Processor => matches!(self, Self::AtMost(_) | Self::Level),
            Gate::Regression => matches!(self, Self::Shift(shift) if shift.0 > 0),
            Gate::Measurement => self == Self::Recorded,
        }
    }

    /// The shift in thousandths of a per cent, `1000` for `+1 %`: what a
    /// counted scenario is held to; none where the bound is no shift.
    #[must_use]
    pub fn shift_thousandths(self) -> Option<u64> {
        match self {
            Self::Shift(amount) => Some(amount.thousandths()),
            _ => None,
        }
    }

    /// The shift as a fraction of the version before's time, `0.03` for
    /// `+3 %`: the least change an A/B regression's verdict counts.
    #[must_use]
    pub fn shift(self) -> Option<f64> {
        match self {
            Self::Shift(per_cent) => u32::try_from(per_cent.0)
                .ok()
                .map(|thousandths| f64::from(thousandths) / 100_000.0),
            Self::Exactly(_) | Self::AtMost(_) | Self::Level | Self::Recorded => None,
        }
    }

    /// Whether the bound admits more than `before` did, as gates of the
    /// same class: a larger number, an exact bound made a ceiling of it or
    /// above, or a change of the bound's kind that no order compares -- the
    /// moving level made a fixed bound, or a fixed one the moving level.
    #[must_use]
    pub fn looser_than(self, before: Self) -> bool {
        match (before, self) {
            (Self::Exactly(was) | Self::AtMost(was), Self::Exactly(now))
            | (Self::AtMost(was), Self::AtMost(now))
            | (Self::Shift(was), Self::Shift(now)) => now > was,
            (Self::Exactly(was), Self::AtMost(now)) => now > was || (now == was && was.0 > 0),
            (Self::Level, Self::Level) | (Self::Recorded, Self::Recorded) => false,
            _ => true,
        }
    }
}

impl fmt::Display for Bound {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Exactly(amount) => write!(formatter, "= {amount}"),
            Self::AtMost(amount) => write!(formatter, "<= {amount}"),
            Self::Level => formatter.write_str("level"),
            Self::Shift(amount) => write!(formatter, "+{amount} %"),
            Self::Recorded => formatter.write_str("-"),
        }
    }
}

/// A function of a file of the workspace's crates, as the table names an
/// instrument or a breaker: `crates/<crate>/<path>.rs::<function>`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Place {
    /// The file, from the repository's root.
    pub path: String,
    /// The function, by its name.
    pub function: String,
}

impl Place {
    /// The place `text` writes.
    #[must_use]
    pub fn written(text: &str) -> Option<Self> {
        let (path, function) = text.rsplit_once("::")?;
        (path.starts_with(CRATES)
            && std::path::Path::new(path)
                .extension()
                .is_some_and(|extension| extension == "rs")
            && !function.is_empty()
            && function
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_'))
        .then(|| Self {
            path: path.to_owned(),
            function: function.to_owned(),
        })
    }
}

impl fmt::Display for Place {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(formatter, "{}::{}", self.path, self.function)
    }
}

/// What measures a budget.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Instrument {
    /// A scenario of the bench, `cargo xtask scenario verify --scenario <name>`:
    /// `bench:<name>`.
    Bench(String),
    /// valgrind's callgrind, and its dhat where the unit is allocations or
    /// bytes, counting the test the row's scope names, once on the
    /// candidate and once on its base, in the `counts` stage
    /// (`atomos_ci::counts`): `callgrind`.
    Callgrind,
    /// A function of the workspace's crates that measures and judges it:
    /// a test, or the driver's code.
    Code(Place),
}

impl Instrument {
    /// The instrument `text` writes.
    #[must_use]
    pub fn written(text: &str) -> Option<Self> {
        if text == CALLGRIND {
            return Some(Self::Callgrind);
        }
        match text.strip_prefix("bench:") {
            Some(scenario) => (!scenario.is_empty()
                && scenario.bytes().all(|byte| {
                    byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-'
                }))
            .then(|| Self::Bench(scenario.to_owned())),
            None => Place::written(text).map(Self::Code),
        }
    }

    /// Whether the instrument measures what `other` does: the same, or the
    /// same function of the same file of the same crate, the crate at
    /// another place ([`crate::domains::in_crate`], roadmap M3.82) -- a
    /// move that changes nothing measured. A crate renamed is another
    /// crate's folder: its instruments are others, and say so.
    #[must_use]
    pub fn measures_as(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Code(one), Self::Code(another)) => {
                one.function == another.function
                    && match (
                        crate::domains::in_crate(&one.path),
                        crate::domains::in_crate(&another.path),
                    ) {
                        (Some(one), Some(another)) => {
                            one.folder == another.folder && one.within == another.within
                        }
                        _ => one.path == another.path,
                    }
            }
            _ => self == other,
        }
    }
}

impl fmt::Display for Instrument {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Bench(scenario) => write!(formatter, "bench:{scenario}"),
            Self::Callgrind => formatter.write_str(CALLGRIND),
            Self::Code(place) => place.fmt(formatter),
        }
    }
}

/// A row of the table.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Budget {
    /// Its line in the table, from one.
    pub line: usize,
    /// Its id, unique in the table: lower-case words joined by `-`.
    pub id: String,
    /// What is measured, as a sentence.
    pub quantity: String,
    /// What it is counted in.
    pub unit: Unit,
    /// What it is over, `<kind>:<name>`, the kind one of [`SCOPES`].
    pub scope: String,
    /// How it is judged.
    pub gate: Gate,
    /// What it is held to.
    pub bound: Bound,
    /// The noise its verdict allows for, as a sentence.
    pub noise: String,
    /// What measures it.
    pub instrument: Instrument,
    /// The measurement record that set it, by its number: `0220`.
    pub measurement: String,
    /// The rule or standard it holds, by its id: `STD-BUILD-09`.
    pub rule: String,
    /// The test that proves its gate can fail; none for a measurement.
    pub breaker: Option<Place>,
    /// A looser shift accepted beside the row's own bound, which stands:
    /// the bench's for one release; a counted scenario's for the change
    /// that brings it, while the base's row lacks it.
    pub accepted: Option<Accepted>,
    /// Whether the count follows from the configuration it is of -- the
    /// packages an image installs, the steps a project plans --, and so
    /// grows with a reason the change cites: `follows: configuration`.
    /// A count that does not, an invariant of atomos's own, loosens only by
    /// the owner's grant.
    pub follows: bool,
    /// The files and directories a counted scenario's test reads, from the
    /// repository's root: `inputs: examples/ci`, a part of its key.
    pub inputs: Vec<String>,
    /// The owner's grant it cites: `Q-<n>`.
    pub granted: Option<String>,
    /// Why it stands.
    pub why: String,
}

/// A looser shift accepted beside the row's own: the bench's against one
/// release, `accepted: +10 % for <commit>`; a counted scenario's for the
/// change that writes it, `accepted: +3 %`, held while the base's row
/// lacks it and spent once it has landed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Accepted {
    /// The shift, looser than the row's own.
    pub shift: Bound,
    /// The commit of the bench's base it is accepted for, in full:
    /// `main`'s, or the one `ci/bench-base.tsv` pins; none for a counted
    /// scenario, whose base is the change's.
    pub base: Option<String>,
}

/// The word of the instrument that counts a scenario exactly
/// ([`Instrument::Callgrind`]).
pub const CALLGRIND: &str = "callgrind";

/// The units callgrind's rows count: instructions by callgrind itself,
/// system calls as valgrind traces them, allocations and their bytes by
/// dhat.
pub const COUNTED_UNITS: [Unit; 4] = [
    Unit::Instructions,
    Unit::Calls,
    Unit::Allocations,
    Unit::Bytes,
];

/// The instrument of every absolute budget: the one judgement of
/// `atomos_testkit::budget::Absolute` (§5d rule 45), which holds the code's
/// cost to a number of processor time on the runs alone on their core. A
/// row it measures is an absolute budget's, its scope the test that judges
/// it ([`Tested`]).
pub const ABSOLUTE: &str = "crates/atomos-testkit/src/budget/mod.rs::judged_where";

impl Budget {
    /// Whether the budget is an absolute one: measured by [`ABSOLUTE`].
    #[must_use]
    pub fn is_absolute(&self) -> bool {
        matches!(&self.instrument, Instrument::Code(place) if place.to_string() == ABSOLUTE)
    }

    /// Whether the budget is a counted scenario's: a count gate callgrind
    /// counts ([`Instrument::Callgrind`]), scoped to its test.
    #[must_use]
    pub fn is_counted(&self) -> bool {
        self.instrument == Instrument::Callgrind
    }
}

/// The test an absolute budget's row names by its scope,
/// `test:<crate>/<target>/<test>`: the test the `budgets` stage of stage 3
/// runs on a machine reserved for it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Tested {
    /// Its crate.
    pub krate: String,
    /// Its target as cargo names it, `<kind>/<name>`: `test/<name>` or
    /// `lib/<name>`.
    pub target: String,
    /// The test, as its program lists it.
    pub test: String,
}

impl Tested {
    /// The test the scope `scope` names: `test:`, then the crate, the
    /// target's kind and its name, and the test, a `/` between each, none
    /// empty and no `/` in the test; none where it is not of that form.
    #[must_use]
    pub fn written(scope: &str) -> Option<Self> {
        let mut parts = scope.strip_prefix("test:")?.splitn(4, '/');
        let (krate, kind, name, test) =
            (parts.next()?, parts.next()?, parts.next()?, parts.next()?);
        ([krate, kind, name, test]
            .iter()
            .all(|part| !part.is_empty())
            && !test.contains('/'))
        .then(|| Self {
            krate: krate.to_owned(),
            target: format!("{kind}/{name}"),
            test: test.to_owned(),
        })
    }

    /// The scope that names the test, as an absolute budget's row writes
    /// it and [`Tested::written`] reads it back:
    /// `test:<crate>/<target>/<test>`.
    #[must_use]
    pub fn scope(&self) -> String {
        format!("test:{}/{}/{}", self.krate, self.target, self.test)
    }

    /// The files, from the repository's root, cargo may build its test
    /// program from, in the order it looks: `crates/<crate>/tests/<name>.rs`
    /// and `crates/<crate>/tests/<name>/main.rs`; none for a library's
    /// target, whose tests lie in its modules.
    #[must_use]
    pub fn files(&self) -> Vec<String> {
        self.target
            .strip_prefix("test/")
            .map_or_else(Vec::new, |name| {
                let tests = format!("{CRATES}{}/tests", self.krate);
                vec![
                    format!("{tests}/{name}.rs"),
                    format!("{tests}/{name}/main.rs"),
                ]
            })
    }
}

/// A counted scenario's test as its file writes it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TestItem {
    /// Its signature and body as their tokens say them: its comments and
    /// attributes left out, so that only what it does moves it.
    pub text: String,
    /// Every string literal in them, a macro's too, in their order.
    pub literals: Vec<String>,
}

/// The test `test` -- a path `a::b` through the file's inline modules --
/// of the file at `path` holding `bytes`, read as the rules read Rust;
/// none where the file is no Rust they read or defines no such function.
#[must_use]
pub fn test_item(path: &str, bytes: &[u8], test: &str) -> Option<TestItem> {
    let file = syntax::read(path, bytes, ROWS_ID).ok()?;
    let mut modules: Vec<&str> = test.split("::").collect();
    let name = modules.pop()?;
    let mut items: &[syn::Item] = &file.items;
    for module in modules {
        items = items.iter().find_map(|item| match item {
            syn::Item::Mod(inner) if inner.ident == module => {
                inner.content.as_ref().map(|(_, items)| items.as_slice())
            }
            _ => None,
        })?;
    }
    let function = items.iter().find_map(|item| match item {
        syn::Item::Fn(function) if function.sig.ident == name => Some(function),
        _ => None,
    })?;
    let start = function.sig.fn_token.span.byte_range().start;
    let end = function.block.brace_token.span.close().byte_range().end;
    let tokens: proc_macro2::TokenStream = std::str::from_utf8(bytes)
        .ok()?
        .get(start..end)?
        .parse()
        .ok()?;
    let mut literals = Vec::new();
    gathered(tokens.clone(), &mut literals);
    Some(TestItem {
        text: tokens.to_string(),
        literals,
    })
}

/// Every string literal of `tokens`, a group's too, pushed to `literals`.
fn gathered(tokens: proc_macro2::TokenStream, literals: &mut Vec<String>) {
    for token in tokens {
        if let proc_macro2::TokenTree::Group(group) = &token {
            gathered(group.stream(), literals);
        } else if let Some(value) = syntax::string_value_of(&token) {
            literals.push(value);
        }
    }
}

/// The path from the repository's root that `literal`, read from the
/// directory `from`, names: its `..` climbing, its `.` and empty parts
/// left out; none where it climbs above the root or names only the way,
/// no part of its own.
fn resolved(from: &str, literal: &str) -> Option<String> {
    let mut parts: Vec<&str> = from.split('/').filter(|part| !part.is_empty()).collect();
    let mut named = false;
    for part in literal.split('/') {
        match part {
            "" | "." => {}
            ".." => {
                parts.pop()?;
                named = false;
            }
            part => {
                parts.push(part);
                named = true;
            }
        }
    }
    (named && !literal.contains(['\n', '{', '}'])).then(|| parts.join("/"))
}

/// A row out of the table's form: its line, from one (nought for the table
/// as a whole), and what is wrong, said.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Wrong {
    /// Its line, from one; nought for the table as a whole.
    pub line: usize,
    /// What is wrong with it, said whole.
    pub why: String,
}

/// What makes a row of the table no budget, each condition a variant.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Misread {
    /// The table declares other columns than the budgets'.
    #[error(
        "declares the columns {declared}, where the budgets' are {}: write `# columns:` and them, \
         a tab before each",
        COLUMNS.join(" ")
    )]
    Columns {
        /// What it declares, or that its declaration does not read.
        declared: String,
    },
    /// Another count of columns before the reason.
    #[error("has {0} columns before its why, where a budget has eleven")]
    Count(usize),
    /// An id out of its form.
    #[error("has the id `{0}`: a budget's id is lower-case words and numbers joined by -")]
    Id(String),
    /// A unit that is none.
    #[error("{id}: `{unit}` is no unit of a budget: {}", Unit::ALL.map(Unit::word).join(", "))]
    Unit {
        /// The row's id.
        id: String,
        /// What it says.
        unit: String,
    },
    /// A class that is none of rule 45's.
    #[error("{id}: `{class}` is no class of rule 45: {}", Gate::ALL.map(Gate::word).join(", "))]
    Class {
        /// The row's id.
        id: String,
        /// What it says.
        class: String,
    },
    /// The wall clock counted in a gate.
    #[error(
        "{id}: counts the wall clock in a {}: a gate counts what the code controls -- processor \
         time or a count --, and a wait on the clock is a measurement or an A/B regression \
         (CONTRIBUTING §5d rule 45)",
        .gate.word()
    )]
    WallClock {
        /// The row's id.
        id: String,
        /// Its class.
        gate: Gate,
    },
    /// A unit its class does not count.
    #[error("{id}: a {} counts no {}", .gate.word(), .unit.word())]
    UnitOfClass {
        /// The row's id.
        id: String,
        /// Its class.
        gate: Gate,
        /// Its unit.
        unit: Unit,
    },
    /// A bound that is none.
    #[error("{id}: `{bound}` is no bound: = <n>, <= <n>, level, +<n> %, or - for a measurement")]
    Bound {
        /// The row's id.
        id: String,
        /// What it says.
        bound: String,
    },
    /// A bound its class does not hold by.
    #[error("{id}: a {} is held by {}, not `{bound}`", .gate.word(), held_by(*.gate))]
    BoundOfClass {
        /// The row's id.
        id: String,
        /// Its class.
        gate: Gate,
        /// Its bound.
        bound: Bound,
    },
    /// A scope out of its form.
    #[error("{id}: the scope `{scope}` is no <kind>:<name>, the kind one of {}", SCOPES.join(", "))]
    Scope {
        /// The row's id.
        id: String,
        /// What it says.
        scope: String,
    },
    /// An instrument out of its form.
    #[error(
        "{id}: `{instrument}` is no instrument: bench:<scenario>, callgrind, or \
         crates/<crate>/<file>.rs::<function>"
    )]
    Instrument {
        /// The row's id.
        id: String,
        /// What it says.
        instrument: String,
    },
    /// A measurement record's number out of its form.
    #[error("{id}: `{measurement}` is no measurement record's number, four digits as 0220")]
    Measurement {
        /// The row's id.
        id: String,
        /// What it says.
        measurement: String,
    },
    /// A rule's id out of its form.
    #[error("{id}: `{rule}` is no id of a rule or a standard, as STD-PERF-03 or C-BUDGETS-1")]
    Rule {
        /// The row's id.
        id: String,
        /// What it says.
        rule: String,
    },
    /// A gate without its breaker.
    #[error(
        "{id}: a {} has its breaker, the test that proves it fails beyond its bound",
        .gate.word()
    )]
    Breakerless {
        /// The row's id.
        id: String,
        /// Its class.
        gate: Gate,
    },
    /// A breaker out of its form.
    #[error("{id}: `{breaker}` is no breaker: crates/<crate>/<file>.rs::<test>")]
    Breaker {
        /// The row's id.
        id: String,
        /// What it says.
        breaker: String,
    },
    /// An accepted shift out of its form.
    #[error(
        "{id}: `accepted: {written}` is no accepted shift: accepted: +<n> % for <the commit of \
         the bench's base in full, forty hexadecimal digits> on an A/B regression's row, \
         accepted: +<n> % on a counted scenario's, which holds for the change that brings it"
    )]
    Acceptance {
        /// The row's id.
        id: String,
        /// What it says.
        written: String,
    },
    /// An accepted shift on a row that is judged against no version before.
    #[error(
        "{id}: accepts a shift, which only a row judged against a version before does: an A/B \
         regression's, or a count callgrind counts against its base"
    )]
    AcceptanceOfClass {
        /// The row's id.
        id: String,
    },
    /// callgrind on a row that is no count gate held against its base.
    #[error(
        "{id}: callgrind counts for a count gate alone, held by +<n> % against the base's count \
         of the same scenario: write count-gate and +1 %, or +0 % where the count may not grow"
    )]
    CallgrindOfClass {
        /// The row's id.
        id: String,
    },
    /// A count held against its base that callgrind does not count.
    #[error(
        "{id}: a count gate is held by a shift against its base only where callgrind counts it, \
         base and candidate in one run: write the instrument callgrind, or a bound = <n>, <= <n> \
         or level"
    )]
    ShiftUncounted {
        /// The row's id.
        id: String,
    },
    /// callgrind counting a unit it does not count.
    #[error(
        "{id}: callgrind counts no {}: instructions, calls, allocations or bytes",
        .unit.word()
    )]
    CallgrindUnit {
        /// The row's id.
        id: String,
        /// Its unit.
        unit: Unit,
    },
    /// callgrind's scenario that names no test.
    #[error(
        "{id}: callgrind counts a test, whose scope is test:<crate>/<target>/<test>, the target as \
         cargo names it, not `{scope}`"
    )]
    CallgrindScope {
        /// The row's id.
        id: String,
        /// Its scope, as written.
        scope: String,
    },
    /// A mark of what a count follows that is none.
    #[error("{id}: `follows: {written}` is no mark: follows: configuration")]
    Follows {
        /// The row's id.
        id: String,
        /// What it says.
        written: String,
    },
    /// A count marked as following from the configuration that cannot.
    #[error(
        "{id}: follows: configuration, where {why}: only a count of a project, an image, an app \
         or a program grows with its configuration"
    )]
    Unfollowing {
        /// The row's id.
        id: String,
        /// Why it cannot.
        why: &'static str,
    },
    /// The inputs of a row that callgrind does not count.
    #[error(
        "{id}: names inputs, which only a counted scenario's row does: they are part of the key \
         its counts are compared by"
    )]
    InputsUncounted {
        /// The row's id.
        id: String,
    },
    /// An input that is no path from the repository's root.
    #[error(
        "{id}: `{path}` is no input: a file or a directory from the repository's root, no `.` \
         or `..` in it, the paths apart by a space"
    )]
    Input {
        /// The row's id.
        id: String,
        /// The path, as written.
        path: String,
    },
    /// An accepted shift no looser than the row's own.
    #[error("{id}: accepts {accepted}, no looser than its own {bound}: take the acceptance out")]
    AcceptanceTight {
        /// The row's id.
        id: String,
        /// The accepted shift.
        accepted: Bound,
        /// The row's own.
        bound: Bound,
    },
}

/// Whether the row `id`, of the unit, class and bound `classed` and the
/// scope `scope`, marks its count as following from the configuration, from
/// its keyed columns `keyed`: `follows: configuration`, on a count gate of
/// what has a configuration, neither an exponent -- a growth's, atomos's
/// own -- nor held to nought, an invariant no configuration moves.
fn following(
    id: &str,
    (unit, gate, bound): (Unit, Gate, Bound),
    scope: &str,
    keyed: &[String],
) -> Result<bool, Misread> {
    let Some(written) = keyed
        .iter()
        .find_map(|keyed| keyed.strip_prefix("follows: "))
    else {
        return Ok(false);
    };
    if written != "configuration" {
        return Err(Misread::Follows {
            id: id.to_owned(),
            written: written.to_owned(),
        });
    }
    let configured = ["project", "image", "app", "program"].iter().any(|kind| {
        scope
            .strip_prefix(kind)
            .is_some_and(|rest| rest.starts_with(':'))
    });
    let why = if gate != Gate::Count {
        Some("it is no count gate")
    } else if !configured {
        Some("its scope has no configuration")
    } else if unit == Unit::Exponent {
        Some("an exponent is the growth of atomos's own work")
    } else if bound == Bound::Exactly(Amount(0)) {
        Some("it is held to nought, an invariant")
    } else {
        None
    };
    match why {
        Some(why) => Err(Misread::Unfollowing {
            id: id.to_owned(),
            why,
        }),
        None => Ok(true),
    }
}

/// The bounds `gate` holds by, as a sentence.
fn held_by(gate: Gate) -> &'static str {
    match gate {
        Gate::Count => "= <n>, <= <n>, level, or +<n> % against the base where callgrind counts it",
        Gate::Processor => "<= <n> or level",
        Gate::Regression => "+<n> %, the shift beyond which it fails",
        Gate::Measurement => "no bound, -: it is recorded, never a gate",
    }
}

/// Every row of the table `text`, in order, each read or what is wrong
/// with it; a table that does not declare [`COLUMNS`] is one [`Wrong`] at
/// line nought. A row out of the lists' own form -- an empty column, one
/// too many -- is C-LISTS-1's finding, and no row here.
#[must_use]
pub fn read(text: &str) -> Vec<Result<Budget, Wrong>> {
    match crate::lists::columns_declared(text) {
        Some(columns) if columns == COLUMNS => {}
        declared => {
            let misread = Misread::Columns {
                declared: declared
                    .map_or_else(|| "none that read".to_owned(), |said| said.join(" ")),
            };
            return vec![Err(Wrong {
                line: 0,
                why: atomos_error::said(&misread),
            })];
        }
    }
    crate::lists::listed(text)
        .into_iter()
        .map(|listed| {
            budget(&listed).map_err(|misread| Wrong {
                line: listed.line,
                why: atomos_error::said(&misread),
            })
        })
        .collect()
}

/// The budget a row of the table, `listed`, says; or what is wrong with it.
fn budget(listed: &crate::lists::Listed) -> Result<Budget, Misread> {
    let [
        id,
        quantity,
        unit,
        scope,
        class,
        bound,
        noise,
        instrument,
        measurement,
        rule,
        breaker,
    ] = listed.named.as_slice()
    else {
        return Err(Misread::Count(listed.named.len()));
    };
    if id.is_empty()
        || !id.split('-').all(|word| {
            !word.is_empty()
                && word
                    .bytes()
                    .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit())
        })
    {
        return Err(Misread::Id(id.clone()));
    }
    let (unit, gate, bound) = classed(id, unit, class, bound)?;
    let known_scope = scope
        .split_once(':')
        .is_some_and(|(kind, name)| SCOPES.contains(&kind) && !name.is_empty());
    if !known_scope {
        return Err(Misread::Scope {
            id: id.clone(),
            scope: scope.clone(),
        });
    }
    let instrument = Instrument::written(instrument).ok_or_else(|| Misread::Instrument {
        id: id.clone(),
        instrument: instrument.clone(),
    })?;
    if measurement.len() != 4 || !measurement.bytes().all(|byte| byte.is_ascii_digit()) {
        return Err(Misread::Measurement {
            id: id.clone(),
            measurement: measurement.clone(),
        });
    }
    if !is_rule_id(rule) {
        return Err(Misread::Rule {
            id: id.clone(),
            rule: rule.clone(),
        });
    }
    let breaker = match (breaker.as_str(), gate) {
        ("-", Gate::Measurement) => None,
        ("-", _) => {
            return Err(Misread::Breakerless {
                id: id.clone(),
                gate,
            });
        }
        (written, _) => Some(Place::written(written).ok_or_else(|| Misread::Breaker {
            id: id.clone(),
            breaker: written.to_owned(),
        })?),
    };
    counted(id, (unit, gate, bound), &instrument, scope)?;
    let against = match (gate, &instrument) {
        (Gate::Regression, _) => Against::Release,
        (_, Instrument::Callgrind) => Against::Base,
        _ => Against::Nothing,
    };
    let accepted = acceptance(id, (against, bound), &listed.keyed)?;
    let follows = following(id, (unit, gate, bound), scope, &listed.keyed)?;
    let inputs = inputs_of(id, against == Against::Base, &listed.keyed)?;
    Ok(Budget {
        line: listed.line,
        id: id.clone(),
        quantity: quantity.clone(),
        unit,
        scope: scope.clone(),
        gate,
        bound,
        noise: noise.clone(),
        instrument,
        measurement: measurement.clone(),
        rule: rule.clone(),
        breaker,
        accepted,
        follows,
        inputs,
        granted: listed.granted.clone(),
        why: listed.why.clone(),
    })
}

/// The unit, class and bound the columns `unit`, `class` and `bound` of the
/// row `id` write, each one the others admit (rule 45); or what is wrong.
fn classed(id: &str, unit: &str, class: &str, bound: &str) -> Result<(Unit, Gate, Bound), Misread> {
    let id = id.to_owned();
    let Some(unit) = Unit::written(unit) else {
        return Err(Misread::Unit {
            id,
            unit: unit.to_owned(),
        });
    };
    let Some(gate) = Gate::written(class) else {
        return Err(Misread::Class {
            id,
            class: class.to_owned(),
        });
    };
    if !unit.admitted_by(gate) {
        return Err(if unit == Unit::WallSeconds {
            Misread::WallClock { id, gate }
        } else {
            Misread::UnitOfClass { id, gate, unit }
        });
    }
    let Some(bound) = Bound::written(bound) else {
        return Err(Misread::Bound {
            id,
            bound: bound.to_owned(),
        });
    };
    if !bound.admitted_by(gate) {
        return Err(Misread::BoundOfClass { id, gate, bound });
    }
    Ok((unit, gate, bound))
}

/// Whether the row `id` -- of the unit, class and bound `classed`, the
/// instrument `instrument` and the scope `scope` -- holds callgrind's
/// pairing both ways: callgrind counts a count gate held by a shift against
/// its base, in a unit it counts, of the test its scope names; and a count
/// gate's shift is callgrind's alone.
fn counted(
    id: &str,
    (unit, gate, bound): (Unit, Gate, Bound),
    instrument: &Instrument,
    scope: &str,
) -> Result<(), Misread> {
    let shifted = matches!(bound, Bound::Shift(_));
    if *instrument != Instrument::Callgrind {
        return if gate == Gate::Count && shifted {
            Err(Misread::ShiftUncounted { id: id.to_owned() })
        } else {
            Ok(())
        };
    }
    if gate != Gate::Count || !shifted {
        return Err(Misread::CallgrindOfClass { id: id.to_owned() });
    }
    if !COUNTED_UNITS.contains(&unit) {
        return Err(Misread::CallgrindUnit {
            id: id.to_owned(),
            unit,
        });
    }
    if Tested::written(scope).is_none() {
        return Err(Misread::CallgrindScope {
            id: id.to_owned(),
            scope: scope.to_owned(),
        });
    }
    Ok(())
}

/// What a row is judged against, which decides the form of a shift it
/// accepts.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Against {
    /// The release before: an A/B regression's row.
    Release,
    /// The change's base: a counted scenario's row.
    Base,
    /// No version before: a row of any other class.
    Nothing,
}

/// The files and directories the row `id` names as its scenario's inputs,
/// from its keyed columns `keyed`: `inputs: <path> <path>`, each from the
/// repository's root, on a counted scenario's row alone (`counted`).
fn inputs_of(id: &str, counted: bool, keyed: &[String]) -> Result<Vec<String>, Misread> {
    let Some(written) = keyed
        .iter()
        .find_map(|keyed| keyed.strip_prefix("inputs: "))
    else {
        return Ok(Vec::new());
    };
    if !counted {
        return Err(Misread::InputsUncounted { id: id.to_owned() });
    }
    let paths: Vec<String> = written.split(' ').map(str::to_owned).collect();
    for path in &paths {
        let clean = !path.starts_with('/')
            && path
                .split('/')
                .all(|part| !part.is_empty() && part != "." && part != "..");
        if !clean {
            return Err(Misread::Input {
                id: id.to_owned(),
                path: path.clone(),
            });
        }
    }
    Ok(paths)
}

/// The shift the row `id`, of the bound `bound`, accepts beside its own,
/// from its keyed columns `keyed`, looser than the row's own bound, on a
/// row judged against a version before alone (`against`): an A/B
/// regression's, `accepted: +<n> % for <commit>`, the release before named
/// in full; a count callgrind counts, `accepted: +<n> %`, whose version
/// before is the change's base and which holds while the base's row lacks
/// the cell.
fn acceptance(
    id: &str,
    (against, bound): (Against, Bound),
    keyed: &[String],
) -> Result<Option<Accepted>, Misread> {
    let Some(written) = keyed
        .iter()
        .find_map(|keyed| keyed.strip_prefix("accepted: "))
    else {
        return Ok(None);
    };
    let shifted =
        |shift: &str| Bound::written(shift).filter(|shift| matches!(shift, Bound::Shift(_)));
    let read = match (against, written.split_once(" for ")) {
        (Against::Release | Against::Nothing, Some((shift, base))) => {
            let shift = shifted(shift);
            shift
                .filter(|_| base.len() == 40 && base.bytes().all(|byte| byte.is_ascii_hexdigit()))
                .map(|shift| Accepted {
                    shift,
                    base: Some(base.to_owned()),
                })
        }
        (Against::Base | Against::Nothing, None) => {
            shifted(written).map(|shift| Accepted { shift, base: None })
        }
        (Against::Release, None) | (Against::Base, Some(_)) => None,
    };
    let Some(accepted) = read else {
        return Err(Misread::Acceptance {
            id: id.to_owned(),
            written: written.to_owned(),
        });
    };
    if against == Against::Nothing {
        return Err(Misread::AcceptanceOfClass { id: id.to_owned() });
    }
    if !accepted.shift.looser_than(bound) {
        return Err(Misread::AcceptanceTight {
            id: id.to_owned(),
            accepted: accepted.shift,
            bound,
        });
    }
    Ok(Some(accepted))
}

/// Whether `text` is an id of the registry's form (decision 0279 section
/// 1): upper-case letters and digits in parts joined by `-` or `.`, the
/// first a letter, as `STD-PERF-03`, `C-BUDGETS-1`, `Q-317` or `R22.7`.
fn is_rule_id(text: &str) -> bool {
    text.starts_with(|first: char| first.is_ascii_uppercase())
        && text.split(['-', '.']).all(|part| {
            !part.is_empty()
                && part
                    .bytes()
                    .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit())
        })
}

/// The rule over the table's rows.
pub(crate) const ROWS: Rule = Rule {
    id: ROWS_ID,
    paragraph: "\u{a7}5d rule 45",
    holds: "every budget is a row of ci/budgets.tsv in its form: a unit its class of rule 45 \
            admits -- no wall clock in a gate --, a bound of its class, a measurement record of \
            docs/measurements, an instrument and a breaker test that the crates hold, its id \
            once; and every scenario of the bench has one row of its processor time's shift and \
            one of its wall time's",
    // A table matched to the tree: each row's record, instrument and
    // breaker are the tree's own, the bench's scenarios the table's, and a
    // counted scenario's inputs any file of the tree its row names.
    class: Class::Positive,
    set: Set::Lint,
    reach: Reach::Tree,
    places: &[""],
    reads: Reads::Rust,
    check: held_rows,
    breakers: cases::ROWS_BREAKERS,
    passers: cases::ROWS_PASSERS,
};

/// The rule over each commit of a change against the tree before it.
pub(crate) const BASE: ChangeRule = ChangeRule {
    id: BASE_ID,
    paragraph: "\u{a7}5d rule 45",
    holds: "against the base, a budget's bound, unit or instrument loosens, its gate becomes a \
            measurement, or a shift is accepted for a release only with its justification -- for a \
            count the reason the change cites, for processor time the owner's grant settled on the \
            base, for wall time a measurement record the change brings -- and a gate's row goes \
            only once it is a measurement",
    class: Class::Budget,
    places: &[LIST, FORMER[0], FORMER[1], MEASUREMENTS, QUESTIONS],
    compared: Some(Compared {
        subject: LIST,
        places: &[LIST, FORMER[0], FORMER[1]],
        present: holds_budgets,
        // The table is read from whatever it holds, a row out of its form
        // as no budget.
        reads: crate::change::holds_the_file,
        introduced: INTRODUCED,
        grown: held_against_base,
    }),
    held: None,
    breakers: cases::BASE_BREAKERS,
    passers: cases::BASE_PASSERS,
};

/// The tables that held budgets before [`LIST`] took them over: the
/// bench's accepted slowdowns and stage 1's bound.
const FORMER: [&str; 2] = ["ci/bench-accepted.tsv", "ci/stage-one.tsv"];

/// The commit that brought in the first table of budgets,
/// `ci/bench-accepted.tsv`: before it, no tree holds a budget in a table,
/// and nothing is compared. A step from a former table to [`LIST`] holds
/// no row before it, and is judged as a table begun.
const INTRODUCED: &str = "4f1594453c0997b35c3c4d35acd63b432d4d91e8";

/// Whether `tree` holds budgets in a table: [`LIST`], or one of the
/// tables it took over ([`FORMER`]).
fn holds_budgets(tree: &Tree) -> bool {
    std::iter::once(LIST)
        .chain(FORMER)
        .any(|path| tree.file(path).is_some())
}

/// A finding of the rule `rule` at `line` of the table.
fn finding(rule: &'static str, line: usize, message: String) -> Finding {
    Finding {
        path: LIST.to_owned(),
        line,
        column: 0,
        rule,
        message,
    }
}

/// The table of `tree` read, or none where the tree holds none; a table
/// that is no UTF-8 is one row out of its form.
fn table(tree: &Tree) -> Option<Vec<Result<Budget, Wrong>>> {
    let bytes = tree.file(LIST)?;
    Some(match std::str::from_utf8(bytes) {
        Ok(text) => read(text),
        Err(_) => vec![Err(Wrong {
            line: 0,
            why: "is no UTF-8 text".to_owned(),
        })],
    })
}

/// What a tree holds of the places the table names: the measurement
/// records' numbers, and the functions and tests of the files it names.
struct Holdings<'a> {
    /// The tree.
    tree: &'a Tree,
    /// The measurement records' numbers.
    records: BTreeSet<&'a str>,
}

/// Why a file the table names gives no functions.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
enum Unheld {
    /// The tree holds no file there.
    #[error("{0} is not in the tree")]
    Missing(String),
    /// The file is no Rust the rules read.
    #[error("{path} {message}")]
    Unreadable {
        /// The file.
        path: String,
        /// What the reader said of it.
        message: String,
    },
}

/// The functions a file of Rust defines, and those of them that are tests.
#[derive(Default)]
struct Functions {
    /// Every function's name: free, of an `impl` or of a trait.
    every: BTreeSet<String>,
    /// The test functions' names.
    tests: BTreeSet<String>,
}

impl<'ast> Visit<'ast> for Functions {
    fn visit_item_fn(&mut self, function: &'ast syn::ItemFn) {
        let name = function.sig.ident.to_string();
        if syntax::is_test_function(&function.attrs) {
            self.tests.insert(name.clone());
        }
        self.every.insert(name);
        syn::visit::visit_item_fn(self, function);
    }

    fn visit_impl_item_fn(&mut self, function: &'ast syn::ImplItemFn) {
        self.every.insert(function.sig.ident.to_string());
        syn::visit::visit_impl_item_fn(self, function);
    }

    fn visit_trait_item_fn(&mut self, function: &'ast syn::TraitItemFn) {
        self.every.insert(function.sig.ident.to_string());
        syn::visit::visit_trait_item_fn(self, function);
    }
}

impl<'a> Holdings<'a> {
    /// What `tree` holds.
    fn of(tree: &'a Tree) -> Self {
        let records = tree
            .under(&[MEASUREMENTS])
            .filter_map(|(path, _)| {
                let name = path.strip_prefix(MEASUREMENTS)?;
                let (number, rest) = name.split_once('-')?;
                (!rest.contains('/')
                    && std::path::Path::new(rest)
                        .extension()
                        .is_some_and(|extension| extension == "md")
                    && number.len() == 4
                    && number.bytes().all(|byte| byte.is_ascii_digit()))
                .then_some(number)
            })
            .collect();
        Self { tree, records }
    }

    /// The functions of the file at `path`; why not, where the tree holds
    /// none there or it is no Rust a rule reads.
    fn functions(&self, path: &str, rule: &'static str) -> Result<Functions, Unheld> {
        let Some(bytes) = self.tree.file(path) else {
            return Err(Unheld::Missing(path.to_owned()));
        };
        let source = syntax::read(path, bytes, rule).map_err(|unread| Unheld::Unreadable {
            path: path.to_owned(),
            message: unread.message,
        })?;
        let mut functions = Functions::default();
        functions.visit_file(&source);
        Ok(functions)
    }

    /// What is wrong with `budget` in the tree: its measurement record,
    /// its instrument -- a scenario of the bench's, `scenarios`, where the
    /// tree has the bench -- or its breaker not there.
    fn wrong(&self, budget: &Budget, scenarios: Option<&BTreeSet<String>>) -> Vec<String> {
        let id = &budget.id;
        let mut wrong = Vec::new();
        if !self.records.contains(budget.measurement.as_str()) {
            wrong.push(format!(
                "{id}: names the measurement {}, which {MEASUREMENTS} does not hold: a budget \
                 stands on a measurement record (decision 0279 section 4)",
                budget.measurement
            ));
        }
        match (&budget.instrument, scenarios) {
            (Instrument::Bench(scenario), Some(known)) if !known.contains(scenario) => {
                wrong.push(format!(
                    "{id}: bench:{scenario} is no scenario of the bench (cargo xtask scenario list)"
                ));
            }
            (Instrument::Bench(_), Some(_)) | (Instrument::Callgrind, _) => {}
            (Instrument::Bench(scenario), None) => wrong.push(format!(
                "{id}: bench:{scenario} names the bench, whose scenarios, {SCENARIOS}, the tree \
                 does not hold"
            )),
            (Instrument::Code(place), _) => match self.functions(&place.path, ROWS_ID) {
                Ok(functions) if functions.every.contains(&place.function) => {}
                Ok(_) => wrong.push(format!(
                    "{id}: its instrument {place} is no function of {}",
                    place.path
                )),
                Err(unheld) => wrong.push(format!(
                    "{id}: its instrument {place}: {}",
                    atomos_error::said(&unheld)
                )),
            },
        }
        if budget.instrument == Instrument::Callgrind {
            wrong.extend(self.scenario(budget));
        }
        if let Some(breaker) = &budget.breaker {
            match self.functions(&breaker.path, ROWS_ID) {
                Ok(functions) if functions.tests.contains(&breaker.function) => {}
                Ok(_) => wrong.push(format!(
                    "{id}: its breaker {breaker} is no test of {}: name the #[test] that proves \
                     the gate fails beyond its bound",
                    breaker.path
                )),
                Err(unheld) => wrong.push(format!(
                    "{id}: its breaker {breaker}: {}",
                    atomos_error::said(&unheld)
                )),
            }
        }
        wrong
    }
}

impl Holdings<'_> {
    /// Whether the tree holds `path`, a file or a directory with a file.
    fn holds(&self, path: &str) -> bool {
        let directory = format!("{path}/");
        self.tree.file(path).is_some() || self.tree.under(&[directory.as_str()]).next().is_some()
    }

    /// What is wrong with the counted scenario `budget` in the tree: an
    /// input not there, a test its file does not define, or a file or
    /// directory its test names by a literal -- read from its crate's
    /// directory, where cargo runs it, or from its file's, where
    /// `include_bytes!` reads -- that its row's inputs do not name.
    fn scenario(&self, budget: &Budget) -> Vec<String> {
        let id = &budget.id;
        let mut wrong: Vec<String> = budget
            .inputs
            .iter()
            .filter(|input| !self.holds(input))
            .map(|input| format!("{id}: its input {input} is not in the tree"))
            .collect();
        let Some(tested) = Tested::written(&budget.scope) else {
            return wrong;
        };
        let files = tested.files();
        let Some((file, bytes)) = files
            .iter()
            .find_map(|file| Some((file, self.tree.file(file)?)))
        else {
            if let Some(first) = files.first() {
                wrong.push(format!(
                    "{id}: its scope names the test program {} of {}, whose file {first} the \
                     tree does not hold",
                    tested.target, tested.krate
                ));
            }
            return wrong;
        };
        let Some(item) = test_item(file, bytes, &tested.test) else {
            wrong.push(format!(
                "{id}: its scope names the test {}, which {file} does not define: a counted \
                 scenario is a test its program runs",
                tested.test
            ));
            return wrong;
        };
        let crate_directory = format!("{CRATES}{}", tested.krate);
        let file_directory = file.rsplit_once('/').map_or("", |(directory, _)| directory);
        let mut opened = BTreeSet::new();
        for literal in &item.literals {
            let read = [crate_directory.as_str(), file_directory]
                .into_iter()
                .filter_map(|from| resolved(from, literal))
                .find(|path| self.holds(path));
            let named = |path: &str| {
                budget
                    .inputs
                    .iter()
                    .any(|input| path == input || path.starts_with(&format!("{input}/")))
            };
            if let Some(path) = read
                && !named(&path)
                && opened.insert(path.clone())
            {
                wrong.push(format!(
                    "{id}: its test {} opens {path} (`{literal}`), which its row's inputs: do not \
                     name: name it, so that the key its counts are compared by holds what the \
                     scenario reads",
                    tested.test
                ));
            }
        }
        wrong
    }
}

/// The names of the bench's scenarios in `tree`: every string the field
/// `name` of a `Scenario` is given in its scenarios' file; none where the
/// tree has no such file, or what is wrong with it.
fn scenarios(tree: &Tree, rule: &'static str) -> Result<Option<BTreeSet<String>>, Finding> {
    /// The names found so far.
    struct Names(BTreeSet<String>);
    impl<'ast> Visit<'ast> for Names {
        fn visit_expr_struct(&mut self, made: &'ast syn::ExprStruct) {
            // A `Scenario`'s name only: a quantity the bench awaits
            // (`Awaited`) names the scenario it will be, which runs nothing
            // yet and has no shift to judge.
            if made
                .path
                .segments
                .last()
                .is_some_and(|segment| segment.ident == "Scenario")
            {
                for field in &made.fields {
                    if let (syn::Member::Named(member), syn::Expr::Lit(literal)) =
                        (&field.member, &field.expr)
                        && member == "name"
                        && let syn::Lit::Str(name) = &literal.lit
                    {
                        self.0.insert(name.value());
                    }
                }
            }
            syn::visit::visit_expr_struct(self, made);
        }
    }
    let Some(bytes) = tree.file(SCENARIOS) else {
        return Ok(None);
    };
    let source = syntax::read(SCENARIOS, bytes, rule)?;
    let mut names = Names(BTreeSet::new());
    names.visit_file(&source);
    Ok(Some(names.0))
}

/// Every place of `tree` that breaks [`ROWS`].
fn held_rows(tree: &Tree) -> Vec<Finding> {
    // A tree without the table holds no budget, and breaks nothing: the
    // CI's run says a rule that read no file of the index, and a table the
    // base had and the change took away is C-BUDGETS-2's.
    let Some(table) = table(tree) else {
        return Vec::new();
    };
    let mut findings = Vec::new();
    let holdings = Holdings::of(tree);
    let scenarios = match scenarios(tree, ROWS_ID) {
        Ok(scenarios) => scenarios,
        Err(unread) => {
            findings.push(unread);
            None
        }
    };
    let mut ids: BTreeMap<&str, usize> = BTreeMap::new();
    let mut shifts: BTreeMap<(&str, &str), Vec<usize>> = BTreeMap::new();
    for row in &table {
        let budget = match row {
            Ok(budget) => budget,
            Err(wrong) => {
                findings.push(finding(ROWS_ID, wrong.line, wrong.why.clone()));
                continue;
            }
        };
        if let Some(first) = ids.insert(&budget.id, budget.line) {
            findings.push(finding(
                ROWS_ID,
                budget.line,
                format!(
                    "{}: the id stands on line {first} as well: a budget's id is its own",
                    budget.id
                ),
            ));
        }
        // A wall time's row counts while its gate is off as well: a
        // measurement the bench counts and fails nothing by.
        if let (Instrument::Bench(scenario), Gate::Regression | Gate::Measurement) =
            (&budget.instrument, budget.gate)
            && (budget.gate == Gate::Regression || budget.unit == Unit::WallSeconds)
        {
            shifts
                .entry((scenario, timed(budget.unit)))
                .or_default()
                .push(budget.line);
        }
        findings.extend(
            holdings
                .wrong(budget, scenarios.as_ref())
                .into_iter()
                .map(|message| finding(ROWS_ID, budget.line, message)),
        );
    }
    for ((scenario, time), lines) in &shifts {
        if let [_, second, ..] = lines.as_slice() {
            findings.push(finding(
                ROWS_ID,
                *second,
                format!(
                    "bench:{scenario} has a second row of its {time}'s shift: the bench reads one"
                ),
            ));
        }
    }
    for scenario in scenarios.iter().flatten() {
        for (time, unit) in TIMED {
            if !shifts.contains_key(&(scenario.as_str(), time)) {
                findings.push(finding(
                    ROWS_ID,
                    0,
                    format!(
                        "the bench's scenario {scenario} has no row of its {time}'s shift: add \
                         one, an ab-regression in {} with instrument bench:{scenario} (a wall \
                         time's a measurement while its gate is off)",
                        unit.word()
                    ),
                ));
            }
        }
    }
    findings
}

/// The two times the bench judges every scenario by, each by a row of its
/// own: the processor's (measurement 0191) and the wall clock's (decision
/// 0279, question 12.1).
const TIMED: [(&str, Unit); 2] = [
    ("processor time", Unit::ProcessorSeconds),
    ("wall time", Unit::WallSeconds),
];

/// The time a row of an A/B regression in `unit` judges, as [`TIMED`]
/// names it: an A/B regression counts processor or wall seconds alone.
fn timed(unit: Unit) -> &'static str {
    if unit == Unit::ProcessorSeconds {
        TIMED[0].0
    } else {
        TIMED[1].0
    }
}

/// Every place of a step of the change that breaks [`BASE`] against the
/// tree before it, the justifications read from the change's base. A tree
/// before without the table has no row to compare with; a shift a new row
/// accepts for a release is judged all the same.
fn held_against_base(change: &Change<'_>) -> Vec<Finding> {
    let before: Vec<Budget> = table(change.before)
        .unwrap_or_default()
        .into_iter()
        .filter_map(Result::ok)
        .collect();
    let now: BTreeMap<String, Budget> = table(change.tree)
        .unwrap_or_default()
        .into_iter()
        .filter_map(Result::ok)
        .map(|budget| (budget.id.clone(), budget))
        .collect();
    let justify = Justifying::of(change);
    let mut findings = Vec::new();
    // A row the base has not is no loosening, but a shift it accepts for a
    // release is, as it would be on a row the base had.
    for budget in now.values() {
        if let Some(accepted) = &budget.accepted
            && !before.iter().any(|was| was.id == budget.id)
            && let Some(wanting) = justify.wanting(budget, budget)
        {
            findings.push(finding(
                BASE_ID,
                budget.line,
                format!(
                    "{}: accepts {} {}: {wanting}",
                    budget.id,
                    accepted.shift,
                    accepted_for(accepted)
                ),
            ));
        }
    }
    for was in &before {
        let Some(budget) = now.get(&was.id) else {
            if was.gate.gates() {
                findings.push(finding(
                    BASE_ID,
                    0,
                    format!(
                        "drops the {} {}: a gate is retired by making it a measurement first, \
                         with its justification, and its row goes after",
                        was.gate.word(),
                        was.id
                    ),
                ));
            }
            continue;
        };
        let loosened = (was.gate.gates() && !budget.gate.gates())
            || (budget.gate == was.gate && budget.bound.looser_than(was.bound))
            || (budget.gate != was.gate && was.gate.gates() && budget.gate.gates())
            || (was.gate.gates()
                && (budget.unit != was.unit || !budget.instrument.measures_as(&was.instrument)))
            || (budget.follows && !was.follows);
        if loosened && let Some(wanting) = justify.wanting(was, budget) {
            let said = format!(
                "{}: {} {} {} by {} at the base, {} {} {} by {} now",
                budget.id,
                was.gate.word(),
                was.bound,
                was.unit.word(),
                was.instrument,
                budget.gate.word(),
                budget.bound,
                budget.unit.word(),
                budget.instrument
            );
            findings.push(finding(BASE_ID, budget.line, format!("{said}: {wanting}")));
        }
        // A shift accepted for a release that the base did not accept as
        // much, or for another release, is a loosening of its own.
        let accepted_anew = budget.accepted.as_ref().is_some_and(|accepted| {
            was.accepted.as_ref().is_none_or(|before| {
                before.base != accepted.base || accepted.shift.looser_than(before.shift)
            })
        });
        if accepted_anew
            && let Some(accepted) = &budget.accepted
            && let Some(wanting) = justify.wanting(was, budget)
        {
            findings.push(finding(
                BASE_ID,
                budget.line,
                format!(
                    "{}: accepts {} {}: {wanting}",
                    budget.id,
                    accepted.shift,
                    accepted_for(accepted)
                ),
            ));
        }
    }
    findings
}

/// What a shift is accepted for, as a phrase: the release before it names,
/// or the change that brings a counted scenario's cell.
fn accepted_for(accepted: &Accepted) -> String {
    accepted.base.as_ref().map_or_else(
        || "for the change that brings it, while the base's row lacks it".to_owned(),
        |base| format!("for the release {base}"),
    )
}

/// What justifies a looser budget, read from the base.
struct Justifying<'a> {
    /// The base's measurement records' numbers.
    base_records: BTreeSet<&'a str>,
    /// The base's owner's questions, by id.
    questions: BTreeMap<String, crate::lists::questions::Question>,
    /// The grants the rows of the base and of the change before the step
    /// cite already.
    cited: BTreeSet<String>,
}

impl<'a> Justifying<'a> {
    /// What justifies a step of `change`: the base's records and owner's
    /// questions, and the grants every tree of the change before the step
    /// cites, the base's first -- a grant is given for what it comes with,
    /// never once more by a later commit.
    fn of(change: &Change<'a>) -> Self {
        let cited = change
            .earlier
            .iter()
            .copied()
            .chain([change.before])
            .filter_map(table)
            .flatten()
            .filter_map(Result::ok)
            .filter_map(|budget| budget.granted)
            .collect();
        Self {
            base_records: Holdings::of(change.grants).records,
            questions: change
                .grants
                .file(QUESTIONS)
                .map_or_else(BTreeMap::new, |bytes| {
                    questions(&String::from_utf8_lossy(bytes))
                }),
            cited,
        }
    }

    /// What `budget`, loosened against the base's row `was`, wants to be
    /// justified, as a sentence; none where it is. Justified as the base's
    /// row is judged: what was guarded decides what loosening it takes.
    fn wanting(&self, was: &Budget, budget: &Budget) -> Option<String> {
        match (was.gate, was.unit) {
            (Gate::Measurement, _) => None,
            (Gate::Count, _) if was.follows => (budget.why == was.why).then(|| {
                "a count that follows from the configuration loosens with the reason the change \
                 makes it grow, cited in its why (decision 0279 section 4)"
                    .to_owned()
            }),
            (Gate::Count, _) => (!self.granted(budget)).then(|| {
                format!(
                    "a count that does not follow from the configuration -- no follows: \
                     configuration at the base -- loosens only by the owner's grant: granted: \
                     Q-<n>, a question settled on the base that names {LIST} and the row {}, and \
                     that no row of the base's cites (decision 0279 section 4)",
                    budget.id
                )
            }),
            (Gate::Regression, Unit::WallSeconds) => self
                .base_records
                .contains(budget.measurement.as_str())
                .then(|| {
                    "wall time loosens with a measurement record the change brings, named in its \
                     measurement column"
                        .to_owned()
                }),
            (Gate::Processor | Gate::Regression, _) => (!self.granted(budget)).then(|| {
                format!(
                    "processor time loosens only by the owner's grant: granted: Q-<n>, a question \
                     settled on the base that names {LIST} and the row {}, and that no row of the \
                     base's cites (decision 0279 section 4)",
                    budget.id
                )
            }),
        }
    }

    /// Whether `budget` cites an owner's grant for itself: a question
    /// settled on the base, naming the table and the row, that no row of
    /// the base's cites already.
    fn granted(&self, budget: &Budget) -> bool {
        budget.granted.as_deref().is_some_and(|grant| {
            is_question(grant)
                && !self.cited.contains(grant)
                && self.questions.get(grant).is_some_and(|question| {
                    !question.open
                        && question.text.contains(LIST)
                        && question.text.contains(budget.id.as_str())
                })
        })
    }
}

#[cfg(test)]
mod tests {
    use proptest::prelude::*;

    use super::{
        ABSOLUTE, Amount, Bound, CALLGRIND, COLUMNS, COUNTED_UNITS, Gate, Holdings, Instrument,
        LIST, Place, ROWS_ID, SCENARIOS, Tested, Unit, Wrong, read,
    };
    use crate::{Change, Day, Finding, Tree};

    /// Verifies: C-BUDGETS-2. Technique: partition of two instruments' places.
    /// Oracle: the domains' layout (roadmap M3.82) -- a crate moved to its
    /// place keeps what its functions measure; another file, function,
    /// crate or scenario is another instrument.
    #[test]
    fn an_instrument_of_a_crate_moved_to_its_place_measures_as_it_did() {
        let code = |text: &str| Instrument::written(text).expect("an instrument");
        let flat = code("crates/atomos-ci/src/times.rs::said");
        for (other, same) in [
            ("crates/atomos-ci/src/times.rs::said", true),
            ("crates/tools/atomos-ci/src/times.rs::said", true),
            ("crates/tools/atomos-ci/src/times.rs::other", false),
            ("crates/tools/atomos-ci/src/time.rs::said", false),
            ("crates/tools/atomos-cd/src/times.rs::said", false),
            ("bench:said", false),
        ] {
            assert_eq!(flat.measures_as(&code(other)), same, "{other}");
        }
        // A file of no crate's folder is held by its path alone.
        let placeless = code("crates/desktop/x.rs::said");
        assert!(placeless.measures_as(&code("crates/desktop/x.rs::said")));
        assert!(!placeless.measures_as(&code("crates/desktop/y.rs::said")));
        assert!(code("bench:said").measures_as(&code("bench:said")));
        assert!(!code("bench:said").measures_as(&code("bench:sad")));
    }

    /// The table's head and `rows`.
    fn table(rows: &str) -> String {
        format!(
            "# The budgets.\n# kind: data\n# columns:\t{}\n{rows}",
            COLUMNS.join("\t")
        )
    }

    /// A row of a count gate, with `bound`, and `why`.
    fn counted(bound: &str, why: &str) -> String {
        format!(
            "warm-steps\tsteps a warm build runs\tsteps\tproject:office\tcount-gate\t{bound}\t\
             exact\tcrates/a/src/lib.rs::measured\t0204\tSTD-BUILD-01\t\
             crates/a/src/lib.rs::fails\t{why}\n"
        )
    }

    /// Example and partition over each column, one wrong at a time.
    /// Oracle: the table's form (decision 0279 section 4, rule 45's
    /// classes): each refusal names its line and its fault.
    /// Verifies: C-BUDGETS-1
    #[test]
    fn a_row_is_read_as_its_columns_say_and_one_out_of_form_is_refused_by_its_fault() {
        let good = counted("= 0", "the warm build runs nothing");
        let read_good = read(&table(&good));
        let [Ok(budget)] = read_good.as_slice() else {
            panic!("{read_good:?}");
        };
        assert_eq!(
            (budget.line, budget.id.as_str(), budget.unit, budget.gate),
            (4, "warm-steps", Unit::Steps, Gate::Count)
        );
        assert_eq!(budget.bound, Bound::Exactly(Amount(0)));
        assert_eq!(
            budget.instrument,
            Instrument::Code(Place {
                path: "crates/a/src/lib.rs".to_owned(),
                function: "measured".to_owned()
            })
        );
        assert_eq!(budget.why, "the warm build runs nothing");
        let fields: Vec<&str> = good.trim_end().split('\t').collect();
        let with = |at: usize, value: &str| {
            let mut changed = fields.clone();
            changed[at] = value;
            format!("{}\n", changed.join("\t"))
        };
        for (row, fault) in [
            (with(0, "Warm"), "has the id `Warm`"),
            (with(0, "warm--steps"), "has the id `warm--steps`"),
            (with(2, "minutes"), "`minutes` is no unit"),
            (with(4, "gate"), "`gate` is no class of rule 45"),
            (
                with(2, "wall-seconds"),
                "counts the wall clock in a count-gate",
            ),
            (
                with(2, "processor-seconds"),
                "a count-gate counts no processor-seconds",
            ),
            (with(5, "about 3"), "`about 3` is no bound"),
            (with(3, "office"), "the scope `office` is no <kind>:<name>"),
            (with(3, "planet:earth"), "the scope `planet:earth`"),
            (with(7, "a test"), "`a test` is no instrument"),
            (with(8, "204"), "`204` is no measurement record's number"),
            (with(9, "std-build-01"), "`std-build-01` is no id"),
            (with(10, "-"), "a count-gate has its breaker"),
            (with(10, "fails"), "`fails` is no breaker"),
        ] {
            let said = read(&table(&row));
            assert!(
                matches!(said.as_slice(), [Err(Wrong { line: 4, why })] if why.contains(fault)),
                "{fault}: {said:?}"
            );
        }
        let base = "0123456789abcdef0123456789abcdef01234567";
        let accepted = read(&table(&with(
            11,
            &format!("accepted: +10 % for {base}\twhy"),
        )));
        assert!(
            matches!(accepted.as_slice(), [Err(Wrong { why, .. })] if why.contains("only a row judged against a version before does")),
            "{accepted:?}"
        );
        let short = read(&table(&with(11, "accepted: +10 % for 0123\twhy")));
        assert!(
            matches!(short.as_slice(), [Err(Wrong { why, .. })] if why.contains("is no accepted shift")),
            "{short:?}"
        );
        // An A/B regression's row accepts a looser shift, and only one.
        let shifted = |accepted: &str| {
            read(&table(&format!(
                "bench-x\tthe cold build\tprocessor-seconds\tscenario:x\tab-regression\t+3 %\t\
                 the interval\tbench:x\t0191\tSTD-BUILD-01\tcrates/a/src/lib.rs::fails\t\
                 accepted: {accepted} for {base}\twhy\n"
            )))
        };
        assert!(
            matches!(shifted("+10 %").as_slice(), [Ok(budget)] if budget.accepted == Some(super::Accepted { shift: Bound::Shift(Amount(10_000)), base: Some(base.to_owned()) })),
            "{:?}",
            shifted("+10 %")
        );
        assert!(
            matches!(shifted("+3 %").as_slice(), [Err(Wrong { why, .. })] if why.contains("accepts +3 %, no looser than its own +3 %")),
            "{:?}",
            shifted("+3 %")
        );
        assert!(
            matches!(shifted("<= 3").as_slice(), [Err(Wrong { why, .. })] if why.contains("is no accepted shift")),
            "{:?}",
            shifted("<= 3")
        );
        let undeclared = read("# kind: data\n# columns:\tid\twhy\na\tb\n");
        assert!(
            matches!(undeclared.as_slice(), [Err(Wrong { line: 0, why })] if why.contains("declares the columns id why")),
            "{undeclared:?}"
        );
    }

    /// Partition of callgrind's rows: a counted scenario read with its
    /// shift and its cell, and each pairing broken -- another unit, a
    /// scope that is no test, a count's shift by another instrument, a
    /// cell on a count no version before judges. Oracle: decision 0279
    /// section 4 as amended 2026-12-28.
    /// Verifies: C-BUDGETS-1
    #[test]
    fn a_counted_scenario_is_a_count_gate_callgrind_counts_of_a_test_held_against_its_base() {
        let base = "0123456789abcdef0123456789abcdef01234567";
        let row = |unit: &str, scope: &str, bound: &str, instrument: &str, keyed: &str| {
            table(&format!(
                "work\tthe work's {unit}\t{unit}\t{scope}\tcount-gate\t{bound}\texact\t\
                 {instrument}\t0498\tSTD-PERF-03\tcrates/a/src/lib.rs::fails\t{keyed}why\n"
            ))
        };
        let test = "test:atomos-a/test/counted/work";
        let read_one = |text: &str| read(text).into_iter().next().expect("a row");
        let budget = read_one(&row(
            "instructions",
            test,
            "+1 %",
            CALLGRIND,
            "accepted: +3 %\tinputs: examples/ci crates/atomos-a/tests/data.bin\t",
        ))
        .expect("read");
        assert_eq!(
            budget.inputs,
            ["examples/ci", "crates/atomos-a/tests/data.bin"]
        );
        assert!(budget.is_counted() && !budget.is_absolute());
        assert_eq!(budget.instrument.to_string(), "callgrind");
        assert_eq!(budget.bound, Bound::Shift(Amount(1000)));
        assert_eq!(
            [budget.bound, Bound::Exactly(Amount(1000)), Bound::Level]
                .map(Bound::shift_thousandths),
            [Some(1000), None, None]
        );
        assert_eq!(
            budget
                .accepted
                .map(|accepted| (accepted.shift, accepted.base)),
            Some((Bound::Shift(Amount(3000)), None))
        );
        for unit in COUNTED_UNITS {
            assert!(read_one(&row(unit.word(), test, "+0 %", CALLGRIND, "")).is_ok());
        }
        for (text, fault) in [
            (
                row("files", test, "+1 %", CALLGRIND, ""),
                "callgrind counts no files",
            ),
            (
                row("instructions", "project:office", "+1 %", CALLGRIND, ""),
                "callgrind counts a test, whose scope is test:<crate>/<target>/<test>",
            ),
            (
                row("instructions", test, "<= 9", CALLGRIND, ""),
                "callgrind counts for a count gate alone",
            ),
            (
                row(
                    "steps",
                    "project:office",
                    "+1 %",
                    "crates/a/src/lib.rs::measured",
                    "",
                ),
                "a count gate is held by a shift against its base only where callgrind counts it",
            ),
            (
                row(
                    "steps",
                    "project:office",
                    "<= 9",
                    "crates/a/src/lib.rs::measured",
                    &format!("accepted: +3 % for {base}\t"),
                ),
                "accepts a shift, which only a row judged against a version before does",
            ),
        ] {
            let said = read_one(&text);
            assert!(
                matches!(&said, Err(Wrong { why, .. }) if why.contains(fault)),
                "{fault}: {said:?}"
            );
        }
    }

    /// Partition of a counted scenario's keyed cells: a cell that names a
    /// commit, inputs on a row callgrind does not count, and inputs that
    /// are no paths from the root -- climbing, empty, absolute. Oracle:
    /// the coordinator's rulings of 2026-12-28 on the review of
    /// countedsuite: the cell holds for the change that brings it, and the
    /// key is the test and the files its row names.
    /// Verifies: C-BUDGETS-1
    #[test]
    fn a_counted_scenario_s_cell_names_no_commit_and_its_inputs_are_paths_from_the_root() {
        let base = "0123456789abcdef0123456789abcdef01234567";
        let row = |unit: &str, scope: &str, bound: &str, instrument: &str, keyed: &str| {
            table(&format!(
                "work\tthe work's {unit}\t{unit}\t{scope}\tcount-gate\t{bound}\texact\t\
                 {instrument}\t0498\tSTD-PERF-03\tcrates/a/src/lib.rs::fails\t{keyed}why\n"
            ))
        };
        let test = "test:atomos-a/test/counted/work";
        for (text, fault) in [
            (
                row(
                    "instructions",
                    test,
                    "+1 %",
                    CALLGRIND,
                    &format!("accepted: +3 % for {base}\t"),
                ),
                "accepted: +<n> % on a counted scenario's",
            ),
            (
                row(
                    "steps",
                    "project:office",
                    "<= 9",
                    "crates/a/src/lib.rs::measured",
                    "inputs: examples/ci\t",
                ),
                "names inputs, which only a counted scenario's row does",
            ),
            (
                row("instructions", test, "+1 %", CALLGRIND, "inputs: ../ci\t"),
                "`../ci` is no input",
            ),
            (
                row("instructions", test, "+1 %", CALLGRIND, "inputs: a  b\t"),
                "`` is no input",
            ),
            (
                row("instructions", test, "+1 %", CALLGRIND, "inputs: /etc\t"),
                "`/etc` is no input",
            ),
        ] {
            let said = read(&text).into_iter().next().expect("a row");
            assert!(
                matches!(&said, Err(Wrong { why, .. }) if why.contains(fault)),
                "{fault}: {said:?}"
            );
        }
    }

    /// Partition of a test's file: a test at the top, one in an inline
    /// module, one in a module the file does not hold inline, no such
    /// test, a file that is no Rust; and of a literal's path: down, up,
    /// above the root, only the way, a format's braces. Oracle: the
    /// coordinator's ruling of 2026-12-28 -- the key is the test function's
    /// own item, its comments and attributes left out, and the files it
    /// opens are the literals that name a path.
    /// Verifies: C-BUDGETS-1
    #[test]
    fn a_test_is_read_as_its_item_and_its_literals_as_paths() {
        let file = "/// The test.\n#[test]\nfn top() {\n    // a comment\n    let _ = \"a/b\";\n}\n\
                    mod inner {\n    mod deeper {\n        #[test]\n        fn work() { \
                    assert!(true, \"{}\", concat!(\"x\", \"y\")); }\n    }\n}\nmod outside;\n";
        let top = super::test_item("t.rs", file.as_bytes(), "top").expect("top");
        assert_eq!(top.literals, ["a/b"]);
        assert!(
            top.text.starts_with("fn top")
                && !top.text.contains("comment")
                && !top.text.contains("The test"),
            "{}",
            top.text
        );
        let deep = super::test_item("t.rs", file.as_bytes(), "inner::deeper::work").expect("work");
        assert_eq!(deep.literals, ["{}", "x", "y"]);
        for absent in ["work", "inner::work", "outside::work", "inner::deeper::top"] {
            assert_eq!(
                super::test_item("t.rs", file.as_bytes(), absent),
                None,
                "{absent}"
            );
        }
        assert_eq!(super::test_item("t.rs", b"fn (", "top"), None);
        for (from, literal, path) in [
            (
                "crates/a",
                "tests/../../../examples/ci",
                Some("examples/ci"),
            ),
            (
                "crates/a/tests",
                "data/./one.bin",
                Some("crates/a/tests/data/one.bin"),
            ),
            ("crates/a", "/data/one.bin", Some("crates/a/data/one.bin")),
            ("crates/a", "tests/../../../..", None),
            ("crates/a", "tests/..", None),
            ("crates/a", "", None),
            ("crates/a", "{}/data", None),
            ("crates/a", "a\nb", None),
        ] {
            assert_eq!(
                super::resolved(from, literal).as_deref(),
                path,
                "{from} {literal}"
            );
        }
    }

    /// Exhaustive over rule 45's classes and the units: the table that
    /// says which unit and which bound each class admits. Oracle: rule 45,
    /// a gate counts what the code controls, and decision 0279's table of
    /// the four classes.
    /// Verifies: STD-PERF-03
    #[test]
    fn each_class_admits_the_units_and_bounds_rule_45_gives_it() {
        let admitted = |gate: Gate| -> Vec<&str> {
            Unit::ALL
                .into_iter()
                .filter(|unit| unit.admitted_by(gate))
                .map(Unit::word)
                .collect()
        };
        assert_eq!(
            admitted(Gate::Count),
            [
                "steps",
                "bytes",
                "packages",
                "components",
                "frames",
                "calls",
                "files",
                "entries",
                "exponent",
                "instructions",
                "allocations"
            ]
        );
        assert_eq!(admitted(Gate::Processor), ["processor-seconds", "exponent"]);
        assert_eq!(
            admitted(Gate::Regression),
            ["processor-seconds", "wall-seconds"]
        );
        assert_eq!(admitted(Gate::Measurement).len(), Unit::ALL.len());
        let bounds = ["= 1", "<= 1", "level", "+1 %", "+0 %", "-"]
            .map(|said| Bound::written(said).unwrap_or_else(|| panic!("{said} is a bound")));
        let held = |gate: Gate| -> Vec<String> {
            bounds
                .iter()
                .filter(|bound| bound.admitted_by(gate))
                .map(ToString::to_string)
                .collect()
        };
        assert_eq!(held(Gate::Count), ["= 1", "<= 1", "level", "+1 %", "+0 %"]);
        assert_eq!(held(Gate::Processor), ["<= 1", "level"]);
        assert_eq!(held(Gate::Regression), ["+1 %"]);
        assert_eq!(held(Gate::Measurement), ["-"]);
        for gate in Gate::ALL {
            assert_eq!(Gate::written(gate.word()), Some(gate));
            assert_eq!(gate.gates(), gate != Gate::Measurement);
        }
        for unit in Unit::ALL {
            assert_eq!(Unit::written(unit.word()), Some(unit));
        }
        assert!(
            !Bound::written("+0 %").is_some_and(|bound| bound.admitted_by(Gate::Regression)),
            "a regression's shift of nothing fails every change"
        );
        assert_eq!(Bound::written("+3 %").and_then(Bound::shift), Some(0.03));
        assert_eq!(Bound::written("<= 1").and_then(Bound::shift), None);
        // A change of the bound's kind no order compares is looser either
        // way: the moving level made a fixed bound, a count a shift.
        assert!(Bound::AtMost(Amount(1)).looser_than(Bound::Level));
        assert!(Bound::Level.looser_than(Bound::Exactly(Amount(1))));
        assert!(Bound::Shift(Amount(1)).looser_than(Bound::AtMost(Amount(1))));
        assert!(!Bound::Level.looser_than(Bound::Level));
    }

    /// Boundary values of a written number: no digits, a point at an end,
    /// three places and four, the largest a `u64` of thousandths holds.
    /// Oracle: the decimal's own value, in thousandths.
    /// Verifies: C-BUDGETS-1
    #[test]
    fn a_number_is_read_in_thousandths_and_said_as_written() {
        for (written, thousandths) in [
            ("0", 0),
            ("230", 230_000),
            ("0.75", 750),
            ("12.5", 12_500),
            ("1.001", 1001),
            ("18446744073709551", 18_446_744_073_709_551_000),
        ] {
            let amount = Amount::written(written).unwrap_or_else(|| panic!("{written}"));
            assert_eq!(amount.thousandths(), thousandths, "{written}");
            assert_eq!(amount.to_string(), written);
        }
        for refused in [
            "",
            ".5",
            "5.",
            "1.0001",
            "-1",
            "1e3",
            "18446744073709552",
            "a",
        ] {
            assert_eq!(Amount::written(refused), None, "{refused}");
        }
        assert_eq!(
            Amount::written("1.50").map(|amount| amount.to_string()),
            Some("1.5".to_owned())
        );
    }

    /// Partition of an absolute budget's scope: a test of a test target,
    /// one of the library by its module path, and scopes short of a part,
    /// with a part empty, of another kind, or with a `/` in the test; and
    /// a row the judgement measures against one another instrument
    /// measures.
    /// Oracle: the scope's form, `test:<crate>/<target>/<test>`, the target
    /// as cargo names it.
    /// Verifies: C-BUDGETS-3
    #[test]
    fn an_absolute_budget_s_scope_names_its_test_by_crate_target_and_name() {
        assert_eq!(
            Tested::written("test:atomos-a/test/speed/the_work_keeps_its_budget"),
            Some(Tested {
                krate: "atomos-a".to_owned(),
                target: "test/speed".to_owned(),
                test: "the_work_keeps_its_budget".to_owned(),
            })
        );
        assert_eq!(
            Tested::written("test:atomos-a/lib/atomos_a/way::tests::the_frame_is_converted")
                .map(|tested| (tested.target, tested.test)),
            Some((
                "lib/atomos_a".to_owned(),
                "way::tests::the_frame_is_converted".to_owned()
            ))
        );
        // Each scope read is written back as it was.
        for scope in [
            "test:atomos-a/test/speed/the_work_keeps_its_budget",
            "test:atomos-a/lib/atomos_a/way::tests::the_frame_is_converted",
        ] {
            assert_eq!(
                Tested::written(scope)
                    .map(|tested| tested.scope())
                    .as_deref(),
                Some(scope)
            );
        }
        for refused in [
            "test:atomos-a/test/speed",
            "test:atomos-a//speed/the_work",
            "test:/test/speed/the_work",
            "test:atomos-a/test/speed/",
            "test:atomos-a/test/speed/the/work",
            "crate:atomos-a/test/speed/the_work",
        ] {
            assert_eq!(Tested::written(refused), None, "{refused}");
        }
        let row = |instrument: &str| {
            format!(
                "work\tthe work's processor time\tprocessor-seconds\t\
                 test:atomos-a/test/speed/the_work\tcpu-gate\t<= 0.01\tthe runs alone\t\
                 {instrument}\t0427\tSTD-PERF-03\tcrates/a/src/lib.rs::fails\tten ms\n"
            )
        };
        let absolute = read(&table(&row(ABSOLUTE)));
        assert!(
            matches!(absolute.as_slice(), [Ok(budget)] if budget.is_absolute()),
            "{absolute:?}"
        );
        let other = read(&table(&row("crates/a/src/lib.rs::judged_where")));
        assert!(
            matches!(other.as_slice(), [Ok(budget)] if !budget.is_absolute()),
            "{other:?}"
        );
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Property: looser is a strict order within a kind of bound -- a
        /// bound is never looser than itself, and of two numbers of one
        /// kind exactly the larger is looser; the moving level made a fixed
        /// bound, or a fixed one the level, a change no order compares, is
        /// looser either way.
        /// Oracle: what a bound admits, the set of values it lets pass.
        /// Verifies: C-BUDGETS-2
        #[test]
        fn a_bound_is_looser_exactly_where_it_admits_more(a in 0_u64..1_000_000, b in 0_u64..1_000_000) {
            let (a, b) = (Amount(a), Amount(b));
            for make in [Bound::Exactly, Bound::AtMost, Bound::Shift] {
                prop_assert!(!make(a).looser_than(make(a)));
                prop_assert_eq!(make(b).looser_than(make(a)), b > a);
            }
            prop_assert_eq!(Bound::AtMost(b).looser_than(Bound::Exactly(a)), b > a || (b == a && a.0 > 0));
            prop_assert!(Bound::AtMost(b).looser_than(Bound::Level));
            prop_assert!(Bound::Exactly(b).looser_than(Bound::Level));
            prop_assert!(Bound::Level.looser_than(Bound::AtMost(a)));
            prop_assert!(Bound::Shift(a).looser_than(Bound::AtMost(b)));
            prop_assert!(!Bound::Level.looser_than(Bound::Level));
        }
    }

    /// What [`super::BASE`] finds of a change of one step from the base
    /// `base` to `now`, the base the tree before it, on the day the cases
    /// of a change are judged on.
    fn held(base: &Tree, now: &Tree) -> Vec<Finding> {
        super::held_against_base(&Change {
            before: base,
            parent: base,
            tree: now,
            grants: base,
            earlier: &[base],
            today: Day::written("2026-12-24").expect("a day"),
        })
    }

    /// What [`held`] finds of a change from a table `base` to `now`.
    fn change(base: &str, now: &str) -> Vec<Finding> {
        let tree = |text: &str| {
            let mut tree = Tree::new();
            tree.insert(LIST, text.as_bytes());
            tree
        };
        held(&tree(base), &tree(now))
    }

    /// State transition of a count's bound across a change: kept,
    /// tightened, loosened with the base's reason, loosened with its own.
    /// Oracle: decision 0279 section 4, a count loosens with the reason
    /// the change cites.
    /// Verifies: C-BUDGETS-2
    #[test]
    fn a_count_loosens_only_with_the_reason_the_change_cites() {
        // Marked as following from the configuration: its reason suffices.
        let followed =
            |bound: &str, why: &str| counted(bound, &format!("follows: configuration\t{why}"));
        let base = table(&followed("<= 10", "ten steps"));
        let judged = |now: &str| change(&base, &table(now));
        assert_eq!(judged(&followed("<= 10", "ten steps")), []);
        assert_eq!(judged(&followed("<= 9", "ten steps")), []);
        let found = judged(&followed("<= 11", "ten steps"));
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].message.starts_with("warm-steps: count-gate <= 10 steps by crates/a/src/lib.rs::measured at the base, count-gate <= 11 steps by crates/a/src/lib.rs::measured now: a count that follows from the configuration loosens with the reason"), "{found:?}");
        assert_eq!(
            judged(&followed(
                "<= 11",
                "eleven: the office gains a machine (M15.70)"
            )),
            []
        );
        // Not marked, an invariant: its reason does not suffice, the
        // owner's grant does; and the mark added is a loosening itself.
        let unmarked = table(&counted("<= 10", "ten steps"));
        let invariant = |now: &str| change(&unmarked, &table(now));
        for now in [
            counted("<= 11", "eleven: a reason of its own"),
            followed("<= 10", "ten steps"),
        ] {
            let found = invariant(&now);
            assert!(
                matches!(found.as_slice(), [finding] if finding.message.contains("a count that does not follow from the configuration")),
                "{now}: {found:?}"
            );
        }
        // Made a measurement, the gate taken away: a loosening too.
        let measured = "warm-steps\tsteps a warm build runs\tsteps\tproject:office\tmeasurement\t-\t\
                        exact\tcrates/a/src/lib.rs::measured\t0204\tSTD-BUILD-01\t-\tten steps\n";
        assert_eq!(judged(measured).len(), 1);
        // Counted in another unit or by another instrument at the same
        // bound: a loosening no order compares.
        for (from, to) in [
            ("\tsteps\t", "\tbytes\t"),
            ("lib.rs::measured", "lib.rs::other"),
        ] {
            let moved = followed("<= 10", "ten steps").replacen(from, to, 1);
            assert_eq!(judged(&moved).len(), 1, "{moved}");
        }
        // The gate's row gone: retired only once it is a measurement.
        let dropped = judged("");
        assert!(
            matches!(dropped.as_slice(), [found] if found.message.contains("drops the count-gate warm-steps")),
            "{dropped:?}"
        );
        let retired = change(&table(measured), &table(""));
        assert_eq!(retired, []);
        // A base without the table compares no row.
        assert_eq!(change("", &table(&counted("<= 99", "a"))).len(), 0);
    }

    /// Partition of the mark `follows:` over what it may stand on: a count
    /// of a project, held above nought -- and a mark that is none, one on a
    /// cpu gate, a stage's count, an exponent and a count held to nought.
    /// Oracle: a count follows from a configuration only where there is
    /// one, and an invariant or a growth is atomos's own.
    /// Verifies: C-BUDGETS-1
    #[test]
    fn only_a_count_of_what_has_a_configuration_follows_from_it() {
        let marked = |row: String| {
            read(&table(&row.replacen(
                "\tten steps",
                "\tfollows: configuration\tten steps",
                1,
            )))
        };
        let good = marked(counted("<= 10", "ten steps"));
        assert!(
            matches!(good.as_slice(), [Ok(budget)] if budget.follows),
            "{good:?}"
        );
        let refused = |row: String, fault: &str| {
            let said = read(&table(&row));
            assert!(
                matches!(said.as_slice(), [Err(Wrong { why, .. })] if why.contains(fault)),
                "{fault}: {said:?}"
            );
        };
        refused(
            counted("<= 10", "follows: the moon\tten steps"),
            "`follows: the moon` is no mark",
        );
        for (from, to, why) in [
            (
                "project:office",
                "stage:commit",
                "its scope has no configuration",
            ),
            ("count-gate\t<= 10", "count-gate\t= 0", "held to nought"),
            ("\tsteps\t", "\texponent\t", "an exponent is the growth"),
            (
                "\tsteps\tproject:office\tcount-gate",
                "\tprocessor-seconds\tproject:office\tcpu-gate",
                "it is no count gate",
            ),
        ] {
            refused(
                counted("<= 10", "follows: configuration\tten steps").replacen(from, to, 1),
                why,
            );
        }
    }

    /// State transition of a new row: added with a shift it accepts for a
    /// release, with and without the owner's grant. Oracle: C-BUDGETS-2 --
    /// a row the base has not still takes the grant for its acceptance.
    /// Verifies: C-BUDGETS-2
    #[test]
    fn a_new_row_s_acceptance_takes_the_owner_s_grant() {
        let commit = "0123456789abcdef0123456789abcdef01234567";
        let row = |granted: &str| {
            table(&format!(
                "bench-x\tthe cold build\tprocessor-seconds\tscenario:x\tab-regression\t+3 %\t\
                 the interval\tbench:x\t0191\tSTD-BUILD-01\tcrates/a/src/lib.rs::fails\t\
                 accepted: +10 % for {commit}\t{granted}minutes\n"
            ))
        };
        let found = change("", &row(""));
        assert!(
            matches!(found.as_slice(), [finding] if finding.message.contains("bench-x: accepts +10 %")),
            "{found:?}"
        );
        let mut base = Tree::new();
        base.insert(
            super::QUESTIONS,
            "| Q-900 | Granted: ci/budgets.tsv's bench-x may take 10 % more |\n",
        );
        let mut tree = Tree::new();
        tree.insert(LIST, row("granted: Q-900\t"));
        let granted = held(&base, &tree);
        assert_eq!(granted, []);
    }

    /// Fault injection into the tree the rows name: a table that is no
    /// UTF-8, a scenarios' file and an instrument's file that do not parse,
    /// a trait's function as an instrument, a scenario with two rows of its
    /// shift; and a row short of columns, a bound not of its class, a
    /// figure column. Oracle: C-BUDGETS-1 names each fault and nothing
    /// passes unread.
    /// Verifies: C-BUDGETS-1
    #[test]
    fn a_tree_the_rows_cannot_be_held_to_is_said_by_its_fault() {
        let mut broken = Tree::new();
        broken.insert(LIST, vec![0xff_u8, 0xfe]);
        let found = super::held_rows(&broken);
        assert!(
            matches!(found.as_slice(), [finding] if finding.message == "is no UTF-8 text"),
            "{found:?}"
        );
        let shift = |id: &str| {
            format!(
                "{id}\tthe cold build\tprocessor-seconds\tscenario:x\tab-regression\t+3 %\t\
                 the interval\tbench:x\t0191\tSTD-BUILD-01\tcrates/a/src/lib.rs::fails\tminutes\n"
            )
        };
        let mut twice = Tree::new();
        twice.insert(
            LIST,
            table(&format!("{}{}", shift("bench-x"), shift("bench-x-again"))),
        );
        twice.insert(SCENARIOS, "fn (");
        let found = super::held_rows(&twice);
        assert!(
            found.iter().any(|finding| finding
                .message
                .contains("bench:x has a second row of its processor time's shift")),
            "{found:?}"
        );
        assert!(
            found.iter().any(|finding| finding.path == SCENARIOS),
            "the scenarios' file that does not parse is said: {found:?}"
        );
        let mut code = Tree::new();
        code.insert(
            "crates/a/src/lib.rs",
            "pub trait Measures {\n    fn measured(&self);\n}\n",
        );
        code.insert("crates/b/src/lib.rs", "fn (");
        let holdings = Holdings::of(&code);
        let functions = holdings
            .functions("crates/a/src/lib.rs", ROWS_ID)
            .unwrap_or_default();
        assert!(functions.every.contains("measured"));
        assert!(matches!(
            holdings.functions("crates/b/src/lib.rs", ROWS_ID),
            Err(super::Unheld::Unreadable { .. })
        ));
        for (row, fault) in [
            (
                &shift("bench-x").replace("+3 %", "<= 3") as &str,
                "a ab-regression is held by +<n> %",
            ),
            (
                &counted("= 0", "a")
                    .replace("count-gate\t= 0", "cpu-gate\t= 0")
                    .replace("\tsteps\t", "\tprocessor-seconds\t") as &str,
                "a cpu-gate is held by <= <n> or level",
            ),
            (
                &counted("= 0", "a")
                    .replace("count-gate\t= 0", "measurement\t= 0")
                    .replace("lib.rs::fails", "lib.rs::other") as &str,
                "a measurement is held by no bound",
            ),
            (
                &counted("= 0", "a").replace("count-gate\t= 0", "count-gate\t-") as &str,
                "a count-gate is held by = <n>, <= <n>, level, or +<n> % against the base where \
                 callgrind counts it, not `-`",
            ),
        ] {
            let said = read(&table(row));
            assert!(
                matches!(said.as_slice(), [Err(Wrong { why, .. })] if why.contains(fault)),
                "{fault}: {said:?}"
            );
        }
        // A row of other columns than the table declares is C-LISTS-1's,
        // and never read here; one handed over all the same is refused.
        let short = super::budget(&crate::lists::Listed {
            line: 4,
            named: vec!["a".to_owned(); 3],
            keyed: Vec::new(),
            debt: false,
            granted: None,
            why: "w".to_owned(),
        });
        assert_eq!(short, Err(super::Misread::Count(3)));
        let figured = read("# kind: data\n# columns:\tid\t#ms\twhy\n");
        assert!(
            matches!(figured.as_slice(), [Err(Wrong { line: 0, why })] if why.contains("declares the columns id #ms why")),
            "{figured:?}"
        );
    }

    /// State transition of a shift accepted for a release across a
    /// change: kept, raised, moved to another release, taken on by a row
    /// that was a measurement. Oracle: C-BUDGETS-2, an acceptance anew is
    /// justified as a looser bound is; a measurement made a gate tightens.
    /// Verifies: C-BUDGETS-2
    #[test]
    fn a_shift_accepted_anew_takes_its_justification_and_one_kept_none() {
        let commit = "0123456789abcdef0123456789abcdef01234567";
        let row = |class: &str, bound: &str, accepted: &str| {
            format!(
                "bench-x\tthe cold build\tprocessor-seconds\tscenario:x\t{class}\t{bound}\t\
                 the interval\tbench:x\t0191\tSTD-BUILD-01\tcrates/a/src/lib.rs::fails\t\
                 {accepted}granted: Q-900\tminutes\n"
            )
        };
        let base = table(&row(
            "ab-regression",
            "+3 %",
            &format!("accepted: +10 % for {commit}\t"),
        ));
        let judged = |now: &str| change(&base, &table(now));
        assert_eq!(
            judged(&row(
                "ab-regression",
                "+3 %",
                &format!("accepted: +10 % for {commit}\t")
            )),
            []
        );
        for anew in [
            format!("accepted: +12 % for {commit}\t"),
            format!("accepted: +10 % for {}\t", "f".repeat(40)),
        ] {
            let found = judged(&row("ab-regression", "+3 %", &anew));
            assert!(
                matches!(found.as_slice(), [finding] if finding.message.contains("processor time loosens only by the owner's grant")),
                "{anew}: {found:?}"
            );
        }
        let measured = table(
            &row("measurement", "-", "")
                .replace("lib.rs::fails", "lib.rs::none")
                .replace("crates/a/src/lib.rs::none", "-"),
        );
        let gated = change(
            &measured,
            &table(&row(
                "ab-regression",
                "+3 %",
                &format!("accepted: +10 % for {commit}\t"),
            )),
        );
        assert_eq!(gated, []);
    }
}
