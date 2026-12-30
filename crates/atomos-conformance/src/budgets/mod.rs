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
//!   string literal among them ([`test_item`]); and a cell's roadmap row
//!   one the roadmap holds.
//! - **C-BUDGETS-2** (`BASE`), over a change: a bound looser than the
//!   base's, a gate made a measurement and a budget dropped while what it
//!   measures stands each need their justification -- for a count, the
//!   reason the change cites in the row; for processor time, the owner's
//!   grant, a question settled on the base; for wall time, a measurement
//!   record the change brings. A decided trade is the row's cell,
//!   `accepted: <bound> by <decision> for <row> until <day>` ([`Accepted`],
//!   the one place a regression is accepted), justified by its decision as
//!   the row's class holds it, never by the row's `granted:`, which
//!   justifies the row's own bound: a cell on a row the base has none on,
//!   or a second step beyond the base's -- a looser bound by a decision of
//!   its own -- cites a decision the base records of the row, the owner's
//!   grant no row cited before for processor time and counts, with a
//!   measurement record the change brings for wall time, and ends on a day
//!   still to come within a list's horizon. A cell renewed keeps its
//!   decision and moves its day alone, by a fresh grant in the row's
//!   `granted:`; a bound tightened, its day kept, may cite a decision of
//!   its own the base records; any other decision changed without a looser
//!   bound, or a bound loosened by the same decision, is refused. A gate is retired by making it a measurement,
//!   with its justification, before its row goes.
//!
//! **The cell's readers** ([`Budget::standing`]): every verdict over a row
//! that admits a cell -- the bench's A/B regression against the release
//! before, the `counts` stage's against the change's base, stage 1's bound
//! (`atomos_ci::times`), the tests that hold a count to their row -- fails
//! above the row's own bound unless the cell holds and accepts it, and
//! names the cell it used ([`READERS`], [`reads_cells`]). On a row compared
//! with a version before the cell accepts the step once: it is spent once
//! the version before's row holds it ([`Before`], one rule for the bench
//! and the `counts` stage). Past its last day a cell accepts nothing in any
//! reader, and the release tier's `budgets` stage fails on it
//! ([`lapsed`]). A measurement, and a
//! row whose verdict reads no cell -- an absolute budget, judged by its
//! test's own number -- admit none.
//!
//! The table is data (CONTRIBUTING §10, C-LISTS-1): a row states a bound,
//! no breach; the lists' rules hold its form and its grants as every
//! list's.

mod cases;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use syn::visit::Visit;

use crate::lists::questions::{is_question, questions};
use crate::obsolete::{Decision, Records};
use crate::{
    Change, ChangeRule, Class, Compared, Day, Finding, Reach, Reads, Rule, Set, Tree, syntax,
};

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

    /// The number it holds its quantity to, at most or exactly: none for
    /// a shift, the judge's level or a measurement.
    #[must_use]
    pub fn number(self) -> Option<Amount> {
        match self {
            Self::Exactly(amount) | Self::AtMost(amount) => Some(amount),
            Self::Shift(_) | Self::Level | Self::Recorded => None,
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
    /// The decided trade its verdict accepts beside the row's own bound,
    /// which stands: its cell, `accepted: <bound> by <decision> for <row>
    /// until <day>`.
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

/// A decided trade, the one place a regression is accepted (study
/// qualityconcept §7.2 item 3): a looser bound the row's verdict accepts
/// beside the row's own, which stands, by a decision, for the work of a
/// roadmap row, until a day -- `accepted: +10 % by D-20261229-0100 for
/// M0.600 until 2027-01-12`, the reason in the row's why.
///
/// On a row whose verdict compares with a version before -- an A/B
/// regression's, against the release before; a counted scenario's,
/// against the change's base -- the cell accepts the step once: it holds
/// while the version before's row lacks its trade, and is spent once that
/// holds it, the step landed or released ([`Accepted::standing`]). A
/// second step beyond it takes a decision of its own and a looser bound,
/// never the one without the other; a cell renewed keeps its decision and
/// moves its day alone, by a fresh grant in the row's `granted:`
/// (C-BUDGETS-2). Past its day a cell accepts nothing, in every reader,
/// and the release tier fails ([`lapsed`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Accepted {
    /// The bound accepted, looser than the row's own and of its kind: a
    /// shift, `+<n> %`, on a row held by one; at most a number, `<= <n>`,
    /// on a row held to one.
    pub bound: Bound,
    /// The decision that made the trade: a settled question, `Q-<n>`, or a
    /// registered decision, `D-<YYYYMMDD>-<HHMM>`, either recorded on the
    /// change's base before a cell cites it (C-BUDGETS-2).
    pub decision: Decision,
    /// The roadmap row whose work the trade is for, which the roadmap
    /// holds (C-BUDGETS-1).
    pub row: String,
    /// Its last day: past it, the release tier fails.
    pub until: Day,
}

impl Accepted {
    /// Whether its last day has passed on `today`.
    #[must_use]
    pub fn lapsed(&self, today: Day) -> bool {
        self.until < today
    }

    /// Whether it is another trade than the cell `before`: a looser bound
    /// by another decision. Its roadmap row and its day are the trade's
    /// bookkeeping, and neither a decision without a looser bound nor a
    /// looser bound without a decision of its own is a step decided anew --
    /// each is the trade of `before`, written again.
    #[must_use]
    pub fn trades_anew(&self, before: &Self) -> bool {
        self.bound.looser_than(before.bound) && self.decision != before.decision
    }

    /// Whether the version before's row, whose cell is `before`, holds its
    /// trade already ([`Accepted::trades_anew`]), so that the step it
    /// accepted has landed and it accepts nothing more: the rule of a cell
    /// spent, on a row compared with a version before.
    #[must_use]
    pub fn spent_by(&self, before: Option<&Self>) -> bool {
        before.is_some_and(|before| !self.trades_anew(before))
    }

    /// What it does for a verdict on `today`, the version before's cell
    /// `before` where its row compares with one ([`Budget::compares`]):
    /// spent where that holds its trade, lapsed past its last day, else it
    /// holds. Every reader judges by it, so that no verdict accepts by a
    /// cell spent or lapsed.
    #[must_use]
    pub fn standing(&self, before: Option<&Self>, today: Day) -> Standing<'_> {
        if self.spent_by(before) {
            Standing::Spent(self)
        } else if self.lapsed(today) {
            Standing::Lapsed(self)
        } else {
            Standing::Holds(self)
        }
    }
}

impl fmt::Display for Accepted {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            formatter,
            "accepted: {} by {} for {} until {}",
            self.bound,
            self.decision.id(),
            self.row,
            self.until
        )
    }
}

/// What a row's cell does for the verdict over the row ([`Budget::standing`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Standing<'a> {
    /// It accepts beside the row's own bound.
    Holds(&'a Accepted),
    /// The version before holds it already: it accepted the step that
    /// landed, and accepts nothing more -- a verdict it would be needed for
    /// fails, saying to take it out.
    Spent(&'a Accepted),
    /// Its last day has passed: it accepts nothing -- a verdict it would
    /// be needed for fails, saying to mend the regression or renew it.
    Lapsed(&'a Accepted),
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

    /// Whether its verdict compares with a version before: an A/B
    /// regression's, against the release before, or a counted scenario's,
    /// against the change's base.
    #[must_use]
    pub fn compares(&self) -> bool {
        self.gate == Gate::Regression || self.is_counted()
    }

    /// What its cell does for its verdict on `today`, the version before's
    /// row of the same id `before` -- none where that has none: none where
    /// it has no cell; else as [`Accepted::standing`] says, the version
    /// before weighed only where the row compares with one.
    #[must_use]
    pub fn standing(&self, before: Option<&Self>, today: Day) -> Option<Standing<'_>> {
        let accepted = self.accepted.as_ref()?;
        let before = before
            .filter(|_| self.compares())
            .and_then(|before| before.accepted.as_ref());
        Some(accepted.standing(before, today))
    }

    /// The verdict over a row held to a number on `today`, by `within`,
    /// whether what was measured is within a number: within its own bound;
    /// else within its cell's while the cell holds, said with the cell --
    /// `Ok`, said as a part of a sentence. A reader among [`READERS`]
    /// judges by it, so that the verdict names the cell where it was
    /// needed, and only there, and a cell past its day accepts nothing.
    ///
    /// # Errors
    ///
    /// [`Beyond`]: beyond the row's bound and its cell's, beyond the row's
    /// bound with its cell past its day, or a row held to no number.
    pub fn held_by(&self, today: Day, within: impl Fn(Amount) -> bool) -> Result<String, Beyond> {
        let Some(own) = self.bound.number() else {
            return Err(Beyond::Unnumbered(self.bound));
        };
        if within(own) {
            return Ok(format!("within its bound, {}", self.bound));
        }
        let Some(cell) = &self.accepted else {
            return Err(Beyond::Bound(self.bound));
        };
        if cell.lapsed(today) {
            return Err(Beyond::Lapsed {
                bound: self.bound,
                cell: cell.clone(),
                today,
            });
        }
        match cell.bound.number() {
            Some(number) if within(number) => Ok(format!(
                "above its bound, {}, and accepted by its row's cell, {cell}",
                self.bound
            )),
            _ => Err(Beyond::Cell {
                bound: self.bound,
                cell: cell.clone(),
            }),
        }
    }
}

/// What a cell past its last day leaves its owner to do: mend the
/// regression and take the cell out, or renew the cell -- its decision
/// kept, a later day, by a fresh grant in its row's `granted:`; a second
/// step takes a decision of its own and a looser bound (C-BUDGETS-2).
pub const RENEWED: &str = "mend the regression and take the cell out, or renew the cell: its \
                           decision kept and its day moved alone, by a fresh grant in its row's \
                           granted:";

/// Why a reader's verdict over a row fails ([`Budget::held_by`]).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Beyond {
    /// What was measured is above the row's bound, and the row has no cell.
    #[error("above its bound, {0}")]
    Bound(Bound),
    /// What was measured is above the row's bound and its cell's number.
    #[error("above its bound, {bound}, and its row's cell, {cell}, too")]
    Cell {
        /// The row's own bound.
        bound: Bound,
        /// Its cell.
        cell: Accepted,
    },
    /// What was measured is above the row's bound, and the row's cell is
    /// past its last day.
    #[error(
        "above its bound, {bound}, and its row's cell, {cell}, is past its last day, it is \
             {today}, and accepts nothing: {RENEWED}"
    )]
    Lapsed {
        /// The row's own bound.
        bound: Bound,
        /// Its cell.
        cell: Accepted,
        /// The day it was judged on.
        today: Day,
    },
    /// The row is held to no number a reader of one judges by.
    #[error("held to no number, {0}: a reader of a number judges nothing by it")]
    Unnumbered(Bound),
}

/// The version before's table, as a candidate's cells are spent against
/// it ([`Budget::standing`]): the change's base's for the `counts` stage,
/// the release before's for the bench -- one rule for both readers. Each
/// row is read alone; a row the candidate's reader refuses, and a whole
/// table it refuses -- its columns another version's -- holds no cell, so
/// that no cell of it is spent, said once beside the rows.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Before {
    /// Its rows the candidate's reader reads, by their ids.
    pub rows: BTreeMap<String, Budget>,
    /// What of it holds no cell, said once; none where every row read.
    pub said: Option<String>,
}

impl Before {
    /// The version before's table `text` -- none where it has none --
    /// named `place` where it is said: "the change's base", "the release
    /// before".
    #[must_use]
    pub fn read(text: Option<&str>, place: &str) -> Self {
        let Some(text) = text else {
            return Self {
                rows: BTreeMap::new(),
                said: Some(format!("{place} holds no {LIST}: no cell is spent by it")),
            };
        };
        let (read, refused): (Vec<_>, Vec<_>) = read(text).into_iter().partition(Result::is_ok);
        let said = refused.iter().find_map(|row| row.as_ref().err()).map(|first| {
            format!(
                "the candidate's reader refuses {} of the rows of {place}'s {LIST}, the first at \
                 line {}: {}: they hold no cell, and no cell of theirs is spent",
                refused.len(),
                first.line,
                first.why
            )
        });
        Self {
            rows: read
                .into_iter()
                .filter_map(Result::ok)
                .map(|budget| (budget.id.clone(), budget))
                .collect(),
            said,
        }
    }
}

/// Every cell of the table `text` whose last day has passed on `today`,
/// said with its line and its row: what the release tier fails on
/// (`atomos_ci::budgets`; 02-releasepointer's condition (i)). A row out of
/// the table's form is C-BUDGETS-1's, and read here as none.
#[must_use]
pub fn lapsed(text: &str, today: Day) -> Vec<String> {
    read(text)
        .into_iter()
        .filter_map(Result::ok)
        .filter_map(|budget| {
            let accepted = budget.accepted.as_ref()?;
            accepted.lapsed(today).then(|| {
                format!(
                    "{LIST}:{}: {}: its cell, {accepted}, is past its last day, it is {today}: \
                     {RENEWED}",
                    budget.line, budget.id
                )
            })
        })
        .collect()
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
    /// A cell out of its form.
    #[error(
        "{id}: `accepted: {written}` is no cell: accepted: <bound> by <decision> for <row> until \
         <day> -- the bound +<n> % or <= <n>, the decision Q-<n> or D-<YYYYMMDD>-<HHMM>, the \
         roadmap row M<milestone>.<item>, the day YYYY-MM-DD"
    )]
    Acceptance {
        /// The row's id.
        id: String,
        /// What it says.
        written: String,
    },
    /// A cell on a row whose verdict reads none.
    #[error("{id}: accepts {accepted}, which {why}")]
    AcceptanceUnread {
        /// The row's id.
        id: String,
        /// The cell's bound.
        accepted: Bound,
        /// Why no verdict reads it.
        why: String,
    },
    /// A cell's bound of another kind than the row's.
    #[error(
        "{id}: accepts {accepted}, no bound of its own {bound}'s kind: a row held by a shift \
         accepts +<n> %, one held to a number <= <n>"
    )]
    AcceptanceKind {
        /// The row's id.
        id: String,
        /// The cell's bound.
        accepted: Bound,
        /// The row's own.
        bound: Bound,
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
    let accepted = acceptance(id, (gate, bound, &instrument), &listed.keyed)?;
    let follows = following(id, (unit, gate, bound), scope, &listed.keyed)?;
    let inputs = inputs_of(id, instrument == Instrument::Callgrind, &listed.keyed)?;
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

/// The instruments, beside the bench's scenarios and callgrind's counts,
/// whose verdict over a row held to a number reads the row's cell from the
/// table: a cell stands on a row whose verdict reads it, and on none other
/// -- an absolute budget's verdict is its test's own number, a test that
/// holds its own constant reads nothing. A reader added is a row here.
pub const READERS: [&str; 7] = [
    // Stage 1's bound (atomos_ci::times::Bound).
    "crates/atomos-ci/src/times.rs::said",
    // The instructions `atomos validate` executes over the reference
    // project, over the reference grown by desks, and what a machine added
    // costs, each row by its own cell (atomos_ci::bench::instructions).
    "crates/atomos-ci/src/bench/instructions.rs::counted",
    "crates/atomos-ci/src/bench/instructions.rs::many",
    "crates/atomos-ci/src/bench/instructions.rs::a_machine",
    // The warm builds' files fetched and entries kept, read through the
    // tests' one reader of the table (crates/atomos-cli/tests/common).
    "crates/atomos-cli/tests/qemu/warmed.rs::fetched_within_the_bound",
    "crates/atomos-cli/tests/qemu/warmed.rs::kept_within_the_bound",
    // The synthetic project's plan's growth.
    "crates/atomos-cli/tests/validate.rs::the_synthetic_project_validates_and_its_plan_grows_no_faster_than_it",
];

/// Whether `instrument`'s verdict reads a row's cell: the bench's, the
/// `counts` stage's, or one of [`READERS`].
#[must_use]
pub fn reads_cells(instrument: &Instrument) -> bool {
    match instrument {
        Instrument::Bench(_) | Instrument::Callgrind => true,
        Instrument::Code(place) => READERS.contains(&place.to_string().as_str()),
    }
}

/// The cell of the row `id` -- of the class, bound and instrument
/// `judged` -- from its keyed columns `keyed`: `accepted: <bound> by
/// <decision> for <row> until <day>`, its bound looser than the row's own
/// and of its kind -- a shift on a row held by one, at most a number on a
/// row held to one -- on a gate whose verdict reads it ([`reads_cells`]).
fn acceptance(
    id: &str,
    (gate, bound, instrument): (Gate, Bound, &Instrument),
    keyed: &[String],
) -> Result<Option<Accepted>, Misread> {
    let Some(written) = keyed
        .iter()
        .find_map(|keyed| keyed.strip_prefix("accepted: "))
    else {
        return Ok(None);
    };
    let read = written.split_once(" by ").and_then(|(accepted, rest)| {
        let (decision, rest) = rest.split_once(" for ")?;
        let (row, until) = rest.split_once(" until ")?;
        Some(Accepted {
            bound: Bound::written(accepted)?,
            decision: Decision::of(decision)?,
            row: atomos_roadmap::is_id(row).then(|| row.to_owned())?,
            until: Day::written(until)?,
        })
    });
    let Some(accepted) = read else {
        return Err(Misread::Acceptance {
            id: id.to_owned(),
            written: written.to_owned(),
        });
    };
    if gate == Gate::Measurement {
        return Err(Misread::AcceptanceUnread {
            id: id.to_owned(),
            accepted: accepted.bound,
            why: "a measurement does not judge: it is recorded, never a gate".to_owned(),
        });
    }
    if !reads_cells(instrument) {
        return Err(Misread::AcceptanceUnread {
            id: id.to_owned(),
            accepted: accepted.bound,
            why: format!(
                "its verdict, {instrument}, does not read: a cell stands on a row whose verdict \
                 reads it -- the bench's, callgrind's counts, or one of budgets::READERS; an \
                 absolute budget is judged by its test's own number, which is loosened with the \
                 row, by the owner's grant"
            ),
        });
    }
    let of_kind = matches!(
        (bound, accepted.bound),
        (Bound::Shift(_), Bound::Shift(_))
            | (Bound::Exactly(_) | Bound::AtMost(_), Bound::AtMost(_))
    );
    if !of_kind {
        return Err(Misread::AcceptanceKind {
            id: id.to_owned(),
            accepted: accepted.bound,
            bound,
        });
    }
    if !accepted.bound.looser_than(bound) {
        return Err(Misread::AcceptanceTight {
            id: id.to_owned(),
            accepted: accepted.bound,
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
            once, a cell of its form on a row whose verdict reads it, for a roadmap row the \
            roadmap holds; and every scenario of the bench has one row of its processor time's \
            shift and one of its wall time's",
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
            measurement, or a trade is accepted in its cell only with its justification -- for a \
            count the reason the change cites, for processor time the owner's grant settled on the \
            base, for wall time a measurement record the change brings --, a cell anew cites a \
            decision the base records and ends on a day to come, and a gate's row goes only once \
            it is a measurement",
    class: Class::Budget,
    places: &[
        LIST,
        FORMER[0],
        FORMER[1],
        MEASUREMENTS,
        QUESTIONS,
        "docs/decisions/",
        "docs/planning/decided.md",
    ],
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
    // The roadmap's rows, read once and only where a cell names one.
    let mut roadmap = None;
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
        if let Some(accepted) = &budget.accepted {
            let rows = roadmap.get_or_insert_with(|| {
                tree.file(atomos_roadmap::PATH)
                    .map_or_else(BTreeMap::new, |bytes| {
                        atomos_roadmap::done(&String::from_utf8_lossy(bytes))
                    })
            });
            if !rows.contains_key(&accepted.row) {
                findings.push(finding(
                    ROWS_ID,
                    budget.line,
                    format!(
                        "{}: its cell is for {}, which {} does not hold: name the roadmap row \
                         whose work the trade is for",
                        budget.id,
                        accepted.row,
                        atomos_roadmap::PATH
                    ),
                ));
            }
        }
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
    let mut findings = cells_wanting(&before, &now, &justify, change.today);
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
    }
    findings
}

/// What C-BUDGETS-2 finds of the cells of the change's rows `now` against
/// the base's rows `before`, judged by `justify` on `today`.
fn cells_wanting(
    before: &[Budget],
    now: &BTreeMap<String, Budget>,
    justify: &Justifying<'_>,
    today: Day,
) -> Vec<Finding> {
    let mut findings = Vec::new();
    // A cell is justified by its own decision, as the row's class holds
    // it, never by the row's grant, which justifies the row's own bound: a
    // cell on a row the base has none on, or one stepping beyond the
    // base's -- a looser bound by a decision of its own -- cites a decision
    // the base records of the table's row, with a last day still to come
    // and within a list's horizon (CONTRIBUTING.md §10). A cell renewed
    // keeps its decision and moves its day alone, by a fresh grant; one
    // tightened may cite a decision of its own.
    for budget in now.values() {
        let Some(accepted) = &budget.accepted else {
            continue;
        };
        let held = before
            .iter()
            .find(|was| was.id == budget.id)
            .and_then(|was| was.accepted.as_ref());
        let wanting: Vec<String> = match held {
            None => justify.traded(budget, accepted, today),
            Some(held) => match (
                accepted.bound.looser_than(held.bound),
                accepted.decision != held.decision,
            ) {
                (true, true) => justify.traded(budget, accepted, today),
                (false, false) if accepted.until > held.until => justify
                    .renewed(budget)
                    .into_iter()
                    .chain(days_wanting(accepted, today))
                    .collect(),
                (false, false) => Vec::new(),
                // Tightened by a decision of its own, its day kept: it gives
                // nothing away, and cites a decision the base records.
                (false, true)
                    if held.bound.looser_than(accepted.bound) && accepted.until <= held.until =>
                {
                    justify
                        .undecided(&budget.id, accepted)
                        .into_iter()
                        .collect()
                }
                (true, false) => vec![format!(
                    "its bound is looser than the base's cell's, {held}, by the same decision: a \
                     second step takes a decision of its own, with the looser bound"
                )],
                (false, true) => vec![format!(
                    "it cites another decision than the base's cell, {held}, with no looser \
                     bound: a cell renewed keeps its decision and moves its day alone, by a \
                     fresh grant in its row's granted:, and a second step takes a decision of its \
                     own with a looser bound"
                )],
            },
        };
        findings.extend(wanting.into_iter().map(|wanting| {
            finding(
                BASE_ID,
                budget.line,
                format!("{}: {accepted}: {wanting}", budget.id),
            )
        }));
    }
    findings
}

/// Why the days of `accepted`, a cell written anew on `today`, do not
/// stand: its last day passed, or further than a list's horizon.
fn days_wanting(accepted: &Accepted, today: Day) -> Vec<String> {
    let mut wanting = Vec::new();
    if accepted.lapsed(today) {
        wanting.push(format!(
            "its last day has passed, it is {today}: a cell is written for a trade still to stand"
        ));
    }
    if accepted.until > today.plus(crate::lists::HORIZON_DAYS) {
        wanting.push(format!(
            "its last day is more than {} days after {today}: a trade is accepted for a time, as \
             a debt of a list is, and decided again to stand longer",
            crate::lists::HORIZON_DAYS
        ));
    }
    wanting
}

/// What justifies a looser budget, read from the base.
struct Justifying<'a> {
    /// The base's measurement records' numbers.
    base_records: BTreeSet<&'a str>,
    /// The base's owner's questions, by id.
    questions: BTreeMap<String, crate::lists::questions::Question>,
    /// The grants and the cells' decisions the rows of the base and of the
    /// change before the step cite already.
    cited: BTreeSet<String>,
    /// The base's records of decisions: its settled questions and its
    /// register's decisions, which a cell's decision is one of.
    decisions: Records,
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
            .flat_map(|budget| {
                budget
                    .granted
                    .into_iter()
                    .chain(budget.accepted.map(|cell| cell.decision.id().to_owned()))
            })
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
            decisions: Records::read(change.grants),
        }
    }

    /// Why the decision the cell `accepted` of the row `id` cites is none
    /// the base records of that trade, where it is none: a question the
    /// base has not, holds open, or whose text names not the table and the
    /// row; a registered decision its register has no entry of, or whose
    /// entry names not the table and the row -- a trade is decided first,
    /// for its row, and its cell cites the decision after.
    fn undecided(&self, id: &str, accepted: &Accepted) -> Option<String> {
        let names = |text: &str| text.contains(LIST) && text.contains(id);
        let recorded = match &accepted.decision {
            Decision::Question(question) => self
                .questions
                .get(question)
                .is_some_and(|question| !question.open && names(&question.text)),
            Decision::Registered(decision) => {
                self.decisions.registered.contains(decision)
                    && self
                        .decisions
                        .said
                        .get(decision)
                        .is_some_and(|entries| names(entries))
            }
        };
        (!recorded).then(|| {
            format!(
                "it cites {}, which the base records as no decision of this trade -- a question \
                 settled in {QUESTIONS}, or an entry of the register of decisions \
                 (docs/decisions/, docs/planning/decided.md), that names {LIST} and the row {id}: \
                 the trade is decided first, and its cell cites it",
                accepted.decision.id()
            )
        })
    }

    /// Why `accepted`, the cell of `budget` trading anew on `today`, does
    /// not stand: its decision none the base records of the row, or none
    /// the row's class takes -- the owner's grant for processor time and
    /// counts, a settled question no row cited before; a measurement record
    /// the change brings, named in the row's measurement column, for wall
    /// time -- or its days out of the time a trade stands. A measurement's
    /// row holds no cell: the table's reader refuses one.
    fn traded(&self, budget: &Budget, accepted: &Accepted, today: Day) -> Vec<String> {
        let classed = if (budget.gate, budget.unit) == (Gate::Regression, Unit::WallSeconds) {
            self.base_records
                .contains(budget.measurement.as_str())
                .then(|| {
                    "a trade of wall time stands with a measurement record the change brings, \
                     named in its row's measurement column"
                        .to_owned()
                })
        } else {
            let id = accepted.decision.id();
            (!is_question(id) || self.cited.contains(id)).then(|| {
                format!(
                    "a trade of processor time or of a count is decided by the owner's grant: its \
                     decision is a question settled on the base, Q-<n>, that names {LIST} and the \
                     row {}, and that no row of the base's cites (decision 0279 section 4)",
                    budget.id
                )
            })
        };
        self.undecided(&budget.id, accepted)
            .into_iter()
            .chain(classed)
            .chain(days_wanting(accepted, today))
            .collect()
    }

    /// Why the renewal of the cell of `budget` -- its decision kept, a
    /// later day -- does not stand: no fresh grant in its row's `granted:`.
    fn renewed(&self, budget: &Budget) -> Option<String> {
        (!self.granted(budget)).then(|| {
            format!(
                "a cell renewed keeps its decision and moves its day by a fresh grant: granted: \
                 Q-<n>, a question settled on the base that names {LIST} and the row {}, and that \
                 no row of the base's cites",
                budget.id
            )
        })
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
mod tests;
