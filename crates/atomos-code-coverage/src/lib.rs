// SPDX-License-Identifier: Apache-2.0

//! Code coverage of the software a project brings (decision 0277 §9, roadmap
//! M3.155): which lines, functions, branches and conditions of each source
//! file ran, and how often -- read from the formats the runtimes' own tools
//! write, joined, and written for whoever reads coverage next.
//!
//! - [`lcov`]: LCOV's tracefile, as geninfo(1) describes it -- read whole,
//!   every record of the format, and written in LCOV 2.2's form. coverage.py
//!   writes it for Python, and most tools read it.
//! - [`v8`]: the coverage V8 keeps for Node.js (`NODE_V8_COVERAGE`), read as
//!   its protocol (the CDP, Chrome's debugging protocol) defines it, and turned into lines and
//!   functions with the source it was taken of.
//! - [`cobertura`]: Cobertura's XML (`coverage-04.dtd`), written for the
//!   forges that read only it -- GitLab's and GitHub's coverage views.
//!
//! The model is one [`Coverage`]: each source file by its path, with what
//! was counted of it. Two of them are joined by [`Coverage::join`], a
//! count by the highest either says. A join is commutative, associative and
//! idempotent: a machine's coverage read twice, or the coverage of two
//! machines of a class taken in either order, gives the same report, and
//! whether a line ran is exact -- what a count says is that it ran at least
//! that often in one process's record.
//!
//! ```
//! use atomos_code_coverage::lcov;
//!
//! let python = lcov::read("TN:\nSF:app/server.py\nDA:1,1\nDA:2,0\nLF:2\nLH:1\nend_of_record\n")?;
//! let again = lcov::read("SF:app/server.py\nDA:2,3\nend_of_record\n")?;
//! let joined = python.join(&again);
//! assert_eq!(joined.lines_hit(), (2, 2));
//! assert_eq!(
//!     lcov::tracefile(&joined)?,
//!     "SF:app/server.py\nDA:1,1\nDA:2,3\nLF:2\nLH:2\nend_of_record\n"
//! );
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! # Why it is a crate of its own
//!
//! One crate per kind of data: the run of `atomos test` reads a machine's
//! coverage, the test daemon converts V8's inside the machine, and the
//! fuzz targets read both formats -- each through this one model.

#![forbid(unsafe_code)]

pub mod cobertura;
pub mod lcov;
pub mod v8;

use std::collections::BTreeMap;
use std::num::NonZeroU32;

/// A line of a source file, counted from 1 as every format here counts.
pub type Line = NonZeroU32;

/// What was counted of every source file, by its path.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Coverage {
    /// Each file, by the path its tool gave it.
    pub files: BTreeMap<String, File>,
}

/// What was counted of one source file.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct File {
    /// How often each line that holds code ran.
    pub lines: BTreeMap<Line, u64>,
    /// Each function, by its name.
    pub functions: BTreeMap<String, Function>,
    /// How often each branch was taken: `None` where the code that decides
    /// it never ran (LCOV's `-`).
    pub branches: BTreeMap<Branch, Option<u64>>,
    /// How often each condition of an MC/DC record was shown to decide its
    /// expression's outcome.
    pub conditions: BTreeMap<Condition, u64>,
}

/// A function of a source file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Function {
    /// The line it starts on.
    pub line: Line,
    /// The line it ends on, where its tool says.
    pub end: Option<Line>,
    /// How often it was called.
    pub count: u64,
}

/// A branch: one edge out of a conditional, as LCOV's `BRDA` names it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Branch {
    /// The line the conditional is on.
    pub line: Line,
    /// Which conditional of the line, counted from 0.
    pub block: u32,
    /// Whether it is an edge an exception takes.
    pub exception: bool,
    /// The edge's name: an index, or an expression a person reads.
    pub branch: String,
}

/// A condition of an MC/DC record: one operand of a decision, in one sense.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Condition {
    /// The line the decision is on.
    pub line: Line,
    /// How many conditions its group has.
    pub group: u32,
    /// Which of them, counted from 0.
    pub index: u32,
    /// Whether it is the change from false to true (`t`) or back (`f`).
    pub to_true: bool,
    /// The condition, as a person reads it.
    pub expression: String,
}

impl Function {
    /// The function both `self` and `other` say, joined: its first line the
    /// earlier, its end the later, its count the higher.
    #[must_use]
    pub fn join(self, other: Self) -> Self {
        Self {
            line: self.line.min(other.line),
            end: self.end.max(other.end),
            count: self.count.max(other.count),
        }
    }
}

impl File {
    /// What `self` and `other` count of one file, joined: every line,
    /// function, branch and condition either names, each count the higher.
    #[must_use]
    pub fn join(&self, other: &Self) -> Self {
        let mut joined = self.clone();
        for (line, count) in &other.lines {
            let kept = joined.lines.entry(*line).or_default();
            *kept = (*kept).max(*count);
        }
        for (name, function) in &other.functions {
            joined
                .functions
                .entry(name.clone())
                .and_modify(|kept| *kept = kept.join(*function))
                .or_insert(*function);
        }
        for (branch, taken) in &other.branches {
            joined
                .branches
                .entry(branch.clone())
                .and_modify(|kept| *kept = (*kept).max(*taken))
                .or_insert(*taken);
        }
        for (condition, taken) in &other.conditions {
            let kept = joined.conditions.entry(condition.clone()).or_default();
            *kept = (*kept).max(*taken);
        }
        joined
    }

    /// How many of its lines ran, and how many hold code: LCOV's `LH` and
    /// `LF`.
    #[must_use]
    pub fn lines_hit(&self) -> (usize, usize) {
        (
            self.lines.values().filter(|count| **count > 0).count(),
            self.lines.len(),
        )
    }

    /// How many of its functions were called, and how many it has: `FNH`
    /// and `FNF`.
    #[must_use]
    pub fn functions_hit(&self) -> (usize, usize) {
        (
            self.functions
                .values()
                .filter(|function| function.count > 0)
                .count(),
            self.functions.len(),
        )
    }

    /// How many of its branches were taken, and how many it has: `BRH` and
    /// `BRF`.
    #[must_use]
    pub fn branches_hit(&self) -> (usize, usize) {
        (
            self.branches
                .values()
                .filter(|taken| taken.is_some_and(|count| count > 0))
                .count(),
            self.branches.len(),
        )
    }

    /// How many of its conditions were shown to decide, and how many it
    /// has: `MRH` and `MRF`.
    #[must_use]
    pub fn conditions_hit(&self) -> (usize, usize) {
        (
            self.conditions.values().filter(|count| **count > 0).count(),
            self.conditions.len(),
        )
    }
}

impl Coverage {
    /// What `self` and `other` count, joined file by file: the law-abiding
    /// merge -- commutative, associative and idempotent -- of two records.
    #[must_use]
    pub fn join(&self, other: &Self) -> Self {
        let mut joined = self.clone();
        for (path, file) in &other.files {
            let kept = joined.files.entry(path.clone()).or_default();
            *kept = kept.join(file);
        }
        joined
    }

    /// Each file under the path `path` gives it, where it gives one; a file
    /// it gives none is left out, and two it gives one path are joined.
    #[must_use]
    pub fn renamed(&self, path: impl Fn(&str) -> Option<String>) -> Self {
        let mut renamed = Self::default();
        for (old, file) in &self.files {
            if let Some(new) = path(old) {
                let kept = renamed.files.entry(new).or_default();
                *kept = kept.join(file);
            }
        }
        renamed
    }

    /// How many lines ran, and how many hold code, over every file.
    #[must_use]
    pub fn lines_hit(&self) -> (usize, usize) {
        self.files
            .values()
            .map(File::lines_hit)
            .fold((0, 0), |(hit, of), (more, more_of)| {
                (hit + more, of + more_of)
            })
    }

    /// How many branches were taken, and how many there are, over every
    /// file.
    #[must_use]
    pub fn branches_hit(&self) -> (usize, usize) {
        self.files
            .values()
            .map(File::branches_hit)
            .fold((0, 0), |(hit, of), (more, more_of)| {
                (hit + more, of + more_of)
            })
    }
}
