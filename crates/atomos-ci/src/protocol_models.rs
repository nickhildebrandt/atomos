// SPDX-License-Identifier: Apache-2.0

//! The `models` stage's job: the formal models of the protocols atomos
//! composes itself, under [`MODELS`], run by `ProVerif`, each query's verdict
//! held to the one its model writes beside it, and each model run again
//! once for every guard it marks, with that guard taken out -- the guard's
//! breaker -- in which every query that names the guard must turn
//! (CONTRIBUTING §7, "Formal models of protocols"; the owner's decision of
//! the first contact of two devices, D-20261224-1337, and the device
//! identity's design as amended for it, draft 0291 §4, "What is proven
//! before it ships").
//!
//! A model is one `ProVerif` file, `*.pv`, of the typed pi calculus, which
//! carries what the job holds it to in comments of two forms, each a line
//! of its own:
//!
//! - `(* query <name>: <verdict>[; broken by <guard>, <guard>] *)` right
//!   before each `query` statement, one query a statement: the verdict
//!   `ProVerif` must give it as written -- `true`, the property holds for
//!   unbounded sessions, or `false`, `ProVerif` finds a trace: an
//!   executability query (an honest run reaches its end) or a finding the
//!   model states as what it is -- and the guards whose removal must give
//!   the other;
//! - `(* guard <name> *)` before the declarations that are the guard,
//!   then `(* breaker <name>` and, up to a line `*)`, the declarations put
//!   in their place in the guard's breaker.
//!
//! A verdict `ProVerif` cannot reach -- "cannot be proved" -- is never the
//! one expected. A guard no query names is a guard nothing is shown to
//! need, and a query naming a guard the model does not mark names nothing:
//! both fail the model as written, before `ProVerif` runs. A property its
//! breaker does not break is no proof.
//!
//! The planner takes the job where the change since the block's base
//! ([`crate::base::resolved`]) touches [`DEPENDS`] -- the models, the
//! record whose design they prove, the list that pins `ProVerif`'s version,
//! or this module -- and in the release tier always; elsewhere the plan
//! spares it, said, before the preflight, which then asks for no `ProVerif`
//! ([`spare`]): a change to the link's code does not change what the models
//! prove (what they abstract is said in each model's header). Each
//! run of `ProVerif` is bounded by the kernel, as the replay's targets are:
//! util-linux's `prlimit(1)` sets its `RLIMIT_CPU` and `RLIMIT_AS`.
//!
//! Its rule, as each finding says it: CONTRIBUTING §7's formal models and
//! D-20261224-1337, class P -- each verdict held to the one its model
//! writes, the models' own breakers its breakers (decision 0279's draft of
//! classes, until the registry of rules lands).

use std::fmt;
use std::fs::File;
use std::path::Path;
use std::time::{Duration, Instant};

use atomos_conformance::Tree;

use crate::model::{Stage, Tier};
use crate::plan::Plan;
use crate::process::{self, Exit, Program};
use crate::repository;
use crate::run::Outcome;

/// Where the models are, from the repository's root: one directory a
/// subject, one file a model.
pub const MODELS: &str = "models/";

/// What a change of makes the models run: the models; the record of the
/// device identity, whose design they prove (number 0291, which its record
/// claims); the list that pins `ProVerif`'s version; and this job.
pub const DEPENDS: [&str; 4] = [
    MODELS,
    "docs/decisions/0291-*",
    "ci/tools.tsv",
    "crates/atomos-ci/src/protocol_models.rs",
];

/// The program that proves them, as `ci/tools.tsv` pins it.
pub const PROVERIF: &str = "proverif";

/// The processor time one run of `ProVerif` may take, in seconds: the
/// slowest runs of the models of 2026-12-24 on a build VM were the
/// composition without its confirmation, 262 s of the processor, and as
/// written, 160 s; about twice the slowest, rounded to ten minutes, so that
/// only a model that no longer terminates reaches it.
pub const PROCESSOR: u64 = 600;

/// The address space one run may take, in bytes: 8 GiB, the memory the
/// allotment gives the job (`plan::need_of`), against the largest resident
/// set of the runs of 2026-12-24, 4.0 GiB (the composition without its
/// confirmation); the composition as written, 2.1 GiB, ran under it.
pub const MEMORY: u64 = 8 << 30;

/// The clock time one run may take: twice the processor's bound, so that
/// only a run that waits reaches it, never one that computes on a loaded
/// machine.
pub const CLOCK: Duration = Duration::from_secs(2 * PROCESSOR);

/// `SIGXCPU`, as [`crate::replay::PROCESSOR_EXCEEDED`] names it.
const PROCESSOR_EXCEEDED: i32 = crate::replay::PROCESSOR_EXCEEDED;

/// What every finding cites.
const RULE: &str = "CONTRIBUTING §7 formal models, D-20261224-1337, class P";

/// A verdict of `ProVerif` on one query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    /// The query holds: for a correspondence or a secrecy, the property
    /// for unbounded sessions; for a reachability, no trace reaches it.
    True,
    /// `ProVerif` found a trace that falsifies it.
    False,
    /// `ProVerif` could neither prove it nor find a trace.
    Unproved,
}

impl Verdict {
    /// The verdict a breaker must give a query whose verdict as written is
    /// `self`: the other one; none for a verdict never expected.
    #[must_use]
    pub fn broken(self) -> Option<Self> {
        match self {
            Self::True => Some(Self::False),
            Self::False => Some(Self::True),
            Self::Unproved => None,
        }
    }

    /// The word a model writes it with.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::True => "true",
            Self::False => "false",
            Self::Unproved => "cannot be proved",
        }
    }
}

impl fmt::Display for Verdict {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.word())
    }
}

/// A query as its model announces it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Query {
    /// Its name.
    pub name: String,
    /// The verdict it must have as the model is written.
    pub verdict: Verdict,
    /// The guards whose breakers must turn it.
    pub broken_by: Vec<String>,
    /// Its lines, by the model's line numbers counted from zero: its
    /// announcement up to the one that ends its statement with a full stop.
    pub lines: std::ops::Range<usize>,
}

/// A guard: the lines that are it and the lines its breaker puts in their
/// place, by the model's line numbers counted from zero.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Guard {
    /// Its name.
    pub name: String,
    /// The lines that are the guard: from the one after its `(* guard *)`
    /// line up to the one before its breaker's.
    pub lines: std::ops::Range<usize>,
    /// The breaker's comment, its opening and its closing line included.
    pub comment: std::ops::Range<usize>,
}

/// A model, as its file announces it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Model {
    /// Its path, from the root.
    pub path: String,
    /// Its text.
    pub text: String,
    /// Its queries, in their order.
    pub queries: Vec<Query>,
    /// Its guards, in their order.
    pub guards: Vec<Guard>,
}

/// Which form of a model a run proves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Variant<'a> {
    /// As written.
    Written,
    /// With the guard of this name taken out.
    Breaker(&'a str),
}

impl fmt::Display for Variant<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Written => formatter.write_str("as written"),
            Self::Breaker(guard) => write!(formatter, "without its guard {guard}"),
        }
    }
}

/// What the job found wrong.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Finding {
    /// A model's announcements out of their form.
    Malformed {
        /// The model.
        path: String,
        /// The line, counted from one.
        line: usize,
        /// What is wrong.
        why: String,
    },
    /// A query's verdict is not the one expected.
    Verdict {
        /// The model.
        path: String,
        /// The form run.
        variant: String,
        /// The query.
        query: String,
        /// The verdict expected.
        expected: Verdict,
        /// `ProVerif`'s.
        found: Verdict,
    },
    /// `ProVerif` gave another number of verdicts than the model has queries.
    Counted {
        /// The model.
        path: String,
        /// The form run.
        variant: String,
        /// Its queries.
        queries: usize,
        /// `ProVerif`'s verdicts.
        verdicts: usize,
    },
    /// `ProVerif` did not come to its summary: it refused the model or ran
    /// past a bound.
    Unproven {
        /// The model.
        path: String,
        /// The form run.
        variant: String,
        /// How it ended, and its last words.
        how: String,
    },
}

impl fmt::Display for Finding {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed { path, line, why } => {
                write!(formatter, "{path}:{line}: {why} ({RULE})")
            }
            Self::Verdict {
                path,
                variant,
                query,
                expected,
                found,
            } => write!(
                formatter,
                "{path} {variant}: query {query} is {found}, not {expected} ({RULE}); \
                 reproduce it: cargo xtask ci --tier release models"
            ),
            Self::Counted {
                path,
                variant,
                queries,
                verdicts,
            } => write!(
                formatter,
                "{path} {variant}: ProVerif gave {verdicts} verdict(s) for {queries} announced \
                 query(ies): each query statement holds one query, and each has its \
                 announcement ({RULE})"
            ),
            Self::Unproven { path, variant, how } => {
                // A breaker's text is the job's own, made and removed in
                // the run: the job is what makes it again.
                let reproduce = if variant == "as written" {
                    format!("proverif {path}")
                } else {
                    "cargo xtask ci --tier release models".to_owned()
                };
                write!(
                    formatter,
                    "{path} {variant}: ProVerif {how} ({RULE}); reproduce it: {reproduce}"
                )
            }
        }
    }
}

/// Whether `name` is a name of a query or a guard: lower-case ASCII
/// letters and digits, words joined by hyphens.
fn named(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with('-')
        && !name.ends_with('-')
        && !name.contains("--")
        && name
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
}

/// How a query's announcement is out of its form.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Unannounced {
    /// It is not `<name>: <verdict>[; broken by <guard>, ...]`.
    #[error("a query's announcement is \"<name>: <verdict>[; broken by <guard>, ...]\"")]
    Form,
    /// Its name is no name.
    #[error("\"{0}\" is no query's name: lower-case letters and digits, words joined by hyphens")]
    Name(String),
    /// Its verdict is neither true nor false.
    #[error("query {query} expects \"{verdict}\": a query expects true or false")]
    Verdict {
        /// The query.
        query: String,
        /// What it expects.
        verdict: String,
    },
    /// A guard it names is no name.
    #[error("query {query} is broken by \"{guard}\", which is no guard's name")]
    Guard {
        /// The query.
        query: String,
        /// The guard named.
        guard: String,
    },
}

/// A query's announcement, the text between `(* query ` and ` *)`.
fn announced(text: &str) -> Result<Query, Unannounced> {
    let (name, rest) = text.split_once(": ").ok_or(Unannounced::Form)?;
    if !named(name) {
        return Err(Unannounced::Name(name.to_owned()));
    }
    let (verdict, broken) = match rest.split_once("; broken by ") {
        Some((verdict, broken)) => (verdict, Some(broken)),
        None => (rest, None),
    };
    let verdict = match verdict {
        "true" => Verdict::True,
        "false" => Verdict::False,
        other => {
            return Err(Unannounced::Verdict {
                query: name.to_owned(),
                verdict: other.to_owned(),
            });
        }
    };
    let broken_by: Vec<String> = broken.map_or_else(Vec::new, |broken| {
        broken.split(", ").map(str::to_owned).collect()
    });
    if let Some(guard) = broken_by.iter().find(|guard| !named(guard)) {
        return Err(Unannounced::Guard {
            query: name.to_owned(),
            guard: guard.clone(),
        });
    }
    Ok(Query {
        name: name.to_owned(),
        verdict,
        broken_by,
        lines: 0..0,
    })
}

/// How a breaker's comment reads: the guard it closes and the line of its
/// closing `*)`, or why the reading goes on past it or stops.
enum Breaker {
    /// It closes a guard; its closing line.
    Closed(Guard, usize),
    /// It follows no guard: the reading goes on at the next line.
    Unopened,
    /// It has no closing line: the reading stops.
    Unclosed,
}

/// The breaker `name` whose comment opens at `index` of `lines`, `open`
/// the guard opened before it, each way it is out of its form noted in
/// `found` by its line, from zero.
fn breaker(
    lines: &[&str],
    index: usize,
    name: &str,
    open: Option<(usize, String)>,
    found: &mut Vec<(usize, String)>,
) -> Breaker {
    let Some((at, guard)) = open else {
        found.push((index, format!("the breaker {name} follows no guard")));
        return Breaker::Unopened;
    };
    if name != guard {
        found.push((
            index,
            format!(
                "the breaker {name} follows guard {guard}, opened at line {}",
                at + 1
            ),
        ));
    }
    let Some(end) = (index + 1..lines.len()).find(|at| lines[*at].trim() == "*)") else {
        found.push((
            index,
            format!("the breaker {name} has no closing line \"*)\""),
        ));
        return Breaker::Unclosed;
    };
    if let Some(nested) =
        (index + 1..end).find(|at| lines[*at].contains("(*") || lines[*at].contains("*)"))
    {
        found.push((
            nested,
            format!("the breaker {name} holds a comment, which would end it early"),
        ));
    }
    Breaker::Closed(
        Guard {
            name: guard,
            lines: at + 1..index,
            comment: index..end + 1,
        },
        end,
    )
}

/// How `queries` and `guards` fail to answer each other: a query broken
/// by a guard the model does not mark, a guard no query names; each with
/// its line, from one.
fn unanswered(queries: &[Query], guards: &[Guard]) -> Vec<(usize, String)> {
    let mut found = Vec::new();
    for (at, query) in queries.iter().enumerate() {
        for guard in &query.broken_by {
            if !guards.iter().any(|marked| &marked.name == guard) {
                found.push((
                    query.lines.start + 1,
                    format!(
                        "query {} (the {}. query) is broken by {guard}, a guard the model does \
                         not mark",
                        query.name,
                        at + 1
                    ),
                ));
            }
        }
    }
    for guard in guards {
        if !queries
            .iter()
            .any(|query| query.broken_by.contains(&guard.name))
        {
            found.push((
                guard.lines.start,
                format!(
                    "guard {} is broken by no query: nothing is shown to need it",
                    guard.name
                ),
            ));
        }
    }
    found
}

/// The model at `path` with the text `text` as it announces itself, or
/// every way its announcements are out of their form.
///
/// # Errors
///
/// Each [`Finding::Malformed`] the model holds.
pub fn read(path: &str, text: &str) -> Result<Model, Vec<Finding>> {
    let lines: Vec<&str> = text.lines().collect();
    // Each way out of the form, by its line from zero.
    let mut found: Vec<(usize, String)> = Vec::new();
    let mut queries = Vec::new();
    let mut guards: Vec<Guard> = Vec::new();
    let mut pending: Option<(usize, Query)> = None;
    let mut open: Option<(usize, String)> = None;
    let unfollowed = |at: usize, query: &Query| {
        (
            at,
            format!(
                "query {} is announced and no query statement follows",
                query.name
            ),
        )
    };
    let mut index = 0;
    while index < lines.len() {
        let line = lines[index].trim();
        if let Some(name) = line
            .strip_prefix("(* guard ")
            .and_then(|rest| rest.strip_suffix(" *)"))
        {
            let why = if let Some((at, outer)) = &open {
                Some(format!(
                    "guard {name} opens inside guard {outer}, opened at line {}",
                    at + 1
                ))
            } else if !named(name) {
                Some(format!("\"{name}\" is no guard's name"))
            } else if guards.iter().any(|guard| guard.name == name) {
                Some(format!("guard {name} is marked twice"))
            } else {
                open = Some((index, name.to_owned()));
                None
            };
            found.extend(why.map(|why| (index, why)));
        } else if let Some(name) = line.strip_prefix("(* breaker ") {
            match breaker(&lines, index, name, open.take(), &mut found) {
                Breaker::Closed(guard, end) => {
                    guards.push(guard);
                    index = end;
                }
                Breaker::Unopened => {}
                Breaker::Unclosed => break,
            }
        } else if let Some(announcement) = line
            .strip_prefix("(* query ")
            .and_then(|rest| rest.strip_suffix(" *)"))
        {
            if let Some((at, query)) = &pending {
                found.push(unfollowed(*at, query));
            }
            pending = match announced(announcement) {
                Ok(query) => Some((index, query)),
                Err(why) => {
                    found.push((index, why.to_string()));
                    None
                }
            };
        } else if line.starts_with("query ") || line == "query" {
            let Some(end) = (index..lines.len()).find(|at| lines[*at].trim_end().ends_with('.'))
            else {
                found.push((index, "a query statement that no full stop ends".to_owned()));
                break;
            };
            match pending.take() {
                Some((at, query)) => queries.push(Query {
                    lines: at..end + 1,
                    ..query
                }),
                None => found.push((
                    index,
                    "a query statement without its announcement \"(* query <name>: <verdict> *)\""
                        .to_owned(),
                )),
            }
            index = end;
        }
        index += 1;
    }
    if let Some((at, query)) = &pending {
        found.push(unfollowed(*at, query));
    }
    if let Some((at, guard)) = open {
        found.push((at, format!("guard {guard} has no breaker")));
    }
    formed(path, text, found, queries, guards)
}

/// The model at `path` with the text `text`, its `queries` and `guards`,
/// or its findings: `found`, each way out of the form by its line from
/// zero, and how its queries and guards fail to answer each other.
fn formed(
    path: &str,
    text: &str,
    found: Vec<(usize, String)>,
    queries: Vec<Query>,
    guards: Vec<Guard>,
) -> Result<Model, Vec<Finding>> {
    let finding = |(line, why)| Finding::Malformed {
        path: path.to_owned(),
        line,
        why,
    };
    let mut findings: Vec<Finding> = found
        .into_iter()
        .map(|(line, why)| finding((line + 1, why)))
        .chain(unanswered(&queries, &guards).into_iter().map(finding))
        .collect();
    if queries.is_empty() && findings.is_empty() {
        findings.push(finding((0, "the model announces no query".to_owned())));
    } else if findings.is_empty() && !queries.iter().any(|query| query.verdict == Verdict::False) {
        findings.push(finding((
            0,
            "the model shows no run of its own: no query is announced false, as an \
             executability query is (CONTRIBUTING §7)"
                .to_owned(),
        )));
    }
    if findings.is_empty() {
        Ok(Model {
            path: path.to_owned(),
            text: text.to_owned(),
            queries,
            guards,
        })
    } else {
        Err(findings)
    }
}

impl Model {
    /// The queries `guard`'s breaker must turn, in their order.
    pub fn broken_by<'a>(&'a self, guard: &'a str) -> impl Iterator<Item = &'a Query> {
        self.queries
            .iter()
            .filter(move |query| query.broken_by.iter().any(|named| named == guard))
    }

    /// The model's text with `guard`'s lines replaced by its breaker's, the
    /// breaker's comment left out, and of the queries only those the
    /// breaker must turn, so that `ProVerif` spends no time on the others;
    /// none where it marks no such guard.
    #[must_use]
    pub fn without(&self, guard: &str) -> Option<String> {
        let name = guard;
        let guard = self.guards.iter().find(|marked| marked.name == guard)?;
        let lines: Vec<&str> = self.text.lines().collect();
        let unjudged = |index: usize| {
            self.queries.iter().any(|query| {
                query.lines.contains(&index) && !query.broken_by.iter().any(|named| named == name)
            })
        };
        let mut text = String::new();
        for (index, line) in lines.iter().enumerate() {
            if unjudged(index) {
                continue;
            }
            if guard.lines.contains(&index) || guard.comment.contains(&index) {
                if index == guard.comment.start {
                    // The breaker's own lines, between its opening and its
                    // closing line.
                    for replacing in &lines[guard.comment.start + 1..guard.comment.end - 1] {
                        text.push_str(replacing);
                        text.push('\n');
                    }
                }
                continue;
            }
            text.push_str(line);
            text.push('\n');
        }
        Some(text)
    }
}

/// `ProVerif`'s verdicts, in the order of its summary, read from what it
/// said; none where it said no summary.
#[must_use]
pub fn verdicts(said: &str) -> Option<Vec<Verdict>> {
    let mut lines = said
        .lines()
        .skip_while(|line| line.trim() != "Verification summary:");
    lines.next()?;
    Some(
        lines
            .take_while(|line| !line.starts_with("-----"))
            .filter_map(|line| {
                let line = line.trim().strip_prefix("Query ")?;
                if line.ends_with(" is true.") {
                    Some(Verdict::True)
                } else if line.ends_with(" is false.") {
                    Some(Verdict::False)
                } else if line.ends_with(" cannot be proved.") {
                    Some(Verdict::Unproved)
                } else {
                    None
                }
            })
            .collect(),
    )
}

/// The findings of one run of `model` in `variant`, `ProVerif`'s verdicts
/// `found`: as written, every query its verdict; without a guard, every
/// query that names the guard -- the only ones its run holds -- the other
/// one.
#[must_use]
pub fn judged(model: &Model, variant: Variant<'_>, found: &[Verdict]) -> Vec<Finding> {
    let queries: Vec<&Query> = match variant {
        Variant::Written => model.queries.iter().collect(),
        Variant::Breaker(guard) => model.broken_by(guard).collect(),
    };
    if found.len() != queries.len() {
        return vec![Finding::Counted {
            path: model.path.clone(),
            variant: variant.to_string(),
            queries: queries.len(),
            verdicts: found.len(),
        }];
    }
    queries
        .into_iter()
        .zip(found)
        .filter_map(|(query, found)| {
            let expected = match variant {
                Variant::Written => query.verdict,
                Variant::Breaker(_) => query.verdict.broken()?,
            };
            (*found != expected).then(|| Finding::Verdict {
                path: model.path.clone(),
                variant: variant.to_string(),
                query: query.name.clone(),
                expected,
                found: *found,
            })
        })
        .collect()
}

/// How a run of `ProVerif` ended without its verdicts.
#[derive(Debug, thiserror::Error)]
pub enum Unproven {
    /// The model could not be written for it.
    #[error("could not be handed the model")]
    Unhanded(#[source] std::io::Error),
    /// It could not be started or waited for.
    #[error("could not be run")]
    Unstarted(#[source] process::Error),
    /// It waited past the clock's bound.
    #[error("waited past {} s of the clock and was ended", .0.as_secs())]
    Overran(Duration),
    /// It ran past the processor's bound.
    #[error(
        "ran past {PROCESSOR} s of the processor and was ended: the model no longer terminates"
    )]
    Exceeded,
    /// It ended without its summary.
    #[error("{how} without its summary: {words}")]
    Unsummarised {
        /// How it ended.
        how: String,
        /// The last words it said.
        words: String,
    },
}

/// How a run of `ProVerif` ended, where it came to no summary: none where it
/// did, with its verdicts.
///
/// # Errors
///
/// How it ended otherwise.
pub fn summary(answered: Result<process::Said, process::Error>) -> Result<Vec<Verdict>, Unproven> {
    let said = match answered {
        Ok(said) => said,
        Err(process::Error::Overran { within, .. }) => return Err(Unproven::Overran(within)),
        Err(error) => return Err(Unproven::Unstarted(error)),
    };
    let output = String::from_utf8_lossy(&said.output);
    match (said.exit, verdicts(&output)) {
        (Exit::Code(0), Some(found)) => Ok(found),
        (Exit::Signal(PROCESSOR_EXCEEDED), _) => Err(Unproven::Exceeded),
        (exit, _) => Err(Unproven::Unsummarised {
            how: match exit {
                Exit::Code(code) => format!("exited {code}"),
                Exit::Signal(signal) => format!("was ended by signal {signal}"),
            },
            words: crate::replay::last_words(&format!(
                "{output}\n{}",
                String::from_utf8_lossy(&said.errors)
            )),
        }),
    }
}

/// `plan` with the models' job spared where its tier is not the release
/// tier and the change since `base` touches nothing the models depend on,
/// `changed` the paths of it Git names: then no job runs them, and the
/// preflight asks for no `ProVerif`.
pub fn spared(plan: &mut Plan, base: &str, changed: &[String]) {
    if plan.tier != Tier::Release && changed.is_empty() {
        plan.spare(
            Stage::Models,
            format!(
                "nothing the models depend on ({}) changed since {base}",
                DEPENDS.join(", ")
            ),
        );
    }
}

/// `plan` with the models' job spared as [`spared`] says, the change read
/// with Git in the repository at `root` since `base`, the one the driver
/// resolved for the run ([`crate::base::resolved`]); Git asked only where a
/// whole tier's plan holds the job outside the release tier -- a run that
/// names the stage runs it. Where there is no base, or Git cannot compare
/// with it, nothing is spared: the job runs, and the jobs that judge the
/// base say what is wrong with it.
pub fn spare(plan: &mut Plan, root: &Path, base: Option<&crate::base::Base>) {
    if !plan.whole
        || plan.tier == Tier::Release
        || !plan.jobs.iter().any(|job| job.stage == Stage::Models)
    {
        return;
    }
    let Some(base) = base else {
        return;
    };
    if let Ok(changed) = changed(root, base.compared()) {
        spared(plan, base.compared(), &changed);
    }
}

/// The paths of [`DEPENDS`] the change since `base` touches, committed or
/// not, as Git names them in the repository at `root`.
///
/// # Errors
///
/// Git could not be asked, or refused.
pub fn changed(root: &Path, base: &str) -> Result<Vec<String>, repository::Error> {
    let diff = [&["diff", "-z", "--name-only", base, "--"][..], &DEPENDS].concat();
    let untracked = [
        &["ls-files", "-z", "--others", "--exclude-standard", "--"][..],
        &DEPENDS,
    ]
    .concat();
    let mut paths = repository::names(&repository::asked(root, &diff, None)?);
    paths.extend(repository::names(&repository::asked(
        root, &untracked, None,
    )?));
    Ok(paths)
}

/// The models the index of `tree` holds -- each file under [`MODELS`]
/// ending in `.pv` -- or how each is out of its form.
#[must_use]
pub fn models(tree: &Tree) -> (Vec<Model>, Vec<Finding>) {
    let mut models = Vec::new();
    let mut findings = Vec::new();
    for (path, bytes) in tree.under(&[MODELS]) {
        if Path::new(path)
            .extension()
            .is_none_or(|extension| extension != "pv")
        {
            continue;
        }
        match read(path, &String::from_utf8_lossy(bytes)) {
            Ok(model) => models.push(model),
            Err(found) => findings.extend(found),
        }
    }
    (models, findings)
}

/// One run of `ProVerif` over `text`, written to `file` first, bounded by the
/// kernel and the clock: its verdicts, or how it ended without them.
fn proven(program: &str, file: &Path, text: &str) -> Result<Vec<Verdict>, Unproven> {
    std::fs::write(file, text).map_err(Unproven::Unhanded)?;
    summary(
        Program::new("prlimit")
            .arg(format!("--cpu={PROCESSOR}:{}", PROCESSOR + 1))
            .arg(format!("--as={MEMORY}"))
            .arg("--core=0")
            .arg("--")
            .arg(program)
            .arg(file)
            .output(CLOCK),
    )
}

/// Every model of the repository at `root` run by `program` as written and
/// without each of its guards, the models handed to it under `scratch`, a
/// path of the run's own not yet there and removed after: the lines the
/// job writes, and how it comes out.
#[must_use]
pub fn checked(root: &Path, program: &str, scratch: &Path) -> (Vec<String>, Outcome) {
    let began = Instant::now();
    let tree = match repository::index(root, &[MODELS]) {
        Ok(tree) => tree,
        Err(error) => {
            let why = format!(
                "the index could not be read: {}",
                atomos_error::said(&error)
            );
            return (vec![format!("  FAIL  {why}")], Outcome::Failed(why));
        }
    };
    let (models, mut findings) = models(&tree);
    let mut lines = Vec::new();
    if models.is_empty() && findings.is_empty() {
        let why =
            format!("the index holds no model: no file under {MODELS} ending in .pv ({RULE})");
        return (vec![format!("  FAIL  {why}")], Outcome::Failed(why));
    }
    if let Err(error) = std::fs::create_dir_all(scratch) {
        let why = format!(
            "{} could not be made for the models: {}",
            scratch.display(),
            atomos_error::said(&error)
        );
        return (vec![format!("  FAIL  {why}")], Outcome::Failed(why));
    }
    let mut runs = 0;
    for model in &models {
        let stem = model.path.trim_start_matches(MODELS).replace('/', "-");
        let variants = std::iter::once((Variant::Written, Some(model.text.clone()))).chain(
            model
                .guards
                .iter()
                .map(|guard| (Variant::Breaker(&guard.name), model.without(&guard.name))),
        );
        for (variant, text) in variants {
            let Some(text) = text else { continue };
            let file = scratch.join(match variant {
                Variant::Written => stem.clone(),
                Variant::Breaker(guard) => format!("{guard}-{stem}"),
            });
            let started = Instant::now();
            runs += 1;
            match proven(program, &file, &text) {
                Ok(found) => {
                    let wrong = judged(model, variant, &found);
                    lines.push(format!(
                        "        {} {variant}: {} verdict(s), {} as expected, in {:.1} s",
                        model.path,
                        found.len(),
                        if wrong.is_empty() { "each" } else { "not each" },
                        started.elapsed().as_secs_f64()
                    ));
                    findings.extend(wrong);
                }
                Err(how) => findings.push(Finding::Unproven {
                    path: model.path.clone(),
                    variant: variant.to_string(),
                    how: atomos_error::said(&how),
                }),
            }
        }
    }
    let _ = std::fs::remove_dir_all(scratch);
    lines.extend(findings.iter().map(|finding| format!("  FAIL  {finding}")));
    lines.push(format!(
        "        {} model(s), {runs} run(s) of ProVerif in {:.1} s, each within {PROCESSOR} s of \
         the processor and {} s of the clock: {} finding(s)",
        models.len(),
        began.elapsed().as_secs_f64(),
        CLOCK.as_secs(),
        findings.len()
    ));
    let outcome = if findings.is_empty() {
        Outcome::Passed
    } else {
        Outcome::Failed(format!(
            "{} finding(s) of the formal models",
            findings.len()
        ))
    };
    (lines, outcome)
}

/// The job as the run starts it, whenever the plan holds it: what it did
/// written to `log`.
#[must_use]
pub fn run(root: &Path, scratch: &Path, log: File) -> Outcome {
    let (lines, outcome) = checked(root, PROVERIF, scratch);
    crate::run::written(log, &lines);
    outcome
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use super::{
        CLOCK, DEPENDS, Finding, MODELS, Model, PROCESSOR, Plan, Query, RULE, Variant, Verdict,
        changed, checked, judged, models, read, run, spare, summary, verdicts,
    };
    use crate::model::{Stage, Tier};
    use crate::process::{self, Exit, Said};
    use crate::run::Outcome;

    /// A model of two queries and one guard, in the form the stage reads.
    const MODEL: &str = "\
(* SPDX-License-Identifier: Apache-2.0 *)
free c: channel.
(* guard binding *)
letfun bound(n: bitstring) = (n, c).
(* breaker binding
letfun bound(n: bitstring) = n.
*)
(* query agreement: true; broken by binding *)
query x: bitstring; event(Accepted(x)) ==> event(Proved(x)).
(* query executable: false *)
query event(Accepted(x)).
process 0
";

    /// A `ProVerif` of the tests' own: as written -- the breaker's comment in
    /// the model -- the agreement true and the executability false; without
    /// the guard, the agreement alone, false where the breaker's line stands
    /// in the guard's place and true otherwise.
    const STUB: &str = "#!/bin/sh\n\
        if grep -q 'breaker binding' \"$1\"; then\n\
        printf 'Verification summary:\\n\\nQuery event(A) ==> event(P) is true.\\n\\n\
        Query not event(A) is false.\\n\\n--------\\n'\n\
        elif grep -q 'bound(n: bitstring) = n\\.' \"$1\"; then\n\
        printf 'Completing...\\nVerification summary:\\n\\nQuery event(A) ==> event(P) is false.\\n\\n--------\\n'\n\
        else\n\
        printf 'Verification summary:\\n\\nQuery event(A) ==> event(P) is true.\\n\\n--------\\n'\n\
        fi\n";

    /// Git asked in `root`, by a person of the test's own.
    fn git(root: &Path, arguments: &[&str]) -> String {
        let said = atomos_testkit::run::Run::new("git")
            .args([
                "-c",
                "user.name=breaker",
                "-c",
                "user.email=",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(arguments)
            .current_dir(root)
            .env_remove("GIT_DIR")
            .env_remove("GIT_INDEX_FILE")
            .timeout(atomos_testkit::timeout::Timeout::Start)
            .output()
            .expect("asked");
        assert!(
            said.status.success(),
            "git {arguments:?}: {}",
            String::from_utf8_lossy(&said.stderr)
        );
        String::from_utf8_lossy(&said.stdout).trim().to_owned()
    }

    /// A repository of the test's own on develop, `files` committed: its
    /// directory and the commit.
    fn repository(files: &[(&str, &str)]) -> (tempfile::TempDir, String) {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        git(root, &["init", "-q", "-b", "develop"]);
        for (path, text) in files {
            let path = root.join(path);
            std::fs::create_dir_all(path.parent().expect("a directory")).expect("made");
            std::fs::write(path, text).expect("written");
        }
        git(root, &["add", "."]);
        git(
            root,
            &["commit", "-q", "--allow-empty", "-m", "feat: the models"],
        );
        let base = git(root, &["rev-parse", "HEAD"]);
        (directory, base)
    }

    /// The tests' `ProVerif`, written into a directory of its own.
    fn stub() -> (tempfile::TempDir, String) {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let program = directory.path().join("proverif");
        atomos_testkit::executable::write(&program, STUB, 0o755);
        let program = program.to_string_lossy().into_owned();
        (directory, program)
    }

    /// What a run said and how it ended, as `Program::output` answers.
    fn said(exit: Exit, output: &str, errors: &str) -> Said {
        Said {
            exit,
            output: output.as_bytes().to_vec(),
            errors: errors.as_bytes().to_vec(),
        }
    }

    /// The reasons of every finding of `text` read as a model.
    fn malformed(text: &str) -> Vec<String> {
        read("models/link/m.pv", text)
            .expect_err("findings")
            .iter()
            .map(ToString::to_string)
            .collect()
    }

    /// Verifies: REQ-CI-676. Technique: equivalence partitioning of a
    /// model's announcements. Oracle: specification -- the two comment
    /// forms of CONTRIBUTING §7, a query's verdict and its guards, a
    /// guard's lines and its breaker's.
    #[test]
    fn a_model_announces_its_queries_and_its_guards() {
        let model = read("models/link/m.pv", MODEL).expect("a model");
        assert_eq!(
            model.queries,
            [
                Query {
                    name: "agreement".to_owned(),
                    verdict: Verdict::True,
                    broken_by: vec!["binding".to_owned()],
                    lines: 7..9,
                },
                Query {
                    name: "executable".to_owned(),
                    verdict: Verdict::False,
                    broken_by: Vec::new(),
                    lines: 9..11,
                },
            ]
        );
        assert_eq!(model.guards.len(), 1);
        assert_eq!(
            (
                model.guards[0].lines.clone(),
                model.guards[0].comment.clone()
            ),
            (3..4, 4..7)
        );
        let broken = model.without("binding").expect("its guard");
        assert!(
            broken.contains(
                "(* guard binding *)\nletfun bound(n: bitstring) = n.\n(* query agreement"
            ),
            "{broken}"
        );
        assert!(
            !broken.contains("(n, c)")
                && !broken.contains("(* breaker")
                && !broken.contains("executable"),
            "{broken}"
        );
        assert_eq!(
            model
                .broken_by("binding")
                .map(|query| query.name.as_str())
                .collect::<Vec<_>>(),
            ["agreement"]
        );
        assert_eq!(model.without("other"), None);
        assert_eq!(Variant::Written.to_string(), "as written");
        assert_eq!(
            Variant::Breaker("binding").to_string(),
            "without its guard binding"
        );
        assert_eq!(
            [Verdict::True, Verdict::False, Verdict::Unproved].map(|verdict| verdict.to_string()),
            ["true", "false", "cannot be proved"]
        );
        assert_eq!(
            [Verdict::True, Verdict::False, Verdict::Unproved].map(Verdict::broken),
            [Some(Verdict::False), Some(Verdict::True), None]
        );
    }

    /// Verifies: REQ-CI-676. Technique: error guessing, one breaker for
    /// each way an announcement can be out of its form. Oracle:
    /// specification -- each fails the model before `ProVerif` runs, naming
    /// its line.
    #[test]
    fn an_announcement_out_of_its_form_fails_the_model_before_any_run() {
        let query = "(* query q: true *)\nquery event(E).\n";
        let cases: [(String, &str); 19] = [
            ("query event(E).\n".to_owned(), "m.pv:1: a query statement without its announcement"),
            ("(* query q true *)\nquery event(E).\n".to_owned(), "m.pv:1: a query's announcement is"),
            ("(* query Q: true *)\nquery event(E).\n".to_owned(), "\"Q\" is no query's name"),
            ("(* query q: maybe *)\nquery event(E).\n".to_owned(), "query q expects \"maybe\""),
            ("(* query q: true; broken by -x *)\nquery event(E).\n".to_owned(), "broken by \"-x\", which is no guard's name"),
            ("(* query q: true *)\n(* query r: true *)\nquery event(E).\n".to_owned(), "m.pv:1: query q is announced and no query statement follows"),
            ("(* query q: true *)\n".to_owned(), "m.pv:1: query q is announced and no query statement follows"),
            (format!("(* guard g *)\n(* guard h *)\n(* breaker g\n*)\n{query}"), "m.pv:2: guard h opens inside guard g, opened at line 1"),
            (format!("(* guard G *)\n{query}"), "\"G\" is no guard's name"),
            (format!("(* breaker g\n*)\n{query}"), "m.pv:1: the breaker g follows no guard"),
            (format!("(* guard g *)\n(* breaker h\n*)\n{query}"), "m.pv:2: the breaker h follows guard g, opened at line 1"),
            ("(* guard g *)\n(* breaker g\nquery event(E).\n".to_owned(), "m.pv:2: the breaker g has no closing line"),
            ("(* guard g *)\n(* breaker g\n(* inside *)\n*)\n(* query q: true; broken by g *)\nquery event(E).\n".to_owned(), "m.pv:3: the breaker g holds a comment"),
            (format!("(* guard g *)\n{query}"), "m.pv:1: guard g has no breaker"),
            ("(* query q: true; broken by g *)\nquery event(E).\n".to_owned(), "query q (the 1. query) is broken by g, a guard the model does not mark"),
            (format!("(* guard g *)\n(* breaker g\n*)\n{query}"), "m.pv:1: guard g is broken by no query: nothing is shown to need it"),
            ("process 0\n".to_owned(), "m.pv:0: the model announces no query"),
            ("(* query q: true *)\nquery event(E).\n".to_owned(), "m.pv:0: the model shows no run of its own"),
            ("(* query q: true *)\nquery event(E)\n".to_owned(), "m.pv:2: a query statement that no full stop ends"),
        ];
        for (text, why) in &cases {
            let found = malformed(text);
            assert!(
                found.iter().any(|finding| finding.contains(why)),
                "{text:?}: {found:?}"
            );
            assert!(
                found
                    .iter()
                    .all(|finding| finding.ends_with(&format!("({RULE})")))
            );
        }
        let twice = "(* guard g *)\n(* breaker g\n*)\n(* guard g *)\n(* breaker g\n*)\n\
             (* query q: true; broken by g *)\nquery event(E).\n";
        assert!(
            malformed(twice)
                .iter()
                .any(|finding| finding.contains("m.pv:4: guard g is marked twice"))
        );
    }

    /// Verifies: REQ-CI-675. Technique: equivalence partitioning of
    /// `ProVerif`'s verdicts. Oracle: `ProVerif` 2.05's summary, as its runs of
    /// 2026-12-24 wrote it.
    #[test]
    fn the_summary_is_read_verdict_by_verdict_in_its_order() {
        let output = "RESULT event(A) ==> event(B) is true.\n\
            --------------------------------------------------------------\n\
            Verification summary:\n\n\
            Query inj-event(A(x)) ==> inj-event(B(x)) is true.\n\n\
            Query not attacker(s[]) is false.\n\n\
            Query event(C) ==> event(D) cannot be proved.\n\n\
            Query event(E) ==> event(F) in a wording of no verdict\n\n\
            (a note)\n\n\
            --------------------------------------------------------------\n\
            Query after the summary is true.\n";
        assert_eq!(
            verdicts(output),
            Some(vec![Verdict::True, Verdict::False, Verdict::Unproved])
        );
        assert_eq!(verdicts("Error: unknown function\n"), None);
    }

    /// Verifies: REQ-CI-675. Technique: decision table -- the form run
    /// against whether a query names its guard. Oracle: specification --
    /// as written every query its verdict; without a guard, every query
    /// naming it the other verdict, the rest not judged; a verdict
    /// `ProVerif` cannot reach never the one expected.
    #[test]
    fn a_verdict_is_held_to_its_model_and_a_breaker_must_turn_the_queries_that_name_it() {
        let model = read("models/link/m.pv", MODEL).expect("a model");
        assert_eq!(
            judged(&model, Variant::Written, &[Verdict::True, Verdict::False]),
            []
        );
        let wrong = judged(
            &model,
            Variant::Written,
            &[Verdict::Unproved, Verdict::True],
        );
        assert_eq!(
            wrong.iter().map(ToString::to_string).collect::<Vec<_>>(),
            [
                format!(
                    "models/link/m.pv as written: query agreement is cannot be proved, not true \
                     ({RULE}); reproduce it: cargo xtask ci --tier release models"
                ),
                format!(
                    "models/link/m.pv as written: query executable is true, not false ({RULE}); \
                     reproduce it: cargo xtask ci --tier release models"
                ),
            ]
        );
        let breaker = Variant::Breaker("binding");
        // The executability names no guard: the breaker's run holds the
        // agreement alone.
        assert_eq!(judged(&model, breaker, &[Verdict::False]), []);
        assert!(matches!(
            &judged(&model, breaker, &[Verdict::False, Verdict::False])[..],
            [Finding::Counted { .. }]
        ));
        let unbroken = judged(&model, breaker, &[Verdict::True]);
        assert!(
            matches!(&unbroken[..], [Finding::Verdict { query, expected: Verdict::False, found: Verdict::True, .. }] if query == "agreement"),
            "{unbroken:?}"
        );
        let counted = judged(&model, Variant::Written, &[Verdict::True]);
        assert_eq!(
            counted[0].to_string(),
            format!(
                "models/link/m.pv as written: ProVerif gave 1 verdict(s) for 2 announced \
                 query(ies): each query statement holds one query, and each has its \
                 announcement ({RULE})"
            )
        );
        let unproven = judged(
            &Model {
                queries: vec![Query {
                    name: "q".to_owned(),
                    verdict: Verdict::Unproved,
                    broken_by: vec!["binding".to_owned()],
                    lines: 0..1,
                }],
                ..model
            },
            breaker,
            &[Verdict::Unproved],
        );
        assert_eq!(unproven, []);
    }

    /// Verifies: REQ-CI-675. Technique: equivalence partitioning of how a
    /// run of `ProVerif` ends. Oracle: specification -- only an end with
    /// status 0 and a summary gives verdicts; the kernel's end at the
    /// processor's bound, the clock's, a refusal and a start that failed
    /// are each said.
    #[test]
    fn each_way_a_run_ends_is_its_own_finding() {
        // How each run ended, as its finding says it.
        let said_of = |answered| summary(answered).map_err(|how| atomos_error::said(&how));
        let summarised = "Verification summary:\n\nQuery a is true.\n\n----\n";
        assert_eq!(
            said_of(Ok(said(Exit::Code(0), summarised, ""))),
            Ok(vec![Verdict::True])
        );
        assert_eq!(
            said_of(Ok(said(Exit::Signal(super::PROCESSOR_EXCEEDED), "", ""))),
            Err(format!(
                "ran past {PROCESSOR} s of the processor and was ended: the model no longer \
                 terminates"
            ))
        );
        assert_eq!(
            said_of(Ok(said(
                Exit::Code(2),
                "",
                "File \"m.pv\", line 3:\nError: unknown x\n"
            ))),
            Err("exited 2 without its summary: Error: unknown x".to_owned())
        );
        assert_eq!(
            said_of(Ok(said(Exit::Signal(9), "Completing...\n", ""))),
            Err("was ended by signal 9 without its summary: Completing...".to_owned())
        );
        assert_eq!(
            said_of(Ok(said(Exit::Code(0), "Completing...\n", ""))),
            Err("exited 0 without its summary: Completing...".to_owned())
        );
        assert_eq!(
            said_of(Err(process::Error::Overran {
                program: "prlimit".to_owned(),
                within: CLOCK,
            })),
            Err(format!(
                "waited past {} s of the clock and was ended",
                CLOCK.as_secs()
            ))
        );
        let unstarted = said_of(Err(process::Error::Stopped {
            program: "prlimit".to_owned(),
        }));
        assert!(
            unstarted
                .as_ref()
                .is_err_and(|why| why.starts_with("could not be run: prlimit was ended")),
            "{unstarted:?}"
        );
    }

    /// Verifies: REQ-CI-675, REQ-CI-676. Technique: state transition -- a
    /// model as written, then without its guard. Oracle: the tests'
    /// `ProVerif`, whose verdict turns with the breaker's line: a model whose
    /// breaker turns its query passes, one whose verdicts are not its own
    /// fails, named.
    #[test]
    fn the_job_proves_each_model_as_written_and_without_each_of_its_guards() {
        let (_program_directory, program) = stub();
        let (directory, _) = repository(&[("models/link/m.pv", MODEL), ("models/README.md", "x")]);
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let path = scratch.path().join("models");
        let (lines, outcome) = checked(directory.path(), &program, &path);
        assert_eq!(outcome, Outcome::Passed, "{lines:?}");
        assert!(!path.exists(), "the scratch path is removed");
        assert!(
            lines[0].starts_with(
                "        models/link/m.pv as written: 2 verdict(s), each as expected, in "
            ),
            "{lines:?}"
        );
        assert!(
            lines[1].starts_with(
                "        models/link/m.pv without its guard binding: 1 verdict(s), each as expected"
            ),
            "{lines:?}"
        );
        assert!(
            lines[2].starts_with("        1 model(s), 2 run(s) of ProVerif in "),
            "{lines:?}"
        );
        assert!(lines[2].ends_with(&format!(
            "each within {PROCESSOR} s of the processor and {} s of the clock: 0 finding(s)",
            CLOCK.as_secs()
        )));
        // A model whose breaker its queries do not feel: the tests'
        // ProVerif no longer turns, as the breaker changes another line.
        let unfelt = MODEL.replace(
            "letfun bound(n: bitstring) = n.",
            "letfun bound(n: bitstring) = (n, n).",
        );
        std::fs::write(directory.path().join("models/link/m.pv"), unfelt).expect("written");
        git(directory.path(), &["add", "."]);
        let (lines, outcome) = checked(directory.path(), &program, &path);
        assert_eq!(
            outcome,
            Outcome::Failed("1 finding(s) of the formal models".to_owned()),
            "{lines:?}"
        );
        assert!(
            lines[1].contains("1 verdict(s), not each as expected"),
            "{lines:?}"
        );
        assert!(lines.iter().any(|line| line.starts_with("  FAIL  models/link/m.pv without its guard binding: query agreement is true, not false")), "{lines:?}");
    }

    /// Verifies: REQ-CI-675, REQ-CI-676. Technique: fault injection.
    /// Oracle: specification -- what the job cannot read, make or run
    /// fails it, said.
    #[test]
    fn what_the_job_cannot_read_make_or_run_fails_it() {
        let (_program_directory, program) = stub();
        let unversioned = tempfile::tempdir().expect("a directory of the test's own");
        let (lines, outcome) = checked(unversioned.path(), &program, &unversioned.path().join("s"));
        assert!(
            matches!(&outcome, Outcome::Failed(why) if why.starts_with("the index could not be read")),
            "{lines:?}"
        );
        let (empty, _) = repository(&[("README.md", "x")]);
        let (_, outcome) = checked(empty.path(), &program, &empty.path().join("s"));
        assert_eq!(
            outcome,
            Outcome::Failed(format!(
                "the index holds no model: no file under {MODELS} ending in .pv ({RULE})"
            ))
        );
        let (directory, _) = repository(&[("models/link/m.pv", MODEL)]);
        // A scratch path below a file cannot be made.
        let blocked = directory.path().join("models/link/m.pv/s");
        let (_, outcome) = checked(directory.path(), &program, &blocked);
        assert!(
            matches!(&outcome, Outcome::Failed(why) if why.contains("could not be made for the models")),
            "{outcome:?}"
        );
        // A model that cannot be handed over, a ProVerif that cannot run.
        let scratch = tempfile::tempdir().expect("a directory of the test's own");
        let path = scratch.path().join("models");
        std::fs::create_dir_all(path.join("link-m.pv")).expect("made");
        let (lines, outcome) = checked(directory.path(), "/nonexistent/proverif", &path);
        assert_eq!(
            outcome,
            Outcome::Failed("2 finding(s) of the formal models".to_owned())
        );
        assert!(
            lines
                .iter()
                .any(|line| line.contains("as written: ProVerif could not be handed the model")),
            "{lines:?}"
        );
        assert!(
            lines
                .iter()
                .any(|line| line.contains("without its guard binding: ProVerif exited")),
            "{lines:?}"
        );
        // A model out of its form is a finding beside the others.
        std::fs::write(
            directory.path().join("models/link/n.pv"),
            "query event(E).\n",
        )
        .expect("written");
        git(directory.path(), &["add", "."]);
        let tree = crate::repository::index(directory.path(), &[MODELS]).expect("the index");
        let (read, found) = models(&tree);
        assert_eq!((read.len(), found.len()), (1, 1));
    }

    /// Verifies: REQ-CI-676. Technique: equivalence partitioning of a
    /// change. Oracle: specification -- outside the release tier the plan
    /// spares the models where the change touches nothing they depend on,
    /// said, and the preflight then asks a machine without `ProVerif` for
    /// nothing; where it touches them, or in the release tier, the
    /// preflight refuses that machine, naming the setup; a base Git cannot
    /// compare with spares nothing.
    #[test]
    fn the_models_are_planned_where_what_they_depend_on_changed_and_in_the_release_tier() {
        let (directory, base) = repository(&[("models/link/m.pv", MODEL), ("README.md", "x")]);
        let root = directory.path();
        let machine = crate::machine::Machine {
            cores: 8,
            memory: 16 << 30,
            key: "machine".to_owned(),
        };
        let planned = |tier, named: &str| {
            let asked = crate::plan::Asked {
                tier: Some(tier),
                ..crate::plan::Asked::default()
            };
            let mut plan = crate::plan::plan(&asked, &machine, crate::inputs::Inputs::default());
            let base = crate::base::resolved(root, Some(named)).ok();
            spare(&mut plan, root, base.as_ref());
            plan
        };
        let tools =
            crate::tools::read("program\tproverif\t2.05\tmodels\tthe models\n").expect("a row");
        // A machine without ProVerif: nothing along its PATH.
        let without = crate::tools::Host::default();
        let lacked = |plan: &Plan| {
            let stages: Vec<Stage> = plan.jobs.iter().map(|job| job.stage).collect();
            crate::tools::lacking(&tools, &stages, &without)
        };
        std::fs::write(root.join("README.md"), "y").expect("written");
        assert_eq!(
            changed(root, &base).expect("compared"),
            Vec::<String>::new()
        );
        let untouched = planned(Tier::Feature, &base);
        assert!(untouched.jobs.iter().all(|job| job.stage != Stage::Models));
        assert_eq!(
            untouched.spared,
            [(
                Stage::Models,
                format!(
                    "nothing the models depend on ({}) changed since {base}",
                    DEPENDS.join(", ")
                )
            )]
        );
        assert!(
            untouched
                .said()
                .contains("spared, as nothing they depend on changed:\n  models"),
            "{}",
            untouched.said()
        );
        assert_eq!(lacked(&untouched), []);
        // A stage spared once has no job left to spare again.
        let mut again = untouched;
        again.spare(Stage::Models, "again".to_owned());
        assert_eq!(again.spared.len(), 1);
        let release = planned(Tier::Release, &base);
        assert_eq!(release.spared, []);
        assert_eq!(lacked(&release).len(), 1);
        std::fs::write(root.join("models/link/n.pv"), "(* new *)").expect("written");
        std::fs::write(
            root.join("models/link/m.pv"),
            MODEL.replace("process 0", "process 0\n"),
        )
        .expect("written");
        assert_eq!(
            changed(root, &base).expect("compared"),
            ["models/link/m.pv", "models/link/n.pv"]
        );
        let touched = planned(Tier::Feature, &base);
        assert_eq!(touched.spared, []);
        let refused = crate::tools::said_missing(&lacked(&touched));
        assert!(
            refused.contains("proverif") && refused.contains("cargo xtask setup"),
            "{refused}"
        );
        // A base Git cannot compare with spares nothing.
        assert_eq!(planned(Tier::Feature, "no-such-base").spared, []);
    }

    /// Verifies: REQ-CI-675. Technique: equivalence partitioning. Oracle:
    /// specification -- the job writes its lines to its log and comes out
    /// as judged.
    #[test]
    fn the_job_writes_its_log_and_comes_out_as_judged() {
        let (directory, _) = repository(&[("README.md", "x")]);
        let log_directory = tempfile::tempdir().expect("a directory of the test's own");
        let path = log_directory.path().join("log");
        let log = std::fs::File::create(&path).expect("made");
        let outcome = run(directory.path(), &log_directory.path().join("s"), log);
        assert!(
            matches!(&outcome, Outcome::Failed(why) if why.starts_with("the index holds no model")),
            "{outcome:?}"
        );
        let logged = std::fs::read_to_string(&path).expect("read");
        assert!(
            logged.starts_with("  FAIL  the index holds no model"),
            "{logged}"
        );
    }
}
