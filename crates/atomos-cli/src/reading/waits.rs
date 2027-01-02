// SPDX-License-Identifier: Apache-2.0

//! What a reading that runs no variable's command waits for (R139-7):
//! where a value not run stands in a file ([`standing_in`]), each refusal
//! at such a place taken out and kept to be said ([`waited`]) as waiting
//! for the build, which runs the command ([`Waits`]), never as the
//! configuration's fault.

use std::collections::BTreeSet;

use atomos_config::error::Location;
use atomos_config::substitution::Standing;
use atomos_error::Error;
use atomos_output::Output;

/// The names of the variables of `resolved` whose command was not run.
pub(super) fn not_run(resolved: &atomos_engine::variables::Resolved) -> BTreeSet<String> {
    resolved
        .how
        .iter()
        .filter(|filled| filled.had == atomos_engine::variables::Had::NotRun)
        .map(|filled| filled.name.clone())
        .collect()
}

/// Where in `source`, the file `display`, a value of one of the variables
/// `names` stands: none where it names none, and the file not read again.
pub(super) fn standing_in(
    display: &str,
    source: &str,
    names: &BTreeSet<String>,
) -> Result<Vec<Standing>, Error> {
    if names.is_empty() {
        return Ok(Vec::new());
    }
    Ok(atomos_config::substitution::standing(
        display, source, names,
    )?)
}

/// The names of the variables not run whose values stand at `at`, of the
/// places `standing`.
pub(super) fn standing_at(standing: &[Standing], at: Location) -> Option<Vec<String>> {
    standing
        .iter()
        .find(|stands| stands.location == at)
        .map(|stands| stands.names.clone())
}

/// A refusal at a place a value not run stands at (R139-7): said as
/// waiting for the build, which runs the command, never as the
/// configuration's fault.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) struct Waiting {
    /// The variables whose values stand there, by name.
    pub(crate) names: Vec<String>,
    /// The refusal, whole, as it would be said.
    pub(crate) refusal: String,
    /// Where they stand: the file as the commands name it, and the line
    /// and column there.
    pub(crate) place: Option<(String, Location)>,
}

impl Waiting {
    /// What is said of it.
    pub(crate) fn said(&self) -> String {
        let names: Vec<String> = self
            .names
            .iter()
            .map(|name| format!("`${{{name}}}`"))
            .collect();
        format!(
            "{} {}, {}: what it is checked by waits for the build, which runs the \
            command -- {}",
            if names.len() == 1 {
                "a value holds"
            } else {
                "values hold"
            },
            names.join(" and "),
            atomos_engine::variables::NOT_RUN,
            self.refusal
        )
    }
}

atomos_error::error! {
    /// What a reading's refusals left once those that wait were taken out
    /// was nothing: the remaining checks of what it read wait for the build
    /// (R139-7). Every waiting refusal is said as it is found ([`waiting`]).
    #[derive(Debug)]
    pub(crate) struct Waits {
        /// Each refusal that waits.
        pub(crate) waiting: Vec<Waiting>,
    }
}

impl Waits {
    /// The variables whose commands it waits for, each `${name}` once.
    pub(crate) fn variables(&self) -> Vec<String> {
        let names: BTreeSet<&String> = self
            .waiting
            .iter()
            .flat_map(|waiting| &waiting.names)
            .collect();
        names
            .into_iter()
            .map(|name| format!("`${{{name}}}`"))
            .collect()
    }

    /// What it waits for, in a line of a summary that says each refusal
    /// apart: the commands, and how many refusals wait for them.
    pub(crate) fn named(&self) -> String {
        let count = self.waiting.len();
        format!(
            "the build, which runs the command of {}: {count} {} at its value, each said as \
             `{}`",
            self.variables().join(" and "),
            if count == 1 { "refusal" } else { "refusals" },
            atomos_config::warnings::WAITS_FOR_THE_BUILD.id
        )
    }
}

impl std::fmt::Display for Waits {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let said: Vec<String> = self.waiting.iter().map(Waiting::said).collect();
        write!(
            formatter,
            "its checks wait for the build, which runs the command of {}: {}",
            self.variables().join(" and "),
            said.join("; ")
        )
    }
}

/// `error`, where it is a configuration's refusal, its refusals at a place
/// `standing` names a value not run at taken out, each kept to be said
/// ([`waiting`]): the rest, where any is left; and else [`Waits`].
pub(super) fn waited(
    error: Error,
    standing: &dyn Fn(&str, Location) -> Option<Vec<String>>,
) -> Error {
    let refused = match error.downcast::<atomos_config::error::Error>() {
        Ok(refused) => refused,
        Err(other) => return other,
    };
    let (left, waiting) = refused.parted(|file, at| standing(file, at).is_some());
    let waiting: Vec<Waiting> = waiting
        .iter()
        .map(|refusal| {
            let (names, place) = refusal
                .places()
                .find_map(|(file, at)| Some((standing(file, at)?, (file.to_owned(), at))))
                .unzip();
            Waiting {
                names: names.unwrap_or_default(),
                refusal: refusal.to_string(),
                place,
            }
        })
        .collect();
    WAITED.with_borrow_mut(|waited| waited.extend(waiting.iter().cloned()));
    match left {
        Some(left) => left.into(),
        None => Error::from(Waits { waiting }),
    }
}

thread_local! {
    /// Every refusal this thread's readings found waiting for the build
    /// ([`waited`]), to be said once by the command ([`waiting`]).
    static WAITED: std::cell::RefCell<Vec<Waiting>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// Every refusal the command's readings found waiting for the build, each
/// once, taken: what it says among its findings.
pub(crate) fn waiting() -> Vec<Waiting> {
    let mut waited = WAITED.with_borrow_mut(std::mem::take);
    let mut seen = BTreeSet::new();
    waited.retain(|waiting| seen.insert(waiting.clone()));
    waited
}

/// What `read`, a reading with the second stand-in
/// ([`atomos_engine::variables::StandIn::Second`]), answers -- its refusals
/// that wait not kept to be said ([`waiting`]): each is one the reading
/// with the first stand-in found and says, its text quoting the other
/// stand-in, and would be said twice.
pub(crate) fn unkept<T>(read: impl FnOnce() -> T) -> T {
    let kept = WAITED.with_borrow_mut(std::mem::take);
    let read = read();
    WAITED.with_borrow_mut(|waited| *waited = kept);
    read
}

/// Each refusal the command's readings found waiting, said as information
/// of the catalogue (`waits-for-the-build`) -- and kept, at its place, in
/// `findings` where a report of them is asked for
/// ([`crate::sarif::waited`]).
pub(crate) fn said_waiting(output: &Output, findings: Option<&crate::sarif::Findings>) {
    let waiting = waiting();
    for one in &waiting {
        output.finding(&atomos_config::warnings::WAITS_FOR_THE_BUILD, &one.said());
    }
    crate::sarif::waited(findings, &waiting);
}
