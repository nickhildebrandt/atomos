// SPDX-License-Identifier: Apache-2.0

//! What goes, and why (measurement 0096; the module [`super`] says the
//! rules): a unit superseded, unused or left incomplete, an incremental
//! state with the unit it belongs to or by its age, and what cargo 1.99
//! laid out once nothing of it has been read for the days given.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use super::Machine;
use super::units::{State, Unit, former_build, is_directory, listing, status, walk};

/// A unit last used within this long may belong to a build still going.
pub const GRACE: f64 = 3600.0;

/// Relatime notes a read once the noted one is a day old.
pub const DAY: f64 = 86_400.0;

/// How far a state's session may begin from its unit's invocation, in
/// seconds.
const START_WINDOW: f64 = 10.0;

/// How far a unit's fingerprint may be written after its state's session
/// ended, in seconds: a little before, two minutes after.
const END_WINDOW: (f64, f64) = (-2.0, 120.0);

/// Why something goes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Reason {
    /// A workspace member's unit whose slot was compiled anew after its
    /// last use.
    Superseded,
    /// No build read it for the days given.
    Unused,
    /// A build stopped in it.
    Incomplete,
}

impl Reason {
    /// The reason's word, as the sweep counts by it.
    #[must_use]
    pub fn word(self) -> &'static str {
        match self {
            Self::Superseded => "superseded",
            Self::Unused => "unused",
            Self::Incomplete => "incomplete",
        }
    }
}

/// Something that goes: a unit or a state, by its directory.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Going {
    /// Its directory.
    pub path: PathBuf,
    /// Why it goes.
    pub reason: Reason,
    /// Whether it is an incremental state, rather than a unit.
    pub incremental: bool,
}

/// The unit a state belongs to, when exactly one matches it: its index in
/// `found`.
#[must_use]
pub fn owner(state: &State, found: &[Unit]) -> Option<usize> {
    let (began, ended) = state.session?;
    let candidates: Vec<usize> = (0..found.len())
        .filter(|index| found[*index].complete && found[*index].crates.contains(&state.crate_name))
        .collect();
    if candidates.iter().any(|index| found[*index].failed) {
        return None;
    }
    let matching: Vec<usize> = candidates
        .into_iter()
        .filter(|index| {
            let each = &found[*index];
            each.invoked.is_some_and(|invoked| {
                (invoked - began).abs() <= START_WINDOW
                    && (END_WINDOW.0..=END_WINDOW.1).contains(&(each.compiled - ended))
            })
        })
        .collect();
    match matching.as_slice() {
        [one] => Some(*one),
        _ => None,
    }
}

/// The first recorded sweep after `when`.
fn first_sweep_after(when: f64, sweeps: &[f64]) -> Option<f64> {
    sweeps
        .iter()
        .copied()
        .filter(|swept| *swept > when)
        .reduce(f64::min)
}

/// What goes of `found` and `states`, each with why, `sweeps` the recorded
/// sweeps' times, `now` the clock's and `days` the bound of the unused.
#[must_use]
pub fn verdicts(
    found: &[Unit],
    states: &[State],
    sweeps: &[f64],
    now: f64,
    days: u32,
) -> Vec<Going> {
    let horizon = now - f64::from(days) * DAY;
    let mut slots: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for (index, each) in found.iter().enumerate() {
        if let Some(slot) = each.slot.as_deref().filter(|_| each.complete) {
            slots.entry(slot).or_default().push(index);
        }
    }
    let mut going: BTreeMap<usize, Reason> = BTreeMap::new();
    for (index, each) in found.iter().enumerate() {
        if !each.complete {
            if each.read < now - GRACE {
                going.insert(index, Reason::Incomplete);
            }
            continue;
        }
        let since = first_sweep_after(each.read, sweeps);
        let used = since.map_or(each.read + DAY, |since| (each.read + DAY).min(since));
        if used < horizon {
            going.insert(index, Reason::Unused);
        } else if let (true, Some(slot), Some(since)) = (each.member, each.slot.as_deref(), since)
            && used < now - GRACE
            && slots[slot]
                .iter()
                .any(|other| *other != index && found[*other].compiled > since)
        {
            going.insert(index, Reason::Superseded);
        }
    }
    let mut result: Vec<Going> = going
        .iter()
        .map(|(index, reason)| Going {
            path: found[*index].path.clone(),
            reason: *reason,
            incremental: false,
        })
        .collect();
    for state in states {
        match owner(state, found) {
            Some(index) => {
                if let Some(reason) = going.get(&index) {
                    result.push(Going {
                        path: state.path.clone(),
                        reason: *reason,
                        incremental: true,
                    });
                }
            }
            None if state.end < horizon => result.push(Going {
                path: state.path.clone(),
                reason: Reason::Unused,
                incremental: true,
            }),
            None => {}
        }
    }
    result
}

/// What cargo 1.99 laid out in the profile directory -- `.fingerprint/`,
/// `deps/` and `build/<crate>-<hash>/` -- where nothing of it has been read
/// since `horizon`; else nothing.
pub fn former_layout(profile: &Path, horizon: f64, machine: &dyn Machine) -> Vec<PathBuf> {
    let parts: Vec<PathBuf> = [".fingerprint", "deps"]
        .iter()
        .map(|name| profile.join(name))
        .filter(|part| is_directory(part))
        .collect();
    if parts.is_empty() {
        return Vec::new();
    }
    let last = parts
        .iter()
        .flat_map(|part| walk(part))
        .filter(|(_, found)| !found.file_type().is_dir())
        .map(|(entry, found)| {
            let (accessed, modified) = machine.times(&entry, &found);
            accessed.max(modified)
        })
        .fold(0.0, f64::max);
    if last >= horizon {
        return Vec::new();
    }
    let build = profile.join("build");
    let former = listing(&build)
        .into_iter()
        .filter(|name| former_build(name))
        .map(|name| build.join(name))
        .filter(|path| status(path).is_some_and(|found| found.file_type().is_dir()));
    parts.into_iter().chain(former).collect()
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;
    use std::path::PathBuf;

    use atomos_testkit::floats;
    use proptest::prelude::*;

    use super::{DAY, GRACE, Reason, owner, verdicts};
    use crate::sweep::units::{State, Unit};

    /// A complete unit of `slot`, read and compiled at the times given.
    fn unit(name: &str, slot: &str, read: f64, compiled: f64, member: bool) -> Unit {
        Unit {
            path: PathBuf::from(name),
            slot: Some(slot.to_owned()),
            read,
            compiled,
            signals: Vec::new(),
            complete: true,
            member,
            invoked: Some(compiled - 30.0),
            crates: BTreeSet::from(["atomos_a".to_owned()]),
            failed: false,
        }
    }

    /// Verifies: REQ-CI-34. Technique: partition. Oracle: specification.
    /// Each reason by its word, as the sweep counts them.
    #[test]
    fn each_reason_has_its_word() {
        let words = [Reason::Superseded, Reason::Unused, Reason::Incomplete].map(Reason::word);
        assert_eq!(words, ["superseded", "unused", "incomplete"]);
    }

    /// Verifies: REQ-CI-34. Technique: partition. Oracle: specification.
    /// A state belongs to the one unit whose invocation and fingerprint
    /// frame its session; none where two do, where its crate's last build
    /// failed, and where its session is unfinished.
    #[test]
    fn a_state_belongs_to_the_one_unit_its_session_matches() {
        let now = 1e9;
        let state = State {
            path: PathBuf::from("state"),
            crate_name: "atomos_a".to_owned(),
            end: now,
            session: Some((now - 30.0, now)),
        };
        let one = unit("a", "s", now, now, true);
        assert_eq!(owner(&state, std::slice::from_ref(&one)), Some(0));
        assert_eq!(owner(&state, &[one.clone(), one.clone()]), None);
        let failed = Unit {
            failed: true,
            ..unit("b", "s", now, now + 5000.0, true)
        };
        assert_eq!(owner(&state, &[one.clone(), failed]), None);
        let late = Unit {
            compiled: now + 121.0,
            ..one.clone()
        };
        assert_eq!(owner(&state, &[late]), None);
        let unfinished = State {
            session: None,
            ..state
        };
        assert_eq!(owner(&unfinished, &[one]), None);
    }

    proptest! {
        #![proptest_config(atomos_testkit::properties::configuration())]
        /// Verifies: REQ-CI-34. Technique: property. Oracle: invariant.
        /// Nothing read within the grace goes, whatever the sweeps and the
        /// other units of its slot: a build may still be using it.
        #[test]
        fn nothing_read_within_the_grace_goes(
            ages in proptest::collection::vec(
                (floats::within(0.0..GRACE), floats::within(0.0..10.0 * DAY)),
                1..6,
            ),
            sweeps in proptest::collection::vec(floats::within(0.0..10.0 * DAY), 0..5),
            days in 1u32..5,
        ) {
            let now = 1e9;
            let found: Vec<Unit> = ages
                .iter()
                .enumerate()
                .map(|(index, (read, compiled))| {
                    unit(&index.to_string(), "s", now - read, now - compiled, true)
                })
                .collect();
            let sweeps: Vec<f64> = sweeps.iter().map(|age| now - age).collect();
            prop_assert_eq!(verdicts(&found, &[], &sweeps, now, days), vec![]);
        }
    }
}
