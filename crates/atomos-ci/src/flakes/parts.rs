// SPDX-License-Identifier: Apache-2.0

//! The stage in parts, where its rounds do not fit its budget on one
//! machine: `cargo xtask ci --part <i>/<n> flakes` runs a share of the
//! scope's programs, dealt in turn by their names, so that every machine
//! given the same scope deals the same shares. Each part notes the whole
//! division as a division of the target [`DIVIDED`] and the programs it
//! ran as run, as a part of the effect stage notes its tests, and the
//! parts' verdict (`cargo xtask parts verdict`, [`crate::partition`])
//! holds every share to its part.

use std::ffi::OsStr;

use super::Error;
use super::rounds::{self, Setting, Unit};
use crate::partition::Part;

/// What a run of a part names the division of the stage's programs by,
/// beside the effect stage's targets: its job.
pub const DIVIDED: &str = "flakes/rounds";

/// The name of program `unit` in a part's division: `<crate> <target>`, as
/// `ATOMOS_FLAKES_PROGRAMS` names it.
fn named(unit: &Unit) -> String {
    format!("{} {}", unit.krate, unit.target)
}

/// The division of `units` into the parts of `part`'s count, as a run of
/// `part` notes it ([`crate::partition::Divided`]): each part's programs
/// by [`parted`].
#[must_use]
pub fn division_of(units: &[Unit], part: Part) -> crate::partition::Divided {
    let parts = (1..=part.count())
        .filter_map(|index| crate::partition::Part::new(index, part.count()).ok())
        .map(|each| {
            parted(units.to_vec(), Some(each))
                .iter()
                .map(named)
                .collect()
        })
        .collect();
    crate::partition::Divided {
        part: part.index(),
        of: part.count(),
        division: crate::partition::Division {
            target: DIVIDED.to_owned(),
            parts,
        },
    }
}

/// The share of `units` a run of `part` takes ([`parted`]), the whole
/// division noted first as the part's evidence in the file `division`
/// names; every program where the run is no part.
///
/// # Errors
///
/// [`Error::Divided`]: the division could not be noted.
pub(super) fn shared(
    units: Vec<Unit>,
    part: Option<Part>,
    division: Option<&OsStr>,
) -> Result<Vec<Unit>, Error> {
    noted(part, division, || {
        part.and_then(|part| division_of(&units, part).line().ok())
    })?;
    Ok(parted(units, part))
}

/// Which of `units` ran, as their `runs` say, as a part notes them: each
/// program that ran at least once, in the order of their names. A program
/// of the part's share its budget ended the rounds before is not among
/// them, and the parts' verdict names it not run ([`crate::partition`]):
/// a part is cut to fit the budget
/// ([`parts_needed`]), and one that did not run its share once has lost
/// it, where a whole run's cut passes and says the parts it needs.
#[must_use]
pub fn ran_of(units: &[Unit], runs: &[u32]) -> crate::partition::Ran {
    let mut tests: Vec<String> = units
        .iter()
        .zip(runs)
        .filter(|(_, runs)| **runs > 0)
        .map(|(unit, _)| named(unit))
        .collect();
    tests.sort();
    crate::partition::Ran {
        target: DIVIDED.to_owned(),
        tests,
    }
}

/// Which of `units` ran, as their `runs` say ([`ran_of`]), noted as a
/// part's evidence in the file `division` names, where a run of `part`
/// asks it.
///
/// # Errors
///
/// [`Error::Divided`]: it could not be written, or no file is named.
pub(super) fn ran_noted(
    part: Option<Part>,
    division: Option<&OsStr>,
    (units, runs): (&[Unit], &[u32]),
) -> Result<(), Error> {
    noted(part, division, || ran_of(units, runs).line().ok())
}

/// `line` noted as a part's evidence in the file `division` names
/// ([`crate::partition::DIVISION`]), where a run of `part` asks it.
///
/// # Errors
///
/// [`Error::Divided`]: it could not be written, or no file is named.
fn noted(
    part: Option<Part>,
    division: Option<&OsStr>,
    line: impl FnOnce() -> Option<String>,
) -> Result<(), Error> {
    match (part, part.and_then(|_| line())) {
        (Some(_), Some(line)) => crate::partition::noted(division, &line).map_err(Error::Divided),
        _ => Ok(()),
    }
}

/// The share of `units` part `part` runs: every `count`th of them, from
/// the part's own, in the order of their crates and targets -- the same on
/// every machine given the same scope, each program in exactly one part,
/// and the parts' counts at most one apart. Every program where the run
/// is no part.
#[must_use]
pub fn parted(units: Vec<Unit>, part: Option<Part>) -> Vec<Unit> {
    let Some(part) = part else {
        return units;
    };
    let mut ordered = units;
    ordered.sort_by(|one, other| (&one.krate, &one.target).cmp(&(&other.krate, &other.target)));
    ordered
        .into_iter()
        .enumerate()
        .filter(|(index, _)| index % part.count() == part.index() - 1)
        .map(|(_, unit)| unit)
        .collect()
}

/// How many parts would have held the rounds `ran` as `setting` asked,
/// where the budget ended them before they ran whole: the runs asked over
/// those made, rounded up -- each part takes as many of the programs and
/// runs them in the same budget. None where they ran whole.
#[must_use]
pub fn parts_needed(setting: &Setting<'_>, ran: &rounds::Ran) -> Option<usize> {
    ran.cut?;
    let asked = u64::from(setting.rounds).saturating_mul(setting.units.len() as u64);
    let made: u64 = ran.runs.iter().map(|runs| u64::from(*runs)).sum();
    if made == 0 {
        return None;
    }
    let needed = asked.div_ceil(made);
    usize::try_from(needed).ok().filter(|needed| *needed > 1)
}

/// The part `ATOMOS_CI_PART` names, as a run of a part sets it for every
/// job; none where it is empty or not set.
///
/// # Errors
///
/// [`Error::Part`]: it names no part.
pub(super) fn part_of(said: Option<&str>) -> Result<Option<Part>, Error> {
    said.map(str::trim)
        .filter(|said| !said.is_empty())
        .map(str::parse)
        .transpose()
        .map_err(Error::Part)
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::super::Error;
    use super::super::rounds::Unit;
    use super::{noted, ran_noted, shared};

    /// Verifies: REQ-CI-655. Technique: decision table over a part or a
    /// whole run, and a file to note in or none. Oracle: specification --
    /// a part notes the whole division before it takes its share, a whole
    /// run notes nothing and takes every program, and a part whose run
    /// names no file to note in fails, as does a note it has nothing for
    /// pass by.
    #[test]
    fn a_part_notes_the_division_before_it_takes_its_share() {
        let units: Vec<Unit> = ["atomos-a", "atomos-b", "atomos-c"]
            .map(|krate| Unit {
                program: PathBuf::from(format!("/t/{krate}")),
                directory: PathBuf::from(format!("/w/crates/{krate}")),
                krate: krate.to_owned(),
                target: "test/x".to_owned(),
            })
            .to_vec();
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let file = directory.path().join("division");
        let part = "2/2".parse().ok();
        let share = shared(units.clone(), part, Some(file.as_os_str())).expect("shared");
        assert_eq!(
            share
                .iter()
                .map(|unit| unit.krate.as_str())
                .collect::<Vec<_>>(),
            ["atomos-b"]
        );
        let written = std::fs::read_to_string(&file).expect("noted");
        assert_eq!(written.lines().count(), 1, "{written}");
        assert!(written.contains("flakes/rounds"), "{written}");
        assert_eq!(shared(units.clone(), None, None).expect("whole").len(), 3);
        assert!(matches!(
            shared(units, part, None),
            Err(Error::Divided(error)) if error.kind() == std::io::ErrorKind::NotFound
        ));
        noted(part, Some(file.as_os_str()), || None).expect("nothing to note");
        assert_eq!(std::fs::read_to_string(&file).expect("read"), written);
        // The programs of its share that ran, after the division.
        ran_noted(part, Some(file.as_os_str()), (&share, &[2])).expect("noted");
        let both = std::fs::read_to_string(&file).expect("read");
        assert_eq!(both.lines().count(), 2, "{both}");
        assert!(
            both.lines()
                .nth(1)
                .is_some_and(|line| line.contains("atomos-b test/x")),
            "{both}"
        );
    }
}
