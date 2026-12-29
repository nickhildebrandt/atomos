// SPDX-License-Identifier: Apache-2.0

//! The flakes stage in a run of the tier's parts (decision 0424 point 2,
//! roadmap M0.606): each part repeats its share of the rounds' programs,
//! divided as the test steps' are, and says the division and its share in
//! the run's events; and the rounds' programs are built once, by the first
//! part's archive job, and laid out from its archive by every part
//! ([`crate::programs::archive`]).

use std::collections::BTreeSet;
use std::io::Write as _;
use std::path::{Path, PathBuf};

use super::rounds::Unit;

/// Why the rounds' programs could not be divided among the parts, or
/// archived.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The part the run names is none.
    #[error(transparent)]
    Part(#[from] crate::partition::Unparted),
    /// A run of a part names no file for its job's divisions.
    #[error(
        "a run of part {0} names no file for its job's divisions (ATOMOS_CI_DIVISION): a part's \
         share is said where the run reads it"
    )]
    Undivided(String),
    /// The programs are no division of themselves, which the construction
    /// never makes: one named twice.
    #[error(transparent)]
    Divided(#[from] crate::partition::Unpartitioned),
    /// The division, or what the part ran of it, could not be written.
    #[error("the division of the rounds' programs could not be written to {}", path.display())]
    Division {
        /// The file of the job's divisions.
        path: PathBuf,
        /// Why.
        #[source]
        source: std::io::Error,
    },
    /// A line of the run's events could not be said as JSON, which a
    /// division of names never makes.
    #[error("a line of the run's events could not be written as JSON")]
    Line(#[from] atomos_json::Error),
    /// The archive of the scope's programs could not be written or laid
    /// out.
    #[error(transparent)]
    Archive(#[from] crate::programs::archive::Error),
    /// The run's key of an archive could not be read
    /// ([`crate::programs::own_key`]).
    #[error(transparent)]
    Unkeyed(#[from] crate::programs::Error),
}

/// The division of the rounds' programs among the parts of a run of parts,
/// as the run's events name it.
pub const DIVIDED: &str = "flakes/1";

/// A program of the rounds as a part's division names it: its crate and
/// its target, `<crate>/<kind>/<name>`.
fn unit_name(unit: &Unit) -> String {
    format!("{}/{}", unit.krate, unit.target)
}

/// Of `units`, those of the part `part` names, `<index>/<count>` -- all of
/// them where it is empty or unset, a run of the whole -- divided by the
/// longest-processing-time rule, each weighing one: the rounds are bounded
/// by their budget, not by a program's time, and the machines' histories
/// time the test steps' programs by the runner's keys, which name no round's
/// program -- so each part repeats as many of them, give or take one. The
/// whole division is appended to the file `into` as a line of the run's
/// events, and the share said to `say`; and where the run is a part, the
/// file its share's runs are said to ([`ran_said`]).
///
/// # Errors
///
/// A part that is none, a part's run that names no file, or a line that
/// could not be written.
pub fn parted(
    units: Vec<Unit>,
    part: Option<&str>,
    into: Option<PathBuf>,
    say: &mut dyn FnMut(&str),
) -> Result<(Vec<Unit>, Option<PathBuf>), Error> {
    let Some(part) = part.filter(|part| !part.is_empty()) else {
        return Ok((units, None));
    };
    let part: crate::partition::Part = part.parse()?;
    let into = into
        .filter(|into| !into.as_os_str().is_empty())
        .ok_or_else(|| Error::Undivided(part.to_string()))?;
    let weighed: Vec<(String, u64)> = units.iter().map(|unit| (unit_name(unit), 1)).collect();
    let division = crate::partition::divided_by_weight(DIVIDED, &weighed, part.count())?;
    let ours: BTreeSet<&String> = division.of(part).iter().collect();
    let own: Vec<Unit> = units
        .iter()
        .filter(|unit| ours.contains(&unit_name(unit)))
        .cloned()
        .collect();
    let line = crate::partition::Divided {
        part: part.index(),
        of: part.count(),
        division: division.clone(),
    }
    .line()?;
    appended(&into, &line)?;
    say(&format!(
        "flakes: part {part}'s share, {} program(s)",
        own.len()
    ));
    Ok((own, Some(into)))
}

/// [`parted`], the part and the file of the job's divisions as this run's
/// environment names them (`ATOMOS_CI_PART`, `ATOMOS_CI_DIVISION`).
///
/// # Errors
///
/// [`parted`]'s.
pub fn parted_here(
    units: Vec<Unit>,
    say: &mut dyn FnMut(&str),
) -> Result<(Vec<Unit>, Option<PathBuf>), Error> {
    parted(
        units,
        std::env::var(crate::programs::PART).ok().as_deref(),
        std::env::var_os(crate::partition::DIVISION).map(PathBuf::from),
        say,
    )
}

/// The programs of `units`, the part's share, handed to the rounds,
/// appended to the file `into` as a line of the run's events
/// ([`crate::partition::Ran`]), which the verdict holds to the part's share
/// of the division: a share lost on the way to the rounds is a red there,
/// while a program the rounds' budget kept from every round -- by design,
/// said in the stage's own lines -- is none.
///
/// Nothing where `into` is none, a run of the whole.
///
/// # Errors
///
/// The line could not be written.
pub fn ran_said(units: &[Unit], into: Option<&Path>) -> Result<(), Error> {
    let Some(into) = into else {
        return Ok(());
    };
    let mut tests: Vec<String> = units.iter().map(unit_name).collect();
    tests.sort();
    let line = crate::partition::Ran {
        target: DIVIDED.to_owned(),
        tests,
    }
    .line()?;
    appended(into, &line)
}

/// `line` and its end appended to the file at `path`, made where it is
/// not.
fn appended(path: &Path, line: &str) -> Result<(), Error> {
    std::fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .and_then(|mut file| file.write_all(format!("{line}\n").as_bytes()))
        .map_err(|source| Error::Division {
            path: path.to_owned(),
            source,
        })
}

/// A build of the scope's programs: cargo's messages of it, what it does
/// said to the function it is handed.
pub type Build<'a> = dyn FnMut(&mut dyn FnMut(&str)) -> Result<String, super::Error> + 'a;

/// The name of the flakes stage's build in its archive
/// ([`crate::programs::archive::built_archived`]).
const ARCHIVED: &str = "built";

/// The scope's programs of a run of the tier's parts (decision 0424 point
/// 2), as `variable` names the archives, `key` this run's key of one: laid
/// out from the archive a job takes ([`crate::programs::archive::TAKEN`]),
/// building nothing; built by `build` and written into the archive a job
/// writes ([`crate::programs::archive::WRITTEN`]), and then none to run --
/// that job runs no round; and built by `build` in any other run. Each
/// said to `say`; what cargo's messages of the build say of them read by
/// `made`.
///
/// # Errors
///
/// `build`'s, `key`'s, `made`'s and the archive's.
pub fn built_or_taken<T>(
    variable: &dyn Fn(&str) -> Option<String>,
    key: &dyn Fn() -> Result<crate::programs::archive::Key, Error>,
    build: &mut Build<'_>,
    made: &mut dyn FnMut(&str) -> Result<T, super::Error>,
    say: &mut dyn FnMut(&str),
) -> Result<Option<T>, super::Error> {
    use crate::programs::archive::{self, TAKEN, WRITTEN};
    let named = |name: &str| {
        variable(name)
            .filter(|value| !value.is_empty())
            .map(PathBuf::from)
    };
    if let Some(from) = named(TAKEN) {
        let messages = archive::built_laid(&from, ARCHIVED, &key()?).map_err(Error::from)?;
        say(&format!(
            "flakes: the scope's programs laid out from the archive {}, nothing built",
            from.display()
        ));
        return made(&messages).map(Some);
    }
    let messages = build(say)?;
    if let Some(into) = named(WRITTEN) {
        archive::built_archived(&into, ARCHIVED, &messages, &key()?).map_err(Error::from)?;
        say(&format!(
            "flakes: the scope's programs archived in {} for the parts, which run their rounds",
            into.display()
        ));
        return Ok(None);
    }
    made(&messages).map(Some)
}

#[cfg(test)]
mod tests {
    mod shares {
        use std::path::{Path, PathBuf};

        use super::super::{Error, built_or_taken, parted, ran_said};
        use crate::flakes::rounds::Unit;
        use crate::programs::archive::{self, Key, TAKEN, WRITTEN};

        /// A unit of crate `krate`, target `target`.
        fn unit(krate: &str, target: &str) -> Unit {
            Unit {
                program: PathBuf::from(format!("/t/{krate}-{target}")),
                directory: PathBuf::from(format!("/w/crates/{krate}")),
                krate: krate.to_owned(),
                target: target.to_owned(),
                tests: None,
            }
        }

        /// The lines of the run's divisions written to `path`.
        fn lines(path: &Path) -> Vec<String> {
            std::fs::read_to_string(path)
                .expect("the divisions")
                .lines()
                .map(str::to_owned)
                .collect()
        }

        // Requirement: REQ-CI-6164, a part repeats its share of the rounds'
        // programs alone -- each program in exactly one part, the parts
        // as many give or take one -- says the whole division and the
        // share it handed the rounds, and a run of no part repeats them
        // all. Technique: partition, two parts and none, and a breaker
        // each: a part without a file for its divisions, a part that is
        // none. Oracle: the division's lines and the shares' union.
        #[test]
        fn a_part_repeats_its_share_of_the_programs_and_says_it() {
            let place = tempfile::tempdir().expect("a directory of the test's own");
            let units = vec![
                unit("atomos-a", "test/a"),
                unit("atomos-b", "test/b"),
                unit("atomos-c", "lib/atomos_c"),
            ];
            let mut said = Vec::new();
            let mut say = |line: &str| said.push(line.to_owned());
            let (whole, none) = parted(units.clone(), Some(""), None, &mut say).expect("the whole");
            assert_eq!((whole, none), (units.clone(), None));
            let mut shares = Vec::new();
            for part in ["1/2", "2/2"] {
                let into = place.path().join(format!("divided-{}", &part[..1]));
                let (own, kept) = parted(units.clone(), Some(part), Some(into.clone()), &mut say)
                    .expect("a part");
                assert_eq!(kept.as_deref(), Some(into.as_path()));
                assert!((1..=2).contains(&own.len()), "{own:?}");
                ran_said(&own, Some(&into)).expect("said");
                let written = lines(&into);
                assert!(
                    written[0].starts_with(r#"{"event":"divided","part":"#)
                        && written[0].contains(r#""atomos-a/test/a""#)
                        && written[0].contains(r#""atomos-c/lib/atomos_c""#),
                    "{written:?}"
                );
                assert!(written[1].contains(r#""event":"ran""#), "{written:?}");
                shares.extend(own);
            }
            shares.sort_by(|a, b| a.krate.cmp(&b.krate));
            assert_eq!(shares, units);
            assert_eq!(
                said,
                [
                    "flakes: part 1/2's share, 2 program(s)",
                    "flakes: part 2/2's share, 1 program(s)"
                ]
            );
            let mut quiet = |_: &str| {};
            assert!(matches!(
                parted(units.clone(), Some("1/2"), None, &mut quiet),
                Err(Error::Undivided(_))
            ));
            assert!(matches!(
                parted(
                    units.clone(),
                    Some("3/2"),
                    Some(place.path().join("x")),
                    &mut quiet
                ),
                Err(Error::Part(_))
            ));
            // A run of the whole says nothing of what it ran; a file of
            // divisions in a directory that is not there is named.
            let gone = place.path().join("gone").join("divided");
            ran_said(&units, None).expect("nothing to say");
            assert!(!gone.exists());
            match ran_said(&units, Some(&gone)) {
                Err(Error::Division { path, .. }) => assert_eq!(path, gone),
                other => panic!("{other:?}"),
            }
        }

        /// The key of a run of the tree `t1` at `root`.
        fn key(root: &Path) -> Key {
            Key {
                tree: "t1".to_owned(),
                toolchain: "1.100.1 abc x86_64-unknown-linux-gnu".to_owned(),
                root: root.display().to_string(),
                target: root.join("target").display().to_string(),
            }
        }

        // Requirement: REQ-CI-6166, the first part's archive job builds the
        // scope's programs and archives them, running none; a part that
        // takes the archive lays them out and builds nothing; any other run
        // builds its own. Technique: state, the three runs over one
        // build. Oracle: whether the build ran, and the programs found.
        #[test]
        fn the_rounds_programs_are_built_once_and_taken_from_the_archive() {
            let place = tempfile::tempdir().expect("a directory of the test's own");
            let root = place.path().join("w");
            let program = root.join("built/flakes/a-1");
            std::fs::create_dir_all(program.parent().expect("its directory")).expect("made");
            std::fs::write(&program, "the test program").expect("written");
            let messages = format!(
                "{{\"reason\":\"compiler-artifact\",\"manifest_path\":\"{}/crates/atomos-a/Cargo.toml\",\
                 \"target\":{{\"kind\":[\"test\"],\"name\":\"a\"}},\"profile\":{{\"test\":true}},\
                 \"executable\":\"{}\"}}\n",
                root.display(),
                program.display()
            );
            let archive = place.path().join("archive").join("flakes");
            let own = key(&root);
            let mut builds = 0;
            let mut said = Vec::new();
            let mut run = |variables: &[(&str, &Path)]| {
                built_or_taken(
                    &|name| {
                        variables
                            .iter()
                            .find(|(named, _)| *named == name)
                            .map(|(_, value)| value.display().to_string())
                    },
                    &|| Ok(own.clone()),
                    &mut |_| {
                        builds += 1;
                        Ok(messages.clone())
                    },
                    &mut |messages| Ok(crate::flakes::units(messages)),
                    &mut |line| said.push(line.to_owned()),
                )
            };
            assert!(
                run(&[(WRITTEN, archive.as_path())])
                    .expect("archived")
                    .is_none()
            );
            std::fs::remove_dir_all(&root).expect("removed");
            let taken = run(&[(TAKEN, archive.as_path())])
                .expect("taken")
                .expect("its programs");
            assert_eq!(taken.len(), 1);
            assert_eq!(taken[0].program, program);
            assert_eq!(
                std::fs::read_to_string(&program).expect("laid out"),
                "the test program"
            );
            let built = run(&[(TAKEN, Path::new("")), (WRITTEN, Path::new(""))])
                .expect("built")
                .expect("its programs");
            assert_eq!(built, taken);
            assert!(matches!(
                run(&[(TAKEN, Path::new("/nowhere"))]),
                Err(crate::flakes::Error::Parted(Error::Archive(
                    archive::Error::Absent { .. }
                )))
            ));
            assert_eq!(builds, 2);
            assert!(said[0].contains("archived in"), "{said:?}");
            assert!(said[1].contains("laid out from the archive"), "{said:?}");
        }
    }
}
