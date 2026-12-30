// SPDX-License-Identifier: Apache-2.0

//! The test programs' times (decision 0144, points 3 and 4): one line a
//! run, tab-separated -- when, the tier, the commit, the seconds, `ok`,
//! `failed` or `hung`, the cores it kept busy, the program's key
//! ([`key_of`]) -- kept in two histories. The kind's, in the driver's
//! history of the kind of machine (roadmap M0.235), which every tree gated
//! on a machine of the kind reads and adds to, orders the programs and
//! says what each needs of the machine ([`Measured::median`],
//! [`Measured::need`]); the tree's own decides each program's deadline
//! ([`Measured::deadline`]), which no other tree's runs shorten: a
//! program's runs kept elsewhere -- the kind's, in any tree and tier, and
//! the tree's own in other tiers and of other machines -- only lengthen
//! the half hour of one the tree never ran in the tier ([`elsewhere`],
//! roadmap M0.465). Each is written under an exclusive lock of
//! `<file>.lock` ([`kept_in`]): runs in other trees write the kind's at the
//! same time, and no line may be split by another's, nor a compaction drop
//! another's runs; what a compaction takes out of a history in the shared
//! store it names in a record beside it ([`taken_out`]), for the store's
//! merge to take out alone (`crate::history::store`).

use std::collections::HashMap;
use std::io::Write as _;
use std::path::{Path, PathBuf};
use std::time::Duration;

use atomos_statistics::Sample;
use atomos_syscall_process::locked::{self, Locked};
use atomos_syscall_process::replacement::{Attributes, Existing, replace};

use crate::deadline::{Bounds, Deadline, Timed, of_program};
use crate::secrets::Undigested;

/// How many of a program's last passing runs its place and its need are
/// drawn from, as its deadline is ([`crate::deadline::WINDOW`]).
pub const MEDIAN_OF: usize = crate::deadline::WINDOW;

/// The history kept: past `KEPT_LINES` lines, each program's last
/// [`KEPT_RUNS`] in each tier, more than [`MEDIAN_OF`] so that runs that
/// failed leave passing ones. A stage-2 run that tests every crate keeps
/// some 3,500 programs (measurement 0133); a compaction leaves at most
/// `KEPT_RUNS` of each in each tier it ran in, and `KEPT_LINES` is far
/// above that, so that the history is rewritten once in many runs.
pub const KEPT_LINES: usize = 250_000;

/// How many runs of each program in each tier a compaction keeps.
pub const KEPT_RUNS: usize = 10;

/// The most programs a run is taken to keep, and the tiers it keeps them
/// in, for the bound above.
const KEPT_PROGRAMS: usize = 4_000;
const KEPT_TIERS: usize = 2;

const _: () = assert!(KEPT_LINES >= (KEPT_TIERS * KEPT_RUNS + 10) * KEPT_PROGRAMS);

/// The least a program is taken to need, in cores: one that waits all its
/// time still runs now and then.
pub const LEAST_NEED: f64 = 0.05;

/// The columns of a line of a run, as the module says them: a line out of
/// this form is no run, passed over.
pub const RUN_FORM: atomos_tsv::Form<7> = atomos_tsv::Form::new([
    "when", "tier", "commit", "seconds", "result", "cores", "key",
]);

/// How a history knows a program: its package, the build directory it was
/// built in (the coverage build's apart from the plain one), its file's
/// name without cargo's hash, and `digest`, the SHA-256 of its arguments
/// ([`digested`]), by its first twelve hexadecimal digits. The same tests
/// of the same target, in whichever tree; and the key 0144's first runner
/// wrote, so that the machines' histories keep. The test programs' own
/// directory ([`crate::plan::TESTS`]) holds the plain build that cargo's
/// target directory held before it (M0.344): one build, one key, named as
/// before -- without it every program would be unmeasured once on every
/// machine, and an unmeasured program runs alone.
#[must_use]
pub fn key_of(program: &str, package: Option<&str>, digest: &str) -> String {
    let parts: Vec<&str> = program.split('/').collect();
    // The build directory is the one cargo laid the program out in: the
    // last `debug` of its path, whatever the directories above the tree
    // are named.
    let built = parts
        .iter()
        .enumerate()
        .skip(1)
        .rev()
        .find(|(_, part)| **part == "debug")
        .map_or("-", |(last, _)| {
            // The test programs' directory by its whole name, `target/tests`:
            // a tree's own `tests/debug` is no build of the workspace's.
            let tests: Vec<&str> = crate::plan::TESTS.split('/').collect();
            let above = last
                .checked_sub(tests.len())
                .map(|first| &parts[first..last]);
            if above == Some(&tests[..]) {
                crate::plan::TARGET
            } else {
                parts[last - 1]
            }
        });
    format!(
        "{} {built} {} {}",
        package.unwrap_or("-"),
        super::bound::stem(program),
        digest.get(..KEYED_DIGITS).unwrap_or(digest)
    )
}

/// How many hexadecimal digits of the digest a key keeps.
const KEYED_DIGITS: usize = 12;

/// What of a program's `arguments` its key digests: each but the tests it
/// skips -- the property tests coverage leaves out, a list that grows with
/// every one written and changes nothing of what the program costs --
/// ended by a zero byte but the last.
#[must_use]
pub fn digested(arguments: &[String]) -> String {
    let mut kept = Vec::new();
    let mut words = arguments.iter();
    while let Some(word) = words.next() {
        if word == "--skip" {
            words.next();
        } else {
            kept.push(word.as_str());
        }
    }
    kept.join("\0")
}

/// The keys of `programs` -- each its file, its arguments and its package
/// -- in their order ([`key_of`]): their arguments' digests taken by one
/// `sha256sum` over them all, as the driver takes every digest
/// ([`crate::secrets::sha256sum`]; it chooses no cryptography of its own,
/// CONTRIBUTING §4), in a directory of its own that is removed after.
///
/// # Errors
///
/// The directory could not be made, or `sha256sum` could not say every
/// digest.
pub fn keys_of(programs: &[(&str, &[String], Option<&str>)]) -> Result<Vec<String>, Undigested> {
    // `sha256sum` handed no file would digest its standard input.
    if programs.is_empty() {
        return Ok(Vec::new());
    }
    let texts: Vec<String> = programs
        .iter()
        .map(|(_, arguments, _)| digested(arguments))
        .collect();
    let scratch = tempfile::tempdir().map_err(Undigested::Written)?;
    let digests = crate::secrets::sha256sum(&texts, &scratch.path().join("keys"))?;
    Ok(programs
        .iter()
        .zip(digests)
        .map(|((program, _, package), digest)| key_of(program, *package, &digest))
        .collect())
}

/// What a history says of one program in a tier.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct Measured {
    /// Its passing runs, in the order they ran: the seconds, the cores.
    pub passed: Vec<(f64, f64)>,
    /// Its runs that passed or hung, in the order they ran.
    pub timed: Vec<Timed>,
}

impl Measured {
    /// The median of its last [`MEDIAN_OF`] passing times, the one median
    /// ([`Sample::median`]): its place in the order, the slowest first;
    /// none where it never passed.
    #[must_use]
    pub fn median(&self) -> Option<f64> {
        let last: Vec<f64> = self.passed[self.passed.len().saturating_sub(MEDIAN_OF)..]
            .iter()
            .map(|(seconds, _)| *seconds)
            .collect();
        Sample::new(&last).ok().map(|sample| sample.median())
    }

    /// The most cores one of its last [`MEDIAN_OF`] passing runs kept busy,
    /// [`LEAST_NEED`] at the least; `share` where it never passed, the
    /// cores each of the most programs at once is given
    /// ([`super::schedule::shared_out`]).
    #[must_use]
    pub fn need(&self, share: f64) -> f64 {
        let last = &self.passed[self.passed.len().saturating_sub(MEDIAN_OF)..];
        if last.is_empty() {
            return share;
        }
        last.iter()
            .map(|(_, busy)| *busy)
            .fold(LEAST_NEED, f64::max)
    }

    /// Its deadline by the CI's one rule for a test program
    /// ([`of_program`]): over its runs here, held between `bounds`; where
    /// it has none, the bound of the never measured -- half an hour --
    /// lengthened by `elsewhere`, its passing runs kept elsewhere, and held
    /// to `step`, its step's deadline.
    #[must_use]
    pub fn deadline(&self, elsewhere: &[Timed], step: Duration, bounds: Bounds) -> Deadline {
        of_program(&self.timed, elsewhere, step, bounds)
    }
}

/// Why a history could not be read or written.
#[derive(Debug, thiserror::Error)]
#[error("{} could not be {what}", path.display())]
pub struct Error {
    /// The history, or its lock.
    pub path: PathBuf,
    /// Read, locked or written.
    pub what: &'static str,
    /// Why.
    #[source]
    pub source: std::io::Error,
}

/// Of each program, what its runs in `tier` say in the history `text`.
#[must_use]
pub fn measured(text: &str, tier: &str) -> HashMap<String, Measured> {
    let mut known: HashMap<String, Measured> = HashMap::new();
    for row in RUN_FORM.rows(text).filter_map(Result::ok) {
        let [_, kept_tier, _, seconds, result, cores, key] = row.values;
        if kept_tier != tier || !matches!(result, "ok" | "hung") {
            continue;
        }
        let (Ok(seconds), Ok(cores)) = (seconds.parse::<f64>(), cores.parse::<f64>()) else {
            continue;
        };
        let runs = known.entry(key.to_owned()).or_default();
        let hung = result == "hung";
        runs.timed.push(Timed { seconds, hung });
        if !hung {
            runs.passed.push((seconds, cores));
        }
    }
    known
}

/// Of each program, its runs that passed in `histories` -- the machine's,
/// the tree's own and the tree's of other machines -- in any tier, in the
/// order they ran: the runs kept elsewhere that lengthen the half hour of a
/// program its tree never ran in the tier, and never shorten it
/// ([`Measured::deadline`]). A run is kept in its tree's history and in its
/// machine's alike, so a line counts as often as the one history that
/// holds it most often does: once, though two hold it, and twice where one
/// holds two runs alike in every field.
#[must_use]
pub fn elsewhere(histories: &[&str]) -> HashMap<String, Vec<Timed>> {
    let mut most: HashMap<&str, usize> = HashMap::new();
    let mut passed: HashMap<String, Vec<Timed>> = HashMap::new();
    for &text in histories {
        let mut here: HashMap<&str, usize> = HashMap::new();
        for line in text.lines() {
            let Ok([_, _, _, seconds, "ok", _, key]) = RUN_FORM.row(line) else {
                continue;
            };
            let Ok(seconds) = seconds.parse::<f64>() else {
                continue;
            };
            let count = here.entry(line).or_default();
            *count += 1;
            let counted = most.entry(line).or_default();
            if *count > *counted {
                *counted = *count;
                passed.entry(key.to_owned()).or_default().push(Timed {
                    seconds,
                    hung: false,
                });
            }
        }
    }
    passed
}

/// The history at `path` read whole; nothing where there is none yet.
///
/// # Errors
///
/// [`Error`] where it is there and cannot be read.
pub fn read(path: &Path) -> Result<String, Error> {
    match std::fs::read_to_string(path) {
        Ok(text) => Ok(text),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(String::new()),
        Err(source) => Err(Error {
            path: path.to_owned(),
            what: "read",
            source,
        }),
    }
}

/// `text`, a history, without what no order reads any more once it is
/// longer than `lines`: of each program in each tier, its last `runs`
/// lines, in order; a line of no run left out. None where it is no longer
/// than `lines`.
#[must_use]
pub fn compacted(text: &str, lines: usize, runs: usize) -> Option<String> {
    let every: Vec<&str> = text.lines().collect();
    if every.len() <= lines {
        return None;
    }
    let mut seen: HashMap<(&str, &str), usize> = HashMap::new();
    let mut kept = Vec::new();
    for line in every.iter().rev() {
        let Ok([_, tier, _, _, _, _, key]) = RUN_FORM.row(line) else {
            continue;
        };
        let count = seen.entry((tier, key)).or_default();
        *count += 1;
        if *count <= runs {
            kept.push(*line);
        }
    }
    let mut compacted = String::new();
    for line in kept.iter().rev() {
        compacted.push_str(line);
        compacted.push('\n');
    }
    Some(compacted)
}

/// `lines` appended to the history at `history`, and it compacted past
/// `most` lines to each program's last `runs` in each tier ([`compacted`],
/// written beside it and renamed over it, so that a reader finds the one or
/// the other whole), under an exclusive lock of `<history>.lock`; the lines
/// a compaction took out appended to `taken`, where it names a record --
/// the history lies in a shared store, whose merge takes out of the store
/// what a run names alone (`crate::history::store`). The runner keeps
/// [`KEPT_LINES`] and [`KEPT_RUNS`].
///
/// # Errors
///
/// [`Error`] where the history, its record or its lock could not be made,
/// taken or written.
pub fn kept_in(
    history: &Path,
    lines: &str,
    (most, runs): (usize, usize),
    taken: Option<&Path>,
) -> Result<(), Error> {
    let failed = |what: &'static str, path: &Path| {
        let path = path.to_owned();
        move |source| Error { path, what, source }
    };
    // A history named alone is in the directory the runner runs in,
    // which is there.
    let directory = history.parent().unwrap_or(history);
    std::fs::create_dir_all(directory).map_err(failed("made", directory))?;
    let lock = PathBuf::from(format!("{}.lock", history.display()));
    let _held = locked::opened(&lock, true)
        .and_then(Locked::exclusive)
        .map_err(failed("locked", &lock))?;
    std::fs::OpenOptions::new()
        .append(true)
        .create(true)
        .open(history)
        .and_then(|mut file| file.write_all(lines.as_bytes()))
        .map_err(failed("written", history))?;
    let before = read(history)?;
    if let Some(compacted) = compacted(&before, most, runs) {
        replace(
            history,
            Attributes::masked(0o666),
            Existing::Replaced,
            |mut file| file.write_all(compacted.as_bytes()),
        )
        .map_err(failed("written", history))?;
        // Named after the history is replaced: a writer cut off between
        // the two leaves the store its lines, never takes out one the run
        // still holds.
        if let Some(record) = taken {
            std::fs::OpenOptions::new()
                .append(true)
                .create(true)
                .open(record)
                .and_then(|mut file| file.write_all(taken_out(&before, &compacted).as_bytes()))
                .map_err(failed("written", record))?;
        }
    }
    Ok(())
}

/// The lines of `before` that `after` does not hold, each counted, in
/// their order: what a compaction took out.
#[must_use]
pub fn taken_out(before: &str, after: &str) -> String {
    let mut left: HashMap<&str, usize> = HashMap::new();
    for line in after.lines() {
        *left.entry(line).or_default() += 1;
    }
    let mut taken = String::new();
    for line in before.lines() {
        match left.get_mut(line) {
            Some(count) if *count > 0 => *count -= 1,
            _ => {
                taken.push_str(line);
                taken.push('\n');
            }
        }
    }
    taken
}

#[cfg(test)]
mod tests {
    use std::fmt::Write as _;
    use std::time::Duration;

    use super::{
        Measured, compacted, digested, elsewhere, kept_in, key_of, keys_of, measured, read,
    };
    use crate::deadline::{Basis, Bounds, Timed};

    fn words(words: &[&str]) -> Vec<String> {
        words.iter().map(|word| (*word).to_owned()).collect()
    }

    /// Verifies: REQ-CI-614. Technique: partition. Oracle: reference.
    /// The first runner's `key_of` (`ci/test-programs.py`, deleted), whose
    /// keys every machine's history holds: SHA-256 of the empty input and
    /// of `a\0b`.
    #[test]
    fn a_program_s_key_is_the_one_the_first_runner_wrote() {
        let skipping = words(&["a", "--skip", "property", "b"]);
        let plain = words(&["a", "b"]);
        let measured = "/tree/build/measured/debug/deps/atomos_ci-89ab";
        let keys = keys_of(&[
            (
                "/srv/debug/tree/build/debug/deps/planted-0123abcd",
                &[],
                None,
            ),
            (measured, &skipping, Some("atomos-ci")),
            (measured, &plain, Some("atomos-ci")),
        ])
        .expect("keyed");
        // The tests it skips are no part of it.
        assert_eq!(
            keys,
            [
                "- build planted e3b0c44298fc",
                "atomos-ci measured atomos_ci 59b271ae1bbc",
                "atomos-ci measured atomos_ci 59b271ae1bbc",
            ]
        );
        assert_eq!(keys_of(&[]).expect("none"), Vec::<String>::new());
        // No `debug` in its path, or one at its root: no build directory.
        let empty = "e3b0c44298fc1c14";
        assert_eq!(key_of("/bin/sh", None, empty), "- - sh e3b0c44298fc");
        assert_eq!(key_of("debug/x", None, empty), "- - x e3b0c44298fc");
        assert_eq!(key_of("tree/debug/x", None, "e3b"), "- tree x e3b");
        // The test programs' own directory holds the plain build: its
        // programs keep the key they had in cargo's target directory.
        assert_eq!(
            key_of("/tree/target/tests/debug/deps/x-0123", Some("p"), "e3b"),
            "p target x e3b"
        );
        // A directory named tests that is no `target/tests`, as a fixture's,
        // keeps its own name; so does one too near the root to be one.
        assert_eq!(
            key_of("/tree/fixture/tests/debug/deps/x-0123", Some("p"), "e3b"),
            "p tests x e3b"
        );
        assert_eq!(key_of("tests/debug/x", None, "e3b"), "- tests x e3b");
        assert_eq!(digested(&skipping), "a\0b");
    }

    /// Verifies: REQ-CI-611, REQ-CI-612. Technique: partition. Oracle: specification.
    /// No runs, passing runs, a hang, a failure, another tier, a line of no
    /// run: the order and the admission by the machine's history, the deadline
    /// by the tree's (0144 points 3 and 4).
    #[test]
    fn a_history_says_each_program_s_median_need_and_deadline() {
        let text = "1\tfeature\tc\t1.0\tok\t0.5\tkey\n\
                    2\tfeature\tc\t9.0\tok\t2.0\tkey\n\
                    3\tfeature\tc\t5.0\tok\t0.01\tkey\n\
                    4\tfeature\tc\t50.0\tfailed\t1.0\tkey\n\
                    5\trelease\tc\t70.0\tok\t1.0\tkey\n\
                    6\tfeature\tc\tsoon\tok\t1.0\tkey\n\
                    7\tfeature\tc\t100.0\thung\t1.0\tkey\n\
                    a line of no run\n";
        let known = measured(text, "feature");
        let key = &known["key"];
        assert_eq!(key.median(), Some(5.0));
        assert!((key.need(64.0) - 2.0).abs() < f64::EPSILON);
        assert_eq!(Measured::default().median(), None);
        assert!((Measured::default().need(64.0) - 64.0).abs() < f64::EPSILON);
        let little = Measured {
            passed: vec![(1.0, 0.001), (3.0, 0.001)],
            timed: Vec::new(),
        };
        assert_eq!(little.median(), Some(2.0));
        assert!((little.need(64.0) - 0.05).abs() < f64::EPSILON);
        let floor = Duration::from_secs(5);
        let ceiling = Duration::from_mins(30);
        let step = Duration::from_secs(600);
        for (runs, expected) in [
            (vec![], 600),
            (vec![(10.0, false)], 30),
            (vec![(10.0, false), (1800.0, true)], 1800),
            (vec![(700.0, false), (2100.0, true)], 2100),
            (vec![(0.1, false)], 5),
        ] {
            let history = Measured {
                passed: Vec::new(),
                timed: runs
                    .iter()
                    .map(|(seconds, hung)| Timed {
                        seconds: *seconds,
                        hung: *hung,
                    })
                    .collect(),
            };
            assert_eq!(
                history
                    .deadline(&[], step, Bounds::new(floor, ceiling))
                    .within,
                Duration::from_secs(expected),
                "{runs:?}"
            );
        }
        assert_eq!(
            key.deadline(&[], step, Bounds::new(floor, ceiling)).basis,
            Basis::Measured { runs: 4 }
        );
    }

    /// Verifies: REQ-CI-612. Technique: partition. Oracle: specification.
    /// The machine's runs of a program, in every tier: only those that
    /// passed, each a run, lengthen the half hour of one the tree never ran
    /// in the tier, and never move a deadline the tree's own runs drew
    /// (roadmap M0.465).
    #[test]
    fn the_machine_s_passing_runs_in_any_tier_lengthen_only_a_program_never_run_here() {
        let text = "1\tfeature\tc\t700.0\tok\t0.5\tkey\n\
                    2\trelease\tc\t900.0\tok\t1.0\tkey\n\
                    3\tfeature\tc\t5000.0\tfailed\t1.0\tkey\n\
                    4\tfeature\tc\t9000.0\thung\t1.0\tkey\n\
                    5\tfeature\tc\tsoon\tok\t1.0\tkey\n\
                    6\tfeature\tc\t1.0\tok\t1.0\tother\n\
                    a line of no run\n";
        let anywhere = elsewhere(&[text]);
        let ran = |seconds: f64| Timed {
            seconds,
            hung: false,
        };
        assert_eq!(anywhere["key"], [ran(700.0), ran(900.0)]);
        assert_eq!(anywhere["other"], [ran(1.0)]);
        assert_eq!(anywhere.len(), 2);
        // A test step's bounds, and a step whose deadline holds none down.
        let drawn = |runs: &Measured, kept: &[Timed]| {
            let deadline = runs.deadline(kept, Duration::MAX, crate::deadline::STEP);
            (deadline.within.as_secs(), deadline.basis)
        };
        assert_eq!(
            drawn(&Measured::default(), &anywhere["key"]),
            (2_700, Basis::Elsewhere { runs: 2 })
        );
        assert_eq!(
            drawn(&Measured::default(), &anywhere["other"]),
            (1_800, Basis::Unmeasured)
        );
        let own = Measured {
            passed: Vec::new(),
            timed: vec![ran(200.0)],
        };
        assert_eq!(
            drawn(&own, &anywhere["key"]),
            (600, Basis::Measured { runs: 1 })
        );
    }

    /// Verifies: REQ-CI-612. Technique: scenario. Oracle: specification.
    /// Decision 0144 point 4 as amended 2026-12-26: on a machine whose own
    /// history is empty, a program's runs kept anywhere the runner reaches
    /// -- another tier of its tree, the tree's history of another machine
    /// -- are its basis; a run kept in the tree's history and the machine's
    /// counts once, two runs alike in one history twice; the tree's own
    /// runs in the tier decide where it has any; failed, hung and malformed
    /// lines lengthen nothing. Worked by hand, the rule's words as the
    /// step's `DEADLINE` line says them.
    #[test]
    fn a_machine_without_its_history_cuts_no_program_the_tree_measured_longer() {
        let tree = "1\tfeature\tc1\t200.0\tok\t1.00\tmeasured\n\
                    2\trelease\tc2\t700.0\tok\t1.00\tlong\n\
                    3\tfeature\tc3\t9000.0\tfailed\t1.00\tlong\n\
                    4\tfeature\tc4\t1800.0\thung\t1.00\tcut\n\
                    5\tfeature\tc5\tno time\tok\t1.00\tcut\n\
                    8\trelease\tc8\t800.0\tok\t1.00\ttiered\n";
        // The tree's own run kept in the machine's history too, counted
        // once, and two runs of another machine the tree keeps, alike in
        // every field, counted twice; a run the tree alone kept, in
        // another tier, lengthens too.
        let machine = "2\trelease\tc2\t700.0\tok\t1.00\tlong\n";
        let other = "6\tcommit\tc6\t650.0\tok\t1.00\tlong\n\
                     6\tcommit\tc6\t650.0\tok\t1.00\tlong\n\
                     7\tcommit\tc7\t9000.0\thung\t1.00\tnever\n";
        let own = measured(tree, "feature");
        let kept = elsewhere(&["", machine, tree, other]);
        let none = Measured::default();
        let said: Vec<String> = [
            (14_918, "measured"),
            (14_918, "long"),
            (900, "long"),
            (14_918, "cut"),
            (14_918, "never"),
            (60, "never"),
            (14_918, "tiered"),
        ]
        .iter()
        .map(|(step, key)| {
            let deadline = own.get(*key).unwrap_or(&none).deadline(
                kept.get(*key).map_or(&[], Vec::as_slice),
                Duration::from_secs(*step),
                crate::deadline::STEP,
            );
            format!("{}\t{}\t{key}", deadline.within.as_secs(), deadline.basis)
        })
        .collect();
        assert_eq!(
            said,
            [
                "600\tthree times what its one run here took\tmeasured",
                "2100\tnever measured here; three times the most its 3 runs kept elsewhere took\tlong",
                "900\tnever measured here; its step's deadline, the most it is given\tlong",
                "1800\theld down, as runs of it here hung\tcut",
                "1800\tnever measured here\tnever",
                "300\tthe least it is given\tnever",
                "2400\tnever measured here; three times what its one run kept elsewhere took\ttiered",
            ]
        );
        assert!(elsewhere(&[]).is_empty());
    }

    /// Verifies: REQ-CI-614. Technique: boundary. Oracle: specification.
    /// At and past the bound: each program's last runs kept, in order.
    #[test]
    fn past_its_bound_a_history_keeps_each_program_s_last_runs_in_order() {
        let mut text = String::new();
        for index in 0..12 {
            let _ = writeln!(text, "{index}\tfeature\tc\t1.0\tok\t0.10\tkey{}", index % 3);
        }
        text.push_str("a line of no run\n");
        assert_eq!(compacted(&text, 13, 2), None);
        let left: Vec<String> = compacted(&text, 10, 2)
            .unwrap_or_default()
            .lines()
            .map(|line| super::RUN_FORM.row(line).expect("a run")[0].to_owned())
            .collect();
        assert_eq!(left, words(&["6", "7", "8", "9", "10", "11"]));
    }

    /// Verifies: REQ-CI-614. Technique: state-transition. Oracle: specification.
    /// None, one line, two, past the bound and rewritten whole, under the lock.
    #[test]
    fn runs_are_appended_to_a_history_made_where_there_is_none() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let history = directory.path().join("state/programs.tsv");
        assert_eq!(read(&history).expect("none yet"), "");
        let kept = |line: &str| kept_in(&history, line, (3, 1), None);
        kept("1\tfeature\tc\t1.0\tok\t0.10\tkey\n").expect("kept");
        kept("2\tfeature\tc\t1.0\tok\t0.10\tkey\n").expect("kept");
        assert_eq!(read(&history).expect("read").lines().count(), 2);
        assert!(directory.path().join("state/programs.tsv.lock").exists());
        // Past its bound, rewritten whole: the last run of each program.
        kept("3\tfeature\tc\t1.0\tok\t0.10\tkey\n4\tfeature\tc\t1.0\tok\t0.10\tother\n")
            .expect("kept");
        assert_eq!(
            read(&history).expect("read"),
            "3\tfeature\tc\t1.0\tok\t0.10\tkey\n4\tfeature\tc\t1.0\tok\t0.10\tother\n"
        );
        let blocked = directory.path().join("a-file");
        std::fs::write(&blocked, "").expect("a file");
        let error = kept_in(&blocked.join("history"), "x\n", (3, 1), None)
            .err()
            .map(|error| error.to_string());
        assert_eq!(
            error,
            Some(format!("{} could not be made", blocked.display()))
        );
        let error = read(directory.path()).err().map(|error| error.what);
        assert_eq!(error, Some("read"));
    }

    /// Verifies: REQ-CI-387. Technique: state transition -- a history in a
    /// store compacted twice, its record made, then added to; and a record
    /// that cannot be written. Oracle: specification ([`kept_in`]: what a
    /// compaction takes out is named in the record, each line once, and a
    /// history of no store names nothing).
    #[test]
    fn what_a_compaction_takes_out_of_a_stored_history_is_named() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let history = directory.path().join("programs.tsv");
        let record = directory.path().join("programs.tsv.taken-out");
        let run = |when: u32, key: &str| format!("{when}\tfeature\tc\t1.0\tok\t0.10\t{key}\n");
        let kept = |lines: &str| kept_in(&history, lines, (2, 1), Some(&record));
        kept(&format!("{}{}", run(1, "a"), run(1, "a"))).expect("kept");
        assert!(!record.exists(), "nothing taken out, nothing named");
        kept(&run(2, "a")).expect("kept");
        assert_eq!(read(&history).expect("read"), run(2, "a"));
        assert_eq!(
            read(&record).expect("read"),
            format!("{}{}", run(1, "a"), run(1, "a")),
            "two lines of the same bytes, each named"
        );
        kept(&format!("{}{}", run(3, "a"), run(3, "b"))).expect("kept");
        assert_eq!(
            read(&record).expect("read"),
            format!("{}{}{}", run(1, "a"), run(1, "a"), run(2, "a")),
            "added to"
        );
        // A record in the way of its file: said by its path.
        let blocked = directory.path().join("blocked.tsv");
        let in_the_way = directory.path().join("blocked.tsv.taken-out");
        std::fs::create_dir(&in_the_way).expect("in the record's way");
        let error = kept_in(
            &blocked,
            &format!("{}{}{}", run(1, "a"), run(2, "a"), run(3, "a")),
            (2, 1),
            Some(&in_the_way),
        )
        .expect_err("refused");
        assert_eq!((error.path, error.what), (in_the_way, "written"));
        assert_eq!(super::taken_out("a\nb\na\n", "a\n"), "b\na\n");
    }

    /// Verifies: REQ-CI-614. Technique: fault-injection. Oracle: specification.
    /// Each file of a history the file system refuses -- its lock, the
    /// history itself to write or to read, the copy that replaces it whole
    /// -- said by its path and what could not be done to it.
    #[test]
    fn a_history_s_lock_and_its_files_refused_are_said_each() {
        use std::os::unix::fs::PermissionsExt as _;

        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let failed = |history: &std::path::Path, lines: &str| {
            kept_in(history, lines, (1, 1), None)
                .err()
                .map(|error| (error.path, error.what))
        };
        let locked = directory.path().join("locked");
        std::fs::create_dir(directory.path().join("locked.lock")).expect("in the lock's way");
        assert_eq!(
            failed(&locked, "x\n"),
            Some((directory.path().join("locked.lock"), "locked"))
        );
        let history = directory.path().join("history");
        std::fs::create_dir(&history).expect("in the history's way");
        assert_eq!(failed(&history, "x\n"), Some((history.clone(), "written")));
        // The copy that replaces the history whole, refused: its directory
        // takes no new file once the history and its lock are in it.
        let held = directory.path().join("held");
        std::fs::create_dir(&held).expect("the history's own directory");
        let compacted = held.join("compacted");
        let first = "1\tfeature\tc\t1.0\tok\t0.10\tkey\n";
        let second = "2\tfeature\tc\t1.0\tok\t0.10\tkey\n";
        assert_eq!(failed(&compacted, first), None, "one line, kept whole");
        std::fs::set_permissions(&held, std::fs::Permissions::from_mode(0o500))
            .expect("no new file");
        let refused = failed(&compacted, second);
        std::fs::set_permissions(&held, std::fs::Permissions::from_mode(0o700))
            .expect("new files again");
        assert_eq!(refused, Some((compacted.clone(), "written")));
        assert_eq!(
            read(&compacted).expect("read"),
            format!("{first}{second}"),
            "the history kept as it was"
        );
        // A history this user may write to but not read.
        let unread = directory.path().join("unread");
        std::fs::write(&unread, "").expect("a history");
        std::fs::set_permissions(&unread, std::fs::Permissions::from_mode(0o200))
            .expect("made unreadable");
        assert_eq!(failed(&unread, "x\n"), Some((unread.clone(), "read")));
    }
}
