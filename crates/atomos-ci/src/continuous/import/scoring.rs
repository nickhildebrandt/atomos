// SPDX-License-Identifier: Apache-2.0

//! Each module's mutation score (section 7a rule 11; roadmap M0.133;
//! REQ-CI-441): the mutants of a crate's newest complete pass counted by
//! each module the specification's table of levels names apart from its
//! crate, and held to its level -- a major module's score only rises --
//! in `ci/mutation-module-scores.tsv`.

use std::collections::{BTreeMap, BTreeSet};

use atomos_conformance::specification::{Level, Levels};

use super::{Plan, Repository};
use crate::continuous::mutants::Mutant;
use crate::continuous::mutate::{self, Pass, Ran};
use crate::continuous::results::{Outcome, Run, Snapshot};
use crate::continuous::runs::Tried;
use crate::continuous::tables::modules::{self, ModuleScore};
use crate::continuous::tables::{scores, survivors};

/// What a module's mutants came to in its crate's pass.
#[derive(Default)]
struct Counted {
    /// Caught, or timed out.
    killed: usize,
    /// Survived.
    missed: usize,
    /// Did not compile.
    unviable: usize,
}

/// The mutants `ran`, a part of a crate's pass, tested, from its run's
/// directory among `runs`: of those of its crate, part and revision whose
/// baseline passed, the newest that began by its end -- each mutant, the
/// survivors and the unviable; none where `runs` holds no such directory.
fn tested_by<'r>(ran: &Ran, runs: &'r [Run]) -> Option<[&'r [Mutant]; 3]> {
    runs.iter()
        .filter(|run| run.name.began <= ran.ended.instant())
        .filter(|run| {
            matches!(&run.name.tried, Tried::Part { package, part, revision }
                if *package == ran.package && *part == ran.part && *revision == ran.revision)
        })
        .max_by_key(|run| run.name.began)
        .and_then(|run| match &run.outcome {
            Outcome::Tested {
                tested,
                missed,
                unviable,
                ..
            } => Some([tested.as_slice(), missed, unviable]),
            Outcome::BaselineFailed { .. } | Outcome::Unfinished(_) => None,
        })
}

/// The mutants of `pass`, a crate's newest complete pass, counted by the
/// module `levels` names apart from its crate, with its level, each part
/// from its run's directory among `runs`; none where a part's directory is
/// not there to count -- a crate's own row its crate's score. Only the
/// mutants of the pass's own crate count: a run's directory is the job's
/// word, which names no other crate's module.
fn by_module<'l>(
    pass: &Pass,
    runs: &[Run],
    levels: &'l Levels,
) -> Option<BTreeMap<(&'l str, Level), Counted>> {
    let mut counted: BTreeMap<(&str, Level), Counted> = BTreeMap::new();
    for ran in &pass.parts {
        let [all, missed, unviable] = tested_by(ran, runs)?;
        let missed: BTreeSet<&Mutant> = missed.iter().collect();
        let unviable: BTreeSet<&Mutant> = unviable.iter().collect();
        for mutant in all {
            if atomos_conformance::domains::in_crate(&mutant.path)
                .is_none_or(|krate| krate.folder != pass.package)
            {
                continue;
            }
            let Some((module, level)) = levels.row(&mutant.path) else {
                continue;
            };
            if atomos_conformance::domains::in_crate(module)
                .is_some_and(|krate| krate.within.is_empty())
            {
                continue;
            }
            let kept = counted.entry((module, level)).or_default();
            if unviable.contains(mutant) {
                kept.unviable += 1;
            } else if missed.contains(mutant) {
                kept.missed += 1;
            } else {
                kept.killed += 1;
            }
        }
    }
    Some(counted)
}

/// Each module's score (section 7a rule 11; roadmap M0.133; REQ-CI-441),
/// for every module the table of levels `repository` holds names apart
/// from its crate: counted from its crate's newest complete pass among
/// `snapshot`'s records -- every part at one key -- each part's mutants
/// read from that part's run, over the table's rows. A major module's
/// score only ever rises: one that scores lower keeps its row, its fall a
/// find; a minor or critical module's is written as it comes. A row of a
/// module the table of levels no longer names apart goes, said; with no
/// table of levels at all -- a checkout without the book -- every row
/// stays. A pass of a crate the workspace does not hold, and a mutant of
/// another crate than its pass's, score nothing.
pub(super) fn module_scores(snapshot: &Snapshot, repository: &Repository, plan: &mut Plan) {
    let mut rows: BTreeMap<String, ModuleScore> = BTreeMap::new();
    for row in &repository.module_scores {
        match repository.levels.row(&row.module) {
            Some((module, _)) if module == row.module => {
                rows.insert(row.module.clone(), row.clone());
            }
            _ if repository.levels.is_empty() => {
                rows.insert(row.module.clone(), row.clone());
            }
            _ => plan.said.push(format!(
                "{}: {} is no module the specification's table of levels names apart from its \
                 crate any more: its row goes",
                modules::PATH,
                row.module
            )),
        }
    }
    for pass in mutate::passes(&snapshot.parts) {
        // A pass of a crate the workspace does not hold scores no module:
        // the record is the job's word (`scores` finds it).
        if !repository.packages.contains(&pass.package) {
            plan.said.push(format!(
                "{}: the pass of {:?} is of no crate of the workspace: its modules are not scored",
                modules::PATH,
                pass.package
            ));
            continue;
        }
        let Some(counted) = by_module(&pass, &snapshot.runs, &repository.levels) else {
            plan.said.push(format!(
                "{}: a part of {}'s pass at {} has no run's outcomes to read: its modules are \
                 not scored",
                modules::PATH,
                pass.package,
                pass.revision
            ));
            continue;
        };
        scored(&pass, counted, &mut rows, plan);
    }
    plan.module_scores = rows.into_values().collect();
}

/// The modules of `pass` written into `rows` from what their mutants came
/// to, `counted`, each held to its level: a major module's score only
/// rises, its fall a find and its row kept. Its rule: section 7a rule 11,
/// class B (decision 0279's draft classes): a budget, a figure that never
/// falls -- which the lists' rule C-LISTS-2 holds in every commit too, the
/// row of a module levelled major neither lowered nor taken away by hand.
fn scored(
    pass: &Pass,
    counted: BTreeMap<(&str, Level), Counted>,
    rows: &mut BTreeMap<String, ModuleScore>,
    plan: &mut Plan,
) {
    let revision = pass.revision.as_str();
    for ((module, level), counted) in counted {
        let Some(hundredths) = scores::of(counted.killed, counted.missed, 0) else {
            continue;
        };
        let row = ModuleScore {
            module: module.to_owned(),
            level,
            hundredths,
            killed: counted.killed,
            missed: counted.missed,
            unviable: counted.unviable,
            revision: revision.to_owned(),
            ended: pass.ended,
        };
        match rows.get(module) {
            Some(kept) if kept.ended >= row.ended => {}
            Some(kept) if level == Level::Major && kept.hundredths > hundredths => {
                plan.found.push(format!(
                    "{module}: a major module's mutation score fell from {} % at {} to {} % at \
                     {}: its tests let through mutants they caught (\u{a7}7a rule 11; roadmap \
                     M0.133); its survivors are rows of {}",
                    scores::per_cent(kept.hundredths),
                    kept.revision,
                    scores::per_cent(hundredths),
                    revision,
                    survivors::PATH
                ));
            }
            kept => {
                plan.said.push(format!(
                    "{}: {module} ({}): {} % ({} killed, {} survived, {} unviable) at \
                     {revision}{}",
                    modules::PATH,
                    level.word(),
                    scores::per_cent(hundredths),
                    counted.killed,
                    counted.missed,
                    counted.unviable,
                    kept.map_or_else(String::new, |kept| format!(
                        ", from {} %",
                        scores::per_cent(kept.hundredths)
                    ))
                ));
                rows.insert(module.to_owned(), row);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::super::tests::{
        levelled_modules, module_row, recorded_parts, run, second, two_parts,
    };
    use super::super::{Plan, Repository};
    use super::module_scores;
    use crate::continuous::results;

    /// Verifies: REQ-CI-441. Technique: boundary of a crate's pass -- one part of
    /// two recorded, both recorded with one's run not there, both with one's
    /// run's baseline failed, both there -- and partition of a pass's mutants: by
    /// module, a crate's own row's, a module's all unviable, another crate's
    /// module; of its crate: the workspace's, none of the workspace's; and of its
    /// runs: the pass's revision, an older one, one begun after its end. Oracle:
    /// CONTRIBUTING section 7a rule 11, a module's score at its level; and the
    /// score's definition, killed over killed and missed, unviable left out, of
    /// one pass.
    #[test]
    fn a_module_s_score_is_held_to_its_level() {
        use atomos_conformance::specification::Level;
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path();
        let repository = Repository {
            levels: levelled_modules(),
            packages: ["v".to_owned()].into(),
            ..Repository::default()
        };
        // One part of two recorded: no pass, no module counted.
        two_parts(root, false);
        recorded_parts(root, &[0]);
        let mut plan = Plan::default();
        module_scores(&results::read(root).expect("read"), &repository, &mut plan);
        assert_eq!(plan.module_scores, []);
        assert_eq!(plan.said, Vec::<String>::new());
        // Both recorded, the second's run not there: said, nothing counted.
        recorded_parts(root, &[0, 1]);
        let mut short = Plan::default();
        module_scores(&results::read(root).expect("read"), &repository, &mut short);
        assert_eq!(short.module_scores, []);
        assert_eq!(
            short.said,
            [
                "ci/mutation-module-scores.tsv: a part of v's pass at 0442d3ba has no run's outcomes to \
              read: its modules are not scored"
            ]
        );
        // The second's run there, its baseline failed: nothing counted either.
        run(
            root,
            "v.1of2-0442d3ba-20261230T0700",
            "Failure",
            "2026-12-30T08:00:00Z",
            "",
            "",
        );
        let mut failed = Plan::default();
        module_scores(
            &results::read(root).expect("read"),
            &repository,
            &mut failed,
        );
        assert_eq!(failed.module_scores, []);
        assert_eq!(failed.said, short.said);
        two_parts(root, true);
        let whole = results::read(root).expect("read");
        // A pass of a crate the workspace does not hold: no module scored.
        let mut forged = Plan::default();
        let elsewhere = Repository {
            packages: ["w".to_owned()].into(),
            ..repository.clone()
        };
        module_scores(&whole, &elsewhere, &mut forged);
        assert_eq!(forged.module_scores, []);
        assert_eq!(
            forged.said,
            [
                "ci/mutation-module-scores.tsv: the pass of \"v\" is of no crate of the workspace: its \
              modules are not scored"
            ]
        );
        let mut first = Plan::default();
        module_scores(&whole, &repository, &mut first);
        let rows: Vec<(&str, Level, u32, usize, usize, usize)> = first
            .module_scores
            .iter()
            .map(|row| {
                (
                    row.module.as_str(),
                    row.level,
                    row.hundredths,
                    row.killed,
                    row.missed,
                    row.unviable,
                )
            })
            .collect();
        // The crate's own row, `crates/v/`, which the crate's score holds, has
        // none; `lib.rs` has a row of its own, a module apart.
        assert_eq!(
            rows,
            [
                ("crates/v/src/key.rs", Level::Critical, 10_000, 1, 0, 0),
                ("crates/v/src/lib.rs", Level::Major, 10_000, 1, 0, 0),
                ("crates/v/src/text.rs", Level::Minor, 0, 0, 1, 0),
                ("crates/v/src/wire/", Level::Major, 8000, 4, 1, 1),
            ]
        );
        assert_eq!(first.found, Vec::<String>::new());
        // Each row's end and revision its pass's.
        assert!(
            first
                .module_scores
                .iter()
                .all(|row| row.revision == "0442d3ba"
                    && row.ended.to_string() == "2026-12-30T08:00:00Z"),
            "{:?}",
            first.module_scores
        );
    }

    /// Verifies: REQ-CI-441. Technique: state transition of a module's kept
    /// row -- at major lower and older (risen, written), as high and older
    /// (equal, written), higher and older (a fall, a find, the row kept); at
    /// minor higher and older (written); newer than the pass (left); of a
    /// module the table no longer names apart (gone); every row with no table
    /// of levels at all (kept). Oracle: CONTRIBUTING section 7a rule 11, the
    /// mutants' row: a major module's score never below its last measured, a
    /// minor module's measured.
    #[test]
    fn a_major_module_s_score_never_falls_and_a_minor_one_s_is_measured() {
        use atomos_conformance::specification::Level;
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path();
        two_parts(root, true);
        recorded_parts(root, &[0, 1]);
        let whole = results::read(root).expect("read");
        // Kept rows: `wire/` higher and older, `text.rs` higher and older,
        // `key.rs` newer than the runs, `lib.rs` lower and older, and a module
        // no longer named apart.
        let kept = Repository {
            module_scores: vec![
                module_row(
                    "crates/v/src/wire/",
                    Level::Major,
                    9,
                    1,
                    "2026-12-29T00:00:00Z",
                ),
                module_row(
                    "crates/v/src/text.rs",
                    Level::Minor,
                    1,
                    1,
                    "2026-12-29T00:00:00Z",
                ),
                module_row(
                    "crates/v/src/key.rs",
                    Level::Critical,
                    1,
                    1,
                    "2026-12-31T00:00:00Z",
                ),
                module_row(
                    "crates/v/src/gone.rs",
                    Level::Major,
                    1,
                    0,
                    "2026-12-29T00:00:00Z",
                ),
                module_row(
                    "crates/v/src/lib.rs",
                    Level::Major,
                    1,
                    1,
                    "2026-12-29T00:00:00Z",
                ),
            ],
            levels: levelled_modules(),
            packages: ["v".to_owned()].into(),
            ..Repository::default()
        };
        let mut second_plan = Plan::default();
        module_scores(&whole, &kept, &mut second_plan);
        assert_eq!(
            second_plan.found,
            [
                "crates/v/src/wire/: a major module's mutation score fell from 90.00 % at 0349a0d1 to \
              80.00 % at 0442d3ba: its tests let through mutants they caught (\u{a7}7a rule 11; \
              roadmap M0.133); its survivors are rows of ci/mutants-survived.tsv"
            ]
        );
        let by_module: BTreeMap<&str, u32> = second_plan
            .module_scores
            .iter()
            .map(|row| (row.module.as_str(), row.hundredths))
            .collect();
        assert_eq!(
            by_module,
            [
                ("crates/v/src/key.rs", 5000),
                ("crates/v/src/lib.rs", 10_000),
                ("crates/v/src/text.rs", 0),
                ("crates/v/src/wire/", 9000),
            ]
            .into()
        );
        assert!(
            second_plan.said.iter().any(|said| said
                == "ci/mutation-module-scores.tsv: crates/v/src/gone.rs is no module the \
                    specification's table of levels names apart from its crate any more: its row \
                    goes"),
            "{:?}",
            second_plan.said
        );
        assert!(
            second_plan.said.iter().any(|said| said
                == "ci/mutation-module-scores.tsv: crates/v/src/lib.rs (major): 100.00 % (1 killed, \
                    0 survived, 0 unviable) at 0442d3ba, from 50.00 %"),
            "{:?}",
            second_plan.said
        );
    }

    /// Verifies: REQ-CI-441. Technique: state transition of a module's kept
    /// row -- at major as high and older (equal: written, no find) -- and the
    /// boundary of no table of levels at all (every kept row stays, none
    /// counted, none gone). Oracle: CONTRIBUTING section 7a rule 11: a major
    /// module's score never below its last measured, so as high is no fall;
    /// and the import's rule that a checkout without the book rates nothing.
    #[test]
    fn a_major_module_as_high_as_its_row_is_written_and_no_book_keeps_every_row() {
        use atomos_conformance::specification::Level;
        let directory = tempfile::tempdir().expect("a directory");
        let root = directory.path();
        two_parts(root, true);
        recorded_parts(root, &[0, 1]);
        let whole = results::read(root).expect("read");
        // A major module as high as its kept row: written, no find.
        let equal = Repository {
            module_scores: vec![module_row(
                "crates/v/src/wire/",
                Level::Major,
                4,
                1,
                "2026-12-29T00:00:00Z",
            )],
            levels: levelled_modules(),
            packages: ["v".to_owned()].into(),
            ..Repository::default()
        };
        let mut equal_plan = Plan::default();
        module_scores(&whole, &equal, &mut equal_plan);
        assert_eq!(equal_plan.found, Vec::<String>::new());
        let wire = equal_plan
            .module_scores
            .iter()
            .find(|row| row.module == "crates/v/src/wire/")
            .expect("its row");
        assert_eq!(
            (wire.hundredths, wire.ended.to_string().as_str()),
            (8000, "2026-12-30T08:00:00Z")
        );
        // No table of levels: every kept row stays as it is, none counted.
        let rows = vec![
            module_row(
                "crates/v/src/wire/",
                Level::Major,
                9,
                1,
                "2026-12-29T00:00:00Z",
            ),
            module_row(
                "crates/v/src/gone.rs",
                Level::Major,
                1,
                0,
                "2026-12-29T00:00:00Z",
            ),
        ];
        let bookless = Repository {
            module_scores: rows.clone(),
            packages: ["v".to_owned()].into(),
            ..Repository::default()
        };
        let mut bookless_plan = Plan::default();
        module_scores(&whole, &bookless, &mut bookless_plan);
        assert_eq!(
            bookless_plan.module_scores,
            [rows[1].clone(), rows[0].clone()]
        );
        assert_eq!(bookless_plan.found, Vec::<String>::new());
    }

    /// What became of a module's row when a pass was scored.
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum Became {
        /// Written as the pass measured it.
        Written,
        /// Kept as it was, the pass's score a find.
        Fell,
        /// Kept as it was, the pass no newer.
        Left,
    }

    /// Verifies: REQ-CI-441. Technique: decision-table, exhaustive, each
    /// condition shown to decide alone (MC/DC) -- the ratchet's every
    /// transition: a module's level, its kept row's age against the pass and
    /// its kept score against the pass's. Oracle: specification --
    /// CONTRIBUTING section 7a rule 11: a major module's score never below
    /// its last measured, a minor's and a critical's measured; a row newer
    /// than the pass, or as new, is the measure already.
    #[test]
    fn a_module_s_row_rises_falls_or_stays_by_its_level_and_its_kept_row() {
        use atomos_conformance::specification::Level;
        use atomos_testkit::decision_table::{Condition, judge};
        const LEVEL: [Level; 3] = [Level::Critical, Level::Major, Level::Minor];
        const KEPT: [&str; 4] = ["none", "older", "as new", "newer"];
        // The kept row's score against the pass's 50.00 %.
        const KEPT_SCORE: [(&str, usize, usize); 3] =
            [("higher", 9, 1), ("equal", 1, 1), ("lower", 1, 9)];
        let conditions = [
            Condition {
                name: "level",
                levels: &["critical", "major", "minor"],
            },
            Condition {
                name: "kept row",
                levels: &KEPT,
            },
            Condition {
                name: "kept score",
                levels: &["higher", "equal", "lower"],
            },
        ];
        let module = "crates/v/src/wire/";
        let pass = crate::continuous::mutate::Pass {
            package: "v".to_owned(),
            revision: "0442d3ba".to_owned(),
            ended: second("2026-12-30T08:00:00Z"),
            caught: 1,
            missed: 1,
            timeout: 0,
            unviable: 0,
            parts: Vec::new(),
        };
        let judged = judge(
            &conditions,
            |rule: &[usize]| {
                let level = LEVEL[rule[0]];
                let (_, killed, missed) = KEPT_SCORE[rule[2]];
                let ended = match KEPT[rule[1]] {
                    "older" => "2026-12-29T00:00:00Z",
                    "as new" => "2026-12-30T08:00:00Z",
                    _ => "2026-12-31T00:00:00Z",
                };
                let mut rows: BTreeMap<String, crate::continuous::tables::modules::ModuleScore> =
                    BTreeMap::new();
                if rule[1] != 0 {
                    rows.insert(
                        module.to_owned(),
                        module_row(module, level, killed, missed, ended),
                    );
                }
                let before = rows.get(module).cloned();
                let counted = [(
                    (module, level),
                    super::Counted {
                        killed: 1,
                        missed: 1,
                        unviable: 0,
                    },
                )]
                .into();
                let mut plan = Plan::default();
                super::scored(&pass, counted, &mut rows, &mut plan);
                if !plan.found.is_empty() {
                    Became::Fell
                } else if rows.get(module) == before.as_ref() {
                    Became::Left
                } else {
                    Became::Written
                }
            },
            |rule: &[usize]| match (LEVEL[rule[0]], KEPT[rule[1]], KEPT_SCORE[rule[2]].0) {
                (_, "as new" | "newer", _) => Became::Left,
                (Level::Major, "older", "higher") => Became::Fell,
                _ => Became::Written,
            },
        )
        .expect("the import agrees with the ratchet on every rule");
        assert_eq!(judged.rules(), 36);
        assert_eq!(
            judged.pairs().expect("each condition decides alone").len(),
            3
        );
    }
}
