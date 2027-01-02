// SPDX-License-Identifier: Apache-2.0

//! Stage 3's `outstanding` from one table (decision 0059, "Stage 3 --
//! release"; Q-322 as the owner answered it, b, and consented on
//! 2026-12-22, D-20261222-2042): what the release tier asks for and no job
//! checks yet, each named as a skip with its roadmap row, and what the
//! router's continuous jobs left open, each named as a finding.
//!
//! [`REQUIREMENTS`] is the one table of stage 3's requirements: each is
//! carried either by the stages of the release tier whose jobs check it
//! ([`Carrier::Stages`]) or, not built yet, by its roadmap row, the block
//! that builds it and the owner's consent that lets a release name it as a
//! gap until then ([`Carrier::Unbuilt`]). A requirement has one of the
//! two by its type, so one without a job is a named skip by construction,
//! never a run that is green without it. A skip of the table needs no row
//! of `ci/skips-allowed.tsv`: its consent is the table's own column, said
//! beside it, and a strict run refuses it as it refuses every skip.
//!
//! Beside the table, the job reads the two tables of finds that `cargo
//! xtask __continuous import` writes from the router's and idle machines'
//! results ([`crate::continuous::tables`]) as the index holds them, and
//! names, as a finding each: every input that crashes a fuzz target and is
//! held by no test yet (`ci/fuzz-crashes.tsv`), and the surviving mutants
//! of each crate (`ci/mutants-survived.tsv`, counted by crate, a crate a
//! line). A continuous job that stopped is none of them: the tables record
//! finds, never a job's state, and the upstream watch names a job without
//! a good run within its bound as a liveness item of the machine that runs
//! it (REQ-CI-6242). The job names them and fails on none: what a release makes of them is the
//! release loop's typed verdict over them (archreview-r65, block
//! cirust7loop), which reads them from the same tables. A table that is not
//! there or does not read fails the job: a list it reads is never taken as
//! empty.

use std::collections::BTreeMap;
use std::fs::File;
use std::path::Path;

use atomos_conformance::domains::in_crate;

use crate::continuous::tables::{crashes, survivors};
use crate::model::Stage;
use crate::run::Outcome;
use crate::skips;

/// What carries a requirement of stage 3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Carrier {
    /// The stages of the release tier whose jobs check it.
    Stages(&'static [Stage]),
    /// No job checks it yet.
    Unbuilt {
        /// The roadmap's row that builds it.
        row: &'static str,
        /// The block that carries the row.
        block: &'static str,
        /// The owner's consent that lets the release tier name it as a
        /// skip until it is built.
        consent: &'static str,
    },
}

/// A requirement of stage 3.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Requirement {
    /// What is asked, as the release's gaps name it.
    pub what: &'static str,
    /// Where it is asked.
    pub source: &'static str,
    /// What carries it.
    pub carrier: Carrier,
}

/// The stages that run stages 1 and 2 again over the whole code in the
/// release tier: every stage of the release tier that a lower tier runs
/// too.
pub const AGAIN: &[Stage] = &[
    Stage::Commit,
    Stage::Format,
    Stage::Lint,
    Stage::Unsafe,
    Stage::Deps,
    Stage::Secrets,
    Stage::Docs,
    Stage::Contract,
    Stage::Clippy,
    Stage::Docbuild,
    Stage::Replay,
    Stage::Coverage,
    Stage::Flakes,
    Stage::Mutation,
];

/// The consent of the owner's answer to Q-322 (b, 2026-12-09): exactly
/// three skips, each struck off as its check is built.
const Q322: &str = "Q-322 (the owner, 2026-12-09)";

/// The consent of the owner's word of 2026-12-22 20:42 on Q-322: only a
/// check that cannot exist yet may be outstanding, named with its row and
/// handed in later.
const D2042: &str = "D-20261222-2042 (the owner, on Q-322)";

/// Every requirement of stage 3, in decision 0059's order.
pub const REQUIREMENTS: &[Requirement] = &[
    Requirement {
        what: "stages 1 and 2 again, over the whole code",
        source: "0059",
        carrier: Carrier::Stages(AGAIN),
    },
    Requirement {
        what: "the acceptance tests in QEMU: real images, real networks, real services",
        source: "0059",
        carrier: Carrier::Stages(&[Stage::Effect]),
    },
    Requirement {
        what: "every project of the example library built and started",
        source: "0059; Q-405",
        carrier: Carrier::Unbuilt {
            row: "M0.46",
            block: "longrun",
            consent: D2042,
        },
    },
    Requirement {
        what: "`atomos test`'s full arsenal against every image of the example library",
        source: "0059",
        carrier: Carrier::Unbuilt {
            row: "M0.45",
            block: "none queued",
            consent: D2042,
        },
    },
    Requirement {
        what: "a walk through the new features as a person, by the release agent, who records \
               what strikes it",
        source: "0059",
        carrier: Carrier::Unbuilt {
            row: "M0.786",
            block: "none queued",
            consent: D2042,
        },
    },
    Requirement {
        what: "the command line end to end: every option of every command, once in full",
        source: "0059",
        carrier: Carrier::Unbuilt {
            row: "M0.42",
            block: "none queued",
            consent: D2042,
        },
    },
    Requirement {
        what: "the performance of atomos and of its images, the release before and the \
               candidate in turn",
        source: "0059; M0.43; M0.44",
        carrier: Carrier::Stages(&[Stage::Bench]),
    },
    Requirement {
        what: "the update from the last release, with its fallback",
        source: "0059 as amended by 0414 point 10; Q-322",
        carrier: Carrier::Unbuilt {
            row: "M0.33",
            block: "lastrelease",
            consent: Q322,
        },
    },
    Requirement {
        what: "reproducibility: the same image built twice on the same machine, the second \
               without the cache, the same byte for byte",
        source: "Q-328 as the owner answered it, D-20261225-0413-5; Q-322",
        carrier: Carrier::Unbuilt {
            row: "M24.72",
            block: "imagerepeat",
            consent: Q322,
        },
    },
    Requirement {
        what: "the TLS audit beyond the claims a serving machine answers",
        source: "Q-322",
        carrier: Carrier::Unbuilt {
            row: "M2.38",
            block: "tlsaudit",
            consent: Q322,
        },
    },
    Requirement {
        what: "atomos made and installed as a person makes it: the README's way",
        source: "0059 (distros; the packages withdrawn by D-20261225-0926-6); 0069; \
                 CONTRIBUTING §8",
        carrier: Carrier::Stages(&[Stage::Readme]),
    },
    Requirement {
        what: "the release artefacts: signed, with a bill of materials and a record of \
               provenance, checked end to end",
        source: "0059; 0069; M2.9",
        carrier: Carrier::Unbuilt {
            row: "M0.345",
            block: "releasebill",
            consent: D2042,
        },
    },
    Requirement {
        what: "the coverage the QEMU runs reach, which closes stage 2's list of lines only a \
               virtual machine reaches",
        source: "0059; M0.101",
        carrier: Carrier::Stages(&[Stage::Coverage]),
    },
    Requirement {
        what: "every mutant of the core",
        source: "0059 as amended 2026-12-23 (D-20261223-0803)",
        carrier: Carrier::Stages(&[Stage::Mutation]),
    },
    Requirement {
        what: "a red run's cause found by the failed test alone on halved ranges of history",
        source: "0059",
        carrier: Carrier::Unbuilt {
            row: "M0.40",
            block: "cirust7loop",
            consent: D2042,
        },
    },
    Requirement {
        what: "the long run: every image of the example library at least 36 hours of machine \
               time, with faults injected",
        source: "0059; Q-266",
        carrier: Carrier::Unbuilt {
            row: "M0.78",
            block: "longrun",
            consent: D2042,
        },
    },
    Requirement {
        what: "the lab job: the image under test installed on the test laptop by the update \
               path and its hardware claims judged there",
        source: "0059 as amended by 0414",
        carrier: Carrier::Unbuilt {
            row: "M3.330",
            block: "benchlab",
            consent: D2042,
        },
    },
];

/// The skip `requirement` is named by where no job checks it, with why it
/// is allowed: none where a job does.
#[must_use]
pub fn skip(requirement: &Requirement) -> Option<(String, String)> {
    match requirement.carrier {
        Carrier::Stages(_) => None,
        Carrier::Unbuilt {
            row,
            block,
            consent,
        } => Some((
            format!("{}: not built yet ({row}, block {block})", requirement.what),
            format!("consented: {consent}; asked by {}", requirement.source),
        )),
    }
}

/// The two tables of the continuous jobs' finds, as the index holds them.
#[derive(Debug, Clone, Copy)]
pub struct Tables<'a> {
    /// `ci/fuzz-crashes.tsv`.
    pub crashes: &'a str,
    /// `ci/mutants-survived.tsv`.
    pub survivors: &'a str,
}

/// The places the job reads from the index.
pub const PLACES: [&str; 2] = [crashes::PATH, survivors::PATH];

/// The crate a path of the workspace lies in, wherever its folder lies
/// ([`in_crate`]), or the path's first directory where it lies in none.
fn crate_of(path: &str) -> &str {
    in_crate(path).map_or_else(
        || path.split('/').next().unwrap_or(path),
        |krate| krate.folder,
    )
}

/// What keeps the job from reading the continuous jobs' tables: a list it
/// reads is never taken as empty.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    /// The index could not be read.
    #[error("the index could not be read")]
    Index(#[source] crate::repository::Error),
    /// A table the index does not hold.
    #[error("{place} is not in the index: a table the job reads is never taken as empty")]
    Unindexed {
        /// Its path.
        place: &'static str,
    },
    /// A table that is no text: a table the job reads is never read on
    /// with its bytes replaced.
    #[error("{place} is no text in UTF-8: its bytes stop being UTF-8 after byte {valid}")]
    Unencoded {
        /// Its path.
        place: &'static str,
        /// How many of its first bytes are UTF-8.
        valid: usize,
    },
    /// A table out of its form.
    #[error("{path}")]
    Misread {
        /// Its path.
        path: &'static str,
        /// Its row out of the form.
        #[source]
        source: crate::continuous::tables::Misread,
    },
}

/// A table's fault, with its path.
fn misread(path: &'static str) -> impl Fn(crate::continuous::tables::Misread) -> Error {
    move |source| Error::Misread { path, source }
}

/// The findings of `tables`, a line each, in the order: the crashes, then
/// the survivors by crate.
///
/// # Errors
///
/// [`Error::Misread`]: a table that does not read, named with its line.
pub fn findings(tables: Tables<'_>) -> Result<Vec<String>, Error> {
    let mut found: Vec<String> = crashes::read(tables.crashes)
        .map_err(misread(crashes::PATH))?
        .iter()
        .map(|crash| {
            format!(
                "{}: the input {}, seen first on {}, crashes it at {}: {} ({})",
                crash.target,
                crash.input,
                crash.seen,
                crash.revision,
                crash.says,
                crashes::PATH
            )
        })
        .collect();
    let mut by_crate: BTreeMap<&str, (usize, u64)> = BTreeMap::new();
    let survived = survivors::read(tables.survivors).map_err(misread(survivors::PATH))?;
    for survivor in &survived {
        let counted = by_crate.entry(crate_of(&survivor.path)).or_default();
        counted.0 += 1;
        counted.1 += u64::from(survivor.count);
    }
    found.extend(by_crate.into_iter().map(|(name, (places, mutants))| {
        format!(
            "{name}: {mutants} surviving mutant(s) in {places} row(s) of {}",
            survivors::PATH
        )
    }));
    Ok(found)
}

/// What the job writes, and how it comes out, for `requirements` and
/// `tables`, in a run `strict` or not.
#[must_use]
pub fn said(
    requirements: &[Requirement],
    tables: Result<Tables<'_>, Error>,
    strict: bool,
) -> (Vec<String>, Outcome) {
    let found = tables.and_then(findings);
    let (mut lines, open, unread) = match found {
        Ok(found) => (
            found.iter().map(|line| format!("  OPEN  {line}")).collect(),
            found.len(),
            0,
        ),
        Err(error) => (
            vec![format!("  FAIL  {}", atomos_error::said(&error))],
            0,
            1,
        ),
    };
    let skipped: Vec<(String, Option<String>)> = requirements
        .iter()
        .filter_map(skip)
        .map(|(reason, why)| (reason, Some(why)))
        .collect();
    let checked = requirements.len() - skipped.len();
    let (judged, outcome) = skips::weighed(&skipped, strict, unread);
    lines.extend(judged.iter().map(|judged| format!("  {judged}")));
    lines.push(format!(
        "        {} requirement(s) of stage 3: {checked} checked by the release tier's jobs, {} \
         not built yet and named; {open} open finding(s) of the continuous jobs, for the \
         release's verdict",
        requirements.len(),
        skipped.len()
    ));
    (lines, outcome)
}

/// The job: [`REQUIREMENTS`] and the continuous jobs' tables of finds of
/// the index of the repository at `root`, its lines written to `log`.
#[must_use]
pub fn run(root: &Path, log: File, strict: bool) -> Outcome {
    let (lines, outcome) = match indexed(root) {
        Ok([crashes, survivors]) => {
            let tables = Tables {
                crashes: &crashes,
                survivors: &survivors,
            };
            said(REQUIREMENTS, Ok(tables), strict)
        }
        Err(error) => said(REQUIREMENTS, Err(error), strict),
    };
    crate::run::written(log, &lines);
    outcome
}

/// The texts of [`PLACES`] as the index of the repository at `root` holds
/// them, in their order.
fn indexed(root: &Path) -> Result<[String; 2], Error> {
    let tree = crate::repository::index(root, &PLACES).map_err(Error::Index)?;
    let [crashes, survivors] = PLACES.map(|place| {
        let bytes = tree.file(place).ok_or(Error::Unindexed { place })?;
        std::str::from_utf8(bytes)
            .map(str::to_owned)
            .map_err(|error| Error::Unencoded {
                place,
                valid: error.valid_up_to(),
            })
    });
    Ok([crashes?, survivors?])
}

#[cfg(test)]
mod tests {
    //! The table as a partition (a requirement with its job, one without),
    //! the continuous jobs' tables of finds as a partition of what they
    //! hold (an open crash, a survivor, nothing open), and the
    //! table held to the release tier and the roadmap (decision 0059,
    //! Q-322, D-20261222-2042).

    use std::collections::BTreeSet;

    use jiff::civil::date;

    use super::{
        AGAIN, Carrier, Error, PLACES, REQUIREMENTS, Requirement, Tables, crate_of, findings, run,
        said, skip,
    };
    use crate::continuous::tables::{crashes, survivors};
    use crate::model::{Stage, Tier};
    use crate::run::Outcome;

    /// An empty table of crashes and of survivors.
    fn empty() -> (String, String) {
        (
            crashes::write(&[]).expect("written"),
            survivors::write(&[]).expect("written"),
        )
    }

    /// A requirement checked by the effect stage, and one built by no job.
    const TWO: &[Requirement] = &[
        Requirement {
            what: "booted",
            source: "0059",
            carrier: Carrier::Stages(&[Stage::Effect]),
        },
        Requirement {
            what: "repeated",
            source: "Q-322",
            carrier: Carrier::Unbuilt {
                row: "M24.72",
                block: "imagerepeat",
                consent: "Q-322",
            },
        },
    ];

    /// Verifies: REQ-CI-337. Technique: partition (a requirement with its
    /// job, one without). Oracle: Q-322 and D-20261222-2042: a check that
    /// cannot exist yet is named with its row, and allowed by its consent.
    #[test]
    fn a_requirement_with_its_job_says_nothing_and_one_without_is_a_named_allowed_skip() {
        let (crashes, survivors) = empty();
        let tables = Tables {
            crashes: &crashes,
            survivors: &survivors,
        };
        let (lines, outcome) = said(TWO, Ok(tables), false);
        let reason = "repeated: not built yet (M24.72, block imagerepeat)";
        assert_eq!(outcome, Outcome::Skipped(vec![reason.to_owned()]));
        assert!(lines.iter().any(|line| line
            == &format!("  SKIP  {reason}\n        allowed: consented: Q-322; asked by Q-322")));
        assert!(!lines.iter().any(|line| line.contains("booted")));
        assert_eq!(
            lines.last().map(String::as_str),
            Some(
                "        2 requirement(s) of stage 3: 1 checked by the release tier's jobs, 1 \
                 not built yet and named; 0 open finding(s) of the continuous jobs, for the \
                 release's verdict"
            )
        );
    }

    /// Verifies: REQ-CI-337. Technique: partition (a strict run). Oracle:
    /// CONTRIBUTING §10: `--strict` fails every skip, an allowed one too.
    #[test]
    fn a_strict_run_refuses_the_skip_of_a_requirement_no_job_checks() {
        let (crashes, survivors) = empty();
        let tables = Tables {
            crashes: &crashes,
            survivors: &survivors,
        };
        let (lines, outcome) = said(TWO, Ok(tables), true);
        assert_eq!(outcome, Outcome::Failed("1 skip(s) refused".to_owned()));
        assert!(
            lines
                .iter()
                .any(|line| line.contains("FAIL  a check did not run: repeated"))
        );
    }

    /// Verifies: REQ-CI-337. Technique: partition (nothing outstanding).
    /// Oracle: Q-322: a release whose every requirement is checked names
    /// no gap.
    #[test]
    fn a_release_whose_every_requirement_is_checked_and_nothing_is_open_passes() {
        let (crashes, survivors) = empty();
        let tables = Tables {
            crashes: &crashes,
            survivors: &survivors,
        };
        assert_eq!(findings(tables).expect("read"), Vec::<String>::new());
        let (lines, outcome) = said(&TWO[..1], Ok(tables), false);
        assert_eq!(outcome, Outcome::Passed);
        assert!(!lines.iter().any(|line| line.contains("OPEN")), "{lines:?}");
    }

    /// Verifies: REQ-CI-337. Technique: partition (a crash; survivors of
    /// two crates). Oracle: decision 0059: every crash and every surviving
    /// mutant is the next task, named.
    #[test]
    fn an_open_crash_and_the_survivors_of_each_crate_are_named() {
        let crash = crashes::Crash {
            target: "read_unit_file".to_owned(),
            input: "crashes/read_unit_file/171632ed0d035c99".to_owned(),
            seen: date(2026, 12, 30),
            revision: "73472ece".to_owned(),
            says: "panicked at an index".to_owned(),
        };
        let survivor = |path: &str, count: u32| survivors::Survivor {
            path: path.to_owned(),
            mutation: format!("replace {path} with ()"),
            count,
            at: (1..=count).map(|line| (line, 1)).collect(),
            seen: date(2026, 12, 30),
            revision: "73472ece".to_owned(),
        };
        let crashes = crashes::write(&[crash]).expect("written");
        let survivors = survivors::write(&[
            survivor("crates/atomos-json/src/lib.rs", 2),
            survivor("crates/atomos-json/src/read.rs", 3),
            survivor("crates/atomos-tsv/src/lib.rs", 1),
        ])
        .expect("written");
        let tables = Tables {
            crashes: &crashes,
            survivors: &survivors,
        };
        assert_eq!(
            findings(tables).expect("read"),
            [
                "read_unit_file: the input crashes/read_unit_file/171632ed0d035c99, seen first on \
                 2026-12-30, crashes it at 73472ece: panicked at an index \
                 (ci/fuzz-crashes.tsv)",
                "atomos-json: 5 surviving mutant(s) in 2 row(s) of ci/mutants-survived.tsv",
                "atomos-tsv: 1 surviving mutant(s) in 1 row(s) of ci/mutants-survived.tsv",
            ]
        );
    }

    /// Verifies: REQ-CI-337. Technique: partition (a table out of its
    /// form, a table not there). Oracle: CONTRIBUTING §10: a list a check
    /// reads is never taken as empty.
    #[test]
    fn a_table_that_does_not_read_or_is_not_there_fails_the_job_by_its_name() {
        let (crashes, _) = empty();
        let tables = Tables {
            crashes: &crashes,
            survivors: "a\tb\n",
        };
        let (lines, outcome) = said(&TWO[..1], Ok(tables), false);
        assert_eq!(outcome, Outcome::Failed("1 finding(s)".to_owned()));
        assert!(
            lines[0].starts_with("  FAIL  ci/mutants-survived.tsv: line "),
            "{lines:?}"
        );
        let unindexed = Error::Unindexed {
            place: survivors::PATH,
        };
        let (lines, outcome) = said(&TWO[..1], Err(unindexed), false);
        assert_eq!(outcome, Outcome::Failed("1 finding(s)".to_owned()));
        assert_eq!(
            lines[0],
            "  FAIL  ci/mutants-survived.tsv is not in the index: a table the job reads is never \
             taken as empty"
        );
    }

    /// Verifies: REQ-CI-337. Technique: partition -- a crate flat beneath
    /// `crates/`, one in its domain's folder, one in a component's, and a
    /// path of no crate. Oracle: the workspace's layout (CONTRIBUTING §5,
    /// roadmap M3.82).
    #[test]
    fn a_path_names_its_crate_or_its_first_directory() {
        for path in [
            "crates/atomos-alpha/src/lib.rs",
            "crates/foundation/atomos-alpha/src/lib.rs",
            "crates/desktop/apps/clocks/atomos-alpha/src/lib.rs",
        ] {
            assert_eq!(crate_of(path), "atomos-alpha", "{path}");
        }
        assert_eq!(crate_of("fuzz/targets/read_json.rs"), "fuzz");
    }

    /// Verifies: REQ-CI-337. Technique: property over the table. Oracle:
    /// decision 0059: stage 3 is the release tier.
    #[test]
    fn every_stage_the_table_names_runs_in_the_release_tier() {
        for requirement in REQUIREMENTS {
            if let Carrier::Stages(stages) = requirement.carrier {
                assert!(!stages.is_empty(), "{}", requirement.what);
                for stage in stages {
                    assert!(
                        stage.runs_in(Tier::Release),
                        "{stage} of {}",
                        requirement.what
                    );
                }
            }
        }
    }

    /// Verifies: REQ-CI-337. Technique: property. Oracle: decision 0059,
    /// "stages 1 and 2 again, over the whole code".
    #[test]
    fn stages_one_and_two_again_are_every_release_stage_a_lower_tier_runs() {
        let again: BTreeSet<&str> = AGAIN.iter().map(|stage| stage.word()).collect();
        let lower: BTreeSet<&str> = Stage::ALL
            .into_iter()
            .filter(|stage| {
                stage.runs_in(Tier::Release)
                    && (stage.runs_in(Tier::Commit) || stage.runs_in(Tier::Feature))
            })
            .map(Stage::word)
            .collect();
        assert_eq!(again, lower);
    }

    /// Verifies: REQ-CI-337. Technique: property over the table. Oracle:
    /// D-20261222-2042: each outstanding check named with its row.
    #[test]
    fn every_requirement_not_built_names_a_row_of_the_roadmap_its_block_and_a_consent() {
        let roadmap = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/planning/roadmap.md"
        ))
        .expect("the roadmap read");
        let mut seen = BTreeSet::new();
        for requirement in REQUIREMENTS {
            assert!(seen.insert(requirement.what), "{} twice", requirement.what);
            assert!(!requirement.source.is_empty(), "{}", requirement.what);
            if let Carrier::Unbuilt {
                row,
                block,
                consent,
            } = requirement.carrier
            {
                assert!(
                    roadmap.contains(&format!("\n| {row} |")),
                    "{row} is no row of the roadmap"
                );
                assert!(!block.is_empty() && !consent.is_empty(), "{row}");
                let (reason, why) = skip(requirement).expect("a skip");
                assert!(
                    reason.contains(row) && why.contains(consent),
                    "{reason}: {why}"
                );
            } else {
                assert_eq!(skip(requirement), None);
            }
        }
    }

    /// Verifies: REQ-CI-337. Technique: exhaustive over decision 0059's
    /// list of stage 3. Oracle: decision 0059, "Stage 3 -- release": each
    /// item of its list a requirement of the table, `outstanding` itself
    /// aside -- a new item of the list fails here until the table names it.
    #[test]
    fn every_item_of_decision_0059_s_stage_3_is_a_requirement_of_the_table() {
        // Each item of the list by its opening words, and the words of the
        // requirement of the table that carries it.
        const ITEMS: [(&str, &str); 11] = [
            ("stages 1 and 2 again", "stages 1 and 2 again"),
            (
                "the acceptance tests in QEMU",
                "the acceptance tests in QEMU",
            ),
            ("image variety", "every project of the example library"),
            (
                "`atomos test`'s full arsenal",
                "`atomos test`'s full arsenal",
            ),
            (
                "a walk through the new features",
                "a walk through the new features",
            ),
            ("the command line end to end", "the command line end to end"),
            ("the performance of atomos", "the performance of atomos"),
            ("reproducibility", "reproducibility"),
            ("`distros`", "the README's way"),
            ("release artefacts", "the release artefacts"),
            (
                "the coverage the QEMU runs reach",
                "the coverage the QEMU runs reach",
            ),
        ];
        let decision = std::fs::read_to_string(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/decisions/0059-the-test-strategy.md"
        ))
        .expect("decision 0059 read");
        let (_, stage) = decision
            .split_once("### Stage 3 -- release")
            .expect("its stage 3");
        let listed: Vec<String> = stage
            .lines()
            .take_while(|line| !line.starts_with("A red run"))
            .filter_map(|line| line.strip_prefix("- "))
            .map(|item| item.replace("**", ""))
            .filter(|item| !item.starts_with("`outstanding`"))
            .collect();
        assert_eq!(listed.len(), ITEMS.len(), "{listed:#?}");
        for (item, (opening, carried)) in listed.iter().zip(ITEMS) {
            assert!(item.starts_with(opening), "{item} is not {opening}");
            assert!(
                REQUIREMENTS
                    .iter()
                    .any(|requirement| requirement.what.contains(carried)),
                "{opening}: no requirement of the table says {carried}"
            );
        }
    }

    /// `git add` of `paths` in `root`, which must agree.
    fn added(root: &std::path::Path, paths: &[&str]) {
        let said = atomos_testkit::run::Run::new("git")
            .args(["add"].iter().chain(paths))
            .current_dir(root)
            .env_remove("GIT_DIR")
            .env_remove("GIT_INDEX_FILE")
            .timeout(atomos_testkit::timeout::Timeout::Start)
            .output()
            .expect("asked");
        assert!(
            said.status.success(),
            "{}",
            String::from_utf8_lossy(&said.stderr)
        );
    }

    /// Verifies: REQ-CI-337. Technique: partition (no repository; the
    /// tables in the index; one of them written but not staged; one staged
    /// with a byte that is no UTF-8). Oracle: CONTRIBUTING
    /// §10: the job reads what the next commit would hold, and a list it
    /// reads is never taken as empty.
    #[test]
    fn the_job_reads_the_tables_the_index_holds_and_names_the_table_s_skips() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = &directory.path().join("repository");
        std::fs::create_dir(root).expect("made");
        let log = |name: &str| {
            let path = directory.path().join(name);
            (std::fs::File::create(&path).expect("a log"), path)
        };
        // No repository: no index to read.
        let (file, path) = log("unread.log");
        assert_eq!(
            run(root, file, false),
            Outcome::Failed("1 finding(s)".to_owned())
        );
        let said = std::fs::read_to_string(path).expect("written");
        assert!(
            said.starts_with("  FAIL  the index could not be read: "),
            "{said}"
        );
        atomos_testkit::repository::made(root, &[]);
        let (crashes, survivors) = empty();
        for (place, text) in PLACES.into_iter().zip([crashes, survivors]) {
            let at = root.join(place);
            std::fs::create_dir_all(at.parent().expect("a directory")).expect("made");
            std::fs::write(at, text).expect("written");
        }
        // The survivors' table written but not staged: not the index's.
        added(root, &PLACES[..1]);
        let (file, path) = log("unstaged.log");
        let outcome = run(root, file, false);
        assert_eq!(outcome, Outcome::Failed("1 finding(s)".to_owned()));
        let said = std::fs::read_to_string(path).expect("written");
        assert!(
            said.starts_with(&format!(
                "  FAIL  {} is not in the index: a table the job reads is never taken as empty\n",
                survivors::PATH
            )),
            "{said}"
        );
        // The survivors' table staged with a byte that is no UTF-8: the
        // table fails the job by its name, never read on with the byte
        // replaced.
        let survivors_place = root.join(PLACES[1]);
        let text = std::fs::read(&survivors_place).expect("written");
        std::fs::write(&survivors_place, [&text[..], b"\xff\n"].concat()).expect("written");
        added(root, &PLACES[1..]);
        let (file, path) = log("unencoded.log");
        assert_eq!(
            run(root, file, false),
            Outcome::Failed("1 finding(s)".to_owned())
        );
        let said = std::fs::read_to_string(path).expect("written");
        assert!(
            said.starts_with(&format!(
                "  FAIL  {} is no text in UTF-8: its bytes stop being UTF-8 after byte {}\n",
                survivors::PATH,
                text.len()
            )),
            "{said}"
        );
        std::fs::write(&survivors_place, text).expect("written");
        // Both staged, and empty: each requirement not built named and
        // allowed, and nothing open.
        added(root, &PLACES[1..]);
        let (file, path) = log("staged.log");
        let unbuilt: Vec<String> = REQUIREMENTS
            .iter()
            .filter_map(skip)
            .map(|(reason, _)| reason)
            .collect();
        assert_eq!(run(root, file, false), Outcome::Skipped(unbuilt));
        let said = std::fs::read_to_string(path).expect("written");
        assert_eq!(said.matches("  OPEN  ").count(), 0, "{said}");
    }
}
