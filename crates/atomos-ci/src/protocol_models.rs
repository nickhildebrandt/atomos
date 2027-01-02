// SPDX-License-Identifier: Apache-2.0

//! The `models` stage's job: the formal models of the protocols atomos
//! composes itself, under [`MODELS`], run by `ProVerif`, each query's verdict
//! held to the one its model announces beside it, and each model run again
//! once for every guard it marks, with that guard taken out -- the guard's
//! breaker -- in which every query that names the guard must turn
//! (CONTRIBUTING §7, "Formal models of the protocols atomos composes"; the
//! owner's decision of the first contact of two devices, D-20261224-1337,
//! and the admission register of decision 0379, whose admission its model
//! holds).
//!
//! A model's announcements, and their one reader, are
//! `atomos_conformance::formal_models`': the `lint` stage holds every model
//! to their form in stage 1 (C-MODELS-1), and the job reads each model by
//! the same reader before it runs `ProVerif`, so that a model out of its
//! form fails here too, never run. A verdict `ProVerif` cannot reach --
//! "cannot be proved" -- is never the one expected. A property its breaker
//! does not break is no proof.
//!
//! The job is stage 3's, the `models` stage of the release tier alone: its
//! runs of `ProVerif` take minutes together (docs/ci.md, "The stages"),
//! and a change to the link's code does not change what the models prove
//! -- what they abstract is said in each model's header. A run that names
//! the stage runs it in any tier. Each run of `ProVerif` is bounded by the
//! kernel, as the replay's targets are: util-linux's `prlimit(1)` sets its
//! `RLIMIT_CPU` and `RLIMIT_AS`.
//!
//! Its rule, as each finding says it: CONTRIBUTING §7's formal models and
//! D-20261224-1337, class P -- each verdict held to the one its model
//! announces, the models' own breakers its breakers (decision 0279's draft
//! of classes, until the registry of rules lands).

use std::fmt;
use std::fs::File;
use std::path::Path;
use std::time::{Duration, Instant};

use atomos_conformance::Tree;
use atomos_conformance::formal_models::{self, Announced, Guard, MODELS, Model, Query};
use atomos_syscall_process::supervision::{self, Exit};

use crate::process::Program;
use crate::repository;
use crate::run::Outcome;

/// The program that proves them, as `ci/tools.tsv` pins it.
pub const PROVERIF: &str = "proverif";

/// The processor time one run of `ProVerif` may take, in seconds: the
/// slowest runs of the models of 2026-12-24 on a build VM were the
/// composition without its confirmation, 262 s of the processor, and as
/// written, 160 s -- on 2026-12-30, run by the driver on a loaded build VM,
/// 177 s and 153 s of the clock (measurement 0553); about twice the
/// slowest, rounded to ten minutes, so that only a model that no longer
/// terminates reaches it.
pub const PROCESSOR: u64 = 600;

/// The address space one run may take, in bytes: 8 GiB, the memory the
/// allotment gives the job (`plan::need_of`), against the largest resident
/// set of the runs of 2026-12-24, 4.0 GiB (the composition without its
/// confirmation); the composition as written, 2.1 GiB, ran under it, and
/// no process of the whole job of 2026-12-30 took over 3.5 GiB
/// (measurement 0553).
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
    /// The word `ProVerif`'s summary gives it with.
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

/// Which form of a model a run proves.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Variant<'a> {
    /// As written.
    Written,
    /// With this guard, one the model marks, taken out.
    Breaker(&'a Guard),
}

impl Variant<'_> {
    /// The verdict a query announced `announced` must have in this form:
    /// as written, the one its announcement gives -- true for `true`,
    /// false for `false` and for `reached` -- and without a guard the
    /// other.
    #[must_use]
    pub fn expected(self, announced: Announced) -> Verdict {
        let holds = match self {
            Self::Written => announced.holds(),
            Self::Breaker(_) => !announced.holds(),
        };
        if holds { Verdict::True } else { Verdict::False }
    }
}

impl fmt::Display for Variant<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Written => formatter.write_str("as written"),
            Self::Breaker(guard) => write!(formatter, "without its guard {}", guard.name),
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
                 reproduce it: cargo xtask publish models"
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
                    "cargo xtask publish models".to_owned()
                };
                write!(
                    formatter,
                    "{path} {variant}: ProVerif {how} ({RULE}); reproduce it: {reproduce}"
                )
            }
        }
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
            let expected = variant.expected(query.announced);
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

atomos_error::error! {
    /// How a run of `ProVerif` ended without its verdicts.
    #[derive(Debug)]
    pub enum Unproven {
        /// The model could not be written for it.
        #[error("could not be handed the model")]
        Unhanded(#[source] std::io::Error),
        /// It could not be started or waited for.
        #[error("could not be run")]
        Unstarted(#[source] supervision::Error),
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
}

/// How a run of `ProVerif` ended, where it came to no summary: none where it
/// did, with its verdicts.
///
/// # Errors
///
/// How it ended otherwise.
pub fn summary(
    answered: Result<supervision::Said, supervision::Error>,
) -> Result<Vec<Verdict>, Unproven> {
    let said = match answered {
        Ok(said) => said,
        Err(supervision::Error::Overran { within, .. }) => return Err(Unproven::Overran(within)),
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

/// The models the index of `tree` holds -- each file under [`MODELS`]
/// ending in `.pv` -- or how each is out of its form.
#[must_use]
pub fn models(tree: &Tree) -> (Vec<Model>, Vec<Finding>) {
    let (models, malformed) = formal_models::models(tree);
    let findings = malformed
        .into_iter()
        .map(|(path, malformed)| Finding::Malformed {
            path,
            line: malformed.line,
            why: malformed.why,
        })
        .collect();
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
        let variants = std::iter::once((Variant::Written, model.text.clone())).chain(
            model
                .guards
                .iter()
                .map(|guard| (Variant::Breaker(guard), model.without(guard))),
        );
        for (variant, text) in variants {
            let file = scratch.join(match variant {
                Variant::Written => stem.clone(),
                Variant::Breaker(guard) => format!("{}-{stem}", guard.name),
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

    use atomos_conformance::formal_models::{Announced, read};
    use atomos_syscall_process::supervision::{self, Exit, Said};

    use super::{
        CLOCK, Finding, MODELS, PROCESSOR, RULE, Variant, Verdict, checked, judged, models, run,
        summary, verdicts,
    };
    use crate::model::{Stage, Tier};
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
(* query executable: reached *)
query x: bitstring; event(Accepted(x)).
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
                     ({RULE}); reproduce it: cargo xtask publish models"
                ),
                format!(
                    "models/link/m.pv as written: query executable is true, not false ({RULE}); \
                     reproduce it: cargo xtask publish models"
                ),
            ]
        );
        let breaker = Variant::Breaker(&model.guards[0]);
        assert_eq!(
            (Variant::Written.to_string(), breaker.to_string()),
            (
                "as written".to_owned(),
                "without its guard binding".to_owned()
            )
        );
        // Each announcement's verdict as written, and the other without a
        // guard: a reached query is false as written, as ProVerif says a
        // reachability its run reaches.
        let announced = [Announced::True, Announced::False, Announced::Reached];
        assert_eq!(
            announced.map(|announced| Variant::Written.expected(announced)),
            [Verdict::True, Verdict::False, Verdict::False]
        );
        assert_eq!(
            announced.map(|announced| breaker.expected(announced)),
            [Verdict::False, Verdict::True, Verdict::True]
        );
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
            said_of(Err(supervision::Error::Overran {
                program: "prlimit".to_owned(),
                within: CLOCK,
                said: Vec::new(),
            })),
            Err(format!(
                "waited past {} s of the clock and was ended",
                CLOCK.as_secs()
            ))
        );
        let unstarted = said_of(Err(supervision::Error::Stopped {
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
        assert_eq!(
            found[0].to_string(),
            format!(
                "models/link/n.pv:1: a query statement without its announcement \"(* query \
                 <name>: <verdict> *)\" ({RULE})"
            )
        );
    }

    /// Verifies: REQ-CI-676. Technique: equivalence partitioning by tier.
    /// Oracle: specification -- stage 3's plan holds the models' job, and
    /// its preflight refuses a machine without `ProVerif`, naming the root's
    /// setup that builds it (ci/host-setup.sh); stage 2's plan holds no
    /// such job and asks the machine for nothing of it.
    #[test]
    fn stage_3_asks_for_proverif_and_its_setup_and_stage_2_for_nothing() {
        let machine = crate::machine::Machine {
            cores: 8,
            memory: 16 << 30,
            key: "machine".to_owned(),
        };
        let planned = |tier| {
            let asked = crate::plan::Asked {
                tier: Some(tier),
                ..crate::plan::Asked::default()
            };
            crate::plan::plan(&asked, &machine, crate::inputs::Inputs::default())
        };
        let tools =
            crate::tools::read("program\tproverif\t2.05\tmodels\tci/host-setup.sh\tthe models\n")
                .expect("a row");
        // A machine without ProVerif: nothing along its PATH.
        let without = crate::tools::Host::default();
        let lacked = |tier| {
            let stages: Vec<Stage> = planned(tier).jobs.iter().map(|job| job.stage).collect();
            crate::tools::lacking(&tools, &stages, &without)
        };
        let feature = planned(Tier::Feature);
        assert!(feature.jobs.iter().all(|job| job.stage != Stage::Models));
        assert_eq!(lacked(Tier::Feature), []);
        let release = planned(Tier::Release);
        assert!(release.jobs.iter().any(|job| job.id() == "models/proverif"));
        let refused = crate::tools::said_missing(&lacked(Tier::Release));
        assert!(
            refused.contains("proverif") && refused.contains("sudo bash ci/host-setup.sh"),
            "{refused}"
        );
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
