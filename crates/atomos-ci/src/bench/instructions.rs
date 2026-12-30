// SPDX-License-Identifier: Apache-2.0

//! The instructions `atomos validate` executes over the schema's reference
//! project, `docs/schema/reference`, counted by Valgrind's callgrind and
//! held to their row of `ci/budgets.tsv`, [`ROW`] (roadmap M15.144,
//! STD-PERF-03, measurement 0492): a count gate, as the count is the work
//! itself, where the processor time is the work and the machine's load
//! together. It finds what the reference's other gates cannot -- a fact of
//! the project read again for every machine, a table scanned again for
//! every name -- which changes no answer and only the work.
//!
//! `cargo xtask bench --count-validate <checkout> --into <directory>`
//! counts the `atomos` of a checkout's `target/release`, built as a release
//! builds it, over a copy of that checkout's reference -- the command
//! writes nothing into the checkout -- and judges the count by the
//! checkout's own row; the `bench` stage of the release tier asks it of the
//! candidate.

use std::path::Path;

use atomos_conformance::budgets::{self, Bound, Gate, Unit};

use super::{Error, copied, file, prepared};
use crate::process::Program;

/// The row of `ci/budgets.tsv` the count is held to.
pub const ROW: &str = "validate-instructions-reference";

/// The project counted over, in the checkout.
pub const PROJECT: &str = "docs/schema/reference";

/// Valgrind, as the hosts' tools install it (ci/tools.tsv).
pub const VALGRIND: &str = "/usr/bin/valgrind";

/// The bench's margin, in thousandths of a count: 0.5 %, its noise six
/// times over (measurement 0492) -- what a row's bound lies above the
/// count it was written of.
pub const MARGIN: u64 = 5;

/// A count, and the bound its row holds it to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Counted {
    /// The instructions counted.
    pub count: u64,
    /// The most its row allows.
    pub bound: u64,
}

impl Counted {
    /// Whether the count is within its bound, and the bound follows the
    /// count: no more than twice the bench's margin above it
    /// (archreview-r139 R139-12) -- a bound further above lets a
    /// regression of the difference pass unseen.
    #[must_use]
    pub fn held(self) -> bool {
        self.count <= self.bound && !self.loose()
    }

    /// Whether the bound lies more than twice the bench's margin above the
    /// count.
    #[must_use]
    pub fn loose(self) -> bool {
        self.bound - self.count.min(self.bound) > self.count * 2 * MARGIN / 1000
    }

    /// The bound its row is to hold where it is [`Counted::loose`]: the
    /// count and the bench's margin above it, a whole number.
    #[must_use]
    pub fn followed(self) -> u64 {
        self.count + (self.count * MARGIN).div_ceil(1000)
    }

    /// The count and its verdict, as the bench says them: where the bound
    /// lies too far above it, the figure its row is to hold.
    #[must_use]
    pub fn said(self) -> String {
        let verdict = if self.count > self.bound {
            format!("more than its bound of {}", self.bound)
        } else if self.loose() {
            format!(
                "its bound of {} more than twice the bench's margin of {MARGIN} in a thousand \
                 above it: the row is to hold `<= {}`",
                self.bound,
                self.followed()
            )
        } else {
            format!("within its bound of {}", self.bound)
        };
        format!(
            "atomos validate {PROJECT}: {} instructions, {verdict} (ci/budgets.tsv, {ROW})\n",
            self.count
        )
    }
}

/// The `atomos` of `checkout` run under `valgrind`'s callgrind over a copy
/// of its reference project made in `into`, a directory not there yet, where
/// callgrind's file stays: its count, and the bound the checkout's own row
/// gives it.
///
/// # Errors
///
/// [`Error`]: `into` there already, the checkout's `atomos` not built, its
/// row not read, the project not copied, or the run failed or said no count.
pub fn counted(valgrind: &Path, checkout: &Path, into: &Path) -> Result<Counted, Error> {
    if into.exists() {
        return Err(Error::Occupied(into.to_owned()));
    }
    let atomos = checkout.join("target/release/atomos");
    if !atomos.is_file() {
        return Err(Error::Unbuilt {
            arm: "counted",
            path: atomos,
        });
    }
    let bound = bound(&checkout.join(budgets::LIST))?;
    let project = into.join("reference");
    copied(&checkout.join(PROJECT), &project, |_| true)?;
    let out = into.join("callgrind.out");
    let program = Program::new(valgrind)
        .arg("--tool=callgrind")
        .arg(format!("--callgrind-out-file={}", out.display()))
        .arg(&atomos)
        .arg("validate")
        .arg(&project)
        .current_dir(&project);
    prepared(&program)?;
    let text = std::fs::read_to_string(&out).map_err(file(&out, "read"))?;
    let count = summary(&text).ok_or_else(|| Error::Prepared {
        said: program.said(),
        why: format!("{} holds no `summary:` line of a count", out.display()),
    })?;
    Ok(Counted { count, bound })
}

/// The count a callgrind file `text` sums its run to: its `summary:` line,
/// the one event callgrind counts unless asked for more, its instructions.
fn summary(text: &str) -> Option<u64> {
    text.lines()
        .find_map(|line| line.strip_prefix("summary: "))
        .and_then(|count| count.trim().parse().ok())
}

/// The bound of [`ROW`] in the table at `table`: a count gate of
/// instructions, held at most to a whole number.
///
/// # Errors
///
/// [`Error::Prepared`]: the table unread, or [`ROW`] not there or not of
/// that form.
pub fn bound(table: &Path) -> Result<u64, Error> {
    let text = std::fs::read_to_string(table).map_err(file(table, "read"))?;
    budgets::read(&text)
        .into_iter()
        .flatten()
        .find(|budget| budget.id == ROW)
        .and_then(|budget| match (budget.gate, budget.unit, budget.bound) {
            (Gate::Count, Unit::Instructions, Bound::AtMost(most))
                if most.thousandths() % 1000 == 0 =>
            {
                Some(most.thousandths() / 1000)
            }
            _ => None,
        })
        .ok_or_else(|| Error::Prepared {
            said: format!("reading {}", table.display()),
            why: format!(
                "it holds no row {ROW} of a count gate of instructions, `<= <n>` a whole number"
            ),
        })
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::process::ExitCode;

    use super::{Counted, Error, PROJECT, ROW, bound, counted, summary};

    /// A stand-in for Valgrind in `root`: it writes `said` into the file
    /// `--callgrind-out-file=` names, records the rest of its command line
    /// and its directory beside itself, and exits `status`.
    fn valgrind(root: &Path, said: &str, status: u8) -> PathBuf {
        let path = root.join(format!("valgrind-{status}"));
        atomos_testkit::executable::write(
            &path,
            format!(
                "#!/bin/sh\n\
                 out=${{2#--callgrind-out-file=}}\n\
                 printf '%s\\n' \"$1 $3 $4 $5\" \"$(pwd)\" > {asked}\n\
                 printf '{said}' > \"$out\"\n\
                 exit {status}\n",
                asked = root.join("asked").display()
            ),
            0o755,
        );
        path
    }

    /// A checkout in `root` whose `atomos` is built and whose table holds
    /// `row` alone, with the reference's one file.
    fn checkout(root: &Path, row: &str) -> PathBuf {
        let checkout = root.join("checkout");
        std::fs::create_dir_all(checkout.join("target/release")).expect("made");
        std::fs::create_dir_all(checkout.join(PROJECT)).expect("made");
        std::fs::create_dir_all(checkout.join("ci")).expect("made");
        std::fs::write(checkout.join("target/release/atomos"), "").expect("written");
        std::fs::write(
            checkout.join(PROJECT).join("atomos.project.yaml"),
            "name: r\n",
        )
        .expect("written");
        std::fs::write(
            checkout.join("ci/budgets.tsv"),
            format!(
                "# kind: data\n# columns:\tid\tquantity\tunit\tscope\tclass\tbound\tnoise\t\
                 instrument\tmeasurement\trule\tbreaker\t[accepted:]\t[follows:]\twhy\n{row}\n"
            ),
        )
        .expect("written");
        checkout
    }

    /// The row of the count with the bound `bound`.
    fn row(bound: &str) -> String {
        format!(
            "{ROW}\tinstructions\tinstructions\tproject:reference\tcount-gate\t{bound}\tnone\t\
             crates/atomos-ci/src/bench/instructions.rs::counted\t0492\tSTD-PERF-03\t\
             crates/atomos-ci/src/bench/instructions.rs::\
             a_validate_counting_more_instructions_than_its_bound_fails_the_gate\tcounted"
        )
    }

    /// `cargo xtask bench --count-validate <checkout> --into <into>`, run
    /// as a person runs it with the stand-in: its status.
    fn asked(valgrind: &Path, checkout: &Path, into: &Path) -> ExitCode {
        let words = |path: &Path| path.display().to_string();
        // What the bench says, kept: the test reads its status alone.
        let (output, _kept) = atomos_output::Output::kept(false);
        crate::bench::main_with(
            &[
                "--count-validate".to_owned(),
                words(checkout),
                "--into".to_owned(),
                words(into),
            ],
            &output,
            valgrind,
        )
    }

    /// Verifies: REQ-CI-6135. Technique: boundary -- the count at its
    /// bound and one past it. Oracle: the row's own `<= <n>`: the bench's
    /// status 0 at the bound and 1 one instruction above it, as for every
    /// gate the bench judges.
    #[test]
    fn a_validate_counting_more_instructions_than_its_bound_fails_the_gate() {
        let root = tempfile::tempdir().expect("a directory");
        let checkout = checkout(root.path(), &row("<= 1000"));
        let at = valgrind(root.path(), "events: Ir\\nsummary: 1000\\ntotals: 1000", 0);
        let past = root.path().join("past");
        std::fs::create_dir_all(&past).expect("made");
        let past = valgrind(&past, "events: Ir\\nsummary: 1001\\ntotals: 1001", 0);
        assert_eq!(
            asked(&at, &checkout, &root.path().join("at")),
            ExitCode::SUCCESS
        );
        assert_eq!(
            asked(&past, &checkout, &root.path().join("past/into")),
            ExitCode::FAILURE
        );
        let counted = counted(&at, &checkout, &root.path().join("again")).expect("counted again");
        assert_eq!(
            counted,
            Counted {
                count: 1000,
                bound: 1000
            }
        );
        assert_eq!(
            counted.said(),
            format!(
                "atomos validate {PROJECT}: 1000 instructions, within its bound of 1000 (ci/budgets.tsv, {ROW})\n"
            )
        );
        assert!(
            Counted {
                count: 1001,
                bound: 1000
            }
            .said()
            .contains("1001 instructions, more than its bound of 1000")
        );
        // The run asked: callgrind, over the copy, in it.
        let copy = root.path().join("again/reference");
        assert_eq!(
            std::fs::read_to_string(root.path().join("asked")).expect("read"),
            format!(
                "--tool=callgrind {} validate {}\n{}\n",
                checkout.join("target/release/atomos").display(),
                copy.display(),
                copy.display()
            )
        );
        assert!(copy.join("atomos.project.yaml").is_file());
    }

    /// Technique: fault injection -- a directory there already, an
    /// `atomos` not built, a table without the row or with it out of its
    /// form, a run that fails, one that says no count. Oracle: §6a, each
    /// an error said, and the bench's status 1.
    #[test]
    fn a_count_not_made_or_not_judged_is_said_and_fails() {
        let root = tempfile::tempdir().expect("a directory");
        let checkout = checkout(root.path(), &row("<= 1000"));
        let good = valgrind(root.path(), "summary: 5", 0);
        // What a failure says; nothing where it counted.
        let said = |result: Result<Counted, Error>| {
            result
                .err()
                .map_or_else(String::new, |error| atomos_error::said(&error))
        };
        std::fs::create_dir_all(root.path().join("there")).expect("made");
        assert!(
            said(counted(&good, &checkout, &root.path().join("there")))
                .contains("holds something already")
        );
        assert!(
            said(counted(&good, root.path(), &root.path().join("a")))
                .contains("target/release/atomos is not there")
        );
        let failing_root = root.path().join("failing");
        std::fs::create_dir_all(&failing_root).expect("made");
        let failing = valgrind(&failing_root, "summary: 5", 1);
        assert!(said(counted(&failing, &checkout, &root.path().join("b"))).contains("failed"));
        let silent_root = root.path().join("silent");
        std::fs::create_dir_all(&silent_root).expect("made");
        let silent = valgrind(&silent_root, "events: Ir", 0);
        assert!(
            said(counted(&silent, &checkout, &root.path().join("c")))
                .contains("holds no `summary:` line")
        );
        assert_eq!(
            asked(&silent, &checkout, &root.path().join("d")),
            ExitCode::FAILURE
        );
        for (name, row) in [
            ("fraction", row("<= 1000.5")),
            ("shift", row("level")),
            ("other", row("<= 1000").replacen(ROW, "another-count", 1)),
        ] {
            let checkout = self::checkout(&root.path().join(name), &row);
            assert!(
                said(counted(
                    &good,
                    &checkout,
                    &root.path().join(name).join("into")
                ))
                .contains("holds no row validate-instructions-reference"),
                "{name}"
            );
        }
        assert!(
            said(bound(&root.path().join("nothing.tsv")).map(|bound| Counted { count: 0, bound }))
                .contains("could not be read")
        );
    }

    /// Technique: example-based, the repository's own table. Oracle: the
    /// row reads as the count gate the bench judges, its bound a whole
    /// number of instructions.
    #[test]
    fn the_repository_s_row_is_a_count_the_bench_can_judge() {
        let table = concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/budgets.tsv");
        assert!(bound(Path::new(table)).is_ok_and(|bound| bound > 0));
        assert_eq!(summary("events: Ir\nsummary: 12\n"), Some(12));
        assert_eq!(summary("summary: twelve\n"), None);
    }

    /// Verifies: REQ-CI-6135. Technique: partition, boundary -- a row at
    /// the count and twice the bench's margin above it, one instruction
    /// more; and a breaker, the reference's row left at 1,971 M over a
    /// count it lies 20 % above. Oracle: specification -- archreview-r139
    /// R139-12's rule and measurement 0492's margin of 0.5 %: the bound
    /// follows the count, and the bench says the figure the row is to
    /// hold.
    #[test]
    fn a_bound_further_above_its_count_than_twice_the_margin_fails_the_gate() {
        let root = tempfile::tempdir().expect("a directory");
        let counting = valgrind(root.path(), "events: Ir\\nsummary: 1000\\ntotals: 1000", 0);
        for (bound, status) in [(1010, ExitCode::SUCCESS), (1011, ExitCode::FAILURE)] {
            let at = root.path().join(bound.to_string());
            let checkout = checkout(&at, &row(&format!("<= {bound}")));
            assert_eq!(
                asked(&counting, &checkout, &at.join("into")),
                status,
                "{bound}"
            );
        }
        let loose = Counted {
            count: 1000,
            bound: 1011,
        };
        assert!(!loose.held() && loose.loose());
        assert_eq!(loose.followed(), 1005);
        assert_eq!(
            loose.said(),
            format!(
                "atomos validate {PROJECT}: 1000 instructions, its bound of 1011 more than twice \
                 the bench's margin of 5 in a thousand above it: the row is to hold `<= 1005` \
                 (ci/budgets.tsv, {ROW})\n"
            )
        );
        let tight = Counted {
            count: 1000,
            bound: 1010,
        };
        assert!(tight.held() && !tight.loose());
        // The breaker: develop's count under the row as it stood.
        let left = Counted {
            count: 1_640_945_470,
            bound: 1_971_000_000,
        };
        assert!(!left.held());
        assert_eq!(left.followed(), 1_649_150_198);
    }
}
