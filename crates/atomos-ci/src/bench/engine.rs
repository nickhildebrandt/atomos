// SPDX-License-Identifier: Apache-2.0

//! The instructions the template engine executes compiling and rendering
//! three templates atomos renders -- the firewall's ruleset,
//! NetworkManager's settings and the website's start page in its layout --
//! counted by Valgrind's callgrind and held, one render of each, to its row
//! of `ci/budgets.tsv`, [`ROWS`] (roadmap M0.166, STD-PERF-03, measurement
//! 0517): a count gate, as the count is the engine's work itself, so that
//! no change slows the engine unseen.
//!
//! The templates and the start page's context are pinned in the program
//! that renders them, `atomos-manual-build __engine render`, a tool the
//! release builds with its programs: only a change of the engine, or of the
//! code the release compiles it with, moves the count. Each template is
//! rendered [`RENDERS`] times and twice as many, each run counted whole,
//! and the difference divided by [`RENDERS`] is one render's: the program's
//! start, which is the same in both runs, falls out.
//!
//! `cargo xtask budget verify engine-instructions-<template> --candidate
//! <checkout> --into <directory>` counts the checkout's
//! `target/release/atomos-manual-build` on that template and judges the
//! count by the checkout's own row; the `bench` stage of the release tier
//! counts every template of the candidate beside validate's count
//! ([`super::instructions`]).

use std::path::Path;

use atomos_conformance::budgets;

use super::instructions::{self, summary};
use super::{Error, file, prepared};
use crate::process::Program;

/// The program counted, in a checkout.
pub const PROGRAM: &str = "target/release/atomos-manual-build";

/// The renders of the shorter of a template's two runs; the longer
/// renders twice as many.
pub const RENDERS: u32 = 20;

/// Each template counted, as the program names it, and the row of
/// `ci/budgets.tsv` its count is held to.
pub const ROWS: [(&str, &str); 3] = [
    ("firewall", "engine-instructions-firewall"),
    ("networkmanager", "engine-instructions-networkmanager"),
    ("site-page", "engine-instructions-site-page"),
];

/// A template's count, and the bound its row holds it to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Rendered {
    /// The template, as the program names it.
    pub template: &'static str,
    /// Its row of `ci/budgets.tsv`.
    pub row: &'static str,
    /// The instructions one render executes.
    pub count: u64,
    /// The most its row allows.
    pub bound: u64,
}

impl Rendered {
    /// Whether the count is within its bound.
    #[must_use]
    pub fn held(self) -> bool {
        self.count <= self.bound
    }

    /// The count and its verdict, as the bench says them.
    #[must_use]
    pub fn said(self) -> String {
        format!(
            "the template engine on {}: {} instructions a render, {} {} (ci/budgets.tsv, {})\n",
            self.template,
            self.count,
            if self.held() {
                "within its bound of"
            } else {
                "more than its bound of"
            },
            self.bound,
            self.row
        )
    }
}

/// The checkout's `atomos-manual-build` run under `valgrind`'s callgrind
/// over each template of `rows` -- [`ROWS`], or one of them --, twice, its
/// files kept in `into`, a
/// directory not there yet: each template's count of one render, and the
/// bound the checkout's own row gives it.
///
/// # Errors
///
/// [`Error`]: `into` there already, the program not built, a row not read,
/// or a run that failed or said no count.
pub fn counted(
    valgrind: &Path,
    checkout: &Path,
    into: &Path,
    rows: &[(&'static str, &'static str)],
) -> Result<Vec<Rendered>, Error> {
    if into.exists() {
        return Err(Error::Occupied(into.to_owned()));
    }
    let program = checkout.join(PROGRAM);
    if !program.is_file() {
        return Err(Error::Unbuilt {
            arm: "counted",
            path: program,
        });
    }
    std::fs::create_dir_all(into).map_err(file(into, "made"))?;
    let table = checkout.join(budgets::LIST);
    rows.iter()
        .map(|&(template, row)| {
            let bound = instructions::bound(&table, row)?;
            let once = run(valgrind, &program, template, RENDERS, into)?;
            let twice = run(valgrind, &program, template, 2 * RENDERS, into)?;
            Ok(Rendered {
                template,
                row,
                count: twice.saturating_sub(once) / u64::from(RENDERS),
                bound,
            })
        })
        .collect()
}

/// `program` run under `valgrind`'s callgrind, rendering `template`
/// `times` times, its file kept in `into`: the instructions it counted.
fn run(
    valgrind: &Path,
    program: &Path,
    template: &str,
    times: u32,
    into: &Path,
) -> Result<u64, Error> {
    let out = into.join(format!("{template}-{times}.out"));
    let run = Program::new(valgrind)
        .arg("--tool=callgrind")
        .arg(format!("--callgrind-out-file={}", out.display()))
        .arg(program)
        .args(["__engine", "render", "--template", template, "--times"])
        .arg(times.to_string());
    prepared(&run)?;
    let text = std::fs::read_to_string(&out).map_err(file(&out, "read"))?;
    summary(&text).ok_or_else(|| Error::Prepared {
        said: run.said(),
        why: format!("{} holds no `summary:` line of a count", out.display()),
    })
}

#[cfg(test)]
mod tests {
    use std::path::{Path, PathBuf};
    use std::process::ExitCode;

    use super::{PROGRAM, RENDERS, ROWS, Rendered, counted};

    /// A stand-in for Valgrind in `root`: it says, in the file
    /// `--callgrind-out-file=` names, `start` instructions and `each` more
    /// for every render its last argument asks, records its command line
    /// beside itself, and exits `status`.
    fn valgrind(root: &Path, (start, each): (u64, u64), status: u8) -> PathBuf {
        std::fs::create_dir_all(root).expect("made");
        let path = root.join(format!("valgrind-{status}"));
        atomos_testkit::executable::write(
            &path,
            format!(
                "#!/bin/sh\n\
                 out=${{2#--callgrind-out-file=}}\n\
                 printf '%s\\n' \"$*\" >> {asked}\n\
                 for times; do :; done\n\
                 printf 'summary: %s\\n' $(({start} + {each} * times)) > \"$out\"\n\
                 exit {status}\n",
                asked = root.join("asked").display()
            ),
            0o755,
        );
        path
    }

    /// A checkout in `root` whose program is built and whose table holds
    /// `rows`.
    fn checkout(root: &Path, rows: &str) -> PathBuf {
        let checkout = root.join("checkout");
        std::fs::create_dir_all(checkout.join("target/release")).expect("made");
        std::fs::create_dir_all(checkout.join("ci")).expect("made");
        std::fs::write(checkout.join(PROGRAM), "").expect("written");
        std::fs::write(
            checkout.join("ci/budgets.tsv"),
            format!(
                "# kind: data\n# columns:\tid\tquantity\tunit\tscope\tclass\tbound\tnoise\t\
                 instrument\tmeasurement\trule\tbreaker\t[accepted:]\t[follows:]\t[inputs:]\t\
                 why\n{rows}"
            ),
        )
        .expect("written");
        checkout
    }

    /// Every row of [`ROWS`], each with the bound `bound`.
    fn rows(bound: &str) -> String {
        ROWS.iter()
            .map(|(_, row)| {
                format!(
                    "{row}\tinstructions\tinstructions\tcrate:atomos-jinja\tcount-gate\t{bound}\t\
                     none\tcrates/atomos-ci/src/bench/engine.rs::counted\t0517\tSTD-PERF-03\t\
                     crates/atomos-ci/src/bench/engine.rs::\
                     an_engine_counting_more_instructions_than_its_bound_fails_the_gate\tcounted\n"
                )
            })
            .collect::<Vec<_>>()
            .concat()
    }

    /// `cargo xtask budget verify <row> --candidate <checkout> --into
    /// <into>/<row>` for every row of [`ROWS`], run as a person runs it with
    /// the stand-in: each row's status.
    fn asked(valgrind: &Path, checkout: &Path, into: &Path) -> Vec<ExitCode> {
        let words = |path: &Path| path.display().to_string();
        let (output, _kept) = atomos_output::Output::kept(false);
        ROWS.iter()
            .map(|(_, row)| {
                crate::bench::tests::ran_with(
                    &[
                        "budget".to_owned(),
                        "verify".to_owned(),
                        (*row).to_owned(),
                        "--candidate".to_owned(),
                        words(checkout),
                        "--into".to_owned(),
                        words(&into.join(row)),
                    ],
                    &output,
                    valgrind,
                )
            })
            .collect()
    }

    /// Verifies: REQ-ARG-6, `budget verify`'s rows of the template engine
    /// (decision 0285). Technique: partition -- each row with the
    /// candidate's checkout, and with a release build alone. Oracle: the
    /// tree -- each row counted on the checkout it names, refused unfed
    /// without `--candidate`.
    #[test]
    fn each_engine_row_counts_the_candidate_s_checkout_alone() {
        use crate::bench::tests::read;
        use crate::bench::{Misused, Task};

        for row in ROWS {
            assert_eq!(
                read(&format!("budget verify {} --candidate /c --into /i", row.1)),
                Ok(Ok(Task::CountEngine {
                    checkout: PathBuf::from("/c"),
                    into: PathBuf::from("/i"),
                    row
                })),
                "{row:?}"
            );
            assert_eq!(
                read(&format!("budget verify {} --atomos /a --into /i", row.1)),
                Ok(Err(Misused::Unfed {
                    row: row.1,
                    input: "a checkout's release build",
                    flag: "--candidate".to_owned(),
                })),
                "{row:?}"
            );
        }
    }

    /// Verifies: REQ-CI-6177. Technique: boundary -- one render's count at
    /// its rows' bound and one past it. Oracle: each row's own `<= <n>`:
    /// the bench's status 0 at the bound and 1 one instruction above it,
    /// the program's start falling out of the two runs' difference.
    #[test]
    fn an_engine_counting_more_instructions_than_its_bound_fails_the_gate() {
        let root = tempfile::tempdir().expect("a directory");
        let checkout = checkout(root.path(), &rows("<= 1000"));
        let at = valgrind(&root.path().join("at"), (777_777, 1000), 0);
        let past = valgrind(&root.path().join("past"), (5, 1001), 0);
        assert_eq!(
            asked(&at, &checkout, &root.path().join("at/into")),
            [ExitCode::SUCCESS; ROWS.len()]
        );
        assert_eq!(
            asked(&past, &checkout, &root.path().join("past/into")),
            [ExitCode::FAILURE; ROWS.len()]
        );
        let counts = counted(&at, &checkout, &root.path().join("again"), &ROWS).expect("counted");
        assert_eq!(counts.len(), ROWS.len());
        assert!(
            counts
                .iter()
                .all(|rendered| rendered.count == 1000 && rendered.held())
        );
        assert_eq!(
            counts[0].said(),
            "the template engine on firewall: 1000 instructions a render, within its bound of \
             1000 (ci/budgets.tsv, engine-instructions-firewall)\n"
        );
        assert!(
            Rendered {
                count: 1001,
                ..counts[2]
            }
            .said()
            .contains("site-page: 1001 instructions a render, more than its bound of 1000")
        );
        // The runs asked: callgrind, the program, each template at the
        // shorter and the longer count of renders, their files kept.
        let asked = std::fs::read_to_string(root.path().join("at/asked")).expect("read");
        let program = checkout.join(PROGRAM);
        assert!(
            asked
                .lines()
                .all(|line| line.starts_with("--tool=callgrind"))
        );
        assert!(asked.contains(&format!(
            "{} __engine render --template site-page --times {}",
            program.display(),
            2 * RENDERS
        )));
        assert!(root.path().join("again/networkmanager-20.out").is_file());
    }

    /// Technique: fault injection -- a directory there already, the
    /// program not built, a table without the rows, a run that fails, one
    /// that says no count. Oracle: §6a, each an error said, and the
    /// bench's status 1.
    #[test]
    fn an_engine_count_not_made_or_not_judged_is_said_and_fails() {
        let root = tempfile::tempdir().expect("a directory");
        let checkout = checkout(root.path(), &rows("<= 1000"));
        let good = valgrind(&root.path().join("good"), (0, 5), 0);
        let said = |result: Result<Vec<Rendered>, crate::bench::Error>| {
            result
                .err()
                .map_or_else(String::new, |error| atomos_error::said(&error))
        };
        std::fs::create_dir_all(root.path().join("there")).expect("made");
        assert!(
            said(counted(&good, &checkout, &root.path().join("there"), &ROWS))
                .contains("holds something already")
        );
        assert!(
            said(counted(&good, root.path(), &root.path().join("a"), &ROWS))
                .contains("target/release/atomos-manual-build is not there")
        );
        let failing = valgrind(&root.path().join("failing"), (0, 5), 1);
        assert!(
            said(counted(&failing, &checkout, &root.path().join("b"), &ROWS)).contains("failed")
        );
        let silent_root = root.path().join("silent");
        std::fs::create_dir_all(&silent_root).expect("made");
        let silent = silent_root.join("valgrind");
        atomos_testkit::executable::write(
            &silent,
            "#!/bin/sh\nprintf 'events: Ir\\n' > \"${2#--callgrind-out-file=}\"\n",
            0o755,
        );
        assert!(
            said(counted(&silent, &checkout, &root.path().join("c"), &ROWS))
                .contains("holds no `summary:` line")
        );
        let unruled = self::checkout(&root.path().join("unruled"), "");
        assert!(
            said(counted(&good, &unruled, &root.path().join("d"), &ROWS))
                .contains("holds no row engine-instructions-firewall")
        );
        assert_eq!(
            asked(&silent, &checkout, &root.path().join("e")),
            [ExitCode::FAILURE; ROWS.len()]
        );
    }

    /// Technique: example-based, the repository's own table. Oracle: each
    /// row reads as the count gate the bench judges, its bound a whole
    /// number of instructions.
    #[test]
    fn the_repository_s_rows_are_counts_the_bench_can_judge() {
        let table = concat!(env!("CARGO_MANIFEST_DIR"), "/../../ci/budgets.tsv");
        for (_, row) in ROWS {
            assert!(
                super::instructions::bound(Path::new(table), row).is_ok_and(|bound| bound > 0),
                "{row}"
            );
        }
    }
}
