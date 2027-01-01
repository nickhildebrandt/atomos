// SPDX-License-Identifier: Apache-2.0

//! The synthetic heavy user project written and measured (decision 0279
//! section 4, STD-PERF-03): the project itself is `atomos_synthetic`'s, a
//! pure function of its scale; here it is written into a directory
//! (`cargo xtask build synthetic --scale <scale>`), and planned by a
//! version's `atomos validate --plan` at the scales [`SCALES`], the scales
//! taken in turn round by round, one way and back, so that a load that
//! rises or falls over the measurement weighs on every scale alike
//! (`cargo xtask budget verify synthetic-processor-exponent --atomos
//! <atomos>`): the steps each scale's plan holds and the processor time
//! each run took, and the exponent of each quantity's growth, which
//! `ci/budgets.tsv` records -- its row [`ROW`] a measurement, said and
//! never judged.

use std::fs::File;
use std::path::{Path, PathBuf};
use std::time::Duration;

use super::{Error, file};
use crate::process::Program;

/// The row of `ci/budgets.tsv` the measurement records: the exponent of
/// the processor time's growth, a measurement.
pub const ROW: &str = "synthetic-processor-exponent";

/// The scales measured.
pub const SCALES: [usize; 4] = [1, 2, 4, 8];

/// The longest a run may plan before it is ended and failed: ten minutes,
/// some twenty times the longest scale's plan on a build VM (measurement
/// 0346).
const DEADLINE: Duration = Duration::from_secs(600);

/// The project at `scale` written into `into`, a directory not there yet:
/// the count of its files.
///
/// # Errors
///
/// A directory or file that could not be made, or `into` already there.
pub fn write(scale: usize, into: &Path) -> Result<usize, Error> {
    if into.exists() {
        return Err(Error::Occupied(into.to_owned()));
    }
    let tree = atomos_synthetic::project(scale);
    for (path, text) in &tree {
        let path = into.join(path);
        let parent = path.parent().unwrap_or(into);
        std::fs::create_dir_all(parent).map_err(file(parent, "made"))?;
        std::fs::write(&path, text).map_err(file(&path, "written"))?;
    }
    Ok(tree.len())
}

/// One scale measured.
#[derive(Debug, Clone, PartialEq)]
pub struct Point {
    /// The scale.
    pub scale: usize,
    /// The steps its plan holds, the same in every run.
    pub steps: usize,
    /// Each run's processor time, in seconds, in the order they ran.
    pub processor: Vec<f64>,
}

impl Point {
    /// The median of its runs' processor time.
    #[must_use]
    pub fn median(&self) -> f64 {
        super::median(&self.processor)
    }
}

/// The exponents of the points' growth: the steps', and the processor
/// time's, its medians'.
#[must_use]
pub fn exponents(points: &[Point]) -> (Option<f64>, Option<f64>) {
    let of = |quantity: &dyn Fn(&Point) -> f64| {
        let fitted: Vec<(f64, f64)> = points
            .iter()
            .map(|point| {
                (
                    f64::from(u32::try_from(point.scale).unwrap_or(u32::MAX)),
                    quantity(point),
                )
            })
            .collect();
        atomos_synthetic::exponent(&fitted)
    };
    (
        of(&|point| f64::from(u32::try_from(point.steps).unwrap_or(u32::MAX))),
        of(&Point::median),
    )
}

/// The project at each of `scales` written under `into`, a directory not
/// there yet, and planned by `atomos` `rounds` times a scale, the scales in
/// turn: one way in an even round, back in an odd one.
///
/// # Errors
///
/// A directory or file that could not be made; a run that could not be
/// started, did not end within its deadline, or failed; a run that went
/// unaccounted; or a scale whose plan held other steps from run to run.
pub fn measured(
    atomos: &Path,
    (scales, rounds): (&[usize], usize),
    into: &Path,
) -> Result<Vec<Point>, Error> {
    if into.exists() {
        return Err(Error::Occupied(into.to_owned()));
    }
    let mut points: Vec<(PathBuf, Point)> = Vec::new();
    for &scale in scales {
        let project = into.join(format!("scale-{scale}"));
        write(scale, &project)?;
        points.push((
            project,
            Point {
                scale,
                steps: 0,
                processor: Vec::new(),
            },
        ));
    }
    for round in 0..rounds {
        let order: Vec<usize> = if round % 2 == 0 {
            (0..points.len()).collect()
        } else {
            (0..points.len()).rev().collect()
        };
        for at in order {
            let (project, point) = &mut points[at];
            let (steps, processor) = planned(atomos, project, round)?;
            if point.processor.is_empty() {
                point.steps = steps;
            } else if point.steps != steps {
                return Err(Error::Prepared {
                    said: format!("{} validate {} --plan", atomos.display(), project.display()),
                    why: format!(
                        "it planned {steps} steps where it planned {} before",
                        point.steps
                    ),
                });
            }
            point.processor.push(processor);
        }
    }
    Ok(points.into_iter().map(|(_, point)| point).collect())
}

/// `atomos validate <project> --plan`, run once in round `round`: the steps
/// it planned, and the processor time it took, in seconds.
fn planned(atomos: &Path, project: &Path, round: usize) -> Result<(usize, f64), Error> {
    let log_path = project.with_extension(format!("{round}.log"));
    let log = File::create(&log_path).map_err(file(&log_path, "made"))?;
    let program = Program::new(atomos)
        .arg("validate")
        .arg(project)
        .arg("--plan")
        .current_dir(project);
    let mut started = program.start(&log, None)?;
    let exit = started.finished(
        &mut atomos_syscall_process::supervision::Deadline::within(DEADLINE),
        None,
    )?;
    let printed = std::fs::read_to_string(&log_path).map_err(file(&log_path, "read"))?;
    if !exit.success() {
        return Err(Error::Prepared {
            said: program.said(),
            why: format!(
                "it ended with status {}, as {} says",
                exit.status(),
                log_path.display()
            ),
        });
    }
    let processor = started.processor().ok_or(Error::Unaccounted)?;
    Ok((
        atomos_synthetic::steps_planned(&printed),
        processor.as_secs_f64(),
    ))
}

/// The points and their exponents, as `budget verify` says them.
#[must_use]
pub fn said(points: &[Point]) -> String {
    use std::fmt::Write as _;
    let mut text = String::new();
    for point in points {
        let (low, high) = point
            .processor
            .iter()
            .fold((f64::INFINITY, 0.0_f64), |(low, high), &each| {
                (low.min(each), high.max(each))
            });
        let _ = writeln!(
            text,
            "scale {}: {} steps, {:.2} s of the processor (median of {}; {low:.2} to {high:.2})",
            point.scale,
            point.steps,
            point.median(),
            point.processor.len()
        );
    }
    let (steps, processor) = exponents(points);
    let shown =
        |exponent: Option<f64>| exponent.map_or_else(|| "-".to_owned(), |k| format!("{k:.3}"));
    let _ = writeln!(
        text,
        "exponents: steps {}, processor time {}",
        shown(steps),
        shown(processor)
    );
    text
}

#[cfg(test)]
mod tests {
    use super::{Error, Point, exponents, measured, said, write};

    // Technique: example-based, with a boundary. Oracle: the tree written
    // is the tree generated, file for file; a directory already there is
    // refused.
    #[test]
    fn the_tree_is_written_into_a_directory_of_its_own() {
        let scratch = tempfile::tempdir().expect("a scratch directory");
        let into = scratch.path().join("synthetic");
        let written = write(1, &into).expect("written");
        assert_eq!(written, atomos_synthetic::project(1).len());
        for (path, text) in atomos_synthetic::project(1) {
            assert_eq!(
                std::fs::read_to_string(into.join(&path)).expect("read"),
                text
            );
        }
        assert!(matches!(write(1, &into), Err(Error::Occupied(_))));
    }

    /// A stand-in for `atomos` in `root`: it plans ten steps a machine file
    /// of the project it is asked, and fails where `fails` names its
    /// project's directory, or plans one more each run where `wavers`.
    fn stand_in(root: &std::path::Path, fails: &str, wavers: &str) -> std::path::PathBuf {
        let path = root.join(format!("atomos-{fails}-{wavers}"));
        let script = format!(
            "#!/bin/sh\n\
             cd \"$2\" || exit 3\n\
             case \"$2\" in *{fails}) exit 4 ;; esac\n\
             n=$(ls *.atomos.yaml | wc -l)\n\
             case \"$2\" in *{wavers}) n=$((n + $(cat ../waver 2>/dev/null || echo 0))); \
             echo $((n + 1)) > ../waver ;; esac\n\
             printf '\\342\\224\\202 Build steps   %s \\342\\224\\202\\n' $((n * 10))\n"
        );
        atomos_testkit::executable::write(&path, script, 0o755);
        path
    }

    // Technique: example-based over a stand-in whose plan grows linearly,
    // and fault injection: a run that fails, a plan that wavers. Oracle:
    // ten steps a machine, sixteen machines a scale; each scale measured
    // every round; the exponent of a linear growth one.
    #[test]
    fn each_scale_is_planned_every_round_and_its_growth_fitted() {
        let root = tempfile::tempdir().expect("a directory");
        let atomos = stand_in(root.path(), "never", "never");
        let points = measured(&atomos, (&[1, 2], 3), &root.path().join("m")).expect("measured");
        assert_eq!(
            points
                .iter()
                .map(|point| (point.scale, point.steps, point.processor.len()))
                .collect::<Vec<_>>(),
            [(1, 160, 3), (2, 320, 3)]
        );
        let (steps, _) = exponents(&points);
        assert!(steps.is_some_and(|k| (k - 1.0).abs() < 1e-12), "{steps:?}");
        let text = said(&points);
        assert!(text.contains("scale 2: 320 steps"), "{text}");
        assert!(text.contains("exponents: steps 1.000"), "{text}");
        assert!(matches!(
            measured(&atomos, (&[1], 1), &root.path().join("m")),
            Err(Error::Occupied(_))
        ));
        let failing = stand_in(root.path(), "scale-2", "never");
        let failed = measured(&failing, (&[1, 2], 1), &root.path().join("f"))
            .map_err(|error| atomos_error::said(&error));
        assert!(
            failed
                .as_ref()
                .is_err_and(|said| said.contains("ended with status 4")),
            "{failed:?}"
        );
        // As a person runs it: the four scales, six rounds, said; and a
        // run that fails, the bench's failure.
        // What the bench says, kept: the test reads what it wrote.
        let (output, _kept) = atomos_output::Output::kept(false);
        let asked = |atomos: &std::path::Path, into: &str| {
            [
                "budget".to_owned(),
                "verify".to_owned(),
                super::ROW.to_owned(),
                "--atomos".to_owned(),
                atomos.display().to_string(),
                "--into".to_owned(),
                root.path().join(into).display().to_string(),
            ]
        };
        assert_eq!(
            crate::bench::tests::ran(&asked(&atomos, "whole"), &output),
            std::process::ExitCode::SUCCESS
        );
        assert_eq!(
            crate::bench::tests::ran(&asked(&failing, "failed"), &output),
            std::process::ExitCode::FAILURE
        );
        let wavering = stand_in(root.path(), "never", "scale-1");
        let wavered = measured(&wavering, (&[1], 2), &root.path().join("w"))
            .map_err(|error| atomos_error::said(&error));
        assert!(
            wavered
                .as_ref()
                .is_err_and(|said| said.contains("where it planned 160 before")),
            "{wavered:?}"
        );
    }

    // Technique: example-based. Oracle: the median, the range, and no
    // exponent from one scale alone.
    #[test]
    fn a_measurement_is_said_with_its_medians_and_exponents() {
        let points = [Point {
            scale: 1,
            steps: 10,
            processor: vec![0.5, 0.25, 1.0],
        }];
        assert_eq!(
            said(&points),
            "scale 1: 10 steps, 0.50 s of the processor (median of 3; 0.25 to 1.00)\n\
             exponents: steps -, processor time -\n"
        );
    }
}
