// SPDX-License-Identifier: Apache-2.0

//! How the flakes stage's rounds admit their programs beside the run's other
//! jobs: by the run's one admission of its test programs
//! ([`crate::programs::pool::Admission`]), the machine's room and the run's
//! jobserver, which the driver that started the job tells it to draw on
//! ([`crate::inputs::JOBSERVER`]), each program by the cores the machine's
//! history measured it to keep busy (REQ-CI-6111).

use std::path::Path;

use super::Error;
use super::rounds::{self, Setting, Unit};
use crate::model::Tier;
use crate::programs::pool::Pool;
use crate::programs::schedule::Pending;

/// The file of the machine's history its test programs' runs are kept in,
/// in the directory `ATOMOS_CI_HISTORY` names, as the runner of the test
/// steps keeps them (`ci/legacy.sh`'s `machine_program_times`).
pub const PROGRAM_TIMES: &str = "programs.tsv";

/// The cores each of `units` keeps busy, as the machine's history `text`
/// measured it in the tier `tier` (the runner's
/// [`crate::programs::kept::Measured::need`]): the
/// most any program of its crate built as it is -- its file's name without
/// cargo's hash, in the test programs' build -- kept busy in its last
/// passing runs, whatever it was handed, as the rounds hand each other
/// words, measured; `share` where none passed, the cores each of the most
/// programs at once is given, never measured.
#[must_use]
pub fn needs(units: &[Unit], text: &str, tier: &str, share: f64) -> Vec<Pending> {
    let measured = crate::programs::kept::measured(text, tier);
    units
        .iter()
        .map(|unit| {
            let stem = crate::programs::bound::stem(&unit.program.to_string_lossy()).to_owned();
            measured
                .iter()
                .filter(|(key, _)| {
                    let parts: Vec<&str> = key.split(' ').collect();
                    parts.first() == Some(&unit.krate.as_str())
                        && parts.get(1) == Some(&crate::plan::TARGET)
                        && parts.get(2) == Some(&&*stem)
                })
                .filter(|(_, runs)| !runs.passed.is_empty())
                .map(|(_, runs)| runs.need(share))
                .reduce(f64::max)
                .map_or(
                    Pending {
                        need: share,
                        measured: false,
                    },
                    |need| Pending {
                        need,
                        measured: true,
                    },
                )
        })
        .collect()
}

/// How the programs of `setting` are admitted in a run of `tier`: by the
/// run's one admission of its test programs ([`drawing_of`]), each by the
/// cores the machine's history measured it to keep busy ([`needs`], the
/// history the run names in `ATOMOS_CI_HISTORY`, its times kept under
/// `ATOMOS_CI_KEPT`'s tier); a job started outside a run admits them by
/// its count at once alone. The rounds and their admission said to `say`
/// before they begin.
///
/// # Errors
///
/// [`Error::Unpooled`], [`Error::Drawn`], [`Error::Ran`]: as
/// [`drawing_of`] says.
pub(super) fn of(
    setting: &Setting<'_>,
    tier: Tier,
    say: &mut dyn FnMut(&str),
) -> Result<rounds::Admission, Error> {
    say(&super::announced(setting));
    let history = history_in(std::env::var_os("ATOMOS_CI_HISTORY").as_deref());
    let kept_tier = std::env::var(crate::inputs::KEPT).unwrap_or_else(|_| tier.word().to_owned());
    #[expect(
        clippy::cast_precision_loss,
        reason = "a count of processors and of programs at once, far below 2^52"
    )]
    let share = setting.processors as f64 / setting.jobs.max(1) as f64;
    let admission = rounds::Admission {
        drawing: drawing_of(
            std::env::var(crate::inputs::JOBSERVER).ok().as_deref(),
            crate::programs::pool::Pool::of_environment,
        )?,
        needs: needs(setting.units, &history, &kept_tier, share),
    };
    say(&admitted(&admission));
    Ok(admission)
}

/// The run's admission the rounds draw on, as the driver that started the
/// job tells it, `handed` ([`crate::inputs::JOBSERVER`]): the room and the
/// jobserver `open` finds named in the environment, where the driver
/// started it ([`crate::inputs::DRAWN`]); none outside a run, where the
/// job is told nothing, so that it admits its programs by their count at
/// once alone.
///
/// # Errors
///
/// [`Error::Unpooled`]: the driver started the job, and no jobserver is
/// named, which would admit the programs by their count beside the
/// run's other jobs. [`Error::Drawn`]: `handed` says neither.
/// [`Error::Ran`]: the jobserver named could not be opened.
pub fn drawing_of(
    handed: Option<&str>,
    open: impl FnOnce() -> Result<Option<Pool>, crate::programs::pool::Error>,
) -> Result<Option<crate::programs::pool::Admission>, Error> {
    match handed {
        None => Ok(None),
        Some(crate::inputs::DRAWN) => {
            let pool = open()
                .map_err(rounds::Error::Pool)?
                .ok_or(Error::Unpooled)?;
            Ok(Some(crate::programs::pool::Admission::new(Some(pool))))
        }
        Some(other) => Err(Error::Drawn(other.to_owned())),
    }
}

/// The machine's history of the test programs' runs ([`PROGRAM_TIMES`])
/// in `directory`, where the driver keeps it (`ATOMOS_CI_HISTORY`):
/// nothing where none is named or it cannot be read, so that every
/// program needs its share.
pub(super) fn history_in(directory: Option<&std::ffi::OsStr>) -> String {
    directory
        .and_then(|directory| {
            std::fs::read_to_string(Path::new(directory).join(PROGRAM_TIMES)).ok()
        })
        .unwrap_or_default()
}

/// How the rounds' programs are admitted, as a run says it before they
/// begin.
pub(super) fn admitted(admission: &rounds::Admission) -> String {
    let total: f64 = admission.needs.iter().map(|pending| pending.need).sum();
    format!(
        "flakes: {}, their programs measured to keep {total:.1} cores busy together",
        if admission.drawing.is_some() {
            "each program admitted by the room and the run's jobserver by the cores it keeps busy"
        } else {
            "started outside a run: the programs admitted by their count at once alone"
        }
    )
}

#[cfg(test)]
mod tests {
    use std::path::PathBuf;

    use super::{PROGRAM_TIMES, admitted, drawing_of, history_in, needs};
    use crate::flakes::Error;
    use crate::flakes::rounds::{self, Unit};
    use crate::programs::pool::{self, Pool};
    use crate::programs::schedule::Pending;

    /// Verifies: REQ-CI-6111. Technique: partition of what the machine's
    /// history says of a program -- passed in the tier, passed only in
    /// another, a program of another build, one of another crate's of the
    /// same name, nothing. Oracle: the runner's rule
    /// ([`crate::programs::kept::Measured::need`]) -- the most cores its
    /// own crate's last passing runs kept busy, whatever it was handed,
    /// measured; the share of one of the most programs at once where it
    /// never passed, never measured.
    #[test]
    fn each_program_needs_what_the_machine_s_history_measured() {
        let line = |tier: &str, cores: &str, key: &str| {
            let mut line = crate::programs::kept::RUN_FORM
                .write(["1798000000", tier, "abc1234", "4.0", "ok", cores, key])
                .expect("written");
            line.push('\n');
            line
        };
        let history = [
            line("feature", "3.50", "atomos-a target alpha 0123456789ab"),
            line("feature", "1.25", "atomos-a target alpha ba9876543210"),
            line("release", "9.00", "atomos-a target beta 0123456789ab"),
            line("feature", "7.00", "atomos-a coverage gamma 0123456789ab"),
            line("feature", "9.00", "atomos-b target alpha 0123456789ab"),
        ]
        .concat();
        let program = |stem: &str| Unit {
            program: PathBuf::from(format!(
                "/r/target/flakes/debug/deps/{stem}-0123456789abcdef"
            )),
            directory: PathBuf::from("/r/crates/atomos-a"),
            krate: "atomos-a".to_owned(),
            target: format!("test/{stem}"),
            tests: None,
        };
        let units = [program("alpha"), program("beta"), program("gamma")];
        let measured = |need: f64| Pending {
            need,
            measured: true,
        };
        let never = |need: f64| Pending {
            need,
            measured: false,
        };
        assert_eq!(
            needs(&units, &history, "feature", 4.0),
            [measured(3.5), never(4.0), never(4.0)]
        );
        assert_eq!(needs(&units, "", "feature", 2.0), [never(2.0); 3]);
    }

    /// Verifies: REQ-CI-6111. Technique: partition of where the machine's
    /// history is -- in the directory named, in none named, in a directory
    /// that holds none. Oracle: specification -- the programs' history is
    /// read where the driver keeps it, and nothing elsewhere.
    #[test]
    fn the_programs_history_is_read_where_the_driver_keeps_it() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        std::fs::write(directory.path().join(PROGRAM_TIMES), "kept\n").expect("written");
        assert_eq!(history_in(Some(directory.path().as_os_str())), "kept\n");
        assert_eq!(history_in(None), "");
        let empty = tempfile::tempdir().expect("a directory of the test's own");
        assert_eq!(history_in(Some(empty.path().as_os_str())), "");
    }

    /// Verifies: REQ-CI-6111. Technique: partition by whether the run's
    /// admission is drawn on. Oracle: specification -- the run says how
    /// its programs are admitted and the cores they were measured to keep
    /// busy together.
    #[test]
    fn the_rounds_say_how_their_programs_are_admitted() {
        let need = |need: f64| Pending {
            need,
            measured: true,
        };
        let drawing = rounds::Admission {
            drawing: Some(crate::programs::pool::Admission::new(None)),
            needs: vec![need(1.5), need(2.0)],
        };
        assert_eq!(
            admitted(&drawing),
            "flakes: each program admitted by the room and the run's jobserver by the cores it keeps busy, their programs measured to keep 3.5 cores busy together"
        );
        let counting = rounds::Admission {
            drawing: None,
            needs: vec![need(1.0)],
        };
        assert_eq!(
            admitted(&counting),
            "flakes: started outside a run: the programs admitted by their count at once alone, their programs measured to keep 1.0 cores busy together"
        );
    }

    /// Verifies: REQ-CI-6111. Technique: decision table over what the
    /// driver handed the job and whether the environment names a
    /// jobserver. Oracle: specification -- a job the driver started draws
    /// on the run's admission and refuses to go where no jobserver is
    /// named; a job started outside a run admits by count alone, whatever
    /// the environment names; any other word is refused.
    #[test]
    fn a_job_the_driver_started_refuses_to_go_without_the_run_s_jobserver() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let server = atomos_syscall_process::jobserver::Server::new_in(directory.path(), 1)
            .expect("the run's jobserver");
        let named = atomos_syscall_process::jobserver::Named::Fifo(server.path().to_path_buf());
        let drawn = drawing_of(Some(crate::inputs::DRAWN), || {
            Ok(Some(Pool::opened(&named).expect("opened")))
        })
        .expect("drawn");
        assert!(drawn.as_ref().and_then(pool::Admission::pool).is_some());
        assert!(matches!(
            drawing_of(Some(crate::inputs::DRAWN), || Ok(None)),
            Err(Error::Unpooled)
        ));
        let unpiped = || pool::Error::Unpiped {
            path: "/dev/null".to_owned(),
        };
        assert!(matches!(
            drawing_of(Some(crate::inputs::DRAWN), || Err(unpiped())),
            Err(Error::Ran(rounds::Error::Pool(pool::Error::Unpiped { .. })))
        ));
        assert!(
            drawing_of(None, || Ok(Some(Pool::opened(&named).expect("opened"))))
                .expect("outside a run")
                .is_none()
        );
        assert!(matches!(
            drawing_of(Some("none"), || Ok(None)),
            Err(Error::Drawn(word)) if word == "none"
        ));
    }
}
