// SPDX-License-Identifier: Apache-2.0

//! What the driver's own commands of the jobs' liveness keep, through a
//! machine that stands in for systemd: a run's start and end recorded by
//! `__schedule began` and `__schedule ended`, and the machine's reading kept by
//! `jobs-read`. The oracle is the brief jobsalive's item 1 with its addenda
//! (assurance-r5, -r6, -r14).

use jiff::{SignedDuration, Timestamp};

use super::{age, ends, reading};
use crate::schedule::JOBS;

/// The moment the test reads at.
fn now() -> Timestamp {
    "2026-12-31T06:00:00Z".parse().expect("a moment")
}

/// A machine of the test's own: named `atomos-build4`, its systemd
/// answering what `answer` holds, its journal `lines` of the judged
/// budgets' service after the one cursor it gives.
struct Machine {
    answer: Result<String, String>,
    lines: Vec<String>,
}

impl super::reading::Machine for Machine {
    fn name(&self) -> Result<String, super::reading::Unasked> {
        Ok("atomos-build4".to_owned())
    }

    fn units(&self, _units: &[String]) -> Result<String, super::reading::Unasked> {
        self.answer.clone().map_err(|why| super::reading::Unasked {
            asked: "systemctl".to_owned(),
            why,
        })
    }

    fn cursor(&self) -> Result<String, super::reading::Unasked> {
        Ok("s=1;i=2".to_owned())
    }

    fn said(&self, unit: &str, cursor: &str) -> Result<Vec<String>, super::reading::Unasked> {
        assert_eq!((unit, cursor), ("atomos-budgets-judged.service", "s=1;i=2"));
        Ok(self.lines.clone())
    }
}

/// Verifies: REQ-CI-6241, REQ-CI-6239. Technique: scenario through what the
/// commands run, the machine a stand-in -- a run of the judged budgets' service
/// ended by its machine's shutdown: `__schedule ended budgets-judged` records
/// it, its own line said; `jobs-read` keeps the machine's reading, the end in
/// it, said a line a job installed, both records the account's alone; with
/// systemd unasked, its answer out of form, a record of ends out of form, or no
/// room for the reading, each refused.
#[test]
fn a_run_s_end_and_the_machine_s_reading_are_kept_beneath_the_home() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let home = directory.path();
    let machine = Machine {
        answer: Ok(
            "Id=atomos-budgets-judged.service\nLoadState=loaded\nUnitFileState=static\n\
                    ActiveState=inactive\nResult=signal\nNRestarts=0\n"
                .to_owned(),
        ),
        lines: vec!["error: the budgets step was ended".to_owned()],
    };
    let variable = |name: &'static str| match name {
        "SERVICE_RESULT" => Some("signal".to_owned()),
        "EXIT_CODE" => Some("killed".to_owned()),
        "EXIT_STATUS" => Some("TERM".to_owned()),
        "INVOCATION_ID" => Some("9bc1ca59b0904f4b869efb04178b4175".to_owned()),
        _ => None,
    };
    ends::began(home, "budgets-judged", &variable, &machine).expect("recorded");
    let end = ends::ended(home, "budgets-judged", &variable, &machine, now()).expect("recorded");
    assert!(matches!(
        ends::ended(home, "no-such-job", &variable, &machine, now()),
        Err(ends::Unrecorded::Unnamed(_))
    ));
    assert_eq!(
        end.how(),
        "was ended by the signal TERM, its last line \"error: the budgets step was ended\""
    );
    let (taken, path) = reading::keep(home, &machine, now()).expect("kept");
    assert_eq!(path, home.join(ends::STATE).join(reading::READING));
    // Both records the account's alone: the run's last line is in each.
    for kept in [
        &path,
        &ends::path(&home.join(ends::STATE), "budgets-judged"),
    ] {
        let mode = std::os::unix::fs::PermissionsExt::mode(
            &std::fs::metadata(kept).expect("kept").permissions(),
        );
        assert_eq!(mode & 0o777, super::RECORDS, "{}", kept.display());
    }
    let kept = reading::read(&std::fs::read_to_string(&path).expect("kept")).expect("a reading");
    assert_eq!(kept, taken);
    assert_eq!(
        (kept.machine.as_str(), kept.read, kept.code.clone()),
        ("atomos-build4", now(), reading::own_code())
    );
    assert_eq!(kept.jobs.len(), JOBS.len());
    let judged = kept
        .jobs
        .iter()
        .find(|seen| seen.job == "budgets-judged")
        .expect("its row");
    assert_eq!((judged.ended.as_ref(), judged.good), (Some(&end), None));
    assert_eq!(
        reading::lines(&kept),
        [
            "budgets-judged: static, inactive, systemd's result signal, restarted 0 time(s); its \
          last run recorded at 2026-12-31T06:00:00Z, was ended by the signal TERM, its last line \
          \"error: the budgets step was ended\""
        ]
    );
    let unasked = Machine {
        answer: Err("Failed to connect to bus".to_owned()),
        lines: Vec::new(),
    };
    assert!(matches!(
        reading::keep(home, &unasked, now()),
        Err(reading::Untaken::Unasked(_))
    ));
    let unread = Machine {
        answer: Ok("LoadState=loaded\n".to_owned()),
        lines: Vec::new(),
    };
    assert!(matches!(
        reading::keep(home, &unread, now()),
        Err(reading::Untaken::Answer(_))
    ));
    std::fs::write(ends::path(&home.join(ends::STATE), "budgets-judged"), "x\n").expect("written");
    assert!(matches!(
        reading::keep(home, &machine, now()),
        Err(reading::Untaken::Ends(_))
    ));
    std::fs::remove_file(ends::path(&home.join(ends::STATE), "budgets-judged")).expect("removed");
    std::fs::remove_file(&path).expect("removed");
    std::fs::create_dir(&path).expect("made");
    assert!(matches!(
        reading::keep(home, &machine, now()),
        Err(reading::Untaken::Written { .. })
    ));
}

/// Verifies: REQ-CI-6242. Technique: boundary values of an age as a person
/// reads it.
#[test]
fn an_age_is_said_in_its_largest_units() {
    assert_eq!(age(SignedDuration::from_secs(-5)), "0\u{a0}s");
    assert_eq!(age(SignedDuration::from_secs(59 * 60 + 59)), "59\u{a0}min");
    assert_eq!(age(SignedDuration::from_hours(1)), "1\u{a0}h");
    assert_eq!(age(SignedDuration::from_hours(49)), "2\u{a0}d 1\u{a0}h");
}
