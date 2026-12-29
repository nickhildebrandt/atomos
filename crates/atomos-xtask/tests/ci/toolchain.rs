// SPDX-License-Identifier: Apache-2.0

//! The toolchain's jobs as a run starts them: the release tier's job of
//! the toolchain's currency held to the machine's snapshot, and the
//! candidate stage's job of Rust's next release, which skips saying why;
//! and the release tier's other job of the calendar, the lists' debts
//! against the day (decision 0412 point 6).

use atomos_testkit::run::Run;

use crate::{Fixture, PINNED, PROGRAM, TOOLS};

/// Verifies: REQ-CI-590. Technique: scenario. Oracle: specification -- the
/// release tier's job of the toolchain's currency, started as a run starts
/// it, holds the index's pin to the stable release the machine's snapshot
/// says and the day it came out, and says what it found.
#[test]
fn the_release_tier_s_toolchain_job_holds_the_pin_to_the_snapshot() {
    let fixture = Fixture::new(TOOLS);
    fixture.audited();
    let said = Run::new("date")
        .args(["-u", "+%Y-%m-%dT%H:%M:%SZ"])
        .output()
        .expect("date ran");
    let snapshot = fixture.rustup().join("atomos-toolchain-snapshot");
    std::fs::create_dir_all(&snapshot).expect("made");
    std::fs::write(snapshot.join(atomos_ci::snapshot::STAMP), &said.stdout).expect("stamped");
    std::fs::write(
        snapshot.join(atomos_ci::snapshot::FORM),
        format!(
            "{} {}",
            atomos_ci::snapshot::TOOLCHAIN_FORM,
            String::from_utf8_lossy(&said.stdout)
        ),
    )
    .expect("its form said");
    let run = fixture.directory.path().join("run");
    let job = |stable: &str| {
        std::fs::write(snapshot.join(atomos_ci::snapshot::STABLE), stable).expect("written");
        fixture.xtask(
            &["__job", "contract/toolchain"],
            &[
                ("ATOMOS_CI_TIER", "release"),
                ("ATOMOS_CI_STRICT", "1"),
                ("ATOMOS_CI_RUN", run.to_str().expect("a UTF-8 path")),
                ("ATOMOS_CI_DRIVER", PROGRAM),
            ],
        )
    };
    let current = job(&format!("1.98.0 2026-08-20\n{PINNED} 2026-12-11\n"));
    assert_eq!(current.code, Some(0), "{current:?}");
    assert!(
        current
            .output
            .contains(&format!("the pin, {PINNED}, is the current stable release")),
        "{current:?}"
    );
    // A release after it, out long ago: due, and the job fails.
    let behind = job("1.99.0 2025-12-11\n1.100.0 2026-01-01\n");
    assert_eq!(behind.code, Some(1), "{behind:?}");
    assert!(
        behind.output.contains(
            "pinned to 1.99.0 but Rust 1.100.0 came out on 2026-01-01, the current stable \
             release 1.100.0: taken, due since 2026-01-08"
        ),
        "{behind:?}"
    );
}

/// Verifies: REQ-CI-6170. Technique: scenario -- the release tier's job
/// of the lists' debts, started as a run starts it, over the fixture's
/// lists and over them with a debt whose day has passed. Oracle:
/// specification (decision 0412 points 6 and 9) -- the release tier
/// refuses a debt past its day, says it, and passes the lists without one.
#[test]
fn the_release_tier_s_expiry_job_refuses_a_debt_past_its_day() {
    let fixture = Fixture::new(TOOLS);
    fixture.audited();
    let run = fixture.directory.path().join("run");
    let job = || {
        fixture.xtask(
            &["__job", "contract/expiry"],
            &[
                ("ATOMOS_CI_TIER", "release"),
                ("ATOMOS_CI_STRICT", "1"),
                ("ATOMOS_CI_RUN", run.to_str().expect("a UTF-8 path")),
                ("ATOMOS_CI_DRIVER", PROGRAM),
            ],
        )
    };
    let held = job();
    assert_eq!(held.code, Some(0), "{held:?}");
    assert!(
        held.output
            .contains("0 debt(s) of the lists of ci/ past their last day"),
        "{held:?}"
    );
    fixture.write(
        "ci/expired.tsv",
        "# kind: exceptions\n# columns:\tpath\twhy\na.rs\tuntil: 2026-01-07\trow: M0.1\twhy\n",
    );
    fixture.git(&["add", "ci/expired.tsv"]);
    let refused = job();
    assert_eq!(refused.code, Some(1), "{refused:?}");
    assert!(
        refused.output.contains(
            "ci/expired.tsv:3: a.rs expired on 2026-01-07: end the breach and take the row off"
        ) && refused
            .output
            .contains("1 debt(s) of the lists of ci/ past their last day"),
        "{refused:?}"
    );
}

/// Verifies: REQ-CI-15. Technique: scenario -- the candidate stage's job
/// as a run starts it, `cargo xtask __job candidate/tree`, over a current
/// toolchain snapshot of the fixture's own, which records no candidate,
/// and over it once it is not current. Oracle: specification -- roadmap
/// M0.279 and its review (finding 7): the job skips, and where the
/// snapshot is not current it says so, not that no candidate is recorded.
#[test]
fn the_candidate_job_skips_naming_why_it_takes_no_candidate() {
    let fixture = Fixture::new(TOOLS);
    // A current toolchain snapshot of the fixture's own, which records
    // the stable releases and no candidate.
    let said = Run::new("date")
        .args(["-u", "+%Y-%m-%dT%H:%M:%SZ"])
        .output()
        .expect("date ran");
    let snapshot = fixture.rustup().join("atomos-toolchain-snapshot");
    std::fs::create_dir_all(&snapshot).expect("made");
    std::fs::write(snapshot.join(atomos_ci::snapshot::STAMP), &said.stdout).expect("stamped");
    std::fs::write(
        snapshot.join(atomos_ci::snapshot::FORM),
        format!(
            "{} {}",
            atomos_ci::snapshot::TOOLCHAIN_FORM,
            String::from_utf8_lossy(&said.stdout)
        ),
    )
    .expect("its form said");
    std::fs::write(
        snapshot.join(atomos_ci::snapshot::STABLE),
        format!("{PINNED} 2026-12-11\n"),
    )
    .expect("written");
    let run = fixture.directory.path().join("run");
    let skips = fixture.directory.path().join("skips");
    let history = fixture.history();
    let job = || {
        let said = fixture.xtask(
            &["__job", "candidate/tree"],
            &[
                ("ATOMOS_CI_TIER", "feature"),
                ("ATOMOS_CI_STRICT", "0"),
                ("ATOMOS_CI_RUN", &run.display().to_string()),
                ("ATOMOS_CI_HISTORY", &history.display().to_string()),
                ("ATOMOS_CI_DRIVER", PROGRAM),
                ("ATOMOS_CI_SKIPS", &skips.display().to_string()),
            ],
        );
        assert_eq!(said.code, Some(2), "{said:?}");
        std::fs::read_to_string(&skips).expect("its skips said")
    };
    assert_eq!(
        job(),
        "no candidate of Rust's next release is recorded: the toolchain snapshot records one \
         once dev-static.rust-lang.org publishes it\n"
    );
    std::fs::remove_file(
        fixture
            .rustup()
            .join("atomos-toolchain-snapshot")
            .join(atomos_ci::snapshot::STAMP),
    )
    .expect("removed");
    let stale = job();
    assert!(
        stale.starts_with("no candidate is taken from a toolchain snapshot that is not current: "),
        "{stale}"
    );
}
