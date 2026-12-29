// SPDX-License-Identifier: Apache-2.0

//! The toolchain's currency (CONTRIBUTING §2: the MSRV is current
//! stable), judged where something lands or is released, never in a
//! block's stages: the verdict of a block's stages 1 and 2 must not change
//! because the world did (the coordinator's ruling of 2026-12-23 22:09 on
//! archreview-r41 R41-7, which a Rust release day had turned every such
//! run red by; and of 2026-12-24 11:50, decision 3). Two places ask it, by
//! one judgement ([`currency`]):
//!
//! - **The landing**, `cargo xtask fold check` after each block picked
//!   onto the stack ([`landed`]): the pin is no lower than the stack's,
//!   and current -- so that a lowered or stale pin never lands;
//! - **the release tier**'s job ([`run`]), which refreshes the snapshot
//!   first.
//!
//! The pin is `rust-toolchain.toml`'s, read from the index, the tree the
//! next commit would be (defect D9 of the CI research) -- a concrete
//! stable release, which the `deps` stage holds by the workspace's one
//! reader of it, `atomos-toolchain-file`, and which refuses `#![feature]`
//! itself (E0554). It is held to every stable release the toolchain
//! snapshot this machine keeps says, each with the day it came out
//! ([`crate::snapshot`]), never asked of the network (decision 0200, Q3); a
//! snapshot not current fails, saying how to refresh it.
//!
//! A new stable release is taken as every upstream's is, by the intake's
//! one rule (roadmap M24.9, [`atomos_intake::rule::due`]): Rust ships its
//! fixes in the next release of its one series (`series`), so a release
//! is due a week after it came out. The pin is judged by the **oldest**
//! release after it -- the one it has been behind the longest -- so that
//! a release that followed it neither starts the week anew nor ends it
//! early: pinned to 1.99.0 with 1.99.1 out on a day A, the pin is due on
//! A + 7 whatever came after 1.99.1. A pin made on a release's own day is
//! current that day.

use std::collections::BTreeSet;
use std::fs::File;
use std::path::Path;

use atomos_conformance::Day;
use atomos_intake::rule::{Cadence, Intake, Line, Release, due};
use atomos_intake::version::{Depth, Version};
use jiff::civil::Date;

use crate::repository;
use crate::run::Outcome;
use crate::snapshot::{Current, NotCurrent, Stable, releases_of};

/// The toolchain's pin, from the repository's root.
pub const PIN: &str = "rust-toolchain.toml";

/// The pin of the repository at `root` against `stable`, the toolchain
/// snapshot as the run found it, on `today`, what was found written to
/// `log`, and how the job came out.
#[must_use]
pub fn run(root: &Path, log: File, stable: &Result<Current, NotCurrent>, today: Date) -> Outcome {
    let (lines, outcome) = judged(root, stable, today);
    crate::run::written(log, &lines);
    outcome
}

/// What [`run`] writes and how the job comes out.
fn judged(
    root: &Path,
    stable: &Result<Current, NotCurrent>,
    today: Date,
) -> (Vec<String>, Outcome) {
    let judged = released(stable).and_then(|releases| {
        let pin = pinned(root).map_err(|why| unpinned(&why))?;
        currency(&pin, &releases, today)
    });
    match judged {
        Ok(note) => (vec![format!("        {note}")], Outcome::Passed),
        Err(lapse) => (
            vec![
                format!("  FAIL  {}", lapse.why),
                format!("        \u{2192} {}", lapse.action),
            ],
            Outcome::Failed(lapse.why),
        ),
    }
}

/// The landing's check of the pin of the repository at `root` -- the
/// index, the stack with a block picked onto it -- against the pin of
/// `stack`, the stack before the pick, and against `stable`, the toolchain
/// snapshot, on `today`: what does not hold, a line each; nothing where
/// the pin is no lower than the stack's and current. A stack with no pin
/// sets no floor.
#[must_use]
pub fn landed(
    root: &Path,
    stack: &str,
    stable: &Result<Current, NotCurrent>,
    today: Date,
) -> Vec<String> {
    let pin = match pinned(root) {
        Ok(pin) => pin,
        Err(why) => return vec![unpinned(&why).to_string()],
    };
    let mut found = Vec::new();
    let floor = repository::committed(root, stack, &[PIN])
        .map_err(Unpinned::Stack)
        .and_then(|tree| tree.file(PIN).map(read_pin).transpose());
    match floor {
        Ok(Some(floor)) if pin < floor => found.push(format!(
            "toolchain currency: the pin, {pin}, is lower than the stack's, {floor}: a landing \
             never lowers the toolchain (\u{a7}2) \u{2192} keep the stack's pin, or a newer one"
        )),
        Ok(_) => {}
        Err(why) => found.push(format!("the stack's pin: {}", unpinned(&why))),
    }
    if let Err(lapse) = released(stable).and_then(|releases| currency(&pin, &releases, today)) {
        found.push(lapse.to_string());
    }
    found
}

/// Why the pin does not hold: what is wrong, and what mends it.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{why} \u{2192} {action}")]
pub struct Lapse {
    /// What is wrong.
    pub why: String,
    /// What mends it.
    pub action: &'static str,
}

/// The command that refreshes the toolchain snapshot, as a failure says it.
const REFRESH: &str = "cargo xtask schedule install, which lays the verifier and the timer, then \
                       cargo xtask schedule run toolchain-snapshot";

/// What moves the pin, as a failure says it.
const UPDATE: &str = "rustup update stable, then raise the pin in its own commit";

/// What pins the toolchain, as a failure says it.
const PINNING: &str = "pin the toolchain to the current stable release: [toolchain] channel = \
                       \"<version>\" in rust-toolchain.toml";

/// The stable releases `stable`, the toolchain snapshot, holds.
fn released(stable: &Result<Current, NotCurrent>) -> Result<Vec<Stable>, Lapse> {
    match stable.as_ref().map(|current| releases_of(&current.held)) {
        Ok(Some(releases)) => Ok(releases),
        Ok(None) => Err(Lapse {
            why: "toolchain currency: the toolchain snapshot holds no stable releases and their \
                  days (\u{a7}2)"
                .to_owned(),
            action: REFRESH,
        }),
        Err(refused) => Err(Lapse {
            why: format!(
                "toolchain currency: {} (\u{a7}2)",
                atomos_error::said(refused)
            ),
            action: REFRESH,
        }),
    }
}

/// The pin that could not be read, as a lapse.
fn unpinned(why: &Unpinned) -> Lapse {
    Lapse {
        why: format!("toolchain currency: {} (\u{a7}2)", atomos_error::said(why)),
        action: PINNING,
    }
}

/// The pin `pin` against `releases`, every stable release in the order of
/// their versions, on `today`: what holds, said; or why it does not. The
/// pin that is the newest release is current; one behind it is judged by
/// the oldest release after it, held its week by the intake's rule and
/// due from then; one past the newest is beyond what the snapshot knows.
///
/// # Errors
///
/// [`Lapse`]: the pin is due to move, or the snapshot holds no release, or
/// none as new as the pin.
pub fn currency(pin: &Version, releases: &[Stable], today: Date) -> Result<String, Lapse> {
    let Some(newest) = releases.last() else {
        return Err(Lapse {
            why: "toolchain currency: the toolchain snapshot holds no stable releases and their \
                  days (\u{a7}2)"
                .to_owned(),
            action: REFRESH,
        });
    };
    if *pin == newest.version {
        return Ok(format!(
            "the pin, {pin}, is the current stable release, as the toolchain snapshot says"
        ));
    }
    let Some(oldest) = releases.iter().find(|release| release.version > *pin) else {
        return Err(Lapse {
            why: format!(
                "toolchain currency: the pin, {pin}, is newer than the stable release the \
                 toolchain snapshot says, {} (\u{a7}2)",
                newest.version
            ),
            action: REFRESH,
        });
    };
    let line = Line {
        cadence: Cadence::Series,
        pinned: pin.clone(),
        depth: Depth::TWO,
        odd_minors: false,
        ceiling: None,
        authorities: BTreeSet::new(),
    };
    let release = Release {
        version: oldest.version.clone(),
        published: oldest.released,
        series_opened: oldest.released,
    };
    // Rust's advisories are not read here: an urgent one is the watch's to
    // take at once, never the gate's to guess.
    match due(&line, &release, &[], today) {
        Intake::Hold { until } => Ok(format!(
            "the pin, {pin}, is behind Rust {}, out since {}, the current stable release {}: \
             the intake holds it until {until} (roadmap M24.9), and from then the pin must have \
             moved",
            oldest.version, oldest.released, newest.version
        )),
        taken => Err(Lapse {
            why: format!(
                "pinned to {pin} but Rust {} came out on {}, the current stable release {}: \
                 {taken} (\u{a7}2: the MSRV is current stable)",
                oldest.version, oldest.released, newest.version
            ),
            action: UPDATE,
        }),
    }
}

/// The day it is in UTC, the day the jobs judge the pin on: the driver's
/// one reading of the calendar ([`crate::clock::today`]), as a date of the
/// intake's.
#[must_use]
pub fn today() -> Date {
    date_of(crate::clock::today())
}

/// `day` as a date of the intake's; the last date there is for a day
/// beyond its range.
fn date_of(day: Day) -> Date {
    let seconds = day
        .days_since(Day::from_unix_days(0))
        .saturating_mul(86_400);
    jiff::Timestamp::from_second(seconds).map_or(Date::MAX, |moment| {
        jiff::tz::Offset::UTC.to_datetime(moment).date()
    })
}

/// Why the index's [`PIN`] names no channel the job can compare.
#[derive(Debug, thiserror::Error)]
enum Unpinned {
    /// Git could not read the index.
    #[error("the index could not be read")]
    Index(#[source] repository::Error),
    /// Git could not read the stack's tree.
    #[error("the stack's tree could not be read")]
    Stack(#[source] repository::Error),
    /// The index holds no pin.
    #[error("{PIN} is not in the index, and the job reads its pin")]
    Unindexed,
    /// The pin is no UTF-8.
    #[error("{PIN} is no UTF-8")]
    Encoding,
    /// The pin is refused by the workspace's one reader of it.
    #[error("{PIN} is refused")]
    Malformed(#[source] atomos_toolchain_file::Malformed),
    /// The release the reader took is no version the intake orders.
    #[error("{PIN} names a release the intake cannot order")]
    Unordered(#[source] atomos_intake::version::Unversioned),
}

/// The release the index's [`PIN`] names, read by the workspace's one
/// reader of it ([`atomos_toolchain_file::read`]).
///
/// # Errors
///
/// [`Unpinned`] where the index cannot be read, holds no pin, or holds one
/// that is no UTF-8 or that the reader refuses.
fn pinned(root: &Path) -> Result<Version, Unpinned> {
    let tree = repository::index(root, &[PIN]).map_err(Unpinned::Index)?;
    read_pin(tree.file(PIN).ok_or(Unpinned::Unindexed)?)
}

/// The release `text`, a [`PIN`], names.
///
/// # Errors
///
/// [`Unpinned`] where it is no UTF-8, or the reader refuses it, or the
/// intake cannot order its release.
fn read_pin(text: &[u8]) -> Result<Version, Unpinned> {
    let text = std::str::from_utf8(text).map_err(|_| Unpinned::Encoding)?;
    let release = atomos_toolchain_file::read(text).map_err(Unpinned::Malformed)?;
    atomos_intake::version::read(&release).map_err(Unpinned::Unordered)
}

#[cfg(test)]
mod tests {
    use std::path::Path;

    use atomos_intake::version::Version;
    use jiff::civil::{Date, date};

    use super::{Lapse, PIN, PINNING, REFRESH, UPDATE, currency, date_of, judged, landed, run};
    use crate::run::Outcome;
    use crate::snapshot::{Current, Kind, NotCurrent, Stable, releases_of};

    /// Verifies: REQ-CI-590. Technique: boundary values -- the first day
    /// of the epoch, a day of the run's year, a leap day, and a day beyond
    /// the intake's dates. Oracle: the calendar -- the date is the day's,
    /// and beyond the range the last date there is, so that no pin is
    /// judged on a day before its own.
    #[test]
    fn the_pin_is_judged_on_the_driver_s_one_day() {
        let day = |text: &str| atomos_conformance::Day::written(text).expect("a day");
        assert_eq!(date_of(day("1970-01-01")), date(1970, 1, 1));
        assert_eq!(date_of(day("2026-12-29")), date(2026, 12, 29));
        assert_eq!(date_of(day("2028-02-29")), date(2028, 2, 29));
        assert_eq!(
            date_of(atomos_conformance::Day::from_unix_days(400_000_000)),
            Date::MAX
        );
    }

    /// Git asked in `root`.
    fn git(root: &Path, arguments: &[&str]) {
        let said = atomos_testkit::run::Run::new("git")
            .args(arguments)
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

    /// A repository at `root` whose index holds `pin` as [`PIN`].
    fn pinned(root: &Path, pin: &str) {
        std::fs::write(root.join(PIN), pin).expect("written");
        git(root, &["add", PIN]);
    }

    /// The snapshot, current, holding `releases`, a line each.
    fn current(releases: &str) -> Current {
        Current {
            held: releases.to_owned(),
            said: "1 hour".to_owned(),
        }
    }

    /// Rust's stable releases as they came out in the autumn of 2026, and
    /// 1.101.0 on 2026-12-24 (manifests.txt).
    const RELEASES: &str = "1.99.0 2026-10-01\n1.99.1 2026-10-15\n1.100.0 2026-11-12\n\
                            1.100.1 2026-11-27\n1.101.0 2026-12-24\n";

    /// A version.
    fn version(text: &str) -> Version {
        atomos_intake::version::read(text).expect(text)
    }

    /// The pin `pin` judged against [`RELEASES`], or as many of them as
    /// came out by `today`, on `today`.
    fn judge(pin: &str, today: Date) -> Result<String, Lapse> {
        let releases: Vec<Stable> = releases_of(RELEASES)
            .expect("releases")
            .into_iter()
            .filter(|release| release.released <= today)
            .collect();
        currency(&version(pin), &releases, today)
    }

    /// A day the stable release of [`RELEASES`] is due on, a week after it
    /// came out.
    const DUE: Date = date(2026, 12, 31);

    /// Verifies: REQ-CI-590. Technique: equivalence partitioning, and
    /// boundary values at the intake's week (roadmap M24.9). Oracle:
    /// specification, and the archreview of onewatch's two cases (finding
    /// 4). The newest release is current, from the day it came out; a pin
    /// behind is judged by the oldest release after it -- held its week,
    /// due from then -- however many came after; a pin past the snapshot,
    /// or a snapshot of no release, sends to refresh it.
    #[test]
    fn the_pin_is_judged_by_the_oldest_release_after_it() {
        // Rust 1.101.0, pinned the day it came out.
        assert_eq!(
            judge("1.101.0", date(2026, 12, 24)),
            Ok(
                "the pin, 1.101.0, is the current stable release, as the toolchain snapshot says"
                    .to_owned()
            )
        );
        assert_eq!(
            judge("1.100.1", date(2026, 12, 24)),
            Ok(
                "the pin, 1.100.1, is behind Rust 1.101.0, out since 2026-12-24, the current \
                stable release 1.101.0: the intake holds it until 2026-12-31 (roadmap M24.9), \
                and from then the pin must have moved"
                    .to_owned()
            )
        );
        assert_eq!(
            judge("1.100.1", DUE),
            Err(Lapse {
                why: "pinned to 1.100.1 but Rust 1.101.0 came out on 2026-12-24, the current \
                      stable release 1.101.0: taken, due since 2026-12-31 (\u{a7}2: the MSRV \
                      is current stable)"
                    .to_owned(),
                action: UPDATE,
            })
        );
        // Pinned to 1.99.0, behind 1.99.1 since 2026-10-15: due on the
        // 22nd, and still due once 1.100.0 came out -- whose week does not
        // start the pin's anew.
        for today in [date(2026, 10, 22), date(2026, 11, 12), date(2026, 11, 13)] {
            let lapse = judge("1.99.0", today).expect_err("overdue");
            assert!(
                lapse
                    .why
                    .starts_with("pinned to 1.99.0 but Rust 1.99.1 came out on 2026-10-15"),
                "{}",
                atomos_error::said(&lapse)
            );
        }
        assert!(judge("1.99.0", date(2026, 10, 21)).is_ok());
        // Pinned to 1.100.0 with 1.100.1 out on 2026-11-27: a release
        // after that one ends nothing early.
        assert!(judge("1.100.0", date(2026, 12, 3)).is_ok());
        assert!(judge("1.100.0", date(2026, 12, 4)).is_err());
        assert_eq!(
            judge("1.102.0", DUE),
            Err(Lapse {
                why: "toolchain currency: the pin, 1.102.0, is newer than the stable release the \
                      toolchain snapshot says, 1.101.0 (\u{a7}2)"
                    .to_owned(),
                action: REFRESH,
            })
        );
        assert_eq!(
            currency(&version("1.99.0"), &[], DUE).map_err(|lapse| lapse.action),
            Err(REFRESH)
        );
    }

    /// Verifies: REQ-CI-590. Technique: scenario. Oracle: specification.
    /// The release tier's job says what it found in its log: the index's
    /// pin, not the working tree's, against the snapshot.
    #[test]
    fn the_job_judges_the_index_s_pin_and_says_so() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        atomos_testkit::repository::made(root, &[]);
        pinned(root, "[toolchain]\nchannel = \"1.101.0\"\n");
        assert_eq!(
            judged(root, &Ok(current(RELEASES)), DUE),
            (
                vec![
                    "        the pin, 1.101.0, is the current stable release, as the toolchain \
                     snapshot says"
                        .to_owned()
                ],
                Outcome::Passed
            )
        );
        std::fs::write(root.join(PIN), "[toolchain]\nchannel = \"1.99.0\"\n").expect("written");
        assert_eq!(judged(root, &Ok(current(RELEASES)), DUE).1, Outcome::Passed);
        pinned(root, "[toolchain]\nchannel = \"1.99.0\"\n");
        let (lines, outcome) = judged(root, &Ok(current(RELEASES)), DUE);
        assert_eq!(lines[1], format!("        \u{2192} {UPDATE}"));
        assert!(outcome.failure().is_some());
        let log = directory.path().join("log");
        pinned(root, "[toolchain]\nchannel = \"1.101.0\"\n");
        let outcome = run(
            root,
            std::fs::File::create(&log).expect("made"),
            &Ok(current(RELEASES)),
            DUE,
        );
        assert_eq!(outcome, Outcome::Passed);
        assert!(
            std::fs::read_to_string(&log)
                .expect("written")
                .contains("the pin, 1.101.0, is the current stable release"),
        );
    }

    /// Verifies: REQ-CI-590. Technique: decision table -- the pin against
    /// the stack's, lower, equal and higher, and with no stack's pin; the
    /// snapshot current or not. Oracle: the coordinator's ruling of
    /// 2026-12-24 11:50 (decision 3): a landing never lowers the pin nor
    /// lands a stale one.
    #[test]
    fn a_landing_never_lowers_the_pin_nor_lands_a_stale_one() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        atomos_testkit::repository::made(root, &[]);
        let commit = |message: &str| {
            git(
                root,
                &[
                    "-c",
                    "user.name=t",
                    "-c",
                    "user.email=t@example.invalid",
                    "commit",
                    "-q",
                    "--allow-empty",
                    "-m",
                    message,
                ],
            );
        };
        std::fs::write(root.join("README"), "a stack with no pin\n").expect("written");
        git(root, &["add", "README"]);
        commit("no pin");
        pinned(root, "[toolchain]\nchannel = \"1.100.1\"\n");
        let stable = Ok(current(RELEASES));
        // No pin on the stack sets no floor.
        assert_eq!(
            landed(root, "HEAD", &stable, date(2026, 12, 24)),
            Vec::<String>::new()
        );
        commit("the stack, pinned to 1.100.1");
        assert_eq!(
            landed(root, "HEAD", &stable, date(2026, 12, 24)),
            Vec::<String>::new()
        );
        pinned(root, "[toolchain]\nchannel = \"1.101.0\"\n");
        assert_eq!(landed(root, "HEAD", &stable, DUE), Vec::<String>::new());
        pinned(root, "[toolchain]\nchannel = \"1.100.0\"\n");
        assert_eq!(
            landed(root, "HEAD", &stable, date(2026, 12, 24)),
            [
                "toolchain currency: the pin, 1.100.0, is lower than the stack's, 1.100.1: a \
                 landing never lowers the toolchain (\u{a7}2) \u{2192} keep the stack's pin, or a \
                 newer one"
                    .to_owned(),
                format!(
                    "pinned to 1.100.0 but Rust 1.100.1 came out on 2026-11-27, the current \
                     stable release 1.101.0: taken, due since 2026-12-04 (\u{a7}2: the MSRV is \
                     current stable) \u{2192} {UPDATE}"
                ),
            ]
        );
        pinned(root, "[toolchain]\nchannel = \"1.100.1\"\n");
        assert_eq!(
            landed(
                root,
                "HEAD",
                &Err(NotCurrent::Placeless(Kind::Toolchain)),
                DUE
            ),
            [format!(
                "toolchain currency: {} (\u{a7}2) \u{2192} {REFRESH}",
                atomos_error::said(&NotCurrent::Placeless(Kind::Toolchain))
            )]
        );
        let found = landed(root, "nothing", &stable, date(2026, 12, 24));
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(
            found[0].starts_with(
                "the stack's pin: toolchain currency: the stack's tree could not be read"
            ),
            "{found:?}"
        );
        git(root, &["rm", "-q", "--cached", PIN]);
        assert_eq!(
            landed(root, "HEAD", &stable, DUE),
            [format!(
                "toolchain currency: rust-toolchain.toml is not in the index, and the job reads \
                 its pin (\u{a7}2) \u{2192} {PINNING}"
            )]
        );
    }

    /// Verifies: REQ-CI-590, REQ-CI-13. Technique: fault-injection. Oracle:
    /// specification. What the job cannot judge fails it, saying what: a
    /// snapshot not current, a pin the index lacks, one that is no UTF-8 or
    /// that the one reader of it refuses, a directory that is no
    /// repository.
    #[test]
    fn what_the_job_cannot_judge_fails_it_saying_what() {
        let directory = tempfile::tempdir().expect("a directory of the test's own");
        let root = directory.path();
        let failure = |stable: &Result<Current, NotCurrent>| {
            judged(root, stable, DUE).1.failure().unwrap_or_default()
        };
        // The snapshot: never asked for the pin where it is not current,
        // or holds no release and its day.
        assert_eq!(
            failure(&Ok(current("1.99.0"))),
            "toolchain currency: the toolchain snapshot holds no stable releases and their days \
             (\u{a7}2)"
        );
        let (lines, outcome) = judged(root, &Err(NotCurrent::Placeless(Kind::Toolchain)), DUE);
        let why = format!(
            "toolchain currency: {} (\u{a7}2)",
            atomos_error::said(&NotCurrent::Placeless(Kind::Toolchain))
        );
        assert_eq!(
            (lines, outcome),
            (
                vec![
                    format!("  FAIL  {why}"),
                    "        \u{2192} cargo xtask schedule install, which lays the verifier \
                     and the timer, then cargo xtask schedule run toolchain-snapshot"
                        .to_owned()
                ],
                Outcome::Failed(why)
            )
        );
        // A repository whose Git directory is not there: Git says why, and
        // looks no further up for another.
        std::fs::write(
            root.join(".git"),
            format!("gitdir: {}\n", root.join("absent").display()),
        )
        .expect("written");
        assert!(
            failure(&Ok(current(RELEASES)))
                .starts_with("toolchain currency: the index could not be read: "),
        );
        std::fs::remove_file(root.join(".git")).expect("removed");
        atomos_testkit::repository::made(root, &[]);
        assert_eq!(
            failure(&Ok(current(RELEASES))),
            "toolchain currency: rust-toolchain.toml is not in the index, and the job reads its \
             pin (\u{a7}2)"
        );
        for (pin, why) in [
            (
                "[toolchain\n",
                "rust-toolchain.toml is refused: line 1, \"[toolchain\", is no setting",
            ),
            (
                "[toolchain]\n",
                "rust-toolchain.toml is refused: it names no release of Rust's",
            ),
            (
                "[toolchain]\nchannel = \"stable\"\n",
                "rust-toolchain.toml is refused: line 2: the channel \"stable\" is no release",
            ),
        ] {
            pinned(root, pin);
            let said = failure(&Ok(current(RELEASES)));
            assert!(
                said.starts_with(&format!("toolchain currency: {why}")),
                "{said}"
            );
        }
        // A release the one reader takes but the intake cannot order: a
        // number past 2^64 - 1.
        pinned(
            root,
            "[toolchain]\nchannel = \"1.99999999999999999999.0\"\n",
        );
        assert_eq!(
            failure(&Ok(current(RELEASES))),
            "toolchain currency: rust-toolchain.toml names a release the intake cannot order: \
             \"1.99999999999999999999.0\" has a number past 2^64 - 1 (\u{a7}2)"
        );
        std::fs::write(root.join(PIN), b"\xff\n").expect("written");
        git(root, &["add", PIN]);
        assert_eq!(
            failure(&Ok(current(RELEASES))),
            "toolchain currency: rust-toolchain.toml is no UTF-8 (\u{a7}2)"
        );
    }
}
