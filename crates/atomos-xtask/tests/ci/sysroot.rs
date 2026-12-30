// SPDX-License-Identifier: Apache-2.0

//! The sysroot as a run stands on it: laid by the gates before any job
//! that compiles or a binding job that reads it, never by that job,
//! checked and laid by the setup and by the binding task, and a run that
//! cannot lay it starting no job.

use std::path::PathBuf;

use crate::common::Said;
use crate::{Fixture, TOOLS};

/// What the stand-in cargo is asked for the check.
const CHECK: &str = "run --quiet --package atomos-sysroot-check\n";

/// And for the laying.
const LAY: &str = "run --quiet --package atomos-manual-build -- sysroot lay\n";

/// A fixture whose cargo is a stand-in that notes what it was asked and
/// answers the check and the laying as each run tells it, each saying what
/// the real one says: the check a note where it ends 0 and the refusal of
/// a sysroot that is not there otherwise, the laying its note where it
/// ends 0; the clippy stage's job of its own, which compiles, passes; and,
/// unrecorded, the sanitizers' targets' check: a graph of no package, and
/// their check passed.
struct SysrootStandIn {
    fixture: Fixture,
    cargo: PathBuf,
    asked: PathBuf,
}

impl SysrootStandIn {
    fn new() -> Self {
        let fixture = Fixture::new(TOOLS);
        let cargo = fixture.directory.path().join("cargo");
        let asked = fixture.directory.path().join("asked");
        atomos_testkit::executable::write(
            &cargo,
            "#!/bin/sh\ncase \"$*\" in\n\
             metadata*) echo '{\"packages\":[],\"workspace_members\":[],\"resolve\":{\"nodes\":[]}}'; \
             exit 0 ;;\n\
             check*) exit 0 ;;\nesac\n\
             echo \"$*\" >> \"$FIXTURE_ASKED\"\ncase \"$*\" in\n\
             *atomos-sysroot-check)\n\
             if [ \"$FIXTURE_CHECKED\" = 0 ]; then echo 'note: the sysroot at /s is its pins' >&2;\n\
             else echo 'error: there is no sysroot at /s' >&2; fi\n\
             exit \"$FIXTURE_CHECKED\" ;;\n\
             clippy*) exit 0 ;;\n\
             *) if [ \"$FIXTURE_LAID\" = 0 ]; then echo 'note: laid the sysroot at /s' >&2; fi\n\
             exit \"$FIXTURE_LAID\" ;;\nesac\n",
            0o755,
        );
        Self {
            fixture,
            cargo,
            asked,
        }
    }

    /// The task `arguments` run, the check ending `checked` and the laying
    /// `laid`: what it said, and what cargo was asked, a line each.
    fn ran(&self, arguments: &[&str], (checked, laid): (&str, &str)) -> (Said, String) {
        std::fs::write(&self.asked, "").expect("emptied");
        let said = self.fixture.xtask(
            arguments,
            &[
                ("CARGO", self.cargo.to_str().expect("a path in UTF-8")),
                (
                    "FIXTURE_ASKED",
                    self.asked.to_str().expect("a path in UTF-8"),
                ),
                ("FIXTURE_CHECKED", checked),
                ("FIXTURE_LAID", laid),
            ],
        );
        (said, std::fs::read_to_string(&self.asked).expect("read"))
    }

    /// The workspace pinning a component, so that it has a sysroot.
    fn pinned(&self) {
        self.fixture
            .write("crates/atomos-sysroot/data/openzfs.pin", "");
    }
}

#[test]
fn a_sysroot_is_laid_before_any_job_that_compiles() {
    // Requirement: the gates lay the sysroot by themselves, and a sysroot
    // not laid starts no job that compiles (zfssysroot, item 3); a sysroot
    // laid is only checked, by the program on its own crate, never by
    // building the program that lays one (ruling 2); a sysroot laid is
    // said by the laying's notes, never by the check's refusal before it,
    // and a check that fails otherwise is said and lays nothing
    // (REQ-CI-6192). Technique: a workspace that pins a component, the
    // programs stood in for ([`SysrootStandIn`]). Oracle: what cargo was
    // asked, in its order, the exit status and what is said.
    let stand_in = SysrootStandIn::new();
    // The compositor's protocol code held to no reachable panic: the job
    // of the clippy stage that compiles.
    let panics = format!("{}\n", atomos_ci::plan::WAYLAND_PANICS.join(" "));
    let ran = |arguments: &[&str], answers| stand_in.ran(arguments, answers);
    let (check_then_lay, failing) = (format!("{CHECK}{LAY}"), ("1", "1"));

    // No component pinned: nothing checked or laid, and the stage runs.
    let (said, cargo_asked) = ran(&["ci", "clippy"], failing);
    assert_eq!(said.code, Some(0), "{said:?}");
    assert_eq!(cargo_asked, panics);

    stand_in.pinned();
    // Found laid by the check: nothing laid, and the stage runs after.
    let (said, cargo_asked) = ran(&["ci", "clippy"], ("0", "1"));
    assert_eq!(said.code, Some(0), "{said:?}");
    assert_eq!(cargo_asked, format!("{CHECK}{panics}"));
    assert!(said.all().contains("== clippy"), "{said:?}");
    // Not laid: laid, said by the laying alone, then the stage runs.
    let (said, cargo_asked) = ran(&["ci", "clippy"], ("1", "0"));
    assert_eq!(said.code, Some(0), "{said:?}");
    assert_eq!(cargo_asked, format!("{check_then_lay}{panics}"));
    assert!(said.all().contains("== clippy"), "{said:?}");
    assert!(
        said.errors.contains("note: laid the sysroot at /s"),
        "{said:?}"
    );
    assert!(!said.errors.contains("no sysroot"), "{said:?}");
    // The check failing otherwise: said, nothing laid, no job.
    let (said, cargo_asked) = ran(&["ci", "clippy"], ("2", "0"));
    assert_eq!(said.code, Some(1), "{said:?}");
    assert_eq!(cargo_asked, CHECK);
    assert!(
        said.errors.contains("error: there is no sysroot at /s"),
        "{said:?}"
    );
    // Not laid, and not to be laid: no job.
    let (said, cargo_asked) = ran(&["ci", "clippy"], failing);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert_eq!(cargo_asked, check_then_lay);
    assert!(
        said.errors.contains(
            "the sysroot is not laid, so the run starts no job: its check or its laying said \
             why, above"
        ),
        "{said:?}"
    );
    assert!(!said.all().contains("== "), "no stage ran: {said:?}");
    // A stage that compiles nothing, in a fixture that holds no binding of
    // the sysroot's, needs none: its jobs run, whatever they find in a
    // fixture that is no workspace.
    let (said, cargo_asked) = ran(&["ci", "deps"], failing);
    assert_eq!(cargo_asked, "");
    assert!(said.all().contains("== deps"), "{said:?}");
    assert!(!said.errors.contains("sysroot"), "{said:?}");
}

/// Verifies: REQ-CI-6192. Technique: decision-table. Oracle: specification.
///
/// The setup checks the sysroot and lays it where it is not its pins,
/// saying a sysroot it lays by the laying's note alone -- no `error:`
/// line, and done (readmebuild: setup said "error: there is no sysroot"
/// and exited 0); with `--check` it only checks; for stages that compile
/// nothing, neither; `cargo xtask sysroot check` is the check alone: a
/// table over the task, its words and the two programs' answers, the
/// programs stood in for ([`SysrootStandIn`]), held to what cargo was
/// asked, the exit status and what is said.
#[test]
fn the_setup_lays_a_sysroot_not_its_pins_and_says_it_by_the_laying_alone() {
    let stand_in = SysrootStandIn::new();
    stand_in.pinned();
    let check_then_lay = format!("{CHECK}{LAY}");
    let failing = ("1", "1");
    for (arguments, answers, code, expected) in [
        (&["setup"][..], ("0", "1"), 0, CHECK.to_owned()),
        (&["setup"], ("1", "0"), 0, check_then_lay.clone()),
        (&["setup"], failing, 1, check_then_lay.clone()),
        (&["setup", "--check"], ("0", "1"), 0, CHECK.to_owned()),
        (&["setup", "--check"], ("1", "0"), 1, CHECK.to_owned()),
        (&["setup"], ("2", "0"), 1, CHECK.to_owned()),
        (&["setup", "--for", "deps"], failing, 0, String::new()),
        // And `cargo xtask sysroot check` is the check alone, its status
        // the task's.
        (&["sysroot", "check"], ("3", "0"), 3, CHECK.to_owned()),
    ] {
        let (said, cargo_asked) = stand_in.ran(arguments, answers);
        assert_eq!(said.code, Some(code), "{arguments:?}: {said:?}");
        assert_eq!(cargo_asked, expected, "{arguments:?}");
        // The check's refusal is said where nothing is laid after it, and
        // only there.
        let laying = !arguments.contains(&"--check") && answers.0 == "1";
        assert_eq!(
            said.errors.contains("error: there is no sysroot at /s"),
            answers.0 != "0" && !laying,
            "{arguments:?} {answers:?}: {said:?}"
        );
    }
    // A target without a sysroot, set up: the laying's note, no error, and
    // the setup done.
    let (said, _) = stand_in.ran(&["setup"], ("1", "0"));
    assert_eq!(said.code, Some(0), "{said:?}");
    assert!(
        said.errors.contains("note: laid the sysroot at /s"),
        "{said:?}"
    );
    assert!(
        !said.all().lines().any(|line| line.starts_with("error:")),
        "{said:?}"
    );
    // A cargo that cannot be started.
    let said = stand_in
        .fixture
        .xtask(&["setup"], &[("CARGO", "/nonexistent/cargo")]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.errors.contains("/nonexistent/cargo"), "{said:?}");
}

/// And for the answer a binding's headers are read from.
const ANSWER: &str = "run --quiet --package atomos-sysroot-check -- components\n";

/// A `cargo` that stands in for the sysroot's programs as they meet a
/// sysroot laid once: the check and the answer refuse until the laying
/// left its mark beside `FIXTURE_ASKED`, the answer then naming the
/// component openzfs. The laying spends the processor first, as building a
/// component does -- its own user and system time past `FIXTURE_SPEND`
/// ticks of the kernel's clock --, writes what it spent with the clock's
/// ticks a second, and the time it ended; then, as `FIXTURE_LAYING` says,
/// leaves its mark, ends well without it, or fails. Each ask is noted, a
/// line each.
const LAID_ONCE: &str = "#!/bin/bash\n\
    echo \"$*\" >> \"$FIXTURE_ASKED\"\n\
    laid=\"$FIXTURE_ASKED.laid\"\n\
    case \"$*\" in\n\
    *atomos-sysroot-check)\n\
        [ -e \"$laid\" ] && { echo 'note: the sysroot at /s is its pins' >&2; exit 0; }\n\
        echo 'error: there is no sysroot at /s' >&2; exit 1 ;;\n\
    *atomos-sysroot-check\\ --\\ components)\n\
        [ -e \"$laid\" ] && { printf 'sysroot /s\\ncomponent openzfs 1 0aaa\\n'; exit 0; }\n\
        echo 'error: there is no sysroot at /s' >&2; exit 1 ;;\n\
    *sysroot\\ lay)\n\
        while read -r -a stat < \"/proc/$$/stat\" \\\n\
            && [ $((stat[13] + stat[14])) -lt \"$FIXTURE_SPEND\" ]; do :; done\n\
        echo \"$((stat[13] + stat[14])) $(getconf CLK_TCK)\" > \"$FIXTURE_ASKED.spent\"\n\
        date +%s.%N > \"$FIXTURE_ASKED.ended\"\n\
        case \"$FIXTURE_LAYING\" in\n\
        unmarked) exit 0 ;;\n\
        failing) echo 'error: openzfs: no result kept' >&2; exit 1 ;;\n\
        esac\n\
        : > \"$laid\"; echo 'note: laid the sysroot at /s' >&2; exit 0 ;;\n\
    esac\n\
    exit 3\n";

/// A fixture holding the binding of the sysroot's component openzfs --
/// its pin and its crate's binding, committed on develop, the base --
/// whose cargo is [`LAID_ONCE`].
struct LaidOnce {
    fixture: Fixture,
    cargo: PathBuf,
    asked: PathBuf,
}

impl LaidOnce {
    fn new() -> Self {
        let fixture = Fixture::new(TOOLS);
        let cargo = fixture.directory.path().join("cargo");
        let asked = fixture.directory.path().join("asked");
        atomos_testkit::executable::write(&cargo, LAID_ONCE, 0o755);
        fixture.write("crates/atomos-sysroot/data/openzfs.pin", "0aaa\n");
        fixture.write("crates/atomos-zfs/src/raw/ffi.rs", "// generated\n");
        fixture.git(&["add", "."]);
        fixture.git(&[
            "-c",
            "user.name=fixture",
            "-c",
            "user.email=",
            "-c",
            "commit.gpgsign=false",
            "commit",
            "-q",
            "--no-verify",
            "-m",
            "feat: the binding",
        ]);
        Self {
            fixture,
            cargo,
            asked,
        }
    }

    /// The driver run with `arguments`, its base develop, the laying
    /// spending `spend` ticks and then doing as `laying` says: what it
    /// said, and what cargo was asked, a line each.
    fn ran(&self, arguments: &[&str], spend: &str, laying: &str) -> (Said, String) {
        std::fs::write(&self.asked, "").expect("emptied");
        let said = self.fixture.xtask(
            arguments,
            &[
                ("CARGO", self.cargo.to_str().expect("a path in UTF-8")),
                (
                    "FIXTURE_ASKED",
                    self.asked.to_str().expect("a path in UTF-8"),
                ),
                ("FIXTURE_SPEND", spend),
                ("FIXTURE_LAYING", laying),
                ("ATOMOS_AFFECTED_BASE", "develop"),
            ],
        );
        (said, std::fs::read_to_string(&self.asked).expect("read"))
    }

    /// A file the laying wrote beside what cargo was asked.
    fn written(&self, extension: &str) -> String {
        std::fs::read_to_string(self.asked.with_extension(extension)).expect("laid")
    }

    /// What the laying spent of the processor, in seconds.
    fn spent(&self) -> f64 {
        let text = self.written("spent");
        let (ticks, second) = text.trim().split_once(' ').expect("two words");
        ticks.parse::<f64>().expect("ticks") / second.parse::<f64>().expect("ticks a second")
    }

    /// When the laying ended, in seconds since the epoch.
    fn ended(&self) -> f64 {
        self.written("ended").trim().parse().expect("a time")
    }

    /// The sysroot taken away, as a machine that never laid it has none.
    fn unlaid(&self) {
        let _ = std::fs::remove_file(self.asked.with_extension("laid"));
    }
}

/// The run's events of the job `id`: the time it started, and the event
/// it ended with.
fn job_of(said: &Said, id: &str) -> (f64, atomos_json::Value) {
    let events = crate::said_run_events(said);
    let of = |what: &str| {
        events
            .iter()
            .find(|event| {
                event["event"].as_str() == Some(what) && event["job"].as_str() == Some(id)
            })
            .cloned()
            .unwrap_or_else(|| panic!("{id} {what}: {said:?}"))
    };
    (of("started")["at"].as_f64().expect("a time"), of("ended"))
}

/// Verifies: REQ-CI-6208, REQ-CI-30. Technique: state transition -- a
/// binding of the sysroot's that nothing changed since the base, then
/// one whose pin moved, the sysroot then laid, then laid wrong -- run by
/// the driver, every job kept going, the sysroot's programs stood in for
/// ([`LAID_ONCE`]). Oracle: specification -- the driver lays the sysroot
/// before any job starts where the binding job will ask it, and nowhere
/// else; the job asks it once and lays nothing, and the processor time it
/// is judged by, which stage 1's bound sums, holds none of the laying's;
/// a sysroot the driver laid wrong fails the job, naming the driver's lay.
#[test]
fn a_binding_whose_inputs_changed_finds_the_sysroot_laid_before_the_run_s_clock_starts() {
    let laid_once = LaidOnce::new();
    let deps = ["ci", "--keep-going", "deps"];
    // Nothing it is generated from changed: nothing checked, laid or
    // asked, and the job passes saying so.
    let (said, cargo_asked) = laid_once.ran(&deps, "0", "marks");
    assert_eq!(cargo_asked, "", "{said:?}");
    let (_, ended) = job_of(&said, "deps/binding");
    assert_eq!(ended["outcome"].as_str(), Some("passed"), "{ended:?}");

    // Its pin moved: the driver checks and lays the sysroot before any
    // job starts, the laying spending two seconds of the processor and
    // more; the job asks the answer once, laid, and goes on to the
    // generator, which finds the fixture's crate without its inputs.
    laid_once
        .fixture
        .write("crates/atomos-sysroot/data/openzfs.pin", "0bbb\n");
    let (said, cargo_asked) = laid_once.ran(&deps, "200", "marks");
    assert_eq!(cargo_asked, format!("{CHECK}{LAY}{ANSWER}"), "{said:?}");
    assert!(
        said.errors.contains("note: laid the sysroot at /s"),
        "{said:?}"
    );
    let (started, ended) = job_of(&said, "deps/binding");
    let why = ended["why"].as_str().unwrap_or_default();
    assert!(
        why.contains("cargo xtask binding atomos-zfs failed, so crates/atomos-zfs/src/raw/ffi.rs"),
        "the job met a laid sysroot and generated over it: {ended:?}"
    );
    let first = crate::said_run_events(&said)
        .iter()
        .filter(|event| event["event"].as_str() == Some("started"))
        .filter_map(|event| event["at"].as_f64())
        .fold(started, f64::min);
    assert!(
        laid_once.ended() <= first,
        "laid before the first job started: {} against {first}",
        laid_once.ended()
    );
    let (job, laying) = (
        ended["processor"].as_f64().expect("its processor time"),
        laid_once.spent(),
    );
    assert!(laying >= 2.0, "{laying}");
    assert!(
        job < laying,
        "the job's processor time holds none of the laying's: {job} s against {laying} s"
    );

    // A laying that ends well and leaves the sysroot not its pins: the job
    // asks once, lays nothing, and fails, naming the driver's lay.
    laid_once.unlaid();
    let (said, cargo_asked) = laid_once.ran(&deps, "0", "unmarked");
    assert_eq!(cargo_asked, format!("{CHECK}{LAY}{ANSWER}"), "{said:?}");
    let (_, ended) = job_of(&said, "deps/binding");
    assert_eq!(ended["outcome"].as_str(), Some("failed"), "{ended:?}");
    assert!(
        ended["why"]
            .as_str()
            .is_some_and(|why| why.contains("atomos-sysroot-check answers no openzfs")),
        "{ended:?}"
    );
    // Its log, as the run relays it, says the whole of why.
    assert!(
        said.all().contains(
            "the sysroot is not its pins (error: there is no sysroot at /s): the driver lays it \
             before the run's clock starts wherever a binding of it changed since the base, and \
             the job never does, so the driver's lay is at fault"
        ),
        "{said:?}"
    );
}

/// Verifies: REQ-CI-640, REQ-CI-6192. Technique: state transition -- a
/// sysroot not laid, then laid -- and fault injection: a laying that
/// fails, one that leaves the sysroot not its pins, a cargo that cannot be
/// started; the sysroot's programs stood in for ([`LAID_ONCE`]). Oracle:
/// specification -- `cargo xtask binding` lays a sysroot not its pins by
/// the driver's one laying before it asks its answer, saying it by the
/// laying's notes alone, only checks one laid, writes nothing over one it
/// could not lay, names its own laying where the sysroot is still not its
/// pins, and says why where cargo cannot be started.
#[test]
fn the_binding_task_lays_the_sysroot_before_it_writes() {
    let laid_once = LaidOnce::new();
    let task = ["binding", "atomos-zfs"];
    let (said, cargo_asked) = laid_once.ran(&task, "0", "marks");
    assert_eq!(cargo_asked, format!("{CHECK}{LAY}{ANSWER}"), "{said:?}");
    assert!(
        said.errors.contains("note: laid the sysroot at /s"),
        "{said:?}"
    );
    assert!(
        !said.errors.contains("error: there is no sysroot at /s"),
        "the check's refusal is not said where the laying follows: {said:?}"
    );
    // The generator, over a crate with no inputs, writes nothing.
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(
        said.errors.contains("crates/atomos-zfs/src/raw/ffi.rs: "),
        "{said:?}"
    );
    let (said, cargo_asked) = laid_once.ran(&task, "0", "marks");
    assert_eq!(cargo_asked, format!("{CHECK}{ANSWER}"), "laid: {said:?}");

    laid_once.unlaid();
    let (said, cargo_asked) = laid_once.ran(&task, "0", "failing");
    assert_eq!(said.code, Some(1), "{said:?}");
    assert_eq!(
        cargo_asked,
        format!("{CHECK}{LAY}"),
        "nothing asked after: {said:?}"
    );
    assert!(
        said.errors.contains("error: openzfs: no result kept")
            && said.errors.contains(
                "the sysroot is not laid, so no binding is written: its check or its laying said \
                 why, above"
            ),
        "{said:?}"
    );
    let (said, cargo_asked) = laid_once.ran(&task, "0", "unmarked");
    assert_eq!(said.code, Some(1), "{said:?}");
    assert_eq!(cargo_asked, format!("{CHECK}{LAY}{ANSWER}"), "{said:?}");
    assert!(
        said.errors.contains(
            "the sysroot is not its pins (error: there is no sysroot at /s): the task laid it \
             before it wrote, so its laying is at fault"
        ),
        "{said:?}"
    );

    let said = laid_once
        .fixture
        .xtask(&task, &[("CARGO", "/nonexistent/cargo")]);
    assert_eq!(said.code, Some(1), "{said:?}");
    assert!(said.errors.contains("/nonexistent/cargo"), "{said:?}");
}
