// SPDX-License-Identifier: Apache-2.0

//! A real image slowed as it starts is read slower to start by the bench
//! (roadmap M0.44), as stage 3 runs it.
//!
//! The bench's own tests plant a console that says a slower number; this
//! one boots images. Both versions are the workspace's release programs on
//! a copy of its lobby. The candidate's kiosk is given services that keep
//! a processor busy from the moment `multi-user.target` starts them, before
//! the test daemon, which is ordered after that target, starts. A project
//! whose machine offers a service is a managed one, and names the machine
//! its Management Plane runs on (Q-511): the candidate's project names the
//! kiosk.
//!
//! What it holds: the machine's processor time until its daemon started,
//! `machine-start-cpu`, said by every run of both versions and a fifth
//! higher or more for the candidate -- the tick accounting of
//! `atomos-testd`, the subtraction of its own control group and the console
//! `atomos test` keeps, read end to end on real images. It does not hold
//! that the bench fails: a service's unit is up once its program runs, so
//! the services start beside the rest of the boot, not before it, and what
//! they add before the daemon starts varies from run to run. Its runs on
//! build VMs (2026-12-26) read the start x1.56 higher with three services
//! and x1.52 with twelve, each interval reaching below the gate's 10 % --
//! undecided, as measurement 0403 finds the gate for a start half again as
//! slow -- and x3.11 in a third, slower, whose measuring again ended with a
//! candidate's run that did not answer its claims within ten minutes. A
//! slowdown the boot waits for is a unit ordered before the target,
//! which no field of the configuration writes. Its runs stay in
//! `target/bench-breaker` until it runs again.

use std::fmt::Write as _;
use std::path::Path;

/// How many services keep a processor busy: three added as much to the
/// start as twelve did.
const BUSY: usize = 3;

/// The program a busy service runs: a hash of an endless stream, which
/// every image has (coreutils) and which reads nothing of the machine's.
const BURNING: &str = "[/usr/bin/sha256sum, /dev/zero]";

/// The workspace's release programs and the rest of its build, which both
/// versions run.
const TARGET: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../target");

/// The lobby, which both versions build and test.
const LOBBY: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples/lobby");

/// The least factor of the candidate's start over the version before's
/// that it holds: a fifth, below the x1.5 both its runs read.
const RAISED: f64 = 1.2;

/// The kiosk's file `configuration` with [`BUSY`] services that burn a
/// processor each, and without its `sleep` line: a machine that runs a
/// service never sleeps, and a line that follows is not written (Q-518).
fn slowed(configuration: &str) -> String {
    let mut slowed: String = configuration
        .lines()
        .filter(|line| !line.starts_with("sleep:"))
        .fold(String::new(), |mut kept, line| {
            kept.push_str(line);
            kept.push('\n');
            kept
        });
    slowed.push_str(
        "\n# A slower start: processors kept busy from multi-user.target on.\nservices:\n",
    );
    for index in 1..=BUSY {
        let _ = writeln!(slowed, "  - name: busy{index}\n    command: {BURNING}");
    }
    slowed
}

/// Every file under `from` copied to `to`, its directories made.
fn copied(from: &Path, to: &Path) {
    std::fs::create_dir_all(to).expect("the copy's directory");
    for entry in std::fs::read_dir(from).expect("the example's directory") {
        let entry = entry.expect("an entry");
        let path = entry.path();
        let into = to.join(entry.file_name());
        if path.is_dir() {
            copied(&path, &into);
        } else {
            std::fs::copy(&path, &into).expect("a file of the example");
        }
    }
}

/// A checkout at `at` for the bench: the workspace's programs, a copy of
/// its lobby; the copy's kiosk file.
fn checkout(at: &Path) -> std::path::PathBuf {
    std::fs::create_dir_all(at).expect("the checkout");
    std::os::unix::fs::symlink(TARGET, at.join("target")).expect("the same programs");
    let lobby = at.join("examples/lobby");
    copied(Path::new(LOBBY), &lobby);
    lobby.join("kiosk01.atomos.yaml")
}

/// Verifies: REQ-CI-802. Technique: fault-injection. Oracle: specification.
#[test]
#[ignore = "a measurement: run it with --ignored when what the bench reads of an image's start is in question, on a build VM with the workspace's release programs laid out (ci/release-flags.sh release_lay), an hour"]
fn a_kiosk_kept_busy_as_it_starts_is_read_slower_to_start() {
    // Technique: fault injection, a real image slowed as it starts.
    // Oracle: docs/boot/testd.md "What coming up took" -- the processor
    // time the machine spent until its daemon started, every busy tick of
    // it -- and the bench's verdicts.tsv, a factor only where every run
    // said its value.
    assert!(
        Path::new(TARGET).join("release/atomos").is_file(),
        "the workspace's release programs are to be built and laid out first"
    );
    let root = Path::new(TARGET).join("bench-breaker");
    if root.exists() {
        std::fs::remove_dir_all(&root).expect("the last run's directory taken away");
    }
    let before = root.join("before");
    checkout(&before);
    let candidate = root.join("candidate");
    let kiosk = checkout(&candidate);
    let configuration = std::fs::read_to_string(&kiosk).expect("the kiosk's file");
    assert!(
        !configuration.contains("\nservices:"),
        "the lobby's kiosk runs no service of its own yet"
    );
    std::fs::write(&kiosk, slowed(&configuration)).expect("the slowed kiosk");
    let project = candidate.join("examples/lobby/atomos.project.yaml");
    let mut managed = std::fs::read_to_string(&project).expect("the project's file");
    managed.push_str("plane: kiosk01\n");
    std::fs::write(&project, managed).expect("the managed project");
    let into = root.join("into");
    let arguments: Vec<std::ffi::OsString> = [
        "cargo xtask",
        "scenario",
        "verify",
        "--before",
        &before.display().to_string(),
        "--candidate",
        &candidate.display().to_string(),
        "--into",
        &into.display().to_string(),
        "--rounds",
        "6",
        "--scenario",
        "lobby-test",
    ]
    .iter()
    .map(std::ffi::OsString::from)
    .collect();
    let _ = atomos_ci::task::dispatch(arguments, &atomos_output::Output::kept(false).0);
    let verdicts = std::fs::read_to_string(into.join("verdicts.tsv")).unwrap_or_default();
    println!("{verdicts}");
    let factor: Option<f64> = verdicts
        .lines()
        .find(|line| line.starts_with("lobby-test\tfirst\tmachine-start-cpu\t"))
        .and_then(|line| line.split('\t').nth(6)?.parse().ok());
    assert!(
        factor.is_some_and(|factor| factor >= RAISED),
        "the start read {factor:?} times the version before's: {verdicts}"
    );
}
