// SPDX-License-Identifier: Apache-2.0

//! A control group namespace of a test process's own, as a target whose
//! `main` is `atomos_testkit_bus::peers::run_rooted` has it: the test's own
//! process reads its group as the root, a program it starts reads both
//! its own group and the test's as the root -- as a service the test
//! starts reads its caller's under `/proc` --, the user is the test's
//! own, and neither holds a capability.
//!
//! The target starts itself again as a program of the test's, as the
//! variable [`ROLE`] says.

use std::process::ExitCode;

use atomos_testkit::run::Run;
use atomos_testkit::timeout::Timeout;
use atomos_testkit_bus::peers::AT_THE_ROOT;
use atomos_testkit_network::namespaces::Test;

/// The variable that tells a process of this target it is started as a
/// program of the test's, and names the test's process: the program says
/// its own group, the test's group, its user and what it holds.
const ROLE: &str = "ATOMOS_TESTKIT_ROOTED_CALLER";

/// What `/proc` says of the process `pid`: its group in the unified
/// hierarchy, its user and its effective capabilities, a line each.
fn said_of(pid: &str) -> Vec<String> {
    let groups = std::fs::read_to_string(format!("/proc/{pid}/cgroup")).expect("its groups");
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).expect("its status");
    groups
        .lines()
        .filter(|line| line.starts_with("0::"))
        .map(ToOwned::to_owned)
        .chain(
            status
                .lines()
                .filter(|line| line.starts_with("Uid:") || line.starts_with("CapEff:"))
                .map(|line| line.split_whitespace().collect::<Vec<_>>().join(" ")),
        )
        .collect()
}

/// What the test's process, `/proc/self`, would say of itself with the
/// test's user and no capability, at the root.
fn at_the_root() -> Vec<String> {
    let user = atomos_syscall::process::geteuid().as_raw();
    vec![
        AT_THE_ROOT.to_owned(),
        format!("Uid: {user} {user} {user} {user}"),
        "CapEff: 0000000000000000".to_owned(),
    ]
}

#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn main() -> ExitCode {
    if let Ok(test) = std::env::var(ROLE) {
        for line in said_of("self").into_iter().chain(said_of(&test)) {
            println!("{line}");
        }
        return ExitCode::SUCCESS;
    }
    atomos_testkit_bus::peers::run_rooted(&[
        Test {
            name: "the_test_s_own_process_is_at_the_root_as_its_user_with_no_capability",
            body: the_test_s_own_process_is_at_the_root_as_its_user_with_no_capability,
        },
        Test {
            name: "a_program_the_test_starts_reads_itself_and_the_test_at_the_root",
            body: a_program_the_test_starts_reads_itself_and_the_test_at_the_root,
        },
    ])
}

fn the_test_s_own_process_is_at_the_root_as_its_user_with_no_capability() {
    assert_eq!(said_of("self"), at_the_root());
}

fn a_program_the_test_starts_reads_itself_and_the_test_at_the_root() {
    let ran = Run::new(std::env::current_exe().expect("this binary"))
        .env(ROLE, std::process::id().to_string())
        .stderr_to_stdout()
        .timeout(Timeout::Start)
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let said = String::from_utf8_lossy(&ran.stdout);
    assert!(ran.status.success(), "{said}");
    // Its own, then the test's: each at the root, as a service the test
    // starts reads its caller's group under `/proc`.
    let expected = [at_the_root(), at_the_root()].concat();
    assert_eq!(said.lines().collect::<Vec<_>>(), expected, "{said}");
}
