// SPDX-License-Identifier: Apache-2.0

//! What `atomos-testd weighed` does: the weight it is told taken, and the
//! program after it become -- what the daemon starts every program through,
//! itself out of the out-of-memory killer's reach and what it starts not
//! (the flagship's breaking run of 2026-12-27).

use atomos_testkit::run::Run;

/// The weight this test's own process has: what any child of it starts at.
fn own_weight() -> i16 {
    std::fs::read_to_string("/proc/self/oom_score_adj")
        .expect("the test's own weight")
        .trim()
        .parse()
        .expect("a number")
}

/// Requirement: a program started as `weighed` runs at the weight it is
/// told, as the program itself, its arguments and standard streams its
/// own. Technique: a child's own `oom_score_adj` read from inside it, at a
/// weight above the test's own, which any process may take. Oracle:
/// proc(5)'s `oom_score_adj`, read by the program.
#[test]
fn a_weighed_program_runs_at_the_weight_it_is_told() {
    let told = (own_weight() + 37).min(1000);
    let out = Run::new(env!("CARGO_BIN_EXE_atomos-testd"))
        .args([
            "weighed",
            &told.to_string(),
            "cat",
            "/proc/self/oom_score_adj",
        ])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(out.status.success(), "{out:?}");
    assert_eq!(String::from_utf8_lossy(&out.stdout), format!("{told}\n"));
    assert_eq!(String::from_utf8_lossy(&out.stderr), "");
}

/// Requirement: a program the daemon starts carries its own name, not the
/// weigher's: the kernel names a process by the file it last became, and
/// the daemon's child becomes the daemon as `/proc/self/exe` -- the name
/// `exe` -- before it becomes the program; whatever reads a process's name
/// or its arguments (a claim, a kill line of the journal) reads the
/// program's. Technique: the daemon started under the name `exe`, as the
/// link it is started through gives it, the program reading its own name
/// and arguments. Oracle: proc(5)'s `comm` and `cmdline`.
#[test]
fn a_weighed_program_carries_its_own_name_and_arguments() {
    let directory = tempfile::tempdir().expect("a directory of the test's own");
    let exe = directory.path().join("exe");
    std::os::unix::fs::symlink(env!("CARGO_BIN_EXE_atomos-testd"), &exe).expect("linked");
    let own = own_weight().to_string();
    for (file, said) in [
        ("/proc/self/comm", "cat\n"),
        ("/proc/self/cmdline", "cat\0/proc/self/cmdline\0"),
    ] {
        let out = Run::new(&exe)
            .args(["weighed", &own, "cat", file])
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(out.status.success(), "{out:?}");
        assert_eq!(String::from_utf8_lossy(&out.stdout), said, "{file}");
    }
}

/// Requirement: told too little, a weight that is none or the kernel
/// refuses, or a program that is not there, `weighed` runs nothing and says
/// why. Technique: partition (the program not there told the test's own
/// weight, which a process without privileges may always take). Oracle: its
/// exit status and what it said.
#[test]
fn a_weighed_program_it_cannot_become_is_said_and_failed() {
    let own = own_weight().to_string();
    for (words, said) in [
        (
            &["weighed", "0"][..],
            "weighed: told a weight and a program, then the program's arguments\n",
        ),
        (&["weighed", "nine", "true"], "weighed: nine is no weight\n"),
        (
            &["weighed", "1001", "true"],
            "weighed: the weight 1001 could not be taken: Invalid argument (os error 22)\n",
        ),
        (
            &["weighed", &own, "/nonexistent/program"],
            "weighed: /nonexistent/program could not be run: No such file or directory (os error 2)\n",
        ),
    ] {
        let out = Run::new(env!("CARGO_BIN_EXE_atomos-testd"))
            .args(words)
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(out.status.code(), Some(1), "{words:?}: {out:?}");
        assert_eq!(String::from_utf8_lossy(&out.stdout), "", "{words:?}");
        assert_eq!(String::from_utf8_lossy(&out.stderr), said, "{words:?}");
    }
}
