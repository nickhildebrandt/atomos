// SPDX-License-Identifier: Apache-2.0

//! What `atomos-node` answers as a program: `--version`, the one line every
//! atomos program says (decision 0068); its usage, asked anything else; and
//! `ship-journal` and `ship-metrics` where their unit gave them nothing,
//! and `observe-isolation` and `observe-overlap` without their settings,
//! none of which starts.

use atomos_testkit::run::Run;

fn run(arguments: &[&str]) -> std::process::Output {
    Run::new(env!("CARGO_BIN_EXE_atomos-node"))
        .args(arguments)
        .env_remove("CREDENTIALS_DIRECTORY")
        .env_remove("STATE_DIRECTORY")
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

#[test]
fn the_program_says_its_version_and_the_commit_it_was_built_from() {
    let out = run(&["--version"]);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!("{}\n", atomos_version::Identity::of("atomos-node"))
    );
    assert_eq!(String::from_utf8_lossy(&out.stderr), "");
}

#[test]
fn the_program_asked_anything_else_says_how_it_is_run() {
    for arguments in [
        &[][..],
        &["ship"],
        &["ship-journal", "now"],
        &["ship-metrics", "now"],
        &["observe-isolation", "now"],
        &["observe-overlap", "now"],
        &["cluster-authorities", "now"],
        &["cluster-join"],
        &["cluster-join", "leader"],
        &["cluster-join", "member", "nowhere"],
        &["cluster-pods"],
        &["cluster-pods", "10.42.0.0/16"],
        &["cluster-pods", "10.42.0.0", "0"],
        &["cluster-pods", "10.42.0.0/16", "soon"],
        &["cluster-pods", "10.42.0.0/16", "0", "more"],
        &["cluster-tasks"],
        &["cluster-tasks", "/sys/fs/cgroup"],
        &[
            "cluster-tasks",
            "/sys/fs/cgroup",
            "/var/log/containers",
            "more",
        ],
    ] {
        let out = run(arguments);
        assert_eq!(out.status.code(), Some(2), "{arguments:?}");
        assert_eq!(
            String::from_utf8_lossy(&out.stderr),
            "usage: atomos-node ship-journal | ship-metrics | observe-isolation | \
             observe-overlap | cluster-authorities | cluster-join \
             founder|member <address>... | cluster-pods <range> <seconds> | cluster-tasks <pods' \
             group> <pods' logs>\n"
        );
    }
}

#[test]
fn a_shipper_its_unit_gave_nothing_does_not_start_and_says_why() {
    for command in ["ship-journal", "ship-metrics"] {
        let out = run(&[command]);
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(said.starts_with("<3>atomos-node: "), "{said}");
    }
}

#[test]
fn the_cluster_s_commands_outside_a_member_do_nothing_and_say_why() {
    // No credential given by a unit: nothing is laid down.
    let out = run(&["cluster-authorities"]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        said.starts_with("<3>atomos-node: no credentials directory"),
        "{said}"
    );
    // No token where the authorities' unit lays it: nobody is asked, and
    // nothing is written.
    let out = run(&["cluster-join", "member", "192.0.2.1"]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        said.starts_with("<3>atomos-node: the cluster's token, /run/atomos-k3s/token, "),
        "{said}"
    );
    // No subnet flannel wrote, given no time to: nothing laid, and said.
    let out = run(&["cluster-pods", "10.42.0.0/16", "0"]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "<3>atomos-node: /run/flannel/subnet.env was not written within 0 s: k3s's flannel \
         gives it once the member's node has a subnet\n"
    );
}

/// Verifies: `observe-isolation` is the observer, which does not start
/// without its settings and says so on its standard error as a journal
/// line. Technique: error guessing (no settings where the unit reads them).
/// Oracle: the unit's contract -- a failure only where it cannot start.
#[test]
fn the_observer_without_its_settings_does_not_start() {
    let out = run(&["observe-isolation"]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        said.contains("/etc/atomos/isolation cannot be read"),
        "{said}"
    );
}

/// Verifies: `observe-overlap` is the observer of overlaps, which does not
/// start without its settings and says so on its standard error as a
/// journal line. Technique: error guessing (no settings where the unit
/// reads them). Oracle: the unit's contract -- a failure only where it
/// cannot start.
#[test]
fn the_observer_of_overlaps_without_its_settings_does_not_start() {
    let out = run(&["observe-overlap"]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        said.contains("/etc/atomos/overlap cannot be read"),
        "{said}"
    );
}

/// Verifies: REQ-BOOT-226. Technique: fault-injection. Oracle: specification.
#[test]
fn the_watch_of_the_pods_tasks_that_cannot_go_on_ends_and_says_why() {
    // A file is no group to watch the pods' groups below.
    let file = tempfile::NamedTempFile::new().expect("a file");
    let root = file.path().join("kubepods");
    let out = run(&[
        "cluster-tasks",
        root.to_str().expect("a path that is text"),
        "/var/log/containers",
    ]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        said.starts_with(
            "<3>[pod-tasks-unwatched] the pods' tasks are watched no more, as watching "
        ),
        "{said}"
    );
}
