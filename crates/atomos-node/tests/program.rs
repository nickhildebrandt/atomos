// SPDX-License-Identifier: Apache-2.0

//! What `atomos-node` answers as a program: its command line, as its tree
//! says; `ship-journal` and `ship-metrics` where their unit gave them
//! nothing, `observe-isolation` and `observe-overlap` without their
//! settings, and `serve-status` where systemd handed it no socket, none of
//! which starts; and the cluster's commands outside a member.

use atomos_testkit::run::Run;

fn run(arguments: &[&str]) -> std::process::Output {
    Run::new(env!("CARGO_BIN_EXE_atomos-node"))
        .args(arguments)
        .env_remove("CREDENTIALS_DIRECTORY")
        .env_remove("STATE_DIRECTORY")
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// Verifies: REQ-ARG-15. Technique: partition -- `--version`, `--help`
/// and a word it does not know. Oracle: specification (its tree,
/// `atomos_node::command_line::COMMAND_LINE`: the help, the version line
/// of decision 0068, GNU's refusal with the usage status).
#[test]
fn the_program_answers_its_command_line_as_its_tree_says() {
    assert_eq!(
        atomos_testkit::command_line::unanswered(
            std::path::Path::new(env!("CARGO_BIN_EXE_atomos-node")),
            &atomos_node::command_line::COMMAND_LINE
        ),
        Vec::<String>::new()
    );
}

#[test]
fn a_shipper_its_unit_gave_nothing_does_not_start_and_says_why() {
    for command in ["ship-journal", "ship-security", "ship-metrics"] {
        let out = run(&[command]);
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(said.starts_with("<3>atomos-node: "), "{said}");
    }
}

/// Verifies: REQ-STATUS-18. Technique: partition. Oracle: specification
/// (systemd hands the socket as the standard input; anything else is no
/// socket to serve).
#[test]
fn the_status_service_handed_no_socket_does_not_start_and_says_why() {
    let out = Run::new(env!("CARGO_BIN_EXE_atomos-node"))
        .args(["serve-status"])
        .stdin("")
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        said.contains("atomos-node: systemd's socket was not handed as the standard input"),
        "{said}"
    );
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
    // No pools' act listening where it answers: the record is not told
    // that etcd is up, k3s's start fails, and that is said.
    let out = run(&["cluster-founded"]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(
        said.starts_with(
            "<3>atomos-node: k3s's etcd is up, and the record of this member's pool was not told \
             it ("
        ) && said.ends_with("k3s's start fails, and the next records it\n"),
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

/// Verifies: REQ-CLUSTER-322. The sites' agreement member's steps on a
/// machine that holds no seat -- no seats in its image -- found nothing,
/// start nothing and promote nothing, and say why, and its anchor where no
/// TPM is reached is refused; a takeover named with a
/// loss of no such kind is the program's usage. Technique: error guessing
/// (no settings where the image lays them). Oracle: the units' contract --
/// a failure, said, where a step cannot be taken.
#[test]
fn the_sites_member_s_steps_outside_a_seat_do_nothing_and_say_why() {
    for arguments in [
        &["sites-member", "found", "gw-berlin", "gw-berlin"][..],
        &["sites-member", "start"],
        &["sites-member", "promote"],
        &[
            "sites-member",
            "replace",
            "gw-berlin",
            "srv-berlin",
            "planned",
        ],
    ] {
        let out = run(arguments);
        assert_eq!(out.status.code(), Some(1), "{arguments:?}: {out:?}");
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(
            said.starts_with("<3>atomos-node: /usr/lib/atomos/sites-member/settings: "),
            "{arguments:?}: {said}"
        );
    }
    let out = run(&[
        "sites-member",
        "replace",
        "gw-berlin",
        "srv-berlin",
        "sideways",
    ]);
    assert_eq!(out.status.code(), Some(2), "{out:?}");
    // The anchor where no TPM is reached: refused, and said -- beside
    // what the TPM's own library writes.
    let out = run(&["sites-member", "anchor"]);
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .lines()
            .any(|line| line.starts_with("<3>atomos-node: ")),
        "{out:?}"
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
