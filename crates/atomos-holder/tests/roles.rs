// SPDX-License-Identifier: Apache-2.0

//! `atomos-holder` run as its units run it, each role by its first word:
//! a call that is none answered by the usage; `--version`; the fence with no
//! socket of its own and the unit's stop with no pod recorded, as on a
//! machine that holds nothing; and the holding process, its credentials
//! issued by a cluster's authorities as atomos-node issues them, against an
//! API server that is not there -- it says so, and stops at its word to
//! stop.

use std::io::{BufRead as _, BufReader};
use std::process::Stdio;
use std::sync::mpsc;
use std::time::SystemTime;

use atomos_syscall_process::process::{Pid, Signal, kill_process};
use atomos_testkit::run::command;
use atomos_testkit::timeout::Timeout;
use atomos_vault::authority::{Cluster, Root};

/// The program the test runs.
const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-holder");

/// The program run with `words`, its standard input none and the journal
/// its standard error: its exit code and what it said.
fn ran(words: &[&str]) -> (Option<i32>, String) {
    let output = command(PROGRAM)
        .args(words)
        .env_remove("JOURNAL_STREAM")
        .env_remove("CREDENTIALS_DIRECTORY")
        .stdin(Stdio::null())
        .output()
        .expect("run");
    (
        output.status.code(),
        String::from_utf8_lossy(&output.stderr).into_owned(),
    )
}

/// Verifies: REQ-REPLICATION-15. Technique: scenario. Oracle: specification.
#[test]
fn each_role_is_named_by_its_first_word_and_a_call_that_is_none_is_answered_by_the_usage() {
    let (code, said) = ran(&[]);
    assert_eq!(code, Some(2));
    assert!(
        said.starts_with("usage: atomos-holder hold SERVER"),
        "{said}"
    );
    assert_eq!(ran(&["--version"]).0, Some(0));
    // No fence's socket on the machine the test runs on: whom it answers
    // is not known.
    let (code, said) = ran(&["fence", "/nonexistent"]);
    assert_eq!(code, Some(1));
    assert!(
        said.contains("the fence's socket's owner is not known"),
        "{said}"
    );
    // No pod recorded: nothing to stop.
    assert_eq!(ran(&["stop"]), (Some(0), String::new()));
}

/// Verifies: REQ-KUBERNETES-1. Technique: partition. Oracle: specification.
#[test]
fn the_holding_process_with_its_credentials_asks_the_api_server_and_stops_at_its_word() {
    let directory = tempfile::tempdir().expect("a directory");
    let now = SystemTime::now();
    // The servers' authority any authority's certificate: the server is
    // never reached.
    let authority = Root::made("lab", "localhost", now)
        .and_then(|root| root.certificate())
        .expect("an authority");
    let client = Cluster::made("lab", now)
        .and_then(|cluster| cluster.user("atomos:holder:node1", now))
        .expect("the holder's certificate");
    std::fs::write(directory.path().join("authority"), authority).expect("written");
    std::fs::write(directory.path().join("client"), client.expose_secret()).expect("written");
    let mut holding = command(PROGRAM)
        .args(["hold", "https://localhost:1/"])
        .env_remove("JOURNAL_STREAM")
        .env_remove("NOTIFY_SOCKET")
        .env("CREDENTIALS_DIRECTORY", directory.path())
        .stdin(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("started");
    let (told, lines) = mpsc::channel();
    let stderr = holding.stderr.take().expect("its standard error");
    let reading = std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines() {
            let Ok(line) = line else {
                return;
            };
            if told.send(line).is_err() {
                return;
            }
        }
    });
    // Its first tick asks the API for the guard Leases: nobody answers.
    // Its word to stop is blocked by then, and read from its signalfd.
    loop {
        let line = lines
            .recv_timeout(Timeout::Answer.duration())
            .expect("said in time");
        if line.contains("the guard Leases could not be read") {
            break;
        }
    }
    let pid = Pid::from_raw(i32::try_from(holding.id()).expect("a process ID")).expect("a pid");
    kill_process(pid, Signal::TERM).expect("told to stop");
    let status = holding.wait().expect("ended");
    reading.join().expect("the reading thread");
    assert_eq!(status.code(), Some(0));
    assert!(
        lines
            .try_iter()
            .any(|line| line.contains("stopping: the guarded pods are stopped by the unit's stop")),
        "no word of its stop"
    );
}

/// Verifies: REQ-KUBERNETES-1. Technique: partition. Oracle: specification.
#[test]
fn the_holding_process_whose_certificate_names_no_holder_says_so_and_holds_nothing() {
    let directory = tempfile::tempdir().expect("a directory");
    let now = SystemTime::now();
    let authority = Root::made("lab", "localhost", now)
        .and_then(|root| root.certificate())
        .expect("an authority");
    let client = Cluster::made("lab", now)
        .and_then(|cluster| cluster.user("system:node:node1", now))
        .expect("a node's certificate");
    std::fs::write(directory.path().join("authority"), authority).expect("written");
    std::fs::write(directory.path().join("client"), client.expose_secret()).expect("written");
    let output = command(PROGRAM)
        .args(["hold", "https://localhost:1/"])
        .env_remove("JOURNAL_STREAM")
        .env("CREDENTIALS_DIRECTORY", directory.path())
        .stdin(Stdio::null())
        .output()
        .expect("run");
    assert_eq!(output.status.code(), Some(1));
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(
        said.contains("its certificate names \"system:node:node1\", no holder's user"),
        "{said}"
    );
}
