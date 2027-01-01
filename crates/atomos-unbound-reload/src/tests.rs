// SPDX-License-Identifier: Apache-2.0

//! The reload against a stand-in for Unbound's control socket, which reads
//! each connection's request and answers it as the test says, or goes away
//! as Unbound does when it ends.

use std::io::{BufRead as _, BufReader, Write as _};
use std::os::unix::net::UnixListener;
use std::path::{Path, PathBuf};
use std::thread::JoinHandle;

use atomos_serving::accepting::Listener as _;
use atomos_testkit::timeout::Timeout;

use super::{Failure, reloaded, run};

/// A stand-in for Unbound on a socket in `directory`, which answers each
/// connection, in turn, with the next of `answers`, and stops listening
/// once they are said: the socket, and the request lines it read. Each
/// connection is accepted as every listener of atomos's accepts one, by
/// atomos-serving (decision 0381).
fn resolver(directory: &Path, answers: &[&'static str]) -> (PathBuf, JoinHandle<Vec<String>>) {
    let socket = directory.join("control");
    let listener = UnixListener::bind(&socket).expect("a socket of the test's own");
    let answers = answers.to_vec();
    let serving = std::thread::spawn(move || {
        let read = answers
            .into_iter()
            .map(|answer| {
                let stream = listener
                    .accept_stream()
                    .expect("a connection")
                    .expect("a client, waited for");
                let mut reader = BufReader::new(&stream);
                let mut line = String::new();
                reader.read_line(&mut line).expect("a request");
                (&stream).write_all(answer.as_bytes()).expect("answered");
                line
            })
            .collect();
        // Gone, as an Unbound that ended is: a connection is refused.
        drop(listener);
        read
    });
    (socket, serving)
}

/// A directory of the test's own, shallow: a socket's address holds 108
/// bytes (§5d rule 31).
fn scratch() -> atomos_testkit::shallow::Directory {
    atomos_testkit::shallow::directory("unbound-reload").expect("a directory of the test's own")
}

/// The status Unbound 1.26.3 answers, as it writes it.
const STATUS: &str = "version: 1.26.3\nverbosity: 1\nthreads: 1\nmodules: 2 [ respip iterator ]\n\
                      uptime: 4 seconds\noptions: control(namedpipe)\n\
                      unbound (pid 41) is running...\n";

/// The program's run on `socket`: its exit status, and what it said.
fn ran(arguments: &[&str], socket: &Path) -> (u8, String) {
    let arguments: Vec<String> = arguments.iter().map(|&word| word.to_owned()).collect();
    let mut journal = Vec::new();
    let status = run(&arguments, socket, Timeout::Answer.duration(), &mut journal);
    (status, String::from_utf8(journal).expect("text"))
}

/// Verifies: REQ-UNBOUND-20 (the reload done once Unbound answers again).
/// Technique: scenario. Oracle: specification.
#[test]
fn the_reload_is_done_once_the_resolver_answers_its_status_after_it() {
    let directory = scratch();
    let (socket, serving) = resolver(directory.path(), &["ok\n", STATUS]);
    let (status, said) = ran(&[], &socket);
    assert_eq!(status, 0, "{said}");
    // The reload first, then the status, which the loop that runs with the
    // configuration read again answers.
    assert_eq!(
        serving.join().expect("the stand-in"),
        ["UBCT1 reload\n", "UBCT1 status\n"]
    );
    assert_eq!(
        said,
        "<6>[unbound-reloaded] the resolver read its configuration again and answers with it: \
         version: 1.26.3; \
         verbosity: 1; threads: 1; modules: 2 [ respip iterator ]; uptime: 4 seconds; options: \
         control(namedpipe); unbound (pid 41) is running...\n"
    );
}

/// Verifies: REQ-UNBOUND-20. Technique: fault-injection, partition. Oracle:
/// specification.
#[test]
fn a_reload_refused_or_not_answered_again_fails_and_says_why() {
    for (answers, failure, read) in [
        // Refused: no status asked.
        (
            &["error could not find next argument\n"][..],
            "<3>[unbound-not-reloaded] the resolver refused to read its configuration again: \
             error could not find next \
             argument\n",
            &["UBCT1 reload\n"][..],
        ),
        // Something said in place of `ok`: no reload Unbound gives.
        (
            &["reloading\nlater\n"][..],
            "<3>[unbound-not-reloaded] the resolver refused to read its configuration again: \
             reloading; later\n",
            &["UBCT1 reload\n"][..],
        ),
        // Unbound ended after the reload, as on a configuration it cannot
        // read: the status's connection refused, or cut where it was made
        // as the socket went.
        (
            &["ok\n"][..],
            "<3>[unbound-not-reloaded] the resolver took the reload and did not answer again: it \
             ended, as it does on a \
             configuration it cannot parse -- /etc/unbound/unbound.conf or a fragment of \
             /etc/unbound/atomos.d -- whose file and line its own words name in its unit's \
             journal, before this line; or it did not answer within the time given: ",
            &["UBCT1 reload\n"][..],
        ),
        // Ended while it was asked: the connection closed with no answer.
        (
            &["ok\n", ""][..],
            "<3>[unbound-not-reloaded] the resolver took the reload and did not answer again: it \
             ended, as it does on a \
             configuration it cannot parse -- /etc/unbound/unbound.conf or a fragment of \
             /etc/unbound/atomos.d -- whose file and line its own words name in its unit's \
             journal, before this line; or it did not answer within the time given: Unbound's \
             answer could not be read: Unbound closed the connection \
             without an answer\n",
            &["UBCT1 reload\n", "UBCT1 status\n"][..],
        ),
        // Answered again, and not with a status.
        (
            &["ok\n", "ok\n"][..],
            "<3>[unbound-not-reloaded] the resolver answered again, and not with its status: ok\n",
            &["UBCT1 reload\n", "UBCT1 status\n"][..],
        ),
        (
            &["ok\n", "error no\nmore\n"][..],
            "<3>[unbound-not-reloaded] the resolver answered again, and not with its status: \
             error no; more\n",
            &["UBCT1 reload\n", "UBCT1 status\n"][..],
        ),
    ] {
        let directory = scratch();
        let (socket, serving) = resolver(directory.path(), answers);
        let (status, said) = ran(&[], &socket);
        assert_eq!(status, 1, "{answers:?}: {said}");
        assert!(said.starts_with(failure), "{answers:?}: {said}");
        assert_eq!(serving.join().expect("the stand-in"), read, "{answers:?}");
    }
}

/// Verifies: REQ-UNBOUND-20. Technique: fault-injection. Oracle:
/// specification.
#[test]
fn a_resolver_not_running_is_not_told() {
    let directory = scratch();
    let failure = reloaded(
        &directory.path().join("control"),
        Timeout::Answer.duration(),
    )
    .expect_err("nobody listens");
    assert!(matches!(failure, Failure::Untold(_)), "{failure:?}");
    let (status, said) = ran(&[], &directory.path().join("control"));
    assert_eq!(status, 1);
    assert!(
        said.starts_with(
            "<3>[unbound-not-reloaded] the resolver could not be told to read its configuration \
             again: Unbound's \
             control socket "
        ),
        "{said}"
    );
}

/// Verifies: decision 0068 (a program asked wrongly does nothing). Technique:
/// partition. Oracle: specification.
#[test]
fn arguments_are_refused_and_nothing_is_told() {
    let directory = scratch();
    for arguments in [&["now"][..], &["--version", "x"], &["reload"]] {
        let (status, said) = ran(arguments, &directory.path().join("control"));
        assert_eq!(status, 2, "{arguments:?}");
        assert_eq!(
            said,
            "<3>[unbound-reload-not-asked] usage: atomos-unbound-reload (it takes no arguments: \
             the resolver's unit runs it \
             as its reload)\n"
        );
    }
}
