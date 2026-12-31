// SPDX-License-Identifier: Apache-2.0

//! The program as its socket unit runs it: no argument, a connection on
//! standard input, and what it says to the journal -- its standard error,
//! as text, where it is no journald stream -- where it is started wrongly
//! or handed what is no connection. The connection served is
//! `atomos_idmap::instance`'s tests; the service on an image is the
//! workflow suite's claim.

use atomos_testkit::run::Run;

/// The program's run with `arguments`, `input` on a pipe as its standard
/// input: its exit status and what it said.
fn ran(arguments: &[&str], input: &[u8]) -> (Option<i32>, String) {
    let out = Run::new(env!("CARGO_BIN_EXE_atomos-idmap"))
        .args(arguments)
        .stdin(input.to_vec())
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(String::from_utf8_lossy(&out.stdout), "");
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// Verifies: REQ-ENV-9. Technique: partition, an argument and two.
/// Oracle: specification, the usage said, status 2.
#[test]
fn an_argument_is_refused_with_its_usage() {
    for arguments in [&["serve"][..], &["--map", "users"][..]] {
        let (status, said) = ran(arguments, b"");
        assert_eq!(status, Some(2), "{arguments:?}");
        assert_eq!(
            said,
            "<3>[idmap-not-started] usage: atomos-idmap (its socket unit runs it, a connection \
             on standard input)\n",
            "{arguments:?}"
        );
    }
}

/// Verifies: REQ-ENV-9. Technique: fault-injection, standard input a pipe
/// and no socket. Oracle: specification, the kernel names no peer of a
/// pipe: the service's own fault, said at Error, and its unit failed.
#[test]
fn standard_input_that_is_no_connection_is_the_service_s_own_fault() {
    let (status, said) = ran(&[], b"");
    assert_eq!(status, Some(1));
    assert!(
        said.starts_with(
            "<3>[idmap-connection-not-served] the connection was not served: the kernel could \
             not say who connected"
        ),
        "{said}"
    );
}
