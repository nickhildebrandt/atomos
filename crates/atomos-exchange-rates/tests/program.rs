// SPDX-License-Identifier: Apache-2.0

//! The program as its units run it: `fetch` and `answer` and nothing
//! else, each saying to the journal -- its standard error, as text, where
//! it is no journald stream -- what it lacks.

use atomos_testkit::run::Run;

/// The program's run with `arguments` and the cache directory `cache`:
/// its exit status and what it said.
fn ran(arguments: &[&str], cache: Option<&std::path::Path>, input: &[u8]) -> (Option<i32>, String) {
    let mut run = Run::new(env!("CARGO_BIN_EXE_atomos-exchange-rates"))
        .args(arguments)
        .env_remove("CACHE_DIRECTORY")
        // Raised, so that what it says at Debug is said (decision 0352).
        .env("DEBUG_INVOCATION", "1")
        .stdin(input.to_vec());
    if let Some(cache) = cache {
        run = run.env("CACHE_DIRECTORY", cache);
    }
    let out = run
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// Verifies: REQ-RATES-11. Technique: partition, no run named, an
/// unknown one, two. Oracle: specification, the usage said, status 2.
#[test]
fn a_run_other_than_fetch_or_answer_is_refused_with_its_usage() {
    for arguments in [&[][..], &["serve"][..], &["fetch", "answer"][..]] {
        let (status, said) = ran(arguments, None, b"");
        assert_eq!(status, Some(2), "{arguments:?}");
        assert_eq!(
            said,
            "<3>[exchange-rates-started-wrongly] usage: atomos-exchange-rates fetch | answer (its \
             units run it: the timer fetch, the socket answer with a connection on standard \
             input)\n",
            "{arguments:?}"
        );
    }
}

/// Verifies: REQ-RATES-11, REQ-RATES-13. Technique: partition, each run without the
/// cache directory, and the answerer given no socket. Oracle:
/// specification, each says what it lacks, status 1; standard input that
/// is no socket is the service's own fault, said at Error, status 1.
#[test]
fn each_run_says_what_it_lacks() {
    let (status, said) = ran(&["fetch"], None, b"");
    assert_eq!(status, Some(1));
    assert!(
        said.contains("systemd named none (CACHE_DIRECTORY)"),
        "{said}"
    );
    let (status, said) = ran(&["answer"], None, b"");
    assert_eq!(status, Some(1));
    assert!(
        said.contains("systemd named none (CACHE_DIRECTORY)"),
        "{said}"
    );
    // A pipe on standard input, where systemd hands a connection.
    let directory = tempfile::Builder::new()
        .prefix("atomos-exchange-rates-program-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the test's own");
    // No caller's fault: what systemd handed is no connection, and the
    // instance fails, said at Error (CONTRIBUTING §6).
    let (status, said) = ran(&["answer"], Some(directory.path()), b"{}\0");
    assert_eq!(status, Some(1));
    assert!(
        said.starts_with(
            "<3>[exchange-rates-connection-ended] the connection was ended: the connection's \
             socket failed: "
        ),
        "{said}"
    );
}
