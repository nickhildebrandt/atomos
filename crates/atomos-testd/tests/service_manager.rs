// SPDX-License-Identifier: Apache-2.0

//! `atomos-testd service-manager`, run as a claim's script runs it: words
//! that ask no question are refused by its tree before any bus is reached
//! -- the machine's own is never asked by a test (CONTRIBUTING.md §7) --
//! in GNU's words, the nearest question named where one is near. Its
//! answers are the module's tests, against a manager of the tests' own; on
//! a machine, the QEMU test's.

use atomos_testkit::run::Run;

/// Verifies: REQ-ARG-17. Technique: partition (a question it does not
/// ask, near none of its own and one transposition from `start`). Oracle:
/// specification (the tree's refusal of an unknown command, the nearest
/// command named where one is near, with the usage status).
#[test]
fn words_that_ask_no_question_are_refused_by_its_tree() {
    let program = env!("CARGO_BIN_EXE_atomos-testd");
    for (word, nearest) in [
        ("halt", String::new()),
        ("strat", "\nThe nearest command is 'start'.".to_owned()),
    ] {
        let out = Run::new(program)
            .args(["service-manager", word, "a.service"])
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(out.status.code(), Some(2), "{out:?}");
        assert_eq!(String::from_utf8_lossy(&out.stdout), "");
        assert_eq!(
            String::from_utf8_lossy(&out.stderr),
            format!(
                "{program}: unknown command '{word}'{nearest}\nTry '{program} service-manager \
                 --help' for more information.\n"
            )
        );
    }
}
