// SPDX-License-Identifier: Apache-2.0

//! `atomos-testd service-manager`, run as a claim's script runs it: words
//! that ask no question are refused before any bus is reached -- the
//! machine's own is never asked by a test (CONTRIBUTING.md §7) -- and said
//! with the questions it asks. Its answers are the module's tests, against
//! a manager of the tests' own; on a machine, the QEMU test's.

use atomos_testkit::run::Run;

#[test]
fn words_that_ask_no_question_are_refused_with_the_questions_it_asks() {
    let out = Run::new(env!("CARGO_BIN_EXE_atomos-testd"))
        .args(["service-manager", "stop", "a.service"])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert!(!out.status.success(), "{out:?}");
    assert_eq!(String::from_utf8_lossy(&out.stdout), "");
    assert_eq!(
        String::from_utf8_lossy(&out.stderr),
        "service-manager: usage: service-manager unit|start|freeze|thaw <name> | run <name> \
         <seconds> | list <state> <pattern> | unit-of <pid>\n"
    );
}
