// SPDX-License-Identifier: Apache-2.0

//! The program as its unit runs it: given an argument, it sizes nothing,
//! writes nothing, says why at the journal's error level and exits 1 -- the
//! machine keeps the least table the image holds.

#[test]
fn an_argument_sizes_nothing_and_is_said() {
    let output = atomos_testkit::run::Run::new(env!("CARGO_BIN_EXE_atomos-connection-table"))
        .args(["now"])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    // One entry, at the error level, of the message the least table kept
    // is (decision 0256: matched by its identity, never by its prose).
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(said.starts_with("<3>[connection-table-least] "), "{said}");
    assert_eq!(said.lines().count(), 1, "{said}");
}
