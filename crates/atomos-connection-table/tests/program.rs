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
    assert_eq!(
        String::from_utf8_lossy(&output.stderr),
        "<3>atomos-connection-table: the connection table keeps the least size, 131072 entries, \
         as it takes no arguments, and was given [\"now\"]\n"
    );
}
