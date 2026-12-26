// SPDX-License-Identifier: Apache-2.0

//! The program as a pool's unit runs it: arguments that ask for no act and
//! not the claim's question are said at the journal's error level, nothing
//! on its standard output, and it exits 1 -- before ZFS's libraries are
//! opened, so on any machine.

#[test]
fn arguments_that_ask_for_nothing_are_said_and_fail() {
    for arguments in [
        &[][..],
        &["da:ta", "internal"][..],
        &["data"][..],
        &["data", "2", "0", "internal"][..],
        &["create", "data", "2", "raidz", "internal"][..],
        &["create", "data", "2", "2", "internal"][..],
        &["create", "data", "2", "0", "usb"][..],
        &["create", "data", "2", "01", "internal"][..],
        &["recorded", "data", "usb"][..],
    ] {
        let output = atomos_testkit::run::Run::new(env!("CARGO_BIN_EXE_atomos-pools"))
            .args(arguments)
            .output()
            .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert_eq!(output.status.code(), Some(1), "{arguments:?}");
        assert!(output.stdout.is_empty(), "{output:?}");
        let said = String::from_utf8_lossy(&output.stderr);
        assert!(said.starts_with("<3>[pool-not-answered] asked ["), "{said}");
        assert!(
            said.ends_with("or the GUID kept, as `recorded <name> <internal|external>`\n"),
            "{said}"
        );
    }
}
