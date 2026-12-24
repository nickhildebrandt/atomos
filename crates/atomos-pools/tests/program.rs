// SPDX-License-Identifier: Apache-2.0

//! The program as the creating unit runs it: arguments that ask about no
//! pool are said at the journal's error level, nothing on its standard
//! output, and it exits 1.

#[test]
fn arguments_that_ask_about_no_pool_are_said_and_fail() {
    for arguments in [
        &[][..],
        &["da:ta", "internal"][..],
        &["data"][..],
        &["data", "2", "raidz", "internal"][..],
        &["data", "2", "2", "internal"][..],
        &["data", "2", "1", "usb"][..],
        &["data", "2", "1", "internal", "017"][..],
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
            said.ends_with("one less than its disks, three at most\n"),
            "{said}"
        );
    }
}
