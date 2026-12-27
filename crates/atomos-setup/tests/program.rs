// SPDX-License-Identifier: Apache-2.0

//! The program as its service runs it: with no argument. One given is
//! refused, said on its standard error, nothing on its standard output,
//! and it ends 2 -- before anything is read or written; on a machine no
//! image declares an installation for, it ends 1, said.

#[test]
fn an_argument_is_refused_before_anything_is_read() {
    // Requirement: M8.29, non-interactive -- what it installs is what the
    // machine started, onto the disks its settings name, and nothing else
    // may be asked of it. Technique: example. Oracle: the program's
    // contract above.
    let output = atomos_testkit::run::Run::new(env!("CARGO_BIN_EXE_atomos-setup"))
        .args(["/dev/sda"])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(output.status.code(), Some(2), "{output:?}");
    assert!(output.stdout.is_empty(), "{output:?}");
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(said.contains("atomos-setup takes no arguments"), "{said}");
    assert!(said.contains("nothing has been written"), "{said}");
}

#[test]
fn a_machine_no_image_of_atomos_declares_an_installation_for_installs_nothing() {
    // Requirement: section 7, what does not read installs nothing; run on
    // a machine no image of atomos started -- the one the tests run on --
    // it finds no installation declared and ends 1, said. Technique:
    // example. Oracle: the program's first step, the file every image
    // carries (`atomos_installer::declared::FILE`).
    let output = atomos_testkit::run::Run::new(env!("CARGO_BIN_EXE_atomos-setup"))
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(output.status.code(), Some(1), "{output:?}");
    let said = String::from_utf8_lossy(&output.stderr);
    assert!(
        said.contains(&format!(
            "reading {}, what the image declares",
            atomos_installer::declared::FILE
        )),
        "{said}"
    );
}
