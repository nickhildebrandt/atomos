// SPDX-License-Identifier: Apache-2.0

//! What `atomos-node` answers as a program: `--version`, the one line every
//! atomos program says (decision 0068); its usage, asked anything else; and
//! `ship-journal` and `ship-metrics` where their unit gave them nothing,
//! which do not start.

use atomos_testkit::run::Run;

fn run(arguments: &[&str]) -> std::process::Output {
    Run::new(env!("CARGO_BIN_EXE_atomos-node"))
        .args(arguments)
        .env_remove("CREDENTIALS_DIRECTORY")
        .env_remove("STATE_DIRECTORY")
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

#[test]
fn the_program_says_its_version_and_the_commit_it_was_built_from() {
    let out = run(&["--version"]);
    assert!(out.status.success(), "{out:?}");
    assert_eq!(
        String::from_utf8_lossy(&out.stdout),
        format!("{}\n", atomos_version::Identity::of("atomos-node"))
    );
    assert_eq!(String::from_utf8_lossy(&out.stderr), "");
}

#[test]
fn the_program_asked_anything_else_says_how_it_is_run() {
    for arguments in [
        &[][..],
        &["ship"],
        &["ship-journal", "now"],
        &["ship-metrics", "now"],
    ] {
        let out = run(arguments);
        assert_eq!(out.status.code(), Some(2), "{arguments:?}");
        assert_eq!(
            String::from_utf8_lossy(&out.stderr),
            "usage: atomos-node ship-journal | ship-metrics\n"
        );
    }
}

#[test]
fn a_shipper_its_unit_gave_nothing_does_not_start_and_says_why() {
    for command in ["ship-journal", "ship-metrics"] {
        let out = run(&[command]);
        assert_eq!(out.status.code(), Some(1), "{out:?}");
        let said = String::from_utf8_lossy(&out.stderr);
        assert!(said.starts_with("<3>atomos-node: "), "{said}");
    }
}
