// SPDX-License-Identifier: Apache-2.0

//! The program as the runtime runs it, for what asks nothing of the
//! directory: its version; `VERSION`, whatever its input; `STATUS` where
//! the test's namespace holds no set; and an environment of no command, answered with CNI's error
//! object of code 4 and a status of 1.

use std::process::Output;

use atomos_testkit::run::Run;

/// The program run with `command` as `CNI_COMMAND` -- none where it is
/// none -- and `input` on its standard input.
fn ran(command: Option<&str>, input: &[u8]) -> Output {
    let mut run = Run::new(env!("CARGO_BIN_EXE_atomos-pod-ports"))
        .env_remove("CNI_COMMAND")
        .env_remove("CNI_CONTAINERID")
        .env_remove("CNI_IFNAME")
        .stdin(input.to_vec());
    if let Some(command) = command {
        run = run.env("CNI_COMMAND", command);
    }
    run.output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)))
}

/// Verifies: REQ-FIREWALL-234. Technique: scenario. Oracle: specification.
/// Decided by: CNI 1.1.0's `VERSION`, `STATUS` and error code 4. `VERSION`
/// names the versions spoken, `STATUS` where no set of the pods' ports is there
/// is no success, an environment of no command is refused with the error object
/// naming `CNI_COMMAND`, and `--version` is answered as every program of atomos
/// answers it.
#[test]
fn the_program_answers_the_runtime_on_its_standard_output() {
    let version = ran(Some("VERSION"), b"");
    assert_eq!(version.status.code(), Some(0));
    assert_eq!(
        String::from_utf8_lossy(&version.stdout),
        r#"{"cniVersion":"1.1.0","supportedVersions":["1.0.0","1.1.0"]}"#
    );
    let status = ran(
        Some("STATUS"),
        br#"{"cniVersion": "1.1.0", "bridge": "cni0"}"#,
    );
    // The test's own network namespace holds no set of the pods' ports:
    // not available (50), or the kernel's refusal to a user that may not
    // ask nf_tables (100) -- never ready.
    assert_eq!(status.status.code(), Some(1));
    let said: atomos_json::Value =
        atomos_json::from_slice(&status.stdout).expect("an error object");
    assert!(said["code"] == 50 || said["code"] == 100, "{said}");
    let refused = ran(None, br#"{"cniVersion": "1.1.0"}"#);
    assert_eq!(refused.status.code(), Some(1));
    let said: atomos_json::Value =
        atomos_json::from_slice(&refused.stdout).expect("an error object");
    assert_eq!(said["code"], 4);
    assert_eq!(said["cniVersion"], "1.1.0");
    assert!(
        said["msg"]
            .as_str()
            .is_some_and(|message| message.contains("CNI_COMMAND")),
        "{said}"
    );
    let output = Run::new(env!("CARGO_BIN_EXE_atomos-pod-ports"))
        .args(["--version"])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    assert_eq!(output.status.code(), Some(0));
    assert!(
        String::from_utf8_lossy(&output.stdout).starts_with("atomos-pod-ports "),
        "{output:?}"
    );
}
