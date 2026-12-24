// SPDX-License-Identifier: Apache-2.0

//! The TPM's claims asked of a software TPM by the program itself, as a
//! machine is asked them (research ms-own-keys L3's TPM half and L5;
//! roadmap M9.67): swtpm serves a socket where a machine has its resource
//! manager, `dev/tpmrm0` under the root the program is given, and the
//! kernel's PCR files beside it hold what swtpm's PCRs hold after its
//! start, noughts. What the harness's own tests prove against its
//! simulated TPM, a real TPM implementation -- libtpms, the reference
//! code's -- answers here, before the test laptop's chip does.

use std::os::fd::OwnedFd;
use std::path::Path;

use atomos_testkit::run::Run;

const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-hardware-harness");

/// swtpm serving the root `root`'s `dev/tpmrm0`, already started up: the
/// socket bound and listened on here and handed to swtpm as its standard
/// input, so that the program's connection waits in its backlog and nothing
/// waits for swtpm to listen. It dies with the test's thread.
fn served(root: &Path) -> std::process::Child {
    for directory in ["dev", "state", "sys/class/tpm/tpm0/pcr-sha256"] {
        std::fs::create_dir_all(root.join(directory)).expect("a directory");
    }
    for pcr in [7, 11, 12] {
        std::fs::write(
            root.join(format!("sys/class/tpm/tpm0/pcr-sha256/{pcr}")),
            format!("{}\n", "00".repeat(32)),
        )
        .expect("a PCR's file");
    }
    let listening =
        std::os::unix::net::UnixListener::bind(root.join("dev/tpmrm0")).expect("a socket");
    atomos_testkit::run::orphanless("/usr/bin/swtpm")
        .args(["socket", "--tpm2", "--flags", "not-need-init,startup-clear"])
        .arg(format!("--tpmstate=dir={}", root.join("state").display()))
        .args(["--server", "type=unixio,fd=0"])
        .arg(format!(
            "--ctrl=type=unixio,path={}",
            root.join("ctrl").display()
        ))
        .stdin(OwnedFd::from(listening))
        .spawn()
        .expect("swtpm starts")
}

/// `claim` asked of the machine under `root` by the program: its status
/// and its record.
fn asked(claim: &str, root: &Path) -> (Option<i32>, serde_json::Value) {
    let out = Run::new(PROGRAM)
        .args([claim, "--root"])
        .args([root])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let said = String::from_utf8_lossy(&out.stdout);
    let record = serde_json::from_str(said.trim_end())
        .unwrap_or_else(|error| panic!("{}: {out:?}", atomos_error::said(&error)));
    (out.status.code(), record)
}

/// The value of the measure `name` in `record`.
fn measure(record: &serde_json::Value, name: &str) -> i64 {
    record["measures"]
        .as_array()
        .and_then(|measures| measures.iter().find(|measure| measure["name"] == name))
        .and_then(|measure| measure["value"].as_i64())
        .unwrap_or_else(|| panic!("no measure {name}: {record}"))
}

#[test]
#[ignore = "an oracle: needs swtpm, and the mechanism stage runs it"]
fn a_software_tpm_opens_both_seals_by_their_policies_and_refuses_every_breaker() {
    // State transition over the whole claim against libtpms; oracle: the
    // TPM 2.0 Library's policy rules as the reference code implements
    // them, and the designs' grants (decision 0065 as amended, the
    // delegated seal of 47-planesigner1's addendum).
    let directory = atomos_testkit::shallow::directory("unlock").expect("a directory");
    let mut emulator = served(directory.path());
    let (status, record) = asked("unlock-policy", directory.path());
    emulator.kill().expect("swtpm stopped");
    emulator.wait().expect("swtpm reaped");
    assert_eq!(status, Some(0), "{record}");
    assert_eq!(record["verdict"], "held", "{record}");
    assert_eq!(measure(&record, "opened"), 2, "{record}");
    assert_eq!(measure(&record, "refused"), 7, "{record}");
}

#[test]
#[ignore = "an oracle: needs swtpm, and the mechanism stage runs it"]
fn a_software_tpm_makes_and_signs_with_rsa_2048_and_refuses_a_size_no_tpm_has() {
    // Partition of sizes on libtpms: RSA-2048 taken, made and signing; the
    // size no TPM has refused (else the claim would be invalid).
    let directory = atomos_testkit::shallow::directory("parameters").expect("a directory");
    let mut emulator = served(directory.path());
    let (status, record) = asked("tpm-parameters", directory.path());
    emulator.kill().expect("swtpm stopped");
    emulator.wait().expect("swtpm reaped");
    assert_eq!(status, Some(0), "{record}");
    assert_eq!(record["verdict"], "held", "{record}");
    assert!(measure(&record, "largest-rsa") >= 2048, "{record}");
    assert_eq!(measure(&record, "rsa-2048"), 1, "{record}");
}
