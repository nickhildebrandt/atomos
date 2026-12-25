// SPDX-License-Identifier: Apache-2.0

//! The TPM's claims asked of a software TPM by the program itself, as a
//! machine is asked them (research ms-own-keys L3's TPM half and L5;
//! roadmap M9.67): swtpm serves a socket where a machine has its resource
//! manager, `dev/tpmrm0` under the root the program is given, and the
//! kernel's PCR files beside it hold what swtpm's PCRs hold after its
//! start, noughts. What the harness's own tests prove against its
//! simulated TPM, a real TPM implementation -- libtpms, the reference
//! code's -- answers here, before the test laptop's chip does. And the
//! capture's endorsement keys and fixed properties, asked through the same
//! channel, are held to what tpm2-tools reads of the same TPM.

use std::os::fd::OwnedFd;
use std::path::Path;

use atomos_hardware_harness::tpm::identity::{self, FIXED, FIXED_NAMES};
use atomos_testkit::run::Run;

const PROGRAM: &str = env!("CARGO_BIN_EXE_atomos-hardware-harness");

/// swtpm serving the root `root`'s `dev/tpmrm0`, already started up: the
/// socket bound and listened on here and handed to swtpm as its standard
/// input, so that the program's connection waits in its backlog and nothing
/// waits for swtpm to listen; its control socket beside it, where
/// tpm2-tools' `swtpm` TCTI looks for it. It dies with the test's thread.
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
            root.join("dev/tpmrm0.ctrl").display()
        ))
        .stdin(OwnedFd::from(listening))
        .spawn()
        .expect("swtpm starts")
}

/// `claim` asked of the machine under `root` by the program: its status
/// and its record.
fn asked(claim: &str, root: &Path) -> (Option<i32>, atomos_json::Value) {
    let out = Run::new(PROGRAM)
        .args([claim, "--root"])
        .args([root])
        .output()
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
    let said = String::from_utf8_lossy(&out.stdout);
    let record = atomos_json::from_str(said.trim_end())
        .unwrap_or_else(|error| panic!("{}: {out:?}", atomos_error::said(&error)));
    (out.status.code(), record)
}

/// The value of the measure `name` in `record`.
fn measure(record: &atomos_json::Value, name: &str) -> i64 {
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

/// A tool of tpm2-tools run against the swtpm `served` serves under
/// `root`: what it wrote to its standard output, it having ended 0.
fn tool(root: &Path, tool: &str, arguments: &[&str]) -> String {
    let out = atomos_testkit::run::command(tool)
        .args(arguments)
        .current_dir(root)
        .env(
            "TPM2TOOLS_TCTI",
            format!("swtpm:path={}", root.join("dev/tpmrm0").display()),
        )
        .output()
        .unwrap_or_else(|error| panic!("{tool}: {}", atomos_error::said(&error)));
    assert!(out.status.success(), "{tool}: {out:?}");
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// The raw value of each property `tpm2_getcap properties-fixed` said, by
/// its name without `TPM2_PT_`: a name ending in a colon at the line's
/// start, then `raw:` in hexadecimal or decimal below it.
fn raw_properties(said: &str) -> std::collections::BTreeMap<String, u32> {
    let mut properties = std::collections::BTreeMap::new();
    let mut name = None;
    for line in said.lines() {
        if let Some(named) = line
            .strip_prefix("TPM2_PT_")
            .and_then(|line| line.strip_suffix(':'))
        {
            name = Some(named.to_owned());
        } else if let (Some(named), Some(raw)) = (&name, line.trim().strip_prefix("raw: ")) {
            let value = raw.strip_prefix("0x").map_or_else(
                || raw.parse(),
                |hexadecimal| u32::from_str_radix(hexadecimal, 16),
            );
            properties.insert(named.clone(), value.expect("a raw value"));
        }
    }
    properties
}

#[test]
#[ignore = "an oracle: needs swtpm, tpm2_getcap and tpm2_createek, and the mechanism stage runs it"]
fn the_endorsement_keys_and_fixed_properties_read_of_a_software_tpm_are_tpm2_tools_own() {
    // Equivalence against a second reader of the same TPM; oracle:
    // tpm2-tools (tpm2_createek's default templates are the TCG's L-1 and
    // L-2, tpm2_getcap the TPM's own answer). The capture's commands --
    // `TPM2_CreatePrimary` in the endorsement hierarchy, the whole answer
    // read, the object flushed; one `TPM2_GetCapability` -- asked of
    // libtpms through the channel the program asks a machine's TPM by.
    let directory = atomos_testkit::shallow::directory("identity").expect("a directory");
    let root = directory.path();
    let mut emulator = served(root);
    let mut channel =
        atomos_hardware_harness::tpm::open(&root.join("dev/tpmrm0")).expect("the TPM's socket");
    let keys = identity::endorsement_keys(&mut *channel).expect("the endorsement keys");
    let properties = identity::fixed_properties(&mut *channel).expect("the fixed properties");
    drop(channel);
    // Nothing the capture made is left: swtpm has no resource manager to
    // flush what a client left.
    let transient = tool(root, "tpm2_getcap", &["handles-transient"]);
    let fixed = raw_properties(&tool(root, "tpm2_getcap", &["properties-fixed"]));
    let mut made = Vec::new();
    for kind in ["rsa", "ecc"] {
        let public = format!("{kind}.pub");
        tool(
            root,
            "tpm2_createek",
            &["-c", &format!("{kind}.ctx"), "-G", kind, "-u", &public],
        );
        let bytes = std::fs::read(root.join(&public)).expect("the public area");
        made.push(identity::read(&bytes).expect("a key's public area"));
    }
    emulator.kill().expect("swtpm stopped");
    emulator.wait().expect("swtpm reaped");
    assert_eq!(transient.trim(), "", "handles left: {transient}");
    assert_eq!(keys, made);
    assert_eq!(keys.iter().map(Vec::len).collect::<Vec<_>>(), [256, 64]);
    assert_eq!(properties.values.first().map(|(tag, _)| *tag), Some(FIXED));
    for (at, name) in FIXED_NAMES.iter().enumerate() {
        let tag = FIXED + u32::try_from(at).expect("a few");
        let ours = properties.values.iter().find(|(asked, _)| *asked == tag);
        assert_eq!(
            ours.map(|(_, value)| *value),
            fixed.get(*name).copied(),
            "{name}: {}",
            properties.table()
        );
    }
}
