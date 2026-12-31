// SPDX-License-Identifier: Apache-2.0

//! A software TPM put in dictionary-attack lockout, as a machine somebody
//! tried passwords on is (research device-identity-spikes/repro-da.sh):
//! what the tests of the objects atomos makes `noDA` -- the journal's
//! anchor key, the vault's seal -- hold them to, from outside the code under
//! test, the TPM's own answer.

use std::path::Path;

use atomos_testkit_machines::tpm::Emulator;

/// `tpm` in lockout: a key without `noDA` made beside what is there, its
/// authorization value tried wrong until the TPM locks out -- one failure
/// does it, as a machine's own number of them does -- and the lockout
/// proven by the TPM's refusal of that key with its right authorization
/// (`TPM_RC_LOCKOUT`, 0x921). The key's files are made in `directory`.
///
/// # Panics
///
/// Where the TPM never locks out, or refuses the key otherwise.
pub(crate) fn locked_out(tpm: &Emulator, directory: &Path) {
    let guarded = directory.join("guarded.ctx");
    tpm.tool(
        "tpm2_createprimary",
        &[
            "-C",
            "o",
            "-G",
            "ecc256",
            "-a",
            "fixedtpm|fixedparent|sensitivedataorigin|userwithauth|sign",
            "-p",
            "the right one",
            "-c",
            &guarded.display().to_string(),
        ],
    );
    tpm.tool("tpm2_flushcontext", &["-t"]);
    let digest = directory.join("digest");
    std::fs::write(&digest, [0u8; 32]).expect("written");
    // One failure locks the TPM out, as a machine's does after its own
    // number of them (swtpm's 3 failures count slower than one a try).
    tpm.tool(
        "tpm2_dictionarylockout",
        &["-s", "-n", "1", "-t", "600", "-l", "600"],
    );
    let sign = |password: &str| {
        let signed = atomos_testkit::run::command("tpm2_sign")
            .env("TPM2TOOLS_TCTI", tpm.tcti())
            .args([
                "-c",
                &guarded.display().to_string(),
                "-p",
                password,
                "-g",
                "sha256",
                "-d",
            ])
            .arg(&digest)
            .args(["-o", "/dev/null"])
            .output()
            .expect("tpm2_sign runs");
        tpm.tool("tpm2_flushcontext", &["-t"]);
        signed
    };
    let in_lockout = || {
        let said = tpm.asked("tpm2_getcap", &["properties-variable"]);
        String::from_utf8_lossy(&said.stdout)
            .lines()
            .any(|line| line.contains("inLockout") && line.trim_end().ends_with('1'))
    };
    for _ in 0..4 {
        if in_lockout() {
            break;
        }
        assert!(
            !sign("a wrong one").status.success(),
            "a wrong authorization signed"
        );
    }
    assert!(in_lockout(), "the TPM never locked out");
    // The oracle that it is: the key without noDA refused with its right
    // authorization: TPM_RC_LOCKOUT, 0x921.
    let refused = sign("the right one");
    assert!(
        String::from_utf8_lossy(&refused.stderr).contains("Esys_Sign(0x921)"),
        "{refused:?}"
    );
}
