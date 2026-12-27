// SPDX-License-Identifier: Apache-2.0

//! What every unit that seals a secret to the TPM, or opens one from it,
//! takes as one (decision 0065): the TPM Software Stack systemd reaches the
//! TPM through, the group its device belongs to, and the barrier that ends
//! the moment the image's signed PCR policy opens what is sealed to it. The
//! barrier measures only where the stack is installed, so it is laid only
//! for a step that installs it.

use atomos_config::expectations::PCR_BARRIER;
use atomos_modulekit::module::Error;
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::step::Step;
use atomos_program_manifest::{Device, ProgramManifest, Variable};
use atomos_unit_file::written::{Part, Unit};

use super::{DIRECTORY, ID, text_or_refusal};
use crate::systemfile::SystemFile;

/// What systemd opens at run time to reach a TPM, which Debian's systemd
/// only suggests and so leaves out (`dlopen`, never linked): ESAPI, the
/// response codes, marshalling, and the device's TCTI. Without them
/// `systemd-creds` sees no TPM where there is one ("AES-128-CFB missing?")
/// and `systemd-pcrextend --graceful` measures nothing and succeeds -- "No
/// complete TPM2 support detected". The step whose units seal or open
/// installs them.
pub const TPM_STACK: &[&str] = &[
    "libtss2-esys-3.0.2-0t64",
    "libtss2-rc0t64",
    "libtss2-mu-4.0.1-0t64",
    "libtss2-tcti-device0t64",
];

/// The group `/dev/tpmrm0` belongs to, `0660`, which `tpm-udev` makes -- a
/// dependency of every library of [`TPM_STACK`]. A unit that reaches the TPM
/// is its member (`SupplementaryGroups=`) rather than given a capability that
/// passes every file's mode: the one device vocabulary's `tpm` row's.
pub const TPM_GROUP: &str = atomos_config::schema::devices::TPM_GROUP;

/// What `tpm2-tools` reaches the TPM through, said in the environment of a
/// unit that runs them: the kernel's resource manager, `/dev/tpmrm0`, of
/// [`TPM_GROUP`].
pub const TPM_TOOLS_DEVICE: (Variable, &str) = (
    match Variable::new("TPM2TOOLS_TCTI") {
        Ok(variable) => variable,
        Err(_) => panic!("TPM2TOOLS_TCTI is a variable a unit sets"),
    },
    "device:/dev/tpmrm0",
);

/// systemd's units that reach the TPM before `sysinit.target`, which every
/// unit of atomos's that opens a sealed secret, or uses a key bound to the
/// moment, starts after: each measures into a PCR -- the machine ID, a file
/// system -- or makes the storage root key, and a PCR measured while a
/// policy session is open fails that session (`TPM_RC_PCR_CHANGED`, 0x128),
/// which `systemd-creds` starts again a bounded number of times -- 30 in
/// systemd 257 (`RETRY_UNSEAL_MAX`). A booted machine showed it: PCR 15
/// measured in the middle of an opening, which then took 3 seconds and six
/// sessions. Ordered after them, what still fails a session is the
/// kernel's IMA: with Secure Boot on, its architecture policy measures
/// every module loaded into PCR 10 (`measure func=MODULE_CHECK`), which
/// no log of the machine's names, and udev loads modules while the opening
/// runs. The TPM's own commands show it: on the sealed test's second boot
/// four sessions failed, each with PCR 10 alone extended while it was open
/// (2026-12-27). Accepted as the final form (roadmap M4.238): the TPM's
/// `TPM_RC_PCR_CHANGED` says "read again", which `systemd-creds` does by
/// design, and nothing is lost by it; ordering the opening after udev, or
/// loading the modules before the switch to the root, would pay start
/// time on every boot for it. The test is exact: every failed session
/// carries that code alone and the same unseal's success follows it.
pub const EARLY_TPM_UNITS: [&str; 4] = [
    "systemd-tpm2-setup-early.service",
    "systemd-tpm2-setup.service",
    "systemd-pcrmachine.service",
    "systemd-pcrfs-root.service",
];

/// Why a unit reaches the TPM: the closed list of roles a unit of atomos's
/// is given `/dev/tpmrm0` in (decision 0065, amended 2026-12-23). A unit is
/// given the TPM through its role ([`TpmRole::granted`]), as its member
/// of [`TPM_GROUP`] with the resource manager its one TPM device.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TpmRole {
    /// The device signer, `atomos-device-signer` (roadmap M4.69): the one
    /// program that uses keys kept in the TPM.
    Signer,
    /// The keyring's unit and the early unit, each of which opens the
    /// vault's seal itself in the moment, before `sysinit.target` (decision
    /// 0258 as amended 2026-12-23).
    VaultOpener,
    /// atomos Setup's writer of the TPM's NV indices at installation
    /// (decision 0260).
    SetupNvWriter,
}

impl TpmRole {
    /// `program` given the TPM in this role: `/dev/tpmrm0`, and the group
    /// it belongs to.
    #[must_use]
    pub fn granted(self, mut program: ProgramManifest) -> ProgramManifest {
        // Each once, whatever the program had.
        program.devices.retain(|device| *device != Device::Tpm);
        program.devices.push(Device::Tpm);
        program.groups.retain(|group| group != TPM_GROUP);
        program.groups.push(TPM_GROUP.to_owned());
        program
    }
}

/// PCR 12 as the kernel reads it: what configured this boot from outside
/// the image -- a signed add-on's command line, a credential from the ESP,
/// a command line where Secure Boot is off -- which the stub measured, and
/// noughts at an atomos boot, which measures nothing there.
const PCR_12: &str = "/sys/class/tpm/tpm0/pcr-sha256/12";

/// A shell line, for `/bin/sh -c`, that ends well where PCR 12 holds
/// noughts alone, and otherwise fails, said on standard error: `missing`
/// where it cannot be read -- no TPM -- and, where it holds anything else,
/// its value, that this boot configured the kernel from outside its image,
/// and `then` (decision 0065).
#[must_use]
pub fn unconfigured(missing: &str, then: &str) -> String {
    format!(
        "pcr={PCR_12}; test -r \"$pcr\" || {{ echo '{missing}' >&2; exit 1; }}; \
         value=$(cat \"$pcr\") || exit 1; \
         case $value in ''|*[!0]*) echo \"PCR 12 holds $value, not noughts: this boot configured \
         the kernel from outside its image, {then}\" >&2; exit 1 ;; esac"
    )
}

/// The barrier of decision 0065, for `step`, whose units open a secret
/// sealed to the image's signed PCR policy: `systemd-pcrphase-sysinit`,
/// which ends the moment that policy opens by measuring `sysinit` into
/// PCR 11, holds or the machine stops (`FailureAction=halt`) -- a `sysinit`
/// that could not be measured leaves the moment open while the network comes
/// up -- and a unit that configures a network without default dependencies
/// waits for it too (`Before=network-pre.target`). On a machine without a
/// TPM it measures nothing and succeeds (`--graceful`), so that stops
/// nothing; the claim `ssh:sealed_moment_closed` says it.
///
/// # Errors
///
/// [`Error::Unsupported`] where `step` does not install every library of
/// [`TPM_STACK`]: a barrier without them measures nothing, said nowhere.
/// [`Error::Tree`] naming the drop-in.
pub fn hold_the_pcr_barrier(rootfs: &mut Rootfs, step: &Step) -> Result<(), Error> {
    if let Some(missing) = TPM_STACK
        .iter()
        .find(|library| !step.installs.iter().any(|named| named == *library))
    {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!(
                "decision 0065's barrier for a step that does not install {missing}: without \
                 the TPM Software Stack (`systemd::TPM_STACK`) it measures nothing -- name the \
                 stack among the packages the step installs"
            ),
        });
    }
    let mut barrier = Part::new("Unit");
    barrier
        .comment("Decision 0065: what is sealed to the image's signed PCR policy opens")
        .comment("until this unit measures sysinit into PCR 11. Where that fails the")
        .comment("moment stays open, so the machine stops; and nothing that configures")
        .comment("a network starts before it.")
        .directive("FailureAction", "halt")
        .directive("Before", "network-pre.target");
    let mut drop_in = Unit::new();
    drop_in.push(barrier);
    super::write_unit(
        rootfs,
        &SystemFile {
            path: format!("{DIRECTORY}/{PCR_BARRIER}.d/10-atomos.conf"),
            contents: text_or_refusal(&drop_in, &format!("the drop-in of {PCR_BARRIER}"))?,
            because: "decision 0065's barrier, before any network".to_owned(),
        },
    )
}

#[cfg(test)]
mod tests {
    use super::{Device, TPM_GROUP, TpmRole};

    /// Verifies: M4.69. Technique: partition -- a service given the TPM in
    /// its role, and the same given it again. Oracle: the role's grant,
    /// `/dev/tpmrm0` and its group each once, whatever the service had.
    #[test]
    fn a_tpm_granted_to_a_service_that_holds_one_is_its_once() {
        let once = (*crate::signer::service().program).clone();
        let again = TpmRole::Signer.granted(once.clone());
        for program in [&once, &again] {
            assert_eq!(
                program
                    .devices
                    .iter()
                    .filter(|device| **device == Device::Tpm)
                    .count(),
                1
            );
            assert_eq!(
                program
                    .groups
                    .iter()
                    .filter(|group| *group == TPM_GROUP)
                    .count(),
                1
            );
        }
        assert_eq!(again.devices, once.devices);
    }
}
