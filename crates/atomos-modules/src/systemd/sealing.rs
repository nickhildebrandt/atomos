// SPDX-License-Identifier: Apache-2.0

//! What every unit that seals a secret to the TPM, or opens one from it,
//! takes as one (decision 0065): the TPM Software Stack systemd reaches the
//! TPM through, the group its device belongs to, and the barrier that ends
//! the moment the image's signed PCR policy opens what is sealed to it. The
//! barrier measures only where the stack is there, so it is laid only for
//! a step that needs it.

use atomos_composition::Need;
use atomos_config::expectations::PCR_BARRIER;
use atomos_modulekit::module::Error;
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::step::Step;
use atomos_program_manifest::{Device, ProgramManifest, Variable};
use atomos_unit_file::written::{Part, Unit};

use super::{DIRECTORY, ID, text_or_refusal};
use crate::systemfile::SystemFile;

/// What a unit that seals a secret to the TPM, or opens one from it, uses
/// (decision 0065): systemd's feature `tpm` -- ESAPI, its response codes
/// and marshalling, each opened by `dlopen` and named by a `.note.dlopen`
/// of systemd's shared library, never linked -- and the TCTI of the
/// device, which ESAPI's loader opens by its name and no note declares
/// (`atomos_composition::undeclared`). Without them `systemd-creds` sees
/// no TPM where there is one ("AES-128-CFB missing?") and
/// `systemd-pcrextend --graceful` measures nothing and succeeds -- "No
/// complete TPM2 support detected". What meets each is the composition's
/// (`atomos_engine::needs`), never named here.
#[must_use]
pub fn tpm_stack() -> [Need; 2] {
    [
        Need::feature("systemd", "tpm"),
        Need::soname("libtss2-tcti-device.so.0"),
    ]
}

/// Debian's packages that meet [`tpm_stack`] in an image laid from
/// Debian's packages, whose systemd only suggests them and so leaves them
/// out: ESAPI, the response codes, marshalling and the device's TCTI. The
/// one place they are named; they go with the image laid from Debian's
/// packages (decision 0300; roadmap M24.21 resolves the modules' needs to
/// the recipes, M24.29 removes the Debian path).
pub const TPM_STACK: &[&str] = &[
    "libtss2-esys-3.0.2-0t64",
    "libtss2-rc0t64",
    "libtss2-mu-4.0.1-0t64",
    "libtss2-tcti-device0t64",
];

/// `step`, whose units seal to the TPM or open from it -- a step that
/// installs packages (`apt::installing`) --, with what they use: it needs
/// [`tpm_stack`], and installs what meets it in an image laid from
/// Debian's packages ([`TPM_STACK`]).
#[must_use]
pub fn using_the_tpm(step: Step) -> Step {
    step.using(tpm_stack()).installs(TPM_STACK.iter().copied())
}

/// The group `/dev/tpmrm0` belongs to, `0660`, by the rule of `tpm-udev` --
/// a dependency of every library of [`TPM_STACK`]. A unit of atomos's that
/// reaches the TPM is its member (`SupplementaryGroups=`) rather than given
/// a capability that passes every file's mode. No word of the one device
/// vocabulary grants it: only atomos's own units talk to the TPM (Q-193 as
/// amended by the owner's answer of 2026-12-29, D-20261229-2152-8).
pub const TPM_GROUP: &str = "tss";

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
///
/// What waits before the pools waits for fewer: [`BEFORE_THE_POOLS`].
pub const EARLY_TPM_UNITS: [&str; 4] = [
    "systemd-tpm2-setup-early.service",
    "systemd-tpm2-setup.service",
    "systemd-pcrmachine.service",
    "systemd-pcrfs-root.service",
];

/// Of [`EARLY_TPM_UNITS`], those the units before the pools wait for -- the
/// early unit, which opens the vault's seal, and the barrier that ends the
/// moment it opens in (roadmap M4.60; the coordinator's ruling of 2026-12-30
/// on block earlywindow): every one but `systemd-tpm2-setup.service`. That
/// unit makes nothing an opening needs (systemd 257.13's
/// `units/systemd-tpm2-setup*.service.in` and `src/tpm2-setup/tpm2-setup.c`,
/// read 2026-12-30): `systemd-tpm2-setup-early.service`, which it is ordered
/// after, makes the storage root key where the TPM keeps none and keeps its
/// public half in `/run`; the later unit finds the key the early one made
/// and copies that half to `/var/lib/systemd`, which no opening reads, and
/// measures nothing. The opening takes the key from the TPM
/// (`atomos_tpm::parent`). So the pools wait for it no longer.
pub const BEFORE_THE_POOLS: [&str; 3] = [
    "systemd-tpm2-setup-early.service",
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
    /// The early unit, which opens the vault's seal in the moment, before
    /// `sysinit.target` and before any pool is read (decision 0258 as
    /// amended 2026-12-29, roadmap M4.60), and the keyring's unit, which
    /// loads a seal and holds it to the moment to say why it was handed
    /// nothing, never opening one (REQ-VAULT-117).
    VaultOpener,
    /// atomos Setup's writer of the TPM's NV indices at installation
    /// (decision 0260).
    SetupNvWriter,
    /// The time service's steerer, which reads and writes the record of
    /// the latest time the machine vouches for (decision 0207, amended
    /// 2026-12-29; roadmap M5.179) -- the one process of the time service
    /// that reaches the TPM, so that the one that talks to the network
    /// reaches none.
    ClockFloor,
    /// The sites' agreement member's anchor, `atomos-sites-anchor`, which
    /// holds the member's state to its NV counter before etcd starts
    /// (decision 0081 as amended 2026-12-31, decision 0065 as amended
    /// 2026-12-31) -- the one process of the member that reaches the TPM,
    /// so that etcd, which talks to the network, reaches none.
    SitesAnchor,
    /// The keyring's unit where it keeps a device vault, whichever way the
    /// vault opens: it holds the device vault to its anchor, a counter in
    /// the TPM it reads and raises as it keeps each copy (decision 0019 and
    /// decision 0065, each as amended 2026-12-31; REQ-VAULT-363). Where the
    /// TPM opens the vault, [`TpmRole::VaultOpener`] grants the same.
    DeviceVaultKeeper,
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

/// The barrier of decision 0065, for `step`, whose units open a secret
/// sealed to the image's signed PCR policy: `systemd-pcrphase-sysinit`,
/// which ends the moment that policy opens by measuring `sysinit` into
/// PCR 11, holds or the machine stops (`FailureAction=halt`) -- a `sysinit`
/// that could not be measured leaves the moment open while the network comes
/// up -- and a unit that configures a network without default dependencies
/// waits for it too (`Before=network-pre.target`). On a machine without a
/// TPM it measures nothing and succeeds (`--graceful`), so that stops
/// nothing; the claim `ssh:sealed_moment_closed` says it. Where the
/// machine's desktop keeps the consoles off the screen, a failure puts them
/// back on it before the machine stops (`OnFailure=`, as `step` carries it:
/// [`super::Halted`], decision 0269 point 3).
///
/// # Errors
///
/// [`Error::Unsupported`] where `step` does not need the TPM Software
/// Stack ([`tpm_stack`]), or, while Debian's packages lay the image, does
/// not install what meets it ([`TPM_STACK`]) -- [`using_the_tpm`] gives
/// both: a barrier without it measures nothing, said nowhere; and where it
/// does not carry where a halt says why ([`super::Halted::declared`]).
/// [`Error::Tree`] naming the drop-in.
pub fn hold_the_pcr_barrier(rootfs: &mut Rootfs, step: &Step) -> Result<(), Error> {
    let unmet = tpm_stack()
        .iter()
        .find(|need| !step.uses.contains(*need))
        .map(Need::text)
        .or_else(|| {
            // While Debian's packages lay the image, nothing resolves a need
            // to them (decision 0300): what meets the stack is installed by
            // the step, or the image has no TPM Software Stack. Goes with
            // the Debian path (roadmap M24.21).
            TPM_STACK
                .iter()
                .find(|package| !step.installs.iter().any(|installed| installed == *package))
                .map(|package| format!("Debian's package {package}"))
        });
    if let Some(missing) = unmet {
        return Err(Error::Unsupported {
            module: ID,
            problem: format!(
                "decision 0065's barrier for a step without {missing}: without the TPM \
                 Software Stack (`systemd::tpm_stack`) it measures nothing -- give the step \
                 what reaches the TPM (`systemd::using_the_tpm`)"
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
    let started = super::Halted::declared(step)?.started();
    if !started.is_empty() {
        barrier
            .comment("Decision 0269: the consoles back on the screen before the machine stops,")
            .comment("the reason on them.")
            .directive("OnFailure", started.join(" "));
    }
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
    use super::{BEFORE_THE_POOLS, Device, EARLY_TPM_UNITS, TPM_GROUP, TpmRole};

    /// Requirement: the coordinator's ruling of 2026-12-30 on block
    /// earlywindow -- what waits before the pools waits for every early TPM
    /// unit of systemd's but `systemd-tpm2-setup.service`, whose work no
    /// opening needs. Technique: the two lists compared. Oracle: systemd
    /// 257.13's units, read for the ruling: the early unit makes the storage
    /// root key, the later one copies its public half to `/var`.
    #[test]
    fn the_units_before_the_pools_wait_for_every_early_tpm_unit_but_the_late_setup() {
        let left_out: Vec<&str> = EARLY_TPM_UNITS
            .into_iter()
            .filter(|unit| !BEFORE_THE_POOLS.contains(unit))
            .collect();
        assert_eq!(left_out, ["systemd-tpm2-setup.service"]);
        assert!(
            BEFORE_THE_POOLS
                .iter()
                .all(|unit| EARLY_TPM_UNITS.contains(unit))
        );
        assert!(BEFORE_THE_POOLS.contains(&"systemd-tpm2-setup-early.service"));
    }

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
