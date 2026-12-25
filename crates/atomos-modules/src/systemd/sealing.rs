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

use super::{DIRECTORY, ID};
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
    super::write_unit(
        rootfs,
        &SystemFile {
            path: format!("{DIRECTORY}/{PCR_BARRIER}.d/10-atomos.conf"),
            contents: "[Unit]\n\
                       # Decision 0065: what is sealed to the image's signed PCR policy opens\n\
                       # until this unit measures sysinit into PCR 11. Where that fails the\n\
                       # moment stays open, so the machine stops; and nothing that configures\n\
                       # a network starts before it.\n\
                       FailureAction=halt\n\
                       Before=network-pre.target\n"
                .to_owned(),
            because: "decision 0065's barrier, before any network".to_owned(),
        },
    )
}
