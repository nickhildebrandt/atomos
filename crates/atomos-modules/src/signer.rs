// SPDX-License-Identifier: Apache-2.0

//! `signer` -- what `atomos-device-signer`, the one program that uses keys
//! kept in the TPM (roadmap M4.69), needs of the image: the libraries it is
//! linked against, its account, its socket and its unit, and the image's
//! admissions of a unit to an operation (`atomos_signer::admission`).
//!
//! **No admissions, no signer**: a module whose unit asks the signer names
//! its admission, and the signer is written only into an image that has
//! one ([`install`]), its account declared only there ([`declare`]) -- an
//! image whose units ask for nothing carries no idle service with the TPM
//! open.
//!
//! **The unit**: the signer's own account, in the TPM's group, given the
//! TPM through its role ([`systemd::TpmRole::Signer`]) -- `/dev/tpmrm0` its
//! one device --, local sockets alone in a network namespace of its own
//! (`PrivateNetwork=yes`, `RestrictAddressFamilies=AF_UNIX`), under the
//! whole baseline, in the trust layer of the base (decision 0152's layer
//! of the machine's keys), so that the base's units it signs for
//! never wait on what runs above the base. Started by its socket's first
//! connection, which listens
//! before `sysinit.target` without systemd's default dependencies, since the
//! journal's anchor is signed in decision 0065's moment; ordered after
//! `tpm2.target`, the TPM's device as udev leaves it, and systemd's units
//! that reach the TPM early
//! ([`systemd::EARLY_TPM_UNITS`]), with decision 0065's barrier. It sees the
//! machine's processes, since it reads who asks it from `/proc/<pid>`
//! ([`atomos_program_manifest::Pids::Callers`]: `ProtectProc=` left out, which would hide
//! every caller), and the boot it runs as systemd says it
//! ([`atomos_signer::BOOT`]), since `ProcSubset=pid` hides the kernel's.

use atomos_config::layers::Layer;
use atomos_modulekit::declare::Accounts;
use atomos_modulekit::module::{Error, Module, ModuleId};
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::step::Step;
use atomos_program_manifest::{Kind, Network, Pids, ProgramManifest, Restart, User, Variable};
use atomos_signer::admission::{ADMISSIONS, Admissions};

use crate::account;
use crate::systemd::{self, Framing, Listening, Service, TpmRole};

/// The variable a unit is handed the boot's identifier in, as systemd says
/// it ([`ProgramManifest::boot_in`], [`atomos_signer::BOOT`]): the signer's,
/// and the velocity brake's clock's.
pub const BOOT: Variable = match Variable::new(atomos_signer::BOOT) {
    Ok(variable) => variable,
    Err(_) => panic!("the signer's boot variable is one a unit sets"),
};

/// The name the build log uses.
pub const ID: ModuleId = ModuleId::new("signer");

/// Debian's packages of the libraries the program is linked against, beside
/// the C library: the TPM Software Stack -- ESAPI, its response codes and
/// marshalling, the device's TCTI ([`systemd::TPM_STACK`]) -- with the
/// loader of TCTIs the binding links, and OpenSSL (decision 0040): what
/// `tests/linked.rs` of `atomos-device-signer` finds it linked against, and
/// the TCTI that loader opens.
pub const LINKS: [&str; 6] = [
    systemd::TPM_STACK[0],
    systemd::TPM_STACK[1],
    systemd::TPM_STACK[2],
    systemd::TPM_STACK[3],
    "libtss2-tctildr0t64",
    "libssl3t64",
];

/// The signer's unit's name.
pub(crate) const NAME: &str = "atomos-device-signer";

/// The TPM's resource manager, as systemd names its device once udev has
/// handled it.
const TPM_DEVICE: &str = "dev-tpmrm0.device";

/// The signer's service: its program, its account in the TPM's group, the
/// TPM through its role, its socket before `sysinit.target`, in the trust
/// layer.
#[must_use]
pub fn service() -> Service {
    let mut service = Service::declared(
        TpmRole::Signer.granted(ProgramManifest {
            user: User::Fixed(atomos_signer::USER.to_owned()),
            // Up once its program runs; it ends when idle, and its socket
            // starts it again.
            kind: Kind::Exec,
            restart: Restart::Never,
            // It judges each caller by the unit `/proc/<pid>/cgroup` names, of
            // a process of another account's (`atomos_peer::Caller`).
            pids: Pids::Callers(
                "it reads which unit asks it from /proc/<pid>, the process the kernel names by its \
             pidfd",
            ),
            // The boot it signs a start for is this one, as systemd says it:
            // the kernel's word, under /proc/sys, is hidden by ProcSubset=pid.
            boot_in: Some(BOOT),
            ..ProgramManifest::new(
                NAME,
                "Sign with the keys this machine's TPM keeps, for the units admitted",
            )
            .running(&[atomos_signer::PROGRAM])
            .reaching(Network::Unix)
        }),
    )
    .in_layer(Layer::Trust);
    service.listening = Some(Listening {
        path: atomos_signer::SOCKET.to_owned(),
        // Whoever connects is judged by the signer itself, by its pidfd
        // against the admissions.
        mode: 0o666,
        // Root's, as the socket of every caller is.
        owner: None,
        // A request and its answer each one record.
        framing: Framing::Records,
    });
    service.ordering = systemd::Ordering::Early;
    // After the TPM's device, which udev makes the TPM group's (tpm-udev's
    // rule): before it, as the kernel made it, it is root's alone, and
    // `tpm2.target` does not wait for it where the driver was loaded before
    // systemd started (measured on a booted machine, 2026-12-23).
    service.wants = vec!["tpm2.target".to_owned(), TPM_DEVICE.to_owned()];
    service.after = service
        .wants
        .iter()
        .map(String::as_str)
        .chain(systemd::EARLY_TPM_UNITS.iter().copied())
        .map(str::to_owned)
        .collect();
    service
}

/// Whether `admissions` admit any unit: the one condition the signer is
/// written on ([`install`]) and its account declared on ([`declare`]).
fn admitted(admissions: &Admissions) -> bool {
    !admissions.is_empty()
}

/// The signer's account, where `admissions` admit a unit: what a module
/// that calls [`install`] declares from its legacy part
/// ([`atomos_modulekit::module::Legacy::declare`]) under the condition it
/// plans that step on, and the accounts' composer makes (roadmap M3.207).
///
/// # Errors
///
/// The account module's constructor's own.
pub fn declare(out: &mut Accounts<'_, '_>, admissions: &Admissions) -> Result<(), Error> {
    if admitted(admissions) {
        account::service(out, &atomos_config::accounts::SIGNER)?;
    }
    Ok(())
}

/// The signer written into `image` by `step` -- which installs [`LINKS`]
/// and reaches the TPM ([`systemd::using_the_tpm`]) -- for
/// `admissions`: nothing where none is admitted. Its unit runs as its
/// account, by name, which the caller declares ([`declare`]).
///
/// # Errors
///
/// [`Error::Tree`] naming a file that could not be written;
/// [`Error::Unsupported`] where `step` does not need the TPM Software
/// Stack, without which decision 0065's barrier measures nothing, or does
/// not carry where the barrier's halt says why
/// ([`crate::systemd::Halted::carried`], decision 0269 point 3).
pub fn install(image: &mut Rootfs, step: &Step, admissions: &Admissions) -> Result<(), Error> {
    if !admitted(admissions) {
        return Ok(());
    }
    image
        .write(ADMISSIONS, admissions.written().as_bytes(), 0o644)
        .map_err(|error| Error::tree(ID, "the signer's admissions", error))?;
    systemd::install(image, ID, &service())?;
    systemd::hold_the_pcr_barrier(image, step)
}

/// The signer in the registry: a base module, which contributes no steps of
/// its own -- a module whose unit asks the signer calls [`install`] with
/// that unit's admissions and [`declare`] with the same, and the
/// configuration cannot name it.
#[derive(Debug)]
pub struct SignerModule;

impl Module for SignerModule {
    fn id(&self) -> ModuleId {
        ID
    }
}

#[cfg(test)]
mod tests {
    use atomos_modulekit::rootfs::Rootfs;
    use atomos_modulekit::step::Step;
    use atomos_signer::admission::{ADMISSIONS, Admission, Admissions};
    use atomos_signer::protocol::Operation;

    use super::{LINKS, SignerModule, install};

    /// Where the units are.
    const UNITS: &str = "/etc/systemd/system";

    /// The step a module installs the signer by: its libraries installed,
    /// reaching the TPM, on a machine without a desktop, whose barrier's
    /// halt says why on its consoles.
    fn step() -> Step {
        crate::systemd::Halted::OnItsConsoles.carry(crate::systemd::using_the_tpm(
            crate::apt::installing(
                Step::new(super::ID, "Install the signer", crate::limits::INSTALLS),
                LINKS.iter().copied(),
            ),
        ))
    }

    /// The image `admissions` render.
    fn rendered(admissions: &Admissions) -> Rootfs {
        let mut image = Rootfs::new();
        install(&mut image, &step(), admissions)
            .unwrap_or_else(|error| panic!("written: {}", atomos_error::said(&error)));
        image
    }

    /// The text of `path` in `image`.
    fn text(image: &Rootfs, path: &str) -> String {
        String::from_utf8(
            image
                .read(path)
                .unwrap_or_else(|| panic!("{path} is written"))
                .to_vec(),
        )
        .expect("text")
    }

    /// Verifies: REQ-TPM-10. Technique: partition. Oracle: specification.
    /// The signer is a base module: it plans no step and has no legacy part,
    /// so no step reaches it -- the build refuses one -- and a module asks
    /// for it by [`install`](super::install).
    #[test]
    fn the_base_module_plans_nothing_and_has_no_legacy_part() {
        use atomos_modulekit::module::Module as _;

        assert_eq!(SignerModule.id().word(), "signer");
        assert!(
            SignerModule.legacy().is_none(),
            "no step is the signer's own"
        );
    }

    /// A test caller admitted to signing a boot's start.
    fn admitted() -> Admissions {
        Admissions::of([
            Admission::new("atomos-test-caller.service", Operation::SignBootStart).expect("a unit"),
        ])
    }

    /// Verifies: REQ-TPM-10, REQ-TPM-13. Technique: partition. Oracle: specification.
    /// The signer is the unit given the TPM in its role, without network, as
    /// its account in the TPM's group, socket-activated before
    /// `sysinit.target`, in the trust layer: each directive the brief and
    /// decisions 0065 and 0152 name.
    #[test]
    fn the_signer_s_unit_holds_the_tpm_in_its_role_and_listens_before_sysinit() {
        let image = rendered(&admitted());
        let unit = text(&image, &format!("{UNITS}/atomos-device-signer.service"));
        for line in [
            "DeviceAllow=/dev/tpmrm0 rw",
            "SupplementaryGroups=tss",
            "User=atomos-signer",
            "PrivateNetwork=yes",
            "RestrictAddressFamilies=AF_UNIX",
            "DefaultDependencies=no",
            "StandardInput=socket",
            "ExecStart=/usr/lib/atomos/atomos-device-signer",
            // In the base's trust layer (decision 0152), below what runs
            // above it.
            "Slice=base-trust.slice",
        ] {
            assert!(
                unit.lines().any(|written| written == line),
                "{line} in:\n{unit}"
            );
        }
        let after: Vec<&str> = unit
            .lines()
            .filter_map(|line| line.strip_prefix("After="))
            .flat_map(str::split_whitespace)
            .collect();
        for early in ["tpm2.target", "dev-tpmrm0.device"]
            .into_iter()
            .chain(crate::systemd::EARLY_TPM_UNITS)
        {
            assert!(after.contains(&early), "After={early} in:\n{unit}");
        }
        // The device as udev left it -- the TPM group's -- waited for.
        assert!(
            unit.lines()
                .any(|line| line == "Wants=tpm2.target dev-tpmrm0.device"),
            "{unit}"
        );
        let socket = text(&image, &format!("{UNITS}/atomos-device-signer.socket"));
        for line in [
            "ListenSequentialPacket=/run/atomos-signer/socket",
            "DefaultDependencies=no",
            "Before=sysinit.target sockets.target",
            "WantedBy=sysinit.target",
        ] {
            assert!(
                socket.lines().any(|written| written == line),
                "{line} in:\n{socket}"
            );
        }
        assert!(image.exists(&format!(
            "{UNITS}/sysinit.target.wants/atomos-device-signer.socket"
        )));
        assert_eq!(
            text(&image, ADMISSIONS),
            "atomos-test-caller.service journal-anchor.sign-boot-start\n"
        );
        assert!(image.exists(&format!(
            "{UNITS}/{}.d/10-atomos.conf",
            atomos_config::expectations::PCR_BARRIER
        )));
    }

    /// Verifies: REQ-TPM-10. Technique: partition. Oracle: specification.
    /// The expected directives are proc(5)'s `hidepid=` and systemd.exec(5)'s
    /// `ProcSubset=` and `%b`.
    #[test]
    fn the_signer_sees_its_callers_processes_and_is_handed_the_boot_it_runs() {
        let image = rendered(&admitted());
        let unit = text(&image, &format!("{UNITS}/atomos-device-signer.service"));
        let set = |key: &str| -> Vec<&str> {
            unit.lines()
                .filter(|line| line.split('=').next() == Some(key))
                .collect()
        };
        // hidepid= would hide every caller of another account's.
        assert!(set("ProtectProc").is_empty(), "{unit}");
        assert_eq!(set("ProcSubset"), ["ProcSubset=pid"], "{unit}");
        assert_eq!(set("PrivatePIDs"), Vec::<&str>::new(), "{unit}");
        let why = set(atomos_config::accounts::MACHINE_PIDS);
        assert_eq!(why.len(), 1, "{unit}");
        assert!(why[0].contains("/proc/<pid>"), "{unit}");
        // /proc/sys, where the kernel says the boot, is hidden.
        assert_eq!(
            set("Environment"),
            [format!("Environment={}=%b", atomos_signer::BOOT).as_str()],
            "{unit}"
        );
    }

    /// Verifies: REQ-TPM-10. Technique: boundary. Oracle: specification.
    /// "No list, no signer": the empty list leaves the image as it was.
    #[test]
    fn an_image_without_admissions_is_left_as_it_was() {
        assert!(rendered(&Admissions::default()).is_empty());
    }

    /// Verifies: REQ-TPM-10. Technique: partition. Oracle: specification.
    /// Decision 0065's barrier is laid only with the stack that measures
    /// it: a step without that stack is refused by the barrier itself.
    #[test]
    fn a_step_without_the_tpm_s_stack_is_refused() {
        let mut image = Rootfs::new();
        let refused = install(
            &mut image,
            &Step::new(super::ID, "Install nothing", crate::limits::INSTALLS),
            &admitted(),
        )
        .expect_err("refused");
        assert!(
            atomos_error::said(&refused).contains("interface:feature:systemd:tpm"),
            "{refused:?}"
        );
    }

    /// Verifies: decision 0269 point 3 (as amended 2026-12-28). Technique:
    /// partition. Oracle: specification. A step with the stack that does not
    /// carry where the barrier's halt says why is refused, as its errors say.
    #[test]
    fn a_step_that_does_not_say_where_the_halt_says_why_is_refused() {
        let mut image = Rootfs::new();
        let refused = install(
            &mut image,
            &crate::systemd::using_the_tpm(crate::apt::installing(
                Step::new(super::ID, "Install the signer", crate::limits::INSTALLS),
                LINKS.iter().copied(),
            )),
            &admitted(),
        )
        .expect_err("refused");
        let said = atomos_error::said(&refused);
        assert!(said.contains("where the halt says why"), "{said}");
    }

    /// Verifies: REQ-TPM-10. Technique: fault-injection. Oracle: specification.
    /// A module's write is never silent: the tree's refusal, named by the
    /// module.
    #[test]
    fn admissions_where_a_directory_is_are_refused_naming_them() {
        let mut image = Rootfs::new();
        image
            .directory(ADMISSIONS, 0o755, atomos_modulekit::rootfs::Owner::ROOT)
            .expect("a directory");
        let refused = install(&mut image, &step(), &admitted()).expect_err("refused");
        assert!(
            atomos_error::said(&refused).contains("the signer's admissions"),
            "{refused:?}"
        );
    }
}
