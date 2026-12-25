// SPDX-License-Identifier: Apache-2.0

//! `setup` -- atomos Setup's boot, in every image (storage design §9.1,
//! decision 0260, roadmap M8.24).
//!
//! Every image's UKI carries atomos Setup as its second profile, whose
//! command line names [`SETUP_TARGET`] to systemd; this module writes that
//! target, through the unit module (§5a). Not a field: every image carries
//! Setup (Q-370 as amended), so every image carries the target it starts
//! into.
//!
//! **What the target holds, and what it does not.** `sysinit.target` and
//! nothing else, as systemd's own `rescue.target` holds it: the local
//! filesystems, the device manager, the journal and the firewall, and none
//! of `basic.target` -- whose `sockets.target`, `timers.target` and
//! `paths.target` would start the image's listeners (the update receiver's
//! socket, `ssh.socket`) and its timers -- nor anything of
//! `multi-user.target`: no keyring and no vault, no network, no login on a
//! console. Isolated to, so nothing else of the image's runs beside it.
//! Nothing sealed opens there in any case: the Setup profile measures
//! another PCR 11 than the one the image's policy is signed for, and its
//! start leaves PCR 12 apart from the noughts every seal is bound to; a unit
//! `sysinit.target` wants that asks the TPM for a seal -- the SSH host key's
//! opener -- is refused there, as it must be. What Setup runs is roadmap
//! M8.29's.

use atomos_config::schema::Config;
use atomos_config::schema::SETUP_TARGET;
use atomos_modulekit::build::Build;
use atomos_modulekit::effects::Place;
use atomos_modulekit::material::Generated;
use atomos_modulekit::module::{Error, Legacy, Module, ModuleId};
use atomos_modulekit::step::Step;

use crate::systemd::{self, Target};
use crate::systemfile;

/// The name the configuration and the build log use.
pub const ID: ModuleId = ModuleId::new("setup");

/// atomos Setup's target, as the unit module writes it.
const TARGET: Target<'static> = Target {
    name: SETUP_TARGET,
    description: "atomos Setup",
    requires: &["sysinit.target"],
    conflicts: &["rescue.service", "rescue.target"],
    because: "atomos Setup (roadmap M8.24)",
};

/// The module.
#[derive(Debug)]
pub struct Setup;

impl Module for Setup {
    fn id(&self) -> ModuleId {
        ID
    }

    fn after(&self) -> &'static [ModuleId] {
        // The modules it writes through, registered before it.
        &[systemfile::ID, systemd::ID]
    }

    fn legacy(&self) -> Option<&dyn Legacy> {
        Some(self)
    }
}

impl Legacy for Setup {
    fn steps(&self, _: &Config, _: &Generated) -> Result<Vec<Step>, Error> {
        Ok(vec![
            Step::new(
                ID,
                "Write atomos Setup's target, which the UKI's Setup profile starts into",
                crate::limits::WRITES,
            )
            .reads_nothing()
            .writes(Place::path(format!("/etc/systemd/system/{SETUP_TARGET}"))),
        ])
    }

    fn run(&self, _: &Step, build: &mut Build<'_>) -> Result<(), Error> {
        systemd::target(build.image, &TARGET)
    }
}

#[cfg(test)]
mod tests {
    use atomos_modulekit::rootfs::Rootfs;

    use super::{SETUP_TARGET, TARGET};

    /// Verifies: REQ-BOOT-99. Technique: partition. Oracle: specification.
    #[test]
    fn the_target_is_atomos_init_s_and_holds_the_system_s_initialisation_and_nothing_more() {
        // The name the Setup profile's command line gives systemd, which
        // `atomos-init` lets the kernel's line end in.
        assert_eq!(
            atomos_init::boot::SETUP_PARAMETER,
            ("systemd.unit", SETUP_TARGET)
        );
        assert_eq!(atomos_init::boot::SETUP_TARGET, SETUP_TARGET);
        // Reached once the system's initialisation is, as `rescue.target`
        // is, and nothing of `basic.target`, whose `sockets.target` would
        // start the image's listeners.
        assert_eq!(TARGET.requires, ["sysinit.target"]);
        let mut rootfs = Rootfs::new();
        crate::systemd::target(&mut rootfs, &TARGET).expect("written");
        let text = String::from_utf8(
            rootfs
                .read(&format!("/etc/systemd/system/{SETUP_TARGET}"))
                .expect("there")
                .to_vec(),
        )
        .expect("text");
        for unwanted in ["basic.target", "sockets.target", "multi-user", "Wants="] {
            assert!(!text.contains(unwanted), "{unwanted} in {text}");
        }
        assert!(text.contains("\nAllowIsolate=yes\n"), "{text}");
    }

    /// Verifies: REQ-BOOT-99. Technique: partition.
    /// Oracle: reference (systemd-analyze verify reads every line of the target).
    #[test]
    #[ignore = "an oracle: needs systemd-analyze, and the mechanism stage runs it"]
    fn systemd_verifies_every_line_of_the_target() {
        let mut rootfs = Rootfs::new();
        crate::systemd::target(&mut rootfs, &TARGET).expect("written");
        let temporary = tempfile::tempdir().expect("a directory");
        let path = temporary.path().join(SETUP_TARGET);
        std::fs::write(
            &path,
            rootfs
                .read(&format!("/etc/systemd/system/{SETUP_TARGET}"))
                .expect("there"),
        )
        .expect("written");
        let argv = atomos_testkit::systemd::verify(&[path]);
        let out = atomos_testkit::run::command(&argv[0])
            .args(&argv[1..])
            .output()
            .expect("systemd-analyze runs");
        let said = format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert!(out.status.success(), "{said}");
        assert!(
            !["ignoring", "bad unit file setting", "fatal error"]
                .iter()
                .any(|bad| said.contains(bad)),
            "{said}"
        );
    }
}
