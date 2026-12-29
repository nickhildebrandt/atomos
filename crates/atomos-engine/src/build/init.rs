// SPDX-License-Identifier: Apache-2.0

//! `atomos-init` in the system's root, beside its first copy in the
//! initramfs, for the units of the started system that run it: laid at
//! its one place in the table of programs, [`atomos_programs::INIT`], where
//! every unit that runs it names it -- so that the place a unit names and
//! the place the build lays are one constant, and no module's own decides
//! for another's unit whether the program is there.
//!
//! Two modules' units run it:
//!
//! - on a machine with a desktop session or a graphical kiosk, what puts
//!   every console back on the screen whose kernel line keeps them off it
//!   until the compositor shows the session (decision 0269), and what holds
//!   the console of every compositor's session (decision 0293, rule 2) --
//!   the units that run it, and what starts them, are the `desktop` and
//!   `systemd-unit` modules';
//! - on a machine that seals its SSH host key to its TPM (decision 0065),
//!   what says whether a key may be sealed at this boot and puts the key
//!   sealed on the ESP, in one process (`atomos_init::sealing`, roadmap
//!   M4.279) -- the `ssh` module's sealing unit.

use atomos_config::schema::Config;
use atomos_modulekit::rootfs::Rootfs;

use crate::build::Error;

/// Whether a unit of a machine of `config` runs `atomos-init` in the
/// started system: one with a compositor, or one that seals its SSH host
/// key to its TPM.
#[must_use]
pub(crate) fn run_in_the_root(config: &Config) -> bool {
    atomos_config::schema::desktop::carried(config).is_some() || config.seals_its_host_key()
}

/// `init` laid at [`atomos_programs::INIT`]'s place, root's alone to run
/// and held to the image's libraries first (decision 0039), where
/// [`run_in_the_root`]; nothing elsewhere.
///
/// # Errors
///
/// [`Error::Deliver`] where the image cannot run `init`;
/// [`Error::InitLaid`] where its place is held by something else.
pub(crate) fn written(config: &Config, rootfs: &mut Rootfs, init: &[u8]) -> Result<(), Error> {
    if !run_in_the_root(config) {
        return Ok(());
    }
    let place = atomos_programs::INIT.path;
    crate::deliver::loadable(rootfs, place, init, "atomos-init")?;
    rootfs
        .write(place, init, 0o700)
        .map_err(|error| Error::InitLaid(Box::new(error)))
}

#[cfg(test)]
mod tests {
    use atomos_modulekit::rootfs::Rootfs;

    use super::written;
    use crate::build::Error;
    use crate::desktop::tests::{DESKTOP, program};

    #[test]
    fn an_image_whose_units_run_atomos_init_carries_it_in_its_root() {
        use atomos_config::schema::desktop::{CONSOLES_UNIT, CONSOLES_WORD, RESCUE_UNITS};
        // Laid where the table of programs puts it, which every unit that
        // runs it names (`ProgramManifest::program`), and which the program
        // itself knows as its place; the desktop's names are the program's
        // own, and the rescue modes the desktop module lays its drop-in over
        // are those the program knows.
        const PLACE: &str = atomos_programs::INIT.path;
        assert_eq!(PLACE, atomos_init::boot::IN_THE_ROOT);
        assert_eq!(CONSOLES_WORD, atomos_init::boot::CONSOLES_ONTO_THE_SCREEN);
        assert_eq!(CONSOLES_UNIT, atomos_init::boot::CONSOLES_UNIT);
        assert_eq!(RESCUE_UNITS, atomos_init::slot::RESCUE_UNITS);
        let init = program();
        let config =
            atomos_config::recommended::alone("gw.atomos.yaml", "gw", DESKTOP).expect("assembles");
        let mut rootfs = Rootfs::new();
        written(&config, &mut rootfs, &init).expect("written");
        // atomos-init in the root, root's alone to run, and nothing else.
        let entry = rootfs.entries().get(&PLACE[1..]).cloned().expect("laid");
        assert_eq!(entry.mode, 0o700);
        assert_eq!(rootfs.read(PLACE), Some(init.as_slice()));
        assert_eq!(
            rootfs
                .entries()
                .values()
                .filter(|entry| matches!(entry.content, atomos_modulekit::rootfs::Content::File(_)))
                .count(),
            1
        );

        // A graphical kiosk's compositor has its console held by it as
        // well (decision 0293, rule 2); a machine without a compositor --
        // none at all, or a kiosk on the console -- carries none of it.
        let kiosk = |display: &str| {
            atomos_config::recommended::alone(
                "lobby.atomos.yaml",
                "lobby",
                &format!(
                    "users:\n  - name: kiosk\n    service: true\nkiosk:\n  user: kiosk\n  \
                     command: [/usr/bin/foot]\n  display: {display}\n"
                ),
            )
            .expect("assembles")
        };
        let mut rootfs = Rootfs::new();
        written(&kiosk("graphical"), &mut rootfs, &init).expect("written");
        assert_eq!(rootfs.read(PLACE), Some(init.as_slice()));
        let bare =
            atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("assembles");
        // A machine that seals its SSH host key to its TPM -- SSH on, no
        // pool whose vault keeps it -- runs it to put the sealed key on the
        // ESP (roadmap M4.279); one whose vault keeps the key does not.
        let sealing = atomos_config::recommended::on(
            "networks:\n  - name: lab\n    range: 192.168.30.0/24\n    internet: none\n",
            "networks:\n  - network: lab\nusers:\n  - name: nick\n    service: false\nssh:\n  \
             reachable_from: [lab]\n  users:\n    - user: nick\n      keys: [generate]\n",
        )
        .unwrap_or_else(|error| panic!("{}", atomos_error::said(&error)));
        assert!(sealing.seals_its_host_key());
        let mut rootfs = Rootfs::new();
        written(&sealing, &mut rootfs, &init).expect("written");
        assert_eq!(rootfs.read(PLACE), Some(init.as_slice()));
        assert!(!bare.seals_its_host_key());
        for config in [bare, kiosk("text")] {
            let mut rootfs = Rootfs::new();
            written(&config, &mut rootfs, &init).expect("nothing");
            assert!(rootfs.entries().is_empty());
        }
        // An init the image cannot run is refused before the machine starts.
        let refused = written(&config, &mut Rootfs::new(), b"no program").expect_err("unrunnable");
        assert!(matches!(refused, Error::Deliver(_)), "{refused:?}");
        // Its place held by something else is said.
        let mut rootfs = Rootfs::new();
        rootfs
            .directory(PLACE, 0o755, atomos_modulekit::rootfs::Owner::ROOT)
            .expect("a directory");
        let refused = written(&config, &mut rootfs, &init).expect_err("occupied");
        assert!(matches!(refused, Error::InitLaid(_)), "{refused:?}");
    }
}
