// SPDX-License-Identifier: Apache-2.0

//! `atomos-update` put into the image of a machine an administrator signs
//! versions for (decisions 0067 and 0098): the program, and
//! `atomos-trial-generator`, which lays a version on trial's drop-ins. The
//! `updates` module writes the units that run the one, through the unit
//! module, the generator's link, and the udev rules that link the slots.

use atomos_config::schema::Config;
use atomos_config::schema::update::{PROGRAM, TRIAL_GENERATOR};
use atomos_modulekit::rootfs::Rootfs;

use crate::build::Error;
use crate::deliver;

/// `atomos-update` written for a machine an administrator signs versions
/// for: everyone's to run, as the receiver runs it as an account of its
/// own, and linked against the image's own libraries (decision 0039).
/// Nothing for a machine nobody signs for; a program handed for the one and
/// missing for the other is the caller's mistake, said.
pub(crate) fn written(
    config: &Config,
    rootfs: &mut Rootfs,
    update: Option<&[u8]>,
) -> Result<(), Error> {
    let program = match (config.published.is_some(), update) {
        (true, Some(program)) => program,
        (false, None) => return Ok(()),
        (takes, _) => return Err(Error::Update(takes)),
    };
    deliver::loadable(rootfs, program, "atomos-update")?;
    rootfs
        .write(PROGRAM, program, 0o755)
        .map_err(|error| Error::Updater(Box::new(error)))
}

/// `atomos-trial-generator` written for a machine an administrator signs
/// versions for, where the `updates` module's link in systemd's directory
/// of generators names it (decision 0067): everyone's to run, as systemd
/// runs it as root before it loads a unit, and linked against the image's
/// own libraries (decision 0039), or the build stops here rather than the
/// generator at boot. Nothing for a machine nobody signs for; a program
/// handed for the one and missing for the other is the caller's mistake,
/// said.
pub(crate) fn generator_written(
    config: &Config,
    rootfs: &mut Rootfs,
    generator: Option<&[u8]>,
) -> Result<(), Error> {
    let program = match (config.published.is_some(), generator) {
        (true, Some(program)) => program,
        (false, None) => return Ok(()),
        (takes, _) => return Err(Error::TrialGenerator(takes)),
    };
    deliver::loadable(rootfs, program, "atomos-trial-generator")?;
    rootfs
        .write(TRIAL_GENERATOR, program, 0o755)
        .map_err(|error| Error::TrialGeneratorLaid(Box::new(error)))
}

#[cfg(test)]
mod tests {
    //! `atomos-update`, put into the image of a machine an administrator
    //! signs versions for (decisions 0067 and 0098).

    use atomos_config::schema::update::{PROGRAM, Published, TRIAL_GENERATOR};
    use atomos_modulekit::rootfs::Rootfs;

    use crate::build::Error;
    use crate::updater::{generator_written, written as updater_written};

    /// A program that needs nothing to start, as far as anything asks: a
    /// 64-bit ELF for x86-64 with no program headers -- as the build's own
    /// tests hand the keyring's and `atomos-dyndns`'s.
    fn program() -> Vec<u8> {
        let mut out = vec![0u8; 0x40];
        out[..4].copy_from_slice(b"\x7fELF");
        out[4] = 2;
        out[5] = 1;
        out[0x10..0x12].copy_from_slice(&3u16.to_le_bytes());
        out[0x12..0x14].copy_from_slice(&62u16.to_le_bytes());
        out[0x20..0x28].copy_from_slice(&0x40u64.to_le_bytes());
        out[0x36..0x38].copy_from_slice(&56u16.to_le_bytes());
        out
    }

    /// The updater written for `gw`, a virtual machine -- whose hypervisor's
    /// clock may set its clock, so that its units wait for chrony as long as
    /// they may ([`atomos_config::schema::time::settable`]) -- signed for
    /// where `published`.
    fn written(published: bool, update: Option<&[u8]>) -> Result<Rootfs, Error> {
        let mut config = atomos_config::recommended::alone("gw.atomos.yaml", "gw", "target: vm\n")
            .expect("it reads");
        assert!(atomos_config::schema::time::settable(&config));
        if published {
            pushed_to(&mut config);
        }
        let mut rootfs = Rootfs::new();
        updater_written(&config, &mut rootfs, update).map(|()| rootfs)
    }

    /// `config` made a machine of a project that admits an administrator
    /// (decision 0098), on a network the project runs -- its own, which it
    /// provides -- and its vault opened at boot and so giving the receiver
    /// its key: every unit of the updater's.
    fn pushed_to(config: &mut atomos_config::schema::Config) {
        let provider = atomos_config::recommended::assembled(
            atomos_config::project::FILE,
            "domain: home.arpa\nnetworks:\n  - name: lan\n    range: 192.168.10.0/24\n    vlan: \
             10\nname: office\nmachines:\n  - name: gw\n    instances: one\n",
            &[(
                "gw",
                "gw.atomos.yaml",
                "networks:\n  - network: lan\n    role: provider\nvault:\n  unlock: passphrase\n",
            )],
        )
        .expect("it assembles")
        .remove(0);
        config.networks = provider.networks;
        config.published = Some(Published {
            project: "office".to_owned(),
            at: atomos_config::error::Location { line: 1, column: 1 },
            administrators: Vec::new(),
            recovery: None,
            brake: atomos_brake::limits::Limits::default(),
        });
        // The vault, and the network versions are pushed from, as a
        // machine's file says them, which reads alone.
        let written = atomos_config::project::machine(
            "gw.atomos.yaml",
            "vault:\n  unlock: passphrase\nupdates: { reachable_from: [lan] }\n",
        )
        .expect("it reads");
        config.vault = written.vault;
        config.updates = written.updates;
    }

    #[test]
    fn the_updater_is_written_only_where_it_is_asked_for_and_for_everyone_to_run() {
        let program = program();
        let rootfs = written(true, Some(&program)).expect("written");
        assert_eq!(rootfs.read(PROGRAM), Some(&program[..]));
        assert_eq!(
            rootfs.entries().get(&PROGRAM[1..]).map(|entry| entry.mode),
            Some(0o755)
        );
        // The program alone: what runs it is the `updates` module's.
        assert!(
            rootfs
                .entries()
                .keys()
                .all(|path| PROGRAM[1..].starts_with(path.as_str())),
            "{:?}",
            rootfs.entries().keys()
        );
        assert_eq!(written(false, None).expect("written").read(PROGRAM), None);
        let handed = written(false, Some(&program)).expect_err("handed one");
        assert!(matches!(handed, Error::Update(false)), "{handed:?}");
        assert_eq!(
            handed.to_string(),
            "the configuration takes no updates, and the build was handed an atomos-update \
             for it"
        );
        let missing = written(true, None).expect_err("none handed");
        assert_eq!(
            missing.to_string(),
            "the configuration takes the versions an administrator pushes, and the build was \
             handed no atomos-update for it"
        );
        assert!(matches!(
            written(true, Some(b"no program")),
            Err(Error::Deliver(_))
        ));
        // A directory where it goes is said.
        let mut config =
            atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("it reads");
        pushed_to(&mut config);
        let mut rootfs = Rootfs::new();
        rootfs
            .directory(PROGRAM, 0o755, atomos_modulekit::rootfs::Owner::ROOT)
            .expect("a directory");
        let refused = updater_written(&config, &mut rootfs, Some(&program)).expect_err("occupied");
        assert!(matches!(refused, Error::Updater(_)), "{refused:?}");
        assert!(
            refused.to_string().contains("writes its updates"),
            "{}",
            atomos_error::said(&refused)
        );
    }

    /// The generator written for `gw`, signed for where `published`.
    fn generated(published: bool, generator: Option<&[u8]>) -> Result<Rootfs, Error> {
        let mut config =
            atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("it reads");
        if published {
            pushed_to(&mut config);
        }
        let mut rootfs = Rootfs::new();
        generator_written(&config, &mut rootfs, generator).map(|()| rootfs)
    }

    #[test]
    fn the_trial_generator_is_written_only_where_versions_are_signed_for_everyone_to_run() {
        let program = program();
        let rootfs = generated(true, Some(&program)).expect("written");
        assert_eq!(rootfs.read(TRIAL_GENERATOR), Some(&program[..]));
        assert_eq!(
            rootfs
                .entries()
                .get(&TRIAL_GENERATOR[1..])
                .map(|entry| entry.mode),
            Some(0o755)
        );
        // The program alone: its link is the `updates` module's.
        assert!(
            rootfs
                .entries()
                .keys()
                .all(|path| TRIAL_GENERATOR[1..].starts_with(path.as_str())),
            "{:?}",
            rootfs.entries().keys()
        );
        assert_eq!(
            generated(false, None)
                .expect("written")
                .read(TRIAL_GENERATOR),
            None
        );
        let handed = generated(false, Some(&program)).expect_err("handed one");
        assert!(matches!(handed, Error::TrialGenerator(false)), "{handed:?}");
        assert_eq!(
            handed.to_string(),
            "the configuration takes no updates, and the build was handed an \
             atomos-trial-generator for it"
        );
        let missing = generated(true, None).expect_err("none handed");
        assert!(
            matches!(missing, Error::TrialGenerator(true)),
            "{missing:?}"
        );
        assert_eq!(
            missing.to_string(),
            "the configuration takes the versions an administrator pushes, and the build was \
             handed no atomos-trial-generator for it"
        );
        assert!(matches!(
            generated(true, Some(b"no program")),
            Err(Error::Deliver(_))
        ));
        // A directory where it goes is said.
        let mut config =
            atomos_config::recommended::alone("gw.atomos.yaml", "gw", "").expect("it reads");
        pushed_to(&mut config);
        let mut rootfs = Rootfs::new();
        rootfs
            .directory(
                TRIAL_GENERATOR,
                0o755,
                atomos_modulekit::rootfs::Owner::ROOT,
            )
            .expect("a directory");
        let refused =
            generator_written(&config, &mut rootfs, Some(&program)).expect_err("occupied");
        assert!(
            matches!(refused, Error::TrialGeneratorLaid(_)),
            "{refused:?}"
        );
        assert!(
            refused
                .to_string()
                .contains("lays a version on trial's drop-ins"),
            "{}",
            atomos_error::said(&refused)
        );
    }
}
