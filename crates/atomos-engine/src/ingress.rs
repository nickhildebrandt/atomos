// SPDX-License-Identifier: Apache-2.0

//! `atomos-ingress` put into the image of a machine with an interface to
//! attach the XDP program to (decision 0086): the program alone. The units
//! that run it and the object it loads are the `ingress` module's, written
//! as every module writes.

use atomos_config::schema::Config;
use atomos_ingress::program::PROGRAM;
use atomos_modulekit::rootfs::Rootfs;

use crate::build::Error;
use crate::deliver;

/// `atomos-ingress` written where the units of the XDP program run it
/// (decision 0086), for a machine with an interface to attach it to:
/// everyone's to run, as its units run it as its own account and as a user
/// of the moment, and linked against the image's own libraries (decision 0039), or the build stops here rather
/// than the loader at boot. Nothing for a machine on no network; a program
/// handed for the one and missing for the other is the caller's mistake,
/// said.
pub(crate) fn written(
    config: &Config,
    rootfs: &mut Rootfs,
    ingress: Option<&[u8]>,
) -> Result<(), Error> {
    let attaches = !atomos_config::ingress::attachments(config).is_empty();
    let program = match (attaches, ingress) {
        (true, Some(program)) => program,
        (false, None) => return Ok(()),
        (attaches, _) => return Err(Error::Ingress(attaches)),
    };
    deliver::loadable(rootfs, program, "atomos-ingress")?;
    rootfs
        .write(PROGRAM, program, 0o755)
        .map_err(|error| Error::IngressLaid(Box::new(error)))
}

#[cfg(test)]
mod tests {
    //! `atomos-ingress`, put into the image of a machine with an interface to
    //! attach the XDP program to, where the unit that loads it runs it
    //! (decision 0086).

    use atomos_ingress::program::PROGRAM;
    use atomos_modulekit::rootfs::Rootfs;

    use crate::build::Error;
    use crate::ingress::written as ingress_written;

    /// A machine on one network, which takes its address there by DHCP and
    /// is attached to: its project's blocks, and its own file.
    const ON_A_NETWORK: (&str, &str) = (
        "networks:\n  - name: uplink\n    internet: exposed\n",
        "networks:\n  - network: uplink\n",
    );

    /// The machine `gw` whose file is `source`, in the project whose blocks
    /// are `blocks`.
    fn on((blocks, source): (&str, &str)) -> atomos_config::schema::Config {
        use atomos_config::project;
        let written = format!("{blocks}name: gw\nmachines:\n  - name: gw\n    instances: one\n");
        let read = project::read(project::FILE, &written).expect("the project reads");
        let entry = &read.machines[0];
        let machine = project::machine(&entry.file(), source).expect("the machine reads");
        project::assemble_every(&read, project::FILE, vec![(entry, entry.file(), machine)])
            .expect("the machine assembles")
            .remove(0)
            .2
    }

    /// A program that needs nothing to start, as far as anything asks: a
    /// 64-bit ELF for x86-64 with no program headers -- as the build's own
    /// tests hand the keyring's and `atomos-feeds`'.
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

    fn written(case: (&str, &str), ingress: Option<&[u8]>) -> Result<Rootfs, Error> {
        let config = on(case);
        let mut rootfs = Rootfs::new();
        ingress_written(&config, &mut rootfs, ingress).map(|()| rootfs)
    }

    #[test]
    fn a_machine_on_a_network_carries_atomos_ingress_for_everyone_to_run() {
        let program = program();
        let rootfs = written(ON_A_NETWORK, Some(&program)).expect("written");
        assert_eq!(rootfs.read(PROGRAM), Some(&program[..]));
        assert_eq!(
            rootfs.entries().get(&PROGRAM[1..]).map(|entry| entry.mode),
            Some(0o755)
        );
        // A machine on no network carries nothing of it.
        let rootfs = written(("", ""), None).expect("written");
        assert_eq!(rootfs.read(PROGRAM), None);
    }

    #[test]
    fn a_build_handed_the_loader_for_the_wrong_machine_is_refused() {
        let handed = written(("", ""), Some(&program())).expect_err("handed one");
        assert!(matches!(handed, Error::Ingress(false)), "{handed:?}");
        assert_eq!(
            handed.to_string(),
            "the configuration attaches no XDP program, and the build was handed an atomos-ingress \
             for it"
        );
        let missing = written(ON_A_NETWORK, None).expect_err("none handed");
        assert!(matches!(missing, Error::Ingress(true)), "{missing:?}");
        assert_eq!(
            missing.to_string(),
            "the configuration attaches the XDP program to its interfaces, and the build was \
             handed no atomos-ingress for it"
        );
    }

    #[test]
    fn a_loader_the_image_cannot_run_is_refused_before_the_machine_starts() {
        assert!(matches!(
            written(ON_A_NETWORK, Some(b"no program")),
            Err(Error::Deliver(_))
        ));
        // A directory where it goes is said.
        let config = on(ON_A_NETWORK);
        let mut rootfs = Rootfs::new();
        rootfs
            .directory(PROGRAM, 0o755, atomos_modulekit::rootfs::Owner::ROOT)
            .expect("a directory");
        let refused =
            ingress_written(&config, &mut rootfs, Some(&program())).expect_err("occupied");
        assert!(matches!(refused, Error::IngressLaid(_)), "{refused:?}");
        assert!(
            refused.to_string().contains("loads its XDP program"),
            "{}",
            atomos_journal::said(&refused)
        );
    }
}
