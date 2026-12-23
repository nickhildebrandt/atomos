// SPDX-License-Identifier: Apache-2.0

//! `atomos-connection-table` put into the image of a machine that carries
//! other machines' connections, whose connection table it sizes by the
//! machine's memory at every start (measurement 0097): the program alone.
//! The unit that runs it is the `firewall` module's, written as every
//! module writes.

use atomos_config::schema::Config;
use atomos_config::schema::firewall::TABLE_PROGRAM;
use atomos_modulekit::rootfs::Rootfs;

use crate::build::Error;
use crate::deliver;

/// `atomos-connection-table` written where the unit that sizes the
/// connection table runs it, for a machine whose table is a share of its
/// memory ([`atomos_config::filtering::connection_share`]): root's alone to
/// run, as its unit runs it as root, and linked against the image's own
/// libraries (decision 0039), or the build stops here rather than the unit
/// at boot. Nothing for a machine whose table has a fixed size; a program
/// handed for the one and missing for the other is the caller's mistake,
/// said.
pub(crate) fn written(
    config: &Config,
    rootfs: &mut Rootfs,
    table: Option<&[u8]>,
) -> Result<(), Error> {
    let sized = atomos_config::filtering::connection_share(config).is_some();
    let program = match (sized, table) {
        (true, Some(program)) => program,
        (false, None) => return Ok(()),
        (sized, _) => return Err(Error::ConnectionTable(sized)),
    };
    deliver::loadable(rootfs, program, "atomos-connection-table")?;
    rootfs
        .write(TABLE_PROGRAM, program, 0o700)
        .map_err(|error| Error::ConnectionTableLaid(Box::new(error)))
}

#[cfg(test)]
mod tests {
    //! `atomos-connection-table`, put into the image of a machine that
    //! carries other machines' connections, where the unit that sizes its
    //! table runs it (measurement 0097).

    use atomos_config::schema::firewall::TABLE_PROGRAM;
    use atomos_modulekit::rootfs::Rootfs;

    use crate::build::Error;
    use crate::connection_table::written as table_written;

    /// A machine that serves a network, and so carries its clients'
    /// connections: its project's blocks, and its own file.
    const SERVING: (&str, &str) = (
        "domain: home.arpa\nnetworks:\n  - name: lan\n    range: 192.168.10.0/24\n    vlan: 10\n",
        "vault:\n  unlock: passphrase\nnetworks:\n  - network: lan\n    role: provider\n",
    );

    /// The machine `gw` whose file is `source`, in the project whose blocks
    /// are `blocks`.
    fn on((blocks, source): (&str, &str)) -> atomos_config::schema::Config {
        atomos_config::recommended::on(blocks, source).expect("the machine assembles")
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

    fn written(case: (&str, &str), table: Option<&[u8]>) -> Result<Rootfs, Error> {
        let config = on(case);
        let mut rootfs = Rootfs::new();
        table_written(&config, &mut rootfs, table).map(|()| rootfs)
    }

    #[test]
    fn a_machine_that_serves_a_network_carries_atomos_connection_table_for_root_to_run() {
        assert!(atomos_config::filtering::connection_share(&on(SERVING)).is_some());
        let program = program();
        let rootfs = written(SERVING, Some(&program)).expect("written");
        assert_eq!(rootfs.read(TABLE_PROGRAM), Some(&program[..]));
        assert_eq!(
            rootfs
                .entries()
                .get(&TABLE_PROGRAM[1..])
                .map(|entry| entry.mode),
            Some(0o700)
        );
        // A machine that carries nobody's connections carries nothing of it.
        let rootfs = written(("", ""), None).expect("written");
        assert_eq!(rootfs.read(TABLE_PROGRAM), None);
    }

    #[test]
    fn a_build_handed_the_sizer_for_the_wrong_machine_is_refused() {
        let handed = written(("", ""), Some(&program())).expect_err("handed one");
        assert!(
            matches!(handed, Error::ConnectionTable(false)),
            "{handed:?}"
        );
        assert_eq!(
            handed.to_string(),
            "the configuration has a fixed connection table, and the build was handed an \
             atomos-connection-table for it"
        );
        let missing = written(SERVING, None).expect_err("none handed");
        assert!(
            matches!(missing, Error::ConnectionTable(true)),
            "{missing:?}"
        );
        assert_eq!(
            missing.to_string(),
            "the configuration sizes its connection table by its memory, and the build was \
             handed no atomos-connection-table for it"
        );
    }

    #[test]
    fn a_sizer_the_image_cannot_run_is_refused_before_the_machine_starts() {
        assert!(matches!(
            written(SERVING, Some(b"no program")),
            Err(Error::Deliver(_))
        ));
        // A directory where it goes is said.
        let config = on(SERVING);
        let mut rootfs = Rootfs::new();
        rootfs
            .directory(TABLE_PROGRAM, 0o755, atomos_modulekit::rootfs::Owner::ROOT)
            .expect("a directory");
        let refused = table_written(&config, &mut rootfs, Some(&program())).expect_err("occupied");
        assert!(
            matches!(refused, Error::ConnectionTableLaid(_)),
            "{refused:?}"
        );
        assert!(
            refused.to_string().contains("sizes its connection table"),
            "{}",
            atomos_error::said(&refused)
        );
    }
}
