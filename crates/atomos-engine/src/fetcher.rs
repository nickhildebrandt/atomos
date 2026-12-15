// SPDX-License-Identifier: Apache-2.0

//! `atomos-feeds` put into the image of a machine that fetches feeds --
//! the DNS threat feeds its resolver refuses names by (decision 0089), or
//! the lists its firewall drops and narrows by (decision 0092): the program
//! alone. The units that run it, its
//! account and what it is told are the `threats` module's, written as every
//! module writes.

use atomos_config::schema::Config;
use atomos_config::threats::PROGRAM;
use atomos_modulekit::rootfs::Rootfs;

use crate::build::Error;
use crate::deliver;

/// `atomos-feeds` written where the units that fetch the feeds run it,
/// for a machine that fetches any -- whose resolver asks upstream (decision
/// 0089), or that forwards for others or narrows a service to countries
/// (decision 0092), whichever its threat protection is on for: everyone's to run, as it runs as an account of its own, and
/// linked against the image's own libraries (decision 0039), or the build
/// stops here rather than the fetcher at its first run. Nothing for a
/// machine that fetches no feeds; a program handed for the one and missing
/// for the other is the caller's mistake, said.
pub(crate) fn written(
    config: &Config,
    rootfs: &mut Rootfs,
    threats: Option<&[u8]>,
) -> Result<(), Error> {
    let program = match (atomos_config::threats::fetched(config).is_some(), threats) {
        (true, Some(program)) => program,
        (false, None) => return Ok(()),
        (fetches, _) => return Err(Error::Threats(fetches)),
    };
    deliver::loadable(rootfs, program, "atomos-feeds")?;
    rootfs
        .write(PROGRAM, program, 0o755)
        .map_err(|error| Error::Fetcher(Box::new(error)))
}

#[cfg(test)]
mod tests {
    //! `atomos-feeds`, put into the image of a machine whose resolver asks
    //! upstream, where the unit that fetches the DNS threat feeds runs it
    //! (decision 0089).

    use atomos_config::threats::PROGRAM;
    use atomos_modulekit::rootfs::Rootfs;

    use crate::build::Error;
    use crate::fetcher::written as fetcher_written;

    /// A machine that asks two resolvers upstream, and so fetches the feeds:
    /// its project's blocks, and its own file.
    const ASKING: (&str, &str) = (
        "networks:\n  - name: home\n    range: 192.168.1.0/24\n    internet: outbound\n",
        "networks:\n  - network: home\n    address: 192.168.1.20\n    gateway: \
         192.168.1.1\ndns:\n  upstream: [192.168.1.1, 9.9.9.9]\n",
    );

    /// A gateway that forwards for its club, whose project turns the
    /// resolver's protection off: its firewall drops what the feeds list
    /// all the same, so it fetches them (decision 0092).
    const FORWARDING: (&str, &str) = (
        "domain: club.example.org\nnetworks:\n  - name: lan\n    range: 192.168.10.0/24\n    \
         vlan: 10\n  - name: wan\n    internet: exposed\ndns:\n  threat_protection: false\n",
        "networks:\n  - network: lan\n    role: provider\n  - network: wan\n    role: \
         consumer\n    address: dhcp\nvault:\n  unlock: passphrase\ndns:\n  upstream: \
         [9.9.9.9, 149.112.112.112]\nfirewall:\n  routes:\n    - from: lan\n      to: wan\n",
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

    fn written(case: (&str, &str), threats: Option<&[u8]>) -> Result<Rootfs, Error> {
        let config = on(case);
        let mut rootfs = Rootfs::new();
        fetcher_written(&config, &mut rootfs, threats).map(|()| rootfs)
    }

    #[test]
    fn a_machine_that_asks_upstream_carries_atomos_feeds_for_everyone_to_run() {
        let program = program();
        let rootfs = written(ASKING, Some(&program)).expect("written");
        assert_eq!(rootfs.read(PROGRAM), Some(&program[..]));
        assert_eq!(
            rootfs.entries().get(&PROGRAM[1..]).map(|entry| entry.mode),
            Some(0o755)
        );
        // A machine that asks nobody upstream carries nothing of it.
        let rootfs = written(("", ""), None).expect("written");
        assert_eq!(rootfs.read(PROGRAM), None);
    }

    #[test]
    fn a_machine_that_forwards_carries_atomos_feeds_with_no_resolver_asking_upstream() {
        let forwarding = on(FORWARDING);
        assert!(atomos_config::threats::of(&forwarding).is_none());
        assert!(atomos_config::threats::fetched(&forwarding).is_some());
        let program = program();
        let rootfs = written(FORWARDING, Some(&program)).expect("written");
        assert_eq!(rootfs.read(PROGRAM), Some(&program[..]));
        // Its units run it: built without it, the build stops.
        let missing = written(FORWARDING, None).expect_err("none handed");
        assert!(matches!(missing, Error::Threats(true)), "{missing:?}");
    }

    #[test]
    fn a_build_handed_the_fetcher_for_the_wrong_machine_is_refused() {
        let handed = written(("", ""), Some(&program())).expect_err("handed one");
        assert!(matches!(handed, Error::Threats(false)), "{handed:?}");
        assert_eq!(
            handed.to_string(),
            "the configuration fetches no feeds, and the build was handed an atomos-feeds for it"
        );
        let missing = written(ASKING, None).expect_err("none handed");
        assert!(matches!(missing, Error::Threats(true)), "{missing:?}");
        assert_eq!(
            missing.to_string(),
            "the configuration fetches feeds, and the build was handed no atomos-feeds for it"
        );
    }

    #[test]
    fn a_fetcher_the_image_cannot_run_is_refused_before_the_machine_starts() {
        assert!(matches!(
            written(ASKING, Some(b"no program")),
            Err(Error::Deliver(_))
        ));
        // A directory where it goes is said.
        let config = on(ASKING);
        let mut rootfs = Rootfs::new();
        rootfs
            .directory(PROGRAM, 0o755, atomos_modulekit::rootfs::Owner::ROOT)
            .expect("a directory");
        let refused =
            fetcher_written(&config, &mut rootfs, Some(&program())).expect_err("occupied");
        assert!(matches!(refused, Error::Fetcher(_)), "{refused:?}");
        assert!(
            refused.to_string().contains("fetches its DNS threat feeds"),
            "{}",
            atomos_journal::said(&refused)
        );
    }
}
