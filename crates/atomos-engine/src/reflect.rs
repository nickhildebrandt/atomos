// SPDX-License-Identifier: Apache-2.0

//! `atomos-reflect` put into the image of a machine that reflects multicast
//! DNS and SSDP between the networks it provides (roadmap M5.68): the
//! program alone. The units that run it and the table it reads are the
//! `reflect` module's, written as every module writes.

use atomos_config::reflection::PROGRAM;
use atomos_config::schema::Config;
use atomos_modulekit::rootfs::Rootfs;

use crate::build::Error;
use crate::deliver;

/// `atomos-reflect` written where the reflector's units run it, for a
/// machine that reflects anything -- a pair of networks
/// ([`atomos_config::reflection::pairs`]): everyone's to run, as its units
/// run it as a user of the moment, and linked against the image's own
/// libraries (decision 0039), or the build stops here rather than the
/// reflector at boot. Nothing for a machine that reflects nothing; a
/// program handed for the one and missing for the other is the caller's
/// mistake, said.
pub(crate) fn written(
    config: &Config,
    rootfs: &mut Rootfs,
    reflect: Option<&[u8]>,
) -> Result<(), Error> {
    let reflects = !atomos_config::reflection::pairs(config).is_empty();
    let program = match (reflects, reflect) {
        (true, Some(program)) => program,
        (false, None) => return Ok(()),
        (reflects, _) => return Err(Error::Reflect(reflects)),
    };
    deliver::loadable(rootfs, program, "atomos-reflect")?;
    rootfs
        .write(PROGRAM, program, 0o755)
        .map_err(|error| Error::ReflectLaid(Box::new(error)))
}

#[cfg(test)]
mod tests {
    //! `atomos-reflect`, put into the image of a machine that reflects
    //! multicast DNS and SSDP between the networks it provides, where its
    //! units run it (roadmap M5.68) -- and nowhere else.

    use atomos_config::reflection::PROGRAM;
    use atomos_modulekit::rootfs::Rootfs;

    use crate::build::Error;
    use crate::reflect::written as reflect_written;

    /// The project of a router providing two wired networks the internet
    /// is not behind, `lan` and `printers`: its blocks.
    const BLOCKS: &str = "domain: home.arpa\nnetworks:\n  - name: lan\n    range: \
                          192.168.10.0/24\n    vlan: 10\n  - name: printers\n    range: \
                          192.168.20.0/24\n    vlan: 20\n";

    /// The router with a route from `lan` to `printers`, which makes a pair
    /// (announcer `printers`, listener `lan`): it reflects.
    const ROUTED: (&str, &str) = (
        BLOCKS,
        "vault:\n  unlock: passphrase\nnetworks:\n  - network: lan\n    role: provider\n  - \
         network: printers\n    role: provider\nfirewall:\n  routes:\n    - from: lan\n      to: \
         printers\n",
    );

    /// The same router with no route between its networks, and no machine
    /// of the project on either: nothing is reflected.
    const UNROUTED: (&str, &str) = (
        BLOCKS,
        "vault:\n  unlock: passphrase\nnetworks:\n  - network: lan\n    role: provider\n  - \
         network: printers\n    role: provider\n",
    );

    /// The machine `gw` whose file is `source`, in the project whose blocks
    /// are `blocks`.
    fn on((blocks, source): (&str, &str)) -> atomos_config::schema::Config {
        atomos_config::recommended::on(blocks, source).expect("the machine assembles")
    }

    /// A program that needs nothing to start, as far as anything asks: a
    /// 64-bit ELF for x86-64 with no program headers -- as the build's own
    /// tests hand `atomos-ingress`'.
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

    fn written(case: (&str, &str), reflect: Option<&[u8]>) -> Result<Rootfs, Error> {
        let config = on(case);
        let mut rootfs = Rootfs::new();
        reflect_written(&config, &mut rootfs, reflect).map(|()| rootfs)
    }

    #[test]
    fn the_cases_reflect_as_their_names_say() {
        // Technique: precondition check of the fixtures. Oracle: the
        // reflection's own rule (R1) -- a route between two provided,
        // wired, internet-less networks is a pair, and none without one.
        let paired = |case| {
            atomos_config::reflection::pairs(&on(case))
                .into_iter()
                .map(|pair| (pair.announcer, pair.listener))
                .collect::<Vec<_>>()
        };
        assert_eq!(paired(ROUTED), [("printers".to_owned(), "lan".to_owned())]);
        assert_eq!(paired(UNROUTED), []);
    }

    #[test]
    fn a_machine_that_reflects_carries_atomos_reflect_for_everyone_to_run() {
        // Technique: example-based, both partitions of "reflects". Oracle:
        // the delivery's specification -- the program at its path, mode
        // 0755, where a pair exists, and nothing where none does.
        let program = program();
        let rootfs = written(ROUTED, Some(&program)).expect("written");
        assert_eq!(rootfs.read(PROGRAM), Some(&program[..]));
        assert_eq!(
            rootfs.entries().get(&PROGRAM[1..]).map(|entry| entry.mode),
            Some(0o755)
        );
        let rootfs = written(UNROUTED, None).expect("written");
        assert_eq!(rootfs.read(PROGRAM), None);
    }

    #[test]
    fn a_build_handed_the_reflector_for_the_wrong_machine_is_refused() {
        // Technique: decision table over (reflects, handed). Oracle: the
        // two mismatched cells are refusals that say which mismatch.
        let handed = written(UNROUTED, Some(&program())).expect_err("handed one");
        assert!(matches!(handed, Error::Reflect(false)), "{handed:?}");
        assert_eq!(
            handed.to_string(),
            "the configuration reflects nothing, and the build was handed an atomos-reflect for it"
        );
        let missing = written(ROUTED, None).expect_err("none handed");
        assert!(matches!(missing, Error::Reflect(true)), "{missing:?}");
        assert_eq!(
            missing.to_string(),
            "the configuration reflects mDNS and SSDP between its networks, and the build was \
             handed no atomos-reflect for it"
        );
    }

    #[test]
    fn a_reflector_the_image_cannot_run_is_refused_before_the_machine_starts() {
        // Technique: error guessing -- bytes that are no program, and a
        // directory where the program goes. Oracle: each is the build's
        // refusal, never a file laid for the boot to fail on.
        assert!(matches!(
            written(ROUTED, Some(b"no program")),
            Err(Error::Deliver(_))
        ));
        let config = on(ROUTED);
        let mut rootfs = Rootfs::new();
        rootfs
            .directory(PROGRAM, 0o755, atomos_modulekit::rootfs::Owner::ROOT)
            .expect("a directory");
        let refused =
            reflect_written(&config, &mut rootfs, Some(&program())).expect_err("occupied");
        assert!(matches!(refused, Error::ReflectLaid(_)), "{refused:?}");
        assert!(
            refused.to_string().contains("reflects mDNS and SSDP"),
            "{}",
            atomos_error::said(&refused)
        );
    }
}
