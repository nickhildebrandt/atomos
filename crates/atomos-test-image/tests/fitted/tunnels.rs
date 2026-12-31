// SPDX-License-Identifier: Apache-2.0

//! The test's own device on a network of the machine's own (Q-251), as the
//! test's layer lets it in: by the tunnel's profile, laid over the image's.

use atomos_boot_disk::uki::{Section, carried};
use atomos_test_image::fitting::TestFitting;

use super::{CAPABLE, bootable, moded_entries_of, uki_of, unlaid};

/// Verifies: REQ-TESTIMAGE-5. Technique: partition. Oracle: specification.
#[test]
fn a_network_of_its_own_gets_the_test_s_own_device_in_its_profile_in_a_test_alone() {
    // Q-251, by partition of the world's tunnel lines: where the build set
    // an address aside on a network of the machine's own WireGuard makes and
    // bound the machine with the tunnel's profile, the test's layer lays that
    // profile over the image's -- byte for byte, the test's own device's
    // group after it (its public half the same at every run, its address the
    // one set aside), where the image holds it and root's alone, as
    // NetworkManager reads a keyfile -- so that every start of the profile
    // keeps the device. A network with no room for one, or a machine the
    // build bound no profile for, gets nothing laid.
    let image = bootable(CAPABLE);
    let laid = |world: &str| {
        let shipped = uki_of(&image, b"the root", true, world).expect("an image");
        let tested = atomos_test_image::tested(&shipped, &TestFitting::alone(b"a daemon"))
            .expect("a test image");
        let alone = unlaid(carried(&shipped, Section::Initrd).expect("an initrd")).len();
        moded_entries_of(&carried(&tested, Section::Initrd).expect("an initrd")[alone..])
            .into_iter()
            // The files alone: the archive names the directories above
            // each, which `atomos-init` keeps as the image has them.
            .filter(|(name, mode, _)| {
                name.contains("NetworkManager") && mode & 0o170_000 == 0o100_000
            })
            .collect::<Vec<_>>()
    };
    let public = atomos_engine::material::WireGuardPair::the_tests("vpn")
        .expect("a pair")
        .public()
        .to_owned();
    let profile = "[connection]\nid=vpn\ntype=wireguard\n\n[wireguard-peer.AAEC]\nallowed-ips=10.99.0.2/32;\n\n[ipv6]\nmethod=disabled\n";
    let escaped = atomos_test_world::escape(profile);
    assert_eq!(
        laid(&format!(
            "tunnel\tvpn\t10.99.0.1/24\t51820\t10.99.0.254\t{escaped}\n"
        )),
        [(
            "atomos/test/etc/NetworkManager/system-connections/vpn.nmconnection".to_owned(),
            0o100_600,
            format!("{profile}\n[wireguard-peer.{public}]\nallowed-ips=10.99.0.254/32;\n")
                .into_bytes()
        )]
    );
    assert_eq!(
        laid(&format!("tunnel\tvpn\t10.99.0.1/30\t51820\t-\t{escaped}\n")),
        [],
        "no room, no device"
    );
    assert_eq!(
        laid("tunnel\tvpn\t10.99.0.1/24\t51820\t10.99.0.254\t-\n"),
        [],
        "no profile bound, none laid"
    );
}
