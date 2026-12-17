// SPDX-License-Identifier: Apache-2.0

//! The gateway the prober asks what only its networks can answer: its
//! wires, its `WireGuard` peer, what the prober is handed and what it asked.

use std::path::{Path, PathBuf};

use super::booted::{reported, tail};
use super::building::built_answering;
use super::kept::vault_secret;
use super::vaulted::{PASSPHRASE, atomos_typed};
use super::vm::{assembled, changed_in_its_project, edited};

/// A gateway with three networks, each on a card of its own, the cards in the
/// PCI slots its configuration names them by.
pub(crate) const GATEWAY_CONFIGURATION: &str = "data/machines/gateway/gateway.atomos.yaml";

/// The machine at the other end of every wire (Q-144).
pub(crate) const PROBER_CONFIGURATION: &str = "data/prober.atomos.yaml";

/// The gateway's networks, its cards on them, the slots those are in, and the
/// prober's card at the other end of each wire.
pub(crate) const GATEWAY_WIRES: [(&str, &str, u8, &str); 3] = [
    ("uplink", "52:54:00:00:30:01", 0x10, "52:54:00:00:31:01"),
    ("private", "52:54:00:00:30:02", 0x11, "52:54:00:00:31:02"),
    ("dmz", "52:54:00:00:30:03", 0x12, "52:54:00:00:31:03"),
];

/// The networks that arrive tagged on another one's wire: a trunk, with the
/// network the wire carries untagged.
const GATEWAY_TRUNKED: [(&str, &str); 1] = [("voice", "private")];

/// Four claims that are not true of the gateway, handed to the prober beside
/// its real ones: a checker that answered everything with yes would pass
/// every real claim too, and these are what tells the two apart. SSH answers
/// on the private network alone -- so there is none to audit on the DMZ --
/// nothing routes from the DMZ to the private network, and the private wire
/// answers for its `WireGuard` peer and not for an address nobody holds.
const UNTRUE: [(&str, &str); 4] = [
    (
        "untrue:ssh_from_uplink",
        "port-open\tuplink\ttcp/22\tuplink",
    ),
    ("untrue:ssh_audited_on_dmz", "ssh-audited\tdmz\tdmz"),
    ("untrue:dmz_to_private", "routes\tdmz\tprivate"),
    (
        "untrue:answered_for_nobody",
        "answers-for\tprivate\t192.168.10.99",
    ),
];

/// What the gateway the prober asks has beside its domain, under which it
/// serves its clock over NTS with a certificate the internal CA's root in its
/// vault vouches for, and the vault, opened at boot from the hypervisor's
/// credential (Q-263, Q-278), which its file says itself: a `WireGuard`
/// access beside the private network's wire (Q-132), a camera whose address
/// the wire answers for, which only a host on the wire can ask -- the
/// private network's tunnel, which its project declares with it.
const GATEWAY_WIREGUARD: &str = "    wireguard:\n      peers:\n        - name: camera-lobby\n          \
                                 address: 192.168.10.30\n          key: \
                                 AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n";

/// The gateway with its clock and its `WireGuard` access, written into `at`
/// as its project, with its vault made as an operator makes it -- the
/// access's server key and the internal CA's root are the build's to make:
/// the machine's file.
pub(crate) fn gateway_with_wireguard(at: &Path) -> PathBuf {
    let configuration = changed_in_its_project(at, GATEWAY_CONFIGURATION, |fixture| fixture);
    let project = at.join(atomos_config::project::FILE);
    let declared = std::fs::read_to_string(&project).expect("the project");
    let private = "  - name: private\n";
    std::fs::write(
        &project,
        edited(&declared, private, &format!("{private}{GATEWAY_WIREGUARD}")),
    )
    .expect("the project, with the tunnel");
    let named = configuration.as_os_str();
    atomos_typed(
        &[
            "admin".as_ref(),
            "init".as_ref(),
            named,
            "tester".as_ref(),
            "--mail".as_ref(),
            "tester@example.org".as_ref(),
        ],
        &[PASSPHRASE, PASSPHRASE],
    );
    configuration
}

/// The gateway as it ships, built in `at` as its project:
/// its project's vault, made as an operator makes it, into which the build
/// makes the internal CA's root -- its clock is served over NTS with a
/// certificate of that root (Q-263) -- and its own, which the build makes
/// from it and the image carries; the db certificate it was signed under
/// beside that root. The machine's file, and the passphrase
/// its own vault opens by.
pub(crate) fn gateway_as_it_ships(at: &Path) -> (PathBuf, String) {
    let gateway = changed_in_its_project(at, GATEWAY_CONFIGURATION, |fixture| fixture);
    let project = at.as_os_str();
    atomos_typed(
        &[
            "admin".as_ref(),
            "init".as_ref(),
            project,
            "tester".as_ref(),
            "--mail".as_ref(),
            "tester@example.org".as_ref(),
        ],
        &[PASSPHRASE, PASSPHRASE],
    );
    built_answering(
        at,
        &gateway.display().to_string(),
        (false, None),
        &[PASSPHRASE],
    );
    // The db certificate the build signed under (`atomos_build`'s keys),
    // beside the instance's root, the one keys directory an image is tested
    // under: firmware that trusts another would start nothing, and `atomos
    // test` refuses the image's boot loader before it boots (commit
    // 91718bcc).
    std::fs::copy(
        at.join("keys").join("secure-boot-db.crt"),
        at.join("atomos.project.keys").join("secure-boot-db.crt"),
    )
    .expect("the db certificate the image was signed under");
    (gateway, vault_secret(at, "passphrase_gateway"))
}

/// What the prober is handed, written into `at`: the gateway's claims, its
/// networks and the world it expects, as its test image carries them, and
/// which of the prober's cards is on which wire. Answers the claims, for what was asked to be compared
/// with.
pub(crate) fn handed_to_the_prober(
    at: &Path,
    gateway: &Path,
) -> (Vec<atomos_config::expectations::Expectation>, [PathBuf; 6]) {
    use atomos_config::expectations::{derive, wire};
    let config = assembled(gateway);
    let claims = derive(&config);
    let handed = |name: &str, text: String| {
        let file = at.join(name);
        std::fs::write(&file, text).expect("written");
        file
    };
    let wires: Vec<String> = GATEWAY_WIRES
        .iter()
        .map(|(network, _, _, prober)| format!("{network}\t{prober}\tuntagged\n"))
        .chain(GATEWAY_TRUNKED.iter().filter_map(|(network, carrier)| {
            GATEWAY_WIRES
                .iter()
                .find(|(wire, ..)| wire == carrier)
                .map(|(_, _, _, prober)| format!("{network}\t{prober}\ttagged\n"))
        }))
        .collect();
    let untrue: Vec<String> = UNTRUE
        .iter()
        .map(|(id, check)| format!("{id}\t4\tthe test:-\t{check}\n"))
        .collect();
    // The world's names, signed for the run as `atomos test` signs them, and
    // its clock, certified for the gateway's time servers -- and each DNS
    // threat feed's host, named and certified as they are, its list served
    // as a page of the world's (decision 0089), so that the feed is fetched,
    // checked, kept and refused by as on a machine on the internet.
    let read = wire::world_read(&wire::world(&config)).expect("the gateway's world");
    let served: Vec<String> = read
        .clocks
        .iter()
        .cloned()
        .chain(read.feeds.iter().map(|fed| fed.feed.host().to_owned()))
        .collect();
    let world = atomos_engine::world::signed(std::time::SystemTime::now(), &served)
        .expect("the world, signed");
    let feeds: String = read
        .feeds
        .iter()
        .map(|fed| {
            assert_eq!(
                fed.entry,
                None,
                "the gateway fetches {} with abuse.ch's key, which this round has no vault to read",
                fed.feed.word()
            );
            fed.page("")
        })
        .collect();
    assert!(
        !feeds.is_empty(),
        "the gateway fetches no DNS threat feed, and this round asks for one"
    );
    let files = [
        handed("claims", wire::write(&claims) + &untrue.concat()),
        handed("networks", wire::networks(&config)),
        handed("world", wire::world(&config) + &feeds),
        handed("wires", wires.concat()),
        handed("zone", world.zone),
        handed("clock", world.clock),
    ];
    (claims, files)
}

/// Every claim of the gateway's that is asked from a network was asked by the
/// prober, and held.
pub(crate) fn the_prober_asked_every_one(
    claims: &[atomos_config::expectations::Expectation],
    prober_said: &str,
) {
    use atomos_config::expectations::Check;
    let probed: Vec<&str> = reported(prober_said)
        .into_iter()
        .filter_map(|line| line.strip_prefix("TESTD probed "))
        .collect();
    for (id, _) in UNTRUE {
        assert!(
            probed
                .iter()
                .any(|line| line.starts_with(&format!("failed {id} ["))),
            "{id} is not true of the gateway, and the prober did not say so:\n{}",
            tail(prober_said)
        );
    }
    let failed: Vec<String> = probed
        .iter()
        .filter(|line| {
            line.starts_with("failed ")
                && !UNTRUE
                    .iter()
                    .any(|(id, _)| line.starts_with(&format!("failed {id} ")))
        })
        .map(|line| format!("  {line}"))
        .collect();
    assert!(
        failed.is_empty(),
        "{} claim(s) asked from the gateway's networks did not hold:\n{}",
        failed.len(),
        failed.join("\n")
    );
    // The operator's own tests are asked on the prober's line once the
    // machine has answered for itself, which `atomos test` does and this
    // round does not (Q-186).
    let from_a_network: Vec<&str> = claims
        .iter()
        .filter(|claim| !claim.id.starts_with("tests:"))
        .filter(|claim| {
            matches!(
                claim.check,
                Check::PortReachableFrom { .. }
                    | Check::PortNotReachableFrom { .. }
                    | Check::RoutesFrom { .. }
                    | Check::DoesNotRouteFrom { .. }
                    | Check::ForwardsPort { .. }
                    | Check::SshAudited { .. }
                    | Check::Certified(_)
                    | Check::TlsAudited(_)
                    | Check::AnswersFor { .. }
                    | Check::DhcpFloodWithstood { .. }
            )
        })
        .map(|claim| claim.id.as_str())
        .collect();
    for id in &from_a_network {
        assert!(
            probed
                .iter()
                .any(|line| line.starts_with(&format!("ok {id} ["))),
            "{id} was not asked by the prober:\n{}",
            tail(prober_said)
        );
    }
    assert!(
        from_a_network.len() > 20,
        "only {} claim(s) are asked from a network",
        from_a_network.len()
    );
}
