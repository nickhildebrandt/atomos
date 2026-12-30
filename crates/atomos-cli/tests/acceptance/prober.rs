// SPDX-License-Identifier: Apache-2.0

//! The gateway the prober asks what only its networks can answer: its
//! wires, its `WireGuard` peer, what the prober is handed and what it asked.

use std::path::{Path, PathBuf};

use atomos_qemu::machine::{self, Handed, Network};
use atomos_testkit::qemu::{Machine, Transcript, booted_from, card, described};
use atomos_testkit::timeout::Timeout;

use super::booted::{reported, tail};
use super::building::{built, built_answering, enrolled_firmware, started_from, wire};
use super::kept::vault_secret;
use super::vaulted::{PASSPHRASE, admitted};
use super::vm::{alone_in_a_project, assembled, bound_as_built, changed_in_its_project};

/// A gateway with three networks, each on a card of its own, the cards in the
/// PCI slots its configuration names them by.
pub(crate) const GATEWAY_CONFIGURATION: &str = "data/machines/gateway/gateway.atomos.yaml";

/// The families of the gateway's claims as it ships that the threat feed's
/// router test breaks, on its own gateway, which makes them alike, and the
/// answers test answers and leaves unbroken outside the release tier
/// (measurement 0073's `--unbroken`): the DHCP floods, some 65 s each to
/// break and mend, the lease names, some 33 s each, and the scans of every
/// port of each network, some 25 s each, of the answers test's 1,072 s of
/// breaking what the prober asks (measurement 0342) -- so that neither of
/// the two is the effect stage's longest alone.
pub(crate) const BROKEN_WITH_THE_FEEDS: &[&str] = &[
    "firewall:answers/",
    "ingress:dhcp_flood/",
    "ingress:dhcp_flood_spoofed_source/",
    "ingress:dhcp_flood_double_tagged/",
    "networks:lease_name_held/",
    "networks:lease_name_never_given/",
    "networks:lease_name_in_its_subdomain/",
];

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

/// The gateway with its clock and its `WireGuard` access, written into `at`
/// as its project, with its vault made as an operator makes it -- the
/// access's server key and the project's CA root are the build's to make:
/// the machine's file.
pub(crate) fn gateway_with_wireguard(at: &Path) -> PathBuf {
    let configuration = changed_in_its_project(at, GATEWAY_CONFIGURATION, |fixture| fixture);
    let project = at.join(atomos_config::project::FILE);
    let declared = std::fs::read_to_string(&project).expect("the project");
    std::fs::write(
        &project,
        crate::common::fixtures::gateway_project_with_wireguard(&declared),
    )
    .expect("the project, with the tunnel");
    let named = configuration.as_os_str();
    admitted(named);
    configuration
}

/// The gateway as it ships, built in `at` as its project:
/// its project's vault, made as an operator makes it, into which the build
/// makes the project's CA root -- its clock is served over NTS with a
/// certificate of that root (Q-263) -- and its own, which the build makes
/// from it and the image carries; the db certificate it was signed under
/// beside that root. The machine's file, and the passphrase
/// its own vault opens by.
pub(crate) fn gateway_as_it_ships(at: &Path) -> (PathBuf, String) {
    let gateway = changed_in_its_project(at, GATEWAY_CONFIGURATION, |fixture| fixture);
    let project = at.as_os_str();
    admitted(project);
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
    (gateway, vault_secret(at, "machines/gateway/passphrase"))
}

/// The prober, built in `at`, goes without the package tooling as every
/// image does (decision 0064; roadmap M4.182): its record names the tooling
/// taken out -- apt, dpkg, debconf and adduser among it -- and keeps only
/// Perl's interpreter, which a program it carries runs, as every image
/// keeps it for OpenSSL's `c_rehash`: no package of the prober's depends on
/// the tooling.
pub(crate) fn the_prober_goes_without_the_package_tooling(at: &Path) {
    let record: atomos_json::Value = atomos_json::from_str(
        &std::fs::read_to_string(at.join("image.manifest.json")).expect("the prober's record"),
    )
    .expect("the record is JSON");
    let tooling = &record["tooling"];
    let named = |list: &str, field: Option<&str>| -> Vec<String> {
        tooling[list]
            .as_array()
            .unwrap_or_else(|| panic!("the record's tooling has no {list}: {tooling}"))
            .iter()
            .filter_map(|entry| field.map_or(entry, |field| &entry[field]).as_str())
            .map(str::to_owned)
            .collect()
    };
    let removed = named("removed", None);
    for package in ["apt", "dpkg", "debconf", "adduser"] {
        assert!(
            removed.iter().any(|name| name == package),
            "the prober keeps {package}: {tooling}"
        );
    }
    assert_eq!(
        named("kept", Some("package")),
        ["perl-base"],
        "the prober keeps more of the tooling than Perl's interpreter: {tooling}"
    );
}

/// What the prober is handed, written into `at`, each file by the name it
/// is handed under: the gateway's claims, its networks and the world it
/// expects, as its test image carries them, which of the prober's cards is
/// on which wire, and the world's zone, its certificate and its
/// certificate's key ([`the_world_handed`]). Answers the claims, for what
/// was asked to be compared with.
pub(crate) fn handed_to_the_prober(
    at: &Path,
    gateway: &Path,
) -> (
    Vec<atomos_config::expectations::Expectation>,
    Vec<(&'static str, PathBuf)>,
) {
    use atomos_config::expectations::{derive, wire};
    // Bound as its build binds it: what a port carries is a bound machine's
    // to claim alone (`ingress:dhcp_alone`).
    let config = bound_as_built(assembled(gateway));
    assert_eq!(
        config
            .machine
            .as_ref()
            .map(|machine| machine.tagged.clone()),
        Some(vec!["voice".to_owned()]),
        "the gateway's trunk"
    );
    let claims = derive(&config);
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
    let (world, read) = the_world_handed(at, &config);
    assert!(
        read.resolvers
            .iter()
            .any(|resolver| resolver.proven.is_some()),
        "the gateway asks no resolver over TLS, and this round asks it to"
    );
    assert!(
        !read.feeds.is_empty(),
        "the gateway fetches no DNS threat feed, and this round asks for one"
    );
    let files = [
        (
            "claims",
            handed(at, "claims", &(wire::write(&claims) + &untrue.concat())),
        ),
        (
            "networks",
            handed(
                at,
                "networks",
                &wire::networks(&config).expect("the networks written"),
            ),
        ),
        ("wires", handed(at, "wires", &wires.concat())),
    ]
    .into_iter()
    .chain(world)
    .collect();
    (claims, files)
}

/// The world beyond the way out of the machine `config` assembles, as the
/// prober serves it, written into `at` as `atomos test` writes it: the
/// world the machine expects -- its resolvers, its time servers, its DNS
/// threat feeds, each feed's list served as a page of the world's with no
/// entry in it (decision 0089), so that the feed is fetched, checked and
/// kept as on a machine on the internet -- and the world's names,
/// signed for the run as `atomos test` signs them, with its certificate,
/// for every time server, every feed's host and every name a resolver
/// proves over TLS (RFC 7858), so that the machine's upstream answers as
/// the resolver it pins. The files `world` and `zone`, and `certificate`
/// and `certificate-key` where the world serves anything over TLS, each by
/// the name it is handed under -- as `atomos test` hands them, none of the
/// two where the world serves nothing over TLS -- and the world as the
/// prober reads it.
///
/// # Panics
///
/// Where the machine fetches a feed with a key, as no vault is read here;
/// where the world it expects does not read back, or cannot be signed; and
/// where `at` cannot be written.
pub(crate) fn the_world_handed(
    at: &Path,
    config: &atomos_config::schema::Config,
) -> (
    Vec<(&'static str, PathBuf)>,
    atomos_config::expectations::wire::World,
) {
    use atomos_config::expectations::wire;
    let expected = wire::world(config);
    let read = wire::world_read(&expected).expect("the machine's world");
    let served: Vec<String> = read
        .clocks
        .iter()
        .cloned()
        .chain(read.feeds.iter().map(wire::Fed::host))
        .collect();
    let proven: Vec<String> = read
        .resolvers
        .iter()
        .filter_map(|resolver| resolver.proven.clone())
        .collect();
    let signed = atomos_test_image::world::signed_naming(
        std::time::SystemTime::now(),
        &served,
        &[],
        &proven,
    )
    .expect("the world, signed");
    let feeds: String = read
        .feeds
        .iter()
        .map(|fed| {
            assert_eq!(
                fed.entry,
                None,
                "the machine fetches {} with abuse.ch's key, which this round has no vault to read",
                fed.feed.word()
            );
            fed.page("")
        })
        .collect();
    let files = [("world", expected + &feeds), ("zone", signed.zone)]
        .into_iter()
        .chain(signed.certified.into_iter().flat_map(|certified| {
            [
                ("certificate", certified.certificate),
                ("certificate-key", certified.key.expose_secret().to_owned()),
            ]
        }))
        .map(|(name, text)| (name, handed(at, name, &text)))
        .collect();
    (files, read)
}

/// The prober built in `world_at`, alone in a project of its own: the image
/// every test with a world builds for it.
pub(crate) fn the_prober_built(world_at: &Path) {
    let prober = alone_in_a_project(world_at, PROBER_CONFIGURATION);
    built(world_at, &prober.display().to_string(), true, None);
}

/// The memory the prober is given where it stands as the world
/// ([`the_world`]), in mebibytes, as `atomos test` gives it
/// ([`atomos_test_world::PROBER_MEMORY`]): what a test with a world
/// declares its machine at (`atomos_testkit::qemu::Machines`).
pub(crate) const MEMORY: std::num::NonZeroU64 = atomos_test_world::PROBER_MEMORY;

/// The prober built in `world_at` ([`the_prober_built`]), standing as the
/// world on the way out `way_out` of the machine whose file is `machine`
/// and nowhere else (Q-144), its card `its_card` on the wire it makes there:
/// the world `atomos test` stands behind a machine it tests -- the network
/// itself, which hands the machine its address and answers its names, and
/// beyond it the resolvers the machine forwards to, answering over TLS (RFC
/// 7858) with a certificate for the name the machine pins them by, its time
/// servers over NTS at their addresses and its threat feeds' pages -- the
/// world's names signed for the run, which only a test image trusts.
/// Unlike `atomos test`'s, it is handed no claim to ask, nor the instance's
/// root that asking needs: what only a network can ask of a machine, the
/// gateway's prober test and `atomos test` ask of theirs, and here the
/// machine answers for itself. Described in its own directory, its wire
/// made once it starts ([`standing`]); the machine connects to it
/// ([`the_world_s_wire`]).
pub(crate) fn the_world(
    world_at: &Path,
    machine: &Path,
    (way_out, its_card): (&str, &str),
) -> machine::Machine {
    use atomos_config::expectations::wire;
    let config = assembled(machine);
    let (world, _) = the_world_handed(world_at, &config);
    let handed: Vec<Handed> = [
        ("claims", handed(world_at, "claims", "")),
        (
            "networks",
            handed(
                world_at,
                "networks",
                &wire::networks(&config).expect("the networks written"),
            ),
        ),
        (
            "wires",
            handed(
                world_at,
                "wires",
                &format!("{way_out}\t{its_card}\tuntagged\n"),
            ),
        ),
    ]
    .into_iter()
    .chain(world)
    .map(|(name, file)| Handed {
        name: name.to_owned(),
        file,
    })
    .collect();
    machine::Machine {
        memory: MEMORY,
        disks: vec![booted_from(&started_from(world_at))],
        cards: vec![card(its_card, None, wire(world_at, 0, true))],
        handed,
        // It stands for the world, and nothing shows on its screen.
        display: machine::Display::None,
        ..described(world_at)
    }
}

/// A machine's way out where the prober of `world_at` stands as the world
/// ([`the_world`]): the wire the prober makes.
pub(crate) fn the_world_s_wire(world_at: &Path) -> Network {
    wire(world_at, 0, false)
}

/// The prober built in `world_at`, started as `described` and standing on
/// its wires -- first, as a machine that finds no world as it comes online
/// backs off past the time its claims are given to settle.
pub(crate) fn standing(world_at: &Path, described: &machine::Machine) -> Machine {
    let prober = Machine::start(
        &enrolled_firmware(&world_at.join("keys"), world_at),
        world_at,
        described,
    );
    let standing = prober.until(&["TESTD probing"], Timeout::Boot.duration());
    assert!(
        standing
            .transcript()
            .lines()
            .any(|line| line.starts_with("TESTD probing")),
        "the prober did not stand on its wires:\n{}",
        tail(&standing)
    );
    prober
}

/// `text` written into `at` as the file `name` the prober is handed,
/// packed as `atomos test` hands it: the packed file.
pub(crate) fn handed(at: &Path, name: &str, text: &str) -> PathBuf {
    atomos_test_image::handed::written(at, name, text).expect("handed")
}

/// Every claim of the gateway's that is asked from a network was asked by the
/// prober, and held: as the prober's daemon said it, in its transcript.
pub(crate) fn the_prober_asked_every_one(
    claims: &[atomos_config::expectations::Expectation],
    prober_said: &impl AsRef<Transcript>,
) {
    use atomos_config::expectations::Check;
    let prober_said = prober_said.as_ref();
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
                    | Check::SshIdentified { .. }
                    | Check::Certified(_)
                    | Check::TlsAudited(_)
                    | Check::AnswersFor { .. }
                    | Check::DhcpFloodWithstood { .. }
                    | Check::DhcpAlone { .. }
                    | Check::Reflected { .. }
                    | Check::ReflectedUnderFlood { .. }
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
    // What the reflector passes from the DMZ into the private network,
    // which the route between them lets reach three ports (roadmap M5.68):
    // every kind of its claims but the one within a network, which a
    // machine of the project's with a fixed address on a network that
    // keeps its clients apart makes, and the gateway's project has none.
    for kind in [
        "reflect:mdns/dmz/private",
        "reflect:one_way/dmz/private",
        "reflect:ssdp/dmz/private",
        "reflect:rate/dmz",
    ] {
        assert!(
            from_a_network.contains(&kind),
            "the gateway does not claim {kind}: {from_a_network:?}"
        );
    }
    assert!(
        from_a_network.len() > 20,
        "only {} claim(s) are asked from a network",
        from_a_network.len()
    );
}

#[cfg(test)]
mod tests {
    use super::{PROBER_CONFIGURATION, alone_in_a_project, assembled, the_world_handed};

    /// Verifies: Q-150, the files `atomos test` hands the prober (its
    /// `handing::handed`). Technique: partition (a world that serves
    /// nothing over TLS). Oracle: specification (docs/boot/testd.md, "As
    /// the prober": `certificate` and `certificate-key` where the world
    /// serves any over TLS).
    /// The prober's own world -- a machine that declares no network keeps
    /// time from no server and forwards to no resolver -- is handed its
    /// world and its zone, and no certificate, as `atomos test` hands it.
    #[test]
    fn a_world_that_serves_nothing_over_tls_is_handed_no_certificate() {
        let temporary = tempfile::Builder::new()
            .prefix("atomos-handed-world-")
            .tempdir()
            .expect("a directory of the test's own");
        let machine = alone_in_a_project(temporary.path(), PROBER_CONFIGURATION);
        let (files, read) = the_world_handed(temporary.path(), &assembled(&machine));
        assert!(
            read.clocks.is_empty() && read.resolvers.is_empty() && read.feeds.is_empty(),
            "{read:?}"
        );
        let names: Vec<&str> = files.iter().map(|(name, _)| *name).collect();
        assert_eq!(names, ["world", "zone"]);
        for (name, file) in &files {
            assert!(file.is_file(), "{name} handed as {}", file.display());
        }
    }
}
