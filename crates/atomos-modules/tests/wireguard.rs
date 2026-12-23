// SPDX-License-Identifier: Apache-2.0

//! `WireGuard`: what the machine needs of itself for an access (Q-132).
//!
//! What is written for it, run against an in-memory image with a stand-in for
//! the sandbox. Its profile is the profiles' maker's and its port the
//! firewall's, each tested there; whether the tunnel comes up with the vault's
//! key is the acceptance test's question, asked on a booted machine.

mod common;

use atomos_modulekit::sources::Sources;

use common::build_on;
use common::sandboxes::Recording;

/// The project of a gateway with a `WireGuard` network of its own on
/// `WireGuard`'s port, and an office network with a wire joined on another.
const PROJECT: &str = "domain: home.arpa\nnetworks:\n  - name: uplink\n    internet: exposed\n  \
     - name: vpn\n    range: 10.99.0.0/24\n    wireguard:\n      peers:\n        - name: \
     branch-office\n          address: 10.99.0.2\n          key: \
     AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n  - name: office\n    range: \
     10.98.0.0/24\n    vlan: 20\n    wireguard:\n      port: 51821\n      peers:\n        \
     - name: sensor-hall\n          address: 10.98.0.2\n          key: \
     +/v8/f7/AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBk=\n";

/// The gateway's own file: it runs both networks.
const GATEWAY: &str = "networks:\n  - network: uplink\n  - network: vpn\n    role: provider\n  \
     - network: office\n    role: provider\n\
     dns:\n  upstream: [9.9.9.9, 149.112.112.112]\n\
     vault:\n  unlock: passphrase\n";

const SYSCTL: &str = "/etc/sysctl.d/70-atomos-wireguard.conf";

#[test]
fn an_access_brings_an_answer_beside_a_wire_and_no_wg_and_leaves_reverse_paths_to_the_firewall() {
    let sandbox = Recording::default();
    let image = build_on(PROJECT, GATEWAY, &sandbox);
    // What the kernel holds the test daemon asks over netlink: `wg` is the
    // test world's alone.
    let asked = sandbox.installed();
    assert!(!asked.contains(&"wireguard-tools".to_owned()), "{asked:?}");
    let sysctl = String::from_utf8(image.read(SYSCTL).expect("written").to_vec()).expect("text");
    // The wire the office's tunnel is beside answers for its peers.
    assert!(
        sysctl.contains("net.ipv4.conf.office.proxy_arp = 1\n"),
        "{sysctl}"
    );
    // A tunnel's reverse path is the firewall's to filter, loosely.
    assert!(
        !sysctl.contains("rp_filter") && !sysctl.contains("uplink"),
        "{sysctl}"
    );
    let ruleset = common::files::rules(&image);
    assert!(
        ruleset.contains(
            "iifname { \"vpn\", \"office-wg\" } meta nfproto ipv4 fib saddr oif missing counter \
             drop"
        ),
        "{ruleset}"
    );
    assert!(
        !sysctl.contains("vpn.proxy_arp"),
        "a network of its own has no wire to answer on:\n{sysctl}"
    );
}

#[test]
fn a_machine_with_no_access_has_none_of_it() {
    let sandbox = Recording::default();
    // Without an access the VPN's networks would be ordinary ones, with a
    // VLAN each, and its vault one opened for nothing: the machine keeps its
    // uplink and its users.
    let image = build_on(
        "networks:\n  - name: uplink\n    internet: exposed\n",
        "networks:\n  - network: uplink\nusers:\n  - name: nick\n    service: false\n",
        &sandbox,
    );
    assert!(!image.exists(SYSCTL));
}

#[test]
fn a_step_that_does_not_say_the_wires_it_answers_on_is_refused() {
    use atomos_modulekit::build::Build;
    use atomos_modulekit::module::Legacy as _;
    use atomos_modulekit::step::Step;

    let mut image = common::image();
    let sandbox = Recording::default();
    let Err(error) = atomos_modules::wireguard::WireGuard.run(
        &Step::new(
            atomos_modules::wireguard::ID,
            "configure it",
            atomos_modulekit::limit::Limit::minutes(1),
        ),
        &mut Build {
            image: &mut image,
            sources: &Sources::new("/nonexistent"),
            sandbox: &sandbox,
            written: &atomos_modulekit::written::Written::default(),
        },
    ) else {
        panic!("a step with no wires in it");
    };
    assert!(
        error.to_string().contains("no wires to answer on"),
        "{}",
        atomos_error::said(&error)
    );
}

/// What `wg genkey` and `wg pubkey` make -- the image's `wg`, Debian's
/// pinned (decision 0077): a private half and its public one.
fn pair() -> (String, String) {
    let made = atomos_testkit::run::pinned("wg")
        .arg("genkey")
        .output()
        .expect("wg runs");
    let private = String::from_utf8(made.stdout)
        .expect("a key")
        .trim()
        .to_owned();
    let mut public = atomos_testkit::run::pinned("wg")
        .arg("pubkey")
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .spawn()
        .expect("wg runs");
    std::io::Write::write_all(
        &mut public.stdin.take().expect("its input"),
        private.as_bytes(),
    )
    .expect("written");
    let public = public.wait_with_output().expect("it answers");
    let public = String::from_utf8(public.stdout)
        .expect("a key")
        .trim()
        .to_owned();
    (private, public)
}

#[test]
#[ignore = "an oracle: needs the pinned wg, ip, ping and nft, and nsenter and unshare, and the mechanism stage runs it"]
fn a_link_s_claims_hold_of_two_tunnels_as_its_ends_are_and_fail_when_broken() {
    use std::fmt::Write as _;

    use atomos_config::expectations::{Breaker, derive};
    use atomos_test_world::claim::Check;

    // Q-274: Berlin's end and Hamburg's, each a namespace of its own, the
    // internet a pair of cables between them; each end's tunnel set up as
    // its profile has NetworkManager set it up, with the keys `wg` made.
    let (berlin, hamburg) = (pair(), pair());
    let mut config = common::linked_router();
    config.links[0].peer.key = Some(hamburg.1.clone());
    let claims: Vec<_> = derive(&config)
        .into_iter()
        .filter(|claim| claim.id.starts_with("links:"))
        .collect();
    assert_eq!(claims.len(), 10, "{claims:?}");
    // What crosses the link, each named pair each way, the prober asks
    // across both ends' firewalls (atomos-cli's QEMU test
    // `crossing::a_link_carries_the_networks_it_names_and_no_other_both_ways`),
    // and the ruleset's proof refutes a rule that lets more through
    // (`firewall::reach`): not asked here, where no firewall stands.
    let (crossing, claims): (Vec<_>, Vec<_>) = claims
        .into_iter()
        .partition(|claim| matches!(claim.check, Check::RoutesFrom { .. }));
    let crossing: Vec<_> = crossing.iter().map(|claim| claim.id.as_str()).collect();
    assert_eq!(
        crossing,
        [
            "links:crosses/ber-ham/lan-ber/lan-ham",
            "links:crosses/ber-ham/lan-ham/lan-ber"
        ]
    );
    // What the tunnel holds the test daemon asks of the kernel itself, over
    // the `wireguard` family, and its own tests break it
    // (`atomos-testd`'s `wireguard`); the route and what is refused on the
    // way out are the daemon's own lookups too (`routed`, `sent-refused`),
    // held by its tests and, broken by NetworkManager, by the QEMU test
    // `a_link_holds_while_its_lease_aims_routes_past_it` -- which also lays
    // `links:tabled`'s and `links:allowed`'s breakers, develop's form and a
    // peer let in from more; the echo through the tunnel is asked here.
    let (kernel, claims): (Vec<_>, Vec<_>) = claims.into_iter().partition(|claim| {
        matches!(
            claim.check,
            Check::WireguardListens { .. }
                | Check::WireguardKeyed { .. }
                | Check::WireguardPeer { .. }
                | Check::Routed { .. }
                | Check::SentRefused { .. }
        )
    });
    assert_eq!(kernel.len(), 7, "{kernel:?}");
    assert!(
        kernel
            .iter()
            .filter(|claim| claim.id.starts_with("links:listens/")
                || claim.id.starts_with("links:keyed/")
                || claim.id.starts_with("links:peer/"))
            .all(|claim| claim.breaker == Breaker::OfItsKind),
        "{kernel:?}"
    );
    let berlin_up = end(
        "192.168.10",
        "192.168.20",
        &format!(
            "{} allowed-ips 192.168.20.0/24 endpoint 198.51.100.20:51820 persistent-keepalive 25",
            hamburg.1
        ),
    );
    let hamburg_up = end(
        "192.168.20",
        "192.168.10",
        &format!("{} allowed-ips 192.168.10.0/24", berlin.1),
    )
    .replace("/run/key", "/run/hamburg.key");
    let mut asked = String::new();
    for claim in &claims {
        // NetworkManager brings a tunnel up again; here, the setup does.
        let _ = write!(asked, "{}", held_broken_mended(claim, &berlin_up));
    }
    // The image's programs, Debian's pinned (decision 0077), laid over the
    // machine's first.
    let script = format!(
        "PATH=/usr/sbin:/usr/bin:/sbin:/bin\n{}\n{}\n\
         mount -t tmpfs tmpfs /run && ip link set lo up && \
         printf '%s\\n' '{}' > /run/key && \
         namespaced there unshare --net sleep 600 && \
         ip link add up-ber type veth peer name up-ham && ip link set up-ham netns $there && \
         ip address add 198.51.100.10/24 dev up-ber && ip link set up-ber up && \
         nsenter -t $there -n sh -c \"ip link set lo up && ip address add 198.51.100.20/24 dev \
         up-ham && ip link set up-ham up && printf '%s\\n' '{}' > /run/hamburg.key && \
         {hamburg_up}\" && {berlin_up} && sleep 2\n{asked}",
        atomos_testkit::oracle::laid_over(),
        common::oracle::NAMESPACED,
        berlin.0,
        hamburg.0,
    );
    let out = atomos_testkit::run::command("unshare")
        .args([
            "--user",
            "--map-root-user",
            "--mount",
            "--net",
            "--pid",
            "--fork",
            "--kill-child",
            "--mount-proc",
            "sh",
            "-c",
            &script,
        ])
        .output()
        .expect("unshare runs");
    let said = String::from_utf8_lossy(&out.stdout);
    let wrong: Vec<&str> = said
        .lines()
        .filter(|line| line.ends_with("=held") == line.contains(" broken="))
        .collect();
    assert!(
        wrong.is_empty() && said.lines().count() == 3,
        "{said}{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

/// One end of the link `ber-ham` set up as its profile has NetworkManager
/// set it up: its network, `<own>.0/24`, at `.1`; its tunnel at that
/// address alone, its peer `peer` -- the key and what `wg set` says of it --
/// and the other site, `<theirs>.0/24`, routed through it.
fn end(own: &str, theirs: &str, peer: &str) -> String {
    format!(
        "ip link add lan type dummy && ip address add {own}.1/24 dev lan && ip link set lan up && \
         ip link add ber-ham type wireguard && \
         wg set ber-ham listen-port 51820 private-key /run/key peer {peer} && \
         ip address add {own}.1/32 dev ber-ham && ip link set ber-ham up && \
         ip route add {theirs}.0/24 dev ber-ham"
    )
}

/// What a claim answers before it is broken, while it is, and once mended,
/// a line each -- mended by `again` where NetworkManager would bring the
/// tunnel up again, as nothing here runs it.
fn held_broken_mended(claim: &atomos_config::expectations::Expectation, again: &str) -> String {
    use atomos_config::expectations::Breaker;
    use atomos_test_answer::Outcome;
    use atomos_test_world::claim::Check;

    let quoted = |argv: &[String]| {
        argv.iter()
            .map(|word| format!("'{}'", word.replace('\'', "'\\''")))
            .collect::<Vec<_>>()
            .join(" ")
    };
    let check = match &claim.check {
        Check::CommandSucceeds { argv } => quoted(argv),
        Check::CommandOutputContains { argv, needle } => format!(
            "{} 2>/dev/null | grep -qF -- '{}'",
            quoted(argv),
            needle.trim_end_matches('\n').replace('\'', "'\\''")
        ),
        Check::FileEquals { path, content } => format!("[ \"$(cat {path})\" = '{content}' ]"),
        other => panic!("{}: {other:?}", claim.id),
    };
    let Breaker::Commands {
        breaks,
        mends,
        outcome,
    } = &claim.breaker
    else {
        panic!("{}: {:?}", claim.id, claim.breaker);
    };
    // Each asked on the machine itself: another answer.
    assert_eq!(*outcome, Outcome::Otherwise, "{}", claim.id);
    let mends = if mends.starts_with("nmcli") {
        format!("ip link del ber-ham; ip link del lan; {again}")
    } else {
        mends.clone()
    };
    let id = &claim.id;
    let held = |status: &str| {
        format!(
            "if {check} >/dev/null 2>&1; then echo '{id} {status}=held'; else echo '{id} \
             {status}=failed'; fi\n"
        )
    };
    format!(
        "{}{{ {breaks}; }} >/dev/null 2>&1\n{}{{ {mends}; }} >/dev/null 2>&1\n{}",
        held("before"),
        held("broken"),
        held("mended")
    )
}

#[test]
fn a_link_s_other_end_at_a_fixed_address_is_answered_from_the_start() {
    // Verifies: REQ-FIREWALL-210
    // attack-r9-1, Q-274: the address a link's other end is reached at,
    // where it is fixed, is counted on what WireGuard answers it from the
    // ruleset's load -- a constant set, which no program changes -- and
    // an end reached by its domain alone is answered once WireGuard has.
    // Technique: equivalence classes, an end at a fixed address and one at
    // a name. Oracle: the project, Hamburg's uplink at 198.51.100.20.
    let berlin = common::files::rules(&common::built_assembled(common::linked_router()).image);
    for rule in [
        "\tset link.ber-ham.fixed {\n\t\ttype ipv4_addr\n\t\tflags constant\n\t\telements = { \
         198.51.100.20 }\n\t}\n",
        "iifname \"uplink-ber\" udp dport 64505 @th,64,32 0x1000000 ip saddr != \
         @link.ber-ham.answered ip saddr != @link.ber-ham.fixed update @link.ber-ham { ip saddr \
         limit rate over 60/second burst 256 packets } drop",
        "udp sport 64505 @th,64,32 0x1000000 update @link.ber-ham.answered { ip daddr }",
    ] {
        assert!(berlin.contains(rule), "{rule:?} is missing:\n{berlin}");
    }
}
