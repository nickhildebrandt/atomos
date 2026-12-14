// SPDX-License-Identifier: Apache-2.0

//! The ssh block: who may log in, from where, and with which key.

use atomos_config::expectations::{Breaker, Check, Level, derive};
use atomos_config::schema::firewall::{Port, Protocol};
use indoc::indoc;

use super::common::claims::{claim, claims_on};
use super::common::projects::on;
use super::{COHERENT, HOME, check_of, decides};

/// The project blocks of a router that provides `private`, on VLAN 30, and
/// reaches the internet by `wan`.
const PRIVATE: &str = indoc! {"
    domain: home.arpa
    networks:
      - name: private
        vlan: 30
        range: 192.168.10.0/24
      - name: wan
        internet: exposed
"};

#[test]
fn reachability_is_claimed_from_both_sides() {
    // The canonical case: naming one network says something about all of them.
    let expectations = claims_on(HOME, COHERENT);
    let reachable = expectations
        .iter()
        .find(|expectation| expectation.id == "ssh:reachable/private")
        .expect("the positive claim");
    assert!(matches!(
        reachable.check,
        Check::PortReachableFrom {
            port: Port {
                protocol: Protocol::Tcp,
                number: 22
            },
            ..
        }
    ));

    let unreachable = expectations
        .iter()
        .find(|expectation| expectation.id == "ssh:unreachable/external")
        .expect("the negative claim");
    assert!(matches!(
        unreachable.check,
        Check::PortNotReachableFrom {
            port: Port {
                protocol: Protocol::Tcp,
                number: 22
            },
            ..
        }
    ));
    assert_eq!(
        unreachable.level,
        Level::Four,
        "asked from outside, not of the host"
    );

    // And where it answers, it is audited as a client meets it -- from there,
    // and nowhere it does not answer.
    let audited = expectations
        .iter()
        .find(|expectation| expectation.id == "ssh:audited/private")
        .expect("the audit");
    assert_eq!(
        audited.check,
        Check::SshAudited {
            network: "private".to_owned(),
            on: "private".to_owned()
        }
    );
    assert_eq!(audited.level, Level::Four);
    assert!(
        !expectations
            .iter()
            .any(|expectation| expectation.id == "ssh:audited/external"),
        "nothing to audit where it does not answer"
    );
}

#[test]
fn an_account_not_granted_access_is_claimed_to_be_denied() {
    let expectations = claims_on(HOME, COHERENT);
    assert!(
        expectations
            .iter()
            .any(|expectation| expectation.id == "ssh:denied/archivist"),
        "adding an account must not quietly add a way in"
    );
}

#[test]
fn a_security_key_is_claimed_accepted_and_only_when_touched() {
    let source = indoc! {"
        vault:
          unlock: passphrase
        users:
          - name: nick
          - name: ada
        networks:
          - network: private
            role: provider
          - network: wan
        ssh:
          reachable_from: [private]
          users:
            - user: nick
              keys:
                - sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAIA== nick@token
            - user: ada
              keys:
                - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOpKbGPinFIKvvVQexMuxfmVR3auvr57kkIe6mkURtIs ada
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
    "};
    let expectations = claims_on(PRIVATE, source);
    let claim = expectations
        .iter()
        .find(|expectation| expectation.id == "ssh:security_key/nick")
        .expect("the security-key claim");
    let Check::CommandSucceeds { argv } = &claim.check else {
        panic!("sshd's own reading: {:?}", claim.check);
    };
    let script = argv.last().expect("a script");
    assert!(script.contains("sshd -T -C user=nick"), "{script}");
    assert!(
        script.contains("pubkeyauthoptions touch-required"),
        "{script}"
    );
    assert!(
        !expectations
            .iter()
            .any(|expectation| expectation.id == "ssh:security_key/ada"),
        "an account without one has no such claim"
    );
}

#[test]
fn no_ssh_block_claims_the_port_is_shut_on_every_network() {
    let expectations = claims_on(
        indoc! {"
            domain: home.arpa
            networks:
              - name: private
                vlan: 20
                range: 192.168.10.0/24
              - name: external
                internet: exposed
        "},
        indoc! {"
            networks:
              - network: private
                role: provider
              - network: external
                pppoe:
                  username: ISP-user
                  password: vault:pppoe-isp
            dns:
              upstream: [9.9.9.9, 149.112.112.112]
            vault:
              unlock: passphrase
        "},
    );
    for network in ["private", "external"] {
        let claim = expectations
            .iter()
            .find(|expectation| expectation.id == format!("ssh:closed/{network}"))
            .unwrap_or_else(|| panic!("no closed claim for {network}"));
        assert!(matches!(claim.check, Check::PortNotReachableFrom { .. }));
    }
}

#[test]
fn generating_a_key_claims_none_of_it_reached_the_image() {
    let source = indoc! {"
        vault:
          unlock: passphrase
        users:
          - name: nick
        networks:
          - network: private
            role: provider
          - network: wan
        ssh:
          reachable_from: [private]
          users:
            - user: nick
              keys: [generate]
        dns:
          upstream: [9.9.9.9, 149.112.112.112]
    "};
    let expectations = claims_on(PRIVATE, source);
    let claim = expectations
        .iter()
        .find(|expectation| expectation.id == "hardening:no_private_keys")
        .expect("the private-key claim");
    assert!(matches!(claim.check, Check::NoPrivateKeyMaterial { .. }));
}

#[test]
fn every_image_is_asked_for_private_keys_and_not_only_the_ones_that_made_one() {
    // It was once derived from `keys: generate`, which is the case somebody
    // would have thought of. A key in an image is the same fault whoever put it
    // there -- a package's example, a `files` copy, a module's mistake -- so it
    // is a standing promise beside the hardening ones rather than a consequence
    // of one declaration.
    let expectations = claims_on(HOME, COHERENT);
    assert!(
        expectations
            .iter()
            .any(|expectation| expectation.id == "hardening:no_private_keys"),
        "an image with no generated key is still an image that must carry none"
    );
}

/// The project blocks of a router that provides `lan` and reaches the
/// internet by `wan`.
const LAN_AND_WAN: &str = "domain: home.arpa\nnetworks:\n  - name: lan\n    vlan: 10\n    \
                           range: 192.168.10.0/24\n  - name: wan\n    internet: exposed\n";

#[test]
fn root_is_claimed_refused_unless_the_block_lets_it_in_by_key() {
    // Q-178: sshd's own reading of its file for root, either way.
    let source = |also: &str| {
        format!(
            "vault:\n  unlock: passphrase\nusers:\n  - name: nick\nnetworks:\n  - network: \
             lan\n    role: provider\n  - network: wan\ndns:\n  upstream: [9.9.9.9, \
             149.112.112.112]\nssh:\n  reachable_from: [lan]\n  users:\n    - user: \
             nick\n      keys: [generate]\n{also}"
        )
    };
    let read = |expectations: &[atomos_config::expectations::Expectation], id: &str| {
        let claim = claim(expectations, id);
        let Check::CommandSucceeds { argv } = &claim.check else {
            panic!("{claim:?}");
        };
        (argv[2].clone(), claim.level)
    };
    let refused = claims_on(LAN_AND_WAN, &source(""));
    assert_eq!(
        read(&refused, "ssh:root_refused"),
        (
            "sshd -T -C user=root | grep -qx 'permitrootlogin no'".to_owned(),
            Level::Two
        )
    );
    assert!(
        !refused
            .iter()
            .any(|expectation| expectation.id == "ssh:root_by_key_only")
    );
    let rooted = claims_on(
        LAN_AND_WAN,
        &source("    - user: root\n      keys: [generate]\n"),
    );
    assert_eq!(
        read(&rooted, "ssh:root_by_key_only").0,
        "sshd -T -C user=root | grep -qx 'permitrootlogin without-password'"
    );
    assert!(
        !rooted
            .iter()
            .any(|expectation| expectation.id == "ssh:root_refused")
    );
    // Its key where root's home is, and let in by name.
    let generated = claim(&rooted, "ssh:generated_key/root");
    assert_eq!(
        generated.check,
        Check::FileContains {
            path: "/root/.ssh/authorized_keys".to_owned(),
            needle: "ssh-ed25519 ".to_owned(),
        }
    );
    assert!(
        rooted
            .iter()
            .any(|expectation| expectation.id == "ssh:allowed/root")
    );
    // And each generated key logs in from the first network SSH answers on,
    // asked by the prober with the private half the build kept (Q-159):
    // broken by the key's file set aside.
    for name in ["nick", "root"] {
        let logs_in = rooted
            .iter()
            .find(|expectation| expectation.id == format!("ssh:logs_in/{name}"))
            .expect("claimed");
        assert_eq!(
            logs_in.check,
            Check::LogsIn {
                network: "lan".to_owned(),
                account: name.to_owned(),
            }
        );
        assert_eq!(logs_in.level, Level::Four);
        let Breaker::Commands { breaks, mends } = &logs_in.breaker else {
            panic!("{logs_in:?}");
        };
        let home = if name == "root" {
            "/root".to_owned()
        } else {
            format!("/home/{name}")
        };
        assert_eq!(
            breaks,
            &format!("mv {home}/.ssh/authorized_keys {home}/.ssh/authorized_keys.broken")
        );
        assert!(
            mends.ends_with(&format!(" {home}/.ssh/authorized_keys")),
            "{mends}"
        );
    }
    // A key the configuration writes is the operator's, which no test holds.
    let declared = claims_on(
        LAN_AND_WAN,
        &source("").replace(
            "keys: [generate]",
            "keys:\n        - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse nick@desk",
        ),
    );
    assert!(
        !declared
            .iter()
            .any(|expectation| expectation.id.starts_with("ssh:logs_in/"))
    );
}

#[test]
fn a_chosen_authentication_method_refuses_the_others() {
    // Writing one down is a statement that somebody found out what the
    // provider insists on -- so what is claimed is that the rest are refused.
    for (chosen, expected) in [
        ("pap", "wan\nno\nyes\nyes"),
        ("chap", "wan\nyes\nno\nyes"),
        ("ms_chap_v2", "wan\nyes\nyes\nno"),
    ] {
        let claims = claims_on(
            "networks:\n  - name: wan\n    internet: none\n",
            &format!(
                "networks:\n  - network: wan\n    pppoe:\n      username: ISP-user\n      \
                 password: vault:isp\n      authentication: {chosen}\nvault:\n  unlock: \
                 passphrase\n"
            ),
        );
        let claim = claims
            .iter()
            .find(|claim| claim.id == "networks:pppoe_authentication/wan")
            .expect("derived");
        assert_eq!(
            claim.origin.line,
            Some(6),
            "a declared method points at the line it was written on"
        );
        assert!(
            decides(&claim.check, "nmcli", expected),
            "for {chosen}: {:?}",
            claim.check
        );
        assert!(
            !decides(&claim.check, "nmcli", "wan"),
            "for {chosen}: negotiating is not choosing"
        );
    }
}

/// The check a claim makes, by its id.
/// Where `claim` is said: its file -- empty for the machine's own -- its
/// field and its line.
fn where_said(claim: &atomos_config::expectations::Expectation) -> (String, &str, Option<u64>) {
    (
        claim.origin.file(),
        claim.origin.field.as_str(),
        claim.origin.line,
    )
}

#[test]
fn ssh_behind_somebody_else_s_router_is_claimed_from_the_subnet_alone() {
    // Q-330: on a network the internet is behind and does not reach into,
    // an inward service is accepted from its own IPv4 subnet and its link's
    // IPv6 neighbours -- and from no source beyond them.
    // The machine on `home`, `attachment` what is its own there.
    let source = |attachment: &str| {
        format!(
            "networks:\n  - network: home\n{attachment}users:\n  - name: nick\nssh:\n  \
             reachable_from: [home]\n  users:\n    - user: nick\n      keys:\n        - \
             ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIexample nick@host\n"
        )
    };
    let outbound = "networks:\n  - name: home\n    internet: outbound\n";
    let ranged = claims_on(
        &format!("{outbound}    range: 192.168.1.0/24\n"),
        &source(""),
    );
    let nft = vec!["nft".to_owned(), "list".to_owned(), "ruleset".to_owned()];
    for (id, needle) in [
        (
            "firewall:within/home/tcp/22",
            "iifname \"home\" ip saddr 192.168.1.0/24 tcp dport 22 ",
        ),
        (
            "firewall:within_link/home/tcp/22",
            "iifname \"home\" ip6 saddr fe80::/10 tcp dport 22 ",
        ),
    ] {
        let within = claim(&ranged, id);
        assert_eq!(
            within.check,
            Check::CommandOutputContains {
                argv: nft.clone(),
                needle: needle.to_owned(),
            }
        );
        assert_eq!(within.level, Level::Two);
        assert_eq!(
            where_said(within),
            (
                "atomos.project.yaml: ".to_owned(),
                "networks.range",
                Some(4)
            )
        );
        let Breaker::Commands { breaks, .. } = &within.breaker else {
            panic!("{id} broken by a command");
        };
        assert!(breaks.contains("nft flush ruleset"), "{breaks}");
    }
    let beyond = claim(&ranged, "firewall:not_beyond/home/tcp/22");
    let everywhere = "iifname \"home\" tcp dport 22 update @";
    assert_eq!(
        beyond.check,
        Check::CommandOutputExcludes {
            argv: nft.clone(),
            needle: everywhere.to_owned(),
        }
    );
    assert_eq!(
        where_said(beyond),
        (
            "atomos.project.yaml: ".to_owned(),
            "networks.internet",
            Some(3)
        )
    );
    let Breaker::Commands { breaks, mends } = &beyond.breaker else {
        panic!("the absence broken by a command");
    };
    assert!(
        breaks.ends_with(&format!(
            "nft add rule inet atomos input {everywhere}broken '{{ ip saddr }}' accept"
        )),
        "{breaks}"
    );
    assert!(mends.contains("nft -f"), "{mends}");
    // A fixed address says its subnet with its prefix length.
    let fixed = claims_on(
        outbound,
        &source(
            "    address: 192.168.1.20/24\n    gateway: 192.168.1.1\ndns:\n  upstream: \
             [192.168.1.1, 9.9.9.9]\n",
        ),
    );
    let within = claim(&fixed, "firewall:within/home/tcp/22");
    assert_eq!(
        where_said(within),
        (String::new(), "networks.address", Some(3))
    );
    // Where the internet is not behind it, nothing is narrowed: the
    // interface is what an opening is accepted on.
    assert!(
        !claims_on(
            "networks:\n  - name: home\n    internet: none\n",
            &source("")
        )
        .iter()
        .any(|claim| claim.id.starts_with("firewall:within"))
    );
}

#[test]
fn sshd_answers_with_one_ed25519_host_key_where_the_machine_keeps_it() {
    // Q-128: Ed25519 alone; given by the keyring where the machine keeps it, made
    // at every boot where it has no pool to keep it on. Decided on what `sshd
    // -T` prints, every `hostkey` line of it.
    let machine = |rest: &str| {
        on(
            "networks:\n  - name: lan\n    internet: none\n",
            &format!(
                "networks:\n  - network: lan\nusers:\n  - name: ada\nssh:\n  reachable_from: \
                 [lan]\n  users:\n    - user: ada\n      keys:\n        - ssh-ed25519 \
                 AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse ada@laptop\n{rest}"
            ),
        )
        .unwrap_or_else(|error| panic!("accepted:\n{}", atomos_journal::said(&error)))
    };
    let made = "/etc/ssh/ssh_host_ed25519_key";
    let given = "/run/credentials/ssh.service/ssh_host_ed25519_key";
    for (machine, answered_with, other) in [
        (machine(""), made, given),
        (
            machine(
                "target: vm\npools:\n  - name: data\n    disks: 1\n    \
                 mirrored: false\n    capacity: 1GiB\n    datasets:\n      - name: home\n        path: /srv/home\n\
                 vault:\n  unlock: hypervisor\n",
            ),
            given,
            made,
        ),
    ] {
        let expectations = derive(&machine);
        let ed25519 = check_of(&expectations, "ssh:host_key_ed25519");
        assert!(decides(
            &ed25519,
            "sshd",
            &format!("port 22\nhostkey {answered_with}")
        ));
        assert!(!decides(&ed25519, "sshd", &format!("hostkey {other}")));
        assert!(!decides(
            &ed25519,
            "sshd",
            &format!("hostkey {answered_with}\nhostkey /etc/ssh/ssh_host_rsa_key")
        ));
        assert!(!decides(&ed25519, "sshd", "port 22"));
        assert_eq!(
            expectations
                .iter()
                .any(|claim| claim.id == "ssh:host_key_kept"),
            answered_with == given
        );
    }
}
