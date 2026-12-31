// SPDX-License-Identifier: Apache-2.0

//! The ssh block: who may log in, from where, and with which key.

use atomos_config::error::Location;
use atomos_config::expectations::{Breaker, Check, Level, Stopped, derive};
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

/// Verifies: REQ-SEC-15. Technique: partition. Oracle: specification.
#[test]
fn a_security_key_is_claimed_accepted_and_only_when_touched() {
    let source = indoc! {"
        vault:
          unlock: passphrase
        users:
          - name: nick
            service: false
          - name: ada
            service: false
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
    // Both claims of sshd's reading for an account are broken by the
    // configuration set aside -- but for where it reads OpenSSH's directory
    // and its host key, so that sshd still reads one, and the claim fails
    // for want of its own line.
    for id in [
        "ssh:security_key/nick",
        "ssh:allowed/nick",
        "ssh:allowed/ada",
    ] {
        let claim = expectations
            .iter()
            .find(|expectation| expectation.id == id)
            .expect("the claim");
        let Breaker::Commands { breaks, mends } = &claim.breaker else {
            panic!("a breaker of commands: {:?}", claim.breaker);
        };
        assert_eq!(
            breaks,
            "mv /etc/ssh/sshd_config /run/atomos-broken-sshd.conf && grep -E \
             '^(Include|HostKey|HostKeyAgent) ' /run/atomos-broken-sshd.conf > \
             /etc/ssh/sshd_config",
            "{id}"
        );
        assert_eq!(
            mends, "mv /run/atomos-broken-sshd.conf /etc/ssh/sshd_config",
            "{id}"
        );
    }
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
            service: false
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
            "vault:\n  unlock: passphrase\nusers:\n  - name: nick\n    service: false\nnetworks:\n  - network: \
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
    // Its key in root's file for it, as every account's, and let in by name.
    let generated = claim(&rooted, "ssh:generated_key/root");
    assert_eq!(
        generated.check,
        Check::FileContains {
            path: "/etc/atomos/ssh/root".to_owned(),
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
        assert_eq!(
            breaks,
            &format!("mv /etc/atomos/ssh/{name} /etc/atomos/ssh/{name}.broken")
        );
        assert!(
            mends.ends_with(&format!(" /etc/atomos/ssh/{name}")),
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

/// The check a claim makes, by its id.
/// Where `claim` is said: its file -- empty for the machine's own -- its
/// field and its line.
fn where_said(claim: &atomos_config::expectations::Expectation) -> (String, &str, Option<u64>) {
    (
        claim.origin.file(),
        claim.origin.field(),
        claim.origin.line(),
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
            "networks:\n  - network: home\n{attachment}users:\n  - name: nick\n    service: false\nssh:\n  \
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
        // atomos's table taken away, and no other: a cluster member's k3s
        // keeps its own.
        assert!(
            breaks.ends_with(" && nft delete table inet atomos"),
            "{breaks}"
        );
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
             [192.168.1.1, 9.9.9.9]\n  tls_name: none\n",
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
fn ssh_on_a_way_out_a_route_leads_to_is_claimed_from_the_ipv4_subnet_alone() {
    // A-6 within F06: IPv6 is never on a network a route of the machine's
    // leads to, so an inward service there is claimed accepted from its
    // IPv4 subnet, and over IPv6 from nobody.
    let project = "domain: home.arpa\nnetworks:\n  - name: home\n    internet: outbound\n    \
                   range: 192.168.1.0/24\n  - name: private\n    vlan: 20\n    range: \
                   192.168.10.0/24\n    dhcp: 192.168.10.100-192.168.10.200\n";
    let machine = "vault:\n  unlock: passphrase\nnetworks:\n  - network: home\n  - network: \
                   private\n    role: provider\nusers:\n  - name: person\n    service: false\nssh:\n  \
                   reachable_from: [home]\n  users:\n    - user: person\n      keys:\n        - \
                   ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIexample person@host\ndns:\n  upstream: \
                   [9.9.9.9, 149.112.112.112]\nfirewall:\n  routes:\n    - from: private\n      \
                   to: home\n";
    let claims = claims_on(project, machine);
    let within: Vec<&str> = claims
        .iter()
        .map(|claim| claim.id.as_str())
        .filter(|id| id.starts_with("firewall:within"))
        .collect();
    assert_eq!(within, ["firewall:within/home/tcp/22"]);
}

/// A machine of `lan` that lets `ada` in by SSH, with `rest` after it.
fn letting_ada_in(rest: &str) -> atomos_config::schema::Config {
    on(
        "networks:\n  - name: lan\n    internet: none\n",
        &format!(
            "networks:\n  - network: lan\nusers:\n  - name: ada\n    service: false\nssh:\n  reachable_from: \
             [lan]\n  users:\n    - user: ada\n      keys:\n        - ssh-ed25519 \
             AAAAC3NzaC1lZDI1NTE5AAAAIExampleKeyDoNotUse ada@laptop\n{rest}"
        ),
    )
    .unwrap_or_else(|error| panic!("accepted:\n{}", atomos_error::said(&error)))
}

/// What a machine with a pool and a vault its hypervisor opens is given, after
/// the SSH block: one that keeps its host key.
const KEEPING: &str = "target: vm\npools:\n  - name: data\n    disks: 1\n    \
                       capacity: 1GiB\n    datasets:\n      - name: home\n        \
                       path: /srv/home\nvault:\n  unlock: hypervisor\n";

#[test]
fn a_machine_with_ssh_and_a_pool_needs_a_vault_for_its_host_key_and_one_without_none() {
    // Q-128: the pool's device vault keeps the key; a machine without a pool
    // seals it to its TPM and needs no vault for it (decision 0065).
    assert!(letting_ada_in(KEEPING).needs_a_vault_for_its_host_key());
    assert!(!letting_ada_in("").needs_a_vault_for_its_host_key());
}

#[test]
fn sshd_answers_with_one_ed25519_host_key_held_by_its_agent() {
    // Q-128: Ed25519 alone, named to sshd with the agent that holds it, on
    // every machine -- kept in the vault or sealed to the TPM. Decided on what `sshd -T`
    // prints, every `hostkey` line of it and its `hostkeyagent`.
    let key = "/run/atomos-ssh-host-key-agent/ssh_host_ed25519_key";
    let agent = "hostkeyagent /run/atomos-ssh-host-key-agent/socket";
    for machine in [letting_ada_in(""), letting_ada_in(KEEPING)] {
        let expectations = derive(&machine);
        let ed25519 = check_of(&expectations, "ssh:host_key_ed25519");
        assert!(decides(
            &ed25519,
            "sshd",
            &format!("port 22\nhostkey {key}\n{agent}")
        ));
        // Read from a file sshd holds, or no agent to ask.
        for wrong in [
            format!("hostkey /etc/ssh/ssh_host_ed25519_key\n{agent}"),
            format!("hostkey {key}"),
            format!("hostkey {key}\nhostkey /etc/ssh/ssh_host_rsa_key\n{agent}"),
            "port 22".to_owned(),
        ] {
            assert!(!decides(&ed25519, "sshd", &wrong), "{wrong}");
        }
    }
}

#[test]
fn a_kept_key_is_the_agent_s_credential_and_nothing_is_left_where_it_was_made() {
    // Where the machine keeps its key the keyring gives it to the agent, and
    // the place under /run a start makes it in holds none; where it does
    // not, there is nothing to claim.
    let kept = derive(&letting_ada_in(KEEPING));
    let Check::CommandSucceeds { argv } = check_of(&kept, "ssh:host_key_kept") else {
        panic!("a yes or no");
    };
    assert!(
        argv[2].starts_with(
            "test -s /run/credentials/atomos-ssh-host-key-agent.service/ssh_host_ed25519_key && "
        ),
        "{argv:?}"
    );
    assert!(
        argv[2].ends_with("set -- /run/atomos-ssh-host-key/ssh_host_*_key && test ! -e \"$1\""),
        "{argv:?}"
    );
    assert!(
        !derive(&letting_ada_in(""))
            .iter()
            .any(|claim| claim.id == "ssh:host_key_kept")
    );
}

#[test]
fn a_sealed_key_is_on_the_esp_and_this_boot_s_key_is_the_tpm_s() {
    // Where no vault keeps the key it is sealed to the TPM and kept on the
    // ESP; where the vault keeps it, there is nothing sealed to claim.
    let claims = derive(&letting_ada_in(""));
    let claim = claims
        .iter()
        .find(|claim| claim.id == "ssh:host_key_sealed")
        .expect("claimed");
    assert_eq!(claim.level, Level::Three);
    let Breaker::Commands { breaks, mends } = &claim.breaker else {
        panic!("a breaker of commands: {:?}", claim.breaker);
    };
    assert_eq!(
        (breaks.as_str(), mends.as_str()),
        (
            "mv /efi/EFI/ATOMOS/ssh/host.tpm /efi/EFI/ATOMOS/ssh/host.tpm.aside",
            "mv /efi/EFI/ATOMOS/ssh/host.tpm.aside /efi/EFI/ATOMOS/ssh/host.tpm"
        )
    );
    assert!(
        !derive(&letting_ada_in(KEEPING))
            .iter()
            .any(|claim| claim.id == "ssh:host_key_sealed")
    );

    // Decided on an ESP of the test's own, by stand-ins for whether it is
    // mounted and how each unit ended.
    let temporary = tempfile::Builder::new()
        .prefix("atomos-ssh-sealed-")
        .tempdir()
        .expect("a directory of the test's own");
    let at = temporary.path();
    let decided = |esp: (bool, bool), opening: (bool, bool), sealed: bool| {
        let (mounted, kept) = esp;
        // Whether a sealed key was there as the machine booted -- the
        // opening unit's condition -- and whether it opened.
        let (there, opened) = opening;
        let directory = at.join("esp");
        std::fs::create_dir_all(directory.join("ssh")).expect("made");
        let file = directory.join("ssh/host.tpm");
        if kept {
            std::fs::write(&file, b"a sealed key").expect("written");
        } else if file.exists() {
            std::fs::remove_file(&file).expect("removed");
        }
        let systemctl = format!(
            "case \"$1 $2 $3\" in\n\
             'is-active -q atomos-ssh-host-key-open.service') exit {};;\n\
             'is-active -q atomos-ssh-host-key-seal.service') exit {};;\n\
             'show -P ConditionResult') echo {};;\n\
             'show -P Result') echo \"failed-$4\";;\n\
             esac",
            u8::from(!opened),
            u8::from(!sealed),
            if there { "yes" } else { "no" }
        );
        let mountpoint = format!("exit {}", u8::from(!mounted));
        left_to_make(at, !there);
        decided_by_the_esp(
            &check_of(&claims, "ssh:host_key_sealed"),
            &directory,
            at,
            &[("systemctl", &systemctl), ("mountpoint", &mountpoint)],
        )
    };
    // Opened at this boot; or the first boot, nothing there to open, its
    // key made and sealed.
    assert_eq!(
        decided((true, true), (true, true), false),
        (true, String::new())
    );
    assert_eq!(
        decided((true, true), (false, false), true),
        (true, String::new())
    );
    // A sealed key there that did not open: kept, no key made in its place
    // and none sealed over it -- the start offers no SSH, and the claim says
    // so (roadmap M4.278).
    let (holds, said) = decided((true, true), (true, false), false);
    assert!(!holds);
    assert_eq!(
        said.trim(),
        "the host key is not the one the TPM keeps: the key sealed before did not open \
         (failed-atomos-ssh-host-key-open.service), and is kept: no key is made in its place, \
         and this start offers no SSH;"
    );
    // The first boot's key not sealed: a TPM that refused it, or none --
    // and so not served.
    let (holds, said) = decided((true, false), (false, false), false);
    assert!(!holds);
    assert!(
        said.ends_with(
            "the first key this machine made was not sealed \
             (failed-atomos-ssh-host-key-seal.service), and is not served;\n"
        ),
        "{said}"
    );
    let (holds, said) = decided((false, false), (true, true), false);
    assert!(!holds);
    assert_eq!(
        said.trim(),
        format!(
            "the host key is not the one the TPM keeps: no ESP is mounted at /efi; no host key \
             is sealed at {}/ssh/host.tpm;",
            at.join("esp").display()
        )
    );
}

#[test]
fn putting_a_sealed_key_on_the_esp_is_claimed_refused_where_nothing_was_sealed() {
    // systemd 257 may count a command of a unit with `PrivatePIDs=yes` done
    // while it still runs (roadmap M24.79): the sealing counted done before
    // it wrote. What puts its credential on the ESP is asked as it would
    // then be asked, in a unit whose `/run` holds nothing, and refuses with
    // why; the ESP and /etc/ssh are read-only to it, so the claim changes
    // nothing even where it would act. Where the program is no longer the
    // one that proves its precondition, the claim fails.
    let claims = derive(&letting_ada_in(""));
    let claim = claims
        .iter()
        .find(|claim| claim.id == "ssh:host_key_sealing_proven")
        .expect("claimed");
    assert_eq!(claim.level, Level::Three);
    assert_eq!(
        claim.check,
        Check::CommandRefused {
            argv: [
                "systemd-run",
                "--quiet",
                "--wait",
                "--pipe",
                "--collect",
                "--property=TemporaryFileSystem=/run",
                "--property=ReadOnlyPaths=-/efi",
                "/usr/lib/atomos/atomos-init",
                "keep-the-sealed-host-key",
            ]
            .map(str::to_owned)
            .to_vec(),
            needle: "the sealing left no credential at /run/atomos-ssh-host-key-seal/host.tpm"
                .to_owned(),
        }
    );
    assert_eq!(
        atomos_config::expectations::SSH_HOST_KEY_SEALED_NOW,
        "/run/atomos-ssh-host-key-seal/host.tpm"
    );
    let Breaker::Commands { breaks, mends } = &claim.breaker else {
        panic!("a breaker of commands: {:?}", claim.breaker);
    };
    assert_eq!(
        (breaks.as_str(), mends.as_str()),
        (
            "mount --bind /usr/bin/true /usr/lib/atomos/atomos-init",
            "umount /usr/lib/atomos/atomos-init"
        )
    );
    // And as a start leaves it where PID 1 handed the sealed key on: what
    // was there stands in /run alone, and the program refuses before it
    // looks for anything sealed (roadmap M4.278).
    let handed = claims
        .iter()
        .find(|claim| claim.id == "ssh:host_key_handed_kept")
        .expect("claimed");
    assert_eq!(handed.level, Level::Three);
    assert_eq!(handed.breaker, claim.breaker);
    assert_eq!(
        handed.check,
        Check::CommandRefused {
            argv: [
                "systemd-run",
                "--quiet",
                "--wait",
                "--pipe",
                "--collect",
                "--property=TemporaryFileSystem=/run",
                "--property=ReadOnlyPaths=-/efi",
                "--property=BindReadOnlyPaths=/dev/null:/run/atomos-init/ssh-host-key.tpm",
                "/usr/lib/atomos/atomos-init",
                "keep-the-sealed-host-key",
            ]
            .map(str::to_owned)
            .to_vec(),
            needle: "PID 1 handed the sealed key on at this start \
                     (/run/atomos-init/ssh-host-key.tpm)"
                .to_owned(),
        }
    );
    // Only where the key is sealed to the TPM: where the vault keeps it,
    // nothing is sealed, and nothing to claim.
    for id in ["ssh:host_key_sealing_proven", "ssh:host_key_handed_kept"] {
        assert!(
            !derive(&letting_ada_in(KEEPING))
                .iter()
                .any(|claim| claim.id == id),
            "{id}"
        );
    }
}

#[test]
fn a_sealed_key_pid_1_refused_is_said_as_another_key_with_why() {
    // PID 1 hands the sealed key on only where it is sealed as atomos seals
    // it (atomos_init::sealed_key), and leaves why it refused one where it
    // did, and that a key is to be made where it found none and the
    // installation's mark: the key was there,
    // nothing opened it, and a key made at this boot was sealed -- which a
    // first boot also looks like, but for those lines. The identity
    // changed, and the claim says why.
    assert_eq!(
        atomos_config::expectations::SSH_HOST_KEY_HANDED,
        "/run/atomos-init/ssh-host-key.tpm"
    );
    assert_eq!(
        atomos_config::expectations::SSH_HOST_KEY_REFUSED,
        "/run/atomos-init/ssh-host-key-refused"
    );
    assert_eq!(
        atomos_config::expectations::SSH_HOST_KEY_TO_MAKE,
        "/run/atomos-init/ssh-host-key-to-make"
    );
    let claims = derive(&letting_ada_in(""));
    let temporary = tempfile::Builder::new()
        .prefix("atomos-ssh-refused-")
        .tempdir()
        .expect("a directory of the test's own");
    let at = temporary.path();
    let directory = at.join("esp");
    std::fs::create_dir_all(directory.join("ssh")).expect("made");
    std::fs::write(directory.join("ssh/host.tpm"), b"a planted key").expect("written");
    // The opening unit's condition unmet, as nothing was handed on; the key
    // made at this boot sealed.
    let systemctl = "case \"$1 $2 $3\" in\n\
                     'is-active -q atomos-ssh-host-key-open.service') exit 3;;\n\
                     'is-active -q atomos-ssh-host-key-seal.service') exit 0;;\n\
                     'show -P ConditionResult') echo no;;\n\
                     esac";
    let decided = || {
        decided_by_the_esp(
            &check_of(&claims, "ssh:host_key_sealed"),
            &directory,
            at,
            &[("systemctl", systemctl), ("mountpoint", "exit 0")],
        )
    };
    // Where PID 1 found nothing on the ESP and the installation's mark, and
    // said so, the installation's first start.
    left_to_make(at, true);
    assert_eq!(decided(), (true, String::new()));
    // Where it said nothing of the key -- none handed on, none refused,
    // none to make: a key gone from the ESP -- no key is made, and the
    // claim says so.
    left_to_make(at, false);
    let (holds, said) = decided();
    assert!(!holds);
    assert_eq!(
        said.trim(),
        "the host key is not the one the TPM keeps: atomos-init neither handed the sealed key \
         on, nor refused it, nor found the installation's mark that one is to be made (its console \
         line says why), so no key is made, and this start offers no SSH;"
    );
    let run = at.join("run");
    std::fs::write(
        run.join("ssh-host-key-refused"),
        "it is sealed with systemd's null key, which anyone may seal with\n",
    )
    .expect("written");
    let (holds, said) = decided();
    assert!(!holds);
    assert_eq!(
        said.trim(),
        "the host key is not the one the TPM keeps: the key sealed before was refused before it \
         was opened, as it is sealed with systemd's null key, which anyone may seal with, and is \
         kept: no key is made in its place, and this start offers no SSH;"
    );
}

#[test]
fn the_moment_that_opens_a_sealed_key_is_over_by_the_time_the_claims_are_asked() {
    // Decision 0065's barrier, with the first unit that opens a sealed
    // secret: systemd's manager took it -- the halt and the order before the
    // network, as it says of the unit -- systemd measured `sysinit` into
    // PCR 11, past the value the policy signed, and PCR 12 is noughts. Only
    // where the TPM keeps the key.
    let claims = derive(&letting_ada_in(""));
    let claim = claims
        .iter()
        .find(|claim| claim.id == "ssh:sealed_moment_closed")
        .expect("claimed");
    assert_eq!(claim.level, Level::Three);
    let Breaker::Commands { breaks, mends } = &claim.breaker else {
        panic!("a breaker of commands: {:?}", claim.breaker);
    };
    assert_eq!(
        (breaks.as_str(), mends.as_str()),
        (
            "mkdir -p '/run/systemd/system/systemd-pcrphase-sysinit.service.d' && printf %s \
             '[Unit]\nFailureAction=none\n' > \
             '/run/systemd/system/systemd-pcrphase-sysinit.service.d/atomos-broken.conf' && \
             systemctl daemon-reload",
            "rm '/run/systemd/system/systemd-pcrphase-sysinit.service.d/atomos-broken.conf' && \
             systemctl daemon-reload"
        )
    );
    assert!(
        !derive(&letting_ada_in(KEEPING))
            .iter()
            .any(|claim| claim.id == "ssh:sealed_moment_closed")
    );

    // Decided on a record and a PCR of the test's own.
    let temporary = tempfile::Builder::new()
        .prefix("atomos-ssh-barrier-")
        .tempdir()
        .expect("a directory of the test's own");
    let check = check_of(&claims, "ssh:sealed_moment_closed");
    let held = ("halt", "basic.target network-pre.target shutdown.target");
    let decided = |record: Option<&str>, value: Option<&str>| {
        decided_by_the_record(&check, temporary.path(), held, (record, value))
    };
    let sysinit = "\u{1e}{\"pcr\":11,\"content_type\":\"systemd\",\"content\":{\"eventType\":\"phase\",\"string\":\"sysinit\"}}\n";
    let noughts = format!("{}\n", "0".repeat(64));
    assert_eq!(
        decided(Some(sysinit), Some(&noughts)),
        (true, String::new())
    );
    assert_eq!(
        decided(
            Some("\u{1e}{\"string\":\"enter-initrd\"}\n"),
            Some(&noughts)
        ),
        (
            false,
            "the moment that opens sealed secrets is not over: PCR 11 was not measured on past \
             the signed policy (systemd-pcrphase-sysinit.service: \
             failed-systemd-pcrphase-sysinit.service), so what is sealed to it still opens;"
                .to_owned()
        )
    );
    let measured_twelve = format!("{}1\n", "0".repeat(63));
    assert_eq!(
        decided(Some(sysinit), Some(&measured_twelve)),
        (
            false,
            format!(
                "the moment that opens sealed secrets is not over: PCR 12 holds {}, not \
                 noughts;",
                measured_twelve.trim()
            )
        )
    );
    // Each reason said, none in place of another.
    let (holds, said) = decided(None, None);
    assert!(!holds);
    assert!(said.contains("PCR 11 was not measured"), "{said}");
    assert!(
        said.ends_with("PCR 12 holds nothing readable, not noughts;"),
        "{said}"
    );
}

#[test]
fn a_barrier_systemd_did_not_take_as_written_fails_the_claim_and_says_each_reason() {
    // What the image wrote, as systemd's manager says it took it: a later
    // drop-in that takes the halt back, or nothing ordering the barrier
    // before the network, fails the claim -- and beside another reason, both
    // are said.
    let claims = derive(&letting_ada_in(""));
    let check = check_of(&claims, "ssh:sealed_moment_closed");
    let temporary = tempfile::Builder::new()
        .prefix("atomos-ssh-barrier-")
        .tempdir()
        .expect("a directory of the test's own");
    let held = ("halt", "basic.target network-pre.target shutdown.target");
    let sysinit = "\u{1e}{\"pcr\":11,\"content_type\":\"systemd\",\"content\":{\"eventType\":\"phase\",\"string\":\"sysinit\"}}\n";
    let noughts = format!("{}\n", "0".repeat(64));
    let (holds, said) = decided_by_the_record(
        &check,
        temporary.path(),
        ("none", held.1),
        (None, Some(&noughts)),
    );
    assert!(!holds);
    assert!(
        said.contains("(FailureAction=none);") && said.contains("PCR 11 was not measured"),
        "{said}"
    );
    // A barrier systemd did not take as the image wrote it: a later drop-in
    // took the halt back, or nothing orders it before the network.
    for (manager, reason) in [
        (
            ("none", held.1),
            "systemd-pcrphase-sysinit.service does not stop the machine where it fails \
             (FailureAction=none);",
        ),
        (
            ("halt", "basic.target shutdown.target"),
            "systemd-pcrphase-sysinit.service is not ordered before network-pre.target;",
        ),
        (
            ("reboot", held.1),
            "systemd-pcrphase-sysinit.service starts the machine again where it fails, and the \
             version is not on trial;",
        ),
    ] {
        assert_eq!(
            decided_by_the_record(
                &check,
                temporary.path(),
                manager,
                (Some(sysinit), Some(&noughts))
            ),
            (
                false,
                format!("the moment that opens sealed secrets is not over: {reason}")
            )
        );
    }
}

#[test]
fn on_trial_the_barrier_that_starts_the_machine_again_holds_the_claim() {
    // Requirement: decision 0067 -- on a counted boot the barrier starts
    // the machine again rather than stop it, by the drop-in the trial's
    // generator laid; elsewhere a restart is a barrier not taken. Technique:
    // state transition, the drop-in laid and not. Oracle: the claim's
    // answer with systemd's word stood in for.
    let claims = derive(&letting_ada_in(""));
    let check = check_of(&claims, "ssh:sealed_moment_closed");
    let temporary = tempfile::Builder::new()
        .prefix("atomos-ssh-barrier-")
        .tempdir()
        .expect("a directory of the test's own");
    let laid = temporary
        .path()
        .join("generator/systemd-pcrphase-sysinit.service.d");
    std::fs::create_dir_all(&laid).expect("made");
    std::fs::write(
        laid.join(atomos_config::schema::update::ON_TRIAL_NAMED),
        "[Unit]\nFailureAction=reboot\n",
    )
    .expect("written");
    let sysinit = "\u{1e}{\"pcr\":11,\"content_type\":\"systemd\",\"content\":{\"eventType\":\"phase\",\"string\":\"sysinit\"}}\n";
    let noughts = format!("{}\n", "0".repeat(64));
    assert_eq!(
        decided_by_the_record(
            &check,
            temporary.path(),
            ("reboot", "basic.target network-pre.target shutdown.target"),
            (Some(sysinit), Some(&noughts))
        ),
        (true, String::new())
    );
}

/// What the claim that the sealed moment is over decides, and says, under
/// `at`: systemd's manager saying of the barrier the `FailureAction` and the
/// units after it of `manager`, systemd's record of its measurements holding
/// `record` and PCR 12 `value` -- each of the two absent where none -- and
/// `systemctl` a stand-in saying it, and how a unit ended.
fn decided_by_the_record(
    check: &Check,
    at: &std::path::Path,
    (action, before): (&str, &str),
    measured: (Option<&str>, Option<&str>),
) -> (bool, String) {
    decided_by_the_record_after(check, at, (action, before, ""), measured)
}

/// [`decided_by_the_record`], systemd's manager saying of the barrier the
/// units before it as well: the third of `manager`.
pub(super) fn decided_by_the_record_after(
    check: &Check,
    at: &std::path::Path,
    manager: (&str, &str, &str),
    (record, value): (Option<&str>, Option<&str>),
) -> (bool, String) {
    let Check::CommandSucceeds { argv } = check else {
        panic!("a yes or no: {check:?}");
    };
    let measured = at.join("tpm2-measure.log");
    let pcr = at.join("12");
    let bin = at.join("bin");
    std::fs::create_dir_all(&bin).expect("made");
    atomos_testkit::executable::write(
        bin.join("systemctl"),
        "#!/bin/sh\ncase \"$3\" in\nFailureAction) echo \"$ACTION\";;\n\
         Before) echo \"$BEFORE\";;\nAfter) echo \"$AFTER\";;\n*) echo \"failed-$4\";;\nesac\n",
        0o755,
    );
    for (file, content) in [(&measured, record), (&pcr, value)] {
        match content {
            Some(content) => std::fs::write(file, content).expect("written"),
            None => {
                let _ = std::fs::remove_file(file);
            }
        }
    }
    let script = argv[2]
        .replace(
            "/run/systemd/generator",
            &at.join("generator").display().to_string(),
        )
        .replace(
            "/run/log/systemd/tpm2-measure.log",
            &measured.display().to_string(),
        )
        .replace(
            "/sys/class/tpm/tpm0/pcr-sha256/12",
            &pcr.display().to_string(),
        );
    let ran = atomos_testkit::run::command(&argv[0])
        .arg(&argv[1])
        .arg(script)
        .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
        .env("ACTION", manager.0)
        .env("BEFORE", manager.1)
        .env("AFTER", manager.2)
        .output()
        .expect("sh runs");
    (
        ran.status.success(),
        String::from_utf8_lossy(&ran.stdout).trim().to_owned(),
    )
}

/// PID 1's word under `at` that the ESP kept no sealed host key and the
/// installation's mark as the machine booted -- its first start -- left
/// where `found`, and taken away where not.
fn left_to_make(at: &std::path::Path, found: bool) {
    let run = at.join("run");
    std::fs::create_dir_all(&run).expect("made");
    let none = run.join("ssh-host-key-to-make");
    if found {
        std::fs::write(
            &none,
            "the ESP keeps no sealed SSH host key, and the installation's mark says one is to be \
             made\n",
        )
        .expect("written");
    } else if none.exists() {
        std::fs::remove_file(&none).expect("removed");
    }
}

/// What the claim of a sealed host key decides, and says, with its ESP's
/// directory at `directory` and each of `tools` a stand-in under `at`
/// running its shell body -- PID 1's files under `at/run`.
fn decided_by_the_esp(
    check: &Check,
    directory: &std::path::Path,
    at: &std::path::Path,
    tools: &[(&str, &str)],
) -> (bool, String) {
    let Check::CommandSucceeds { argv } = check else {
        panic!("a yes or no: {check:?}");
    };
    let bin = at.join("bin");
    std::fs::create_dir_all(&bin).expect("made");
    for (tool, body) in tools {
        atomos_testkit::executable::write(bin.join(tool), format!("#!/bin/sh\n{body}\n"), 0o755);
    }
    let script = argv[2]
        .replace("/efi/EFI/ATOMOS", &directory.display().to_string())
        .replace("/run/atomos-init", &at.join("run").display().to_string());
    let ran = atomos_testkit::run::command(&argv[0])
        .arg(&argv[1])
        .arg(script)
        .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
        .output()
        .expect("sh runs");
    (
        ran.status.success(),
        String::from_utf8_lossy(&ran.stdout).into_owned(),
    )
}

/// What a claim about the host key decides, and says, on a machine laid
/// out under `at` -- the agent's directory `at/agent`, sshd's credential
/// directory `at/credentials` -- where each of `tools` is a stand-in running
/// its shell body: `busctl`, `ssh-add`, `ssh-keyscan`.
fn decided_under(check: &Check, at: &std::path::Path, tools: &[(&str, &str)]) -> (bool, String) {
    let Check::CommandSucceeds { argv } = check else {
        panic!("a yes or no: {check:?}");
    };
    let bin = at.join("bin");
    std::fs::create_dir_all(&bin).expect("made");
    for (tool, body) in tools {
        atomos_testkit::executable::write(bin.join(tool), format!("#!/bin/sh\n{body}\n"), 0o755);
    }
    let script = argv[2]
        .replace(
            "/run/atomos-ssh-host-key-agent",
            &at.join("agent").display().to_string(),
        )
        .replace(
            "/run/credentials/ssh.service",
            &at.join("credentials").display().to_string(),
        );
    let ran = atomos_testkit::run::command(&argv[0])
        .arg(&argv[1])
        .arg(script)
        .env("PATH", format!("{}:/usr/bin:/bin", bin.display()))
        .output()
        .expect("sh runs");
    (
        ran.status.success(),
        String::from_utf8_lossy(&ran.stdout).into_owned(),
    )
}

/// The key the stand-ins say the agent holds and a client is shown.
const HELD: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHeld";

/// [`decided_under`] for `claim` of `machine`, in a directory of the case's
/// own, laid out as a machine whose agent answers -- its public half beside
/// the name sshd is told -- and then as `prepare` changes it.
fn case(
    machine: &atomos_config::schema::Config,
    claim: &str,
    prepare: &dyn Fn(&std::path::Path),
    tools: &[(&str, &str)],
) -> (bool, String) {
    let check = check_of(&derive(machine), claim);
    let temporary = tempfile::Builder::new()
        .prefix("atomos-claim-")
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a directory of the case's own");
    let at = temporary.path();
    std::fs::create_dir(at.join("agent")).expect("made");
    std::fs::write(
        at.join("agent/ssh_host_ed25519_key.pub"),
        format!("{HELD} root@kept\n"),
    )
    .expect("written");
    prepare(at);
    decided_under(&check, at, tools)
}

/// A layout left as [`case`] makes it.
fn nothing(_: &std::path::Path) {}

#[test]
fn sshd_signs_with_the_key_its_agent_holds_and_says_why_where_it_does_not() {
    // The agent holds the key sshd names, and a client is shown it -- which
    // takes sshd's signature by it. Each way that is not so is a failure
    // that says what was found.
    let holds = (
        "ssh-add",
        "printf '%s root@kept\\n' 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIHeld'",
    );
    let shown = (
        "ssh-keyscan",
        "printf '# 127.0.0.1:22 SSH-2.0-OpenSSH_10.0p2\\n127.0.0.1 ssh-ed25519 \
         AAAAC3NzaC1lZDI1NTE5AAAAIHeld\\n'",
    );
    let closed = (
        "ssh-keyscan",
        "echo '127.0.0.1: Connection closed by remote host' >&2; exit 1",
    );
    for machine in [letting_ada_in(""), letting_ada_in(KEEPING)] {
        let case = |prepare: &dyn Fn(&std::path::Path), tools: &[(&str, &str)]| {
            case(&machine, "ssh:host_key_agent", prepare, tools)
        };
        assert_eq!(case(&nothing, &[holds, shown]), (true, String::new()));

        // The agent stopped: its directory gone, nothing answers, and the
        // client is shown no key.
        let gone = |at: &std::path::Path| {
            std::fs::remove_dir_all(at.join("agent")).expect("taken away");
        };
        let no_agent = (
            "ssh-add",
            "echo 'Error connecting to agent: No such file or directory' >&2; exit 2",
        );
        let (held, said) = case(&gone, &[no_agent, closed]);
        assert!(!held);
        for words in [
            "a client was shown no host key",
            "Connection closed by remote host",
            "no public half",
            "answers: Error connecting to agent: No such file or directory",
        ] {
            assert!(said.contains(words), "{words:?}: {said}");
        }
        // The agent holding no key, or another than sshd names.
        let empty = ("ssh-add", "echo 'The agent has no identities.'; exit 1");
        let (held, said) = case(&nothing, &[empty, closed]);
        assert!(!held);
        assert!(
            said.contains("answers: The agent has no identities."),
            "{said}"
        );
        let other = (
            "ssh-add",
            "echo 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOther x'",
        );
        assert!(!case(&nothing, &[other, shown]).0);
        // A client shown another key than sshd names.
        let elsewhere = (
            "ssh-keyscan",
            "echo '127.0.0.1 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOther'",
        );
        assert!(!case(&nothing, &[holds, elsewhere]).0);
    }
}

/// A `busctl` stand-in that says each credential property of `ssh.service`
/// is an empty list, but for `given`, which holds one credential.
fn bus_saying(given: &str) -> String {
    format!(
        "test \"$1 $2 $3 $4\" = 'get-property org.freedesktop.systemd1 \
         /org/freedesktop/systemd1/unit/ssh_2eservice org.freedesktop.systemd1.Service' || exit 9\n\
         if test \"$5\" = '{given}'; then echo 'a(say) 1 \"secret\" 3 1 2 3'; \
         else echo 'a(ss) 0'; fi"
    )
}

#[test]
fn sshd_is_withheld_every_credential_and_says_which_it_was_given() {
    // No directive systemd took in gives ssh.service a credential, its
    // credential directory is empty, and no private half lies beside the
    // name sshd is told. Each way that is not so is said by its name, and
    // never by a credential's value.
    for machine in [letting_ada_in(""), letting_ada_in(KEEPING)] {
        let case = |prepare: &dyn Fn(&std::path::Path), bus: &str| {
            case(
                &machine,
                "ssh:host_key_withheld",
                prepare,
                &[("busctl", bus)],
            )
        };
        let silent = bus_saying("");
        assert_eq!(case(&nothing, &silent), (true, String::new()));
        // An empty credential directory is none.
        let empty = |at: &std::path::Path| {
            std::fs::create_dir(at.join("credentials")).expect("made");
        };
        assert_eq!(case(&empty, &silent), (true, String::new()));

        for property in [
            "LoadCredential",
            "LoadCredentialEncrypted",
            "SetCredential",
            "SetCredentialEncrypted",
            "ImportCredential",
            "ImportCredentialEx",
        ] {
            let (held, said) = case(&nothing, &bus_saying(property));
            assert!(!held, "{property}");
            assert!(
                said.contains(&format!("ssh.service is given credentials by {property};")),
                "{said}"
            );
            assert!(!said.contains("secret"), "a value was said: {said}");
        }
        // A manager that does not answer is not one that says nothing.
        let (held, said) = case(&nothing, "exit 1");
        assert!(!held);
        assert!(
            said.contains("ssh.service is given credentials by LoadCredential;"),
            "{said}"
        );

        // Anything at all in its credential directory, said by its name, and
        // a private half beside the name sshd is told -- every reason at once.
        let lying = |at: &std::path::Path| {
            std::fs::create_dir(at.join("credentials")).expect("made");
            std::fs::write(at.join("credentials/withheld"), "x").expect("written");
            std::fs::write(at.join("agent/ssh_host_ed25519_key"), "private").expect("written");
        };
        let (held, said) = case(&lying, &bus_saying("SetCredential"));
        assert!(!held);
        for words in [
            "sshd would hold a key:",
            "given credentials by SetCredential;",
            "ssh.service's credential directory holds withheld;",
            "a private key lies where sshd is told its host key;",
        ] {
            assert!(said.contains(words), "{words:?}: {said}");
        }
    }
}

#[test]
fn the_agent_s_claim_is_broken_by_stopping_it_and_sshd_left_running() {
    let expectations = derive(&letting_ada_in(""));
    let agent = claim(&expectations, "ssh:host_key_agent");
    assert_eq!(agent.level, Level::Three);
    // Stopped alone, sshd left running, and held stopped while it is
    // asked: nothing is started before it is started again.
    assert_eq!(
        agent.breaker,
        Breaker::Stopped(Stopped::units(["atomos-ssh-host-key-agent.service"]).alone())
    );
}

#[test]
fn the_withheld_claim_is_broken_by_giving_sshd_a_credential_until_the_boot_ends() {
    // A drop-in under /run, so that one a breaker left goes with the boot;
    // sshd started on it, and again without it.
    let expectations = derive(&letting_ada_in(""));
    let withheld = claim(&expectations, "ssh:host_key_withheld");
    assert_eq!(withheld.level, Level::Three);
    let Breaker::Commands { breaks, mends } = &withheld.breaker else {
        panic!("broken by a command");
    };
    let drop_in = "'/run/systemd/system/ssh.service.d/atomos-broken.conf'";
    assert_eq!(
        breaks,
        &format!(
            "mkdir -p '/run/systemd/system/ssh.service.d' && \
             printf %s '[Service]\nSetCredential=withheld:x\n' > {drop_in} && \
             systemctl daemon-reload && systemctl restart ssh.service"
        )
    );
    assert_eq!(
        mends,
        &format!("rm {drop_in} && systemctl daemon-reload && systemctl restart ssh.service")
    );
}

#[test]
fn the_host_key_s_maker_is_claimed_apart_and_shown_the_keep_socket_alone() {
    // sshd-keygen's two walls of its own, as systemd took them in -- which
    // it says of a unit that ran and ended as of one running: its own PID
    // namespace, and a /run of its own that shows nothing of the machine's
    // but the keyring's socket it hands the key to. Each broken by a
    // drop-in under /run that lifts it.
    let drop_in = "'/run/systemd/system/sshd-keygen.service.d/atomos-broken.conf'";
    let broken = |lines: &str| Breaker::Commands {
        breaks: format!(
            "mkdir -p '/run/systemd/system/sshd-keygen.service.d' && \
             printf %s '[Service]\n{lines}' > {drop_in} && systemctl daemon-reload"
        ),
        mends: format!("rm {drop_in} && systemctl daemon-reload"),
    };
    // What systemd's manager says over the bus of each of the three lists:
    // the type, the number of entries, each entry's fields.
    let keep = "a(ssbt) 1 \"/run/atomos-keyring/keep\" \"/run/atomos-keyring/keep\" false 16384";
    let said = |run: &str, binds: &str, read_only: &str| {
        format!(
            "test \"$2\" = org.freedesktop.systemd1 && test \"$3\" = \
             /org/freedesktop/systemd1/unit/sshd_2dkeygen_2eservice || exit 9\n\
             case \"$5\" in TemporaryFileSystem) echo '{run}' ;; BindPaths) echo '{binds}' ;; \
             BindReadOnlyPaths) echo '{read_only}' ;; *) exit 1 ;; esac"
        )
    };
    let none = "a(ssbt) 0";
    let own_run = "a(ss) 2 \"/run\" \"\" \"/dev/shm\" \"mode=1777\"";
    // The keep socket shown where the machine keeps its key, and nothing
    // where it does not.
    for (machine, kept) in [(letting_ada_in(""), false), (letting_ada_in(KEEPING), true)] {
        let expectations = derive(&machine);
        let apart = claim(&expectations, "ssh:host_key_made_apart");
        assert_eq!(apart.level, Level::Three);
        assert_eq!(
            apart.check,
            Check::CommandOutputContains {
                argv: [
                    "systemctl",
                    "show",
                    "--property=PrivatePIDs",
                    "sshd-keygen.service"
                ]
                .map(str::to_owned)
                .to_vec(),
                needle: "PrivatePIDs=yes".to_owned(),
            }
        );
        assert_eq!(apart.breaker, broken("PrivatePIDs=no\n"));
        let run = claim(&expectations, "ssh:host_key_maker_run");
        assert_eq!(run.level, Level::Three);
        assert_eq!(run.breaker, broken("TemporaryFileSystem=\n"));
        let decided = |busctl: &str| {
            case(
                &machine,
                "ssh:host_key_maker_run",
                &nothing,
                &[("busctl", busctl)],
            )
        };
        // Its own /run, the keep socket shown in it where the machine keeps
        // its key, nothing where it does not.
        let (held, unheld) = if kept { (keep, none) } else { (none, keep) };
        assert_eq!(decided(&said(own_run, none, held)), (true, String::new()));
        // The machine's /run, a tree of the machine's bound writable, a
        // socket beside the keyring's shown, the keep socket missing where
        // the key is kept -- the bind a reset took away (QEMU 2026-12-30) --
        // or shown where it is not: each said, with what systemd says of the
        // three.
        let shm = "a(ss) 1 \"/dev/shm\" \"mode=1777\"";
        let srv = "a(ssbt) 1 \"/srv\" \"/srv\" false 16384";
        let dbus = "a(ssbt) 1 \"/run/dbus\" \"/run/dbus\" false 16384";
        let beside = "a(ssbt) 2 \"/run/atomos-keyring/keep\" \"/run/atomos-keyring/keep\" \
                      false 16384 \"/run/systemd/private\" \"/run/systemd/private\" false 16384";
        for (run, binds, read_only) in [
            (shm, none, held),
            (own_run, srv, held),
            (own_run, none, dbus),
            (own_run, none, beside),
            (own_run, none, unheld),
        ] {
            let (held, told) = decided(&said(run, binds, read_only));
            assert!(!held, "{run} {binds} {read_only}");
            assert_eq!(
                told,
                format!(
                    "sshd-keygen.service's /run is not its manifest's: TemporaryFileSystem {run}; \
                     BindPaths {binds}; BindReadOnlyPaths {read_only}\n"
                )
            );
        }
    }
}

/// The authority's public half, and a key the project revoked: each a real
/// Ed25519 public key.
const AUTHORITY: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAILE4dtw96ltaO7nn+jhuuqRrzOYjYN6Ubyt7acsDA+l0";
const REVOKED: &str =
    "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOdiMRjTDPBWOZAP+b8PFBlwCcI94ghGc7M9oiBsTLKp";

/// A machine as its build binds the project's SSH host authority (decision
/// 0268): the authority, where `trusting`; a certificate, where `certified`;
/// and `revoked`, at the project file's lines 30 and 40.
fn bound(trusting: bool, certified: bool, revoked: &[&str]) -> atomos_config::schema::Config {
    let mut machine = letting_ada_in("");
    let hosts = &mut machine.ssh_hosts;
    hosts.authority = trusting.then(|| atomos_vault::ssh::host_key(AUTHORITY).expect("a key"));
    hosts.principals = vec!["gw".to_owned(), "gw.home.arpa".to_owned()];
    hosts.recorded_at = Some(Location {
        line: 30,
        column: 5,
    });
    hosts.certificate = certified.then(|| "ssh-ed25519-cert-v01@openssh.com AAAA".to_owned());
    hosts.revoked = revoked
        .iter()
        .map(|key| atomos_vault::ssh::host_key(key).expect("a key"))
        .collect();
    hosts.revoked_at = Some(Location {
        line: 40,
        column: 3,
    });
    machine
}

/// What `claim` of `machine` decides where `ssh` and `ssh-keygen` are
/// stand-ins running these shell bodies.
fn decided_with(
    machine: &atomos_config::schema::Config,
    claim: &str,
    tools: &[(&str, &str)],
) -> (bool, String) {
    case(machine, claim, &nothing, tools)
}

#[test]
fn a_certified_machine_is_claimed_taken_by_its_certificate_and_an_uncertified_one_refused() {
    let taken = "echo \"debug1: Host 'gw.home.arpa' is known and matches the ED25519-CERT host \
                 certificate.\" >&2; exit 255";
    let refused = "echo 'No ED25519 host key is known for gw.home.arpa and you have requested \
                   strict checking.' >&2; echo 'Host key verification failed.' >&2; exit 255";
    let bare = "echo \"debug1: Host 'gw.home.arpa' is known and matches the ED25519 host key.\" \
                >&2; exit 255";

    let certified = bound(true, true, &[]);
    let expectations = derive(&certified);
    let taken_claim = claim(&expectations, "ssh:host_certified");
    assert_eq!(taken_claim.level, Level::Three);
    assert_eq!(
        where_said(taken_claim),
        (
            "atomos.project.yaml: ".to_owned(),
            "host_keys.key",
            Some(30)
        )
    );
    assert!(matches!(taken_claim.breaker, Breaker::Commands { .. }));
    let Check::CommandSucceeds { argv } = &taken_claim.check else {
        panic!("a yes or no");
    };
    assert!(
        argv[2].contains("-o HostKeyAlias=gw.home.arpa")
            && argv[2].contains("-o GlobalKnownHostsFile=/etc/ssh/ssh_known_hosts")
            && argv[2].contains("-o RevokedHostKeys=/etc/atomos/ssh-revoked-hosts.krl")
            && argv[2].contains("-o StrictHostKeyChecking=yes"),
        "{}",
        argv[2]
    );
    assert!(decided_with(&certified, "ssh:host_certified", &[("ssh", taken)]).0);
    for wrong in [refused, bare] {
        assert!(!decided_with(&certified, "ssh:host_certified", &[("ssh", wrong)]).0);
    }
    assert!(
        !expectations
            .iter()
            .any(|claim| claim.id == "ssh:host_uncertified_refused")
    );

    // Its key not recorded yet: refused, never taken -- by its certificate
    // or as a bare key a client was asked to trust.
    let uncertified = bound(true, false, &[]);
    let expectations = derive(&uncertified);
    let refused_claim = claim(&expectations, "ssh:host_uncertified_refused");
    // Its key is written nowhere yet: said as a default, of no file.
    assert_eq!(
        where_said(refused_claim),
        (String::new(), "host_keys.machine", None)
    );
    let Breaker::Commands { breaks, mends } = &refused_claim.breaker else {
        panic!("the module's breaker");
    };
    assert!(
        breaks.contains("sed 's/^127.0.0.1 /gw.home.arpa /'"),
        "{breaks}"
    );
    assert!(mends.contains("/^gw.home.arpa ssh-ed25519 /d"), "{mends}");
    let uncertified_claim = "ssh:host_uncertified_refused";
    assert!(decided_with(&uncertified, uncertified_claim, &[("ssh", refused)]).0);
    for wrong in [taken, bare, "exit 255"] {
        assert!(!decided_with(&uncertified, uncertified_claim, &[("ssh", wrong)]).0);
    }
    assert!(
        !expectations
            .iter()
            .any(|claim| claim.id == "ssh:host_certified")
    );

    // No authority, or a class without names: neither.
    for machine in [bound(false, true, &[REVOKED]), {
        let mut class = bound(true, false, &[]);
        class.ssh_hosts.principals.clear();
        class
    }] {
        assert!(
            !derive(&machine)
                .iter()
                .any(|claim| claim.id.starts_with("ssh:host_cert")
                    || claim.id.starts_with("ssh:host_uncert")
                    || claim.id == "ssh:hosts_revoked")
        );
    }
}

#[test]
fn every_key_revoked_is_claimed_refused_by_the_list_the_client_reads() {
    let machine = bound(true, true, &[REVOKED, AUTHORITY]);
    let expectations = derive(&machine);
    let revoked_claim = claim(&expectations, "ssh:hosts_revoked");
    assert_eq!(revoked_claim.level, Level::Two);
    assert_eq!(
        where_said(revoked_claim),
        (
            "atomos.project.yaml: ".to_owned(),
            "revoked_host_keys",
            Some(40)
        )
    );
    let Breaker::Commands { breaks, mends } = &revoked_claim.breaker else {
        panic!("the module's breaker");
    };
    assert_eq!(
        (breaks.as_str(), mends.as_str()),
        (
            "mv /etc/atomos/ssh-revoked-hosts.krl /etc/atomos/ssh-revoked-hosts.krl.aside",
            "mv /etc/atomos/ssh-revoked-hosts.krl.aside /etc/atomos/ssh-revoked-hosts.krl"
        )
    );
    // `ssh-keygen -Q` as OpenSSH says it: each key read from its standard
    // input, refused where the list holds it.
    let revoking = |held: &str| {
        format!(
            "read -r key; case \"$key\" in {held}) echo '/dev/stdin (/dev/stdin): REVOKED'; exit 1 \
             ;; esac; echo '/dev/stdin (/dev/stdin): ok'"
        )
    };
    let both = format!("'{REVOKED}'|'{AUTHORITY}'");
    assert!(
        decided_with(
            &machine,
            "ssh:hosts_revoked",
            &[("ssh-keygen", &revoking(&both))]
        )
        .0
    );
    let one = format!("'{REVOKED}'");
    assert!(
        !decided_with(
            &machine,
            "ssh:hosts_revoked",
            &[("ssh-keygen", &revoking(&one))]
        )
        .0
    );
    // No list: refused, not taken for a key revoked.
    let unreadable = "echo 'Cannot load KRL: No such file or directory' >&2; exit 255";
    assert!(!decided_with(&machine, "ssh:hosts_revoked", &[("ssh-keygen", unreadable)]).0);
    assert!(
        !derive(&bound(true, true, &[]))
            .iter()
            .any(|claim| claim.id == "ssh:hosts_revoked")
    );
}
