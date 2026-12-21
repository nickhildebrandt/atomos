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
    .unwrap_or_else(|error| panic!("accepted:\n{}", atomos_journal::said(&error)))
}

/// What a machine with a pool and a vault its hypervisor opens is given, after
/// the SSH block: one that keeps its host key.
const KEEPING: &str = "target: vm\npools:\n  - name: data\n    disks: 1\n    \
                       mirrored: false\n    capacity: 1GiB\n    datasets:\n      - name: home\n        \
                       path: /srv/home\nvault:\n  unlock: hypervisor\n";

#[test]
fn sshd_answers_with_one_ed25519_host_key_held_by_its_agent() {
    // Q-128: Ed25519 alone, named to sshd with the agent that holds it, on
    // every machine -- kept or made at every boot. Decided on what `sshd -T`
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
fn a_kept_key_is_the_agent_s_credential_and_nothing_is_left_in_etc_ssh() {
    // Where the machine keeps its key the keyring gives it to the agent, and
    // /etc/ssh holds none; where it does not, there is nothing to claim.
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
        !derive(&letting_ada_in(""))
            .iter()
            .any(|claim| claim.id == "ssh:host_key_kept")
    );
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
    let ran = std::process::Command::new(&argv[0])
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
    let Breaker::Commands { breaks, mends } = &agent.breaker else {
        panic!("broken by a command");
    };
    assert_eq!(
        breaks,
        "systemctl stop --job-mode=ignore-dependencies atomos-ssh-host-key-agent.service"
    );
    assert_eq!(
        mends,
        "systemctl start atomos-ssh-host-key-agent.service ssh.service"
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
    let drop_in = "/run/systemd/system/ssh.service.d/99-atomos-breaker.conf";
    assert_eq!(
        breaks,
        &format!(
            "mkdir -p /run/systemd/system/ssh.service.d && \
             printf '[Service]\\nSetCredential=withheld:x\\n' > {drop_in} && \
             systemctl daemon-reload && systemctl restart ssh.service"
        )
    );
    assert_eq!(
        mends,
        &format!(
            "rm {drop_in} && rmdir --ignore-fail-on-non-empty /run/systemd/system/ssh.service.d \
             && systemctl daemon-reload && systemctl restart ssh.service"
        )
    );
}
