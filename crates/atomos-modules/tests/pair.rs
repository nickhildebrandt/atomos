// SPDX-License-Identifier: Apache-2.0

//! A router pair (Q-378, decision 0128), as its members' images say it:
//! each network's Kea sharing its leases with the partner's over TLS from
//! the pair's own authority, the firewall letting the partner and nobody
//! else in for it, and the pair's name and address answered on its
//! networks -- and, as oracles, two Kea servers reading what this build
//! writes and doing what a pair does: the leases shared, the standby
//! serving once the primary is gone and not while it lives, a pair started
//! apart meeting again, a member without its certificate, a stranger's
//! certificate and every other asker refused, and the failover within its
//! firewall's ceiling. Which member holds the pair's virtual addresses is
//! the VRRP engine's (roadmap M21.11), and gating the failover on it M5.5's,
//! neither built yet.

mod common;

use std::fmt::Write as _;

use atomos_config::schema::Config;
use atomos_modulekit::build::Build;
use atomos_modulekit::module::Legacy as _;
use atomos_modulekit::rootfs::Rootfs;
use atomos_modulekit::sources::Sources;
use atomos_modulekit::step::Step;

use common::files::text;
use common::oracle::{contained, laid_out, scratch};

/// Both members' configurations and images.
fn members() -> [(Config, Rootfs); 2] {
    let (a, b) = common::pair();
    [a, b].map(|config| {
        let built = common::built_assembled(config);
        (built.config, built.image)
    })
}

#[test]
fn each_member_s_kea_shares_its_leases_with_its_partner_over_tls_alone() {
    let members = members();
    let own = |config: &Config, network: &str| {
        config
            .pair
            .as_ref()
            .and_then(|pair| pair.on(network))
            .expect("provided")
            .own
            .clone()
    };
    let (a, b) = (&members[0].0, &members[1].0);
    for (config, image) in &members {
        let member = config.host_name();
        let partner = if member == "gw-a" { "gw-b" } else { "gw-a" };
        for network in ["lan", "voice"] {
            let read = text(image, &format!("/etc/kea/kea-dhcp4-{network}.conf"));
            let credentials = format!("/run/credentials/atomos-kea@{network}.service");
            for line in [
                "\"multi-threading\": { \"enable-multi-threading\": true },".to_owned(),
                "{ \"library\": \"libdhcp_lease_cmds.so\" },".to_owned(),
                "\"library\": \"libdhcp_ha.so\",".to_owned(),
                format!("\"this-server-name\": \"{member}\","),
                "\"mode\": \"hot-standby\",".to_owned(),
                "\"heartbeat-delay\": 2000,".to_owned(),
                "\"max-response-delay\": 10000,".to_owned(),
                "\"max-ack-delay\": 30000,".to_owned(),
                "\"max-unacked-clients\": 1,".to_owned(),
                format!("\"trust-anchor\": \"{credentials}/failover-authority.pem\","),
                format!("\"cert-file\": \"{credentials}/failover.pem\","),
                format!("\"key-file\": \"{credentials}/failover.key\","),
                "\"require-client-certs\": true,".to_owned(),
                "\"restrict-commands\": true,".to_owned(),
                "\"http-dedicated-listener\": true,".to_owned(),
                "\"http-client-threads\": 4,".to_owned(),
                "\"http-listener-threads\": 4".to_owned(),
                format!(
                    "{{ \"name\": \"gw-a\", \"url\": \"https://{}:8001/\", \"role\": \"primary\", \
                     \"auto-failover\": true }},",
                    own(a, network)
                ),
                format!(
                    "{{ \"name\": \"gw-b\", \"url\": \"https://{}:8001/\", \"role\": \"standby\", \
                     \"auto-failover\": true }}",
                    own(b, network)
                ),
            ] {
                assert!(read.contains(&line), "{member} {network}: {line}\n{read}");
            }
            // Its certificate issued by the keyring from the pair's
            // authority, for its own name under the instance's domain.
            let named = format!("{member}.office.example.com");
            assert!(
                text(image, &format!("/etc/atomos/credentials.d/kea-{network}")).ends_with(
                    &format!(
                        "peer\tatomos-kea@{network}.service\tfailover.pem\tfailover.key\t\
                         failover-authority.pem\tpair_gw\t{named}\n"
                    )
                ),
                "{member} {network}: the keyring's table names {partner}'s authority:\n{}",
                text(image, &format!("/etc/atomos/credentials.d/kea-{network}"))
            );
        }
        // And a client is told the pair's address, whichever member answers.
        let pool = text(image, "/etc/kea/subnets/lan.json");
        assert!(
            pool.contains("\"data\": \"192.168.10.1\""),
            "{member}: {pool}"
        );
    }
}

#[test]
fn each_member_s_kea_wants_the_keyring_and_starts_without_it() {
    for (config, image) in &members() {
        let member = config.host_name();
        for network in ["lan", "voice"] {
            let unit = text(
                image,
                &format!("/etc/systemd/system/atomos-kea@{network}.service"),
            );
            // Given by the keyring, and given `NOT_GIVEN` where it cannot be: a
            // keyring that fails neither stops this Kea nor keeps it from
            // starting (F11) -- it wants the keyring, and never requires it.
            for line in [
                "LoadCredential=failover.pem:/run/atomos-keyring/give",
                "LoadCredential=failover.key:/run/atomos-keyring/give",
                "LoadCredential=failover-authority.pem:/run/atomos-keyring/give",
                "SetCredential=failover.pem:not given: its source gave nothing at this start",
                "SetCredential=failover.key:not given: its source gave nothing at this start",
                "SetCredential=failover-authority.pem:not given: its source gave nothing at this start",
                "Wants=atomos-keyring.service",
                "ExecStart=/bin/sh -c ",
            ] {
                assert!(unit.contains(line), "{member} {network}: {line}\n{unit}");
            }
            assert!(
                !unit.contains("Requires=atomos-keyring.service")
                    && !unit.contains("BindsTo=atomos-keyring.service"),
                "{member} {network}:\n{unit}"
            );
            assert!(
                unit.lines()
                    .any(|line| line.starts_with("After=") && line.contains("atomos-keyring")),
                "{member} {network}:\n{unit}"
            );
            // After the device vault's gate too, which ends once the keyring
            // placed the device vault the certificate kept before is given
            // from: ordered after it alone (the coordinator's K3 of
            // 2026-12-30; F11).
            assert!(
                unit.lines().any(|line| line.starts_with("After=")
                    && line
                        .split(' ')
                        .any(|named| named.ends_with(atomos_config::schema::vault::KEPT_UNIT))),
                "{member} {network}:\n{unit}"
            );
            assert!(
                !unit.lines().any(|line| !line.starts_with("After=")
                    && line.contains(atomos_config::schema::vault::KEPT_UNIT)),
                "{member} {network}:\n{unit}"
            );
            // What it serves alone with: a Kea of no pair's, which shares
            // nothing.
            let alone = text(image, &format!("/etc/kea/kea-dhcp4-{network}-alone.conf"));
            assert!(
                !alone.contains("hooks-libraries")
                    && alone.contains("\"multi-threading\": { \"enable-multi-threading\": true },"),
                "{member} {network}:\n{alone}"
            );
            let start = executed(&unit);
            let primary = member == "gw-a";
            for (line, expected) in [
                (
                    format!("exec /usr/sbin/kea-dhcp4 -c /etc/kea/kea-dhcp4-{network}.conf"),
                    true,
                ),
                (
                    format!("exec /usr/sbin/kea-dhcp4 -c /etc/kea/kea-dhcp4-{network}-alone.conf"),
                    primary,
                ),
                ("exit 1".to_owned(), !primary),
            ] {
                assert_eq!(
                    start.contains(&line),
                    expected,
                    "{member} {network}: {line}\n{start}"
                );
            }
        }
    }
}

#[test]
fn a_machine_of_no_pair_loads_no_hook_and_shares_nothing() {
    let image = common::built_assembled(common::router_of_two(true)).image;
    let read = text(&image, "/etc/kea/kea-dhcp4-lan.conf");
    assert!(!read.contains("hooks-libraries"), "{read}");
    // Multi-threaded, as Kea is unless told otherwise since 2.4: written,
    // so that nobody reads it as single-threaded.
    assert!(
        read.contains("\"multi-threading\": { \"enable-multi-threading\": true },"),
        "{read}"
    );
    assert!(!image.exists("/etc/atomos/credentials.d/kea-lan"));
    assert!(!image.exists("/etc/kea/kea-dhcp4-lan-alone.conf"));
    let unit = text(&image, "/etc/systemd/system/atomos-kea@lan.service");
    assert!(
        !unit.contains("atomos-keyring") && !unit.contains("Credential"),
        "{unit}"
    );
    assert!(
        unit.contains("ExecStart=/usr/sbin/kea-dhcp4 -c /etc/kea/kea-dhcp4-lan.conf"),
        "{unit}"
    );
}

/// The script a pair member's unit starts its Kea with, as systemd reads
/// its `ExecStart=`: `/bin/sh -c` and one word, in quotes, with systemd's
/// escapes undone.
fn executed(unit: &str) -> String {
    let line = unit
        .lines()
        .find_map(|line| line.strip_prefix("ExecStart=/bin/sh -c \""))
        .and_then(|rest| rest.strip_suffix('"'))
        .unwrap_or_else(|| panic!("started through the shell:\n{unit}"));
    let mut script = String::new();
    let mut characters = line.chars();
    while let Some(c) = characters.next() {
        match c {
            '\\' => script.extend(characters.next()),
            '$' | '%' if characters.clone().next() == Some(c) => {
                script.push(c);
                characters.next();
            }
            _ => script.push(c),
        }
    }
    script
}

#[test]
fn the_firewall_lets_the_partner_in_for_the_failover_and_nobody_else() {
    for (config, image) in members() {
        let pair = config.pair.as_ref().expect("a member");
        let ruleset = text(&image, "/etc/nftables.conf");
        for network in ["lan", "voice"] {
            let shared = pair.on(network).expect("provided");
            // Accepted from the partner's address alone; every other rule
            // of the port only limits how fast it is asked.
            let admitted: Vec<&str> = ruleset
                .lines()
                .filter(|line| {
                    line.contains(&format!("iifname \"{network}\""))
                        && line.contains("tcp dport 8001")
                        && line.contains("accept")
                })
                .collect();
            assert_eq!(admitted.len(), 1, "{network}:\n{ruleset}");
            assert!(
                admitted[0].contains(&format!("ip saddr {} tcp dport 8001", shared.partner)),
                "{network}: the failover from the partner alone\n{ruleset}"
            );
            // Its ceiling its own: the partner's heartbeat begins a
            // connection anew every two seconds while this Kea is down,
            // which SSH's thirty a minute would spend whole.
            // Counted per connection (attack-r9-1); the handshakes begun
            // beside it are the table's guard, not the ceiling.
            let ceiling: Vec<&str> = ruleset
                .lines()
                .filter(|line| {
                    line.contains("dport 8001 ")
                        && line.contains(" ct state established ")
                        && line.contains("limit rate over")
                })
                .collect();
            assert!(
                !ceiling.is_empty()
                    && ceiling
                        .iter()
                        .all(|line| line.contains("limit rate over 120/minute burst 30 packets")),
                "{network}:\n{ruleset}"
            );
        }
    }
}

#[test]
fn the_pair_s_name_and_address_are_answered_on_its_networks() {
    for (config, image) in members() {
        let served = text(&image, "/etc/unbound/atomos.d/10-lan.conf");
        for line in [
            "interface: 192.168.10.1",
            "local-data: \"gw.lan.office.example.com. 300 IN A 192.168.10.1\"",
            "local-data-ptr: \"192.168.10.1 300 gw.office.example.com.\"",
        ] {
            assert!(
                served.contains(line),
                "{}: {line}\n{served}",
                config.host_name()
            );
        }
    }
}

#[test]
fn a_failover_that_says_too_little_is_refused_rather_than_guessed_at() {
    let mut image = common::image();
    let mut build = Build {
        image: &mut image,
        sources: &Sources::new("/nonexistent"),
        sandbox: &common::sandboxes::Nothing,
        written: &atomos_modulekit::written::Written::default(),
    };
    let step = Step::new(
        atomos_modules::networks::ID,
        "hand addresses out",
        atomos_modulekit::limit::Limit::minutes(1),
    )
    .with("pooled", "lan");
    // Four fields of eight, and a member neither `a` nor `b`.
    for said in [
        "lan gw-a gw-b a",
        "lan gw-a gw-b x 192.168.10.202 192.168.10.82 pair_gw gw-a.office.example.com",
    ] {
        let Err(error) = atomos_modules::networks::Networks
            .run(&step.clone().with("failover", said), &mut build)
        else {
            panic!("{said:?} is refused");
        };
        assert!(
            atomos_error::said(&error).contains("no failover in it"),
            "{}",
            atomos_error::said(&error)
        );
    }
}

// --- oracles -------------------------------------------------------------

/// Each member's networks, as the oracles make them: the pair's two
/// networks on a bridge each, a member's card on it named as its network,
/// with its own address.
fn wired(members: &[(Config, Rootfs); 2]) -> String {
    let mut script = String::from(
        "ip link set lo up\n\
         for network in lan voice; do ip link add $network-bridge type bridge && \
         ip link set $network-bridge up; done\n",
    );
    for (index, (config, _)) in members.iter().enumerate() {
        let pair = config.pair.as_ref().expect("a member");
        let letter = ["a", "b"][index];
        let _ = write!(
            script,
            "namespaced {letter} unshare --net --mount sleep 600\n\
             nsenter -t ${letter} -m sh -c 'mount -t tmpfs tmpfs /run && mkdir /run/kea'\n"
        );
        for network in ["lan", "voice"] {
            let shared = pair.on(network).expect("provided");
            // Its own address with its network's prefix, as its file binds it.
            let address = &config
                .networks
                .iter()
                .find(|there| there.name.value == network)
                .expect("provided")
                .address
                .value;
            let _ = writeln!(
                script,
                "ip link add {network}-{letter} type veth peer name {network} netns ${letter} && \
                 ip link set {network}-{letter} master {network}-bridge up && \
                 nsenter -t ${letter} -n ip address add {address} dev {network} && \
                 nsenter -t ${letter} -n ip link set {network} up"
            );
            assert_eq!(
                address.fixed().map(|fixed| fixed.host().to_string()),
                Some(shared.own.clone()),
                "{address}"
            );
        }
        let _ = writeln!(script, "nsenter -t ${letter} -n ip link set lo up");
    }
    script
}

/// The certificates each member's Kea is given, as the keyring issues them
/// at every start (decision 0128): from the pair's own authority, for the
/// member's name on `lan` -- or, for `stranger`, from another authority
/// that is the project's own; and `gw-x`'s, a third holder of one of the
/// pair's own, which no member is.
fn failover_credentials(at: &std::path::Path, stranger: Option<&str>) {
    use atomos_pki::authority::{PairAuthority, Root};

    let now = std::time::SystemTime::now();
    let pair = PairAuthority::made("office", "gw", "office.example.com", now).expect("a root");
    let project = Root::made("office", "office.example.com", now).expect("a root");
    let peers = pair.peers_lasting(now, 86_400).expect("issued");
    let servers = project.issuing(now).expect("issued");
    for member in ["gw-a", "gw-b", "gw-x"] {
        let name = format!("{member}.lan.office.example.com");
        let issued = if stranger == Some(member) {
            servers.server(&[&name], now, i64::MAX)
        } else {
            peers.peer(&[&name], now)
        }
        .expect("issued");
        let directory = at.join(format!("{member}-credentials"));
        std::fs::create_dir_all(&directory).expect("a directory");
        let [certificate, key, anchor] = atomos_modules::kea::FAILOVER_CREDENTIALS;
        std::fs::write(directory.join(certificate), issued.certificate()).expect("written");
        std::fs::write(directory.join(key), issued.key().expose_secret()).expect("written");
        std::fs::write(
            directory.join(anchor),
            pair.certificate().expect("its certificate"),
        )
        .expect("written");
    }
}

/// Each member's Kea of `lan`, started as its unit starts it -- the files
/// this build wrote for it laid over `/etc/kea`, its credentials where
/// systemd puts them, its leases in a state directory of its own -- on the
/// networks [`wired`] makes, once `before` has run; through the script its
/// unit starts it with ([`executed`]) where `through_the_unit` says so, else
/// Kea's server itself with the pair's configuration. And `client`, a
/// function that asks for an address from a namespace of its own on `lan`
/// with busybox's client: its name, its hardware address and what it asks,
/// writing what it was handed beside the logs.
fn started(
    members: &[(Config, Rootfs); 2],
    at: &std::path::Path,
    through_the_unit: bool,
    before: &str,
) -> String {
    let state = atomos_modules::kea::STATE;
    let leases = atomos_ingress_definition::leases::of(std::path::Path::new(state), "lan");
    let mut script = wired(members);
    script.push_str(before);
    for (index, (config, image)) in members.iter().enumerate() {
        let (letter, member) = (["a", "b"][index], config.host_name());
        laid_out(image, &["etc/kea/"], &at.join(member));
        let server = if through_the_unit {
            let unit = text(image, "/etc/systemd/system/atomos-kea@lan.service");
            let start = at.join(format!("{member}.start"));
            std::fs::write(&start, executed(&unit)).expect("written");
            format!("sh {}", start.display())
        } else {
            "kea-dhcp4 -c /etc/kea/kea-dhcp4-lan.conf".to_owned()
        };
        let _ = write!(
            script,
            "nsenter -t ${letter} -m sh -c 'mount --bind {at}/{member}/etc/kea /etc/kea && \
             mount -t tmpfs tmpfs /var/lib && mkdir -p {state} \
             /run/credentials/atomos-kea@lan.service && \
             cp {at}/{member}-credentials/* /run/credentials/atomos-kea@lan.service/'\n\
             nsenter -t ${letter} -n -m env KEA_LOCKFILE_DIR=none KEA_PIDFILE_DIR=/run/kea \
             CREDENTIALS_DIRECTORY=/run/credentials/atomos-kea@lan.service \
             {server} >>{at}/{member}.log 2>&1 & kea_{letter}=$!\n",
            at = at.display(),
        );
    }
    let _ = write!(
        script,
        "printf '#!/bin/sh\\n[ \"$1\" = bound ] && echo \"$ip $serverid\" > {at}/$CLIENT.bound\\n\
         exit 0\\n' > {at}/bound && chmod 755 {at}/bound\n\
         client() {{ namespaced client_$1 unshare --net sleep 600 && \
         ip link add lan-$1 type veth peer name eth0 netns $(eval echo \\$client_$1) && \
         ip link set lan-$1 master lan-bridge up && \
         nsenter -t $(eval echo \\$client_$1) -n ip link set eth0 address $2 up; }}\n\
         ask() {{ CLIENT=$1 nsenter -t $(eval echo \\$client_$1) -n busybox udhcpc -i eth0 -f \
         -t 40 -T 3 -A 1 $2 -s {at}/bound >/dev/null 2>&1 & }}\n\
         state() {{ i=0; until grep -q \"to $2 state\" {at}/$1.log; do i=$((i + 1)); \
         [ $i -lt $3 ] || return 1; sleep 0.1; done; }}\n\
         bound() {{ i=0; until [ -s {at}/$1.bound ]; do i=$((i + 1)); [ $i -lt $2 ] || return 1; \
         sleep 0.1; done; cat {at}/$1.bound; }}\n\
         synced() {{ i=0; until nsenter -t $b -m grep -q \"^$1,\" {leases}; do i=$((i + 1)); \
         [ $i -lt 50 ] || return 1; sleep 0.1; done; }}\n",
        at = at.display(),
        leases = leases.display(),
    );
    script
}

/// The two members' logs, for a failure to say.
fn logs(at: &std::path::Path) -> String {
    ["gw-a", "gw-b"]
        .iter()
        .map(|member| {
            format!(
                "--- {member}:\n{}",
                std::fs::read_to_string(at.join(format!("{member}.log"))).unwrap_or_default()
            )
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// The last state `member`'s Kea reached, as its log says it: what the claim
/// `dhcp:failover/<network>` asks of the journal (the pair's alarm, the
/// coordinator's Q2).
fn last_state(at: &std::path::Path, member: &str) -> String {
    std::fs::read_to_string(at.join(format!("{member}.log")))
        .unwrap_or_default()
        .lines()
        .rfind(|line| line.contains("HA_STATE_TRANSITION"))
        .and_then(|line| line.split(" to ").last())
        .unwrap_or_default()
        .to_owned()
}

/// Whether `member`'s Kea refused a handshake on its failover's listener:
/// what the claim `dhcp:failover/<network>/handshakes` asks of the journal.
fn refused_a_handshake(at: &std::path::Path, member: &str) -> bool {
    std::fs::read_to_string(at.join(format!("{member}.log")))
        .unwrap_or_default()
        .contains("HTTP_CONNECTION_HANDSHAKE_FAILED")
}

/// Each member's own address on `lan`.
fn own_on_lan(members: &[(Config, Rootfs); 2]) -> [String; 2] {
    [0, 1].map(|index| {
        members[index]
            .0
            .pair
            .as_ref()
            .and_then(|pair| pair.on("lan"))
            .expect("provided")
            .own
            .clone()
    })
}

#[test]
#[ignore = "an oracle: needs the pinned kea-dhcp4, ip, busybox and nft, and nsenter and unshare, and the mechanism stage runs it"]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn two_keas_of_a_pair_share_their_leases_and_the_standby_serves_once_the_primary_is_gone() {
    // Both reach hot standby over TLS with the certificates the keyring
    // issues; a client leased from the primary is in the standby's lease
    // file at once; the primary killed, two clients asking for longer than
    // the standby waits for one -- the one asking for its address again --
    // are answered by the standby, the first with the address it had.
    let members = members();
    let [a, b] = own_on_lan(&members);
    let temporary = scratch("atomos-kea-pair-");
    let at = temporary.path();
    failover_credentials(at, None);
    let script = format!(
        "{}\
         state gw-a HOT-STANDBY 400 && state gw-b HOT-STANDBY 400 && echo hot-standby\n\
         client c 02:00:00:00:00:0c && client d 02:00:00:00:00:0d\n\
         ask c && echo c=$(bound c 300)\n\
         synced $(cut -d' ' -f1 {at}/c.bound) && echo synced\n\
         kill -KILL $kea_a; kill $(eval echo \\$client_c) 2>/dev/null || :\n\
         start=$(date +%s)\n\
         first=$(cut -d' ' -f1 {at}/c.bound); rm {at}/c.bound\n\
         client e 02:00:00:00:00:0c\n\
         CLIENT=c nsenter -t $client_e -n busybox udhcpc -i eth0 -f -t 40 -T 3 -A 1 -r $first \
         -s {at}/bound >/dev/null 2>&1 &\n\
         ask d\n\
         echo c=$(bound c 700) d=$(bound d 700) after $(( $(date +%s) - start )) s\n",
        started(&members, at, false, ""),
        at = at.display(),
    );
    let (_, said) = contained(&[], &script);
    let first = said
        .lines()
        .find_map(|line| line.strip_prefix("c="))
        .and_then(|rest| rest.split(' ').next())
        .unwrap_or_default()
        .to_owned();
    for outcome in [
        "hot-standby".to_owned(),
        format!("c={first} {a}\n"),
        "synced".to_owned(),
        format!("c={first} {b} d=192.168.10."),
    ] {
        assert!(
            said.contains(&outcome),
            "{outcome:?}:\n{said}\n{}",
            logs(at)
        );
    }
    assert!(
        said.lines()
            .any(|line| line.starts_with(&format!("c={first} {b} "))
                && line.contains(&format!(" {b} after"))),
        "both answered by the standby:\n{said}\n{}",
        logs(at)
    );
    // The standby's claim of hot standby now fails -- the pair's alarm --
    // and no handshake was refused.
    assert_eq!(
        last_state(at, "gw-b"),
        "PARTNER-DOWN state, partner state is UNDEFINED"
    );
    assert!(!refused_a_handshake(at, "gw-a") && !refused_a_handshake(at, "gw-b"));
    eprintln!("{said}");
}

#[test]
#[ignore = "an oracle: needs the pinned kea-dhcp4, ip, busybox and nft, and nsenter and unshare, and the mechanism stage runs it"]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn a_pair_whose_channel_is_cut_is_served_by_its_primary_alone() {
    // Split brain: both alive, the channel between them dropped both ways.
    // Two new clients ask for longer than the standby waits for one: the
    // primary, which sees its partner gone first, answers them, and the
    // standby never takes over.
    let members = members();
    let [a, _] = own_on_lan(&members);
    let temporary = scratch("atomos-kea-split-");
    let at = temporary.path();
    failover_credentials(at, None);
    let port = atomos_config::project::FAILOVER_PORT;
    std::fs::write(
        at.join("cut.nft"),
        format!(
            "table inet cut {{\n chain input {{ type filter hook input priority -10; tcp dport \
             {port} drop; tcp sport {port} drop; }}\n chain output {{ type filter hook output \
             priority -10; tcp dport {port} drop; tcp sport {port} drop; }}\n}}\n"
        ),
    )
    .expect("written");
    let script = format!(
        "{}\
         state gw-a HOT-STANDBY 400 && state gw-b HOT-STANDBY 400 && echo hot-standby\n\
         nsenter -t $a -n nft -f {at}/cut.nft && echo cut\n\
         start=$(date +%s)\n\
         client c 02:00:00:00:00:0c && client d 02:00:00:00:00:0d\n\
         ask c; ask d\n\
         echo c=$(bound c 450) d=$(bound d 150) after $(( $(date +%s) - start )) s\n\
         sleep 20\n\
         grep -q 'to PARTNER-DOWN state' {at}/gw-b.log && echo standby=took-over || \
         echo standby=waited\n",
        started(&members, at, false, ""),
        at = at.display(),
    );
    let (_, said) = contained(&[], &script);
    for outcome in [
        "hot-standby".to_owned(),
        "cut".to_owned(),
        "standby=waited".to_owned(),
    ] {
        assert!(
            said.contains(&outcome),
            "{outcome:?}:\n{said}\n{}",
            logs(at)
        );
    }
    let answered = said
        .lines()
        .find(|line| line.starts_with("c="))
        .unwrap_or_default();
    assert_eq!(
        answered.matches(&format!(" {a} ")).count(),
        2,
        "both answered by the primary:\n{said}\n{}",
        logs(at)
    );
    eprintln!("{said}");
}

#[test]
#[ignore = "an oracle: needs the pinned kea-dhcp4, ip, busybox and openssl, and nsenter and unshare, and the mechanism stage runs it"]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn a_pair_s_kea_refuses_a_stranger_s_certificate_a_client_without_one_and_all_but_the_failover() {
    // Kea checks no name of its partner's: whatever chains to its trust
    // anchor is the partner. So the anchor is the pair's own authority, and
    // a certificate of the project's own CA -- good for the member's very
    // name -- is refused in the handshake: the two never reach hot standby.
    // (Each then serves alone once its wait is over, as a member started
    // while the channel is broken does: decision 0128's limitation.) A
    // client with no certificate is refused as well; and one with a
    // certificate of the pair's own, from an address of neither member's
    // -- the firewall's to keep out, which this oracle loads no ruleset
    // of -- is let ask what the failover asks, and nothing else.
    let members = members();
    let [a, _] = own_on_lan(&members);
    let temporary = scratch("atomos-kea-stranger-");
    let at = temporary.path();
    failover_credentials(at, Some("gw-b"));
    let port = atomos_config::project::FAILOVER_PORT;
    let asked = |command: &str, certificate: bool| {
        let body =
            format!("{{ \\\"command\\\": \\\"{command}\\\", \\\"service\\\": [ \\\"dhcp4\\\" ] }}");
        let presented = if certificate {
            format!(
                "-cert {at}/gw-x-credentials/failover.pem -cert_chain \
                 {at}/gw-x-credentials/failover.pem -key {at}/gw-x-credentials/failover.key",
                at = at.display()
            )
        } else {
            String::new()
        };
        format!(
            "body=\"{body}\"; printf 'POST / HTTP/1.1\\r\\nHost: {a}\\r\\nContent-Type: \
             application/json\\r\\nContent-Length: %d\\r\\nConnection: close\\r\\n\\r\\n%s' \
             ${{#body}} \"$body\" | nsenter -t $client_x -n timeout 10 openssl s_client -quiet \
             -connect {a}:{port} {presented} -CAfile \
             {at}/gw-x-credentials/failover-authority.pem 2>&1 | tr -d '\\r'\n",
            at = at.display()
        )
    };
    let script = format!(
        "{}\
         state gw-a HOT-STANDBY 250 && echo a=hot-standby || echo a=waiting\n\
         state gw-b HOT-STANDBY 10 && echo b=hot-standby || echo b=waiting\n\
         client x 02:00:00:00:00:0f && nsenter -t $client_x -n ip address add 192.168.10.250/24 \
         dev eth0\n\
         echo '--- without'; {}\
         echo '--- config-get'; {}\
         echo '--- ha-heartbeat'; {}\
         echo '--- end'\n",
        started(&members, at, false, ""),
        asked("ha-heartbeat", false),
        asked("config-get", true),
        asked("ha-heartbeat", true),
    );
    let (_, said) = contained(&[], &script);
    for outcome in ["a=waiting", "b=waiting"] {
        assert!(said.contains(outcome), "{outcome}:\n{said}\n{}", logs(at));
    }
    let primary = std::fs::read_to_string(at.join("gw-a.log")).unwrap_or_default();
    assert!(
        primary.contains("certificate verify failed") && !primary.contains("to HOT-STANDBY state"),
        "{}",
        logs(at)
    );
    // Both claims of the pair fail on the primary: no hot standby, and a
    // handshake refused.
    assert!(refused_a_handshake(at, "gw-a"), "{}", logs(at));
    assert!(
        !last_state(at, "gw-a").starts_with("HOT-STANDBY"),
        "{}",
        logs(at)
    );
    let between = |from: &str, to: &str| {
        said.split(from)
            .nth(1)
            .and_then(|rest| rest.split(to).next())
            .unwrap_or_default()
            .to_owned()
    };
    let (without, other, failover) = (
        between("--- without", "--- config-get"),
        between("--- config-get", "--- ha-heartbeat"),
        between("--- ha-heartbeat", "--- end"),
    );
    assert!(
        without.contains("alert certificate required") && !without.contains("\"result\""),
        "a client without a certificate:\n{said}"
    );
    assert!(
        other.contains("HTTP/1.1 403 Forbidden") && !other.contains("\"Dhcp4\""),
        "a command not the failover's:\n{said}"
    );
    assert!(
        failover.contains("\"result\": 0") && failover.contains("\"state\""),
        "the failover's own:\n{said}"
    );
    eprintln!("{said}\n{}", logs(at));
}

/// What systemd gives a member's Kea where the keyring cannot give it its
/// credentials: each of them its default, `NOT_GIVEN` (`SetCredential=`).
fn no_credentials(at: &std::path::Path) {
    for member in ["gw-a", "gw-b"] {
        let directory = at.join(format!("{member}-credentials"));
        std::fs::create_dir_all(&directory).expect("a directory");
        for credential in atomos_modules::kea::FAILOVER_CREDENTIALS {
            // What systemd gives where the keyring gives nothing.
            std::fs::write(
                directory.join(credential),
                atomos_secret::credential::NOT_GIVEN,
            )
            .expect("written");
        }
    }
}

#[test]
#[ignore = "an oracle: needs the pinned kea-dhcp4, ip and busybox, and nsenter and unshare, and the mechanism stage runs it"]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn a_member_given_no_certificate_serves_alone_as_the_primary_and_not_at_all_as_the_standby() {
    // A keyring or a vault that failed (F11): systemd gives the member's
    // Kea its credentials' default, `NOT_GIVEN`, and the script its unit
    // starts it with decides. The primary serves alone, as a Kea of no pair -- multi-
    // threaded, as every Kea of atomos's is -- and answers a client; the
    // standby says why and fails, to be started again, and hands nothing
    // out beside it.
    let members = members();
    let [a, _] = own_on_lan(&members);
    let temporary = scratch("atomos-kea-uncertified-");
    let at = temporary.path();
    no_credentials(at);
    let script = format!(
        "{}\
         wait $kea_b && echo b=served || echo b=failed:$?\n\
         client c 02:00:00:00:00:0c\n\
         ask c && echo c=$(bound c 300)\n",
        started(&members, at, true, ""),
    );
    let (_, said) = contained(&[], &script);
    for outcome in ["b=failed:1", "c=192.168.10."] {
        assert!(said.contains(outcome), "{outcome:?}:\n{said}\n{}", logs(at));
    }
    assert!(
        said.lines()
            .any(|line| line.starts_with("c=") && line.ends_with(&format!(" {a}"))),
        "answered by the primary:\n{said}\n{}",
        logs(at)
    );
    let (primary, standby) = (
        std::fs::read_to_string(at.join("gw-a.log")).unwrap_or_default(),
        std::fs::read_to_string(at.join("gw-b.log")).unwrap_or_default(),
    );
    assert!(
        primary.contains("serves it alone as the pair's primary")
            && primary.contains("DHCP4_MULTI_THREADING_INFO enabled: yes")
            && !primary.contains("HA_"),
        "{}",
        logs(at)
    );
    assert!(
        standby.contains("as the pair's standby serves nothing until it is")
            && !standby.contains("DHCP4_"),
        "{}",
        logs(at)
    );
    eprintln!("{said}\n{}", logs(at));
}

/// Each member's own ruleset loaded in its namespace, and beside it every
/// connection begun to the failover's port counted -- what the oracle of
/// the firewall's ceiling runs before the two Kea start.
fn with_their_rulesets(members: &[(Config, Rootfs); 2], at: &std::path::Path) -> String {
    let port = atomos_config::project::FAILOVER_PORT;
    let mut before = String::new();
    for (index, (config, image)) in members.iter().enumerate() {
        let (letter, member) = (["a", "b"][index], config.host_name());
        let ruleset = at.join(format!("{member}.nft"));
        std::fs::write(&ruleset, text(image, "/etc/nftables.conf")).expect("written");
        let _ = writeln!(
            before,
            "nsenter -t ${letter} -n nft -f {ruleset} && \
             nsenter -t ${letter} -n nft add table inet counted && \
             nsenter -t ${letter} -n nft add chain inet counted begun \
             '{{ type filter hook input priority -300; }}' && \
             nsenter -t ${letter} -n nft add rule inet counted begun \
             tcp dport {port} tcp flags syn counter && echo {letter}=ruleset",
            ruleset = ruleset.display(),
        );
    }
    before
}

#[test]
#[ignore = "an oracle: needs the pinned kea-dhcp4, ip, busybox, nft and openssl, and nsenter and unshare, and the mechanism stage runs it"]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn the_failover_lives_within_the_firewall_s_ceiling_on_its_port() {
    // Each member's own ruleset loaded where it runs, and every connection
    // begun to the failover's port counted beside it: the two reach hot
    // standby, share a lease, and reach it again after the primary's Kea
    // was killed and started anew -- its sync with its partner included --
    // with no connection the ceiling refused.
    let members = members();
    let [primary, _] = own_on_lan(&members);
    let temporary = scratch("atomos-kea-ceiling-");
    let at = temporary.path();
    failover_credentials(at, None);
    let port = atomos_config::project::FAILOVER_PORT;
    let before = with_their_rulesets(&members, at);
    let script = format!(
        "{}\
         begun() {{ nsenter -t $1 -n nft list chain inet counted begun | \
         sed -n 's/.*packets \\([0-9]*\\).*/\\1/p'; }}\n\
         state gw-a HOT-STANDBY 400 && state gw-b HOT-STANDBY 400 && echo hot-standby\n\
         client c 02:00:00:00:00:0c && ask c && echo c=$(bound c 300)\n\
         synced $(cut -d' ' -f1 {at}/c.bound) && echo synced\n\
         echo begun-at-start a=$(begun $a) b=$(begun $b)\n\
         for n in $(seq 10 33); do client s$n 02:00:00:00:01:$n; done\n\
         for n in $(seq 10 33); do ask s$n; done\n\
         for n in $(seq 10 33); do bound s$n 600 >/dev/null || echo unbound=s$n; done\n\
         sleep 1\n\
         echo storm-leases a=$(nsenter -t $a -m grep -c '^192.168.10.' {leases}) \
         b=$(nsenter -t $b -m grep -c '^192.168.10.' {leases})\n\
         echo begun-after-storm a=$(begun $a) b=$(begun $b)\n\
         kill -KILL $kea_a; sleep 6\n\
         nsenter -t $a -n -m env KEA_LOCKFILE_DIR=none KEA_PIDFILE_DIR=/run/kea \
         kea-dhcp4 -c /etc/kea/kea-dhcp4-lan.conf >>{at}/gw-a.again.log 2>&1 &\n\
         i=0; until grep -q 'to HOT-STANDBY state' {at}/gw-a.again.log; do i=$((i + 1)); \
         [ $i -lt 600 ] || break; sleep 0.1; done\n\
         grep -q 'to HOT-STANDBY state' {at}/gw-a.again.log && echo again=hot-standby\n\
         echo begun-in-all a=$(begun $a) b=$(begun $b)\n\
         client x 02:00:00:00:00:0f && nsenter -t $client_x -n ip address add 192.168.10.250/24 \
         dev eth0\n\
         shake() {{ nsenter -t $1 -n timeout 5 openssl s_client -connect {primary}:{port} \
         -cert {at}/gw-x-credentials/failover.pem -cert_chain {at}/gw-x-credentials/failover.pem \
         -key {at}/gw-x-credentials/failover.key \
         -CAfile {at}/gw-x-credentials/failover-authority.pem </dev/null 2>&1 | grep -c 'depth=0' \
         || :; }}\n\
         echo handshakes partner=$(shake $b) third=$(shake $client_x)\n\
         for x in a b; do nsenter -t $(eval echo \\$$x) -n nft list ruleset | \
         grep -c 'failover' | sed \"s/^/$x-failover-rules=/\"; done\n",
        started(&members, at, false, &before),
        at = at.display(),
        leases = atomos_ingress_definition::leases::of(
            std::path::Path::new(atomos_modules::kea::STATE),
            "lan"
        )
        .display(),
    );
    let (_, said) = contained(&[], &script);
    for outcome in [
        "a=ruleset",
        "b=ruleset",
        "hot-standby",
        "synced",
        "again=hot-standby",
    ] {
        assert!(said.contains(outcome), "{outcome:?}:\n{said}\n{}", logs(at));
    }
    // A third address, with a certificate of the pair's own, never reaches
    // the handshake: the ruleset lets the partner's address in alone.
    assert!(
        said.contains("handshakes partner=1 third=0"),
        "{said}\n{}",
        logs(at)
    );
    // Every client of the storm leased, by the primary, and each lease in
    // the standby's file as well: no update the ceiling held back.
    assert!(!said.contains("unbound="), "{said}\n{}", logs(at));
    let leases = |member: &str| -> usize {
        said.lines()
            .find_map(|line| line.strip_prefix("storm-leases "))
            .and_then(|rest| {
                rest.split(' ')
                    .find_map(|count| count.strip_prefix(&format!("{member}=")))
            })
            .and_then(|count| count.parse().ok())
            .unwrap_or_default()
    };
    assert!(
        leases("a") >= 25 && leases("a") == leases("b"),
        "{said}\n{}",
        logs(at)
    );
    // Both claims hold on the standby at the end: hot standby again, and
    // the third address never reached a handshake to refuse.
    assert!(
        last_state(at, "gw-b").starts_with("HOT-STANDBY"),
        "{}",
        logs(at)
    );
    assert!(!refused_a_handshake(at, "gw-b"), "{}", logs(at));
    eprintln!("{said}\n{}", logs(at));
    eprintln!(
        "--- gw-a again:\n{}",
        std::fs::read_to_string(at.join("gw-a.again.log")).unwrap_or_default()
    );
}

#[test]
#[ignore = "an oracle: needs the pinned kea-dhcp4, ip, busybox and nft, and nsenter and unshare, and the mechanism stage runs it"]
#[expect(
    clippy::disallowed_macros,
    reason = "test code writes its own standard error, granted by place as clippy.toml's allow-print-in-tests grants the print lints (ci/owners.tsv)"
)]
fn a_pair_started_apart_serves_twice_and_comes_back_to_one_server_once_it_meets() {
    // Split brain at the start: both members start while the channel
    // between them is cut -- a switch that comes up after the routers, a
    // certificate refused -- and each, never having reached the other,
    // serves alone once its wait is over. One client hears the primary
    // alone, another the standby alone: each is handed the first free
    // address of one pool, the same one. The channel back, the two meet,
    // sync and reach hot standby; and the two clients asking for their
    // addresses again are answered by the primary alone, each with an
    // address of its own.
    let members = members();
    let [a, b] = own_on_lan(&members);
    let temporary = scratch("atomos-kea-apart-");
    let at = temporary.path();
    failover_credentials(at, None);
    let port = atomos_config::project::FAILOVER_PORT;
    std::fs::write(
        at.join("cut.nft"),
        format!(
            "table inet cut {{\n chain input {{ type filter hook input priority -10; tcp dport \
             {port} drop; tcp sport {port} drop; }}\n chain output {{ type filter hook output \
             priority -10; tcp dport {port} drop; tcp sport {port} drop; }}\n}}\n"
        ),
    )
    .expect("written");
    // The network split as the switch between the two would split it:
    // the client `c` and the primary on one side, `d` and the standby on
    // the other, nothing of either side reaching the other.
    std::fs::write(
        at.join("steer.nft"),
        "table bridge steer {\n chain forward { type filter hook forward priority 0; \
         iifname \"lan-b\" ether daddr 02:00:00:00:00:0c drop; \
         oifname \"lan-b\" ether saddr 02:00:00:00:00:0c drop; \
         iifname \"lan-a\" ether daddr 02:00:00:00:00:0d drop; \
         oifname \"lan-a\" ether saddr 02:00:00:00:00:0d drop; }\n}\n",
    )
    .expect("written");
    let before = format!(
        "nsenter -t $a -n nft -f {at}/cut.nft && nft -f {at}/steer.nft && echo apart\n",
        at = at.display()
    );
    let script = format!(
        "{}\
         start=$(date +%s)\n\
         state gw-a PARTNER-DOWN 400 && state gw-b PARTNER-DOWN 400 && \
         echo both-partner-down after $(( $(date +%s) - start )) s\n\
         once() {{ rm -f {at}/$1.bound; CLIENT=$1 nsenter -t $(eval echo \\$client_$1) -n \
         busybox udhcpc -i eth0 -f -q -t 20 -T 2 -A 1 $2 -s {at}/bound >/dev/null 2>&1 || :; \
         cat {at}/$1.bound 2>/dev/null; }}\n\
         client c 02:00:00:00:00:0c && client d 02:00:00:00:00:0d\n\
         echo apart c=$(once c) d=$(once d)\n\
         nsenter -t $a -n nft delete table inet cut && nft delete table bridge steer && echo met\n\
         start=$(date +%s)\n\
         state gw-a HOT-STANDBY 600 && state gw-b HOT-STANDBY 600 && \
         echo hot-standby after $(( $(date +%s) - start )) s\n\
         c=$(cat {at}/c.bound | cut -d' ' -f1); d=$(cat {at}/d.bound | cut -d' ' -f1)\n\
         echo again c=$(once c \"-r $c\") d=$(once d \"-r $d\")\n",
        started(&members, at, false, &before),
        at = at.display(),
    );
    let (_, said) = contained(&[], &script);
    let line = |prefix: &str| {
        said.lines()
            .find(|line| line.starts_with(prefix))
            .unwrap_or_default()
            .to_owned()
    };
    for outcome in ["apart\n", "both-partner-down", "met", "hot-standby"] {
        assert!(said.contains(outcome), "{outcome:?}:\n{said}\n{}", logs(at));
    }
    // Apart: each client answered by the member it hears, each handed the
    // pool's first free address -- one address, twice.
    let apart = line("apart c=");
    let address = |words: &str, client: &str| {
        words
            .split(&format!("{client}="))
            .nth(1)
            .and_then(|rest| rest.split(' ').next())
            .unwrap_or_default()
            .to_owned()
    };
    assert!(
        apart.contains(&format!(" {a} d=")) && apart.ends_with(&format!(" {b}")),
        "{said}\n{}",
        logs(at)
    );
    assert_eq!(address(&apart, "c"), address(&apart, "d"), "{said}");
    // Met: the primary answers both, and no address twice.
    let again = line("again c=");
    assert!(
        again.contains(&format!(" {a} d=")) && again.ends_with(&format!(" {a}")),
        "{said}\n{}",
        logs(at)
    );
    assert!(
        !address(&again, "c").is_empty() && address(&again, "c") != address(&again, "d"),
        "{said}\n{}",
        logs(at)
    );
    eprintln!("{said}\n{}", logs(at));
}

/// The certificates each member's Kea is given under decision 10.2 (b)'s
/// ceremony: a name-constrained intermediate of the project's root, for
/// the pair's peers, issues each member's, and that intermediate alone --
/// never the root -- is the anchor Kea is given.
#[expect(
    clippy::disallowed_types,
    reason = "a private key made, read or held outside the build engine's signing, which asks the signer beside the build for what a key makes (decision 0056 as amended 2026-12-30, roadmap M15.155)"
)]
fn failover_credentials_of_the_project_root(at: &std::path::Path) {
    use atomos_cryptography::certificate::{Certificate, Issuer};
    use atomos_cryptography::key::PrivateKey;
    use atomos_cryptography::policy::INTERNAL_CERTIFICATES;
    use atomos_cryptography::policy::keys::KeyKind;
    use atomos_pki::authority::Root;
    use atomos_pki::domain::ProjectDomain;
    use atomos_pki::profile::{self, Profile, Usage};

    let now = i64::try_from(
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .expect("after 1970")
            .as_secs(),
    )
    .expect("in range");
    let domain = ProjectDomain::read("office.example.com").expect("a domain");
    let root = Root::made("office", domain.as_str(), std::time::SystemTime::now())
        .expect("a root")
        .entry()
        .expect("written");
    let root_certificate = Certificate::read_pem(root.expose_secret()).expect("its certificate");
    let root_key = PrivateKey::read_pem(root.expose_secret()).expect("its key");
    let key = profile::key(KeyKind::probe(INTERNAL_CERTIFICATES.key)).expect("a key");
    let intermediate = profile::issue(
        &Profile::Intermediate {
            domain: &domain,
            name: "atomos office pair gw peers",
            usage: Usage::Peering,
        },
        &key.public().expect("its public half"),
        Issuer::Authority(&root_certificate, &root_key),
        now - profile::BACKDATING,
        now + 86_400,
    )
    .expect("issued");
    for member in ["gw-a", "gw-b", "gw-x"] {
        let name = format!("{member}.lan.office.example.com");
        let own = profile::key(KeyKind::probe(INTERNAL_CERTIFICATES.key)).expect("a key");
        let leaf = profile::issue(
            &Profile::Leaf {
                domain: &domain,
                usage: Usage::Peering,
                names: &[&name],
            },
            &own.public().expect("its public half"),
            Issuer::Authority(&intermediate, &key),
            now - profile::BACKDATING,
            now + 86_400,
        )
        .expect("issued");
        let directory = at.join(format!("{member}-credentials"));
        std::fs::create_dir_all(&directory).expect("a directory");
        let [certificate, private, anchor] = atomos_modules::kea::FAILOVER_CREDENTIALS;
        let chain = format!(
            "{}{}",
            leaf.pem().expect("written"),
            intermediate.pem().expect("written")
        );
        std::fs::write(directory.join(certificate), chain).expect("written");
        std::fs::write(
            directory.join(private),
            own.pem().expect("written").expose_secret(),
        )
        .expect("written");
        std::fs::write(directory.join(anchor), intermediate.pem().expect("written"))
            .expect("written");
    }
}

#[test]
#[ignore = "an oracle: needs the pinned kea-dhcp4, ip, busybox and openssl, and nsenter and unshare, and the mechanism stage runs it"]
fn a_pair_s_kea_given_an_intermediate_of_the_project_root_alone_as_its_anchor_refuses_its_partner()
{
    // The proof decision 10.2 (b) asks for (the coordinator's ruling of
    // 2026-12-22 20:56): each member given a certificate a name-constrained
    // intermediate of the project's root issued, and that intermediate as
    // its one anchor, never the root. OpenSSL takes a chain to an anchor
    // that is no root only where it is asked to (`X509_V_FLAG_PARTIAL_CHAIN`,
    // `openssl verify -partial_chain`), and Kea asks no such thing: the
    // certificates are good -- each verifies to the intermediate where
    // partial chains are taken -- and Kea refuses its partner's all the
    // same, so the two never reach hot standby. The proof fails: the pair
    // keeps its own root (decision 0128), and 10.2 (b) goes back to the
    // owner.
    let members = members();
    let temporary = scratch("atomos-kea-intermediate-");
    let at = temporary.path();
    failover_credentials_of_the_project_root(at);
    let [certificate, _, anchor] = atomos_modules::kea::FAILOVER_CREDENTIALS;
    let script = format!(
        "{}\
         state gw-a HOT-STANDBY 250 && echo a=hot-standby || echo a=waiting\n\
         state gw-b HOT-STANDBY 10 && echo b=hot-standby || echo b=waiting\n\
         openssl verify -partial_chain -CAfile {at}/gw-b-credentials/{anchor} \
         {at}/gw-b-credentials/{certificate} >/dev/null 2>&1 && echo partial=verified \
         || echo partial=refused\n\
         openssl verify -CAfile {at}/gw-b-credentials/{anchor} \
         {at}/gw-b-credentials/{certificate} >/dev/null 2>&1 && echo whole=verified \
         || echo whole=refused\n",
        started(&members, at, false, ""),
        at = at.display(),
    );
    let (_, said) = contained(&[], &script);
    for outcome in [
        "a=waiting",
        "b=waiting",
        "partial=verified",
        "whole=refused",
    ] {
        assert!(said.contains(outcome), "{outcome}:\n{said}\n{}", logs(at));
    }
    let primary = std::fs::read_to_string(at.join("gw-a.log")).unwrap_or_default();
    assert!(
        primary.contains("certificate verify failed") && !primary.contains("to HOT-STANDBY state"),
        "{}",
        logs(at)
    );
}
