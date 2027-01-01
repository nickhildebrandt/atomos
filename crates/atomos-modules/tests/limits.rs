// SPDX-License-Identifier: Apache-2.0

//! Every opening has a limit, and the ruleset keeps it (§12, Q-036;
//! STD-SEC-53).
//!
//! A limit is part of what an opening is (`atomos_config::openings::Limit`,
//! no `Option`), decided by what the opening is for. Held here: the
//! firewall writes each opening's limit as the opening carries it; the
//! manual's table of limits and the firewall's page's table of declared
//! ports are the table the firewall writes from; every opening is made on
//! a port its kind lists; and the flood
//! oracle -- the image's own ruleset loaded where the router is, between
//! network namespaces of the test's own -- drops one source flooding an
//! opening above its ceiling while a second source is answered in full,
//! for every partition of the kinds of opening there are.

mod common;

use atomos_config::ipv6;
use atomos_config::openings::{
    Counting, ECHO, HANDSHAKES_BEGUN, Limit, Of, Opening, Ports, Source, declared_markdown, kinds,
    openings, table_markdown,
};
use atomos_config::schema::firewall::Protocol;

use common::files::rules;
use common::oracle::without;

/// The project: `private`, which the router serves, addresses handed out,
/// and `uplink`, its way out.
const PROJECT: &str = "domain: home.arpa\nnetworks:\n  - name: private\n    vlan: 20\n    \
     range: 192.168.10.0/24\n    dhcp: 192.168.10.100-192.168.10.200\n  - name: uplink\n    \
     internet: outbound\n";

/// The router: `private` served -- its resolver, its addresses, its clock
/// and echo -- `uplink` joined, SSH from `private`, and a service of the
/// operator's own on a TCP and a UDP port: an opening of each partition the
/// firewall keeps.
const ROUTER: &str = "vault:\n  unlock: passphrase\nnetworks:\n  - network: private\n    \
     role: provider\n  - network: uplink\ndns:\n  upstream: [9.9.9.9, 149.112.112.112]\nusers:\n  - name: nick\n    \
     service: false\nssh:\n  reachable_from: [private]\n  users:\n    - user: nick\n      keys:\n        \
     - ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIEx nick@x\nservices:\n  - name: page\n    \
     package: nginx\n    command: [/usr/sbin/nginx, -g, \"daemon off;\"]\n    \
     speaks: [http/8080, udp/8081]\n    reachable_from: [private]\n";

/// A project of two `WireGuard` networks the internet reaches through
/// `uplink` (the wireguard test's).
const TUNNELLED: &str = "domain: home.arpa\nnetworks:\n  - name: uplink\n    internet: exposed\n  \
     - name: vpn\n    range: 10.99.0.0/24\n    wireguard:\n      peers:\n        - name: \
     branch-office\n          address: 10.99.0.2\n          key: \
     AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8=\n";

/// Its gateway.
const GATEWAY: &str = "networks:\n  - network: uplink\n  - network: vpn\n    role: provider\n\
     dns:\n  upstream: [9.9.9.9, 149.112.112.112]\nvault:\n  unlock: passphrase\n";

/// What a flood oracle sends an opening's limit as: how the flood is made,
/// by what counts as one source and what is counted.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Partition {
    /// Datagrams from one address, each counted.
    Datagrams,
    /// Connections from one address, each counted once its handshake
    /// completed.
    Connections,
    /// Requests from one hardware address, before the client has an address.
    Hardware,
    /// `WireGuard` handshakes with one address, begun unanswered or
    /// answered, the tunnel's data uncounted.
    Handshakes,
}

/// The partition `limit` falls in on `protocol`.
const fn partition(limit: &Limit, protocol: Protocol) -> Partition {
    match (limit.by, limit.counting, protocol) {
        (Source::Hardware, ..) => Partition::Hardware,
        (Source::Address, Counting::HandshakeBegunOrAnswered, _) => Partition::Handshakes,
        (Source::Address, Counting::CompletedConnection, Protocol::Tcp) => Partition::Connections,
        (Source::Address, _, _) => Partition::Datagrams,
    }
}

/// The router, built: its configuration and its ruleset.
fn built_router() -> (atomos_config::schema::Config, String) {
    let built = common::built_on(PROJECT, ROUTER);
    let written = rules(&built.image);
    (built.config, written)
}

/// The gateway of [`TUNNELLED`], built: its configuration and its ruleset.
fn built_gateway() -> (atomos_config::schema::Config, String) {
    let built = common::built_on(TUNNELLED, GATEWAY);
    let written = rules(&built.image);
    (built.config, written)
}

/// The page `page`, named from this crate's directory, with the table that
/// first follows its line `after` -- from its first row to the blank line
/// that ends it -- made anew as `table`, and held as the page's golden.
fn table_held(page: &str, after: &str, table: &str) {
    let page = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join(page);
    let said = std::fs::read_to_string(&page).expect("the page");
    let line = said
        .find(after)
        .expect("the page holds the line its table follows");
    let start = said[line..]
        .find("\n| ")
        .map(|row| line + row + 1)
        .expect("a table follows the line");
    let end = said[start..]
        .find("\n\n")
        .map_or(said.len(), |blank| start + blank + 1);
    let made = format!("{}{table}{}", &said[..start], &said[end..]);
    atomos_testkit::golden::held(&page, made);
}

#[test]
fn the_manual_s_table_of_limits_is_the_table_the_firewall_writes_from() {
    // Verifies: STD-SEC-53
    // Class: C.
    // §12: "what a good value is belongs in the documentation of the service
    // it protects". Technique: golden comparison (oracle: `openings::table`,
    // the firewall's own source of every number and port).
    table_held(
        "../../manual/src/concepts/rate-limits-and-floods.md",
        "## A ceiling per client",
        &table_markdown(),
    );
}

#[test]
fn the_firewall_s_declared_ports_are_the_list_the_ruleset_is_written_from() {
    // Verifies: REQ-MODULE-7
    // Class: C.
    // The module's page's "Declared ports": every service an image can open,
    // with its ports, said once. Technique: golden comparison (oracle:
    // `openings::table`, the one list the ruleset and the scans are made
    // from).
    table_held(
        "../../docs/modules/firewall.md",
        "## Declared ports",
        &declared_markdown(),
    );
}

#[test]
fn every_opening_s_rule_carries_the_limit_the_opening_does() {
    // Verifies: STD-SEC-53
    // Class: P.
    // A limit per source on every service, a `WireGuard` access's among them.
    // Technique: property over every opening of the router and of the
    // gateway (oracle: the opening's own `Limit`, rendered as nft(8) says
    // `limit rate over`, and what each counting matches spelled here).
    for (config, written) in [built_router(), built_gateway()] {
        let all = openings(&config);
        assert!(!all.is_empty(), "{written}");
        for opening in &all {
            let key = match opening.limit().by {
                Source::Address => "ip saddr",
                Source::Hardware => "ether saddr",
            };
            let (new, refused) = match opening.limit().counting {
                Counting::EveryPacket => ("", " drop"),
                // Its first packet after the handshake, not yet counted,
                // marked counted; over the ceiling marked refused and reset.
                Counting::CompletedConnection => (
                    " meta nfproto ipv4 ct state established ct direction original ct expiration \
                     > 1m ct mark & 0x40000000 == 0x00000000 ct mark set ct mark | 0x40000000",
                    " ct mark set ct mark | 0x80000000 reject with tcp reset",
                ),
                // The first 32 bits of the datagram's payload: message type
                // 1 and three reserved zeros (the protocol's section 5.4.2),
                // from an address WireGuard has not answered.
                Counting::HandshakeBegunOrAnswered => {
                    (" @th,64,32 0x1000000 ip saddr != @", " drop")
                }
                // A flow of the pods' tunnel at its first packet.
                Counting::NewFlow => (" ct state new", " drop"),
            };
            let rule = format!(
                "{} dport {}{new}",
                opening.protocol().word(),
                opening.port()
            );
            let limit = format!(
                "{{ {key} limit rate over {} }}{refused}",
                opening.limit().nft()
            );
            assert!(
                written
                    .lines()
                    .any(|line| line.contains(&rule) && line.contains(&limit)),
                "no rule keeps {rule}...{limit} for {opening:?}:\n{written}"
            );
        }
    }
    let (_, written) = built_router();
    let echo = format!(
        "icmp type echo-request update @echo.private {{ ip saddr limit rate over {} }} drop",
        ECHO.nft()
    );
    assert!(written.contains(&echo), "{echo}:\n{written}");
}

/// Every configuration the properties over openings walk: the router, the
/// gateway, the gateway with its access's port written, and a router at one
/// end of a link between sites.
fn walked_configurations() -> Vec<atomos_config::schema::Config> {
    let written = TUNNELLED.replace(
        "wireguard:\n      peers:",
        "wireguard:\n      port: 51900\n      peers:",
    );
    vec![
        built_router().0,
        built_gateway().0,
        common::on(&written, GATEWAY),
        common::linked_router(),
    ]
}

/// The ports `config` writes for an opening `of` over `protocol` whose port
/// the configuration chooses, read from its own field: an access's `port`
/// or `WireGuard`'s own, a link's, a service's `speaks`. None for a kind
/// whose ports atomos fixes.
fn written_ports(config: &atomos_config::schema::Config, of: &Of, protocol: Protocol) -> Vec<u16> {
    match of {
        Of::WireGuard(network) => config
            .wireguard
            .iter()
            .filter(|access| access.network.value == *network)
            .map(atomos_config::schema::wireguard::WireGuard::port_or_default)
            .collect(),
        Of::Link(name) => config
            .links
            .iter()
            .filter(|link| link.name == *name)
            .map(|link| link.port)
            .collect(),
        Of::Service(name) => config
            .services
            .iter()
            .filter(|service| service.name.value == *name)
            .flat_map(|service| service.ports().map(|(port, _)| port).collect::<Vec<_>>())
            .filter(|port| port.protocol == protocol)
            .map(|port| port.number)
            .collect(),
        _ => Vec::new(),
    }
}

#[test]
fn every_opening_is_made_on_a_port_its_kind_lists_or_its_configuration_writes() {
    // Verifies: REQ-FIREWALL-15
    // Class: P.
    // One list of ports, which the ruleset, the scans and the tables read.
    // Technique: property over every opening of four configurations, an
    // access's port unwritten and written, a link's and a service's (oracle:
    // `Of::ports` for a port atomos fixes, with what answers there; the
    // configuration's own field for one it chooses).
    let mut chosen = Vec::new();
    for config in walked_configurations() {
        for opening in openings(&config) {
            match opening.of().ports(opening.protocol()) {
                Ports::Fixed(fixed) => assert!(
                    fixed.iter().any(|(port, what)| {
                        *port == opening.port() && opening.because().starts_with(what)
                    }),
                    "{opening:?} is none of {fixed:?}"
                ),
                Ports::Written { .. } => {
                    let written = written_ports(&config, opening.of(), opening.protocol());
                    assert!(
                        written.contains(&opening.port()),
                        "{opening:?} is none of {written:?}"
                    );
                    chosen.push((opening.of().named(opening.protocol()), opening.port()));
                }
            }
        }
    }
    // Each way of choosing a port was walked: WireGuard's own and one
    // written, a link's, a service's over each protocol.
    for walked in [
        ("WireGuard access", 51_820),
        ("WireGuard access", 51_900),
        ("An operator's service over TCP", 8080),
        ("An operator's service over UDP", 8081),
    ] {
        assert!(chosen.contains(&walked), "{walked:?}: {chosen:?}");
    }
    assert!(
        chosen
            .iter()
            .any(|(named, _)| *named == "WireGuard link between sites"),
        "{chosen:?}"
    );
}

#[test]
fn every_opening_is_made_where_its_kind_says_it_is_reached_from() {
    // Verifies: REQ-MODULE-7
    // Class: P.
    // The tables' "From" is where `openings` makes each opening. Technique:
    // property over every opening of four configurations (oracle: the field
    // each opening is asked for at, its origin -- a network's role, or a
    // `reachable_from` -- which its kind's `reached_from` names).
    let mut fields = std::collections::BTreeSet::new();
    for config in walked_configurations() {
        for opening in openings(&config) {
            let field = opening.origin().field();
            let named = match field {
                "networks.role" => "`provider`",
                "ssh.reachable_from" | "updates.reachable_from" | "services.reachable_from" => {
                    field
                }
                _ => continue,
            };
            let from = opening.of().reached_from();
            assert!(from.contains(named), "{opening:?}: {from}");
            fields.insert(field.to_owned());
        }
    }
    for field in [
        "networks.role",
        "ssh.reachable_from",
        "services.reachable_from",
    ] {
        assert!(fields.contains(field), "{field}: {fields:?}");
    }
}

#[test]
fn a_tunnel_s_handshakes_are_counted_by_the_ruleset_and_its_data_is_not() {
    // Verifies: STD-SEC-53
    // Class: P.
    // Q-036, every service per client, always -- beside M4.55, a `WireGuard`
    // port the internet reaches kept from the tracker. Technique: state
    // partition of a tunnel's datagrams, handshake initiation against the
    // rest (oracle: the protocol's message types, section 5.4: an
    // initiation is the one that begins with 1 and three zeros).
    let (config, written) = built_gateway();
    let tunnels: Vec<Opening> = openings(&config)
        .into_iter()
        .filter(|opening| matches!(opening.of(), Of::WireGuard(_)))
        .collect();
    assert!(!tunnels.is_empty(), "{written}");
    for tunnel in tunnels {
        assert_eq!(tunnel.limit().counting, Counting::HandshakeBegunOrAnswered);
        let port = format!("udp dport {}", tunnel.port());
        let limited: Vec<&str> = written
            .lines()
            .filter(|line| line.contains(&port) && line.contains("limit rate over"))
            .collect();
        // Once over IPv4, and once more over IPv6 where IPv6 may be on its
        // network (A-6), and never a datagram of the tunnel's data counted.
        let families = 1 + usize::from(ipv6::permitted_on(&config, tunnel.network()));
        assert_eq!(limited.len(), families, "{written}");
        for line in limited {
            assert!(
                line.contains(&format!("{port} @th,64,32 0x1000000 ip"))
                    && line.contains("saddr != @wireguard.vpn")
                    && line.contains("limit rate over 60/second burst 256 packets"),
                "{line}"
            );
        }
        // What WireGuard answers is counted per address it goes to, and
        // the address recorded as answered; its own initiations record it
        // too, its cookie replies never (attack-r9-1): counted apart.
        let sport = format!("udp sport {}", tunnel.port());
        for (answers, set) in [
            (
                "@th,64,32 0x2000000",
                "@wireguard.vpn.answers { ip daddr limit rate over 60/second burst 256 packets } drop",
            ),
            (
                "@th,64,32 0x2000000",
                "@wireguard.vpn.answered { ip daddr }",
            ),
            (
                "@th,64,32 0x1000000",
                "@wireguard.vpn.answered { ip daddr }",
            ),
            (
                "@th,64,32 0x3000000",
                "@wireguard.vpn.cookies { ip daddr limit rate over 60/second burst 256 packets } drop",
            ),
        ] {
            let rule = format!("{sport} {answers} update {set}");
            assert!(written.contains(&rule), "{rule}:\n{written}");
        }

        assert!(
            written
                .lines()
                .any(|line| line.contains(&port) && line.contains("notrack")),
            "{written}"
        );
    }
}

#[test]
fn every_kind_of_opening_falls_in_a_partition_the_flood_oracle_floods() {
    // Verifies: STD-SEC-53
    // Class: T.
    // A flood claim for every service. Technique: equivalence partitioning
    // over `kinds()`, exhaustive over `Of` by atomos-config's own test
    // (oracle: the partitions the router's and the gateway's openings
    // cover, which the flood below floods each of).
    let (router, _) = built_router();
    let (gateway, _) = built_gateway();
    let flooded: Vec<Partition> = flooded_openings(&router, &gateway)
        .iter()
        .map(|opening| partition(opening.limit(), opening.protocol()))
        .collect();
    for (of, protocol) in kinds() {
        let partition = partition(&Limit::of(&of, protocol), protocol);
        assert!(
            flooded.contains(&partition),
            "{of:?} over {protocol:?} falls in {partition:?}, which the oracle floods nowhere"
        );
    }
}

/// What the flood oracle floods: every opening of the router, on
/// `private`, and the `WireGuard` openings of the gateway, on the network
/// the internet reaches it by.
fn flooded_openings(
    router: &atomos_config::schema::Config,
    gateway: &atomos_config::schema::Config,
) -> Vec<Opening> {
    openings(router)
        .into_iter()
        .chain(
            openings(gateway)
                .into_iter()
                .filter(|opening| matches!(opening.of(), Of::WireGuard(_))),
        )
        .collect()
}

/// `word` as one word of `sh`'s, whatever it holds.
fn single_quoted(word: &str) -> String {
    format!("'{}'", word.replace('\'', "'\\''"))
}

#[test]
#[ignore = "an oracle: needs the pinned nft, and unshare, and the mechanism stage runs it"]
fn every_limit_claimed_holds_on_the_loaded_ruleset_and_fails_once_broken() {
    // Verifies: STD-SEC-53
    // Class: P.
    // Each `firewall:limit` claim a machine is held to, asked as the prober
    // asks it -- of `nft -t list ruleset`, nft's own listing of the ruleset
    // the image loads, its named sets' elements left out, never of the file
    // written. Technique: a metamorphic triple per claim, held, broken by
    // its own breaker, mended; and a `WireGuard` port's claim asked of the
    // ruleset without the count of what `WireGuard` answers, and without
    // that of its cookie replies, each of which fails (oracle: nft(8)'s
    // listing, which spells a burst and a payload match its own way).
    for (config, written) in [built_router(), built_gateway()] {
        let claims: Vec<_> = atomos_config::expectations::derive(&config)
            .into_iter()
            .filter(|claim| claim.id.starts_with("firewall:limit/"))
            .collect();
        assert_eq!(
            claims.len(),
            openings(&config)
                .iter()
                .map(|opening| (opening.network(), opening.protocol(), opening.port()))
                .collect::<std::collections::BTreeSet<_>>()
                .len(),
            "a claim for each opening's rule"
        );
        let file = tempfile::Builder::new()
            .suffix(".conf")
            .tempfile_in(env!("CARGO_TARGET_TMPDIR"))
            .expect("a file of the test's own");
        std::fs::write(file.path(), &written).expect("a writable temporary directory");
        let (unanswered, tunnelled) = uncounted(&config, &written, ".answers");
        let (uncookied, _) = uncounted(&config, &written, ".cookies");
        // nftables is the image's, Debian's pinned, laid over the
        // machine's (decision 0077).
        let mut script = format!(
            "PATH=/usr/sbin:/usr/bin:/sbin:/bin\n{}\nmount -t tmpfs tmpfs /run\nnft -f \"$1\"\n",
            atomos_testkit::oracle::laid_over()
        );
        let asked = |id: &str, step: &str, command: &str| {
            format!(
                "if sh -c {} >/dev/null 2>&1; then echo \"{id} {step} held\"; else echo \"{id} \
                 {step} failed\"; fi\n",
                single_quoted(command)
            )
        };
        let (mut unanswered_asked, mut uncookied_asked) = (String::new(), String::new());
        for claim in &claims {
            let atomos_config::expectations::Check::CommandSucceeds { argv } = &claim.check else {
                panic!("{} is a command's: {:?}", claim.id, claim.check);
            };
            let [sh, dash_c, command] = argv.as_slice() else {
                panic!("{} is `sh -c` of one script: {argv:?}", claim.id);
            };
            assert_eq!((sh.as_str(), dash_c.as_str()), ("sh", "-c"));
            let (breaks, mends) = commands(claim);
            script.push_str(&asked(&claim.id, "before", command));
            script.push_str(&asked(&claim.id, "breaking", breaks));
            script.push_str(&asked(&claim.id, "broken", command));
            script.push_str(&asked(&claim.id, "mending", mends));
            script.push_str(&asked(&claim.id, "mended", command));
            if tunnelled.contains(&claim.id) {
                unanswered_asked.push_str(&asked(&claim.id, "answers-uncounted", command));
                uncookied_asked.push_str(&asked(&claim.id, "cookies-uncounted", command));
            }
        }
        script.push_str("nft -f \"$2\"\n");
        script.push_str(&unanswered_asked);
        script.push_str("nft -f \"$3\"\n");
        script.push_str(&uncookied_asked);
        let ran = atomos_testkit::run::command("timeout")
            .args([
                "120",
                "unshare",
                "--map-root-user",
                "--mount",
                "--net",
                "sh",
                "-c",
                &script,
                "sh",
            ])
            .arg(file.path())
            .arg(unanswered.path())
            .arg(uncookied.path())
            .output()
            .expect("timeout and unshare are installed");
        let said = format!(
            "{}{}",
            String::from_utf8_lossy(&ran.stdout),
            String::from_utf8_lossy(&ran.stderr)
        );
        assert!(ran.status.success(), "{said}");
        let expected = expected_of(&claims, &tunnelled);
        assert_eq!(said.lines().collect::<Vec<_>>(), expected, "{said}");
    }
}

/// What the script says of `claims`: each held, broken, and mended, and
/// each of `tunnelled` among them failed without the count of `WireGuard`'s
/// answers and without that of its cookie replies.
fn expected_of(
    claims: &[atomos_config::expectations::Expectation],
    tunnelled: &[String],
) -> Vec<String> {
    claims
        .iter()
        .flat_map(|claim| {
            [
                ("before", "held"),
                ("breaking", "held"),
                ("broken", "failed"),
                ("mending", "held"),
                ("mended", "held"),
            ]
            .map(|(step, verdict)| format!("{} {step} {verdict}", claim.id))
        })
        .chain(
            ["answers-uncounted", "cookies-uncounted"]
                .iter()
                .flat_map(|step| {
                    claims
                        .iter()
                        .filter(|claim| tunnelled.contains(&claim.id))
                        .map(move |claim| format!("{} {step} failed", claim.id))
                }),
        )
        .collect()
}

/// What breaks `claim` and what mends it: commands, and a breaking that
/// fails it otherwise.
fn commands(claim: &atomos_config::expectations::Expectation) -> (&str, &str) {
    let atomos_config::expectations::Breaker::Commands {
        breaks,
        mends,
        outcome,
    } = &claim.breaker
    else {
        panic!("{} is broken by commands: {:?}", claim.id, claim.breaker);
    };
    assert_eq!(
        *outcome,
        atomos_test_world::answer::Outcome::Otherwise,
        "{}",
        claim.id
    );
    (breaks.as_str(), mends.as_str())
}

/// The ruleset `written` of `config` without what the output chain counts
/// in the sets named `counts` -- what `WireGuard` answers, or its cookie
/// replies --, in a file of the test's own, and the claims of `config`'s
/// `WireGuard` ports, which fail on it (review 1 of attack-r9-1, finding
/// 3): every answered peer would then be without a ceiling, or any number
/// of cookie replies sent to it.
fn uncounted(
    config: &atomos_config::schema::Config,
    written: &str,
    counts: &str,
) -> (tempfile::NamedTempFile, Vec<String>) {
    let file = tempfile::Builder::new()
        .suffix(".conf")
        .tempfile_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a file of the test's own");
    std::fs::write(
        file.path(),
        mutated(written, |line| {
            if line.contains(&format!("{counts} {{ ip")) && line.contains(" update @") {
                return Vec::new();
            }
            vec![line.to_owned()]
        }),
    )
    .expect("a writable temporary directory");
    let tunnelled = openings(config)
        .iter()
        .filter(|opening| opening.limit().counting == Counting::HandshakeBegunOrAnswered)
        .map(|opening| {
            format!(
                "firewall:limit/{}/{}/{}",
                opening.network(),
                opening.protocol().word(),
                opening.port()
            )
        })
        .collect::<Vec<_>>();
    assert_eq!(
        tunnelled.is_empty(),
        !written.contains(&format!("{counts} {{")),
        "a WireGuard port's claim asked without its count in {counts}:\n{tunnelled:?}"
    );
    (file, tunnelled)
}

/// One line of the oracle's: `<kind>/<port> <side> sent: <n> in <s>
/// answered: <n>`, as the numbers it says.
fn said_of(said: &str, opening: &str, side: &str) -> (u32, f64, u32) {
    let prefix = format!("{opening} {side} sent: ");
    let line = said
        .lines()
        .find_map(|line| line.strip_prefix(&prefix))
        .unwrap_or_else(|| panic!("nothing said of {opening} from {side}:\n{said}"));
    let words: Vec<&str> = line.split_whitespace().collect();
    match words.as_slice() {
        [sent, "in", took, "answered:", answered] => (
            sent.parse().expect("a count"),
            took.parse().expect("seconds"),
            answered.parse().expect("a count"),
        ),
        _ => panic!("{line:?} is not what the oracle says"),
    }
}

/// What the oracle says of a TCP line's `side`: the entries the machine's
/// connection table holds established of its connections, while the side
/// holds every one it was not greeted on.
fn established_of(said: &str, opening: &str, side: &str) -> u32 {
    said.lines()
        .find_map(|line| line.strip_prefix(&format!("{opening} {side} established: ")))
        .unwrap_or_else(|| panic!("nothing said of {opening}'s table from {side}:\n{said}"))
        .parse()
        .expect("a count")
}

/// What the oracle says of `floods` against `ruleset`, loaded where the
/// machine is on `network`, with `environment` set for it. The script is
/// read by a shell [`common::oracle::NAMESPACED`] is defined in, which it
/// makes each of its namespaces with.
fn asked_of_the_oracle(
    ruleset: &str,
    network: &str,
    floods: &str,
    environment: &[(&str, &str)],
) -> String {
    let file = tempfile::Builder::new()
        .suffix(".conf")
        .tempfile_in(env!("CARGO_TARGET_TMPDIR"))
        .expect("a file of the test's own");
    std::fs::write(file.path(), ruleset).expect("a writable temporary directory");
    let script = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/tests/fixtures/limits/flood.sh"
    );
    let asked = atomos_testkit::run::command("timeout")
        .args([
            "170",
            "unshare",
            "--map-root-user",
            "--net",
            "--mount",
            "sh",
            "-c",
        ])
        .arg(common::oracle::laid_over_then_script())
        .arg(script)
        .arg(file.path())
        .env("FLOODS", floods)
        .env("NETWORK", network)
        .envs(environment.iter().copied())
        .output()
        .expect("timeout, unshare and sh are installed");
    format!(
        "{}{}",
        String::from_utf8_lossy(&asked.stdout),
        String::from_utf8_lossy(&asked.stderr)
    )
}

/// The oracle's lines for `openings` -- a TCP opening's twice, its
/// connections ending their handshakes with an acknowledgement and with
/// the request and the FIN in one segment --, and an echo where `echoed`:
/// each flooded from `a` with three times its burst, twenty more where the
/// burst is small, and asked by `b` its burst -- with the limit each is
/// held to.
fn floods(openings: &[Opening], echoed: bool) -> Vec<(String, String, Limit)> {
    let mut out: Vec<(String, String, Limit)> = openings
        .iter()
        .flat_map(|opening| {
            let kinds: &[&str] = match partition(opening.limit(), opening.protocol()) {
                Partition::Datagrams => &["udp"],
                // A connection counted once whatever ends its handshake: an
                // acknowledgement, or the request and the FIN in one
                // segment, which leaves the tracker's entry a closing
                // connection's time (the coordinator's condition on
                // attack-r9-1, 2026-12-30).
                Partition::Connections => &["tcp", "finned"],
                Partition::Hardware => &["dhcp"],
                Partition::Handshakes => &["wireguard"],
            };
            kinds
                .iter()
                .map(move |kind| (*kind, opening.port(), *opening.limit()))
        })
        .chain(echoed.then_some(("echo", 0, ECHO)))
        .map(|(kind, port, limit)| {
            let burst = limit.burst.get();
            let from_a = (3 * burst).max(burst + 20);
            (
                format!("{kind}/{port}"),
                format!("{kind} {port} {from_a} {burst}"),
                limit,
            )
        })
        .collect();
    out.sort_by(|one, other| one.0.cmp(&other.0));
    out.dedup_by(|one, other| one.0 == other.0);
    out
}

/// The most a source of `limit` can have been let through in `took`
/// seconds of sending: its burst, what refilled meanwhile, and two for the
/// rounding of the kernel's token bucket.
fn ceiling(limit: &Limit, took: f64) -> f64 {
    let refilled = f64::from(limit.rate.get()) * took / f64::from(limit.per.seconds());
    f64::from(limit.burst.get()) + refilled.ceil() + 2.0
}

/// What the oracle says of a tunnel's port beside its floods: `b`'s
/// handshake, begun while `a` floods the port, and the datagrams `b` sent
/// through the tunnel once it stood, with how long that took and how many
/// the machine's end received.
fn the_tunnel_said(said: &str, opening: &str) -> (bool, u32, f64, u32) {
    let handshake = said
        .lines()
        .find_map(|line| line.strip_prefix(&format!("{opening} b handshake: ")))
        .unwrap_or_else(|| panic!("nothing said of {opening}'s handshake:\n{said}"));
    let line = said
        .lines()
        .find_map(|line| line.strip_prefix(&format!("{opening} b tunnelled: ")))
        .unwrap_or_else(|| panic!("nothing said of {opening}'s tunnel:\n{said}"));
    let words: Vec<&str> = line.split_whitespace().collect();
    match words.as_slice() {
        [sent, "in", took, "received:", received] => (
            handshake == "completed",
            sent.parse().expect("a count"),
            took.parse().expect("seconds"),
            received.parse().expect("a count"),
        ),
        _ => panic!("{line:?} is not what the oracle says"),
    }
}

#[test]
#[ignore = "an oracle: needs the pinned nft, ip, wg, ping and python3, and nsenter and unshare, and the mechanism stage runs it"]
fn a_source_flooding_an_opening_is_dropped_above_its_ceiling_and_another_is_answered_in_full() {
    // Verifies: STD-SEC-53
    // Class: P.
    // §12: "a single client must never be able to trigger a limit for
    // everybody else" -- and a tunnel's handshake begun beside a flood of
    // them, its data never counted. Technique: boundary of the token bucket
    // per opening, and a metamorphic pair: the same flood against the
    // ruleset without its limits lets everything through; and a breaker,
    // a connection over its ceiling dropped instead of reset, which the
    // machine's connection table tells apart (oracle: the bucket's
    // arithmetic, burst + rate x time, WireGuard's own handshake between
    // namespaces of the test's own, and the kernel's table as ctnetlink
    // lists it).
    let (router, written) = built_router();
    let router_rules = written.clone();
    let (gateway, tunnelling) = built_gateway();
    let tunnels: Vec<Opening> = flooded_openings(&router, &gateway)
        .into_iter()
        .filter(|opening| matches!(opening.of(), Of::WireGuard(_)))
        .collect();
    let uplink = tunnels
        .first()
        .map(|tunnel| tunnel.network().to_owned())
        .expect("the gateway is reached by a tunnel");
    for (ruleset, network, floods) in [
        (written, "private", floods(&openings(&router), true)),
        (tunnelling, uplink.as_str(), floods(&tunnels, false)),
    ] {
        let lines = flood_lines(&floods);
        // A source's ceiling is its opening's, whatever ends its
        // connections: the finned floods are asked of a machine of their
        // own, so that neither line of a port spends the other's.
        let (finned, rest): (Vec<_>, Vec<_>) = floods
            .iter()
            .cloned()
            .partition(|(opening, _, _)| opening.starts_with("finned/"));
        let said: String = [rest, finned]
            .iter()
            .filter(|part| !part.is_empty())
            .map(|part| asked_of_the_oracle(&ruleset, network, &flood_lines(part), &[]))
            .collect();
        held_to_their_ceilings(&said, &floods);

        // The same floods, the limits taken out: each goes through whole,
        // so that every bound above is seen to be the ruleset's.
        let open = without(&ruleset, "limit rate over");
        let unlimited = asked_of_the_oracle(&open, network, &lines, &[]);
        for (opening, _, limit) in &floods {
            let (sent, took, answered) = said_of(&unlimited, opening, "a");
            assert!(
                f64::from(answered) > ceiling(limit, took).min(f64::from(sent - 1)),
                "{opening}: {answered} of {sent} through with no limit written:\n{unlimited}"
            );
        }
    }
    refused_kept_told_apart(&router, &router_rules);
}

/// The breaker of a connection's refusal, told apart by the machine's
/// connection table: a connection over its ceiling dropped instead of
/// reset leaves its entry established, which the tracker keeps five days,
/// so that a flood of them fills the table (decision 2 of review 1 of
/// attack-r9-1).
fn refused_kept_told_apart(router: &atomos_config::schema::Config, written: &str) {
    let dropped = written.replace(
        " ct mark set ct mark | 0x80000000 reject with tcp reset",
        " ct mark set ct mark | 0x80000000 drop",
    );
    assert_ne!(dropped, written);
    let connections: Vec<_> = floods(&openings(router), false)
        .into_iter()
        .filter(|(opening, _, _)| opening.starts_with("tcp/"))
        .collect();
    let said = asked_of_the_oracle(&dropped, "private", &flood_lines(&connections), &[]);
    for (opening, _, limit) in &connections {
        let (sent, took, answered) = said_of(&said, opening, "a");
        let established = established_of(&said, opening, "a");
        assert!(
            f64::from(established) > ceiling(limit, took) - f64::from(answered),
            "{opening}: {established} of a's {sent} connections left established with those \
             over the ceiling dropped, {answered} greeted:\n{said}"
        );
    }
}

/// The oracle's `FLOODS`: each of `floods`' lines, one a line.
fn flood_lines(floods: &[(String, String, Limit)]) -> String {
    floods
        .iter()
        .fold(String::new(), |mut lines, (_, line, _)| {
            lines.push_str(line);
            lines.push('\n');
            lines
        })
}

/// What the oracle `said` of each of `floods`, against a ruleset with its
/// limits: the first source let through its burst and no more than its
/// ceiling, the second answered in full -- and a tunnel's handshake begun
/// beside a flood of them, its data never counted.
fn held_to_their_ceilings(said: &str, floods: &[(String, String, Limit)]) {
    for (opening, line, limit) in floods {
        let (sent, took, answered) = said_of(said, opening, "a");
        assert!(
            answered >= limit.burst.get().min(sent) && f64::from(answered) <= ceiling(limit, took),
            "{opening} ({line}): {answered} of {sent} through in {took} s, against a burst of {} \
             and {} a {}:\n{said}",
            limit.burst,
            limit.rate,
            limit.per.word()
        );
        if opening.starts_with("tcp/") {
            // Of the connections let through, those a was not greeted on
            // and holds; of those refused, none (decision 2 of review 1
            // of attack-r9-1).
            let established = established_of(said, opening, "a");
            assert!(
                f64::from(established) <= ceiling(limit, took) - f64::from(answered),
                "{opening}: {established} of a's {sent} connections left established in the \
                 machine's table, {answered} of them greeted:\n{said}"
            );
        }
        let (asked, _, answered) = said_of(said, opening, "b");
        assert_eq!(
            answered, asked,
            "{opening}: a second source, after the first one's flood, is answered in full:\n{said}"
        );
        if opening.starts_with("wireguard/") {
            let (completed, sent, took, received) = the_tunnel_said(said, opening);
            assert!(
                completed,
                "{opening}: b's handshake, while a floods:\n{said}"
            );
            // More than a source's ceiling of handshakes, every one of
            // them received: the tunnel's data is not what is counted.
            assert!(
                f64::from(sent) > ceiling(limit, took) && received == sent,
                "{opening}: {received} of {sent} through the tunnel in {took} s:\n{said}"
            );
        }
    }
}

#[test]
#[ignore = "an oracle: needs nftables, ip, wg, nsenter, unshare, ping and python3, and the mechanism stage runs it"]
fn a_source_flooding_an_opening_is_counted_once_its_namespaces_are_there_whatever_its_server_takes()
{
    // What a loaded machine did to the oracle by chance, done on purpose:
    // every `unshare` held back a second before it unshares anything, and
    // each server taking nothing of what it is sent, as one a machine gives
    // no processor takes nothing until its socket's buffer is full and
    // then loses the rest. A card moved before its namespace is there
    // lands in the machine's own; a count of what the server took is short
    // of what the ruleset let in. The oracle waits for each namespace and
    // counts what the ruleset let in where the kernel judged it, and the
    // datagrams' openings are held to their ceilings as above. The wait for
    // the flood's mark is not broken here: nothing holds a processor's
    // queue of packets taken in back on demand, and the mark's wait rests
    // on the kernel handling that queue in order.
    let (router, written) = built_router();
    let floods: Vec<_> = floods(&openings(&router), false)
        .into_iter()
        .filter(|(opening, _, _)| opening.starts_with("udp/") || opening.starts_with("dhcp/"))
        .collect();
    assert!(!floods.is_empty(), "the router has openings of datagrams");
    let searched = std::env::var_os("PATH").expect("a PATH");
    let found = |program: &str| {
        std::env::split_paths(&searched)
            .map(|directory| directory.join(program))
            .find(|at| at.is_file())
            .unwrap_or_else(|| panic!("{program} is installed"))
            .to_str()
            .expect("a path in UTF-8")
            .to_owned()
    };
    let held = common::oracle::scratch("atomos-limits-held");
    // Written by a process of its own (§5d rule 36).
    atomos_testkit::executable::write(
        held.path().join("unshare"),
        format!("#!/bin/sh\nsleep 1\nexec '{}' \"$@\"\n", found("unshare")),
        0o755,
    );
    // A server says `listening` in the file it is handed sixth, where it
    // is handed one, and takes nothing.
    atomos_testkit::executable::write(
        held.path().join("python3"),
        format!(
            "#!/bin/sh\n\
             case \"$1\" in */listen.py) ;; *) exec '{}' \"$@\" ;; esac\n\
             if [ \"$#\" -ge 6 ]; then eval \"told=\\${{$#}}\"; echo listening > \"$told\"; fi\n\
             exec sleep 30\n",
            found("python3")
        ),
        0o755,
    );
    let path = std::env::join_paths(
        std::iter::once(held.path().to_owned()).chain(std::env::split_paths(&searched)),
    )
    .expect("a PATH");
    let said = asked_of_the_oracle(
        &written,
        "private",
        &flood_lines(&floods),
        &[("PATH", path.to_str().expect("a PATH in UTF-8"))],
    );
    held_to_their_ceilings(&said, &floods);
}

/// How many machines behind one address begin the clock's key exchange in
/// one instant: twenty, the people of an office starting after a power cut
/// or at nine in the morning (decision 0465) -- named here, not read from
/// the limit, so that a ceiling lowered beneath them is red.
const BEHIND_ONE_ADDRESS: u32 = 20;

#[test]
#[ignore = "an oracle: needs the pinned nft, ip and python3, and nsenter and unshare, and the mechanism stage runs it"]
fn the_machines_behind_one_address_all_agree_their_clock_s_keys_at_once() {
    // Verifies: STD-SEC-53
    // Class: P.
    // Decision 0465: an address is not a person. Twenty machines behind
    // one address, starting at once, each begin the clock's key exchange
    // (RFC 8915) in the same instant, and every one is served: each
    // connection counted once its handshake completed, on its first
    // packet past it, and greeted by the server. Technique: boundary
    // value at the decision's twenty, and a breaker -- the key exchange's
    // numbers before, a person's thirty a minute and ten at once -- under
    // which the connections past ten are refused with a reset (oracle:
    // TCP's handshake between namespaces of the test's own, the server's
    // greeting within 0.8 s, before any SYN is sent again).
    let (router, written) = built_router();
    let keys = openings(&router)
        .into_iter()
        .find(|opening| opening.network() == "private" && matches!(opening.of(), Of::ClockKeys))
        .expect("the router serves the clock's keys on private");
    let port = keys.port();
    let opening = format!("tcp/{port}");
    let line = format!("tcp {port} {BEHIND_ONE_ADDRESS} 1\n");
    let said = asked_of_the_oracle(&written, "private", &line, &[]);
    let (sent, took, answered) = said_of(&said, &opening, "a");
    assert!(
        sent == BEHIND_ONE_ADDRESS && answered == sent,
        "{opening}: {answered} of {sent} machines behind one address greeted, begun in {took} \
         s:\n{said}"
    );

    // A person's numbers, as the key exchange had them: ten greeted, the
    // rest refused.
    let counted = keys.limit().nft();
    let person = mutated(&written, |rule| {
        vec![if rule.contains(&format!("tcp dport {port} ")) {
            rule.replace(&counted, "30/minute burst 10 packets")
        } else {
            rule.to_owned()
        }]
    });
    assert_ne!(person, written);
    let said = asked_of_the_oracle(&person, "private", &line, &[]);
    let (sent, _, answered) = said_of(&said, &opening, "a");
    assert!(
        answered < sent,
        "{opening}: {answered} of {sent} greeted at a person's ceiling:\n{said}"
    );
}

/// What the oracle says, with `FORGED` set, of `floods` against `ruleset`
/// loaded where the machine is on `network`: what a forger sending in
/// `b`'s name did to `b` (flood.sh).
fn forged_of_the_oracle(
    ruleset: &str,
    network: &str,
    floods: &[(String, String, Limit)],
) -> String {
    asked_of_the_oracle(ruleset, network, &flood_lines(floods), &[("FORGED", "1")])
}

/// The floods of `openings` a forger sends in another's name: each TCP
/// opening's connections and each `WireGuard` port's handshakes -- every
/// opening whose sender can prove its address.
fn provable(openings: &[Opening]) -> Vec<(String, String, Limit)> {
    floods(openings, false)
        .into_iter()
        .filter(|(opening, _, _)| opening.starts_with("tcp/") || opening.starts_with("wireguard/"))
        .collect()
}

/// What the oracle `said` of `b` under a forger's floods in its name: each
/// connection b asked answered, though `a` began three times b's burst of
/// them as b first, none of which `a` saw answered; b's tunnel's handshake
/// completed in the middle of a storm of initiations sent as b, once
/// WireGuard had answered b; of a storm of cookie replies to b, as many let
/// go as the port's ceiling and no more, b's handshake completed in the
/// middle of it; and b's valid initiations past the port's ceiling answered
/// up to that ceiling and no further. The first verdict that does not hold,
/// `None` where all do.
fn proven_unspent(said: &str, floods: &[(String, String, Limit)]) -> Option<String> {
    for (opening, _, limit) in floods {
        if opening.starts_with("tcp/") {
            let (forged, _, seen) = said_of(said, opening, "a");
            let (asked, _, answered) = said_of(said, opening, "b");
            if seen != 0 || answered != asked {
                return Some(format!(
                    "{opening}: b answered {answered} of {asked} after {forged} begun in its name, \
                     {seen} of them seen answered by the forger"
                ));
            }
            continue;
        }
        let verdict = |what: &str| {
            said.lines()
                .find_map(|line| line.strip_prefix(&format!("{opening} b {what}: ")))
                .unwrap_or("unsaid")
                .to_owned()
        };
        if verdict("answered") != "completed" {
            return Some(format!(
                "{opening}: b's first handshake: {}",
                verdict("answered")
            ));
        }
        if verdict("handshake") != "completed" {
            return Some(format!(
                "{opening}: b's handshake while initiations were sent in its name: {}",
                verdict("handshake")
            ));
        }
        let (sent, took, passed) = said_of(said, opening, "cookies");
        if f64::from(sent) <= ceiling(limit, took)
            || passed < limit.burst.get()
            || f64::from(passed) > ceiling(limit, took)
        {
            return Some(format!(
                "{opening}: {passed} of {sent} cookie replies let go to b in {took} s, against a \
                 burst of {} and {} a {}",
                limit.burst,
                limit.rate,
                limit.per.word()
            ));
        }
        if verdict("beside") != "completed" {
            return Some(format!(
                "{opening}: b's handshake beside the cookie replies sent to it: {}",
                verdict("beside")
            ));
        }
        let (sent, took, answered) = said_of(said, opening, "keys");
        if f64::from(sent) <= ceiling(limit, took)
            || answered < limit.burst.get()
            || f64::from(answered) > ceiling(limit, took)
        {
            return Some(format!(
                "{opening}: {answered} of b's {sent} valid initiations answered in {took} s, \
                 against a burst of {} and {} a {}",
                limit.burst,
                limit.rate,
                limit.per.word()
            ));
        }
    }
    None
}

/// The ruleset `written` with each line `edit` gives in its place: none to
/// take it out, several to add beside it.
fn mutated(written: &str, edit: impl Fn(&str) -> Vec<String>) -> String {
    written
        .lines()
        .flat_map(edit)
        .flat_map(|line| [line, "\n".to_owned()])
        .collect()
}

#[test]
#[ignore = "an oracle: needs the pinned nft, ip, wg and python3, and nsenter and unshare, and the mechanism stage runs it"]
fn a_sender_s_ceiling_is_spent_by_nothing_sent_in_its_name_and_holds_it_on_what_it_proved() {
    // Verifies: STD-SEC-53, REQ-FIREWALL-210, REQ-FIREWALL-223
    // Class: P.
    // §12 and Q-036, a ceiling per client, not per address claimed
    // (attack-r9-1). Technique: the class partition "a sends with b's
    // address" for every opening whose sender can prove its address --
    // each TCP opening of the router and the gateway's WireGuard port --
    // beside "b, answered, sends valid initiations past its ceiling" and
    // "a begins more handshakes as b than the guard lets one address
    // begin" and "cookie replies go to b, answered, past the ceiling, as
    // WireGuard under load sends them for initiations in b's name", and
    // seven mutant rulesets, each a breaker a partition tells
    // apart (oracle: TCP's handshake, whose SYN-ACK goes to the address's
    // holder, the guard's token bucket, and WireGuard's own answers between
    // namespaces of the test's own).
    let (router, written) = built_router();
    let (gateway, tunnelling) = built_gateway();
    let connections = provable(&openings(&router));
    let tunnels: Vec<Opening> = openings(&gateway)
        .into_iter()
        .filter(|opening| matches!(opening.of(), Of::WireGuard(_)))
        .collect();
    let uplink = tunnels
        .first()
        .map(|tunnel| tunnel.network().to_owned())
        .expect("the gateway is reached by a tunnel");
    let handshakes = provable(&tunnels);
    assert!(
        connections
            .iter()
            .any(|(opening, _, _)| opening == "tcp/22")
            && handshakes.len() == 1,
        "{connections:?} {handshakes:?}"
    );
    for (ruleset, network, floods) in [
        (&written, "private", &connections),
        (&tunnelling, uplink.as_str(), &handshakes),
    ] {
        let said = forged_of_the_oracle(ruleset, network, floods);
        assert_eq!(proven_unspent(&said, floods), None, "{said}");
    }
    tunnel_breakers_told_apart(&tunnelling, &uplink, &tunnels, &handshakes);
    cookie_breakers_told_apart(&tunnelling, &uplink, &handshakes);
    syn_count_told_apart(&written, &connections);
    guard_told_apart(&written, &openings(&router));
}

/// The oracle's guard line for the TCP opening of `openings` whose ceiling
/// lets one client the most connections at once -- so that b's new
/// connections are many beside what the guard refills while b asks --
/// with what the opening's guard lets one address begin at once: `a`
/// begins twice that at once in b's name and three thousand more over three
/// seconds; b asks all its ceiling lets it but the one it holds.
fn guard_flooded_in_another_s_name(openings: &[Opening]) -> ((String, String, Limit), u32) {
    let opening = openings
        .iter()
        .filter(|opening| partition(opening.limit(), opening.protocol()) == Partition::Connections)
        .max_by_key(|opening| opening.limit().burst)
        .expect("an opening of TCP");
    let (port, limit, at_once) = (
        opening.port(),
        *opening.limit(),
        opening.handshakes_begun_at_once(),
    );
    (
        (
            format!("guard/{port}"),
            format!(
                "guard {port} {} {} {}",
                2 * at_once + 3000,
                limit.burst.get() - 1,
                2 * at_once
            ),
            limit,
        ),
        at_once,
    )
}

/// What the oracle `said` of the guard line `opening`, whose guard lets one
/// address begin `at_once` handshakes at once and [`HANDSHAKES_BEGUN`] a
/// second more: b's connection that stood before kept; b's new connections
/// refused but for what the guard refilled while b asked them, and two for
/// the rounding of the kernel's token bucket; and every handshake begun in
/// b's name past the guard counted -- all of them but what the guard let
/// through, no more than they and b's own. The first verdict that does not
/// hold, `None` where all do.
fn past_the_guard(said: &str, opening: &str, at_once: u32) -> Option<String> {
    let standing = said
        .lines()
        .find_map(|line| line.strip_prefix(&format!("{opening} b standing: ")))
        .unwrap_or("unsaid");
    if standing != "kept" {
        return Some(format!(
            "{opening}: b's connection that stood before: {standing}"
        ));
    }
    let refilled = |took: f64| {
        let rate = u32::try_from(HANDSHAKES_BEGUN).expect("a rate a second");
        (f64::from(rate) * took).ceil() + 2.0
    };
    let (asked, took, answered) = said_of(said, opening, "b");
    if f64::from(asked) <= refilled(took) || f64::from(answered) > refilled(took) {
        return Some(format!(
            "{opening}: b's new connections answered {answered} of {asked} in {took} s, while \
             handshakes were begun in its name past the guard"
        ));
    }
    let line = said
        .lines()
        .find_map(|line| line.strip_prefix(&format!("{opening} a sent: ")))
        .unwrap_or_else(|| panic!("nothing said of {opening}'s storm:\n{said}"));
    let (sent, took) = match line.split_whitespace().collect::<Vec<_>>().as_slice() {
        [sent, "in", took] => (
            sent.parse::<u32>().expect("a count"),
            took.parse::<f64>().expect("seconds"),
        ),
        _ => panic!("{line:?} is not what the oracle says"),
    };
    let forged: u32 = said
        .lines()
        .find_map(|line| line.strip_prefix(&format!("{opening} forged: ")))
        .unwrap_or_else(|| panic!("nothing said of {opening}'s counter:\n{said}"))
        .parse()
        .expect("a count");
    if f64::from(forged) < f64::from(sent) - f64::from(at_once) - refilled(took)
        || forged > sent + asked
    {
        return Some(format!(
            "{opening}: {forged} counted past the guard of {sent} begun in b's name in {took} s"
        ));
    }
    None
}

/// The partition "a begins more handshakes in b's name than the guard
/// lets one address begin" on the router's ruleset `written`, of its
/// `openings` (decision 1 of review 1 of attack-r9-1): what is then refused
/// is exactly b's new connections, b's standing one untouched, each SYN
/// past the guard counted -- and its breaker, the guard taken out, under
/// which b's new connections are answered.
fn guard_told_apart(written: &str, openings: &[Opening]) {
    let (line, at_once) = guard_flooded_in_another_s_name(openings);
    let floods = [line];
    let said = forged_of_the_oracle(written, "private", &floods);
    assert_eq!(past_the_guard(&said, &floods[0].0, at_once), None, "{said}");

    let unguarded = mutated(written, |line| {
        if line.contains(".begun { ") {
            return Vec::new();
        }
        vec![line.to_owned()]
    });
    assert_ne!(unguarded, written);
    let said = forged_of_the_oracle(&unguarded, "private", &floods);
    let found = past_the_guard(&said, &floods[0].0, at_once);
    assert!(
        found
            .as_deref()
            .is_some_and(|found| found.contains("b's new connections answered")),
        "{found:?}\n{said}"
    );
}

/// The oracle's breakers of a `WireGuard` port's count, each told apart by
/// the partitions of a sender's ceiling spent by nothing sent in its name,
/// on the gateway's ruleset `tunnelling`, whose port is on `uplink`.
fn tunnel_breakers_told_apart(
    tunnelling: &str,
    uplink: &str,
    tunnels: &[Opening],
    handshakes: &[(String, String, Limit)],
) {
    // Breakers. The count of what arrives without the answered asked
    // first: b's storm in its name silences it.
    let unexempted = mutated(tunnelling, |line| {
        let cut = line
            .split(" ip saddr != @wireguard.vpn.answered")
            .collect::<String>();
        vec![
            cut.split(" ip6 saddr != @wireguard.vpn.6.answered")
                .collect(),
        ]
    });
    assert_ne!(unexempted, tunnelling);
    let said = forged_of_the_oracle(&unexempted, uplink, handshakes);
    let found = proven_unspent(&said, handshakes);
    assert!(
        found
            .as_deref()
            .is_some_and(|found| found.contains("while initiations were sent in its name: none")),
        "{found:?}\n{said}"
    );

    // The answered recorded on what arrives instead of on WireGuard's
    // answers: a's own flood exempts itself, past its ceiling.
    let on_arrival = mutated(tunnelling, |line| {
        if line.contains("update @wireguard.vpn.answered { ip daddr }")
            || line.contains("update @wireguard.vpn.6.answered { ip6 daddr }")
        {
            return Vec::new();
        }
        if let Some((guard, _)) = line.split_once(" ip saddr != @wireguard.vpn.answered") {
            return vec![
                format!("{guard} update @wireguard.vpn.answered {{ ip saddr }}"),
                line.to_owned(),
            ];
        }
        vec![line.to_owned()]
    });
    let lines = flood_lines(&floods(tunnels, false));
    let said = asked_of_the_oracle(&on_arrival, uplink, &lines, &[]);
    let (opening, _, limit) = &floods(tunnels, false)[0];
    let (sent, took, answered) = said_of(&said, opening, "a");
    assert!(
        f64::from(answered) > ceiling(limit, took),
        "{opening}: {answered} of {sent} through with the answered filled from what arrives:\n{said}"
    );

    // WireGuard's answers uncounted: b's valid initiations past its
    // ceiling are answered past it.
    // The rules that count them taken out, their sets left declared.
    let uncounted = mutated(tunnelling, |line| {
        if line.contains(" update @wireguard.vpn.answers {")
            || line.contains(" update @wireguard.vpn.6.answers {")
        {
            return Vec::new();
        }
        vec![line.to_owned()]
    });
    assert_ne!(uncounted, tunnelling);
    let said = forged_of_the_oracle(&uncounted, uplink, handshakes);
    let found = proven_unspent(&said, handshakes);
    assert!(
        found
            .as_deref()
            .is_some_and(|found| found.contains("valid initiations answered")),
        "{found:?}\n{said}"
    );
}

/// The oracle's breakers of the count of a `WireGuard` port's cookie
/// replies, each told apart by the partition "cookie replies go to b past
/// the ceiling", on the gateway's ruleset `tunnelling`, whose port is on
/// `uplink`.
fn cookie_breakers_told_apart(
    tunnelling: &str,
    uplink: &str,
    handshakes: &[(String, String, Limit)],
) {
    for (mutant, told) in [
        // Uncounted: every cookie reply goes to b, past its ceiling.
        (
            mutated(tunnelling, |line| {
                if line.contains(" update @wireguard.vpn.cookies {") {
                    return Vec::new();
                }
                vec![line.to_owned()]
            }),
            "cookie replies let go to b",
        ),
        // Counted with the answers: a forger's initiations spend b's, and
        // the answer to b's own handshake is dropped.
        (
            tunnelling.replace(
                " update @wireguard.vpn.cookies {",
                " update @wireguard.vpn.answers {",
            ),
            "beside the cookie replies sent to it: none",
        ),
    ] {
        assert_ne!(mutant, tunnelling);
        let said = forged_of_the_oracle(&mutant, uplink, handshakes);
        let found = proven_unspent(&said, handshakes);
        assert!(
            found.as_deref().is_some_and(|found| found.contains(told)),
            "{told}: {found:?}\n{said}"
        );
    }
}

/// The oracle's breaker of a TCP opening's count on the router's ruleset
/// `written`, told apart by the partition "a sends with b's address".
fn syn_count_told_apart(written: &str, connections: &[(String, String, Limit)]) {
    // A connection counted at its SYN, as before: the forger's SYNs in
    // b's name spend b's ceiling.
    let at_the_syn = mutated(written, |line| {
        vec![line.replace(
            " ct state established ct direction original ct expiration > 1m ct mark & \
                 0x40000000 == 0x00000000",
            " ct state new",
        )]
    });
    assert_ne!(at_the_syn, written);
    let said = forged_of_the_oracle(&at_the_syn, "private", connections);
    let found = proven_unspent(&said, connections);
    assert!(
        found
            .as_deref()
            .is_some_and(|found| found.contains("b answered")),
        "{found:?}\n{said}"
    );
}
