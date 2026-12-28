// SPDX-License-Identifier: Apache-2.0

//! Every opening has a limit, and the ruleset keeps it (§12, Q-036;
//! STD-SEC-53).
//!
//! A limit is part of what an opening is (`atomos_config::openings::Limit`,
//! no `Option`), decided by what the opening is for. Held here: the
//! firewall writes each opening's limit as the opening carries it; the
//! manual's table is the table the firewall writes from; and the flood
//! oracle -- the image's own ruleset loaded where the router is, between
//! network namespaces of the test's own -- drops one source flooding an
//! opening above its ceiling while a second source is answered in full,
//! for every partition of the kinds of opening there are.

mod common;

use atomos_config::openings::{
    Counting, ECHO, Limit, Of, Opening, Source, kinds, openings, table_markdown,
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
    /// Connections begun from one address, each counted by its first packet.
    Connections,
    /// Requests from one hardware address, before the client has an address.
    Hardware,
    /// `WireGuard` handshakes begun from one address, the tunnel's data
    /// uncounted.
    Handshakes,
}

/// The partition `limit` falls in on `protocol`.
const fn partition(limit: &Limit, protocol: Protocol) -> Partition {
    match (limit.by, limit.counting, protocol) {
        (Source::Hardware, ..) => Partition::Hardware,
        (Source::Address, Counting::HandshakeBegun, _) => Partition::Handshakes,
        (Source::Address, Counting::NewConnection, Protocol::Tcp) => Partition::Connections,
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

/// Verifies: STD-SEC-53. Technique: exhaustive. Oracle: reference (`openings::table`, the
/// firewall's own source of every number).
#[test]
fn the_manual_s_table_of_limits_is_the_table_the_firewall_writes_from() {
    // Class: C.
    // §12: "what a good value is belongs in the documentation of the service
    // it protects".
    let page = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../manual/src/concepts/rate-limits-and-floods.md");
    let said = std::fs::read_to_string(&page).expect("the manual's page on rate limits");
    let header = "| Service | Counted per | Ceiling per source | Why this number |\n";
    let start = said
        .find(header)
        .expect("the page holds the table of limits");
    let end = said[start..]
        .find("\n\n")
        .map_or(said.len(), |blank| start + blank + 1);
    let made = format!("{}{}{}", &said[..start], table_markdown(), &said[end..]);
    atomos_testkit::golden::held(&page, made);
}

/// Verifies: REQ-FIREWALL-26, STD-SEC-53. Technique: partition. Oracle: invariant (every
/// opening's rule carries a limit per source).
#[test]
fn every_opening_s_rule_carries_the_limit_the_opening_does() {
    // Class: P.
    // A limit per source on every service, a `WireGuard` access's among them.
    // Every opening of the router and of the gateway: the opening's own
    // `Limit`, rendered as nft(8) says `limit rate over`, and what each
    // counting matches spelled here.
    for (config, written) in [built_router(), built_gateway()] {
        let all = openings(&config);
        assert!(!all.is_empty(), "{written}");
        for opening in &all {
            let key = match opening.limit().by {
                Source::Address => "ip saddr",
                Source::Hardware => "ether saddr",
            };
            let new = match opening.limit().counting {
                Counting::EveryPacket => "",
                Counting::NewConnection => " ct state new",
                // The first 32 bits of the datagram's payload: message type
                // 1 and three reserved zeros (the protocol's section 5.4.2).
                Counting::HandshakeBegun => " @th,64,32 0x1000000",
            };
            let rule = format!(
                "{} dport {}{new} update @",
                opening.protocol().word(),
                opening.port()
            );
            let limit = format!("{{ {key} limit rate over {} }} drop", opening.limit().nft());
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

/// Verifies: REQ-FIREWALL-26, REQ-FIREWALL-96, STD-SEC-53. Technique: partition.
/// Oracle: specification (`WireGuard`'s message types: an initiation begins with 1 and three
/// zeros).
#[test]
fn a_tunnel_s_handshakes_are_counted_by_the_ruleset_and_its_data_is_not() {
    // Class: P.
    // Q-036, every service per client, always -- beside M4.55, a `WireGuard`
    // port the internet reaches kept from the tracker. A tunnel's
    // datagrams, handshake initiation against the rest (the protocol's
    // section 5.4).
    let (config, written) = built_gateway();
    let tunnels: Vec<Opening> = openings(&config)
        .into_iter()
        .filter(|opening| matches!(opening.of(), Of::WireGuard(_)))
        .collect();
    assert!(!tunnels.is_empty(), "{written}");
    for tunnel in tunnels {
        assert_eq!(tunnel.limit().counting, Counting::HandshakeBegun);
        let port = format!("udp dport {}", tunnel.port());
        let limited: Vec<&str> = written
            .lines()
            .filter(|line| line.contains(&port) && line.contains("limit rate over"))
            .collect();
        // Once over IPv4 and once over IPv6, and never a datagram of the
        // tunnel's data counted.
        assert_eq!(limited.len(), 2, "{written}");
        for line in limited {
            assert!(
                line.contains(&format!("{port} @th,64,32 0x1000000 update @"))
                    && line.contains("limit rate over 60/second burst 256 packets"),
                "{line}"
            );
        }
        assert!(
            written
                .lines()
                .any(|line| line.contains(&port) && line.contains("notrack")),
            "{written}"
        );
    }
}

/// Verifies: STD-SEC-53. Technique: partition. Oracle: invariant (the partitions the
/// router's and the gateway's openings cover, which the flood floods each of).
#[test]
fn every_kind_of_opening_falls_in_a_partition_the_flood_oracle_floods() {
    // Class: T.
    // A flood claim for every service: `kinds()`, exhaustive over `Of` by
    // atomos-config's own test.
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

/// Verifies: REQ-FIREWALL-26, STD-SEC-53. Technique: metamorphic. Oracle: reference
/// (nft(8)'s own listing of the loaded ruleset).
#[test]
#[ignore = "an oracle: needs the pinned nft, and unshare, and the mechanism stage runs it"]
fn every_limit_claimed_holds_on_the_loaded_ruleset_and_fails_once_broken() {
    // Class: P.
    // Each `firewall:limit` claim a machine is held to, asked as the prober
    // asks it -- of `nft -t list ruleset`, nft's own listing of the ruleset
    // the image loads, its named sets' elements left out, never of the file
    // written. A triple per claim: held, broken by its own breaker, mended;
    // the listing spells a burst and a payload match its own way.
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
        for claim in &claims {
            let atomos_config::expectations::Check::CommandSucceeds { argv } = &claim.check else {
                panic!("{} is a command's: {:?}", claim.id, claim.check);
            };
            let [sh, dash_c, command] = argv.as_slice() else {
                panic!("{} is `sh -c` of one script: {argv:?}", claim.id);
            };
            assert_eq!((sh.as_str(), dash_c.as_str()), ("sh", "-c"));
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
            script.push_str(&asked(&claim.id, "before", command));
            script.push_str(&asked(&claim.id, "breaking", breaks));
            script.push_str(&asked(&claim.id, "broken", command));
            script.push_str(&asked(&claim.id, "mending", mends));
            script.push_str(&asked(&claim.id, "mended", command));
        }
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
            // `timeout` ends it within 120 s, past the testkit's strictest bound.
            .timeout(atomos_testkit::timeout::Timeout::Boot)
            .output()
            .expect("timeout and unshare are installed");
        let said = format!(
            "{}{}",
            String::from_utf8_lossy(&ran.stdout),
            String::from_utf8_lossy(&ran.stderr)
        );
        assert!(ran.status.success(), "{said}");
        let expected: Vec<String> = claims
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
            .collect();
        assert_eq!(said.lines().collect::<Vec<_>>(), expected, "{said}");
    }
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
        // `timeout` ends it within 170 s, past the testkit's strictest bound.
        .timeout(atomos_testkit::timeout::Timeout::Boot)
        .output()
        .expect("timeout, unshare and sh are installed");
    format!(
        "{}{}",
        String::from_utf8_lossy(&asked.stdout),
        String::from_utf8_lossy(&asked.stderr)
    )
}

/// The oracle's lines for `openings`, and an echo where `echoed`: each
/// flooded from `a` with three times its burst, twenty more where the burst
/// is small, and asked by `b` its burst -- with the limit each is held to.
fn floods(openings: &[Opening], echoed: bool) -> Vec<(String, String, Limit)> {
    let mut out: Vec<(String, String, Limit)> = openings
        .iter()
        .map(|opening| {
            let kind = match partition(opening.limit(), opening.protocol()) {
                Partition::Datagrams => "udp",
                Partition::Connections => "tcp",
                Partition::Hardware => "dhcp",
                Partition::Handshakes => "wireguard",
            };
            (kind, opening.port(), *opening.limit())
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

/// Verifies: REQ-FIREWALL-26, REQ-FIREWALL-27, STD-SEC-53. Technique: boundary, metamorphic.
/// Oracle: observation (the kernel's ruleset between network namespaces of the test's own).
#[test]
#[ignore = "an oracle: needs the pinned nft, ip, wg, ping and python3, and nsenter and unshare, and the mechanism stage runs it"]
fn a_source_flooding_an_opening_is_dropped_above_its_ceiling_and_another_is_answered_in_full() {
    // Class: P.
    // §12: "a single client must never be able to trigger a limit for
    // everybody else" -- and a tunnel's handshake begun beside a flood of
    // them, its data never counted. The token bucket's edge per opening,
    // by the bucket's arithmetic, burst + rate x time; and the same flood
    // against the ruleset without its limits lets everything through.
    let (router, written) = built_router();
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
        let said = asked_of_the_oracle(&ruleset, network, &lines, &[]);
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
