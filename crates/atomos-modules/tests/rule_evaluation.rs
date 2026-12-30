// SPDX-License-Identifier: Apache-2.0

//! The proof's evaluation held to the kernel's own (roadmap M21.24, decision
//! 0309): rulesets of a generated family loaded by Debian's `nft`, pinned
//! and laid over the machine's (decision 0077), where a router is, between
//! network namespaces of the test's own, each set filled one way and
//! another -- and a set of interfaces' names that holds `a` alone, which
//! a packet in on `a` is in and one in on `x` is not --, a packet of every
//! kind sent through it -- TCP, UDP and an ICMP
//! echo, whose `th dport` is no port at all -- and the rule that
//! decided each packet's fate in the kernel, read from the rules' counters,
//! is the one `atomos_ruleset`'s evaluation says, for the state of the sets
//! the kernel held. What the machine sends itself is held so too (decision
//! 0309, amended 2026-12-26): a process's packets and the kernel's own -- a
//! reset, an ICMP error, which no process's socket sends -- through the
//! output and postrouting hooks, `meta skuid` among their rules.
//!
//! The oracle shares nothing with the evaluation but the ruleset's text:
//! the kernel evaluates the packet, and the counters say where it ended.
//! Through rulesets of the SYN proxy it sends a bare `ack` and a bare `rst`
//! besides, which the proxy takes and passes on. Rules of the connection's
//! mark -- its test and its statement -- and of a reset are among the
//! family's (decision 0309, amended 2026-12-29), each packet the first of
//! a connection of its own, whose mark is clear as it arrives; and
//! rulesets of their own hold that a reset's rule is TCP's alone: a packet
//! of another protocol meets none of its statements and goes on. What it cannot send -- a
//! fragment, a packet with no route back, a limit run over -- the
//! exhaustive comparison with an interpreter covers (`atomos-ruleset`,
//! `tests/evaluation.rs`).

mod common;

use std::collections::BTreeSet;
use std::fmt::Write as _;

use atomos_ruleset::evaluation::{Assumption, Evaluation, Fate, Included, Load};
use atomos_ruleset::rules::{self, Field, Interval, families, protocols, states};
use atomos_ruleset::space::{Boundaries, Dimension, NO_INTERFACE, Space, destination};
use atomos_syscall_process::random::Seeded;

/// The rules an input or forward chain draws from: a counter before each
/// verdict, which tells where a packet ended.
const RULES: &[&str] = &[
    "iifname \"a\" counter accept",
    "iifname != \"a\" tcp dport 22 counter accept",
    "ip saddr @s counter drop",
    "ip saddr != @s counter accept",
    "ip daddr @s counter drop",
    "ct state established,related counter accept",
    "ct state new tcp dport 53 counter drop",
    "udp dport { 53, 80 } counter accept",
    "iifname . meta l4proto . th dport != { \"a\" . tcp . 22 } ip saddr @s counter drop",
    "fib daddr . iif type != { local, broadcast, multicast } counter drop",
    "ip daddr 8.8.8.0/24 counter drop",
    "meta l4proto tcp counter accept",
    "oifname \"b\" counter drop",
    "ip saddr 10.0.0.0/24 ip daddr 8.8.8.8 counter accept",
    "fib daddr type local counter accept",
    "iifname \"x\" udp dport 22 counter drop",
    "ip saddr @k counter accept",
    "iifname . meta l4proto { \"x\" . udp, \"a\" . tcp } counter drop",
    "iifname @c counter accept",
    "iifname != @c udp dport 53 counter drop",
    "ct mark set ct mark | 0x1 counter",
    "ct mark & 0x1 == 0x1 counter drop",
    "ct mark & 0x3 == 0x0 udp dport 53 counter accept",
    "tcp dport 22 counter reject with tcp reset",
    "meta l4proto tcp ct mark & 0x1 == 0x0 counter reject with tcp reset",
];

/// The rules the chain before the connection tracker draws from.
const EARLY: &[&str] = &[
    "ip saddr @k counter drop",
    "tcp flags & (fin|syn) == fin|syn counter drop",
    "fib saddr . mark . iif oif missing counter drop",
    "iifname \"x\" tcp dport 53 counter drop",
    "iifname != @c tcp dport 22 counter drop",
];

/// The SYN proxy on port 22, its counter before it: a packet it takes moves
/// no counter after it, one it passes on the next rule's.
const PROXY: &str = "tcp dport 22 counter synproxy mss 1460 wscale 7 timestamp sack-perm";

/// The input chains of the rulesets of the SYN proxy, each ending in a
/// counter alone that a packet the proxy passes on moves, and their
/// policies: none reads a connection's state, which a bare segment's is
/// the tracker's to choose.
const PROXIES: &[(&[&str], bool)] = &[
    (&[PROXY, "counter"], true),
    (&[PROXY, "counter"], false),
    (
        &[
            "ip saddr @s counter drop",
            PROXY,
            "meta l4proto tcp counter accept",
            "counter",
        ],
        false,
    ),
    (
        &[
            PROXY,
            "udp dport { 53, 80 } counter accept",
            "iifname \"a\" counter drop",
            "counter",
        ],
        true,
    ),
    (&["tcp window 0 counter drop", PROXY, "counter"], true),
    // A window written, then read: a bare `ack` of none announces one byte
    // after the first rule, so that the second, which reads none, no longer
    // drops it.
    (
        &[
            "tcp window 0 tcp window set 1 counter",
            "tcp window 0 counter drop",
            PROXY,
            "counter",
        ],
        true,
    ),
    // A write's own test: what is no TCP segment leaves the rule at its
    // write, so that a datagram and an echo go on past the drop.
    (&["tcp window set 1 counter drop", PROXY, "counter"], true),
];

/// The input chains of the rulesets of a reset beside the connection's
/// mark, each ending in a counter alone that a packet no rule decided
/// moves, and their policies: a statement before a reset, which a packet
/// the reset does not take never meets, going on to the next rule as if
/// the rule were not there; and a reset of what a bit set on the packet's
/// own way says.
const RESETS: &[(&[&str], bool)] = &[
    (
        &[
            "ct mark set ct mark | 0x2 counter reject with tcp reset",
            "ct mark & 0x2 == 0x2 counter drop",
            "counter",
        ],
        true,
    ),
    (
        &[
            "ct mark & 0x1 == 0x0 ct mark set ct mark | 0x1 counter",
            "ct mark & 0x3 == 0x1 tcp dport 22 counter reject with tcp reset",
            "ct mark & 0x1 == 0x1 counter accept",
            "counter",
        ],
        false,
    ),
];

/// Each state of the set filled at run time, `s`, the oracle loads.
const WORLDS: &[&[&str]] = &[&[], &["10.0.0.1", "8.8.8.8"], &["192.0.2.1"]];

/// A packet: the interface it comes in on, its source, its destination, its
/// protocol, its TCP flags and its port.
#[derive(Debug, Clone, Copy)]
struct Packet {
    input: &'static str,
    source: &'static str,
    target: &'static str,
    /// [`protocols::TCP`], [`protocols::UDP`] or [`protocols::ICMP`].
    protocol: u128,
    /// A connect's `syn`, 2; a datagram's or an echo's none; a bare `ack`,
    /// 16, or `rst`, 4, sent raw.
    flags: u8,
    /// A segment's or a datagram's port; none for an echo.
    port: u16,
    /// A segment's window: a connect's 64,240, a bare segment's 64,240 or
    /// none; none for a datagram or an echo, which has none.
    window: u16,
}

/// Every packet the oracle sends: from `a`'s client and `x`'s, to the
/// router's address on the interface it comes in on and through it to the
/// world, by TCP and UDP to two ports and an ICMP echo request, which has no
/// port -- and, `bare`, a bare `ack`, one announcing no window, and a bare
/// `rst` too.
fn packets(bare: bool) -> Vec<Packet> {
    let kinds: &[(u128, u8, u16)] = if bare {
        &[
            (protocols::TCP, 2, 64_240),
            (protocols::UDP, 0, 0),
            (protocols::TCP, 16, 64_240),
            (protocols::TCP, 16, 0),
            (protocols::TCP, 4, 64_240),
        ]
    } else {
        &[(protocols::TCP, 2, 64_240), (protocols::UDP, 0, 0)]
    };
    let mut all = Vec::new();
    for (input, source, router) in [
        ("a", "10.0.0.1", "10.0.0.254"),
        ("x", "192.0.2.1", "192.0.2.254"),
    ] {
        for target in [router, "8.8.8.8"] {
            for (protocol, flags, window) in kinds {
                for port in [22, 53] {
                    all.push(Packet {
                        input,
                        source,
                        target,
                        protocol: *protocol,
                        flags: *flags,
                        port,
                        window: *window,
                    });
                }
            }
            all.push(Packet {
                input,
                source,
                target,
                protocol: protocols::ICMP,
                flags: 0,
                port: 0,
                window: 0,
            });
        }
    }
    all
}

/// A ruleset of the family, the early chain's first rule a counter every
/// packet that arrives meets.
fn ruleset(early: &[usize], input: &[usize], forward: &[usize], policies: (bool, bool)) -> String {
    let picked = |rules: &[usize], from: &[&'static str]| -> Vec<&'static str> {
        rules.iter().map(|rule| from[rule % from.len()]).collect()
    };
    ruleset_of(
        &picked(early, EARLY),
        &picked(input, RULES),
        &picked(forward, RULES),
        policies,
    )
}

/// The ruleset of the chains' rules `early`, `input` and `forward`, and
/// the input and forward chains' policies `policies`.
fn ruleset_of(early: &[&str], input: &[&str], forward: &[&str], policies: (bool, bool)) -> String {
    let lines = |rules: &[&str]| -> String {
        rules
            .iter()
            .flat_map(|rule| ["\t\t", *rule, "\n"])
            .collect()
    };
    let policy = |accept: bool| if accept { "accept" } else { "drop" };
    format!(
        "flush ruleset\ntable inet t {{\n\tset s {{\n\t\ttype ipv4_addr\n\t}}\n\
         \tset k {{\n\t\ttype ipv4_addr\n\t\tflags constant\n\t\telements = {{ 10.0.0.1 }}\n\t}}\n\
         \tset c {{\n\t\ttype ifname\n\t\tflags constant\n\t\telements = {{ \"a\" }}\n\t}}\n\
         \tchain early {{\n\t\ttype filter hook prerouting priority raw; policy accept;\n\
         \t\tcounter\n{}\t}}\n\
         \tchain input {{\n\t\ttype filter hook input priority filter; policy {};\n{}\t}}\n\
         \tchain forward {{\n\t\ttype filter hook forward priority filter; policy {};\n{}\t}}\n}}\n",
        lines(early),
        policy(policies.0),
        lines(input),
        policy(policies.1),
        lines(forward),
    )
}

/// The family's rulesets the oracle loads: each rule alone in a chain of a
/// policy each way, and twelve of several rules, drawn from the
/// workspace's one seeded stream so that every run loads the same.
fn family() -> Vec<String> {
    let mut all = Vec::new();
    for rule in 0..RULES.len() {
        all.push(ruleset(
            &[],
            &[rule],
            &[rule],
            (rule % 2 == 0, rule % 2 == 1),
        ));
    }
    for rule in 0..EARLY.len() {
        all.push(ruleset(&[rule], &[], &[], (true, true)));
    }
    let mut stream = Seeded::new(0x2026_1223);
    let mut next = |below: usize| {
        let most = u64::try_from(below - 1).expect("a bound of a usize");
        usize::try_from(stream.up_to(most)).expect("below a usize")
    };
    for _ in 0..12 {
        let early: Vec<usize> = (0..next(3)).map(|_| next(EARLY.len())).collect();
        let input: Vec<usize> = (0..=next(5)).map(|_| next(RULES.len())).collect();
        let forward: Vec<usize> = (0..=next(4)).map(|_| next(RULES.len())).collect();
        let policies = (next(2) == 0, next(2) == 0);
        all.push(ruleset(&early, &input, &forward, policies));
    }
    all
}

/// The rulesets of input chains of their own and their policies,
/// [`PROXIES`]' or [`RESETS`]'.
fn inputs(chains: &[(&[&str], bool)]) -> Vec<String> {
    chains
        .iter()
        .map(|(input, accept)| ruleset_of(&[], input, &[], (*accept, true)))
        .collect()
}

/// The senders of [`script`]'s packets, one in the client's namespace and
/// one in the other's, each fed by a pipe of its own (file descriptors 3
/// and 4, 5 and 6), and `asked`, which hands a sender a packet's line and
/// waits for its answer: `sent` once the call that sent it returned, any
/// other answer, or none, the script's end with its words. The script
/// takes no signal for a pipe whose sender ended, so that the line it could
/// not hand over ends it with its words and its trap at exit runs.
const SENDERS: &str = "SENDER='import socket, struct, sys\n\
         def send(target, port, protocol, own):\n\
         \x20   if protocol == \"tcp\":\n\
         \x20       s = socket.socket(); s.bind((\"\", int(own))); s.setblocking(False); \
         s.connect_ex((target, int(port)))\n\
         \x20   else:\n\
         \x20       s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.bind((\"\", int(own))); \
         s.sendto(b\"x\", (target, int(port)))\n\
         \x20   s.close()\n\
         def raw(source, target, port, flags, window):\n\
         \x20   head = struct.pack(\"!HHIIBBHHH\", 40000, int(port), 1, 1, 80, int(flags), \
         int(window), 0, 0)\n\
         \x20   pseudo = socket.inet_aton(source) + socket.inet_aton(target) + \
         struct.pack(\"!BBH\", 0, 6, 20)\n\
         \x20   words = sum(struct.unpack(\"!16H\", pseudo + head))\n\
         \x20   while words >> 16:\n\
         \x20       words = (words & 65535) + (words >> 16)\n\
         \x20   head = head[:16] + struct.pack(\"!H\", 65535 - words) + head[18:]\n\
         \x20   s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_TCP)\n\
         \x20   s.sendto(head, (target, 0)); s.close()\n\
         def echo(target, ident):\n\
         \x20   head = struct.pack(\"!BBHHH\", 8, 0, 0, int(ident), 1)\n\
         \x20   words = sum(struct.unpack(\"!4H\", head))\n\
         \x20   while words >> 16:\n\
         \x20       words = (words & 65535) + (words >> 16)\n\
         \x20   head = head[:2] + struct.pack(\"!H\", 65535 - words) + head[4:]\n\
         \x20   s = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)\n\
         \x20   s.sendto(head, (target, 0)); s.close()\n\
         kinds = {\"send\": send, \"raw\": raw, \"echo\": echo}\n\
         for line in sys.stdin:\n\
         \x20   words = line.split()\n\
         \x20   try:\n\
         \x20       kinds[words[0]](*words[1:])\n\
         \x20   except Exception as error:\n\
         \x20       print(\"refused\", line.strip(), repr(error), flush=True)\n\
         \x20   else:\n\
         \x20       print(\"sent\", flush=True)'\n\
         pipes=$(mktemp -d)\nsenders=\n\
         for side in client other; do mkfifo $pipes/$side.in $pipes/$side.out; done\n\
         nsenter --net=/proc/$client/ns/net setpriv --pdeathsig KILL python3 -u -c \"$SENDER\" \
         < $pipes/client.in > $pipes/client.out &\nsenders=\"$senders $!\"\n\
         exec 3> $pipes/client.in 4< $pipes/client.out\n\
         nsenter --net=/proc/$other/ns/net setpriv --pdeathsig KILL python3 -u -c \"$SENDER\" \
         < $pipes/other.in > $pipes/other.out &\nsenders=\"$senders $!\"\n\
         exec 5> $pipes/other.in 6< $pipes/other.out\n\
         trap '' PIPE\n\
         asked() {\n\
         \x20 to=$1; from=$2; shift 2\n\
         \x20 if ! echo \"$*\" >&$to; then echo \"the sender ended before it was asked: $*\" >&2; \
         exit 1; fi\n\
         \x20 if ! read -r answer <&$from; then echo \"the sender ended before it answered: $*\" >&2; \
         exit 1; fi\n\
         \x20 if [ \"$answer\" != sent ]; then echo \"the sender answered $answer\" >&2; exit 1; fi\n\
         }\n";

/// The script that sends every packet through every ruleset of `files` in
/// every state of the sets, and lists the table after each: through those
/// marked so, the bare segments too.
///
/// Each namespace's holder, here and in the scripts of the other tests,
/// sleeps without end and ends with the process namespace [`namespaced`]
/// runs the test in. A holder that slept ten minutes ended under a loaded
/// gate while the script still sent, and the next `nsenter` found no
/// namespace (open-reds row 50).
///
/// Each packet is sent by one sender of its namespace's, the client's or
/// the other's: a Python started once there, which the kernel kills when
/// the script, its parent, ends however it ends (`setpriv --pdeathsig
/// KILL`), and which reads a packet a line from its pipe and answers
/// `sent` once the call that sent it returned. The script lists the table
/// only after that answer, so the counters of each listing are those of
/// the packets up to that one and no further. A call that sends over a
/// wire returns once the packet has gone the whole way: the wire's other
/// end hands it to its network's queue (`netif_rx`), which the kernel
/// empties on the sending thread as the send leaves its section of soft
/// interrupts held (`local_bh_enable`), through the router's chains and
/// on. A sender that refuses a line, or ends, ends the script with its
/// words. One Python and one `nsenter` a packet, some 2,700 of each, were
/// a run that a loaded machine stretched past the test's 900 s
/// (2026-12-30, four copies at four runnable a core).
fn script(files: &[(std::path::PathBuf, bool)]) -> String {
    let mut out = String::from(
        "trap 'kill $client $other $world $senders 2>/dev/null; rm -rf \"$pipes\"' EXIT\n\
         for scope in all default; do echo 1 > /proc/sys/net/ipv6/conf/$scope/disable_ipv6; \
         echo 0 > /proc/sys/net/ipv4/conf/$scope/rp_filter; done\n\
         echo 1 > /proc/sys/net/ipv4/ip_forward\nip link set lo up\n\
         namespaced client unshare --net sleep infinity\n\
         namespaced other unshare --net sleep infinity\n\
         namespaced world unshare --net sleep infinity\n\
         for side in $client $other $world; do nsenter --net=/proc/$side/ns/net sh -c \
         'for scope in all default; do echo 1 > /proc/sys/net/ipv6/conf/$scope/disable_ipv6; \
         done; ip link set lo up'; done\n\
         ip link add name a type veth peer name wire0\nip link set wire0 netns $client\n\
         ip link add name x type veth peer name wire1\nip link set wire1 netns $other\n\
         ip link add name b type veth peer name wire2\nip link set wire2 netns $world\n\
         ip addr add 10.0.0.254/24 dev a\nip addr add 192.0.2.254/24 dev x\n\
         ip addr add 8.8.8.254/24 dev b\n\
         for card in a x b; do ip link set dev $card up; done\n\
         C=\"nsenter --net=/proc/$client/ns/net\"\nO=\"nsenter --net=/proc/$other/ns/net\"\n\
         W=\"nsenter --net=/proc/$world/ns/net\"\n\
         $C sh -c 'ip addr add 10.0.0.1/24 dev wire0; ip link set wire0 up; ip route add \
         default via 10.0.0.254'\n\
         $O sh -c 'ip addr add 192.0.2.1/24 dev wire1; ip link set wire1 up; ip route add \
         default via 192.0.2.254'\n\
         $W sh -c 'ip addr add 8.8.8.8/24 dev wire2; ip link set wire2 up'\n\
         echo 'transmitting: a x b'; read -r _\n\
         for side in \"$W\" \"$C\" \"$O\"; do echo 'table inet w { chain i { type filter hook \
         input priority 0; policy drop; }; }' | $side nft -f -; done\n\
         ",
    );
    out.push_str(SENDERS);
    let mut echoes = 0_u16;
    // Each connect and datagram from a port of its own, below the ports the
    // kernel chooses itself: a connection the tracker saw before would keep
    // the mark an earlier ruleset's rules set on it.
    let mut own = 20_000_u16;
    for (index, (file, bare)) in files.iter().enumerate() {
        for (world, elements) in WORLDS.iter().enumerate() {
            let _ = writeln!(out, "nft -f {}", file.display());
            if !elements.is_empty() {
                let _ = writeln!(
                    out,
                    "nft add element inet t s '{{ {} }}'",
                    elements.join(", ")
                );
            }
            let _ = writeln!(out, "echo '%%% {index} {world} -'\nnft list table inet t");
            for (number, packet) in packets(*bare).iter().enumerate() {
                // The sender of the namespace the packet comes from: the
                // client's on `a`, the other's on `x`, by their pipes.
                let side = if packet.input == "a" { "3 4" } else { "5 6" };
                let sent = if packet.protocol == protocols::ICMP {
                    // Each echo of an identifier of its own: one the tracker
                    // saw answered before would be established, not new.
                    echoes += 1;
                    format!("echo {} {echoes}", packet.target)
                } else if packet.flags == 2 || packet.protocol == protocols::UDP {
                    own += 1;
                    format!(
                        "send {} {} {} {own}",
                        packet.target,
                        packet.port,
                        if packet.protocol == protocols::TCP {
                            "tcp"
                        } else {
                            "udp"
                        }
                    )
                } else {
                    format!(
                        "raw {} {} {} {} {}",
                        packet.source, packet.target, packet.port, packet.flags, packet.window
                    )
                };
                let _ = writeln!(
                    out,
                    "asked {side} {sent}\necho '%%% {index} {world} {number}'\n\
                     nft list table inet t"
                );
            }
        }
    }
    out
}

/// Each chain's rules' packet counts, in the order of the chains and their
/// rules, of one listing of the table.
fn counts(listing: &str) -> Vec<Vec<u64>> {
    let mut chains = Vec::new();
    for line in listing.lines().map(str::trim) {
        if line.starts_with("chain ") {
            chains.push(Vec::new());
        } else if let Some(after) = line.split("counter packets ").nth(1)
            && let Some(chain) = chains.last_mut()
        {
            let packets = after.split(' ').next().expect("a count");
            chain.push(packets.parse::<u64>().expect("a number"));
        }
    }
    chains
}

/// Where the kernel ended the packet between the listings `before` and
/// `after` of `text`'s table: the chains it met in order, the rules of each
/// whose counters moved taken in turn -- a drop deciding, an accept ending
/// the chain, the SYN proxy and a reset taking the packet where no counter
/// after it moved and a statement alone going on -- or the chain's policy.
fn kernel(text: &str, local: bool, before: &[Vec<u64>], after: &[Vec<u64>]) -> Concrete {
    let ruleset = rules::read(text).expect("the family reads");
    let chains = &ruleset.tables[0].chains;
    let moved = |chain: usize, rule: usize| after[chain][rule] > before[chain][rule];
    // The early chain's counter: the packet arrived.
    assert!(moved(0, 0), "a packet never arrived:\n{text}");
    for chain in [0, if local { 1 } else { 2 }] {
        let rules = &chains[chain].rules;
        let met: Vec<usize> = (usize::from(chain == 0)..rules.len())
            .filter(|rule| moved(chain, *rule))
            .collect();
        let mut accepted = false;
        for (position, rule) in met.iter().enumerate() {
            let written = &rules[*rule].text;
            if written.ends_with("drop") {
                return (1, Some((0, chain, Some(*rule))));
            }
            if written.ends_with("accept") {
                accepted = true;
                break;
            }
            if written.contains("synproxy") && position + 1 == met.len() {
                return (2, Some((0, chain, Some(*rule))));
            }
            if written.ends_with("reject with tcp reset") && position + 1 == met.len() {
                return (3, Some((0, chain, Some(*rule))));
            }
        }
        if !accepted
            && chains[chain].base.map(|base| base.policy)
                == Some(atomos_ruleset::rules::Policy::Drop)
        {
            return (1, Some((0, chain, None)));
        }
    }
    (0, None)
}

/// Where and how a packet's way ended: 0 accepted, 1 dropped, 2 taken by
/// the SYN proxy, 3 refused with a reset; the table, chain and rule.
type Concrete = (u8, Option<(usize, usize, Option<usize>)>);

/// One listing of the table: its ruleset, the state of its set, the packet
/// it was listed after, none right after the load, and its counts.
type Listing = (usize, usize, Option<usize>, Vec<Vec<u64>>);

/// An address's number.
fn number(address: &str) -> u128 {
    u128::from(u32::from(
        address.parse::<std::net::Ipv4Addr>().expect("an address"),
    ))
}

/// Every fate the evaluation gives `packet` in the world `elements`: the
/// packet evaluated as a class of its own -- so that what a rule writes on
/// its way, its window, is the evaluation's to follow -- and of its
/// outcomes those whose paths assumed of `s` what the world holds, and of
/// its connection's mark that no earlier packet set a bit of it -- the
/// packet is its connection's first.
fn evaluated(evaluation: &Evaluation, packet: &Packet, elements: &[&str]) -> BTreeSet<Concrete> {
    let space: &Space = evaluation.space();
    let local = packet.target != "8.8.8.8";
    let point = |dimension, value: u128| {
        space
            .covering(dimension, &[Interval::of(value)])
            .iter()
            .next()
            .expect("an atom")
    };
    let mut atoms = vec![
        (Dimension::InputInterface, space.interface(packet.input)),
        (
            Dimension::OutputInterface,
            if local {
                NO_INTERFACE
            } else {
                space.interface("b")
            },
        ),
        (Dimension::Family, point(Dimension::Family, families::IPV4)),
        (
            Dimension::Protocol,
            point(Dimension::Protocol, packet.protocol),
        ),
        (
            Dimension::Ipv4Source,
            point(Dimension::Ipv4Source, number(packet.source)),
        ),
        (
            Dimension::Ipv4Destination,
            point(Dimension::Ipv4Destination, number(packet.target)),
        ),
        // An echo's "port", where `th dport` reads it, is its checksum's two
        // bytes, which decide nothing here: every rule of the family that
        // reads a port names TCP or UDP with it. Port 0's atom stands for it.
        (
            Dimension::DestinationPort,
            point(Dimension::DestinationPort, packet.port.into()),
        ),
        // A connect's first packet is new; a bare segment's state is the
        // tracker's to choose, which no ruleset it is sent through reads.
        (Dimension::State, point(Dimension::State, states::NEW)),
        (
            Dimension::Flags,
            point(Dimension::Flags, packet.flags.into()),
        ),
        (
            Dimension::Window,
            point(Dimension::Window, packet.window.into()),
        ),
        (
            Dimension::Destination,
            point(Dimension::Destination, if local { 0 } else { 4 }),
        ),
        (Dimension::ReversePath, point(Dimension::ReversePath, 0)),
        (Dimension::Source, point(Dimension::Source, 1)),
        (Dimension::Fragment, point(Dimension::Fragment, 0)),
        (Dimension::Direction, point(Dimension::Direction, 0)),
    ];
    if packet.protocol == protocols::ICMP {
        atoms.push((Dimension::IcmpType, point(Dimension::IcmpType, 8)));
    }
    let held = |field: &Field| {
        let value = if *field == Field::Ipv4Source {
            packet.source
        } else {
            packet.target
        };
        elements.contains(&value)
    };
    let class = atoms
        .into_iter()
        .fold(space.everything(), |class, (dimension, atom)| {
            class
                .narrowed(dimension, &space.only(dimension, atom))
                .expect("of its space")
        });
    evaluation
        .arriving(&class, Load::Within)
        .expect("of its space")
        .iter()
        .filter(|outcome| {
            outcome
                .trail
                .assumed
                .iter()
                .all(|assumption| match assumption {
                    Assumption::Listed {
                        field, held: holds, ..
                    } => held(field) == *holds,
                    Assumption::Marked { set, .. } => !*set,
                    Assumption::Loaded { .. }
                    | Assumption::Carried { .. }
                    | Assumption::Expiring { .. } => false,
                })
        })
        .map(|outcome| concrete(&outcome.fate))
        .collect()
}

/// A fate as the kernel's counters say it.
fn concrete(fate: &Fate) -> Concrete {
    match fate {
        Fate::Accepted => (0, None),
        Fate::Dropped(place) => (1, Some((place.table, place.chain, place.rule))),
        Fate::Proxied(place) => (2, Some((place.table, place.chain, place.rule))),
        Fate::Reset(place) => (3, Some((place.table, place.chain, place.rule))),
    }
}

/// What the kernel's listings say once `script` sent every packet through
/// each of `texts`, the rulesets from `plain` on the SYN proxy's: the
/// rulesets loaded where the test runs, as root of a user, mount and
/// network namespace of its own. In `script`'s, the router's ends of the
/// wires, `a`, `x` and `b`, are brought up before the other ends: each is
/// the end whose queue the kernel's link watch gives, a moment after it
/// says `IFF_RUNNING`, so the script asks the test to wait until they
/// transmit (`atomos_testkit::card::scripted`) before the first packet,
/// whose answer to an ARP request leaves by one of them.
fn sent(
    texts: &[String],
    plain: usize,
    script: fn(&[(std::path::PathBuf, bool)]) -> String,
) -> String {
    let scratch = common::oracle::scratch("rule-evaluation");
    let files: Vec<(std::path::PathBuf, bool)> = texts
        .iter()
        .enumerate()
        .map(|(index, text)| {
            let file = scratch.path().join(format!("{index}.nft"));
            std::fs::write(&file, text).expect("written");
            (file, index >= plain)
        })
        .collect();
    let sent = scratch.path().join("sent.sh");
    std::fs::write(
        &sent,
        // Debian's nft and ip as the image has them, laid over the
        // machine's (decision 0077): the text is compiled by the nft the
        // image loads it with.
        format!(
            "set -e\nexport PATH=/usr/sbin:/usr/bin:/sbin:/bin\n{}\n{}\n{}",
            atomos_testkit::oracle::laid_over(),
            common::oracle::NAMESPACED,
            script(&files)
        ),
    )
    .expect("written");
    let out = atomos_testkit::card::scripted(atomos_testkit::run::command("sh").arg(&sent))
        .unwrap_or_else(|error| panic!("the script: {}", atomos_error::said(&error)));
    let said = String::from_utf8_lossy(&out.stdout).into_owned();
    assert!(
        out.status.success(),
        "{said}{}",
        String::from_utf8_lossy(&out.stderr)
    );
    said
}

/// Set where a test runs itself again inside its namespaces.
const INSIDE: &str = "ATOMOS_RULE_EVALUATION_INSIDE";

/// The test of every packet, which runs itself again by its name.
const DECIDING: &str = "the_kernel_decides_every_packet_where_the_evaluation_says";

/// The test of interfaces' patterns, which runs itself again by its name.
const MATCHING: &str = "the_kernel_matches_an_interface_s_pattern_where_the_evaluation_says";

/// The test of what the machine sends, which runs itself again by its
/// name.
const SENDING: &str = "the_kernel_decides_what_the_machine_sends_where_the_evaluation_says";

/// The test `name` run again as root of a user, mount, network and process
/// namespace of its own, where the wires its script makes are in its own
/// network, which it waits on, within its bound of 900 seconds, whose
/// `timeout` is the namespace's first process: what the script leaves --
/// the holders of the script's namespaces, which wait as long as the
/// script needs them, however long a loaded machine takes to send every
/// packet -- ends with it, whatever ends it (`pid_namespaces(7)`).
#[expect(
    clippy::print_stdout,
    reason = "a test's own lines, which cargo's test harness holds and shows with the test, are no tool's output (CONTRIBUTING.md §6b)"
)]
fn namespaced(name: &str) {
    // The bound is the namespace's first process: `unshare --fork` waits
    // out `SIGTERM` while its child runs, and a signal from outside reaches
    // a namespace's first process only where that process handles it, so a
    // bound around `unshare` would end nothing.
    let out = atomos_testkit::run::command("unshare")
        .args([
            "--map-root-user",
            "--mount",
            "--net",
            "--pid",
            "--fork",
            "--kill-child",
            "--mount-proc",
            "timeout",
            "900",
        ])
        .arg(std::env::current_exe().expect("the test's own binary"))
        .args([
            "--exact",
            name,
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(INSIDE, "1")
        .output()
        .expect("unshare runs");
    let said = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(out.status.success(), "{said}");
    assert!(said.contains("1 passed"), "{said}");
    println!("{said}");
}

/// The listings the kernel gave, in the order it gave them, of what a
/// script of [`sent`]'s said.
fn listed(said: &str) -> Vec<Listing> {
    let mut listings: Vec<Listing> = Vec::new();
    for part in said.split("%%% ").skip(1) {
        let (head, listing) = part.split_once('\n').expect("a listing");
        let mut words = head.split(' ');
        let mut next = || words.next().expect("three words");
        let (index, world, packet) = (next(), next(), next());
        listings.push((
            index.parse().expect("a ruleset"),
            world.parse().expect("a world"),
            packet.parse().ok(),
            counts(listing),
        ));
    }
    listings
}

/// Verifies: REQ-FIREWALL-2. Technique: differential testing against the
/// kernel, every packet of the domain through every ruleset of the family
/// -- the connection's mark and a reset among its rules -- in every state
/// of its set. Oracle: the kernel's nftables, its rules' counters read.
#[test]
#[ignore = "an oracle: needs Debian's nft and ip pinned, unshare, setpriv, nsenter, timeout, sleep and python3, and the mechanism stage runs it"]
fn the_kernel_decides_every_packet_where_the_evaluation_says() {
    if std::env::var_os(INSIDE).is_none() {
        namespaced(DECIDING);
        return;
    }
    let plain: Vec<String> = family().into_iter().chain(inputs(RESETS)).collect();
    let texts: Vec<String> = plain.iter().cloned().chain(inputs(PROXIES)).collect();
    let said = sent(&texts, plain.len(), script);
    let listings = listed(&said);
    let boundaries = Boundaries {
        accounts: Vec::new(),
        names: vec!["a".to_owned(), "b".to_owned(), "x".to_owned()],
        intervals: [
            "10.0.0.1",
            "192.0.2.1",
            "10.0.0.254",
            "192.0.2.254",
            "8.8.8.8",
        ]
        .iter()
        .flat_map(|address| {
            [Dimension::Ipv4Source, Dimension::Ipv4Destination]
                .map(|dimension| (dimension, Interval::of(number(address))))
        })
        .chain([22, 53].map(|port| (Dimension::DestinationPort, Interval::of(port))))
        .collect(),
    };
    let evaluations: Vec<Evaluation> = texts
        .iter()
        .map(|text| {
            let ruleset = rules::read(text).expect("the family reads");
            Evaluation::new(&ruleset, &[] as &[(&str, Included<'_>)], &[], &boundaries)
                .expect("the family is modelled")
        })
        .collect();
    let mut compared = 0;
    for pair in listings.windows(2) {
        let ((_, _, _, before), (index, world, Some(number), after)) = (&pair[0], &pair[1]) else {
            continue;
        };
        let text = &texts[*index];
        let packet = &packets(*index >= plain.len())[*number];
        let local = packet.target != "8.8.8.8";
        let kernel = kernel(text, local, before, after);
        let found = evaluated(&evaluations[*index], packet, WORLDS[*world]);
        assert_eq!(
            found,
            BTreeSet::from([kernel]),
            "{packet:?} with s holding {:?} in\n{text}",
            WORLDS[*world]
        );
        compared += 1;
    }
    assert_eq!(
        compared,
        WORLDS.len() * (plain.len() * packets(false).len() + PROXIES.len() * packets(true).len())
    );
}

/// The interfaces a packet arrives on in the oracle of interfaces'
/// patterns, the machine's ends of a link each (decision 0309, amended
/// 2026-12-24): two a pattern `veth*` begins, one its prefix stops short of,
/// one that holds the prefix but does not begin with it -- and `vethx`,
/// which the plan names, inside the prefix.
const PATTERNED: [&str; 5] = ["veth0", "vethabc", "vet", "xveth0", "vethx"];

/// The interfaces the plan names, in the oracle of patterns.
const PLANNED: [&str; 1] = ["vethx"];

/// The client's address on each link of [`PATTERNED`], and the machine's.
const PATTERNED_ADDRESSES: [(&str, &str); 5] = [
    ("10.1.0.1", "10.1.0.254"),
    ("10.1.1.1", "10.1.1.254"),
    ("10.1.2.1", "10.1.2.254"),
    ("10.1.3.1", "10.1.3.254"),
    ("10.1.4.1", "10.1.4.254"),
];

/// The rulesets of interfaces' patterns: each chain's rules and the input
/// chain's policy, a pattern beside a longer one, beside an exact name
/// inside it, negated, and in the chain before the connection tracker.
const PATTERNS: &[(&[&str], &[&str], bool)] = &[
    (&[], &["iifname \"veth*\" counter drop"], true),
    (&[], &["iifname \"veth*\" counter accept"], false),
    (
        &[],
        &[
            "iifname \"vetha*\" counter accept",
            "iifname \"veth*\" counter drop",
        ],
        true,
    ),
    (
        &[],
        &[
            "iifname \"vethx\" counter accept",
            "iifname \"veth*\" counter drop",
        ],
        true,
    ),
    (&[], &["iifname != \"veth*\" counter accept"], false),
    (
        &[],
        &[
            "iifname \"veth*\" counter drop",
            "iifname \"vet*\" counter accept",
        ],
        false,
    ),
    (&["iifname \"vetha*\" counter drop"], &[], true),
    (
        &[],
        &[
            "iifname \"x*\" counter drop",
            "iifname \"vet\" counter drop",
        ],
        true,
    ),
];

/// A datagram from the client of each link of [`PATTERNED`] to the
/// machine's address on it.
fn patterned_packets() -> Vec<Packet> {
    PATTERNED
        .into_iter()
        .zip(PATTERNED_ADDRESSES)
        .map(|(input, (source, target))| Packet {
            input,
            source,
            target,
            protocol: protocols::UDP,
            flags: 0,
            window: 0,
            port: 53,
        })
        .collect()
}

/// The script that sends each of [`patterned_packets`] through every
/// ruleset of `files` and lists the table after each: a client in a
/// network namespace of its own at the far end of every link, IPv6 off on
/// both sides so that nothing but the datagrams moves a counter.
fn patterned_script(files: &[(std::path::PathBuf, bool)]) -> String {
    let mut out = String::from(
        "trap 'kill $client 2>/dev/null' EXIT\n\
         for scope in all default; do echo 1 > /proc/sys/net/ipv6/conf/$scope/disable_ipv6; \
         echo 0 > /proc/sys/net/ipv4/conf/$scope/rp_filter; done\n\
         ip link set lo up\n\
         namespaced client unshare --net sleep infinity\n\
         C=\"nsenter --net=/proc/$client/ns/net\"\n\
         for scope in all default; do echo 1 | $C tee \
         /proc/sys/net/ipv6/conf/$scope/disable_ipv6 > /dev/null; done\n\
         $C ip link set lo up\n",
    );
    for (index, (name, (client, machine))) in PATTERNED.iter().zip(PATTERNED_ADDRESSES).enumerate()
    {
        let _ = writeln!(
            out,
            "ip link add name {name} type veth peer name wire{index}\n\
             ip link set wire{index} netns $client\n\
             ip addr add {machine}/24 dev {name}\nip link set dev {name} up\n\
             $C ip addr add {client}/24 dev wire{index}\n$C ip link set wire{index} up"
        );
    }
    out.push_str(
        "SEND='import socket, sys, time\n\
         s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.sendto(b\"x\", \
         (sys.argv[1], int(sys.argv[2])))\n\
         time.sleep(0.05); s.close()'\n",
    );
    for (index, (file, _)) in files.iter().enumerate() {
        let _ = writeln!(
            out,
            "nft -f {}\necho '%%% {index} 0 -'\nnft list table inet t",
            file.display()
        );
        for (number, packet) in patterned_packets().iter().enumerate() {
            let _ = writeln!(
                out,
                "$C python3 -c \"$SEND\" {} {}\necho '%%% {index} 0 {number}'\n\
                 nft list table inet t",
                packet.target, packet.port
            );
        }
    }
    out
}

/// Verifies: REQ-FIREWALL-2. Technique: differential testing against the
/// kernel, a datagram arriving on each interface of [`PATTERNED`] through
/// every ruleset of [`PATTERNS`]. Oracle: the kernel's nftables, which
/// matches an interface's name against a pattern itself (nft(8), "INTERFACE
/// NAMES"), its rules' counters read: the evaluation's verdict on each
/// interface is the kernel's, the plan's `vethx` inside the prefix and
/// `vet`, `xveth0` outside it alike.
#[test]
#[ignore = "an oracle: needs Debian's nft and ip pinned, unshare, setpriv, nsenter, timeout, tee, sleep and python3, and the mechanism stage runs it"]
fn the_kernel_matches_an_interface_s_pattern_where_the_evaluation_says() {
    if std::env::var_os(INSIDE).is_none() {
        namespaced(MATCHING);
        return;
    }
    let texts: Vec<String> = PATTERNS
        .iter()
        .map(|(early, input, accept)| ruleset_of(early, input, &[], (*accept, true)))
        .collect();
    let said = sent(&texts, texts.len(), patterned_script);
    let listings = listed(&said);
    let boundaries = Boundaries {
        accounts: Vec::new(),
        names: PLANNED.map(str::to_owned).to_vec(),
        intervals: Vec::new(),
    };
    let packets = patterned_packets();
    let mut compared = 0;
    for pair in listings.windows(2) {
        let ((_, _, _, before), (index, _, Some(number), after)) = (&pair[0], &pair[1]) else {
            continue;
        };
        let text = &texts[*index];
        let packet = &packets[*number];
        let ruleset = rules::read(text).expect("the patterns read");
        let evaluation =
            Evaluation::new(&ruleset, &[] as &[(&str, Included<'_>)], &[], &boundaries)
                .expect("the patterns are modelled");
        let kernel = kernel(text, true, before, after);
        let found = evaluated(&evaluation, packet, &[]);
        assert_eq!(
            found,
            BTreeSet::from([kernel]),
            "a datagram arriving on {} in\n{text}",
            packet.input
        );
        compared += 1;
    }
    assert_eq!(compared, PATTERNS.len() * PATTERNED.len());
}

/// The rules the output chain of a ruleset of what the machine sends draws
/// from: the owner of the socket a packet leaves by, by itself, negated and
/// in a set -- `u` the namespace's root, whose sockets the oracle's
/// processes open, and `v` an account no socket here is of -- beside the
/// way out, the destination, the port, the protocol, the connection and a
/// set filled at run time; a counter before each verdict.
const SENT_RULES: &[&str] = &[
    "meta skuid \"u\" counter accept",
    "meta skuid != \"u\" counter drop",
    "meta skuid \"v\" counter drop",
    "meta skuid != \"v\" th dport 53 counter drop",
    "meta skuid \"u\" oifname \"b\" ip daddr { 8.8.8.8 } meta l4proto { tcp, udp } th dport 53 counter accept",
    "meta skuid \"u\" meta l4proto { tcp, udp } th dport 53 counter drop",
    "oifname \"a\" udp dport 53 counter drop",
    "meta skuid { \"u\", \"v\" } oifname \"b\" counter drop",
    "meta l4proto icmp counter drop",
    "ip daddr @s counter drop",
    "ct state new counter drop",
    "meta skuid != { \"u\", \"v\" } counter accept",
];

/// The rules the postrouting chain of such a ruleset draws from.
const LEAVING_RULES: &[&str] = &[
    "meta skuid \"u\" oifname \"b\" counter drop",
    "meta skuid != \"v\" counter accept",
    "ip daddr @s counter drop",
];

/// The ruleset of what the machine sends: an output chain of the rules
/// `output` picks and a postrouting chain of those `leaving` picks, each
/// first a counter every packet that meets it moves, of the policies
/// `policies`.
fn sending_ruleset(output: &[usize], leaving: &[usize], policies: (bool, bool)) -> String {
    let lines = |rules: &[usize], from: &[&str]| -> String {
        rules
            .iter()
            .flat_map(|rule| ["\t\t", from[rule % from.len()], "\n"])
            .collect()
    };
    let policy = |accept: bool| if accept { "accept" } else { "drop" };
    format!(
        "flush ruleset\ntable inet t {{\n\tset s {{\n\t\ttype ipv4_addr\n\t}}\n\
         \tchain output {{\n\t\ttype filter hook output priority filter; policy {};\n\t\tcounter\n{}\t}}\n\
         \tchain leaving {{\n\t\ttype filter hook postrouting priority srcnat; policy {};\n\t\tcounter\n{}\t}}\n}}\n",
        policy(policies.0),
        lines(output, SENT_RULES),
        policy(policies.1),
        lines(leaving, LEAVING_RULES),
    )
}

/// The family of rulesets of what the machine sends the oracle loads: each
/// rule alone in its chain of a policy each way, and eight of several rules
/// drawn from the workspace's one seeded stream, so that every run loads
/// the same.
fn sending_family() -> Vec<String> {
    let mut all = Vec::new();
    for rule in 0..SENT_RULES.len() {
        for policies in [(true, true), (false, true)] {
            all.push(sending_ruleset(&[rule], &[], policies));
        }
    }
    for rule in 0..LEAVING_RULES.len() {
        all.push(sending_ruleset(&[], &[rule], (true, false)));
    }
    let mut stream = Seeded::new(0x2026_1226);
    let mut next = |below: usize| {
        let most = u64::try_from(below - 1).expect("a bound of a usize");
        usize::try_from(stream.up_to(most)).expect("below a usize")
    };
    for _ in 0..8 {
        let output: Vec<usize> = (0..=next(4)).map(|_| next(SENT_RULES.len())).collect();
        let leaving: Vec<usize> = (0..next(3)).map(|_| next(LEAVING_RULES.len())).collect();
        let policies = (next(2) == 0, next(2) == 0);
        all.push(sending_ruleset(&output, &leaving, policies));
    }
    all
}

/// One packet the machine sends in the oracle: the way it leaves, its
/// protocol, its destination and port, whether a process's socket --
/// root's, `u`'s -- sends it or the kernel itself, and the state its
/// connection is in.
#[derive(Debug, Clone, Copy)]
struct Sent {
    output: &'static str,
    protocol: u128,
    target: &'static str,
    port: u16,
    by_a_process: bool,
    state: u128,
}

/// Every packet the oracle has the machine send: from root's sockets, by
/// UDP and TCP to port 53 and 22 of the client on `a` and of the world on
/// `b`; and from none -- the kernel's own -- a reset to the client's port
/// 53 for its connection to a port nothing listens on, and an ICMP error
/// for its datagram to one.
fn sent_packets() -> Vec<Sent> {
    let mut all = Vec::new();
    for (output, target) in [("a", "10.0.0.1"), ("b", "8.8.8.8")] {
        for protocol in [protocols::UDP, protocols::TCP] {
            for port in [53, 22] {
                all.push(Sent {
                    output,
                    protocol,
                    target,
                    port,
                    by_a_process: true,
                    state: states::NEW,
                });
            }
        }
    }
    all.push(Sent {
        output: "a",
        protocol: protocols::TCP,
        target: "10.0.0.1",
        port: 53,
        by_a_process: false,
        state: states::ESTABLISHED,
    });
    all.push(Sent {
        output: "a",
        protocol: protocols::ICMP,
        target: "10.0.0.1",
        port: 0,
        by_a_process: false,
        state: states::RELATED,
    });
    all
}

/// The script that has the machine send every packet of [`sent_packets`]
/// through every ruleset of `files` in every state of its set, and lists
/// the table after each: `u` and `v` named in the account database nftables
/// reads them from as a ruleset loads, bound over the machine's in this
/// mount namespace alone -- `u` the namespace's root, `v` a number nothing
/// here runs as.
fn sending_script(files: &[(std::path::PathBuf, bool)]) -> String {
    let accounts = files[0]
        .0
        .parent()
        .expect("the scratch directory")
        .join("passwd");
    let mut out = format!(
        "trap 'kill $client $world 2>/dev/null' EXIT\n\
         printf 'u:x:0:0::/nonexistent:/usr/sbin/nologin\\nv:x:1:1::/nonexistent:/usr/sbin/nologin\\n' > {accounts}\n\
         mount --bind {accounts} /etc/passwd\n\
         for scope in all default; do echo 1 > /proc/sys/net/ipv6/conf/$scope/disable_ipv6; done\n\
         echo 0 > /proc/sys/net/ipv4/icmp_ratelimit\nip link set lo up\n\
         namespaced client unshare --net sleep infinity\n\
         namespaced world unshare --net sleep infinity\n\
         for side in $client $world; do nsenter --net=/proc/$side/ns/net sh -c \
         'for scope in all default; do echo 1 > /proc/sys/net/ipv6/conf/$scope/disable_ipv6; \
         done; ip link set lo up'; done\n\
         ip link add name a type veth peer name wire0\nip link set wire0 netns $client\n\
         ip link add name b type veth peer name wire2\nip link set wire2 netns $world\n\
         ip addr add 10.0.0.254/24 dev a\nip addr add 8.8.8.254/24 dev b\n\
         for card in a b; do ip link set dev $card up; done\n\
         C=\"nsenter --net=/proc/$client/ns/net\"\nW=\"nsenter --net=/proc/$world/ns/net\"\n\
         $C sh -c 'ip addr add 10.0.0.1/24 dev wire0; ip link set wire0 up'\n\
         $W sh -c 'ip addr add 8.8.8.8/24 dev wire2; ip link set wire2 up'\n\
         for side in \"$W\" \"$C\"; do echo 'table inet w {{ chain i {{ type filter hook \
         input priority 0; policy drop; }}; }}' | $side nft -f -; done\n\
         SEND='import socket, sys, time\n\
         target, port, tcp = sys.argv[1], int(sys.argv[2]), sys.argv[3] == \"tcp\"\n\
         try:\n\
         \x20   if tcp:\n        s = socket.socket(); s.setblocking(False); s.connect_ex((target, port))\n\
         \x20   else:\n        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.sendto(b\"x\", (target, port))\n\
         \x20   time.sleep(0.05); s.close()\n\
         except OSError:\n    pass'\n\
         PROVOKE='import socket, sys, time\n\
         if sys.argv[1] == \"tcp\":\n    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); \
         s.bind((\"10.0.0.1\", 53)); s.setblocking(False); s.connect_ex((\"10.0.0.254\", 9))\n\
         else:\n    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.sendto(b\"x\", (\"10.0.0.254\", 9))\n\
         time.sleep(0.05); s.close()'\n",
        accounts = accounts.display()
    );
    for (index, (file, _)) in files.iter().enumerate() {
        for (world, elements) in SENDING_WORLDS.iter().enumerate() {
            let _ = writeln!(out, "nft -f {}", file.display());
            if !elements.is_empty() {
                let _ = writeln!(
                    out,
                    "nft add element inet t s '{{ {} }}'",
                    elements.join(", ")
                );
            }
            let _ = writeln!(out, "echo '%%% {index} {world} -'\nnft list table inet t");
            for (number, packet) in sent_packets().iter().enumerate() {
                let command = if packet.by_a_process {
                    format!(
                        "python3 -c \"$SEND\" {} {} {}",
                        packet.target,
                        packet.port,
                        if packet.protocol == protocols::TCP {
                            "tcp"
                        } else {
                            "udp"
                        }
                    )
                } else {
                    format!(
                        "$C python3 -c \"$PROVOKE\" {}",
                        if packet.protocol == protocols::TCP {
                            "tcp"
                        } else {
                            "udp"
                        }
                    )
                };
                let _ = writeln!(
                    out,
                    "{command}\necho '%%% {index} {world} {number}'\nnft list table inet t"
                );
            }
        }
    }
    out
}

/// Each state of the set `s` the oracle of what the machine sends loads.
const SENDING_WORLDS: &[&[&str]] = &[&[], &["10.0.0.1"]];

/// Where the kernel ended a packet the machine sent, between the listings
/// `before` and `after` of `text`'s table: the output chain, then the
/// postrouting chain, each first moving its own counter, the rules of each
/// whose counters moved taken in turn -- a drop deciding, an accept ending
/// the chain -- or the chain's policy.
fn kernel_sent(text: &str, before: &[Vec<u64>], after: &[Vec<u64>]) -> Concrete {
    let ruleset = rules::read(text).expect("the family reads");
    let chains = &ruleset.tables[0].chains;
    let moved = |chain: usize, rule: usize| after[chain][rule] > before[chain][rule];
    assert!(moved(0, 0), "a packet never met the output chain:\n{text}");
    for chain in [0, 1] {
        let rules = &chains[chain].rules;
        let mut accepted = false;
        for rule in (1..rules.len()).filter(|rule| moved(chain, *rule)) {
            let written = &rules[rule].text;
            if written.ends_with("drop") {
                return (1, Some((0, chain, Some(rule))));
            }
            if written.ends_with("accept") {
                accepted = true;
                break;
            }
        }
        if !accepted
            && chains[chain].base.map(|base| base.policy)
                == Some(atomos_ruleset::rules::Policy::Drop)
        {
            return (1, Some((0, chain, None)));
        }
    }
    (0, None)
}

/// Every fate the evaluation gives `packet`, sent by the machine, in the
/// world `elements`: the outcomes of what it sends whose classes hold it
/// and whose paths assumed of `s` what the world holds.
fn evaluated_sent(
    evaluation: &Evaluation,
    outcomes: &[atomos_ruleset::evaluation::Outcome],
    packet: &Sent,
    elements: &[&str],
) -> BTreeSet<Concrete> {
    use atomos_ruleset::space::NO_SOCKET;
    let space: &Space = evaluation.space();
    let point = |dimension, value: u128| {
        space
            .covering(dimension, &[Interval::of(value)])
            .iter()
            .next()
            .expect("an atom")
    };
    let atoms = [
        (Dimension::InputInterface, NO_INTERFACE),
        (Dimension::OutputInterface, space.interface(packet.output)),
        (Dimension::Family, point(Dimension::Family, families::IPV4)),
        (
            Dimension::Protocol,
            point(Dimension::Protocol, packet.protocol),
        ),
        (
            Dimension::Ipv4Destination,
            point(Dimension::Ipv4Destination, number(packet.target)),
        ),
        // An ICMP error's "port", where `th dport` reads it, is its
        // checksum's two bytes: every rule of the family that reads a port
        // names a protocol with it or asks the socket's owner first, which
        // the kernel's own error has none of. Port 0's atom stands for it.
        (
            Dimension::DestinationPort,
            point(Dimension::DestinationPort, packet.port.into()),
        ),
        (Dimension::State, point(Dimension::State, packet.state)),
        (
            Dimension::Destination,
            point(Dimension::Destination, destination::REMOTE),
        ),
        (
            Dimension::SocketUser,
            if packet.by_a_process {
                space.account("u")
            } else {
                NO_SOCKET
            },
        ),
    ];
    outcomes
        .iter()
        .filter(|outcome| {
            atoms
                .iter()
                .all(|(dimension, atom)| outcome.class.atoms(*dimension).contains(*atom))
        })
        .filter(|outcome| {
            outcome
                .trail
                .assumed
                .iter()
                .all(|assumption| match assumption {
                    Assumption::Listed { held: holds, .. } => {
                        elements.contains(&packet.target) == *holds
                    }
                    Assumption::Loaded { .. }
                    | Assumption::Carried { .. }
                    | Assumption::Expiring { .. }
                    | Assumption::Marked { .. } => false,
                })
        })
        .map(|outcome| concrete(&outcome.fate))
        .collect()
}

/// Verifies: REQ-FIREWALL-2, REQ-FIREWALL-217. Technique: differential
/// testing against the kernel, every packet the machine sends -- from a
/// process's socket and the kernel's own -- through every ruleset of the
/// family of the output and postrouting hooks in every state of its set.
/// Oracle: the kernel's nftables, `meta skuid` read of the socket's owner
/// by the name the account database gives its number, its rules' counters
/// read: the evaluation's verdict is the kernel's, and a test of the owner
/// of a packet no process's socket sent holds neither way.
#[test]
#[ignore = "an oracle: needs Debian's nft and ip pinned, unshare, setpriv, nsenter, timeout, mount, sleep and python3, and the mechanism stage runs it"]
fn the_kernel_decides_what_the_machine_sends_where_the_evaluation_says() {
    if std::env::var_os(INSIDE).is_none() {
        namespaced(SENDING);
        return;
    }
    let texts = sending_family();
    let said = sent(&texts, texts.len(), sending_script);
    let listings = listed(&said);
    let boundaries = Boundaries {
        accounts: vec!["u".to_owned(), "v".to_owned()],
        names: vec!["a".to_owned(), "b".to_owned()],
        intervals: ["10.0.0.1", "8.8.8.8"]
            .iter()
            .map(|address| (Dimension::Ipv4Destination, Interval::of(number(address))))
            .chain([22, 53, 0].map(|port| (Dimension::DestinationPort, Interval::of(port))))
            .collect(),
    };
    let packets = sent_packets();
    let mut compared = 0;
    for pair in listings.windows(2) {
        let ((_, _, _, before), (index, world, Some(number), after)) = (&pair[0], &pair[1]) else {
            continue;
        };
        let text = &texts[*index];
        let packet = &packets[*number];
        let ruleset = rules::read(text).expect("the family reads");
        let evaluation =
            Evaluation::new(&ruleset, &[] as &[(&str, Included<'_>)], &[], &boundaries)
                .expect("the family is modelled");
        let outcomes = evaluation
            .sending(&evaluation.space().everything(), Load::Within)
            .expect("of its space");
        let kernel = kernel_sent(text, before, after);
        let found = evaluated_sent(&evaluation, &outcomes, packet, SENDING_WORLDS[*world]);
        assert_eq!(
            found,
            BTreeSet::from([kernel]),
            "{packet:?} with s holding {:?} in\n{text}",
            SENDING_WORLDS[*world]
        );
        compared += 1;
    }
    assert_eq!(
        compared,
        SENDING_WORLDS.len() * texts.len() * sent_packets().len()
    );
}
