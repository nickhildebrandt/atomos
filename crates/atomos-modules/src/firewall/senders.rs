// SPDX-License-Identifier: Apache-2.0

//! Each sender's ceilings: the sets an opening's counts are kept in, the
//! rules that count what a sender sends -- on what its address has proven,
//! never on what anybody may send in its name (attack-r9-1) -- and what the
//! output chain records of whom `WireGuard` answered. Apart from the rest
//! of the ruleset's text ([`super`]), which lays these where they belong.

use std::fmt::Write as _;

use atomos_config::filtering;
use atomos_config::openings::{self, Counting, ECHO, Source};
use atomos_config::schema::Config;
use atomos_ip_address::Family;

use super::{
    ANSWERED_KEPT, Answered, Expiry, Opening, SIXTY_FOUR, echo_set, ipv6_counted, ipv6_sender,
    is_exposed, over_ipv6, reached_over,
};

/// The sets one opening's ceilings keep their counts in.
pub(super) fn sender_sets(config: &Config, opening: &Opening) -> String {
    let mut out = String::new();
    let _ = writeln!(
        out,
        "\t# On {}: {}, counted per {}: {}.",
        opening.from,
        opening.flood.limit.counts,
        opening.flood.limit.counting.said(),
        opening.flood.limit.nft()
    );
    let _ = writeln!(out, "\tset {} {{", opening.flood.set);
    let _ = writeln!(
        out,
        "\t\ttype {}",
        match opening.flood.limit.by {
            Source::Address => "ipv4_addr",
            Source::Hardware => "ether_addr",
        }
    );
    // As many clients as a network can hold, and no memory until one of
    // them turns up: a smaller ceiling would be a set that fills up under
    // exactly the attack it is there for, and a full set matches nothing.
    let _ = writeln!(out, "\t\tsize 65535");
    // Longer than the longest window a limit uses, because the entry *is*
    // the count: one that expired mid-window would hand the client a fresh
    // allowance.
    out.push_str(&IDLE.lines());
    let _ = writeln!(out, "\t}}\n");
    // The same over IPv6, in a set of its own: see `ipv6_sender`.
    let ipv6 = over_ipv6(config, opening);
    if ipv6 {
        let _ = writeln!(
            out,
            "\t# The same over IPv6, counted per {}.\n\
             \tset {}{SIXTY_FOUR} {{\n\t\ttype ipv6_addr\n\t\tsize 65535\n{}\t}}\n",
            ipv6_sender(opening).1,
            opening.flood.set,
            IDLE.lines()
        );
    }
    // Where a full set refuses, the senders accepted: a plain set beside
    // each one the ceiling counts in -- a lookup in a set whose elements
    // carry a limit matches nothing, and an update into a full plain set
    // fails, so the accept that makes it refuses.
    if !is_exposed(config, &opening.from) {
        let ipv4 = match opening.flood.limit.by {
            Source::Address => "ipv4_addr",
            Source::Hardware => "ether_addr",
        };
        let _ = writeln!(out, "{}", seen_set(&opening.flood.set, ipv4));
        if ipv6 {
            let _ = writeln!(
                out,
                "{}",
                seen_set(&format!("{}{SIXTY_FOUR}", opening.flood.set), "ipv6_addr")
            );
        }
    }
    if let Some(answered) = opening.flood.answered {
        out.push_str(&answered_sets(&opening.flood.set, answered, ipv6));
    }
    if opening.flood.limit.counting == Counting::CompletedConnection {
        out.push_str(&begun_sets(config, opening));
    }
    out
}

/// What the set that counts the TCP handshakes each address begins at an
/// opening is named after its ceiling's set ([`begun`]).
const BEGUN: &str = ".begun";

/// The sets the handshakes each address begins at `opening` are counted
/// in, over each family, and the counter of those begun past them
/// ([`begun`]).
fn begun_sets(config: &Config, opening: &Opening) -> String {
    let set = &opening.flood.set;
    let mut out = format!(
        "\t# On {}: handshakes begun from one address, counted per SYN: {}.\n\
         \tset {set}{BEGUN} {{\n\t\ttype ipv4_addr\n\t\tsize 65535\n{}\t}}\n\n",
        opening.from,
        begun_limit(opening),
        IDLE.lines(),
    );
    if over_ipv6(config, opening) {
        let _ = writeln!(
            out,
            "\t# The same over IPv6, counted per {}.\n\
             \tset {set}{SIXTY_FOUR}{BEGUN} {{\n\t\ttype ipv6_addr\n\t\tsize 65535\n{}\t}}\n",
            ipv6_sender(opening).1,
            IDLE.lines()
        );
    }
    let _ = writeln!(
        out,
        "\t# The handshakes begun past them, each an attack in an address's name.\n\
         \tcounter {FORGED}{set} {{\n\t}}\n"
    );
    out
}

/// The ceiling of the handshakes one address may begin at `opening`,
/// counted by its connections, as nftables says it: as many at once as
/// [`atomos_config::openings::Opening::handshakes_begun_at_once`] says.
fn begun_limit(opening: &Opening) -> String {
    format!(
        "{}/second burst {} packets",
        openings::HANDSHAKES_BEGUN,
        opening.flood.begun_at_once
    )
}

/// What a named counter of the handshakes begun past the guard at an
/// opening is named after its ceiling's set ([`begun`]).
const FORGED: &str = "forged.";

/// What the kernel's log says of a handshake begun past the guard at
/// `opening`, before the packet's addresses: the network, the port.
fn forged_said(opening: &Opening) -> String {
    format!(
        "{} {} {}/{}: ",
        filtering::FORGED_SAID,
        opening.from,
        opening.protocol.word(),
        opening.port
    )
}

/// The rules that hold each address to the handshakes it may begin at
/// `opening` on `device` ([`openings::HANDSHAKES_BEGUN`]), over each family,
/// before its connections are counted: a guard of the connection table,
/// which keeps an entry for each until it completes, where a count of
/// completed connections alone would let one address begin any number.
///
/// A SYN past it is marked ([`openings::HANDSHAKE_PAST_THE_GUARD`]), said in
/// the kernel's log with its addresses, ten a second at most, counted by the
/// opening's counter `forged.<set>` and dropped: an attack in the address's
/// name, as no client begins so many, and never the address's fault (the
/// coordinator, review 1 of attack-r9-1). The mark is the handshake's
/// entry's, which the tracker never keeps for a dropped SYN.
fn begun(config: &Config, opening: &Opening, device: &str) -> String {
    let (set, port) = (
        &opening.flood.set,
        format!("{} dport {}", opening.protocol.word(), opening.port),
    );
    let (key, per) = ipv6_sender(opening);
    let past = openings::mark_bits(openings::HANDSHAKE_PAST_THE_GUARD);
    let limit = begun_limit(opening);
    let ipv6 = if over_ipv6(config, opening) {
        format!(
            "\t\tiifname \"{device}\" {port} ct state new update @{set}{SIXTY_FOUR}{BEGUN} {{ {key} \
             limit rate over {limit} }} ct mark set ct mark | {past}\t# the same over IPv6, per \
             {per}\n"
        )
    } else {
        String::new()
    };
    format!(
        "\t\tiifname \"{device}\" {port} ct state new update @{set}{BEGUN} {{ ip saddr limit rate \
         over {limit} }} ct mark set ct mark | {past}\t# handshakes begun from one address, which \
         the connection table holds until they complete\n\
         {ipv6}\
         \t\tiifname \"{device}\" {port} ct mark & {past} == {past} limit rate 10/second burst 20 \
         packets log prefix \"{said}\" level warn\t# past them: an attack in the address's name, \
         said with it\n\
         \t\tiifname \"{device}\" {port} ct mark & {past} == {past} counter name \"{FORGED}{set}\" \
         drop\t# and counted\n",
        said = forged_said(opening)
    )
}

/// What a set of the addresses a `WireGuard` port answered is named after
/// its ceiling's set ([`answered`]).
const ANSWERED: &str = ".answered";

/// What the set that counts a `WireGuard` port's answers to each address is
/// named after its ceiling's set ([`answered`]).
const ANSWERS: &str = ".answers";

/// What the set that counts a `WireGuard` port's cookie replies to each
/// address is named after its ceiling's set ([`answered`]): never
/// [`ANSWERS`], whose count a forger's initiations would then spend.
const COOKIES: &str = ".cookies";

/// What the constant set of a link's other end's fixed address is named
/// after its ceiling's set ([`answered`]).
const FIXED_PEER: &str = ".fixed";

/// The sets a `WireGuard` port's ceiling `of` keeps beside its own
/// ([`answered`]): the addresses it answered, and the count of its answers
/// to each, over each family -- the plain one beside the counted one, as a
/// lookup in a set whose elements carry a limit matches nothing --, the
/// count of its cookie replies to each, and a link's other end's fixed
/// address, from the ruleset's load. The cookie replies' set has the size
/// of the count of what arrives, not of the peers: cookie replies go to
/// whatever address an initiation claims, and a set of the peers' size
/// would be full, and so count nobody new, after as many forged ones.
fn answered_sets(of: &str, answered: Answered, ipv6: bool) -> String {
    let size = answered.size();
    let mut out = String::new();
    let families: &[(&str, &str)] = if ipv6 {
        &[("", "ipv4_addr"), (SIXTY_FOUR, "ipv6_addr")]
    } else {
        &[("", "ipv4_addr")]
    };
    for (family, kind) in families {
        let _ = writeln!(
            out,
            "\t# The addresses {of}'s port answered{}, counted on what it answers them.\n\
             \tset {of}{family}{ANSWERED} {{\n\t\ttype {kind}\n\t\tsize {size}\n{}\t}}\n\n\
             \t# Its answers to each.\n\
             \tset {of}{family}{ANSWERS} {{\n\t\ttype {kind}\n\t\tsize {size}\n{}\t}}\n\n\
             \t# Its cookie replies to each.\n\
             \tset {of}{family}{COOKIES} {{\n\t\ttype {kind}\n\t\tsize 65535\n{}\t}}\n",
            if family.is_empty() { "" } else { ", over IPv6" },
            ANSWERED_KEPT.lines(),
            IDLE.lines(),
            IDLE.lines()
        );
    }
    if let Some(fixed) = answered.fixed {
        let _ = writeln!(
            out,
            "\t# The address {of}'s other end is reached at, fixed: answered from the start.\n\
             \tset {of}{FIXED_PEER} {{\n\t\ttype ipv4_addr\n\t\tflags constant\n\t\telements = {{ {fixed} }}\n\t}}\n"
        );
    }
    out
}

/// What a set of the senders accepted is named after its ceiling's set.
pub(super) const SEEN: &str = ".seen";

/// The plain set of the senders accepted beside the ceiling's set `of`.
pub(super) fn seen_set(of: &str, kind: &str) -> String {
    format!(
        "\t# The senders accepted beside {of}: full, it refuses.\n\
         \tset {of}{SEEN} {{\n\t\ttype {kind}\n\t\tsize 65535\n{}\t}}\n",
        IDLE.lines()
    )
}

/// How long a client is remembered after it stops asking.
pub(super) const IDLE: Expiry = Expiry(10 * 60);

/// How long the count of a client's new connections of a second is kept.
pub(super) const NEW_KEPT: Expiry = Expiry(60);

/// The rules that count what arrives, above the state check.
///
/// Each a client's own, and an opening's: the test's prober relies on it,
/// asking a network's ports beside the other networks' and beside a scan
/// from the same network (`Asker`, in atomos-testd). A limit here not keyed
/// on the sender, or one on all of a sender's new connections, would let
/// those asks drop one another, and a closed port's claim hold for the wrong
/// reason: a change of that kind is one to the prober as well.
///
/// **Above**, for the reason the forward chain's limits are: below it almost
/// every packet has already been accepted as part of an established
/// conversation — and for a service without connections, conntrack calls the
/// second query of a client that reused its source port "established". A limit
/// there would count the first packet of each conversation and call itself a
/// limit on requests.
///
/// **On what the address has proven, never on what anybody may send in its
/// name** (attack-r9-1; [`Counting`]): a source address is whatever the
/// packet's sender writes, so a count at the first packet an address claims
/// is spent by a forger in the address's name. A TCP connection is counted
/// once, at its first packet the tracker calls established in the
/// direction it began, with longer to live than a handshake answered and
/// not completed -- its sender answered the SYN-ACK that went to the
/// address it claims, within the tracker's window, whether with an
/// acknowledgement alone or with its request and its FIN as well; a forged
/// SYN's SYN-ACK goes to the address's holder, who answers it with a reset
/// -- and marked counted
/// there; over the ceiling that packet is answered with a reset and the
/// entry marked refused, every later packet of it dropped: the reset closes
/// the tracker's entry, which it forgets within ten seconds, where a dropped
/// acknowledgement would leave it an established connection's days and let
/// a client fill the table with handshakes completed past its ceiling. A
/// `WireGuard` port's
/// handshakes are counted on what each sender sends until `WireGuard` has
/// answered it, and on the answers after ([`answered`]). A datagram proves
/// nothing of its sender: what is counted per packet stays counted on the
/// address it claims, which only the service's own protocol can prove.
///
/// What remains, said in the manual: the connection tracker calls a packet
/// established once the SYN-ACK went back, whatever it acknowledges, and
/// moves the entry on -- past the answered handshake's minute, which the
/// count asks for ([`Counting::counted`]) -- only for a segment
/// acknowledging one of the 66,001 numbers up to the SYN-ACK's own plus one
/// (measured on Linux 6.12 for attack-r9-1). A forger who sends a SYN in
/// the name of an address that does not answer the SYN-ACK, and then
/// guesses, spends one connection of the address's holder for about every
/// 65,000 packets; the SYN proxy's cookie, where it answers, about one
/// guess in 500 million.
pub(super) fn guards(config: &Config, openings: &[Opening]) -> String {
    let mut out = String::new();
    let echoed = atomos_config::openings::echoed(config);
    if openings.is_empty() && echoed.is_empty() {
        return out;
    }

    let _ = writeln!(
        out,
        "\n\t\t# How much one client may have of each of these, before what may be\n\
         \t\t# reached at all is decided below. A ceiling one machine can exhaust\n\
         \t\t# would take the service away from everybody else, so each is counted\n\
         \t\t# per client (§12)."
    );
    // By `update`, which keeps a sender's entry while it asks, as the set of
    // the senders accepted beside it does (`seen_set`): an entry made by
    // `add` lapses ten minutes after its first packet however busy the
    // sender, and an accepted sender could outlive its count -- uncounted,
    // where the ceiling's set had meanwhile filled.
    // And counted once: a port opened to several peers in one set is one
    // ceiling, which a rule for each peer would spend as many times.
    let mut counted = std::collections::BTreeSet::new();
    for opening in openings {
        if !counted.insert((
            opening.flood.set.as_str(),
            opening.protocol.word(),
            opening.port,
        )) {
            continue;
        }
        let counting = opening.flood.limit.counting;
        let (set, rate) = (&opening.flood.set, opening.flood.limit.nft());
        // Where the sender is counted on what WireGuard answers it, once it
        // has: an answered address -- a link's other end's fixed one from
        // the start -- is not counted on what arrives in its name.
        let unanswered = |family: Family| {
            opening
                .flood
                .answered
                .map_or_else(String::new, |answered| match family {
                    Family::Ipv4 => format!(
                        " ip saddr != @{set}{ANSWERED}{}",
                        answered.fixed.map_or_else(String::new, |_| format!(
                            " ip saddr != @{set}{FIXED_PEER}"
                        ))
                    ),
                    Family::Ipv6 => format!(" ip6 saddr != @{set}{SIXTY_FOUR}{ANSWERED}"),
                })
        };
        for device in reached_over(config, opening) {
            let port = format!("{} dport {}", opening.protocol.word(), opening.port);
            if opening.proxied && device == opening.from {
                out.push_str(&proven(opening));
            }
            // A connection refused over its sender's ceiling, refused whole:
            // every packet after the one answered with a reset.
            if counting == Counting::CompletedConnection {
                out.push_str(&begun(config, opening, &device));
                let _ = writeln!(
                    out,
                    "\t\tiifname \"{device}\" {port} ct mark & {refusal} == {refusal} drop\t# {}: \
                     the rest of a connection refused",
                    opening.flood.limit.counts,
                    refusal = openings::mark_bits(openings::CONNECTION_REFUSED)
                );
            }
            let refused = counting.refused();
            let _ = writeln!(
                out,
                "\t\tiifname \"{device}\" {port}{}{} update @{set} {{ {} limit rate over {rate} }}{refused}\t# {}",
                counting.counted(Family::Ipv4),
                unanswered(Family::Ipv4),
                opening.flood.limit.by.nft(),
                opening.flood.limit.counts
            );
            if over_ipv6(config, opening) {
                let (key, per) = ipv6_sender(opening);
                let _ = writeln!(
                    out,
                    "\t\tiifname \"{device}\" {port}{}{} update @{set}{SIXTY_FOUR} {{ {key} limit \
                     rate over {rate} }}{refused}\t# the same over IPv6, per {per}",
                    counting.counted(Family::Ipv6),
                    unanswered(Family::Ipv6),
                );
            }
        }
    }
    // Every echo, not the first of each: what ping sends next is the same
    // conversation to conntrack.
    for network in echoed {
        for device in config.interfaces(network) {
            let _ = writeln!(
                out,
                "\t\tiifname \"{}\" icmp type echo-request update @{} {{ ip saddr limit rate over \
                 {} }} drop\t# {}",
                device.name,
                echo_set(network),
                ECHO.nft(),
                ECHO.counts
            );
        }
    }
    out
}

/// What the output chain keeps of a `WireGuard` port's answers (`answered`
/// in the baseline), on each port a sender is counted on them
/// ([`Counting::HandshakeBegunOrAnswered`]): each handshake response it
/// sends (message type 2) counted per address it goes to, at the port's
/// ceiling, and dropped over it -- only a holder of a peer's key makes it
/// send one -- then the address recorded as answered; and each initiation
/// of its own (type 1: the end of a link that dials, Q-274) records the
/// address it goes to. The input chain then counts an answered address on
/// these, not on what arrives in its name ([`guards`]).
///
/// Its cookie reply (type 3), which `WireGuard` under load sends to
/// whatever address an initiation claims, records nothing, and is counted
/// per address it goes to in a set of its own, at the port's ceiling, and
/// dropped over it: initiations in an answered address's name are not
/// counted as they arrive, so without it a forger would have any number of
/// cookie replies sent there; counted with the answers, they would spend
/// that address's.
///
/// Each port once, whatever networks it is opened on: what `WireGuard`
/// sends from its port is its own, whichever way out it leaves by -- so
/// the rules name no interface. An address is kept [`ANSWERED_KEPT`] after
/// its last answer, renewed by each; a full set adds nothing, and an
/// address it has no room for is counted on what it sends, as before.
///
/// What remains, said in the manual: a sender never yet answered whose
/// address a forger knows is silenced while the forger keeps sending --
/// and every sender is so after a boot or a load of the ruleset, whose
/// `flush ruleset` empties the sets of the answered ([`ANSWERED_KEPT`]),
/// until `WireGuard` answers it again; a
/// holder of a peer's key can fill the set; a captured initiation replayed
/// from another address after `WireGuard` restarted is answered once
/// there, as `WireGuard` itself takes it; under load, a forger who knows
/// the machine's public key can spend an address's cookie replies, so that
/// its holder may wait for one while the forging lasts; where the set of
/// the cookie replies is full -- 65,535 addresses within ten minutes --
/// those to a new address go uncounted; a flood at line rate fills
/// `WireGuard`'s queue of handshakes whatever the ruleset does.
pub(super) fn answered(config: &Config, openings: &[Opening]) -> String {
    let mut out = String::new();
    let mut kept = std::collections::BTreeSet::new();
    for opening in openings {
        if opening.flood.answered.is_none()
            || !kept.insert((opening.flood.set.as_str(), opening.port))
        {
            continue;
        }
        let (set, port, rate) = (&opening.flood.set, opening.port, opening.flood.limit.nft());
        let (answer, begun) = (openings::HANDSHAKE_ANSWERED, openings::HANDSHAKE_BEGUN);
        let cookie = openings::COOKIE_REPLIED;
        let _ = writeln!(
            out,
            "\t\t# {}: what WireGuard answers each address, counted, and the addresses\n\
             \t\t# it answered or dials.\n\
             \t\tudp sport {port} {answer} update @{set}{ANSWERS} {{ ip daddr limit rate over \
             {rate} }} drop\t# {}, answered\n\
             \t\tudp sport {port} {answer} update @{set}{ANSWERED} {{ ip daddr }}\n\
             \t\tudp sport {port} {begun} update @{set}{ANSWERED} {{ ip daddr }}\n\
             \t\tudp sport {port} {cookie} update @{set}{COOKIES} {{ ip daddr limit rate over \
             {rate} }} drop\t# its cookie replies to one address, which prove nothing of it",
            opening.because, opening.flood.limit.counts,
        );
        // Over IPv6 where the opening takes it, as its sets are ([`sender_sets`]).
        if over_ipv6(config, opening) {
            let (key, per) = ipv6_counted(opening, "ip6 daddr");
            let _ = writeln!(
                out,
                "\t\tudp sport {port} {answer} update @{set}{SIXTY_FOUR}{ANSWERS} {{ {key} limit \
                 rate over {rate} }} drop\t# the same over IPv6, per {per}\n\
                 \t\tudp sport {port} {answer} update @{set}{SIXTY_FOUR}{ANSWERED} {{ ip6 daddr }}\n\
                 \t\tudp sport {port} {begun} update @{set}{SIXTY_FOUR}{ANSWERED} {{ ip6 daddr }}\n\
                 \t\tudp sport {port} {cookie} update @{set}{SIXTY_FOUR}{COOKIES} {{ {key} limit \
                 rate over {rate} }} drop\t# its cookie replies over IPv6, per {per}"
            );
        }
    }
    out
}

/// The guards of an opening the SYN proxy answers, beside those on its
/// network, which count what comes below the proxy's threshold: counted
/// where the handshake its sender completed reaches the service, over the
/// loopback, and so only for senders that answered the proxy's cookie -- a
/// flood of forged ones never fills the set, nor uses up a real client's
/// allowance. The machine's own connections to itself are not counted.
/// The connection is marked counted there, before its count: its packets
/// on the wire after the proxy handed it on are of the same entry, the
/// tracker's established, and [`guards`] counts none of them again. Over
/// IPv4, said before the mark: the SYN proxy answers nothing else.
fn proven(opening: &Opening) -> String {
    format!(
        "\t\tiif lo tcp dport {port} meta nfproto ipv4 ct state new fib saddr type != local ct mark \
         set ct mark | {counted} update @{set} {{ ip saddr limit rate over {rate} }} drop\t# \
         {because}, once the SYN proxy has checked the handshake\n",
        port = opening.port,
        counted = openings::mark_bits(openings::CONNECTION_COUNTED),
        set = opening.flood.set,
        rate = opening.flood.limit.nft(),
        because = opening.flood.limit.counts,
    )
}
