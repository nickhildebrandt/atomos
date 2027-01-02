// SPDX-License-Identifier: Apache-2.0

//! Each sender's ceilings: the sets an opening's counts are kept in, the
//! rules that count what a sender sends -- on what its address has proven,
//! never on what anybody may send in its name (attack-r9-1) -- and what the
//! output chain records of whom `WireGuard` answered. Parts of the ruleset's
//! value apart from the rest ([`super`]), which lays these where they
//! belong.

use atomos_config::filtering;
use atomos_config::openings::{self, Counting, ECHO, Limit};
use atomos_config::schema::Config;
use atomos_config::schema::firewall::Protocol;
use atomos_ip_address::Family;
use atomos_ruleset::rules::make::{self, COUNTER, DROP};
use atomos_ruleset::rules::{
    AddressKind, Comparison, Counter, Field, Interval, Key, Match, Meter, Per, Rate, Rule, Set,
    Statement, Term, Values, Verdict, families, states,
};

use super::served::{ipv6_counted, ipv6_per, ipv6_sender, over_ipv6, reached_over, sender_key};
use super::{
    ANSWERED_KEPT, Answered, Expiry, HELD, LOOPBACK, ORIGINAL, Opening, SIXTY_FOUR, administrators,
    destination_port, echo_request, echo_set, headed, is_exposed, local_here, only_syn,
};

/// `reject with tcp reset`: the packet dropped, and its sender answered
/// with a TCP reset.
const RESET: Term = Term::Verdict(Verdict::Reset);

/// `ct mark set ct mark | <bits>`: `bits` added to the connection's mark.
fn marked(bits: u32) -> Term {
    Term::Statement(Statement::ConnectionMark(bits))
}

/// `ct mark & <bits> == <value>`: the connection's mark under `bits` as
/// `value` has it.
fn mark_is(bits: u32, value: u32) -> Term {
    Term::Match(Match::ConnectionMark { mask: bits, value })
}

/// `fib saddr type != local`: from an address that is none of this
/// machine's own.
fn not_from_here() -> Term {
    Term::Match(Match::Source {
        negated: true,
        kinds: vec![AddressKind::Local],
    })
}

/// The first word of a `WireGuard` message, as a rule reads the 32 bits
/// after the UDP header (`@th,64,32`): its message type and three reserved
/// zeros (the protocol's whitepaper, section 5.4).
fn first_word(message: u128) -> Term {
    Term::Match(Match::Carried {
        offset: 64,
        length: 32,
        value: message,
    })
}

/// The handshake initiation's first word, message type 1
/// ([`openings::HANDSHAKE_BEGUN`], as a person reads it).
const BEGUN_WORD: u128 = 0x0100_0000;

/// The handshake response's first word, message type 2
/// ([`openings::HANDSHAKE_ANSWERED`]).
const ANSWERED_WORD: u128 = 0x0200_0000;

/// The cookie reply's first word, message type 3
/// ([`openings::COOKIE_REPLIED`]).
const COOKIE_WORD: u128 = 0x0300_0000;

/// A set of `name` holding `key`, at most `size` of them, each kept as
/// `expiry` says, `comment` said above it.
fn kept(name: String, key: Key, size: u32, expiry: Expiry, comment: String) -> Set {
    let mut set = Set::new(name, key).commented(comment);
    set.size = Some(size);
    expiry.on(set)
}

/// How many addresses a set of the answered holds ([`Answered::size`]),
/// as a set's size: the most a set holds where the peers would have more.
fn answered_size(answered: Answered) -> u32 {
    u32::try_from(answered.size()).unwrap_or(u32::MAX)
}

/// The sets one opening's ceilings keep their counts in.
pub(super) fn sender_sets(config: &Config, opening: &Opening) -> Vec<Set> {
    let set = &opening.flood.set;
    let limit = &opening.flood.limit;
    // As many clients as a network can hold, and no memory until one of
    // them turns up: a smaller ceiling would be a set that fills up under
    // exactly the attack it is there for, and a full set matches nothing.
    // Longer than the longest window a limit uses, because the entry *is*
    // the count: one that expired mid-window would hand the client a fresh
    // allowance.
    let mut out = vec![kept(
        set.clone(),
        sender_key(limit.by),
        HELD,
        IDLE,
        format!(
            "On {}: {}, counted per {}: {}.",
            opening.from,
            limit.counts,
            limit.counting.said(),
            limit.nft()
        ),
    )];
    // The same over IPv6, in a set of its own: see `ipv6_sender`.
    let ipv6 = over_ipv6(config, opening);
    if ipv6 {
        out.push(kept(
            format!("{set}{SIXTY_FOUR}"),
            Key::Ipv6,
            HELD,
            IDLE,
            format!("The same over IPv6, counted per {}.", ipv6_per(opening)),
        ));
    }
    // Where a full set refuses, the senders accepted: a plain set beside
    // each one the ceiling counts in -- a lookup in a set whose elements
    // carry a limit matches nothing, and an update into a full plain set
    // fails, so the accept that makes it refuses.
    if !is_exposed(config, &opening.from) {
        out.push(seen_set(set, sender_key(limit.by)));
        if ipv6 {
            out.push(seen_set(&format!("{set}{SIXTY_FOUR}"), Key::Ipv6));
        }
    }
    if let Some(answered) = opening.flood.answered {
        out.extend(answered_sets(set, answered, ipv6));
    }
    if limit.counting == Counting::CompletedConnection {
        out.extend(begun_sets(config, opening));
    }
    out
}

/// What the set that counts the TCP handshakes each address begins at an
/// opening is named after its ceiling's set ([`begun`]).
const BEGUN: &str = ".begun";

/// The sets the handshakes each address begins at `opening` are counted
/// in, over each family ([`begun`]); the counter of those begun past them
/// is the table's ([`forged_counters`]).
fn begun_sets(config: &Config, opening: &Opening) -> Vec<Set> {
    let set = &opening.flood.set;
    let mut out = vec![kept(
        format!("{set}{BEGUN}"),
        Key::Ipv4,
        HELD,
        IDLE,
        format!(
            "On {}: handshakes begun from one address, counted per SYN: {}.",
            opening.from,
            begun_limit(opening)
        ),
    )];
    if over_ipv6(config, opening) {
        out.push(kept(
            format!("{set}{SIXTY_FOUR}{BEGUN}"),
            Key::Ipv6,
            HELD,
            IDLE,
            format!("The same over IPv6, counted per {}.", ipv6_per(opening)),
        ));
    }
    out
}

/// The counters of the handshakes begun past the guard ([`begun`]), one
/// for each set of an opening whose connections are counted, declared once
/// as the set is.
pub(super) fn forged_counters(openings: &[Opening]) -> Vec<Counter> {
    let mut declared = std::collections::BTreeSet::new();
    openings
        .iter()
        .filter(|opening| opening.flood.limit.counting == Counting::CompletedConnection)
        .filter(|opening| declared.insert(opening.flood.set.as_str()))
        .map(|opening| Counter {
            name: format!("{FORGED}{}", opening.flood.set),
            line: 0,
            comment: Some(
                "The handshakes begun past them, each an attack in an address's name.".to_owned(),
            ),
        })
        .collect()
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

/// The meter of [`begun_limit`]: what goes over it matches.
fn begun_meter(opening: &Opening) -> Meter {
    Meter::Rate(
        Rate::over(openings::HANDSHAKES_BEGUN, Per::Second).burst(opening.flood.begun_at_once),
    )
}

/// What a named counter of the handshakes begun past the guard at an
/// opening is named after its ceiling's set ([`begun`]).
const FORGED: &str = "forged.";

/// What the kernel's log says of a handshake begun past the guard at
/// `opening`, before the packet's addresses: the network, the port.
fn forged_said(opening: &Opening) -> String {
    format!(
        "atomos-forged {} {}/{}: ",
        opening.from,
        opening.protocol.word(),
        opening.port
    )
}

/// The terms every rule of `opening` on `device` begins with: the
/// interface it arrives on and the port.
fn asked(opening: &Opening, device: &str) -> Vec<Term> {
    vec![
        make::names(Field::InputInterface, &[device]),
        make::port(destination_port(opening.protocol), opening.port),
    ]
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
fn begun(config: &Config, opening: &Opening, device: &str) -> Vec<Rule> {
    let set = &opening.flood.set;
    let past = openings::HANDSHAKE_PAST_THE_GUARD;
    let meter = Some(begun_meter(opening));
    let mut out = Vec::new();
    let mut terms = asked(opening, device);
    terms.extend([
        make::state(&[states::NEW]),
        make::update(format!("{set}{BEGUN}"), Field::Ipv4Source, meter),
        marked(past),
    ]);
    out.push(Rule::of(terms).commented(
        "handshakes begun from one address, which the connection table holds until they complete",
    ));
    if over_ipv6(config, opening) {
        let (update, per) = ipv6_sender(opening, format!("{set}{SIXTY_FOUR}{BEGUN}"), meter);
        let mut terms = asked(opening, device);
        terms.extend([make::state(&[states::NEW]), update, marked(past)]);
        out.push(Rule::of(terms).commented(format!("the same over IPv6, per {per}")));
    }
    let mut terms = asked(opening, device);
    terms.extend([
        mark_is(past, past),
        make::limit(Rate::within(10, Per::Second).burst(20)),
        make::log(forged_said(opening)),
    ]);
    out.push(Rule::of(terms).commented("past them: an attack in the address's name, said with it"));
    let mut terms = asked(opening, device);
    terms.extend([
        mark_is(past, past),
        make::counter(format!("{FORGED}{set}")),
        DROP,
    ]);
    out.push(Rule::of(terms).commented("and counted"));
    out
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
fn answered_sets(of: &str, answered: Answered, ipv6: bool) -> Vec<Set> {
    let size = answered_size(answered);
    let mut out = Vec::new();
    let families: &[(&str, Key)] = if ipv6 {
        &[("", Key::Ipv4), (SIXTY_FOUR, Key::Ipv6)]
    } else {
        &[("", Key::Ipv4)]
    };
    for (family, key) in families {
        out.extend([
            kept(
                format!("{of}{family}{ANSWERED}"),
                *key,
                size,
                ANSWERED_KEPT,
                format!(
                    "The addresses {of}'s port answered{}, counted on what it answers them.",
                    if family.is_empty() { "" } else { ", over IPv6" }
                ),
            ),
            kept(
                format!("{of}{family}{ANSWERS}"),
                *key,
                size,
                IDLE,
                "Its answers to each.".to_owned(),
            ),
            kept(
                format!("{of}{family}{COOKIES}"),
                *key,
                HELD,
                IDLE,
                "Its cookie replies to each.".to_owned(),
            ),
        ]);
    }
    if let Some(fixed) = answered.fixed {
        let mut set = Set::new(format!("{of}{FIXED_PEER}"), Key::Ipv4).commented(format!(
            "The address {of}'s other end is reached at, fixed: answered from the start."
        ));
        set.constant = true;
        set.elements = Some(Values::Intervals(vec![Interval::of(
            u32::from(fixed).into(),
        )]));
        out.push(set);
    }
    out
}

/// What a set of the senders accepted is named after its ceiling's set.
pub(super) const SEEN: &str = ".seen";

/// The plain set of the senders accepted beside the ceiling's set `of`.
pub(super) fn seen_set(of: &str, key: Key) -> Set {
    kept(
        format!("{of}{SEEN}"),
        key,
        HELD,
        IDLE,
        format!("The senders accepted beside {of}: full, it refuses."),
    )
}

/// How long a client is remembered after it stops asking.
pub(super) const IDLE: Expiry = Expiry(10 * 60);

/// How long the count of a client's new connections of a second is kept.
pub(super) const NEW_KEPT: Expiry = Expiry(60);

/// The meter of `limit`: its rate over, its burst.
fn ceiling(limit: &Limit) -> Meter {
    let per = match limit.per {
        openings::Interval::Second => Per::Second,
        openings::Interval::Minute => Per::Minute,
    };
    Meter::Rate(Rate::over(limit.rate.get().into(), per).burst(limit.burst.get()))
}

/// What of a packet arriving over `family` is matched for it to be counted
/// for `counting`, after the port: nothing for every packet; for a
/// completed connection, the family said before the mark is -- the other
/// family's packet would otherwise be marked counted and not counted --, its
/// first established packet in the direction it began that the tracker has
/// moved on ([`openings::HANDSHAKE_ANSWERED_UNCOMPLETED`]), not yet counted,
/// marked counted ([`openings::CONNECTION_COUNTED`]); the first 32 bits
/// after the UDP header for a handshake begun; a flow's first packet.
fn counted(counting: Counting, family: Family) -> Vec<Term> {
    match counting {
        Counting::EveryPacket => Vec::new(),
        Counting::CompletedConnection => vec![
            make::family(match family {
                Family::Ipv4 => families::IPV4,
                Family::Ipv6 => families::IPV6,
            }),
            make::state(&[states::ESTABLISHED]),
            make::is(Field::ConnectionDirection, &[Interval::of(ORIGINAL)]),
            Term::Match(Match::Expiration {
                comparison: Comparison::Greater,
                milliseconds: openings::HANDSHAKE_ANSWERED_UNCOMPLETED.saturating_mul(1_000),
            }),
            mark_is(openings::CONNECTION_COUNTED, 0),
            marked(openings::CONNECTION_COUNTED),
        ],
        Counting::HandshakeBegunOrAnswered => vec![first_word(BEGUN_WORD)],
        Counting::NewFlow => vec![make::state(&[states::NEW])],
    }
}

/// What the rule does with what goes over the ceiling, after its count:
/// dropped; a completed connection marked refused and its packet answered
/// with a TCP reset, so that its client stops at once and the tracker
/// closes its entry ([`openings::CONNECTION_REFUSED`]).
fn refusal(counting: Counting) -> Vec<Term> {
    match counting {
        Counting::EveryPacket | Counting::HandshakeBegunOrAnswered | Counting::NewFlow => {
            vec![DROP]
        }
        Counting::CompletedConnection => vec![marked(openings::CONNECTION_REFUSED), RESET],
    }
}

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
/// -- and marked counted there; over the ceiling that packet is answered
/// with a reset and the entry marked refused, every later packet of it
/// dropped: the reset closes the tracker's entry, which it forgets within
/// ten seconds, where a dropped acknowledgement would leave it an
/// established connection's days and let a client fill the table with
/// handshakes completed past its ceiling. A `WireGuard` port's handshakes
/// are counted on what each sender sends until `WireGuard` has answered
/// it, and on the answers after ([`answered`]). A datagram proves nothing
/// of its sender: what is counted per packet stays counted on the address
/// it claims, which only the service's own protocol can prove.
///
/// What remains, said in the manual: the connection tracker calls a packet
/// established once the SYN-ACK went back, whatever it acknowledges, and
/// moves the entry on -- past the answered handshake's minute, which the
/// count asks for ([`counted`]) -- only for a segment acknowledging one of
/// the 66,001 numbers up to the SYN-ACK's own plus one (measured on Linux
/// 6.12 for attack-r9-1). A forger who sends a SYN in the name of an
/// address that does not answer the SYN-ACK, and then guesses, spends one
/// connection of the address's holder for about every 65,000 packets; the
/// SYN proxy's cookie, where it answers, about one guess in 500 million.
pub(super) fn guards(config: &Config, openings: &[Opening]) -> Vec<Rule> {
    let mut out = Vec::new();
    // By `update`, which keeps a sender's entry while it asks, as the set of
    // the senders accepted beside it does (`seen_set`): an entry made by
    // `add` lapses ten minutes after its first packet however busy the
    // sender, and an accepted sender could outlive its count -- uncounted,
    // where the ceiling's set had meanwhile filled.
    // And counted once: a port opened to several peers in one set is one
    // ceiling, which a rule for each peer would spend as many times.
    let mut counted_once = std::collections::BTreeSet::new();
    for opening in openings {
        if !counted_once.insert((
            opening.flood.set.as_str(),
            opening.protocol.word(),
            opening.port,
        )) {
            continue;
        }
        let counting = opening.flood.limit.counting;
        let set = &opening.flood.set;
        let meter = Some(ceiling(&opening.flood.limit));
        let key = match opening.flood.limit.by {
            openings::Source::Address => Field::Ipv4Source,
            openings::Source::Hardware => Field::HardwareSource,
        };
        // Where the sender is counted on what WireGuard answers it, once it
        // has: an answered address -- a link's other end's fixed one from
        // the start -- is not counted on what arrives in its name.
        let unanswered = |family: Family| -> Vec<Term> {
            opening
                .flood
                .answered
                .map_or_else(Vec::new, |answered| match family {
                    Family::Ipv4 => {
                        let mut terms = vec![make::not_member(
                            Field::Ipv4Source,
                            format!("{set}{ANSWERED}"),
                        )];
                        if answered.fixed.is_some() {
                            terms.push(make::not_member(
                                Field::Ipv4Source,
                                format!("{set}{FIXED_PEER}"),
                            ));
                        }
                        terms
                    }
                    Family::Ipv6 => vec![make::not_member(
                        Field::Ipv6Source,
                        format!("{set}{SIXTY_FOUR}{ANSWERED}"),
                    )],
                })
        };
        for device in reached_over(config, opening) {
            // A connection refused over its sender's ceiling, refused whole:
            // every packet after the one answered with a reset.
            if counting == Counting::CompletedConnection {
                out.extend(begun(config, opening, &device));
                let mut terms = asked(opening, &device);
                terms.extend([
                    mark_is(openings::CONNECTION_REFUSED, openings::CONNECTION_REFUSED),
                    DROP,
                ]);
                out.push(Rule::of(terms).commented(format!(
                    "{}: the rest of a connection refused",
                    opening.flood.limit.counts
                )));
            }
            let mut terms = asked(opening, &device);
            terms.extend(counted(counting, Family::Ipv4));
            terms.extend(unanswered(Family::Ipv4));
            terms.push(make::update(set.as_str(), key, meter));
            terms.extend(refusal(counting));
            out.push(Rule::of(terms).commented(opening.flood.limit.counts));
            if over_ipv6(config, opening) {
                let (update, per) = ipv6_sender(opening, format!("{set}{SIXTY_FOUR}"), meter);
                let mut terms = asked(opening, &device);
                terms.extend(counted(counting, Family::Ipv6));
                terms.extend(unanswered(Family::Ipv6));
                terms.push(update);
                terms.extend(refusal(counting));
                out.push(Rule::of(terms).commented(format!("the same over IPv6, per {per}")));
            }
        }
    }
    for (port, guarded) in proven_ports(openings, &forgotten_ports(config)) {
        out.extend(proven(port, &guarded));
    }
    // Every echo, not the first of each: what ping sends next is the same
    // conversation to conntrack.
    for network in atomos_config::openings::echoed(config) {
        for device in config.interfaces(network) {
            out.push(
                Rule::of(vec![
                    make::names(Field::InputInterface, &[device.name.as_str()]),
                    echo_request(),
                    make::update(echo_set(network), Field::Ipv4Source, Some(ceiling(&ECHO))),
                    DROP,
                ])
                .commented(ECHO.counts),
            );
        }
    }
    headed(
        out,
        "How much one client may have of each of these, before what may be\n\
         reached at all is decided below. A ceiling one machine can exhaust\n\
         would take the service away from everybody else, so each is counted\n\
         per client (§12).",
    )
}

/// What the output chain keeps of a `WireGuard` port's answers, on each
/// port a sender is counted on them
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
/// and every sender is so after a boot, which keeps no set of the answered
/// ([`ANSWERED_KEPT`]), until `WireGuard` answers it again; a holder of a
/// peer's key can fill the set; a captured initiation replayed from
/// another address after `WireGuard` restarted is answered once there, as
/// `WireGuard` itself takes it; under load, a forger who knows the
/// machine's public key can spend an address's cookie replies, so that its
/// holder may wait for one while the forging lasts; where the set of the
/// cookie replies is full -- 65,535 addresses within ten minutes -- those
/// to a new address go uncounted; a flood at line rate fills `WireGuard`'s
/// queue of handshakes whatever the ruleset does.
pub(super) fn answered(config: &Config, openings: &[Opening]) -> Vec<Rule> {
    let mut out = Vec::new();
    let mut kept_once = std::collections::BTreeSet::new();
    for opening in openings {
        if opening.flood.answered.is_none()
            || !kept_once.insert((opening.flood.set.as_str(), opening.port))
        {
            continue;
        }
        let (set, port) = (&opening.flood.set, opening.port);
        let meter = Some(ceiling(&opening.flood.limit));
        let carrying = |word: u128| vec![make::port(Field::UdpSourcePort, port), first_word(word)];
        let with = |mut terms: Vec<Term>, more: Vec<Term>| {
            terms.extend(more);
            terms
        };
        let mut rules = vec![
            Rule::of(with(
                carrying(ANSWERED_WORD),
                vec![
                    make::update(format!("{set}{ANSWERS}"), Field::Ipv4Destination, meter),
                    DROP,
                ],
            ))
            .commented(format!("{}, answered", opening.flood.limit.counts)),
            Rule::of(with(
                carrying(ANSWERED_WORD),
                vec![make::update(
                    format!("{set}{ANSWERED}"),
                    Field::Ipv4Destination,
                    None,
                )],
            )),
            Rule::of(with(
                carrying(BEGUN_WORD),
                vec![make::update(
                    format!("{set}{ANSWERED}"),
                    Field::Ipv4Destination,
                    None,
                )],
            )),
            Rule::of(with(
                carrying(COOKIE_WORD),
                vec![
                    make::update(format!("{set}{COOKIES}"), Field::Ipv4Destination, meter),
                    DROP,
                ],
            ))
            .commented("its cookie replies to one address, which prove nothing of it"),
        ];
        // Over IPv6 where the opening takes it, as its sets are
        // ([`sender_sets`]).
        if over_ipv6(config, opening) {
            let counted_to = |of: &str| {
                ipv6_counted(
                    opening,
                    Field::Ipv6Destination,
                    format!("{set}{SIXTY_FOUR}{of}"),
                    meter,
                )
            };
            let (answers, per) = counted_to(ANSWERS);
            let (cookies, _) = counted_to(COOKIES);
            let answered_six = || {
                make::update(
                    format!("{set}{SIXTY_FOUR}{ANSWERED}"),
                    Field::Ipv6Destination,
                    None,
                )
            };
            rules.extend([
                Rule::of(with(carrying(ANSWERED_WORD), vec![answers, DROP]))
                    .commented(format!("the same over IPv6, per {per}")),
                Rule::of(with(carrying(ANSWERED_WORD), vec![answered_six()])),
                Rule::of(with(carrying(BEGUN_WORD), vec![answered_six()])),
                Rule::of(with(carrying(COOKIE_WORD), vec![cookies, DROP]))
                    .commented(format!("its cookie replies over IPv6, per {per}")),
            ]);
        }
        out.extend(headed(
            rules,
            &format!(
                "{}: what WireGuard answers each address, counted, and the addresses\n\
                 it answered or dials.",
                opening.because
            ),
        ));
    }
    out
}

/// The guard of a port the SYN proxy answers, beside those on each network
/// it answers on, which count what comes below the proxy's threshold:
/// counted where the handshake its sender completed reaches the service,
/// over the loopback, and so only for senders that answered the proxy's
/// cookie -- a flood of forged ones never fills a set, nor uses up a real
/// client's allowance. The machine's own connections to itself are not
/// counted.
///
/// **One guard for the port, whatever way the handshake came by**,
/// counting in sets of its own ([`proven_set`]): on the loopback no rule
/// can tell the way, as the interface is the loopback's and the address the
/// proxy's SYN is sent to may be the same on two ways. A rule for each
/// way's opening met every such SYN, and each drew a token of the sender's
/// in its own way's set, so that one way's handshakes spent the other's
/// allowance (open-reds 96957b3ea8). One opening, one token.
///
/// **Counted once.** The connection is marked counted here
/// ([`openings::CONNECTION_COUNTED`]), before its count: its packets on the
/// wire after the proxy handed it on are of the same entry, the tracker's
/// established, and [`guards`] counts none of them again. Over IPv4, said
/// before the mark: the SYN proxy answers nothing else.
///
/// **A refusal the client sees, never silence** (decision 0465). The
/// handshake reaching the service here is one the proxy has completed: a
/// drop of it leaves a client that believes itself connected and hears
/// nothing -- for good, where the server speaks first -- and a reset of it
/// would not reach the client, whose window waits for the proxy's sequence,
/// not the one the proxy's SYN carries. So the ceiling is kept in two
/// steps. Past `limit` -- one no address many people share meets -- the
/// handshake is still handed on, and the sender's address put into the
/// port's set of the refused ([`refused_set`]) for as long as the ceiling
/// takes to give its burst back: its next SYNs are refused before the
/// proxy answers them, with a reset, where its client sees it at once
/// ([`refused`]). Handshakes already completed when the address passed it
/// are handed on up to [`IN_FLIGHT`] at once; only past that -- a flood of
/// handshakes in flight from one real address, no crowd of people -- is
/// one dropped, silently.
///
/// **Nothing remembered on an administrators' way in** (A-8 (a): no set
/// the machine fills itself may cut the administrators' way in, decisions
/// 0092 and 0309): where the port is one ([`Proven::remembered`]), no
/// address is refused for a while; past the ceiling each handshake is
/// answered alone, dropped as before, and the next is asked of the ceiling
/// anew.
///
/// **Counted at every step**, each rule's counter in the ruleset as `nft
/// list ruleset` prints it -- what `atomos test` keeps of the machine's
/// network once a claim asked across it failed: what the guard took in,
/// what was past the ceiling, and what was dropped -- so that a run says
/// who drew the tokens and what came of them.
fn proven(port: u16, proven: &Proven) -> Vec<Rule> {
    let Proven { limit, remembered } = proven;
    let set = proven_set(port);
    let on_the_loopback = || {
        vec![
            make::names(Field::InputInterface, &[LOOPBACK]),
            make::port(Field::TcpDestinationPort, port),
        ]
    };
    let mut taken = on_the_loopback();
    taken.extend([
        make::family(families::IPV4),
        make::state(&[states::NEW]),
        not_from_here(),
        marked(openings::CONNECTION_COUNTED),
        COUNTER,
        make::update(set.as_str(), Field::Ipv4Source, Some(ceiling(limit))),
    ]);
    if !remembered {
        taken.extend([COUNTER, DROP]);
        return vec![Rule::of(taken).commented(format!(
            "{}, once the SYN proxy has checked the handshake, on every way it answers, an \
             administrators' way in among them: nothing remembered, each past the ceiling \
             dropped alone -- the first counter what was taken in, the second what was dropped",
            limit.counts
        ))];
    }
    taken.extend([
        make::update(refused_set(port), Field::Ipv4Source, None),
        COUNTER,
    ]);
    let mut flight = on_the_loopback();
    flight.extend([
        make::state(&[states::NEW]),
        not_from_here(),
        make::update(
            format!("{set}{HARD}"),
            Field::Ipv4Source,
            Some(ceiling(&in_flight(limit))),
        ),
        COUNTER,
        DROP,
    ]);
    vec![
        Rule::of(taken).commented(format!(
            "{}, once the SYN proxy has checked the handshake, on every way it answers: the \
             first counter what was taken in, the second what was past the ceiling, whose \
             sender is refused at its next SYN",
            limit.counts
        )),
        Rule::of(flight).commented("what one address has in flight past that: a flood's, dropped"),
    ]
}

/// How many handshakes the SYN proxy completed one address may have handed
/// on at once past its ceiling, before one is dropped ([`proven`]): those
/// already in flight when the address was refused. As many as a hub's
/// peers behind one translated address ([`openings::WIREGUARD`]'s 256), or
/// the port's own burst where that is more.
pub(super) const IN_FLIGHT: u32 = 256;

/// The ceiling past which a handshake the SYN proxy completed is dropped
/// ([`proven`]): `limit`'s rate, and at once [`IN_FLIGHT`] or its own burst,
/// the more.
pub(super) fn in_flight(limit: &Limit) -> Limit {
    Limit {
        burst: std::num::NonZeroU32::new(IN_FLIGHT)
            .map_or(limit.burst, |at_once| limit.burst.max(at_once)),
        ..*limit
    }
}

/// What the set an address's handshakes in flight are counted in is named
/// after its port's ([`proven_set`]).
pub(super) const HARD: &str = ".flight";

/// The set the handshakes the SYN proxy handed on to `port` are counted in,
/// whatever way each came by ([`proven`]): `proven.tcp22`.
pub(super) fn proven_set(port: u16) -> String {
    format!("proven.tcp{port}")
}

/// The set of the addresses whose handshakes to `port` are refused at
/// their SYN for a while, having passed the port's ceiling ([`proven`]):
/// `refused.tcp22`.
pub(super) fn refused_set(port: u16) -> String {
    format!("refused.tcp{port}")
}

/// How long an address that passed `limit` is refused: as long as the
/// ceiling takes to give its burst back, in whole seconds, at least one.
pub(super) fn refused_for(limit: &Limit) -> Expiry {
    let back = u64::from(limit.burst.get()) * u64::from(limit.per.seconds());
    let seconds = back.div_ceil(u64::from(limit.rate.get())).max(1);
    Expiry(u32::try_from(seconds).unwrap_or(u32::MAX))
}

/// A SYN to a port the SYN proxy answers, on `network`, from an address
/// that passed the port's ceiling on the loopback a moment ago
/// ([`proven`]): refused with a reset before the proxy answers it, so that
/// its client hears at once that it is not let in -- never a handshake
/// completed and then silence. Only a SYN, tracked below the threshold or
/// kept from the tracker above it: a handshake already answered goes on.
pub(super) fn refused(network: &str, port: u16) -> Rule {
    Rule::of(vec![
        make::names(Field::InputInterface, &[network]),
        make::family(families::IPV4),
        make::port(Field::TcpDestinationPort, port),
        only_syn(),
        local_here(),
        make::state(&[states::NEW, states::UNTRACKED]),
        make::member(Field::Ipv4Source, refused_set(port)),
        COUNTER,
        RESET,
    ])
    .commented("past its ceiling a moment ago: refused where its client sees it")
}

/// How the handshakes the SYN proxy hands on to one port are guarded
/// ([`proven`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Proven {
    /// The ceiling they are counted at.
    pub(super) limit: Limit,
    /// Whether an address past it is remembered and refused at its SYN for
    /// a while ([`refused`]): not where the port is an administrators' way
    /// in on a way the proxy answers it on.
    pub(super) remembered: bool,
}

/// Each port the SYN proxy answers, once, with the ceiling its proven
/// handshakes are counted at ([`proven`]): its openings', which on every
/// way it is opened on are one kind's and carry one limit -- and, where two
/// kinds of opening share the port on two ways, the wider of theirs, so
/// that no client is held below its own -- and whether an address past it
/// is remembered: not where the port is among the `forgotten`, an
/// administrators' way in on any of those ways, as on the loopback no rule
/// can tell them apart ([`forgotten_ports`]).
pub(super) fn proven_ports(
    openings: &[Opening],
    forgotten: &std::collections::BTreeSet<u16>,
) -> std::collections::BTreeMap<u16, Proven> {
    let mut ports = std::collections::BTreeMap::new();
    for opening in openings.iter().filter(|opening| opening.proxied) {
        let limit = opening.flood.limit;
        ports
            .entry(opening.port)
            .and_modify(|proven: &mut Proven| proven.limit = wider(proven.limit, limit))
            .or_insert(Proven {
                limit,
                remembered: !forgotten.contains(&opening.port),
            });
    }
    ports
}

/// The ports the SYN proxy answers that are an administrators' way in on
/// a network it answers them on ([`administrators`]): where no address is
/// remembered past its ceiling (A-8 (a)).
pub(super) fn forgotten_ports(config: &Config) -> std::collections::BTreeSet<u16> {
    let proxied = filtering::proxied(config);
    administrators(config)
        .into_iter()
        .filter(|way| {
            way.protocol == Protocol::Tcp
                && proxied.iter().any(|opening| {
                    opening.port == way.port && opening.network == way.network.name.value
                })
        })
        .map(|way| way.port)
        .collect()
}

/// The wider of two ceilings, each of its parts on its own: the greater
/// rate, told in a minute's tokens, and the greater burst, whichever of the
/// two each comes from, so that neither kind's clients are held below their
/// own ceiling in either part.
pub(super) fn wider(one: Limit, other: Limit) -> Limit {
    let a_minute =
        |limit: &Limit| u64::from(limit.rate.get()) * u64::from(60 / limit.per.seconds());
    let faster = if a_minute(&other) > a_minute(&one) {
        other
    } else {
        one
    };
    Limit {
        burst: one.burst.max(other.burst),
        ..faster
    }
}

#[cfg(test)]
mod tests {
    use atomos_config::openings;
    use atomos_ruleset::rules::shown;

    use super::{ANSWERED_WORD, BEGUN_WORD, COOKIE_WORD, first_word};

    /// Verifies: REQ-FIREWALL-210. Technique: the value's `WireGuard`
    /// message types shown as a person reads them. Oracle: the
    /// configuration's words for them, which the claims read the booted
    /// machine's ruleset by (one meaning in two places, held equal).
    #[test]
    fn the_messages_a_rule_reads_are_the_words_the_claims_read() {
        for (word, said) in [
            (BEGUN_WORD, openings::HANDSHAKE_BEGUN),
            (ANSWERED_WORD, openings::HANDSHAKE_ANSWERED),
            (COOKIE_WORD, openings::COOKIE_REPLIED),
        ] {
            assert_eq!(shown::terms(&[first_word(word)]), said);
        }
    }
}
