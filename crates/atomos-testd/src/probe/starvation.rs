// SPDX-License-Identifier: Apache-2.0

//! A DHCP starvation, as an attacker sends one (docs/boot/testd.md:
//! `dhcp-flood-withstood`, decision 0086): made-up hardware addresses, as
//! fast as the prober sends them, each asking twice -- so that one seen
//! before is no client for having been seen -- and taking every address it
//! is offered with a request, as a whole exchange does (RFC 2131, 3.1).
//!
//! The flood is this daemon again, run in the network's namespace as
//! `flood-discoveries`, on a packet socket: each frame carries its own
//! source address, which a socket of IPv4's cannot give it. A packet socket
//! is told the card it sends on by the address of a frame it saw there --
//! the kernel's own, of the first message a client sent to a server, which
//! the prober has its card send before the flood -- so that no address is
//! made here by hand. It counts the offers and acknowledgements to the
//! flood's transactions, and says all three counts.
//!
//! Beside the flood: a client that held a lease before it asks again and is
//! leased, and a new client after it still finds a free address.
//!
//! A flood is sent in one of three manners ([`Flood`]): from the made-up
//! addresses themselves; from the address of the client that holds a lease,
//! borrowed, each frame asking for a made-up one; or, on a network that
//! arrives tagged, with a priority tag within the VLAN's own, which the
//! card adds as it sends.

use std::io::Read;
use std::net::Ipv4Addr;
use std::os::fd::{AsFd, OwnedFd};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use atomos_dhcp::message::Kind;
use atomos_ingress_definition::budgets::{self, Budget, Class, Scope};
use atomos_syscall::net::{
    AddressFamily, RecvFlags, SocketAddrAny, SocketAddress, SocketType, eth,
};

use super::dhcp::{self, Runner};
use super::forged::handed_until;
use super::hardware::{Card, flooder, newcomer};
use super::{Prober, Stand, itself};
use crate::answer::Answer;
use crate::ingress::frames::{
    Answered, answered, asking_for, discovery, release, request, sent_from, tagged, to_a_server,
};

pub(crate) use atomos_testd::values::Flood;

/// How a flood is sent: how many made-up addresses a second, how many in
/// all and for how long at most, how long its answers are waited for after
/// it, and how long the first frame it learns its card from is waited for.
#[derive(Debug, Clone, Copy)]
pub(crate) struct Starvation {
    /// Made-up addresses a second, each asking twice.
    pub(crate) rate: u64,
    /// Made-up addresses in all: the flood ends once each has asked, or
    /// once it has lasted [`Starvation::lasting`], whichever comes first.
    pub(crate) addresses: u32,
    /// For how long at most.
    pub(crate) lasting: Duration,
    /// How long answers are still counted after it.
    pub(crate) answered_within: Duration,
    /// How long a client's first message is waited for.
    pub(crate) awaited: Duration,
}

/// The flood the prober sends: 2,500 made-up addresses a second, 5,000
/// discoveries, for ten seconds, 25,000 addresses in all -- more than a
/// thousand times what the newcomers' budget per port lets through -- its
/// answers counted two seconds after.
pub(crate) const STARVATION: Starvation = Starvation {
    rate: 2_500,
    addresses: 25_000,
    lasting: Duration::from_secs(10),
    answered_within: Duration::from_secs(2),
    awaited: Duration::from_secs(10),
};

/// How a flood of the prober's is sent and bounded.
trait Flooding {
    /// A client's message `frame`, as the flood sends it.
    fn sent(self, frame: &[u8]) -> Vec<u8>;

    /// The budget that bounds what it takes: the newcomers' per port --
    /// every made-up address a newcomer of its own -- or, where the source
    /// is borrowed, the one newcomer's that source is, [`Card::Known`]'s.
    fn bounded_by(self) -> Budget;
}

/// A flood sent from made-up addresses, from [`Card::Known`]'s or doubly tagged.
impl Flooding for Flood {
    fn sent(self, frame: &[u8]) -> Vec<u8> {
        match self {
            Self::MadeUp => frame.to_vec(),
            Self::SpoofedSource => sent_from(frame, Card::Known(self).address()),
            Self::DoubleTagged => tagged(frame, 0),
        }
    }

    fn bounded_by(self) -> Budget {
        let scope = if self == Self::SpoofedSource {
            Scope::Source
        } else {
            Scope::Port
        };
        Budget {
            class: Class::Newcomer,
            scope,
        }
    }
}

/// The mark of the flood's transactions, in their first byte; the other
/// three are the made-up client's index ([`flooder`]).
const MARK: u32 = 0xa7 << 24;

/// How many messages of a flood sent as `flood` says the budget that bounds
/// it lets through over `lived`, the flood and the time its answers were
/// counted after it -- by the machine's clock, which the program refills
/// the budget by (decision 0132): on the virtual clock, many of the
/// prober's seconds where it idled and fewer where it worked.
fn let_through(flood: Flood, lived: Duration) -> u64 {
    let rate = budgets::rate(flood.bounded_by()).unwrap_or(budgets::Rate::per_second(0, 0));
    let refilled = u128::from(rate.frames) * lived.as_millis() / (u128::from(rate.seconds) * 1000);
    rate.burst + u64::try_from(refilled).unwrap_or(u64::MAX)
}

/// How many leases a flood sent as `flood` says may take over `lived`,
/// held: one for every two messages the budget that bounds it lets through
/// -- a lease is a discovery and a request -- and five for the answers
/// still on their way.
#[must_use]
pub(crate) fn bound(flood: Flood, lived: Duration) -> u64 {
    let_through(flood, lived) / 2 + 5
}

/// How many offers a flood sent as `flood` says may be answered with over
/// `lived`, held:
/// one for every message the budget that bounds it lets through -- an offer
/// answers a discovery that reached the server -- and five for the answers
/// still on their way. A pool smaller than what an unbounded flood would
/// take runs out before [`bound`] is passed, with offers raced for one
/// address by many flooders, so the offers say what the leases cannot
/// there: a starvation let through whole (a breaking run of 2026-12-16:
/// 249 offers and 34 leases on a pool of 51).
#[must_use]
pub(crate) fn offered(flood: Flood, lived: Duration) -> u64 {
    let_through(flood, lived) + 5
}

/// What a flood came to: discoveries sent, offers and acknowledgements that
/// answered them, and how long it and the counting of its answers lasted by
/// the world's clock: the machine's on the virtual clock, the prober's own on
/// the real one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Starved {
    /// Discoveries sent.
    pub(crate) sent: u64,
    /// Offers to them.
    pub(crate) offers: u64,
    /// Leases acknowledged to the requests that took them.
    pub(crate) leases: u64,
    /// How long it lasted, with its answers counted after it, by the
    /// world's clock.
    pub(crate) lived: Duration,
    /// Of its leases, how many were free again once given back.
    pub(crate) freed: u64,
    /// Of the asks for them once given back, how many went unanswered and
    /// were asked again.
    pub(crate) unanswered: u64,
}

impl std::fmt::Display for Starved {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            formatter,
            "{} {} {} {} {} {}",
            self.sent,
            self.offers,
            self.leases,
            self.lived.as_millis(),
            self.freed,
            self.unanswered
        )
    }
}

/// What `flood-discoveries` said, read back -- or why it is no count.
fn starved(printed: &str) -> Result<Starved, String> {
    let mut words = printed.split_whitespace().map(str::parse::<u64>);
    match (
        words.next(),
        words.next(),
        words.next(),
        words.next(),
        words.next(),
        words.next(),
        words.next(),
    ) {
        (
            Some(Ok(sent)),
            Some(Ok(offers)),
            Some(Ok(leases)),
            Some(Ok(lived)),
            Some(Ok(freed)),
            Some(Ok(unanswered)),
            None,
        ) => Ok(Starved {
            sent,
            offers,
            leases,
            lived: Duration::from_millis(lived),
            freed,
            unanswered,
        }),
        _ => Err(format!(
            "flood-discoveries said {:?}, which is no count of discoveries, offers and leases, \
             the milliseconds they took, the leases free again and the asks for them unanswered",
            printed.trim()
        )),
    }
}

/// What the claim saw: the flood, the client with a lease asked again
/// during it, a new client asking after it, and that client's lease given
/// back and free again.
struct Seen {
    flooded: Result<Starved, String>,
    again: Result<Ipv4Addr, String>,
    new: Result<Ipv4Addr, String>,
    given_back: Result<usize, String>,
}

/// The answer to what the claim saw of a flood sent as `flood` says.
fn withstood(seen: Seen, flood: Flood) -> Answer {
    let flooded = match seen.flooded {
        Ok(flooded) => flooded,
        Err(why) => return Answer::Failed(format!("not asked: {why}")),
    };
    let lived = flooded.lived;
    let most = bound(flood, lived);
    let budget = flood.bounded_by();
    let sent = flooded.sent;
    match (seen.again, seen.new, seen.given_back) {
        (Err(why), _, _) => Answer::Failed(format!(
            "a client that held a lease was leased nothing during a flood of {sent} \
             discoveries: {why}"
        )),
        (_, Err(why), _) => Answer::Failed(format!(
            "a new client found no free address after a flood of {sent} discoveries took {} \
             leases: {why}",
            flooded.leases
        )),
        _ if flooded.leases > most => Answer::Failed(format!(
            "{sent} discoveries for made-up addresses, {}, took {} leases, where the {} \
             budget lets {most} be taken in {} ms of the world's clock",
            flood.word(),
            flooded.leases,
            budget,
            lived.as_millis()
        )),
        _ if flooded.offers > offered(flood, lived) => Answer::Failed(format!(
            "{sent} discoveries for made-up addresses, {}, were answered with {} offers, \
             where the {} budget lets {} be answered in {} ms of the world's clock",
            flood.word(),
            flooded.offers,
            budget,
            offered(flood, lived),
            lived.as_millis()
        )),
        // Every lease the flood took given back and free again: a run
        // that asks the flood round after round would otherwise fill the
        // pool with them for as long as they last (the release tier's
        // protection run of 2027-01-01, whose voice pool of 51 was full in
        // its ninth round).
        (_, _, Err(why)) => Answer::Failed(format!(
            "a new client after a flood of {sent} discoveries gave its lease back, and it was \
             not free again: {why}"
        )),
        _ if flooded.freed < flooded.leases => Answer::Failed(format!(
            "{sent} discoveries for made-up addresses, {}, took {} leases, of which {} were \
             free again once given back",
            flood.word(),
            flooded.leases,
            flooded.freed
        )),
        (Ok(again), Ok(new), Ok(unanswered)) => Answer::Measured(format!(
            "{sent} discoveries, {} offers and {} leases to them in {} ms of the world's \
             clock, at most {} offers and {most} leases; a client with a lease was leased \
             {again} during it, a new one {new} after{}",
            flooded.offers,
            flooded.leases,
            lived.as_millis(),
            offered(flood, lived),
            dhcp::asked_again(
                usize::try_from(flooded.unanswered)
                    .unwrap_or(usize::MAX)
                    .saturating_add(unanswered)
            )
        )),
    }
}

/// How long the flood runs before the client with a lease asks again: long
/// enough that the newcomers' budget is spent.
const INTO_THE_FLOOD: Duration = Duration::from_secs(1);

/// What runs a command for the prober from the flood's thread and its own:
/// a [`Runner`] that may be shared between threads.
pub(super) type SharedRunner<'a> = &'a (dyn Fn(&[&str]) -> Result<String, String> + Sync);

/// A hardware address of the new client's, drawn from `randomness`.
fn new_client(mut randomness: impl Read) -> Result<String, String> {
    let mut drawn = [0_u8; 2];
    randomness
        .read_exact(&mut drawn)
        .map_err(|error| atomos_error::said(&error))?;
    Ok(crate::ingress::hex(newcomer(drawn)))
}

impl Prober {
    /// Where the prober floods `network` from, and this daemon, which runs
    /// there -- or why it cannot flood it.
    fn flooding(&self, network: &str) -> Result<(&super::Side, String), String> {
        let Some(side) = self.side(network) else {
            return Err(format!("no wire is on {network}"));
        };
        if let Stand::Not(why) = &side.stand {
            return Err(format!("{network}: {why}"));
        }
        Ok((side, itself()?))
    }

    /// `dhcp-flood-withstood`: the flood's own client, [`Card::Known`],
    /// leased on `network`'s wire, then a flood there sent as `flood` says,
    /// its card's own discovery first, the client asking again a second into
    /// it, and a new client asking after it -- asked by `runner`, waited by
    /// `wait`, the new client's address drawn from `randomness`. The lease's
    /// acknowledgement is the event the flood waits for: Kea writes a lease
    /// before it answers, and the ingress program reads it as Kea writes it
    /// (`atomos-ingress clients`, woken by inotify on Kea's state directory),
    /// well before the client asks again.
    pub(super) fn flood_withstood(
        &self,
        (network, flood): (&str, Flood),
        (runner, wait): (SharedRunner<'_>, &dyn Fn(Duration)),
        randomness: impl Read,
    ) -> Answer {
        let (side, program) = match self.flooding(network) {
            Ok(flooding) => flooding,
            Err(why) => return Answer::Failed(format!("not asked: {why}")),
        };
        let namespace = side.namespace.as_str();
        let asking: Runner<'_> = runner;
        let (client, made) = dhcp::client(namespace, &Card::Known(flood).written(), asking);
        if let Err(why) = made.and_then(|()| dhcp::leased(&client, "starved", asking)) {
            dhcp::left_nothing(namespace, &client, asking);
            return Answer::Failed(format!(
                "not asked: no client was leased before the flood: {why}"
            ));
        }
        // What the flood printed, written by its thread, which the scope
        // joins -- a panic of its resumed there.
        let mut printed = Err(String::new());
        let again = std::thread::scope(|scope| {
            scope.spawn(|| {
                printed = runner(&[
                    "ip",
                    "netns",
                    "exec",
                    namespace,
                    &program,
                    "flood-discoveries",
                    flood.word(),
                ]);
            });
            // The card's own discovery, which the flood learns the card
            // from; what it is answered is not this claim's.
            let _ = dhcp::asked_once(namespace);
            wait(INTO_THE_FLOOD);
            dhcp::leased(&client, "starved", asking)
        });
        dhcp::left_nothing(namespace, &client, asking);
        // The new client's lease given back, and asked for again: a
        // hardware address drawn anew each flood would otherwise hold an
        // address of the pool for as long as the lease lasts, and a run that
        // asks the flood again and again -- the breaking run asks it broken
        // and mended, the release tier's every disturbance -- would empty the
        // pool for whatever is asked after it (row 602c3cf618: a voice pool
        // of 51 full by the ninth round). The known client's lease stays: it
        // is one address, the same each flood, which the machine's ingress
        // program knows it by.
        let mut given_back = Ok(0);
        let new = new_client(randomness).and_then(|hardware| {
            let (newcomer, made) = dhcp::client(namespace, &hardware, asking);
            match made.and_then(|()| dhcp::lease_of(&newcomer, "newcomer", asking)) {
                Ok(lease) => {
                    given_back = dhcp::given_back(namespace, (&newcomer, &hardware), lease, asking);
                    Ok(lease.0)
                }
                Err(why) => {
                    dhcp::left_nothing(namespace, &newcomer, asking);
                    Err(why)
                }
            }
        });
        withstood(
            Seen {
                flooded: printed.and_then(|printed| starved(&printed)),
                again,
                new,
                given_back,
            },
            flood,
        )
    }
}

/// A packet socket handed every frame of its namespace's cards, sent and
/// received, and able to send one whole. Needs `CAP_NET_RAW`.
pub(crate) fn packet_socket() -> Result<OwnedFd, std::io::Error> {
    Ok(atomos_syscall::net::socket(
        AddressFamily::PACKET,
        SocketType::RAW,
        Some(eth::ALL),
    )?)
}

/// `flood-discoveries MANNER`: the flood `starvation` says, sent as
/// `flood` says, on the card the first client's
/// message to a server was seen on, on the socket `open` gives --
/// [`packet_socket`]'s -- timed by `now`, the world's clock. Said as how
/// many discoveries were sent, how many offers and leases answered them,
/// and how long that took by the world's clock ([`Starved`]).
#[expect(
    clippy::disallowed_macros,
    clippy::print_stderr,
    clippy::print_stdout,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
pub(crate) fn flood_discoveries(
    flood: Flood,
    open: impl FnOnce() -> Result<OwnedFd, std::io::Error>,
    (starvation, now): (&Starvation, fn() -> Result<u128, String>),
) -> ExitCode {
    let came = open().and_then(|socket| {
        let flooded = flooded(
            &socket,
            atomos_syscall_process::random::Source,
            (starvation, flood),
            now,
        )?;
        let offered = given_back(
            &socket,
            &flooded.card,
            &flooded.taken,
            (PAST_THE_GRANTS_SECOND, ASKED_AGAIN),
        )?;
        let freed = flooded
            .taken
            .iter()
            .zip(&offered)
            .filter(|(lease, offered)| offered.last() == Some(&Some(lease.address)))
            .count();
        let unanswered = offered
            .iter()
            .flatten()
            .filter(|each| each.is_none())
            .count();
        Ok(Starved {
            freed: u64::try_from(freed).unwrap_or(u64::MAX),
            unanswered: u64::try_from(unanswered).unwrap_or(u64::MAX),
            ..flooded.starved
        })
    });
    match came {
        Ok(starved) => {
            println!("{starved}");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("flood-discoveries: {}", atomos_error::said(&error));
            ExitCode::FAILURE
        }
    }
}

/// The card a client's first message to a server is seen on, by the
/// kernel's address of it -- waited for until `until`.
fn card_of_a_client(socket: impl AsFd, until: Instant) -> Result<SocketAddrAny, std::io::Error> {
    let mut frame = vec![0_u8; usize::from(u16::MAX)];
    while Instant::now() < until {
        let (_, length, from) =
            atomos_syscall::net::recvfrom(&socket, &mut frame[..], RecvFlags::DONTWAIT).or_else(
                |error| {
                    if error == atomos_syscall_process::Errno::AGAIN {
                        #[expect(
                            clippy::disallowed_methods,
                            reason = "debt (ci/polls.tsv): a poll of the packet socket for a client's message; the \
                                      event would be poll(2) on the socket, bounded by `until`"
                        )]
                        std::thread::sleep(Duration::from_millis(10));
                        Ok((0, 0, None))
                    } else {
                        Err(error)
                    }
                },
            )?;
        if let (true, Some(from)) = (to_a_server(&frame[..length]), from) {
            return Ok(from);
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::TimedOut,
        "no client's message to a server was seen to learn the card from",
    ))
}

/// The index of the flood's made-up client `answer` is for, where it is
/// for one of this flood's, its salt `salt`: its transaction carries the
/// [`MARK`] and that client's index, and it names that client's hardware
/// address. The mark alone is no proof: every other client on the card
/// draws its transactions at random -- busybox's, which the prober runs
/// beside the flood, the full 32 bits -- one in 256 of them with the
/// mark, and its offer and acknowledgements were counted as the flood's
/// ("made-up: 50002 50003 50006", an offer and four leases more than the
/// flood's own, 2026-12-18 to 2026-12-21).
fn flooded_by(answer: &Answered, salt: [u8; 2]) -> Option<u32> {
    let index = answer.xid & 0x00ff_ffff;
    (answer.xid & 0xff00_0000 == MARK && answer.hardware == flooder(salt, index)).then_some(index)
}

/// A lease taken: the client it is its, the address, the server that
/// acknowledged it and that server's card -- what the client gives it back
/// by ([`release`]) -- and when the acknowledgement was heard on the card.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct Taken {
    /// The client's hardware address.
    hardware: [u8; 6],
    /// The address it was acknowledged.
    address: Ipv4Addr,
    /// The server's identifier.
    server: Ipv4Addr,
    /// The server's card, the acknowledgement's sender.
    server_hardware: [u8; 6],
    /// When the acknowledgement was heard, by the card's own clock.
    granted: Instant,
}

/// What the flood's listener does with a server's answer: an offer to one
/// of the flood's transactions ([`flooded_by`]) counted and taken with a
/// request, an acknowledgement to one kept as a lease taken, heard `at`
/// -- given back after the flood ([`given_back`]).
fn heard(
    answer: Answered,
    (salt, at): ([u8; 2], Instant),
    send: &mut dyn FnMut(&[u8]),
    (offers, leases): (&mut u64, &mut Vec<Taken>),
) {
    let Some(index) = flooded_by(&answer, salt) else {
        return;
    };
    match (answer.kind, answer.server) {
        (Kind::Offer, Some(server)) => {
            *offers += 1;
            send(&request(
                flooder(salt, index),
                answer.xid,
                (answer.address, server),
            ));
        }
        (Kind::Ack, server) => leases.push(Taken {
            hardware: answer.hardware,
            address: answer.address,
            // An acknowledgement carries the server's identifier (RFC 2131,
            // table 3); one without it is given back naming none, and the
            // ask after it says whether that freed it.
            server: server.unwrap_or(Ipv4Addr::UNSPECIFIED),
            server_hardware: answer.from,
            granted: at,
        }),
        _ => {}
    }
}

/// How often [`Card::Checker`] asks for an address given back, and how long
/// it waits for the offer at each ask: a newcomer to the ingress program,
/// held to the newcomers' budget the flood just spent, which lets one more
/// in every two seconds.
const ASKED_AGAIN: (u8, Duration) = (3, Duration::from_secs(2));

/// A flood sent and its answers counted: what it came to, the leases it
/// took, and the card it was sent on, which it gives them back on.
#[derive(Debug)]
struct Flooded {
    /// What it came to, its leases not given back yet.
    starved: Starved,
    /// The leases it took.
    taken: Vec<Taken>,
    /// The card, learned from the first client's message.
    card: SocketAddrAny,
}

/// The mark of [`Card::Checker`]'s transactions, in their first byte; the
/// next two are the last two bytes of the hardware address of the client
/// that gave the lease back ([`index_of`]) -- so that two checkers asking
/// beside each other, whose offers are broadcast, never take each other's
/// -- and the last the try, or [`RETAKEN`].
const CHECKED: u32 = 0xa9 << 24;

/// What `give-back` says of an ask for the address given back that nothing
/// answered ([`give_back`]).
pub(crate) const UNANSWERED: &str = "unanswered";

/// The last byte of the transaction of the request by which `give-back`'s
/// client takes its lease again ([`retaken`]): no try of the checker's is
/// numbered so.
const RETAKEN: u32 = 0xff;

/// How long after a lease's acknowledgement, by the card's own clock, the
/// address given back is first asked for: a full second, so that the
/// server's clock, whatever it reads, has passed into a later whole second
/// than the acknowledgement's. Kea 2.6.3 with its memfile store offers an
/// address given back to another client only from then on, measured: in
/// the release tier's gateway run of 2027-01-01 (givenback3), of 8 asks
/// each within a second of the release, every one asked in the
/// acknowledgement's own second of the server's clock was offered another
/// address -- 11 ms after the release, too -- and every one asked in a
/// later second the address itself -- 8 ms after the release, too. That it
/// ends the lease where it was last granted, and counts an end as past only
/// once its second is, is a reading of that, not checked in its source.
const PAST_THE_GRANTS_SECOND: Duration = Duration::from_secs(1);

/// Each lease in `taken` given back by its client -- a release unicast to
/// its server's card from the address it gives back, on `card` of `socket`,
/// the network's own framing, as a client of it sends one, each sent at
/// once -- then, once `past` has gone by since the last of their
/// acknowledgements, each asked for by [`Card::Checker`] with a discovery
/// alone ([`offered_again`]), as `asked` says: what each ask for each was
/// answered, in order. The releases go first, on the socket the asks go on, so
/// that no ask is sent before them.
#[expect(
    clippy::disallowed_methods,
    reason = "made-up clients give back on the packet socket the leases they took, and a discovery asks whether each is free again (ci/raw-datagram-senders.tsv)"
)]
fn given_back(
    socket: &OwnedFd,
    card: &impl SocketAddress,
    taken: &[Taken],
    (past, asked): (Duration, (u8, Duration)),
) -> Result<Vec<Vec<Option<Ipv4Addr>>>, std::io::Error> {
    for lease in taken {
        let frame = release(
            (lease.hardware, lease.server_hardware),
            MARK | index_of(lease),
            (lease.address, lease.server),
        );
        atomos_syscall::net::sendto(socket, &frame, card)?;
    }
    // Measuring only (refs/keep/releasereds-kea-measure, never landed): one
    // ask, judged by nobody, a tenth of a second after the release --
    // within the grant's own second of the server's clock, mostly -- which
    // Kea's journal records with its offer, its transaction ending in 0xfe.
    if let [lease] = taken {
        handed_until(socket, Instant::now() + Duration::from_millis(100), |_| {
            false
        })?;
        let transaction = CHECKED | (index_of(lease) << 8) | 0xfe;
        let frame = asking_for(Card::Checker.address(), transaction, lease.address);
        atomos_syscall::net::sendto(socket, &frame, card)?;
    }
    // Another client offered or granted an address given back meanwhile.
    let mut elsewhere = Vec::new();
    if let Some(last) = taken.iter().map(|lease| lease.granted).max() {
        handed_until(socket, last + past, |frame| {
            if let Some(answer) = answered(frame) {
                elsewhere.extend(taken_by_another(&answer, taken));
            }
            false
        })?;
    }
    taken
        .iter()
        .map(|lease| {
            let asking = (lease, elsewhere.contains(&lease.address));
            offered_again((socket, card), asking, asked)
        })
        .collect()
}

/// The index a lease's checker's transactions carry: the last two bytes of
/// its client's hardware address, which differ between the flood's made-up
/// clients and from the prober's own.
fn index_of(lease: &Taken) -> u32 {
    u32::from_be_bytes([0, 0, lease.hardware[4], lease.hardware[5]])
}

/// The address of a lease in `taken` that `answer` offers or grants to a
/// client that is neither [`Card::Checker`] nor the lease's own.
fn taken_by_another(answer: &Answered, taken: &[Taken]) -> Option<Ipv4Addr> {
    (matches!(answer.kind, Kind::Offer | Kind::Ack) && answer.hardware != Card::Checker.address())
        .then_some(answer)
        .and_then(|answer| {
            taken
                .iter()
                .find(|lease| lease.address == answer.address && lease.hardware != answer.hardware)
        })
        .map(|lease| lease.address)
}

/// What the server offers [`Card::Checker`] asking, with a discovery alone,
/// for the address of `lease` on `socket`, sent to `card` -- `tries` times
/// at most, each offer waited for `patience`, its transactions marked with
/// [`CHECKED`], the lease's index ([`index_of`]) and the try --: what each
/// ask was answered, in order, the address offered or none. It held where
/// the last offer is the address. Asked again only where no offer came -- the
/// ingress program holds a newcomer, which the checker is, to a budget a
/// flood may have spent ([`ASKED_AGAIN`]) -- or where another address was
/// offered while another client was seen offered or granted the address
/// (`elsewhere`, or here): that client's race. Another address offered
/// with no such client is a server that keeps the lease, said at once.
#[expect(
    clippy::disallowed_methods,
    reason = "a discovery on the packet socket asks whether an address given back is free again (ci/raw-datagram-senders.tsv)"
)]
fn offered_again(
    (socket, card): (&OwnedFd, &impl SocketAddress),
    (lease, mut elsewhere): (&Taken, bool),
    (tries, patience): (u8, Duration),
) -> Result<Vec<Option<Ipv4Addr>>, std::io::Error> {
    let checker = Card::Checker.address();
    let mut offered = Vec::new();
    for asked in 0..tries {
        let transaction = CHECKED | (index_of(lease) << 8) | u32::from(asked);
        let frame = asking_for(checker, transaction, lease.address);
        atomos_syscall::net::sendto(socket, &frame, card)?;
        let mut own = None;
        handed_until(socket, Instant::now() + patience, |frame| {
            let Some(answer) = answered(frame) else {
                return false;
            };
            elsewhere |= taken_by_another(&answer, std::slice::from_ref(lease)).is_some();
            if answer.xid == transaction && answer.hardware == checker && answer.kind == Kind::Offer
            {
                own = Some(answer.address);
            }
            own.is_some()
        })?;
        offered.push(own);
        if own == Some(lease.address) || (own.is_some() && !elsewhere) {
            break;
        }
    }
    Ok(offered)
}

/// `give-back <hardware> <address> <server>`: the lease of the client
/// `hardware` on the address `address` from the server `server` taken again
/// ([`retaken`]) and given back ([`given_back`]), on the card
/// [`super::alone::on_the_wire`] opens in the client's own namespace. Said
/// as `offered` and what each ask was answered, in order: the address
/// offered, or [`UNANSWERED`].
pub(crate) fn give_back(arguments: &[String]) -> ExitCode {
    give_back_by(
        arguments,
        super::alone::on_the_wire,
        (PAST_THE_GRANTS_SECOND, ASKED_AGAIN),
    )
}

/// [`give_back`], on what `open` gives, waited and asked as `asked` says.
#[expect(
    clippy::disallowed_macros,
    clippy::print_stderr,
    clippy::print_stdout,
    reason = "a program inside an image answers the unit, the serial line or the socket that runs it on its standard streams, never a person (CONTRIBUTING.md §6b)"
)]
fn give_back_by<Link: SocketAddress>(
    arguments: &[String],
    open: impl FnOnce() -> Result<(OwnedFd, Link), std::io::Error>,
    asked: (Duration, (u8, Duration)),
) -> ExitCode {
    let [hardware, address, server] = arguments else {
        eprintln!("give-back takes three arguments: a hardware address, an address and a server");
        return ExitCode::FAILURE;
    };
    let (Some(hardware), Ok(address), Ok(server)) = (
        crate::ingress::hardware_of(hardware),
        address.parse::<Ipv4Addr>(),
        server.parse::<Ipv4Addr>(),
    ) else {
        eprintln!(
            "give-back: {hardware:?} {address:?} {server:?} is no hardware address, address and \
             server"
        );
        return ExitCode::FAILURE;
    };
    let (_, (_, patience)) = asked;
    let offered = open().and_then(|(socket, card)| {
        let lease = retaken((&socket, &card), (hardware, address, server), patience)?;
        given_back(&socket, &card, &[lease], asked)
    });
    match offered {
        Ok(offered) => {
            let said: Vec<String> = offered
                .iter()
                .flatten()
                .map(|each| {
                    each.map_or_else(|| UNANSWERED.to_owned(), |address| address.to_string())
                })
                .collect();
            println!("offered {}", said.join(" "));
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("give-back: {}", atomos_error::said(&error));
            ExitCode::FAILURE
        }
    }
}

/// The lease of the client `hardware` on `address` from the server `server`
/// taken again: a request for it, broadcast on `socket` to `card` as a
/// client in SELECTING sends one, and the server's acknowledgement waited
/// for `patience` -- which says, as no client's word of its lease does,
/// the server's card a release goes to, and when the lease was last
/// granted, by the card's own clock ([`PAST_THE_GRANTS_SECOND`]).
#[expect(
    clippy::disallowed_methods,
    reason = "a client takes its lease again on the packet socket, so that its acknowledgement is heard where the address is given back (ci/raw-datagram-senders.tsv)"
)]
fn retaken(
    (socket, card): (&OwnedFd, &impl SocketAddress),
    (hardware, address, server): ([u8; 6], Ipv4Addr, Ipv4Addr),
    patience: Duration,
) -> Result<Taken, std::io::Error> {
    let index = u32::from_be_bytes([0, 0, hardware[4], hardware[5]]);
    let transaction = CHECKED | (index << 8) | RETAKEN;
    atomos_syscall::net::sendto(
        socket,
        &request(hardware, transaction, (address, server)),
        card,
    )?;
    let mut granted = None;
    handed_until(socket, Instant::now() + patience, |frame| {
        granted = answered(frame)
            .filter(|answer| {
                answer.xid == transaction
                    && answer.hardware == hardware
                    && answer.kind == Kind::Ack
                    && answer.address == address
            })
            .map(|answer| Taken {
                hardware,
                address,
                server: answer.server.unwrap_or(server),
                server_hardware: answer.from,
                granted: Instant::now(),
            });
        granted.is_some()
    })?;
    granted.ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            format!("{server} did not acknowledge {address} again"),
        )
    })
}

/// The flood `starvation` says, sent as `flood` says, on `socket`, its salt
/// drawn from `randomness`, and its answers heard on a thread of its own --
/// how long that lasted read off `now`, the world's clock, from before its
/// first frame to after its last answer was counted.
#[expect(
    clippy::disallowed_methods,
    reason = "the probe floods a card with frames on a packet socket, the starvation its claim judges (ci/raw-datagram-senders.tsv)"
)]
fn flooded(
    socket: &OwnedFd,
    mut randomness: impl Read + Send,
    (starvation, flood): (&Starvation, Flood),
    now: fn() -> Result<u128, String>,
) -> Result<Flooded, std::io::Error> {
    let mut salt = [0_u8; 2];
    randomness.read_exact(&mut salt)?;
    let card = card_of_a_client(socket, Instant::now() + starvation.awaited)?;
    let from = now().map_err(std::io::Error::other)?;
    let until = Instant::now() + starvation.lasting + starvation.answered_within;
    // The answers heard, written by the thread that hears them, which the
    // scope joins -- a panic of its resumed there.
    let mut heard_back = Ok((0_u64, Vec::new()));
    let sent = std::thread::scope(|scope| {
        scope.spawn(|| {
            let (mut offers, mut leases) = (0_u64, Vec::new());
            let mut send = |frame: &[u8]| {
                let _ = atomos_syscall::net::sendto(socket, &flood.sent(frame), &card);
            };
            heard_back = handed_until(socket, until, |frame| {
                if let Some(answer) = answered(frame) {
                    heard(
                        answer,
                        (salt, Instant::now()),
                        &mut send,
                        (&mut offers, &mut leases),
                    );
                }
                false
            })
            .map(|_| (offers, leases));
        });
        let started = Instant::now();
        let mut sent = 0_u64;
        let mut index = 0_u32;
        while started.elapsed() < starvation.lasting
            && index < starvation.addresses.min(0x0100_0000)
        {
            let due = Duration::from_micros(
                u64::from(index).saturating_mul(1_000_000) / starvation.rate.max(1),
            );
            #[expect(
                clippy::disallowed_methods,
                reason = "the flood's pace: each discovery sent at its due time for the rate \
                          asked, the time itself what is measured"
            )]
            std::thread::sleep(due.saturating_sub(started.elapsed()));
            let frame = flood.sent(&discovery(flooder(salt, index), MARK | index));
            for _ in 0..2 {
                sent += u64::from(atomos_syscall::net::sendto(socket, &frame, &card).is_ok());
            }
            index += 1;
        }
        sent
    });
    let (offers, taken) = heard_back?;
    let to = now().map_err(std::io::Error::other)?;
    let lived = u64::try_from(to.saturating_sub(from)).unwrap_or(u64::MAX);
    Ok(Flooded {
        starved: Starved {
            sent,
            offers,
            leases: u64::try_from(taken.len()).unwrap_or(u64::MAX),
            lived: Duration::from_nanos(lived),
            // Counted once they are given back ([`given_back`]).
            freed: 0,
            unanswered: 0,
        },
        taken,
        card,
    })
}

#[cfg(test)]
mod tests {
    use std::net::{Ipv4Addr, SocketAddrV4};
    use std::os::fd::OwnedFd;
    use std::process::ExitCode;
    use std::time::{Duration, Instant};

    use atomos_dhcp::datagram::Checksum;
    use atomos_dhcp::message::{self, HardwareAddress, Kind, Message};
    use atomos_dhcp::option;
    use atomos_syscall::net::AddressFamily;
    use atomos_testd::segment::SYN_LENGTH;
    use atomos_testkit::timeout::Timeout;

    use super::super::hardware::flooder;
    use super::super::tests::standing;
    use super::super::{Address, Internet, Network, Side, Stand};
    use super::{
        Flood, Flooding as _, INTO_THE_FLOOD, MARK, STARVATION, Seen, Starvation, Starved, Taken,
        bound, card_of_a_client, flood_discoveries, flooded, flooded_by, given_back, heard,
        new_client, offered, offered_again, packet_socket, starved, withstood,
    };
    use crate::answer::Answer;
    use crate::ingress::frames::{Answered, discovery, sent_from, tagged};

    /// A source of randomness that holds nothing.
    const SPENT: &[u8] = &[];

    /// The randomness a new client's address is drawn from.
    const DRAWN: &[u8] = &[0x5a, 0x5a];

    /// A prober standing on `lan` as `stand`.
    fn prober(stand: Stand) -> super::super::Prober {
        standing(vec![Side {
            network: Network {
                name: "lan".to_owned(),
                provider: false,
                address: Address::Dhcp,
                vlan: None,
                internet: Internet::None,
                range: None,
                subnet: None,
            },
            wire: None,
            namespace: "probe0".to_owned(),
            stand,
            named: None,
            another: None,
        }])
    }

    /// A runner that answers the flood with `flooded` and every client
    /// with an address, logging what it was asked.
    fn answering<'a>(
        flooded: &'static str,
        asked: &'a std::sync::Mutex<Vec<String>>,
    ) -> impl Fn(&[&str]) -> Result<String, String> + Sync + 'a {
        move |argv: &[&str]| -> Result<String, String> {
            let line = argv.join(" ");
            asked.lock().expect("the list").push(line.clone());
            if line.contains(" flood-discoveries ") {
                Ok(flooded.to_owned())
            } else if line.contains(" udhcpc ") {
                Ok("server 192.168.42.1\ndomain lan\n".to_owned())
            } else if line.contains(" give-back ") {
                Ok("offered 192.168.42.150\n".to_owned())
            } else if line.contains("address show") {
                Ok("5: wire inet 192.168.42.150/24 brd 192.168.42.255\n".to_owned())
            } else {
                Ok(String::new())
            }
        }
    }

    #[test]
    fn the_prober_leases_a_client_floods_its_wire_and_asks_again_and_anew() {
        let asked = std::sync::Mutex::new(Vec::new());
        let runner = answering("50000 64 30 12000 30 0\n", &asked);
        let waited = std::sync::Mutex::new(Vec::new());
        let wait = |pause: Duration| waited.lock().expect("the list").push(pause);
        let answer =
            prober(Stand::Client).flood_withstood(("lan", Flood::MadeUp), (&runner, &wait), DRAWN);
        assert_eq!(
            answer,
            Answer::Measured(
                "50000 discoveries, 64 offers and 30 leases to them in 12000 ms of the world's \
                 clock, at most 69 offers and 37 leases; a client with a lease was leased \
                 192.168.42.150 during it, a new one 192.168.42.150 after"
                    .to_owned()
            )
        );
        // The lease's acknowledgement is waited for, and nothing after it
        // but the flood's first second: the ingress program reads a lease
        // as Kea writes it, before Kea answers (stage 3 at c4329a0a waited
        // twelve seconds more for two of its rounds, which it no longer has).
        assert_eq!(*waited.lock().expect("the list"), [INTO_THE_FLOOD]);
        let asked = asked.lock().expect("the list");
        assert!(
            asked
                .iter()
                .any(|line| line.starts_with("ip netns exec probe0 ")
                    && line.ends_with(" flood-discoveries made-up")),
            "{asked:?}"
        );
        let program = super::super::itself().expect("the test's own program");
        let flood = asked
            .iter()
            .find(|line| line.ends_with(" flood-discoveries made-up"))
            .expect("the flood");
        let words: Vec<&str> = flood.split(' ').collect();
        assert_eq!(
            crate::program::tests::reached(&words, &program),
            ["flood-discoveries"]
        );
        assert!(
            asked
                .iter()
                .any(|line| line.contains("address 02:00:00:00:a7:01 type macvlan")),
            "{asked:?}"
        );
        assert!(
            asked
                .iter()
                .any(|line| line.contains("address 02:00:00:a7:5a:5a type macvlan")),
            "{asked:?}"
        );
        // The new client gives its lease back from its own namespace, to
        // the server that handed it, and its card and namespace go; the
        // known client's lease stays.
        let given_back = asked
            .iter()
            .position(|line| {
                *line
                    == format!(
                        "ip netns exec probe0-ask020000a75a5a {program} give-back \
                         02:00:00:a7:5a:5a 192.168.42.150 192.168.42.1"
                    )
            })
            .unwrap_or_else(|| panic!("the new client gave nothing back: {asked:?}"));
        assert!(
            asked[given_back..]
                .iter()
                .any(|line| line == "ip netns del probe0-ask020000a75a5a"),
            "{asked:?}"
        );
        assert!(
            !asked
                .iter()
                .any(|line| line.contains(" give-back 02:00:00:00:a7:01 ")),
            "{asked:?}"
        );
    }

    #[test]
    fn each_flood_leases_a_client_of_its_own_and_borrows_that_one_s_source() {
        // A review of the flood claims: the spoofed flood spent the budget of the
        // client the next flood leased. Each manner's client is its own,
        // leased by its own flood, which waits for that lease's
        // acknowledgement and for nothing beside it; and a flood that
        // borrows a source borrows its own client's. The flood's answers
        // within the one newcomer's budget its borrowed source is held to.
        let asked = std::sync::Mutex::new(Vec::new());
        let runner = answering("50000 10 5 12000 5 0\n", &asked);
        let waited = std::sync::Mutex::new(Vec::new());
        let wait = |pause: Duration| waited.lock().expect("the list").push(pause);
        let prober = prober(Stand::Client);
        for flood in [Flood::MadeUp, Flood::SpoofedSource, Flood::DoubleTagged] {
            waited.lock().expect("the list").clear();
            let answer = prober.flood_withstood(("lan", flood), (&runner, &wait), DRAWN);
            assert!(
                matches!(answer, Answer::Measured(_)),
                "{flood:?}: {answer:?}"
            );
            assert_eq!(
                *waited.lock().expect("the list"),
                [INTO_THE_FLOOD],
                "{flood:?}"
            );
        }
        let known: Vec<String> = asked
            .lock()
            .expect("the list")
            .iter()
            .filter_map(|line| {
                let (_, after) = line.split_once(" address ")?;
                let (hardware, _) = after.split_once(" type macvlan")?;
                Some(hardware.to_owned())
            })
            .filter(|hardware| hardware != "02:00:00:a7:5a:5a")
            .collect();
        assert_eq!(
            known,
            [
                "02:00:00:00:a7:01",
                "02:00:00:00:a7:02",
                "02:00:00:00:a7:03"
            ]
        );
        let frame = discovery(flooder([1, 2], 3), MARK | 3);
        assert_eq!(
            &Flood::SpoofedSource.sent(&frame)[6..12],
            &[0x02, 0, 0, 0, 0xa7, 0x02]
        );
    }

    #[test]
    fn a_client_not_leased_before_the_flood_is_no_flood_asked() {
        let runner = |argv: &[&str]| -> Result<String, String> {
            if argv.contains(&"udhcpc") {
                Err("no lease".to_owned())
            } else {
                Ok(String::new())
            }
        };
        let wait = |_: Duration| {};
        assert_eq!(
            prober(Stand::Client).flood_withstood(("lan", Flood::MadeUp), (&runner, &wait), SPENT),
            Answer::Failed("not asked: no client was leased before the flood: no lease".to_owned())
        );
    }

    #[test]
    fn a_new_client_not_leased_after_the_flood_gives_nothing_back_and_is_taken_away() {
        let asked = std::sync::Mutex::new(Vec::new());
        let flooded = answering("50000 64 30 12000 30 0\n", &asked);
        // The known client leased; the new one, drawn afresh, not.
        let runner = |argv: &[&str]| -> Result<String, String> {
            if argv.contains(&"probe0-ask020000a75a5a") && argv.contains(&"udhcpc") {
                asked.lock().expect("the list").push(argv.join(" "));
                Err("no lease, failing".to_owned())
            } else {
                flooded(argv)
            }
        };
        let wait = |_: Duration| {};
        let answer =
            prober(Stand::Client).flood_withstood(("lan", Flood::MadeUp), (&runner, &wait), DRAWN);
        assert_eq!(
            answer,
            Answer::Failed(
                "a new client found no free address after a flood of 50000 discoveries took 30 \
                 leases: no lease, failing"
                    .to_owned()
            )
        );
        let asked = asked.lock().expect("the list");
        assert!(
            !asked.iter().any(|line| line.contains(" give-back ")),
            "{asked:?}"
        );
        assert_eq!(
            asked.last().map(String::as_str),
            Some("ip -n probe0 link del ask020000a75a5a"),
            "{asked:?}"
        );
    }

    #[test]
    fn a_prober_that_does_not_stand_on_the_network_does_not_flood_it() {
        let runner = |_: &[&str]| -> Result<String, String> { Err("ran".to_owned()) };
        let wait = |_: Duration| {};
        assert_eq!(
            prober(Stand::Client).flood_withstood(("wan", Flood::MadeUp), (&runner, &wait), SPENT),
            Answer::Failed("not asked: no wire is on wan".to_owned())
        );
        assert_eq!(
            prober(Stand::Not("no card")).flood_withstood(
                ("lan", Flood::MadeUp),
                (&runner, &wait),
                SPENT
            ),
            Answer::Failed("not asked: lan: no card".to_owned())
        );
    }

    #[test]
    fn the_flood_may_take_a_lease_for_every_two_messages_the_newcomers_budget_lets_through() {
        // Over twelve seconds of the machine's, the flood's and the two its
        // answers are counted after: (16 at once and four a second)
        // halved, and five.
        let twelve = STARVATION.lasting + STARVATION.answered_within;
        assert_eq!(twelve, Duration::from_secs(12));
        assert_eq!(bound(Flood::MadeUp, twelve), 37);
        assert_eq!(bound(Flood::DoubleTagged, twelve), 37);
        // A borrowed source is one newcomer: (4 at once and 30 a minute over
        // twelve seconds) halved, and five.
        assert_eq!(bound(Flood::SpoofedSource, twelve), 10);
        // And an offer for every message let through, and five.
        assert_eq!(offered(Flood::MadeUp, twelve), 69);
        assert_eq!(offered(Flood::DoubleTagged, twelve), 69);
        assert_eq!(offered(Flood::SpoofedSource, twelve), 15);
        // On the virtual clock the machine lived fifty of its seconds in
        // the prober's twelve (measurement 0108): the budget refilled for
        // fifty, to the millisecond.
        assert_eq!(offered(Flood::MadeUp, Duration::from_secs(50)), 221);
        assert_eq!(offered(Flood::MadeUp, Duration::from_millis(50_249)), 221);
        assert_eq!(offered(Flood::MadeUp, Duration::from_millis(50_250)), 222);
        assert_eq!(offered(Flood::SpoofedSource, Duration::from_secs(50)), 34);
        assert_eq!(bound(Flood::MadeUp, Duration::from_secs(1)), 15);
        assert_eq!(bound(Flood::MadeUp, Duration::ZERO), 13);
        assert_eq!(
            new_client(&[1, 1, 1][..]),
            Ok("02:00:00:a7:01:01".to_owned())
        );
        assert!(new_client(&[1][..]).is_err());
        assert!(new_client(SPENT).is_err());
    }

    #[test]
    fn what_the_flood_said_is_read_back_or_refused() {
        let flooded = Starved {
            sent: 50_000,
            offers: 64,
            leases: 30,
            lived: Duration::from_secs(12),
            freed: 29,
            unanswered: 2,
        };
        assert_eq!(flooded.to_string(), "50000 64 30 12000 29 2");
        assert_eq!(starved(&format!("{flooded}\n")), Ok(flooded));
        assert_eq!(
            starved("25000 3"),
            Err(
                "flood-discoveries said \"25000 3\", which is no count of discoveries, offers \
                 and leases, the milliseconds they took, the leases free again and the asks for \
                 them unanswered"
                    .to_owned()
            )
        );
        assert!(starved("1 2 3 4 5").is_err());
        assert!(starved("1 2 3 4 5 6 7").is_err());
        assert!(starved("one 2 3 4 5 6").is_err());
    }

    #[test]
    fn a_flood_answered_with_more_offers_than_its_budget_lets_through_is_not_withstood() {
        let address = Ipv4Addr::new(192, 168, 42, 150);
        let seen = |flooded, again, new| Seen {
            flooded,
            again,
            new,
            given_back: Ok(0),
        };
        // A pool too small for the leases to pass their bound, run out
        // with offers raced for: the offers say the flood was let through
        // whole (stage 3, 2026-12-16, a pool of 51 with no budget).
        assert_eq!(
            withstood(
                seen(
                    Ok(Starved {
                        sent: 50_002,
                        offers: 249,
                        leases: 34,
                        lived: Duration::from_secs(12),
                        freed: 34,
                        unanswered: 0,
                    }),
                    Ok(address),
                    Ok(address)
                ),
                Flood::MadeUp
            ),
            Answer::Failed(
                "50002 discoveries for made-up addresses, made-up, were answered with 249 \
                 offers, where the dhcp-newcomer per port budget lets 69 be answered in 12000 \
                 ms of the world's clock"
                    .to_owned()
            )
        );
        // The long run's second round at acec5a8c (measurement 0108): 214
        // offers in twelve of the prober's seconds, which were some fifty
        // of the machine's on the virtual clock -- within the budget of its
        // own seconds, which it refills by, and beyond the prober's.
        let virtual_clock = |lived| Starved {
            sent: 50_000,
            offers: 214,
            leases: 30,
            lived,
            freed: 30,
            unanswered: 0,
        };
        assert!(matches!(
            withstood(
                seen(
                    Ok(virtual_clock(Duration::from_millis(50_480))),
                    Ok(address),
                    Ok(address)
                ),
                Flood::MadeUp
            ),
            Answer::Measured(_)
        ));
        assert!(matches!(
            withstood(
                seen(
                    Ok(virtual_clock(Duration::from_secs(12))),
                    Ok(address),
                    Ok(address)
                ),
                Flood::MadeUp
            ),
            Answer::Failed(_)
        ));
    }

    /// Verifies: a flood's leases, or the new client's, not free again once
    /// given back fail the flood, each said in its own words. Technique:
    /// partition -- one of the flood's leases not freed, the new client's
    /// not freed. Oracle: RFC 2131, 4.4.6, and row c41c4f966d (the voice
    /// pool full by the ninth round).
    #[test]
    fn a_lease_not_free_again_once_given_back_fails_the_flood() {
        let address = Ipv4Addr::new(192, 168, 42, 150);
        let within = || {
            Ok(Starved {
                sent: 50_000,
                offers: 64,
                leases: 30,
                lived: Duration::from_secs(12),
                freed: 30,
                unanswered: 0,
            })
        };
        let seen = |flooded, again, new| Seen {
            flooded,
            again,
            new,
            given_back: Ok(0),
        };
        // The new client's lease not free again once given back: said.
        assert_eq!(
            withstood(
                Seen {
                    given_back: Err("02:00:00:a7:5a:5a gave 192.168.42.150 back".to_owned()),
                    ..seen(within(), Ok(address), Ok(address))
                },
                Flood::MadeUp
            ),
            Answer::Failed(
                "a new client after a flood of 50000 discoveries gave its lease back, and it was \
                 not free again: 02:00:00:a7:5a:5a gave 192.168.42.150 back"
                    .to_owned()
            )
        );
        // One lease of the flood's not free again once given back: the
        // next round would meet a pool one address smaller.
        assert_eq!(
            withstood(
                seen(
                    Ok(Starved {
                        sent: 50_000,
                        offers: 64,
                        leases: 30,
                        lived: Duration::from_secs(12),
                        freed: 29,
                        unanswered: 0,
                    }),
                    Ok(address),
                    Ok(address)
                ),
                Flood::MadeUp
            ),
            Answer::Failed(
                "50000 discoveries for made-up addresses, made-up, took 30 leases, of which 29 \
                 were free again once given back"
                    .to_owned()
            )
        );
    }

    /// Verifies: a flood withstood says how many asks for the addresses
    /// given back went unanswered and were asked again -- the flood's own
    /// and the new client's. Technique: one of each kind, two and one.
    /// Oracle: docs/boot/testd.md, `dhcp-flood-withstood`.
    #[test]
    fn a_flood_withstood_says_the_asks_for_addresses_given_back_that_went_unanswered() {
        let address = Ipv4Addr::new(192, 168, 42, 150);
        let flooded = Starved {
            sent: 50_000,
            offers: 64,
            leases: 30,
            lived: Duration::from_secs(12),
            freed: 30,
            unanswered: 1,
        };
        let Answer::Measured(said) = withstood(
            Seen {
                flooded: Ok(flooded),
                again: Ok(address),
                new: Ok(address),
                given_back: Ok(2),
            },
            Flood::MadeUp,
        ) else {
            panic!("withstood");
        };
        assert!(
            said.ends_with(
                "after; 3 asks for an address given back went unanswered and were asked again"
            ),
            "{said}"
        );
    }

    #[test]
    fn a_flood_is_withstood_where_both_clients_are_leased_and_the_leases_stay_within() {
        let address = Ipv4Addr::new(192, 168, 42, 150);
        let within = || {
            Ok(Starved {
                sent: 50_000,
                offers: 64,
                leases: 30,
                lived: Duration::from_secs(12),
                freed: 30,
                unanswered: 0,
            })
        };
        let seen = |flooded, again, new| Seen {
            flooded,
            again,
            new,
            given_back: Ok(0),
        };
        assert!(matches!(
            withstood(seen(within(), Ok(address), Ok(address)), Flood::MadeUp),
            Answer::Measured(_)
        ));
        assert_eq!(
            withstood(
                seen(within(), Err("no lease".to_owned()), Ok(address)),
                Flood::MadeUp
            ),
            Answer::Failed(
                "a client that held a lease was leased nothing during a flood of 50000 \
                 discoveries: no lease"
                    .to_owned()
            )
        );
        assert_eq!(
            withstood(
                seen(within(), Ok(address), Err("no lease".to_owned())),
                Flood::MadeUp
            ),
            Answer::Failed(
                "a new client found no free address after a flood of 50000 discoveries took 30 \
                 leases: no lease"
                    .to_owned()
            )
        );
        assert_eq!(
            withstood(
                seen(
                    Ok(Starved {
                        sent: 50_000,
                        offers: 900,
                        leases: 101,
                        lived: Duration::from_secs(12),
                        freed: 101,
                        unanswered: 0,
                    }),
                    Ok(address),
                    Ok(address)
                ),
                Flood::MadeUp
            ),
            Answer::Failed(
                "50000 discoveries for made-up addresses, made-up, took 101 leases, where the \
                 dhcp-newcomer per port budget lets 37 be taken in 12000 ms of the world's \
                 clock"
                    .to_owned()
            )
        );
        assert_eq!(
            withstood(
                seen(within(), Ok(address), Ok(address)),
                Flood::SpoofedSource
            ),
            Answer::Failed(
                "50000 discoveries for made-up addresses, spoofed-source, took 30 leases, where \
                 the dhcp-newcomer per source budget lets 10 be taken in 12000 ms of the \
                 world's clock"
                    .to_owned()
            )
        );
        assert_eq!(
            withstood(
                seen(Err("no socket".to_owned()), Ok(address), Ok(address)),
                Flood::MadeUp
            ),
            Answer::Failed("not asked: no socket".to_owned())
        );
    }

    #[test]
    fn an_offer_to_the_flood_is_taken_and_an_acknowledgement_kept_to_be_given_back() {
        let server = Ipv4Addr::new(10, 30, 0, 1);
        let offered = Ipv4Addr::new(10, 30, 0, 100);
        let server_hardware = [0x52, 0x54, 0, 0xa1, 0, 2];
        let mut sent: Vec<Vec<u8>> = Vec::new();
        let (mut offers, mut leases) = (0, Vec::new());
        let mut record = |frame: &[u8]| sent.push(frame.to_vec());
        let at = Instant::now();
        let answer = |xid: u32, kind, server| Answered {
            xid,
            hardware: flooder([1, 2], xid & 0x00ff_ffff),
            kind,
            address: offered,
            server,
            from: server_hardware,
        };
        for each in [
            answer(MARK | 3, Kind::Offer, Some(server)),
            answer(MARK | 3, Kind::Ack, Some(server)),
            answer(3, Kind::Offer, Some(server)),
            answer(MARK | 4, Kind::Offer, None),
            answer(MARK | 4, Kind::Nak, Some(server)),
            answer(MARK | 5, Kind::Ack, None),
        ] {
            heard(each, ([1, 2], at), &mut record, (&mut offers, &mut leases));
        }
        assert_eq!(offers, 1);
        // Each acknowledgement a lease to give back: by its client, to the
        // card that acknowledged it -- one that named no server naming none.
        assert_eq!(
            leases,
            [
                Taken {
                    hardware: flooder([1, 2], 3),
                    address: offered,
                    server,
                    server_hardware,
                    granted: at,
                },
                Taken {
                    hardware: flooder([1, 2], 5),
                    address: offered,
                    server: Ipv4Addr::UNSPECIFIED,
                    server_hardware,
                    granted: at,
                },
            ]
        );
        assert_eq!(sent.len(), 1);
        assert_eq!(&sent[0][6..12], &flooder([1, 2], 3));
        assert_eq!(&sent[0][42 + 240..42 + 243], &[53, 1, 3]);
    }

    #[test]
    fn an_answer_to_another_client_is_not_counted_though_it_bears_the_mark() {
        // busybox's client on the flood's card, its transaction drawn with
        // the mark in its first byte -- one in 256 -- offered once and
        // acknowledged three times, as the oracle's client was, which asked
        // three times: none of it counted, and no request sent for its
        // offer.
        let server = Some(Ipv4Addr::new(10, 30, 0, 1));
        let client = [0x7e, 0x5a, 0x5f, 0xf9, 0x4e, 0x45];
        let to_the_client = |kind| Answered {
            xid: MARK | 0x80_804c,
            hardware: client,
            kind,
            address: Ipv4Addr::new(10, 30, 0, 50),
            server,
            from: [0x52, 0x54, 0, 0xa1, 0, 2],
        };
        // Nor one for another run's flood, of another salt.
        let another_run = Answered {
            hardware: flooder([9, 9], 3),
            xid: MARK | 3,
            ..to_the_client(Kind::Offer)
        };
        let mut sent = 0;
        let (mut offers, mut leases) = (0, Vec::new());
        for each in [
            to_the_client(Kind::Offer),
            to_the_client(Kind::Ack),
            to_the_client(Kind::Ack),
            to_the_client(Kind::Ack),
            another_run,
        ] {
            let at = Instant::now();
            heard(
                each,
                ([1, 2], at),
                &mut |_| sent += 1,
                (&mut offers, &mut leases),
            );
        }
        assert_eq!((offers, leases.len(), sent), (0, 0, 0));
        assert_eq!(flooded_by(&another_run, [1, 2]), None);
        assert_eq!(flooded_by(&another_run, [9, 9]), Some(3));
    }

    /// Verifies: M4.55. Technique: error guessing -- its socket refused.
    /// Oracle: specification (§6: the failure says why).
    #[test]
    fn the_flood_says_why_it_could_not_send() {
        let refused = || -> std::io::Result<OwnedFd> {
            Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
        };
        assert_eq!(
            flood_discoveries(Flood::MadeUp, refused, (&STARVATION, twelve_seconds)),
            ExitCode::FAILURE
        );
    }

    #[test]
    fn the_flood_s_socket_is_a_packet_socket_or_refused_for_want_of_the_right() {
        // CAP_NET_RAW decides which: a packet socket where it is held, the
        // kernel's refusal where it is not -- never a socket of another
        // family, nor another failure.
        let opened =
            packet_socket().map(|socket| atomos_syscall::net::sockopt::socket_domain(&socket));
        assert!(
            matches!(opened, Ok(Ok(AddressFamily::PACKET)))
                || opened
                    .as_ref()
                    .is_err_and(|error| error.kind() == std::io::ErrorKind::PermissionDenied),
            "{opened:?}"
        );
    }

    #[test]
    fn a_flood_s_manner_is_read_as_written_and_shapes_each_frame() {
        let frame = discovery(flooder([1, 2], 3), MARK | 3);
        for (word, flood, sent) in [
            ("made-up", Flood::MadeUp, frame.clone()),
            (
                "spoofed-source",
                Flood::SpoofedSource,
                sent_from(&frame, [0x02, 0, 0, 0, 0xa7, 0x02]),
            ),
            ("double-tagged", Flood::DoubleTagged, tagged(&frame, 0)),
        ] {
            assert_eq!(Flood::read(word), Some(flood));
            assert_eq!(flood.word(), word);
            assert_eq!(flood.sent(&frame), sent, "{word}");
        }
        assert_eq!(Flood::read("made up"), None);
    }

    /// A flood short enough for a test: a tenth of a second at 1,000 a
    /// second, answers counted a tenth after, a client awaited a second.
    const SHORT: Starvation = Starvation {
        rate: 1_000,
        addresses: 100,
        lasting: Duration::from_millis(100),
        answered_within: Duration::from_millis(100),
        awaited: Duration::from_secs(1),
    };

    /// A flood of [`COUNTED`] addresses, ended by their count alone -- its
    /// time and its answers' bounded by an answer's, which no run reaches --
    /// and its answers counted until the client ends the count
    /// ([`client_answering`]): the counts a test asserts are exact, whatever
    /// the load. So few that every datagram of it fits the sockets' buffers
    /// at once, and none is dropped however late a thread reads.
    fn counted() -> Starvation {
        Starvation {
            addresses: COUNTED,
            lasting: atomos_testkit::timeout::Timeout::Answer.duration(),
            answered_within: atomos_testkit::timeout::Timeout::Answer.duration(),
            ..SHORT
        }
    }

    /// The addresses of a [`counted`] flood.
    const COUNTED: u32 = 10;

    /// The frames `starvation`'s flood sends once each of its addresses has
    /// asked: each address's discovery, twice.
    fn frames(starvation: &Starvation) -> u64 {
        2 * u64::from(starvation.addresses)
    }

    /// A socket on the loopback, standing in for the packet socket: what a
    /// datagram holds is the frame.
    fn loopback() -> std::net::UdpSocket {
        std::net::UdpSocket::bind("127.0.0.1:0").expect("a socket")
    }

    /// A server's answer to the client's message in `frame`, as a frame: an
    /// offer to a discovery, an acknowledgement to anything else, of the
    /// same transaction and card, from the server at 10.30.0.1 -- written by
    /// atomos-dhcp, the codec the flood reads answers with.
    fn answer_of(frame: &[u8]) -> (Kind, Vec<u8>) {
        let asked =
            atomos_dhcp::datagram::read(&frame[14..], atomos_dhcp::datagram::Checksum::Ready)
                .ok()
                .and_then(|datagram| message::read(datagram.payload.bytes()).ok())
                .expect("a client's message");
        let kind = if asked.kind == Kind::Discover {
            Kind::Offer
        } else {
            Kind::Ack
        };
        let mut reply = Message::new(kind, asked.transaction, asked.hardware);
        reply.your_address = Ipv4Addr::new(10, 30, 0, 100);
        reply
            .options
            .insert(option::SERVER_IDENTIFIER, vec![10, 30, 0, 1]);
        let mut out = frame[..14].to_vec();
        let written = reply.bytes();
        let answer = atomos_dhcp::datagram::Datagram {
            source: SocketAddrV4::new(Ipv4Addr::new(10, 30, 0, 1), 67),
            destination: SocketAddrV4::new(Ipv4Addr::BROADCAST, 68),
            payload: atomos_dhcp::datagram::Payload::new(&written).expect("a message fits"),
        };
        out.extend_from_slice(&answer.bytes());
        (kind, out)
    }

    /// A client on the loopback, connected to the flood's socket, answering
    /// it until it is ended ([`client_answering`]).
    struct Answering {
        /// Where the client is: the card the flood learns.
        at: std::net::SocketAddr,
        /// The client's socket, shut for reading to end it.
        ending: std::net::UdpSocket,
        /// The client, which says how many answers it sent.
        client: std::thread::JoinHandle<u64>,
    }

    impl Answering {
        /// The client ended, and how many answers it sent. It is ended
        /// before the flood's socket closes, so that no answer of its is
        /// sent to a port that may be another socket's by then: its socket
        /// shut for reading, which wakes its waiting receive, and the
        /// receive, once nothing is left queued, comes to the end.
        fn ended(self) -> u64 {
            atomos_syscall::net::shutdown_reading(&self.ending)
                .expect("the client's socket shut for reading");
            self.client.join().expect("the client")
        }
    }

    /// A client on the loopback that sends its discovery to the flood's
    /// socket `flood`, then answers every discovery it is sent with an
    /// offer of the same transaction and every request with an
    /// acknowledgement, until it is ended. The two sockets are connected to
    /// each other, so that the kernel hands each the other's datagrams
    /// alone: unconnected, the client was handed a 60-byte SYN that another
    /// test's flood sent to a port nobody held, which the kernel had given
    /// this client, and the client failed on it (stage 2, 2026-12-21:
    /// "index 284 of 60").
    ///
    /// The flood's count of answers ends by the client's word, never by a
    /// window of time: once the client has sent its acknowledgement to
    /// every one of the flood's `frames` -- each discovery offered, each
    /// offer's request acknowledged -- the flood has sent its last frame,
    /// and every offer and acknowledgement is queued at the flood's socket;
    /// the client then shuts that socket for reading, and the listener reads
    /// what is queued and comes to the end
    /// ([`super::super::forged::handed_until`]). A listener that counted
    /// within a tenth of a second missed every acknowledgement under load:
    /// 165 offers taken and none of the 165 acknowledgements the client had
    /// sent to them counted (flakes round 3, 2026-12-27); one ended at the
    /// first acknowledgement that matched the offers so far counted two
    /// offers of the flood's two hundred (review, 2026-12-28). A flood that
    /// ends by its time first leaves the count to its own bound.
    fn client_answering(flood: &OwnedFd, frames: u64) -> Answering {
        let client = loopback();
        let counted = std::net::UdpSocket::from(flood.try_clone().expect("the flood's socket"));
        client
            .connect(counted.local_addr().expect("the flood's address"))
            .expect("connected to the flood");
        let at = client.local_addr().expect("its address");
        counted
            .connect(at)
            .expect("the flood connected to its client");
        client
            .send(&discovery([0x02; 6], 1))
            .expect("the client's discovery");
        // What is no server's answer, which the flood passes over.
        client.send(b"no answer").expect("sent");
        let ending = client.try_clone().expect("a handle to end the client by");
        let client = std::thread::spawn(move || {
            let (mut offers, mut acknowledgements) = (0_u64, 0_u64);
            let mut frame = [0_u8; 1_500];
            loop {
                match client.recv(&mut frame) {
                    // The end: shut for reading, and nothing left queued --
                    // the flood sends no empty datagram.
                    Ok(0) => break offers + acknowledgements,
                    Ok(length) => {
                        let (kind, reply) = answer_of(&frame[..length]);
                        let sent = u64::from(client.send(&reply).is_ok());
                        if kind == Kind::Offer {
                            offers += sent;
                        } else {
                            acknowledgements += sent;
                            if sent == 1 && acknowledgements == frames {
                                atomos_syscall::net::shutdown_reading(&counted)
                                    .expect("the flood's count ended");
                            }
                        }
                    }
                    // An error the socket was left with, said once: the
                    // next receive waits again.
                    Err(_) => {}
                }
            }
        });
        Answering { at, ending, client }
    }

    #[test]
    fn a_flood_is_sent_to_the_client_s_card_and_its_offers_taken() {
        let flood = counted();
        let socket = OwnedFd::from(loopback());
        let answering = client_answering(&socket, frames(&flood));
        let came = flooded(
            &socket,
            std::io::repeat(0x5a),
            (&flood, Flood::MadeUp),
            twelve_seconds,
        )
        .expect("a flood")
        .starved;
        let answered = answering.ended();
        drop(socket);
        // Every discovery sent twice, each offered, each offer taken with a
        // request, each request acknowledged and counted as a lease: the
        // whole flood, first frame to last.
        assert_eq!(
            (came.sent, came.offers, came.leases, answered),
            (20, 20, 20, 40),
            "{came:?}"
        );
        // How long it lasted, by the world's clock.
        assert_eq!(came.lived, Duration::from_secs(12));
    }

    #[test]
    fn the_flood_s_client_hears_the_flood_alone() {
        // A datagram of somebody else's sent to the client's port -- a
        // forged SYN, sixty bytes, as another test's flood sent one to a
        // port nobody held -- never reaches the client, which reads all it
        // is handed as the flood's.
        let flood = counted();
        let socket = OwnedFd::from(loopback());
        let answering = client_answering(&socket, frames(&flood));
        let stranger = loopback();
        stranger
            .send_to(&[0x45; SYN_LENGTH], answering.at)
            .expect("sent");
        let came = flooded(
            &socket,
            std::io::repeat(0x5a),
            (&flood, Flood::MadeUp),
            twelve_seconds,
        )
        .expect("a flood")
        .starved;
        let answered = answering.ended();
        drop(socket);
        // The flood's frames answered, and nothing else.
        assert_eq!(
            (came.offers, came.leases, answered),
            (20, 20, 40),
            "{came:?}"
        );
    }

    /// The card of the stand-in server the tests' clients give leases back
    /// to.
    const SERVER_HARDWARE: [u8; 6] = [0x52, 0x54, 0, 0xa1, 0, 2];

    /// A client's message in `frame`, as the stand-in server reads it.
    fn asked_in(frame: &[u8]) -> Message {
        atomos_dhcp::datagram::read(&frame[14..], Checksum::Ready)
            .ok()
            .and_then(|datagram| message::read(datagram.payload.bytes()).ok())
            .expect("a client's message")
    }

    /// The stand-in server's answer of `kind` to `asked`, for `address`, as
    /// a frame from its card, [`SERVER_HARDWARE`], to the client's --
    /// written by atomos-dhcp, the codec the checker reads answers with.
    fn answer_to(asked: &Message, kind: Kind, address: Ipv4Addr) -> Vec<u8> {
        let mut reply = Message::new(kind, asked.transaction, asked.hardware);
        reply.your_address = address;
        reply
            .options
            .insert(option::SERVER_IDENTIFIER, vec![10, 30, 0, 1]);
        let written = reply.bytes();
        let mut out = asked.hardware.0.to_vec();
        out.extend(SERVER_HARDWARE);
        out.extend([0x08, 0x00]);
        out.extend_from_slice(
            &atomos_dhcp::datagram::Datagram {
                source: SocketAddrV4::new(Ipv4Addr::new(10, 30, 0, 1), 67),
                destination: SocketAddrV4::new(Ipv4Addr::BROADCAST, 68),
                payload: atomos_dhcp::datagram::Payload::new(&written).expect("a message fits"),
            }
            .bytes(),
        );
        out
    }

    /// A socket standing in for the card's packet socket, connected to a
    /// stand-in server's, the card's address learned from a client's
    /// message as the flood learns it, and the server's socket.
    fn served() -> (OwnedFd, super::SocketAddrAny, std::net::UdpSocket) {
        let socket = loopback();
        let server = loopback();
        socket
            .connect(server.local_addr().expect("the server's address"))
            .expect("connected");
        server
            .connect(socket.local_addr().expect("the card's address"))
            .expect("connected");
        let socket = OwnedFd::from(socket);
        server
            .send(&discovery([0x02; 6], 1))
            .expect("the client's discovery");
        let card = card_of_a_client(&socket, Instant::now() + Timeout::Answer.duration())
            .expect("the card");
        (socket, card, server)
    }

    /// A lease of the client whose hardware address ends in `last`, on
    /// 10.30.0.`last`, from `server`, whose card is [`SERVER_HARDWARE`],
    /// granted now.
    fn lease(last: u8, server: Ipv4Addr) -> Taken {
        Taken {
            hardware: [0x02, 1, 2, 3, 4, last],
            address: Ipv4Addr::new(10, 30, 0, last),
            server,
            server_hardware: SERVER_HARDWARE,
            granted: Instant::now(),
        }
    }

    /// Verifies: every lease a flood took is given back and asked for
    /// again (row 602c3cf618: a pool of 51 full by the ninth round of the
    /// release tier's protection run) -- every release sent before the
    /// first ask, and no ask before the wait past the grants' second is
    /// over. Technique: partition -- a lease its server frees, one it does
    /// not free (offers another address), one it does not answer for.
    /// Oracle: RFC 2131, 4.4.6 (the release, unicast to the server, names
    /// the address in `ciaddr` and the server's identifier) and RFC 2132,
    /// 9.1 (an address asked for by option 50 is offered where it is free).
    #[test]
    fn each_lease_a_flood_took_is_given_back_and_asked_for_again() {
        let (socket, card, server) = served();
        let ending = server.try_clone().expect("a handle to end the server by");
        // The server: a release naming its identifier frees the address; an
        // address asked for is offered where it was freed, another where
        // not, and 10.30.0.77 is never answered. What came, in order.
        let answering = std::thread::spawn(move || {
            let mut freed = Vec::new();
            let mut came = Vec::new();
            let mut frame = [0_u8; 1_500];
            while let Ok(length) = server.recv(&mut frame) {
                if length == 0 {
                    break;
                }
                let asked = asked_in(&frame[..length]);
                if asked.kind == Kind::Release {
                    came.push((frame[..6].to_vec(), asked.client_address, Instant::now()));
                    if asked.options.server_identifier() == Some(Ok(Ipv4Addr::new(10, 30, 0, 1))) {
                        freed.push(asked.client_address);
                    }
                    continue;
                }
                let wanted = asked
                    .options
                    .requested_address()
                    .and_then(Result::ok)
                    .expect("an address asked for");
                came.push((Vec::new(), wanted, Instant::now()));
                if wanted == Ipv4Addr::new(10, 30, 0, 77) {
                    continue;
                }
                let offered = if freed.contains(&wanted) {
                    wanted
                } else {
                    Ipv4Addr::new(10, 30, 0, 99)
                };
                server
                    .send(&answer_to(&asked, Kind::Offer, offered))
                    .expect("the offer");
            }
            came
        });
        let taken = [
            lease(100, Ipv4Addr::new(10, 30, 0, 1)),
            lease(101, Ipv4Addr::UNSPECIFIED),
            lease(77, Ipv4Addr::new(10, 30, 0, 1)),
        ];
        let past = Duration::from_millis(50);
        // Each lease its server answers for waited on until the answer; the
        // one it does not, briefly -- asked twice, since no offer came.
        let answered_for = given_back(
            &socket,
            &card,
            &taken[..2],
            (past, (1, Timeout::Answer.duration())),
        )
        .expect("given back");
        let unanswered_for = given_back(
            &socket,
            &card,
            &taken[2..],
            (Duration::ZERO, (2, Duration::from_millis(50))),
        )
        .expect("given back");
        atomos_syscall::net::shutdown_reading(&ending).expect("the server ended");
        let came = answering.join().expect("the server");
        // Only the lease its server freed is free again.
        let (freed, kept) = (Ipv4Addr::new(10, 30, 0, 100), Ipv4Addr::new(10, 30, 0, 99));
        assert_eq!(answered_for, [vec![Some(freed)], vec![Some(kept)]]);
        // Asked twice, since no offer came, each said as unanswered.
        assert_eq!(unanswered_for, [vec![None, None]]);
        // Each given back by its own client, unicast to the server's card,
        // every release before the first ask, and the asks no earlier than
        // the wait past the last grant.
        let release = |last| (SERVER_HARDWARE.to_vec(), Ipv4Addr::new(10, 30, 0, last));
        let ask = |last| (Vec::new(), Ipv4Addr::new(10, 30, 0, last));
        assert_eq!(
            came.iter()
                .map(|(to, address, _)| (to.clone(), *address))
                .collect::<Vec<_>>(),
            [
                release(100),
                release(101),
                ask(100),
                ask(101),
                release(77),
                ask(77),
                ask(77)
            ]
        );
        assert!(came[2].2 >= taken[1].granted + past, "asked too soon");
        assert_eq!(
            given_back(&socket, &card, &[], (past, (2, Duration::from_millis(50))))
                .expect("nothing to give back"),
            Vec::<Vec<Option<Ipv4Addr>>>::new()
        );
    }

    /// Verifies: an address given back that the server offered to another
    /// client while the checker waited is asked for again past that
    /// client's race, and what was no server's answer is passed over.
    /// Technique: the other client's offer, and a datagram that is no
    /// answer, queued before the wait; a server that offers another
    /// address first and the address after. Oracle: the rule the claim is
    /// asked by (decision of 2027-01-01: asked again only for another
    /// client's race).
    #[test]
    fn an_address_offered_to_another_client_meanwhile_is_asked_for_again() {
        let (socket, card, server) = served();
        let taken = lease(100, Ipv4Addr::new(10, 30, 0, 1));
        let another = Message::new(Kind::Discover, 7, HardwareAddress([0x02, 0, 0, 0, 0x5a, 1]));
        server
            .send(&answer_to(&another, Kind::Offer, taken.address))
            .expect("the other client's offer");
        server.send(b"no answer").expect("sent");
        let serving = std::thread::spawn(move || {
            let mut frame = [0_u8; 1_500];
            let length = server.recv(&mut frame).expect("the release");
            assert_eq!(asked_in(&frame[..length]).kind, Kind::Release);
            for offered in [Ipv4Addr::new(10, 30, 0, 99), Ipv4Addr::new(10, 30, 0, 100)] {
                let length = server.recv(&mut frame).expect("a discovery");
                let asked = asked_in(&frame[..length]);
                server
                    .send(&answer_to(&asked, Kind::Offer, offered))
                    .expect("the offer");
            }
            server
        });
        let offered = given_back(
            &socket,
            &card,
            &[taken],
            (Duration::from_millis(50), (3, Timeout::Answer.duration())),
        )
        .expect("given back");
        drop(serving.join().expect("the server"));
        assert_eq!(
            offered,
            [vec![
                Some(Ipv4Addr::new(10, 30, 0, 99)),
                Some(taken.address)
            ]]
        );
    }

    /// Verifies: an offer of another address is asked again only where
    /// another client was seen offered or granted the address, or where no
    /// offer came; another address offered with no such client ends the
    /// asks at once. Each try is a transaction of its own that carries the
    /// lease's index; the last offer is what it comes to. Technique:
    /// partition -- another client seen before the asks, during them,
    /// never; an ask unanswered. Oracle: the gateway run of 2027-01-01
    /// (givenback3) -- Kea 2.6.3 offered another address in the grant's
    /// own second, and the address in the next.
    #[test]
    fn an_offer_of_another_address_is_asked_again_only_past_another_client_s_race() {
        let wanted = Ipv4Addr::new(10, 30, 0, 141);
        let other = Ipv4Addr::new(10, 30, 0, 119);
        let taken = Taken {
            hardware: [0x02, 0, 0, 0, 0xa9, 0x02],
            address: wanted,
            ..lease(141, Ipv4Addr::new(10, 30, 0, 1))
        };
        // Whether another client was seen before the asks, whether the
        // server offers the address to another client before its first
        // offer to the checker, the checker's offers, what it comes to and
        // the transactions asked.
        for (elsewhere, racing, offers, expected, transactions) in [
            (
                false,
                false,
                vec![other],
                vec![other],
                vec![0xa9a9_0200_u32],
            ),
            (
                true,
                false,
                vec![other, wanted],
                vec![other, wanted],
                vec![0xa9a9_0200, 0xa9a9_0201],
            ),
            (
                false,
                true,
                vec![other, wanted],
                vec![other, wanted],
                vec![0xa9a9_0200, 0xa9a9_0201],
            ),
        ] {
            let (socket, card, server) = served();
            let serving = std::thread::spawn(move || {
                let mut seen = Vec::new();
                for offered in offers {
                    let mut frame = [0_u8; 1_500];
                    let length = server.recv(&mut frame).expect("a discovery");
                    let asked = asked_in(&frame[..length]);
                    seen.push(asked.transaction);
                    if racing && seen.len() == 1 {
                        let another = Message::new(
                            Kind::Request,
                            7,
                            HardwareAddress([0x02, 0, 0, 0, 0x5a, 1]),
                        );
                        server
                            .send(&answer_to(&another, Kind::Ack, wanted))
                            .expect("the other client's acknowledgement");
                    }
                    server
                        .send(&answer_to(&asked, Kind::Offer, offered))
                        .expect("the offer");
                }
                seen
            });
            let offered = offered_again(
                (&socket, &card),
                (&taken, elsewhere),
                (3, Timeout::Answer.duration()),
            )
            .expect("asked");
            assert_eq!(offered, expected.into_iter().map(Some).collect::<Vec<_>>());
            assert_eq!(serving.join().expect("the server"), transactions);
        }
        // No offer at all: asked again, until the tries are spent.
        let (socket, card, server) = served();
        let offered = offered_again(
            (&socket, &card),
            (&taken, false),
            (2, Duration::from_millis(50)),
        )
        .expect("asked");
        assert_eq!(offered, [None, None]);
        let mut frame = [0_u8; 1_500];
        let transactions = [0, 1].map(|_| {
            let length = server.recv(&mut frame).expect("a discovery");
            asked_in(&frame[..length]).transaction
        });
        assert_eq!(transactions, [0xa9a9_0200, 0xa9a9_0201]);
    }

    /// Verifies: the one answer that says another client took an address
    /// given back -- an offer or an acknowledgement of it to a client that
    /// is neither the checker nor the lease's own. Technique: partition by
    /// the answer's kind, client and address. Oracle: RFC 2131, 3.1 (an
    /// offer and an acknowledgement name the client in `chaddr` and the
    /// address in `yiaddr`).
    #[test]
    fn another_client_takes_an_address_by_an_offer_or_an_acknowledgement_of_it() {
        let taken = lease(100, Ipv4Addr::new(10, 30, 0, 1));
        let answer = |kind, hardware, address| Answered {
            xid: 7,
            hardware,
            kind,
            address,
            server: None,
            from: SERVER_HARDWARE,
        };
        let another = [0x02, 0, 0, 0, 0x5a, 1];
        let checker = super::Card::Checker.address();
        for (kind, hardware, address, expected) in [
            (Kind::Offer, another, taken.address, Some(taken.address)),
            (Kind::Ack, another, taken.address, Some(taken.address)),
            (Kind::Nak, another, taken.address, None),
            (Kind::Offer, checker, taken.address, None),
            (Kind::Ack, taken.hardware, taken.address, None),
            (Kind::Offer, another, Ipv4Addr::new(10, 30, 0, 99), None),
        ] {
            assert_eq!(
                super::taken_by_another(&answer(kind, hardware, address), &[taken]),
                expected,
                "{kind:?} to {hardware:?} of {address}"
            );
        }
    }

    /// A stand-in server for `give-back`, on the socket [`served`] gives:
    /// it acknowledges the client's request for its lease again where
    /// `acknowledging`, then reads the release, then offers the address
    /// asked for where `answering`; what it read, in order. What it does
    /// not answer it ends the client's wait for, by shutting `client`, a
    /// handle to the client's socket, for reading.
    fn giving_back_to(
        (server, client): (std::net::UdpSocket, OwnedFd),
        (acknowledging, answering): (bool, bool),
    ) -> std::thread::JoinHandle<Vec<Message>> {
        std::thread::spawn(move || {
            let unanswered = || {
                atomos_syscall::net::shutdown_reading(&client).expect("the client's wait ended");
            };
            let mut came = Vec::new();
            let mut frame = [0_u8; 1_500];
            let length = server.recv(&mut frame).expect("the request");
            let request = asked_in(&frame[..length]);
            came.push(request.clone());
            if !acknowledging {
                unanswered();
                return came;
            }
            let address = request
                .options
                .requested_address()
                .and_then(Result::ok)
                .expect("the address asked for");
            // Another transaction's acknowledgement first, which is not the
            // client's.
            let mut stranger = request.clone();
            stranger.transaction ^= 1;
            for asked in [&stranger, &request] {
                server
                    .send(&answer_to(asked, Kind::Ack, address))
                    .expect("the acknowledgement");
            }
            let length = server.recv(&mut frame).expect("the release");
            assert_eq!(
                &frame[..6],
                &SERVER_HARDWARE,
                "the release goes to the server's card"
            );
            came.push(asked_in(&frame[..length]));
            let length = server.recv(&mut frame).expect("the discovery");
            let asked = asked_in(&frame[..length]);
            if answering {
                server
                    .send(&answer_to(&asked, Kind::Offer, address))
                    .expect("the offer");
            } else {
                unanswered();
            }
            came.push(asked);
            came
        })
    }

    /// Verifies: a client's lease is taken again, given back from its own
    /// address to the card that acknowledged it, then asked for again, and
    /// what was offered said; a lease not acknowledged again is not given
    /// back. Technique: partition -- offered, not offered, not
    /// acknowledged, words that are no lease, a card that cannot be opened.
    /// Oracle: RFC 2131, 4.3.2 (a request in SELECTING names the address
    /// and the server) and 4.4.6 (the release's datagram and its `ciaddr`).
    #[test]
    fn a_client_takes_its_lease_again_gives_it_back_and_asks_for_it_again() {
        let words = |words: &[&str]| {
            words
                .iter()
                .map(|word| (*word).to_owned())
                .collect::<Vec<_>>()
        };
        let lease = words(&["02:00:00:a7:5a:5a", "10.30.0.100", "10.30.0.1"]);
        for (acknowledging, answering, code) in [
            (true, true, ExitCode::SUCCESS),
            (true, false, ExitCode::SUCCESS),
            (false, false, ExitCode::FAILURE),
        ] {
            let (socket, card, server) = served();
            let client = socket.try_clone().expect("a handle to the client's socket");
            let serving = giving_back_to((server, client), (acknowledging, answering));
            assert_eq!(
                super::give_back_by(
                    &lease,
                    move || Ok((socket, card)),
                    (Duration::ZERO, (1, Timeout::Answer.duration())),
                ),
                code
            );
            let came = serving.join().expect("the server");
            let hardware = [0x02, 0, 0, 0xa7, 0x5a, 0x5a];
            assert_eq!(came[0].kind, Kind::Request);
            assert_eq!(came[0].transaction, 0xa95a_5aff);
            assert_eq!(came[0].hardware.0, hardware);
            assert_eq!(
                came[0].options.requested_address(),
                Some(Ok(Ipv4Addr::new(10, 30, 0, 100)))
            );
            assert_eq!(
                came[0].options.server_identifier(),
                Some(Ok(Ipv4Addr::new(10, 30, 0, 1)))
            );
            if acknowledging {
                let release = &came[1];
                assert_eq!(release.kind, Kind::Release);
                assert_eq!(release.client_address, Ipv4Addr::new(10, 30, 0, 100));
                assert_eq!(release.hardware.0, hardware);
                assert_eq!(
                    release.options.server_identifier(),
                    Some(Ok(Ipv4Addr::new(10, 30, 0, 1)))
                );
            }
            assert_eq!(came.len(), 1 + 2 * usize::from(acknowledging));
        }
        let unopened = || -> std::io::Result<(OwnedFd, super::SocketAddrAny)> {
            Err(std::io::Error::from(std::io::ErrorKind::PermissionDenied))
        };
        for arguments in [
            // Words that are no lease.
            words(&["02:00:00:a7:5a:5a", "10.30.0.100"]),
            words(&["02:00:00:a7:5a", "10.30.0.100", "10.30.0.1"]),
            words(&["02:00:00:a7:5a:5a", "a lease", "10.30.0.1"]),
            words(&["02:00:00:a7:5a:5a", "10.30.0.100", "a server"]),
            // A card that cannot be opened.
            lease.clone(),
        ] {
            assert_eq!(
                super::give_back_by(&arguments, unopened, (Duration::ZERO, (1, Duration::ZERO))),
                ExitCode::FAILURE,
                "{arguments:?}"
            );
        }
        assert_eq!(super::give_back(&[]), ExitCode::FAILURE);
    }
    #[test]
    fn a_flood_ends_where_randomness_does() {
        let socket = loopback();
        let error = flooded(
            &OwnedFd::from(socket),
            std::io::empty(),
            (&SHORT, Flood::MadeUp),
            twelve_seconds,
        )
        .expect_err("no randomness");
        assert_eq!(error.kind(), std::io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn a_flood_the_world_s_clock_could_not_time_says_why() {
        static ASKED: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
        // Not before it began: nothing sent.
        let socket = OwnedFd::from(loopback());
        let answering = client_answering(&socket, frames(&SHORT));
        let error = flooded(
            &socket,
            std::io::repeat(0x5a),
            (&SHORT, Flood::MadeUp),
            || Err("the world's clock: no account".to_owned()),
        )
        .expect_err("untimed");
        answering.ended();
        drop(socket);
        assert_eq!(error.to_string(), "the world's clock: no account");
        // Nor after it ended.
        let socket = OwnedFd::from(loopback());
        let answering = client_answering(&socket, frames(&SHORT));
        let error = flooded(
            &socket,
            std::io::repeat(0x5a),
            (&SHORT, Flood::MadeUp),
            || {
                if ASKED.fetch_add(1, std::sync::atomic::Ordering::SeqCst) == 0 {
                    Ok(1)
                } else {
                    Err("the world's clock closed its port".to_owned())
                }
            },
        )
        .expect_err("untimed");
        answering.ended();
        drop(socket);
        assert_eq!(error.to_string(), "the world's clock closed its port");
    }

    /// The world's clock, standing in for the daemon's: twelve seconds on
    /// at each read in a thread -- a test's -- from the epoch.
    #[expect(
        clippy::unnecessary_wraps,
        reason = "the daemon's clock, which it stands in for, can fail"
    )]
    fn twelve_seconds() -> Result<u128, String> {
        thread_local! {
            static READ: std::cell::Cell<u128> = const { std::cell::Cell::new(0) };
        }
        Ok(READ.with(|read| read.replace(read.get() + 1)) * 12_000_000_000)
    }

    #[test]
    fn a_card_is_learnt_from_a_client_s_message_or_the_wait_says_none_came() {
        let socket = loopback();
        let other = loopback();
        // A datagram that is no client's message is passed over.
        other
            .send_to(b"no frame", socket.local_addr().expect("its address"))
            .expect("sent");
        other
            .send_to(
                &discovery([0x02; 6], 1),
                socket.local_addr().expect("its address"),
            )
            .expect("sent");
        let until = std::time::Instant::now() + Duration::from_secs(1);
        let card = card_of_a_client(&socket, until).expect("a card");
        assert_eq!(
            std::net::SocketAddr::try_from(card).ok(),
            other.local_addr().ok()
        );
        let silent = loopback();
        let none = card_of_a_client(&silent, std::time::Instant::now() + SHORT.lasting)
            .expect_err("nothing came");
        assert_eq!(none.kind(), std::io::ErrorKind::TimedOut);
        // A descriptor that is no socket is said as what it is.
        let file = std::fs::File::open("/dev/null").expect("a file");
        assert!(card_of_a_client(&file, until).is_err());
    }

    #[test]
    fn the_flood_said_is_its_counts_and_a_flood_that_failed_says_why() {
        // The flood is handed a second descriptor of the socket, and the
        // test keeps the first until its client has ended: the port is the
        // test's for as long as the client answers at it.
        let socket = OwnedFd::from(loopback());
        let answering = client_answering(&socket, frames(&SHORT));
        assert_eq!(
            flood_discoveries(
                Flood::MadeUp,
                || socket.try_clone(),
                (&SHORT, twelve_seconds)
            ),
            ExitCode::SUCCESS
        );
        answering.ended();
        drop(socket);
        let silent = loopback();
        let unseen = Starvation {
            awaited: Duration::from_millis(50),
            ..SHORT
        };
        assert_eq!(
            flood_discoveries(
                Flood::MadeUp,
                || Ok(OwnedFd::from(silent)),
                (&unseen, twelve_seconds)
            ),
            ExitCode::FAILURE
        );
    }
}
